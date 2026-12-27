<#
.SYNOPSIS
  NP05J Restart-Hang & Fan-On Live Diagnostic Script
.DESCRIPTION
  Inspects Windows Event Logs (Kernel-General Event ID 13, Kernel-Power 41/109,
  EventLog 6008, BugCheck 1001, SCM 7022/7043, Diagnostics-Performance 200-203),
  minidumps, and active NP05J driver versions to prove whether Restart hung
  AFTER Kernel-General Event ID 13 (UEFI ResetSystemRuntimeDxe PSCI_SYSTEM_RESET2 bug)
  or BEFORE Event ID 13 (Windows S5 PnP/Service stall).
#>

$ErrorActionPreference = 'SilentlyContinue'
Write-Host "=== NP05J Restart Hang & Fan-On Diagnostic ===" -ForegroundColor Cyan

# 1. Check installed NP05J driver versions & states
Write-Host "`n[1] Installed NP05J & Qualcomm Power/Thermal Drivers:" -ForegroundColor Yellow
$drvNames = @("qcpep8750", "Np05jUnifiedThermalGov", "Np05jThermalPerf", "Np05jChargeBypass", "Np05jStubPep", "Np05jButtonsHall", "Np05jRgbLed", "SynapticsTcmSpi", "qcshutdownsvc8480", "qcdx8480", "qcbattmngr8480")
Get-WmiObject Win32_SystemDriver | Where-Object { $drvNames -contains $_.Name } |
    Select-Object Name, State, StartMode, PathName | Format-Table -AutoSize

Write-Host "[1b] Driver INF Versions (PnPUtil / CIM):" -ForegroundColor Yellow
Get-CimInstance Win32_PnPSignedDriver | Where-Object {
    $_.DeviceName -match "NP05J|Thermal|Charge|PEP|Buttons|Synaptics|Shutdown|Qualcomm" -or
    $_.InfName -match "qcpep8750|np05j|qcshutdown|qcbatt|qcdx"
} | Select-Object DeviceName, DriverVersion, DriverDate, InfName, IsSigned | Format-Table -AutoSize

# 2. Check Fast Startup & CrashControl settings
Write-Host "[2] Power / CrashControl Settings:" -ForegroundColor Yellow
$pwr = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power"
$crash = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl"
$ctrl = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control"
Write-Host ("  HiberbootEnabled         = {0} (must be 0)" -f $pwr.HiberbootEnabled)
Write-Host ("  WaitToKillServiceTimeout = {0}" -f $ctrl.WaitToKillServiceTimeout)
Write-Host ("  CrashDumpEnabled         = {0} (3=Minidump)" -f $crash.CrashDumpEnabled)
Write-Host ("  DisplayParameters        = {0}" -f $crash.DisplayParameters)

# 3. Check Minidumps (especially BugCheck 0x9F DRIVER_POWER_STATE_FAILURE)
Write-Host "`n[3] Recent Minidumps (C:\Windows\Minidump):" -ForegroundColor Yellow
$dumps = Get-ChildItem "C:\Windows\Minidump\*.dmp" | Sort-Object LastWriteTime -Descending | Select-Object -First 5
if ($dumps) {
    $dumps | Select-Object Name, Length, LastWriteTime | Format-Table -AutoSize
} else {
    Write-Host "  (No minidump files found)"
}

# 4. Event Log Timeline for last shutdown/restart cycles
Write-Host "`n[4] Last 5 Kernel-General / Kernel-Power / BugCheck / SCM Shutdown Events:" -ForegroundColor Yellow
$events = @()
$events += Get-WinEvent -FilterHashtable @{ LogName='System'; Id=@(12,13,41,42,109,1001,6008,7022,7043) } -MaxEvents 40
$events | Sort-Object TimeCreated -Descending | Select-Object -First 25 | ForEach-Object {
    $msg = ($_.Message -replace '\s+', ' ')
    if ($msg.Length -gt 120) { $msg = $msg.Substring(0, 120) + "..." }
    [PSCustomObject]@{
        Time     = $_.TimeCreated.ToString("yyyy-MM-dd HH:mm:ss")
        Provider = $_.ProviderName
        Id       = $_.Id
        Message  = $msg
    }
} | Format-Table -AutoSize

# 5. Slow Shutdown Drivers / Services (Diagnostics-Performance Operational)
Write-Host "`n[5] Diagnostics-Performance Shutdown Blockers (Event ID 200-299):" -ForegroundColor Yellow
$perf = Get-WinEvent -FilterHashtable @{ LogName='Microsoft-Windows-Diagnostics-Performance/Operational'; Id=200..299 } -MaxEvents 15
if ($perf) {
    $perf | Select-Object TimeCreated, Id, @{N='Msg';E={($_.Message -replace '\s+',' ').Substring(0, [Math]::Min(110, ($_.Message -replace '\s+',' ').Length))}} | Format-Table -AutoSize
} else {
    Write-Host "  (No Diagnostics-Performance shutdown degradation events logged)"
}

# 6. Automated Verdict
Write-Host "`n[6] Verdict:" -ForegroundColor Cyan
$last13 = ($events | Where-Object { $_.Id -eq 13 } | Select-Object -First 1)
$last41 = ($events | Where-Object { $_.Id -eq 41 } | Select-Object -First 1)
if ($last13 -and $last41 -and $last13.TimeCreated -lt $last41.TimeCreated) {
    Write-Host "  OBSERVED: Kernel-General Event ID 13 WAS logged before forced reboot (Event ID 41)!" -ForegroundColor Green
    Write-Host "  -> Windows completed Phase-1 & PnP teardown cleanly and called HalReturnToFirmware(EfiResetWarm)."
    Write-Host "  -> The actual reset hang is in MU UEFI ResetSystemRuntimeDxe.efi (PSCI_SYSTEM_RESET2 0xC4000012)."
    Write-Host "  -> Boot/flash boot-np05j-s5-opt-v19.img (fixes ArmPsciResetSystemLib EfiResetWarm -> SMC 0x84000009) AND install qcpep8750 v6.0 / Np05jUnifiedThermalGov v6.0 / Np05jChargeBypass v3.0 so fan stops immediately at Phase 1."
} elseif ($last41) {
    Write-Host "  OBSERVED: Forced reboot (Event ID 41) WITHOUT a preceding Event ID 13!" -ForegroundColor Yellow
    Write-Host "  -> Shutdown hung inside Windows Phase-1 Services or S5 PnP D0Exit (before HalReturnToFirmware)."
    Write-Host "  -> Install qcpep8750 v6.0 / Np05jUnifiedThermalGov v6.0 / Np05jChargeBypass v3.0, run Apply_NP05J_Restart_Fix.ps1, and inspect Minidumps for BugCheck 0x9F."
} else {
    Write-Host "  Insufficient Kernel-Power 41/Event 13 history. Trigger one Restart test after running Apply_NP05J_Restart_Fix.ps1 and re-run this script."
}
