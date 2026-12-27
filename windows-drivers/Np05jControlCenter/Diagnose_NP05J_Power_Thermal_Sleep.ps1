<#
.SYNOPSIS
    Live Diagnostics for NP05J Thermal, Battery, GPU/CPU PEP, Sleep (S0ix) & Wake Pipeline.
.DESCRIPTION
    Queries \\.\QCOM_PEPDriver (0x870/0x871/0x872), \\.\Np05jButtonsHall (0x830/0x833),
    \\.\Np05jThermalPerf (0x801/0x804), Windows power/sleep registry invariants, and recent Event Logs.
.PARAMETER FullReports
    Also generates C:\Windows\Temp\np05j_sleepstudy.html and np05j_batteryreport.html via powercfg.exe.
#>
[CmdletBinding()]
param(
    [switch]$FullReports
)

$ErrorActionPreference = "Continue"

$csharp = @'
using System;
using System.Runtime.InteropServices;

public static class Np05jDiagIoctl {
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern IntPtr CreateFile(
        string lpFileName, uint dwDesiredAccess, uint dwShareMode,
        IntPtr lpSecurityAttributes, uint dwCreationDisposition,
        uint dwFlagsAndAttributes, IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool DeviceIoControl(
        IntPtr hDevice, uint dwIoControlCode,
        IntPtr lpInBuffer, uint nInBufferSize,
        byte[] lpOutBuffer, uint nOutBufferSize,
        out uint lpBytesReturned, IntPtr lpOverlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool CloseHandle(IntPtr hObject);

    public static byte[] Query(string devPath, uint ioctl, int outBytes, out int err) {
        err = 0;
        IntPtr h = CreateFile(devPath, 0xC0000000u, 3u, IntPtr.Zero, 3u, 0x80u, IntPtr.Zero);
        if (h == new IntPtr(-1)) {
            h = CreateFile(devPath, 0x80000000u, 3u, IntPtr.Zero, 3u, 0x80u, IntPtr.Zero);
        }
        if (h == new IntPtr(-1)) {
            err = Marshal.GetLastWin32Error();
            return null;
        }
        try {
            byte[] buf = new byte[outBytes];
            uint ret = 0;
            if (!DeviceIoControl(h, ioctl, IntPtr.Zero, 0u, buf, (uint)outBytes, out ret, IntPtr.Zero)) {
                err = Marshal.GetLastWin32Error();
                return null;
            }
            byte[] trimmed = new byte[ret];
            Array.Copy(buf, trimmed, (int)ret);
            return trimmed;
        } finally {
            CloseHandle(h);
        }
    }
}
'@
Add-Type -TypeDefinition $csharp -Language CSharp

function Read-U32([byte[]]$b, [int]$off) { return [BitConverter]::ToUInt32($b, $off) }
function Read-I32([byte[]]$b, [int]$off) { return [BitConverter]::ToInt32($b, $off) }

Write-Host "================ NP05J LIVE POWER / THERMAL / SLEEP DIAGNOSTICS ================"

# 1. Np05jStubPep Stats
$err = 0
$pepPpm = [Np05jDiagIoctl]::Query("\\.\QCOM_PEPDriver", 0x002221C4u, 128, [ref]$err)
if ($pepPpm -and $pepPpm.Length -ge 96) {
    Write-Host ("[PEP PPM ] ScmiReady={0} Cpus=0x{1:X2} IdleStates={2} Dom0={3}MHz({4}..{5}) Dom1={6}MHz({7}..{8}) IdleExec={9} PerfSet={10}" -f
        (Read-U32 $pepPpm 16), (Read-U32 $pepPpm 28), (Read-U32 $pepPpm 32),
        (Read-U32 $pepPpm 48), (Read-U32 $pepPpm 40), (Read-U32 $pepPpm 44),
        (Read-U32 $pepPpm 64), (Read-U32 $pepPpm 56), (Read-U32 $pepPpm 60),
        (Read-U32 $pepPpm 76), (Read-U32 $pepPpm 72))
} else {
    Write-Host "[PEP PPM ] Unavailable (Win32 err=$err; requires Admin)"
}

$pepGpu = [Np05jDiagIoctl]::Query("\\.\QCOM_PEPDriver", 0x002221C0u, 80, [ref]$err)
if ($pepGpu -and $pepGpu.Length -ge 48) {
    Write-Host ("[PEP GPU ] PepMode={0} Gpu0Reg={1} Comp1F={2} F0->F1={3} F1->F0={4} ClkGate={5} CxCollapse={6} LiveGX=0x{7:X8}" -f
        (Read-U32 $pepGpu 8), (Read-U32 $pepGpu 12), (Read-U32 $pepGpu 20),
        (Read-U32 $pepGpu 32), (Read-U32 $pepGpu 36), (Read-U32 $pepGpu 40),
        (Read-U32 $pepGpu 48), $(if ($pepGpu.Length -ge 72) { Read-U32 $pepGpu 68 } else { 0 }))
}

$pepSb = [Np05jDiagIoctl]::Query("\\.\QCOM_PEPDriver", 0x002221C8u, 72, [ref]$err)
if ($pepSb -and $pepSb.Length -ge 72) {
    Write-Host ("[PEP S0ix] StandbyActive={0} Enter={1} Exit={2} | PSCI_C4 en={3} autoOff={4} ok={5} fail={6} err={7} | DDR={8}MHz SHUB={9}MHz AMC={10}" -f
        (Read-U32 $pepSb 8), (Read-U32 $pepSb 12), (Read-U32 $pepSb 16),
        (Read-U32 $pepSb 20), (Read-U32 $pepSb 24), (Read-U32 $pepSb 28), (Read-U32 $pepSb 32), (Read-I32 $pepSb 36),
        (Read-U32 $pepSb 56), (Read-U32 $pepSb 60), (Read-U32 $pepSb 64))
} else {
    Write-Host "[PEP S0ix] IOCTL 0x872 unavailable (upgrade to qcpep8750 v6.0+ / Np05jStubPep v5.1.0+ for S0ix/C4 counters)"
}

$pepNat = [Np05jDiagIoctl]::Query("\\.\QCOM_PEPDriver", 0x002221CCu, 96, [ref]$err)
if ($pepNat -and $pepNat.Length -ge 96) {
    Write-Host ("[PEP v6.0] DryRun={0} S0ix={1} QMP={2} NoPark={3} | CmdDB={4}(VRM={5}) | AMC={6} Slp={7} Wk={8} TO={9} | Sweep=0x{10:X}/Off=0x{11:X}/Blk={12} | DPM={13}(CD={14}) | AOSD={15} CXSD={16} DDR={17} | XPU_Blk={18}" -f
        (Read-U32 $pepNat 8), (Read-U32 $pepNat 12), (Read-U32 $pepNat 16), (Read-U32 $pepNat 20),
        (Read-U32 $pepNat 24), (Read-U32 $pepNat 28),
        (Read-U32 $pepNat 32), (Read-U32 $pepNat 36), (Read-U32 $pepNat 40), (Read-U32 $pepNat 44),
        (Read-U32 $pepNat 48), (Read-U32 $pepNat 52), (Read-U32 $pepNat 56),
        (Read-U32 $pepNat 60), (Read-U32 $pepNat 64),
        (Read-U32 $pepNat 68), (Read-U32 $pepNat 72), (Read-U32 $pepNat 76), (Read-U32 $pepNat 80))
} else {
    Write-Host "[PEP v6.0] IOCTL 0x873 unavailable (upgrade to qcpep8750 v6.0+ for native core counters)"
}

# 2. Np05jUnifiedThermalGov / Np05jThermalPerf Stats
$thermPath = "\\.\Np05jUnifiedThermalGov"
$thrmTel = [Np05jDiagIoctl]::Query($thermPath, 0x00222004u, 48, [ref]$err)
if (-not $thrmTel) {
    $thermPath = "\\.\Np05jThermalPerf"
    $thrmTel = [Np05jDiagIoctl]::Query($thermPath, 0x00222004u, 48, [ref]$err)
}
if ($thrmTel -and $thrmTel.Length -ge 44) {
    Write-Host ("[THERMAL ] MaxDie={0:F1}C Fan={1} RPM ({2}% PWM, Mode={3}, Lvl={4}) Profile={5} SPMI={6}" -f
        ((Read-I32 $thrmTel 0) / 10.0), (Read-U32 $thrmTel 4), (Read-U32 $thrmTel 8),
        (Read-U32 $thrmTel 24), (Read-U32 $thrmTel 28), (Read-U32 $thrmTel 32), (Read-U32 $thrmTel 36))
} else {
    Write-Host "[THERMAL ] Unavailable (Win32 err=$err)"
}
$thrmZn = [Np05jDiagIoctl]::Query($thermPath, 0x00222010u, 44, [ref]$err)
if ($thrmZn -and $thrmZn.Length -ge 44) {
    Write-Host ("[ZONES   ] Perf={0:F1}C Prime={1:F1}C GPU={2:F1}C Sys={3:F1}C | DispOff={4} StallKicks={5} Caps={6}%/{7}%" -f
        ((Read-I32 $thrmZn 0) / 10.0), ((Read-I32 $thrmZn 4) / 10.0),
        ((Read-I32 $thrmZn 8) / 10.0), ((Read-I32 $thrmZn 12) / 10.0),
        (Read-U32 $thrmZn 20), (Read-U32 $thrmZn 24), (Read-U32 $thrmZn 28), (Read-U32 $thrmZn 32))
}
$thrmUnif = [Np05jDiagIoctl]::Query($thermPath, 0x0022201Cu, 64, [ref]$err)
if ($thrmUnif -and $thrmUnif.Length -ge 64) {
    Write-Host ("[UNIF THM] Skin={0:F1}C Batt={1:F1}C Fused={2:F1}C Slope={3:F1}C Outliers={4} | LDOM7=0x{5:X8} | Fan={6}%->{7}% Kick={8} | ChgByp={9} | Cap={10}%/{11}% Flr={12}%/{13}%" -f
        ((Read-I32 $thrmUnif 8) / 10.0), ((Read-I32 $thrmUnif 12) / 10.0),
        ((Read-I32 $thrmUnif 16) / 10.0), ((Read-I32 $thrmUnif 20) / 10.0),
        (Read-U32 $thrmUnif 24), (Read-U32 $thrmUnif 28),
        (Read-U32 $thrmUnif 32), (Read-U32 $thrmUnif 36), (Read-U32 $thrmUnif 40),
        (Read-U32 $thrmUnif 44),
        (Read-U32 $thrmUnif 48), (Read-U32 $thrmUnif 52), (Read-U32 $thrmUnif 56), (Read-U32 $thrmUnif 60))
}

# 3. Np05jButtonsHall Wake Stats
$btnDiag = [Np05jDiagIoctl]::Query("\\.\Np05jButtonsHall", 0x002220CCu, 44, [ref]$err)
if ($btnDiag -and $btnDiag.Length -ge 44) {
    Write-Host ("[WAKE/BTN] DispState={0} InD0={1} EscEn={2} Pending={3} | WakeTry={4} Stg1Ok={5} Stg2Esc={6} HallWake={7} SleepReq={8}" -f
        (Read-I32 $btnDiag 8), (Read-I32 $btnDiag 12), (Read-U32 $btnDiag 16), (Read-U32 $btnDiag 20),
        (Read-I32 $btnDiag 24), (Read-I32 $btnDiag 28), (Read-I32 $btnDiag 32), (Read-I32 $btnDiag 36), (Read-I32 $btnDiag 40))
} else {
    Write-Host "[WAKE/BTN] IOCTL 0x833 unavailable (upgrade to Np05jButtonsHall v2.10.0+)"
}

# 4. Invariant Safety Checks
Write-Host "`n--- Safety & Sleep/Wake Invariants ---"
$hiberboot = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power" -Name HiberbootEnabled -ErrorAction SilentlyContinue).HiberbootEnabled
Write-Host ("HiberbootEnabled = {0} {1}" -f $hiberboot, $(if ($hiberboot -eq 0) { "[OK]" } else { "[WARN: should be 0]" }))

$pwrProps = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Power" -ErrorAction SilentlyContinue
$aoacVal = $pwrProps.PlatformAoAcOverride
$csVal   = $pwrProps.CsEnabled
Write-Host ("S0ix Overrides   = CsEnabled={0}, PlatformAoAcOverride={1} {2}" -f $csVal, $aoacVal, $(if ($null -eq $aoacVal -and $null -eq $csVal) { "[OK - Native S0ix Enabled]" } else { "[FAIL - Remove CsEnabled/PlatformAoAcOverride and Reboot!]" }))

$pbOut = (& powercfg.exe /query SCHEME_CURRENT 4f971e89-eebd-4455-a8de-9e59040e7347 7648efa3-dd9c-4e3e-b566-50f929386280) -join "`n"
Write-Host ("PBUTTONACTION    = " + ($(if ($pbOut -match "0x00000001") { "1 (Sleep) [OK]" } else { "NOT 1 [Run Apply_NP05J_Power_Thermal_SleepWake.ps1!]" })))

$dmSvc = Get-Service Np05jHwDaemon -ErrorAction SilentlyContinue
$dmDel = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\Np05jHwDaemon" -Name DelayedAutostart -ErrorAction SilentlyContinue).DelayedAutostart
$longMs = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\Np05jButtonsHall\Parameters" -Name PowerLongPressMs -ErrorAction SilentlyContinue).PowerLongPressMs
Write-Host ("Np05jHwDaemon    = {0} (DelayedAutostart={1}) | PowerLongPressMs={2} ms" -f $(if ($dmSvc) { $dmSvc.Status } else { "Missing" }), $dmDel, $(if ($null -ne $longMs) { $longMs } else { "1500(default)" }))

$qOut = (& powercfg.exe /query SCHEME_CURRENT 54533251-82be-4824-96c1-47b60b740d00 0cc5b647-c1df-4637-891a-dec35c318583) -join "`n"
Write-Host ("CPMINCORES (Current Scheme): " + ($(if ($qOut -match "0x00000064") { "100% [OK - Gunyah Safe]" } else { "NOT 100% [RISK OF vgic_list_irq!]" })))

$intOut = (& powercfg.exe /query SCHEME_CURRENT 48672f38-7a9a-4bb2-8bf8-3d85be19de4e 2bfc24f9-5ea2-4801-8213-3dbae01aa39d) -join "`n"
Write-Host ("INTSTEERMODE (Current Scheme): " + ($(if ($intOut -match "0x00000004") { "4 (Locked) [OK - Gunyah Safe]" } else { "NOT 4 [RISK OF HalpInterruptRebalance!]" })))

Write-Host "`n--- Available Sleep States (powercfg /a) ---"
& powercfg.exe /a

Write-Host "`n--- Power Requests (Wake Locks) ---"
& powercfg.exe /requests

Write-Host "`n--- Recent Modern Standby (506/507) & Fault Events (Last 24h) ---"
$since = (Get-Date).AddHours(-24)
Get-WinEvent -FilterHashtable @{ LogName = "System"; ProviderName = @("Microsoft-Windows-Kernel-Power", "Display"); ID = @(41, 42, 506, 507, 4101); StartTime = $since } -MaxEvents 12 -ErrorAction SilentlyContinue |
    Select-Object TimeCreated, ProviderName, Id, LevelDisplayName, @{Name="Msg"; Expression={ ($_.Message -split "`n")[0] }} |
    Format-Table -AutoSize

if ($FullReports) {
    $ssPath = "C:\Windows\Temp\np05j_sleepstudy.html"
    $brPath = "C:\Windows\Temp\np05j_batteryreport.html"
    & powercfg.exe /sleepstudy /output $ssPath
    & powercfg.exe /batteryreport /output $brPath
    Write-Host "[REPORTS] Generated $ssPath and $brPath"
}
