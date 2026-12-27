# Read-only snapshot, run as Administrator before and after a sleep/wake cycle.
# Do not poll during sleep. An open handle or poll timer could affect residency.
[CmdletBinding()]
param([switch]$SleepStudy, [switch]$Qcpep8750, [switch]$V31)
$ErrorActionPreference = 'Stop'
if (-not ('Np05jOledSnapshotV3' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class Np05jOledSnapshotV3 {
    [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
    static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr sa,
                                             uint mode, uint attr, IntPtr template);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool DeviceIoControl(SafeFileHandle handle, uint ioctl, IntPtr input,
            uint inSize, [Out] byte[] output, uint outSize, out uint count, IntPtr overlap);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern uint GetSystemFirmwareTable(uint provider, uint id, [Out] byte[] bytes, uint size);
    public static uint FadtFlags() {
        // 'ACPI' provider, little-endian FACP table signature.
        byte[] table = new byte[4096];
        uint count = GetSystemFirmwareTable(0x41435049, 0x50434146, table, (uint)table.Length);
        if (count < 116 || count > table.Length || BitConverter.ToUInt32(table,0) != 0x50434146 ||
            BitConverter.ToUInt32(table,4) != count) throw new InvalidOperationException("Invalid FACP");
        int sum = 0;
        for (int i = 0; i < count; ++i) sum += table[i];
        if ((sum & 255) != 0) throw new InvalidOperationException("FACP checksum");
        return BitConverter.ToUInt32(table,112);
    }
    static uint[] Read(uint ioctl, int size, uint version) {
        using (var h = CreateFile(@"\\.\QCOM_PEPDriver",0x80000000,3,IntPtr.Zero,3,0,IntPtr.Zero)) {
            if (h.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
            byte[] raw = new byte[size];
            uint count;
            if (!DeviceIoControl(h,ioctl,IntPtr.Zero,0,raw,(uint)size,out count,IntPtr.Zero))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            if (count != size || BitConverter.ToUInt32(raw,0) != version || BitConverter.ToUInt32(raw,4) != count)
                throw new InvalidOperationException("Wrong standby statistics version");
            uint[] words = new uint[size / 4];
            Buffer.BlockCopy(raw,0,words,0,size);
            return words;
        }
    }
    public static uint[] Coord() { return Read(0x002261d8, 96, 1); }
    public static ulong Pair(uint[] words, int index) {
        return words[index] | ((ulong)words[index + 1] << 32);
    }
    public static uint[] Oled() { return Read(0x002261d4, 60, 1); }
    public static uint[] Native() { return Read(0x002221cc, 96, 1); }
    public static uint[] Ppm() { return Read(0x002221c4, 128, 2); }
}
'@
}
$flags = [Np05jOledSnapshotV3]::FadtFlags()
"FACP=0x{0:X8} LowPowerS0Idle={1}" -f $flags, [bool]($flags -band 0x200000)
powercfg.exe /a
powercfg.exe /requests
$devices = Get-CimInstance Win32_PnPSignedDriver | Where-Object {
    $_.DeviceID -match '^ACPI\\(QCOM0F17|QCOM0F36|NUBI0505|NUBI0506)\\'
}
$devices | Format-Table -Property @('DeviceID','DriverVersion','InfName') -AutoSize
if ($SleepStudy) {
    $report = Join-Path $env:TEMP ("np05j-sleep-{0:yyyyMMdd-HHmmss}.html" -f (Get-Date))
    powercfg.exe /sleepstudy /output $report
    if ($LASTEXITCODE -ne 0) { Write-Warning 'SleepStudy unavailable' }
}
$owners = @(Get-CimInstance Win32_SystemDriver | Where-Object {
    $_.Name -in @('Np05jStubPep','qcpep8750','qcpep8480','qcppx8480') -and $_.State -eq 'Running'
})
$native = [bool]($flags -band 0x200000)
if (($Qcpep8750 -or $V31) -and -not $native) { throw 'The qcpep8750 lab profile requires Low Power S0 Idle.' }
$expected = if ($native) { 'qcpep8750' } else { 'Np05jStubPep' }
if ($owners.Count -ne 1 -or $owners[0].Name -ne $expected) {
    throw "Expected $expected as the only running PEP. No driver settings were changed."
}
if ($native) {
    $bound = @($devices | Where-Object { $_.DeviceID -match '^ACPI\\QCOM0F17\\' })
    if ($bound.Count -ne 1 -or $bound[0].DriverVersion -notin @('6.0.6.0','6.1.0.0','6.1.1.0')) {
        throw 'Expected a single qcpep8750 6.0.6.0 or 6.1.x lab binding on ACPI QCOM0F17.'
    }
    $coord = $bound[0].DriverVersion -in @('6.1.0.0','6.1.1.0')
    if ($V31 -and -not $coord) { throw 'Expected qcpep8750 6.1.x.' }
    $n = [Np05jOledSnapshotV3]::Native()
    $p = [Np05jOledSnapshotV3]::Ppm()
    [pscustomobject]@{
        Owner=$expected; PoFxStatus=('0x{0:X8}' -f $p[2]); ScmiReady=$p[4]
        CpuMask=('0x{0:X2}' -f $p[7]); AdvertisedIdleStates=$p[8]; RailDryRun=$n[2]
        IdleExecutions=$p[19]; CoordinatedTableQueried=[bool]($p[24] -band 0x20000000)
        # A handled PoFx request does not imply that the OS accepted the state.
        CoordinatedTableHandled=[bool]($p[26] -band 0x20000000)
        DependenciesHandled=[bool]($p[26] -band 0x40000000)
        ProcessorStateNameQueried=[bool]($p[24] -band 0x10000000)
        IdleExecuteSeen=[bool]($p[24] -band 0x20)
        CoordinatedIdle=$n[3]; AossQmp=$n[4]; NoPark=$n[5]; CmdDbValid=$n[6]
        RpmhSubmits=$n[8]; RailsOff=$n[13]; XpuBlocked=$n[20]; QmpTx=$n[21]
    }
    if ($n[2] -ne 1 -or $n[3] -ne [int]$coord -or $n[4] -or $n[5] -ne 1 -or $n[8] -or $n[13] -or $n[21]) {
        throw 'Unexpected native PEP configuration or hardware writes in the lab profile.'
    }
    if ($coord) {
        if (($p[26] -band 0x60000000) -ne 0x60000000 -or -not ($p[24] -band 0x20) -or -not $p[19]) {
            Write-Warning 'Check Kernel-Processor-Power Event 55. A mapped CXSD counter alone does not establish coordinated idle.'
        }
        $s = [Np05jOledSnapshotV3]::Coord()
        $events = [Np05jOledSnapshotV3]::Pair($s,14)
        [pscustomobject]@{
            BootTime=(Get-CimInstance Win32_OperatingSystem).LastBootUpTime
            Requested=$s[2]; Mapped=$s[3]; Ready=$s[4]; Accepted=('0x{0:X2}' -f $s[5])
            ClockHz=$s[6]; CxsdOffset=('0x{0:X}' -f $s[7])
            Attempts=[Np05jOledSnapshotV3]::Pair($s,8)
            Empty=[Np05jOledSnapshotV3]::Pair($s,10)
            Rejected=[Np05jOledSnapshotV3]::Pair($s,12)
            CxsdTransitions=$events; CxsdTicks=[Np05jOledSnapshotV3]::Pair($s,16)
            Cxsd100ns=[Np05jOledSnapshotV3]::Pair($s,18)
            Vetoes=$s[20]; Contention=$s[21]; LastCount=$s[22]; Shutdown=$s[23]
        }
        if ($s[2] -ne 1 -or $s[3] -ne 1 -or $s[4] -ne 1 -or $s[5] -ne 255 -or
            $s[6] -ne 19200000 -or $s[7] -notin @(0x48,0x68,0x88) -or $s[23]) {
            Write-Warning 'Coordinated idle is unavailable. Check PEP0 resources, clock, subscriptions and CPUs.'
        }
        if (-not $events) { Write-Warning 'No confirmed CXSD in coordinated idle since boot.' }
    }
    if ($p[2] -or $p[4] -ne 1 -or $p[7] -ne 255 -or $p[8] -ne 1) {
        Write-Warning 'Check PoFx registration, SCMI, CPU acceptance and WFI before interpreting counters.'
    }
}
$v = [Np05jOledSnapshotV3]::Oled()
if ($v[2] -ne 3) { Write-Warning 'Incomplete ACPI or console subscription' }
[pscustomobject]@{
    Subscriptions=$v[2]; LastEvent=('0x{0:X}' -f $v[3])
    ConsoleOff=$v[4]; AllDisplaysOff=$v[5]; SleepPhase=$v[6]; WakeIntent=$v[7]
    OffCount=$v[8]; OnCount=$v[9]; SleepEntryCount=$v[10]; SleepExitCount=$v[11]
    WakeIntentCount=$v[12]; RequestedCap=$v[13]; AppliedCap=$v[14]
}
