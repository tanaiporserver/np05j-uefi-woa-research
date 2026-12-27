<#
.SYNOPSIS
    REDMAGIC Astra (NP05J) Control Center for Windows 11 ARM64
    Direct hardware control for Active Cooling Fan, AW22xxx RGB + Fan LED,
    Dual AW86938 X-Axis Haptics, EPSS CPU Profiles, Game Space Switch & Hall Sensors.
#>
param(
    [switch]$Status,
    [switch]$FanAuto,
    [int]$FanLevel = -1,
    [int]$FanDuty = -1,
    [ValidateSet("", "eco", "balanced", "rise", "diablo")]
    [string]$Perf = "",
    [ValidateSet("", "off", "solid", "breathing", "rainbow", "gaming", "cyber")]
    [string]$RgbMode = "",
    [string]$RgbHex = "",
    [int]$RgbBrightness = -1,
    [ValidateSet("", "left", "right", "both", "double")]
    [string]$Haptic = "",
    [int]$TouchGameMode = -1,
    [ValidateSet(0, 180, 240)]
    [int]$TouchRate = 0,
    [int]$DisplayBrightness = -1,
    [ValidateSet("", "on", "off")]
    [string]$DisplayHbm = "",
    [ValidateSet(0, 60, 90, 120, 144, 165)]
    [int]$DisplayHz = 0,
    [ValidateSet("", "on", "off")]
    [string]$DisplayArr = "",
    [ValidateSet("", "on", "off")]
    [string]$DisplayDcDim = "",
    [ValidateSet("", "on", "off")]
    [string]$ChargeBypass = "",
    [int]$ChargeLimit = -1,
    [ValidateSet("", "on", "off")]
    [string]$Haptic4D = "",
    [ValidateSet("", "music", "game", "voice")]
    [string]$AudioProfile = "",
    [ValidateSet(-1, 0, 1, 2)]
    [int]$Phase7AppsProbe = -1,
    [ValidateSet(-1, 0, 1)]
    [int]$Phase7C4Retention = -1,
    [ValidateSet(-1, 0, 1)]
    [int]$Phase7DynamicDdr = -1
)

$ErrorActionPreference = "SilentlyContinue"

Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

public static class Np05jNative {
    public const uint GENERIC_READ = 0x80000000;
    public const uint GENERIC_WRITE = 0x40000000;
    public const uint FILE_SHARE_READ = 1;
    public const uint FILE_SHARE_WRITE = 2;
    public const uint OPEN_EXISTING = 3;

    // CTL_CODE(0x22, fn, 0, 0) = (0x22 << 16) | (fn << 2)
    public const uint IOCTL_GET_TELEMETRY    = 0x00222004; // 0x801
    public const uint IOCTL_SET_FAN_CTRL     = 0x00222008; // 0x802
    public const uint IOCTL_SET_PERF_PROFILE = 0x0022200C; // 0x803
    public const uint IOCTL_GET_ADAPTIVE     = 0x00222014; // 0x805
    public const uint IOCTL_RGB_SET_STATE    = 0x00222040; // 0x810
    public const uint IOCTL_RGB_GET_STATE    = 0x00222044; // 0x811
    public const uint IOCTL_HAPTIC_PLAY      = 0x00222080; // 0x820
    public const uint IOCTL_HAPTIC_STOP      = 0x00222084; // 0x821
    public const uint IOCTL_HAPTIC_STATUS    = 0x00222088; // 0x822
    public const uint IOCTL_GET_BTN_STATE    = 0x002220C0; // 0x830

    // Patched qcpmicglink8480.sys (ADSP ChargerPD) \DosDevices\Global\QCOMBATTMGR IOCTLs
    public const uint IOCTL_BATT_GET_TAG     = 0x80092004;
    public const uint IOCTL_BATT_GET_STATUS  = 0x80092008;
    public const uint IOCTL_BATT_QUERY_INFO  = 0x8009200C;

    [StructLayout(LayoutKind.Sequential)]
    public struct BattTelemetry {
        public uint Available;
        public uint Tag;
        public uint PowerState;
        public uint CapacityMwh;
        public uint VoltageMv;
        public int  RateMw;
        public uint DesignCapMwh;
        public uint FullCapMwh;
        public uint TempDeciK;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct ThermalTelemetry {
        public int  MaxDieTempDeciC;
        public uint FanRpm;
        public uint TargetFanDutyPct;
        public uint Epss0;
        public uint Epss1;
        public uint Epss2;
        public uint FanMode;
        public uint FanLevel;
        public uint PerfProfile;
        public uint SpmiReady;
        public uint PmicKeyMask;
        public uint Reserved;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct AdaptiveStatus {
        public int  FusedTempDeciC;
        public int  TempSlopeDeciC;
        public uint TargetRawDutyPct;
        public uint AppliedDutyPct;
        public uint FastChargeCoolActive;
        public uint DisplayCoolActive;
        public uint BattAvailable;
        public uint BattPercent;
        public uint BattPowerState;
        public uint BattCapacityMwh;
        public uint BattFullCapMwh;
        public uint BattVoltageMv;
        public int  BattRateMw;
        public int  BattTempDeciC;
        public uint BattNotifyCount;
        public int  BattLastNotifyStatus;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FanCtrlReq {
        public uint Mode;
        public uint Value;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct PerfProfileReq {
        public uint Profile;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct RgbState {
        public uint Mode;
        public byte R;
        public byte G;
        public byte B;
        public byte Brightness;
        public byte FanLedEnable;
        public byte FanR;
        public byte FanG;
        public byte FanB;
        public byte Speed;
        public byte Imax;
        public byte Res0;
        public byte Res1;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct RgbStatus {
        public uint     ChipDetected;
        public byte     ChipId;
        public byte     DynamicLightingActive;
        public byte     Res1;
        public byte     Res2;
        public ushort   TfaLeftRev;
        public ushort   TfaRightRev;
        public RgbState Current;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct HapticPlayReq {
        public uint TargetMask;
        public uint DurationMs;
        public uint Intensity;
        public uint Waveform;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct HapticStatus {
        public uint LeftDetected;
        public uint RightDetected;
        public byte LeftQual;
        public byte RightQual;
        public byte ActiveMask;
        public byte RamLoaded;
        public uint RamBytes;
        public uint F0TargetDhz;
        public uint VhfHapticsActive;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct ButtonsHallState {
        public uint GameSwitchOn;
        public uint Hall1Near;
        public uint Hall2Near;
        public uint PmicKeyMask;
        public uint RawGpio198;
        public uint RawGpio199;
        public uint RawGpio65;
        public uint RawGpio66;
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern IntPtr CreateFileW(
        string lpFileName, uint dwDesiredAccess, uint dwShareMode,
        IntPtr lpSecurityAttributes, uint dwCreationDisposition,
        uint dwFlagsAndAttributes, IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool DeviceIoControl(
        IntPtr hDevice, uint dwIoControlCode,
        IntPtr lpInBuffer, uint nInBufferSize,
        IntPtr lpOutBuffer, uint nOutBufferSize,
        out uint lpBytesReturned, IntPtr lpOverlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool CloseHandle(IntPtr hObject);

    public static bool CallIoctl<TIn, TOut>(string devPath, uint ioctl, ref TIn inVal, bool hasIn, out TOut outVal, bool hasOut)
        where TIn : struct where TOut : struct {
        outVal = default(TOut);
        IntPtr h = CreateFileW(devPath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
        if (h == IntPtr.Zero || h == new IntPtr(-1)) return false;
        IntPtr pIn = IntPtr.Zero, pOut = IntPtr.Zero;
        try {
            uint szIn = 0, szOut = 0, ret = 0;
            if (hasIn) {
                szIn = (uint)Marshal.SizeOf(typeof(TIn));
                pIn = Marshal.AllocHGlobal((int)szIn);
                Marshal.StructureToPtr(inVal, pIn, false);
            }
            if (hasOut) {
                szOut = (uint)Marshal.SizeOf(typeof(TOut));
                pOut = Marshal.AllocHGlobal((int)szOut);
            }
            bool ok = DeviceIoControl(h, ioctl, pIn, szIn, pOut, szOut, out ret, IntPtr.Zero);
            if (ok && hasOut) {
                outVal = (TOut)Marshal.PtrToStructure(pOut, typeof(TOut));
            }
            return ok;
        } finally {
            if (pIn != IntPtr.Zero) Marshal.FreeHGlobal(pIn);
            if (pOut != IntPtr.Zero) Marshal.FreeHGlobal(pOut);
            CloseHandle(h);
        }
    }

    public static BattTelemetry QueryQcomBattMgr() {
        BattTelemetry res = new BattTelemetry();
        IntPtr h = CreateFileW(@"\\.\QCOMBATTMGR", GENERIC_READ | GENERIC_WRITE,
                               FILE_SHARE_READ | FILE_SHARE_WRITE, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
        if (h == IntPtr.Zero || h == new IntPtr(-1)) {
            h = CreateFileW(@"\\.\Global\QCOMBATTMGR", GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
        }
        if (h == IntPtr.Zero || h == new IntPtr(-1)) return res;
        IntPtr pIn = Marshal.AllocHGlobal(16);
        IntPtr pOut = Marshal.AllocHGlobal(512);
        try {
            uint ret = 0;
            uint tag = 0;
            if (DeviceIoControl(h, IOCTL_BATT_GET_TAG, IntPtr.Zero, 0, pOut, 4, out ret, IntPtr.Zero) && ret >= 4) {
                tag = (uint)Marshal.ReadInt32(pOut, 0);
            }
            res.Tag = tag;

            // GET_STATUS (0x80092008): 20B out -> PowerState(0), Capacity(4), Voltage(8), Rate(12)
            Marshal.WriteInt32(pIn, 0, (int)tag);
            Marshal.WriteInt32(pIn, 4, 0);
            Marshal.WriteInt32(pIn, 8, 0);
            bool stOk = DeviceIoControl(h, IOCTL_BATT_GET_STATUS, pIn, 4, pOut, 20, out ret, IntPtr.Zero);
            if (!stOk) {
                stOk = DeviceIoControl(h, IOCTL_BATT_GET_STATUS, pIn, 12, pOut, 20, out ret, IntPtr.Zero);
            }
            if (stOk && ret >= 16) {
                res.Available   = 1;
                res.PowerState  = (uint)Marshal.ReadInt32(pOut, 0);
                res.CapacityMwh = (uint)Marshal.ReadInt32(pOut, 4);
                res.VoltageMv   = (uint)Marshal.ReadInt32(pOut, 8);
                res.RateMw      = Marshal.ReadInt32(pOut, 12);
            }

            // QUERY_INFO (0x8009200C): InfoLevel=0 (BatteryInformation) -> DesignCap(+12), FullCap(+16)
            Marshal.WriteInt32(pIn, 0, (int)tag);
            Marshal.WriteInt32(pIn, 4, 0);
            Marshal.WriteInt32(pIn, 8, 0);
            if (DeviceIoControl(h, IOCTL_BATT_QUERY_INFO, pIn, 12, pOut, 512, out ret, IntPtr.Zero) && ret >= 20) {
                res.DesignCapMwh = (uint)Marshal.ReadInt32(pOut, 12);
                res.FullCapMwh   = (uint)Marshal.ReadInt32(pOut, 16);
                res.Available    = 1;
            }

            // QUERY_INFO (0x8009200C): InfoLevel=4 (BatteryTemperature) -> Temp in 0.1 Kelvin
            Marshal.WriteInt32(pIn, 0, (int)tag);
            Marshal.WriteInt32(pIn, 4, 4);
            Marshal.WriteInt32(pIn, 8, 0);
            if (DeviceIoControl(h, IOCTL_BATT_QUERY_INFO, pIn, 12, pOut, 512, out ret, IntPtr.Zero) && ret >= 4) {
                res.TempDeciK = (uint)Marshal.ReadInt32(pOut, 0);
            }
        } finally {
            Marshal.FreeHGlobal(pIn);
            Marshal.FreeHGlobal(pOut);
            CloseHandle(h);
        }
        return res;
    }
}
"@

function Get-Np05jBattery {
    $bt = [Np05jNative]::QueryQcomBattMgr()
    if ($bt.Available -eq 1) { return $bt }
    return $null
}

function Get-Np05jThermal {
    $dummy = New-Object Np05jNative+FanCtrlReq
    $out = New-Object Np05jNative+ThermalTelemetry
    $ok = [Np05jNative]::CallIoctl("\\.\Np05jThermalPerf", [Np05jNative]::IOCTL_GET_TELEMETRY, [ref]$dummy, $false, [ref]$out, $true)
    if ($ok) { return $out } else { return $null }
}

function Get-Np05jAdaptive {
    $dummy = New-Object Np05jNative+FanCtrlReq
    $out = New-Object Np05jNative+AdaptiveStatus
    $ok = [Np05jNative]::CallIoctl("\\.\Np05jThermalPerf", [Np05jNative]::IOCTL_GET_ADAPTIVE, [ref]$dummy, $false, [ref]$out, $true)
    if ($ok) { return $out } else { return $null }
}

function Set-Np05jFan([uint32]$Mode, [uint32]$Value) {
    $req = New-Object Np05jNative+FanCtrlReq
    $req.Mode = $Mode; $req.Value = $Value
    $dummy = New-Object Np05jNative+FanCtrlReq
    return [Np05jNative]::CallIoctl("\\.\Np05jThermalPerf", [Np05jNative]::IOCTL_SET_FAN_CTRL, [ref]$req, $true, [ref]$dummy, $false)
}

function Set-Np05jPerf([uint32]$Profile) {
    $req = New-Object Np05jNative+PerfProfileReq
    $req.Profile = $Profile
    $dummy = New-Object Np05jNative+PerfProfileReq
    return [Np05jNative]::CallIoctl("\\.\Np05jThermalPerf", [Np05jNative]::IOCTL_SET_PERF_PROFILE, [ref]$req, $true, [ref]$dummy, $false)
}

function Get-Np05jRgb {
    $dummy = New-Object Np05jNative+RgbState
    $out = New-Object Np05jNative+RgbStatus
    $ok = [Np05jNative]::CallIoctl("\\.\Np05jRgbLed", [Np05jNative]::IOCTL_RGB_GET_STATE, [ref]$dummy, $false, [ref]$out, $true)
    if ($ok) { return $out } else { return $null }
}

function Set-Np05jRgb([Np05jNative+RgbState]$State) {
    $dummy = New-Object Np05jNative+RgbState
    return [Np05jNative]::CallIoctl("\\.\Np05jRgbLed", [Np05jNative]::IOCTL_RGB_SET_STATE, [ref]$State, $true, [ref]$dummy, $false)
}

function Invoke-Np05jHaptic([uint32]$TargetMask, [uint32]$DurationMs, [uint32]$Intensity, [uint32]$Waveform) {
    $req = New-Object Np05jNative+HapticPlayReq
    $req.TargetMask = $TargetMask; $req.DurationMs = $DurationMs
    $req.Intensity = $Intensity; $req.Waveform = $Waveform
    $dummy = New-Object Np05jNative+HapticPlayReq
    return [Np05jNative]::CallIoctl("\\.\Np05jHaptics", [Np05jNative]::IOCTL_HAPTIC_PLAY, [ref]$req, $true, [ref]$dummy, $false)
}

function Get-Np05jHapticStatus {
    $dummy = New-Object Np05jNative+HapticPlayReq
    $out = New-Object Np05jNative+HapticStatus
    $ok = [Np05jNative]::CallIoctl("\\.\Np05jHaptics", [Np05jNative]::IOCTL_HAPTIC_STATUS, [ref]$dummy, $false, [ref]$out, $true)
    if ($ok) { return $out } else { return $null }
}

function Get-Np05jButtons {
    $dummy = New-Object Np05jNative+FanCtrlReq
    $out = New-Object Np05jNative+ButtonsHallState
    $ok = [Np05jNative]::CallIoctl("\\.\Np05jButtonsHall", [Np05jNative]::IOCTL_GET_BTN_STATE, [ref]$dummy, $false, [ref]$out, $true)
    if ($ok) { return $out } else { return $null }
}

function Set-Np05jTouchTuning([int]$GameMode = -1, [int]$ReportRateHz = 0) {
    $tpKey = "HKLM:\SYSTEM\CurrentControlSet\Services\SynapticsTcmSpi\Parameters"
    if (-not (Test-Path $tpKey)) { return $false }
    try {
        $cur = Get-ItemProperty $tpKey -ErrorAction SilentlyContinue
        $gen = if ($null -ne $cur.ConfigGeneration) { ([uint32]$cur.ConfigGeneration) + 1 } else { 2 }
        if ($GameMode -ge 0) {
            $gm = if ($GameMode -ne 0) { 1 } else { 0 }
            Set-ItemProperty -Path $tpKey -Name "GameMode" -Type DWord -Value $gm
            if ($gm -eq 1) {
                Set-ItemProperty -Path $tpKey -Name "ReportRateMode"   -Type DWord -Value 2
                Set-ItemProperty -Path $tpKey -Name "SensibilityLevel" -Type DWord -Value 3
                Set-ItemProperty -Path $tpKey -Name "FollowHandLevel"  -Type DWord -Value 3
                Set-ItemProperty -Path $tpKey -Name "StabilityLevel"   -Type DWord -Value 2
            } else {
                Set-ItemProperty -Path $tpKey -Name "SensibilityLevel" -Type DWord -Value 2
                Set-ItemProperty -Path $tpKey -Name "FollowHandLevel"  -Type DWord -Value 2
                Set-ItemProperty -Path $tpKey -Name "StabilityLevel"   -Type DWord -Value 2
            }
        }
        if ($ReportRateHz -eq 180 -or $ReportRateHz -eq 240) {
            $rm = if ($ReportRateHz -eq 240) { 2 } else { 1 }
            Set-ItemProperty -Path $tpKey -Name "ReportRateMode" -Type DWord -Value $rm
        }
        Set-ItemProperty -Path $tpKey -Name "ConfigGeneration" -Type DWord -Value $gen
        return $true
    } catch { return $false }
}

function Find-Np05jCtl {
    $candidates = @(
        (Join-Path $PSScriptRoot "np05jctl.exe"),
        (Join-Path $PSScriptRoot "Np05jControlCenter\np05jctl.exe"),
        "C:\Program Files\NP05J\np05jctl.exe",
        "C:\Windows\System32\np05jctl.exe"
    )
    foreach ($c in $candidates) { if (Test-Path $c) { return $c } }
    return $null
}

function Invoke-Np05jCtl([string[]]$CtlArgs) {
    $exe = Find-Np05jCtl
    if ($exe) {
        & $exe @CtlArgs
        return ($LASTEXITCODE -eq 0)
    }
    return $false
}

function Set-Np05jRegDword([string]$Path, [string]$Name, [int]$Value) {
    try {
        if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
        Set-ItemProperty -Path $Path -Name $Name -Type DWord -Value $Value
        return $true
    } catch { return $false }
}

# --- CLI Mode ---
$cliUsed = $Status -or $FanAuto -or ($FanLevel -ge 0) -or ($FanDuty -ge 0) -or ($Perf -ne "") -or ($RgbMode -ne "") -or ($RgbHex -ne "") -or ($RgbBrightness -ge 0) -or ($Haptic -ne "") -or ($TouchGameMode -ge 0) -or ($TouchRate -gt 0) -or ($DisplayBrightness -ge 0) -or ($DisplayHbm -ne "") -or ($DisplayHz -gt 0) -or ($DisplayArr -ne "") -or ($DisplayDcDim -ne "") -or ($ChargeBypass -ne "") -or ($ChargeLimit -ge 0) -or ($Haptic4D -ne "") -or ($AudioProfile -ne "") -or ($Phase7AppsProbe -ge 0) -or ($Phase7C4Retention -ge 0) -or ($Phase7DynamicDdr -ge 0)
if ($cliUsed) {
    if ($FanAuto) { Write-Host "Fan -> Auto:" (Set-Np05jFan 0 0) }
    if ($FanLevel -ge 0) { Write-Host "Fan -> Level ${FanLevel}:" (Set-Np05jFan 1 $FanLevel) }
    if ($FanDuty -ge 0) { Write-Host "Fan -> Duty ${FanDuty}%:" (Set-Np05jFan 2 $FanDuty) }
    if ($Perf -ne "") {
        $pm = @{ eco=0; balanced=1; rise=2; diablo=3 }[$Perf]
        Write-Host "Perf Profile -> ${Perf}:" (Set-Np05jPerf $pm)
    }
    if ($TouchGameMode -ge 0 -or $TouchRate -gt 0) {
        $ok = Invoke-Np05jCtl @("touch", $(if($TouchGameMode -eq 1){"game"}elseif($TouchGameMode -eq 0){"normal"}else{"status"}))
        if (-not $ok) { $ok = Set-Np05jTouchTuning $TouchGameMode $TouchRate }
        elseif ($TouchRate -gt 0) { Invoke-Np05jCtl @("touch", "rate", "$TouchRate") | Out-Null }
        Write-Host ("Touch Tuning (GameMode={0}, Rate={1}Hz): {2}" -f $TouchGameMode, $TouchRate, $ok)
    }
    if ($DisplayBrightness -ge 0) { Write-Host "Display Brightness -> ${DisplayBrightness}%:" (Invoke-Np05jCtl @("display", "brightness", "$DisplayBrightness")) }
    if ($DisplayHbm -ne "")       { Write-Host "Display HBM -> ${DisplayHbm}:" (Invoke-Np05jCtl @("display", "hbm", $DisplayHbm)) }
    if ($DisplayHz -gt 0)         { Write-Host "Display Refresh -> ${DisplayHz}Hz:" (Invoke-Np05jCtl @("display", "hz", "$DisplayHz")) }
    if ($DisplayArr -ne "") {
        $v = if ($DisplayArr -eq "on") { 1 } else { 0 }
        Set-Np05jRegDword "HKLM:\SYSTEM\CurrentControlSet\Services\Np05jIddDisplay\Parameters" "ArrEnabled" $v | Out-Null
        Write-Host "Display ARR -> ${DisplayArr}:" (Invoke-Np05jCtl @("display", "arr", $DisplayArr))
    }
    if ($DisplayDcDim -ne "")     { Write-Host "Display DC Dimming -> ${DisplayDcDim}:" (Invoke-Np05jCtl @("display", "dcdim", $DisplayDcDim)) }
    if ($ChargeBypass -ne "")     { Write-Host "Charge Separation -> ${ChargeBypass}:" (Invoke-Np05jCtl @("charge", "bypass", $ChargeBypass)) }
    if ($ChargeLimit -ge 0)       { Write-Host "Charge Limit -> ${ChargeLimit}%:" (Invoke-Np05jCtl @("charge", "limit", "$ChargeLimit")) }
    if ($Haptic4D -ne "") {
        $v = if ($Haptic4D -eq "on") { 1 } else { 0 }
        Write-Host "4D Audio-to-Haptics -> ${Haptic4D}:" (Set-Np05jRegDword "HKLM:\SYSTEM\CurrentControlSet\Services\Np05jHwDaemon\Parameters" "Haptics4DEnable" $v)
    }
    if ($AudioProfile -ne "")     { Write-Host "Audio Amp Profile -> ${AudioProfile}:" (Invoke-Np05jCtl @("audio", $AudioProfile)) }
    if ($Phase7AppsProbe -ge 0)   { Write-Host "Phase 7 AppsProbeMode -> ${Phase7AppsProbe} (reboot required):" (Set-Np05jRegDword "HKLM:\SYSTEM\CurrentControlSet\Services\qciommu_8480\Parameters" "AppsProbeMode" $Phase7AppsProbe) }
    if ($Phase7C4Retention -ge 0) { Write-Host "Phase 7 EnablePsciC4Retention -> ${Phase7C4Retention} (reboot required):" (Set-Np05jRegDword "HKLM:\SYSTEM\CurrentControlSet\Services\Np05jStubPep\Parameters" "EnablePsciC4Retention" $Phase7C4Retention) }
    if ($Phase7DynamicDdr -ge 0)  { Write-Host "Phase 7 EnableDynamicDdrRpmh -> ${Phase7DynamicDdr} (reboot required):" (Set-Np05jRegDword "HKLM:\SYSTEM\CurrentControlSet\Services\Np05jStubPep\Parameters" "EnableDynamicDdrRpmh" $Phase7DynamicDdr) }
    if ($RgbMode -ne "" -or $RgbHex -ne "" -or $RgbBrightness -ge 0) {
        $cur = Get-Np05jRgb
        $st = if ($cur) { $cur.Current } else { New-Object Np05jNative+RgbState }
        if ($st.Brightness -eq 0 -and $RgbBrightness -lt 0) { $st.Brightness = 180; $st.FanLedEnable = 1; $st.Speed = 4; $st.Imax = 9 }
        if ($RgbMode -ne "") { $st.Mode = @{ off=0; solid=1; breathing=2; rainbow=3; gaming=4; cyber=5 }[$RgbMode] }
        if ($RgbHex -match "^#?([0-9A-Fa-f]{2})([0-9A-Fa-f]{2})([0-9A-Fa-f]{2})$") {
            $st.R = [Convert]::ToByte($Matches[1], 16); $st.G = [Convert]::ToByte($Matches[2], 16); $st.B = [Convert]::ToByte($Matches[3], 16)
            $st.FanR = $st.R; $st.FanG = $st.G; $st.FanB = $st.B
        }
        if ($RgbBrightness -ge 0) { $st.Brightness = [byte][Math]::Min(255, $RgbBrightness) }
        Write-Host "RGB Update:" (Set-Np05jRgb $st)
    }
    if ($Haptic -ne "") {
        switch ($Haptic) {
            "left"   { Write-Host "Haptic Left:"   (Invoke-Np05jHaptic 1 60 220 0) }
            "right"  { Write-Host "Haptic Right:"  (Invoke-Np05jHaptic 2 60 220 0) }
            "both"   { Write-Host "Haptic Both:"   (Invoke-Np05jHaptic 3 80 230 0) }
            "double" { Write-Host "Haptic Double:" (Invoke-Np05jHaptic 3 40 240 2) }
        }
    }
    if ($Status) {
        if (Find-Np05jCtl) { Invoke-Np05jCtl @("status") | Out-Null }
        $t = Get-Np05jThermal; $r = Get-Np05jRgb; $h = Get-Np05jHapticStatus; $b = Get-Np05jButtons; $bt = Get-Np05jBattery
        Write-Host "=== REDMAGIC Astra (NP05J) Hardware Status ==="
        if ($bt) {
            $pct = if ($bt.FullCapMwh -gt 0) { [Math]::Min(100, [Math]::Round(100.0 * $bt.CapacityMwh / $bt.FullCapMwh, 1)) } else { 0 }
            $watts = [Math]::Round($bt.RateMw / 1000.0, 2)
            $tempC = if ($bt.TempDeciK -gt 2000) { "{0:F1} C" -f (($bt.TempDeciK / 10.0) - 273.15) } else { "N/A" }
            $pState = if ($bt.PowerState -band 4) { "CHARGING" } elseif ($bt.PowerState -band 2) { "DISCHARGING" } elseif ($bt.PowerState -band 1) { "AC ONLINE" } else { "IDLE" }
            Write-Host ("Battery/PD  : {0}% ({1}) | Power={2:+0.00;-0.00;0.00} W | Volt={3} mV | Cap={4}/{5} mWh (Design {6}) | Temp={7}" -f $pct, $pState, $watts, $bt.VoltageMv, $bt.CapacityMwh, $bt.FullCapMwh, $bt.DesignCapMwh, $tempC)
        } else { Write-Host "Battery/PD  : QCOMBATTMGR waiting for ADSP ChargerPD / patched qcpmicglink8480" }
        if ($t) {
            Write-Host ("Thermal/Fan : Temp={0:F1} C | Fan={1} RPM (Duty={2}%, Level={3}, Mode={4}, SPMI={5}) | Perf={6}" -f ($t.MaxDieTempDeciC/10.0), $t.FanRpm, $t.TargetFanDutyPct, $t.FanLevel, $t.FanMode, $t.SpmiReady, $t.PerfProfile)
        } else { Write-Host "Thermal/Fan : Driver not loaded (run Install_All_NP05J_Drivers.cmd)" }
        if ($r) {
            Write-Host ("RGB/Amps    : AW22xxx={0} (ID=0x{1:X2}) Mode={2} RGB=#{3:X2}{4:X2}{5:X2} Br={6} FanLED={7} | TFA_L=0x{8:X4} TFA_R=0x{9:X4}" -f $r.ChipDetected, $r.ChipId, $r.Current.Mode, $r.Current.R, $r.Current.G, $r.Current.B, $r.Current.Brightness, $r.Current.FanLedEnable, $r.TfaLeftRev, $r.TfaRightRev)
        } else { Write-Host "RGB/Amps    : Driver not loaded" }
        if ($h) {
            Write-Host ("Dual Haptics: Left={0} (0x{1:X2}) | Right={2} (0x{3:X2})" -f $h.LeftDetected, $h.LeftQual, $h.RightDetected, $h.RightQual)
        } else { Write-Host "Dual Haptics: Driver not loaded" }
        if ($b) {
            Write-Host ("Switch/Hall : GameSpaceSwitch={0} | Hall1={1} Hall2={2} | PMICKeys=0x{3:X}" -f $b.GameSwitchOn, $b.Hall1Near, $b.Hall2Near, $b.PmicKeyMask)
        } else { Write-Host "Switch/Hall : Driver not loaded" }
        $tp = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\SynapticsTcmSpi\Parameters" -ErrorAction SilentlyContinue
        if ($tp) {
            $hz = if ($tp.DiagReadbackReportRate -eq 2) { "240Hz" } elseif ($tp.DiagReadbackReportRate -eq 1) { "180Hz" } else { "raw=$($tp.DiagReadbackReportRate)" }
            Write-Host ("Touch ZTE   : Ver=0x{0:X8} | DC_Mask=0x{1:X3} | Rate={2} | Packed=0x{3:X4} | GameMode={4} | Palms={5}" -f [uint32]$tp.DiagDriverVer, [uint32]$tp.DiagZteTuningMask, $hz, [uint32]$tp.DiagReadbackPackedTuning, [uint32]$tp.GameMode, [uint32]$tp.DiagPalmRejects)
        }
    }
    exit 0
}

# --- GUI Mode (WinForms Dark REDMAGIC Theme) ---
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

$bgDark   = [System.Drawing.Color]::FromArgb(18, 20, 28)
$bgCard   = [System.Drawing.Color]::FromArgb(28, 32, 44)
$accent   = [System.Drawing.Color]::FromArgb(235, 30, 58)
$fgText   = [System.Drawing.Color]::FromArgb(240, 242, 248)
$fgMuted  = [System.Drawing.Color]::FromArgb(150, 160, 180)
$fgGreen  = [System.Drawing.Color]::FromArgb(60, 230, 130)

$form = New-Object System.Windows.Forms.Form
$form.Text = "REDMAGIC Astra (NP05J) Control Center — Windows 11 ARM64"
$form.Size = New-Object System.Drawing.Size(760, 845)
$form.StartPosition = "CenterScreen"
$form.BackColor = $bgDark
$form.ForeColor = $fgText
$form.Font = New-Object System.Drawing.Font("Segoe UI", 10)
$form.FormBorderStyle = "FixedDialog"
$form.MaximizeBox = $false

function New-Card([string]$Title, [int]$X, [int]$Y, [int]$W, [int]$H) {
    $gb = New-Object System.Windows.Forms.GroupBox
    $gb.Text = "  $Title  "
    $gb.Location = New-Object System.Drawing.Point($X, $Y)
    $gb.Size = New-Object System.Drawing.Size($W, $H)
    $gb.BackColor = $bgCard
    $gb.ForeColor = $accent
    $gb.Font = New-Object System.Drawing.Font("Segoe UI Semibold", 10)
    $form.Controls.Add($gb)
    return $gb
}

function New-Btn([object]$Parent, [string]$Text, [int]$X, [int]$Y, [int]$W, [int]$H, [System.Drawing.Color]$Bg) {
    $b = New-Object System.Windows.Forms.Button
    $b.Text = $Text
    $b.Location = New-Object System.Drawing.Point($X, $Y)
    $b.Size = New-Object System.Drawing.Size($W, $H)
    $b.FlatStyle = "Flat"
    $b.FlatAppearance.BorderSize = 1
    $b.FlatAppearance.BorderColor = [System.Drawing.Color]::FromArgb(70, 78, 96)
    $b.BackColor = $Bg
    $b.ForeColor = $fgText
    $b.Font = New-Object System.Drawing.Font("Segoe UI", 9)
    $Parent.Controls.Add($b)
    return $b
}

# Header
$lblHdr = New-Object System.Windows.Forms.Label
$lblHdr.Text = "REDMAGIC ASTRA (NP05J)  |  HARDWARE CONTROL CENTER"
$lblHdr.Font = New-Object System.Drawing.Font("Segoe UI Bold", 13)
$lblHdr.ForeColor = $accent
$lblHdr.Location = New-Object System.Drawing.Point(18, 12)
$lblHdr.Size = New-Object System.Drawing.Size(710, 28)
$form.Controls.Add($lblHdr)

# Card 0: Live Battery & USB-C PD 3.0 / PPS 56W+ Fast Charge (QCOMBATTMGR -> ADSP ChargerPD)
$cardBatt = New-Card "BATTERY & USB-C PD 3.0 / PPS FAST CHARGE (ADSP ChargerPD / QCOMBATTMGR)" 18 46 712 80
$lblBatt = New-Object System.Windows.Forms.Label
$lblBatt.Location = New-Object System.Drawing.Point(14, 24); $lblBatt.Size = New-Object System.Drawing.Size(684, 48)
$lblBatt.ForeColor = $fgGreen
$lblBatt.Font = New-Object System.Drawing.Font("Segoe UI Semibold", 10)
$lblBatt.Text = "Battery: Waiting for QCOMBATTMGR (ADSP ChargerPD)...`nFlash latest boot-np05j.img & run Install_All_NP05J_Drivers.cmd for live PD 56W+ & Taskbar battery."
$cardBatt.Controls.Add($lblBatt)

# Card 1: Active Cooling Fan & Thermal
$cardFan = New-Card "ACTIVE COOLING FAN & THERMAL" 18 134 355 245
$lblTemp = New-Object System.Windows.Forms.Label
$lblTemp.Location = New-Object System.Drawing.Point(14, 28); $lblTemp.Size = New-Object System.Drawing.Size(330, 44)
$lblTemp.ForeColor = $fgText; $lblTemp.Text = "Die Temp: --.- C   |   Fan: ---- RPM (---%)"
$cardFan.Controls.Add($lblTemp)

$btnNormal = [System.Drawing.Color]::FromArgb(44, 50, 68)
$bFanAuto = New-Btn $cardFan "AUTO" 14 76 62 32 $accent
$bFan0 = New-Btn $cardFan "OFF" 80 76 46 32 $btnNormal
$bFan1 = New-Btn $cardFan "L1" 130 76 38 32 $btnNormal
$bFan2 = New-Btn $cardFan "L2" 172 76 38 32 $btnNormal
$bFan3 = New-Btn $cardFan "L3" 214 76 38 32 $btnNormal
$bFan4 = New-Btn $cardFan "L4" 256 76 38 32 $btnNormal
$bFan5 = New-Btn $cardFan "MAX" 298 76 44 32 $accent

$bFanAuto.Add_Click({ Set-Np05jFan 0 0 | Out-Null })
$bFan0.Add_Click({ Set-Np05jFan 1 0 | Out-Null })
$bFan1.Add_Click({ Set-Np05jFan 1 1 | Out-Null })
$bFan2.Add_Click({ Set-Np05jFan 1 2 | Out-Null })
$bFan3.Add_Click({ Set-Np05jFan 1 3 | Out-Null })
$bFan4.Add_Click({ Set-Np05jFan 1 4 | Out-Null })
$bFan5.Add_Click({ Set-Np05jFan 1 5 | Out-Null })

$lblSlider = New-Object System.Windows.Forms.Label
$lblSlider.Location = New-Object System.Drawing.Point(14, 118); $lblSlider.Size = New-Object System.Drawing.Size(325, 22)
$lblSlider.ForeColor = $fgMuted; $lblSlider.Text = "Manual Fan PWM Duty: 50%"
$cardFan.Controls.Add($lblSlider)

$tbFan = New-Object System.Windows.Forms.TrackBar
$tbFan.Location = New-Object System.Drawing.Point(14, 140); $tbFan.Size = New-Object System.Drawing.Size(325, 36)
$tbFan.Minimum = 0; $tbFan.Maximum = 100; $tbFan.Value = 50; $tbFan.TickFrequency = 10
$tbFan.Add_Scroll({ $lblSlider.Text = "Manual Fan PWM Duty: $($tbFan.Value)%"; Set-Np05jFan 2 $tbFan.Value | Out-Null })
$cardFan.Controls.Add($tbFan)

$lblPerf = New-Object System.Windows.Forms.Label
$lblPerf.Location = New-Object System.Drawing.Point(14, 180); $lblPerf.Size = New-Object System.Drawing.Size(325, 20)
$lblPerf.ForeColor = $fgMuted; $lblPerf.Text = "REDMAGIC CPU Performance Profile (EPSS):"
$cardFan.Controls.Add($lblPerf)

$bEco  = New-Btn $cardFan "Eco"      14 204 74 30 $btnNormal
$bBal  = New-Btn $cardFan "Balanced" 94 204 82 30 $btnNormal
$bRise = New-Btn $cardFan "Rise"     182 204 74 30 $btnNormal
$bDiab = New-Btn $cardFan "DIABLO"   262 204 78 30 $accent
$bEco.Add_Click({  Set-Np05jPerf 0 | Out-Null })
$bBal.Add_Click({  Set-Np05jPerf 1 | Out-Null })
$bRise.Add_Click({ Set-Np05jPerf 2 | Out-Null })
$bDiab.Add_Click({ Set-Np05jPerf 3 | Out-Null })

# Card 2: RGB & Fan Ring LED (AW22xxx)
$cardRgb = New-Card "RGB LIGHTING & FAN RING LED (AW22xxx)" 385 134 345 245
$script:rgbState = New-Object Np05jNative+RgbState
$script:rgbState.Mode = 1; $script:rgbState.R = 255; $script:rgbState.G = 16; $script:rgbState.B = 32
$script:rgbState.Brightness = 180; $script:rgbState.FanLedEnable = 1
$script:rgbState.FanR = 255; $script:rgbState.FanG = 16; $script:rgbState.FanB = 32
$script:rgbState.Speed = 4; $script:rgbState.Imax = 9

$cmbMode = New-Object System.Windows.Forms.ComboBox
$cmbMode.Location = New-Object System.Drawing.Point(14, 30); $cmbMode.Size = New-Object System.Drawing.Size(195, 28)
$cmbMode.DropDownStyle = "DropDownList"
$cmbMode.Items.AddRange(@("0 - Off", "1 - Solid Color", "2 - Breathing", "3 - Rainbow Cycle", "4 - Gaming Red Pulse", "5 - Cyber Neon"))
$cmbMode.SelectedIndex = 1
$cardRgb.Controls.Add($cmbMode)

$chkFanLed = New-Object System.Windows.Forms.CheckBox
$chkFanLed.Text = "Fan Ring LED"; $chkFanLed.Checked = $true; $chkFanLed.ForeColor = $fgText
$chkFanLed.Location = New-Object System.Drawing.Point(220, 32); $chkFanLed.Size = New-Object System.Drawing.Size(115, 24)
$cardRgb.Controls.Add($chkFanLed)

$applyRgb = {
    $script:rgbState.Mode = [uint32]$cmbMode.SelectedIndex
    $script:rgbState.FanLedEnable = if ($chkFanLed.Checked) { 1 } else { 0 }
    Set-Np05jRgb $script:rgbState | Out-Null
}
$cmbMode.Add_SelectedIndexChanged($applyRgb)
$chkFanLed.Add_CheckedChanged($applyRgb)

$presets = @(
    @{ n="Red";    r=255; g=0;   b=20;  c=[System.Drawing.Color]::FromArgb(220,20,40) },
    @{ n="Cyan";   r=0;   g=230; b=255; c=[System.Drawing.Color]::FromArgb(0,160,190) },
    @{ n="Green";  r=10;  g=255; b=40;  c=[System.Drawing.Color]::FromArgb(20,160,50) },
    @{ n="Purple"; r=180; g=0;   b=255; c=[System.Drawing.Color]::FromArgb(130,30,190) },
    @{ n="Gold";   r=255; g=180; b=0;   c=[System.Drawing.Color]::FromArgb(190,130,10) },
    @{ n="White";  r=255; g=255; b=255; c=[System.Drawing.Color]::FromArgb(120,125,135) }
)
$px = 14
foreach ($p in $presets) {
    $btn = New-Btn $cardRgb $p.n $px 68 50 28 $p.c
    $pr = $p.r; $pg = $p.g; $pb = $p.b
    $btn.Add_Click({
        $script:rgbState.R = $pr; $script:rgbState.G = $pg; $script:rgbState.B = $pb
        $script:rgbState.FanR = $pr; $script:rgbState.FanG = $pg; $script:rgbState.FanB = $pb
        if ($cmbMode.SelectedIndex -eq 0) { $cmbMode.SelectedIndex = 1 }
        & $applyRgb
    }.GetNewClosure())
    $px += 54
}

$lblBr = New-Object System.Windows.Forms.Label
$lblBr.Location = New-Object System.Drawing.Point(14, 108); $lblBr.Size = New-Object System.Drawing.Size(315, 20)
$lblBr.ForeColor = $fgMuted; $lblBr.Text = "Brightness: 180 / 255"
$cardRgb.Controls.Add($lblBr)

$tbBr = New-Object System.Windows.Forms.TrackBar
$tbBr.Location = New-Object System.Drawing.Point(14, 128); $tbBr.Size = New-Object System.Drawing.Size(315, 34)
$tbBr.Minimum = 0; $tbBr.Maximum = 255; $tbBr.Value = 180; $tbBr.TickFrequency = 32
$tbBr.Add_Scroll({ $lblBr.Text = "Brightness: $($tbBr.Value) / 255"; $script:rgbState.Brightness = [byte]$tbBr.Value; & $applyRgb })
$cardRgb.Controls.Add($tbBr)

$lblRgbChip = New-Object System.Windows.Forms.Label
$lblRgbChip.Location = New-Object System.Drawing.Point(14, 174); $lblRgbChip.Size = New-Object System.Drawing.Size(320, 56)
$lblRgbChip.ForeColor = $fgMuted; $lblRgbChip.Text = "AW22xxx: Detecting...`nDual TFA98xx Amps: Detecting..."
$cardRgb.Controls.Add($lblRgbChip)

# Card 3: Dual X-Axis Haptics (AW86938)
$cardHap = New-Card "DUAL X-AXIS LINEAR HAPTICS (AW86938)" 18 390 355 215
$lblHap = New-Object System.Windows.Forms.Label
$lblHap.Location = New-Object System.Drawing.Point(14, 28); $lblHap.Size = New-Object System.Drawing.Size(330, 24)
$lblHap.ForeColor = $fgMuted; $lblHap.Text = "Left (0x5A): --   |   Right (0x5B): --"
$cardHap.Controls.Add($lblHap)

$lblInt = New-Object System.Windows.Forms.Label
$lblInt.Location = New-Object System.Drawing.Point(14, 58); $lblInt.Size = New-Object System.Drawing.Size(325, 20)
$lblInt.ForeColor = $fgMuted; $lblInt.Text = "Intensity: 200 / 255"
$cardHap.Controls.Add($lblInt)

$tbInt = New-Object System.Windows.Forms.TrackBar
$tbInt.Location = New-Object System.Drawing.Point(14, 78); $tbInt.Size = New-Object System.Drawing.Size(325, 34)
$tbInt.Minimum = 30; $tbInt.Maximum = 255; $tbInt.Value = 200; $tbInt.TickFrequency = 25
$tbInt.Add_Scroll({ $lblInt.Text = "Intensity: $($tbInt.Value) / 255" })
$cardHap.Controls.Add($tbInt)

$bHapL = New-Btn $cardHap "Test Left"    14 126 102 34 $btnNormal
$bHapR = New-Btn $cardHap "Test Right"   124 126 102 34 $btnNormal
$bHapB = New-Btn $cardHap "Stereo Click" 234 126 106 34 $accent
$bHapD = New-Btn $cardHap "Double Click" 14 168 158 34 $btnNormal
$bHapM = New-Btn $cardHap "Heavy Rumble" 180 168 160 34 $btnNormal

$bHapL.Add_Click({ Invoke-Np05jHaptic 1 60  $tbInt.Value 0 | Out-Null })
$bHapR.Add_Click({ Invoke-Np05jHaptic 2 60  $tbInt.Value 0 | Out-Null })
$bHapB.Add_Click({ Invoke-Np05jHaptic 3 50  $tbInt.Value 0 | Out-Null })
$bHapD.Add_Click({ Invoke-Np05jHaptic 3 35  $tbInt.Value 2 | Out-Null })
$bHapM.Add_Click({ Invoke-Np05jHaptic 3 250 $tbInt.Value 1 | Out-Null })

# Card 4: Game Space Switch, Hall Sensors & Hardware Keys
$cardSw = New-Card "GAME SPACE SWITCH, HALL SENSORS & KEYS" 385 390 345 215
$lblSw = New-Object System.Windows.Forms.Label
$lblSw.Location = New-Object System.Drawing.Point(14, 28); $lblSw.Size = New-Object System.Drawing.Size(320, 115)
$lblSw.ForeColor = $fgText
$lblSw.Text = "Game Space Red Switch: --`nHall Cover Sensor 1: --`nHall Cover Sensor 2: --`nPMIC Keys (Pwr/Vol): --"
$cardSw.Controls.Add($lblSw)

$chkAutoGame = New-Object System.Windows.Forms.CheckBox
$chkAutoGame.Text = "Auto Game Space Mode (Switch ON = Diablo + Max Fan + Red Pulse)"
$chkAutoGame.Checked = $true; $chkAutoGame.ForeColor = $fgText
$chkAutoGame.Location = New-Object System.Drawing.Point(14, 150); $chkAutoGame.Size = New-Object System.Drawing.Size(320, 50)
$cardSw.Controls.Add($chkAutoGame)

# Card 5: HX8874 OLED Display (Path B: Brightness, HBM, 60-165Hz, ARR, DC-Dim)
$cardDisp = New-Card "OLED DISPLAY (HX8874 165Hz / HDR10 / ARR)" 18 622 352 145
$lblDispBr = New-Object System.Windows.Forms.Label
$lblDispBr.Location = New-Object System.Drawing.Point(14, 26); $lblDispBr.Size = New-Object System.Drawing.Size(120, 20)
$lblDispBr.ForeColor = $fgText; $lblDispBr.Text = "Brightness: 60%"
$cardDisp.Controls.Add($lblDispBr)

$tbDispBr = New-Object System.Windows.Forms.TrackBar
$tbDispBr.Minimum = 5; $tbDispBr.Maximum = 100; $tbDispBr.Value = 60; $tbDispBr.TickFrequency = 10
$tbDispBr.Location = New-Object System.Drawing.Point(132, 22); $tbDispBr.Size = New-Object System.Drawing.Size(208, 30)
$tbDispBr.Add_Scroll({
    $lblDispBr.Text = "Brightness: $($tbDispBr.Value)%"
    Invoke-Np05jCtl @("display", "brightness", "$($tbDispBr.Value)") | Out-Null
})
$cardDisp.Controls.Add($tbDispBr)

$hzX = 14
foreach ($hzVal in @(60, 90, 120, 144, 165)) {
    $bHz = New-Btn $cardDisp "${hzVal}Hz" $hzX 62 60 28 ([System.Drawing.Color]::FromArgb(46, 52, 70))
    $capHz = $hzVal
    $bHz.Add_Click({ Invoke-Np05jCtl @("display", "hz", "$capHz") | Out-Null }.GetNewClosure())
    $hzX += 65
}

$chkArr = New-Object System.Windows.Forms.CheckBox
$chkArr.Text = "Adaptive Hz (ARR)"; $chkArr.Checked = $true; $chkArr.ForeColor = $fgText
$chkArr.Location = New-Object System.Drawing.Point(14, 102); $chkArr.Size = New-Object System.Drawing.Size(130, 24)
$chkArr.Add_CheckedChanged({
    $s = if ($chkArr.Checked) { "on" } else { "off" }
    Set-Np05jRegDword "HKLM:\SYSTEM\CurrentControlSet\Services\Np05jIddDisplay\Parameters" "ArrEnabled" $(if($chkArr.Checked){1}else{0}) | Out-Null
    Invoke-Np05jCtl @("display", "arr", $s) | Out-Null
})
$cardDisp.Controls.Add($chkArr)

$chkHbm = New-Object System.Windows.Forms.CheckBox
$chkHbm.Text = "HBM (1050 nits)"; $chkHbm.ForeColor = $fgText
$chkHbm.Location = New-Object System.Drawing.Point(148, 102); $chkHbm.Size = New-Object System.Drawing.Size(118, 24)
$chkHbm.Add_CheckedChanged({ Invoke-Np05jCtl @("display", "hbm", $(if($chkHbm.Checked){"on"}else{"off"})) | Out-Null })
$cardDisp.Controls.Add($chkHbm)

$chkDc = New-Object System.Windows.Forms.CheckBox
$chkDc.Text = "DC Dim"; $chkDc.ForeColor = $fgText
$chkDc.Location = New-Object System.Drawing.Point(270, 102); $chkDc.Size = New-Object System.Drawing.Size(74, 24)
$chkDc.Add_CheckedChanged({ Invoke-Np05jCtl @("display", "dcdim", $(if($chkDc.Checked){"on"}else{"off"})) | Out-Null })
$cardDisp.Controls.Add($chkDc)

# Card 6: REDMAGIC Extras (Charge Separation, 4D Audio Haptics, Phase 7 Opt-In)
$cardEx = New-Card "REDMAGIC EXTRAS (CHARGE BYPASS / 4D / PHASE 7)" 382 622 350 145
$chkBypass = New-Object System.Windows.Forms.CheckBox
$chkBypass.Text = "Charge Separation (Direct AC Power — 0% Battery Wear)"
$chkBypass.ForeColor = $fgGreen
$chkBypass.Location = New-Object System.Drawing.Point(14, 26); $chkBypass.Size = New-Object System.Drawing.Size(324, 24)
$chkBypass.Add_CheckedChanged({ Invoke-Np05jCtl @("charge", "bypass", $(if($chkBypass.Checked){"on"}else{"off"})) | Out-Null })
$cardEx.Controls.Add($chkBypass)

$chkLim80 = New-Object System.Windows.Forms.CheckBox
$chkLim80.Text = "80% Battery Health Limit"
$chkLim80.ForeColor = $fgText
$chkLim80.Location = New-Object System.Drawing.Point(14, 54); $chkLim80.Size = New-Object System.Drawing.Size(165, 24)
$chkLim80.Add_CheckedChanged({ Invoke-Np05jCtl @("charge", "limit", $(if($chkLim80.Checked){"80"}else{"100"})) | Out-Null })
$cardEx.Controls.Add($chkLim80)

$chk4D = New-Object System.Windows.Forms.CheckBox
$chk4D.Text = "4D Audio Haptics"
$chk4D.ForeColor = $fgText
$chk4D.Location = New-Object System.Drawing.Point(185, 54); $chk4D.Size = New-Object System.Drawing.Size(150, 24)
$chk4D.Add_CheckedChanged({ Set-Np05jRegDword "HKLM:\SYSTEM\CurrentControlSet\Services\Np05jHwDaemon\Parameters" "Haptics4DEnable" $(if($chk4D.Checked){1}else{0}) | Out-Null })
$cardEx.Controls.Add($chk4D)

$btnAudMusic = New-Btn $cardEx "Audio: Music" 14 90 102 32 ([System.Drawing.Color]::FromArgb(46, 52, 70))
$btnAudMusic.Add_Click({ Invoke-Np05jCtl @("audio", "music") | Out-Null })
$btnAudGame = New-Btn $cardEx "Audio: Game" 122 90 102 32 $accent
$btnAudGame.Add_Click({ Invoke-Np05jCtl @("audio", "game") | Out-Null })
$btnAudVoice = New-Btn $cardEx "Audio: Voice" 230 90 102 32 ([System.Drawing.Color]::FromArgb(46, 52, 70))
$btnAudVoice.Add_Click({ Invoke-Np05jCtl @("audio", "voice") | Out-Null })

# Footer
$lblFoot = New-Object System.Windows.Forms.Label
$lblFoot.Text = "NP05J SM8750 WoA  |  Path B OLED 165Hz HDR10 + ADSP ChargerPD 56W+ + Native ARM64 Controls (ZERO qcpep / ZERO SimpleFbDxe)"
$lblFoot.ForeColor = $fgMuted
$lblFoot.Location = New-Object System.Drawing.Point(18, 774); $lblFoot.Size = New-Object System.Drawing.Size(714, 24)
$form.Controls.Add($lblFoot)

$script:lastGameSw = -1
$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = 500
$timer.Add_Tick({
    $bt = Get-Np05jBattery
    if ($bt) {
        $pct = if ($bt.FullCapMwh -gt 0) { [Math]::Min(100, [Math]::Round(100.0 * $bt.CapacityMwh / $bt.FullCapMwh, 1)) } else { 0 }
        $w = [Math]::Round($bt.RateMw / 1000.0, 2)
        $tempStr = if ($bt.TempDeciK -gt 2000) { "{0:F1} C" -f (($bt.TempDeciK / 10.0) - 273.15) } else { "--" }
        $isChg = ($bt.PowerState -band 4) -ne 0
        $isAc  = ($bt.PowerState -band 1) -ne 0
        $badge = if ($isChg -and $w -ge 40) { "SUPER PPS FAST CHARGE" } elseif ($isChg -and $w -ge 18) { "USB-C PD FAST CHARGE" } elseif ($isChg) { "CHARGING" } elseif ($isAc) { "AC ONLINE / FULL" } else { "ON BATTERY" }
        $lblBatt.ForeColor = if ($isChg -and $w -ge 18) { $fgGreen } else { $fgText }
        $lblBatt.Text = ("Level: {0:F1}%  [{1}]   |   Live Power: {2:+0.00;-0.00;0.00} W   |   Voltage: {3} mV`nCapacity: {4} / {5} mWh (Design {6} mWh)   |   Battery Temp: {7}" -f $pct, $badge, $w, $bt.VoltageMv, $bt.CapacityMwh, $bt.FullCapMwh, $bt.DesignCapMwh, $tempStr)
    } else {
        $wmi = Get-CimInstance -ClassName Win32_Battery -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($wmi) {
            $lblBatt.ForeColor = $fgText
            $lblBatt.Text = ("Windows Battery: {0}%  (Status={1})   |   QCOMBATTMGR direct IOCTL initializing..." -f $wmi.EstimatedChargeRemaining, $wmi.BatteryStatus)
        }
    }

    $t = Get-Np05jThermal
    if ($t) {
        $pNames = @("Eco", "Balanced", "Rise", "DIABLO")
        $pn = if ($t.PerfProfile -lt 4) { $pNames[$t.PerfProfile] } else { "?" }
        $a = Get-Np05jAdaptive
        if ($a) {
            $modeTag = if ($t.FanMode -eq 0) { "REDMAGIC Smart Adaptive" } elseif ($t.FanMode -eq 1) { "Level L$($t.FanLevel)" } else { "Manual" }
            $fcTag = if ($a.FastChargeCoolActive -eq 1) { " + FastChgCool" } else { "" }
            $lblTemp.Text = ("Die: {0:F1}C (Fused {1:F1}C) | Fan: {2} RPM ({3}%){4}`n{5} ({6}) | HW: {7}" -f ($t.MaxDieTempDeciC/10.0), ($a.FusedTempDeciC/10.0), $t.FanRpm, $t.TargetFanDutyPct, $fcTag, $pn, $modeTag, $(if($t.SpmiReady -eq 1){"ACTIVE"}else{"UEFI Only"}))
        } else {
            $lblTemp.Text = ("Die Temp: {0:F1} C   |   Fan: {1} RPM ({2}%, L{3})`nProfile: {4}   |   SPMI v7 Fan HW: {5}" -f ($t.MaxDieTempDeciC/10.0), $t.FanRpm, $t.TargetFanDutyPct, $t.FanLevel, $pn, $(if($t.SpmiReady -eq 1){"ACTIVE"}else{"UEFI Only"}))
        }
    } else {
        $lblTemp.Text = "Np05jThermalPerf driver not active yet.`nRun Install_All_NP05J_Drivers.cmd as Admin."
    }

    $r = Get-Np05jRgb
    if ($r) {
        $chipStr = if ($r.ChipDetected -eq 1) { "ONLINE (AW22xxx ID=0x{0:X2})" -f $r.ChipId } else { "Not detected" }
        $lblRgbChip.Text = ("AW22xxx RGB IC: {0}`nDual TFA98xx Amps: L=0x{1:X4}  R=0x{2:X4}" -f $chipStr, $r.TfaLeftRev, $r.TfaRightRev)
    }

    $h = Get-Np05jHapticStatus
    if ($h) {
        $lblHap.Text = ("Left (0x5A): {0}   |   Right (0x5B): {1}" -f $(if($h.LeftDetected -eq 1){"ONLINE"}else{"--"}), $(if($h.RightDetected -eq 1){"ONLINE"}else{"--"}))
    }

    $b = Get-Np05jButtons
    if ($b) {
        $swStr = if ($b.GameSwitchOn -eq 1) { "ON (GAME SPACE ACTIVE)" } else { "OFF (Normal)" }
        $kList = @()
        if ($b.PmicKeyMask -band 1) { $kList += "Power" }
        if ($b.PmicKeyMask -band 2) { $kList += "Vol-" }
        if ($b.PmicKeyMask -band 4) { $kList += "Vol+" }
        $kStr = if ($kList.Count -gt 0) { $kList -join ", " } else { "None" }
        $lblSw.Text = "Game Space Red Switch: $swStr`nHall Cover Sensor 1: $(if($b.Hall1Near -eq 1){'MAGNET NEAR (Closed)'}else{'Open'})`nHall Cover Sensor 2: $(if($b.Hall2Near -eq 1){'MAGNET NEAR (Closed)'}else{'Open'})`nPMIC Hardware Keys: $kStr"

        if ($chkAutoGame.Checked -and $script:lastGameSw -ne -1 -and $b.GameSwitchOn -ne $script:lastGameSw) {
            if ($b.GameSwitchOn -eq 1) {
                Set-Np05jPerf 3 | Out-Null
                Set-Np05jFan 1 5 | Out-Null
                Set-Np05jTouchTuning 1 240 | Out-Null
                $cmbMode.SelectedIndex = 4
                Invoke-Np05jHaptic 3 40 240 2 | Out-Null
            } else {
                Set-Np05jPerf 1 | Out-Null
                Set-Np05jFan 0 0 | Out-Null
                Set-Np05jTouchTuning 0 240 | Out-Null
                $cmbMode.SelectedIndex = 1
                Invoke-Np05jHaptic 3 35 160 0 | Out-Null
            }
        }
        $script:lastGameSw = $b.GameSwitchOn
    }
})
$timer.Start()

[void]$form.ShowDialog()
$timer.Stop()
