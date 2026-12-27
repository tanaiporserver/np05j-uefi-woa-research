#!/usr/bin/env python3
"""
build_npu_sensors_diag.py — Build 1-click Read-Only Live Diagnostic Bundle
  out/release/NP05J_NPU_Sensors_Diag.zip

Zero driver installs, zero registry writes, zero reboot.
Captures live ground truth on NP05J SM8750 for:
  1. Auto-Rotate & Sensors (ADSP sensor_pd, TFTP, FastRPC, QCOM0F1B mappings, QCOM0693/QCOM1006/QCOM1048, Sensor services)
  2. Hexagon V79 NPU / CDSP (QCOM0FA6 CDSS, QCOM0FF0 NSP0, GLINK_CDSP, ComputeAccelerator, np05j_smmu500.sys, DriverStore)
"""

from __future__ import annotations

import hashlib
import re
import zipfile
from pathlib import Path

ROOT = Path("/home/antigravity/np05j-woa")
OUT_ZIP = ROOT / "out" / "release" / "NP05J_NPU_Sensors_Diag.zip"

RUN_CMD = r"""@echo off
setlocal EnableExtensions
title NP05J SM8750 - Sensors and Hexagon NPU Live Diagnostic (Read-Only)

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator privileges...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

echo ========================================================================
echo  NP05J SM8750 - Sensors (Auto-Rotate/ALS) + Hexagon NPU Live Diagnostic
echo  100%% Read-Only / Zero Reboot / Safe Probe
echo ========================================================================
echo.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0diag_npu_sensors.ps1"
echo.
echo Done! Please send Desktop\np05j_npu_sensors_diag.txt back.
pause
"""

DIAG_PS1 = r"""$ErrorActionPreference = 'Continue'
$Desktop = [Environment]::GetFolderPath('Desktop')
$OutFile = Join-Path $Desktop 'np05j_npu_sensors_diag.txt'
$sb = New-Object System.Text.StringBuilder

function Add-Log([string]$Line) {
    [void]$sb.AppendLine($Line)
    Write-Host $Line
}

Add-Log "=== NP05J SM8750 Sensors + Hexagon V79 NPU Live Diagnostic (Read-Only) ==="
Add-Log ("Generated : " + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
try {
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
    Add-Log ("OS        : " + $os.Caption + " Build " + $os.BuildNumber + " (" + $os.Version + ")")
} catch {}

Add-Log ""
Add-Log "=== [1] Key PnP Devices (CDSP / NPU / ADSP / FastRPC / Sensors / IOMMU / IPC / TFTP / PDSR) ==="
$pat = 'QCOM0FA6|QCOM0FF0|QCOM0F1B|QCOM0F5C|QCOM0F82|QCOM0F0D|QCOM0FFA|QCOM0FFE|QCOM0FF9|QCOM0F84|QCOM0693|QCOM1006|QCOM1048|QCOM1047|QCOM0FEC|NUBI050|Sensor|Hexagon|NPU|Compute|CDSP|ADSP|FastRPC|IOMMU|SMMU'
$allDevs = @(Get-PnpDevice -ErrorAction SilentlyContinue)
$matched = @($allDevs | Where-Object {
    ($_.InstanceId -match $pat) -or ($_.FriendlyName -match $pat) -or ($_.Class -in @('Sensor','ComputeAccelerator'))
} | Sort-Object Class, InstanceId)

foreach ($d in $matched) {
    $ver = ''; $inf = ''; $prob = ''; $hwid = ''; $children = ''
    try {
        $p = Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName 'DEVPKEY_Device_DriverVersion','DEVPKEY_Device_DriverInfPath','DEVPKEY_Device_ProblemCode','DEVPKEY_Device_HardwareIds','DEVPKEY_Device_Children' -ErrorAction SilentlyContinue
        foreach ($x in $p) {
            if ($x.KeyName -eq 'DEVPKEY_Device_DriverVersion') { $ver = [string]$x.Data }
            elseif ($x.KeyName -eq 'DEVPKEY_Device_DriverInfPath') { $inf = [string]$x.Data }
            elseif ($x.KeyName -eq 'DEVPKEY_Device_ProblemCode') { $prob = [string]$x.Data }
            elseif ($x.KeyName -eq 'DEVPKEY_Device_HardwareIds' -and $x.Data) { $hwid = ($x.Data -join ', ') }
            elseif ($x.KeyName -eq 'DEVPKEY_Device_Children' -and $x.Data) { $children = ($x.Data -join ', ') }
        }
    } catch {}
    Add-Log ("  [{0,-7}] {1} | Class={2} | Prob={3} | Ver={4} | Inf={5} | Id={6}" -f $d.Status, $d.FriendlyName, $d.Class, $prob, $ver, $inf, $d.InstanceId)
    if ($hwid) { Add-Log ("            HWIDs   : " + $hwid) }
    if ($children) { Add-Log ("            Children: " + $children) }
}

Add-Log ""
Add-Log "=== [2] Non-OK Present PnP Devices (Excluding Phantom) ==="
$nonOk = @($allDevs | Where-Object { $_.Status -ne 'OK' -and $_.Present -eq $true })
if ($nonOk.Count -eq 0) {
    Add-Log "  <none - all present devices OK>"
} else {
    foreach ($d in $nonOk) {
        $prob = ''
        try { $prob = [string](Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName 'DEVPKEY_Device_ProblemCode' -ErrorAction SilentlyContinue).Data } catch {}
        Add-Log ("  [{0,-7}] {1} | Class={2} | Prob={3} | Id={4}" -f $d.Status, $d.FriendlyName, $d.Class, $prob, $d.InstanceId)
    }
}

Add-Log ""
Add-Log "=== [3] Device Registry Inspection (CDSS QCOM0FA6 / NSP0 QCOM0FF0 / ADSS QCOM0F1B / FastRPC QCOM0F5C) ==="
function Dump-DevReg([string]$Label, [string]$EnumPath) {
    Add-Log ("--- " + $Label + " (" + $EnumPath + ") ---")
    if (-not (Test-Path $EnumPath)) {
        Add-Log "  <Registry path not found>"
        return
    }
    try {
        $root = Get-ItemProperty $EnumPath -ErrorAction SilentlyContinue
        Add-Log ("  Driver={0} | Service={1} | Mfg={2} | ConfigFlags={3}" -f $root.Driver, $root.Service, $root.Mfg, $root.ConfigFlags)
        if ($root.Driver) {
            $swPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Class\" + $root.Driver
            if (Test-Path $swPath) {
                Add-Log ("  SwKey: " + $swPath)
                $sw = Get-ItemProperty $swPath -ErrorAction SilentlyContinue
                foreach ($prop in $sw.PSObject.Properties) {
                    if ($prop.Name -match '^(DriverDesc|DriverVersion|InfPath|ProviderName|FwImagePath|FwDtbsPath|HTPUserModeDriverName|VgaCompatible|DXCoreAttributes)$') {
                        $val = if ($prop.Value -is [Array]) { $prop.Value -join ' | ' } else { [string]$prop.Value }
                        Add-Log ("    [Sw] {0} = {1}" -f $prop.Name, $val)
                    }
                }
                foreach ($sub in (Get-ChildItem $swPath -ErrorAction SilentlyContinue)) {
                    $sp = Get-ItemProperty $sub.PSPath -ErrorAction SilentlyContinue
                    $pairs = @()
                    foreach ($pr in $sp.PSObject.Properties) {
                        if ($pr.Name -notmatch '^PS') {
                            $v = if ($pr.Value -is [Array]) { $pr.Value -join ' | ' } else { [string]$pr.Value }
                            $pairs += ($pr.Name + "=" + $v)
                        }
                    }
                    Add-Log ("    [Sw\" + $sub.PSChildName + "] " + ($pairs -join ' ; '))
                }
            }
        }
        $dp = Join-Path $EnumPath 'Device Parameters'
        if (Test-Path $dp) {
            $top = Get-ItemProperty $dp -ErrorAction SilentlyContinue
            $tpairs = @()
            foreach ($pr in $top.PSObject.Properties) {
                if ($pr.Name -notmatch '^PS') {
                    $v = if ($pr.Value -is [Array]) { $pr.Value -join ' | ' } else { [string]$pr.Value }
                    $tpairs += ($pr.Name + "=" + $v)
                }
            }
            if ($tpairs.Count -gt 0) { Add-Log ("  [DP] " + ($tpairs -join ' ; ')) }
            foreach ($sub in (Get-ChildItem $dp -ErrorAction SilentlyContinue)) {
                $name = $sub.PSChildName
                if ($name -eq 'Mappings') {
                    $mp = Get-ItemProperty $sub.PSPath -ErrorAction SilentlyContinue
                    Add-Log ("  [DP\Mappings] PathMappingKeyName=" + $mp.PathMappingKeyName)
                    foreach ($proto in (Get-ChildItem $sub.PSPath -ErrorAction SilentlyContinue)) {
                        $subs = @(Get-ChildItem $proto.PSPath -ErrorAction SilentlyContinue)
                        $desc = @()
                        foreach ($s2 in $subs) {
                            $cnt = @(Get-ChildItem $s2.PSPath -ErrorAction SilentlyContinue).Count
                            $desc += ($s2.PSChildName + "(" + $cnt + " entries)")
                            if ($s2.PSChildName -eq 'Default' -and $cnt -gt 0) {
                                $hits = @()
                                foreach ($hkey in (Get-ChildItem $s2.PSPath -ErrorAction SilentlyContinue)) {
                                    $hp = Get-ItemProperty $hkey.PSPath -ErrorAction SilentlyContinue
                                    if ($hp.Remote -match 'sns_reg_config|pakala_icm|pakala_lsm|pakala_stk|pakala_ak9|soc_id|hw_platform|json\.lst|fastrpc_shell|libsns_|version\.so') {
                                        $hits += ($hp.Remote + " -> " + $hp.Local)
                                    }
                                }
                                if ($hits.Count -gt 0) {
                                    Add-Log ("    [Mappings\" + $proto.PSChildName + "\Default sample hits=" + $hits.Count + "]")
                                    foreach ($h in ($hits | Select-Object -First 15)) { Add-Log ("      " + $h) }
                                }
                            }
                        }
                        Add-Log ("    [DP\Mappings\" + $proto.PSChildName + "] " + ($desc -join ', '))
                    }
                } else {
                    $allSub = @($sub) + @(Get-ChildItem $sub.PSPath -Recurse -ErrorAction SilentlyContinue)
                    foreach ($node in $allSub) {
                        $rel = $node.PSPath.Substring($dp.Length)
                        $np = Get-ItemProperty $node.PSPath -ErrorAction SilentlyContinue
                        $npairs = @()
                        foreach ($pr in $np.PSObject.Properties) {
                            if ($pr.Name -notmatch '^PS') {
                                $v = if ($pr.Value -is [byte[]]) {
                                    ($pr.Value | Select-Object -First 24 | ForEach-Object { '{0:X2}' -f $_ }) -join ' '
                                } elseif ($pr.Value -is [Array]) {
                                    $pr.Value -join ' | '
                                } else {
                                    [string]$pr.Value
                                }
                                $npairs += ($pr.Name + "=" + $v)
                            }
                        }
                        if ($npairs.Count -gt 0) { Add-Log ("  [DP" + $rel + "] " + ($npairs -join ' ; ')) }
                    }
                }
            }
        }
    } catch {
        Add-Log ("  Error reading " + $EnumPath + ": " + $_.Exception.Message)
    }
}

Dump-DevReg "CDSS" "HKLM:\SYSTEM\CurrentControlSet\Enum\ACPI\QCOM0FA6\0"
$nspKeys = @(Get-ChildItem "HKLM:\SYSTEM\CurrentControlSet\Enum\ACPI" -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '0FF0' })
foreach ($nk in $nspKeys) {
    foreach ($inst in (Get-ChildItem $nk.PSPath -ErrorAction SilentlyContinue)) {
        Dump-DevReg "NSP0" $inst.PSPath
    }
}
Dump-DevReg "ADSS" "HKLM:\SYSTEM\CurrentControlSet\Enum\ACPI\QCOM0F1B\0"
Dump-DevReg "FastRPC" "HKLM:\SYSTEM\CurrentControlSet\Enum\ACPI\QCOM0F5C\0"

Add-Log ""
Add-Log "=== [4] Live Device Interfaces & Kernel Symbolic Links ==="
Add-Type -TypeDefinition @"
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

public static class DevIfProbe {
    [StructLayout(LayoutKind.Sequential)]
    struct SP_DEVICE_INTERFACE_DATA {
        public uint cbSize;
        public Guid InterfaceClassGuid;
        public uint Flags;
        public IntPtr Reserved;
    }

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern IntPtr SetupDiGetClassDevs(ref Guid ClassGuid, IntPtr Enumerator, IntPtr hwndParent, uint Flags);

    [DllImport("setupapi.dll", SetLastError = true)]
    static extern bool SetupDiEnumDeviceInterfaces(IntPtr DeviceInfoSet, IntPtr DeviceInfoData, ref Guid InterfaceClassGuid, uint MemberIndex, ref SP_DEVICE_INTERFACE_DATA DeviceInterfaceData);

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool SetupDiGetDeviceInterfaceDetail(IntPtr DeviceInfoSet, ref SP_DEVICE_INTERFACE_DATA DeviceInterfaceData, IntPtr DeviceInterfaceDetailData, uint DeviceInterfaceDetailDataSize, out uint RequiredSize, IntPtr DeviceInfoData);

    [DllImport("setupapi.dll", SetLastError = true)]
    static extern bool SetupDiDestroyDeviceInfoList(IntPtr DeviceInfoSet);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern IntPtr CreateFile(string lpFileName, uint dwDesiredAccess, uint dwShareMode, IntPtr lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool CloseHandle(IntPtr hObject);

    public static string[] EnumInterfaces(string guidStr) {
        var res = new List<string>();
        Guid g = new Guid(guidStr);
        IntPtr h = SetupDiGetClassDevs(ref g, IntPtr.Zero, IntPtr.Zero, 0x12); // DIGCF_PRESENT | DIGCF_DEVICEINTERFACE
        if (h == IntPtr.Zero || h == new IntPtr(-1)) return res.ToArray();
        try {
            uint idx = 0;
            while (true) {
                var did = new SP_DEVICE_INTERFACE_DATA();
                did.cbSize = (uint)Marshal.SizeOf(did);
                if (!SetupDiEnumDeviceInterfaces(h, IntPtr.Zero, ref g, idx, ref did)) break;
                uint req = 0;
                SetupDiGetDeviceInterfaceDetail(h, ref did, IntPtr.Zero, 0, out req, IntPtr.Zero);
                if (req > 4) {
                    IntPtr buf = Marshal.AllocHGlobal((int)req);
                    try {
                        Marshal.WriteInt32(buf, IntPtr.Size == 8 ? 8 : 6);
                        if (SetupDiGetDeviceInterfaceDetail(h, ref did, buf, req, out req, IntPtr.Zero)) {
                            string path = Marshal.PtrToStringUni(new IntPtr(buf.ToInt64() + 4));
                            res.Add(path + " (Flags=0x" + did.Flags.ToString("X") + ")");
                        }
                    } finally {
                        Marshal.FreeHGlobal(buf);
                    }
                }
                idx++;
            }
        } finally {
            SetupDiDestroyDeviceInfoList(h);
        }
        return res.ToArray();
    }

    public static string ProbeLink(string path) {
        IntPtr h = CreateFile(path, 0, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
        if (h != new IntPtr(-1) && h != IntPtr.Zero) {
            CloseHandle(h);
            return "OPEN_OK";
        }
        int err = Marshal.GetLastWin32Error();
        return "ERR=" + err;
    }
}
"@ -ErrorAction SilentlyContinue

$ifGuids = [ordered]@{
    'PIL_TZ'        = '{E2EB84C1-4068-4994-A48F-F3AC0D38DC29}'
    'FASTRPC'       = '{E022FF1A-C06C-42D8-94FE-90D876FC0B75}'
    'GLINK'         = '{F9D15453-8335-434C-AA72-FCD925F135F3}'
    'GLINK_CDSP'    = '{DDAE0B76-6595-4469-A254-AD116DC4012A}'
    'TFTP'          = '{107A41BF-EB76-4FB8-A567-E7EF56968BBE}'
    'SENSOR_PD'     = '{7AE0895E-6908-436B-AACB-051FFC9EEB62}'
    'SENSOR_CLASS'  = '{BA1BB692-9B7A-4833-9A1E-525ED134E7E2}'
    'COMPUTE_ACCEL' = '{1024E4C9-47C9-48D3-B4A8-F9DF78523B53}'
    'DXCORE_COMPUTE'= '{B71B0D41-1088-422F-A27C-0250B7D3A988}'
    'DXCORE_GENERIC'= '{D46140C4-ADD7-451B-9E56-06FE8C3B58ED}'
}
foreach ($k in $ifGuids.Keys) {
    $list = @()
    try { $list = [DevIfProbe]::EnumInterfaces($ifGuids[$k]) } catch {}
    if ($list.Count -eq 0) {
        Add-Log ("  {0,-15}: <none>" -f $k)
    } else {
        Add-Log ("  {0,-15}: {1} entries -> {2}" -f $k, $list.Count, ($list -join ' ; '))
    }
}

foreach ($lnk in @('\\.\SUBSYS_ADSP','\\.\SUBSYS_CDSP0','\\.\Dsp\adsprpc-smd','\\.\Dsp\cdsprpc-smd','\\.\Np05jSmmu500','\\.\Np05jStubPep')) {
    $st = ''
    try { $st = [DevIfProbe]::ProbeLink($lnk) } catch { $st = 'EX' }
    Add-Log ("  Link {0,-22}: {1}" -f $lnk, $st)
}

Add-Log ""
Add-Log "=== [5] SMMU / FastRPC / DriverData Files on Disk ==="
foreach ($fp in @(
    'C:\Windows\System32\drivers\np05j_smmu500.sys',
    'C:\Windows\System32\drivers\Np05jSmmuv2.sys',
    'C:\Windows\System32\libadsprpc.dll',
    'C:\Windows\System32\libcdsprpc.dll',
    'C:\Windows\System32\libnspmcdm.dll'
)) {
    if (Test-Path $fp) {
        $fi = Get-Item $fp
        Add-Log ("  EXISTS  {0} | Size={1} | Time={2}" -f $fp, $fi.Length, $fi.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))
    } else {
        Add-Log ("  MISSING {0}" -f $fp)
    }
}

foreach ($dir in @(
    'C:\Windows\System32\DriverData\QUALCOMM\TFTP',
    'C:\Windows\System32\DriverData\Qualcomm\fastRPC',
    'C:\Windows\System32\drivers\DriverData\Qualcomm\TFTP'
)) {
    if (Test-Path $dir) {
        $items = @(Get-ChildItem $dir -Recurse -File -ErrorAction SilentlyContinue)
        Add-Log ("  DIR {0} ({1} files):" -f $dir, $items.Count)
        foreach ($it in ($items | Select-Object -First 35)) {
            Add-Log ("    {0} ({1} B, {2})" -f $it.FullName.Substring($dir.Length), $it.Length, $it.LastWriteTime.ToString('MM-dd HH:mm:ss'))
        }
    } else {
        Add-Log ("  DIR MISSING: " + $dir)
    }
}

Add-Log ""
Add-Log "=== [6] Relevant Services & Kernel Drivers ==="
$svcPat = '^(qcsubsys|qcnspm|qcadsprpc|qctftp|qcpdsr|qcipcrouter|qciommu|qcglink|qcsensor|Sensor|Sensr|Np05j)'
$svcs = @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $svcPat } | Sort-Object Name)
foreach ($s in $svcs) {
    $regStart = ''
    try { $regStart = [string](Get-ItemProperty ("HKLM:\SYSTEM\CurrentControlSet\Services\" + $s.Name) -ErrorAction SilentlyContinue).Start } catch {}
    Add-Log ("  Svc {0,-28}: {1,-10} | Start={2} | {3}" -f $s.Name, $s.Status, $regStart, $s.DisplayName)
}
$drvKeys = @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match $svcPat } | Sort-Object PSChildName)
foreach ($dk in $drvKeys) {
    $p = Get-ItemProperty $dk.PSPath -ErrorAction SilentlyContinue
    if ($p.Type -eq 1 -or $p.Type -eq 2) {
        Add-Log ("  Drv {0,-28}: Type={1} Start={2} Image={3}" -f $dk.PSChildName, $p.Type, $p.Start, $p.ImagePath)
    }
}

Add-Log ""
Add-Log "=== [7] Installed DriverStore OEM Packages (CDSP / NPU / Sensors / FastRPC / Subsys / IOMMU) ==="
$pnpTxt = (& pnputil /enum-drivers) -join "`n"
$blocks = $pnpTxt -split "`r?`n`r?`n"
foreach ($b in $blocks) {
    if ($b -match 'cdsp|nspm|sensor|fastrpc|adsprpc|iommu|subsys|tftp|pdsr|ipcr|glink') {
        $one = (($b -split "`r?`n") | Where-Object { $_.Trim() -ne '' } | ForEach-Object { $_.Trim() }) -join ' | '
        Add-Log ("  " + $one)
    }
}

Add-Log ""
Add-Log "=== [8] Recent System Event Log (CDSP / NPU / Sensors / FastRPC / Subsys / IOMMU) ==="
try {
    $evts = @(Get-WinEvent -FilterHashtable @{ LogName='System'; StartTime=(Get-Date).AddHours(-6) } -MaxEvents 400 -ErrorAction SilentlyContinue |
        Where-Object { $_.Message -match 'QCOM0FA6|QCOM0FF0|QCOM1006|QCOM0693|QCOM1048|QCOM0F5C|QCOM0F82|cdsp|nspm|sensor|fastrpc|qcsubsys|qciommu|smmu' } |
        Select-Object -First 25)
    if ($evts.Count -eq 0) {
        Add-Log "  <no matching System events in last 6h>"
    } else {
        foreach ($e in $evts) {
            $msg = ($e.Message -replace '\r?\n', ' ').Trim()
            if ($msg.Length -gt 220) { $msg = $msg.Substring(0, 220) + '...' }
            Add-Log ("  {0} {1} [{2}] {3}" -f $e.TimeCreated.ToString('HH:mm:ss'), $e.ProviderName, $e.Id, $msg)
        }
    }
} catch {
    Add-Log ("  Event log query failed: " + $_.Exception.Message)
}

[System.IO.File]::WriteAllText($OutFile, $sb.ToString(), [System.Text.Encoding]::UTF8)
Add-Log ""
Add-Log ("Saved report to: " + $OutFile)
"""


def main() -> None:
    # Strict syntax / encoding hygiene checks
    DIAG_PS1.encode("ascii")  # pure 7-bit ASCII
    cmd_crlf = RUN_CMD.replace("\r\n", "\n").replace("\n", "\r\n")
    for i, line in enumerate(cmd_crlf.split("\r\n"), 1):
        s = line.strip()
        if s.lower().startswith("echo ") and not s.lower().startswith("echo."):
            body = s[5:]
            # Ignore escaped %% and make sure no raw |, &, <, > in echo lines
            for bad in ("|", "&", "<", ">"):
                assert bad not in body, f"Unescaped {bad!r} in .cmd echo line {i}: {line!r}"
    ps1_crlf = DIAG_PS1.replace("\r\n", "\n").replace("\n", "\r\n")

    OUT_ZIP.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(OUT_ZIP, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("NP05J_NPU_Sensors_Diag/Run_NPU_Sensors_Diag.cmd", cmd_crlf.encode("ascii"))
        zf.writestr("NP05J_NPU_Sensors_Diag/diag_npu_sensors.ps1", ps1_crlf.encode("ascii"))

    raw = OUT_ZIP.read_bytes()
    md5 = hashlib.md5(raw).hexdigest()
    sha256 = hashlib.sha256(raw).hexdigest()
    print(f"[PASS] Built {OUT_ZIP} ({len(raw):,} B)")
    print(f"       MD5    = {md5}")
    print(f"       SHA256 = {sha256}")


if __name__ == "__main__":
    main()
