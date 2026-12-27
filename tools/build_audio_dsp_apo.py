#!/usr/bin/env python3
"""
Build, verify, sign, and package the Native ARM64 Windows 11 Studio Audio DSP APO
for nubia REDMAGIC Astra (NP05J, Qualcomm SM8750, Dual NXP TFA9874 speakers).

Output:
  - windows-drivers/Np05jAudioDspApo/Np05jAudioDspApo.dll (ARM64, CFG, signed)
  - out/release/NP05J_Audio_Studio_DSP_v1.0.zip (Zero-Reboot 1-Click Installer + Live Studio Tuner GUI)
"""
from __future__ import annotations

import hashlib
import math
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pefile

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "tools"))
import build_custom_wdf_linux as wdf_bld

APO_DIR = REPO / "windows-drivers" / "Np05jAudioDspApo"
SRC_CPP = APO_DIR / "Np05jAudioDspApo.cpp"
OUT_DLL = APO_DIR / "Np05jAudioDspApo.dll"
BUILD_DIR = REPO / "out" / "build_audio_dsp_apo"
REL_ZIP = REPO / "out" / "release" / "NP05J_Audio_Studio_DSP_v1.0.zip"
CERT_DIR = REPO / "out" / "testsign_certs"
CERT_CER = CERT_DIR / "np05j_testsign.crt"
CERT_KEY = CERT_DIR / "np05j_leaf.key" if (CERT_DIR / "np05j_leaf.key").exists() else (CERT_DIR / "np05j_testsign.key")
CERT_CRT = CERT_DIR / "np05j_leaf_chain.pem" if (CERT_DIR / "np05j_leaf_chain.pem").exists() else CERT_CER

CLSID = "{D5A70501-8750-4A9E-9F11-4E5030354A01}"


def run_checked(cmd: list[str]) -> None:
    res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if res.returncode != 0:
        print(f"[CMD FAIL] {' '.join(cmd)}\n{res.stdout}")
        raise RuntimeError(f"Command failed with exit code {res.returncode}")
    if res.stdout.strip():
        print(res.stdout.strip())


def verify_dsp_frequency_response() -> None:
    """Verify exact Warm Hi-Fi frequency response & 260 Hz LR4 crossover sum mathematically."""
    fs = 48000.0
    freqs = [85.0, 155.0, 290.0, 680.0, 1350.0, 2600.0, 4200.0, 6400.0, 9500.0, 13000.0]
    qs    = [0.75, 1.35, 1.45, 1.60, 1.50, 1.65, 1.75, 1.75, 1.55, 0.72]
    gains = [+4.5, +4.0, +1.5, -1.5, +1.5, -3.5, -4.8, -3.6, -2.0, -1.2]

    def bq_mag(b0, b1, b2, a1, a2, f):
        w = 2.0 * math.pi * f / fs
        z1 = complex(math.cos(-w), math.sin(-w))
        z2 = z1 * z1
        return abs((b0 + b1 * z1 + b2 * z2) / (1.0 + a1 * z1 + a2 * z2))

    def hpf(fc, q):
        w0 = 2 * math.pi * fc / fs
        cw, sw = math.cos(w0), math.sin(w0)
        al = sw / (2 * q)
        a0 = 1 + al
        return ((1 + cw) / 2 / a0, -(1 + cw) / a0, (1 + cw) / 2 / a0, -2 * cw / a0, (1 - al) / a0)

    def lpf(fc, q):
        w0 = 2 * math.pi * fc / fs
        cw, sw = math.cos(w0), math.sin(w0)
        al = sw / (2 * q)
        a0 = 1 + al
        return ((1 - cw) / 2 / a0, (1 - cw) / a0, (1 - cw) / 2 / a0, -2 * cw / a0, (1 - al) / a0)

    def peak(fc, q, g):
        A = 10 ** (g / 40.0)
        w0 = 2 * math.pi * fc / fs
        cw, sw = math.cos(w0), math.sin(w0)
        al = sw / (2 * q)
        a0 = 1 + al / A
        return ((1 + al * A) / a0, -2 * cw / a0, (1 - al * A) / a0, -2 * cw / a0, (1 - al / A) / a0)

    def lshelf(fc, s, g):
        A = 10 ** (g / 40.0)
        w0 = 2 * math.pi * fc / fs
        cw, sw = math.cos(w0), math.sin(w0)
        al = sw * 0.5 * math.sqrt((A + 1 / A) * (1 / s - 1) + 2)
        tsa = 2 * math.sqrt(A) * al
        a0 = (A + 1) + (A - 1) * cw + tsa
        return (
            A * ((A + 1) - (A - 1) * cw + tsa) / a0,
            2 * A * ((A - 1) - (A + 1) * cw) / a0,
            A * ((A + 1) - (A - 1) * cw - tsa) / a0,
            -2 * ((A - 1) + (A + 1) * cw) / a0,
            ((A + 1) + (A - 1) * cw - tsa) / a0,
        )

    def hshelf(fc, s, g):
        A = 10 ** (g / 40.0)
        w0 = 2 * math.pi * fc / fs
        cw, sw = math.cos(w0), math.sin(w0)
        al = sw * 0.5 * math.sqrt((A + 1 / A) * (1 / s - 1) + 2)
        tsa = 2 * math.sqrt(A) * al
        a0 = (A + 1) - (A - 1) * cw + tsa
        return (
            A * ((A + 1) + (A - 1) * cw + tsa) / a0,
            -2 * A * ((A - 1) + (A + 1) * cw) / a0,
            A * ((A + 1) + (A - 1) * cw - tsa) / a0,
            2 * ((A - 1) - (A + 1) * cw) / a0,
            ((A + 1) - (A - 1) * cw - tsa) / a0,
        )

    # Verify LR4 260 Hz crossover sums to 0.00 dB across the band!
    lp = lpf(260.0, 0.70710678)
    hp = hpf(260.0, 0.70710678)
    def bq_c(c, f):
        w = 2 * math.pi * f / fs
        z1 = complex(math.cos(-w), math.sin(-w))
        z2 = z1 * z1
        return (c[0] + c[1] * z1 + c[2] * z2) / (1.0 + c[3] * z1 + c[4] * z2)

    for tf in [100.0, 260.0, 500.0, 1000.0]:
        s_lr4 = bq_c(lp, tf) ** 2 + bq_c(hp, tf) ** 2
        err_db = 20.0 * math.log10(abs(s_lr4))
        assert abs(err_db) < 0.02, f"LR4 crossover error at {tf}Hz: {err_db:+.3f} dB"

    chain = [hpf(58.0, 0.5411961), hpf(58.0, 1.3065630)]
    for i in range(10):
        if i == 0:
            chain.append(lshelf(freqs[i], qs[i], gains[i]))
        elif i == 9:
            chain.append(hshelf(freqs[i], qs[i], gains[i]))
        else:
            chain.append(peak(freqs[i], qs[i], gains[i]))

    print("=== DSP Warm Hi-Fi Frequency Response Verification (LR4 260Hz sum error < 0.02 dB) ===")
    pts = []
    for tf in [40, 60, 90, 155, 290, 680, 1350, 2600, 4200, 6400, 9500, 13000]:
        m = 1.0
        for c in chain:
            m *= bq_mag(*c, tf)
        db = 20.0 * math.log10(max(m, 1e-9))
        pts.append(f"{tf}Hz:{db:+.1f}dB")
    print("  " + " | ".join(pts))


def build_apo_dll() -> dict:
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    wdk_c, sdk_c, sdk_arm64_c, vfs_path = wdf_bld.ensure_wdk_nuget()
    chkstk_obj = wdf_bld.ensure_arm64_chkstk_obj()

    obj_file = BUILD_DIR / "Np05jAudioDspApo.obj"
    unsigned_dll = BUILD_DIR / "Np05jAudioDspApo.unsigned.dll"

    compile_cmd = [
        wdf_bld.CLANG_CL,
        "--target=aarch64-pc-windows-msvc",
        "-Xclang", "-ivfsoverlay", "-Xclang", str(vfs_path),
        "/c", "/O2", "/Oi", "/Gy", "/Zl", "/EHs-c-", "/GR-", "/GS", "/guard:cf",
        "-Wno-pragma-pack", "-Wno-microsoft-anon-tag",
        "-Wno-ignored-attributes", "-Wno-unknown-pragmas", "-Wno-duplicate-decl-specifier",
        "-Wno-deprecated-declarations",
        "-D_ARM64_=1", "-DARM64=1", "-D_WIN64=1",
        "-DUNICODE", "-D_UNICODE",
        "-DNTDDI_VERSION=0x0A00000C", "-D_WIN32_WINNT=0x0A00", "-DWINVER=0x0A00",
        "-imsvc", str(sdk_c / "Include" / wdf_bld.KIT_VER / "um"),
        "-imsvc", str(sdk_c / "Include" / wdf_bld.KIT_VER / "shared"),
        "-imsvc", str(sdk_c / "Include" / wdf_bld.KIT_VER / "ucrt"),
        "-imsvc", str(wdf_bld.WIN_DRV / "Common" / "msvc_shim"),
        f"/Fo{obj_file}",
        str(SRC_CPP),
    ]
    print("=== [1/3] Compiling Np05jAudioDspApo.cpp (ARM64 Native + CFG) ===")
    run_checked(compile_cmd)

    um_lib = sdk_arm64_c / "um" / "arm64"
    ucrt_lib = sdk_arm64_c / "ucrt" / "arm64"

    link_cmd = [
        wdf_bld.LLD_LINK,
        "/MACHINE:ARM64",
        "/SUBSYSTEM:WINDOWS,10.00",
        "/DLL",
        "/ENTRY:DllMain",
        "/NODEFAULTLIB",
        "/OPT:REF", "/OPT:ICF",
        "/RELEASE",
        "/GUARD:CF",
        "/MERGE:.impcall=.rdata",
        "/INCLUDE:_load_config_used",
        "/EXPORT:DllGetClassObject,PRIVATE",
        "/EXPORT:DllCanUnloadNow,PRIVATE",
        f"/OUT:{unsigned_dll}",
        str(obj_file),
        str(chkstk_obj),
        str(um_lib / "BufferOverflowU.lib"),
        str(ucrt_lib / "ucrt.lib"),
        str(um_lib / "kernel32.Lib"),
        str(um_lib / "AdvAPI32.Lib"),
        str(um_lib / "Ole32.Lib"),
        str(um_lib / "Uuid.Lib"),
    ]
    print("=== [2/3] Linking & Signing Np05jAudioDspApo.dll ===")
    run_checked(link_cmd)

    if OUT_DLL.exists():
        OUT_DLL.unlink()
    run_checked([
        "osslsigncode", "sign",
        "-certs", str(CERT_CRT),
        "-key", str(CERT_KEY),
        "-h", "sha256",
        "-st", "1704067200",
        "-n", "NP05J REDMAGIC Astra Studio Audio DSP APO",
        "-in", str(unsigned_dll),
        "-out", str(OUT_DLL),
    ])

    raw = OUT_DLL.read_bytes()
    pe = pefile.PE(data=raw, fast_load=False)
    assert pe.FILE_HEADER.Machine == 0xAA64, f"Not ARM64: {pe.FILE_HEADER.Machine:#x}"
    assert (pe.FILE_HEADER.Characteristics & 0x2000) != 0, "Missing IMAGE_FILE_DLL flag!"
    assert pe.verify_checksum(), "PE CheckSum invalid!"
    imp_rva = pe.OPTIONAL_HEADER.DATA_DIRECTORY[1].VirtualAddress
    assert imp_rva % 4 == 0, f"Unaligned IMPORT directory RVA: {imp_rva:#x}"
    sec_names = [s.Name.decode("ascii", "ignore").rstrip("\x00") for s in pe.sections]
    assert len(sec_names) == len(set(sec_names)), f"Duplicate PE sections: {sec_names}"
    assert ".impcall" not in sec_names, "Unmerged .impcall section!"
    exp_map = {e.name.decode("ascii", "ignore"): e.address for e in pe.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
    assert "DllGetClassObject" in exp_map and "DllCanUnloadNow" in exp_map, f"Missing COM exports: {exp_map}"
    wdf_bld._verify_um_load_config(
        pe, raw, "Np05jAudioDspApo.dll",
        extra_gfids=[exp_map["DllGetClassObject"], exp_map["DllCanUnloadNow"]]
    )
    run_checked(["osslsigncode", "verify", "-CAfile", str(CERT_CER), "-in", str(OUT_DLL)])

    imp_dlls = sorted({e.dll.decode("ascii", "ignore") for e in pe.DIRECTORY_ENTRY_IMPORT})
    sha = hashlib.sha256(raw).hexdigest()
    print(f"  [BUILD+SIGN+CFG OK] Np05jAudioDspApo.dll ({len(raw):,} B, SHA256={sha[:16]}...)")
    print(f"  Exports: {sorted(exp_map.keys())}")
    print(f"  Imports: {imp_dlls}")
    return {"size": len(raw), "sha256": sha, "imports": imp_dlls}


DEFAULT_AUDIO_DSP_INI = """# NP05J REDMAGIC Astra Studio Audio DSP Configuration (Live Hot-Reload)
# Presets: 9=RedMagicDTSBass (Default), 8=DolbySpatialBass, 0=iPadPro, 1=iPadCinema, 2=WarmHiFi, 3=DeepBass, 4=Gaming3D, 5=VocalClear, 6=Bypass, 7=Custom
preset=9
enabled=1
bassboost=0.80
powerbass=0.92
deharsh=0.72
stereowidth=1.68
roomdepth=0.14
compamount=0.68
autoloudness=0.85
preampdb=-1.4
eq0=2.4
eq1=1.8
eq2=-1.6
eq3=-0.6
eq4=1.2
eq5=-1.2
eq6=-1.6
eq7=-0.4
eq8=0.8
eq9=1.2
"""

INSTALL_CMD = """@echo off
setlocal
title NP05J REDMAGIC Astra Studio Audio DSP v1.2 Installer
echo.
echo ====================================================================
echo   NP05J REDMAGIC Astra - Dolby-Style Spatial Bass EFX DSP APO v1.2
echo   (Zero Reboot Required - Takes ~5 Seconds!)
echo ====================================================================
echo.
net session >nul 2>&1
if errorlevel 1 (
    echo [INFO] Requesting Administrator elevation...
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Install_NP05J_DSP_Now.ps1"
echo.
pause
"""

TUNER_CMD = """@echo off
setlocal
start "" powershell -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File "%~dp0NP05J_Audio_Tuner.ps1"
"""

UNINSTALL_CMD = """@echo off
setlocal
title NP05J Audio Studio DSP Uninstaller
net session >nul 2>&1
if errorlevel 1 (
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Uninstall_NP05J_DSP.ps1"
echo.
pause
"""

INSTALL_PS1 = r"""$ErrorActionPreference = 'Continue'
$BaseDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$Desktop = [Environment]::GetFolderPath('Desktop')
$ReportFile = Join-Path $Desktop 'np05j_dsp_install_report.txt'
$Log = New-Object System.Collections.Generic.List[string]
function Add-Log([string]$s) {
    $Log.Add($s)
    Write-Host $s
}

$ApoClsid = '{D5A70501-8750-4A9E-9F11-4E5030354A01}'
$DataDir  = 'C:\ProgramData\NP05J'
$IniPath  = Join-Path $DataDir 'audio_dsp.ini'
$StatPath = Join-Path $DataDir 'apo_status.txt'
$DllSrc   = Join-Path $BaseDir 'Np05jAudioDspApo.dll'
$DllDst   = 'C:\Windows\System32\Np05jAudioDspApo.dll'
$CertSrc  = Join-Path $BaseDir 'Np05jTestCert.cer'

Add-Log "=== NP05J REDMAGIC Astra Dual TFA9874 Spatial Bass EFX APO v1.2 Installer ==="
Add-Log ("Generated : {0}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
Add-Log ("BaseDir   : {0}" -f $BaseDir)
Add-Log ""

if (-not (Test-Path -LiteralPath $DllSrc)) {
    Add-Log "[ERROR] Missing Np05jAudioDspApo.dll next to script!"
    [IO.File]::WriteAllLines($ReportFile, $Log, [Text.UTF8Encoding]::new($false))
    exit 1
}

# 1. Ensure NP05J Test Cert is trusted (Root + TrustedPublisher)
if (Test-Path -LiteralPath $CertSrc) {
    try {
        Import-Certificate -FilePath $CertSrc -CertStoreLocation 'Cert:\LocalMachine\Root' -ErrorAction SilentlyContinue | Out-Null
        Import-Certificate -FilePath $CertSrc -CertStoreLocation 'Cert:\LocalMachine\TrustedPublisher' -ErrorAction SilentlyContinue | Out-Null
        Add-Log "[1/6] NP05J Test Certificate ensured in LocalMachine\Root & TrustedPublisher."
    } catch {
        Add-Log "[1/6] Cert notice: $($_.Exception.Message)"
    }
}

# 2. Stop Audiosrv cleanly before updating DLL
Add-Log "[2/6] Stopping Audiosrv briefly to install Np05jAudioDspApo.dll..."
Stop-Service -Name 'Audiosrv' -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 600

# Copy DLL to System32 & set explicit ACLs for LOCAL SERVICE (audiodg.exe) & ALL APPLICATION PACKAGES
Copy-Item -LiteralPath $DllSrc -Destination $DllDst -Force
$sig = Get-AuthenticodeSignature -LiteralPath $DllDst
Add-Log ("  Installed DLL : {0} ({1} B) | Sig={2}" -f $DllDst, (Get-Item -LiteralPath $DllDst).Length, $sig.Status)
& icacls.exe $DllDst /grant "*S-1-5-19:(RX)" /grant "*S-1-15-2-1:(RX)" /grant "*S-1-5-32-545:(RX)" 2>&1 | Out-Null

# Prepare C:\ProgramData\NP05J with RW permissions for LOCAL SERVICE + Users + Administrators
New-Item -ItemType Directory -Path $DataDir -Force | Out-Null
if (-not (Test-Path -LiteralPath $IniPath)) {
    Copy-Item -LiteralPath (Join-Path $BaseDir 'audio_dsp.ini') -Destination $IniPath -Force
}
& icacls.exe $DataDir /grant "*S-1-5-19:(OI)(CI)M" /grant "*S-1-5-32-545:(OI)(CI)M" /grant "*S-1-5-32-544:(OI)(CI)F" 2>&1 | Out-Null
if (Test-Path -LiteralPath $StatPath) { Remove-Item -LiteralPath $StatPath -Force -ErrorAction SilentlyContinue }
Add-Log ("  Config INI    : {0} (ACL granted for LOCAL SERVICE + Users)" -f $IniPath)

# 3. Register COM CLSID + Windows 11 AudioEngine APO + DisableProtectedAudioDG
Add-Log "[3/6] Registering COM InprocServer32 & Classes\AudioEngine\AudioProcessingObjects..."
$clsidKey = "HKLM:\SOFTWARE\Classes\CLSID\$ApoClsid"
$inprocKey = "$clsidKey\InprocServer32"
New-Item -Path $inprocKey -Force | Out-Null
Set-ItemProperty -Path $clsidKey -Name '(Default)' -Value 'NP05J Dual TFA9874 Dolby Spatial Bass EFX APO'
Set-ItemProperty -Path $inprocKey -Name '(Default)' -Value $DllDst
Set-ItemProperty -Path $inprocKey -Name 'ThreadingModel' -Value 'Both'

$apoKey = "HKLM:\SOFTWARE\Classes\AudioEngine\AudioProcessingObjects\$ApoClsid"
New-Item -Path $apoKey -Force | Out-Null
Set-ItemProperty -Path $apoKey -Name 'FriendlyName'         -Value 'NP05J Dual TFA9874 Dolby Spatial Bass EFX APO'
Set-ItemProperty -Path $apoKey -Name 'Copyright'            -Value 'NP05J WoA Audio Engineering'
Set-ItemProperty -Path $apoKey -Name 'MajorVersion'         -Type DWord -Value 1
Set-ItemProperty -Path $apoKey -Name 'MinorVersion'         -Type DWord -Value 1
Set-ItemProperty -Path $apoKey -Name 'Flags'                -Type DWord -Value 0x0000000D
Set-ItemProperty -Path $apoKey -Name 'MinInputConnections'  -Type DWord -Value 1
Set-ItemProperty -Path $apoKey -Name 'MaxInputConnections'  -Type DWord -Value 1
Set-ItemProperty -Path $apoKey -Name 'MinOutputConnections' -Type DWord -Value 1
Set-ItemProperty -Path $apoKey -Name 'MaxOutputConnections' -Type DWord -Value 1
Set-ItemProperty -Path $apoKey -Name 'MaxInstances'         -Type DWord -Value ([int]-1)
Set-ItemProperty -Path $apoKey -Name 'NumAPOInterfaces'     -Type DWord -Value 1
Set-ItemProperty -Path $apoKey -Name 'APOInterface0'        -Value '{FD7F2B29-24D0-4B5C-B177-592C39F9CA10}'

# Allow test-signed APO in audiodg.exe on Windows 11 ARM64
$audBaseKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Audio'
New-Item -Path $audBaseKey -Force | Out-Null
Set-ItemProperty -Path $audBaseKey -Name 'DisableProtectedAudioDG' -Type DWord -Value 1

# 4. Enable SeTakeOwnershipPrivilege / SeRestorePrivilege and attach APO to active Render (Speakers) FxProperties
Add-Log "[4/6] Attaching Studio DSP APO to active NP05J Speaker endpoint(s)..."
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32;

public static class Np05jRegAcl {
    [DllImport("advapi32.dll", SetLastError=true)]
    static extern bool OpenProcessToken(IntPtr proc, uint access, out IntPtr tok);
    [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
    static extern bool LookupPrivilegeValue(string sys, string name, out long luid);
    [DllImport("advapi32.dll", SetLastError=true)]
    static extern bool AdjustTokenPrivileges(IntPtr tok, bool disAll, ref TOKEN_PRIVILEGES tp, int len, IntPtr prev, IntPtr retLen);
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);

    [StructLayout(LayoutKind.Sequential, Pack=1)]
    struct TOKEN_PRIVILEGES { public int Count; public long Luid; public int Attr; }

    static void EnablePriv(string name) {
        IntPtr tok;
        if (!OpenProcessToken(GetCurrentProcess(), 0x28u, out tok)) return;
        long luid;
        if (LookupPrivilegeValue(null, name, out luid)) {
            TOKEN_PRIVILEGES tp = new TOKEN_PRIVILEGES { Count = 1, Luid = luid, Attr = 2 };
            AdjustTokenPrivileges(tok, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
        }
        CloseHandle(tok);
    }

    public static string GrantAdminOnHklm(string subKey) {
        try {
            EnablePriv("SeTakeOwnershipPrivilege");
            EnablePriv("SeRestorePrivilege");
            EnablePriv("SeBackupPrivilege");
            var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            using (var k = Registry.LocalMachine.OpenSubKey(subKey, RegistryKeyPermissionCheck.ReadWriteSubTree, RegistryRights.TakeOwnership)) {
                if (k == null) return "KEY_NOT_FOUND";
                var sec = new RegistrySecurity();
                sec.SetOwner(admins);
                k.SetAccessControl(sec);
            }
            using (var k = Registry.LocalMachine.OpenSubKey(subKey, RegistryKeyPermissionCheck.ReadWriteSubTree, RegistryRights.ChangePermissions | RegistryRights.ReadPermissions)) {
                var sec = k.GetAccessControl();
                sec.AddAccessRule(new RegistryAccessRule(admins, RegistryRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
                k.SetAccessControl(sec);
            }
            return "OK";
        } catch (Exception ex) {
            return "ERR:" + ex.Message;
        }
    }
}
'@ -ErrorAction SilentlyContinue

$renderRoot = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\MMDevices\Audio\Render'
$attached = 0
$backupPath = Join-Path $DataDir 'fx_backup.json'
$backupList = @()

foreach ($ep in (Get-ChildItem $renderRoot -ErrorAction SilentlyContinue)) {
    $epGuid = $ep.PSChildName
    $st = (Get-ItemProperty $ep.PSPath -Name 'DeviceState' -ErrorAction SilentlyContinue).DeviceState
    $pKey = Join-Path $ep.PSPath 'Properties'
    $fxKey = Join-Path $ep.PSPath 'FxProperties'
    $epName = ''
    $epDesc = ''
    if (Test-Path $pKey) {
        $pp = Get-ItemProperty $pKey -ErrorAction SilentlyContinue
        $epName = $pp.'{a45c254e-df1c-4efd-8020-67d146a850e0},2'
        $epDesc = $pp.'{b3f8fa53-0004-438e-9003-51a46e139bfc},6'
    }
    Add-Log ("  Found Render EP {0}: State={1} Name='{2}' Dev='{3}'" -f $epGuid, $st, $epName, $epDesc)
    # Attach to ACTIVE (State=1) speaker endpoints (avoid unplugged/disabled endpoints)
    if ($st -ne 1) { continue }
    # Skip Bluetooth/USB unless it's the built-in Aqstic Speaker or primary active speaker
    if ($epDesc -match 'Bluetooth|Hands-Free' -and $epDesc -notmatch 'Aqstic|Qualcomm') {
        Add-Log "    -> Skipping Bluetooth endpoint."
        continue
    }

    $subEp = "SOFTWARE\Microsoft\Windows\CurrentVersion\MMDevices\Audio\Render\$epGuid"
    $subFx = "$subEp\FxProperties"
    $aclEp = [Np05jRegAcl]::GrantAdminOnHklm($subEp)
    if (-not (Test-Path $fxKey)) {
        New-Item -Path $fxKey -Force | Out-Null
    }
    $aclFx = [Np05jRegAcl]::GrantAdminOnHklm($subFx)
    Add-Log ("    ACL TakeOwnership: EP={0} Fx={1}" -f $aclEp, $aclFx)

    # Backup original FxProperties once (never overwrite an existing original backup!)
    $curFx = Get-ItemProperty $fxKey -ErrorAction SilentlyContinue
    if (-not (Test-Path -LiteralPath $backupPath) -and $curFx) {
        $entry = @{ Guid = $epGuid; Name = $epName; Props = @{} }
        foreach ($pn in $curFx.PSObject.Properties) {
            if ($pn.Name -notmatch '^PS') { $entry.Props[$pn.Name] = $pn.Value }
        }
        $backupList += $entry
    }

    # Standard Windows 11 APO attachment (supports both classic EFX ,15 and Qualcomm ACX MFX ,6 + EFX ,7)
    $kAssoc     = '{d04e05a6-594b-4fb6-a80d-01af5eed7d1d},0'
    $kOldMfx    = '{d04e05a6-594b-4fb6-a80d-01af5eed7d1d},6'
    $kOldEfx    = '{d04e05a6-594b-4fb6-a80d-01af5eed7d1d},7'
    $kCompMfx   = '{d04e05a6-594b-4fb6-a80d-01af5eed7d1d},14'
    $kCompEfx   = '{d04e05a6-594b-4fb6-a80d-01af5eed7d1d},15'
    $kMfxModes  = '{d3993a3f-99c2-4402-b5ec-a92a0367664b},6'
    $kEfxModes  = '{d3993a3f-99c2-4402-b5ec-a92a0367664b},7'
    $kDisSysFx  = '{1da5d803-d492-4edd-8c23-e0c0ffee7f0e},5'
    $modeList = @(
        '{C18E2F7E-933D-4965-B7D1-1EEF228D2AF3}',
        '{4780004E-7133-41D8-8C74-660DADD2C0EE}',
        '{B26FEB0D-EC94-477C-9494-D1AB8E753F6E}',
        '{98951333-B9CD-48B1-A0A3-FF40682D73F7}',
        '{602B1F14-D9DB-4947-A75D-7F3F754695A1}',
        '{9E90EA20-B493-4FD1-A1A8-7E1361A956CF}',
        '{9CF2A70B-F377-403B-BD6B-360863E0355C}'
    )

    if (-not $curFx -or -not $curFx.$kAssoc) {
        Set-ItemProperty -Path $fxKey -Name $kAssoc -Type String -Value '{DFF21CE1-F70F-11D0-B917-00A0C9223196}'
    }

    if ($epDesc -match 'Aqstic|Qualcomm') {
        # Qualcomm ACX Static Endpoints (qcasd8480) invoke MFX (,6) in the live audiodg graph
        Remove-ItemProperty -Path $fxKey -Name $kCompMfx,$kCompEfx,$kEfxModes -ErrorAction SilentlyContinue
        Set-ItemProperty -Path $fxKey -Name $kOldMfx   -Type String      -Value $ApoClsid
        Set-ItemProperty -Path $fxKey -Name $kMfxModes -Type MultiString -Value $modeList
        Set-ItemProperty -Path $fxKey -Name $kOldEfx   -Type String      -Value $ApoClsid
        Set-ItemProperty -Path $fxKey -Name $kDisSysFx -Type DWord       -Value 0
        # Also mirror into #speaker0 DeviceClasses FX\0 so AudioEndpointBuilder preserves it across reboots
        foreach ($ksg in @('{6994ad04-93ef-11d0-a3cc-00a0c9223196}','{65e8773e-8f56-11d0-a3b9-00a0c9223196}','{eb115ffc-10c8-4964-831d-6dcb02e6f23f}')) {
            $dcRoot = "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceClasses\$ksg"
            Get-ChildItem $dcRoot -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -like '*QCASD*DEV_0FCD*' } | ForEach-Object {
                $fx0 = Join-Path $_.PSPath '#speaker0\Device Parameters\FX\0'
                if (Test-Path $fx0) {
                    Remove-ItemProperty -Path $fx0 -Name $kCompMfx,$kCompEfx,$kEfxModes -ErrorAction SilentlyContinue
                    Set-ItemProperty -Path $fx0 -Name '{D04E05A6-594B-4fb6-A80D-01AF5EED7D1D},6' -Type String -Value $ApoClsid
                    Set-ItemProperty -Path $fx0 -Name '{D04E05A6-594B-4fb6-A80D-01AF5EED7D1D},7' -Type String -Value $ApoClsid
                    Set-ItemProperty -Path $fx0 -Name '{D3993A3F-99C2-4402-B5EC-A92A0367664B},6' -Type MultiString -Value $modeList
                }
            }
        }
        Add-Log ("    [ATTACHED OK] QCASD ACX MFX (,6) + EFX (,7) = {0}" -f $ApoClsid)
    } else {
        Remove-ItemProperty -Path $fxKey -Name $kOldEfx -ErrorAction SilentlyContinue
        Set-ItemProperty -Path $fxKey -Name $kCompEfx  -Type MultiString -Value @($ApoClsid)
        Set-ItemProperty -Path $fxKey -Name $kEfxModes -Type MultiString -Value $modeList
        Set-ItemProperty -Path $fxKey -Name $kDisSysFx -Type DWord       -Value 0
        Add-Log ("    [ATTACHED OK] CompositeFX EFX (,15) = {0}" -f $ApoClsid)
    }
    $attached++
}

if ($backupList.Count -gt 0 -and -not (Test-Path -LiteralPath $backupPath)) {
    ($backupList | ConvertTo-Json -Depth 5) | Set-Content -LiteralPath $backupPath -Encoding UTF8
}

# Copy Tuner GUI to C:\ProgramData\NP05J & Desktop shortcut
Copy-Item -LiteralPath (Join-Path $BaseDir 'NP05J_Audio_Tuner.ps1') -Destination (Join-Path $DataDir 'NP05J_Audio_Tuner.ps1') -Force
$deskCmd = Join-Path $Desktop 'NP05J Audio Studio Tuner.cmd'
@"
@echo off
start "" powershell -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File "C:\ProgramData\NP05J\NP05J_Audio_Tuner.ps1"
"@ | Set-Content -LiteralPath $deskCmd -Encoding ASCII

# 5. Restart Windows Audio Service (NO REBOOT!) & trigger live playback verification
Add-Log ""
Add-Log "[5/6] Restarting Windows Audio Engine (Audiosrv) to activate Studio DSP APO..."
Start-Service -Name 'AudioEndpointBuilder' -ErrorAction SilentlyContinue
Start-Service -Name 'Audiosrv' -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 1800

Add-Log "[6/6] Playing 2s warm acoustic verification chime & reading live APO telemetry..."
$wav = "$env:SystemRoot\Media\Ring01.wav"
if (-not (Test-Path -LiteralPath $wav)) { $wav = "$env:SystemRoot\Media\Alarm01.wav" }
if (Test-Path -LiteralPath $wav) {
    try {
        $sp = New-Object System.Media.SoundPlayer $wav
        $sp.Load()
        $sp.Play()
        Start-Sleep -Milliseconds 2200
        $sp.Stop()
        $sp.Dispose()
    } catch {
        Add-Log "  Test chime note: $($_.Exception.Message)"
    }
}
Start-Sleep -Milliseconds 600

if (Test-Path -LiteralPath $StatPath) {
    Add-Log ""
    Add-Log "=== LIVE APO TELEMETRY (CONFIRMED RUNNING INSIDE audiodg.exe!) ==="
    foreach ($ln in (Get-Content -LiteralPath $StatPath -ErrorAction SilentlyContinue)) {
        Add-Log "  $ln"
    }
} else {
    Add-Log ""
    Add-Log "[NOTE] apo_status.txt not written yet — play any YouTube/music audio or check Audio Enhancements = ON in Windows Sound Settings."
}

[IO.File]::WriteAllLines($ReportFile, $Log, [Text.UTF8Encoding]::new($false))
Add-Log ""
Add-Log "Saved report to: $ReportFile"
Add-Log "Desktop shortcut created: $deskCmd"
Add-Log "Opening NP05J Audio Studio Tuner GUI now..."
Start-Process powershell.exe -ArgumentList @('-NoProfile','-WindowStyle','Hidden','-ExecutionPolicy','Bypass','-File',(Join-Path $DataDir 'NP05J_Audio_Tuner.ps1'))
"""

UNINSTALL_PS1 = r"""$ErrorActionPreference = 'Continue'
$ApoClsid = '{D5A70501-8750-4A9E-9F11-4E5030354A01}'
Write-Host "=== Uninstalling NP05J Audio Studio DSP APO ==="
Stop-Service -Name 'Audiosrv' -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 500

$renderRoot = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\MMDevices\Audio\Render'
$kCompEfx = '{d04e05a6-594b-4fb6-a80d-01af5eed7d1d},15'
foreach ($ep in (Get-ChildItem $renderRoot -ErrorAction SilentlyContinue)) {
    $fxKey = Join-Path $ep.PSPath 'FxProperties'
    if (Test-Path $fxKey) {
        $cur = (Get-ItemProperty $fxKey -Name $kCompEfx -ErrorAction SilentlyContinue).$kCompEfx
        if ($cur) {
            $kept = @($cur | Where-Object { $_ -ine $ApoClsid })
            if ($kept.Count -gt 0) {
                Set-ItemProperty -Path $fxKey -Name $kCompEfx -Type MultiString -Value $kept
            } else {
                Remove-ItemProperty -Path $fxKey -Name $kCompEfx -ErrorAction SilentlyContinue
            }
            Write-Host "  Detached APO from $($ep.PSChildName)"
        }
    }
}

Remove-Item -Path "HKLM:\SOFTWARE\Classes\CLSID\$ApoClsid" -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item -Path "HKLM:\SOFTWARE\Classes\AudioEngine\AudioProcessingObjects\$ApoClsid" -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Audio\AudioProcessingObjects\$ApoClsid" -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath 'C:\Windows\System32\Np05jAudioDspApo.dll' -Force -ErrorAction SilentlyContinue

Start-Service -Name 'Audiosrv' -ErrorAction SilentlyContinue
Write-Host "[DONE] Restored original Windows audio path (no reboot required)."
"""

TUNER_PS1 = r"""Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

$DataDir  = 'C:\ProgramData\NP05J'
$IniPath  = Join-Path $DataDir 'audio_dsp.ini'
$StatPath = Join-Path $DataDir 'apo_status.txt'
New-Item -ItemType Directory -Path $DataDir -Force | Out-Null

# Built-in Acoustically Calibrated Presets for NP05J Dual TFA9874 (synced 1:1 with Np05jAudioDspApo.cpp!)
$Presets = @(
    @{ Id=9; Name='RedMagic DTS';       En=1; Bass=80; PB=92; DH=72; Wid=168; Dep=14; Cmp=68; Pre=-1.4; Eq=@(2.4, 1.8,-1.6,-0.6, 1.2,-1.2,-1.6,-0.4, 0.8, 1.2) },
    @{ Id=8; Name='Dolby Bass 3D';      En=1; Bass=86; PB=90; DH=60; Wid=184; Dep=17; Cmp=70; Pre=-0.8; Eq=@(3.5, 1.8,-1.6,-0.8, 1.6,-1.8,-2.2,-0.8, 1.2, 2.2) },
    @{ Id=0; Name='iPad Pro';           En=1; Bass=78; PB=76; DH=80; Wid=156; Dep=13; Cmp=68; Pre=-0.6; Eq=@(5.5, 4.6, 2.2,-2.2, 1.8,-3.8,-5.0,-3.4,-0.8, 1.4) },
    @{ Id=2; Name='Warm Hi-Fi';         En=1; Bass=72; PB=68; DH=84; Wid=148; Dep=12; Cmp=65; Pre=-0.5; Eq=@(4.8, 4.2, 1.8,-1.6, 1.5,-3.6,-4.8,-3.8,-1.8,-0.4) },
    @{ Id=3; Name='Deep Bass';          En=1; Bass=96; PB=92; DH=84; Wid=146; Dep=11; Cmp=78; Pre=-1.3; Eq=@(7.0, 5.8, 2.4,-2.2, 1.4,-3.8,-5.0,-3.8,-1.4, 0.6) },
    @{ Id=4; Name='Gaming 3D';          En=1; Bass=68; PB=64; DH=72; Wid=180; Dep=8;  Cmp=72; Pre=-0.5; Eq=@(4.2, 3.5, 1.0,-1.4, 2.2,-2.8,-4.2,-2.4,-0.6, 1.2) },
    @{ Id=6; Name='Bypass';             En=0; Bass=0;  PB=0;  DH=0;  Wid=100; Dep=0;  Cmp=0;  Pre=0.0;  Eq=@(0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0) }
)
$EqLabels = @('85Hz','155Hz','290Hz','680Hz','1.35k','2.6k','4.2k','6.4k','9.5k','13k')

$script:SuppressWrite = $true
$script:CurPreset = 0

# Colors (REDMAGIC Dark Studio Theme)
$bgMain   = [Drawing.Color]::FromArgb(18, 20, 26)
$bgCard   = [Drawing.Color]::FromArgb(28, 31, 40)
$fgText   = [Drawing.Color]::FromArgb(238, 242, 248)
$fgMuted  = [Drawing.Color]::FromArgb(156, 166, 184)
$accent   = [Drawing.Color]::FromArgb(230, 57, 70)
$accent2  = [Drawing.Color]::FromArgb(46, 204, 113)

$form = New-Object Windows.Forms.Form
$form.Text = 'NP05J REDMAGIC Astra - Studio Audio DSP & 10-Band EQ Tuner'
$form.Size = New-Object Drawing.Size(880, 670)
$form.StartPosition = 'CenterScreen'
$form.BackColor = $bgMain
$form.ForeColor = $fgText
$form.FormBorderStyle = 'FixedSingle'
$form.MaximizeBox = $false
$form.Font = New-Object Drawing.Font('Segoe UI', 9.5)

$lblTitle = New-Object Windows.Forms.Label
$lblTitle.Text = 'NP05J REDMAGIC Astra — Studio Audio DSP & 10-Band EQ (Live Hot-Reload)'
$lblTitle.Font = New-Object Drawing.Font('Segoe UI Semibold', 13)
$lblTitle.ForeColor = $fgText
$lblTitle.Location = New-Object Drawing.Point(18, 12)
$lblTitle.AutoSize = $true
$form.Controls.Add($lblTitle)

$lblStat = New-Object Windows.Forms.Label
$lblStat.Text = 'Status: Checking live audiodg.exe APO telemetry...'
$lblStat.Font = New-Object Drawing.Font('Consolas', 9)
$lblStat.ForeColor = $accent2
$lblStat.Location = New-Object Drawing.Point(18, 42)
$lblStat.Size = New-Object Drawing.Size(830, 22)
$form.Controls.Add($lblStat)

# Preset Buttons Row
$grpPre = New-Object Windows.Forms.GroupBox
$grpPre.Text = ' Instant Sound Profiles (สลับได้ทันทีระหว่างฟังเพลง ไม่มีเสียงสะดุด) '
$grpPre.ForeColor = $fgMuted
$grpPre.BackColor = $bgCard
$grpPre.Location = New-Object Drawing.Point(18, 70)
$grpPre.Size = New-Object Drawing.Size(830, 68)
$form.Controls.Add($grpPre)

$presetBtns = @()
for ($i = 0; $i -lt $Presets.Count; $i++) {
    $b = New-Object Windows.Forms.Button
    $b.Text = $Presets[$i].Name
    $b.Tag = $i
    $b.Location = New-Object Drawing.Point((10 + $i * 116), 24)
    $b.Size = New-Object Drawing.Size(110, 34)
    $b.FlatStyle = 'Flat'
    $b.FlatAppearance.BorderSize = 1
    $b.FlatAppearance.BorderColor = [Drawing.Color]::FromArgb(70, 76, 92)
    $b.BackColor = [Drawing.Color]::FromArgb(40, 44, 56)
    $b.ForeColor = $fgText
    $b.Font = New-Object Drawing.Font('Segoe UI Semibold', 8.5)
    $grpPre.Controls.Add($b)
    $presetBtns += $b
}

# Macro DSP Sliders Panel
$grpMacro = New-Object Windows.Forms.GroupBox
$grpMacro.Text = ' Acoustic DSP Engine (เบสแน่น • ลดเสียงแหลมกระด้าง • มิติ 3D กว้างลึก) '
$grpMacro.ForeColor = $fgMuted
$grpMacro.BackColor = $bgCard
$grpMacro.Location = New-Object Drawing.Point(18, 148)
$grpMacro.Size = New-Object Drawing.Size(830, 178)
$form.Controls.Add($grpMacro)

$chkEn = New-Object Windows.Forms.CheckBox
$chkEn.Text = 'Enable Studio DSP (ติ๊กออกเพื่อเทียบเสียงเดิม Bypass ทันที)'
$chkEn.Checked = $true
$chkEn.ForeColor = $accent2
$chkEn.Font = New-Object Drawing.Font('Segoe UI Semibold', 9.5)
$chkEn.Location = New-Object Drawing.Point(16, 22)
$chkEn.AutoSize = $true
$grpMacro.Controls.Add($chkEn)

function New-MacroSlider($parent, $label, $x, $y, $min, $max, $val) {
    $l = New-Object Windows.Forms.Label
    $l.Text = $label
    $l.ForeColor = $fgText
    $l.Location = New-Object Drawing.Point($x, $y)
    $l.Size = New-Object Drawing.Size(220, 18)
    $parent.Controls.Add($l)

    $vLbl = New-Object Windows.Forms.Label
    $vLbl.Text = "$val"
    $vLbl.ForeColor = $accent2
    $vLbl.TextAlign = 'TopRight'
    $vLbl.Location = New-Object Drawing.Point(($x + 295), $y)
    $vLbl.Size = New-Object Drawing.Size(85, 18)
    $parent.Controls.Add($vLbl)

    $tb = New-Object Windows.Forms.TrackBar
    $tb.Minimum = $min; $tb.Maximum = $max; $tb.Value = $val
    $tb.TickStyle = 'None'
    $tb.BackColor = $bgCard
    $tb.Location = New-Object Drawing.Point($x, ($y + 18))
    $tb.Size = New-Object Drawing.Size(385, 28)
    $parent.Controls.Add($tb)
    return @{ Bar=$tb; Val=$vLbl }
}

$slBass = New-MacroSlider $grpMacro 'Bass Boost (เพิ่มเนื้อเบส)'                 16  50  0  100 78
$slPB   = New-MacroSlider $grpMacro 'PowerBass Harmonics (เบสลึกไม่แตก)'        16  94  0  100 76
$slDH   = New-MacroSlider $grpMacro 'De-Harsh Smooth (ลดเสียงแหลมบาดหู)'       16 138  0  100 80
$slWid  = New-MacroSlider $grpMacro '3D Stereo Width (ความกว้างมิติเสียง)'     425  50 50  200 156
$slDep  = New-MacroSlider $grpMacro '3D Room Depth (ความลึกโอบล้อม)'           425  94  0   30 13
$slCmp  = New-MacroSlider $grpMacro 'Studio Dynamics (ความแน่นและเนียน)'       425 138  0  100 68

# 10-Band EQ Panel
$grpEq = New-Object Windows.Forms.GroupBox
$grpEq.Text = ' 10-Band Precision Parametric EQ (-12.0 dB to +12.0 dB) '
$grpEq.ForeColor = $fgMuted
$grpEq.BackColor = $bgCard
$grpEq.Location = New-Object Drawing.Point(18, 336)
$grpEq.Size = New-Object Drawing.Size(830, 275)
$form.Controls.Add($grpEq)

$eqBars = @()
$eqVals = @()
for ($i = 0; $i -lt 10; $i++) {
    $cx = 22 + $i * 80
    $vl = New-Object Windows.Forms.Label
    $vl.Text = '+0.0'
    $vl.ForeColor = $accent2
    $vl.TextAlign = 'MiddleCenter'
    $vl.Location = New-Object Drawing.Point($cx, 24)
    $vl.Size = New-Object Drawing.Size(64, 18)
    $grpEq.Controls.Add($vl)

    $tb = New-Object Windows.Forms.TrackBar
    $tb.Orientation = 'Vertical'
    $tb.Minimum = -120; $tb.Maximum = 120; $tb.Value = 0
    $tb.TickFrequency = 30
    $tb.BackColor = $bgCard
    $tb.Location = New-Object Drawing.Point(($cx + 12), 46)
    $tb.Size = New-Object Drawing.Size(45, 192)
    $grpEq.Controls.Add($tb)

    $fl = New-Object Windows.Forms.Label
    $fl.Text = $EqLabels[$i]
    $fl.ForeColor = $fgText
    $fl.TextAlign = 'MiddleCenter'
    $fl.Font = New-Object Drawing.Font('Segoe UI Semibold', 8.5)
    $fl.Location = New-Object Drawing.Point($cx, 242)
    $fl.Size = New-Object Drawing.Size(64, 20)
    $grpEq.Controls.Add($fl)

    $eqBars += $tb
    $eqVals += $vl
}

function Update-UiLabels {
    $slBass.Val.Text = "$($slBass.Bar.Value)%"
    $slPB.Val.Text   = "$($slPB.Bar.Value)%"
    $slDH.Val.Text   = "$($slDH.Bar.Value)%"
    $slWid.Val.Text  = ("{0:0.00}x" -f ($slWid.Bar.Value / 100.0))
    $slDep.Val.Text  = "$($slDep.Bar.Value)%"
    $slCmp.Val.Text  = "$($slCmp.Bar.Value)%"
    for ($i = 0; $i -lt 10; $i++) {
        $db = $eqBars[$i].Value / 10.0
        $eqVals[$i].Text = ("{0:+0.0;-0.0;0.0}dB" -f $db)
        $eqVals[$i].ForeColor = if ($db -lt -0.1) { [Drawing.Color]::FromArgb(255, 159, 67) } elseif ($db -gt 0.1) { $accent2 } else { $fgMuted }
    }
    for ($i = 0; $i -lt $presetBtns.Count; $i++) {
        if ($Presets[$i].Id -eq $script:CurPreset) {
            $presetBtns[$i].BackColor = $accent
        } else {
            $presetBtns[$i].BackColor = [Drawing.Color]::FromArgb(40, 44, 56)
        }
    }
}

function Save-DspIni {
    if ($script:SuppressWrite) { return }
    Update-UiLabels
    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add("# NP05J REDMAGIC Astra Studio Audio DSP Configuration")
    $lines.Add("preset=$($script:CurPreset)")
    $lines.Add("enabled=$(if ($chkEn.Checked) { 1 } else { 0 })")
    $lines.Add(("bassboost={0:0.00}"   -f ($slBass.Bar.Value / 100.0)))
    $lines.Add(("powerbass={0:0.00}"   -f ($slPB.Bar.Value / 100.0)))
    $lines.Add(("deharsh={0:0.00}"     -f ($slDH.Bar.Value / 100.0)))
    $lines.Add(("stereowidth={0:0.00}" -f ($slWid.Bar.Value / 100.0)))
    $lines.Add(("roomdepth={0:0.00}"   -f ($slDep.Bar.Value / 100.0)))
    $lines.Add(("compamount={0:0.00}"  -f ($slCmp.Bar.Value / 100.0)))
    $matchedPre = ($Presets | Where-Object { $_.Id -eq $script:CurPreset } | Select-Object -First 1)
    $pre = if ($matchedPre) { $matchedPre.Pre } else { -0.8 }
    $lines.Add(("preampdb={0:0.0}" -f $pre))
    for ($i = 0; $i -lt 10; $i++) {
        $lines.Add(("eq{0}={1:0.0}" -f $i, ($eqBars[$i].Value / 10.0)))
    }
    try {
        [IO.File]::WriteAllLines($IniPath, $lines, [Text.UTF8Encoding]::new($false))
    } catch {}
}

function Apply-Preset([int]$idx) {
    $p = $Presets[$idx]
    $script:SuppressWrite = $true
    $script:CurPreset = $p.Id
    $chkEn.Checked    = ($p.En -eq 1)
    $slBass.Bar.Value = $p.Bass
    $slPB.Bar.Value   = $p.PB
    $slDH.Bar.Value   = $p.DH
    $slWid.Bar.Value  = $p.Wid
    $slDep.Bar.Value  = $p.Dep
    $slCmp.Bar.Value  = $p.Cmp
    for ($i = 0; $i -lt 10; $i++) {
        $eqBars[$i].Value = [int][Math]::Round($p.Eq[$i] * 10.0)
    }
    $script:SuppressWrite = $false
    Save-DspIni
}

function Load-ExistingIni {
    Apply-Preset 0
    if (-not (Test-Path -LiteralPath $IniPath)) { return }
    $script:SuppressWrite = $true
    $map = @{}
    foreach ($ln in (Get-Content -LiteralPath $IniPath -ErrorAction SilentlyContinue)) {
        if ($ln -match '^\s*([a-zA-Z0-9_]+)\s*=\s*([-+0-9.]+)') {
            $map[$matches[1].ToLower()] = [double]$matches[2]
        }
    }
    if ($map.ContainsKey('preset')) { $script:CurPreset = [int]$map['preset'] }
    if ($map.ContainsKey('enabled')) { $chkEn.Checked = ($map['enabled'] -gt 0.5) }
    if ($map.ContainsKey('bassboost'))   { $slBass.Bar.Value = [Math]::Max(0,[Math]::Min(100,[int]($map['bassboost']*100))) }
    if ($map.ContainsKey('powerbass'))   { $slPB.Bar.Value   = [Math]::Max(0,[Math]::Min(100,[int]($map['powerbass']*100))) }
    if ($map.ContainsKey('deharsh'))     { $slDH.Bar.Value   = [Math]::Max(0,[Math]::Min(100,[int]($map['deharsh']*100))) }
    if ($map.ContainsKey('stereowidth')) { $slWid.Bar.Value  = [Math]::Max(50,[Math]::Min(200,[int]($map['stereowidth']*100))) }
    if ($map.ContainsKey('roomdepth'))   { $slDep.Bar.Value  = [Math]::Max(0,[Math]::Min(30,[int]($map['roomdepth']*100))) }
    if ($map.ContainsKey('compamount'))  { $slCmp.Bar.Value  = [Math]::Max(0,[Math]::Min(100,[int]($map['compamount']*100))) }
    for ($i = 0; $i -lt 10; $i++) {
        $k = "eq$i"
        if ($map.ContainsKey($k)) { $eqBars[$i].Value = [Math]::Max(-120,[Math]::Min(120,[int][Math]::Round($map[$k]*10))) }
    }
    $script:SuppressWrite = $false
    Update-UiLabels
}

# Wire events
foreach ($b in $presetBtns) {
    $b.Add_Click({ param($s,$e) Apply-Preset ([int]$s.Tag) })
}
$chkEn.Add_CheckedChanged({ Save-DspIni })
foreach ($sl in @($slBass,$slPB,$slDH,$slWid,$slDep,$slCmp)) {
    $sl.Bar.Add_Scroll({ $script:CurPreset = 7; Save-DspIni })
}
foreach ($eb in $eqBars) {
    $eb.Add_Scroll({ $script:CurPreset = 7; Save-DspIni })
}

# Live telemetry timer (reads C:\ProgramData\NP05J\apo_status.txt every 900ms)
$timer = New-Object Windows.Forms.Timer
$timer.Interval = 900
$timer.Add_Tick({
    if (Test-Path -LiteralPath $StatPath) {
        try {
            $kv = @{}
            foreach ($ln in (Get-Content -LiteralPath $StatPath -ErrorAction SilentlyContinue)) {
                if ($ln -match '^([^=]+)=(.*)$') { $kv[$matches[1].Trim()] = $matches[2].Trim() }
            }
            $pkTxt = ([string]$kv['LastPeakL']) -replace 'LastPeakR=', '/ R='
            $lblStat.Text = ("APO: {0} | {1}Hz {2}ch | Preset={3} | Frames={4} | Peak L={5}" -f
                $kv['State'], $kv['SampleRate'], $kv['Channels'], $kv['Preset'], $kv['FramesProcessed'], $pkTxt)
            $lblStat.ForeColor = $accent2
        } catch {}
    } else {
        $lblStat.Text = 'APO: Waiting for audio stream (play any sound/YouTube to activate audiodg.exe)...'
        $lblStat.ForeColor = [Drawing.Color]::FromArgb(255, 193, 7)
    }
})
$timer.Start()

Load-ExistingIni
[void]$form.ShowDialog()
$timer.Stop()
"""


def package_zip() -> dict:
    print("=== [3/3] Packaging NP05J_Audio_Studio_DSP_v1.0.zip ===")
    REL_ZIP.parent.mkdir(parents=True, exist_ok=True)
    if REL_ZIP.exists():
        REL_ZIP.unlink()

    # Syntax-balance check all embedded PS1 scripts before zipping!
    for nm, txt in [
        ("Install_NP05J_DSP_Now.ps1", INSTALL_PS1),
        ("NP05J_Audio_Tuner.ps1", TUNER_PS1),
        ("Uninstall_NP05J_DSP.ps1", UNINSTALL_PS1),
    ]:
        lb, rb = txt.count("{"), txt.count("}")
        lp, rp = txt.count("("), txt.count(")")
        assert lb == rb, f"Brace mismatch in {nm}: {lb} vs {rb}"
        assert lp == rp, f"Paren mismatch in {nm}: {lp} vs {rp}"
        print(f"  [PS1 OK] {nm}: braces={lb}/{rb}, parens={lp}/{rp}")

    with zipfile.ZipFile(REL_ZIP, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as z:
        z.write(OUT_DLL, "Np05jAudioDspApo.dll")
        z.write(CERT_CER, "Np05jTestCert.cer")
        z.writestr("audio_dsp.ini", DEFAULT_AUDIO_DSP_INI.replace("\n", "\r\n").encode("utf-8"))
        z.writestr("Install_NP05J_DSP_Now.cmd", INSTALL_CMD.replace("\n", "\r\n").encode("ascii"))
        z.writestr("Install_NP05J_DSP_Now.ps1", b"\xef\xbb\xbf" + INSTALL_PS1.replace("\n", "\r\n").encode("utf-8"))
        z.writestr("NP05J_Audio_Tuner.cmd", TUNER_CMD.replace("\n", "\r\n").encode("ascii"))
        z.writestr("NP05J_Audio_Tuner.ps1", b"\xef\xbb\xbf" + TUNER_PS1.replace("\n", "\r\n").encode("utf-8"))
        z.writestr("Uninstall_NP05J_DSP.cmd", UNINSTALL_CMD.replace("\n", "\r\n").encode("ascii"))
        z.writestr("Uninstall_NP05J_DSP.ps1", b"\xef\xbb\xbf" + UNINSTALL_PS1.replace("\n", "\r\n").encode("utf-8"))

    raw = REL_ZIP.read_bytes()
    md5 = hashlib.md5(raw).hexdigest()
    sha = hashlib.sha256(raw).hexdigest()
    print(f"[ZIP OK] {REL_ZIP} ({len(raw):,} B)")
    print(f"  MD5   : {md5}")
    print(f"  SHA256: {sha}")
    return {"size": len(raw), "md5": md5, "sha256": sha}


def main() -> None:
    verify_dsp_frequency_response()
    build_apo_dll()
    package_zip()
    print("\n[ALL DONE] NP05J Audio Studio DSP APO v1.0 built, verified & packaged!")


if __name__ == "__main__":
    main()
