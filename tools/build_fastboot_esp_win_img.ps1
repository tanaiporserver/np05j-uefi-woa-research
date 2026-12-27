<#
.SYNOPSIS
  1-Click Builder for Qualcomm SM8750 (NP05J) Fastboot-Ready 4Kn esp.img and win.img
  from an official Windows 11 26H2 ARM64 ISO + NP05J Hardened Driver Staging Tree.

.DESCRIPTION
  Runs natively on ANY Windows 10/11 PC (Administrator, NO Hyper-V feature required!) using
  built-in virtdisk.dll to create a TRUE 4096-byte logical/physical sector (4Kn) VHDX matching
  Qualcomm SM8750 UFS 4.0 LUN0, then:
    1. Creates GPT with 512 MB 4Kn FAT32 ESP + configurable 4Kn NTFS WIN partition (default 24 GB)
    2. Applies Windows 11 26H2 ARM64 (DISM /Apply-Image) from your official ISO/install.wim
    3. Installs UEFI Boot Manager (bcdboot) and configures GUID-independent `locate` BCD entries
       so esp.img boots win.img on ANY NP05J LUN0 GPT GUID without 0xc000000e errors!
    4. Runs hardened prep_win11_offline.ps1 (hypervisorlaunchtype off, VBS/HVCI/LSA/S0Idle=0,
       SanPolicy=3 Android UFS LUN protection, offline 2015-2045 test-sign CA, Stage 1..6 DISM drivers)
    5. Dumps exact raw 4Kn partition extents and converts BOTH esp.img and win.img to
       Android Sparse Images (4096 B/block, zero-fill clean, <=16 MiB raw chunks) via raw2simg.py
       ready for `fastboot flash esp esp.img` and `fastboot flash win win.img`!

.EXAMPLE
  # Run in Administrator PowerShell from extracted np05j-sm8750-woa-complete folder:
  .\tools\build_fastboot_esp_win_img.ps1 `
      -IsoPath D:\Win11_26H2_ARM64.iso `
      -DriverRoot .\out\np05j_driver_staging `
      -Stage 1 `
      -WinSizeGB 24 `
      -OutDir .\out\fastboot_images `
      -EnableKdUsb
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$IsoPath,
    [int]$ImageIndex = 1,
    [string]$DriverRoot = "",
    [ValidateRange(1,6)][int]$Stage = 1,
    [int]$EspSizeMB = 512,
    [int]$WinSizeGB = 24,
    [string]$OutDir = ".\out\fastboot_images",
    [switch]$EnableKdUsb,
    [string]$KdTargetName = "NP05J",
    [switch]$KeepRawImages,
    [switch]$SkipVerify
)

$ErrorActionPreference = "Stop"

# Require Administrator
$Principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Please run this script in an Elevated (Administrator) PowerShell window."
}

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$PrepScript = Join-Path $ScriptDir "prep_win11_offline.ps1"
$Raw2Simg = Join-Path $ScriptDir "raw2simg.py"
if (-not (Test-Path $PrepScript)) { throw "Missing $PrepScript" }
if (-not (Test-Path $Raw2Simg))   { throw "Missing $Raw2Simg" }

$PythonCmd = Get-Command python, python3 -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $PythonCmd) { throw "Python 3 is required on PATH to encode Android sparse .img files (raw2simg.py)." }

New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
$OutDir = (Resolve-Path $OutDir).Path

# =============================================================================
# Inline C# P/Invoke to Windows built-in virtdisk.dll for TRUE 4Kn VHDX creation
# (Works on ALL Windows 10/11 editions without needing Hyper-V PowerShell module!)
# =============================================================================
Add-Type -TypeDefinition @"
using System;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class VirtDisk4Kn {
    static readonly Guid VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT = new Guid("ec984aec-a0f9-47e9-901f-71415a66345b");
    const uint VIRTUAL_STORAGE_TYPE_DEVICE_VHDX = 3;

    [StructLayout(LayoutKind.Sequential)]
    struct VIRTUAL_STORAGE_TYPE {
        public uint DeviceId;
        public Guid VendorId;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct CREATE_VIRTUAL_DISK_PARAMETERS_V2 {
        public int Version;
        public Guid UniqueId;
        public ulong MaximumSize;
        public uint BlockSizeInBytes;
        public uint SectorSizeInBytes;
        public uint PhysicalSectorSizeInBytes;
        public string ParentPath;
        public string SourcePath;
        public uint OpenFlags;
        public VIRTUAL_STORAGE_TYPE ParentVirtualStorageType;
        public VIRTUAL_STORAGE_TYPE SourceVirtualStorageType;
        public Guid ResiliencyGuid;
    }

    [DllImport("virtdisk.dll", CharSet = CharSet.Unicode)]
    static extern uint CreateVirtualDisk(
        ref VIRTUAL_STORAGE_TYPE VirtualStorageType,
        string Path,
        uint VirtualDiskAccessMask,
        IntPtr SecurityDescriptor,
        uint Flags,
        uint ProviderSpecificFlags,
        ref CREATE_VIRTUAL_DISK_PARAMETERS_V2 Parameters,
        IntPtr Overlapped,
        out SafeFileHandle Handle
    );

    public static void Create4KnVhdx(string path, ulong sizeBytes) {
        if (File.Exists(path)) File.Delete(path);
        var vst = new VIRTUAL_STORAGE_TYPE {
            DeviceId = VIRTUAL_STORAGE_TYPE_DEVICE_VHDX,
            VendorId = VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT
        };
        var p = new CREATE_VIRTUAL_DISK_PARAMETERS_V2 {
            Version = 2,
            UniqueId = Guid.NewGuid(),
            MaximumSize = sizeBytes,
            BlockSizeInBytes = 0,          // default dynamic block size
            SectorSizeInBytes = 4096,      // TRUE 4Kn logical sector size (Qualcomm UFS 4.0!)
            PhysicalSectorSizeInBytes = 4096
        };
        SafeFileHandle h;
        uint rc = CreateVirtualDisk(ref vst, path, 0, IntPtr.Zero, 0, 0, ref p, IntPtr.Zero, out h);
        if (rc != 0) throw new Exception("CreateVirtualDisk(4Kn VHDX) failed with Win32 error 0x" + rc.ToString("X"));
        h.Dispose();
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern SafeFileHandle CreateFile(
        string lpFileName, uint dwDesiredAccess, uint dwShareMode, IntPtr lpSecurityAttributes,
        uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile
    );

    public static void DumpPartitionSlice(int diskNumber, long offsetBytes, long lengthBytes, string outFile) {
        string devPath = @"\\.\PhysicalDrive" + diskNumber;
        using (var h = CreateFile(devPath, 0x80000000u, 3u, IntPtr.Zero, 3u, 0x08000000u, IntPtr.Zero)) {
            if (h.IsInvalid) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            using (var src = new FileStream(h, FileAccess.Read, 4 * 1024 * 1024))
            using (var dst = new FileStream(outFile, FileMode.Create, FileAccess.Write, FileShare.None, 4 * 1024 * 1024)) {
                src.Seek(offsetBytes, SeekOrigin.Begin);
                byte[] buf = new byte[4 * 1024 * 1024];
                long rem = lengthBytes;
                while (rem > 0) {
                    int toRead = (int)Math.Min(buf.Length, rem);
                    int got = src.Read(buf, 0, toRead);
                    if (got <= 0) throw new EndOfStreamException("Short read dumping partition from " + devPath);
                    dst.Write(buf, 0, got);
                    rem -= got;
                }
            }
        }
    }
}
"@

function Get-FreeDriveLetter {
    param([char[]]$Preferred = @('S','W','V','U','T','R','Q','P','O','N','M'))
    $used = (Get-Volume | Where-Object DriveLetter | ForEach-Object { [char]$_.DriveLetter })
    foreach ($c in $Preferred) {
        if ($used -notcontains $c) { return $c }
    }
    throw "No free drive letters available!"
}

$IsoFull = (Resolve-Path $IsoPath).Path
$MountedIso = $null
$WimPath = $null
$VhdxPath = Join-Path $OutDir "np05j_4kn_staging.vhdx"
$DiskNum = $null

try {
    # 1. Resolve install.wim / install.esd from ISO or direct file
    Write-Host "[1/7] Preparing Windows 11 26H2 ARM64 image source..." -ForegroundColor Cyan
    if ($IsoFull -match '\.(wim|esd)$') {
        $WimPath = $IsoFull
    } else {
        $MountedIso = Mount-DiskImage -ImagePath $IsoFull -PassThru
        $IsoLetter = ($MountedIso | Get-Volume).DriveLetter
        foreach ($cand in @("${IsoLetter}:\sources\install.wim", "${IsoLetter}:\sources\install.esd")) {
            if (Test-Path $cand) { $WimPath = $cand; break }
        }
        if (-not $WimPath) { throw "Could not find sources\install.wim or install.esd inside $IsoFull" }
    }
    Write-Host "  + Source WIM/ESD: $WimPath (Index $ImageIndex)"

    # 2. Create & Mount TRUE 4Kn VHDX
    $TotalGB = $WinSizeGB + 2
    [uint64]$TotalBytes = [uint64]$TotalGB * 1GB
    Write-Host "[2/7] Creating TRUE 4096-byte/sector (4Kn) VHDX ($TotalGB GB) matching SM8750 UFS 4.0..." -ForegroundColor Cyan
    [VirtDisk4Kn]::Create4KnVhdx($VhdxPath, $TotalBytes)

    $VhdDisk = Mount-DiskImage -ImagePath $VhdxPath -PassThru | Get-Disk
    $DiskNum = $VhdDisk.Number
    if ($VhdDisk.LogicalSectorSize -ne 4096) {
        throw "CRITICAL: Mounted VHDX LogicalSectorSize is $($VhdDisk.LogicalSectorSize), expected 4096!"
    }
    Write-Host "  + Mounted Disk #$DiskNum (LogicalSectorSize = $($VhdDisk.LogicalSectorSize) B, PhysicalSectorSize = $($VhdDisk.PhysicalSectorSize) B)"

    # 3. Partition GPT: 512 MB 4Kn FAT32 ESP + WinSizeGB 4Kn NTFS WIN
    Write-Host "[3/7] Creating GPT partitions: ESP ($EspSizeMB MB FAT32 4Kn) + WIN ($WinSizeGB GB NTFS 4Kn)..." -ForegroundColor Cyan
    Initialize-Disk -Number $DiskNum -PartitionStyle GPT | Out-Null

    $EspLetter = Get-FreeDriveLetter -Preferred @('S','V','U','T','R')
    $EspPart = New-Partition -DiskNumber $DiskNum -Size ($EspSizeMB * 1MB) -GptType "{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}" -DriveLetter $EspLetter
    Format-Volume -Partition $EspPart -FileSystem FAT32 -NewFileSystemLabel "ESP" -AllocationUnitSize 4096 -Confirm:$false | Out-Null

    $WinLetter = Get-FreeDriveLetter -Preferred @('W','X','Y','Z','Q','P')
    $WinPart = New-Partition -DiskNumber $DiskNum -Size ($WinSizeGB * 1GB) -GptType "{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}" -DriveLetter $WinLetter
    Format-Volume -Partition $WinPart -FileSystem NTFS -NewFileSystemLabel "WIN" -AllocationUnitSize 4096 -Confirm:$false | Out-Null

    # 4. Apply Windows 11 ARM64 image to W:\
    Write-Host "[4/7] Applying Windows 11 ARM64 image to ${WinLetter}:\ via DISM..." -ForegroundColor Cyan
    dism /Apply-Image /ImageFile:"$WimPath" /Index:$ImageIndex /ApplyDir:"${WinLetter}:\"
    if ($LASTEXITCODE -ne 0) { throw "DISM /Apply-Image failed with exit code $LASTEXITCODE" }

    # 5. Populate UEFI Boot Manager + GUID-independent `locate` BCD + EL1 Hardening + Drivers
    Write-Host "[5/7] Generating UEFI BCD (GUID-independent 'locate' mode) + applying EL1 hardening & Stage $Stage drivers..." -ForegroundColor Cyan
    bcdboot "${WinLetter}:\Windows" /s "${EspLetter}:" /f UEFI
    if ($LASTEXITCODE -ne 0) { throw "bcdboot failed with exit code $LASTEXITCODE" }

    $BcdStore = "${EspLetter}:\EFI\Microsoft\Boot\BCD"
    # CRITICAL FOR FASTBOOT esp.img/win.img PORTABILITY:
    # Bind {default} and {bootmgr} via `locate` instead of the temporary VHDX GPT Disk/Partition GUID!
    # This prevents Windows Boot Manager 0xc000000e ("required device isn't connected") on real UFS LUN0!
    bcdedit /store "$BcdStore" /set "{default}" device locate | Out-Null
    bcdedit /store "$BcdStore" /set "{default}" osdevice locate | Out-Null
    bcdedit /store "$BcdStore" /set "{bootmgr}" device locate | Out-Null

    $PrepArgs = @{
        WinRoot = "${WinLetter}:\"
        EfiRoot = "${EspLetter}:\"
        Stage   = $Stage
    }
    if ($DriverRoot)  { $PrepArgs["DriverRoot"]   = $DriverRoot }
    if ($EnableKdUsb) { $PrepArgs["EnableKdUsb"]  = $true; $PrepArgs["KdTargetName"] = $KdTargetName }
    & $PrepScript @PrepArgs

    # Record exact GPT byte offsets & sizes BEFORE removing drive letters and flushing
    $EspInfo = Get-Partition -DiskNumber $DiskNum -PartitionNumber $EspPart.PartitionNumber
    $WinInfo = Get-Partition -DiskNumber $DiskNum -PartitionNumber $WinPart.PartitionNumber
    $EspOff = [int64]$EspInfo.Offset; $EspLen = [int64]$EspInfo.Size
    $WinOff = [int64]$WinInfo.Offset; $WinLen = [int64]$WinInfo.Size

    # Flush buffers & remove drive letters so NTFS/FAT32 are 100% cleanly dismounted (zero dirty bit!)
    Write-Host "[6/7] Flushing & cleanly unmounting ESP/WIN volumes before raw dump..." -ForegroundColor Cyan
    Write-VolumeCache -DriveLetter $EspLetter
    Write-VolumeCache -DriveLetter $WinLetter
    Remove-PartitionAccessPath -DiskNumber $DiskNum -PartitionNumber $EspPart.PartitionNumber -AccessPath "${EspLetter}:\"
    Remove-PartitionAccessPath -DiskNumber $DiskNum -PartitionNumber $WinPart.PartitionNumber -AccessPath "${WinLetter}:\"
    Start-Sleep -Seconds 2

    $EspRaw = Join-Path $OutDir "esp_raw.img"
    $WinRaw = Join-Path $OutDir "win_raw.img"
    $EspOut = Join-Path $OutDir "esp.img"
    $WinOut = Join-Path $OutDir "win.img"

    Write-Host "  + Dumping 4Kn ESP partition ($EspLen bytes @ offset $EspOff) -> esp_raw.img ..."
    [VirtDisk4Kn]::DumpPartitionSlice($DiskNum, $EspOff, $EspLen, $EspRaw)
    Write-Host "  + Dumping 4Kn WIN partition ($WinLen bytes @ offset $WinOff) -> win_raw.img ..."
    [VirtDisk4Kn]::DumpPartitionSlice($DiskNum, $WinOff, $WinLen, $WinRaw)

    # Dismount VHDX before sparse conversion to free handles
    Dismount-DiskImage -ImagePath $VhdxPath | Out-Null
    $DiskNum = $null

    # 7. Convert BOTH raw 4Kn partition dumps into Android Sparse .img for fastboot!
    Write-Host "[7/7] Encoding Android Sparse Images (4096 B/blk, 4Kn BPB verified) for fastboot..." -ForegroundColor Cyan
    $VerFlag = if ($SkipVerify) { @() } else { @("--verify") }

    & $PythonCmd.Source $Raw2Simg $EspRaw $EspOut --check-4kn @VerFlag
    if ($LASTEXITCODE -ne 0) { throw "raw2simg failed for esp.img" }

    & $PythonCmd.Source $Raw2Simg $WinRaw $WinOut --check-4kn @VerFlag
    if ($LASTEXITCODE -ne 0) { throw "raw2simg failed for win.img" }

    if (-not $KeepRawImages) {
        Remove-Item $EspRaw, $WinRaw, $VhdxPath -Force -ErrorAction SilentlyContinue
    }

    Write-Host "`n================================================================" -ForegroundColor Green
    Write-Host "  SUCCESS! Fastboot-Ready 4Kn Sparse Images Created:" -ForegroundColor Green
    Write-Host "    ESP : $EspOut ($([math]::Round((Get-Item $EspOut).Length / 1MB, 2)) MB)" -ForegroundColor Green
    Write-Host "    WIN : $WinOut ($([math]::Round((Get-Item $WinOut).Length / 1GB, 2)) GB)" -ForegroundColor Green
    Write-Host "================================================================" -ForegroundColor Green
    Write-Host "`nFlash commands (after creating 'esp' & 'win' GPT partitions on NP05J LUN0):" -ForegroundColor Yellow
    Write-Host "  fastboot flash esp `"$EspOut`""
    Write-Host "  fastboot flash win `"$WinOut`""
    Write-Host "  fastboot boot boot-np05j.img"
}
finally {
    if ($null -ne $DiskNum) {
        Dismount-DiskImage -ImagePath $VhdxPath -ErrorAction SilentlyContinue | Out-Null
    }
    if ($MountedIso) {
        Dismount-DiskImage -ImagePath $IsoFull -ErrorAction SilentlyContinue | Out-Null
    }
}
