<#
.SYNOPSIS
  Offline Windows 11 26H2 ARM64 (Rubidium) preparation & EL1 BSOD-hardening script for
  nubia REDMAGIC Astra (NP05J, Qualcomm SM8750 "Sun"/"Pakala", Gunyah EL1).

.DESCRIPTION
  Applies all critical EL1 Gunyah & Qualcomm protection hardening guards offline before first boot:
    1. BCD: hypervisorlaunchtype off (prevents Hyper-V HVC crash on EL1!), testsigning on,
       nointegritychecks on, IgnoreAllFailures, recoveryenabled No, sos on, optional KD-USB/RAM clamp.
    2. SYSTEM hive:
       - Disables CPU deep idle states (prevents PSCI CPU_SUSPEND Gunyah EL2 trap)
       - Disables Modern Standby / Connected Standby (CsEnabled=0, PlatformAoAcOverride=0; prevents 0x14F)
       - Disables VBS, HVCI / Memory Integrity, and LSA Credential Guard (prevents Stage-2 / HVC fault)
       - Disables Fast Startup (HiberbootEnabled=0)
       - Sets VDS SAN Policy = 3 (OfflineAll) so Windows NEVER auto-mounts or rewrites Android UFS LUN GPTs!
       - Configures WDDM 15s TDR & 64-bit SystemPartitionCommitLimitPercentage=75 (~17.6 GB on 24 GB NP05J)
       - Disables AutoReboot & enables DisplayParameters=1 so stop codes stay visible on Dual-DSI screen
    3. SOFTWARE hive:
       - Optionally installs NP05J-WoA backdated (2015-2045) test-signing root CA into offline
         ROOT & TrustedPublisher stores so ci.dll accepts test-signed ARM64 drivers regardless of PMIC RTC!
    4. Staged DISM Driver Injection (Stages 1..6) with hard safety abort against stock qcpep*, qcppx*,
       and qcsyscache* packages.

.EXAMPLE
  .\prep_win11_offline.ps1 -WinRoot W:\ -EfiRoot S:\ -Stage 1 -DriverRoot D:\np05j_driver_staging
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$WinRoot,
    [Parameter(Mandatory=$true)][string]$EfiRoot,
    [ValidateRange(1,6)][int]$Stage = 1,
    [string]$DriverRoot = "",
    [string]$TestSignCert = "",
    [switch]$EnableKdUsb,
    [string]$KdTargetName = "NP05J",
    [switch]$LimitRam16GB,
    [switch]$SkipAndroidUfsSanProtect
)

$ErrorActionPreference = "Stop"
$WinRoot = $WinRoot.TrimEnd('\')
$EfiRoot = $EfiRoot.TrimEnd('\')
$SysHive = "$WinRoot\Windows\System32\config\SYSTEM"
$SwHive  = "$WinRoot\Windows\System32\config\SOFTWARE"
$BcdStore = "$EfiRoot\EFI\Microsoft\Boot\BCD"

if (-not (Test-Path $SysHive)) { throw "SYSTEM hive not found at $SysHive" }

Write-Host "[1/5] Mounting offline SYSTEM hive..." -ForegroundColor Cyan
reg load HKLM\NP05J_SYS "$SysHive" | Out-Null

try {
    $CS = "HKLM:\NP05J_SYS\ControlSet001"

    Write-Host "[2/5] Applying SM8750 EL1 BSOD & Qualcomm Protection registry guards..." -ForegroundColor Cyan

    # 1. Enable EL1-safe WFI Processor Idle (Np05jStubPep v3.0.0.0 overrides _LPI with 1-state Oryon.WFI, ZERO PSCI!)
    $IdleKey = "$CS\Control\Power\PowerSettings\54533251-82be-4824-96c1-47b60b740d00\5d76a2ca-e8c0-402f-a133-2158492d58ad"
    New-Item -Path $IdleKey -Force | Out-Null
    Set-ItemProperty -Path $IdleKey -Name "Attributes" -Type DWord -Value 2
    foreach ($Scheme in @(
        "381b4222-f694-41f0-9685-ff5bb260df2e", # Balanced
        "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c", # High Performance
        "a1841308-3541-4fab-bc81-f71556f20b4a"  # Power Saver
    )) {
        $SchKey = "$IdleKey\DefaultPowerSchemeValues\$Scheme"
        New-Item -Path $SchKey -Force | Out-Null
        Set-ItemProperty -Path $SchKey -Name "ACSettingIndex" -Type DWord -Value 0
        Set-ItemProperty -Path $SchKey -Name "DCSettingIndex" -Type DWord -Value 0
    }

    # 2. Disable Modern Standby / Connected Standby (paired with FACP Low Power S0 Idle = 0 -> prevents BSOD 0x14F!)
    $PwrCtrlKey = "$CS\Control\Power"
    New-Item -Path $PwrCtrlKey -Force | Out-Null
    Set-ItemProperty -Path $PwrCtrlKey -Name "CsEnabled" -Type DWord -Value 0
    Set-ItemProperty -Path $PwrCtrlKey -Name "PlatformAoAcOverride" -Type DWord -Value 0

    # 3. Disable Fast Startup (prevents ARM64 DPAPI/TPM desync & UFS resume fault)
    $PowKey = "$CS\Control\Session Manager\Power"
    New-Item -Path $PowKey -Force | Out-Null
    Set-ItemProperty -Path $PowKey -Name "HiberbootEnabled" -Type DWord -Value 0

    # 4. Disable VBS, HVCI / Memory Integrity, and LSA Credential Guard (CRITICAL on Gunyah EL1!)
    $DgKey = "$CS\Control\DeviceGuard"
    New-Item -Path $DgKey -Force | Out-Null
    Set-ItemProperty -Path $DgKey -Name "EnableVirtualizationBasedSecurity" -Type DWord -Value 0
    Set-ItemProperty -Path $DgKey -Name "RequirePlatformSecurityFeatures" -Type DWord -Value 0
    Set-ItemProperty -Path $DgKey -Name "Locked" -Type DWord -Value 0

    $HvciKey = "$DgKey\Scenarios\HypervisorEnforcedCodeIntegrity"
    New-Item -Path $HvciKey -Force | Out-Null
    Set-ItemProperty -Path $HvciKey -Name "Enabled" -Type DWord -Value 0

    $LsaKey = "$CS\Control\Lsa"
    New-Item -Path $LsaKey -Force | Out-Null
    Set-ItemProperty -Path $LsaKey -Name "LsaCfgFlags" -Type DWord -Value 0

    # 5. Protect Android UFS LUNs (LUN0..5) from accidental Windows disk/GPT auto-online & overwrite!
    #    SanPolicy = 3 (OfflineAll) keeps non-boot UFS LUNs offline so partmgr.sys never corrupts XBL/modem GPTs.
    if (-not $SkipAndroidUfsSanProtect) {
        $SanKey = "$CS\Services\partmgr\Parameters"
        New-Item -Path $SanKey -Force | Out-Null
        Set-ItemProperty -Path $SanKey -Name "SanPolicy" -Type DWord -Value 3
    }

    # 6. WDDM Graphics settings (Stage 5 Full Hardware Adreno 830 v2 qcdxkm8480.sys + HDR10/DPPS)
    #    Uses 64-bit SystemPartitionCommitLimitPercentage=75 (~17.6 GB on 24 GB NP05J),
    #    and 200% Integer DPI Scaling for 9.06" 2400x1504 OLED.
    $GfxKey = "$CS\Control\GraphicsDrivers"
    New-Item -Path "$GfxKey\MemoryManager" -Force | Out-Null
    New-Item -Path "$GfxKey\ScaleFactors" -Force | Out-Null
    Set-ItemProperty -Path $GfxKey -Name "TdrDelay" -Type DWord -Value 15
    Set-ItemProperty -Path $GfxKey -Name "TdrDdiDelay" -Type DWord -Value 15
    Set-ItemProperty -Path "$GfxKey\ScaleFactors" -Name "DpiValue" -Type DWord -Value 0
    Set-ItemProperty -Path "$GfxKey\MemoryManager" -Name "SystemPartitionCommitLimitPercentage" -Type DWord -Value 75

    # 6b. Native Windows 11 Tablet Mode (Layer 3): Slate Mode = 0 (Tablet)
    $PrioKey = "$CS\Control\PriorityControl"
    New-Item -Path $PrioKey -Force | Out-Null
    Set-ItemProperty -Path $PrioKey -Name "ConvertibleSlateMode" -Type DWord -Value 0

    # 7. Disable Windows Boot-Time Crash Auto-Reboot so stop codes stay visible on Dual-DSI screen
    $CrashKey = "$CS\Control\CrashControl"
    New-Item -Path $CrashKey -Force | Out-Null
    Set-ItemProperty -Path $CrashKey -Name "AutoReboot" -Type DWord -Value 0
    Set-ItemProperty -Path $CrashKey -Name "DisplayParameters" -Type DWord -Value 1
}
finally {
    [gc]::Collect()
    Start-Sleep -Milliseconds 300
    reg unload HKLM\NP05J_SYS | Out-Null
}

Write-Host "[3/5] Installing NP05J-WoA test-signing CA + Tablet/DWM settings into offline SOFTWARE hive..." -ForegroundColor Cyan
if (-not $TestSignCert -and $DriverRoot) {
    $AutoCert = Join-Path $DriverRoot "Stage1_Np05jStubPep\np05j_testsign.crt"
    if (Test-Path $AutoCert) { $TestSignCert = $AutoCert }
}
if (Test-Path $SwHive) {
    reg load HKLM\NP05J_SW "$SwHive" | Out-Null
    try {
        # DWM OverlayTestMode = 5 (Disable MPO for glitch-free Dual-DSI 165Hz OLED) & AutoRotation
        New-Item -Path "HKLM:\NP05J_SW\Microsoft\Windows\Dwm" -Force | Out-Null
        Set-ItemProperty -Path "HKLM:\NP05J_SW\Microsoft\Windows\Dwm" -Name "OverlayTestMode" -Type DWord -Value 5
        New-Item -Path "HKLM:\NP05J_SW\Microsoft\Windows\CurrentVersion\AutoRotation" -Force | Out-Null
        Set-ItemProperty -Path "HKLM:\NP05J_SW\Microsoft\Windows\CurrentVersion\AutoRotation" -Name "Enable" -Type DWord -Value 1
        Set-ItemProperty -Path "HKLM:\NP05J_SW\Microsoft\Windows\CurrentVersion\AutoRotation" -Name "SlateEnable" -Type DWord -Value 1
        Set-ItemProperty -Path "HKLM:\NP05J_SW\Microsoft\Windows\CurrentVersion\AutoRotation" -Name "SensorPresent" -Type DWord -Value 1

        if ($TestSignCert -and (Test-Path $TestSignCert)) {
            $CertObj = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2((Resolve-Path $TestSignCert).Path)
            $Thumb = $CertObj.Thumbprint.ToUpperInvariant()
            $RawDer = $CertObj.RawData
            $Blob = New-Object System.Collections.Generic.List[byte]
            $Blob.AddRange([BitConverter]::GetBytes([UInt32]32))
            $Blob.AddRange([BitConverter]::GetBytes([UInt32]1))
            $Blob.AddRange([BitConverter]::GetBytes([UInt32]$RawDer.Length))
            $Blob.AddRange($RawDer)
            $BlobBytes = $Blob.ToArray()

            foreach ($Store in @("ROOT", "TrustedPublisher")) {
                $CertKey = "HKLM:\NP05J_SW\Microsoft\SystemCertificates\$Store\Certificates\$Thumb"
                New-Item -Path $CertKey -Force | Out-Null
                Set-ItemProperty -Path $CertKey -Name "Blob" -Type Binary -Value $BlobBytes
            }
            Write-Host "  + Installed NP05J Test-Signing CA ($Thumb, valid $($CertObj.NotBefore.ToString('yyyy-MM-dd'))..$($CertObj.NotAfter.ToString('yyyy-MM-dd'))) into offline ROOT & TrustedPublisher" -ForegroundColor Green
        } else {
            Write-Host "  (No -TestSignCert supplied/found; install np05j_testsign.crt into Root & TrustedPublisher on first boot if using patched drivers.)"
        }
    }
    finally {
        [gc]::Collect()
        Start-Sleep -Milliseconds 300
        reg unload HKLM\NP05J_SW | Out-Null
    }
}

Write-Host "[4/5] Configuring EFI BCD store ($BcdStore)..." -ForegroundColor Cyan
if (Test-Path $BcdStore) {
    # CRITICAL EL1 GUARD: NEVER let Windows 11 launch Hyper-V on Gunyah EL1!
    bcdedit /store "$BcdStore" /set "{default}" hypervisorlaunchtype off | Out-Null
    bcdedit /store "$BcdStore" /set "{default}" testsigning on | Out-Null
    bcdedit /store "$BcdStore" /set "{default}" nointegritychecks on | Out-Null
    bcdedit /store "$BcdStore" /set "{default}" bootstatuspolicy IgnoreAllFailures | Out-Null
    bcdedit /store "$BcdStore" /set "{default}" recoveryenabled No | Out-Null
    bcdedit /store "$BcdStore" /set "{default}" sos on | Out-Null
    if ($LimitRam16GB) {
        bcdedit /store "$BcdStore" /set "{default}" truncatememory 0x400000000 | Out-Null
    }
    if ($EnableKdUsb) {
        bcdedit /store "$BcdStore" /set "{default}" debug on | Out-Null
        bcdedit /store "$BcdStore" /dbgsettings usb targetname:$KdTargetName | Out-Null
    }
} else {
    Write-Warning "BCD store not found at $BcdStore; run bcdboot $WinRoot\Windows /s $EfiRoot /f UEFI first."
}

Write-Host "[5/5] Staging drivers for Stage $Stage..." -ForegroundColor Cyan
if ($DriverRoot -and (Test-Path $DriverRoot)) {
    # HARD EL1 SAFETY GUARD: NEVER inject stock qcpep*, qcppx*, qcsyscache*, qcwlanhmt*, or qcdxext_crd8480* on SM8750 EL1!
    foreach ($BadPattern in @("qcpep*.inf", "qcppx*.inf", "qcsyscache*.inf", "qcwlanhmt*.inf", "qcdxext_crd8480*.inf")) {
        $Forbidden = Get-ChildItem -Path $DriverRoot -Recurse -Filter $BadPattern -ErrorAction SilentlyContinue
        if ($Forbidden) {
            throw "SAFETY ABORT: Found EL1-fatal INF matching $BadPattern ($($Forbidden.FullName)). Remove it immediately!"
        }
    }

    $StageFolders = @("Stage1_Np05jStubPep")
    if ($Stage -ge 2) { $StageFolders += @("Stage2_CoreBusGpioUsbCThermal") }
    if ($Stage -ge 3) { $StageFolders += @("Stage3_WlanBtPcie") }
    if ($Stage -ge 4) { $StageFolders += @("Stage4_SubsysPilAudioPower") }
    if ($Stage -ge 5) { $StageFolders += @("Stage5_GpuAdreno830Full") }
    if ($Stage -ge 6) { $StageFolders += @("Stage6_ExperimentalEl1PilNpuEvaScm") }

    foreach ($sf in $StageFolders) {
        $p = Join-Path $DriverRoot $sf
        if (Test-Path $p) {
            Write-Host "  + Injecting $p ..."
            dism /Image:"$WinRoot" /Add-Driver /Driver:"$p" /Recurse /ForceUnsigned
        } else {
            Write-Warning "Stage folder not found: $p"
        }
    }

    # Copy Np05jSmmuv2.sys Kernel Export Driver + Panel XML + ICC v4.3 Color Profiles
    $SmmuSys = Join-Path $DriverRoot "Stage5_GpuAdreno830Full\Np05jSmmuv2\Np05jSmmuv2.sys"
    if (Test-Path $SmmuSys) {
        Copy-Item -Path $SmmuSys -Destination "$WinRoot\Windows\System32\drivers\Np05jSmmuv2.sys" -Force
        Write-Host "  + Installed Np05jSmmuv2.sys -> System32\drivers" -ForegroundColor Green
    }
    $ColorDir = Join-Path $DriverRoot "Stage5_GpuAdreno830Full\ColorProfiles"
    if (Test-Path $ColorDir) {
        $DstColor = "$WinRoot\Windows\System32\spool\drivers\color"
        New-Item -Path $DstColor -Force | Out-Null
        Copy-Item -Path "$ColorDir\*.icm" -Destination $DstColor -Force
        Write-Host "  + Installed NP05J ICC v4.3 profiles -> System32\spool\drivers\color" -ForegroundColor Green
    }
} else {
    Write-Host "  (No -DriverRoot supplied; skipped DISM driver injection.)"
}

Write-Host "[DONE] Windows 11 ARM64 image hardened & prepared for NP05J Stage $Stage (Full SM8750 + HDR10 + Tablet Mode)!" -ForegroundColor Green
