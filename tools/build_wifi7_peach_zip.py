#!/usr/bin/env python3
r"""
build_wifi7_peach_zip.py — Packages the 1-click zero-typing installer
out/release/NP05J_WiFi7_Peach_Patch.zip containing:
  - Install_WiFi7_Peach.cmd  (auto-elevating, zero typing, installs cert + patched driver + verifies & captures ETW)
  - np05j_testsign.crt
  - qcwlancol8480\           (complete patched v685.13804.40.11 + Peach v2.0 firmware + CatalogVersion 2.0 .cat)
"""

import hashlib
import zipfile
from pathlib import Path

ROOT = Path("/home/antigravity/np05j-woa")
STAGE3_WLAN = ROOT / "out" / "np05j_driver_staging" / "Stage3_WlanBtPcie" / "qcwlancol8480_Enable_WHQL"
ROOT_CRT = ROOT / "out" / "testsign_certs" / "np05j_testsign.crt"
OUT_ZIP = ROOT / "out" / "release" / "NP05J_WiFi7_Peach_Patch.zip"

INSTALL_CMD = r"""@echo off
setlocal
net session >nul 2>&1
if %errorlevel% neq 0 (
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
echo ========================================================================
echo  NP05J SM8750 FastConnect 7900 / WCN7861 (Peach v2.0) Wi-Fi 7 Installer
echo  Driver: qcwlancol8480 v685.13804.40.11 (3 .text + 18 .data + Peach FW)
echo  Mode  : 1-Click Zero-Typing Install + Auto Verification
echo ========================================================================
echo.
set "SCRIPT_DIR=%~dp0"
if "%SCRIPT_DIR:~-1%"=="\" set "SCRIPT_DIR=%SCRIPT_DIR:~0,-1%"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$s = Get-Content -LiteralPath '%~f0' -Raw; $i = $s.LastIndexOf('###PS_START###'); Set-Content -Path '$env:TEMP\np05j_install_wifi7.ps1' -Value $s.Substring($i + 14) -Encoding UTF8"
powershell -NoProfile -ExecutionPolicy Bypass -File "%TEMP%\np05j_install_wifi7.ps1" -PkgDir "%SCRIPT_DIR%"
echo.
echo Finished! Report saved to Desktop\np05j_wifi_result.txt
pause
exit /b
###PS_START###
param([string]$PkgDir)

$ErrorActionPreference = "Continue"
$out = Join-Path ([Environment]::GetFolderPath("Desktop")) "np05j_wifi_result.txt"
$infPath = Join-Path $PkgDir "qcwlancol8480\qcwlancol8480.inf"
$crtPath = Join-Path $PkgDir "np05j_testsign.crt"

$log = [System.Collections.Generic.List[string]]::new()
function Log([string]$msg) {
  Write-Host $msg
  $log.Add($msg)
}

Log "=== NP05J WCN7861 Peach v2.0 Wi-Fi 7 One-Click Install Report ==="
Log ("Generated: " + (Get-Date -Format "yyyy-MM-dd HH:mm:ss"))
Log ("PkgDir   : " + $PkgDir)
Log ""

if (-not (Test-Path $infPath)) {
  Log ("[ERROR] Missing driver INF: " + $infPath)
  Log "Please extract the entire ZIP folder first before running Install_WiFi7_Peach.cmd!"
  $log | Out-File -FilePath $out -Encoding utf8
  Start-Process notepad.exe $out
  exit 1
}

Log "=== [1/5] Ensuring NP05J Test-Signing Certificate is Trusted ==="
if (Test-Path $crtPath) {
  foreach ($store in @("Cert:\LocalMachine\Root", "Cert:\LocalMachine\TrustedPublisher")) {
    try {
      $c = Import-Certificate -FilePath $crtPath -CertStoreLocation $store -ErrorAction Stop
      Log ("  Imported " + $c.Thumbprint + " -> " + $store)
    } catch {
      Log ("  Note (" + $store + "): " + $_.Exception.Message)
    }
  }
} else {
  Log "  [WARN] np05j_testsign.crt not beside script (assuming already installed)"
}
Log ""

Log "=== [2/5] Starting Live WlanLogger ETW Capture ==="
$etl = "C:\np05j_wifi_install.etl"
Remove-Item $etl -Force -ErrorAction SilentlyContinue
& logman stop np05j_wifi -ets 2>$null | Out-Null
$lmStart = (& logman start np05j_wifi -p "{bb6f5b93-635c-47be-816f-e895e77064a8}" 0xffffffff 5 -o $etl -ets 2>&1 | Out-String).Trim()
Log ("  logman start: " + $lmStart)
Log ""

Log "=== [3/5] Installing Patched qcwlancol8480 v685.13804.40.11 ==="
function Get-WlanRegInfo {
  $clsRoot = "HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}"
  Get-ChildItem $clsRoot -ErrorAction SilentlyContinue | ForEach-Object {
    $p = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
    if ($p.MatchingDeviceId -match "17cb.*110e" -or $p.DriverDesc -match "WCN7861|Peach|FastConnect") {
      [PSCustomObject]@{ Key = $_.PSChildName; Path = $_.PSPath; Props = $p }
    }
  } | Select-Object -First 1
}

$pnpAdd = (& pnputil /add-driver $infPath /install 2>&1 | Out-String).Trim()
$pnpCode = $LASTEXITCODE
Log ("  pnputil exit=" + $pnpCode)
Log $pnpAdd

Start-Sleep -Seconds 2
$regInfo = Get-WlanRegInfo
$curVer = if ($regInfo) { $regInfo.Props.DriverVersion } else { "" }
$curInf = if ($regInfo) { $regInfo.Props.InfPath } else { "" }
Log ("  Active DriverVersion after initial install: " + $curVer + " (" + $curInf + ")")

if ($curVer -ne "685.13804.40.11") {
  Log "  Cleaning older qcwlancol8480 OEM package and forcing fresh bind..."
  $oldOems = @()
  if ($curInf -match "^oem\d+\.inf$") { $oldOems += $curInf }
  $enumText = (& pnputil /enum-drivers 2>&1 | Out-String)
  foreach ($b in ($enumText -split "(\r?\n){2,}")) {
    if ($b -match "qcwlancol8480\.inf" -and $b -match "(oem\d+\.inf)") {
      $oemName = $Matches[1]
      if ($b -notmatch "685\.13804\.40\.11" -and $oldOems -notcontains $oemName) {
        $oldOems += $oemName
      }
    }
  }
  foreach ($oem in $oldOems) {
    $delOut = (& pnputil /delete-driver $oem /uninstall /force 2>&1 | Out-String).Trim()
    Log ("  delete " + $oem + ": " + ($delOut -replace "\r?\n"," | "))
  }
  $pnpAdd2 = (& pnputil /add-driver $infPath /install 2>&1 | Out-String).Trim()
  $pnpCode = $LASTEXITCODE
  Log ("  re-install exit=" + $pnpCode + ": " + ($pnpAdd2 -replace "\r?\n"," | "))
  & pnputil /scan-devices 2>&1 | Out-Null
  Start-Sleep -Seconds 3
}

$needsReboot = ($pnpCode -eq 3010) -or ($pnpAdd -match "reboot|restart")
if ($needsReboot) {
  Log "  [NOTE] Windows reported Reboot Required (3010) to load the newly signed qcwlancol8480.sys!"
}

$dev = Get-PnpDevice | Where-Object { $_.InstanceId -like "PCI\VEN_17CB&DEV_110E*" } | Select-Object -First 1
if ($dev -and $dev.Status -ne "OK") {
  Log ("  Device status=" + $dev.Status + " (" + $dev.Problem + "), restarting device once...")
  $rstOut = (& pnputil /restart-device $dev.InstanceId 2>&1 | Out-String).Trim()
  Log ("  restart: " + ($rstOut -replace "\r?\n"," | "))
  Start-Sleep -Seconds 4
} else {
  Start-Sleep -Seconds 3
}

$lmStop = (& logman stop np05j_wifi -ets 2>&1 | Out-String).Trim()
Log ("  logman stop : " + $lmStop)
Log ""

Log "=== [4/5] Live WCN7861 Status, Registry & Wi-Fi Networks ==="
$devNow = Get-PnpDevice | Where-Object { $_.InstanceId -like "PCI\VEN_17CB&DEV_110E*" } | Select-Object -First 1
if ($devNow) {
  Log ("  FriendlyName : " + $devNow.FriendlyName)
  Log ("  Status       : " + $devNow.Status)
  Log ("  Problem      : " + $devNow.Problem)
  Log ("  InstanceId   : " + $devNow.InstanceId)
  $resText = (& pnputil /enum-devices /instanceid $devNow.InstanceId /resources 2>&1 | Out-String).Trim()
  Log $resText
  $wdfKey = "HKLM:\SYSTEM\CurrentControlSet\Enum\$($devNow.InstanceId)\Device Parameters\WDF"
  if (Test-Path $wdfKey) {
    $wp = Get-ItemProperty $wdfKey -ErrorAction SilentlyContinue
    Log ("  WdfDirectedPowerTransitionEnable = " + $wp.WdfDirectedPowerTransitionEnable)
  }
} else {
  Log "  [ERROR] PCI\VEN_17CB&DEV_110E device not found!"
}

$regNow = Get-WlanRegInfo
if ($regNow) {
  $p = $regNow.Props
  Log ("  RegKey=" + $regNow.Key + " DriverVersion=" + $p.DriverVersion + " InfPath=" + $p.InfPath + " InfSection=" + $p.InfSection)
  Log ("  FWFileName=" + $p.FWFileName + " BDFileName=" + $p.BDFileName)
  Log ("  L1ssControlVaule=0x" + ("{0:X8}" -f ([uint32]$p.L1ssControlVaule)) + " ASPMValue=0x" + ("{0:X}" -f ([uint32]$p.ASPMValue)) + " PCIEPolicy=" + $p.PCIEPolicy + " RecoveryPolicy=" + $p.RecoveryPolicy + " S0D3ColdEnable=" + $p.S0D3ColdEnable + " PnPCapabilities=0x" + ("{0:X}" -f ([uint32]$p.PnPCapabilities)))
}
Log ""

Log "--- NetAdapters ---"
Log ((Get-NetAdapter -ErrorAction SilentlyContinue | Format-Table Name,InterfaceDescription,Status,MacAddress,LinkSpeed -AutoSize | Out-String).Trim())

Log "--- netsh wlan show interfaces ---"
Log ((& netsh wlan show interfaces 2>&1 | Out-String).Trim())

Log "--- netsh wlan show networks ---"
Log ((& netsh wlan show networks 2>&1 | Out-String).Trim())
Log ""

Log "=== [5/5] Diagnostics (Event Logs & ETW Summary) ==="
if (Test-Path $etl) {
  $etlLen = (Get-Item $etl).Length
  Log ("  ETL size: " + $etlLen + " bytes")
  $evts = @(Get-WinEvent -Path $etl -Oldest -ErrorAction SilentlyContinue)
  Log ("  ETW events: " + $evts.Count)
  foreach ($e in ($evts | Select-Object -First 120)) {
    $msg = if ($e.Message) { $e.Message.Trim() } else { ($e.Properties | ForEach-Object { $_.Value }) -join " | " }
    Log ("  [ETW " + $e.Id + "] " + ($msg -replace "\r?\n"," "))
  }
  if ($evts.Count -eq 0 -and $devNow -and $devNow.Status -ne "OK") {
    $csv = "C:\np05j_wifi_install.csv"
    & tracerpt $etl -o $csv -of CSV -y 2>&1 | Out-Null
    if (Test-Path $csv) {
      Log "  --- tracerpt CSV (first 80 lines) ---"
      foreach ($l in (Get-Content $csv -TotalCount 80)) { Log ("  " + $l) }
    }
  }
}

Log "--- System Event Log (recent qcwlan/NDIS/pci/Wdf) ---"
$sys = Get-WinEvent -LogName System -MaxEvents 300 -ErrorAction SilentlyContinue |
  Where-Object { $_.ProviderName -match "qcwlan|Wlan|NDIS|pci|Wdf|Kernel-PnP" -or $_.Message -match "110E|17CB|Peach|qcwlan|WCN" } |
  Select-Object -First 20
foreach ($e in $sys) {
  Log ("  " + $e.TimeCreated.ToString("HH:mm:ss") + " " + $e.ProviderName + " [" + $e.Id + "] " + ($e.Message -replace "\r?\n"," "))
}

Log "--- Kernel-PnP/Configuration (110E) ---"
$kp = Get-WinEvent -LogName "Microsoft-Windows-Kernel-PnP/Configuration" -MaxEvents 120 -ErrorAction SilentlyContinue |
  Where-Object { $_.Message -match "110E" } | Select-Object -First 8
foreach ($e in $kp) {
  Log ("  " + $e.TimeCreated.ToString("HH:mm:ss") + " [" + $e.Id + "] " + ($e.Message -replace "\r?\n"," "))
}

$log | Out-File -FilePath $out -Encoding utf8
Write-Host ""
if ($devNow -and $devNow.Status -eq "OK") {
  Write-Host "========================================================" -ForegroundColor Green
  Write-Host " SUCCESS! WCN7861 Wi-Fi 7 (Peach v2.0) is Status=OK!    " -ForegroundColor Green
  Write-Host "========================================================" -ForegroundColor Green
} else {
  Write-Host "========================================================" -ForegroundColor Yellow
  Write-Host " Check Desktop\np05j_wifi_result.txt (opening Notepad)  " -ForegroundColor Yellow
  Write-Host "========================================================" -ForegroundColor Yellow
}
Start-Process notepad.exe $out
"""


def main() -> None:
    assert STAGE3_WLAN.is_dir(), f"Missing {STAGE3_WLAN}"
    assert ROOT_CRT.is_file(), f"Missing {ROOT_CRT}"
    OUT_ZIP.parent.mkdir(parents=True, exist_ok=True)

    # Sanity-check critical files exist before zipping
    required = [
        "qcwlancol8480.sys",
        "qcwlancol8480.inf",
        "qcwlancol8480.cat",
        "wlanfw20.mbn",
        "wlanfw.bin",
        "tmel_peach_20.elf",
        "phy_ucode20.elf",
        "aux_ucode20.elf",
        "Data20.msc",
        "qdss_trace_config_v2.cfg",
        "regdb.bin",
        "bdwlan.elf",
    ]
    for fn in required:
        assert (STAGE3_WLAN / fn).is_file(), f"Missing required file: {STAGE3_WLAN / fn}"

    # Normalize CMD line endings to CRLF
    cmd_bytes = INSTALL_CMD.replace("\r\n", "\n").replace("\n", "\r\n").encode("ascii")

    with zipfile.ZipFile(OUT_ZIP, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        zf.writestr("Install_WiFi7_Peach.cmd", cmd_bytes)
        zf.write(ROOT_CRT, arcname="np05j_testsign.crt")
        files = sorted(p for p in STAGE3_WLAN.iterdir() if p.is_file())
        for p in files:
            zf.write(p, arcname=f"qcwlancol8480/{p.name}")

    raw = OUT_ZIP.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    md5 = hashlib.md5(raw).hexdigest()
    print(f"[ZIP OK] {OUT_ZIP} ({len(raw):,} B, {len(files) + 2} entries)")
    print(f"  SHA256: {sha}")
    print(f"  MD5   : {md5}")


if __name__ == "__main__":
    main()
