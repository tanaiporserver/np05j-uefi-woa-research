#!/usr/bin/env python3
"""
Build NP05J_Bluetooth_Peach_v1.5.zip:
  1. qcuart8480 v685.13804.30.2:
     - Preserves RVA 0x11568 UartSerialBus Rev 1|2 acceptance patch
     - Patches .rdata RVA 0x176e0 (3,200,000 bps entry):
         51,200,000 Hz / div 32 (1) -> 102,400,000 Hz (PState 8, already live in Np05jStubPep v4.7) / div 64 (2)
         102,400,000 / (2 * 16) = 3,200,000 bps EXACT (matches Peach brhbtnv20.bin Tag 17 = 0x11 & SM8750 DTS!)
  2. qcbtaddvscregistry8480_WHQL (QCA_SHB\\UART_H4_CLG -> BthMini/BTHPORT)
  3. Zero-reboot RUN_BT_V15.cmd + run_bt_v15.ps1:
     - Hot-upgrades qcuart8480 -> v30.2 (ZERO reboot!)
     - Phase A: Tests native Peach 3,200,000 bps (SWInBandSleepEnabled=0) with live WPP capture
     - Phase B: If QCA_SHB\\UART_H4_CLG not created at 3.2 Mbps, automatically falls back to proven 115,200 bps
                (downloads 219 KB clnbtfw20.tlv + 13 KB clnbtnv20.bin & brings up Windows Bluetooth Radio immediately!)
     - Saves concise report + ETL trace to Desktop\\np05j_bt_v15.txt
"""
import base64
import hashlib
import os
import re
import shutil
import struct
import subprocess
import sys
import zipfile
from pathlib import Path
import pefile

REPO = Path("/home/antigravity/np05j-woa")
STAGE_SRC = REPO / "out" / "np05j_driver_staging"
WORK_DIR = REPO / "out" / "bt_v15_work"
RELEASE_ZIP = REPO / "out" / "release" / "NP05J_Bluetooth_Peach_v1.5a.zip"
BUILD_CAT_PY = REPO / "tools" / "build_signed_cat.py"

sys.path.insert(0, str(REPO / "tools"))
sys.path.insert(0, str(REPO / "tools" / "qcdx8480_analyzer"))
import build_bluetooth_peach_pack as bt_pack
from build_cat_v2 import build_signed_cat_v2, is_pe_file


def run(cmd, **kw):
    r = subprocess.run(cmd, check=True, capture_output=True, text=True, **kw)
    return r


def stage_qcuart_v30_2(ca_crt: Path, sign_crt: Path, sign_key: Path, dst_dir: Path) -> None:
    print("=== [1/3] Patching & Signing qcuart8480 v685.13804.30.2 (Rev 1|2 + 3.2 Mbps PState 8) ===")
    src_dir = STAGE_SRC / "Stage2_CoreBusGpioUsbCThermal" / "qcuart8480"
    dst_dir.mkdir(parents=True, exist_ok=True)
    for fn in ["qcuart8480.inf", "qcuart8480.sys", "QcUart8480_ext.inf", "qcuart8480_ext.cat"]:
        s = src_dir / fn
        if s.exists():
            shutil.copy2(s, dst_dir / fn)

    sys_path = dst_dir / "qcuart8480.sys"
    unsigned_path = dst_dir / "qcuart8480.unsigned.sys"
    patched_path = dst_dir / "qcuart8480.patched.sys"

    run(["osslsigncode", "remove-signature", "-in", str(sys_path), "-out", str(unsigned_path)])

    pe = pefile.PE(str(unsigned_path))
    buf = bytearray(unsigned_path.read_bytes())

    # Patch 1: RVA 0x11564..0x1156F accept UartSerialBus Rev 1 AND UartSerialBusV2 Rev 2
    foff1 = pe.get_offset_from_rva(0x11564)
    orig1 = bytes.fromhex("082f40391f050071610e0054")
    new1  = bytes.fromhex("082f40391f090071680e0054")
    assert buf[foff1:foff1 + 12] == orig1, f"Unexpected bytes at RVA 0x11564: {buf[foff1:foff1+12].hex()}"
    buf[foff1:foff1 + 12] = new1

    # Patch 2: RVA 0x176DC (3,200,000 bps baud-table entry)
    #   Original: baud=3200000 (0x0030d400), clk=51200000 (0x030d4000), div=32 (0x20 -> SER_CLK_DIV=1)
    #   Patched : baud=3200000 (0x0030d400), clk=102400000 (0x061a8000, PState 8!), div=64 (0x40 -> SER_CLK_DIV=2)
    foff2 = pe.get_offset_from_rva(0x176DC)
    orig2 = struct.pack("<III", 3200000, 51200000, 32)
    new2  = struct.pack("<III", 3200000, 102400000, 64)
    assert buf[foff2:foff2 + 12] == orig2, f"Unexpected bytes at RVA 0x176DC: {buf[foff2:foff2+12].hex()}"
    buf[foff2:foff2 + 12] = new2

    patched_path.write_bytes(buf)

    pe2 = pefile.PE(str(patched_path))
    pe2.OPTIONAL_HEADER.CheckSum = pe2.generate_checksum()
    pe2.write(str(patched_path))
    pe2.close()

    if sys_path.exists():
        sys_path.unlink()
    run([
        "osslsigncode", "sign",
        "-certs", str(sign_crt), "-key", str(sign_key),
        "-h", "sha256",
        "-n", "NP05J SM8750 qcuart8480.sys v30.2 (Rev1|2 + 3.2Mbps)",
        "-in", str(patched_path),
        "-out", str(sys_path),
    ])
    unsigned_path.unlink()
    patched_path.unlink()

    # Bump qcuart8480.inf DriverVer -> 12/10/2026,00685.13804.00030.00002
    inf_path = dst_dir / "qcuart8480.inf"
    inf_raw = inf_path.read_bytes()
    is_utf16 = inf_raw[:2] in (b"\xff\xfe", b"\xfe\xff")
    inf_txt = inf_raw.decode("utf-16") if is_utf16 else inf_raw.decode("utf-8")
    assert 'Instance\\14,"EnableDma",%REG_DWORD%, 0x0' in inf_txt, "Instance\\14 EnableDma must be 0!"
    inf_txt, cnt = re.subn(
        r"(?im)^DriverVer\s*=.*$",
        "DriverVer = 12/10/2026,00685.13804.00030.00002",
        inf_txt,
    )
    assert cnt == 1, f"Expected 1 DriverVer in qcuart8480.inf, got {cnt}"
    inf_path.write_bytes(inf_txt.encode("utf-16") if is_utf16 else inf_txt.encode("utf-8"))

    # Build & verify signed Catalog v2
    cat_entries = [
        (p.name, str(p), is_pe_file(str(p)))
        for p in sorted(dst_dir.iterdir())
        if p.is_file() and p.suffix.lower() != ".cat"
    ]
    cat_path = dst_dir / "qcuart8480.cat"
    build_signed_cat_v2(
        entries=cat_entries,
        hwids=["acpi\\qcom0f16"],
        out_cat=str(cat_path),
        leaf_cert=str(sign_crt),
        leaf_key=str(sign_key),
        ca_cert=str(ca_crt),
    )
    run(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-in", str(sys_path)])
    run(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-in", str(cat_path)])
    run(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-catalog", str(cat_path), "-in", str(sys_path)])
    print(f"  [PASS] qcuart8480 v30.2 patched (Rev 1|2 + 3.2 Mbps @ PState 8 102.4MHz/2) + signed + catalog verified ({len(cat_entries)} files)")


def stage_bt_radio_vsc(dst_dir: Path) -> None:
    print("=== [2/3] Staging WHQL qcbtaddvscregistry8480 (QCA_SHB\\UART_H4_CLG -> BthMini/BTHPORT) ===")
    src_dir = STAGE_SRC / "Stage3_WlanBtPcie" / "qcbtaddvscregistry8480_WHQL"
    assert src_dir.exists(), f"Missing {src_dir}"
    shutil.copytree(src_dir, dst_dir, dirs_exist_ok=True)
    print(f"  [PASS] Staged {[p.name for p in sorted(dst_dir.iterdir())]}")


def write_scripts(work_dir: Path) -> None:
    print("=== [3/3] Generating RUN_BT_V15.cmd and run_bt_v15.ps1 ===")
    cmd_text = (
        "@echo off\r\n"
        "setlocal\r\n"
        "net session >nul 2>&1\r\n"
        "if %errorlevel% neq 0 (\r\n"
        "  powershell -NoProfile -Command \"Start-Process -FilePath '%~f0' -Verb RunAs\"\r\n"
        "  exit /b\r\n"
        ")\r\n"
        "echo ============================================================\r\n"
        "echo  NP05J WCN7861 Peach Bluetooth Bring-Up v1.5 (Zero Reboot)\r\n"
        "echo  Phase A: Native 3.2 Mbps via qcuart8480 v30.2 (PState 8)\r\n"
        "echo  Phase B: Automatic fallback to 115200 bps if needed\r\n"
        "echo ============================================================\r\n"
        "powershell -NoProfile -ExecutionPolicy Bypass -File \"%~dp0run_bt_v15.ps1\"\r\n"
        "echo.\r\n"
        "echo Done! Report saved to Desktop\\np05j_bt_v15.txt\r\n"
        "pause\r\n"
    )
    # Validate pure CRLF and zero unescaped special chars in echo lines
    assert "\n" not in cmd_text.replace("\r\n", ""), "CMD must be pure CRLF!"
    for line in cmd_text.splitlines():
        if line.strip().lower().startswith("echo "):
            body = line.strip()[5:]
            for bad in ["|", "&", "<", ">"]:
                assert bad not in body, f"Unescaped {bad!r} in echo line: {line!r}"
    (work_dir / "RUN_BT_V15.cmd").write_bytes(cmd_text.encode("ascii"))

    ps1 = r"""$ErrorActionPreference = 'Continue'
$BaseDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$OutFile = Join-Path ([Environment]::GetFolderPath('Desktop')) 'np05j_bt_v15.txt'
$LogLines = New-Object System.Collections.Generic.List[string]

function Log([string]$s) {
    Write-Host $s
    $LogLines.Add($s)
}

function Get-BthParamsPath {
    $bthDrvKey = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Enum\ACPI\QCOM0F6B\0' -ErrorAction SilentlyContinue).Driver
    if ($bthDrvKey) {
        return "HKLM:\SYSTEM\CurrentControlSet\Control\Class\$bthDrvKey\Parameters"
    }
    return $null
}

function Get-BthChildren {
    $c = Get-PnpDeviceProperty -InstanceId 'ACPI\QCOM0F6B\0' -KeyName 'DEVPKEY_Device_Children' -ErrorAction SilentlyContinue
    if ($c -and $c.Data) { return @($c.Data) }
    return @()
}

function Extract-WppStrings([string]$etlPath) {
    $out = New-Object System.Collections.Generic.List[string]
    if (-not (Test-Path $etlPath)) { return $out }
    $bytes = [System.IO.File]::ReadAllBytes($etlPath)
    $sb = New-Object System.Text.StringBuilder
    $rawLines = New-Object System.Collections.Generic.List[string]
    for ($i = 0; $i -lt $bytes.Length; $i++) {
        $b = $bytes[$i]
        if ($b -ge 32 -and $b -le 126) {
            [void]$sb.Append([char]$b)
        } else {
            if ($sb.Length -ge 8) {
                $s = $sb.ToString().Trim()
                if ($s -match 'Fdo|bt_hci|qca_uart|Product_ID|Cologne|BTFW|Baud|baud|Patch|patch|NVM|nvm|Child|Pdo|PDO|Soc|SoC|HCI|Error|error|Failed|failed|Success|success|status|Uart|3\.2M|115200|3000000|3200000|boardID|Tag|tag') {
                    $rawLines.Add($s)
                }
            }
            $sb.Length = 0
        }
    }
    # Deduplicate consecutive identical / noisy lines while preserving order
    $prev = ''
    $skipRep = 0
    foreach ($l in $rawLines) {
        if ($l -match 'bt_hci_qca_edl_patch_get_build_info:|eventWaiting = 0x0|SwInband') {
            $skipRep++
            continue
        }
        if ($l -eq $prev) {
            $skipRep++
            continue
        }
        if ($skipRep -gt 0) {
            $out.Add("  ... ($skipRep repetitive lines omitted) ...")
            $skipRep = 0
        }
        $out.Add("  " + $l)
        $prev = $l
    }
    if ($skipRep -gt 0) { $out.Add("  ... ($skipRep repetitive lines omitted) ...") }
    return $out
}

function Run-BtCycle([string]$tag, [int]$baudRate, [int]$waitSec, [string]$etlPath) {
    Log ""
    Log "=== [$tag] Testing BaudRate=$baudRate (SWInBandSleepEnabled=0, wait=${waitSec}s) ==="
    $bp = Get-BthParamsPath
    if ($bp -and (Test-Path $bp)) {
        Set-ItemProperty -Path $bp -Name 'BaudRate' -Type DWord -Value $baudRate -ErrorAction SilentlyContinue
        Set-ItemProperty -Path $bp -Name 'DefaultBaudRate' -Type DWord -Value 115200 -ErrorAction SilentlyContinue
        Set-ItemProperty -Path $bp -Name 'SWInBandSleepEnabled' -Type DWord -Value 0 -ErrorAction SilentlyContinue
        Set-ItemProperty -Path $bp -Name 'HandleOffWipower' -Type DWord -Value 0 -ErrorAction SilentlyContinue
        Set-ItemProperty -Path $bp -Name 'RadioGPIOControled' -Type DWord -Value 0 -ErrorAction SilentlyContinue
        Set-ItemProperty -Path $bp -Name 'DebugFlags' -Type DWord -Value ([int][uint32]0xC000C000) -ErrorAction SilentlyContinue
        Set-ItemProperty -Path $bp -Name 'DebugLevel' -Type DWord -Value 0x0001FFFF -ErrorAction SilentlyContinue
        $p = Get-ItemProperty $bp -ErrorAction SilentlyContinue
        Log ("  Verified Params: Baud=$($p.BaudRate) DefBaud=$($p.DefaultBaudRate) SwInb=$($p.SWInBandSleepEnabled) WiPow=$($p.HandleOffWipower)")
    }

    & logman stop NP05J_BT15 -ets 2>$null | Out-Null
    Remove-Item $etlPath -Force -ErrorAction SilentlyContinue

    $provFile = Join-Path $env:TEMP "np05j_bt15_prov.txt"
    @(
        "{C484A08D-41CE-4CD6-AF73-06F987827ACE} 0xFFFFFFFF 5"
        "{CE22E47E-2675-49C8-9D20-790BDACA429B} 0xFFFFFFFF 5"
    ) | Set-Content -Path $provFile -Encoding ASCII

    $lmStart = (& logman start NP05J_BT15 -pf $provFile -o $etlPath -bs 64 -nb 8 32 -max 8 -ets 2>&1) -join ' | '
    Log "  logman start: $lmStart"

    $en = (& pnputil /enable-device "ACPI\QCOM0F6B\0" 2>&1) -join ' | '
    Log "  enable BTH0 : $en"

    # Poll every 2s until QCA_SHB child appears or waitSec expires
    $children = @()
    $elapsed = 0
    while ($elapsed -lt $waitSec) {
        Start-Sleep -Seconds 2
        $elapsed += 2
        $children = Get-BthChildren
        if ($children.Count -gt 0) {
            Log "  [SUCCESS] Child PDO detected at +${elapsed}s: $($children -join ', ')"
            Start-Sleep -Seconds 4
            break
        }
    }

    $lmStop = (& logman stop NP05J_BT15 -ets 2>&1) -join ' | '
    Log "  logman stop : $lmStop"

    $lines = Extract-WppStrings $etlPath
    Log "  --- WPP ASCII Log ($($lines.Count) filtered lines) ---"
    $maxShow = 120
    if ($lines.Count -le $maxShow) {
        foreach ($l in $lines) { Log $l }
    } else {
        for ($i = 0; $i -lt 50; $i++) { Log $lines[$i] }
        Log "  ... ($($lines.Count - 110) middle lines omitted) ..."
        for ($i = $lines.Count - 60; $i -lt $lines.Count; $i++) { Log $lines[$i] }
    }

    return ($children.Count -gt 0)
}

Log "=== NP05J WCN7861 Peach Bluetooth Bring-Up v1.5 Report ==="
Log ("Generated: " + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
Log ""

Log "=== [1] Disabling BTH0 & Hot-Upgrading qcuart8480 -> v30.2 (3.2 Mbps PState 8) ==="
$dis0 = (& pnputil /disable-device "ACPI\QCOM0F6B\0" 2>&1) -join ' | '
Log "  disable BTH0: $dis0"
Start-Sleep -Seconds 1

$qcuartInf = Join-Path $BaseDir "qcuart8480\qcuart8480.inf"
$instUart = (& pnputil /add-driver $qcuartInf /install 2>&1) -join ' | '
Log "  install qcuart8480 v30.2: $instUart"

$rstUart = (& pnputil /restart-device "ACPI\QCOM0F16\E" 2>&1) -join ' | '
Log "  restart UAR1: $rstUart"
Start-Sleep -Seconds 1

$vscInf = Join-Path $BaseDir "qcbtaddvscregistry8480_WHQL\qcbtaddvscregistry8480.inf"
$instVsc = (& pnputil /add-driver $vscInf /install 2>&1) -join ' | '
Log "  install qcbtaddvscregistry8480: $instVsc"

$uartVer = (Get-PnpDeviceProperty -InstanceId 'ACPI\QCOM0F16\E' -KeyName 'DEVPKEY_Device_DriverVersion' -ErrorAction SilentlyContinue).Data
$uartProb = (Get-PnpDeviceProperty -InstanceId 'ACPI\QCOM0F16\E' -KeyName 'DEVPKEY_Device_ProblemCode' -ErrorAction SilentlyContinue).Data
Log "  Live UAR1 state: Ver=$uartVer Prob=$uartProb"

# Phase A: Try native Peach 3.2 Mbps!
$etl32 = Join-Path $env:TEMP 'np05j_bt_v15_3200k.etl'
$ok32 = Run-BtCycle "PHASE A: 3.2 Mbps" 3200000 10 $etl32

$ok115 = $false
$etl115 = Join-Path $env:TEMP 'np05j_bt_v15_115k.etl'
if (-not $ok32) {
    Log ""
    Log "  3.2 Mbps did not spawn Radio PDO -> Switching to Phase B (115200 bps proven fallback)..."
    $dis1 = (& pnputil /disable-device "ACPI\QCOM0F6B\0" 2>&1) -join ' | '
    Log "  disable BTH0: $dis1"
    Start-Sleep -Seconds 2
    $ok115 = Run-BtCycle "PHASE B: 115200 bps" 115200 38 $etl115
}

Log ""
Log "=== [2] Final Bluetooth / QCA_SHB / BTH / UART / PEP Device State ==="
$children = Get-BthChildren
Log ("  ACPI\QCOM0F6B\0 Children: " + ($(if ($children.Count -gt 0) { $children -join ', ' } else { '<none>' })))

Get-PnpDevice -PresentOnly | Where-Object {
    $_.Class -eq 'Bluetooth' -or $_.InstanceId -match 'QCOM0F6B|QCOM0F16|QCOM0F17|QCA_SHB|BTH|UART_H4'
} | Sort-Object Class, InstanceId | ForEach-Object {
    $ver = (Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName 'DEVPKEY_Device_DriverVersion' -ErrorAction SilentlyContinue).Data
    $inf = (Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName 'DEVPKEY_Device_DriverInfPath' -ErrorAction SilentlyContinue).Data
    $prob = (Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName 'DEVPKEY_Device_ProblemCode' -ErrorAction SilentlyContinue).Data
    Log ("  [{0,-7}] {1} | Class={2} | Prob={3} | Ver={4} | Inf={5} | Id={6}" -f $_.Status, $_.FriendlyName, $_.Class, $prob, $ver, $inf, $_.InstanceId)
}

Log ""
Log "=== [3] Np05jStubPep UAR1 Telemetry & BTHPORT Radio State ==="
$pepReg = 'HKLM:\SYSTEM\CurrentControlSet\Services\Np05jStubPep\Parameters'
if (Test-Path $pepReg) {
    $pp = Get-ItemProperty $pepReg -ErrorAction SilentlyContinue
    Log ("  PEP UAR1: Reg=$($pp.Uar1RegCount) PwrCtrl=$($pp.Uar1PwrCtrlCount) LastReq=$($pp.Uar1LastReq) LastIdx=$($pp.Uar1LastIdx) LastCmd=0x$('{0:X8}' -f [uint32]$pp.Uar1LastCmd) LastCfg=0x$('{0:X8}' -f [uint32]$pp.Uar1LastCfg) TO=$($pp.Uar1Timeouts)")
}
$bthSvc = Get-Service -Name 'bthserv','BthAvctpSvc','BTHPORT' -ErrorAction SilentlyContinue
foreach ($s in $bthSvc) { Log ("  Svc $($s.Name): Status=$($s.Status) StartType=$($s.StartType)") }
$bthPortReg = 'HKLM:\SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters'
if (Test-Path $bthPortReg) {
    $bp2 = Get-ItemProperty $bthPortReg -ErrorAction SilentlyContinue
    Log "  BTHPORT\Parameters exists!"
    Get-ChildItem "$bthPortReg\LocalServices" -ErrorAction SilentlyContinue | ForEach-Object { Log "    LocalService: $($_.PSChildName)" }
    Get-ChildItem "$bthPortReg\Radio Support" -ErrorAction SilentlyContinue | ForEach-Object { Log "    RadioSupport: $($_.PSChildName)" }
    Get-ChildItem "HKLM:\SYSTEM\CurrentControlSet\Enum\QCA_SHB" -Recurse -ErrorAction SilentlyContinue | ForEach-Object { Log "    Enum: $($_.Name)" }
} else {
    Log "  BTHPORT\Parameters: <not present yet>"
}

Log ""
Log "=== [4] Safety Check: Present Non-OK PnP Devices ==="
$nonOk = @(Get-PnpDevice -PresentOnly | Where-Object { $_.Status -ne 'OK' })
if ($nonOk.Count -eq 0) {
    Log "  <0 Present Non-OK devices -- ALL subsystems healthy!>"
} else {
    foreach ($d in $nonOk) {
        $prob = (Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName 'DEVPKEY_Device_ProblemCode' -ErrorAction SilentlyContinue).Data
        Log ("  [{0,-7}] {1} | Prob={2} | Id={3}" -f $d.Status, $d.FriendlyName, $prob, $d.InstanceId)
    }
}

# Attach gzipped base64 of Phase A (3.2 Mbps) ETL ONLY if Phase A failed (for exact microsecond analysis!)
if (-not $ok32 -and (Test-Path $etl32)) {
    Log ""
    Log "=== [5] Phase A (3.2 Mbps) WPP ETL (Gzip+Base64) ==="
    $raw = [System.IO.File]::ReadAllBytes($etl32)
    $ms = New-Object System.IO.MemoryStream
    $gz = New-Object System.IO.Compression.GZipStream($ms, [System.IO.Compression.CompressionLevel]::Optimal, $true)
    $gz.Write($raw, 0, $raw.Length)
    $gz.Close()
    $gzBytes = $ms.ToArray()
    $ms.Close()
    Log ("  ETL32 raw=$($raw.Length) B, gzip=$($gzBytes.Length) B")
    Log "=== ETL32_GZIP_BASE64_BEGIN ==="
    $b64 = [Convert]::ToBase64String($gzBytes)
    for ($i = 0; $i -lt $b64.Length; $i += 100) {
        $len = [Math]::Min(100, $b64.Length - $i)
        Log ($b64.Substring($i, $len))
    }
    Log "=== ETL32_GZIP_BASE64_END ==="
}

$LogLines | Set-Content -Path $OutFile -Encoding UTF8
Log ""
Log "Saved report to: $OutFile"
"""
    (work_dir / "run_bt_v15.ps1").write_bytes(ps1.encode("ascii"))
    print("  [PASS] Validated RUN_BT_V15.cmd (pure CRLF, safe echo) and run_bt_v15.ps1 (pure 7-bit ASCII)")


def main():
    if WORK_DIR.exists():
        shutil.rmtree(WORK_DIR)
    WORK_DIR.mkdir(parents=True, exist_ok=True)

    ca_crt, sign_crt, sign_key = bt_pack.get_signing_creds()
    stage_qcuart_v30_2(ca_crt, sign_crt, sign_key, WORK_DIR / "qcuart8480")
    stage_bt_radio_vsc(WORK_DIR / "qcbtaddvscregistry8480_WHQL")
    write_scripts(WORK_DIR)

    RELEASE_ZIP.parent.mkdir(parents=True, exist_ok=True)
    if RELEASE_ZIP.exists():
        RELEASE_ZIP.unlink()
    with zipfile.ZipFile(RELEASE_ZIP, "w", zipfile.ZIP_DEFLATED) as zf:
        for p in sorted(WORK_DIR.rglob("*")):
            if p.is_file():
                zf.write(p, f"NP05J_Bluetooth_Peach_v1.5/{p.relative_to(WORK_DIR)}")

    md5 = hashlib.md5(RELEASE_ZIP.read_bytes()).hexdigest()
    print(f"\n=== BUILT {RELEASE_ZIP.name} ===")
    print(f"  Path : {RELEASE_ZIP}")
    print(f"  Size : {RELEASE_ZIP.stat().st_size} B")
    print(f"  MD5  : {md5}")


if __name__ == "__main__":
    main()
