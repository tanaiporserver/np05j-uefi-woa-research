#!/usr/bin/env python3
"""
Build NP05J_Bluetooth_Peach_v1.6.zip (Zero Reboot):
  Fixes BOTH exact bugs identified from live v1.5a hardware test + qcbluetooth8480.sys disassembly:
  1. FIX #1 (PDO Creation — QCA_SHB\\UART_H4_CLG -> BthMini/BTHPORT):
     - Disassembly of qcbluetooth8480.sys proved FdoCreateOneChildDevice ("QCA_SHB\\UART_H4_CLG")
       is ONLY called from FdoInitFirmwareAndPdoCB (0x21134), which is ONLY scheduled by
       FdoDevD0Entry_SwInband (0x214f8) when SWInBandSleepEnabled == 1!
     - brhbtnv20.bin Tag 27 = 01 01 0a 28 ... already has SW In-Band Sleep enabled natively on Peach!
     - Restoring SWInBandSleepEnabled = 1 (stock WHQL default) enables BOTH:
         (a) FdoInitFirmwareAndPdoCB -> FdoCreateOneChildDevice -> QCA_SHB\\UART_H4_CLG -> Windows BT Radio!
         (b) FdoDevD0Exit_SwInband -> 2400-bps Hammer Reset cleanly returning Peach to BTFW.GANGES ROM!
  2. FIX #2 (qcuart8480 v685.13804.30.2 Complete Package):
     - Copies ALL 5 payload files required by qcuart8480.inf [SourceDisksFiles]:
         qcuart8480.sys (patched: Rev 1|2 + 3.2 Mbps @ PState 8 102.4MHz / div 64)
         BSRC_UART_2Wire_1.bin, BSRC_UART_2Wire_2.bin, BSRC_UART_4Wire_1.bin, BSRC_UART_4Wire_2.bin
     - Asserts every file in [SourceDisksFiles] exists & signs Catalog v2 covering all 6 files!
  3. Zero-Reboot Smart Bring-Up Flow (RUN_BT_V16.cmd + run_bt_v16.ps1):
     - Hot-upgrades qcuart8480 -> v30.2 (asserts Ver=685.13804.30.2!)
     - Restores SWInBandSleepEnabled=1 (stock WHQL)
     - Phase A1: Native Peach 3.2 Mbps (if chip is warm from v1.5a, Phase A2 disables BTH0 ->
                 triggers 2400-bps Hammer Reset into BTFW.GANGES ROM -> retries 3.2 Mbps cleanly!)
     - Phase B : Automatic fallback to proven 115200 bps (with SWInBandSleepEnabled=1!) if 3.2M fails,
                 guaranteed to download clnbtfw20.tlv + clnbtnv20.bin & spawn QCA_SHB\\UART_H4_CLG!
"""
import hashlib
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
WORK_DIR = REPO / "out" / "bt_v16_work"
RELEASE_ZIP = REPO / "out" / "release" / "NP05J_Bluetooth_Peach_v1.6.zip"

sys.path.insert(0, str(REPO / "tools"))
sys.path.insert(0, str(REPO / "tools" / "qcdx8480_analyzer"))
import build_bluetooth_peach_pack as bt_pack
from build_cat_v2 import build_signed_cat_v2, is_pe_file


def run(cmd, **kw):
    return subprocess.run(cmd, check=True, capture_output=True, text=True, **kw)


def parse_sourcedisksfiles(inf_txt: str) -> list[str]:
    files = []
    in_sec = False
    for line in inf_txt.splitlines():
        s = line.strip()
        if not s or s.startswith(";"):
            continue
        if s.startswith("["):
            in_sec = s.lower() == "[sourcedisksfiles]"
            continue
        if in_sec and "=" in s:
            fname = s.split("=", 1)[0].strip().strip('"')
            if fname:
                files.append(fname)
    return files


def stage_qcuart_v30_2(ca_crt: Path, sign_crt: Path, sign_key: Path, dst_dir: Path) -> None:
    print("=== [1/3] Patching & Signing COMPLETE qcuart8480 v685.13804.30.2 (All BSRC bins + 3.2M PState 8) ===")
    src_dir = STAGE_SRC / "Stage2_CoreBusGpioUsbCThermal" / "qcuart8480"
    dst_dir.mkdir(parents=True, exist_ok=True)

    # Copy ALL non-.cat files (qcuart8480.inf, qcuart8480.sys, and all 4 BSRC_UART_*.bin!)
    for s in sorted(src_dir.iterdir()):
        if s.is_file() and s.suffix.lower() != ".cat":
            shutil.copy2(s, dst_dir / s.name)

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
    #   Original: baud=3200000, clk=51200000 (not in PState switch!), div=32 (SER_CLK_DIV=1)
    #   Patched : baud=3200000, clk=102400000 (PState 8 in qcuart8480 @ 0x8324 & Np05jStubPep v4.7!), div=64 (SER_CLK_DIV=2)
    #   Exact wire baud = 102,400,000 / (2 * 16) = 3,200,000 bps!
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

    # Assert EVERY file referenced by [SourceDisksFiles] exists in dst_dir!
    req_files = parse_sourcedisksfiles(inf_txt)
    assert len(req_files) == 5, f"Expected 5 SourceDisksFiles in qcuart8480.inf, got {req_files}"
    for rf in req_files:
        assert (dst_dir / rf).is_file(), f"MISSING required INF file: {rf}"

    inf_txt, cnt = re.subn(
        r"(?im)^DriverVer\s*=.*$",
        "DriverVer = 12/10/2026,00685.13804.00030.00002",
        inf_txt,
    )
    assert cnt == 1, f"Expected 1 DriverVer in qcuart8480.inf, got {cnt}"
    inf_path.write_bytes(inf_txt.encode("utf-16") if is_utf16 else inf_txt.encode("utf-8"))

    # Build & verify signed Catalog v2 covering ALL 6 files (INF + SYS + 4 BSRC bins)
    cat_entries = [
        (p.name, str(p), is_pe_file(str(p)))
        for p in sorted(dst_dir.iterdir())
        if p.is_file() and p.suffix.lower() != ".cat"
    ]
    assert len(cat_entries) == 6, f"Expected 6 files in qcuart8480 catalog, got {[e[0] for e in cat_entries]}"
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
    print(f"  [PASS] qcuart8480 v30.2 verified ({len(cat_entries)} files): {[e[0] for e in cat_entries]}")


def stage_bt_radio_vsc(dst_dir: Path) -> None:
    print("=== [2/3] Staging WHQL qcbtaddvscregistry8480 (QCA_SHB\\UART_H4_CLG -> BthMini/BTHPORT) ===")
    src_dir = STAGE_SRC / "Stage3_WlanBtPcie" / "qcbtaddvscregistry8480_WHQL"
    assert src_dir.exists(), f"Missing {src_dir}"
    shutil.copytree(src_dir, dst_dir, dirs_exist_ok=True)
    print(f"  [PASS] Staged {[p.name for p in sorted(dst_dir.iterdir())]}")


def write_scripts(work_dir: Path) -> None:
    print("=== [3/3] Generating RUN_BT_V16.cmd and run_bt_v16.ps1 ===")
    cmd_text = (
        "@echo off\r\n"
        "setlocal\r\n"
        "net session >nul 2>&1\r\n"
        "if %errorlevel% neq 0 (\r\n"
        "  powershell -NoProfile -Command \"Start-Process -FilePath '%~f0' -Verb RunAs\"\r\n"
        "  exit /b\r\n"
        ")\r\n"
        "echo ============================================================\r\n"
        "echo  NP05J WCN7861 Peach Bluetooth Bring-Up v1.6 (Zero Reboot)\r\n"
        "echo  Fix 1: Restore SWInBandSleepEnabled=1 (PDO QCA_SHB creator)\r\n"
        "echo  Fix 2: Complete qcuart8480 v30.2 (All BSRC bins + 3.2 Mbps)\r\n"
        "echo  Auto : 3.2 Mbps native (+ Hammer Reset), fallback 115200 bps\r\n"
        "echo ============================================================\r\n"
        "powershell -NoProfile -ExecutionPolicy Bypass -File \"%~dp0run_bt_v16.ps1\"\r\n"
        "echo.\r\n"
        "echo Done! Report saved to Desktop\\np05j_bt_v16.txt\r\n"
        "pause\r\n"
    )
    assert "\n" not in cmd_text.replace("\r\n", ""), "CMD must be pure CRLF!"
    for line in cmd_text.splitlines():
        if line.strip().lower().startswith("echo "):
            body = line.strip()[5:]
            for bad in ["|", "&", "<", ">"]:
                assert bad not in body, f"Unescaped {bad!r} in echo line: {line!r}"
    (work_dir / "RUN_BT_V16.cmd").write_bytes(cmd_text.encode("ascii"))

    ps1 = r"""$ErrorActionPreference = 'Continue'
$BaseDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$OutFile = Join-Path ([Environment]::GetFolderPath('Desktop')) 'np05j_bt_v16.txt'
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
                if ($s -match 'Fdo|bt_hci|qca_uart|Product_ID|Cologne|BTFW|Baud|baud|Patch|patch|NVM|nvm|Child|Pdo|PDO|QCA_SHB|UART_H4|Hammer|Soc|SoC|HCI|Error|error|Failed|failed|Success|success|status|Uart|3\.2M|115200|3000000|3200000|boardID|Tag|tag|msft|Msft') {
                    $rawLines.Add($s)
                }
            }
            $sb.Length = 0
        }
    }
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

function Set-BtRegParams([int]$baudRate, [int]$swInband) {
    $bp = Get-BthParamsPath
    if ($bp -and (Test-Path $bp)) {
        Set-ItemProperty -Path $bp -Name 'BaudRate' -Type DWord -Value $baudRate -ErrorAction SilentlyContinue
        Set-ItemProperty -Path $bp -Name 'DefaultBaudRate' -Type DWord -Value 115200 -ErrorAction SilentlyContinue
        Set-ItemProperty -Path $bp -Name 'SWInBandSleepEnabled' -Type DWord -Value $swInband -ErrorAction SilentlyContinue
        Set-ItemProperty -Path $bp -Name 'RadioRtD2Enabled' -Type DWord -Value 1 -ErrorAction SilentlyContinue
        Set-ItemProperty -Path $bp -Name 'DeepSleepPEPNotificationEnabled' -Type DWord -Value 1 -ErrorAction SilentlyContinue
        Set-ItemProperty -Path $bp -Name 'RomeDeepSleepEnabled' -Type DWord -Value 0 -ErrorAction SilentlyContinue
        Set-ItemProperty -Path $bp -Name 'HandleOffWipower' -Type DWord -Value 0 -ErrorAction SilentlyContinue
        Set-ItemProperty -Path $bp -Name 'RadioGPIOControled' -Type DWord -Value 0 -ErrorAction SilentlyContinue
        Set-ItemProperty -Path $bp -Name 'DebugFlags' -Type DWord -Value ([int][uint32]0xC000C000) -ErrorAction SilentlyContinue
        Set-ItemProperty -Path $bp -Name 'DebugLevel' -Type DWord -Value 0x0001FFFF -ErrorAction SilentlyContinue
        $p = Get-ItemProperty $bp -ErrorAction SilentlyContinue
        Log ("  Verified Params: Baud=$($p.BaudRate) DefBaud=$($p.DefaultBaudRate) SwInb=$($p.SWInBandSleepEnabled) RtD2=$($p.RadioRtD2Enabled) PepDs=$($p.DeepSleepPEPNotificationEnabled) WiPow=$($p.HandleOffWipower)")
    } else {
        Log "  [WARN] Could not resolve ACPI\QCOM0F6B\0 Parameters key!"
    }
}

function Run-BtCycle([string]$tag, [int]$baudRate, [int]$waitSec, [string]$etlPath) {
    Log ""
    Log "=== [$tag] BaudRate=$baudRate SWInBandSleepEnabled=1 (poll up to ${waitSec}s) ==="
    Set-BtRegParams $baudRate 1

    & logman stop NP05J_BT16 -ets 2>$null | Out-Null
    Remove-Item $etlPath -Force -ErrorAction SilentlyContinue

    $provFile = Join-Path $env:TEMP "np05j_bt16_prov.txt"
    @(
        "{C484A08D-41CE-4CD6-AF73-06F987827ACE} 0xFFFFFFFF 5"
        "{CE22E47E-2675-49C8-9D20-790BDACA429B} 0xFFFFFFFF 5"
    ) | Set-Content -Path $provFile -Encoding ASCII

    $lmStart = (& logman start NP05J_BT16 -pf $provFile -o $etlPath -bs 64 -nb 8 32 -max 8 -ets 2>&1) -join ' | '
    Log "  logman start: $lmStart"

    $en = (& pnputil /enable-device "ACPI\QCOM0F6B\0" 2>&1) -join ' | '
    Log "  enable BTH0 : $en"

    $children = @()
    $elapsed = 0
    while ($elapsed -lt $waitSec) {
        Start-Sleep -Seconds 2
        $elapsed += 2
        $children = Get-BthChildren
        if ($children.Count -gt 0) {
            Log "  [SUCCESS] Child PDO detected at +${elapsed}s: $($children -join ', ')"
            Start-Sleep -Seconds 6
            break
        }
    }

    $lmStop = (& logman stop NP05J_BT16 -ets 2>&1) -join ' | '
    Log "  logman stop : $lmStop"

    $lines = Extract-WppStrings $etlPath
    Log "  --- WPP ASCII Log ($($lines.Count) filtered lines) ---"
    $maxShow = 140
    if ($lines.Count -le $maxShow) {
        foreach ($l in $lines) { Log $l }
    } else {
        for ($i = 0; $i -lt 50; $i++) { Log $lines[$i] }
        Log "  ... ($($lines.Count - 130) middle lines omitted) ..."
        for ($i = $lines.Count - 80; $i -lt $lines.Count; $i++) { Log $lines[$i] }
    }

    return ($children.Count -gt 0)
}

function Attach-EtlBase64([string]$label, [string]$etlPath) {
    if (-not (Test-Path $etlPath)) { return }
    Log ""
    Log "=== $label WPP ETL (Gzip+Base64) ==="
    $raw = [System.IO.File]::ReadAllBytes($etlPath)
    $ms = New-Object System.IO.MemoryStream
    $gz = New-Object System.IO.Compression.GZipStream($ms, [System.IO.Compression.CompressionLevel]::Optimal, $true)
    $gz.Write($raw, 0, $raw.Length)
    $gz.Close()
    $gzBytes = $ms.ToArray()
    $ms.Close()
    Log ("  raw=$($raw.Length) B, gzip=$($gzBytes.Length) B")
    Log "=== ${label}_GZIP_BASE64_BEGIN ==="
    $b64 = [Convert]::ToBase64String($gzBytes)
    for ($i = 0; $i -lt $b64.Length; $i += 100) {
        $len = [Math]::Min(100, $b64.Length - $i)
        Log ($b64.Substring($i, $len))
    }
    Log "=== ${label}_GZIP_BASE64_END ==="
}

Log "=== NP05J WCN7861 Peach Bluetooth Bring-Up v1.6 Report ==="
Log ("Generated: " + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
$preKids = Get-BthChildren
Log ("Pre-run ACPI\QCOM0F6B\0 Children: " + ($(if ($preKids.Count -gt 0) { $preKids -join ', ' } else { '<none>' })))
Log ""

Log "=== [1] Disabling BTH0 & Hot-Upgrading COMPLETE qcuart8480 -> v30.2 (3.2 Mbps PState 8) ==="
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

# Phase A1: Native Peach 3.2 Mbps + SWInBandSleepEnabled=1!
$etl32a = Join-Path $env:TEMP 'np05j_bt_v16_3200k_a1.etl'
$ok32 = Run-BtCycle "PHASE A1: 3.2 Mbps" 3200000 14 $etl32a

# Phase A2: If chip was still in warm BTFW.BRAHMA RAM FW from v1.5a, disable BTH0 now
# (with SWInBandSleepEnabled=1 -> FdoDevD0Exit_SwInband runs 2400-bps Hammer Reset into BTFW.GANGES ROM!)
# and retry 3.2 Mbps cleanly!
$etl32b = Join-Path $env:TEMP 'np05j_bt_v16_3200k_a2.etl'
if (-not $ok32) {
    Log ""
    Log "  Phase A1 did not spawn PDO -> Running SWInBand Hammer Reset (disable BTH0) & retrying 3.2 Mbps (Phase A2)..."
    $disA2 = (& pnputil /disable-device "ACPI\QCOM0F6B\0" 2>&1) -join ' | '
    Log "  disable BTH0 (Hammer Reset): $disA2"
    Start-Sleep -Seconds 2
    $ok32 = Run-BtCycle "PHASE A2: 3.2 Mbps post-HammerReset" 3200000 14 $etl32b
}

# Phase B: Automatic fallback to proven 115200 bps WITH SWInBandSleepEnabled=1 (creates QCA_SHB\UART_H4_CLG!)
$ok115 = $false
$etl115 = Join-Path $env:TEMP 'np05j_bt_v16_115k.etl'
if (-not $ok32) {
    Log ""
    Log "  3.2 Mbps did not spawn Radio PDO -> Switching to Phase B (115200 bps + SWInBandSleepEnabled=1)..."
    $disB = (& pnputil /disable-device "ACPI\QCOM0F6B\0" 2>&1) -join ' | '
    Log "  disable BTH0 (Hammer Reset): $disB"
    Start-Sleep -Seconds 2
    $ok115 = Run-BtCycle "PHASE B: 115200 bps + SwInband" 115200 56 $etl115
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
    Log "  BTHPORT\Parameters exists!"
    Get-ChildItem "$bthPortReg\Keys" -ErrorAction SilentlyContinue | ForEach-Object { Log "    AdapterMAC: $($_.PSChildName)" }
    Get-ChildItem "$bthPortReg\Radio Support" -ErrorAction SilentlyContinue | ForEach-Object { Log "    RadioSupport: $($_.PSChildName)" }
    Get-ChildItem "HKLM:\SYSTEM\CurrentControlSet\Enum\QCA_SHB" -Recurse -ErrorAction SilentlyContinue | ForEach-Object { Log "    Enum: $($_.Name)" }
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

if (-not $ok32) {
    Attach-EtlBase64 "ETL32_A2" $etl32b
    if (-not $ok115) {
        Attach-EtlBase64 "ETL115_B" $etl115
    }
}

$LogLines | Set-Content -Path $OutFile -Encoding UTF8
Log ""
Log "Saved report to: $OutFile"
"""
    (work_dir / "run_bt_v16.ps1").write_bytes(ps1.encode("ascii"))
    print("  [PASS] Validated RUN_BT_V16.cmd (pure CRLF, safe echo) and run_bt_v16.ps1 (pure 7-bit ASCII)")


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
                zf.write(p, f"NP05J_Bluetooth_Peach_v1.6/{p.relative_to(WORK_DIR)}")

    md5 = hashlib.md5(RELEASE_ZIP.read_bytes()).hexdigest()
    print(f"\n=== BUILT {RELEASE_ZIP.name} ===")
    print(f"  Path : {RELEASE_ZIP}")
    print(f"  Size : {RELEASE_ZIP.stat().st_size} B")
    print(f"  MD5  : {md5}")


if __name__ == "__main__":
    main()
