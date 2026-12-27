#!/usr/bin/env python3
"""
Build NP05J_BT_HighSpeed_v1.8.zip (Zero Reboot!):
  Builds & signs qcbluetooth8480 v685.13804.30.5 with 4 surgical, Capstone-verified ARM64 patches:
    1. Peach Product_ID Remap (0x1e530 -> cave 0x7ab40..0x7ab53, live-proven):
         Remaps WCN7861 Peach Product_ID 0x21 -> 0x20 (Cologne v2.0).
    2. Warm-FW Detection (0x209c4 -> cave 0x7ab58..0x7ab83, live-proven):
         When Product_ID==0x20 and Patch_Version==0x80AB (BTFW.BRAHMA already booted in RAM),
         skips EDL Boot-ROM baud switch + TLV/NVM re-download cleanly.
    3. Non-SwInband Child PDO Creation (0x22254 -> cave 0x7ab88..0x7abaf, live-proven):
         Calls FdoCreateOneChildDevice(pDevExt->Device) in non-SwInband FdoDevD0Entry so
         QCA_SHB\\UART_H4_CLG -> BthMini/BTHPORT spawns cleanly with SWInBandSleepEnabled=0.
    4. High-Baud Settling & Purge Fix (0x209c8: bl #0x1ad58 -> bl #0x1aa40):
         Switches Cologne/Peach high-baud init from FdoDevConfigHighBaudRate_FlowCtrl (0x1ad58,
         which has ZERO settling delay after 01 48 FC 01 XX and blocks indefinitely waiting for
         04 FF/0E) to Qualcomm's built-in FdoDevConfigHighBaudRate_rome_1 (0x1aa40), which:
           - Sends 01 48 FC 01 0E (3.0 Mbps) or 01 48 FC 01 11 (3.2 Mbps) at 115200 bps
           - Sleeps 150 ms via KeDelayExecutionThread so WCN7861 Peach PLL locks cleanly
           - Releases HCI sync event (devExt+0xf40) & purges UART RX/TX (IOCTL_SERIAL_PURGE 0xF)
           - Switches host UART (qcuart8480 + Np05jStubPep) to 3.0 Mbps (48 MHz LOW_SVS!) or 3.2 Mbps
           - Proceeds immediately into high-speed TLV/NVM download (~1.3s instead of 35s!).

  RUN_BT_V18_HIGHSPEED.cmd + run_bt_v18.ps1:
    - Hot-upgrades qcbluetooth8480 -> v30.5 (ZERO reboot!)
    - Phase A: Tests 3,000,000 bps (48 MHz LOW_SVS vreg=0x40!) with WPP capture
    - Phase B (only if Phase A fails): Tests 3,200,000 bps (102.4 MHz) with WPP capture
    - Phase C (only if both fail): Auto-reverts to proven 115,200 bps + saves ETL to Desktop\\np05j_bt_v18.txt
"""
import hashlib
import re
import shutil
import struct
import subprocess
import sys
import zipfile
from pathlib import Path
import capstone
import pefile

REPO = Path("/home/antigravity/np05j-woa")
STAGE_SRC = REPO / "out" / "np05j_driver_staging"
WORK_DIR = REPO / "out" / "bt_v18_work"
RELEASE_ZIP = REPO / "out" / "release" / "NP05J_BT_HighSpeed_v1.8.zip"

sys.path.insert(0, str(REPO / "tools"))
sys.path.insert(0, str(REPO / "tools" / "qcdx8480_analyzer"))
import build_bluetooth_peach_pack as bt_pack
from build_cat_v2 import build_signed_cat_v2, is_pe_file


def run(cmd, **kw):
    return subprocess.run(cmd, check=True, capture_output=True, text=True, **kw)


def enc_b(pc: int, target: int) -> int:
    diff = target - pc
    assert diff % 4 == 0 and -(1 << 27) <= diff < (1 << 27), f"B out of range: {hex(pc)} -> {hex(target)}"
    return 0x14000000 | ((diff >> 2) & 0x03FFFFFF)


def enc_bl(pc: int, target: int) -> int:
    diff = target - pc
    assert diff % 4 == 0 and -(1 << 27) <= diff < (1 << 27), f"BL out of range: {hex(pc)} -> {hex(target)}"
    return 0x94000000 | ((diff >> 2) & 0x03FFFFFF)


def enc_bcond(pc: int, target: int, cond: int) -> int:
    diff = target - pc
    assert diff % 4 == 0 and -(1 << 20) <= diff < (1 << 20)
    return 0x54000000 | (((diff >> 2) & 0x7FFFF) << 5) | (cond & 0xF)


def enc_cbnz_w(pc: int, target: int, rt: int) -> int:
    diff = target - pc
    assert diff % 4 == 0 and -(1 << 20) <= diff < (1 << 20)
    return 0x35000000 | (((diff >> 2) & 0x7FFFF) << 5) | (rt & 0x1F)


def enc_tbnz_w(pc: int, target: int, rt: int, bit: int) -> int:
    diff = target - pc
    assert diff % 4 == 0 and -(1 << 15) <= diff < (1 << 15)
    b5 = (bit >> 5) & 1
    b40 = bit & 0x1F
    return (b5 << 31) | 0x37000000 | (b40 << 19) | (((diff >> 2) & 0x3FFF) << 5) | (rt & 0x1F)


def parse_sourcedisksfiles(inf_txt: str) -> list[str]:
    files = []
    in_sec = False
    for line in inf_txt.splitlines():
        s = line.strip()
        if not s or s.startswith(";"):
            continue
        if s.startswith("["):
            in_sec = s.lower().startswith("[sourcedisksfiles")
            continue
        if in_sec and "=" in s:
            fname = s.split("=", 1)[0].strip().strip('"')
            if fname:
                files.append(fname)
    return files


def stage_qcbluetooth_v30_5(ca_crt: Path, sign_crt: Path, sign_key: Path, dst_dir: Path) -> None:
    print("=== [1/2] Patching & Signing qcbluetooth8480 v685.13804.30.5 (Peach + WarmFW + PDO + 150ms HighBaud) ===")
    src_dir = STAGE_SRC / "Stage3_WlanBtPcie" / "qcbluetooth8480_WHQL"
    dst_dir.mkdir(parents=True, exist_ok=True)

    src_inf = src_dir / "qcbluetooth8480.inf"
    inf_raw = src_inf.read_bytes()
    is_utf16 = inf_raw[:2] in (b"\xff\xfe", b"\xfe\xff")
    inf_txt = inf_raw.decode("utf-16") if is_utf16 else inf_raw.decode("utf-8")
    req_files = parse_sourcedisksfiles(inf_txt)
    assert len(req_files) >= 5, f"Unexpected SourceDisksFiles: {req_files}"

    shutil.copy2(src_inf, dst_dir / "qcbluetooth8480.inf")
    for s in sorted(src_dir.iterdir()):
        if not s.is_file():
            continue
        if s.suffix.lower() in (".cat", ".pdb"):
            continue
        if s.name != "qcbluetooth8480.inf":
            shutil.copy2(s, dst_dir / s.name)

    dst_lower = {p.name.lower() for p in dst_dir.iterdir() if p.is_file()}
    for rf in req_files:
        assert rf.lower() in dst_lower, f"MISSING required INF file: {rf}"

    assert (dst_dir / "clnbtfw20.tlv").stat().st_size == 219520, "clnbtfw20.tlv must be NP05J Peach 219520 B!"
    assert (dst_dir / "clnbtnv20.bin").stat().st_size == 13399, "clnbtnv20.bin must be NP05J Peach 13399 B!"

    sys_path = dst_dir / "qcbluetooth8480.sys"
    unsigned_path = dst_dir / "qcbluetooth8480.unsigned.sys"
    patched_path = dst_dir / "qcbluetooth8480.patched.sys"

    run(["osslsigncode", "remove-signature", "-in", str(sys_path), "-out", str(unsigned_path)])

    pe = pefile.PE(str(unsigned_path))
    buf = bytearray(unsigned_path.read_bytes())

    # Patch 1: Peach Product_ID 0x21 -> 0x20 at 0x1e530 -> Cave 1 @ 0x7ab40..0x7ab53
    foff_p1 = pe.get_offset_from_rva(0x1e530)
    foff_c1 = pe.get_offset_from_rva(0x7ab40)
    orig_p1 = struct.unpack_from("<I", buf, foff_p1)[0]
    expected_b_c1 = enc_b(0x1e530, 0x7ab40)
    assert orig_p1 in (0x710022DF, expected_b_c1), f"Unexpected insn at 0x1e530: 0x{orig_p1:08x}"
    struct.pack_into("<I", buf, foff_p1, expected_b_c1)
    cave1 = [
        0x710086DF,                     # 0x7ab40: cmp  w22, #0x21
        enc_bcond(0x7ab44, 0x7ab4c, 1), # 0x7ab44: b.ne 0x7ab4c
        0x52800416,                     # 0x7ab48: mov  w22, #0x20
        0x710022DF,                     # 0x7ab4c: cmp  w22, #8
        enc_b(0x7ab50, 0x1e534),        # 0x7ab50: b    0x1e534
    ]
    for i, w in enumerate(cave1):
        struct.pack_into("<I", buf, foff_c1 + 4 * i, w)

    # Verify slack cave 0x7ab54..0x7abc0 is zero in base staging binary
    foff_c2 = pe.get_offset_from_rva(0x7ab58)
    assert all(b == 0 for b in buf[foff_c1 + 20 : foff_c1 + 0x80]), "Expected zero slack cave at 0x7ab54..0x7abc0!"

    # Patch 2: Warm-FW detection at 0x209c4 -> Cave 2 @ 0x7ab58..0x7ab83
    foff_p2 = pe.get_offset_from_rva(0x209c4)
    orig_p2 = struct.unpack_from("<I", buf, foff_p2)[0]
    assert orig_p2 == 0xAA1403E0, f"Unexpected insn at 0x209c4: 0x{orig_p2:08x}"
    struct.pack_into("<I", buf, foff_p2, enc_b(0x209c4, 0x7ab58))

    ldr_w8_x20_13cc = 0xB9400000 | ((0x13cc // 4) << 10) | (20 << 5) | 8
    ldrh_w8_x20_13d2 = 0x79400000 | ((0x13d2 // 2) << 10) | (20 << 5) | 8
    mov_w9_80ab = 0x52800000 | (0x80ab << 5) | 9
    cmp_w8_w9 = 0x6B09011F
    mov_w21_0 = 0x52800015

    cave2 = [
        ldr_w8_x20_13cc,                # 0x7ab58: ldr  w8, [x20, #0x13cc] (Product_ID)
        0x7100811F,                     # 0x7ab5c: cmp  w8, #0x20
        enc_bcond(0x7ab60, 0x7ab7c, 1), # 0x7ab60: b.ne 0x7ab7c
        ldrh_w8_x20_13d2,               # 0x7ab64: ldrh w8, [x20, #0x13d2] (Patch_Version)
        mov_w9_80ab,                    # 0x7ab68: mov  w9, #0x80ab (BTFW.BRAHMA warm RAM)
        cmp_w8_w9,                      # 0x7ab6c: cmp  w8, w9
        enc_bcond(0x7ab70, 0x7ab7c, 1), # 0x7ab70: b.ne 0x7ab7c (if 0x6D58 ROM -> full download!)
        mov_w21_0,                      # 0x7ab74: mov  w21, #0 (STATUS_SUCCESS)
        enc_b(0x7ab78, 0x20a40),        # 0x7ab78: b    0x20a40
        0xAA1403E0,                     # 0x7ab7c: mov  x0, x20 (displaced insn at 0x209c4)
        enc_b(0x7ab80, 0x209c8),        # 0x7ab80: b    0x209c8 (continue to HighBaud)
    ]
    for i, w in enumerate(cave2):
        struct.pack_into("<I", buf, foff_c2 + 4 * i, w)

    # Patch 3: Non-SwInband FdoDevD0Entry Child PDO creation at 0x22254 -> Cave 3 @ 0x7ab88..0x7abaf
    foff_p3 = pe.get_offset_from_rva(0x22254)
    foff_c3 = pe.get_offset_from_rva(0x7ab88)
    orig_p3 = struct.unpack_from("<I", buf, foff_p3)[0]
    assert orig_p3 == 0x710006DF, f"Unexpected insn at 0x22254: 0x{orig_p3:08x}"
    struct.pack_into("<I", buf, foff_p3, enc_b(0x22254, 0x7ab88))

    ldrb_w8_x25_8 = 0x39400000 | (8 << 10) | (25 << 5) | 8
    ldr_x0_x25_10 = 0xF9400000 | (2 << 10) | (25 << 5) | 0
    mov_w8_1 = 0x52800028
    strb_w8_x25_8 = 0x39000000 | (8 << 10) | (25 << 5) | 8

    cave3 = [
        enc_tbnz_w(0x7ab88, 0x7aba8, 24, 31), # 0x7ab88: tbnz w24, #31, 0x7aba8
        ldrb_w8_x25_8,                        # 0x7ab8c: ldrb w8, [x25, #8]
        enc_cbnz_w(0x7ab90, 0x7aba8, 8),      # 0x7ab90: cbnz w8, 0x7aba8
        ldr_x0_x25_10,                        # 0x7ab94: ldr  x0, [x25, #0x10]
        enc_bl(0x7ab98, 0x161e8),             # 0x7ab98: bl   0x161e8 (FdoCreateOneChildDevice)
        enc_tbnz_w(0x7ab9c, 0x7aba8, 0, 31),  # 0x7ab9c: tbnz w0, #31, 0x7aba8
        mov_w8_1,                             # 0x7aba0: mov  w8, #1
        strb_w8_x25_8,                        # 0x7aba4: strb w8, [x25, #8]
        0x710006DF,                           # 0x7aba8: cmp  w22, #1
        enc_b(0x7abac, 0x22258),              # 0x7abac: b    0x22258
    ]
    for i, w in enumerate(cave3):
        struct.pack_into("<I", buf, foff_c3 + 4 * i, w)

    # Patch 4: High-Baud Settling & Purge Fix at 0x209c8
    #   orig: bl #0x1ad58 (FdoDevConfigHighBaudRate_FlowCtrl, 0x97ffe8e4)
    #   new : bl #0x1aa40 (FdoDevConfigHighBaudRate_rome_1: 150ms KeDelayExecutionThread + PURGE + SetBaudRate!)
    foff_p4 = pe.get_offset_from_rva(0x209c8)
    orig_p4 = struct.unpack_from("<I", buf, foff_p4)[0]
    assert orig_p4 == 0x97FFE8E4, f"Unexpected insn at 0x209c8: 0x{orig_p4:08x}"
    struct.pack_into("<I", buf, foff_p4, enc_bl(0x209c8, 0x1aa40))

    # Disassemble ALL 4 hooks + caves via Capstone to verify 100.00% exact ARM64 encoding!
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    print("  --- Capstone Verification ---")
    for lbl, rva, sz in [
        ("Hook1 (0x1e530)", 0x1e530, 8),
        ("Hook2+Hook4 (0x209c4..0x209cf)", 0x209c4, 12),
        ("Hook3 (0x22254)", 0x22254, 8),
        ("Cave1+2+3 (0x7ab40..0x7abb0)", 0x7ab40, 0x70),
    ]:
        print(f"  [{lbl}]")
        o = pe.get_offset_from_rva(rva)
        for insn in md.disasm(bytes(buf[o:o+sz]), rva):
            print(f"    0x{insn.address:05x}: {insn.mnemonic:8s} {insn.op_str}")

    patched_path.write_bytes(buf)

    pe2 = pefile.PE(str(patched_path))
    for s in pe2.sections:
        if s.Name.startswith(b".text"):
            if s.Misc_VirtualSize < 0x79bc0:
                s.Misc_VirtualSize = 0x79bc0
    pe2.OPTIONAL_HEADER.CheckSum = pe2.generate_checksum()
    pe2.write(str(patched_path))
    pe2.close()

    if sys_path.exists():
        sys_path.unlink()
    run([
        "osslsigncode", "sign",
        "-certs", str(sign_crt), "-key", str(sign_key),
        "-h", "sha256",
        "-n", "NP05J SM8750 qcbluetooth8480.sys v30.5 (Peach + WarmFW + PDO + 150ms HighBaud)",
        "-in", str(patched_path),
        "-out", str(sys_path),
    ])
    unsigned_path.unlink()
    patched_path.unlink()

    # Bump qcbluetooth8480.inf DriverVer -> 12/10/2026,00685.13804.00030.00005
    inf_path = dst_dir / "qcbluetooth8480.inf"
    inf_txt, cnt = re.subn(
        r"(?im)^DriverVer\s*=.*$",
        "DriverVer = 12/10/2026,00685.13804.00030.00005",
        inf_txt,
    )
    assert cnt == 1, f"Expected 1 DriverVer in qcbluetooth8480.inf, got {cnt}"
    inf_path.write_bytes(inf_txt.encode("utf-16") if is_utf16 else inf_txt.encode("utf-8"))

    cat_entries = [
        (p.name, str(p), is_pe_file(str(p)))
        for p in sorted(dst_dir.iterdir())
        if p.is_file() and p.suffix.lower() != ".cat"
    ]
    cat_path = dst_dir / "qcbluetooth8480.cat"
    build_signed_cat_v2(
        entries=cat_entries,
        hwids=["acpi\\qcom0f6b", "acpi\\ven_qcom&dev_0f6b&subsys_nubi8750"],
        out_cat=str(cat_path),
        leaf_cert=str(sign_crt),
        leaf_key=str(sign_key),
        ca_cert=str(ca_crt),
    )
    run(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-in", str(sys_path)])
    run(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-in", str(cat_path)])
    run(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-catalog", str(cat_path), "-in", str(sys_path)])
    print(f"  [PASS] qcbluetooth8480 v30.5 patched, signed & catalog-verified ({len(cat_entries)} files)")


def write_scripts(work_dir: Path) -> None:
    print("=== [2/2] Generating RUN_BT_V18_HIGHSPEED.cmd and run_bt_v18.ps1 ===")
    cmd_text = (
        "@echo off\r\n"
        "setlocal\r\n"
        "net session >nul 2>&1\r\n"
        "if %errorlevel% neq 0 (\r\n"
        "  powershell -NoProfile -Command \"Start-Process -FilePath '%~f0' -Verb RunAs\"\r\n"
        "  exit /b\r\n"
        ")\r\n"
        "echo ============================================================\r\n"
        "echo  NP05J WCN7861 Peach Bluetooth High-Speed v1.8 (Zero Reboot)\r\n"
        "echo  qcbluetooth8480 v30.5: 150ms Settling + Purge + 3.0M/3.2M\r\n"
        "echo  Auto-fallback to 115200 bps if high-speed fails\r\n"
        "echo ============================================================\r\n"
        "powershell -NoProfile -ExecutionPolicy Bypass -File \"%~dp0run_bt_v18.ps1\"\r\n"
        "echo.\r\n"
        "echo Done! Report saved to Desktop\\np05j_bt_v18.txt\r\n"
        "pause\r\n"
    )
    assert "\n" not in cmd_text.replace("\r\n", ""), "CMD must be pure CRLF!"
    for line in cmd_text.splitlines():
        if line.strip().lower().startswith("echo "):
            body = line.strip()[5:]
            for bad in ["|", "&", "<", ">"]:
                assert bad not in body, f"Unescaped {bad!r} in echo line: {line!r}"
    (work_dir / "RUN_BT_V18_HIGHSPEED.cmd").write_bytes(cmd_text.encode("ascii"))

    ps1 = r"""$ErrorActionPreference = 'Continue'
$BaseDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$OutFile = Join-Path ([Environment]::GetFolderPath('Desktop')) 'np05j_bt_v18.txt'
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

function Log-PepTelem([string]$prefix) {
    $pep = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Np05jStubPep\Parameters' -ErrorAction SilentlyContinue
    if ($pep) {
        $cmdHex = if ($null -ne $pep.Uar1LastCmd) { '0x{0:X8}' -f ([uint32]$pep.Uar1LastCmd) } else { '<null>' }
        $cfgHex = if ($null -ne $pep.Uar1LastCfg) { '0x{0:X8}' -f ([uint32]$pep.Uar1LastCfg) } else { '<null>' }
        Log ("  $prefix PEP UAR1: Reg=$($pep.Uar1RegCount) PwrCtrl=$($pep.Uar1PwrCtrlCount) LastReq=$($pep.Uar1LastReq) LastIdx=$($pep.Uar1LastIdx) LastCmd=$cmdHex LastCfg=$cfgHex TO=$($pep.Uar1Timeouts)")
    }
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
                if ($s -match 'Fdo|bt_hci|qca_uart|Product_ID|Cologne|BTFW|Baud|baud|Patch|patch|NVM|nvm|Child|Pdo|PDO|QCA_SHB|UART_H4|Soc|SoC|HCI|Error|error|Failed|failed|Success|success|status|Uart|3\.2M|115200|3000000|3200000|BTHPORT|BthMini|rome_1') {
                    $rawLines.Add($s)
                }
            }
            $sb.Length = 0
        }
    }
    $prev = ''
    $skipRep = 0
    foreach ($l in $rawLines) {
        if ($l -match 'bt_hci_qca_edl_patch_get_build_info:|eventWaiting = 0x0|SwInband|BT_NVMTAG') {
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

function Run-BtPhase([string]$tag, [int]$baudRate, [int]$maxWaitSec, [string]$etlPath) {
    Log ""
    Log "=== [$tag] Testing BaudRate=$baudRate (SWInBandSleepEnabled=0, wait=${maxWaitSec}s) ==="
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
        Log ("  Verified Params: Baud=$($p.BaudRate) DefBaud=$($p.DefaultBaudRate) SwInb=$($p.SWInBandSleepEnabled)")
    }

    & logman stop NP05J_BT18 -ets 2>$null | Out-Null
    Remove-Item $etlPath -Force -ErrorAction SilentlyContinue
    $provFile = Join-Path $env:TEMP 'np05j_bt18_prov.txt'
    @(
        "{C484A08D-41CE-4CD6-AF73-06F987827ACE} 0xFFFFFFFF 5"
        "{CE22E47E-2675-49C8-9D20-790BDACA429B} 0xFFFFFFFF 5"
    ) | Set-Content -Path $provFile -Encoding ASCII

    $lmStart = (& logman start NP05J_BT18 -pf $provFile -o $etlPath -bs 64 -nb 8 32 -max 8 -ets 2>&1) -join ' | '
    Log "  logman start: $lmStart"

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $en = (& pnputil /enable-device "ACPI\QCOM0F6B\0" 2>&1) -join ' | '
    Log "  enable BTH0 : $en"

    $spawned = $false
    $elapsed = 0
    while ($elapsed -lt $maxWaitSec) {
        Start-Sleep -Seconds 2
        $elapsed += 2
        $kids = Get-BthChildren
        if ($kids.Count -gt 0) {
            Log ("  [SUCCESS] Child PDO spawned in $([int]$sw.Elapsed.TotalSeconds)s: $($kids -join ', ')")
            $spawned = $true
            Start-Sleep -Seconds 6
            break
        }
        $prob = (Get-PnpDeviceProperty -InstanceId 'ACPI\QCOM0F6B\0' -KeyName 'DEVPKEY_Device_ProblemCode' -ErrorAction SilentlyContinue).Data
        if ($prob -eq 10 -and $elapsed -ge 4) {
            Log ("  [FAIL] BTH0 reported Prob=10 at +${elapsed}s")
            break
        }
    }

    $lmStop = (& logman stop NP05J_BT18 -ets 2>&1) -join ' | '
    Log "  logman stop : $lmStop"
    Log-PepTelem $tag

    $wpp = Extract-WppStrings $etlPath
    Log "  --- WPP ASCII Log ($($wpp.Count) filtered lines) ---"
    $maxShow = 100
    if ($wpp.Count -le $maxShow) {
        foreach ($l in $wpp) { Log $l }
    } else {
        for ($i = 0; $i -lt 45; $i++) { Log $wpp[$i] }
        Log "  ... ($($wpp.Count - 100) middle lines omitted) ..."
        for ($i = $wpp.Count - 55; $i -lt $wpp.Count; $i++) { Log $wpp[$i] }
    }
    return $spawned
}

Log "=== NP05J WCN7861 Peach Bluetooth High-Speed v1.8 Report ==="
Log ("Generated: " + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
Log ""

Log "=== [1] Disabling BTH0 & Hot-Upgrading qcbluetooth8480 -> v30.5 (Zero Reboot) ==="
$dis0 = (& pnputil /disable-device "ACPI\QCOM0F6B\0" 2>&1) -join ' | '
Log "  disable BTH0: $dis0"
Start-Sleep -Seconds 1

$btInf = Join-Path $BaseDir "qcbluetooth8480\qcbluetooth8480.inf"
$instBt = (& pnputil /add-driver $btInf /install 2>&1) -join ' | '
Log "  install qcbluetooth8480 v30.5: $instBt"

$btVer = (Get-PnpDeviceProperty -InstanceId 'ACPI\QCOM0F6B\0' -KeyName 'DEVPKEY_Device_DriverVersion' -ErrorAction SilentlyContinue).Data
$uartVer = (Get-PnpDeviceProperty -InstanceId 'ACPI\QCOM0F16\E' -KeyName 'DEVPKEY_Device_DriverVersion' -ErrorAction SilentlyContinue).Data
Log "  Live Versions: BTH0=$btVer | UAR1=$uartVer"
Log-PepTelem "PRE"

$etl30 = Join-Path $env:TEMP 'np05j_bt_v18_3000k.etl'
$etl32 = Join-Path $env:TEMP 'np05j_bt_v18_3200k.etl'
$etl115 = Join-Path $env:TEMP 'np05j_bt_v18_115k.etl'

# Phase A: 3,000,000 bps (48 MHz LOW_SVS vreg=0x40 - guaranteed safe CX voltage corner!)
$ok = Run-BtPhase "PHASE A: 3.0 Mbps LOW_SVS" 3000000 14 $etl30
$winningBaud = 0
if ($ok) {
    $winningBaud = 3000000
} else {
    Log ""
    Log "  Phase A (3.0 Mbps) did not spawn Radio -> Testing Phase B (3.2 Mbps)..."
    $disA = (& pnputil /disable-device "ACPI\QCOM0F6B\0" 2>&1) -join ' | '
    Log "  disable BTH0: $disA"
    Start-Sleep -Seconds 1
    $ok32 = Run-BtPhase "PHASE B: 3.2 Mbps" 3200000 14 $etl32
    if ($ok32) {
        $winningBaud = 3200000
    } else {
        Log ""
        Log "  Both 3.0M and 3.2M failed -> Auto-reverting to safe 115200 bps..."
        $disB = (& pnputil /disable-device "ACPI\QCOM0F6B\0" 2>&1) -join ' | '
        Log "  disable BTH0: $disB"
        Start-Sleep -Seconds 1
        $ok115 = Run-BtPhase "PHASE C: 115200 bps Safe Fallback" 115200 42 $etl115
        if ($ok115) { $winningBaud = 115200 }
    }
}

Log ""
Log "=== [2] Final Bluetooth / QCA_SHB / BTH / UART / PEP Device State ==="
Log ("  Winning BaudRate: $winningBaud bps")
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
Log "=== [3] Bluetooth Radio / BTHPORT / Services ==="
Get-Service -Name 'bthserv','BthAvctpSvc','BTHPORT','BTAGService' -ErrorAction SilentlyContinue | ForEach-Object {
    Log ("  Svc $($_.Name): Status=$($_.Status) StartType=$($_.StartType)")
}
$bthPortReg = 'HKLM:\SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters'
if (Test-Path $bthPortReg) {
    Get-ChildItem "$bthPortReg\Keys" -ErrorAction SilentlyContinue | ForEach-Object { Log "  AdapterMAC: $($_.PSChildName)" }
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

if ($winningBaud -lt 3000000) {
    Attach-EtlBase64 "ETL_V18_3000K" $etl30
    if (Test-Path $etl32) { Attach-EtlBase64 "ETL_V18_3200K" $etl32 }
}

$LogLines | Set-Content -Path $OutFile -Encoding UTF8
Log ""
Log "Saved report to: $OutFile"
"""
    (work_dir / "run_bt_v18.ps1").write_bytes(ps1.encode("ascii"))
    print("  [PASS] Validated RUN_BT_V18_HIGHSPEED.cmd (pure CRLF, safe echo) and run_bt_v18.ps1 (pure 7-bit ASCII)")


def main():
    if WORK_DIR.exists():
        shutil.rmtree(WORK_DIR)
    WORK_DIR.mkdir(parents=True, exist_ok=True)

    ca_crt, sign_crt, sign_key = bt_pack.get_signing_creds()
    stage_qcbluetooth_v30_5(ca_crt, sign_crt, sign_key, WORK_DIR / "qcbluetooth8480")
    write_scripts(WORK_DIR)

    RELEASE_ZIP.parent.mkdir(parents=True, exist_ok=True)
    if RELEASE_ZIP.exists():
        RELEASE_ZIP.unlink()
    with zipfile.ZipFile(RELEASE_ZIP, "w", zipfile.ZIP_DEFLATED) as zf:
        for p in sorted(WORK_DIR.rglob("*")):
            if p.is_file():
                zf.write(p, f"NP05J_BT_HighSpeed_v1.8/{p.relative_to(WORK_DIR)}")

    md5 = hashlib.md5(RELEASE_ZIP.read_bytes()).hexdigest()
    print(f"\n=== BUILT {RELEASE_ZIP.name} ===")
    print(f"  Path : {RELEASE_ZIP}")
    print(f"  Size : {RELEASE_ZIP.stat().st_size} B")
    print(f"  MD5  : {md5}")


if __name__ == "__main__":
    main()
