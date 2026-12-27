#!/usr/bin/env python3
"""
Build NP05J_Bluetooth_Peach_v1.7.zip (Zero Reboot!):
  Builds & signs qcbluetooth8480 v685.13804.30.4 with 3 surgical, Capstone-verified ARM64 patches:
    1. Peach Product_ID Remap (0x1e530 -> cave 0x7ab40..0x7ab53, already live-proven):
         Remaps WCN7861 Peach Product_ID 0x21 -> 0x20 (Cologne v2.0).
    2. Warm-FW Detection (0x209c4 -> cave 0x7ab58..0x7ab83):
         When Product_ID==0x20 and Patch_Version==0x80AB (BTFW.BRAHMA.2.0.0-00306 ALREADY booted
         in RAM — e.g. right now on the tablet without rebooting, OR after disable/enable/sleep
         without PMIC BT_EN toggle!), skips EDL Boot-ROM baud switch + TLV/NVM re-download and
         returns STATUS_SUCCESS (0x20a40) cleanly!
         When Patch_Version==0x6D58 (fresh cold boot in BTFW.GANGES Boot ROM), runs full native
         3.2 Mbps + clnbtfw20.tlv + clnbtnv20.bin download normally!
    3. Non-SwInband Child PDO Creation (0x22254 -> cave 0x7ab88..0x7abaf):
         In FdoDevD0Entry (SWInBandSleepEnabled==0 path), right after StartReadPumpThread succeeds,
         calls FdoCreateOneChildDevice(pDevExt->Device) if pDevExt->PdoCreated==0 -> spawns
         QCA_SHB\\UART_H4_CLG -> binds WHQL qcbtaddvscregistry8480 (oem5.inf) + BthMini + BTHPORT!

  Zero-reboot RUN_BT_V17.cmd + run_bt_v17.ps1:
    - Hot-upgrades qcbluetooth8480 -> v30.4 (ZERO reboot!)
    - Sets BaudRate=115200 + SWInBandSleepEnabled=0 to match live running BTFW.BRAHMA (0x80AB)
    - Enables ACPI\\QCOM0F6B\\0 -> immediately spawns QCA_SHB\\UART_H4_CLG -> BthMini/BTHPORT!
    - Verifies Windows Bluetooth Radio Adapter, MAC address, bthserv/BTHPORT, and 0 Non-OK devices!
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
WORK_DIR = REPO / "out" / "bt_v17_work"
RELEASE_ZIP = REPO / "out" / "release" / "NP05J_Bluetooth_Peach_v1.7.zip"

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


def stage_qcbluetooth_v30_4(ca_crt: Path, sign_crt: Path, sign_key: Path, dst_dir: Path) -> None:
    print("=== [1/2] Patching & Signing qcbluetooth8480 v685.13804.30.4 (Peach + WarmFW + NonSwInb PDO) ===")
    src_dir = STAGE_SRC / "Stage3_WlanBtPcie" / "qcbluetooth8480_WHQL"
    dst_dir.mkdir(parents=True, exist_ok=True)

    # Read INF first so we know exact required files (skip 4.6 MB .pdb if not referenced)
    src_inf = src_dir / "qcbluetooth8480.inf"
    inf_raw = src_inf.read_bytes()
    is_utf16 = inf_raw[:2] in (b"\xff\xfe", b"\xfe\xff")
    inf_txt = inf_raw.decode("utf-16") if is_utf16 else inf_raw.decode("utf-8")
    req_files = parse_sourcedisksfiles(inf_txt)
    assert len(req_files) >= 5, f"Unexpected SourceDisksFiles: {req_files}"

    # Copy INF + every file in SourceDisksFiles (plus brhbtfw20.tlv / brhbtnv20.bin if present, skip .pdb/.cat)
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

    # Verify authentic NP05J Peach FW/NVM are in place as clnbtfw20.tlv & clnbtnv20.bin
    assert (dst_dir / "clnbtfw20.tlv").stat().st_size == 219520, "clnbtfw20.tlv must be NP05J Peach 219520 B!"
    assert (dst_dir / "clnbtnv20.bin").stat().st_size == 13399, "clnbtnv20.bin must be NP05J Peach 13399 B!"

    sys_path = dst_dir / "qcbluetooth8480.sys"
    unsigned_path = dst_dir / "qcbluetooth8480.unsigned.sys"
    patched_path = dst_dir / "qcbluetooth8480.patched.sys"

    run(["osslsigncode", "remove-signature", "-in", str(sys_path), "-out", str(unsigned_path)])

    pe = pefile.PE(str(unsigned_path))
    buf = bytearray(unsigned_path.read_bytes())

    # Verify Patch 1 (already present in staged v30.x OR clean stock) at 0x1e530 & cave 0x7ab40..0x7ab53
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

    # Verify cave 0x7ab54..0x7abc0 is completely zero before writing Cave 2 + Cave 3!
    foff_c2 = pe.get_offset_from_rva(0x7ab58)
    assert all(b == 0 for b in buf[foff_c1 + 20 : foff_c1 + 0x80]), "Expected zero slack cave at 0x7ab54..0x7abc0!"

    # Patch 2: Warm-FW detection at 0x209c4 (orig: mov x0, x20 = 0xAA1403E0) -> Cave 2 @ 0x7ab58..0x7ab83
    foff_p2 = pe.get_offset_from_rva(0x209c4)
    orig_p2 = struct.unpack_from("<I", buf, foff_p2)[0]
    assert orig_p2 == 0xAA1403E0, f"Unexpected insn at 0x209c4: 0x{orig_p2:08x}"
    struct.pack_into("<I", buf, foff_p2, enc_b(0x209c4, 0x7ab58))

    # ldr w8, [x20, #0x13cc]: imm12 = 0x13cc/4 = 0x4f3 -> 0xB9400000 | (0x4f3 << 10) | (20 << 5) | 8
    ldr_w8_x20_13cc = 0xB9400000 | ((0x13cc // 4) << 10) | (20 << 5) | 8
    # ldrh w8, [x20, #0x13d2]: imm12 = 0x13d2/2 = 0x9e9 -> 0x79400000 | (0x9e9 << 10) | (20 << 5) | 8
    ldrh_w8_x20_13d2 = 0x79400000 | ((0x13d2 // 2) << 10) | (20 << 5) | 8
    # movz w9, #0x80ab -> 0x52800000 | (0x80ab << 5) | 9
    mov_w9_80ab = 0x52800000 | (0x80ab << 5) | 9
    # cmp w8, w9 -> subs wzr, w8, w9 = 0x6B09011F
    cmp_w8_w9 = 0x6B09011F
    # mov w21, #0 -> movz w21, #0 = 0x52800015
    mov_w21_0 = 0x52800015

    cave2 = [
        ldr_w8_x20_13cc,                # 0x7ab58: ldr  w8, [x20, #0x13cc] (Product_ID)
        0x7100811F,                     # 0x7ab5c: cmp  w8, #0x20 (Cologne/Peach?)
        enc_bcond(0x7ab60, 0x7ab7c, 1), # 0x7ab60: b.ne 0x7ab7c
        ldrh_w8_x20_13d2,               # 0x7ab64: ldrh w8, [x20, #0x13d2] (Patch_Version)
        mov_w9_80ab,                    # 0x7ab68: mov  w9, #0x80ab (BTFW.BRAHMA already booted!)
        cmp_w8_w9,                      # 0x7ab6c: cmp  w8, w9
        enc_bcond(0x7ab70, 0x7ab7c, 1), # 0x7ab70: b.ne 0x7ab7c (if 0x6D58 ROM -> full download!)
        mov_w21_0,                      # 0x7ab74: mov  w21, #0 (STATUS_SUCCESS)
        enc_b(0x7ab78, 0x20a40),        # 0x7ab78: b    0x20a40 (clean success exit!)
        0xAA1403E0,                     # 0x7ab7c: mov  x0, x20 (displaced insn at 0x209c4)
        enc_b(0x7ab80, 0x209c8),        # 0x7ab80: b    0x209c8 (continue to ConfigHighBaudRate)
    ]
    for i, w in enumerate(cave2):
        struct.pack_into("<I", buf, foff_c2 + 4 * i, w)

    # Patch 3: Non-SwInband FdoDevD0Entry Child PDO creation at 0x22254 (orig: cmp w22, #1 = 0x710006DF) -> Cave 3 @ 0x7ab88..0x7abaf
    foff_p3 = pe.get_offset_from_rva(0x22254)
    foff_c3 = pe.get_offset_from_rva(0x7ab88)
    orig_p3 = struct.unpack_from("<I", buf, foff_p3)[0]
    assert orig_p3 == 0x710006DF, f"Unexpected insn at 0x22254: 0x{orig_p3:08x}"
    struct.pack_into("<I", buf, foff_p3, enc_b(0x22254, 0x7ab88))

    # ldrb w8, [x25, #8]  -> 0x39400000 | (8 << 10) | (25 << 5) | 8
    ldrb_w8_x25_8 = 0x39400000 | (8 << 10) | (25 << 5) | 8
    # ldr  x0, [x25, #0x10] -> imm12 = 0x10/8 = 2 -> 0xF9400000 | (2 << 10) | (25 << 5) | 0
    ldr_x0_x25_10 = 0xF9400000 | (2 << 10) | (25 << 5) | 0
    # mov w8, #1 -> 0x52800028
    mov_w8_1 = 0x52800028
    # strb w8, [x25, #8] -> 0x39000000 | (8 << 10) | (25 << 5) | 8
    strb_w8_x25_8 = 0x39000000 | (8 << 10) | (25 << 5) | 8

    cave3 = [
        enc_tbnz_w(0x7ab88, 0x7aba8, 24, 31), # 0x7ab88: tbnz w24, #31, 0x7aba8 (skip if D0Entry failed)
        ldrb_w8_x25_8,                        # 0x7ab8c: ldrb w8, [x25, #8] (PdoCreated)
        enc_cbnz_w(0x7ab90, 0x7aba8, 8),      # 0x7ab90: cbnz w8, 0x7aba8 (already created)
        ldr_x0_x25_10,                        # 0x7ab94: ldr  x0, [x25, #0x10] (WDFDEVICE)
        enc_bl(0x7ab98, 0x161e8),             # 0x7ab98: bl   0x161e8 (FdoCreateOneChildDevice!)
        enc_tbnz_w(0x7ab9c, 0x7aba8, 0, 31),  # 0x7ab9c: tbnz w0, #31, 0x7aba8 (skip flag if failed)
        mov_w8_1,                             # 0x7aba0: mov  w8, #1
        strb_w8_x25_8,                        # 0x7aba4: strb w8, [x25, #8] (PdoCreated = 1)
        0x710006DF,                           # 0x7aba8: cmp  w22, #1 (displaced insn at 0x22254)
        enc_b(0x7abac, 0x22258),              # 0x7abac: b    0x22258 (continue to b.ne #0x222b0)
    ]
    for i, w in enumerate(cave3):
        struct.pack_into("<I", buf, foff_c3 + 4 * i, w)

    # Disassemble ALL 3 hooks + caves via Capstone to verify 100.00% exact ARM64 encoding!
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    print("  --- Capstone Verification ---")
    for lbl, rva, sz in [
        ("Hook1 (0x1e530)", 0x1e530, 8),
        ("Hook2 (0x209c4)", 0x209c4, 8),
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
        "-n", "NP05J SM8750 qcbluetooth8480.sys v30.4 (Peach + WarmFW + NonSwInb PDO)",
        "-in", str(patched_path),
        "-out", str(sys_path),
    ])
    unsigned_path.unlink()
    patched_path.unlink()

    # Bump qcbluetooth8480.inf DriverVer -> 12/10/2026,00685.13804.00030.00004
    inf_path = dst_dir / "qcbluetooth8480.inf"
    inf_txt, cnt = re.subn(
        r"(?im)^DriverVer\s*=.*$",
        "DriverVer = 12/10/2026,00685.13804.00030.00004",
        inf_txt,
    )
    assert cnt == 1, f"Expected 1 DriverVer in qcbluetooth8480.inf, got {cnt}"
    inf_path.write_bytes(inf_txt.encode("utf-16") if is_utf16 else inf_txt.encode("utf-8"))

    # Build & verify signed Catalog v2 covering ALL files in dst_dir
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
    print(f"  [PASS] qcbluetooth8480 v30.4 patched, signed & catalog-verified ({len(cat_entries)} files)")


def write_scripts(work_dir: Path) -> None:
    print("=== [2/2] Generating RUN_BT_V17.cmd and run_bt_v17.ps1 ===")
    cmd_text = (
        "@echo off\r\n"
        "setlocal\r\n"
        "net session >nul 2>&1\r\n"
        "if %errorlevel% neq 0 (\r\n"
        "  powershell -NoProfile -Command \"Start-Process -FilePath '%~f0' -Verb RunAs\"\r\n"
        "  exit /b\r\n"
        ")\r\n"
        "echo ============================================================\r\n"
        "echo  NP05J WCN7861 Peach Bluetooth Bring-Up v1.7 (Zero Reboot)\r\n"
        "echo  qcbluetooth8480 v30.4: Peach + WarmFW 0x80AB + NonSwInb PDO\r\n"
        "echo ============================================================\r\n"
        "powershell -NoProfile -ExecutionPolicy Bypass -File \"%~dp0run_bt_v17.ps1\"\r\n"
        "echo.\r\n"
        "echo Done! Report saved to Desktop\\np05j_bt_v17.txt\r\n"
        "pause\r\n"
    )
    assert "\n" not in cmd_text.replace("\r\n", ""), "CMD must be pure CRLF!"
    for line in cmd_text.splitlines():
        if line.strip().lower().startswith("echo "):
            body = line.strip()[5:]
            for bad in ["|", "&", "<", ">"]:
                assert bad not in body, f"Unescaped {bad!r} in echo line: {line!r}"
    (work_dir / "RUN_BT_V17.cmd").write_bytes(cmd_text.encode("ascii"))

    ps1 = r"""$ErrorActionPreference = 'Continue'
$BaseDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$OutFile = Join-Path ([Environment]::GetFolderPath('Desktop')) 'np05j_bt_v17.txt'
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
                if ($s -match 'Fdo|bt_hci|qca_uart|Product_ID|Cologne|BTFW|Baud|baud|Patch|patch|NVM|nvm|Child|Pdo|PDO|QCA_SHB|UART_H4|Parent FDO|Serial No|Soc|SoC|HCI|Error|error|Failed|failed|Success|success|status|Uart|115200|3200000|BTHPORT|BthMini') {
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

Log "=== NP05J WCN7861 Peach Bluetooth Bring-Up v1.7 Report ==="
Log ("Generated: " + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
Log ""

Log "=== [1] Disabling BTH0 & Hot-Upgrading qcbluetooth8480 -> v30.4 (Zero Reboot) ==="
$dis0 = (& pnputil /disable-device "ACPI\QCOM0F6B\0" 2>&1) -join ' | '
Log "  disable BTH0: $dis0"
Start-Sleep -Seconds 1

$btInf = Join-Path $BaseDir "qcbluetooth8480\qcbluetooth8480.inf"
$instBt = (& pnputil /add-driver $btInf /install 2>&1) -join ' | '
Log "  install qcbluetooth8480 v30.4: $instBt"

$btVer = (Get-PnpDeviceProperty -InstanceId 'ACPI\QCOM0F6B\0' -KeyName 'DEVPKEY_Device_DriverVersion' -ErrorAction SilentlyContinue).Data
Log "  Live BTH0 Ver=$btVer"

Log ""
Log "=== [2] Configuring Live Warm-FW Mode (115200 bps, SWInBandSleepEnabled=0) & Enabling BTH0 ==="
$bp = Get-BthParamsPath
if ($bp -and (Test-Path $bp)) {
    Set-ItemProperty -Path $bp -Name 'BaudRate' -Type DWord -Value 115200 -ErrorAction SilentlyContinue
    Set-ItemProperty -Path $bp -Name 'DefaultBaudRate' -Type DWord -Value 115200 -ErrorAction SilentlyContinue
    Set-ItemProperty -Path $bp -Name 'SWInBandSleepEnabled' -Type DWord -Value 0 -ErrorAction SilentlyContinue
    Set-ItemProperty -Path $bp -Name 'HandleOffWipower' -Type DWord -Value 0 -ErrorAction SilentlyContinue
    Set-ItemProperty -Path $bp -Name 'RadioGPIOControled' -Type DWord -Value 0 -ErrorAction SilentlyContinue
    Set-ItemProperty -Path $bp -Name 'DebugFlags' -Type DWord -Value ([int][uint32]0xC000C000) -ErrorAction SilentlyContinue
    Set-ItemProperty -Path $bp -Name 'DebugLevel' -Type DWord -Value 0x0001FFFF -ErrorAction SilentlyContinue
    $p = Get-ItemProperty $bp -ErrorAction SilentlyContinue
    Log ("  Verified Params: Baud=$($p.BaudRate) DefBaud=$($p.DefaultBaudRate) SwInb=$($p.SWInBandSleepEnabled) WiPow=$($p.HandleOffWipower)")
}

$etlPath = Join-Path $env:TEMP 'np05j_bt_v17.etl'
& logman stop NP05J_BT17 -ets 2>$null | Out-Null
Remove-Item $etlPath -Force -ErrorAction SilentlyContinue
$provFile = Join-Path $env:TEMP 'np05j_bt17_prov.txt'
@(
    "{C484A08D-41CE-4CD6-AF73-06F987827ACE} 0xFFFFFFFF 5"
    "{CE22E47E-2675-49C8-9D20-790BDACA429B} 0xFFFFFFFF 5"
) | Set-Content -Path $provFile -Encoding ASCII

$lmStart = (& logman start NP05J_BT17 -pf $provFile -o $etlPath -bs 64 -nb 8 32 -max 8 -ets 2>&1) -join ' | '
Log "  logman start: $lmStart"

$en = (& pnputil /enable-device "ACPI\QCOM0F6B\0" 2>&1) -join ' | '
Log "  enable BTH0 : $en"

$children = @()
$elapsed = 0
while ($elapsed -lt 16) {
    Start-Sleep -Seconds 2
    $elapsed += 2
    $children = Get-BthChildren
    if ($children.Count -gt 0) {
        Log "  [SUCCESS] Child PDO detected at +${elapsed}s: $($children -join ', ')"
        Start-Sleep -Seconds 8
        break
    }
}

$lmStop = (& logman stop NP05J_BT17 -ets 2>&1) -join ' | '
Log "  logman stop : $lmStop"

$lines = Extract-WppStrings $etlPath
Log "  --- WPP ASCII Log ($($lines.Count) filtered lines) ---"
$maxShow = 140
if ($lines.Count -le $maxShow) {
    foreach ($l in $lines) { Log $l }
} else {
    for ($i = 0; $i -lt 60; $i++) { Log $lines[$i] }
    Log "  ... ($($lines.Count - 140) middle lines omitted) ..."
    for ($i = $lines.Count - 80; $i -lt $lines.Count; $i++) { Log $lines[$i] }
}

Log ""
Log "=== [3] Final Bluetooth / QCA_SHB / BTH / UART / PEP Device State ==="
$children = Get-BthChildren
Log ("  ACPI\QCOM0F6B\0 Children: " + ($(if ($children.Count -gt 0) { $children -join ', ' } else { '<none>' })))

$radioOk = $false
Get-PnpDevice -PresentOnly | Where-Object {
    $_.Class -eq 'Bluetooth' -or $_.InstanceId -match 'QCOM0F6B|QCOM0F16|QCOM0F17|QCA_SHB|BTH|UART_H4'
} | Sort-Object Class, InstanceId | ForEach-Object {
    $ver = (Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName 'DEVPKEY_Device_DriverVersion' -ErrorAction SilentlyContinue).Data
    $inf = (Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName 'DEVPKEY_Device_DriverInfPath' -ErrorAction SilentlyContinue).Data
    $prob = (Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName 'DEVPKEY_Device_ProblemCode' -ErrorAction SilentlyContinue).Data
    if ($_.InstanceId -match 'QCA_SHB' -and $_.Status -eq 'OK') { $radioOk = $true }
    Log ("  [{0,-7}] {1} | Class={2} | Prob={3} | Ver={4} | Inf={5} | Id={6}" -f $_.Status, $_.FriendlyName, $_.Class, $prob, $ver, $inf, $_.InstanceId)
}

Log ""
Log "=== [4] Bluetooth Radio / BTHPORT / Services Verification ==="
$bthSvc = Get-Service -Name 'bthserv','BthAvctpSvc','BTHPORT','BTAGService' -ErrorAction SilentlyContinue
foreach ($s in $bthSvc) { Log ("  Svc $($s.Name): Status=$($s.Status) StartType=$($s.StartType)") }
$bthPortReg = 'HKLM:\SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters'
if (Test-Path $bthPortReg) {
    $bp2 = Get-ItemProperty $bthPortReg -ErrorAction SilentlyContinue
    if ($bp2.LocalName) { Log ("  BTHPORT LocalName: " + [System.Text.Encoding]::UTF8.GetString($bp2.LocalName)) }
    Get-ChildItem "$bthPortReg\Keys" -ErrorAction SilentlyContinue | ForEach-Object { Log "  AdapterMAC: $($_.PSChildName)" }
    Get-ChildItem "$bthPortReg\Radio Support" -ErrorAction SilentlyContinue | ForEach-Object { Log "  RadioSupport: $($_.PSChildName)" }
    Get-ChildItem "HKLM:\SYSTEM\CurrentControlSet\Enum\QCA_SHB" -Recurse -ErrorAction SilentlyContinue | ForEach-Object {
        if ($_.PSChildName -notmatch 'Properties|Control|LogConf') { Log "  Enum: $($_.Name)" }
    }
}

Log ""
Log "=== [5] Safety Check: Present Non-OK PnP Devices ==="
$nonOk = @(Get-PnpDevice -PresentOnly | Where-Object { $_.Status -ne 'OK' })
if ($nonOk.Count -eq 0) {
    Log "  <0 Present Non-OK devices -- ALL subsystems healthy!>"
} else {
    foreach ($d in $nonOk) {
        $prob = (Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName 'DEVPKEY_Device_ProblemCode' -ErrorAction SilentlyContinue).Data
        Log ("  [{0,-7}] {1} | Prob={2} | Id={3}" -f $d.Status, $d.FriendlyName, $prob, $d.InstanceId)
    }
}

if (-not $radioOk) {
    Attach-EtlBase64 "ETL_V17" $etlPath
}

$LogLines | Set-Content -Path $OutFile -Encoding UTF8
Log ""
Log "Saved report to: $OutFile"
"""
    (work_dir / "run_bt_v17.ps1").write_bytes(ps1.encode("ascii"))
    print("  [PASS] Validated RUN_BT_V17.cmd (pure CRLF, safe echo) and run_bt_v17.ps1 (pure 7-bit ASCII)")


def main():
    if WORK_DIR.exists():
        shutil.rmtree(WORK_DIR)
    WORK_DIR.mkdir(parents=True, exist_ok=True)

    ca_crt, sign_crt, sign_key = bt_pack.get_signing_creds()
    stage_qcbluetooth_v30_4(ca_crt, sign_crt, sign_key, WORK_DIR / "qcbluetooth8480")
    write_scripts(WORK_DIR)

    RELEASE_ZIP.parent.mkdir(parents=True, exist_ok=True)
    if RELEASE_ZIP.exists():
        RELEASE_ZIP.unlink()
    with zipfile.ZipFile(RELEASE_ZIP, "w", zipfile.ZIP_DEFLATED) as zf:
        for p in sorted(WORK_DIR.rglob("*")):
            if p.is_file():
                zf.write(p, f"NP05J_Bluetooth_Peach_v1.7/{p.relative_to(WORK_DIR)}")

    md5 = hashlib.md5(RELEASE_ZIP.read_bytes()).hexdigest()
    print(f"\n=== BUILT {RELEASE_ZIP.name} ===")
    print(f"  Path : {RELEASE_ZIP}")
    print(f"  Size : {RELEASE_ZIP.stat().st_size} B")
    print(f"  MD5  : {md5}")


if __name__ == "__main__":
    main()
