#!/usr/bin/env python3
"""
Build NP05J_BT_HighSpeed_v1.9.zip (Clean 2-Step Live Probe + High-Speed Bring-Up):

  1. Np05jStubPep v4.8.0.0 (ACPI\\QCOM0F17):
       - Maps UAR1 PState 8 to SM8750 51.2 MHz LOW_SVS (SRC=6 GPLL0_EVEN 300M, M=64, N=375,
         vreg=0x40 LOW_SVS -- 100% binary-verified against NP05J ClockDxe.efi @ 0x35b48!).
       - Gives exact 3,200,000 bps at CLK_DIV=1 without needing SVS voltage corner (102.4 MHz)!

  2. qcuart8480 v685.13804.30.3 (ACPI\\QCOM0F16, all 4 BSRC bins + EnableDma=0):
       - Patch 1 (RVA 0x11564): Accept UartSerialBus Rev 1 AND UartSerialBusV2 Rev 2.
       - Patch 2 (RVA 0x176DC): (3200000, 102400000, 32) -> requests PState 8 (which Np05jStubPep
         v4.8 sets to 51.2 MHz LOW_SVS) with SER_CLK_DIV=1 (51.2M / 16 = 3,200,000 bps exact!).

  3. qcbluetooth8480 v685.13804.30.6 (ACPI\\QCOM0F6B, NP05J Peach FW 219520 B + NVM 13399 B):
       - Patch 1 (0x1e530 -> 0x7ab40): Peach Product_ID 0x21 -> 0x20.
       - Patch 2 (0x209c4 -> 0x7ab58): Warm-FW 0x80AB guard.
       - Patch 3 (0x22254 -> 0x7ab88): Non-SwInband Child PDO creation (QCA_SHB\\UART_H4_CLG).
       - Patch 4 (0x209c8 keeps FlowCtrl 0x1ad58; hook 0x1af20 -> fothk cave 0x7b100):
           Linux hci_qca.c parity! Sends 01 48 FC 01 XX with RTS cleared, sleeps 20 ms via
           KeDelayExecutionThread (IAT [0x7c420]) so WCN7861 Peach switches baud cleanly, then
           FlowCtrl switches host UART baud, re-asserts RTS + Auto-RTS, and waits strictly (1s)
           for 04 0E / 04 FF ACK (NEVER blindly blasting 256 packets and wedging CTS!).
       - Patch 5A (0x3560 -> fothk cave 0x7b160) & Patch 5B (0x160c8 -> fothk cave 0x7b1c0):
           Extends BOTH EDL_SET_BAUDRATE and SetNVMBaudRate (Tag 17) to support ALL standard
           QCA speeds: 3200000 (0x11), 3000000 (0x0E), 2000000 (0x0D), 921600 (0x0A),
           460800 (0x07), 230400 (0x05), and 115200 (0x00).

  4. Zero-Typing 2-Step Workflow:
       - STEP1_INSTALL_AND_PREP.cmd:
           Installs Np05jStubPep v4.8 + qcuart8480 v30.3 + qcbluetooth8480 v30.6, disables BTH0
           so the reboot leaves WCN7861 100% cold (BTFW.GANGES.2.0 @ 115200 bps, CTS=LOW),
           and offers 1-key reboot.
       - STEP2_PROBE_AND_ENABLE.cmd:
           Part A: Direct C# Win32 DeviceIoControl(IOCTL_SERIAL_*) probe on \\\\.\\COM14
                   (QCOM0F16) with live WPP capture of qcuart8480. Non-destructively probes
                   3.2M (51.2M LOW_SVS), 460.8k (ZERO RCG change control!), 921.6k, 2.0M, 3.0M
                   with & without ClearRTS, logs exact reply hex / CTS / CommStatus / PEP RCG
                   at every step, and restores WCN7861 to 115200 bps.
           Part B: Configures BTH0 at the highest verified working speed (auto-fallback to 115200
                   if no high speed answered), enables BTH0 with WPP capture, verifies BTHPORT
                   Radio + 0 Present Non-OK devices, saves Desktop\\np05j_bt_v19.txt!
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
WORK_DIR = REPO / "out" / "bt_v19_work"
RELEASE_ZIP = REPO / "out" / "release" / "NP05J_BT_HighSpeed_v1.9.zip"

sys.path.insert(0, str(REPO / "tools"))
sys.path.insert(0, str(REPO / "tools" / "qcdx8480_analyzer"))
import build_bluetooth_peach_pack as bt_pack
from build_custom_wdf_linux import (
    BUILD_DIR,
    CLANG_CL,
    KIT_VER,
    KMDF_VER,
    LLD_LINK,
    WIN_DRV,
    ensure_wdk_nuget,
    run_checked,
    verify_kmdf_sys,
)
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
    assert diff % 4 == 0 and -(1 << 20) <= diff < (1 << 20), f"B.cond out of range: {hex(pc)} -> {hex(target)}"
    return 0x54000000 | (((diff >> 2) & 0x7FFFF) << 5) | (cond & 0xF)


def enc_cbnz_w(pc: int, target: int, rt: int) -> int:
    diff = target - pc
    assert diff % 4 == 0 and -(1 << 20) <= diff < (1 << 20), f"CBNZ out of range: {hex(pc)} -> {hex(target)}"
    return 0x35000000 | (((diff >> 2) & 0x7FFFF) << 5) | (rt & 0x1F)


def enc_tbnz_w(pc: int, target: int, rt: int, bit: int) -> int:
    diff = target - pc
    assert diff % 4 == 0 and -(1 << 15) <= diff < (1 << 15), f"TBNZ out of range: {hex(pc)} -> {hex(target)}"
    b5 = (bit >> 5) & 1
    b40 = bit & 0x1F
    return (b5 << 31) | 0x37000000 | (b40 << 19) | (((diff >> 2) & 0x3FFF) << 5) | (rt & 0x1F)


def enc_sub_w_imm_lsl12(rd: int, rn: int, imm12: int) -> int:
    assert 0 <= imm12 <= 0xFFF
    return 0x51400000 | (imm12 << 10) | ((rn & 0x1F) << 5) | (rd & 0x1F)


def enc_cmp_w_imm(rn: int, imm12: int) -> int:
    assert 0 <= imm12 <= 0xFFF
    return 0x7100001F | (imm12 << 10) | ((rn & 0x1F) << 5)


def enc_movz_w(rd: int, imm16: int) -> int:
    return 0x52800000 | ((imm16 & 0xFFFF) << 5) | (rd & 0x1F)


def enc_movn_x(rd: int, imm16: int, hw: int = 0) -> int:
    return 0x92800000 | ((hw & 3) << 21) | ((imm16 & 0xFFFF) << 5) | (rd & 0x1F)


def enc_movk_x(rd: int, imm16: int, hw: int = 0) -> int:
    return 0xF2800000 | ((hw & 3) << 21) | ((imm16 & 0xFFFF) << 5) | (rd & 0x1F)


def enc_adrp(rd: int, pc: int, target_page: int) -> int:
    assert (target_page & 0xFFF) == 0
    delta_pages = (target_page - (pc & ~0xFFF)) >> 12
    assert -(1 << 20) <= delta_pages < (1 << 20), f"ADRP out of range: {hex(pc)} -> {hex(target_page)}"
    immlo = delta_pages & 0x3
    immhi = (delta_pages >> 2) & 0x7FFFF
    return 0x90000000 | (immlo << 29) | (immhi << 5) | (rd & 0x1F)


def enc_ldr_x_uoff(rt: int, rn: int, off: int) -> int:
    assert off >= 0 and off % 8 == 0
    return 0xF9400000 | ((off // 8) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F)


def enc_str_x_uoff(rt: int, rn: int, off: int) -> int:
    assert off >= 0 and off % 8 == 0
    return 0xF9000000 | ((off // 8) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F)


def enc_add_x_imm(rd: int, rn: int, imm12: int) -> int:
    assert 0 <= imm12 <= 0xFFF
    return 0x91000000 | (imm12 << 10) | ((rn & 0x1F) << 5) | (rd & 0x1F)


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


def build_np05j_stub_pep_v48(ca_crt: Path, sign_crt: Path, sign_key: Path, dst_dir: Path) -> None:
    print("=== [1/4] Compiling & Signing Np05jStubPep v4.8.0.0 (PState 8 = 51.2 MHz LOW_SVS!) ===")
    wdk_c, sdk_c, _sdk_arm64_c, vfs_path = ensure_wdk_nuget()
    BUILD_DIR.mkdir(parents=True, exist_ok=True)

    name = "Np05jStubPep"
    src_c = WIN_DRV / name / f"{name}.c"
    src_inf = WIN_DRV / name / f"{name}.inf"
    obj_file = BUILD_DIR / f"{name}.obj"
    unsigned_sys = BUILD_DIR / f"{name}.unsigned.sys"
    final_sys = WIN_DRV / name / f"{name}.sys"

    c_txt = src_c.read_text(encoding="utf-8")
    assert "{  51200000U, 6U,  1U,    64U,   375U }" in c_txt, "Np05jStubPep.c missing 51.2 MHz LOW_SVS PState 8!"
    assert "v4.8.0.0" in c_txt, "Np05jStubPep.c missing v4.8.0.0!"
    inf_txt = src_inf.read_text(encoding="utf-8")
    assert "12/10/2026,4.8.0.0" in inf_txt, "Np05jStubPep.inf missing DriverVer 4.8.0.0!"

    compile_cmd = [
        CLANG_CL,
        "--target=aarch64-pc-windows-msvc",
        "-Xclang", "-ivfsoverlay", "-Xclang", str(vfs_path),
        "/c", "/kernel", "/O2", "/Oi", "/Gy", "/Zl", "/TC", "/GS", "/guard:cf",
        "-Wno-pragma-pack", "-Wno-microsoft-anon-tag",
        "-Wno-ignored-attributes", "-Wno-unknown-pragmas",
        "-D_ARM64_=1", "-DARM64=1", "-D_WIN64=1", "-D_KERNEL_MODE=1",
        "-DNTDDI_VERSION=0x0A00000C", "-D_WIN32_WINNT=0x0A00", "-DWINVER=0x0A00",
        "-DPOOL_NX_OPTIN=1",
        "-DKMDF_VERSION_MAJOR=1", "-DKMDF_VERSION_MINOR=33",
        '-DWDF_TYPE_DEFAULT_SECTION_NAME=".rdata"',
        "-imsvc", str(wdk_c / "Include" / KIT_VER / "km"),
        "-imsvc", str(wdk_c / "Include" / KIT_VER / "km" / "crt"),
        "-imsvc", str(wdk_c / "Include" / KIT_VER / "shared"),
        "-imsvc", str(wdk_c / "Include" / "wdf" / "kmdf" / KMDF_VER),
        "-imsvc", str(sdk_c / "Include" / KIT_VER / "shared"),
        "-imsvc", str(sdk_c / "Include" / KIT_VER / "ucrt"),
        f"/Fo{obj_file}",
        str(src_c),
    ]
    run_checked(compile_cmd)

    km_lib = wdk_c / "Lib" / KIT_VER / "km" / "ARM64"
    kmdf_lib = wdk_c / "Lib" / "wdf" / "kmdf" / "ARM64" / KMDF_VER
    link_cmd = [
        LLD_LINK,
        "/MACHINE:ARM64",
        "/SUBSYSTEM:NATIVE,10.00",
        "/DRIVER",
        "/ENTRY:FxDriverEntry",
        "/NODEFAULTLIB",
        "/OPT:REF", "/OPT:ICF",
        "/RELEASE",
        "/INTEGRITYCHECK",
        "/GUARD:CF",
        "/TSAWARE:NO",
        "/MERGE:_TEXT=.text",
        "/MERGE:_PAGE=PAGE",
        "/MERGE:.impcall=.rdata",
        "/SECTION:.text,ERP",
        "/SECTION:.rdata,RP",
        "/SECTION:.data,RWP",
        "/SECTION:.pdata,RP",
        "/SECTION:INIT,ERD",
        f"/OUT:{unsigned_sys}",
        str(obj_file),
        str(kmdf_lib / "wdfdriverentry.lib"),
        str(kmdf_lib / "wdfldr.lib"),
        str(km_lib / "ntoskrnl.lib"),
        str(km_lib / "hal.lib"),
        str(km_lib / "bufferoverflowfastfailk.lib"),
        str(km_lib / "libcntpr.lib"),
    ]
    run_checked(link_cmd)

    if final_sys.exists():
        final_sys.unlink()
    run_checked([
        "osslsigncode", "sign",
        "-certs", str(sign_crt),
        "-key", str(sign_key),
        "-h", "sha256",
        "-st", "1704067200",
        "-n", "NP05J SM8750 EL1 Np05jStubPep.sys v4.8.0.0 (51.2MHz LOW_SVS)",
        "-in", str(unsigned_sys),
        "-out", str(final_sys),
    ])

    info = verify_kmdf_sys(final_sys, ca_crt)
    raw = final_sys.read_bytes()
    # Binary check: 51,200,000 Hz (0x030D4000) + M=64, N=375 must appear in gUar1RcgTable!
    p8_pat = struct.pack("<IHHHH", 51200000, 6, 1, 64, 375)
    assert p8_pat in raw, "Binary check failed: 51.2 MHz (64/375) RCG entry not found in Np05jStubPep.sys!"
    assert b"v4.8.0.0" in raw, "Binary check failed: v4.8.0.0 banner not found in Np05jStubPep.sys!"

    dst_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(final_sys, dst_dir / "Np05jStubPep.sys")
    shutil.copy2(src_inf, dst_dir / "Np05jStubPep.inf")
    cat_path = dst_dir / "Np05jStubPep.cat"
    build_signed_cat_v2(
        entries=[
            ("Np05jStubPep.inf", str(dst_dir / "Np05jStubPep.inf"), False),
            ("Np05jStubPep.sys", str(dst_dir / "Np05jStubPep.sys"), True),
        ],
        hwids=["acpi\\qcom0f17", "acpi\\ven_qcom&dev_0f17"],
        out_cat=str(cat_path),
        leaf_cert=str(sign_crt),
        leaf_key=str(sign_key),
        ca_cert=str(ca_crt),
    )
    run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-in", str(cat_path)])
    run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-catalog", str(cat_path), "-in", str(dst_dir / "Np05jStubPep.sys")])
    # Keep repo catalog in sync too
    shutil.copy2(cat_path, WIN_DRV / name / "Np05jStubPep.cat")
    print(f"  [PASS] Np05jStubPep v4.8.0.0 ({info['size_bytes']:,} B, CheckSum={info['pe_checksum']}, 51.2MHz LOW_SVS verified)")


def stage_qcuart_v30_3(ca_crt: Path, sign_crt: Path, sign_key: Path, dst_dir: Path) -> None:
    print("=== [2/4] Patching & Signing qcuart8480 v685.13804.30.3 (3.2M -> PState 8 51.2MHz / CLK_DIV=1) ===")
    src_dir = STAGE_SRC / "Stage2_CoreBusGpioUsbCThermal" / "qcuart8480"
    dst_dir.mkdir(parents=True, exist_ok=True)

    for s in sorted(src_dir.iterdir()):
        if s.is_file() and s.suffix.lower() != ".cat":
            shutil.copy2(s, dst_dir / s.name)

    sys_path = dst_dir / "qcuart8480.sys"
    unsigned_path = dst_dir / "qcuart8480.unsigned.sys"
    patched_path = dst_dir / "qcuart8480.patched.sys"
    run(["osslsigncode", "remove-signature", "-in", str(sys_path), "-out", str(unsigned_path)])

    pe = pefile.PE(str(unsigned_path))
    buf = bytearray(unsigned_path.read_bytes())

    # Patch 1: RVA 0x11564 accept UartSerialBus Rev 1 AND UartSerialBusV2 Rev 2
    foff1 = pe.get_offset_from_rva(0x11564)
    orig1 = bytes.fromhex("082f40391f050071610e0054")
    new1  = bytes.fromhex("082f40391f090071680e0054")
    assert buf[foff1:foff1 + 12] == orig1, f"Unexpected bytes at RVA 0x11564: {buf[foff1:foff1+12].hex()}"
    buf[foff1:foff1 + 12] = new1

    # Patch 2: RVA 0x176DC (3,200,000 bps baud-table entry)
    #   Original: (3200000,  51200000, 32) -> 51.2M not in PState switch!
    #   Patched : (3200000, 102400000, 32) -> triggers PState 8 in qcuart8480 @ 0x8324,
    #             which Np05jStubPep v4.8.0.0 maps to 51.2 MHz LOW_SVS (M=64, N=375),
    #             and div=32 writes CLK_DIV=1 -> 51,200,000 / (1 * 16) = 3,200,000 bps EXACT!
    foff2 = pe.get_offset_from_rva(0x176DC)
    orig2 = struct.pack("<III", 3200000, 51200000, 32)
    new2  = struct.pack("<III", 3200000, 102400000, 32)
    assert buf[foff2:foff2 + 12] == orig2, f"Unexpected bytes at RVA 0x176DC: {buf[foff2:foff2+12].hex()}"
    buf[foff2:foff2 + 12] = new2

    patched_path.write_bytes(buf)
    pe2 = pefile.PE(str(patched_path))
    pe2.OPTIONAL_HEADER.CheckSum = pe2.generate_checksum()
    pe2.write(str(patched_path))
    pe2.close()

    sys_path.unlink()
    run([
        "osslsigncode", "sign",
        "-certs", str(sign_crt), "-key", str(sign_key),
        "-h", "sha256",
        "-st", "1704067200",
        "-n", "NP05J SM8750 qcuart8480.sys v30.3 (Rev1|2 + 3.2Mbps LOW_SVS CLK_DIV=1)",
        "-in", str(patched_path),
        "-out", str(sys_path),
    ])
    unsigned_path.unlink()
    patched_path.unlink()

    inf_path = dst_dir / "qcuart8480.inf"
    inf_raw = inf_path.read_bytes()
    is_utf16 = inf_raw[:2] in (b"\xff\xfe", b"\xfe\xff")
    inf_txt = inf_raw.decode("utf-16") if is_utf16 else inf_raw.decode("utf-8")
    assert 'Instance\\14,"EnableDma",%REG_DWORD%, 0x0' in inf_txt, "Instance\\14 EnableDma must be 0!"
    req_files = parse_sourcedisksfiles(inf_txt)
    assert len(req_files) == 5, f"Expected 5 SourceDisksFiles in qcuart8480.inf, got {req_files}"
    for rf in req_files:
        assert (dst_dir / rf).is_file(), f"MISSING required INF file: {rf}"

    inf_txt, cnt = re.subn(
        r"(?im)^DriverVer\s*=.*$",
        "DriverVer = 12/10/2026,00685.13804.00030.00003",
        inf_txt,
    )
    assert cnt == 1
    inf_path.write_bytes(inf_txt.encode("utf-16") if is_utf16 else inf_txt.encode("utf-8"))

    cat_entries = [
        (p.name, str(p), is_pe_file(str(p)))
        for p in sorted(dst_dir.iterdir())
        if p.is_file() and p.suffix.lower() != ".cat"
    ]
    assert len(cat_entries) == 6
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
    print(f"  [PASS] qcuart8480 v30.3 verified ({len(cat_entries)} files, 3.2M -> PState 8 / CLK_DIV=1)")


def stage_qcbluetooth_v30_6(ca_crt: Path, sign_crt: Path, sign_key: Path, dst_dir: Path) -> None:
    print("=== [3/4] Patching & Signing qcbluetooth8480 v685.13804.30.6 (FlowCtrl+20ms + Multi-Baud) ===")
    src_dir = STAGE_SRC / "Stage3_WlanBtPcie" / "qcbluetooth8480_WHQL"
    dst_dir.mkdir(parents=True, exist_ok=True)

    src_inf = src_dir / "qcbluetooth8480.inf"
    inf_raw = src_inf.read_bytes()
    is_utf16 = inf_raw[:2] in (b"\xff\xfe", b"\xfe\xff")
    inf_txt = inf_raw.decode("utf-16") if is_utf16 else inf_raw.decode("utf-8")
    req_files = parse_sourcedisksfiles(inf_txt)
    assert len(req_files) >= 5

    shutil.copy2(src_inf, dst_dir / "qcbluetooth8480.inf")
    for s in sorted(src_dir.iterdir()):
        if s.is_file() and s.suffix.lower() not in (".cat", ".pdb") and s.name != "qcbluetooth8480.inf":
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

    # Verify fothk (VA 0x7b000, Chars 0x68000020 RX non-paged) slack 0x7b100..0x7b300 is 100% zero
    fothk = [s for s in pe.sections if s.Name.startswith(b"fothk")][0]
    assert fothk.Characteristics == 0x68000020, f"Unexpected fothk flags: 0x{fothk.Characteristics:08x}"
    foff_fothk = pe.get_offset_from_rva(0x7b100)
    assert all(b == 0 for b in buf[foff_fothk : foff_fothk + 0x200]), "Expected zero slack in fothk 0x7b100..0x7b300!"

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

    # Patch 2: Warm-FW detection at 0x209c4 -> Cave 2 @ 0x7ab58..0x7ab83
    foff_c2 = pe.get_offset_from_rva(0x7ab58)
    assert all(b == 0 for b in buf[foff_c1 + 20 : foff_c1 + 0x80]), "Expected zero slack at 0x7ab54..0x7abc0!"
    foff_p2 = pe.get_offset_from_rva(0x209c4)
    assert struct.unpack_from("<I", buf, foff_p2)[0] == 0xAA1403E0
    # Confirm 0x209c8 STILL calls FlowCtrl (0x1ad58)!
    assert struct.unpack_from("<I", buf, pe.get_offset_from_rva(0x209c8))[0] == 0x97FFE8E4
    struct.pack_into("<I", buf, foff_p2, enc_b(0x209c4, 0x7ab58))

    ldr_w8_x20_13cc = 0xB9400000 | ((0x13cc // 4) << 10) | (20 << 5) | 8
    ldrh_w8_x20_13d2 = 0x79400000 | ((0x13d2 // 2) << 10) | (20 << 5) | 8
    cave2 = [
        ldr_w8_x20_13cc,                # 0x7ab58: ldr  w8, [x20, #0x13cc]
        0x7100811F,                     # 0x7ab5c: cmp  w8, #0x20
        enc_bcond(0x7ab60, 0x7ab7c, 1), # 0x7ab60: b.ne 0x7ab7c
        ldrh_w8_x20_13d2,               # 0x7ab64: ldrh w8, [x20, #0x13d2]
        enc_movz_w(9, 0x80ab),          # 0x7ab68: mov  w9, #0x80ab
        0x6B09011F,                     # 0x7ab6c: cmp  w8, w9
        enc_bcond(0x7ab70, 0x7ab7c, 1), # 0x7ab70: b.ne 0x7ab7c
        enc_movz_w(21, 0),              # 0x7ab74: mov  w21, #0
        enc_b(0x7ab78, 0x20a40),        # 0x7ab78: b    0x20a40
        0xAA1403E0,                     # 0x7ab7c: mov  x0, x20
        enc_b(0x7ab80, 0x209c8),        # 0x7ab80: b    0x209c8 (FlowCtrl 0x1ad58!)
    ]
    for i, w in enumerate(cave2):
        struct.pack_into("<I", buf, foff_c2 + 4 * i, w)

    # Patch 3: Non-SwInband Child PDO creation at 0x22254 -> Cave 3 @ 0x7ab88..0x7abaf
    foff_p3 = pe.get_offset_from_rva(0x22254)
    foff_c3 = pe.get_offset_from_rva(0x7ab88)
    assert struct.unpack_from("<I", buf, foff_p3)[0] == 0x710006DF
    struct.pack_into("<I", buf, foff_p3, enc_b(0x22254, 0x7ab88))
    cave3 = [
        enc_tbnz_w(0x7ab88, 0x7aba8, 24, 31),
        0x39400000 | (8 << 10) | (25 << 5) | 8,
        enc_cbnz_w(0x7ab90, 0x7aba8, 8),
        enc_ldr_x_uoff(0, 25, 0x10),
        enc_bl(0x7ab98, 0x161e8),
        enc_tbnz_w(0x7ab9c, 0x7aba8, 0, 31),
        enc_movz_w(8, 1),
        0x39000000 | (8 << 10) | (25 << 5) | 8,
        0x710006DF,
        enc_b(0x7abac, 0x22258),
    ]
    for i, w in enumerate(cave3):
        struct.pack_into("<I", buf, foff_c3 + 4 * i, w)

    # Patch 4: Linux hci_qca.c parity inside FlowCtrl!
    #   Hook 0x1af20 (bl #0x34e8 = 0x97ffa172) -> bl #0x7b100 (Cave 4 in fothk)
    #   Calls EDL_SET_BAUDRATE(x0,x1,x2,x3); if w0==0 sleeps 20 ms (-200,000 * 100ns)
    #   via KeDelayExecutionThread (IAT [0x7c420]) before returning 0 to FlowCtrl!
    foff_p4 = pe.get_offset_from_rva(0x1af20)
    assert struct.unpack_from("<I", buf, foff_p4)[0] == 0x97FFA172, "Unexpected insn at 0x1af20!"
    struct.pack_into("<I", buf, foff_p4, enc_bl(0x1af20, 0x7b100))

    foff_c4 = pe.get_offset_from_rva(0x7b100)
    cave4 = [
        0xA9BE7BFD,                         # 0x7b100: stp  x29, x30, [sp, #-0x20]!
        0x910003FD,                         # 0x7b104: mov  x29, sp
        enc_bl(0x7b108, 0x34e8),            # 0x7b108: bl   0x34e8 (EDL_SET_BAUDRATE)
        enc_cbnz_w(0x7b10c, 0x7b138, 0),    # 0x7b10c: cbnz w0, 0x7b138 (skip delay on err)
        enc_movn_x(8, 0x0d3f, 0),           # 0x7b110: movn x8, #0xd3f  (0xFFFFFFFFFFFFF2C0)
        enc_movk_x(8, 0xfffc, 1),           # 0x7b114: movk x8, #0xfffc, lsl #16 (-200000 = -20ms)
        enc_str_x_uoff(8, 31, 0x10),        # 0x7b118: str  x8, [sp, #0x10]
        enc_adrp(8, 0x7b11c, 0x7c000),      # 0x7b11c: adrp x8, #0x7c000
        enc_ldr_x_uoff(8, 8, 0x420),        # 0x7b120: ldr  x8, [x8, #0x420] (KeDelayExecutionThread)
        enc_movz_w(0, 0),                   # 0x7b124: mov  w0, #0 (KernelMode)
        enc_movz_w(1, 0),                   # 0x7b128: mov  w1, #0 (Alertable=FALSE)
        enc_add_x_imm(2, 31, 0x10),         # 0x7b12c: add  x2, sp, #0x10
        0xD63F0100,                         # 0x7b130: blr  x8
        enc_movz_w(0, 0),                   # 0x7b134: mov  w0, #0 (STATUS_SUCCESS)
        0xA8C27BFD,                         # 0x7b138: ldp  x29, x30, [sp], #0x20
        0xD65F03C0,                         # 0x7b13c: ret
    ]
    for i, w in enumerate(cave4):
        struct.pack_into("<I", buf, foff_c4 + 4 * i, w)

    # Patch 5A: Extend EDL_SET_BAUDRATE (0x3560: b.ne #0x35cc -> b.ne #0x7b160 Cave 5A)
    #   Maps 2000000->0x0D, 921600->0x0A, 460800->0x07, 230400->0x05 -> returns to 0x3568 (w8=code)
    foff_p5a = pe.get_offset_from_rva(0x3560)
    assert struct.unpack_from("<I", buf, foff_p5a)[0] == 0x54000361, "Unexpected insn at 0x3560!"
    struct.pack_into("<I", buf, foff_p5a, enc_bcond(0x3560, 0x7b160, 1))

    foff_c5a = pe.get_offset_from_rva(0x7b160)
    cave5a = [
        # 2000000 = 0x001E8480
        enc_sub_w_imm_lsl12(8, 19, 0x1e8),  # 0x7b160: sub  w8, w19, #0x1e8, lsl #12
        enc_cmp_w_imm(8, 0x480),            # 0x7b164: cmp  w8, #0x480
        enc_bcond(0x7b168, 0x7b174, 1),     # 0x7b168: b.ne 0x7b174
        enc_movz_w(8, 0x0d),                # 0x7b16c: mov  w8, #0xd
        enc_b(0x7b170, 0x3568),             # 0x7b170: b    0x3568
        # 921600 = 0x000E1000
        enc_sub_w_imm_lsl12(8, 19, 0xe1),   # 0x7b174: sub  w8, w19, #0xe1, lsl #12
        enc_cbnz_w(0x7b178, 0x7b184, 8),    # 0x7b178: cbnz w8, 0x7b184
        enc_movz_w(8, 0x0a),                # 0x7b17c: mov  w8, #0xa
        enc_b(0x7b180, 0x3568),             # 0x7b180: b    0x3568
        # 460800 = 0x00070800
        enc_sub_w_imm_lsl12(8, 19, 0x70),   # 0x7b184: sub  w8, w19, #0x70, lsl #12
        enc_cmp_w_imm(8, 0x800),            # 0x7b188: cmp  w8, #0x800
        enc_bcond(0x7b18c, 0x7b198, 1),     # 0x7b18c: b.ne 0x7b198
        enc_movz_w(8, 0x07),                # 0x7b190: mov  w8, #0x7
        enc_b(0x7b194, 0x3568),             # 0x7b194: b    0x3568
        # 230400 = 0x00038400
        enc_sub_w_imm_lsl12(8, 19, 0x38),   # 0x7b198: sub  w8, w19, #0x38, lsl #12
        enc_cmp_w_imm(8, 0x400),            # 0x7b19c: cmp  w8, #0x400
        enc_bcond(0x7b1a0, 0x7b1ac, 1),     # 0x7b1a0: b.ne 0x7b1ac
        enc_movz_w(8, 0x05),                # 0x7b1a4: mov  w8, #0x5
        enc_b(0x7b1a8, 0x3568),             # 0x7b1a8: b    0x3568
        # Unsupported fallback
        enc_b(0x7b1ac, 0x35cc),             # 0x7b1ac: b    0x35cc
    ]
    for i, w in enumerate(cave5a):
        struct.pack_into("<I", buf, foff_c5a + 4 * i, w)

    # Patch 5B: Extend SetNVMBaudRate (0x160c8: ldr w8, [x21, #4] -> b #0x7b1c0 Cave 5B)
    #   Maps w3 (BaudRate): 2000000->0x0D, 921600->0x0A, 460800->0x07, 230400->0x05 -> w20, b 0x160fc
    foff_p5b = pe.get_offset_from_rva(0x160c8)
    assert struct.unpack_from("<I", buf, foff_p5b)[0] == 0xB94006A8, "Unexpected insn at 0x160c8!"
    struct.pack_into("<I", buf, foff_p5b, enc_b(0x160c8, 0x7b1c0))

    foff_c5b = pe.get_offset_from_rva(0x7b1c0)
    cave5b = [
        # 2000000 = 0x001E8480
        enc_sub_w_imm_lsl12(8, 3, 0x1e8),   # 0x7b1c0: sub  w8, w3, #0x1e8, lsl #12
        enc_cmp_w_imm(8, 0x480),            # 0x7b1c4: cmp  w8, #0x480
        enc_bcond(0x7b1c8, 0x7b1d4, 1),     # 0x7b1c8: b.ne 0x7b1d4
        enc_movz_w(20, 0x0d),               # 0x7b1cc: mov  w20, #0xd
        enc_b(0x7b1d0, 0x160fc),            # 0x7b1d0: b    0x160fc
        # 921600 = 0x000E1000
        enc_sub_w_imm_lsl12(8, 3, 0xe1),    # 0x7b1d4: sub  w8, w3, #0xe1, lsl #12
        enc_cbnz_w(0x7b1d8, 0x7b1e4, 8),    # 0x7b1d8: cbnz w8, 0x7b1e4
        enc_movz_w(20, 0x0a),               # 0x7b1dc: mov  w20, #0xa
        enc_b(0x7b1e0, 0x160fc),            # 0x7b1e0: b    0x160fc
        # 460800 = 0x00070800
        enc_sub_w_imm_lsl12(8, 3, 0x70),    # 0x7b1e4: sub  w8, w3, #0x70, lsl #12
        enc_cmp_w_imm(8, 0x800),            # 0x7b1e8: cmp  w8, #0x800
        enc_bcond(0x7b1ec, 0x7b1f8, 1),     # 0x7b1ec: b.ne 0x7b1f8
        enc_movz_w(20, 0x07),               # 0x7b1f0: mov  w20, #0x7
        enc_b(0x7b1f4, 0x160fc),            # 0x7b1f4: b    0x160fc
        # 230400 = 0x00038400
        enc_sub_w_imm_lsl12(8, 3, 0x38),    # 0x7b1f8: sub  w8, w3, #0x38, lsl #12
        enc_cmp_w_imm(8, 0x400),            # 0x7b1fc: cmp  w8, #0x400
        enc_bcond(0x7b200, 0x7b20c, 1),     # 0x7b200: b.ne 0x7b20c
        enc_movz_w(20, 0x05),               # 0x7b204: mov  w20, #0x5
        enc_b(0x7b208, 0x160fc),            # 0x7b208: b    0x160fc
        # Fallback: displaced insn at 0x160c8 + return to 0x160cc
        0xB94006A8,                         # 0x7b20c: ldr  w8, [x21, #4]
        enc_b(0x7b210, 0x160cc),            # 0x7b210: b    0x160cc
    ]
    for i, w in enumerate(cave5b):
        struct.pack_into("<I", buf, foff_c5b + 4 * i, w)

    # Disassemble ALL hooks + caves via Capstone & verify zero invalid encodings!
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    print("  --- Capstone Verification ---")
    for lbl, rva, sz in [
        ("Hook1 (0x1e530)", 0x1e530, 8),
        ("Hook2+FlowCtrl (0x209c4..0x209cf)", 0x209c4, 12),
        ("Hook3 (0x22254)", 0x22254, 8),
        ("Hook4 FlowCtrl->Cave4 (0x1af1c..0x1af2b)", 0x1af1c, 16),
        ("Hook5A EDL_SET_BAUD (0x3558..0x356b)", 0x3558, 20),
        ("Hook5B SetNVMBaud (0x160c0..0x160cf)", 0x160c0, 16),
        ("Cave4 FlowCtrl+20ms (0x7b100..0x7b140)", 0x7b100, 0x40),
        ("Cave5A MultiBaud EDL (0x7b160..0x7b1b0)", 0x7b160, 0x50),
        ("Cave5B MultiBaud NVM (0x7b1c0..0x7b214)", 0x7b1c0, 0x54),
    ]:
        print(f"  [{lbl}]")
        o = pe.get_offset_from_rva(rva)
        insns = list(md.disasm(bytes(buf[o:o+sz]), rva))
        assert len(insns) == sz // 4, f"Disasm count mismatch in {lbl}: {len(insns)} != {sz // 4}"
        for insn in insns:
            print(f"    0x{insn.address:05x}: {insn.mnemonic:8s} {insn.op_str}")

    patched_path.write_bytes(buf)
    pe2 = pefile.PE(str(patched_path))
    for s in pe2.sections:
        if s.Name.startswith(b".text") and s.Misc_VirtualSize < 0x79bc0:
            s.Misc_VirtualSize = 0x79bc0
    pe2.OPTIONAL_HEADER.CheckSum = pe2.generate_checksum()
    pe2.write(str(patched_path))
    pe2.close()

    # Re-verify PE checksum
    pe_chk = pefile.PE(str(patched_path))
    assert pe_chk.verify_checksum(), "qcbluetooth8480 PE checksum invalid!"
    pe_chk.close()

    sys_path.unlink()
    run([
        "osslsigncode", "sign",
        "-certs", str(sign_crt), "-key", str(sign_key),
        "-h", "sha256",
        "-st", "1704067200",
        "-n", "NP05J SM8750 qcbluetooth8480.sys v30.6 (FlowCtrl+20ms + Multi-Baud)",
        "-in", str(patched_path),
        "-out", str(sys_path),
    ])
    unsigned_path.unlink()
    patched_path.unlink()

    inf_path = dst_dir / "qcbluetooth8480.inf"
    inf_txt, cnt = re.subn(
        r"(?im)^DriverVer\s*=.*$",
        "DriverVer = 12/10/2026,00685.13804.00030.00006",
        inf_txt,
    )
    assert cnt == 1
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
    print(f"  [PASS] qcbluetooth8480 v30.6 patched, signed & catalog-verified ({len(cat_entries)} files)")


def validate_cmd(name: str, text: str) -> bytes:
    assert "\n" not in text.replace("\r\n", ""), f"{name} must be pure CRLF!"
    for line in text.splitlines():
        if line.strip().lower().startswith("echo "):
            body = line.strip()[5:]
            for bad in ["|", "&", "<", ">"]:
                assert bad not in body, f"Unescaped {bad!r} in {name} echo line: {line!r}"
    return text.encode("ascii")


def write_scripts(work_dir: Path) -> None:
    print("=== [4/4] Generating STEP1_INSTALL_AND_PREP + STEP2_PROBE_AND_ENABLE (C# COM14 Probe) ===")

    step1_cmd = (
        "@echo off\r\n"
        "setlocal\r\n"
        "net session >nul 2>&1\r\n"
        "if %errorlevel% neq 0 (\r\n"
        "  powershell -NoProfile -Command \"Start-Process -FilePath '%~f0' -Verb RunAs\"\r\n"
        "  exit /b\r\n"
        ")\r\n"
        "echo ============================================================\r\n"
        "echo  NP05J WCN7861 Bluetooth High-Speed v1.9 - STEP 1 of 2\r\n"
        "echo  1. Install Np05jStubPep v4.8 (51.2 MHz LOW_SVS for 3.2M)\r\n"
        "echo  2. Install qcuart8480 v30.3 (3.2M PState 8 CLK_DIV=1)\r\n"
        "echo  3. Install qcbluetooth8480 v30.6 (FlowCtrl+20ms MultiBaud)\r\n"
        "echo  4. Disable BTH0 for clean cold-ROM reboot into STEP 2\r\n"
        "echo ============================================================\r\n"
        "powershell -NoProfile -ExecutionPolicy Bypass -File \"%~dp0step1_install_and_prep.ps1\"\r\n"
        "echo.\r\n"
        "echo Press any key to REBOOT now (or close window to reboot manually)...\r\n"
        "pause >nul\r\n"
        "shutdown /r /t 3 /c \"NP05J BT HighSpeed v1.9 Step 1 Complete - Rebooting for Step 2\"\r\n"
    )
    (work_dir / "STEP1_INSTALL_AND_PREP.cmd").write_bytes(validate_cmd("STEP1_INSTALL_AND_PREP.cmd", step1_cmd))

    step1_ps1 = r"""$ErrorActionPreference = 'Continue'
$BaseDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Write-Host "=== STEP 1: Installing Np05jStubPep v4.8 + qcuart8480 v30.3 + qcbluetooth8480 v30.6 ==="

Write-Host "[1/4] Disabling BTH0 (ACPI\QCOM0F6B\0) so next boot leaves WCN7861 in cold ROM..."
& pnputil /disable-device "ACPI\QCOM0F6B\0" | Out-Host
Start-Sleep -Seconds 1

Write-Host "[2/4] Installing Np05jStubPep v4.8.0.0 (51.2 MHz LOW_SVS PState 8)..."
& pnputil /add-driver (Join-Path $BaseDir "Np05jStubPep\Np05jStubPep.inf") /install | Out-Host

Write-Host "[3/4] Installing qcuart8480 v685.13804.30.3 (3.2M -> PState 8, CLK_DIV=1)..."
& pnputil /add-driver (Join-Path $BaseDir "qcuart8480\qcuart8480.inf") /install | Out-Host

Write-Host "[4/4] Installing qcbluetooth8480 v685.13804.30.6 (FlowCtrl+20ms + Multi-Baud)..."
& pnputil /add-driver (Join-Path $BaseDir "qcbluetooth8480\qcbluetooth8480.inf") /install | Out-Host

# Ensure BTH0 stays disabled across reboot so STEP 2 can probe cold BTFW.GANGES on COM14 cleanly!
& pnputil /disable-device "ACPI\QCOM0F6B\0" | Out-Null

$pepVer  = (Get-PnpDeviceProperty -InstanceId 'ACPI\QCOM0F17\0' -KeyName 'DEVPKEY_Device_DriverVersion' -ErrorAction SilentlyContinue).Data
$uartVer = (Get-PnpDeviceProperty -InstanceId 'ACPI\QCOM0F16\E' -KeyName 'DEVPKEY_Device_DriverVersion' -ErrorAction SilentlyContinue).Data
$btVer   = (Get-PnpDeviceProperty -InstanceId 'ACPI\QCOM0F6B\0' -KeyName 'DEVPKEY_Device_DriverVersion' -ErrorAction SilentlyContinue).Data
Write-Host ""
Write-Host "Installed Versions: PEP=$pepVer | UAR1=$uartVer | BTH0=$btVer"
Write-Host "BTH0 is DISABLED for clean reboot. After Windows restarts, run STEP2_PROBE_AND_ENABLE.cmd!"
"""
    (work_dir / "step1_install_and_prep.ps1").write_bytes(step1_ps1.encode("ascii"))

    step2_cmd = (
        "@echo off\r\n"
        "setlocal\r\n"
        "net session >nul 2>&1\r\n"
        "if %errorlevel% neq 0 (\r\n"
        "  powershell -NoProfile -Command \"Start-Process -FilePath '%~f0' -Verb RunAs\"\r\n"
        "  exit /b\r\n"
        ")\r\n"
        "echo ============================================================\r\n"
        "echo  NP05J WCN7861 Bluetooth High-Speed v1.9 - STEP 2 of 2\r\n"
        "echo  Part A: Live COM14 Probe (3.2M LOW_SVS / 460k / 921k / 2M / 3M)\r\n"
        "echo  Part B: Auto-Enable BTH0 at highest verified working speed\r\n"
        "echo  Auto-fallback to 115200 bps if no high speed replies\r\n"
        "echo ============================================================\r\n"
        "powershell -NoProfile -ExecutionPolicy Bypass -File \"%~dp0step2_probe_and_enable.ps1\"\r\n"
        "echo.\r\n"
        "echo Done! Report saved to Desktop\\np05j_bt_v19.txt\r\n"
        "pause\r\n"
    )
    (work_dir / "STEP2_PROBE_AND_ENABLE.cmd").write_bytes(validate_cmd("STEP2_PROBE_AND_ENABLE.cmd", step2_cmd))

    step2_ps1 = r"""$ErrorActionPreference = 'Continue'
$BaseDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$OutFile = Join-Path ([Environment]::GetFolderPath('Desktop')) 'np05j_bt_v19.txt'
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

function Get-PepTelemLine([string]$prefix) {
    $pep = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Np05jStubPep\Parameters' -ErrorAction SilentlyContinue
    if ($pep) {
        $cmdHex = if ($null -ne $pep.Uar1LastCmd) { '0x{0:X8}' -f ([uint32]$pep.Uar1LastCmd) } else { '<null>' }
        $cfgHex = if ($null -ne $pep.Uar1LastCfg) { '0x{0:X8}' -f ([uint32]$pep.Uar1LastCfg) } else { '<null>' }
        return "  $prefix PEP UAR1: Reg=$($pep.Uar1RegCount) PwrCtrl=$($pep.Uar1PwrCtrlCount) LastReq=$($pep.Uar1LastReq) LastIdx=$($pep.Uar1LastIdx) LastCmd=$cmdHex LastCfg=$cfgHex TO=$($pep.Uar1Timeouts)"
    }
    return "  $prefix PEP UAR1: <no registry telemetry>"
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
                if ($s -match 'Fdo|bt_hci|qca_uart|Product_ID|Cologne|BTFW|Baud|baud|Patch|patch|NVM|nvm|Child|Pdo|PDO|QCA_SHB|UART_H4|Soc|SoC|HCI|Error|error|Failed|failed|Success|success|status|Uart|3\.2M|115200|460800|921600|2000000|3000000|3200000|BTHPORT|BthMini|FlowCtrl') {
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
        if ($l -eq $prev) { $skipRep++; continue }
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

Add-Type -TypeDefinition @"
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

public static class Np05jBtUartProbe {
    const uint GENERIC_READ = 0x80000000u;
    const uint GENERIC_WRITE = 0x40000000u;
    const uint OPEN_EXISTING = 3u;
    const uint FILE_ATTRIBUTE_NORMAL = 0x80u;
    static readonly IntPtr INVALID_HANDLE_VALUE = new IntPtr(-1);

    const uint IOCTL_SERIAL_SET_BAUD_RATE    = 0x001B0004u;
    const uint IOCTL_SERIAL_SET_LINE_CONTROL = 0x001B000Cu;
    const uint IOCTL_SERIAL_SET_TIMEOUTS     = 0x001B001Cu;
    const uint IOCTL_SERIAL_SET_RTS          = 0x001B0030u;
    const uint IOCTL_SERIAL_CLR_RTS          = 0x001B0034u;
    const uint IOCTL_SERIAL_PURGE            = 0x001B004Cu;
    const uint IOCTL_SERIAL_GET_BAUD_RATE    = 0x001B0050u;
    const uint IOCTL_SERIAL_GET_HANDFLOW     = 0x001B0060u;
    const uint IOCTL_SERIAL_SET_HANDFLOW     = 0x001B0064u;
    const uint IOCTL_SERIAL_GET_MODEMSTATUS  = 0x001B0068u;
    const uint IOCTL_SERIAL_GET_COMMSTATUS   = 0x001B006Cu;

    const uint SERIAL_CTS_HANDSHAKE = 0x08u;
    const uint SERIAL_RTS_CONTROL   = 0x40u;
    const uint SERIAL_RTS_HANDSHAKE = 0x80u;

    [StructLayout(LayoutKind.Sequential)]
    struct SERIAL_LINE_CONTROL {
        public byte StopBits;
        public byte Parity;
        public byte WordLength;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct SERIAL_TIMEOUTS {
        public uint ReadIntervalTimeout;
        public uint ReadTotalTimeoutMultiplier;
        public uint ReadTotalTimeoutConstant;
        public uint WriteTotalTimeoutMultiplier;
        public uint WriteTotalTimeoutConstant;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct SERIAL_HANDFLOW {
        public uint ControlHandShake;
        public uint FlowReplace;
        public int XonLimit;
        public int XoffLimit;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct SERIAL_STATUS {
        public uint Errors;
        public uint HoldReasons;
        public uint AmountInInQueue;
        public uint AmountInOutQueue;
        [MarshalAs(UnmanagedType.U1)] public bool EofReceived;
        [MarshalAs(UnmanagedType.U1)] public bool WaitForImmediate;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct SP_DEVICE_INTERFACE_DATA {
        public uint cbSize;
        public Guid InterfaceClassGuid;
        public uint Flags;
        public UIntPtr Reserved;
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern IntPtr CreateFileW(string lpFileName, uint dwDesiredAccess, uint dwShareMode,
        IntPtr lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool WriteFile(IntPtr hFile, byte[] lpBuffer, uint nNumberOfBytesToWrite,
        out uint lpNumberOfBytesWritten, IntPtr lpOverlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool ReadFile(IntPtr hFile, byte[] lpBuffer, uint nNumberOfBytesToRead,
        out uint lpNumberOfBytesRead, IntPtr lpOverlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(IntPtr hDevice, uint dwIoControlCode,
        IntPtr lpInBuffer, uint nInBufferSize, IntPtr lpOutBuffer, uint nOutBufferSize,
        out uint lpBytesReturned, IntPtr lpOverlapped);

    [DllImport("setupapi.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern IntPtr SetupDiGetClassDevsW(ref Guid ClassGuid, IntPtr Enumerator, IntPtr hwndParent, uint Flags);

    [DllImport("setupapi.dll", SetLastError = true)]
    static extern bool SetupDiEnumDeviceInterfaces(IntPtr DeviceInfoSet, IntPtr DeviceInfoData,
        ref Guid InterfaceClassGuid, uint MemberIndex, ref SP_DEVICE_INTERFACE_DATA DeviceInterfaceData);

    [DllImport("setupapi.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool SetupDiGetDeviceInterfaceDetailW(IntPtr DeviceInfoSet,
        ref SP_DEVICE_INTERFACE_DATA DeviceInterfaceData, IntPtr DeviceInterfaceDetailData,
        uint DeviceInterfaceDetailDataSize, out uint RequiredSize, IntPtr DeviceInfoData);

    [DllImport("setupapi.dll", SetLastError = true)]
    static extern bool SetupDiDestroyDeviceInfoList(IntPtr DeviceInfoSet);

    public static string FindQcomUartPath() {
        Guid g = new Guid("86E0D1E0-8089-11D0-9CE4-08003E301F73"); // GUID_DEVINTERFACE_COMPORT
        IntPtr hSet = SetupDiGetClassDevsW(ref g, IntPtr.Zero, IntPtr.Zero, 0x12u); // DIGCF_PRESENT | DIGCF_DEVICEINTERFACE
        if (hSet == INVALID_HANDLE_VALUE) return null;
        try {
            for (uint i = 0; i < 64; i++) {
                SP_DEVICE_INTERFACE_DATA did = new SP_DEVICE_INTERFACE_DATA();
                did.cbSize = (uint)Marshal.SizeOf(typeof(SP_DEVICE_INTERFACE_DATA));
                if (!SetupDiEnumDeviceInterfaces(hSet, IntPtr.Zero, ref g, i, ref did)) break;
                uint req = 0;
                SetupDiGetDeviceInterfaceDetailW(hSet, ref did, IntPtr.Zero, 0, out req, IntPtr.Zero);
                if (req < 8) continue;
                IntPtr buf = Marshal.AllocHGlobal((int)req);
                try {
                    // cbSize of SP_DEVICE_INTERFACE_DETAIL_DATA_W is 8 on 64-bit
                    Marshal.WriteInt32(buf, 8);
                    uint dummy;
                    if (SetupDiGetDeviceInterfaceDetailW(hSet, ref did, buf, req, out dummy, IntPtr.Zero)) {
                        string path = Marshal.PtrToStringUni(IntPtr.Add(buf, 4));
                        if (path != null && path.ToUpperInvariant().Contains("QCOM0F16")) {
                            return path;
                        }
                    }
                } finally {
                    Marshal.FreeHGlobal(buf);
                }
            }
        } finally {
            SetupDiDestroyDeviceInfoList(hSet);
        }
        return null;
    }

    static bool IoctlIn<T>(IntPtr h, uint code, T val, out int err) where T : struct {
        int sz = Marshal.SizeOf(typeof(T));
        IntPtr p = Marshal.AllocHGlobal(sz);
        try {
            Marshal.StructureToPtr(val, p, false);
            uint ret;
            bool ok = DeviceIoControl(h, code, p, (uint)sz, IntPtr.Zero, 0, out ret, IntPtr.Zero);
            err = ok ? 0 : Marshal.GetLastWin32Error();
            return ok;
        } finally { Marshal.FreeHGlobal(p); }
    }

    static bool IoctlOut<T>(IntPtr h, uint code, out T val, out int err) where T : struct {
        int sz = Marshal.SizeOf(typeof(T));
        IntPtr p = Marshal.AllocHGlobal(sz);
        try {
            uint ret;
            bool ok = DeviceIoControl(h, code, IntPtr.Zero, 0, p, (uint)sz, out ret, IntPtr.Zero);
            err = ok ? 0 : Marshal.GetLastWin32Error();
            val = ok ? (T)Marshal.PtrToStructure(p, typeof(T)) : default(T);
            return ok;
        } finally { Marshal.FreeHGlobal(p); }
    }

    static bool IoctlNone(IntPtr h, uint code, out int err) {
        uint ret;
        bool ok = DeviceIoControl(h, code, IntPtr.Zero, 0, IntPtr.Zero, 0, out ret, IntPtr.Zero);
        err = ok ? 0 : Marshal.GetLastWin32Error();
        return ok;
    }

    static string Hex(byte[] b, int len) {
        if (len <= 0) return "<0B>";
        StringBuilder sb = new StringBuilder(len * 3);
        for (int i = 0; i < len; i++) {
            if (i > 0) sb.Append(' ');
            sb.AppendFormat("{0:X2}", b[i]);
        }
        return sb.ToString();
    }

    static void ConfigureBase(IntPtr h, uint baud, bool rtsAuto, List<string> log) {
        int e;
        IoctlIn(h, IOCTL_SERIAL_SET_BAUD_RATE, baud, out e);
        if (e != 0) log.Add("    [WARN] SET_BAUD(" + baud + ") err=" + e);
        SERIAL_LINE_CONTROL lc = new SERIAL_LINE_CONTROL { StopBits = 0, Parity = 0, WordLength = 8 };
        IoctlIn(h, IOCTL_SERIAL_SET_LINE_CONTROL, lc, out e);
        SERIAL_TIMEOUTS to = new SERIAL_TIMEOUTS {
            ReadIntervalTimeout = 40,
            ReadTotalTimeoutMultiplier = 0,
            ReadTotalTimeoutConstant = 260,
            WriteTotalTimeoutMultiplier = 0,
            WriteTotalTimeoutConstant = 500
        };
        IoctlIn(h, IOCTL_SERIAL_SET_TIMEOUTS, to, out e);
        SERIAL_HANDFLOW hf = new SERIAL_HANDFLOW {
            ControlHandShake = SERIAL_CTS_HANDSHAKE,
            FlowReplace = rtsAuto ? SERIAL_RTS_HANDSHAKE : SERIAL_RTS_CONTROL,
            XonLimit = 2048,
            XoffLimit = 512
        };
        IoctlIn(h, IOCTL_SERIAL_SET_HANDFLOW, hf, out e);
    }

    static string StatusSnap(IntPtr h) {
        int e1, e2, e3;
        uint ms = 0, curBaud = 0;
        SERIAL_STATUS st;
        IoctlOut(h, IOCTL_SERIAL_GET_MODEMSTATUS, out ms, out e1);
        IoctlOut(h, IOCTL_SERIAL_GET_COMMSTATUS, out st, out e2);
        IoctlOut(h, IOCTL_SERIAL_GET_BAUD_RATE, out curBaud, out e3);
        return string.Format("Baud={0} MS=0x{1:X2}(CTS={2}) Err=0x{3:X} InQ={4} OutQ={5} Hold=0x{6:X}",
            curBaud, ms, ((ms & 0x10u) != 0 ? "ON" : "OFF"), st.Errors, st.AmountInInQueue, st.AmountInOutQueue, st.HoldReasons);
    }

    static byte[] ReadAvail(IntPtr h, int maxBytes) {
        byte[] buf = new byte[maxBytes];
        uint got = 0;
        ReadFile(h, buf, (uint)maxBytes, out got, IntPtr.Zero);
        byte[] res = new byte[got];
        if (got > 0) Array.Copy(buf, res, (int)got);
        return res;
    }

    static bool PingVersion(IntPtr h, out byte[] reply, out int wErr) {
        byte[] cmd = new byte[] { 0x01, 0x00, 0xFC, 0x01, 0x19 };
        uint wr = 0;
        bool ok = WriteFile(h, cmd, (uint)cmd.Length, out wr, IntPtr.Zero);
        wErr = ok ? 0 : Marshal.GetLastWin32Error();
        if (!ok || wr != cmd.Length) {
            reply = new byte[0];
            return false;
        }
        Thread.Sleep(30);
        reply = ReadAvail(h, 64);
        // Valid EDL version reply starts with 04 FF (or 04 0E 04 01 00 FC 00 followed by 04 FF)
        for (int i = 0; i + 4 < reply.Length; i++) {
            if (reply[i] == 0x04 && reply[i + 1] == 0xFF && reply[i + 3] == 0x00 && reply[i + 4] == 0x19)
                return true;
            if (reply[i] == 0x04 && reply[i + 1] == 0x0E && reply[i + 4] == 0x00 && reply[i + 5] == 0xFC)
                return true;
        }
        return false;
    }

    static bool TryBaudSwitch(IntPtr h, uint targetBaud, byte code, bool useClearRts, int sleepMs, List<string> log) {
        int e;
        IoctlIn(h, IOCTL_SERIAL_PURGE, 0xFu, out e);
        log.Add(string.Format("  --- Test target={0} bps (code=0x{1:X2}, clearRTS={2}, sleep={3}ms) ---",
            targetBaud, code, useClearRts, sleepMs));
        log.Add("    PRE : " + StatusSnap(h));

        if (useClearRts) {
            // Switch RTS to manual control, then CLR_RTS (identical to qcbluetooth8480 FlowCtrl!)
            SERIAL_HANDFLOW hf = new SERIAL_HANDFLOW {
                ControlHandShake = SERIAL_CTS_HANDSHAKE,
                FlowReplace = SERIAL_RTS_CONTROL,
                XonLimit = 2048,
                XoffLimit = 512
            };
            IoctlIn(h, IOCTL_SERIAL_SET_HANDFLOW, hf, out e);
            IoctlNone(h, IOCTL_SERIAL_CLR_RTS, out e);
            if (e != 0) log.Add("    [WARN] CLR_RTS err=" + e);
        }

        byte[] setCmd = new byte[] { 0x01, 0x48, 0xFC, 0x01, code };
        uint wr = 0;
        bool wok = WriteFile(h, setCmd, (uint)setCmd.Length, out wr, IntPtr.Zero);
        int werr = wok ? 0 : Marshal.GetLastWin32Error();
        log.Add(string.Format("    TX 01 48 FC 01 {0:X2}: ok={1} wr={2} err={3}", code, wok, wr, werr));
        if (!wok || wr != 5) {
            if (useClearRts) {
                IoctlNone(h, IOCTL_SERIAL_SET_RTS, out e);
                ConfigureBase(h, 115200, true, log);
            }
            return false;
        }

        Thread.Sleep(sleepMs);

        // Switch Host UART baud rate
        IoctlIn(h, IOCTL_SERIAL_SET_BAUD_RATE, targetBaud, out e);
        log.Add(string.Format("    SET_BAUD({0}): err={1} | {2}", targetBaud, e, StatusSnap(h)));
        if (e != 0) {
            ConfigureBase(h, 115200, true, log);
            return false;
        }

        if (useClearRts) {
            IoctlNone(h, IOCTL_SERIAL_SET_RTS, out e);
            SERIAL_HANDFLOW hf2 = new SERIAL_HANDFLOW {
                ControlHandShake = SERIAL_CTS_HANDSHAKE,
                FlowReplace = SERIAL_RTS_HANDSHAKE,
                XonLimit = 2048,
                XoffLimit = 512
            };
            IoctlIn(h, IOCTL_SERIAL_SET_HANDFLOW, hf2, out e);
        }

        // Read baud-change ACK event (expect 04 FF 02 92 00 or 04 0E 04 01 48 FC 00)
        byte[] ack = ReadAvail(h, 32);
        log.Add(string.Format("    ACK @ {0}: len={1} hex={2} | {3}", targetBaud, ack.Length, Hex(ack, ack.Length), StatusSnap(h)));

        // Ping EDL_PATCH_VER_REQ (01 00 FC 01 19) at new speed!
        byte[] pingRep;
        int pErr;
        bool pingOk = PingVersion(h, out pingRep, out pErr);
        log.Add(string.Format("    PING @ {0}: ok={1} wErr={2} len={3} hex={4} | {5}",
            targetBaud, pingOk, pErr, pingRep.Length, Hex(pingRep, pingRep.Length), StatusSnap(h)));

        if (pingOk) {
            // Restore WCN7861 back to 115200 bps so next test or BTH0 starts cleanly at 115200!
            if (useClearRts) {
                SERIAL_HANDFLOW hf = new SERIAL_HANDFLOW {
                    ControlHandShake = SERIAL_CTS_HANDSHAKE,
                    FlowReplace = SERIAL_RTS_CONTROL,
                    XonLimit = 2048, XoffLimit = 512
                };
                IoctlIn(h, IOCTL_SERIAL_SET_HANDFLOW, hf, out e);
                IoctlNone(h, IOCTL_SERIAL_CLR_RTS, out e);
            }
            byte[] rstCmd = new byte[] { 0x01, 0x48, 0xFC, 0x01, 0x00 };
            uint wr2;
            WriteFile(h, rstCmd, 5, out wr2, IntPtr.Zero);
            Thread.Sleep(20);
            ConfigureBase(h, 115200, true, log);
            IoctlNone(h, IOCTL_SERIAL_SET_RTS, out e);
            byte[] rstAck = ReadAvail(h, 32);
            byte[] ver115;
            int e115;
            bool backOk = PingVersion(h, out ver115, out e115);
            log.Add(string.Format("    RESTORE->115200: ack={0} ping115={1} ({2}B)",
                Hex(rstAck, rstAck.Length), backOk, ver115.Length));
            return true;
        }

        // Did NOT reply at targetBaud -> switch host back to 115200 and check if chip stayed at 115200!
        ConfigureBase(h, 115200, true, log);
        IoctlIn(h, IOCTL_SERIAL_PURGE, 0xFu, out e);
        byte[] chk115;
        int chkErr;
        bool still115 = PingVersion(h, out chk115, out chkErr);
        log.Add(string.Format("    CHECK still@115200: alive={0} wErr={1} len={2} hex={3}",
            still115, chkErr, chk115.Length, Hex(chk115, chk115.Length)));
        if (!still115) {
            // Chip may have switched to targetBaud (RX mismatch only) -> try sending 01 48 FC 01 00 blindly at targetBaud!
            IoctlIn(h, IOCTL_SERIAL_SET_BAUD_RATE, targetBaud, out e);
            byte[] rstCmd = new byte[] { 0x01, 0x48, 0xFC, 0x01, 0x00 };
            uint wr2;
            WriteFile(h, rstCmd, 5, out wr2, IntPtr.Zero);
            Thread.Sleep(25);
            ConfigureBase(h, 115200, true, log);
            IoctlIn(h, IOCTL_SERIAL_PURGE, 0xFu, out e);
            bool rec115 = PingVersion(h, out chk115, out chkErr);
            log.Add(string.Format("    BLIND-RESTORE from {0}->115200: alive={1} ({2}B)", targetBaud, rec115, chk115.Length));
        }
        return false;
    }

    public static object[] RunFullProbe() {
        List<string> log = new List<string>();
        uint bestSpeed = 115200;
        bool chipAlive115 = false;

        string path = "\\\\.\\COM14";
        IntPtr h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, IntPtr.Zero, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, IntPtr.Zero);
        if (h == INVALID_HANDLE_VALUE) {
            int e1 = Marshal.GetLastWin32Error();
            log.Add("  Open \\\\.\\COM14 failed err=" + e1 + " -> scanning GUID_DEVINTERFACE_COMPORT for QCOM0F16...");
            string alt = FindQcomUartPath();
            if (alt != null) {
                path = alt;
                h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, IntPtr.Zero, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, IntPtr.Zero);
            }
        }
        if (h == INVALID_HANDLE_VALUE) {
            log.Add("  [FAIL] Could not open QCOM0F16 UART! err=" + Marshal.GetLastWin32Error());
            return new object[] { (int)0, false, log.ToArray() };
        }
        log.Add("  [OK] Opened UART directly: " + path);

        try {
            int e;
            ConfigureBase(h, 115200, true, log);
            IoctlIn(h, IOCTL_SERIAL_PURGE, 0xFu, out e);
            log.Add("  INIT @ 115200: " + StatusSnap(h));

            byte[] verRep;
            int vErr;
            chipAlive115 = PingVersion(h, out verRep, out vErr);
            log.Add(string.Format("  BASELINE 115200 EDL_VER(01 00 FC 01 19): ok={0} wErr={1} len={2} hex={3}",
                chipAlive115, vErr, verRep.Length, Hex(verRep, verRep.Length)));

            if (!chipAlive115) {
                log.Add("  [WARN] WCN7861 did not reply at 115200 (did you reboot after STEP 1?)");
                return new object[] { (int)0, false, log.ToArray() };
            }

            // Also read EDL_GET_BUILD_INFO (01 00 FC 01 20)
            byte[] biCmd = new byte[] { 0x01, 0x00, 0xFC, 0x01, 0x20 };
            uint wrBi;
            WriteFile(h, biCmd, 5, out wrBi, IntPtr.Zero);
            Thread.Sleep(40);
            byte[] biRep = ReadAvail(h, 96);
            StringBuilder ascii = new StringBuilder();
            foreach (byte b in biRep) if (b >= 32 && b <= 126) ascii.Append((char)b);
            log.Add(string.Format("  BASELINE BUILD_INFO: len={0} ascii=\"{1}\"", biRep.Length, ascii.ToString()));

            // Test 1: PRIMARY TARGET -- 3,200,000 bps (0x11, 51.2 MHz LOW_SVS!) with ClearRTS + 20ms
            if (TryBaudSwitch(h, 3200000, 0x11, true, 20, log)) {
                bestSpeed = 3200000;
                log.Add("  [WIN!] 3,200,000 bps (0x11, 51.2 MHz LOW_SVS, ClearRTS) PASSED!");
                return new object[] { (int)bestSpeed, true, log.ToArray() };
            }

            // Verify chip is still alive at 115200 before running control tests
            byte[] v2; int ve2;
            chipAlive115 = PingVersion(h, out v2, out ve2);
            if (!chipAlive115) {
                log.Add("  [STOP] Chip no longer at 115200 after 3.2M ClearRTS test.");
                return new object[] { (int)0, false, log.ToArray() };
            }

            // Test 2: 3,200,000 bps (0x11) WITHOUT ClearRTS (keeps RTS auto-handshake active)
            if (TryBaudSwitch(h, 3200000, 0x11, false, 20, log)) {
                bestSpeed = 3200000;
                log.Add("  [WIN!] 3,200,000 bps (0x11, NO ClearRTS) PASSED!");
                return new object[] { (int)bestSpeed, true, log.ToArray() };
            }

            chipAlive115 = PingVersion(h, out v2, out ve2);
            if (!chipAlive115) {
                return new object[] { (int)0, false, log.ToArray() };
            }

            // Test 3: DECISIVE CONTROL -- 460,800 bps (0x07, ZERO RCG change! 7.3728MHz / CLK_DIV=1!)
            bool ok460 = TryBaudSwitch(h, 460800, 0x07, true, 20, log);
            if (!ok460) {
                chipAlive115 = PingVersion(h, out v2, out ve2);
                if (chipAlive115) ok460 = TryBaudSwitch(h, 460800, 0x07, false, 20, log);
            }
            if (ok460) {
                bestSpeed = 460800;
                log.Add("  [PASS] 460,800 bps (0x07, ZERO RCG change) WORKS! Climbing higher speeds...");
                // Now climb: 921600 -> 2000000 -> 3000000
                uint[,] ladder = new uint[,] { {921600, 0x0A}, {2000000, 0x0D}, {3000000, 0x0E} };
                for (int i = 0; i < 3; i++) {
                    uint spd = ladder[i, 0];
                    byte cd = (byte)ladder[i, 1];
                    if (TryBaudSwitch(h, spd, cd, true, 20, log)) {
                        bestSpeed = spd;
                        log.Add("  [PASS] " + spd + " bps WORKS!");
                    } else {
                        chipAlive115 = PingVersion(h, out v2, out ve2);
                        if (!chipAlive115) break;
                    }
                }
            } else {
                log.Add("  [DIAG] Even 460,800 bps (ZERO RCG change!) failed -> testing 921,600 (0x0A) & 2,000,000 (0x0D)...");
                chipAlive115 = PingVersion(h, out v2, out ve2);
                if (chipAlive115 && TryBaudSwitch(h, 921600, 0x0A, true, 20, log)) bestSpeed = 921600;
                chipAlive115 = PingVersion(h, out v2, out ve2);
                if (chipAlive115 && TryBaudSwitch(h, 2000000, 0x0D, true, 20, log)) bestSpeed = 2000000;
            }

            chipAlive115 = PingVersion(h, out v2, out ve2);
            log.Add("  FINAL COM14 CHECK @ 115200: alive=" + chipAlive115 + " bestSpeed=" + bestSpeed);
        } finally {
            CloseHandle(h);
        }
        return new object[] { (int)bestSpeed, chipAlive115, log.ToArray() };
    }
}
"@

function Run-BthEnable([string]$tag, [int]$baudRate, [int]$maxWaitSec, [string]$etlPath) {
    Log ""
    Log "=== [$tag] Enabling BTH0 at BaudRate=$baudRate (SWInBandSleepEnabled=0, wait=${maxWaitSec}s) ==="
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

    & logman stop NP05J_BT19 -ets 2>$null | Out-Null
    Remove-Item $etlPath -Force -ErrorAction SilentlyContinue
    $provFile = Join-Path $env:TEMP 'np05j_bt19_prov.txt'
    @(
        "{C484A08D-41CE-4CD6-AF73-06F987827ACE} 0xFFFFFFFF 5"
        "{CE22E47E-2675-49C8-9D20-790BDACA429B} 0xFFFFFFFF 5"
    ) | Set-Content -Path $provFile -Encoding ASCII
    $lmStart = (& logman start NP05J_BT19 -pf $provFile -o $etlPath -bs 64 -nb 8 32 -max 8 -ets 2>&1) -join ' | '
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
            Start-Sleep -Seconds 5
            break
        }
        $prob = (Get-PnpDeviceProperty -InstanceId 'ACPI\QCOM0F6B\0' -KeyName 'DEVPKEY_Device_ProblemCode' -ErrorAction SilentlyContinue).Data
        if ($prob -eq 10 -and $elapsed -ge 4) {
            Log ("  [FAIL] BTH0 reported Prob=10 at +${elapsed}s")
            break
        }
    }

    $lmStop = (& logman stop NP05J_BT19 -ets 2>&1) -join ' | '
    Log "  logman stop : $lmStop"
    Log (Get-PepTelemLine $tag)

    $wpp = Extract-WppStrings $etlPath
    Log "  --- WPP ASCII Log ($($wpp.Count) filtered lines) ---"
    $maxShow = 90
    if ($wpp.Count -le $maxShow) {
        foreach ($l in $wpp) { Log $l }
    } else {
        for ($i = 0; $i -lt 40; $i++) { Log $wpp[$i] }
        Log "  ... ($($wpp.Count - 90) middle lines omitted) ..."
        for ($i = $wpp.Count - 50; $i -lt $wpp.Count; $i++) { Log $wpp[$i] }
    }
    return $spawned
}

Log "=== NP05J WCN7861 Peach Bluetooth High-Speed v1.9 Report ==="
Log ("Generated: " + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))

$pepVer  = (Get-PnpDeviceProperty -InstanceId 'ACPI\QCOM0F17\0' -KeyName 'DEVPKEY_Device_DriverVersion' -ErrorAction SilentlyContinue).Data
$uartVer = (Get-PnpDeviceProperty -InstanceId 'ACPI\QCOM0F16\E' -KeyName 'DEVPKEY_Device_DriverVersion' -ErrorAction SilentlyContinue).Data
$btVer   = (Get-PnpDeviceProperty -InstanceId 'ACPI\QCOM0F6B\0' -KeyName 'DEVPKEY_Device_DriverVersion' -ErrorAction SilentlyContinue).Data
Log "Live Versions: PEP=$pepVer | UAR1=$uartVer | BTH0=$btVer"
Log (Get-PepTelemLine "BOOT")

# Ensure BTH0 is disabled before direct COM14 probe
$bthStatus = (Get-PnpDevice -InstanceId 'ACPI\QCOM0F6B\0' -ErrorAction SilentlyContinue).Status
if ($bthStatus -eq 'OK') {
    Log "  BTH0 is currently enabled -> disabling for COM14 probe..."
    & pnputil /disable-device "ACPI\QCOM0F6B\0" | Out-Null
    Start-Sleep -Seconds 1
}

Log ""
Log "=== [PART A] Live COM14 Direct Hardware Speed Probe (qcuart8480 + Np05jStubPep) ==="
$etlProbe = Join-Path $env:TEMP 'np05j_bt_v19_probe.etl'
& logman stop NP05J_BT19P -ets 2>$null | Out-Null
Remove-Item $etlProbe -Force -ErrorAction SilentlyContinue
$provUart = Join-Path $env:TEMP 'np05j_bt19_uart_prov.txt'
"{CE22E47E-2675-49C8-9D20-790BDACA429B} 0xFFFFFFFF 5" | Set-Content -Path $provUart -Encoding ASCII
& logman start NP05J_BT19P -pf $provUart -o $etlProbe -bs 64 -nb 8 32 -max 8 -ets 2>&1 | Out-Null

$res = [Np05jBtUartProbe]::RunFullProbe()
$probeBest = [int]$res[0]
$chipAlive = [bool]$res[1]
$probeLines = [string[]]$res[2]
foreach ($pl in $probeLines) { Log $pl }

& logman stop NP05J_BT19P -ets 2>&1 | Out-Null
Log (Get-PepTelemLine "POST_PROBE")
Log "  PART A RESULT: BestVerifiedSpeed=$probeBest bps | ChipAliveAt115200=$chipAlive"

Log ""
Log "=== [PART B] Enabling BTH0 (qcbluetooth8480 v30.6) at Best Speed ==="
$etlRun = Join-Path $env:TEMP 'np05j_bt_v19_run.etl'
$etl115 = Join-Path $env:TEMP 'np05j_bt_v19_115k.etl'
$finalSpeed = 0

if ($probeBest -gt 115200) {
    $waitSec = if ($probeBest -ge 921600) { 16 } else { 24 }
    $okHi = Run-BthEnable "PART B: HIGH-SPEED $probeBest bps" $probeBest $waitSec $etlRun
    if ($okHi) {
        $finalSpeed = $probeBest
    } else {
        Log "  High-speed BTH0 bring-up failed -> falling back to 115200 bps..."
        & pnputil /disable-device "ACPI\QCOM0F6B\0" | Out-Null
        Start-Sleep -Seconds 1
        $okLo = Run-BthEnable "PART B FALLBACK: 115200 bps" 115200 42 $etl115
        if ($okLo) { $finalSpeed = 115200 }
    }
} elseif ($chipAlive) {
    Log "  No high speed answered -> enabling proven 115200 bps so Bluetooth stays working..."
    $okLo = Run-BthEnable "PART B SAFE: 115200 bps" 115200 42 $etl115
    if ($okLo) { $finalSpeed = 115200 }
} else {
    Log "  [WARN] WCN7861 not responding at 115200 (reboot required if STEP 1 was not rebooted yet)."
}

Log ""
Log "=== [PART C] Final Bluetooth / UART / PEP / System Health ==="
Log ("  Final Active Speed: $finalSpeed bps")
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

Get-Service -Name 'bthserv','BthAvctpSvc','BTHPORT','BTAGService' -ErrorAction SilentlyContinue | ForEach-Object {
    Log ("  Svc $($_.Name): Status=$($_.Status) StartType=$($_.StartType)")
}

$nonOk = @(Get-PnpDevice -PresentOnly | Where-Object { $_.Status -ne 'OK' })
if ($nonOk.Count -eq 0) {
    Log "  <0 Present Non-OK devices -- ALL subsystems healthy!>"
} else {
    foreach ($d in $nonOk) {
        $prob = (Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName 'DEVPKEY_Device_ProblemCode' -ErrorAction SilentlyContinue).Data
        Log ("  [{0,-7}] {1} | Prob={2} | Id={3}" -f $d.Status, $d.FriendlyName, $prob, $d.InstanceId)
    }
}

if ($finalSpeed -lt 3200000) {
    Attach-EtlBase64 "ETL_V19_PROBE" $etlProbe
    if (Test-Path $etlRun) { Attach-EtlBase64 "ETL_V19_RUN" $etlRun }
}

$LogLines | Set-Content -Path $OutFile -Encoding UTF8
Log ""
Log "Saved report to: $OutFile"
"""
    (work_dir / "step2_probe_and_enable.ps1").write_bytes(step2_ps1.encode("ascii"))
    print("  [PASS] Validated STEP1 + STEP2 .cmd (pure CRLF, safe echo) and .ps1 (pure 7-bit ASCII)")


def main():
    if WORK_DIR.exists():
        shutil.rmtree(WORK_DIR)
    WORK_DIR.mkdir(parents=True, exist_ok=True)

    ca_crt, sign_crt, sign_key = bt_pack.get_signing_creds()
    build_np05j_stub_pep_v48(ca_crt, sign_crt, sign_key, WORK_DIR / "Np05jStubPep")
    stage_qcuart_v30_3(ca_crt, sign_crt, sign_key, WORK_DIR / "qcuart8480")
    stage_qcbluetooth_v30_6(ca_crt, sign_crt, sign_key, WORK_DIR / "qcbluetooth8480")
    write_scripts(WORK_DIR)

    RELEASE_ZIP.parent.mkdir(parents=True, exist_ok=True)
    if RELEASE_ZIP.exists():
        RELEASE_ZIP.unlink()
    with zipfile.ZipFile(RELEASE_ZIP, "w", zipfile.ZIP_DEFLATED) as zf:
        for p in sorted(WORK_DIR.rglob("*")):
            if p.is_file():
                zf.write(p, f"NP05J_BT_HighSpeed_v1.9/{p.relative_to(WORK_DIR)}")

    md5 = hashlib.md5(RELEASE_ZIP.read_bytes()).hexdigest()
    print(f"\n=== BUILT {RELEASE_ZIP.name} ===")
    print(f"  Path : {RELEASE_ZIP}")
    print(f"  Size : {RELEASE_ZIP.stat().st_size:,} B")
    print(f"  MD5  : {md5}")


if __name__ == "__main__":
    main()
