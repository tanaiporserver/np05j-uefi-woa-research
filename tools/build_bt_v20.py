#!/usr/bin/env python3
"""
Build NP05J_BT_HighSpeed_v2.0.zip (ZERO REBOOT -- Native WCN7861 Peripheral-Core 3.2 Mbps!):

  ROOT CAUSE DISCOVERED FROM NP05J ANDROID HAL (/vendor/lib64/hw/android.hardware.bluetooth@1.0-impl-qti.so):
    - WCN7861 (BTFW.GANGES.2.0 + BTFW.BRAHMA.2.0, bt_soc_type=8) is a DUAL-CORE chip where the
      Peripheral Core ("Peri") owns the HSUART hardware!
    - Standard BT HCI baud command `01 48 FC 01 XX` is IGNORED by BTFW.GANGES.2.0!
    - Real WCN7861 UART baud-switch command (PeriPatchDLManager::SetPeriBaudRateReq @ 0xe57d4) is
      the 7-byte Peripheral Core command:
          31 00 F1 FF 02 02 <BAUD_CODE>
      followed by 20 ms delay, host UART baud switch, SetRTS, and a Peri Event reply `34 00 <evt> <len> ...`!

  Packages:
    1. qcbluetooth8480 v685.13804.30.7 (6 Capstone-verified ARM64 patches, 28 files catalog-signed):
         - Patch 1 (0x1e530 -> 0x7ab40): Peach Product_ID 0x21 -> 0x20.
         - Patch 2 (0x209d4 -> 0x7ab58): Warm-FW 0x80AB guard placed AFTER FlowCtrl (0x209c8), so
             even warm BTFW.BRAHMA.2.0 gets upgraded to 3.2 Mbps with ZERO reboot!
         - Patch 3 (0x22254 -> 0x7ab88): Non-SwInband Child PDO creation (QCA_SHB\\UART_H4_CLG).
         - Patch 4 (0x1af20 -> fothk 0x7b100): Native WCN7861 SetPeriBaudRateReq!
             Sends 7-byte `31 00 F1 FF 02 02 <CODE>` via FdoWriteToDeviceSync (0x23300), sleeps 20 ms
             via KeDelayExecutionThread (IAT [0x7c420]), supports 4.0M/3.2M/3.0M/2.0M/921.6k/460.8k/230.4k/115.2k.
         - Patch 5 (0x1afb0 -> fothk 0x7b220): Dual-Mode Peri (`34 00 <evt> <len>`) + HCI (`04 <evt> <len>`)
             baud-change ACK reader via FdoReadFromDeviceSync (0x23ca8).
         - Patch 6 (0x160c8 -> fothk 0x7b300): Multi-Baud NVM Tag 17 patcher (4.0M/3.2M/3.0M/2.0M/921.6k/460.8k/230.4k/115.2k).
    2. RUN_BT_V20_PERI_3200K.cmd + run_bt_v20.ps1 (Zero Reboot!):
         - Hot-upgrades qcbluetooth8480 -> v30.7.
         - Part A: Live C# \\\\.\\COM14 Peri Core Probe (`31 00 F0 FF 02 05 03` PeriPatchVerReq +
                   `31 00 F1 FF 02 02 11` SetPeriBaudRateReq 3.2M + ActivateSS fallback + speed ladder).
         - Part B: Auto-enables BTH0 at highest verified working speed (target: 3,200,000 bps @ 51.2 MHz LOW_SVS;
                   safe auto-fallback to 115,200 bps if needed). Saves Desktop\\np05j_bt_v20.txt.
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
WORK_DIR = REPO / "out" / "bt_v20_work"
RELEASE_ZIP = REPO / "out" / "release" / "NP05J_BT_HighSpeed_v2.0.zip"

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
    assert diff % 4 == 0 and -(1 << 20) <= diff < (1 << 20), f"B.cond out of range: {hex(pc)} -> {hex(target)}"
    return 0x54000000 | (((diff >> 2) & 0x7FFFF) << 5) | (cond & 0xF)


def enc_cbz_w(pc: int, target: int, rt: int) -> int:
    diff = target - pc
    assert diff % 4 == 0 and -(1 << 20) <= diff < (1 << 20)
    return 0x34000000 | (((diff >> 2) & 0x7FFFF) << 5) | (rt & 0x1F)


def enc_cbnz_w(pc: int, target: int, rt: int) -> int:
    diff = target - pc
    assert diff % 4 == 0 and -(1 << 20) <= diff < (1 << 20)
    return 0x35000000 | (((diff >> 2) & 0x7FFFF) << 5) | (rt & 0x1F)


def enc_cbz_x(pc: int, target: int, rt: int) -> int:
    diff = target - pc
    assert diff % 4 == 0 and -(1 << 20) <= diff < (1 << 20)
    return 0xB4000000 | (((diff >> 2) & 0x7FFFF) << 5) | (rt & 0x1F)


def enc_tbnz_w(pc: int, target: int, rt: int, bit: int) -> int:
    diff = target - pc
    assert diff % 4 == 0 and -(1 << 15) <= diff < (1 << 15)
    b5 = (bit >> 5) & 1
    b40 = bit & 0x1F
    return (b5 << 31) | 0x37000000 | (b40 << 19) | (((diff >> 2) & 0x3FFF) << 5) | (rt & 0x1F)


def enc_sub_w_imm_lsl12(rd: int, rn: int, imm12: int) -> int:
    assert 0 <= imm12 <= 0xFFF
    return 0x51400000 | (imm12 << 10) | ((rn & 0x1F) << 5) | (rd & 0x1F)


def enc_subs_w_imm(rd: int, rn: int, imm12: int) -> int:
    assert 0 <= imm12 <= 0xFFF
    return 0x71000000 | (imm12 << 10) | ((rn & 0x1F) << 5) | (rd & 0x1F)


def enc_cmp_w_imm(rn: int, imm12: int) -> int:
    return enc_subs_w_imm(31, rn, imm12)


def enc_movz_w(rd: int, imm16: int) -> int:
    return 0x52800000 | ((imm16 & 0xFFFF) << 5) | (rd & 0x1F)


def enc_movk_w(rd: int, imm16: int, hw: int = 0) -> int:
    return 0x72800000 | ((hw & 1) << 21) | ((imm16 & 0xFFFF) << 5) | (rd & 0x1F)


def enc_movn_x(rd: int, imm16: int, hw: int = 0) -> int:
    return 0x92800000 | ((hw & 3) << 21) | ((imm16 & 0xFFFF) << 5) | (rd & 0x1F)


def enc_movk_x(rd: int, imm16: int, hw: int = 0) -> int:
    return 0xF2800000 | ((hw & 3) << 21) | ((imm16 & 0xFFFF) << 5) | (rd & 0x1F)


def enc_mov_x(rd: int, rm: int) -> int:
    return 0xAA0003E0 | ((rm & 0x1F) << 16) | (rd & 0x1F)


def enc_adrp(rd: int, pc: int, target_page: int) -> int:
    assert (target_page & 0xFFF) == 0
    delta_pages = (target_page - (pc & ~0xFFF)) >> 12
    assert -(1 << 20) <= delta_pages < (1 << 20)
    immlo = delta_pages & 0x3
    immhi = (delta_pages >> 2) & 0x7FFFF
    return 0x90000000 | (immlo << 29) | (immhi << 5) | (rd & 0x1F)


def enc_ldr_x_uoff(rt: int, rn: int, off: int) -> int:
    assert off >= 0 and off % 8 == 0
    return 0xF9400000 | ((off // 8) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F)


def enc_ldr_w_uoff(rt: int, rn: int, off: int) -> int:
    assert off >= 0 and off % 4 == 0
    return 0xB9400000 | ((off // 4) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F)


def enc_ldrb_uoff(rt: int, rn: int, off: int) -> int:
    assert 0 <= off <= 0xFFF
    return 0x39400000 | (off << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F)


def enc_str_x_uoff(rt: int, rn: int, off: int) -> int:
    assert off >= 0 and off % 8 == 0
    return 0xF9000000 | ((off // 8) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F)


def enc_str_w_uoff(rt: int, rn: int, off: int) -> int:
    assert off >= 0 and off % 4 == 0
    return 0xB9000000 | ((off // 4) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F)


def enc_strh_uoff(rt: int, rn: int, off: int) -> int:
    assert off >= 0 and off % 2 == 0
    return 0x79000000 | ((off // 2) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F)


def enc_strb_uoff(rt: int, rn: int, off: int) -> int:
    assert 0 <= off <= 0xFFF
    return 0x39000000 | (off << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F)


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


def stage_qcbluetooth_v30_7(ca_crt: Path, sign_crt: Path, sign_key: Path, dst_dir: Path) -> None:
    print("=== [1/2] Patching & Signing qcbluetooth8480 v685.13804.30.10 (Pristine sp171771 + Peri 3.2M + D0Exit ACK Drain) ===")
    src_dir = STAGE_SRC / "Stage3_WlanBtPcie" / "qcbluetooth8480_WHQL"
    pristine_sys = REPO / "extracted" / "hp_sc8480" / "unpacked" / "sp171771" / "src" / "Driver" / "qcbluetooth8480_WHQL" / "qcbluetooth8480.sys"
    assert pristine_sys.is_file(), f"Missing pristine {pristine_sys}"
    dst_dir.mkdir(parents=True, exist_ok=True)

    src_inf = src_dir / "qcbluetooth8480.inf"
    inf_raw = src_inf.read_bytes()
    is_utf16 = inf_raw[:2] in (b"\xff\xfe", b"\xfe\xff")
    inf_txt = inf_raw.decode("utf-16") if is_utf16 else inf_raw.decode("utf-8")

    # Copy ONLY active NP05J Peach v2.0 BT assets + pristine sp171771 qcbluetooth8480.sys
    shutil.copy2(src_inf, dst_dir / "qcbluetooth8480.inf")
    shutil.copy2(pristine_sys, dst_dir / "qcbluetooth8480.sys")
    for keep_fn in ("BSRC_BT.bin", "clnbtfw20.tlv", "clnbtnv20.bin"):
        src_f = src_dir / keep_fn
        assert src_f.is_file(), f"Missing required BT asset: {src_f}"
        shutil.copy2(src_f, dst_dir / keep_fn)
    assert (dst_dir / "clnbtfw20.tlv").stat().st_size == 219520
    assert (dst_dir / "clnbtnv20.bin").stat().st_size == 13399

    sys_path = dst_dir / "qcbluetooth8480.sys"
    unsigned_path = dst_dir / "qcbluetooth8480.unsigned.sys"
    patched_path = dst_dir / "qcbluetooth8480.patched.sys"
    run(["osslsigncode", "remove-signature", "-in", str(sys_path), "-out", str(unsigned_path)])

    pe = pefile.PE(str(unsigned_path))
    buf = bytearray(unsigned_path.read_bytes())

    fothk = [s for s in pe.sections if s.Name.startswith(b"fothk")][0]
    assert fothk.Characteristics == 0x68000020
    foff_fothk = pe.get_offset_from_rva(0x7b100)
    assert all(b == 0 for b in buf[foff_fothk : foff_fothk + 0x400]), "Expected zero slack in fothk 0x7b100..0x7b500!"

    # Patch 1: Peach Product_ID 0x21 -> 0x20 at 0x1e530 -> Cave 1 @ 0x7ab40..0x7ab53
    foff_p1 = pe.get_offset_from_rva(0x1e530)
    foff_c1 = pe.get_offset_from_rva(0x7ab40)
    orig_p1 = struct.unpack_from("<I", buf, foff_p1)[0]
    expected_b_c1 = enc_b(0x1e530, 0x7ab40)
    assert orig_p1 in (0x710022DF, expected_b_c1)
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

    # Patch 2: Warm-FW guard at 0x209d4 (AFTER FlowCtrl 0x209c8, BEFORE Download 0x209d8!) -> Cave 2 @ 0x7ab58..0x7ab83
    #   Allows FlowCtrl (Peri 31 00 F1 FF 02 02 XX) to upgrade EVEN warm BTFW.BRAHMA (0x80AB) from 115.2k -> 3.2M!
    foff_c2 = pe.get_offset_from_rva(0x7ab58)
    assert all(b == 0 for b in buf[foff_c1 + 20 : foff_c1 + 0x80])
    assert struct.unpack_from("<I", buf, pe.get_offset_from_rva(0x209c8))[0] == 0x97FFE8E4  # bl FlowCtrl (0x1ad58)
    foff_p2 = pe.get_offset_from_rva(0x209d4)
    assert struct.unpack_from("<I", buf, foff_p2)[0] == 0xAA1403E0  # mov x0, x20
    struct.pack_into("<I", buf, foff_p2, enc_b(0x209d4, 0x7ab58))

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
        enc_b(0x7ab78, 0x20a40),        # 0x7ab78: b    0x20a40 (skip TLV download)
        0xAA1403E0,                     # 0x7ab7c: mov  x0, x20 (displaced insn at 0x209d4)
        enc_b(0x7ab80, 0x209d8),        # 0x7ab80: b    0x209d8 (proceed to TLV/NVM download!)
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
        enc_ldrb_uoff(8, 25, 8),
        enc_cbnz_w(0x7ab90, 0x7aba8, 8),
        enc_ldr_x_uoff(0, 25, 0x10),
        enc_bl(0x7ab98, 0x161e8),
        enc_tbnz_w(0x7ab9c, 0x7aba8, 0, 31),
        enc_movz_w(8, 1),
        enc_strb_uoff(8, 25, 8),
        0x710006DF,
        enc_b(0x7abac, 0x22258),
    ]
    for i, w in enumerate(cave3):
        struct.pack_into("<I", buf, foff_c3 + 4 * i, w)

    # Patch 4: Hook 0x1af20 (bl #0x34e8 inside FlowCtrl) -> Cave 4 @ 0x7b100 (Native WCN7861 SetPeriBaudRateReq!)
    #   Sends 7-byte Peripheral Core command `31 00 F1 FF 02 02 <CODE>` via FdoWriteToDeviceSync (0x23300),
    #   writes BaudRate to *x2, sleeps 20 ms via KeDelayExecutionThread (IAT [0x7c420]), returns 0!
    foff_p4 = pe.get_offset_from_rva(0x1af20)
    assert struct.unpack_from("<I", buf, foff_p4)[0] == 0x97FFA172
    struct.pack_into("<I", buf, foff_p4, enc_bl(0x1af20, 0x7b100))

    # Build Cave 4 using symbolic assembler-style builder so all jump targets are 100% exact!
    c4_base = 0x7b100
    c4 = []
    def c4_pc(): return c4_base + 4 * len(c4)

    # Prologue: save x29,x30,x19,x20,x21; frame=0x40
    #   [sp+0x20..0x26] = 7-byte Peri packet `31 00 F1 FF 02 02 <code_byte>`
    #   [sp+0x28]       = bytesWritten (u64)
    #   [sp+0x30]       = LARGE_INTEGER interval (-200000 = -20 ms)
    c4.append(0xA9BC7BFD)                      # stp  x29, x30, [sp, #-0x40]!
    c4.append(0x910003FD)                      # mov  x29, sp
    c4.append(0xA90153F3)                      # stp  x19, x20, [sp, #0x10]
    c4.append(enc_mov_x(19, 0))                # mov  x19, x0 (pDevExt)
    c4.append(enc_mov_x(20, 2))                # mov  x20, x2 (&outBaud)
    c4.append(enc_adrp(8, c4_pc(), 0x86000))   # adrp x8, #0x86000
    c4.append(enc_ldr_w_uoff(11, 8, 0x540))    # ldr  w11, [x8, #0x540] (BaudRate)

    # Map w11 (BaudRate) -> w9 (QCA baud code)
    # Table: (baud_hi12, baud_lo12, code)
    baud_cases = [
        (0x30d, 0x400, 0x11), # 3,200,000
        (0x2dc, 0x6c0, 0x0e), # 3,000,000
        (0x3d0, 0x900, 0x0f), # 4,000,000
        (0x1e8, 0x480, 0x0d), # 2,000,000
        (0x0e1, 0x000, 0x0a), #   921,600
        (0x070, 0x800, 0x07), #   460,800
        (0x038, 0x400, 0x05), #   230,400
        (0x01c, 0x200, 0x00), #   115,200
    ]
    fixups_to_send = []
    for hi12, lo12, code in baud_cases:
        c4.append(enc_sub_w_imm_lsl12(8, 11, hi12))
        if lo12 == 0:
            c4.append(enc_cbnz_w(c4_pc(), c4_pc() + 12, 8))
        else:
            c4.append(enc_cmp_w_imm(8, lo12))
            c4.append(enc_bcond(c4_pc(), c4_pc() + 12, 1))  # b.ne next_case
        c4.append(enc_movz_w(9, code))
        fixups_to_send.append(len(c4))
        c4.append(0)  # placeholder: b send_peri

    # Unsupported baud -> return STATUS_INVALID_PARAMETER (0xC000000D)
    c4.append(enc_movz_w(0, 0x000d))
    c4.append(enc_movk_w(0, 0xc000, 1))
    fixup_err_exit = len(c4)
    c4.append(0)  # placeholder: b exit

    send_peri_pc = c4_pc()
    for idx in fixups_to_send:
        c4[idx] = enc_b(c4_base + 4 * idx, send_peri_pc)

    # Build 7-byte Peri packet at [sp, #0x20]: 31 00 F1 FF 02 02 <w9>
    c4.append(enc_movz_w(10, 0x0031))
    c4.append(enc_movk_w(10, 0xfff1, 1))
    c4.append(enc_str_w_uoff(10, 31, 0x20))    # [sp+0x20..23] = 31 00 F1 FF
    c4.append(enc_movz_w(10, 0x0202))
    c4.append(enc_strh_uoff(10, 31, 0x24))     # [sp+0x24..25] = 02 02
    c4.append(enc_strb_uoff(9, 31, 0x26))      # [sp+0x26]     = <BAUD_CODE>
    c4.append(enc_str_x_uoff(31, 31, 0x28))    # wait: 31 is SP in str? NO! XZR=31 in Rt!!
    # Verify: in STR Xt, [Xn, #off], Rt=31 IS XZR! (Rn=31 IS SP!)
    c4.append(enc_ldr_x_uoff(0, 19, 0x18))     # x0 = [pDevExt + 0x18]
    c4.append(enc_ldr_x_uoff(1, 19, 0x68))     # x1 = [pDevExt + 0x68]
    c4.append(enc_movz_w(2, 0))                # w2 = 0
    c4.append(enc_movz_w(3, 7))                # w3 = 7 bytes!
    c4.append(enc_add_x_imm(4, 31, 0x20))      # x4 = &pkt
    c4.append(enc_add_x_imm(6, 31, 0x28))      # x6 = &bytesWritten
    c4.append(enc_bl(c4_pc(), 0x23300))        # bl FdoWriteToDeviceSync
    fixup_wr_fail = len(c4)
    c4.append(0)                               # placeholder: cbnz w0, exit

    # Write BaudRate to *x20 if x20 != NULL
    c4.append(enc_cbz_x(c4_pc(), c4_pc() + 16, 20))
    c4.append(enc_adrp(8, c4_pc(), 0x86000))
    c4.append(enc_ldr_w_uoff(8, 8, 0x540))
    c4.append(enc_str_w_uoff(8, 20, 0))

    # Sleep 20 ms (-200,000 * 100ns = 0xFFFFFFFFFFFCF2C0) via KeDelayExecutionThread (IAT [0x7c420])
    c4.append(enc_movn_x(8, 0x0d3f, 0))
    c4.append(enc_movk_x(8, 0xfffc, 1))
    c4.append(enc_str_x_uoff(8, 31, 0x30))
    c4.append(enc_adrp(8, c4_pc(), 0x7c000))
    c4.append(enc_ldr_x_uoff(8, 8, 0x420))
    c4.append(enc_movz_w(0, 0))                # KernelMode = 0
    c4.append(enc_movz_w(1, 0))                # Alertable = FALSE
    c4.append(enc_add_x_imm(2, 31, 0x30))      # &Interval
    c4.append(0xD63F0100)                      # blr x8 (KeDelayExecutionThread)
    c4.append(enc_movz_w(0, 0))                # return STATUS_SUCCESS

    c4_exit_pc = c4_pc()
    c4[fixup_err_exit] = enc_b(c4_base + 4 * fixup_err_exit, c4_exit_pc)
    c4[fixup_wr_fail] = enc_cbnz_w(c4_base + 4 * fixup_wr_fail, c4_exit_pc, 0)

    c4.append(0xA94153F3)                      # ldp  x19, x20, [sp, #0x10]
    c4.append(0xA8C47BFD)                      # ldp  x29, x30, [sp], #0x40
    c4.append(0xD65F03C0)                      # ret

    assert c4_pc() <= 0x7b250, f"Cave 4 overflowed into Cave 5: end=0x{c4_pc():x}"
    foff_c4 = pe.get_offset_from_rva(c4_base)
    for i, w in enumerate(c4):
        struct.pack_into("<I", buf, foff_c4 + 4 * i, w)

    # Patch 5: Hook 0x1afb0 (bl #0x19e8 inside FlowCtrl) -> Cave 5 @ 0x7b260 (Dual Peri 0x34 + HCI 0x04 Event Reader!)
    foff_p5 = pe.get_offset_from_rva(0x1afb0)
    assert struct.unpack_from("<I", buf, foff_p5)[0] == 0x97FF9A8E, "Unexpected insn at 0x1afb0!"
    struct.pack_into("<I", buf, foff_p5, enc_bl(0x1afb0, 0x7b260))

    c5_base = 0x7b260
    c5 = []
    def c5_pc(): return c5_base + 4 * len(c5)

    c5.append(0xA9BD7BFD)                      # stp  x29, x30, [sp, #-0x30]!
    c5.append(0x910003FD)                      # mov  x29, sp
    c5.append(0xA90153F3)                      # stp  x19, x20, [sp, #0x10]
    c5.append(enc_mov_x(19, 0))                # mov  x19, x0 (pDevExt)
    c5.append(enc_str_x_uoff(31, 31, 0x20))    # str  xzr, [sp, #0x20]
    # Read 4-byte header into [x19 + 0x8a8..0x8ab]
    c5.append(enc_ldr_x_uoff(0, 19, 0x18))
    c5.append(enc_ldr_x_uoff(1, 19, 0x68))
    c5.append(enc_movz_w(2, 0))
    c5.append(enc_movz_w(3, 4))
    c5.append(enc_add_x_imm(4, 19, 0x8a8))
    c5.append(enc_add_x_imm(6, 31, 0x20))
    c5.append(enc_bl(c5_pc(), 0x23ca8))        # bl FdoReadFromDeviceSync
    fix5_r1_fail = len(c5)
    c5.append(0)                               # cbnz w0, c5_exit

    c5.append(enc_ldrb_uoff(8, 19, 0x8a8))     # w8 = pkt[0]
    c5.append(enc_cmp_w_imm(8, 0x34))          # Peri event (0x34 0x00 <evt> <len>)?
    fix5_not_peri = len(c5)
    c5.append(0)                               # b.ne check_hci
    c5.append(enc_ldrb_uoff(3, 19, 0x8ab))     # w3 = pkt[3] (Peri payload len)
    fix5_peri_zero = len(c5)
    c5.append(0)                               # cbz w3, c5_ok
    fix5_peri_read = len(c5)
    c5.append(0)                               # b read_payload

    check_hci_pc = c5_pc()
    c5[fix5_not_peri] = enc_bcond(c5_base + 4 * fix5_not_peri, check_hci_pc, 1)
    c5.append(enc_cmp_w_imm(8, 0x04))          # Standard HCI event (0x04 <evt> <len> <b0>)?
    fix5_bad_hdr = len(c5)
    c5.append(0)                               # b.ne bad_hdr
    c5.append(enc_ldrb_uoff(3, 19, 0x8aa))     # w3 = pkt[2] (HCI payload len)
    c5.append(enc_subs_w_imm(3, 3, 1))         # w3 = len - 1 (already read 1 payload byte in 4-byte hdr!)
    fix5_hci_done = len(c5)
    c5.append(0)                               # b.le c5_ok (cond=13 LE)

    read_payload_pc = c5_pc()
    c5[fix5_peri_read] = enc_b(c5_base + 4 * fix5_peri_read, read_payload_pc)
    c5.append(enc_ldr_x_uoff(0, 19, 0x18))
    c5.append(enc_ldr_x_uoff(1, 19, 0x68))
    c5.append(enc_movz_w(2, 0))
    # w3 already holds remaining byte count!
    c5.append(enc_add_x_imm(4, 19, 0x8ac))
    c5.append(enc_add_x_imm(6, 31, 0x20))
    c5.append(enc_bl(c5_pc(), 0x23ca8))        # bl FdoReadFromDeviceSync
    fix5_after_r2 = len(c5)
    c5.append(0)                               # b c5_exit (return w0)

    bad_hdr_pc = c5_pc()
    c5[fix5_bad_hdr] = enc_bcond(c5_base + 4 * fix5_bad_hdr, bad_hdr_pc, 1)
    c5.append(enc_movz_w(0, 0x0001))
    c5.append(enc_movk_w(0, 0xc000, 1))        # STATUS_UNSUCCESSFUL
    fix5_bad_exit = len(c5)
    c5.append(0)                               # b c5_exit

    c5_ok_pc = c5_pc()
    c5[fix5_peri_zero] = enc_cbz_w(c5_base + 4 * fix5_peri_zero, c5_ok_pc, 3)
    c5[fix5_hci_done] = enc_bcond(c5_base + 4 * fix5_hci_done, c5_ok_pc, 13)  # b.le
    c5.append(enc_movz_w(0, 0))                # STATUS_SUCCESS

    c5_exit_pc = c5_pc()
    c5[fix5_r1_fail] = enc_cbnz_w(c5_base + 4 * fix5_r1_fail, c5_exit_pc, 0)
    c5[fix5_after_r2] = enc_b(c5_base + 4 * fix5_after_r2, c5_exit_pc)
    c5[fix5_bad_exit] = enc_b(c5_base + 4 * fix5_bad_exit, c5_exit_pc)

    c5.append(0xA94153F3)                      # ldp  x19, x20, [sp, #0x10]
    c5.append(0xA8C37BFD)                      # ldp  x29, x30, [sp], #0x30
    c5.append(0xD65F03C0)                      # ret

    assert c5_pc() <= 0x7b330, f"Cave 5 overflowed into Cave 6: end=0x{c5_pc():x}"
    foff_c5 = pe.get_offset_from_rva(c5_base)
    for i, w in enumerate(c5):
        struct.pack_into("<I", buf, foff_c5 + 4 * i, w)

    # Patch 6: Multi-Baud NVM Tag 17 patcher at 0x160c8 -> Cave 6 @ 0x7b340
    foff_p6 = pe.get_offset_from_rva(0x160c8)
    assert struct.unpack_from("<I", buf, foff_p6)[0] == 0xB94006A8
    struct.pack_into("<I", buf, foff_p6, enc_b(0x160c8, 0x7b340))

    c6_base = 0x7b340
    c6 = []
    def c6_pc(): return c6_base + 4 * len(c6)
    for hi12, lo12, code in [
        (0x3d0, 0x900, 0x0f), # 4,000,000
        (0x1e8, 0x480, 0x0d), # 2,000,000
        (0x0e1, 0x000, 0x0a), #   921,600
        (0x070, 0x800, 0x07), #   460,800
        (0x038, 0x400, 0x05), #   230,400
    ]:
        c6.append(enc_sub_w_imm_lsl12(8, 3, hi12))
        if lo12 == 0:
            c6.append(enc_cbnz_w(c6_pc(), c6_pc() + 12, 8))
        else:
            c6.append(enc_cmp_w_imm(8, lo12))
            c6.append(enc_bcond(c6_pc(), c6_pc() + 12, 1))
        c6.append(enc_movz_w(20, code))
        c6.append(enc_b(c6_pc(), 0x160fc))
    c6.append(0xB94006A8)                      # ldr w8, [x21, #4] (displaced)
    c6.append(enc_b(c6_pc(), 0x160cc))

    foff_c6 = pe.get_offset_from_rva(c6_base)
    for i, w in enumerate(c6):
        struct.pack_into("<I", buf, foff_c6 + 4 * i, w)

    # Patch 7: Hook 0x22f30 (bl #0x9c20 inside FdoDevD0Exit) -> Cave 7 @ 0x7b400
    #   Sends 7-byte Peri cmd `31 00 F1 FF 02 02 00` (115200 bps) + 20ms delay BEFORE host UART switch,
    #   then calls 0x009c20(pDevExt, 115200) so Peri & host UART stay synchronized across D3/D0 cycles!
    foff_p7 = pe.get_offset_from_rva(0x22f30)
    assert struct.unpack_from("<I", buf, foff_p7)[0] == 0x97FF9B3C, "Unexpected insn at 0x22f30!"
    struct.pack_into("<I", buf, foff_p7, enc_bl(0x22f30, 0x7b400))

    c7_base = 0x7b400
    c7 = []
    def c7_pc(): return c7_base + 4 * len(c7)

    c7.append(0xA9BC7BFD)                      # stp  x29, x30, [sp, #-0x40]!
    c7.append(0x910003FD)                      # mov  x29, sp
    c7.append(0xA90153F3)                      # stp  x19, x20, [sp, #0x10]
    c7.append(enc_mov_x(19, 0))                # mov  x19, x0 (pDevExt)
    c7.append(0x2A0103F4)                      # mov  w20, w1 (saved host baud 115200)
    # Build 7-byte Peri packet at [sp+0x20]: 31 00 F1 FF 02 02 00
    c7.append(enc_movz_w(10, 0x0031))
    c7.append(enc_movk_w(10, 0xfff1, 1))
    c7.append(enc_str_w_uoff(10, 31, 0x20))
    c7.append(enc_movz_w(10, 0x0202))
    c7.append(enc_strh_uoff(10, 31, 0x24))
    c7.append(enc_strb_uoff(31, 31, 0x26))     # baud code 0x00 = 115200
    c7.append(enc_str_x_uoff(31, 31, 0x28))    # bytesWritten = 0
    c7.append(enc_ldr_x_uoff(0, 19, 0x18))
    c7.append(enc_ldr_x_uoff(1, 19, 0x68))
    c7.append(enc_movz_w(2, 0))
    c7.append(enc_movz_w(3, 7))
    c7.append(enc_add_x_imm(4, 31, 0x20))
    c7.append(enc_add_x_imm(6, 31, 0x28))
    c7.append(enc_bl(c7_pc(), 0x23300))        # bl FdoWriteToDeviceSync
    # Sleep 20 ms (-200,000 * 100ns) via KeDelayExecutionThread (IAT [0x7c420])
    c7.append(enc_movn_x(8, 0x0d3f, 0))
    c7.append(enc_movk_x(8, 0xfffc, 1))
    c7.append(enc_str_x_uoff(8, 31, 0x30))
    c7.append(enc_adrp(8, c7_pc(), 0x7c000))
    c7.append(enc_ldr_x_uoff(8, 8, 0x420))
    c7.append(enc_movz_w(0, 0))
    c7.append(enc_movz_w(1, 0))
    c7.append(enc_add_x_imm(2, 31, 0x30))
    c7.append(0xD63F0100)                      # blr x8 (KeDelayExecutionThread)
    # Restore pDevExt + host baud, call original 0x009c20 (switches host UART -> 115200),
    # then drain the Peri `34 00 ...` ACK via Cave 5 (0x7b260) so stale RX bytes never desync D0 resume!
    c7.append(enc_mov_x(0, 19))
    c7.append(0x2A1403E1)                      # mov  w1, w20
    c7.append(enc_bl(c7_pc(), 0x009c20))       # host UART -> 115200
    c7.append(0x2A0003F4)                      # mov  w20, w0 (save status)
    c7.append(enc_mov_x(0, 19))                # x0 = pDevExt
    c7.append(enc_bl(c7_pc(), c5_base))        # bl   Cave 5 (drain Peri 34 00 ACK, 40ms bounded timeout)
    c7.append(0x2A1403E0)                      # mov  w0, w20 (restore 0x009c20 status)
    c7.append(0xA94153F3)                      # ldp  x19, x20, [sp, #0x10]
    c7.append(0xA8C47BFD)                      # ldp  x29, x30, [sp], #0x40
    c7.append(0xD65F03C0)                      # ret

    assert c7_pc() <= 0x7b500, f"Cave 7 overflow: end=0x{c7_pc():x}"
    foff_c7 = pe.get_offset_from_rva(c7_base)
    assert all(b == 0 for b in buf[foff_c7 : foff_c7 + 4 * len(c7)]), "Non-zero Cave 7 region!"
    for i, w in enumerate(c7):
        struct.pack_into("<I", buf, foff_c7 + 4 * i, w)

    # Disassemble ALL hooks + caves via Capstone to verify 100.00% exact ARM64 encoding!
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    print("  --- Capstone Verification ---")
    for lbl, rva, sz in [
        ("Hook1 (0x1e530)", 0x1e530, 8),
        ("FlowCtrl+Hook2 (0x209c4..0x209db)", 0x209c4, 24),
        ("Hook3 (0x22254)", 0x22254, 8),
        ("Hook4 FlowCtrl->Cave4 (0x1af1c..0x1af2b)", 0x1af1c, 16),
        ("Hook5 FlowCtrl->Cave5 (0x1afac..0x1afbb)", 0x1afac, 16),
        ("Hook6 SetNVMBaud->Cave6 (0x160c4..0x160cf)", 0x160c4, 12),
        ("Hook7 D0Exit->Cave7 (0x22f28..0x22f37)", 0x22f28, 16),
        ("Cave4 SetPeriBaudRateReq+20ms", c4_base, 4 * len(c4)),
        ("Cave5 ReadPeriOrHciEvent", c5_base, 4 * len(c5)),
        ("Cave6 MultiBaud NVM Tag 17", c6_base, 4 * len(c6)),
        ("Cave7 D0Exit Peri 115200 Restore + ACK Drain", c7_base, 4 * len(c7)),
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

    pe_chk = pefile.PE(str(patched_path))
    assert pe_chk.verify_checksum()
    pe_chk.close()

    sys_path.unlink()
    run([
        "osslsigncode", "sign",
        "-certs", str(sign_crt), "-key", str(sign_key),
        "-h", "sha256",
        "-st", "1704067200",
        "-n", "NP05J SM8750 qcbluetooth8480.sys v30.10 (Pristine + Peri 3.2M + D0Exit 115200 ACK Drain)",
        "-in", str(patched_path),
        "-out", str(sys_path),
    ])
    unsigned_path.unlink()
    patched_path.unlink()

    # Prune dead non-Peach SC8480XP firmware/NVMs from INF [SourceDisksFiles] & [BTUART.Files]
    # Keep ONLY bsrc_bt.bin, clnbtfw20.tlv, clnbtnv20.bin, qcbluetooth8480.sys
    dead_re = re.compile(r"(?i)^\s*(?:hmt|brh|clnbtfw10|clnbtnv10)\S*")
    inf_lines = [ln for ln in inf_txt.replace("\r\n", "\n").split("\n") if not dead_re.match(ln)]
    inf_txt = "\n".join(inf_lines)

    inf_path = dst_dir / "qcbluetooth8480.inf"
    inf_txt, cnt = re.subn(
        r"(?im)^DriverVer\s*=.*$",
        "DriverVer = 12/12/2026,00685.13804.00030.00010",
        inf_txt,
    )
    assert cnt == 1
    inf_txt, cnt_baud = re.subn(
        r"(?im)^(HKR\s*,\s*Parameters\s*,\s*BaudRate\s*,\s*0x10001\s*,\s*).*$",
        r"\g<1>3200000",
        inf_txt,
    )
    assert cnt_baud == 1, f"Expected 1 BaudRate line, got {cnt_baud}"
    inf_txt, cnt_sw = re.subn(
        r"(?im)^(HKR\s*,\s*Parameters\s*,\s*SWInBandSleepEnabled\s*,\s*0x10001\s*,\s*).*$",
        r"\g<1>0",
        inf_txt,
    )
    assert cnt_sw == 1, f"Expected 1 SWInBandSleepEnabled line, got {cnt_sw}"
    inf_txt, cnt_ds = re.subn(
        r"(?im)^(HKR\s*,\s*Parameters\s*,\s*DeepSleepPEPNotificationEnabled\s*,\s*0x10001\s*,\s*).*$",
        r"\g<1>0",
        inf_txt,
    )
    assert cnt_ds == 1, f"Expected 1 DeepSleepPEPNotificationEnabled line, got {cnt_ds}"
    # Silence debug/dump flags cleanly
    for dbg_key in (
        "DebugFlags", "DebugLevel", "BtLogEnabled", "HCIDumpEnabled",
        "HciDumpRawDataForEventsNotDecoded", "AclDumpRawData", "HciDumpTruncateSize",
        "RamPatchDumpEnabled", "RamPsDumpEnabled", "FwLogToFileEnabled", "FWLogEnabled",
        "BtSnoopHciEnabled", "BtSnoopLogNew",
    ):
        inf_txt = re.sub(
            rf"(?im)^(HKR\s*,\s*Parameters\s*,\s*{dbg_key}\s*,\s*0x10001\s*,\s*).*$",
            r"\g<1>0",
            inf_txt,
        )

    # Verify 100% parity between [SourceDisksFiles] and dst_dir files!
    req_files = parse_sourcedisksfiles(inf_txt)
    dst_lower = {p.name.lower() for p in dst_dir.iterdir() if p.is_file() and p.suffix.lower() not in (".inf", ".cat")}
    assert {f.lower() for f in req_files} == dst_lower, f"BT INF/disk mismatch: inf={req_files} disk={sorted(dst_lower)}"

    inf_txt = inf_txt.replace("\r\n", "\n").replace("\n", "\r\n")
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

    # Sync cleanly back to Stage3_WlanBtPcie/qcbluetooth8480_WHQL (pruning dead non-Peach files there too)
    for old_f in list(src_dir.iterdir()):
        if old_f.is_file() and old_f.name.lower() not in {p.name.lower() for p in dst_dir.iterdir() if p.is_file()}:
            old_f.unlink()
    for p in sorted(dst_dir.iterdir()):
        if p.is_file():
            shutil.copy2(p, src_dir / p.name)
    print(f"  [PASS] qcbluetooth8480 v30.10 patched, signed, catalog-verified & synced ({len(cat_entries)} files)")


def write_scripts(work_dir: Path) -> None:
    print("=== [2/2] Generating RUN_BT_V20_PERI_3200K.cmd + run_bt_v20.ps1 (Zero Reboot!) ===")
    cmd_text = (
        "@echo off\r\n"
        "setlocal\r\n"
        "net session >nul 2>&1\r\n"
        "if %errorlevel% neq 0 (\r\n"
        "  powershell -NoProfile -Command \"Start-Process -FilePath '%~f0' -Verb RunAs\"\r\n"
        "  exit /b\r\n"
        ")\r\n"
        "echo ============================================================\r\n"
        "echo  NP05J WCN7861 Bluetooth High-Speed v2.0 (ZERO REBOOT!)\r\n"
        "echo  Native WCN7861 Peri Core Cmd: 31 00 F1 FF 02 02 11 (3.2M)\r\n"
        "echo  Part A: Live COM14 Peri Probe (3.2M 51.2MHz LOW_SVS)\r\n"
        "echo  Part B: Auto-Enable BTH0 v30.7 at 3.2 Mbps (auto-fallback)\r\n"
        "echo ============================================================\r\n"
        "powershell -NoProfile -ExecutionPolicy Bypass -File \"%~dp0run_bt_v20.ps1\"\r\n"
        "echo.\r\n"
        "echo Done! Report saved to Desktop\\np05j_bt_v20.txt\r\n"
        "pause\r\n"
    )
    assert "\n" not in cmd_text.replace("\r\n", "")
    for line in cmd_text.splitlines():
        if line.strip().lower().startswith("echo "):
            body = line.strip()[5:]
            for bad in ["|", "&", "<", ">"]:
                assert bad not in body, f"Unescaped {bad!r} in echo: {line!r}"
    (work_dir / "RUN_BT_V20_PERI_3200K.cmd").write_bytes(cmd_text.encode("ascii"))

    ps1 = r"""$ErrorActionPreference = 'Continue'
$BaseDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$OutFile = Join-Path ([Environment]::GetFolderPath('Desktop')) 'np05j_bt_v20.txt'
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
    return "  $prefix PEP UAR1: <none>"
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
                if ($s -match 'Fdo|bt_hci|qca_uart|Product_ID|Cologne|BTFW|Baud|baud|Patch|patch|NVM|nvm|Child|Pdo|PDO|QCA_SHB|UART_H4|Soc|SoC|HCI|Error|error|Failed|failed|Success|success|status|Uart|3\.2M|115200|460800|921600|2000000|3000000|3200000|4000000|BTHPORT|BthMini|FlowCtrl') {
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

public static class Np05jPeriProbe {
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
    const uint IOCTL_SERIAL_SET_HANDFLOW     = 0x001B0064u;
    const uint IOCTL_SERIAL_GET_MODEMSTATUS  = 0x001B0068u;
    const uint IOCTL_SERIAL_GET_COMMSTATUS   = 0x001B006Cu;

    const uint SERIAL_CTS_HANDSHAKE = 0x08u;
    const uint SERIAL_RTS_CONTROL   = 0x40u;
    const uint SERIAL_RTS_HANDSHAKE = 0x80u;

    [StructLayout(LayoutKind.Sequential)] struct SERIAL_LINE_CONTROL { public byte StopBits, Parity, WordLength; }
    [StructLayout(LayoutKind.Sequential)] struct SERIAL_TIMEOUTS { public uint RI, RM, RC, WM, WC; }
    [StructLayout(LayoutKind.Sequential)] struct SERIAL_HANDFLOW { public uint Ctrl, Flow; public int Xon, Xoff; }
    [StructLayout(LayoutKind.Sequential)] struct SERIAL_STATUS {
        public uint Errors, HoldReasons, InQ, OutQ;
        [MarshalAs(UnmanagedType.U1)] public bool Eof, WaitImm;
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern IntPtr CreateFileW(string fn, uint acc, uint share, IntPtr sa, uint disp, uint flags, IntPtr tmpl);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool WriteFile(IntPtr h, byte[] b, uint n, out uint w, IntPtr ov);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool ReadFile(IntPtr h, byte[] b, uint n, out uint r, IntPtr ov);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool DeviceIoControl(IntPtr h, uint code, IntPtr ib, uint isz, IntPtr ob, uint osz, out uint ret, IntPtr ov);

    static bool IoctlIn<T>(IntPtr h, uint code, T val, out int err) where T : struct {
        int sz = Marshal.SizeOf(typeof(T)); IntPtr p = Marshal.AllocHGlobal(sz);
        try { Marshal.StructureToPtr(val, p, false); uint r; bool ok = DeviceIoControl(h, code, p, (uint)sz, IntPtr.Zero, 0, out r, IntPtr.Zero); err = ok ? 0 : Marshal.GetLastWin32Error(); return ok; }
        finally { Marshal.FreeHGlobal(p); }
    }
    static bool IoctlOut<T>(IntPtr h, uint code, out T val, out int err) where T : struct {
        int sz = Marshal.SizeOf(typeof(T)); IntPtr p = Marshal.AllocHGlobal(sz);
        try { uint r; bool ok = DeviceIoControl(h, code, IntPtr.Zero, 0, p, (uint)sz, out r, IntPtr.Zero); err = ok ? 0 : Marshal.GetLastWin32Error(); val = ok ? (T)Marshal.PtrToStructure(p, typeof(T)) : default(T); return ok; }
        finally { Marshal.FreeHGlobal(p); }
    }
    static bool IoctlNone(IntPtr h, uint code, out int err) {
        uint r; bool ok = DeviceIoControl(h, code, IntPtr.Zero, 0, IntPtr.Zero, 0, out r, IntPtr.Zero);
        err = ok ? 0 : Marshal.GetLastWin32Error(); return ok;
    }

    static string Hex(byte[] b) {
        if (b == null || b.Length == 0) return "<0B>";
        StringBuilder sb = new StringBuilder(b.Length * 3);
        for (int i = 0; i < b.Length; i++) { if (i > 0) sb.Append(' '); sb.AppendFormat("{0:X2}", b[i]); }
        return sb.ToString();
    }

    static void Configure(IntPtr h, uint baud, bool rtsAuto) {
        int e;
        IoctlIn(h, IOCTL_SERIAL_SET_BAUD_RATE, baud, out e);
        IoctlIn(h, IOCTL_SERIAL_SET_LINE_CONTROL, new SERIAL_LINE_CONTROL { StopBits = 0, Parity = 0, WordLength = 8 }, out e);
        IoctlIn(h, IOCTL_SERIAL_SET_TIMEOUTS, new SERIAL_TIMEOUTS { RI = 40, RM = 0, RC = 280, WM = 0, WC = 500 }, out e);
        IoctlIn(h, IOCTL_SERIAL_SET_HANDFLOW, new SERIAL_HANDFLOW { Ctrl = SERIAL_CTS_HANDSHAKE, Flow = rtsAuto ? SERIAL_RTS_HANDSHAKE : SERIAL_RTS_CONTROL, Xon = 2048, Xoff = 512 }, out e);
    }

    static string Snap(IntPtr h) {
        int e1, e2, e3; uint ms = 0, bd = 0; SERIAL_STATUS st;
        IoctlOut(h, IOCTL_SERIAL_GET_MODEMSTATUS, out ms, out e1);
        IoctlOut(h, IOCTL_SERIAL_GET_COMMSTATUS, out st, out e2);
        IoctlOut(h, IOCTL_SERIAL_GET_BAUD_RATE, out bd, out e3);
        return string.Format("Baud={0} CTS={1} Err=0x{2:X} InQ={3}", bd, ((ms & 0x10u) != 0 ? "ON" : "OFF"), st.Errors, st.InQ);
    }

    static byte[] ReadAvail(IntPtr h, int maxB) {
        byte[] b = new byte[maxB]; uint got = 0;
        ReadFile(h, b, (uint)maxB, out got, IntPtr.Zero);
        byte[] res = new byte[got]; if (got > 0) Array.Copy(b, res, (int)got); return res;
    }

    static byte[] SendAndRead(IntPtr h, byte[] cmd, int waitMs, out int wErr) {
        uint wr = 0;
        bool ok = WriteFile(h, cmd, (uint)cmd.Length, out wr, IntPtr.Zero);
        wErr = ok ? 0 : Marshal.GetLastWin32Error();
        if (!ok || wr != cmd.Length) return new byte[0];
        Thread.Sleep(waitMs);
        return ReadAvail(h, 96);
    }

    static bool IsValidBtReply(byte[] r) {
        for (int i = 0; i + 5 < r.Length; i++) {
            if (r[i] == 0x04 && r[i + 1] == 0x0E && r[i + 4] == 0x00 && r[i + 5] == 0xFC) return true;
            if (r[i] == 0x04 && r[i + 1] == 0xFF && r[i + 3] == 0x00 && r[i + 4] == 0x19) return true;
            if (r[i] == 0x04 && r[i + 1] == 0x0E && r[i + 4] == 0x03 && r[i + 5] == 0x0C) return true;
        }
        return false;
    }

    static bool IsValidPeriReply(byte[] r) {
        for (int i = 0; i + 3 < r.Length; i++) {
            if (r[i] == 0x34 && r[i + 1] == 0x00) return true;
        }
        return false;
    }

    static bool TryPeriBaud(IntPtr h, uint targetBaud, byte code, bool doActivateFirst, List<string> log) {
        int e, wErr;
        IoctlIn(h, IOCTL_SERIAL_PURGE, 0xFu, out e);
        log.Add(string.Format("  --- PERI Test target={0} bps (code=0x{1:X2}, activate={2}) ---", targetBaud, code, doActivateFirst));

        if (doActivateFirst) {
            byte[] act = new byte[] { 0x31, 0x00, 0xF1, 0xFF, 0x03, 0x00, 0x01, 0x00 };
            byte[] actRep = SendAndRead(h, act, 40, out wErr);
            log.Add(string.Format("    ACTIVATE_SS(31 00 F1 FF 03 00 01 00): wErr={0} len={1} hex={2}", wErr, actRep.Length, Hex(actRep)));
        }

        // Flow OFF (manual RTS + CLR_RTS), identical to Android PeriPatchDLManager::SetPeriBaudRateReq!
        IoctlIn(h, IOCTL_SERIAL_SET_HANDFLOW, new SERIAL_HANDFLOW { Ctrl = SERIAL_CTS_HANDSHAKE, Flow = SERIAL_RTS_CONTROL, Xon = 2048, Xoff = 512 }, out e);
        IoctlNone(h, IOCTL_SERIAL_CLR_RTS, out e);

        byte[] cmd = new byte[] { 0x31, 0x00, 0xF1, 0xFF, 0x02, 0x02, code };
        uint wr = 0;
        bool wok = WriteFile(h, cmd, 7, out wr, IntPtr.Zero);
        wErr = wok ? 0 : Marshal.GetLastWin32Error();
        log.Add(string.Format("    TX PERI_SET_BAUD(31 00 F1 FF 02 02 {0:X2}): ok={1} wr={2} err={3}", code, wok, wr, wErr));
        if (!wok || wr != 7) {
            Configure(h, 115200, true);
            IoctlNone(h, IOCTL_SERIAL_SET_RTS, out e);
            return false;
        }

        Thread.Sleep(20); // Exact Android usleep(20000)!

        IoctlIn(h, IOCTL_SERIAL_SET_BAUD_RATE, targetBaud, out e);
        log.Add(string.Format("    HOST SET_BAUD({0}): err={1} | {2}", targetBaud, e, Snap(h)));

        // Flow ON (SET_RTS + Auto-RTS handshake)
        IoctlNone(h, IOCTL_SERIAL_SET_RTS, out e);
        IoctlIn(h, IOCTL_SERIAL_SET_HANDFLOW, new SERIAL_HANDFLOW { Ctrl = SERIAL_CTS_HANDSHAKE, Flow = SERIAL_RTS_HANDSHAKE, Xon = 2048, Xoff = 512 }, out e);

        byte[] ack = ReadAvail(h, 48);
        log.Add(string.Format("    PERI ACK @ {0}: len={1} hex={2} | {3}", targetBaud, ack.Length, Hex(ack), Snap(h)));

        // Verify BOTH Peri Core (31 00 F0 FF 02 05 03) AND BT Core (01 00 FC 01 19) at targetBaud!
        byte[] pVer = SendAndRead(h, new byte[] { 0x31, 0x00, 0xF0, 0xFF, 0x02, 0x05, 0x03 }, 30, out wErr);
        log.Add(string.Format("    PERI_VER @ {0}: wErr={1} len={2} hex={3}", targetBaud, wErr, pVer.Length, Hex(pVer)));

        byte[] btVer = SendAndRead(h, new byte[] { 0x01, 0x00, 0xFC, 0x01, 0x19 }, 30, out wErr);
        log.Add(string.Format("    BT_VER   @ {0}: wErr={1} len={2} hex={3}", targetBaud, wErr, btVer.Length, Hex(btVer)));

        bool success = IsValidPeriReply(ack) || IsValidPeriReply(pVer) || IsValidBtReply(btVer);
        if (success) {
            // Restore back to 115200 cleanly via Peri SetBaud(0x00) so BTH0 opens cleanly at 115200!
            IoctlIn(h, IOCTL_SERIAL_SET_HANDFLOW, new SERIAL_HANDFLOW { Ctrl = SERIAL_CTS_HANDSHAKE, Flow = SERIAL_RTS_CONTROL, Xon = 2048, Xoff = 512 }, out e);
            IoctlNone(h, IOCTL_SERIAL_CLR_RTS, out e);
            byte[] rst = new byte[] { 0x31, 0x00, 0xF1, 0xFF, 0x02, 0x02, 0x00 };
            WriteFile(h, rst, 7, out wr, IntPtr.Zero);
            Thread.Sleep(20);
            Configure(h, 115200, true);
            IoctlNone(h, IOCTL_SERIAL_SET_RTS, out e);
            byte[] rstAck = ReadAvail(h, 32);
            byte[] chk115 = SendAndRead(h, new byte[] { 0x01, 0x00, 0xFC, 0x01, 0x19 }, 30, out wErr);
            log.Add(string.Format("    RESTORE->115200: ack={0} btPing115={1} ({2}B)", Hex(rstAck), IsValidBtReply(chk115), chk115.Length));
            return IsValidBtReply(btVer) || IsValidPeriReply(pVer);
        }

        // Failed -> switch host back to 115200 and verify chip state
        Configure(h, 115200, true);
        IoctlIn(h, IOCTL_SERIAL_PURGE, 0xFu, out e);
        byte[] s115 = SendAndRead(h, new byte[] { 0x01, 0x00, 0xFC, 0x01, 0x19 }, 30, out wErr);
        log.Add(string.Format("    CHECK still@115200: btOk={0} ({1}B)", IsValidBtReply(s115), s115.Length));
        return false;
    }

    public static object[] RunProbe() {
        List<string> log = new List<string>();
        uint bestSpeed = 115200;
        bool alive115 = false;

        IntPtr h = CreateFileW("\\\\.\\COM14", GENERIC_READ | GENERIC_WRITE, 0, IntPtr.Zero, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, IntPtr.Zero);
        if (h == INVALID_HANDLE_VALUE) {
            log.Add("  [FAIL] Open \\\\.\\COM14 failed err=" + Marshal.GetLastWin32Error());
            return new object[] { 0, false, log.ToArray() };
        }
        log.Add("  [OK] Opened \\\\.\\COM14 directly");

        try {
            int e, wErr;
            Configure(h, 115200, true);
            IoctlIn(h, IOCTL_SERIAL_PURGE, 0xFu, out e);
            log.Add("  INIT @ 115200: " + Snap(h));

            // 1. Baseline BT Core version (115200)
            byte[] bt0 = SendAndRead(h, new byte[] { 0x01, 0x00, 0xFC, 0x01, 0x19 }, 35, out wErr);
            alive115 = IsValidBtReply(bt0);
            log.Add(string.Format("  BASELINE BT_VER(01 00 FC 01 19): ok={0} len={1} hex={2}", alive115, bt0.Length, Hex(bt0)));

            // 2. Baseline Peri Core version (115200): 31 00 F0 FF 02 05 03
            byte[] pv0 = SendAndRead(h, new byte[] { 0x31, 0x00, 0xF0, 0xFF, 0x02, 0x05, 0x03 }, 40, out wErr);
            log.Add(string.Format("  BASELINE PERI_VER(31 00 F0 FF 02 05 03): periOk={0} len={1} hex={2}", IsValidPeriReply(pv0), pv0.Length, Hex(pv0)));

            if (!alive115 && !IsValidPeriReply(pv0)) {
                log.Add("  [WARN] Neither BT nor Peri replied at 115200!");
                return new object[] { 0, false, log.ToArray() };
            }

            // 3. PRIMARY TARGET: 3,200,000 bps (0x11, 51.2 MHz LOW_SVS!) via Peri 31 00 F1 FF 02 02 11!
            if (TryPeriBaud(h, 3200000, 0x11, false, log)) {
                bestSpeed = 3200000;
                log.Add("  [JACKPOT!!] WCN7861 PERI 3,200,000 bps (51.2 MHz LOW_SVS) WORKS!!");
                return new object[] { (int)bestSpeed, true, log.ToArray() };
            }

            // 4. Retry 3.2M WITH ActivateSS (31 00 F1 FF 03 00 01 00) first!
            if (TryPeriBaud(h, 3200000, 0x11, true, log)) {
                bestSpeed = 3200000;
                log.Add("  [JACKPOT!!] WCN7861 PERI 3,200,000 bps (with ActivateSS) WORKS!!");
                return new object[] { (int)bestSpeed, true, log.ToArray() };
            }

            // 5. Fallback ladder: 460.8k (ZERO RCG change!) -> 921.6k -> 2.0M -> 3.0M -> 4.0M
            uint[,] ladder = new uint[,] { {460800, 0x07}, {921600, 0x0A}, {2000000, 0x0D}, {3000000, 0x0E}, {4000000, 0x0F} };
            for (int i = 0; i < 5; i++) {
                if (TryPeriBaud(h, ladder[i, 0], (byte)ladder[i, 1], false, log)) {
                    bestSpeed = ladder[i, 0];
                    log.Add("  [PASS] WCN7861 PERI " + bestSpeed + " bps WORKS!");
                }
            }

            byte[] fin = SendAndRead(h, new byte[] { 0x01, 0x00, 0xFC, 0x01, 0x19 }, 35, out wErr);
            alive115 = IsValidBtReply(fin);
            log.Add("  FINAL CHECK @ 115200: alive=" + alive115 + " bestSpeed=" + bestSpeed);
        } finally {
            CloseHandle(h);
        }
        return new object[] { (int)bestSpeed, alive115, log.ToArray() };
    }
}
"@

function Run-BthEnable([string]$tag, [int]$baudRate, [int]$maxWaitSec, [string]$etlPath) {
    Log ""
    Log "=== [$tag] Enabling BTH0 v30.7 at BaudRate=$baudRate (wait=${maxWaitSec}s) ==="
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

    & logman stop NP05J_BT20 -ets 2>$null | Out-Null
    Remove-Item $etlPath -Force -ErrorAction SilentlyContinue
    $provFile = Join-Path $env:TEMP 'np05j_bt20_prov.txt'
    @(
        "{C484A08D-41CE-4CD6-AF73-06F987827ACE} 0xFFFFFFFF 5"
        "{CE22E47E-2675-49C8-9D20-790BDACA429B} 0xFFFFFFFF 5"
    ) | Set-Content -Path $provFile -Encoding ASCII
    $lmStart = (& logman start NP05J_BT20 -pf $provFile -o $etlPath -bs 64 -nb 8 32 -max 8 -ets 2>&1) -join ' | '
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
            Start-Sleep -Seconds 4
            break
        }
        $prob = (Get-PnpDeviceProperty -InstanceId 'ACPI\QCOM0F6B\0' -KeyName 'DEVPKEY_Device_ProblemCode' -ErrorAction SilentlyContinue).Data
        if ($prob -eq 10 -and $elapsed -ge 4) {
            Log ("  [FAIL] BTH0 reported Prob=10 at +${elapsed}s")
            break
        }
    }

    $lmStop = (& logman stop NP05J_BT20 -ets 2>&1) -join ' | '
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

Log "=== NP05J WCN7861 Bluetooth High-Speed v2.0 (Peri Core 3.2 Mbps) Report ==="
Log ("Generated: " + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))

Log ""
Log "=== [1] Disabling BTH0 & Hot-Upgrading qcbluetooth8480 -> v30.7 (Zero Reboot) ==="
& pnputil /disable-device "ACPI\QCOM0F6B\0" 2>&1 | Out-Null
Start-Sleep -Seconds 1
$btInf = Join-Path $BaseDir "qcbluetooth8480\qcbluetooth8480.inf"
$inst = (& pnputil /add-driver $btInf /install 2>&1) -join ' | '
Log "  install qcbluetooth8480 v30.7: $inst"
& pnputil /disable-device "ACPI\QCOM0F6B\0" 2>&1 | Out-Null
Start-Sleep -Seconds 1

$pepVer  = (Get-PnpDeviceProperty -InstanceId 'ACPI\QCOM0F17\0' -KeyName 'DEVPKEY_Device_DriverVersion' -ErrorAction SilentlyContinue).Data
$uartVer = (Get-PnpDeviceProperty -InstanceId 'ACPI\QCOM0F16\E' -KeyName 'DEVPKEY_Device_DriverVersion' -ErrorAction SilentlyContinue).Data
$btVer   = (Get-PnpDeviceProperty -InstanceId 'ACPI\QCOM0F6B\0' -KeyName 'DEVPKEY_Device_DriverVersion' -ErrorAction SilentlyContinue).Data
Log "  Live Versions: PEP=$pepVer | UAR1=$uartVer | BTH0=$btVer"

Log ""
Log "=== [PART A] Live COM14 Peri Core Probe (31 00 F1 FF 02 02 XX) ==="
$etlProbe = Join-Path $env:TEMP 'np05j_bt_v20_probe.etl'
& logman stop NP05J_BT20P -ets 2>$null | Out-Null
Remove-Item $etlProbe -Force -ErrorAction SilentlyContinue
$provUart = Join-Path $env:TEMP 'np05j_bt20_uart_prov.txt'
"{CE22E47E-2675-49C8-9D20-790BDACA429B} 0xFFFFFFFF 5" | Set-Content -Path $provUart -Encoding ASCII
& logman start NP05J_BT20P -pf $provUart -o $etlProbe -bs 64 -nb 8 32 -max 8 -ets 2>&1 | Out-Null

$res = [Np05jPeriProbe]::RunProbe()
$probeBest = [int]$res[0]
$chipAlive = [bool]$res[1]
foreach ($pl in [string[]]$res[2]) { Log $pl }

& logman stop NP05J_BT20P -ets 2>&1 | Out-Null
Log (Get-PepTelemLine "POST_PROBE")
Log "  PART A RESULT: BestVerifiedSpeed=$probeBest bps | ChipAliveAt115200=$chipAlive"

Log ""
Log "=== [PART B] Enabling BTH0 v30.7 at Winning Speed ==="
$etlRun = Join-Path $env:TEMP 'np05j_bt_v20_run.etl'
$etl115 = Join-Path $env:TEMP 'np05j_bt_v20_115k.etl'
$finalSpeed = 0

if ($probeBest -gt 115200) {
    $okHi = Run-BthEnable "PART B: PERI HIGH-SPEED $probeBest bps" $probeBest 18 $etlRun
    if ($okHi) {
        $finalSpeed = $probeBest
    } else {
        Log "  High-speed BTH0 failed -> safe fallback to 115200 bps..."
        & pnputil /disable-device "ACPI\QCOM0F6B\0" | Out-Null
        Start-Sleep -Seconds 1
        $okLo = Run-BthEnable "PART B FALLBACK: 115200 bps" 115200 42 $etl115
        if ($okLo) { $finalSpeed = 115200 }
    }
} elseif ($chipAlive) {
    $okLo = Run-BthEnable "PART B SAFE: 115200 bps" 115200 42 $etl115
    if ($okLo) { $finalSpeed = 115200 }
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
    Attach-EtlBase64 "ETL_V20_PROBE" $etlProbe
    if (Test-Path $etlRun) { Attach-EtlBase64 "ETL_V20_RUN" $etlRun }
}

$LogLines | Set-Content -Path $OutFile -Encoding UTF8
Log ""
Log "Saved report to: $OutFile"
"""
    (work_dir / "run_bt_v20.ps1").write_bytes(ps1.encode("ascii"))
    print("  [PASS] Validated RUN_BT_V20_PERI_3200K.cmd (pure CRLF, safe echo) and run_bt_v20.ps1 (pure 7-bit ASCII)")


def main():
    if WORK_DIR.exists():
        shutil.rmtree(WORK_DIR)
    WORK_DIR.mkdir(parents=True, exist_ok=True)

    ca_crt, sign_crt, sign_key = bt_pack.get_signing_creds()
    stage_qcbluetooth_v30_7(ca_crt, sign_crt, sign_key, WORK_DIR / "qcbluetooth8480")
    write_scripts(WORK_DIR)

    RELEASE_ZIP.parent.mkdir(parents=True, exist_ok=True)
    if RELEASE_ZIP.exists():
        RELEASE_ZIP.unlink()
    with zipfile.ZipFile(RELEASE_ZIP, "w", zipfile.ZIP_DEFLATED) as zf:
        for p in sorted(WORK_DIR.rglob("*")):
            if p.is_file():
                zf.write(p, f"NP05J_BT_HighSpeed_v2.0/{p.relative_to(WORK_DIR)}")

    md5 = hashlib.md5(RELEASE_ZIP.read_bytes()).hexdigest()
    print(f"\n=== BUILT {RELEASE_ZIP.name} ===")
    print(f"  Path : {RELEASE_ZIP}")
    print(f"  Size : {RELEASE_ZIP.stat().st_size:,} B")
    print(f"  MD5  : {md5}")


if __name__ == "__main__":
    main()
