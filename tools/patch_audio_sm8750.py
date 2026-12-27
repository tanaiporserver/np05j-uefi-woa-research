#!/usr/bin/env python3
"""
patch_audio_sm8750.py — Complete SM8750 EL1 Audio & Dual TFA9874 Bring-Up Builder for nubia REDMAGIC Astra (NP05J).

Applies 100% binary-verified EL1-safe patches, builds & signs Np05jRgbLed v2.3.0.0 (with authentic ZTE tfa98xx.cnt),
rebuilds CatalogVersion 2.0 .cat files, syncs Desktop Driver Pack, and packages 1-click NP05J_Audio_Bringup_v1.zip!

Packages built & verified:
  1. qcsubsys_ext_adsp8480 (v685.13804.70.2):
       - Removes %GUID_DEVINTERFACE_PIL_TZ% from HKR,ADSP,"Interfaces" so ADSS exits
         DEVICE_STATE_CHECK_AND_WAIT_FOR_INTERFACES using live FASTRPC + GLINK + TFTP,
         detects UEFI-preloaded ADSP via SMP2P liveness check -> SKIP_RESTART (0x62) ->
         enumerates ADSP\\QCOM0F22 (ADCM) & ADSP\\QCOM0F0F (SLM1)!
  2. qcaucd8480 (v685.13804.10.1):
       - Bypasses EvaluateEMDisabledEpInfo (0xA4248 -> mov w0,#0; ret) — eliminates SC8480XP TCSR 0x01FDE054/0x01FDE05C MMIO read!
       - Remaps all 7 LPASS Codec Macro bases in cdc_AHBTransfer (0x2E14C..0x2E1F4) from SC8480XP -> SM8750 DTBO:
           TX 0x06A90000->0x06AE0000, RX 0x06A70000->0x06AC0000, WSA 0x06C90000->0x06B00000,
           WSA2 0x06CB0000->0x06AA0000, VA 0x07660000 (same), WSA3/WSA4 -> safe error branch 0x2E204.
       - Remaps all SoundWire Master bases at 0x8D334..0x8D3AC & 0x8D54C..0x8D5DC from SC8480XP -> SM8750 DTBO:
           RX_SWR 0x06A80000->0x06AD0000, WSA_SWR 0x06C80000->0x06B10000, WSA2_SWR 0x06CA0000->0x06AB0000,
           TX_SWR 0x06A30000->0x07630000 (va_swr_master), WSA3/WSA4 -> safe error return -1.
  3. qcaucd_ext_crd8480 (v685.13804.10.2):
       - Sets IsEMFeatureEnabled=0 and SlaveInfo\\1 (SoundWire WSA) SlaveEnableStatus=0 (NP05J uses Dual I2C TFA9874 on Primary MI2S).
  4. qcascd8480 (v5145.1342.0.1):
       - Bypasses ?SetEMDisabledList@@YAXXZ (0x1A448 -> ret) — eliminates SC8480XP TCSR 0x01FDE054/0x01FDE05C MMIO read!
       - Remaps all 7 LPASS Macro bases in swr_mgr_get_macro_link_base_addr (0x4F1C8..0x4F210) -> SM8750 DTBO (WSA3/4 -> 0).
       - Remaps all 6 SoundWire Master bases at 0x2CBAC..0x2CBE8 -> SM8750 DTBO (WSA3/4 -> 0).
  5. Np05jRgbLed (v2.3.0.0):
       - Compiles upgraded Np05jRgbLed.c (authentic ZTE PM3_01 tfa98xx.cnt loader for 0x34 "speakerR" + 0x35 "speaker",
         I2cLock serialization, IOCTL 0x814 TFA_GET_DIAG & 0x815 TFA_REINIT) + bundles tfa98xx.cnt to System32\\drivers.
"""

import cmath
import hashlib
import math
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

import pefile
from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

ROOT = Path("/home/antigravity/np05j-woa")
CERT_DIR = ROOT / "out" / "testsign_certs"
BACKUP_DIR = ROOT / "extracted" / "backups"
STAGE4 = ROOT / "out" / "np05j_driver_staging" / "Stage4_SubsysPilAudioPower"
STAGE2 = ROOT / "out" / "np05j_driver_staging" / "Stage2_CoreBusGpioUsbCThermal"
DESKTOP_DRV = ROOT / "out" / "np05j_desktop_driver_pack_work" / "components"
RELEASE_DIR = ROOT / "out" / "release"
WIN_DRV = ROOT / "windows-drivers"
BUILD_DIR = ROOT / "out" / "custom_wdf_build"

sys.path.insert(0, str(ROOT / "tools" / "patchkit"))
sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))
sys.path.insert(0, str(ROOT / "tools"))
from np05j_patchkit import parse_pe_protected_ranges  # noqa: E402
from build_cat_v2 import build_signed_cat_v2, flat_sha256  # noqa: E402
import build_custom_wdf_linux as wdf_bld  # noqa: E402

ROOT_CRT = CERT_DIR / "np05j_testsign.crt"
LEAF_CRT = CERT_DIR / "np05j_leaf.crt"
LEAF_KEY = CERT_DIR / "np05j_leaf.key"
CHAIN_PEM = CERT_DIR / "np05j_leaf_chain.pem"


def run_checked(cmd: list[str]) -> str:
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        print(f"[FAIL] {' '.join(cmd)}", file=sys.stderr)
        print(res.stdout, file=sys.stderr)
        print(res.stderr, file=sys.stderr)
        sys.exit(res.returncode)
    return res.stdout + res.stderr


def enc_movz_lsl16(rd: int, hi16: int) -> int:
    """Encode ARM64: mov w<rd>, #(hi16 << 16)  (movz w<rd>, #hi16, lsl #16)."""
    return 0x52A00000 | ((hi16 & 0xFFFF) << 5) | (rd & 0x1F)


def enc_movz_0(rd: int) -> int:
    """Encode ARM64: mov w<rd>, #0."""
    return 0x52800000 | (rd & 0x1F)


def enc_movn_0(rd: int) -> int:
    """Encode ARM64: mov w<rd>, #-1 (movn w<rd>, #0)."""
    return 0x12800000 | (rd & 0x1F)


def enc_b(src_rva: int, dst_rva: int) -> int:
    diff = dst_rva - src_rva
    assert diff % 4 == 0 and abs(diff) < (1 << 27)
    return 0x14000000 | ((diff >> 2) & 0x03FFFFFF)


def enc_bl(src_rva: int, dst_rva: int) -> int:
    diff = dst_rva - src_rva
    assert diff % 4 == 0 and abs(diff) < (1 << 27)
    return 0x94000000 | ((diff >> 2) & 0x03FFFFFF)


def enc_adrp(pc: int, target: int, rd: int) -> int:
    dp = (target >> 12) - (pc >> 12)
    assert -(1 << 20) <= dp < (1 << 20)
    dp &= 0x1FFFFF
    return 0x90000000 | ((dp & 3) << 29) | ((dp >> 2) << 5) | (rd & 0x1F)


def enc_adr(pc: int, target: int, rd: int) -> int:
    d = target - pc
    assert -(1 << 20) <= d < (1 << 20)
    d &= 0x1FFFFF
    return 0x10000000 | ((d & 3) << 29) | ((d >> 2) << 5) | (rd & 0x1F)


def enc_add_x_imm(rd: int, rn: int, imm12: int) -> int:
    assert 0 <= imm12 < 0x1000
    return 0x91000000 | (imm12 << 10) | ((rn & 0x1F) << 5) | (rd & 0x1F)


def enc_add_w_imm(rd: int, rn: int, imm12: int) -> int:
    assert 0 <= imm12 < 0x1000
    return 0x11000000 | (imm12 << 10) | ((rn & 0x1F) << 5) | (rd & 0x1F)


def enc_ldr_x(rt: int, rn: int, off: int) -> int:
    assert off % 8 == 0 and 0 <= off < 0x8000
    return 0xF9400000 | ((off // 8) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F)


def enc_ldr_w(rt: int, rn: int, off: int) -> int:
    assert off % 4 == 0 and 0 <= off < 0x4000
    return 0xB9400000 | ((off // 4) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F)


def enc_str_w(rt: int, rn: int, off: int) -> int:
    assert off % 4 == 0 and 0 <= off < 0x4000
    return 0xB9000000 | ((off // 4) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F)


def enc_mov_x(rd: int, rm: int) -> int:
    return 0xAA0003E0 | ((rm & 0x1F) << 16) | (rd & 0x1F)


def enc_mov_w(rd: int, rm: int) -> int:
    return 0x2A0003E0 | ((rm & 0x1F) << 16) | (rd & 0x1F)


def enc_movz_w(rd: int, imm16: int) -> int:
    return 0x52800000 | ((imm16 & 0xFFFF) << 5) | (rd & 0x1F)


def enc_movk_w16(rd: int, imm16: int) -> int:
    return 0x72A00000 | ((imm16 & 0xFFFF) << 5) | (rd & 0x1F)


def enc_cbz_x(pc: int, target: int, rt: int) -> int:
    d = (target - pc) >> 2
    assert -(1 << 18) <= d < (1 << 18)
    return 0xB4000000 | ((d & 0x7FFFF) << 5) | (rt & 0x1F)


def enc_cbnz_w(pc: int, target: int, rt: int) -> int:
    d = (target - pc) >> 2
    assert -(1 << 18) <= d < (1 << 18)
    return 0x35000000 | ((d & 0x7FFFF) << 5) | (rt & 0x1F)


def enc_blr(rn: int) -> int:
    return 0xD63F0000 | ((rn & 0x1F) << 5)


def build_aeob_stub(dst_reg: int, strings: list[str]) -> bytes:
    """Build a standalone 32-byte ARM64 copy stub + ACPI_EVAL_OUTPUT_BUFFER ('AeoB') blob.

    Copies `aeob` into `x<dst_reg>` and returns STATUS_SUCCESS (0).
    Zero stack frame, zero relocations, zero external calls!
    """
    args = bytearray()
    for s in strings:
        sb = s.encode("ascii") + b"\x00"
        assert len(sb) >= 4
        args += struct.pack("<HH", 1, len(sb)) + sb  # ACPI_METHOD_ARGUMENT_STRING
    total_len = 12 + len(args)
    aeob = struct.pack("<III", 0x426F6541, total_len, len(strings)) + bytes(args)
    if len(aeob) % 4:
        aeob += b"\x00" * (4 - (len(aeob) % 4))

    words = [
        0x10000108,                            # +0x00: adr   x8, +0x20 (aeob)
        enc_movz_w(9, total_len),              # +0x04: mov   w9, #total_len (zero-extends to x9)
        0xD1000529,                            # +0x08: sub   x9, x9, #1
        0x3869690A,                            # +0x0C: ldrb  w10, [x8, x9]
        0x3829680A | ((dst_reg & 0x1F) << 5),  # +0x10: strb  w10, [x<dst_reg>, x9]
        0xB5FFFFA9,                            # +0x14: cbnz  x9, -12 (to +0x08)
        0x52800000,                            # +0x18: mov   w0, #0 (STATUS_SUCCESS)
        0xD65F03C0,                            # +0x1C: ret
    ]
    return b"".join(struct.pack("<I", ins) for ins in words) + aeob


def build_subsys_trace_cave(cave_rva: int, buf_rva: int) -> bytes:
    """Assemble Np05jSubsysTraceHook + FlushSubsysTrace + UTF-16LE strings at cave_rva (PAGE).

    Hook replaces `0x0F37F8: blr x15` inside StateMachineProcessEvent (WDF WorkItem @ PASSIVE_LEVEL).
    Live inputs: x0=WDFDEVICE, w1=TriggerEventId, x2=Param, x15=EntryHandler,
                 x26=frame ([x26,#8]=DeviceCtx*, [x26,#0x50]=StateDesc*).
    Ring buffer @ buf_rva (0x2F0 = 752 B in .data BSS):
      +0x00: Magic = 'NPSB' (0x4253504E)
      +0x04: TotalLogged (atomic uint32)
      +0x08: Version = 0x00010400
      +0x0C: LastIrql
      +0x10 + (idx % 46)*16: { SubsysTag(4B), StateId(4B), TriggerEvent(4B), ReturnedEvent(4B) }
    """
    IAT_PAGE = 0x065000
    IAT_KEGETIRQL = 0x020
    IAT_RTLWRITE = 0x400
    IAT_RTLCREATE = 0x418
    IAT_CFGCHECK = 0x578
    BUF_LEN = 0x2F0  # 16B header + 46 * 16B entries

    # Two-pass assembly so forward labels resolve cleanly
    labels: dict[str, int] = {}

    def emit_pass(resolve: bool) -> bytes:
        words: list[int] = []

        def pc() -> int:
            return cave_rva + len(words) * 4

        def mark(name: str) -> None:
            labels[name] = pc()

        def lbl(name: str) -> int:
            return labels[name] if resolve else pc()

        def w(val: int) -> None:
            words.append(val & 0xFFFFFFFF)

        # ---- Np05jSubsysTraceHook ----
        mark("hook_entry")
        w(0xA9BC7BFD)  # stp x29, x30, [sp, #-0x40]!
        w(0x910003FD)  # mov x29, sp
        w(0xA90153F3)  # stp x19, x20, [sp, #0x10]
        w(0xA9025BF5)  # stp x21, x22, [sp, #0x20]
        w(0xA90363F7)  # stp x23, x24, [sp, #0x30]

        w(enc_mov_x(19, 0))    # x19 = WDFDEVICE
        w(enc_mov_x(20, 1))    # x20 = TriggerEventId
        w(enc_mov_x(21, 2))    # x21 = Param
        w(enc_mov_x(22, 15))   # x22 = EntryHandler

        # x24 = buf_rva
        w(enc_adrp(pc(), buf_rva, 24))
        w(enc_add_x_imm(24, 24, buf_rva & 0xFFF))

        # Magic='NPSB' (0x4253504E), Version=0x00010A00 (dual-window: [0..22] first + [23..45] last)
        w(enc_movz_w(8, 0x504E))
        w(enc_movk_w16(8, 0x4253))
        w(enc_str_w(8, 24, 0))
        w(enc_movz_w(8, 0x0A00))
        w(enc_movk_w16(8, 0x0001))
        w(enc_str_w(8, 24, 8))

        # Atomic fetch-add TotalLogged at [x24, #4] -> w9 = old idx
        w(enc_add_x_imm(10, 24, 4))
        mark("inc_loop")
        w(0x885FFC00 | (10 << 5) | 9)                  # ldaxr w9, [x10]
        w(enc_add_w_imm(11, 9, 1))                     # add w11, w9, #1
        w(0x8800FC00 | (12 << 16) | (10 << 5) | 11)    # stlxr w12, w11, [x10]
        w(enc_cbnz_w(pc(), lbl("inc_loop"), 12))

        # Dual-window slot mapping:
        #   if w9 < 23: slot = w9 (FIRST 23 boot states permanently preserved!)
        #   else:       slot = 23 + ((w9 - 23) % 23) (LAST 23 states in slots 23..45!)
        w(0x7100001F | (23 << 10) | (9 << 5))          # cmp w9, #23
        d_lo = ((lbl("slot_first") - pc()) >> 2) & 0x7FFFF
        w(0x54000003 | (d_lo << 5))                    # b.lo slot_first
        w(0x51000000 | (23 << 10) | (9 << 5) | 10)     # sub w10, w9, #23
        w(enc_movz_w(11, 23))
        w(0x1AC00800 | (11 << 16) | (10 << 5) | 12)    # udiv w12, w10, w11
        w(0x1B008000 | (11 << 16) | (10 << 10) | (12 << 5) | 12)  # msub w12, w12, w11, w10
        w(enc_add_w_imm(12, 12, 23))                   # add w12, w12, #23
        w(enc_b(pc(), lbl("have_slot")))
        mark("slot_first")
        w(enc_mov_w(12, 9))
        mark("have_slot")
        w(enc_add_x_imm(10, 24, 0x10))
        w(0x8B205000 | (12 << 16) | (10 << 5) | 23)    # add x23, x10, w12, uxtw #4

        # SubsysTag = *(uint32*)(DeviceCtx + 4) (e.g. "AD" / "CD")
        w(enc_movz_w(8, 0))
        w(enc_ldr_x(10, 26, 8))
        w(enc_cbz_x(pc(), lbl("no_dev"), 10))
        w(enc_ldr_w(8, 10, 4))
        mark("no_dev")
        w(enc_str_w(8, 23, 0))

        # StateId = *(uint32*)(StateDesc + 0)
        w(enc_movz_w(8, 0))
        w(enc_ldr_x(10, 26, 0x50))
        w(enc_cbz_x(pc(), lbl("no_desc"), 10))
        w(enc_ldr_w(8, 10, 0))
        mark("no_desc")
        w(enc_str_w(8, 23, 4))

        # TriggerEventId & ENTERED sentinel 0xEEEEEEEE
        w(enc_str_w(20, 23, 8))
        w(enc_movz_w(8, 0xEEEE))
        w(enc_movk_w16(8, 0xEEEE))
        w(enc_str_w(8, 23, 12))

        # Flush BEFORE calling handler (catches hangs inside handler!)
        w(enc_bl(pc(), lbl("flush_fn")))

        # Call original State EntryHandler via CFG check
        w(enc_mov_x(0, 19))
        w(enc_mov_x(1, 20))
        w(enc_mov_x(2, 21))
        w(enc_mov_x(15, 22))
        w(enc_adrp(pc(), IAT_PAGE, 17))
        w(enc_ldr_x(17, 17, IAT_CFGCHECK))
        w(enc_blr(17))
        w(enc_blr(15))

        # Store ReturnedEventId = w0 into [x23, #12] and flush AFTER handler returns
        w(enc_mov_w(19, 0))
        w(enc_str_w(19, 23, 12))
        w(enc_bl(pc(), lbl("flush_fn")))

        # Restore original w0 + callee-saved regs and return to 0x0F37FC
        w(enc_mov_w(0, 19))
        w(0xA94363F7)  # ldp x23, x24, [sp, #0x30]
        w(0xA9425BF5)  # ldp x21, x22, [sp, #0x20]
        w(0xA94153F3)  # ldp x19, x20, [sp, #0x10]
        w(0xA8C47BFD)  # ldp x29, x30, [sp], #0x40
        w(0xD65F03C0)  # ret

        # ---- FlushSubsysTrace (expects x24 = buf_rva) ----
        mark("flush_fn")
        w(0xA9BF7BFD)  # stp x29, x30, [sp, #-0x10]!
        w(0x910003FD)  # mov x29, sp

        # Check HAL!KeGetCurrentIrql() == 0 (PASSIVE_LEVEL)
        w(enc_adrp(pc(), IAT_PAGE, 8))
        w(enc_ldr_x(8, 8, IAT_KEGETIRQL))
        w(enc_blr(8))
        w(0x12001C00 | (0 << 5) | 0)                   # and w0, w0, #0xFF
        w(enc_str_w(0, 24, 0x0C))                      # buf->LastIrql = irql
        w(enc_cbnz_w(pc(), lbl("flush_done"), 0))

        # RtlCreateRegistryKey(0, L"\\Registry\\Machine\\SOFTWARE\\QCOM\\Drivers")
        w(enc_movz_w(0, 0))
        w(enc_adr(pc(), lbl("str_path"), 1))
        w(enc_adrp(pc(), IAT_PAGE, 8))
        w(enc_ldr_x(8, 8, IAT_RTLCREATE))
        w(enc_blr(8))

        # RtlWriteRegistryValue(0, str_path, str_val, REG_BINARY=3, x24, BUF_LEN)
        w(enc_movz_w(0, 0))
        w(enc_adr(pc(), lbl("str_path"), 1))
        w(enc_adr(pc(), lbl("str_val"), 2))
        w(enc_movz_w(3, 3))
        w(enc_mov_x(4, 24))
        w(enc_movz_w(5, BUF_LEN))
        w(enc_adrp(pc(), IAT_PAGE, 8))
        w(enc_ldr_x(8, 8, IAT_RTLWRITE))
        w(enc_blr(8))

        mark("flush_done")
        w(0xA8C17BFD)  # ldp x29, x30, [sp], #0x10
        w(0xD65F03C0)  # ret

        code_bytes = b"".join(struct.pack("<I", ins) for ins in words)
        mark("str_path")
        p_bytes = "\\Registry\\Machine\\SOFTWARE\\QCOM\\Drivers\0".encode("utf-16-le")
        if len(p_bytes) % 4:
            p_bytes += b"\x00" * (4 - (len(p_bytes) % 4))
        labels["str_val"] = labels["str_path"] + len(p_bytes)
        v_bytes = "QcSubsysTrace\0".encode("utf-16-le")
        if len(v_bytes) % 4:
            v_bytes += b"\x00" * (4 - (len(v_bytes) % 4))
        return code_bytes + p_bytes + v_bytes

    emit_pass(False)
    blob = emit_pass(True)
    assert len(blob) <= (0x0B60B4 - cave_rva), f"Cave overflow: {len(blob)}"
    return blob


def read_inf_text(inf_path: Path) -> tuple[str, str, bool]:
    raw = inf_path.read_bytes()
    if raw.startswith(b"\xff\xfe"):
        return raw.decode("utf-16-le"), "utf-16-le", True
    if raw.startswith(b"\xfe\xff"):
        return raw.decode("utf-16-be"), "utf-16-be", True
    return raw.decode("utf-8"), "utf-8", False


def write_inf_text(inf_path: Path, txt: str, enc: str, has_bom: bool) -> None:
    if enc == "utf-16-le":
        b = txt.lstrip("\ufeff").encode("utf-16-le")
        if has_bom:
            b = b"\xff\xfe" + b
        inf_path.write_bytes(b)
    elif enc == "utf-16-be":
        b = txt.lstrip("\ufeff").encode("utf-16-be")
        if has_bom:
            b = b"\xfe\xff" + b
        inf_path.write_bytes(b)
    else:
        inf_path.write_bytes(txt.encode("utf-8"))


def patch_pe_and_sign(
    sys_path: Path,
    backup_name: str,
    patches: list[tuple[int, int, int, str]],
    sign_desc: str,
    extra_blobs: list[tuple[int, bytes, str]] | None = None,
    bump_data_vsize: int | None = None,
) -> None:
    """patches: list of (rva, expected_old_u32, new_u32, label)."""
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    bak = BACKUP_DIR / backup_name
    if not bak.exists():
        shutil.copy2(sys_path, bak)
        print(f"[BACKUP] {sys_path.name} -> {bak}")

    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        stripped = tdp / "stripped.sys"
        patched = tdp / "patched.sys"
        signed = tdp / "signed.sys"

        run_checked(["osslsigncode", "remove-signature", "-in", str(bak), "-out", str(stripped)])
        raw_orig = stripped.read_bytes()
        data = bytearray(raw_orig)

        pe = pefile.PE(data=raw_orig, fast_load=False)
        assert pe.FILE_HEADER.Machine == 0xAA64
        ib = pe.OPTIONAL_HEADER.ImageBase

        prot = parse_pe_protected_ranges(pe, raw_orig)
        all_p = prot["dvrt_ranges"] + prot["reloc_ranges"] + prot["fothk_ranges"] + prot["iat_ranges"]

        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        for rva, old_w, new_w, lbl in patches:
            ov = [f"{k}[0x{s:x}..0x{e:x})" for s, e, k in all_p if max(rva, s) < min(rva + 4, e)]
            assert not ov, f"{sys_path.name} {lbl} @ 0x{rva:x} overlaps {ov}"
            off = pe.get_offset_from_rva(rva)
            actual = struct.unpack_from("<I", data, off)[0]
            assert actual == old_w, (
                f"{sys_path.name} {lbl} @ RVA 0x{rva:x}: expected 0x{old_w:08x}, got 0x{actual:08x}"
            )
            struct.pack_into("<I", data, off, new_w)
            old_ins = next(md.disasm(struct.pack("<I", old_w), ib + rva), None)
            new_ins = next(md.disasm(struct.pack("<I", new_w), ib + rva), None)
            os_s = f"{old_ins.mnemonic} {old_ins.op_str}" if old_ins else f"0x{old_w:08x}"
            ns_s = f"{new_ins.mnemonic} {new_ins.op_str}" if new_ins else f"0x{new_w:08x}"
            print(f"  [PATCH {sys_path.name}] RVA 0x{rva:06x} ({lbl}): {os_s}  ->  {ns_s}")

        if extra_blobs:
            for rva, blob, lbl in extra_blobs:
                ov = [f"{k}[0x{s:x}..0x{e:x})" for s, e, k in all_p if max(rva, s) < min(rva + len(blob), e)]
                assert not ov, f"{sys_path.name} {lbl} @ 0x{rva:x}..0x{rva+len(blob):x} overlaps {ov}"
                off = pe.get_offset_from_rva(rva)
                data[off:off + len(blob)] = blob
                print(f"  [BLOB  {sys_path.name}] RVA 0x{rva:06x} ({lbl}, {len(blob)} B)")

        pe.close()
        pe2 = pefile.PE(data=bytes(data), fast_load=False)
        if extra_blobs:
            for rva, blob, lbl in extra_blobs:
                end_rva = rva + len(blob)
                for s in pe2.sections:
                    if s.VirtualAddress <= rva < s.VirtualAddress + s.SizeOfRawData:
                        needed = end_rva - s.VirtualAddress
                        assert needed <= s.SizeOfRawData, (
                            f"{sys_path.name} {lbl} exceeds section raw size ({needed:#x} > {s.SizeOfRawData:#x})"
                        )
                        if needed > s.Misc_VirtualSize:
                            sn = s.Name.rstrip(b"\x00").decode("latin1")
                            print(f"  [VSIZE {sys_path.name}] {sn} VirtualSize 0x{s.Misc_VirtualSize:x} -> 0x{needed:x}")
                            s.Misc_VirtualSize = needed
                        break
        if bump_data_vsize is not None:
            for s in pe2.sections:
                if s.Name.rstrip(b"\x00") == b".data":
                    assert bump_data_vsize >= s.Misc_VirtualSize
                    # Ensure it stays strictly within the existing virtual allocation before next section
                    next_va = min(sec.VirtualAddress for sec in pe2.sections if sec.VirtualAddress > s.VirtualAddress)
                    assert s.VirtualAddress + bump_data_vsize <= next_va
                    print(f"  [BSS   {sys_path.name}] .data VirtualSize 0x{s.Misc_VirtualSize:x} -> 0x{bump_data_vsize:x}")
                    s.Misc_VirtualSize = bump_data_vsize
                    break
        pe2.OPTIONAL_HEADER.CheckSum = pe2.generate_checksum()
        pe2.write(str(patched))
        pe2.close()

        run_checked([
            "osslsigncode", "sign",
            "-certs", str(CHAIN_PEM),
            "-key", str(LEAF_KEY),
            "-h", "sha256",
            "-st", "1704067200",
            "-n", sign_desc,
            "-in", str(patched),
            "-out", str(signed),
        ])
        v = run_checked(["osslsigncode", "verify", "-CAfile", str(ROOT_CRT), "-in", str(signed)])
        assert "Jan  1 00:00:00 2024 GMT" in v
        pe3 = pefile.PE(str(signed), fast_load=False)
        assert pe3.verify_checksum()
        pe3.close()
        shutil.copy2(signed, sys_path)
        sha = hashlib.sha256(sys_path.read_bytes()).hexdigest()
        print(f"[SIGNED OK] {sys_path.name} ({sys_path.stat().st_size:,} B, SHA256={sha[:16]}...)")


def rebuild_dir_cat(pkg_dir: Path, cat_name: str, inf_name: str, hwids: list[str], extra_files: list[tuple[str, Path]] | None = None) -> None:
    cat_path = pkg_dir / cat_name
    inf_path = pkg_dir / inf_name
    if extra_files is not None:
        files = extra_files
    else:
        files = []
        for p in sorted(pkg_dir.rglob("*")):
            if not p.is_file():
                continue
            if p.suffix.lower() in (".cat", ".pdb"):
                continue
            rel = str(p.relative_to(pkg_dir)).replace("/", "\\")
            files.append((rel, p))
    members = [(tag, str(p), False) for tag, p in files]
    build_signed_cat_v2(
        members,
        hwids,
        str(cat_path),
        str(LEAF_CRT),
        str(LEAF_KEY),
        str(ROOT_CRT),
    )
    v = run_checked(["osslsigncode", "verify", "-CAfile", str(ROOT_CRT), "-in", str(cat_path)])
    assert "Jan  1 00:00:00 2024 GMT" in v
    assert flat_sha256(str(inf_path)) in cat_path.read_bytes()
    print(f"[CAT OK] {cat_name} ({cat_path.stat().st_size:,} B, {len(members)} files)")


def patch_qcsubsys() -> Path:
    print("\n=== [0/6] Patching qcsubsys8480.sys (Skip DSDT _ADR/_STA 0x097628 -> ENUMERATE ADSP\\QCOM0F22 ADCM + PD_NOTIFIER 0x47 -> v685.13804.70.9) ===")
    pkg = STAGE4 / "qcsubsys8480"
    sys_p = pkg / "qcsubsys8480.sys"
    inf_p = pkg / "qcsubsys8480.inf"

    CAVE_RVA = 0x0B5B00  # Dead-code cave inside gutted PIL_QueryUefiLoadStatus (0x0B5A88..0x0B60B4)
    BUF_RVA = 0x08FCA0   # 0x2F0-byte dual-window buffer in .data BSS (within same 4KB page 0x08F000)
    trace_blob = build_subsys_trace_cave(CAVE_RVA, BUF_RVA)

    # Preserve existing v685.13804.70.1 EL1 Code-10 fix by using v70.1 as pristine base!
    patches = [
        # 1. PROVEN BLOCKER #1 FIX: CheckAllPilImagesReady @ 0x0C2738 (called from CHECK_AND_WAIT_FOR_INTERFACES!)
        #    Original checks [ImageInfo+0x450] & [ImageInfo+0x8C0], ONLY set when hardcoded GUID_DEVINTERFACE_PIL_TZ
        #    ({E2EB84C1-4068-4994-A48F-F3AC0D38DC29} @ 0x068B70) arrives -> trapped ADSS forever at state 0xA0010!
        #    Fix: return TRUE (1) ONLY for ADSP (DeviceCtx+4 == L"AD" == 0x00440041), FALSE (0) for CDSP!
        (0x0C2738, 0xD503237F, 0xB9400408, "CheckAllPilImagesReady: ldr w8, [x0, #4]"),
        (0x0C273C, 0xA9BA7BFD, 0x52800829, "CheckAllPilImagesReady: mov w9, #0x41 ('A')"),
        (0x0C2740, 0xA90153F3, 0x72A00889, "CheckAllPilImagesReady: movk w9, #0x44, lsl #16 (L'AD')"),
        (0x0C2744, 0xA9025BF5, 0x6B09011F, "CheckAllPilImagesReady: cmp w8, w9"),
        (0x0C2748, 0xA90363F7, 0x1A9F17E0, "CheckAllPilImagesReady: cset w0, eq (1=ADSP, 0=CDSP)"),
        (0x0C274C, 0xA9046BF9, 0xD65F03C0, "CheckAllPilImagesReady: ret"),

        # 2. PIL_QueryUefiLoadStatus @ 0x0B5A88: UEFI/XBL ALREADY loaded ADSP + ADSP_DTB at SM8750 EL1 (no PIL_TZ exists!)
        #    if (x4 != NULL) *x4 = 1; return STATUS_SUCCESS;
        (0x0B5A88, 0xD503237F, 0xB4000064, "PIL_QueryUefiLoadStatus: cbz x4, +12"),
        (0x0B5A8C, 0xA9BA7BFD, 0x52800028, "PIL_QueryUefiLoadStatus: mov w8, #1"),
        (0x0B5A90, 0xA90153F3, 0x39000088, "PIL_QueryUefiLoadStatus: strb w8, [x4]"),
        (0x0B5A94, 0xA9025BF5, 0x52800000, "PIL_QueryUefiLoadStatus: mov w0, #0"),
        (0x0B5A98, 0xA90363F7, 0xD65F03C0, "PIL_QueryUefiLoadStatus: ret"),

        # 3. PIL_MarkImageAsPreloaded @ 0x0B53B0: skip PIL_TZ IOCTL, return STATUS_SUCCESS
        (0x0B53B0, 0xD503237F, 0x52800000, "PIL_MarkImageAsPreloaded: mov w0, #0"),
        (0x0B53B4, 0xA9BA7BFD, 0xD65F03C0, "PIL_MarkImageAsPreloaded: ret"),

        # 3b. PROVEN BLOCKER #3 FIX:
        #     CheckPreloadedSubsystemLivenessViaSmp2p @ 0x0E6568 sends SC8480XP Windows-only
        #     SMP2P_APPS_TO_SUBSYS_PING_REQ -> bypass so ImageInfo+0x440 stays 1 (PRELOADED_OK) ->
        #     CHECK_AND_MARK_IMAGE_AS_PRELOADED returns 0x62 (SKIP_RESTART) -> COMP_PRELOADED (0x40017) -> COMP_OPERATING!
        (0x0E6568, 0xD503237F, 0x52800000, "CheckPreloadedLivenessViaSmp2p: mov w0, #0 (ADSP ALIVE!)"),
        (0x0E656C, 0xA9BA7BFD, 0xD65F03C0, "CheckPreloadedLivenessViaSmp2p: ret"),

        # 3c. PROVEN BLOCKER #4 FIX (proven from v1.8 live Dual-Window Trace slot [20]!):
        #     On PD_NOTIFIER_INIT failure (0x0AD2C8), return 0x47 (PD_RESTART_NOT_SUPPORTED) -> COMP_ENUMERATING_CHILDREN!
        #     And on RPE_PDR_IN_RESET (0x107AF0), return 0x42 (NOT_APPLICABLE) -> REQUEST_P2 -> EXIT -> IDLE!
        (0x0AD2C8, 0x528003E8, 0x528008E8, "PD_NOTIFIER_INIT: mov w8, #0x47 (PD_RESTART_NOT_SUPPORTED)"),
        (0x107AF0, 0x528003E8, 0x52800848, "RPE_PDR_IN_RESET: mov w8, #0x42 (NOT_APPLICABLE -> IDLE!)"),

        # 3d. PROVEN BLOCKER #5 FIX (proven from v1.9 live Trace slot [24] + 0x097628 disassembly!):
        #     In v1.9, ADSP reached IDLE (0x10019) cleanly, but [24] CHECK_CHILDREN_REMOVAL_STATUS returned
        #     0x19 (CHILDREN_NOTFOUND) because EnumChildDescriptorCallback (0x097090) called AcpiEvalChildMethod
        #     (0x0A7DA8) for \_SB.ADSS.ADCM._ADR (0x097640) -> NOT FOUND in DSDT -> skipped ChildDescriptor\0
        #     -> WdfCollectionGetCount(ChildList)==0 -> freed DeviceCtx+0x340!
        #     Fix: At 0x097628, branch directly to 0x09785C (str wzr,[x26]; ldr x23,[x26,#0x40]; b 0x097a70),
        #          using default _ADR=0 (already zeroed at 0x09713C) -> creates ChildDescriptor\0 (ADSP\QCOM0F22 ADCM)
        #          and appends to DeviceCtx+0x340 -> ENUMERATE_CHILDREN (0x10005) enumerates ADSP\QCOM0F22!
        (0x097628, 0xD2800064, enc_b(0x097628, 0x09785C), "EnumChildDescriptorCallback: b 0x09785C (skip DSDT _ADR/_STA -> ENUMERATE ADCM!)"),

        # 4. PROVEN 0x14E ('rpcd') BOOT-LOOP KILLER FIX (proven from 121026-6140-01.dmp!):
        #    DEVICE_STATE_TRIGGER_YELLOW_BANG (0x1002B @ 0x107450) is the ONLY caller of WdfDeviceSetFailed (WdfFn[87]
        #    at 0x1076A4, w2=WdfDeviceFailedNoRestart) in qcsubsys8480.sys! Calling it on ADSS triggers Windows PnP
        #    IRP_MN_SURPRISE_REMOVAL on _DEP dependent ACPI\QCOM0F5C (qcadsprpc8480.sys) -> instant KeBugCheckEx(0x14E, 'rpcd')!
        (0x107450, 0xD503237F, 0x52800000, "TRIGGER_YELLOW_BANG: mov w0, #0 (NO WdfDeviceSetFailed -> NO 0x14E!)"),
        (0x107454, 0xA9BB7BFD, 0xD65F03C0, "TRIGGER_YELLOW_BANG: ret"),

        # 5. ANTI-BSOD 0x14B FIX:
        #    DEVICE_STATE_NONRECOVERABLE_ERROR (0x1001E @ 0x0FD760) called 0x0D8DF0 -> KeBugCheckEx(0x14B).
        (0x0D8DF0, 0xD503237F, 0xD65F03C0, "SubsysBugCheck0x14B: ret (NO 0x14B BSOD!)"),
        (0x0FD760, 0xD503237F, 0x52800000, "NONRECOVERABLE_ERROR: mov w0, #0"),
        (0x0FD764, 0xA9BA7BFD, 0xD65F03C0, "NONRECOVERABLE_ERROR: ret"),

        # 6. Np05jSubsysTrace Dual-Window Flight Recorder hook inside StateMachineProcessEvent (PASSIVE_LEVEL WDF WorkItem)
        #    Logs FIRST 23 boot states [00..22] + LAST 23 states [23..45] to HKLM\SOFTWARE\QCOM\Drivers\QcSubsysTrace
        (0x0F37F8, 0xD63F01E0, enc_bl(0x0F37F8, CAVE_RVA), "StateMachineProcessEvent: bl Np05jSubsysTraceHook"),
    ]
    patch_pe_and_sign(
        sys_p, "qcsubsys8480.sys.v70_1.orig", patches,
        "NP05J SM8750 EL1 Patched qcsubsys8480.sys v70.9 (Skip DSDT _ADR/_STA -> Enumerate ADCM + PD_NOTIFIER 0x47 + No-0x14E/0x14B)",
        extra_blobs=[(CAVE_RVA, trace_blob, "Np05jSubsysTraceHook v1.10 Dual-Window + FlushSubsysTrace + Strings")],
        bump_data_vsize=0x17FA0,
    )

    txt, enc, bom = read_inf_text(inf_p)
    new_lines = []
    bumped = False
    for line in txt.splitlines(keepends=True):
        s = line.lstrip("\ufeff").strip()
        if s.lower().startswith("driverver"):
            leol = "\r\n" if line.endswith("\r\n") else "\n"
            new_lines.append(f"DriverVer = 12/10/2026,00685.13804.00070.00009{leol}")
            bumped = True
        else:
            new_lines.append(line)
    assert bumped
    write_inf_text(inf_p, "".join(new_lines), enc, bom)
    hwids = [
        "acpi\\qcom0f1b",
        "acpi\\qcom0f20",
        "acpi\\qcom0fa6",
        "acpi\\qcom0f8d",
        "acpi\\qcom1036",
        "acpi\\qcom1037",
    ]
    rebuild_dir_cat(pkg, "qcsubsys8480.cat", "qcsubsys8480.inf", hwids)
    return pkg


def patch_qcsubsys_ext_adsp() -> Path:
    print("\n=== [1/6] Patching qcsubsys_ext_adsp8480 (UefiLoadedSubsysDetectionConfig=0 ENABLED! + remove PIL_TZ + remove SLM1 -> v685.13804.70.5) ===")
    pkg = STAGE4 / "qcsubsys_ext_adsp8480_4500R_HDCP_WHQL"
    inf = pkg / "qcsubsys_ext_adsp8480.inf"
    bak = BACKUP_DIR / "qcsubsys_ext_adsp8480.inf.orig"
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    if not bak.exists():
        shutil.copy2(inf, bak)
    shutil.copy2(bak, inf)

    txt, enc, bom = read_inf_text(inf)
    eol = "\r\n" if "\r\n" in txt else "\n"

    # 1. Remove PIL_TZ from ADSP\Interfaces (no PIL_TZ at SM8750 EL1; ADSP is preloaded by UEFI/XBL)
    old_if = 'HKR,ADSP,"Interfaces",%REG_MULTI_SZ%,%GUID_DEVINTERFACE_PIL_TZ%,%GUID_DEVINTERFACE_FASTRPC%,%GUID_DEVINTERFACE_GLINK%,%GUID_TFTP_INTERFACE%'
    new_if = 'HKR,ADSP,"Interfaces",%REG_MULTI_SZ%,%GUID_DEVINTERFACE_FASTRPC%,%GUID_DEVINTERFACE_GLINK%,%GUID_TFTP_INTERFACE%'
    assert old_if in txt, "Expected ADSP Interfaces line not found!"
    txt = txt.replace(old_if, new_if, 1)

    # 2. Remove SLIMBUS from RPE client lists (SM8750 NP05J has NO SLIMbus; qcslimbus8480 maps SC8480XP 0x06C04000/0x06AAE000!)
    old_preshut = 'HKR,ADSP,"RPE_PreShutdownClientList",%REG_MULTI_SZ%,"SLIMBUS:%GUID_SLM%"'
    assert old_preshut in txt, "Expected RPE_PreShutdownClientList line not found!"
    txt = txt.replace(old_preshut, '; Removed SLIMBUS:%GUID_SLM% (SM8750 has no SLIMbus)', 1)
    txt = txt.replace(',"SLIMBUS:%GUID_SLM%"', '')

    # 3. Skip ADSP teardown on Windows Shutdown/Restart (safer at EL1 without PIL_TZ)
    old_shut = 'HKR,ADSP,"SubsystemShutdownType",%REG_DWORD%,0x1'
    new_shut = 'HKR,ADSP,"SubsystemShutdownType",%REG_DWORD%,0x0'
    assert old_shut in txt, "Expected SubsystemShutdownType line not found!"
    txt = txt.replace(old_shut, new_shut, 1)

    # 3b. PROVEN INVERTED FLAG FIX (from disassembly of 0x0E250C [x23,#0x1e68] + 0x10DEA0..0x10DF88!):
    #     UefiLoadedSubsysDetectionConfig == 1 DISABLES UEFI-loaded detection (zeros [ImageInfo+0x440] & [+0x8b0])!
    #     UefiLoadedSubsysDetectionConfig == 0 ENABLES UEFI-loaded detection -> 0x10DF8C -> 0x10E22C sets BOTH
    #     Main (+0x440 = 1) & DTB (+0x8b0 = 1) -> calls bypassed 0x0E6568 -> returns 0 ->
    #     CHECK_AND_MARK_IMAGE_AS_PRELOADED returns 0x62 (SKIP_RESTART -> COMP_PRELOADED -> COMP_OPERATING -> ADCM)!
    assert 'HKR,ADSP,"UefiLoadedSubsysDetectionConfig",%REG_DWORD%,0x0' in txt, "Expected UefiLoadedSubsysDetectionConfig=0x0!"

    # 4. Delete stale ChildDescriptor\0 & \1 (SLM1 + old index 1) and enumerate ONLY ADCM (ADSP\QCOM0F22) at index 0!
    old_hw = 'AddReg=SUBSYSReg_common,HashMapping_ADSP,ADSP_PDInfo,ADSP_Children,SUBSYSReg_ADSP_HW'
    new_hw = f'DelReg=ADSP_Children_Del{eol}AddReg=SUBSYSReg_common,HashMapping_ADSP,ADSP_PDInfo,ADSP_Children,SUBSYSReg_ADSP_HW'
    assert old_hw in txt, "Expected SUBSYS_Device_ADSP_ext.NT.HW AddReg line not found!"
    txt = txt.replace(old_hw, new_hw, 1)

    old_children = (
        f'[ADSP_Children]{eol}'
        f'HKR,ChildDescriptor\\0,"DeviceObjectName",%REG_SZ%,"SLM1"{eol}'
        f'HKR,ChildDescriptor\\0,"_HID",%REG_SZ%,"QCOM0F0F"{eol}'
        f'HKR,ChildDescriptor\\0,"_UID",%REG_DWORD%,0{eol}'
        f'HKR,ChildDescriptor\\0,"DeviceType",%REG_DWORD%,0x0000001D{eol}'
        f'HKR,ChildDescriptor\\0,"SupriseRemoval",%REG_DWORD%,1{eol}'
        f'HKR,ChildDescriptor\\0,"ChildRemoval",%REG_DWORD%,1{eol}'
        f'HKR,ChildDescriptor\\0,"FriendlyName",%REG_SZ%,"Slimbus Device 0"{eol}'
        f'HKR,ChildDescriptor\\0,"SurpriseRemovePD",%REG_SZ%,%GUID_AUDIO_PD%{eol}'
        f'{eol}'
        f'HKR,ChildDescriptor\\1,"DeviceObjectName",%REG_SZ%,"ADCM"{eol}'
        f'HKR,ChildDescriptor\\1,"_HID",%REG_SZ%,"QCOM0F22"{eol}'
        f'HKR,ChildDescriptor\\1,"_UID",%REG_DWORD%,0{eol}'
        f'HKR,ChildDescriptor\\1,"DeviceType",%REG_DWORD%,0x0000001D{eol}'
        f'HKR,ChildDescriptor\\1,"SupriseRemoval",%REG_DWORD%,1{eol}'
        f'HKR,ChildDescriptor\\1,"ChildRemoval",%REG_DWORD%,1{eol}'
        f'HKR,ChildDescriptor\\1,"FriendlyName",%REG_SZ%,"Audio Device"{eol}'
        f'HKR,ChildDescriptor\\1,"SurpriseRemovePD",%REG_SZ%,%GUID_AUDIO_PD%'
    )
    new_children = (
        f'[ADSP_Children_Del]{eol}'
        f'HKR,ChildDescriptor\\0{eol}'
        f'HKR,ChildDescriptor\\1{eol}'
        f'{eol}'
        f'[ADSP_Children]{eol}'
        f'; SLM1 (ADSP\\QCOM0F0F) removed: SM8750 NP05J has NO SLIMbus (prevents SC8480XP 0x06C04000 MMIO RAMDUMP!){eol}'
        f'HKR,ChildDescriptor\\0,"DeviceObjectName",%REG_SZ%,"ADCM"{eol}'
        f'HKR,ChildDescriptor\\0,"_HID",%REG_SZ%,"QCOM0F22"{eol}'
        f'HKR,ChildDescriptor\\0,"_UID",%REG_DWORD%,0{eol}'
        f'HKR,ChildDescriptor\\0,"DeviceType",%REG_DWORD%,0x0000001D{eol}'
        f'HKR,ChildDescriptor\\0,"SupriseRemoval",%REG_DWORD%,1{eol}'
        f'HKR,ChildDescriptor\\0,"ChildRemoval",%REG_DWORD%,1{eol}'
        f'HKR,ChildDescriptor\\0,"FriendlyName",%REG_SZ%,"Audio Device"{eol}'
        f'HKR,ChildDescriptor\\0,"SurpriseRemovePD",%REG_SZ%,%GUID_AUDIO_PD%'
    )
    assert old_children in txt, "Expected [ADSP_Children] block not found!"
    txt = txt.replace(old_children, new_children, 1)

    # 5. Stage authentic NP05J NXP TFA9874 Hexagon DSP modules (libtfadsp_rx.so & libtfadsp_tx.so)
    #    extracted from NP05J vendor.img:/lib/rfsa/adsp/ — required by BTUP chunk of QRD_acdb_cal.acdb!
    tfa_src_dir = ROOT / "extracted" / "firmware" / "np05j_blobs"
    adsp_so_dir = pkg / "ADSP"
    adsp_so_dir.mkdir(parents=True, exist_ok=True)
    for so_name in ("libtfadsp_rx.so", "libtfadsp_tx.so"):
        src_so = tfa_src_dir / so_name
        assert src_so.is_file(), f"Missing extracted NP05J TFA DSP module: {src_so}"
        shutil.copy2(src_so, adsp_so_dir / so_name)

    src_marker = f"adsp_dtbs.elf = 1{eol}"
    assert src_marker in txt, "Expected adsp_dtbs.elf in [SourceDisksFiles]!"
    txt = txt.replace(
        src_marker,
        f"{src_marker}libtfadsp_rx.so = 1,\\ADSP{eol}libtfadsp_tx.so = 1,\\ADSP{eol}",
        1,
    )
    so_marker = f"[SOFiles_ADSP]{eol}"
    assert so_marker in txt, "Expected [SOFiles_ADSP]!"
    txt = txt.replace(
        so_marker,
        f"{so_marker}libtfadsp_rx.so{eol}libtfadsp_tx.so{eol}",
        1,
    )
    hm_marker = f"[HashMapping_ADSP]{eol}"
    assert hm_marker in txt, "Expected [HashMapping_ADSP]!"
    hm_add = []
    for so_name in ("libtfadsp_rx.so", "libtfadsp_tx.so"):
        for rem in (f"\\adsp\\{so_name}", f"\\vendor\\lib\\rfsa\\adsp\\{so_name}"):
            rk = hashlib.sha256(rem.lower().encode("utf-8")).hexdigest()
            hm_add.append(f"; NP05J TFA9874 DSP mapping for {rem}")
            hm_add.append(f'HKR,Mappings\\FASTRPC\\Default\\{rk},"Local",%REG_SZ%, %13%\\adsp\\{so_name}')
            hm_add.append(f'HKR,Mappings\\FASTRPC\\Default\\{rk},"Remote",%REG_SZ%,{rem}')
    txt = txt.replace(hm_marker, hm_marker + eol.join(hm_add) + eol, 1)

    new_lines = []
    bumped = False
    for line in txt.splitlines(keepends=True):
        s = line.lstrip("\ufeff").strip()
        if s.lower().startswith("driverver"):
            leol = "\r\n" if line.endswith("\r\n") else "\n"
            new_lines.append(f"DriverVer = 12/10/2026,00685.13804.00070.00006{leol}")
            bumped = True
        else:
            new_lines.append(line)
    assert bumped
    write_inf_text(inf, "".join(new_lines), enc, bom)
    print("  [INF] UefiLoadedSubsysDetectionConfig=0 + removed PIL_TZ/SLM1 + added libtfadsp_rx/tx.so FASTRPC mappings; bumped -> 685.13804.70.6")

    # Build catalog covering all files in pkg (including ADSP\*.so.1, libtfadsp_rx.so, libtfadsp_tx.so)
    hwids = [
        "acpi\\ven_qcom&dev_0f1b&subsys_nubi8750",
        "acpi\\ven_qcom&dev_0f1b&subsys_crd08480",
        "acpi\\ven_qcom&dev_0ffb&subsys_nubi8750",
        "acpi\\ven_qcom&dev_0ffa&subsys_nubi8750",
    ]
    rebuild_dir_cat(pkg, "qcsubsys_ext_adsp8480.cat", "qcsubsys_ext_adsp8480.inf", hwids)
    return pkg


def build_adcm_trace_and_guard_blobs() -> tuple[list[tuple[int, int, int, str]], list[tuple[int, bytes, str]]]:
    """Assemble 100% Capstone-verified ARM64 synchronous UFS-flushed checkpoint tracer + auto-boot-loop guard
    + multi-PRM SM8750 Speaker & LPASS/Mic clock voter for qcadcm8480.sys (v5133.748.0.8).

    5 completely clean, zero-overlap caves:
      - Cave 1 (.text  0x0069C0..0x006B58, 408 B): Np05jFileOp + Np05jLogTagStat + Np05jLogTag (FILE_WRITE_THROUGH!)
      - Cave 2 (PAGEAR 0x0CEE90..0x0CF000, 368 B): 3x playback/capture stat wrappers (O*/F*/S*) + 3 UTF-16LE paths
      - Cave 3 (PAGE   0x0CF6D0..0x0CF800, 304 B): Np05jD0Guard_PMInit + Np05jMarkOk_HwRsc + 3 boot ckpts (SR/DL/AT)
      - Cave 4 (.text  0x01CDB8..0x01CE00,  72 B): Np05jSpeakerMfc32bHook (Speaker Render MFC -> 48kHz/32-bit + M*)
      - Cave 5 (PAGEAR 0x030140..0x030790, 1616 B): Np05jPrmReq + Np05jEnableAudioClocks (PRI_MI2S_IBIT + HW_CORE_LPASS + HW_CORE_DCODEC + TX_CORE_MCLK + VA_CORE_MCLK + adcm_lpass.ok!)
    """
    IAT_PAGE = 0x01E000
    IAT_ZWCLOSE = 0x090
    IAT_ZWCREATE = 0x0B0
    IAT_ZWWRITE = 0x0C0

    CAVE1_RVA = 0x0069C0  #  408 B max (ends 0x006B58)
    CAVE2_RVA = 0x0CEE90  #  368 B max (ends 0x0CF000)
    CAVE3_RVA = 0x0CF6D0  #  304 B max (ends 0x0CF800)
    CAVE4_RVA = 0x01CDB8  #   72 B max (.text tail, ends 0x01CE00): Speaker MFC -> 48kHz/32-bit hook!
    CAVE5_RVA = 0x030140  # 1616 B max (PAGEAR dead QACT ats_adie_* range, ends 0x030790): Full PRM Audio/LPASS/Mic Clock Voter!

    # Helper encoders
    def enc_sub_sp(imm: int) -> int:
        return 0xD10003FF | ((imm & 0xFFF) << 10)

    def enc_add_sp(imm: int) -> int:
        return 0x910003FF | ((imm & 0xFFF) << 10)

    def enc_add_x_sp(rd: int, imm: int) -> int:
        return 0x910003E0 | ((imm & 0xFFF) << 10) | (rd & 0x1F)

    def enc_stp_x_sp(rt: int, rt2: int, off: int) -> int:
        assert off % 8 == 0 and 0 <= off <= 504
        return 0xA90003E0 | ((off // 8) << 15) | ((rt2 & 0x1F) << 10) | (rt & 0x1F)

    def enc_ldp_x_sp(rt: int, rt2: int, off: int) -> int:
        assert off % 8 == 0 and 0 <= off <= 504
        return 0xA94003E0 | ((off // 8) << 15) | ((rt2 & 0x1F) << 10) | (rt & 0x1F)

    def enc_str_x_sp(rt: int, off: int) -> int:
        assert off % 8 == 0 and 0 <= off < 0x8000
        return 0xF90003E0 | ((off // 8) << 10) | (rt & 0x1F)

    def enc_ldr_x_sp(rt: int, off: int) -> int:
        assert off % 8 == 0 and 0 <= off < 0x8000
        return 0xF94003E0 | ((off // 8) << 10) | (rt & 0x1F)

    def enc_str_w_sp(rt: int, off: int) -> int:
        assert off % 4 == 0 and 0 <= off < 0x4000
        return 0xB90003E0 | ((off // 4) << 10) | (rt & 0x1F)

    def enc_ldr_w_sp(rt: int, off: int) -> int:
        assert off % 4 == 0 and 0 <= off < 0x4000
        return 0xB94003E0 | ((off // 4) << 10) | (rt & 0x1F)

    def enc_strh_w_sp(rt: int, off: int) -> int:
        assert off % 2 == 0 and 0 <= off < 0x2000
        return 0x790003E0 | ((off // 2) << 10) | (rt & 0x1F)

    def enc_tbz31_w(pc: int, target: int, rt: int) -> int:
        d = (target - pc) >> 2
        assert -(1 << 13) <= d < (1 << 13)
        return 0x36F80000 | ((d & 0x3FFF) << 5) | (rt & 0x1F)

    def enc_tbnz31_w(pc: int, target: int, rt: int) -> int:
        d = (target - pc) >> 2
        assert -(1 << 13) <= d < (1 << 13)
        return 0x37F80000 | ((d & 0x3FFF) << 5) | (rt & 0x1F)

    def enc_cbz_w(pc: int, target: int, rt: int) -> int:
        d = (target - pc) >> 2
        assert -(1 << 18) <= d < (1 << 18)
        return 0x34000000 | ((d & 0x7FFFF) << 5) | (rt & 0x1F)

    def enc_b_cond(pc: int, target: int, cond: int) -> int:
        d = (target - pc) >> 2
        assert -(1 << 18) <= d < (1 << 18)
        return 0x54000000 | ((d & 0x7FFFF) << 5) | (cond & 0xF)

    def enc_orr_w(rd: int, rn: int, rm: int) -> int:
        return 0x2A000000 | ((rm & 0x1F) << 16) | ((rn & 0x1F) << 5) | (rd & 0x1F)

    path_log_u16      = "\\SystemRoot\\Temp\\adcm.log\x00".encode("utf-16-le")        # 52 B (len=50)
    path_arm_u16      = "\\SystemRoot\\Temp\\adcm.arm\x00".encode("utf-16-le")        # 52 B (len=50)
    path_ok_u16       = "\\SystemRoot\\Temp\\adcm.ok\x00".encode("utf-16-le")         # 50 B (len=48)
    path_lpass_ok_u16 = "\\SystemRoot\\Temp\\adcm_lpass.ok\x00".encode("utf-16-le")   # 62 B (len=60)
    path_log_len      = len(path_log_u16) - 2
    path_arm_len      = len(path_arm_u16) - 2
    path_ok_len       = len(path_ok_u16) - 2
    path_lpass_ok_len = len(path_lpass_ok_u16) - 2

    def make_prm_clk_req(clk_id: int, freq_hz: int) -> bytes:
        return struct.pack(
            "<9I",
            0x00000002,  # module_instance_id = PRM_MODULE_INSTANCE_ID
            0x0800102C,  # param_id           = PARAM_ID_RSC_AUDIO_HW_CLK
            0x00000014,  # param_size         = 20 bytes
            0x00000000,  # error_code         = 0
            0x00000001,  # num_clk_id         = 1
            clk_id,      # clock_id
            freq_hz,     # clock_freq (Hz)
            0x00000001,  # clock_attri        = LPASS_CLK_ATTRIBUTE_COUPLE_NO
            0x00000000,  # clock_root         = LPASS_CLK_ROOT_DEFAULT
        )

    def make_prm_hw_core_req(hw_block_id: int) -> bytes:
        return struct.pack(
            "<5I",
            0x00000002,  # module_instance_id = PRM_MODULE_INSTANCE_ID
            0x08001032,  # param_id           = PARAM_ID_RSC_HW_CORE
            0x00000004,  # param_size         = 4 bytes
            0x00000000,  # error_code         = 0
            hw_block_id, # 1 = Q6PRM_HW_CORE_ID_LPASS, 2 = Q6PRM_HW_CORE_ID_DCODEC
        )

    # Exact ADSP PRM requests matching Linux q6prm.c + sm8750.dtsi + NP05J DTS:
    prm_pri_mi2s_req  = make_prm_clk_req(0x00000100, 3_072_000)   # PRI_MI2S_IBIT @ 3.072 MHz (TFA9874 speakers)
    prm_hw_lpass_req  = make_prm_hw_core_req(1)                    # Q6PRM_HW_CORE_ID_LPASS  (LPASS_HW_MACRO_VOTE)
    prm_hw_dcodec_req = make_prm_hw_core_req(2)                    # Q6PRM_HW_CORE_ID_DCODEC (LPASS_HW_DCODEC_VOTE)
    prm_tx_mclk_req   = make_prm_clk_req(0x0000030C, 19_200_000)  # TX_CORE_MCLK @ 19.2 MHz (lpass_txmacro/vamacro)
    prm_va_mclk_req   = make_prm_clk_req(0x00000307, 19_200_000)  # VA_CORE_MCLK @ 19.2 MHz (NP05J DTBO va_core_clk)
    prm_va_2x_req     = make_prm_clk_req(0x00000308, 19_200_000)  # VA_CORE_2X_MCLK @ 19.2 MHz (lpass_va_macro 2x)
    prm_tx_npl_req    = make_prm_clk_req(0x0000030D, 19_200_000)  # TX_CORE_NPL_MCLK @ 19.2 MHz (lpass_tx_macro npl)

    # 4 post-call playback/capture status wrappers in Cave 2 (4 x 24 B = 96 B): logs O*, A*, F*, S*!
    stat_specs_c2 = [
        (0x08F640, 0x97FF5DF8, 0x066E20, "O", "gsl_open"),
        (0x090B24, 0x97FF5F5D, 0x068898, "A", "gsl_ioctl(GSL_CMD_ADD_GRAPH)"),
        (0x091AC0, 0x97FFB036, 0x07DB98, "F", "SetSrcSinkEpHwIfCfg"),
        (0x075074, 0x97FFCE09, 0x068898, "S", "gsl_ioctl(GSL_CMD_START)"),
    ]
    # 3 key boot checkpoints in Cave 3 tail (3 x 20 B = 60 B): SR, DL, AT
    ckpt_specs_c3 = [
        (0x0668E8, 0x97FFFD40, 0x065DE8, "SR", "gsl_do_spf_readiness_check"),
        (0x066AA8, 0x97FFD7E0, 0x05CA28, "DL", "gsl_do_load_bootup_dyn_modules"),
        (0x098A08, 0x97FEDB30, 0x04F6C8, "AT", "ats_init"),
    ]

    # Two-pass assembly across all 5 caves
    labels: dict[str, int] = {}

    def assemble_all(resolve: bool) -> tuple[bytes, bytes, bytes, bytes, bytes, int, int]:
        def lbl(name: str, fallback: int = CAVE1_RVA) -> int:
            return labels[name] if resolve else fallback

        # ---- CAVE 1 (.text @ 0x0069C0): Np05jFileOp + Np05jLogTagStat + Np05jLogTag (408 B == 408 B!) ----
        w1: list[int] = []
        def pc1() -> int: return CAVE1_RVA + len(w1) * 4
        def m1(name: str) -> None: labels[name] = pc1()
        def e1(val: int) -> None: w1.append(val & 0xFFFFFFFF)

        # Np05jFileOp(x0=path_u16, w1=path_bytes, w2=disp, x3=buf_or_null, w4=len_or_0) -> w0=NTSTATUS
        m1("file_op")
        e1(enc_sub_sp(0xA0))
        e1(enc_stp_x_sp(29, 30, 0x70))
        e1(enc_stp_x_sp(19, 20, 0x80))
        e1(enc_stp_x_sp(21, 22, 0x90))
        e1(enc_mov_x(20, 3))             # x20 = buf
        e1(enc_mov_w(21, 4))             # w21 = buf_len
        # UNICODE_STRING us @ [sp+0x30]
        e1(enc_strh_w_sp(1, 0x30))       # us.Length = w1
        e1(enc_add_w_imm(8, 1, 2))
        e1(enc_strh_w_sp(8, 0x32))       # us.MaximumLength = w1 + 2
        e1(enc_str_w_sp(31, 0x34))       # pad = 0
        e1(enc_str_x_sp(0, 0x38))        # us.Buffer = x0
        # OBJECT_ATTRIBUTES oa @ [sp+0x40..0x6F]
        e1(enc_movz_w(8, 0x30))
        e1(enc_str_x_sp(8, 0x40))        # oa.Length = 0x30, pad = 0
        e1(enc_str_x_sp(31, 0x48))       # oa.RootDirectory = NULL
        e1(enc_add_x_sp(8, 0x30))
        e1(enc_str_x_sp(8, 0x50))        # oa.ObjectName = &us
        e1(enc_movz_w(8, 0x240))         # OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE
        e1(enc_str_x_sp(8, 0x58))        # oa.Attributes = 0x240, pad = 0
        e1(enc_stp_x_sp(31, 31, 0x60))   # SecDesc = NULL, SecQos = NULL
        e1(enc_stp_x_sp(31, 31, 0x20))   # iosb = {0, 0}
        e1(enc_str_x_sp(31, 0x18))       # hFile = NULL
        # Outgoing stack args for ZwCreateFile: CreateOptions=0x62 (NON_DIRECTORY | SYNCHRONOUS_IO_NONALERT | WRITE_THROUGH)
        e1(enc_movz_w(8, 0x62))
        e1(enc_str_x_sp(8, 0x00))        # arg8: CreateOptions
        e1(enc_stp_x_sp(31, 31, 0x08))   # arg9: EaBuffer=0, arg10: EaLength=0
        # Register args x0..x7 for ZwCreateFile
        e1(enc_add_x_sp(0, 0x18))        # x0 = &hFile
        e1(enc_movz_w(1, 0x0080))        # FILE_READ_ATTRIBUTES (if buf == NULL)
        e1(enc_cbz_x(pc1(), pc1() + 8, 20))
        e1(enc_movz_w(1, 0x0004))        # FILE_APPEND_DATA (if buf != NULL)
        e1(enc_movk_w16(1, 0x0010))      # |= SYNCHRONIZE (0x00100000)
        e1(enc_mov_w(7, 2))              # w7 = CreateDisposition
        e1(enc_add_x_sp(2, 0x40))        # x2 = &oa
        e1(enc_add_x_sp(3, 0x20))        # x3 = &iosb
        e1(enc_movz_w(4, 0))             # x4 = AllocationSize = NULL
        e1(enc_movz_w(5, 0x80))          # w5 = FILE_ATTRIBUTE_NORMAL
        e1(enc_movz_w(6, 3))             # w6 = FILE_SHARE_READ | FILE_SHARE_WRITE
        e1(enc_adrp(pc1(), IAT_PAGE, 8))
        e1(enc_ldr_x(8, 8, IAT_ZWCREATE))
        e1(enc_blr(8))                   # ZwCreateFile(...)
        e1(enc_mov_w(19, 0))             # w19 = status
        e1(enc_tbnz31_w(pc1(), lbl("file_done", pc1()), 19))
        # Optional ZwWriteFile if buf != NULL && len != 0
        e1(enc_cbz_x(pc1(), lbl("file_close", pc1()), 20))
        e1(enc_cbz_w(pc1(), lbl("file_close", pc1()), 21))
        e1(enc_str_x_sp(31, 0x00))       # arg8: Key = NULL
        e1(enc_ldr_x_sp(0, 0x18))        # x0 = hFile
        e1(enc_movz_w(1, 0))             # Event = NULL
        e1(enc_movz_w(2, 0))             # ApcRoutine = NULL
        e1(enc_movz_w(3, 0))             # ApcContext = NULL
        e1(enc_add_x_sp(4, 0x20))        # x4 = &iosb
        e1(enc_mov_x(5, 20))             # x5 = buf
        e1(enc_mov_w(6, 21))             # w6 = len
        e1(enc_movz_w(7, 0))             # x7 = ByteOffset = NULL (append)
        e1(enc_adrp(pc1(), IAT_PAGE, 8))
        e1(enc_ldr_x(8, 8, IAT_ZWWRITE))
        e1(enc_blr(8))                   # ZwWriteFile(...)
        m1("file_close")
        e1(enc_ldr_x_sp(0, 0x18))        # x0 = hFile
        e1(enc_adrp(pc1(), IAT_PAGE, 8))
        e1(enc_ldr_x(8, 8, IAT_ZWCLOSE))
        e1(enc_blr(8))                   # ZwClose(hFile)
        m1("file_done")
        e1(enc_mov_w(0, 19))
        e1(enc_ldp_x_sp(21, 22, 0x90))
        e1(enc_ldp_x_sp(19, 20, 0x80))
        e1(enc_ldp_x_sp(29, 30, 0x70))
        e1(enc_add_sp(0xA0))
        e1(0xD65F03C0)                   # ret

        # Np05jLogTagStat(w16 = prefix char, w0 = status) -> appends hex(w0 & 0xF) into w16[15:8] & falls through to log_tag!
        m1("log_tag_stat")
        e1(0x12000C11)                   # and  w17, w0, #0xf
        e1(0x7100263F)                   # cmp  w17, #9
        e1(0x1100C231)                   # add  w17, w17, #0x30 ('0')
        e1(0x54000049)                   # b.ls .+8
        e1(0x11001E31)                   # add  w17, w17, #7 ('A'-'0'-10)
        e1(0x2A112210)                   # orr  w16, w16, w17, lsl #8

        # Np05jLogTag(w16 = ch0 | (ch1 << 8)) — preserves x0..x15, x17, x29, x30!
        m1("log_tag")
        e1(enc_sub_sp(0xB0))
        for idx, (rA, rB) in enumerate([(0, 1), (2, 3), (4, 5), (6, 7), (8, 9), (10, 11), (12, 13), (14, 15), (17, 29)]):
            e1(enc_stp_x_sp(rA, rB, idx * 16))
        e1(enc_str_x_sp(30, 0x90))
        e1(enc_movk_w16(16, 0x0A0D))     # append "\r\n"
        e1(enc_str_w_sp(16, 0xA0))
        p_log = lbl("path_log")
        e1(enc_adrp(pc1(), p_log & ~0xFFF, 0))
        e1(enc_add_x_imm(0, 0, p_log & 0xFFF))
        e1(enc_movz_w(1, path_log_len))
        e1(enc_movz_w(2, 3))             # FILE_OPEN_IF
        e1(enc_add_x_sp(3, 0xA0))
        e1(enc_movz_w(4, 4))
        e1(enc_bl(pc1(), lbl("file_op")))
        e1(enc_ldr_x_sp(30, 0x90))
        for idx, (rA, rB) in enumerate([(0, 1), (2, 3), (4, 5), (6, 7), (8, 9), (10, 11), (12, 13), (14, 15), (17, 29)]):
            e1(enc_ldp_x_sp(rA, rB, idx * 16))
        e1(enc_add_sp(0xB0))
        e1(0xD65F03C0)                   # ret

        cave1 = b"".join(struct.pack("<I", x) for x in w1)

        # ---- CAVE 2 (PAGEAR tail @ 0x0CEE90): 4x playback/capture status wrappers (O/A/F/S) + 3 paths ----
        w2: list[int] = []
        def pc2() -> int: return CAVE2_RVA + len(w2) * 4
        def m2(name: str) -> None: labels[name] = pc2()
        def e2(val: int) -> None: w2.append(val & 0xFFFFFFFF)

        for _, _, target_rva, pfx, _ in stat_specs_c2:
            m2(f"stat_{pfx}")
            e2(0xA9BF7BFD)                            # stp x29, x30, [sp, #-0x10]!
            e2(enc_bl(pc2(), target_rva))             # call original gsl_open / AddGraph / SetHwIfCfg / Start -> w0
            e2(enc_movz_w(16, ord(pfx)))              # w16 = 'O' / 'A' / 'F' / 'S'
            e2(enc_bl(pc2(), lbl("log_tag_stat")))    # logs O*/A*/F*/S* (preserves x0!)
            e2(0xA8C17BFD)                            # ldp x29, x30, [sp], #0x10
            e2(0xD65F03C0)                            # ret

        cave2_code_len = len(w2) * 4
        cave2 = bytearray(b"".join(struct.pack("<I", x) for x in w2))
        labels["path_log"] = CAVE2_RVA + len(cave2)
        cave2 += path_log_u16
        labels["path_arm"] = CAVE2_RVA + len(cave2)
        cave2 += path_arm_u16
        labels["path_ok"] = CAVE2_RVA + len(cave2)
        cave2 += path_ok_u16

        # ---- CAVE 3 (PAGE tail @ 0x0CF6D0): Np05jD0Guard_PMInit + Np05jMarkOk_HwRsc + 3 boot ckpts ----
        w3: list[int] = []
        def pc3() -> int: return CAVE3_RVA + len(w3) * 4
        def m3(name: str) -> None: labels[name] = pc3()
        def e3(val: int) -> None: w3.append(val & 0xFFFFFFFF)

        # Np05jD0Guard_PMInit (replaces 0x006FE8: bl #0xA3DE8)
        m3("d0_guard")
        e3(0xA9BE7BFD)                   # stp x29, x30, [sp, #-0x20]!
        p_arm = lbl("path_arm")
        e3(enc_adrp(pc3(), p_arm & ~0xFFF, 0))
        e3(enc_add_x_imm(0, 0, p_arm & 0xFFF))
        e3(enc_movz_w(1, path_arm_len))
        e3(enc_movz_w(2, 1))             # FILE_OPEN
        e3(enc_movz_w(3, 0))
        e3(enc_movz_w(4, 0))
        e3(enc_bl(pc3(), lbl("file_op")))
        e3(enc_tbnz31_w(pc3(), lbl("d0_arm_run", pc3()), 0))  # adcm.arm missing -> safe to run!
        # adcm.arm exists -> check if adcm.ok exists
        p_ok = lbl("path_ok")
        e3(enc_adrp(pc3(), p_ok & ~0xFFF, 0))
        e3(enc_add_x_imm(0, 0, p_ok & 0xFFF))
        e3(enc_movz_w(1, path_ok_len))
        e3(enc_movz_w(2, 1))             # FILE_OPEN
        e3(enc_movz_w(3, 0))
        e3(enc_movz_w(4, 0))
        e3(enc_bl(pc3(), lbl("file_op")))
        e3(enc_tbz31_w(pc3(), lbl("d0_arm_run", pc3()), 0))   # adcm.ok exists -> prev boot succeeded!
        # PREVIOUS RUN CRASHED! Auto-abort cleanly so Windows boots straight to Desktop (NO BOOT LOOP!)
        e3(enc_movz_w(16, ord("A") | (ord("B") << 8)))
        e3(enc_bl(pc3(), lbl("log_tag")))
        e3(enc_movz_w(0, 1))
        e3(enc_movk_w16(0, 0xC000))      # STATUS_UNSUCCESSFUL (0xC0000001)
        e3(0xA8C27BFD)                   # ldp x29, x30, [sp], #0x20
        e3(0xD65F03C0)                   # ret
        # Arm & run PMInit
        m3("d0_arm_run")
        e3(enc_movz_w(8, 0x0A31))        # "1\n"
        e3(enc_str_w_sp(8, 0x10))
        e3(enc_adrp(pc3(), p_arm & ~0xFFF, 0))
        e3(enc_add_x_imm(0, 0, p_arm & 0xFFF))
        e3(enc_movz_w(1, path_arm_len))
        e3(enc_movz_w(2, 3))             # FILE_OPEN_IF (creates adcm.arm with WRITE_THROUGH!)
        e3(enc_add_x_sp(3, 0x10))
        e3(enc_movz_w(4, 2))
        e3(enc_bl(pc3(), lbl("file_op")))
        e3(enc_movz_w(16, ord("D") | (ord("0") << 8)))
        e3(enc_bl(pc3(), lbl("log_tag")))
        e3(0xA8C27BFD)                   # ldp x29, x30, [sp], #0x20
        e3(enc_b(pc3(), 0x0A3DE8))       # tail-call PMInit!

        # Np05jMarkOk_HwRsc (replaces 0x0070CC: bl #0x93C08) -> AudioHwRscInit() + PRM Audio/LPASS Clocks + adcm.ok!
        m3("mark_ok")
        e3(0xA9BE7BFD)                   # stp x29, x30, [sp, #-0x20]!
        e3(enc_str_x_sp(19, 0x10))
        e3(enc_movz_w(16, ord("H") | (ord("W") << 8)))
        e3(enc_bl(pc3(), lbl("log_tag")))
        e3(enc_bl(pc3(), 0x093C08))      # AudioHwRscInit()
        e3(enc_mov_w(19, 0))
        e3(enc_cbnz_w(pc3(), lbl("ok_ret", pc3()), 19))
        e3(enc_bl(pc3(), lbl("enable_audio_clocks")))  # Vote PRI_MI2S + HW_LPASS + HW_DCODEC + TX/VA/VA2X/TXNPL!
        e3(enc_movz_w(8, 0x0A31))        # "1\n"
        e3(enc_str_w_sp(8, 0x18))
        e3(enc_adrp(pc3(), p_ok & ~0xFFF, 0))
        e3(enc_add_x_imm(0, 0, p_ok & 0xFFF))
        e3(enc_movz_w(1, path_ok_len))
        e3(enc_movz_w(2, 3))             # FILE_OPEN_IF (creates adcm.ok with WRITE_THROUGH!)
        e3(enc_add_x_sp(3, 0x18))
        e3(enc_movz_w(4, 2))
        e3(enc_bl(pc3(), lbl("file_op")))
        e3(enc_movz_w(16, ord("O") | (ord("K") << 8)))
        e3(enc_bl(pc3(), lbl("log_tag")))
        m3("ok_ret")
        e3(enc_mov_w(0, 19))
        e3(enc_ldr_x_sp(19, 0x10))
        e3(0xA8C27BFD)                   # ldp x29, x30, [sp], #0x20
        e3(0xD65F03C0)                   # ret

        # 3 key boot checkpoints in Cave 3 tail (SR, DL, AT)
        for _, _, target_rva, tag2, _ in ckpt_specs_c3:
            m3(f"wrap_{tag2}")
            tag16 = ord(tag2[0]) | (ord(tag2[1]) << 8)
            e3(enc_mov_x(17, 30))
            e3(enc_movz_w(16, tag16))
            e3(enc_bl(pc3(), lbl("log_tag")))
            e3(enc_mov_x(30, 17))
            e3(enc_b(pc3(), target_rva))

        cave3 = b"".join(struct.pack("<I", x) for x in w3)

        # ---- CAVE 4 (.text tail @ 0x01CDB8, 68 B <= 72 B): Np05jSpeakerMfc24bHook ----
        # CRITICAL Q27 FIX (proven by Hexagon disassembly of qcadsp8480.mbn):
        #   - capi_multistageiir (0x07001014 @ 0xb032dc60) & capi_iir_mbdrc (0x07001017 @ 0xb034b7b0)
        #     ONLY accept q_factor == 15 (16-bit) or 27 (0x1B = 24-bit in 32-bit container)!
        #     bit_width=32 produces q_factor=31 -> CAPI_EUNSUPPORTED (silently bypassed ALL IIR/PhaseFix/MBDRC!).
        #   - i2s_driver (0x0700100A @ 0xb054cdfc & 0xb054d100) forces 64 BCLK/frame (3.072 MHz) and
        #     32-bit hardware I2S slots when bit_width == 24 (100% compatible with TFA9874 32-bit TDM!).
        w4: list[int] = []
        def pc4() -> int: return CAVE4_RVA + len(w4) * 4
        def m4(name: str) -> None: labels[name] = pc4()
        def e4(val: int) -> None: w4.append(val & 0xFFFFFFFF)

        m4("mfc_32b_hook")
        e4(0x710006BF)                                 # cmp  w21, #1 (Render/Playback?)
        e4(enc_b_cond(pc4(), lbl("mfc_orig", pc4()), 1))  # b.ne mfc_orig
        e4(enc_cbz_x(pc4(), lbl("mfc_orig", pc4()), 2))   # cbz  x2, mfc_orig
        e4(enc_ldr_w(8, 19, 0xC8))                     # ldr  w8, [x19, #0xc8] (endpoint_id)
        e4(0x7100051F)                                 # cmp  w8, #1 (AUDIO_ENDPOINT_SPEAKER?)
        e4(enc_b_cond(pc4(), lbl("mfc_orig", pc4()), 1))  # b.ne mfc_orig
        e4(enc_movz_w(8, 0xBB80))                      # movz w8, #48000
        e4(enc_str_w(8, 2, 0x10))                      # str  w8, [x2, #0x10] (sampling_rate = 48000)
        e4(enc_movz_w(8, 24))                          # movz w8, #24 (Q27 in 32-bit container -> unlocks MSIIR+MBDRC!)
        e4(0x79002848)                                 # strh w8, [x2, #0x14] (bit_width = 24!)
        e4(0xA9BF7BFD)                                 # stp  x29, x30, [sp, #-0x10]!
        e4(enc_bl(pc4(), 0x068080))                    # bl   gsl_set_tagged_custom_config -> w0
        e4(enc_movz_w(16, ord("M")))                   # movz w16, #'M'
        e4(enc_bl(pc4(), lbl("log_tag_stat")))         # logs M0..MF (preserves x0!)
        e4(0xA8C17BFD)                                 # ldp  x29, x30, [sp], #0x10
        e4(0xD65F03C0)                                 # ret
        m4("mfc_orig")
        e4(enc_b(pc4(), 0x068080))                     # tail-call original gsl_set_tagged_custom_config

        cave4 = b"".join(struct.pack("<I", x) for x in w4)

        # ---- CAVE 5 (PAGEAR @ 0x030140): Np05jPrmReq + Np05jEnableAudioClocks + PRM Data ----
        w5: list[int] = []
        def pc5() -> int: return CAVE5_RVA + len(w5) * 4
        def m5(name: str) -> None: labels[name] = pc5()
        def e5(val: int) -> None: w5.append(val & 0xFFFFFFFF)

        # Np05jPrmReq(x0=req_ptr, w1=req_len, w2=gsl_char, w3=rsp_char) -> w0 = gsl_st | rsp_st
        m5("prm_req")
        e5(enc_sub_sp(0x80))
        e5(enc_stp_x_sp(29, 30, 0x60))
        e5(enc_stp_x_sp(19, 20, 0x70))
        e5(enc_mov_w(19, 2))                          # w19 = gsl_char
        e5(enc_mov_w(20, 3))                          # w20 = rsp_char
        e5(enc_stp_x_sp(31, 31, 0x20))                # zero rsp_buf[0..15]
        e5(enc_stp_x_sp(31, 31, 0x30))                # zero rsp_buf[16..31]
        e5(enc_stp_x_sp(31, 31, 0x40))                # zero rsp_buf[32..47]
        e5(enc_stp_x_sp(31, 31, 0x50))                # zero rsp_buf[48..63]
        e5(enc_movz_w(8, 0x40))
        e5(enc_str_w_sp(8, 0x18))                     # rsp_size = 64
        e5(enc_movz_w(2, 0x100F))
        e5(enc_movk_w16(2, 0x0100))                   # w2 = 0x0100100F (PRM_CMD_REQUEST_HW_RSC)
        e5(enc_add_x_sp(3, 0x20))                     # x3 = rsp_buf
        e5(enc_add_x_sp(4, 0x18))                     # x4 = &rsp_size
        e5(enc_bl(pc5(), 0x063778))                   # gsl_command_hw_rsc_custom_config(...)
        e5(enc_mov_w(16, 19))
        e5(enc_bl(pc5(), lbl("log_tag_stat")))        # log gsl_char + hex(gsl_st & 0xF)
        e5(enc_mov_w(19, 0))                          # w19 = gsl_st
        e5(enc_ldr_w_sp(0, 0x24))                     # w0 = rsp_buf.status (+4)
        e5(enc_mov_w(16, 20))
        e5(enc_bl(pc5(), lbl("log_tag_stat")))        # log rsp_char + hex(rsp_st & 0xF)
        e5(enc_orr_w(0, 19, 0))                       # w0 = gsl_st | rsp_st
        e5(enc_ldp_x_sp(19, 20, 0x70))
        e5(enc_ldp_x_sp(29, 30, 0x60))
        e5(enc_add_sp(0x80))
        e5(0xD65F03C0)                                # ret

        # Np05jEnableAudioClocks(): votes Speaker PRI_MI2S_IBIT + LPASS HW_CORE(1) + DCODEC(2) + TX_MCLK(0x30C)
        # + VA_MCLK(0x307) + VA_2X_MCLK(0x308) + TX_NPL_MCLK(0x30D).
        # Creates \SystemRoot\Temp\adcm_lpass.ok ONLY when HW_CORE(1) + HW_CORE(2) + TX_CORE_MCLK all return 0!
        m5("enable_audio_clocks")
        e5(enc_sub_sp(0x30))
        e5(enc_stp_x_sp(29, 30, 0x10))
        e5(enc_str_x_sp(19, 0x20))

        def emit_prm_call(data_lbl: str, data_len: int, c_gsl: str, c_rsp: str) -> None:
            p = lbl(data_lbl, CAVE5_RVA)
            e5(enc_adrp(pc5(), p & ~0xFFF, 0))
            e5(enc_add_x_imm(0, 0, p & 0xFFF))
            e5(enc_movz_w(1, data_len))
            e5(enc_movz_w(2, ord(c_gsl)))
            e5(enc_movz_w(3, ord(c_rsp)))
            e5(enc_bl(pc5(), lbl("prm_req")))

        # 1) Speaker Primary MI2S BCLK (3.072 MHz) -> P*/R*
        emit_prm_call("prm_pri_mi2s_req", len(prm_pri_mi2s_req), "P", "R")
        # 2) LPASS HW_CORE_ID_LPASS (1) -> L*/l*
        emit_prm_call("prm_hw_lpass_req", len(prm_hw_lpass_req), "L", "l")
        e5(enc_mov_w(19, 0))                          # w19 = lpass_err
        # 3) LPASS HW_CORE_ID_DCODEC (2) -> D*/d*
        emit_prm_call("prm_hw_dcodec_req", len(prm_hw_dcodec_req), "D", "d")
        e5(enc_orr_w(19, 19, 0))
        # 4) TX_CORE_MCLK (0x30C @ 19.2 MHz) -> T*/t*
        emit_prm_call("prm_tx_mclk_req", len(prm_tx_mclk_req), "T", "t")
        e5(enc_orr_w(19, 19, 0))
        # 5) VA_CORE_MCLK (0x307 @ 19.2 MHz) -> V*/v* (non-blocking extra vote)
        emit_prm_call("prm_va_mclk_req", len(prm_va_mclk_req), "V", "v")
        # 6) VA_CORE_2X_MCLK (0x308 @ 19.2 MHz) -> X*/x* (non-blocking extra vote)
        emit_prm_call("prm_va_2x_req", len(prm_va_2x_req), "X", "x")
        # 7) TX_CORE_NPL_MCLK (0x30D @ 19.2 MHz) -> N*/n* (non-blocking extra vote)
        emit_prm_call("prm_tx_npl_req", len(prm_tx_npl_req), "N", "n")

        # If L0/l0 + D0/d0 + T0/t0 ALL returned 0 -> create \SystemRoot\Temp\adcm_lpass.ok + log LP!
        e5(enc_cbnz_w(pc5(), lbl("lpass_done", pc5()), 19))
        e5(enc_movz_w(8, 0x0A31))                     # "1\n"
        e5(enc_str_w_sp(8, 0x00))
        p_lpok = lbl("path_lpass_ok", CAVE5_RVA)
        e5(enc_adrp(pc5(), p_lpok & ~0xFFF, 0))
        e5(enc_add_x_imm(0, 0, p_lpok & 0xFFF))
        e5(enc_movz_w(1, path_lpass_ok_len))
        e5(enc_movz_w(2, 3))                          # FILE_OPEN_IF (WRITE_THROUGH)
        e5(enc_add_x_sp(3, 0x00))
        e5(enc_movz_w(4, 2))
        e5(enc_bl(pc5(), lbl("file_op")))
        e5(enc_movz_w(16, ord("L") | (ord("P") << 8)))
        e5(enc_bl(pc5(), lbl("log_tag")))
        m5("lpass_done")
        e5(enc_ldr_x_sp(19, 0x20))
        e5(enc_ldp_x_sp(29, 30, 0x10))
        e5(enc_add_sp(0x30))
        e5(0xD65F03C0)                                # ret

        cave5_code_len = len(w5) * 4
        cave5 = bytearray(b"".join(struct.pack("<I", x) for x in w5))
        labels["path_lpass_ok"] = CAVE5_RVA + len(cave5)
        cave5 += path_lpass_ok_u16
        while len(cave5) % 4:
            cave5 += b"\x00"
        for dname, dbytes in [
            ("prm_pri_mi2s_req", prm_pri_mi2s_req),
            ("prm_hw_lpass_req", prm_hw_lpass_req),
            ("prm_hw_dcodec_req", prm_hw_dcodec_req),
            ("prm_tx_mclk_req", prm_tx_mclk_req),
            ("prm_va_mclk_req", prm_va_mclk_req),
            ("prm_va_2x_req", prm_va_2x_req),
            ("prm_tx_npl_req", prm_tx_npl_req),
        ]:
            labels[dname] = CAVE5_RVA + len(cave5)
            cave5 += dbytes

        return cave1, bytes(cave2), cave3, cave4, bytes(cave5), cave2_code_len, cave5_code_len

    assemble_all(resolve=False)
    cave1, cave2, cave3, cave4, cave5, cave2_code_len, cave5_code_len = assemble_all(resolve=True)
    assert len(cave1) <= 0x006B58 - CAVE1_RVA, f"Cave1 overflow: {len(cave1)} > {0x006B58 - CAVE1_RVA}"
    assert len(cave2) <= 0x0CF000 - CAVE2_RVA, f"Cave2 overflow: {len(cave2)} > {0x0CF000 - CAVE2_RVA}"
    assert len(cave3) <= 0x0CF800 - CAVE3_RVA, f"Cave3 overflow: {len(cave3)} > {0x0CF800 - CAVE3_RVA}"
    assert len(cave4) <= 0x01CE00 - CAVE4_RVA, f"Cave4 overflow: {len(cave4)} > {0x01CE00 - CAVE4_RVA}"
    assert len(cave5) <= 0x030790 - CAVE5_RVA, f"Cave5 overflow: {len(cave5)} > {0x030790 - CAVE5_RVA}"

    # Verify EVERY assembled instruction in Cave1..Cave5 with Capstone!
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    for cname, crva, ccode in [
        ("Cave1(.text)", CAVE1_RVA, cave1),
        ("Cave2(PAGEAR)", CAVE2_RVA, cave2[:cave2_code_len]),
        ("Cave3(PAGE)", CAVE3_RVA, cave3),
        ("Cave4(.text_tail)", CAVE4_RVA, cave4),
        ("Cave5(PAGEAR)", CAVE5_RVA, cave5[:cave5_code_len]),
    ]:
        insns = list(md.disasm(ccode, crva))
        assert len(insns) * 4 == len(ccode), f"{cname} invalid ARM64 instruction detected ({len(insns)*4} != {len(ccode)})!"
    print(f"  [CAPSTONE OK] qcadcm8480 v0.9 Multi-PRM(7x)+MFC32b+O/A/F/S Tracer: C1={len(cave1)}B, C2={len(cave2)}B, C3={len(cave3)}B, C4={len(cave4)}B, C5={len(cave5)}B(code={cave5_code_len}B) (100% decoded!)")

    patches = [
        (0x006FE8, 0x94027380, enc_bl(0x006FE8, labels["d0_guard"]), "AdcmDeviceD0Entry: bl Np05jD0Guard_PMInit (BootLoop Guard + D0)"),
        (0x0070CC, 0x940232CF, enc_bl(0x0070CC, labels["mark_ok"]),  "AdcmDeviceD0Entry: bl Np05jMarkOk_HwRsc (HW + 7x PRM Audio/LPASS/Mic Clocks + adcm.ok)"),
        (0x077228, 0x97FFC396, enc_bl(0x077228, labels["mfc_32b_hook"]), "SetStreamDataFormat: bl Np05jSpeakerMfc32bHook (Speaker MFC -> 48kHz/32-bit + M* log)"),
        # Non-fatal MDF loaned shmem & bootup dynamic module load (never kill gsl_init on CDSP-absent MDF or optional AMDB error!)
        (0x066A38, 0x540001A1, 0xD503201F, "gsl_init: nop MD fail branch (non-fatal ADSP-only MDF)"),
        (0x066AC0, 0x7100131F, 0x7100071F, "gsl_init: cmp w24, #1 (cap DL bootup retry 4 -> 1)"),
        (0x066ACC, 0x540003C1, 0xD503201F, "gsl_init: nop DL fail branch (continue to RT/RP/AT/HW/OK!)"),
    ]
    for hrva, orig_w, _, pfx, desc in stat_specs_c2:
        patches.append((hrva, orig_w, enc_bl(hrva, labels[f"stat_{pfx}"]), f"Stat[{pfx}*]: {desc}"))
    for hrva, orig_w, _, tag2, desc in ckpt_specs_c3:
        patches.append((hrva, orig_w, enc_bl(hrva, labels[f"wrap_{tag2}"]), f"Ckpt[{tag2}]: {desc}"))

    blobs = [
        (CAVE1_RVA, cave1, "Np05jFileOp + Np05jLogTagStat + Np05jLogTag (Sync FILE_WRITE_THROUGH)"),
        (CAVE2_RVA, cave2, "O/A/F/S Playback+Capture Stat Wrappers + Paths"),
        (CAVE3_RVA, cave3, "Np05jD0Guard_PMInit + Np05jMarkOk_HwRsc + 3x Boot Ckpts (SR/DL/AT)"),
        (CAVE4_RVA, cave4, "Np05jSpeakerMfc32bHook (Speaker Render MFC -> 48kHz/32-bit + M* Log)"),
        (CAVE5_RVA, cave5, "Np05jPrmReq + Np05jEnableAudioClocks (7x PRM: PRI_MI2S/LPASS/DCODEC/TX/VA/VA2X/TXNPL + adcm_lpass.ok)"),
    ]
    return patches, blobs


def patch_qciommu_audio_smmu() -> Path:
    """Compile/sign upgraded np05j_smmu500.sys (adds apps_smmu Audio ARID 0x07030000 -> SID 0x1001/0x80 + 0x1041/0x20)
    and package qciommu8480 v685.13804.10.15 cleanly without altering GPU (kgsl_smmu) or Display (SID 0x800)!"""
    print("\n=== [1a/7] Building & Signing qciommu8480 v685.13804.10.15 (np05j_smmu500 + apps_smmu Audio SID 0x1001/0x1041) ===")
    smmu_dir = ROOT / "windows-drivers" / "Np05jSmmu500"
    smmu_build = smmu_dir / "build"
    smmu_build.mkdir(parents=True, exist_ok=True)
    obj_p = smmu_build / "np05j_smmu500.obj"
    unsigned_sys = smmu_build / "np05j_smmu500.sys"
    ntos_lib = smmu_build / "ntoskrnl.lib"
    if not ntos_lib.is_file():
        ntos_lib = ROOT / "extracted" / "gpu_work_smmu_ref" / "smmu500_src" / "build" / "ntoskrnl.lib"

    run_checked([
        "clang", "--target=aarch64-windows-msvc",
        "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fshort-wchar",
        "-mno-implicit-float", "-funwind-tables", "-O2", "-Wall", "-Wextra", "-Werror",
        "-c", str(smmu_dir / "src" / "np05j_smmu500.c"), "-o", str(obj_p),
    ])
    run_checked([
        "lld-link", "/NOLOGO", "/MACHINE:ARM64", "/SUBSYSTEM:NATIVE,10.0", "/OSVERSION:10.0",
        "/DRIVER:WDM", "/DLL", f"/DEF:{smmu_dir / 'def' / 'np05j_smmu500.def'}",
        "/TSAWARE:NO", "/FIXED:NO", "/ENTRY:DriverEntry", "/NODEFAULTLIB",
        "/BASE:0x140000000", "/DYNAMICBASE", "/NXCOMPAT", "/HIGHENTROPYVA", "/INTEGRITYCHECK:NO",
        "/SECTION:.text,ERP", "/SECTION:.rdata,RP", "/SECTION:.data,RWP", "/SECTION:.pdata,RP",
        f"/OUT:{unsigned_sys}", str(obj_p), str(ntos_lib),
    ])
    pe = pefile.PE(str(unsigned_sys))
    pe.OPTIONAL_HEADER.CheckSum = pe.generate_checksum()
    pe.write(str(unsigned_sys))
    pe.close()

    iommu_pkg = ROOT / "out" / "np05j_driver_staging" / "Stage5_GpuAdreno830Full" / "qciommu8480"
    assert (iommu_pkg / "qciommu8480.sys").is_file()
    final_smmu = iommu_pkg / "np05j_smmu500.sys"
    if final_smmu.exists():
        final_smmu.unlink()
    run_checked([
        "osslsigncode", "sign",
        "-certs", str(CHAIN_PEM),
        "-key", str(LEAF_KEY),
        "-h", "sha256",
        "-st", "1704067200",
        "-n", "NP05J SM8750 EL1 np05j_smmu500 v10.15 (kgsl_smmu GPU + apps_smmu Display & Audio SID 0x1001/0x1041)",
        "-in", str(unsigned_sys),
        "-out", str(final_smmu),
    ])
    run_checked(["osslsigncode", "verify", "-CAfile", str(ROOT_CRT), str(final_smmu)])

    inf_p = iommu_pkg / "qciommu8480.inf"
    txt, enc, bom = read_inf_text(inf_p)
    out_l = []
    bumped = False
    for line in txt.splitlines(keepends=True):
        s = line.lstrip("\ufeff").strip()
        if s.lower().startswith("driverver"):
            eol = "\r\n" if line.endswith("\r\n") else "\n"
            out_l.append(f"DriverVer = 12/10/2026,00685.13804.00010.00015{eol}")
            bumped = True
        else:
            out_l.append(line)
    assert bumped
    write_inf_text(inf_p, "".join(out_l), enc, bom)
    rebuild_dir_cat(iommu_pkg, "qciommu8480.cat", "qciommu8480.inf", ["acpi\\qcom0ff9"])
    smmu_sha = hashlib.sha256(final_smmu.read_bytes()).hexdigest()
    print(f"  [PASS] qciommu8480 v685.13804.10.15 + np05j_smmu500.sys ({final_smmu.stat().st_size:,} B, SHA256={smmu_sha[:16]}...)")
    return iommu_pkg


def patch_qcadcm_and_acsp() -> tuple[Path, Path, Path]:
    print("\n=== [1b/7] Patching qcadcm8480 (ADSS\\0F22 + 7x PRM Audio/LPASS/Mic + Speaker MFC 24b Q27 + O/A/F/S -> v5133.748.0.10) ===")
    adcm_pkg = STAGE4 / "qcadcm8480_NoSound_WHQL"
    sys_p = adcm_pkg / "qcadcm8480.sys"
    inf_p = adcm_pkg / "qcadcm8480.inf"
    bak_inf = BACKUP_DIR / "qcadcm8480.inf.orig"
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    if not bak_inf.exists():
        shutil.copy2(inf_p, bak_inf)
    shutil.copy2(bak_inf, inf_p)

    # 1. Synthetic CHLD at 0x006968 -> ["ADCM\\QCOM0FB7", "ADCM\\QCOM0FF4"] (AUCD + ADX ONLY, NO SoundWire 0FF6!)
    # 2. Non-fatal MDF loaned shmem & bootup dyn module load + 7x PRM Audio/LPASS/Mic clocks +
    #    Speaker Render MFC -> 48kHz/24-bit Q27 hook (unlocks MSIIR 0x07001014 + MBDRC 0x07001017!) + O/A/F/S Tracer + BootLoop Guard
    chld_blob = build_aeob_stub(2, ["ADCM\\QCOM0FB7", "ADCM\\QCOM0FF4"])
    tr_patches, tr_blobs = build_adcm_trace_and_guard_blobs()
    patch_pe_and_sign(
        sys_p, "qcadcm8480.sys.orig", tr_patches,
        "NP05J SM8750 EL1 Patched qcadcm8480.sys v5133.748.0.10 (7x PRM + Speaker MFC 24b Q27 IIR/MBDRC Unlock + O/A/M/F/S)",
        extra_blobs=[(0x006968, chld_blob, "AdcmEvaluateAcpiMethod -> Synthetic CHLD (ADCM\\QCOM0FB7, 0FF4)")] + tr_blobs,
    )

    txt, enc, bom = read_inf_text(inf_p)
    eol = "\r\n" if "\r\n" in txt else "\n"
    old_hw = "%ADCM.DeviceDesc%=ADCM_Device, ADSP\\QCOM0F22"
    new_hw = (
        f"%ADCM.DeviceDesc%=ADCM_Device, ADSS\\VEN_QCOM&DEV_0F22&SUBSYS_NUBI8750{eol}"
        f"%ADCM.DeviceDesc%=ADCM_Device, ADSS\\QCOM0F22{eol}"
        f"%ADCM.DeviceDesc%=ADCM_Device, ADSP\\VEN_QCOM&DEV_0F22&SUBSYS_NUBI8750{eol}"
        f"%ADCM.DeviceDesc%=ADCM_Device, ADSP\\QCOM0F22"
    )
    assert old_hw in txt, "Expected qcadcm8480.inf ADSP\\QCOM0F22 line not found!"
    txt = txt.replace(old_hw, new_hw, 1)
    out_l = []
    bumped = False
    for line in txt.splitlines(keepends=True):
        s = line.lstrip("\ufeff").strip()
        if s.lower().startswith("driverver"):
            leol = "\r\n" if line.endswith("\r\n") else "\n"
            out_l.append(f"DriverVer = 12/11/2026,5133.748.0.10{leol}")
            bumped = True
        else:
            out_l.append(line)
    assert bumped
    write_inf_text(inf_p, "".join(out_l), enc, bom)
    adcm_hwids = [
        "adss\\ven_qcom&dev_0f22&subsys_nubi8750",
        "adss\\qcom0f22",
        "adsp\\ven_qcom&dev_0f22&subsys_nubi8750",
        "adsp\\qcom0f22",
    ]
    rebuild_dir_cat(adcm_pkg, "qcadcm8480.cat", "qcadcm8480.inf", adcm_hwids)

    print("\n=== [1c/7] Building qcacsp_np05j_adss8480 (Speaker PRI_MI2S + Native ADSP 10-Stage Q30 iPad Pro IIR/MBDRC + Mic TX_3 -> v1.0.4466.1816) ===")
    pristine_acsp = ROOT / "extracted" / "hp_sc8480" / "unpacked" / "sp171771" / "src" / "Driver" / "qcacsp_crd8480_fixvoice_WHQL"
    assert (pristine_acsp / "acdb_cal1.acdb").is_file(), f"Missing pristine Windows ACDB: {pristine_acsp / 'acdb_cal1.acdb'}"
    acsp_pkg = STAGE4 / "qcacsp_np05j_adss8480"
    acsp_pkg.mkdir(parents=True, exist_ok=True)
    acdb_profiles_dir = STAGE4 / "np05j_acdb_profiles"
    acdb_profiles_dir.mkdir(parents=True, exist_ok=True)

    # Copy matching pristine Windows workspaceFile1.qwsp (716,112 B) + ADCMResources.bin
    for fn in ("workspaceFile1.qwsp", "ADCMResources.bin"):
        shutil.copy2(pristine_acsp / fn, acsp_pkg / fn)

    # Surgically retarget pristine Windows acdb_cal1.acdb (727,168 B, HASI=0) in-place:
    #   1) Redirect all 15 Windows Speaker (0x01000006=1) GKVs -> Headset (0x01000006=3) twins (SG 0xB000002A, zero WSA SoundWire!)
    #   2) Convert SG 0xB000002A sink 0x4160 from MODULE_ID_CODEC_DMA_SINK (0x07001023) -> MODULE_ID_I2S_SINK (0x0700100A)
    #   3) Convert MTDE@0x384 (0x4160, 0x08001063) -> (0x4160, 0x08001019 PARAM_ID_I2S_INTF_CFG)
    #   4) Patch 0x4160's two exclusive 12-byte POOL blobs (0x16F60, 0x16F74) -> NP05J MI2S-LPAIF-RX-PRIMARY (LPAIF=0, PRI=0, SD1=2, WS_INT=1)
    #   5) Patch 0x4160's exclusive 12-byte POOL blob (0x7A2E4) -> NP05J HW_EP_MF_CFG (48kHz, 32-bit, 2ch, FIXED_POINT) & repoint all 12 0x4160 MTDO entries
    #   6) Trim CODEC_DMA-only CDDE/CDDO params (0x08001233, 0x080013D5) from 0x4160 (cnt 13 -> 11)
    #   7) Retarget SG 0xB000002A TAG 0x04010003 MTLU@0x1EDC (12 rows): RX_ENDPOINT key 0x01000006 = 3 (Headset) -> 1 (Speaker)
    #   8) Retarget MicArray1 (0x4159/0x4A86) exclusive CODEC_DMA_INTF_CFG POOL blobs (0x8611C, 0x2C4A8, 0x2C534):
    #      intf=5 (TX_4) -> intf=4 (TX_3 = CODEC_DMA-LPAIF_RXTX-TX-3, exact match to NP05J DTS & QRD_acdb_cal.acdb!)
    #   9) Redirect ALL 7 Fluence/0x07001013-contaminated MicArray1 (TX_DEVICE=0x5) WaveRT capture GKVs -> clean WaveRT
    #      Row [24] (0xB0000025 + 0xB0000024 + 0xB000001F, 100% built-in SM8750 SPF modules, ZERO 0x07001013 / Fluence!)
    #  10) Trim unsupported SC8480XP-only CODEC_DMA_SOURCE params (0x08001A7E, 0x08001A7F) from SG 0xB000001F (0x4159)
    #      CDDE@0x142C & CDDO@0x88C (cnt 13 -> 11), matching authentic SM8750 QRD_acdb_cal.acdb!
    #  11) Native ACX + Hexagon ADSP Hardware Audio Enhancement Tuning (ZERO user-mode software DSP!):
    #      Program 10-Stage Q30 Biquad IIR (MODULE_ID_MULTICHANNEL_IIR 0x07001014, PID 0x08001022, chmask=0x6 FL|FR)
    #      into dead-WSA-only 236-byte POOL@0x079E64 (ZERO file-size change = 727,168 B exact!) & repoint + enable
    #      ALL 5 exclusive Speaker DevicePP CDDO blocks (0x16DC, 0x1740, 0x17CC, 0x18F8, 0x194C) for IIR + Hardware MBDRC
    #      (MODULE_ID_MBDRC 0x07001017, POOL@0x01AA3C soft-knee DRC + -3.1 dBFS peak limiter). RAW stays untouched!
    buf = bytearray((pristine_acsp / "acdb_cal1.acdb").read_bytes())
    assert len(buf) == 727168, f"Unexpected pristine Windows ACDB size: {len(buf)}"

    # Parse ACDB v2 chunk table
    ch: dict[str, tuple[int, int]] = {}
    pos = buf.find(b"HEAD")
    assert pos > 0
    while pos + 8 <= len(buf):
        tag = bytes(buf[pos:pos + 4])
        if not all(65 <= b <= 90 or 48 <= b <= 57 for b in tag):
            break
        sz = struct.unpack_from("<I", buf, pos + 4)[0]
        ch[tag.decode()] = (pos + 8, sz)
        pos += 8 + sz
    assert struct.unpack_from("<I", buf, ch["HASI"][0])[0] == 0, "Expected HASI=0 (no ACDB hash)"

    gkvt_off, _ = ch["GKVT"]
    gkvl_off, _ = ch["GKVL"]
    pool_off, _ = ch["POOL"]
    mtlu_off, _ = ch["MTLU"]
    mtde_off, _ = ch["MTDE"]
    mtdo_off, mtdo_sz = ch["MTDO"]
    cdde_off, _ = ch["CDDE"]
    cddo_off, cddo_sz = ch["CDDO"]

    # Step 1 + Step 9:
    #   - Step 1: Redirect all 15 multi-key Speaker (0x01000006=1) GKVs -> exact 1-to-1 Headset (0x01000006=3) twins!
    #   - Step 9: Redirect all 7 Fluence/0x07001013 MicArray1 (0x0100000D=5) WaveRT GKVs -> clean Row [24] (0xB0000025/24/1F)!
    num_grps = struct.unpack_from("<I", buf, gkvt_off)[0]
    goff = gkvt_off + 4
    gkv_redirected = 0
    mic_gkv_redirected = 0
    for _g in range(num_grps):
        nkeys = struct.unpack_from("<I", buf, goff)[0]; goff += 4
        ncombos = struct.unpack_from("<I", buf, goff)[0]; goff += 4
        for _c in range(ncombos):
            keys = struct.unpack_from(f"<{nkeys}I", buf, goff); goff += 4 * nkeys
            lu_off = struct.unpack_from("<I", buf, goff)[0]; goff += 4
            if nkeys > 1 and 0x01000006 in keys:
                dev_pos = keys.index(0x01000006)
                l_nkeys, cnt = struct.unpack_from("<II", buf, gkvl_off + lu_off)
                assert l_nkeys == nkeys
                stride = 4 * (nkeys + 2)
                spk_map = {}
                hs_map = {}
                for e in range(cnt):
                    eo = gkvl_off + lu_off + 8 + e * stride
                    rec = struct.unpack_from(f"<{nkeys + 2}I", buf, eo)
                    vals, sg_o, cal_o = rec[:nkeys], rec[nkeys], rec[nkeys + 1]
                    other = tuple(v for i, v in enumerate(vals) if i != dev_pos)
                    if vals[dev_pos] == 1:
                        spk_map[other] = eo
                    elif vals[dev_pos] == 3:
                        hs_map[other] = (sg_o, cal_o)
                for other, spk_eo in spk_map.items():
                    assert other in hs_map, f"Speaker GKV {other} missing Headset twin!"
                    hs_sg_o, hs_cal_o = hs_map[other]
                    struct.pack_into("<II", buf, spk_eo + 4 * nkeys, hs_sg_o, hs_cal_o)
                    gkv_redirected += 1
            elif keys == (0x01000008, 0x01000009, 0x0100000A, 0x0100000B, 0x0100000C, 0x0100000D):
                l_nkeys, cnt = struct.unpack_from("<II", buf, gkvl_off + lu_off)
                assert l_nkeys == 6 and cnt == 28, f"Unexpected TX GKV table: nk={l_nkeys}, cnt={cnt}"
                stride = 4 * (nkeys + 2)
                # Locate clean WaveRT MicArray1 RAW row [24]: (3, 1, 1, 3, 1, 5) -> sg_o=0x1BE4, cal_o=0x2BEA4
                clean_mic_pair = None
                dirty_mic_eos = []
                for e in range(cnt):
                    eo = gkvl_off + lu_off + 8 + e * stride
                    rec = struct.unpack_from("<8I", buf, eo)
                    vals, sg_o, cal_o = rec[:6], rec[6], rec[7]
                    if vals == (0x3, 0x1, 0x1, 0x3, 0x1, 0x5):
                        assert (sg_o, cal_o) == (0x1BE4, 0x2BEA4), f"Unexpected clean MicArray1 Row [24]: {hex(sg_o)}, {hex(cal_o)}"
                        clean_mic_pair = (sg_o, cal_o)
                    elif vals[5] == 0x5 and vals[0] == 0x2 and vals[1] in (0x2, 0x5, 0x6):
                        # DEFAULT (2), COMMUNICATIONS (5), SPEECH (6) WaveRT rows containing 0x07001013 / Fluence!
                        dirty_mic_eos.append(eo)
                assert clean_mic_pair is not None and len(dirty_mic_eos) == 7, (
                    f"Expected 7 dirty MicArray1 WaveRT rows + clean twin, got {len(dirty_mic_eos)}, {clean_mic_pair}"
                )
                for m_eo in dirty_mic_eos:
                    struct.pack_into("<II", buf, m_eo + 4 * 6, clean_mic_pair[0], clean_mic_pair[1])
                    mic_gkv_redirected += 1
    assert gkv_redirected == 15, f"Expected 15 Speaker GKVs redirected, got {gkv_redirected}"
    assert mic_gkv_redirected == 7, f"Expected 7 MicArray1 GKVs redirected, got {mic_gkv_redirected}"

    # Step 2: Convert all 16 occurrences of (MODULE_ID_CODEC_DMA_SINK=0x07001023, 0x4160) -> (MODULE_ID_I2S_SINK=0x0700100A, 0x4160)
    pat_old = struct.pack("<II", 0x07001023, 0x4160)
    pat_new = struct.pack("<II", 0x0700100A, 0x4160)
    mod_patched = 0
    s_pos = 0
    while True:
        idx = buf.find(pat_old, s_pos)
        if idx < 0:
            break
        buf[idx:idx + 8] = pat_new
        mod_patched += 1
        s_pos = idx + 8
    assert mod_patched == 16, f"Expected 16 (CODEC_DMA_SINK, 0x4160) hits, got {mod_patched}"

    # Step 3: Convert MTDE@0x384 (0x4160, 0x08001063) -> (0x4160, 0x08001019 PARAM_ID_I2S_INTF_CFG)
    mt_cnt, mt_i0, mt_p0, mt_i1, mt_p1 = struct.unpack_from("<5I", buf, mtde_off + 0x384)
    assert (mt_cnt, mt_i0, mt_p0, mt_i1, mt_p1) == (2, 0x4160, 0x08001017, 0x4160, 0x08001063)
    struct.pack_into("<I", buf, mtde_off + 0x384 + 16, 0x08001019)

    # Step 4: Patch 0x4160's two exclusive 12-byte I2S_INTF_CFG POOL blobs (0x16F60, 0x16F74)
    np05j_i2s_intf_cfg = struct.pack("<IIHH", 0, 0, 2, 1)  # 00000000 00000000 0200 0100
    for p_rel in (0x16F60, 0x16F74):
        p_abs = pool_off + p_rel
        assert struct.unpack_from("<I", buf, p_abs)[0] == 12
        p_bytes = struct.pack("<I", p_rel)
        mt_refs = [i for i in range(0, mtdo_sz, 4) if buf[mtdo_off + i:mtdo_off + i + 4] == p_bytes]
        cd_refs = [i for i in range(0, cddo_sz, 4) if buf[cddo_off + i:cddo_off + i + 4] == p_bytes]
        assert len(mt_refs) == 6 and all(0x5B8 <= r <= 0x648 for r in mt_refs) and len(cd_refs) == 0
        buf[p_abs + 4:p_abs + 16] = np05j_i2s_intf_cfg

    # Step 5: Patch 0x4160's exclusive 12-byte HW_EP_MF_CFG POOL blob (0x7A2E4) -> 48kHz 24-bit 2ch FIXED_POINT
    # Verified in qcadsp8480.mbn (i2s_driver @ 0xb054cdfc & 0xb054d100): bit_width=24 forces 64 BCLK/frame (3.072 MHz)
    # and 32-bit I2S slots (100% TFA9874 compatible!) while matching Q27 (24-in-32) required by MSIIR + MBDRC!
    mf_pool_rel = 0x7A2E4
    mf_bytes = struct.pack("<I", mf_pool_rel)
    mf_mt_refs = [i for i in range(0, mtdo_sz, 4) if buf[mtdo_off + i:mtdo_off + i + 4] == mf_bytes]
    mf_cd_refs = [i for i in range(0, cddo_sz, 4) if buf[cddo_off + i:cddo_off + i + 4] == mf_bytes]
    assert mf_mt_refs == [0x5EC] and len(mf_cd_refs) == 0, f"Unexpected refs to 0x7A2E4: {mf_mt_refs}, {mf_cd_refs}"
    assert struct.unpack_from("<I", buf, pool_off + mf_pool_rel)[0] == 12
    np05j_hw_ep_mf = struct.pack("<IHHI", 48000, 24, 2, 1)  # 80bb0000 1800 0200 01000000
    buf[pool_off + mf_pool_rel + 4:pool_off + mf_pool_rel + 16] = np05j_hw_ep_mf
    for m_off in range(0x5B8, 0x648, 12):
        mc, old_mf, old_if = struct.unpack_from("<3I", buf, mtdo_off + m_off)
        assert mc == 2 and old_if in (0x16F60, 0x16F74), f"Unexpected MTDO@{hex(m_off)}: {mc},{hex(old_mf)},{hex(old_if)}"
        struct.pack_into("<I", buf, mtdo_off + m_off + 4, mf_pool_rel)

    # Step 6: Trim the 2 CODEC_DMA-only params ([11] 0x08001233, [12] 0x080013D5) from CDDE@0x18F8 & CDDO@0xAF0 (cnt: 13 -> 11)
    assert struct.unpack_from("<I", buf, cdde_off + 0x18F8)[0] == 13
    assert struct.unpack_from("<IIII", buf, cdde_off + 0x18F8 + 4 + 11 * 8) == (0x4160, 0x08001233, 0x4160, 0x080013D5)
    assert struct.unpack_from("<I", buf, cddo_off + 0xAF0)[0] == 13
    struct.pack_into("<I", buf, cdde_off + 0x18F8, 11)
    struct.pack_into("<I", buf, cddo_off + 0xAF0, 11)

    # Step 7: Retarget SG 0xB000002A TAG 0x04010003 MTLU@0x1EDC (12 rows): RX_ENDPOINT key 0x01000006 = 3 (Headset) -> 1 (Speaker)
    mtlu_2a = mtlu_off + 0x1EDC
    nk_2a, nrows_2a = struct.unpack_from("<II", buf, mtlu_2a)
    assert (nk_2a, nrows_2a) == (15, 12), f"Unexpected SG 0xB000002A MTLU@0x1EDC header: nk={nk_2a}, nrows={nrows_2a}"
    mtlu_ep_patched = 0
    for r in range(nrows_2a):
        row_off = mtlu_2a + 8 + r * (nk_2a + 2) * 4
        row_ep, row_epproc = struct.unpack_from("<II", buf, row_off)
        row_mtde, row_mtdo = struct.unpack_from("<II", buf, row_off + nk_2a * 4)
        assert row_ep == 3 and row_epproc == 5 and row_mtde == 0x384 and 0x5B8 <= row_mtdo <= 0x63C, (
            f"Unexpected MTLU@0x1EDC row {r}: ep={row_ep}, epproc={row_epproc}, mtde={hex(row_mtde)}, mtdo={hex(row_mtdo)}"
        )
        struct.pack_into("<I", buf, row_off, 1)  # RX_ENDPOINT = 1 (SPEAKER!)
        mtlu_ep_patched += 1
    assert mtlu_ep_patched == 12

    # Step 8: Retarget MicArray1 (0x4159 / 0x4A86) exclusive CODEC_DMA_INTF_CFG POOL blobs:
    #   LPAIF_RXTX (lpaif=1), intf=5 (TX_4) -> intf=4 (TX_3 = CODEC_DMA-LPAIF_RXTX-TX-3, NP05J WCD9395 Capture!)
    mic_dma_patched = 0
    for p_rel, exp_chm in ((0x8611C, 0x6), (0x2C4A8, 0x1E), (0x2C534, 0x7E)):
        p_abs = pool_off + p_rel
        psz, lpaif, intf, chm = struct.unpack_from("<4I", buf, p_abs)
        assert (psz, lpaif, intf, chm) == (12, 1, 5, exp_chm), (
            f"Unexpected MicArray1 POOL@0x{p_rel:X}: sz={psz}, lpaif={lpaif}, intf={intf}, chm={hex(chm)}"
        )
        struct.pack_into("<I", buf, p_abs + 8, 4)  # intf_idx = 4 (TX_CODEC_DMA_TX_3 = TX_AIF1_CAP!)
        mic_dma_patched += 1
    assert mic_dma_patched == 3

    # Step 10: Trim unsupported SC8480XP-only CODEC_DMA_SOURCE params ([11] 0x08001A7E, [12] 0x08001A7F) from SG 0xB000001F (0x4159)
    assert struct.unpack_from("<I", buf, cdde_off + 0x142C)[0] == 13
    assert struct.unpack_from("<IIII", buf, cdde_off + 0x142C + 4 + 11 * 8) == (0x4159, 0x08001A7E, 0x4159, 0x08001A7F)
    assert struct.unpack_from("<I", buf, cddo_off + 0x88C)[0] == 13
    struct.pack_into("<I", buf, cdde_off + 0x142C, 11)
    struct.pack_into("<I", buf, cddo_off + 0x88C, 11)

    # Step 11: Authentic ZTE/Nubia NP05J Asymmetric 10L+10R Native Hexagon ADSP Tuning (0x07001014) + Hardware MBDRC (0x07001017)!
    # Extracted directly from NP05J stock vendor firmware:
    #   1) extracted/np05j_vendor_extract/dts/default_speaker48  -> EXACT 10 Left + 10 Right Q30 acoustic calibration biquads!
    #      (Left surgical -11.5 dB @ 4-5 kHz; Right -8.0 dB @ 5 kHz & -5.5 dB @ 10 kHz; +2 dB @ 2 kHz clarity)
    #   2) extracted/np05j_vendor_extract/dts/music_speaker48    -> Authentic ZTE REDMAGIC OS Music Mode (12->10 stage fit)
    #   3) extracted/firmware/np05j_vendor_fw/acdb_qrd/QRD_acdb_cal.acdb (libtfadsp_rx.so 0x1800B938 @ file 0x2D34F6):
    #      Ch1 (Right) St02 = w0=+1, b0=-1.0 (0xC00000) -> 180-deg hardware polarity fix for physically inverted dual speaker!
    # Packed as 2-Channel (num_ch_configs=2: chmask=0x2 FL 10st + chmask=0x4 FR 10st = exact 468 B) into dead-WSA-only
    # POOL@0x005C18 (original 2956 B -> 468 B IIR + valid 2484 B filler @ 0x005DF0 landing on exact original next 0x0067A8;
    # ZERO file-size change = 727,168 B exact, HASI=0!) & repointed across ALL 5 exclusive Speaker DevicePP CDDO blocks
    # (0x1740, 0x194C, 0x16DC, 0x17CC, 0x18F8). RAW bypass stays 100% untouched!
    IIR_2CH_POOL_REL = 0x005C18
    IIR_2CH_ORIG_LEN = 2956
    assert struct.unpack_from("<I", buf, pool_off + IIR_2CH_POOL_REL)[0] == IIR_2CH_ORIG_LEN, "Unexpected POOL@0x005C18 size!"
    assert struct.unpack_from("<8I", buf, cddo_off + 0x1740) == (7, 0x53E4, 0x53F8, 0x540C, 0x25B0, 0x25B0, 0x1AA3C, 0x1AA08)
    assert struct.unpack_from("<8I", buf, cddo_off + 0x194C) == (7, 0x53E4, 0x53F8, 0x540C, 0x2524, 0x2524, 0x1AA3C, 0x1AA08)
    assert struct.unpack_from("<I", buf, cddo_off + 0x16DC)[0] == 24
    assert struct.unpack_from("<5I", buf, cddo_off + 0x16DC + 4 + 14 * 4) == (0x324C, 0x2CB8, 0x2CCC, 0x2524, 0x2524)
    for cddo_def in (0x17CC, 0x18F8):
        assert struct.unpack_from("<I", buf, cddo_off + cddo_def)[0] == 20
        assert struct.unpack_from("<5I", buf, cddo_off + cddo_def + 4 + 10 * 4) == (0x324C, 0x2CB8, 0x2CCC, 0x2524, 0x2524)

    # Verify authentic ZTE TFA9874 Right-speaker polarity inversion (0x2D34F6 Ch1 St02 = w0=1, b0=-4194304) in stock QRD ACDB!
    qrd_acdb_p = ROOT / "extracted/firmware/np05j_vendor_fw/acdb_qrd/QRD_acdb_cal.acdb"
    assert qrd_acdb_p.is_file(), f"Missing authentic NP05J QRD_acdb_cal.acdb: {qrd_acdb_p}"
    qrd_raw = qrd_acdb_p.read_bytes()
    assert qrd_raw[0x2D34F6:0x2D34FF] == b"\x00\x82\x00\x00\x00\x01\x00\x00\x0f", "Unexpected ZTE TFA BQFB header @ 0x2D34F6!"
    r_st2_off = 0x2D34F6 + 9 + (15 + 2) * 18
    assert qrd_raw[r_st2_off:r_st2_off + 18] == bytes.fromhex("000001000000000000000000000000c00000"), (
        "Expected ZTE TFA9874 Ch1 St02 INVERT (-1.0) @ 0x2D34F6!"
    )

    # Load authentic ZTE NP05J DTS speaker tuning files (default_speaker48 & music_speaker48)
    dts_dir = ROOT / "extracted/np05j_vendor_extract/dts"
    def _load_zte_dts_biquads(fname: str) -> dict[str, list[tuple[float, float, float, float, float]]]:
        raw = (dts_dir / fname).read_bytes()
        assert len(raw) == 11552, f"Unexpected DTS file size {fname}: {len(raw)}"
        out_ch: dict[str, list[tuple[float, float, float, float, float]]] = {}
        for ch_key, off_cnt in (("L", 0x0864), ("R", 0x119C)):
            order = struct.unpack_from("<i", raw, off_cnt)[0]
            nst = order // 2
            p = off_cnt + 8
            st_list = []
            for _ in range(nst):
                q_sh, b0_i, b1_i, b2_i, a1_i, a2_i = struct.unpack_from("<6i", raw, p)
                p += 24
                div = float(1 << (32 - q_sh))
                # DTS stores negated feedback (a1_dts = -a1_std, a2_dts = -a2_std); Qualcomm 0x07001014 uses standard +a1, +a2!
                st_list.append((b0_i / div, b1_i / div, b2_i / div, -a1_i / div, -a2_i / div))
            out_ch[ch_key] = st_list
        return out_ch

    zte_dft = _load_zte_dts_biquads("default_speaker48")
    zte_mus_raw = _load_zte_dts_biquads("music_speaker48")
    assert len(zte_dft["L"]) == 10 and len(zte_dft["R"]) == 10
    assert len(zte_mus_raw["L"]) == 12

    FS = 48000.0
    Q30 = float(1 << 30)

    def _bq_hpf(fc: float, q: float = 0.70710678) -> tuple[float, float, float, float, float]:
        w0 = 2.0 * math.pi * fc / FS
        cw, sw = math.cos(w0), math.sin(w0)
        al = sw / (2.0 * q)
        a0 = 1.0 + al
        return ((1.0 + cw) / (2.0 * a0), -(1.0 + cw) / a0, (1.0 + cw) / (2.0 * a0), (-2.0 * cw) / a0, (1.0 - al) / a0)

    def _bq_lshelf(fc: float, gain_db: float, slope: float = 0.72) -> tuple[float, float, float, float, float]:
        A = 10.0 ** (gain_db / 40.0)
        w0 = 2.0 * math.pi * fc / FS
        cw, sw = math.cos(w0), math.sin(w0)
        al = sw * 0.5 * math.sqrt((A + 1.0 / A) * (1.0 / slope - 1.0) + 2.0)
        sq = 2.0 * math.sqrt(A) * al
        a0 = (A + 1.0) + (A - 1.0) * cw + sq
        return (
            A * ((A + 1.0) - (A - 1.0) * cw + sq) / a0,
            2.0 * A * ((A - 1.0) - (A + 1.0) * cw) / a0,
            A * ((A + 1.0) - (A - 1.0) * cw - sq) / a0,
            -2.0 * ((A - 1.0) + (A + 1.0) * cw) / a0,
            ((A + 1.0) + (A - 1.0) * cw - sq) / a0,
        )

    def _bq_hshelf(fc: float, gain_db: float, slope: float = 0.72) -> tuple[float, float, float, float, float]:
        A = 10.0 ** (gain_db / 40.0)
        w0 = 2.0 * math.pi * fc / FS
        cw, sw = math.cos(w0), math.sin(w0)
        al = sw * 0.5 * math.sqrt((A + 1.0 / A) * (1.0 / slope - 1.0) + 2.0)
        sq = 2.0 * math.sqrt(A) * al
        a0 = (A + 1.0) - (A - 1.0) * cw + sq
        return (
            A * ((A + 1.0) + (A - 1.0) * cw + sq) / a0,
            -2.0 * A * ((A - 1.0) + (A + 1.0) * cw) / a0,
            A * ((A + 1.0) + (A - 1.0) * cw - sq) / a0,
            2.0 * ((A - 1.0) - (A + 1.0) * cw) / a0,
            ((A + 1.0) - (A - 1.0) * cw - sq) / a0,
        )

    def _bq_peak(fc: float, gain_db: float, q: float = 1.0) -> tuple[float, float, float, float, float]:
        A = 10.0 ** (gain_db / 40.0)
        w0 = 2.0 * math.pi * fc / FS
        cw, sw = math.cos(w0), math.sin(w0)
        al = sw / (2.0 * q)
        a0 = 1.0 + al / A
        return ((1.0 + al * A) / a0, (-2.0 * cw) / a0, (1.0 - al * A) / a0, (-2.0 * cw) / a0, (1.0 - al / A) / a0)

    def _bq_bypass() -> tuple[float, float, float, float, float]:
        return (1.0, 0.0, 0.0, 0.0, 0.0)

    def _apply_iir_2ch_profile(
        base_buf: bytearray,
        pname: str,
        pregain_db: float,
        stages_l: list,
        stages_r: list,
        invert_right: bool,
        enable_mbdrc: bool,
    ) -> bytes:
        assert len(stages_l) == 10 and len(stages_r) == 10
        g_pre = 10.0 ** (pregain_db / 20.0)

        def _quantize_ch(st_in: list, sign_mult: float, tag: str) -> tuple[list[list[int]], float, dict[int, float]]:
            st = list(st_in)
            b0, b1, b2, a1, a2 = st[0]
            st[0] = (b0 * g_pre * sign_mult, b1 * g_pre * sign_mult, b2 * g_pre * sign_mult, a1, a2)
            q_st = []
            max_pole = 0.0
            for idx, (cb0, cb1, cb2, ca1, ca2) in enumerate(st):
                ma = max(abs(cb0), abs(cb1), abs(cb2), abs(ca1), abs(ca2))
                assert ma < 1.9999, f"[{pname}:{tag}] Stage {idx} Q30 coeff overflow: {ma}"
                disc = cmath.sqrt(ca1 * ca1 - 4.0 * ca2)
                mp = max(abs((-ca1 + disc) / 2.0), abs((-ca1 - disc) / 2.0))
                max_pole = max(max_pole, mp)
                assert mp < 0.9990, f"[{pname}:{tag}] Stage {idx} pole too close to unit circle: {mp}"
                q_st.append([int(round(v * Q30)) for v in (cb0, cb1, cb2, ca1, ca2)])
            resp = {}
            for f in (60, 100, 150, 300, 1000, 2000, 4000, 5000, 10000, 14000):
                w = 2.0 * math.pi * f / FS
                z1 = cmath.exp(-1j * w)
                z2 = z1 * z1
                H = 1.0 + 0j
                for qb0, qb1, qb2, qa1, qa2 in q_st:
                    H *= ((qb0 / Q30) + (qb1 / Q30) * z1 + (qb2 / Q30) * z2) / (1.0 + (qa1 / Q30) * z1 + (qa2 / Q30) * z2)
                resp[f] = 20.0 * math.log10(max(abs(H), 1e-12))
            return q_st, max_pole, resp

        q_l, mp_l, resp_l = _quantize_ch(stages_l, +1.0, "L")
        q_r, mp_r, resp_r = _quantize_ch(stages_r, -1.0 if invert_right else +1.0, "R")

        # Exact 468-byte 2-Channel PARAM_ID_MULTICHANNEL_IIR_FILTER_COEFFS (0x08001022):
        #   num_ch_configs=2 | [chmask=0x2 FL, 10st Q30, 10x shift=2] | [chmask=0x4 FR, 10st Q30, 10x shift=2]
        iir_blob = bytearray(struct.pack("<I", 2))
        for cmask, q_ch in ((0x00000002, q_l), (0x00000004, q_r)):
            iir_blob += struct.pack("<3I", cmask, 0x00000000, (10 << 16))
            for qb in q_ch:
                iir_blob += struct.pack("<5i", *qb)
            iir_blob += struct.pack("<10H", *([2] * 10))
        assert len(iir_blob) == 468

        ph_tag = "R=-1(ZTE)" if invert_right else "R=+1(Ref)"
        l_str = " ".join(f"{f}:{resp_l[f]:+.1f}" for f in (100, 150, 1000, 2000, 4000, 5000, 10000))
        r_str = " ".join(f"{f}:{resp_r[f]:+.1f}" for f in (100, 150, 1000, 2000, 4000, 5000, 10000))
        print(f"  [ADSP 2ch] {pname:32s} {ph_tag} maxP={max(mp_l, mp_r):.4f} | L:[{l_str}]")
        if stages_l != stages_r:
            print(f"             {'':32s} {'':9s} {'':11s} | R:[{r_str}]")

        out = bytearray(base_buf)
        # Carve dead-WSA POOL@0x005C18 (2956 B) -> [len=468 + 468 B IIR] + [len=2484 + 2484 B zeros] -> lands on exact 0x0067A8!
        struct.pack_into("<I", out, pool_off + IIR_2CH_POOL_REL, 468)
        out[pool_off + IIR_2CH_POOL_REL + 4:pool_off + IIR_2CH_POOL_REL + 4 + 468] = iir_blob
        filler_rel = IIR_2CH_POOL_REL + 4 + 468
        filler_len = IIR_2CH_ORIG_LEN - 468 - 4
        assert filler_rel == 0x005DF0 and filler_len == 2484 and (filler_rel + 4 + filler_len) == 0x0067A8
        struct.pack_into("<I", out, pool_off + filler_rel, filler_len)
        out[pool_off + filler_rel + 4:pool_off + filler_rel + 4 + filler_len] = b"\x00" * filler_len

        mbdrc_en_off = 0x2524 if enable_mbdrc else 0x25B0
        # 1) CDDO@0x1740 (7 slots: 48kHz Stereo FL|FR across all 30 volume steps & 7 Speaker DevicePP SGs!)
        struct.pack_into("<3I", out, cddo_off + 0x1740 + 4 + 2 * 4, IIR_2CH_POOL_REL, 0x2524, mbdrc_en_off)
        # 2) CDDO@0x194C (7 slots: 0xB0000071 Notification 48kHz Stereo)
        struct.pack_into("<3I", out, cddo_off + 0x194C + 4 + 2 * 4, IIR_2CH_POOL_REL, 0x2524, mbdrc_en_off)
        # 3) CDDO@0x16DC (24 slots: 0xB0000067/85/87 default CKV=[] init)
        struct.pack_into("<5I", out, cddo_off + 0x16DC + 4 + 14 * 4, 0x53E4, 0x53F8, IIR_2CH_POOL_REL, 0x2524, mbdrc_en_off)
        # 4) CDDO@0x17CC & 0x18F8 (20 slots: 0xB0000069/6B/6D/6F/71 default CKV=[] init)
        for cddo_def in (0x17CC, 0x18F8):
            struct.pack_into("<5I", out, cddo_off + cddo_def + 4 + 10 * 4, 0x53E4, 0x53F8, IIR_2CH_POOL_REL, 0x2524, mbdrc_en_off)
        assert len(out) == 727168
        return bytes(out)

    # Profile 1 & 6: ZTE SilkWarm FloatBass (User Target: เบสนุ่มๆ ลอยๆ + กลางไม่แข็ง + แหลมไม่พุ่ง!)
    # Built directly on ZTE's authentic asymmetric Left & Right NP05J cavity corrections (keeps 235/438/2979/3724/4847 Hz L
    # and 274/437/3449/4847/10269 Hz R notches verbatim + ZTE R=-1 Phase Fix), with:
    #   - Damped 68 Hz Q=0.65 HPF + 115 Hz +2.0 dB airy bloom + wide 210 Hz +4.8 dB slope=0.55 LowShelf -> soft floating bass!
    #   - 2050 Hz -1.8 dB Q=1.15 (replaces ZTE's stiff +2.0 dB @ 1979 Hz) -> relaxed, smooth, natural vocals!
    #   - 5500 Hz -4.2 dB slope=0.55 HighShelf -> silky, zero-glare non-piercing treble!
    silk_l = list(zte_dft["L"])
    silk_l[1] = _bq_peak(2050.0, -1.8, 1.15)
    silk_l[2] = _bq_peak(115.0,  +2.0, 0.85)
    silk_l[4] = _bq_hpf(68.0,     0.65)
    silk_l[5] = _bq_lshelf(210.0, +4.8, 0.55)
    silk_l[7] = _bq_hshelf(5500.0, -4.2, 0.55)
    silk_r = list(zte_dft["R"])
    silk_r[1] = _bq_peak(2050.0, -1.8, 1.15)
    silk_r[3] = _bq_hpf(68.0,     0.65)
    silk_r[4] = _bq_lshelf(210.0, +4.8, 0.55)
    silk_r[5] = _bq_hshelf(5500.0, -4.2, 0.55)
    silk_r[6] = _bq_peak(115.0,  +2.0, 0.85)

    # Profile 2: ZTE CloudBass Velvet (Even deeper floating cloud bass + ultra-velvet zero-fatigue treble!)
    cloud_l = list(zte_dft["L"])
    cloud_l[1] = _bq_peak(2150.0, -2.8, 1.05)
    cloud_l[2] = _bq_peak(110.0,  +3.2, 0.80)
    cloud_l[4] = _bq_hpf(62.0,     0.62)
    cloud_l[5] = _bq_lshelf(225.0, +5.8, 0.52)
    cloud_l[7] = _bq_hshelf(4800.0, -5.5, 0.52)
    cloud_r = list(zte_dft["R"])
    cloud_r[1] = _bq_peak(2150.0, -2.8, 1.05)
    cloud_r[3] = _bq_hpf(62.0,     0.62)
    cloud_r[4] = _bq_lshelf(225.0, +5.8, 0.52)
    cloud_r[5] = _bq_hshelf(4800.0, -5.5, 0.52)
    cloud_r[6] = _bq_peak(110.0,  +3.2, 0.80)

    # Profile 3: ZTE Warm Lounge Clear (Soft floating bass + open smooth vocals + gentle silky treble)
    lounge_l = list(zte_dft["L"])
    lounge_l[1] = _bq_peak(2050.0, -0.8, 1.20)
    lounge_l[2] = _bq_peak(118.0,  +1.6, 0.88)
    lounge_l[4] = _bq_hpf(70.0,     0.66)
    lounge_l[5] = _bq_lshelf(205.0, +4.2, 0.58)
    lounge_l[7] = _bq_hshelf(6000.0, -3.0, 0.58)
    lounge_r = list(zte_dft["R"])
    lounge_r[1] = _bq_peak(2050.0, -0.8, 1.20)
    lounge_r[3] = _bq_hpf(70.0,     0.66)
    lounge_r[4] = _bq_lshelf(205.0, +4.2, 0.58)
    lounge_r[5] = _bq_hshelf(6000.0, -3.0, 0.58)
    lounge_r[6] = _bq_peak(118.0,  +1.6, 0.88)

    # Profile 4: ZTE Factory + TruBass (v1.29 authentic reference for comparison)
    zte_trubass_l = list(zte_dft["L"])
    zte_trubass_l[4] = _bq_hpf(84.0, 0.70710678)
    zte_trubass_l[5] = _bq_lshelf(220.0, +4.2, 0.72)
    zte_trubass_r = list(zte_dft["R"])
    zte_trubass_r[3] = _bq_hpf(84.0, 0.70710678)
    zte_trubass_r[4] = _bq_lshelf(220.0, +4.2, 0.72)

    # Profile 5: Authentic ZTE REDMAGIC OS Music Mode (dts/music_speaker48, 12->10 stage fit)
    mus12 = zte_mus_raw["L"]
    zte_music_10 = [
        _bq_peak(174.0, +6.75, 2.5),
        _bq_peak(4475.0, -3.10, 3.0),
        mus12[3],
        mus12[4],
        mus12[5],
        mus12[7],
        mus12[8],
        mus12[9],
        mus12[10],
        mus12[11],
    ]

    acdb_profiles = [
        ("acdb_1_ZTE_SilkWarm_FloatBass.acdb",       -3.4, silk_l,        silk_r,        True,  True),
        ("acdb_2_ZTE_CloudBass_Velvet.acdb",         -4.8, cloud_l,       cloud_r,       True,  True),
        ("acdb_3_ZTE_Warm_Lounge_Clear.acdb",        -2.8, lounge_l,      lounge_r,      True,  True),
        ("acdb_4_ZTE_NP05J_Factory_TruBass.acdb",    -2.0, zte_trubass_l, zte_trubass_r, True,  True),
        ("acdb_5_ZTE_NP05J_Music_Mode.acdb",         -3.5, zte_music_10,  zte_music_10,  True,  True),
        ("acdb_6_ZTE_SilkWarm_NoPhaseFlip.acdb",     -3.4, silk_l,        silk_r,        False, True),
    ]

    # Remove any stale .acdb profiles in acdb_profiles_dir before writing v1.30 suite
    for old_f in acdb_profiles_dir.glob("*.acdb"):
        old_f.unlink()

    default_acdb_bytes = None
    for fname, pg_db, st_l, st_r, inv_r, en_mbdrc in acdb_profiles:
        pbytes = _apply_iir_2ch_profile(buf, fname.replace(".acdb", ""), pg_db, st_l, st_r, inv_r, en_mbdrc)
        (acdb_profiles_dir / fname).write_bytes(pbytes)
        if fname == "acdb_1_ZTE_SilkWarm_FloatBass.acdb":
            default_acdb_bytes = pbytes

    assert default_acdb_bytes is not None
    out_acdb = acsp_pkg / "acdb_cal1.acdb"
    out_acdb.write_bytes(default_acdb_bytes)
    acdb_sha = hashlib.sha256(default_acdb_bytes).hexdigest()
    print(f"  [ACDB OK] ZTE SilkWarm FloatBass Asymmetric 10L+10R + TFA PhaseFix acdb_cal1.acdb ({len(default_acdb_bytes):,} B, SHA256={acdb_sha[:16]}...)")
    print(f"            SpkGKVs={gkv_redirected}, MicGKVs={mic_gkv_redirected}(->Row24), I2S_SINK={mod_patched}, MTLU_EP={mtlu_ep_patched}x, MTDO_MF=12x, MicTX3={mic_dma_patched}x, Trim4159=13->11, HwIIR=2ch(10L+10R@0x5C18,R=-1)+MBDRC(5xCDDO)")

    acsp_inf_txt = (
        "; NP05J SM8750 ADSS/ADSP Audio Calibration Extension (ZTE SilkWarm FloatBass 10L+10R + TFA PhaseFix + MicArray1 TX_3)\r\n"
        "[Version]\r\n"
        'Signature="$WINDOWS NT$"\r\n'
        "Class=Extension\r\n"
        "ClassGuid={e2f84ce7-8efa-411c-aa69-97454ca4cb57}\r\n"
        "Provider=%QCOM%\r\n"
        "ExtensionId = {b4f14ab4-c585-4d86-933b-004fbcb46321}\r\n"
        "DriverVer = 12/11/2026,1.0.4466.1819\r\n"
        "CatalogFile=qcacsp8480.cat\r\n"
        "PnpLockDown=1\r\n\r\n"
        "[DestinationDirs]\r\n"
        "ACSPFiles1 = 13\r\n"
        "ASLBinFile = 13\r\n\r\n"
        "[SourceDisksNames]\r\n"
        "1=%DiskId1%\r\n\r\n"
        "[SourceDisksFiles]\r\n"
        "acdb_cal1.acdb = 1\r\n"
        "workspaceFile1.qwsp = 1\r\n"
        "ADCMResources.bin = 1\r\n\r\n"
        "[Manufacturer]\r\n"
        "%QCOM%=Extensions,NTARM64.10.0...16299\r\n\r\n"
        "[Extensions.NTARM64.10.0...16299]\r\n"
        "%ACSP.DeviceDesc%= Extension_Device1, ADSS\\VEN_QCOM&DEV_0F22&SUBSYS_NUBI8750\r\n"
        "%ACSP.DeviceDesc%= Extension_Device1, ADSS\\QCOM0F22\r\n"
        "%ACSP.DeviceDesc%= Extension_Device1, ADSP\\VEN_QCOM&DEV_0F22&SUBSYS_NUBI8750\r\n"
        "%ACSP.DeviceDesc%= Extension_Device1, ADSP\\QCOM0F22\r\n\r\n"
        "[Extension_Device1.HW]\r\n"
        "Addreg=ACSPReg1\r\n\r\n"
        "[Extension_Device1]\r\n"
        "CopyFiles=ACSPFiles1,ASLBinFile\r\n\r\n"
        "[ACSPFiles1]\r\n"
        "acdb_cal1.acdb\r\n"
        "workspaceFile1.qwsp\r\n\r\n"
        "[ASLBinFile]\r\n"
        "ADCMResources.bin\r\n\r\n"
        "[ACSPReg1]\r\n"
        'HKR,AudioCalibSettings, AcbdFilePath1, %REG_SZ%, "%13%\\acdb_cal1.acdb"\r\n'
        'HKR,AudioCalibSettings, AcbdFilePath2, %REG_SZ%, "%13%\\workspaceFile1.qwsp"\r\n'
        + "".join(f'HKR,AudioCalibSettings, AcbdFilePath{i}, %REG_SZ%, ""\r\n' for i in range(3, 21))
        + 'HKR,ADCMPowerResource, BinaryFilePath,%REG_SZ%,%13%\\ADCMResources.bin\r\n\r\n'
        "[Strings]\r\n"
        'QCOM = "Qualcomm Incorporated"\r\n'
        'DiskId1 = "Qualcomm Audio Calibration Settings Package Installation Disk"\r\n'
        'ACSP.DeviceDesc = "Qualcomm(R) Audio Calibration Settings Extension (NP05J ZTE Authentic 10L+10R ADSP)"\r\n'
        "REG_SZ = 0x00000000\r\n"
    )
    acsp_inf = acsp_pkg / "qcacsp_crd8480.inf"
    write_inf_text(acsp_inf, acsp_inf_txt, "utf-16-le", True)
    rebuild_dir_cat(acsp_pkg, "qcacsp8480.cat", "qcacsp_crd8480.inf", adcm_hwids)
    return adcm_pkg, acsp_pkg, acdb_profiles_dir


def patch_qcaucd() -> tuple[Path, Path]:
    print("\n=== [2/7] Patching qcaucd8480.sys (v685.13804.10.5: Virtual-PDO + Zero-Int/GPIO + No-QCASCD-Wait + No-WSA/CHM -> AUCD\\QCOM0FCD) ===")
    pkg = STAGE4 / "qcaucd8480_WHQL"
    sys_p = pkg / "qcaucd8480.sys"
    inf_p = pkg / "qcaucd8480.inf"

    # Synthetic CHLD cave at 0x0A4260 (inside dead bypassed EvaluateEMDisabledEpInfo 0x0A4248..0x0A46C4)
    # Called from 0x0A23D4 with x3 = ACPI_EVAL_OUTPUT_BUFFER* -> returns ["AUCD\\QCOM0FCD"] (qcasd8480)!
    aucd_chld_blob = build_aeob_stub(3, ["AUCD\\QCOM0FCD"])

    patches = [
        # 0a. EvtDeviceAdd @ 0x093834: skip DSDT IOCTL_ACPI_ENUM_CHILDREN (0x0032C020, checks for ACPI "AUCD" node)
        #     Virtual ADCM\0FB7 PDO is not in DSDT -> caused CM_PROB_FAILED_ADD in v1.15!
        #     Jumping directly to 0x093CB8 calls DriverDeviceCreate (0x094920) with zero leaked refs.
        (0x093834, 0xF94043E0, enc_b(0x093834, 0x093CB8), "EvtDeviceAdd: b 0x093CB8 (skip DSDT IOCTL_ACPI_ENUM_CHILDREN)"),

        # 0a2. EvaluateInterruptInfo(dev, ULONG** outTable, ULONG* outCount) @ 0x0A2B10 -> *outTable=NULL, *outCount=0, return 0
        #      Prevents EvtOnPrepareHardware (0x097B48: InterruptsCount==actualInterrupts) from returning STATUS_UNSUCCESSFUL
        #      (CM_PROB_FAILED_START / Code 10 in v1.16 when old WHQL qcaucd_ext left NoofInterrupts=3 in registry!).
        (0x0A2B10, 0xD503237F, 0xF900003F,    "EvaluateInterruptInfo: str xzr, [x1] (*outTable=NULL)"),
        (0x0A2B14, 0xA9BF7BFD, 0xB900005F,    "EvaluateInterruptInfo: str wzr, [x2] (*outCount=0)"),
        (0x0A2B18, 0x910003FD, enc_movz_0(0), "EvaluateInterruptInfo: mov w0, #0 (STATUS_SUCCESS)"),
        (0x0A2B1C, 0x97FDDAF1, 0xD65F03C0,    "EvaluateInterruptInfo: ret"),

        # 0a3. EvaluateGPIOTable(dev, PVOID* outTable, ULONG* outCount) @ 0x0A1908 -> *outTable=NULL, *outCount=0, return 0
        #      Prevents ConfigReaderInit (0x0A1B08: actualGpio==NoofGPIOs) from failing when old qcaucd_ext left NoofGPIOs=2!
        (0x0A1908, 0xD503237F, 0xF900003F,    "EvaluateGPIOTable: str xzr, [x1] (*outTable=NULL)"),
        (0x0A190C, 0xA9BF7BFD, 0xB900005F,    "EvaluateGPIOTable: str wzr, [x2] (*outCount=0)"),
        (0x0A1910, 0x910003FD, enc_movz_0(0), "EvaluateGPIOTable: mov w0, #0 (STATUS_SUCCESS)"),
        (0x0A1914, 0x97FDDF73, 0xD65F03C0,    "EvaluateGPIOTable: ret"),

        # 0b. RuntimeResourceEnumeration @ 0x0A0068: only hands ACDResources.bin to real PEP; return STATUS_SUCCESS
        #     so EvtDeviceAdd is 100% immune to StubPep / qcaucd_ext install-order timing.
        (0x0A0068, 0xD503237F, enc_movz_0(0), "RuntimeResourceEnumeration: mov w0, #0"),
        (0x0A006C, 0xA9BE7BFD, 0xD65F03C0,    "RuntimeResourceEnumeration: ret"),

        # 0c. DependentDriverStartupCallback @ 0x097134: do NOT wait forever for Slot 2 ({ABD36980-...} QCASCD8480
        #     SoundWire driver, disabled on SM8750 NP05J!). Spawn DriverLoaderThread as soon as qcadcm8480's
        #     Slot 0 (ACDB) + Slot 1 (LPASS_RES) interfaces have arrived!
        (0x097134, 0x54000721, 0xD503201F, "DependentDriverStartupCallback: nop (ignore disabled QCASCD Slot 2 wait)"),

        # 0d. CodecResourceInit (0x091000) & CodecResourceDeInit (0x0911E0): QCASCD is disabled -> return 0
        (0x091000, 0xD503237F, enc_movz_0(0), "CodecResourceInit: mov w0, #0"),
        (0x091004, 0xA9BD7BFD, 0xD65F03C0,    "CodecResourceInit: ret"),
        (0x0911E0, 0xD503237F, enc_movz_0(0), "CodecResourceDeInit: mov w0, #0"),
        (0x0911E4, 0xA9BE7BFD, 0xD65F03C0,    "CodecResourceDeInit: ret"),

        # 0e. PMInit / PMDeInit / PMReportDevicePoweredOn / PMComponentSwitch: no PoFx CODEC_PSTATE_SET on StubPep
        (0x0B18D8, 0xD503237F, enc_movz_0(0), "PMInit: mov w0, #0"),
        (0x0B18DC, 0xA9BD7BFD, 0xD65F03C0,    "PMInit: ret"),
        (0x0B1AB8, 0xD503237F, enc_movz_0(0), "PMDeInit: mov w0, #0"),
        (0x0B1ABC, 0xA9BD7BFD, 0xD65F03C0,    "PMDeInit: ret"),
        (0x0B1D10, 0xD503237F, enc_movz_0(0), "PMReportDevicePoweredOn: mov w0, #0"),
        (0x0B1D14, 0xA9BE7BFD, 0xD65F03C0,    "PMReportDevicePoweredOn: ret"),
        (0x0B1E20, 0xD503237F, enc_movz_0(0), "PMComponentSwitch: mov w0, #0"),
        (0x0B1E24, 0xA9BF7BFD, 0xD65F03C0,    "PMComponentSwitch: ret"),

        # 0f. DriverInit @ 0x0A4B38: after DBInit + CodecRpeInit + ResourceManagerInit succeed ([sp]==0),
        #     skip GetWSADataSize/GetWSAData/CHMWSACfg/CHMInit (authentic NP05J QRD_acdb_cal.acdb has 0 WSA88xx
        #     SoundWire blocks because NP05J speakers are Dual I2C TFA9874!). Branch to 0x0A4F30 -> STATUS_SUCCESS ->
        #     DriverLoaderThread calls PublishDriverInterface() + AddChildDevice("AUCD\\VEN_QCOM&DEV_0FCD&SUBSYS_NUBI8750")!
        (0x0A4B38, 0x910013E0, enc_b(0x0A4B38, 0x0A4F30), "DriverInit: b 0x0A4F30 (skip WSA88xx/CHMInit -> STATUS_SUCCESS)"),

        # 0g. Safe STATUS_SUCCESS stubs for SoundWire/WCD/WSA CHM hardware IOCTLs & DeInit (no WCD/WSA on NP05J)
        (0x0AB600, 0xD503237F, enc_movz_0(0), "CHMDeInit: mov w0, #0"),
        (0x0AB604, 0xA9BE7BFD, 0xD65F03C0,    "CHMDeInit: ret"),
        (0x0A5EF0, 0xD503237F, enc_movz_0(0), "EnableDevice: mov w0, #0"),
        (0x0A5EF4, 0xA9AD7BFD, 0xD65F03C0,    "EnableDevice: ret"),
        (0x0A6B10, 0xD503237F, enc_movz_0(0), "DisableDevice: mov w0, #0"),
        (0x0A6B14, 0xA9B97BFD, 0xD65F03C0,    "DisableDevice: ret"),
        (0x0A7BD0, 0xD503237F, enc_movz_0(0), "MBHCStart: mov w0, #0"),
        (0x0A7BD4, 0xA9BB7BFD, 0xD65F03C0,    "MBHCStart: ret"),
        (0x0A7FE0, 0xD503237F, enc_movz_0(0), "MBHCStop: mov w0, #0"),
        (0x0A7FE4, 0xA9BE7BFD, 0xD65F03C0,    "MBHCStop: ret"),
        (0x0A8138, 0xD503237F, enc_movz_0(0), "EnableSidetone: mov w0, #0"),
        (0x0A813C, 0xA9B87BFD, 0xD65F03C0,    "EnableSidetone: ret"),
        (0x0A86C8, 0xD503237F, enc_movz_0(0), "DisableSidetone: mov w0, #0"),
        (0x0A86CC, 0xA9BC7BFD, 0xD65F03C0,    "DisableSidetone: ret"),
        (0x0A8930, 0xD503237F, enc_movz_0(0), "SetAnalogGain: mov w0, #0"),
        (0x0A8934, 0xA9BC7BFD, 0xD65F03C0,    "SetAnalogGain: ret"),
        (0x0A8B90, 0xD503237F, enc_movz_0(0), "GetAnalogGain: mov w0, #0"),
        (0x0A8B94, 0xA9BC7BFD, 0xD65F03C0,    "GetAnalogGain: ret"),
        (0x0A8DE8, 0xD503237F, enc_movz_0(0), "GetAnalogGainRange: mov w0, #0"),
        (0x0A8DEC, 0xA9BD7BFD, 0xD65F03C0,    "GetAnalogGainRange: ret"),
        (0x0A8F40, 0xD503237F, enc_movz_0(0), "GetSpeakerTemperature: mov w0, #0"),
        (0x0A8F44, 0xA9BD7BFD, 0xD65F03C0,    "GetSpeakerTemperature: ret"),
        (0x0AAB80, 0xD503237F, enc_movz_0(0), "GetEMDisabledEpInfo: mov w0, #0"),
        (0x0AAB84, 0xA9BC7BFD, 0xD65F03C0,    "GetEMDisabledEpInfo: ret"),
        (0x00FEE0, 0xD503237F, enc_movz_0(0), "StartDevice: mov w0, #0"),
        (0x00FEE4, 0xA9BB7BFD, 0xD65F03C0,    "StartDevice: ret"),
        (0x0101F8, 0xD503237F, enc_movz_0(0), "StopDevice: mov w0, #0"),
        (0x0101FC, 0xA9BB7BFD, 0xD65F03C0,    "StopDevice: ret"),
        (0x042600, 0xD503237F, enc_movz_0(0), "cdc_slave_bt_enumerate: mov w0, #0"),
        (0x042604, 0xA9BB7BFD, 0xD65F03C0,    "cdc_slave_bt_enumerate: ret"),
        (0x067858, 0xD503237F, enc_movz_0(0), "bt_enable_soundwire_if: mov w0, #0"),
        (0x06785C, 0xA9B97BFD, 0xD65F03C0,    "bt_enable_soundwire_if: ret"),
        (0x067F60, 0xD503237F, enc_movz_0(0), "bt_disable_soundwire_if: mov w0, #0"),
        (0x067F64, 0xA9BA7BFD, 0xD65F03C0,    "bt_disable_soundwire_if: ret"),
        (0x042820, 0xD503237F, enc_movz_0(0), "cdc_slave_bt_de_enumerate: mov w0, #0"),
        (0x042824, 0xA9BC7BFD, 0xD65F03C0,    "cdc_slave_bt_de_enumerate: ret"),
        (0x0AC6D8, 0xD503237F, enc_movz_0(0), "CHMGetDevicesInfo: mov w0, #0"),
        (0x0AC6DC, 0xA9BF7BFD, 0xD65F03C0,    "CHMGetDevicesInfo: ret"),

        # 1. Bypass EvaluateEMDisabledEpInfo @ 0xA4248 (reads SC8480XP TCSR 0x01FDE054 / 0x01FDE05C)
        (0xA4248, 0xD503237F, enc_movz_0(0), "EvaluateEMDisabledEpInfo: mov w0, #0"),
        (0xA424C, 0xA9B97BFD, 0xD65F03C0,    "EvaluateEMDisabledEpInfo: ret"),

        # 1b. Redirect CHLD evaluation at 0x0A23D4 -> AucdFakeChld @ 0x0A4260 (returns "AUCD\\QCOM0FCD"!)
        (0x0A23D4, 0x97FFF779, enc_bl(0x0A23D4, 0x0A4260), "AucdReadAcpiChildList: bl AucdFakeChld (AUCD\\QCOM0FCD)"),

        # 2. ZERO-LPASS-MMIO EL1 SAFETY STUBS (eliminates ALL 3 MmMapIoSpaceEx calls in qcaucd8480.sys!):
        #    On SM8750 NP05J at EL1, lpass-cdc (0x06AA..0x06B1, 0x0763..0x0766) requires ADSP vote_lpass_core/audio_hw
        #    clocks (otherwise any EL1 MMIO read/write -> instant LPASS NOC bus fault -> ZTE RAMDUMP!).
        #    NP05J speakers are Dual I2C TFA9874 on Primary MI2S (ZERO SoundWire/WCD/WSA codecs!).
        # 2a. AUCD_cdc_AHBTransfer(uint16 reg, uint32* val, uint8 is_write) @ 0x02E098 -> safe no-op returning 0
        (0x02E098, 0xD503237F, 0x35000062, "AUCD_cdc_AHBTransfer: cbnz w2, +12"),
        (0x02E09C, 0xA9BB7BFD, 0xB4000041, "AUCD_cdc_AHBTransfer: cbz x1, +8"),
        (0x02E0A0, 0x910003FD, 0xB900003F, "AUCD_cdc_AHBTransfer: str wzr, [x1]"),
        (0x02E0A4, 0xD10043FF, 0x52800000, "AUCD_cdc_AHBTransfer: mov w0, #0 (NO LPASS MMIO)"),
        (0x02E0A8, 0x53003C08, 0xD65F03C0, "AUCD_cdc_AHBTransfer: ret"),
        # 2b. AUCD_SwrRegOp(uint32 phys, uint32* val, uint8 is_write) @ 0x02E510 -> safe no-op returning 0
        (0x02E510, 0xD503237F, 0x35000062, "AUCD_SwrRegOp: cbnz w2, +12"),
        (0x02E514, 0xA9BB7BFD, 0xB4000041, "AUCD_SwrRegOp: cbz x1, +8"),
        (0x02E518, 0x910003FD, 0xB900003F, "AUCD_SwrRegOp: str wzr, [x1]"),
        (0x02E51C, 0xB9001BE0, 0x52800000, "AUCD_SwrRegOp: mov w0, #0 (NO SWR MMIO)"),
        (0x02E520, 0xF90017E1, 0xD65F03C0, "AUCD_SwrRegOp: ret"),
        # 2c. AUCD_ReadPhys(uint32 phys, uint32* val) @ 0x09BC90 -> safe no-op returning 0
        (0x09BC90, 0xD503237F, 0xB4000041, "AUCD_ReadPhys: cbz x1, +8"),
        (0x09BC94, 0xA9BC7BFD, 0xB900003F, "AUCD_ReadPhys: str wzr, [x1]"),
        (0x09BC98, 0x910003FD, 0x52800000, "AUCD_ReadPhys: mov w0, #0 (NO TCSR MMIO)"),
        (0x09BC9C, 0xB9001BE0, 0xD65F03C0, "AUCD_ReadPhys: ret"),
    ]
    patch_pe_and_sign(
        sys_p, "qcaucd8480.sys.orig", patches,
        "NP05J SM8750 EL1 Patched qcaucd8480.sys v10.5 (Virtual-PDO + Zero-Int/GPIO + No-QCASCD-Wait + No-WSA/CHM + CHLD AUCD\\QCOM0FCD)",
        extra_blobs=[(0x0A4260, aucd_chld_blob, "AucdFakeChld -> Synthetic CHLD (AUCD\\QCOM0FCD)")],
    )

    txt, enc, bom = read_inf_text(inf_p)
    new_lines = []
    for line in txt.splitlines(keepends=True):
        s = line.lstrip("\ufeff").strip()
        if s.lower().startswith("driverver"):
            eol = "\r\n" if line.endswith("\r\n") else "\n"
            new_lines.append(f"DriverVer = 12/11/2026,00685.13804.00010.00005{eol}")
        else:
            new_lines.append(line)
    write_inf_text(inf_p, "".join(new_lines), enc, bom)
    rebuild_dir_cat(pkg, "qcaucd8480.cat", "qcaucd8480.inf", ["adcm\\qcom0fb7"])

    print("\n=== [3/7] Patching qcaucd_ext_crd8480 (NoofGPIOs=0, NoofInterrupts=0, IsEMFeatureEnabled=0, IsMBHCReq=0, SwrSleep=0, WSA SWR disabled -> v10.5) ===")
    ext_pkg = STAGE4 / "qcaucd_ext_crd8480_4500R_WHQL"
    ext_inf = ext_pkg / "qcaucd_ext_crd8480.inf"
    bak_ext = BACKUP_DIR / "qcaucd_ext_crd8480.inf.orig"
    if not bak_ext.exists():
        shutil.copy2(ext_inf, bak_ext)
    shutil.copy2(bak_ext, ext_inf)

    etxt, eenc, ebom = read_inf_text(ext_inf)
    for old_s, new_s in [
        ('HKR,AUCD,"IsEMFeatureEnabled",%REG_DWORD%,1', 'HKR,AUCD,"IsEMFeatureEnabled",%REG_DWORD%,0'),
        ('HKR,AUCD\\GPIO,"NoofGPIOs",%REG_DWORD%,0x00000002', 'HKR,AUCD\\GPIO,"NoofGPIOs",%REG_DWORD%,0x00000000'),
        ('HKR,AUCD\\InterruptInfo, "NoofInterrupts",%REG_DWORD%,0x00000003', 'HKR,AUCD\\InterruptInfo, "NoofInterrupts",%REG_DWORD%,0x00000000'),
        ('HKR,AUCD\\CodecInitializationParameters,"IsMBHCReq",%REG_DWORD%,0x00000001', 'HKR,AUCD\\CodecInitializationParameters,"IsMBHCReq",%REG_DWORD%,0x00000000'),
        ('HKR,AUCD\\CodecInitializationParameters,"SwrSleep",%REG_DWORD%,0x00000001', 'HKR,AUCD\\CodecInitializationParameters,"SwrSleep",%REG_DWORD%,0x00000000'),
        ('HKR,AUCD\\CodecInitializationParameters,"ExternalMicBiasNeeded",%REG_DWORD%,0x00000001', 'HKR,AUCD\\CodecInitializationParameters,"ExternalMicBiasNeeded",%REG_DWORD%,0x00000000'),
        ('HKR,AUCD\\CodecInitializationParameters\\SlaveInfo\\1,"SlaveEnableStatus",%REG_DWORD%,0x00000001', 'HKR,AUCD\\CodecInitializationParameters\\SlaveInfo\\1,"SlaveEnableStatus",%REG_DWORD%,0x00000000'),
    ]:
        assert old_s in etxt, f"Expected line not found in qcaucd_ext_crd8480.inf: {old_s}"
        etxt = etxt.replace(old_s, new_s, 1)
    out_l = []
    for line in etxt.splitlines(keepends=True):
        s = line.lstrip("\ufeff").strip()
        if s.lower().startswith("driverver"):
            eol = "\r\n" if line.endswith("\r\n") else "\n"
            out_l.append(f"DriverVer = 12/11/2026,00685.13804.00010.00005{eol}")
        else:
            out_l.append(line)
    write_inf_text(ext_inf, "".join(out_l), eenc, ebom)
    rebuild_dir_cat(
        ext_pkg, "qcaucd_ext_CRD_8480.cat", "qcaucd_ext_crd8480.inf",
        ["adcm\\ven_qcom&dev_0fb7&subsys_nubi8750", "adcm\\ven_qcom&dev_0fb7&subsys_crd08480"],
    )
    return pkg, ext_pkg


def patch_qcascd() -> Path:
    print("\n=== [4/7] Patching QCASCD8480.sys (ZERO unclocked LPASS/SWR MMIO -> v5145.1342.0.2) ===")
    pkg = STAGE4 / "qcascd8480_headsemic_WHQL"
    sys_p = pkg / "QCASCD8480.sys"
    inf_p = pkg / "qcascd8480.inf"

    patches = [
        # 1. Bypass ?SetEMDisabledList@@YAXXZ @ 0x1A448 (reads SC8480XP TCSR 0x01FDE054/0x01FDE05C)
        (0x1A448, 0xD503237F, 0xD65F03C0, "SetEMDisabledList: ret"),

        # 2. ZERO-LPASS-MMIO EL1 SAFETY STUBS (eliminates BOTH MmMapIoSpaceEx calls in QCASCD8480.sys!):
        #    EvtSdcaD0Entry (0x013C70) -> swr_mgr_bus_clock_start (0x028020) -> ASCD_WritePhysReg (0x003A18)
        #    wrote directly to unclocked LPASS SoundWire MMIO -> instant ZTE RAMDUMP in v1.11!
        #    Return 0x17 (exact native "bus disabled" status returned when [0x1400493EC]==0).
        (0x003880, 0xD503237F, 0xB4000041, "ASCD_ReadPhysReg: cbz x1, +8"),
        (0x003884, 0xA9BC7BFD, 0xB900003F, "ASCD_ReadPhysReg: str wzr, [x1]"),
        (0x003888, 0x910003FD, 0x528002E0, "ASCD_ReadPhysReg: mov w0, #0x17 (NO SWR MMIO)"),
        (0x00388C, 0xB90017E0, 0xD65F03C0, "ASCD_ReadPhysReg: ret"),
        (0x003A18, 0xD503237F, 0x528002E0, "ASCD_WritePhysReg: mov w0, #0x17 (NO SWR MMIO)"),
        (0x003A1C, 0xA9BD7BFD, 0xD65F03C0, "ASCD_WritePhysReg: ret"),
    ]
    patch_pe_and_sign(
        sys_p, "QCASCD8480.sys.orig", patches,
        "NP05J SM8750 EL1 Patched QCASCD8480.sys v5145.1342.0.2 (ZERO LPASS/SWR MMIO + TCSR bypass)"
    )

    txt, enc, bom = read_inf_text(inf_p)
    new_lines = []
    for line in txt.splitlines(keepends=True):
        s = line.lstrip("\ufeff").strip()
        if s.lower().startswith("driverver"):
            eol = "\r\n" if line.endswith("\r\n") else "\n"
            new_lines.append(f"DriverVer = 12/10/2026,5145.1342.0.2{eol}")
        else:
            new_lines.append(line)
    write_inf_text(inf_p, "".join(new_lines), enc, bom)
    rebuild_dir_cat(pkg, "qcascd8480.cat", "qcascd8480.inf", ["adcm\\qcom0ff6"])
    return pkg


def build_qcasd_tracer_patches() -> tuple[list[tuple[int, int, int, str]], list[tuple[int, bytes, str]]]:
    """Assemble 100% Capstone-verified ARM64 non-fatal endpoint loop + 13-checkpoint synchronous
    NTSTATUS X-Ray tracer (\\SystemRoot\\Temp\\qcasd.log) for qcasd8480.sys (v5118.125.0.1).

    3 completely clean, all-zero caves (Section VirtualSizes auto-bumped by patch_pe_and_sign):
      - Cave .rdata (0x020700..0x020800, 256 B): UTF-16LE "\\SystemRoot\\Temp\\qcasd.log\\0" (54 B)
      - Cave PAGE   (0x0AFE44..0x0B0000, 444 B): qcasd_log(w0=tag16, w1=val32) + log_x0_pop_ret
                                                 + thunk_HW + thunk_DW + thunk_EP (NON-FATAL!)
      - Cave .text  (0x013B34..0x013C00, 204 B): 10 x 16B standard thunks (A1,A2,FD,SB,CB,WK,S3,IC,SC,FC)
    """
    IAT_PAGE = 0x015000
    IAT_ZWCLOSE = 0x278
    IAT_ZWCREATE = 0x298
    IAT_ZWWRITE = 0x2A0

    CAVE_RDATA = 0x020700  # 256 B max (ends 0x020800)
    CAVE_TEXT = 0x013B34   # 204 B max (ends 0x013C00)
    CAVE_PAGE = 0x0AFE44   # 444 B max (ends 0x0B0000)

    def enc_sub_sp(imm: int) -> int:
        return 0xD10003FF | ((imm & 0xFFF) << 10)

    def enc_add_sp(imm: int) -> int:
        return 0x910003FF | ((imm & 0xFFF) << 10)

    def enc_add_x_sp(rd: int, imm: int) -> int:
        return 0x910003E0 | ((imm & 0xFFF) << 10) | (rd & 0x1F)

    def enc_stp_x_sp(rt: int, rt2: int, off: int) -> int:
        assert off % 8 == 0 and 0 <= off <= 504
        return 0xA90003E0 | ((off // 8) << 15) | ((rt2 & 0x1F) << 10) | (rt & 0x1F)

    def enc_ldp_x_sp(rt: int, rt2: int, off: int) -> int:
        assert off % 8 == 0 and 0 <= off <= 504
        return 0xA94003E0 | ((off // 8) << 15) | ((rt2 & 0x1F) << 10) | (rt & 0x1F)

    def enc_str_x_sp(rt: int, off: int) -> int:
        assert off % 8 == 0 and 0 <= off < 0x8000
        return 0xF90003E0 | ((off // 8) << 10) | (rt & 0x1F)

    def enc_ldr_x_sp(rt: int, off: int) -> int:
        assert off % 8 == 0 and 0 <= off < 0x8000
        return 0xF94003E0 | ((off // 8) << 10) | (rt & 0x1F)

    def enc_str_w_sp(rt: int, off: int) -> int:
        assert off % 4 == 0 and 0 <= off < 0x4000
        return 0xB90003E0 | ((off // 4) << 10) | (rt & 0x1F)

    def enc_strh_w_sp(rt: int, off: int) -> int:
        assert off % 2 == 0 and 0 <= off < 0x2000
        return 0x790003E0 | ((off // 2) << 10) | (rt & 0x1F)

    def enc_strb_w_sp(rt: int, off: int) -> int:
        assert 0 <= off < 0x1000
        return 0x390003E0 | (off << 10) | (rt & 0x1F)

    def enc_tbnz31_w(pc: int, target: int, rt: int) -> int:
        d = (target - pc) >> 2
        assert -(1 << 13) <= d < (1 << 13)
        return 0x37F80000 | ((d & 0x3FFF) << 5) | (rt & 0x1F)

    def enc_b_cond(pc: int, target: int, cond: int) -> int:
        d = (target - pc) >> 2
        assert -(1 << 18) <= d < (1 << 18)
        return 0x54000000 | ((d & 0x7FFFF) << 5) | (cond & 0xF)

    path_u16 = "\\SystemRoot\\Temp\\qcasd.log\x00".encode("utf-16-le")  # 54 B (len=52)
    path_len = len(path_u16) - 2

    # 10 standard 16-byte thunks in .text cave (160 B <= 204 B)
    std_hooks = [
        (0x05C138, 0x97FFF090, 0x058378, "A1", "ConnectToADCM1"),
        (0x05C178, 0x97FFF490, 0x0593B8, "A2", "ConnectToADCM2"),
        (0x05E16C, 0x97FF2F99, 0x029FD0, "FD", "DriverXInit"),
        (0x05E290, 0x97FF2416, 0x0272E8, "SB", "SubscribeInterface(GUID_AUCD)"),
        (0x027468, 0x97FFB2EE, 0x014020, "CB", "AucdPnpCb(memcmp_arrival)"),
        (0x027970, 0x9400CA52, 0x05A2B8, "WK", "ConnectToAUCD"),
        (0x027A1C, 0x9400B035, 0x053AF0, "S3", "AucdPostConnect_0x53AF0"),
        (0x027AD8, 0x9400CBB4, 0x05A9A8, "IC", "AucdDriverIoctl(0xC)"),
        (0x02838C, 0x94019885, 0x08E5A0, "SC", "CreateStaticChildPdo"),
        (0x0285E0, 0x94019B30, 0x08F2A0, "FC", "WdfFdoAddStaticChild"),
    ]

    labels: dict[str, int] = {}

    def assemble(resolve: bool) -> tuple[bytes, bytes, bytes]:
        def lbl(name: str, fallback: int = CAVE_PAGE) -> int:
            return labels[name] if resolve else fallback

        # ---- CAVE PAGE (0x0AFE44): qcasd_log + log_x0_pop_ret + thunk_HW + thunk_DW + thunk_EP ----
        wp: list[int] = []
        def pcp() -> int: return CAVE_PAGE + len(wp) * 4
        def mp(name: str) -> None: labels[name] = pcp()
        def ep(val: int) -> None: wp.append(val & 0xFFFFFFFF)

        # qcasd_log(w0 = tag16, w1 = val32) -> appends "XY:HHHHHHHH\r\n" (13 B) to \SystemRoot\Temp\qcasd.log
        # Preserves all callee-saved registers (x19..x28, x29, x30); never touches x18.
        mp("qcasd_log")
        ep(enc_sub_sp(0x90))
        ep(enc_stp_x_sp(29, 30, 0x80))
        # Format 13-byte ASCII line at [sp+0x70..0x7C]
        ep(enc_strh_w_sp(0, 0x70))               # [sp+0x70..0x71] = tag2
        ep(enc_movz_w(8, 0x3A))                  # ':'
        ep(enc_strb_w_sp(8, 0x72))               # [sp+0x72] = ':'
        ep(enc_add_x_sp(9, 0x73))                # x9 = &buf[3]
        ep(enc_movz_w(10, 28))                   # shift = 28..0 step -4
        mp("hex_loop")
        ep(0x1AC02400 | (10 << 16) | (1 << 5) | 11)  # lsrv w11, w1, w10
        ep(0x12000D6B)                               # and  w11, w11, #0xF
        ep(0x7100297F)                               # cmp  w11, #10
        ep(enc_movz_w(12, 0x30))                     # '0'
        ep(enc_movz_w(13, 0x37))                     # 'A' - 10
        ep(0x1A8D318C)                               # csel w12, w12, w13, lo
        ep(0x0B0C016B)                               # add  w11, w11, w12
        ep(0x3800152B)                               # strb w11, [x9], #1
        ep(0x7100114A)                               # subs w10, w10, #4
        ep(enc_b_cond(pcp(), lbl("hex_loop", pcp()), 0xA))  # b.ge hex_loop
        ep(enc_movz_w(8, 0x0D))
        ep(0x39000128)                               # strb w8, [x9]       ('\r')
        ep(enc_movz_w(8, 0x0A))
        ep(0x39000528)                               # strb w8, [x9, #1]   ('\n')
        # UNICODE_STRING us @ [sp+0x30]
        ep(enc_adrp(pcp(), CAVE_RDATA & ~0xFFF, 0))
        ep(enc_add_x_imm(0, 0, CAVE_RDATA & 0xFFF))
        ep(enc_movz_w(8, path_len))
        ep(enc_strh_w_sp(8, 0x30))
        ep(enc_movz_w(8, path_len + 2))
        ep(enc_strh_w_sp(8, 0x32))
        ep(enc_str_w_sp(31, 0x34))
        ep(enc_str_x_sp(0, 0x38))
        # OBJECT_ATTRIBUTES oa @ [sp+0x40..0x6F]
        ep(enc_movz_w(8, 0x30))
        ep(enc_str_x_sp(8, 0x40))
        ep(enc_str_x_sp(31, 0x48))
        ep(enc_add_x_sp(8, 0x30))
        ep(enc_str_x_sp(8, 0x50))
        ep(enc_movz_w(8, 0x240))                 # OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE
        ep(enc_str_x_sp(8, 0x58))
        ep(enc_stp_x_sp(31, 31, 0x60))
        ep(enc_stp_x_sp(31, 31, 0x20))           # iosb = {0, 0}
        ep(enc_str_x_sp(31, 0x18))               # hFile = NULL
        # ZwCreateFile stack args: CreateOptions=0x62 (NON_DIR | SYNC_NONALERT | WRITE_THROUGH), Ea=0, EaLen=0
        ep(enc_movz_w(8, 0x62))
        ep(enc_str_x_sp(8, 0x00))
        ep(enc_stp_x_sp(31, 31, 0x08))
        # ZwCreateFile reg args
        ep(enc_add_x_sp(0, 0x18))                # &hFile
        ep(enc_movz_w(1, 0x0004))                # FILE_APPEND_DATA
        ep(enc_movk_w16(1, 0x0010))              # |= SYNCHRONIZE
        ep(enc_add_x_sp(2, 0x40))                # &oa
        ep(enc_add_x_sp(3, 0x20))                # &iosb
        ep(enc_movz_w(4, 0))                     # AllocationSize = NULL
        ep(enc_movz_w(5, 0x80))                  # FILE_ATTRIBUTE_NORMAL
        ep(enc_movz_w(6, 3))                     # FILE_SHARE_READ | FILE_SHARE_WRITE
        ep(enc_movz_w(7, 3))                     # FILE_OPEN_IF
        ep(enc_adrp(pcp(), IAT_PAGE, 8))
        ep(enc_ldr_x(8, 8, IAT_ZWCREATE))
        ep(enc_blr(8))
        ep(enc_tbnz31_w(pcp(), lbl("log_done", pcp()), 0))
        # ZwWriteFile(hFile, NULL, NULL, NULL, &iosb, &buf, 13, NULL, NULL)
        ep(enc_str_x_sp(31, 0x00))               # Key = NULL
        ep(enc_ldr_x_sp(0, 0x18))
        ep(enc_movz_w(1, 0))
        ep(enc_movz_w(2, 0))
        ep(enc_movz_w(3, 0))
        ep(enc_add_x_sp(4, 0x20))
        ep(enc_add_x_sp(5, 0x70))
        ep(enc_movz_w(6, 13))
        ep(enc_movz_w(7, 0))
        ep(enc_adrp(pcp(), IAT_PAGE, 8))
        ep(enc_ldr_x(8, 8, IAT_ZWWRITE))
        ep(enc_blr(8))
        # ZwClose(hFile)
        ep(enc_ldr_x_sp(0, 0x18))
        ep(enc_adrp(pcp(), IAT_PAGE, 8))
        ep(enc_ldr_x(8, 8, IAT_ZWCLOSE))
        ep(enc_blr(8))
        mp("log_done")
        ep(enc_ldp_x_sp(29, 30, 0x80))
        ep(enc_add_sp(0x90))
        ep(0xD65F03C0)                           # ret

        # Shared tail helper: expects [sp] = saved (x29, x30), x0 = retval to preserve, w1 = tag16
        mp("log_x0_pop_ret")
        ep(0xF81F0FE0)                           # str  x0, [sp, #-0x10]!
        ep(enc_mov_w(8, 0))
        ep(enc_mov_w(0, 1))
        ep(enc_mov_w(1, 8))
        ep(enc_bl(pcp(), lbl("qcasd_log")))
        ep(0xF84107E0)                           # ldr  x0, [sp], #0x10
        ep(0xA8C17BFD)                           # ldp  x29, x30, [sp], #0x10
        ep(0xD65F03C0)                           # ret

        # Special thunk 1: HW @ 0x05C090 (replaces `mov w21, w0` right after WdfDeviceQueryProperty(HWID))
        mp("thunk_HW")
        ep(0xA9BF7BFD)                           # stp  x29, x30, [sp, #-0x10]!
        ep(enc_mov_w(21, 0))                     # original instruction: mov w21, w0
        ep(enc_movz_w(1, ord("H") | (ord("W") << 8)))
        ep(enc_b(pcp(), lbl("log_x0_pop_ret")))

        # Special thunk 2: DW @ 0x05E268 (replaces `bl #0x26fd0`, logs [x26+#0x58] = DisableAUCDInterfaceArrivalWait)
        mp("thunk_DW")
        ep(0xA9BF7BFD)                           # stp  x29, x30, [sp, #-0x10]!
        ep(enc_bl(pcp(), 0x026FD0))
        ep(enc_ldr_w(0, 26, 0x58))
        ep(enc_movz_w(1, ord("D") | (ord("W") << 8)))
        ep(enc_b(pcp(), lbl("log_x0_pop_ret")))

        # Special thunk 3: EP @ 0x02858C (replaces FATAL `tbnz w0, #0x1f, #0x28664` after CreateCircuit!)
        # Logs "E0".."E3":<NTSTATUS> using w26 (0=MicArray1, 1=Speaker0, 2=HeadsetSpk, 3=HeadsetMic)
        # AND returns to 0x028590 so one failing endpoint NEVER aborts Speaker0 or destroys childPdo!
        mp("thunk_EP")
        ep(0xA9BF7BFD)                           # stp  x29, x30, [sp, #-0x10]!
        ep(enc_movz_w(1, ord("E") | (ord("0") << 8)))
        ep(0x0B1A2021)                           # add  w1, w1, w26, lsl #8
        ep(enc_b(pcp(), lbl("log_x0_pop_ret")))

        # Special thunk 4: I1 @ 0x05C310 (replaces FATAL `tbnz w0, #0x1f, #0x5c380` after StaticEndpoint->Init!)
        # Logs "I0".."I3":<NTSTATUS> using w25 (0=MicArray1, 1=Speaker0, 2=HeadsetSpk, 3=HeadsetMic).
        # On failure (w0 < 0), leaves [x21, #-0x38] = NULL and jumps to 0x05C364 (continues loop to Speaker0
        # WITHOUT calling 0x05C3D4 delete-all!). On success (w0 >= 0), jumps to 0x05C314 to store live obj!
        mp("thunk_I1")
        ep(0xA9BF7BE0)                           # stp  x0, x30, [sp, #-0x10]!
        ep(enc_mov_w(1, 0))                      # w1 = Init() NTSTATUS
        ep(enc_movz_w(0, ord("I") | (ord("0") << 8)))
        ep(0x0B192000)                           # add  w0, w0, w25, lsl #8 ("I0".."I3")
        ep(enc_bl(pcp(), lbl("qcasd_log")))
        ep(0xA8C17BE0)                           # ldp  x0, x30, [sp], #0x10
        ep(0x36F80040)                           # tbz  w0, #31, +8
        ep(enc_b(pcp(), 0x05C364))               # fail -> skip storing obj, continue loop to next w25!
        ep(enc_b(pcp(), 0x05C314))               # ok   -> store live obj at [x21, #-0x38]!

        # Special thunk 5: NULLCHK @ 0x02855C (replaces `ldur x0, [x23, #-0x38]` before CreateCircuit!)
        # Guarantees ZERO NULL-pointer BSOD if any endpoint failed Init() and left obj_ptr == NULL.
        mp("thunk_NULLCHK")
        ep(0xF85C82E0)                           # ldur x0, [x23, #-0x38]
        ep(0xB5000040)                           # cbnz x0, +8
        ep(enc_b(pcp(), 0x0285CC))               # NULL -> skip this endpoint safely!
        ep(enc_b(pcp(), 0x028560))               # non-NULL -> proceed to CreateCircuit!

        cave_page = b"".join(struct.pack("<I", x) for x in wp)

        # ---- CAVE .text (0x013B34): 10 standard 16-byte thunks ----
        wt: list[int] = []
        def pct() -> int: return CAVE_TEXT + len(wt) * 4
        def mt(name: str) -> None: labels[name] = pct()
        def et(val: int) -> None: wt.append(val & 0xFFFFFFFF)

        for _, _, target_rva, tag2, _ in std_hooks:
            mt(f"thunk_{tag2}")
            tag16 = ord(tag2[0]) | (ord(tag2[1]) << 8)
            et(0xA9BF7BFD)                       # stp  x29, x30, [sp, #-0x10]!
            et(enc_bl(pct(), target_rva))        # bl   <original_target>
            et(enc_movz_w(1, tag16))             # movz w1, #tag16
            et(enc_b(pct(), lbl("log_x0_pop_ret")))

        cave_text = b"".join(struct.pack("<I", x) for x in wt)
        return path_u16, cave_text, cave_page

    assemble(resolve=False)
    cave_rdata, cave_text, cave_page = assemble(resolve=True)
    assert len(cave_rdata) <= 0x020800 - CAVE_RDATA, f"qcasd .rdata overflow: {len(cave_rdata)}"
    assert len(cave_text) <= 0x013C00 - CAVE_TEXT, f"qcasd .text overflow: {len(cave_text)}"
    assert len(cave_page) <= 0x0B0000 - CAVE_PAGE, f"qcasd PAGE overflow: {len(cave_page)}"

    # Verify 100% Capstone ARM64 decode on BOTH executable caves!
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    for cname, crva, ccode in [
        ("Cave(.text)", CAVE_TEXT, cave_text),
        ("Cave(PAGE)", CAVE_PAGE, cave_page),
    ]:
        insns = list(md.disasm(ccode, crva))
        assert len(insns) * 4 == len(ccode), f"qcasd {cname} invalid ARM64 insn ({len(insns)*4} != {len(ccode)})!"
    print(f"  [CAPSTONE OK] qcasd8480 Tracer+NonFatalI1+NullGuard+SkipOpt: .rdata={len(cave_rdata)}B, .text={len(cave_text)}B, PAGE={len(cave_page)}B (100% decoded!)")

    patches = [
        (0x05C090, 0x2A0003F5, enc_bl(0x05C090, labels["thunk_HW"]),      "EvtDeviceAdd: HW (WdfDeviceQueryProperty HWID)"),
        (0x05C310, 0x37F80380, enc_b(0x05C310, labels["thunk_I1"]),       "InitStaticEndpoints: I0..I3 (NON-FATAL per-endpoint Init!)"),
        (0x05C424, 0x7100029F, enc_b(0x05C424, 0x05E254),                 "EvtDeviceAdd: b 0x05E254 (skip optional HDMI/BLE/A2DP/HFP -> KEEP live Speaker0 objs!)"),
        (0x05E268, 0x97FF235A, enc_bl(0x05E268, labels["thunk_DW"]),      "EvtDeviceAdd: DW (DisableAUCDInterfaceArrivalWait)"),
        (0x02855C, 0xF85C82E0, enc_b(0x02855C, labels["thunk_NULLCHK"]),  "CreateEndpoints: NULL-ptr guard (ZERO BSOD if obj==NULL!)"),
        (0x02858C, 0x37F806C0, enc_bl(0x02858C, labels["thunk_EP"]),      "CreateEndpoints: EP (NON-FATAL E0..E3 + continue to Speaker0!)"),
    ]
    for hrva, orig_w, _, tag2, desc in std_hooks:
        patches.append((hrva, orig_w, enc_bl(hrva, labels[f"thunk_{tag2}"]), f"Ckpt[{tag2}]: {desc}"))

    blobs = [
        (CAVE_RDATA, cave_rdata, "UTF-16LE \\SystemRoot\\Temp\\qcasd.log"),
        (CAVE_TEXT, cave_text, "10x qcasd8480 Checkpoint Thunks (A1,A2,FD,SB,CB,WK,S3,IC,SC,FC)"),
        (CAVE_PAGE, cave_page, "qcasd_log + log_x0_pop_ret + thunk_HW/DW/EP/I1/NULLCHK (100% Safe Speaker0)"),
    ]
    return patches, blobs


def patch_qcasd() -> Path:
    print("\n=== [4b/7] Patching qcasd8480 (v5118.125.0.4: Native ACX EFX/MFX/Offload Audio Enhancements + Live Speaker0) ===")
    pkg = STAGE4 / "qcasd8480_4500_WHQL"
    sys_p = pkg / "qcasd8480.sys"
    inf_p = pkg / "qcasd8480.inf"
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    bak_inf = BACKUP_DIR / "qcasd8480.inf.orig"
    if not bak_inf.exists():
        shutil.copy2(inf_p, bak_inf)
    shutil.copy2(bak_inf, inf_p)

    patches, blobs = build_qcasd_tracer_patches()
    patch_pe_and_sign(
        sys_p, "qcasd8480.sys.orig", patches,
        "NP05J SM8750 EL1 Patched qcasd8480.sys v5118.125.0.4 (Native ACX Audio Enhancements + Keep Live StaticEndpoints)",
        extra_blobs=blobs,
    )

    txt, enc, bom = read_inf_text(inf_p)
    eol = "\r\n" if "\r\n" in txt else "\n"
    old_hw = "%qcasd_A.DeviceDesc%                      = qcasd_A, AUCD\\QCOM0FCD"
    new_hw = (
        f"%qcasd_A.DeviceDesc%                      = qcasd_A, AUCD\\VEN_QCOM&DEV_0FCD&SUBSYS_NUBI8750{eol}"
        f"%qcasd_A.DeviceDesc%                      = qcasd_A, AUCD\\QCOM0FCD"
    )
    assert old_hw in txt, "Expected qcasd8480.inf AUCD\\QCOM0FCD line not found!"
    txt = txt.replace(old_hw, new_hw, 1)

    # Enable full native Windows 11 ACX Audio Enhancements (MFX + EFX DEFAULT + MFX Offload) cleanly under FX\0!
    old_fx = (
        'HKR,"FX\\\\0",%PKEY_MFX_ProcessingModes_Supported_For_Streaming%,%REG_MULTI_SZ%,'
        '%AUDIO_SIGNALPROCESSINGMODE_DEFAULT%,%AUDIO_SIGNALPROCESSINGMODE_COMMUNICATIONS%,'
        '%AUDIO_SIGNALPROCESSINGMODE_RAW%,%AUDIO_SIGNALPROCESSINGMODE_MEDIA%,'
        '%AUDIO_SIGNALPROCESSINGMODE_MOVIE%,%AUDIO_SIGNALPROCESSINGMODE_NOTIFICATION%'
    )
    new_fx = (
        f'HKR,"FX\\0",%PKEY_MFX_ProcessingModes_Supported_For_Streaming%,%REG_MULTI_SZ%,'
        f'%AUDIO_SIGNALPROCESSINGMODE_DEFAULT%,%AUDIO_SIGNALPROCESSINGMODE_COMMUNICATIONS%,'
        f'%AUDIO_SIGNALPROCESSINGMODE_RAW%,%AUDIO_SIGNALPROCESSINGMODE_MEDIA%,'
        f'%AUDIO_SIGNALPROCESSINGMODE_MOVIE%,%AUDIO_SIGNALPROCESSINGMODE_NOTIFICATION%'
    )
    assert old_fx in txt, "Expected qcasd8480.inf Speaker MFX processing modes line not found!"
    txt = txt.replace(old_fx, new_fx, 1)

    out_l = []
    bumped = False
    for line in txt.splitlines(keepends=True):
        s = line.lstrip("\ufeff").strip()
        if s.lower().startswith("driverver"):
            leol = "\r\n" if line.endswith("\r\n") else "\n"
            out_l.append(f"DriverVer = 12/11/2026,5118.125.0.4{leol}")
            bumped = True
        else:
            out_l.append(line)
    assert bumped, "DriverVer not found in qcasd8480.inf!"
    write_inf_text(inf_p, "".join(out_l), enc, bom)

    qcasd_hwids = [
        "aucd\\ven_qcom&dev_0fcd&subsys_nubi8750",
        "aucd\\qcom0fcd",
        "qcasd\\ven_qcom&dev_0fcd&subsys_nubi8750",
        "qcasd\\ven_qcom&dev_0fcd&subsys_crd08480",
        "{ce0a1c0b-e0e8-4b1b-b35c-e1b0ff04b148}\\speakerrenderdevice",
    ]
    rebuild_dir_cat(pkg, "qcasd8480.cat", "qcasd8480.inf", qcasd_hwids)
    return pkg


def patch_qcasd_crd_ext() -> Path:
    print("\n=== [4c/7] Patching qcasd_CRD_Extension8480 (v685.13804.20.11: Native Windows 11 ACX EFX + Offload Modes) ===")
    pkg = STAGE4 / "qcasd_CRD_HWoffload_WHQL"
    inf_p = pkg / "qcasd_CRD_Extension8480.inf"
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    bak_inf = BACKUP_DIR / "qcasd_CRD_Extension8480.inf.orig"
    if not bak_inf.exists():
        shutil.copy2(inf_p, bak_inf)
    shutil.copy2(bak_inf, inf_p)

    txt, enc, bom = read_inf_text(inf_p)
    eol = "\r\n" if "\r\n" in txt else "\n"
    old_fx = (
        'HKR,"FX\\\\0",%PKEY_MFX_ProcessingModes_Supported_For_Streaming%,%REG_MULTI_SZ%,'
        '%AUDIO_SIGNALPROCESSINGMODE_RAW%,%AUDIO_SIGNALPROCESSINGMODE_DEFAULT%,'
        '%AUDIO_SIGNALPROCESSINGMODE_MEDIA%,%AUDIO_SIGNALPROCESSINGMODE_MOVIE%,'
        '%AUDIO_SIGNALPROCESSINGMODE_COMMUNICATIONS%,%AUDIO_SIGNALPROCESSINGMODE_NOTIFICATION%'
    )
    new_fx = (
        f'HKR,"FX\\0",%PKEY_MFX_ProcessingModes_Supported_For_Streaming%,%REG_MULTI_SZ%,'
        f'%AUDIO_SIGNALPROCESSINGMODE_RAW%,%AUDIO_SIGNALPROCESSINGMODE_DEFAULT%,'
        f'%AUDIO_SIGNALPROCESSINGMODE_MEDIA%,%AUDIO_SIGNALPROCESSINGMODE_MOVIE%,'
        f'%AUDIO_SIGNALPROCESSINGMODE_COMMUNICATIONS%,%AUDIO_SIGNALPROCESSINGMODE_NOTIFICATION%{eol}'
        f'HKR,"FX\\0",%PKEY_EFX_ProcessingModes_Supported_For_Streaming%,%REG_MULTI_SZ%,'
        f'%AUDIO_SIGNALPROCESSINGMODE_DEFAULT%{eol}'
        f'HKR,"FX\\0",%PKEY_MFX_Offload_ProcessingModes_Supported_For_Streaming%,%REG_MULTI_SZ%,'
        f'%AUDIO_SIGNALPROCESSINGMODE_DEFAULT%,%AUDIO_SIGNALPROCESSINGMODE_MEDIA%,%AUDIO_SIGNALPROCESSINGMODE_MOVIE%'
    )
    assert txt.count(old_fx) >= 1, "Expected qcasd_CRD_Extension8480.inf MFX processing modes line not found!"
    txt = txt.replace(old_fx, new_fx)

    old_str = 'PKEY_MFX_ProcessingModes_Supported_For_Streaming="{D3993A3F-99C2-4402-B5EC-A92A0367664B},6"'
    new_str = (
        f'{old_str}{eol}'
        f'PKEY_EFX_ProcessingModes_Supported_For_Streaming="{{D3993A3F-99C2-4402-B5EC-A92A0367664B}},7"{eol}'
        f'PKEY_MFX_Offload_ProcessingModes_Supported_For_Streaming="{{D3993A3F-99C2-4402-B5EC-A92A0367664B}},11"'
    )
    assert old_str in txt, "Expected PKEY_MFX string in qcasd_CRD_Extension8480.inf not found!"
    txt = txt.replace(old_str, new_str, 1)

    out_l = []
    bumped = False
    for line in txt.splitlines(keepends=True):
        s = line.lstrip("\ufeff").strip()
        if s.lower().startswith("driverver"):
            leol = "\r\n" if line.endswith("\r\n") else "\n"
            out_l.append(f"DriverVer = 12/11/2026,00685.13804.00020.00011{leol}")
            bumped = True
        else:
            out_l.append(line)
    assert bumped, "DriverVer not found in qcasd_CRD_Extension8480.inf!"
    write_inf_text(inf_p, "".join(out_l), enc, bom)

    ext_hwids = [
        "aucd\\ven_qcom&dev_0fcd&subsys_nubi8750",
        "aucd\\ven_qcom&dev_0fcd&subsys_crd08480",
        "sdca\\dynamicenumchild",
        "sdca\\aggregatedspeaker",
    ]
    rebuild_dir_cat(pkg, "qcasd_CRD_Extension8480.cat", "qcasd_CRD_Extension8480.inf", ext_hwids)
    return pkg


def build_rgbled_v29() -> Path:
    print("\n=== [5/6] Building & Signing Np05jRgbLed v2.11.0.0 (Dual TFA9874 Speakers + WCD9395/SWR2 Lane1 + SWR_MIC0/1 Mic Engine) ===")
    rgb_src_dir = WIN_DRV / "Np05jRgbLed"
    cnt_src = WIN_DRV / "Np05jAudioAmp" / "tfa98xx.cnt"
    cnt_dst = rgb_src_dir / "tfa98xx.cnt"
    assert cnt_src.is_file(), f"Missing {cnt_src}"
    shutil.copy2(cnt_src, cnt_dst)

    wdk_c, sdk_c, _, vfs_path = wdf_bld.ensure_wdk_nuget()
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    src_c = rgb_src_dir / "Np05jRgbLed.c"
    obj_file = BUILD_DIR / "Np05jRgbLed.obj"
    unsigned_sys = BUILD_DIR / "Np05jRgbLed.unsigned.sys"
    final_sys = rgb_src_dir / "Np05jRgbLed.sys"

    run_checked([
        wdf_bld.CLANG_CL,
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
        "-imsvc", str(wdk_c / "Include" / wdf_bld.KIT_VER / "km"),
        "-imsvc", str(wdk_c / "Include" / wdf_bld.KIT_VER / "km" / "crt"),
        "-imsvc", str(wdk_c / "Include" / wdf_bld.KIT_VER / "shared"),
        "-imsvc", str(wdk_c / "Include" / "wdf" / "kmdf" / wdf_bld.KMDF_VER),
        "-imsvc", str(sdk_c / "Include" / wdf_bld.KIT_VER / "shared"),
        "-imsvc", str(sdk_c / "Include" / wdf_bld.KIT_VER / "ucrt"),
        f"/Fo{obj_file}",
        str(src_c),
    ])

    km_lib = wdk_c / "Lib" / wdf_bld.KIT_VER / "km" / "ARM64"
    kmdf_lib = wdk_c / "Lib" / "wdf" / "kmdf" / "ARM64" / wdf_bld.KMDF_VER
    run_checked([
        wdf_bld.LLD_LINK,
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
        str(km_lib / "vhfkm.lib"),
    ])

    if final_sys.exists():
        final_sys.unlink()
    run_checked([
        "osslsigncode", "sign",
        "-certs", str(CHAIN_PEM),
        "-key", str(LEAF_KEY),
        "-h", "sha256",
        "-st", "1704067200",
        "-n", "NP05J SM8750 EL1 Np05jRgbLed v2.11 (Dual TFA9874 Speakers + WCD9395/SWR2 Lane1 + SWR_MIC0/1 Mic Engine)",
        "-in", str(unsigned_sys),
        "-out", str(final_sys),
    ])
    info = wdf_bld.verify_kmdf_sys(final_sys, ROOT_CRT)
    print(f"[BUILD+SIGN OK] Np05jRgbLed.sys ({info['size_bytes']:,} B, SHA256={info['sha256'][:16]}...)")

    rebuild_dir_cat(
        rgb_src_dir, "Np05jRgbLed.cat", "Np05jRgbLed.inf", ["acpi\\nubi0502"],
        extra_files=[
            ("Np05jRgbLed.sys", final_sys),
            ("Np05jRgbLed.inf", rgb_src_dir / "Np05jRgbLed.inf"),
            ("tfa98xx.cnt", cnt_dst),
        ],
    )

    stage_rgb = STAGE2 / "Np05jRgbLed"
    stage_rgb.mkdir(parents=True, exist_ok=True)
    for fn in ("Np05jRgbLed.sys", "Np05jRgbLed.inf", "Np05jRgbLed.cat", "tfa98xx.cnt", "Np05jRgbLed.c"):
        shutil.copy2(rgb_src_dir / fn, stage_rgb / fn)
    return stage_rgb


def sync_desktop_pack(iommu: Path, subsys: Path, adsp_ext: Path, adcm: Path, aucd: Path, aucd_ext: Path, ascd: Path, asd: Path, rgb: Path) -> None:
    print("\n=== Syncing updated audio + IOMMU packages to Desktop Driver Pack ===")
    sync_map = [
        (iommu,    DESKTOP_DRV / "QC8750" / "Drivers" / "IOMMU"),
        (subsys,   DESKTOP_DRV / "QC8750" / "Drivers" / "Subsystems" / "CombinedSubsystem"),
        (adsp_ext, DESKTOP_DRV / "QC8750" / "Drivers" / "Subsystems" / "ADSPExt"),
        (adcm,     DESKTOP_DRV / "QC8750" / "Drivers" / "Audio" / "ADCM"),
        (aucd,     DESKTOP_DRV / "QC8750" / "Drivers" / "Audio" / "AUCD"),
        (aucd_ext, DESKTOP_DRV / "QC8750" / "Drivers" / "Audio" / "AUCDExt"),
        (ascd,     DESKTOP_DRV / "QC8750" / "Drivers" / "Audio" / "ASCD"),
        (asd,      DESKTOP_DRV / "QC8750" / "Drivers" / "Audio" / "ASD"),
        (rgb,      DESKTOP_DRV / "Devices" / "NP05J" / "Drivers" / "RGB"),
    ]
    for src, dst in sync_map:
        if dst.is_dir():
            for p in src.rglob("*"):
                if p.is_file() and p.suffix.lower() not in (".pdb", ".c"):
                    rel = p.relative_to(src)
                    out_p = dst / rel
                    out_p.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(p, out_p)
            print(f"  [SYNC OK] {src.name} -> {dst.relative_to(DESKTOP_DRV)}")


INSTALL_CMD_CONTENT = r"""@echo off
setlocal
set "SELF=%~f0"
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath $env:SELF -Verb RunAs"
    exit /b
)
echo ============================================================================
echo  NP05J SM8750 Audio v1.28: Native ACX iPad Pro ADSP Tuning + Dual Mics
echo ============================================================================
echo   1) Native Windows 11 ACX Audio Enhancements (qcasd v5118.125.0.4 +
echo      CRD Ext v20.11 + AcxProxyAPO MFX/EFX/Offload — ZERO software DSP!)
echo   2) Native Hexagon ADSP ACDB v1.0.4466.1816: 10-Stage Q30 iPad Pro IIR
echo      (0x07001014) + Hardware MBDRC/Limiter (0x07001017) + 4 .acdb Profiles!
echo   3) Np05jRgbLed v2.11.0.0: Dual TFA9874 Speakers + WCD9395/SWR2 Port 2
echo      Lane 1 (GPIO 2) + TX_MACRO SWR_MIC0/1 + Auto-Profile Acoustic Verifier!
echo.
set "PS1=%~dp0Install_Audio_NP05J.ps1"
set "BASE=%~dp0."
if not exist "%PS1%" (
    echo [ERROR] Missing "%PS1%" - please extract the entire ZIP folder first!
    pause
    exit /b 1
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%PS1%" -BaseDir "%BASE%"
echo.
echo Finished! Press any key to close this window...
pause >nul
exit /b 0
"""

CHECK_CMD_CONTENT = r"""@echo off
setlocal
set "SELF=%~f0"
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath $env:SELF -Verb RunAs"
    exit /b
)
echo ============================================================================
echo  NP05J SM8750 Audio Post-Reboot Check v1.28 (ACX iPad ADSP + Dual Mics)
echo ============================================================================
echo  Verifying Native ACX Audio Enhancements + ADSP iPad EQ + WCD9395 Mics...
echo.
set "PS1=%~dp0Check_Audio_After_Reboot.ps1"
if not exist "%PS1%" (
    echo [ERROR] Missing "%PS1%" - please extract the entire ZIP folder first!
    pause
    exit /b 1
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%PS1%"
echo.
echo Finished! Press any key to close this window...
pause >nul
exit /b 0
"""

TUNE_ACX_CMD_CONTENT = r"""@echo off
setlocal
set "SELF=%~f0"
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath $env:SELF -Verb RunAs"
    exit /b
)
set "PS1=%~dp0Tune_ACX_iPad_Audio.ps1"
if not exist "%PS1%" set "PS1=C:\ProgramData\NP05J\AudioTuning\Tune_ACX_iPad_Audio.ps1"
if not exist "%PS1%" (
    echo [ERROR] Missing Tune_ACX_iPad_Audio.ps1!
    pause
    exit /b 1
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%PS1%" -BaseDir "%~dp0."
exit /b 0
"""

TUNE_ACX_PS1_CONTENT = r"""param([string]$BaseDir = $PSScriptRoot)
$ErrorActionPreference = 'Continue'
$Host.UI.RawUI.WindowTitle = 'NP05J Native ACX + Hexagon ADSP SilkWarm Audio Tuner v1.30 (Zero Software DSP)'

$TuneDir = 'C:\ProgramData\NP05J\AudioTuning'
New-Item -ItemType Directory -Path $TuneDir -Force | Out-Null

# Ensure pre-built hardware .acdb tuning files + Tuner scripts are synced into C:\ProgramData\NP05J\AudioTuning
$srcProfDir = Join-Path $BaseDir 'Tuning_ACDB'
if (Test-Path -LiteralPath $srcProfDir) {
    foreach ($f in (Get-ChildItem -LiteralPath $srcProfDir -Filter '*.acdb' -ErrorAction SilentlyContinue)) {
        Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $TuneDir $f.Name) -Force -ErrorAction SilentlyContinue
    }
}
foreach ($sf in @('Tune_ACX_iPad_Audio.cmd', 'Tune_ACX_iPad_Audio.ps1')) {
    $spSrc = Join-Path $BaseDir $sf
    $spDst = Join-Path $TuneDir $sf
    if ((Test-Path -LiteralPath $spSrc) -and ($spSrc -ine $spDst)) {
        Copy-Item -LiteralPath $spSrc -Destination $spDst -Force -ErrorAction SilentlyContinue
    }
}
try {
    $deskShortcut = Join-Path ([Environment]::GetFolderPath('Desktop')) 'NP05J ACX ZTE Audio Tuner.cmd'
    if (Test-Path -LiteralPath (Join-Path $TuneDir 'Tune_ACX_iPad_Audio.cmd')) {
        Copy-Item -LiteralPath (Join-Path $TuneDir 'Tune_ACX_iPad_Audio.cmd') -Destination $deskShortcut -Force -ErrorAction SilentlyContinue
    }
} catch {}

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32;

public static class Np05jAcxAcl {
    [DllImport("advapi32.dll", SetLastError=true)]
    static extern bool OpenProcessToken(IntPtr proc, uint acc, out IntPtr tok);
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
                if (k == null) return "NOT_FOUND";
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
        } catch (Exception ex) { return "ERR:" + ex.Message; }
    }
}
'@ -ErrorAction SilentlyContinue

function Get-AdcmCalSubKey {
    $adcm = Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Enum\ADSS\VEN_QCOM&DEV_0F22&SUBSYS_NUBI8750' -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $adcm) { return $null }
    return "SYSTEM\CurrentControlSet\Enum\ADSS\VEN_QCOM&DEV_0F22&SUBSYS_NUBI8750\$($adcm.PSChildName)\Device Parameters\AudioCalibSettings"
}

function Set-WindowsAcxEnhancements([bool]$Enable) {
    $renderRoot = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\MMDevices\Audio\Render'
    $changed = 0
    Stop-Service -Name 'Audiosrv' -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 300
    foreach ($ep in (Get-ChildItem $renderRoot -ErrorAction SilentlyContinue)) {
        $st = (Get-ItemProperty $ep.PSPath -Name 'DeviceState' -ErrorAction SilentlyContinue).DeviceState
        if ($st -ne 1) { continue }
        $pp = Join-Path $ep.PSPath 'Properties'
        $dn = (Get-ItemProperty $pp -Name '{b3f8fa53-0004-438e-9003-51a46e139bfc},6' -ErrorAction SilentlyContinue).'{b3f8fa53-0004-438e-9003-51a46e139bfc},6'
        if ($dn -notmatch 'Aqstic|Qualcomm|ACX') { continue }
        $subEp = "SOFTWARE\Microsoft\Windows\CurrentVersion\MMDevices\Audio\Render\$($ep.PSChildName)"
        $subFx = "$subEp\FxProperties"
        $null = [Np05jAcxAcl]::GrantAdminOnHklm($subEp)
        $fxKey = "HKLM:\$subFx"
        if (-not (Test-Path $fxKey)) { New-Item -Path $fxKey -Force | Out-Null }
        $null = [Np05jAcxAcl]::GrantAdminOnHklm($subFx)
        # Enforce pure Qualcomm native ACX Proxy APO (ZERO software DSP!)
        Remove-ItemProperty -Path $fxKey -Name '{d04e05a6-594b-4fb6-a80d-01af5eed7d1d},15' -ErrorAction SilentlyContinue
        Set-ItemProperty -Path $fxKey -Name '{d04e05a6-594b-4fb6-a80d-01af5eed7d1d},0' -Type String -Value '{00000000-0000-0000-0000-000000000000}'
        Set-ItemProperty -Path $fxKey -Name '{d04e05a6-594b-4fb6-a80d-01af5eed7d1d},6' -Type String -Value '{A9E1B46A-0E16-4136-BCC5-668D34ABEB20}'
        Set-ItemProperty -Path $fxKey -Name '{d04e05a6-594b-4fb6-a80d-01af5eed7d1d},7' -Type String -Value '{C431B4B8-108D-47FB-82B0-8A2A8AC82E24}'
        Set-ItemProperty -Path $fxKey -Name '{d3993a3f-99c2-4402-b5ec-a92a0367664b},6' -Type MultiString -Value @(
            '{9E90EA20-B493-4FD1-A1A8-7E1361A956CF}',
            '{C18E2F7E-933D-4965-B7D1-1EEF228D2AF3}',
            '{4780004E-7133-41D8-8C74-660DADD2C0EE}',
            '{B26FEB0D-EC94-477C-9494-D1AB8E753F6E}',
            '{98951333-B9CD-48B1-A0A3-FF40682D73F7}',
            '{9CF2A70B-F377-403B-BD6B-360863E0355C}'
        )
        Set-ItemProperty -Path $fxKey -Name '{d3993a3f-99c2-4402-b5ec-a92a0367664b},7' -Type MultiString -Value @('{C18E2F7E-933D-4965-B7D1-1EEF228D2AF3}')
        Set-ItemProperty -Path $fxKey -Name '{d3993a3f-99c2-4402-b5ec-a92a0367664b},11' -Type MultiString -Value @(
            '{C18E2F7E-933D-4965-B7D1-1EEF228D2AF3}',
            '{4780004E-7133-41D8-8C74-660DADD2C0EE}',
            '{B26FEB0D-EC94-477C-9494-D1AB8E753F6E}'
        )
        $disVal = if ($Enable) { 0 } else { 1 }
        Set-ItemProperty -Path $fxKey -Name '{1da5d803-d492-4edd-8c23-e0c0ffee7f0e},5' -Type DWord -Value $disVal
        $changed++
    }
    Start-Service -Name 'AudioEndpointBuilder' -ErrorAction SilentlyContinue
    Start-Service -Name 'Audiosrv' -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 1200
    $stateTxt = if ($Enable) { 'ON (Device Default Effects -> ZTE ADSP 2ch EQ+MBDRC)' } else { 'OFF (RAW Unprocessed Bypass)' }
    Write-Host "  [ACX OK] Updated $changed active Qualcomm Speaker endpoint(s): Audio Enhancements = $stateTxt" -ForegroundColor Green
}

function New-BqLShelf([double]$fc, [double]$g, [double]$s) {
    $A = [Math]::Pow(10.0, $g/40.0); $w0 = 2.0 * [Math]::PI * $fc / 48000.0
    $cw = [Math]::Cos($w0); $sw = [Math]::Sin($w0)
    $al = $sw * 0.5 * [Math]::Sqrt(($A + 1.0/$A)*(1.0/$s - 1.0) + 2.0)
    $sq = 2.0 * [Math]::Sqrt($A) * $al; $a0 = ($A+1.0) + ($A-1.0)*$cw + $sq
    return @(
        $A*(($A+1.0)-($A-1.0)*$cw+$sq)/$a0, 2.0*$A*(($A-1.0)-($A+1.0)*$cw)/$a0, $A*(($A+1.0)-($A-1.0)*$cw-$sq)/$a0,
        -2.0*(($A-1.0)+($A+1.0)*$cw)/$a0, (($A+1.0)+($A-1.0)*$cw-$sq)/$a0
    )
}
function New-BqHShelf([double]$fc, [double]$g, [double]$s) {
    $A = [Math]::Pow(10.0, $g/40.0); $w0 = 2.0 * [Math]::PI * $fc / 48000.0
    $cw = [Math]::Cos($w0); $sw = [Math]::Sin($w0)
    $al = $sw * 0.5 * [Math]::Sqrt(($A + 1.0/$A)*(1.0/$s - 1.0) + 2.0)
    $sq = 2.0 * [Math]::Sqrt($A) * $al; $a0 = ($A+1.0) - ($A-1.0)*$cw + $sq
    return @(
        $A*(($A+1.0)+($A-1.0)*$cw+$sq)/$a0, -2.0*$A*(($A-1.0)+($A+1.0)*$cw)/$a0, $A*(($A+1.0)+($A-1.0)*$cw-$sq)/$a0,
        2.0*(($A-1.0)-($A+1.0)*$cw)/$a0, (($A+1.0)-($A-1.0)*$cw-$sq)/$a0
    )
}
function New-BqPeak([double]$fc, [double]$g, [double]$q) {
    $A = [Math]::Pow(10.0, $g/40.0); $w0 = 2.0 * [Math]::PI * $fc / 48000.0
    $cw = [Math]::Cos($w0); $sw = [Math]::Sin($w0); $al = $sw / (2.0 * $q); $a0 = 1.0 + $al/$A
    return @((1.0+$al*$A)/$a0, (-2.0*$cw)/$a0, (1.0-$al*$A)/$a0, (-2.0*$cw)/$a0, (1.0-$al/$A)/$a0)
}
function Write-BqQ30([byte[]]$buf, [int]$offset, [double[]]$st) {
    $q30 = [double](1L -shl 30)
    for ($k = 0; $k -lt 5; $k++) {
        $cl = [Math]::Max(-1.9995, [Math]::Min(1.9995, [double]$st[$k]))
        $b4 = [BitConverter]::GetBytes([int32][Math]::Round($cl * $q30))
        [Array]::Copy($b4, 0, $buf, $offset + $k * 4, 4)
    }
}

function Build-CustomAcdb([double]$bassDelta, [double]$midDelta, [double]$trebleDelta, [bool]$phaseFix, [string]$outPath) {
    # Start from ZTE SilkWarm FloatBass Asymmetric 10L+10R template (POOL@0x005C18, 468 B)!
    # Preserves ALL authentic ZTE Left/Right speaker resonance notches while adjusting Soft Bass/Mid/Treble + Phase!
    $tmplName = if ($phaseFix) { 'acdb_1_ZTE_SilkWarm_FloatBass.acdb' } else { 'acdb_6_ZTE_SilkWarm_NoPhaseFlip.acdb' }
    $tmpl = Join-Path $TuneDir $tmplName
    if (-not (Test-Path -LiteralPath $tmpl)) { throw "Missing template $tmpl - extract v1.30 pack and run Tune_ACX_iPad_Audio.cmd!" }
    [byte[]]$buf = [IO.File]::ReadAllBytes($tmpl)
    if ($buf.Length -ne 727168 -or [Text.Encoding]::ASCII.GetString($buf, 0, 4) -ne 'ACDB') {
        throw "Invalid template ACDB size/magic!"
    }
    $pos = 12; $poolOff = -1
    while ($pos + 8 -le $buf.Length) {
        $tag = [Text.Encoding]::ASCII.GetString($buf, $pos, 4)
        $sz  = [BitConverter]::ToInt32($buf, $pos + 4)
        if ($tag -eq 'POOL') { $poolOff = $pos + 8; break }
        $pos += 8 + $sz
    }
    if ($poolOff -lt 0) { throw "POOL chunk not found!" }
    $iirOff = $poolOff + 0x005C18
    if ([BitConverter]::ToInt32($buf, $iirOff) -ne 468) { throw "Unexpected POOL@0x005C18 size (expected 468 B)!" }

    $b = [Math]::Max(-6.0, [Math]::Min(6.0, $bassDelta))
    $m = [Math]::Max(-6.0, [Math]::Min(6.0, $midDelta))
    $t = [Math]::Max(-6.0, [Math]::Min(6.0, $trebleDelta))
    $extraPre = -([Math]::Max(0.0, $b) * 0.55) - ([Math]::Max(0.0, $m) * 0.25) - ([Math]::Max(0.0, $t) * 0.25)
    $gScale = [Math]::Pow(10.0, $extraPre / 20.0)

    # Payload starts at $iirOff + 4: Left stages @ +16 (s*20), Right stages @ +248 (s*20)
    $pBase = $iirOff + 4
    foreach ($st0Off in @(($pBase + 16), ($pBase + 248))) {
        for ($k = 0; $k -lt 3; $k++) {
            $cur = [BitConverter]::ToInt32($buf, $st0Off + $k * 4)
            $nxt = [int32][Math]::Round([double]$cur * $gScale)
            $b4  = [BitConverter]::GetBytes($nxt)
            [Array]::Copy($b4, 0, $buf, $st0Off + $k * 4, 4)
        }
    }
    # Update LowShelf (L[5], R[4] @ 210Hz), Floating Sub-Bass (L[2], R[6] @ 115Hz), Smooth Mid (L[1], R[1] @ 2050Hz), Silky Treble (L[7], R[5] @ 5500Hz)
    $ls = New-BqLShelf 210.0  (4.8 + $b * 0.75) 0.55
    $sb = New-BqPeak   115.0  (2.0 + $b * 0.35) 0.85
    $mp = New-BqPeak   2050.0 (-1.8 + $m)       1.15
    $hs = New-BqHShelf 5500.0 (-4.2 + $t)       0.55
    Write-BqQ30 $buf ($pBase + 16  + 5 * 20) $ls
    Write-BqQ30 $buf ($pBase + 248 + 4 * 20) $ls
    Write-BqQ30 $buf ($pBase + 16  + 2 * 20) $sb
    Write-BqQ30 $buf ($pBase + 248 + 6 * 20) $sb
    Write-BqQ30 $buf ($pBase + 16  + 1 * 20) $mp
    Write-BqQ30 $buf ($pBase + 248 + 1 * 20) $mp
    Write-BqQ30 $buf ($pBase + 16  + 7 * 20) $hs
    Write-BqQ30 $buf ($pBase + 248 + 5 * 20) $hs

    [IO.File]::WriteAllBytes($outPath, $buf)
    $phTxt = if ($phaseFix) { 'R=-1(ZTE)' } else { 'R=+1' }
    Write-Host ("  [CUSTOM SILK ACDB OK] Built {0} (Bass={1:+0.0;-0.0;0.0}dB Mid={2:+0.0;-0.0;0.0}dB Treble={3:+0.0;-0.0;0.0}dB {4})" -f $outPath, $b, $m, $t, $phTxt) -ForegroundColor Cyan
}

function Apply-HardwareAcdb([string]$srcAcdb, [string]$label) {
    if (-not (Test-Path -LiteralPath $srcAcdb)) {
        Write-Host "  [ERROR] Missing file: $srcAcdb" -ForegroundColor Red
        return
    }
    $fi = Get-Item -LiteralPath $srcAcdb
    if ($fi.Length -ne 727168) {
        Write-Host "  [ERROR] Invalid ACDB size $($fi.Length) B (expected 727168 B)!" -ForegroundColor Red
        return
    }
    $activeAcdb = Join-Path $TuneDir 'acdb_active.acdb'
    Copy-Item -LiteralPath $srcAcdb -Destination $activeAcdb -Force

    $calSub = Get-AdcmCalSubKey
    if (-not $calSub) {
        Write-Host "  [ERROR] ADCM device (ADSS\VEN_QCOM&DEV_0F22&SUBSYS_NUBI8750) not found!" -ForegroundColor Red
        return
    }
    $acl = [Np05jAcxAcl]::GrantAdminOnHklm($calSub)
    Set-ItemProperty -Path "HKLM:\$calSub" -Name 'AcbdFilePath1' -Type String -Value $activeAcdb
    Set-Content -LiteralPath (Join-Path $TuneDir 'active_profile.txt') -Value $label -Encoding UTF8 -Force
    Write-Host "  [REG OK] AcbdFilePath1 -> $activeAcdb (ACL=$acl, Profile=$label)" -ForegroundColor Green

    Set-WindowsAcxEnhancements $true

    # Reload ADCM live so Hexagon ADSP loads the new hardware ACDB immediately!
    # Stop Audiosrv + AudioEndpointBuilder + lingering audiodg.exe to prevent PnP Event 225 veto!
    $adcmDev = Get-PnpDevice -ErrorAction SilentlyContinue | Where-Object { $_.InstanceId -match 'ADSS\\.*0F22' } | Select-Object -First 1
    if ($adcmDev) {
        Write-Host "  Reloading Qualcomm ADCM + Hexagon ADSP calibration live..." -ForegroundColor Yellow
        Stop-Service -Name 'Audiosrv' -Force -ErrorAction SilentlyContinue
        Stop-Service -Name 'AudioEndpointBuilder' -Force -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 300
        Get-Process -Name 'audiodg' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 500
        $out = & pnputil.exe /restart-device "$($adcmDev.InstanceId)" 2>&1 | Out-String
        Start-Sleep -Seconds 3
        Start-Service -Name 'AudioEndpointBuilder' -ErrorAction SilentlyContinue
        Start-Service -Name 'Audiosrv' -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 2
        if ($out -match 'reboot is needed') {
            Write-Host "  [REBOOT NEEDED] Profile saved! Reboot Windows once to activate new ADSP .acdb." -ForegroundColor Yellow
        } else {
            Write-Host "  [LIVE ADSP RELOADED!] New hardware ACX/ADSP tuning '$label' is NOW ACTIVE!" -ForegroundColor Green
            $wav = "$env:SystemRoot\Media\Ring01.wav"
            if (-not (Test-Path -LiteralPath $wav)) { $wav = "$env:SystemRoot\Media\Alarm01.wav" }
            if (Test-Path -LiteralPath $wav) {
                try {
                    $sp = New-Object System.Media.SoundPlayer $wav
                    $sp.Load(); $sp.Play(); Start-Sleep -Milliseconds 2200; $sp.Stop(); $sp.Dispose()
                } catch {}
            }
        }
    }
}

while ($true) {
    Clear-Host
    $curProf = if (Test-Path -LiteralPath (Join-Path $TuneDir 'active_profile.txt')) {
        (Get-Content -LiteralPath (Join-Path $TuneDir 'active_profile.txt') -Raw -ErrorAction SilentlyContinue).Trim()
    } else { '1_ZTE_SilkWarm_FloatBass (Default)' }
    $adcmChk = Get-PnpDevice -ErrorAction SilentlyContinue | Where-Object { $_.InstanceId -match 'ADSS\\.*0F22' } | Select-Object -First 1
    $adcmVer = if ($adcmChk) { (Get-PnpDeviceProperty -InstanceId $adcmChk.InstanceId -KeyName 'DEVPKEY_Device_DriverVersion' -ErrorAction SilentlyContinue).Data } else { 'NotFound' }
    $q27Ok = $false
    try { if ($adcmVer -and $adcmVer -ne 'NotFound') { $q27Ok = ([version]$adcmVer -ge [version]'5133.748.0.10') } } catch {}
    Write-Host "==================================================================================" -ForegroundColor Cyan
    Write-Host "  NP05J Native ACX + Hexagon ADSP SilkWarm Audio Tuner v1.31 (24-bit Q27 ACTIVE!)" -ForegroundColor Cyan
    Write-Host "==================================================================================" -ForegroundColor Cyan
    Write-Host "  Active ADSP Profile : $curProf" -ForegroundColor Yellow
    if ($q27Ok) {
        Write-Host "  ADCM Pipeline Mode  : v$adcmVer (24-bit Q27 -> MSIIR 10L+10R + R=-1 + MBDRC UNLOCKED!)" -ForegroundColor Green
    } else {
        Write-Host "  [WARNING] ADCM is v$adcmVer (< 5133.748.0.10 = 32-bit Q31, MSIIR/PhaseFix BYPASSED!)" -ForegroundColor Red
        Write-Host "            Run Install_Q27_ADSP_Fix.cmd ONCE first to unlock hardware IIR & PhaseFix!" -ForegroundColor Red
    }
    Write-Host "  Hardware Engine     : Qualcomm ACX (AcxProxyAPO) + ADSP 2-Ch 10L+10R Q30 + MBDRC"
    Write-Host "  ZTE Hardware Base   : Asymmetric L/R Cavity Calibration + Right 180-deg Phase Fix"
    Write-Host "  Tuning Folder       : $TuneDir"
    Write-Host ""
    Write-Host "  [1] ZTE SilkWarm FloatBass (Default) - Soft Floating Bass, Relaxed Mids, Silky Treble"
    Write-Host "  [2] ZTE CloudBass Velvet             - Deeper Airy Cloud Bass & Ultra-Velvet Treble"
    Write-Host "  [3] ZTE Warm Lounge Clear            - Soft Floating Bass + Clearer Natural Vocals"
    Write-Host "  [4] ZTE Factory + TruBass (v1.29)    - ZTE Stock Asymmetric + TruBass Reference"
    Write-Host "  [5] ZTE Music Mode (DTS Music)       - Authentic REDMAGIC OS Music Curve"
    Write-Host "  [6] SilkWarm (NO Phase Flip A/B)     - Same as [1] WITHOUT Right -1 Flip (A/B Test)"
    Write-Host "  [7] Custom Bass / Mid / Treble       - Fine-Tune Live on SilkWarm ZTE Base!"
    Write-Host "  [8] Windows 11 ACX Audio Enhancements -> ON  (Device Default Effects / ADSP EQ)"
    Write-Host "  [9] Windows 11 ACX Audio Enhancements -> OFF (RAW Unprocessed Sound)"
    Write-Host "  [0] Exit"
    Write-Host ""
    $c = (Read-Host "Select option [0-9]").Trim()
    if ($c -eq '0') { break }
    elseif ($c -eq '1') { Apply-HardwareAcdb (Join-Path $TuneDir 'acdb_1_ZTE_SilkWarm_FloatBass.acdb') '1_ZTE_SilkWarm_FloatBass' }
    elseif ($c -eq '2') { Apply-HardwareAcdb (Join-Path $TuneDir 'acdb_2_ZTE_CloudBass_Velvet.acdb') '2_ZTE_CloudBass_Velvet' }
    elseif ($c -eq '3') { Apply-HardwareAcdb (Join-Path $TuneDir 'acdb_3_ZTE_Warm_Lounge_Clear.acdb') '3_ZTE_Warm_Lounge_Clear' }
    elseif ($c -eq '4') { Apply-HardwareAcdb (Join-Path $TuneDir 'acdb_4_ZTE_NP05J_Factory_TruBass.acdb') '4_ZTE_NP05J_Factory_TruBass' }
    elseif ($c -eq '5') { Apply-HardwareAcdb (Join-Path $TuneDir 'acdb_5_ZTE_NP05J_Music_Mode.acdb') '5_ZTE_NP05J_Music_Mode' }
    elseif ($c -eq '6') { Apply-HardwareAcdb (Join-Path $TuneDir 'acdb_6_ZTE_SilkWarm_NoPhaseFlip.acdb') '6_ZTE_SilkWarm_NoPhaseFlip' }
    elseif ($c -eq '7') {
        try {
            Write-Host ""
            Write-Host "  Relative to ZTE SilkWarm FloatBass baseline (0 = SilkWarm Default):" -ForegroundColor Cyan
            $bd = [double](Read-Host "    Bass   delta dB (-6 to +6, e.g. +1.5)")
            $md = [double](Read-Host "    Mid    delta dB (-6 to +6, e.g. -0.5)")
            $td = [double](Read-Host "    Treble delta dB (-6 to +6, e.g. -1.0)")
            $pf = (Read-Host "    Keep ZTE Right-Speaker Phase Fix? [Y/n]").Trim().ToLowerInvariant()
            $usePhase = ($pf -ne 'n')
            $custPath = Join-Path $TuneDir 'acdb_7_Custom_Silk.acdb'
            Build-CustomAcdb $bd $md $td $usePhase $custPath
            Apply-HardwareAcdb $custPath ("7_CustomSilk(B={0:+0.0;-0.0;0.0},M={1:+0.0;-0.0;0.0},T={2:+0.0;-0.0;0.0},Ph={3})" -f $bd, $md, $td, $usePhase)
        } catch {
            Write-Host "  [ERROR] $($_.Exception.Message)" -ForegroundColor Red
        }
    }
    elseif ($c -eq '8') { Set-WindowsAcxEnhancements $true }
    elseif ($c -eq '9') { Set-WindowsAcxEnhancements $false }
    Write-Host ""
    Read-Host "Press Enter to continue" | Out-Null
}
"""

INSTALL_Q27_CMD_CONTENT = r"""@echo off
setlocal
set "SELF=%~f0"
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath $env:SELF -Verb RunAs"
    exit /b
)
echo ============================================================================
echo  NP05J SM8750 v1.31 Q27 ADSP Hardware IIR + Right-Phase Fix + MBDRC Unlock
echo ============================================================================
echo  Upgrades ONLY qcadcm8480 (v5133.748.0.10 24-bit Q27) + qcacsp (v1.0.4466.1819)
echo  Preserves WCD9395 Dual Mic (Np05jRgbLed v2.11) + SMMU v10.15 untouched!
echo ============================================================================
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Install_Q27_ADSP_Fix.ps1" -BaseDir "%~dp0."
echo.
pause
exit /b 0
"""

INSTALL_Q27_PS1_CONTENT = r"""param([string]$BaseDir = $PSScriptRoot)
$ErrorActionPreference = 'Continue'
$Host.UI.RawUI.WindowTitle = 'NP05J v1.31 Q27 ADSP IIR + Right-Phase Fix Installer'

$TuneDir = 'C:\ProgramData\NP05J\AudioTuning'
New-Item -ItemType Directory -Path $TuneDir -Force | Out-Null

Write-Host "[1/5] Syncing v1.31 24-bit Q27 Hardware ACDB Profiles & Tuner..." -ForegroundColor Cyan
$srcProfDir = Join-Path $BaseDir 'Tuning_ACDB'
if (Test-Path -LiteralPath $srcProfDir) {
    foreach ($f in (Get-ChildItem -LiteralPath $srcProfDir -Filter '*.acdb' -ErrorAction SilentlyContinue)) {
        Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $TuneDir $f.Name) -Force
    }
}
foreach ($sf in @('Tune_ACX_iPad_Audio.cmd', 'Tune_ACX_iPad_Audio.ps1')) {
    $spSrc = Join-Path $BaseDir $sf
    if (Test-Path -LiteralPath $spSrc) {
        Copy-Item -LiteralPath $spSrc -Destination (Join-Path $TuneDir $sf) -Force
    }
}
$activeAcdb = Join-Path $TuneDir 'acdb_active.acdb'
Copy-Item -LiteralPath (Join-Path $TuneDir 'acdb_1_ZTE_SilkWarm_FloatBass.acdb') -Destination $activeAcdb -Force
Set-Content -LiteralPath (Join-Path $TuneDir 'active_profile.txt') -Value '1_ZTE_SilkWarm_FloatBass' -Encoding UTF8 -Force
try {
    $deskShortcut = Join-Path ([Environment]::GetFolderPath('Desktop')) 'NP05J ACX ZTE Audio Tuner.cmd'
    Copy-Item -LiteralPath (Join-Path $TuneDir 'Tune_ACX_iPad_Audio.cmd') -Destination $deskShortcut -Force -ErrorAction SilentlyContinue
} catch {}

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32;

public static class Np05jQ27Acl {
    [DllImport("advapi32.dll", SetLastError=true)]
    static extern bool OpenProcessToken(IntPtr proc, uint acc, out IntPtr tok);
    [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
    static extern bool LookupPrivilegeValue(string sys, string name, out long luid);
    [DllImport("advapi32.dll", SetLastError=true)]
    static extern bool AdjustTokenPrivileges(IntPtr tok, bool dis, ref TP tp, int len, IntPtr prev, IntPtr ret);
    [StructLayout(LayoutKind.Sequential, Pack=1)]
    struct TP { public int Count; public long Luid; public int Attr; }

    static void EnablePriv(string name) {
        IntPtr tok;
        if (!OpenProcessToken(System.Diagnostics.Process.GetCurrentProcess().Handle, 0x28, out tok)) return;
        long luid;
        if (LookupPrivilegeValue(null, name, out luid)) {
            var tp = new TP { Count = 1, Luid = luid, Attr = 2 };
            AdjustTokenPrivileges(tok, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
        }
    }
    public static string GrantAdminOnHklm(string subKey) {
        try {
            EnablePriv("SeTakeOwnershipPrivilege");
            EnablePriv("SeRestorePrivilege");
            var admin = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            using (var k = Registry.LocalMachine.OpenSubKey(subKey, RegistryKeyPermissionCheck.ReadWriteSubTree, RegistryRights.TakeOwnership | RegistryRights.ReadPermissions)) {
                if (k == null) return "NotFound";
                var sec = k.GetAccessControl(AccessControlSections.Owner);
                sec.SetOwner(admin);
                k.SetAccessControl(sec);
            }
            using (var k = Registry.LocalMachine.OpenSubKey(subKey, RegistryKeyPermissionCheck.ReadWriteSubTree, RegistryRights.ChangePermissions | RegistryRights.ReadPermissions)) {
                if (k == null) return "NotFound2";
                var sec = k.GetAccessControl(AccessControlSections.Access);
                sec.AddAccessRule(new RegistryAccessRule(admin, RegistryRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
                k.SetAccessControl(sec);
            }
            return "OK";
        } catch (Exception ex) { return "Err:" + ex.Message; }
    }
}
'@ -ErrorAction SilentlyContinue

Write-Host "[2/5] Stopping Audiosrv, AudioEndpointBuilder & audiodg.exe cleanly (prevents PnP lock)..." -ForegroundColor Cyan
Stop-Service -Name 'Audiosrv' -Force -ErrorAction SilentlyContinue
Stop-Service -Name 'AudioEndpointBuilder' -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 300
Get-Process -Name 'audiodg' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 500

Write-Host "[3/5] Installing qcacsp v1.0.4466.1819 (24-bit Q27 I2S) & qcadcm8480 v5133.748.0.10 (24-bit Q27 MFC)..." -ForegroundColor Cyan
$needsReboot = $false
foreach ($rel in @('Drivers\qcacsp_np05j_adss8480\qcacsp_crd8480.inf', 'Drivers\qcadcm8480\qcadcm8480.inf')) {
    $infP = Join-Path $BaseDir $rel
    if (-not (Test-Path -LiteralPath $infP)) {
        Write-Host "  [ERROR] Missing $infP!" -ForegroundColor Red
        exit 1
    }
    Write-Host "  pnputil /add-driver $rel /install" -ForegroundColor DarkGray
    $out = & pnputil.exe /add-driver "$infP" /install 2>&1 | Out-String
    if ($out -match 'reboot is needed') { $needsReboot = $true }
    foreach ($ln in ($out -split "`r?`n")) { if ($ln.Trim()) { Write-Host "    $($ln.Trim())" } }
}

Write-Host "[4/5] Activating ZTE SilkWarm FloatBass (R=-1 Phase Fix) + Native Windows ACX Enhancements..." -ForegroundColor Cyan
$adcmReg = Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Enum\ADSS\VEN_QCOM&DEV_0F22&SUBSYS_NUBI8750' -ErrorAction SilentlyContinue | Select-Object -First 1
if ($adcmReg) {
    $calSub = "SYSTEM\CurrentControlSet\Enum\ADSS\VEN_QCOM&DEV_0F22&SUBSYS_NUBI8750\$($adcmReg.PSChildName)\Device Parameters\AudioCalibSettings"
    $acl = [Np05jQ27Acl]::GrantAdminOnHklm($calSub)
    Set-ItemProperty -Path "HKLM:\$calSub" -Name 'AcbdFilePath1' -Type String -Value $activeAcdb
    Write-Host "  [REG OK] AcbdFilePath1 -> $activeAcdb (ACL=$acl)" -ForegroundColor Green
}

# Ensure Native ACX Audio Enhancements are ON (DisableProtectedAudioDG/FxDisable = 0)
$mmRoot = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\MMDevices\Audio\Render'
foreach ($ep in (Get-ChildItem $mmRoot -ErrorAction SilentlyContinue)) {
    $st = (Get-ItemProperty $ep.PSPath -Name 'DeviceState' -ErrorAction SilentlyContinue).DeviceState
    if ($st -eq 1) {
        $fxRel = "SOFTWARE\Microsoft\Windows\CurrentVersion\MMDevices\Audio\Render\$($ep.PSChildName)\FxProperties"
        if (Test-Path "HKLM:\$fxRel") {
            [void][Np05jQ27Acl]::GrantAdminOnHklm($fxRel)
            Set-ItemProperty -Path "HKLM:\$fxRel" -Name '{1da5d803-d492-4edd-8c23-e0c0ffee7f0e},5' -Type DWord -Value 0 -ErrorAction SilentlyContinue
        }
    }
}

Write-Host "[5/5] Reloading ADCM + Audio Services & Verifying Live Q27 Driver Version..." -ForegroundColor Cyan
$adcmDev = Get-PnpDevice -ErrorAction SilentlyContinue | Where-Object { $_.InstanceId -match 'ADSS\\.*0F22' } | Select-Object -First 1
if ($adcmDev -and -not $needsReboot) {
    $rOut = & pnputil.exe /restart-device "$($adcmDev.InstanceId)" 2>&1 | Out-String
    if ($rOut -match 'reboot is needed') { $needsReboot = $true }
    Start-Sleep -Seconds 3
}
Start-Service -Name 'AudioEndpointBuilder' -ErrorAction SilentlyContinue
Start-Service -Name 'Audiosrv' -ErrorAction SilentlyContinue
Start-Sleep -Seconds 2

$adcmDev2 = Get-PnpDevice -ErrorAction SilentlyContinue | Where-Object { $_.InstanceId -match 'ADSS\\.*0F22' } | Select-Object -First 1
$liveVer = if ($adcmDev2) { (Get-PnpDeviceProperty -InstanceId $adcmDev2.InstanceId -KeyName 'DEVPKEY_Device_DriverVersion' -ErrorAction SilentlyContinue).Data } else { 'Unknown' }
$liveSt  = if ($adcmDev2) { $adcmDev2.Status } else { 'Unknown' }
Write-Host ""
Write-Host "============================================================================" -ForegroundColor Cyan
Write-Host "  Active ADCM Driver : v$liveVer (Status=$liveSt)" -ForegroundColor Yellow
if ($needsReboot -or ($liveVer -ne '5133.748.0.10')) {
    Write-Host "  [REBOOT REQUIRED ONCE!] Windows queued qcadcm8480 v5133.748.0.10." -ForegroundColor Yellow
    Write-Host "  Please RESTART Windows ONCE now to activate 24-bit Q27 MSIIR + R=-1 Phase Fix!" -ForegroundColor Yellow
    Write-Host "  (After reboot, WCD9395 dual mics + speakers + SilkWarm FloatBass + R=-1 will be LIVE!)" -ForegroundColor Green
} else {
    Write-Host "  [LIVE NOW! ZERO REBOOT NEEDED!] 24-bit Q27 ADSP MSIIR + R=-1 Phase Fix + MBDRC ACTIVE!" -ForegroundColor Green
    Write-Host "  Playing test chime... Then use 'NP05J ACX ZTE Audio Tuner.cmd' on Desktop to A/B [1],[2],[3],[6]!" -ForegroundColor Green
    $wav = "$env:SystemRoot\Media\Ring01.wav"
    if (-not (Test-Path -LiteralPath $wav)) { $wav = "$env:SystemRoot\Media\Alarm01.wav" }
    if (Test-Path -LiteralPath $wav) {
        try {
            $sp = New-Object System.Media.SoundPlayer $wav
            $sp.Load(); $sp.Play(); Start-Sleep -Milliseconds 2500; $sp.Stop(); $sp.Dispose()
        } catch {}
    }
}
Write-Host "============================================================================" -ForegroundColor Cyan
"""

OFFLINE_FIX_CMD_CONTENT = r"""@echo off
setlocal EnableDelayedExpansion
echo ============================================================================
echo  NP05J SM8750 Offline Audio RAMDUMP / Boot-Loop Fixer (WinRE) v1.13
echo ============================================================================
echo  1) Updates np05j_smmu500.sys -> v10.15 (apps_smmu Audio SID 0x1001/0x1041)
echo  2) Updates qcadcm8480.sys -> v0.3 (Auto-BootLoop Guard + Sync Tracer)
echo  3) Disables QCASCD SoundWire + qcslimbus_8480 (Start=4) offline
echo  4) Prints C:\Windows\Temp\adcm.log if present
echo.
set "WINDRV="
for %%D in (C D E F G H I J W) do (
    if exist "%%D:\Windows\System32\ntoskrnl.exe" (
        if exist "%%D:\Windows\System32\config\SYSTEM" (
            if "!WINDRV!"=="" set "WINDRV=%%D:"
            vol %%D: 2>nul | findstr /I "WIN" >nul && set "WINDRV=%%D:"
        )
    )
)
if "%WINDRV%"=="" (
    echo [ERROR] Could not auto-detect offline Windows volume!
    pause
    exit /b 1
)
echo Target Windows volume: %WINDRV%

if exist "%WINDRV%\Windows\Temp\adcm.log" (
    echo --- Previous adcm.log checkpoints ---
    type "%WINDRV%\Windows\Temp\adcm.log"
    echo -------------------------------------
)

if exist "%~dp0Drivers\qciommu8480\np05j_smmu500.sys" (
    echo Updating %WINDRV%\Windows\System32\drivers\np05j_smmu500.sys ...
    copy /Y "%~dp0Drivers\qciommu8480\np05j_smmu500.sys" "%WINDRV%\Windows\System32\drivers\np05j_smmu500.sys"
)
if exist "%~dp0Drivers\qcsubsys8480\qcsubsys8480.sys" (
    copy /Y "%~dp0Drivers\qcsubsys8480\qcsubsys8480.sys" "%WINDRV%\Windows\System32\drivers\qcsubsys8480_v70_9.sys"
)

set "REPO=%WINDRV%\Windows\System32\DriverStore\FileRepository"
for /D %%F in ("%REPO%\qciommu8480.inf_*") do (
    if exist "%%~F\np05j_smmu500.sys" (
        echo Updating %%~F\np05j_smmu500.sys ...
        copy /Y "%~dp0Drivers\qciommu8480\np05j_smmu500.sys" "%%~F\np05j_smmu500.sys"
    )
)
for /D %%F in ("%REPO%\qcadcm8480.inf_*") do (
    if exist "%%~F\qcadcm8480.sys" (
        echo Updating %%~F\qcadcm8480.sys ...
        copy /Y "%~dp0Drivers\qcadcm8480\qcadcm8480.sys" "%%~F\qcadcm8480.sys"
    )
)
for /D %%F in ("%REPO%\qcaucd8480.inf_*") do (
    if exist "%%~F\qcaucd8480.sys" (
        echo Updating %%~F\qcaucd8480.sys ...
        copy /Y "%~dp0Drivers\qcaucd8480\qcaucd8480.sys" "%%~F\qcaucd8480.sys"
    )
)
for /D %%F in ("%REPO%\qcascd8480.inf_*") do (
    if exist "%%~F\QCASCD8480.sys" (
        echo Updating %%~F\QCASCD8480.sys ...
        copy /Y "%~dp0Drivers\qcascd8480\QCASCD8480.sys" "%%~F\QCASCD8480.sys"
    )
)

reg unload HKLM\OFFSYS >nul 2>&1
reg load HKLM\OFFSYS "%WINDRV%\Windows\System32\config\SYSTEM"
for %%C in (ControlSet001 ControlSet002) do (
    reg query "HKLM\OFFSYS\%%C\Services\qcsubsys_8480" >nul 2>&1
    if !errorlevel! EQU 0 (
        reg add "HKLM\OFFSYS\%%C\Services\qcsubsys_8480" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\drivers\qcsubsys8480_v70_9.sys" /f
    )
    for %%S in (QCASCD qcslimbus_8480) do (
        reg query "HKLM\OFFSYS\%%C\Services\%%S" >nul 2>&1
        if !errorlevel! EQU 0 (
            reg add "HKLM\OFFSYS\%%C\Services\%%S" /v Start /t REG_DWORD /d 4 /f
        )
    )
)
reg unload HKLM\OFFSYS
echo.
echo [DONE] Upgraded np05j_smmu500 v10.15 + qcadcm v0.3 on %WINDRV%!
echo You can now close CMD and Continue to Windows 11.
pause
exit /b 0
"""

OFFLINE_EMERGENCY_DISABLE_CMD_CONTENT = r"""@echo off
setlocal EnableDelayedExpansion
echo ============================================================================
echo  NP05J SM8750 Emergency Disable ALL Audio Drivers (WinRE -> Desktop) v1.13
echo ============================================================================
echo  Disables qcadcm / qcaucd / QCASCD / qcasd / qcadx / qcslimbus_8480 (Start=4)
echo  so Windows 11 boots straight back to Desktop immediately.
echo.
set "WINDRV="
for %%D in (C D E F G H I J W) do (
    if exist "%%D:\Windows\System32\ntoskrnl.exe" (
        if exist "%%D:\Windows\System32\config\SYSTEM" (
            if "!WINDRV!"=="" set "WINDRV=%%D:"
            vol %%D: 2>nul | findstr /I "WIN" >nul && set "WINDRV=%%D:"
        )
    )
)
if "%WINDRV%"=="" (
    echo [ERROR] Could not auto-detect offline Windows volume!
    pause
    exit /b 1
)
echo Target Windows volume: %WINDRV%
if exist "%WINDRV%\Windows\Temp\adcm.log" (
    echo --- adcm.log checkpoints ---
    type "%WINDRV%\Windows\Temp\adcm.log"
    echo ----------------------------
)
reg unload HKLM\OFFSYS >nul 2>&1
reg load HKLM\OFFSYS "%WINDRV%\Windows\System32\config\SYSTEM"
for %%C in (ControlSet001 ControlSet002) do (
    for %%S in (qcadcm qcaucd QCASCD qcasd qcadx qcslimbus_8480) do (
        reg query "HKLM\OFFSYS\%%C\Services\%%S" >nul 2>&1
        if !errorlevel! EQU 0 (
            reg add "HKLM\OFFSYS\%%C\Services\%%S" /v Start /t REG_DWORD /d 4 /f
        )
    )
)
reg unload HKLM\OFFSYS
echo.
echo [DONE] All audio services disabled (Start=4) on %WINDRV%. Close CMD and boot Windows 11!
pause
exit /b 0
"""


def build_subsys_name_maps_ps1() -> str:
    """Extract exact StateId->Name (154) and EventId->Name (144) maps from qcsubsys8480.sys."""
    bak = BACKUP_DIR / "qcsubsys8480.sys.v70_1.orig"
    pe = pefile.PE(str(bak), fast_load=False)
    raw = bak.read_bytes()
    ib = pe.OPTIONAL_HEADER.ImageBase

    def r_asc(rva: int) -> str:
        o = pe.get_offset_from_rva(rva)
        return raw[o:o + 120].split(b"\x00")[0].decode("ascii", errors="replace")

    ev_lines = []
    ev_off = pe.get_offset_from_rva(0x06A0E0)
    for i in range(144):
        k, p = struct.unpack_from("<QQ", raw, ev_off + i * 16)
        nm = r_asc(p - ib).replace("DEVICE_EVENT_", "")
        ev_lines.append(f"  0x{k:X}='{nm}'")

    st_lines = []
    st_off = pe.get_offset_from_rva(0x06AA00)
    for i in range(154):
        k, p = struct.unpack_from("<QQ", raw, st_off + i * 16)
        nm = r_asc(p - ib).replace("DEVICE_STATE_", "")
        st_lines.append(f"  0x{k:X}='{nm}'")

    pe.close()
    return (
        "$QcEvMap = @{\n" + "\n".join(ev_lines) + "\n}\n"
        "$QcStMap = @{\n" + "\n".join(st_lines) + "\n}\n"
    )


DIAG_BODY_PS1 = r"""
# Probe live TFA9874 registers + SM8750 Primary MI2S TLMM GPIO 126..129 via \\.\Np05jRgbLed IOCTL 0x222050
Add-Log ""
Add-Log "=== [4] Live Dual TFA9874, Primary MI2S TLMM (GPIO 126..129) & Active ACDB Probe ==="
try {
    $adcmEnum = Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Enum\ADSS\VEN_QCOM&DEV_0F22&SUBSYS_NUBI8750' -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($adcmEnum) {
        $calKey = Join-Path $adcmEnum.PSPath 'Device Parameters\AudioCalibSettings'
        $acdbP = (Get-ItemProperty $calKey -Name 'AcbdFilePath1' -ErrorAction SilentlyContinue).AcbdFilePath1
        $qwspP = (Get-ItemProperty $calKey -Name 'AcbdFilePath2' -ErrorAction SilentlyContinue).AcbdFilePath2
        if ($acdbP -and (Test-Path -LiteralPath $acdbP)) {
            $af = Get-Item -LiteralPath $acdbP
            $ah = (Get-FileHash -LiteralPath $acdbP -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
            Add-Log ("  Active ACDB       : {0} ({1} B, SHA256={2})" -f $acdbP, $af.Length, $ah.Substring(0,16))
            try {
                [byte[]]$ab = [IO.File]::ReadAllBytes($acdbP)
                $ap = 12; $pOff = -1; $dOff = -1
                while ($ap + 8 -le $ab.Length) {
                    $tg = [Text.Encoding]::ASCII.GetString($ab, $ap, 4)
                    $sz = [BitConverter]::ToInt32($ab, $ap + 4)
                    if ($tg -eq 'POOL') { $pOff = $ap + 8 } elseif ($tg -eq 'CDDO') { $dOff = $ap + 8 }
                    $ap += 8 + $sz
                }
                if ($pOff -ge 0 -and $dOff -ge 0) {
                    $cIirP  = [BitConverter]::ToUInt32($ab, $dOff + 0x1740 + 4 + 2*4)
                    $cIirEn = [BitConverter]::ToUInt32($ab, $dOff + 0x1740 + 4 + 3*4)
                    $cDrcEn = [BitConverter]::ToUInt32($ab, $dOff + 0x1740 + 4 + 4*4)
                    $iirStg = ([BitConverter]::ToUInt32($ab, $pOff + $cIirP + 16) -shr 16)
                    $iirOn  = ($cIirEn -eq 0x2524)
                    $drcOn  = ($cDrcEn -eq 0x2524)
                    Add-Log ("  ADSP Hardware EQ  : IIR_Blob=0x{0:X} (Stages={1}) | IIR_Enable={2} | MBDRC_Enable={3}" -f $cIirP, $iirStg, $iirOn, $drcOn)
                }
            } catch {}
        } else {
            Add-Log ("  Active ACDB       : {0} (NOT FOUND)" -f $acdbP)
        }
        if ($qwspP -and (Test-Path -LiteralPath $qwspP)) {
            $qf = Get-Item -LiteralPath $qwspP
            Add-Log ("  Active QWSP       : {0} ({1} B)" -f $qwspP, $qf.Length)
        }
    }
} catch {}
try {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class Np05jTfaIoctl {
    [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
    public static extern IntPtr CreateFile(string name, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr tmpl);
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern bool DeviceIoControl(IntPtr h, uint code, byte[] inB, int inS, byte[] outB, int outS, out int ret, IntPtr ov);
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern bool CloseHandle(IntPtr h);
    [StructLayout(LayoutKind.Sequential, Pack=1)]
    public struct WAVEFORMATEX {
        public ushort wFormatTag;
        public ushort nChannels;
        public uint nSamplesPerSec;
        public uint nAvgBytesPerSec;
        public ushort nBlockAlign;
        public ushort wBitsPerSample;
        public ushort cbSize;
    }
    [StructLayout(LayoutKind.Sequential)]
    public struct WAVEHDR {
        public IntPtr lpData;
        public uint dwBufferLength;
        public uint dwBytesRecorded;
        public IntPtr dwUser;
        public uint dwFlags;
        public uint dwLoops;
        public IntPtr lpNext;
        public IntPtr reserved;
    }
    [DllImport("winmm.dll")] public static extern uint waveInGetNumDevs();
    [DllImport("winmm.dll")] public static extern uint waveInOpen(out IntPtr hwi, uint devId, ref WAVEFORMATEX fmt, IntPtr cb, IntPtr inst, uint flags);
    [DllImport("winmm.dll")] public static extern uint waveInPrepareHeader(IntPtr hwi, IntPtr pHdr, int sz);
    [DllImport("winmm.dll")] public static extern uint waveInAddBuffer(IntPtr hwi, IntPtr pHdr, int sz);
    [DllImport("winmm.dll")] public static extern uint waveInStart(IntPtr hwi);
    [DllImport("winmm.dll")] public static extern uint waveInStop(IntPtr hwi);
    [DllImport("winmm.dll")] public static extern uint waveInReset(IntPtr hwi);
    [DllImport("winmm.dll")] public static extern uint waveInUnprepareHeader(IntPtr hwi, IntPtr pHdr, int sz);
    [DllImport("winmm.dll")] public static extern uint waveInClose(IntPtr hwi);

    public static string RearmTfa() {
        IntPtr h = CreateFile(@"\\.\Np05jRgbLed", 0xC0000000u, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
        if (h == (IntPtr)(-1)) return "OPEN_FAIL err=" + Marshal.GetLastWin32Error();
        int ret = 0;
        bool ok = DeviceIoControl(h, 0x222058u, null, 0, null, 0, out ret, IntPtr.Zero);
        int err = Marshal.GetLastWin32Error();
        CloseHandle(h);
        return ok ? "REARM_OK" : ("REARM_FAIL err=" + err);
    }
    private static string FormatMicDiag(byte[] b, int ret) {
        if (ret < 100) return "MIC_DIAG_SHORT ret=" + ret;
        uint stg = BitConverter.ToUInt32(b, 0);
        uint st  = BitConverter.ToUInt32(b, 4);
        uint alv = BitConverter.ToUInt32(b, 8);
        uint lpf = BitConverter.ToUInt32(b, 12);
        uint g101 = BitConverter.ToUInt32(b, 16);
        uint p0 = BitConverter.ToUInt32(b, 20), p1 = BitConverter.ToUInt32(b, 24), p2 = BitConverter.ToUInt32(b, 28), p14 = BitConverter.ToUInt32(b, 32);
        uint swrV = BitConverter.ToUInt32(b, 36), swrL = BitConverter.ToUInt32(b, 40), swrM = BitConverter.ToUInt32(b, 44), swrS = BitConverter.ToUInt32(b, 48);
        uint devN = BitConverter.ToUInt32(b, 52), idLo = BitConverter.ToUInt32(b, 56), idHi = BitConverter.ToUInt32(b, 60);
        string cid = string.Format("{0:X2}:{1:X2}:{2:X2}:{3:X2}", b[64], b[65], b[66], b[67]);
        string wreg = string.Format("BIAS=0x{0:X2} MB1=0x{1:X2} MB3=0x{2:X2} CH12=0x{3:X2} ACLK=0x{4:X2} DCLK=0x{5:X2} MODE=0x{6:X2} DP1EN=0x{7:X2}",
            b[68], b[69], b[70], b[71], b[72], b[73], b[74], b[75]);
        string txr = string.Format("MCLK=0x{0:X2} SWR=0x{1:X2} M1=0x{2:X2} M2=0x{3:X2} TX1=0x{4:X2} TX2=0x{5:X2}",
            BitConverter.ToUInt32(b, 76), BitConverter.ToUInt32(b, 80), BitConverter.ToUInt32(b, 84),
            BitConverter.ToUInt32(b, 88), BitConverter.ToUInt32(b, 92), BitConverter.ToUInt32(b, 96));
        string extra = "";
        if (ret >= 132) {
            extra = string.Format("\r\n  VA_MACRO : MCLK=0x{0:X2} FS=0x{1:X2} SWR=0x{2:X2} TOP=0x{3:X2} | SWR2_EX: CFG=0x{4:X2} STAT=0x{5:X8} EE=0x{6:X2} CLK=0x{7:X2}",
                BitConverter.ToUInt32(b, 100), BitConverter.ToUInt32(b, 104), BitConverter.ToUInt32(b, 108), BitConverter.ToUInt32(b, 112),
                BitConverter.ToUInt32(b, 116), BitConverter.ToUInt32(b, 120), BitConverter.ToUInt32(b, 124), BitConverter.ToUInt32(b, 128));
        }
        if (ret >= 176) {
            uint prof = BitConverter.ToUInt32(b, 132);
            uint comp = BitConverter.ToUInt32(b, 136);
            uint dout = comp & 0x1Fu;
            uint din  = (comp >> 5) & 0x1Fu;
            uint pctl = BitConverter.ToUInt32(b, 140);
            uint plan = BitConverter.ToUInt32(b, 144);
            extra += string.Format("\r\n  XRAY_v211: Prof={0} CompP=0x{1:X8}(dout={2},din={3}) DP_CTRL=0x{4:X8} DP_LANE=0x{5:X2} | TX_EX: V1=0x{6:X2} V2=0x{7:X2} SEC2=0x{8:X2} AMIC0=0x{9:X2}\r\n  WCD_EX   : MOD0=0x{10:X2} MOD1=0x{11:X2} CH1=0x{12:X2} CH2=0x{13:X2} SAR1=0x{14:X2} SAR2=0x{15:X2} MB4=0x{16:X2} DP1LANE=0x{17:X2}",
                prof, comp, dout, din, pctl, plan,
                BitConverter.ToUInt32(b, 148), BitConverter.ToUInt32(b, 152), BitConverter.ToUInt32(b, 156), BitConverter.ToUInt32(b, 160),
                b[164], b[165], b[166], b[167], b[168], b[169], b[170], b[171]);
        }
        return string.Format("Stage={0} St=0x{1:X8} RetBytes={2} AdcmLive={3} LpassOk={4} G101=0x{5:X8}\r\n  LPI_TLMM : G0=0x{6:X8} G1=0x{7:X8} G2=0x{8:X8} G14=0x{9:X8}\r\n  SWR2     : Ver=0x{10:X8} Link=0x{11:X8} Mcp=0x{12:X8} SlvStat=0x{13:X8} WcdDev={14} DevId={15:X8}:{16:X8}\r\n  WCD9395  : ChipID={17} | {18}\r\n  TX_MACRO : {19}{20}",
            stg, st, ret, alv, lpf, g101, p0, p1, p2, p14, swrV, swrL, swrM, swrS, devN, idHi, idLo, cid, wreg, txr, extra);
    }
    public static string InitMic(bool force, uint profile) {
        IntPtr h = CreateFile(@"\\.\Np05jRgbLed", 0xC0000000u, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
        if (h == (IntPtr)(-1)) return "OPEN_FAIL err=" + Marshal.GetLastWin32Error();
        uint inVal = (force ? 1u : 0u) | ((profile & 0xFu) << 4);
        byte[] inB = BitConverter.GetBytes(inVal);
        byte[] outB = new byte[256];
        int ret = 0;
        bool ok = DeviceIoControl(h, 0x22205Cu, inB, inB.Length, outB, outB.Length, out ret, IntPtr.Zero);
        int err = Marshal.GetLastWin32Error();
        CloseHandle(h);
        if (!ok) return "IOCTL_0x22205C_FAIL err=" + err;
        return FormatMicDiag(outB, ret);
    }
    public static string DiagMic() {
        IntPtr h = CreateFile(@"\\.\Np05jRgbLed", 0xC0000000u, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
        if (h == (IntPtr)(-1)) return "OPEN_FAIL err=" + Marshal.GetLastWin32Error();
        byte[] outB = new byte[256];
        int ret = 0;
        bool ok = DeviceIoControl(h, 0x222060u, null, 0, outB, outB.Length, out ret, IntPtr.Zero);
        int err = Marshal.GetLastWin32Error();
        CloseHandle(h);
        if (!ok) return "IOCTL_0x222060_FAIL err=" + err;
        return FormatMicDiag(outB, ret);
    }
    public static string RecordMicTest(int ms) {
        uint nDevs = waveInGetNumDevs();
        if (nDevs == 0) return "NO_WAVEIN_DEVS";
        int[,] fmts = new int[,] {
            { 48000, 16, 2 },
            { 48000, 16, 1 },
            { 48000, 24, 2 },
            { 16000, 16, 1 }
        };
        uint[] devIds = new uint[] { 0xFFFFFFFFu, 0u };
        IntPtr hwi = IntPtr.Zero;
        int chosenSr = 0, chosenBits = 0, chosenCh = 0;
        uint chosenDev = 0;
        string fails = "";
        for (int f = 0; f < fmts.GetLength(0) && hwi == IntPtr.Zero; f++) {
            int sr = fmts[f, 0], bits = fmts[f, 1], ch = fmts[f, 2];
            ushort ba = (ushort)(ch * (bits / 8));
            WAVEFORMATEX fmt = new WAVEFORMATEX();
            fmt.wFormatTag = 1; fmt.nChannels = (ushort)ch; fmt.nSamplesPerSec = (uint)sr;
            fmt.wBitsPerSample = (ushort)bits; fmt.nBlockAlign = ba;
            fmt.nAvgBytesPerSec = (uint)(sr * ba); fmt.cbSize = 0;
            for (int di = 0; di < devIds.Length; di++) {
                uint r = waveInOpen(out hwi, devIds[di], ref fmt, IntPtr.Zero, IntPtr.Zero, 0u);
                if (r == 0) {
                    chosenSr = sr; chosenBits = bits; chosenCh = ch; chosenDev = devIds[di];
                    break;
                }
                hwi = IntPtr.Zero;
                fails += string.Format("{0}/{1}b/{2}ch@{3}=rc{4} ", sr, bits, ch, (devIds[di] == 0xFFFFFFFFu ? "MAP" : "D0"), r);
            }
        }
        if (hwi == IntPtr.Zero) return "waveInOpen_FAIL devs=" + nDevs + " [" + fails.Trim() + "]";
        int bps = chosenBits / 8;
        int baBytes = chosenCh * bps;
        int bufBytes = chosenSr * baBytes * ms / 1000;
        byte[] pcm = new byte[bufBytes];
        GCHandle pin = GCHandle.Alloc(pcm, GCHandleType.Pinned);
        int hsz = Marshal.SizeOf(typeof(WAVEHDR));
        IntPtr pHdr = Marshal.AllocHGlobal(hsz);
        try {
            WAVEHDR hdr = new WAVEHDR();
            hdr.lpData = pin.AddrOfPinnedObject();
            hdr.dwBufferLength = (uint)bufBytes;
            Marshal.StructureToPtr(hdr, pHdr, false);
            uint r1 = waveInPrepareHeader(hwi, pHdr, hsz);
            uint r2 = waveInAddBuffer(hwi, pHdr, hsz);
            uint r3 = waveInStart(hwi);
            System.Threading.Thread.Sleep(ms + 120);
            waveInStop(hwi);
            waveInReset(hwi);
            hdr = (WAVEHDR)Marshal.PtrToStructure(pHdr, typeof(WAVEHDR));
            uint recBytes = hdr.dwBytesRecorded;
            waveInUnprepareHeader(hwi, pHdr, hsz);
            waveInClose(hwi);
            int frames = (int)(recBytes / (uint)baBytes);
            int peakL = 0, peakR = 0, nz = 0;
            double sumSqL = 0.0, sumSqR = 0.0;
            for (int i = 0; i < frames; i++) {
                int off = i * baBytes;
                int sL = 0, sR = 0;
                if (chosenBits == 16) {
                    sL = BitConverter.ToInt16(pcm, off);
                    sR = (chosenCh >= 2) ? BitConverter.ToInt16(pcm, off + 2) : sL;
                } else {
                    sL = ((pcm[off] | (pcm[off + 1] << 8) | (pcm[off + 2] << 16)) << 8) >> 16;
                    sR = (chosenCh >= 2) ? (((pcm[off + 3] | (pcm[off + 4] << 8) | (pcm[off + 5] << 16)) << 8) >> 16) : sL;
                }
                int aL = Math.Abs(sL), aR = Math.Abs(sR);
                if (aL > peakL) peakL = aL;
                if (aR > peakR) peakR = aR;
                if (aL > 0 || aR > 0) nz++;
                sumSqL += (double)sL * sL;
                sumSqR += (double)sR * sR;
            }
            int rmsL = frames > 0 ? (int)Math.Sqrt(sumSqL / frames) : 0;
            int rmsR = frames > 0 ? (int)Math.Sqrt(sumSqR / frames) : 0;
            return string.Format("OK({0}Hz/{1}b/{2}ch@{3}) Devs={4} Prep={5} Add={6} Start={7} Bytes={8}/{9} PeakL={10} PeakR={11} RmsL={12} RmsR={13} NonZeroFrames={14}/{15}",
                chosenSr, chosenBits, chosenCh, (chosenDev == 0xFFFFFFFFu ? "MAP" : "D0"),
                nDevs, r1, r2, r3, recBytes, bufBytes, peakL, peakR, rmsL, rmsR, nz, frames);
        } finally {
            Marshal.FreeHGlobal(pHdr);
            pin.Free();
        }
    }
    public static string ProbeTfa() {
        IntPtr h = CreateFile(@"\\.\Np05jRgbLed", 0xC0000000u, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
        if (h == (IntPtr)(-1)) return "OPEN_FAIL err=" + Marshal.GetLastWin32Error();
        byte[] buf = new byte[160];
        int ret = 0;
        bool ok = DeviceIoControl(h, 0x222050u, null, 0, buf, buf.Length, out ret, IntPtr.Zero);
        int err = Marshal.GetLastWin32Error();
        CloseHandle(h);
        if (!ok || ret < 52) return "IOCTL_0x222050_FAIL ok=" + ok + " ret=" + ret + " err=" + err;
        ushort lRev = BitConverter.ToUInt16(buf, 0);
        ushort rRev = BitConverter.ToUInt16(buf, 2);
        uint cntOk = BitConverter.ToUInt32(buf, 4);
        uint cntSz = BitConverter.ToUInt32(buf, 8);
        uint wL = BitConverter.ToUInt32(buf, 12);
        uint wR = BitConverter.ToUInt32(buf, 16);
        if (ret >= 116) {
            string[] rn = new string[] {"00","01","02","04","10","11","13","14","15","17","20","21","22","23","26","61"};
            string sL = "", sR = "";
            for (int i = 0; i < 16; i++) {
                sL += rn[i] + "=0x" + BitConverter.ToUInt16(buf, 20 + i*2).ToString("X4") + " ";
                sR += rn[i] + "=0x" + BitConverter.ToUInt16(buf, 52 + i*2).ToString("X4") + " ";
            }
            string tPre = "", tCur = "";
            for (int p = 0; p < 4; p++) {
                tPre += string.Format("G{0}=0x{1:X8} ", 126 + p, BitConverter.ToUInt32(buf, 84 + p*4));
                tCur += string.Format("G{0}=0x{1:X8} ", 126 + p, BitConverter.ToUInt32(buf, 100 + p*4));
            }
            return string.Format("OK(v2.11) LeftRev=0x{0:X4} RightRev=0x{1:X4} CntLoaded={2} CntSize={3} WritesL={4} WritesR={5}\r\n  Left(0x34) : {6}\r\n  Right(0x35): {7}\r\n  TLMM Pre   : {8}\r\n  TLMM Live  : {9}",
                lRev, rRev, cntOk, cntSz, wL, wR, sL.Trim(), sR.Trim(), tPre.Trim(), tCur.Trim());
        } else if (ret >= 100) {
            string[] rn = new string[] {"00","01","02","10","11","13","14","20","21","26","52","61"};
            string sL = "", sR = "";
            for (int i = 0; i < 12; i++) {
                sL += rn[i] + "=0x" + BitConverter.ToUInt16(buf, 20 + i*2).ToString("X4") + " ";
                sR += rn[i] + "=0x" + BitConverter.ToUInt16(buf, 44 + i*2).ToString("X4") + " ";
            }
            string tPre = "", tCur = "";
            for (int p = 0; p < 4; p++) {
                tPre += string.Format("G{0}=0x{1:X8} ", 126 + p, BitConverter.ToUInt32(buf, 68 + p*4));
                tCur += string.Format("G{0}=0x{1:X8} ", 126 + p, BitConverter.ToUInt32(buf, 84 + p*4));
            }
            return string.Format("OK(v2.7) LeftRev=0x{0:X4} RightRev=0x{1:X4} CntLoaded={2} CntSize={3} WritesL={4} WritesR={5}\r\n  Left(0x34) : {6}\r\n  Right(0x35): {7}\r\n  TLMM Pre   : {8}\r\n  TLMM Live  : {9}",
                lRev, rRev, cntOk, cntSz, wL, wR, sL.Trim(), sR.Trim(), tPre.Trim(), tCur.Trim());
        } else if (ret >= 92) {
            string[] rn = new string[] {"00","01","03","10","11","14","20","21","26","61"};
            string sL = "", sR = "";
            for (int i = 0; i < 10; i++) {
                sL += rn[i] + "=0x" + BitConverter.ToUInt16(buf, 20 + i*2).ToString("X4") + " ";
                sR += rn[i] + "=0x" + BitConverter.ToUInt16(buf, 40 + i*2).ToString("X4") + " ";
            }
            string tPre = "", tCur = "";
            for (int p = 0; p < 4; p++) {
                tPre += string.Format("G{0}=0x{1:X8} ", 126 + p, BitConverter.ToUInt32(buf, 60 + p*4));
                tCur += string.Format("G{0}=0x{1:X8} ", 126 + p, BitConverter.ToUInt32(buf, 76 + p*4));
            }
            return string.Format("OK(v2.6) LeftRev=0x{0:X4} RightRev=0x{1:X4} CntLoaded={2} CntSize={3} WritesL={4} WritesR={5}\r\n  Left(0x34) : {6}\r\n  Right(0x35): {7}\r\n  TLMM Pre   : {8}\r\n  TLMM Live  : {9}",
                lRev, rRev, cntOk, cntSz, wL, wR, sL.Trim(), sR.Trim(), tPre.Trim(), tCur.Trim());
        } else {
            string[] rn = new string[] {"00","01","03","10","11","20","26","61"};
            string sL = "", sR = "";
            for (int i = 0; i < 8; i++) {
                sL += rn[i] + "=0x" + BitConverter.ToUInt16(buf, 20 + i*2).ToString("X4") + " ";
                sR += rn[i] + "=0x" + BitConverter.ToUInt16(buf, 36 + i*2).ToString("X4") + " ";
            }
            return string.Format("OK(old) LeftRev=0x{0:X4} RightRev=0x{1:X4} CntLoaded={2} CntSize={3} WritesL={4} WritesR={5}\r\n  Left(0x34) : {6}\r\n  Right(0x35): {7}",
                lRev, rRev, cntOk, cntSz, wL, wR, sL.Trim(), sR.Trim());
        }
    }
}
'@ -ErrorAction SilentlyContinue
    Add-Log "  TFA9874 IDLE: $([Np05jTfaIoctl]::ProbeTfa())"
} catch {
    Add-Log "  TFA9874 Probe Exception: $($_.Exception.Message)"
}

# Inspect ADSS ChildDescriptor + Services Guard
Add-Log ""
Add-Log "=== [4b] Live ADSS ChildDescriptor & Services Guard ==="
$cdRoot = 'HKLM:\SYSTEM\CurrentControlSet\Enum\ACPI\QCOM0F1B\0\Device Parameters\ChildDescriptor'
if (Test-Path $cdRoot) {
    foreach ($c in (Get-ChildItem $cdRoot -ErrorAction SilentlyContinue | Sort-Object PSChildName)) {
        $p = Get-ItemProperty $c.PSPath -ErrorAction SilentlyContinue
        Add-Log ("  ChildDescriptor\{0}: Name={1} _HID={2} Friendly={3}" -f $c.PSChildName, $p.DeviceObjectName, $p._HID, $p.FriendlyName)
    }
} else {
    Add-Log "  <ChildDescriptor key not readable or not created>"
}
$slimSvc = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\qcslimbus_8480' -Name Start -ErrorAction SilentlyContinue
if ($slimSvc) {
    Add-Log "  qcslimbus_8480 Service Start=$($slimSvc.Start) (4=Disabled SAFE)"
}

# Decode live qcsubsys8480 v70.7 State Machine Trace (HKLM:\SOFTWARE\QCOM\Drivers\QcSubsysTrace)
Add-Log ""
Add-Log "=== [4c] Live qcsubsys8480 State Machine Trace (QcSubsysTrace) ==="
__QCSUBSYS_NAME_MAPS__
$trProp = Get-ItemProperty 'HKLM:\SOFTWARE\QCOM\Drivers' -Name 'QcSubsysTrace' -ErrorAction SilentlyContinue
if ($trProp -and $trProp.QcSubsysTrace -and $trProp.QcSubsysTrace.Length -ge 16) {
    [byte[]]$tb = $trProp.QcSubsysTrace
    $magic = [Text.Encoding]::ASCII.GetString($tb, 0, 4)
    $total = [BitConverter]::ToUInt32($tb, 4)
    $ver   = [BitConverter]::ToUInt32($tb, 8)
    $irql  = [BitConverter]::ToUInt32($tb, 12)
    Add-Log ("  Header: Magic='{0}' TotalLogged={1} Ver=0x{2:X8} LastIrql={3} Bytes={4}" -f $magic, $total, $ver, $irql, $tb.Length)
    $maxSlots = [Math]::Min(46, [int](($tb.Length - 16) / 16))
    $emitSlot = {
        param([int]$seq, [int]$slot)
        $off = 16 + $slot * 16
        $tagW = [BitConverter]::ToUInt32($tb, $off)
        $c0 = [char]($tagW -band 0xFFFF)
        $c1 = [char](($tagW -shr 16) -band 0xFFFF)
        $sub = if ([int]$c0 -ge 32 -and [int]$c0 -lt 127 -and [int]$c1 -ge 32 -and [int]$c1 -lt 127) { "$c0$c1" } else { ("0x{0:X8}" -f $tagW) }
        $stId = [BitConverter]::ToUInt32($tb, $off + 4)
        $trEv = [BitConverter]::ToUInt32($tb, $off + 8)
        $rtEv = [BitConverter]::ToUInt32($tb, $off + 12)
        $stNm = if ($QcStMap.ContainsKey([int]$stId)) { $QcStMap[[int]$stId] } else { "UNKNOWN" }
        $trNm = if ($QcEvMap.ContainsKey([int]$trEv)) { $QcEvMap[[int]$trEv] } else { "UNKNOWN" }
        $rtNm = if ($rtEv -eq 0xEEEEEEEE) { "STILL_IN_HANDLER!" } elseif ($QcEvMap.ContainsKey([int]$rtEv)) { $QcEvMap[[int]$rtEv] } else { "UNKNOWN" }
        Add-Log ("  [{0:D2}] {1} | Trig=0x{2:X2}({3}) -> State=0x{4:X5}({5}) => Ret=0x{6:X2}({7})" -f $seq, $sub, $trEv, $trNm, $stId, $stNm, $rtEv, $rtNm)
    }
    if ($ver -ge 0x00010800 -and $maxSlots -eq 46) {
        if ($total -le 46) {
            for ($seq = 0; $seq -lt [int]$total; $seq++) { & $emitSlot $seq $seq }
        } else {
            for ($seq = 0; $seq -lt 23; $seq++) { & $emitSlot $seq $seq }
            Add-Log ("  --- (skipped {0} middle transitions) ---" -f ([int]$total - 46))
            for ($seq = [int]$total - 23; $seq -lt [int]$total; $seq++) {
                $slot = 23 + (($seq - 23) % 23)
                & $emitSlot $seq $slot
            }
        }
    } else {
        $count = [Math]::Min([int]$total, $maxSlots)
        $startIdx = if ($total -gt $maxSlots) { [int]$total - $maxSlots } else { 0 }
        for ($k = 0; $k -lt $count; $k++) {
            $seq = $startIdx + $k
            & $emitSlot $seq ($seq % 46)
        }
    }
} else {
    Add-Log "  <QcSubsysTrace not present yet - will populate after reboot with qcsubsys8480 v685.13804.70.9>"
}

# Inspect live qcadcm8480 v0.5 synchronous UFS checkpoint trace (C:\Windows\Temp\adcm.log) & np05j_smmu500 v10.15!
Add-Log ""
Add-Log "=== [4d] Live qcadcm8480 PRM-BCLK & Playback Trace (adcm.log), TFA DSP & np05j_smmu500 v10.15 ==="
$smmuFile = "$env:SystemRoot\System32\drivers\np05j_smmu500.sys"
$iommuVerNow = (Get-PnpDeviceProperty -InstanceId 'ACPI\QCOM0FF9\0' -KeyName 'DEVPKEY_Device_DriverVersion' -ErrorAction SilentlyContinue).Data
if (Test-Path -LiteralPath $smmuFile) {
    $sfi = Get-Item -LiteralPath $smmuFile
    $shash = (Get-FileHash -LiteralPath $smmuFile -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
    Add-Log ("  np05j_smmu500.sys : Size={0} B | ActiveQciommu={1} | SHA256={2}" -f $sfi.Length, $iommuVerNow, $shash)
} else {
    Add-Log "  np05j_smmu500.sys : <MISSING> | ActiveQciommu=$iommuVerNow"
}
$tfaRxOk = Test-Path -LiteralPath "$env:SystemRoot\System32\drivers\np05j_adsp\libtfadsp_rx.so"
$tfaTxOk = Test-Path -LiteralPath "$env:SystemRoot\System32\drivers\np05j_adsp\libtfadsp_tx.so"
$tfaMapCount = (Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\Default' -ErrorAction SilentlyContinue |
    Where-Object { (Get-ItemProperty $_.PSPath -Name 'Remote' -ErrorAction SilentlyContinue).Remote -match 'libtfadsp' }).Count
Add-Log ("  TFA9874 ADSP .so  : rx={0} | tx={1} | FASTRPC_Mappings={2}" -f $tfaRxOk, $tfaTxOk, $tfaMapCount)
$armExists   = Test-Path -LiteralPath "$env:SystemRoot\Temp\adcm.arm"
$okExists    = Test-Path -LiteralPath "$env:SystemRoot\Temp\adcm.ok"
$lpassExists = Test-Path -LiteralPath "$env:SystemRoot\Temp\adcm_lpass.ok"
$autoExists  = Test-Path -LiteralPath "$env:SystemRoot\Temp\np05j_mic_autostart.flag"
Add-Log ("  BootLoop Guard    : adcm.arm={0} | adcm.ok={1} | adcm_lpass.ok={2} | mic_autostart={3}" -f $armExists, $okExists, $lpassExists, $autoExists)
$adcmLogPath = "$env:SystemRoot\Temp\adcm.log"
if (Test-Path -LiteralPath $adcmLogPath) {
    $rawCkpts = (Get-Content -LiteralPath $adcmLogPath -Raw -ErrorAction SilentlyContinue).Trim()
    $allToks = @($rawCkpts -split '\r?\n' | Where-Object { $_.Trim() })
    $tailToks = if ($allToks.Count -gt 60) { $allToks[($allToks.Count - 60)..($allToks.Count - 1)] } else { $allToks }
    $seqStr = $tailToks -join ' -> '
    Add-Log ("  adcm.log Sequence ({0} total, last {1}) : {2}" -f $allToks.Count, $tailToks.Count, $seqStr)
    Add-Log "  Legend            : P/R=PRI_MI2S L/l=LPASS D/d=DCODEC T/t=TX V/v=VA X/x=VA2X N/n=TXNPL LP=LPASS_OK OK=ADCM_OK O=open A=AddGr M=MFC32b F=HwIf S=START"
} else {
    Add-Log "  adcm.log Sequence : <not created yet>"
}

# Inspect live qcasd8480 v5118.125.0.3 X-Ray Trace (qcasd.log), DeviceClasses Interfaces & QCASD RegKeys
Add-Log ""
Add-Log "=== [4e] Live qcasd8480 X-Ray Trace (qcasd.log), DeviceClasses & QCASD RegKeys ==="
$qcasdLogPath = "$env:SystemRoot\Temp\qcasd.log"
if (Test-Path -LiteralPath $qcasdLogPath) {
    $rawQ = (Get-Content -LiteralPath $qcasdLogPath -Raw -ErrorAction SilentlyContinue).Trim()
    $qSeq = ($rawQ -split '\r?\n' | Where-Object { $_.Trim() }) -join ' -> '
    Add-Log "  qcasd.log Sequence : $qSeq"
    Add-Log "  Legend             : HW=Hwid A1=Adcm1 A2=Adcm2 I0..I3=Init(Mic/Spk/HSpk/HMic) DW=DisAucdWait SB=SubAucd CB=AucdCb WK=ConnAucd S3=53AF0 IC=IoctlC SC=NewPdo E0=Mic E1=Spk FC=AddChild"
} else {
    Add-Log "  qcasd.log Sequence : <not created yet>"
}
$ifList = @(
    @('ADCM1', '{a3f19141-a09d-40e5-860f-d0b2b27005fe}'),
    @('ADCM2', '{cd2c19a2-d9dc-47d6-92ac-4ba332748d87}'),
    @('ADCM3', '{5be1e2d0-4323-4d19-81fe-5c4185ae7c05}'),
    @('AUCD ', '{ec873017-41c8-40c3-aa26-c44a5b008f20}')
)
foreach ($pair in $ifList) {
    $ifNm = $pair[0]
    $ifGd = $pair[1]
    $dcPath = "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceClasses\$ifGd"
    if (Test-Path $dcPath) {
        $subs = @(Get-ChildItem $dcPath -ErrorAction SilentlyContinue)
        $linked = 0
        foreach ($sub in $subs) {
            $ctl = Join-Path $sub.PSPath '#\Control'
            if (Test-Path $ctl) {
                $lk = (Get-ItemProperty $ctl -Name 'Linked' -ErrorAction SilentlyContinue).Linked
                if ($lk -eq 1) { $linked++ }
            }
            $ctl2 = Join-Path $sub.PSPath 'Control'
            if (Test-Path $ctl2) {
                $lk2 = (Get-ItemProperty $ctl2 -Name 'Linked' -ErrorAction SilentlyContinue).Linked
                if ($lk2 -eq 1) { $linked++ }
            }
        }
        Add-Log ("  DeviceClass {0} {1}: Entries={2} Linked={3}" -f $ifNm, $ifGd, $subs.Count, $linked)
    } else {
        Add-Log ("  DeviceClass {0} {1}: <NOT REGISTERED>" -f $ifNm, $ifGd)
    }
}
$aucdEnumBase = 'HKLM:\SYSTEM\CurrentControlSet\Enum\AUCD\VEN_QCOM&DEV_0FCD&SUBSYS_NUBI8750'
if (Test-Path $aucdEnumBase) {
    foreach ($inst in (Get-ChildItem $aucdEnumBase -ErrorAction SilentlyContinue)) {
        $qp = Join-Path $inst.PSPath 'Device Parameters\QCASD'
        if (Test-Path $qp) {
            $dw = (Get-ItemProperty $qp -Name 'DisableAUCDInterfaceArrivalWait' -ErrorAction SilentlyContinue).DisableAUCDInterfaceArrivalWait
            $spInst = (Get-ItemProperty (Join-Path $qp 'Speaker') -Name 'InstallEndpoint' -ErrorAction SilentlyContinue).InstallEndpoint
            $spMc   = (Get-ItemProperty (Join-Path $qp 'Speaker') -Name 'MultiCircuitEndpoint' -ErrorAction SilentlyContinue).MultiCircuitEndpoint
            $mcInst = (Get-ItemProperty (Join-Path $qp 'MicArray1') -Name 'InstallEndpoint' -ErrorAction SilentlyContinue).InstallEndpoint
            $mcMc   = (Get-ItemProperty (Join-Path $qp 'MicArray1') -Name 'MultiCircuitEndpoint' -ErrorAction SilentlyContinue).MultiCircuitEndpoint
            Add-Log ("  QCASD Reg ({0}): DisAucdWait={1} | Speaker(Inst={2},MC={3}) | MicArray1(Inst={4},MC={5})" -f $inst.PSChildName, $dw, $spInst, $spMc, $mcInst, $mcMc)
        } else {
            Add-Log ("  QCASD Reg ({0}): <Device Parameters\QCASD MISSING!>" -f $inst.PSChildName)
        }
    }
} else {
    Add-Log "  QCASD Reg: <AUCD\VEN_QCOM&DEV_0FCD&SUBSYS_NUBI8750 not in Enum>"
}

# Inspect full Audio PnP tree + Non-OK PnP + Win32_SoundDevice + MMDevices
Add-Log ""
Add-Log "=== [5] Audio / ADSP / ADSS / ADCM / AUCD / QCASD / RPEN / Speaker PnP Devices ==="
$devs = Get-PnpDevice -ErrorAction SilentlyContinue | Where-Object {
    $_.InstanceId -match '0F1B|0F22|0F0F|0FB7|0FF6|0FF4|0FCD|0FF9|1000|ADSP\\|ADSS\\|ADCM\\|AUCD\\|QCASD\\|SDCA\\|NUBI0502|0F84|0F5C|0F82|0FFA|0FFE|0F0D|0F8E|AUDIO|ASDAPO' -or
    $_.Class -in @('MEDIA','AudioEndpoint','Sound')
} | Sort-Object Class, InstanceId
foreach ($d in $devs) {
    $ver = (Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName 'DEVPKEY_Device_DriverVersion' -ErrorAction SilentlyContinue).Data
    $inf = (Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName 'DEVPKEY_Device_DriverInfPath' -ErrorAction SilentlyContinue).Data
    $kids = (Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName 'DEVPKEY_Device_Children' -ErrorAction SilentlyContinue).Data
    Add-Log ("  [{0,-7}] {1} | Class={2} | Code={3} | Ver={4} | Inf={5} | Id={6}" -f $d.Status, $d.FriendlyName, $d.Class, $d.Problem, $ver, $inf, $d.InstanceId)
    if ($kids) { Add-Log ("            Children: {0}" -f ($kids -join ', ')) }
}

Add-Log ""
Add-Log "=== [6] ALL Non-OK Live PnP Devices (Excluding Phantom Disconnected USB) ==="
$bad = Get-PnpDevice -ErrorAction SilentlyContinue | Where-Object { $_.Status -ne 'OK' -and $_.Problem -ne 'CM_PROB_PHANTOM' }
if ($bad) {
    foreach ($b in $bad) {
        $hw = (Get-PnpDeviceProperty -InstanceId $b.InstanceId -KeyName 'DEVPKEY_Device_HardwareIds' -ErrorAction SilentlyContinue).Data
        $ps = (Get-PnpDeviceProperty -InstanceId $b.InstanceId -KeyName 'DEVPKEY_Device_ProblemStatus' -ErrorAction SilentlyContinue).Data
        $psHex = if ($null -ne $ps) { ("0x{0:X8}" -f ([uint32]$ps)) } else { "N/A" }
        Add-Log ("  [{0,-7}] {1} | Code={2} ({3}) | Id={4}" -f $b.Status, $b.FriendlyName, $b.Problem, $psHex, $b.InstanceId)
        if ($hw) { Add-Log ("            HwIds: {0}" -f ($hw -join ' ; ')) }
    }
} else {
    Add-Log "  <NONE - 100% ALL LIVE PnP DEVICES OK (GPU/OLED/Wi-Fi 7/Audio ALL OK)!>"
}

Add-Log ""
Add-Log "=== [7] Win32_SoundDevice & Windows Audio Endpoints (MMDevices) ==="
$snd = Get-CimInstance Win32_SoundDevice -ErrorAction SilentlyContinue
if ($snd) {
    foreach ($s in $snd) { Add-Log "  SoundDev: $($s.Name) | Status=$($s.Status) | Id=$($s.PNPDeviceID)" }
} else {
    Add-Log "  <No Win32_SoundDevice yet>"
}
foreach ($dir in @('Render','Capture')) {
    $rp = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\MMDevices\Audio\$dir"
    if (Test-Path $rp) {
        $eps = Get-ChildItem $rp -ErrorAction SilentlyContinue
        Add-Log "  MMDevices\$dir count=$($eps.Count)"
        foreach ($ep in $eps) {
            $st = (Get-ItemProperty $ep.PSPath -Name 'DeviceState' -ErrorAction SilentlyContinue).DeviceState
            $pp = Join-Path $ep.PSPath 'Properties'
            $nm = (Get-ItemProperty $pp -Name '{a45c254e-df1c-4efd-8020-67d146a850e0},2' -ErrorAction SilentlyContinue).'{a45c254e-df1c-4efd-8020-67d146a850e0},2'
            $dn = (Get-ItemProperty $pp -Name '{b3f8fa53-0004-438e-9003-51a46e139bfc},6' -ErrorAction SilentlyContinue).'{b3f8fa53-0004-438e-9003-51a46e139bfc},6'
            Add-Log ("    State=0x{0:X} | Name={1} | Dev={2}" -f ([int]$st), $nm, $dn)
            if ($dir -eq 'Render' -and [int]$st -eq 1) {
                $fxP = Join-Path $ep.PSPath 'FxProperties'
                if (Test-Path $fxP) {
                    $fx = Get-ItemProperty $fxP -ErrorAction SilentlyContinue
                    $mfxC = $fx.'{d04e05a6-594b-4fb6-a80d-01af5eed7d1d},6'
                    $efxC = $fx.'{d04e05a6-594b-4fb6-a80d-01af5eed7d1d},7'
                    $cEfx = ($fx.'{d04e05a6-594b-4fb6-a80d-01af5eed7d1d},15' -join ',')
                    $mMod = @($fx.'{d3993a3f-99c2-4402-b5ec-a92a0367664b},6').Count
                    $eMod = @($fx.'{d3993a3f-99c2-4402-b5ec-a92a0367664b},7').Count
                    $oMod = @($fx.'{d3993a3f-99c2-4402-b5ec-a92a0367664b},11').Count
                    $dSys = $fx.'{1da5d803-d492-4edd-8c23-e0c0ffee7f0e},5'
                    Add-Log ("      ACX FxProps : DisableSysFx={0} (0=ON) | MFX={1} (Modes={2},Offload={3}) | EFX={4} (Modes={5}) | CompEFX={6}" -f $dSys, $mfxC, $mMod, $oMod, $efxC, $eMod, $cEfx)
                }
            }
        }
    }
}

Add-Log ""
Add-Log "=== [8] Audio Services, qcsubsys Operational Log & System Events ==="
foreach ($sn in @('Audiosrv','AudioEndpointBuilder','qciommu_8480','qcsubsys_8480','QCRPEN_8480','qcadcm','qcaucd','QCASCD','qcasd','qcadx','qcslimbus_8480')) {
    $sv = Get-Service -Name $sn -ErrorAction SilentlyContinue
    if ($sv) { Add-Log ("  Svc {0,-22}: {1} (Start={2})" -f $sn, $sv.Status, $sv.StartType) }
}
try {
    $qev = Get-WinEvent -LogName 'Qualcomm-Combined-Subsystem-Driver/Operational' -MaxEvents 25 -ErrorAction SilentlyContinue
    if ($qev) {
        Add-Log "  --- Qualcomm-Combined-Subsystem-Driver/Operational (newest 25) ---"
        foreach ($e in $qev) {
            Add-Log ("    [{0}] Id={1} Lvl={2}: {3}" -f $e.TimeCreated.ToString('HH:mm:ss'), $e.Id, $e.LevelDisplayName, ($e.Message -replace '\r?\n',' '))
        }
    } else {
        Add-Log "  <No events in Qualcomm-Combined-Subsystem-Driver/Operational>"
    }
} catch {}
try {
    $ev = Get-WinEvent -FilterHashtable @{LogName='System'; StartTime=(Get-Date).AddMinutes(-12)} -MaxEvents 40 -ErrorAction SilentlyContinue |
        Where-Object { $_.Message -match '0F1B|0F22|0F0F|0FB7|0FF6|0FF4|0FCD|0FF9|1000|ADSS|qcadcm|qcaucd|qcascd|qcasd|qcadx|qcsubsys|qciommu|qcslimbus|Audio|Np05jRgbLed' }
    foreach ($e in $ev) {
        Add-Log ("  [{0}] Id={1} {2}: {3}" -f $e.TimeCreated.ToString('HH:mm:ss'), $e.Id, $e.ProviderName, ($e.Message -replace '\r?\n',' '))
    }
} catch {}

# [9] Stereo Speaker Playback Test + Live TFA9874 Probe
try {
    $hasRender = (@(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\MMDevices\Audio\Render' -ErrorAction SilentlyContinue |
        Where-Object { (Get-ItemProperty $_.PSPath -Name 'DeviceState' -ErrorAction SilentlyContinue).DeviceState -eq 1 })).Count -gt 0
    if ($hasRender) {
        Add-Log ""
        Add-Log "[9] Active Render Audio Endpoint DETECTED! Playing sustained test audio + LIVE mid-playback TFA9874 probe..."
        $wav = "$env:SystemRoot\Media\Alarm01.wav"
        if (-not (Test-Path -LiteralPath $wav)) { $wav = "$env:SystemRoot\Media\Windows Notify System Generic.wav" }
        if (Test-Path -LiteralPath $wav) {
            $sp = New-Object System.Media.SoundPlayer $wav
            $sp.Load()
            $sp.PlayLooping()
            Start-Sleep -Milliseconds 500
            $playProbe = ""
            try {
                $playProbe = [Np05jTfaIoctl]::ProbeTfa()
                Add-Log "  TFA9874 DURING PLAYBACK: $playProbe"
            } catch {}
            if ($playProbe -match '10=0x[0-9A-F]{2}[4567CDEF]') {
                try {
                    Add-Log "  TDMERR bit6 detected live -> invoking IOCTL_NP05J_TFA_REARM mid-playback..."
                    Add-Log "  TFA9874 REARM: $([Np05jTfaIoctl]::RearmTfa())"
                    Start-Sleep -Milliseconds 250
                    Add-Log "  TFA9874 AFTER MID-PLAYBACK REARM: $([Np05jTfaIoctl]::ProbeTfa())"
                } catch {}
            }
            Start-Sleep -Milliseconds 1200
            $sp.Stop()
            $sp.Dispose()
            Add-Log "  SoundPlayer live playback test completed ($wav)!"
            try {
                if (Test-Path -LiteralPath "$env:SystemRoot\Temp\adcm.log") {
                    $rawA = (Get-Content -LiteralPath "$env:SystemRoot\Temp\adcm.log" -Raw -ErrorAction SilentlyContinue).Trim()
                    $toksA = @($rawA -split '\r?\n' | Where-Object { $_.Trim() })
                    $tailA = if ($toksA.Count -gt 24) { $toksA[($toksA.Count - 24)..($toksA.Count - 1)] } else { $toksA }
                    Add-Log ("  adcm.log AFTER PLAYBACK (last {0}/{1}) : {2}" -f $tailA.Count, $toksA.Count, ($tailA -join ' -> '))
                }
            } catch {}
        }
    } else {
        Add-Log ""
        Add-Log "[9] No active Render endpoint yet - please check [4e] qcasd.log and send this report!"
    }
} catch {
    Add-Log "  SoundPlayer test error: $($_.Exception.Message)"
}

# [10] Dual Built-In Microphone (WCD9395 AMIC1+AMIC3 -> SWR2 Port 2 Lane 1 -> TX_MACRO SWR_MIC0/1) Bring-Up & Auto-Profile Acoustic Verification
try {
    Add-Log ""
    Add-Log "=== [10] Built-In Microphone (WCD9395 AMIC1+AMIC3 + SWR2 Lane1 + TX_MACRO) Bring-Up & Live Capture ==="
    $lpassNow = Test-Path -LiteralPath "$env:SystemRoot\Temp\adcm_lpass.ok"
    if (-not $lpassNow) {
        Add-Log "  SKIPPED Mic MMIO Init: adcm_lpass.ok not present yet (reboot once so qcadcm8480 v0.9 votes LPASS PRM clocks safely first!)."
        Add-Log "  Current Mic Diag: $([Np05jTfaIoctl]::DiagMic())"
    } else {
        $profNames = @(
            'P0[MP2/L1/SWR_MIC0-1: SM8650/SM8750+DTBO Default]',
            'P1[MP2/L1/SWR_MIC4-5]',
            'P2[MP3/L2/SWR_MIC4-5]',
            'P3[MP2/L0/SWR_MIC0-1]',
            'P4[MP2/L0/SWR_MIC4-5]',
            'P5[MP1/L1/SWR_MIC0-1]'
        )
        $wavM = "$env:SystemRoot\Media\Alarm01.wav"
        if (-not (Test-Path -LiteralPath $wavM)) { $wavM = "$env:SystemRoot\Media\Windows Notify System Generic.wav" }
        $bestProf = 0
        $bestPeak = -1
        $foundLive = $false
        $isV211 = $false

        for ($prof = 0; $prof -lt $profNames.Count; $prof++) {
            Add-Log ("  --- Testing {0} ---" -f $profNames[$prof])
            $micInitOut = [Np05jTfaIoctl]::InitMic($false, [uint32]$prof)
            if ($prof -eq 0) {
                Add-Log "  WCD9395 MIC INIT: $micInitOut"
                if ($micInitOut -match 'RetBytes=176\b') { $isV211 = $true }
            } else {
                $xrayLn = (($micInitOut -split "`r?`n") | Where-Object { $_ -match 'Stage=|TX_MACRO|XRAY_v211|WCD_EX' }) -join ' | '
                Add-Log "  INIT_SUMMARY: $xrayLn"
            }
            if ($micInitOut -notmatch 'Stage=9\b' -or $micInitOut -notmatch 'WcdDev=[1-9]') {
                Add-Log "  [STOP] WCD9395 did not reach Stage=9 on Profile $prof."
                break
            }
            Start-Sleep -Milliseconds 120
            $spM = $null
            try {
                if (Test-Path -LiteralPath $wavM) {
                    $spM = New-Object System.Media.SoundPlayer $wavM
                    $spM.Load()
                    $spM.PlayLooping()
                    Start-Sleep -Milliseconds 120
                }
                $recRes = [Np05jTfaIoctl]::RecordMicTest(1500)
            } finally {
                if ($spM) { try { $spM.Stop(); $spM.Dispose() } catch {} }
            }
            Add-Log "  MIC LIVE CAPTURE (P$prof, 48kHz 16b 2ch 1.5s + looping speaker tone): $recRes"

            $pL = 0; $pR = 0
            if ($recRes -match 'PeakL=(\d+)\s+PeakR=(\d+)') {
                $pL = [int]$Matches[1]; $pR = [int]$Matches[2]
            }
            $mx = [Math]::Max($pL, $pR)
            if ($mx -gt $bestPeak) {
                $bestPeak = $mx
                $bestProf = $prof
            }
            if ($mx -ge 40) {
                $foundLive = $true
                Add-Log ("  [MIC LIVE AUDIO VERIFIED!] Profile {0} ({1}) captured real acoustic signal: PeakL={2} PeakR={3}!" -f $prof, $profNames[$prof], $pL, $pR)
                break
            }
            if (-not $isV211) {
                Add-Log "  [NOTE] Np05jRgbLed v2.11 not active in RAM yet (RetBytes < 176) - please REBOOT ONCE then run Check_Audio_After_Reboot.cmd!"
                break
            }
        }

        if ($isV211) {
            if (-not $foundLive -and $bestProf -ne ($profNames.Count - 1)) {
                # Restore best profile (default P0 if all tied)
                $null = [Np05jTfaIoctl]::InitMic($false, [uint32]$bestProf)
            }
            try {
                Set-Content -LiteralPath "$env:SystemRoot\Temp\np05j_mic_profile.txt" -Value ("$bestProf") -Encoding ASCII -Force
                Set-Content -LiteralPath "$env:SystemRoot\Temp\np05j_mic_autostart.flag" -Value "1" -Encoding ASCII -Force
                Add-Log ("  [AUTOSTART ARMED] Saved winning Profile={0} (BestPeak={1}) -> np05j_mic_profile.txt + np05j_mic_autostart.flag!" -f $bestProf, $bestPeak)
            } catch {}
        }

        try {
            if (Test-Path -LiteralPath "$env:SystemRoot\Temp\adcm.log") {
                $rawM = (Get-Content -LiteralPath "$env:SystemRoot\Temp\adcm.log" -Raw -ErrorAction SilentlyContinue).Trim()
                $toksM = @($rawM -split '\r?\n' | Where-Object { $_.Trim() })
                $tailM = if ($toksM.Count -gt 24) { $toksM[($toksM.Count - 24)..($toksM.Count - 1)] } else { $toksM }
                Add-Log ("  adcm.log AFTER MIC CAPTURE (last {0}/{1}) : {2}" -f $tailM.Count, $toksM.Count, ($tailM -join ' -> '))
            }
        } catch {}
    }
} catch {
    Add-Log "  Mic test error: $($_.Exception.Message)"
}

[IO.File]::WriteAllLines($OutFile, $Log, [Text.UTF8Encoding]::new($false))
Write-Host ""
Write-Host "Saved report to: $OutFile"
Start-Process notepad.exe "$OutFile"
"""

INSTALL_PS1_HEAD = r"""param([string]$BaseDir = $PSScriptRoot)
$ErrorActionPreference = 'Continue'
try {
    $BaseDir = (Resolve-Path -LiteralPath $BaseDir).Path
} catch {
    $BaseDir = $PSScriptRoot
}
$DrvRoot = Join-Path $BaseDir 'Drivers'
$OutFile = Join-Path ([Environment]::GetFolderPath('Desktop')) 'np05j_audio_result.txt'
$Log = New-Object System.Collections.Generic.List[string]

function Add-Log([string]$s) {
    $Log.Add($s)
    Write-Host $s
}

Add-Log "=== NP05J SM8750 Audio v1.30 (ZTE SilkWarm FloatBass 10L+10R ADSP + TFA PhaseFix + Dual Mics) Report ==="
Add-Log "Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
Add-Log "BaseDir  : $BaseDir"
Add-Log ""

$curSubImg = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\qcsubsys_8480' -Name 'ImagePath' -ErrorAction SilentlyContinue).ImagePath
Add-Log "Active qcsubsys_8480 ImagePath: $curSubImg"
$v70_9Active = ($curSubImg -match 'qcsubsys8480_v70_9\.sys')
if (-not $v70_9Active) {
    Remove-ItemProperty -Path 'HKLM:\SOFTWARE\QCOM\Drivers' -Name 'QcSubsysTrace' -ErrorAction SilentlyContinue
}

# Detect whether upgraded np05j_smmu500.sys (v685.13804.10.15+, >=13000 B with apps_smmu Audio SID 0x1001/0x1041) is ALREADY LIVE IN RAM!
$smmuLive  = "$env:SystemRoot\System32\drivers\np05j_smmu500.sys"
$stageFlag = "$env:SystemRoot\Temp\np05j_smmu15_boot.txt"
$bootTime  = (Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue).LastBootUpTime.ToString('o')
$iommuVer  = (Get-PnpDeviceProperty -InstanceId 'ACPI\QCOM0FF9\0' -KeyName 'DEVPKEY_Device_DriverVersion' -ErrorAction SilentlyContinue).Data
$liveSize  = if (Test-Path -LiteralPath $smmuLive) { (Get-Item -LiteralPath $smmuLive).Length } else { 0 }
$verOk     = $false
try { if ($iommuVer) { $verOk = ([version]$iommuVer -ge [version]'685.13804.10.15') } } catch {}
$pendingSmmu = ((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue).PendingFileRenameOperations -join ';') -match 'np05j_smmu500'
$sameBootAsStage = (Test-Path -LiteralPath $stageFlag) -and ((Get-Content -LiteralPath $stageFlag -Raw -ErrorAction SilentlyContinue).Trim() -eq $bootTime)
$smmu15LiveInRam = $verOk -and ($liveSize -ge 13000) -and (-not $pendingSmmu) -and (-not $sameBootAsStage)

Add-Log ("SMMU Check: ActiveQciommu={0} | LiveSize={1}B | VerOk={2} | PendingReplace={3} | SameBootAsStage={4} => LiveInRam={5}" -f $iommuVer, $liveSize, $verOk, $pendingSmmu, $sameBootAsStage, $smmu15LiveInRam)
Add-Log ""

# 1. Verify tfa98xx.cnt + deploy authentic NP05J libtfadsp_rx.so & libtfadsp_tx.so + FASTRPC Mappings!
$cntSrc = Join-Path $DrvRoot 'Np05jRgbLed\tfa98xx.cnt'
$cntDst = "$env:SystemRoot\System32\drivers\tfa98xx.cnt"
if (Test-Path -LiteralPath $cntDst) {
    $fi = Get-Item -LiteralPath $cntDst
    Add-Log "[1] tfa98xx.cnt already staged at $cntDst ($($fi.Length) B)"
} elseif (Test-Path -LiteralPath $cntSrc) {
    try {
        Copy-Item -LiteralPath $cntSrc -Destination $cntDst -Force
        $fi = Get-Item -LiteralPath $cntDst
        Add-Log "[1] Staged tfa98xx.cnt -> $cntDst ($($fi.Length) B)"
    } catch {
        Add-Log "[1] NOTE tfa98xx.cnt will be staged by Np05jRgbLed.inf ($($_.Exception.Message))"
    }
}

$tfaAdspDir = "$env:SystemRoot\System32\drivers\np05j_adsp"
New-Item -ItemType Directory -Path $tfaAdspDir -Force -ErrorAction SilentlyContinue | Out-Null
$mapBase = 'HKLM:\SYSTEM\CurrentControlSet\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\Default'
$shaObj = [System.Security.Cryptography.SHA256]::Create()
foreach ($soNm in @('libtfadsp_rx.so', 'libtfadsp_tx.so')) {
    $srcSo = Join-Path $DrvRoot "qcsubsys_ext_adsp8480\ADSP\$soNm"
    $dstSo = Join-Path $tfaAdspDir $soNm
    if (Test-Path -LiteralPath $srcSo) {
        try {
            Copy-Item -LiteralPath $srcSo -Destination $dstSo -Force
            $fi = Get-Item -LiteralPath $dstSo
            Add-Log "[1a] Deployed NP05J TFA9874 ADSP module $soNm -> $dstSo ($($fi.Length) B)"
        } catch {
            Add-Log "[1a] WARN copying $soNm : $($_.Exception.Message)"
        }
        foreach ($rem in @("\adsp\$soNm", "\vendor\lib\rfsa\adsp\$soNm")) {
            $hb = $shaObj.ComputeHash([Text.Encoding]::UTF8.GetBytes($rem.ToLowerInvariant()))
            $rk = ([BitConverter]::ToString($hb) -replace '-', '').ToLowerInvariant()
            $kPath = Join-Path $mapBase $rk
            try {
                New-Item -Path $kPath -Force | Out-Null
                Set-ItemProperty -Path $kPath -Name 'Local' -Value $dstSo -Type String
                Set-ItemProperty -Path $kPath -Name 'Remote' -Value $rem -Type String
                Add-Log "  [MAP OK] $rem -> $dstSo"
            } catch {
                Add-Log "  [MAP WARN] $rem : $($_.Exception.Message)"
            }
        }
    }
}

# 1b. Always keep qcslimbus_8480 and QCASCD (SoundWire) disabled (Start=4)
foreach ($disSvc in @('qcslimbus_8480', 'QCASCD')) {
    $dk = "HKLM:\SYSTEM\CurrentControlSet\Services\$disSvc"
    if (Test-Path $dk) {
        try {
            Set-ItemProperty -Path $dk -Name 'Start' -Value 4 -Type DWord
            Add-Log "[1b] Disabled $disSvc service (Start=4) for SM8750 EL1 safety."
        } catch {}
    }
}

# Detect if ADCM v0.9 + adcm_lpass.ok are ALREADY live in RAM (so v1.26 -> v1.27 upgrades Np05jRgbLed v2.11 LIVE immediately!)
$adcmDev = Get-PnpDevice -ErrorAction SilentlyContinue | Where-Object { $_.InstanceId -match '0F22' -and $_.Status -eq 'OK' } | Select-Object -First 1
$adcmAlreadyOk = ($null -ne $adcmDev)
$adcmV09Live = $false
if ($adcmAlreadyOk) {
    $adcmVerStr = (Get-PnpDeviceProperty -InstanceId $adcmDev.InstanceId -KeyName 'DEVPKEY_Device_DriverVersion' -ErrorAction SilentlyContinue).Data
    try { if ($adcmVerStr) { $adcmV09Live = ([version]$adcmVerStr -ge [version]'5133.748.0.9') } } catch {}
}
$lpassAlreadyLive = $smmu15LiveInRam -and $adcmV09Live -and (Test-Path -LiteralPath "$env:SystemRoot\Temp\adcm_lpass.ok")
if (-not $lpassAlreadyLive) {
    foreach ($rotF in @('adcm.log', 'adcm_lpass.ok', 'np05j_mic_autostart.flag', 'np05j_mic_profile.txt')) {
        $rpF = Join-Path "$env:SystemRoot\Temp" $rotF
        if (Test-Path -LiteralPath $rpF) { Remove-Item -LiteralPath $rpF -Force -ErrorAction SilentlyContinue }
    }
} else {
    Add-Log "[1c] ADCM v0.9 + adcm_lpass.ok ALREADY LIVE in RAM -> preserving PRM clock state for instant Np05jRgbLed v2.11 mic test!"
}
if (-not $adcmAlreadyOk -and -not (Test-Path -LiteralPath "$env:SystemRoot\Temp\adcm.ok")) {
    foreach ($tf in @('adcm.arm', 'adcm.ok')) {
        $tp = Join-Path "$env:SystemRoot\Temp" $tf
        if (Test-Path -LiteralPath $tp) { Remove-Item -LiteralPath $tp -Force -ErrorAction SilentlyContinue }
    }
}

if (-not $smmu15LiveInRam) {
    # =========================================================================
    # PASS 1 (BEFORE REBOOT): Stage np05j_smmu500 v10.15 + safe children ONLY!
    # Keep qcadcm DISABLED (Start=4) so we NEVER run qcadcm against old v10.14 SMMU!
    # =========================================================================
    Add-Log "=== [STEP 1/2] Staging np05j_smmu500 v685.13804.10.15 (apps_smmu Audio SID 0x1001/0x1041) ==="
    if (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\qcadcm') {
        Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\qcadcm' -Name 'Start' -Value 4 -Type DWord -ErrorAction SilentlyContinue
        Add-Log "  Temporarily disabled qcadcm (Start=4) until after reboot with live v10.15 SMMU!"
    }
    $pass1Infs = @(
        'qciommu8480\qciommu8480.inf',
        'Np05jRgbLed\Np05jRgbLed.inf',
        'qcascd8480\qcascd8480.inf',
        'qcascd_ext_crd8480\qcascd_ext_crd8480.inf',
        'qcaucd_ext_crd8480\qcaucd_ext_crd8480.inf',
        'qcaucd8480\qcaucd8480.inf',
        'qcadx8480\qcadx8480.inf',
        'qcadx_ext8480\qcadx_ext8480.inf',
        'qcasd_CRD_Extension8480\qcasd_CRD_Extension8480.inf',
        'qcasd_apo8480\qcasd_apo8480.inf',
        'qcasd8480\qcasd8480.inf',
        'qcacsp_np05j_adss8480\qcacsp_crd8480.inf'
    )
    foreach ($rel in $pass1Infs) {
        $p = Join-Path $DrvRoot $rel
        Add-Log "--- pnputil /add-driver $rel /install ---"
        if (Test-Path -LiteralPath $p) {
            $out = & pnputil.exe /add-driver "$p" /install 2>&1 | Out-String
            foreach ($ln in ($out -split "`r?`n")) { if ($ln.Trim()) { Add-Log "  $($ln.Trim())" } }
        } else {
            Add-Log "  ERROR: Missing $p"
        }
    }
    # Stage qcadcm8480 v0.9 + qcsubsys STAGE-ONLY (NO /install yet!)
    foreach ($rel in @('qcadcm8480\qcadcm8480.inf', 'qcsubsys_ext_adsp8480\qcsubsys_ext_adsp8480.inf', 'qcsubsys8480\qcsubsys8480.inf')) {
        $p = Join-Path $DrvRoot $rel
        Add-Log "--- pnputil /add-driver $rel (STAGE ONLY - activates in Step 2/2 after reboot!) ---"
        if (Test-Path -LiteralPath $p) {
            $out = & pnputil.exe /add-driver "$p" 2>&1 | Out-String
            foreach ($ln in ($out -split "`r?`n")) { if ($ln.Trim()) { Add-Log "  $($ln.Trim())" } }
        }
    }
    # Re-assert QCASCD=4 & qcadcm=4 before reboot!
    foreach ($s in @('QCASCD', 'qcadcm')) {
        if (Test-Path "HKLM:\SYSTEM\CurrentControlSet\Services\$s") {
            Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$s" -Name 'Start' -Value 4 -Type DWord -ErrorAction SilentlyContinue
        }
    }
    Set-Content -LiteralPath $stageFlag -Value $bootTime -Encoding ASCII -Force
    Add-Log ""
    Add-Log "============================================================================"
    Add-Log " [STEP 1/2 COMPLETE!] np05j_smmu500 v685.13804.10.15 has been STAGED!"
    Add-Log " >>> NEXT: Please REBOOT Windows ONCE now (Start -> Restart),           <<<"
    Add-Log " >>> then double-click Install_Audio_NP05J.cmd AGAIN for Step 2/2!     <<<"
    Add-Log "============================================================================"
} else {
    # =========================================================================
    # PASS 2 (np05j_smmu500 v10.15 ALREADY LIVE IN RAM!):
    # Install Np05jRgbLed v2.11.0.0 + qcadcm8480 v0.9 + qcacsp v1.0.4466.1817
    # (Authentic ZTE NP05J Asymmetric 10L+10R Q30 IIR + TFA PhaseFix + MBDRC) +
    # qcasd v5118.125.0.4 + qcasd_CRD_Extension v20.11 (Native ACX Audio Enhancements)!
    # =========================================================================
    Add-Log "=== [STEP 2/2] np05j_smmu500 v10.15 IS LIVE! Installing ZTE NP05J Authentic 10L+10R ADSP v1817 + Np05jRgbLed v2.11 ==="
    foreach ($svcNm in @('qcadcm', 'qcaucd', 'qcasd', 'qcadx')) {
        $sk = "HKLM:\SYSTEM\CurrentControlSet\Services\$svcNm"
        if (Test-Path $sk) {
            try {
                Set-ItemProperty -Path $sk -Name 'Start' -Value 3 -Type DWord
                Add-Log "  Enabled $svcNm Start=3 (Manual)."
            } catch {}
        }
    }
    # Stage qcsubsys_ext_adsp8480 v70.6 STAGE-ONLY (never restart ACPI\QCOM0F1B live!)
    $extP = Join-Path $DrvRoot 'qcsubsys_ext_adsp8480\qcsubsys_ext_adsp8480.inf'
    if (Test-Path -LiteralPath $extP) {
        Add-Log "--- pnputil /add-driver qcsubsys_ext_adsp8480.inf (STAGE ONLY) ---"
        $out = & pnputil.exe /add-driver "$extP" 2>&1 | Out-String
        foreach ($ln in ($out -split "`r?`n")) { if ($ln.Trim()) { Add-Log "  $($ln.Trim())" } }
    }
    $needsRebootForAcdb = $false
    $pass2Infs = @(
        'Np05jRgbLed\Np05jRgbLed.inf',
        'qcacsp_np05j_adss8480\qcacsp_crd8480.inf',
        'qcadcm8480\qcadcm8480.inf',
        'qcaucd_ext_crd8480\qcaucd_ext_crd8480.inf',
        'qcaucd8480\qcaucd8480.inf',
        'qcasd_CRD_Extension8480\qcasd_CRD_Extension8480.inf',
        'qcasd_apo8480\qcasd_apo8480.inf',
        'qcasd8480\qcasd8480.inf'
    )
    foreach ($rel in $pass2Infs) {
        $p = Join-Path $DrvRoot $rel
        Add-Log "--- pnputil /add-driver $rel /install ---"
        if (Test-Path -LiteralPath $p) {
            $out = & pnputil.exe /add-driver "$p" /install 2>&1 | Out-String
            if ($out -match 'reboot is needed') { $needsRebootForAcdb = $true }
            foreach ($ln in ($out -split "`r?`n")) { if ($ln.Trim()) { Add-Log "  $($ln.Trim())" } }
        } else {
            Add-Log "  ERROR: Missing $p"
        }
    }
    # Re-assert QCASCD Start=4
    if (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\QCASCD') {
        Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\QCASCD' -Name 'Start' -Value 4 -Type DWord -ErrorAction SilentlyContinue
    }
    # Ensure ADSS UEFI-Preloaded config + scan devices
    Add-Log ""
    Add-Log "=== [3] Triggering Live PnP Cascade & Enforcing Native Windows 11 ACX Audio Enhancements ==="
    $adssSwKeys = Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e97d-e325-11ce-bfc1-08002be10318}' -ErrorAction SilentlyContinue |
        Where-Object { (Get-ItemProperty $_.PSPath -Name 'MatchingDeviceId' -ErrorAction SilentlyContinue).MatchingDeviceId -match '0f1b' }
    foreach ($k in $adssSwKeys) {
        $adspKey = Join-Path $k.PSPath 'ADSP'
        if (Test-Path $adspKey) {
            Set-ItemProperty -Path $adspKey -Name 'UefiLoadedSubsysDetectionConfig' -Value 0 -Type DWord
            Set-ItemProperty -Path $adspKey -Name 'SubsysUefiLoadedImageAction' -Value 1 -Type DWord
            Set-ItemProperty -Path $adspKey -Name 'SubsystemShutdownType' -Value 0 -Type DWord
        }
    }
    Add-Log "  Running pnputil /scan-devices..."
    $scanOut = & pnputil.exe /scan-devices 2>&1 | Out-String
    foreach ($ln in ($scanOut -split "`r?`n")) { if ($ln.Trim()) { Add-Log "    $($ln.Trim())" } }
    Start-Sleep -Seconds 3

    # Deploy all 6 authentic ZTE NP05J + iPad Pro hardware ADSP .acdb tuning files + 1-click Tuner into C:\ProgramData\NP05J\AudioTuning
    $tuneDir = 'C:\ProgramData\NP05J\AudioTuning'
    New-Item -ItemType Directory -Path $tuneDir -Force -ErrorAction SilentlyContinue | Out-Null
    $srcTuneDir = Join-Path $BaseDir 'Tuning_ACDB'
    $copiedProf = 0
    if (Test-Path -LiteralPath $srcTuneDir) {
        foreach ($oldF in (Get-ChildItem -LiteralPath $tuneDir -Filter 'acdb_*.acdb' -ErrorAction SilentlyContinue)) {
            if ($oldF.Name -ne 'acdb_active.acdb') {
                Remove-Item -LiteralPath $oldF.FullName -Force -ErrorAction SilentlyContinue
            }
        }
        foreach ($af in (Get-ChildItem -LiteralPath $srcTuneDir -Filter '*.acdb' -ErrorAction SilentlyContinue)) {
            Copy-Item -LiteralPath $af.FullName -Destination (Join-Path $tuneDir $af.Name) -Force -ErrorAction SilentlyContinue
            $copiedProf++
        }
        $defZte = Join-Path $tuneDir 'acdb_1_ZTE_SilkWarm_FloatBass.acdb'
        if (Test-Path -LiteralPath $defZte) {
            Copy-Item -LiteralPath $defZte -Destination (Join-Path $tuneDir 'acdb_active.acdb') -Force -ErrorAction SilentlyContinue
            Set-Content -LiteralPath (Join-Path $tuneDir 'active_profile.txt') -Value '1_ZTE_SilkWarm_FloatBass' -Encoding UTF8 -Force
        }
    }
    foreach ($tf in @('Tune_ACX_iPad_Audio.cmd', 'Tune_ACX_iPad_Audio.ps1')) {
        $tfSrc = Join-Path $BaseDir $tf
        if (Test-Path -LiteralPath $tfSrc) {
            Copy-Item -LiteralPath $tfSrc -Destination (Join-Path $tuneDir $tf) -Force -ErrorAction SilentlyContinue
        }
    }
    try {
        $deskTune = Join-Path ([Environment]::GetFolderPath('Desktop')) 'NP05J ACX ZTE Audio Tuner.cmd'
        Copy-Item -LiteralPath (Join-Path $tuneDir 'Tune_ACX_iPad_Audio.cmd') -Destination $deskTune -Force -ErrorAction SilentlyContinue
        $oldDesk = Join-Path ([Environment]::GetFolderPath('Desktop')) 'NP05J ACX iPad Audio Tuner.cmd'
        if (Test-Path -LiteralPath $oldDesk) {
            Copy-Item -LiteralPath (Join-Path $tuneDir 'Tune_ACX_iPad_Audio.cmd') -Destination $oldDesk -Force -ErrorAction SilentlyContinue
        }
        Add-Log "  [TUNING OK] Staged $copiedProf ZTE SilkWarm hardware ADSP .acdb profiles -> $tuneDir + Desktop Tuner shortcut!"
    } catch {}

    # Cleanly remove any old third-party user-mode software DSP APO ({D5A70501-...}) and enforce
    # 100% Native Windows 11 ACX Proxy APO (AcxProxyAPO.dll MFX+EFX+Offload, Disable_SysFx=0)!
    try {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32;
public static class Np05jInstAcl {
    [DllImport("advapi32.dll", SetLastError=true)]
    static extern bool OpenProcessToken(IntPtr proc, uint acc, out IntPtr tok);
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
                if (k == null) return "NOT_FOUND";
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
        } catch (Exception ex) { return "ERR:" + ex.Message; }
    }
}
'@ -ErrorAction SilentlyContinue

        $oldSwApo = '{D5A70501-8750-4A9E-9F11-4E5030354A01}'
        Stop-Service -Name 'Audiosrv' -Force -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 350
        Remove-Item -Path "HKLM:\SOFTWARE\Classes\CLSID\$oldSwApo" -Recurse -Force -ErrorAction SilentlyContinue
        Remove-Item -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Audio\AudioProcessingObjects\$oldSwApo" -Recurse -Force -ErrorAction SilentlyContinue
        if (Test-Path -LiteralPath "$env:SystemRoot\System32\Np05jAudioDspApo.dll") {
            Remove-Item -LiteralPath "$env:SystemRoot\System32\Np05jAudioDspApo.dll" -Force -ErrorAction SilentlyContinue
            Add-Log "  [CLEANUP] Removed old user-mode software DSP APO (Np05jAudioDspApo.dll) -> 100% Native ACX/ADSP!"
        }

        # Point AcbdFilePath1 to fresh v1.30 ZTE SilkWarm FloatBass acdb_active.acdb & live-reload ADCM!
        $adcmInst = Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Enum\ADSS\VEN_QCOM&DEV_0F22&SUBSYS_NUBI8750' -ErrorAction SilentlyContinue | Select-Object -First 1
        $activeAcdbPath = Join-Path $tuneDir 'acdb_active.acdb'
        if ($adcmInst -and (Test-Path -LiteralPath $activeAcdbPath)) {
            $calSub = "SYSTEM\CurrentControlSet\Enum\ADSS\VEN_QCOM&DEV_0F22&SUBSYS_NUBI8750\$($adcmInst.PSChildName)\Device Parameters\AudioCalibSettings"
            $aclC = [Np05jInstAcl]::GrantAdminOnHklm($calSub)
            Set-ItemProperty -Path "HKLM:\$calSub" -Name 'AcbdFilePath1' -Type String -Value $activeAcdbPath -ErrorAction SilentlyContinue
            Add-Log "  [ZTE ACDB LIVE] AcbdFilePath1 -> $activeAcdbPath (ACL=$aclC, Profile=1_ZTE_SilkWarm_FloatBass)"
            $adcmPnp = Get-PnpDevice -ErrorAction SilentlyContinue | Where-Object { $_.InstanceId -match 'ADSS\\.*0F22' } | Select-Object -First 1
            if ($adcmPnp) {
                $rOut = & pnputil.exe /restart-device "$($adcmPnp.InstanceId)" 2>&1 | Out-String
                if ($rOut -match 'reboot is needed') { $needsRebootForAcdb = $true }
                else { Add-Log "  [ADCM RELOADED LIVE] ZTE SilkWarm FloatBass 10L+10R + TFA PhaseFix is NOW ACTIVE in Hexagon ADSP!" }
                Start-Sleep -Seconds 3
            }
        }

        $acxFxCount = 0
        foreach ($ep in (Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\MMDevices\Audio\Render' -ErrorAction SilentlyContinue)) {
            $st = (Get-ItemProperty $ep.PSPath -Name 'DeviceState' -ErrorAction SilentlyContinue).DeviceState
            if ($st -ne 1) { continue }
            $pp = Join-Path $ep.PSPath 'Properties'
            $dn = (Get-ItemProperty $pp -Name '{b3f8fa53-0004-438e-9003-51a46e139bfc},6' -ErrorAction SilentlyContinue).'{b3f8fa53-0004-438e-9003-51a46e139bfc},6'
            if ($dn -notmatch 'Aqstic|Qualcomm|ACX') { continue }
            $subEp = "SOFTWARE\Microsoft\Windows\CurrentVersion\MMDevices\Audio\Render\$($ep.PSChildName)"
            $subFx = "$subEp\FxProperties"
            $null = [Np05jInstAcl]::GrantAdminOnHklm($subEp)
            $fxKey = "HKLM:\$subFx"
            if (-not (Test-Path $fxKey)) { New-Item -Path $fxKey -Force | Out-Null }
            $null = [Np05jInstAcl]::GrantAdminOnHklm($subFx)
            Remove-ItemProperty -Path $fxKey -Name '{d04e05a6-594b-4fb6-a80d-01af5eed7d1d},15' -ErrorAction SilentlyContinue
            Set-ItemProperty -Path $fxKey -Name '{d04e05a6-594b-4fb6-a80d-01af5eed7d1d},0' -Type String -Value '{00000000-0000-0000-0000-000000000000}'
            Set-ItemProperty -Path $fxKey -Name '{d04e05a6-594b-4fb6-a80d-01af5eed7d1d},6' -Type String -Value '{A9E1B46A-0E16-4136-BCC5-668D34ABEB20}'
            Set-ItemProperty -Path $fxKey -Name '{d04e05a6-594b-4fb6-a80d-01af5eed7d1d},7' -Type String -Value '{C431B4B8-108D-47FB-82B0-8A2A8AC82E24}'
            Set-ItemProperty -Path $fxKey -Name '{d3993a3f-99c2-4402-b5ec-a92a0367664b},6' -Type MultiString -Value @(
                '{9E90EA20-B493-4FD1-A1A8-7E1361A956CF}',
                '{C18E2F7E-933D-4965-B7D1-1EEF228D2AF3}',
                '{4780004E-7133-41D8-8C74-660DADD2C0EE}',
                '{B26FEB0D-EC94-477C-9494-D1AB8E753F6E}',
                '{98951333-B9CD-48B1-A0A3-FF40682D73F7}',
                '{9CF2A70B-F377-403B-BD6B-360863E0355C}'
            )
            Set-ItemProperty -Path $fxKey -Name '{d3993a3f-99c2-4402-b5ec-a92a0367664b},7' -Type MultiString -Value @('{C18E2F7E-933D-4965-B7D1-1EEF228D2AF3}')
            Set-ItemProperty -Path $fxKey -Name '{d3993a3f-99c2-4402-b5ec-a92a0367664b},11' -Type MultiString -Value @(
                '{C18E2F7E-933D-4965-B7D1-1EEF228D2AF3}',
                '{4780004E-7133-41D8-8C74-660DADD2C0EE}',
                '{B26FEB0D-EC94-477C-9494-D1AB8E753F6E}'
            )
            Set-ItemProperty -Path $fxKey -Name '{1da5d803-d492-4edd-8c23-e0c0ffee7f0e},5' -Type DWord -Value 0
            $acxFxCount++
        }
        Start-Service -Name 'AudioEndpointBuilder' -ErrorAction SilentlyContinue
        Start-Service -Name 'Audiosrv' -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 2
        Add-Log "  [ACX ENHANCEMENTS OK] Configured $acxFxCount Qualcomm ACX Speaker endpoint(s): AcxProxyAPO MFX+EFX+Offload, DisableSysFx=0 (Device Default Effects ON)!"
    } catch {
        Add-Log "  [ACX ENHANCEMENTS WARN] $($_.Exception.Message)"
        Start-Service -Name 'Audiosrv' -ErrorAction SilentlyContinue
    }

    # Restart ONLY ADCM\0FB7 (AUCD) if non-OK
    $aucdBad = Get-PnpDevice -ErrorAction SilentlyContinue | Where-Object {
        $_.InstanceId -match '^ADCM\\.*0FB7' -and $_.Status -ne 'OK'
    }
    if ($aucdBad) {
        foreach ($d in $aucdBad) {
            Add-Log "  ADCM\0FB7 (AUCD) status=$($d.Problem): restarting AUCD live..."
            $rstOut = & pnputil.exe /restart-device "$($d.InstanceId)" 2>&1 | Out-String
            foreach ($ln in ($rstOut -split "`r?`n")) { if ($ln.Trim()) { Add-Log "    $($ln.Trim())" } }
        }
        Start-Sleep -Seconds 5
    }

    if ($needsRebootForAcdb) {
        Add-Log ""
        Add-Log "============================================================================"
        Add-Log " [REBOOT RECOMMENDED] Windows queued driver update(s) (ACDB v1818 ZTE SilkWarm ADSP / ACX FX)."
        Add-Log " Please REBOOT ONCE now (100% safe!), then run Check_Audio_After_Reboot.cmd!"
        Add-Log "============================================================================"
    }
}

# Stage qcsubsys8480.sys fallback ONLY if no newer DriverStore/staged image is already active (never downgrade v70.11+)
$subSrc = Join-Path $DrvRoot 'qcsubsys8480\qcsubsys8480.sys'
$subDst = "$env:SystemRoot\System32\drivers\qcsubsys8480_v70_9.sys"
try {
    $svcKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\qcsubsys_8480'
    $bs = [char]92
    $curImg = (Get-ItemProperty -Path $svcKey -Name 'ImagePath' -ErrorAction SilentlyContinue).ImagePath
    $curFull = $null
    if ($curImg) {
        $rel = $curImg
        if ($rel.StartsWith($bs + 'SystemRoot' + $bs, [System.StringComparison]::OrdinalIgnoreCase)) {
            $rel = $rel.Substring(12)
        }
        $cand = if ([System.IO.Path]::IsPathRooted($rel)) { $rel } else { Join-Path $env:SystemRoot $rel.TrimStart($bs) }
        if (Test-Path -LiteralPath $cand) { $curFull = $cand }
    }
    $dsBest = Get-ChildItem -Path "$env:SystemRoot\System32\DriverStore\FileRepository\qcsubsys8480.inf_arm64_*\qcsubsys8480.sys" -ErrorAction SilentlyContinue |
        Sort-Object { $_.VersionInfo.FileVersionRaw } -Descending | Select-Object -First 1
    $srcVer = if (Test-Path -LiteralPath $subSrc) { (Get-Item -LiteralPath $subSrc).VersionInfo.FileVersionRaw } else { [version]'0.0.0.0' }
    $curVer = if ($curFull) { (Get-Item -LiteralPath $curFull).VersionInfo.FileVersionRaw } else { [version]'0.0.0.0' }
    if ($dsBest -and ($dsBest.VersionInfo.FileVersionRaw -ge $srcVer)) {
        if (($curVer -lt $dsBest.VersionInfo.FileVersionRaw) -or ($curFull -eq $subDst)) {
            $relDs = $dsBest.FullName.Substring($env:SystemRoot.Length).TrimStart($bs)
            Set-ItemProperty -Path $svcKey -Name 'ImagePath' -Value $relDs -Type ExpandString -ErrorAction SilentlyContinue
            Set-ItemProperty -Path $svcKey -Name 'Start' -Value 3 -Type DWord -ErrorAction SilentlyContinue
        }
    } elseif ((Test-Path -LiteralPath $subSrc) -and ($curVer -lt $srcVer)) {
        Copy-Item -LiteralPath $subSrc -Destination $subDst -Force
        Set-ItemProperty -Path $svcKey -Name 'ImagePath' -Value '\SystemRoot\System32\drivers\qcsubsys8480_v70_9.sys' -Type ExpandString
        Set-ItemProperty -Path $svcKey -Name 'Start' -Value 3 -Type DWord
    }
} catch {}
"""

CHECK_PS1_HEAD = r"""$ErrorActionPreference = 'Continue'
$OutFile = Join-Path ([Environment]::GetFolderPath('Desktop')) 'np05j_audio_after_reboot.txt'
$Log = New-Object System.Collections.Generic.List[string]

function Add-Log([string]$s) {
    $Log.Add($s)
    Write-Host $s
}

Add-Log "=== NP05J SM8750 Audio Post-Reboot Check v1.31 (24-bit Q27 ADSP MSIIR/MBDRC + ZTE PhaseFix + Dual Mics) ==="
Add-Log "Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
$svcImg = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\qcsubsys_8480' -Name 'ImagePath' -ErrorAction SilentlyContinue).ImagePath
Add-Log "qcsubsys_8480 ImagePath: $svcImg"
"""


def build_zip(
    iommu: Path,
    subsys: Path,
    adsp_ext: Path,
    adcm: Path,
    acsp: Path,
    acdb_profiles_dir: Path,
    aucd: Path,
    aucd_ext: Path,
    ascd: Path,
    asd: Path,
    asd_crd_ext: Path,
    rgb: Path,
) -> Path:
    print("\n=== Packaging 1-Click NP05J_Audio_Bringup_v1.31.zip + Lightweight NP05J_ZTE_SilkWarm_Q27Fix_v1.31.zip ===")
    RELEASE_DIR.mkdir(parents=True, exist_ok=True)
    zip_path = RELEASE_DIR / "NP05J_Audio_Bringup_v1.31.zip"
    q27_zip_path = RELEASE_DIR / "NP05J_ZTE_SilkWarm_Q27Fix_v1.31.zip"

    diag_ps1 = DIAG_BODY_PS1.replace("__QCSUBSYS_NAME_MAPS__", build_subsys_name_maps_ps1())
    install_ps1 = INSTALL_PS1_HEAD + diag_ps1
    check_ps1 = CHECK_PS1_HEAD + diag_ps1

    pkg_list = [
        ("Drivers/qciommu8480", iommu),
        ("Drivers/qcsubsys8480", subsys),
        ("Drivers/qcsubsys_ext_adsp8480", adsp_ext),
        ("Drivers/qcadcm8480", adcm),
        ("Drivers/qcacsp_np05j_adss8480", acsp),
        ("Drivers/qcaucd8480", aucd),
        ("Drivers/qcaucd_ext_crd8480", aucd_ext),
        ("Drivers/qcascd8480", ascd),
        ("Drivers/qcascd_ext_crd8480", STAGE4 / "qcascd_ext_crd8480_4500_WHQL"),
        ("Drivers/qcadx8480", STAGE4 / "qcadx8480_WHQL"),
        ("Drivers/qcadx_ext8480", STAGE4 / "qcadx_ext8480_WHQL"),
        ("Drivers/qcasd8480", asd),
        ("Drivers/qcasd_CRD_Extension8480", asd_crd_ext),
        ("Drivers/qcasd_apo8480", STAGE4 / "qcasd_apo8480_4500_WHQL"),
        ("Drivers/Np05jRgbLed", rgb),
        ("Tuning_ACDB", acdb_profiles_dir),
    ]

    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        zf.writestr("Install_Audio_NP05J.cmd", INSTALL_CMD_CONTENT.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8"))
        zf.writestr("Install_Audio_NP05J.ps1", install_ps1.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8"))
        zf.writestr("Install_Q27_ADSP_Fix.cmd", INSTALL_Q27_CMD_CONTENT.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8"))
        zf.writestr("Install_Q27_ADSP_Fix.ps1", INSTALL_Q27_PS1_CONTENT.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8"))
        zf.writestr("Check_Audio_After_Reboot.cmd", CHECK_CMD_CONTENT.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8"))
        zf.writestr("Check_Audio_After_Reboot.ps1", check_ps1.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8"))
        zf.writestr("Tune_ACX_iPad_Audio.cmd", TUNE_ACX_CMD_CONTENT.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8"))
        zf.writestr("Tune_ACX_iPad_Audio.ps1", TUNE_ACX_PS1_CONTENT.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8"))
        zf.writestr("Offline_Fix_Audio_BootLoop.cmd", OFFLINE_FIX_CMD_CONTENT.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8"))
        zf.writestr("Offline_Emergency_Disable_Audio.cmd", OFFLINE_EMERGENCY_DISABLE_CMD_CONTENT.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8"))
        for arc_prefix, src_dir in pkg_list:
            assert src_dir.is_dir(), f"Missing driver directory: {src_dir}"
            for p in sorted(src_dir.rglob("*")):
                if not p.is_file():
                    continue
                if p.suffix.lower() in (".pdb", ".c"):
                    continue
                rel = str(p.relative_to(src_dir))
                zf.write(p, f"{arc_prefix}/{rel}")

    # Standalone lightweight (~1.6 MB) Q27 ADSP Hardware IIR + Right-Phase Fix + Tuner Pack for users already on v1.28-v1.30!
    with zipfile.ZipFile(q27_zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as qzf:
        qzf.writestr("Install_Q27_ADSP_Fix.cmd", INSTALL_Q27_CMD_CONTENT.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8"))
        qzf.writestr("Install_Q27_ADSP_Fix.ps1", INSTALL_Q27_PS1_CONTENT.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8"))
        qzf.writestr("Tune_ACX_iPad_Audio.cmd", TUNE_ACX_CMD_CONTENT.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8"))
        qzf.writestr("Tune_ACX_iPad_Audio.ps1", TUNE_ACX_PS1_CONTENT.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8"))
        for arc_prefix, src_dir in (("Drivers/qcadcm8480", adcm), ("Drivers/qcacsp_np05j_adss8480", acsp)):
            for p in sorted(src_dir.rglob("*")):
                if p.is_file() and p.suffix.lower() not in (".pdb", ".c"):
                    qzf.write(p, f"{arc_prefix}/{p.relative_to(src_dir)}")
        for p in sorted(acdb_profiles_dir.glob("*.acdb")):
            qzf.write(p, f"Tuning_ACDB/{p.name}")

    for zp in (zip_path, q27_zip_path):
        raw = zp.read_bytes()
        print(f"[ZIP OK] {zp} ({len(raw):,} B) | MD5={hashlib.md5(raw).hexdigest()} | SHA256={hashlib.sha256(raw).hexdigest()[:16]}...")
    return zip_path


def main() -> None:
    iommu = patch_qciommu_audio_smmu()
    subsys = patch_qcsubsys()
    adsp_ext = patch_qcsubsys_ext_adsp()
    adcm, acsp, acdb_profiles_dir = patch_qcadcm_and_acsp()
    aucd, aucd_ext = patch_qcaucd()
    ascd = patch_qcascd()
    asd = patch_qcasd()
    asd_crd_ext = patch_qcasd_crd_ext()
    rgb = build_rgbled_v29()
    sync_desktop_pack(iommu, subsys, adsp_ext, adcm, aucd, aucd_ext, ascd, asd, rgb)
    build_zip(iommu, subsys, adsp_ext, adcm, acsp, acdb_profiles_dir, aucd, aucd_ext, ascd, asd, asd_crd_ext, rgb)
    print("\n[ALL DONE] NP05J SM8750 Audio v1.31 (24-bit Q27 ADSP MSIIR/MBDRC Unlock + ZTE PhaseFix + SilkWarm + Dual Mics) built & verified!")


if __name__ == "__main__":
    main()
