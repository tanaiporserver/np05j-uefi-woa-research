#!/usr/bin/env python3
r"""
build_audio_prm_v16_btswr.py — Upgrade qcadcm8480.sys v5133.748.0.15 -> v5133.748.0.16
Adds SM8750 BT SoundWire MCLK ADSP PRM votes (0x31A + 0x31B @ 24.576 MHz) to
S0-persistent Np05jSetCoreClocks so bt_swr_mstr (0x06CA0000) is 100% safely clocked
in EL1 for Native ADSP aptX / aptX Adaptive / aptX Lossless Hardware Offload!

Preserves 100% of v5133.748.0.15:
  - S5/SSR Zero-Deadlock D0Exit (no ZwWriteFile/blocking GLINK in D0Exit)
  - S0-persistent LPASS/DCODEC/VA+TX MCLK (WCD9395 Dual-Mic)
  - Stream-gated PRI_MI2S_IBIT + Post-BCLK Dual TFA9874 wake
  - Silent log traps (0x006AC0=ret, 0x006B24=nop)
  - WDF IdleInWorkingState=0
  - Writes "1B\n" (3 bytes) to \SystemRoot\Temp\adcm_lpass.ok when L/D/T + 0x31A + 0x31B succeed
    (or "1\n" if 0x31A/0x31B fail -> 100% backward compatible with WCD9395 & fail-closed for BT SWR!)
"""
from __future__ import annotations

import hashlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import pefile
from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

ROOT = Path("/home/antigravity/np05j-woa")
CERT_DIR = ROOT / "out" / "testsign_certs"
BACKUP_DIR = ROOT / "extracted" / "backups"
ADCM_DIR = ROOT / "out" / "np05j_driver_staging" / "Stage4_SubsysPilAudioPower" / "qcadcm8480_NoSound_WHQL"
DESKTOP_ADCM = ROOT / "out" / "np05j_desktop_driver_pack_work" / "components" / "QC8750" / "Drivers" / "Audio" / "ADCM"

sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))
from build_cat_v2 import build_signed_cat_v2, flat_sha256  # noqa: E402

CAVE5_VA = 0x140030140
CAVE5_MAX = 0x030790 - 0x030140  # 1616 bytes

CAVE5_ASM = r"""
.text

.section .cave5, "ax"

/* Np05jPrmReq(x0=req_ptr, w1=req_len, w2=prm_cmd_id) -> w0 = gsl_st | rsp_st */
.global Np05jPrmReq
Np05jPrmReq:
    sub     sp, sp, #0x70
    stp     x29, x30, [sp, #0x50]
    str     x19, [sp, #0x60]
    mov     x29, sp
    stp     xzr, xzr, [sp, #0x10]
    stp     xzr, xzr, [sp, #0x20]
    stp     xzr, xzr, [sp, #0x30]
    stp     xzr, xzr, [sp, #0x40]
    mov     w8, #0x40
    str     w8, [sp, #0x08]
    add     x3, sp, #0x10
    add     x4, sp, #0x08
    bl      GSL_HW_RSC
    mov     w19, w0
    ldr     w8, [sp, #0x14]
    orr     w0, w19, w8
    ldr     x19, [sp, #0x60]
    ldp     x29, x30, [sp, #0x50]
    add     sp, sp, #0x70
    ret

/* Np05jSetI2sClock(w0 = enable: 1=REQUEST 0x0100100F, 0=RELEASE 0x01001010) -> PRI_MI2S_IBIT only */
.global Np05jSetI2sClock
Np05jSetI2sClock:
    sub     sp, sp, #0x20
    stp     x29, x30, [sp, #0x00]
    stp     x19, x21, [sp, #0x10]
    mov     x29, sp

    mov     w19, w0
    adrp    x21, DATA_PAGE
    ldr     w8, [x21, #0xf0c]           /* g_I2sClockOn */
    cmp     w8, w19
    b.eq    .Li2s_done

    movz    w8, #0x100f
    movk    w8, #0x0100, lsl #16
    movz    w9, #0x1010
    movk    w9, #0x0100, lsl #16
    cmp     w19, #0
    csel    w2, w8, w9, ne

    adr     x0, prm_pri_mi2s_req
    mov     w1, #36
    bl      Np05jPrmReq

    cbz     w19, .Li2s_clear
    cbnz    w0, .Li2s_done
    str     w19, [x21, #0xf0c]          /* g_I2sClockOn = 1 */
    b       .Li2s_done

.Li2s_clear:
    str     wzr, [x21, #0xf0c]          /* g_I2sClockOn = 0 */

.Li2s_done:
    ldp     x19, x21, [sp, #0x10]
    ldp     x29, x30, [sp, #0x00]
    add     sp, sp, #0x20
    ret

/* Np05jSetCoreClocks(w0 = enable) -> 8x S0-persistent Core/Codec/Mic + BT SWR clocks */
.global Np05jSetCoreClocks
Np05jSetCoreClocks:
    sub     sp, sp, #0x50
    stp     x29, x30, [sp, #0x10]
    stp     x19, x20, [sp, #0x20]
    stp     x21, x22, [sp, #0x30]
    str     x23, [sp, #0x40]
    mov     x29, sp

    mov     w19, w0                     /* w19 = enable (0 or 1) */
    adrp    x21, DATA_PAGE
    ldr     w8, [x21, #0xf04]           /* g_CoreClocksOn */
    cmp     w8, w19
    b.eq    .Lcore_done                 /* already in target state */

    /* w20 = enable ? 0x0100100F (REQUEST) : 0x01001010 (RELEASE) */
    movz    w8, #0x100f
    movk    w8, #0x0100, lsl #16
    movz    w9, #0x1010
    movk    w9, #0x0100, lsl #16
    cmp     w19, #0
    csel    w20, w8, w9, ne

    /* 1) Q6PRM_HW_CORE_ID_LPASS (1) */
    adr     x0, prm_hw_lpass_req
    mov     w1, #20
    mov     w2, w20
    bl      Np05jPrmReq
    mov     w22, w0                     /* accumulate core/tx status */

    /* 2) Q6PRM_HW_CORE_ID_DCODEC (2) */
    adr     x0, prm_hw_dcodec_req
    mov     w1, #20
    mov     w2, w20
    bl      Np05jPrmReq
    orr     w22, w22, w0

    /* 3) TX_CORE_MCLK @ 19.2 MHz */
    adr     x0, prm_tx_mclk_req
    mov     w1, #36
    mov     w2, w20
    bl      Np05jPrmReq
    orr     w22, w22, w0

    /* 4) VA_CORE_MCLK @ 19.2 MHz */
    adr     x0, prm_va_mclk_req
    mov     w1, #36
    mov     w2, w20
    bl      Np05jPrmReq

    /* 5) VA_CORE_2X_MCLK @ 19.2 MHz */
    adr     x0, prm_va_2x_req
    mov     w1, #36
    mov     w2, w20
    bl      Np05jPrmReq

    /* 6) TX_CORE_NPL_MCLK @ 19.2 MHz */
    adr     x0, prm_tx_npl_req
    mov     w1, #36
    mov     w2, w20
    bl      Np05jPrmReq

    /* 7) BT_SWR_MCLK (0x31A) @ 24.576 MHz — non-fatal to Speaker/Mic */
    adr     x0, prm_bt_swr_mclk_req
    mov     w1, #36
    mov     w2, w20
    bl      Np05jPrmReq
    mov     w23, w0

    /* 8) BT_SWR_MCLK_2X (0x31B) @ 24.576 MHz — non-fatal to Speaker/Mic */
    adr     x0, prm_bt_swr_2x_req
    mov     w1, #36
    mov     w2, w20
    bl      Np05jPrmReq
    orr     w23, w23, w0
    str     w23, [x21, #0xf10]          /* g_BtSwrClkStatus (0 = BOTH 0x31A & 0x31B OK!) */

    cbz     w19, .Lcore_clear_flag
    cbnz    w22, .Lcore_done
    str     w19, [x21, #0xf04]          /* g_CoreClocksOn = 1 */

    /* Write \SystemRoot\Temp\adcm_lpass.ok ONCE when L/D/T PRM votes succeed:
     *   "1B\n" (3 bytes) if BT_SWR 0x31A+0x31B BOTH succeeded (w23==0)
     *   "1\n"  (2 bytes) if BT_SWR clocks failed (fail-closed for BT SWR!) */
    ldr     w8, [x21, #0xf08]           /* g_LpassOkWritten */
    cbnz    w8, .Lcore_done
    mov     w8, #1
    str     w8, [x21, #0xf08]
    cbnz    w23, .Lwrite_lpass_only
    movz    w8, #0x4231                 /* '1','B' */
    movk    w8, #0x000a, lsl #16        /* '\n' */
    str     w8, [sp, #0x00]
    mov     w4, #3
    b       .Ldo_write_ok
.Lwrite_lpass_only:
    movz    w8, #0x0a31                 /* "1\n" */
    str     w8, [sp, #0x00]
    mov     w4, #2
.Ldo_write_ok:
    adr     x0, path_lpass_ok
    mov     w1, #60
    mov     w2, #5                      /* FILE_OVERWRITE_IF (fresh status each boot!) */
    add     x3, sp, #0x00
    bl      FILE_OP
    b       .Lcore_done

.Lcore_clear_flag:
    str     wzr, [x21, #0xf04]          /* g_CoreClocksOn = 0 */

.Lcore_done:
    ldr     x23, [sp, #0x40]
    ldp     x21, x22, [sp, #0x30]
    ldp     x19, x20, [sp, #0x20]
    ldp     x29, x30, [sp, #0x10]
    add     sp, sp, #0x50
    ret

/* Np05jSetAllClocks(w0 = enable) -> enable: core/mic/btswr then I2S; disable: I2S then core/mic/btswr */
.global Np05jSetAllClocks
Np05jSetAllClocks:
    sub     sp, sp, #0x20
    stp     x29, x30, [sp, #0x00]
    str     x19, [sp, #0x10]
    mov     x29, sp
    mov     w19, w0
    cbz     w19, .Lall_off
    mov     w0, #1
    bl      Np05jSetCoreClocks
    mov     w0, #1
    bl      Np05jSetI2sClock
    b       .Lall_done
.Lall_off:
    mov     w0, #0
    bl      Np05jSetI2sClock
    mov     w0, #0
    bl      Np05jSetCoreClocks
.Lall_done:
    ldr     x19, [sp, #0x10]
    ldp     x29, x30, [sp, #0x00]
    add     sp, sp, #0x20
    ret

/* Np05jBootEnableClocks() — called from mark_ok @ 0x0CF77C */
.global Np05jBootEnableClocks
Np05jBootEnableClocks:
    mov     w0, #1
    b       Np05jSetAllClocks

/* Np05jNotifyAmps(w0 = byte '1' or '0') -> writes 1B to Np05jRgbLed & Np05jAudioAmp */
.global Np05jNotifyAmps
Np05jNotifyAmps:
    sub     sp, sp, #0x20
    stp     x29, x30, [sp, #0x10]
    mov     x29, sp
    strb    w0, [sp, #0x00]

    adr     x0, path_rgbled
    mov     w1, #46
    mov     w2, #1                      /* FILE_OPEN */
    add     x3, sp, #0x00
    mov     w4, #1
    bl      FILE_OP

    adr     x0, path_audioamp
    mov     w1, #50
    mov     w2, #1                      /* FILE_OPEN */
    add     x3, sp, #0x00
    mov     w4, #1
    bl      FILE_OP

    ldp     x29, x30, [sp, #0x10]
    add     sp, sp, #0x20
    ret

/* Np05jWrapGslOpen (replaces 0x08F640: bl gsl_open, preserves x0..x7!) */
.global Np05jWrapGslOpen
Np05jWrapGslOpen:
    sub     sp, sp, #0x70
    stp     x29, x30, [sp, #0x40]
    stp     x19, x20, [sp, #0x50]
    str     x21, [sp, #0x60]
    stp     x0, x1, [sp, #0x00]
    stp     x2, x3, [sp, #0x10]
    stp     x4, x5, [sp, #0x20]
    stp     x6, x7, [sp, #0x30]
    mov     x29, sp

    adrp    x19, DATA_PAGE
    add     x19, x19, #0xf00            /* &g_ActiveGraphs */
    ldar    w8, [x19]
    mov     w20, #0                     /* w20 = wasZero */
    cbnz    w8, .Lopen_call

    mov     w20, #1
    mov     w0, #1
    bl      Np05jSetAllClocks

.Lopen_call:
    ldp     x0, x1, [sp, #0x00]
    ldp     x2, x3, [sp, #0x10]
    ldp     x4, x5, [sp, #0x20]
    ldp     x6, x7, [sp, #0x30]
    bl      GSL_OPEN
    mov     w21, w0

    cbnz    w21, .Lopen_failed

.Lopen_inc:
    ldaxr   w8, [x19]
    add     w8, w8, #1
    stlxr   w9, w8, [x19]
    cbnz    w9, .Lopen_inc
    cmp     w8, #1
    b.ne    .Lopen_ret
    mov     w0, #0x31                   /* '1' -> wake Dual TFA9874 AFTER GSL_OPEN started BCLK! */
    bl      Np05jNotifyAmps
    b       .Lopen_ret

.Lopen_failed:
    cbz     w20, .Lopen_ret
    ldar    w8, [x19]
    cbnz    w8, .Lopen_ret
    mov     w0, #0
    bl      Np05jSetI2sClock

.Lopen_ret:
    mov     w0, w21
    ldr     x21, [sp, #0x60]
    ldp     x19, x20, [sp, #0x50]
    ldp     x29, x30, [sp, #0x40]
    add     sp, sp, #0x70
    ret

/* Np05jWrapGslClose (replaces 0x08F8BC & 0x08F718: bl gsl_close) */
.global Np05jWrapGslClose
Np05jWrapGslClose:
    sub     sp, sp, #0x20
    stp     x29, x30, [sp, #0x00]
    stp     x19, x20, [sp, #0x10]
    mov     x29, sp

    bl      GSL_CLOSE
    mov     w19, w0

    adrp    x20, DATA_PAGE
    add     x20, x20, #0xf00            /* &g_ActiveGraphs */
.Lclose_dec:
    ldaxr   w8, [x20]
    cbz     w8, .Lclose_zero_abort
    sub     w8, w8, #1
    stlxr   w9, w8, [x20]
    cbnz    w9, .Lclose_dec
    cbnz    w8, .Lclose_ret

    mov     w0, #0x30                   /* '0' */
    bl      Np05jNotifyAmps
    mov     w0, #0
    bl      Np05jSetI2sClock
    b       .Lclose_ret

.Lclose_zero_abort:
    clrex

.Lclose_ret:
    mov     w0, w19
    ldp     x19, x20, [sp, #0x10]
    ldp     x29, x30, [sp, #0x00]
    add     sp, sp, #0x20
    ret

/* Np05jWrapGslDeinit (replaces 0x006E20: bl 0x093CA0) */
.global Np05jWrapGslDeinit
Np05jWrapGslDeinit:
    adrp    x8, DATA_PAGE
    add     x8, x8, #0xf00
    stlr    wzr, [x8]                   /* g_ActiveGraphs = 0 */
    str     wzr, [x8, #0x4]             /* g_CoreClocksOn = 0 */
    b       GSL_DEINIT

/* Np05jWrapD0Exit (replaces 0x006E58: bl 0x0A4080) */
.global Np05jWrapD0Exit
Np05jWrapD0Exit:
    sub     sp, sp, #0x10
    stp     x29, x30, [sp, #0x00]
    mov     x29, sp

    adrp    x8, DATA_PAGE
    add     x8, x8, #0xf00
    stlr    wzr, [x8]
    adrp    x8, GSL_CTXT_PAGE
    ldr     w8, [x8, #0x920]            /* g_gsl_ctxt.refcount */
    cbz     w8, .Ld0_skip_prm
    mov     w0, #0
    bl      Np05jSetAllClocks

.Ld0_skip_prm:
    ldp     x29, x30, [sp, #0x00]
    add     sp, sp, #0x10
    b       D0_EXIT_ORIG

.balign 4
.global cave5_data_start
cave5_data_start:
path_lpass_ok:
    .hword 92,83,121,115,116,101,109,82,111,111,116,92,84,101,109,112,92,97,100,99,109,95,108,112,97,115,115,46,111,107,0
.balign 4
path_rgbled:
    .hword 92,68,111,115,68,101,118,105,99,101,115,92,78,112,48,53,106,82,103,98,76,101,100,0
.balign 4
path_audioamp:
    .hword 92,68,111,115,68,101,118,105,99,101,115,92,78,112,48,53,106,65,117,100,105,111,65,109,112,0
.balign 4
/* 9 SM8750 ADSP PRM Payloads (identical for REQUEST 0x0100100F & RELEASE 0x01001010) */
prm_pri_mi2s_req:
    .word 2, 0x0800102C, 20, 0, 1, 0x00000100, 3072000, 1, 0
prm_hw_lpass_req:
    .word 2, 0x08001032, 4, 0, 1
prm_hw_dcodec_req:
    .word 2, 0x08001032, 4, 0, 2
prm_tx_mclk_req:
    .word 2, 0x0800102C, 20, 0, 1, 0x0000030C, 19200000, 1, 0
prm_va_mclk_req:
    .word 2, 0x0800102C, 20, 0, 1, 0x00000307, 19200000, 1, 0
prm_va_2x_req:
    .word 2, 0x0800102C, 20, 0, 1, 0x00000308, 19200000, 1, 0
prm_tx_npl_req:
    .word 2, 0x0800102C, 20, 0, 1, 0x0000030D, 19200000, 1, 0
prm_bt_swr_mclk_req:
    .word 2, 0x0800102C, 20, 0, 1, 0x0000031A, 24576000, 1, 0
prm_bt_swr_2x_req:
    .word 2, 0x0800102C, 20, 0, 1, 0x0000031B, 24576000, 1, 0
"""

LINKER_SCRIPT = """
FILE_OP       = 0x1400069c0;
GSL_HW_RSC    = 0x140063778;
GSL_OPEN      = 0x140066e20;
GSL_CLOSE     = 0x1400677b0;
GSL_DEINIT    = 0x140093ca0;
D0_EXIT_ORIG  = 0x1400a4080;
GSL_CTXT_PAGE = 0x140029000;
DATA_PAGE     = 0x14002d000;
SECTIONS {
    . = 0x140030140;
    .cave5 : { *(.cave5) }
}
"""


def run_checked(cmd: list[str]) -> str:
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        print(f"[FAIL] {' '.join(cmd)}", file=sys.stderr)
        print(res.stdout, file=sys.stderr)
        print(res.stderr, file=sys.stderr)
        sys.exit(res.returncode)
    return res.stdout + res.stderr


def enc_bl(src_rva: int, dst_rva: int) -> int:
    diff = dst_rva - src_rva
    assert diff % 4 == 0
    return 0x94000000 | ((diff >> 2) & 0x03FFFFFF)


def main() -> None:
    print("=== Building qcadcm8480 v5133.748.0.16 (9x PRM Clocks incl. BT SWR 0x31A/0x31B @ 24.576MHz) ===")
    sys_p = ADCM_DIR / "qcadcm8480.sys"
    inf_p = ADCM_DIR / "qcadcm8480.inf"
    cat_p = ADCM_DIR / "qcadcm8480.cat"
    ca_crt = CERT_DIR / "np05j_testsign.crt"
    leaf_crt = CERT_DIR / "np05j_leaf.crt"
    leaf_key = CERT_DIR / "np05j_leaf.key"
    chain_pem = CERT_DIR / "np05j_leaf_chain.pem"

    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    bak_sys = BACKUP_DIR / "qcadcm8480.sys.v5133_0_15"
    bak_inf = BACKUP_DIR / "qcadcm8480.inf.v5133_0_15"
    if not bak_sys.exists():
        shutil.copy2(sys_p, bak_sys)
    if not bak_inf.exists():
        shutil.copy2(inf_p, bak_inf)

    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        asm_p = tdp / "cave5.s"
        obj_p = tdp / "cave5.o"
        lds_p = tdp / "cave5.ld"
        elf_p = tdp / "cave5.elf"
        bin_p = tdp / "cave5.bin"

        asm_p.write_text(CAVE5_ASM, encoding="utf-8")
        lds_p.write_text(LINKER_SCRIPT, encoding="utf-8")
        run_checked(["aarch64-linux-gnu-as", "-o", str(obj_p), str(asm_p)])
        run_checked(["ld.lld", "-T", str(lds_p), "-o", str(elf_p), str(obj_p)])
        run_checked(["llvm-objcopy", "-O", "binary", "--only-section=.cave5", str(elf_p), str(bin_p)])

        cave5_bytes = bin_p.read_bytes()
        assert len(cave5_bytes) <= CAVE5_MAX, f"Cave5 overflow: {len(cave5_bytes)} > {CAVE5_MAX}"

        nm_out = run_checked(["llvm-nm", str(elf_p)])
        syms = {}
        for line in nm_out.splitlines():
            parts = line.split()
            if len(parts) >= 3:
                syms[parts[2]] = int(parts[0], 16)
        code_len = syms["cave5_data_start"] - CAVE5_VA
        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        insns = list(md.disasm(cave5_bytes[:code_len], CAVE5_VA))
        assert len(insns) * 4 == code_len, f"Invalid ARM64 instruction in Cave5 ({len(insns)*4} != {code_len})"
        print(f"  [CAPSTONE OK] Cave5: total={len(cave5_bytes)} B (code={code_len} B, data={len(cave5_bytes)-code_len} B) / {CAVE5_MAX} B max")

        stripped = tdp / "qcadcm8480.stripped.sys"
        patched = tdp / "qcadcm8480.patched.sys"
        signed = tdp / "qcadcm8480.signed.sys"
        run_checked(["osslsigncode", "remove-signature", "-in", str(bak_sys), "-out", str(stripped)])

        buf = bytearray(stripped.read_bytes())
        pe = pefile.PE(data=bytes(buf), fast_load=False)
        base = pe.OPTIONAL_HEADER.ImageBase

        def r2f(rva: int) -> int:
            off = pe.get_offset_from_rva(rva)
            assert off is not None
            return off

        assert struct.unpack_from("<I", buf, r2f(0x006AC0))[0] == 0xD65F03C0, "0x006AC0 must be ret!"
        assert struct.unpack_from("<I", buf, r2f(0x006B24))[0] == 0xD503201F, "0x006B24 must be nop!"

        o_acc = r2f(0x006A2C)
        assert struct.unpack_from("<I", buf, o_acc)[0] in (0x52800081, 0x528000C1)
        struct.pack_into("<I", buf, o_acc, 0x528000C1)

        o_c5 = r2f(0x030140)
        buf[o_c5:o_c5 + CAVE5_MAX] = b"\x00" * CAVE5_MAX
        buf[o_c5:o_c5 + len(cave5_bytes)] = cave5_bytes

        hooks = [
            (0x0CF77C, syms["Np05jBootEnableClocks"] - base, "mark_ok -> Np05jBootEnableClocks"),
            (0x08F640, syms["Np05jWrapGslOpen"] - base,      "GraphOpen -> Np05jWrapGslOpen"),
            (0x08F718, syms["Np05jWrapGslClose"] - base,     "GraphOpenRollback -> Np05jWrapGslClose"),
            (0x08F8BC, syms["Np05jWrapGslClose"] - base,     "GraphClose -> Np05jWrapGslClose"),
            (0x006E20, syms["Np05jWrapGslDeinit"] - base,    "AdcmD0Exit(pre-gsl_deinit) -> Np05jWrapGslDeinit"),
            (0x006E58, syms["Np05jWrapD0Exit"] - base,       "AdcmDeviceD0Exit -> Np05jWrapD0Exit"),
        ]
        for src_rva, dst_rva, desc in hooks:
            o = r2f(src_rva)
            struct.pack_into("<I", buf, o, enc_bl(src_rva, dst_rva))
            print(f"  [HOOK] {src_rva:#08x} -> {dst_rva:#08x} ({desc})")

        dsec = [s for s in pe.sections if s.Name.rstrip(b"\x00") == b".data"][0]
        if dsec.Misc_VirtualSize < 0x00AF20:
            struct.pack_into("<I", buf, dsec.get_file_offset() + 8, 0x00AF20)
        pe.close()

        pe2 = pefile.PE(data=bytes(buf), fast_load=False)
        pe2.OPTIONAL_HEADER.CheckSum = pe2.generate_checksum()
        pe2.write(str(patched))
        pe2.close()

        run_checked([
            "osslsigncode", "sign",
            "-certs", str(chain_pem), "-key", str(leaf_key),
            "-h", "sha256", "-st", "1704067200",
            "-n", "NP05J SM8750 EL1 qcadcm8480.sys v5133.748.0.16 (9x PRM Clocks incl. BT SWR 0x31A/0x31B)",
            "-in", str(patched), "-out", str(signed),
        ])
        v = run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-in", str(signed)])
        assert "Jan  1 00:00:00 2024 GMT" in v
        shutil.copy2(signed, sys_p)

    # Bump INF DriverVer -> 12/17/2026,5133.748.0.16
    raw = bak_inf.read_bytes()
    enc = "utf-16le" if (raw.startswith(b"\xff\xfe") or b"\x00" in raw[:64]) else "utf-8"
    bom = b"\xff\xfe" if raw.startswith(b"\xff\xfe") else (b"\xef\xbb\xbf" if raw.startswith(b"\xef\xbb\xbf") else b"")
    txt = raw[len(bom):].decode(enc)
    txt, n = re.subn(r"(?im)^DriverVer\s*=.*$", "DriverVer = 12/17/2026,5133.748.0.16", txt, count=1)
    assert n == 1
    assert re.search(r'"IdleInWorkingState"\s*,[^,\r\n]*,\s*0\b', txt)
    inf_p.write_bytes(bom + txt.encode(enc))

    if cat_p.exists():
        cat_p.unlink()
    entries = []
    for p in sorted(ADCM_DIR.rglob("*")):
        if p.is_file() and p.suffix.lower() != ".cat":
            entries.append((str(p.relative_to(ADCM_DIR)).replace("/", "\\"), str(p), False))
    adcm_hwids = [
        "adss\\ven_qcom&dev_0f22&subsys_nubi8750",
        "adss\\qcom0f22",
        "adsp\\ven_qcom&dev_0f22&subsys_nubi8750",
        "adsp\\qcom0f22",
    ]
    build_signed_cat_v2(entries, adcm_hwids, str(cat_p), str(leaf_crt), str(leaf_key), str(ca_crt))
    run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-catalog", str(cat_p), "-in", str(sys_p)])
    assert flat_sha256(str(inf_p)) in cat_p.read_bytes()

    if DESKTOP_ADCM.is_dir():
        for fn in ("qcadcm8480.sys", "qcadcm8480.inf", "qcadcm8480.cat"):
            shutil.copy2(ADCM_DIR / fn, DESKTOP_ADCM / fn)

    sha = hashlib.sha256(sys_p.read_bytes()).hexdigest().upper()
    print(f"=== [PASS] qcadcm8480 v5133.748.0.16 ({sys_p.stat().st_size:,} B, SHA256={sha}) ===")


if __name__ == "__main__":
    main()
