#!/usr/bin/env python3
r"""
build_audio_prm_release_v12.py — Upgrade qcadcm8480.sys -> v5133.748.0.14
with Split ADSP PRM Clock Management (S0-persistent LPASS/DCODEC/VA+TX MCLK vs stream-gated PRI_MI2S_IBIT) &
Post-BCLK Dual TFA9874 SmartPA Coordination (Np05jAudioAmp v2.4.0.0):

  - Cave 1 (0x006A2C): DesiredAccess FILE_APPEND_DATA (0x4) -> FILE_WRITE_DATA | FILE_APPEND_DATA (0x6)
    so existing Np05jFileOp (0x0069C0) cleanly writes 1-byte gate ('1'/'0') to \DosDevices\Np05jRgbLed & Np05jAudioAmp.
  - .data BSS (0x02DF00..0x02DF1F, Misc_VirtualSize -> 0x00AF20):
      g_ActiveGraphs   @ 0x14002DF00 (serialized by ADGM mutex DAT_140029880)
      g_CoreClocksOn   @ 0x14002DF04 (6x S0-persistent Core/Codec/Mic clocks: LPASS, DCODEC, TX/VA MCLKs)
      g_LpassOkWritten @ 0x14002DF08 (writes adcm_lpass.ok once at boot for WCD9395 Mic init)
      g_I2sClockOn     @ 0x14002DF0C (stream-gated PRI_MI2S_IBIT @ 3.072 MHz)
  - Cave 5 (PAGEAR 0x030140..0x030790, 1616 B): assembled cleanly via aarch64-linux-gnu-as + ld.lld:
      * Np05jBootEnableClocks (hooked from mark_ok @ 0x0CF77C): votes all 7x PRM ON (core/mic + I2S) + writes adcm_lpass.ok once
      * Np05jWrapGslOpen      (hooked @ 0x08F640, GraphOpen): on 0->1, ensures all 7x PRM ON -> GSL_OPEN FIRST ->
                              on success ++g_ActiveGraphs & wakes TFA9874 ('1') ONLY on 0->1 after BCLK is active;
                              on GSL_OPEN failure when wasZero==1, releases ONLY PRI_MI2S_IBIT (preserving LPASS/WCD9395 in S0)
      * Np05jWrapGslClose     (hooked @ 0x08F8BC & 0x08F718, GraphClose): gsl_close -> -- -> on 1->0, PWDN TFA9874 ('0') ->
                              releases ONLY PRI_MI2S_IBIT (preserving LPASS/DCODEC/VA+TX MCLK so WCD9395 mics never collapse!)
      * Np05jWrapGslDeinit    (hooked @ 0x006E20) & Np05jWrapD0Exit (0x006E58): resets count=0 -> PWDN ('0') ->
                              checks g_gsl_ctxt.refcount UAF guard -> releases ALL 7x PRM (0x01001010) on sleep/shutdown!
  - Preserves silent log traps (0x006AC0=ret, 0x006B24=nop) -> ZERO synchronous adcm.log disk flushes!
  - Sets HKR,"WDF","IdleInWorkingState",0x00010001,0 in qcadcm8480.inf [ADCMReg] & bumps DriverVer -> 5133.748.0.14.
"""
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

/* Np05jSetCoreClocks(w0 = enable) -> 6x S0-persistent Core/Codec/Mic clocks (excludes PRI_MI2S_IBIT) */
.global Np05jSetCoreClocks
Np05jSetCoreClocks:
    sub     sp, sp, #0x40
    stp     x29, x30, [sp, #0x10]
    stp     x19, x20, [sp, #0x20]
    stp     x21, x22, [sp, #0x30]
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

    cbz     w19, .Lcore_clear_flag
    cbnz    w22, .Lcore_done
    str     w19, [x21, #0xf04]          /* g_CoreClocksOn = 1 */

    /* Write \SystemRoot\Temp\adcm_lpass.ok ONCE when L/D/T PRM votes succeed */
    ldr     w8, [x21, #0xf08]           /* g_LpassOkWritten */
    cbnz    w8, .Lcore_done
    mov     w8, #1
    str     w8, [x21, #0xf08]
    movz    w8, #0x0a31                 /* "1\n" */
    str     w8, [sp, #0x00]
    adr     x0, path_lpass_ok
    mov     w1, #60
    mov     w2, #3                      /* FILE_OPEN_IF */
    add     x3, sp, #0x00
    mov     w4, #2
    bl      FILE_OP
    b       .Lcore_done

.Lcore_clear_flag:
    str     wzr, [x21, #0xf04]          /* g_CoreClocksOn = 0 */

.Lcore_done:
    ldp     x21, x22, [sp, #0x30]
    ldp     x19, x20, [sp, #0x20]
    ldp     x29, x30, [sp, #0x10]
    add     sp, sp, #0x40
    ret

/* Np05jSetAllClocks(w0 = enable) -> enable: core/mic then I2S; disable: I2S then core/mic */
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
    mov     w1, #46                     /* L"\\DosDevices\\Np05jRgbLed" = 23 chars * 2 */
    mov     w2, #1                      /* FILE_OPEN */
    add     x3, sp, #0x00
    mov     w4, #1
    bl      FILE_OP

    adr     x0, path_audioamp
    mov     w1, #50                     /* L"\\DosDevices\\Np05jAudioAmp" = 25 chars * 2 */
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

    /* 0 -> 1: ensure Core/Mic + PRI_MI2S_IBIT PRM ON, call GSL_OPEN FIRST, then wake TFA9874 */
    mov     w20, #1
    mov     w0, #1
    bl      Np05jSetAllClocks

.Lopen_call:
    ldp     x0, x1, [sp, #0x00]
    ldp     x2, x3, [sp, #0x10]
    ldp     x4, x5, [sp, #0x20]
    ldp     x6, x7, [sp, #0x30]
    bl      GSL_OPEN
    mov     w21, w0                     /* preserve GSL_OPEN return status */

    cbnz    w21, .Lopen_failed

    /* Atomic increment g_ActiveGraphs via ldaxr/stlxr */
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
    /* If 0->1 failed before any active stream, release ONLY PRI_MI2S_IBIT (keep S0 core/mic clocks ON!) */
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
    mov     w19, w0                     /* preserve gsl_close return status */

    adrp    x20, DATA_PAGE
    add     x20, x20, #0xf00            /* &g_ActiveGraphs */
.Lclose_dec:
    ldaxr   w8, [x20]
    cbz     w8, .Lclose_zero_abort
    sub     w8, w8, #1
    stlxr   w9, w8, [x20]
    cbnz    w9, .Lclose_dec
    cbnz    w8, .Lclose_ret             /* other streams still active -> keep PRI_MI2S_IBIT ON */

    /* 1 -> 0 (SILENCE): PWDN Dual TFA9874 BEFORE stopping PRI_MI2S_IBIT, keep S0 Core/Mic clocks ON! */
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

/* Np05jWrapGslDeinit (replaces 0x006E20: bl 0x093CA0) — ONLY runs on D3Final/S5/ADSP SSR!
 * v0.15 FIX (BSOD 0x9F + 0xC000038E SSR hang): NEVER call synchronous ZwWriteFile(Np05jAudioAmp)
 * or 7x blocking GSL_HW_RSC over GLINK during S5/SSR teardown; Np05jAudioAmp handles its own D0Exit. */
.global Np05jWrapGslDeinit
Np05jWrapGslDeinit:
    adrp    x8, DATA_PAGE
    add     x8, x8, #0xf00
    stlr    wzr, [x8]                   /* g_ActiveGraphs = 0 (release store) */
    str     wzr, [x8, #0x4]             /* g_CoreClocksOn = 0 */
    b       GSL_DEINIT

/* Np05jWrapD0Exit (replaces 0x006E58: bl 0x0A4080) — S0ix sleep releases 7x PRM; S5/SSR skips (refcount==0).
 * v0.15 FIX: NEVER call Np05jNotifyAmps('0') inside EvtDeviceD0Exit (eliminates cross-stack WDF 0x9F deadlock). */
.global Np05jWrapD0Exit
Np05jWrapD0Exit:
    sub     sp, sp, #0x10
    stp     x29, x30, [sp, #0x00]
    mov     x29, sp

    adrp    x8, DATA_PAGE
    add     x8, x8, #0xf00
    stlr    wzr, [x8]                   /* g_ActiveGraphs = 0 (release store) */
    adrp    x8, GSL_CTXT_PAGE
    ldr     w8, [x8, #0x920]            /* g_gsl_ctxt.refcount: 0 if gsl_deinit already tore down GSL (S5/SSR)! */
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
/* 7 SM8750 ADSP PRM Payloads (identical for REQUEST 0x0100100F & RELEASE 0x01001010) */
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
    print("=== Building qcadcm8480 v5133.748.0.15 (S5/SSR Zero-Deadlock D0Exit + S0-Persistent Core/Mic PRM + WDF Idle=0) ===")
    sys_p = ADCM_DIR / "qcadcm8480.sys"
    inf_p = ADCM_DIR / "qcadcm8480.inf"
    cat_p = ADCM_DIR / "qcadcm8480.cat"
    ca_crt = CERT_DIR / "np05j_testsign.crt"
    leaf_crt = CERT_DIR / "np05j_leaf.crt"
    leaf_key = CERT_DIR / "np05j_leaf.key"
    chain_pem = CERT_DIR / "np05j_leaf_chain.pem"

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

        # Extract exact symbol VAs from ELF
        nm_out = run_checked(["llvm-nm", str(elf_p)])
        syms = {}
        for line in nm_out.splitlines():
            parts = line.split()
            if len(parts) >= 3:
                syms[parts[2]] = int(parts[0], 16)
        for req in (
            "Np05jSetI2sClock",
            "Np05jSetCoreClocks",
            "Np05jSetAllClocks",
            "Np05jBootEnableClocks",
            "Np05jWrapGslOpen",
            "Np05jWrapGslClose",
            "Np05jWrapGslDeinit",
            "Np05jWrapD0Exit",
            "cave5_data_start",
        ):
            assert req in syms, f"Missing symbol {req}"

        code_len = syms["cave5_data_start"] - CAVE5_VA
        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        insns = list(md.disasm(cave5_bytes[:code_len], CAVE5_VA))
        assert len(insns) * 4 == code_len, f"Invalid ARM64 instruction in Cave5 ({len(insns)*4} != {code_len})"
        print(f"  [CAPSTONE OK] Cave5 assembled: total={len(cave5_bytes)} B (code={code_len} B, data={len(cave5_bytes)-code_len} B) / {CAVE5_MAX} B max | end={0x030140 + len(cave5_bytes):#08x}")

        # Strip signature from current staged binary cleanly
        stripped = tdp / "qcadcm8480.stripped.sys"
        patched = tdp / "qcadcm8480.patched.sys"
        signed = tdp / "qcadcm8480.signed.sys"
        run_checked(["osslsigncode", "remove-signature", "-in", str(sys_p), "-out", str(stripped)])

        buf = bytearray(stripped.read_bytes())
        pe = pefile.PE(data=bytes(buf), fast_load=False)
        base = pe.OPTIONAL_HEADER.ImageBase

        def r2f(rva: int) -> int:
            off = pe.get_offset_from_rva(rva)
            assert off is not None
            return off

        # Verify silent log traps are intact
        assert struct.unpack_from("<I", buf, r2f(0x006AC0))[0] == 0xD65F03C0, "0x006AC0 must be ret!"
        assert struct.unpack_from("<I", buf, r2f(0x006B24))[0] == 0xD503201F, "0x006B24 must be nop!"

        # 1) Cave 1 (0x006A2C): FILE_APPEND_DATA (0x4) -> FILE_WRITE_DATA | FILE_APPEND_DATA (0x6)
        o_acc = r2f(0x006A2C)
        cur_acc = struct.unpack_from("<I", buf, o_acc)[0]
        assert cur_acc in (0x52800081, 0x528000C1), f"Unexpected 0x006A2C: {cur_acc:#x}"
        struct.pack_into("<I", buf, o_acc, 0x528000C1)  # mov w1, #6

        # 2) Write new Cave 5 (zero-fill entire 1616B slot first)
        o_c5 = r2f(0x030140)
        buf[o_c5:o_c5 + CAVE5_MAX] = b"\x00" * CAVE5_MAX
        buf[o_c5:o_c5 + len(cave5_bytes)] = cave5_bytes

        # 3) Wire the 6 call-site hooks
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
            new_w = enc_bl(src_rva, dst_rva)
            struct.pack_into("<I", buf, o, new_w)
            print(f"  [HOOK] {src_rva:#08x} -> {dst_rva:#08x} ({desc})")

        # 4) Bump .data Misc_VirtualSize to 0x00AF20 (covers 0x02DF00..0x02DF1F inside existing page!)
        dsec = [s for s in pe.sections if s.Name.rstrip(b"\x00") == b".data"][0]
        if dsec.Misc_VirtualSize < 0x00AF20:
            vsz_off = dsec.get_file_offset() + 8
            struct.pack_into("<I", buf, vsz_off, 0x00AF20)
            print(f"  [.data] Misc_VirtualSize: {dsec.Misc_VirtualSize:#x} -> 0xaf20")
        pe.close()

        # Recompute PE CheckSum
        pe2 = pefile.PE(data=bytes(buf), fast_load=False)
        pe2.OPTIONAL_HEADER.CheckSum = pe2.generate_checksum()
        pe2.write(str(patched))
        pe2.close()

        run_checked([
            "osslsigncode", "sign",
            "-certs", str(chain_pem), "-key", str(leaf_key),
            "-h", "sha256", "-st", "1704067200",
            "-n", "NP05J SM8750 EL1 qcadcm8480.sys v5133.748.0.15 (S5/SSR Zero-Deadlock D0Exit + Post-BCLK Amp Wake)",
            "-in", str(patched), "-out", str(signed),
        ])
        v = run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-in", str(signed)])
        assert "Jan  1 00:00:00 2024 GMT" in v

        # Verify disassembly of final signed binary!
        dis = run_checked(["llvm-objdump", "-d", "--start-address=0x140030140", f"--stop-address={CAVE5_VA + code_len:#x}", str(signed)])
        assert "#0x100f" in dis and "#0x1010" in dis, "Missing PRM REQUEST/RELEASE opcodes in Cave5!"
        assert "ldaxr" in dis and "stlxr" in dis, "Missing atomic ldaxr/stlxr in Cave5!"
        shutil.copy2(signed, sys_p)

    # Bump qcadcm8480.inf DriverVer -> 12/17/2026,5133.748.0.15 + enforce IdleInWorkingState=0 in [ADCMReg]
    raw = inf_p.read_bytes()
    enc = "utf-16le" if (raw.startswith(b"\xff\xfe") or b"\x00" in raw[:64]) else "utf-8"
    bom = b"\xff\xfe" if raw.startswith(b"\xff\xfe") else (b"\xef\xbb\xbf" if raw.startswith(b"\xef\xbb\xbf") else b"")
    txt = raw[len(bom):].decode(enc)
    txt, n = re.subn(r"(?im)^DriverVer\s*=.*$", "DriverVer = 12/17/2026,5133.748.0.15", txt, count=1)
    assert n == 1
    if not re.search(r'"IdleInWorkingState"\s*,[^,\r\n]*,\s*0\b', txt):
        txt, n2 = re.subn(
            r"(?im)^(\[ADCMReg\]\s*\r?\n)",
            r'\1HKR,"WDF","IdleInWorkingState",0x00010001,0\r\n',
            txt,
            count=1,
        )
        assert n2 == 1, "Failed to insert IdleInWorkingState=0 into [ADCMReg]!"
    inf_p.write_bytes(bom + txt.encode(enc))

    # Rebuild Cat v2 covering all files in ADCM_DIR (pe_trust=False)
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

    sha = hashlib.sha256(sys_p.read_bytes()).hexdigest()
    print(f"  [PASS] qcadcm8480 v5133.748.0.15 ({sys_p.stat().st_size:,} B, SHA256={sha[:16]}...) + S5/SSR Zero-Deadlock + Cat v2 PASS")


if __name__ == "__main__":
    main()
