#!/usr/bin/env python3
"""
build_kep_v5_shellcode.py — ARM64 Assembler, Validator, and ShellCode.h Generator for NP05J SM8750 KEP v5.

KEP v5 preserves 100% of KEP v4 (720 B) behavior and adds the Gunyah EL2 `vgic_list_irq`
(`deliver.c:1976`) root-cause fix inside `ntoskrnl.exe!HalpGic3SetLineState`:
  1. Full LoadOrderListHead walk across ntoskrnl.exe + boot drivers, preserving x0/x1/x18..x30/sp.
  2. ZERO `dc cvau`, ZERO `ic ialluis`, ZERO `SMC`/`HVC`; ends with `dsb ish; ic iallu; dsb ish; isb`.
  3. Patches `mrs xRt, actlr_el1` and `mrs xRt, amcntenset0_el0` -> `movz xRt, #0`, and
     `msr actlr_el1, x8|x9` ONLY (`0xD5181028..29` -> `nop`) so ntoskrnl's literal opcode table
     entry `0xD5181020` stays 100% untouched.
  4. Dynamic PE section parser finds >= 0x120 B (288 B) of 100%-zeroed page-tail slack in a
     non-paged, non-discardable RX section of ntoskrnl.exe (ZERO live kernel code overwritten).
  5. Installs the 164 B hardened Oryon 6+2 IRM=1 SGI trampoline at `slack + 0x00..0xA4` and
     patches all in-range `msr icc_sgi1r_el1, x8|x10` sites in ntoskrnl.exe BEFORE copying.
  6. Dynamically locates `HalpGic3SetLineState` via its unique 5-instruction GICD register-offset
     anchor (`mov w13,#0x180; mov w10,#0x100; mov w9,#0x400; mov w8,#0x6000; dsb sy`), scans
     forward <= 0x100 B for `add w8, w8, w11, lsl #3` (`0x0B0B0D08`) + `str x13, [x12, w8, uxtw]`
     (`0xF828498D`), and (fail-closed) installs `kep_gicd_irouter_premask_trampoline` (100 B, 25 insns)
     at `slack + 0xB0..0x114` + ASCII marker `"P05JKEP5"` at `slack + 0x118..0x120`, patching
     `0xF828498D` -> `bl (slack + 0xB0)`.

Usage:
  python3 tools/build_kep_v5_shellcode.py --verify
  python3 tools/build_kep_v5_shellcode.py --write-header
"""
from __future__ import annotations

import argparse
import hashlib
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone

ROOT = Path("/home/antigravity/np05j-woa")
SHELLCODE_H = ROOT / "Mu-Silicium/Silicon/Qualcomm/QcomPkg/Library/ErrataPatchesLib/ShellCode.h"

# Proven KEP v4 164-byte (41-insn) Oryon 6+2 IRM=1 SGI trampoline for bit-exact parity check
EXPECTED_V4_ORYON_TRAMPOLINE = bytes([
    0xE9, 0x2B, 0xBD, 0xA9, 0xEA, 0x03, 0x08, 0xAA, 0x02, 0x00, 0x00, 0x14,
    0xE9, 0x2B, 0xBD, 0xA9, 0x4A, 0x04, 0x40, 0xB6, 0xEB, 0x33, 0x01, 0xA9,
    0x0C, 0x42, 0x3B, 0xD5, 0xEC, 0x13, 0x00, 0xF9, 0x4A, 0x0D, 0x68, 0x92,
    0x4A, 0x01, 0x40, 0xB2, 0xA9, 0x00, 0x38, 0xD5, 0x29, 0x5D, 0x48, 0xD3,
    0x0B, 0x00, 0x80, 0xD2, 0x7F, 0x01, 0x09, 0xEB, 0x80, 0x00, 0x00, 0x54,
    0x4C, 0x41, 0x0B, 0xAA, 0xAC, 0xCB, 0x18, 0xD5, 0x9F, 0x3F, 0x03, 0xD5,
    0x6B, 0x05, 0x00, 0x91, 0x7F, 0x19, 0x00, 0xF1, 0x23, 0xFF, 0xFF, 0x54,
    0x4A, 0x01, 0x60, 0xB2, 0x0B, 0x20, 0x80, 0xD2, 0x7F, 0x01, 0x09, 0xEB,
    0x60, 0x00, 0x00, 0x54, 0xAA, 0xCB, 0x18, 0xD5, 0x9F, 0x3F, 0x03, 0xD5,
    0x6B, 0x05, 0x00, 0x91, 0x7F, 0x01, 0x09, 0xEB, 0x80, 0x00, 0x00, 0x54,
    0x4C, 0x01, 0x70, 0xB2, 0xAC, 0xCB, 0x18, 0xD5, 0x9F, 0x3F, 0x03, 0xD5,
    0xEC, 0x13, 0x40, 0xF9, 0x0C, 0x42, 0x1B, 0xD5, 0xEB, 0x33, 0x41, 0xA9,
    0xE9, 0x2B, 0xC3, 0xA8, 0xC0, 0x03, 0x5F, 0xD6, 0xAA, 0xCB, 0x18, 0xD5,
    0xE9, 0x2B, 0xC3, 0xA8, 0xC0, 0x03, 0x5F, 0xD6,
])
assert len(EXPECTED_V4_ORYON_TRAMPOLINE) == 164

KEP_V5_ASM = r"""
    .arch armv8.2-a
    .text
    .balign 4
    .global kep_v5_start
    .global oryon_tramp_start
    .global oryon_tramp_end
    .global gic_tramp_start
    .global gic_tramp_end
    .global kep_v5_end

// ============================================================================
// KEP v5 TransferToKernelShellCode (SM8750 / Pakala Gunyah EL1)
// Entry contract (from winload.efi):
//   x0  = PLOADER_PARAMETER_BLOCK
//   x1  = kernel arg (preserved)
//   x18..x30, sp = preserved
//   Scratch regs clobbered: x2..x17 only
// ============================================================================
kep_v5_start:
    // ------------------------------------------------------------------------
    // Pass 1: Walk LoaderBlock->LoadOrderListHead (offset +0x10)
    //   - Patch mrs xRt, actlr_el1       (0xD5381020 & ~0x1F) -> movz xRt, #0
    //   - Patch mrs xRt, amcntenset0_el0 (0xD53BD2A0 & ~0x1F) -> movz xRt, #0
    //   - Patch msr actlr_el1, x8|x9     (0xD5181028..29)     -> nop
    //     (leaves ntoskrnl literal opcode table 0xD5181020 100% intact)
    //   - Locate first module containing msr icc_sgi1r_el1, x8|x10 (ntoskrnl)
    // ------------------------------------------------------------------------
    add     x7, x0, #0x10
    ldr     x6, [x7]
    cmp     x6, x7
    b.eq    .Lend_nop

    movz    w8,  #0x1020
    movk    w8,  #0xD538, lsl #16       // mrs x0, actlr_el1
    movz    w9,  #0xD2A0
    movk    w9,  #0xD53B, lsl #16       // mrs x0, amcntenset0_el0
    sub     w13, w9, #0x40              // 0xD53BD260 = mrs x0, amuserenr_el0
    sub     w17, w13, #0x200, lsl #12   // 0xD51BD260 = msr amuserenr_el0, x0
    movz    w10, #0x1028
    movk    w10, #0xD518, lsl #16       // msr actlr_el1, x8
    movz    w11, #0xCBAA
    movk    w11, #0xD518, lsl #16       // msr icc_sgi1r_el1, x10
    sub     w14, w11, #2                // 0xD518CBA8 = msr icc_sgi1r_el1, x8
    movz    w15, #0xD280, lsl #16       // movz x0, #0
    movz    w16, #0x201F
    movk    w16, #0xD503, lsl #16       // nop
    mov     x12, #0                     // ntoskrnl LDR_DATA_TABLE_ENTRY*

.Lmod_loop:
    ldr     x2, [x6, #0x30]             // DllBase
    ldr     w3, [x6, #0x40]             // SizeOfImage (zero-extended into x3)
    cbz     x2, .Lmod_next
    cmp     w3, #8
    b.lo    .Lmod_next
    add     x4, x2, x3

.Lscan_mod:
    ldr     w3, [x2]
    and     w5, w3, #0xFFFFFFE0
    cmp     w5, w8
    b.eq    .Lpatch_mrs_zero
    cmp     w5, w9
    b.eq    .Lpatch_mrs_zero
    cmp     w5, w13                     // mrs xRt, amuserenr_el0 -> movz xRt, #0
    b.eq    .Lpatch_mrs_zero
    cmp     w5, w17                     // msr amuserenr_el0, xRt -> nop
    b.eq    .Lpatch_nop
    sub     w5, w3, w10
    cmp     w5, #1
    b.ls    .Lpatch_nop
    cbnz    x12, .Lscan_next
    cmp     w3, w11
    b.eq    .Lrec_nt
    cmp     w3, w14
    b.ne    .Lscan_next
.Lrec_nt:
    mov     x12, x6
    b       .Lscan_next

.Lpatch_mrs_zero:
    and     w5, w3, #0x1F
    orr     w5, w15, w5
    str     w5, [x2]
    b       .Lscan_next

.Lpatch_nop:
    str     w16, [x2]

.Lscan_next:
    add     x2, x2, #4
    cmp     x2, x4
    b.lo    .Lscan_mod

.Lmod_next:
    ldr     x6, [x6]
    cmp     x6, x7
    b.ne    .Lmod_loop

    cbz     x12, .Lflush_exit

    // ------------------------------------------------------------------------
    // Pass 2: Dynamic PE section parser on ntoskrnl.exe
    //   Find >= 0x120 B (288 B) of 100%-zeroed 16B-aligned page-tail slack
    //   in a non-paged, non-discardable RX section (ZERO live code overwritten)
    // ------------------------------------------------------------------------
    ldr     x13, [x12, #0x30]           // nt_base
    ldr     w17, [x12, #0x40]           // nt_size (zero-extended into x17)
    ldrh    w3,  [x13]
    movz    w4,  #0x5A4D                // 'MZ'
    cmp     w3,  w4
    b.ne    .Lflush_exit

    ldr     w4,  [x13, #0x3C]           // e_lfanew
    add     w5,  w4, #0x40
    cmp     w5,  w17
    b.hi    .Lflush_exit

    add     x15, x13, x4                // NtHeaders
    ldr     w3,  [x15]
    movz    w4,  #0x4550                // 'PE\0\0'
    cmp     w3,  w4
    b.ne    .Lflush_exit

    ldrh    w5,  [x15, #6]              // NumberOfSections
    cbz     w5,  .Lflush_exit
    ldrh    w3,  [x15, #0x14]           // SizeOfOptionalHeader
    add     x15, x15, #0x18
    add     x15, x15, x3                // SectionHeader[0]
    mov     x6,  #0                     // slack_va = NULL

.Lsec_loop:
    ldr     w3,  [x15, #0x24]           // Characteristics
    tbz     w3,  #29, .Lsec_next        // require IMAGE_SCN_MEM_EXECUTE
    tbz     w3,  #27, .Lsec_next        // require IMAGE_SCN_MEM_NOT_PAGED
    tbnz    w3,  #25, .Lsec_next        // reject  IMAGE_SCN_MEM_DISCARDABLE
    ldr     w3,  [x15, #8]              // Misc.VirtualSize
    cbz     w3,  .Lsec_next
    ldr     w4,  [x15, #0xC]            // VirtualAddress
    add     w3,  w4, w3                 // sec_end = VA + VirtualSize
    add     w4,  w3, #0xF
    and     w4,  w4, #0xFFFFFFF0        // slack_start = align16(sec_end)
    add     w3,  w3, #0xFFF
    and     w3,  w3, #0xFFFFF000        // page_end = align4k(sec_end)
    cmp     w3,  w17
    b.hi    .Lsec_next
    cmp     w3,  w4
    b.ls    .Lsec_next
    sub     w2,  w3, w4                 // available tail bytes
    cmp     w2,  #0x120                 // require >= 288 B (0x120 B)
    b.lo    .Lsec_next

    add     x2,  x13, x4
    add     x9,  x2, #0x120
.Lzero_chk:
    ldr     w10, [x2], #4
    cbnz    w10, .Lsec_next
    cmp     x2,  x9
    b.lo    .Lzero_chk

    add     x6,  x13, x4                // x6 = VA of 0x120 B zeroed slack!
    b       .Lslack_found

.Lsec_next:
    add     x15, x15, #0x28
    subs    w5,  w5, #1
    b.ne    .Lsec_loop

    cbz     x6,  .Lflush_exit

    // ------------------------------------------------------------------------
    // Pass 3: Patch ALL in-range msr icc_sgi1r_el1, x8/x10 in ntoskrnl.exe
    //         BEFORE copying the 164 B Oryon 6+2 IRM=1 trampoline to slack+0x00
    // ------------------------------------------------------------------------
.Lslack_found:
    mov     x2,  x13
    add     x4,  x13, x17
    movz    w7,  #0x9400, lsl #16       // BL opcode base (kept in w7 for Pass 4!)
    add     x8,  x6, #0xC               // x10 entry = slack + 0x0C

.Lsgi_loop:
    ldr     w3,  [x2]
    cmp     w3,  w11                    // msr icc_sgi1r_el1, x10?
    b.eq    .Lsgi_x10
    cmp     w3,  w14                    // msr icc_sgi1r_el1, x8?
    b.ne    .Lsgi_next
    sub     x5,  x6, x2
    b       .Lsgi_chk
.Lsgi_x10:
    sub     x5,  x8, x2
.Lsgi_chk:
    asr     x9,  x5, #27                // verify +/-128 MiB signed BL reach
    cbz     x9,  .Lsgi_patch
    cmn     x9,  #1
    b.ne    .Lsgi_next
.Lsgi_patch:
    ubfx    x5,  x5, #2, #26
    orr     w5,  w5, w7
    str     w5,  [x2]
.Lsgi_next:
    add     x2,  x2, #4
    cmp     x2,  x4
    b.lo    .Lsgi_loop

    // Copy 164 B Oryon 6+2 IRM=1 trampoline -> slack + 0x00..0xA4
    mov     x2,  x6
    adr     x3,  .Loryon_tramp_start
    adr     x4,  .Loryon_tramp_end
.Loryon_copy:
    ldr     w5,  [x3], #4
    str     w5,  [x2], #4
    cmp     x3,  x4
    b.lo    .Loryon_copy

    // ------------------------------------------------------------------------
    // Pass 4: Locate HalpGic3SetLineState GICD_IROUTER store (0xF828498D)
    //         via unique 5-insn anchor + forward <=0x100 B pair check,
    //         copy 100 B kep_gicd_irouter_premask_trampoline to slack + 0xB0,
    //         stamp "P05JKEP5" at slack + 0x118, and patch 0xF828498D -> BL!
    //         Fail-closed if anchor, pair, or BL reach is not satisfied.
    // ------------------------------------------------------------------------
    cmp     w17, #0x20
    b.lo    .Lflush_exit

    movz    w8,  #0x300D
    movk    w8,  #0x5280, lsl #16       // mov w13, #0x180
    movz    w9,  #0x200A
    movk    w9,  #0x5280, lsl #16       // mov w10, #0x100
    movz    w10, #0x8009
    movk    w10, #0x5280, lsl #16       // mov w9,  #0x400
    movz    w11, #0x0008
    movk    w11, #0x528C, lsl #16       // mov w8,  #0x6000
    movz    w12, #0x3F9F
    movk    w12, #0xD503, lsl #16       // dsb sy

    mov     x2,  x13
    add     x4,  x13, x17
    sub     x4,  x4, #0x14              // ensure [x2 + 16] stays in-bounds

.Lgic_anchor_loop:
    ldr     w3,  [x2]
    cmp     w3,  w8
    b.ne    .Lgic_anchor_next
    ldr     w3,  [x2, #4]
    cmp     w3,  w9
    b.ne    .Lgic_anchor_next
    ldr     w3,  [x2, #8]
    cmp     w3,  w10
    b.ne    .Lgic_anchor_next
    ldr     w3,  [x2, #12]
    cmp     w3,  w11
    b.ne    .Lgic_anchor_next
    ldr     w3,  [x2, #16]
    cmp     w3,  w12
    b.eq    .Lgic_anchor_found
.Lgic_anchor_next:
    add     x2,  x2, #4
    cmp     x2,  x4
    b.lo    .Lgic_anchor_loop
    b       .Lflush_exit                // fail-closed: anchor not found

.Lgic_anchor_found:
    add     x14, x2, #0x100             // forward window <= 0x100 B from anchor
    add     x15, x13, x17
    sub     x15, x15, #4                // clamp so [x2 + 4] stays in-bounds
    cmp     x14, x15
    csel    x14, x14, x15, lo

    movz    w8,  #0x0D08
    movk    w8,  #0x0B0B, lsl #16       // add w8, w8, w11, lsl #3
    movz    w9,  #0x498D
    movk    w9,  #0xF828, lsl #16       // str x13, [x12, w8, uxtw]

    add     x2,  x2, #0x14              // scan past 5-insn anchor
.Lgic_site_loop:
    cmp     x2,  x14
    b.hs    .Lflush_exit                // fail-closed: pair not found
    ldr     w3,  [x2]
    cmp     w3,  w8
    b.ne    .Lgic_site_next
    ldr     w3,  [x2, #4]
    cmp     w3,  w9
    b.eq    .Lgic_site_found
.Lgic_site_next:
    add     x2,  x2, #4
    b       .Lgic_site_loop

.Lgic_site_found:
    add     x2,  x2, #4                 // x2 = VA of str x13, [x12, w8, uxtw]
    add     x8,  x6, #0xB0              // x8 = VA of slack + 0xB0
    sub     x5,  x8, x2                 // signed BL byte displacement
    asr     x9,  x5, #27                // verify +/-128 MiB signed BL reach
    cbz     x9,  .Lgic_bl_ok
    cmn     x9,  #1
    b.ne    .Lflush_exit                // fail-closed: out of BL reach

.Lgic_bl_ok:
    // Copy 100 B kep_gicd_irouter_premask_trampoline -> slack + 0xB0..0x114
    mov     x10, x8
    adr     x3,  .Lgic_tramp_start
    adr     x4,  .Lgic_tramp_end
.Lgic_copy:
    ldr     w11, [x3], #4
    str     w11, [x10], #4
    cmp     x3,  x4
    b.lo    .Lgic_copy

    // Stamp 8-byte ASCII marker "P05JKEP5" at slack + 0x118..0x120
    movz    x11, #0x3050
    movk    x11, #0x4A35, lsl #16
    movk    x11, #0x454B, lsl #32
    movk    x11, #0x3550, lsl #48
    str     x11, [x6, #0x118]

    // Patch HalpGic3SetLineState GICD_IROUTER store -> BL (slack + 0xB0)
    ubfx    x5,  x5, #2, #26
    orr     w5,  w5, w7                 // w7 = 0x94000000
    str     w5,  [x2]

.Lflush_exit:
    dsb     ish
    ic      iallu
    dsb     ish
    isb
    b       .Lend_nop

// ============================================================================
// Embedded Trampoline #1 (164 B = 41 insns): Oryon 6+2 IRM=1 SGI Broadcast
// Installed at slack + 0x00..0xA4 (x8 entry @ +0x00, x10 entry @ +0x0C)
// Bit-exact KEP v4 verified trampoline.
// ============================================================================
oryon_tramp_start:
.Loryon_tramp_start:
    // x8 entry (+0x00)
    stp     x9, x10, [sp, #-0x30]!
    mov     x10, x8
    b       .Loryon_common
    // x10 entry (+0x0C)
    stp     x9, x10, [sp, #-0x30]!
.Loryon_common:
    tbz     x10, #40, .Loryon_passthrough
    stp     x11, x12, [sp, #0x10]
    mrs     x12, nzcv
    str     x12, [sp, #0x20]
    and     x10, x10, #0x0F000000
    orr     x10, x10, #1
    mrs     x9, mpidr_el1
    ubfx    x9, x9, #8, #16
    mov     x11, #0
.Loryon_c0_loop:
    cmp     x11, x9
    b.eq    .Loryon_c0_next
    orr     x12, x10, x11, lsl #16
    msr     s3_0_c12_c11_5, x12         // icc_sgi1r_el1
    dsb     sy
.Loryon_c0_next:
    add     x11, x11, #1
    cmp     x11, #6
    b.lo    .Loryon_c0_loop
    orr     x10, x10, #0x100000000
    mov     x11, #0x100
    cmp     x11, x9
    b.eq    .Loryon_c1_core1
    msr     s3_0_c12_c11_5, x10         // icc_sgi1r_el1
    dsb     sy
.Loryon_c1_core1:
    add     x11, x11, #1
    cmp     x11, x9
    b.eq    .Loryon_done
    orr     x12, x10, #0x10000
    msr     s3_0_c12_c11_5, x12         // icc_sgi1r_el1
    dsb     sy
.Loryon_done:
    ldr     x12, [sp, #0x20]
    msr     nzcv, x12
    ldp     x11, x12, [sp, #0x10]
    ldp     x9, x10, [sp], #0x30
    ret
.Loryon_passthrough:
    msr     s3_0_c12_c11_5, x10         // icc_sgi1r_el1
    ldp     x9, x10, [sp], #0x30
    ret
.Loryon_tramp_end:
oryon_tramp_end:

// ============================================================================
// Embedded Trampoline #2 (100 B = 25 insns): kep_gicd_irouter_premask_trampoline
// Installed at slack + 0xB0..0x114 (hooked at HalpGic3SetLineState 0xF828498D)
// Inputs:  x12 = GICD base VA, w8 = GICD_IROUTER offset, x13 = new IROUTER,
//          w10 = GICD_ISENABLER offset (0x100 SPI / 0x1200 ESPI),
//          w11 = SPI INTID (32..1019) or ESPI index (0..1023)
// Clobbers: w4..w7, NZCV ONLY (all dead after 0x4a845c).
// Preserves: x0..x3, x8..x30 (except BL LR), sp.
// ============================================================================
gic_tramp_start:
.Lgic_tramp_start:
    // 1. Fast-path: 0 EL2 traps when GICD_IROUTER is unchanged
    ldr     x6, [x12, w8, uxtw]
    cmp     x6, x13
    b.eq    .Lgic_done

    // 2. Peek GICD_ISENABLER[w11 >> 5] bit (w11 & 31)
    lsr     w7, w11, #5
    add     w6, w10, w7, lsl #2
    ldr     w5, [x12, w6, uxtw]
    mov     w4, #1
    lsl     w4, w4, w11
    tst     w5, w4
    b.eq    .Lgic_write_irouter

    // 3. Enabled -> pre-mask via GICD_ICENABLER (SPI: +0x80 -> 0x180; ESPI: +0x200 -> 0x1400)
    add     w5, w6, #0x80
    add     w7, w6, #0x200
    cmp     w10, #0x100
    csel    w6, w5, w7, eq
    str     w4, [x12, w6, uxtw]
    dsb     sy

    // 4. Bounded GICD_CTLR.RWP (bit 31) wait (max 1024 polls, never deadlocks)
    mov     w5, #0x400
.Lgic_wait_rwp:
    ldr     w6, [x12]
    tbz     w6, #31, .Lgic_write_irouter
    yield
    subs    w5, w5, #1
    b.ne    .Lgic_wait_rwp

    // 5. Commit GICD_IROUTER while ISENABLER[INTID] == 0, then return to HalpGic3SetLineState
    //    which writes GICD_IPRIORITYR and re-enables GICD_ISENABLER cleanly.
.Lgic_write_irouter:
    str     x13, [x12, w8, uxtw]
    dsb     sy
.Lgic_done:
    ret
.Lgic_tramp_end:
gic_tramp_end:

.Lend_nop:
    nop
kep_v5_end:
"""


def assemble_kep_v5() -> tuple[bytes, dict[str, int]]:
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        src = tdp / "kep_v5.S"
        obj = tdp / "kep_v5.o"
        raw_bin = tdp / "kep_v5.bin"
        src.write_text(KEP_V5_ASM, encoding="utf-8")

        as_bin = shutil.which("aarch64-linux-gnu-as")
        objcopy_bin = shutil.which("aarch64-linux-gnu-objcopy") or shutil.which("llvm-objcopy")
        nm_bin = shutil.which("aarch64-linux-gnu-nm") or shutil.which("llvm-nm")
        if as_bin and objcopy_bin and nm_bin:
            subprocess.run([as_bin, "-o", str(obj), str(src)], check=True)
        else:
            clang_bin = shutil.which("clang-18") or shutil.which("clang")
            assert clang_bin and objcopy_bin and nm_bin, "Missing ARM64 assembler/objcopy/nm toolchain"
            subprocess.run(
                [clang_bin, "--target=aarch64-none-elf", "-c", str(src), "-o", str(obj)],
                check=True,
            )

        subprocess.run([objcopy_bin, "-O", "binary", "-j", ".text", str(obj), str(raw_bin)], check=True)
        readelf_bin = shutil.which("aarch64-linux-gnu-readelf") or shutil.which("llvm-readelf") or shutil.which("readelf")
        assert readelf_bin, "Missing readelf binary"
        relocs = subprocess.check_output([readelf_bin, "-r", str(obj)], text=True)
        assert "There are no relocations in this file." in relocs, (
            f"FATAL: Unresolved ELF relocations in shellcode object!\n{relocs}"
        )
        nm_out = subprocess.check_output([nm_bin, "-n", str(obj)], text=True)
        syms: dict[str, int] = {}
        for line in nm_out.splitlines():
            parts = line.split()
            if len(parts) == 3 and parts[1].upper() == "T":
                syms[parts[2]] = int(parts[0], 16)
        data = raw_bin.read_bytes()
        return data, syms


def validate_kep_v5(data: bytes, syms: dict[str, int]) -> list[capstone.CsInsn]:
    assert len(data) % 4 == 0, f"ShellCode not 4-byte aligned: {len(data)}"
    assert len(data) <= 1200, f"ShellCode {len(data)} B exceeds 1200 B budget!"
    assert syms["kep_v5_start"] == 0 and syms["kep_v5_end"] == len(data)

    # Verify Oryon 6+2 IRM=1 trampoline matches proven KEP v4 byte-for-byte
    oryon = data[syms["oryon_tramp_start"] : syms["oryon_tramp_end"]]
    assert len(oryon) == 164, f"Oryon trampoline size {len(oryon)} != 164"
    assert oryon == EXPECTED_V4_ORYON_TRAMPOLINE, "Oryon 6+2 IRM=1 trampoline drifted from proven v4 bytes!"

    # Verify GICD_IROUTER pre-mask trampoline size & slack fit (<= 0x68 B at slack+0xB0..0x118)
    gic = data[syms["gic_tramp_start"] : syms["gic_tramp_end"]]
    assert len(gic) == 100, f"Expected 100 B (25 insns) GIC trampoline, got {len(gic)} B"
    assert 0xB0 + len(gic) <= 0x118, "GIC trampoline collides with P05JKEP5 marker at slack+0x118!"

    cs = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    dis = list(cs.disasm(data, 0))
    assert len(dis) == len(data) // 4, f"Disassembly mismatch: {len(dis)} vs {len(data) // 4}"

    ic_iallu_addrs = []
    for insn in dis:
        w = struct.unpack("<I", insn.bytes)[0]
        assert (w & 0xFFFFFFE0) != 0xD50B7B20, f"FORBIDDEN dc cvau at +{insn.address:#x}"
        assert w != 0xD508711F, f"FORBIDDEN ic ialluis at +{insn.address:#x}"
        assert (w & 0xFFE0001F) not in (0xD4000002, 0xD4000003), f"FORBIDDEN SMC/HVC at +{insn.address:#x}"
        if w == 0xD508751F:
            ic_iallu_addrs.append(insn.address)

    assert len(ic_iallu_addrs) == 1, f"Expected exactly 1 ic iallu, found {len(ic_iallu_addrs)}"
    ic_a = ic_iallu_addrs[0]
    w_prev, w_ic, w_next1, w_next2 = struct.unpack_from("<4I", data, ic_a - 4)
    assert (w_prev, w_ic, w_next1, w_next2) == (0xD5033B9F, 0xD508751F, 0xD5033B9F, 0xD5033FDF), (
        "Expected exact `dsb ish; ic iallu; dsb ish; isb` barrier sequence!"
    )
    assert struct.unpack_from("<I", data, len(data) - 4)[0] == 0xD503201F, "Expected trailing NOP!"

    # Verify main shellcode NEVER writes to preserved regs (x0/w0, x1/w1, x18..x30, sp)
    preserved_names = {"x0", "w0", "x1", "w1", "sp", "wsp", "x29", "w29", "x30", "w30", "fp", "lr"} | {
        f"{p}{n}" for p in ("x", "w") for n in range(18, 29)
    }
    main_end = syms["oryon_tramp_start"]
    for insn in dis:
        if insn.address >= main_end:
            break
        if insn.mnemonic in ("str", "stp", "cmp", "cmn", "tst", "cbz", "cbnz", "tbz", "tbnz", "b", "dsb", "ic", "isb", "nop") or insn.mnemonic.startswith("b."):
            continue
        dst = insn.op_str.split(",", 1)[0].strip()
        assert dst not in preserved_names, f"Main shellcode clobbers preserved reg {dst} at +{insn.address:#x}: {insn.mnemonic} {insn.op_str}"

    # Verify GIC trampoline ONLY writes to w4..w7 (x4..x7) and NEVER touches live regs
    gic_allowed_dst = {"w4", "x4", "w5", "x5", "w6", "x6", "w7", "x7"}
    for insn in dis:
        if not (syms["gic_tramp_start"] <= insn.address < syms["gic_tramp_end"]):
            continue
        if insn.mnemonic in ("str", "cmp", "tst", "tbz", "b", "dsb", "yield", "ret") or insn.mnemonic.startswith("b."):
            continue
        dst = insn.op_str.split(",", 1)[0].strip()
        assert dst in gic_allowed_dst, f"GIC trampoline clobbers live reg {dst} at +{insn.address:#x}: {insn.mnemonic} {insn.op_str}"

    # Verify all `adr` instructions resolve to exact trampoline start/end offsets
    adr_targets = [
        int(insn.op_str.split("#", 1)[1], 0)
        for insn in dis
        if insn.mnemonic == "adr"
    ]
    assert adr_targets == [
        syms["oryon_tramp_start"],
        syms["oryon_tramp_end"],
        syms["gic_tramp_start"],
        syms["gic_tramp_end"],
    ], f"ADR target mismatch: got {[hex(x) for x in adr_targets]}"

    return dis


def format_c_bytes(data: bytes) -> str:
    lines = []
    for i in range(0, len(data), 12):
        chunk = data[i : i + 12]
        lines.append("  " + ", ".join(f"0x{b:02X}" for b in chunk) + ",")
    return "\n".join(lines)


def update_shellcode_h(data: bytes, syms: dict[str, int]) -> None:
    orig = SHELLCODE_H.read_text(encoding="utf-8")
    marker_start = "#if defined (HAS_SM8750_ORYON_IRM_TOPOLOGY) && (HAS_SM8750_ORYON_IRM_TOPOLOGY == 1)\n"
    marker_else = "#else\n"
    i0 = orig.index(marker_start) + len(marker_start)
    i1 = orig.index(marker_else, i0)

    gic_len = syms["gic_tramp_end"] - syms["gic_tramp_start"]
    comment = (
        f"  // Hardened {len(data)}-byte Gunyah-safe zero-overwrite SM8750 (Pakala) EL1 KEP ShellCode (v5.1):\n"
        f"  //   Generated by tools/build_kep_v5_shellcode.py (SHA-256: {hashlib.sha256(data).hexdigest()[:16]}...).\n"
        f"  //   1. Full LoadOrderListHead module loop (ntoskrnl.exe + boot drivers), preserving x0/x1/x18..x30/sp.\n"
        f"  //   2. ZERO `dc cvau` / ZERO `ic ialluis` / ZERO `SMC`/`HVC` (Gunyah EL2 HCR_EL2.TPU-safe);\n"
        f"  //      ends with `dsb ish; ic iallu; dsb ish; isb`.\n"
        f"  //   3. Patches mrs actlr_el1 / mrs amcntenset0_el0 / mrs amuserenr_el0 (0xD53BD260) -> movz xRt,#0,\n"
        f"  //      msr amuserenr_el0, xRt (0xD51BD260) -> nop, and msr actlr_el1, x8/x9 ONLY\n"
        f"  //      (0xD5181028..29 -> nop) so ntoskrnl.exe literal opcode table (0xD5181020) is untouched.\n"
        f"  //   4. Dynamic PE section parser finds >=288 B (0x120) of 100%-zeroed page-tail slack in a non-paged,\n"
        f"  //      non-discardable RX section of ntoskrnl.exe (ZERO live kernel code overwritten).\n"
        f"  //   5. Patches ALL in-range icc_sgi1r_el1 x10/x8 BEFORE copying the 164 B hardened 6+2 Oryon IRM=1\n"
        f"  //      trampoline to slack+0x00..0xA4 (saves/restores x9..x12 + NZCV on 16B-aligned SP).\n"
        f"  //   6. Dynamically locates HalpGic3SetLineState GICD_IROUTER store (0xF828498D) via unique 5-insn\n"
        f"  //      anchor + forward <=0x100 B pair check, installs {gic_len} B kep_gicd_irouter_premask_trampoline\n"
        f"  //      at slack+0xB0..0x{0xB0 + gic_len:X} + \"P05JKEP5\" marker at slack+0x118..0x120 (fail-closed),\n"
        f"  //      pre-masking GICD_ICENABLER + bounded RWP wait before writing GICD_IROUTER so Gunyah EL2\n"
        f"  //      vgic_list_irq (deliver.c:1976) never asserts on live SPI/ESPI rebalance.\n"
    )
    updated = orig[:i0] + comment + format_c_bytes(data) + "\n" + orig[i1:]
    SHELLCODE_H.write_text(updated, encoding="utf-8")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write-header", action="store_true", help="Write assembled KEP v5 bytes into ShellCode.h")
    ap.add_argument("--verify", action="store_true", help="Verify ShellCode.h matches assembled KEP v5 bytes")
    ap.add_argument("--disasm", action="store_true", help="Print full annotated Capstone disassembly")
    args = ap.parse_args()

    data, syms = assemble_kep_v5()
    dis = validate_kep_v5(data, syms)
    sha = hashlib.sha256(data).hexdigest()

    oryon_off, oryon_end = syms["oryon_tramp_start"], syms["oryon_tramp_end"]
    gic_off, gic_end = syms["gic_tramp_start"], syms["gic_tramp_end"]

    print(
        f"[OK] KEP v5 assembled & validated: {len(data)} B ({len(dis)} insns) | "
        f"sha256={sha} | main={oryon_off} B | oryon_tramp={oryon_end - oryon_off} B (@+{oryon_off:#x}) | "
        f"gic_tramp={gic_end - gic_off} B (@+{gic_off:#x}) | slack_req=0x120 (288 B)"
    )

    print(f"\n=== kep_gicd_irouter_premask_trampoline ({gic_end - gic_off} B, {(gic_end - gic_off)//4} insns) ===")
    for insn in dis:
        if gic_off <= insn.address < gic_end:
            w = struct.unpack("<I", insn.bytes)[0]
            rel = insn.address - gic_off
            print(f"  +0x{rel:02x} (sc+0x{insn.address:03x}): {w:08x}  {insn.mnemonic:<10s} {insn.op_str}")

    if args.disasm:
        print(f"\n=== Full KEP v5 ShellCode Disassembly ({len(data)} B) ===")
        for insn in dis:
            w = struct.unpack("<I", insn.bytes)[0]
            print(f"  +0x{insn.address:03x}: {w:08x}  {insn.mnemonic:<10s} {insn.op_str}")

    if args.write_header:
        update_shellcode_h(data, syms)
        print(f"[WROTE] {SHELLCODE_H} ({len(data)} B KEP v5)")

    if args.verify:
        import re
        txt = SHELLCODE_H.read_text(encoding="utf-8")
        blk = txt.split("#if defined (HAS_SM8750_ORYON_IRM_TOPOLOGY)", 1)[1].split("#else", 1)[0]
        code_only = "\n".join(line.split("//", 1)[0] for line in blk.splitlines())
        hdr_bytes = bytes(int(h, 16) for h in re.findall(r"0x([0-9A-Fa-f]{2})\b", code_only))
        assert hdr_bytes == data, f"ShellCode.h mismatch ({len(hdr_bytes)} B vs {len(data)} B)!"
        print(f"[PASS] {SHELLCODE_H} matches assembled KEP v5 bit-for-bit ({len(data)} B)")


if __name__ == "__main__":
    main()
