/*
 * GunyahGuestBootShim.S — ARM64 Linux Image-Header BootShim for Gunyah EL2 Guest EDK2 FV
 * Target: NP05J SM8750P Gunyah EL2 Secondary VM (IPA 0x80000000, DTB @ x0 / 0x82000000)
 *
 * Binary layout:
 *   [0x000 .. 0x3FF]  GunyahGuestBootShim.bin (ARM64 Image header "ARMd" + relocator)
 *   [0x400 .. +FD_SZ] Raw EDK2 UEFI FD (NP05J_GUNYAH_GUEST.fd -> relocated to FD_BASE 0x80200000)
 *
 * SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#ifndef FD_BASE
#define FD_BASE 0x80200000
#endif

#ifndef FD_SIZE
#define FD_SIZE 0x00180000
#endif

.equ MAILBOX_IPA,    0x800F0000
.equ MAILBOX_MAGIC,  0x46455547   /* "GUEF" LE */
.equ IMAGE_HDR_SIZE, 0x00400000   /* 4 MiB Linux Image.image_size */

    .section .text.bootshim, "ax"
    .globl _Head

_Head:
    /* ARM64 Linux Image 64-byte header (Documentation/arch/arm64/booting.rst) */
    adr     x1, _Payload          /* +0x00: code0 (compute attached FD IPA) */
    b       _Start                /* +0x04: code1 (branch to shim entry) */
    .quad   0                     /* +0x08: text_offset = 0 */
    .quad   IMAGE_HDR_SIZE        /* +0x10: image_size = 4 MiB */
    .quad   0xA                   /* +0x18: flags = LE, 4K pages, phys_place=anywhere */
    .quad   0                     /* +0x20: res2 */
    .quad   0                     /* +0x28: res3 */
    .quad   0                     /* +0x30: res4 */
    .ascii  "ARM\x64"             /* +0x38: magic = 0x644D5241 ("ARMd") */
    .long   0                     /* +0x3C: res5 */

    .org 0x40
_Start:
    /* Mask DAIF during relocation */
    msr     daifset, #0xF

    /* Save Gunyah RM-patched Guest DTB IPA (x0) + CPU telemetry into mailbox @ 0x800F0000 */
    movz    x2, #:abs_g0_nc:MAILBOX_IPA
    movk    x2, #:abs_g1_nc:MAILBOX_IPA

    /* Zero 128-byte mailbox first */
    mov     x3, x2
    mov     x4, #16
1:  stp     xzr, xzr, [x3], #16
    subs    x4, x4, #1
    b.ne    1b

    /* Write Magic ("GUEF"), CurrentEL >> 2, DtbIpa (x0), MIDR_EL1, CNTFRQ_EL0 */
    movz    w3, #(MAILBOX_MAGIC & 0xFFFF)
    movk    w3, #((MAILBOX_MAGIC >> 16) & 0xFFFF), lsl #16
    str     w3, [x2, #0x00]

    mrs     x3, CurrentEL
    lsr     x3, x3, #2
    str     w3, [x2, #0x04]

    str     x0, [x2, #0x08]       /* Incoming Guest DTB IPA */

    mrs     x3, midr_el1
    str     x3, [x2, #0x10]

    mrs     x3, cntfrq_el0
    str     x3, [x2, #0x18]

    /* Copy attached EDK2 FD from x1 (_Payload) to FD_BASE (0x80200000), size FD_SIZE */
    ldr     x5, =FD_BASE
    ldr     x6, =FD_SIZE
    mov     x7, x5                /* dst cursor */
    mov     x8, x1                /* src cursor */
    mov     x9, x6                /* remaining bytes */
2:  ldp     x10, x11, [x8], #16
    stp     x10, x11, [x7], #16
    subs    x9, x9, #16
    b.gt    2b

    /* Clean D-cache to PoU across relocated FD and invalidate I-cache */
    mrs     x10, ctr_el0
    ubfx    x10, x10, #16, #4
    mov     x11, #4
    lsl     x11, x11, x10         /* D-cache line size */
    sub     x12, x11, #1
    mov     x7, x5
    add     x8, x5, x6
    bic     x7, x7, x12
3:  cmp     x7, x8
    b.hs    4f
    dc      cvau, x7
    add     x7, x7, x11
    b       3b
4:  dsb     ish
    ic      iallu
    dsb     ish
    isb

    /* Pass DTB IPA in x0 and jump straight into EDK2 FV entry @ FD_BASE (0x80200000)! */
    br      x5

    .ltorg

    /* Pad BootShim to exact 0x400 bytes so EDK2 FD starts cleanly at +0x400 */
    .org 0x400
_Payload:
