/*
 * WhpTestGuestPayload.S — Bare-Metal ARM64 EL1 Guest Payload for Official WHP Verification
 * Loaded by np05j_whp_test.exe at Guest GPA 0x80000000 via WHvMapGpaRange() (NO ARM64 Linux header,
 * proving Cooperative BootShim register seeding at 0x81F00000 -> br x16 -> 0x80000000!).
 *
 * Writes empirical telemetry to WHP_TEST_MAILBOX @ MEM_SHARE 0x11 + 0x200 (Guest IPA 0x40003200):
 *   +0x00 Magic ("GWHPPASS")     +0x48 HvcIdentify0 (hvc #0x6000)
 *   +0x08 ObsX0                  +0x50 MmioReadVal0 (ldr w, [0x70001000])
 *   +0x10 ObsX1                  +0x58 MmioReadVal1 (ldr w, [0x70001004])
 *   +0x18 ObsX2                  +0x60 StageReached (1..5)
 *   +0x20 ObsX3                  +0x68 AbortCount   (from 2 KiB VBAR_EL1 sync-abort guard)
 *   +0x28 ObsX4                  +0x70 LastEsrEl1
 *   +0x30 ObsSp                  +0x78 LastFarEl1
 *   +0x38 ObsCurrentEl           +0x80 LastElrEl1
 *   +0x40 ObsPc                  +0x88 MainRamTagRead ([0x80000F00])
 *
 * SPDX-License-Identifier: BSD-2-Clause-Patent
 */
    .text
    .section .text.payload, "ax"
    .global _payload_start

_payload_start:
    /* Preserve incoming seeded X0..X4 and SP immediately before touching registers */
    mov     x21, x0
    mov     x22, x1
    mov     x23, x2
    mov     x24, x3
    mov     x25, x4
    mov     x26, sp

    /* x19 = WHP_TEST_MAILBOX @ IPA 0x40003200 (MEM_SHARE 0x11 + 0x200) */
    movz    x19, #0x3200
    movk    x19, #0x4000, lsl #16

    /* Store seeded X0..X4, SP, CurrentEL, and actual entry PC */
    str     x21, [x19, #0x08]
    str     x22, [x19, #0x10]
    str     x23, [x19, #0x18]
    str     x24, [x19, #0x20]
    str     x25, [x19, #0x28]
    str     x26, [x19, #0x30]

    mrs     x10, CurrentEL
    str     x10, [x19, #0x38]

    adr     x10, _payload_start
    str     x10, [x19, #0x40]

    /* Write Magic = "GWHPPASS" (0x5353415050485747) & clear counters */
    movz    x10, #0x5747
    movk    x10, #0x5048, lsl #16
    movk    x10, #0x4150, lsl #32
    movk    x10, #0x5353, lsl #48
    str     x10, [x19, #0x00]

    str     xzr, [x19, #0x68]   /* AbortCount = 0 */
    str     xzr, [x19, #0x70]
    str     xzr, [x19, #0x78]
    str     xzr, [x19, #0x80]

    mov     x10, #1
    str     x10, [x19, #0x60]   /* StageReached = 1 */
    dsb     sy

    /* Install safe 2 KiB VBAR_EL1 sync-abort catcher (skips faulting insn +4) */
    adr     x10, _test_vectors
    msr     vbar_el1, x10
    isb

    /* Query Gunyah EL2 HYP_IDENTIFY from Guest EL1 */
    mov     x0, xzr
    mov     x1, xzr
    mov     x2, xzr
    mov     x3, xzr
    hvc     #0x6000
    str     x0, [x19, #0x48]    /* HvcIdentify0 */

    /* Read 64-bit host-written canary at Guest IPA 0x80001000 */
    adr     x10, _payload_start
    add     x10, x10, #0x1000
    ldr     x11, [x10]
    str     x11, [x19, #0x88]   /* MainRamTagRead */
    dsb     sy

    /* Copy 8 KiB of live RM-patched Guest DTB (x21 = 0x82000000) into MEM_SHARE 0x10 @ 0x40007000 */
    cbz     x21, _skip_dtb_copy
    movz    x10, #0x7000
    movk    x10, #0x4000, lsl #16
    mov     x11, x21
    mov     x12, #1024              /* 1024 * 8 B = 8 KiB */
_dtb_copy_loop:
    ldr     x13, [x11], #8
    str     x13, [x10], #8
    subs    x12, x12, #1
    b.ne    _dtb_copy_loop
    dsb     sy
_skip_dtb_copy:

    /* Probe Gunyah RM-allocated VirtIO-MMIO Guest IPA @ 0x40001000 (virtio-mmio@40001000) */
    movz    x20, #0x1000
    movk    x20, #0x4000, lsl #16

    /* VMMIO Read 0: 0x40001000 (VirtIO Magic -> WHP host returns 0x74726976 "virt") */
    movz    x10, #0xBAD0
    ldr     w10, [x20, #0x00]
    str     x10, [x19, #0x50]

    /* VMMIO Read 1: 0x40001004 (VirtIO Version -> WHP host returns 0x00000002) */
    movz    x11, #0xBAD1
    ldr     w11, [x20, #0x04]
    str     x11, [x19, #0x58]

    mov     x10, #2
    str     x10, [x19, #0x60]   /* StageReached = 2 */
    dsb     sy

    /* Doorbell Fast-Path Write: 0x40001050 = 0x42 (matched in-kernel by Np05jGunyahVmm.sys!) */
    mov     w12, #0x42
    str     w12, [x20, #0x50]
    mov     x10, #3
    str     x10, [x19, #0x60]   /* StageReached = 3 */
    dsb     sy

    /* User-Mode VMMIO Write: 0x40001070 = 0xCAFE0001 (delivered to WHvRunVirtualProcessor!) */
    movz    w13, #0x0001
    movk    w13, #0xCAFE, lsl #16
    str     w13, [x20, #0x70]
    mov     x10, #4
    str     x10, [x19, #0x60]   /* StageReached = 4 */
    dsb     sy

    /* Optional unmapped IPA probe (0x50000000) ONLY if host set flag at [0x80001008] == 1 */
    adr     x10, _payload_start
    add     x10, x10, #0x1000
    ldr     x14, [x10, #8]
    str     x14, [x19, #0x90]
    cbz     x14, _skip_unmapped
    movz    x27, #0x0000
    movk    x27, #0x5000, lsl #16
    movz    x15, #0xBAD2
    ldr     w15, [x27, #0x00]
    str     x15, [x19, #0x98]
    dsb     sy
_skip_unmapped:

    mov     x10, #5
    str     x10, [x19, #0x60]   /* StageReached = 5 (all stages complete -> PSCI SYSTEM_OFF) */
    dsb     sy

_guest_poweroff:
    movz    x0, #0x0008
    movk    x0, #0x8400, lsl #16    /* PSCI_0_2_FN_SYSTEM_OFF */
    smc     #0
    wfi
    b       _guest_poweroff

_sync_handler:
    ldr     x28, [x19, #0x68]
    add     x28, x28, #1
    str     x28, [x19, #0x68]
    mrs     x28, esr_el1
    str     x28, [x19, #0x70]
    mrs     x28, far_el1
    str     x28, [x19, #0x78]
    mrs     x28, elr_el1
    str     x28, [x19, #0x80]
    add     x28, x28, #4
    msr     elr_el1, x28
    dsb     sy
    eret

/* =========================================================================
 * 2 KiB-aligned EL1 Exception Vector Table (at offset +0x800..+0xF84 inside 4 KiB page)
 * Safely catches any unexpected EL1 sync abort, logs ESR/FAR/ELR, skips +4.
 * ========================================================================= */
    .balign 2048
_test_vectors:
    /* Current EL with SP0 */
    b       _sync_handler       /* +0x000 Synchronous */
    .balign 128
    eret                        /* +0x080 IRQ */
    .balign 128
    eret                        /* +0x100 FIQ */
    .balign 128
    b       _sync_handler       /* +0x180 SError */

    /* Current EL with SPx */
    .balign 128
    b       _sync_handler       /* +0x200 Synchronous */
    .balign 128
    eret                        /* +0x280 IRQ */
    .balign 128
    eret                        /* +0x300 FIQ */
    .balign 128
    b       _sync_handler       /* +0x380 SError */

    /* Lower EL AArch64 */
    .balign 128
    b       _sync_handler
    .balign 128
    eret
    .balign 128
    eret
    .balign 128
    b       _sync_handler

    /* Lower EL AArch32 */
    .balign 128
    b       _sync_handler
    .balign 128
    eret
    .balign 128
    eret
    .balign 128
    b       _sync_handler
