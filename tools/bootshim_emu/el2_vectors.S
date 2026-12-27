#include "emu_config.h"

.section .text.boot, "ax"
.global _start
_start:
    mrs     x0, mpidr_el1
    and     x0, x0, #0xff
    cbnz    x0, .L_park_cpu

    /* Use SP_EL2 */
    msr     spsel, #1
    movz    x0, #(EMU_STACK_TOP & 0xFFFF)
    movk    x0, #((EMU_STACK_TOP >> 16) & 0xFFFF), lsl #16
    mov     sp, x0

    /* Clear .bss */
    ldr     x1, =__bss_start
    ldr     x2, =__bss_end
.L_zero_bss:
    cmp     x1, x2
    b.hs    .L_bss_done
    str     xzr, [x1], #8
    b       .L_zero_bss
.L_bss_done:

    /* Install EL2 vector table */
    ldr     x0, =el2_vectors
    msr     vbar_el2, x0
    isb

    bl      el2_main

.L_park_cpu:
    wfi
    b       .L_park_cpu


.section .text, "ax"
.balign 2048
.global el2_vectors
el2_vectors:
    /* Current EL with SP0 */
    .balign 0x80
    mov     x0, #0
    b       .L_unexpected_vec

    .balign 0x80
    mov     x0, #1
    b       .L_unexpected_vec

    .balign 0x80
    mov     x0, #2
    b       .L_unexpected_vec

    .balign 0x80
    mov     x0, #3
    b       .L_unexpected_vec

    /* Current EL with SPx */
    .balign 0x80
    b       .L_sync_trap_entry

    .balign 0x80
    mov     x0, #5
    b       .L_unexpected_vec

    .balign 0x80
    mov     x0, #6
    b       .L_unexpected_vec

    .balign 0x80
    mov     x0, #7
    b       .L_unexpected_vec

    /* Lower EL using AArch64 */
    .balign 0x80
    b       .L_sync_trap_entry

    .balign 0x80
    mov     x0, #9
    b       .L_unexpected_vec

    .balign 0x80
    mov     x0, #10
    b       .L_unexpected_vec

    .balign 0x80
    mov     x0, #11
    b       .L_unexpected_vec

    /* Lower EL using AArch32 */
    .balign 0x80
    mov     x0, #12
    b       .L_unexpected_vec

    .balign 0x80
    mov     x0, #13
    b       .L_unexpected_vec

    .balign 0x80
    mov     x0, #14
    b       .L_unexpected_vec

    .balign 0x80
    mov     x0, #15
    b       .L_unexpected_vec
    .balign 0x80


.L_unexpected_vec:
    mrs     x1, esr_el2
    mrs     x2, elr_el2
    mrs     x3, far_el2
    bl      el2_unexpected_vector
    b       .L_park_cpu


/* Trap frame size: 0x120 (288 bytes) */
.L_sync_trap_entry:
    sub     sp, sp, #0x120
    stp     x0,  x1,  [sp, #0x00]
    stp     x2,  x3,  [sp, #0x10]
    stp     x4,  x5,  [sp, #0x20]
    stp     x6,  x7,  [sp, #0x30]
    stp     x8,  x9,  [sp, #0x40]
    stp     x10, x11, [sp, #0x50]
    stp     x12, x13, [sp, #0x60]
    stp     x14, x15, [sp, #0x70]
    stp     x16, x17, [sp, #0x80]
    stp     x18, x19, [sp, #0x90]
    stp     x20, x21, [sp, #0xA0]
    stp     x22, x23, [sp, #0xB0]
    stp     x24, x25, [sp, #0xC0]
    stp     x26, x27, [sp, #0xD0]
    stp     x28, x29, [sp, #0xE0]

    mrs     x9,  elr_el2
    mrs     x10, spsr_el2
    mrs     x11, esr_el2
    mrs     x12, far_el2
    mrs     x13, hpfar_el2

    stp     x30, x9,  [sp, #0xF0]
    stp     x10, x11, [sp, #0x100]
    stp     x12, x13, [sp, #0x110]

    mov     x0, sp
    bl      el2_sync_handler

    ldr     x9,  [sp, #0xF8]
    ldr     x10, [sp, #0x100]
    msr     elr_el2,  x9
    msr     spsr_el2, x10

    ldr     x30, [sp, #0xF0]
    ldp     x28, x29, [sp, #0xE0]
    ldp     x26, x27, [sp, #0xD0]
    ldp     x24, x25, [sp, #0xC0]
    ldp     x22, x23, [sp, #0xB0]
    ldp     x20, x21, [sp, #0xA0]
    ldp     x18, x19, [sp, #0x90]
    ldp     x16, x17, [sp, #0x80]
    ldp     x14, x15, [sp, #0x70]
    ldp     x12, x13, [sp, #0x60]
    ldp     x10, x11, [sp, #0x50]
    ldp     x8,  x9,  [sp, #0x40]
    ldp     x6,  x7,  [sp, #0x30]
    ldp     x4,  x5,  [sp, #0x20]
    ldp     x2,  x3,  [sp, #0x10]
    ldp     x0,  x1,  [sp, #0x00]
    add     sp, sp, #0x120
    eret


.global el2_drop_to_el1
el2_drop_to_el1:
    msr     elr_el2, x0
    msr     spsr_el2, x5
    mov     x0, x1
    mov     x1, x2
    mov     x2, x3
    mov     x3, x4
    mov     x4,  xzr
    mov     x5,  xzr
    mov     x6,  xzr
    mov     x7,  xzr
    mov     x8,  xzr
    mov     x9,  xzr
    mov     x10, xzr
    mov     x11, xzr
    mov     x12, xzr
    mov     x13, xzr
    mov     x14, xzr
    mov     x15, xzr
    mov     x16, xzr
    mov     x17, xzr
    mov     x18, xzr
    mov     x19, xzr
    mov     x20, xzr
    mov     x21, xzr
    mov     x22, xzr
    mov     x23, xzr
    mov     x24, xzr
    mov     x25, xzr
    mov     x26, xzr
    mov     x27, xzr
    mov     x28, xzr
    mov     x29, xzr
    mov     x30, xzr
    dsb     sy
    isb
    eret


.global el2_jump_in_el2
el2_jump_in_el2:
    mov     x19, x0
    mov     x0, x1
    mov     x1, x2
    mov     x2, x3
    mov     x3, x4
    mov     x4,  xzr
    mov     x5,  xzr
    mov     x6,  xzr
    mov     x7,  xzr
    mov     x8,  xzr
    mov     x9,  xzr
    mov     x10, xzr
    mov     x11, xzr
    mov     x12, xzr
    mov     x13, xzr
    mov     x14, xzr
    mov     x15, xzr
    mov     x16, xzr
    mov     x17, xzr
    mov     x18, xzr
    mov     x20, xzr
    mov     x21, xzr
    mov     x22, xzr
    mov     x23, xzr
    mov     x24, xzr
    mov     x25, xzr
    mov     x26, xzr
    mov     x27, xzr
    mov     x28, xzr
    mov     x29, xzr
    mov     x30, xzr
    dsb     sy
    isb
    br      x19


.global qemu_semihost_exit
qemu_semihost_exit:
    sub     sp, sp, #16
    movz    x1, #0x0026
    movk    x1, #0x0002, lsl #16
    stp     x1, x0, [sp]
    mov     w0, #0x20
    mov     x1, sp
    hlt     #0xF000
1:
    wfi
    b       1b

.global qemu_semihost_call
qemu_semihost_call:
    hlt     #0xF000
    ret
