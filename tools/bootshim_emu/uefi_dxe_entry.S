#include "emu_config.h"

.section .text.dxe_entry, "ax"
.global _dxe_host_head
_dxe_host_head:
    b       _dxe_host_entry

.org 0x28
    .ascii  "_FVH"

.org 0x100
_dxe_host_entry:
    /* Preserve incoming BootShim registers */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3

    /* Enable FP/SIMD for NEON-capable PE32+ code */
    mrs     x8,  cpacr_el1
    orr     x8,  x8, #(3 << 20)
    msr     cpacr_el1, x8
    isb

    /* Set EL1 SP to UEFI_Stack top (0xA764D000) */
    movz    x8,  #(EMU_DXE_STACK_TOP & 0xFFFF)
    movk    x8,  #((EMU_DXE_STACK_TOP >> 16) & 0xFFFF), lsl #16
    mov     sp,  x8

    /* Zero .bss */
    ldr     x8,  =__dxe_bss_start
    ldr     x9,  =__dxe_bss_end
.L_dxe_zero_bss:
    cmp     x8,  x9
    b.hs    .L_dxe_bss_done
    str     xzr, [x8], #8
    b       .L_dxe_zero_bss
.L_dxe_bss_done:

    mov     x0,  x19
    mov     x1,  x20
    mov     x2,  x21
    mov     x3,  x22
    bl      dxe_host_main

.global dxe_host_done
dxe_host_done:
    hvc     #EMU_PROBE_DONE_IMM
1:
    wfi
    b       1b

/* uint64_t smc64_call(uint64_t regs[8]) — executes ScmDxeCompat 0x712c SMC loop */
.global smc64_call
smc64_call:
    mov     x9,  x0
    ldp     x0,  x1, [x9, #0x00]
    ldp     x2,  x3, [x9, #0x10]
    ldp     x4,  x5, [x9, #0x20]
    ldp     x6,  x7, [x9, #0x30]
.L_smc_retry:
    smc     #0
    cmp     w0,  #0
    b.gt    .L_smc_retry
    stp     x0,  x1, [x9, #0x00]
    stp     x2,  x3, [x9, #0x10]
    stp     x4,  x5, [x9, #0x20]
    stp     x6,  x7, [x9, #0x30]
    ret

.global arm_icache_sync_all
arm_icache_sync_all:
    dsb     sy
    ic      iallu
    dsb     sy
    isb
    ret
