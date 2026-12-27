#include "emu_config.h"

.section .text.probe, "ax"
.global _probe_head
_probe_head:
    b       _probe_entry            /* +0x00: UEFI FD entry jump */

.org 0x28
    .ascii  "_FVH"                  /* +0x28: Firmware Volume Header signature */

.org 0x100
_probe_entry:
    /* Preserve incoming BootShim -> UEFI registers */
    mov     x19, x0                 /* DTB PA */
    mov     x20, x1                 /* Original _Payload PA */
    mov     x21, x2                 /* x2 passthrough */
    mov     x22, x3                 /* x3 passthrough */

    adr     x23, _probe_head        /* Actual runtime entry PC */
    mrs     x24, CurrentEL
    lsr     x24, x24, #2
    and     w24, w24, #3            /* CurrentEL (1 or 2) */
    mrs     x25, sctlr_el1          /* EL1 MMU/Cache state */

    /* Compute hardware IEEE CRC32 over FD_BASE .. FD_BASE + FD_SIZE */
    movz    x8,  #(NP05J_FD_BASE & 0xFFFF)
    movk    x8,  #((NP05J_FD_BASE >> 16) & 0xFFFF), lsl #16
    movz    x9,  #(NP05J_FD_SIZE & 0xFFFF)
    movk    x9,  #((NP05J_FD_SIZE >> 16) & 0xFFFF), lsl #16
    add     x9,  x8, x9             /* end */
    mov     w26, #0xFFFFFFFF        /* initial CRC */
.L_crc_loop:
    ldr     x10, [x8], #8
    crc32x  w26, w26, x10
    cmp     x8,  x9
    b.lo    .L_crc_loop
    mvn     w26, w26                /* final ~crc */

    /* Emulate Np05jUsbCTypeCDxe.c Step 0 HYPM check @ 0x819F5F80 */
    movz    x8,  #(NP05J_HYP_TELEMETRY_ADDR & 0xFFFF)
    movk    x8,  #((NP05J_HYP_TELEMETRY_ADDR >> 16) & 0xFFFF), lsl #16

    movz    w10, #(NP05J_HYP_MAGIC & 0xFFFF)
    movk    w10, #((NP05J_HYP_MAGIC >> 16) & 0xFFFF), lsl #16
    ldr     w9,  [x8, #0x00]        /* Magic */
    cmp     w9,  w10
    b.ne    .L_dxe_fallback

    ldr     w9,  [x8, #0x04]        /* CurrentEl */
    cmp     w9,  #1
    b.ne    .L_dxe_fallback

    ldr     w9,  [x8, #0x08]        /* TotalEntries */
    cmp     w9,  #1
    b.lo    .L_dxe_fallback

    ldr     w9,  [x8, #0x0C]        /* OkCount */
    cmp     w9,  #1
    b.lo    .L_dxe_fallback

    ldr     w9,  [x8, #0x20]        /* FirstErrIdx */
    cbz     w9,  .L_dxe_fallback

    /* BootShim already shared Global_SYNC -> skip duplicate HYP_ASSIGN */
    mov     w27, #DXE_DECISION_SKIP_DUPLICATE
    mov     x28, xzr
    mov     x29, xzr
    b       .L_write_report

.L_dxe_fallback:
    mov     w27, #DXE_DECISION_FALLBACK_CALLED
    mov     x28, xzr
    mov     x29, xzr
    cmp     w24, #1
    b.ne    .L_write_report         /* Do not emit SMC when running in EL2 */

    /* Construct HYP_ASSIGN(0x82600000, 1 MiB, HLOS -> {HLOS:RW, CDSP:RW}) @ 0xA7500100 */
    movz    x10, #(EMU_PROBE_SCRATCH_ADDR & 0xFFFF)
    movk    x10, #((EMU_PROBE_SCRATCH_ADDR >> 16) & 0xFFFF), lsl #16

    movz    x11, #0x0000
    movk    x11, #0x8260, lsl #16   /* 0x82600000 */
    movz    x12, #0x0000
    movk    x12, #0x0010, lsl #16   /* 0x00100000 */
    stp     x11, x12, [x10, #0x00]  /* ipa_list */

    mov     w11, #3                 /* VMID_HLOS */
    stp     w11, wzr, [x10, #0x10]  /* src_vm_list */

    /* dst[0] = {3, 6, 0, 0}, dst[1] = {0x1E, 6, 0, 0} */
    mov     w11, #3
    mov     w12, #6
    stp     w11, w12, [x10, #0x18]
    stp     xzr, xzr, [x10, #0x20]
    mov     w11, #0x1E
    stp     w11, w12, [x10, #0x30]
    stp     xzr, xzr, [x10, #0x38]

    /* indirect_args = { 4, scratch+0x18, 48, 0 } */
    mov     x11, #4
    add     x12, x10, #0x18
    stp     x11, x12, [x10, #0x48]
    mov     x11, #48
    stp     x11, xzr, [x10, #0x58]

    add     x11, x10, #0x40
    dc      cvac, x10
    dc      cvac, x11
    dsb     sy

    movz    x0,  #0x0C16
    movk    x0,  #0x4200, lsl #16
    movz    x1,  #0x1117
    mov     x2,  x10
    mov     x3,  #16
    add     x4,  x10, #0x10
    add     x5,  x10, #0x48
    mov     x6,  xzr
    mov     x7,  xzr
    smc     #0

    mov     x28, x0
    mov     x29, x1

.L_write_report:
    movz    x8,  #(EMU_PROBE_REPORT_ADDR & 0xFFFF)
    movk    x8,  #((EMU_PROBE_REPORT_ADDR >> 16) & 0xFFFF), lsl #16

    movz    w9,  #(PROBE_REPORT_MAGIC & 0xFFFF)
    movk    w9,  #((PROBE_REPORT_MAGIC >> 16) & 0xFFFF), lsl #16
    stp     w9,  w24, [x8, #0x00]   /* magic, current_el */
    str     x23, [x8, #0x08]        /* entry_pc */
    str     x19, [x8, #0x10]        /* x0 */
    str     x20, [x8, #0x18]        /* x1 */
    str     x21, [x8, #0x20]        /* x2 */
    str     x22, [x8, #0x28]        /* x3 */
    str     x25, [x8, #0x30]        /* sctlr_el1 */
    stp     w26, w27, [x8, #0x38]   /* fd_crc32, dxe_decision */
    str     x28, [x8, #0x40]        /* dxe_fallback_x0 */
    str     x29, [x8, #0x48]        /* dxe_fallback_x1 */

    add     x9,  x8, #0x40
    dc      cvac, x8
    dc      cvac, x9
    dsb     sy
    isb

    cmp     w24, #1
    b.ne    .L_exit_from_el2
    hvc     #EMU_PROBE_DONE_IMM
    b       .L_hang
.L_exit_from_el2:
    brk     #EMU_PROBE_DONE_IMM
.L_hang:
    wfi
    b       .L_hang
