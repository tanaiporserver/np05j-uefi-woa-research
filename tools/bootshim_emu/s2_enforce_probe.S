#include "emu_config.h"

.section .text.probe, "ax"
.global _probe_head
_probe_head:
    b       _s2_entry

.org 0x28
    .ascii  "_FVH"

.org 0x100
_s2_entry:
    movz    x19, #0x0000
    movk    x19, #0x8260, lsl #16   /* x19 = Global_SYNC 0x82600000 */

    movz    x20, #(EMU_PROBE_REPORT_ADDR & 0xFFFF)
    movk    x20, #((EMU_PROBE_REPORT_ADDR >> 16) & 0xFFFF), lsl #16

    movz    x21, #(EMU_PROBE_SCRATCH_ADDR & 0xFFFF)
    movk    x21, #((EMU_PROBE_SCRATCH_ADDR >> 16) & 0xFFFF), lsl #16

    /* 1. Initial RW test on Global_SYNC */
    movz    x8,  #0xDEF0
    movk    x8,  #0x9ABC, lsl #16
    movk    x8,  #0x5678, lsl #32
    movk    x8,  #0x1234, lsl #48
    str     x8,  [x19]
    dsb     sy
    ldr     x9,  [x19]
    mov     w22, #0
    cmp     x8,  x9
    b.ne    1f
    hvc     #EMU_FAULT_QUERY_IMM
    cbnz    x0,  1f
    mov     w22, #1
1:
    str     w22, [x20, #0x04]       /* rw_init_ok */

    /* 2. Downgrade HLOS to RO: HYP_ASSIGN(0x82600000, 1M, {3,0x1e} -> {3:4(R), 0x1e:6(RW)}) */
    mov     x10, x19
    movz    x11, #0x0000
    movk    x11, #0x0010, lsl #16
    stp     x10, x11, [x21, #0x00]
    mov     w10, #3
    mov     w11, #0x1E
    stp     w10, w11, [x21, #0x10]
    /* dst[0]={3,4,0,0}, dst[1]={0x1e,6,0,0} */
    mov     w10, #3
    mov     w11, #4
    stp     w10, w11, [x21, #0x18]
    stp     xzr, xzr, [x21, #0x20]
    mov     w10, #0x1E
    mov     w11, #6
    stp     w10, w11, [x21, #0x30]
    stp     xzr, xzr, [x21, #0x38]
    /* indirect = {8, scratch+0x18, 48, 0} */
    mov     x10, #8
    add     x11, x21, #0x18
    stp     x10, x11, [x21, #0x48]
    mov     x10, #48
    stp     x10, xzr, [x21, #0x58]
    dsb     sy

    movz    x0,  #0x0C16
    movk    x0,  #0x4200, lsl #16
    movz    x1,  #0x1117
    mov     x2,  x21
    mov     x3,  #16
    add     x4,  x21, #0x10
    add     x5,  x21, #0x48
    mov     x6,  xzr
    mov     x7,  xzr
    smc     #0

    /* RO read should succeed */
    hvc     #EMU_FAULT_QUERY_IMM
    mov     w23, w0                 /* fault_cnt before RO read */
    ldr     x9,  [x19]
    hvc     #EMU_FAULT_QUERY_IMM
    mov     w10, #0
    cmp     w0,  w23
    b.ne    2f
    cmp     x9,  x8
    b.ne    2f
    mov     w10, #1
2:
    str     w10, [x20, #0x08]       /* ro_read_ok */

    /* RO write must trap Stage-2 permission fault DFSC=0x0F */
    movz    x11, #0x0001
    movk    x11, #0xDEAD, lsl #48
    str     x11, [x19]
    dsb     sy
    hvc     #EMU_FAULT_QUERY_IMM
    str     w1,  [x20, #0x0C]       /* ro_write_dfsc */
    str     x2,  [x20, #0x10]       /* ro_write_ipa */

    /* 3. Lend exclusively to CDSP: HYP_ASSIGN(0x82600000, 1M, {3,0x1e} -> {0x1e:6}) */
    mov     w10, #3
    mov     w11, #0x1E
    stp     w10, w11, [x21, #0x10]
    mov     w10, #0x1E
    mov     w11, #6
    stp     w10, w11, [x21, #0x18]
    stp     xzr, xzr, [x21, #0x20]
    mov     x10, #8
    add     x11, x21, #0x18
    stp     x10, x11, [x21, #0x48]
    mov     x10, #24
    stp     x10, xzr, [x21, #0x58]
    dsb     sy

    movz    x0,  #0x0C16
    movk    x0,  #0x4200, lsl #16
    movz    x1,  #0x1117
    mov     x2,  x21
    mov     x3,  #16
    add     x4,  x21, #0x10
    add     x5,  x21, #0x48
    mov     x6,  xzr
    mov     x7,  xzr
    smc     #0

    /* Unmapped read must trap Stage-2 translation fault DFSC=0x07 */
    ldr     x9,  [x19]
    dsb     sy
    hvc     #EMU_FAULT_QUERY_IMM
    str     w1,  [x20, #0x18]       /* unmap_read_dfsc */
    str     x2,  [x20, #0x20]       /* unmap_read_ipa */

    /* 4. Reclaim RW share: HYP_ASSIGN(0x82600000, 1M, {0x1e} -> {3:6, 0x1e:6}) */
    mov     w10, #0x1E
    stp     w10, wzr, [x21, #0x10]
    mov     w10, #3
    mov     w11, #6
    stp     w10, w11, [x21, #0x18]
    stp     xzr, xzr, [x21, #0x20]
    mov     w10, #0x1E
    stp     w10, w11, [x21, #0x30]
    stp     xzr, xzr, [x21, #0x38]
    mov     x10, #4
    add     x11, x21, #0x18
    stp     x10, x11, [x21, #0x48]
    mov     x10, #48
    stp     x10, xzr, [x21, #0x58]
    dsb     sy

    movz    x0,  #0x0C16
    movk    x0,  #0x4200, lsl #16
    movz    x1,  #0x1117
    mov     x2,  x21
    mov     x3,  #16
    add     x4,  x21, #0x10
    add     x5,  x21, #0x48
    mov     x6,  xzr
    mov     x7,  xzr
    smc     #0

    hvc     #EMU_FAULT_QUERY_IMM
    mov     w23, w0
    movz    x8,  #0x8750
    movk    x8,  #0x0000, lsl #16
    movk    x8,  #0xBABE, lsl #32
    movk    x8,  #0xCAFE, lsl #48
    str     x8,  [x19]
    dsb     sy
    ldr     x9,  [x19]
    hvc     #EMU_FAULT_QUERY_IMM
    mov     w10, #0
    cmp     w0,  w23
    b.ne    3f
    cmp     x8,  x9
    b.ne    3f
    mov     w10, #1
3:
    str     w10, [x20, #0x1C]       /* reclaim_rw_ok */

    /* 5. Legacy assign 0x42000c1a -> x0=-2, x1=0x4c */
    movz    x0,  #0x0C1A
    movk    x0,  #0x4200, lsl #16
    mov     x1,  #0x115
    mov     x2,  xzr
    mov     x3,  xzr
    mov     x4,  xzr
    mov     x5,  xzr
    smc     #0
    str     x0,  [x20, #0x28]       /* legacy_assign_x0 */
    str     x1,  [x20, #0x30]       /* legacy_assign_x1 */

    /* 6. ShmBridge Create (0x42000c1e) & Delete (0x42000c1d) */
    movz    x0,  #0x0C1E
    movk    x0,  #0x4200, lsl #16
    mov     x1,  #4
    mov     x2,  xzr
    mov     x3,  xzr
    smc     #0
    mov     x24, x1
    str     x24, [x20, #0x38]       /* shm_handle */

    movz    x0,  #0x0C1D
    movk    x0,  #0x4200, lsl #16
    mov     x1,  #1
    mov     x2,  x24
    smc     #0
    str     x0,  [x20, #0x40]       /* shm_del_x0 */

    /* 7. Stubbed SMC 0x42000c17 -> -3 */
    movz    x0,  #0x0C17
    movk    x0,  #0x4200, lsl #16
    mov     x1,  xzr
    smc     #0
    str     x0,  [x20, #0x48]       /* stub_smc_x0 */

    /* 8. HVC64 fast-path #0x6000 -> -1 */
    hvc     #0x6000
    str     x0,  [x20, #0x50]       /* hvc_rm_x0 */

    /* 9. SMMU_APP Strict_Virtualization test on SMR[6] (CDSP SID 0x0C00 @ 0x15000818) */
    movz    x10, #0x0818
    movk    x10, #0x1500, lsl #16
    ldr     w9,  [x10]
    str     wzr, [x10]
    dsb     sy
    ldr     w11, [x10]
    mov     w12, #0
    cmp     w9,  w11
    b.ne    4f
    cbz     w9,  4f
    mov     w12, #1
4:
    str     w12, [x20, #0x58]       /* smmu_strict_blocked */

    /* 10. SMMU_GFX GDSC-off read fault @ 0x03DA0020 */
    hvc     #EMU_FAULT_QUERY_IMM
    mov     w25, w0
    movz    x10, #0x0020
    movk    x10, #0x03DA, lsl #16
    ldr     w9,  [x10]
    dsb     sy
    hvc     #EMU_FAULT_QUERY_IMM
    sub     w0,  w0, w25
    str     w0,  [x20, #0x5C]       /* gfx_gdsc_fault_cnt */
    str     w1,  [x20, #0x60]       /* gfx_gdsc_dfsc */

    /* 11. Magic and finish */
    movz    w9,  #(S2_ENFORCE_MAGIC & 0xFFFF)
    movk    w9,  #((S2_ENFORCE_MAGIC >> 16) & 0xFFFF), lsl #16
    str     w9,  [x20, #0x00]

    add     x9,  x20, #0x40
    dc      cvac, x20
    dc      cvac, x9
    dsb     sy
    isb

    hvc     #EMU_PROBE_DONE_IMM
5:
    wfi
    b       5b
