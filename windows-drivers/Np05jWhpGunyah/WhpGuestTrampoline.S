/*
 * WhpGuestTrampoline.S — Cooperative ARM64 Guest BootShim for Drop-In WinHvPlatform.dll
 * Runs inside Gunyah EL2 Secondary VM (EL1, VMID=0x80+) at IPA 0x81F00000 (ImageOffset=0x1F00000).
 *
 * Valid 64-byte ARM64 Linux Image header ("ARM\x64" @ +0x38) so Gunyah RM VM_CONFIG_IMAGE(auth=0)
 * boots it natively while leaving Guest GPA 0x80000000..0x81EFFFFF 100% untouched for the WHP caller!
 *
 * On entry (x0 = RM-patched DTB IPA):
 *   1. Reads GH_WHP_REG_BLOCK (512 B) from MEM_SHARE Label 0x11 @ IPA 0x40003000.
 *   2. Records Active = 1 and IncomingDtbPa = x0 for host observability.
 *   3. Seeds VBAR_EL1, SP_EL1, MMU system regs (optional), and X0..X30 (except x16=PC).
 *   4. Branches cleanly (`br x16`) to WHvArm64RegisterPc!
 *   5. If Magic != "WHPR" or Pc == 0, cleanly executes PSCI_0_2_FN_SYSTEM_OFF (0x84000008).
 *
 * SPDX-License-Identifier: BSD-2-Clause-Patent
 */
    .text
    .section .text.boot, "ax"
    .global _start

_start:
    /* 64-byte ARM64 Linux Image Header (exact Gunyah RM requirement) */
    b       _trampoline_entry           /* +0x00: code0 */
    .word   0                           /* +0x04: code1 */
    .quad   0                           /* +0x08: text_offset = 0 */
    .quad   0x00010000                  /* +0x10: image_size = 64 KiB */
    .quad   0x0000000A                  /* +0x18: flags (LE, 4K pages, anywhere) */
    .quad   0                           /* +0x20: res2 */
    .quad   0                           /* +0x28: res3 */
    .quad   0                           /* +0x30: res4 */
    .ascii  "ARM\x64"                   /* +0x38: magic ("ARMd") */
    .word   0                           /* +0x3C: res5 */

.balign 64
_trampoline_entry:
    /* Preserve Gunyah RM's incoming DTB IPA (x0) in x17 */
    mov     x17, x0

    /* Load x16 = GH_WHP_REG_BLOCK_GPA (0x40003000) */
    movz    x16, #0x3000
    movk    x16, #0x4000, lsl #16

    /* Validate Magic == "WHPR" (0x52504857) */
    ldr     w1, [x16, #0x00]
    movz    w2, #0x4857
    movk    w2, #0x5250, lsl #16
    cmp     w1, w2
    b.ne    _psci_poweroff

    /* Mark trampoline active (+0x0C = 1) and record RM DTB PA (+0x58 = x17) */
    mov     w1, #1
    str     w1, [x16, #0x0C]
    str     x17, [x16, #0x58]
    dsb     sy

    /* Check target Pc (+0x10) != 0 */
    ldr     x15, [x16, #0x10]
    cbz     x15, _psci_poweroff

    /* Load Flags (+0x08) in w14 */
    ldr     w14, [x16, #0x08]

    /* Optional VBAR_EL1 (bit 1) */
    tbz     w14, #1, .Lskip_vbar
    ldr     x1, [x16, #0x50]
    msr     vbar_el1, x1
    isb
.Lskip_vbar:

    /* Optional SP_EL1 (bit 2) */
    tbz     w14, #2, .Lskip_sp
    ldr     x1, [x16, #0x18]
    mov     sp, x1
.Lskip_sp:

    /* Optional MMU regs (bit 0) */
    tbz     w14, #0, .Lskip_mmu
    ldr     x1, [x16, #0x48]
    msr     mair_el1, x1
    ldr     x1, [x16, #0x30]
    msr     tcr_el1, x1
    ldr     x1, [x16, #0x38]
    msr     ttbr0_el1, x1
    ldr     x1, [x16, #0x40]
    msr     ttbr1_el1, x1
    isb
    ldr     x1, [x16, #0x28]
    msr     sctlr_el1, x1
    dsb     sy
    isb
.Lskip_mmu:

    /* Load X18..X30 from RegBlock.X[18..30] (+0x60 + idx*8) */
    ldp     x18, x19, [x16, #0x0F0]
    ldp     x20, x21, [x16, #0x100]
    ldp     x22, x23, [x16, #0x110]
    ldp     x24, x25, [x16, #0x120]
    ldp     x26, x27, [x16, #0x130]
    ldp     x28, x29, [x16, #0x140]
    ldr     x30,      [x16, #0x150]

    /* Load X0..X13 */
    ldp     x0,  x1,  [x16, #0x060]
    ldp     x2,  x3,  [x16, #0x070]
    ldp     x4,  x5,  [x16, #0x080]
    ldp     x6,  x7,  [x16, #0x090]
    ldp     x8,  x9,  [x16, #0x0A0]
    ldp     x10, x11, [x16, #0x0B0]
    ldp     x12, x13, [x16, #0x0C0]

    /* If PASS_DTB_X0 (bit 3) is set and seeded X0 == 0, pass incoming Gunyah RM DTB PA */
    tbz     w14, #3, .Lkeep_x0
    cbnz    x0, .Lkeep_x0
    mov     x0, x17
.Lkeep_x0:

    /* Load X14, X15 (x16 still holds RegBlock base), then load Pc into x16 and jump! */
    mov     x17, x16
    ldp     x14, x15, [x17, #0x0D0]
    ldr     x16, [x17, #0x010]          /* x16 = Target Pc */
    ldr     x17, [x17, #0x0E8]          /* x17 = RegBlock.X[17] */
    br      x16

_psci_poweroff:
    movz    x0, #0x0008
    movk    x0, #0x8400, lsl #16        /* PSCI_0_2_FN_SYSTEM_OFF */
    smc     #0
    wfi
    b       _psci_poweroff
