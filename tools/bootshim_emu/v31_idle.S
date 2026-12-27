/* Standalone QEMU virt guest. Back the RPMh IPA with one read-only test
 * page. All fixture writes use the separate normal RAM alias. */
.section .text.boot, "ax"
.global _start
_start:
    mrs x0, CurrentEL
    cmp x0,#8
    b.ne fail
    ldr x0,=0x40600000
    ldr x1,=0x40601003
    str x1,[x0]
    ldr x1,=0x400007fd
    str x1,[x0,#8]
    ldr x1,=0x40602003
    str x1,[x0,#0x1308]
    ldr x1,=0x4070077f
    str x1,[x0,#0x2f80]
    dsb sy
    msr vttbr_el2,x0
    ldr x1,=0x80023559
    msr vtcr_el2,x1
    mov x1,#3
    msr cnthctl_el2,x1
    msr cntvoff_el2,xzr
    mov x1,#0x80000000
    orr x1,x1,#1
    msr hcr_el2,x1
    isb
    tlbi vmalls12e1is
    dsb ish
    isb
    ldr x1,=0x40500000
    msr sp_el1,x1
    mov x1,#0x3c5
    msr spsr_el2,x1
    adr x1,guest
    msr elr_el2,x1
    eret
guest:
    mrs x0,CurrentEL
    cmp x0,#4
    b.ne fail
    bl main
    cbnz x0,returncode
    adr x1,pass
    mov x0,#4
    hlt #0xf000
    mov x0,#0
returncode:
    mov x2,x0
    b finish
fail:
    mov x2,#1
finish:
    ldr x1,=0x40400000
    ldr x0,=0x20026
    stp x0,x2,[x1]
    mov x0,#0x20
    hlt #0xf000
    b .
pass:
    .asciz "PASS coord EL1\n"
    .balign 4
