/*
 * arm64_chkstk.S — Standalone Windows ARM64 ABI runtime helpers:
 *   - __chkstk : standard 4 KiB stack guard-page prober (x15 = size / 16)
 *   - memcpy   : 64-byte NEON Q-register burst copy (optimal for Display_Reserved WC blits)
 *   - memmove  : overlap-safe forward/backward copy
 *   - memset   : 64-byte NEON Q-register burst fill
 * Avoids any dependency on vcruntime140.dll on clean Windows 11 ARM64 installs.
 */
    .text

    .globl __chkstk
    .p2align 2
__chkstk:
    cbz     x15, .Lchkstk_ret
    mov     x17, sp
    sub     x16, x17, x15, lsl #4
.Lchkstk_loop:
    sub     x17, x17, #4096
    cmp     x17, x16
    b.ls    .Lchkstk_last
    ldr     xzr, [x17]
    b       .Lchkstk_loop
.Lchkstk_last:
    ldr     xzr, [x16]
.Lchkstk_ret:
    ret

    /* void *memcpy(void *dst, const void *src, size_t n) */
    .globl memcpy
    .p2align 4
memcpy:
    mov     x3, x0
    cbz     x2, .Lmemcpy_done
    cmp     x2, #64
    b.lo    .Lmemcpy_16
.Lmemcpy_64_loop:
    ldp     q0, q1, [x1], #32
    ldp     q2, q3, [x1], #32
    stp     q0, q1, [x3], #32
    stp     q2, q3, [x3], #32
    sub     x2, x2, #64
    cmp     x2, #64
    b.hs    .Lmemcpy_64_loop
.Lmemcpy_16:
    cmp     x2, #16
    b.lo    .Lmemcpy_byte
.Lmemcpy_16_loop:
    ldr     q0, [x1], #16
    str     q0, [x3], #16
    sub     x2, x2, #16
    cmp     x2, #16
    b.hs    .Lmemcpy_16_loop
.Lmemcpy_byte:
    cbz     x2, .Lmemcpy_done
.Lmemcpy_byte_loop:
    ldrb    w4, [x1], #1
    strb    w4, [x3], #1
    subs    x2, x2, #1
    b.ne    .Lmemcpy_byte_loop
.Lmemcpy_done:
    ret

    /* void *memmove(void *dst, const void *src, size_t n) */
    .globl memmove
    .p2align 4
memmove:
    cmp     x0, x1
    b.ls    memcpy
    add     x4, x1, x2
    cmp     x0, x4
    b.hs    memcpy
    cbz     x2, .Lmemmove_done
    add     x3, x0, x2
    add     x1, x1, x2
.Lmemmove_back:
    ldrb    w4, [x1, #-1]!
    strb    w4, [x3, #-1]!
    subs    x2, x2, #1
    b.ne    .Lmemmove_back
.Lmemmove_done:
    ret

    /* void *memset(void *dst, int ch, size_t n) */
    .globl memset
    .p2align 4
memset:
    mov     x3, x0
    cbz     x2, .Lmemset_done
    dup     v0.16b, w1
    cmp     x2, #64
    b.lo    .Lmemset_16
.Lmemset_64_loop:
    stp     q0, q0, [x3], #32
    stp     q0, q0, [x3], #32
    sub     x2, x2, #64
    cmp     x2, #64
    b.hs    .Lmemset_64_loop
.Lmemset_16:
    cmp     x2, #16
    b.lo    .Lmemset_byte
.Lmemset_16_loop:
    str     q0, [x3], #16
    sub     x2, x2, #16
    cmp     x2, #16
    b.hs    .Lmemset_16_loop
.Lmemset_byte:
    cbz     x2, .Lmemset_done
.Lmemset_byte_loop:
    strb    w1, [x3], #1
    subs    x2, x2, #1
    b.ne    .Lmemset_byte_loop
.Lmemset_done:
    ret

    /* Force lld-link to 16-byte align IMAGE_DIRECTORY_ENTRY_IMPORT (.idata$2) inside .rdata */
    .section .idata$1,"dr"
    .p2align 4

