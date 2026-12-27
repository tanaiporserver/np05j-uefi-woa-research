/*
 * vpu_c2_xlat.ld — Linker script for standalone in-binary SM8750 Android C2 HFIv2
 * Runtime Translator embedded directly inside qcdxkm8480.sys (dead Ved2Av1eHwl .text cave).
 *
 * All external addresses are accessed strictly via ARM64 PC-relative ADRP+LDR / BL,
 * so the resulting flat binary has ZERO absolute relocations and is 100% KASLR-safe!
 */
ENTRY(XlatOnWrite)

/* Exact VAs inside qcdxkm8480.sys (ImageBase = 0x140000000) */
PROVIDE(IAT_KeAcquireSpinLockRaiseToDpc = 0x1402c9168);
PROVIDE(IAT_KeReleaseSpinLock           = 0x1402c9170);
PROVIDE(IAT_KeInitializeSpinLock        = 0x1402c9190);
PROVIDE(IAT_ExAllocatePool2             = 0x1402c9390);
PROVIDE(IAT_DbgPrintEx                  = 0x1402c93e0);
PROVIDE(IAT_KeQueryPerformanceCounter   = 0x1402c9018);

/* Original entry trampolines placed in non-paged DxKmdAto slack */
PROVIDE(OrigWriteTramp                  = 0x140001144);
PROVIDE(OrigReadTramp                   = 0x140001164);

/* Non-paged qcdxkm8480 WPP ASCII logger (31f76e7f #12), DPC-safe */
PROVIDE(DxkmWppLog                      = 0x1400128a8);

/* Non-paged RW control block in .CRT+0x100 (Characteristics patched to 0xC8000040) */
PROVIDE(gXlatSlot                       = 0x1406ee100);

SECTIONS
{
    . = 0x1400ef100;

    .text : {
        *(.text.entry)
        *(.text*)
    }

    .rodata : ALIGN(16) {
        *(.rodata*)
    }

    /DISCARD/ : {
        *(.comment)
        *(.note*)
        *(.eh_frame*)
        *(.ARM*)
        *(.bss*)
        *(.data*)
        *(COMMON)
    }
}
