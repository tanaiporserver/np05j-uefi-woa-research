/*
 * vpu_c2_xlat_xlat.ld — Linker script for standalone in-binary SM8750 Android C2 HFIv2
 * Multi-Codec (H.264 + VP9 + HEVC + AV1) Runtime Translator placed in appended
 * PE section #13 (.xlat @ VA 0x14095A000, non-paged RX 0x68000020).
 *
 * All external addresses are accessed strictly via ARM64 PC-relative ADRP+LDR / BL,
 * so the resulting flat binary has ZERO absolute relocations and is 100% KASLR-safe!
 */
ENTRY(XlatOnWrite)

/* Exact VAs inside qcdxkm8480.sys (ImageBase = 0x140000000) */
PROVIDE(IAT_KeGetCurrentIrql            = 0x1402c9010);
PROVIDE(IAT_KeQueryPerformanceCounter   = 0x1402c9018);
PROVIDE(IAT_KeAcquireSpinLockRaiseToDpc = 0x1402c9168);
PROVIDE(IAT_KeReleaseSpinLock           = 0x1402c9170);
PROVIDE(IAT_KeInitializeSpinLock        = 0x1402c9190);
PROVIDE(IAT_MmMapLockedPagesSpecifyCache = 0x1402c9378);
PROVIDE(IAT_ExAllocatePool2             = 0x1402c9390);
PROVIDE(IAT_DbgPrintEx                  = 0x1402c93e0);

/* Original entry trampolines placed in non-paged DxKmdAto slack */
PROVIDE(OrigWriteTramp                  = 0x140001144);
PROVIDE(OrigReadTramp                   = 0x140001164);

/* Non-paged qcdxkm8480 WPP ASCII logger (31f76e7f #12), DPC-safe */
PROVIDE(DxkmWppLog                      = 0x1400128a8);

/* Non-paged RW control block in .CRT+0x100 (Characteristics patched to 0xC8000040) */
PROVIDE(gXlatSlot                       = 0x1406ee100);

/* Display / MDSS Standby GSIV 0x73 Anti-Storm Guard symbols (all non-paged .text/.data) */
PROVIDE(OrigDisplayDecodeAndClearIntr   = 0x140052d58);
PROVIDE(OrigMdpInterruptGet             = 0x14013fdd8);
PROVIDE(OrigMdpInterruptClear           = 0x140140200);
PROVIDE(OrigExtDispInterruptClear       = 0x140135258);
PROVIDE(OrigHalMdpCheckIntfValid        = 0x14017be80);
PROVIDE(OrigHalMdpGetIntfBaseOffset     = 0x14017abe8);
PROVIDE(gMdssBasePtr                    = 0x140597a88);
PROVIDE(gDispClkCtxPtr                  = 0x1406dc190);
PROVIDE(gQdiDisp1PowerState             = 0x14062c3e4);
PROVIDE(gQdiDisp1PoweredOff             = 0x140636d30);

SECTIONS
{
    . = 0x14095a000;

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
