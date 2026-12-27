/*
 * vpu_dp_xlat_187_3.ld — Linker script for standalone in-binary SM8750P on Adreno v2026.12.1 (32.0.187.1 -> 32.0.187.103):
 *   1) Iris VPU35 Android C2 HFIv2 Multi-Codec Translator (vpu_c2_xlat.o, compiled with -DQCDX_187_1)
 *   2) MDSS Modern Standby GSIV 0x73 Anti-Storm Guard (vpu_c2_xlat.o)
 *   3) 3nm QMP USB3+DP Combo PHY HAL + Multi-Orient ACPI HPD + InitPanelParser (dp_phy_3nm_xlat.o)
 * Placed in appended PE section #13 (.xlat @ VA 0x140988000, non-paged RX 0x68000020).
 *
 * 187_v3 fix (per static_kaslr_audit.md BUG #2):
 *   gDpXmlConnType = 0x1405e8ce8 (was wrongly 0x1405f5538 inside Display1I2C1Info+0x48!)
 *   gDpXmlColorFmt = 0x1405e8cec (was wrongly 0x1405f553c!)
 *
 * All external addresses are accessed strictly via ARM64 PC-relative ADRP+LDR / BL,
 * so the resulting flat binary has ZERO absolute relocations and is 100% KASLR-safe!
 */
ENTRY(XlatOnWrite)

/* Exact IAT VAs inside STOCK 32.0.187.1 qcdxkm8480.sys (ImageBase = 0x140000000) */
PROVIDE(IAT_KeQueryPerformanceCounter     = 0x1402cc000);
PROVIDE(IAT_KeGetCurrentIrql              = 0x1402cc020);
PROVIDE(IAT_KeAcquireSpinLockRaiseToDpc   = 0x1402cc168);
PROVIDE(IAT_KeReleaseSpinLock             = 0x1402cc170);
PROVIDE(IAT_KeInitializeSpinLock          = 0x1402cc190);
PROVIDE(IAT_EtwRegister                   = 0x1402cc2c8);
PROVIDE(IAT_KeWaitForSingleObject         = 0x1402cc360);
PROVIDE(IAT_KeInitializeEvent             = 0x1402cc380);
PROVIDE(IAT_ExAllocatePool2               = 0x1402cc390);
PROVIDE(IAT_MmMapLockedPagesSpecifyCache  = 0x1402cc3c8);
PROVIDE(IAT_DbgPrintEx                    = 0x1402cc400);
PROVIDE(IAT_IoBuildDeviceIoControlRequest = 0x1402cc410);
PROVIDE(IAT_KeSetTimer                    = 0x1402cc440);
PROVIDE(IAT_KeCancelTimer                 = 0x1402cc458);
PROVIDE(IAT_KeInitializeDpc               = 0x1402cc4c0);
PROVIDE(IAT_KeInitializeTimer             = 0x1402cc4c8);
PROVIDE(IAT_IofCallDriver                 = 0x1402cc560);
PROVIDE(IAT_IoGetDeviceObjectPointer      = 0x1402cc578);
PROVIDE(IAT_RtlInitUnicodeString          = 0x1402cc580);
PROVIDE(IAT_ObfDereferenceObject          = 0x1402cc588);
PROVIDE(IAT_MmAllocatePagesForMdlEx       = 0x1402cc5a0);
PROVIDE(IAT_ExFreePoolWithTag             = 0x1402cc678);

/* Internal KMD Functions (32.0.187.1, 100% verified) */
PROVIDE(OrigVedPilUnload                  = 0x140808fc8);
PROVIDE(OrigVedInitVideoCore              = 0x140809158);
PROVIDE(OrigVedDeInitVideoCore            = 0x14080bf50);
PROVIDE(OrigVedProcessInterrupts          = 0x140085de8);
PROVIDE(OrigVidlibDecodeAndClearIntr      = 0x140072fa8);
PROVIDE(OrigVedFaultDump                  = 0x1400a4fe0);
PROVIDE(DxkmWppLog                        = 0x1400128a8);
PROVIDE(OrigDisplayDecodeAndClearIntr     = 0x1400531c8);
PROVIDE(OrigMdpInterruptGet               = 0x140140280);
PROVIDE(OrigMdpInterruptClear             = 0x1401406a8);
PROVIDE(OrigExtDispInterruptClear         = 0x1401356a8);
PROVIDE(OrigHalMdpCheckIntfValid          = 0x14017cdc0);
PROVIDE(OrigHalMdpGetIntfBaseOffset       = 0x14017bb28);
PROVIDE(OrigMdpSetHpdInfo                 = 0x1401364e8);
PROVIDE(OrigInitPanelParser               = 0x1401a4d78);

/* Original entry trampolines placed in non-paged DxKmdAto slack (0x10e0..0x11f0) */
PROVIDE(OrigWriteTramp                    = 0x140001144);
PROVIDE(OrigReadTramp                     = 0x140001164);
PROVIDE(OrigVedDecodeTramp                = 0x140001184);

/* Non-paged RW control blocks in .CRT (Characteristics patched to 0xC8000040, VSize=0x1F0) */
PROVIDE(gXlatSlot                         = 0x14071b100);
PROVIDE(gDpXlatSlot                       = 0x14071b140);

/* Verified 32.0.187.1 Global Data Pointers (all 7 verified against XML_TagDefType & XREFs) */
PROVIDE(gMdssBasePtr                      = 0x1405c3c08);
PROVIDE(gDpPhyBasePtr                     = 0x1405c3c20);
PROVIDE(gDispClkCtxPtr                    = 0x1407084f0);
PROVIDE(gQdiDisp1PowerState               = 0x140658744);
PROVIDE(gQdiDisp1PoweredOff               = 0x140663090);
PROVIDE(gDpXmlConnType                    = 0x1405e8ce8);
PROVIDE(gDpXmlColorFmt                    = 0x1405e8cec);

SECTIONS
{
    . = 0x140988000;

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
