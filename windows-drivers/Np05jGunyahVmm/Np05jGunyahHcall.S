/*
 * Np05jGunyahHcall.S — Windows 11 ARM64 KPCR(x18)-Safe Gunyah EL2 HVC64 Wrappers
 * Target: Qualcomm SM8750P (NP05J, TZ.XF.5.29, VPAKALAAA)
 *
 * CRITICAL WINDOWS ARM64 ABI SAFETY (Observed @ PA 0x80002408 in hyp.img):
 *   1. Gunyah EL2 fast-path HVC entry executes `mrs x18, esr_el2`, clobbering x18
 *      (Windows ARM64 KPCR!) and fast-path return zeros x9..x17.
 *   2. Every wrapper saves x18 at [sp, #0], masks EL1 IRQ+FIQ (`msr daifset, #3`)
 *      BEFORE `hvc #0x60xx`, and RESTORES x18 BEFORE restoring DAIF (`msr daif`),
 *      so NO Windows ISR or FIQ can ever observe a clobbered KPCR!
 *   3. Note HCR_EL2.IMO=1 in EL2 ensures physical IRQs still preempt HVC #0x6065
 *      (vcpu_run) cleanly and return GUNYAH_VCPU_STATE_READY (0) to EL1.
 *   4. Unused input registers are explicitly zeroed per Gunyah ABI requirements
 *      (x4=0 on 0x601b/0x6065, x3=0 on 0x601c).
 */
    .text

/*
 * VOID Np05jGhHcallIdentify(OUT UINT64 Out[4]);
 * x0 = Out (ApiInfo, Flags0, Flags1, Flags2)
 */
    .globl Np05jGhHcallIdentify
    .p2align 2
    .seh_proc Np05jGhHcallIdentify
Np05jGhHcallIdentify:
    sub     sp, sp, #32
    .seh_stackalloc 32
    stp     x19, x20, [sp, #16]
    .seh_save_regp x19, 16
    .seh_endprologue

    mov     x19, x0
    mrs     x20, daif
    msr     daifset, #3
    str     x18, [sp, #0]
    mov     x0, xzr
    mov     x1, xzr
    mov     x2, xzr
    mov     x3, xzr
    mov     x4, xzr
    mov     x5, xzr
    mov     x6, xzr
    mov     x7, xzr
    hvc     #0x6000
    ldr     x18, [sp, #0]
    msr     daif, x20

    cbz     x19, .Lid_done
    stp     x0, x1, [x19, #0]
    stp     x2, x3, [x19, #16]
.Lid_done:
    .seh_startepilogue
    ldp     x19, x20, [sp, #16]
    .seh_save_regp x19, 16
    add     sp, sp, #32
    .seh_stackalloc 32
    .seh_endepilogue
    ret
    .seh_endproc

/*
 * UINT64 Np05jGhHcallMsgqSend(
 *   UINT64 TxCapId,      // x0
 *   UINT64 Size,         // x1
 *   const VOID *Buf,     // x2
 *   UINT32 SendFlags,    // w3
 *   UINT64 *NotFull      // x4 (optional)
 * );
 */
    .globl Np05jGhHcallMsgqSend
    .p2align 2
    .seh_proc Np05jGhHcallMsgqSend
Np05jGhHcallMsgqSend:
    sub     sp, sp, #32
    .seh_stackalloc 32
    stp     x19, x20, [sp, #16]
    .seh_save_regp x19, 16
    .seh_endprologue

    mov     x19, x4
    mov     w3, w3
    mrs     x20, daif
    msr     daifset, #3
    str     x18, [sp, #0]
    mov     x4, xzr
    mov     x5, xzr
    mov     x6, xzr
    mov     x7, xzr
    hvc     #0x601b
    ldr     x18, [sp, #0]
    msr     daif, x20

    cbz     x19, .Lms_done
    and     x1, x1, #1
    str     x1, [x19]
.Lms_done:
    .seh_startepilogue
    ldp     x19, x20, [sp, #16]
    .seh_save_regp x19, 16
    add     sp, sp, #32
    .seh_stackalloc 32
    .seh_endepilogue
    ret
    .seh_endproc

/*
 * UINT64 Np05jGhHcallMsgqRecv(
 *   UINT64 RxCapId,      // x0
 *   VOID *Buf,           // x1
 *   UINT64 MaxSize,      // x2
 *   UINT64 *RecvSize,    // x3 (optional)
 *   UINT64 *NotEmpty     // x4 (optional)
 * );
 */
    .globl Np05jGhHcallMsgqRecv
    .p2align 2
    .seh_proc Np05jGhHcallMsgqRecv
Np05jGhHcallMsgqRecv:
    sub     sp, sp, #48
    .seh_stackalloc 48
    stp     x19, x20, [sp, #16]
    .seh_save_regp x19, 16
    stp     x21, x22, [sp, #32]
    .seh_save_regp x21, 32
    .seh_endprologue

    mov     x19, x3
    mov     x20, x4
    mrs     x21, daif
    msr     daifset, #3
    str     x18, [sp, #0]
    mov     x3, xzr
    mov     x4, xzr
    mov     x5, xzr
    mov     x6, xzr
    mov     x7, xzr
    hvc     #0x601c
    ldr     x18, [sp, #0]
    msr     daif, x21

    cbz     x19, .Lmr_ne
    str     x1, [x19]
.Lmr_ne:
    cbz     x20, .Lmr_done
    and     x2, x2, #1
    str     x2, [x20]
.Lmr_done:
    .seh_startepilogue
    ldp     x21, x22, [sp, #32]
    .seh_save_regp x21, 32
    ldp     x19, x20, [sp, #16]
    .seh_save_regp x19, 16
    add     sp, sp, #48
    .seh_stackalloc 48
    .seh_endepilogue
    ret
    .seh_endproc

/*
 * UINT64 Np05jGhHcallDoorbellSend(
 *   UINT64 CapId,        // x0
 *   UINT64 FlagsMask,    // x1
 *   UINT64 *OldFlags     // x2 (optional)
 * );
 */
    .globl Np05jGhHcallDoorbellSend
    .p2align 2
    .seh_proc Np05jGhHcallDoorbellSend
Np05jGhHcallDoorbellSend:
    sub     sp, sp, #32
    .seh_stackalloc 32
    stp     x19, x20, [sp, #16]
    .seh_save_regp x19, 16
    .seh_endprologue

    mov     x19, x2
    mrs     x20, daif
    msr     daifset, #3
    str     x18, [sp, #0]
    mov     x2, xzr
    mov     x3, xzr
    mov     x4, xzr
    mov     x5, xzr
    mov     x6, xzr
    mov     x7, xzr
    hvc     #0x6012
    ldr     x18, [sp, #0]
    msr     daif, x20

    cbz     x19, .Ldb_done
    str     x1, [x19]
.Ldb_done:
    .seh_startepilogue
    ldp     x19, x20, [sp, #16]
    .seh_save_regp x19, 16
    add     sp, sp, #32
    .seh_stackalloc 32
    .seh_endepilogue
    ret
    .seh_endproc

/*
 * UINT64 Np05jGhHcallWdogManage(
 *   UINT64 WdogCapId,    // x0
 *   UINT64 Op            // x1 (0=FREEZE, 1=FREEZE_AND_RESET, 2=UNFREEZE)
 * );
 */
    .globl Np05jGhHcallWdogManage
    .p2align 2
    .seh_proc Np05jGhHcallWdogManage
Np05jGhHcallWdogManage:
    sub     sp, sp, #32
    .seh_stackalloc 32
    stp     x19, x20, [sp, #16]
    .seh_save_regp x19, 16
    .seh_endprologue

    mrs     x19, daif
    msr     daifset, #3
    str     x18, [sp, #0]
    mov     x2, xzr
    mov     x3, xzr
    mov     x4, xzr
    mov     x5, xzr
    mov     x6, xzr
    mov     x7, xzr
    hvc     #0x6063
    ldr     x18, [sp, #0]
    msr     daif, x19

    .seh_startepilogue
    ldp     x19, x20, [sp, #16]
    .seh_save_regp x19, 16
    add     sp, sp, #32
    .seh_stackalloc 32
    .seh_endepilogue
    ret
    .seh_endproc

/*
 * UINT64 Np05jGhHcallVcpuRun(
 *   UINT64 VcpuCapId,    // x0
 *   UINT64 ResumeData0,  // x1
 *   UINT64 ResumeData1,  // x2
 *   UINT64 ResumeData2,  // x3
 *   UINT64 OutResp[6]    // x4: [0]=err,[1]=state,[2]=suspend_state,[3..5]=state_data[0..2]
 * );
 * Exact SM8750 gh_proxy_sched.h:45-55 register contract!
 */
    .globl Np05jGhHcallVcpuRun
    .p2align 2
    .seh_proc Np05jGhHcallVcpuRun
Np05jGhHcallVcpuRun:
    sub     sp, sp, #32
    .seh_stackalloc 32
    stp     x19, x20, [sp, #16]
    .seh_save_regp x19, 16
    .seh_endprologue

    mov     x19, x4
    mrs     x20, daif
    msr     daifset, #3
    str     x18, [sp, #0]
    mov     x4, xzr
    mov     x5, xzr
    mov     x6, xzr
    mov     x7, xzr
    hvc     #0x6065
    ldr     x18, [sp, #0]
    msr     daif, x20

    cbz     x19, .Lvr_done
    stp     x0, x1, [x19, #0]
    stp     x2, x3, [x19, #16]
    stp     x4, x5, [x19, #32]
.Lvr_done:
    .seh_startepilogue
    ldp     x19, x20, [sp, #16]
    .seh_save_regp x19, 16
    add     sp, sp, #32
    .seh_stackalloc 32
    .seh_endepilogue
    ret
    .seh_endproc

/*
 * VOID Np05jGhCleanDcacheRange(VOID *Addr, UINT64 Size);
 * Cleans AND invalidates D-cache to Point of Coherency (dc civac + dsb sy + isb)
 * so Non-Cacheable Guest EL1 (MMU off) and Cached HLOS EL1 see coherent MEM_SHARE/MEM_LEND memory.
 */
    .globl Np05jGhCleanDcacheRange
    .p2align 2
    .seh_proc Np05jGhCleanDcacheRange
Np05jGhCleanDcacheRange:
    .seh_endprologue
    cbz     x1, .Ldc_done
    mrs     x2, ctr_el0
    ubfx    x2, x2, #16, #4
    mov     x3, #4
    lsl     x3, x3, x2
    sub     x4, x3, #1
    add     x1, x0, x1
    bic     x0, x0, x4
.Ldc_loop:
    cmp     x0, x1
    b.hs    .Ldc_barrier
    dc      civac, x0
    add     x0, x0, x3
    b       .Ldc_loop
.Ldc_barrier:
    dsb     sy
    isb
.Ldc_done:
    ret
    .seh_endproc

/* =========================================================================
 * Gunyah EL2 VirtIO-MMIO Backend Hypercalls (Observed in stock SM8750P gunyah_loader.ko)
 * Every wrapper saves x18(KPCR) with DAIF.IF=11 before HVC and restores x18 before DAIF.
 * ========================================================================= */

/* UINT64 Np05jGhHcallVirtioAssertVirq(UINT64 CapId, UINT64 NotifyStatus, UINT64 NotifyFlags); -> hvc #0x604e */
    .globl Np05jGhHcallVirtioAssertVirq
    .p2align 2
    .seh_proc Np05jGhHcallVirtioAssertVirq
Np05jGhHcallVirtioAssertVirq:
    sub     sp, sp, #32
    .seh_stackalloc 32
    stp     x19, x20, [sp, #16]
    .seh_save_regp x19, 16
    .seh_endprologue
    mrs     x19, daif
    msr     daifset, #3
    str     x18, [sp, #0]
    mov     x3, xzr
    mov     x4, xzr
    mov     x5, xzr
    mov     x6, xzr
    mov     x7, xzr
    hvc     #0x604e
    ldr     x18, [sp, #0]
    msr     daif, x19
    .seh_startepilogue
    ldp     x19, x20, [sp, #16]
    .seh_save_regp x19, 16
    add     sp, sp, #32
    .seh_stackalloc 32
    .seh_endepilogue
    ret
    .seh_endproc

/* UINT64 Np05jGhHcallVirtioSetDevFeatures(UINT64 CapId, UINT32 Sel, UINT32 Features); -> hvc #0x604f */
    .globl Np05jGhHcallVirtioSetDevFeatures
    .p2align 2
    .seh_proc Np05jGhHcallVirtioSetDevFeatures
Np05jGhHcallVirtioSetDevFeatures:
    sub     sp, sp, #32
    .seh_stackalloc 32
    stp     x19, x20, [sp, #16]
    .seh_save_regp x19, 16
    .seh_endprologue
    mov     w1, w1
    mov     w2, w2
    mrs     x19, daif
    msr     daifset, #3
    str     x18, [sp, #0]
    mov     x3, xzr
    mov     x4, xzr
    mov     x5, xzr
    mov     x6, xzr
    mov     x7, xzr
    hvc     #0x604f
    ldr     x18, [sp, #0]
    msr     daif, x19
    .seh_startepilogue
    ldp     x19, x20, [sp, #16]
    .seh_save_regp x19, 16
    add     sp, sp, #32
    .seh_stackalloc 32
    .seh_endepilogue
    ret
    .seh_endproc

/* UINT64 Np05jGhHcallVirtioSetQueueNumMax(UINT64 CapId, UINT32 QueueSel, UINT32 QueueNumMax); -> hvc #0x6050 */
    .globl Np05jGhHcallVirtioSetQueueNumMax
    .p2align 2
    .seh_proc Np05jGhHcallVirtioSetQueueNumMax
Np05jGhHcallVirtioSetQueueNumMax:
    sub     sp, sp, #32
    .seh_stackalloc 32
    stp     x19, x20, [sp, #16]
    .seh_save_regp x19, 16
    .seh_endprologue
    mov     w1, w1
    mov     w2, w2
    mrs     x19, daif
    msr     daifset, #3
    str     x18, [sp, #0]
    mov     x3, xzr
    mov     x4, xzr
    mov     x5, xzr
    mov     x6, xzr
    mov     x7, xzr
    hvc     #0x6050
    ldr     x18, [sp, #0]
    msr     daif, x19
    .seh_startepilogue
    ldp     x19, x20, [sp, #16]
    .seh_save_regp x19, 16
    add     sp, sp, #32
    .seh_stackalloc 32
    .seh_endepilogue
    ret
    .seh_endproc

/* UINT64 Np05jGhHcallVirtioGetDrvFeatures(UINT64 CapId, UINT32 Sel, UINT64 *OutFeatures); -> hvc #0x6051 */
    .globl Np05jGhHcallVirtioGetDrvFeatures
    .p2align 2
    .seh_proc Np05jGhHcallVirtioGetDrvFeatures
Np05jGhHcallVirtioGetDrvFeatures:
    sub     sp, sp, #32
    .seh_stackalloc 32
    stp     x19, x20, [sp, #16]
    .seh_save_regp x19, 16
    .seh_endprologue
    mov     x19, x2
    mov     w1, w1
    mrs     x20, daif
    msr     daifset, #3
    str     x18, [sp, #0]
    mov     x2, xzr
    mov     x3, xzr
    mov     x4, xzr
    mov     x5, xzr
    mov     x6, xzr
    mov     x7, xzr
    hvc     #0x6051
    ldr     x18, [sp, #0]
    msr     daif, x20
    cbz     x19, .Lvdf_done
    str     x1, [x19]
.Lvdf_done:
    .seh_startepilogue
    ldp     x19, x20, [sp, #16]
    .seh_save_regp x19, 16
    add     sp, sp, #32
    .seh_stackalloc 32
    .seh_endepilogue
    ret
    .seh_endproc

/* UINT64 Np05jGhHcallVirtioGetQueueInfo(UINT64 CapId, UINT32 QueueSel, UINT64 OutInfo[5]); -> hvc #0x6052 */
    .globl Np05jGhHcallVirtioGetQueueInfo
    .p2align 2
    .seh_proc Np05jGhHcallVirtioGetQueueInfo
Np05jGhHcallVirtioGetQueueInfo:
    sub     sp, sp, #32
    .seh_stackalloc 32
    stp     x19, x20, [sp, #16]
    .seh_save_regp x19, 16
    .seh_endprologue
    mov     x19, x2
    mov     w1, w1
    mrs     x20, daif
    msr     daifset, #3
    str     x18, [sp, #0]
    mov     x2, xzr
    mov     x3, xzr
    mov     x4, xzr
    mov     x5, xzr
    mov     x6, xzr
    mov     x7, xzr
    hvc     #0x6052
    ldr     x18, [sp, #0]
    msr     daif, x20
    cbz     x19, .Lvqi_done
    stp     x1, x2, [x19, #0]
    stp     x3, x4, [x19, #16]
    str     x5, [x19, #32]
.Lvqi_done:
    .seh_startepilogue
    ldp     x19, x20, [sp, #16]
    .seh_save_regp x19, 16
    add     sp, sp, #32
    .seh_stackalloc 32
    .seh_endepilogue
    ret
    .seh_endproc

/* UINT64 Np05jGhHcallVirtioGetNotification(UINT64 CapId, UINT64 *OutVqs, UINT64 *OutReason); -> hvc #0x6053 */
    .globl Np05jGhHcallVirtioGetNotification
    .p2align 2
    .seh_proc Np05jGhHcallVirtioGetNotification
Np05jGhHcallVirtioGetNotification:
    sub     sp, sp, #48
    .seh_stackalloc 48
    stp     x19, x20, [sp, #16]
    .seh_save_regp x19, 16
    stp     x21, x22, [sp, #32]
    .seh_save_regp x21, 32
    .seh_endprologue
    mov     x19, x1
    mov     x20, x2
    mrs     x21, daif
    msr     daifset, #3
    str     x18, [sp, #0]
    mov     x1, xzr
    mov     x2, xzr
    mov     x3, xzr
    mov     x4, xzr
    mov     x5, xzr
    mov     x6, xzr
    mov     x7, xzr
    hvc     #0x6053
    ldr     x18, [sp, #0]
    msr     daif, x21
    cbz     x19, .Lvgn_r
    str     x1, [x19]
.Lvgn_r:
    cbz     x20, .Lvgn_done
    str     x2, [x20]
.Lvgn_done:
    .seh_startepilogue
    ldp     x21, x22, [sp, #32]
    .seh_save_regp x21, 32
    ldp     x19, x20, [sp, #16]
    .seh_save_regp x19, 16
    add     sp, sp, #48
    .seh_stackalloc 48
    .seh_endepilogue
    ret
    .seh_endproc

/* UINT64 Np05jGhHcallVirtioAckReset(UINT64 CapId); -> hvc #0x6054 */
    .globl Np05jGhHcallVirtioAckReset
    .p2align 2
    .seh_proc Np05jGhHcallVirtioAckReset
Np05jGhHcallVirtioAckReset:
    sub     sp, sp, #32
    .seh_stackalloc 32
    stp     x19, x20, [sp, #16]
    .seh_save_regp x19, 16
    .seh_endprologue
    mrs     x19, daif
    msr     daifset, #3
    str     x18, [sp, #0]
    mov     x1, xzr
    mov     x2, xzr
    mov     x3, xzr
    mov     x4, xzr
    mov     x5, xzr
    mov     x6, xzr
    mov     x7, xzr
    hvc     #0x6054
    ldr     x18, [sp, #0]
    msr     daif, x19
    .seh_startepilogue
    ldp     x19, x20, [sp, #16]
    .seh_save_regp x19, 16
    add     sp, sp, #32
    .seh_stackalloc 32
    .seh_endepilogue
    ret
    .seh_endproc

/* UINT64 Np05jGhHcallVirtioUpdateStatus(UINT64 CapId, UINT32 Status); -> hvc #0x6055 */
    .globl Np05jGhHcallVirtioUpdateStatus
    .p2align 2
    .seh_proc Np05jGhHcallVirtioUpdateStatus
Np05jGhHcallVirtioUpdateStatus:
    sub     sp, sp, #32
    .seh_stackalloc 32
    stp     x19, x20, [sp, #16]
    .seh_save_regp x19, 16
    .seh_endprologue
    mov     w1, w1
    mrs     x19, daif
    msr     daifset, #3
    str     x18, [sp, #0]
    mov     x2, xzr
    mov     x3, xzr
    mov     x4, xzr
    mov     x5, xzr
    mov     x6, xzr
    mov     x7, xzr
    hvc     #0x6055
    ldr     x18, [sp, #0]
    msr     daif, x19
    .seh_startepilogue
    ldp     x19, x20, [sp, #16]
    .seh_save_regp x19, 16
    add     sp, sp, #32
    .seh_stackalloc 32
    .seh_endepilogue
    ret
    .seh_endproc
