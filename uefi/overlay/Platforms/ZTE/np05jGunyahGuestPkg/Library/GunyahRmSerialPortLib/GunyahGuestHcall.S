/*
 * GunyahGuestHcall.S — Guest EL1 Gunyah HVC64 & PSCI SMC Wrappers (CLANGPDB AArch64)
 * NOTE: Gunyah EL2 fast-path return clears x9..x17; preserve output pointers in x19..x20!
 * SPDX-License-Identifier: BSD-2-Clause-Patent
 */
#include <AsmMacroLib.h>

/* VOID GunyahGuestHcallIdentify(OUT UINT64 Out[4]); */
ASM_FUNC (GunyahGuestHcallIdentify)
    stp     x19, x20, [sp, #-16]!
    mov     x19, x0
    mov     x0, xzr
    mov     x1, xzr
    mov     x2, xzr
    mov     x3, xzr
    mov     x4, xzr
    mov     x5, xzr
    mov     x6, xzr
    mov     x7, xzr
    hvc     #0x6000
    cbz     x19, 1f
    stp     x0, x1, [x19, #0]
    stp     x2, x3, [x19, #16]
1:  ldp     x19, x20, [sp], #16
    ret

/* UINT64 GunyahGuestHcallMsgqSend(UINT64 TxCap, UINT64 Size, const VOID *Buf, UINT32 Flags, UINT64 *NotFull); */
ASM_FUNC (GunyahGuestHcallMsgqSend)
    stp     x19, x20, [sp, #-16]!
    mov     x19, x4
    mov     w3, w3
    mov     x4, xzr
    mov     x5, xzr
    mov     x6, xzr
    mov     x7, xzr
    hvc     #0x601b
    cbz     x19, 1f
    and     x1, x1, #1
    str     x1, [x19]
1:  ldp     x19, x20, [sp], #16
    ret

/* UINT64 GunyahGuestHcallMsgqRecv(UINT64 RxCap, VOID *Buf, UINT64 MaxSize, UINT64 *RecvSize, UINT64 *NotEmpty); */
ASM_FUNC (GunyahGuestHcallMsgqRecv)
    stp     x19, x20, [sp, #-16]!
    mov     x19, x3
    mov     x20, x4
    mov     x3, xzr
    mov     x4, xzr
    mov     x5, xzr
    mov     x6, xzr
    mov     x7, xzr
    hvc     #0x601c
    cbz     x19, 1f
    str     x1, [x19]
1:  cbz     x20, 2f
    and     x2, x2, #1
    str     x2, [x20]
2:  ldp     x19, x20, [sp], #16
    ret

/* VOID GunyahGuestPsciSystemOff(VOID); */
ASM_FUNC (GunyahGuestPsciSystemOff)
    movz    x0, #0x0008
    movk    x0, #0x8400, lsl #16   /* PSCI_0_2_FN_SYSTEM_OFF = 0x84000008 */
    mov     x1, xzr
    mov     x2, xzr
    mov     x3, xzr
    smc     #0
1:  wfi
    b       1b
