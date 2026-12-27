/**
  GunyahHcall.S — Sanctioned NS-EL1 -> Gunyah EL2 HVC64 Hypercall Wrappers
  Target: Qualcomm SM8750 / Pakala (NP05J) Gunyah Hypervisor (API v1)

  CRITICAL ABI RULE (verified in gunyah_el2_core.bin @ 0x80002408 & gh_msgq.ko):
    Gunyah EL2 exception entry executes `mrs x18, esr_el2` BEFORE saving guest
    registers, and fast-path return @ 0x800037f8 wipes x9..x17.
    Therefore every HVC64 wrapper MUST save/restore x18 (and callee-saved regs)
    around `hvc #0x60xx`, and explicitly zero unused argument registers
    (especially x4=0 on 0x601b msgqueue_send and x3=0 on 0x601c msgqueue_receive).

  Uses <AsmMacroLib.h> ASM_FUNC() for clean CLANGPDB COFF/PE assembly.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <AsmMacroLib.h>

/**
  VOID
  EFIAPI
  GunyahHcallIdentify (
    OUT GUNYAH_IDENTIFY_RESULT *Out   // x0: 32 bytes (ApiInfo, Flags0, Flags1, Flags2)
    );
  HVC #0x6000 (hypervisor_identify @ PA 0x800188e0)
**/
ASM_FUNC(GunyahHcallIdentify)
  stp   x18, x19, [sp, #-16]!
  mov   x19, x0
  mov   x0, xzr
  mov   x1, xzr
  mov   x2, xzr
  mov   x3, xzr
  mov   x4, xzr
  mov   x5, xzr
  mov   x6, xzr
  mov   x7, xzr
  hvc   #0x6000
  cbz   x19, 1f
  stp   x0, x1, [x19, #0]
  stp   x2, x3, [x19, #16]
1:
  ldp   x18, x19, [sp], #16
  ret

/**
  UINT64
  EFIAPI
  GunyahHcallMsgqSend (
    IN  UINT64       TxCapId,     // x0
    IN  UINT64       Size,        // x1 (1..240 bytes)
    IN  CONST VOID  *Buf,         // x2
    IN  UINT32       SendFlags,   // w3 (bit 0 = PUSH)
    OUT UINT64      *NotFull      // x4 (optional)
    );
  HVC #0x601b (msgqueue_send @ PA 0x80019f70) -> forces x4 = 0!
**/
ASM_FUNC(GunyahHcallMsgqSend)
  stp   x18, x19, [sp, #-16]!
  mov   x19, x4                        /* save optional NotFull output pointer */
  mov   w3, w3                         /* zero-extend SendFlags (u32) */
  mov   x4, xzr                        /* MUST be 0 (0x80019fb4 rejects != 0) */
  mov   x5, xzr
  mov   x6, xzr
  mov   x7, xzr
  hvc   #0x601b
  cbz   x19, 1f
  and   x1, x1, #1
  str   x1, [x19]
1:
  ldp   x18, x19, [sp], #16
  ret

/**
  UINT64
  EFIAPI
  GunyahHcallMsgqRecv (
    IN  UINT64   RxCapId,    // x0
    OUT VOID    *Buf,        // x1 (240-byte buffer)
    IN  UINT64   MaxSize,    // x2 (<= 240 bytes)
    OUT UINT64  *RecvSize,   // x3 (optional)
    OUT UINT64  *NotEmpty    // x4 (optional)
    );
  HVC #0x601c (msgqueue_receive @ PA 0x8001a090) -> forces x3 = 0!
**/
ASM_FUNC(GunyahHcallMsgqRecv)
  stp   x18, x19, [sp, #-32]!
  stp   x20, x21, [sp, #16]
  mov   x19, x3                        /* save optional RecvSize pointer */
  mov   x20, x4                        /* save optional NotEmpty pointer */
  mov   x3, xzr                        /* MUST be 0 (0x8001a0d4 rejects != 0) */
  mov   x4, xzr
  mov   x5, xzr
  mov   x6, xzr
  mov   x7, xzr
  hvc   #0x601c
  cbz   x19, 1f
  str   x1, [x19]
1:
  cbz   x20, 2f
  and   x2, x2, #1
  str   x2, [x20]
2:
  ldp   x20, x21, [sp, #16]
  ldp   x18, x19, [sp], #32
  ret

/**
  UINT64
  EFIAPI
  GunyahHcallDoorbellSend (
    IN  UINT64   CapId,      // x0
    IN  UINT64   FlagsMask,  // x1
    OUT UINT64  *OldFlags    // x2 (optional)
    );
  HVC #0x6012 (doorbell_send @ PA 0x80019850)
**/
ASM_FUNC(GunyahHcallDoorbellSend)
  stp   x18, x19, [sp, #-16]!
  mov   x19, x2
  mov   x2, xzr
  mov   x3, xzr
  mov   x4, xzr
  mov   x5, xzr
  mov   x6, xzr
  mov   x7, xzr
  hvc   #0x6012
  cbz   x19, 1f
  str   x1, [x19]
1:
  ldp   x18, x19, [sp], #16
  ret
