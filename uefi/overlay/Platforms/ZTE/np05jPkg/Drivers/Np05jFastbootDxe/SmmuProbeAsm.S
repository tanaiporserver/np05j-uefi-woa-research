#------------------------------------------------------------------------------
# SmmuProbeAsm.S — Single-instruction AArch64 fault-trappable MMIO probe
# helpers for Stage A apps_smmu@0x15000000 EL1 probing on SM8750 (NP05J).
#
# Each faulting instruction is preceded by a global symbol so the registered
# EFI_CPU_ARCH_PROTOCOL synchronous exception handler can match ELR exactly
# (EC == 0x25 Data Abort), inject 0xDEADFA07 for reads, and advance ELR += 4.
#
# SPDX-License-Identifier: BSD-2-Clause-Patent
#------------------------------------------------------------------------------

#include <AsmMacroLib.h>

.global ASM_PFX(SmmuSafeRead32FaultPc)
.global ASM_PFX(SmmuSafeWrite32FaultPc)

//
// UINT32
// EFIAPI
// SmmuSafeRead32Asm (
//   IN UINT64  Addr
//   );
//
ASM_FUNC(SmmuSafeRead32Asm)
  dsb   sy
  isb
ASM_PFX(SmmuSafeRead32FaultPc):
  ldr   w0, [x0]
  dsb   sy
  isb
  ret

//
// VOID
// EFIAPI
// SmmuSafeWrite32Asm (
//   IN UINT64  Addr,
//   IN UINT32  Val
//   );
//
ASM_FUNC(SmmuSafeWrite32Asm)
  dsb   sy
  isb
ASM_PFX(SmmuSafeWrite32FaultPc):
  str   w1, [x0]
  dsb   sy
  isb
  ret

//
// UINT64
// EFIAPI
// SmmuReadDaifAsm (
//   VOID
//   );
//
ASM_FUNC(SmmuReadDaifAsm)
  mrs   x0, daif
  ret

//
// VOID
// EFIAPI
// SmmuWriteDaifAsm (
//   IN UINT64  Daif
//   );
//
ASM_FUNC(SmmuWriteDaifAsm)
  msr   daif, x0
  isb
  ret
