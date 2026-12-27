#------------------------------------------------------------------------------
# AmuProbeAsm.S — Fault-trappable AArch64 Oryon AMU (ARMv8.4-AMU) system
# register probe helpers for Np05jCpuPerfDxe on SM8750 (NP05J, EL1 Gunyah).
#
# Uses explicit numeric system register encodings (S3_3_C13_...) so Clang/GCC
# always assembles cleanly without requiring -march=armv8.4-a.
#
# SPDX-License-Identifier: BSD-2-Clause-Patent
#------------------------------------------------------------------------------

#include <AsmMacroLib.h>

#ifdef NP05J_ENABLE_EL2_AMU_CPC
.global ASM_PFX(AmuProbeFaultStart)
.global ASM_PFX(AmuProbeFaultEnd)

//
// UINT32 EFIAPI AmuReadCurrentElAsm (VOID);
//
ASM_FUNC(AmuReadCurrentElAsm)
  mrs   x0, CurrentEL
  lsr   x0, x0, #2
  and   x0, x0, #3
  ret
#endif

//
// UINT64 EFIAPI AmuReadIdAa64Pfr0Asm (VOID);
//
ASM_FUNC(AmuReadIdAa64Pfr0Asm)
  mrs   x0, id_aa64pfr0_el1
  ret

#ifdef NP05J_ENABLE_EL2_AMU_CPC
//
// UINT64 EFIAPI AmuSafeReadSysRegAsm (IN UINT32 RegIdx);
//   0 = AMCFGR_EL0     (S3_3_C13_C2_1)
//   1 = AMCR_EL0       (S3_3_C13_C2_0)
//   2 = AMCNTENSET0_EL0(S3_3_C13_C2_5)
//   3 = AMEVCNTR00_EL0 (S3_3_C13_C4_0, Core Cycle / Delivered)
//   4 = AMEVCNTR01_EL0 (S3_3_C13_C4_1, Constant Cycle / Reference)
//
ASM_FUNC(AmuSafeReadSysRegAsm)
  cmp   w0, #0
  b.eq  .L_amcfgr
  cmp   w0, #1
  b.eq  .L_amcr
  cmp   w0, #2
  b.eq  .L_amcntenset0
  cmp   w0, #3
  b.eq  .L_amevcntr00
  cmp   w0, #4
  b.eq  .L_amevcntr01
  mov   x0, #0
  ret

ASM_PFX(AmuProbeFaultStart):
.L_amcfgr:
  mrs   x0, S3_3_C13_C2_1
  isb
  ret
.L_amcr:
  mrs   x0, S3_3_C13_C2_0
  isb
  ret
.L_amcntenset0:
  mrs   x0, S3_3_C13_C2_5
  isb
  ret
.L_amevcntr00:
  mrs   x0, S3_3_C13_C4_0
  isb
  ret
.L_amevcntr01:
  mrs   x0, S3_3_C13_C4_1
  isb
  ret
ASM_PFX(AmuProbeFaultEnd):
  mov   x0, #0
  ret
#endif
