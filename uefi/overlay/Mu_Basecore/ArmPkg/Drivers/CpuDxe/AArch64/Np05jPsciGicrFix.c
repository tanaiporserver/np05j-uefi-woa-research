/** @file
  Np05jPsciGicrFix.c — SM8750 (Pakala / NP05J) GICv4 Redistributor SGI/PPI Quiesce
  and PSCI CPU_OFF (SMC 0x84000002) Teardown for ArmCpuDxe.

  Clears GICR_ICENABLER0 / GICR_ICPENDR0 / GICR_ICACTIVER0 across the GICv4
  Redistributor range (0x16080000..0x1627FFFF, dynamic stride via GICR_TYPER.VLPIS),
  waits for GICR_CTLR.RWP == 0, drains ICC_IAR1_EL1, and executes PSCI CPU_OFF
  (SMC 0x84000002) on secondary AP offline. Never touches GICR_WAKER.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include "../CpuDxe.h"
#include <Library/IoLib.h>

#define NP05J_GICR_BASE         0x16080000ULL
#define NP05J_GICR_LEN          0x00200000ULL
/* SM8750P (vendor_boot_5.dts: redistributor-stride = <0x0 0x40000>, MADT.aslc):
 * Gunyah EL2 virtual GICv3 reports GICR_TYPER.VLPIS == 0 while spacing the 8 vCPU
 * redistributors at fixed 0x40000 stride (0x16080000, 0x160C0000, ..., 0x16240000).
 * Stepping by 0x20000 hits the unmapped +0x20000..+0x3FFFF hole (0x160A0008 -> Sync Abort!). */
#define NP05J_GICR_STRIDE       0x00040000ULL
#define NP05J_GICR_MAX_CORES    8U

#define GICR_CTLR_OFFSET        0x00000ULL
#define GICR_CTLR_RWP           BIT3
#define GICR_TYPER_OFFSET       0x00008ULL
#define GICR_TYPER_LAST         BIT4

#define GICR_SGI_BASE_OFFSET    0x10000ULL
#define GICR_ICENABLER0_OFFSET  0x00180ULL
#define GICR_ICPENDR0_OFFSET    0x00280ULL
#define GICR_ICACTIVER0_OFFSET  0x00380ULL

#define PSCI_0_2_FN_CPU_OFF     0x84000002U
#define GICR_RWP_TIMEOUT_ITERS  100000U
#define GICC_DRAIN_MAX_ITERS    64U
#define GIC_SPURIOUS_MIN_ID     1020U

STATIC
UINT32
PackMpidrAffinity (
  IN UINT64  Mpidr
  )
{
  return (UINT32)(((Mpidr >> 8) & 0xFF000000ULL) | (Mpidr & 0x00FFFFFFULL));
}

STATIC
VOID
QuiesceSingleGicrFrame (
  IN UINT64  RdBase
  )
{
  UINT64  SgiBase;
  UINT32  Iters;

  if (RdBase == 0ULL) {
    return;
  }

  SgiBase = RdBase + GICR_SGI_BASE_OFFSET;
  MmioWrite32 ((UINTN)(SgiBase + GICR_ICENABLER0_OFFSET), 0xFFFFFFFFU);
  MmioWrite32 ((UINTN)(SgiBase + GICR_ICPENDR0_OFFSET),   0xFFFFFFFFU);
  MmioWrite32 ((UINTN)(SgiBase + GICR_ICACTIVER0_OFFSET), 0xFFFFFFFFU);
  __asm__ volatile ("dsb sy\n\tisb" ::: "memory");

  for (Iters = 0U; Iters < GICR_RWP_TIMEOUT_ITERS; Iters++) {
    if ((MmioRead32 ((UINTN)(RdBase + GICR_CTLR_OFFSET)) & (UINT32)GICR_CTLR_RWP) == 0U) {
      break;
    }
  }
}

STATIC
VOID
DrainLocalCpuInterface (
  VOID
  )
{
  UINT64   Sre;
  UINT64   Ctlr;
  BOOLEAN  SplitEoiDir;
  UINT32   Iters;
  UINT64   RawIar;
  UINT32   IntId;

  __asm__ volatile ("msr daifset, #0xf\n\tisb" ::: "memory");
  __asm__ volatile ("mrs %0, S3_0_C12_C12_5" : "=r" (Sre));
  if ((Sre & BIT0) == 0ULL) {
    return;
  }

  __asm__ volatile ("msr S3_0_C12_C12_7, %0\n\tdsb sy\n\tisb" :: "r" (0ULL) : "memory");
  __asm__ volatile ("mrs %0, S3_0_C12_C12_4" : "=r" (Ctlr));
  SplitEoiDir = ((Ctlr & BIT1) != 0ULL);

  for (Iters = 0U; Iters < GICC_DRAIN_MAX_ITERS; Iters++) {
    __asm__ volatile ("mrs %0, S3_0_C12_C12_0" : "=r" (RawIar));
    IntId = (UINT32)(RawIar & 0x00FFFFFFULL);
    if (IntId >= GIC_SPURIOUS_MIN_ID) {
      break;
    }
    __asm__ volatile ("msr S3_0_C12_C12_1, %0\n\tisb" :: "r" ((UINT64)IntId) : "memory");
    if (SplitEoiDir) {
      __asm__ volatile ("msr S3_0_C12_C11_1, %0\n\tisb" :: "r" ((UINT64)IntId) : "memory");
    }
  }

  __asm__ volatile ("dsb sy\n\tisb" ::: "memory");
}

STATIC
UINT64
FindSelfGicrBase (
  VOID
  )
{
  UINT32  SelfAff;
  UINT32  Idx;
  UINT64  Addr;
  UINT64  Typer;

  SelfAff = PackMpidrAffinity (ArmReadMpidr ());

  for (Idx = 0U; Idx < NP05J_GICR_MAX_CORES; Idx++) {
    Addr = NP05J_GICR_BASE + ((UINT64)Idx * NP05J_GICR_STRIDE);
    if ((Addr + NP05J_GICR_STRIDE) > (NP05J_GICR_BASE + NP05J_GICR_LEN)) {
      break;
    }
    Typer = MmioRead64 ((UINTN)(Addr + GICR_TYPER_OFFSET));
    if (Typer == 0xFFFFFFFFFFFFFFFFULL) {
      break;
    }
    if ((UINT32)(Typer >> 32) == SelfAff) {
      return Addr;
    }
    if ((Typer & GICR_TYPER_LAST) != 0ULL) {
      break;
    }
  }

  return 0ULL;
}

/**
  ExitBootServices handler: clears GICR_ICENABLER0 / GICR_ICPENDR0 / GICR_ICACTIVER0
  across all 8 SM8750 redistributor frames at fixed 0x40000 stride (0x16080000..0x16240000,
  including Core 0x1 ISPENDR0) and drains the local GIC CPU interface without touching GICR_WAKER.
**/
VOID
EFIAPI
Np05jArmCpuQuiesceAllGicrForExit (
  VOID
  )
{
  UINT32  Idx;
  UINT64  Addr;
  UINT64  Typer;

  DrainLocalCpuInterface ();

  for (Idx = 0U; Idx < NP05J_GICR_MAX_CORES; Idx++) {
    Addr = NP05J_GICR_BASE + ((UINT64)Idx * NP05J_GICR_STRIDE);
    if ((Addr + NP05J_GICR_STRIDE) > (NP05J_GICR_BASE + NP05J_GICR_LEN)) {
      break;
    }
    Typer = MmioRead64 ((UINTN)(Addr + GICR_TYPER_OFFSET));
    if (Typer == 0xFFFFFFFFFFFFFFFFULL) {
      break;
    }
    QuiesceSingleGicrFrame (Addr);
    if ((Typer & GICR_TYPER_LAST) != 0ULL) {
      break;
    }
  }

  DrainLocalCpuInterface ();
}

/**
  Secondary-core PSCI CPU_OFF teardown: quiesces this PE's GICv4 redistributor
  (GICR_ICENABLER0/ICPENDR0/ICACTIVER0 + RWP poll + ICC_IAR1 drain) then issues
  PSCI 0.2 CPU_OFF SMC (0x84000002).
**/
INT32
EFIAPI
Np05jArmCpuPsciCpuOff (
  VOID
  )
{
  UINT64           RdBase;
  register UINT64  X0 __asm__ ("x0");
  register UINT64  X1 __asm__ ("x1");
  register UINT64  X2 __asm__ ("x2");
  register UINT64  X3 __asm__ ("x3");

  RdBase = FindSelfGicrBase ();
  DrainLocalCpuInterface ();
  QuiesceSingleGicrFrame (RdBase);
  DrainLocalCpuInterface ();

  X0 = (UINT64)PSCI_0_2_FN_CPU_OFF;
  X1 = 0ULL;
  X2 = 0ULL;
  X3 = 0ULL;

  __asm__ volatile (
    "dsb sy\n\t"
    "smc #0\n\t"
    : "+r" (X0), "+r" (X1), "+r" (X2), "+r" (X3)
    :
    : "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11",
      "x12", "x13", "x14", "x15", "x16", "x17", "memory"
    );

  return (INT32)X0;
}
