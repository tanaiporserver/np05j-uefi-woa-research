/** @file
  Np05jGpuPrepDxe — Stage 5 Adreno 830v2 (Chip ID 0x44050001) GPU GDSC & Clock
  preparation DXE for nubia REDMAGIC Astra (NP05J, SM8750).

  Phase 4 + r12 Upgrades:
    - Drops gx_clkctl_gx_gdsc (owned by Adreno Gen8 GMU CX->GX sequencer)
    - Enables gpu_cc_cx_gdsc + all 3 SM8750 SMMU vote GDSCs:
        gcc_gpu_smmu_vote_gds (0x0017D03C), gcc_hlos1_vote_gpu_smmu_gds (0x0017D03C),
        gpu_cc_gpu_smmu_vote_gds (0x03D97004)
      using a hang-proof 5 ms bounded pre-poll before ClockDxe HAL_clk_GenericPowerDomainEnable
      (0xFB44) so UEFI never stalls if a vote-only GDSCR omits BIT31 PWR_ON feedback.
    - Enables all binary-verified NP05J GPU CX, SMMU, RSCC, and CB clocks
      from stock ClockDxe.efi (Clock_EnableClock has a 300 us timeout at 0x65A8)
      and sets gpu_cc_cx_gmu_clk = 500 MHz (required for Gen8 GMU boot timing).
    - Defers GPU CX/SMMU-GDSC/500 MHz GMU/24-clock bring-up to ReadyToBoot
      (skipped when launching UEFI Fastboot/MassStorage/Shell tools) so GPU CX
      stays cold in UEFI tools while handing Windows 100% identical live state.
    - Optional ZAP PAS ID 13 UEFI PIL pre-auth helper (#ifdef NP05J_PREAUTH_GPU_ZAP)

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>
#include <Guid/EventGroup.h>
#include <Guid/GlobalVariable.h>
#include <Library/ArmLib.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/IoLib.h>
#include <Library/TimerLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include <Protocol/DevicePath.h>
#include <Protocol/EFIClock.h>
#include <Protocol/Np05jGpuDiag.h>

#define ADRENO_830V2_CHIP_ID          0x44050001U
#define SM8750_GMU_CLK_HZ             500000000U
#define SMMU_GDSC_SW_COLLAPSE_BIT     (1U << 0)
#define SMMU_GDSC_PWR_ON_BIT          (1U << 31)
#define SMMU_GDSC_POLL_TRIES          500U /* 500 x 10 us = 5 ms bounded timeout */

/* WP-2C: additional UEFI-touched SPIs quiesced at ExitBootServices (GICD_ICENABLERn /
 * GICD_ICPENDRn = 0x16000180 / 0x16000280 + 4*(INTID/32), BIT(INTID%32)). Both registers
 * are write-1-to-clear, so only the listed bit is affected in each word.
 *   165      (word 5,  BIT5)  USB0/UFN0 DWC3 core   - Windows URS/UFX re-enables on connect
 *   181..184 (word 5,  21..24) PCIe0 INTx A..D     - Windows pci.sys re-enables on connect
 *   240      (word 7,  BIT16) GIO0 TLMM summary     - Windows qcgpio re-enables on connect
 *   261      (word 8,  BIT5)  IPCC                  - Windows qcipcc re-enables on connect
 *   297      (word 9,  BIT9)  UFS0                  - Windows storufs/ufshcd re-enables on connect
 *   388..390 (word 12, 4..6)  QUP1 SE3/SE4/SE5      - Windows WCD939x/Touch/NB7VPQ904M I2C/SPI
 *   499,500,504 (word 15, 19/20/24) QUP Hub SE3/4/8 - Windows I2C3/I2C4/I2C8
 * No UEFI DXE registers a HardwareInterrupt handler for these (all polled) and no runtime
 * service uses interrupts (ArmGicV3Dxe also disables the distributor at EBS).
 * NEVER list Gunyah-owned SPIs here: 32, 311, 348, 644, 657, 992, 993, 994. */
#define SM8750_IPCC_MPROC_BASE          0x00406000ULL
#define SM8750_IPCC_MPROC_CLIENT_CLEAR  (SM8750_IPCC_MPROC_BASE + 0x38ULL)
#define SM8750_IPCC_MPROC_RECV_ID       (SM8750_IPCC_MPROC_BASE + 0x48ULL)
#define SM8750_IPCC_DRAIN_MAX_ITERS     64U
#define SM8750_GICD_ICENABLER_BASE      0x16000180ULL
#define SM8750_GICD_ICPENDR_BASE        0x16000280ULL
#define SM8750_GICD_ICACTIVER_BASE      0x16000380ULL

/* SM8750 GCC QUPv3 I2C Hub CBCRs (GCC_CLK_CTL_REG = 0x00110000) & GENI SE bases */
#define SM8750_GCC_I2C_S_AHB_CBCR       0x00123000ULL
#define SM8750_GCC_I2C_CORE_CBCR        0x00123004ULL
#define SM8750_GCC_I2C_S3_CBCR          0x00117058ULL
#define SM8750_GCC_I2C_S4_CBCR          0x00117074ULL
#define SM8750_GCC_I2C_S8_CBCR          0x001170E4ULL
#define SM8750_QUP_I2C3_BASE            0x0098C000ULL
#define SM8750_QUP_I2C4_BASE            0x00990000ULL
#define SM8750_QUP_I2C8_BASE            0x009A0000ULL
#define SM8750_GENI_DMA_MODE_EN_OFF     0x0258ULL
#define SM8750_GENI_M_IRQ_CLEAR_OFF     0x0618ULL
#define SM8750_GENI_M_IRQ_EN_CLEAR_OFF  0x0620ULL
#define SM8750_GENI_S_IRQ_CLEAR_OFF     0x0648ULL
#define SM8750_GENI_S_IRQ_EN_CLEAR_OFF  0x0650ULL

STATIC CONST UINT32 mEbsQuiesceSpis[] = {
  165U,                         /* USB0/UFN0 DWC3 core */
  181U, 182U, 183U, 184U,       /* PCIe0 INTx A..D */
  240U,                         /* GIO0 TLMM summary */
  261U,                         /* IPCC */
  297U,                         /* UFS0 */
  388U, 389U, 390U,             /* QUP1 SE3 (I2CS), SE4 (SPI4 Touch), SE5 (I2C5 NB7VPQ904M) */
  493U,                         /* QUP2 SE6 (UART) */
  499U, 500U, 504U              /* QUP I2C Hub SE3 (I2C3), SE4 (I2C4), SE8 (I2C8) */
};

/* WP-2C(3): BSP-only redistributor SGI/PPI quiesce. This UEFI is single-core (no
 * ArmPsciMpServicesDxe / MpInitLib, no PSCI CPU_OFF path), so instead of a pre-CPU_OFF
 * GICR teardown we only clear stale pending/active state of the PPIs UEFI enabled on the
 * BSP. ArmGicV3Dxe's TPL_NOTIFY EBS handler already wrote GICR_ICENABLER0 for INTID 0..31
 * and ICC_IGRPEN1_EL1=0. GICR_WAKER (+0x14) is NEVER touched. */
#define SM8750_GICR_BASE                0x16080000ULL
#define SM8750_GICR_TYPER               0x08ULL
#define SM8750_GICR_TYPER_VLPIS         BIT1
#define SM8750_GICR_TYPER_LAST          BIT4
#define SM8750_GICR_SGI_FRAME           0x10000ULL
#define SM8750_GICR_ICPENDR0            0x0280ULL
#define SM8750_GICR_ICACTIVER0          0x0380ULL
#define SM8750_GICR_MAX_FRAMES          16U

STATIC EFI_EVENT           mExitBootServicesEvent       = NULL;
STATIC EFI_EVENT           mBeforeExitBootServicesEvent = NULL;
STATIC EFI_EVENT           mReadyToBootEvent            = NULL;
STATIC BOOLEAN             mGpuPrepDone                 = FALSE;
STATIC NP05J_GPU_DIAG_DATA mGpuDiag = {
  NP05J_GPU_DIAG_MAGIC,
  NP05J_GPU_DIAG_VERSION,
  0U, 0U, 0U,
  0U, 0U,
  0U, 0U,
  0U, 0U, 0U
};

/* Primary DT-verified GPU CX GDSC (vendor_boot_5.dts: qcom,gdsc@3d99080, used by stock CPRDxe.efi).
 * gx_clkctl_gx_gdsc stays owned by WinGMU_5 (0x50020025). */
STATIC CONST CHAR8 *mGpuPrimaryPowerDomains[] = {
  "gpu_cc_cx_gdsc"
};

/* Binary-verified SM8750 SMMU vote GDSCs from stock NP05J ClockDxe.efi + xbl_cfg_1.dts:4582-4591:
 *   - gcc_gpu_smmu_vote_gds       @ 0x32990 -> GCC_CLK_CTL_REG   0x00110000 + 0x6D03C = 0x0017D03C
 *   - gcc_hlos1_vote_gpu_smmu_gds @ 0x32C60 -> GCC_CLK_CTL_REG   0x00110000 + 0x6D03C = 0x0017D03C
 *   - gpu_cc_gpu_smmu_vote_gds    @ 0x373D0 -> GPUCC_GPU_CC_REG  0x03D94000 + 0x03004 = 0x03D97004 */
typedef struct {
  CONST CHAR8 *Name;
  UINT64       GdscrAddr;
} SMMU_VOTE_GDSC_DESC;

STATIC CONST SMMU_VOTE_GDSC_DESC mGpuSmmuVoteGdscs[] = {
  { "gcc_gpu_smmu_vote_gds",       0x0017D03CULL },
  { "gpu_cc_gpu_smmu_vote_gds",    0x03D97004ULL }
};

/* Complete SM8750 GPU + kgsl_smmu + CX + RSCC + GX clock set (100% binary-verified in NP05J ClockDxe.efi) */
STATIC CONST CHAR8 *mGpuClocks[] = {
  "gcc_gpu_gemnoc_gfx_clk",
  "gcc_ddrss_gpu_axi_clk",
  "gcc_gpu_smmu_vote_clk",
  "gcc_hlos1_vote_gpu_smmu_clk",
  "gcc_hlos1_vote_all_smmu_mmu_clk",
  "gcc_qmip_gpu_ahb_clk",
  "gpu_cc_ahb_clk",
  "gpu_cc_hlos1_vote_gpu_smmu_clk",
  "gpu_cc_gpu_smmu_vote_clk",
  "gpu_cc_cx_gmu_clk",
  "gpu_cc_cx_gfx3d_slv_clk",
  "gpu_cc_cx_accu_shift_clk",
  "gpu_cc_cxo_clk",
  "gpu_cc_cxo_aon_clk",
  "gpu_cc_cx_apb_clk",
  "gpu_cc_cx_ff_clk",
  "gpu_cc_cx_snoc_dvm_clk",
  "gpu_cc_cb_clk",
  "gpu_cc_hub_aon_clk",
  "gpu_cc_hub_cx_int_clk",
  "gpu_cc_memnoc_gfx_clk",
  "gpu_cc_rscc_hub_aon_clk",
  "gpu_cc_rscc_xo_aon_clk",
  "gpu_cc_sleep_clk"
};

#ifdef NP05J_PREAUTH_GPU_ZAP
STATIC EFI_GUID mGpuPilProtocolGuid = {
  0x1F4F1DA3, 0x4D8D, 0x4894, { 0xBA, 0x2A, 0x13, 0xD3, 0x20, 0x7F, 0x97, 0x39 }
};
#pragma pack(1)
typedef struct {
  UINT64   Version;
  UINT32   Type;
  CHAR16   FwName[32];
  CHAR16   PartiLabel[32];
  EFI_GUID PartiRootGuid;
  EFI_GUID PartiGuid;
  CHAR16   ImagePath[32];
  UINT32   SubsysID;
  UINT64   ResvRegionStart;
  UINT64   ResvRegionSize;
  UINT8    ImageLoadInfo;
  UINT8    Unlock;
  UINT8    OverrideElfAddr;
  UINT8    Pad103;
  EFI_GUID ProxyGuid;
  CHAR16   BackupPartiLabel[32];
  EFI_GUID BackupPartiRootGuid;
  EFI_GUID BackupPartiGuid;
  CHAR16   PreImage[32];
  CHAR16   PostImage[32];
  UINT8    ReservedTail[0x238 - 0x1F4];
} GPU_PIL_SUBSYS_CFG;
#pragma pack()
typedef EFI_STATUS (EFIAPI *GPU_PIL_PROCESS_EXT) (IN GPU_PIL_SUBSYS_CFG *Cfg);
typedef struct {
  UINT64              Revision;
  VOID               *ProcessPilImage;
  GPU_PIL_PROCESS_EXT ProcessPilImageExt;
} GPU_QCOM_PIL_PROTOCOL;

STATIC VOID Np05jPreAuthGpuZapPas13 (VOID) {
  GPU_QCOM_PIL_PROTOCOL *Pil = NULL;
  GPU_PIL_SUBSYS_CFG     Cfg;
  EFI_STATUS             St;
  if (EFI_ERROR (gBS->LocateProtocol (&mGpuPilProtocolGuid, NULL, (VOID **)&Pil)) ||
      Pil == NULL || Pil->ProcessPilImageExt == NULL) {
    return;
  }
  ZeroMem (&Cfg, sizeof (Cfg));
  Cfg.Version         = 5ULL;
  Cfg.Type            = 2U;
  CopyMem (Cfg.FwName,           L"GPU_ZAP",             sizeof (L"GPU_ZAP"));
  CopyMem (Cfg.PartiLabel,       L"modem_a",             sizeof (L"modem_a"));
  CopyMem (Cfg.BackupPartiLabel, L"modem_b",             sizeof (L"modem_b"));
  CopyMem (Cfg.ImagePath,        L"\\image\\gen80000_zap", sizeof (L"\\image\\gen80000_zap"));
  Cfg.SubsysID        = 13U; /* PAS ID 13 = GPU ZAP */
  Cfg.ResvRegionStart = 0x9B09A000ULL;
  Cfg.ResvRegionSize  = 0x00002000ULL;
  Cfg.OverrideElfAddr = 1U;
  St = Pil->ProcessPilImageExt (&Cfg);
  DEBUG ((DEBUG_WARN, "[Np05jGpuPrepDxe] Optional ZAP PAS 13 pre-auth: %r\n", St));
}
#endif

/**
  Return TRUE if Intid is one of the Gunyah-owned SPIs that must never be touched.
**/
STATIC
BOOLEAN
Np05jIsGunyahSpi (
  IN UINT32 Intid
  )
{
  return (BOOLEAN)((Intid == 32U) || (Intid == 311U) || (Intid == 348U) ||
                   (Intid == 644U) || (Intid == 657U) ||
                   ((Intid >= 992U) && (Intid <= 994U)));
}

/**
  Deassert level-triggered IPCC MPROC (APSS, 0x00406000) pending signals so
  INTID 261 (SPI 229) is physically low before GICD_ICENABLER/ICPENDR cleanup.
**/
STATIC
VOID
Np05jQuiesceIpccMproc (
  VOID
  )
{
  UINT32 Iters;

  MmioWrite32 ((UINTN)SM8750_IPCC_MPROC_CLIENT_CLEAR, 1U);
  for (Iters = 0U; Iters < SM8750_IPCC_DRAIN_MAX_ITERS; Iters++) {
    if (MmioRead32 ((UINTN)SM8750_IPCC_MPROC_RECV_ID) == 0xFFFFFFFFU) {
      break;
    }
  }
  MemoryFence ();
}

STATIC
BOOLEAN
Np05jCbcrClockIsOn (
  IN UINT64 CbcrPa
  )
{
  UINT32 Val = MmioRead32 ((UINTN)CbcrPa);
  UINT32 Fsm;
  if (Val == 0xFFFFFFFFU) {
    return FALSE;
  }
  Fsm = (Val >> 28) & 0xFU;
  return (BOOLEAN)((Fsm == 0U) || (Fsm == 2U));
}

/**
  Deassert level-triggered QUPv3 I2C Hub GENI SE interrupts (I2C3 @ 0x0098C000 INTID 499,
  I2C4 @ 0x00990000 INTID 500, I2C8 @ 0x009A0000 INTID 504) BEFORE clearing GICD pending bits,
  strictly guarded by GCC s_ahb + core + se CBCRs so an unclocked SE is never touched.
  Prevents Gunyah EL2 vgic_list_irq (deliver.c:1976) on INTID 499 during Windows HAL boot.
**/
STATIC
VOID
Np05jQuiesceQupI2cHubGeni (
  VOID
  )
{
  STATIC CONST struct {
    UINT64 Base;
    UINT64 Cbcr;
  } mQupHubSes[3] = {
    { SM8750_QUP_I2C3_BASE, SM8750_GCC_I2C_S3_CBCR },
    { SM8750_QUP_I2C4_BASE, SM8750_GCC_I2C_S4_CBCR },
    { SM8750_QUP_I2C8_BASE, SM8750_GCC_I2C_S8_CBCR }
  };
  UINTN Idx;

  if (!Np05jCbcrClockIsOn (SM8750_GCC_I2C_S_AHB_CBCR) ||
      !Np05jCbcrClockIsOn (SM8750_GCC_I2C_CORE_CBCR)) {
    return;
  }

  for (Idx = 0; Idx < ARRAY_SIZE (mQupHubSes); Idx++) {
    UINTN Base;
    if (!Np05jCbcrClockIsOn (mQupHubSes[Idx].Cbcr)) {
      continue;
    }
    Base = (UINTN)mQupHubSes[Idx].Base;
    MmioWrite32 (Base + (UINTN)SM8750_GENI_M_IRQ_EN_CLEAR_OFF, 0xFFFFFFFFU);
    MmioWrite32 (Base + (UINTN)SM8750_GENI_S_IRQ_EN_CLEAR_OFF, 0xFFFFFFFFU);
    MmioWrite32 (Base + (UINTN)SM8750_GENI_M_IRQ_CLEAR_OFF,    0xFFFFFFFFU);
    MmioWrite32 (Base + (UINTN)SM8750_GENI_S_IRQ_CLEAR_OFF,    0xFFFFFFFFU);
    MmioWrite32 (Base + (UINTN)SM8750_GENI_DMA_MODE_EN_OFF,    0U);
  }
  MemoryFence ();
}

/**
  WP-2C: GICD_ICENABLERn + GICD_ICPENDRn (W1C) for each SPI in mEbsQuiesceSpis.
**/
STATIC
VOID
Np05jQuiesceExtraSpis (
  VOID
  )
{
  UINTN  Idx;
  UINT32 Intid;
  UINTN  WordOff;
  UINT32 Bit;

  for (Idx = 0; Idx < ARRAY_SIZE (mEbsQuiesceSpis); Idx++) {
    Intid = mEbsQuiesceSpis[Idx];
    if ((Intid < 32U) || Np05jIsGunyahSpi (Intid)) {
      continue; /* fail-closed: never SGI/PPI or Gunyah SPI */
    }
    WordOff = (UINTN)(4U * (Intid / 32U));
    Bit     = 1U << (Intid % 32U);
    MmioWrite32 ((UINTN)SM8750_GICD_ICENABLER_BASE + WordOff, Bit);
    MmioWrite32 ((UINTN)SM8750_GICD_ICPENDR_BASE   + WordOff, Bit);
    MmioWrite32 ((UINTN)SM8750_GICD_ICACTIVER_BASE + WordOff, Bit);
  }
  MemoryFence ();
}

/**
  WP-2C(3): Locate the BSP redistributor (same walk as ArmGicV3Dxe, bounded) and clear
  pending + active state of the arch-timer PPIs in its SGI frame. Enable bits were
  already cleared by ArmGicV3Dxe (TPL_NOTIFY EBS). GICR_WAKER is never accessed.
  Windows HAL re-initialises every GICR on boot.
**/
STATIC
VOID
Np05jQuiesceBspGicrPpis (
  VOID
  )
{
  UINT64  MpId;
  UINT64  CpuAff;
  UINT64  Typer;
  UINT64  Frame;
  UINT32  Count;
  UINT32  Iters;
  UINT64  Sre;
  UINT64  Ctlr;
  BOOLEAN SplitEoiDir;
  UINT32  IntId;

  MpId   = ArmReadMpidr ();
  CpuAff = (MpId & 0x00FFFFFFULL) | ((MpId >> 8) & 0xFF000000ULL);
  Frame  = SM8750_GICR_BASE;

  for (Count = 0; Count < SM8750_GICR_MAX_FRAMES; Count++) {
    Typer = MmioRead64 ((UINTN)(Frame + SM8750_GICR_TYPER));
    if ((Typer >> 32) == CpuAff) {
      /* Disable, clear pending, and deactivate all SGI/PPIs (0..31) — ArmCpuDxe_PsciFix parity */
      MmioWrite32 ((UINTN)(Frame + SM8750_GICR_SGI_FRAME + 0x0180ULL), 0xFFFFFFFFU);
      MmioWrite32 ((UINTN)(Frame + SM8750_GICR_SGI_FRAME + SM8750_GICR_ICPENDR0),   0xFFFFFFFFU);
      MmioWrite32 ((UINTN)(Frame + SM8750_GICR_SGI_FRAME + SM8750_GICR_ICACTIVER0), 0xFFFFFFFFU);
      MemoryFence ();

      /* Wait for GICR_CTLR.RWP (bit 3) == 0 with bounded timeout */
      for (Iters = 0U; Iters < 100000U; Iters++) {
        if ((MmioRead32 ((UINTN)Frame) & BIT3) == 0U) {
          break;
        }
      }
      break;
    }
    if ((Typer & SM8750_GICR_TYPER_LAST) != 0U) {
      break;
    }
    Frame += ((Typer & SM8750_GICR_TYPER_VLPIS) != 0ULL) ? 0x40000ULL : 0x20000ULL;
  }

  /* Drain any already-acknowledged Group 1 interrupt in ICC_IAR1_EL1 (no GICR_WAKER access!) */
  __asm__ volatile ("mrs %0, S3_0_C12_C12_5" : "=r" (Sre));
  if ((Sre & BIT0) != 0ULL) {
    __asm__ volatile ("mrs %0, S3_0_C12_C12_4" : "=r" (Ctlr));
    SplitEoiDir = ((Ctlr & BIT1) != 0ULL);
    for (Iters = 0U; Iters < 64U; Iters++) {
      UINT64 RawIar;
      __asm__ volatile ("mrs %0, S3_0_C12_C12_0" : "=r" (RawIar));
      IntId = (UINT32)(RawIar & 0x00FFFFFFULL);
      if (IntId >= 1020U) {
        break;
      }
      __asm__ volatile ("msr S3_0_C12_C12_1, %0\n\tisb" :: "r" ((UINT64)IntId) : "memory");
      if (SplitEoiDir) {
        __asm__ volatile ("msr S3_0_C12_C11_1, %0\n\tisb" :: "r" ((UINT64)IntId) : "memory");
      }
    }
  }
  MemoryFence ();
}

/**
  ExitBootServices() callback: quiesce IPCC MPROC, QUPv3 I2C Hub GENI, extra
  UEFI-touched SPIs, and BSP GICR PPIs before handing off to Windows.
  Note: SM8750 MDSS/MDP/TEAR/DSI & SPI 83 IRQ quiesce is solely owned by
  Np05jDisplayDxe::Np05jDisplayQuiesceIrqsForEbs() (single-owner handoff).
**/
STATIC
VOID
EFIAPI
Np05jQuiesceMdpIrqOnExitBootServices (
  IN EFI_EVENT Event,
  IN VOID     *Context
  )
{
  (VOID)Event;
  (VOID)Context;

  /* EFI software watchdog is already disarmed by Np05jWatchdogGuardBeforeExitBootServices(). */

  /* WP-2C: deassert IPCC MPROC & QUPv3 I2C Hub (I2C3/4/8) level lines, then disable & clear pending extra SPIs */
  Np05jQuiesceIpccMproc ();
  Np05jQuiesceQupI2cHubGeni ();
  Np05jQuiesceExtraSpis ();

  /* WP-2C(3): BSP redistributor PPI pending/active clear (no GICR_WAKER access) */
  Np05jQuiesceBspGicrPpis ();
}

/**
  BeforeExitBootServices() callback: disarm the EFI (software) watchdog while the
  boot-services timer is still alive, so no watchdog event can be in flight when
  CoreExitBootServices() stops the timer. The hardware APSS WDT (0x16410000) is never
  touched.
**/
STATIC
VOID
EFIAPI
Np05jWatchdogGuardBeforeExitBootServices (
  IN EFI_EVENT Event,
  IN VOID     *Context
  )
{
  (VOID)Event;
  (VOID)Context;
  (VOID)gBS->SetWatchdogTimer (0, 0x0000ULL, 0, NULL);
}

/**
  Safely enable an SMMU vote GDSC with a bounded 5 ms PWR_ON poll before calling
  ClockDxe EnableClockPowerDomain (whose HAL_clk_GenericPowerDomainEnable @ 0xFB44
  spins on BIT31 with no timeout).
**/
STATIC
BOOLEAN
EnableSmmuVoteGdscSafe (
  IN EFI_CLOCK_PROTOCOL       *Clock,
  IN CONST SMMU_VOTE_GDSC_DESC *Desc
  )
{
  UINTN      DomainId;
  EFI_STATUS Status;
  UINT32     Val;
  UINT32     Tries;
  BOOLEAN    PwrOn = FALSE;

  /* 1. Clear SW_COLLAPSE (BIT0) directly and poll PWR_ON (BIT31) with a 5 ms cap */
  MmioAnd32 ((UINTN)Desc->GdscrAddr, ~SMMU_GDSC_SW_COLLAPSE_BIT);
  for (Tries = 0; Tries < SMMU_GDSC_POLL_TRIES; Tries++) {
    Val = MmioRead32 ((UINTN)Desc->GdscrAddr);
    if ((Val & SMMU_GDSC_PWR_ON_BIT) != 0U) {
      PwrOn = TRUE;
      break;
    }
    MicroSecondDelay (10);
  }

  /* 2. Only call ClockDxe EnableClockPowerDomain once BIT31==1 is confirmed so 0xFB44 cannot hang */
  if (PwrOn) {
    Status = Clock->GetClockPowerDomainID (Clock, Desc->Name, &DomainId);
    if (!EFI_ERROR (Status)) {
      Status = Clock->EnableClockPowerDomain (Clock, DomainId);
    }
    DEBUG ((DEBUG_INFO, "[Np05jGpuPrepDxe] SMMU GDSC %a (0x%08lx=0x%08x) -> %r\n",
      Desc->Name, Desc->GdscrAddr, Val, Status));
    return !EFI_ERROR (Status);
  }

  /* Restore SW_COLLAPSE=1 on timeout so we never leave a half-enabled SMMU vote GDSC */
  MmioOr32 ((UINTN)Desc->GdscrAddr, SMMU_GDSC_SW_COLLAPSE_BIT);
  DEBUG ((DEBUG_WARN, "[Np05jGpuPrepDxe] SMMU GDSC %a (0x%08lx=0x%08x): BIT0 restored after 5ms timeout (skipped 0xFB44 spin)\n",
    Desc->Name, Desc->GdscrAddr, MmioRead32 ((UINTN)Desc->GdscrAddr)));
  return FALSE;
}

STATIC CONST EFI_GUID mGpuSkipToolGuids[] = {
  /* MassStorage.efi */
  { 0xFB14ECD8, 0x9432, 0x48B8, { 0xA6, 0x92, 0xAE, 0x4B, 0xC1, 0x9D, 0x56, 0x8B } },
  /* Np05jFastbootApp.efi */
  { 0x4E503035, 0x4A46, 0x4241, { 0x50, 0x50, 0x46, 0x41, 0x53, 0x54, 0x42, 0x54 } },
  /* UFPLoader.efi */
  { 0xCC680C97, 0x94CE, 0x4C09, { 0xA3, 0x77, 0x4B, 0xED, 0x5E, 0x6E, 0x9C, 0xB9 } },
  /* EDK2 Shell.efi */
  { 0x7C04A583, 0x9E3E, 0x4F1C, { 0xAD, 0x65, 0xE0, 0x52, 0x68, 0xD0, 0xB4, 0xD1 } },
  /* PcBdsPkg Shell */
  { 0xC57AD6B7, 0x0515, 0x40A8, { 0x9D, 0x21, 0x55, 0x16, 0x52, 0x85, 0x4E, 0x37 } },
};

STATIC
BOOLEAN
Np05jGpuIsCurrentBootOptionUefiTool (
  VOID
  )
{
  STATIC CONST CHAR16  HexDigits[] = L"0123456789ABCDEF";
  EFI_STATUS           Status;
  UINT16               BootCurrent = 0;
  UINTN                Size;
  CHAR16               VarName[9];
  UINT8                Buf[512];
  UINT16               FpLen;
  UINTN                Off;
  UINTN                End;
  UINTN                Idx;

  if (gRT == NULL || gRT->GetVariable == NULL) {
    return FALSE;
  }

  Size   = sizeof (BootCurrent);
  Status = gRT->GetVariable (L"BootCurrent", &gEfiGlobalVariableGuid, NULL, &Size, &BootCurrent);
  if (EFI_ERROR (Status) || Size != sizeof (BootCurrent)) {
    return FALSE;
  }

  VarName[0] = L'B';
  VarName[1] = L'o';
  VarName[2] = L'o';
  VarName[3] = L't';
  VarName[4] = HexDigits[(BootCurrent >> 12) & 0xFU];
  VarName[5] = HexDigits[(BootCurrent >> 8) & 0xFU];
  VarName[6] = HexDigits[(BootCurrent >> 4) & 0xFU];
  VarName[7] = HexDigits[BootCurrent & 0xFU];
  VarName[8] = L'\0';

  Size   = sizeof (Buf);
  Status = gRT->GetVariable (VarName, &gEfiGlobalVariableGuid, NULL, &Size, Buf);
  if (EFI_ERROR (Status) || Size < 10U) {
    return FALSE;
  }

  FpLen = (UINT16)Buf[4] | ((UINT16)Buf[5] << 8);
  Off   = 6U;
  while ((Off + 1U) < Size) {
    UINT16 Ch = (UINT16)Buf[Off] | ((UINT16)Buf[Off + 1U] << 8);
    Off += 2U;
    if (Ch == 0U) {
      break;
    }
  }

  End = Off + (UINTN)FpLen;
  if (End > Size) {
    End = Size;
  }

  while ((Off + 4U) <= End) {
    UINT8  DpType  = Buf[Off];
    UINT8  DpSub   = Buf[Off + 1U];
    UINT16 NodeLen = (UINT16)Buf[Off + 2U] | ((UINT16)Buf[Off + 3U] << 8);
    if (NodeLen < 4U || (Off + (UINTN)NodeLen) > End) {
      break;
    }
    if (DpType == END_DEVICE_PATH_TYPE && DpSub == END_ENTIRE_DEVICE_PATH_SUBTYPE) {
      break;
    }
    if (DpType == MEDIA_DEVICE_PATH && DpSub == MEDIA_PIWG_FW_FILE_DP && NodeLen >= 20U) {
      for (Idx = 0U; Idx < ARRAY_SIZE (mGpuSkipToolGuids); Idx++) {
        if (CompareMem (&Buf[Off + 4U], &mGpuSkipToolGuids[Idx], sizeof (EFI_GUID)) == 0) {
          return TRUE;
        }
      }
    }
    Off += (UINTN)NodeLen;
  }

  return FALSE;
}

STATIC
EFI_STATUS
EFIAPI
Np05jGpuPublishDiagVar (
  IN NP05J_GPU_DIAG_PROTOCOL *This
  )
{
  (VOID)This;
  return gRT->SetVariable (
                NP05J_GPU_DIAG_VAR_NAME,
                &gNp05jGpuDiagProtocolGuid,
                EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS,
                sizeof (mGpuDiag),
                &mGpuDiag
                );
}

STATIC
EFI_STATUS
EFIAPI
Np05jGpuEnsurePrepared (
  IN NP05J_GPU_DIAG_PROTOCOL *This
  )
{
  EFI_STATUS          Status;
  EFI_CLOCK_PROTOCOL *Clock = NULL;
  UINTN               DomainId;
  UINTN               ClockId;
  UINTN               Idx;
  UINT32              ResultFreq = 0;
  UINT32              ClksOk     = 0;
  UINT32              SmmuGdsOk  = 0;
  BOOLEAN             CxEnabled  = FALSE;

  (VOID)This;

  mGpuDiag.Magic        = NP05J_GPU_DIAG_MAGIC;
  mGpuDiag.Version      = NP05J_GPU_DIAG_VERSION;
  mGpuDiag.SmmuGdsTotal = (UINT32)ARRAY_SIZE (mGpuSmmuVoteGdscs);
  mGpuDiag.ClksTotal    = (UINT32)ARRAY_SIZE (mGpuClocks);

  if (mGpuPrepDone) {
    return EFI_SUCCESS;
  }

  /* Keep GPU CX rail & 500 MHz GMU clock cold when launching UEFI tools (Fastboot/MassStorage/Shell).
   * Do NOT set mGpuPrepDone so a subsequent OS boot after exiting Shell still brings GPU CX online. */
  if (Np05jGpuIsCurrentBootOptionUefiTool ()) {
    mGpuDiag.UefiToolSkipped = 1U;
    (VOID)Np05jGpuPublishDiagVar (NULL);
    DEBUG ((DEBUG_INFO, "[Np05jGpuPrepDxe] ReadyToBoot: UEFI tool active; keeping GPU CX cold.\n"));
    return EFI_SUCCESS;
  }

  mGpuPrepDone             = TRUE;
  mGpuDiag.PrepAttempted   = 1U;
  mGpuDiag.UefiToolSkipped = 0U;

  Status = gBS->LocateProtocol (&gEfiClockProtocolGuid, NULL, (VOID **)&Clock);
  if (EFI_ERROR (Status) || Clock == NULL) {
    (VOID)Np05jGpuPublishDiagVar (NULL);
    DEBUG ((DEBUG_WARN, "[Np05jGpuPrepDxe] EFI_CLOCK_PROTOCOL unavailable (%r); skipping GPU prep.\n", Status));
    return Status;
  }

  /* 1. Enable gcc_gpu_cfg_ahb_clk first so GPUCC AHB bus (0x03D90000) is clocked before GDSCs */
  if (!EFI_ERROR (Clock->GetClockID (Clock, "gcc_gpu_cfg_ahb_clk", &ClockId))) {
    Status = Clock->EnableClock (Clock, ClockId);
    DEBUG ((DEBUG_INFO, "[Np05jGpuPrepDxe] Pre-enable gcc_gpu_cfg_ahb_clk -> %r\n", Status));
  }

  /* 2. Enable primary GPU CX GDSC (votes VDD_CX + VDD_MX rails ON; mandatory for qcdxkm8480 init) */
  for (Idx = 0; Idx < ARRAY_SIZE (mGpuPrimaryPowerDomains); Idx++) {
    DEBUG ((DEBUG_INFO, "[Np05jGpuPrepDxe] Enabling GDSC %a...\n", mGpuPrimaryPowerDomains[Idx]));
    Status = Clock->GetClockPowerDomainID (Clock, mGpuPrimaryPowerDomains[Idx], &DomainId);
    if (!EFI_ERROR (Status)) {
      Status = Clock->EnableClockPowerDomain (Clock, DomainId);
      if (!EFI_ERROR (Status) && Idx == 0U) {
        CxEnabled = TRUE;
      }
    }
    DEBUG ((DEBUG_INFO, "[Np05jGpuPrepDxe] GDSC %a -> %r\n", mGpuPrimaryPowerDomains[Idx], Status));
  }

  /* 3. Enable SM8750 SMMU vote GDSCs safely (bounded timeout before ClockDxe 0xFB44) */
  for (Idx = 0; Idx < ARRAY_SIZE (mGpuSmmuVoteGdscs); Idx++) {
    if (EnableSmmuVoteGdscSafe (Clock, &mGpuSmmuVoteGdscs[Idx])) {
      SmmuGdsOk++;
    }
  }

  /* 4. Enable all GCC/GPUCC CX + SMMU + RSCC + CB clocks (gpu_cc_cx_gmu_clk = 500 MHz required) */
  for (Idx = 0; Idx < ARRAY_SIZE (mGpuClocks); Idx++) {
    Status = Clock->GetClockID (Clock, mGpuClocks[Idx], &ClockId);
    if (!EFI_ERROR (Status)) {
      if (Clock->SetClockFreqHz != NULL &&
          AsciiStrCmp (mGpuClocks[Idx], "gpu_cc_cx_gmu_clk") == 0) {
        Status = Clock->SetClockFreqHz (Clock, ClockId, SM8750_GMU_CLK_HZ, EFI_CLOCK_FREQUENCY_HZ_CLOSEST, &ResultFreq);
        DEBUG ((DEBUG_INFO, "[Np05jGpuPrepDxe] gpu_cc_cx_gmu_clk freq=%u Hz (%r)\n", ResultFreq, Status));
      }
      Status = Clock->EnableClock (Clock, ClockId);
      if (!EFI_ERROR (Status)) {
        ClksOk++;
      } else {
        DEBUG ((DEBUG_WARN, "[Np05jGpuPrepDxe] Clock %a enable -> %r\n", mGpuClocks[Idx], Status));
      }
    }
  }

#ifdef NP05J_PREAUTH_GPU_ZAP
  Np05jPreAuthGpuZapPas13 ();
#endif

  mGpuDiag.CxEnabled = CxEnabled ? 1U : 0U;
  mGpuDiag.SmmuGdsOk = SmmuGdsOk;
  mGpuDiag.ClksOk    = ClksOk;
  mGpuDiag.GmuFreqHz = ResultFreq;
  (VOID)Np05jGpuPublishDiagVar (NULL);

  DEBUG ((DEBUG_WARN, "[Np05jGpuPrepDxe] ReadyToBoot Done: CX=%d SmmuGds=%u/%u clks=%u/%u (CX_GMU=%u Hz).\n",
    CxEnabled, SmmuGdsOk, (UINT32)ARRAY_SIZE (mGpuSmmuVoteGdscs),
    ClksOk, (UINT32)ARRAY_SIZE (mGpuClocks), ResultFreq));
  return EFI_SUCCESS;
}

STATIC NP05J_GPU_DIAG_PROTOCOL mGpuDiagProtocol = {
  NP05J_GPU_DIAG_REVISION,
  &mGpuDiag,
  Np05jGpuEnsurePrepared,
  Np05jGpuPublishDiagVar
};

STATIC
VOID
EFIAPI
OnReadyToBootGpuPrep (
  IN EFI_EVENT Event,
  IN VOID     *Context
  )
{
  (VOID)Event;
  (VOID)Context;
  (VOID)Np05jGpuEnsurePrepared (&mGpuDiagProtocol);
}

EFI_STATUS
EFIAPI
Np05jGpuPrepEntry (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE *SystemTable
  )
{
  EFI_STATUS Status;
  EFI_HANDLE DiagHandle = NULL;

  (VOID)ImageHandle;
  (VOID)SystemTable;

  DEBUG ((DEBUG_INFO, "[Np05jGpuPrepDxe] Entry: Adreno 830v2 (0x%08x) deferred CX/SMMU-GDSC prep\n",
    ADRENO_830V2_CHIP_ID));

  /* Layer-4 Watchdog Guard: disarm 5-minute EFI watchdog early in Np05jGpuPrepEntry */
  (VOID)gBS->SetWatchdogTimer (0, 0x0000ULL, 0, NULL);

  /* Install Np05jGpuDiag protocol so Np05jAcpiPlatformDxe can gate GUOK deterministically */
  Status = gBS->InstallMultipleProtocolInterfaces (
                  &DiagHandle,
                  &gNp05jGpuDiagProtocolGuid,
                  &mGpuDiagProtocol,
                  NULL
                  );
  DEBUG ((DEBUG_INFO, "[Np05jGpuPrepDxe] Np05jGpuDiag protocol installed -> %r\n", Status));
  (VOID)Np05jGpuPublishDiagVar (&mGpuDiagProtocol);

  /* Always register ExitBootServices() IPCC/QUP/SPI/GICR IRQ quiesce callback */
  Status = gBS->CreateEventEx (
                  EVT_NOTIFY_SIGNAL,
                  TPL_CALLBACK,
                  Np05jQuiesceMdpIrqOnExitBootServices,
                  NULL,
                  &gEfiEventExitBootServicesGuid,
                  &mExitBootServicesEvent
                  );
  DEBUG ((DEBUG_INFO, "[Np05jGpuPrepDxe] ExitBootServices IRQ quiesce registered -> %r\n", Status));

  /* Layer-4 Watchdog Guard (WP-2C): disarm EFI watchdog at BeforeExitBootServices too */
  Status = gBS->CreateEventEx (
                  EVT_NOTIFY_SIGNAL,
                  TPL_CALLBACK,
                  Np05jWatchdogGuardBeforeExitBootServices,
                  NULL,
                  &gEfiEventBeforeExitBootServicesGuid,
                  &mBeforeExitBootServicesEvent
                  );
  DEBUG ((DEBUG_INFO, "[Np05jGpuPrepDxe] BeforeExitBootServices watchdog guard registered -> %r\n", Status));

  /* Defer GPU CX GDSC + 500 MHz GMU + 24-clock bring-up to ReadyToBoot (skip UEFI tools) */
  Status = gBS->CreateEventEx (
                  EVT_NOTIFY_SIGNAL,
                  TPL_CALLBACK,
                  OnReadyToBootGpuPrep,
                  NULL,
                  &gEfiEventReadyToBootGuid,
                  &mReadyToBootEvent
                  );
  DEBUG ((DEBUG_INFO, "[Np05jGpuPrepDxe] ReadyToBoot GPU CX prep registered -> %r\n", Status));

  return EFI_SUCCESS;
}
