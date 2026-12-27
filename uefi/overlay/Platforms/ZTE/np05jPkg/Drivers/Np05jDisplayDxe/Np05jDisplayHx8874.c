/** @file
  Np05jDisplayHx8874.c — Fail-closed SM8750 MDSS 11.0.0 inspector, Dual-DSI
  TPG-FIFO DBV-only (DCS 0x51) brightness/blank helper, and ExitBootServices()
  MDSS/MDP/DSI/GICD SPI 83 IRQ quiesce for Himax HX8874 Dual-DSI OLED.

  CRITICAL HARDWARE INVARIANT (Proven via Live MCP + ZTE HX8874 DTSI):
    Himax HX8874 does NOT support standalone DCS 0x28 -> 0x29 toggling without
    GPIO 98 reset + full 12-command DSIInitSequence (doing so wedges the DDIC
    into a solid orange screen). This module NEVER emits DCS 0x28, 0x29, or
    0x10, NEVER toggles GPIO 98, NEVER resets MDP_CTL_0, NEVER modifies DISP_CC
    clocks/GDSCs, and NEVER touches APPS SMMU SIDs 0x800/0x801/0x802/0x804.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>
#include <Library/BaseLib.h>
#include <Library/DebugLib.h>
#include <Library/IoLib.h>
#include <Library/TimerLib.h>

#include "Np05jDisplayHw.h"

#define NP05J_DSI_DMA_POLL_TRIES  500U /* 500 x 10 us = 5 ms bounded timeout */

BOOLEAN
Np05jDisplayIsMdssClocked (
  VOID
  )
{
  UINT32 GccDispAhb;
  UINT32 DispGdsc;
  UINT32 DispAhb;

  GccDispAhb = MmioRead32 ((UINTN)NP05J_GCC_DISP_AHB_CBCR);
  if ((GccDispAhb & NP05J_CBCR_CLK_OFF_BIT) != 0U) {
    return FALSE;
  }

  DispGdsc = MmioRead32 ((UINTN)NP05J_DISP_CC_MDSS_CORE_GDSCR);
  DispAhb  = MmioRead32 ((UINTN)NP05J_DISP_CC_MDSS_AHB_CBCR);
  return (BOOLEAN)(((DispGdsc & NP05J_GDSCR_PWR_ON_BIT) != 0U) &&
                   ((DispAhb & NP05J_CBCR_CLK_OFF_BIT) == 0U));
}

VOID
Np05jDisplayInspectLiveMdss (
  OUT BOOLEAN *MdssClocked,
  OUT BOOLEAN *AutoRefreshActive
  )
{
  UINT32 HwVer;
  UINT32 Vig0Addr;
  UINT32 Dma0Addr;
  UINT32 Tear1En;
  UINT32 Tear1Auto;
  UINT32 Tear2Auto;
  UINT32 Dsi0Ctrl;
  UINT32 Dsi1Ctrl;

  *MdssClocked       = FALSE;
  *AutoRefreshActive = FALSE;

  if (!Np05jDisplayIsMdssClocked ()) {
    DEBUG ((DEBUG_WARN, "[Np05jDisplayDxe] MDSS clocks/GDSC OFF; adopting Display_Reserved passively.\n"));
    return;
  }

  *MdssClocked = TRUE;

  HwVer     = MmioRead32 ((UINTN)NP05J_MDSS_HW_VERSION);
  Vig0Addr  = MmioRead32 ((UINTN)NP05J_MDP_VIG0_SSPP_SRC0_ADDR);
  Dma0Addr  = MmioRead32 ((UINTN)NP05J_MDP_DMA0_SSPP_SRC0_ADDR);
  Tear1En   = MmioRead32 ((UINTN)(NP05J_MDP_INTF1_TEAR_BASE + NP05J_TEAR_CHECK_EN_OFF));
  Tear1Auto = MmioRead32 ((UINTN)(NP05J_MDP_INTF1_TEAR_BASE + NP05J_TEAR_AUTOREFRESH_CFG_OFF));
  Tear2Auto = MmioRead32 ((UINTN)(NP05J_MDP_INTF2_TEAR_BASE + NP05J_TEAR_AUTOREFRESH_CFG_OFF));
  Dsi0Ctrl  = MmioRead32 ((UINTN)(NP05J_DSI0_BASE + NP05J_DSI_CTRL_OFF));
  Dsi1Ctrl  = MmioRead32 ((UINTN)(NP05J_DSI1_BASE + NP05J_DSI_CTRL_OFF));

  *AutoRefreshActive = (BOOLEAN)(((Tear1Auto & BIT31) != 0U) || ((Tear2Auto & BIT31) != 0U));

  DEBUG ((
    DEBUG_INFO,
    "[Np05jDisplayDxe] Adopted live MDSS v0x%08x: VIG0=0x%08x DMA0=0x%08x TEAR1=0x%x AUTO=(0x%08x,0x%08x) DSI=(0x%x,0x%x)\n",
    HwVer, Vig0Addr, Dma0Addr, Tear1En, Tear1Auto, Tear2Auto, Dsi0Ctrl, Dsi1Ctrl
    ));
}

UINT16
Np05jDisplayPctToDbv (
  IN UINT32 Pct
  )
{
  UINT32 Range;

  if (Pct == 0U) {
    return 0U;
  }
  if (Pct >= 100U) {
    return NP05J_HX8874_DBV_MAX;
  }

  Range = (UINT32)(NP05J_HX8874_DBV_MAX - NP05J_HX8874_DBV_MIN);
  return (UINT16)(NP05J_HX8874_DBV_MIN + ((Range * Pct) / 100U));
}

STATIC
VOID
Np05jDsiResetTpgFifo (
  IN UINT64 DsiBase
  )
{
  MmioWrite32 ((UINTN)(DsiBase + NP05J_DSI_TPG_CTRL_OFF), 0U);
  MmioWrite32 ((UINTN)(DsiBase + NP05J_DSI_TPG_DMA_FIFO_RST_OFF), 1U);
  MicroSecondDelay (1);
  MmioWrite32 ((UINTN)(DsiBase + NP05J_DSI_TPG_DMA_FIFO_RST_OFF), 0U);
  MemoryFence ();
}

/**
  Send ONLY MIPI DCS 0x51 <HI> <LO> (Set Display Brightness / DBV) via SM8750
  Dual-DSI0/DSI1 High-Speed Embedded TPG-FIFO Broadcast (zero SMMU DMA buffer
  allocation, zero DCS 0x28/0x29/0x10).
**/
EFI_STATUS
Np05jDisplaySendHx8874DbvOnly (
  IN UINT16 Dbv
  )
{
  UINT32 Dsi0Ctrl;
  UINT32 Dsi1Ctrl;
  UINT32 SavedDmaCtrl0;
  UINT32 SavedDmaCtrl1;
  UINT32 DmaCtrl0;
  UINT32 DmaCtrl1;
  UINT32 TpgCtrl;
  UINT32 Word0;
  UINT32 Word1;
  UINT32 IntCtrl0;
  UINT32 IntCtrl1;
  UINT32 Tries;
  BOOLEAN Done = FALSE;

  if (!Np05jDisplayIsMdssClocked ()) {
    return EFI_NOT_READY;
  }

  Dsi0Ctrl = MmioRead32 ((UINTN)(NP05J_DSI0_BASE + NP05J_DSI_CTRL_OFF));
  Dsi1Ctrl = MmioRead32 ((UINTN)(NP05J_DSI1_BASE + NP05J_DSI_CTRL_OFF));
  if (((Dsi0Ctrl & (NP05J_DSI_CTRL_EN | NP05J_DSI_CTRL_CMD_MODE_EN)) !=
       (NP05J_DSI_CTRL_EN | NP05J_DSI_CTRL_CMD_MODE_EN)) ||
      ((Dsi1Ctrl & (NP05J_DSI_CTRL_EN | NP05J_DSI_CTRL_CMD_MODE_EN)) !=
       (NP05J_DSI_CTRL_EN | NP05J_DSI_CTRL_CMD_MODE_EN)))
  {
    DEBUG ((DEBUG_WARN, "[Np05jDisplayDxe] DSI0/1 not in active CMD mode (0x%x/0x%x); skipped DBV write.\n",
      Dsi0Ctrl, Dsi1Ctrl));
    return EFI_NOT_READY;
  }

  if (Dbv > NP05J_HX8874_DBV_MAX) {
    Dbv = NP05J_HX8874_DBV_MAX;
  }

  /* Qualcomm MSM Embedded MIPI DSI Long Write packet (8 bytes = 2 DWORDs, even):
   *   Word0 = { WC_LO=0x03, WC_HI=0x00, DT=0x39 (DCS Long Write), FLAGS=0xC0 (LAST|LONG) }
   *   Word1 = { DCS=0x51, DBV_HI, DBV_LO, PAD=0xFF }
   * Verified directly from ZTE NP05J dsi_ctrl.c (dsi_ctrl_copy_and_pad_cmd). */
  Word0 = 0xC0390003U;
  Word1 = 0xFF000051U | ((UINT32)((Dbv >> 8) & 0xFFU) << 8) | ((UINT32)(Dbv & 0xFFU) << 16);

  SavedDmaCtrl0 = MmioRead32 ((UINTN)(NP05J_DSI0_BASE + NP05J_DSI_CMD_MODE_DMA_CTRL_OFF));
  SavedDmaCtrl1 = MmioRead32 ((UINTN)(NP05J_DSI1_BASE + NP05J_DSI_CMD_MODE_DMA_CTRL_OFF));

  /* 1. Reset both TPG FIFOs and enable TPG DMA FIFO custom mode */
  Np05jDsiResetTpgFifo (NP05J_DSI0_BASE);
  Np05jDsiResetTpgFifo (NP05J_DSI1_BASE);

  TpgCtrl = NP05J_DSI_TPG_CMD_DMA_EN | NP05J_DSI_TPG_DMA_FIFO_MODE | NP05J_DSI_TPG_CMD_DMA_PAT_CUST;
  MmioWrite32 ((UINTN)(NP05J_DSI0_BASE + NP05J_DSI_TPG_CTRL_OFF), TpgCtrl);
  MmioWrite32 ((UINTN)(NP05J_DSI1_BASE + NP05J_DSI_TPG_CTRL_OFF), TpgCtrl);

  /* 2. Push 2 DWORDs (even count required by 64-bit TPG FIFO) to both DSI0 & DSI1 */
  MmioWrite32 ((UINTN)(NP05J_DSI0_BASE + NP05J_DSI_TPG_DMA_INIT_VAL_OFF), Word0);
  MmioWrite32 ((UINTN)(NP05J_DSI0_BASE + NP05J_DSI_TPG_DMA_INIT_VAL_OFF), Word1);
  MmioWrite32 ((UINTN)(NP05J_DSI1_BASE + NP05J_DSI_TPG_DMA_INIT_VAL_OFF), Word0);
  MmioWrite32 ((UINTN)(NP05J_DSI1_BASE + NP05J_DSI_TPG_DMA_INIT_VAL_OFF), Word1);

  /* 3. Configure Dual-DSI HS Broadcast Embedded Mode (DSI0=Master, DSI1=Slave, POWER_MODE=0 HS) */
  DmaCtrl0 = (SavedDmaCtrl0 & ~NP05J_DSI_DMA_POWER_MODE_LP) |
             NP05J_DSI_DMA_BROADCAST_EN | NP05J_DSI_DMA_BROADCAST_MASTER | NP05J_DSI_DMA_EMBEDDED_MODE;
  DmaCtrl1 = (SavedDmaCtrl1 & ~(NP05J_DSI_DMA_POWER_MODE_LP | NP05J_DSI_DMA_BROADCAST_MASTER)) |
             NP05J_DSI_DMA_BROADCAST_EN | NP05J_DSI_DMA_EMBEDDED_MODE;

  MmioWrite32 ((UINTN)(NP05J_DSI1_BASE + NP05J_DSI_CMD_MODE_DMA_CTRL_OFF), DmaCtrl1);
  MmioWrite32 ((UINTN)(NP05J_DSI1_BASE + NP05J_DSI_DMA_CMD_LENGTH_OFF),    8U);
  MmioWrite32 ((UINTN)(NP05J_DSI0_BASE + NP05J_DSI_CMD_MODE_DMA_CTRL_OFF), DmaCtrl0);
  MmioWrite32 ((UINTN)(NP05J_DSI0_BASE + NP05J_DSI_DMA_CMD_LENGTH_OFF),    8U);

  /* Clear stale CMD_MODE_DMA_DONE status bits before trigger */
  MmioWrite32 ((UINTN)(NP05J_DSI0_BASE + NP05J_DSI_INT_CTRL_OFF), NP05J_DSI_INT_CMD_DMA_DONE_STAT);
  MmioWrite32 ((UINTN)(NP05J_DSI1_BASE + NP05J_DSI_INT_CTRL_OFF), NP05J_DSI_INT_CMD_DMA_DONE_STAT);
  MemoryFence ();

  /* 4. Kick off synchronized broadcast trigger on Master (DSI0) and poll BOTH DSI0 & DSI1 bounded 5 ms */
  MmioWrite32 ((UINTN)(NP05J_DSI0_BASE + NP05J_DSI_DMA_SW_TRIGGER_OFF), 1U);
  for (Tries = 0U; Tries < NP05J_DSI_DMA_POLL_TRIES; Tries++) {
    IntCtrl0 = MmioRead32 ((UINTN)(NP05J_DSI0_BASE + NP05J_DSI_INT_CTRL_OFF));
    IntCtrl1 = MmioRead32 ((UINTN)(NP05J_DSI1_BASE + NP05J_DSI_INT_CTRL_OFF));
    if (((IntCtrl0 & NP05J_DSI_INT_CMD_DMA_DONE_STAT) != 0U) &&
        ((IntCtrl1 & NP05J_DSI_INT_CMD_DMA_DONE_STAT) != 0U))
    {
      Done = TRUE;
      break;
    }
    MicroSecondDelay (10);
  }

  /* 5. Always clean up TPG FIFO & restore DMA_CTRL so Windows qcdxkm8480 sees spotless DSI state */
  MmioWrite32 ((UINTN)(NP05J_DSI0_BASE + NP05J_DSI_INT_CTRL_OFF), NP05J_DSI_INT_CMD_DMA_DONE_STAT);
  MmioWrite32 ((UINTN)(NP05J_DSI1_BASE + NP05J_DSI_INT_CTRL_OFF), NP05J_DSI_INT_CMD_DMA_DONE_STAT);
  Np05jDsiResetTpgFifo (NP05J_DSI0_BASE);
  Np05jDsiResetTpgFifo (NP05J_DSI1_BASE);
  MmioWrite32 ((UINTN)(NP05J_DSI1_BASE + NP05J_DSI_CMD_MODE_DMA_CTRL_OFF), SavedDmaCtrl1);
  MmioWrite32 ((UINTN)(NP05J_DSI0_BASE + NP05J_DSI_CMD_MODE_DMA_CTRL_OFF), SavedDmaCtrl0);
  MemoryFence ();

  if (!Done) {
    DEBUG ((DEBUG_WARN, "[Np05jDisplayDxe] DSI DBV=0x%04x broadcast poll timed out after 5ms.\n", Dbv));
    return EFI_TIMEOUT;
  }

  return EFI_SUCCESS;
}

/**
  ExitBootServices() MDSS/MDP/DSI/GICD SPI 83 IRQ quiesce (UEFI Spec §7.4 safe:
  MMIO-only, zero Boot Services calls). Preserves live continuous-splash scanout,
  MDP_CTL_0, Dual-DSI PHYs/clocks, and ABL Display SMMU SIDs 0x800/0x801/0x802/0x804.
**/
VOID
Np05jDisplayQuiesceIrqsForEbs (
  VOID
  )
{
  UINT32 HwIntr;
  UINTN  Idx;

  if (Np05jDisplayIsMdssClocked ()) {
    HwIntr = MmioRead32 ((UINTN)NP05J_MDSS_HW_INTR_STATUS);

    /* Mask & clear SSPP_TOP0 MDP interrupts */
    MmioWrite32 ((UINTN)NP05J_MDP_INTR2_EN,        0U);
    MmioWrite32 ((UINTN)NP05J_MDP_INTR_EN,         0U);
    MmioWrite32 ((UINTN)NP05J_MDP_HIST_INTR_EN,    0U);
    MmioWrite32 ((UINTN)NP05J_MDP_INTR_CLEAR,      0xFFFFFFFFU);
    MmioWrite32 ((UINTN)NP05J_MDP_HIST_INTR_CLEAR, 0xFFFFFFFFU);
    MmioWrite32 ((UINTN)NP05J_MDP_INTR2_CLEAR,     0xFFFFFFFFU);

    /* Mask & clear all 9 MDP interface interrupts (INTF_0..INTF_8) */
    for (Idx = 0U; Idx < NP05J_MDP_INTF_COUNT; Idx++) {
      UINT64 IntfBase = NP05J_MDP_INTF_0_BASE + ((UINT64)Idx * NP05J_MDP_INTF_STRIDE);
      MmioWrite32 ((UINTN)(IntfBase + NP05J_MDP_INTF_INTR_EN_OFF),    0U);
      MmioWrite32 ((UINTN)(IntfBase + NP05J_MDP_INTF_INTR_CLEAR_OFF), 0xFFFFFFFFU);
    }

    /* Mask & clear Dual-DSI TEAR_IRQ interrupts (INTF_1 & INTF_2) */
    MmioWrite32 ((UINTN)(NP05J_MDP_INTF1_TEAR_IRQ_BASE + NP05J_TEAR_IRQ_INTR_EN_OFF),    0U);
    MmioWrite32 ((UINTN)(NP05J_MDP_INTF1_TEAR_IRQ_BASE + NP05J_TEAR_IRQ_INTR_CLEAR_OFF), 0xFFFFFFFFU);
    MmioWrite32 ((UINTN)(NP05J_MDP_INTF2_TEAR_IRQ_BASE + NP05J_TEAR_IRQ_INTR_EN_OFF),    0U);
    MmioWrite32 ((UINTN)(NP05J_MDP_INTF2_TEAR_IRQ_BASE + NP05J_TEAR_IRQ_INTR_CLEAR_OFF), 0xFFFFFFFFU);

    /* Mask & ack DSI0/DSI1 INT_CTRL whenever controller is enabled or IRQ is pending */
    if (((MmioRead32 ((UINTN)(NP05J_DSI0_BASE + NP05J_DSI_CTRL_OFF)) & NP05J_DSI_CTRL_EN) != 0U) ||
        ((HwIntr & NP05J_MDSS_HW_INTR_DSI0_BIT) != 0U))
    {
      MmioWrite32 ((UINTN)(NP05J_DSI0_BASE + NP05J_DSI_INT_CTRL_OFF), NP05J_DSI_INT_CTRL_MASK_ACK_ALL);
    }
    if (((MmioRead32 ((UINTN)(NP05J_DSI1_BASE + NP05J_DSI_CTRL_OFF)) & NP05J_DSI_CTRL_EN) != 0U) ||
        ((HwIntr & NP05J_MDSS_HW_INTR_DSI1_BIT) != 0U))
    {
      MmioWrite32 ((UINTN)(NP05J_DSI1_BASE + NP05J_DSI_INT_CTRL_OFF), NP05J_DSI_INT_CTRL_MASK_ACK_ALL);
    }

    MemoryFence ();
  }

  /* Disable, clear pending, and deactivate SPI 83 (INTID 115 / 0x73) at GICv3 Distributor */
  MmioWrite32 ((UINTN)NP05J_GICD_ICENABLER3, NP05J_GICD_MDP_VSYNC_BIT);
  MmioWrite32 ((UINTN)NP05J_GICD_ICPENDR3,   NP05J_GICD_MDP_VSYNC_BIT);
  MmioWrite32 ((UINTN)NP05J_GICD_ICACTIVER3, NP05J_GICD_MDP_VSYNC_BIT);
  MemoryFence ();
}
