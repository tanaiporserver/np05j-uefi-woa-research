/** @file
  Np05jDisplayHw.h — SM8750 (Pakala / MDSS 11.0.0) & HX8874 Dual-DSI OLED
  hardware definitions and Qualcomm Display Power Control protocol types
  for open-source Np05jDisplayDxe.

  All physical register addresses are verified directly against Qualcomm
  BOOT.MXF.2.5.1 (mdssreg_1100.h & HALDSILib_11xx/HALdsi.c) and ZTE NP05J
  display-drivers (dsi_ctrl_hw_cmn.c & dsi-panel-zte-himax-hx8874-9p06-dsc-cmd.dtsi).

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#ifndef NP05J_DISPLAY_HW_H_
#define NP05J_DISPLAY_HW_H_

#include <Uefi.h>
#include <Protocol/DiskIo.h>
#include <Protocol/GraphicsOutput.h>
#include <Protocol/EFIDisplayPwr.h>
#include <Protocol/EFIDisplayUtils.h>

/* =========================================================================
 * Native HX8874 9.06" Dual-DSI DSC Command-Mode OLED Geometry & Memory
 * ========================================================================= */
#define NP05J_DISP_DEFAULT_WIDTH        2400U
#define NP05J_DISP_DEFAULT_HEIGHT       1504U
#define NP05J_DISP_BYTES_PER_PIXEL      4U
#define NP05J_DISP_FB_FALLBACK_BASE     0xFC800000ULL
#define NP05J_DISP_FB_FALLBACK_SIZE     0x02B00000ULL

/* HX8874 DBV brightness range (dsi-panel-zte-himax-hx8874-9p06-dsc-cmd.dtsi) */
#define NP05J_HX8874_DBV_MIN            0x0019U /* 25   */
#define NP05J_HX8874_DBV_DEFAULT        0x0800U /* 2048 (~50% boot luminance) */
#define NP05J_HX8874_DBV_MAX            0x1B20U /* 6944 */

/* =========================================================================
 * SM8750 Clock / GDSC Guards (Fail-Closed Gate Before Any 0x0AE00000 MMIO)
 * ========================================================================= */
#define NP05J_GCC_DISP_AHB_CBCR         0x00127004ULL /* BIT31 == 0 -> CLK ON */
#define NP05J_DISP_CC_MDSS_AHB_CBCR     0x0AF080B0ULL /* BIT31 == 0 -> CLK ON */
#define NP05J_DISP_CC_MDSS_CORE_GDSCR   0x0AF09000ULL /* BIT31 == 1 -> PWR ON */
#define NP05J_CBCR_CLK_OFF_BIT          BIT31
#define NP05J_GDSCR_PWR_ON_BIT          BIT31

/* =========================================================================
 * SM8750 MDSS 11.0.0 Register Map (Base = 0x0AE00000)
 * ========================================================================= */
#define NP05J_MDSS_BASE                 0x0AE00000ULL
#define NP05J_MDSS_HW_VERSION           (NP05J_MDSS_BASE + 0x00000000ULL)
#define NP05J_MDSS_HW_INTR_STATUS       (NP05J_MDSS_BASE + 0x00000010ULL)
#define NP05J_MDSS_HW_INTR_DSI0_BIT     BIT4
#define NP05J_MDSS_HW_INTR_DSI1_BIT     BIT5

/* MDP SSPP_TOP0 Interrupts */
#define NP05J_MDP_INTR2_EN              (NP05J_MDSS_BASE + 0x00001008ULL)
#define NP05J_MDP_INTR_EN               (NP05J_MDSS_BASE + 0x00001010ULL)
#define NP05J_MDP_INTR_CLEAR            (NP05J_MDSS_BASE + 0x00001018ULL)
#define NP05J_MDP_HIST_INTR_EN          (NP05J_MDSS_BASE + 0x0000101CULL)
#define NP05J_MDP_HIST_INTR_CLEAR       (NP05J_MDSS_BASE + 0x00001024ULL)
#define NP05J_MDP_INTR2_CLEAR           (NP05J_MDSS_BASE + 0x0000102CULL)

/* MDP SSPP Source Addresses (Read-Only Adoption Telemetry) */
#define NP05J_MDP_VIG0_SSPP_SRC0_ADDR   (NP05J_MDSS_BASE + 0x00005014ULL)
#define NP05J_MDP_DMA0_SSPP_SRC0_ADDR   (NP05J_MDSS_BASE + 0x00025014ULL)

/* MDP CTL_0 (Read-Only Telemetry — NEVER reset!) */
#define NP05J_MDP_CTL0_START            (NP05J_MDSS_BASE + 0x0001601CULL)

/* MDP INTF_0..8 Interrupts & Dual-DSI INTF_1/2 TEAR / Auto-Refresh */
#define NP05J_MDP_INTF_0_BASE           (NP05J_MDSS_BASE + 0x00035000ULL)
#define NP05J_MDP_INTF_STRIDE           0x00001000ULL
#define NP05J_MDP_INTF_COUNT            9U
#define NP05J_MDP_INTF_INTR_EN_OFF      0x000001C0ULL
#define NP05J_MDP_INTF_INTR_CLEAR_OFF   0x000001C8ULL

#define NP05J_MDP_INTF1_TEAR_BASE       (NP05J_MDSS_BASE + 0x00036280ULL)
#define NP05J_MDP_INTF2_TEAR_BASE       (NP05J_MDSS_BASE + 0x00037280ULL)
#define NP05J_TEAR_CHECK_EN_OFF         0x00000004ULL
#define NP05J_TEAR_AUTOREFRESH_CFG_OFF  0x00000034ULL

#define NP05J_MDP_INTF1_TEAR_IRQ_BASE   (NP05J_MDSS_BASE + 0x00036800ULL)
#define NP05J_MDP_INTF2_TEAR_IRQ_BASE   (NP05J_MDSS_BASE + 0x00037800ULL)
#define NP05J_TEAR_IRQ_INTR_EN_OFF      0x00000000ULL
#define NP05J_TEAR_IRQ_INTR_CLEAR_OFF   0x00000008ULL

/* =========================================================================
 * SM8750 Dual-DSI Controllers (DSI_0 = Master, DSI_1 = Slave)
 * ========================================================================= */
#define NP05J_DSI0_BASE                 (NP05J_MDSS_BASE + 0x00094000ULL)
#define NP05J_DSI1_BASE                 (NP05J_MDSS_BASE + 0x00096000ULL)

#define NP05J_DSI_HW_VERSION_OFF        0x0000ULL
#define NP05J_DSI_CTRL_OFF              0x0004ULL /* BIT0=EN, BIT2=CMD_MODE_EN */
#define NP05J_DSI_STATUS_OFF            0x0008ULL
#define NP05J_DSI_CMD_MODE_DMA_CTRL_OFF 0x003CULL
#define NP05J_DSI_DMA_CMD_LENGTH_OFF    0x004CULL
#define NP05J_DSI_DMA_SW_TRIGGER_OFF    0x0090ULL
#define NP05J_DSI_INT_CTRL_OFF          0x0110ULL
#define NP05J_DSI_TPG_CTRL_OFF          0x015CULL
#define NP05J_DSI_TPG_DMA_INIT_VAL_OFF  0x017CULL
#define NP05J_DSI_TPG_DMA_FIFO_RST_OFF  0x01ECULL

/* DSI_CTRL bits */
#define NP05J_DSI_CTRL_EN               BIT0
#define NP05J_DSI_CTRL_CMD_MODE_EN      BIT2

/* DSI_COMMAND_MODE_DMA_CTRL bits */
#define NP05J_DSI_DMA_BROADCAST_EN      BIT31
#define NP05J_DSI_DMA_BROADCAST_MASTER  BIT30
#define NP05J_DSI_DMA_EMBEDDED_MODE     BIT28
#define NP05J_DSI_DMA_POWER_MODE_LP     BIT26 /* 0 = High-Speed (HS), 1 = Low-Power (LP) */

/* DSI_TEST_PATTERN_GEN_CTRL bits for TPG DMA FIFO mode */
#define NP05J_DSI_TPG_CMD_DMA_EN        BIT1
#define NP05J_DSI_TPG_DMA_FIFO_MODE     BIT2
#define NP05J_DSI_TPG_CMD_DMA_PAT_CUST  (0x3U << 16)

/* DSI_INT_CTRL bits */
#define NP05J_DSI_INT_CMD_DMA_DONE_STAT BIT0
#define NP05J_DSI_INT_CTRL_MASK_ACK_ALL 0x55555555U

/* GICv3 Distributor SPI 83 (INTID 115 / 0x73) — MDSS VSYNC/MDP IRQ */
#define NP05J_GICD_ICENABLER3           0x1600018CULL
#define NP05J_GICD_ICPENDR3             0x1600028CULL
#define NP05J_GICD_ICACTIVER3           0x1600038CULL
#define NP05J_GICD_MDP_VSYNC_BIT        BIT19

/* =========================================================================
 * Qualcomm Display Power Control Protocol (BOOT.MXF.2.5.1 EFIDisplayPwrCtrl.h)
 * GUID: {7bfa4293-7aa4-4375-b63c-b6aab786c43c}
 * ========================================================================= */
#define NP05J_DISPLAY_PWR_CTRL_REVISION 0x0000000000010000ULL

#define NP05J_DISPLAY_PWR_CTRL_PROTOCOL_GUID \
  { 0x7bfa4293, 0x7aa4, 0x4375, { 0xb6, 0x3c, 0xb6, 0xaa, 0xb7, 0x86, 0xc4, 0x3c } }

typedef enum {
  Np05jDisplayTypePrimary = 0,
  Np05jDisplayTypeExternal,
  Np05jDisplayTypeAll,
  Np05jDisplayTypeSecondary,
  Np05jDisplayTypeInternalAll,
  Np05jDisplayTypeExternal2,
  Np05jDisplayTypeExternal3,
  Np05jDisplayTypeExternal4,
  Np05jDisplayTypeExternal5,
  Np05jDisplayTypeExternal6,
  Np05jDisplayTypeMax
} NP05J_DISPLAY_TYPE;

typedef enum {
  Np05jDisplayPwrCtrlOff = 0,
  Np05jDisplayPwrCtrlOn,
  Np05jDisplayPwrCtrlMax
} NP05J_DISPLAY_PWR_CTRL_STATE;

typedef EFI_STATUS (EFIAPI *NP05J_DISPLAY_PANEL_PWR_CTRL) (
  IN NP05J_DISPLAY_TYPE           DisplayType,
  IN NP05J_DISPLAY_PWR_CTRL_STATE DisplayState
  );

typedef EFI_STATUS (EFIAPI *NP05J_DISPLAY_PANEL_PWR_STATUS) (
  IN  NP05J_DISPLAY_TYPE           DisplayType,
  OUT NP05J_DISPLAY_PWR_CTRL_STATE *DisplayState
  );

typedef EFI_STATUS (EFIAPI *NP05J_DISPLAY_BL_LEVEL_CTRL) (
  IN NP05J_DISPLAY_TYPE DisplayType,
  IN UINT32             BrightnessLevel
  );

typedef EFI_STATUS (EFIAPI *NP05J_DISPLAY_BL_LEVEL_STATUS) (
  IN  NP05J_DISPLAY_TYPE DisplayType,
  OUT UINT32             *BrightnessLevel
  );

typedef struct {
  UINT64                         Revision;
  NP05J_DISPLAY_PANEL_PWR_CTRL   DisplayPanelPowerControl;
  NP05J_DISPLAY_PANEL_PWR_STATUS DisplayPanelPowerStatus;
  NP05J_DISPLAY_BL_LEVEL_CTRL    DisplayBacklightBrightnessLevelControl;
  NP05J_DISPLAY_BL_LEVEL_STATUS  DisplayBacklightBrightnessLevelStatus;
} NP05J_QCOM_DISPLAY_PWR_CTRL_PROTOCOL;

/* =========================================================================
 * Internal Driver Context & Cross-File Prototypes
 * ========================================================================= */
typedef struct {
  EFI_PHYSICAL_ADDRESS FrameBufferBase;
  UINTN                FrameBufferSize;
  UINT32               Width;
  UINT32               Height;
  UINT32               PixelsPerScanLine;
  UINT32               StrideBytes;
  BOOLEAN              MdssClocked;
  BOOLEAN              AutoRefreshActive;
  BOOLEAN              PowerOn;
  UINT32               BrightnessPct;
  UINT16               CurrentDbv;
  UINT16               SavedDbv;
} NP05J_DISPLAY_CONTEXT;

extern NP05J_DISPLAY_CONTEXT gNp05jDispCtx;

/* Np05jDisplayBlt.c */
EFI_STATUS
EFIAPI
Np05jDisplayGopBlt (
  IN EFI_GRAPHICS_OUTPUT_PROTOCOL      *This,
  IN EFI_GRAPHICS_OUTPUT_BLT_PIXEL     *BltBuffer OPTIONAL,
  IN EFI_GRAPHICS_OUTPUT_BLT_OPERATION BltOperation,
  IN UINTN                             SourceX,
  IN UINTN                             SourceY,
  IN UINTN                             DestinationX,
  IN UINTN                             DestinationY,
  IN UINTN                             Width,
  IN UINTN                             Height,
  IN UINTN                             Delta OPTIONAL
  );

VOID
Np05jDisplayBlankFbBlack (
  VOID
  );

/* Np05jDisplayHx8874.c */
BOOLEAN
Np05jDisplayIsMdssClocked (
  VOID
  );

VOID
Np05jDisplayInspectLiveMdss (
  OUT BOOLEAN *MdssClocked,
  OUT BOOLEAN *AutoRefreshActive
  );

EFI_STATUS
Np05jDisplaySendHx8874DbvOnly (
  IN UINT16 Dbv
  );

UINT16
Np05jDisplayPctToDbv (
  IN UINT32 Pct
  );

VOID
Np05jDisplayQuiesceIrqsForEbs (
  VOID
  );

#endif /* NP05J_DISPLAY_HW_H_ */
