/** @file
  Np05jUsbCTypeCDxe.c — Complete USB-C Controller DXE Driver for nubia REDMAGIC Astra (NP05J, SM8750)

  Capabilities:
    1. USB Auto Role Switch (Host <-> Device + Simultaneous PD Sink Dock + xHCI Host)
       - DWC3 (0x0A600000 GCTL.PRTCAPDIR), TLMM GPIO61 (usb_phy_ps), QMP Combo PHY (0x088E8000)
       - Periodic 250 ms Type-C CC/PD state machine + ReadyToBoot Windows handoff + clean ExitBootServices teardown
    2. USB-C PD Charging & VBUS/VCONN Power Control
       - Binary-verified QCOM_USBPWRCTRL_PROTOCOL (GetTypeCPortStatus, GetVbusDetectStatus, GetPDStatus,
         SetSinkPower, SetSourcePower, SetVbusEn, SetVconnEn) + EFI_CHARGER_EX_PROTOCOL
       - Anti-backfeed interlock: NEVER drives VBUS Source when Sink VBUS or PD Charger is present!
    3. USB-C DisplayPort 1.4 Alt-Mode Output
       - MDSS DP 1.4 (AHB 0x0AF54000, AUX 0x0AF54200, Link 0x0AF55000, P0 0x0AF56000)
       - QMP USB3/DP Combo PHY (0x088E8000, DP PLL 0x088EB000, DP TX0/1 0x088EB400/800, DP PHY 0x088EBC00)
       - Exact NP05J PCB aux-cfg0..9 calibration & HBR/HBR2/HBR3 swing/pre-emphasis LUTs from dtbo_35_id0x0.dts
       - ON Semi NB7VPQ904M Redriver (I2C QUPv3_1 SE5 = Instance 14, Addr 0x1C) with NP05J lane-channel-swap + EQ
    4. USB-C AUX Output (Dual-Purpose)
       - DisplayPort Native AUX & I2C-over-AUX Transaction Engine (reads external DPCD 0x00000..0x0000F & EDID 0x50)
       - Qualcomm WCD939x USB-SS SBU / Analog Audio Headset AUX Switch (I2C QUPv3_1 SE3 = Instance 12, Addr 0x0E)
         switching SBU1/SBU2 between DP AUX_P/N (Normal/Flipped) and USB-C Analog Audio Headset AUX Output (RA_RA)!

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>
#include <Guid/EventGroup.h>
#include <Guid/Fdt.h>
#include <Guid/GlobalVariable.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/CacheMaintenanceLib.h>
#include <Library/DebugLib.h>
#include <Library/IoLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/Np05jSmcLib.h>
#include <Library/TimerLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include <Protocol/BlockIo.h>
#include <Protocol/DiskIo.h>
#include <Protocol/EFIChargerEx.h>
#include <Protocol/EFIClock.h>
#include <Protocol/GraphicsOutput.h>
#include <Protocol/EFIDisplayUtils.h>
#include <Protocol/Np05jGunyahRm.h>
#include <Protocol/Np05jUsbCTypeC.h>
#include "../Np05jPmicGlinkDxe/Np05jPmicGlinkMsg.h"
#include "Sm8750QmpInitSeq.h"

/* ============================================================================
 * SM8750 / NP05J Verified Hardware Register Map (dtbo_35_id0x0.dts & vendor_boot_3.dts)
 * ============================================================================ */

/* DWC3 USB 3.2 Controller (0x0A600000) */
#define SM8750_DWC3_BASE                0x0A600000ULL
#define DWC3_GSBUSCFG1                  0xC104ULL
#define DWC3_GRXTHRCFG                  0xC10CULL
#define DWC3_GCTL                       0xC110ULL
#define DWC3_GUCTL1                     0xC11CULL
#define DWC3_GSNPSID                    0xC120ULL
#define DWC3_GUSB2PHYCFG0               0xC200ULL
#define DWC3_GUSB3PIPECTL0              0xC2C0ULL
#define DWC3_PORTSC_20                  0x0430ULL  /* HWIO_USB3_PRI_PORTSC_20_REGS_p_PORTSC_20_OFFS(0) */
#define DWC3_PORTSC_30                  0x0440ULL  /* HWIO_USB3_PRI_PORTSC_30_REGS_p_PORTSC_30_OFFS(0) */
#define DWC3_PORTSC_WCE                 (1U << 25) /* 0x02000000 */
#define DWC3_GUCTL3                     0xC60CULL
#define DWC3_DCTL                       0xC704ULL
#define DWC3_DCTL_U1U2_MASK             0x00001E00U /* INITU2ENA[12]|ACCEPTU2ENA[11]|INITU1ENA[10]|ACCEPTU1ENA[9] */
#define DWC31_LINK_LU3LFPSRXTIM         0xD010ULL
#define DWC3_LLUCTL                     0xD024ULL
#define DWC3_LLUCTL_FORCE_GEN1          (1U << 10)
#define SM8750_QSCRATCH_GENERAL_CFG     0x0A6F8808ULL
#define DWC3_GCTL_PRTCAPDIR_SHIFT       12U
#define DWC3_GCTL_PRTCAPDIR_MASK        (0x3U << DWC3_GCTL_PRTCAPDIR_SHIFT)
#define DWC3_GCTL_PRTCAP_HOST           (0x1U << DWC3_GCTL_PRTCAPDIR_SHIFT)
#define DWC3_GCTL_PRTCAP_DEVICE         (0x2U << DWC3_GCTL_PRTCAPDIR_SHIFT)
#define DWC3_GCTL_PRTCAP_OTG            (0x3U << DWC3_GCTL_PRTCAPDIR_SHIFT)

/* TLMM GPIO 61 (0x3D) — NP05J usb_phy_ps Type-C orientation output */
#define SM8750_TLMM_BASE                0x0F100000ULL
#define NP05J_GPIO_USB_PHY_PS           61U
#define TLMM_GPIO_CFG(n)                (SM8750_TLMM_BASE + ((UINT64)(n) * 0x1000ULL) + 0x00ULL)
#define TLMM_GPIO_IN_OUT(n)             (SM8750_TLMM_BASE + ((UINT64)(n) * 0x1000ULL) + 0x04ULL)

/* QMP USB3/DP Combo PHY & DP 3nm PHY (0x088E8000..0x088EBFFF) */
#define SM8750_QMP_USB3_DP_COM_BASE     0x088E8000ULL
#define QMP_COM_PHY_MODE_CTRL           0x00ULL  // bit0=USB3, bit1=DP (1=USB3, 2=4L-DP, 3=2L-USB3+2L-DP)
#define QMP_COM_SW_RESET                0x04ULL
#define QMP_COM_POWER_DOWN_CTRL         0x08ULL
#define QMP_COM_TYPEC_CTRL              0x10ULL  // bit0=SW_PORTSELECT_VAL (0=CC1, 1=CC2), bit1=SW_PORTSELECT_MUX (1=SW)
#define QMP_COM_SWI_CTRL                0x1CULL
#define SM8750_QMP_USB3_PCS_SW_RESET    0x088E9E00ULL
#define SM8750_QMP_USB3_PCS_STATUS1     0x088E9E14ULL
#define SM8750_QMP_USB3_PCS_PWR_DN_CTRL 0x088E9E40ULL
#define SM8750_QMP_USB3_PCS_START_CTRL  0x088E9E44ULL

#define SM8750_QMP_DP_PLL_BASE          0x088EB000ULL
#define SM8750_QMP_DP_TX0_BASE          0x088EB400ULL
#define SM8750_QMP_DP_TX1_BASE          0x088EB800ULL
#define SM8750_QMP_DP_PHY_BASE          0x088EBC00ULL
#define QMP_DP_PHY_PD_CTL               0x018ULL
#define QMP_DP_PHY_AUX_INTERRUPT_MASK   0x048ULL
#define QMP_DP_PHY_MODE                 0x010ULL
#define QMP_DP_PHY_STATUS               0x0DCULL
#define QMP_DP_TX_DRV_LVL               0x01CULL
#define QMP_DP_TX_EMP_POST1_LVL         0x00CULL

/* MDSS DisplayPort 1.4 Controller (qcom,dp_display@af54000) */
#define SM8750_MDSS_DP_AHB_BASE         0x0AF54000ULL
#define SM8750_MDSS_DP_AUX_BASE         0x0AF54200ULL
#define SM8750_MDSS_DP_LINK_BASE        0x0AF55000ULL
#define SM8750_MDSS_DP_P0_BASE          0x0AF56000ULL

#define DP_AHB_HW_VERSION               0x000ULL
#define DP_AHB_INTR_STATUS              0x020ULL
#define DP_AHB_INTR_STATUS2             0x024ULL
#define DP_AHB_HPD_CTRL                 0x000ULL /* in AUX block +0x000 */

/* MDSS DP AUX Register Offsets (relative to SM8750_MDSS_DP_AUX_BASE = 0x0AF54200) */
#define DP_AUX_CTRL                     0x030ULL
#define DP_AUX_DATA                     0x034ULL
#define DP_AUX_TRANS_CTRL               0x038ULL
#define DP_AUX_TIMEOUT_COUNT            0x03CULL
#define DP_AUX_LIMITS                   0x040ULL
#define DP_AUX_STATUS                   0x044ULL
#define DP_AUX_HPD_CTRL                 0x000ULL
#define DP_AUX_HPD_INT_STATUS           0x004ULL
#define DP_AUX_HPD_INT_ACK              0x008ULL
#define DP_AUX_HPD_INT_MASK             0x00CULL
#define DP_AUX_HPD_STATE_STATUS         0x014ULL

#define DP_AUX_CTRL_ENABLE              BIT0
#define DP_AUX_CTRL_RESET               BIT1
#define DP_AUX_TRANS_GO                 BIT9
#define DP_AUX_TRANS_CLEAR              BIT8
#define DP_AUX_TRANS_I2C                BIT8
#define DP_AUX_DATA_WRITE               0U
#define DP_AUX_DATA_READ                BIT31
#define DP_AUX_DATA_INDEX_WRITE         BIT31

#define DP_AUX_INT_DONE                 BIT0
#define DP_AUX_INT_WRONG_ADDR           BIT1
#define DP_AUX_INT_TIMEOUT              BIT2
#define DP_AUX_INT_NACK_DEFER           BIT3
#define DP_AUX_INT_WRONG_DATA_CNT       BIT4
#define DP_AUX_INT_I2C_NACK             BIT5
#define DP_AUX_INT_I2C_DEFER            BIT6
#define DP_AUX_INT_ALL_ERR              (DP_AUX_INT_WRONG_ADDR | DP_AUX_INT_TIMEOUT | \
                                         DP_AUX_INT_NACK_DEFER | DP_AUX_INT_WRONG_DATA_CNT | \
                                         DP_AUX_INT_I2C_NACK   | DP_AUX_INT_I2C_DEFER)

/* MDSS DP Link Mainlink Registers (relative to SM8750_MDSS_DP_LINK_BASE = 0x0AF55000) */
#define DP_LINK_MAINLINK_CTRL           0x000ULL
#define DP_LINK_CONFIGURATION_CTRL      0x00CULL
#define DP_LINK_SW_RESET                0x010ULL

/* I2C Peripheral Addresses & QUPv3 Instances (verified from authentic NP05J xbl_cfg_1.dts & xbl_cfg_4.dts) */
#define NP05J_I2C_INST_WCD939X          14U   /* QUPv3_1 SE3 @ 0x00A8C000 (xbl_cfg_4.dts instance=0x0e) */
#define NP05J_I2C_ADDR_WCD939X          0x0EU /* wcd939x_i2c@e (SBU/DP-AUX & Audio AUX Switch) */
#define NP05J_I2C_INST_NB7VPQ904M       16U   /* QUPv3_1 SE5 @ 0x00A94000 (xbl_cfg_4.dts instance=0x10) */
#define NP05J_I2C_ADDR_NB7VPQ904M       0x1CU /* onnn,redriver@1c (USB3.2/DP1.4 Redriver) */

/* ON Semi NB7VPQ904M Registers (verified from shipped nb7vpq904m.ko + dtbo_35 lane-channel-swap!) */
#define NB7_REG_GEN_DEV_SET             0x00U
#define NB7_REG_CHIP_EN                 BIT0
#define NB7_REG_OP_MODE_SHIFT           1U
#define NB7_MODE_DP_CC2                 0x0U
#define NB7_MODE_DP_CC1                 0x1U
#define NB7_MODE_DP_4LANE               0x2U
#define NB7_MODE_USB3_ONLY              0x5U
#define NB7_REG_AUX_CH_CTRL             0x09U
#define NB7_AUX_NORMAL                  0x00U
#define NB7_AUX_FLIPPED                 0x01U
#define NB7_AUX_DISABLED                0x02U
#define NB7_REG_EQ(Ch)                  ((UINT8)(0x01U + ((Ch) * 2U))) /* 0x01,0x03,0x05,0x07 [3:1] */
#define NB7_REG_OUT_COMP(Ch)            ((UINT8)(0x02U + ((Ch) * 2U))) /* 0x02,0x04,0x06,0x08 [3,1] */
#define NB7_REG_FLAT_GAIN(Ch)           ((UINT8)(0x18U + ((Ch) * 2U))) /* 0x18,0x1A,0x1C,0x1E [1:0] */
#define NB7_REG_LOSS_MATCH(Ch)          ((UINT8)(0x19U + ((Ch) * 2U))) /* 0x19,0x1B,0x1D,0x1F [1:0] */

/* Qualcomm WCD939x ("Harmonium") USB-SS Paged Registers (UsbSharedLibTargetConfig.h:82-93) */
#define WCD_USBSS_PAGE0_PAGE_REG        0x00U
#define WCD_USBSS_PAGE_BASE             0x00U
#define WCD_USBSS_PAGE_USB              0x04U
#define WCD_USBSS_REG_PMP_OUT1          0x02U /* Page 0: CP_PFM_LOOP_VHIGH (0x28 anti-pop) */
#define WCD_USBSS_VAL_PMP_OUT1          0x28U
#define WCD_USBSS_REG_USB_RST_CTL       0x14U /* Page 4 (0x414): USB_DIG_USB_RST_CTL_REG */
#define WCD_USBSS_VAL_USB_RESET         0x00U
#define WCD_USBSS_VAL_USB_NORMAL        0x03U

/* Polling period: 250 ms (in 100 ns UEFI timer ticks) */
#define NP05J_USBC_POLL_PERIOD_100NS    (250ULL * 10000ULL)

/* Exact NP05J DP AUX PHY calibration table from dtbo_35_id0x0.dts (qcom,aux-cfg0..9) */
typedef struct {
  UINT32 Offset;
  UINT32 Value;
} REG_PAIR;

STATIC CONST REG_PAIR mNp05jDpAuxCalTable[] = {
  { 0x20U, 0x00U }, // aux-cfg0
  { 0x24U, 0x13U }, // aux-cfg1
  { 0x28U, 0xA4U }, // aux-cfg2
  { 0x2CU, 0x00U }, // aux-cfg3
  { 0x30U, 0x0AU }, // aux-cfg4
  { 0x34U, 0x26U }, // aux-cfg5
  { 0x38U, 0x0AU }, // aux-cfg6
  { 0x3CU, 0x03U }, // aux-cfg7
  { 0x40U, 0xB7U }, // aux-cfg8
  { 0x44U, 0x03U }, // aux-cfg9
};

/* Exact NP05J DP HBR/RBR Voltage Swing (mV) & Pre-Emphasis LUTs from dtbo_35_id0x0.dts */
STATIC CONST UINT8 mNp05jDpSwingLutHbr[4] = { 0x07U, 0x0FU, 0x16U, 0x1FU };
STATIC CONST UINT8 mNp05jDpPreEmphLutHbr[4] = { 0x00U, 0x0EU, 0x16U, 0x1EU };

/* Driver Private Context */
typedef struct {
  NP05J_USBC_TYPEC_PROTOCOL  Protocol;
  NP05J_USBC_PORT_STATE      State;
  QCOM_USBPWRCTRL_PROTOCOL  *UsbPwrCtrl;
  QCOM_I2C_PROTOCOL         *I2cProto;
  EFI_CLOCK_PROTOCOL        *ClockProto;
  EFI_CHARGER_EX_PROTOCOL   *ChargerEx;
  EfiQcomDisplayUtilsProtocol *DispUtils;
  VOID                      *I2cHandleNb7;
  VOID                      *I2cHandleWcd;
  EFI_EVENT                  PollTimerEvent;
  EFI_EVENT                  ReadyToBootEvent;
  EFI_EVENT                  BeforeExitBootServicesEvent;
  EFI_EVENT                  ExitBootServicesEvent;
  BOOLEAN                    DpClocksEnabled;
  BOOLEAN                    DpAuxCalibrated;
  BOOLEAN                    DpReadyNotified;
  BOOLEAN                    WcdInitialized;
  BOOLEAN                    QmpConfigured;
  UINT32                     LastQmpPhyMode;
  UINT32                     LastQmpTypeCCtrl;
  BOOLEAN                    ExitedBootServices;
  BOOLEAN                    FullAdspBooted;
  BOOLEAN                    AdspAttempted;
  BOOLEAN                    CdspAttempted;
  BOOLEAN                    CdspLinkObserved;
  BOOLEAN                    SoccpAttempted;
  BOOLEAN                    SoccpBooted;
  BOOLEAN                    Preparing;
  BOOLEAN                    HandoffComplete;
  BOOLEAN                    SinkPowerUnsupported;
  BOOLEAN                    Dwc3ClockWarned;
} NP05J_USBC_CONTEXT;

STATIC NP05J_USBC_CONTEXT mCtx;
STATIC BOOLEAN            mReadyToBootHandled = FALSE;
STATIC UINT64             mAdspLaunchTicks = 0ULL;

/* ============================================================================
 * Helper: Safe I2C Single-Register Write via Binary-Verified NP05J I2CDxe
 * ============================================================================ */
STATIC
EFI_STATUS
Np05jI2cWriteReg8 (
  IN VOID   *Handle,
  IN UINT32  SlaveAddr,
  IN UINT8   Reg,
  IN UINT8   Value
  )
{
  QCOM_I2C_SLAVE_CONFIG Cfg;
  UINT32                Written;
  UINT32                I2cRes;
  UINT8                 Data;

  if (mCtx.I2cProto == NULL || Handle == NULL || mCtx.I2cProto->Write == NULL) {
    return EFI_NOT_READY;
  }

  ZeroMem (&Cfg, sizeof (Cfg));
  Cfg.BusFrequencyKhz        = 400U;
  Cfg.SlaveAddress           = SlaveAddr;
  Cfg.Mode                   = 0U; /* Standard I2C */
  Cfg.SlaveMaxClockStretchUs = 500U;

  Data    = Value;
  Written = 0U;
  I2cRes  = mCtx.I2cProto->Write (Handle, &Cfg, (UINT16)Reg, 1U, &Data, 1U, &Written, 50U);
  return (I2cRes == 0U && Written == 1U) ? EFI_SUCCESS : EFI_DEVICE_ERROR;
}

/* ============================================================================
 * Module A: ON Semi NB7VPQ904M Redriver (0x1C, QUPv3_1 SE5, NP05J lane-swap)
 * ============================================================================ */
STATIC
EFI_STATUS
Np05jConfigureNb7vpq904mEx (
  IN NP05J_DP_ALTMODE  DpMode,
  IN BOOLEAN           Flipped,
  IN BOOLEAN           Active,
  IN BOOLEAN           PreArmAllChannels
  )
{
  /* dtbo_35_id0x0.dts per-channel tuning (channels A=0, B=1, C=2, D=3) */
  STATIC CONST UINT8 UsbEq[4]   = { 4U, 4U, 4U, 4U }; /* eq       = [04 04 04 04] */
  STATIC CONST UINT8 UsbFlat[4] = { 3U, 1U, 1U, 3U }; /* flat-gain= [03 01 01 03] */
  STATIC CONST UINT8 UsbComp[4] = { 3U, 3U, 3U, 3U }; /* out-comp = [03 03 03 03] */
  STATIC CONST UINT8 UsbLoss[4] = { 1U, 3U, 3U, 1U }; /* loss-mat = [01 03 03 01] */
  STATIC CONST UINT8 DpEq[4]    = { 5U, 7U, 7U, 5U }; /* eq       = [05 07 07 05] */
  STATIC CONST UINT8 DpFlat[4]  = { 0U, 3U, 3U, 0U }; /* flat-gain= [00 03 03 00] */
  STATIC CONST UINT8 DpComp[4]  = { 3U, 3U, 3U, 3U }; /* out-comp = [03 03 03 03] */
  STATIC CONST UINT8 DpLoss[4]  = { 3U, 3U, 3U, 3U }; /* loss-mat = [03 03 03 03] */

  UINT8   GenDev;
  UINT8   AuxCtrl;
  UINT8   Ch;
  BOOLEAN IsDp;
  UINT8   EqVal;
  UINT8   FlatVal;
  UINT8   CompVal;
  UINT8   LossVal;

  if (mCtx.I2cHandleNb7 == NULL) {
    return EFI_NOT_READY;
  }

  if (!Active) {
    Np05jI2cWriteReg8 (mCtx.I2cHandleNb7, NP05J_I2C_ADDR_NB7VPQ904M, NB7_REG_AUX_CH_CTRL, NB7_AUX_DISABLED);
    return Np05jI2cWriteReg8 (mCtx.I2cHandleNb7, NP05J_I2C_ADDR_NB7VPQ904M, NB7_REG_GEN_DEV_SET, 0x00U);
  }

  /* AUX_CC (0x09) follows Type-C CC orientation directly (nb7vpq904m.c:177) */
  AuxCtrl = (PreArmAllChannels || DpMode == NP05J_DP_MODE_OFF)
              ? NB7_AUX_DISABLED
              : (Flipped ? NB7_AUX_FLIPPED : NB7_AUX_NORMAL);

  /* Program per-channel EQ / Output Compression / Flat Gain / Loss Match matching nb7vpq904m.ko:
   *   EQ (0x01/03/05/07):        (val & 0x07) << 1
   *   OUT_COMP (0x02/04/06/08):  (val & 0x0B) << 1
   *   FLAT_GAIN (0x18/1A/1C/1E): (val & 0x03)
   *   LOSS_MATCH (0x19/1B/1D/1F):(val & 0x03)
   * With lane-channel-swap=1 (nb7vpq904m.ko 0x1500..0x1524) in DP2L+USB3:
   *   CC1 Normal (!Flipped): Ch 0,1 = USB, Ch 2,3 = DP
   *   CC2 Flipped (Flipped): Ch 0,1 = DP,  Ch 2,3 = USB */
  for (Ch = 0U; Ch < 4U; Ch++) {
    if (PreArmAllChannels || DpMode == NP05J_DP_MODE_OFF) {
      IsDp = FALSE;
    } else if (DpMode == NP05J_DP_MODE_4LANE_ONLY) {
      IsDp = TRUE;
    } else {
      /* NP05J_DP_MODE_2LANE_USB3 */
      IsDp = Flipped ? (Ch < 2U) : (Ch >= 2U);
    }

    EqVal   = IsDp ? DpEq[Ch]   : UsbEq[Ch];
    FlatVal = IsDp ? DpFlat[Ch] : UsbFlat[Ch];
    CompVal = IsDp ? DpComp[Ch] : UsbComp[Ch];
    LossVal = IsDp ? DpLoss[Ch] : UsbLoss[Ch];

    Np05jI2cWriteReg8 (mCtx.I2cHandleNb7, NP05J_I2C_ADDR_NB7VPQ904M, NB7_REG_EQ (Ch),         (UINT8)((EqVal & 0x07U) << 1));
    Np05jI2cWriteReg8 (mCtx.I2cHandleNb7, NP05J_I2C_ADDR_NB7VPQ904M, NB7_REG_OUT_COMP (Ch),   (UINT8)((CompVal & 0x0BU) << 1));
    Np05jI2cWriteReg8 (mCtx.I2cHandleNb7, NP05J_I2C_ADDR_NB7VPQ904M, NB7_REG_FLAT_GAIN (Ch),  (UINT8)(FlatVal & 0x03U));
    Np05jI2cWriteReg8 (mCtx.I2cHandleNb7, NP05J_I2C_ADDR_NB7VPQ904M, NB7_REG_LOSS_MATCH (Ch), (UINT8)(LossVal & 0x03U));
  }

  Np05jI2cWriteReg8 (mCtx.I2cHandleNb7, NP05J_I2C_ADDR_NB7VPQ904M, NB7_REG_AUX_CH_CTRL, AuxCtrl);

  /* GEN_DEV_SET (0x00) verified from shipped nb7vpq904m.ko @ 0x8c4..0x980 (lane-channel-swap=1):
   *   PreArmAllChannels: 0xFB (all 4 channels USB3)
   *   DP4L:              0xF5
   *   DP2L+USB3:         !Flipped (CC1) -> 0xF1 | Flipped (CC2) -> 0xF3
   *   USB3-only:         !Flipped (CC1) -> 0x3B | Flipped (CC2) -> 0xCB */
  if (PreArmAllChannels) {
    GenDev = 0xFBU;
  } else if (DpMode == NP05J_DP_MODE_4LANE_ONLY) {
    GenDev = 0xF5U;
  } else if (DpMode == NP05J_DP_MODE_2LANE_USB3) {
    GenDev = Flipped ? 0xF3U : 0xF1U;
  } else {
    GenDev = Flipped ? 0xCBU : 0x3BU;
  }
  return Np05jI2cWriteReg8 (mCtx.I2cHandleNb7, NP05J_I2C_ADDR_NB7VPQ904M, NB7_REG_GEN_DEV_SET, GenDev);
}

STATIC
EFI_STATUS
Np05jConfigureNb7vpq904m (
  IN NP05J_DP_ALTMODE  DpMode,
  IN BOOLEAN           Flipped,
  IN BOOLEAN           Active
  )
{
  return Np05jConfigureNb7vpq904mEx (DpMode, Flipped, Active, FALSE);
}

/* ============================================================================
 * Module B: Qualcomm WCD939x USB-SS SBU / DP AUX & Analog Audio AUX Switch (0x0E)
 * ============================================================================ */
STATIC
EFI_STATUS
EFIAPI
Np05jConfigureSbuAuxMode (
  IN NP05J_USBC_TYPEC_PROTOCOL  *This,
  IN NP05J_SBU_AUX_MODE          SbuMode
  )
{
  EFI_STATUS Status;

  (VOID)This;
  if (mCtx.WcdInitialized && mCtx.State.SbuAuxMode == SbuMode) {
    return EFI_SUCCESS;
  }

  if (mCtx.I2cHandleWcd == NULL) {
    return EFI_NOT_READY;
  }

  /* WCD939x ("Harmonium") USB-SS paged reset + anti-pop sequence (UsbSharedLibTargetConfig.h):
   * Page 4 reg 0x14 (USB_DIG_USB_RST_CTL_REG): assert 0x00 -> 200us -> release 0x03 -> 200us,
   * Page 0 reg 0x02 (CP_PFM_LOOP_VHIGH): write 0x28 anti-pop bias -> 200us.
   * Check every I2C write status so failures on writes #2/#3 cannot report false EFI_SUCCESS. */
  Status = Np05jI2cWriteReg8 (mCtx.I2cHandleWcd, NP05J_I2C_ADDR_WCD939X, WCD_USBSS_PAGE0_PAGE_REG, WCD_USBSS_PAGE_USB);
  if (EFI_ERROR (Status)) {
    (VOID)Np05jI2cWriteReg8 (mCtx.I2cHandleWcd, NP05J_I2C_ADDR_WCD939X, WCD_USBSS_PAGE0_PAGE_REG, WCD_USBSS_PAGE_BASE);
    return Status;
  }
  Status = Np05jI2cWriteReg8 (mCtx.I2cHandleWcd, NP05J_I2C_ADDR_WCD939X, WCD_USBSS_REG_USB_RST_CTL, WCD_USBSS_VAL_USB_RESET);
  if (EFI_ERROR (Status)) {
    (VOID)Np05jI2cWriteReg8 (mCtx.I2cHandleWcd, NP05J_I2C_ADDR_WCD939X, WCD_USBSS_PAGE0_PAGE_REG, WCD_USBSS_PAGE_BASE);
    return Status;
  }
  MicroSecondDelay (200U);
  Status = Np05jI2cWriteReg8 (mCtx.I2cHandleWcd, NP05J_I2C_ADDR_WCD939X, WCD_USBSS_REG_USB_RST_CTL, WCD_USBSS_VAL_USB_NORMAL);
  if (EFI_ERROR (Status)) {
    (VOID)Np05jI2cWriteReg8 (mCtx.I2cHandleWcd, NP05J_I2C_ADDR_WCD939X, WCD_USBSS_PAGE0_PAGE_REG, WCD_USBSS_PAGE_BASE);
    return Status;
  }
  MicroSecondDelay (200U);

  Status = Np05jI2cWriteReg8 (mCtx.I2cHandleWcd, NP05J_I2C_ADDR_WCD939X, WCD_USBSS_PAGE0_PAGE_REG, WCD_USBSS_PAGE_BASE);
  if (EFI_ERROR (Status)) {
    return Status;
  }
  Status = Np05jI2cWriteReg8 (mCtx.I2cHandleWcd, NP05J_I2C_ADDR_WCD939X, WCD_USBSS_REG_PMP_OUT1, WCD_USBSS_VAL_PMP_OUT1);
  MicroSecondDelay (200U);
  if (!EFI_ERROR (Status)) {
    mCtx.State.SbuAuxMode = SbuMode;
    mCtx.WcdInitialized   = TRUE;
  }
  return Status;
}

/* ============================================================================
 * Module C: DisplayPort 1.4 Clocks, QMP Combo PHY & Real DP AUX Engine
 * ============================================================================ */
STATIC
BOOLEAN
Np05jIsClockOn (
  IN CONST CHAR8  *ClockName
  )
{
  UINTN   ClkId;
  BOOLEAN IsOn;

  if (mCtx.ClockProto == NULL || ClockName == NULL) {
    return FALSE;
  }

  ClkId = 0U;
  if (EFI_ERROR (mCtx.ClockProto->GetClockID (mCtx.ClockProto, ClockName, &ClkId))) {
    return FALSE;
  }

  IsOn = FALSE;
  if (mCtx.ClockProto->IsClockOn != NULL &&
      !EFI_ERROR (mCtx.ClockProto->IsClockOn (mCtx.ClockProto, ClkId, &IsOn)))
  {
    return IsOn;
  }

  if (mCtx.ClockProto->IsClockEnabled != NULL &&
      !EFI_ERROR (mCtx.ClockProto->IsClockEnabled (mCtx.ClockProto, ClkId, &IsOn)))
  {
    return IsOn;
  }

  return FALSE;
}

STATIC
VOID
Np05jEnableDpClocks (
  VOID
  )
{
  STATIC CONST CHAR8 *CONST DpClockNames[] = {
    "disp_cc_mdss_ahb_clk",
    "disp_cc_mdss_dptx0_aux_clk",
    "disp_cc_mdss_dptx0_link_clk",
    "disp_cc_mdss_dptx0_link_intf_clk",
    "disp_cc_mdss_dptx0_pixel0_clk",
    "gcc_usb3_prim_phy_com_aux_clk",
  };
  UINTN   Idx;
  UINTN   ClkId;
  BOOLEAN AllOk;

  if (mCtx.DpClocksEnabled || mCtx.ClockProto == NULL) {
    return;
  }

  AllOk = TRUE;
  for (Idx = 0U; Idx < ARRAY_SIZE (DpClockNames); ++Idx) {
    ClkId = 0U;
    if (EFI_ERROR (mCtx.ClockProto->GetClockID (mCtx.ClockProto, DpClockNames[Idx], &ClkId)) ||
        EFI_ERROR (mCtx.ClockProto->EnableClock (mCtx.ClockProto, ClkId)))
    {
      AllOk = FALSE;
    }
  }

  if (AllOk &&
      Np05jIsClockOn ("disp_cc_mdss_dptx0_aux_clk") &&
      Np05jIsClockOn ("gcc_usb3_prim_phy_com_aux_clk"))
  {
    mCtx.DpClocksEnabled = TRUE;
  }
}

STATIC
VOID
Np05jCalibrateDpAuxPhy (
  VOID
  )
{
  UINTN  Idx;
  UINT32 AuxCtrl;

  if (mCtx.DpAuxCalibrated) {
    return;
  }

  Np05jEnableDpClocks ();
  if (!mCtx.DpClocksEnabled) {
    return;
  }

  /* Power on QMP DP PHY AUX block */
  MmioWrite32 ((UINTN)(SM8750_QMP_DP_PHY_BASE + QMP_DP_PHY_PD_CTL), 0x7DU);
  MicroSecondDelay (50U);

  /* Apply exact NP05J aux-cfg0..9 calibration sequence from dtbo_35_id0x0.dts */
  for (Idx = 0U; Idx < ARRAY_SIZE (mNp05jDpAuxCalTable); ++Idx) {
    MmioWrite32 (
      (UINTN)(SM8750_QMP_DP_PHY_BASE + mNp05jDpAuxCalTable[Idx].Offset),
      mNp05jDpAuxCalTable[Idx].Value
      );
  }

  /* Apply baseline HBR voltage swing & pre-emphasis defaults (level 0) */
  MmioWrite32 ((UINTN)(SM8750_QMP_DP_TX0_BASE + QMP_DP_TX_DRV_LVL),       mNp05jDpSwingLutHbr[0]);
  MmioWrite32 ((UINTN)(SM8750_QMP_DP_TX0_BASE + QMP_DP_TX_EMP_POST1_LVL), mNp05jDpPreEmphLutHbr[0]);
  MmioWrite32 ((UINTN)(SM8750_QMP_DP_TX1_BASE + QMP_DP_TX_DRV_LVL),       mNp05jDpSwingLutHbr[0]);
  MmioWrite32 ((UINTN)(SM8750_QMP_DP_TX1_BASE + QMP_DP_TX_EMP_POST1_LVL), mNp05jDpPreEmphLutHbr[0]);

  /* Reset and enable MDSS DP AUX controller (0x0AF54200) */
  AuxCtrl = MmioRead32 ((UINTN)(SM8750_MDSS_DP_AUX_BASE + DP_AUX_CTRL));
  MmioWrite32 ((UINTN)(SM8750_MDSS_DP_AUX_BASE + DP_AUX_CTRL), AuxCtrl | DP_AUX_CTRL_RESET);
  MicroSecondDelay (20U);
  MmioWrite32 ((UINTN)(SM8750_MDSS_DP_AUX_BASE + DP_AUX_CTRL), (AuxCtrl & ~DP_AUX_CTRL_RESET) | DP_AUX_CTRL_ENABLE);
  MmioWrite32 ((UINTN)(SM8750_MDSS_DP_AUX_BASE + DP_AUX_TIMEOUT_COUNT), 0xFFFFU);
  MmioWrite32 ((UINTN)(SM8750_MDSS_DP_AUX_BASE + DP_AUX_LIMITS), 0xFFFFU);
  MmioWrite32 ((UINTN)(SM8750_MDSS_DP_AUX_BASE + DP_AUX_HPD_CTRL), BIT0); /* Enable HPD block */

  mCtx.DpAuxCalibrated = TRUE;
}

/* Safely power down DP AUX / QMP DP PHY / DPTX0 clocks on DP disconnect or USB-only fallback.
 * CRITICAL GUARDRAILS:
 *   1. Never touch 0x0AF54200 / 0x088EBC18 if DP PHY/clocks were never enabled.
 *   2. Disable HPD/AUX/PHY registers BEFORE gating clocks.
 *   3. Disable ONLY the 4 disp_cc_mdss_dptx0_* clocks — NEVER disable disp_cc_mdss_ahb_clk
 *      (shared with internal OLED scanout) or gcc_usb3_prim_phy_com_aux_clk (USB3 QMP)! */
STATIC
VOID
Np05jTeardownDpPhyAndClocks (
  VOID
  )
{
  STATIC CONST CHAR8 *CONST DpOnlyClockNames[] = {
    "disp_cc_mdss_dptx0_pixel0_clk",
    "disp_cc_mdss_dptx0_link_intf_clk",
    "disp_cc_mdss_dptx0_link_clk",
    "disp_cc_mdss_dptx0_aux_clk",
  };
  UINTN  Idx;
  UINTN  ClkId;
  UINT32 AuxCtrl;

  mCtx.State.DpHpdDetected  = FALSE;
  mCtx.State.EdidValid      = FALSE;
  mCtx.State.DpcdRev        = 0U;
  mCtx.State.DpMaxLaneCount = 0U;
  mCtx.State.DpMaxLinkRate  = 0U;

  if (mCtx.DpReadyNotified && mCtx.DispUtils != NULL && mCtx.DispUtils->DisplayUtilsSetVariable != NULL) {
    UINT8 ExtReady = 0U;
    mCtx.DispUtils->DisplayUtilsSetVariable (L"Np05jUsbCDpReady", &ExtReady, sizeof (ExtReady), 0U);
    mCtx.DpReadyNotified = FALSE;
  }

  if (!mCtx.DpAuxCalibrated && !mCtx.DpClocksEnabled) {
    return;
  }

  if (mCtx.DpAuxCalibrated && Np05jIsClockOn ("disp_cc_mdss_dptx0_aux_clk")) {
    MmioWrite32 ((UINTN)(SM8750_MDSS_DP_AUX_BASE + DP_AUX_HPD_CTRL), 0U);
    AuxCtrl = MmioRead32 ((UINTN)(SM8750_MDSS_DP_AUX_BASE + DP_AUX_CTRL));
    MmioWrite32 ((UINTN)(SM8750_MDSS_DP_AUX_BASE + DP_AUX_CTRL), AuxCtrl & ~DP_AUX_CTRL_ENABLE);
    MmioWrite32 ((UINTN)(SM8750_QMP_DP_PHY_BASE + QMP_DP_PHY_PD_CTL), 0x00U);
    MemoryFence ();
  }

  if (mCtx.ClockProto != NULL && mCtx.ClockProto->GetClockID != NULL && mCtx.ClockProto->DisableClock != NULL) {
    for (Idx = 0U; Idx < ARRAY_SIZE (DpOnlyClockNames); ++Idx) {
      ClkId = 0U;
      if (!EFI_ERROR (mCtx.ClockProto->GetClockID (mCtx.ClockProto, DpOnlyClockNames[Idx], &ClkId))) {
        (VOID)mCtx.ClockProto->DisableClock (mCtx.ClockProto, ClkId);
      }
    }
  }

  mCtx.DpAuxCalibrated = FALSE;
  mCtx.DpClocksEnabled = FALSE;
}

/**
  Perform a real DisplayPort Native AUX or I2C-over-AUX transaction on SM8750 MDSS DP AUX (0x0AF54200).
**/
STATIC
EFI_STATUS
EFIAPI
Np05jDpAuxTransfer (
  IN     NP05J_USBC_TYPEC_PROTOCOL  *This,
  IN     UINT8                       Command,
  IN     UINT32                      Address,
  IN OUT UINT8                      *Buffer,
  IN     UINT8                       Length,
  OUT    UINT8                      *ReplyCode  OPTIONAL
  )
{
  UINT8   Header[4];
  UINT32  Reg;
  UINT32  Status;
  UINT32  Timeout;
  BOOLEAN IsRead;
  BOOLEAN IsI2c;
  UINTN   Idx;

  if (Buffer == NULL || Length == 0U || Length > 16U) {
    return EFI_INVALID_PARAMETER;
  }

  Np05jCalibrateDpAuxPhy ();
  if (!mCtx.DpAuxCalibrated) {
    return EFI_NOT_READY;
  }

  IsRead = ((Command & 0x01U) != 0U);
  IsI2c  = ((Command & 0x08U) == 0U);

  /* Build 4-byte DP AUX request packet: [CMD(7:4)|ADDR(19:16)], [ADDR(15:8)], [ADDR(7:0)], [LEN-1] */
  Header[0] = (UINT8)(((Command & 0x0FU) << 4) | ((Address >> 16) & 0x0FU));
  Header[1] = (UINT8)((Address >> 8) & 0xFFU);
  Header[2] = (UINT8)(Address & 0xFFU);
  Header[3] = (UINT8)(Length - 1U);

  /* Clear stale AUX interrupts & reset AUX FIFO pointer */
  MmioWrite32 ((UINTN)(SM8750_MDSS_DP_AHB_BASE + DP_AHB_INTR_STATUS), 0xFFFFFFFFU);
  MmioWrite32 ((UINTN)(SM8750_MDSS_DP_AUX_BASE + DP_AUX_TRANS_CTRL), DP_AUX_TRANS_CLEAR);
  MicroSecondDelay (5U);
  MmioWrite32 ((UINTN)(SM8750_MDSS_DP_AUX_BASE + DP_AUX_TRANS_CTRL), 0U);

  /* Load header into AUX DATA FIFO (first byte sets index write = 0) */
  for (Idx = 0U; Idx < 4U; ++Idx) {
    Reg = ((UINT32)Header[Idx] << 8) | ((Idx == 0U) ? DP_AUX_DATA_INDEX_WRITE : 0U);
    MmioWrite32 ((UINTN)(SM8750_MDSS_DP_AUX_BASE + DP_AUX_DATA), Reg);
  }

  /* For write transactions, append payload bytes */
  if (!IsRead) {
    for (Idx = 0U; Idx < Length; ++Idx) {
      MmioWrite32 ((UINTN)(SM8750_MDSS_DP_AUX_BASE + DP_AUX_DATA), ((UINT32)Buffer[Idx] << 8));
    }
  }

  /* Trigger AUX transaction (num_msg = 0 for single message, set I2C bit if I2C-over-AUX) */
  Reg = DP_AUX_TRANS_GO | (IsI2c ? DP_AUX_TRANS_I2C : 0U);
  MmioWrite32 ((UINTN)(SM8750_MDSS_DP_AUX_BASE + DP_AUX_TRANS_CTRL), Reg);

  /* Poll for completion or error (up to 4 ms) */
  Status = 0U;
  for (Timeout = 0U; Timeout < 400U; ++Timeout) {
    Status = MmioRead32 ((UINTN)(SM8750_MDSS_DP_AHB_BASE + DP_AHB_INTR_STATUS));
    if ((Status & (DP_AUX_INT_DONE | DP_AUX_INT_ALL_ERR)) != 0U) {
      break;
    }
    MicroSecondDelay (10U);
  }

  /* Acknowledge interrupts */
  MmioWrite32 ((UINTN)(SM8750_MDSS_DP_AHB_BASE + DP_AHB_INTR_STATUS), Status);

  if ((Status & DP_AUX_INT_DONE) == 0U || (Status & DP_AUX_INT_ALL_ERR) != 0U) {
    if (ReplyCode != NULL) {
      *ReplyCode = (UINT8)((Status >> 1) & 0xFFU);
    }
    return EFI_TIMEOUT;
  }

  if (ReplyCode != NULL) {
    *ReplyCode = 0U; /* AUX_ACK */
  }

  if (IsRead) {
    /* First read primes FIFO pointer at index 0 with READ bit */
    MmioWrite32 ((UINTN)(SM8750_MDSS_DP_AUX_BASE + DP_AUX_DATA), DP_AUX_DATA_INDEX_WRITE | DP_AUX_DATA_READ);
    (VOID)MmioRead32 ((UINTN)(SM8750_MDSS_DP_AUX_BASE + DP_AUX_DATA)); /* Discard reply header byte */
    for (Idx = 0U; Idx < Length; ++Idx) {
      Reg         = MmioRead32 ((UINTN)(SM8750_MDSS_DP_AUX_BASE + DP_AUX_DATA));
      Buffer[Idx] = (UINT8)((Reg >> 8) & 0xFFU);
    }
  }

  return EFI_SUCCESS;
}

STATIC
VOID
Np05jProbeDpSinkAndEdid (
  VOID
  )
{
  EFI_STATUS Status;
  UINT8      Dpcd[4];
  UINT8      EdidOffset;
  UINT8      Checksum;
  UINTN      Offset;
  UINTN      Idx;
  UINT32     HActive;
  UINT32     VActive;

  ZeroMem (Dpcd, sizeof (Dpcd));
  Status = Np05jDpAuxTransfer (&mCtx.Protocol, 0x09U, 0x00000U, Dpcd, 4U, NULL);
  if (EFI_ERROR (Status) || Dpcd[0] < 0x10U || Dpcd[0] > 0x21U) {
    mCtx.State.DpHpdDetected  = FALSE;
    mCtx.State.DpcdRev        = 0U;
    mCtx.State.DpMaxLinkRate  = 0U;
    mCtx.State.DpMaxLaneCount = 0U;
    mCtx.State.EdidValid      = FALSE;
    return;
  }

  mCtx.State.DpHpdDetected  = TRUE;
  mCtx.State.DpcdRev        = Dpcd[0];
  mCtx.State.DpMaxLinkRate  = Dpcd[1];
  mCtx.State.DpMaxLaneCount = (UINT8)(Dpcd[2] & 0x1FU);

  DEBUG ((
    DEBUG_INFO,
    "[Np05jUsbCTypeCDxe] External DP Sink Detected! DPCD Rev=0x%02x MaxRate=0x%02x Lanes=%u\n",
    mCtx.State.DpcdRev,
    mCtx.State.DpMaxLinkRate,
    mCtx.State.DpMaxLaneCount
    ));

  /* Read 128-byte EDID Block 0 via I2C-over-AUX @ I2C address 0x50 */
  EdidOffset = 0x00U;
  Status = Np05jDpAuxTransfer (&mCtx.Protocol, 0x04U, 0x0050U, &EdidOffset, 1U, NULL);
  if (EFI_ERROR (Status)) {
    return;
  }

  ZeroMem (mCtx.State.EdidBlock0, sizeof (mCtx.State.EdidBlock0));
  for (Offset = 0U; Offset < 128U; Offset += 16U) {
    UINT8 Cmd = (Offset + 16U < 128U) ? 0x05U : 0x01U; /* I2C MOT Read, final stop */
    Status = Np05jDpAuxTransfer (&mCtx.Protocol, Cmd, 0x0050U, &mCtx.State.EdidBlock0[Offset], 16U, NULL);
    if (EFI_ERROR (Status)) {
      return;
    }
  }

  /* Verify EDID magic header (00 FF FF FF FF FF FF 00) & checksum */
  Checksum = 0U;
  for (Idx = 0U; Idx < 128U; ++Idx) {
    Checksum = (UINT8)(Checksum + mCtx.State.EdidBlock0[Idx]);
  }
  if (mCtx.State.EdidBlock0[0] == 0x00U && mCtx.State.EdidBlock0[1] == 0xFFU &&
      mCtx.State.EdidBlock0[7] == 0x00U && Checksum == 0x00U)
  {
    HActive = (UINT32)mCtx.State.EdidBlock0[56] | (((UINT32)mCtx.State.EdidBlock0[58] & 0xF0U) << 4);
    VActive = (UINT32)mCtx.State.EdidBlock0[59] | (((UINT32)mCtx.State.EdidBlock0[61] & 0xF0U) << 4);
    mCtx.State.EdidValid           = TRUE;
    mCtx.State.EdidPreferredWidth  = HActive;
    mCtx.State.EdidPreferredHeight = VActive;
    DEBUG ((
      DEBUG_INFO,
      "[Np05jUsbCTypeCDxe] External DP EDID Valid: Preferred Timing = %ux%u\n",
      HActive,
      VActive
      ));
  }
}

STATIC
EFI_STATUS
Np05jConfigureDpAltModeInternal (
  IN NP05J_USBC_TYPEC_PROTOCOL  *This,
  IN NP05J_DP_ALTMODE            DpMode,
  IN BOOLEAN                     Flipped,
  IN BOOLEAN                     ForcePreArmNb7
  )
{
  UINT32 PhyModeVal;
  UINT32 TypeCCtrlVal;

  mCtx.State.DpMode  = DpMode;
  mCtx.State.Flipped = Flipped;

  /* 1. Drive NP05J TLMM GPIO 61 (usb_phy_ps) for Type-C CC orientation */
  MmioWrite32 ((UINTN)TLMM_GPIO_IN_OUT (NP05J_GPIO_USB_PHY_PS), Flipped ? BIT1 : 0U);

  /* 2. Configure QMP USB3/DP Combo PHY (0x088E8000) lane routing & orientation (only when state changes).
   *    CRITICAL (v39): NEVER pulse DP_COM_SW_RESET / PCS_SW_RESET without replaying the full 166-pair
   *    SM8750 SERDES/TX/RX/PCS init sequence (vendor_boot_5.dts), AND skip reset entirely if UsbConfigDxe
   *    already locked QMP (PCS_STATUS1.BIT6 == 0) in the exact requested PhyMode + TypeCCtrl orientation! */
  switch (DpMode) {
    case NP05J_DP_MODE_4LANE_ONLY:
      PhyModeVal = 0x02U; /* 4-lane DisplayPort 1.4 */
      break;
    case NP05J_DP_MODE_2LANE_USB3:
      PhyModeVal = 0x03U; /* 2-lane USB 3.2 + 2-lane DisplayPort 1.4 */
      break;
    case NP05J_DP_MODE_OFF:
    default:
      PhyModeVal = 0x01U; /* USB 3.2 only */
      break;
  }
  TypeCCtrlVal = BIT1 | (Flipped ? BIT0 : 0U); /* 0x02 = CC1 Normal, 0x03 = CC2 Flipped (UsbConfigDxe @ 0x9fec) */
  if (Np05jIsClockOn ("gcc_usb3_prim_phy_com_aux_clk") &&
      (!mCtx.QmpConfigured || mCtx.LastQmpPhyMode != PhyModeVal || mCtx.LastQmpTypeCCtrl != TypeCCtrlVal))
  {
    UINT32  CurMode    = MmioRead32 ((UINTN)(SM8750_QMP_USB3_DP_COM_BASE + QMP_COM_PHY_MODE_CTRL)) & 0x03U;
    UINT32  CurTypeC   = MmioRead32 ((UINTN)(SM8750_QMP_USB3_DP_COM_BASE + QMP_COM_TYPEC_CTRL)) & 0x03U;
    UINT32  CurPwrDn   = MmioRead32 ((UINTN)(SM8750_QMP_USB3_DP_COM_BASE + QMP_COM_POWER_DOWN_CTRL)) & BIT0;
    BOOLEAN QmpLocked  = (DpMode == NP05J_DP_MODE_4LANE_ONLY) ||
                         ((MmioRead32 ((UINTN)SM8750_QMP_USB3_PCS_STATUS1) & (1U << 6)) == 0U);

    if (CurPwrDn != 0U && CurMode == PhyModeVal && CurTypeC == TypeCCtrlVal && QmpLocked) {
      DEBUG ((
        DEBUG_INFO,
        "[Np05jUsbCTypeCDxe] QMP already locked in mode=0x%x typec=0x%x; preserving live PHY state.\n",
        PhyModeVal,
        TypeCCtrlVal
        ));
    } else {
      UINT32 Idx;
      UINT32 PollIdx;
      if (DpMode != NP05J_DP_MODE_4LANE_ONLY) {
        MmioWrite32 ((UINTN)SM8750_QMP_USB3_PCS_SW_RESET, 0x01U);
      }
      MmioWrite32 ((UINTN)(SM8750_QMP_USB3_DP_COM_BASE + QMP_COM_SW_RESET),        0x01U);
      MmioWrite32 ((UINTN)(SM8750_QMP_USB3_DP_COM_BASE + QMP_COM_POWER_DOWN_CTRL), BIT0);
      MmioWrite32 ((UINTN)(SM8750_QMP_USB3_DP_COM_BASE + QMP_COM_PHY_MODE_CTRL),   PhyModeVal);
      MmioWrite32 ((UINTN)(SM8750_QMP_USB3_DP_COM_BASE + QMP_COM_TYPEC_CTRL),      TypeCCtrlVal);
      if (DpMode != NP05J_DP_MODE_4LANE_ONLY) {
        MmioWrite32 ((UINTN)SM8750_QMP_USB3_PCS_PWR_DN_CTRL, 0x01U);
        for (Idx = 0U; Idx < NP05J_QMP_USB3_INIT_COUNT; Idx++) {
          MmioWrite32 (
            (UINTN)(SM8750_QMP_USB3_DP_COM_BASE + (UINT64)mSm8750QmpUsb3InitSeq[Idx].Off),
            (UINT32)mSm8750QmpUsb3InitSeq[Idx].Val
            );
        }
      }
      MicroSecondDelay (100U);
      MmioWrite32 ((UINTN)(SM8750_QMP_USB3_DP_COM_BASE + QMP_COM_SW_RESET), 0x00U);
      MmioWrite32 ((UINTN)(SM8750_QMP_USB3_DP_COM_BASE + QMP_COM_SWI_CTRL), 0x00U);
      if (DpMode != NP05J_DP_MODE_4LANE_ONLY) {
        MmioWrite32 ((UINTN)SM8750_QMP_USB3_PCS_SW_RESET,   0x00U);
        MmioWrite32 ((UINTN)SM8750_QMP_USB3_PCS_START_CTRL, 0x03U);
        MicroSecondDelay (100U);
        for (PollIdx = 0U; PollIdx < 100U; PollIdx++) {
          if ((MmioRead32 ((UINTN)SM8750_QMP_USB3_PCS_STATUS1) & (1U << 6)) == 0U) {
            break;
          }
          MicroSecondDelay (100U);
        }
      }
    }
    mCtx.QmpConfigured    = TRUE;
    mCtx.LastQmpPhyMode   = PhyModeVal;
    mCtx.LastQmpTypeCCtrl = TypeCCtrlVal;
  }

  /* 3. Program ON Semi NB7VPQ904M Redriver (0x1C) once (PreArm 0xFB all-4-ch USB3 at OS handoff when DP off) */
  Np05jConfigureNb7vpq904mEx (
    DpMode,
    Flipped,
    (ForcePreArmNb7 || DpMode != NP05J_DP_MODE_OFF) ? TRUE : mCtx.State.Connected,
    (BOOLEAN)(ForcePreArmNb7 && (DpMode == NP05J_DP_MODE_OFF))
    );

  /* 4. Route WCD939x USB-SS SBU1/2 to DP AUX when DP Alt-Mode is enabled */
  if (DpMode != NP05J_DP_MODE_OFF) {
    Np05jConfigureSbuAuxMode (This, Flipped ? NP05J_SBU_AUX_DP_FLIPPED : NP05J_SBU_AUX_DP_NORMAL);
    Np05jCalibrateDpAuxPhy ();
    Np05jProbeDpSinkAndEdid ();

    /* Inform patched DisplayDxe via DisplayUtils variable if external DP sink is ready */
    if (mCtx.State.DpHpdDetected && mCtx.DispUtils != NULL && mCtx.DispUtils->DisplayUtilsSetVariable != NULL) {
      UINT8 ExtReady = 1U;
      mCtx.DispUtils->DisplayUtilsSetVariable (L"Np05jUsbCDpReady", &ExtReady, sizeof (ExtReady), 0U);
      mCtx.DpReadyNotified = TRUE;
    }
  } else {
    Np05jTeardownDpPhyAndClocks ();
    if (mCtx.State.ActiveRole != NP05J_USB_ROLE_AUDIO_AUX &&
        (ForcePreArmNb7 || mCtx.State.SbuAuxMode != NP05J_SBU_AUX_OPEN))
    {
      Np05jConfigureSbuAuxMode (This, NP05J_SBU_AUX_OPEN);
    }
  }

  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
EFIAPI
Np05jConfigureDpAltMode (
  IN NP05J_USBC_TYPEC_PROTOCOL  *This,
  IN NP05J_DP_ALTMODE            DpMode,
  IN BOOLEAN                     Flipped
  )
{
  return Np05jConfigureDpAltModeInternal (This, DpMode, Flipped, FALSE);
}

/* ============================================================================
 * Module D: DWC3 Host <-> Device Role Switch & PD Charging Power Control
 * ============================================================================ */
STATIC
VOID
Np05jProgramDwc3Role (
  IN BOOLEAN  HostMode
  )
{
  UINT32 SnpsId;
  UINT32 Gctl;
  UINT32 TargetCap;

  /* CRITICAL SM8750 EL1 safety guard: NEVER read/write DWC3 MMIO (0x0A60C120)
   * when gcc_usb30_prim_master_clk / USB3 GDSC is off (stalls AXI bus!). */
  if (!Np05jIsClockOn ("gcc_usb30_prim_master_clk")) {
    if (!mCtx.Dwc3ClockWarned) {
      mCtx.Dwc3ClockWarned = TRUE;
      DEBUG ((DEBUG_INFO, "[Np05jUsbCTypeCDxe] DWC3 clock gated; deferring direct GCTL role write safely.\n"));
    }
    return;
  }

  SnpsId = MmioRead32 ((UINTN)(SM8750_DWC3_BASE + DWC3_GSNPSID));
  if ((SnpsId >> 16) != 0x5533U && (SnpsId >> 16) != 0x3331U) {
    return;
  }

  TargetCap = HostMode ? DWC3_GCTL_PRTCAP_HOST : DWC3_GCTL_PRTCAP_DEVICE;
  Gctl      = MmioRead32 ((UINTN)(SM8750_DWC3_BASE + DWC3_GCTL));
  if ((Gctl & DWC3_GCTL_PRTCAPDIR_MASK) != TargetCap ||
      (HostMode && (Gctl & (BIT0 | BIT2)) != (BIT0 | BIT2)))
  {
    Gctl = (Gctl & ~DWC3_GCTL_PRTCAPDIR_MASK) | TargetCap;
    if (HostMode) {
      /* Pakala SynopsysInitCommon / SynopsysInitHostConfig: DSBLCLKGTNG (BIT0) + U2EXIT_LFPS (BIT2) */
      Gctl |= (BIT0 | BIT2);
    }
    MmioWrite32 ((UINTN)(SM8750_DWC3_BASE + DWC3_GCTL), Gctl);
    DEBUG ((
      DEBUG_INFO,
      "[Np05jUsbCTypeCDxe] DWC3 Role Switched -> %a (GCTL=0x%08x)\n",
      HostMode ? "HOST (xHCI)" : "DEVICE (UFP)",
      Gctl
      ));
  }

  /* SM8750 vendor_boot_5.dts snps,dis-u1/u2-entry-quirk: ensure U1/U2 entry bits stay clear */
  MmioAnd32 ((UINTN)(SM8750_DWC3_BASE + DWC3_DCTL), ~DWC3_DCTL_U1U2_MASK);
  /* Allow USB 3.2 Gen 2 (10 Gbps SSP) by clearing FORCE_GEN1 */
  MmioAnd32 ((UINTN)(SM8750_DWC3_BASE + DWC3_LLUCTL), ~DWC3_LLUCTL_FORCE_GEN1);

  if (HostMode) {
    /* Host-mode common + Pakala SynopsysInitHostConfig (UsbConfigDxe @ 0x6a2c..0x6bbc + dwc3-msm-core.c) */
    UINT32 PhyCfg2  = MmioRead32 ((UINTN)(SM8750_DWC3_BASE + DWC3_GUSB2PHYCFG0));
    UINT32 PipeCtl3 = MmioRead32 ((UINTN)(SM8750_DWC3_BASE + DWC3_GUSB3PIPECTL0));
    UINT32 Guctl1   = MmioRead32 ((UINTN)(SM8750_DWC3_BASE + DWC3_GUCTL1));
    UINT32 Lu3Lfps  = MmioRead32 ((UINTN)(SM8750_DWC3_BASE + DWC31_LINK_LU3LFPSRXTIM));
    UINT32 Gcfg     = MmioRead32 ((UINTN)SM8750_QSCRATCH_GENERAL_CFG);

    /* Gate QSCRATCH PIPE3 clock switch on real QMP lock so USB 2.0 never collapses if QMP isn't locked */
    if (Np05jIsClockOn ("gcc_usb3_prim_phy_com_aux_clk") &&
        ((MmioRead32 ((UINTN)SM8750_QMP_USB3_PCS_STATUS1) & (1U << 6)) == 0U))
    {
      Gcfg &= ~0x00000109U;
    } else {
      Gcfg = (Gcfg & ~0x00000100U) | 0x00000009U;
    }
    MmioWrite32 ((UINTN)SM8750_QSCRATCH_GENERAL_CFG, Gcfg);

    PhyCfg2  &= ~(BIT6 | BIT8);
    MmioWrite32 ((UINTN)(SM8750_DWC3_BASE + DWC3_GUSB2PHYCFG0), PhyCfg2);

    PipeCtl3 = (PipeCtl3 & ~(BIT17 | BIT18)) | (BIT10 | BIT25 | BIT27);
    MmioWrite32 ((UINTN)(SM8750_DWC3_BASE + DWC3_GUSB3PIPECTL0), PipeCtl3);

    /* BIT31|BIT24 | IP_GAP_ADD_ON=3 [23:21] | BIT10 RESUME_OPMODE_HS_HOST */
    Guctl1   = (Guctl1 & ~0x00E00000U) | 0x81600400U;
    MmioWrite32 ((UINTN)(SM8750_DWC3_BASE + DWC3_GUCTL1), Guctl1);

    /* DWC31_LINK_LU3LFPSRXTIM: GEN1[7:0]=5, GEN2[23:16]=6 (UsbConfigDxe @ 0x6a2c) */
    Lu3Lfps  = (Lu3Lfps & ~0x00FF00FFU) | 0x00060005U;
    MmioWrite32 ((UINTN)(SM8750_DWC3_BASE + DWC31_LINK_LU3LFPSRXTIM), Lu3Lfps);

    MmioOr32 ((UINTN)(SM8750_DWC3_BASE + DWC3_PORTSC_20), DWC3_PORTSC_WCE);
    MmioOr32 ((UINTN)(SM8750_DWC3_BASE + DWC3_PORTSC_30), DWC3_PORTSC_WCE);
    MmioOr32 ((UINTN)(SM8750_DWC3_BASE + DWC3_GRXTHRCFG),  (3U << 16) | (3U << 21) | (1U << 26));
    MmioOr32 ((UINTN)(SM8750_DWC3_BASE + DWC3_GSBUSCFG1),  (0xEU << 8) | (1U << 12));
    MmioOr32 ((UINTN)(SM8750_DWC3_BASE + DWC3_GUCTL3),     (1U << 16));
  } else {
    /* Device role also enforces GUSB3PIPECTL0.BIT25 (U1/U2 exit fail -> Recovery) */
    MmioOr32 ((UINTN)(SM8750_DWC3_BASE + DWC3_GUSB3PIPECTL0), BIT25);
  }
}

STATIC
EFI_STATUS
EFIAPI
Np05jConfigurePdCharging (
  IN NP05J_USBC_TYPEC_PROTOCOL  *This,
  IN UINT32                      SinkMaxCurrentMa,
  IN BOOLEAN                     EnableSourceVbus,
  IN BOOLEAN                     EnableVconn
  )
{
  BOOLEAN VbusIn;

  if (mCtx.UsbPwrCtrl == NULL) {
    return EFI_NOT_READY;
  }

  /* Hardware safety interlock: NEVER source VBUS if external Sink VBUS/PD is present.
   * CRITICAL (v39): Do NOT mistake our OWN active 5V Source VBUS (mCtx.State.VbusSourcing == TRUE
   * with no PD Sink contract) for an external charger — otherwise ReadyToBoot shuts off VBUS! */
  VbusIn = FALSE;
  if (mCtx.UsbPwrCtrl->GetVbusDetectStatus != NULL) {
    mCtx.UsbPwrCtrl->GetVbusDetectStatus (0U, &VbusIn);
  }
  if (EnableSourceVbus && (mCtx.State.PdContractActive || (VbusIn && !mCtx.State.VbusSourcing))) {
    EnableSourceVbus = FALSE;
  }

  if (EnableSourceVbus) {
    if (mCtx.UsbPwrCtrl->SetSourcePower != NULL) {
      mCtx.UsbPwrCtrl->SetSourcePower (0U, 1500U); /* 5V @ 1.5A USB-C Source */
    }
    if (mCtx.UsbPwrCtrl->SetVbusEn != NULL) {
      mCtx.UsbPwrCtrl->SetVbusEn (0U, TRUE);
    }
    mCtx.State.VbusSourcing = TRUE;
  } else {
    if (mCtx.UsbPwrCtrl->SetVbusEn != NULL) {
      mCtx.UsbPwrCtrl->SetVbusEn (0U, FALSE);
    }
    mCtx.State.VbusSourcing = FALSE;
    if (SinkMaxCurrentMa > 0U && mCtx.UsbPwrCtrl->SetSinkPower != NULL && !mCtx.SinkPowerUnsupported) {
      if (EFI_ERROR (mCtx.UsbPwrCtrl->SetSinkPower (0U, SinkMaxCurrentMa))) {
        mCtx.SinkPowerUnsupported = TRUE;
      }
      mCtx.State.SinkMaxCurrentMa = SinkMaxCurrentMa;
    }
  }

  if (mCtx.UsbPwrCtrl->SetVconnEn != NULL) {
    mCtx.UsbPwrCtrl->SetVconnEn (0U, EnableVconn);
    mCtx.State.VconnEnabled = EnableVconn;
  }

  return EFI_SUCCESS;
}

/* ============================================================================
 * Core Auto Role Switch + PD + DP + Audio AUX State Machine
 * ============================================================================ */
STATIC
VOID
Np05jPollAndUpdateTypeC (
  IN BOOLEAN  IsReadyToBoot
  )
{
  QCOM_USBPWRCTRL_TYPEC_STATUS TypeC;
  BOOLEAN                      VbusPresent;
  BOOLEAN                      PdActive;
  BOOLEAN                      Flipped;
  NP05J_USB_ROLE               NewRole;
  UINT32                       TargetSinkMa;
  BOOLEAN                      NeedSourceVbus;
  BOOLEAN                      NeedVconn;
  NP05J_DP_ALTMODE             TargetDpMode;

  if (mCtx.ExitedBootServices || mCtx.FullAdspBooted) {
    return;
  }

  /* When explicitly locked to DEVICE mode (e.g., active UEFI Fastboot session), skip
   * periodic 250ms polling once configured so UsbfnDwc3Dxe/UsbPwrCtrlDxe experience zero
   * TPL_CALLBACK latency jitter or ChargerLib SPMI stalls during USB enumeration/flashing! */
  if (!IsReadyToBoot &&
      mCtx.State.RequestedRole == NP05J_USB_ROLE_DEVICE &&
      mCtx.State.ActiveRole == NP05J_USB_ROLE_DEVICE)
  {
    return;
  }

  ZeroMem (&TypeC, sizeof (TypeC));
  VbusPresent = FALSE;
  PdActive    = FALSE;

  if (mCtx.UsbPwrCtrl != NULL) {
    if (mCtx.UsbPwrCtrl->GetTypeCPortStatus != NULL) {
      mCtx.UsbPwrCtrl->GetTypeCPortStatus (0U, &TypeC);
    }
    if (mCtx.UsbPwrCtrl->GetVbusDetectStatus != NULL) {
      mCtx.UsbPwrCtrl->GetVbusDetectStatus (0U, &VbusPresent);
    }
    if (mCtx.UsbPwrCtrl->GetPDStatus != NULL) {
      mCtx.UsbPwrCtrl->GetPDStatus (0U, &PdActive);
    }
  }

  /* Query ChargerEx only on initial boot read or ReadyToBoot handoff (avoids 250ms ChargerLib
   * DEBUG log spam and SPMI ADC stalls across the console/Fastboot UI). */
  if ((mCtx.State.BatteryVoltageMv == 0U || IsReadyToBoot) &&
      mCtx.ChargerEx != NULL && mCtx.ChargerEx->GetBatteryVoltage != NULL)
  {
    mCtx.ChargerEx->GetBatteryVoltage (&mCtx.State.BatteryVoltageMv);
  }

  {
    NP05J_USB_ROLE PrevRole    = mCtx.State.ActiveRole;
    BOOLEAN        PrevFlipped = mCtx.State.Flipped;
    BOOLEAN        PrevVbus    = mCtx.State.VbusPresent;
    BOOLEAN        PrevPd      = mCtx.State.PdContractActive;

    Flipped = (TypeC.CCOutStatus == QCOM_TYPEC_CC2);
    mCtx.State.Connected        = TypeC.bConnect;
    mCtx.State.Flipped          = Flipped;
    mCtx.State.VbusPresent      = VbusPresent;
    mCtx.State.PdContractActive = PdActive;

    /* Determine effective USB-C Role (honoring explicit manual override if set) */
    if (mCtx.State.RequestedRole != NP05J_USB_ROLE_AUTO) {
      NewRole = mCtx.State.RequestedRole;
    } else if (!TypeC.bConnect) {
      NewRole = NP05J_USB_ROLE_DISCONNECTED;
    } else if (TypeC.DetectedSourceType == QCOM_TYPEC_SRC_RA_RA) {
      NewRole = NP05J_USB_ROLE_AUDIO_AUX;
    } else if (TypeC.DataRole == QCOM_TYPEC_DATA_ROLE_DFP ||
               TypeC.DetectedSourceType == QCOM_TYPEC_SRC_RD_OPEN ||
               TypeC.DetectedSourceType == QCOM_TYPEC_SRC_RD_RA)
    {
      NewRole = NP05J_USB_ROLE_HOST;
    } else {
      NewRole = NP05J_USB_ROLE_DEVICE;
    }

    /* Windows ReadyToBoot Handoff Rule:
     * Keep DWC3 in Host (xHCI) mode whenever disconnected or in Host/PD-Dock mode so
     * Windows inbox urssynopsys.sys + UcmUcsiAcpiClient.sys + usbxhci.sys immediately
     * enumerate hubs/HID and support hotplug Auto Role Switch + USB 3.2 Gen 2!
     * CRITICAL: Pre-arm NB7VPQ904M (Active=TRUE, USB3 EQ + GenDev=0xFB all 4 channels) even when
     * unplugged at boot so USB 3.2 SuperSpeed lanes are live immediately on any orientation hotplug! */
    if (IsReadyToBoot && NewRole == NP05J_USB_ROLE_DISCONNECTED) {
      Np05jConfigureDpAltModeInternal (&mCtx.Protocol, NP05J_DP_MODE_OFF, FALSE, TRUE);
      Np05jProgramDwc3Role (TRUE);
      Np05jConfigurePdCharging (&mCtx.Protocol, 0U, FALSE, FALSE);
      mCtx.State.Connected = FALSE;
      DEBUG ((DEBUG_INFO, "[Np05jUsbCTypeCDxe] ReadyToBoot (unplugged): Armed DWC3 xHCI + QMP USB3 handoff.\n"));
      return;
    }

    mCtx.State.ActiveRole         = NewRole;
    mCtx.State.SimultaneousPdDock = FALSE;

    switch (NewRole) {
      case NP05J_USB_ROLE_AUDIO_AUX:
        /* USB-C Analog Audio Headset plugged in (CC1=Ra, CC2=Ra) */
        if (IsReadyToBoot || PrevRole != NewRole || mCtx.State.SbuAuxMode != NP05J_SBU_AUX_AUDIO_HEADSET) {
          if (IsReadyToBoot) {
            Np05jProgramDwc3Role (TRUE);
          }
          Np05jTeardownDpPhyAndClocks ();
          Np05jConfigurePdCharging (&mCtx.Protocol, 0U, FALSE, FALSE);
          Np05jConfigureNb7vpq904m (NP05J_DP_MODE_OFF, Flipped, FALSE);
          Np05jConfigureSbuAuxMode (&mCtx.Protocol, NP05J_SBU_AUX_AUDIO_HEADSET);
          DEBUG ((DEBUG_INFO, "[Np05jUsbCTypeCDxe] Mode=AUDIO_AUX: Routed WCD939x USB-SS to Analog Audio Headset AUX.\n"));
        }
        break;

      case NP05J_USB_ROLE_HOST:
        /* DFP Host OR Simultaneous PD-Charging Dock + xHCI Host + USB-C DisplayPort!
         * CRITICAL (v39): Only treat VbusPresent as External Sink Dock when NOT already sourcing our own 5V VBUS! */
        if (PdActive || (VbusPresent && !mCtx.State.VbusSourcing)) {
          mCtx.State.SimultaneousPdDock = TRUE;
          TargetSinkMa   = 3000U; /* Full PD / 3A fast charging while Host! */
          NeedSourceVbus = FALSE;
        } else {
          TargetSinkMa   = 0U;
          NeedSourceVbus = TRUE;  /* Source 5V/1.5A to attached USB flash drive / hub / keyboard */
        }
        NeedVconn = (TypeC.DetectedSourceType == QCOM_TYPEC_SRC_RD_RA);

        if (IsReadyToBoot || PrevRole != NewRole || PrevVbus != VbusPresent || PrevPd != PdActive ||
            mCtx.State.VbusSourcing != NeedSourceVbus || mCtx.State.SinkMaxCurrentMa != TargetSinkMa) {
          Np05jConfigurePdCharging (&mCtx.Protocol, TargetSinkMa, NeedSourceVbus, NeedVconn);
        }

        if (IsReadyToBoot) {
          /* Preserve/initialize QMP directly in USB3 (or 2L-USB3+DP if DP HPD already active) without double-resetting */
          TargetDpMode = mCtx.State.DpHpdDetected ? NP05J_DP_MODE_2LANE_USB3 : NP05J_DP_MODE_OFF;
          Np05jConfigureDpAltModeInternal (&mCtx.Protocol, TargetDpMode, Flipped, (BOOLEAN)(TargetDpMode == NP05J_DP_MODE_OFF));
          Np05jProgramDwc3Role (TRUE);
        } else if (PrevRole != NewRole || PrevFlipped != Flipped) {
          /* Activate 2-lane USB3 + 2-lane DP Alt-Mode & probe DP AUX for external monitor once per attach */
          TargetDpMode = NP05J_DP_MODE_2LANE_USB3;
          Np05jConfigureDpAltModeInternal (&mCtx.Protocol, TargetDpMode, Flipped, FALSE);
          if (!mCtx.State.DpHpdDetected) {
            /* No external DP monitor detected on AUX -> return full 4-lane bandwidth to USB 3.2 */
            Np05jConfigureDpAltModeInternal (&mCtx.Protocol, NP05J_DP_MODE_OFF, Flipped, FALSE);
          }
          Np05jProgramDwc3Role (TRUE);
        }
        break;

      case NP05J_USB_ROLE_DEVICE:
        /* UFP Device (PC / Fastboot Gadget or Wall PD Charger): Negotiate PD Sink Charging + Device Role */
        if (PdActive || TypeC.DetectedSinkType == QCOM_TYPEC_SINK_CURR_3P0A) {
          TargetSinkMa = 3000U;
        } else if (TypeC.DetectedSinkType == QCOM_TYPEC_SINK_CURR_1P5A) {
          TargetSinkMa = 1500U;
        } else {
          TargetSinkMa = 900U;
        }

        if (mCtx.State.SinkMaxCurrentMa != TargetSinkMa || mCtx.State.VbusSourcing) {
          Np05jConfigurePdCharging (&mCtx.Protocol, TargetSinkMa, FALSE, FALSE);
        }
        /* When explicitly locked to DEVICE (e.g., UEFI USB High-Speed Fastboot), avoid
         * disturbing DWC3/QMP/WCD939x on every 250ms tick once configured! */
        if (IsReadyToBoot) {
          Np05jConfigureDpAltModeInternal (&mCtx.Protocol, NP05J_DP_MODE_OFF, Flipped, TRUE);
          Np05jProgramDwc3Role (TRUE);
        } else {
          Np05jProgramDwc3Role (FALSE);
          if (mCtx.State.DpMode != NP05J_DP_MODE_OFF || mCtx.State.SbuAuxMode != NP05J_SBU_AUX_OPEN) {
            Np05jConfigureDpAltModeInternal (&mCtx.Protocol, NP05J_DP_MODE_OFF, Flipped, FALSE);
          }
        }
        break;

      case NP05J_USB_ROLE_DISCONNECTED:
      default:
        if (IsReadyToBoot || PrevRole != NP05J_USB_ROLE_DISCONNECTED || PrevFlipped != FALSE ||
            mCtx.State.VbusSourcing || mCtx.State.SinkMaxCurrentMa != 0U ||
            mCtx.State.DpMode != NP05J_DP_MODE_OFF) {
          Np05jConfigurePdCharging (&mCtx.Protocol, 0U, FALSE, FALSE);
          Np05jConfigureDpAltModeInternal (&mCtx.Protocol, NP05J_DP_MODE_OFF, FALSE, IsReadyToBoot);
        }
        break;
    }
  }
}

/* ============================================================================
 * Protocol Public Method Wrappers & UEFI Event Callbacks
 * ============================================================================ */
STATIC
EFI_STATUS
EFIAPI
Np05jGetPortState (
  IN  NP05J_USBC_TYPEC_PROTOCOL  *This,
  OUT NP05J_USBC_PORT_STATE      *State
  )
{
  if (State == NULL) {
    return EFI_INVALID_PARAMETER;
  }
  CopyMem (State, &mCtx.State, sizeof (NP05J_USBC_PORT_STATE));
  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
EFIAPI
Np05jSetDataRole (
  IN NP05J_USBC_TYPEC_PROTOCOL  *This,
  IN NP05J_USB_ROLE              Role
  )
{
  mCtx.State.RequestedRole = Role;
  if (Role == NP05J_USB_ROLE_DEVICE) {
    mReadyToBootHandled = FALSE;
    mCtx.HandoffComplete = FALSE;
    if (mCtx.FullAdspBooted) {
      Np05jProgramDwc3Role (FALSE);
    }
  }
  Np05jPollAndUpdateTypeC (FALSE);
  return EFI_SUCCESS;
}

STATIC
VOID
EFIAPI
OnPollTimerTick (
  IN EFI_EVENT  Event,
  IN VOID      *Context
  )
{
  Np05jPollAndUpdateTypeC (FALSE);
}

/* ============================================================================
 * Module E: USB-C PD 3.0 / PPS 56W+ & DRP/OTG Bring-Up
 *   1. Vote 6 USB PHY / eUSB2 Repeater rails via CmdDbDxe + RpmhDxe (DRV=2,
 *      handle kept alive past ExitBootServices):
 *      ldod1 (1200 mV), ldod2 (880 mV), ldog3 (1200 mV),
 *      ldof1 (880 mV),  ldob5 (3100 mV), ldob15 (1800 mV)
 *   2. Connect all BlockIo handles (mounts LUN4 FAT modem_a / modem_b) and
 *      boot FULL_ADSP_DTB (0x9ED80000, 0x80000, SubsysID=0x24) +
 *      FULL_ADSP (0x9EE00000, 0x3A80000, SubsysID=0x01, ProxyGuid=PILProxyDxe)
 *      via PILDxe->ProcessPilImageExt() with ALL-ZERO PartiGuid + PartiLabel
 *      L"modem_a" (BackupPartiLabel L"modem_b"), then stall 600 ms for
 *      ADSP ChargerPD / PmicTccInit -> switches PMIC from Sink-Only 5V to
 *      DRP + PD 3.0 / PPS 56W+ Fast Charge + 5V OTG VBUS!
 * ============================================================================ */

STATIC EFI_GUID mUsbCmdDbGuid = {
  0x1C34F691, 0xD33D, 0x4E14, { 0xB8, 0xF8, 0x32, 0xC6, 0xC0, 0x29, 0xE9, 0x5B }
};

STATIC EFI_GUID mUsbRpmhGuid = {
  0xE1D0B573, 0xF29F, 0x495D, { 0x93, 0x52, 0xCA, 0x0D, 0xD4, 0x2A, 0x0A, 0x74 }
};

STATIC EFI_GUID mQcomPilProtocolGuid = {
  0x1F4F1DA3, 0x4D8D, 0x4894, { 0xBA, 0x2A, 0x13, 0xD3, 0x20, 0x7F, 0x97, 0x39 }
};

STATIC EFI_GUID mQcomPilProxyGuid = {
  0x36FE27E1, 0x33E9, 0x45AD, { 0x98, 0xDA, 0xC8, 0x84, 0x38, 0xCA, 0x88, 0x16 }
};

STATIC EFI_GUID mQcomPilCdspDtbProxyGuid = {
  0x973F30F9, 0xB696, 0x4252, { 0xA8, 0x40, 0xF4, 0xEB, 0x99, 0xFD, 0x13, 0x0F }
};

typedef struct _USB_CMD_DB_PROTO USB_CMD_DB_PROTO;
typedef EFI_STATUS (EFIAPI *USB_CMD_DB_QUERY_ADDR) (
  IN  USB_CMD_DB_PROTO *This,
  IN  CONST CHAR8      *ResId,
  OUT UINT32           *Addr
  );
struct _USB_CMD_DB_PROTO {
  UINT64                Revision;
  VOID                 *Query;
  USB_CMD_DB_QUERY_ADDR QueryAddr;
};

typedef struct {
  UINT32 Address;
  UINT32 Data;
  UINT32 Completion;
} USB_RPMH_CMD;

typedef struct {
  UINT32       Set;
  UINT32       NumCommands;
  UINT32       Reserved;
  USB_RPMH_CMD Commands[16];
} USB_RPMH_CMD_SET;

typedef EFI_STATUS (EFIAPI *USB_RPMH_IS_VALID) (IN UINT32 DrvId, OUT BOOLEAN *Valid);
typedef EFI_STATUS (EFIAPI *USB_RPMH_CREATE)   (IN UINT32 DrvId, IN CONST CHAR8 *Name, OUT VOID **Handle);
typedef EFI_STATUS (EFIAPI *USB_RPMH_CHURN)    (IN VOID *Handle, IN UINT32 ReqId);
typedef EFI_STATUS (EFIAPI *USB_RPMH_ISSUE)    (IN VOID *Handle, IN USB_RPMH_CMD_SET *Set, OUT UINT32 *ReqId);

typedef struct {
  UINT64            Revision;
  VOID             *S1;
  USB_RPMH_IS_VALID IsDrvIdValid;
  VOID             *S3;
  VOID             *S4;
  USB_RPMH_CREATE   CreateHandle;
  VOID             *S6;
  VOID             *S7;
  VOID             *S8;
  VOID             *S9;
  VOID             *S10;
  USB_RPMH_CHURN    ChurnAll;
  VOID             *S12;
  VOID             *S13;
  VOID             *S14;
  USB_RPMH_ISSUE    IssueCommandSet;
} USB_RPMH_PROTO;

/* Binary-verified NP05J PILDxe.patched.efi PIL_SUBSYS_CFG_TYPE (0x238 = 568 bytes) */
#pragma pack(1)
typedef struct {
  UINT64   Version;                /* +0x000: 5 */
  UINT32   Type;                   /* +0x008: 2 = ELF_SPLIT */
  CHAR16   FwName[32];             /* +0x00C: 64 B */
  CHAR16   PartiLabel[32];         /* +0x04C: 64 B (L"modem_a") */
  EFI_GUID PartiRootGuid;          /* +0x08C: 16 B (all zero) */
  EFI_GUID PartiGuid;              /* +0x09C: 16 B (MUST be all zero!) */
  CHAR16   ImagePath[32];          /* +0x0AC: 64 B (L"\\image\\adsp_dtb" / L"\\image\\adsp") */
  UINT32   SubsysID;               /* +0x0EC: 0x24 / 0x01 / 0x25 / 0x12 */
  UINT64   ResvRegionStart;        /* +0x0F0: 0x9ED80000 / 0x9EE00000 / 0x9EB00000 / 0x9D200000 */
  UINT64   ResvRegionSize;         /* +0x0F8: 0x00080000 / 0x03A80000 / 0x00080000 / 0x01900000 */
  UINT8    ImageLoadInfo;          /* +0x100: 0 / 1 */
  UINT8    Unlock;                 /* +0x101: 0 */
  UINT8    OverrideElfAddr;        /* +0x102: 1 */
  UINT8    Pad103;                 /* +0x103 */
  EFI_GUID ProxyGuid;              /* +0x104: PILProxyDxe GUID */
  CHAR16   BackupPartiLabel[32];   /* +0x114: 64 B (L"modem_b") */
  EFI_GUID BackupPartiRootGuid;    /* +0x154: 16 B */
  EFI_GUID BackupPartiGuid;        /* +0x164: 16 B */
  CHAR16   PreImage[32];           /* +0x174: 64 B */
  CHAR16   PostImage[32];          /* +0x1B4: 64 B */
  CHAR16   MediaType[32];          /* +0x1F4: 64 B */
  UINT8    IsFileCompressed;       /* +0x234 */
  UINT8    NonFatal;               /* +0x235: 1 = never panic/reset on PIL error */
  UINT8    Pad236[2];              /* +0x236..0x238 */
} NP05J_PIL_SUBSYS_CFG;
#pragma pack()

STATIC_ASSERT (sizeof (NP05J_PIL_SUBSYS_CFG) == 0x238, "PIL_SUBSYS_CFG size must be 0x238");
STATIC_ASSERT (OFFSET_OF (NP05J_PIL_SUBSYS_CFG, PartiLabel)       == 0x04C, "PartiLabel offset");
STATIC_ASSERT (OFFSET_OF (NP05J_PIL_SUBSYS_CFG, PartiGuid)        == 0x09C, "PartiGuid offset");
STATIC_ASSERT (OFFSET_OF (NP05J_PIL_SUBSYS_CFG, ImagePath)        == 0x0AC, "ImagePath offset");
STATIC_ASSERT (OFFSET_OF (NP05J_PIL_SUBSYS_CFG, SubsysID)         == 0x0EC, "SubsysID offset");
STATIC_ASSERT (OFFSET_OF (NP05J_PIL_SUBSYS_CFG, ResvRegionStart)  == 0x0F0, "ResvRegionStart offset");
STATIC_ASSERT (OFFSET_OF (NP05J_PIL_SUBSYS_CFG, ResvRegionSize)   == 0x0F8, "ResvRegionSize offset");
STATIC_ASSERT (OFFSET_OF (NP05J_PIL_SUBSYS_CFG, ImageLoadInfo)    == 0x100, "ImageLoadInfo offset");
STATIC_ASSERT (OFFSET_OF (NP05J_PIL_SUBSYS_CFG, OverrideElfAddr)  == 0x102, "OverrideElfAddr offset");
STATIC_ASSERT (OFFSET_OF (NP05J_PIL_SUBSYS_CFG, ProxyGuid)        == 0x104, "ProxyGuid offset");
STATIC_ASSERT (OFFSET_OF (NP05J_PIL_SUBSYS_CFG, BackupPartiLabel) == 0x114, "BackupPartiLabel offset");
STATIC_ASSERT (OFFSET_OF (NP05J_PIL_SUBSYS_CFG, NonFatal)         == 0x235, "NonFatal offset");

/* Binary-verified PILDxe.patched.efi slot[2] (0x17b4): NO This pointer! */
typedef EFI_STATUS (EFIAPI *PIL_PROCESS_IMAGE_EXT) (
  IN NP05J_PIL_SUBSYS_CFG *Cfg
  );

typedef struct {
  UINT64                Revision;            /* +0x00 (0x10005) */
  VOID                 *ProcessPilImage;     /* +0x08 slot[1] */
  PIL_PROCESS_IMAGE_EXT ProcessPilImageExt;  /* +0x10 slot[2] */
} QCOM_PIL_PROTOCOL;

STATIC VOID *mRpmhUsbPhyHandle = NULL;

STATIC
VOID
Np05jCopyWideStr (
  OUT CHAR16       *Dst,
  IN  UINTN         MaxChars,
  IN  CONST CHAR16 *Src
  )
{
  UINTN i = 0;
  while (i + 1 < MaxChars && Src[i] != L'\0') {
    Dst[i] = Src[i];
    i++;
  }
  Dst[i] = L'\0';
}

STATIC
VOID
Np05jVoteUsbPhyRailsViaRpmh (
  VOID
  )
{
  STATIC CONST struct {
    CONST CHAR8 *Name;
    UINT32       Mv;
  } UsbRails[] = {
    { "ldod1",  1200U },
    { "ldod2",   880U },
    { "ldog3",  1200U },
    { "ldof1",   880U },
    { "ldob5",  3100U },
    { "ldob15", 1800U }
  };
  USB_CMD_DB_PROTO *CmdDb = NULL;
  USB_RPMH_PROTO   *Rpmh  = NULL;
  BOOLEAN           DrvValid = FALSE;
  UINT32            Addrs[ARRAY_SIZE (UsbRails)];
  UINT32            Sets[2] = { 0U, 1U }; /* ACTIVE, WAKE_ONLY */
  UINTN             i, s;

  if (EFI_ERROR (gBS->LocateProtocol (&mUsbCmdDbGuid, NULL, (VOID **)&CmdDb)) || CmdDb == NULL || CmdDb->QueryAddr == NULL) {
    return;
  }
  if (EFI_ERROR (gBS->LocateProtocol (&mUsbRpmhGuid, NULL, (VOID **)&Rpmh)) || Rpmh == NULL ||
      Rpmh->IsDrvIdValid == NULL || Rpmh->CreateHandle == NULL || Rpmh->IssueCommandSet == NULL) {
    return;
  }
  if (EFI_ERROR (Rpmh->IsDrvIdValid (2U, &DrvValid)) || !DrvValid) {
    return;
  }
  if (EFI_ERROR (Rpmh->CreateHandle (2U, "np05j_usbphy", &mRpmhUsbPhyHandle)) || mRpmhUsbPhyHandle == NULL) {
    return;
  }

  for (i = 0; i < ARRAY_SIZE (UsbRails); i++) {
    Addrs[i] = 0;
    if (EFI_ERROR (CmdDb->QueryAddr (CmdDb, UsbRails[i].Name, &Addrs[i]))) {
      Addrs[i] = 0;
    }
  }

  /* Vote in 2 batches of up to 3 rails (9 cmds <= 16 max per RPMH_COMMAND_SET) */
  for (s = 0; s < ARRAY_SIZE (Sets); s++) {
    for (UINTN batch = 0; batch < 2; batch++) {
      USB_RPMH_CMD_SET CmdSet;
      UINT32 n = 0, ReqId = 0;
      ZeroMem (&CmdSet, sizeof (CmdSet));
      CmdSet.Set = Sets[s];
      for (i = batch * 3; i < (batch + 1) * 3 && i < ARRAY_SIZE (UsbRails); i++) {
        if (Addrs[i] == 0) continue;
        CmdSet.Commands[n].Address = Addrs[i] + 0x00U; CmdSet.Commands[n].Data = UsbRails[i].Mv; CmdSet.Commands[n].Completion = 1U; n++;
        CmdSet.Commands[n].Address = Addrs[i] + 0x08U; CmdSet.Commands[n].Data = 7U;             CmdSet.Commands[n].Completion = 1U; n++;
        CmdSet.Commands[n].Address = Addrs[i] + 0x04U; CmdSet.Commands[n].Data = 1U;             CmdSet.Commands[n].Completion = 1U; n++;
      }
      if (n > 0) {
        CmdSet.NumCommands = n;
        if (!EFI_ERROR (Rpmh->IssueCommandSet (mRpmhUsbPhyHandle, &CmdSet, &ReqId)) &&
            Sets[s] == 0U && ReqId != 0 && Rpmh->ChurnAll != NULL) {
          Rpmh->ChurnAll (mRpmhUsbPhyHandle, ReqId);
        }
      }
    }
  }
  DEBUG ((DEBUG_INFO, "[Np05jUsbCTypeCDxe] RPMh USB PHY/Repeater rails voted (ldod1/ldod2/ldog3/ldof1/ldob5/ldob15).\n"));
}

#define USBC_FDT_MAGIC       0xD00DFEEDU
#define USBC_FDT_BEGIN_NODE  1U
#define USBC_FDT_END_NODE    2U
#define USBC_FDT_PROP        3U
#define USBC_FDT_NOP         4U
#define USBC_FDT_END         9U

STATIC
UINT32
UsbcReadBe32 (
  IN CONST UINT8 *Ptr
  )
{
  return ((UINT32)Ptr[0] << 24) |
         ((UINT32)Ptr[1] << 16) |
         ((UINT32)Ptr[2] << 8)  |
         (UINT32)Ptr[3];
}

STATIC BOOLEAN mChargerMode = FALSE;

STATIC
VOID
Np05jDetectActiveModemSlot (
  OUT CONST CHAR16 **PrimaryPart,
  OUT CONST CHAR16 **BackupPart
  )
{
  STATIC BOOLEAN                    mSlotProbed = FALSE;
  STATIC BOOLEAN                    mSlotIsB    = FALSE;
  CONST NP05J_FDT_HANDOFF_HEADER   *Hdr;
  CONST UINT8                      *Fdt;
  UINT32                            TotalSize;
  UINT32                            OffStruct;
  UINT32                            OffStrings;
  UINT32                            SizeStruct;
  UINT32                            SizeStrings;
  UINT32                            Pos;
  UINT32                            StructEnd;
  UINT32                            Depth = 0U;
  UINT32                            ChosenDepth = 0U;

  if (!mSlotProbed) {
    UINT32  FdtMaxSize = 0U;

    mSlotProbed = TRUE;
    Fdt         = NULL;
    InvalidateDataCacheRange (
      (VOID *)(UINTN)NP05J_ABL_FDT_HANDOFF_ADDR,
      sizeof (NP05J_FDT_HANDOFF_HEADER)
      );
    Hdr = (CONST NP05J_FDT_HANDOFF_HEADER *)(UINTN)NP05J_ABL_FDT_HANDOFF_ADDR;
    if (Hdr->Magic == NP05J_FDT_HANDOFF_MAGIC &&
        Hdr->Version == NP05J_FDT_HANDOFF_VERSION &&
        Hdr->FdtTotalSize >= 40U &&
        Hdr->FdtTotalSize <= NP05J_FDT_MAX_SIZE &&
        Hdr->FdtPhysAddr >= 0x81960000ULL &&
        Hdr->FdtPhysAddr <= (NP05J_QHEE_HYP_ASSIGN_ADDR_LIMIT - (UINT64)Hdr->FdtTotalSize) &&
        (Hdr->FdtPhysAddr & 3ULL) == 0ULL &&
        Hdr->Checksum == Np05jComputeFdtHandoffChecksum (Hdr))
    {
      InvalidateDataCacheRange ((VOID *)(UINTN)Hdr->FdtPhysAddr, (UINTN)Hdr->FdtTotalSize);
      Fdt        = (CONST UINT8 *)(UINTN)Hdr->FdtPhysAddr;
      FdtMaxSize = Hdr->FdtTotalSize;
    } else if (gST != NULL && gST->ConfigurationTable != NULL) {
      UINTN  CfgIdx;
      for (CfgIdx = 0U; CfgIdx < gST->NumberOfTableEntries; CfgIdx++) {
        if (CompareGuid (&gST->ConfigurationTable[CfgIdx].VendorGuid, &gFdtTableGuid) &&
            gST->ConfigurationTable[CfgIdx].VendorTable != NULL)
        {
          Fdt        = (CONST UINT8 *)gST->ConfigurationTable[CfgIdx].VendorTable;
          FdtMaxSize = NP05J_FDT_MAX_SIZE;
          break;
        }
      }
    }
    if (Fdt != NULL && UsbcReadBe32 (Fdt + 0) == USBC_FDT_MAGIC) {
        TotalSize   = UsbcReadBe32 (Fdt + 4);
        OffStruct   = UsbcReadBe32 (Fdt + 8);
        OffStrings  = UsbcReadBe32 (Fdt + 12);
        SizeStrings = UsbcReadBe32 (Fdt + 32);
        SizeStruct  = UsbcReadBe32 (Fdt + 36);
        if (TotalSize >= 40U && TotalSize <= FdtMaxSize &&
            OffStruct < TotalSize && SizeStruct <= (TotalSize - OffStruct) &&
            OffStrings < TotalSize && SizeStrings <= (TotalSize - OffStrings))
        {
          Pos       = OffStruct;
          StructEnd = OffStruct + SizeStruct;
          while ((Pos + 4U) <= StructEnd) {
            UINT32 Tok = UsbcReadBe32 (Fdt + Pos);
            Pos += 4U;
            if (Tok == USBC_FDT_BEGIN_NODE) {
              CONST CHAR8 *Name = (CONST CHAR8 *)(Fdt + Pos);
              UINT32       MaxN = StructEnd - Pos;
              UINT32       NLen = 0U;
              UINT32       Step;
              while (NLen < MaxN && Name[NLen] != '\0') {
                NLen++;
              }
              if (NLen >= MaxN) {
                break;
              }
              Step = (NLen + 1U + 3U) & ~3U;
              if (Step > MaxN) {
                break;
              }
              Depth++;
              if (Depth == 2U && AsciiStrCmp (Name, "chosen") == 0) {
                ChosenDepth = Depth;
              }
              Pos += Step;
            } else if (Tok == USBC_FDT_END_NODE) {
              if (Depth == ChosenDepth) {
                ChosenDepth = 0U;
              }
              if (Depth > 0U) {
                Depth--;
              }
            } else if (Tok == USBC_FDT_PROP) {
              UINT32 PropLen;
              UINT32 NameOff;
              UINT32 Step;
              if ((StructEnd - Pos) < 8U) {
                break;
              }
              PropLen = UsbcReadBe32 (Fdt + Pos);
              NameOff = UsbcReadBe32 (Fdt + Pos + 4U);
              Pos    += 8U;
              Step    = (PropLen + 3U) & ~3U;
              if (PropLen > (StructEnd - Pos) || Step < PropLen || Step > (StructEnd - Pos)) {
                break;
              }
              if (ChosenDepth == 2U && Depth == 2U && NameOff < SizeStrings) {
                CONST CHAR8 *PName = (CONST CHAR8 *)(Fdt + OffStrings + NameOff);
                UINT32       PMax  = SizeStrings - NameOff;
                UINT32       PLen  = 0U;
                while (PLen < PMax && PName[PLen] != '\0') {
                  PLen++;
                }
                if (PLen < PMax && AsciiStrCmp (PName, "bootargs") == 0 && PropLen >= 24U) {
                  CONST CHAR8 *Val = (CONST CHAR8 *)(Fdt + Pos);
                  STATIC CONST CHAR8 SlotKey[] = "androidboot.slot_suffix=_b";
                  STATIC CONST CHAR8 ChgKey[]  = "androidboot.mode=charger";
                  UINT32 k;
                  for (k = 0U; (k + 26U) <= PropLen; k++) {
                    if ((k == 0U || Val[k - 1U] == ' ' || Val[k - 1U] == '\0') &&
                        CompareMem (&Val[k], SlotKey, 26U) == 0 &&
                        ((k + 26U) == PropLen || Val[k + 26U] == ' ' || Val[k + 26U] == '\0'))
                    {
                      mSlotIsB = TRUE;
                      break;
                    }
                  }
                  for (k = 0U; (k + 24U) <= PropLen; k++) {
                    if ((k == 0U || Val[k - 1U] == ' ' || Val[k - 1U] == '\0') &&
                        CompareMem (&Val[k], ChgKey, 24U) == 0 &&
                        ((k + 24U) == PropLen || Val[k + 24U] == ' ' || Val[k + 24U] == '\0'))
                    {
                      mChargerMode = TRUE;
                      break;
                    }
                  }
                  break;
                }
              }
              Pos += Step;
            } else if (Tok == USBC_FDT_NOP) {
              continue;
            } else {
              break;
            }
          }
        }
    }
    DEBUG ((DEBUG_INFO, "[Np05jUsbCTypeCDxe] ABL probe -> modem_%a charger=%u\n",
      mSlotIsB ? "b" : "a", (UINT32)mChargerMode));
  }

  *PrimaryPart = mSlotIsB ? L"modem_b" : L"modem_a";
  *BackupPart  = mSlotIsB ? L"modem_a" : L"modem_b";
}

/* Minimal binary-verified SPMI protocol ABI for PMK8550 PON_HLOS PWRKEY polling in Offline Charger Mode */
typedef UINT32 (EFIAPI *USBC_SPMI_READ_LONG) (
  IN  VOID    *This,
  IN  UINT32   BusId,
  IN  UINT32   SlaveId,
  IN  UINT32   Priority,
  IN  UINT32   RegisterAddress,
  OUT UINT8   *Data,
  IN  UINT32   DataLen,
  OUT UINT32  *TotalBytesRead
  );

typedef struct {
  UINT64              Revision;
  USBC_SPMI_READ_LONG ReadLong;
} USBC_QCOM_SPMI_PROTO;

STATIC EFI_GUID mUsbcQcomSpmiProtocolGuid = {
  0xFA5F306B, 0xF47D, 0x4AC4, { 0xA4, 0x7D, 0x88, 0x2F, 0x82, 0x04, 0xEC, 0x30 }
};

STATIC EFI_GUID mUsbcOfflineChgVarGuid = {
  0x4E503035, 0x4A43, 0x4453, { 0x50, 0x44, 0x49, 0x41, 0x47, 0x30, 0x31, 0x00 }
};

STATIC
EFI_STATUS
Np05jQueryOfflineChargerVbus (
  IN OUT EFI_PMIC_GLINK_PROTOCOL **PmicGlinkCache,
  OUT    BOOLEAN                  *VbusPresent
  )
{
  EFI_PMIC_GLINK_PROTOCOL       *PmicGlink;
  EFI_PM_GLINK_CHARGER_POWER     ChgPwr;
  EFI_PM_GLINK_BATT_STATUS_INFO  BattSts;

  if (VbusPresent == NULL) {
    return EFI_INVALID_PARAMETER;
  }
  *VbusPresent = FALSE;

  /* 1. Preferred post-FULL_ADSP source: Np05jPmicGlinkDxe (reconnects cleanly to FULL_ADSP
   *    ChargerPD after PIL reloads ADSP, whereas legacy XBL UsbPwrCtrlDxe loses its GLink
   *    session once FULL_ADSP takes over PMIC EE2). */
  if (PmicGlinkCache != NULL) {
    if (*PmicGlinkCache == NULL) {
      (VOID)gBS->LocateProtocol (&gQcomPmicGlinkProtocolGuid, NULL, (VOID **)PmicGlinkCache);
    }
    PmicGlink = *PmicGlinkCache;
    if (PmicGlink != NULL) {
      if (PmicGlink->GetChargerPower != NULL) {
        ZeroMem (&ChgPwr, sizeof (ChgPwr));
        if (!EFI_ERROR (PmicGlink->GetChargerPower (&ChgPwr))) {
          *VbusPresent = ((ChgPwr.charging_source != 0) || (ChgPwr.voltage_mv >= 3000U)) ? TRUE : FALSE;
          return EFI_SUCCESS;
        }
      }
      if (PmicGlink->GetBatteryStatus != NULL) {
        ZeroMem (&BattSts, sizeof (BattSts));
        if (!EFI_ERROR (PmicGlink->GetBatteryStatus (0U, &BattSts))) {
          *VbusPresent = (((BattSts.PowerState & PMIC_GLINK_POWER_ON_LINE) != 0U) ||
                          (BattSts.ChargingSource != 0)) ? TRUE : FALSE;
          return EFI_SUCCESS;
        }
      }
    }
  }

  /* 2. Fallback only if PmicGlink is unavailable (e.g. FULL_ADSP skipped/failed) */
  if (mCtx.UsbPwrCtrl != NULL && mCtx.UsbPwrCtrl->GetVbusDetectStatus != NULL) {
    return mCtx.UsbPwrCtrl->GetVbusDetectStatus (0U, VbusPresent);
  }

  return EFI_NOT_READY;
}

STATIC
VOID
Np05jRunOfflineChargerModeIfRequested (
  VOID
  )
{
  UINT32                        DisableVal  = 0U;
  UINTN                         VarSize     = sizeof (DisableVal);
  BOOLEAN                       PreAdspVbus = mCtx.State.VbusPresent;
  BOOLEAN                       VbusNow     = FALSE;
  EFI_STATUS                    LiveSt;
  EFI_PMIC_GLINK_PROTOCOL      *PmicGlink   = NULL;
  EFI_GRAPHICS_OUTPUT_PROTOCOL *Gop         = NULL;
  USBC_QCOM_SPMI_PROTO         *Spmi        = NULL;
  UINT32                        PonAddr     = 0x1310U;
  UINT8                         PwrKeyMask  = 0x80U;
  UINT8                         IdBuf[2]    = { 0U, 0U };
  UINT32                        BytesRead   = 0U;
  UINT32                        PwrTicks    = 0U;
  UINT32                        NoVbusTicks = 0U;
  EFI_INPUT_KEY                 Key;

  if (!mChargerMode) {
    return;
  }

  /* Opt-out override: Np05jDisableOfflineCharger != 0 boots straight into Windows */
  if (!EFI_ERROR (gRT->GetVariable (
         L"Np05jDisableOfflineCharger", &mUsbcOfflineChgVarGuid, NULL, &VarSize, &DisableVal)) &&
      DisableVal != 0U)
  {
    DEBUG ((DEBUG_WARN, "[Np05jUsbCTypeCDxe] Offline charger mode disabled by UEFI var.\n"));
    return;
  }

  /* Wait for FULL_ADSP ChargerPD GLink to come up (>= 300 ms from PIL launch) BEFORE
   * querying live charger/VBUS status so post-ADSP reboot transients never abort charger mode. */
  if (mCtx.FullAdspBooted && mAdspLaunchTicks != 0ULL) {
    UINT64 NowTicks  = GetPerformanceCounter ();
    UINT64 ElapsedNs = (NowTicks >= mAdspLaunchTicks)
      ? GetTimeInNanoSecond (NowTicks - mAdspLaunchTicks)
      : 0ULL;
    if (ElapsedNs < 300000000ULL) {
      gBS->Stall ((UINTN)((300000000ULL - ElapsedNs) / 1000ULL));
    }
  }

  /* Honor androidboot.mode=charger unless BOTH pre-ADSP snapshot AND confirmed post-ADSP
   * telemetry explicitly agree VBUS is absent (prevents transient GLink errors right after
   * FULL_ADSP launch from booting Windows when the user chose Shut down on USB-C power!). */
  LiveSt = Np05jQueryOfflineChargerVbus (&PmicGlink, &VbusNow);
  if (!PreAdspVbus && !EFI_ERROR (LiveSt) && !VbusNow) {
    return;
  }

  DEBUG ((DEBUG_WARN, "[Np05jUsbCTypeCDxe] androidboot.mode=charger: 0-nit OLED offline charger mode (hold Power 0.8s to boot, unplug USB-C to power off)\n"));
  (VOID)gBS->SetWatchdogTimer (0, 0x0000ULL, 0, NULL);

  /* Blank OLED framebuffer to pure black (0 nit, zero burn-in, minimum power) */
  if (!EFI_ERROR (gBS->LocateProtocol (&gEfiGraphicsOutputProtocolGuid, NULL, (VOID **)&Gop)) &&
      Gop != NULL && Gop->Mode != NULL && Gop->Mode->Info != NULL && Gop->Blt != NULL)
  {
    EFI_GRAPHICS_OUTPUT_BLT_PIXEL Black;
    ZeroMem (&Black, sizeof (Black));
    (VOID)Gop->Blt (
      Gop, &Black, EfiBltVideoFill,
      0, 0, 0, 0,
      Gop->Mode->Info->HorizontalResolution,
      Gop->Mode->Info->VerticalResolution,
      0
      );
  }

  /* Verify PMK8550 Gen3 PON_HLOS @ 0x1300 (TYPE=0x01, SUB=0x09) -> BIT7=KPDPWR_N */
  if (!EFI_ERROR (gBS->LocateProtocol (&mUsbcQcomSpmiProtocolGuid, NULL, (VOID **)&Spmi)) &&
      Spmi != NULL && Spmi->ReadLong != NULL)
  {
    if (Spmi->ReadLong (Spmi, 0U, 0U, 1U, 0x1304U, IdBuf, 2U, &BytesRead) == 0U &&
        BytesRead == 2U && IdBuf[0] == 0x01U && IdBuf[1] == 0x09U)
    {
      PonAddr    = 0x1310U;
      PwrKeyMask = 0x80U;
    } else {
      PonAddr    = 0x0810U;
      PwrKeyMask = 0x01U;
    }
  } else {
    Spmi = NULL;
  }

  /* Drain any stale ConIn keystrokes before entering wait loop */
  if (gST != NULL && gST->ConIn != NULL) {
    while (!EFI_ERROR (gST->ConIn->ReadKeyStroke (gST->ConIn, &Key))) {
    }
  }

  for (;;) {
    UINT8 RtSts = 0U;

    /* 1. Power button hold (~800 ms) -> exit charger mode & boot Windows.
     *    When PMK8550 SPMI PON_HLOS is available, drain ConIn silently so USB-C hub/dock
     *    HID reports or stray volume bounces cannot falsely wake Windows. */
    if (Spmi != NULL) {
      if (Spmi->ReadLong (Spmi, 0U, 0U, 1U, PonAddr, &RtSts, 1U, &BytesRead) == 0U &&
          BytesRead == 1U && (RtSts & PwrKeyMask) != 0U)
      {
        PwrTicks++;
        if (PwrTicks >= 8U) {
          DEBUG ((DEBUG_WARN, "[Np05jUsbCTypeCDxe] Power button held in offline charger -> booting Windows!\n"));
          break;
        }
      } else {
        PwrTicks = 0U;
      }
      if (gST != NULL && gST->ConIn != NULL) {
        while (!EFI_ERROR (gST->ConIn->ReadKeyStroke (gST->ConIn, &Key))) {
        }
      }
    } else if (gST != NULL && gST->ConIn != NULL &&
               !EFI_ERROR (gST->ConIn->ReadKeyStroke (gST->ConIn, &Key)))
    {
      DEBUG ((DEBUG_WARN, "[Np05jUsbCTypeCDxe] Key press in offline charger (SPMI fallback) -> booting Windows!\n"));
      break;
    }

    /* 2. USB-C cable explicitly confirmed unplugged continuously for 1.5 s -> clean PSCI_SYSTEM_OFF.
     *    Never count transient GLink/protocol errors as unplug (prevents reboot loops!). */
    VbusNow = TRUE;
    LiveSt  = Np05jQueryOfflineChargerVbus (&PmicGlink, &VbusNow);
    if (!EFI_ERROR (LiveSt) && !VbusNow) {
      NoVbusTicks++;
      if (NoVbusTicks >= 15U) {
        DEBUG ((DEBUG_WARN, "[Np05jUsbCTypeCDxe] USB-C unplugged in offline charger -> PSCI_SYSTEM_OFF.\n"));
        gRT->ResetSystem (EfiResetShutdown, EFI_SUCCESS, 0, NULL);
        CpuDeadLoop ();
      }
    } else if (!EFI_ERROR (LiveSt) && VbusNow) {
      NoVbusTicks = 0U;
    }

    gBS->Stall (100000U); /* 100 ms cadence */
  }
}

STATIC
BOOLEAN
Np05jGptNameMatches (
  IN CONST CHAR16  EntryName[36],
  IN CONST CHAR16 *Target
  )
{
  UINTN i;

  if (Target == NULL) {
    return FALSE;
  }
  for (i = 0U; i < 36U; i++) {
    if (EntryName[i] != Target[i]) {
      return FALSE;
    }
    if (Target[i] == L'\0') {
      return TRUE;
    }
  }
  return (Target[36] == L'\0');
}

/* Selectively connect ONLY the raw UFS LUN hosting modem_a/modem_b instead of shotgun-connecting
 * 60-80 GPT partitions; preserves full BlockIo ConnectController fallback if scan misses. */
STATIC
VOID
Np05jEnsureModemLunConnected (
  IN CONST CHAR16 *PrimaryPart,
  IN CONST CHAR16 *BackupPart
  )
{
  EFI_STATUS  Status;
  EFI_HANDLE *Handles    = NULL;
  UINTN       NumHandles = 0;
  UINTN       Idx;
  BOOLEAN     Found      = FALSE;

  Status = gBS->LocateHandleBuffer (ByProtocol, &gEfiBlockIoProtocolGuid, NULL, &NumHandles, &Handles);
  if (EFI_ERROR (Status) || Handles == NULL || NumHandles == 0U) {
    return;
  }

  for (Idx = 0U; Idx < NumHandles && !Found; Idx++) {
    EFI_BLOCK_IO_PROTOCOL      *BlkIo   = NULL;
    UINT32                      BlkSz;
    UINT8                      *HdrBuf  = NULL;
    UINT8                      *EntBuf  = NULL;
    EFI_PARTITION_TABLE_HEADER *Hdr;
    UINT32                      EntSize;
    UINT32                      NumEnts;
    UINTN                       EntBytes;
    UINTN                       ReadBytes;
    UINT32                      e;

    if (EFI_ERROR (gBS->HandleProtocol (Handles[Idx], &gEfiBlockIoProtocolGuid, (VOID **)&BlkIo)) ||
        BlkIo == NULL || BlkIo->Media == NULL || BlkIo->ReadBlocks == NULL)
    {
      continue;
    }
    if (BlkIo->Media->LogicalPartition || !BlkIo->Media->MediaPresent) {
      continue;
    }
    BlkSz = BlkIo->Media->BlockSize;
    if (BlkSz < 512U || BlkSz > 16384U || BlkIo->Media->LastBlock < 34ULL) {
      continue;
    }

    HdrBuf = AllocateZeroPool (BlkSz);
    if (HdrBuf == NULL) {
      continue;
    }
    Status = BlkIo->ReadBlocks (BlkIo, BlkIo->Media->MediaId, 1ULL, BlkSz, HdrBuf);
    if (!EFI_ERROR (Status)) {
      Hdr = (EFI_PARTITION_TABLE_HEADER *)HdrBuf;
      if (Hdr->Header.Signature == EFI_PTAB_HEADER_ID &&
          Hdr->SizeOfPartitionEntry >= sizeof (EFI_PARTITION_ENTRY) &&
          Hdr->SizeOfPartitionEntry <= 512U &&
          Hdr->NumberOfPartitionEntries > 0U &&
          Hdr->NumberOfPartitionEntries <= 256U &&
          Hdr->PartitionEntryLBA >= 2ULL &&
          Hdr->PartitionEntryLBA <= BlkIo->Media->LastBlock)
      {
        EntSize   = Hdr->SizeOfPartitionEntry;
        NumEnts   = Hdr->NumberOfPartitionEntries;
        EntBytes  = (UINTN)EntSize * (UINTN)NumEnts;
        ReadBytes = (EntBytes + (UINTN)BlkSz - 1U) & ~((UINTN)BlkSz - 1U);
        if (ReadBytes > 0U && ReadBytes <= 65536U) {
          EntBuf = AllocateZeroPool (ReadBytes);
          if (EntBuf != NULL &&
              !EFI_ERROR (BlkIo->ReadBlocks (BlkIo, BlkIo->Media->MediaId, Hdr->PartitionEntryLBA, ReadBytes, EntBuf)))
          {
            for (e = 0U; e < NumEnts; e++) {
              CONST EFI_PARTITION_ENTRY *Ent = (CONST EFI_PARTITION_ENTRY *)(EntBuf + (UINTN)e * (UINTN)EntSize);
              if (Ent->StartingLBA == 0ULL && Ent->EndingLBA == 0ULL) {
                continue;
              }
              if (Np05jGptNameMatches (Ent->PartitionName, PrimaryPart) ||
                  Np05jGptNameMatches (Ent->PartitionName, BackupPart))
              {
                (VOID)gBS->ConnectController (Handles[Idx], NULL, NULL, TRUE);
                Found = TRUE;
                break;
              }
            }
          }
          if (EntBuf != NULL) {
            FreePool (EntBuf);
          }
        }
      }
    }
    FreePool (HdrBuf);
  }

  /* Fallback: if GPT scan missed modem_a/b, connect all BlockIo handles so ADSP PIL stays rock-solid */
  if (!Found) {
    for (Idx = 0U; Idx < NumHandles; Idx++) {
      gBS->ConnectController (Handles[Idx], NULL, NULL, TRUE);
    }
  }

  FreePool (Handles);
}

STATIC
VOID
Np05jBootFullAdspForPd56W (
  VOID
  )
{
  EFI_STATUS           Status;
  QCOM_PIL_PROTOCOL   *Pil = NULL;
  NP05J_PIL_SUBSYS_CFG Cfg;
  CONST CHAR16        *PrimaryPart = L"modem_a";
  CONST CHAR16        *BackupPart  = L"modem_b";

  if (mCtx.AdspAttempted) {
    return;
  }
  mCtx.AdspAttempted = TRUE;

  Np05jDetectActiveModemSlot (&PrimaryPart, &BackupPart);

  /* 1. Selectively connect the UFS LUN hosting FAT modem_a / modem_b (with full fallback) */
  Np05jEnsureModemLunConnected (PrimaryPart, BackupPart);

  Status = gBS->LocateProtocol (&mQcomPilProtocolGuid, NULL, (VOID **)&Pil);
  if (EFI_ERROR (Status) || Pil == NULL || Pil->ProcessPilImageExt == NULL) {
    DEBUG ((DEBUG_WARN, "[Np05jUsbCTypeCDxe] PILDxe protocol unavailable (%r); skipping FULL_ADSP boot.\n", Status));
    return;
  }

  /* 2. Step 1: Load FULL_ADSP_DTB (\image\adsp_dtb @ 0x9ED80000 len 0x80000, SubsysID=0x24) */
  ZeroMem (&Cfg, sizeof (Cfg));
  Cfg.Version         = 5ULL;
  Cfg.Type            = 2U; /* ELF_SPLIT */
  Np05jCopyWideStr (Cfg.FwName,           ARRAY_SIZE (Cfg.FwName),           L"FULL_ADSP_DTB");
  Np05jCopyWideStr (Cfg.PartiLabel,       ARRAY_SIZE (Cfg.PartiLabel),       PrimaryPart);
  Np05jCopyWideStr (Cfg.BackupPartiLabel, ARRAY_SIZE (Cfg.BackupPartiLabel), BackupPart);
  /* PartiGuid intentionally left ALL-ZERO to avoid EFI_BASIC_DATA_GUID collision with NTFS win! */
  Np05jCopyWideStr (Cfg.ImagePath,        ARRAY_SIZE (Cfg.ImagePath),        L"\\image\\adsp_dtb");
  Cfg.SubsysID        = 0x24U;
  Cfg.ResvRegionStart = 0x9ED80000ULL;
  Cfg.ResvRegionSize  = 0x00080000ULL;
  Cfg.ImageLoadInfo   = 0U;
  Cfg.OverrideElfAddr = 1U;
  Cfg.NonFatal        = 1U;

  Status = Pil->ProcessPilImageExt (&Cfg);
  if (EFI_ERROR (Status)) {
    Np05jCopyWideStr (Cfg.PartiLabel, ARRAY_SIZE (Cfg.PartiLabel), BackupPart);
    Status = Pil->ProcessPilImageExt (&Cfg);
  }
  DEBUG ((DEBUG_INFO, "[Np05jUsbCTypeCDxe] PIL FULL_ADSP_DTB: %r\n", Status));
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_WARN, "[Np05jUsbCTypeCDxe] FULL_ADSP_DTB failed (%r); skipping FULL_ADSP boot (fail-closed).\n", Status));
    return;
  }

  /* 3. Step 2: Load FULL_ADSP (\image\adsp @ 0x9EE00000 len 0x3A80000, SubsysID=0x01, ProxyGuid=PILProxyDxe) */
  ZeroMem (&Cfg, sizeof (Cfg));
  Cfg.Version         = 5ULL;
  Cfg.Type            = 2U; /* ELF_SPLIT */
  Np05jCopyWideStr (Cfg.FwName,           ARRAY_SIZE (Cfg.FwName),           L"FULL_ADSP");
  Np05jCopyWideStr (Cfg.PartiLabel,       ARRAY_SIZE (Cfg.PartiLabel),       PrimaryPart);
  Np05jCopyWideStr (Cfg.BackupPartiLabel, ARRAY_SIZE (Cfg.BackupPartiLabel), BackupPart);
  /* PartiGuid intentionally left ALL-ZERO! */
  Np05jCopyWideStr (Cfg.ImagePath,        ARRAY_SIZE (Cfg.ImagePath),        L"\\image\\adsp");
  Cfg.SubsysID        = 0x01U;
  Cfg.ResvRegionStart = 0x9EE00000ULL;
  Cfg.ResvRegionSize  = 0x03A80000ULL;
  Cfg.ImageLoadInfo   = 1U;
  Cfg.OverrideElfAddr = 1U;
  Cfg.NonFatal        = 1U;
  CopyMem (&Cfg.ProxyGuid, &mQcomPilProxyGuid, sizeof (EFI_GUID));

  Status = Pil->ProcessPilImageExt (&Cfg);
  if (EFI_ERROR (Status)) {
    Np05jCopyWideStr (Cfg.PartiLabel, ARRAY_SIZE (Cfg.PartiLabel), BackupPart);
    Status = Pil->ProcessPilImageExt (&Cfg);
  }
  DEBUG ((DEBUG_INFO, "[Np05jUsbCTypeCDxe] PIL FULL_ADSP: %r\n", Status));

  if (!EFI_ERROR (Status)) {
    mCtx.FullAdspBooted = TRUE;
    mAdspLaunchTicks = GetPerformanceCounter ();
    gBS->Stall (20000U);
    DEBUG ((DEBUG_INFO, "[Np05jUsbCTypeCDxe] ADSP PIL launched (overlapping settle with CDSP load).\n"));
  }
}

/* Hardware-verified SM8750 CDSP PIL prerequisites (proven in Np05jFastbootDxe lab3/lab4):
 *   1. QCOM_SCM_PROTOCOL HYP_ASSIGN(0x82600000+1M) -> HLOS(3) | CDSP(0x1E) RW(6)
 *   2. AOSS QMP aop_apps (0x0C300000) load_state(cdsp,on) via 32-bit MMIO + IPCC(0,0)
 *   3. EFI_NPA_PROTOCOL persistent TURBO(0x180) votes on vdd_{mx,cx,mxc,nsp,nsp2}
 *   4. ProcessPilImageExt(FULL_CDSP_DTB 0x25, ProxyGuid=pil_proxy_vote_37)
 *   5. ProcessPilImageExt(FULL_CDSP 0x12, ProxyGuid=ALL-ZERO so rails/ICB stay live into OS) */
STATIC EFI_GUID mUsbcNpaProtocolGuid = {
  0x79D6C870, 0x725E, 0x489E, { 0xA0, 0xA1, 0x27, 0xE7, 0xA5, 0xD0, 0xCB, 0x35 }
};

typedef EFI_STATUS (EFIAPI *USBC_NPA_CREATE_SYNC_CLIENT_EX) (
  IN  CONST CHAR8 *ResourceName,
  IN  CONST CHAR8 *ClientName,
  IN  UINT32       ClientType,
  IN  UINT32       ClientValue,
  IN  VOID        *ClientRef,
  OUT VOID       **ClientHandle
  );

typedef VOID (EFIAPI *USBC_NPA_ISSUE_REQUIRED_REQUEST) (
  IN VOID   *ClientHandle,
  IN UINT32  State
  );

typedef struct {
  UINT64                           Revision;
  VOID                            *Slot1;
  USBC_NPA_CREATE_SYNC_CLIENT_EX   CreateSyncClientEx;
  VOID                            *Slot3_4[2];
  USBC_NPA_ISSUE_REQUIRED_REQUEST  IssueRequiredRequest;
} USBC_NPA_PROTOCOL;

#define USBC_SM8750_GLOBAL_SYNC_PHYS  0x82600000ULL
#define USBC_SM8750_GLOBAL_SYNC_SIZE  0x00100000ULL
#define USBC_SM8750_IMEM_PIL_BASE     0x1468094CULL
#define USBC_SM8750_QMP_APPS_BASE     0x0C300000ULL
#define USBC_SM8750_IPCC_MPROC_SEND   0x0040600CULL
#define USBC_QMP_MAGIC                0x4D41494CU
#define USBC_QMP_STATE_UP             0x0000FFFFU

STATIC VOID *mUsbcCdspNpaHandles[5] = { NULL, NULL, NULL, NULL, NULL };

STATIC
BOOLEAN
Np05jIsCdspAlreadyInImem (
  VOID
  )
{
  CONST volatile UINT8 *Imem = (CONST volatile UINT8 *)(UINTN)USBC_SM8750_IMEM_PIL_BASE;
  UINTN                 Off;

  for (Off = 0U; Off + 4U <= 0xC8U; Off++) {
    if (Imem[Off] == 'c' && Imem[Off + 1U] == 'd' &&
        Imem[Off + 2U] == 's' && Imem[Off + 3U] == 'p')
    {
      return TRUE;
    }
  }
  return FALSE;
}

STATIC
EFI_STATUS
Np05jCdspHypAssignGlobalSync (
  OUT UINT64  *OutR0 OPTIONAL,
  OUT UINT64  *OutR1 OPTIONAL
  )
{
  CONST UINT32                  SrcVms[1] = { NP05J_SCM_VMID_HLOS };
  CONST NP05J_SCM_DEST_VM_PERM  DstVms[2] = {
    { NP05J_SCM_VMID_HLOS, NP05J_SCM_PERM_RW, 0ULL, 0ULL }, /* HLOS (ascending order) */
    { NP05J_SCM_VMID_CDSP, NP05J_SCM_PERM_RW, 0ULL, 0ULL }  /* CDSP */
  };
  UINT64                        R0 = 0ULL;
  UINT64                        R1 = 0ULL;
  EFI_STATUS                    Status;

  Status = Np05jScmHypAssign (
             USBC_SM8750_GLOBAL_SYNC_PHYS,
             USBC_SM8750_GLOBAL_SYNC_SIZE,
             SrcVms,
             1U,
             DstVms,
             2U,
             &R0,
             &R1
             );
  if (OutR0 != NULL) {
    *OutR0 = R0;
  }
  if (OutR1 != NULL) {
    *OutR1 = R1;
  }

  if (Status == EFI_NOT_FOUND) {
    DEBUG ((DEBUG_WARN, "[Np05jUsbCTypeCDxe] CDSP HYP_ASSIGN: QcomScm unavailable (%r)\n", Status));
    return EFI_NOT_FOUND;
  }

  DEBUG ((DEBUG_WARN, "[Np05jUsbCTypeCDxe] CDSP HYP_ASSIGN(0x82600000+1M): %r R0=0x%llx R1=0x%llx\n",
    Status, (unsigned long long)R0, (unsigned long long)R1));
  return Status;
}

STATIC
EFI_STATUS
Np05jCdspQmpSendLoadStateOn (
  VOID
  )
{
  STATIC CONST CHAR8 Msg[] = "{class: image, res: load_state, name: cdsp, val: on}";
  UINTN              Base  = (UINTN)USBC_SM8750_QMP_APPS_BASE;
  UINT32             Magic, Ver, mSz, mOff, uL, uC, WaitMs, i;
  UINT32             Words[16];

  Magic = MmioRead32 (Base + 0x00U);
  Ver   = MmioRead32 (Base + 0x04U);
  mSz   = MmioRead32 (Base + 0x34U);
  mOff  = MmioRead32 (Base + 0x38U);
  if (Magic != USBC_QMP_MAGIC || Ver != 1U || mSz < 0x44U || mOff < 0x3CU || (mOff + mSz) > 0x400U) {
    return EFI_DEVICE_ERROR;
  }

  /* Open link + channel if not already UP */
  if (MmioRead32 (Base + 0x24U) != USBC_QMP_STATE_UP ||
      MmioRead32 (Base + 0x28U) != USBC_QMP_STATE_UP)
  {
    uL = MmioRead32 (Base + 0x0CU);
    MmioWrite32 (Base + 0x10U, uL);
    MmioWrite32 (Base + 0x24U, USBC_QMP_STATE_UP);
    (VOID)MmioRead32 (Base + 0x24U);
    MemoryFence ();
    MmioWrite32 ((UINTN)USBC_SM8750_IPCC_MPROC_SEND, 0U);
    for (WaitMs = 0U; WaitMs < 5000U; WaitMs++) {
      if (MmioRead32 (Base + 0x28U) == USBC_QMP_STATE_UP) {
        break;
      }
      gBS->Stall (100U);
    }
    if (MmioRead32 (Base + 0x28U) != USBC_QMP_STATE_UP) {
      return EFI_TIMEOUT;
    }
  }

  if (MmioRead32 (Base + 0x2CU) != USBC_QMP_STATE_UP ||
      MmioRead32 (Base + 0x30U) != USBC_QMP_STATE_UP ||
      MmioRead32 (Base + 0x14U) != USBC_QMP_STATE_UP ||
      MmioRead32 (Base + 0x18U) != USBC_QMP_STATE_UP)
  {
    MmioWrite32 (Base + 0x2CU, USBC_QMP_STATE_UP);
    (VOID)MmioRead32 (Base + 0x2CU);
    MemoryFence ();
    MmioWrite32 ((UINTN)USBC_SM8750_IPCC_MPROC_SEND, 0U);
    for (WaitMs = 0U; WaitMs < 5000U; WaitMs++) {
      if (MmioRead32 (Base + 0x14U) == USBC_QMP_STATE_UP) {
        break;
      }
      gBS->Stall (100U);
    }
    uC = MmioRead32 (Base + 0x14U);
    if (uC != USBC_QMP_STATE_UP) {
      return EFI_TIMEOUT;
    }
    MmioWrite32 (Base + 0x18U, uC);
    (VOID)MmioRead32 (Base + 0x18U);
    MemoryFence ();
    MmioWrite32 ((UINTN)USBC_SM8750_IPCC_MPROC_SEND, 0U);
    for (WaitMs = 0U; WaitMs < 5000U; WaitMs++) {
      if (MmioRead32 (Base + 0x30U) == USBC_QMP_STATE_UP) {
        break;
      }
      gBS->Stall (100U);
    }
    if (MmioRead32 (Base + 0x30U) != USBC_QMP_STATE_UP) {
      return EFI_TIMEOUT;
    }
  }

  for (WaitMs = 0U; WaitMs < 2000U; WaitMs++) {
    if (MmioRead32 (Base + mOff) == 0U) {
      break;
    }
    gBS->Stall (100U);
  }
  if (MmioRead32 (Base + mOff) != 0U) {
    return EFI_NOT_READY;
  }

  ZeroMem (Words, sizeof (Words));
  CopyMem (Words, Msg, sizeof (Msg) - 1U);
  for (i = 0U; i < 16U; i++) {
    MmioWrite32 (Base + mOff + 4U + (i * 4U), Words[i]);
  }
  MemoryFence ();
  MmioWrite32 (Base + mOff, 64U);
  (VOID)MmioRead32 (Base + mOff);
  MemoryFence ();
  MmioWrite32 ((UINTN)USBC_SM8750_IPCC_MPROC_SEND, 0U);

  for (WaitMs = 0U; WaitMs < 5000U; WaitMs++) {
    if (MmioRead32 (Base + mOff) == 0U) {
      return EFI_SUCCESS;
    }
    gBS->Stall (100U);
  }
  MmioWrite32 (Base + mOff, 0U);
  return EFI_TIMEOUT;
}

#define NP05J_CDSP_NPA_BOOT_LEVEL      0x180U /* TURBO during PIL bring-up */
#define NP05J_CDSP_NPA_STEADY_DEFAULT  0x100U /* NOM steady-state into OS (Batch C) */

STATIC
UINT32
Np05jCdspSetNpaRails (
  IN UINT32   VoltageLevel,
  IN BOOLEAN  CreateIfMissing
  )
{
  STATIC CONST CHAR8 *CONST Rails[5] = {
    "/vcs/vdd_mx", "/vcs/vdd_cx", "/vcs/vdd_mxc", "/vcs/vdd_nsp", "/vcs/vdd_nsp2"
  };
  USBC_NPA_PROTOCOL *Npa       = NULL;
  UINT32             VotedMask = 0U;
  UINTN              Idx;

  if (EFI_ERROR (gBS->LocateProtocol (&mUsbcNpaProtocolGuid, NULL, (VOID **)&Npa)) ||
      Npa == NULL || Npa->CreateSyncClientEx == NULL || Npa->IssueRequiredRequest == NULL)
  {
    return 0U;
  }

  for (Idx = 0U; Idx < ARRAY_SIZE (Rails); Idx++) {
    if (mUsbcCdspNpaHandles[Idx] == NULL && CreateIfMissing) {
      VOID *H = NULL;
      if (!EFI_ERROR (Npa->CreateSyncClientEx (Rails[Idx], "NP05J_RTB_CDSP", 0x40U, 0U, NULL, &H)) && H != NULL) {
        mUsbcCdspNpaHandles[Idx] = H;
      }
    }
    if (mUsbcCdspNpaHandles[Idx] != NULL) {
      Npa->IssueRequiredRequest (mUsbcCdspNpaHandles[Idx], VoltageLevel);
      VotedMask |= (1U << Idx);
    }
  }
  return VotedMask;
}

/* Volatile UEFI Runtime Telemetry Variable for CDSP Live-Handoff Diagnostics
 * GUID: {4E503035-4A43-4453-5044-494147303100} ("NP05JCDSPDIAG01\0") */
STATIC EFI_GUID mNp05jCdspDiagGuid = {
  0x4E503035, 0x4A43, 0x4453, { 0x50, 0x44, 0x49, 0x41, 0x47, 0x30, 0x31, 0x00 }
};

STATIC
UINT32
Np05jGetCdspSteadyNpaLevel (
  VOID
  )
{
  UINT32     Level = 0U;
  UINTN      Size  = sizeof (Level);
  EFI_STATUS Status;

  if (gRT != NULL && gRT->GetVariable != NULL) {
    Status = gRT->GetVariable (L"Np05jCdspNpaLevel", &mNp05jCdspDiagGuid, NULL, &Size, &Level);
    if (!EFI_ERROR (Status) && Size == sizeof (Level) &&
        (Level == 0x80U || Level == 0xC0U || Level == 0x100U || Level == 0x140U || Level == 0x180U))
    {
      return Level;
    }
  }
  return NP05J_CDSP_NPA_STEADY_DEFAULT;
}

#pragma pack(1)
typedef struct {
  UINT32 Offset;
  UINT32 Size;
  UINT32 Flags;
  UINT16 Host0;
  UINT16 Host1;
  UINT32 Cacheline;
  UINT32 Reserved[7];
} USBC_SMEM_PTABLE_ENTRY;

typedef struct {
  UINT32                 Magic;
  UINT32                 Version;
  UINT32                 NumEntries;
  UINT32                 Reserved[5];
  USBC_SMEM_PTABLE_ENTRY Entry[60];
} USBC_SMEM_PTABLE;

typedef struct {
  UINT32 Magic;
  UINT16 Host0;
  UINT16 Host1;
  UINT32 Size;
  UINT32 OffsetFreeUncached;
  UINT32 OffsetFreeCached;
  UINT32 Reserved[3];
} USBC_SMEM_PARTITION_HDR;

typedef struct {
  UINT16 Canary;
  UINT16 Item;
  UINT32 Size;
  UINT16 PaddingData;
  UINT16 PaddingHdr;
  UINT16 Host0;
  UINT16 Host1;
} USBC_SMEM_PRIVATE_ENTRY;

typedef struct {
  UINT32 Magic;          /* +0x00: 0x50534443 ("CDSP") */
  UINT32 Version;        /* +0x04: 1 */
  UINT32 Flags;          /* +0x08: bit0=ImemPre, bit1=PilProtocol, bit2=480Found, bit3=94Found, bit4=Wdog610, bit5=BootShimHypSkip, bit6=fresh link, bit7=timeout, bit8=preexisting, bit9=NpaSteppedDown */
  UINT32 NpaMask;        /* +0x0C: 0x1F expected */
  UINT32 HypStatus;      /* +0x10: low 32b of EFI_STATUS | bit31 if error */
  UINT32 HypR0;          /* +0x14 */
  UINT32 HypR1;          /* +0x18 */
  UINT32 QmpStatus;      /* +0x1C */
  UINT32 Pil25Status;    /* +0x20 */
  UINT32 Pil12Status;    /* +0x24 */
  UINT32 WaitMs;         /* +0x28: ms waited for SMEM 480 + 94 */
  UINT32 SmemItemCount;  /* +0x2C: total items in partition (0,5) */
  UINT32 Smem478W[4];    /* +0x30: tx_tail, tx_head, rx_tail, rx_head */
  UINT32 Smem480W[2];    /* +0x40: CDSP->APPS GLINK VERSION (0x00010000, 0x00000007) */
  UINT32 Smem94Magic;    /* +0x48: 0x504D5324 ("$SMP") */
  UINT32 Smem94Valid;    /* +0x4C: ValidEntries */
  UINT32 Smem601First4;  /* +0x50: first 4 bytes of crash string (0 if none) */
  UINT32 ImemPost0;      /* +0x54: first 4 bytes at IMEM_PIL_BASE */
} NP05J_CDSP_DIAG;
#pragma pack()

#define USBC_SM8750_SMEM_BASE_PHYS   0x81D00000ULL
#define USBC_SM8750_SMEM_SIZE_BYTES  0x00200000U
#define USBC_SM8750_SMEM_TOC_PHYS    (USBC_SM8750_SMEM_BASE_PHYS + USBC_SM8750_SMEM_SIZE_BYTES - 0x1000U)
#define USBC_SM8750_GICD_ISPENDR19   0x1600024CULL

STATIC
UINT32
Np05jPackStatus (
  IN EFI_STATUS  St
  )
{
  return (UINT32)(St & 0x7FFFFFFFULL) | (EFI_ERROR (St) ? 0x80000000U : 0U);
}

STATIC
VOID
Np05jSnapshotCdspSmem (
  IN OUT NP05J_CDSP_DIAG  *Diag
  )
{
  CONST volatile USBC_SMEM_PTABLE *Toc =
    (CONST volatile USBC_SMEM_PTABLE *)(UINTN)USBC_SM8750_SMEM_TOC_PHYS;
  UINT32 NumEntries, i;

  ZeroMem (Diag->Smem478W, sizeof (Diag->Smem478W));
  Diag->SmemItemCount = 0U;
  Diag->Smem480W[0]   = 0U;
  Diag->Smem480W[1]   = 0U;
  Diag->Smem94Magic   = 0U;
  Diag->Smem94Valid   = 0U;
  Diag->Smem601First4 = 0U;
  Diag->Flags        &= ~(BIT2 | BIT3);

  MemoryFence ();
  if (Toc->Magic != 0x434F5424U || Toc->Version != 1U) {
    return;
  }

  NumEntries = Toc->NumEntries;
  if (NumEntries > ARRAY_SIZE (Toc->Entry)) {
    return;
  }
  for (i = 0U; i < NumEntries; i++) {
    UINT32 Off = Toc->Entry[i].Offset;
    UINT32 Sz  = Toc->Entry[i].Size;
    UINT16 H0  = Toc->Entry[i].Host0;
    UINT16 H1  = Toc->Entry[i].Host1;
    UINT64 PBase;
    CONST volatile USBC_SMEM_PARTITION_HDR *Phdr;
    UINT32 UncachedEnd, Cur;

    if (Off == 0U || (Off & 3U) != 0U || Off >= USBC_SM8750_SMEM_SIZE_BYTES - 0x1000U ||
        Sz < sizeof (USBC_SMEM_PARTITION_HDR) || Sz > USBC_SM8750_SMEM_SIZE_BYTES - 0x1000U - Off) {
      continue;
    }
    if (!((H0 == 0U && H1 == 5U) || (H0 == 5U && H1 == 0U))) {
      continue;
    }
    PBase = USBC_SM8750_SMEM_BASE_PHYS + (UINT64)Off;
    Phdr  = (CONST volatile USBC_SMEM_PARTITION_HDR *)(UINTN)PBase;
    if (Phdr->Magic != 0x54525024U || Phdr->Host0 != H0 || Phdr->Host1 != H1 || Phdr->Size != Sz) {
      continue;
    }
    UncachedEnd = Phdr->OffsetFreeUncached;
    if (UncachedEnd > Sz) {
      return;
    }
    Cur = sizeof (USBC_SMEM_PARTITION_HDR);
    while ((Cur + sizeof (USBC_SMEM_PRIVATE_ENTRY)) <= UncachedEnd) {
      CONST volatile USBC_SMEM_PRIVATE_ENTRY *E =
        (CONST volatile USBC_SMEM_PRIVATE_ENTRY *)(UINTN)(PBase + Cur);
      UINT32 Header = sizeof (*E) + E->PaddingHdr;
      UINT32 Alloc  = E->Size;
      UINT32 Pad    = E->PaddingData;
      UINT32 Item   = E->Item;
      UINT32 Step, RealSz;
      CONST volatile UINT32 *Data32;

      if (E->Canary != 0xA5A5U || ((Header | Alloc) & 3U) != 0U ||
          Header > UncachedEnd - Cur || Alloc > UncachedEnd - Cur - Header || Pad > Alloc) {
        Diag->Flags &= ~(BIT2 | BIT3);
        return;
      }
      Step = Header + Alloc;
      Diag->SmemItemCount++;
      RealSz = Alloc - Pad;
      Data32 = (CONST volatile UINT32 *)(UINTN)(PBase + Cur + Header);
      if (Item == 478U && RealSz >= 16U) {
        Diag->Smem478W[0] = Data32[0];
        Diag->Smem478W[1] = Data32[1];
        Diag->Smem478W[2] = Data32[2];
        Diag->Smem478W[3] = Data32[3];
      } else if (Item == 480U && RealSz >= 8U) {
        Diag->Flags      |= BIT2;
        Diag->Smem480W[0] = Data32[0];
        Diag->Smem480W[1] = Data32[1];
      } else if (Item == 94U && RealSz >= 16U) {
        UINT32 Counts = Data32[3];
        UINT32 Total  = Counts & 0xFFFFU;
        Diag->Smem94Magic = Data32[0];
        Diag->Smem94Valid = Counts >> 16;
        // SMP2P v1 has a 20-byte header and 20 bytes per entry.
        if ((Data32[1] & 0xFFU) == 1U && Data32[2] == 5U && RealSz >= 20U &&
            Total > 0U && Total <= (RealSz - 20U) / 20U && Diag->Smem94Valid <= Total) {
          Diag->Flags |= BIT3;
        }
      } else if (Item == 601U && RealSz >= 4U) {
        Diag->Smem601First4 = Data32[0];
      }
      Cur += Step;
    }
    if (Cur != UncachedEnd || Phdr->OffsetFreeUncached != UncachedEnd) {
      Diag->Flags &= ~(BIT2 | BIT3);
    }
    break;
  }
}

STATIC
BOOLEAN
CdspLinkValid (CONST NP05J_CDSP_DIAG *Diag)
{
  return (Diag->Flags & (BIT2 | BIT3)) == (BIT2 | BIT3) &&
         (Diag->Flags & BIT4) == 0U &&
         Diag->Smem480W[0] == 0x00010000U &&
         Diag->Smem480W[1] != 0U &&
         Diag->Smem94Magic == 0x504D5324U &&
         Diag->Smem601First4 == 0U;
}

STATIC
VOID
Np05jPublishCdspDiag (
  IN CONST NP05J_CDSP_DIAG  *Diag
  )
{
  if (gRT != NULL && gRT->SetVariable != NULL) {
    (VOID)gRT->SetVariable (
                 L"Np05jCdspDiag",
                 &mNp05jCdspDiagGuid,
                 EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS,
                 sizeof (*Diag),
                 (VOID *)Diag
                 );
  }
}

STATIC
VOID
Np05jBootFullCdspForNpu (
  VOID
  )
{
  EFI_STATUS           Status;
  QCOM_PIL_PROTOCOL   *Pil = NULL;
  NP05J_PIL_SUBSYS_CFG Cfg;
  NP05J_CDSP_DIAG      Diag;
  UINT64               HypR0 = 0ULL;
  UINT64               HypR1 = 0ULL;
  UINT32               WaitMs;
  BOOLEAN              Preexisting;
  UINT32               SteadyLevel;
  CONST CHAR16        *PrimaryPart = L"modem_a";
  CONST CHAR16        *BackupPart  = L"modem_b";

  if (mCtx.CdspAttempted) {
    return;
  }
  mCtx.CdspAttempted = TRUE;

  ZeroMem (&Diag, sizeof (Diag));
  Diag.Magic       = 0x50534443U; /* "CDSP" */
  Diag.Version     = 1U;
  Diag.HypStatus   = 0xFFFFFFFFU;
  Diag.QmpStatus   = 0xFFFFFFFFU;
  Diag.Pil25Status = 0xFFFFFFFFU;
  Diag.Pil12Status = 0xFFFFFFFFU;

  SteadyLevel = Np05jGetCdspSteadyNpaLevel ();
  Np05jDetectActiveModemSlot (&PrimaryPart, &BackupPart);

  if (Np05jIsCdspAlreadyInImem ()) {
    Diag.Flags |= BIT0 | BIT8;
    Diag.ImemPost0 = *(CONST volatile UINT32 *)(UINTN)USBC_SM8750_IMEM_PIL_BASE;
    if (((MmioRead32 ((UINTN)USBC_SM8750_GICD_ISPENDR19) >> 2) & 1U) != 0U) {
      Diag.Flags |= BIT4;
    }
    Np05jSnapshotCdspSmem (&Diag);
    if ((Diag.Flags & BIT4) == 0U && CdspLinkValid (&Diag)) {
      Status = Np05jCdspQmpSendLoadStateOn ();
      Diag.QmpStatus = Np05jPackStatus (Status);
      Diag.NpaMask   = Np05jCdspSetNpaRails (SteadyLevel, TRUE);
      if (((MmioRead32 ((UINTN)USBC_SM8750_GICD_ISPENDR19) >> 2) & 1U) != 0U) {
        Diag.Flags |= BIT4;
      } else if (!EFI_ERROR (Status) && Diag.NpaMask == 0x1FU && CdspLinkValid (&Diag)) {
        mCtx.CdspLinkObserved = TRUE;
        Diag.Flags |= BIT6;
        if (SteadyLevel != NP05J_CDSP_NPA_BOOT_LEVEL) {
          Diag.Flags |= BIT9;
        }
      }
    }
    Np05jPublishCdspDiag (&Diag);
    DEBUG ((DEBUG_WARN,
      "[Np05jUsbCTypeCDxe] CDSP IMEM already present (warm reboot): valid=%u qmp=0x%x npa=0x%x(lvl=0x%x) flags=0x%x\n",
      (UINT32)mCtx.CdspLinkObserved, Diag.QmpStatus, Diag.NpaMask, SteadyLevel, Diag.Flags));
    return;
  }

  Status = gBS->LocateProtocol (&mQcomPilProtocolGuid, NULL, (VOID **)&Pil);
  if (EFI_ERROR (Status) || Pil == NULL || Pil->ProcessPilImageExt == NULL) {
    Diag.Pil25Status = Np05jPackStatus (EFI_ERROR (Status) ? Status : EFI_NOT_FOUND);
    Np05jPublishCdspDiag (&Diag);
    DEBUG ((DEBUG_WARN, "[Np05jUsbCTypeCDxe] PILDxe protocol unavailable (%r); skipping FULL_CDSP boot.\n", Status));
    return;
  }
  Diag.Flags |= BIT1;

  /* Step 0: Share global_sync_region@0x82600000 (1 MiB) with CDSP (VMID 0x1E) — skip if BootShim already shared it.
   * Query GunyahRmDxe first because GunyahRmDxe caches valid HYPM telemetry and wipes 0x819F5F80 early
   * to prevent warm-reboot contamination; otherwise validate XOR32 checksum directly and wipe raw mailbox. */
  {
    NP05J_GUNYAH_RM_PROTOCOL *GunyahRm = NULL;
    NP05J_HYP_TELEMETRY       HypTelCopy;
    BOOLEAN                   HaveHypTel = FALSE;
    CONST CHAR8              *HypSource  = "FdtMailbox";

    ZeroMem (&HypTelCopy, sizeof (HypTelCopy));
    if (!EFI_ERROR (gBS->LocateProtocol (&gNp05jGunyahRmProtocolGuid, NULL, (VOID **)&GunyahRm)) &&
        GunyahRm != NULL &&
        GunyahRm->GetHypTelemetry != NULL &&
        !EFI_ERROR (GunyahRm->GetHypTelemetry (GunyahRm, &HypTelCopy)))
    {
      HaveHypTel = Np05jValidateHypTelemetry (&HypTelCopy);
      HypSource  = "GunyahRmDxe";
    } else {
      CONST volatile NP05J_HYP_TELEMETRY *HypTel =
        (CONST volatile NP05J_HYP_TELEMETRY *)(UINTN)NP05J_HYP_TELEMETRY_ADDR;
      InvalidateDataCacheRange (
        (VOID *)(UINTN)NP05J_HYP_TELEMETRY_ADDR,
        sizeof (NP05J_HYP_TELEMETRY)
        );
      CopyMem (&HypTelCopy, (CONST VOID *)HypTel, sizeof (NP05J_HYP_TELEMETRY));
      HaveHypTel = Np05jValidateHypTelemetry (&HypTelCopy);
      Np05jWipeHypTelemetry ((VOID *)(UINTN)NP05J_HYP_TELEMETRY_ADDR);
    }

    if (HaveHypTel &&
        HypTelCopy.CurrentEl == 1U &&
        HypTelCopy.TotalEntries >= 1U &&
        HypTelCopy.OkCount >= 1U &&
        HypTelCopy.FirstErrIdx != 0U)
    {
      Status = EFI_SUCCESS;
      HypR0  = 0ULL;
      HypR1  = 0ULL;
      Diag.Flags     |= BIT5;
      Diag.HypStatus  = 0U;
      Diag.HypR0      = 0U;
      Diag.HypR1      = 0U;
      DEBUG ((
        DEBUG_WARN,
        "[Np05jUsbCTypeCDxe] BootShim HYPM already shared Global_SYNC (EL=%u ok=%u/%u src=%a); skipping duplicate HYP_ASSIGN.\n",
        HypTelCopy.CurrentEl,
        HypTelCopy.OkCount,
        HypTelCopy.TotalEntries,
        HypSource
        ));
    } else {
      DEBUG ((
        DEBUG_WARN,
        "[Np05jUsbCTypeCDxe] BootShim HYPM not active (magic=0x%08x el=%u ok=%u/%u errIdx=%d errX0=0x%lx crc=0x%08x src=%a); calling HYP_ASSIGN.\n",
        HypTelCopy.Magic,
        HypTelCopy.CurrentEl,
        HypTelCopy.OkCount,
        HypTelCopy.TotalEntries,
        (INT32)HypTelCopy.FirstErrIdx,
        HypTelCopy.FirstErrX0,
        HypTelCopy.Checksum,
        HypSource
        ));
      Status = Np05jCdspHypAssignGlobalSync (&HypR0, &HypR1);
      Diag.HypStatus = Np05jPackStatus (Status);
      Diag.HypR0     = (UINT32)HypR0;
      Diag.HypR1     = (UINT32)HypR1;
      if (EFI_ERROR (Status)) {
        Np05jPublishCdspDiag (&Diag);
        DEBUG ((DEBUG_WARN, "[Np05jUsbCTypeCDxe] Aborting FULL_CDSP boot: HYP_ASSIGN failed (%r).\n", Status));
        return;
      }
    }
  }

  /* Step 0.5: Notify AOP via AOSS QMP aop_apps (0x0C300000) that CDSP load_state is ON */
  Status = Np05jCdspQmpSendLoadStateOn ();
  Diag.QmpStatus = Np05jPackStatus (Status);
  DEBUG ((DEBUG_WARN, "[Np05jUsbCTypeCDxe] CDSP QMP load_state(cdsp,on): %r\n", Status));

  /* Step 0.75: Hold TURBO (0x180) votes during PIL boot, then step down once CDSP is live */
  if (Status != EFI_SUCCESS) {
    Np05jPublishCdspDiag (&Diag);
    return;
  }
  Diag.NpaMask = Np05jCdspSetNpaRails (NP05J_CDSP_NPA_BOOT_LEVEL, TRUE);

  if (Diag.NpaMask != 0x1FU) {
    DEBUG ((DEBUG_WARN, "[Np05jUsbCTypeCDxe] CDSP incomplete NPA votes (0x%x); releasing partial votes to 0.\n", Diag.NpaMask));
    if (Diag.NpaMask != 0U) {
      (VOID)Np05jCdspSetNpaRails (0U, FALSE);
      Diag.Flags |= BIT9;
    }
    Np05jPublishCdspDiag (&Diag);
    return;
  }

  // A previous boot can leave a syntactically valid link in shared RAM.
  Np05jSnapshotCdspSmem (&Diag);
  Preexisting = CdspLinkValid (&Diag);
  if (Preexisting) {
    Diag.Flags |= BIT8;
  }

  /* Step 1: Load FULL_CDSP_DTB (\image\cdsp_dtb @ 0x9EB00000 len 0x80000, SubsysID=0x25,
   *         ProxyGuid={973F30F9-...} pil_proxy_vote_37 owns PIL_CDSP rail+ICB votes!) */
  ZeroMem (&Cfg, sizeof (Cfg));
  Cfg.Version         = 5ULL;
  Cfg.Type            = 2U; /* ELF_SPLIT */
  Np05jCopyWideStr (Cfg.FwName,           ARRAY_SIZE (Cfg.FwName),           L"FULL_CDSP_DTB");
  Np05jCopyWideStr (Cfg.PartiLabel,       ARRAY_SIZE (Cfg.PartiLabel),       PrimaryPart);
  Np05jCopyWideStr (Cfg.BackupPartiLabel, ARRAY_SIZE (Cfg.BackupPartiLabel), BackupPart);
  Np05jCopyWideStr (Cfg.ImagePath,        ARRAY_SIZE (Cfg.ImagePath),        L"\\image\\cdsp_dtb");
  Cfg.SubsysID        = 0x25U;
  Cfg.ResvRegionStart = 0x9EB00000ULL;
  Cfg.ResvRegionSize  = 0x00080000ULL;
  Cfg.ImageLoadInfo   = 0U;
  Cfg.OverrideElfAddr = 1U;
  Cfg.NonFatal        = 1U;
  CopyMem (&Cfg.ProxyGuid, &mQcomPilCdspDtbProxyGuid, sizeof (EFI_GUID));

  Status = Pil->ProcessPilImageExt (&Cfg);
  if (EFI_ERROR (Status)) {
    Np05jCopyWideStr (Cfg.PartiLabel, ARRAY_SIZE (Cfg.PartiLabel), BackupPart);
    Status = Pil->ProcessPilImageExt (&Cfg);
  }
  Diag.Pil25Status = Np05jPackStatus (Status);
  DEBUG ((DEBUG_WARN, "[Np05jUsbCTypeCDxe] PIL FULL_CDSP_DTB (0x25): %r\n", Status));

  /* CRITICAL SAFETY GUARD: NEVER invoke 0x12 if 0x25 failed (prevents PILProxyDxe ASSERT -> RAMDUMP)! */
  if (EFI_ERROR (Status)) {
    Diag.NpaMask = Np05jCdspSetNpaRails (0U, FALSE);
    Diag.Flags  |= BIT9;
    Np05jPublishCdspDiag (&Diag);
    DEBUG ((DEBUG_WARN, "[Np05jUsbCTypeCDxe] Skipping FULL_CDSP (0x12) because DTB (0x25) failed (%r); NPA rails released to 0.\n", Status));
    return;
  }

  /* Step 2: Load FULL_CDSP (\image\cdsp @ 0x9D200000 len 0x1900000, SubsysID=0x12).
   *         Leave ProxyGuid ALL-ZERO (Prx12=0) to skip pil_proxy_vote_18's 3000ms unvote timer
   *         so pil_proxy_vote_37's PIL_CDSP ICB + rail votes survive cleanly into Windows! */
  ZeroMem (&Cfg, sizeof (Cfg));
  Cfg.Version         = 5ULL;
  Cfg.Type            = 2U; /* ELF_SPLIT */
  Np05jCopyWideStr (Cfg.FwName,           ARRAY_SIZE (Cfg.FwName),           L"FULL_CDSP");
  Np05jCopyWideStr (Cfg.PartiLabel,       ARRAY_SIZE (Cfg.PartiLabel),       PrimaryPart);
  Np05jCopyWideStr (Cfg.BackupPartiLabel, ARRAY_SIZE (Cfg.BackupPartiLabel), BackupPart);
  Np05jCopyWideStr (Cfg.ImagePath,        ARRAY_SIZE (Cfg.ImagePath),        L"\\image\\cdsp");
  Cfg.SubsysID        = 0x12U;
  Cfg.ResvRegionStart = 0x9D200000ULL;
  Cfg.ResvRegionSize  = 0x01900000ULL;
  Cfg.ImageLoadInfo   = 1U;
  Cfg.OverrideElfAddr = 1U;
  Cfg.NonFatal        = 1U;

  Status = Pil->ProcessPilImageExt (&Cfg);
  if (EFI_ERROR (Status)) {
    Np05jCopyWideStr (Cfg.PartiLabel, ARRAY_SIZE (Cfg.PartiLabel), BackupPart);
    Status = Pil->ProcessPilImageExt (&Cfg);
  }
  Diag.Pil12Status = Np05jPackStatus (Status);
  DEBUG ((DEBUG_WARN, "[Np05jUsbCTypeCDxe] PIL FULL_CDSP (0x12, Prx12=0): %r\n", Status));

  /* Wait up to 1500 ms until CDSP finishes boot & publishes SMEM 480 (GLINK RX FIFO VERSION) + 94 (SMP2P)
   * BEFORE ExitBootServices (RpmhDxe TCS clear) runs! */
  if (!EFI_ERROR (Status)) {
    for (WaitMs = 0U; WaitMs <= 1500U; WaitMs += 5U) {
      if (((MmioRead32 ((UINTN)USBC_SM8750_GICD_ISPENDR19) >> 2) & 1U) != 0U) {
        Diag.Flags |= BIT4;
        break;
      }
      Np05jSnapshotCdspSmem (&Diag);
      Diag.WaitMs = WaitMs;
      if (!CdspLinkValid (&Diag)) {
        Preexisting = FALSE;
      } else if (!Preexisting) {
        Diag.Flags |= BIT6;
        mCtx.CdspLinkObserved = TRUE;
        break;
      }
      if (WaitMs < 1500U) {
        gBS->Stall (5000U);
      }
    }
    if (!mCtx.CdspLinkObserved && (Diag.Flags & BIT4) == 0U) {
      Diag.Flags |= BIT7;
    }
    DEBUG ((DEBUG_WARN, "[Np05jUsbCTypeCDxe] CDSP %a after %ums (480=%08x, 94=%08x valid=%u pre=%u)\n",
      mCtx.CdspLinkObserved ? "LINK_OBSERVED" : "TIMEOUT", Diag.WaitMs,
      Diag.Smem480W[0], Diag.Smem94Magic, Diag.Smem94Valid, (UINT32)Preexisting));
  } else {
    Np05jSnapshotCdspSmem (&Diag);
  }

  Diag.ImemPost0 = *(CONST volatile UINT32 *)(UINTN)USBC_SM8750_IMEM_PIL_BASE;
  if (((MmioRead32 ((UINTN)USBC_SM8750_GICD_ISPENDR19) >> 2) & 1U) != 0U) {
    Diag.Flags |= BIT4;
    mCtx.CdspLinkObserved = FALSE;
  }

  /* Release all 5 APSS DRV2 NPA votes to 0 on CDSP failure/WDOG so rails can collapse cleanly;
   * on healthy CDSP boot, lower from TURBO (0x180) to SteadyLevel (NOM 0x100 default). */
  if (!mCtx.CdspLinkObserved || (Diag.Flags & BIT4) != 0U) {
    Diag.NpaMask = Np05jCdspSetNpaRails (0U, FALSE);
    Diag.Flags  |= BIT9;
    DEBUG ((DEBUG_WARN, "[Np05jUsbCTypeCDxe] CDSP failed/WDOG; released NPA rails 0x%x -> 0x0 (mask=0x%x)\n",
      NP05J_CDSP_NPA_BOOT_LEVEL, Diag.NpaMask));
  } else if (SteadyLevel != NP05J_CDSP_NPA_BOOT_LEVEL) {
    Diag.NpaMask = Np05jCdspSetNpaRails (SteadyLevel, FALSE);
    Diag.Flags  |= BIT9;
    DEBUG ((DEBUG_INFO, "[Np05jUsbCTypeCDxe] CDSP NPA rails stepped 0x%x -> 0x%x (mask=0x%x)\n",
      NP05J_CDSP_NPA_BOOT_LEVEL, SteadyLevel, Diag.NpaMask));
  }

  Np05jPublishCdspDiag (&Diag);
}

/* Binary-verified NP05J UsbConfigDxe QCOM_USB_CONFIG_PROTOCOL (GUID @ 0x130E8, vtable @ 0x14118) */
STATIC EFI_GUID mQcomUsbConfigProtocolGuid = {
  0xE722B03F, 0xB250, 0x42CE, { 0x8E, 0xBD, 0x5B, 0xD5, 0x18, 0x12, 0xD0, 0x37 }
};

typedef struct _QCOM_USB_CONFIG_PROTO QCOM_USB_CONFIG_PROTO;

typedef EFI_STATUS (EFIAPI *QCOM_USB_CONFIG_USB) (
  IN QCOM_USB_CONFIG_PROTO *This,
  IN UINT32                 ModeType,
  IN UINT32                 CoreNum
  );

typedef EFI_STATUS (EFIAPI *QCOM_USB_START_STOP_CONTROLLER) (
  IN QCOM_USB_CONFIG_PROTO *This,
  IN UINT32                 CoreNum,
  IN UINT32                 ModeType
  );

struct _QCOM_USB_CONFIG_PROTO {
  UINT64                          Revision;        /* +0x00 (0x20001) */
  VOID                           *GetCoreBaseAddr; /* +0x08 slot[1] */
  QCOM_USB_CONFIG_USB             ConfigUsb;       /* +0x10 slot[2] (0x153c -> UsbConfigUsb(This, Mode, Core)) */
  VOID                           *Slot3_9[7];      /* +0x18..+0x48 slot[3..9] */
  QCOM_USB_START_STOP_CONTROLLER  StartController; /* +0x50 slot[10] (0x1604 -> UsbStartController(This, Core, Mode)) */
  QCOM_USB_START_STOP_CONTROLLER  StopController;  /* +0x58 slot[11] (0x164c -> UsbStopController(This, Core, Mode)) */
};

#define QCOM_USB_CORE_0           0U
#define QCOM_USB_MODE_HOST_XHCI   1U  /* EFIUsbConfig.h USB_HOST_MODE_XHCI */
#define QCOM_USB_MODE_DEVICE_SS   4U  /* EFIUsbConfig.h USB_DEVICE_MODE_SS */

STATIC
VOID
Np05jStartUsb0HostControllerViaUsbConfig (
  VOID
  )
{
  EFI_STATUS             Status;
  QCOM_USB_CONFIG_PROTO *UsbCfg = NULL;

  Status = gBS->LocateProtocol (&mQcomUsbConfigProtocolGuid, NULL, (VOID **)&UsbCfg);
  if (EFI_ERROR (Status) || UsbCfg == NULL || UsbCfg->ConfigUsb == NULL) {
    DEBUG ((DEBUG_WARN, "[Np05jUsbCTypeCDxe] QCOM_USB_CONFIG_PROTOCOL unavailable (%r)\n", Status));
    return;
  }

  /* Tear down any Fastboot/UFP SuperSpeed Device-mode controller state first, then
   * invoke UsbConfigDxe->ConfigUsb(USB_HOST_MODE_XHCI, Core0) bypassing EnableStaticCfg. */
  if (UsbCfg->StopController != NULL) {
    Status = UsbCfg->StopController (UsbCfg, QCOM_USB_CORE_0, QCOM_USB_MODE_DEVICE_SS);
    DEBUG ((DEBUG_INFO, "[Np05jUsbCTypeCDxe] UsbConfigDxe->StopController(Core0, DEVICE_SS): %r\n", Status));
  }
  Status = UsbCfg->ConfigUsb (UsbCfg, QCOM_USB_MODE_HOST_XHCI, QCOM_USB_CORE_0);
  DEBUG ((DEBUG_INFO, "[Np05jUsbCTypeCDxe] UsbConfigDxe->ConfigUsb(HOST_XHCI, Core0): %r\n", Status));
}

#define NP05J_UCSI_OPM_MAILBOX_BASE  0x819FC000ULL
#define NP05J_UCSI_OPM_MAILBOX_SIZE  0x30U

STATIC CONST EFI_GUID mUsbDeviceToolGuids[] = {
  /* MassStorage.efi (SiliciumPkg/Applications/MassStorage) */
  { 0xFB14ECD8, 0x9432, 0x48B8, { 0xA6, 0x92, 0xAE, 0x4B, 0xC1, 0x9D, 0x56, 0x8B } },
  /* Np05jFastbootApp.efi */
  { 0x4E503035, 0x4A46, 0x4241, { 0x50, 0x50, 0x46, 0x41, 0x53, 0x54, 0x42, 0x54 } },
  /* UFPLoader.efi (FFU Mode) */
  { 0xCC680C97, 0x94CE, 0x4C09, { 0xA3, 0x77, 0x4B, 0xED, 0x5E, 0x6E, 0x9C, 0xB9 } },
  /* EDK2 Shell.efi */
  { 0x7C04A583, 0x9E3E, 0x4F1C, { 0xAD, 0x65, 0xE0, 0x52, 0x68, 0xD0, 0xB4, 0xD1 } },
  /* PcBdsPkg Shell */
  { 0xC57AD6B7, 0x0515, 0x40A8, { 0x9D, 0x21, 0x55, 0x16, 0x52, 0x85, 0x4E, 0x37 } },
};

STATIC
BOOLEAN
Np05jIsCurrentBootOptionUsbDeviceTool (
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
      for (Idx = 0U; Idx < ARRAY_SIZE (mUsbDeviceToolGuids); Idx++) {
        if (CompareMem (&Buf[Off + 4U], &mUsbDeviceToolGuids[Idx], sizeof (EFI_GUID)) == 0) {
          return TRUE;
        }
      }
    }
    Off += (UINTN)NodeLen;
  }

  return FALSE;
}

STATIC
VOID
EFIAPI
OnReadyToBootUsbC (
  IN EFI_EVENT  Event,
  IN VOID      *Context
  )
{
  UINTN ClkId;

  (VOID)Event;
  (VOID)Context;

  /* Layer-4 Watchdog Guard: disarm EFI watchdog unconditionally before OS/tool handoff */
  (VOID)gBS->SetWatchdogTimer (0, 0x0000ULL, 0, NULL);

  if (Np05jIsCurrentBootOptionUsbDeviceTool ()) {
    DEBUG ((DEBUG_WARN, "[Np05jUsbCTypeCDxe] ReadyToBoot skipped for UEFI USB-Device/Tool app.\n"));
    return;
  }

  if (mReadyToBootHandled || mCtx.Preparing || mCtx.ExitedBootServices) {
    return;
  }
  mCtx.Preparing = TRUE;
  mReadyToBootHandled = TRUE;

  /* 0. Zero the 48-byte ACPI UCSI OPM RAM mailbox and write back cachelines before OS boot */
  ZeroMem ((VOID *)(UINTN)NP05J_UCSI_OPM_MAILBOX_BASE, NP05J_UCSI_OPM_MAILBOX_SIZE);
  WriteBackDataCacheRange ((VOID *)(UINTN)NP05J_UCSI_OPM_MAILBOX_BASE, NP05J_UCSI_OPM_MAILBOX_SIZE);

  /* 1. Cancel & close periodic 250ms UEFI Type-C poll timer BEFORE handing PMIC EE2 to ADSP ChargerPD */
  if (mCtx.PollTimerEvent != NULL) {
    gBS->SetTimer (mCtx.PollTimerEvent, TimerCancel, 0ULL);
    gBS->CloseEvent (mCtx.PollTimerEvent);
    mCtx.PollTimerEvent = NULL;
  }
  /* 2. Run Qualcomm UsbConfigLib Host-mode PHY/Repeater/DWC3 init (critical when booting via fastboot!) */
  Np05jStartUsb0HostControllerViaUsbConfig ();
  mCtx.QmpConfigured = FALSE;
  /* 2b. Ensure QMP Combo PHY COM AUX clock + QUPv3_1 SE5 (I2C5 NB7VPQ904M) & SE3 (I2CS WCD939x)
   *     clocks stay ON (19.2 MHz SE clock) for runtime Windows qci2c8480.sys & ACPI PMGL.UPAN! */
  if (mCtx.ClockProto != NULL) {
    STATIC CONST CHAR8 * CONST KeepOnClks[] = {
      "gcc_usb3_prim_phy_com_aux_clk",
      "gcc_qupv3_wrap_1_m_ahb_clk",
      "gcc_qupv3_wrap_1_s_ahb_clk",
      "gcc_qupv3_wrap1_core_clk",
      "gcc_qupv3_wrap1_core_2x_clk",
      "gcc_qupv3_wrap1_s5_clk",
      "gcc_qupv3_wrap1_s3_clk"
    };
    UINTN Idx;
    for (Idx = 0U; Idx < (sizeof (KeepOnClks) / sizeof (KeepOnClks[0])); Idx++) {
      ClkId = 0U;
      if (!EFI_ERROR (mCtx.ClockProto->GetClockID (mCtx.ClockProto, KeepOnClks[Idx], &ClkId))) {
        if (Idx >= 5U && mCtx.ClockProto->SetClockFreqHz != NULL) {
          UINT32 ActualHz = 0U;
          mCtx.ClockProto->SetClockFreqHz (mCtx.ClockProto, ClkId, 19200000U, EFI_CLOCK_FREQUENCY_HZ_AT_LEAST, &ActualHz);
        }
        mCtx.ClockProto->EnableClock (mCtx.ClockProto, ClkId);
      }
    }
  }
  /* 3. Complete DWC3 xHCI Host handoff + NP05J SUSPHY=0 / DSBLCLKGTNG=1 quirks + NB7VPQ904M pre-arm */
  Np05jPollAndUpdateTypeC (TRUE);
  /* 4. Boot FULL_ADSP_DTB + FULL_ADSP (ADSP boots in parallel while CDSP loads; >=260 ms floor below) */
  Np05jBootFullAdspForPd56W ();
  /* 4b. If ABL passed androidboot.mode=charger (USB-C wake after Shutdown), stay in 0-nit OLED
   *     offline charger mode until Power button is held 0.8s (boot Windows) or cable unplugged (PSCI_SYSTEM_OFF). */
  Np05jRunOfflineChargerModeIfRequested ();
  /* 5. Boot FULL_CDSP_DTB (0x25) + FULL_CDSP (0x12, Prx12=0) using hardware-proven lab4 sequence
   *    (HYP_ASSIGN 0x82600000+1M + AOSS QMP load_state=on + NPA TURBO 0x180 + IMEM idempotency guard) */
  Np05jBootFullCdspForNpu ();
  if (mCtx.FullAdspBooted && mAdspLaunchTicks != 0ULL) {
    UINT64 NowTicks  = GetPerformanceCounter ();
    UINT64 ElapsedNs = (NowTicks >= mAdspLaunchTicks)
      ? GetTimeInNanoSecond (NowTicks - mAdspLaunchTicks)
      : 0ULL;
    if (ElapsedNs < 260000000ULL) {
      gBS->Stall ((UINTN)((260000000ULL - ElapsedNs) / 1000ULL));
    }
  }
  mCtx.HandoffComplete = TRUE;
  mCtx.Preparing = FALSE;
}

STATIC
VOID
Np05jBootSoccpForTier1C (
  VOID
  )
{
  EFI_STATUS           Status;
  QCOM_PIL_PROTOCOL   *Pil = NULL;
  NP05J_PIL_SUBSYS_CFG Cfg;
  CONST CHAR16        *PrimaryPart = L"modem_a";
  CONST CHAR16        *BackupPart  = L"modem_b";

  if (mCtx.SoccpAttempted) {
    return;
  }
  mCtx.SoccpAttempted = TRUE;
  mCtx.SoccpBooted    = FALSE;

  Status = gBS->LocateProtocol (&mQcomPilProtocolGuid, NULL, (VOID **)&Pil);
  if (EFI_ERROR (Status) || Pil == NULL || Pil->ProcessPilImageExt == NULL) {
    DEBUG ((DEBUG_WARN, "[Np05jUsbCTypeCDxe] SOCCP PIL skipped: PILDxe unavailable (%r)\n", Status));
    return;
  }

  Np05jDetectActiveModemSlot (&PrimaryPart, &BackupPart);

  /* Exact NP05J xbl_cfg_1.dts FULL_SOCCP_CFG: SubsysID=0x33, ELF_SINGLE, 0x9EC00000 len 0x180000 */
  ZeroMem (&Cfg, sizeof (Cfg));
  Cfg.Version         = 5ULL;
  Cfg.Type            = 3U; /* ELF_SINGLE */
  Np05jCopyWideStr (Cfg.FwName,           ARRAY_SIZE (Cfg.FwName),           L"FULL_SOCCP");
  Np05jCopyWideStr (Cfg.PartiLabel,       ARRAY_SIZE (Cfg.PartiLabel),       PrimaryPart);
  Np05jCopyWideStr (Cfg.BackupPartiLabel, ARRAY_SIZE (Cfg.BackupPartiLabel), BackupPart);
  Np05jCopyWideStr (Cfg.ImagePath,        ARRAY_SIZE (Cfg.ImagePath),        L"\\image\\soccp.mbn");
  Cfg.SubsysID        = 0x33U;
  Cfg.ResvRegionStart = 0x9EC00000ULL;
  Cfg.ResvRegionSize  = 0x00180000ULL;
  Cfg.ImageLoadInfo   = 0U;
  Cfg.OverrideElfAddr = 0U;
  Cfg.NonFatal        = 1U;

  Status = Pil->ProcessPilImageExt (&Cfg);
  if (EFI_ERROR (Status)) {
    Np05jCopyWideStr (Cfg.PartiLabel, ARRAY_SIZE (Cfg.PartiLabel), BackupPart);
    Status = Pil->ProcessPilImageExt (&Cfg);
  }
  mCtx.SoccpBooted = !EFI_ERROR (Status);
  DEBUG ((DEBUG_WARN, "[Np05jUsbCTypeCDxe] Tier 1C FULL_SOCCP (0x33 @ 0x9EC00000): %r\n", Status));
}

STATIC
EFI_STATUS
EFIAPI
PrepareOsHandoff (OUT BOOLEAN *ExposeCdsp)
{
  if (ExposeCdsp == NULL) {
    return EFI_INVALID_PARAMETER;
  }
  *ExposeCdsp = FALSE;
  if (mCtx.ExitedBootServices || mCtx.Preparing || Np05jIsCurrentBootOptionUsbDeviceTool ()) {
    return EFI_NOT_READY;
  }
  if (!mCtx.HandoffComplete) {
    OnReadyToBootUsbC (NULL, NULL);
  }
  *ExposeCdsp = mCtx.HandoffComplete && mCtx.FullAdspBooted && mCtx.CdspLinkObserved;
  return mCtx.HandoffComplete ? EFI_SUCCESS : EFI_NOT_READY;
}

STATIC
EFI_STATUS
EFIAPI
PrepareOsHandoffEx (
  IN  UINT32   TierMask,
  OUT BOOLEAN *ExposeCdsp,
  OUT BOOLEAN *ExposeSoccp
  )
{
  EFI_STATUS Status;

  if (ExposeCdsp == NULL || ExposeSoccp == NULL) {
    return EFI_INVALID_PARAMETER;
  }
  *ExposeCdsp  = FALSE;
  *ExposeSoccp = FALSE;

  Status = PrepareOsHandoff (ExposeCdsp);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  /* Opt-in Tier 1C SOCCP PIL boot: ONLY invoked when Np05jTierMask BIT1 is explicitly set */
  if ((TierMask & NP05J_TIER_MASK_SOCCP) != 0U) {
    Np05jBootSoccpForTier1C ();
    *ExposeSoccp = mCtx.SoccpBooted;
  }
  return EFI_SUCCESS;
}

STATIC
VOID
EFIAPI
OnBeforeExitBootServicesUsbC (
  IN EFI_EVENT  Event,
  IN VOID      *Context
  )
{
  (VOID)Event;
  (VOID)Context;
  /* Layer-4 Watchdog Guard: guarantee EFI watchdog is disarmed before ExitBootServices (UEFI Spec 7.4) */
  (VOID)gBS->SetWatchdogTimer (0, 0x0000ULL, 0, NULL);
  if (mCtx.PollTimerEvent != NULL) {
    (VOID)gBS->SetTimer (mCtx.PollTimerEvent, TimerCancel, 0);
    (VOID)gBS->CloseEvent (mCtx.PollTimerEvent);
    mCtx.PollTimerEvent = NULL;
  }
}

STATIC
VOID
EFIAPI
OnExitBootServicesUsbC (
  IN EFI_EVENT  Event,
  IN VOID      *Context
  )
{
  (VOID)Event;
  (VOID)Context;
  mCtx.ExitedBootServices = TRUE;
}

/* ============================================================================
 * DXE Entry Point
 * ============================================================================ */
EFI_STATUS
EFIAPI
Np05jUsbCTypeCEntry (
  IN EFI_HANDLE         ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  EFI_STATUS  Status;
  EFI_HANDLE  ProtocolHandle;

  ZeroMem (&mCtx, sizeof (mCtx));
  mCtx.State.RequestedRole = NP05J_USB_ROLE_AUTO;

  Status = gBS->CreateEventEx (EVT_NOTIFY_SIGNAL, TPL_CALLBACK, OnBeforeExitBootServicesUsbC,
                   NULL, &gEfiEventBeforeExitBootServicesGuid, &mCtx.BeforeExitBootServicesEvent);
  if (EFI_ERROR (Status)) {
    return Status;
  }
  Status = gBS->CreateEventEx (EVT_NOTIFY_SIGNAL, TPL_NOTIFY, OnExitBootServicesUsbC,
                   NULL, &gEfiEventExitBootServicesGuid, &mCtx.ExitBootServicesEvent);
  if (EFI_ERROR (Status)) {
    goto Fail;
  }
  Status = gBS->CreateEventEx (EVT_NOTIFY_SIGNAL, TPL_CALLBACK, OnReadyToBootUsbC,
                   NULL, &gEfiEventReadyToBootGuid, &mCtx.ReadyToBootEvent);
  if (EFI_ERROR (Status)) {
    goto Fail;
  }
  Status = gBS->CreateEvent (EVT_TIMER | EVT_NOTIFY_SIGNAL, TPL_CALLBACK, OnPollTimerTick,
                   NULL, &mCtx.PollTimerEvent);
  if (EFI_ERROR (Status)) {
    goto Fail;
  }

  /* Vote 6 USB PHY / eUSB2 Repeater rails via RPMh (kept alive past ExitBootServices) */
  Np05jVoteUsbPhyRailsViaRpmh ();

  /* Locate NP05J Authentic Qualcomm UEFI Protocols (graceful degradation if any absent) */
  gBS->LocateProtocol (&gQcomUsbPwrCtrlProtocolGuid,   NULL, (VOID **)&mCtx.UsbPwrCtrl);
  gBS->LocateProtocol (&gQcomI2cProtocolGuid,          NULL, (VOID **)&mCtx.I2cProto);
  gBS->LocateProtocol (&gEfiClockProtocolGuid,         NULL, (VOID **)&mCtx.ClockProto);
  gBS->LocateProtocol (&gChargerExProtocolGuid,        NULL, (VOID **)&mCtx.ChargerEx);
  gBS->LocateProtocol (&gQcomDisplayUtilsProtocolGuid, NULL, (VOID **)&mCtx.DispUtils);

  /* Open I2C handle to WCD939x USB-SS (QUP1 SE3 = 14); skip QUP1 SE5 (NB7VPQ904M = 16) at boot
   * because QUP1 SE5 is absent from stock UEFI xbl_cfg_1.dts -> I2CDxe prints q_status 0xB error. */
  mCtx.I2cHandleNb7 = NULL;
  if (mCtx.I2cProto != NULL && mCtx.I2cProto->Open != NULL) {
    if (mCtx.I2cProto->Open (NP05J_I2C_INST_WCD939X, &mCtx.I2cHandleWcd) != 0U) {
      mCtx.I2cHandleWcd = NULL;
    }
  }

  /* Populate & Install gNp05jUsbCTypeCProtocolGuid */
  mCtx.Protocol.Revision            = NP05J_USBC_TYPEC_PROTOCOL_REVISION;
  mCtx.Protocol.GetPortState        = Np05jGetPortState;
  mCtx.Protocol.SetDataRole         = Np05jSetDataRole;
  mCtx.Protocol.ConfigurePdCharging = Np05jConfigurePdCharging;
  mCtx.Protocol.ConfigureDpAltMode  = Np05jConfigureDpAltMode;
  mCtx.Protocol.DpAuxTransfer       = Np05jDpAuxTransfer;
  mCtx.Protocol.ConfigureSbuAuxMode = Np05jConfigureSbuAuxMode;

  mCtx.Protocol.PrepareOsHandoff   = PrepareOsHandoff;
  mCtx.Protocol.PrepareOsHandoffEx = PrepareOsHandoffEx;

  ProtocolHandle = NULL;
  Status = gBS->InstallMultipleProtocolInterfaces (
                  &ProtocolHandle,
                  &gNp05jUsbCTypeCProtocolGuid,
                  &mCtx.Protocol,
                  NULL
                  );
  if (EFI_ERROR (Status)) {
    goto Fail;
  }

  /* Initial Type-C / PD / DP / AUX detection pass */
  Np05jPollAndUpdateTypeC (FALSE);

  /* Arm 250 ms periodic Type-C poll timer ONLY after all protocols & initial poll are ready */
  Status = gBS->SetTimer (mCtx.PollTimerEvent, TimerPeriodic, NP05J_USBC_POLL_PERIOD_100NS);
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_WARN, "[Np05jUsbCTypeCDxe] Failed to arm periodic poll timer (%r); continuing without timer.\n", Status));
    gBS->CloseEvent (mCtx.PollTimerEvent);
    mCtx.PollTimerEvent = NULL;
  }

  /* Disarm EFI watchdog at DXE init in case BDS/direct boot leaves default timer armed */
  (VOID)gBS->SetWatchdogTimer (0, 0x0000ULL, 0, NULL);

  DEBUG ((
    DEBUG_INFO,
    "[Np05jUsbCTypeCDxe] Initialized: Role=%u PD=%u Vbus=%u Batt=%umV DP=%u HPD=%u NB7=%a WCD=%a\n",
    mCtx.State.ActiveRole,
    mCtx.State.PdContractActive,
    mCtx.State.VbusPresent,
    mCtx.State.BatteryVoltageMv,
    mCtx.State.DpMode,
    mCtx.State.DpHpdDetected,
    (mCtx.I2cHandleNb7 != NULL) ? "OK" : "N/A",
    (mCtx.I2cHandleWcd != NULL) ? "OK" : "N/A"
    ));

  return EFI_SUCCESS;

Fail:
  if (mCtx.PollTimerEvent != NULL) {
    gBS->CloseEvent (mCtx.PollTimerEvent);
  }
  if (mCtx.ReadyToBootEvent != NULL) {
    gBS->CloseEvent (mCtx.ReadyToBootEvent);
  }
  if (mCtx.ExitBootServicesEvent != NULL) {
    gBS->CloseEvent (mCtx.ExitBootServicesEvent);
  }
  if (mCtx.BeforeExitBootServicesEvent != NULL) {
    gBS->CloseEvent (mCtx.BeforeExitBootServicesEvent);
  }
  if (mCtx.I2cProto != NULL && mCtx.I2cProto->Close != NULL) {
    if (mCtx.I2cHandleNb7 != NULL) {
      mCtx.I2cProto->Close (mCtx.I2cHandleNb7);
    }
    if (mCtx.I2cHandleWcd != NULL) {
      mCtx.I2cProto->Close (mCtx.I2cHandleWcd);
    }
  }
  return Status;
}
