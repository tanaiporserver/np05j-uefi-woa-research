/** @file
  Np05jUsbCTypeC.h — Public protocol & verified NP05J SM8750 Qualcomm UEFI ABI
  definitions for Np05jUsbCTypeCDxe:
    - USB-C Auto Role Switch (Host <-> Device + Simultaneous PD Dock)
    - USB-C PD Charging & VBUS/VCONN Power Control
    - USB-C DisplayPort 1.4 Alt-Mode Output (MDSS DP 0x0AF54000 + QMP Combo PHY 0x088E8000)
    - USB-C DP Native/I2C-over-AUX Channel (0x0AF54200)
    - USB-C SBU / Analog Audio Headset AUX Switch (WCD939x @ I2C 0x0E + NB7VPQ904M @ I2C 0x1C)

  All Qualcomm UEFI vtable layouts & struct offsets are binary-verified directly
  against NP05J's authentic UsbPwrCtrlDxe.efi, I2CDxe.efi, and dtbo_35_id0x0.dts.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#ifndef __NP05J_USBC_TYPEC_PROTOCOL_H__
#define __NP05J_USBC_TYPEC_PROTOCOL_H__

#include <Uefi.h>

#define NP05J_USBC_TYPEC_PROTOCOL_REVISION  0x00010002ULL

/* UEFI NVRAM L"Np05jTierMask" (gNp05jNvStoreGuid, UINT32, default 0 = fail-closed) */
#define NP05J_TIER_MASK_GPI                 BIT0  /* Tier 1B: QUPv3 GPI DMA (GPI1/GPI2/I2C5/I2CS) */
#define NP05J_TIER_MASK_SOCCP               BIT1  /* Tier 1C: SOCCP PIL + ACPI SCCP (QCOM1036) */
#define NP05J_TIER_MASK_CDI_DIAG            BIT2  /* Tier 1C: XPU-safe SECA/CDI0/SSGS/Diag */
#define NP05J_TIER_MASK_EVA                 BIT3  /* Tier 2B: EVA0 (QCOM0FD7) */
#define NP05J_TIER_MASK_SPSS                BIT4  /* Tier 2B: SPSS (QCOM0F8D) + SPU0 (QCOM0F87) — disabled on NP05J (no SPSS fw) */
#define NP05J_TIER_MASK_DP_ALTMODE          BIT5  /* Tier 2C: USB-C DisplayPort 1.4 Alt-Mode HPD Notify (DPOK) */
#define NP05J_TIER_MASK_GUNYAH_BUS          BIT6  /* Stage 2 Gunyah-WSL: GHY0 (NUBI0510, GRMH + GSIV 992..1007) */
#define NP05J_TIER_MASK_RNG_EL1             BIT7  /* Tier 2D: Hardware TRNG MMIO RNG0 (QCOM0F85 @ 0x010C3000 -> qcRng8480.sys) */

#define NP05J_USBC_TYPEC_PROTOCOL_GUID \
  { 0x4E503035, 0x4A55, 0x5342, { 0x43, 0x54, 0x59, 0x50, 0x45, 0x43, 0x87, 0x50 } }

extern EFI_GUID gNp05jUsbCTypeCProtocolGuid;
extern EFI_GUID gQcomUsbPwrCtrlProtocolGuid;
extern EFI_GUID gQcomI2cProtocolGuid;
extern EFI_GUID gQcomPmicGlinkProtocolGuid;

/* ============================================================================
 * Binary-Verified Qualcomm EFI_USBPWRCTRL_PROTOCOL (UsbPwrCtrlDxe.efi Rev 1.3)
 * NOTE: Verified via disassembly of NP05J UsbPwrCtrlDxe.efi (0x1594..0x16AC):
 *       NONE of the 11 vtable slots take a `This` pointer as x0!
 * ============================================================================ */
typedef struct {
  UINT8 NoOfPorts;
} QCOM_USBPWRCTRL_HW_INFO;

typedef enum {
  QCOM_TYPEC_DATA_ROLE_NONE = 0,
  QCOM_TYPEC_DATA_ROLE_UFP  = 1,   // Device (Sink/Peripheral)
  QCOM_TYPEC_DATA_ROLE_DFP  = 2,   // Host (Source/Controller)
} QCOM_TYPEC_DATA_ROLE;

typedef enum {
  QCOM_TYPEC_SINK_CURR_NONE    = 0,
  QCOM_TYPEC_SINK_CURR_DEFAULT = 1, // 500/900 mA
  QCOM_TYPEC_SINK_CURR_1P5A    = 2, // 1500 mA
  QCOM_TYPEC_SINK_CURR_3P0A    = 3, // 3000 mA
} QCOM_TYPEC_DETECTED_SINK;

typedef enum {
  QCOM_TYPEC_SRC_NONE     = 0,
  QCOM_TYPEC_SRC_OPEN     = 1,
  QCOM_TYPEC_SRC_RA_RA    = 2, // Analog Audio Headset Accessory (USB-C AUX Output!)
  QCOM_TYPEC_SRC_RD_OPEN  = 3, // Standard USB Host Peripheral attached
  QCOM_TYPEC_SRC_RD_RA    = 4, // Active/E-Marked Cable / DP Adapter / Dock (needs VCONN)
  QCOM_TYPEC_SRC_RD_RD    = 5, // Debug Accessory
} QCOM_TYPEC_DETECTED_SRC;

typedef enum {
  QCOM_TYPEC_CC_OPEN = 0,
  QCOM_TYPEC_CC1     = 1, // Normal Orientation
  QCOM_TYPEC_CC2     = 2, // Flipped Orientation
} QCOM_TYPEC_CC_OUT;

/* Exact 24-byte layout verified from UsbPwrCtrlDxe.efi @ 0x55B0..0x5704 */
typedef struct {
  BOOLEAN bConnect;           // +0x00
  UINT8   Reserved0[3];       // +0x01
  UINT32  DataRole;           // +0x04 (QCOM_TYPEC_DATA_ROLE)
  UINT32  PowerRole;          // +0x08
  UINT32  DetectedSinkType;   // +0x0C (QCOM_TYPEC_DETECTED_SINK)
  UINT32  DetectedSourceType; // +0x10 (QCOM_TYPEC_DETECTED_SRC)
  UINT32  CCOutStatus;        // +0x14 (QCOM_TYPEC_CC_OUT)
} QCOM_USBPWRCTRL_TYPEC_STATUS;

typedef EFI_STATUS (EFIAPI *QCOM_UPC_GET_HW_INFO)(OUT QCOM_USBPWRCTRL_HW_INFO *pHwInfo);
typedef EFI_STATUS (EFIAPI *QCOM_UPC_GET_VBUS_DETECT)(IN UINT8 PortIndex, OUT BOOLEAN *pbVbusDetect);
typedef EFI_STATUS (EFIAPI *QCOM_UPC_GET_VBUS_SRC_OK)(IN UINT8 PortIndex, OUT BOOLEAN *pbVbusSrcOk);
typedef EFI_STATUS (EFIAPI *QCOM_UPC_GET_HSUSB_CHG_TYPE)(IN UINT8 PortIndex, OUT UINT32 *pChgPortType);
typedef EFI_STATUS (EFIAPI *QCOM_UPC_GET_USB_ID)(IN UINT8 PortIndex, OUT BOOLEAN *pbUsbId);
typedef EFI_STATUS (EFIAPI *QCOM_UPC_GET_TYPEC_STATUS)(IN UINT8 PortIndex, OUT QCOM_USBPWRCTRL_TYPEC_STATUS *pStatus);
typedef EFI_STATUS (EFIAPI *QCOM_UPC_GET_PD_STATUS)(IN UINT8 PortIndex, OUT BOOLEAN *pbPdActive);
typedef EFI_STATUS (EFIAPI *QCOM_UPC_SET_SINK_POWER)(IN UINT8 PortIndex, IN UINT32 MaxCurrentMa);
typedef EFI_STATUS (EFIAPI *QCOM_UPC_SET_SRC_POWER)(IN UINT8 PortIndex, IN UINT32 MaxCurrentMa);
typedef EFI_STATUS (EFIAPI *QCOM_UPC_SET_VBUS_EN)(IN UINT8 PortIndex, IN BOOLEAN bVbusEn);
typedef EFI_STATUS (EFIAPI *QCOM_UPC_SET_VCONN_EN)(IN UINT8 PortIndex, IN BOOLEAN bVconnEn);

typedef struct {
  UINT64                       Revision;
  QCOM_UPC_GET_HW_INFO         GetHwInfo;
  QCOM_UPC_GET_VBUS_DETECT     GetVbusDetectStatus;
  QCOM_UPC_GET_VBUS_SRC_OK     GetVbusSourceOKStatus;
  QCOM_UPC_GET_HSUSB_CHG_TYPE  GetHSUsbChgPortType;
  QCOM_UPC_GET_USB_ID          GetUsbIDStatus;
  QCOM_UPC_GET_TYPEC_STATUS    GetTypeCPortStatus;
  QCOM_UPC_GET_PD_STATUS       GetPDStatus;
  QCOM_UPC_SET_SINK_POWER      SetSinkPower;
  QCOM_UPC_SET_SRC_POWER       SetSourcePower;
  QCOM_UPC_SET_VBUS_EN         SetVbusEn;
  QCOM_UPC_SET_VCONN_EN        SetVconnEn;
} QCOM_USBPWRCTRL_PROTOCOL;

/* ============================================================================
 * Binary-Verified Qualcomm EFI_QCOM_I2C_PROTOCOL (I2CDxe.efi Rev 0x10000)
 * NOTE: Verified via disassembly of NP05J I2CDxe.efi (0x2708..0x2C48):
 *       5 slots WITHOUT `This` pointer: open, read, write, transfer, close.
 * ============================================================================ */
typedef struct {
  UINT32 BusFrequencyKhz;
  UINT32 SlaveAddress;
  UINT32 Mode;              // 0 = I2C, 1 = SMBUS, 2 = I3C_SDR
  UINT32 SlaveMaxClockStretchUs;
  UINT32 CoreConfiguration1;
  UINT32 CoreConfiguration2;
} QCOM_I2C_SLAVE_CONFIG;

typedef struct {
  UINT8  *Buffer;
  UINT32  Length;
  UINT32  Flags;
} QCOM_I2C_DESCRIPTOR;

#define QCOM_I2C_FLAG_START  0x00000001U
#define QCOM_I2C_FLAG_STOP   0x00000002U
#define QCOM_I2C_FLAG_WRITE  0x00000004U
#define QCOM_I2C_FLAG_READ   0x00000008U

typedef UINT32 (EFIAPI *QCOM_I2C_OPEN)(IN UINT32 Instance, OUT VOID **I2cHandle);
typedef UINT32 (EFIAPI *QCOM_I2C_READ)(
  IN  VOID                  *I2cHandle,
  IN  QCOM_I2C_SLAVE_CONFIG *Config,
  IN  UINT16                 Offset,
  IN  UINT16                 OffsetLen,
  OUT UINT8                 *Buffer,
  IN  UINT16                 BufferLen,
  OUT UINT32                *ReadBytes,
  IN  UINT32                 TimeoutMs
  );
typedef UINT32 (EFIAPI *QCOM_I2C_WRITE)(
  IN  VOID                  *I2cHandle,
  IN  QCOM_I2C_SLAVE_CONFIG *Config,
  IN  UINT16                 Offset,
  IN  UINT16                 OffsetLen,
  IN  UINT8                 *Buffer,
  IN  UINT16                 BufferLen,
  OUT UINT32                *WrittenBytes,
  IN  UINT32                 TimeoutMs
  );
typedef UINT32 (EFIAPI *QCOM_I2C_TRANSFER)(
  IN  VOID                  *I2cHandle,
  IN  QCOM_I2C_SLAVE_CONFIG *Config,
  IN  QCOM_I2C_DESCRIPTOR   *Desc,
  IN  UINT16                 NumDescriptors,
  IN  VOID                  *CallbackFunc,
  IN  VOID                  *CallbackCtxt,
  IN  UINT32                 DelayUs,
  OUT UINT32                *Transferred
  );
typedef UINT32 (EFIAPI *QCOM_I2C_CLOSE)(IN VOID *I2cHandle);

typedef struct {
  UINT64            Revision;
  QCOM_I2C_OPEN     Open;
  QCOM_I2C_READ     Read;
  QCOM_I2C_WRITE    Write;
  QCOM_I2C_TRANSFER Transfer;
  QCOM_I2C_CLOSE    Close;
} QCOM_I2C_PROTOCOL;

/* ============================================================================
 * NP05J Unified USB-C Auto Role Switch + PD Charge + DP Alt-Mode + AUX Protocol
 * ============================================================================ */
typedef enum {
  NP05J_USB_ROLE_AUTO         = 0,
  NP05J_USB_ROLE_DISCONNECTED = 1,
  NP05J_USB_ROLE_HOST         = 2, // DFP Host (VBUS Source or PD Dock Sink)
  NP05J_USB_ROLE_DEVICE       = 3, // UFP Peripheral + PD Charging Sink
  NP05J_USB_ROLE_AUDIO_AUX    = 4, // Analog USB-C Audio Headset AUX Output (RA_RA)
} NP05J_USB_ROLE;

typedef enum {
  NP05J_DP_MODE_OFF        = 0,
  NP05J_DP_MODE_2LANE_USB3 = 1, // Pin Assignment D: 2-lane DP + SuperSpeed USB3
  NP05J_DP_MODE_4LANE_ONLY = 2, // Pin Assignment C/E: 4-lane DP 1.4 (up to 4K@60 / 675 MHz)
} NP05J_DP_ALTMODE;

typedef enum {
  NP05J_SBU_AUX_OPEN        = 0, // SBU1/2 isolated
  NP05J_SBU_AUX_DP_NORMAL   = 1, // SBU1->DP_AUX_P, SBU2->DP_AUX_N
  NP05J_SBU_AUX_DP_FLIPPED  = 2, // SBU1->DP_AUX_N, SBU2->DP_AUX_P
  NP05J_SBU_AUX_AUDIO_HEADSET = 3, // Analog USB-C Audio Headset AUX (WCD939x USB-SS)
} NP05J_SBU_AUX_MODE;

typedef struct {
  BOOLEAN            Connected;
  BOOLEAN            Flipped;               // FALSE = CC1 (Normal), TRUE = CC2 (Flipped)
  NP05J_USB_ROLE     ActiveRole;
  NP05J_USB_ROLE     RequestedRole;         // AUTO unless explicitly forced
  BOOLEAN            VbusPresent;
  BOOLEAN            VbusSourcing;
  BOOLEAN            VconnEnabled;
  BOOLEAN            PdContractActive;
  BOOLEAN            SimultaneousPdDock;    // TRUE = PD Sink Charging + xHCI Host simultaneously
  UINT32             SinkMaxCurrentMa;      // Programmed PD/Type-C Sink current limit (mA)
  UINT32             BatteryVoltageMv;      // Last sampled battery voltage (mV)
  NP05J_DP_ALTMODE   DpMode;
  NP05J_SBU_AUX_MODE SbuAuxMode;
  BOOLEAN            DpHpdDetected;
  UINT8              DpcdRev;               // DPCD 0x00000 (e.g. 0x12=DP1.2, 0x14=DP1.4)
  UINT8              DpMaxLinkRate;         // DPCD 0x00001 (0x06=RBR, 0x0A=HBR, 0x14=HBR2, 0x1E=HBR3)
  UINT8              DpMaxLaneCount;        // DPCD 0x00002 & 0x1F
  BOOLEAN            EdidValid;
  UINT32             EdidPreferredWidth;
  UINT32             EdidPreferredHeight;
  UINT8              EdidBlock0[128];
} NP05J_USBC_PORT_STATE;

typedef struct _NP05J_USBC_TYPEC_PROTOCOL NP05J_USBC_TYPEC_PROTOCOL;

typedef EFI_STATUS (EFIAPI *NP05J_USBC_GET_STATE)(
  IN  NP05J_USBC_TYPEC_PROTOCOL *This,
  OUT NP05J_USBC_PORT_STATE     *State
  );

typedef EFI_STATUS (EFIAPI *NP05J_USBC_SET_ROLE)(
  IN NP05J_USBC_TYPEC_PROTOCOL *This,
  IN NP05J_USB_ROLE             Role
  );

typedef EFI_STATUS (EFIAPI *NP05J_USBC_CONFIG_PD)(
  IN NP05J_USBC_TYPEC_PROTOCOL *This,
  IN UINT32                     SinkMaxCurrentMa,
  IN BOOLEAN                    EnableSourceVbus,
  IN BOOLEAN                    EnableVconn
  );

typedef EFI_STATUS (EFIAPI *NP05J_USBC_CONFIG_DP)(
  IN NP05J_USBC_TYPEC_PROTOCOL *This,
  IN NP05J_DP_ALTMODE           DpMode,
  IN BOOLEAN                    Flipped
  );

typedef EFI_STATUS (EFIAPI *NP05J_USBC_DP_AUX_TRANSFER)(
  IN     NP05J_USBC_TYPEC_PROTOCOL *This,
  IN     UINT8                      Command,   // 0x9=Native Read, 0x8=Native Write, 0x1=I2C Read, 0x0=I2C Write, 0x5=I2C MOT Read
  IN     UINT32                     Address,   // 20-bit DPCD or 7-bit I2C address
  IN OUT UINT8                     *Buffer,
  IN     UINT8                      Length,    // 1..16 bytes
  OUT    UINT8                     *ReplyCode  OPTIONAL
  );

typedef EFI_STATUS (EFIAPI *NP05J_USBC_CONFIG_SBU_AUX)(
  IN NP05J_USBC_TYPEC_PROTOCOL *This,
  IN NP05J_SBU_AUX_MODE         SbuMode
  );

struct _NP05J_USBC_TYPEC_PROTOCOL {
  UINT64                      Revision;
  NP05J_USBC_GET_STATE        GetPortState;
  NP05J_USBC_SET_ROLE         SetDataRole;
  NP05J_USBC_CONFIG_PD        ConfigurePdCharging;
  NP05J_USBC_CONFIG_DP        ConfigureDpAltMode;
  NP05J_USBC_DP_AUX_TRANSFER  DpAuxTransfer;
  NP05J_USBC_CONFIG_SBU_AUX   ConfigureSbuAuxMode;
  // ReadyToBoot only. Idempotent even when ACPI's callback runs first.
  EFI_STATUS (EFIAPI *PrepareOsHandoff)(OUT BOOLEAN *ExposeCdsp);
  // Rev 0x10002: Extended handoff supporting opt-in Np05jTierMask (e.g. SOCCP PIL on BIT1).
  EFI_STATUS (EFIAPI *PrepareOsHandoffEx)(
    IN  UINT32   TierMask,
    OUT BOOLEAN *ExposeCdsp,
    OUT BOOLEAN *ExposeSoccp
    );
};

#endif /* __NP05J_USBC_TYPEC_PROTOCOL_H__ */
