/** @file
  Np05jFastbootDxe.c — Complete USB 2.0 High-Speed (480 Mbps) Android Fastboot Protocol DXE
  for nubia REDMAGIC Astra (NP05J, Qualcomm SM8750 "Sun"/"Pakala", Mu-Silicium UEFI).

  Verified Hardware & Protocol Contracts:
    - Binary-verified NP05J UsbDeviceDxe.efi (BOOT.MXF.2.5):
        * gEfiUsbDeviceProtocolGuid = {D9D9CE48-44B8-4F49-8E3E-2A3B927DC6C1}
        * Revision 0x0000000100000001, ALL 9 methods take NO `This` pointer
        * Start() requires non-NULL DeviceQualifierDescriptor; BOS=NULL selects pure USB 2.0 High-Speed (480 Mbps)
        * Send() & TransferOutcome.EndpointIndex encode bit 7 = direction (0x01=OUT/RX, 0x81=IN/TX)
    - Coordinates with Np05jUsbCTypeCDxe (gNp05jUsbCTypeCProtocolGuid):
        * Locks role to NP05J_USB_ROLE_DEVICE (keeps PD Sink charging active, prevents Host switch)
        * Restores NP05J_USB_ROLE_AUTO cleanly on exit
    - Direct 4Kn (4096 B/sector) & 512B UFS GPT Scanner across all raw BlockIo LUNs
    - Native Android Sparse v1.0 (0xED26FF3A) Decompressor (RAW, FILL, DONT_CARE, CRC32)
    - 512 MiB dynamic RAM download buffer (AllocatePages) for rapid multi-GB sparse win.img / esp.img flashing

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>
#include <Guid/Acpi.h>
#include <IndustryStandard/Acpi.h>
#include <IndustryStandard/Usb.h>
#include <Library/ArmLib.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/CacheMaintenanceLib.h>
#include <Library/DebugLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/Np05jSmcLib.h>
#include <Library/PrintLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include <Protocol/BlockIo.h>
#include <Protocol/Cpu.h>
#include <Protocol/EFIClock.h>
#include <Protocol/Fastboot.h>
#include <Protocol/GraphicsOutput.h>
#include <Protocol/Np05jGunyahRm.h>
#include <Protocol/Np05jUsbCTypeC.h>
#include <Protocol/UsbIo.h>
#include <Np05jSmmuProbe.h>

/* ============================================================================
 * Binary-Verified Qualcomm EFI_USB_DEVICE_PROTOCOL (NP05J UsbDeviceDxe.efi)
 * Self-contained to avoid QcomPkg/EFIUsbEx.h vs Mu_Basecore/Usb.h redefinitions.
 * ============================================================================ */
extern EFI_GUID gEfiUsbDeviceProtocolGuid;

typedef enum {
  UsbDeviceEventNoEvent = 0,
  UsbDeviceEventDeviceStateChange,
  UsbDeviceEventTransferNotification,
  UsbDeviceEventOemEvent
} USB_DEVICE_EVENT;

typedef enum {
  UsbDeviceTransferStatusActive = 0,
  UsbDeviceTransferStatusCompleteOK,
  UsbDeviceTransferStatusCancelled,
  UsbDeviceTransferStatusCompleteError
} USB_DEVICE_TRANSFER_STATUS;

typedef enum {
  UsbDeviceStateConnected = 0,
  UsbDeviceStateDisconnected
} USB_DEVICE_STATE;

typedef struct {
  USB_DEVICE_TRANSFER_STATUS Status;
  UINT8                      EndpointIndex;
  UINTN                      BytesCompleted;
  VOID                      *DataBuffer;
} USB_DEVICE_TRANSFER_OUTCOME;

typedef struct {
  EFI_GUID DataGuid;
  UINTN    VersionNumber;
  UINTN    Size;
  VOID    *Context;
} USB_DEVICE_OEM_DATA;

typedef union {
  USB_DEVICE_STATE            DeviceState;
  USB_DEVICE_TRANSFER_OUTCOME TransferOutcome;
  USB_DEVICE_OEM_DATA         OemData;
} USB_DEVICE_EVENT_DATA;

#pragma pack(1)
typedef struct {
  UINT8  Length;
  UINT8  DescriptorType;
  UINT16 BcdUSB;
  UINT8  DeviceClass;
  UINT8  DeviceSubClass;
  UINT8  DeviceProtocol;
  UINT8  MaxPacketSize0;
  UINT8  NumConfigurations;
  UINT8  Reserved;
} FB_USB_DEVICE_QUALIFIER_DESC;
#pragma pack()

typedef EFI_STATUS (*QCOM_USB_DEV_START)(
  IN EFI_USB_DEVICE_DESCRIPTOR     *DeviceDescriptor,
  IN VOID                         **Descriptors,
  IN FB_USB_DEVICE_QUALIFIER_DESC  *DeviceQualifierDescriptor,
  IN VOID                          *BinaryDeviceObjectStore,
  IN UINT8                          StringDescriptorCount,
  IN EFI_USB_STRING_DESCRIPTOR    **StringDescriptors
  );
typedef EFI_STATUS (*QCOM_USB_DEV_SEND)(IN UINT8 EndpointIndex, IN UINTN Size, IN VOID *Buffer);
typedef EFI_STATUS (EFIAPI *QCOM_USB_DEV_HANDLE_EVENT)(
  OUT USB_DEVICE_EVENT      *Event,
  OUT UINTN                 *DataSize,
  OUT USB_DEVICE_EVENT_DATA *EventData
  );
typedef EFI_STATUS (EFIAPI *QCOM_USB_DEV_ALLOC_BUF)(IN UINTN Size, OUT VOID **Buffer);
typedef EFI_STATUS (EFIAPI *QCOM_USB_DEV_FREE_BUF)(IN VOID *Buffer);
typedef EFI_STATUS (*QCOM_USB_DEV_STOP)(VOID);
typedef EFI_STATUS (*QCOM_USB_DEV_ABORT_XFER)(IN UINT8 EndpointIndex);
typedef EFI_STATUS (EFIAPI *QCOM_USB_DEV_SET_STALL)(IN UINT8 EndpointIndex, IN BOOLEAN State);
typedef EFI_STATUS (*QCOM_USB_DEV_START_EX)(IN VOID *UsbDevDescSet);

typedef struct {
  UINTN                      Revision;
  QCOM_USB_DEV_START         Start;
  QCOM_USB_DEV_SEND          Send;
  QCOM_USB_DEV_HANDLE_EVENT  HandleEvent;
  QCOM_USB_DEV_ALLOC_BUF     AllocateTransferBuffer;
  QCOM_USB_DEV_FREE_BUF      FreeTransferBuffer;
  QCOM_USB_DEV_STOP          Stop;
  QCOM_USB_DEV_ABORT_XFER    AbortXfer;
  QCOM_USB_DEV_SET_STALL     SetEndpointStallState;
  QCOM_USB_DEV_START_EX      StartEx;
} QCOM_USB_DEVICE_PROTOCOL;

/* ============================================================================
 * Constants & Android Fastboot / Sparse v1.0 Definitions
 * ============================================================================ */
#define FB_EP_OUT                 0x01U   /* Bulk OUT (Host -> Device RX) */
#define FB_EP_IN                  0x81U   /* Bulk IN  (Device -> Host TX) */
#define FB_HS_MAX_PACKET_SIZE     512U    /* USB 2.0 High-Speed (480 Mbps) */
#define FB_SS_MAX_PACKET_SIZE     1024U   /* USB 3.x SuperSpeed (5/10 Gbps) */

#define FB_USB_DESC_TYPE_BOS                 0x0FU
#define FB_USB_DESC_TYPE_DEVICE_CAPABILITY   0x10U
#define FB_USB_DESC_TYPE_SS_EP_COMPANION     0x30U

#define FB_USB_RX_CHUNK_SIZE      (1024U * 1024U)              /* 1 MiB DMA chunk (multiple of 1024B & 512B) */
#define FB_USB_TX_BUF_SIZE        4096U
#define FB_MAX_DOWNLOAD_SIZE      (512ULL * 1024ULL * 1024ULL) /* 512 MiB on 24 GiB NP05J RAM */
#define FB_FLASH_BOUNCE_SIZE      (4U * 1024U * 1024U)         /* 4 MiB aligned UFS write burst */

#define FB_MAX_RESP_LEN           64U
#define FB_RESP_QUEUE_DEPTH       160U

#define SPARSE_HEADER_MAGIC       0xED26FF3AU
#define SPARSE_CHUNK_RAW          0xCAC1U
#define SPARSE_CHUNK_FILL         0xCAC2U
#define SPARSE_CHUNK_DONT_CARE    0xCAC3U
#define SPARSE_CHUNK_CRC32        0xCAC4U

/* Binary-verified UsbDeviceDxe OEM event GUID carrying negotiated Bulk MaxPacketSize (0xb038) */
STATIC CONST EFI_GUID mUsbDevSpeedMaxPktGuid = {
  0xd7fb3639, 0xf647, 0x4fda, { 0x94, 0xc3, 0xde, 0x10, 0xa5, 0x76, 0x1b, 0xa7 }
};

#pragma pack(1)
typedef struct {
  UINT32 Magic;
  UINT16 MajorVersion;
  UINT16 MinorVersion;
  UINT16 FileHdrSz;
  UINT16 ChunkHdrSz;
  UINT32 BlkSz;
  UINT32 TotalBlks;
  UINT32 TotalChunks;
  UINT32 ImageChecksum;
} ANDROID_SPARSE_HEADER;

typedef struct {
  UINT16 ChunkType;
  UINT16 Reserved1;
  UINT32 ChunkSz;
  UINT32 TotalSz;
} ANDROID_CHUNK_HEADER;

typedef struct {
  UINT8  Length;
  UINT8  DescriptorType;
  UINT8  MaxBurst;
  UINT8  Attributes;
  UINT16 BytesPerInterval;
} FB_USB_SS_EP_COMPANION_DESC;

typedef struct {
  EFI_USB_CONFIG_DESCRIPTOR    Config;
  EFI_USB_INTERFACE_DESCRIPTOR Interface;
  EFI_USB_ENDPOINT_DESCRIPTOR  EpOut;
  EFI_USB_ENDPOINT_DESCRIPTOR  EpIn;
} FB_USB_CONFIG_BUNDLE;

typedef struct {
  EFI_USB_CONFIG_DESCRIPTOR    Config;
  EFI_USB_INTERFACE_DESCRIPTOR Interface;
  EFI_USB_ENDPOINT_DESCRIPTOR  EpOut;
  FB_USB_SS_EP_COMPANION_DESC  EpOutComp;
  EFI_USB_ENDPOINT_DESCRIPTOR  EpIn;
  FB_USB_SS_EP_COMPANION_DESC  EpInComp;
} FB_USB_SS_CONFIG_BUNDLE;

/* Exact 42-byte USB 3.1 BOS descriptor matching stock NP05J UsbMsdDxe.efi / UsbfnDwc3Dxe.efi */
typedef struct {
  /* BOS Header (5B) */
  UINT8  BosLength;
  UINT8  BosType;
  UINT16 BosTotalLength;
  UINT8  BosNumDeviceCaps;
  /* Cap 1: USB 2.0 Extension (7B) */
  UINT8  Usb20Length;
  UINT8  Usb20Type;
  UINT8  Usb20CapType;
  UINT32 Usb20Attributes;
  /* Cap 2: SuperSpeed USB Device Capability (10B) */
  UINT8  SsLength;
  UINT8  SsType;
  UINT8  SsCapType;
  UINT8  SsAttributes;
  UINT16 SsSpeedsSupported;
  UINT8  SsFunctionalitySupp;
  UINT8  SsU1DevExitLat;
  UINT16 SsU2DevExitLat;
  /* Cap 3: SuperSpeedPlus USB Device Capability (20B) */
  UINT8  SspLength;
  UINT8  SspType;
  UINT8  SspCapType;
  UINT8  SspReserved;
  UINT32 SspAttributes;
  UINT16 SspFunctionalitySupp;
  UINT16 SspReserved2;
  UINT32 SspSublinkAttr0;
  UINT32 SspSublinkAttr1;
} FB_USB_BOS_DESCRIPTOR;
#pragma pack()

/* Unpacked descriptor set matching binary-verified UsbDeviceDxe StartEx (0x3ca4) & EFIUsbDevice.h */
typedef struct {
  EFI_USB_DEVICE_DESCRIPTOR    *DeviceDescriptor;
  VOID                        **Descriptors;
  EFI_USB_DEVICE_DESCRIPTOR    *SSDeviceDescriptor;
  VOID                        **SSDescriptors;
  FB_USB_DEVICE_QUALIFIER_DESC *DeviceQualifierDescriptor;
  VOID                         *BinaryDeviceObjectStore;
  UINT8                         StringDescriptorCount;
  EFI_USB_STRING_DESCRIPTOR   **StringDescriptors;
} FB_USB_DEVICE_DESCRIPTOR_SET;

typedef struct {
  EFI_HANDLE             LunHandle;
  EFI_BLOCK_IO_PROTOCOL *BlockIo;
  UINT32                 BlockSize;
  EFI_LBA                StartLba;
  EFI_LBA                EndLba;
  UINT64                 SizeBytes;
  CHAR8                  Name[72];
} FB_GPT_PARTITION;

typedef enum {
  FB_STATE_CMD_RX = 0,
  FB_STATE_DATA_RX,
} FB_RX_STATE;

typedef enum {
  FB_ACTION_NONE = 0,
  FB_ACTION_CONTINUE,
  FB_ACTION_REBOOT,
  FB_ACTION_REBOOT_BOOTLOADER,
  FB_ACTION_REBOOT_EDL,
  FB_ACTION_POWERDOWN,
} FB_POST_TX_ACTION;

/* ============================================================================
 * Dual-Speed USB 3.1 SuperSpeed (5/10 Gbps) + USB 2.0 High-Speed (480 Mbps) Descriptors
 * ============================================================================ */
STATIC EFI_USB_DEVICE_DESCRIPTOR mFbDeviceDesc = {
  sizeof (EFI_USB_DEVICE_DESCRIPTOR),
  USB_DESC_TYPE_DEVICE,
  0x0210,         /* USB 2.1 (indicates BOS presence; high byte 0x02 selects HS 7B EP layout) */
  0x00,
  0x00,
  0x00,
  64,             /* bMaxPacketSize0 = 64 B for USB 2.0 */
  0x18D1,         /* Google / Android Fastboot VID */
  0xD00D,         /* Android Fastboot PID */
  0x0100,         /* bcdDevice 1.00 */
  1,              /* iManufacturer */
  2,              /* iProduct */
  3,              /* iSerialNumber */
  1               /* bNumConfigurations */
};

STATIC EFI_USB_DEVICE_DESCRIPTOR mFbSSDeviceDesc = {
  sizeof (EFI_USB_DEVICE_DESCRIPTOR),
  USB_DESC_TYPE_DEVICE,
  0x0300,         /* USB 3.0 (UsbDeviceDxe auto-presents 0x0310 on SS/SSP matching 42B BOS) */
  0x00,
  0x00,
  0x00,
  9,              /* bMaxPacketSize0 = 2^9 = 512 B (mandatory for USB 3.x) */
  0x18D1,         /* Google / Android Fastboot VID */
  0xD00D,         /* Android Fastboot PID */
  0x0100,         /* bcdDevice 1.00 */
  1,              /* iManufacturer */
  2,              /* iProduct */
  3,              /* iSerialNumber */
  1               /* bNumConfigurations */
};

STATIC FB_USB_CONFIG_BUNDLE mFbConfigBundle = {
  .Config = {
    sizeof (EFI_USB_CONFIG_DESCRIPTOR),
    USB_DESC_TYPE_CONFIG,
    sizeof (FB_USB_CONFIG_BUNDLE),
    1,            /* bNumInterfaces */
    1,            /* bConfigurationValue */
    0,            /* iConfiguration */
    0xC0,         /* Self-powered */
    0x32          /* 100 mA (2 mA units) */
  },
  .Interface = {
    sizeof (EFI_USB_INTERFACE_DESCRIPTOR),
    USB_DESC_TYPE_INTERFACE,
    0,            /* bInterfaceNumber */
    0,            /* bAlternateSetting */
    2,            /* bNumEndpoints */
    0xFF,         /* Vendor Specific (Android Fastboot) */
    0x42,         /* ADB / Fastboot SubClass */
    0x03,         /* Fastboot Protocol */
    4             /* iInterface */
  },
  .EpOut = {
    sizeof (EFI_USB_ENDPOINT_DESCRIPTOR),
    USB_DESC_TYPE_ENDPOINT,
    FB_EP_OUT,
    USB_ENDPOINT_BULK,
    FB_HS_MAX_PACKET_SIZE,
    0
  },
  .EpIn = {
    sizeof (EFI_USB_ENDPOINT_DESCRIPTOR),
    USB_DESC_TYPE_ENDPOINT,
    FB_EP_IN,
    USB_ENDPOINT_BULK,
    FB_HS_MAX_PACKET_SIZE,
    0
  }
};

STATIC FB_USB_SS_CONFIG_BUNDLE mFbSSConfigBundle = {
  .Config = {
    sizeof (EFI_USB_CONFIG_DESCRIPTOR),
    USB_DESC_TYPE_CONFIG,
    sizeof (FB_USB_SS_CONFIG_BUNDLE),
    1,            /* bNumInterfaces */
    1,            /* bConfigurationValue */
    0,            /* iConfiguration */
    0xC0,         /* Self-powered */
    0x0A          /* 80 mA (8 mA units in USB 3.x; matches stock SM8750 UsbMsdDxe) */
  },
  .Interface = {
    sizeof (EFI_USB_INTERFACE_DESCRIPTOR),
    USB_DESC_TYPE_INTERFACE,
    0,            /* bInterfaceNumber */
    0,            /* bAlternateSetting */
    2,            /* bNumEndpoints */
    0xFF,         /* Vendor Specific (Android Fastboot) */
    0x42,         /* ADB / Fastboot SubClass */
    0x03,         /* Fastboot Protocol */
    4             /* iInterface */
  },
  .EpOut = {
    sizeof (EFI_USB_ENDPOINT_DESCRIPTOR),
    USB_DESC_TYPE_ENDPOINT,
    FB_EP_OUT,
    USB_ENDPOINT_BULK,
    FB_SS_MAX_PACKET_SIZE,
    0
  },
  .EpOutComp = {
    sizeof (FB_USB_SS_EP_COMPANION_DESC),
    FB_USB_DESC_TYPE_SS_EP_COMPANION,
    4,            /* bMaxBurst = 4 (5 packets/burst; matches stock SM8750 DWC3 FIFO) */
    0,
    0
  },
  .EpIn = {
    sizeof (EFI_USB_ENDPOINT_DESCRIPTOR),
    USB_DESC_TYPE_ENDPOINT,
    FB_EP_IN,
    USB_ENDPOINT_BULK,
    FB_SS_MAX_PACKET_SIZE,
    0
  },
  .EpInComp = {
    sizeof (FB_USB_SS_EP_COMPANION_DESC),
    FB_USB_DESC_TYPE_SS_EP_COMPANION,
    4,            /* bMaxBurst = 4 (5 packets/burst; matches stock SM8750 DWC3 FIFO) */
    0,
    0
  }
};

STATIC VOID *mFbConfigTable[1]   = { &mFbConfigBundle };
STATIC VOID *mFbSSConfigTable[1] = { &mFbSSConfigBundle };

STATIC FB_USB_BOS_DESCRIPTOR mFbBosDesc = {
  /* BOS Header */
  5,
  FB_USB_DESC_TYPE_BOS,
  sizeof (FB_USB_BOS_DESCRIPTOR),
  3,
  /* USB 2.0 Extension */
  7,
  FB_USB_DESC_TYPE_DEVICE_CAPABILITY,
  0x02,
  0x00000002U,
  /* SuperSpeed USB Device Capability */
  10,
  FB_USB_DESC_TYPE_DEVICE_CAPABILITY,
  0x03,
  0x00,
  0x000EU,
  0x01,
  0x07,
  0x0065U,
  /* SuperSpeedPlus USB Device Capability (exact SM8750 match) */
  20,
  FB_USB_DESC_TYPE_DEVICE_CAPABILITY,
  0x0A,
  0x00,
  0x00000001U,
  0x1100U,
  0x0000U,
  0x000A4030U,
  0x000A40B0U
};

STATIC FB_USB_DEVICE_QUALIFIER_DESC mFbQualifierDesc = {
  sizeof (FB_USB_DEVICE_QUALIFIER_DESC),
  6,              /* USB_DESC_TYPE_DEVICE_QUALIFIER */
  0x0210,
  0x00,
  0x00,
  0x00,
  64,
  1,
  0
};

#pragma pack(1)
STATIC struct {
  UINT8  Length;
  UINT8  DescriptorType;
  UINT16 LangId;
} mFbStr0 = { 4, USB_DESC_TYPE_STRING, 0x0409 };

STATIC struct {
  UINT8  Length;
  UINT8  DescriptorType;
  CHAR16 Str[5];
} mFbStrMfg = { 2 + 5 * 2, USB_DESC_TYPE_STRING, { 'n','u','b','i','a' } };

STATIC struct {
  UINT8  Length;
  UINT8  DescriptorType;
  CHAR16 Str[26];
} mFbStrProd = {
  2 + 26 * 2, USB_DESC_TYPE_STRING,
  { 'R','E','D','M','A','G','I','C',' ','A','s','t','r','a',' ','N','P','0','5','J',' ','M','u',' ','F','B' }
};

STATIC struct {
  UINT8  Length;
  UINT8  DescriptorType;
  CHAR16 Str[14];
} mFbStrSerial = {
  2 + 14 * 2, USB_DESC_TYPE_STRING,
  { 'N','P','0','5','J','S','M','8','7','5','0','W','O','A' }
};

STATIC struct {
  UINT8  Length;
  UINT8  DescriptorType;
  CHAR16 Str[16];
} mFbStrIntf = {
  2 + 16 * 2, USB_DESC_TYPE_STRING,
  { 'A','n','d','r','o','i','d',' ','F','a','s','t','b','o','o','t' }
};
#pragma pack()

STATIC EFI_USB_STRING_DESCRIPTOR *mFbStringDescs[5] = {
  (EFI_USB_STRING_DESCRIPTOR *)&mFbStr0,
  (EFI_USB_STRING_DESCRIPTOR *)&mFbStrMfg,
  (EFI_USB_STRING_DESCRIPTOR *)&mFbStrProd,
  (EFI_USB_STRING_DESCRIPTOR *)&mFbStrSerial,
  (EFI_USB_STRING_DESCRIPTOR *)&mFbStrIntf
};

STATIC FB_USB_DEVICE_DESCRIPTOR_SET mFbDescSet = {
  &mFbDeviceDesc,
  mFbConfigTable,
  &mFbSSDeviceDesc,
  mFbSSConfigTable,
  &mFbQualifierDesc,
  &mFbBosDesc,
  (UINT8)ARRAY_SIZE (mFbStringDescs),
  mFbStringDescs
};

/* ============================================================================
 * Hard Anti-Brick Critical Partition Guard (SM8750 Android Boot Chain & EFS)
 * ============================================================================ */
STATIC CONST CHAR8 *CONST mCriticalPartitions[] = {
  "xbl", "xbl_a", "xbl_b",
  "xbl_config", "xbl_config_a", "xbl_config_b",
  "xbl_ramdump", "xbl_ramdump_a", "xbl_ramdump_b",
  "abl", "abl_a", "abl_b",
  "tz", "tz_a", "tz_b",
  "hyp", "hyp_a", "hyp_b",
  "devcfg", "devcfg_a", "devcfg_b",
  "shrm", "shrm_a", "shrm_b",
  "aop", "aop_a", "aop_b",
  "aop_config", "aop_config_a", "aop_config_b",
  "uefisecapp", "uefisecapp_a", "uefisecapp_b",
  "fsg", "fsc", "modemst1", "modemst2",
  "ddr", "cdt", "persist", "spunvm", "secdata"
};

/* ============================================================================
 * Driver Private Context
 * ============================================================================ */
typedef struct {
  SILICIUM_FASTBOOT_PROTOCOL    Protocol;
  SILICIUM_FASTBOOT_STATUS      Status;
  QCOM_USB_DEVICE_PROTOCOL     *UsbDev;
  NP05J_USBC_TYPEC_PROTOCOL   *UsbCTypeC;
  EFI_GRAPHICS_OUTPUT_PROTOCOL *Gop;

  VOID                        *UsbRxBuf;
  VOID                        *UsbTxBuf;
  UINT8                       *DownloadBuf;
  UINTN                        DownloadPages;
  UINT64                       DownloadExpected;
  UINT64                       DownloadReceived;

  FB_RX_STATE                  RxState;
  BOOLEAN                      RxBusy;
  BOOLEAN                      TxBusy;
  BOOLEAN                      ExitRequested;
  FB_POST_TX_ACTION            PostTxAction;
  UINT16                       CurEpMaxPkt;

  CHAR8                      (*RespQueue)[FB_MAX_RESP_LEN + 1];
  UINTN                        RespHead;
  UINTN                        RespTail;
  UINTN                        RespCount;

  UINT32                       UiLogLine;
} NP05J_FASTBOOT_CTX;

STATIC NP05J_FASTBOOT_CTX mFb;

/* ============================================================================
 * GOP Screen UI Helpers (Works cleanly on NP05J 2400x1504 Native DisplayDxe)
 * ============================================================================ */
STATIC
VOID
FbUiClearLine (
  IN UINT32  Y,
  IN UINT32  Height,
  IN UINT8   R,
  IN UINT8   G,
  IN UINT8   B
  )
{
  EFI_GRAPHICS_OUTPUT_BLT_PIXEL Bg;

  if (mFb.Gop == NULL) {
    return;
  }
  Bg.Red      = R;
  Bg.Green    = G;
  Bg.Blue     = B;
  Bg.Reserved = 0;
  mFb.Gop->Blt (
             mFb.Gop,
             &Bg,
             EfiBltVideoFill,
             0,
             0,
             0,
             Y,
             mFb.Gop->Mode->Info->HorizontalResolution,
             Height,
             0
             );
}

STATIC
VOID
FbUiBanner (
  IN CONST CHAR8  *SubStatus
  )
{
  EFI_GRAPHICS_OUTPUT_BLT_PIXEL White = { 0xFF, 0xFF, 0xFF, 0 };
  EFI_GRAPHICS_OUTPUT_BLT_PIXEL Cyan  = { 0xFF, 0xD8, 0x58, 0 };
  EFI_GRAPHICS_OUTPUT_BLT_PIXEL Green = { 0x50, 0xE6, 0x3F, 0 };
  EFI_GRAPHICS_OUTPUT_BLT_PIXEL Gray  = { 0xB8, 0xB8, 0xB8, 0 };
  UINT32                        W;
  UINT32                        H;

  if (mFb.Gop == NULL) {
    return;
  }

  W = mFb.Gop->Mode->Info->HorizontalResolution;
  H = mFb.Gop->Mode->Info->VerticalResolution;

  /* Dark header bar */
  FbUiClearLine (0, 128, 0x0D, 0x15, 0x22);
  AsciiPrintXY (40, 22, &Cyan,  NULL, "=== NP05J (SM8750) Mu UEFI FASTBOOT MODE ===");
  AsciiPrintXY (40, 50, &White, NULL, "Transport : USB 3.1 SuperSpeed (5/10 Gbps) + USB 2.0 High-Speed (480 Mbps) | VID:18D1 PID:D00D");
  AsciiPrintXY (40, 76, &Green, NULL, "Storage   : UFS 4.0 4Kn GPT + Native Android Sparse v1.0 | MaxBuf: 512 MiB");
  AsciiPrintXY (40, 102, &Gray, NULL, "Status    : %a", SubStatus);

  /* Footer bar */
  if (H > 64) {
    FbUiClearLine (H - 48, 48, 0x0D, 0x15, 0x22);
    AsciiPrintXY (
      40,
      H - 34,
      &White,
      NULL,
      "[Volume Up] Exit to Mu Boot Menu   |   Host: fastboot flash esp esp.img / win win.img"
      );
  }
  (VOID)W;
}

STATIC
VOID
FbUiLog (
  IN CONST CHAR8  *Fmt,
  ...
  )
{
  VA_LIST                       Args;
  CHAR8                         Line[160];
  EFI_GRAPHICS_OUTPUT_BLT_PIXEL TextColor = { 0xE6, 0xED, 0xF3, 0 };
  UINT32                        Y;
  UINT32                        MaxLines;

  VA_START (Args, Fmt);
  AsciiVSPrint (Line, sizeof (Line), Fmt, Args);
  VA_END (Args);

  DEBUG ((DEBUG_INFO, "[Np05jFastboot] %a\n", Line));

  if (mFb.Gop == NULL) {
    return;
  }

  MaxLines = (mFb.Gop->Mode->Info->VerticalResolution > 240)
             ? ((mFb.Gop->Mode->Info->VerticalResolution - 210) / 24)
             : 10;
  if (MaxLines == 0) {
    MaxLines = 1;
  }

  if (mFb.UiLogLine >= MaxLines) {
    FbUiClearLine (136, MaxLines * 24, 0x08, 0x0B, 0x10);
    mFb.UiLogLine = 0;
  }

  Y = 140 + mFb.UiLogLine * 24;
  FbUiClearLine (Y, 22, 0x08, 0x0B, 0x10);
  AsciiPrintXY (40, Y, &TextColor, NULL, "%a", Line);
  mFb.UiLogLine++;
}

STATIC
VOID
FbUiUpdateProgress (
  IN CONST CHAR8  *Phase,
  IN UINT64        DoneBytes,
  IN UINT64        TotalBytes
  )
{
  EFI_GRAPHICS_OUTPUT_BLT_PIXEL Gold = { 0x40, 0xD0, 0xFF, 0 };
  UINT32                        Pct;
  UINT32                        Y;

  if (mFb.Gop == NULL) {
    return;
  }
  Pct = (TotalBytes > 0) ? (UINT32)((DoneBytes * 100ULL) / TotalBytes) : 100U;
  Y   = (mFb.Gop->Mode->Info->VerticalResolution > 100)
        ? (mFb.Gop->Mode->Info->VerticalResolution - 82)
        : 132;
  FbUiClearLine (Y, 26, 0x12, 0x1A, 0x28);
  AsciiPrintXY (
    40,
    Y + 4,
    &Gold,
    NULL,
    "%a: %llu / %llu MiB (%u%%)",
    Phase,
    (unsigned long long)(DoneBytes / (1024ULL * 1024ULL)),
    (unsigned long long)((TotalBytes + 1024ULL * 1024ULL - 1ULL) / (1024ULL * 1024ULL)),
    Pct
    );
}

/* ============================================================================
 * ASCII Helpers & GPT 4Kn Partition Scanner
 * ============================================================================ */
STATIC
INTN
FbAsciiStriCmp (
  IN CONST CHAR8  *A,
  IN CONST CHAR8  *B
  )
{
  CHAR8 Ca;
  CHAR8 Cb;

  while (*A != '\0' && *B != '\0') {
    Ca = (*A >= 'A' && *A <= 'Z') ? (CHAR8)(*A + ('a' - 'A')) : *A;
    Cb = (*B >= 'A' && *B <= 'Z') ? (CHAR8)(*B + ('a' - 'A')) : *B;
    if (Ca != Cb) {
      return (INTN)(UINT8)Ca - (INTN)(UINT8)Cb;
    }
    A++;
    B++;
  }
  return (INTN)(UINT8)*A - (INTN)(UINT8)*B;
}

STATIC
BOOLEAN
FbIsCriticalPartition (
  IN CONST CHAR8  *Name
  )
{
  UINTN Idx;

  for (Idx = 0; Idx < ARRAY_SIZE (mCriticalPartitions); ++Idx) {
    if (FbAsciiStriCmp (Name, mCriticalPartitions[Idx]) == 0) {
      return TRUE;
    }
  }
  return FALSE;
}

STATIC
BOOLEAN
FbParseHex64 (
  IN  CONST CHAR8  *Str,
  OUT UINT64       *ValOut
  )
{
  UINT64 Val = 0;
  UINTN  Digits = 0;

  if (Str == NULL || ValOut == NULL) {
    return FALSE;
  }
  if (Str[0] == '0' && (Str[1] == 'x' || Str[1] == 'X')) {
    Str += 2;
  }
  while (*Str != '\0') {
    UINT8 Nib;
    if (*Str >= '0' && *Str <= '9') {
      Nib = (UINT8)(*Str - '0');
    } else if (*Str >= 'a' && *Str <= 'f') {
      Nib = (UINT8)(*Str - 'a' + 10);
    } else if (*Str >= 'A' && *Str <= 'F') {
      Nib = (UINT8)(*Str - 'A' + 10);
    } else {
      return FALSE;
    }
    Val = (Val << 4) | Nib;
    Digits++;
    Str++;
  }
  if (Digits == 0 || Digits > 16) {
    return FALSE;
  }
  *ValOut = Val;
  return TRUE;
}

/**
  Scan all raw BlockIo LUNs (UFS LUN0..7, etc.) for GPT partition entries.
  If TargetName != NULL, fills FoundOut on first case-insensitive match.
  If ListCallback != NULL, invokes callback for every valid partition entry.
**/
typedef VOID (*FB_GPT_ENUM_CB)(IN CONST FB_GPT_PARTITION *Part, IN VOID *Ctx);

STATIC
EFI_STATUS
FbScanGptPartitions (
  IN  CONST CHAR8       *TargetName   OPTIONAL,
  OUT FB_GPT_PARTITION  *FoundOut     OPTIONAL,
  IN  FB_GPT_ENUM_CB     EnumCb       OPTIONAL,
  IN  VOID              *EnumCtx      OPTIONAL
  )
{
  EFI_STATUS             Status;
  EFI_HANDLE            *Handles = NULL;
  UINTN                  Count   = 0;
  UINTN                  Idx;

  Status = gBS->LocateHandleBuffer (ByProtocol, &gEfiBlockIoProtocolGuid, NULL, &Count, &Handles);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  for (Idx = 0; Idx < Count; ++Idx) {
    EFI_BLOCK_IO_PROTOCOL    *BlkIo = NULL;
    UINT32                    BlkSz;
    UINT8                    *HdrBuf  = NULL;
    UINT8                    *EntBuf  = NULL;
    EFI_PARTITION_TABLE_HEADER *GptHdr;
    UINTN                     EntBytes;
    UINTN                     EntReadBytes;
    UINT32                    EIdx;

    Status = gBS->HandleProtocol (Handles[Idx], &gEfiBlockIoProtocolGuid, (VOID **)&BlkIo);
    if (EFI_ERROR (Status) || BlkIo == NULL || BlkIo->Media == NULL) {
      continue;
    }
    /* Only inspect physical/LUN raw block devices (4Kn UFS LUN0..5, etc.) */
    if (BlkIo->Media->LogicalPartition || !BlkIo->Media->MediaPresent) {
      continue;
    }
    BlkSz = BlkIo->Media->BlockSize;
    if (BlkSz < 512U || BlkSz > 65536U || BlkIo->Media->LastBlock < 6ULL) {
      continue;
    }

    HdrBuf = AllocateZeroPool (BlkSz);
    if (HdrBuf == NULL) {
      continue;
    }

    Status = BlkIo->ReadBlocks (BlkIo, BlkIo->Media->MediaId, 1ULL, BlkSz, HdrBuf);
    if (EFI_ERROR (Status)) {
      FreePool (HdrBuf);
      continue;
    }

    GptHdr = (EFI_PARTITION_TABLE_HEADER *)HdrBuf;
    if (GptHdr->Header.Signature != EFI_PTAB_HEADER_ID ||
        GptHdr->NumberOfPartitionEntries == 0 ||
        GptHdr->NumberOfPartitionEntries > 512U ||
        GptHdr->SizeOfPartitionEntry < sizeof (EFI_PARTITION_ENTRY) ||
        GptHdr->SizeOfPartitionEntry > 512U)
    {
      FreePool (HdrBuf);
      continue;
    }

    EntBytes     = (UINTN)GptHdr->NumberOfPartitionEntries * (UINTN)GptHdr->SizeOfPartitionEntry;
    EntReadBytes = ((EntBytes + BlkSz - 1U) / BlkSz) * BlkSz;
    EntBuf       = AllocateZeroPool (EntReadBytes);
    if (EntBuf == NULL) {
      FreePool (HdrBuf);
      continue;
    }

    Status = BlkIo->ReadBlocks (
                      BlkIo,
                      BlkIo->Media->MediaId,
                      GptHdr->PartitionEntryLBA,
                      EntReadBytes,
                      EntBuf
                      );
    if (!EFI_ERROR (Status)) {
      for (EIdx = 0; EIdx < GptHdr->NumberOfPartitionEntries; ++EIdx) {
        EFI_PARTITION_ENTRY *Ent = (EFI_PARTITION_ENTRY *)(EntBuf + (UINTN)EIdx * GptHdr->SizeOfPartitionEntry);
        FB_GPT_PARTITION     Part;
        UINTN                C;

        /* Skip empty GPT slot */
        if (IsZeroGuid (&Ent->PartitionTypeGUID) &&
            Ent->StartingLBA == 0 && Ent->EndingLBA == 0)
        {
          continue;
        }
        if (Ent->EndingLBA < Ent->StartingLBA || Ent->PartitionName[0] == 0) {
          continue;
        }

        ZeroMem (&Part, sizeof (Part));
        Part.LunHandle = Handles[Idx];
        Part.BlockIo   = BlkIo;
        Part.BlockSize = BlkSz;
        Part.StartLba  = Ent->StartingLBA;
        Part.EndLba    = Ent->EndingLBA;
        Part.SizeBytes = (Ent->EndingLBA - Ent->StartingLBA + 1ULL) * (UINT64)BlkSz;

        for (C = 0; C < 36U && Ent->PartitionName[C] != 0; ++C) {
          Part.Name[C] = (Ent->PartitionName[C] < 0x80U) ? (CHAR8)Ent->PartitionName[C] : '?';
        }
        Part.Name[C] = '\0';

        if (EnumCb != NULL) {
          EnumCb (&Part, EnumCtx);
        }

        if (TargetName != NULL && FbAsciiStriCmp (Part.Name, TargetName) == 0) {
          if (FoundOut != NULL) {
            CopyMem (FoundOut, &Part, sizeof (Part));
          }
          FreePool (EntBuf);
          FreePool (HdrBuf);
          FreePool (Handles);
          return EFI_SUCCESS;
        }
      }
    }

    FreePool (EntBuf);
    FreePool (HdrBuf);
  }

  FreePool (Handles);
  return (TargetName != NULL) ? EFI_NOT_FOUND : EFI_SUCCESS;
}

/* ============================================================================
 * Native 4Kn Raw & Android Sparse v1.0 (0xED26FF3A) Partition Flasher
 * ============================================================================ */
STATIC
EFI_STATUS
FbWriteAlignedBlocks (
  IN EFI_BLOCK_IO_PROTOCOL  *BlkIo,
  IN UINT32                  BlkSz,
  IN EFI_LBA                 Lba,
  IN CONST VOID             *SrcBuf,
  IN UINTN                   ByteLen,
  IN UINT8                  *BounceBuf
  )
{
  UINTN      Offset = 0;
  UINTN      IoAlign;
  UINTN      AlignReq;
  UINTN      Burst;
  UINTN      AlignedLen;
  EFI_STATUS Status;

  IoAlign  = (BlkIo->Media->IoAlign > 1U) ? (UINTN)BlkIo->Media->IoAlign : 1U;
  AlignReq = (IoAlign > (UINTN)BlkSz) ? IoAlign : (UINTN)BlkSz;

  while (Offset < ByteLen) {
    Burst = ByteLen - Offset;
    if (Burst > FB_FLASH_BOUNCE_SIZE) {
      Burst = FB_FLASH_BOUNCE_SIZE;
    }

    /* Zero-copy fast path when source buffer meets IoAlign & full UFS blocks remain (capped <= 4 MiB) */
    if (Burst >= (UINTN)BlkSz && ((((UINTN)SrcBuf + Offset) % AlignReq) == 0U)) {
      UINTN DirectLen = (Burst / (UINTN)BlkSz) * (UINTN)BlkSz;
      Status = BlkIo->WriteBlocks (
                        BlkIo,
                        BlkIo->Media->MediaId,
                        Lba,
                        DirectLen,
                        (VOID *)((CONST UINT8 *)SrcBuf + Offset)
                        );
      if (EFI_ERROR (Status)) {
        return Status;
      }
      Lba    += DirectLen / BlkSz;
      Offset += DirectLen;
      continue;
    }

    AlignedLen = ((Burst + BlkSz - 1U) / BlkSz) * BlkSz;
    CopyMem (BounceBuf, (CONST UINT8 *)SrcBuf + Offset, Burst);
    if (AlignedLen > Burst) {
      ZeroMem (BounceBuf + Burst, AlignedLen - Burst);
    }

    Status = BlkIo->WriteBlocks (BlkIo, BlkIo->Media->MediaId, Lba, AlignedLen, BounceBuf);
    if (EFI_ERROR (Status)) {
      return Status;
    }

    Lba    += AlignedLen / BlkSz;
    Offset += Burst;
  }

  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
EFIAPI
Np05jFastbootFlashBuffer (
  IN  SILICIUM_FASTBOOT_PROTOCOL  *This,
  IN  CONST CHAR8                 *PartitionName,
  IN  CONST VOID                  *ImageBuffer,
  IN  UINTN                        ImageSize,
  OUT CHAR8                       *ErrorMessage   OPTIONAL,
  IN  UINTN                        ErrorMsgSize
  )
{
  EFI_STATUS        Status;
  FB_GPT_PARTITION  Part;
  UINT8            *BounceBuf = NULL;
  UINTN             BouncePages;
  CONST UINT8      *Data = (CONST UINT8 *)ImageBuffer;

  if (PartitionName == NULL || ImageBuffer == NULL || ImageSize == 0) {
    if (ErrorMessage != NULL && ErrorMsgSize > 0) {
      AsciiSPrint (ErrorMessage, ErrorMsgSize, "Invalid image or partition argument");
    }
    return EFI_INVALID_PARAMETER;
  }

  if (FbIsCriticalPartition (PartitionName) && !mFb.Status.CriticalFlashAllowed) {
    if (ErrorMessage != NULL && ErrorMsgSize > 0) {
      AsciiSPrint (ErrorMessage, ErrorMsgSize, "Protected critical partition (use oem allow-critical-flash)");
    }
    return EFI_WRITE_PROTECTED;
  }

  Status = FbScanGptPartitions (PartitionName, &Part, NULL, NULL);
  if (EFI_ERROR (Status)) {
    if (ErrorMessage != NULL && ErrorMsgSize > 0) {
      AsciiSPrint (ErrorMessage, ErrorMsgSize, "Partition '%a' not found in UFS GPT", PartitionName);
    }
    return EFI_NOT_FOUND;
  }

  BouncePages = EFI_SIZE_TO_PAGES (FB_FLASH_BOUNCE_SIZE);
  BounceBuf   = AllocateAlignedPages (BouncePages, 4096U);
  if (BounceBuf == NULL) {
    if (ErrorMessage != NULL && ErrorMsgSize > 0) {
      AsciiSPrint (ErrorMessage, ErrorMsgSize, "Out of memory allocating 4 MiB UFS bounce buffer");
    }
    return EFI_OUT_OF_RESOURCES;
  }

  /* Check for Android Sparse v1.0 header (0xED26FF3A) */
  if (ImageSize >= sizeof (ANDROID_SPARSE_HEADER) &&
      ((CONST ANDROID_SPARSE_HEADER *)Data)->Magic == SPARSE_HEADER_MAGIC)
  {
    CONST ANDROID_SPARSE_HEADER *Shdr = (CONST ANDROID_SPARSE_HEADER *)Data;
    UINTN                        Pos;
    UINT32                       ChunkIdx;
    UINT64                       OutByteOff = 0;
    UINT64                       TotalExpandedBytes;

    if (Shdr->FileHdrSz < sizeof (ANDROID_SPARSE_HEADER) ||
        Shdr->ChunkHdrSz < sizeof (ANDROID_CHUNK_HEADER) ||
        Shdr->BlkSz == 0 ||
        (Shdr->BlkSz % Part.BlockSize) != 0)
    {
      FreeAlignedPages (BounceBuf, BouncePages);
      if (ErrorMessage != NULL && ErrorMsgSize > 0) {
        AsciiSPrint (ErrorMessage, ErrorMsgSize, "Invalid sparse header or block alignment (BlkSz=%u, UFS=%u)", Shdr->BlkSz, Part.BlockSize);
      }
      return EFI_INVALID_PARAMETER;
    }

    TotalExpandedBytes = (UINT64)Shdr->TotalBlks * (UINT64)Shdr->BlkSz;
    if (TotalExpandedBytes > Part.SizeBytes) {
      FreeAlignedPages (BounceBuf, BouncePages);
      if (ErrorMessage != NULL && ErrorMsgSize > 0) {
        AsciiSPrint (
          ErrorMessage,
          ErrorMsgSize,
          "Sparse image (%llu MiB) exceeds '%a' (%llu MiB)",
          (unsigned long long)(TotalExpandedBytes / (1024ULL * 1024ULL)),
          Part.Name,
          (unsigned long long)(Part.SizeBytes / (1024ULL * 1024ULL))
          );
      }
      return EFI_BAD_BUFFER_SIZE;
    }

    FbUiLog (
      "Flashing SPARSE -> %a (%u chunks, %u B/blk, %llu MiB)...",
      Part.Name,
      Shdr->TotalChunks,
      Shdr->BlkSz,
      (unsigned long long)(TotalExpandedBytes / (1024ULL * 1024ULL))
      );

    Pos = Shdr->FileHdrSz;
    for (ChunkIdx = 0; ChunkIdx < Shdr->TotalChunks; ++ChunkIdx) {
      CONST ANDROID_CHUNK_HEADER *Chdr;
      UINT64                      ChunkBytes;
      EFI_LBA                     TargetLba;

      if (Pos + Shdr->ChunkHdrSz > ImageSize) {
        Status = EFI_COMPROMISED_DATA;
        break;
      }
      Chdr       = (CONST ANDROID_CHUNK_HEADER *)(Data + Pos);
      ChunkBytes = (UINT64)Chdr->ChunkSz * (UINT64)Shdr->BlkSz;
      TargetLba  = Part.StartLba + (OutByteOff / Part.BlockSize);

      if (Chdr->TotalSz < Shdr->ChunkHdrSz || Pos + Chdr->TotalSz > ImageSize) {
        Status = EFI_COMPROMISED_DATA;
        break;
      }

      if (Chdr->ChunkType == SPARSE_CHUNK_RAW) {
        UINTN PayloadLen = Chdr->TotalSz - Shdr->ChunkHdrSz;
        if ((UINT64)PayloadLen != ChunkBytes) {
          Status = EFI_COMPROMISED_DATA;
          break;
        }
        Status = FbWriteAlignedBlocks (
                   Part.BlockIo,
                   Part.BlockSize,
                   TargetLba,
                   Data + Pos + Shdr->ChunkHdrSz,
                   PayloadLen,
                   BounceBuf
                   );
        if (EFI_ERROR (Status)) {
          break;
        }
        OutByteOff += ChunkBytes;
      } else if (Chdr->ChunkType == SPARSE_CHUNK_FILL) {
        UINT32 FillVal;
        UINTN  I;
        UINT64 Rem;
        if (Chdr->TotalSz - Shdr->ChunkHdrSz < 4U) {
          Status = EFI_COMPROMISED_DATA;
          break;
        }
        CopyMem (&FillVal, Data + Pos + Shdr->ChunkHdrSz, 4U);
        for (I = 0; I < FB_FLASH_BOUNCE_SIZE / 4U; ++I) {
          ((UINT32 *)BounceBuf)[I] = FillVal;
        }
        Rem = ChunkBytes;
        while (Rem > 0) {
          UINTN Burst = (Rem > FB_FLASH_BOUNCE_SIZE) ? FB_FLASH_BOUNCE_SIZE : (UINTN)Rem;
          Status = Part.BlockIo->WriteBlocks (
                                   Part.BlockIo,
                                   Part.BlockIo->Media->MediaId,
                                   TargetLba,
                                   Burst,
                                   BounceBuf
                                   );
          if (EFI_ERROR (Status)) {
            break;
          }
          TargetLba += Burst / Part.BlockSize;
          Rem       -= Burst;
        }
        if (EFI_ERROR (Status)) {
          break;
        }
        OutByteOff += ChunkBytes;
      } else if (Chdr->ChunkType == SPARSE_CHUNK_DONT_CARE) {
        OutByteOff += ChunkBytes;
      } else if (Chdr->ChunkType == SPARSE_CHUNK_CRC32) {
        /* Skip optional CRC32 chunk */
      } else {
        Status = EFI_UNSUPPORTED;
        break;
      }

      Pos += Chdr->TotalSz;
      if ((ChunkIdx & 0x0FU) == 0U || ChunkIdx + 1U == Shdr->TotalChunks) {
        FbUiUpdateProgress ("Flashing Sparse UFS", OutByteOff, TotalExpandedBytes);
      }
    }

    if (EFI_ERROR (Status)) {
      FreeAlignedPages (BounceBuf, BouncePages);
      if (ErrorMessage != NULL && ErrorMsgSize > 0) {
        AsciiSPrint (ErrorMessage, ErrorMsgSize, "Sparse write failed at chunk %u: %r", ChunkIdx, Status);
      }
      return Status;
    }

    mFb.Status.TotalBytesFlashed += OutByteOff;
  } else {
    /* Raw non-sparse partition image */
    if ((UINT64)ImageSize > Part.SizeBytes) {
      FreeAlignedPages (BounceBuf, BouncePages);
      if (ErrorMessage != NULL && ErrorMsgSize > 0) {
        AsciiSPrint (ErrorMessage, ErrorMsgSize, "Raw image (%u B) exceeds '%a'", (UINT32)ImageSize, Part.Name);
      }
      return EFI_BAD_BUFFER_SIZE;
    }

    FbUiLog ("Flashing RAW -> %a (%u bytes @ LBA %llu)...", Part.Name, (UINT32)ImageSize, (unsigned long long)Part.StartLba);
    Status = FbWriteAlignedBlocks (Part.BlockIo, Part.BlockSize, Part.StartLba, Data, ImageSize, BounceBuf);
    if (EFI_ERROR (Status)) {
      FreeAlignedPages (BounceBuf, BouncePages);
      if (ErrorMessage != NULL && ErrorMsgSize > 0) {
        AsciiSPrint (ErrorMessage, ErrorMsgSize, "Raw UFS write failed: %r", Status);
      }
      return Status;
    }
    FbUiUpdateProgress ("Flashing Raw UFS", ImageSize, ImageSize);
    mFb.Status.TotalBytesFlashed += ImageSize;
  }

  FreeAlignedPages (BounceBuf, BouncePages);

  if (Part.BlockIo->FlushBlocks != NULL) {
    Part.BlockIo->FlushBlocks (Part.BlockIo);
  }

  /* Reconnect PartitionDxe/FatDxe on the flashed LUN so newly flashed esp/win is immediately bootable */
  gBS->DisconnectController (Part.LunHandle, NULL, NULL);
  gBS->ConnectController (Part.LunHandle, NULL, NULL, TRUE);

  FbUiLog ("Flash OK: %a flushed & reconnected.", Part.Name);
  return EFI_SUCCESS;
}

/* ============================================================================
 * Fastboot Response Queue & Command Dispatcher
 * ============================================================================ */
STATIC
VOID
FbQueueResponse (
  IN CONST CHAR8  *Fmt,
  ...
  )
{
  VA_LIST Args;
  CHAR8   Tmp[FB_MAX_RESP_LEN + 1];

  if (mFb.RespQueue == NULL || mFb.RespCount >= FB_RESP_QUEUE_DEPTH) {
    return;
  }

  VA_START (Args, Fmt);
  AsciiVSPrint (Tmp, sizeof (Tmp), Fmt, Args);
  VA_END (Args);

  CopyMem (mFb.RespQueue[mFb.RespTail], Tmp, AsciiStrSize (Tmp));
  mFb.RespTail = (mFb.RespTail + 1U) % FB_RESP_QUEUE_DEPTH;
  mFb.RespCount++;
}

STATIC
VOID
FbPumpTxQueue (
  VOID
  )
{
  UINTN      Len;
  EFI_STATUS Status;

  if (mFb.RespQueue == NULL || mFb.TxBusy || mFb.RespCount == 0 || mFb.UsbDev == NULL) {
    return;
  }

  Len = AsciiStrLen (mFb.RespQueue[mFb.RespHead]);
  if (Len > FB_MAX_RESP_LEN) {
    Len = FB_MAX_RESP_LEN;
  }

  CopyMem (mFb.UsbTxBuf, mFb.RespQueue[mFb.RespHead], Len);
  mFb.RespHead = (mFb.RespHead + 1U) % FB_RESP_QUEUE_DEPTH;
  mFb.RespCount--;

  Status = mFb.UsbDev->Send (FB_EP_IN, Len, mFb.UsbTxBuf);
  if (!EFI_ERROR (Status)) {
    mFb.TxBusy = TRUE;
  } else {
    FbUiLog ("TX Send error: %r", Status);
  }
}

/* Synchronously transmit a single Fastboot INFO packet over EP_IN and wait for
 * host ACK so diagnostic breadcrumbs reach the host BEFORE blocking PIL/SCM calls. */
STATIC
VOID
FbSendInfoSync (
  IN CONST CHAR8  *Fmt,
  ...
  )
{
  VA_LIST               Args;
  CHAR8                 Body[FB_MAX_RESP_LEN + 1];
  CHAR8                 Pkt[FB_MAX_RESP_LEN + 1];
  UINTN                 Len;
  EFI_STATUS            Status;
  USB_DEVICE_EVENT      Evt;
  UINTN                 EvtSize;
  USB_DEVICE_EVENT_DATA EvtData;
  UINT32                Iter;

  VA_START (Args, Fmt);
  AsciiVSPrint (Body, sizeof (Body), Fmt, Args);
  VA_END (Args);

  FbUiLog ("%a", Body);

  if (mFb.UsbDev == NULL || !mFb.Status.UsbConnected || mFb.UsbTxBuf == NULL) {
    return;
  }

  /* Drain any prior pending TX before sending */
  for (Iter = 0; Iter < 20000U && mFb.TxBusy; Iter++) {
    ZeroMem (&EvtData, sizeof (EvtData));
    EvtSize = sizeof (EvtData);
    Evt     = UsbDeviceEventNoEvent;
    if (!EFI_ERROR (mFb.UsbDev->HandleEvent (&Evt, &EvtSize, &EvtData))) {
      if (Evt == UsbDeviceEventTransferNotification &&
          EvtData.TransferOutcome.EndpointIndex == FB_EP_IN)
      {
        mFb.TxBusy = FALSE;
        break;
      } else if (Evt == UsbDeviceEventDeviceStateChange &&
                 EvtData.DeviceState == UsbDeviceStateDisconnected)
      {
        mFb.Status.UsbConnected = FALSE;
        mFb.TxBusy = FALSE;
        return;
      } else if (Evt == UsbDeviceEventOemEvent && EvtData.OemData.Context != NULL) {
        FreePool (EvtData.OemData.Context);
      }
    }
    gBS->Stall (10U);
  }

  if (mFb.TxBusy) {
    return;
  }

  AsciiSPrint (Pkt, sizeof (Pkt), "INFO%a", Body);
  Len = AsciiStrLen (Pkt);
  if (Len > FB_MAX_RESP_LEN) {
    Len = FB_MAX_RESP_LEN;
  }

  CopyMem (mFb.UsbTxBuf, Pkt, Len);
  Status = mFb.UsbDev->Send (FB_EP_IN, Len, mFb.UsbTxBuf);
  if (EFI_ERROR (Status)) {
    return;
  }
  mFb.TxBusy = TRUE;

  for (Iter = 0; Iter < 20000U && mFb.TxBusy; Iter++) {
    ZeroMem (&EvtData, sizeof (EvtData));
    EvtSize = sizeof (EvtData);
    Evt     = UsbDeviceEventNoEvent;
    if (!EFI_ERROR (mFb.UsbDev->HandleEvent (&Evt, &EvtSize, &EvtData))) {
      if (Evt == UsbDeviceEventTransferNotification &&
          EvtData.TransferOutcome.EndpointIndex == FB_EP_IN)
      {
        mFb.TxBusy = FALSE;
        break;
      } else if (Evt == UsbDeviceEventDeviceStateChange &&
                 EvtData.DeviceState == UsbDeviceStateDisconnected)
      {
        mFb.Status.UsbConnected = FALSE;
        mFb.TxBusy = FALSE;
        return;
      } else if (Evt == UsbDeviceEventOemEvent && EvtData.OemData.Context != NULL) {
        FreePool (EvtData.OemData.Context);
      }
    }
    gBS->Stall (10U);
  }
}

STATIC
VOID
FbArmRx (
  VOID
  )
{
  UINTN      Mps;
  UINTN      ReqLen;
  EFI_STATUS Status;

  if (mFb.RxBusy || mFb.UsbDev == NULL) {
    return;
  }

  Mps = (mFb.CurEpMaxPkt >= 64U && mFb.CurEpMaxPkt <= FB_SS_MAX_PACKET_SIZE)
        ? (UINTN)mFb.CurEpMaxPkt
        : FB_SS_MAX_PACKET_SIZE;

  if (mFb.RxState == FB_STATE_DATA_RX) {
    UINT64 Rem = mFb.DownloadExpected - mFb.DownloadReceived;
    ReqLen = (Rem > FB_USB_RX_CHUNK_SIZE) ? FB_USB_RX_CHUNK_SIZE : (UINTN)Rem;
    if (ReqLen == 0) {
      mFb.RxState = FB_STATE_CMD_RX;
      ReqLen      = Mps;
    } else {
      /* DWC3 requires Bulk OUT TRB buffer sizes to be integer multiples of negotiated MPS */
      ReqLen = ((ReqLen + Mps - 1U) / Mps) * Mps;
      if (ReqLen > FB_USB_RX_CHUNK_SIZE) {
        ReqLen = FB_USB_RX_CHUNK_SIZE;
      }
    }
  } else {
    ReqLen = Mps;
  }

  Status = mFb.UsbDev->Send (FB_EP_OUT, ReqLen, mFb.UsbRxBuf);
  if (!EFI_ERROR (Status)) {
    mFb.RxBusy = TRUE;
  } else {
    FbUiLog ("RX Arm error (len=%u): %r", (UINT32)ReqLen, Status);
  }
}

STATIC
VOID
FbEnumPartCallback (
  IN CONST FB_GPT_PARTITION  *Part,
  IN VOID                    *Ctx
  )
{
  UINTN *Listed = (UINTN *)Ctx;
  if (*Listed < 96U) {
    FbQueueResponse (
      "INFO%-20a %7llu MiB (%uB/s)",
      Part->Name,
      (unsigned long long)(Part->SizeBytes / (1024ULL * 1024ULL)),
      Part->BlockSize
      );
    (*Listed)++;
  }
}

STATIC
VOID
FbHandleGetVar (
  IN CONST CHAR8  *Var
  )
{
  FB_GPT_PARTITION Part;

  if (AsciiStrCmp (Var, "version") == 0) {
    FbQueueResponse ("OKAY0.4");
  } else if (AsciiStrCmp (Var, "version-bootloader") == 0) {
    FbQueueResponse ("OKAYMu-Silicium-NP05J");
  } else if (AsciiStrCmp (Var, "product") == 0) {
    FbQueueResponse ("OKAYnp05j");
  } else if (AsciiStrCmp (Var, "variant") == 0) {
    FbQueueResponse ("OKAYSM8750-WoA-4Kn");
  } else if (AsciiStrCmp (Var, "serialno") == 0) {
    FbQueueResponse ("OKAYNP05JSM8750WOA");
  } else if (AsciiStrCmp (Var, "max-download-size") == 0) {
    FbQueueResponse ("OKAY0x%08x", (UINT32)FB_MAX_DOWNLOAD_SIZE);
  } else if (AsciiStrCmp (Var, "unlocked") == 0) {
    FbQueueResponse ("OKAYyes");
  } else if (AsciiStrCmp (Var, "secure") == 0) {
    FbQueueResponse ("OKAYno");
  } else if (AsciiStrCmp (Var, "current-slot") == 0) {
    FbQueueResponse ("OKAYa");
  } else if (AsciiStrCmp (Var, "slot-count") == 0) {
    FbQueueResponse ("OKAY2");
  } else if (AsciiStrCmp (Var, "is-userspace") == 0) {
    FbQueueResponse ("OKAYno");
  } else if (AsciiStrnCmp (Var, "has-slot:", 9) == 0) {
    CONST CHAR8 *PName = Var + 9;
    CHAR8        SlotA[72];
    AsciiSPrint (SlotA, sizeof (SlotA), "%a_a", PName);
    if (!EFI_ERROR (FbScanGptPartitions (SlotA, &Part, NULL, NULL))) {
      FbQueueResponse ("OKAYyes");
    } else {
      FbQueueResponse ("OKAYno");
    }
  } else if (AsciiStrnCmp (Var, "is-logical:", 11) == 0) {
    FbQueueResponse ("OKAYno");
  } else if (AsciiStrnCmp (Var, "partition-size:", 15) == 0) {
    CONST CHAR8 *PName = Var + 15;
    if (!EFI_ERROR (FbScanGptPartitions (PName, &Part, NULL, NULL))) {
      FbQueueResponse ("OKAY0x%llx", (unsigned long long)Part.SizeBytes);
    } else {
      FbQueueResponse ("FAILPartition not found");
    }
  } else if (AsciiStrnCmp (Var, "partition-type:", 15) == 0) {
    CONST CHAR8 *PName = Var + 15;
    if (FbAsciiStriCmp (PName, "esp") == 0) {
      FbQueueResponse ("OKAYfat32");
    } else if (FbAsciiStriCmp (PName, "win") == 0) {
      FbQueueResponse ("OKAYntfs");
    } else if (!EFI_ERROR (FbScanGptPartitions (PName, &Part, NULL, NULL))) {
      FbQueueResponse ("OKAYraw");
    } else {
      FbQueueResponse ("FAILPartition not found");
    }
  } else if (AsciiStrCmp (Var, "all") == 0) {
    FbQueueResponse ("INFOversion:0.4");
    FbQueueResponse ("INFOversion-bootloader:Mu-Silicium-NP05J");
    FbQueueResponse ("INFOproduct:np05j");
    FbQueueResponse ("INFOvariant:SM8750-WoA-4Kn");
    FbQueueResponse ("INFOserialno:NP05JSM8750WOA");
    FbQueueResponse ("INFOmax-download-size:0x%08x", (UINT32)FB_MAX_DOWNLOAD_SIZE);
    FbQueueResponse (
      "INFOusb-speed:%a",
      (mFb.CurEpMaxPkt >= FB_SS_MAX_PACKET_SIZE) ? "superspeed-5/10gbps" : "high-speed-480mbps"
      );
    FbQueueResponse ("INFOunlocked:yes");
    FbQueueResponse ("INFOcurrent-slot:a");
    FbQueueResponse ("INFOslot-count:2");
    if (!EFI_ERROR (FbScanGptPartitions ("esp", &Part, NULL, NULL))) {
      FbQueueResponse ("INFOpartition-size:esp:0x%llx", (unsigned long long)Part.SizeBytes);
    }
    if (!EFI_ERROR (FbScanGptPartitions ("win", &Part, NULL, NULL))) {
      FbQueueResponse ("INFOpartition-size:win:0x%llx", (unsigned long long)Part.SizeBytes);
    }
    FbQueueResponse ("OKAYDone");
  } else {
    FbQueueResponse ("OKAY");
  }
}

STATIC
VOID
FbHandleErase (
  IN CONST CHAR8  *PartName
  )
{
  EFI_STATUS        Status;
  FB_GPT_PARTITION  Part;
  UINT8            *ZeroBuf;
  UINTN             Pages;
  UINT64            EraseBytes;
  UINT64            Done = 0;
  EFI_LBA           Lba;

  if (FbIsCriticalPartition (PartName) && !mFb.Status.CriticalFlashAllowed) {
    FbQueueResponse ("FAILProtected critical partition");
    return;
  }
  Status = FbScanGptPartitions (PartName, &Part, NULL, NULL);
  if (EFI_ERROR (Status)) {
    FbQueueResponse ("FAILPartition not found");
    return;
  }

  Pages   = EFI_SIZE_TO_PAGES (FB_FLASH_BOUNCE_SIZE);
  ZeroBuf = AllocateAlignedPages (Pages, 4096U);
  if (ZeroBuf == NULL) {
    FbQueueResponse ("FAILOut of memory");
    return;
  }
  ZeroMem (ZeroBuf, FB_FLASH_BOUNCE_SIZE);

  /* Zero up to first 16 MiB (clears FS metadata / superblocks cleanly and rapidly) */
  EraseBytes = (Part.SizeBytes > (16ULL * 1024ULL * 1024ULL)) ? (16ULL * 1024ULL * 1024ULL) : Part.SizeBytes;
  Lba        = Part.StartLba;
  while (Done < EraseBytes) {
    UINTN Chunk = ((EraseBytes - Done) > FB_FLASH_BOUNCE_SIZE) ? FB_FLASH_BOUNCE_SIZE : (UINTN)(EraseBytes - Done);
    Chunk = ((Chunk + Part.BlockSize - 1U) / Part.BlockSize) * Part.BlockSize;
    Status = Part.BlockIo->WriteBlocks (Part.BlockIo, Part.BlockIo->Media->MediaId, Lba, Chunk, ZeroBuf);
    if (EFI_ERROR (Status)) {
      FreeAlignedPages (ZeroBuf, Pages);
      FbQueueResponse ("FAILErase failed: %r", Status);
      return;
    }
    Lba  += Chunk / Part.BlockSize;
    Done += Chunk;
  }
  FreeAlignedPages (ZeroBuf, Pages);
  if (Part.BlockIo->FlushBlocks != NULL) {
    Part.BlockIo->FlushBlocks (Part.BlockIo);
  }
  FbUiLog ("Erased %a (%llu MiB zeroed).", Part.Name, (unsigned long long)(EraseBytes / (1024ULL * 1024ULL)));
  FbQueueResponse ("OKAY");
}

/* ============================================================================
 * Phase 7A: Stage A UEFI Safe Probe for apps_smmu @ 0x15000000 (EL1)
 * Non-destructive read-only GR0/GR1/free-CB snapshot + 1 disabled-CB TTBR0
 * & 1 unused-SMR write/verify/restore test, with ArmEnableAsynchronousAbort()
 * and single-instruction Sync/SError exception traps.
 * ============================================================================ */
extern UINT32 EFIAPI SmmuSafeRead32Asm (IN UINT64 Addr);
extern VOID   EFIAPI SmmuSafeWrite32Asm (IN UINT64 Addr, IN UINT32 Val);
extern UINT64 EFIAPI SmmuReadDaifAsm (VOID);
extern VOID   EFIAPI SmmuWriteDaifAsm (IN UINT64 Daif);
extern UINT8         SmmuSafeRead32FaultPc;
extern UINT8         SmmuSafeWrite32FaultPc;

STATIC EFI_GUID mNp05jSmmuProbeVarGuid = NP05J_SMMU_PROBE_VAR_GUID_INIT;

STATIC volatile BOOLEAN mProbeActive       = FALSE;
STATIC volatile BOOLEAN mProbeSyncFault    = FALSE;
STATIC volatile BOOLEAN mProbeSerrorHit    = FALSE;
STATIC volatile UINT32  mProbeSyncCount    = 0;
STATIC volatile UINT32  mProbeSerrorCount  = 0;
STATIC volatile UINT32  mProbeLastEsr      = 0;
STATIC volatile UINT64  mProbeLastAddr     = 0;
STATIC EFI_CPU_ARCH_PROTOCOL *mProbeCpuArch = NULL;

STATIC
VOID
EFIAPI
FbSmmuSyncHandler (
  IN CONST EFI_EXCEPTION_TYPE  InterruptType,
  IN CONST EFI_SYSTEM_CONTEXT  SystemContext
  )
{
  EFI_SYSTEM_CONTEXT_AARCH64 *Ctx = SystemContext.SystemContextAArch64;
  UINT64 ReadPc  = (UINT64)(UINTN)&SmmuSafeRead32FaultPc;
  UINT64 WritePc = (UINT64)(UINTN)&SmmuSafeWrite32FaultPc;
  UINT32 Ec;

  (VOID)InterruptType;
  if (Ctx != NULL && mProbeActive) {
    Ec = (UINT32)((Ctx->ESR >> 26) & 0x3FU);
    if ((Ctx->ELR == ReadPc || Ctx->ELR == WritePc) && Ec == 0x25U) {
      mProbeSyncFault = TRUE;
      mProbeSyncCount++;
      mProbeLastEsr   = (UINT32)Ctx->ESR;
      mProbeLastAddr  = Ctx->FAR;
      if (Ctx->ELR == ReadPc) {
        Ctx->X0 = (UINT64)NP05J_SMMU_PROBE_FAULT_VAL;
      }
      Ctx->ELR += 4ULL;
      return;
    }
  }

  DEBUG ((DEBUG_ERROR, "[Np05jFastbootDxe] Unexpected sync exception during probe (active=%d ELR=0x%llx ESR=0x%llx FAR=0x%llx)\n",
    mProbeActive,
    (unsigned long long)((Ctx != NULL) ? Ctx->ELR : 0ULL),
    (unsigned long long)((Ctx != NULL) ? Ctx->ESR : 0ULL),
    (unsigned long long)((Ctx != NULL) ? Ctx->FAR : 0ULL)));
  mProbeActive = FALSE;
  if (mProbeCpuArch != NULL) {
    mProbeCpuArch->RegisterInterruptHandler (mProbeCpuArch, EXCEPT_AARCH64_SYNCHRONOUS_EXCEPTIONS, NULL);
    mProbeCpuArch = NULL;
  }
  CpuDeadLoop ();
}

STATIC
VOID
EFIAPI
FbSmmuSerrorHandler (
  IN CONST EFI_EXCEPTION_TYPE  InterruptType,
  IN CONST EFI_SYSTEM_CONTEXT  SystemContext
  )
{
  EFI_SYSTEM_CONTEXT_AARCH64 *Ctx = SystemContext.SystemContextAArch64;

  (VOID)InterruptType;
  if (!mProbeActive) {
    return;
  }
  mProbeSerrorHit = TRUE;
  mProbeSerrorCount++;
  if (Ctx != NULL) {
    mProbeLastEsr  = (UINT32)Ctx->ESR;
    mProbeLastAddr = Ctx->ELR;
  }
  /* NEVER advance ELR on asynchronous SError! */
}

STATIC
BOOLEAN
FbSmmuProbeRead32 (
  IN  UINT64  Addr,
  OUT UINT32 *ValOut
  )
{
  UINT32 Val;

  mProbeSyncFault = FALSE;
  mProbeSerrorHit = FALSE;
  Val = SmmuSafeRead32Asm (Addr);
  gBS->Stall (5); /* Allow any delayed asynchronous SError to surface cleanly */
  if (ValOut != NULL) {
    *ValOut = Val;
  }
  return (!mProbeSyncFault && !mProbeSerrorHit);
}

STATIC
BOOLEAN
FbSmmuProbeWrite32 (
  IN UINT64  Addr,
  IN UINT32  Val
  )
{
  mProbeSyncFault = FALSE;
  mProbeSerrorHit = FALSE;
  SmmuSafeWrite32Asm (Addr, Val);
  gBS->Stall (5);
  return (!mProbeSyncFault && !mProbeSerrorHit);
}

STATIC
VOID
FbMaskSetBit128 (
  IN OUT UINT64  Mask[2],
  IN     UINT32  Bit
  )
{
  if (Bit < 64U) {
    Mask[0] |= (1ULL << Bit);
  } else if (Bit < 128U) {
    Mask[1] |= (1ULL << (Bit - 64U));
  }
}

STATIC
BOOLEAN
FbMaskTestBit128 (
  IN CONST UINT64  Mask[2],
  IN       UINT32  Bit
  )
{
  if (Bit < 64U) {
    return ((Mask[0] & (1ULL << Bit)) != 0ULL);
  } else if (Bit < 128U) {
    return ((Mask[1] & (1ULL << (Bit - 64U))) != 0ULL);
  }
  return FALSE;
}

STATIC
UINT32
FbPopCount64 (
  IN UINT64  V
  )
{
  UINT32 C = 0;
  while (V != 0ULL) {
    V &= (V - 1ULL);
    C++;
  }
  return C;
}

STATIC
VOID
FbHandleSmmuProbe (
  VOID
  )
{
  EFI_STATUS               Status;
  EFI_CPU_ARCH_PROTOCOL   *CpuArch = NULL;
  NP05J_SMMU_PROBE_REPORT *Rep;
  UINT64                   Base = NP05J_APPS_SMMU_BASE;
  UINT64                   Gr1Base;
  UINT64                   CbBase;
  UINT32                   NumSmg;
  UINT32                   NumCb;
  UINT32                   PageSize;
  UINT32                   NumPages;
  UINT32                   i;
  UINT32                   FreeCbCount = 0;
  UINT32                   ReadOkCbCount = 0;
  UINT32                   UnusedSmrIdx = 0xFFFFFFFFU;
  BOOLEAN                  SyncInstalled = FALSE;
  BOOLEAN                  SerrorInstalled = FALSE;
  UINT64                   SavedDaif = 0ULL;

  Status = gBS->LocateProtocol (&gEfiCpuArchProtocolGuid, NULL, (VOID **)&CpuArch);
  if (EFI_ERROR (Status) || CpuArch == NULL) {
    FbQueueResponse ("FAILCpuArchProtocol unavailable (%r)", Status);
    return;
  }

  Rep = AllocateZeroPool (sizeof (NP05J_SMMU_PROBE_REPORT));
  if (Rep == NULL) {
    FbQueueResponse ("FAILOut of memory for SMMU probe report");
    return;
  }

  Rep->Magic           = NP05J_SMMU_PROBE_MAGIC;
  Rep->Version         = NP05J_SMMU_PROBE_VERSION;
  Rep->BaseAddr        = Base;
  Rep->TestWriteCbIdx  = 0xFFFFFFFFU;
  Rep->TestWriteSmrIdx = 0xFFFFFFFFU;
  Rep->DisplaySmrIdx   = 0xFFFFFFFFU;
  Rep->DisplayCbIdx    = 0xFFFFFFFFU;
  for (i = 0; i < NP05J_APPS_SMMU_MAX_CB; i++) {
    Rep->CbSctlrSnapshot[i] = NP05J_SMMU_PROBE_SKIP_VAL;
  }

  mProbeSyncCount   = 0;
  mProbeSerrorCount = 0;
  mProbeLastEsr     = 0;
  mProbeLastAddr    = 0;
  mProbeActive      = TRUE;
  mProbeCpuArch     = CpuArch;

  Status = CpuArch->RegisterInterruptHandler (CpuArch, EXCEPT_AARCH64_SYNCHRONOUS_EXCEPTIONS, FbSmmuSyncHandler);
  if (Status == EFI_ALREADY_STARTED) {
    CpuArch->RegisterInterruptHandler (CpuArch, EXCEPT_AARCH64_SYNCHRONOUS_EXCEPTIONS, NULL);
    Status = CpuArch->RegisterInterruptHandler (CpuArch, EXCEPT_AARCH64_SYNCHRONOUS_EXCEPTIONS, FbSmmuSyncHandler);
  }
  SyncInstalled = !EFI_ERROR (Status);

  Status = CpuArch->RegisterInterruptHandler (CpuArch, EXCEPT_AARCH64_SERROR, FbSmmuSerrorHandler);
  if (Status == EFI_ALREADY_STARTED) {
    CpuArch->RegisterInterruptHandler (CpuArch, EXCEPT_AARCH64_SERROR, NULL);
    Status = CpuArch->RegisterInterruptHandler (CpuArch, EXCEPT_AARCH64_SERROR, FbSmmuSerrorHandler);
  }
  SerrorInstalled = !EFI_ERROR (Status);

  if (!SyncInstalled || !SerrorInstalled) {
    mProbeActive  = FALSE;
    mProbeCpuArch = NULL;
    if (SyncInstalled) {
      CpuArch->RegisterInterruptHandler (CpuArch, EXCEPT_AARCH64_SYNCHRONOUS_EXCEPTIONS, NULL);
    }
    if (SerrorInstalled) {
      CpuArch->RegisterInterruptHandler (CpuArch, EXCEPT_AARCH64_SERROR, NULL);
    }
    DEBUG ((DEBUG_ERROR, "[Np05jFastbootDxe] SMMU probe aborted: Sync=%d Serror=%d handlers missing.\n",
      SyncInstalled, SerrorInstalled));
    FreePool (Rep);
    FbQueueResponse ("FAILSMMU probe handler install failed");
    return;
  }

  /* Release builds leave DAIF.A masked — save original DAIF and unmask asynchronous
   * aborts ONLY AFTER both Sync & SError handlers are armed, then restore on exit! */
  SavedDaif = SmmuReadDaifAsm ();
  ArmEnableAsynchronousAbort ();

  /* 1. Non-destructive GR0 identification & sCR0 read */
  if (FbSmmuProbeRead32 (Base + 0x20ULL, &Rep->Idr0) &&
      FbSmmuProbeRead32 (Base + 0x24ULL, &Rep->Idr1) &&
      FbSmmuProbeRead32 (Base + 0x28ULL, &Rep->Idr2) &&
      FbSmmuProbeRead32 (Base + 0x00ULL, &Rep->Scr0))
  {
    Rep->Flags |= NP05J_SMMU_FLAG_GR0_READ_OK;
  }

  /* 2. Decode geometry & snapshot GR0/GR1/CB only when GR0 IDs read cleanly */
  if ((Rep->Flags & NP05J_SMMU_FLAG_GR0_READ_OK) != 0U) {
    PageSize = ((Rep->Idr1 & (1U << 31)) != 0U) ? 0x10000U : 0x1000U;
    NumPages = 1U << (((Rep->Idr1 >> 28) & 0x7U) + 1U);
    NumCb    = Rep->Idr1 & 0xFFU;
    NumSmg   = Rep->Idr0 & 0xFFU;
    if (NumCb == 0U || NumCb > NP05J_APPS_SMMU_MAX_CB) {
      NumCb = NP05J_APPS_SMMU_MAX_CB;
    }
    if (NumSmg == 0U || NumSmg > NP05J_APPS_SMMU_MAX_SMR) {
      NumSmg = NP05J_APPS_SMMU_MAX_SMR;
    }
    Rep->PageSize = PageSize;
    Rep->NumPages = NumPages;
    Rep->NumCb    = NumCb;
    Rep->NumSmg   = NumSmg;

    Gr1Base = Base + (UINT64)PageSize;
    CbBase  = Base + (UINT64)NumPages * (UINT64)PageSize;

    for (i = 0; i < NumSmg; i++) {
      UINT32 Smr  = 0;
      UINT32 S2cr = 0;
      if (!FbSmmuProbeRead32 (Base + 0x800ULL + (UINT64)i * 4ULL, &Smr)) {
        Rep->SmrSnapshot[i] = NP05J_SMMU_PROBE_FAULT_VAL;
        continue;
      }
      FbSmmuProbeRead32 (Base + 0xC00ULL + (UINT64)i * 4ULL, &S2cr);
      Rep->SmrSnapshot[i]  = Smr;
      Rep->S2crSnapshot[i] = S2cr;

      if ((Smr & (1U << 31)) != 0U) {
        UINT32 Sid  = Smr & 0x7FFFU;
        UINT32 Mask = (Smr >> 16) & 0x7FFFU;
        Rep->ActiveSmrCount++;
        /* Match SM8750 Display handoff SMR (qcom,handoff-smrs = <0x800 0x02>) */
        if (((Sid & ~Mask) == (0x0800U & ~Mask)) && Rep->DisplaySmrIdx == 0xFFFFFFFFU) {
          Rep->DisplaySmrIdx  = i;
          Rep->DisplaySmrVal  = Smr;
          Rep->DisplayS2crVal = S2cr;
          if (((S2cr >> 16) & 0x3U) == 0U) {
            Rep->DisplayCbIdx = S2cr & 0xFFU;
          }
          Rep->Flags |= NP05J_SMMU_FLAG_DISPLAY_HANDOFF;
        }
      } else {
        Rep->FreeSmrCount++;
        if (UnusedSmrIdx == 0xFFFFFFFFU && i >= 6U && i <= 126U) {
          UnusedSmrIdx = i;
        }
      }
    }

    /* 3. Snapshot GR1 CBAR[0..NumCb-1] & CBA2R[0..NumCb-1] */
    BOOLEAN Gr1Ok = TRUE;
    for (i = 0; i < NumCb; i++) {
      UINT32 Cbar  = 0;
      UINT32 Cba2r = 0;
      if (!FbSmmuProbeRead32 (Gr1Base + 0x000ULL + (UINT64)i * 4ULL, &Cbar)) {
        Rep->CbarSnapshot[i] = NP05J_SMMU_PROBE_FAULT_VAL;
        Gr1Ok = FALSE;
        continue;
      }
      FbSmmuProbeRead32 (Gr1Base + 0x800ULL + (UINT64)i * 4ULL, &Cba2r);
      Rep->CbarSnapshot[i]  = Cbar;
      Rep->Cba2rSnapshot[i] = Cba2r;

      /* Exact HALIOMMUDxe.efi:0x1948 free HLOS CB rule:
       * type == 0 (S2) || type == 2 (S1 bypassed) || (type == 1 && vmid == 0xFF) */
      UINT32 Type = (Cbar >> 16) & 0x3U;
      UINT32 Vmid = Cbar & 0xFFU;
      if (Type == 0U || Type == 2U || (Type == 1U && Vmid == 0xFFU)) {
        FbMaskSetBit128 (Rep->CbFreeCbarMask, i);
      }
    }
    if (Gr1Ok) {
      Rep->Flags |= NP05J_SMMU_FLAG_GR1_READ_OK;
    }

    /* 4. Read CBn_SCTLR ONLY for free HLOS CBs + Display handoff CB (NEVER touch TZ/Hyp CBs!) */
    for (i = 0; i < NumCb; i++) {
      BOOLEAN IsFree    = FbMaskTestBit128 (Rep->CbFreeCbarMask, i);
      BOOLEAN IsDisplay = (i == Rep->DisplayCbIdx);
      UINT32  Sctlr     = 0;

      if (!IsFree && !IsDisplay) {
        continue;
      }
      if (FbSmmuProbeRead32 (CbBase + (UINT64)i * (UINT64)PageSize + 0x00ULL, &Sctlr)) {
        Rep->CbSctlrSnapshot[i] = Sctlr;
        FbMaskSetBit128 (Rep->CbReadOkMask, i);
        Rep->Flags |= NP05J_SMMU_FLAG_CB_READ_OK;
      } else {
        Rep->CbSctlrSnapshot[i] = NP05J_SMMU_PROBE_FAULT_VAL;
      }
    }

    /* 5. Per-CB non-destructive TTBR0_LO write-back/restore verification strictly inside APPS HLOS CB 6..82 */
    for (i = 6U; i < NumCb && i <= 82U; i++) {
      if (FbMaskTestBit128 (Rep->CbFreeCbarMask, i) &&
          FbMaskTestBit128 (Rep->CbReadOkMask, i) &&
          i != Rep->DisplayCbIdx &&
          (Rep->CbSctlrSnapshot[i] & 1U) == 0U)
      {
        UINT64 Ttbr0Addr = CbBase + (UINT64)i * (UINT64)PageSize + 0x20ULL;
        UINT32 Orig = 0;
        UINT32 Check = 0;
        if (FbSmmuProbeRead32 (Ttbr0Addr, &Orig)) {
          UINT32 Marker = Orig ^ 0x0000A000U;
          if (FbSmmuProbeWrite32 (Ttbr0Addr, Marker) &&
              FbSmmuProbeRead32 (Ttbr0Addr, &Check))
          {
            FbSmmuProbeWrite32 (Ttbr0Addr, Orig);
            if (Check == Marker) {
              FbMaskSetBit128 (Rep->CbWriteOkMask, i);
              Rep->Flags |= NP05J_SMMU_FLAG_CB_WRITE_OK;
              if (Rep->TestWriteCbIdx == 0xFFFFFFFFU) {
                Rep->TestWriteCbIdx = i;
              }
            }
          }
        }
      }
    }

    /* 6. Single unused SMR non-valid write-back/restore verification (VALID bit 31 = 0) */
    if (UnusedSmrIdx != 0xFFFFFFFFU) {
      UINT64 SmrAddr = Base + 0x800ULL + (UINT64)UnusedSmrIdx * 4ULL;
      UINT32 Orig = Rep->SmrSnapshot[UnusedSmrIdx];
      UINT32 Check = 0;
      UINT32 Marker = 0x000017F0U; /* VALID=0 -> zero live stream impact */
      Rep->TestWriteSmrIdx = UnusedSmrIdx;
      if (FbSmmuProbeWrite32 (SmrAddr, Marker) &&
          FbSmmuProbeRead32 (SmrAddr, &Check))
      {
        FbSmmuProbeWrite32 (SmrAddr, Orig);
        if ((Check & 0x7FFFU) == Marker) {
          Rep->Flags |= NP05J_SMMU_FLAG_SMR_WRITE_OK;
        }
      }
    }
  }

  mProbeActive  = FALSE;
  mProbeCpuArch = NULL;
  SmmuWriteDaifAsm (SavedDaif);
  if (SyncInstalled) {
    CpuArch->RegisterInterruptHandler (CpuArch, EXCEPT_AARCH64_SYNCHRONOUS_EXCEPTIONS, NULL);
  }
  if (SerrorInstalled) {
    CpuArch->RegisterInterruptHandler (CpuArch, EXCEPT_AARCH64_SERROR, NULL);
  }

  Rep->SyncFaultCount = mProbeSyncCount;
  Rep->SerrorCount    = mProbeSerrorCount;
  Rep->LastFaultEsr   = mProbeLastEsr;
  Rep->LastFaultAddr  = mProbeLastAddr;
  if (Rep->SyncFaultCount > 0U) {
    Rep->Flags |= NP05J_SMMU_FLAG_ANY_SYNC_FAULT;
  }
  if (Rep->SerrorCount > 0U) {
    Rep->Flags |= NP05J_SMMU_FLAG_ANY_SERROR;
  }

  /* Persist report in UEFI Runtime Variable L"Np05jSmmuProbeV1" for Windows Np05jSmmuv2 v5 */
  if (gRT != NULL && gRT->SetVariable != NULL) {
    Status = gRT->SetVariable (
                    L"Np05jSmmuProbeV1",
                    &mNp05jSmmuProbeVarGuid,
                    EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS,
                    sizeof (NP05J_SMMU_PROBE_REPORT),
                    Rep
                    );
    if (EFI_ERROR (Status)) {
      Status = gRT->SetVariable (
                      L"Np05jSmmuProbeV1",
                      &mNp05jSmmuProbeVarGuid,
                      EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS,
                      sizeof (NP05J_SMMU_PROBE_REPORT),
                      Rep
                      );
    }
  }

  FreeCbCount   = FbPopCount64 (Rep->CbFreeCbarMask[0]) + FbPopCount64 (Rep->CbFreeCbarMask[1]);
  ReadOkCbCount = FbPopCount64 (Rep->CbReadOkMask[0])   + FbPopCount64 (Rep->CbReadOkMask[1]);

  FbUiLog (
    "SMMU Probe: IDR0=%08x IDR1=%08x Flags=%02x FreeCB=%u ReadOK=%u Fault=%u/%u",
    Rep->Idr0, Rep->Idr1, Rep->Flags, FreeCbCount, ReadOkCbCount,
    Rep->SyncFaultCount, Rep->SerrorCount
    );
  FbQueueResponse ("INFOapps_smmu@0x15000000 Flags=0x%02x Var=%r", Rep->Flags, Status);
  FbQueueResponse ("INFOIDR0=0x%08x IDR1=0x%08x sCR0=0x%08x", Rep->Idr0, Rep->Idr1, Rep->Scr0);
  FbQueueResponse ("INFONumCB=%u NumSMG=%u PgSz=0x%x CB0=0x%llx", NumCb, NumSmg, PageSize, (unsigned long long)CbBase);
  FbQueueResponse ("INFOSMR Active=%u Free=%u WrOk=%u (idx=%u)",
    Rep->ActiveSmrCount, Rep->FreeSmrCount,
    (Rep->Flags & NP05J_SMMU_FLAG_SMR_WRITE_OK) ? 1U : 0U, Rep->TestWriteSmrIdx);
  FbQueueResponse ("INFOCB Free=%u ReadOK=%u WrOk=%u (idx=%u)",
    FreeCbCount, ReadOkCbCount,
    (Rep->Flags & NP05J_SMMU_FLAG_CB_WRITE_OK) ? 1U : 0U, Rep->TestWriteCbIdx);
  FbQueueResponse ("INFOCbFreeMask=0x%016llx_%016llx",
    (unsigned long long)Rep->CbFreeCbarMask[1], (unsigned long long)Rep->CbFreeCbarMask[0]);
  FbQueueResponse ("INFODispHandoff SMR=%u CB=%u Val=0x%08x",
    Rep->DisplaySmrIdx, Rep->DisplayCbIdx, Rep->DisplaySmrVal);
  for (i = 0; i < NumSmg; i++) {
    if ((Rep->SmrSnapshot[i] & (1U << 31)) != 0U) {
      FbQueueResponse ("INFOSMR[%u]=0x%08x S2CR=0x%08x",
        i, Rep->SmrSnapshot[i], Rep->S2crSnapshot[i]);
    }
  }
  FbQueueResponse ("INFOFaults Sync=%u SError=%u LastESR=0x%08x",
    Rep->SyncFaultCount, Rep->SerrorCount, Rep->LastFaultEsr);
  FbQueueResponse ("OKAY");

  FreePool (Rep);
}

/* ============================================================================
 * PCIe0 + WCN7861 Peach Telemetry Probe (`fastboot oem pcie-probe`)
 * ============================================================================ */
STATIC EFI_GUID mFbPcie0DiagGuid = {
  0x4E503035, 0x4A03, 0x5043, { 0x49, 0x45, 0x44, 0x49, 0x41, 0x47, 0x00, 0x01 }
};

typedef struct {
  UINT32  Version;
  UINT32  RailsFound;
  UINT32  RfClkAddr;
  UINT32  BtEnDone;
  UINT32  SleepClkCtl;
  UINT32  PciePowered;
  UINT32  PhyPowered;
  UINT32  CfgAhbOk;
  UINT32  MstrAxiOk;
  UINT32  SlvAxiOk;
  UINT32  PipeClkOk;
  UINT32  ClksOk;
  UINT32  TotalClks;
  UINT32  HalIommuErr;
  UINT32  InitLtssm;
  UINT32  PhyReady;
  UINT32  PcsStatus;
  UINT32  PostLtssm;
  UINT32  B0D0;
  UINT32  B0D1;
  UINT32  B1D0;
  UINT32  B1D1;
  UINT32  FailedClkMask;
  UINT32  ResetOkMask;
  UINT32  PipeMuxInit;
  UINT32  PipeMuxPost;
  UINT32  TcsrClkRef;
  UINT32  PipeCbcr;
  UINT32  PipeVote;
  UINT32  RcBar0Pre;
  UINT32  RcBar0Mask;
  UINT32  RcBar1Mask;
  UINT32  RcWinIo;
  UINT32  RcWinMem;
  UINT32  RcWinPref;
  UINT32  EpBar0Raw;
  UINT32  EpBar0Mask;
  UINT32  RcExpRomMask;
  UINT32  RcIntBrCtl;
  UINT32  RcExpCap;
  UINT32  RcSltCap;
  UINT32  EpBar0Assigned;
  UINT32  EpCmd;
  UINT32  GicdCtlr;
  UINT32  GicdTyper;
  UINT32  GicdIidr;
  UINT32  EpBar2Mask;
  UINT32  EpBar4Mask;
  UINT32  EpExpRomMask;
  UINT32  EpIntLinePin;
  UINT32  EpMsiCap;
  UINT32  EpMsixCap;
  UINT32  RcLnkSta;
  UINT32  EpLnkSta;
  UINT32  RcL1ssCtl1;
  UINT32  EpL1ssCtl1;
  UINT32  AspmL1Applied;
} FB_PCIE0_DIAG_PROTOCOL;

STATIC
VOID
FbHandlePcieProbe (
  VOID
  )
{
  EFI_STATUS              Status;
  FB_PCIE0_DIAG_PROTOCOL *Diag = NULL;

  Status = gBS->LocateProtocol (&mFbPcie0DiagGuid, NULL, (VOID **)&Diag);
  if (EFI_ERROR (Status) || Diag == NULL) {
    FbQueueResponse ("FAILNp05jPcie0Diag protocol not found (%r)", Status);
    return;
  }

  FbQueueResponse ("INFOPCIe0 v%u: Rails=%u/8 RfClk=0x%08x BtEn=%u Slp=0x%02x",
    Diag->Version, Diag->RailsFound, Diag->RfClkAddr, Diag->BtEnDone, Diag->SleepClkCtl);
  FbQueueResponse ("INFOGDSC Pcie=%u Phy=%u Clks=%u/%u Fail=0x%x Rst=0x%x",
    Diag->PciePowered, Diag->PhyPowered, Diag->ClksOk, Diag->TotalClks,
    Diag->FailedClkMask, Diag->ResetOkMask);
  FbQueueResponse ("INFOClk Cfg=%u Mstr=%u Slv=%u Pipe=%u Mux=0x%x->0x%x Iommu=%x",
    Diag->CfgAhbOk, Diag->MstrAxiOk, Diag->SlvAxiOk, Diag->PipeClkOk,
    Diag->PipeMuxInit, Diag->PipeMuxPost, Diag->HalIommuErr);
  FbQueueResponse ("INFOClkRef=0x%08x PipeCbcr=0x%08x Vote=0x%08x",
    Diag->TcsrClkRef, Diag->PipeCbcr, Diag->PipeVote);
  FbQueueResponse ("INFOLink Init=0x%08x PhyRdy=%u PCS=0x%08x",
    Diag->InitLtssm, Diag->PhyReady, Diag->PcsStatus);
  FbQueueResponse ("INFOLink PostLTSSM=0x%08x (L0=%u)",
    Diag->PostLtssm, ((Diag->PostLtssm & 0x3FU) == 0x11U) ? 1U : 0U);
  FbQueueResponse ("INFOECAM B0D0=0x%08x B0D1=0x%08x",
    Diag->B0D0, Diag->B0D1);
  FbQueueResponse ("INFOECAM B1D0=0x%08x B1D1=0x%08x",
    Diag->B1D0, Diag->B1D1);
  if (Diag->Version >= 4U) {
    FbQueueResponse ("INFORC BAR0Pre=0x%08x Mask0=0x%08x Mask1=0x%08x",
      Diag->RcBar0Pre, Diag->RcBar0Mask, Diag->RcBar1Mask);
    FbQueueResponse ("INFORC Win IO=0x%08x Mem=0x%08x Pref=0x%08x",
      Diag->RcWinIo, Diag->RcWinMem, Diag->RcWinPref);
    FbQueueResponse ("INFOEP BAR0Raw=0x%08x Mask=0x%08x",
      Diag->EpBar0Raw, Diag->EpBar0Mask);
  }
  if (Diag->Version >= 5U) {
    FbQueueResponse ("INFORC RomMask=0x%08x IntBrCtl=0x%08x",
      Diag->RcExpRomMask, Diag->RcIntBrCtl);
    FbQueueResponse ("INFORC ExpCap=0x%08x SltCap=0x%08x",
      Diag->RcExpCap, Diag->RcSltCap);
    FbQueueResponse ("INFOEP BAR0Set=0x%08x Cmd=0x%08x",
      Diag->EpBar0Assigned, Diag->EpCmd);
  }
  if (Diag->Version >= 6U) {
    FbQueueResponse ("INFOGICD Ctlr=0x%08x Typer=0x%08x Iidr=0x%08x",
      Diag->GicdCtlr, Diag->GicdTyper, Diag->GicdIidr);
    FbQueueResponse ("INFOEP BAR2M=0x%08x BAR4M=0x%08x RomM=0x%08x",
      Diag->EpBar2Mask, Diag->EpBar4Mask, Diag->EpExpRomMask);
    FbQueueResponse ("INFOEP IntLP=0x%08x Msi=0x%08x Msix=0x%08x",
      Diag->EpIntLinePin, Diag->EpMsiCap, Diag->EpMsixCap);
  }
  if (Diag->Version >= 7U) {
    FbQueueResponse ("INFOLink RC_LS=0x%08x EP_LS=0x%08x L1SS=%08x/%08x AspmL1=%u",
      Diag->RcLnkSta, Diag->EpLnkSta, Diag->RcL1ssCtl1, Diag->EpL1ssCtl1, Diag->AspmL1Applied);
  }
  FbQueueResponse ("OKAY");
}

STATIC
VOID
FbHandleGicProbe (
  VOID
  )
{
  volatile UINT32 *Gicd  = (volatile UINT32 *)(UINTN)0x16000000ULL;
  volatile UINT32 *Gits  = (volatile UINT32 *)(UINTN)0x16040000ULL;
  volatile UINT64 *Gits64 = (volatile UINT64 *)(UINTN)0x16040000ULL;
  volatile UINT32 *Gicr  = (volatile UINT32 *)(UINTN)0x16080000ULL;
  volatile UINT64 *Gicr64 = (volatile UINT64 *)(UINTN)0x16080000ULL;

  FbQueueResponse ("INFOGICD Ctlr=0x%08x Typer=0x%08x Iidr=0x%08x",
    Gicd[0], Gicd[1], Gicd[2]);
  FbQueueResponse ("INFOGICR0 Ctlr=0x%08x Iidr=0x%08x Typer=0x%016lx",
    Gicr[0], Gicr[1], Gicr64[1]);
  FbQueueResponse ("INFOGICR0 Prop=0x%016lx Pend=0x%016lx",
    Gicr64[0x70 / 8], Gicr64[0x78 / 8]);
  FbQueueResponse ("INFOGITS Ctlr=0x%08x Iidr=0x%08x Typer=0x%016lx",
    Gits[0], Gits[1], Gits64[1]);
  FbQueueResponse ("INFOGITS Cbaser=0x%016lx Baser0=0x%016lx",
    Gits64[0x80 / 8], Gits64[0x100 / 8]);
  FbQueueResponse ("INFOGITS Baser1=0x%016lx Baser2=0x%016lx",
    Gits64[0x108 / 8], Gits64[0x110 / 8]);
  FbQueueResponse ("OKAY");
}

STATIC
VOID
FbHandleMbiTest (
  VOID
  )
{
  FbQueueResponse ("INFO0x16010000 GICv2m absent in Gunyah EL2 (unmapped); disabled for EL1 safety");
  FbQueueResponse ("OKAY");
  return;
}

/* ============================================================================
 * Touch Hardware & Live SPI4 Probe (`fastboot oem touch-probe`)
 * ============================================================================ */
STATIC inline UINT32 FbMmioRead32 (UINTN Addr) {
  return *(volatile UINT32 *)Addr;
}
STATIC inline VOID FbMmioWrite32 (UINTN Addr, UINT32 Val) {
  *(volatile UINT32 *)Addr = Val;
}

STATIC
VOID
FbTouchGpioSpiXfer (
  IN  BOOLEAN      Cpha,
  IN  CONST UINT8 *Tx,
  OUT UINT8       *Rx,
  IN  UINTN        Len
  )
{
  UINTN  i;
  INTN   b;
  UINT32 Sample;
  UINT8  OutB, InB;

  /* GPIO48=MISO(0xF130000), 49=MOSI(+0x1000), 50=CLK(+0x2000), 51=CS0(+0x3000) */
  FbMmioWrite32 (0x0F133004U, 2U); /* CS HIGH */
  FbMmioWrite32 (0x0F132004U, 0U); /* CLK LOW (CPOL=0) */
  FbMmioWrite32 (0x0F131004U, 2U); /* MOSI HIGH */
  FbMmioWrite32 (0x0F130000U, 0x00000081U); /* MISO IN PD 6mA */
  FbMmioWrite32 (0x0F131000U, 0x00000280U); /* MOSI OUT 6mA */
  FbMmioWrite32 (0x0F132000U, 0x00000280U); /* CLK OUT 6mA */
  FbMmioWrite32 (0x0F133000U, 0x00000283U); /* CS0 OUT PU 6mA */
  gBS->Stall (10);

  /* Assert CS0 LOW + 12 us setup (dtbo spi-cs-setup-ns = 11000) */
  FbMmioWrite32 (0x0F133004U, 0U);
  gBS->Stall (12);

  for (i = 0; i < Len; i++) {
    OutB = (Tx != NULL) ? Tx[i] : 0xFFU;
    InB  = 0U;
    for (b = 7; b >= 0; b--) {
      UINT32 Mosi = ((OutB >> b) & 1U) ? 2U : 0U;
      if (!Cpha) {
        FbMmioWrite32 (0x0F131004U, Mosi);
        gBS->Stall (2);
        FbMmioWrite32 (0x0F132004U, 2U);
        gBS->Stall (2);
        Sample = FbMmioRead32 (0x0F130004U) & 1U;
        InB = (UINT8)((InB << 1) | Sample);
        FbMmioWrite32 (0x0F132004U, 0U);
        gBS->Stall (2);
      } else {
        FbMmioWrite32 (0x0F132004U, 2U);
        FbMmioWrite32 (0x0F131004U, Mosi);
        gBS->Stall (2);
        FbMmioWrite32 (0x0F132004U, 0U);
        gBS->Stall (2);
        Sample = FbMmioRead32 (0x0F130004U) & 1U;
        InB = (UINT8)((InB << 1) | Sample);
      }
    }
    if (Rx != NULL) {
      Rx[i] = InB;
    }
  }

  gBS->Stall (2);
  FbMmioWrite32 (0x0F132004U, 0U);
  FbMmioWrite32 (0x0F133004U, 2U);
  gBS->Stall (5);
}

STATIC
VOID
FbHandleTouchProbe (
  VOID
  )
{
  UINT32 FwRev   = FbMmioRead32 (0x00A90068U);
  UINT32 IfDis   = FbMmioRead32 (0x00A90064U);
  UINT32 G48Init = FbMmioRead32 (0x0F130000U);
  UINT32 G51Init = FbMmioRead32 (0x0F133000U);
  UINT32 G161Cfg = FbMmioRead32 (0x0F1A1000U);
  UINT32 G162Cfg = FbMmioRead32 (0x0F1A2000U);
  UINT32 IrqPre  = FbMmioRead32 (0x0F1A2004U) & 1U;
  UINT32 IrqPost;
  UINT8  TcmIdCmd[4]  = { 0x02U, 0x00U, 0x00U, 0x5AU }; /* IDENTIFY seq=1 (also no-CRC 0x5A) */
  UINT8  TcmGetCmd[4] = { 0x0AU, 0x00U, 0x00U, 0x54U }; /* GET_REPORT seq=1 */
  UINT8  RxRaw[8]     = { 0 };
  UINT8  RxTcm[8]     = { 0 };
  UINT8  HmxTx[11]    = { 0xF3U, 0x30U, 0x00U, 0, 0, 0, 0, 0, 0, 0, 0 };
  UINT8  HmxRx[11]    = { 0 };

  /* Pulse Reset GPIO161 LOW 20ms -> HIGH 220ms */
  FbMmioWrite32 (0x0F1A2000U, 0x000000C3U);
  FbMmioWrite32 (0x0F1A1004U, 0U);
  FbMmioWrite32 (0x0F1A1000U, 0x000002C3U);
  gBS->Stall (20000);
  FbMmioWrite32 (0x0F1A1004U, 2U);
  gBS->Stall (220000);
  IrqPost = FbMmioRead32 (0x0F1A2004U) & 1U;

  /* 1. Raw Mode 0 read (power-on TCM v1/v2 report) */
  FbTouchGpioSpiXfer (FALSE, TcmGetCmd, NULL, 4);
  gBS->Stall (5000);
  FbTouchGpioSpiXfer (FALSE, NULL, RxRaw, 8);

  /* 2. TCM v2 IDENTIFY (Mode 0) */
  FbTouchGpioSpiXfer (FALSE, TcmIdCmd, NULL, 4);
  gBS->Stall (5000);
  FbTouchGpioSpiXfer (FALSE, NULL, RxTcm, 8);

  /* 3. Himax SPI Mode 1 (CPHA=1) reg 0x30 read */
  FbTouchGpioSpiXfer (TRUE, HmxTx, HmxRx, 11);

  /* Restore GPIO48..51 to QUP1_SE4 SPI4 FUNC=1 (0x85) */
  FbMmioWrite32 (0x0F130000U, 0x00000085U);
  FbMmioWrite32 (0x0F131000U, 0x00000085U);
  FbMmioWrite32 (0x0F132000U, 0x00000085U);
  FbMmioWrite32 (0x0F133000U, 0x00000085U);

  FbQueueResponse ("INFOTouch SE4 FW=0x%08x IfDis=0x%08x", FwRev, IfDis);
  FbQueueResponse ("INFOGPIO 48=0x%x 51=0x%x 161=0x%x 162=0x%x",
    G48Init, G51Init, G161Cfg, G162Cfg);
  FbQueueResponse ("INFOIRQ162 pre=%u post=%u (0=ATTN active)", IrqPre, IrqPost);
  FbQueueResponse ("INFOTCM_GET=%02x %02x %02x %02x %02x %02x %02x %02x",
    RxRaw[0], RxRaw[1], RxRaw[2], RxRaw[3], RxRaw[4], RxRaw[5], RxRaw[6], RxRaw[7]);
  FbQueueResponse ("INFOTCM_ID =%02x %02x %02x %02x %02x %02x %02x %02x",
    RxTcm[0], RxTcm[1], RxTcm[2], RxTcm[3], RxTcm[4], RxTcm[5], RxTcm[6], RxTcm[7]);
  FbQueueResponse ("INFOHMX_30 =%02x %02x %02x %02x %02x %02x %02x %02x",
    HmxRx[3], HmxRx[4], HmxRx[5], HmxRx[6], HmxRx[7], HmxRx[8], HmxRx[9], HmxRx[10]);
  FbQueueResponse ("OKAY");
}

/* ============================================================================
 * WCN7861 "Peach" Bluetooth HSUART14 (QUPv3_2 SE6 @ 0x00898000, GSIV 493)
 * Safe Exception-Guarded Hardware Probe (`fastboot oem bt-probe`) &
 * Live DSDT BTEN Runtime Toggle (`fastboot oem bt-enable` / `bt-disable`)
 * ============================================================================ */
#define NP05J_QUP2_SE6_BASE       0x00898000ULL
#define NP05J_QUP2_S6_CBCR        0x0011E76CULL /* GCC_CLK_CTL_REG (0x00110000) + 0xE76C (DALSys 0x33378 + ClockDxe 0x31a58) */
#define NP05J_QUP2_S6_RCG         0x0011E77CULL /* GCC_CLK_CTL_REG (0x00110000) + 0xE77C (ClockDxe 0x347f8) */
#define NP05J_QUP2_VOTE_REG       0x00152010ULL /* GCC_CLK_CTL_REG (0x00110000) + 0x42010 (BIT10 = 0x400) */
#define NP05J_BTEN_OFF_VAL        0x42544F46U /* 'BTOF' */
#define NP05J_BTEN_ON_VAL         0x42544F4EU /* 'BTON' */

STATIC
VOID
FbBtEnsureClocksAndPins (
  OUT UINT32  *GetMaskOut,
  OUT UINT32  *EnMaskOut,
  OUT UINT32  *OnMaskOut,
  OUT UINT32  *S6FreqOut
  )
{
  STATIC CONST CHAR8 * CONST kQup2Se6Clks[5] = {
    "gcc_qupv3_wrap_2_m_ahb_clk",
    "gcc_qupv3_wrap_2_s_ahb_clk",
    "gcc_qupv3_wrap2_core_clk",
    "gcc_qupv3_wrap2_core_2x_clk",
    "gcc_qupv3_wrap2_s6_clk"
  };
  EFI_CLOCK_PROTOCOL *Clock   = NULL;
  UINT32              GetMask = 0;
  UINT32              EnMask  = 0;
  UINT32              OnMask  = 0;
  UINT32              S6Freq  = 0;
  UINTN               Idx;

  /* Mux TLMM GPIO 24..27 -> qup2_se6_l0..l3 (FUNC=1, 2mA: CTS=none, RTS=pd, TX=pu, RX=none) */
  FbMmioWrite32 (0x0F118000U, 0x00000004U); /* GPIO 24: CTS */
  FbMmioWrite32 (0x0F119000U, 0x00000005U); /* GPIO 25: RTS */
  FbMmioWrite32 (0x0F11A000U, 0x00000007U); /* GPIO 26: TX  */
  FbMmioWrite32 (0x0F11B000U, 0x00000004U); /* GPIO 27: RX  */

  if (!EFI_ERROR (gBS->LocateProtocol (&gEfiClockProtocolGuid, NULL, (VOID **)&Clock)) && Clock != NULL) {
    for (Idx = 0; Idx < 5U; Idx++) {
      UINTN   ClkId = 0;
      BOOLEAN IsOn  = FALSE;
      if (!EFI_ERROR (Clock->GetClockID (Clock, kQup2Se6Clks[Idx], &ClkId))) {
        GetMask |= (1U << Idx);
        if (Idx == 4U && Clock->SetClockFreqHz != NULL) {
          (VOID)Clock->SetClockFreqHz (Clock, ClkId, 7372800U, EFI_CLOCK_FREQUENCY_HZ_CLOSEST, &S6Freq);
        }
        if (!EFI_ERROR (Clock->EnableClock (Clock, ClkId))) {
          EnMask |= (1U << Idx);
        }
        if (Clock->IsClockOn != NULL && !EFI_ERROR (Clock->IsClockOn (Clock, ClkId, &IsOn)) && IsOn) {
          OnMask |= (1U << Idx);
        }
      }
    }
  }

  if (GetMaskOut != NULL) { *GetMaskOut = GetMask; }
  if (EnMaskOut  != NULL) { *EnMaskOut  = EnMask;  }
  if (OnMaskOut  != NULL) { *OnMaskOut  = OnMask;  }
  if (S6FreqOut  != NULL) { *S6FreqOut  = S6Freq;  }
}

STATIC
BOOLEAN
FbBtSetRcgSafe (
  IN  UINT16   SrcSel,
  IN  UINT16   HidDiv,
  IN  UINT16   MVal,
  IN  UINT16   NVal,
  OUT UINT32  *CmdAfterOut,
  OUT UINT32  *CfgAfterOut
  )
{
  UINT32 OldCfg = 0;
  UINT32 Cfg    = (((UINT32)(SrcSel & 0x7U)) << 8) | ((UINT32)(HidDiv & 0x1FU));
  UINT32 Cmd    = 0;
  UINTN  Try;

  if (!FbSmmuProbeRead32 (NP05J_QUP2_S6_RCG + 0x04ULL, &OldCfg)) {
    return FALSE;
  }
  /* Match ClockDxe.efi 0xfc9c..0xfd44 RMW: clear SRC_DIV/SRC_SEL/MODE/HW_CLK_CTRL, set HW_CLK_CTRL (BIT20) */
  Cfg |= (OldCfg & 0xFFEFC8E0U) | 0x00100000U;

  if (NVal > 0U && MVal > 0U && NVal > MVal) {
    UINT32 NReg = (~(UINT32)(NVal - MVal)) & 0xFFFFU;
    UINT32 DReg = (~(UINT32)NVal) & 0xFFFFU;
    Cfg |= (2U << 12); /* Dual-Edge M/N mode */
    if (!FbSmmuProbeWrite32 (NP05J_QUP2_S6_RCG + 0x08ULL, (UINT32)MVal) ||
        !FbSmmuProbeWrite32 (NP05J_QUP2_S6_RCG + 0x0CULL, NReg) ||
        !FbSmmuProbeWrite32 (NP05J_QUP2_S6_RCG + 0x10ULL, DReg)) {
      return FALSE;
    }
  } else {
    if (!FbSmmuProbeWrite32 (NP05J_QUP2_S6_RCG + 0x08ULL, 0U) ||
        !FbSmmuProbeWrite32 (NP05J_QUP2_S6_RCG + 0x0CULL, 0U) ||
        !FbSmmuProbeWrite32 (NP05J_QUP2_S6_RCG + 0x10ULL, 0U)) {
      return FALSE;
    }
  }

  if (!FbSmmuProbeWrite32 (NP05J_QUP2_S6_RCG + 0x04ULL, Cfg) ||
      !FbSmmuProbeRead32  (NP05J_QUP2_S6_RCG + 0x00ULL, &Cmd) ||
      !FbSmmuProbeWrite32 (NP05J_QUP2_S6_RCG + 0x00ULL, Cmd | 1U)) {
    return FALSE;
  }

  for (Try = 0; Try < 200U; Try++) {
    if (!FbSmmuProbeRead32 (NP05J_QUP2_S6_RCG + 0x00ULL, &Cmd)) {
      return FALSE;
    }
    if ((Cmd & 1U) == 0U) {
      break;
    }
    gBS->Stall (2);
  }

  if (CmdAfterOut != NULL) { *CmdAfterOut = Cmd; }
  if (CfgAfterOut != NULL) { (VOID)FbSmmuProbeRead32 (NP05J_QUP2_S6_RCG + 0x04ULL, CfgAfterOut); }
  return ((Cmd & 1U) == 0U);
}

STATIC
VOID
FbBtQuiesceUartSafe (
  VOID
  )
{
  UINT32 StatusReg = 0;
  UINT32 RxStat    = 0;
  UINT32 Dummy     = 0;
  UINTN  i;

  if (!FbSmmuProbeRead32 (NP05J_QUP2_SE6_BASE + 0x040ULL, &StatusReg)) {
    return;
  }

  /* Mask all M/S IRQs first */
  (VOID)FbSmmuProbeWrite32 (NP05J_QUP2_SE6_BASE + 0x620ULL, 0xFFFFFFFFU); /* M_IRQ_EN_CLEAR */
  (VOID)FbSmmuProbeWrite32 (NP05J_QUP2_SE6_BASE + 0x650ULL, 0xFFFFFFFFU); /* S_IRQ_EN_CLEAR */

  /* Cancel/abort any active Master command (bit 0) */
  if ((StatusReg & 0x1U) != 0U) {
    (VOID)FbSmmuProbeWrite32 (NP05J_QUP2_SE6_BASE + 0x604ULL, 4U); /* M_GENI_CMD_CANCEL */
    for (i = 0; i < 100U; i++) {
      gBS->Stall (100);
      if (FbSmmuProbeRead32 (NP05J_QUP2_SE6_BASE + 0x040ULL, &StatusReg) && (StatusReg & 0x1U) == 0U) {
        break;
      }
    }
    if ((StatusReg & 0x1U) != 0U) {
      (VOID)FbSmmuProbeWrite32 (NP05J_QUP2_SE6_BASE + 0x604ULL, 2U); /* M_GENI_CMD_ABORT */
      gBS->Stall (1000);
    }
  }

  /* Cancel/abort any active Secondary command (bit 12) */
  if (FbSmmuProbeRead32 (NP05J_QUP2_SE6_BASE + 0x040ULL, &StatusReg) && (StatusReg & 0x1000U) != 0U) {
    (VOID)FbSmmuProbeWrite32 (NP05J_QUP2_SE6_BASE + 0x634ULL, 4U); /* S_GENI_CMD_CANCEL */
    for (i = 0; i < 100U; i++) {
      gBS->Stall (100);
      if (FbSmmuProbeRead32 (NP05J_QUP2_SE6_BASE + 0x040ULL, &StatusReg) && (StatusReg & 0x1000U) == 0U) {
        break;
      }
    }
    if ((StatusReg & 0x1000U) != 0U) {
      (VOID)FbSmmuProbeWrite32 (NP05J_QUP2_SE6_BASE + 0x634ULL, 2U); /* S_GENI_CMD_ABORT */
      gBS->Stall (1000);
    }
  }

  /* Drain any stale RX FIFO words */
  for (i = 0; i < 64U; i++) {
    if (!FbSmmuProbeRead32 (NP05J_QUP2_SE6_BASE + 0x804ULL, &RxStat) || (RxStat & 0x01FFFFFFU) == 0U) {
      break;
    }
    (VOID)FbSmmuProbeRead32 (NP05J_QUP2_SE6_BASE + 0x780ULL, &Dummy);
  }

  /* Clear all M/S/DMA IRQ pending bits & clear GICD pending bit for GSIV 493 (word 15 bit 13) */
  (VOID)FbSmmuProbeWrite32 (NP05J_QUP2_SE6_BASE + 0x618ULL, 0xFFFFFFFFU); /* M_IRQ_CLEAR */
  (VOID)FbSmmuProbeWrite32 (NP05J_QUP2_SE6_BASE + 0x648ULL, 0xFFFFFFFFU); /* S_IRQ_CLEAR */
  (VOID)FbSmmuProbeWrite32 (NP05J_QUP2_SE6_BASE + 0x258ULL, 0U);          /* DMA_MODE_EN = 0 */
  (VOID)FbSmmuProbeWrite32 (0x16000280ULL + (15ULL * 4ULL), (1U << 13));  /* GICD_ICPENDR[15] GSIV 493 */
}

STATIC
UINTN
FbBtGeniTxRxSafe (
  IN  CONST UINT8  *TxBuf,
  IN  UINTN         TxLen,
  OUT UINT8        *RxBuf,
  IN  UINTN         RxMax,
  IN  UINTN         WaitMs
  )
{
  UINT32 Words;
  UINT32 WordVal;
  UINT32 Stat;
  UINT32 RxStat;
  UINTN  i;
  UINTN  RxGot = 0;
  UINTN  IdleMs = 0;
  UINTN  ElapsedMs;

  if (TxBuf != NULL && TxLen > 0U) {
    /* Clear M_IRQ and start UART_START_TX (0x08000000) */
    (VOID)FbSmmuProbeWrite32 (NP05J_QUP2_SE6_BASE + 0x618ULL, 0xFFFFFFFFU);
    (VOID)FbSmmuProbeWrite32 (NP05J_QUP2_SE6_BASE + 0x270ULL, (UINT32)TxLen);
    (VOID)FbSmmuProbeWrite32 (NP05J_QUP2_SE6_BASE + 0x600ULL, 0x08000000U);

    Words = (UINT32)((TxLen + 3U) / 4U);
    for (i = 0; i < Words; i++) {
      UINTN b;
      WordVal = 0;
      for (b = 0; b < 4U; b++) {
        UINTN idx = i * 4U + b;
        if (idx < TxLen) {
          WordVal |= ((UINT32)TxBuf[idx]) << (b * 8U);
        }
      }
      (VOID)FbSmmuProbeWrite32 (NP05J_QUP2_SE6_BASE + 0x700ULL, WordVal);
    }

    /* Wait up to 40 ms for TX command done (M_IRQ bit 0) */
    for (i = 0; i < 400U; i++) {
      gBS->Stall (100);
      if (FbSmmuProbeRead32 (NP05J_QUP2_SE6_BASE + 0x610ULL, &Stat) && (Stat & 1U) != 0U) {
        (VOID)FbSmmuProbeWrite32 (NP05J_QUP2_SE6_BASE + 0x618ULL, Stat);
        break;
      }
    }
  }

  /* Poll RX FIFO for response bytes (packing 4 bytes/word, little-endian) */
  for (ElapsedMs = 0; ElapsedMs < WaitMs; ElapsedMs++) {
    BOOLEAN GotAnyThisMs = FALSE;
    while (RxGot < RxMax) {
      UINT32 Wc, ValidBytes;
      if (!FbSmmuProbeRead32 (NP05J_QUP2_SE6_BASE + 0x804ULL, &RxStat)) {
        return RxGot;
      }
      Wc = RxStat & 0x01FFFFFFU;
      if (Wc == 0U) {
        break;
      }
      if (!FbSmmuProbeRead32 (NP05J_QUP2_SE6_BASE + 0x780ULL, &WordVal)) {
        return RxGot;
      }
      if (Wc == 1U && (RxStat & (1U << 31)) != 0U) {
        ValidBytes = (RxStat >> 28) & 0x7U;
        if (ValidBytes == 0U || ValidBytes > 4U) {
          ValidBytes = 4U;
        }
      } else {
        ValidBytes = 4U;
      }
      for (i = 0; i < ValidBytes && RxGot < RxMax; i++) {
        RxBuf[RxGot++] = (UINT8)((WordVal >> (i * 8U)) & 0xFFU);
      }
      GotAnyThisMs = TRUE;
    }

    /* Clear stale S_IRQ so GENI updates RX_LAST_VALID cleanly */
    if (FbSmmuProbeRead32 (NP05J_QUP2_SE6_BASE + 0x640ULL, &Stat) && Stat != 0U) {
      (VOID)FbSmmuProbeWrite32 (NP05J_QUP2_SE6_BASE + 0x648ULL, Stat);
    }

    if (GotAnyThisMs) {
      IdleMs = 0;
    } else if (RxGot > 0U) {
      IdleMs++;
      if (IdleMs >= 25U) {
        break;
      }
    }
    gBS->Stall (1000);
  }

  return RxGot;
}

STATIC
VOID
FbFormatHexPreview (
  OUT CHAR8        *Out,
  IN  UINTN         OutSize,
  IN  CONST UINT8  *Buf,
  IN  UINTN         Len,
  IN  UINTN         MaxBytes
  )
{
  UINTN i;
  UINTN Pos = 0;
  UINTN Show = (Len < MaxBytes) ? Len : MaxBytes;

  if (OutSize == 0U) {
    return;
  }
  Out[0] = '\0';
  for (i = 0; i < Show && (Pos + 3U) < OutSize; i++) {
    Pos += AsciiSPrint (Out + Pos, OutSize - Pos, "%a%02x", (i > 0U) ? " " : "", Buf[i]);
  }
}

STATIC
VOID
FbHandleBtProbe (
  VOID
  )
{
  EFI_STATUS              Status;
  EFI_CPU_ARCH_PROTOCOL  *CpuArch         = NULL;
  FB_PCIE0_DIAG_PROTOCOL *PcieDiag        = NULL;
  BOOLEAN                 SyncInstalled   = FALSE;
  BOOLEAN                 SerrorInstalled = FALSE;
  UINT64                  SavedDaif       = 0ULL;
  UINT32                  GetMask = 0, EnMask = 0, OnMask = 0, S6Freq = 0;
  UINT32                  Cbcr = 0xDEADFA07U, Vote = 0xDEADFA07U;
  UINT32                  RcgCmd0 = 0xDEADFA07U, RcgCfg0 = 0xDEADFA07U;
  UINT32                  RcgM0 = 0xDEADFA07U, RcgN0 = 0xDEADFA07U, RcgD0 = 0xDEADFA07U;
  UINT32                  RcgCmd48 = 0, RcgCfg48 = 0, RcgCmd7M = 0;
  BOOLEAN                 RcgTestOk = FALSE;
  UINT32                  FwRev = 0xDEADFA07U, GeniStat = 0xDEADFA07U;
  UINT32                  HwP0 = 0xDEADFA07U, HwP1 = 0xDEADFA07U;
  UINT32                  MIrqS = 0xDEADFA07U, MIrqE = 0xDEADFA07U;
  UINT32                  SIrqS = 0xDEADFA07U, SIrqE = 0xDEADFA07U;
  UINT32                  DmaEn = 0xDEADFA07U, Ios = 0xDEADFA07U;
  UINT32                  G16In, G18In, G24Cfg, G25Cfg, G26Cfg, G27Cfg;
  UINT32                  G24In, G25In, G26In, G27In;
  UINT8                   HciRstCmd[4]  = { 0x01U, 0x03U, 0x0CU, 0x00U };
  UINT8                   EdlVerCmd[5]  = { 0x01U, 0x00U, 0xFCU, 0x01U, 0x19U };
  UINT8                   RxRst[24];
  UINT8                   RxEdl[32];
  UINTN                   RstLen = 0, EdlLen = 0;
  BOOLEAN                 UsedNoCts = FALSE;
  CHAR8                   HexBuf[64];

  Status = gBS->LocateProtocol (&gEfiCpuArchProtocolGuid, NULL, (VOID **)&CpuArch);
  if (EFI_ERROR (Status) || CpuArch == NULL) {
    FbQueueResponse ("FAILCpuArchProtocol unavailable (%r)", Status);
    return;
  }

  (VOID)gBS->LocateProtocol (&mFbPcie0DiagGuid, NULL, (VOID **)&PcieDiag);
  FbBtEnsureClocksAndPins (&GetMask, &EnMask, &OnMask, &S6Freq);

  /* Snapshot TLMM GPIOs: 16=WLAN_EN, 18=SW_CTRL, 24..27=CTS/RTS/TX/RX */
  G16In  = FbMmioRead32 (0x0F110004U) & 3U;
  G18In  = FbMmioRead32 (0x0F112004U) & 3U;
  G24Cfg = FbMmioRead32 (0x0F118000U);
  G25Cfg = FbMmioRead32 (0x0F119000U);
  G26Cfg = FbMmioRead32 (0x0F11A000U);
  G27Cfg = FbMmioRead32 (0x0F11B000U);
  G24In  = FbMmioRead32 (0x0F118004U) & 1U;
  G25In  = FbMmioRead32 (0x0F119004U) & 1U;
  G26In  = FbMmioRead32 (0x0F11A004U) & 1U;
  G27In  = FbMmioRead32 (0x0F11B004U) & 1U;

  mProbeSyncCount   = 0;
  mProbeSerrorCount = 0;
  mProbeLastEsr     = 0;
  mProbeLastAddr    = 0;
  mProbeActive      = TRUE;
  mProbeCpuArch     = CpuArch;

  Status = CpuArch->RegisterInterruptHandler (CpuArch, EXCEPT_AARCH64_SYNCHRONOUS_EXCEPTIONS, FbSmmuSyncHandler);
  if (Status == EFI_ALREADY_STARTED) {
    CpuArch->RegisterInterruptHandler (CpuArch, EXCEPT_AARCH64_SYNCHRONOUS_EXCEPTIONS, NULL);
    Status = CpuArch->RegisterInterruptHandler (CpuArch, EXCEPT_AARCH64_SYNCHRONOUS_EXCEPTIONS, FbSmmuSyncHandler);
  }
  SyncInstalled = !EFI_ERROR (Status);

  Status = CpuArch->RegisterInterruptHandler (CpuArch, EXCEPT_AARCH64_SERROR, FbSmmuSerrorHandler);
  if (Status == EFI_ALREADY_STARTED) {
    CpuArch->RegisterInterruptHandler (CpuArch, EXCEPT_AARCH64_SERROR, NULL);
    Status = CpuArch->RegisterInterruptHandler (CpuArch, EXCEPT_AARCH64_SERROR, FbSmmuSerrorHandler);
  }
  SerrorInstalled = !EFI_ERROR (Status);

  if (!SyncInstalled || !SerrorInstalled) {
    mProbeActive  = FALSE;
    mProbeCpuArch = NULL;
    if (SyncInstalled) {
      CpuArch->RegisterInterruptHandler (CpuArch, EXCEPT_AARCH64_SYNCHRONOUS_EXCEPTIONS, NULL);
    }
    if (SerrorInstalled) {
      CpuArch->RegisterInterruptHandler (CpuArch, EXCEPT_AARCH64_SERROR, NULL);
    }
    FbQueueResponse ("FAILBT probe exception handler install failed");
    return;
  }

  SavedDaif = SmmuReadDaifAsm ();
  ArmEnableAsynchronousAbort ();

  /* 1. Safely probe GCC QUP2_S6 CBCR/Vote/RCG registers */
  {
    UINT32 PreGccFaults = mProbeSyncCount + mProbeSerrorCount;
    BOOLEAN GccOk;
    UINT32 PreSe6Faults;
    UINT32 PostMIrqS = 0, PostMIrqE = 0, PostSIrqS = 0, PostSIrqE = 0;

    (VOID)FbSmmuProbeRead32 (NP05J_QUP2_S6_CBCR, &Cbcr);
    (VOID)FbSmmuProbeRead32 (NP05J_QUP2_VOTE_REG, &Vote);
    (VOID)FbSmmuProbeRead32 (NP05J_QUP2_S6_RCG + 0x00ULL, &RcgCmd0);
    (VOID)FbSmmuProbeRead32 (NP05J_QUP2_S6_RCG + 0x04ULL, &RcgCfg0);
    (VOID)FbSmmuProbeRead32 (NP05J_QUP2_S6_RCG + 0x08ULL, &RcgM0);
    (VOID)FbSmmuProbeRead32 (NP05J_QUP2_S6_RCG + 0x0CULL, &RcgN0);
    (VOID)FbSmmuProbeRead32 (NP05J_QUP2_S6_RCG + 0x10ULL, &RcgD0);
    GccOk = ((mProbeSyncCount + mProbeSerrorCount) == PreGccFaults);

    /* 2. Safely probe QUP2_SE6 (0x00898000) GENI registers BEFORE clearing sticky IRQs */
    PreSe6Faults = mProbeSyncCount + mProbeSerrorCount;
    if (OnMask == 0x1FU &&
        FbSmmuProbeRead32 (NP05J_QUP2_SE6_BASE + 0x068ULL, &FwRev) &&
        FbSmmuProbeRead32 (NP05J_QUP2_SE6_BASE + 0x040ULL, &GeniStat))
    {
      (VOID)FbSmmuProbeRead32 (NP05J_QUP2_SE6_BASE + 0xE24ULL, &HwP0);
      (VOID)FbSmmuProbeRead32 (NP05J_QUP2_SE6_BASE + 0xE28ULL, &HwP1);
      (VOID)FbSmmuProbeRead32 (NP05J_QUP2_SE6_BASE + 0x610ULL, &MIrqS);
      (VOID)FbSmmuProbeRead32 (NP05J_QUP2_SE6_BASE + 0x614ULL, &MIrqE);
      (VOID)FbSmmuProbeRead32 (NP05J_QUP2_SE6_BASE + 0x640ULL, &SIrqS);
      (VOID)FbSmmuProbeRead32 (NP05J_QUP2_SE6_BASE + 0x644ULL, &SIrqE);
      (VOID)FbSmmuProbeRead32 (NP05J_QUP2_SE6_BASE + 0x258ULL, &DmaEn);
      (VOID)FbSmmuProbeRead32 (NP05J_QUP2_SE6_BASE + 0x908ULL, &Ios);
    }

    /* 3. Safely verify EL1 RCG write: 48 MHz (3 Mbps) -> back to 7.3728 MHz (115200 bps) */
    if (GccOk && OnMask == 0x1FU) {
      if (FbBtSetRcgSafe (6U, 1U, 4U, 25U, &RcgCmd48, &RcgCfg48) &&
          FbBtSetRcgSafe (6U, 1U, 384U, 15625U, &RcgCmd7M, NULL)) {
        RcgTestOk = TRUE;
      }
    }

    /* 4. Live WCN7861 Peach HCI Reset + QCA EDL_PATCH_VER_REQ @ 115200 bps
     *    Note: Qualcomm GENI protocol IDs: 1=SPI, 2=UART (GENI_SE_UART), 3=I2C */
    ZeroMem (RxRst, sizeof (RxRst));
    ZeroMem (RxEdl, sizeof (RxEdl));
    if ((mProbeSyncCount + mProbeSerrorCount) == PreSe6Faults &&
        OnMask == 0x1FU && ((FwRev >> 8) & 0xFFU) == 2U)
    {
      UINT32 RxDepth = (HwP1 >> 16) & 0x3FU;
      UINT32 RfrWm   = (RxDepth > 8U) ? (RxDepth - 8U) : 4U;

      FbBtQuiesceUartSafe ();

      /* Configure GENI FIFO 115200 8N1 (binary-verified from qcuart8480.sys VTABLE_0) */
      (VOID)FbSmmuProbeWrite32 (NP05J_QUP2_SE6_BASE + 0x258ULL, 0U);          /* DMA_MODE_EN = 0 */
      (VOID)FbSmmuProbeWrite32 (NP05J_QUP2_SE6_BASE + 0x22CULL, 0U);          /* LOOPBACK = 0 */
      (VOID)FbSmmuProbeWrite32 (NP05J_QUP2_SE6_BASE + 0x048ULL, 0x00000041U); /* SER_M_CLK div=4 */
      (VOID)FbSmmuProbeWrite32 (NP05J_QUP2_SE6_BASE + 0x04CULL, 0x00000041U); /* SER_S_CLK div=4 */
      (VOID)FbSmmuProbeWrite32 (NP05J_QUP2_SE6_BASE + 0x268ULL, 8U);          /* TX_WORD_LEN = 8 */
      (VOID)FbSmmuProbeWrite32 (NP05J_QUP2_SE6_BASE + 0x28CULL, 8U);          /* RX_WORD_LEN = 8 */
      (VOID)FbSmmuProbeWrite32 (NP05J_QUP2_SE6_BASE + 0x26CULL, 0U);          /* 1 stop bit */
      (VOID)FbSmmuProbeWrite32 (NP05J_QUP2_SE6_BASE + 0x2A4ULL, 0U);          /* TX parity none */
      (VOID)FbSmmuProbeWrite32 (NP05J_QUP2_SE6_BASE + 0x2A8ULL, 0U);          /* RX parity none */
      (VOID)FbSmmuProbeWrite32 (NP05J_QUP2_SE6_BASE + 0x260ULL, 0x0004380EU); /* TX_PACKING_CFG0 */
      (VOID)FbSmmuProbeWrite32 (NP05J_QUP2_SE6_BASE + 0x264ULL, 0x000C3E0EU); /* TX_PACKING_CFG1 */
      (VOID)FbSmmuProbeWrite32 (NP05J_QUP2_SE6_BASE + 0x284ULL, 0x0004380EU); /* RX_PACKING_CFG0 */
      (VOID)FbSmmuProbeWrite32 (NP05J_QUP2_SE6_BASE + 0x288ULL, 0x000C3E0EU); /* RX_PACKING_CFG1 */
      (VOID)FbSmmuProbeWrite32 (NP05J_QUP2_SE6_BASE + 0x280ULL, 0U);          /* RX_TRANS_CFG = 0 */
      (VOID)FbSmmuProbeWrite32 (NP05J_QUP2_SE6_BASE + 0x294ULL, 0x000000DCU); /* RX_STALE_CNT */
      (VOID)FbSmmuProbeWrite32 (NP05J_QUP2_SE6_BASE + 0x2ACULL, 0U);          /* MANUAL_RFR = 0 (assert RTS low) */
      (VOID)FbSmmuProbeWrite32 (NP05J_QUP2_SE6_BASE + 0x814ULL, RfrWm);       /* RX_RFR_WATERMARK */
      (VOID)FbSmmuProbeWrite32 (NP05J_QUP2_SE6_BASE + 0x810ULL, 1U);          /* RX_WATERMARK */
      (VOID)FbSmmuProbeWrite32 (NP05J_QUP2_SE6_BASE + 0x80CULL, 1U);          /* TX_WATERMARK */
      (VOID)FbSmmuProbeWrite32 (NP05J_QUP2_SE6_BASE + 0x25CULL, 0U);          /* TX_TRANS_CFG = honor CTS */
      (VOID)FbSmmuProbeWrite32 (NP05J_QUP2_SE6_BASE + 0x630ULL, 0x08000060U); /* S_CMD0 = UART_START_READ */
      gBS->Stall (15000);

      /* Flush any pre-existing RX bytes */
      (VOID)FbBtGeniTxRxSafe (NULL, 0, RxRst, sizeof (RxRst), 15);
      ZeroMem (RxRst, sizeof (RxRst));

      /* Send HCI Reset (01 03 0C 00) with HW CTS first; if 0 bytes, retry ignoring CTS */
      RstLen = FbBtGeniTxRxSafe (HciRstCmd, sizeof (HciRstCmd), RxRst, sizeof (RxRst), 250);
      if (RstLen == 0U) {
        UsedNoCts = TRUE;
        (VOID)FbSmmuProbeWrite32 (NP05J_QUP2_SE6_BASE + 0x25CULL, 2U); /* UART_CTS_MASK */
        RstLen = FbBtGeniTxRxSafe (HciRstCmd, sizeof (HciRstCmd), RxRst, sizeof (RxRst), 250);
      }

      /* Send QCA EDL_PATCH_VER_REQ (01 00 FC 01 19) -> expect Peach Product_ID 0x21 ROM 0x200 */
      EdlLen = FbBtGeniTxRxSafe (EdlVerCmd, sizeof (EdlVerCmd), RxEdl, sizeof (RxEdl), 250);

      /* Restore HW CTS mode and completely quiesce QUP2_SE6 */
      (VOID)FbSmmuProbeWrite32 (NP05J_QUP2_SE6_BASE + 0x25CULL, 0U);
      FbBtQuiesceUartSafe ();

      (VOID)FbSmmuProbeRead32 (NP05J_QUP2_SE6_BASE + 0x610ULL, &PostMIrqS);
      (VOID)FbSmmuProbeRead32 (NP05J_QUP2_SE6_BASE + 0x614ULL, &PostMIrqE);
      (VOID)FbSmmuProbeRead32 (NP05J_QUP2_SE6_BASE + 0x640ULL, &PostSIrqS);
      (VOID)FbSmmuProbeRead32 (NP05J_QUP2_SE6_BASE + 0x644ULL, &PostSIrqE);
    }

    mProbeActive = FALSE;
    mProbeCpuArch = NULL;
    SmmuWriteDaifAsm (SavedDaif);
    if (SyncInstalled) {
      CpuArch->RegisterInterruptHandler (CpuArch, EXCEPT_AARCH64_SYNCHRONOUS_EXCEPTIONS, NULL);
    }
    if (SerrorInstalled) {
      CpuArch->RegisterInterruptHandler (CpuArch, EXCEPT_AARCH64_SERROR, NULL);
    }

    FbQueueResponse ("INFOBT v2: BtEn=%u Rails=%u/8 RfClk=0x%x Slp=0x%02x",
      (PcieDiag != NULL) ? PcieDiag->BtEnDone : 0U,
      (PcieDiag != NULL) ? PcieDiag->RailsFound : 0U,
      (PcieDiag != NULL) ? PcieDiag->RfClkAddr : 0U,
      (PcieDiag != NULL) ? PcieDiag->SleepClkCtl : 0U);
    FbQueueResponse ("INFOQUP2_S6 Clks: Get=0x%x En=0x%x On=0x%x Freq=%u",
      GetMask, EnMask, OnMask, S6Freq);
    FbQueueResponse ("INFOGCC CBCR=0x%08x Vote=0x%08x", Cbcr, Vote);
    FbQueueResponse ("INFORCG0: Cmd=%08x Cfg=%08x M=%x N=%x D=%x",
      RcgCmd0, RcgCfg0, RcgM0, RcgN0, RcgD0);
    FbQueueResponse ("INFORCG48: OK=%u C48=%08x G48=%08x C7=%08x",
      RcgTestOk ? 1U : 0U, RcgCmd48, RcgCfg48, RcgCmd7M);
    FbQueueResponse ("INFOGPIO 16=%u 18=%u | 24..27 Cfg=%x,%x,%x,%x In=%u%u%u%u",
      G16In, G18In, G24Cfg, G25Cfg, G26Cfg, G27Cfg, G24In, G25In, G26In, G27In);
    FbQueueResponse ("INFOSE6 FW=0x%08x(P=%u) Stat=0x%08x Dma=%u Ios=0x%x",
      FwRev, (FwRev >> 8) & 0xFFU, GeniStat, DmaEn, Ios);
    FbQueueResponse ("INFOSE6 HwP0=0x%08x HwP1=0x%08x", HwP0, HwP1);
    FbQueueResponse ("INFOSE6 PreIRQ M=%08x/%08x S=%08x/%08x", MIrqS, MIrqE, SIrqS, SIrqE);
    FbQueueResponse ("INFOSE6 PostIRQ M=%08x/%08x S=%08x/%08x", PostMIrqS, PostMIrqE, PostSIrqS, PostSIrqE);

    FbFormatHexPreview (HexBuf, sizeof (HexBuf), RxRst, RstLen, 12);
    FbQueueResponse ("INFOHCI_RST(nC=%u n=%u): %a",
      UsedNoCts ? 1U : 0U, (UINT32)RstLen, (RstLen > 0U) ? HexBuf : "<timeout>");

    FbFormatHexPreview (HexBuf, sizeof (HexBuf), RxEdl, EdlLen, 14);
    FbQueueResponse ("INFOEDL_VER(n=%u): %a",
      (UINT32)EdlLen, (EdlLen > 0U) ? HexBuf : "<timeout>");

    if (EdlLen >= 16U && RxEdl[0] == 0x04U && RxEdl[1] == 0xFFU) {
      UINT32 ProdId = (UINT32)RxEdl[6] | ((UINT32)RxEdl[7] << 8) | ((UINT32)RxEdl[8] << 16) | ((UINT32)RxEdl[9] << 24);
      UINT32 PatchV = (UINT32)RxEdl[10] | ((UINT32)RxEdl[11] << 8);
      UINT32 RomBld = (UINT32)RxEdl[12] | ((UINT32)RxEdl[13] << 8);
      FbQueueResponse ("INFOPEACH Chip: ProdId=0x%x Patch=0x%x Rom=0x%x", ProdId, PatchV, RomBld);
    }

    FbQueueResponse ("INFOFaults Sync=%u SError=%u LastESR=0x%08x",
      mProbeSyncCount, mProbeSerrorCount, mProbeLastEsr);
    FbQueueResponse ("OKAY");
  }
}

STATIC
EFI_ACPI_DESCRIPTION_HEADER *
FbLocateLiveDsdt (
  VOID
  )
{
  UINTN                                               i;
  EFI_ACPI_2_0_ROOT_SYSTEM_DESCRIPTION_POINTER       *Rsdp = NULL;
  EFI_ACPI_DESCRIPTION_HEADER                        *Xsdt = NULL;
  EFI_ACPI_2_0_FIXED_ACPI_DESCRIPTION_TABLE          *Fadt = NULL;
  UINTN                                               EntryCount;
  UINT64                                             *Entries;

  if (gST == NULL || gST->ConfigurationTable == NULL) {
    return NULL;
  }

  for (i = 0; i < gST->NumberOfTableEntries; i++) {
    if (CompareGuid (&gST->ConfigurationTable[i].VendorGuid, &gEfiAcpi20TableGuid)) {
      Rsdp = (EFI_ACPI_2_0_ROOT_SYSTEM_DESCRIPTION_POINTER *)gST->ConfigurationTable[i].VendorTable;
      break;
    }
  }
  if (Rsdp == NULL || Rsdp->XsdtAddress == 0ULL) {
    return NULL;
  }

  Xsdt = (EFI_ACPI_DESCRIPTION_HEADER *)(UINTN)Rsdp->XsdtAddress;
  if (Xsdt->Signature != SIGNATURE_32 ('X', 'S', 'D', 'T') || Xsdt->Length < sizeof (EFI_ACPI_DESCRIPTION_HEADER)) {
    return NULL;
  }

  EntryCount = (Xsdt->Length - sizeof (EFI_ACPI_DESCRIPTION_HEADER)) / sizeof (UINT64);
  Entries    = (UINT64 *)((UINT8 *)Xsdt + sizeof (EFI_ACPI_DESCRIPTION_HEADER));
  for (i = 0; i < EntryCount; i++) {
    EFI_ACPI_DESCRIPTION_HEADER *Tbl = (EFI_ACPI_DESCRIPTION_HEADER *)(UINTN)Entries[i];
    if (Tbl != NULL && Tbl->Signature == SIGNATURE_32 ('F', 'A', 'C', 'P')) {
      Fadt = (EFI_ACPI_2_0_FIXED_ACPI_DESCRIPTION_TABLE *)Tbl;
      break;
    }
  }
  if (Fadt == NULL) {
    return NULL;
  }

  if (Fadt->XDsdt != 0ULL) {
    return (EFI_ACPI_DESCRIPTION_HEADER *)(UINTN)Fadt->XDsdt;
  }
  if (Fadt->Dsdt != 0U) {
    return (EFI_ACPI_DESCRIPTION_HEADER *)(UINTN)Fadt->Dsdt;
  }
  return NULL;
}

STATIC
VOID
FbHandleBtSetEnable (
  IN BOOLEAN  Enable
  )
{
  EFI_ACPI_DESCRIPTION_HEADER *Dsdt;
  UINT8                       *Raw;
  UINTN                        Limit;
  UINTN                        Off;
  BOOLEAN                      Found = FALSE;
  UINT32                       NewVal = Enable ? NP05J_BTEN_ON_VAL : NP05J_BTEN_OFF_VAL;
  UINT32                       OldVal = 0;
  UINT32                       GetMask = 0, EnMask = 0, OnMask = 0, S6Freq = 0;
  UINT8                        SumCheck;

  Dsdt = FbLocateLiveDsdt ();
  if (Dsdt == NULL || Dsdt->Signature != SIGNATURE_32 ('D', 'S', 'D', 'T') || Dsdt->Length < 0x100U) {
    FbQueueResponse ("FAILLive DSDT not found in ACPI ConfigurationTable");
    return;
  }

  Raw   = (UINT8 *)Dsdt;
  Limit = (Dsdt->Length < 0x1000U) ? (UINTN)Dsdt->Length : 0x1000U;
  for (Off = 36U; Off + 10U <= Limit; Off++) {
    if (Raw[Off + 0] == 0x08U &&
        Raw[Off + 1] == 'B' &&
        Raw[Off + 2] == 'T' &&
        Raw[Off + 3] == 'E' &&
        Raw[Off + 4] == 'N' &&
        Raw[Off + 5] == 0x0CU)
    {
      CopyMem (&OldVal, Raw + Off + 6U, sizeof (UINT32));
      CopyMem (Raw + Off + 6U, &NewVal, sizeof (UINT32));
      Dsdt->Checksum = 0;
      Dsdt->Checksum = CalculateCheckSum8 (Raw, Dsdt->Length);
      ArmDataSynchronizationBarrier ();
      WriteBackDataCacheRange (Raw, Dsdt->Length);
      Found = TRUE;
      break;
    }
  }

  if (!Found) {
    FbQueueResponse ("FAILBTEN AML DWORD not found in DSDT[0..0x1000]");
    return;
  }

  /* If enabling BT, also ensure QUP2 SE6 clocks/pins & safely quiesce sticky IRQs */
  if (Enable) {
    EFI_CPU_ARCH_PROTOCOL *CpuArch = NULL;
    FbBtEnsureClocksAndPins (&GetMask, &EnMask, &OnMask, &S6Freq);
    if (!EFI_ERROR (gBS->LocateProtocol (&gEfiCpuArchProtocolGuid, NULL, (VOID **)&CpuArch)) &&
        CpuArch != NULL && OnMask == 0x1FU)
    {
      BOOLEAN SyncOk = FALSE, SerrOk = FALSE;
      UINT64  SavedDaif;
      mProbeSyncCount = 0;
      mProbeSerrorCount = 0;
      mProbeActive = TRUE;
      mProbeCpuArch = CpuArch;
      if (!EFI_ERROR (CpuArch->RegisterInterruptHandler (CpuArch, EXCEPT_AARCH64_SYNCHRONOUS_EXCEPTIONS, FbSmmuSyncHandler)) ||
          (!EFI_ERROR (CpuArch->RegisterInterruptHandler (CpuArch, EXCEPT_AARCH64_SYNCHRONOUS_EXCEPTIONS, NULL)) &&
           !EFI_ERROR (CpuArch->RegisterInterruptHandler (CpuArch, EXCEPT_AARCH64_SYNCHRONOUS_EXCEPTIONS, FbSmmuSyncHandler)))) {
        SyncOk = TRUE;
      }
      if (!EFI_ERROR (CpuArch->RegisterInterruptHandler (CpuArch, EXCEPT_AARCH64_SERROR, FbSmmuSerrorHandler)) ||
          (!EFI_ERROR (CpuArch->RegisterInterruptHandler (CpuArch, EXCEPT_AARCH64_SERROR, NULL)) &&
           !EFI_ERROR (CpuArch->RegisterInterruptHandler (CpuArch, EXCEPT_AARCH64_SERROR, FbSmmuSerrorHandler)))) {
        SerrOk = TRUE;
      }
      if (SyncOk && SerrOk) {
        SavedDaif = SmmuReadDaifAsm ();
        ArmEnableAsynchronousAbort ();
        FbBtQuiesceUartSafe ();
        SmmuWriteDaifAsm (SavedDaif);
      }
      mProbeActive = FALSE;
      mProbeCpuArch = NULL;
      if (SyncOk) { CpuArch->RegisterInterruptHandler (CpuArch, EXCEPT_AARCH64_SYNCHRONOUS_EXCEPTIONS, NULL); }
      if (SerrOk) { CpuArch->RegisterInterruptHandler (CpuArch, EXCEPT_AARCH64_SERROR, NULL); }
    }
  }

  SumCheck = CalculateSum8 (Raw, Dsdt->Length);
  FbQueueResponse ("INFODSDT BTEN@+0x%x: 0x%08x -> 0x%08x (Sum8=0x%02x)",
    (UINT32)Off, OldVal, NewVal, SumCheck);
  if (Enable) {
    FbQueueResponse ("INFOQUP2_SE6 ClksOn=0x%x Freq=%u Quiesced Faults=%u/%u",
      OnMask, S6Freq, mProbeSyncCount, mProbeSerrorCount);
    FbQueueResponse ("INFOBT UAR1+BTH0 ACTIVE! Run: fastboot continue");
  } else {
    FbQueueResponse ("INFOBluetooth UAR1+BTH0 DISABLED (safe Stage 5 default)");
  }
  FbQueueResponse ("OKAY");
}

/* ============================================================================
 * Phase 7B: Hexagon V79 NPU (FULL_CDSP_DTB 0x25 + FULL_CDSP 0x12) & FULL_ADSP
 * UEFI PIL Boot — Binary-verified against xbl_cfg_1.dts, PILDxe.patched.efi
 * (RVA 0x1978/0x1d20), and PILProxyDxe.efi (RVA 0x15dc/0x232c/0x252c).
 * ============================================================================ */
STATIC EFI_GUID mFbQcomPilProtocolGuid = {
  0x1F4F1DA3, 0x4D8D, 0x4894, { 0xBA, 0x2A, 0x13, 0xD3, 0x20, 0x7F, 0x97, 0x39 }
};

/* Exact NP05J xbl_cfg_1.dts ProxyGuids for FULL_ADSP, FULL_CDSP_DTB & FULL_CDSP */
STATIC EFI_GUID mFbAdspProxyGuid = {
  0x36FE27E1, 0x33E9, 0x45AD, { 0x98, 0xDA, 0xC8, 0x84, 0x38, 0xCA, 0x88, 0x16 }
};

STATIC EFI_GUID mFbCdspDtbProxyGuid = {
  0x973F30F9, 0xB696, 0x4252, { 0xA8, 0x40, 0xF4, 0xEB, 0x99, 0xFD, 0x13, 0x0F }
};

STATIC EFI_GUID mFbCdspProxyGuid = {
  0x45E14C04, 0xD134, 0x4EE4, { 0xAC, 0x13, 0x70, 0x98, 0xF0, 0xA9, 0xF2, 0x61 }
};

#pragma pack(1)
typedef struct {
  UINT64   Version;                /* +0x000: 5 */
  UINT32   Type;                   /* +0x008: 2 = ELF_SPLIT */
  CHAR16   FwName[32];             /* +0x00C */
  CHAR16   PartiLabel[32];         /* +0x04C */
  EFI_GUID PartiRootGuid;          /* +0x08C */
  EFI_GUID PartiGuid;              /* +0x09C (ALL-ZERO avoids win NTFS collision) */
  CHAR16   ImagePath[32];          /* +0x0AC */
  UINT32   SubsysID;               /* +0x0EC */
  UINT64   ResvRegionStart;        /* +0x0F0 */
  UINT64   ResvRegionSize;         /* +0x0F8 */
  UINT8    ImageLoadInfo;          /* +0x100 */
  UINT8    Unlock;                 /* +0x101 */
  UINT8    OverrideElfAddr;        /* +0x102 */
  UINT8    Pad103;                 /* +0x103 */
  EFI_GUID ProxyGuid;              /* +0x104 */
  CHAR16   BackupPartiLabel[32];   /* +0x114 */
  EFI_GUID BackupPartiRootGuid;    /* +0x154 */
  EFI_GUID BackupPartiGuid;        /* +0x164 */
  CHAR16   PreImage[32];           /* +0x174 */
  CHAR16   PostImage[32];          /* +0x1B4 */
  CHAR16   MediaType[32];          /* +0x1F4 */
  UINT8    IsFileCompressed;       /* +0x234 */
  UINT8    NonFatal;               /* +0x235: 1 = never panic/reset on PIL error */
  UINT8    Pad236[2];              /* +0x236..0x238 */
} FB_PIL_SUBSYS_CFG;
#pragma pack()

STATIC_ASSERT (sizeof (FB_PIL_SUBSYS_CFG) == 0x238, "FB_PIL_SUBSYS_CFG size must be 0x238");

typedef EFI_STATUS (EFIAPI *FB_PIL_PROCESS_IMAGE_EXT) (
  IN FB_PIL_SUBSYS_CFG *Cfg
  );

typedef struct {
  UINT64                    Revision;
  VOID                     *ProcessPilImage;
  FB_PIL_PROCESS_IMAGE_EXT  ProcessPilImageExt;
} FB_QCOM_PIL_PROTOCOL;

STATIC
VOID
FbCopyWideStr (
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

STATIC BOOLEAN mCdspDtbLoaded = FALSE;

/* Selectively connect ONLY the UFS LUN hosting modem_a/modem_b so PILDxe can
 * open FAT \image\*.mdt without shotgun-connecting unrelated BlockIo handles
 * while USB Fastboot gadget is active. */
STATIC
BOOLEAN
FbEnsureModemLunConnected (
  IN BOOLEAN  EmitFastbootInfo
  )
{
  EFI_STATUS       Status;
  FB_GPT_PARTITION Part;

  ZeroMem (&Part, sizeof (Part));
  Status = FbScanGptPartitions ("modem_a", &Part, NULL, NULL);
  if (EFI_ERROR (Status)) {
    Status = FbScanGptPartitions ("modem_b", &Part, NULL, NULL);
  }
  if (EFI_ERROR (Status) || Part.LunHandle == NULL) {
    if (EmitFastbootInfo) {
      FbSendInfoSync ("PIL: modem_a/modem_b GPT not found (%r)", Status);
    }
    return FALSE;
  }

  Status = gBS->ConnectController (Part.LunHandle, NULL, NULL, TRUE);
  if (EmitFastbootInfo) {
    FbSendInfoSync ("PIL: LUN(%a %lluMiB) Connect=%r",
      Part.Name, (unsigned long long)(Part.SizeBytes / (1024ULL * 1024ULL)), Status);
  }
  return TRUE;
}

/* ============================================================================
 * Binary-Verified NP05J Protocols for SM8750 CDSP Bring-Up:
 *   1. QCOM_SCM_PROTOCOL (ScmDxeCompat.efi / RmVmDxe.efi @ 0x18c8, slot[7]=+0x38)
 *      -> TZ_MEM_PROTECT_ASSIGN_ID (SmcId=0x02000C16, ParamId=0x1117)
 *      -> Shares global_sync_region@0x82600000 (1 MiB) HLOS(3) -> HLOS(3)|CDSP(0x1E) RW(6)
 *   2. EFI_NPA_PROTOCOL (NpaDxe.efi / PILProxyDxe.efi @ 0x8148, slots +0x10/+0x28, NO This!)
 *      -> Persistent 0x180 (TURBO) votes on /vcs/vdd_{mx,cx,mxc,nsp,nsp2}
 *   3. EFI_SMEM_PROTOCOL (SmemDxe.efi @ 0x8058/0x8098, slots +0x10/+0x20, NO This!)
 *      -> Live CDSP SMP2P (host=5, item=432) & crash_reason_smem (item=601) telemetry
 * ============================================================================ */
STATIC EFI_GUID mFbNpaProtocolGuid = {
  0x79D6C870, 0x725E, 0x489E, { 0xA0, 0xA1, 0x27, 0xE7, 0xA5, 0xD0, 0xCB, 0x35 }
};

STATIC EFI_GUID mFbSmemProtocolGuid = {
  0xF4E5C7D0, 0xD239, 0x47CB, { 0xAA, 0xCD, 0x7F, 0x66, 0xEF, 0x76, 0x32, 0x38 }
};

typedef EFI_STATUS (EFIAPI *FB_NPA_CREATE_SYNC_CLIENT_EX) (
  IN  CONST CHAR8 *ResourceName,
  IN  CONST CHAR8 *ClientName,
  IN  UINT32       ClientType,
  IN  UINT32       ClientValue,
  IN  VOID        *ClientRef,
  OUT VOID       **ClientHandle
  );

typedef VOID (EFIAPI *FB_NPA_ISSUE_REQUIRED_REQUEST) (
  IN VOID   *ClientHandle,
  IN UINT32  State
  );

typedef struct {
  UINT64                         Revision;              /* +0x00 */
  VOID                          *Slot1;                 /* +0x08 */
  FB_NPA_CREATE_SYNC_CLIENT_EX   CreateSyncClientEx;    /* +0x10 (verified PILProxyDxe 0x53b4) */
  VOID                          *Slot3_4[2];            /* +0x18..+0x20 */
  FB_NPA_ISSUE_REQUIRED_REQUEST  IssueRequiredRequest;  /* +0x28 (verified PILProxyDxe 0x54a0) */
} FB_NPA_PROTOCOL;

typedef struct {
  UINT16  RemoteHost;   /* +0x00 (verified SmemDxe 0x2254: 5=CDSP, 2=ADSP, 0xFFFF=COMMON) */
  UINT16  Pad02;        /* +0x02 */
  UINT32  SmemType;     /* +0x04 (verified SmemDxe 0x2218/0x225c) */
  UINT32  Size;         /* +0x08 (OUT) */
  UINT32  Pad0c;        /* +0x0C */
  VOID   *Buffer;       /* +0x10 (OUT) */
  UINT32  Flags;        /* +0x18 */
  UINT32  Pad1c;        /* +0x1C */
} FB_SMEM_ALLOC_PARAMS;

typedef EFI_STATUS (EFIAPI *FB_SMEM_GET_FUNC) (
  IN  UINT32  ItemId,
  OUT UINT32 *Size,
  OUT VOID  **Addr
  );

typedef EFI_STATUS (EFIAPI *FB_SMEM_GET_ADDR_EX) (
  IN OUT FB_SMEM_ALLOC_PARAMS *Params
  );

typedef struct {
  UINT64               Revision;    /* +0x00 */
  VOID                *AllocFunc;   /* +0x08 */
  FB_SMEM_GET_FUNC     GetFunc;     /* +0x10 (verified SmemDxe 0x1498) */
  FB_SMEM_GET_ADDR_EX  AllocEx;     /* +0x18 (verified SmemDxe 0x14d4 -> 0x2c00) */
  FB_SMEM_GET_ADDR_EX  GetAddrEx;   /* +0x20 (verified SmemDxe 0x14f0 -> 0x2204) */
} FB_SMEM_PROTOCOL;

#pragma pack(1)
typedef struct {
  CHAR8  Name[16];
  UINT32 Value;
} FB_SMP2P_ENTRY;

typedef struct {
  UINT32         Magic;         /* +0x00: 0x504D5324 ("$SMP") */
  UINT32         VerFeatures;   /* +0x04: bits[7:0]=ver(1), bits[31:8]=features(1) */
  UINT16         LocalPid;      /* +0x08 */
  UINT16         RemotePid;     /* +0x0A */
  UINT16         TotalEntries;  /* +0x0C */
  UINT16         ValidEntries;  /* +0x0E */
  UINT32         Flags;         /* +0x10 */
  FB_SMP2P_ENTRY Entries[16];   /* +0x14 */
} FB_SMP2P_SMEM_ITEM;

/* Binary-verified Pakala SM8750 SMEM TOC/Partition structures (SmemDxe.efi 0x2d3c..0x3534) */
typedef struct {
  UINT32 Offset;
  UINT32 Size;
  UINT32 Flags;
  UINT16 Host0;
  UINT16 Host1;
  UINT32 Cacheline;
  UINT32 Reserved[7];
} FB_SMEM_PTABLE_ENTRY;

typedef struct {
  UINT32               Magic;       /* 0x434F5424 ("$TOC") */
  UINT32               Version;     /* 1 */
  UINT32               NumEntries;  /* < 61 */
  UINT32               Reserved[5];
  FB_SMEM_PTABLE_ENTRY Entry[60];
} FB_SMEM_PTABLE;

typedef struct {
  UINT32 Magic;                /* 0x54525024 ("$PRT") */
  UINT16 Host0;
  UINT16 Host1;
  UINT32 Size;
  UINT32 OffsetFreeUncached;
  UINT32 OffsetFreeCached;
  UINT32 Reserved[3];
} FB_SMEM_PARTITION_HDR;

typedef struct {
  UINT16 Canary;       /* 0xA5A5 */
  UINT16 Item;
  UINT32 Size;         /* includes PaddingData */
  UINT16 PaddingData;
  UINT16 PaddingHdr;
  UINT16 Host0;        /* used in global (0xFFFC, 0xFFFC) partition */
  UINT16 Host1;
} FB_SMEM_PRIVATE_ENTRY;
#pragma pack()

STATIC_ASSERT (sizeof (NP05J_SCM_HYP_IPA_INFO) == 16, "NP05J_SCM_HYP_IPA_INFO size");
STATIC_ASSERT (sizeof (NP05J_SCM_DEST_VM_PERM) == 24, "NP05J_SCM_DEST_VM_PERM size");
STATIC_ASSERT (sizeof (FB_SMEM_PTABLE_ENTRY) == 48, "FB_SMEM_PTABLE_ENTRY size");
STATIC_ASSERT (sizeof (FB_SMEM_PARTITION_HDR) == 32, "FB_SMEM_PARTITION_HDR size");
STATIC_ASSERT (sizeof (FB_SMEM_PRIVATE_ENTRY) == 16, "FB_SMEM_PRIVATE_ENTRY size");

#define SM8750_GLOBAL_SYNC_PHYS     0x82600000ULL
#define SM8750_GLOBAL_SYNC_SIZE     0x00100000ULL
#define SM8750_SMEM_BASE_PHYS       0x81D00000ULL
#define SM8750_SMEM_SIZE_BYTES      0x00200000U
#define SM8750_SMEM_TOC_PHYS        (SM8750_SMEM_BASE_PHYS + SM8750_SMEM_SIZE_BYTES - 0x1000U)
#define SM8750_SMEM_TOC_MAGIC       0x434F5424U /* "$TOC" */
#define SM8750_SMEM_PRT_MAGIC       0x54525024U /* "$PRT" */
#define SM8750_SMEM_CANARY          0xA5A5U
#define SM8750_SMEM_HOST_GLOBAL     0xFFFCU

/* Binary-verified Pakala SM8750 AOSS QMP & IPCC MPROC (GlinkDxe.efi 0x7b38 + IPCCDxe.efi 0x241c) */
#define SM8750_QMP_AOP_APPS_BASE    0x0C300000ULL /* HLOS-owned; 0x0C330000/0x0C340000 are XPU-protected! */
#define SM8750_QMP_MAGIC            0x4D41494CU /* "MAIL" */
#define SM8750_QMP_STATE_UP         0x0000FFFFU
#define SM8750_QMP_STATE_DOWN       0xFFFF0000U
#define SM8750_QMP_OFF_MAGIC        0x00U
#define SM8750_QMP_OFF_VERSION      0x04U
#define SM8750_QMP_OFF_FEATURES     0x08U
#define SM8750_QMP_OFF_UCORE_LINK   0x0CU
#define SM8750_QMP_OFF_UCORE_LACK   0x10U
#define SM8750_QMP_OFF_UCORE_CH     0x14U
#define SM8750_QMP_OFF_UCORE_CACK   0x18U
#define SM8750_QMP_OFF_UCORE_MSZ    0x1CU
#define SM8750_QMP_OFF_UCORE_MOFF   0x20U
#define SM8750_QMP_OFF_MCORE_LINK   0x24U
#define SM8750_QMP_OFF_MCORE_LACK   0x28U
#define SM8750_QMP_OFF_MCORE_CH     0x2CU
#define SM8750_QMP_OFF_MCORE_CACK   0x30U
#define SM8750_QMP_OFF_MCORE_MSZ    0x34U
#define SM8750_QMP_OFF_MCORE_MOFF   0x38U

#define SM8750_IPCC_MPROC_BASE      0x00406000ULL
#define SM8750_IPCC_MPROC_SEND_ID   0x0040600CULL
#define SM8750_GICD_ISPENDR8        0x16000220ULL /* INTID 256..287; IPCC MPROC SPI 229 = INTID 261 (bit 5) */
#define SM8750_GICD_ISPENDR19       0x1600024CULL /* INTID 608..639; CDSP WDOG SPI 578 = INTID 610 (bit 2) */
#define SM8750_GICD_ISACTIVER19     0x1600034CULL

/* Binary-verified SMP2P SMEM IDs (lab3 hardware + qcglink8480.sys 0x14000fdb8):
 *   CDSP -> APPS = 94  (0x5E),  APPS -> CDSP = 432 (0x1B0)
 *   ADSP -> APPS = 443 (0x1BB), APPS -> ADSP = 429 (0x1AD) */
#define SM8750_SMP2P_CDSP_RX_ID     94U
#define SM8750_SMP2P_CDSP_TX_ID     432U
#define SM8750_SMP2P_ADSP_RX_ID     443U
#define SM8750_SMP2P_ADSP_TX_ID     429U

#define QCOM_SCM_MEM_PROT_ASSIGN_ID 0x02000C16U
#define QCOM_SCM_MEM_PROT_PARAM_ID  0x00001117U
#define QCOM_SCM_VMID_HLOS          3U
#define QCOM_SCM_VMID_CDSP          0x1EU
#define QCOM_SCM_PERM_RW            6U
#define SM8750_IMEM_PIL_INFO_ADDR   0x1468094CULL
#define SM8750_IMEM_PIL_INFO_SIZE   0xC8U

STATIC BOOLEAN mGlobalSyncAssigned = FALSE;
STATIC VOID   *mCdspTurboNpaHandles[5] = { NULL, NULL, NULL, NULL, NULL };

STATIC
EFI_STATUS
FbHypAssignGlobalSync (
  IN BOOLEAN  EmitFastbootInfo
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

  if (mGlobalSyncAssigned) {
    if (EmitFastbootInfo) {
      FbSendInfoSync ("HYP_ASSIGN: 0x82600000 already shared (CDSP=0x1E)");
    }
    return EFI_SUCCESS;
  }

  Status = Np05jScmHypAssign (
             SM8750_GLOBAL_SYNC_PHYS,
             SM8750_GLOBAL_SYNC_SIZE,
             SrcVms,
             1U,
             DstVms,
             2U,
             &R0,
             &R1
             );
  if (Status == EFI_NOT_FOUND) {
    if (EmitFastbootInfo) {
      FbSendInfoSync ("HYP_ASSIGN: QcomScmProtocol unavailable (%r)", Status);
    }
    return EFI_NOT_FOUND;
  }

  if (EmitFastbootInfo) {
    FbSendInfoSync ("HYP_ASSIGN(82600000+1M): %r", Status);
    FbSendInfoSync ("HYP_ASSIGN res: R0=0x%llx R1=0x%llx",
      (unsigned long long)R0,
      (unsigned long long)R1);
  }
  DEBUG ((DEBUG_WARN, "[Np05jFastbootDxe] HYP_ASSIGN(0x82600000): %r R0=0x%llx R1=0x%llx\n",
    Status, (unsigned long long)R0, (unsigned long long)R1));

  if (!EFI_ERROR (Status)) {
    mGlobalSyncAssigned = TRUE;
    return EFI_SUCCESS;
  }
  return EFI_ERROR (Status) ? Status : EFI_DEVICE_ERROR;
}

STATIC
UINT32
FbVoteCdspTurboViaNpa (
  IN BOOLEAN  EmitFastbootInfo
  )
{
  STATIC CONST CHAR8 *CONST Rails[5] = {
    "/vcs/vdd_mx",
    "/vcs/vdd_cx",
    "/vcs/vdd_mxc",
    "/vcs/vdd_nsp",
    "/vcs/vdd_nsp2"
  };
  EFI_STATUS       Status;
  FB_NPA_PROTOCOL *Npa = NULL;
  UINT32           VotedMask = 0U;
  UINTN            Idx;

  Status = gBS->LocateProtocol (&mFbNpaProtocolGuid, NULL, (VOID **)&Npa);
  if (EFI_ERROR (Status) || Npa == NULL ||
      Npa->CreateSyncClientEx == NULL || Npa->IssueRequiredRequest == NULL)
  {
    if (EmitFastbootInfo) {
      FbSendInfoSync ("NPA TURBO: NpaProtocol unavailable (%r)", Status);
    }
    return 0U;
  }

  for (Idx = 0U; Idx < ARRAY_SIZE (Rails); Idx++) {
    if (mCdspTurboNpaHandles[Idx] == NULL) {
      VOID *Handle = NULL;
      Status = Npa->CreateSyncClientEx (Rails[Idx], "NP05J_CDSP_TURBO", 0x40U, 0U, NULL, &Handle);
      if (!EFI_ERROR (Status) && Handle != NULL) {
        mCdspTurboNpaHandles[Idx] = Handle;
      }
    }
    if (mCdspTurboNpaHandles[Idx] != NULL) {
      Npa->IssueRequiredRequest (mCdspTurboNpaHandles[Idx], 0x180U); /* TURBO */
      VotedMask |= (1U << Idx);
    }
  }

  if (EmitFastbootInfo) {
    FbSendInfoSync ("NPA TURBO(0x180): mask=0x%x/0x1f", VotedMask);
  }
  return VotedMask;
}

STATIC
BOOLEAN
FbReadSmemItem (
  IN  UINT16  RemoteHost,
  IN  UINT32  ItemId,
  OUT VOID  **PtrOut,
  OUT UINT32 *SizeOut
  )
{
  EFI_STATUS           Status;
  FB_SMEM_PROTOCOL    *Smem = NULL;
  FB_SMEM_ALLOC_PARAMS Params;
  VOID                *Ptr = NULL;
  UINT32               Sz  = 0U;

  *PtrOut  = NULL;
  *SizeOut = 0U;

  Status = gBS->LocateProtocol (&mFbSmemProtocolGuid, NULL, (VOID **)&Smem);
  if (EFI_ERROR (Status) || Smem == NULL) {
    return FALSE;
  }

  if (Smem->GetAddrEx != NULL) {
    ZeroMem (&Params, sizeof (Params));
    Params.RemoteHost = RemoteHost;
    Params.SmemType   = ItemId;
    Status = Smem->GetAddrEx (&Params);
    if (!EFI_ERROR (Status) && Params.Buffer != NULL && Params.Size > 0U) {
      *PtrOut  = Params.Buffer;
      *SizeOut = Params.Size;
      return TRUE;
    }
  }

  if (Smem->GetFunc != NULL) {
    Status = Smem->GetFunc (ItemId, &Sz, &Ptr);
    if (!EFI_ERROR (Status) && Ptr != NULL && Sz > 0U) {
      *PtrOut  = Ptr;
      *SizeOut = Sz;
      return TRUE;
    }
  }

  return FALSE;
}

/* ============================================================================
 * Direct Raw SMEM TOC/Partition Walker (bypasses SmemDxe.efi partition quirks)
 * Binary-verified against Pakala SM8750 SmemDxe.efi (0x2d3c..0x3534)
 * ============================================================================ */
STATIC
BOOLEAN
FbRawSmemPartitionMatchesHost (
  IN UINT16  PartHost0,
  IN UINT16  PartHost1,
  IN UINT16  RemoteHost
  )
{
  if (RemoteHost == 0xFFFFU) {
    return TRUE;
  }
  if (PartHost0 == SM8750_SMEM_HOST_GLOBAL && PartHost1 == SM8750_SMEM_HOST_GLOBAL) {
    return TRUE;
  }
  return ((PartHost0 == 0U && PartHost1 == RemoteHost) ||
          (PartHost0 == RemoteHost && PartHost1 == 0U));
}

STATIC
BOOLEAN
FbRawSmemEntryMatchesHost (
  IN UINT16  PartHost0,
  IN UINT16  PartHost1,
  IN UINT16  EntryHost0,
  IN UINT16  EntryHost1,
  IN UINT16  RemoteHost
  )
{
  if (RemoteHost == 0xFFFFU) {
    return TRUE;
  }
  if (PartHost0 == SM8750_SMEM_HOST_GLOBAL && PartHost1 == SM8750_SMEM_HOST_GLOBAL) {
    return ((EntryHost0 == 0U && EntryHost1 == RemoteHost) ||
            (EntryHost0 == RemoteHost && EntryHost1 == 0U) ||
            (EntryHost0 == RemoteHost && EntryHost1 == RemoteHost));
  }
  return TRUE;
}

STATIC
BOOLEAN
FbRawSmemFindItem (
  IN  UINT16   RemoteHost,
  IN  UINT32   ItemId,
  OUT VOID   **PtrOut,
  OUT UINT32  *SizeOut,
  OUT UINT32  *PartIdxOut OPTIONAL,
  OUT BOOLEAN *IsCachedOut OPTIONAL
  )
{
  CONST volatile FB_SMEM_PTABLE *Toc;
  UINT32                         NumEntries;
  UINT32                         i;

  *PtrOut  = NULL;
  *SizeOut = 0U;
  if (PartIdxOut != NULL)  { *PartIdxOut  = 0xFFFFFFFFU; }
  if (IsCachedOut != NULL) { *IsCachedOut = FALSE; }

  Toc = (CONST volatile FB_SMEM_PTABLE *)(UINTN)SM8750_SMEM_TOC_PHYS;
  if (Toc->Magic != SM8750_SMEM_TOC_MAGIC || Toc->Version != 1U) {
    return FALSE;
  }

  NumEntries = Toc->NumEntries;
  if (NumEntries > 60U) {
    NumEntries = 60U;
  }

  for (i = 0U; i < NumEntries; i++) {
    UINT32 Off   = Toc->Entry[i].Offset;
    UINT32 Sz    = Toc->Entry[i].Size;
    UINT16 H0    = Toc->Entry[i].Host0;
    UINT16 H1    = Toc->Entry[i].Host1;
    UINT32 CLine = Toc->Entry[i].Cacheline;
    UINT64 PBase;
    CONST volatile FB_SMEM_PARTITION_HDR *Phdr;
    UINT32 UncachedEnd;
    UINT32 CachedStart;
    UINT32 Cur;

    if (Off == 0U || Sz < sizeof (FB_SMEM_PARTITION_HDR) ||
        Off >= SM8750_SMEM_SIZE_BYTES || (Off + Sz) > SM8750_SMEM_SIZE_BYTES) {
      continue;
    }
    if (!FbRawSmemPartitionMatchesHost (H0, H1, RemoteHost)) {
      continue;
    }

    PBase = SM8750_SMEM_BASE_PHYS + (UINT64)Off;
    Phdr  = (CONST volatile FB_SMEM_PARTITION_HDR *)(UINTN)PBase;
    if (Phdr->Magic != SM8750_SMEM_PRT_MAGIC || Phdr->Size != Sz) {
      continue;
    }

    /* 1. Walk uncached entries forward: [0x20 .. OffsetFreeUncached) */
    UncachedEnd = Phdr->OffsetFreeUncached;
    if (UncachedEnd > Sz) {
      UncachedEnd = Sz;
    }
    Cur = sizeof (FB_SMEM_PARTITION_HDR);
    while ((Cur + sizeof (FB_SMEM_PRIVATE_ENTRY)) <= UncachedEnd) {
      CONST volatile FB_SMEM_PRIVATE_ENTRY *E =
        (CONST volatile FB_SMEM_PRIVATE_ENTRY *)(UINTN)(PBase + Cur);
      UINT32 Step;
      if (E->Canary != SM8750_SMEM_CANARY) {
        break;
      }
      Step = (UINT32)sizeof (FB_SMEM_PRIVATE_ENTRY) + (UINT32)E->PaddingHdr + E->Size;
      if (Step < sizeof (FB_SMEM_PRIVATE_ENTRY) || (Cur + Step) > Sz) {
        break;
      }
      if ((UINT32)E->Item == ItemId &&
          FbRawSmemEntryMatchesHost (H0, H1, E->Host0, E->Host1, RemoteHost))
      {
        UINT32 RealSz = (E->Size >= E->PaddingData) ? (E->Size - E->PaddingData) : 0U;
        *PtrOut  = (VOID *)(UINTN)(PBase + Cur + sizeof (FB_SMEM_PRIVATE_ENTRY) + E->PaddingHdr);
        *SizeOut = RealSz;
        if (PartIdxOut != NULL)  { *PartIdxOut  = i; }
        if (IsCachedOut != NULL) { *IsCachedOut = FALSE; }
        return TRUE;
      }
      Cur += Step;
    }

    /* 2. Walk cached entries backward: [Sz - 16 .. OffsetFreeCached] */
    CachedStart = Phdr->OffsetFreeCached;
    if (CachedStart >= sizeof (FB_SMEM_PARTITION_HDR) && CachedStart < Sz) {
      UINT32 StartOff = Sz - (UINT32)sizeof (FB_SMEM_PRIVATE_ENTRY);
      CONST volatile FB_SMEM_PRIVATE_ENTRY *Probe =
        (CONST volatile FB_SMEM_PRIVATE_ENTRY *)(UINTN)(PBase + StartOff);
      if (Probe->Canary != SM8750_SMEM_CANARY && CLine >= 16U && CLine <= 128U && Sz >= CLine) {
        StartOff = Sz - CLine;
      }
      Cur = StartOff;
      while (Cur >= CachedStart && Cur >= sizeof (FB_SMEM_PARTITION_HDR)) {
        CONST volatile FB_SMEM_PRIVATE_ENTRY *E =
          (CONST volatile FB_SMEM_PRIVATE_ENTRY *)(UINTN)(PBase + Cur);
        UINT32 Step;
        if (E->Canary != SM8750_SMEM_CANARY) {
          break;
        }
        if (E->Size > Cur) {
          break;
        }
        if ((UINT32)E->Item == ItemId &&
            FbRawSmemEntryMatchesHost (H0, H1, E->Host0, E->Host1, RemoteHost))
        {
          UINT32 RealSz = (E->Size >= E->PaddingData) ? (E->Size - E->PaddingData) : 0U;
          *PtrOut  = (VOID *)(UINTN)(PBase + Cur - E->Size);
          *SizeOut = RealSz;
          if (PartIdxOut != NULL)  { *PartIdxOut  = i; }
          if (IsCachedOut != NULL) { *IsCachedOut = TRUE; }
          return TRUE;
        }
        Step = (UINT32)sizeof (FB_SMEM_PRIVATE_ENTRY) + (UINT32)E->PaddingHdr + E->Size;
        if (Step < sizeof (FB_SMEM_PRIVATE_ENTRY) || Step > Cur) {
          break;
        }
        Cur -= Step;
      }
    }
  }

  return FALSE;
}

STATIC
VOID
FbRawSmemDumpHostItems (
  IN CONST CHAR8 *Tag,
  IN UINT16       RemoteHost
  )
{
  CONST volatile FB_SMEM_PTABLE *Toc =
    (CONST volatile FB_SMEM_PTABLE *)(UINTN)SM8750_SMEM_TOC_PHYS;
  UINT32  NumEntries;
  UINT32  i;
  BOOLEAN AnyPart = FALSE;

  if (Toc->Magic != SM8750_SMEM_TOC_MAGIC || Toc->Version != 1U) {
    FbSendInfoSync ("%a SMEM: bad TOC magic=0x%08x", Tag, Toc->Magic);
    return;
  }

  NumEntries = (Toc->NumEntries > 60U) ? 60U : Toc->NumEntries;
  for (i = 0U; i < NumEntries; i++) {
    UINT32 Off   = Toc->Entry[i].Offset;
    UINT32 Sz    = Toc->Entry[i].Size;
    UINT16 H0    = Toc->Entry[i].Host0;
    UINT16 H1    = Toc->Entry[i].Host1;
    UINT32 CLine = Toc->Entry[i].Cacheline;
    UINT64 PBase;
    CONST volatile FB_SMEM_PARTITION_HDR *Phdr;
    UINT32 UncachedEnd, CachedStart, Cur;
    CHAR8  Line[56];
    UINTN  Pos = 0U;
    UINT32 Count = 0U;

    if (Off == 0U || Sz < sizeof (FB_SMEM_PARTITION_HDR) || (Off + Sz) > SM8750_SMEM_SIZE_BYTES) {
      continue;
    }
    if (!FbRawSmemPartitionMatchesHost (H0, H1, RemoteHost)) {
      continue;
    }
    PBase = SM8750_SMEM_BASE_PHYS + (UINT64)Off;
    Phdr  = (CONST volatile FB_SMEM_PARTITION_HDR *)(UINTN)PBase;
    if (Phdr->Magic != SM8750_SMEM_PRT_MAGIC) {
      continue;
    }
    AnyPart = TRUE;
    UncachedEnd = (Phdr->OffsetFreeUncached > Sz) ? Sz : Phdr->OffsetFreeUncached;
    CachedStart = Phdr->OffsetFreeCached;

    if (H0 != SM8750_SMEM_HOST_GLOBAL) {
      FbSendInfoSync ("%a P[%u](%u,%u) u=%x c=%x/%x",
        Tag, i, H0, H1, UncachedEnd, CachedStart, Sz);
    }

    Line[0] = '\0';
    Cur = sizeof (FB_SMEM_PARTITION_HDR);
    while ((Cur + sizeof (FB_SMEM_PRIVATE_ENTRY)) <= UncachedEnd) {
      CONST volatile FB_SMEM_PRIVATE_ENTRY *E =
        (CONST volatile FB_SMEM_PRIVATE_ENTRY *)(UINTN)(PBase + Cur);
      UINT32 Step;
      if (E->Canary != SM8750_SMEM_CANARY) {
        break;
      }
      Step = (UINT32)sizeof (FB_SMEM_PRIVATE_ENTRY) + (UINT32)E->PaddingHdr + E->Size;
      if (Step < sizeof (FB_SMEM_PRIVATE_ENTRY) || (Cur + Step) > Sz) {
        break;
      }
      if (FbRawSmemEntryMatchesHost (H0, H1, E->Host0, E->Host1, RemoteHost)) {
        CHAR8 Tok[12];
        UINTN TokLen;
        AsciiSPrint (Tok, sizeof (Tok), "%a%u", (Pos > 0U) ? "," : "", (UINT32)E->Item);
        TokLen = AsciiStrLen (Tok);
        if (Pos + TokLen < (sizeof (Line) - 1U)) {
          CopyMem (Line + Pos, Tok, TokLen + 1U);
          Pos += TokLen;
        }
        Count++;
      }
      Cur += Step;
    }

    if (CachedStart >= sizeof (FB_SMEM_PARTITION_HDR) && CachedStart < Sz) {
      UINT32 StartOff = Sz - (UINT32)sizeof (FB_SMEM_PRIVATE_ENTRY);
      CONST volatile FB_SMEM_PRIVATE_ENTRY *Probe =
        (CONST volatile FB_SMEM_PRIVATE_ENTRY *)(UINTN)(PBase + StartOff);
      if (Probe->Canary != SM8750_SMEM_CANARY && CLine >= 16U && CLine <= 128U && Sz >= CLine) {
        StartOff = Sz - CLine;
      }
      Cur = StartOff;
      while (Cur >= CachedStart && Cur >= sizeof (FB_SMEM_PARTITION_HDR)) {
        CONST volatile FB_SMEM_PRIVATE_ENTRY *E =
          (CONST volatile FB_SMEM_PRIVATE_ENTRY *)(UINTN)(PBase + Cur);
        UINT32 Step;
        if (E->Canary != SM8750_SMEM_CANARY || E->Size > Cur) {
          break;
        }
        if (FbRawSmemEntryMatchesHost (H0, H1, E->Host0, E->Host1, RemoteHost)) {
          CHAR8 Tok[12];
          UINTN TokLen;
          AsciiSPrint (Tok, sizeof (Tok), "%a%uc", (Pos > 0U) ? "," : "", (UINT32)E->Item);
          TokLen = AsciiStrLen (Tok);
          if (Pos + TokLen < (sizeof (Line) - 1U)) {
            CopyMem (Line + Pos, Tok, TokLen + 1U);
            Pos += TokLen;
          }
          Count++;
        }
        Step = (UINT32)sizeof (FB_SMEM_PRIVATE_ENTRY) + (UINT32)E->PaddingHdr + E->Size;
        if (Step < sizeof (FB_SMEM_PRIVATE_ENTRY) || Step > Cur) {
          break;
        }
        Cur -= Step;
      }
    }

    if (Count > 0U || H0 != SM8750_SMEM_HOST_GLOBAL) {
      FbSendInfoSync ("%a[%u] n=%u: %a", Tag, i, Count, (Pos > 0U) ? Line : "<none>");
    }
  }

  if (!AnyPart) {
    FbSendInfoSync ("%a SMEM: no partition for host %u", Tag, RemoteHost);
  }
}

STATIC
BOOLEAN
FbReadSmp2pRaw (
  IN  UINT16   RemoteHost,
  IN  UINT32   ItemId,
  OUT BOOLEAN *HdrFoundOut,
  OUT UINT32  *ValOut,
  OUT UINT32  *MagicOut,
  OUT UINT16  *ValidOut,
  OUT UINT32  *FlagsOut OPTIONAL,
  OUT UINT32  *VerFeatOut OPTIONAL
  )
{
  VOID               *Buf = NULL;
  UINT32              Sz  = 0U;
  FB_SMP2P_SMEM_ITEM *Item;
  UINT16              Cnt;
  UINT16              i;

  if (HdrFoundOut != NULL) { *HdrFoundOut = FALSE; }
  *ValOut   = 0U;
  *MagicOut = 0U;
  *ValidOut = 0U;
  if (FlagsOut != NULL)   { *FlagsOut   = 0U; }
  if (VerFeatOut != NULL) { *VerFeatOut = 0U; }

  if (!FbRawSmemFindItem (RemoteHost, ItemId, &Buf, &Sz, NULL, NULL)) {
    if (!FbReadSmemItem (RemoteHost, ItemId, &Buf, &Sz)) {
      return FALSE;
    }
  }
  if (Buf == NULL || Sz < 0x14U) {
    return FALSE;
  }

  Item      = (FB_SMP2P_SMEM_ITEM *)Buf;
  *MagicOut = Item->Magic;
  *ValidOut = Item->ValidEntries;
  if (FlagsOut != NULL)   { *FlagsOut   = Item->Flags; }
  if (VerFeatOut != NULL) { *VerFeatOut = Item->VerFeatures; }
  if (Item->Magic != 0x504D5324U) { /* "$SMP" */
    return FALSE;
  }
  if (HdrFoundOut != NULL) { *HdrFoundOut = TRUE; }

  Cnt = Item->ValidEntries;
  if (Cnt > 16U) {
    Cnt = 16U;
  }
  for (i = 0U; i < Cnt; i++) {
    if ((UINT32)(0x14U + ((UINT32)(i + 1U) * sizeof (FB_SMP2P_ENTRY))) > Sz) {
      break;
    }
    if (AsciiStrnCmp (Item->Entries[i].Name, "slave-kernel", 12) == 0) {
      *ValOut = Item->Entries[i].Value;
      return TRUE;
    }
  }
  return FALSE;
}

STATIC
VOID
FbEmitSmp2pEntries (
  IN CONST CHAR8 *Tag,
  IN UINT16       RemoteHost,
  IN UINT32       ItemId
  )
{
  VOID               *Buf = NULL;
  UINT32              Sz  = 0U;
  FB_SMP2P_SMEM_ITEM *Item;
  UINT16              Cnt, i;

  if (!FbRawSmemFindItem (RemoteHost, ItemId, &Buf, &Sz, NULL, NULL)) {
    if (!FbReadSmemItem (RemoteHost, ItemId, &Buf, &Sz)) {
      FbSendInfoSync ("%a(%u): <not allocated>", Tag, ItemId);
      return;
    }
  }
  if (Buf == NULL || Sz < 0x14U) {
    FbSendInfoSync ("%a(%u): <short sz=%u>", Tag, ItemId, Sz);
    return;
  }

  Item = (FB_SMP2P_SMEM_ITEM *)Buf;
  FbSendInfoSync ("%a(%u): m=%08x vf=%x p=%u->%u n=%u/%u f=%x",
    Tag, ItemId, Item->Magic, Item->VerFeatures,
    Item->LocalPid, Item->RemotePid, Item->ValidEntries, Item->TotalEntries, Item->Flags);

  if (Item->Magic != 0x504D5324U) {
    return;
  }
  Cnt = (Item->ValidEntries > 8U) ? 8U : Item->ValidEntries;
  for (i = 0U; i < Cnt; i++) {
    CHAR8 Name[17];
    if ((UINT32)(0x14U + ((UINT32)(i + 1U) * sizeof (FB_SMP2P_ENTRY))) > Sz) {
      break;
    }
    CopyMem (Name, Item->Entries[i].Name, 16U);
    Name[16] = '\0';
    FbSendInfoSync ("  [%u] %a = 0x%08x", i, Name, Item->Entries[i].Value);
  }
}

STATIC
VOID
FbEmitSmemCrashReason (
  IN CONST CHAR8 *Tag,
  IN UINT16       RemoteHost,
  IN UINT32       ItemId
  )
{
  VOID  *Buf = NULL;
  UINT32 Sz  = 0U;
  CHAR8  Line[48];
  UINTN  n, i;

  if (!FbRawSmemFindItem (RemoteHost, ItemId, &Buf, &Sz, NULL, NULL)) {
    if (!FbReadSmemItem (RemoteHost, ItemId, &Buf, &Sz)) {
      FbSendInfoSync ("%a CRASH(%u): <none>", Tag, ItemId);
      return;
    }
  }
  if (Buf == NULL || Sz == 0U) {
    FbSendInfoSync ("%a CRASH(%u): <none>", Tag, ItemId);
    return;
  }

  n = (Sz < (sizeof (Line) - 1U)) ? (UINTN)Sz : (sizeof (Line) - 1U);
  for (i = 0U; i < n; i++) {
    UINT8 c = ((CONST UINT8 *)Buf)[i];
    if (c == 0U) {
      break;
    }
    Line[i] = (c >= 0x20U && c < 0x7FU) ? (CHAR8)c : ' ';
  }
  Line[i] = '\0';
  if (i == 0U) {
    FbSendInfoSync ("%a CRASH(%u): <empty len=%u>", Tag, ItemId, Sz);
  } else {
    FbSendInfoSync ("%a CRASH(%u): %a", Tag, ItemId, Line);
  }
}

/* ============================================================================
 * Binary-Verified SM8750 AOSS QMP & IPCC MPROC Driver
 * (Matches GlinkDxe.efi 0x7b14..0x80f4, IPCCDxe.efi 0x2418, & Linux qcom_aoss.c)
 * ============================================================================ */
STATIC
VOID
FbIpccSendMproc (
  IN UINT16  ClientId,
  IN UINT16  SignalId
  )
{
  UINT32 Val = (((UINT32)ClientId) << 16) | (UINT32)SignalId;
  MemoryFence ();
  *(volatile UINT32 *)(UINTN)SM8750_IPCC_MPROC_SEND_ID = Val;
  MemoryFence ();
}

STATIC
VOID
FbQmpDumpChannel (
  IN CONST CHAR8 *Tag,
  IN UINT64       BaseAddr
  )
{
  UINT32 Magic  = FbMmioRead32 ((UINTN)(BaseAddr + SM8750_QMP_OFF_MAGIC));
  UINT32 uL     = FbMmioRead32 ((UINTN)(BaseAddr + SM8750_QMP_OFF_UCORE_LINK));
  UINT32 uLA    = FbMmioRead32 ((UINTN)(BaseAddr + SM8750_QMP_OFF_UCORE_LACK));
  UINT32 uC     = FbMmioRead32 ((UINTN)(BaseAddr + SM8750_QMP_OFF_UCORE_CH));
  UINT32 uCA    = FbMmioRead32 ((UINTN)(BaseAddr + SM8750_QMP_OFF_UCORE_CACK));
  UINT32 mL     = FbMmioRead32 ((UINTN)(BaseAddr + SM8750_QMP_OFF_MCORE_LINK));
  UINT32 mLA    = FbMmioRead32 ((UINTN)(BaseAddr + SM8750_QMP_OFF_MCORE_LACK));
  UINT32 mC     = FbMmioRead32 ((UINTN)(BaseAddr + SM8750_QMP_OFF_MCORE_CH));
  UINT32 mCA    = FbMmioRead32 ((UINTN)(BaseAddr + SM8750_QMP_OFF_MCORE_CACK));
  UINT32 mSz    = FbMmioRead32 ((UINTN)(BaseAddr + SM8750_QMP_OFF_MCORE_MSZ));
  UINT32 mOff   = FbMmioRead32 ((UINTN)(BaseAddr + SM8750_QMP_OFF_MCORE_MOFF));
  UINT32 TxLen  = 0xFFFFFFFFU;

  if (mOff >= 0x3CU && mOff <= 0x3FCU) {
    TxLen = FbMmioRead32 ((UINTN)(BaseAddr + mOff));
  }

  FbSendInfoSync ("QMP %a M=%08x uL=%04x/%04x uC=%04x/%04x",
    Tag, Magic, uL & 0xFFFFU, uLA & 0xFFFFU, uC & 0xFFFFU, uCA & 0xFFFFU);
  FbSendInfoSync ("QMP %a mL=%04x/%04x mC=%04x/%04x %x+%x t=%x",
    Tag, mL & 0xFFFFU, mLA & 0xFFFFU, mC & 0xFFFFU, mCA & 0xFFFFU, mOff, mSz, TxLen);
}

STATIC
EFI_STATUS
FbQmpEnsureOpenApps (
  IN BOOLEAN  EmitInfo
  )
{
  UINT64 Base = SM8750_QMP_AOP_APPS_BASE;
  UINT32 Magic, Ver, mSz, mOff, uL, uC, WaitMs;

  Magic = FbMmioRead32 ((UINTN)(Base + SM8750_QMP_OFF_MAGIC));
  Ver   = FbMmioRead32 ((UINTN)(Base + SM8750_QMP_OFF_VERSION));
  mSz   = FbMmioRead32 ((UINTN)(Base + SM8750_QMP_OFF_MCORE_MSZ));
  mOff  = FbMmioRead32 ((UINTN)(Base + SM8750_QMP_OFF_MCORE_MOFF));

  if (Magic != SM8750_QMP_MAGIC || Ver != 1U || mSz < 0x44U || mOff < 0x3CU || (mOff + mSz) > 0x400U) {
    if (EmitInfo) {
      FbSendInfoSync ("QMP open FAIL: M=%08x V=%u off=%x sz=%x", Magic, Ver, mOff, mSz);
    }
    return EFI_DEVICE_ERROR;
  }

  /* Already fully UP? */
  if (FbMmioRead32 ((UINTN)(Base + SM8750_QMP_OFF_MCORE_LINK)) == SM8750_QMP_STATE_UP &&
      FbMmioRead32 ((UINTN)(Base + SM8750_QMP_OFF_MCORE_LACK)) == SM8750_QMP_STATE_UP &&
      FbMmioRead32 ((UINTN)(Base + SM8750_QMP_OFF_MCORE_CH))   == SM8750_QMP_STATE_UP &&
      FbMmioRead32 ((UINTN)(Base + SM8750_QMP_OFF_MCORE_CACK)) == SM8750_QMP_STATE_UP &&
      FbMmioRead32 ((UINTN)(Base + SM8750_QMP_OFF_UCORE_CH))   == SM8750_QMP_STATE_UP &&
      FbMmioRead32 ((UINTN)(Base + SM8750_QMP_OFF_UCORE_CACK)) == SM8750_QMP_STATE_UP)
  {
    if (EmitInfo) {
      FbSendInfoSync ("QMP aop_apps: already OPEN (sz=%u off=0x%x)", mSz, mOff);
    }
    return EFI_SUCCESS;
  }

  /* Step 1: Link handshake (if not already up) */
  if (FbMmioRead32 ((UINTN)(Base + SM8750_QMP_OFF_MCORE_LINK)) != SM8750_QMP_STATE_UP ||
      FbMmioRead32 ((UINTN)(Base + SM8750_QMP_OFF_MCORE_LACK)) != SM8750_QMP_STATE_UP)
  {
    uL = FbMmioRead32 ((UINTN)(Base + SM8750_QMP_OFF_UCORE_LINK));
    FbMmioWrite32 ((UINTN)(Base + SM8750_QMP_OFF_UCORE_LACK), uL);
    FbMmioWrite32 ((UINTN)(Base + SM8750_QMP_OFF_MCORE_LINK), SM8750_QMP_STATE_UP);
    (VOID)FbMmioRead32 ((UINTN)(Base + SM8750_QMP_OFF_MCORE_LINK)); /* flush posted write */
    FbIpccSendMproc (0U, 0U);

    for (WaitMs = 0U; WaitMs < 500U; WaitMs++) {
      if (FbMmioRead32 ((UINTN)(Base + SM8750_QMP_OFF_MCORE_LACK)) == SM8750_QMP_STATE_UP) {
        break;
      }
      gBS->Stall (1000U);
    }
    if (FbMmioRead32 ((UINTN)(Base + SM8750_QMP_OFF_MCORE_LACK)) != SM8750_QMP_STATE_UP) {
      if (EmitInfo) {
        FbSendInfoSync ("QMP open TIMEOUT: link ack (uL=%x mLA=%x)",
          uL, FbMmioRead32 ((UINTN)(Base + SM8750_QMP_OFF_MCORE_LACK)));
      }
      return EFI_TIMEOUT;
    }
  }

  /* Step 2: Channel handshake */
  FbMmioWrite32 ((UINTN)(Base + SM8750_QMP_OFF_MCORE_CH), SM8750_QMP_STATE_UP);
  (VOID)FbMmioRead32 ((UINTN)(Base + SM8750_QMP_OFF_MCORE_CH));
  FbIpccSendMproc (0U, 0U);

  for (WaitMs = 0U; WaitMs < 500U; WaitMs++) {
    if (FbMmioRead32 ((UINTN)(Base + SM8750_QMP_OFF_UCORE_CH)) == SM8750_QMP_STATE_UP) {
      break;
    }
    gBS->Stall (1000U);
  }
  uC = FbMmioRead32 ((UINTN)(Base + SM8750_QMP_OFF_UCORE_CH));
  if (uC != SM8750_QMP_STATE_UP) {
    if (EmitInfo) {
      FbSendInfoSync ("QMP open TIMEOUT: ucore ch (uC=%x)", uC);
    }
    return EFI_TIMEOUT;
  }

  FbMmioWrite32 ((UINTN)(Base + SM8750_QMP_OFF_UCORE_CACK), uC);
  (VOID)FbMmioRead32 ((UINTN)(Base + SM8750_QMP_OFF_UCORE_CACK));
  FbIpccSendMproc (0U, 0U);

  for (WaitMs = 0U; WaitMs < 500U; WaitMs++) {
    if (FbMmioRead32 ((UINTN)(Base + SM8750_QMP_OFF_MCORE_CACK)) == SM8750_QMP_STATE_UP) {
      break;
    }
    gBS->Stall (1000U);
  }
  if (FbMmioRead32 ((UINTN)(Base + SM8750_QMP_OFF_MCORE_CACK)) != SM8750_QMP_STATE_UP) {
    if (EmitInfo) {
      FbSendInfoSync ("QMP open TIMEOUT: mcore ch ack (mCA=%x)",
        FbMmioRead32 ((UINTN)(Base + SM8750_QMP_OFF_MCORE_CACK)));
    }
    return EFI_TIMEOUT;
  }

  if (EmitInfo) {
    FbSendInfoSync ("QMP aop_apps: OPEN OK (sz=%u off=0x%x)", mSz, mOff);
  }
  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
FbQmpSendApps (
  IN CONST CHAR8 *Msg,
  IN BOOLEAN      EmitInfo
  )
{
  EFI_STATUS Status;
  UINT64     Base = SM8750_QMP_AOP_APPS_BASE;
  UINT32     mSz, mOff, MaxPayload, MsgLen, SendLen, WaitMs, i;
  UINT32     Words[24]; /* up to 96 bytes */

  Status = FbQmpEnsureOpenApps (EmitInfo);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  mSz        = FbMmioRead32 ((UINTN)(Base + SM8750_QMP_OFF_MCORE_MSZ));
  mOff       = FbMmioRead32 ((UINTN)(Base + SM8750_QMP_OFF_MCORE_MOFF));
  MaxPayload = (mSz > 4U) ? ((mSz - 4U) & ~3U) : 0U;
  if (MaxPayload > sizeof (Words)) {
    MaxPayload = sizeof (Words);
  }

  MsgLen = (UINT32)AsciiStrLen (Msg);
  if ((MsgLen + 1U) > MaxPayload) {
    return EFI_INVALID_PARAMETER;
  }

  /* Match Pakala ClockDxe.efi (0x40 = 64B zero-padded) and Linux qcom_aoss.c (<=96B, 4B aligned) */
  SendLen = ((MsgLen + 1U) <= 64U && MaxPayload >= 64U) ? 64U : (((MsgLen + 1U + 3U) & ~3U));
  if (SendLen > MaxPayload) {
    SendLen = MaxPayload;
  }

  /* Ensure mailbox is idle */
  for (WaitMs = 0U; WaitMs < 200U; WaitMs++) {
    if (FbMmioRead32 ((UINTN)(Base + mOff)) == 0U) {
      break;
    }
    gBS->Stall (1000U);
  }
  if (FbMmioRead32 ((UINTN)(Base + mOff)) != 0U) {
    if (EmitInfo) {
      FbSendInfoSync ("QMP TX BUSY: txlen=%x", FbMmioRead32 ((UINTN)(Base + mOff)));
    }
    return EFI_NOT_READY;
  }

  ZeroMem (Words, sizeof (Words));
  CopyMem (Words, Msg, MsgLen);

  /* AOSS MSGRAM requires strictly 32-bit MMIO writes */
  for (i = 0U; i < (SendLen / 4U); i++) {
    FbMmioWrite32 ((UINTN)(Base + mOff + 4U + (i * 4U)), Words[i]);
  }
  MemoryFence ();
  FbMmioWrite32 ((UINTN)(Base + mOff), SendLen);
  (VOID)FbMmioRead32 ((UINTN)(Base + mOff)); /* flush posted write */
  FbIpccSendMproc (0U, 0U);

  for (WaitMs = 0U; WaitMs < 500U; WaitMs++) {
    if (FbMmioRead32 ((UINTN)(Base + mOff)) == 0U) {
      if (EmitInfo) {
        FbSendInfoSync ("QMP TX ACK OK (%ums, len=%u)", WaitMs, SendLen);
      }
      return EFI_SUCCESS;
    }
    gBS->Stall (1000U);
  }

  /* Timeout: clear pending txlen so mailbox doesn't wedge */
  FbMmioWrite32 ((UINTN)(Base + mOff), 0U);
  if (EmitInfo) {
    FbSendInfoSync ("QMP TX TIMEOUT (500ms, len=%u)", SendLen);
  }
  return EFI_TIMEOUT;
}

STATIC
VOID
FbHandleCdspDiag (
  VOID
  )
{
  VOID    *Pil = NULL, *Npa = NULL, *Smem = NULL, *ProxyDtb = NULL, *ProxyCdsp = NULL;
  BOOLEAN  ScmOk;
  UINT32   Isp19, Isa19, Isp8, IpccCfg;
  CHAR8    ImemStr[52];
  UINTN    Off, i;

  (VOID)gBS->LocateProtocol (&mFbQcomPilProtocolGuid, NULL, &Pil);
  ScmOk = Np05jScmIsAvailable ();
  (VOID)gBS->LocateProtocol (&mFbNpaProtocolGuid, NULL, &Npa);
  (VOID)gBS->LocateProtocol (&mFbSmemProtocolGuid, NULL, &Smem);
  (VOID)gBS->LocateProtocol (&mFbCdspDtbProxyGuid, NULL, &ProxyDtb);
  (VOID)gBS->LocateProtocol (&mFbCdspProxyGuid, NULL, &ProxyCdsp);

  FbSendInfoSync ("DIAG4: PIL=%a SCM=%a NPA=%a SMEM=%a P25=%a GS=%u",
    Pil ? "OK" : "NO", ScmOk ? "OK" : "NO", Npa ? "OK" : "NO", Smem ? "OK" : "NO",
    ProxyDtb ? "OK" : "NO", mGlobalSyncAssigned ? 1U : 0U);

  /* CDSP Hardware Watchdog (INTID 610 = ISP19 bit 2) & IPCC MPROC (INTID 261 = ISP8 bit 5) */
  Isp19   = FbMmioRead32 ((UINTN)SM8750_GICD_ISPENDR19);
  Isa19   = FbMmioRead32 ((UINTN)SM8750_GICD_ISACTIVER19);
  Isp8    = FbMmioRead32 ((UINTN)SM8750_GICD_ISPENDR8);
  IpccCfg = FbMmioRead32 ((UINTN)(SM8750_IPCC_MPROC_BASE + 0x08ULL));
  FbSendInfoSync ("WDOG(610)=%u/%u IPCC(261)=%u ISP8=%08x CFG=%x",
    (Isp19 >> 2) & 1U, (Isa19 >> 2) & 1U, (Isp8 >> 5) & 1U, Isp8, IpccCfg);

  /* AOSS QMP channel descriptor (ONLY HLOS-owned aop_apps @ 0x0C300000;
   * 0x0C330000/0x0C340000 are XPU-protected to CDSP/ADSP!) */
  FbQmpDumpChannel ("apps", SM8750_QMP_AOP_APPS_BASE);

  /* Raw SMEM TOC partition item lists (bypasses SmemDxe.efi!) */
  FbRawSmemDumpHostItems ("CDSP", 5U);
  FbRawSmemDumpHostItems ("ADSP", 2U);

  /* Detailed SMP2P headers & entries (verified directions: RX=94/443, TX=432/429) */
  FbEmitSmp2pEntries ("CDSP_RX", 5U, SM8750_SMP2P_CDSP_RX_ID);
  FbEmitSmp2pEntries ("CDSP_TX", 5U, SM8750_SMP2P_CDSP_TX_ID);
  FbEmitSmemCrashReason ("CDSP", 5U, 601U);

  FbEmitSmp2pEntries ("ADSP_RX", 2U, SM8750_SMP2P_ADSP_RX_ID);
  FbEmitSmp2pEntries ("ADSP_TX", 2U, SM8750_SMP2P_ADSP_TX_ID);
  FbEmitSmemCrashReason ("ADSP", 2U, 423U);

  /* Compact IMEM PIL first 48B (enough to see 'cdsp' / 'adsp' active slot) */
  Off = 0U;
  for (i = 0U; i < 48U; i++) {
    UINT8 c = *(CONST volatile UINT8 *)(UINTN)(SM8750_IMEM_PIL_INFO_ADDR + Off + i);
    ImemStr[i] = (c >= 0x20U && c < 0x7FU) ? (CHAR8)c : '.';
  }
  ImemStr[48] = '\0';
  FbSendInfoSync ("IMEM+00: %a", ImemStr);

  FbQueueResponse ("OKAY");
}

STATIC
VOID
FbHandleSmp2pPing (
  IN CONST CHAR8 *Tag,
  IN UINT16       RemoteHost,
  IN UINT32       RxItemId,
  IN UINT32       TxItemId,
  IN UINT16       IpccClient,
  IN UINT16       IpccSig,
  IN UINT32       CrashItemId
  )
{
  EFI_STATUS           Status;
  FB_SMEM_PROTOCOL    *Smem = NULL;
  FB_SMEM_ALLOC_PARAMS Params;
  VOID                *RxBuf = NULL;
  VOID                *TxBuf = NULL;
  UINT32               RxSz = 0U, TxSz = 0U;
  FB_SMP2P_SMEM_ITEM  *TxItem;
  UINT32               RemoteVerFeat = 0x00000101U;
  UINT32               PreFlags = 0U;
  UINT16               PreValid = 0U;
  UINT32               WaitMs;
  UINT32               Isp8Pre, Isp8Post, Isp19;

  Isp8Pre = FbMmioRead32 ((UINTN)SM8750_GICD_ISPENDR8);
  if (FbRawSmemFindItem (RemoteHost, RxItemId, &RxBuf, &RxSz, NULL, NULL) && RxBuf != NULL && RxSz >= 0x14U) {
    FB_SMP2P_SMEM_ITEM *RxItem = (FB_SMP2P_SMEM_ITEM *)RxBuf;
    RemoteVerFeat = RxItem->VerFeatures;
    PreValid      = RxItem->ValidEntries;
    PreFlags      = RxItem->Flags;
    FbSendInfoSync ("%a pre RX(%u): m=%08x vf=%x p=%u->%u n=%u f=%x ip=%u",
      Tag, RxItemId, RxItem->Magic, RxItem->VerFeatures,
      RxItem->LocalPid, RxItem->RemotePid, PreValid, PreFlags, (Isp8Pre >> 5) & 1U);
  } else {
    FbSendInfoSync ("%a pre RX(%u): <not found> ip=%u", Tag, RxItemId, (Isp8Pre >> 5) & 1U);
  }

  /* Locate or allocate APPS->Remote outbound SMP2P SMEM item */
  if (!FbRawSmemFindItem (RemoteHost, TxItemId, &TxBuf, &TxSz, NULL, NULL)) {
    Status = gBS->LocateProtocol (&mFbSmemProtocolGuid, NULL, (VOID **)&Smem);
    if (!EFI_ERROR (Status) && Smem != NULL && Smem->AllocEx != NULL) {
      ZeroMem (&Params, sizeof (Params));
      Params.RemoteHost = RemoteHost;
      Params.SmemType   = TxItemId;
      Params.Size       = (UINT32)sizeof (FB_SMP2P_SMEM_ITEM);
      Params.Flags      = 0U;
      Status = Smem->AllocEx (&Params);
      FbSendInfoSync ("%a AllocEx(%u,%u): %r @%x sz=%u",
        Tag, RemoteHost, TxItemId, Status, (UINT32)(UINTN)Params.Buffer, Params.Size);
      if (!EFI_ERROR (Status) && Params.Buffer != NULL) {
        TxBuf = Params.Buffer;
        TxSz  = Params.Size;
      }
    }
  } else {
    FbSendInfoSync ("%a TX(%u): exists @%x sz=%u", Tag, TxItemId, (UINT32)(UINTN)TxBuf, TxSz);
  }

  if (TxBuf == NULL || TxSz < sizeof (FB_SMP2P_SMEM_ITEM)) {
    FbQueueResponse ("FAILCannot allocate SMEM (%u,%u)", RemoteHost, TxItemId);
    return;
  }

  /* Match Windows qcglink8480.sys 2-step SMP2P open + master-kernel creation */
  TxItem = (FB_SMP2P_SMEM_ITEM *)TxBuf;
  if (TxItem->Magic != 0x504D5324U) {
    ZeroMem (TxItem, sizeof (FB_SMP2P_SMEM_ITEM));
    TxItem->VerFeatures  = (RemoteVerFeat != 0U) ? RemoteVerFeat : 0x00000101U;
    TxItem->LocalPid     = 0U;
    TxItem->RemotePid    = RemoteHost;
    TxItem->TotalEntries = 16U;
    TxItem->ValidEntries = 0U;
    TxItem->Flags        = 0U;
    MemoryFence ();
    TxItem->Magic        = 0x504D5324U;
    MemoryFence ();
    FbIpccSendMproc (IpccClient, IpccSig);
    gBS->Stall (5000U);

    CopyMem (TxItem->Entries[0].Name, "master-kernel", 14U);
    TxItem->Entries[0].Value = 0U;
    MemoryFence ();
    TxItem->ValidEntries = 1U;
    MemoryFence ();
  }

  FbSendInfoSync ("%a: ringing IPCC(eCID=%u, sig=%u)...", Tag, IpccClient, IpccSig);
  FbIpccSendMproc (IpccClient, IpccSig);

  for (WaitMs = 0U; WaitMs <= 1000U; WaitMs += 10U) {
    MemoryFence ();
    if (FbRawSmemFindItem (RemoteHost, RxItemId, &RxBuf, &RxSz, NULL, NULL) && RxBuf != NULL && RxSz >= 0x14U) {
      FB_SMP2P_SMEM_ITEM *RxItem = (FB_SMP2P_SMEM_ITEM *)RxBuf;
      if (RxItem->ValidEntries > PreValid || RxItem->Flags != PreFlags) {
        FbSendInfoSync ("%a REPLY @ %ums! n=%u f=%x",
          Tag, WaitMs, RxItem->ValidEntries, RxItem->Flags);
        break;
      }
    }
    if (WaitMs < 1000U) {
      gBS->Stall (10000U);
    }
  }

  FbEmitSmp2pEntries (Tag, RemoteHost, RxItemId);
  FbEmitSmemCrashReason (Tag, RemoteHost, CrashItemId);
  Isp8Post = FbMmioRead32 ((UINTN)SM8750_GICD_ISPENDR8);
  Isp19    = FbMmioRead32 ((UINTN)SM8750_GICD_ISPENDR19);
  FbSendInfoSync ("%a post: WDOG=%u IPCC(261)=%u->%u ISP8=%08x",
    Tag, (Isp19 >> 2) & 1U, (Isp8Pre >> 5) & 1U, (Isp8Post >> 5) & 1U, Isp8Post);
  FbQueueResponse ("OKAY");
}

STATIC
VOID
FbHandleSmemDumpHost (
  IN CONST CHAR8 *Tag,
  IN UINT16       RemoteHost
  )
{
  CONST volatile FB_SMEM_PTABLE *Toc =
    (CONST volatile FB_SMEM_PTABLE *)(UINTN)SM8750_SMEM_TOC_PHYS;
  UINT32 NumEntries, i;

  FbSendInfoSync ("%a IPCC VER=%08x ID=%08x CFG=%08x ISP8=%08x",
    Tag,
    FbMmioRead32 ((UINTN)(SM8750_IPCC_MPROC_BASE + 0x00ULL)),
    FbMmioRead32 ((UINTN)(SM8750_IPCC_MPROC_BASE + 0x04ULL)),
    FbMmioRead32 ((UINTN)(SM8750_IPCC_MPROC_BASE + 0x08ULL)),
    FbMmioRead32 ((UINTN)SM8750_GICD_ISPENDR8));

  if (Toc->Magic != SM8750_SMEM_TOC_MAGIC || Toc->Version != 1U) {
    FbQueueResponse ("FAILBad SMEM TOC");
    return;
  }

  NumEntries = (Toc->NumEntries > 60U) ? 60U : Toc->NumEntries;
  for (i = 0U; i < NumEntries; i++) {
    UINT32 Off = Toc->Entry[i].Offset;
    UINT32 Sz  = Toc->Entry[i].Size;
    UINT16 H0  = Toc->Entry[i].Host0;
    UINT16 H1  = Toc->Entry[i].Host1;
    UINT64 PBase;
    CONST volatile FB_SMEM_PARTITION_HDR *Phdr;
    UINT32 UncachedEnd, Cur;

    if (Off == 0U || Sz < sizeof (FB_SMEM_PARTITION_HDR) || (Off + Sz) > SM8750_SMEM_SIZE_BYTES) {
      continue;
    }
    if (!((H0 == 0U && H1 == RemoteHost) || (H0 == RemoteHost && H1 == 0U))) {
      continue;
    }
    PBase = SM8750_SMEM_BASE_PHYS + (UINT64)Off;
    Phdr  = (CONST volatile FB_SMEM_PARTITION_HDR *)(UINTN)PBase;
    if (Phdr->Magic != SM8750_SMEM_PRT_MAGIC) {
      continue;
    }
    UncachedEnd = (Phdr->OffsetFreeUncached > Sz) ? Sz : Phdr->OffsetFreeUncached;
    FbSendInfoSync ("%a P[%u](%u,%u) u=%x/%x", Tag, i, H0, H1, UncachedEnd, Sz);

    Cur = sizeof (FB_SMEM_PARTITION_HDR);
    while ((Cur + sizeof (FB_SMEM_PRIVATE_ENTRY)) <= UncachedEnd) {
      CONST volatile FB_SMEM_PRIVATE_ENTRY *E =
        (CONST volatile FB_SMEM_PRIVATE_ENTRY *)(UINTN)(PBase + Cur);
      UINT32 Step, RealSz, W[4] = { 0, 0, 0, 0 }, k;
      CONST volatile UINT8 *Data;
      CHAR8 Asc[13];

      if (E->Canary != SM8750_SMEM_CANARY) {
        break;
      }
      Step = (UINT32)sizeof (FB_SMEM_PRIVATE_ENTRY) + (UINT32)E->PaddingHdr + E->Size;
      if (Step < sizeof (FB_SMEM_PRIVATE_ENTRY) || (Cur + Step) > Sz) {
        break;
      }
      RealSz = (E->Size >= E->PaddingData) ? (E->Size - E->PaddingData) : 0U;
      Data   = (CONST volatile UINT8 *)(UINTN)(PBase + Cur + sizeof (FB_SMEM_PRIVATE_ENTRY) + E->PaddingHdr);
      for (k = 0U; k < 4U && ((k * 4U) + 4U) <= RealSz; k++) {
        W[k] = *(CONST volatile UINT32 *)(Data + (k * 4U));
      }
      for (k = 0U; k < 12U && k < RealSz; k++) {
        UINT8 c = Data[k];
        Asc[k] = (c >= 0x20U && c < 0x7FU) ? (CHAR8)c : '.';
      }
      Asc[k] = '\0';
      FbSendInfoSync ("[%3u] %5uB: %08x %08x %08x %08x %a",
        (UINT32)E->Item, RealSz, W[0], W[1], W[2], W[3], Asc);
      Cur += Step;
    }
  }
  FbQueueResponse ("OKAY");
}

STATIC
EFI_STATUS
Np05jBootSoccp (
  IN BOOLEAN  EmitFastbootInfo
  )
{
  EFI_STATUS            Status;
  FB_QCOM_PIL_PROTOCOL *Pil = NULL;
  FB_PIL_SUBSYS_CFG     Cfg;

  if (EmitFastbootInfo) {
    FbSendInfoSync ("SOCCP PIL: start (SubsysID=0x33 @ 0x9EC00000)");
  }
  Status = gBS->LocateProtocol (&mFbQcomPilProtocolGuid, NULL, (VOID **)&Pil);
  if (EFI_ERROR (Status) || Pil == NULL || Pil->ProcessPilImageExt == NULL) {
    if (EmitFastbootInfo) {
      FbQueueResponse ("FAILPILDxe unavailable (%r)", Status);
    }
    return EFI_NOT_FOUND;
  }

  (VOID)FbEnsureModemLunConnected (EmitFastbootInfo);

  ZeroMem (&Cfg, sizeof (Cfg));
  Cfg.Version         = 5ULL;
  Cfg.Type            = 3U; /* ELF_SINGLE (exact xbl_cfg_1.dts FULL_SOCCP_CFG) */
  FbCopyWideStr (Cfg.FwName,           ARRAY_SIZE (Cfg.FwName),           L"FULL_SOCCP");
  FbCopyWideStr (Cfg.PartiLabel,       ARRAY_SIZE (Cfg.PartiLabel),       L"modem_a");
  FbCopyWideStr (Cfg.BackupPartiLabel, ARRAY_SIZE (Cfg.BackupPartiLabel), L"modem_b");
  FbCopyWideStr (Cfg.ImagePath,        ARRAY_SIZE (Cfg.ImagePath),        L"\\image\\soccp.mbn");
  Cfg.SubsysID        = 0x33U;
  Cfg.ResvRegionStart = 0x9EC00000ULL;
  Cfg.ResvRegionSize  = 0x00180000ULL;
  Cfg.ImageLoadInfo   = 0U;
  Cfg.OverrideElfAddr = 0U;
  Cfg.NonFatal        = 1U;

  Status = Pil->ProcessPilImageExt (&Cfg);
  if (EmitFastbootInfo) {
    FbSendInfoSync ("SOCCP PIL DONE: %r", Status);
    if (EFI_ERROR (Status)) {
      FbQueueResponse ("FAILFULL_SOCCP (0x33) failed (%r)", Status);
    } else {
      FbQueueResponse ("OKAY");
    }
  }
  return Status;
}

STATIC
EFI_STATUS
Np05jBootCdspEx (
  IN BOOLEAN  EmitFastbootInfo,
  IN BOOLEAN  DtbOnly,
  IN BOOLEAN  DoHypAssign,
  IN BOOLEAN  DoQmpLoadState,
  IN BOOLEAN  DoTurboVote,
  IN BOOLEAN  UseCdspProxy
  )
{
  EFI_STATUS            Status;
  EFI_STATUS            StatusDtb = EFI_SUCCESS;
  FB_QCOM_PIL_PROTOCOL *Pil       = NULL;
  VOID                 *ProxyDtb  = NULL;
  VOID                 *ProxyMain = NULL;
  FB_PIL_SUBSYS_CFG     Cfg;

  if (EmitFastbootInfo) {
    FbSendInfoSync ("CDSP PIL: Dtb=%u Assign=%u QMP=%u Turbo=%u Prx12=%u",
      DtbOnly ? 1U : 0U, DoHypAssign ? 1U : 0U, DoQmpLoadState ? 1U : 0U,
      DoTurboVote ? 1U : 0U, UseCdspProxy ? 1U : 0U);
  }

  Status = gBS->LocateProtocol (&mFbQcomPilProtocolGuid, NULL, (VOID **)&Pil);
  if (EFI_ERROR (Status) || Pil == NULL || Pil->ProcessPilImageExt == NULL) {
    DEBUG ((DEBUG_WARN, "[Np05jFastbootDxe] PILDxe protocol unavailable (%r)\n", Status));
    if (EmitFastbootInfo) {
      FbQueueResponse ("FAILPILDxe unavailable (%r)", Status);
    }
    return EFI_NOT_FOUND;
  }

  (VOID)gBS->LocateProtocol (&mFbCdspDtbProxyGuid, NULL, &ProxyDtb);
  (VOID)gBS->LocateProtocol (&mFbCdspProxyGuid, NULL, &ProxyMain);
  if (EmitFastbootInfo) {
    FbSendInfoSync ("CDSP PIL: PILDxe=OK ProxyDtb=%a ProxyCdsp=%a",
      (ProxyDtb != NULL) ? "OK" : "MISS",
      (ProxyMain != NULL) ? "OK" : "MISS");
  }

  /* Step 0 (SM8650/SM8750 CRITICAL FIX):
   * Share global_sync_region@0x82600000 (1 MiB) with QCOM_SCM_VMID_CDSP (0x1E) RW(6)
   * matching upstream Linux sm8650_cdsp_resource / sm8750-cdsp-pas! Without this,
   * CDSP's early boot access to 0x82600000 triggers XPU/Hyp violation -> ZTE RAMDUMP. */
  if (!DtbOnly && DoHypAssign) {
    Status = FbHypAssignGlobalSync (EmitFastbootInfo);
    if (EFI_ERROR (Status)) {
      if (EmitFastbootInfo) {
        FbSendInfoSync ("ABORT: HYP_ASSIGN failed (%r) - refusing unshared CDSP boot", Status);
        FbQueueResponse ("FAILHYP_ASSIGN global_sync failed (%r)", Status);
      }
      return Status;
    }
  }

  /* Step 0.5 (Upstream Linux qcom_q6v5_prepare() + Windows qcpep8480.sys parity):
   * Notify AOP via AOSS QMP (0x0C300000) that CDSP image load_state is ON so AOP
   * activates aop_cdsp (0x0C330000) and keeps CDSP power/clock/TCS domains live! */
  if (!DtbOnly && DoQmpLoadState) {
    EFI_STATUS QmpStatus = FbQmpSendApps (
                             "{class: image, res: load_state, name: cdsp, val: on}",
                             EmitFastbootInfo
                             );
    if (EmitFastbootInfo) {
      FbSendInfoSync ("Step0.5 QMP load_state(cdsp,on): %r", QmpStatus);
    }
  }

  /* Step 1 (Android vendor_boot_1.dts parity):
   * Hold persistent TURBO (0x180) votes on vdd_{mx,cx,mxc,nsp,nsp2} via NpaDxe so
   * CDSP never boots under-volted (0x100) and rails survive UEFI->Windows handoff. */
  if (!DtbOnly && DoTurboVote) {
    (VOID)FbVoteCdspTurboViaNpa (EmitFastbootInfo);
  }

  (VOID)FbEnsureModemLunConnected (EmitFastbootInfo);

  /* Step 2: FULL_CDSP_DTB (SubsysID=0x25, 0x9EB00000 len 0x80000, ProxyGuid=973F30F9-...)
   * pil_proxy_vote_37 (flag=<0x11 0x12>) votes PIL_CDSP rails + 2-pair ICB (nsp_noc->ddr)! */
  if (mCdspDtbLoaded) {
    if (EmitFastbootInfo) {
      FbSendInfoSync ("Step2: FULL_CDSP_DTB (0x25) already loaded");
    }
  } else {
    ZeroMem (&Cfg, sizeof (Cfg));
    Cfg.Version         = 5ULL;
    Cfg.Type            = 2U;
    FbCopyWideStr (Cfg.FwName,           ARRAY_SIZE (Cfg.FwName),           L"FULL_CDSP_DTB");
    FbCopyWideStr (Cfg.PartiLabel,       ARRAY_SIZE (Cfg.PartiLabel),       L"modem_a");
    FbCopyWideStr (Cfg.BackupPartiLabel, ARRAY_SIZE (Cfg.BackupPartiLabel), L"modem_b");
    FbCopyWideStr (Cfg.ImagePath,        ARRAY_SIZE (Cfg.ImagePath),        L"\\image\\cdsp_dtb");
    Cfg.SubsysID        = 0x25U;
    Cfg.ResvRegionStart = 0x9EB00000ULL;
    Cfg.ResvRegionSize  = 0x00080000ULL;
    Cfg.ImageLoadInfo   = 0U;
    Cfg.OverrideElfAddr = 1U;
    Cfg.NonFatal        = 1U;
    CopyMem (&Cfg.ProxyGuid, &mFbCdspDtbProxyGuid, sizeof (EFI_GUID));

    if (EmitFastbootInfo) {
      FbSendInfoSync ("Step2: ProcessPilImageExt(FULL_CDSP_DTB 0x25)...");
    }
    StatusDtb = Pil->ProcessPilImageExt (&Cfg);
    DEBUG ((DEBUG_INFO, "[Np05jFastbootDxe] PIL FULL_CDSP_DTB (0x25): %r\n", StatusDtb));
    if (EmitFastbootInfo) {
      FbSendInfoSync ("Step2 DONE: FULL_CDSP_DTB (0x25) = %r", StatusDtb);
    }
    if (!EFI_ERROR (StatusDtb)) {
      mCdspDtbLoaded = TRUE;
    }
  }

  if (DtbOnly) {
    if (EmitFastbootInfo) {
      if (EFI_ERROR (StatusDtb)) {
        FbQueueResponse ("FAILFULL_CDSP_DTB (0x25) failed (%r)", StatusDtb);
      } else {
        FbQueueResponse ("OKAY");
      }
    }
    return StatusDtb;
  }

  if (EFI_ERROR (StatusDtb)) {
    if (EmitFastbootInfo) {
      FbSendInfoSync ("ABORT: skipping 0x12 (prevents PILProxy ASSERT)");
      FbQueueResponse ("FAILFULL_CDSP_DTB (0x25) failed (%r)", StatusDtb);
    }
    return StatusDtb;
  }

  /* Step 3: FULL_CDSP (SubsysID=0x12, 0x9D200000 len 0x1900000).
   * Leaving ProxyGuid ALL-ZERO skips pil_proxy_vote_18's 3000ms unvote timer so
   * pil_proxy_vote_37's PIL_CDSP ICB + rail votes remain live into Windows! */
  ZeroMem (&Cfg, sizeof (Cfg));
  Cfg.Version         = 5ULL;
  Cfg.Type            = 2U;
  FbCopyWideStr (Cfg.FwName,           ARRAY_SIZE (Cfg.FwName),           L"FULL_CDSP");
  FbCopyWideStr (Cfg.PartiLabel,       ARRAY_SIZE (Cfg.PartiLabel),       L"modem_a");
  FbCopyWideStr (Cfg.BackupPartiLabel, ARRAY_SIZE (Cfg.BackupPartiLabel), L"modem_b");
  FbCopyWideStr (Cfg.ImagePath,        ARRAY_SIZE (Cfg.ImagePath),        L"\\image\\cdsp");
  Cfg.SubsysID        = 0x12U;
  Cfg.ResvRegionStart = 0x9D200000ULL;
  Cfg.ResvRegionSize  = 0x01900000ULL;
  Cfg.ImageLoadInfo   = 1U;
  Cfg.OverrideElfAddr = 1U;
  Cfg.NonFatal        = 1U;
  if (UseCdspProxy) {
    CopyMem (&Cfg.ProxyGuid, &mFbCdspProxyGuid, sizeof (EFI_GUID));
  }

  if (EmitFastbootInfo) {
    FbSendInfoSync ("Step3: ProcessPilImageExt(FULL_CDSP 0x12)...");
  }
  Status = Pil->ProcessPilImageExt (&Cfg);
  mCdspDtbLoaded = FALSE;
  DEBUG ((DEBUG_WARN, "[Np05jFastbootDxe] PIL FULL_CDSP (0x12): %r\n", Status));
  if (EmitFastbootInfo) {
    FbSendInfoSync ("Step3 DONE: FULL_CDSP (0x12) = %r", Status);
  }

  /* Step 4: Live RAW SMEM 94 (CDSP->APPS) + IPCC(261) + WDOG(610) watch (0..2000ms) */
  if (!EFI_ERROR (Status) && EmitFastbootInfo) {
    UINT32  PrevKey = 0xFFFFFFFFU;
    UINT32  Val = 0U, Magic = 0U, Flags = 0U;
    UINT16  Valid = 0U;
    BOOLEAN HdrOk = FALSE;
    UINT32  ElapsedMs;

    for (ElapsedMs = 0U; ElapsedMs <= 2000U; ElapsedMs += 50U) {
      BOOLEAN Ok   = FbReadSmp2pRaw (5U, SM8750_SMP2P_CDSP_RX_ID, &HdrOk, &Val, &Magic, &Valid, &Flags, NULL);
      UINT32  Wdog = (FbMmioRead32 ((UINTN)SM8750_GICD_ISPENDR19) >> 2) & 1U;
      UINT32  Ipcc = (FbMmioRead32 ((UINTN)SM8750_GICD_ISPENDR8) >> 5) & 1U;
      UINT32  Key  = ((HdrOk ? 1U : 0U) << 24) | ((Valid & 0xFFU) << 16) | ((Val & 0xFFU) << 8) | ((Flags & 0xFU) << 4) | (Ipcc << 1) | Wdog;

      if (Key != PrevKey || ElapsedMs == 0U || ElapsedMs == 500U || ElapsedMs == 2000U) {
        FbSendInfoSync ("t=%4u hdr=%u n=%u v=%x f=%x ip=%u wd=%u",
          ElapsedMs, HdrOk ? 1U : 0U, Valid, Val, Flags, Ipcc, Wdog);
        PrevKey = Key;
      }
      if (Ok && ((Val & 0x01U) != 0U)) {
        FbEmitSmemCrashReason ("CDSP", 5U, 601U);
        break;
      }
      if (Ok && ((Val & 0x06U) == 0x06U)) {
        FbSendInfoSync ("CDSP ALIVE: ready=1 handover=1!");
        break;
      }
      if (ElapsedMs < 2000U) {
        gBS->Stall (50000U);
      }
    }
    FbEmitSmp2pEntries ("CDSP_RX", 5U, SM8750_SMP2P_CDSP_RX_ID);
    FbEmitSmemCrashReason ("CDSP", 5U, 601U);
  }

  if (EmitFastbootInfo) {
    if (EFI_ERROR (Status)) {
      FbQueueResponse ("FAILFULL_CDSP (0x12) failed (%r)", Status);
    } else {
      FbQueueResponse ("OKAY");
    }
  }
  return Status;
}

STATIC
EFI_STATUS
Np05jBootAdsp (
  IN BOOLEAN  EmitFastbootInfo
  )
{
  EFI_STATUS            Status;
  EFI_STATUS            StatusDtb;
  FB_QCOM_PIL_PROTOCOL *Pil       = NULL;
  VOID                 *ProxyAdsp = NULL;
  FB_PIL_SUBSYS_CFG     Cfg;

  if (EmitFastbootInfo) {
    FbSendInfoSync ("ADSP PIL: start");
  }

  Status = gBS->LocateProtocol (&mFbQcomPilProtocolGuid, NULL, (VOID **)&Pil);
  if (EFI_ERROR (Status) || Pil == NULL || Pil->ProcessPilImageExt == NULL) {
    if (EmitFastbootInfo) {
      FbQueueResponse ("FAILPILDxe unavailable (%r)", Status);
    }
    return EFI_NOT_FOUND;
  }

  (VOID)gBS->LocateProtocol (&mFbAdspProxyGuid, NULL, &ProxyAdsp);
  if (EmitFastbootInfo) {
    FbSendInfoSync ("ADSP PIL: PILDxe=OK ProxyAdsp=%a", (ProxyAdsp != NULL) ? "OK" : "MISS");
  }

  (VOID)FbEnsureModemLunConnected (EmitFastbootInfo);

  ZeroMem (&Cfg, sizeof (Cfg));
  Cfg.Version         = 5ULL;
  Cfg.Type            = 2U;
  FbCopyWideStr (Cfg.FwName,           ARRAY_SIZE (Cfg.FwName),           L"FULL_ADSP_DTB");
  FbCopyWideStr (Cfg.PartiLabel,       ARRAY_SIZE (Cfg.PartiLabel),       L"modem_a");
  FbCopyWideStr (Cfg.BackupPartiLabel, ARRAY_SIZE (Cfg.BackupPartiLabel), L"modem_b");
  FbCopyWideStr (Cfg.ImagePath,        ARRAY_SIZE (Cfg.ImagePath),        L"\\image\\adsp_dtb");
  Cfg.SubsysID        = 0x24U;
  Cfg.ResvRegionStart = 0x9ED80000ULL;
  Cfg.ResvRegionSize  = 0x00080000ULL;
  Cfg.ImageLoadInfo   = 0U;
  Cfg.OverrideElfAddr = 1U;
  Cfg.NonFatal        = 1U;

  if (EmitFastbootInfo) {
    FbSendInfoSync ("Step1: ProcessPilImageExt(FULL_ADSP_DTB 0x24)...");
  }
  StatusDtb = Pil->ProcessPilImageExt (&Cfg);
  if (EmitFastbootInfo) {
    FbSendInfoSync ("Step1 DONE: FULL_ADSP_DTB (0x24) = %r", StatusDtb);
  }
  if (EFI_ERROR (StatusDtb)) {
    if (EmitFastbootInfo) {
      FbQueueResponse ("FAILFULL_ADSP_DTB (0x24) failed (%r)", StatusDtb);
    }
    return StatusDtb;
  }

  ZeroMem (&Cfg, sizeof (Cfg));
  Cfg.Version         = 5ULL;
  Cfg.Type            = 2U;
  FbCopyWideStr (Cfg.FwName,           ARRAY_SIZE (Cfg.FwName),           L"FULL_ADSP");
  FbCopyWideStr (Cfg.PartiLabel,       ARRAY_SIZE (Cfg.PartiLabel),       L"modem_a");
  FbCopyWideStr (Cfg.BackupPartiLabel, ARRAY_SIZE (Cfg.BackupPartiLabel), L"modem_b");
  FbCopyWideStr (Cfg.ImagePath,        ARRAY_SIZE (Cfg.ImagePath),        L"\\image\\adsp");
  Cfg.SubsysID        = 0x01U;
  Cfg.ResvRegionStart = 0x9EE00000ULL;
  Cfg.ResvRegionSize  = 0x03A80000ULL;
  Cfg.ImageLoadInfo   = 1U;
  Cfg.OverrideElfAddr = 1U;
  Cfg.NonFatal        = 1U;
  CopyMem (&Cfg.ProxyGuid, &mFbAdspProxyGuid, sizeof (EFI_GUID));

  if (EmitFastbootInfo) {
    FbSendInfoSync ("Step2: ProcessPilImageExt(FULL_ADSP 0x01)...");
  }
  Status = Pil->ProcessPilImageExt (&Cfg);
  if (EmitFastbootInfo) {
    FbSendInfoSync ("Step2 DONE: FULL_ADSP (0x01) = %r", Status);
    if (EFI_ERROR (Status)) {
      FbQueueResponse ("FAILFULL_ADSP (0x01) failed (%r)", Status);
    } else {
      FbQueueResponse ("OKAY");
    }
  }
  return Status;
}

/* Pattern C policy gate: strictly read-only probe (0 = NEVER invoke 0x02000121) */
#ifndef NP05J_ENABLE_EL2_EXIT_EXEC
  #define NP05J_ENABLE_EL2_EXIT_EXEC  0
#endif

STATIC
VOID
FbHandleEl2Probe (
  VOID
  )
{
  UINT32                    CurEl;
  NP05J_GUNYAH_RM_PROTOCOL *RmProto = NULL;
  NP05J_GUNYAH_EL2_HANDOFF  Handoff;
  NP05J_HYP_TELEMETRY       Tel;
  UINT32                    GunyahActive = 0U;
  UINT32                    GrmhFlags    = 0U;
  UINT32                    HypmOk       = 0U;
  UINT32                    HypmTot      = 0U;
  BOOLEAN                   HasGrmh      = FALSE;
  ARM_SMC_ARGS              CtrlArgs;
  ARM_SMC_ARGS              ExitArgs;
  EFI_STATUS                StCtrl;
  EFI_STATUS                StExit;

  NP05J_SMC_STATIC_ASSERT_ALLOWED (0x42000601ULL);

  CurEl = ((UINT32)ArmReadCurrentEL () >> 2) & 3U;
  ZeroMem (&Handoff, sizeof (Handoff));
  ZeroMem (&Tel, sizeof (Tel));

  if (!EFI_ERROR (gBS->LocateProtocol (&gNp05jGunyahRmProtocolGuid, NULL, (VOID **)&RmProto)) &&
      (RmProto != NULL)) {
    GunyahActive = RmProto->IsGunyahActive ? 1U : 0U;
    if (!EFI_ERROR (RmProto->GetEl2Handoff (RmProto, &Handoff))) {
      GrmhFlags = Handoff.Flags;
      HasGrmh   = TRUE;
    }
    if (!EFI_ERROR (RmProto->GetHypTelemetry (RmProto, &Tel))) {
      HypmOk  = Tel.OkCount;
      HypmTot = Tel.TotalEntries;
    }
  }

  FbQueueResponse (
    "INFOEL=%u Gunyah=%u GrmhF=0x%x Hypm=%u/%u",
    CurEl,
    GunyahActive,
    GrmhFlags,
    HypmOk,
    HypmTot
    );
  if (HasGrmh) {
    FbQueueResponse ("INFOTxCap=0x%lx RxCap=0x%lx", Handoff.TxCapId, Handoff.RxCapId);
  }

  ZeroMem (&CtrlArgs, sizeof (CtrlArgs));
  CtrlArgs.Arg0 = 0x42000601ULL;
  CtrlArgs.Arg1 = NP05J_SCM_INFO_IS_SVC_PARAM_ID;
  CtrlArgs.Arg2 = NP05J_SCM_MEM_PROT_ASSIGN_ID;
  StCtrl        = Np05jSmcCallQcom (&CtrlArgs, NULL);
  FbQueueResponse (
    "INFOCTRL(0x02000C16): st=%r r0=0x%lx avail=%lu",
    StCtrl,
    (UINT64)CtrlArgs.Arg0,
    (UINT64)CtrlArgs.Arg1
    );

  ZeroMem (&ExitArgs, sizeof (ExitArgs));
  ExitArgs.Arg0 = 0x42000601ULL;
  ExitArgs.Arg1 = NP05J_SCM_INFO_IS_SVC_PARAM_ID;
  ExitArgs.Arg2 = NP05J_SCM_HYP_EXIT_EL2_ID;
  StExit        = Np05jSmcCallQcom (&ExitArgs, NULL);
  FbQueueResponse (
    "INFOEL2X(0x02000121): st=%r r0=0x%lx avail=%lu",
    StExit,
    (UINT64)ExitArgs.Arg0,
    (UINT64)ExitArgs.Arg1
    );
  FbQueueResponse ("INFOPatternC: read-only (exec=%u)", (UINT32)NP05J_ENABLE_EL2_EXIT_EXEC);
  FbQueueResponse ("OKAY");
}

STATIC
VOID
FbHandleCommand (
  IN CHAR8  *Cmd
  )
{
  AsciiStrnCpyS (mFb.Status.LastCommand, sizeof (mFb.Status.LastCommand), Cmd, FB_MAX_RESP_LEN);
  FbUiLog ("CMD> %a", Cmd);

  if (AsciiStrnCmp (Cmd, "getvar:", 7) == 0) {
    FbHandleGetVar (Cmd + 7);
  } else if (AsciiStrnCmp (Cmd, "download:", 9) == 0) {
    UINT64 Size = 0;
    if (!FbParseHex64 (Cmd + 9, &Size) || Size == 0 || Size > FB_MAX_DOWNLOAD_SIZE) {
      FbQueueResponse ("FAILInvalid download size (max 512 MiB)");
      return;
    }
    if (mFb.DownloadBuf != NULL) {
      FreeAlignedPages (mFb.DownloadBuf, mFb.DownloadPages);
      mFb.DownloadBuf   = NULL;
      mFb.DownloadPages = 0;
    }
    mFb.DownloadPages = EFI_SIZE_TO_PAGES ((UINTN)Size);
    mFb.DownloadBuf   = AllocateAlignedPages (mFb.DownloadPages, 4096U);
    if (mFb.DownloadBuf == NULL) {
      mFb.DownloadPages = 0;
      FbQueueResponse ("FAILOut of RAM for download buffer");
      return;
    }
    mFb.DownloadExpected         = Size;
    mFb.DownloadReceived         = 0;
    mFb.Status.LastDownloadBytes = 0;
    mFb.RxState                  = FB_STATE_DATA_RX;
    FbUiUpdateProgress ("Downloading USB HS", 0, Size);
    FbQueueResponse ("DATA%08x", (UINT32)Size);
  } else if (AsciiStrnCmp (Cmd, "flash:", 6) == 0) {
    CHAR8      ErrMsg[58];
    EFI_STATUS Status;
    if (mFb.DownloadBuf == NULL || mFb.Status.LastDownloadBytes == 0) {
      FbQueueResponse ("FAILNo downloaded payload to flash");
      return;
    }
    ZeroMem (ErrMsg, sizeof (ErrMsg));
    Status = Np05jFastbootFlashBuffer (
               &mFb.Protocol,
               Cmd + 6,
               mFb.DownloadBuf,
               (UINTN)mFb.Status.LastDownloadBytes,
               ErrMsg,
               sizeof (ErrMsg)
               );
    if (EFI_ERROR (Status)) {
      FbUiLog ("Flash FAIL: %a", ErrMsg);
      FbQueueResponse ("FAIL%a", ErrMsg);
    } else {
      FbQueueResponse ("OKAY");
    }
  } else if (AsciiStrnCmp (Cmd, "erase:", 6) == 0) {
    FbHandleErase (Cmd + 6);
  } else if (AsciiStrCmp (Cmd, "oem list-partitions") == 0) {
    UINTN Listed = 0;
    FbScanGptPartitions (NULL, NULL, FbEnumPartCallback, &Listed);
    FbQueueResponse ("OKAYListed %u partitions", (UINT32)Listed);
  } else if (AsciiStrCmp (Cmd, "oem allow-critical-flash") == 0) {
    mFb.Status.CriticalFlashAllowed = TRUE;
    FbUiLog ("WARNING: Critical partition guard unlocked!");
    FbQueueResponse ("INFOProtected critical partitions UNLOCKED");
    FbQueueResponse ("OKAY");
  } else if (AsciiStrCmp (Cmd, "oem smmu-probe") == 0) {
    FbHandleSmmuProbe ();
  } else if (AsciiStrCmp (Cmd, "oem el2-probe") == 0) {
    FbHandleEl2Probe ();
  } else if (AsciiStrCmp (Cmd, "oem pcie-probe") == 0) {
    FbHandlePcieProbe ();
  } else if (AsciiStrCmp (Cmd, "oem gic-probe") == 0) {
    FbHandleGicProbe ();
  } else if (AsciiStrCmp (Cmd, "oem mbi-test") == 0) {
    FbHandleMbiTest ();
  } else if (AsciiStrCmp (Cmd, "oem touch-probe") == 0) {
    FbHandleTouchProbe ();
  } else if (AsciiStrCmp (Cmd, "oem bt-probe") == 0) {
    FbHandleBtProbe ();
  } else if (AsciiStrCmp (Cmd, "oem bt-enable") == 0) {
    FbHandleBtSetEnable (TRUE);
  } else if (AsciiStrCmp (Cmd, "oem bt-disable") == 0) {
    FbHandleBtSetEnable (FALSE);
  } else if (AsciiStrCmp (Cmd, "oem boot-adsp") == 0) {
    Np05jBootAdsp (TRUE);
  } else if (AsciiStrCmp (Cmd, "oem adsp-ping") == 0) {
    FbHandleSmp2pPing ("ADSP_RX", 2U, SM8750_SMP2P_ADSP_RX_ID, SM8750_SMP2P_ADSP_TX_ID, 3U, 2U, 423U);
  } else if (AsciiStrCmp (Cmd, "oem adsp-smem-dump") == 0) {
    FbHandleSmemDumpHost ("ADSP", 2U);
  } else if (AsciiStrCmp (Cmd, "oem cdsp-diag") == 0) {
    FbHandleCdspDiag ();
  } else if (AsciiStrCmp (Cmd, "oem cdsp-smem-dump") == 0) {
    FbHandleSmemDumpHost ("CDSP", 5U);
  } else if (AsciiStrCmp (Cmd, "oem cdsp-assign") == 0) {
    EFI_STATUS AssignStatus = FbHypAssignGlobalSync (TRUE);
    if (EFI_ERROR (AssignStatus)) {
      FbQueueResponse ("FAILHYP_ASSIGN failed (%r)", AssignStatus);
    } else {
      FbQueueResponse ("OKAY");
    }
  } else if (AsciiStrCmp (Cmd, "oem cdsp-qmp-on") == 0) {
    EFI_STATUS QmpStatus;
    FbQmpDumpChannel ("ap0", SM8750_QMP_AOP_APPS_BASE);
    QmpStatus = FbQmpSendApps ("{class: image, res: load_state, name: cdsp, val: on}", TRUE);
    FbQmpDumpChannel ("ap1", SM8750_QMP_AOP_APPS_BASE);
    if (EFI_ERROR (QmpStatus)) {
      FbQueueResponse ("FAILQMP load_state failed (%r)", QmpStatus);
    } else {
      FbQueueResponse ("OKAY");
    }
  } else if (AsciiStrCmp (Cmd, "oem cdsp-qmp-pwr") == 0) {
    EFI_STATUS QmpStatus = FbQmpSendApps ("{class: image, res: pwr_state, name: cdsp, val: on}", TRUE);
    FbQmpDumpChannel ("ap1", SM8750_QMP_AOP_APPS_BASE);
    if (EFI_ERROR (QmpStatus)) {
      FbQueueResponse ("FAILQMP pwr_state failed (%r)", QmpStatus);
    } else {
      FbQueueResponse ("OKAY");
    }
  } else if (AsciiStrCmp (Cmd, "oem cdsp-ping") == 0) {
    FbHandleSmp2pPing ("CDSP_RX", 5U, SM8750_SMP2P_CDSP_RX_ID, SM8750_SMP2P_CDSP_TX_ID, 6U, 2U, 601U);
  } else if (AsciiStrCmp (Cmd, "oem cdsp-ping-sig1") == 0) {
    FbHandleSmp2pPing ("CDSP_RX", 5U, SM8750_SMP2P_CDSP_RX_ID, SM8750_SMP2P_CDSP_TX_ID, 6U, 1U, 601U);
  } else if (AsciiStrCmp (Cmd, "oem boot-cdsp-dtb") == 0) {
    Np05jBootCdspEx (TRUE, TRUE, FALSE, FALSE, FALSE, FALSE);
  } else if (AsciiStrCmp (Cmd, "oem boot-cdsp") == 0) {
    /* FULL SM8750 FIX: HYP_ASSIGN(0x82600000) + QMP load_state(cdsp,on) + NPA TURBO(0x180) + 0x25 + 0x12 */
    Np05jBootCdspEx (TRUE, FALSE, TRUE, TRUE, TRUE, FALSE);
  } else if (AsciiStrCmp (Cmd, "oem boot-cdsp-noqmp") == 0) {
    /* A/B control without QMP load_state */
    Np05jBootCdspEx (TRUE, FALSE, TRUE, FALSE, TRUE, FALSE);
  } else if (AsciiStrCmp (Cmd, "oem boot-cdsp-nom") == 0) {
    /* HYP_ASSIGN + QMP + Nominal(0x100) + no 3s unvote */
    Np05jBootCdspEx (TRUE, FALSE, TRUE, TRUE, FALSE, FALSE);
  } else if (AsciiStrCmp (Cmd, "oem boot-cdsp-withproxy") == 0) {
    /* HYP_ASSIGN + QMP + Turbo + ProxyGuid on 0x12 */
    Np05jBootCdspEx (TRUE, FALSE, TRUE, TRUE, TRUE, TRUE);
  } else if (AsciiStrCmp (Cmd, "oem boot-cdsp-noassign") == 0) {
    /* A/B control without HYP_ASSIGN */
    Np05jBootCdspEx (TRUE, FALSE, FALSE, TRUE, TRUE, FALSE);
  } else if (AsciiStrCmp (Cmd, "oem boot-soccp") == 0) {
    Np05jBootSoccp (TRUE);
  } else if (AsciiStrCmp (Cmd, "continue") == 0) {
    mFb.PostTxAction = FB_ACTION_CONTINUE;
    FbQueueResponse ("OKAY");
  } else if (AsciiStrCmp (Cmd, "reboot-edl") == 0) {
    mFb.PostTxAction = FB_ACTION_REBOOT_EDL;
    FbQueueResponse ("OKAY");
  } else if (AsciiStrCmp (Cmd, "reboot-bootloader") == 0) {
    mFb.PostTxAction = FB_ACTION_REBOOT_BOOTLOADER;
    FbQueueResponse ("OKAY");
  } else if (AsciiStrCmp (Cmd, "reboot") == 0) {
    mFb.PostTxAction = FB_ACTION_REBOOT;
    FbQueueResponse ("OKAY");
  } else if (AsciiStrCmp (Cmd, "powerdown") == 0) {
    mFb.PostTxAction = FB_ACTION_POWERDOWN;
    FbQueueResponse ("OKAY");
  } else {
    FbQueueResponse ("FAILUnknown command");
  }
}

/* ============================================================================
 * Protocol Methods: StartFastboot / StopFastboot / GetStatus
 * ============================================================================ */
STATIC
EFI_STATUS
EFIAPI
Np05jFastbootStop (
  IN SILICIUM_FASTBOOT_PROTOCOL  *This
  )
{
  if (mFb.UsbDev != NULL && mFb.Status.Active) {
    mFb.UsbDev->AbortXfer (FB_EP_OUT);
    mFb.UsbDev->AbortXfer (FB_EP_IN);
    mFb.UsbDev->Stop ();
  }

  if (mFb.UsbRxBuf != NULL && mFb.UsbDev != NULL) {
    mFb.UsbDev->FreeTransferBuffer (mFb.UsbRxBuf);
    mFb.UsbRxBuf = NULL;
  }
  if (mFb.UsbTxBuf != NULL && mFb.UsbDev != NULL) {
    mFb.UsbDev->FreeTransferBuffer (mFb.UsbTxBuf);
    mFb.UsbTxBuf = NULL;
  }
  if (mFb.DownloadBuf != NULL) {
    FreeAlignedPages (mFb.DownloadBuf, mFb.DownloadPages);
    mFb.DownloadBuf   = NULL;
    mFb.DownloadPages = 0;
  }
  if (mFb.RespQueue != NULL) {
    FreePool (mFb.RespQueue);
    mFb.RespQueue = NULL;
  }
  mFb.RespHead  = 0;
  mFb.RespTail  = 0;
  mFb.RespCount = 0;

  /* Restore NP05J USB-C Auto Role Switch (Host/Device/PD/DP) cleanly */
  if (mFb.UsbCTypeC != NULL && mFb.UsbCTypeC->SetDataRole != NULL) {
    mFb.UsbCTypeC->SetDataRole (mFb.UsbCTypeC, NP05J_USB_ROLE_AUTO);
  }

  mFb.Status.Active       = FALSE;
  mFb.Status.UsbConnected = FALSE;
  mFb.RxBusy              = FALSE;
  mFb.TxBusy              = FALSE;
  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
EFIAPI
Np05jFastbootGetStatus (
  IN  SILICIUM_FASTBOOT_PROTOCOL  *This,
  OUT SILICIUM_FASTBOOT_STATUS    *StatusOut
  )
{
  if (StatusOut == NULL) {
    return EFI_INVALID_PARAMETER;
  }
  CopyMem (StatusOut, &mFb.Status, sizeof (SILICIUM_FASTBOOT_STATUS));
  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
EFIAPI
Np05jFastbootStart (
  IN SILICIUM_FASTBOOT_PROTOCOL  *This,
  IN BOOLEAN                      ForceHighSpeed
  )
{
  EFI_STATUS             Status;
  USB_DEVICE_EVENT       UsbEvt;
  UINTN                  EvtSize;
  USB_DEVICE_EVENT_DATA  EvtData;
  EFI_INPUT_KEY          Key;
  UINT64                 LastProgMb = 0;
  UINT32                 KeyPollDiv = 0;

  /* Locate GOP console for Dual-DSI live status display */
  mFb.Gop = NULL;
  Status = gBS->HandleProtocol (gST->ConsoleOutHandle, &gEfiGraphicsOutputProtocolGuid, (VOID **)&mFb.Gop);
  if (EFI_ERROR (Status)) {
    gBS->LocateProtocol (&gEfiGraphicsOutputProtocolGuid, NULL, (VOID **)&mFb.Gop);
  }

  /* Disable watchdog during potentially multi-minute win.img flash */
  gBS->SetWatchdogTimer (0, 0, 0, NULL);

  /* Clear screen & draw Fastboot Dual-Speed banner */
  if (mFb.Gop != NULL) {
    FbUiClearLine (0, mFb.Gop->Mode->Info->VerticalResolution, 0x08, 0x0B, 0x10);
  }
  mFb.UiLogLine = 0;
  FbUiBanner ("Initializing USB 3.1 SuperSpeed / 2.0 High-Speed Gadget...");

  /* Lock NP05J USB-C port to Device (UFP) Mode while preserving PD Sink charging */
  mFb.UsbCTypeC = NULL;
  if (!EFI_ERROR (gBS->LocateProtocol (&gNp05jUsbCTypeCProtocolGuid, NULL, (VOID **)&mFb.UsbCTypeC)) &&
      mFb.UsbCTypeC != NULL && mFb.UsbCTypeC->SetDataRole != NULL)
  {
    mFb.UsbCTypeC->SetDataRole (mFb.UsbCTypeC, NP05J_USB_ROLE_DEVICE);
    FbUiLog ("Np05jUsbCTypeCDxe locked -> DEVICE (UFP) + PD Sink active.");
  }

  /* Locate binary-verified Qualcomm EFI_USB_DEVICE_PROTOCOL (UsbDeviceDxe.efi) */
  Status = gBS->LocateProtocol (&gEfiUsbDeviceProtocolGuid, NULL, (VOID **)&mFb.UsbDev);
  if (EFI_ERROR (Status) || mFb.UsbDev == NULL) {
    FbUiLog ("ERROR: EFI_USB_DEVICE_PROTOCOL not found (%r)!", Status);
    Np05jFastbootStop (This);
    gBS->Stall (3000000);
    return Status;
  }

  /* Allocate Fastboot response queue dynamically so normal boots carry zero 10.4 KiB .data bloat */
  if (mFb.RespQueue == NULL) {
    mFb.RespQueue = AllocateZeroPool (sizeof (CHAR8) * FB_RESP_QUEUE_DEPTH * (FB_MAX_RESP_LEN + 1U));
    if (mFb.RespQueue == NULL) {
      FbUiLog ("ERROR: AllocateZeroPool(RespQueue) failed!");
      Np05jFastbootStop (This);
      return EFI_OUT_OF_RESOURCES;
    }
  }

  /* Allocate DMA-capable USB RX (1 MiB) and TX (4 KiB) transfer buffers */
  Status = mFb.UsbDev->AllocateTransferBuffer (FB_USB_RX_CHUNK_SIZE, &mFb.UsbRxBuf);
  if (EFI_ERROR (Status)) {
    FbUiLog ("ERROR: AllocateTransferBuffer(RX) failed: %r", Status);
    Np05jFastbootStop (This);
    return Status;
  }
  Status = mFb.UsbDev->AllocateTransferBuffer (FB_USB_TX_BUF_SIZE, &mFb.UsbTxBuf);
  if (EFI_ERROR (Status)) {
    FbUiLog ("ERROR: AllocateTransferBuffer(TX) failed: %r", Status);
    Np05jFastbootStop (This);
    return Status;
  }

  /* Reset state */
  mFb.Status.Active            = TRUE;
  mFb.Status.UsbConnected      = FALSE;
  mFb.Status.HighSpeedForced   = ForceHighSpeed;
  mFb.Status.MaxDownloadSize   = FB_MAX_DOWNLOAD_SIZE;
  mFb.Status.LastDownloadBytes = 0;
  mFb.RxState                  = FB_STATE_CMD_RX;
  mFb.RxBusy                   = FALSE;
  mFb.TxBusy                   = FALSE;
  mFb.ExitRequested            = FALSE;
  mFb.PostTxAction             = FB_ACTION_NONE;
  mFb.CurEpMaxPkt              = FB_SS_MAX_PACKET_SIZE;
  mFb.RespHead                 = 0;
  mFb.RespTail                 = 0;
  mFb.RespCount                = 0;

  /* Start Qualcomm UsbDeviceDxe via StartEx() with full Dual-Speed descriptors:
   * - USB 3.1 SuperSpeed / SuperSpeedPlus (bcdUSB=0x0300->0x0310, MPS0=9 [512B], Bulk=1024B + 0x30 Companion, 42B BOS)
   * - USB 2.0 High-Speed fallback (bcdUSB=0x0210, MPS0=64B, Bulk=512B, DeviceQualifier)
   * Required for macOS / Linux / Windows USB-C hosts that negotiate SuperSpeed! */
  if (mFb.UsbDev->StartEx != NULL) {
    Status = mFb.UsbDev->StartEx (&mFbDescSet);
  } else {
    mFb.CurEpMaxPkt = FB_HS_MAX_PACKET_SIZE;
    Status = mFb.UsbDev->Start (
                           &mFbDeviceDesc,
                           mFbConfigTable,
                           &mFbQualifierDesc,
                           &mFbBosDesc,
                           (UINT8)ARRAY_SIZE (mFbStringDescs),
                           mFbStringDescs
                           );
  }
  if (EFI_ERROR (Status)) {
    FbUiLog ("ERROR: UsbDevice->StartEx failed: %r", Status);
    Np05jFastbootStop (This);
    gBS->Stall (3000000);
    return Status;
  }

  FbUiBanner ("READY - Waiting for Host USB Connection (USB 3.x SS / 2.0 HS)...");
  FbUiLog ("Dual-Speed Fastboot active (StartEx SS+HS+BOS)! Connect USB-C to Mac/PC.");

  /* Drain any stale Volume Down/Up key presses before entering main poll loop */
  if (gST->ConIn != NULL) {
    while (!EFI_ERROR (gST->ConIn->ReadKeyStroke (gST->ConIn, &Key))) {
      /* drain */
    }
  }

  /* Main Fastboot Event Loop */
  while (!mFb.ExitRequested) {
    ZeroMem (&EvtData, sizeof (EvtData));
    EvtSize = sizeof (EvtData);
    UsbEvt  = UsbDeviceEventNoEvent;

    Status = mFb.UsbDev->HandleEvent (&UsbEvt, &EvtSize, &EvtData);
    if (!EFI_ERROR (Status)) {
      if (UsbEvt == UsbDeviceEventOemEvent) {
        if (EvtData.OemData.Context != NULL) {
          if (CompareGuid (&EvtData.OemData.DataGuid, &mUsbDevSpeedMaxPktGuid)) {
            UINT16 NegotiatedMps = *(UINT16 *)EvtData.OemData.Context;
            if (NegotiatedMps >= 64U && NegotiatedMps <= FB_SS_MAX_PACKET_SIZE) {
              mFb.CurEpMaxPkt = NegotiatedMps;
              FbUiLog (
                "USB Bus Speed negotiated: %a (Bulk MPS=%u B).",
                (NegotiatedMps >= FB_SS_MAX_PACKET_SIZE) ? "USB 3.x SuperSpeed (5/10 Gbps)" :
                (NegotiatedMps >= FB_HS_MAX_PACKET_SIZE) ? "USB 2.0 High-Speed (480 Mbps)" :
                                                           "USB 1.1 Full-Speed (12 Mbps)",
                NegotiatedMps
                );
            }
          }
          FreePool (EvtData.OemData.Context);
        }
      } else if (UsbEvt == UsbDeviceEventDeviceStateChange) {
        if (EvtData.DeviceState == UsbDeviceStateConnected) {
          mFb.Status.UsbConnected = TRUE;
          mFb.RxState             = FB_STATE_CMD_RX;
          mFb.RxBusy              = FALSE;
          mFb.TxBusy              = FALSE;
          FbUiBanner (
            (mFb.CurEpMaxPkt >= FB_SS_MAX_PACKET_SIZE)
            ? "CONNECTED - USB 3.x SuperSpeed (5/10 Gbps, 1024B) Host Ready"
            : "CONNECTED - USB 2.0 High-Speed (480 Mbps, 512B) Host Ready"
            );
          FbUiLog (
            "USB Host enumerated NP05J Fastboot (MPS=%u B, Serial=NP05JSM8750WOA).",
            mFb.CurEpMaxPkt
            );
          FbArmRx ();
        } else if (EvtData.DeviceState == UsbDeviceStateDisconnected) {
          mFb.Status.UsbConnected = FALSE;
          mFb.RxBusy              = FALSE;
          mFb.TxBusy              = FALSE;
          mFb.RxState             = FB_STATE_CMD_RX;
          FbUiBanner ("DISCONNECTED - Waiting for USB Cable...");
          FbUiLog ("USB cable disconnected.");
        }
      } else if (UsbEvt == UsbDeviceEventTransferNotification) {
        USB_DEVICE_TRANSFER_OUTCOME *Out = &EvtData.TransferOutcome;

        if (Out->EndpointIndex == FB_EP_IN) {
          mFb.TxBusy = FALSE;
          if (mFb.RespCount > 0) {
            FbPumpTxQueue ();
          } else if (mFb.PostTxAction != FB_ACTION_NONE) {
            /* Final OKAY delivered to host -> execute continue/reboot/powerdown cleanly */
            if (mFb.PostTxAction == FB_ACTION_CONTINUE) {
              mFb.ExitRequested = TRUE;
            } else if (mFb.PostTxAction == FB_ACTION_REBOOT_EDL) {
              Np05jFastbootStop (This);
              gBS->Stall (250000);
              gRT->ResetSystem (EfiResetPlatformSpecific, EFI_SUCCESS, sizeof (L"EDL"), L"EDL");
            } else if (mFb.PostTxAction == FB_ACTION_REBOOT ||
                       mFb.PostTxAction == FB_ACTION_REBOOT_BOOTLOADER)
            {
              Np05jFastbootStop (This);
              gBS->Stall (250000);
              gRT->ResetSystem (EfiResetCold, EFI_SUCCESS, 0, NULL);
            } else if (mFb.PostTxAction == FB_ACTION_POWERDOWN) {
              Np05jFastbootStop (This);
              gBS->Stall (250000);
              gRT->ResetSystem (EfiResetShutdown, EFI_SUCCESS, 0, NULL);
            }
          } else {
            /* Ready for next host packet (command or download payload) */
            FbArmRx ();
          }
        } else if (Out->EndpointIndex == FB_EP_OUT) {
          mFb.RxBusy = FALSE;

          if (Out->Status != UsbDeviceTransferStatusCompleteOK) {
            if (mFb.Status.UsbConnected) {
              FbArmRx ();
            }
          } else if (mFb.RxState == FB_STATE_DATA_RX) {
            UINTN Got = Out->BytesCompleted;
            if (mFb.DownloadReceived + Got > mFb.DownloadExpected) {
              Got = (UINTN)(mFb.DownloadExpected - mFb.DownloadReceived);
            }
            if (Got > 0 && mFb.DownloadBuf != NULL) {
              CopyMem (mFb.DownloadBuf + mFb.DownloadReceived, mFb.UsbRxBuf, Got);
              mFb.DownloadReceived += Got;
            }

            if ((mFb.DownloadReceived / (16ULL * 1024ULL * 1024ULL)) != LastProgMb ||
                mFb.DownloadReceived >= mFb.DownloadExpected)
            {
              LastProgMb = mFb.DownloadReceived / (16ULL * 1024ULL * 1024ULL);
              FbUiUpdateProgress (
                (mFb.CurEpMaxPkt >= FB_SS_MAX_PACKET_SIZE) ? "Downloading USB SS" : "Downloading USB HS",
                mFb.DownloadReceived,
                mFb.DownloadExpected
                );
            }

            if (mFb.DownloadReceived >= mFb.DownloadExpected) {
              mFb.Status.LastDownloadBytes = mFb.DownloadReceived;
              mFb.RxState                  = FB_STATE_CMD_RX;
              FbUiLog ("Download complete: %llu bytes.", (unsigned long long)mFb.DownloadReceived);
              FbQueueResponse ("OKAY");
              FbPumpTxQueue ();
            } else {
              FbArmRx ();
            }
          } else {
            /* Command packet received on EP_OUT */
            CHAR8 CmdBuf[FB_MAX_RESP_LEN + 1];
            UINTN CmdLen = (Out->BytesCompleted > FB_MAX_RESP_LEN) ? FB_MAX_RESP_LEN : Out->BytesCompleted;
            CopyMem (CmdBuf, mFb.UsbRxBuf, CmdLen);
            CmdBuf[CmdLen] = '\0';
            while (CmdLen > 0 && (CmdBuf[CmdLen - 1] == '\r' || CmdBuf[CmdLen - 1] == '\n')) {
              CmdBuf[--CmdLen] = '\0';
            }
            if (CmdLen > 0) {
              FbHandleCommand (CmdBuf);
              FbPumpTxQueue ();
            } else {
              FbArmRx ();
            }
          }
        }
      }
    }

    /* Check Volume Up exit & throttle CPU ONLY when USB event ring is idle in CMD_RX
     * (zero latency/throughput impact during DATA_RX or active TX, much cooler idle Fastboot). */
    if (UsbEvt == UsbDeviceEventNoEvent) {
      if (((++KeyPollDiv & 0xFFU) == 0U) &&
          gST->ConIn != NULL &&
          !EFI_ERROR (gST->ConIn->ReadKeyStroke (gST->ConIn, &Key)))
      {
        if (Key.ScanCode == SCAN_UP || Key.ScanCode == SCAN_ESC) {
          FbUiLog ("Volume Up pressed -> Exiting Fastboot Mode...");
          mFb.ExitRequested = TRUE;
        }
      }
      if (!mFb.ExitRequested && !mFb.TxBusy && mFb.RxState == FB_STATE_CMD_RX) {
        gBS->Stall (100U);
      }
    }
  }

  Np05jFastbootStop (This);
  return EFI_SUCCESS;
}

/* ============================================================================
 * DXE Driver Entry Point
 * ============================================================================ */
EFI_STATUS
EFIAPI
Np05jFastbootDxeEntry (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE *SystemTable
  )
{
  EFI_STATUS Status;

  ZeroMem (&mFb, sizeof (mFb));
  mFb.Protocol.Revision      = SILICIUM_FASTBOOT_PROTOCOL_REVISION;
  mFb.Protocol.StartFastboot = Np05jFastbootStart;
  mFb.Protocol.StopFastboot  = Np05jFastbootStop;
  mFb.Protocol.GetStatus     = Np05jFastbootGetStatus;
  mFb.Protocol.FlashBuffer   = Np05jFastbootFlashBuffer;

  mFb.Status.MaxDownloadSize = FB_MAX_DOWNLOAD_SIZE;
  mFb.Status.HighSpeedForced = FALSE;
  mFb.CurEpMaxPkt            = FB_SS_MAX_PACKET_SIZE;

  Status = gBS->InstallMultipleProtocolInterfaces (
                  &ImageHandle,
                  &gSiliciumFastbootProtocolGuid,
                  &mFb.Protocol,
                  NULL
                  );
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "[Np05jFastbootDxe] Failed to install Fastboot Protocol: %r\n", Status));
    return Status;
  }

  DEBUG ((DEBUG_INFO, "[Np05jFastbootDxe] Installed SILICIUM_FASTBOOT_PROTOCOL (USB 3.1 SS + USB 2.0 HS Dual-Speed).\n"));
  return EFI_SUCCESS;
}
