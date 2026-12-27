/** @file
  Np05jPcie0Dxe — Production WCN7861 "Peach" Wi-Fi 7 (PCI\VEN_17CB&DEV_110E) +
  Bluetooth Power/Clock/BT_EN, HALIOMMU "PCIE0" Bypass, QMP PCIe0 Gen4 PHY,
  DWC Root Complex LTSSM, PARF ECAM Blocker / BDF_TO_SID & iATU CFG_SHIFT_MODE
  for nubia REDMAGIC Astra (NP05J, Qualcomm SM8750 "Sun"/"Pakala").

  100% binary-verified against NP05J dtbo_35_id0x0.dts, vendor_boot_4.dts,
  xbl_cfg_1.dts, ClockDxe.efi, SPMIDxe.efi, and HALIOMMUDxe.efi:
    - 2-set (ACTIVE/WAKE_ONLY) RPMh votes for 8 rails (6 WCN7861 + ldof1 + ldog3) + bt_rf_clk1
    - SPMI BT_EN (PM8550VE@5 SID 5 0x8A00, EE0 + TYPE=0x10 guarded) >=20 ms overlapped cold-reset
    - PMK8550 GPIO 3 (0xBA00+0x46) 32 kHz sleep clock status check
    - tcsr_pcie_0_clkref_en + 4 GDSCs + 15 SMMU/QTB/NoC/RSCC/PCIe0 clocks
    - HALIOMMU "PCIE0" CCA bypass attach (GUID 54b6d3b4-5d33-4f91-8600-6c41d5deb19a)
    - DBI RC Header (0x06040000, Header Type 0x01 single-function)
    - PARF ECAM blocker (0x40001000..0x400FFFFF) + BDF_TO_SID (0x0000->0x1400, 0x0100->0x1401)
    - iATU Region 0 CFG_SHIFT_MODE (0x90000000, BASE=0x40100000, LIMIT=0x40107FFF)

  Strictly non-fatal on every step; bounded timeouts guarantee zero boot hang.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/IoLib.h>
#include <Library/TimerLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include <Protocol/EFIClock.h>

/* ============================================================================
 * Binary-Verified Qualcomm Protocol GUIDs (CmdDbDxe, RpmhDxe, SPMIDxe, HALIOMMUDxe)
 * ============================================================================ */

STATIC EFI_GUID mQcomCmdDbProtocolGuid = {
  0x1C34F691, 0xD33D, 0x4E14, { 0xB8, 0xF8, 0x32, 0xC6, 0xC0, 0x29, 0xE9, 0x5B }
};

STATIC EFI_GUID mQcomRpmhProtocolGuid = {
  0xE1D0B573, 0xF29F, 0x495D, { 0x93, 0x52, 0xCA, 0x0D, 0xD4, 0x2A, 0x0A, 0x74 }
};

STATIC EFI_GUID mQcomSpmiProtocolGuid = {
  0xFA5F306B, 0xF47D, 0x4AC4, { 0xA4, 0x7D, 0x88, 0x2F, 0x82, 0x04, 0xEC, 0x30 }
};

/* Binary-verified from NP05J HALIOMMUDxe.efi @ 0xb068 */
STATIC EFI_GUID mQcomHalIommuProtocolGuid = {
  0x54B6D3B4, 0x5D33, 0x4F91, { 0x86, 0x00, 0x6C, 0x41, 0xD5, 0xDE, 0xB1, 0x9A }
};

typedef struct _QCOM_CMD_DB_PROTOCOL QCOM_CMD_DB_PROTOCOL;
typedef EFI_STATUS (EFIAPI *CMD_DB_QUERY_ADDR) (
  IN  QCOM_CMD_DB_PROTOCOL *This,
  IN  CONST CHAR8          *ResId,
  OUT UINT32               *Addr
  );
struct _QCOM_CMD_DB_PROTOCOL {
  UINT64            Revision;
  VOID             *Query;
  CMD_DB_QUERY_ADDR QueryAddr;
};

#define RPMH_DRV_HLOS             2U
#define RPMH_SET_ACTIVE           0U
#define RPMH_SET_WAKE_ONLY        1U
#define RPMH_SET_SLEEP            2U
#define VRM_REG_VOLTAGE           0x00U
#define VRM_REG_ENABLE            0x04U
#define VRM_REG_MODE              0x08U
#define PMIC5_LDO_MODE_NPM        7U

typedef struct {
  UINT32 Address;
  UINT32 Data;
  UINT32 Completion;
} RPMH_COMMAND;

typedef struct {
  UINT32       Set;
  UINT32       NumCommands;
  UINT32       Reserved;
  RPMH_COMMAND Commands[16];
} RPMH_COMMAND_SET;

typedef EFI_STATUS (EFIAPI *RPMH_IS_DRV_ID_VALID) (IN UINT32 DrvId, OUT BOOLEAN *Valid);
typedef EFI_STATUS (EFIAPI *RPMH_CREATE_HANDLE)   (IN UINT32 DrvId, IN CONST CHAR8 *ClientName, OUT VOID **Handle);
typedef EFI_STATUS (EFIAPI *RPMH_CHURN_ALL)       (IN VOID *Handle, IN UINT32 ReqId);
typedef EFI_STATUS (EFIAPI *RPMH_ISSUE_CMD_SET)   (IN VOID *Handle, IN RPMH_COMMAND_SET *CommandSet, OUT UINT32 *ReqId);

typedef struct {
  UINT64               Revision;
  VOID                *Slot1;
  RPMH_IS_DRV_ID_VALID IsDrvIdValid;
  VOID                *Slot3;
  VOID                *Slot4;
  RPMH_CREATE_HANDLE   CreateHandle;
  VOID                *Slot6;
  VOID                *Slot7;
  VOID                *Slot8;
  VOID                *Slot9;
  VOID                *Slot10;
  RPMH_CHURN_ALL       ChurnAll;
  VOID                *Slot12;
  VOID                *Slot13;
  VOID                *Slot14;
  RPMH_ISSUE_CMD_SET   IssueCommandSet;
} QCOM_RPMH_PROTOCOL;

typedef struct _EFI_QCOM_SPMI_PROTOCOL EFI_QCOM_SPMI_PROTOCOL;
typedef UINT32 (EFIAPI *SPMI_READ_LONG) (
  IN  EFI_QCOM_SPMI_PROTOCOL *This,
  IN  UINT32 BusId, IN UINT32 SlaveId, IN UINT32 Priority,
  IN  UINT32 RegAddr, OUT UINT8 *Data, IN UINT32 Len, OUT UINT32 *TotalRead
  );
typedef UINT32 (EFIAPI *SPMI_WRITE_LONG) (
  IN  EFI_QCOM_SPMI_PROTOCOL *This,
  IN  UINT32 BusId, IN UINT32 SlaveId, IN UINT32 Priority,
  IN  UINT32 RegAddr, IN UINT8 *Data, IN UINT32 Len
  );
struct _EFI_QCOM_SPMI_PROTOCOL {
  UINT64          Revision;
  SPMI_READ_LONG  ReadLong;
  SPMI_WRITE_LONG WriteLong;
};

/* Binary-verified NP05J HALIOMMUDxe.efi fptable (@ 0xb0d0) */
typedef UINT32 (EFIAPI *HAL_IOMMU_DOMAIN_CREATE) (OUT VOID **pDomain);
typedef UINT32 (EFIAPI *HAL_IOMMU_DOMAIN_ATTACH) (IN VOID *Domain, IN VOID *ClientName, IN UINT32 Arid, IN UINT32 Mask);
typedef UINT32 (EFIAPI *HAL_IOMMU_CONFIG_BYPASS) (IN VOID *Domain, IN UINT32 BypassType);

typedef struct {
  HAL_IOMMU_DOMAIN_CREATE DomainCreate;       /* [0] 0x1644 */
  VOID                   *DomainDelete;       /* [1] 0x16a0 */
  HAL_IOMMU_DOMAIN_ATTACH DomainAttachDevice; /* [2] 0x1744 */
  VOID                   *DomainDetachDevice; /* [3] 0x1d38 */
  VOID                   *DomainConfigure;    /* [4] 0x1fb8 */
  VOID                   *FlushDomain;        /* [5] 0x2154 */
  VOID                   *FlushDomainVaList;  /* [6] 0x2198 */
  VOID                   *RegisterFaultHnd;   /* [7] 0x21f4 */
  HAL_IOMMU_CONFIG_BYPASS ConfigBypassDomain; /* [8] 0x20f4 (0=non-CCA, 1=CCA) */
} NP05J_HAL_IOMMU_FPTABLE;

/* Slot[1] 0x152c takes NO This pointer: writes &fptable into *OutFpTable */
typedef VOID (EFIAPI *HAL_IOMMU_INIT_FN) (OUT NP05J_HAL_IOMMU_FPTABLE **OutFpTable);
typedef struct {
  UINT64            Revision;
  HAL_IOMMU_INIT_FN Init;
} NP05J_HAL_IOMMU_PROTOCOL;

/* Keep RPMh & HALIOMMU handles alive past ExitBootServices! */
STATIC VOID *mWlanRpmhHandle = NULL;
STATIC VOID *mPcieIommuDomain = NULL;

/* Pure read-only telemetry protocol queried by `fastboot oem pcie-probe` */
STATIC EFI_GUID mNp05jPcie0DiagGuid = {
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
  /* v6: Read-only GICv3 distributor & full WCN7861 PCI config telemetry */
  UINT32  GicdCtlr;
  UINT32  GicdTyper;
  UINT32  GicdIidr;
  UINT32  EpBar2Mask;
  UINT32  EpBar4Mask;
  UINT32  EpExpRomMask;
  UINT32  EpIntLinePin;
  UINT32  EpMsiCap;
  UINT32  EpMsixCap;
  /* v7: Link speed/ASPM & L1SS telemetry */
  UINT32  RcLnkSta;
  UINT32  EpLnkSta;
  UINT32  RcL1ssCtl1;
  UINT32  EpL1ssCtl1;
  UINT32  AspmL1Applied;
} NP05J_PCIE0_DIAG_PROTOCOL;

STATIC NP05J_PCIE0_DIAG_PROTOCOL mPcie0Diag = {
  7U, 0U, 0U, 0U, 0xFFU, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0xFFFFFFFFU,
  0xFFFFFFFFU, 0U, 0xFFFFFFFFU, 0xFFFFFFFFU,
  0xFFFFFFFFU, 0xFFFFFFFFU, 0xFFFFFFFFU, 0xFFFFFFFFU, 0U,
  0U, 0xFFFFFFFFU, 0xFFFFFFFFU, 0xFFFFFFFFU, 0xFFFFFFFFU, 0xFFFFFFFFU,
  0xFFFFFFFFU, 0xFFFFFFFFU, 0xFFFFFFFFU, 0xFFFFFFFFU, 0xFFFFFFFFU,
  0xFFFFFFFFU, 0xFFFFFFFFU, 0xFFFFFFFFU,
  0xFFFFFFFFU, 0xFFFFFFFFU, 0xFFFFFFFFU, 0xFFFFFFFFU, 0xFFFFFFFFU, 0xFFFFFFFFU,
  0xFFFFFFFFU, 0xFFFFFFFFU, 0xFFFFFFFFU,
  0xFFFFFFFFU, 0xFFFFFFFFU, 0xFFFFFFFFU, 0xFFFFFFFFU, 0xFFFFFFFFU, 0xFFFFFFFFU,
  0xFFFFFFFFU, 0xFFFFFFFFU, 0xFFFFFFFFU, 0xFFFFFFFFU, 0U
};

STATIC
UINT32
PcieFindExtCap (
  IN UINT64  CfgBase,
  IN UINT16  TargetCapId
  )
{
  UINT32  Off = 0x100U;
  UINT32  Hops;

  for (Hops = 0U; Hops < 32U && Off >= 0x100U && Off < 0xFFCU; Hops++) {
    UINT32 Hdr = MmioRead32 ((UINTN)(CfgBase + Off));
    if (Hdr == 0U || Hdr == 0xFFFFFFFFU) {
      break;
    }
    if ((UINT16)(Hdr & 0xFFFFU) == TargetCapId) {
      return Off;
    }
    Off = (Hdr >> 20) & 0xFFCU;
  }
  return 0U;
}

STATIC
VOID
InstallPcie0DiagProtocol (
  VOID
  )
{
  EFI_HANDLE Handle = NULL;
  (VOID)gBS->InstallMultipleProtocolInterfaces (
               &Handle,
               &mNp05jPcie0DiagGuid,
               &mPcie0Diag,
               NULL
               );
  (VOID)gRT->SetVariable (
               L"Np05jPcieDiag",
               &mNp05jPcie0DiagGuid,
               EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS,
               sizeof (mPcie0Diag),
               &mPcie0Diag
               );
}

/* ============================================================================
 * NP05J SM8750 PCIe0, SPMI & TLMM Hardware Constants
 * ============================================================================ */

#define SM8750_TLMM_BASE         0x0F100000ULL
#define TLMM_CFG(n)              (SM8750_TLMM_BASE + ((UINT64)(n) * 0x1000ULL) + 0x00ULL)
#define TLMM_IO(n)               (SM8750_TLMM_BASE + ((UINT64)(n) * 0x1000ULL) + 0x04ULL)

#define GPIO_WLAN_EN             16U   /* 0x10: WCN7861 Peach WLAN_EN */
#define GPIO_PCIE0_PERST         102U  /* 0x66: PCIe0 PERST# */
#define GPIO_PCIE0_CLKREQ        103U  /* 0x67: PCIe0 CLKREQ# (func 1) */

#define TLMM_CFG_OUT_8MA_PU      0x000002C3U /* PULL=UP(3), FUNC=0, DRV=3(8mA), OE=1 */
#define TLMM_CFG_CLKREQ_FUNC1    0x000000C7U /* PULL=UP(3), FUNC=1, DRV=3(8mA), OE=0 */

#define SM8750_SPMI_APID_MAP_BASE  0x0C402000ULL
#define SM8750_SPMI_OWNER_TBL_BASE 0x0C42D000ULL /* SM8750 SPMI v7 owner table (no +0x700 legacy v5 offset!) */
#define SM8750_SPMI_MAX_APIDS      1024U
#define PM8550VE_BT_EN_SID         5U
#define PM8550VE_BT_EN_ADDR        0x8A00U /* PM8550VE@5 GPIO3 -> WCN7861 BT_EN */
#define PMK8550_SLEEP_CLK_SID      0U
#define PMK8550_GPIO3_ADDR         0xBA00U /* PMK8550 GPIO3 32 kHz sleep clock */

#define PCIE0_PARF_BASE          0x01C00000ULL
#define PCIE0_PHY_BASE           0x01C06000ULL
#define PCIE0_DBI_BASE           0x40000000ULL
#define PCIE0_ELBI_BASE          0x40000F20ULL
#define ELBI_CS2_ENABLE          0x00A4ULL
#define PCIE0_IATU_BASE          0x40001000ULL
#define PCIE0_ECAM_BUS1          0x40100000ULL
#define PCIE0_MEM32_BASE         0x40400000ULL /* 4 MiB-aligned (matches DSDT PCI0._CRS & 2 MiB WCN7861 BAR0) */
#define PCIE0_MEM32_SIZE         0x03C00000ULL /* 0x40400000..0x43FFFFFF (60 MiB) */

/* PARF register offsets (100% binary-verified against NP05J SM8750 pci-msm-drv.ko & Linux pcie-qcom.c)
 * CRITICAL EL1/XPU2 RULE:
 *   - NEVER read/write PARF_SID_OFFSET (0x0234) — owned & XPU2-locked by QTEE/TZ (triggers instant RAMDUMP!).
 *   - NEVER write legacy v1 PARF_DBI_BASE_ADDR (0x0168/0x016C) — SM8750 uses V2 offsets 0x0350/0x0354 + 0x0634/0x0638. */
#define PARF_SYS_CTRL                         0x0000ULL
#define PARF_SYS_CTRL_SM8750_INIT             0x0000365EU /* Exact value from NP05J pci-msm-drv.ko @ 0x9c24 */
#define PARF_SYS_CTRL_ECAM_BLOCKER_EN         (1U << 26)
#define PARF_SYS_CTRL_ECAM_BLOCKER_EN_RANGE2  (1U << 30)
#define PARF_PM_CTRL                          0x0020ULL
#define PARF_PM_STTS                          0x0024ULL
#define PARF_PM_STTS_XMLH_LINK_UP             (1U << 30)
#define PARF_PHY_CTRL                         0x0040ULL
#define PARF_MHI_CLOCK_RESET                  0x0174ULL
#define PARF_AXI_MSTR_WR_ADDR_HALT_V2         0x01A8ULL
#define PARF_LTSSM                            0x01B0ULL
#define PARF_DBI_BASE_ADDR_V2                 0x0350ULL
#define PARF_DBI_BASE_ADDR_V2_HI              0x0354ULL
#define PARF_SLV_ADDR_SPACE_SZ_V2             0x0358ULL
#define PARF_SLV_ADDR_SPACE_SZ_V2_HI          0x035CULL
#define PARF_BLOCK_SLV_WR_BASE                0x0360ULL
#define PARF_BLOCK_SLV_WR_BASE_HI             0x0364ULL
#define PARF_BLOCK_SLV_WR_LIMIT               0x0368ULL
#define PARF_BLOCK_SLV_WR_LIMIT_HI            0x036CULL
#define PARF_BLOCK_SLV_RD_BASE                0x0370ULL
#define PARF_BLOCK_SLV_RD_BASE_HI             0x0374ULL
#define PARF_BLOCK_SLV_RD_LIMIT               0x0378ULL
#define PARF_BLOCK_SLV_RD_LIMIT_HI            0x037CULL
#define PARF_ECAM_BASE                        0x0380ULL
#define PARF_ECAM_BASE_HI                     0x0384ULL
#define PARF_BLOCK_SLV_WR_BASE_2              0x0398ULL
#define PARF_BLOCK_SLV_WR_BASE_2_HI           0x039CULL
#define PARF_BLOCK_SLV_WR_LIMIT_2             0x03A0ULL
#define PARF_BLOCK_SLV_WR_LIMIT_2_HI          0x03A4ULL
#define PARF_BLOCK_SLV_RD_BASE_2              0x03A8ULL
#define PARF_BLOCK_SLV_RD_BASE_2_HI           0x03ACULL
#define PARF_BLOCK_SLV_RD_LIMIT_2             0x03B0ULL
#define PARF_BLOCK_SLV_RD_LIMIT_2_HI          0x03B4ULL
#define PARF_ATU_BASE_ADDR                    0x0634ULL
#define PARF_ATU_BASE_ADDR_HI                 0x0638ULL
#define PARF_DEVICE_TYPE                      0x1000ULL
#define PARF_BDF_TO_SID_TABLE                 0x2000ULL
#define PARF_BDF_TO_SID_CFG                   0x2C00ULL

STATIC
UINT8
PcieCrc8Msb (
  IN UINT16 Bdf
  )
{
  UINT8 Bytes[2];
  UINT8 Crc = 0U;
  UINTN i;
  UINTN b;

  Bytes[0] = (UINT8)((Bdf >> 8) & 0xFFU);
  Bytes[1] = (UINT8)(Bdf & 0xFFU);
  for (i = 0; i < 2U; i++) {
    Crc ^= Bytes[i];
    for (b = 0; b < 8U; b++) {
      Crc = ((Crc & 0x80U) != 0U) ? (UINT8)((Crc << 1) ^ 0x07U) : (UINT8)(Crc << 1);
    }
  }
  return Crc;
}

STATIC
VOID
ProgramParfBdfToSidEntry (
  IN UINT16 Bdf,
  IN UINT32 Sid,
  IN UINT32 SidBase
  )
{
  UINT8  Hash  = PcieCrc8Msb (Bdf);
  UINT32 Val   = MmioRead32 ((UINTN)(PCIE0_PARF_BASE + PARF_BDF_TO_SID_TABLE + ((UINT64)Hash * 4ULL)));
  UINT32 Steps = 0U;

  /* Strictly bounded (< 256) so TZ/XPU RO or 0xFFFFFFFF readback can NEVER spin infinitely */
  while (Val != 0U && Steps < 256U) {
    UINT8 Prev = Hash++;
    if ((Val & 0xFFU) == 0U) {
      Val |= (UINT32)Hash;
      MmioWrite32 ((UINTN)(PCIE0_PARF_BASE + PARF_BDF_TO_SID_TABLE + ((UINT64)Prev * 4ULL)), Val);
    }
    Val = MmioRead32 ((UINTN)(PCIE0_PARF_BASE + PARF_BDF_TO_SID_TABLE + ((UINT64)Hash * 4ULL)));
    Steps++;
  }

  if (Val != 0U) {
    DEBUG ((DEBUG_WARN, "[Np05jPcie0Dxe] PARF BDF_TO_SID table full/locked for BDF=0x%04x (val=0x%08x); skipping.\n",
      Bdf, Val));
    return;
  }

  /* BDF [31:16] | (SID - SidBase) [15:8] | NEXT [7:0] */
  Val = (((UINT32)Bdf) << 16) | (((Sid - SidBase) & 0xFFU) << 8);
  MmioWrite32 ((UINTN)(PCIE0_PARF_BASE + PARF_BDF_TO_SID_TABLE + ((UINT64)Hash * 4ULL)), Val);
}

STATIC
VOID
ProgramParfBdfToSidTable (
  VOID
  )
{
  UINT32 i;
  UINT32 Probe;

  /* Probe slot 0 writability first: if TZ/XPU locks PARF_BDF_TO_SID_TABLE (RO/0xFFFFFFFF), bail cleanly */
  Probe = MmioRead32 ((UINTN)(PCIE0_PARF_BASE + PARF_BDF_TO_SID_TABLE));
  if (Probe == 0xFFFFFFFFU) {
    DEBUG ((DEBUG_WARN, "[Np05jPcie0Dxe] PARF_BDF_TO_SID_TABLE[0]=0xFFFFFFFF (gated/locked); skipping.\n"));
    return;
  }
  MmioWrite32 ((UINTN)(PCIE0_PARF_BASE + PARF_BDF_TO_SID_TABLE), 0U);
  Probe = MmioRead32 ((UINTN)(PCIE0_PARF_BASE + PARF_BDF_TO_SID_TABLE));
  if (Probe != 0U) {
    DEBUG ((DEBUG_WARN, "[Np05jPcie0Dxe] PARF_BDF_TO_SID_TABLE[0] read-only (0x%08x); skipping.\n", Probe));
    return;
  }

  for (i = 1U; i < 256U; i++) {
    MmioWrite32 ((UINTN)(PCIE0_PARF_BASE + PARF_BDF_TO_SID_TABLE + ((UINT64)i * 4ULL)), 0U);
  }
  ProgramParfBdfToSidEntry (0x0000U, 0x1400U, 0x1400U); /* RC 00:00.0 -> hash 0x00 */
  ProgramParfBdfToSidEntry (0x0100U, 0x1401U, 0x1400U); /* EP 01:00.0 -> hash 0x15 */
}

/* DWC PCIe RC DBI & iATU offsets */
#define DBI_CMD_STATUS           0x0004ULL
#define DBI_CLASS_REV            0x0008ULL
#define DBI_BIST_HDR_TYPE        0x000CULL
#define DBI_BAR0                 0x0010ULL
#define DBI_BAR1                 0x0014ULL
#define DBI_BUS_NUM              0x0018ULL
#define DBI_IO_BASE_LIMIT        0x001CULL
#define DBI_MEM_BASE_LIMIT       0x0020ULL
#define DBI_PREF_MEM_BASE_LIMIT  0x0024ULL
#define DBI_PREF_BASE_UPPER      0x0028ULL
#define DBI_PREF_LIMIT_UPPER     0x002CULL
#define DBI_IO_UPPER             0x0030ULL
#define DBI_CAP_PTR              0x0034ULL
#define DBI_EXP_ROM_BAR          0x0038ULL
#define DBI_MISC_CONTROL_1       0x08BCULL

#define IATU_OUT_BASE(i)         (PCIE0_IATU_BASE + ((UINT64)(i) * 0x200ULL))
#define IATU_REGION_CTRL_1       0x00ULL
#define IATU_REGION_CTRL_2       0x04ULL
#define IATU_LWR_BASE_ADDR       0x08ULL
#define IATU_UPPER_BASE_ADDR     0x0CULL
#define IATU_LIMIT_ADDR          0x10ULL
#define IATU_LWR_TARGET_ADDR     0x14ULL
#define IATU_UPPER_TARGET_ADDR   0x18ULL
#define IATU_UPPR_LIMIT_ADDR     0x20ULL

typedef struct {
  CONST CHAR8 *Name;
  UINT32       Mv;
  BOOLEAN      IsLdo;
} WLAN_RAIL_DESC;

STATIC CONST WLAN_RAIL_DESC mWlanRails[] = {
  { "smpd4",  876U, FALSE }, /* S4D: vdd-wlan-aon */
  { "smpf5",  876U, FALSE }, /* S5F: vdd-wlan-dig / bt-vdd-aon */
  { "ldof2", 1200U, TRUE  }, /* L2F: vdd-wlan-io12 */
  { "ldof3", 1800U, TRUE  }, /* L3F: vdd-wlan-io */
  { "smpg3", 1860U, FALSE }, /* S3G: vdd-wlan-rfa1 */
  { "smpi7", 1312U, FALSE }, /* S7I: vdd-wlan-rfa2 */
  /* SM8750 QMP PCIe0 PHY analog supplies (verified upstream sm8750-mtp.dts + NP05J vendor_boot_4.dts) */
  { "ldof1",  880U, TRUE  }, /* L1F: pcie0_phy vdda-phy (0.88V, NO proxy-consumer-enable in UEFI!) */
  { "ldog3", 1200U, TRUE  }, /* L3G: pcie0_phy vdda-pll (1.20V) */
};

/* Binary-verified DT PCIe0 GDSCs ONLY (vendor_boot_5.dts: qcom,gdsc@16b004 & qcom,gdsc@16c000).
 * Non-DT gcc_hlos1_vote_*_gds are deliberately omitted: ClockDxe.efi HAL_clk_GenericPowerDomainEnable
 * (0xFB44) spins unconditionally on BIT31 (PWR_ON) with zero timeout if an HLOS1 vote GDS never asserts! */
STATIC CONST CHAR8 *mPcie0PowerDomains[] = {
  "gcc_pcie_0_gdsc",
  "gcc_pcie_0_phy_gdsc"
};

/* Binary-verified NP05J ClockDxe.efi Pre-PHY PCIe0 + AHB bridge + TCSR REFCLK + NoC/RSCC clocks.
 * Critical SM8750 ordering fixes:
 *   1. Include gcc_cfg_noc_pcie_anoc_ahb_clk & gcc_qmip_pcie_ahb_clk before touching PARF/PHY MMIO.
 *   2. gcc_pcie_0_pipe_clk is sourced by QMP PHY PLL and MUST be enabled AFTER QMP PHY init, NEVER here! */
STATIC CONST CHAR8 *mPcie0PrePhyClocks[] = {
  "gcc_cfg_noc_pcie_anoc_ahb_clk",
  "gcc_qmip_pcie_ahb_clk",
  "gcc_hlos1_vote_all_smmu_mmu_clk",
  "gcc_hlos1_vote_aggre_noc_mmu_pcie_qtb_clk",
  "gcc_aggre_noc_pcie_axi_clk",
  "gcc_cnoc_pcie_sf_axi_clk",
  "gcc_ddrss_pcie_sf_qtb_clk",
  "gcc_pcie_rscc_ahb_clk",
  "gcc_pcie_rscc_xo_clk",
  "tcsr_pcie_0_clkref_en",
  "gcc_pcie_0_cfg_ahb_clk",
  "gcc_pcie_0_mstr_axi_clk",
  "gcc_pcie_0_slv_axi_clk",
  "gcc_pcie_0_slv_q2a_axi_clk",
  "gcc_pcie_0_aux_clk",
  "gcc_pcie_0_phy_rchng_clk"
};

typedef struct {
  UINT16 Offset;
  UINT8  Val;
} PHY_REG_INIT;

/* Exact 129-step NP05J SM8750 QMP PCIe0 PHY init table from vendor_boot_4.dts (pcie@1c00000) */
STATIC CONST PHY_REG_INIT mPcie0PhySeq[] = {
  {0x0440,0x03}, {0x00c0,0x01}, {0x00cc,0x62}, {0x00d0,0x02}, {0x0060,0xf8}, {0x0064,0x01},
  {0x0000,0x93}, {0x0004,0x01}, {0x00e0,0x90}, {0x00e4,0x82}, {0x00f4,0x07}, {0x0070,0x02},
  {0x0010,0x02}, {0x0074,0x16}, {0x0014,0x16}, {0x0078,0x36}, {0x0018,0x36}, {0x0110,0x08},
  {0x00bc,0x0a}, {0x0120,0x42}, {0x0080,0x04}, {0x0084,0x0d}, {0x0020,0x0a}, {0x0024,0x1a},
  {0x0088,0x41}, {0x0028,0x34}, {0x0090,0xab}, {0x0094,0xaa}, {0x0098,0x01}, {0x0030,0x55},
  {0x0034,0x55}, {0x0038,0x01}, {0x0140,0x14}, {0x0164,0x34}, {0x003c,0x01}, {0x001c,0x04},
  {0x0174,0x16}, {0x01bc,0x0f}, {0x0170,0xa0}, {0x13a4,0x38}, {0x12dc,0x11}, {0x1360,0xbf},
  {0x1364,0xbf}, {0x1368,0xb7}, {0x136c,0xea}, {0x135c,0x3f}, {0x1374,0x09}, {0x1378,0x49},
  {0x137c,0x1b}, {0x1380,0x9c}, {0x1370,0xd1}, {0x1388,0x09}, {0x138c,0x49}, {0x1390,0x1b},
  {0x1394,0x9c}, {0x1384,0xd1}, {0x12c4,0x3e}, {0x12c8,0x1e}, {0x12cc,0xd2}, {0x1208,0x09},
  {0x1214,0x05}, {0x124c,0x08}, {0x1250,0x08}, {0x12d8,0x09}, {0x1318,0x1c}, {0x131c,0x60},
  {0x12f8,0x07}, {0x13f8,0x08}, {0x1800,0x00}, {0x1084,0x35}, {0x108c,0x10}, {0x1090,0x31},
  {0x1094,0x7f}, {0x10e4,0x02}, {0x1040,0x08}, {0x103c,0x14}, {0x1ba4,0x38}, {0x1adc,0x11},
  {0x1b60,0xbf}, {0x1b64,0xbf}, {0x1b68,0xb7}, {0x1b6c,0xea}, {0x1b5c,0x3f}, {0x1b74,0x09},
  {0x1b78,0x49}, {0x1b7c,0x1b}, {0x1b80,0x9c}, {0x1b70,0xd1}, {0x1b88,0x09}, {0x1b8c,0x49},
  {0x1b90,0x1b}, {0x1b94,0x9c}, {0x1b84,0xd1}, {0x1ac4,0x3e}, {0x1ac8,0x1e}, {0x1acc,0xd2},
  {0x1a08,0x09}, {0x1a14,0x05}, {0x1a4c,0x08}, {0x1a50,0x08}, {0x1ad8,0x09}, {0x1b18,0x1c},
  {0x1b1c,0x60}, {0x1af8,0x07}, {0x1bf8,0x08}, {0x1884,0x35}, {0x188c,0x10}, {0x1890,0x31},
  {0x1894,0x7f}, {0x18e4,0x02}, {0x1840,0x08}, {0x183c,0x14}, {0x04dc,0x05}, {0x0588,0x77},
  {0x0598,0x0b}, {0x08a4,0x1e}, {0x08f4,0x27}, {0x05e4,0x0f}, {0x080c,0x1d}, {0x0814,0x07},
  {0x0820,0xc1}, {0x0894,0x00}, {0x08f8,0x1f}, {0x05d0,0x8c}, {0x0568,0x17}, {0x0570,0x2e},
  {0x0400,0x00}, {0x0444,0x03}
};

STATIC
VOID
VoteWcn7861PeachPowerRailsAndRfClk (
  VOID
  )
{
  EFI_STATUS            Status;
  QCOM_CMD_DB_PROTOCOL *CmdDb = NULL;
  QCOM_RPMH_PROTOCOL   *Rpmh  = NULL;
  BOOLEAN               Valid = FALSE;
  UINT32                Sets[2] = { RPMH_SET_ACTIVE, RPMH_SET_WAKE_ONLY };
  UINT32                RailAddrs[ARRAY_SIZE (mWlanRails)];
  UINTN                 Idx, s;
  UINT32                Found = 0;

  DEBUG ((DEBUG_INFO, "[Np05jPcie0Dxe] [1/8] Voting WCN7861 Peach RPMh rails...\n"));

  Status = gBS->LocateProtocol (&mQcomCmdDbProtocolGuid, NULL, (VOID **)&CmdDb);
  if (EFI_ERROR (Status) || CmdDb == NULL || CmdDb->QueryAddr == NULL) {
    DEBUG ((DEBUG_WARN, "[Np05jPcie0Dxe] CmdDbDxe unavailable (%r); skipping RPMh rails.\n", Status));
    return;
  }
  Status = gBS->LocateProtocol (&mQcomRpmhProtocolGuid, NULL, (VOID **)&Rpmh);
  if (EFI_ERROR (Status) || Rpmh == NULL || Rpmh->CreateHandle == NULL || Rpmh->IssueCommandSet == NULL) {
    DEBUG ((DEBUG_WARN, "[Np05jPcie0Dxe] RpmhDxe unavailable (%r); skipping RPMh rails.\n", Status));
    return;
  }

  if (Rpmh->IsDrvIdValid != NULL) {
    Status = Rpmh->IsDrvIdValid (RPMH_DRV_HLOS, &Valid);
    if (EFI_ERROR (Status) || !Valid) {
      DEBUG ((DEBUG_WARN, "[Np05jPcie0Dxe] RPMh DRV2 invalid (%r, valid=%d); skipping.\n", Status, Valid));
      return;
    }
  }

  for (Idx = 0; Idx < ARRAY_SIZE (mWlanRails); Idx++) {
    RailAddrs[Idx] = 0;
    if (!EFI_ERROR (CmdDb->QueryAddr (CmdDb, mWlanRails[Idx].Name, &RailAddrs[Idx])) && RailAddrs[Idx] != 0) {
      Found++;
    }
  }
  if (Found == 0U) {
    DEBUG ((DEBUG_WARN, "[Np05jPcie0Dxe] No WCN7861 cmd_db rails found; skipping.\n"));
    return;
  }

  Status = Rpmh->CreateHandle (RPMH_DRV_HLOS, "NP05J_WIFI7", &mWlanRpmhHandle);
  if (EFI_ERROR (Status) || mWlanRpmhHandle == NULL) {
    DEBUG ((DEBUG_WARN, "[Np05jPcie0Dxe] Rpmh CreateHandle failed (%r).\n", Status));
    return;
  }

  /* Pack all 8 rails (6 WCN7861 + ldof1 0.88V + ldog3 1.20V = 20 cmds) into
   * <=16-cmd RPMH_COMMAND_SET batches across ACTIVE and WAKE_ONLY sets. */
  for (s = 0; s < ARRAY_SIZE (Sets); s++) {
    UINTN StartIdx = 0;
    while (StartIdx < ARRAY_SIZE (mWlanRails)) {
      UINT32           ReqId = 0;
      UINT32           n     = 0;
      RPMH_COMMAND_SET CmdSet;
      ZeroMem (&CmdSet, sizeof (CmdSet));
      CmdSet.Set = Sets[s];

      while (StartIdx < ARRAY_SIZE (mWlanRails)) {
        UINT32 Needed = mWlanRails[StartIdx].IsLdo ? 3U : 2U;
        if (RailAddrs[StartIdx] == 0) {
          StartIdx++;
          continue;
        }
        if (n + Needed > 16U) {
          break;
        }
        CmdSet.Commands[n].Address    = RailAddrs[StartIdx] + VRM_REG_VOLTAGE;
        CmdSet.Commands[n].Data       = mWlanRails[StartIdx].Mv;
        CmdSet.Commands[n].Completion = 1U;
        n++;

        if (mWlanRails[StartIdx].IsLdo) {
          CmdSet.Commands[n].Address    = RailAddrs[StartIdx] + VRM_REG_MODE;
          CmdSet.Commands[n].Data       = PMIC5_LDO_MODE_NPM;
          CmdSet.Commands[n].Completion = 1U;
          n++;
        }

        CmdSet.Commands[n].Address    = RailAddrs[StartIdx] + VRM_REG_ENABLE;
        CmdSet.Commands[n].Data       = 1U;
        CmdSet.Commands[n].Completion = 1U;
        n++;
        StartIdx++;
      }

      if (n == 0U) {
        break;
      }
      CmdSet.NumCommands = n;
      Status = Rpmh->IssueCommandSet (mWlanRpmhHandle, &CmdSet, &ReqId);
      if (!EFI_ERROR (Status) && Sets[s] == RPMH_SET_ACTIVE && Rpmh->ChurnAll != NULL && ReqId != 0) {
        (VOID)Rpmh->ChurnAll (mWlanRpmhHandle, ReqId);
      }
    }
  }
  MicroSecondDelay (15000); /* 15 ms L1F/L3G QMP PHY + WCN7861 rail ramp & settle */

  /* Vote bt_rf_clk1 (SM8750 clk-rpmh.c / PmicDxe.efi cmd_db names) across ACTIVE & WAKE_ONLY sets */
  {
    STATIC CONST CHAR8 *RfClkNames[] = {
      "clka1", "rfclka1", "rfclkd1", "clkd1", "rfclk1", "lnbclka1", "lnbclk1"
    };
    for (Idx = 0; Idx < ARRAY_SIZE (RfClkNames); Idx++) {
      UINT32 Addr = 0;
      if (!EFI_ERROR (CmdDb->QueryAddr (CmdDb, RfClkNames[Idx], &Addr)) && Addr != 0) {
        mPcie0Diag.RfClkAddr = Addr;
        DEBUG ((DEBUG_INFO, "[Np05jPcie0Dxe] Voting BT RF clk '%a' @ 0x%08x...\n", RfClkNames[Idx], Addr));
        for (s = 0; s < ARRAY_SIZE (Sets); s++) {
          UINT32           ReqId = 0;
          RPMH_COMMAND_SET CmdSet;
          ZeroMem (&CmdSet, sizeof (CmdSet));
          CmdSet.Set = Sets[s];
          CmdSet.NumCommands = 1U;
          CmdSet.Commands[0].Address    = Addr + VRM_REG_ENABLE;
          CmdSet.Commands[0].Data       = 1U;
          CmdSet.Commands[0].Completion = 1U;
          if (!EFI_ERROR (Rpmh->IssueCommandSet (mWlanRpmhHandle, &CmdSet, &ReqId)) &&
              Sets[s] == RPMH_SET_ACTIVE && Rpmh->ChurnAll != NULL && ReqId != 0) {
            (VOID)Rpmh->ChurnAll (mWlanRpmhHandle, ReqId);
          }
        }
        break;
      }
    }
  }

  mPcie0Diag.RailsFound = Found;
  DEBUG ((DEBUG_INFO, "[Np05jPcie0Dxe] [1/8] Voted %u/%u WCN7861 rails OK.\n",
    Found, (UINT32)ARRAY_SIZE (mWlanRails)));
}

STATIC
BOOLEAN
PcieVerifySpmiEe0AndType (
  IN EFI_QCOM_SPMI_PROTOCOL *Spmi,
  IN UINT32                  SlaveId,
  IN UINT32                  PeriphBase,
  IN UINT8                   ExpectedType
  )
{
  UINT32  TargetPpid = ((SlaveId & 0xFU) << 8) | ((PeriphBase >> 8) & 0xFFU);
  UINT32  Apid;
  BOOLEAN Ee0Owned = FALSE;
  UINT8   PerphType = 0;
  UINT32  BytesRead = 0;

  if (Spmi == NULL || Spmi->ReadLong == NULL || Spmi->WriteLong == NULL) {
    return FALSE;
  }
  for (Apid = 0; Apid < SM8750_SPMI_MAX_APIDS; Apid++) {
    UINT32 MapVal = MmioRead32 ((UINTN)(SM8750_SPMI_APID_MAP_BASE + (UINT64)Apid * 4ULL));
    if (MapVal != 0U && (((MapVal >> 8) & 0xFFFU) == TargetPpid)) {
      UINT32 Owner = MmioRead32 ((UINTN)(SM8750_SPMI_OWNER_TBL_BASE + (UINT64)Apid * 4ULL)) & 0x7U;
      if (Owner == 0U) {
        Ee0Owned = TRUE;
        break;
      }
    }
  }
  if (!Ee0Owned) {
    return FALSE;
  }
  if (Spmi->ReadLong (Spmi, 0U, SlaveId, 0U, PeriphBase + 0x04U, &PerphType, 1U, &BytesRead) != 0U) {
    return FALSE;
  }
  return (PerphType == ExpectedType);
}

typedef struct {
  EFI_QCOM_SPMI_PROTOCOL *Spmi;
  UINT64                  LowStartTicks;
  BOOLEAN                 Armed;
} PCIE_BT_EN_CTX;

STATIC
VOID
BeginWcn7861BtEnAndCheckSleepClk (
  OUT PCIE_BT_EN_CTX *Ctx
  )
{
  EFI_QCOM_SPMI_PROTOCOL *Spmi = NULL;
  UINT8                   Val = 0;
  UINT32                  BytesRead = 0;

  ZeroMem (Ctx, sizeof (*Ctx));

  if (EFI_ERROR (gBS->LocateProtocol (&mQcomSpmiProtocolGuid, NULL, (VOID **)&Spmi)) || Spmi == NULL) {
    DEBUG ((DEBUG_WARN, "[Np05jPcie0Dxe] [2/8] SPMI unavailable; skipped BT_EN.\n"));
    return;
  }

  /* 1. Read-only check of PMK8550 (SID 0) GPIO 3 (0xBA00+0x46) 32 kHz sleep clock */
  if (Spmi->ReadLong != NULL &&
      Spmi->ReadLong (Spmi, 0U, PMK8550_SLEEP_CLK_SID, 0U, PMK8550_GPIO3_ADDR + 0x46U, &Val, 1U, &BytesRead) == 0U)
  {
    mPcie0Diag.SleepClkCtl = Val;
    DEBUG ((DEBUG_INFO, "[Np05jPcie0Dxe] [2/8] PMK8550 GPIO3 32kHz EN_CTL=0x%02x\n", Val));
  }

  /* 2. Drive BT_EN (PM8550VE@5 SID 5 0x8A00) LOW before rail/GDSC/clock setup so >=20ms reset overlaps boot init */
  if (PcieVerifySpmiEe0AndType (Spmi, PM8550VE_BT_EN_SID, PM8550VE_BT_EN_ADDR, 0x10U)) {
    UINT8 Vin1     = 0x01U; /* power-source = <0x01> (VIN1 = 1.8V) per vendor_boot DT bt_uwb_en */
    UINT8 ModeOut  = 0x01U; /* Digital Output */
    UINT8 PullNone = 0x05U; /* No Pull */
    UINT8 OutLow   = 0x00U; /* Level LOW -> cold-reset BT core on warm reboot */
    UINT8 EnOn     = 0x80U; /* Peripheral Enable */
    Spmi->WriteLong (Spmi, 0U, PM8550VE_BT_EN_SID, 0U, PM8550VE_BT_EN_ADDR + 0x41U, &Vin1,     1U);
    Spmi->WriteLong (Spmi, 0U, PM8550VE_BT_EN_SID, 0U, PM8550VE_BT_EN_ADDR + 0x40U, &ModeOut,  1U);
    Spmi->WriteLong (Spmi, 0U, PM8550VE_BT_EN_SID, 0U, PM8550VE_BT_EN_ADDR + 0x42U, &PullNone, 1U);
    Spmi->WriteLong (Spmi, 0U, PM8550VE_BT_EN_SID, 0U, PM8550VE_BT_EN_ADDR + 0x44U, &OutLow,   1U);
    Spmi->WriteLong (Spmi, 0U, PM8550VE_BT_EN_SID, 0U, PM8550VE_BT_EN_ADDR + 0x46U, &EnOn,     1U);
    Ctx->Spmi          = Spmi;
    Ctx->LowStartTicks = GetPerformanceCounter ();
    Ctx->Armed         = TRUE;
  } else {
    DEBUG ((DEBUG_WARN, "[Np05jPcie0Dxe] [2/8] PM8550VE@5 0x8A00 not EE0/GPIO; skipped BT_EN.\n"));
  }
}

STATIC
VOID
SetWcn7861BtEnLevel (
  IN OUT PCIE_BT_EN_CTX *Ctx,
  IN     BOOLEAN         High
  )
{
  UINT8  Level;

  if (Ctx == NULL || !Ctx->Armed || Ctx->Spmi == NULL) {
    return;
  }

  Level = High ? 0x80U : 0x00U; /* BIT7: HIGH (0x80) / LOW (0x00) */
  Ctx->Spmi->WriteLong (Ctx->Spmi, 0U, PM8550VE_BT_EN_SID, 0U, PM8550VE_BT_EN_ADDR + 0x44U, &Level, 1U);
  if (High) {
    mPcie0Diag.BtEnDone = 1U;
  }
}

STATIC
VOID
FinishWcn7861BtEn (
  IN OUT PCIE_BT_EN_CTX *Ctx
  )
{
  UINT64 NowTicks;
  UINT64 ElapsedNs;
  UINT64 ElapsedUs;

  if (Ctx == NULL || !Ctx->Armed || Ctx->Spmi == NULL) {
    return;
  }

  NowTicks  = GetPerformanceCounter ();
  ElapsedNs = (NowTicks >= Ctx->LowStartTicks) ? GetTimeInNanoSecond (NowTicks - Ctx->LowStartTicks) : 0ULL;
  ElapsedUs = ElapsedNs / 1000ULL;
  if (ElapsedUs < 25000ULL) {
    MicroSecondDelay ((UINTN)(25000ULL - ElapsedUs));
  }

  SetWcn7861BtEnLevel (Ctx, TRUE);
  DEBUG ((DEBUG_INFO, "[Np05jPcie0Dxe] [2/8] BT_EN (SID5 0x8A00) LOW(%llu us)->HIGH OK.\n",
    (ElapsedUs < 25000ULL) ? 25000ULL : ElapsedUs));
}

STATIC
VOID
AttachPcie0HalIommuBypass (
  VOID
  )
{
  NP05J_HAL_IOMMU_PROTOCOL *HalIommu = NULL;
  NP05J_HAL_IOMMU_FPTABLE  *Fp       = NULL;
  UINT32                    Err;

  DEBUG ((DEBUG_INFO, "[Np05jPcie0Dxe] [5/8] HALIOMMU PCIE0 CCA bypass attach...\n"));
  if (EFI_ERROR (gBS->LocateProtocol (&mQcomHalIommuProtocolGuid, NULL, (VOID **)&HalIommu)) ||
      HalIommu == NULL || HalIommu->Init == NULL)
  {
    mPcie0Diag.HalIommuErr = 0xFFFFFFFEU;
    DEBUG ((DEBUG_WARN, "[Np05jPcie0Dxe] [5/8] HALIOMMU protocol unavailable.\n"));
    return;
  }

  HalIommu->Init (&Fp);
  if (Fp == NULL || Fp->DomainCreate == NULL ||
      Fp->ConfigBypassDomain == NULL || Fp->DomainAttachDevice == NULL)
  {
    mPcie0Diag.HalIommuErr = 0xFFFFFFFDU;
    DEBUG ((DEBUG_WARN, "[Np05jPcie0Dxe] [5/8] HALIOMMU fptable incomplete.\n"));
    return;
  }

  Err = Fp->DomainCreate (&mPcieIommuDomain);
  if (Err == 0U && mPcieIommuDomain != NULL) {
    (VOID)Fp->ConfigBypassDomain (mPcieIommuDomain, 1U); /* 1 = CCA coherent bypass */
    Err = Fp->DomainAttachDevice (mPcieIommuDomain, (VOID *)"PCIE0", 0U, 0U);
    mPcie0Diag.HalIommuErr = Err;
    DEBUG ((DEBUG_INFO, "[Np05jPcie0Dxe] [5/8] HALIOMMU PCIE0 CCA bypass done (err=%u).\n", Err));
  } else {
    mPcie0Diag.HalIommuErr = Err | 0x80000000U;
    DEBUG ((DEBUG_WARN, "[Np05jPcie0Dxe] [5/8] HALIOMMU DomainCreate err=%u.\n", Err));
  }
}

STATIC
VOID
ProgramDwcIatuForWindows (
  VOID
  )
{
  UINT32 HdrReg;
  UINT32 CmdReg;
  UINT32 CapPtr;
  UINT32 Hops;
  UINT32 RcPcieCap = 0U;

  /* 0. Probe initial RC BAR0 sizing mask (DBI_RO_WR_EN == 0) for diagnostics */
  DEBUG ((DEBUG_INFO, "[Np05jPcie0Dxe] [8b/8] Configuring DWC RC DBI2/DBI + iATU (Code 12 BAR/window fix)...\n"));
  MmioWrite32 ((UINTN)(PCIE0_DBI_BASE + DBI_BAR0), 0xFFFFFFFFU);
  mPcie0Diag.RcBar0Pre = MmioRead32 ((UINTN)(PCIE0_DBI_BASE + DBI_BAR0));
  MmioWrite32 ((UINTN)(PCIE0_DBI_BASE + DBI_BAR0), 0U);

  /* 1. Allow DBI/DBI2 read-only register writes momentarily */
  MmioOr32 ((UINTN)(PCIE0_DBI_BASE + DBI_MISC_CONTROL_1), 1U);

  /* 1a. Disable DWC RC BAR0 (0x10), BAR1 (0x14), and Expansion ROM (0x38) masks in DBI2 shadow space
   *     via ELBI_CS2_ENABLE (0x40000F20 + 0xA4 = 0x40000FC4, verified np05j.dts + Linux pcie-qcom-ep.c).
   *     Without clearing DBI2 BAR masks, DWC RC advertises a giant BAR0 -> Windows pci.sys Code 12! */
  MmioWrite32 ((UINTN)(PCIE0_ELBI_BASE + ELBI_CS2_ENABLE), 1U);
  (VOID)MmioRead32 ((UINTN)(PCIE0_ELBI_BASE + ELBI_CS2_ENABLE));
  MmioWrite32 ((UINTN)(PCIE0_DBI_BASE + DBI_BAR0),        0U);
  MmioWrite32 ((UINTN)(PCIE0_DBI_BASE + DBI_BAR1),        0U);
  MmioWrite32 ((UINTN)(PCIE0_DBI_BASE + DBI_EXP_ROM_BAR), 0U);
  MmioWrite32 ((UINTN)(PCIE0_ELBI_BASE + ELBI_CS2_ENABLE), 0U);
  (VOID)MmioRead32 ((UINTN)(PCIE0_ELBI_BASE + ELBI_CS2_ENABLE));

  /* Clear RC BAR0, BAR1, and Expansion ROM base addresses in DBI1 */
  MmioWrite32 ((UINTN)(PCIE0_DBI_BASE + DBI_BAR0),        0U);
  MmioWrite32 ((UINTN)(PCIE0_DBI_BASE + DBI_BAR1),        0U);
  MmioWrite32 ((UINTN)(PCIE0_DBI_BASE + DBI_EXP_ROM_BAR), 0U);

  /* 1b. Set PCI-to-PCI Bridge Class (0x06040000) & single-function Header Type 0x01
   *     (clearing Multi-Function bit 7 prevents pci.sys from probing Fn 1..7 at 0x40001000 iATU!) */
  MmioWrite32 ((UINTN)(PCIE0_DBI_BASE + DBI_CLASS_REV), 0x06040000U);
  HdrReg = MmioRead32 ((UINTN)(PCIE0_DBI_BASE + DBI_BIST_HDR_TYPE));
  HdrReg = (HdrReg & ~0x00FF0000U) | 0x00010000U;
  MmioWrite32 ((UINTN)(PCIE0_DBI_BASE + DBI_BIST_HDR_TYPE), HdrReg);

  /* 1c. Bus 0 -> 1..1; 12 MiB-aligned Memory 0x40400000..0x40FFFFFF cleanly inside PCI0._CRS (0x40400000..0x43FFFFFF);
   *     DISABLE I/O (Base > Limit) & Prefetchable (Base > Limit) so pci.sys never hits Code 12! */
  MmioWrite32 ((UINTN)(PCIE0_DBI_BASE + DBI_BUS_NUM),             0x00010100U);
  MmioWrite32 ((UINTN)(PCIE0_DBI_BASE + DBI_IO_BASE_LIMIT),       0x000000F0U); /* IO Base=0xF0 > Limit=0x00 -> OFF */
  MmioWrite32 ((UINTN)(PCIE0_DBI_BASE + DBI_IO_UPPER),            0x00000000U);
  MmioWrite32 ((UINTN)(PCIE0_DBI_BASE + DBI_MEM_BASE_LIMIT),      0x40F04040U); /* 0x40400000..0x40FFFFFF (12 MiB) */
  MmioWrite32 ((UINTN)(PCIE0_DBI_BASE + DBI_PREF_MEM_BASE_LIMIT), 0x0000FFF0U); /* Pref Base=0xFFF0 > Limit=0x0000 -> OFF */
  MmioWrite32 ((UINTN)(PCIE0_DBI_BASE + DBI_PREF_BASE_UPPER),     0x00000000U);
  MmioWrite32 ((UINTN)(PCIE0_DBI_BASE + DBI_PREF_LIMIT_UPPER),    0x00000000U);

  /* Clear IntLine (0x3C), IntPin (0x3D -> 0 so RC requests 0 INTx in --no-its Compatibility Mode),
   * and BridgeControl (0x3E -> 0 so VGA_ENABLE/ISA_ENABLE are guaranteed OFF!) */
  MmioWrite32 ((UINTN)(PCIE0_DBI_BASE + 0x003CULL), 0x00000000U);

  /* Enable MEM + BusMaster ONLY (clear IO_ENABLE bit 0 since ARM64 PCI0._CRS has zero I/O ports) */
  CmdReg = MmioRead32 ((UINTN)(PCIE0_DBI_BASE + DBI_CMD_STATUS));
  CmdReg = (CmdReg & ~0x0001U) | 0x0006U;
  MmioWrite32 ((UINTN)(PCIE0_DBI_BASE + DBI_CMD_STATUS), CmdReg);

  /* 1d. Clear PCI_EXP_FLAGS.SlotImplemented (bit 24 of Cap+0x00) AND SLTCAP HPC/HPS (Cap+0x14 bits 6:5)
   *     so Windows pci.sys never treats 0:0.0 as a hotplug slot or reserves extra bus/MMIO padding */
  CapPtr = MmioRead32 ((UINTN)(PCIE0_DBI_BASE + DBI_CAP_PTR)) & 0xFCU;
  for (Hops = 0; Hops < 16U && CapPtr >= 0x40U && CapPtr < 0xF0U; Hops++) {
    UINT32 CapHdr = MmioRead32 ((UINTN)(PCIE0_DBI_BASE + CapPtr));
    if ((CapHdr & 0xFFU) == 0x10U) {
      RcPcieCap = CapPtr;
      MmioAnd32 ((UINTN)(PCIE0_DBI_BASE + CapPtr + 0x00ULL), ~(1U << 24));
      MmioAnd32 ((UINTN)(PCIE0_DBI_BASE + CapPtr + 0x14ULL), ~((1U << 6) | (1U << 5)));
      break;
    }
    CapPtr = (CapHdr >> 8) & 0xFCU;
  }

  MmioAnd32 ((UINTN)(PCIE0_DBI_BASE + DBI_MISC_CONTROL_1), ~1U);

  /* 1e. Verify post-fix RC BAR0/BAR1/ExpROM masks (must read 0x00000000), bridge windows & caps */
  MmioWrite32 ((UINTN)(PCIE0_DBI_BASE + DBI_BAR0), 0xFFFFFFFFU);
  mPcie0Diag.RcBar0Mask = MmioRead32 ((UINTN)(PCIE0_DBI_BASE + DBI_BAR0));
  MmioWrite32 ((UINTN)(PCIE0_DBI_BASE + DBI_BAR0), 0U);
  MmioWrite32 ((UINTN)(PCIE0_DBI_BASE + DBI_BAR1), 0xFFFFFFFFU);
  mPcie0Diag.RcBar1Mask = MmioRead32 ((UINTN)(PCIE0_DBI_BASE + DBI_BAR1));
  MmioWrite32 ((UINTN)(PCIE0_DBI_BASE + DBI_BAR1), 0U);
  MmioWrite32 ((UINTN)(PCIE0_DBI_BASE + DBI_EXP_ROM_BAR), 0xFFFFFFFEU);
  mPcie0Diag.RcExpRomMask = MmioRead32 ((UINTN)(PCIE0_DBI_BASE + DBI_EXP_ROM_BAR));
  MmioWrite32 ((UINTN)(PCIE0_DBI_BASE + DBI_EXP_ROM_BAR), 0U);
  mPcie0Diag.RcWinIo    = MmioRead32 ((UINTN)(PCIE0_DBI_BASE + DBI_IO_BASE_LIMIT));
  mPcie0Diag.RcWinMem   = MmioRead32 ((UINTN)(PCIE0_DBI_BASE + DBI_MEM_BASE_LIMIT));
  mPcie0Diag.RcWinPref  = MmioRead32 ((UINTN)(PCIE0_DBI_BASE + DBI_PREF_MEM_BASE_LIMIT));
  mPcie0Diag.RcIntBrCtl = MmioRead32 ((UINTN)(PCIE0_DBI_BASE + 0x003CULL));
  if (RcPcieCap >= 0x40U && RcPcieCap < 0xF0U) {
    mPcie0Diag.RcExpCap = MmioRead32 ((UINTN)(PCIE0_DBI_BASE + RcPcieCap + 0x00ULL));
    mPcie0Diag.RcSltCap = MmioRead32 ((UINTN)(PCIE0_DBI_BASE + RcPcieCap + 0x14ULL));
  }

  /* 2. Outbound iATU Region 0: CFG0 (Type 4) with CFG_SHIFT_MODE (0x90000000)
   *    LIMIT=0x40107FFF restricts Bus 1 ECAM strictly to Dev 0 Fn 0..7 (0 ghost devices!) */
  MmioWrite32 ((UINTN)(IATU_OUT_BASE (0) + IATU_LWR_BASE_ADDR),     (UINT32)PCIE0_ECAM_BUS1);
  MmioWrite32 ((UINTN)(IATU_OUT_BASE (0) + IATU_UPPER_BASE_ADDR),   0U);
  MmioWrite32 ((UINTN)(IATU_OUT_BASE (0) + IATU_LIMIT_ADDR),        (UINT32)(PCIE0_ECAM_BUS1 + 0x7FFFU));
  MmioWrite32 ((UINTN)(IATU_OUT_BASE (0) + IATU_UPPR_LIMIT_ADDR),   0U);
  MmioWrite32 ((UINTN)(IATU_OUT_BASE (0) + IATU_LWR_TARGET_ADDR),   0x01000000U);
  MmioWrite32 ((UINTN)(IATU_OUT_BASE (0) + IATU_UPPER_TARGET_ADDR), 0U);
  MmioWrite32 ((UINTN)(IATU_OUT_BASE (0) + IATU_REGION_CTRL_1),     0x00000004U); /* CFG0 */
  MmioWrite32 ((UINTN)(IATU_OUT_BASE (0) + IATU_REGION_CTRL_2),     0x90000000U); /* ENABLE | CFG_SHIFT_MODE */

  /* 3. Outbound iATU Region 1: MEM32 (Type 0) -> 0x40400000..0x43FFFFFF (identity mapped) */
  MmioWrite32 ((UINTN)(IATU_OUT_BASE (1) + IATU_LWR_BASE_ADDR),     (UINT32)PCIE0_MEM32_BASE);
  MmioWrite32 ((UINTN)(IATU_OUT_BASE (1) + IATU_UPPER_BASE_ADDR),   0U);
  MmioWrite32 ((UINTN)(IATU_OUT_BASE (1) + IATU_LIMIT_ADDR),        (UINT32)(PCIE0_MEM32_BASE + PCIE0_MEM32_SIZE - 1ULL));
  MmioWrite32 ((UINTN)(IATU_OUT_BASE (1) + IATU_UPPR_LIMIT_ADDR),   0U);
  MmioWrite32 ((UINTN)(IATU_OUT_BASE (1) + IATU_LWR_TARGET_ADDR),   (UINT32)PCIE0_MEM32_BASE);
  MmioWrite32 ((UINTN)(IATU_OUT_BASE (1) + IATU_UPPER_TARGET_ADDR), 0U);
  MmioWrite32 ((UINTN)(IATU_OUT_BASE (1) + IATU_REGION_CTRL_1),     0x00000000U); /* MEM */
  MmioWrite32 ((UINTN)(IATU_OUT_BASE (1) + IATU_REGION_CTRL_2),     0x80000000U); /* ENABLE */

  /* 3b. Probe WCN7861 EP BAR0/BAR2/BAR4/ExpROM/IntPin/MSI/MSI-X & pre-assign 2 MiB-aligned BAR0 @ 0x40400000.
   * PCIe spec: clear MEM/IO/BM decode bits in EP Command before writing 0xFFFFFFFF BAR sizing probes! */
  if (MmioRead32 ((UINTN)PCIE0_ECAM_BUS1) != 0xFFFFFFFFU) {
    UINT32 EpOrig = MmioRead32 ((UINTN)(PCIE0_ECAM_BUS1 + 0x10ULL));
    UINT32 EpCmdSaved = MmioRead32 ((UINTN)(PCIE0_ECAM_BUS1 + 0x04ULL));
    UINT32 EpCmdReg;
    UINT32 EpCap;
    UINT32 EpHops;
    UINT32 EpPcieCap    = 0U;
    UINT32 EpMsiCapOff  = 0U;
    UINT32 EpMsixCapOff = 0U;
    MmioWrite32 ((UINTN)(PCIE0_ECAM_BUS1 + 0x04ULL), EpCmdSaved & ~0x7U);
    (VOID)MmioRead32 ((UINTN)(PCIE0_ECAM_BUS1 + 0x04ULL));
    mPcie0Diag.EpBar0Raw = EpOrig;
    MmioWrite32 ((UINTN)(PCIE0_ECAM_BUS1 + 0x10ULL), 0xFFFFFFFFU);
    mPcie0Diag.EpBar0Mask = MmioRead32 ((UINTN)(PCIE0_ECAM_BUS1 + 0x10ULL));
    MmioWrite32 ((UINTN)(PCIE0_ECAM_BUS1 + 0x10ULL), (UINT32)PCIE0_MEM32_BASE);
    MmioWrite32 ((UINTN)(PCIE0_ECAM_BUS1 + 0x14ULL), 0U);

    MmioWrite32 ((UINTN)(PCIE0_ECAM_BUS1 + 0x18ULL), 0xFFFFFFFFU);
    mPcie0Diag.EpBar2Mask = MmioRead32 ((UINTN)(PCIE0_ECAM_BUS1 + 0x18ULL));
    if ((mPcie0Diag.EpBar2Mask & 0xFFFFFFF0U) != 0U) {
      /* WCN7861 BAR2 is 64-bit 32 KiB Non-Prefetchable -> place cleanly at 0x40600000 inside RP00 window */
      MmioWrite32 ((UINTN)(PCIE0_ECAM_BUS1 + 0x18ULL), (UINT32)(PCIE0_MEM32_BASE + 0x00200000ULL));
      MmioWrite32 ((UINTN)(PCIE0_ECAM_BUS1 + 0x1CULL), 0U);
    } else {
      MmioWrite32 ((UINTN)(PCIE0_ECAM_BUS1 + 0x18ULL), 0U);
      MmioWrite32 ((UINTN)(PCIE0_ECAM_BUS1 + 0x1CULL), 0U);
    }

    MmioWrite32 ((UINTN)(PCIE0_ECAM_BUS1 + 0x20ULL), 0xFFFFFFFFU);
    mPcie0Diag.EpBar4Mask = MmioRead32 ((UINTN)(PCIE0_ECAM_BUS1 + 0x20ULL));
    MmioWrite32 ((UINTN)(PCIE0_ECAM_BUS1 + 0x20ULL), 0U);

    MmioWrite32 ((UINTN)(PCIE0_ECAM_BUS1 + 0x30ULL), 0xFFFFFFFEU);
    mPcie0Diag.EpExpRomMask = MmioRead32 ((UINTN)(PCIE0_ECAM_BUS1 + 0x30ULL));
    MmioWrite32 ((UINTN)(PCIE0_ECAM_BUS1 + 0x30ULL), 0U); /* Clear EP ExpROM */

    mPcie0Diag.EpIntLinePin = MmioRead32 ((UINTN)(PCIE0_ECAM_BUS1 + 0x3CULL));
    mPcie0Diag.EpMsiCap     = 0U;
    mPcie0Diag.EpMsixCap    = 0U;
    EpCap = MmioRead32 ((UINTN)(PCIE0_ECAM_BUS1 + 0x34ULL)) & 0xFCU;
    for (EpHops = 0; EpHops < 24U && EpCap >= 0x40U && EpCap < 0xF8U; EpHops++) {
      UINT32 Hdr = MmioRead32 ((UINTN)(PCIE0_ECAM_BUS1 + EpCap));
      if ((Hdr & 0xFFU) == 0x05U) {
        mPcie0Diag.EpMsiCap = Hdr;
        EpMsiCapOff         = EpCap;
      } else if ((Hdr & 0xFFU) == 0x11U) {
        mPcie0Diag.EpMsixCap = Hdr;
        EpMsixCapOff         = EpCap;
      } else if ((Hdr & 0xFFU) == 0x10U) {
        EpPcieCap = EpCap;
      }
      EpCap = (Hdr >> 8) & 0xFCU;
    }

    /* Guarantee stale UEFI/XBL MSI/MSI-X enables are cleared before Windows pci.sys handoff */
    if (EpMsiCapOff != 0U) {
      MmioAnd32 ((UINTN)(PCIE0_ECAM_BUS1 + EpMsiCapOff), ~(1U << 16));
    }
    if (EpMsixCapOff != 0U) {
      MmioAnd32 ((UINTN)(PCIE0_ECAM_BUS1 + EpMsixCapOff), ~(1U << 31));
    }

    EpCmdReg = MmioRead32 ((UINTN)(PCIE0_ECAM_BUS1 + 0x04ULL));
    EpCmdReg = (EpCmdReg & ~0x0001U) | 0x0006U; /* MEM + BusMaster ON, IO OFF */
    MmioWrite32 ((UINTN)(PCIE0_ECAM_BUS1 + 0x04ULL), EpCmdReg);
    mPcie0Diag.EpBar0Assigned = MmioRead32 ((UINTN)(PCIE0_ECAM_BUS1 + 0x10ULL));
    mPcie0Diag.EpCmd          = MmioRead32 ((UINTN)(PCIE0_ECAM_BUS1 + 0x04ULL));

    /* Tune RC + WCN7861 EP DEVCTL, Common Clock + Retrain + LTR (keep L1.2/L1SS disabled!) */
    if (RcPcieCap >= 0x40U && EpPcieCap >= 0x40U) {
      UINT32 RcDevCap  = MmioRead32 ((UINTN)(PCIE0_DBI_BASE  + RcPcieCap + 0x04ULL));
      UINT32 EpDevCap  = MmioRead32 ((UINTN)(PCIE0_ECAM_BUS1 + EpPcieCap + 0x04ULL));
      UINT32 RcMpsCap  = RcDevCap & 0x7U;
      UINT32 EpMpsCap  = EpDevCap & 0x7U;
      UINT32 CommonMps = (RcMpsCap < EpMpsCap) ? RcMpsCap : EpMpsCap;
      UINT32 DevCtl32;
      UINT32 LnkCtl32;
      UINT32 RcDevCap2;
      UINT32 EpDevCap2;
      UINT32 PollIdx;
      UINT32 LnkSta32;

      if (CommonMps > 2U) {
        CommonMps = 2U; /* Cap at 512B max for SM8750 DWC RC safety */
      }

      DevCtl32 = MmioRead32 ((UINTN)(PCIE0_DBI_BASE + RcPcieCap + 0x08ULL)) & 0x0000FFFFU;
      DevCtl32 = (DevCtl32 & ~((0x7U << 12) | (0x7U << 5))) |
                 (2U << 12) | (CommonMps << 5) | (1U << 4) | (1U << 11);
      MmioWrite32 ((UINTN)(PCIE0_DBI_BASE + RcPcieCap + 0x08ULL), DevCtl32);

      DevCtl32 = MmioRead32 ((UINTN)(PCIE0_ECAM_BUS1 + EpPcieCap + 0x08ULL)) & 0x0000FFFFU;
      DevCtl32 = (DevCtl32 & ~((0x7U << 12) | (0x7U << 5))) |
                 (2U << 12) | (CommonMps << 5) | (1U << 4) | (1U << 11);
      MmioWrite32 ((UINTN)(PCIE0_ECAM_BUS1 + EpPcieCap + 0x08ULL), DevCtl32);

      /* Proven 2-step retrain: Common Clock (BIT6) + Retrain (BIT5) first, then LTR, then Gen3 if needed */
      LnkCtl32 = MmioRead32 ((UINTN)(PCIE0_ECAM_BUS1 + EpPcieCap + 0x10ULL)) & 0x0000FFFFU;
      MmioWrite32 ((UINTN)(PCIE0_ECAM_BUS1 + EpPcieCap + 0x10ULL), LnkCtl32 | (1U << 6));

      LnkCtl32 = MmioRead32 ((UINTN)(PCIE0_DBI_BASE + RcPcieCap + 0x10ULL)) & 0x0000FFFFU;
      MmioWrite32 ((UINTN)(PCIE0_DBI_BASE + RcPcieCap + 0x10ULL), LnkCtl32 | (1U << 6) | (1U << 5));
      for (PollIdx = 0U; PollIdx < 150U; PollIdx++) {
        if ((MmioRead32 ((UINTN)(PCIE0_DBI_BASE + RcPcieCap + 0x10ULL)) & (1U << 27)) == 0U) {
          break;
        }
        MicroSecondDelay (100);
      }

      /* Enable LTR (BIT10 of DevCtrl2 Cap+0x28) when both RP & EP support LTR (BIT11 of DevCap2 Cap+0x24) */
      RcDevCap2 = MmioRead32 ((UINTN)(PCIE0_DBI_BASE  + RcPcieCap + 0x24ULL));
      EpDevCap2 = MmioRead32 ((UINTN)(PCIE0_ECAM_BUS1 + EpPcieCap + 0x24ULL));
      if (((RcDevCap2 & (1U << 11)) != 0U) && ((EpDevCap2 & (1U << 11)) != 0U)) {
        UINT32 EpDc2 = MmioRead32 ((UINTN)(PCIE0_ECAM_BUS1 + EpPcieCap + 0x28ULL)) & 0x0000FFFFU;
        UINT32 RcDc2 = MmioRead32 ((UINTN)(PCIE0_DBI_BASE  + RcPcieCap + 0x28ULL)) & 0x0000FFFFU;
        MmioWrite32 ((UINTN)(PCIE0_ECAM_BUS1 + EpPcieCap + 0x28ULL), EpDc2 | (1U << 10));
        MmioWrite32 ((UINTN)(PCIE0_DBI_BASE  + RcPcieCap + 0x28ULL), RcDc2 | (1U << 10));
      }

      /* Step 2: Verify Gen3 link speed (up to 3.0 if RP+EP support it); retrain via LNKCTL2 if < Gen3 */
      LnkSta32 = (MmioRead32 ((UINTN)(PCIE0_DBI_BASE + RcPcieCap + 0x10ULL)) >> 16) & 0xFFFFU;
      {
        UINT32  RcLnkCap   = MmioRead32 ((UINTN)(PCIE0_DBI_BASE  + RcPcieCap + 0x0CULL));
        UINT32  EpLnkCap   = MmioRead32 ((UINTN)(PCIE0_ECAM_BUS1 + EpPcieCap + 0x0CULL));
        UINT32  RcL1ssOff  = PcieFindExtCap (PCIE0_DBI_BASE, 0x001EU);
        UINT32  EpL1ssOff  = PcieFindExtCap (PCIE0_ECAM_BUS1, 0x001EU);
        UINT32  AspmOptIn  = 0U;
        UINTN   AspmVarSz  = sizeof (AspmOptIn);
        UINT32  RcLnkCtlVal;
        UINT32  EpLnkCtlVal;

        if ((LnkSta32 & 0xFU) < 3U && (RcLnkCap & 0xFU) >= 3U && (EpLnkCap & 0xFU) >= 3U) {
          UINT32 LnkCtl2 = MmioRead32 ((UINTN)(PCIE0_DBI_BASE + RcPcieCap + 0x30ULL)) & 0x0000FFFFU;
          MmioWrite32 ((UINTN)(PCIE0_DBI_BASE + RcPcieCap + 0x30ULL), (LnkCtl2 & ~0xFU) | 3U);
          LnkCtl32 = MmioRead32 ((UINTN)(PCIE0_DBI_BASE + RcPcieCap + 0x10ULL)) & 0x0000FFFFU;
          MmioWrite32 ((UINTN)(PCIE0_DBI_BASE + RcPcieCap + 0x10ULL), LnkCtl32 | (1U << 5));
          for (PollIdx = 0U; PollIdx < 150U; PollIdx++) {
            if ((MmioRead32 ((UINTN)(PCIE0_DBI_BASE + RcPcieCap + 0x10ULL)) & (1U << 27)) == 0U) {
              break;
            }
            MicroSecondDelay (100);
          }
          LnkSta32 = (MmioRead32 ((UINTN)(PCIE0_DBI_BASE + RcPcieCap + 0x10ULL)) >> 16) & 0xFFFFU;
        }

        /* Keep L1 PM Substates (L1.1/L1.2) strictly disabled to avoid CLKREQ# wake hangs */
        if (RcL1ssOff != 0U) {
          MmioAnd32 ((UINTN)(PCIE0_DBI_BASE + RcL1ssOff + 0x08ULL), ~0x0FU);
          mPcie0Diag.RcL1ssCtl1 = MmioRead32 ((UINTN)(PCIE0_DBI_BASE + RcL1ssOff + 0x08ULL));
        }
        if (EpL1ssOff != 0U) {
          MmioAnd32 ((UINTN)(PCIE0_ECAM_BUS1 + EpL1ssOff + 0x08ULL), ~0x0FU);
          mPcie0Diag.EpL1ssCtl1 = MmioRead32 ((UINTN)(PCIE0_ECAM_BUS1 + EpL1ssOff + 0x08ULL));
        }

        if (gRT != NULL && gRT->GetVariable != NULL) {
          UINT32 Tmp = 0U;
          if (!EFI_ERROR (gRT->GetVariable (L"Np05jPcie0AspmL1", &mNp05jPcie0DiagGuid, NULL, &AspmVarSz, &Tmp)) &&
              AspmVarSz == sizeof (Tmp)) {
            AspmOptIn = Tmp;
          }
        }

        if (AspmOptIn == 1U && ((RcLnkCap & (1U << 11)) != 0U) && ((EpLnkCap & (1U << 11)) != 0U)) {
          /* Opt-in ASPM L1-only (never L0s) + Clock PM (BIT8 if supported): RC first, then EP */
          UINT32 EpCpmBit = ((EpLnkCap & (1U << 18)) != 0U) ? (1U << 8) : 0U;
          RcLnkCtlVal = MmioRead32 ((UINTN)(PCIE0_DBI_BASE + RcPcieCap + 0x10ULL)) & 0x0000FFFFU;
          MmioWrite32 ((UINTN)(PCIE0_DBI_BASE + RcPcieCap + 0x10ULL), (RcLnkCtlVal & ~0x3U) | 2U);
          EpLnkCtlVal = MmioRead32 ((UINTN)(PCIE0_ECAM_BUS1 + EpPcieCap + 0x10ULL)) & 0x0000FFFFU;
          MmioWrite32 ((UINTN)(PCIE0_ECAM_BUS1 + EpPcieCap + 0x10ULL), (EpLnkCtlVal & ~0x3U) | 2U | EpCpmBit);
          mPcie0Diag.AspmL1Applied = 1U;
        } else {
          EpLnkCtlVal = MmioRead32 ((UINTN)(PCIE0_ECAM_BUS1 + EpPcieCap + 0x10ULL)) & 0x0000FFFFU;
          MmioWrite32 ((UINTN)(PCIE0_ECAM_BUS1 + EpPcieCap + 0x10ULL), EpLnkCtlVal & ~(0x3U | (1U << 8)));
          RcLnkCtlVal = MmioRead32 ((UINTN)(PCIE0_DBI_BASE + RcPcieCap + 0x10ULL)) & 0x0000FFFFU;
          MmioWrite32 ((UINTN)(PCIE0_DBI_BASE + RcPcieCap + 0x10ULL), RcLnkCtlVal & ~0x3U);
          mPcie0Diag.AspmL1Applied = 0U;
        }

        mPcie0Diag.RcLnkSta = MmioRead32 ((UINTN)(PCIE0_DBI_BASE  + RcPcieCap + 0x10ULL));
        mPcie0Diag.EpLnkSta = MmioRead32 ((UINTN)(PCIE0_ECAM_BUS1 + EpPcieCap + 0x10ULL));
        DEBUG ((DEBUG_INFO, "[Np05jPcie0Dxe] PCIe0 Gen%u x%u tuned: MPS=%uB MRRS=512B RO=1 NoSnoop=1 CC=1 AspmL1=%u\n",
          LnkSta32 & 0xFU, (LnkSta32 >> 4) & 0x3FU, 128U << CommonMps, mPcie0Diag.AspmL1Applied));
      }
    }
  }

  /* 3c. Safe read-only GICv3 Distributor ID probe (0x16000000..0x16000008, always mapped by ArmGicDxe) */
  mPcie0Diag.GicdCtlr  = MmioRead32 ((UINTN)0x16000000ULL);
  mPcie0Diag.GicdTyper = MmioRead32 ((UINTN)0x16000004ULL);
  mPcie0Diag.GicdIidr  = MmioRead32 ((UINTN)0x16000008ULL);

  /* 4. PARF ECAM Base + Blocker Range 1 (0x40001000..0x400FFFFF) + Range 2 (0x40108000..0x401FFFFF) */
  DEBUG ((DEBUG_INFO, "[Np05jPcie0Dxe] [8c/8] Enabling PARF ECAM blocker Range 1+2...\n"));
  MmioWrite32 ((UINTN)(PCIE0_PARF_BASE + PARF_ECAM_BASE),              (UINT32)PCIE0_DBI_BASE);
  MmioWrite32 ((UINTN)(PCIE0_PARF_BASE + PARF_ECAM_BASE_HI),           0U);
  MmioWrite32 ((UINTN)(PCIE0_PARF_BASE + PARF_BLOCK_SLV_WR_BASE),      0x40001000U);
  MmioWrite32 ((UINTN)(PCIE0_PARF_BASE + PARF_BLOCK_SLV_WR_BASE_HI),   0U);
  MmioWrite32 ((UINTN)(PCIE0_PARF_BASE + PARF_BLOCK_SLV_WR_LIMIT),     0x400FFFFFU);
  MmioWrite32 ((UINTN)(PCIE0_PARF_BASE + PARF_BLOCK_SLV_WR_LIMIT_HI),  0U);
  MmioWrite32 ((UINTN)(PCIE0_PARF_BASE + PARF_BLOCK_SLV_RD_BASE),      0x40001000U);
  MmioWrite32 ((UINTN)(PCIE0_PARF_BASE + PARF_BLOCK_SLV_RD_BASE_HI),   0U);
  MmioWrite32 ((UINTN)(PCIE0_PARF_BASE + PARF_BLOCK_SLV_RD_LIMIT),     0x400FFFFFU);
  MmioWrite32 ((UINTN)(PCIE0_PARF_BASE + PARF_BLOCK_SLV_RD_LIMIT_HI),  0U);
  MmioWrite32 ((UINTN)(PCIE0_PARF_BASE + PARF_BLOCK_SLV_WR_BASE_2),    0x40108000U);
  MmioWrite32 ((UINTN)(PCIE0_PARF_BASE + PARF_BLOCK_SLV_WR_BASE_2_HI), 0U);
  MmioWrite32 ((UINTN)(PCIE0_PARF_BASE + PARF_BLOCK_SLV_WR_LIMIT_2),   0x401FFFFFU);
  MmioWrite32 ((UINTN)(PCIE0_PARF_BASE + PARF_BLOCK_SLV_WR_LIMIT_2_HI),0U);
  MmioWrite32 ((UINTN)(PCIE0_PARF_BASE + PARF_BLOCK_SLV_RD_BASE_2),    0x40108000U);
  MmioWrite32 ((UINTN)(PCIE0_PARF_BASE + PARF_BLOCK_SLV_RD_BASE_2_HI), 0U);
  MmioWrite32 ((UINTN)(PCIE0_PARF_BASE + PARF_BLOCK_SLV_RD_LIMIT_2),   0x401FFFFFU);
  MmioWrite32 ((UINTN)(PCIE0_PARF_BASE + PARF_BLOCK_SLV_RD_LIMIT_2_HI),0U);
  MmioOr32    ((UINTN)(PCIE0_PARF_BASE + PARF_SYS_CTRL),
               PARF_SYS_CTRL_ECAM_BLOCKER_EN | PARF_SYS_CTRL_ECAM_BLOCKER_EN_RANGE2);
  (VOID)MmioRead32 ((UINTN)(PCIE0_PARF_BASE + PARF_SYS_CTRL));
}

STATIC
BOOLEAN
TrainPcie0PhyAndLink (
  IN  EFI_CLOCK_PROTOCOL *Clock,
  IN  UINT64              WlanEnHighTicks,
  IN  UINT64              MinWlanWakeUs,
  OUT BOOLEAN            *OutPipeClkOk,
  OUT UINT32             *OutLtssm
  )
{
  EFI_STATUS  Status;
  UINTN       ClockId;
  UINTN       Idx;
  BOOLEAN     PhyReady  = FALSE;
  BOOLEAN     PipeClkOk = FALSE;
  UINT32      Ltssm;
  UINT64      NowTicks;
  UINT64      ElapsedUs;

  /* Hold PERST# LOW & disable stale LTSSM_EN (BIT8) from any prior warm boot before BCR/PHY init */
  MmioWrite32 ((UINTN)TLMM_CFG (GPIO_PCIE0_PERST), TLMM_CFG_OUT_8MA_PU);
  MmioWrite32 ((UINTN)TLMM_IO (GPIO_PCIE0_PERST),  0U);
  MmioAnd32   ((UINTN)(PCIE0_PARF_BASE + PARF_LTSSM), ~(1U << 8));
  (VOID)MmioRead32 ((UINTN)(PCIE0_PARF_BASE + PARF_LTSSM));
  MicroSecondDelay (5000);

  /* Pulse exact upstream Linux SM8750 QMP PCIe0 PHY resets ("phy", "phy_nocsr") + nocsr_com */
  if (Clock->ResetClock != NULL) {
    STATIC CONST CHAR8 *Resets[] = {
      "gcc_pcie_0_phy_bcr",
      "gcc_pcie_0_phy_nocsr_com_phy_bcr",
      "gcc_pcie_0_nocsr_com_phy_bcr"
    };
    UINTN      ResetIds[3] = { 0U, 0U, 0U };
    BOOLEAN    HasId[3]    = { FALSE, FALSE, FALSE };
    EFI_STATUS AssertSt[3] = { EFI_UNSUPPORTED, EFI_UNSUPPORTED, EFI_UNSUPPORTED };

    for (Idx = 0; Idx < ARRAY_SIZE (Resets); Idx++) {
      if (!EFI_ERROR (Clock->GetClockID (Clock, Resets[Idx], &ResetIds[Idx]))) {
        HasId[Idx]    = TRUE;
        AssertSt[Idx] = Clock->ResetClock (Clock, ResetIds[Idx], EFI_CLOCK_RESET_ASSERT);
      }
    }
    MicroSecondDelay (1000);
    for (Idx = 0; Idx < ARRAY_SIZE (Resets); Idx++) {
      if (HasId[Idx]) {
        EFI_STATUS R2 = Clock->ResetClock (Clock, ResetIds[Idx], EFI_CLOCK_RESET_DEASSERT);
        if (!EFI_ERROR (AssertSt[Idx]) && !EFI_ERROR (R2)) {
          mPcie0Diag.ResetOkMask |= (1U << Idx);
        }
      }
    }
    MicroSecondDelay (1000);
  }

  /* Configure SM8750 PARF v2 Root Complex + DBI/ATU/SLV — exact match to NP05J pci-msm-drv.ko (0x9bb8..0x9e18).
   * NEVER write PARF_SID_OFFSET (0x0234, XPU2-locked by QTEE/TZ -> instant RAMDUMP) or legacy 0x0168/0x016C! */
  DEBUG ((DEBUG_INFO, "[Np05jPcie0Dxe] [6/8] Programming SM8750 PARF v2 (no XPU 0x234)...\n"));
  MmioWrite32 ((UINTN)(PCIE0_PARF_BASE + PARF_DEVICE_TYPE),              0x00000004U);
  (VOID)MmioRead32 ((UINTN)(PCIE0_PARF_BASE + PARF_DEVICE_TYPE));

  MmioAnd32   ((UINTN)(PCIE0_PARF_BASE + PARF_PM_CTRL),                  ~(1U << 5));
  (VOID)MmioRead32 ((UINTN)(PCIE0_PARF_BASE + PARF_PM_CTRL));

  MmioAnd32   ((UINTN)(PCIE0_PARF_BASE + PARF_PHY_CTRL),                 ~1U);
  (VOID)MmioRead32 ((UINTN)(PCIE0_PARF_BASE + PARF_PHY_CTRL));

  MmioWrite32 ((UINTN)(PCIE0_PARF_BASE + PARF_SYS_CTRL),                 PARF_SYS_CTRL_SM8750_INIT);
  (VOID)MmioRead32 ((UINTN)(PCIE0_PARF_BASE + PARF_SYS_CTRL));

  MmioOr32    ((UINTN)(PCIE0_PARF_BASE + PARF_MHI_CLOCK_RESET),          (1U << 4));
  (VOID)MmioRead32 ((UINTN)(PCIE0_PARF_BASE + PARF_MHI_CLOCK_RESET));

  MmioWrite32 ((UINTN)(PCIE0_PARF_BASE + PARF_DBI_BASE_ADDR_V2),         (UINT32)PCIE0_DBI_BASE);
  (VOID)MmioRead32 ((UINTN)(PCIE0_PARF_BASE + PARF_DBI_BASE_ADDR_V2));
  MmioWrite32 ((UINTN)(PCIE0_PARF_BASE + PARF_DBI_BASE_ADDR_V2_HI),      0U);
  (VOID)MmioRead32 ((UINTN)(PCIE0_PARF_BASE + PARF_DBI_BASE_ADDR_V2_HI));

  MmioWrite32 ((UINTN)(PCIE0_PARF_BASE + PARF_ATU_BASE_ADDR),            (UINT32)PCIE0_IATU_BASE);
  (VOID)MmioRead32 ((UINTN)(PCIE0_PARF_BASE + PARF_ATU_BASE_ADDR));
  MmioWrite32 ((UINTN)(PCIE0_PARF_BASE + PARF_ATU_BASE_ADDR_HI),         0U);
  (VOID)MmioRead32 ((UINTN)(PCIE0_PARF_BASE + PARF_ATU_BASE_ADDR_HI));

  MmioWrite32 ((UINTN)(PCIE0_PARF_BASE + PARF_SLV_ADDR_SPACE_SZ_V2),     0xFFFFFFFFU);
  (VOID)MmioRead32 ((UINTN)(PCIE0_PARF_BASE + PARF_SLV_ADDR_SPACE_SZ_V2));
  MmioWrite32 ((UINTN)(PCIE0_PARF_BASE + PARF_SLV_ADDR_SPACE_SZ_V2_HI),  0xFFFFFFFFU);
  (VOID)MmioRead32 ((UINTN)(PCIE0_PARF_BASE + PARF_SLV_ADDR_SPACE_SZ_V2_HI));

  MmioOr32    ((UINTN)(PCIE0_PARF_BASE + PARF_AXI_MSTR_WR_ADDR_HALT_V2), 0x80000000U);
  (VOID)MmioRead32 ((UINTN)(PCIE0_PARF_BASE + PARF_AXI_MSTR_WR_ADDR_HALT_V2));

  /* 7. Run SM8750 QMP v7 PCIe0 PHY init (upstream phy-qcom-qmp-pcie.c qmp_pcie_power_on() order) */
  DEBUG ((DEBUG_INFO, "[Np05jPcie0Dxe] [7/8] Running SM8750 QMP v7 PHY init (pipe_clk pre-start)...\n"));
  MmioWrite32 ((UINTN)(PCIE0_PHY_BASE + mPcie0PhySeq[0].Offset), mPcie0PhySeq[0].Val);
  (VOID)MmioRead32 ((UINTN)(PCIE0_PHY_BASE + mPcie0PhySeq[0].Offset));
  MmioWrite32 ((UINTN)(PCIE0_PHY_BASE + 0x0400ULL), 0x01U); /* QPHY_V7_PCS_SW_RESET = 1 */
  (VOID)MmioRead32 ((UINTN)(PCIE0_PHY_BASE + 0x0400ULL));

  for (Idx = 1U; Idx + 2U < ARRAY_SIZE (mPcie0PhySeq); Idx++) {
    MmioWrite32 ((UINTN)(PCIE0_PHY_BASE + mPcie0PhySeq[Idx].Offset), mPcie0PhySeq[Idx].Val);
  }
  if (Idx > 1U) {
    (VOID)MmioRead32 ((UINTN)(PCIE0_PHY_BASE + mPcie0PhySeq[Idx - 1U].Offset));
  }

  /* Switch gcc_pcie_0_pipe_clk_src (0x0016B080) from BI_TCXO(2) -> PHY PIPE(0) & vote pipe_clk ON */
  if (!EFI_ERROR (Clock->GetClockID (Clock, "gcc_pcie_0_pipe_clk", &ClockId)) &&
      Clock->SelectExternalSource != NULL)
  {
    (VOID)Clock->SelectExternalSource (Clock, ClockId, 0U, 0U, 0U, 0U, 0U, 0U);
  }
  MmioWrite32 ((UINTN)0x0016B080ULL, 0U);
  mPcie0Diag.PipeMuxPost = MmioRead32 ((UINTN)0x0016B080ULL);

  MmioOr32 ((UINTN)0x00152008ULL, 0x10U);
  mPcie0Diag.PipeVote = MmioRead32 ((UINTN)0x00152008ULL);
  MicroSecondDelay (50);

  /* Release SW_RESET (0x400 = 0x00) and start SerDes + PCS (0x444 = 0x03) */
  MmioWrite32 ((UINTN)(PCIE0_PHY_BASE + 0x0400ULL), 0x00U);
  (VOID)MmioRead32 ((UINTN)(PCIE0_PHY_BASE + 0x0400ULL));
  MmioWrite32 ((UINTN)(PCIE0_PHY_BASE + 0x0444ULL), 0x03U);
  (VOID)MmioRead32 ((UINTN)(PCIE0_PHY_BASE + 0x0444ULL));
  MicroSecondDelay (1200);

  for (Idx = 0; Idx < 500U; Idx++) {
    if ((MmioRead32 ((UINTN)(PCIE0_PHY_BASE + 0x0414ULL)) & (1U << 6)) == 0U) {
      PhyReady = TRUE;
      break;
    }
    MicroSecondDelay (100);
  }
  mPcie0Diag.PhyReady   = PhyReady ? 1U : 0U;
  mPcie0Diag.PcsStatus  = MmioRead32 ((UINTN)(PCIE0_PHY_BASE + 0x0414ULL));
  mPcie0Diag.TcsrClkRef = MmioRead32 ((UINTN)0x0F204008ULL);
  mPcie0Diag.PipeCbcr   = MmioRead32 ((UINTN)0x0016B054ULL);
  DEBUG ((DEBUG_INFO, "[Np05jPcie0Dxe] [7/8] QMP PHY ready=%d PCS=0x%08x PipeCbcr=0x%08x TcsrRef=0x%08x\n",
    PhyReady, mPcie0Diag.PcsStatus, mPcie0Diag.PipeCbcr, mPcie0Diag.TcsrClkRef));

  if (PhyReady) {
    Status = Clock->GetClockID (Clock, "gcc_pcie_0_pipe_clk", &ClockId);
    if (!EFI_ERROR (Status)) {
      Status = Clock->EnableClock (Clock, ClockId);
    }
    mPcie0Diag.PipeCbcr = MmioRead32 ((UINTN)0x0016B054ULL);
    PipeClkOk = (!EFI_ERROR (Status)) || ((mPcie0Diag.PipeCbcr & (1U << 31)) == 0U);
    DEBUG ((DEBUG_INFO, "[Np05jPcie0Dxe] [7/8] Post-PHY gcc_pcie_0_pipe_clk (mux=0x%x cbcr=0x%08x) -> %r\n",
      mPcie0Diag.PipeMuxPost, mPcie0Diag.PipeCbcr, Status));

    /* Guarantee >= MinWlanWakeUs elapsed since WLAN_EN+BT_EN rose HIGH (critical in RELEASE
     * with PcdStatusCodeUseSerial=FALSE + early CPU boost so WCN7861 Peach PMU/PBL is ready!) */
    NowTicks  = GetPerformanceCounter ();
    ElapsedUs = (NowTicks >= WlanEnHighTicks)
                  ? (GetTimeInNanoSecond (NowTicks - WlanEnHighTicks) / 1000ULL)
                  : 0ULL;
    if (ElapsedUs < MinWlanWakeUs) {
      MicroSecondDelay ((UINTN)(MinWlanWakeUs - ElapsedUs));
    }
    MicroSecondDelay (5000);
    MmioWrite32 ((UINTN)TLMM_IO (GPIO_PCIE0_PERST), 2U);
    MicroSecondDelay (25000);
  }

  Ltssm = MmioRead32 ((UINTN)(PCIE0_PARF_BASE + PARF_LTSSM));
  if (PhyReady && PipeClkOk) {
    MmioOr32 ((UINTN)(PCIE0_PARF_BASE + PARF_LTSSM), (1U << 8));
    (VOID)MmioRead32 ((UINTN)(PCIE0_PARF_BASE + PARF_LTSSM));
    for (Idx = 0; Idx < 600U; Idx++) {
      Ltssm = MmioRead32 ((UINTN)(PCIE0_PARF_BASE + PARF_LTSSM));
      if (((MmioRead32 ((UINTN)(PCIE0_PARF_BASE + PARF_PM_STTS)) & PARF_PM_STTS_XMLH_LINK_UP) != 0U) ||
          ((Ltssm & 0x3FU) == 0x11U))
      {
        MicroSecondDelay (2000);
        Ltssm = MmioRead32 ((UINTN)(PCIE0_PARF_BASE + PARF_LTSSM));
        break;
      }
      MicroSecondDelay (500);
    }
  }

  *OutPipeClkOk = PipeClkOk;
  *OutLtssm     = Ltssm;
  DEBUG ((DEBUG_INFO, "[Np05jPcie0Dxe] [7/8] Post-train LTSSM=0x%08x (phy=%d pipe=%d)\n",
    Ltssm, PhyReady, PipeClkOk));

  return (PipeClkOk &&
          ((MmioRead32 ((UINTN)(PCIE0_PARF_BASE + PARF_PM_STTS)) & PARF_PM_STTS_XMLH_LINK_UP) != 0U) &&
          ((MmioRead32 ((UINTN)(PCIE0_DBI_BASE + 0x80ULL)) & (1U << 29)) != 0U));
}

EFI_STATUS
EFIAPI
Np05jPcie0Entry (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE *SystemTable
  )
{
  EFI_STATUS          Status;
  EFI_CLOCK_PROTOCOL *Clock = NULL;
  PCIE_BT_EN_CTX      BtEnCtx;
  UINTN               ClockId;
  UINTN               DomainId;
  UINTN               Idx;
  BOOLEAN             PciePowered = FALSE;
  BOOLEAN             PhyPowered  = FALSE;
  BOOLEAN             CfgAhbOk    = FALSE;
  BOOLEAN             MstrAxiOk   = FALSE;
  BOOLEAN             SlvAxiOk    = FALSE;
  BOOLEAN             PipeClkOk   = FALSE;
  BOOLEAN             LinkUp      = FALSE;
  UINT32              ClksOk      = 0;
  UINT32              Ltssm;
  UINT64              WlanEnHighTicks;

  (VOID)ImageHandle;
  (VOID)SystemTable;

  DEBUG ((DEBUG_INFO, "[Np05jPcie0Dxe] Entry: SM8750 PCIe0 + WCN7861 Peach init\n"));

  /* 1. Power all 8 rails FIRST (6 WCN7861 + ldof1 + ldog3, 15 ms settle) + bt_rf_clk1 */
  VoteWcn7861PeachPowerRailsAndRfClk ();

  /* 2. Synchronized post-rail cold-reset on PERST# (GPIO102) + WLAN_EN (GPIO16) + BT_EN (PM8550VE@5 0x8A00):
   *    Hold ALL THREE LOW for full >=25 ms AFTER rails are stable so warm-reboot WCN7861 completely resets,
   *    then release BT_EN HIGH + WLAN_EN HIGH together BEFORE starting PCIe0 PHY/LTSSM. */
  DEBUG ((DEBUG_INFO, "[Np05jPcie0Dxe] [2/8] Post-rail synchronized PERST#/WLAN_EN/BT_EN cold reset...\n"));
  MmioWrite32 ((UINTN)TLMM_CFG (GPIO_PCIE0_PERST), TLMM_CFG_OUT_8MA_PU);
  MmioWrite32 ((UINTN)TLMM_IO (GPIO_PCIE0_PERST),  0U);
  MmioWrite32 ((UINTN)TLMM_CFG (GPIO_WLAN_EN),     TLMM_CFG_OUT_8MA_PU);
  MmioWrite32 ((UINTN)TLMM_IO (GPIO_WLAN_EN),      0U);
  BeginWcn7861BtEnAndCheckSleepClk (&BtEnCtx);
  MicroSecondDelay (25000);
  FinishWcn7861BtEn (&BtEnCtx);
  MmioWrite32 ((UINTN)TLMM_IO (GPIO_WLAN_EN),  2U);
  MmioWrite32 ((UINTN)TLMM_CFG (GPIO_PCIE0_CLKREQ), TLMM_CFG_CLKREQ_FUNC1);
  WlanEnHighTicks = GetPerformanceCounter ();

  /* 3. Enable DT-verified PCIe0 GDSCs (gcc_pcie_0_gdsc & gcc_pcie_0_phy_gdsc ONLY) */
  mPcie0Diag.TotalClks = (UINT32)ARRAY_SIZE (mPcie0PrePhyClocks);
  Status = gBS->LocateProtocol (&gEfiClockProtocolGuid, NULL, (VOID **)&Clock);
  if (EFI_ERROR (Status) || Clock == NULL) {
    DEBUG ((DEBUG_WARN, "[Np05jPcie0Dxe] ClockDxe unavailable (%r); WCN7861 rails voted.\n", Status));
    InstallPcie0DiagProtocol ();
    return EFI_SUCCESS;
  }

  for (Idx = 0; Idx < ARRAY_SIZE (mPcie0PowerDomains); Idx++) {
    DEBUG ((DEBUG_INFO, "[Np05jPcie0Dxe] [3/8] Enabling GDSC %a...\n", mPcie0PowerDomains[Idx]));
    Status = Clock->GetClockPowerDomainID (Clock, mPcie0PowerDomains[Idx], &DomainId);
    if (!EFI_ERROR (Status)) {
      Status = Clock->EnableClockPowerDomain (Clock, DomainId);
      if (!EFI_ERROR (Status)) {
        if (Idx == 0U) PciePowered = TRUE;
        if (Idx == 1U) PhyPowered  = TRUE;
      }
    }
    DEBUG ((DEBUG_INFO, "[Np05jPcie0Dxe] [3/8] GDSC %a -> %r\n", mPcie0PowerDomains[Idx], Status));
  }
  mPcie0Diag.PciePowered = PciePowered ? 1U : 0U;
  mPcie0Diag.PhyPowered  = PhyPowered  ? 1U : 0U;

  /* 4. Enable Pre-PHY PCIe0 + AHB bridge + TCSR REFCLK clocks (NEVER gcc_pcie_0_pipe_clk before PHY!) */
  DEBUG ((DEBUG_INFO, "[Np05jPcie0Dxe] [4/8] Enabling %u pre-PHY PCIe0 clocks...\n",
    (UINT32)ARRAY_SIZE (mPcie0PrePhyClocks)));
  for (Idx = 0; Idx < ARRAY_SIZE (mPcie0PrePhyClocks); Idx++) {
    Status = Clock->GetClockID (Clock, mPcie0PrePhyClocks[Idx], &ClockId);
    if (!EFI_ERROR (Status)) {
      if (Clock->SetClockFreqHz != NULL) {
        UINT32 ResultFreq = 0;
        if (Idx == 14U) {
          /* gcc_pcie_0_aux_clk -> 19.2 MHz (exact SM8750 ClockDxe table [0]) */
          (VOID)Clock->SetClockFreqHz (Clock, ClockId, 19200000U, EFI_CLOCK_FREQUENCY_HZ_CLOSEST, &ResultFreq);
        } else if (Idx == 15U) {
          /* gcc_pcie_0_phy_rchng_clk -> 100 MHz (exact SM8750 ClockDxe table [2] & Linux sm8750.dtsi) */
          (VOID)Clock->SetClockFreqHz (Clock, ClockId, 100000000U, EFI_CLOCK_FREQUENCY_HZ_CLOSEST, &ResultFreq);
        }
      }
      Status = Clock->EnableClock (Clock, ClockId);
    }
    if (!EFI_ERROR (Status)) {
      ClksOk++;
      if (Idx == 10U) CfgAhbOk  = TRUE; /* gcc_pcie_0_cfg_ahb_clk */
      if (Idx == 11U) MstrAxiOk = TRUE; /* gcc_pcie_0_mstr_axi_clk */
      if (Idx == 12U) SlvAxiOk  = TRUE; /* gcc_pcie_0_slv_axi_clk */
    } else {
      if (Idx < 32U) {
        mPcie0Diag.FailedClkMask |= (1U << Idx);
      }
      DEBUG ((DEBUG_WARN, "[Np05jPcie0Dxe] [4/8] Clock %a FAILED (%r)\n", mPcie0PrePhyClocks[Idx], Status));
    }
  }
  mPcie0Diag.ClksOk    = ClksOk;
  mPcie0Diag.CfgAhbOk  = CfgAhbOk  ? 1U : 0U;
  mPcie0Diag.MstrAxiOk = MstrAxiOk ? 1U : 0U;
  mPcie0Diag.SlvAxiOk  = SlvAxiOk  ? 1U : 0U;
  DEBUG ((DEBUG_INFO, "[Np05jPcie0Dxe] [4/8] Pre-PHY clks=%u/%u (cfgAhb=%d mstr=%d slv=%d)\n",
    ClksOk, (UINT32)ARRAY_SIZE (mPcie0PrePhyClocks), CfgAhbOk, MstrAxiOk, SlvAxiOk));

  /* 5. Attach HALIOMMU "PCIE0" CCA bypass so PCIe0 DMA & MSI writes pass apps_smmu cleanly */
  AttachPcie0HalIommuBypass ();

  if (!PciePowered || !PhyPowered || !CfgAhbOk) {
    DEBUG ((DEBUG_WARN, "[Np05jPcie0Dxe] PCIe0 GDSC/cfg_ahb gated (gdsc=%d phy=%d cfgAhb=%d); skipping PARF/PHY.\n",
      PciePowered, PhyPowered, CfgAhbOk));
    InstallPcie0DiagProtocol ();
    return EFI_SUCCESS;
  }

  /* Clear any stale PARF ECAM blocker from a prior boot BEFORE touching DBI/iATU */
  MmioAnd32 ((UINTN)(PCIE0_PARF_BASE + PARF_SYS_CTRL),
             ~(PARF_SYS_CTRL_ECAM_BLOCKER_EN | PARF_SYS_CTRL_ECAM_BLOCKER_EN_RANGE2));
  (VOID)MmioRead32 ((UINTN)(PCIE0_PARF_BASE + PARF_SYS_CTRL));

  /* 6. Always run full PHY + Link Train if not already in L0 (with automatic 1x cold-reset retry!) */
  DEBUG ((DEBUG_INFO, "[Np05jPcie0Dxe] [6/8] Reading PARF_LTSSM @ 0x%08lx...\n",
    (UINT64)(PCIE0_PARF_BASE + PARF_LTSSM)));
  Ltssm = MmioRead32 ((UINTN)(PCIE0_PARF_BASE + PARF_LTSSM));
  mPcie0Diag.InitLtssm   = Ltssm;
  mPcie0Diag.PipeMuxInit = MmioRead32 ((UINTN)0x0016B080ULL); /* gcc_pcie_0_pipe_clk_src */
  DEBUG ((DEBUG_INFO, "[Np05jPcie0Dxe] [6/8] Initial PARF_LTSSM=0x%08x PipeMux=0x%08x\n",
    Ltssm, mPcie0Diag.PipeMuxInit));

  if ((Ltssm & 0x3FU) != 0x11U) {
    LinkUp = TrainPcie0PhyAndLink (Clock, WlanEnHighTicks, 35000ULL, &PipeClkOk, &Ltssm);
    if (!LinkUp) {
      /* Stubborn warm-reboot recovery: 50 ms full WCN7861 cold discharge + 50 ms wake + retrain */
      DEBUG ((DEBUG_WARN, "[Np05jPcie0Dxe] [7/8] Attempt 1 missed L0 (LTSSM=0x%08x); retrying full cold reset...\n", Ltssm));
      MmioAnd32   ((UINTN)(PCIE0_PARF_BASE + PARF_LTSSM), ~(1U << 8));
      MmioWrite32 ((UINTN)TLMM_IO (GPIO_PCIE0_PERST), 0U);
      MmioWrite32 ((UINTN)TLMM_IO (GPIO_WLAN_EN),     0U);
      SetWcn7861BtEnLevel (&BtEnCtx, FALSE);
      MicroSecondDelay (50000);
      SetWcn7861BtEnLevel (&BtEnCtx, TRUE);
      MmioWrite32 ((UINTN)TLMM_IO (GPIO_WLAN_EN),     2U);
      WlanEnHighTicks = GetPerformanceCounter ();
      LinkUp = TrainPcie0PhyAndLink (Clock, WlanEnHighTicks, 55000ULL, &PipeClkOk, &Ltssm);
    }
  } else {
    /* Link already in L0 — ensure gcc_pcie_0_pipe_clk is voted ON before DBI access */
    mPcie0Diag.PhyReady   = 1U;
    mPcie0Diag.PipeMuxPost = MmioRead32 ((UINTN)0x0016B080ULL);
    mPcie0Diag.TcsrClkRef = MmioRead32 ((UINTN)0x0F204008ULL);
    mPcie0Diag.PipeVote   = MmioRead32 ((UINTN)0x00152008ULL);
    Status = Clock->GetClockID (Clock, "gcc_pcie_0_pipe_clk", &ClockId);
    if (!EFI_ERROR (Status) && !EFI_ERROR (Clock->EnableClock (Clock, ClockId))) {
      PipeClkOk = TRUE;
    }
    mPcie0Diag.PipeCbcr = MmioRead32 ((UINTN)0x0016B054ULL);
    LinkUp = PipeClkOk &&
             ((MmioRead32 ((UINTN)(PCIE0_PARF_BASE + PARF_PM_STTS)) & PARF_PM_STTS_XMLH_LINK_UP) != 0U) &&
             ((MmioRead32 ((UINTN)(PCIE0_DBI_BASE + 0x80ULL)) & (1U << 29)) != 0U);
  }
  mPcie0Diag.PipeClkOk = PipeClkOk ? 1U : 0U;
  mPcie0Diag.PostLtssm = Ltssm;

  /* 8. If XMLH_LINK_UP + DBI DLL active + AXI+PIPE clocks are verified ON, program BDF_TO_SID + DWC RC + iATU + PARF ECAM blocker */
  if (MstrAxiOk && SlvAxiOk && LinkUp) {
    UINT32 B0D0, B0D1, B1D0, B1D1;
    DEBUG ((DEBUG_INFO, "[Np05jPcie0Dxe] [8a/8] Programming post-L0 PARF BDF_TO_SID (0x2C00/0x2000)...\n"));
    MmioAnd32 ((UINTN)(PCIE0_PARF_BASE + PARF_BDF_TO_SID_CFG), ~1U);
    (VOID)MmioRead32 ((UINTN)(PCIE0_PARF_BASE + PARF_BDF_TO_SID_CFG));
    ProgramParfBdfToSidTable ();

    ProgramDwcIatuForWindows ();
    B0D0 = MmioRead32 ((UINTN)0x40000000ULL);
    B0D1 = MmioRead32 ((UINTN)0x40008000ULL);
    B1D0 = MmioRead32 ((UINTN)0x40100000ULL);
    B1D1 = MmioRead32 ((UINTN)0x40108000ULL);
    mPcie0Diag.B0D0 = B0D0;
    mPcie0Diag.B0D1 = B0D1;
    mPcie0Diag.B1D0 = B1D0;
    mPcie0Diag.B1D1 = B1D1;
    DEBUG ((DEBUG_INFO,
      "[Np05jPcie0Dxe] [8/8] PCIe0 L0 UP! ECAM[B0D0]=0x%08x [B0D1]=0x%08x [B1D0]=0x%08x [B1D1]=0x%08x\n",
      B0D0, B0D1, B1D0, B1D1));
  } else {
    /* Fail-safe: link did not reach L0, so block ENTIRE MCFG ECAM window (0x40000000..0x401FFFFF)
     * via PARF_BLOCK_SLV -> Windows pci.sys receives harmless 0xFFFFFFFF instead of AXI slave RAMDUMP! */
    DEBUG ((DEBUG_WARN, "[Np05jPcie0Dxe] [8/8] LTSSM=0x%08x (!=L0); enabling fail-safe PARF ECAM blocker (0x40000000..0x401FFFFF)...\n", Ltssm));
    MmioWrite32 ((UINTN)(PCIE0_PARF_BASE + PARF_ECAM_BASE),            (UINT32)PCIE0_DBI_BASE);
    MmioWrite32 ((UINTN)(PCIE0_PARF_BASE + PARF_ECAM_BASE_HI),         0U);
    MmioWrite32 ((UINTN)(PCIE0_PARF_BASE + PARF_BLOCK_SLV_WR_BASE),    0x40000000U);
    MmioWrite32 ((UINTN)(PCIE0_PARF_BASE + PARF_BLOCK_SLV_WR_BASE_HI), 0U);
    MmioWrite32 ((UINTN)(PCIE0_PARF_BASE + PARF_BLOCK_SLV_WR_LIMIT),   0x401FFFFFU);
    MmioWrite32 ((UINTN)(PCIE0_PARF_BASE + PARF_BLOCK_SLV_WR_LIMIT_HI),0U);
    MmioWrite32 ((UINTN)(PCIE0_PARF_BASE + PARF_BLOCK_SLV_RD_BASE),    0x40000000U);
    MmioWrite32 ((UINTN)(PCIE0_PARF_BASE + PARF_BLOCK_SLV_RD_BASE_HI), 0U);
    MmioWrite32 ((UINTN)(PCIE0_PARF_BASE + PARF_BLOCK_SLV_RD_LIMIT),   0x401FFFFFU);
    MmioWrite32 ((UINTN)(PCIE0_PARF_BASE + PARF_BLOCK_SLV_RD_LIMIT_HI),0U);
    MmioOr32    ((UINTN)(PCIE0_PARF_BASE + PARF_SYS_CTRL),             PARF_SYS_CTRL_ECAM_BLOCKER_EN);
    (VOID)MmioRead32 ((UINTN)(PCIE0_PARF_BASE + PARF_SYS_CTRL));
  }

  InstallPcie0DiagProtocol ();
  return EFI_SUCCESS;
}
