/** @file
  Np05jAcpiPlatformDxe.c — Source-built EFI_QCOM_ACPIPLATFORM_PROTOCOL (Rev 4 / 0x10004).

  Provides the full 7-method Qualcomm AcpiPlatform protocol for UFSDxe ("PUS4")
  and other Qcom DXEs, plus EL1-safe DSDT updates (ChipInfo, SMEM137 SOSI,
  PlatformInfo PLST, DDRInfo DDRC, DPBM) on EndOfDxe / ReadyToBoot fallback.

  NEVER accesses TZ-restricted QFPROM/TCSR MMIO and NEVER touches SIDS.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>
#include <Guid/EventGroup.h>
#include <IndustryStandard/Acpi.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/IoLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include <Protocol/AcpiSystemDescriptionTable.h>
#include <Protocol/AcpiTable.h>
#include <Protocol/DDRDetails.h>
#include <Protocol/EFICardInfo.h>
#include <Protocol/EFIChipInfo.h>
#include <Protocol/EFIClock.h>
#include <Protocol/EFIDDRGetConfig.h>
#include <Protocol/EFIPlatformInfo.h>
#include <Protocol/EFISmem.h>
#include <Protocol/Np05jQcomAcpiPlatform.h>
#include <Protocol/Np05jUsbCTypeC.h>
#include <Protocol/Np05jGpuDiag.h>

#include "Np05jAcpiPlatformCore.h"

#define NP05J_SMEM_HW_SW_BUILD_ID  137
#define NP05J_QUP1_COMMON_HW_VER   0x00AC0004ULL /* TOP_QUP_1 QUPV3_HW_VERSION (EL1-safe, no IMEM/VMID 0x2d) */
#define NP05J_QUP2_COMMON_HW_VER   0x008C0004ULL /* TOP_QUP_2 QUPV3_HW_VERSION (EL1-safe, no IMEM/VMID 0x2d) */
#define NP05J_QUP1_SE5_FW_REV      0x00A94068ULL /* TOP_QUP_1 SE5 GENI_FW_REVISION_RO */

extern EFI_GUID gNp05jNvStoreGuid;

typedef struct {
  BOOLEAN                 Used;
  BOOLEAN                 Invoked;
  UINT32                  TableSignature;
  GETMODE                 GetMode;
  ACPIGetTableCallbackEx  GetCbEx;
  ACPISetTableCallbackEx  SetCbEx;
  ACPITableGetCallbackPtr GetCb;
  ACPITableSetCallbackPtr SetCb;
  VOID                   *Context;
  BOOLEAN                 IsEx;
} NP05J_TABLE_CB_SLOT;

typedef struct {
  BOOLEAN                   Used;
  BOOLEAN                   Invoked;
  CHAR8                     VarName[AML_NAMESTRING_LENGTH];
  GETMODE                   GetMode;
  AMLGetVariableCallbackEx  GetCbEx;
  AMLSetVariableCallbackEx  SetCbEx;
  AMLVariableGetCallbackPtr GetCb;
  AMLVariableSetCallbackPtr SetCb;
  VOID                     *Context;
  BOOLEAN                   IsEx;
} NP05J_AML_CB_SLOT;

typedef struct {
  BOOLEAN Used;
  BOOLEAN Invoked;
  CHAR8   DeviceName[ACPI_MAX_DEVICE_NAME_SIZE];
  UINT8   StaStatus;
} NP05J_STA_PATCH_SLOT;

STATIC NP05J_TABLE_CB_SLOT  *mTableCbs   = NULL;
STATIC NP05J_AML_CB_SLOT    *mAmlCbs     = NULL;
STATIC NP05J_STA_PATCH_SLOT *mStaPatches = NULL;

STATIC EFI_HANDLE           mProtoHandle      = NULL;
STATIC EFI_EVENT            mEndOfDxeEvent    = NULL;
STATIC EFI_EVENT            mReadyToBootEvent = NULL;
STATIC BOOLEAN              mBuiltinsApplied  = FALSE;

typedef struct {
  NP05J_AML_CB_SLOT *Slot;
} NP05J_AML_CB_BRIDGE_CTX;

STATIC
int
BridgeAmlGetCb (
  const void *Buffer,
  size_t      BufferSize,
  int         IsPrefix,
  void       *Context
  )
{
  NP05J_AML_CB_BRIDGE_CTX *Bridge = (NP05J_AML_CB_BRIDGE_CTX *)Context;
  NP05J_AML_CB_SLOT       *Slot   = Bridge->Slot;
  BOOLEAN                  Pref   = (IsPrefix != 0) ? TRUE : FALSE;
  EFI_STATUS               Status;

  if (Slot->IsEx && Slot->GetCbEx != NULL) {
    Status = Slot->GetCbEx ((VOID *)(UINTN)Buffer, (UINTN)BufferSize, Pref, Slot->Context);
    return EFI_ERROR (Status) ? -1 : 0;
  }
  if (!Slot->IsEx && Slot->GetCb != NULL) {
    Status = Slot->GetCb ((VOID *)(UINTN)Buffer, (UINTN)BufferSize, Pref);
    return EFI_ERROR (Status) ? -1 : 0;
  }
  return 0;
}

STATIC
int
BridgeAmlSetCb (
  void   **Buffer,
  size_t   BufferSize,
  void    *Context
  )
{
  NP05J_AML_CB_BRIDGE_CTX *Bridge = (NP05J_AML_CB_BRIDGE_CTX *)Context;
  NP05J_AML_CB_SLOT       *Slot   = Bridge->Slot;
  EFI_STATUS               Status;

  if (Slot->IsEx && Slot->SetCbEx != NULL) {
    Status = Slot->SetCbEx (Buffer, (UINTN)BufferSize, Slot->Context);
    return EFI_ERROR (Status) ? -1 : 0;
  }
  if (!Slot->IsEx && Slot->SetCb != NULL) {
    Status = Slot->SetCb (Buffer, (UINTN)BufferSize);
    return EFI_ERROR (Status) ? -1 : 0;
  }
  return 0;
}

STATIC
BOOLEAN
HasRegisteredAmlVar (
  IN CONST CHAR8 Name4[AML_NAMESTRING_LENGTH]
  )
{
  UINTN i;

  if (mAmlCbs == NULL) {
    return FALSE;
  }
  for (i = 0U; i < NP05J_ACPI_MAX_AML_CBS; i++) {
    if (mAmlCbs[i].Used && CompareMem (mAmlCbs[i].VarName, Name4, AML_NAMESTRING_LENGTH) == 0) {
      return TRUE;
    }
  }
  return FALSE;
}

STATIC
VOID
ApplyBuiltinEl1SafeGlobals (
  IN OUT UINT8 *Dsdt,
  IN     UINTN  DsdtLen
  )
{
  EFI_STATUS                  Status;
  EFI_CHIPINFO_PROTOCOL      *ChipInfo     = NULL;
  EFI_PLATFORMINFO_PROTOCOL  *PlatformInfo = NULL;
  EFI_SMEM_PROTOCOL          *Smem         = NULL;
  EFI_DDRGETINFO_PROTOCOL    *DdrInfo      = NULL;
  EFI_MEM_CARDINFO_PROTOCOL  *MemCardInfo  = NULL;
  UINT32                      DdrChannels  = 4U;

  Status = gBS->LocateProtocol (&gEfiChipInfoProtocolGuid, NULL, (VOID **)&ChipInfo);
  if (!EFI_ERROR (Status) && ChipInfo != NULL) {
    EFIChipInfoIdType          ChipId      = EFICHIPINFO_ID_UNKNOWN;
    EFIChipInfoVersionType     ChipVer     = 0U;
    EFIChipInfoFamilyType      ChipFam     = EFICHIPINFO_FAMILY_UNKNOWN;
    EFIChipInfoModemType       Modem       = 0U;
    EFIChipInfoSerialNumType   Serial      = 0U;
    EFIChipInfoQFPROMChipIdType QfpromId   = 0U;
    UINT64                     Sosn        = 0ULL;

    if (ChipInfo->GetChipId != NULL && !EFI_ERROR (ChipInfo->GetChipId (ChipInfo, &ChipId))) {
      (VOID)Np05jAcpiSetIntegerVarNoChecksum (Dsdt, DsdtLen, "SOID", (UINT64)(UINT32)ChipId);
    }
    if (ChipInfo->GetChipVersion != NULL && !EFI_ERROR (ChipInfo->GetChipVersion (ChipInfo, &ChipVer))) {
      (VOID)Np05jAcpiSetIntegerVarNoChecksum (Dsdt, DsdtLen, "SIDV", (UINT64)(UINT32)ChipVer);
      (VOID)Np05jAcpiSetIntegerVarNoChecksum (Dsdt, DsdtLen, "SVMJ", (UINT64)((UINT32)ChipVer >> 16));
      (VOID)Np05jAcpiSetIntegerVarNoChecksum (Dsdt, DsdtLen, "SVMI", (UINT64)((UINT32)ChipVer & 0xFFFFU));
    }
    if (ChipInfo->GetChipFamily != NULL && !EFI_ERROR (ChipInfo->GetChipFamily (ChipInfo, &ChipFam))) {
      (VOID)Np05jAcpiSetIntegerVarNoChecksum (Dsdt, DsdtLen, "SDFE", (UINT64)(UINT32)ChipFam);
    }
    if (ChipInfo->GetModemSupport != NULL && !EFI_ERROR (ChipInfo->GetModemSupport (ChipInfo, &Modem))) {
      (VOID)Np05jAcpiSetIntegerVarNoChecksum (Dsdt, DsdtLen, "SIDM", (UINT64)(UINT32)Modem);
    }
    if (ChipInfo->GetSerialNumber != NULL && !EFI_ERROR (ChipInfo->GetSerialNumber (ChipInfo, &Serial))) {
      Sosn = (UINT64)(UINT32)Serial;
      if (ChipInfo->GetQFPROMChipId != NULL && !EFI_ERROR (ChipInfo->GetQFPROMChipId (ChipInfo, &QfpromId))) {
        Sosn |= ((UINT64)(UINT32)QfpromId) << 32;
      }
      (VOID)Np05jAcpiSetIntegerVarNoChecksum (Dsdt, DsdtLen, "SOSN", Sosn);
    }
  }

  Status = gBS->LocateProtocol (&gEfiPlatformInfoProtocolGuid, NULL, (VOID **)&PlatformInfo);
  if (!EFI_ERROR (Status) && PlatformInfo != NULL && PlatformInfo->GetPlatformInfo != NULL) {
    EFI_PLATFORMINFO_PLATFORM_INFO_TYPE Info;
    ZeroMem (&Info, sizeof (Info));
    if (!EFI_ERROR (PlatformInfo->GetPlatformInfo (PlatformInfo, &Info))) {
      (VOID)Np05jAcpiSetIntegerVarNoChecksum (Dsdt, DsdtLen, "PLST", (UINT64)(UINT32)Info.subtype);
    }
  }

  Status = gBS->LocateProtocol (&gEfiSMEMProtocolGuid, NULL, (VOID **)&Smem);
  if (!EFI_ERROR (Status) && Smem != NULL && Smem->GetFunc != NULL) {
    UINT32 SmemSize = 0U;
    VOID  *SmemPtr  = NULL;
    if (!EFI_ERROR (Smem->GetFunc (NP05J_SMEM_HW_SW_BUILD_ID, &SmemSize, &SmemPtr)) && SmemPtr != NULL) {
      (VOID)Np05jAcpiSetIntegerVarNoChecksum (Dsdt, DsdtLen, "SOSI", (UINT64)(UINTN)SmemPtr);
    }
  }

  Status = gBS->LocateProtocol (&gEfiDDRGetInfoProtocolGuid, NULL, (VOID **)&DdrInfo);
  if (!EFI_ERROR (Status) && DdrInfo != NULL && DdrInfo->GetDDRDetails != NULL) {
    struct ddr_details_entry_info DdrDetails;
    ZeroMem (&DdrDetails, sizeof (DdrDetails));
    if (!EFI_ERROR (DdrInfo->GetDDRDetails (DdrInfo, &DdrDetails)) && DdrDetails.num_channels != 0U) {
      DdrChannels = (UINT32)DdrDetails.num_channels;
    }
  }
  (VOID)Np05jAcpiSetIntegerVarNoChecksum (Dsdt, DsdtLen, "DDRC", (UINT64)DdrChannels);
  (VOID)Np05jAcpiSetIntegerVarNoChecksum (Dsdt, DsdtLen, "DPBM", 0ULL);

  if (!HasRegisteredAmlVar ("PUS4")) {
    Status = gBS->LocateProtocol (&gEfiMemCardInfoProtocolGuid, NULL, (VOID **)&MemCardInfo);
    (VOID)Np05jAcpiSetIntegerVarNoChecksum (Dsdt, DsdtLen, "PUS4", (!EFI_ERROR (Status) && MemCardInfo != NULL) ? 1ULL : 0ULL);
  }
}

// The SDT pointer is owned by ACPI and becomes invalid at uninstall.
STATIC
EFI_STATUS
ReplaceAcpiTable (
  EFI_ACPI_TABLE_PROTOCOL *Tables,
  UINTN                    Handle,
  EFI_ACPI_SDT_HEADER     *Original,
  VOID                    *Candidate,
  UINTN                    Size
  )
{
  EFI_ACPI_DESCRIPTION_HEADER *Header = Candidate;
  EFI_STATUS Status;
  EFI_STATUS Restore;
  UINTN Key = 0;
  UINTN OldSize = Original->Length;
  VOID *Backup;

  if (Size < sizeof (*Header) || Header->Length != Size ||
      Header->Signature != Original->Signature || OldSize < sizeof (*Header)) {
    return EFI_INVALID_PARAMETER;
  }
  Np05jAcpiUpdateChecksum (Candidate, Size);
  if (Size == OldSize && CompareMem (Original, Candidate, Size) == 0) {
    return EFI_SUCCESS;
  }
  Backup = AllocateCopyPool (OldSize, Original);
  if (Backup == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }
  Status = Tables->UninstallAcpiTable (Tables, Handle);
  if (!EFI_ERROR (Status)) {
    Status = Tables->InstallAcpiTable (Tables, Candidate, Size, &Key);
    if (EFI_ERROR (Status)) {
      Restore = Tables->InstallAcpiTable (Tables, Backup, OldSize, &Key);
      DEBUG ((DEBUG_ERROR, "[Np05jAcpiPlatformDxe] Install %r, restore %r\n", Status, Restore));
      if (EFI_ERROR (Restore)) {
        Status = EFI_ABORTED;
      }
    }
  }
  FreePool (Backup);
  return Status;
}

STATIC
VOID
ApplyRegisteredTableCallbacks (
  IN EFI_ACPI_SDT_PROTOCOL   *AcpiSdt,
  IN EFI_ACPI_TABLE_PROTOCOL *AcpiTable
  )
{
  UINTN c;

  if (AcpiSdt == NULL || AcpiTable == NULL || mTableCbs == NULL) {
    return;
  }

  for (c = 0U; c < NP05J_ACPI_MAX_TABLE_CBS; c++) {
    NP05J_TABLE_CB_SLOT *Slot = &mTableCbs[c];
    UINTN                SnapHandles[64];
    UINTN                SnapCount = 0U;
    BOOLEAN              Complete = TRUE;
    UINTN                Idx;
    UINTN                k;

    if (!Slot->Used || Slot->Invoked) {
      continue;
    }

    for (Idx = 0U; SnapCount < ARRAY_SIZE (SnapHandles); Idx++) {
      EFI_ACPI_SDT_HEADER    *OrigTbl = NULL;
      EFI_ACPI_TABLE_VERSION  Version = 0;
      UINTN                   Handle  = 0;
      EFI_STATUS              Status;

      Status = AcpiSdt->GetAcpiTable (Idx, &OrigTbl, &Version, &Handle);
      if (Status == EFI_NOT_FOUND) {
        break;
      }
      if (EFI_ERROR (Status) || OrigTbl == NULL) {
        Complete = FALSE;
        break;
      }
      if (Slot->TableSignature != ACPI_TABLE_SIGNATURE_ALL &&
          OrigTbl->Signature != Slot->TableSignature)
      {
        continue;
      }

      SnapHandles[SnapCount++] = Handle;
    }

    for (k = 0U; k < SnapCount; k++) {
      EFI_ACPI_SDT_HEADER    *OrigTbl = NULL;
      EFI_ACPI_TABLE_VERSION  Version = 0;
      UINTN                   Handle  = 0;
      EFI_STATUS              Status;
      VOID                   *WorkTbl;
      UINTN                   WorkSize;

      for (Idx = 0U;; Idx++) {
        Status = AcpiSdt->GetAcpiTable (Idx, &OrigTbl, &Version, &Handle);
        if (EFI_ERROR (Status)) {
          OrigTbl = NULL;
          break;
        }
        if (!EFI_ERROR (Status) && OrigTbl != NULL && Handle == SnapHandles[k]) {
          break;
        }
      }

      if (OrigTbl == NULL || OrigTbl->Length < sizeof (*OrigTbl)) {
        Complete = FALSE;
        continue;
      }

      WorkTbl  = AllocateCopyPool (OrigTbl->Length, OrigTbl);
      WorkSize = (UINTN)OrigTbl->Length;
      if (WorkTbl == NULL) {
        Complete = FALSE;
        continue;
      }

      if ((Slot->GetMode & GETMODE_PREFIX) != 0U) {
        if (Slot->IsEx && Slot->GetCbEx != NULL) {
          (VOID)Slot->GetCbEx (WorkTbl, WorkSize, TRUE, Slot->Context);
        } else if (!Slot->IsEx && Slot->GetCb != NULL) {
          (VOID)Slot->GetCb (WorkTbl, WorkSize, TRUE);
        }
      }

      if ((Slot->IsEx && Slot->SetCbEx != NULL) || (!Slot->IsEx && Slot->SetCb != NULL)) {
        VOID      *NewTbl  = WorkTbl;
        UINTN      NewSize = WorkSize;
        EFI_STATUS SetSt;

        SetSt = Slot->IsEx
                  ? Slot->SetCbEx (&NewTbl, &NewSize, Slot->Context)
                  : Slot->SetCb (&NewTbl, &NewSize);
        if (!EFI_ERROR (SetSt) && NewTbl != NULL && NewSize >= sizeof (EFI_ACPI_DESCRIPTION_HEADER)) {
          Status = ReplaceAcpiTable (AcpiTable, Handle, OrigTbl, NewTbl, NewSize);
          if (EFI_ERROR (Status)) {
            Complete = FALSE;
          } else if ((Slot->GetMode & GETMODE_POSTFIX) != 0U) {
            if (Slot->IsEx && Slot->GetCbEx != NULL) {
              (VOID)Slot->GetCbEx (NewTbl, NewSize, FALSE, Slot->Context);
            } else if (!Slot->IsEx && Slot->GetCb != NULL) {
              (VOID)Slot->GetCb (NewTbl, NewSize, FALSE);
            }
          }
          if (NewTbl != WorkTbl) {
            FreePool (NewTbl);
          }
        } else {
          Complete = FALSE;
        }
      } else if ((Slot->GetMode & GETMODE_POSTFIX) != 0U) {
        if (Slot->IsEx && Slot->GetCbEx != NULL) {
          (VOID)Slot->GetCbEx (WorkTbl, WorkSize, FALSE, Slot->Context);
        } else if (!Slot->IsEx && Slot->GetCb != NULL) {
          (VOID)Slot->GetCb (WorkTbl, WorkSize, FALSE);
        }
      }

      FreePool (WorkTbl);
    }

    Slot->Invoked = Complete && SnapCount != 0U;
  }
}

STATIC
UINT32
ReadNp05jTierMask (
  VOID
  )
{
  UINT32     TierMask = 0U;
  UINTN      DataSize = sizeof (TierMask);
  EFI_STATUS Status;

  if (gRT == NULL || gRT->GetVariable == NULL) {
    return 0U;
  }
  Status = gRT->GetVariable (L"Np05jTierMask", &gNp05jNvStoreGuid, NULL, &DataSize, &TierMask);
  if (EFI_ERROR (Status) || DataSize != sizeof (TierMask)) {
    return 0U; /* Fail-closed default: Tier 1B/1C/2B dynamic gates remain 0x00 */
  }
  return TierMask;
}

STATIC
BOOLEAN
ProbeQupv3GsiEl1Safe (
  VOID
  )
{
  STATIC CONST CHAR8 * CONST kQupClks[] = {
    "gcc_qupv3_wrap_1_m_ahb_clk",
    "gcc_qupv3_wrap_1_s_ahb_clk",
    "gcc_qupv3_wrap1_core_clk",
    "gcc_qupv3_wrap1_core_2x_clk",
    "gcc_qupv3_wrap_2_m_ahb_clk",
    "gcc_qupv3_wrap_2_s_ahb_clk",
    "gcc_qupv3_wrap2_core_clk",
    "gcc_qupv3_wrap2_core_2x_clk"
  };
  EFI_CLOCK_PROTOCOL *Clock = NULL;
  EFI_STATUS          Status;
  UINTN               Idx;
  UINT32              Qup1Ver;
  UINT32              Qup2Ver;
  UINT32              Se5Fw;

  Status = gBS->LocateProtocol (&gEfiClockProtocolGuid, NULL, (VOID **)&Clock);
  if (EFI_ERROR (Status) || Clock == NULL || Clock->GetClockID == NULL || Clock->EnableClock == NULL) {
    DEBUG ((DEBUG_WARN, "[Np05jAcpiPlatformDxe] QUPv3 EL1 probe aborted: ClockProtocol unavailable (%r)\n", Status));
    return FALSE;
  }

  for (Idx = 0U; Idx < ARRAY_SIZE (kQupClks); Idx++) {
    UINTN ClkId = 0U;
    Status = Clock->GetClockID (Clock, kQupClks[Idx], &ClkId);
    if (EFI_ERROR (Status)) {
      DEBUG ((DEBUG_WARN, "[Np05jAcpiPlatformDxe] QUPv3 EL1 probe aborted: GetClockID(%a) failed (%r)\n", kQupClks[Idx], Status));
      return FALSE;
    }
    Status = Clock->EnableClock (Clock, ClkId);
    if (EFI_ERROR (Status)) {
      DEBUG ((DEBUG_WARN, "[Np05jAcpiPlatformDxe] QUPv3 EL1 probe aborted: EnableClock(%a) failed (%r)\n", kQupClks[Idx], Status));
      return FALSE;
    }
  }

  /* EL1-safe read-only QUPv3 HW version & GENI FW rev check (clocks guaranteed enabled above).
   * Strictly NEVER reads IMEM 0x14680000 or Gunyah VMID 0x2d GPII pages (0x00824000/0x00A24000). */
  Qup1Ver = MmioRead32 ((UINTN)NP05J_QUP1_COMMON_HW_VER);
  Qup2Ver = MmioRead32 ((UINTN)NP05J_QUP2_COMMON_HW_VER);
  Se5Fw   = MmioRead32 ((UINTN)NP05J_QUP1_SE5_FW_REV);
  DEBUG ((DEBUG_WARN, "[Np05jAcpiPlatformDxe] QUPv3 EL1 probe: QUP1=0x%08x QUP2=0x%08x SE5_FW=0x%08x\n",
    Qup1Ver, Qup2Ver, Se5Fw));
  return (Qup1Ver != 0U && Qup1Ver != 0xFFFFFFFFU &&
          Qup2Ver != 0U && Qup2Ver != 0xFFFFFFFFU);
}

STATIC
VOID
ApplyAllAcpiUpdates (
  BOOLEAN ReadyToBoot
  )
{
  EFI_STATUS                    Status;
  EFI_ACPI_SDT_PROTOCOL        *AcpiSdt   = NULL;
  EFI_ACPI_TABLE_PROTOCOL      *AcpiTable = NULL;
  EFI_ACPI_DESCRIPTION_HEADER  *Dsdt      = NULL;
  UINTN                         DsdtHandle = 0;
  BOOLEAN                       DsdtDirty  = FALSE;
  BOOLEAN                       ExposeCdsp  = FALSE;
  BOOLEAN                       ExposeSoccp = FALSE;
  BOOLEAN                       ExposeGpi   = FALSE;
  BOOLEAN                       ExposeCdi   = FALSE;
  BOOLEAN                       ExposeEva   = FALSE;
  BOOLEAN                       ExposeSpss  = FALSE;
  BOOLEAN                       ExposeDp    = FALSE;
  BOOLEAN                       ExposeGhy   = FALSE;
  UINT32                        TierMask    = 0U;
  BOOLEAN                       AmlDone[NP05J_ACPI_MAX_AML_CBS] = { FALSE };
  BOOLEAN                       StaDone[NP05J_ACPI_MAX_STA_PATCHES] = { FALSE };
  EFI_ACPI_SDT_HEADER          *Original = NULL;
  NP05J_USBC_TYPEC_PROTOCOL    *UsbC = NULL;
  UINTN                         i;

  Status = gBS->LocateProtocol (&gEfiAcpiSdtProtocolGuid, NULL, (VOID **)&AcpiSdt);
  if (EFI_ERROR (Status) || AcpiSdt == NULL) {
    return;
  }
  Status = gBS->LocateProtocol (&gEfiAcpiTableProtocolGuid, NULL, (VOID **)&AcpiTable);
  if (EFI_ERROR (Status) || AcpiTable == NULL) {
    return;
  }

  // Resolve the OS handoff before obtaining any table pointers. The tool
  // boot path returns NOT_READY and leaves the AML defaults disabled.
  if (ReadyToBoot) {
    TierMask = ReadNp05jTierMask ();
    if (!EFI_ERROR (gBS->LocateProtocol (&gNp05jUsbCTypeCProtocolGuid, NULL, (VOID **)&UsbC)) &&
        UsbC != NULL)
    {
      if (UsbC->Revision >= 0x00010002ULL && UsbC->PrepareOsHandoffEx != NULL) {
        if (EFI_ERROR (UsbC->PrepareOsHandoffEx (TierMask, &ExposeCdsp, &ExposeSoccp))) {
          ExposeCdsp  = FALSE;
          ExposeSoccp = FALSE;
        }
      } else if (UsbC->Revision >= 0x00010001ULL && UsbC->PrepareOsHandoff != NULL) {
        if (EFI_ERROR (UsbC->PrepareOsHandoff (&ExposeCdsp))) {
          ExposeCdsp = FALSE;
        }
      }
    }
    if ((TierMask & NP05J_TIER_MASK_GPI) != 0U) {
      ExposeGpi = ProbeQupv3GsiEl1Safe ();
    }
    ExposeCdi  = ((TierMask & NP05J_TIER_MASK_CDI_DIAG) != 0U);
    ExposeEva  = ((TierMask & NP05J_TIER_MASK_EVA) != 0U);
    /* NP05J retail Wi-Fi tablet has no SPSS image (UEFI_LOG: pil-SPSS Failed).
     * Force SPOK=0x00 so Windows never probes dead SPU0 or emits rejected SMC 0x42002001. */
    ExposeSpss = FALSE;
    ExposeDp   = ((TierMask & NP05J_TIER_MASK_DP_ALTMODE) != 0U);
    ExposeGhy  = ((TierMask & NP05J_TIER_MASK_GUNYAH_BUS) != 0U);
  }
  ApplyRegisteredTableCallbacks (AcpiSdt, AcpiTable);

  for (i = 0U;; i++) {
    EFI_ACPI_SDT_HEADER    *Tbl     = NULL;
    EFI_ACPI_TABLE_VERSION  Version = 0;
    UINTN                   Handle  = 0;

    if (EFI_ERROR (AcpiSdt->GetAcpiTable (i, &Tbl, &Version, &Handle))) {
      break;
    }
    if (Tbl != NULL && Tbl->Signature == SIGNATURE_32 ('D', 'S', 'D', 'T')) {
      if (Tbl->Length < sizeof (*Dsdt)) {
        return;
      }
      Original   = Tbl;
      Dsdt       = AllocateCopyPool (Tbl->Length, Tbl);
      DsdtHandle = Handle;
      break;
    }
  }

  if (Dsdt == NULL) {
    return;
  }

  if (!mBuiltinsApplied) {
    ApplyBuiltinEl1SafeGlobals ((UINT8 *)Dsdt, (UINTN)Dsdt->Length);
    DsdtDirty        = TRUE;
  }

  if (mAmlCbs != NULL) {
    for (i = 0U; i < NP05J_ACPI_MAX_AML_CBS; i++) {
      if (mAmlCbs[i].Used && !mAmlCbs[i].Invoked) {
        NP05J_AML_CB_BRIDGE_CTX Bridge;
        Bridge.Slot = &mAmlCbs[i];
        if (Np05jAcpiInvokeAmlVarCallbacks (
              (UINT8 *)Dsdt,
              (UINTN)Dsdt->Length,
              mAmlCbs[i].VarName,
              (UINT32)mAmlCbs[i].GetMode,
              BridgeAmlGetCb,
              BridgeAmlSetCb,
              &Bridge
              ) == 0)
        {
          DsdtDirty = TRUE;
          AmlDone[i] = TRUE;
        }
      }
    }
  }

  if (mStaPatches != NULL) {
    for (i = 0U; i < NP05J_ACPI_MAX_STA_PATCHES; i++) {
      if (mStaPatches[i].Used && !mStaPatches[i].Invoked) {
        if (Np05jAcpiPatchDeviceSta (
              (UINT8 *)Dsdt,
              (UINTN)Dsdt->Length,
              mStaPatches[i].DeviceName,
              mStaPatches[i].StaStatus
              ) == 0)
        {
          DsdtDirty = TRUE;
          StaDone[i] = TRUE;
        }
      }
    }
  }

  // Stage 5 dynamic BytePrefix AML gates: commit atomically ONLY if any gate value changed
  // (or non-gate builtin/AML/STA patches dirtied the DSDT).
  // Fail-closed: all Tier 1B/1C/2B gates stay 0x00 unless Np05jTierMask opts in and probe passes.
  if (ReadyToBoot) {
    int                      Changed   = 0;
    BOOLEAN                  ExposeGpu = TRUE;
    NP05J_GPU_DIAG_PROTOCOL *GpuDiag   = NULL;

    if (!EFI_ERROR (gBS->LocateProtocol (&gNp05jGpuDiagProtocolGuid, NULL, (VOID **)&GpuDiag)) &&
        GpuDiag != NULL && GpuDiag->EnsurePrepared != NULL && GpuDiag->Diag != NULL) {
      (VOID)GpuDiag->EnsurePrepared (GpuDiag);
      if (GpuDiag->Diag->PrepAttempted &&
          !GpuDiag->Diag->UefiToolSkipped &&
          !GpuDiag->Diag->CxEnabled) {
        ExposeGpu = FALSE;
        GpuDiag->Diag->AcpiGated = 1U;
        if (GpuDiag->PublishVar != NULL) {
          (VOID)GpuDiag->PublishVar (GpuDiag);
        }
      }
    }
    if (Np05jAcpiSetIntegerVarIfChangedNoChecksum ((UINT8 *)Dsdt, Dsdt->Length,
                                                   "GUOK", ExposeGpu ? 0x0FU : 0U, &Changed) == 0 && Changed != 0) {
      DsdtDirty = TRUE;
    }

    if (Np05jAcpiSetIntegerVarIfChangedNoChecksum ((UINT8 *)Dsdt, Dsdt->Length,
                                                   "CDOK", ExposeCdsp ? 0x0FU : 0U, &Changed) == 0 && Changed != 0) {
      DsdtDirty = TRUE;
    }
    if (Np05jAcpiSetIntegerVarIfChangedNoChecksum ((UINT8 *)Dsdt, Dsdt->Length,
                                                   "GPOK", ExposeGpi ? 0x0FU : 0U, &Changed) == 0 && Changed != 0) {
      DsdtDirty = TRUE;
    }
    if (Np05jAcpiSetIntegerVarIfChangedNoChecksum ((UINT8 *)Dsdt, Dsdt->Length,
                                                   "SCOK", ExposeSoccp ? 0x0FU : 0U, &Changed) == 0 && Changed != 0) {
      DsdtDirty = TRUE;
    }
    if (Np05jAcpiSetIntegerVarIfChangedNoChecksum ((UINT8 *)Dsdt, Dsdt->Length,
                                                   "CDIK", ExposeCdi ? 0x0FU : 0U, &Changed) == 0 && Changed != 0) {
      DsdtDirty = TRUE;
    }
    if (Np05jAcpiSetIntegerVarIfChangedNoChecksum ((UINT8 *)Dsdt, Dsdt->Length,
                                                   "EVOK", ExposeEva ? 0x0FU : 0U, &Changed) == 0 && Changed != 0) {
      DsdtDirty = TRUE;
    }
    if (Np05jAcpiSetIntegerVarIfChangedNoChecksum ((UINT8 *)Dsdt, Dsdt->Length,
                                                   "SPOK", ExposeSpss ? 0x0FU : 0U, &Changed) == 0 && Changed != 0) {
      DsdtDirty = TRUE;
    }
    if (Np05jAcpiSetIntegerVarIfChangedNoChecksum ((UINT8 *)Dsdt, Dsdt->Length,
                                                   "DPOK", ExposeDp ? 0x0FU : 0U, &Changed) == 0 && Changed != 0) {
      DsdtDirty = TRUE;
    }
    if (Np05jAcpiSetIntegerVarIfChangedNoChecksum ((UINT8 *)Dsdt, Dsdt->Length,
                                                   "GHOK", ExposeGhy ? 0x0FU : 0U, &Changed) == 0 && Changed != 0) {
      DsdtDirty = TRUE;
    }
  }
  if (DsdtDirty) {
    Status = ReplaceAcpiTable (AcpiTable, DsdtHandle, Original, Dsdt, Dsdt->Length);
    if (!EFI_ERROR (Status)) {
      mBuiltinsApplied = TRUE;
      if (mAmlCbs != NULL) {
        for (i = 0; i < ARRAY_SIZE (AmlDone); ++i) {
          mAmlCbs[i].Invoked |= AmlDone[i];
        }
      }
      if (mStaPatches != NULL) {
        for (i = 0; i < ARRAY_SIZE (StaDone); ++i) {
          mStaPatches[i].Invoked |= StaDone[i];
        }
      }
    }
    DEBUG ((DEBUG_WARN,
      "[Np05jAcpiPlatformDxe] DSDT update %r (RTB=%u TM=0x%x CDSP=%u GPI=%u SOCCP=%u CDI=%u EVA=%u SPSS=%u DP=%u GHY=%u)\n",
      Status, ReadyToBoot, TierMask, ExposeCdsp, ExposeGpi, ExposeSoccp, ExposeCdi, ExposeEva, ExposeSpss, ExposeDp, ExposeGhy));
  }
  FreePool (Dsdt);
}

/* ============================================================================
 * 7-Method EFI_QCOM_ACPIPLATFORM_PROTOCOL (Revision 4 / 0x10004)
 * ============================================================================ */

STATIC
EFI_STATUS
EFIAPI
ProtoGetAcpiTableSize (
  IN  EFI_QCOM_ACPIPLATFORM_PROTOCOL *This,
  OUT UINTN                          *PreFixUpAcpiTableSize,
  OUT UINTN                          *PostFixUpAcpiTableSize,
  OUT UINTN                          *TotalNumOfAcpiTables
  )
{
  EFI_STATUS             Status;
  EFI_ACPI_SDT_PROTOCOL *AcpiSdt = NULL;
  UINTN                  TotalSize  = 0;
  UINTN                  TotalCount = 0;
  UINTN                  Idx;

  (VOID)This;

  if (PreFixUpAcpiTableSize == NULL || PostFixUpAcpiTableSize == NULL || TotalNumOfAcpiTables == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  Status = gBS->LocateProtocol (&gEfiAcpiSdtProtocolGuid, NULL, (VOID **)&AcpiSdt);
  if (EFI_ERROR (Status) || AcpiSdt == NULL) {
    return EFI_NOT_READY;
  }

  for (Idx = 0U;; Idx++) {
    EFI_ACPI_SDT_HEADER    *Tbl     = NULL;
    EFI_ACPI_TABLE_VERSION  Version = 0;
    UINTN                   Handle  = 0;

    Status = AcpiSdt->GetAcpiTable (Idx, &Tbl, &Version, &Handle);
    if (Status == EFI_NOT_FOUND) {
      break;
    }
    if (!EFI_ERROR (Status) && Tbl != NULL) {
      TotalSize += (UINTN)Tbl->Length;
      TotalCount++;
    }
  }

  *PreFixUpAcpiTableSize  = TotalSize;
  *PostFixUpAcpiTableSize = TotalSize;
  *TotalNumOfAcpiTables   = TotalCount;
  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
EFIAPI
ProtoGetAcpiTable (
  IN     EFI_QCOM_ACPIPLATFORM_PROTOCOL *This,
  OUT    VOID                           *AcpiTable,
  IN OUT UINTN                          *AcpiTableSize,
  IN     BOOLEAN                         IsPreFix
  )
{
  EFI_STATUS             Status;
  EFI_ACPI_SDT_PROTOCOL *AcpiSdt = NULL;
  UINTN                  Required = 0;
  UINTN                  Offset   = 0;
  UINTN                  Idx;

  (VOID)This;
  (VOID)IsPreFix;

  if (AcpiTableSize == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  Status = gBS->LocateProtocol (&gEfiAcpiSdtProtocolGuid, NULL, (VOID **)&AcpiSdt);
  if (EFI_ERROR (Status) || AcpiSdt == NULL) {
    return EFI_NOT_READY;
  }

  for (Idx = 0U;; Idx++) {
    EFI_ACPI_SDT_HEADER    *Tbl     = NULL;
    EFI_ACPI_TABLE_VERSION  Version = 0;
    UINTN                   Handle  = 0;

    if (AcpiSdt->GetAcpiTable (Idx, &Tbl, &Version, &Handle) == EFI_NOT_FOUND) {
      break;
    }
    if (Tbl != NULL) {
      Required += (UINTN)Tbl->Length;
    }
  }

  if (AcpiTable == NULL || *AcpiTableSize < Required) {
    *AcpiTableSize = Required;
    return EFI_BUFFER_TOO_SMALL;
  }

  for (Idx = 0U;; Idx++) {
    EFI_ACPI_SDT_HEADER    *Tbl     = NULL;
    EFI_ACPI_TABLE_VERSION  Version = 0;
    UINTN                   Handle  = 0;

    if (AcpiSdt->GetAcpiTable (Idx, &Tbl, &Version, &Handle) == EFI_NOT_FOUND) {
      break;
    }
    if (Tbl != NULL && Offset + (UINTN)Tbl->Length <= *AcpiTableSize) {
      CopyMem ((UINT8 *)AcpiTable + Offset, Tbl, (UINTN)Tbl->Length);
      Offset += (UINTN)Tbl->Length;
    }
  }

  *AcpiTableSize = Offset;
  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
EFIAPI
ProtoAcpiTableRegisterEx (
  IN EFI_QCOM_ACPIPLATFORM_PROTOCOL *This,
  IN UINT32                          TableSignature,
  IN GETMODE                         GetMode,
  IN ACPIGetTableCallbackEx          GetTableCallbackEx,
  IN ACPISetTableCallbackEx          SetTableCallbackEx,
  IN VOID                           *CallbackContext OPTIONAL
  )
{
  UINTN i;

  (VOID)This;
  if (mTableCbs == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }
  for (i = 0U; i < NP05J_ACPI_MAX_TABLE_CBS; i++) {
    if (!mTableCbs[i].Used) {
      ZeroMem (&mTableCbs[i], sizeof (mTableCbs[i]));
      mTableCbs[i].Used           = TRUE;
      mTableCbs[i].TableSignature = TableSignature;
      mTableCbs[i].GetMode        = GetMode;
      mTableCbs[i].GetCbEx        = GetTableCallbackEx;
      mTableCbs[i].SetCbEx        = SetTableCallbackEx;
      mTableCbs[i].Context        = CallbackContext;
      mTableCbs[i].IsEx           = TRUE;
      return EFI_SUCCESS;
    }
  }
  return EFI_OUT_OF_RESOURCES;
}

STATIC
EFI_STATUS
EFIAPI
ProtoAcpiTableRegister (
  IN EFI_QCOM_ACPIPLATFORM_PROTOCOL *This,
  IN UINT32                          TableSignature,
  IN GETMODE                         GetMode,
  IN ACPITableGetCallbackPtr         GetTableCallback,
  IN ACPITableSetCallbackPtr         SetTableCallback
  )
{
  UINTN i;

  (VOID)This;
  if (mTableCbs == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }
  for (i = 0U; i < NP05J_ACPI_MAX_TABLE_CBS; i++) {
    if (!mTableCbs[i].Used) {
      ZeroMem (&mTableCbs[i], sizeof (mTableCbs[i]));
      mTableCbs[i].Used           = TRUE;
      mTableCbs[i].TableSignature = TableSignature;
      mTableCbs[i].GetMode        = GetMode;
      mTableCbs[i].GetCb          = GetTableCallback;
      mTableCbs[i].SetCb          = SetTableCallback;
      mTableCbs[i].IsEx           = FALSE;
      return EFI_SUCCESS;
    }
  }
  return EFI_OUT_OF_RESOURCES;
}

STATIC
EFI_STATUS
EFIAPI
ProtoAmlVariableRegisterEx (
  IN EFI_QCOM_ACPIPLATFORM_PROTOCOL *This,
  IN CHAR8                           VariableName[AML_NAMESTRING_LENGTH],
  IN GETMODE                         GetMode,
  IN AMLGetVariableCallbackEx        GetAmlVariableCallbackEx,
  IN AMLSetVariableCallbackEx        SetAmlVariableCallbackEx,
  IN VOID                           *CallbackContext OPTIONAL
  )
{
  UINTN i;

  (VOID)This;
  if (VariableName == NULL) {
    return EFI_INVALID_PARAMETER;
  }
  if (mAmlCbs == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }

  for (i = 0U; i < NP05J_ACPI_MAX_AML_CBS; i++) {
    if (!mAmlCbs[i].Used) {
      ZeroMem (&mAmlCbs[i], sizeof (mAmlCbs[i]));
      mAmlCbs[i].Used    = TRUE;
      CopyMem (mAmlCbs[i].VarName, VariableName, AML_NAMESTRING_LENGTH);
      mAmlCbs[i].GetMode = GetMode;
      mAmlCbs[i].GetCbEx = GetAmlVariableCallbackEx;
      mAmlCbs[i].SetCbEx = SetAmlVariableCallbackEx;
      mAmlCbs[i].Context = CallbackContext;
      mAmlCbs[i].IsEx    = TRUE;
      return EFI_SUCCESS;
    }
  }
  return EFI_OUT_OF_RESOURCES;
}

STATIC
EFI_STATUS
EFIAPI
ProtoAmlVariableRegister (
  IN EFI_QCOM_ACPIPLATFORM_PROTOCOL *This,
  IN CHAR8                           VariableName[AML_NAMESTRING_LENGTH],
  IN GETMODE                         GetMode,
  IN AMLVariableGetCallbackPtr       GetAmlVariableCallback,
  IN AMLVariableSetCallbackPtr       SetAmlVariableCallback
  )
{
  UINTN i;

  (VOID)This;
  if (VariableName == NULL) {
    return EFI_INVALID_PARAMETER;
  }
  if (mAmlCbs == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }

  for (i = 0U; i < NP05J_ACPI_MAX_AML_CBS; i++) {
    if (!mAmlCbs[i].Used) {
      ZeroMem (&mAmlCbs[i], sizeof (mAmlCbs[i]));
      mAmlCbs[i].Used    = TRUE;
      CopyMem (mAmlCbs[i].VarName, VariableName, AML_NAMESTRING_LENGTH);
      mAmlCbs[i].GetMode = GetMode;
      mAmlCbs[i].GetCb   = GetAmlVariableCallback;
      mAmlCbs[i].SetCb   = SetAmlVariableCallback;
      mAmlCbs[i].IsEx    = FALSE;
      return EFI_SUCCESS;
    }
  }
  return EFI_OUT_OF_RESOURCES;
}

STATIC
EFI_STATUS
EFIAPI
ProtoAmlRegisterDevicesForDsdtStaPatch (
  IN EFI_QCOM_ACPIPLATFORM_PROTOCOL *This,
  IN CHAR8                          *DeviceNameList[ACPI_MAX_DEVICE_NAME_SIZE],
  IN UINT32                         *DeviceNameLengthList,
  IN UINT8                          *STAStatusList,
  IN UINT32                          NumDevices
  )
{
  UINT32 d;

  (VOID)This;
  (VOID)DeviceNameLengthList;

  if (DeviceNameList == NULL || STAStatusList == NULL || NumDevices == 0U) {
    return EFI_INVALID_PARAMETER;
  }
  if (mStaPatches == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }

  for (d = 0U; d < NumDevices; d++) {
    UINTN s;
    if (DeviceNameList[d] == NULL) {
      continue;
    }
    for (s = 0U; s < NP05J_ACPI_MAX_STA_PATCHES; s++) {
      if (!mStaPatches[s].Used) {
        ZeroMem (&mStaPatches[s], sizeof (mStaPatches[s]));
        mStaPatches[s].Used      = TRUE;
        mStaPatches[s].StaStatus = STAStatusList[d];
        AsciiStrnCpyS (
          mStaPatches[s].DeviceName,
          sizeof (mStaPatches[s].DeviceName),
          DeviceNameList[d],
          sizeof (mStaPatches[s].DeviceName) - 1U
          );
        break;
      }
    }
  }

  return EFI_SUCCESS;
}

STATIC EFI_QCOM_ACPIPLATFORM_PROTOCOL mAcpiPlatformProtocol = {
  EFI_ACPIPLATFORM_REVISION_4,
  ProtoGetAcpiTable,
  ProtoGetAcpiTableSize,
  ProtoAcpiTableRegister,
  ProtoAmlVariableRegister,
  ProtoAmlRegisterDevicesForDsdtStaPatch,
  ProtoAcpiTableRegisterEx,
  ProtoAmlVariableRegisterEx
};

STATIC
VOID
EFIAPI
OnAcpiPlatformTriggerEvent (
  IN EFI_EVENT  Event,
  IN VOID      *Context
  )
{
  STATIC BOOLEAN Applying = FALSE;
  (VOID)Context;
  if (!Applying) {
    Applying = TRUE;
    ApplyAllAcpiUpdates (Event == mReadyToBootEvent);
    Applying = FALSE;
  }
}

EFI_STATUS
EFIAPI
Np05jAcpiPlatformEntry (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE *SystemTable
  )
{
  EFI_STATUS Status;

  (VOID)ImageHandle;
  (VOID)SystemTable;

  mTableCbs   = AllocateZeroPool (sizeof (NP05J_TABLE_CB_SLOT)  * NP05J_ACPI_MAX_TABLE_CBS);
  mAmlCbs     = AllocateZeroPool (sizeof (NP05J_AML_CB_SLOT)    * NP05J_ACPI_MAX_AML_CBS);
  mStaPatches = AllocateZeroPool (sizeof (NP05J_STA_PATCH_SLOT) * NP05J_ACPI_MAX_STA_PATCHES);
  if (mTableCbs == NULL || mAmlCbs == NULL || mStaPatches == NULL) {
    if (mTableCbs != NULL) {
      FreePool (mTableCbs);
      mTableCbs = NULL;
    }
    if (mAmlCbs != NULL) {
      FreePool (mAmlCbs);
      mAmlCbs = NULL;
    }
    if (mStaPatches != NULL) {
      FreePool (mStaPatches);
      mStaPatches = NULL;
    }
    return EFI_OUT_OF_RESOURCES;
  }

  Status = gBS->CreateEventEx (EVT_NOTIFY_SIGNAL, TPL_CALLBACK, OnAcpiPlatformTriggerEvent,
                   NULL, &gEfiEndOfDxeEventGroupGuid, &mEndOfDxeEvent);
  if (EFI_ERROR (Status)) {
    FreePool (mTableCbs);
    FreePool (mAmlCbs);
    FreePool (mStaPatches);
    mTableCbs   = NULL;
    mAmlCbs     = NULL;
    mStaPatches = NULL;
    return Status;
  }
  Status = gBS->CreateEventEx (EVT_NOTIFY_SIGNAL, TPL_CALLBACK, OnAcpiPlatformTriggerEvent,
                   NULL, &gEfiEventReadyToBootGuid, &mReadyToBootEvent);
  if (!EFI_ERROR (Status)) {
    Status = gBS->InstallMultipleProtocolInterfaces (&mProtoHandle, &gQcomAcpiPlatformProtocolGuid,
                    &mAcpiPlatformProtocol, NULL);
    if (EFI_ERROR (Status)) {
      gBS->CloseEvent (mReadyToBootEvent);
    }
  }
  if (EFI_ERROR (Status)) {
    gBS->CloseEvent (mEndOfDxeEvent);
    FreePool (mTableCbs);
    FreePool (mAmlCbs);
    FreePool (mStaPatches);
    mTableCbs   = NULL;
    mAmlCbs     = NULL;
    mStaPatches = NULL;
    return Status;
  }

  DEBUG ((DEBUG_WARN, "[Np05jAcpiPlatformDxe] Ready (Rev 0x%lx).\n", EFI_ACPIPLATFORM_REVISION_4));
  return EFI_SUCCESS;
}
