/** @file
  Np05jHalIommuDxe.c — Open-Source SM8750 SMMUv2 (MMU-500) UEFI DXE Driver.

  Installs gEfiHalIommuProtocolGuid (Revision 0x10002, full 15-method fptable).
  Uses Option A2 uncached page-table allocator:
    AllocatePages(EfiReservedMemoryType, 1) -> gDS->SetMemorySpaceAttributes(WC|UC|XP)
    -> WriteBackInvalidateDataCacheRange + DSB SY.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>
#include <Guid/EventGroup.h>
#include <Library/ArmLib.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/CacheMaintenanceLib.h>
#include <Library/DebugLib.h>
#include <Library/DxeServicesTableLib.h>
#include <Library/FdtLib.h>
#include <Library/IoLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/MemoryMapHelperLib.h>
#include <Library/TimerLib.h>
#include <Library/UefiBootServicesTableLib.h>

#include "Np05jHalIommuCore.h"

#define FDT_MAGIC_BE  0xEDFE0DD0U /* Big-endian 0xD00DFEED in LE UINT32 */

typedef struct {
  UINT32 (EFIAPI *DomainCreate)(OUT VOID **OutDomain);
  UINT32 (EFIAPI *DomainDelete)(IN VOID *Domain);
  UINT32 (EFIAPI *DomainAttachDevice)(IN VOID *Domain, IN VOID *ClientHandle, IN UINT32 Arid, IN UINT32 Mask);
  UINT32 (EFIAPI *DomainDetachDevice)(IN VOID *Domain, IN VOID *ClientHandle, IN UINT32 Arid, IN UINT32 Mask);
  UINT32 (EFIAPI *DomainConfigure)(IN VOID *Domain, IN VOID *DomainCfg);
  UINT32 (EFIAPI *FlushDomain)(IN VOID *Domain);
  UINT32 (EFIAPI *FlushDomainVaList)(IN VOID *Domain, IN BOOLEAN LastLevel, IN UINT32 Number, IN UINT64 *VaList);
  UINT32 (EFIAPI *RegisterFaultHandler)(IN VOID *Domain, IN VOID *Handler, IN VOID *Context);
  UINT32 (EFIAPI *ConfigBypassDomain)(IN VOID *Domain, IN UINT32 Type);
  UINT32 (EFIAPI *IdiomDetach)(IN VOID *ClientHandle, IN UINT32 Arid, IN UINT32 Mask);
  UINT32 (EFIAPI *ArchMmuInitAspace)(OUT VOID **OutAspace, IN UINT64 Base, IN UINTN Size);
  UINT32 (EFIAPI *ArchMmuDestroyAspace)(IN VOID *Aspace);
  UINT32 (EFIAPI *ArchMmuMap)(IN VOID *Aspace, IN UINT64 Vaddr, IN UINT64 Paddr, IN UINT32 Count, IN UINT32 Flags);
  UINT32 (EFIAPI *ArchMmuUnmap)(IN VOID *Aspace, IN UINT64 Vaddr, IN UINT32 Count);
  UINT32 (EFIAPI *DomainUpdateAspace)(IN VOID *DomainCfg, IN VOID *Aspace);
} NP05J_HAL_IOMMU_FPTABLE;

typedef VOID (EFIAPI *NP05J_HAL_IOMMU_INIT_FN)(OUT NP05J_HAL_IOMMU_FPTABLE **OutFpTable);
typedef VOID (EFIAPI *NP05J_HAL_IOMMU_DEINIT_FN)(VOID);

typedef struct {
  UINT64                    Revision;
  NP05J_HAL_IOMMU_INIT_FN   Init;
  NP05J_HAL_IOMMU_DEINIT_FN Deinit;
} NP05J_EFI_HAL_IOMMU_PROTOCOL;

STATIC NP05J_HAL_IOMMU_STATE *mState       = NULL;
STATIC EFI_HANDLE             mIommuHandle = NULL;
STATIC EFI_EVENT              mEbsEvent    = NULL;

STATIC
UINT32
HalOpsMmioRead32 (
  IN VOID   *Ctx,
  IN UINT64  Base,
  IN UINT32  Offset
  )
{
  (VOID)Ctx;
  return MmioRead32 ((UINTN)(Base + (UINT64)Offset));
}

STATIC
VOID
HalOpsMmioWrite32 (
  IN VOID   *Ctx,
  IN UINT64  Base,
  IN UINT32  Offset,
  IN UINT32  Val
  )
{
  (VOID)Ctx;
  MmioWrite32 ((UINTN)(Base + (UINT64)Offset), Val);
}

STATIC
VOID
HalOpsDataSyncBarrier (
  IN VOID *Ctx
  )
{
  (VOID)Ctx;
  ArmDataSynchronizationBarrier ();
}

STATIC
VOID *
HalOpsAllocPage4K (
  IN VOID *Ctx
  )
{
  EFI_STATUS                      Status;
  EFI_PHYSICAL_ADDRESS            PhysAddr = 0ULL;
  EFI_GCD_MEMORY_SPACE_DESCRIPTOR Desc;
  UINT64                          Attr;
  VOID                           *Page;

  (VOID)Ctx;

  /* CRITICAL: Allocate EfiReservedMemoryType so winload never reclaims live SMMU tables (prefer < 4 GiB PA) */
  PhysAddr = 0xFFFFFFFFULL;
  Status   = gBS->AllocatePages (AllocateMaxAddress, EfiReservedMemoryType, 1U, &PhysAddr);
  if (EFI_ERROR (Status) || PhysAddr == 0ULL) {
    PhysAddr = 0ULL;
    Status   = gBS->AllocatePages (AllocateAnyPages, EfiReservedMemoryType, 1U, &PhysAddr);
  }
  if (EFI_ERROR (Status) || PhysAddr == 0ULL) {
    DEBUG ((DEBUG_ERROR, "[Np05jHalIommuDxe] AllocatePages(Reserved, 1) failed: %r\n", Status));
    return NULL;
  }

  Page = (VOID *)(UINTN)PhysAddr;

  if (gDS != NULL) {
    ZeroMem (&Desc, sizeof (Desc));
    Status = gDS->GetMemorySpaceDescriptor (PhysAddr, &Desc);
    if (!EFI_ERROR (Status) && Desc.GcdMemoryType != EfiGcdMemoryTypeNonExistent) {
      if ((Desc.Capabilities & EFI_MEMORY_XP) == 0ULL) {
        (VOID)gDS->SetMemorySpaceCapabilities (PhysAddr, EFI_PAGE_SIZE, Desc.Capabilities | EFI_MEMORY_XP);
        (VOID)gDS->GetMemorySpaceDescriptor (PhysAddr, &Desc);
      }

      if ((Desc.Capabilities & EFI_MEMORY_WC) != 0ULL) {
        Attr = EFI_MEMORY_WC | (Desc.Capabilities & EFI_MEMORY_XP);
      } else if ((Desc.Capabilities & EFI_MEMORY_UC) != 0ULL) {
        Attr = EFI_MEMORY_UC | (Desc.Capabilities & EFI_MEMORY_XP);
      } else {
        Attr = 0ULL;
      }

      if (Attr != 0ULL) {
        Status = gDS->SetMemorySpaceAttributes (PhysAddr, EFI_PAGE_SIZE, Attr);
        if (EFI_ERROR (Status)) {
          DEBUG ((DEBUG_WARN, "[Np05jHalIommuDxe] SetMemorySpaceAttributes(0x%lx, 0x%lx) -> %r (continuing with WB+clean)\n",
            (UINT64)PhysAddr, Attr, Status));
        }
      }
    }
  }

  WriteBackInvalidateDataCacheRange (Page, EFI_PAGE_SIZE);
  ArmDataSynchronizationBarrier ();
  ZeroMem (Page, EFI_PAGE_SIZE);
  WriteBackDataCacheRange (Page, EFI_PAGE_SIZE);
  ArmDataSynchronizationBarrier ();
  return Page;
}

STATIC
VOID
HalOpsFreePage4K (
  IN VOID *Ctx,
  IN VOID *Page
  )
{
  EFI_PHYSICAL_ADDRESS            PhysAddr;
  EFI_GCD_MEMORY_SPACE_DESCRIPTOR Desc;

  (VOID)Ctx;
  if (Page == NULL) {
    return;
  }

  PhysAddr = (EFI_PHYSICAL_ADDRESS)(UINTN)Page;
  if (gDS != NULL) {
    ZeroMem (&Desc, sizeof (Desc));
    if (!EFI_ERROR (gDS->GetMemorySpaceDescriptor (PhysAddr, &Desc)) &&
        Desc.GcdMemoryType == EfiGcdMemoryTypeSystemMemory &&
        (Desc.Capabilities & EFI_MEMORY_WB) != 0ULL)
    {
      (VOID)gDS->SetMemorySpaceAttributes (PhysAddr, EFI_PAGE_SIZE, EFI_MEMORY_WB | (Desc.Capabilities & EFI_MEMORY_XP));
    }
  }
  (VOID)gBS->FreePages (PhysAddr, 1U);
}

STATIC
VOID
HalOpsCleanPage4K (
  IN VOID *Ctx,
  IN VOID *Page
  )
{
  (VOID)Ctx;
  if (Page != NULL) {
    WriteBackDataCacheRange (Page, EFI_PAGE_SIZE);
    ArmDataSynchronizationBarrier ();
  }
}

STATIC
VOID *
HalOpsAllocPool (
  IN VOID   *Ctx,
  IN size_t  Size
  )
{
  (VOID)Ctx;
  return AllocateZeroPool ((UINTN)Size);
}

STATIC
VOID
HalOpsFreePool (
  IN VOID *Ctx,
  IN VOID *Ptr
  )
{
  (VOID)Ctx;
  if (Ptr != NULL) {
    FreePool (Ptr);
  }
}

STATIC
UINT64
HalOpsVirtToPhys (
  IN VOID       *Ctx,
  IN CONST VOID *Ptr
  )
{
  (VOID)Ctx;
  return (UINT64)(UINTN)Ptr;
}

STATIC
VOID *
HalOpsPhysToVirt (
  IN VOID   *Ctx,
  IN UINT64  Phys
  )
{
  (VOID)Ctx;
  return (VOID *)(UINTN)Phys;
}

STATIC
VOID
HalOpsStallUs (
  IN VOID   *Ctx,
  IN UINT32  Us
  )
{
  (VOID)Ctx;
  (VOID)MicroSecondDelay (Us);
}

/* SMMUv2 CBn_FSR fault bits: [31:30] MULTI|SS and [8:0] UUT|ASF|TLBLKF|TLBMCF|EF|PF|AFF|TF (ignores RO FORMAT[10:9]=0x400) */
#define NP05J_SMMU_CB_FSR_FAULT_MASK  0xC00001FFU

STATIC
VOID
LogDomainFaults (
  IN VOID        *Domain,
  IN CONST CHAR8 *Tag
  )
{
  UINT32 b;
  UINT32 CbIdx  = 0;
  UINT32 Fsr    = 0;
  UINT64 Far    = 0;
  UINT32 Fsynr0 = 0;

  if (mState == NULL || Domain == NULL) {
    return;
  }

  for (b = 0U; b < NP05J_IOMMU_MAX_INSTANCES; b++) {
    if (Np05jIommuReadDomainCbFault (mState, Domain, b, &CbIdx, &Fsr, &Far, &Fsynr0) == NP05J_IOMMU_ERR_OK &&
        (Fsr & NP05J_SMMU_CB_FSR_FAULT_MASK) != 0U)
    {
      DEBUG ((DEBUG_WARN, "[Np05jHalIommuDxe] %a CB%u FAULT: FSR=0x%08x FAR=0x%016lx FSYNR0=0x%08x\n",
        Tag, CbIdx, Fsr, Far, Fsynr0));
    }
  }
}

/* ============================================================================
 * 15-Method Protocol Wrappers (NO `This` pointer per Qualcomm ABI)
 * ============================================================================ */

STATIC UINT32 EFIAPI ProtoDomainCreate (OUT VOID **OutDomain)
{
  return Np05jIommuDomainCreate (mState, OutDomain);
}

STATIC UINT32 EFIAPI ProtoDomainDelete (IN VOID *Domain)
{
  LogDomainFaults (Domain, "DomainDelete");
  return Np05jIommuDomainDelete (mState, Domain);
}

STATIC UINT32 EFIAPI ProtoDomainAttachDevice (IN VOID *Domain, IN VOID *ClientHandle, IN UINT32 Arid, IN UINT32 Mask)
{
  UINT32 Err   = Np05jIommuDomainAttachDevice (mState, Domain, ClientHandle, Arid, Mask);
  UINT32 CbIdx = NP05J_IOMMU_INVALID_CB;
  UINT32 Fsr   = 0U;
  UINT64 Far   = 0ULL;
  UINT32 Fsynr = 0U;

  (VOID)Np05jIommuGetDomainSummary (mState, Domain, &CbIdx, NULL, NULL, NULL, NULL);
  (VOID)Np05jIommuReadDomainCbFault (mState, Domain, 0U, &CbIdx, &Fsr, &Far, &Fsynr);
  DEBUG ((
    DEBUG_WARN,
    "[Np05jHalIommuDxe] Attach(%a, arid=0x%x, cb=%u, fsr=0x%x) -> %u\n",
    (ClientHandle != NULL) ? (CONST CHAR8 *)ClientHandle : "<null>",
    Arid,
    CbIdx,
    Fsr,
    Err
    ));
  return Err;
}

STATIC UINT32 EFIAPI ProtoDomainDetachDevice (IN VOID *Domain, IN VOID *ClientHandle, IN UINT32 Arid, IN UINT32 Mask)
{
  LogDomainFaults (Domain, "Detach");
  return Np05jIommuDomainDetachDevice (mState, Domain, ClientHandle, Arid, Mask);
}

STATIC UINT32 EFIAPI ProtoDomainConfigure (IN VOID *Domain, IN VOID *DomainCfg)
{
  return Np05jIommuDomainConfigure (mState, Domain, (CONST NP05J_HAL_IOMMU_DOMAIN_CONFIG *)DomainCfg);
}

STATIC UINT32 EFIAPI ProtoFlushDomain (IN VOID *Domain)
{
  LogDomainFaults (Domain, "FlushDomain");
  return Np05jIommuFlushDomain (mState, Domain);
}

STATIC UINT32 EFIAPI ProtoFlushDomainVaList (IN VOID *Domain, IN BOOLEAN LastLevel, IN UINT32 Number, IN UINT64 *VaList)
{
  return Np05jIommuFlushDomainVaList (mState, Domain, LastLevel ? 1U : 0U, Number, VaList);
}

STATIC UINT32 EFIAPI ProtoRegisterFaultHandler (IN VOID *Domain, IN VOID *Handler, IN VOID *Context)
{
  return Np05jIommuRegisterFaultHandler (mState, Domain, Handler, Context);
}

STATIC UINT32 EFIAPI ProtoConfigBypassDomain (IN VOID *Domain, IN UINT32 Type)
{
  UINT32 Err   = Np05jIommuConfigureBypassDomain (mState, Domain, Type);
  UINT32 CbIdx = NP05J_IOMMU_INVALID_CB;
  UINT64 Ttbr0 = 0ULL;
  UINT32 Sctlr = 0U;
  UINT32 Tcr   = 0U;
  UINT32 Tcr2  = 0U;

  (VOID)Np05jIommuGetDomainSummary (mState, Domain, &CbIdx, &Ttbr0, &Sctlr, &Tcr, &Tcr2);
  DEBUG ((
    DEBUG_WARN,
    "[Np05jHalIommuDxe] ConfigBypass(type=%u, s1=%d, ttbr0=0x%lx, sctlr=0x%x, tcr=0x%x, tcr2=0x%x) -> %u\n",
    Type,
    NP05J_BYPASS_USE_S1_IDENTITY,
    Ttbr0,
    Sctlr,
    Tcr,
    Tcr2,
    Err
    ));
  return Err;
}

STATIC UINT32 EFIAPI ProtoIdiomDetach (IN VOID *ClientHandle, IN UINT32 Arid, IN UINT32 Mask)
{
  return Np05jIommuIdiomDetach (mState, ClientHandle, Arid, Mask);
}

STATIC UINT32 EFIAPI ProtoArchMmuInitAspace (OUT VOID **OutAspace, IN UINT64 Base, IN UINTN Size)
{
  return Np05jIommuArchMmuInitAspace (mState, OutAspace, Base, (size_t)Size);
}

STATIC UINT32 EFIAPI ProtoArchMmuDestroyAspace (IN VOID *Aspace)
{
  return Np05jIommuArchMmuDestroyAspace (mState, Aspace);
}

STATIC UINT32 EFIAPI ProtoArchMmuMap (IN VOID *Aspace, IN UINT64 Vaddr, IN UINT64 Paddr, IN UINT32 Count, IN UINT32 Flags)
{
  return Np05jIommuArchMmuMap (mState, Aspace, Vaddr, Paddr, Count, Flags);
}

STATIC UINT32 EFIAPI ProtoArchMmuUnmap (IN VOID *Aspace, IN UINT64 Vaddr, IN UINT32 Count)
{
  return Np05jIommuArchMmuUnmap (mState, Aspace, Vaddr, Count);
}

STATIC UINT32 EFIAPI ProtoDomainUpdateAspace (IN VOID *DomainCfg, IN VOID *Aspace)
{
  return Np05jIommuDomainUpdateAspace (mState, (NP05J_HAL_IOMMU_DOMAIN_CONFIG *)DomainCfg, Aspace);
}

STATIC NP05J_HAL_IOMMU_FPTABLE mFpTable = {
  ProtoDomainCreate,
  ProtoDomainDelete,
  ProtoDomainAttachDevice,
  ProtoDomainDetachDevice,
  ProtoDomainConfigure,
  ProtoFlushDomain,
  ProtoFlushDomainVaList,
  ProtoRegisterFaultHandler,
  ProtoConfigBypassDomain,
  ProtoIdiomDetach,
  ProtoArchMmuInitAspace,
  ProtoArchMmuDestroyAspace,
  ProtoArchMmuMap,
  ProtoArchMmuUnmap,
  ProtoDomainUpdateAspace
};

STATIC
VOID
EFIAPI
ProtocolInit (
  OUT NP05J_HAL_IOMMU_FPTABLE **OutFpTable
  )
{
  if (OutFpTable != NULL) {
    *OutFpTable = &mFpTable;
  }
}

STATIC
VOID
EFIAPI
ProtocolDeinit (
  VOID
  )
{
}

STATIC NP05J_EFI_HAL_IOMMU_PROTOCOL mProtocol = {
  NP05J_HAL_IOMMU_REVISION,
  ProtocolInit,
  ProtocolDeinit
};

/* ============================================================================
 * Live /soc/iort FDT Parser (XBL_DT) + EBS Fault Telemetry
 * ============================================================================ */

STATIC
BOOLEAN
FdtReadCellU32 (
  IN  CONST VOID  *Fdt,
  IN  INT32        Node,
  IN  CONST CHAR8 *PropName,
  OUT UINT32      *OutVal
  )
{
  INT32       Len = 0;
  CONST VOID *Val = FdtGetProp (Fdt, Node, PropName, &Len);

  if (Val == NULL || Len < 4) {
    return FALSE;
  }
  *OutVal = Fdt32ToCpu (*(CONST UINT32 *)Val);
  return TRUE;
}

STATIC
BOOLEAN
FdtReadCellU64 (
  IN  CONST VOID  *Fdt,
  IN  INT32        Node,
  IN  CONST CHAR8 *PropName,
  OUT UINT64      *OutVal
  )
{
  INT32        Len   = 0;
  CONST UINT32 *Cells = (CONST UINT32 *)FdtGetProp (Fdt, Node, PropName, &Len);

  if (Cells == NULL) {
    return FALSE;
  }
  if (Len == 4) {
    *OutVal = (UINT64)Fdt32ToCpu (Cells[0]);
    return TRUE;
  }
  if (Len >= 8) {
    *OutVal = ((UINT64)Fdt32ToCpu (Cells[0]) << 32) | (UINT64)Fdt32ToCpu (Cells[1]);
    return TRUE;
  }
  return FALSE;
}

STATIC
VOID
ParseXblDtIortMappings (
  VOID
  )
{
  STATIC CHAR8 * CONST          XblDtNames[] = { "DT BLOB", "XBL DT", "XBL_DT" };
  EFI_MEMORY_REGION_DESCRIPTOR  XblDtRegion;
  BOOLEAN                       RegionFound = FALSE;
  VOID                         *Fdt = NULL;
  UINTN                         NameIdx;
  UINTN                         Off;
  INT32                         SocOff;
  INT32                         IortOff;
  INT32                         Node;
  struct {
    UINT32 Phandle;
    UINT64 BaseAddr;
  }                             SmmuNodes[8];
  UINTN                         NumSmmu = 0;
  UINT32                        Added   = 0;

  ZeroMem (&XblDtRegion, sizeof (XblDtRegion));
  for (NameIdx = 0U; NameIdx < ARRAY_SIZE (XblDtNames); NameIdx++) {
    if (!EFI_ERROR (LocateMemoryRegionByName (XblDtNames[NameIdx], &XblDtRegion)) &&
        XblDtRegion.Address != 0ULL)
    {
      RegionFound = TRUE;
      break;
    }
  }

  if (!RegionFound) {
    DEBUG ((DEBUG_WARN, "[Np05jHalIommuDxe] XBL_DT region not found; using SM8750 fallback IORT.\n"));
    return;
  }

  for (Off = 0U; (Off + 40ULL) <= XblDtRegion.Length; Off += 4U) {
    CONST VOID *Cand = (CONST VOID *)(UINTN)(XblDtRegion.Address + Off);
    if (*(CONST UINT32 *)Cand == FDT_MAGIC_BE && FdtCheckHeader (Cand) == 0) {
      Fdt = (VOID *)(UINTN)Cand;
      break;
    }
  }

  if (Fdt == NULL) {
    DEBUG ((DEBUG_WARN, "[Np05jHalIommuDxe] XBL_DT has no valid FDT; using fallback IORT.\n"));
    return;
  }

  SocOff = FdtSubnodeOffset (Fdt, 0, "soc");
  if (SocOff < 0) {
    return;
  }
  IortOff = FdtSubnodeOffset (Fdt, SocOff, "iort");
  if (IortOff < 0) {
    return;
  }

  /* Pass 1: collect SMMU v1/v2 nodes (Type == 3) and their phandles */
  FdtForEachSubnode (Node, Fdt, IortOff) {
    UINT32 NodeType = 0;
    UINT32 Phandle  = 0;
    UINT64 SmmuBase = 0;

    if (FdtReadCellU32 (Fdt, Node, "Type", &NodeType) && NodeType == 3U &&
        FdtReadCellU32 (Fdt, Node, "phandle", &Phandle) &&
        FdtReadCellU64 (Fdt, Node, "BaseAddress", &SmmuBase))
    {
      if (NumSmmu < ARRAY_SIZE (SmmuNodes)) {
        SmmuNodes[NumSmmu].Phandle  = Phandle;
        SmmuNodes[NumSmmu].BaseAddr = SmmuBase;
        NumSmmu++;
      }
    }
  }

  /* Pass 2: collect NamedComponent SIDMappings */
  FdtForEachSubnode (Node, Fdt, IortOff) {
    INT32        NameLen = 0;
    CONST CHAR8 *DevName = (CONST CHAR8 *)FdtGetProp (Fdt, Node, "DevObjectName", &NameLen);
    INT32        SidRoot;
    INT32        SidNode;

    if (DevName == NULL || NameLen <= 1) {
      continue;
    }
    SidRoot = FdtSubnodeOffset (Fdt, Node, "SIDMappings");
    if (SidRoot < 0) {
      continue;
    }

    FdtForEachSubnode (SidNode, Fdt, SidRoot) {
      UINT32 InBase  = 0;
      UINT32 NumIds  = 1;
      UINT32 OutBase = 0;
      UINT32 OutRef  = 0;
      UINT64 SmmuPa  = SM8750_APPS_SMMU_BASE;
      UINTN  k;

      if (!FdtReadCellU32 (Fdt, SidNode, "InputBase", &InBase) ||
          !FdtReadCellU32 (Fdt, SidNode, "OutputBase", &OutBase))
      {
        continue;
      }
      (VOID)FdtReadCellU32 (Fdt, SidNode, "NumIDs", &NumIds);
      if (FdtReadCellU32 (Fdt, SidNode, "OutputReference", &OutRef)) {
        for (k = 0U; k < NumSmmu; k++) {
          if (SmmuNodes[k].Phandle == OutRef) {
            SmmuPa = SmmuNodes[k].BaseAddr;
            break;
          }
        }
      }
      if (Np05jIommuRegisterMapping (mState, DevName, InBase, NumIds, OutBase, SmmuPa) == NP05J_IOMMU_ERR_OK) {
        Added++;
      }
    }
  }

  DEBUG ((DEBUG_INFO, "[Np05jHalIommuDxe] Parsed %u XBL_DT /soc/iort mappings across %u SMMU nodes.\n",
    Added, (UINT32)NumSmmu));
}

STATIC
VOID
EFIAPI
OnIommuExitBootServices (
  IN EFI_EVENT  Event,
  IN VOID      *Context
  )
{
  UINT32 d;
  UINT32 b;

  (VOID)Event;
  (VOID)Context;

  if (mState == NULL) {
    return;
  }

  /* Silent EBS cleanup ONLY (zero DEBUG() serial/conout during ExitBootServices!):
   * mask CFIE (BIT5) and W1C-clear any latched CBn_FSR fault bits on driver-owned CBs. */
  for (d = 0U; d < NP05J_IOMMU_MAX_DOMAINS; d++) {
    if (!mState->Domains[d].Used) {
      continue;
    }
    for (b = 0U; b < NP05J_IOMMU_MAX_INSTANCES; b++) {
      (VOID)Np05jIommuQuiesceDomainCbForEbs (mState, &mState->Domains[d], b);
    }
  }
}

EFI_STATUS
EFIAPI
Np05jHalIommuEntry (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE *SystemTable
  )
{
  EFI_STATUS          Status;
  NP05J_HAL_IOMMU_OPS Ops;

  (VOID)ImageHandle;
  (VOID)SystemTable;

  mState = (NP05J_HAL_IOMMU_STATE *)AllocateZeroPool (sizeof (*mState));
  if (mState == NULL) {
    DEBUG ((DEBUG_ERROR, "[Np05jHalIommuDxe] Failed to allocate NP05J_HAL_IOMMU_STATE (%u B)\n",
      (UINT32)sizeof (*mState)));
    return EFI_OUT_OF_RESOURCES;
  }

  ZeroMem (&Ops, sizeof (Ops));
  Ops.MmioRead32      = HalOpsMmioRead32;
  Ops.MmioWrite32     = HalOpsMmioWrite32;
  Ops.DataSyncBarrier = HalOpsDataSyncBarrier;
  Ops.AllocPage4K     = HalOpsAllocPage4K;
  Ops.FreePage4K      = HalOpsFreePage4K;
  Ops.CleanPage4K     = HalOpsCleanPage4K;
  Ops.AllocPool       = HalOpsAllocPool;
  Ops.FreePool        = HalOpsFreePool;
  Ops.VirtToPhys      = HalOpsVirtToPhys;
  Ops.PhysToVirt      = HalOpsPhysToVirt;
  Ops.StallUs         = HalOpsStallUs;

  Np05jIommuCoreInit (mState, &Ops);
  Np05jIommuLoadSm8750FallbackIort (mState);
  ParseXblDtIortMappings ();

  Status = gBS->InstallMultipleProtocolInterfaces (
                  &mIommuHandle,
                  &gEfiHalIommuProtocolGuid,
                  &mProtocol,
                  NULL
                  );
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "[Np05jHalIommuDxe] Failed to install gEfiHalIommuProtocolGuid: %r\n", Status));
    FreePool (mState);
    mState = NULL;
    return Status;
  }

  (VOID)gBS->CreateEventEx (
               EVT_NOTIFY_SIGNAL,
               TPL_CALLBACK,
               OnIommuExitBootServices,
               NULL,
               &gEfiEventExitBootServicesGuid,
               &mEbsEvent
               );

  DEBUG ((DEBUG_WARN, "[Np05jHalIommuDxe] Ready (Rev 0x%lx, BypassMode=%a, Devices=%u).\n",
    NP05J_HAL_IOMMU_REVISION,
    NP05J_BYPASS_USE_S1_IDENTITY ? "S1-Identity-OuterShare-EL0RW" : "HW-Bypass-0x0A9F00C0",
    mState->NumDevices));

  return EFI_SUCCESS;
}
