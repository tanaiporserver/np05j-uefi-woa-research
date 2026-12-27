/** @file
  Np05jSmmuStaticBypass.c — EL1-Safe QUP1/QUP2 S1-Identity Bypass Attach via
  EFI_HAL_IOMMU_PROTOCOL (Np05jHalIommuDxe) in GunyahRmDxe.

  Uses the proven Mode B S1-Identity Context Bank (S2CR.TYPE=0, NON_CCA)
  provided by Np05jHalIommuDxe for the 4 HLOS (VMID 0x03) QUP1/QUP2 SIDs
  (0x00B6, 0x00A3, 0x0436, 0x0423):
    - ZERO direct 0x15000000 MMIO writes or S2CR.TYPE=1 (BYPASS) programming.
    - ZERO gDS->SetMemorySpaceAttributes() calls on pre-mapped AddDev MMIO.
    - ZERO touch on $DISPLAY (0x0800/0x0802) or non-HLOS SIDs (hard-denied by
      Np05jHalIommuCore, which scans all 132 SM8750P SMRs 0..131).

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#ifndef NP05J_HOST_TEST

#include <Uefi.h>
#include <Library/DebugLib.h>
#include <Library/UefiBootServicesTableLib.h>

extern EFI_GUID  gEfiHalIommuProtocolGuid;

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
} NP05J_STATIC_HAL_IOMMU_FPTABLE;

typedef VOID (EFIAPI *NP05J_STATIC_HAL_IOMMU_INIT_FN)(OUT NP05J_STATIC_HAL_IOMMU_FPTABLE **OutFpTable);
typedef VOID (EFIAPI *NP05J_STATIC_HAL_IOMMU_DEINIT_FN)(VOID);

typedef struct {
  UINT64                              Revision;
  NP05J_STATIC_HAL_IOMMU_INIT_FN      Init;
  NP05J_STATIC_HAL_IOMMU_DEINIT_FN    Deinit;
} NP05J_STATIC_HAL_IOMMU_PROTOCOL;

STATIC CONST CHAR8  *CONST mQupBypassClients[] = {
  "QUP1_GPI", /* 0x00B6: gpi_dma1@a00000 */
  "QUP1_SE",  /* 0x00A3: qupv3_1@ac0000  */
  "QUP2_GPI", /* 0x0436: gpi_dma2@800000 */
  "QUP2_SE"   /* 0x0423: qupv3_2@8c0000  */
};

STATIC VOID  *mQupBypassDomain = NULL;

/**
  Attach HLOS QUP1/QUP2 SIDs (0x00B6, 0x00A3, 0x0436, 0x0423) to a shared
  Non-CCA Mode B S1-Identity CB (S2CR.TYPE=0) via EFI_HAL_IOMMU_PROTOCOL.
**/
EFI_STATUS
EFIAPI
Np05jProgramStaticBypassSmrs (
  VOID
  )
{
  NP05J_STATIC_HAL_IOMMU_PROTOCOL  *HalIommu;
  NP05J_STATIC_HAL_IOMMU_FPTABLE   *Fp;
  EFI_STATUS                       Status;
  UINT32                           Err;
  UINT32                           AttachedCount;
  UINTN                            Idx;

  if (mQupBypassDomain != NULL) {
    return EFI_SUCCESS;
  }

  HalIommu = NULL;
  Status   = gBS->LocateProtocol (&gEfiHalIommuProtocolGuid, NULL, (VOID **)&HalIommu);
  if (EFI_ERROR (Status) || (HalIommu == NULL) || (HalIommu->Init == NULL)) {
    DEBUG ((DEBUG_WARN, "[Np05jSmmuBypass] HALIOMMU protocol unavailable (%r); skipping.\n", Status));
    return EFI_SUCCESS;
  }

  Fp = NULL;
  HalIommu->Init (&Fp);
  if ((Fp == NULL) ||
      (Fp->DomainCreate == NULL) ||
      (Fp->ConfigBypassDomain == NULL) ||
      (Fp->DomainAttachDevice == NULL))
  {
    DEBUG ((DEBUG_WARN, "[Np05jSmmuBypass] HALIOMMU fptable incomplete; skipping.\n"));
    return EFI_SUCCESS;
  }

  Err = Fp->DomainCreate (&mQupBypassDomain);
  if ((Err != 0U) || (mQupBypassDomain == NULL)) {
    DEBUG ((DEBUG_WARN, "[Np05jSmmuBypass] DomainCreate failed (err=%u).\n", Err));
    mQupBypassDomain = NULL;
    return EFI_SUCCESS;
  }

  /* 0 = NON_CCA Mode B S1-Identity CB (S2CR.TYPE=0), matching DSDT GPI1/2 _CCA=Zero */
  Err = Fp->ConfigBypassDomain (mQupBypassDomain, 0U);
  if (Err != 0U) {
    DEBUG ((DEBUG_WARN, "[Np05jSmmuBypass] ConfigBypassDomain(NON_CCA) failed (err=%u).\n", Err));
    if (Fp->DomainDelete != NULL) {
      (VOID)Fp->DomainDelete (mQupBypassDomain);
    }
    mQupBypassDomain = NULL;
    return EFI_SUCCESS;
  }

  AttachedCount = 0U;
  for (Idx = 0U; Idx < (sizeof (mQupBypassClients) / sizeof (mQupBypassClients[0])); Idx++) {
    Err = Fp->DomainAttachDevice (
                mQupBypassDomain,
                (VOID *)(UINTN)mQupBypassClients[Idx],
                0U,
                0U
                );
    if (Err == 0U) {
      AttachedCount++;
      DEBUG ((DEBUG_INFO, "[Np05jSmmuBypass] Attached %a (S1-Identity NON_CCA, TYPE=0)\n", mQupBypassClients[Idx]));
    } else {
      DEBUG ((DEBUG_WARN, "[Np05jSmmuBypass] Attach %a skipped/err=%u\n", mQupBypassClients[Idx], Err));
    }
  }

  DEBUG ((
    DEBUG_INFO,
    "[Np05jSmmuBypass] Done via EFI_HAL_IOMMU_PROTOCOL: attached=%u/4\n",
    AttachedCount
    ));
  (VOID)AttachedCount;

  return EFI_SUCCESS;
}

#endif /* !NP05J_HOST_TEST */
