/** @file
  Np05jScmProtocol.c — Guarded QCOM_SCM_PROTOCOL & HYP_ASSIGN DXE Helpers.

  Centralizes QCOM_SCM_PROTOCOL (77ED108D-8524-4B8B-9D2E-34987AECB9C1) calls across
  GunyahRmDxe, Np05jUsbCTypeCDxe, and Np05jFastbootDxe, enforcing Np05jSmcIsDenied(),
  cacheline-isolated 4 KiB descriptor pages, PA range validation, ascending VMID order,
  and explicit cache flush + dsb sy; isb barriers.

  Note: Placed in a separate translation unit from Np05jSmcCore.c so DXEs that only use
  direct SMC helpers (e.g., Np05jFanInitDxe) dead-strip this object cleanly.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Library/Np05jSmcLib.h>
#include <Library/ArmLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/CacheMaintenanceLib.h>
#include <Library/DebugLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/UefiBootServicesTableLib.h>

#define NP05J_HYP_DDR_MIN_PA       0x80000000ULL
#define NP05J_HYP_DDR_MAX_PA       0x1000000000ULL /* 64 GiB SM8750 QHEE limit */
#define NP05J_HYP_PAGE_SIZE        0x1000ULL
#define NP05J_HYP_MAX_VMS          8U

STATIC EFI_GUID  mNp05jQcomScmProtocolGuid = {
  0x77ED108D, 0x8524, 0x4B8B, { 0x9D, 0x2E, 0x34, 0x98, 0x7A, 0xEC, 0xB9, 0xC1 }
};

STATIC
NP05J_QCOM_SCM_PROTOCOL *
LocateQcomScmProtocol (
  VOID
  )
{
  EFI_STATUS                Status;
  NP05J_QCOM_SCM_PROTOCOL  *Scm;

  if ((gBS == NULL) || (gBS->LocateProtocol == NULL)) {
    return NULL;
  }

  Scm    = NULL;
  Status = gBS->LocateProtocol (&mNp05jQcomScmProtocolGuid, NULL, (VOID **)&Scm);
  if (EFI_ERROR (Status) || (Scm == NULL) || (Scm->ScmSipSysCall == NULL)) {
    return NULL;
  }
  return Scm;
}

BOOLEAN
EFIAPI
Np05jScmIsAvailable (
  VOID
  )
{
  return (LocateQcomScmProtocol () != NULL) ? TRUE : FALSE;
}

STATIC
EFI_STATUS
ScmSipSysCallWithProtocol (
  IN  NP05J_QCOM_SCM_PROTOCOL  *Scm,
  IN  UINT32                    SmcId,
  IN  UINT32                    ParamId,
  IN  CONST UINT64              Parameters[10] OPTIONAL,
  OUT UINT64                    Results[4] OPTIONAL
  )
{
  UINT64      LocalParams[10];
  UINT64      LocalResults[4];
  EFI_STATUS  Status;

  if (Np05jSmcIsDenied ((UINT64)SmcId)) {
    DEBUG ((DEBUG_ERROR, "[Np05jSmcLib] BLOCKED denied QCOM_SCM SmcId=0x%08x!\n", SmcId));
    if (Results != NULL) {
      ZeroMem (Results, sizeof (LocalResults));
    }
    return EFI_ACCESS_DENIED;
  }

  if ((Scm == NULL) || (Scm->ScmSipSysCall == NULL)) {
    return EFI_NOT_FOUND;
  }

  if (Parameters != NULL) {
    CopyMem (LocalParams, Parameters, sizeof (LocalParams));
  } else {
    ZeroMem (LocalParams, sizeof (LocalParams));
  }
  ZeroMem (LocalResults, sizeof (LocalResults));

  ArmDataSynchronizationBarrier ();
  ArmInstructionSynchronizationBarrier ();

  Status = Scm->ScmSipSysCall (Scm, SmcId, ParamId, LocalParams, LocalResults);

  ArmDataSynchronizationBarrier ();
  ArmInstructionSynchronizationBarrier ();

  if (Results != NULL) {
    CopyMem (Results, LocalResults, sizeof (LocalResults));
  }

  return Status;
}

EFI_STATUS
EFIAPI
Np05jScmSipSysCall (
  IN  UINT32        SmcId,
  IN  UINT32        ParamId,
  IN  CONST UINT64  Parameters[10] OPTIONAL,
  OUT UINT64        Results[4] OPTIONAL
  )
{
  if (Np05jSmcIsDenied ((UINT64)SmcId)) {
    DEBUG ((DEBUG_ERROR, "[Np05jSmcLib] BLOCKED denied QCOM_SCM SmcId=0x%08x!\n", SmcId));
    if (Results != NULL) {
      ZeroMem (Results, sizeof (UINT64) * 4U);
    }
    return EFI_ACCESS_DENIED;
  }

  return ScmSipSysCallWithProtocol (
           LocateQcomScmProtocol (),
           SmcId,
           ParamId,
           Parameters,
           Results
           );
}

EFI_STATUS
EFIAPI
Np05jScmHypAssign (
  IN  UINT64                         BasePa,
  IN  UINT64                         Size,
  IN  CONST UINT32                  *SrcVms,
  IN  UINT32                         SrcCount,
  IN  CONST NP05J_SCM_DEST_VM_PERM  *DstVms,
  IN  UINT32                         DstCount,
  OUT UINT64                        *OutR0 OPTIONAL,
  OUT UINT64                        *OutR1 OPTIONAL
  )
{
  NP05J_QCOM_SCM_PROTOCOL  *Scm;
  UINT8                    *PageBuf;
  NP05J_SCM_HYP_IPA_INFO   *IpaList;
  UINT32                   *SrcVmList;
  NP05J_SCM_DEST_VM_PERM   *DstVmList;
  UINT64                    Params[10];
  UINT64                    Results[4];
  UINT32                    Idx;
  EFI_STATUS                Status;

  NP05J_SMC_STATIC_ASSERT_ALLOWED (NP05J_SCM_MEM_PROT_ASSIGN_ID);

  if (OutR0 != NULL) {
    *OutR0 = 0ULL;
  }
  if (OutR1 != NULL) {
    *OutR1 = 0ULL;
  }

  if ((SrcVms == NULL) || (DstVms == NULL) ||
      (SrcCount == 0U) || (SrcCount > NP05J_HYP_MAX_VMS) ||
      (DstCount == 0U) || (DstCount > NP05J_HYP_MAX_VMS) ||
      (Size == 0U) ||
      ((BasePa & (NP05J_HYP_PAGE_SIZE - 1ULL)) != 0ULL) ||
      ((Size & (NP05J_HYP_PAGE_SIZE - 1ULL)) != 0ULL) ||
      (BasePa < NP05J_HYP_DDR_MIN_PA) ||
      ((BasePa + Size) < BasePa) ||
      ((BasePa + Size) > NP05J_HYP_DDR_MAX_PA))
  {
    return EFI_INVALID_PARAMETER;
  }

  /* QHEE / Gunyah requires destination VMIDs sorted strictly in ascending order */
  for (Idx = 1U; Idx < DstCount; Idx++) {
    if (DstVms[Idx].Vmid <= DstVms[Idx - 1U].Vmid) {
      return EFI_INVALID_PARAMETER;
    }
  }

  Scm = LocateQcomScmProtocol ();
  if (Scm == NULL) {
    return EFI_NOT_FOUND;
  }

  PageBuf = (UINT8 *)AllocateAlignedPages (1, (UINTN)NP05J_HYP_PAGE_SIZE);
  if (PageBuf == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }
  ZeroMem (PageBuf, (UINTN)NP05J_HYP_PAGE_SIZE);

  /* Place each descriptor table on its own 64-byte cacheline */
  IpaList   = (NP05J_SCM_HYP_IPA_INFO *)(PageBuf + 0x000);
  SrcVmList = (UINT32 *)(PageBuf + 0x040);
  DstVmList = (NP05J_SCM_DEST_VM_PERM *)(PageBuf + 0x080);

  IpaList[0].Addr = BasePa;
  IpaList[0].Size = Size;
  CopyMem (SrcVmList, SrcVms, (UINTN)SrcCount * sizeof (UINT32));
  CopyMem (DstVmList, DstVms, (UINTN)DstCount * sizeof (NP05J_SCM_DEST_VM_PERM));

  WriteBackInvalidateDataCacheRange (PageBuf, (UINTN)NP05J_HYP_PAGE_SIZE);

  ZeroMem (Params, sizeof (Params));
  ZeroMem (Results, sizeof (Results));
  Params[0] = (UINT64)(UINTN)IpaList;
  Params[1] = sizeof (NP05J_SCM_HYP_IPA_INFO);
  Params[2] = (UINT64)(UINTN)SrcVmList;
  Params[3] = (UINT64)SrcCount * sizeof (UINT32);
  Params[4] = (UINT64)(UINTN)DstVmList;
  Params[5] = (UINT64)DstCount * sizeof (NP05J_SCM_DEST_VM_PERM);
  Params[6] = 0ULL;

  Status = ScmSipSysCallWithProtocol (
             Scm,
             NP05J_SCM_MEM_PROT_ASSIGN_ID,
             NP05J_SCM_MEM_PROT_PARAM_ID,
             Params,
             Results
             );
  FreeAlignedPages (PageBuf, 1);

  if (OutR0 != NULL) {
    *OutR0 = Results[0];
  }
  if (OutR1 != NULL) {
    *OutR1 = Results[1];
  }

  if (!EFI_ERROR (Status) && (Results[0] == 1ULL) && (Results[1] == 0ULL)) {
    return EFI_SUCCESS;
  }
  return EFI_ERROR (Status) ? Status : EFI_DEVICE_ERROR;
}
