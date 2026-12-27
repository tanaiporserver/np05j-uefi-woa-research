// SPDX-License-Identifier: BSD-2-Clause-Patent
// Built INTO Mu VariableRuntimeDxe. No second gRT owner or external backend setter.
#include "Variable.h"
#include <Guid/EventGroup.h>
#include "NpGate.h"

STATIC EFI_GUID mNpGuid = NP_V2_GUID;
STATIC EFI_GUID mNpEbs = EFI_EVENT_GROUP_EXIT_BOOT_SERVICES;

STATIC EFI_STATUS
NpStore (UINT32 Attr, NP_STORE_INFO *Info)
{
  EFI_STATUS Status;
  Status = VariableServiceQueryVariableInfo (Attr, &Info->Total, &Info->Remaining, &Info->Max);
  if (Status != EFI_SUCCESS) {
    return Status;
  }
  if ((Info->Total == 0) || (Info->Remaining > Info->Total) || (Info->Max > Info->Total)) {
    return EFI_COMPROMISED_DATA;
  }
  return EFI_SUCCESS;
}

STATIC EFI_STATUS
NpRefresh (NP_STORE_INFO *VolatileInfo, NP_STORE_INFO *NvInfo)
{
  EFI_STATUS Status;
  if (!AtRuntime () || (mVariableModuleGlobal == NULL) || (mNvVariableCache == NULL) ||
      (mVariableModuleGlobal->VariableGlobal.VolatileVariableBase == 0)) {
    return EFI_NOT_READY;
  }
  Status = NpStore (NP_ATTR, VolatileInfo);
  if (Status != EFI_SUCCESS) {
    return Status;
  }
  Status = NpStore (NP_ATTR | EFI_VARIABLE_NON_VOLATILE, NvInfo);
  if (Status == EFI_SUCCESS) {
    NP_LOG ("mu_volatile_remaining", VolatileInfo->Remaining);
    NP_LOG ("mu_nv_remaining", NvInfo->Remaining);
  }
  return Status;
}

STATIC VOID EFIAPI
NpOwnerExit (EFI_EVENT Event, VOID *Context)
{
  (VOID)Event;
  (VOID)Context;
  // This is the variable driver's own UefiRuntimeLib instance. Its native EBS
  // notification runs at TPL_NOTIFY. Never synthesize its flag if it is false.
  NP_LOG ("mu_at_runtime", AtRuntime ());
  if (!AtRuntime ()) {
    NpAbort (EFI_NOT_READY);
    return;
  }
  RequestReinit (NP_VAR);
}

EFI_STATUS
NpInstall (VOID)
{
  EFI_HANDLE Handle = NULL;
  EFI_EVENT Event;
  EFI_STATUS Status;
  VOID *Other;
  if (!PcdGetBool (PcdEmuVariableNvModeEnable)) {
    return EFI_UNSUPPORTED;
  }
  Status = gBS->LocateProtocol (&mNpGuid, NULL, &Other);
  if (Status != EFI_NOT_FOUND) {
    return Status == EFI_SUCCESS ? EFI_ALREADY_STARTED : Status;
  }
  Status = gBS->CreateEventEx (EVT_NOTIFY_SIGNAL, TPL_CALLBACK, NpOwnerExit, NULL, &mNpEbs, &Event);
  if (EFI_ERROR (Status)) {
    return Status;
  }
  Status = gBS->InstallMultipleProtocolInterfaces (&Handle, &mNpGuid, &mNpInterface, NULL);
  if (EFI_ERROR (Status)) {
    gBS->CloseEvent (Event);
  }
  return Status;
}
