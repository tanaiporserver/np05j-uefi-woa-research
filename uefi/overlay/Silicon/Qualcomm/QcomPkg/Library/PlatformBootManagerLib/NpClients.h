// SPDX-License-Identifier: BSD-2-Clause-Patent
#ifndef NP_SOURCE_CLIENTS
#define NP_SOURCE_CLIENTS
#include "NpTransition.h"
STATIC NP_TRANSITION *mNpClient;

STATIC inline EFI_STATUS
NpResolve (EFI_BOOT_SERVICES *Bs)
{
  EFI_GUID Id = NP_V2_GUID;
  NP_TRANSITION *Found;
  EFI_STATUS Status;
  Status = Bs->LocateProtocol (&Id, NULL, (VOID **)&Found);
  if (Status != EFI_SUCCESS) {
    return Status;
  }
  if (!Found || Found->Revision != 2 || Found->Size != sizeof (*Found) ||
      !Found->Query || !Found->RequestReinit || !Found->NotifyScm || !Found->Abort) {
    return EFI_INCOMPATIBLE_VERSION;
  }
  mNpClient = Found;
  return EFI_SUCCESS;
}

STATIC inline EFI_STATUS
NpCompleted (UINT32 Who, EFI_STATUS Status)
{
  if (mNpClient == NULL) {
    return EFI_NOT_FOUND;
  }
  if ((Who != NP_ENV) && (Who != NP_SCM)) {
    return EFI_INVALID_PARAMETER;
  }
  if (Status != EFI_SUCCESS) {
    return mNpClient->Abort (Status);
  }
  return Who == NP_ENV ? mNpClient->RequestReinit () : mNpClient->NotifyScm ();
}
#endif
