// SPDX-License-Identifier: BSD-2-Clause-Patent
// Included by the variable owner and the host fixture. One BSP, TPL_CALLBACK.
#include "NpTransition.h"
STATIC NP_STATE mNp = { .Result = EFI_NOT_READY };
STATIC EFI_STATUS NpRefresh (NP_STORE_INFO *VolatileInfo, NP_STORE_INFO *NvInfo);

STATIC EFI_STATUS EFIAPI
NpQuery (OUT NP_STATE *State)
{
  if (State == NULL) {
    return EFI_INVALID_PARAMETER;
  }
  *State = mNp;
  return EFI_SUCCESS;
}

STATIC EFI_STATUS EFIAPI
NpAbort (IN EFI_STATUS Status)
{
  if (Status == EFI_SUCCESS) {
    return EFI_INVALID_PARAMETER;
  }
  if (mNp.Phase != NpWaiting) {
    return mNp.Phase == NpFailed ? mNp.Result : EFI_ALREADY_STARTED;
  }
  mNp.Phase = NpFailed;
  mNp.Result = Status;
  NP_LOG ("abort", Status);
  return Status;
}

STATIC EFI_STATUS
RequestReinit (UINT32 Source)
{
  NP_STORE_INFO V, N;
  EFI_STATUS Status;

  if (mNp.Phase == NpRunning) {
    return EFI_ALREADY_STARTED;
  }
  if (mNp.Phase != NpWaiting) {
    return mNp.Result;
  }
  mNp.Ready |= Source;
  NP_LOG ("ready", mNp.Ready);
  if ((mNp.Ready & NP_GATE_MASK) != NP_GATE_MASK) {
    return EFI_SUCCESS;
  }
  mNp.Phase = NpRunning;
  mNp.Refreshes++;
  Status = NpRefresh (&V, &N);
  if (Status == EFI_SUCCESS) {
    // Only publish a complete pair of observations. Never recreate a live store.
    mNp.Volatile = V;
    mNp.EmulatedNv = N;
    mNp.Phase = NpDone;
  } else {
    mNp.Phase = NpFailed;
  }
  mNp.Result = Status;
  NP_LOG ("refresh_status", Status);
  NP_LOG ("refresh_count", mNp.Refreshes);
  return Status;
}

STATIC EFI_STATUS EFIAPI
NpEnvRequest (VOID)
{
  NP_LOG ("env_slot", 0x18);
  return RequestReinit (NP_ENV);
}

STATIC EFI_STATUS EFIAPI
NpScmReady (VOID)
{
  NP_LOG ("scm_slot", 0x20);
  return RequestReinit (NP_SCM);
}

STATIC NP_TRANSITION mNpInterface = {
  2, sizeof (NP_TRANSITION), NpQuery, NpEnvRequest, NpScmReady, NpAbort
};
