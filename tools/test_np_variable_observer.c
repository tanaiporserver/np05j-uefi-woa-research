// SPDX-License-Identifier: BSD-2-Clause-Patent
#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <string.h>
#undef NULL
#include "NpGate.h"
#include "NpClients.h"

STATIC_ASSERT (OFFSET_OF (EFI_BOOT_SERVICES, RegisterProtocolNotify) == 0xa8, "notify");
STATIC_ASSERT (OFFSET_OF (EFI_BOOT_SERVICES, SignalEvent) == 0x68, "event");
STATIC_ASSERT (OFFSET_OF (EFI_BOOT_SERVICES, CreateEvent) == 0x50, "create");
STATIC_ASSERT (OFFSET_OF (EFI_BOOT_SERVICES, LocateProtocol) == 0x140, "locate");
STATIC_ASSERT (OFFSET_OF (EFI_BOOT_SERVICES, InstallMultipleProtocolInterfaces) == 0x148, "install");

STATIC EFI_STATUS Result;
STATIC UINT32 Calls;

STATIC EFI_STATUS
NpRefresh (
  NP_STORE_INFO  *V,
  NP_STORE_INFO  *N
  )
{
  Calls++;
  assert (mNp.Phase == NpRunning && (mNp.Ready & NP_GATE_MASK) == NP_GATE_MASK);
  assert (NpEnvRequest () == EFI_ALREADY_STARTED);
  assert (NpScmReady () == EFI_ALREADY_STARTED);
  assert (NpAbort (EFI_DEVICE_ERROR) == EFI_ALREADY_STARTED);
  *V = (NP_STORE_INFO){ 100, 40, 12 };
  *N = (NP_STORE_INFO){ 200, 150, 25 };
  return Result;
}

STATIC EFI_STATUS EFIAPI
Locate (
  EFI_GUID  *Id,
  VOID      *Registration,
  VOID      **ResultPtr
  )
{
  EFI_GUID Target = NP_V2_GUID;
  assert (memcmp (Id, &Target, sizeof (Target)) == 0 && Registration == NULL);
  *ResultPtr = &mNpInterface;
  return EFI_SUCCESS;
}

STATIC VOID
ResetState (
  VOID
  )
{
  mNp = (NP_STATE){ .Result = EFI_NOT_READY };
  Calls = 0;
  Result = EFI_SUCCESS;
}

int
main (
  void
  )
{
  EFI_BOOT_SERVICES Bs = { 0 };
  NP_STATE State;

  Bs.LocateProtocol = Locate;

  // Resolve and ABI version/size guards
  assert (NpCompleted (NP_ENV, EFI_SUCCESS) == EFI_NOT_FOUND);
  mNpInterface.Revision = 1;
  assert (NpResolve (&Bs) == EFI_INCOMPATIBLE_VERSION);
  mNpInterface.Revision = 2;
  mNpInterface.Size = sizeof (NP_TRANSITION) - 8;
  assert (NpResolve (&Bs) == EFI_INCOMPATIBLE_VERSION);
  mNpInterface.Size = sizeof (NP_TRANSITION);
  assert (NpResolve (&Bs) == EFI_SUCCESS);
  assert (mNpClient->Query (NULL) == EFI_INVALID_PARAMETER);
  assert (NpCompleted (NP_VAR, EFI_SUCCESS) == EFI_INVALID_PARAMETER);
  assert (NpAbort (EFI_SUCCESS) == EFI_INVALID_PARAMETER);

#if NP_REQUIRE_ENV
  // Strict 3-bit mode (NP_ENV | NP_SCM | NP_VAR == 0x7)
  {
    const UINT32 perm[][3] = {
      { 1, 2, 4 }, { 1, 4, 2 }, { 2, 1, 4 },
      { 2, 4, 1 }, { 4, 1, 2 }, { 4, 2, 1 }
    };
    for (UINTN t = 0; t < 6; t++) {
      ResetState ();
      for (UINTN i = 0; i < 3; i++) {
        UINT32 source = perm[t][i];
        for (UINTN j = 0; j < 2; j++) {
          EFI_STATUS status = source == NP_VAR ? RequestReinit (NP_VAR) : NpCompleted (source, EFI_SUCCESS);
          assert (status == EFI_SUCCESS);
          assert (!mNpClient->Query (&State));
          assert (i == 2
                    ? (State.Phase == NpDone && State.Result == EFI_SUCCESS && Calls == 1)
                    : (State.Phase == NpWaiting && State.Result == EFI_NOT_READY && !Calls));
        }
      }
      assert (State.Ready == NP_ALL && State.Refreshes == 1);
      assert (State.Volatile.Total == 100 && State.EmulatedNv.Total == 200);
      printf ("PASS strict order=%u%u%u duplicate+reentrant, one refresh\n", perm[t][0], perm[t][1], perm[t][2]);
    }
    for (UINT32 reason = 1; reason <= 4; reason *= 2) {
      ResetState ();
      if (reason != 1) { assert (!NpCompleted (NP_ENV, EFI_SUCCESS)); }
      if (reason != 2) { assert (!NpCompleted (NP_SCM, EFI_SUCCESS)); }
      if (reason != 4) { assert (!RequestReinit (NP_VAR)); }
      assert (Calls == 0 && mNp.Ready == (NP_ALL ^ reason));
      assert (NpAbort (EFI_DEVICE_ERROR) == EFI_DEVICE_ERROR);
      assert (RequestReinit (reason) == EFI_DEVICE_ERROR && Calls == 0);
    }
  }
#else
  // NP05J hardware mode: SCM | VAR (0x6), with NP_ENV optional
  {
    const UINT32 pair[][2] = { { NP_SCM, NP_VAR }, { NP_VAR, NP_SCM } };
    for (UINTN t = 0; t < 2; t++) {
      ResetState ();
      for (UINTN i = 0; i < 2; i++) {
        UINT32 source = pair[t][i];
        for (UINTN j = 0; j < 2; j++) {
          EFI_STATUS status = source == NP_VAR ? RequestReinit (NP_VAR) : NpCompleted (source, EFI_SUCCESS);
          assert (status == EFI_SUCCESS);
          assert (!mNpClient->Query (&State));
          assert (i == 1
                    ? (State.Phase == NpDone && State.Result == EFI_SUCCESS && Calls == 1)
                    : (State.Phase == NpWaiting && State.Result == EFI_NOT_READY && !Calls));
        }
      }
      assert (State.Ready == (NP_SCM | NP_VAR) && State.Refreshes == 1);
      assert (State.Volatile.Total == 100 && State.EmulatedNv.Total == 200);
      // Late NP_ENV after completion must stay idempotent without changing Ready or refreshing again
      assert (NpCompleted (NP_ENV, EFI_SUCCESS) == EFI_SUCCESS);
      assert (!mNpClient->Query (&State));
      assert (State.Ready == (NP_SCM | NP_VAR) && State.Refreshes == 1 && Calls == 1);
      printf ("PASS scm_var order=%u%u (+late env ignored)\n", pair[t][0], pair[t][1]);
    }

    // Optional NP_ENV before and between SCM/VAR never triggers prematurely
    {
      const UINT32 seq[][3] = {
        { NP_ENV, NP_SCM, NP_VAR },
        { NP_ENV, NP_VAR, NP_SCM },
        { NP_SCM, NP_ENV, NP_VAR },
        { NP_VAR, NP_ENV, NP_SCM }
      };
      for (UINTN t = 0; t < 4; t++) {
        ResetState ();
        for (UINTN i = 0; i < 3; i++) {
          UINT32 source = seq[t][i];
          EFI_STATUS status = source == NP_VAR ? RequestReinit (NP_VAR) : NpCompleted (source, EFI_SUCCESS);
          assert (status == EFI_SUCCESS);
          assert (!mNpClient->Query (&State));
          assert (i == 2
                    ? (State.Phase == NpDone && State.Result == EFI_SUCCESS && Calls == 1 && State.Ready == NP_ALL)
                    : (State.Phase == NpWaiting && State.Result == EFI_NOT_READY && !Calls));
        }
        printf ("PASS scm_var optional_env seq=%u%u%u\n", seq[t][0], seq[t][1], seq[t][2]);
      }
    }

    // Missing NP_SCM or NP_VAR even when NP_ENV is present must wait and respect NpAbort
    for (UINT32 missing = NP_SCM; missing <= NP_VAR; missing <<= 1) {
      ResetState ();
      assert (!NpCompleted (NP_ENV, EFI_SUCCESS));
      if (missing != NP_SCM) { assert (!NpCompleted (NP_SCM, EFI_SUCCESS)); }
      if (missing != NP_VAR) { assert (!RequestReinit (NP_VAR)); }
      assert (Calls == 0 && mNp.Phase == NpWaiting);
      assert (NpCompleted (NP_SCM, EFI_DEVICE_ERROR) == EFI_DEVICE_ERROR || missing == NP_VAR);
      if (missing == NP_VAR) {
        ResetState ();
        assert (!NpCompleted (NP_SCM, EFI_SUCCESS));
        assert (NpAbort (EFI_DEVICE_ERROR) == EFI_DEVICE_ERROR);
      }
      assert (RequestReinit (missing) == EFI_DEVICE_ERROR && Calls == 0 && mNp.Phase == NpFailed);
    }
  }
#endif

  // Backend failure: no partial store publication and sticky failure
  ResetState ();
  Result = EFI_NOT_READY;
  assert (!NpEnvRequest () && !NpScmReady ());
  assert (RequestReinit (NP_VAR) == EFI_NOT_READY && mNp.Phase == NpFailed);
  assert (mNp.Volatile.Total == 0 && mNp.EmulatedNv.Total == 0 && Calls == 1);
  assert (NpEnvRequest () == EFI_NOT_READY && Calls == 1);
  puts ("PASS missing inputs, first error, ABI guards, no partial publication on backend failure");
  return 0;
}
