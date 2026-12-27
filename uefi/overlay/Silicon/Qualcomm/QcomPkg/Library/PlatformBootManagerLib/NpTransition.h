// SPDX-License-Identifier: BSD-2-Clause-Patent
#ifndef NP_TRANSITION_V2_H
#define NP_TRANSITION_V2_H
#include <Uefi.h>
// Private ABI. The v1 public Bind callback has been removed.
#define NP_V2_GUID {0x994d44e7,0x062a,0x4e23,{0x84,0xd8,0x11,0x9b,0xa8,0x9c,0x64,0x13}}
#define NP_ENV 1U
#define NP_SCM 2U
#define NP_VAR 4U
#define NP_ALL (NP_ENV | NP_SCM | NP_VAR)
#ifndef NP_REQUIRE_ENV
#define NP_REQUIRE_ENV  0
#endif
#if NP_REQUIRE_ENV
#define NP_GATE_MASK  NP_ALL
#else
#define NP_GATE_MASK  (NP_SCM | NP_VAR)
#endif
#define NP_ATTR (EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS)
typedef struct {
  UINT64 Total;
  UINT64 Remaining;
  UINT64 Max;
} NP_STORE_INFO;
typedef enum { NpWaiting, NpRunning, NpDone, NpFailed } NP_PHASE;
typedef struct {
  UINT32 Ready;
  NP_PHASE Phase;
  EFI_STATUS Result;
  UINT32 Refreshes;
  NP_STORE_INFO Volatile;
  NP_STORE_INFO EmulatedNv;
} NP_STATE;
typedef EFI_STATUS (EFIAPI *NP_STEP)(VOID);
typedef EFI_STATUS (EFIAPI *NP_QUERY)(OUT NP_STATE *State);
typedef EFI_STATUS (EFIAPI *NP_ABORT)(IN EFI_STATUS Status);
typedef struct {
  UINT64 Revision;
  UINT64 Size;
  NP_QUERY Query;
  NP_STEP RequestReinit;
  NP_STEP NotifyScm;
  NP_ABORT Abort;
} NP_TRANSITION;
STATIC_ASSERT (OFFSET_OF (NP_TRANSITION, RequestReinit)==0x18, "Env");
STATIC_ASSERT (OFFSET_OF (NP_TRANSITION, NotifyScm)==0x20, "SCM");
EFI_STATUS NpInstall (VOID);
#ifndef NP_LOG
#if defined (NP_HOST_TEST)
#define NP_LOG(Label, Value)  do { } while (0)
#else
#include <Library/DebugLib.h>
#define NP_LOG(Label, Value)  DEBUG ((DEBUG_INFO, "[NpVarObs] %a=0x%lx\n", (Label), (UINT64)(Value)))
#endif
#endif
#endif
