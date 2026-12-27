/** @file
  Np05jRngDxe.c — Native ARM DEN0098 Firmware TRNG UEFI Protocol Driver
  for nubia REDMAGIC Astra (NP05J / Qualcomm SM8750P EL1 under Gunyah).

  Observed firmware contract (retail CD_BTIMM.BIN @ 0x0477b0 -> 0x047950):
    - 0x84000050 (TRNG_VERSION)      -> 0x00010000 (v1.0)
    - 0x84000051 (TRNG_FEATURES)     -> 0 for 0x84000050..53 and 0xC4000053
    - 0x84000052 (TRNG_GET_UUID)     -> 128-bit UUID in x0..x3
    - 0xC4000053 (TRNG_RND64)        -> up to 192 bits (24 bytes) per call in x3..x1
    - Rate limiter @ 0x047994..0x0479dc: 4 RND calls per 0x9AAFE CNTPCT ticks
      (~33 ms @ 19.2 MHz), returning -3 (NO_ENTROPY -> EFI_NOT_READY) until window resets.

  Fails closed at DriverEntry if TRNG_VERSION or TRNG_FEATURES(0xC4000053) is absent,
  allowing downstream platform RNG fallback (if present) without installing a broken protocol.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>
#include <Guid/EventGroup.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/Np05jSmcLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include <Protocol/Rng.h>

#define NP05J_RNG_MAX_BYTES_PER_CALL     (NP05J_TRNG_MAX_BITS_64 / 8U) /* 24 bytes (192 bits) */
#define NP05J_RNG_NO_ENTROPY_STALL_US    5000U                         /* 5 ms stall step */
#define NP05J_RNG_NO_ENTROPY_MAX_WAIT    12U                           /* 60 ms max (> ~33 ms Gunyah window) */

/* ARM DEN0022D Table 14 & Linux include/uapi/linux/psci.h:
 *   0x8400000E = PSCI_0_2_FN(14) = PSCI_1_0_FN_SYSTEM_SUSPEND (DO NOT CALL FOR OSI!)
 *   0x8400000F = PSCI_0_2_FN(15) = PSCI_1_0_FN_SET_SUSPEND_MODE (OSI = 1) */
#define NP05J_PSCI_FN_CPU_SUSPEND64      0xC4000001ULL
#define NP05J_PSCI_FN_SET_SUSPEND_MODE   0x8400000FULL
#define NP05J_PSCI_SUSPEND_MODE_OSI      1ULL

#define NP05J_PSCI_OSI_STATUS_VERSION    1U
#define NP05J_PSCI_OSI_FLAG_ATTEMPTED    (1U << 0)
#define NP05J_PSCI_OSI_FLAG_ENABLED      (1U << 1)
#define NP05J_PSCI_OSI_FLAG_FEAT_OSI_BIT (1U << 2)
#define NP05J_PSCI_OSI_FLAG_SETMODE_SUP  (1U << 3)

_Static_assert (NP05J_PSCI_FN_SET_SUSPEND_MODE == 0x8400000FULL, "PSCI_SET_SUSPEND_MODE must be 0x8400000F (FN 15), NEVER 0x8400000E (SYSTEM_SUSPEND)!");
NP05J_SMC_STATIC_ASSERT_ALLOWED (NP05J_SMC_PSCI_FEATURES);
NP05J_SMC_STATIC_ASSERT_ALLOWED (NP05J_PSCI_FN_SET_SUSPEND_MODE);

/* Vendor GUID for runtime UEFI variable L"Np05jPsciOsiStatus":
 * {87504F53-4950-4353-9B3E-050500008750} ("8750 OSIPCS ...") */
STATIC CONST EFI_GUID  mNp05jPsciOsiStatusGuid = {
  0x87504F53U, 0x4950U, 0x4353U,
  { 0x9BU, 0x3EU, 0x05U, 0x05U, 0x00U, 0x00U, 0x87U, 0x50U }
};

#pragma pack(push, 1)
typedef struct {
  UINT32  Version;
  UINT32  Size;
  INT32   FeatCpuSuspend;
  INT32   FeatSetSuspMode;
  INT32   SetModeRc;
  UINT32  Flags;
} NP05J_PSCI_OSI_STATUS;
#pragma pack(pop)

STATIC EFI_EVENT  mBeforeExitBootServicesEvent = NULL;
STATIC BOOLEAN    mPsciOsiDone                 = FALSE;

/**
  Single-core BSP callback invoked right before ExitBootServices.
  Queries PSCI_FEATURES(CPU_SUSPEND64, PSCI_SET_SUSPEND_MODE) via Np05jSmcCallPsci,
  switches EL3/EL2 PSCI into OS-Initiated (OSI = 1) suspend mode if supported,
  logs the exact SMC returns, and publishes L"Np05jPsciOsiStatus" as a volatile
  BS+RT UEFI variable readable from Windows.
**/
STATIC
VOID
EFIAPI
Np05jPsciOsiOnBeforeExitBootServices (
  IN EFI_EVENT  Event,
  IN VOID       *Context
  )
{
  ARM_SMC_ARGS           Args;
  NP05J_PSCI_OSI_STATUS  OsiStatus;

  (VOID)Event;
  (VOID)Context;

  if (mPsciOsiDone) {
    return;
  }
  mPsciOsiDone = TRUE;

  ZeroMem (&OsiStatus, sizeof (OsiStatus));
  OsiStatus.Version         = NP05J_PSCI_OSI_STATUS_VERSION;
  OsiStatus.Size            = (UINT32)sizeof (OsiStatus);
  OsiStatus.FeatCpuSuspend  = -1;
  OsiStatus.FeatSetSuspMode = -1;
  OsiStatus.SetModeRc       = -1;

  ZeroMem (&Args, sizeof (Args));
  Args.Arg0 = NP05J_SMC_PSCI_FEATURES;
  Args.Arg1 = NP05J_PSCI_FN_CPU_SUSPEND64;
  if (!EFI_ERROR (Np05jSmcCallPsci (&Args))) {
    OsiStatus.FeatCpuSuspend = (INT32)Args.Arg0;
    if ((OsiStatus.FeatCpuSuspend >= 0) && ((OsiStatus.FeatCpuSuspend & 1) != 0)) {
      OsiStatus.Flags |= NP05J_PSCI_OSI_FLAG_FEAT_OSI_BIT;
    }
  }

  ZeroMem (&Args, sizeof (Args));
  Args.Arg0 = NP05J_SMC_PSCI_FEATURES;
  Args.Arg1 = NP05J_PSCI_FN_SET_SUSPEND_MODE;
  if (!EFI_ERROR (Np05jSmcCallPsci (&Args))) {
    OsiStatus.FeatSetSuspMode = (INT32)Args.Arg0;
    if (OsiStatus.FeatSetSuspMode >= 0) {
      OsiStatus.Flags |= NP05J_PSCI_OSI_FLAG_SETMODE_SUP;
    }
  }

  if ((OsiStatus.FeatSetSuspMode == 0) &&
      ((OsiStatus.Flags & NP05J_PSCI_OSI_FLAG_FEAT_OSI_BIT) != 0U))
  {
    ZeroMem (&Args, sizeof (Args));
    Args.Arg0 = NP05J_PSCI_FN_SET_SUSPEND_MODE;
    Args.Arg1 = NP05J_PSCI_SUSPEND_MODE_OSI;
    if (!EFI_ERROR (Np05jSmcCallPsci (&Args))) {
      OsiStatus.SetModeRc = (INT32)Args.Arg0;
      OsiStatus.Flags    |= NP05J_PSCI_OSI_FLAG_ATTEMPTED;
      if (OsiStatus.SetModeRc == 0) {
        OsiStatus.Flags |= NP05J_PSCI_OSI_FLAG_ENABLED;
      }
    }
  }

  DEBUG ((
    DEBUG_INFO,
    "[Np05jPsciOsi] FeatSusp=0x%x FeatSet=%d SetOsi=%d Flg=0x%x\n",
    (UINT32)OsiStatus.FeatCpuSuspend,
    OsiStatus.FeatSetSuspMode,
    OsiStatus.SetModeRc,
    OsiStatus.Flags
    ));

  if ((gRT != NULL) && (gRT->SetVariable != NULL)) {
    (VOID)gRT->SetVariable (
                 L"Np05jPsciOsiStatus",
                 (EFI_GUID *)&mNp05jPsciOsiStatusGuid,
                 EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS,
                 sizeof (OsiStatus),
                 &OsiStatus
                 );
  }
}

/**
  Returns information about supported RNG algorithms.
  First entry (gEfiRngAlgorithmRaw) is the default algorithm when RNGAlgorithm == NULL.
**/
STATIC
EFI_STATUS
EFIAPI
Np05jRngGetInfo (
  IN     EFI_RNG_PROTOCOL   *This,
  IN OUT UINTN              *RNGAlgorithmListSize,
  OUT    EFI_RNG_ALGORITHM  *RNGAlgorithmList
  )
{
  CONST UINTN  RequiredSize = 2U * sizeof (EFI_RNG_ALGORITHM);

  if ((This == NULL) || (RNGAlgorithmListSize == NULL)) {
    return EFI_INVALID_PARAMETER;
  }

  if (*RNGAlgorithmListSize < RequiredSize) {
    *RNGAlgorithmListSize = RequiredSize;
    return EFI_BUFFER_TOO_SMALL;
  }

  if (RNGAlgorithmList == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  CopyGuid (&RNGAlgorithmList[0], &gEfiRngAlgorithmRaw);
  CopyGuid (&RNGAlgorithmList[1], &gEfiRngAlgorithmSp80090Ctr256Guid);
  *RNGAlgorithmListSize = RequiredSize;
  return EFI_SUCCESS;
}

/**
  Produces hardware-backed random bytes via Gunyah EL2 ARM TRNG_RND64 (0xC4000053).
  Supports NULL (default = Raw), gEfiRngAlgorithmRaw, and gEfiRngAlgorithmSp80090Ctr256Guid.
**/
STATIC
EFI_STATUS
EFIAPI
Np05jRngGetRng (
  IN  EFI_RNG_PROTOCOL   *This,
  IN  EFI_RNG_ALGORITHM  *RNGAlgorithm OPTIONAL,
  IN  UINTN               RNGValueLength,
  OUT UINT8              *RNGValue
  )
{
  UINTN       Offset;
  UINTN       ChunkBytes;
  UINT64      EntropyWords[3];
  EFI_STATUS  Status;
  UINT32      WaitAttempt;

  if ((This == NULL) || (RNGValue == NULL) || (RNGValueLength == 0U)) {
    return EFI_INVALID_PARAMETER;
  }

  if (RNGAlgorithm != NULL) {
    if (!CompareGuid (RNGAlgorithm, &gEfiRngAlgorithmRaw) &&
        !CompareGuid (RNGAlgorithm, &gEfiRngAlgorithmSp80090Ctr256Guid))
    {
      return EFI_UNSUPPORTED;
    }
  }

  Offset = 0U;
  while (Offset < RNGValueLength) {
    ChunkBytes = RNGValueLength - Offset;
    if (ChunkBytes > NP05J_RNG_MAX_BYTES_PER_CALL) {
      ChunkBytes = NP05J_RNG_MAX_BYTES_PER_CALL;
    }

    Status = EFI_NOT_READY;
    for (WaitAttempt = 0U; WaitAttempt <= NP05J_RNG_NO_ENTROPY_MAX_WAIT; WaitAttempt++) {
      Status = Np05jSmcTrngRnd64 (ChunkBytes * 8U, EntropyWords);
      if (Status != EFI_NOT_READY) {
        break;
      }
      if ((WaitAttempt < NP05J_RNG_NO_ENTROPY_MAX_WAIT) &&
          (gBS != NULL) && (gBS->Stall != NULL))
      {
        gBS->Stall (NP05J_RNG_NO_ENTROPY_STALL_US);
      }
    }

    if (EFI_ERROR (Status)) {
      ZeroMem (EntropyWords, sizeof (EntropyWords));
      ZeroMem (RNGValue, RNGValueLength);
      return Status;
    }

    CopyMem (RNGValue + Offset, EntropyWords, ChunkBytes);
    ZeroMem (EntropyWords, sizeof (EntropyWords));
    Offset += ChunkBytes;
  }

  return EFI_SUCCESS;
}

STATIC EFI_RNG_PROTOCOL  mNp05jRngProtocol = {
  Np05jRngGetInfo,
  Np05jRngGetRng
};

/**
  Driver entry point: safely probe ARM TRNG_VERSION and TRNG_FEATURES(0xC4000053)
  and install gEfiRngProtocolGuid only if hardware TRNG is confirmed available.
**/
EFI_STATUS
EFIAPI
Np05jRngDxeEntry (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  EFI_STATUS  Status;
  EFI_STATUS  OsiEvtStatus;
  UINT32      Version;
  INT32       FeatStatus;
  UINT32      Uuid[4];
  EFI_HANDLE  Handle;

  (VOID)ImageHandle;
  (VOID)SystemTable;

  OsiEvtStatus = gBS->CreateEventEx (
                        EVT_NOTIFY_SIGNAL,
                        TPL_CALLBACK,
                        Np05jPsciOsiOnBeforeExitBootServices,
                        NULL,
                        &gEfiEventBeforeExitBootServicesGuid,
                        &mBeforeExitBootServicesEvent
                        );
  if (EFI_ERROR (OsiEvtStatus)) {
    DEBUG ((DEBUG_WARN, "[Np05jPsciOsi] CreateEventEx failed: %r\n", OsiEvtStatus));
  }

  Version = 0U;
  Status  = Np05jSmcTrngVersion (&Version);
  if (EFI_ERROR (Status) || (Version < NP05J_TRNG_MIN_VERSION_1_0)) {
    DEBUG ((
      DEBUG_WARN,
      "[Np05jRngDxe] ARM TRNG absent or unsupported (Status=%r, Ver=0x%08x); failing closed.\n",
      Status,
      Version
      ));
    return EFI_ERROR (OsiEvtStatus) ? EFI_UNSUPPORTED : EFI_SUCCESS;
  }

  FeatStatus = NP05J_TRNG_STATUS_NOT_SUPPORTED;
  Status     = Np05jSmcTrngFeatures ((UINT32)NP05J_SMC_TRNG_RND64, &FeatStatus);
  if (EFI_ERROR (Status) || (FeatStatus < 0)) {
    DEBUG ((
      DEBUG_WARN,
      "[Np05jRngDxe] ARM TRNG_RND64 (0xC4000053) unsupported (Status=%r, Feat=%d); failing closed.\n",
      Status,
      FeatStatus
      ));
    return EFI_ERROR (OsiEvtStatus) ? EFI_UNSUPPORTED : EFI_SUCCESS;
  }

  ZeroMem (Uuid, sizeof (Uuid));
  if (!EFI_ERROR (Np05jSmcTrngGetUuid (Uuid))) {
    DEBUG ((
      DEBUG_INFO,
      "[Np05jRngDxe] ARM TRNG v%u.%u online (UUID=%08x-%08x-%08x-%08x, 192b/call)\n",
      (Version >> 16) & 0x7FFFU,
      Version & 0xFFFFU,
      Uuid[0],
      Uuid[1],
      Uuid[2],
      Uuid[3]
      ));
  } else {
    DEBUG ((
      DEBUG_INFO,
      "[Np05jRngDxe] ARM TRNG v%u.%u online (192b/call)\n",
      (Version >> 16) & 0x7FFFU,
      Version & 0xFFFFU
      ));
  }

  Handle = NULL;
  Status = gBS->InstallMultipleProtocolInterfaces (
                  &Handle,
                  &gEfiRngProtocolGuid,
                  &mNp05jRngProtocol,
                  NULL
                  );
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "[Np05jRngDxe] InstallMultipleProtocolInterfaces failed: %r\n", Status));
    return Status;
  }

  return EFI_SUCCESS;
}
