/** @file
  Np05jSmcCore.c — Core SMCCC v1.2 / Glymur-ScmDxe-Style Guarded SMC Engine.

  Zero Boot Services dependencies: safe for DXE, Runtime (when linked without
  Np05jScmProtocol), and Linux host unit tests (-DNP05J_HOST_TEST).

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Library/Np05jSmcLib.h>

#ifdef NP05J_HOST_TEST
  #include <string.h>

  STATIC NP05J_SMC_HOST_HANDLER  mHostSmcHandler = NULL;
  STATIC VOID                   *mHostSmcContext = NULL;
  STATIC NP05J_SMC_HOST_STATS    mHostStats;

  VOID
  Np05jSmcHostSetHandler (
    IN NP05J_SMC_HOST_HANDLER  Handler,
    IN VOID                   *Context
    )
  {
    mHostSmcHandler = Handler;
    mHostSmcContext = Context;
  }

  VOID
  Np05jSmcHostResetStats (
    VOID
    )
  {
    memset (&mHostStats, 0, sizeof (mHostStats));
  }

  CONST NP05J_SMC_HOST_STATS *
  Np05jSmcHostGetStats (
    VOID
    )
  {
    return &mHostStats;
  }

  STATIC VOID
  SmcZeroMem (
    OUT VOID   *Buf,
    IN  UINTN   Size
    )
  {
    memset (Buf, 0, Size);
  }

  STATIC VOID
  SmcFullBarrier (
    VOID
    )
  {
    mHostStats.BarrierCount++;
  }

  STATIC VOID
  SmcWriteBack (
    IN VOID   *Buf,
    IN UINTN   Size
    )
  {
    mHostStats.WbBeforeCount++;
    mHostStats.LastBuf     = Buf;
    mHostStats.LastBufSize = Size;
  }

  STATIC VOID
  SmcWriteBackInvalidate (
    IN VOID   *Buf,
    IN UINTN   Size
    )
  {
    mHostStats.WbInvBeforeCount++;
    mHostStats.LastBuf     = Buf;
    mHostStats.LastBufSize = Size;
  }

  STATIC VOID
  SmcInvalidate (
    IN VOID   *Buf,
    IN UINTN   Size
    )
  {
    mHostStats.InvAfterCount++;
    mHostStats.LastBuf     = Buf;
    mHostStats.LastBufSize = Size;
  }

  STATIC VOID
  SmcInvokeLowLevel (
    IN OUT ARM_SMC_ARGS  *Args
    )
  {
    mHostStats.SmcInvokeCount++;
    if (mHostSmcHandler != NULL) {
      mHostSmcHandler (Args, mHostSmcContext);
    } else {
      Args->Arg0 = (UINTN)-1;
    }
  }
#else
  #include <Library/ArmLib.h>
  #include <Library/BaseMemoryLib.h>
  #include <Library/CacheMaintenanceLib.h>
  #include <Library/DebugLib.h>

  STATIC VOID
  SmcZeroMem (
    OUT VOID   *Buf,
    IN  UINTN   Size
    )
  {
    ZeroMem (Buf, Size);
  }

  STATIC VOID
  SmcFullBarrier (
    VOID
    )
  {
    ArmDataSynchronizationBarrier ();
    ArmInstructionSynchronizationBarrier ();
  }

  STATIC VOID
  SmcWriteBack (
    IN VOID   *Buf,
    IN UINTN   Size
    )
  {
    WriteBackDataCacheRange (Buf, Size);
  }

  STATIC VOID
  SmcWriteBackInvalidate (
    IN VOID   *Buf,
    IN UINTN   Size
    )
  {
    WriteBackInvalidateDataCacheRange (Buf, Size);
  }

  STATIC VOID
  SmcInvalidate (
    IN VOID   *Buf,
    IN UINTN   Size
    )
  {
    InvalidateDataCacheRange (Buf, Size);
  }

  STATIC VOID
  SmcInvokeLowLevel (
    IN OUT ARM_SMC_ARGS  *Args
    )
  {
    ArmCallSmc (Args);
  }
#endif

BOOLEAN
EFIAPI
Np05jSmcIsDenied (
  IN UINT64  SmcId
  )
{
  return NP05J_SMC_IS_DENIED_CONST (SmcId) ? TRUE : FALSE;
}

EFI_STATUS
EFIAPI
Np05jSmcCallEx (
  IN OUT ARM_SMC_ARGS  *Args,
  IN     UINT32         Flags,
  IN     UINT32         MaxRetries,
  OUT    UINT32        *OutRetries OPTIONAL
  )
{
  UINT32  Cap;
  UINT32  Attempt;
  UINT64  OriginalFnId;

  if (OutRetries != NULL) {
    *OutRetries = 0U;
  }

  if (Args == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  OriginalFnId = (UINT64)Args->Arg0;
  if (Np05jSmcIsDenied (OriginalFnId)) {
#ifndef NP05J_HOST_TEST
    DEBUG ((DEBUG_ERROR, "[Np05jSmcLib] BLOCKED denied SMC ID 0x%llx!\n", (unsigned long long)OriginalFnId));
#endif
    Args->Arg0 = (UINTN)(INTN)-1;
    return EFI_ACCESS_DENIED;
  }

  if ((Flags & NP05J_SMC_FLAG_ZERO_UNUSED_REGS) != 0U) {
    Args->Arg8  = 0U;
    Args->Arg9  = 0U;
    Args->Arg10 = 0U;
    Args->Arg11 = 0U;
    Args->Arg12 = 0U;
    Args->Arg13 = 0U;
    Args->Arg14 = 0U;
    Args->Arg15 = 0U;
    Args->Arg16 = 0U;
    Args->Arg17 = 0U;
  }

  Cap = 0U;
  if ((Flags & NP05J_SMC_FLAG_RETRY_INTERRUPTED) != 0U) {
    Cap = (MaxRetries == 0U) ? NP05J_SMC_DEFAULT_MAX_RETRIES : MaxRetries;
  }

  if ((Flags & NP05J_SMC_FLAG_BARRIER) != 0U) {
    SmcFullBarrier ();
  }

  for (Attempt = 0U; ; Attempt++) {
    /* Glymur ScmDxe SMCCC v1.2 rule: ALWAYS clear x7 = 0 immediately before smc #0 */
    Args->Arg7 = 0U;
    SmcInvokeLowLevel (Args);

    if ((Flags & NP05J_SMC_FLAG_RETRY_INTERRUPTED) == 0U) {
      break;
    }

    /* Qualcomm QSEE / QHEE interrupted return convention: (INT32)w0 > 0 means retry.
     * Note: On Qualcomm SMC retry, the interrupted state stays in x0..x6 (just like
     * Glymur ScmDxe 0x1610: mov x7,#0; smc #0; cmp w0,#0; b.gt 0x1610). */
    if ((INT32)(UINT32)Args->Arg0 <= 0) {
      break;
    }

    if (Attempt >= Cap) {
      if ((Flags & NP05J_SMC_FLAG_BARRIER) != 0U) {
        SmcFullBarrier ();
      }
      if (OutRetries != NULL) {
        *OutRetries = Attempt;
      }
#ifndef NP05J_HOST_TEST
      DEBUG ((
        DEBUG_WARN,
        "[Np05jSmcLib] SMC 0x%llx retry cap (%u) exhausted (last w0=%d)\n",
        (unsigned long long)OriginalFnId,
        Cap,
        (INT32)(UINT32)Args->Arg0
        ));
#endif
      return EFI_TIMEOUT;
    }
  }

  if ((Flags & NP05J_SMC_FLAG_BARRIER) != 0U) {
    SmcFullBarrier ();
  }

  if (OutRetries != NULL) {
    *OutRetries = Attempt;
  }

  return EFI_SUCCESS;
}

EFI_STATUS
EFIAPI
Np05jSmcCallQcom (
  IN OUT ARM_SMC_ARGS  *Args,
  OUT    UINT32        *OutRetries OPTIONAL
  )
{
  return Np05jSmcCallEx (
           Args,
           NP05J_SMC_FLAG_QCOM_DEFAULT,
           NP05J_SMC_DEFAULT_MAX_RETRIES,
           OutRetries
           );
}

EFI_STATUS
EFIAPI
Np05jSmcCallPsci (
  IN OUT ARM_SMC_ARGS  *Args
  )
{
  return Np05jSmcCallEx (
           Args,
           NP05J_SMC_FLAG_PSCI_DEFAULT,
           0U,
           NULL
           );
}

EFI_STATUS
EFIAPI
Np05jSmcCallWithBuffer (
  IN OUT ARM_SMC_ARGS  *Args,
  IN     UINT32         Flags,
  IN     VOID          *Buffer OPTIONAL,
  IN     UINTN          BufferSize,
  IN     UINT32         CacheOps,
  OUT    UINT32        *OutRetries OPTIONAL
  )
{
  EFI_STATUS  Status;

  if (Args == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  /* Reject denied IDs before performing unnecessary cache maintenance */
  if (Np05jSmcIsDenied ((UINT64)Args->Arg0)) {
    Args->Arg0 = (UINTN)(INTN)-1;
    if (OutRetries != NULL) {
      *OutRetries = 0U;
    }
    return EFI_ACCESS_DENIED;
  }

  if ((Buffer != NULL) && (BufferSize > 0U)) {
    if ((CacheOps & NP05J_SMC_CACHE_WBINV_BEFORE) != 0U) {
      SmcWriteBackInvalidate (Buffer, BufferSize);
    } else if ((CacheOps & NP05J_SMC_CACHE_WB_BEFORE) != 0U) {
      SmcWriteBack (Buffer, BufferSize);
    }
  }

  Status = Np05jSmcCallEx (Args, Flags, NP05J_SMC_DEFAULT_MAX_RETRIES, OutRetries);

  if ((Buffer != NULL) && (BufferSize > 0U) && ((CacheOps & NP05J_SMC_CACHE_INV_AFTER) != 0U)) {
    SmcInvalidate (Buffer, BufferSize);
    if ((Flags & NP05J_SMC_FLAG_BARRIER) != 0U) {
      SmcFullBarrier ();
    }
  }

  return Status;
}

/* ============================================================================
 * ARM DEN0098 Firmware TRNG v1.0 Single-Shot Wrappers
 * ============================================================================ */

STATIC
EFI_STATUS
TrngStatusToEfiStatus (
  IN INT64  TrngRet
  )
{
  if (TrngRet == (INT64)NP05J_TRNG_STATUS_SUCCESS) {
    return EFI_SUCCESS;
  }
  if (TrngRet == (INT64)NP05J_TRNG_STATUS_NOT_SUPPORTED) {
    return EFI_UNSUPPORTED;
  }
  if (TrngRet == (INT64)NP05J_TRNG_STATUS_INVALID_PARAM) {
    return EFI_INVALID_PARAMETER;
  }
  if (TrngRet == (INT64)NP05J_TRNG_STATUS_NO_ENTROPY) {
    return EFI_NOT_READY;
  }
  return EFI_DEVICE_ERROR;
}

EFI_STATUS
EFIAPI
Np05jSmcTrngVersion (
  OUT UINT32  *OutVersion
  )
{
  ARM_SMC_ARGS  Args;
  EFI_STATUS    Status;
  INT32         Version;

  NP05J_SMC_STATIC_ASSERT_ALLOWED (NP05J_SMC_TRNG_VERSION);

  if (OutVersion == NULL) {
    return EFI_INVALID_PARAMETER;
  }
  *OutVersion = 0U;

  SmcZeroMem (&Args, sizeof (Args));
  Args.Arg0 = (UINTN)NP05J_SMC_TRNG_VERSION;

  Status = Np05jSmcCallEx (&Args, NP05J_SMC_FLAG_PSCI_DEFAULT, 0U, NULL);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  Version = (INT32)(UINT32)Args.Arg0;
  if (Version < 0) {
    return TrngStatusToEfiStatus ((INT64)Version);
  }

  *OutVersion = (UINT32)Version;
  return EFI_SUCCESS;
}

EFI_STATUS
EFIAPI
Np05jSmcTrngFeatures (
  IN  UINT32   TrngFuncId,
  OUT INT32   *OutStatus OPTIONAL
  )
{
  ARM_SMC_ARGS  Args;
  EFI_STATUS    Status;
  INT32         Ret;

  NP05J_SMC_STATIC_ASSERT_ALLOWED (NP05J_SMC_TRNG_FEATURES);

  if (OutStatus != NULL) {
    *OutStatus = NP05J_TRNG_STATUS_NOT_SUPPORTED;
  }

  SmcZeroMem (&Args, sizeof (Args));
  Args.Arg0 = (UINTN)NP05J_SMC_TRNG_FEATURES;
  Args.Arg1 = (UINTN)TrngFuncId;

  Status = Np05jSmcCallEx (&Args, NP05J_SMC_FLAG_PSCI_DEFAULT, 0U, NULL);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  Ret = (INT32)(UINT32)Args.Arg0;
  if (OutStatus != NULL) {
    *OutStatus = Ret;
  }

  if (Ret < 0) {
    return TrngStatusToEfiStatus ((INT64)Ret);
  }
  return EFI_SUCCESS;
}

EFI_STATUS
EFIAPI
Np05jSmcTrngGetUuid (
  OUT UINT32  OutUuid[4]
  )
{
  ARM_SMC_ARGS  Args;
  EFI_STATUS    Status;

  NP05J_SMC_STATIC_ASSERT_ALLOWED (NP05J_SMC_TRNG_GET_UUID);

  if (OutUuid == NULL) {
    return EFI_INVALID_PARAMETER;
  }
  SmcZeroMem (OutUuid, sizeof (UINT32) * 4U);

  SmcZeroMem (&Args, sizeof (Args));
  Args.Arg0 = (UINTN)NP05J_SMC_TRNG_GET_UUID;

  Status = Np05jSmcCallEx (&Args, NP05J_SMC_FLAG_PSCI_DEFAULT, 0U, NULL);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  if ((INT32)(UINT32)Args.Arg0 == NP05J_TRNG_STATUS_NOT_SUPPORTED) {
    return EFI_UNSUPPORTED;
  }

  OutUuid[0] = (UINT32)Args.Arg0;
  OutUuid[1] = (UINT32)Args.Arg1;
  OutUuid[2] = (UINT32)Args.Arg2;
  OutUuid[3] = (UINT32)Args.Arg3;
  return EFI_SUCCESS;
}

EFI_STATUS
EFIAPI
Np05jSmcTrngRnd32 (
  IN  UINT32  Bits,
  OUT UINT32  Out[3]
  )
{
  ARM_SMC_ARGS  Args;
  EFI_STATUS    Status;
  INT32         Ret;

  NP05J_SMC_STATIC_ASSERT_ALLOWED (NP05J_SMC_TRNG_RND32);

  if (Out != NULL) {
    SmcZeroMem (Out, sizeof (UINT32) * 3U);
  }
  if ((Out == NULL) || (Bits == 0U) || (Bits > NP05J_TRNG_MAX_BITS_32)) {
    return EFI_INVALID_PARAMETER;
  }

  SmcZeroMem (&Args, sizeof (Args));
  Args.Arg0 = (UINTN)NP05J_SMC_TRNG_RND32;
  Args.Arg1 = (UINTN)Bits;

  Status = Np05jSmcCallEx (&Args, NP05J_SMC_FLAG_PSCI_DEFAULT, 0U, NULL);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  Ret = (INT32)(UINT32)Args.Arg0;
  if (Ret != NP05J_TRNG_STATUS_SUCCESS) {
    return TrngStatusToEfiStatus ((INT64)Ret);
  }

  /* ARM DEN0098 & retail CD_BTIMM.BIN @ 0x047b84: x3=lowest bits, x2=mid, x1=highest */
  Out[0] = (UINT32)Args.Arg3;
  Out[1] = (UINT32)Args.Arg2;
  Out[2] = (UINT32)Args.Arg1;
  return EFI_SUCCESS;
}

EFI_STATUS
EFIAPI
Np05jSmcTrngRnd64 (
  IN  UINTN   Bits,
  OUT UINT64  Out[3]
  )
{
  ARM_SMC_ARGS  Args;
  EFI_STATUS    Status;
  INT64         Ret;

  NP05J_SMC_STATIC_ASSERT_ALLOWED (NP05J_SMC_TRNG_RND64);

  if (Out != NULL) {
    SmcZeroMem (Out, sizeof (UINT64) * 3U);
  }
  if ((Out == NULL) || (Bits == 0U) || (Bits > (UINTN)NP05J_TRNG_MAX_BITS_64)) {
    return EFI_INVALID_PARAMETER;
  }

  SmcZeroMem (&Args, sizeof (Args));
  Args.Arg0 = (UINTN)NP05J_SMC_TRNG_RND64;
  Args.Arg1 = Bits;

  Status = Np05jSmcCallEx (&Args, NP05J_SMC_FLAG_PSCI_DEFAULT, 0U, NULL);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  Ret = (INT64)Args.Arg0;
  if (Ret != (INT64)NP05J_TRNG_STATUS_SUCCESS) {
    return TrngStatusToEfiStatus (Ret);
  }

  /* ARM DEN0098 & retail CD_BTIMM.BIN @ 0x047b84: x3=bits[63:0], x2=bits[127:64], x1=bits[191:128] */
  Out[0] = (UINT64)Args.Arg3;
  Out[1] = (UINT64)Args.Arg2;
  Out[2] = (UINT64)Args.Arg1;
  return EFI_SUCCESS;
}
