/* Host unit test for Np05jSmcLib (Np05jSmcCore.c + Np05jSmcLib.h).
 * Verifies:
 *   1. Compile-time + runtime deny-list:
 *      - Legacy blocks: 0, >32-bit, *3000922 (0x03/43/83/C3), 0x02000101, 0x02000108,
 *        0x02000501/502, 0x02000801..803, 0x02000C01..C05
 *      - Phase 1 additions: 0x02000121 (one-way TZ lockout), Gunyah L1 blocklist
 *        (0x02001902, 0x02001905, 0x02001C01, 0x02001C02, 0x0200FD4D), and
 *        0x02001C06 (TZ HYP-only) across 0x02/0x42/0x82/0xC2 encodings
 *   2. Allowed SMCs (PSCI + TRNG + Qualcomm HYP_ASSIGN 0x42000C16 + HYP_BOOT_INFO + PAS + INFO)
 *   3. Forced x7 = 0 and Arg8..Arg17 = 0 enforcement (even with dirty inputs & across retries)
 *   4. Bounded QSEE_SMC_INTERRUPTED (w0 > 0) retry loop: 0, 1, 5, 64 retries pass; 65 -> EFI_TIMEOUT
 *   5. PSCI single-shot (never retries positive feature bitmask like +1 or +3)
 *   6. ARM DEN0098 TRNG wrappers (VERSION, FEATURES, GET_UUID, RND32, RND64):
 *      - Single-shot (never retries positive VERSION 0x10000 or UUID word)
 *      - Forced x7 = 0 and Arg8..Arg17 = 0
 *      - DEN0098 / retail CD_BTIMM.BIN 0x047b84 register order (Out[0]=x3, Out[1]=x2, Out[2]=x1)
 *      - Error mapping: -1 -> EFI_UNSUPPORTED, -2 -> EFI_INVALID_PARAMETER, -3 -> EFI_NOT_READY
 *      - Bounds & NULL checks (Bits == 0, >96 for RND32, >192 for RND64, NULL output)
 *   7. Buffer cache maintenance + barrier sequencing (WB/WBINV before, INV after, skipped on deny)
 */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include <Library/Np05jSmcLib.h>

/* Compile-time assertions on sanctioned calls */
NP05J_SMC_STATIC_ASSERT_ALLOWED (NP05J_SMC_PSCI_FEATURES);
NP05J_SMC_STATIC_ASSERT_ALLOWED (NP05J_SMC_PSCI_SYSTEM_OFF);
NP05J_SMC_STATIC_ASSERT_ALLOWED (NP05J_SMC_PSCI_SYSTEM_RESET);
NP05J_SMC_STATIC_ASSERT_ALLOWED (NP05J_SMC_PSCI_SYSTEM_RESET2);
NP05J_SMC_STATIC_ASSERT_ALLOWED (NP05J_SMC_TRNG_VERSION);
NP05J_SMC_STATIC_ASSERT_ALLOWED (NP05J_SMC_TRNG_FEATURES);
NP05J_SMC_STATIC_ASSERT_ALLOWED (NP05J_SMC_TRNG_GET_UUID);
NP05J_SMC_STATIC_ASSERT_ALLOWED (NP05J_SMC_TRNG_RND32);
NP05J_SMC_STATIC_ASSERT_ALLOWED (NP05J_SMC_TRNG_RND64);
NP05J_SMC_STATIC_ASSERT_ALLOWED (0x42000601ULL);
NP05J_SMC_STATIC_ASSERT_ALLOWED (0x42000C16ULL);
NP05J_SMC_STATIC_ASSERT_ALLOWED (NP05J_SCM_MEM_PROT_ASSIGN_ID);
NP05J_SMC_STATIC_ASSERT_ALLOWED (NP05J_SCM_HYP_GET_BOOT_INFO_ID);
NP05J_SMC_STATIC_ASSERT_ALLOWED (0x02000201ULL);
NP05J_SMC_STATIC_ASSERT_ALLOWED (0x02000205ULL);
NP05J_SMC_STATIC_ASSERT_ALLOWED (0x42000207ULL);
NP05J_SMC_STATIC_ASSERT_ALLOWED (0x4200021CULL);

/* Compile-time verification that newly added deny-list entries evaluate TRUE */
_Static_assert (NP05J_SMC_IS_DENIED_CONST (0x02000121ULL), "0x02000121 must be denied");
_Static_assert (NP05J_SMC_IS_DENIED_CONST (0x42000121ULL), "0x42000121 must be denied");
_Static_assert (NP05J_SMC_IS_DENIED_CONST (0x02001902ULL), "0x02001902 must be denied");
_Static_assert (NP05J_SMC_IS_DENIED_CONST (0x42001905ULL), "0x42001905 must be denied");
_Static_assert (NP05J_SMC_IS_DENIED_CONST (0x02001C01ULL), "0x02001C01 must be denied");
_Static_assert (NP05J_SMC_IS_DENIED_CONST (0x42001C02ULL), "0x42001C02 must be denied");
_Static_assert (NP05J_SMC_IS_DENIED_CONST (0xC2001C06ULL), "0xC2001C06 must be denied");
_Static_assert (NP05J_SMC_IS_DENIED_CONST (0x4200FD4DULL), "0x4200FD4D must be denied");
_Static_assert (NP05J_SMC_IS_DENIED_CONST (0x03000922ULL), "0x03000922 must be denied");

typedef struct {
  UINT32  InterruptsRemaining;
  INT64   FinalReturnX0;
  UINTN   ReturnX1;
  UINTN   ReturnX2;
  UINTN   ReturnX3;
  UINTN   LastArg0;
  UINTN   LastArg1;
  BOOLEAN SawNonZeroX7;
  BOOLEAN SawNonZeroX8To17;
  UINT32  CallCount;
} MOCK_CTX;

static void MockSmcHandler (ARM_SMC_ARGS *Args, void *CtxPtr)
{
  MOCK_CTX *Ctx = (MOCK_CTX *)CtxPtr;
  Ctx->CallCount++;
  Ctx->LastArg0 = Args->Arg0;
  Ctx->LastArg1 = Args->Arg1;

  if (Args->Arg7 != 0U) {
    Ctx->SawNonZeroX7 = TRUE;
  }
  if (Args->Arg8 != 0U || Args->Arg9 != 0U || Args->Arg10 != 0U || Args->Arg11 != 0U ||
      Args->Arg12 != 0U || Args->Arg13 != 0U || Args->Arg14 != 0U || Args->Arg15 != 0U ||
      Args->Arg16 != 0U || Args->Arg17 != 0U)
  {
    Ctx->SawNonZeroX8To17 = TRUE;
  }

  /* Dirty x7 on return to prove library re-zeros x7 BEFORE next retry */
  Args->Arg7 = 0xBAD00007ULL;

  if (Ctx->InterruptsRemaining > 0U) {
    Ctx->InterruptsRemaining--;
    Args->Arg0 = 1U; /* QSEE_SMC_INTERRUPTED (> 0) */
    return;
  }

  Args->Arg0 = (UINTN)Ctx->FinalReturnX0;
  Args->Arg1 = Ctx->ReturnX1;
  Args->Arg2 = Ctx->ReturnX2;
  Args->Arg3 = Ctx->ReturnX3;
}

int main (void)
{
  /* 1. Deny-list checks (legacy + Phase 1 additions across all SiP/OEM encodings) */
  const UINT64 DeniedIds[] = {
    0ULL,
    0x100000000ULL,
    0x03000922ULL, 0x43000922ULL, 0x83000922ULL, 0xC3000922ULL,
    0x02000101ULL, 0x42000101ULL, 0x82000101ULL, 0xC2000101ULL,
    0x02000108ULL, 0x42000108ULL, 0x82000108ULL, 0xC2000108ULL,
    0x02000121ULL, 0x42000121ULL, 0x82000121ULL, 0xC2000121ULL,
    0x02000501ULL, 0x42000501ULL,
    0x02000502ULL, 0xC2000502ULL,
    0x02000801ULL, 0x02000802ULL, 0x02000803ULL, 0xC2000802ULL,
    0x02000C01ULL, 0x02000C02ULL, 0x02000C03ULL, 0x02000C04ULL, 0x02000C05ULL,
    0x42000C01ULL,
    0x02001902ULL, 0x42001902ULL, 0x82001902ULL, 0xC2001902ULL,
    0x02001905ULL, 0x42001905ULL,
    0x02001C01ULL, 0x42001C01ULL,
    0x02001C02ULL, 0x42001C02ULL,
    0x02001C06ULL, 0x42001C06ULL, 0xC2001C06ULL,
    0x0200FD4DULL, 0x4200FD4DULL, 0xC200FD4DULL
  };
  MOCK_CTX Ctx;
  memset (&Ctx, 0, sizeof (Ctx));
  Np05jSmcHostSetHandler (MockSmcHandler, &Ctx);
  Np05jSmcHostResetStats ();

  for (size_t i = 0; i < sizeof (DeniedIds) / sizeof (DeniedIds[0]); i++) {
    ARM_SMC_ARGS Args;
    UINT32 Retries = 99U;
    UINT8 DummyBuf[64];
    memset (&Args, 0, sizeof (Args));
    Args.Arg0 = (UINTN)DeniedIds[i];
    assert (Np05jSmcIsDenied (DeniedIds[i]) == TRUE);
    assert (Np05jSmcCallQcom (&Args, &Retries) == EFI_ACCESS_DENIED);
    assert (Args.Arg0 == (UINTN)(INTN)-1);
    assert (Retries == 0U);

    Args.Arg0 = (UINTN)DeniedIds[i];
    assert (Np05jSmcCallWithBuffer (
              &Args,
              NP05J_SMC_FLAG_QCOM_DEFAULT,
              DummyBuf,
              sizeof (DummyBuf),
              NP05J_SMC_CACHE_WBINV_BEFORE | NP05J_SMC_CACHE_INV_AFTER,
              &Retries
              ) == EFI_ACCESS_DENIED);
  }
  assert (Ctx.CallCount == 0U);
  assert (Np05jSmcHostGetStats ()->SmcInvokeCount == 0U);
  assert (Np05jSmcHostGetStats ()->WbInvBeforeCount == 0U);
  assert (Np05jSmcHostGetStats ()->InvAfterCount == 0U);
  /* Verify read-only 0x42000601 (which queries 0x02000121 via Arg2) remains allowed */
  assert (Np05jSmcIsDenied (0x42000601ULL) == FALSE);
  printf ("[PASS] 1. Deny-list blocked all %zu dangerous/L1-blocked SMC IDs with 0 HW calls & 0 cache ops\n",
          sizeof (DeniedIds) / sizeof (DeniedIds[0]));

  /* 2. Allowed SMCs + forced x7=0 + Arg8..17=0 + retry 5 times */
  memset (&Ctx, 0, sizeof (Ctx));
  Ctx.InterruptsRemaining = 5U;
  Ctx.FinalReturnX0       = 0;
  Ctx.ReturnX1            = 0x12345678ULL;
  Np05jSmcHostResetStats ();

  ARM_SMC_ARGS Args;
  memset (&Args, 0xAA, sizeof (Args));
  Args.Arg0 = 0x42000C16ULL;
  Args.Arg1 = 0x1117ULL;
  UINT32 Retries = 0U;
  assert (Np05jSmcCallQcom (&Args, &Retries) == EFI_SUCCESS);
  assert (Retries == 5U);
  assert (Ctx.CallCount == 6U);
  assert (!Ctx.SawNonZeroX7);
  assert (!Ctx.SawNonZeroX8To17);
  assert (Args.Arg0 == 0U && Args.Arg1 == 0x12345678ULL);
  assert (Np05jSmcHostGetStats ()->BarrierCount == 2U);
  printf ("[PASS] 2. QCOM SMC retry (5x interrupted): x7=0 & x8..17=0 enforced across all 6 calls, 2 barriers\n");

  /* 3. Exact boundary: 64 retries succeeds; 65 interrupts -> EFI_TIMEOUT (bounded) */
  memset (&Ctx, 0, sizeof (Ctx));
  Ctx.InterruptsRemaining = NP05J_SMC_DEFAULT_MAX_RETRIES;
  Ctx.FinalReturnX0       = 0;
  memset (&Args, 0, sizeof (Args));
  Args.Arg0 = 0x42000C16ULL;
  assert (Np05jSmcCallQcom (&Args, &Retries) == EFI_SUCCESS);
  assert (Retries == 64U && Ctx.CallCount == 65U);
  assert (!Ctx.SawNonZeroX7);

  memset (&Ctx, 0, sizeof (Ctx));
  Ctx.InterruptsRemaining = NP05J_SMC_DEFAULT_MAX_RETRIES + 10U;
  memset (&Args, 0, sizeof (Args));
  Args.Arg0 = 0x42000C16ULL;
  assert (Np05jSmcCallQcom (&Args, &Retries) == EFI_TIMEOUT);
  assert (Retries == 64U && Ctx.CallCount == 65U);
  assert (!Ctx.SawNonZeroX7);
  printf ("[PASS] 3. Bounded retry cap verified (64 -> EFI_SUCCESS, >64 -> EFI_TIMEOUT, zero hang)\n");

  /* 4. Negative Qualcomm error (-2) returns immediately with 0 retries */
  memset (&Ctx, 0, sizeof (Ctx));
  Ctx.FinalReturnX0 = -2;
  memset (&Args, 0, sizeof (Args));
  Args.Arg0 = 0x42000C16ULL;
  assert (Np05jSmcCallQcom (&Args, &Retries) == EFI_SUCCESS);
  assert (Retries == 0U && Ctx.CallCount == 1U && (INT32)Args.Arg0 == -2);
  printf ("[PASS] 4. Negative Qualcomm error returns immediately (0 retries)\n");

  /* 5. PSCI Fast Call: positive PSCI_FEATURES (+3) must NOT retry */
  memset (&Ctx, 0, sizeof (Ctx));
  Ctx.FinalReturnX0 = 3;
  memset (&Args, 0x55, sizeof (Args));
  Args.Arg0 = NP05J_SMC_PSCI_FEATURES;
  Args.Arg1 = NP05J_SMC_PSCI_SYSTEM_RESET2;
  assert (Np05jSmcCallPsci (&Args) == EFI_SUCCESS);
  assert (Ctx.CallCount == 1U);
  assert (!Ctx.SawNonZeroX7 && !Ctx.SawNonZeroX8To17);
  assert ((INT32)Args.Arg0 == 3);
  printf ("[PASS] 5. PSCI single-shot preserves positive PSCI_FEATURES return (1 call, x7=0)\n");

  /* 6. ARM TRNG_VERSION (0x84000050): positive v1.0 (0x10000) single-shot, -1 -> EFI_UNSUPPORTED */
  memset (&Ctx, 0, sizeof (Ctx));
  Ctx.FinalReturnX0 = 0x00010000;
  UINT32 TrngVer = 0U;
  assert (Np05jSmcTrngVersion (&TrngVer) == EFI_SUCCESS);
  assert (TrngVer == 0x00010000U && Ctx.CallCount == 1U && Ctx.LastArg0 == NP05J_SMC_TRNG_VERSION);
  assert (!Ctx.SawNonZeroX7 && !Ctx.SawNonZeroX8To17);

  memset (&Ctx, 0, sizeof (Ctx));
  Ctx.FinalReturnX0 = -1;
  TrngVer = 0xDEADBEEFU;
  assert (Np05jSmcTrngVersion (&TrngVer) == EFI_UNSUPPORTED);
  assert (TrngVer == 0U && Ctx.CallCount == 1U);
  assert (Np05jSmcTrngVersion (NULL) == EFI_INVALID_PARAMETER);
  printf ("[PASS] 6. TRNG_VERSION (0x84000050) single-shot v1.0, unsupported (-1), and NULL guard verified\n");

  /* 7. ARM TRNG_FEATURES (0x84000051) */
  memset (&Ctx, 0, sizeof (Ctx));
  Ctx.FinalReturnX0 = 0;
  INT32 FeatSt = -99;
  assert (Np05jSmcTrngFeatures ((UINT32)NP05J_SMC_TRNG_RND64, &FeatSt) == EFI_SUCCESS);
  assert (FeatSt == 0 && Ctx.CallCount == 1U && Ctx.LastArg0 == NP05J_SMC_TRNG_FEATURES);
  assert (Ctx.LastArg1 == (UINTN)NP05J_SMC_TRNG_RND64 && !Ctx.SawNonZeroX7 && !Ctx.SawNonZeroX8To17);

  memset (&Ctx, 0, sizeof (Ctx));
  Ctx.FinalReturnX0 = -1;
  assert (Np05jSmcTrngFeatures (0x840000FFU, &FeatSt) == EFI_UNSUPPORTED);
  assert (FeatSt == -1 && Ctx.CallCount == 1U);
  printf ("[PASS] 7. TRNG_FEATURES (0x84000051) supported/unsupported & single-shot verified\n");

  /* 8. ARM TRNG_GET_UUID (0x84000052): exact retail NP05J Gunyah UUID layout */
  memset (&Ctx, 0, sizeof (Ctx));
  Ctx.FinalReturnX0 = 0xca4dee75ULL;
  Ctx.ReturnX1      = 0xd05fe6eaULL;
  Ctx.ReturnX2      = 0x02594497ULL;
  Ctx.ReturnX3      = 0xe82b5d76ULL;
  UINT32 Uuid[4] = { 0 };
  assert (Np05jSmcTrngGetUuid (Uuid) == EFI_SUCCESS);
  assert (Ctx.CallCount == 1U && !Ctx.SawNonZeroX7 && !Ctx.SawNonZeroX8To17);
  assert (Uuid[0] == 0xca4dee75U && Uuid[1] == 0xd05fe6eaU &&
          Uuid[2] == 0x02594497U && Uuid[3] == 0xe82b5d76U);

  memset (&Ctx, 0, sizeof (Ctx));
  Ctx.FinalReturnX0 = -1;
  assert (Np05jSmcTrngGetUuid (Uuid) == EFI_UNSUPPORTED);
  assert (Uuid[0] == 0U && Uuid[1] == 0U && Uuid[2] == 0U && Uuid[3] == 0U);
  assert (Np05jSmcTrngGetUuid (NULL) == EFI_INVALID_PARAMETER);
  printf ("[PASS] 8. TRNG_GET_UUID (0x84000052) retail UUID tuple & unsupported path verified\n");

  /* 9. ARM TRNG_RND32 (0x84000053) & TRNG_RND64 (0xC4000053): DEN0098 x3->Out[0], x2->Out[1], x1->Out[2] */
  memset (&Ctx, 0, sizeof (Ctx));
  Ctx.FinalReturnX0 = 0;
  Ctx.ReturnX1      = 0xAABBCCDDULL;
  Ctx.ReturnX2      = 0x55667788ULL;
  Ctx.ReturnX3      = 0x11223344ULL;
  UINT32 Rnd32[3] = { 0 };
  assert (Np05jSmcTrngRnd32 (96U, Rnd32) == EFI_SUCCESS);
  assert (Ctx.CallCount == 1U && Ctx.LastArg0 == NP05J_SMC_TRNG_RND32 && Ctx.LastArg1 == 96U);
  assert (!Ctx.SawNonZeroX7 && !Ctx.SawNonZeroX8To17);
  assert (Rnd32[0] == 0x11223344U && Rnd32[1] == 0x55667788U && Rnd32[2] == 0xAABBCCDDU);
  assert (Np05jSmcTrngRnd32 (0U, Rnd32) == EFI_INVALID_PARAMETER);
  assert (Np05jSmcTrngRnd32 (97U, Rnd32) == EFI_INVALID_PARAMETER);
  assert (Np05jSmcTrngRnd32 (32U, NULL) == EFI_INVALID_PARAMETER);

  memset (&Ctx, 0, sizeof (Ctx));
  Ctx.FinalReturnX0 = 0;
  Ctx.ReturnX1      = 0xFFEEDDCCBBAA9988ULL;
  Ctx.ReturnX2      = 0x7766554433221100ULL;
  Ctx.ReturnX3      = 0x0123456789ABCDEFULL;
  UINT64 Rnd64[3] = { 0 };
  assert (Np05jSmcTrngRnd64 (192U, Rnd64) == EFI_SUCCESS);
  assert (Ctx.CallCount == 1U && Ctx.LastArg0 == NP05J_SMC_TRNG_RND64 && Ctx.LastArg1 == 192U);
  assert (!Ctx.SawNonZeroX7 && !Ctx.SawNonZeroX8To17);
  assert (Rnd64[0] == 0x0123456789ABCDEFULL &&
          Rnd64[1] == 0x7766554433221100ULL &&
          Rnd64[2] == 0xFFEEDDCCBBAA9988ULL);

  /* Rate-limit TRNG_NO_ENTROPY (-3) -> EFI_NOT_READY & zeroes output */
  memset (&Ctx, 0, sizeof (Ctx));
  Ctx.FinalReturnX0 = -3;
  assert (Np05jSmcTrngRnd64 (192U, Rnd64) == EFI_NOT_READY);
  assert (Ctx.CallCount == 1U && Rnd64[0] == 0ULL && Rnd64[1] == 0ULL && Rnd64[2] == 0ULL);

  /* Invalid parameter (-2) & bounds checks */
  memset (&Ctx, 0, sizeof (Ctx));
  Ctx.FinalReturnX0 = -2;
  assert (Np05jSmcTrngRnd64 (64U, Rnd64) == EFI_INVALID_PARAMETER);
  assert (Np05jSmcTrngRnd64 (0U, Rnd64) == EFI_INVALID_PARAMETER);
  assert (Np05jSmcTrngRnd64 (193U, Rnd64) == EFI_INVALID_PARAMETER);
  assert (Np05jSmcTrngRnd64 (64U, NULL) == EFI_INVALID_PARAMETER);
  printf ("[PASS] 9. TRNG_RND32 (<=96b) & TRNG_RND64 (<=192b) x3..x1 ordering, NO_ENTROPY (-3), and bounds verified\n");

  /* 10. Buffer cache ops (WBINV before + INV after) */
  memset (&Ctx, 0, sizeof (Ctx));
  Ctx.FinalReturnX0 = 0;
  Np05jSmcHostResetStats ();
  UINT8 Buf[128];
  memset (&Args, 0, sizeof (Args));
  Args.Arg0 = 0x42000C16ULL;
  assert (Np05jSmcCallWithBuffer (
            &Args,
            NP05J_SMC_FLAG_QCOM_DEFAULT,
            Buf,
            sizeof (Buf),
            NP05J_SMC_CACHE_WBINV_BEFORE | NP05J_SMC_CACHE_INV_AFTER,
            &Retries
            ) == EFI_SUCCESS);
  const NP05J_SMC_HOST_STATS *St = Np05jSmcHostGetStats ();
  assert (St->WbInvBeforeCount == 1U && St->WbBeforeCount == 0U && St->InvAfterCount == 1U);
  assert (St->BarrierCount == 3U && St->SmcInvokeCount == 1U);
  assert (St->LastBuf == Buf && St->LastBufSize == sizeof (Buf));
  printf ("[PASS] 10. Buffer cache maintenance (WBINV before + INV after + 3 barriers) verified\n");

  /* 11. NULL parameter guards */
  assert (Np05jSmcCallQcom (NULL, NULL) == EFI_INVALID_PARAMETER);
  assert (Np05jSmcCallWithBuffer (NULL, 0U, Buf, sizeof (Buf), 0U, NULL) == EFI_INVALID_PARAMETER);
  printf ("[PASS] 11. NULL parameter guards verified\n");

  printf ("\n=== ALL NP05JSMCLIB HOST UNIT TESTS PASSED (11/11) ===\n");
  return 0;
}
