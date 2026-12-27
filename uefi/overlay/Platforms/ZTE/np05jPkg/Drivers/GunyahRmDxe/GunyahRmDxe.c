/** @file
  GunyahRmDxe.c — Gunyah EL2 Telemetry Reader, NFDT Preservation into
  EfiReservedMemoryType, Persistent GRMH Handoff, HYPM Fallback, Deferred Scrub,
  NFDT Resource Manager CapID Discovery, RX MsgQ Drain + GICD_ICPENDR Clear,
  and Sanctioned HVC64 MsgQ RPC Client v3.0 for SM8750 NP05J.

  Key v3 Fixes (verified against live ramdump 2026-12-18):
    1. Early-preserves incoming ABL FDT (NFDT @ 0x819F5FC0) into an
       EfiReservedMemoryType allocation so Windows never reclaims/zeroes the DTB
       (fixes 0xB759A000 reclamation observed in 2026-12-18 ramdump).
    2. Atomically updates NFDT->FdtPhysAddr + 64-bit XOR checksum and installs
       gFdtTableGuid if absent before ReadyToBoot / ExitBootServices.
    3. Snapshots EL2 state, live TX/RX CapIDs, NFDT preservation info, and
       HYP_ASSIGN results into persistent 128-byte GRMH @ 0x819F5F00 + Runtime
       Variable `Np05jGunyahEl2Handoff` (survives ExitBootServices into Windows).
    4. Retains all v2 behaviors: HYPM validation/repair, SMC64 0x42000c16
       Global_SYNC fallback, RX MsgQ drain + GICD_ICPENDR clear, deferred HYPM scrub.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Protocol/Np05jGunyahRm.h>
#include "Np05jSunpWsl2GuestDtb.h"

#ifdef NP05J_HOST_TEST
  VOID Np05jHostStallUs (UINTN Microseconds);
  UINT64 Np05jHostSmcHypAssign64 (VOID);
  #define NP_STALL_US(us)          Np05jHostStallUs(us)
  #define NP_COPY_MEM(d, s, l)     __builtin_memcpy((d), (s), (l))
  #define NP_ZERO_MEM(d, l)        __builtin_memset((d), 0, (l))
  #define NP_DBG(Fmt, ...)         ((void)0)
#else
  #define NP_STALL_US(us)          gBS->Stall((UINTN)(us))
  #define NP_COPY_MEM(d, s, l)     CopyMem((d), (s), (l))
  #define NP_ZERO_MEM(d, l)        ZeroMem((d), (l))
  #define NP_DBG(Fmt, ...)         DEBUG((DEBUG_INFO, Fmt, ##__VA_ARGS__))
#endif

/* Big-endian FDT tokens */
#define FDT_MAGIC       0xD00DFEEDU
#define FDT_BEGIN_NODE  1U
#define FDT_END_NODE    2U
#define FDT_PROP        3U
#define FDT_NOP         4U
#define FDT_END         9U

#define RM_TX_RETRY_MAX      64U
#define RM_RX_POLL_ITERS     1000U
#define RM_RX_POLL_STALL_US  100U
#define RM_MAX_FRAGMENTS     16U
#define RM_RX_DRAIN_MAX      16U

typedef struct {
  BOOLEAN                   IsGunyahActive;
  BOOLEAN                   HasHypTelemetry;
  NP05J_HYP_TELEMETRY       Telemetry;
  GUNYAH_IDENTIFY_RESULT    Identify;
  GUNYAH_RM_DT_INFO         RmDt;
  NP05J_GUNYAH_EL2_HANDOFF  Handoff;
  UINT32                    HandoffFlags;
  UINT64                    OriginalFdtPa;
  UINT64                    PreservedFdtPa;
  UINT32                    PreservedFdtSize;
  INT32                     SmokeRmErr;
  UINT16                    NextSeqNum;
} GUNYAH_RM_STATE;

static GUNYAH_RM_STATE  mState = {
  FALSE,
  FALSE,
  { 0 },
  { 0 },
  { FALSE, 0ULL, 0ULL, GUNYAH_MSGQ_MAX_MSG_SIZE, GUNYAH_MSGQ_MAX_MSG_SIZE, 0U, 0U, 3U, 0U },
  { 0 },
  0U,
  0ULL,
  0ULL,
  0U,
  -1,
  1U
};

/* ============================================================================
 * NP05J SM8750P (hyp.img TZ.XF.5.29) Silicon SMC & Access-Control Policy Tables
 * Observed from hyp.img PHDR[3] (.data):
 *   - 47 SMC dispatch entries: 0x213000..0x213468 (stride 0x18)
 *   - Gunyah fast SMC switch:  0x04f478..0x04f518 (allows 0x0609; blocks 0x1902/0x1905/0x1c01/0x1c02/0xfd4d)
 *   - 62 hyp_assign rules with flag_14 (allow_hlos) == 1: 0x20e880..0x210050 (of 127 primary rules)
 *   - 12 SHM_create rules with flag_14 (allow_hlos) == 1: 0x211648..0x211a08 (of 20 SHM rules)
 * ============================================================================ */

#define NP05J_SMC_64_BIT            0x40000000U
#define NP05J_SMC_PARAM_ID_MASK     0x00FFFFFFU
#define NP05J_HLOS_PA_36BIT_LIMIT   0x0000001000000000ULL /* ACVmConfig_t HLOS pa_bits=36 @ 0x20e444 */

typedef struct {
  UINT32  SmcId;
  UINT32  ParamId;
  UINT32  Flags;
  UINT8   FastBlockedHlos;
} NP05J_HYP_SMC_ENTRY;

typedef struct {
  UINT16  RuleId;
  UINT64  SrcBitmap;
  UINT8   DstCount;
  UINT8   DstVmids[2];
  UINT8   DstMaxPerm[2]; /* AC perm bits: R=4, W=2, X=1 (0xd0->4, 0xd4->6, 0xff->7) */
} NP05J_HYP_ASSIGN_HLOS_RULE;

typedef struct {
  UINT8  RuleId;
  UINT8  DstCount;
  UINT8  DstVmids[2];
  UINT8  DstMaxPerm[2];
} NP05J_SHM_CREATE_HLOS_RULE;

STATIC CONST NP05J_HYP_SMC_ENTRY  mNp05jHypSmcDispatch47[47] = {
  { 0x02000403U, 0x000002U, 0x00000000U, 0U }, /* 0x83da8 */
  { 0x02000601U, 0x000001U, 0x00000000U, 0U }, /* 0x8bbc4 */
  { 0x32000105U, 0x000022U, 0x00000000U, 0U }, /* 0x8bbb8 */
  { 0x32000106U, 0x000022U, 0x00000000U, 0U }, /* 0x8b614 */
  { 0x02000C1FU, 0x000001U, 0x00000000U, 0U }, /* 0x8b52c */
  { 0x02000C17U, 0x000225U, 0x00000000U, 0U }, /* 0x8b520 */
  { 0x02000C0FU, 0x000001U, 0x00000000U, 0U }, /* 0x8b520 */
  { 0x02000C19U, 0x000005U, 0x00000000U, 0U }, /* 0x8b520 */
  { 0x02000A02U, 0x000022U, 0x00000000U, 0U }, /* 0x8b520 */
  { 0x02001504U, 0x000000U, 0x00000000U, 0U }, /* 0x8b520 */
  { 0x0200090BU, 0x000013U, 0x00000000U, 0U }, /* 0x8b520 */
  { 0x02000C26U, 0x000022U, 0x00000000U, 0U }, /* 0x8b520 */
  { 0x02001507U, 0x000001U, 0x00000000U, 0U }, /* 0x8b520 */
  { 0x02001506U, 0x22200AU, 0x00000000U, 0U }, /* 0xa4818 */
  { 0x02000C18U, 0x000084U, 0x00000000U, 0U }, /* 0xa4d2c */
  { 0x02000C08U, 0x000004U, 0x00000000U, 0U }, /* 0xa878c */
  { 0x0200180AU, 0x000083U, 0x00000000U, 0U }, /* 0xaa5d4 */
  { 0x02002201U, 0x000004U, 0x00000000U, 0U }, /* 0xab420 */
  { 0x02000C16U, 0x001117U, 0x80000000U, 0U }, /* 0xb4e68 HYP_ASSIGN */
  { 0x02000C1AU, 0x000115U, 0x80000000U, 0U }, /* 0xb5504 SHM_BRIDGE_CREATE_V2 */
  { 0x02000C1EU, 0x000004U, 0x80000000U, 0U }, /* 0xb60f0 SHM_BRIDGE_CREATE */
  { 0x02000C1CU, 0x000000U, 0x80000000U, 0U }, /* 0xb61ac SHM_BRIDGE_ENABLE */
  { 0x02000C1DU, 0x000001U, 0x80000000U, 0U }, /* 0xb616c SHM_BRIDGE_DELETE */
  { 0x02001901U, 0x000043U, 0x80000000U, 0U }, /* 0xc396c */
  { 0x02001902U, 0x000022U, 0x80000000U, 1U }, /* 0xc3948 fast-blocked for HLOS @ 0x4f4e4 */
  { 0x02001904U, 0x000000U, 0x80000000U, 0U }, /* 0xc3960 */
  { 0x02001906U, 0x000001U, 0x80000000U, 0U }, /* 0xc393c */
  { 0x02001907U, 0x000002U, 0x80000000U, 0U }, /* 0xc3c9c */
  { 0x02001903U, 0x000023U, 0x00000000U, 0U }, /* 0x8b520 */
  { 0x02001909U, 0x000224U, 0x80000000U, 0U }, /* 0xc41b4 */
  { 0x02001905U, 0x000000U, 0x80000000U, 1U }, /* 0xc3954 fast-blocked for HLOS @ 0x4f4f0 */
  { 0x02000201U, 0x000082U, 0x00000000U, 0U }, /* 0xcafd4 */
  { 0x02000205U, 0x000001U, 0x00000000U, 0U }, /* 0xcaff8 */
  { 0x02000202U, 0x000003U, 0x00000000U, 0U }, /* 0xcb01c */
  { 0x02000206U, 0x000001U, 0x00000000U, 0U }, /* 0xcb040 */
  { 0x02000207U, 0x000001U, 0x00000000U, 0U }, /* 0xcb088 */
  { 0x02000208U, 0x000001U, 0x00000000U, 0U }, /* 0xcb0d4 */
  { 0x0200010AU, 0x000002U, 0x00000000U, 0U }, /* 0xcb120 */
  { 0x0200021CU, 0x000001U, 0x00000000U, 0U }, /* 0xcb064 */
  { 0x02001801U, 0x000000U, 0x00000000U, 0U }, /* 0xcb880 */
  { 0x02001802U, 0x000002U, 0x00000000U, 0U }, /* 0xcb8dc */
  { 0x02001803U, 0x000003U, 0x00000000U, 0U }, /* 0xcb92c */
  { 0x02001805U, 0x000002U, 0x00000000U, 0U }, /* 0xcb97c */
  { 0x02001806U, 0x000002U, 0x00000000U, 0U }, /* 0xcb6d0 */
  { 0x02001807U, 0x000002U, 0x00000000U, 0U }, /* 0xcb7a8 */
  { 0x02001808U, 0x000002U, 0x00000000U, 0U }, /* 0xcb9cc */
  { 0x02001809U, 0x000002U, 0x00000000U, 0U }  /* 0xcba48 */
};

STATIC CONST NP05J_HYP_ASSIGN_HLOS_RULE  mNp05jHypAssignAllowHlos62[62] = {
  {   0U, 0x0000000000000008ULL, 1U, { 17U,  0U }, { 4U, 0U } },
  {   1U, 0x0000000000000008ULL, 1U, { 13U,  0U }, { 7U, 0U } },
  {   2U, 0x0000000000000008ULL, 1U, {  9U,  0U }, { 7U, 0U } },
  {   3U, 0x0000000000000008ULL, 1U, { 10U,  0U }, { 7U, 0U } },
  {   4U, 0x0000000000000008ULL, 1U, { 11U,  0U }, { 7U, 0U } },
  {   5U, 0x0000000000000008ULL, 1U, { 18U,  0U }, { 7U, 0U } },
  {   6U, 0x0000000000000008ULL, 2U, {  9U,  3U }, { 4U, 7U } },
  {   7U, 0x0000000000000008ULL, 2U, { 10U,  3U }, { 4U, 7U } },
  {   8U, 0x0000000000000008ULL, 2U, { 11U,  3U }, { 4U, 7U } },
  {   9U, 0x0000000000020000ULL, 1U, {  3U,  0U }, { 7U, 0U } },
  {  10U, 0x0000000000002000ULL, 1U, {  3U,  0U }, { 7U, 0U } },
  {  11U, 0x0000000000000200ULL, 1U, {  3U,  0U }, { 7U, 0U } },
  {  12U, 0x0000000000000400ULL, 1U, {  3U,  0U }, { 7U, 0U } },
  {  13U, 0x0000000000000800ULL, 1U, {  3U,  0U }, { 7U, 0U } },
  {  14U, 0x0000000000040000ULL, 1U, {  3U,  0U }, { 7U, 0U } },
  {  15U, 0x0000000000000208ULL, 1U, {  3U,  0U }, { 7U, 0U } },
  {  16U, 0x0000000000000408ULL, 1U, {  3U,  0U }, { 7U, 0U } },
  {  17U, 0x0000000000000808ULL, 1U, {  3U,  0U }, { 7U, 0U } },
  {  18U, 0x0000000000000008ULL, 1U, { 15U,  0U }, { 7U, 0U } },
  {  19U, 0x0000000000000008ULL, 2U, { 15U, 43U }, { 7U, 7U } },
  {  20U, 0x0000000000000008ULL, 2U, { 15U,  3U }, { 7U, 7U } },
  {  21U, 0x0000000000008008ULL, 1U, { 15U,  0U }, { 7U, 0U } },
  {  22U, 0x0000000000008000ULL, 1U, {  3U,  0U }, { 7U, 0U } },
  {  23U, 0x0000080000008000ULL, 1U, {  3U,  0U }, { 7U, 0U } },
  {  24U, 0x0000000000000008ULL, 2U, {  1U, 26U }, { 7U, 7U } },
  {  25U, 0x0000000000000008ULL, 2U, { 15U, 26U }, { 7U, 7U } },
  {  26U, 0x0000000000000008ULL, 1U, {  4U,  0U }, { 6U, 0U } },
  {  41U, 0x0000000000000008ULL, 1U, { 14U,  0U }, { 7U, 0U } },
  {  52U, 0x0000000000000008ULL, 2U, { 30U,  3U }, { 7U, 7U } },
  {  65U, 0x0000000000008008ULL, 1U, {  3U,  0U }, { 7U, 0U } },
  {  66U, 0x0000000000000008ULL, 1U, { 33U,  0U }, { 7U, 0U } },
  {  67U, 0x0000000000000008ULL, 1U, { 34U,  0U }, { 7U, 0U } },
  {  68U, 0x0000000200000000ULL, 1U, {  3U,  0U }, { 7U, 0U } },
  {  69U, 0x0000000400000000ULL, 1U, {  3U,  0U }, { 7U, 0U } },
  {  72U, 0x0000000000000008ULL, 2U, { 36U,  3U }, { 7U, 7U } },
  {  73U, 0x0000001000000008ULL, 1U, {  3U,  0U }, { 7U, 0U } },
  {  74U, 0x0000000000000008ULL, 1U, {  3U,  0U }, { 4U, 0U } },
  {  86U, 0x0000000040000008ULL, 1U, {  3U,  0U }, { 7U, 0U } },
  {  87U, 0x0000000000000008ULL, 1U, { 42U,  0U }, { 7U, 0U } },
  {  88U, 0x0000000000000008ULL, 2U, { 42U, 13U }, { 7U, 7U } },
  {  89U, 0x0000040000002000ULL, 1U, {  3U,  0U }, { 7U, 0U } },
  {  90U, 0x0000040000000000ULL, 1U, {  3U,  0U }, { 7U, 0U } },
  {  91U, 0x0000000000000008ULL, 2U, { 46U, 13U }, { 4U, 7U } },
  {  92U, 0x0000400000002000ULL, 1U, {  3U,  0U }, { 7U, 0U } },
  {  93U, 0x0000000000000008ULL, 2U, { 46U, 14U }, { 7U, 7U } },
  {  94U, 0x0000400000004000ULL, 1U, {  3U,  0U }, { 7U, 0U } },
  {  97U, 0x0000000000000008ULL, 2U, { 37U, 22U }, { 7U, 7U } },
  {  98U, 0x0000002000400000ULL, 1U, {  3U,  0U }, { 7U, 0U } },
  { 101U, 0x0000000000000008ULL, 1U, { 63U,  0U }, { 7U, 0U } },
  { 102U, 0x0000000000000008ULL, 2U, {  3U, 63U }, { 7U, 7U } },
  { 103U, 0x8000000000000008ULL, 1U, {  3U,  0U }, { 7U, 0U } },
  { 104U, 0x8000000000000000ULL, 1U, {  3U,  0U }, { 7U, 0U } },
  { 106U, 0x0000000000000008ULL, 2U, { 13U, 29U }, { 7U, 4U } },
  { 107U, 0x0000000020002000ULL, 1U, {  3U,  0U }, { 7U, 0U } },
  { 110U, 0x0000000000000008ULL, 2U, { 10U, 63U }, { 7U, 7U } },
  { 111U, 0x8000000000000400ULL, 1U, {  3U,  0U }, { 7U, 0U } },
  { 112U, 0x0000000000000008ULL, 1U, { 58U,  0U }, { 7U, 0U } },
  { 113U, 0x0400000000000000ULL, 1U, {  3U,  0U }, { 7U, 0U } },
  { 116U, 0x0000000000000008ULL, 2U, { 58U,  3U }, { 7U, 7U } },
  { 117U, 0x0400000000000008ULL, 1U, {  3U,  0U }, { 7U, 0U } },
  { 118U, 0x0000000000000008ULL, 1U, { 61U,  0U }, { 7U, 0U } },
  { 121U, 0x0000000000000008ULL, 2U, {  3U, 26U }, { 7U, 7U } }
};

STATIC CONST NP05J_SHM_CREATE_HLOS_RULE  mNp05jShmCreateAllowHlos12[12] = {
  {  0U, 1U, { 17U,  0U }, { 4U, 0U } },
  {  1U, 1U, { 13U,  0U }, { 7U, 0U } },
  {  2U, 1U, {  9U,  0U }, { 7U, 0U } },
  {  3U, 1U, { 10U,  0U }, { 7U, 0U } },
  {  4U, 1U, { 29U,  0U }, { 7U, 0U } },
  {  5U, 1U, { 18U,  0U }, { 7U, 0U } },
  {  6U, 1U, { 11U,  0U }, { 7U, 0U } },
  {  7U, 1U, { 42U,  0U }, { 7U, 0U } },
  {  8U, 2U, { 42U, 13U }, { 7U, 7U } },
  {  9U, 1U, { 34U,  0U }, { 7U, 0U } },
  { 11U, 1U, {  3U,  0U }, { 7U, 0U } },
  { 12U, 1U, { 14U,  0U }, { 7U, 0U } }
};

BOOLEAN
GunyahHypValidateSmc (
  IN UINT32  FunctionId,
  IN UINT32  ParamId
  )
{
  UINT32  BaseId = FunctionId & ~NP05J_SMC_64_BIT;
  UINT32  Pid    = ParamId & NP05J_SMC_PARAM_ID_MASK;
  UINTN   Idx;

  /* Fast-path switch @ 0x04f478..0x04f518: hard-blocked HLOS SMC IDs */
  if ((BaseId == 0x02001902U) || (BaseId == 0x02001905U) ||
      (BaseId == 0x02001C01U) || (BaseId == 0x02001C02U) ||
      (BaseId == 0x0200FD4DU)) {
    return FALSE;
  }

  /* Fast-path Gunyah HYP_GET_BOOT_INFO_STRUCT (0x42000609 -> 0x04f840) */
  if ((BaseId == 0x02000609U) && (Pid == 0U)) {
    return TRUE;
  }

  for (Idx = 0U; Idx < (sizeof (mNp05jHypSmcDispatch47) / sizeof (mNp05jHypSmcDispatch47[0])); Idx++) {
    if (mNp05jHypSmcDispatch47[Idx].SmcId == BaseId) {
      return (BOOLEAN)((mNp05jHypSmcDispatch47[Idx].FastBlockedHlos == 0U) &&
                       (mNp05jHypSmcDispatch47[Idx].ParamId == Pid));
    }
  }
  return FALSE;
}

BOOLEAN
GunyahHypValidateAssignHlos (
  IN UINT64        SrcVmBitmap,
  IN UINT32        DstCount,
  IN CONST UINT32  *DstVmids,
  IN CONST UINT32  *DstPerms
  )
{
  UINTN  Idx;

  if ((SrcVmBitmap == 0ULL) || (DstCount < 1U) || (DstCount > 2U) ||
      (DstVmids == NULL) || (DstPerms == NULL)) {
    return FALSE;
  }
  for (Idx = 0U; Idx < DstCount; Idx++) {
    if ((DstPerms[Idx] == 0U) || ((DstPerms[Idx] & ~7U) != 0U)) {
      return FALSE;
    }
  }

  for (Idx = 0U; Idx < (sizeof (mNp05jHypAssignAllowHlos62) / sizeof (mNp05jHypAssignAllowHlos62[0])); Idx++) {
    CONST NP05J_HYP_ASSIGN_HLOS_RULE  *Rule = &mNp05jHypAssignAllowHlos62[Idx];

    if ((Rule->SrcBitmap != SrcVmBitmap) || (Rule->DstCount != DstCount)) {
      continue;
    }
    if (DstCount == 1U) {
      if ((DstVmids[0] == Rule->DstVmids[0]) && ((DstPerms[0] & ~Rule->DstMaxPerm[0]) == 0U)) {
        return TRUE;
      }
    } else {
      if (((DstVmids[0] == Rule->DstVmids[0]) && (DstVmids[1] == Rule->DstVmids[1]) &&
           ((DstPerms[0] & ~Rule->DstMaxPerm[0]) == 0U) &&
           ((DstPerms[1] & ~Rule->DstMaxPerm[1]) == 0U)) ||
          ((DstVmids[0] == Rule->DstVmids[1]) && (DstVmids[1] == Rule->DstVmids[0]) &&
           ((DstPerms[0] & ~Rule->DstMaxPerm[1]) == 0U) &&
           ((DstPerms[1] & ~Rule->DstMaxPerm[0]) == 0U))) {
        return TRUE;
      }
    }
  }
  return FALSE;
}

BOOLEAN
GunyahHypValidateShmCreateHlos (
  IN UINT32        DstCount,
  IN CONST UINT32  *DstVmids,
  IN CONST UINT32  *DstPerms
  )
{
  UINTN  Idx;

  if ((DstCount < 1U) || (DstCount > 2U) || (DstVmids == NULL) || (DstPerms == NULL)) {
    return FALSE;
  }
  for (Idx = 0U; Idx < DstCount; Idx++) {
    if ((DstPerms[Idx] == 0U) || ((DstPerms[Idx] & ~7U) != 0U)) {
      return FALSE;
    }
  }

  for (Idx = 0U; Idx < (sizeof (mNp05jShmCreateAllowHlos12) / sizeof (mNp05jShmCreateAllowHlos12[0])); Idx++) {
    CONST NP05J_SHM_CREATE_HLOS_RULE  *Rule = &mNp05jShmCreateAllowHlos12[Idx];

    if (Rule->DstCount != DstCount) {
      continue;
    }
    if (DstCount == 1U) {
      if ((DstVmids[0] == Rule->DstVmids[0]) && ((DstPerms[0] & ~Rule->DstMaxPerm[0]) == 0U)) {
        return TRUE;
      }
    } else {
      if (((DstVmids[0] == Rule->DstVmids[0]) && (DstVmids[1] == Rule->DstVmids[1]) &&
           ((DstPerms[0] & ~Rule->DstMaxPerm[0]) == 0U) &&
           ((DstPerms[1] & ~Rule->DstMaxPerm[1]) == 0U)) ||
          ((DstVmids[0] == Rule->DstVmids[1]) && (DstVmids[1] == Rule->DstVmids[0]) &&
           ((DstPerms[0] & ~Rule->DstMaxPerm[1]) == 0U) &&
           ((DstPerms[1] & ~Rule->DstMaxPerm[0]) == 0U))) {
        return TRUE;
      }
    }
  }
  return FALSE;
}

static UINT32
ReadBe32 (
  IN CONST UINT8  *Ptr
  )
{
  return ((UINT32)Ptr[0] << 24) |
         ((UINT32)Ptr[1] << 16) |
         ((UINT32)Ptr[2] << 8)  |
         (UINT32)Ptr[3];
}

static BOOLEAN
AsciiStartsWith (
  IN CONST CHAR8  *Str,
  IN CONST CHAR8  *Prefix
  )
{
  while (*Prefix != '\0') {
    if (*Str != *Prefix) {
      return FALSE;
    }
    Str++;
    Prefix++;
  }
  return TRUE;
}

static BOOLEAN
FdtCompatHas (
  IN CONST UINT8  *Val,
  IN UINT32        Len,
  IN CONST CHAR8  *Target
  )
{
  UINT32  Pos;

  Pos = 0U;
  while (Pos < Len) {
    UINT32   End;
    UINT32   J;
    BOOLEAN  Equal;

    End = Pos;
    while ((End < Len) && (Val[End] != 0U)) {
      End++;
    }

    Equal = TRUE;
    J     = 0U;
    while ((Pos + J) < End) {
      if (Target[J] == '\0') {
        Equal = FALSE;
        break;
      }
      if ((CHAR8)Val[Pos + J] != Target[J]) {
        Equal = FALSE;
        break;
      }
      J++;
    }
    if (Equal && (Target[J] == '\0') && (End < Len) && ((Pos + J) == End)) {
      return TRUE;
    }

    Pos = End + 1U;
  }
  return FALSE;
}

static BOOLEAN
SafeAlign4 (
  IN  UINT32   Val,
  OUT UINT32  *Out
  )
{
  if ((Out == NULL) || (Val > (0xFFFFFFFFU - 3U))) {
    return FALSE;
  }
  *Out = (Val + 3U) & ~3U;
  return TRUE;
}

static BOOLEAN
FdtStrEquals (
  IN CONST UINT8  *StringsBase,
  IN UINT32        SizeStrings,
  IN UINT32        NameOff,
  IN CONST CHAR8  *Target
  )
{
  UINT32  MaxRem;
  UINT32  Idx;

  if ((StringsBase == NULL) || (Target == NULL) || (NameOff >= SizeStrings)) {
    return FALSE;
  }

  MaxRem = SizeStrings - NameOff;
  Idx    = 0U;
  while (Target[Idx] != '\0') {
    if (Idx >= MaxRem) {
      return FALSE;
    }
    if ((CHAR8)StringsBase[NameOff + Idx] != Target[Idx]) {
      return FALSE;
    }
    Idx++;
  }
  return (BOOLEAN)((Idx < MaxRem) && (StringsBase[NameOff + Idx] == 0U));
}

EFI_STATUS
GunyahFdtFindRmNode (
  IN  CONST VOID         *Fdt,
  IN  UINT32              MaxBufSize,
  OUT GUNYAH_RM_DT_INFO  *Out
  )
{
  CONST UINT8       *Base;
  UINT32             TotalSize;
  UINT32             OffStruct;
  UINT32             OffStrings;
  UINT32             SizeStruct;
  UINT32             SizeStrings;
  UINT32             Pos;
  UINT32             StructEnd;
  UINT32             Depth;
  UINT32             HypDepth;
  UINT32             RmDepth;
  UINT32             VmDepth;
  BOOLEAN            CaptureRm;
  BOOLEAN            CaptureVm;
  GUNYAH_RM_DT_INFO  Temp;

  if ((Fdt == NULL) || (Out == NULL) || (MaxBufSize < 40U)) {
    return EFI_INVALID_PARAMETER;
  }

  Base = (CONST UINT8 *)Fdt;
  if (ReadBe32 (Base + 0) != FDT_MAGIC) {
    return EFI_NOT_FOUND;
  }

  TotalSize   = ReadBe32 (Base + 4);
  OffStruct   = ReadBe32 (Base + 8);
  OffStrings  = ReadBe32 (Base + 12);
  SizeStrings = ReadBe32 (Base + 32);
  SizeStruct  = ReadBe32 (Base + 36);

  if ((TotalSize < 40U) || (TotalSize > MaxBufSize) ||
      (OffStruct >= TotalSize) || (SizeStruct > (TotalSize - OffStruct)) ||
      (OffStrings >= TotalSize) || (SizeStrings > (TotalSize - OffStrings))) {
    return EFI_INVALID_PARAMETER;
  }

  NP_ZERO_MEM (&Temp, sizeof (Temp));
  Temp.TxMsgSize = GUNYAH_MSGQ_MAX_MSG_SIZE;
  Temp.RxMsgSize = GUNYAH_MSGQ_MAX_MSG_SIZE;
  Temp.VmId      = 3U;

  Pos       = OffStruct;
  StructEnd = OffStruct + SizeStruct;
  Depth     = 0U;
  HypDepth  = 0U;
  RmDepth   = 0U;
  VmDepth   = 0U;
  CaptureRm = FALSE;
  CaptureVm = FALSE;

  while ((Pos <= StructEnd) && ((StructEnd - Pos) >= 4U)) {
    UINT32  Token;

    Token = ReadBe32 (Base + Pos);
    Pos  += 4U;

    if (Token == FDT_NOP) {
      continue;
    }

    if (Token == FDT_END) {
      break;
    }

    if (Token == FDT_BEGIN_NODE) {
      UINT32        NamePos;
      UINT32        NextPos;
      CONST CHAR8  *NodeName;

      NamePos  = Pos;
      NodeName = (CONST CHAR8 *)(Base + NamePos);
      while ((Pos < StructEnd) && (Base[Pos] != 0U)) {
        Pos++;
      }
      if (Pos >= StructEnd) {
        return EFI_ABORTED;
      }
      if (!SafeAlign4 (Pos + 1U, &NextPos) || (NextPos > StructEnd)) {
        return EFI_ABORTED;
      }
      Pos = NextPos;
      Depth++;

      if ((HypDepth == 0U) && AsciiStartsWith (NodeName, "hypervisor") &&
          ((NodeName[10] == '\0') || (NodeName[10] == '@'))) {
        HypDepth = Depth;
      } else if ((HypDepth != 0U) && (Depth == (HypDepth + 1U))) {
        if (AsciiStartsWith (NodeName, "qcom,resource-manager-rpc") ||
            AsciiStartsWith (NodeName, "resource-manager-rpc")) {
          RmDepth   = Depth;
          CaptureRm = TRUE;
        } else if (AsciiStartsWith (NodeName, "qcom,gunyah-vm")) {
          VmDepth   = Depth;
          CaptureVm = TRUE;
        }
      }
      continue;
    }

    if (Token == FDT_END_NODE) {
      if (Depth == RmDepth) {
        RmDepth   = 0U;
        CaptureRm = FALSE;
      }
      if (Depth == VmDepth) {
        VmDepth   = 0U;
        CaptureVm = FALSE;
      }
      if (Depth == HypDepth) {
        HypDepth = 0U;
      }
      if (Depth > 0U) {
        Depth--;
      }
      continue;
    }

    if (Token == FDT_PROP) {
      UINT32        PropLen;
      UINT32        AlignedLen;
      UINT32        NameOff;
      CONST UINT8  *PropVal;

      if ((StructEnd - Pos) < 8U) {
        return EFI_ABORTED;
      }
      PropLen = ReadBe32 (Base + Pos);
      NameOff = ReadBe32 (Base + Pos + 4);
      Pos    += 8U;

      if (!SafeAlign4 (PropLen, &AlignedLen) || (AlignedLen > (StructEnd - Pos)) || (NameOff >= SizeStrings)) {
        return EFI_ABORTED;
      }

      PropVal  = Base + Pos;
      Pos     += AlignedLen;

      if ((HypDepth != 0U) && (Depth == (HypDepth + 1U)) &&
          FdtStrEquals (Base + OffStrings, SizeStrings, NameOff, "compatible")) {
        if (FdtCompatHas (PropVal, PropLen, "gunyah-resource-manager") ||
            FdtCompatHas (PropVal, PropLen, "qcom,resource-manager-1-0")) {
          RmDepth   = Depth;
          CaptureRm = TRUE;
        } else if (FdtCompatHas (PropVal, PropLen, "qcom,gunyah-vm-id-1.0")) {
          VmDepth   = Depth;
          CaptureVm = TRUE;
        }
      }

      if (CaptureVm && FdtStrEquals (Base + OffStrings, SizeStrings, NameOff, "qcom,vmid") && (PropLen >= 4U)) {
        Temp.VmId = ReadBe32 (PropVal);
      }

      if (CaptureRm) {
        if (FdtStrEquals (Base + OffStrings, SizeStrings, NameOff, "reg") && (PropLen >= 16U)) {
          Temp.TxCapId = ((UINT64)ReadBe32 (PropVal + 0) << 32) | (UINT64)ReadBe32 (PropVal + 4);
          Temp.RxCapId = ((UINT64)ReadBe32 (PropVal + 8) << 32) | (UINT64)ReadBe32 (PropVal + 12);
          Temp.Found   = TRUE;
        } else if (FdtStrEquals (Base + OffStrings, SizeStrings, NameOff, "qcom,tx-message-size") && (PropLen >= 4U)) {
          UINT32  Sz = ReadBe32 (PropVal);
          if ((Sz > 0U) && (Sz <= GUNYAH_MSGQ_MAX_MSG_SIZE)) {
            Temp.TxMsgSize = Sz;
          }
        } else if (FdtStrEquals (Base + OffStrings, SizeStrings, NameOff, "qcom,rx-message-size") && (PropLen >= 4U)) {
          UINT32  Sz = ReadBe32 (PropVal);
          if ((Sz > 0U) && (Sz <= GUNYAH_MSGQ_MAX_MSG_SIZE)) {
            Temp.RxMsgSize = Sz;
          }
        } else if (FdtStrEquals (Base + OffStrings, SizeStrings, NameOff, "qcom,free-irq-start") && (PropLen >= 4U)) {
          Temp.FreeIrqStart = ReadBe32 (PropVal);
        } else if (FdtStrEquals (Base + OffStrings, SizeStrings, NameOff, "interrupts") && (PropLen >= 24U)) {
          if (ReadBe32 (PropVal + 0) == 0U) {
            Temp.TxVirq = ReadBe32 (PropVal + 4);
          }
          if (ReadBe32 (PropVal + 12) == 0U) {
            Temp.RxVirq = ReadBe32 (PropVal + 16);
          }
        }
      }
      continue;
    }

    return EFI_ABORTED;
  }

  if (!Temp.Found || (Temp.TxCapId == 0ULL) || (Temp.RxCapId == 0ULL)) {
    return EFI_NOT_FOUND;
  }

  NP_COPY_MEM (Out, &Temp, sizeof (Temp));
  return EFI_SUCCESS;
}

EFI_STATUS
GunyahPreserveFdtBuffer (
  IN OUT NP05J_FDT_HANDOFF_HEADER  *NfdtHdr,
  IN     CONST VOID                *SrcFdt OPTIONAL,
  IN     GUNYAH_RESERVE_ALLOC_FN    AllocFn,
  IN     VOID                      *AllocCtx OPTIONAL,
  OUT    UINT64                    *OutOriginalPa OPTIONAL,
  OUT    VOID                     **OutPreservedPtr OPTIONAL,
  OUT    UINT32                    *OutPreservedSize OPTIONAL
  )
{
  CONST UINT8  *SrcBytes;
  UINT32        ActualSize;
  VOID         *Preserved;
  UINT64        OrigPa;

  if ((NfdtHdr == NULL) || (AllocFn == NULL)) {
    return EFI_INVALID_PARAMETER;
  }
  if (!Np05jValidateFdtHandoffHeader (NfdtHdr)) {
    return EFI_NOT_FOUND;
  }

  SrcBytes = (SrcFdt != NULL) ? (CONST UINT8 *)SrcFdt : (CONST UINT8 *)(UINTN)NfdtHdr->FdtPhysAddr;
  if (SrcBytes == NULL) {
    return EFI_NOT_FOUND;
  }

  /* Fail gracefully (do NOT clobber NFDT) if source DTB was already reclaimed/zeroed */
  if (ReadBe32 (SrcBytes + 0) != FDT_MAGIC) {
    return EFI_ABORTED;
  }
  ActualSize = ReadBe32 (SrcBytes + 4);
  if ((ActualSize < 40U) ||
      (ActualSize > NfdtHdr->FdtTotalSize) ||
      (ActualSize > NP05J_FDT_MAX_SIZE)) {
    return EFI_ABORTED;
  }

  Preserved = AllocFn ((UINTN)ActualSize, AllocCtx);
  if (Preserved == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }

  NP_COPY_MEM (Preserved, SrcBytes, (UINTN)ActualSize);

  OrigPa                = NfdtHdr->FdtPhysAddr;
  NfdtHdr->FdtPhysAddr  = (UINT64)(UINTN)Preserved;
  NfdtHdr->FdtTotalSize = ActualSize;
  NfdtHdr->Checksum     = Np05jComputeFdtHandoffChecksum (NfdtHdr);

  if (OutOriginalPa != NULL) {
    *OutOriginalPa = OrigPa;
  }
  if (OutPreservedPtr != NULL) {
    *OutPreservedPtr = Preserved;
  }
  if (OutPreservedSize != NULL) {
    *OutPreservedSize = ActualSize;
  }

  return EFI_SUCCESS;
}

VOID
GunyahPopulateEl2Handoff (
  OUT NP05J_GUNYAH_EL2_HANDOFF      *Out,
  IN  UINT32                         Flags,
  IN  UINT32                         CurrentEl,
  IN  CONST GUNYAH_IDENTIFY_RESULT  *Identify OPTIONAL,
  IN  CONST GUNYAH_RM_DT_INFO       *RmDt OPTIONAL,
  IN  CONST NP05J_HYP_TELEMETRY     *Hypm OPTIONAL,
  IN  UINT64                         OriginalFdtPa,
  IN  UINT64                         PreservedFdtPa,
  IN  UINT32                         PreservedFdtSize,
  IN  INT32                          SmokeRmErr
  )
{
  if (Out == NULL) {
    return;
  }

  NP_ZERO_MEM (Out, sizeof (*Out));
  Out->Magic                = NP05J_GUNYAH_EL2_HANDOFF_MAGIC;
  Out->Version              = NP05J_GUNYAH_EL2_HANDOFF_VERSION;
  Out->Flags                = Flags;
  Out->CurrentEl            = CurrentEl;
  Out->HypAssignFirstErrIdx = 0xFFFFFFFFU;
  Out->SmokeRmErr           = SmokeRmErr;
  Out->HypAssignAddrLimit   = NP05J_QHEE_HYP_ASSIGN_ADDR_LIMIT;
  Out->HypHighCarveoutBase  = NP05J_HYP_HIGH_CARVEOUT_BASE;
  Out->HypHighCarveoutSize  = NP05J_HYP_HIGH_CARVEOUT_SIZE;
  Out->OriginalFdtPa        = OriginalFdtPa;
  Out->PreservedFdtPa       = PreservedFdtPa;
  Out->PreservedFdtSize     = PreservedFdtSize;

  if (Identify != NULL) {
    Out->ApiInfo = Identify->ApiInfo;
  }
  if (RmDt != NULL) {
    Out->TxCapId   = RmDt->TxCapId;
    Out->RxCapId   = RmDt->RxCapId;
    Out->TxVirq    = RmDt->TxVirq;
    Out->RxVirq    = RmDt->RxVirq;
    Out->TxMsgSize = RmDt->TxMsgSize;
    Out->RxMsgSize = RmDt->RxMsgSize;
    Out->VmId      = RmDt->VmId;
  }
  if (Hypm != NULL) {
    Out->HypAssignTotal       = Hypm->TotalEntries;
    Out->HypAssignOk          = Hypm->OkCount;
    Out->HypAssignFirstErrIdx = Hypm->FirstErrIdx;
    Out->HypAssignFirstErrX0  = Hypm->FirstErrX0;
  }

  Out->Checksum = Np05jComputeGrmhChecksum (Out);
}

UINT32
EFIAPI
GunyahRmDrainRxQueue (
  VOID
  )
{
  UINT8   RxBuf[GUNYAH_MSGQ_MAX_MSG_SIZE];
  UINT64  RecvSize;
  UINT64  NotEmpty;
  UINT32  Drained = 0U;
  UINT32  Step;

  if (!mState.IsGunyahActive || !mState.RmDt.Found) {
    return 0U;
  }

  for (Step = 0U; Step < RM_RX_DRAIN_MAX; Step++) {
    UINT64  Err;

    RecvSize = 0ULL;
    NotEmpty = 0ULL;
    Err = GunyahHcallMsgqRecv (
            mState.RmDt.RxCapId,
            RxBuf,
            (UINT64)mState.RmDt.RxMsgSize,
            &RecvSize,
            &NotEmpty
            );
    if (Err != GUNYAH_ERR_OK) {
      break;
    }
    Drained++;
    if (NotEmpty == 0ULL) {
      break;
    }
  }
  return Drained;
}

EFI_STATUS
EFIAPI
GunyahRmSendRpc (
  IN     UINT32       MsgId,
  IN     CONST VOID  *ReqPayload OPTIONAL,
  IN     UINTN        ReqPayloadSize,
  OUT    INT32       *OutRmError OPTIONAL,
  OUT    VOID        *RespPayload OPTIONAL,
  IN OUT UINTN       *RespPayloadSize OPTIONAL
  )
{
  UINT8               TxBuf[GUNYAH_MSGQ_MAX_MSG_SIZE];
  UINT8               RxBuf[GUNYAH_MSGQ_MAX_MSG_SIZE];
  UINT8               AsmBuf[RM_MAX_FRAGMENTS * GUNYAH_RM_MAX_FRAG_PAYLOAD];
  GUNYAH_RM_RPC_HDR  *TxHdr;
  UINT16              SeqNum;
  UINTN               TotalTxSize;
  UINT64              GhErr;
  UINT64              NotFull;
  UINT64              RecvSize;
  UINT64              NotEmpty;
  UINT32              Iter;
  UINT32              Retry;
  UINTN               AsmLen;
  UINT32              ExpectedCont;
  BOOLEAN             GotReply;

  if (!mState.IsGunyahActive || !mState.RmDt.Found) {
    return EFI_NOT_READY;
  }

  if (ReqPayloadSize > GUNYAH_RM_MAX_FRAG_PAYLOAD) {
    return EFI_BUFFER_TOO_SMALL;
  }
  if ((ReqPayloadSize > 0U) && (ReqPayload == NULL)) {
    return EFI_INVALID_PARAMETER;
  }

  SeqNum = mState.NextSeqNum++;
  if (mState.NextSeqNum == 0U) {
    mState.NextSeqNum = 1U;
  }

  NP_ZERO_MEM (TxBuf, sizeof (TxBuf));
  TxHdr                   = (GUNYAH_RM_RPC_HDR *)TxBuf;
  TxHdr->ApiVerHdrWords   = GUNYAH_RM_HDR_BYTE0_V1_W2;
  TxHdr->MsgTypeFragments = (UINT8)(GUNYAH_RM_MSG_TYPE_REQ & 0x3U);
  TxHdr->SeqNum           = SeqNum;
  TxHdr->MsgId            = MsgId;

  if (ReqPayloadSize > 0U) {
    NP_COPY_MEM (TxBuf + GUNYAH_RM_MAX_HDR_BYTES, ReqPayload, ReqPayloadSize);
  }
  TotalTxSize = GUNYAH_RM_MAX_HDR_BYTES + ReqPayloadSize;

  GhErr = GUNYAH_ERR_BUSY;
  for (Retry = 0U; Retry < RM_TX_RETRY_MAX; Retry++) {
    NotFull = 0ULL;
    GhErr = GunyahHcallMsgqSend (
              mState.RmDt.TxCapId,
              (UINT64)TotalTxSize,
              TxBuf,
              GUNYAH_MSGQ_SEND_FLAG_PUSH,
              &NotFull
              );
    if (GhErr == GUNYAH_ERR_OK) {
      break;
    }
    if ((GhErr != GUNYAH_ERR_MSGQUEUE_FULL) && (GhErr != GUNYAH_ERR_RETRY) && (GhErr != GUNYAH_ERR_BUSY)) {
      return EFI_DEVICE_ERROR;
    }
    NP_STALL_US (RM_RX_POLL_STALL_US);
  }
  if (GhErr != GUNYAH_ERR_OK) {
    return EFI_TIMEOUT;
  }

  AsmLen       = 0U;
  ExpectedCont = 0U;
  GotReply     = FALSE;

  for (Iter = 0U; Iter < RM_RX_POLL_ITERS; Iter++) {
    GUNYAH_RM_RPC_HDR  *RxHdr;
    UINT8               MsgType;
    UINT8               NumFrags;
    UINTN               ChunkLen;

    RecvSize = 0ULL;
    NotEmpty = 0ULL;
    GhErr = GunyahHcallMsgqRecv (
              mState.RmDt.RxCapId,
              RxBuf,
              (UINT64)mState.RmDt.RxMsgSize,
              &RecvSize,
              &NotEmpty
              );
    if (GhErr == GUNYAH_ERR_MSGQUEUE_EMPTY) {
      NP_STALL_US (RM_RX_POLL_STALL_US);
      continue;
    }
    if (GhErr != GUNYAH_ERR_OK) {
      return EFI_DEVICE_ERROR;
    }
    if (RecvSize < GUNYAH_RM_MAX_HDR_BYTES) {
      continue;
    }
    if (RecvSize > sizeof (RxBuf)) {
      return EFI_PROTOCOL_ERROR;
    }

    RxHdr    = (GUNYAH_RM_RPC_HDR *)RxBuf;
    MsgType  = RxHdr->MsgTypeFragments & 0x3U;
    NumFrags = (RxHdr->MsgTypeFragments >> 2) & 0x3FU;

    if ((MsgType == GUNYAH_RM_MSG_TYPE_NOTIF) || (RxHdr->SeqNum != SeqNum) || (RxHdr->MsgId != MsgId)) {
      continue;
    }

    ChunkLen = (UINTN)RecvSize - GUNYAH_RM_MAX_HDR_BYTES;

    if (!GotReply) {
      if (MsgType != GUNYAH_RM_MSG_TYPE_REPLY) {
        continue;
      }
      if (NumFrags >= RM_MAX_FRAGMENTS) {
        return EFI_BUFFER_TOO_SMALL;
      }
      if ((ChunkLen > sizeof (AsmBuf)) || (AsmLen > (sizeof (AsmBuf) - ChunkLen))) {
        return EFI_BUFFER_TOO_SMALL;
      }
      if (ChunkLen > 0U) {
        NP_COPY_MEM (AsmBuf + AsmLen, RxBuf + GUNYAH_RM_MAX_HDR_BYTES, ChunkLen);
        AsmLen += ChunkLen;
      }
      GotReply     = TRUE;
      ExpectedCont = (UINT32)NumFrags;
      if (ExpectedCont == 0U) {
        break;
      }
    } else {
      if (MsgType != GUNYAH_RM_MSG_TYPE_CONT) {
        return EFI_PROTOCOL_ERROR;
      }
      if ((ChunkLen > sizeof (AsmBuf)) || (AsmLen > (sizeof (AsmBuf) - ChunkLen))) {
        return EFI_BUFFER_TOO_SMALL;
      }
      if (ChunkLen > 0U) {
        NP_COPY_MEM (AsmBuf + AsmLen, RxBuf + GUNYAH_RM_MAX_HDR_BYTES, ChunkLen);
        AsmLen += ChunkLen;
      }
      ExpectedCont--;
      if (ExpectedCont == 0U) {
        break;
      }
    }
  }

  if (!GotReply || (ExpectedCont != 0U) || (AsmLen < 4U)) {
    return EFI_TIMEOUT;
  }

  {
    INT32  RmStatus;
    UINTN  PayloadBytes;

    NP_COPY_MEM (&RmStatus, AsmBuf, sizeof (INT32));
    if (OutRmError != NULL) {
      *OutRmError = RmStatus;
    }

    PayloadBytes = AsmLen - 4U;
    if (RespPayloadSize != NULL) {
      UINTN  Cap = *RespPayloadSize;
      *RespPayloadSize = PayloadBytes;
      if (RespPayload != NULL) {
        if (Cap < PayloadBytes) {
          NP_COPY_MEM (RespPayload, AsmBuf + 4U, Cap);
          return EFI_BUFFER_TOO_SMALL;
        }
        if (PayloadBytes > 0U) {
          NP_COPY_MEM (RespPayload, AsmBuf + 4U, PayloadBytes);
        }
      }
    }
  }

  return EFI_SUCCESS;
}

BOOLEAN
GunyahValidateSunpGuestDtb (
  IN  CONST VOID  *Dtb,
  IN  UINT32       DtbSize
  )
{
  CONST UINT8  *Base;
  UINT32        TotalSize;
  UINT32        OffStruct;
  UINT32        OffStrings;
  UINT32        SizeStruct;
  UINT32        SizeStrings;
  UINT32        Pos;
  UINT32        StructEnd;
  UINT32        Depth;
  UINT32        VmCfgDepth;
  BOOLEAN       HasVmConfigNode;
  BOOLEAN       HasVmCompat10;
  BOOLEAN       HasVgicNode;

  if ((Dtb == NULL) || (DtbSize < 40U)) {
    return FALSE;
  }

  Base = (CONST UINT8 *)Dtb;
  if (ReadBe32 (Base + 0) != FDT_MAGIC) {
    return FALSE;
  }

  TotalSize   = ReadBe32 (Base + 4);
  OffStruct   = ReadBe32 (Base + 8);
  OffStrings  = ReadBe32 (Base + 12);
  SizeStrings = ReadBe32 (Base + 32);
  SizeStruct  = ReadBe32 (Base + 36);

  if ((TotalSize < 40U) || (TotalSize > DtbSize) ||
      (OffStruct >= TotalSize) || (SizeStruct > (TotalSize - OffStruct)) ||
      (OffStrings >= TotalSize) || (SizeStrings > (TotalSize - OffStrings))) {
    return FALSE;
  }

  Pos             = OffStruct;
  StructEnd       = OffStruct + SizeStruct;
  Depth           = 0U;
  VmCfgDepth      = 0U;
  HasVmConfigNode = FALSE;
  HasVmCompat10   = FALSE;
  HasVgicNode     = FALSE;

  while ((Pos <= StructEnd) && ((StructEnd - Pos) >= 4U)) {
    UINT32  Token = ReadBe32 (Base + Pos);
    Pos += 4U;

    if (Token == FDT_NOP) {
      continue;
    }
    if (Token == FDT_END) {
      break;
    }
    if (Token == FDT_BEGIN_NODE) {
      UINT32        NextPos;
      CONST CHAR8  *NodeName = (CONST CHAR8 *)(Base + Pos);
      while ((Pos < StructEnd) && (Base[Pos] != 0U)) {
        Pos++;
      }
      if (Pos >= StructEnd) {
        return FALSE;
      }
      if (!SafeAlign4 (Pos + 1U, &NextPos) || (NextPos > StructEnd)) {
        return FALSE;
      }
      Pos = NextPos;
      Depth++;

      if ((Depth == 2U) && AsciiStartsWith (NodeName, "qcom,vm-config") && (NodeName[14] == '\0')) {
        VmCfgDepth      = Depth;
        HasVmConfigNode = TRUE;
      } else if (AsciiStartsWith (NodeName, "interrupt-controller@16000000") && (NodeName[29] == '\0')) {
        HasVgicNode = TRUE;
      }
      continue;
    }
    if (Token == FDT_END_NODE) {
      if (Depth == VmCfgDepth) {
        VmCfgDepth = 0U;
      }
      if (Depth > 0U) {
        Depth--;
      }
      continue;
    }
    if (Token == FDT_PROP) {
      UINT32        PropLen;
      UINT32        AlignedLen;
      UINT32        NameOff;
      CONST UINT8  *PropVal;

      if ((StructEnd - Pos) < 8U) {
        return FALSE;
      }
      PropLen = ReadBe32 (Base + Pos);
      NameOff = ReadBe32 (Base + Pos + 4);
      Pos    += 8U;
      if (!SafeAlign4 (PropLen, &AlignedLen) || (AlignedLen > (StructEnd - Pos)) || (NameOff >= SizeStrings)) {
        return FALSE;
      }
      PropVal  = Base + Pos;
      Pos     += AlignedLen;

      if ((VmCfgDepth != 0U) && (Depth == VmCfgDepth) &&
          FdtStrEquals (Base + OffStrings, SizeStrings, NameOff, "compatible")) {
        if (FdtCompatHas (PropVal, PropLen, "qcom,vm-1.0")) {
          HasVmCompat10 = TRUE;
        }
      }
      continue;
    }
    return FALSE;
  }

  return (BOOLEAN)(HasVmConfigNode && HasVmCompat10 && HasVgicNode);
}

BOOLEAN
GunyahFdtGetChosenBootargs (
  IN  CONST VOID  *Dtb,
  IN  UINT32       DtbSize,
  OUT CHAR8       *OutBuf,
  IN  UINTN        OutBufSize
  )
{
  CONST UINT8  *Base;
  UINT32        TotalSize;
  UINT32        OffStruct;
  UINT32        OffStrings;
  UINT32        SizeStruct;
  UINT32        SizeStrings;
  UINT32        Pos;
  UINT32        StructEnd;
  UINT32        Depth;
  UINT32        ChosenDepth;

  if ((Dtb == NULL) || (DtbSize < 40U) || (OutBuf == NULL) || (OutBufSize == 0U)) {
    return FALSE;
  }

  OutBuf[0] = '\0';
  Base      = (CONST UINT8 *)Dtb;
  if (ReadBe32 (Base + 0) != FDT_MAGIC) {
    return FALSE;
  }

  TotalSize   = ReadBe32 (Base + 4);
  OffStruct   = ReadBe32 (Base + 8);
  OffStrings  = ReadBe32 (Base + 12);
  SizeStrings = ReadBe32 (Base + 32);
  SizeStruct  = ReadBe32 (Base + 36);

  if ((TotalSize < 40U) || (TotalSize > DtbSize) ||
      (OffStruct >= TotalSize) || (SizeStruct > (TotalSize - OffStruct)) ||
      (OffStrings >= TotalSize) || (SizeStrings > (TotalSize - OffStrings))) {
    return FALSE;
  }

  Pos         = OffStruct;
  StructEnd   = OffStruct + SizeStruct;
  Depth       = 0U;
  ChosenDepth = 0U;

  while ((Pos <= StructEnd) && ((StructEnd - Pos) >= 4U)) {
    UINT32  Token = ReadBe32 (Base + Pos);
    Pos += 4U;

    if (Token == FDT_NOP) {
      continue;
    }
    if (Token == FDT_END) {
      break;
    }
    if (Token == FDT_BEGIN_NODE) {
      UINT32        NextPos;
      CONST CHAR8  *NodeName = (CONST CHAR8 *)(Base + Pos);
      while ((Pos < StructEnd) && (Base[Pos] != 0U)) {
        Pos++;
      }
      if (Pos >= StructEnd) {
        return FALSE;
      }
      if (!SafeAlign4 (Pos + 1U, &NextPos) || (NextPos > StructEnd)) {
        return FALSE;
      }
      Pos = NextPos;
      Depth++;

      if ((Depth == 2U) && AsciiStartsWith (NodeName, "chosen") && (NodeName[6] == '\0')) {
        ChosenDepth = Depth;
      }
      continue;
    }
    if (Token == FDT_END_NODE) {
      if (Depth == ChosenDepth) {
        ChosenDepth = 0U;
      }
      if (Depth > 0U) {
        Depth--;
      }
      continue;
    }
    if (Token == FDT_PROP) {
      UINT32        PropLen;
      UINT32        AlignedLen;
      UINT32        NameOff;
      CONST UINT8  *PropVal;

      if ((StructEnd - Pos) < 8U) {
        return FALSE;
      }
      PropLen = ReadBe32 (Base + Pos);
      NameOff = ReadBe32 (Base + Pos + 4);
      Pos    += 8U;
      if (!SafeAlign4 (PropLen, &AlignedLen) || (AlignedLen > (StructEnd - Pos)) || (NameOff >= SizeStrings)) {
        return FALSE;
      }
      PropVal  = Base + Pos;
      Pos     += AlignedLen;

      if ((ChosenDepth != 0U) && (Depth == ChosenDepth) &&
          FdtStrEquals (Base + OffStrings, SizeStrings, NameOff, "bootargs") &&
          (PropLen > 0U)) {
        UINTN  CopyLen = ((UINTN)PropLen < OutBufSize) ? (UINTN)PropLen : (OutBufSize - 1U);
        NP_COPY_MEM (OutBuf, PropVal, CopyLen);
        OutBuf[CopyLen] = '\0';
        return TRUE;
      }
      continue;
    }
    return FALSE;
  }

  return FALSE;
}

BOOLEAN
GunyahValidateArm64KernelImage (
  IN  CONST VOID  *ImageBuf,
  IN  UINTN        ImageBufSize,
  OUT UINT64      *OutTextOffset OPTIONAL,
  OUT UINT64      *OutImageSize OPTIONAL,
  OUT UINT64      *OutFlags OPTIONAL
  )
{
  CONST UINT8  *Bytes;
  UINT64        TextOffset;
  UINT64        ImageSize;
  UINT64        Flags;
  UINT32        Magic;

  if ((ImageBuf == NULL) || (ImageBufSize < ARM64_LINUX_IMAGE_MIN_HEADER_SIZE)) {
    return FALSE;
  }

  Bytes = (CONST UINT8 *)ImageBuf;
  NP_COPY_MEM (&TextOffset, Bytes + 0x08U, sizeof (UINT64));
  NP_COPY_MEM (&ImageSize,  Bytes + 0x10U, sizeof (UINT64));
  NP_COPY_MEM (&Flags,      Bytes + 0x18U, sizeof (UINT64));
  NP_COPY_MEM (&Magic,      Bytes + 0x38U, sizeof (UINT32));

  if ((Magic != ARM64_LINUX_IMAGE_MAGIC) ||
      (ImageSize == 0ULL) ||
      ((UINT64)ImageBufSize > ImageSize) ||
      ((TextOffset + ImageSize) < TextOffset)) {
    return FALSE;
  }

  if (OutTextOffset != NULL) {
    *OutTextOffset = TextOffset;
  }
  if (OutImageSize != NULL) {
    *OutImageSize = ImageSize;
  }
  if (OutFlags != NULL) {
    *OutFlags = Flags;
  }
  return TRUE;
}

EFI_STATUS
EFIAPI
GunyahRmSmokeVmGetId (
  OUT INT32   *OutRmErr,
  OUT UINT16  *OutQueriedVmid OPTIONAL
  )
{
  UINT8                       SmokeResp[128];
  UINTN                       SmokeLen;
  INT32                       RmErr;
  GUNYAH_RM_VMID_REQ_PAYLOAD  Req;
  EFI_STATUS                  Status;

  if (OutRmErr == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  Req.Vmid     = GUNYAH_VMID_SELF;
  Req.Reserved = 0U;
  SmokeLen     = sizeof (SmokeResp);
  RmErr        = -1;

  Status = GunyahRmSendRpc (
             GUNYAH_RM_RPC_VM_GET_ID,
             &Req,
             sizeof (Req),
             &RmErr,
             SmokeResp,
             &SmokeLen
             );
  if ((EFI_ERROR (Status) || (RmErr != 0)) && (mState.RmDt.VmId != 0U) && (mState.RmDt.VmId <= 0xFFFFU)) {
    Req.Vmid     = (UINT16)mState.RmDt.VmId;
    Req.Reserved = 0U;
    SmokeLen     = sizeof (SmokeResp);
    RmErr        = -1;
    Status = GunyahRmSendRpc (
               GUNYAH_RM_RPC_VM_GET_ID,
               &Req,
               sizeof (Req),
               &RmErr,
               SmokeResp,
               &SmokeLen
               );
  }

  *OutRmErr = RmErr;
  if (OutQueriedVmid != NULL) {
    *OutQueriedVmid = Req.Vmid;
  }
  return Status;
}

EFI_STATUS
EFIAPI
GunyahRmRunWsl2GuestConfigTest (
  IN  CONST NP05J_GUNYAH_GUEST_LAYOUT  *Layout,
  IN  CONST VOID                       *GuestDtb OPTIONAL,
  IN  UINT32                            GuestDtbSize,
  IN  UINT64                            ParcelPa,
  IN  UINT64                            ParcelSize,
  IN  BOOLEAN                           TryVmInit,
  OUT NP05J_GUNYAH_PHASE0_RESULT       *OutResult
  )
{
  CONST VOID                        *DtbPtr;
  UINT32                             DtbLen;
  UINT64                             DtbRegionSize;
  NP05J_GUNYAH_PHASE0_RESULT         Res;
  EFI_STATUS                         Status;
  EFI_STATUS                         OverallStatus;
  INT32                              RmErr;
  UINT8                              RespBuf[64];
  UINTN                              RespLen;
  GUNYAH_RM_VMID_REQ_PAYLOAD         VmidReq;
  GUNYAH_RM_MEM_LEND_1ACL_1SGL_REQ   LendReq;
  GUNYAH_RM_VM_CONFIG_IMAGE_REQ      CfgReq;
  GUNYAH_RM_MEM_RECLAIM_REQ          ReclaimReq;
  BOOLEAN                            HasMemHandle  = FALSE;
  BOOLEAN                            VmInitialized = FALSE;

  if (OutResult == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  NP_ZERO_MEM (&Res, sizeof (Res));
  Res.Magic        = NP05J_GUNYAH_PHASE0_RESULT_MAGIC;
  Res.Version      = 1U;
  Res.StageReached = GUNYAH_PHASE0_STAGE_NONE;
  Res.TryVmInit    = TryVmInit ? 1U : 0U;
  Res.MemHandle    = GUNYAH_MEM_HANDLE_INVAL;
  Res.ParcelPa     = ParcelPa;
  Res.ParcelSize   = ParcelSize;
  Res.LastRmErr    = -1;

  if (Layout == NULL) {
    NP_COPY_MEM (OutResult, &Res, sizeof (Res));
    return EFI_INVALID_PARAMETER;
  }

  if (!mState.IsGunyahActive || !mState.RmDt.Found) {
    NP_COPY_MEM (OutResult, &Res, sizeof (Res));
    return EFI_NOT_READY;
  }

  DtbPtr = (GuestDtb != NULL) ? GuestDtb : (CONST VOID *)gNp05jSunpWsl2GuestDtb;
  DtbLen = (GuestDtb != NULL) ? GuestDtbSize : NP05J_SUNP_WSL2_GUEST_DTB_SIZE;

  /* SM8750 rm.elf @ 0x42e94..0x42ea8: map_dtb -> memparcel_map_rm -> range_alloc
   * REQUIRES DtbSize >= 0x1000 AND (DtbSize & 0xFFF) == 0, else VM_INIT returns
   * RmErr = 10 (GUNYAH_RM_ERROR_MEM_INVALID @ 0x5008c)! Use >= 64 KiB for DTBO headroom. */
  DtbRegionSize = ((UINT64)DtbLen + (GUNYAH_RM_PAGE_SIZE - 1ULL)) & ~(GUNYAH_RM_PAGE_SIZE - 1ULL);
  if (DtbRegionSize < GUNYAH_DTB_REGION_MIN_SIZE) {
    DtbRegionSize = GUNYAH_DTB_REGION_MIN_SIZE;
  }
  Res.DtbSize = (UINT32)DtbRegionSize;

  if (!GunyahValidateSunpGuestDtb (DtbPtr, DtbLen) ||
      (Layout->ImageSize == 0ULL) ||
      (Layout->MinParcelSize < GUNYAH_PHASE0_MIN_PARCEL_SIZE) ||
      ((Layout->MinParcelSize & 0x1FFFFFULL) != 0ULL) ||
      (ParcelPa < 0x80000000ULL) ||
      ((ParcelPa & 0x1FFFFFULL) != 0ULL) ||
      (ParcelSize < Layout->MinParcelSize) ||
      ((ParcelSize & 0x1FFFFFULL) != 0ULL) ||
      ((ParcelPa + ParcelSize) < ParcelPa) ||
      ((ParcelPa + ParcelSize) > NP05J_HLOS_PA_36BIT_LIMIT) ||
      ((Layout->DtbOffset & (GUNYAH_RM_PAGE_SIZE - 1ULL)) != 0ULL) ||
      (DtbRegionSize < GUNYAH_RM_PAGE_SIZE) ||
      ((DtbRegionSize & (GUNYAH_RM_PAGE_SIZE - 1ULL)) != 0ULL) ||
      ((Layout->ImageOffset + Layout->ImageSize) < Layout->ImageOffset) ||
      ((Layout->ImageOffset + Layout->ImageSize) > Layout->DtbOffset) ||
      ((Layout->DtbOffset + DtbRegionSize) < Layout->DtbOffset) ||
      ((Layout->DtbOffset + DtbRegionSize) > ParcelSize)) {
    NP_COPY_MEM (OutResult, &Res, sizeof (Res));
    return EFI_INVALID_PARAMETER;
  }

  Res.StageReached = GUNYAH_PHASE0_STAGE_DTB_VALID;
  OverallStatus    = EFI_SUCCESS;

  /* Stage 1: VM_ALLOCATE (0x56000001) */
  VmidReq.Vmid     = 0U;
  VmidReq.Reserved = 0U;
  RespLen          = sizeof (RespBuf);
  RmErr            = -1;
  Res.LastMsgId    = GUNYAH_RM_RPC_VM_ALLOCATE;
  Status = GunyahRmSendRpc (GUNYAH_RM_RPC_VM_ALLOCATE, &VmidReq, sizeof (VmidReq), &RmErr, RespBuf, &RespLen);
  Res.LastRmErr = RmErr;
  if (EFI_ERROR (Status) || (RmErr != 0) || (RespLen < 4U)) {
    OverallStatus = EFI_ERROR (Status) ? Status : EFI_DEVICE_ERROR;
    goto Cleanup;
  }
  {
    UINT16  AllocVmid = 0U;
    NP_COPY_MEM (&AllocVmid, RespBuf, sizeof (UINT16));
    if ((AllocVmid == 0U) || (AllocVmid == GUNYAH_VMID_INVAL)) {
      OverallStatus = EFI_PROTOCOL_ERROR;
      goto Cleanup;
    }
    Res.AllocatedVmid = AllocVmid;
    Res.StageReached  = GUNYAH_PHASE0_STAGE_VM_ALLOCATED;
  }

  /* Stage 2: MEM_LEND (0x51000012, 40 B) — MU-5 clean+invalidate before Stage-2 revoke */
#ifndef NP05J_HOST_TEST
  WriteBackInvalidateDataCacheRange ((VOID *)(UINTN)ParcelPa, (UINTN)ParcelSize);
  MemoryFence ();
#endif
  NP_ZERO_MEM (&LendReq, sizeof (LendReq));
  LendReq.MemType          = GUNYAH_RM_MEM_TYPE_NORMAL;
  LendReq.AclCount         = 1U;
  LendReq.Acl[0].Vmid      = Res.AllocatedVmid;
  LendReq.Acl[0].Perms     = GUNYAH_RM_MEM_ACL_PERM_RWX;
  LendReq.SglCount         = 1U;
  LendReq.Sgl[0].IpaBase   = ParcelPa;
  LendReq.Sgl[0].Size      = ParcelSize;
  LendReq.MemAttrCount     = 0U;

  RespLen       = sizeof (RespBuf);
  RmErr         = -1;
  Res.LastMsgId = GUNYAH_RM_RPC_MEM_LEND;
  Status = GunyahRmSendRpc (GUNYAH_RM_RPC_MEM_LEND, &LendReq, sizeof (LendReq), &RmErr, RespBuf, &RespLen);
  Res.LastRmErr = RmErr;
  if (EFI_ERROR (Status) || (RmErr != 0) || (RespLen < 4U)) {
    OverallStatus = EFI_ERROR (Status) ? Status : EFI_DEVICE_ERROR;
    goto Cleanup;
  }
  NP_COPY_MEM (&Res.MemHandle, RespBuf, sizeof (UINT32));
  HasMemHandle     = TRUE;
  Res.StageReached = GUNYAH_PHASE0_STAGE_MEM_LENT;

  /* Stage 3: VM_CONFIG_IMAGE (0x56000009, 40 B, auth=0 RM_VM_AUTH_NONE) */
  NP_ZERO_MEM (&CfgReq, sizeof (CfgReq));
  CfgReq.Vmid          = Res.AllocatedVmid;
  CfgReq.AuthMechanism = GUNYAH_RM_VM_AUTH_NONE;
  CfgReq.MemHandle     = Res.MemHandle;
  CfgReq.ImageOffset   = Layout->ImageOffset;
  CfgReq.ImageSize     = Layout->ImageSize;
  CfgReq.DtbOffset     = Layout->DtbOffset;
  CfgReq.DtbSize       = DtbRegionSize;

  RespLen       = sizeof (RespBuf);
  RmErr         = -1;
  Res.LastMsgId = GUNYAH_RM_RPC_VM_CONFIG_IMAGE;
  Status = GunyahRmSendRpc (GUNYAH_RM_RPC_VM_CONFIG_IMAGE, &CfgReq, sizeof (CfgReq), &RmErr, RespBuf, &RespLen);
  Res.LastRmErr = RmErr;
  if (EFI_ERROR (Status) || (RmErr != 0)) {
    OverallStatus = EFI_ERROR (Status) ? Status : EFI_DEVICE_ERROR;
    goto Cleanup;
  }
  Res.StageReached = GUNYAH_PHASE0_STAGE_IMAGE_CONFIGED;

#ifndef NP05J_HOST_TEST
  {
    GUNYAH_RM_VM_SET_ADDR_LAYOUT_REQ  LayReq;
    INT32                             LayErr = -1;
    NP_ZERO_MEM (&LayReq, sizeof (LayReq));
    LayReq.Vmid      = Res.AllocatedVmid;
    LayReq.RangeId   = GUNYAH_RM_RANGE_ID_IMAGE;
    LayReq.RangeBase = 0x80000000ULL;
    LayReq.RangeSize = ParcelSize;
    RespLen          = sizeof (RespBuf);
    (VOID)GunyahRmSendRpc (GUNYAH_RM_RPC_VM_SET_ADDR_LAYOUT, &LayReq, sizeof (LayReq), &LayErr, RespBuf, &RespLen);
  }
#endif

  /* Stage 4 (optional): VM_INIT (0x5600000B) */
  if (TryVmInit) {
    VmidReq.Vmid     = Res.AllocatedVmid;
    VmidReq.Reserved = 0U;
    RespLen          = sizeof (RespBuf);
    RmErr            = -1;
    Res.LastMsgId    = GUNYAH_RM_RPC_VM_INIT;
    Status = GunyahRmSendRpc (GUNYAH_RM_RPC_VM_INIT, &VmidReq, sizeof (VmidReq), &RmErr, RespBuf, &RespLen);
    Res.LastRmErr = RmErr;
    if (EFI_ERROR (Status) || (RmErr != 0)) {
      OverallStatus = EFI_ERROR (Status) ? Status : EFI_DEVICE_ERROR;
      goto Cleanup;
    }
    VmInitialized    = TRUE;
    Res.StageReached = GUNYAH_PHASE0_STAGE_VM_INITIALIZED;
  }

Cleanup:
#ifdef NP05J_HOST_TEST
  if (VmInitialized) {
#else
  if ((Res.AllocatedVmid != 0U) && (VmInitialized || (Res.StageReached >= GUNYAH_PHASE0_STAGE_IMAGE_CONFIGED))) {
#endif
    VmidReq.Vmid     = Res.AllocatedVmid;
    VmidReq.Reserved = 0U;
    RespLen          = sizeof (RespBuf);
    RmErr            = -1;
    (VOID)GunyahRmSendRpc (GUNYAH_RM_RPC_VM_RESET, &VmidReq, sizeof (VmidReq), &RmErr, RespBuf, &RespLen);
    Res.ResetRmErr   = RmErr;
  }

  if (HasMemHandle) {
    ReclaimReq.MemHandle = Res.MemHandle;
    ReclaimReq.Flags     = 0U;
    RespLen              = sizeof (RespBuf);
    RmErr                = -1;
    Status = GunyahRmSendRpc (GUNYAH_RM_RPC_MEM_RECLAIM, &ReclaimReq, sizeof (ReclaimReq), &RmErr, RespBuf, &RespLen);
    Res.ReclaimRmErr = RmErr;
    if (!EFI_ERROR (Status) && (RmErr == 0)) {
      Res.MemReclaimedOk = 1U;
    } else if (!EFI_ERROR (OverallStatus)) {
      OverallStatus = EFI_DEVICE_ERROR;
    }
  } else {
    Res.MemReclaimedOk = 1U;
  }

  if (Res.AllocatedVmid != 0U) {
    VmidReq.Vmid     = Res.AllocatedVmid;
    VmidReq.Reserved = 0U;
    RespLen          = sizeof (RespBuf);
    RmErr            = -1;
    Status = GunyahRmSendRpc (GUNYAH_RM_RPC_VM_DEALLOCATE, &VmidReq, sizeof (VmidReq), &RmErr, RespBuf, &RespLen);
    Res.DeallocRmErr = RmErr;
    if ((EFI_ERROR (Status) || (RmErr != 0)) && !EFI_ERROR (OverallStatus)) {
      OverallStatus = EFI_DEVICE_ERROR;
    }
  }

  if (!EFI_ERROR (OverallStatus)) {
    Res.StageReached = GUNYAH_PHASE0_STAGE_CLEANED_UP;
  }

  NP_COPY_MEM (OutResult, &Res, sizeof (Res));
  return OverallStatus;
}

EFI_STATUS
EFIAPI
GunyahRmRunPhase0Wsl2SmokeTest (
  IN  CONST VOID                  *GuestDtb OPTIONAL,
  IN  UINT32                       GuestDtbSize,
  IN  UINT64                       ParcelPa,
  IN  UINT64                       ParcelSize,
  IN  BOOLEAN                      TryVmInit,
  OUT NP05J_GUNYAH_PHASE0_RESULT  *OutResult
  )
{
  CONST NP05J_GUNYAH_GUEST_LAYOUT  Phase0Layout = {
    GUNYAH_PHASE0_IMAGE_OFFSET,
    GUNYAH_PHASE0_IMAGE_SIZE,
    GUNYAH_PHASE0_DTB_OFFSET,
    GUNYAH_PHASE0_MIN_PARCEL_SIZE
  };

  return GunyahRmRunWsl2GuestConfigTest (
           &Phase0Layout,
           GuestDtb,
           GuestDtbSize,
           ParcelPa,
           ParcelSize,
           TryVmInit,
           OutResult
           );
}

EFI_STATUS
EFIAPI
GunyahRmRunPhase1Wsl2BootConfigTest (
  IN  CONST VOID                  *KernelImage OPTIONAL,
  IN  UINTN                        KernelImageSize,
  IN  CONST VOID                  *GuestDtb OPTIONAL,
  IN  UINT32                       GuestDtbSize,
  IN  UINT64                       ParcelPa,
  IN  UINT64                       ParcelSize,
  IN  BOOLEAN                      TryVmInit,
  OUT NP05J_GUNYAH_PHASE0_RESULT  *OutResult
  )
{
  NP05J_GUNYAH_GUEST_LAYOUT  Phase1Layout;

  if (OutResult == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  Phase1Layout.ImageOffset   = GUNYAH_PHASE1_IMAGE_OFFSET;
  Phase1Layout.ImageSize     = GUNYAH_PHASE1_DEFAULT_IMAGE_SIZE;
  Phase1Layout.DtbOffset     = GUNYAH_PHASE1_DTB_OFFSET;
  Phase1Layout.MinParcelSize = GUNYAH_PHASE1_MIN_PARCEL_SIZE;

  if ((KernelImage != NULL) || (KernelImageSize != 0U)) {
    UINT64  TextOff = 0ULL;
    UINT64  ImgSize = 0ULL;

    if (!GunyahValidateArm64KernelImage (KernelImage, KernelImageSize, &TextOff, &ImgSize, NULL)) {
      NP_ZERO_MEM (OutResult, sizeof (*OutResult));
      OutResult->Magic        = NP05J_GUNYAH_PHASE0_RESULT_MAGIC;
      OutResult->Version      = 1U;
      OutResult->StageReached = GUNYAH_PHASE0_STAGE_NONE;
      OutResult->TryVmInit    = TryVmInit ? 1U : 0U;
      OutResult->MemHandle    = GUNYAH_MEM_HANDLE_INVAL;
      OutResult->ParcelPa     = ParcelPa;
      OutResult->ParcelSize   = ParcelSize;
      OutResult->LastRmErr    = -1;
      return EFI_INVALID_PARAMETER;
    }
    Phase1Layout.ImageOffset = TextOff;
    Phase1Layout.ImageSize   = ImgSize;
  }

  return GunyahRmRunWsl2GuestConfigTest (
           &Phase1Layout,
           GuestDtb,
           GuestDtbSize,
           ParcelPa,
           ParcelSize,
           TryVmInit,
           OutResult
           );
}

BOOLEAN
GunyahEnsureGlobalSyncFromMailbox (
  IN OUT NP05J_HYP_TELEMETRY  *Mailbox,
  IN     UINT32                CurEl,
  OUT    NP05J_HYP_TELEMETRY  *OutTelemetry,
  OUT    BOOLEAN              *UsedSmcFallback OPTIONAL
  )
{
  BOOLEAN  RepairedLegacy = FALSE;

  if (UsedSmcFallback != NULL) {
    *UsedSmcFallback = FALSE;
  }
  if ((Mailbox == NULL) || (OutTelemetry == NULL)) {
    return FALSE;
  }

  if (Np05jValidateOrRepairLegacyHypTelemetry (Mailbox, &RepairedLegacy) &&
      (Mailbox->CurrentEl == 1U) &&
      (Mailbox->TotalEntries > 0U) &&
      (Mailbox->OkCount == Mailbox->TotalEntries)) {
    NP_COPY_MEM (OutTelemetry, Mailbox, sizeof (NP05J_HYP_TELEMETRY));
    return TRUE;
  }

  if (CurEl != 1U) {
    return FALSE;
  }

  /* Invoke SMC64 0x42000c16 fallback for Global_SYNC (0x82600000, 1 MiB) */
#ifdef NP05J_HOST_TEST
  {
    UINT64  SmcErr = Np05jHostSmcHypAssign64 ();
    NP_ZERO_MEM (Mailbox, sizeof (*Mailbox));
    Mailbox->Magic        = NP05J_HYP_TELEMETRY_MAGIC;
    Mailbox->CurrentEl    = 1U;
    Mailbox->TotalEntries = 1U;
    Mailbox->OkCount      = (SmcErr == 0ULL) ? 1U : 0U;
    Mailbox->FirstErrX0   = SmcErr;
    Mailbox->FirstErrX1   = 0ULL;
    Mailbox->FirstErrIdx  = (SmcErr == 0ULL) ? 0xFFFFFFFFU : 0U;
    Mailbox->Checksum     = Np05jComputeHypTelemetryChecksum (Mailbox);
    NP_COPY_MEM (OutTelemetry, Mailbox, sizeof (NP05J_HYP_TELEMETRY));
    if (UsedSmcFallback != NULL) {
      *UsedSmcFallback = TRUE;
    }
    return (SmcErr == 0ULL);
  }
#else
  {
    typedef struct {
      UINT64  Pa;
      UINT64  Size;
      UINT32  SrcVm;
      UINT32  Pad0;
      struct {
        UINT32  Vm;
        UINT32  Perm;
        UINT64  Ctx;
        UINT64  CtxSize;
      } Dst[2];
      UINT64  SrcSize;
      UINT64  DstPtr;
      UINT64  DstSize;
      UINT64  Pad1;
    } HYP_ASSIGN_SCRATCH;

    STATIC HYP_ASSIGN_SCRATCH __attribute__((aligned (64)))  mScratch;
    CONST UINT32                                            DstVmids[2] = { VMID_HLOS, VMID_CDSP };
    CONST UINT32                                            DstPerms[2] = { PERM_RW, PERM_RW };
    ARM_SMC_ARGS                                            Args;
    BOOLEAN                                                 SmcOk;

    NP05J_SMC_STATIC_ASSERT_ALLOWED (SMC_HYP_ASSIGN_64);

    /* Silicon preflight: 47-entry SMC table + 62 allow_hlos==1 rules (Rule id=52) + 36-bit HLOS PA */
    if (!GunyahHypValidateSmc (SMC_HYP_ASSIGN_64, HYP_ASSIGN_ARG_INFO) ||
        !GunyahHypValidateAssignHlos (1ULL << VMID_HLOS, 2U, DstVmids, DstPerms) ||
        ((NP05J_GLOBAL_SYNC_PA & 0xFFFULL) != 0ULL) ||
        ((NP05J_GLOBAL_SYNC_SIZE & 0xFFFULL) != 0ULL) ||
        (NP05J_GLOBAL_SYNC_PA < 0x80000000ULL) ||
        ((NP05J_GLOBAL_SYNC_PA + NP05J_GLOBAL_SYNC_SIZE) > NP05J_HLOS_PA_36BIT_LIMIT)) {
      return FALSE;
    }

    ZeroMem (&mScratch, sizeof (mScratch));
    mScratch.Pa             = NP05J_GLOBAL_SYNC_PA;
    mScratch.Size           = NP05J_GLOBAL_SYNC_SIZE;
    mScratch.SrcVm          = VMID_HLOS;
    mScratch.Dst[0].Vm      = VMID_HLOS;
    mScratch.Dst[0].Perm    = PERM_RW;
    mScratch.Dst[1].Vm      = VMID_CDSP;
    mScratch.Dst[1].Perm    = PERM_RW;
    mScratch.SrcSize        = sizeof (UINT32);
    mScratch.DstPtr         = (UINT64)(UINTN)&mScratch.Dst[0];
    mScratch.DstSize        = sizeof (mScratch.Dst);

    ZeroMem (&Args, sizeof (Args));
    Args.Arg0 = SMC_HYP_ASSIGN_64;
    Args.Arg1 = HYP_ASSIGN_ARG_INFO;
    Args.Arg2 = (UINT64)(UINTN)&mScratch.Pa;
    Args.Arg3 = 16ULL;
    Args.Arg4 = (UINT64)(UINTN)&mScratch.SrcVm;
    Args.Arg5 = (UINT64)(UINTN)&mScratch.SrcSize;
    (VOID)Np05jSmcCallWithBuffer (
            &Args,
            NP05J_SMC_FLAG_QCOM_DEFAULT,
            &mScratch,
            sizeof (mScratch),
            NP05J_SMC_CACHE_WBINV_BEFORE,
            NULL
            );

    /* NP05J hyp.img 0xb4fd4..0xb4fe0 & 0xb54dc..0xb54e0:
     * HYP_ASSIGN succeeds iff x0 == 0 AND x1 (AC status out[0]) == 0. */
    SmcOk = (Args.Arg0 == 0ULL) && (Args.Arg1 == 0ULL);

    ZeroMem (Mailbox, sizeof (*Mailbox));
    Mailbox->Magic        = NP05J_HYP_TELEMETRY_MAGIC;
    Mailbox->CurrentEl    = CurEl;
    Mailbox->TotalEntries = 1U;
    Mailbox->OkCount      = SmcOk ? 1U : 0U;
    Mailbox->FirstErrX0   = Args.Arg0;
    Mailbox->FirstErrX1   = Args.Arg1;
    Mailbox->FirstErrIdx  = SmcOk ? 0xFFFFFFFFU : 0U;
    Mailbox->Checksum     = Np05jComputeHypTelemetryChecksum (Mailbox);
    WriteBackDataCacheRange (Mailbox, sizeof (*Mailbox));

    NP_COPY_MEM (OutTelemetry, Mailbox, sizeof (NP05J_HYP_TELEMETRY));
    if (UsedSmcFallback != NULL) {
      *UsedSmcFallback = TRUE;
    }
    return SmcOk;
  }
#endif
}

EFI_STATUS
GunyahRmDecodeHypResourcesReply (
  IN     INT32                          RmErr,
  OUT    INT32                         *OutRmError OPTIONAL,
  IN     CONST UINT8                   *RawBuf,
  IN     UINTN                          RawLen,
  OUT    GUNYAH_RM_HYP_RESOURCE_ENTRY  *Entries,
  IN OUT UINTN                         *EntryCount
  )
{
  UINT32  Count;
  UINTN   PayloadBytes;
  UINTN   Cap;

  if ((EntryCount == NULL) || ((Entries == NULL) && (*EntryCount != 0U))) {
    return EFI_INVALID_PARAMETER;
  }
  if (OutRmError != NULL) {
    *OutRmError = RmErr;
  }
  /* MU-4: fail closed on non-zero RM error even when OutRmError == NULL */
  if (RmErr != 0) {
    return EFI_DEVICE_ERROR;
  }
  if ((RawBuf == NULL) || (RawLen < sizeof (UINT32))) {
    return EFI_DEVICE_ERROR;
  }

  NP_COPY_MEM (&Count, RawBuf, sizeof (UINT32));
  PayloadBytes = RawLen - sizeof (UINT32);
  if (((UINTN)Count > (PayloadBytes / sizeof (GUNYAH_RM_HYP_RESOURCE_ENTRY))) ||
      (PayloadBytes != ((UINTN)Count * sizeof (GUNYAH_RM_HYP_RESOURCE_ENTRY)))) {
    return EFI_DEVICE_ERROR;
  }

  Cap         = *EntryCount;
  *EntryCount = (UINTN)Count;
  if ((Entries != NULL) && (Cap < (UINTN)Count)) {
    if (Cap > 0U) {
      NP_COPY_MEM (Entries, RawBuf + sizeof (UINT32), Cap * sizeof (GUNYAH_RM_HYP_RESOURCE_ENTRY));
    }
    return EFI_BUFFER_TOO_SMALL;
  }
  if ((Entries != NULL) && (Count > 0U)) {
    NP_COPY_MEM (Entries, RawBuf + sizeof (UINT32), (UINTN)Count * sizeof (GUNYAH_RM_HYP_RESOURCE_ENTRY));
  }
  return EFI_SUCCESS;
}

BOOLEAN
GunyahAlignWbRangeChecked (
  IN  UINT64   Base,
  IN  UINT64   Length,
  OUT UINT64  *OutPageBase,
  OUT UINT64  *OutPageLen
  )
{
  UINT64  PageBase;
  UINT64  UnalignedSpan;
  UINT64  PageLen;

  if ((OutPageBase == NULL) || (OutPageLen == NULL) || (Length == 0ULL)) {
    return FALSE;
  }
  /* MU-6: enforce [0x80000000, 64 GiB) 36-bit HLOS PA range before alignment arithmetic */
  if ((Base < 0x80000000ULL) || (Base >= NP05J_HLOS_PA_36BIT_LIMIT) ||
      (Length > (NP05J_HLOS_PA_36BIT_LIMIT - Base))) {
    return FALSE;
  }

  PageBase      = Base & ~0xFFFULL;
  UnalignedSpan = (Base - PageBase) + Length;
  if (UnalignedSpan > (0xFFFFFFFFFFFFFFFFULL - 0xFFFULL)) {
    return FALSE;
  }
  PageLen = (UnalignedSpan + 0xFFFULL) & ~0xFFFULL;
  if (((PageBase + PageLen) < PageBase) || ((PageBase + PageLen) > NP05J_HLOS_PA_36BIT_LIMIT)) {
    return FALSE;
  }

  *OutPageBase = PageBase;
  *OutPageLen  = PageLen;
  return TRUE;
}

#ifdef NP05J_HOST_TEST
VOID
GunyahRmHostSetTestState (
  IN BOOLEAN                   IsActive,
  IN CONST GUNYAH_RM_DT_INFO  *RmDt
  )
{
  mState.IsGunyahActive = IsActive;
  if (RmDt != NULL) {
    NP_COPY_MEM (&mState.RmDt, RmDt, sizeof (*RmDt));
  }
  mState.NextSeqNum = 1U;
}
#endif

#ifndef NP05J_HOST_TEST

#include <Library/ArmLib.h>

#include <Library/DxeServicesTableLib.h>

#define NP05J_SCM_HYP_GET_BOOT_INFO_STRUCT  NP05J_SCM_HYP_GET_BOOT_INFO_ID /* wire SMC64 0x42000609 */
#define NP05J_HYP_BOOT_INFO_MAGIC           0xC06B0071U
#define NP05J_HYP_BOOT_INFO_TYPE_DTBO       2U
#define NP05J_HYP_BOOT_INFO_PAGE            0x1000ULL
#define NP05J_HYP_DTBO_MAX_SIZE             (2U * 1024U * 1024U)
#define NP05J_HYP_DDR_MIN_PA                0x80000000ULL

/**
  Ensure [Base, Base+Length) is described by GCD and mapped write-back cacheable.
  NonExistent ranges are added as Reserved+WB (like stock RmVmDxe); already-described
  ranges are only accepted if they are not MMIO and already carry EFI_MEMORY_WB
  (existing attributes are never changed). *Added reports a range we must remove.
**/
STATIC
BOOLEAN
GunyahEnsureWbMapped (
  IN  UINT64    Base,
  IN  UINT64    Length,
  OUT BOOLEAN  *Added,
  OUT UINT64   *PageBase,
  OUT UINT64   *PageLen
  )
{
  EFI_GCD_MEMORY_SPACE_DESCRIPTOR  Desc;
  EFI_STATUS                       Status;

  *Added    = FALSE;
  *PageBase = 0ULL;
  *PageLen  = 0ULL;

  if (!GunyahAlignWbRangeChecked (Base, Length, PageBase, PageLen)) {
    return FALSE;
  }

  Status = gDS->GetMemorySpaceDescriptor (*PageBase, &Desc);
  if (EFI_ERROR (Status) ||
      ((*PageBase + *PageLen) > (Desc.BaseAddress + Desc.Length))) {
    return FALSE;
  }

  if (Desc.GcdMemoryType == EfiGcdMemoryTypeNonExistent) {
    Status = gDS->AddMemorySpace (EfiGcdMemoryTypeReserved, *PageBase, *PageLen, EFI_MEMORY_WB);
    if (EFI_ERROR (Status)) {
      return FALSE;
    }
    *Added = TRUE;
    Status = gDS->SetMemorySpaceAttributes (*PageBase, *PageLen, EFI_MEMORY_WB);
    if (EFI_ERROR (Status)) {
      (VOID)gDS->RemoveMemorySpace (*PageBase, *PageLen);
      *Added = FALSE;
      return FALSE;
    }
    return TRUE;
  }

  if ((Desc.GcdMemoryType == EfiGcdMemoryTypeMemoryMappedIo) ||
      ((Desc.Attributes & EFI_MEMORY_WB) == 0ULL)) {
    return FALSE;
  }
  return TRUE;
}

/**
  Discover RM MsgQ TX/RX CapIDs + VIRQs from the live Gunyah DTBO reported by
  HYP_GET_BOOT_INFO_STRUCT. Out is written only on success.
**/
STATIC
EFI_STATUS
GunyahRmDiscoverViaHypBootInfo (
  OUT GUNYAH_RM_DT_INFO  *Out
  )
{
  UINT64                     Params[10];
  UINT64                     Results[4];
  UINT64                     InfoPa;
  UINT64                     InfoPage;
  UINT64                     InfoLen;
  BOOLEAN                    InfoAdded;
  UINT64                     DtboPa;
  UINT64                     DtboSize;
  UINT64                     DtboPage;
  UINT64                     DtboLen;
  BOOLEAN                    DtboAdded;
  CONST UINT8               *Info;
  UINT32                     Magic;
  UINT32                     InfoType;
  EFI_STATUS                 Status;

  NP05J_SMC_STATIC_ASSERT_ALLOWED (NP05J_SCM_HYP_GET_BOOT_INFO_STRUCT);
  if (!GunyahHypValidateSmc (NP05J_SCM_HYP_GET_BOOT_INFO_STRUCT, 0U)) {
    return EFI_UNSUPPORTED;
  }

  ZeroMem (Params, sizeof (Params));
  ZeroMem (Results, sizeof (Results));
  Status = Np05jScmSipSysCall (NP05J_SCM_HYP_GET_BOOT_INFO_STRUCT, 0U, Params, Results);
  if (Status == EFI_NOT_FOUND) {
    DEBUG ((DEBUG_WARN, "[GunyahRmDxe] 0x609 fallback: QCOM_SCM_PROTOCOL unavailable (%r)\n", Status));
    return EFI_NOT_FOUND;
  }
  InfoPa = Results[1];
  DEBUG ((
    DEBUG_WARN,
    "[GunyahRmDxe] SMC64 0x42000609 HYP_GET_BOOT_INFO_STRUCT: %r R0=0x%lx R1=0x%lx R2=0x%lx\n",
    Status,
    Results[0],
    Results[1],
    Results[2]
    ));
  /* NP05J hyp.img 0x04f840..0x04f84c / 0x04f510: returns Results[0] = -1 if boot_info_paddr == 0 */
  if (EFI_ERROR (Status) || (Results[0] != 0ULL) || (InfoPa == 0ULL) ||
      ((InfoPa & (NP05J_HYP_BOOT_INFO_PAGE - 1ULL)) != 0ULL)) {
    return EFI_DEVICE_ERROR;
  }

  if (!GunyahEnsureWbMapped (InfoPa, NP05J_HYP_BOOT_INFO_PAGE, &InfoAdded, &InfoPage, &InfoLen)) {
    DEBUG ((DEBUG_WARN, "[GunyahRmDxe] 0x609 fallback: cannot map HypBootInfo @ 0x%lx\n", InfoPa));
    return EFI_ACCESS_DENIED;
  }

  /* MU-2: use DC CIVAC (clean+invalidate) so shared 64B cache lines never lose dirty data */
  if (InfoAdded) {
    WriteBackInvalidateDataCacheRange ((VOID *)(UINTN)InfoPa, (UINTN)NP05J_HYP_BOOT_INFO_PAGE);
  }
  Info     = (CONST UINT8 *)(UINTN)InfoPa;
  CopyMem (&Magic,    Info + 0x00, sizeof (Magic));
  CopyMem (&InfoType, Info + 0x14, sizeof (InfoType));
  CopyMem (&DtboPa,   Info + 0x18, sizeof (DtboPa));
  CopyMem (&DtboSize, Info + 0x20, sizeof (DtboSize));

  if (InfoAdded) {
    (VOID)gDS->RemoveMemorySpace (InfoPage, InfoLen);
  }

  DEBUG ((
    DEBUG_WARN,
    "[GunyahRmDxe] HypBootInfo magic=0x%08x type=%u DTBO=0x%lx size=0x%lx\n",
    Magic,
    InfoType,
    DtboPa,
    DtboSize
    ));
  if ((Magic != NP05J_HYP_BOOT_INFO_MAGIC) || (InfoType != NP05J_HYP_BOOT_INFO_TYPE_DTBO) ||
      (DtboSize < 40ULL) || (DtboSize > (UINT64)NP05J_HYP_DTBO_MAX_SIZE)) {
    return EFI_COMPROMISED_DATA;
  }

  if (!GunyahEnsureWbMapped (DtboPa, DtboSize, &DtboAdded, &DtboPage, &DtboLen)) {
    DEBUG ((DEBUG_WARN, "[GunyahRmDxe] 0x609 fallback: cannot map DTBO @ 0x%lx\n", DtboPa));
    return EFI_ACCESS_DENIED;
  }

  if (DtboAdded) {
    WriteBackInvalidateDataCacheRange ((VOID *)(UINTN)DtboPa, (UINTN)DtboSize);
  }
  Status = GunyahFdtFindRmNode ((CONST VOID *)(UINTN)DtboPa, (UINT32)DtboSize, Out);

  if (DtboAdded) {
    (VOID)gDS->RemoveMemorySpace (DtboPage, DtboLen);
  }
  return Status;
}



static VOID *
EFIAPI
ReserveFdtPagesAlloc (
  IN UINTN  SizeBytes,
  IN VOID  *Context OPTIONAL
  )
{
  EFI_PHYSICAL_ADDRESS  Addr = 0ULL;
  EFI_STATUS            Status;
  UINTN                 Pages;

  (VOID)Context;
  if ((gBS == NULL) || (SizeBytes == 0U)) {
    return NULL;
  }

  Pages  = EFI_SIZE_TO_PAGES (SizeBytes);
  Status = gBS->AllocatePages (AllocateAnyPages, EfiReservedMemoryType, Pages, &Addr);
  if (EFI_ERROR (Status) || (Addr == 0ULL)) {
    return NULL;
  }
  return (VOID *)(UINTN)Addr;
}

static VOID
QuiesceGicdSpiIntId (
  IN UINT32  IntId
  )
{
  UINT64  EnAddr  = 0ULL;
  UINT64  PndAddr = 0ULL;
  UINT64  ActAddr = 0ULL;
  UINT32  Mask    = 0U;

  if (!Np05jGicdRegForIntId (SM8750_GICD_ICENABLER_BASE, IntId, &EnAddr, &Mask)) {
    return;
  }
  (VOID)Np05jGicdRegForIntId (SM8750_GICD_ICPENDR_BASE, IntId, &PndAddr, NULL);
  (VOID)Np05jGicdRegForIntId (SM8750_GICD_ICACTIVER_BASE, IntId, &ActAddr, NULL);

  /* Mask first (GICD_ICENABLER), barrier, then clear pending + active latches */
  MmioWrite32 ((UINTN)EnAddr, Mask);
  MemoryFence ();
  MmioWrite32 ((UINTN)PndAddr, Mask);
  MmioWrite32 ((UINTN)ActAddr, Mask);
}

static VOID
ClearRmSpiPendingBit (
  IN UINT32  SpiNum
  )
{
  if (SpiNum != 0U) {
    QuiesceGicdSpiIntId (SpiNum + 32U);
  }
}

/* Platform SPIs that XBL/DisplayDxe/QUPv3 can leave enabled+pending across EBS:
 *   115 (SPI  83): MDP VSYNC   -> GICD_ICENABLER3  0x1600018C / ICPENDR3  0x1600028C = 0x00080000
 *   493 (SPI 461): QUP HSUART14-> GICD_ICENABLER15 0x160001BC / ICPENDR15 0x160002BC = 0x00002000
 *   499 (SPI 467): QUP I2C3    -> GICD_ICENABLER15 0x160001BC / ICPENDR15 0x160002BC = 0x00080000
 *   500 (SPI 468): QUP I2C4    -> GICD_ICENABLER15 0x160001BC / ICPENDR15 0x160002BC = 0x00100000
 *   504 (SPI 472): QUP I2C8    -> GICD_ICENABLER15 0x160001BC / ICPENDR15 0x160002BC = 0x01000000 */
STATIC CONST UINT32  mEbsQuiescePlatformIntIds[] = {
  115U,
  493U,
  499U,
  500U,
  504U
};

/* Embedded SM8750P SunP FDT[7] Dual-Phase Guest DTB (`gNp05jSunpWsl2GuestDtb`, 2,943 B,
 * `qcom,vm-config` / `qcom,vm-1.0` / `fdt,unified` / `vgic@16000000` / `rm-rpc` /
 * `virtio-mmio@0` [0x11] / `virtio-mmio@1` [0x10] / `swiotlb-shm` [0x12] / `vrtc-pl031`)
 * is provided by Np05jSunpWsl2GuestDtb.h. */

STATIC BOOLEAN
GunyahHypAssignRangeValidated (
  IN  UINT64        Pa,
  IN  UINT64        Size,
  IN  UINT32        SrcCount,
  IN  CONST UINT32  *SrcVmids,
  IN  UINT32        DstCount,
  IN  CONST UINT32  *DstVmids,
  IN  CONST UINT32  *DstPerms,
  OUT UINT64        *OutX0 OPTIONAL,
  OUT UINT64        *OutX1 OPTIONAL
  )
{
  typedef struct {
    UINT64  Pa;
    UINT64  Size;
    UINT32  SrcVm[2];
    struct {
      UINT32  Vm;
      UINT32  Perm;
      UINT64  Ctx;
      UINT64  CtxSize;
    } Dst[2];
    UINT64  SrcSize;
    UINT64  DstPtr;
    UINT64  DstSize;
    UINT64  Pad;
  } HYP_ASSIGN_RANGE_SCRATCH;

  STATIC HYP_ASSIGN_RANGE_SCRATCH __attribute__((aligned (64)))  mRangeScratch;
  UINT64                                                         SrcBitmap = 0ULL;
  ARM_SMC_ARGS                                                   Args;
  UINT32                                                         Idx;

  if (OutX0 != NULL) {
    *OutX0 = 0xFFFFFFFFFFFFFFFFULL;
  }
  if (OutX1 != NULL) {
    *OutX1 = 0xFFFFFFFFFFFFFFFFULL;
  }

  if ((SrcCount < 1U) || (SrcCount > 2U) || (DstCount < 1U) || (DstCount > 2U) ||
      (SrcVmids == NULL) || (DstVmids == NULL) || (DstPerms == NULL) ||
      ((Pa & 0xFFFULL) != 0ULL) || ((Size & 0xFFFULL) != 0ULL) || (Size == 0ULL) ||
      (Pa < 0x80000000ULL) || ((Pa + Size) < Pa) || ((Pa + Size) > NP05J_HLOS_PA_36BIT_LIMIT)) {
    return FALSE;
  }

  for (Idx = 0U; Idx < SrcCount; Idx++) {
    if (SrcVmids[Idx] >= 64U) {
      return FALSE;
    }
    SrcBitmap |= (1ULL << SrcVmids[Idx]);
  }

  NP05J_SMC_STATIC_ASSERT_ALLOWED (SMC_HYP_ASSIGN_64);
  if (!GunyahHypValidateSmc (SMC_HYP_ASSIGN_64, HYP_ASSIGN_ARG_INFO) ||
      !GunyahHypValidateAssignHlos (SrcBitmap, DstCount, DstVmids, DstPerms)) {
    return FALSE;
  }

  ZeroMem (&mRangeScratch, sizeof (mRangeScratch));
  mRangeScratch.Pa      = Pa;
  mRangeScratch.Size    = Size;
  for (Idx = 0U; Idx < SrcCount; Idx++) {
    mRangeScratch.SrcVm[Idx] = SrcVmids[Idx];
  }
  for (Idx = 0U; Idx < DstCount; Idx++) {
    mRangeScratch.Dst[Idx].Vm   = DstVmids[Idx];
    mRangeScratch.Dst[Idx].Perm = DstPerms[Idx];
  }
  mRangeScratch.SrcSize = (UINT64)SrcCount * sizeof (UINT32);
  mRangeScratch.DstPtr  = (UINT64)(UINTN)&mRangeScratch.Dst[0];
  mRangeScratch.DstSize = (UINT64)DstCount * sizeof (mRangeScratch.Dst[0]);

  ZeroMem (&Args, sizeof (Args));
  Args.Arg0 = SMC_HYP_ASSIGN_64;
  Args.Arg1 = HYP_ASSIGN_ARG_INFO;
  Args.Arg2 = (UINT64)(UINTN)&mRangeScratch.Pa;
  Args.Arg3 = 16ULL;
  Args.Arg4 = (UINT64)(UINTN)&mRangeScratch.SrcVm[0];
  Args.Arg5 = (UINT64)(UINTN)&mRangeScratch.SrcSize;
  (VOID)Np05jSmcCallWithBuffer (
          &Args,
          NP05J_SMC_FLAG_QCOM_DEFAULT,
          &mRangeScratch,
          sizeof (mRangeScratch),
          NP05J_SMC_CACHE_WBINV_BEFORE,
          NULL
          );

  if (OutX0 != NULL) {
    *OutX0 = Args.Arg0;
  }
  if (OutX1 != NULL) {
    *OutX1 = Args.Arg1;
  }
  return (Args.Arg0 == 0ULL) && (Args.Arg1 == 0ULL);
}

/**
  Self-cleaning Phase-0 Gunyah-WSL2 Go/No-Go live silicon smoke probe (v3.2 + 3x MEM_SHARE).
  Allocates a 2 MiB-aligned 10 MiB reserved window (< 4 GiB):
    - [0x000000..0x400000) (4 MiB): Main guest RAM (Label 0, MEM_LEND, wfi stub + 2,943 B v3.2 DTB)
    - [0x400000..0x404000) (16 KiB): virtio-blk  (Label 0x11, MEM_SHARE 2-ACL {HLOS, Vmid} RW)
    - [0x600000..0x610000) (64 KiB): virtio-vsock(Label 0x10, MEM_SHARE 2-ACL {HLOS, Vmid} RW)
    - [0x800000..0xA00000) ( 2 MiB): swiotlb-shm (Label 0x12, MEM_SHARE 2-ACL {HLOS, Vmid} RW)
  Pass 0 runs direct MEM_LEND + 3x MEM_SHARE (no HYP_ASSIGN); if VM_INIT or MEM_SHARE fails
  and Pass 0 cleans up 100%, Pass 1 retries with gunyah_qcom.c HYP_ASSIGN (VMID_QCOM_RM_MANAGED 0x3A).
  Pages are freed ONLY if every MEM_RECLAIM and reverse HYP_ASSIGN succeeds.
**/
STATIC VOID
GunyahRunPhase0VmSmokeProbe (
  OUT NP05J_GUNYAH_VM_SMOKE  *Out
  )
{
  CONST UINT64          GuestSize       = 0x00400000ULL; /* 4 MiB main RAM */
  CONST UINT64          WindowSize      = 0x00A00000ULL; /* 10 MiB total (4 + 2 + 2 + 2 MiB) */
  CONST UINTN           AllocPages      = 3072U;         /* 12 MiB for 2 MiB alignment */
  STATIC CONST UINT32   VdevLabels[3]   = {
    GUNYAH_VDEV_LABEL_VIRTIO_BLK,    /* 0x11 */
    GUNYAH_VDEV_LABEL_VIRTIO_VSOCK,  /* 0x10 */
    GUNYAH_VDEV_LABEL_SWIOTLB_SHM    /* 0x12 */
  };
  STATIC CONST UINT64   VdevOffsets[3]  = { 0x00400000ULL, 0x00600000ULL, 0x00800000ULL };
  STATIC CONST UINT64   VdevSizes[3]    = { 0x00004000ULL, 0x00010000ULL, 0x00200000ULL };
  EFI_PHYSICAL_ADDRESS  RawAddr         = 0xFFFFFFFFULL;
  UINT64                BasePa          = 0ULL;
  BOOLEAN               PagesAllocated  = FALSE;
  BOOLEAN               AllClean        = TRUE;
  UINT32                SkipFlag        = 0U;
  UINTN                 SkipSize        = sizeof (SkipFlag);
  UINT8                 RespBuf[GUNYAH_RM_MAX_FRAG_PAYLOAD * 8U];
  EFI_STATUS            Status;
  UINT32                Pass;

  ZeroMem (Out, sizeof (*Out));
  Out->Magic           = NP05J_GUNYAH_VM_SMOKE_MAGIC;
  Out->Version         = NP05J_GUNYAH_VM_SMOKE_VERSION;
  Out->FreeIrqStart    = (UINT16)mState.RmDt.FreeIrqStart;
  Out->MemHandle       = GUNYAH_MEM_HANDLE_INVAL;
  Out->AllocRmErr      = -1;
  Out->ShareRmErr      = -1;
  Out->LendRmErr       = -1;
  Out->ConfigRmErr     = -1;
  Out->AddrLayoutRmErr = -1;
  Out->InitRmErr       = -1;
  Out->GetResRmErr     = -1;
  Out->AltResRmErr     = -1;
  Out->ResetRmErr      = -1;
  Out->ReclaimRmErr    = -1;
  Out->DeallocRmErr    = -1;

  if ((gRT != NULL) &&
      !EFI_ERROR (gRT->GetVariable (L"Np05jSkipVmSmoke", &gNp05jGunyahRmProtocolGuid, NULL, &SkipSize, &SkipFlag)) &&
      (SkipFlag != 0U)) {
    Out->Flags   |= GUNYAH_VM_SMOKE_FLAG_SKIPPED;
    Out->Checksum = Np05jComputeVmSmokeChecksum (Out);
    return;
  }

  Out->Flags |= GUNYAH_VM_SMOKE_FLAG_RAN;

  /* Allocate 12 MiB (< 4 GiB) as EfiReservedMemoryType to yield a 2 MiB-aligned 10 MiB window */
  Status = gBS->AllocatePages (AllocateMaxAddress, EfiReservedMemoryType, AllocPages, &RawAddr);
  if (EFI_ERROR (Status)) {
    RawAddr = 0ULL;
    Status  = gBS->AllocatePages (AllocateAnyPages, EfiReservedMemoryType, AllocPages, &RawAddr);
    if (EFI_ERROR (Status) || ((RawAddr + ((UINT64)AllocPages << 12)) > NP05J_HLOS_PA_36BIT_LIMIT)) {
      if (!EFI_ERROR (Status) && (RawAddr != 0ULL)) {
        (VOID)gBS->FreePages (RawAddr, AllocPages);
      }
      Out->Checksum = Np05jComputeVmSmokeChecksum (Out);
      return;
    }
  }
  PagesAllocated  = TRUE;
  BasePa          = (RawAddr + 0x1FFFFFULL) & ~0x1FFFFFULL;
  Out->GuestBufPa = BasePa;

  for (Pass = 0U; Pass < 2U; Pass++) {
    NP05J_GUNYAH_VM_SMOKE  P;
    BOOLEAN                UseHypAssign = (Pass == 1U);
    BOOLEAN                MainAssigned = FALSE;
    BOOLEAN                VdevAssigned[3] = { FALSE, FALSE, FALSE };
    UINT32                 VdevHandles[3]  = { GUNYAH_MEM_HANDLE_INVAL, GUNYAH_MEM_HANDLE_INVAL, GUNYAH_MEM_HANDLE_INVAL };
    UINT32                 MemHandle       = GUNYAH_MEM_HANDLE_INVAL;
    UINT16                 AllocVmid       = 0U;
    BOOLEAN                VmInited        = FALSE;
    UINT32                 VdevOkCount     = 0U;
    UINTN                  RespLen;
    INT32                  RmErr;
    UINT32                 Idx;

    ZeroMem (&P, sizeof (P));
    P.Magic           = NP05J_GUNYAH_VM_SMOKE_MAGIC;
    P.Version         = NP05J_GUNYAH_VM_SMOKE_VERSION;
    P.Flags           = GUNYAH_VM_SMOKE_FLAG_RAN | (UseHypAssign ? GUNYAH_VM_SMOKE_FLAG_HYP_PASS : 0U);
    P.FreeIrqStart    = (UINT16)mState.RmDt.FreeIrqStart;
    P.MemHandle       = GUNYAH_MEM_HANDLE_INVAL;
    P.GuestBufPa      = BasePa;
    P.AllocRmErr      = -1;
    P.ShareRmErr      = -1;
    P.LendRmErr       = -1;
    P.ConfigRmErr     = -1;
    P.AddrLayoutRmErr = -1;
    P.InitRmErr       = -1;
    P.GetResRmErr     = -1;
    P.AltResRmErr     = -1;
    P.ResetRmErr      = -1;
    P.ReclaimRmErr    = -1;
    P.DeallocRmErr    = -1;

    /* Populate stub + full 2,943 B v3.2 SunP Guest DTB & zero vdev shared regions while HLOS owns them */
    ZeroMem ((VOID *)(UINTN)BasePa, (UINTN)WindowSize);
    {
      STATIC CONST UINT32  StubInsns[2] = { 0xD503207FU, 0x14000000U }; /* wfi; b . */
      CopyMem ((VOID *)(UINTN)BasePa, StubInsns, sizeof (StubInsns));
      CopyMem ((VOID *)(UINTN)(BasePa + 0x10000ULL), gNp05jSunpWsl2GuestDtb, NP05J_SUNP_WSL2_GUEST_DTB_SIZE);
    }
    WriteBackInvalidateDataCacheRange ((VOID *)(UINTN)BasePa, (UINTN)WindowSize);
    MemoryFence ();

    /* Stage 1: VM_ALLOCATE (0x56000001) */
    {
      GUNYAH_RM_VMID_REQ_PAYLOAD  AllocReq = { 0U, 0U };

      RespLen = sizeof (RespBuf);
      RmErr   = -1;
      Status  = GunyahRmSendRpc (GUNYAH_RM_RPC_VM_ALLOCATE, &AllocReq, sizeof (AllocReq), &RmErr, RespBuf, &RespLen);
      P.AllocRmErr       = RmErr;
      P.LastStageReached = 1U;
      if (EFI_ERROR (Status) || (RmErr != 0) || (RespLen < 2U)) {
        goto PassCleanup;
      }
      CopyMem (&AllocVmid, RespBuf, sizeof (UINT16));
      P.AllocatedVmid    = AllocVmid;
      P.LastStageReached = 2U;
      if ((AllocVmid == 0U) || (AllocVmid == GUNYAH_VMID_INVAL)) {
        AllocVmid = 0U;
        goto PassCleanup;
      }
    }

    /* Stage 3A: Main guest RAM (4 MiB, Label 0) via MEM_LEND (optional Pass 1 HYP_ASSIGN -> 0x3A) */
    if (UseHypAssign) {
      UINT32  SrcVm[1]   = { VMID_HLOS };
      UINT32  DstVm[1]   = { VMID_QCOM_RM_MANAGED };
      UINT32  DstPerm[1] = { PERM_RWX };
      UINT64  Ax0        = 0ULL;
      UINT64  Ax1        = 0ULL;

      if (!GunyahHypAssignRangeValidated (BasePa, GuestSize, 1U, SrcVm, 1U, DstVm, DstPerm, &Ax0, &Ax1)) {
        P.PreAssignX0 = Ax0;
        P.PreAssignX1 = Ax1;
        goto PassCleanup;
      }
      P.PreAssignX0 = Ax0;
      P.PreAssignX1 = Ax1;
      MainAssigned  = TRUE;
    }

    {
      GUNYAH_RM_MEM_LEND_1ACL_1SGL_REQ  LendReq;

      ZeroMem (&LendReq, sizeof (LendReq));
      LendReq.MemType        = GUNYAH_RM_MEM_TYPE_NORMAL;
      LendReq.Label          = 0U;
      LendReq.AclCount       = 1U;
      LendReq.Acl[0].Vmid    = AllocVmid;
      LendReq.Acl[0].Perms   = GUNYAH_RM_ACL_RWX;
      LendReq.SglCount       = 1U;
      LendReq.Sgl[0].IpaBase = BasePa;
      LendReq.Sgl[0].Size    = GuestSize;

      RespLen = sizeof (RespBuf);
      RmErr   = -1;
      Status  = GunyahRmSendRpc (GUNYAH_RM_RPC_MEM_LEND, &LendReq, sizeof (LendReq), &RmErr, RespBuf, &RespLen);
      P.LendRmErr        = RmErr;
      P.LastStageReached = 3U;
      if (EFI_ERROR (Status) || (RmErr != 0) || (RespLen < 4U)) {
        goto PassCleanup;
      }
      CopyMem (&MemHandle, RespBuf, sizeof (UINT32));
      P.MemHandle = MemHandle;
      P.Flags    |= GUNYAH_VM_SMOKE_FLAG_USED_LEND;
    }

    /* Stage 3B: 3x MEM_SHARE (0x51000013, 44 B) for vdevices: 0x11 virtio-blk, 0x10 virtio-vsock, 0x12 swiotlb-shm */
    P.ShareRmErr = 0;
    for (Idx = 0U; Idx < 3U; Idx++) {
      UINT64                             VPa = BasePa + VdevOffsets[Idx];
      UINT64                             VSz = VdevSizes[Idx];
      GUNYAH_RM_MEM_SHARE_2ACL_1SGL_REQ  ShReq;

      if (UseHypAssign) {
        UINT32  SrcVm[1]   = { VMID_HLOS };
        UINT32  DstVm[2]   = { VMID_HLOS, VMID_QCOM_RM_MANAGED };
        UINT32  DstPerm[2] = { PERM_RW, PERM_RW };
        UINT64  Ax0        = 0ULL;
        UINT64  Ax1        = 0ULL;

        if (!GunyahHypAssignRangeValidated (VPa, VSz, 1U, SrcVm, 2U, DstVm, DstPerm, &Ax0, &Ax1)) {
          P.PreAssignX0 = Ax0;
          P.PreAssignX1 = Ax1;
          P.ShareRmErr  = -2;
          goto PassCleanup;
        }
        VdevAssigned[Idx] = TRUE;
      }

      ZeroMem (&ShReq, sizeof (ShReq));
      ShReq.MemType        = GUNYAH_RM_MEM_TYPE_NORMAL;
      ShReq.Label          = VdevLabels[Idx];
      ShReq.AclCount       = 2U;
      ShReq.Acl[0].Vmid    = (UINT16)VMID_HLOS;
      ShReq.Acl[0].Perms   = GUNYAH_RM_ACL_RW;
      ShReq.Acl[1].Vmid    = AllocVmid;
      ShReq.Acl[1].Perms   = GUNYAH_RM_ACL_RW;
      ShReq.SglCount       = 1U;
      ShReq.Sgl[0].IpaBase = VPa;
      ShReq.Sgl[0].Size    = VSz;

      RespLen = sizeof (RespBuf);
      RmErr   = -1;
      Status  = GunyahRmSendRpc (GUNYAH_RM_RPC_MEM_SHARE, &ShReq, sizeof (ShReq), &RmErr, RespBuf, &RespLen);
      if (EFI_ERROR (Status) || (RmErr != 0) || (RespLen < 4U)) {
        P.ShareRmErr = (RmErr != 0) ? RmErr : -3;
        goto PassCleanup;
      }
      CopyMem (&VdevHandles[Idx], RespBuf, sizeof (UINT32));
      VdevOkCount++;
    }
    if (VdevOkCount == 3U) {
      P.Flags |= GUNYAH_VM_SMOKE_FLAG_USED_SHARE | GUNYAH_VM_SMOKE_FLAG_VDEV_SHARED;
    }

    /* Stage 4: VM_CONFIG_IMAGE (0x56000009, 40 B, auth=0, DtbSize=64 KiB overlay room) */
    {
      GUNYAH_RM_VM_CONFIG_IMAGE_REQ  CfgReq;

      ZeroMem (&CfgReq, sizeof (CfgReq));
      CfgReq.Vmid          = AllocVmid;
      CfgReq.AuthMechanism = GUNYAH_RM_VM_AUTH_NONE;
      CfgReq.MemHandle     = MemHandle;
      CfgReq.ImageOffset   = 0ULL;
      CfgReq.ImageSize     = 0x10000ULL;
      CfgReq.DtbOffset     = 0x10000ULL;
      CfgReq.DtbSize       = 0x10000ULL;

      RespLen = sizeof (RespBuf);
      RmErr   = -1;
      Status  = GunyahRmSendRpc (GUNYAH_RM_RPC_VM_CONFIG_IMAGE, &CfgReq, sizeof (CfgReq), &RmErr, RespBuf, &RespLen);
      P.ConfigRmErr      = RmErr;
      P.LastStageReached = 4U;
      if (EFI_ERROR (Status) || (RmErr != 0)) {
        goto PassCleanup;
      }
    }

    /* Stage 5: VM_SET_ADDRESS_LAYOUT (0x56000034) BEFORE VM_INIT (vm_mgr.c:725) */
    {
      GUNYAH_RM_VM_SET_ADDR_LAYOUT_REQ  LayReq;
      INT32                             LayErr = -1;

      ZeroMem (&LayReq, sizeof (LayReq));
      LayReq.Vmid      = AllocVmid;
      LayReq.RangeId   = GUNYAH_RM_RANGE_ID_IMAGE;
      LayReq.RangeBase = 0x80000000ULL;
      LayReq.RangeSize = GuestSize;
      RespLen          = sizeof (RespBuf);
      (VOID)GunyahRmSendRpc (GUNYAH_RM_RPC_VM_SET_ADDR_LAYOUT, &LayReq, sizeof (LayReq), &LayErr, RespBuf, &RespLen);
      P.AddrLayoutRmErr  = LayErr;
      P.LastStageReached = 5U;
    }

    /* Stage 6: VM_INIT (0x5600000B) */
    {
      GUNYAH_RM_VMID_REQ_PAYLOAD  InitReq = { AllocVmid, 0U };

      RespLen = sizeof (RespBuf);
      RmErr   = -1;
      Status  = GunyahRmSendRpc (GUNYAH_RM_RPC_VM_INIT, &InitReq, sizeof (InitReq), &RmErr, RespBuf, &RespLen);
      P.InitRmErr        = RmErr;
      P.LastStageReached = 6U;
      if (EFI_ERROR (Status) || (RmErr != 0)) {
        goto PassCleanup;
      }
      VmInited = TRUE;
    }

    /* Stage 7: VM_GET_HYP_RESOURCES (0x56000020; fallback 0x56000019) */
    {
      GUNYAH_RM_VMID_REQ_PAYLOAD  ResReq = { AllocVmid, 0U };

      RespLen = sizeof (RespBuf);
      RmErr   = -1;
      Status  = GunyahRmSendRpc (GUNYAH_RM_RPC_VM_GET_HYP_RESOURCES, &ResReq, sizeof (ResReq), &RmErr, RespBuf, &RespLen);
      P.GetResRmErr      = RmErr;
      P.LastStageReached = 7U;

      if (!EFI_ERROR (Status) && (RmErr == 0) && (RespLen >= sizeof (UINT32))) {
        UINT32  Cnt = 0U;

        CopyMem (&Cnt, RespBuf, sizeof (UINT32));
        P.ResourceCount = Cnt;
        for (Idx = 0U; Idx < Cnt; Idx++) {
          UINTN  Off = sizeof (UINT32) + ((UINTN)Idx * sizeof (GUNYAH_RM_HYP_RESOURCE_ENTRY));
          if ((Off + sizeof (GUNYAH_RM_HYP_RESOURCE_ENTRY)) > RespLen) {
            break;
          }
          GUNYAH_RM_HYP_RESOURCE_ENTRY  Ent;
          CopyMem (&Ent, RespBuf + Off, sizeof (Ent));
          if (Ent.ResType == GUNYAH_RM_RES_TYPE_VCPU) {
            P.VcpuCount++;
            if (P.FirstVcpuCapId == 0ULL) {
              P.FirstVcpuCapId = ((UINT64)Ent.CapIdHigh << 32) | (UINT64)Ent.CapIdLow;
              P.FirstVcpuVirq  = Ent.VirqNum;
            }
          }
        }
        if (P.FirstVcpuCapId != 0ULL) {
          P.Flags |= GUNYAH_VM_SMOKE_FLAG_GO;
        }
      } else {
        RespLen = sizeof (RespBuf);
        RmErr   = -1;
        (VOID)GunyahRmSendRpc (GUNYAH_RM_RPC_VM_GET_HYP_RES_ALT, &ResReq, sizeof (ResReq), &RmErr, RespBuf, &RespLen);
        P.AltResRmErr = RmErr;
      }
    }

  PassCleanup:
    /* Unconditional reverse teardown: VM_RESET -> 3x vdev RECLAIM+HYP_ASSIGN -> main RECLAIM+HYP_ASSIGN -> VM_DEALLOCATE */
    if ((AllocVmid != 0U) && (VmInited || (P.ConfigRmErr == 0))) {
      GUNYAH_RM_VMID_REQ_PAYLOAD  RstReq = { AllocVmid, 0U };

      RespLen = sizeof (RespBuf);
      RmErr   = -1;
      (VOID)GunyahRmSendRpc (GUNYAH_RM_RPC_VM_RESET, &RstReq, sizeof (RstReq), &RmErr, RespBuf, &RespLen);
      P.ResetRmErr = RmErr;
      gBS->Stall (10000U);
      (VOID)GunyahRmDrainRxQueue ();
    }

    for (Idx = 3U; Idx > 0U; Idx--) {
      UINT32  Vi = Idx - 1U;
      if (VdevHandles[Vi] != GUNYAH_MEM_HANDLE_INVAL) {
        GUNYAH_RM_MEM_RECLAIM_REQ  RecReq = { VdevHandles[Vi], 0U };

        RespLen = sizeof (RespBuf);
        RmErr   = -1;
        Status  = GunyahRmSendRpc (GUNYAH_RM_RPC_MEM_RECLAIM, &RecReq, sizeof (RecReq), &RmErr, RespBuf, &RespLen);
        if (!EFI_ERROR (Status) && (RmErr == 0)) {
          VdevHandles[Vi] = GUNYAH_MEM_HANDLE_INVAL;
        } else {
          P.ReclaimRmErr = RmErr;
        }
      }
      if (VdevAssigned[Vi] && (VdevHandles[Vi] == GUNYAH_MEM_HANDLE_INVAL)) {
        UINT32  BackSrc[2] = { VMID_HLOS, VMID_QCOM_RM_MANAGED };
        UINT32  BackDst[1] = { VMID_HLOS };
        UINT32  BackPrm[1] = { PERM_RWX };

        if (GunyahHypAssignRangeValidated (BasePa + VdevOffsets[Vi], VdevSizes[Vi], 2U, BackSrc, 1U, BackDst, BackPrm, NULL, NULL)) {
          VdevAssigned[Vi] = FALSE;
        }
      }
    }

    if (MemHandle != GUNYAH_MEM_HANDLE_INVAL) {
      GUNYAH_RM_MEM_RECLAIM_REQ  RecReq = { MemHandle, 0U };

      RespLen = sizeof (RespBuf);
      RmErr   = -1;
      Status  = GunyahRmSendRpc (GUNYAH_RM_RPC_MEM_RECLAIM, &RecReq, sizeof (RecReq), &RmErr, RespBuf, &RespLen);
      if (P.ReclaimRmErr <= 0) {
        P.ReclaimRmErr = RmErr;
      }
      if (!EFI_ERROR (Status) && (RmErr == 0)) {
        MemHandle = GUNYAH_MEM_HANDLE_INVAL;
      }
    }

    if (MainAssigned && (MemHandle == GUNYAH_MEM_HANDLE_INVAL)) {
      UINT32  BackSrc[1] = { VMID_QCOM_RM_MANAGED };
      UINT32  BackDst[1] = { VMID_HLOS };
      UINT32  BackPrm[1] = { PERM_RWX };
      UINT64  Px0        = 0ULL;
      UINT64  Px1        = 0ULL;

      if (GunyahHypAssignRangeValidated (BasePa, GuestSize, 1U, BackSrc, 1U, BackDst, BackPrm, &Px0, &Px1)) {
        MainAssigned = FALSE;
        P.Flags     |= GUNYAH_VM_SMOKE_FLAG_POST_ASSIGN;
      }
      P.PostAssignX0    = Px0;
      P.PostAssignX1Low = (UINT32)(Px1 & 0xFFFFFFFFULL);
    }

    if (AllocVmid != 0U) {
      GUNYAH_RM_VMID_REQ_PAYLOAD  DeReq = { AllocVmid, 0U };

      RespLen = sizeof (RespBuf);
      RmErr   = -1;
      (VOID)GunyahRmSendRpc (GUNYAH_RM_RPC_VM_DEALLOCATE, &DeReq, sizeof (DeReq), &RmErr, RespBuf, &RespLen);
      P.DeallocRmErr = RmErr;
    }

    AllClean = (BOOLEAN)(!MainAssigned && (MemHandle == GUNYAH_MEM_HANDLE_INVAL) &&
                         !VdevAssigned[0] && !VdevAssigned[1] && !VdevAssigned[2] &&
                         (VdevHandles[0] == GUNYAH_MEM_HANDLE_INVAL) &&
                         (VdevHandles[1] == GUNYAH_MEM_HANDLE_INVAL) &&
                         (VdevHandles[2] == GUNYAH_MEM_HANDLE_INVAL));

    if ((Pass == 0U) || (P.InitRmErr == 0) || (P.LastStageReached >= Out->LastStageReached)) {
      CopyMem (Out, &P, sizeof (*Out));
    } else if (UseHypAssign) {
      Out->PreAssignX0 = P.PreAssignX0;
      Out->PreAssignX1 = P.PreAssignX1;
    }

    if ((P.InitRmErr == 0) || !AllClean) {
      break;
    }
  }

  (VOID)GunyahRmDrainRxQueue ();
  ClearRmSpiPendingBit (mState.RmDt.RxVirq);

  /* ONLY free pages if ALL 4 parcels were reclaimed AND returned to HLOS */
  if (PagesAllocated && AllClean) {
    (VOID)gBS->FreePages (RawAddr, AllocPages);
    Out->Flags |= GUNYAH_VM_SMOKE_FLAG_PAGES_FREED;
  }

  Out->Checksum = Np05jComputeVmSmokeChecksum (Out);
  DEBUG ((
    DEBUG_WARN,
    "[GunyahRmDxe v3.2] Smoke: F=0x%x St=%u V=0x%x A=%d Sh=%d L=%d C=%d Ly=%d I=%d R=%d(c=%u v=%u cap=0x%lx) Rs=%d Rc=%d D=%d\n",
    Out->Flags,
    Out->LastStageReached,
    Out->AllocatedVmid,
    Out->AllocRmErr,
    Out->ShareRmErr,
    Out->LendRmErr,
    Out->ConfigRmErr,
    Out->AddrLayoutRmErr,
    Out->InitRmErr,
    Out->GetResRmErr,
    Out->ResourceCount,
    Out->VcpuCount,
    Out->FirstVcpuCapId,
    Out->ResetRmErr,
    Out->ReclaimRmErr,
    Out->DeallocRmErr
    ));
}

static VOID EFIAPI
OnGunyahRmExitBootServices (
  IN EFI_EVENT  Event,
  IN VOID      *Context
  )
{
  NP05J_HYP_TELEMETRY       *HypmMailbox;
  NP05J_GUNYAH_EL2_HANDOFF  *GrmhMailbox;

  UINTN                     Index;

  (VOID)Event;
  (VOID)Context;

  if (mState.IsGunyahActive && mState.RmDt.Found) {
    (VOID)GunyahRmDrainRxQueue ();
    ClearRmSpiPendingBit (mState.RmDt.RxVirq);
    if (mState.RmDt.TxVirq != 0U) {
      ClearRmSpiPendingBit (mState.RmDt.TxVirq);
    }
  }

  /* Unconditionally quiesce XBL/Display/QUPv3 SPIs so zero SPIs stay enabled+pending into Windows */
  for (Index = 0; Index < ARRAY_SIZE (mEbsQuiescePlatformIntIds); Index++) {
    QuiesceGicdSpiIntId (mEbsQuiescePlatformIntIds[Index]);
  }
  MemoryFence ();

  /* Finalize persistent GRMH @ 0x819F5F00 with EBS_DONE flag so post-EBS Windows/ramdump keeps full EL2 state */
  mState.HandoffFlags     |= GRMH_FLAG_EBS_DONE;
  mState.Handoff.Flags     = mState.HandoffFlags;
  mState.Handoff.Checksum  = Np05jComputeGrmhChecksum (&mState.Handoff);
  GrmhMailbox = (NP05J_GUNYAH_EL2_HANDOFF *)(UINTN)NP05J_GUNYAH_EL2_HANDOFF_ADDR;
  CopyMem (GrmhMailbox, &mState.Handoff, sizeof (*GrmhMailbox));
  WriteBackDataCacheRange (GrmhMailbox, sizeof (*GrmhMailbox));

  /* Deferred HYPM scrub prevents stale HYPM values across warm reboots without blocking Np05jUsbCTypeCDxe */
  HypmMailbox = (NP05J_HYP_TELEMETRY *)(UINTN)NP05J_HYP_TELEMETRY_ADDR;
  ZeroMem (HypmMailbox, sizeof (*HypmMailbox));
  WriteBackDataCacheRange (HypmMailbox, sizeof (*HypmMailbox));
}

static
EFI_STATUS
EFIAPI
ProtoIdentify (
  IN  NP05J_GUNYAH_RM_PROTOCOL  *This,
  OUT GUNYAH_IDENTIFY_RESULT    *Identify
  )
{
  if ((This == NULL) || (Identify == NULL)) {
    return EFI_INVALID_PARAMETER;
  }
  if (!mState.IsGunyahActive) {
    return EFI_UNSUPPORTED;
  }
  CopyMem (Identify, &mState.Identify, sizeof (*Identify));
  return EFI_SUCCESS;
}

static
EFI_STATUS
EFIAPI
ProtoGetHypTelemetry (
  IN  NP05J_GUNYAH_RM_PROTOCOL  *This,
  OUT NP05J_HYP_TELEMETRY       *Telemetry
  )
{
  if ((This == NULL) || (Telemetry == NULL)) {
    return EFI_INVALID_PARAMETER;
  }
  if (!mState.HasHypTelemetry) {
    return EFI_NOT_FOUND;
  }
  CopyMem (Telemetry, &mState.Telemetry, sizeof (*Telemetry));
  return EFI_SUCCESS;
}

static
EFI_STATUS
EFIAPI
ProtoGetRmDtInfo (
  IN  NP05J_GUNYAH_RM_PROTOCOL  *This,
  OUT GUNYAH_RM_DT_INFO         *DtInfo
  )
{
  if ((This == NULL) || (DtInfo == NULL)) {
    return EFI_INVALID_PARAMETER;
  }
  if (!mState.RmDt.Found) {
    return EFI_NOT_FOUND;
  }
  CopyMem (DtInfo, &mState.RmDt, sizeof (*DtInfo));
  return EFI_SUCCESS;
}

static
EFI_STATUS
EFIAPI
ProtoSendRpc (
  IN     NP05J_GUNYAH_RM_PROTOCOL  *This,
  IN     UINT32                     MsgId,
  IN     CONST VOID                *ReqPayload OPTIONAL,
  IN     UINTN                      ReqPayloadSize,
  OUT    INT32                     *OutRmError OPTIONAL,
  OUT    VOID                      *RespPayload OPTIONAL,
  IN OUT UINTN                     *RespPayloadSize OPTIONAL
  )
{
  (VOID)This;
  return GunyahRmSendRpc (
           MsgId,
           ReqPayload,
           ReqPayloadSize,
           OutRmError,
           RespPayload,
           RespPayloadSize
           );
}

static
EFI_STATUS
EFIAPI
ProtoVmGetId (
  IN     NP05J_GUNYAH_RM_PROTOCOL  *This,
  IN     UINT16                     Vmid,
  OUT    VOID                      *RespBuf,
  IN OUT UINTN                     *RespBufSize,
  OUT    INT32                     *OutRmError OPTIONAL
  )
{
  GUNYAH_RM_VMID_REQ_PAYLOAD  Req;

  (VOID)This;
  Req.Vmid     = Vmid;
  Req.Reserved = 0U;
  return GunyahRmSendRpc (
           GUNYAH_RM_RPC_VM_GET_ID,
           &Req,
           sizeof (Req),
           OutRmError,
           RespBuf,
           RespBufSize
           );
}

static
EFI_STATUS
EFIAPI
ProtoVmGetHypResources (
  IN     NP05J_GUNYAH_RM_PROTOCOL      *This,
  IN     UINT16                         Vmid,
  OUT    GUNYAH_RM_HYP_RESOURCE_ENTRY  *Entries,
  IN OUT UINTN                         *EntryCount,
  OUT    INT32                         *OutRmError OPTIONAL
  )
{
  GUNYAH_RM_VMID_REQ_PAYLOAD  Req;
  UINT8                       RawBuf[GUNYAH_RM_MAX_FRAG_PAYLOAD * 8U];
  UINTN                       RawLen;
  INT32                       LocalRmErr;
  EFI_STATUS                  Status;

  if ((EntryCount == NULL) || ((Entries == NULL) && (*EntryCount != 0U))) {
    return EFI_INVALID_PARAMETER;
  }

  (VOID)This;
  Req.Vmid     = Vmid;
  Req.Reserved = 0U;
  RawLen       = sizeof (RawBuf);
  LocalRmErr   = -1;

  Status = GunyahRmSendRpc (
             GUNYAH_RM_RPC_VM_GET_HYP_RESOURCES,
             &Req,
             sizeof (Req),
             &LocalRmErr,
             RawBuf,
             &RawLen
             );
  if (OutRmError != NULL) {
    *OutRmError = LocalRmErr;
  }
  if (EFI_ERROR (Status)) {
    return Status;
  }
  return GunyahRmDecodeHypResourcesReply (
           LocalRmErr,
           OutRmError,
           RawBuf,
           RawLen,
           Entries,
           EntryCount
           );
}

static
EFI_STATUS
EFIAPI
ProtoGetEl2Handoff (
  IN  NP05J_GUNYAH_RM_PROTOCOL  *This,
  OUT NP05J_GUNYAH_EL2_HANDOFF  *Handoff
  )
{
  if ((This == NULL) || (Handoff == NULL)) {
    return EFI_INVALID_PARAMETER;
  }
  if (!Np05jValidateGrmh (&mState.Handoff)) {
    return EFI_NOT_FOUND;
  }
  CopyMem (Handoff, &mState.Handoff, sizeof (*Handoff));
  return EFI_SUCCESS;
}

static
EFI_STATUS
EFIAPI
ProtoRunPhase0Wsl2Smoke (
  IN  NP05J_GUNYAH_RM_PROTOCOL    *This,
  IN  BOOLEAN                      TryVmInit,
  OUT NP05J_GUNYAH_PHASE0_RESULT  *OutResult
  )
{
  CONST UINTN           AllocPages = EFI_SIZE_TO_PAGES (0x400000ULL);
  CONST UINT64          ParcelSize = 0x200000ULL;
  EFI_PHYSICAL_ADDRESS  RawPa      = 0xFFFFFFFFULL;
  UINT64                AlignedPa;
  UINT8                 *ParcelPtr;
  EFI_STATUS            Status;
  STATIC CONST UINT32   StubInsns[2] = { 0xD503207FU, 0x14000000U };

  if ((This == NULL) || (OutResult == NULL)) {
    return EFI_INVALID_PARAMETER;
  }
  if (!mState.IsGunyahActive || !mState.RmDt.Found) {
    return EFI_NOT_READY;
  }

  Status = gBS->AllocatePages (AllocateMaxAddress, EfiReservedMemoryType, AllocPages, &RawPa);
  if (EFI_ERROR (Status) || (RawPa < 0x80000000ULL)) {
    return EFI_OUT_OF_RESOURCES;
  }

  AlignedPa = (RawPa + 0x1FFFFFULL) & ~0x1FFFFFULL;
  ParcelPtr = (UINT8 *)(UINTN)AlignedPa;
  ZeroMem (ParcelPtr, (UINTN)ParcelSize);
  CopyMem (ParcelPtr, StubInsns, sizeof (StubInsns));
  CopyMem (ParcelPtr + 0x10000U, gNp05jSunpWsl2GuestDtb, NP05J_SUNP_WSL2_GUEST_DTB_SIZE);
  WriteBackInvalidateDataCacheRange (ParcelPtr, (UINTN)ParcelSize);
  MemoryFence ();

  Status = GunyahRmRunPhase0Wsl2SmokeTest (
             gNp05jSunpWsl2GuestDtb,
             NP05J_SUNP_WSL2_GUEST_DTB_SIZE,
             AlignedPa,
             ParcelSize,
             TryVmInit,
             OutResult
             );

  if (OutResult->MemReclaimedOk == 1U) {
    (VOID)gBS->FreePages (RawPa, AllocPages);
  }
  ClearRmSpiPendingBit (mState.RmDt.RxVirq);
  return Status;
}

static
EFI_STATUS
EFIAPI
ProtoRunPhase1Wsl2Config (
  IN  NP05J_GUNYAH_RM_PROTOCOL    *This,
  IN  CONST VOID                  *KernelImage,
  IN  UINTN                        KernelImageSize,
  IN  BOOLEAN                      TryVmInit,
  OUT NP05J_GUNYAH_PHASE0_RESULT  *OutResult
  )
{
  CONST UINT64          ParcelSize = GUNYAH_PHASE1_MIN_PARCEL_SIZE;
  CONST UINTN           AllocPages = EFI_SIZE_TO_PAGES (ParcelSize + 0x200000ULL);
  EFI_PHYSICAL_ADDRESS  RawPa      = 0x0000000FFFFFFFFFULL;
  UINT64                AlignedPa;
  UINT64                TextOff    = 0ULL;
  UINT64                ImgSize    = 0ULL;
  UINT8                 *ParcelPtr;
  EFI_STATUS            Status;

  if ((This == NULL) || (OutResult == NULL) || (KernelImage == NULL)) {
    return EFI_INVALID_PARAMETER;
  }
  if (!mState.IsGunyahActive || !mState.RmDt.Found) {
    return EFI_NOT_READY;
  }
  if (!GunyahValidateArm64KernelImage (KernelImage, KernelImageSize, &TextOff, &ImgSize, NULL) ||
      ((TextOff + ImgSize) > GUNYAH_PHASE1_DTB_OFFSET) ||
      ((GUNYAH_PHASE1_DTB_OFFSET + GUNYAH_DTB_REGION_MIN_SIZE) > ParcelSize) ||
      ((GUNYAH_PHASE1_DTB_OFFSET + (UINT64)NP05J_SUNP_WSL2_GUEST_DTB_SIZE) > ParcelSize)) {
    return EFI_INVALID_PARAMETER;
  }

  Status = gBS->AllocatePages (AllocateMaxAddress, EfiReservedMemoryType, AllocPages, &RawPa);
  if (EFI_ERROR (Status) || (RawPa < 0x80000000ULL)) {
    return EFI_OUT_OF_RESOURCES;
  }

  AlignedPa = (RawPa + 0x1FFFFFULL) & ~0x1FFFFFULL;
  ParcelPtr = (UINT8 *)(UINTN)AlignedPa;
  ZeroMem (ParcelPtr, (UINTN)ParcelSize);
  CopyMem (ParcelPtr + (UINTN)TextOff, KernelImage, KernelImageSize);
  CopyMem (ParcelPtr + (UINTN)GUNYAH_PHASE1_DTB_OFFSET, gNp05jSunpWsl2GuestDtb, NP05J_SUNP_WSL2_GUEST_DTB_SIZE);
  WriteBackInvalidateDataCacheRange (ParcelPtr, (UINTN)ParcelSize);
  MemoryFence ();

  Status = GunyahRmRunPhase1Wsl2BootConfigTest (
             KernelImage,
             KernelImageSize,
             gNp05jSunpWsl2GuestDtb,
             NP05J_SUNP_WSL2_GUEST_DTB_SIZE,
             AlignedPa,
             ParcelSize,
             TryVmInit,
             OutResult
             );

  if (OutResult->MemReclaimedOk == 1U) {
    (VOID)gBS->FreePages (RawPa, AllocPages);
  }
  ClearRmSpiPendingBit (mState.RmDt.RxVirq);
  return Status;
}

static NP05J_GUNYAH_RM_PROTOCOL  mGunyahRmProtocol = {
  0x00030002U,
  FALSE,
  ProtoIdentify,
  ProtoGetHypTelemetry,
  ProtoGetRmDtInfo,
  ProtoSendRpc,
  ProtoVmGetId,
  ProtoVmGetHypResources,
  ProtoGetEl2Handoff,
  ProtoRunPhase0Wsl2Smoke,
  ProtoRunPhase1Wsl2Config
};

static CONST VOID *
LocateRuntimeFdt (
  OUT UINT32  *OutMaxSize
  )
{
  CONST NP05J_FDT_HANDOFF_HEADER  *Hdr;
  VOID                            *CfgFdt;
  EFI_STATUS                       Status;

  Hdr = (CONST NP05J_FDT_HANDOFF_HEADER *)(UINTN)NP05J_ABL_FDT_HANDOFF_ADDR;
  if (Np05jValidateFdtHandoffHeader (Hdr) &&
      (Hdr->FdtPhysAddr >= 0x80000000ULL) &&
      (Hdr->FdtPhysAddr < NP05J_QHEE_HYP_ASSIGN_ADDR_LIMIT)) {
    *OutMaxSize = Hdr->FdtTotalSize;
    return (CONST VOID *)(UINTN)Hdr->FdtPhysAddr;
  }

  CfgFdt = NULL;
  Status = EfiGetSystemConfigurationTable (&gFdtTableGuid, &CfgFdt);
  if (!EFI_ERROR (Status) && (CfgFdt != NULL)) {
    *OutMaxSize = NP05J_FDT_MAX_SIZE;
    return CfgFdt;
  }

  *OutMaxSize = 0U;
  return NULL;
}

extern
EFI_STATUS
EFIAPI
Np05jProgramStaticBypassSmrs (
  VOID
  );

EFI_STATUS
EFIAPI
GunyahRmDxeEntry (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  NP05J_HYP_TELEMETRY       *HypmMailbox;
  NP05J_FDT_HANDOFF_HEADER  *NfdtHdr;
  NP05J_GUNYAH_EL2_HANDOFF  *GrmhMailbox;
  UINT32                     CurEl;
  BOOLEAN                    UsedFallback = FALSE;
  CONST VOID                *Fdt;
  UINT32                     FdtMaxSize;
  EFI_HANDLE                 ProtoHandle;
  EFI_EVENT                  EbsEvent = NULL;
  NP05J_GUNYAH_VM_SMOKE      VmSmoke;
  BOOLEAN                    HasVmSmoke = FALSE;
  EFI_STATUS                 Status;

  (VOID)SystemTable;

  CurEl = (UINT32)ArmReadCurrentEL () >> 2;
  CurEl &= 3U;

  /* 1. Validate / repair HYPM or run SMC64 0x42000c16 Global_SYNC fallback */
  HypmMailbox = (NP05J_HYP_TELEMETRY *)(UINTN)NP05J_HYP_TELEMETRY_ADDR;
  WriteBackInvalidateDataCacheRange (HypmMailbox, sizeof (*HypmMailbox));

  mState.HasHypTelemetry = GunyahEnsureGlobalSyncFromMailbox (
                             HypmMailbox,
                             CurEl,
                             &mState.Telemetry,
                             &UsedFallback
                             );
  WriteBackDataCacheRange (HypmMailbox, sizeof (*HypmMailbox));

  if (mState.HasHypTelemetry) {
    mState.HandoffFlags |= GRMH_FLAG_HYPM_OK;
    if (UsedFallback) {
      mState.HandoffFlags |= GRMH_FLAG_HYPM_FALLBACK;
    }
    DEBUG ((
      DEBUG_INFO,
      "[GunyahRmDxe v3] HYPM Ready (Fallback=%u): EL=%u Total=%u Ok=%u\n",
      UsedFallback ? 1U : 0U,
      mState.Telemetry.CurrentEl,
      mState.Telemetry.TotalEntries,
      mState.Telemetry.OkCount
      ));
  }

  /* 2. Early-preserve NFDT payload into EfiReservedMemoryType before OS/DXE reclaim */
  NfdtHdr = (NP05J_FDT_HANDOFF_HEADER *)(UINTN)NP05J_ABL_FDT_HANDOFF_ADDR;
  WriteBackInvalidateDataCacheRange (NfdtHdr, sizeof (*NfdtHdr));
  if (Np05jValidateFdtHandoffHeader (NfdtHdr) &&
      (NfdtHdr->FdtPhysAddr >= 0x80000000ULL) &&
      (NfdtHdr->FdtPhysAddr < NP05J_QHEE_HYP_ASSIGN_ADDR_LIMIT)) {
    VOID    *PreservedPtr  = NULL;
    UINT64   OrigFdtPa     = 0ULL;
    UINT32   PreservedSize = 0U;

    WriteBackInvalidateDataCacheRange ((VOID *)(UINTN)NfdtHdr->FdtPhysAddr, NfdtHdr->FdtTotalSize);
    Status = GunyahPreserveFdtBuffer (
               NfdtHdr,
               NULL,
               ReserveFdtPagesAlloc,
               NULL,
               &OrigFdtPa,
               &PreservedPtr,
               &PreservedSize
               );
    if (!EFI_ERROR (Status) && (PreservedPtr != NULL)) {
      VOID  *ExistingCfgFdt = NULL;

      WriteBackDataCacheRange (PreservedPtr, PreservedSize);
      WriteBackDataCacheRange (NfdtHdr, sizeof (*NfdtHdr));

      mState.OriginalFdtPa     = OrigFdtPa;
      mState.PreservedFdtPa    = (UINT64)(UINTN)PreservedPtr;
      mState.PreservedFdtSize  = PreservedSize;
      mState.HandoffFlags     |= GRMH_FLAG_NFDT_PRESERVED;

      if (EFI_ERROR (EfiGetSystemConfigurationTable (&gFdtTableGuid, &ExistingCfgFdt)) ||
          (ExistingCfgFdt == NULL)) {
        if (!EFI_ERROR (gBS->InstallConfigurationTable (&gFdtTableGuid, PreservedPtr))) {
          mState.HandoffFlags |= GRMH_FLAG_FDT_CFGTABLE_INSTALLED;
        }
      }
      DEBUG ((
        DEBUG_INFO,
        "[GunyahRmDxe v3] Preserved NFDT: orig=0x%lx -> reserved=0x%lx (size=0x%x)\n",
        OrigFdtPa,
        mState.PreservedFdtPa,
        PreservedSize
        ));
    } else {
      mState.OriginalFdtPa = NfdtHdr->FdtPhysAddr;
      DEBUG ((
        DEBUG_WARN,
        "[GunyahRmDxe v3] NFDT preserve failed (%r) for orig=0x%lx\n",
        Status,
        NfdtHdr->FdtPhysAddr
        ));
    }
  }

  /* 3. Identify Gunyah + discover dynamic TX/RX CapIDs from preserved FDT + smoke RPC */
  if (CurEl == 1U) {
    GunyahHcallIdentify (&mState.Identify);
    if (mState.Identify.ApiInfo == GUNYAH_API_INFO_EXPECTED_PAKALA) {
      mState.IsGunyahActive            = TRUE;
      mGunyahRmProtocol.IsGunyahActive = TRUE;
      mState.HandoffFlags             |= GRMH_FLAG_GUNYAH_ACTIVE;

      Fdt    = LocateRuntimeFdt (&FdtMaxSize);
      Status = EFI_NOT_FOUND;
      if (Fdt != NULL) {
        Status = GunyahFdtFindRmNode (Fdt, FdtMaxSize, &mState.RmDt);
      }
      if (EFI_ERROR (Status)) {
        Status = GunyahRmDiscoverViaHypBootInfo (&mState.RmDt);
      }
      if (!EFI_ERROR (Status)) {
        INT32  RmErr = -1;

        mState.HandoffFlags |= GRMH_FLAG_RM_DT_FOUND;

        Status = GunyahRmSmokeVmGetId (&RmErr, NULL);
        mState.SmokeRmErr = RmErr;
        if (!EFI_ERROR (Status) && (RmErr == 0)) {
          mState.HandoffFlags |= GRMH_FLAG_RM_SMOKE_OK;
        }
        {
          UINT32  Drained = GunyahRmDrainRxQueue ();

          (VOID)Drained;
          DEBUG ((
            DEBUG_INFO,
            "[GunyahRmDxe v3.2] Smoke VM_GET_ID(0): %r RmErr=%d (Drained=%u)\n",
            Status,
            RmErr,
            Drained
            ));
        }
        ClearRmSpiPendingBit (mState.RmDt.RxVirq);

        if ((mState.HandoffFlags & GRMH_FLAG_RM_SMOKE_OK) != 0U) {
          UINT32  RunVmSmoke = 0U;
          UINTN   RunVmSize  = sizeof (RunVmSmoke);

          if ((gRT != NULL) &&
              !EFI_ERROR (gRT->GetVariable (L"Np05jRunVmSmoke", &gNp05jGunyahRmProtocolGuid, NULL, &RunVmSize, &RunVmSmoke)) &&
              (RunVmSize == sizeof (RunVmSmoke)) &&
              (RunVmSmoke == 1U)) {
            GunyahRunPhase0VmSmokeProbe (&VmSmoke);
            HasVmSmoke = TRUE;
            if ((VmSmoke.Flags & GUNYAH_VM_SMOKE_FLAG_RAN) != 0U) {
              mState.HandoffFlags |= GRMH_FLAG_VM_SMOKE_RAN;
            }
            if ((VmSmoke.Flags & GUNYAH_VM_SMOKE_FLAG_GO) != 0U) {
              mState.HandoffFlags |= GRMH_FLAG_VM_SMOKE_GO | GRMH_FLAG_PHASE0_WSL2_OK;
            }
          }
        }
      }
    }
  }

  /* 4. Populate & mirror persistent 128-byte GRMH @ 0x819F5F00 */
  GunyahPopulateEl2Handoff (
    &mState.Handoff,
    mState.HandoffFlags,
    CurEl,
    &mState.Identify,
    &mState.RmDt,
    mState.HasHypTelemetry ? &mState.Telemetry : NULL,
    mState.OriginalFdtPa,
    mState.PreservedFdtPa,
    mState.PreservedFdtSize,
    mState.SmokeRmErr
    );
  GrmhMailbox = (NP05J_GUNYAH_EL2_HANDOFF *)(UINTN)NP05J_GUNYAH_EL2_HANDOFF_ADDR;
  CopyMem (GrmhMailbox, &mState.Handoff, sizeof (*GrmhMailbox));
  WriteBackDataCacheRange (GrmhMailbox, sizeof (*GrmhMailbox));

  /* 5. Publish UEFI Runtime Variables for Windows / post-EBS inspection */
  if (gRT != NULL) {
    if (mState.HasHypTelemetry) {
      gRT->SetVariable (
             L"Np05jHypTelemetry",
             &gNp05jGunyahRmProtocolGuid,
             EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS,
             sizeof (NP05J_HYP_TELEMETRY),
             &mState.Telemetry
             );
    }
    gRT->SetVariable (
           L"Np05jGunyahEl2Handoff",
           &gNp05jGunyahRmProtocolGuid,
           EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS,
           sizeof (NP05J_GUNYAH_EL2_HANDOFF),
           &mState.Handoff
           );
    if (HasVmSmoke) {
      gRT->SetVariable (
             L"Np05jGunyahVmSmoke",
             &gNp05jGunyahRmProtocolGuid,
             EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS,
             sizeof (NP05J_GUNYAH_VM_SMOKE),
             &VmSmoke
             );
    }
  }

  if (gBS != NULL) {
    gBS->CreateEventEx (
           EVT_NOTIFY_SIGNAL,
           TPL_CALLBACK,
           OnGunyahRmExitBootServices,
           NULL,
           &gEfiEventExitBootServicesGuid,
           &EbsEvent
           );
  }

  /* 6. Pre-program EL1-safe static BYPASS SMRs in apps_smmu (0x15000000) before EBS */
  (VOID)Np05jProgramStaticBypassSmrs ();

  ProtoHandle = ImageHandle;
  Status = gBS->InstallMultipleProtocolInterfaces (
                  &ProtoHandle,
                  &gNp05jGunyahRmProtocolGuid,
                  &mGunyahRmProtocol,
                  NULL
                  );
  return Status;
}

#endif /* !NP05J_HOST_TEST */
