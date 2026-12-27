/** @file
  Np05jHalIommuCore.c — Portable SM8750 SMMUv2 (ARM MMU-500) Core Implementation.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include "Np05jHalIommuCore.h"

static void
MemZero (
  void   *Dst,
  size_t  Len
  )
{
  volatile uint8_t *P = (volatile uint8_t *)Dst;
  size_t i;

  for (i = 0; i < Len; i++) {
    P[i] = 0U;
  }
}

static size_t
StrLenBounded (
  const char *S,
  size_t      Max
  )
{
  size_t n = 0;

  if (S == NULL) {
    return 0;
  }
  while (n < Max && S[n] != '\0') {
    n++;
  }
  return n;
}

static int
StrEqBounded (
  const char *A,
  const char *B,
  size_t      Max
  )
{
  size_t i = 0;

  if (A == NULL || B == NULL) {
    return 0;
  }
  for (i = 0; i < Max; i++) {
    if (A[i] != B[i]) {
      return 0;
    }
    if (A[i] == '\0') {
      return 1;
    }
  }
  return 1;
}

static void
StrCopyBounded (
  char       *Dst,
  const char *Src,
  size_t      Cap
  )
{
  size_t i = 0;

  if (Dst == NULL || Cap == 0) {
    return;
  }
  if (Src == NULL) {
    Dst[0] = '\0';
    return;
  }
  while ((i + 1U) < Cap && Src[i] != '\0') {
    Dst[i] = Src[i];
    i++;
  }
  Dst[i] = '\0';
}

static uint32_t
MmioR32 (
  NP05J_HAL_IOMMU_STATE *S,
  uint64_t               Base,
  uint32_t               Off
  )
{
  return S->Ops.MmioRead32 (S->Ops.Ctx, Base, Off);
}

static void
MmioW32 (
  NP05J_HAL_IOMMU_STATE *S,
  uint64_t               Base,
  uint32_t               Off,
  uint32_t               Val
  )
{
  S->Ops.MmioWrite32 (S->Ops.Ctx, Base, Off, Val);
}

static void
DsbSy (
  NP05J_HAL_IOMMU_STATE *S
  )
{
  if (S->Ops.DataSyncBarrier != NULL) {
    S->Ops.DataSyncBarrier (S->Ops.Ctx);
  }
}

static void
CleanPage (
  NP05J_HAL_IOMMU_STATE *S,
  void                  *Page
  )
{
  if (S->Ops.CleanPage4K != NULL && Page != NULL) {
    S->Ops.CleanPage4K (S->Ops.Ctx, Page);
  }
}

static void
MaskSetBit (
  uint64_t  Mask[2],
  uint32_t  Idx
  )
{
  if (Idx < 128U) {
    Mask[Idx >> 6] |= (1ULL << (Idx & 63U));
  }
}

static void
MaskClrBit (
  uint64_t  Mask[2],
  uint32_t  Idx
  )
{
  if (Idx < 128U) {
    Mask[Idx >> 6] &= ~(1ULL << (Idx & 63U));
  }
}

static int
MaskTestBit (
  const uint64_t  Mask[2],
  uint32_t        Idx
  )
{
  if (Idx >= 128U) {
    return 1;
  }
  return ((Mask[Idx >> 6] >> (Idx & 63U)) & 1ULL) != 0ULL;
}

static uint32_t
Gr1CbarOff (
  const NP05J_SMMU_INSTANCE *Inst,
  uint32_t                   CbIdx
  )
{
  return SMMU_GR1_CBAR_OFF (Inst->gr1_off, CbIdx);
}

static uint32_t
Gr1Cba2rOff (
  const NP05J_SMMU_INSTANCE *Inst,
  uint32_t                   CbIdx
  )
{
  return SMMU_GR1_CBA2R_OFF (Inst->gr1_off, CbIdx);
}

static uint32_t
CbOffset (
  const NP05J_SMMU_INSTANCE *Inst,
  uint32_t                   CbIdx,
  uint32_t                   RegOff
  )
{
  return Inst->cb_space_off + (CbIdx * Inst->cb_stride) + RegOff;
}

static uint32_t
EnsureInstanceProbed (
  NP05J_HAL_IOMMU_STATE  *S,
  uint64_t                BaseAddr,
  uint32_t               *OutInstIdx
  )
{
  uint32_t             i;
  NP05J_SMMU_INSTANCE *Inst;
  uint32_t             Idr0;
  uint32_t             Idr1;
  uint32_t             Idr2;
  uint32_t             NumPage;

  for (i = 0; i < S->NumInstances; i++) {
    if (S->Instances[i].base_addr == BaseAddr) {
      *OutInstIdx = i;
      return NP05J_IOMMU_ERR_OK;
    }
  }

  if (S->NumInstances >= NP05J_IOMMU_MAX_INSTANCES) {
    return NP05J_IOMMU_ERR_OUT_OF_RANGE;
  }

  Inst = &S->Instances[S->NumInstances];
  MemZero (Inst, sizeof (*Inst));
  Inst->base_addr = BaseAddr;

  Idr0 = MmioR32 (S, BaseAddr, SMMU_GR0_IDR0);
  Idr1 = MmioR32 (S, BaseAddr, SMMU_GR0_IDR1);
  Idr2 = MmioR32 (S, BaseAddr, SMMU_GR0_IDR2);

  Inst->cb_stride    = ((Idr1 & (1U << 31)) != 0U) ? 0x10000U : 0x1000U;
  Inst->gr1_off      = Inst->cb_stride;
  NumPage            = 1U << (((Idr1 >> 28) & 0x7U) + 1U);
  Inst->cb_space_off = NumPage * Inst->cb_stride;
  Inst->num_cb       = Idr1 & 0xFFU;
  Inst->num_smrg     = Idr0 & 0xFFU;
  Inst->oas          = (Idr2 >> 4) & 0x7U;

  if (Inst->num_cb == 0U || Inst->num_cb > 128U) {
    Inst->num_cb = 112U;
  }
  if (Inst->num_smrg == 0U || Inst->num_smrg > 160U) {
    Inst->num_smrg = 132U;
  }
  Inst->hw_probed = 1U;

  *OutInstIdx = S->NumInstances++;
  return NP05J_IOMMU_ERR_OK;
}

static int
IsAppsSmmu (
  const NP05J_SMMU_INSTANCE *Inst
  )
{
  return (Inst != NULL && Inst->base_addr == SM8750_APPS_SMMU_BASE);
}

static int
IsProtectedAppsCb (
  const NP05J_SMMU_INSTANCE *Inst,
  uint32_t                   CbIdx
  )
{
  return (IsAppsSmmu (Inst) &&
          (CbIdx < SM8750_APPS_SMMU_HLOS_CB_MIN || CbIdx > SM8750_APPS_SMMU_HLOS_CB_MAX));
}

static int
IsProtectedAppsSmr (
  const NP05J_SMMU_INSTANCE *Inst,
  uint32_t                   SmrIdx
  )
{
  return (IsAppsSmmu (Inst) &&
          (SmrIdx < SM8750_APPS_SMMU_HLOS_SMR_MIN || SmrIdx > SM8750_APPS_SMMU_HLOS_SMR_MAX));
}

static int
SmrsOverlap (
  uint32_t SmrA,
  uint32_t SmrB
  );

/* Exact SM8750P hyp.img non-HLOS (VMID != 0x03) SIDs on APPS_SMMU (0x15000000).
 * Encoded as (SmrMask << 16) | SidBase; NEVER program or overwrite these at EL1. */
static const uint32_t mSm8750AppsNonHlosSids[] = {
  /* CRYPTO (0x01, 0x09) */
  0x00000482U, 0x00000483U,
  /* CAMERA (0x0D, 0x2D, 0x39, 0x3E) */
  0x00001C08U, 0x00001C10U, 0x00201808U, 0x00201810U, 0x000018C1U,
  0x000018C2U, 0x00001981U, 0x00001982U, 0x00001861U, 0x00001841U,
  0x00001881U, 0x000018E8U, 0x000018F0U,
  /* COMPUTE (0x0A, 0x1E, 0x2A, 0x2D) */
  0x00001969U, 0x00000C29U, 0x00400C09U, 0x00000C00U, 0x00000C0AU,
  0x00000C0BU, 0x000019C9U,
  /* DISPLAY (0x0A, 0x1D, 0x2D) */
  0x00000801U, 0x00020804U,
  /* EVA (0x0A, 0x0B, 0x0D, 0x1F, 0x2D) */
  0x00201901U, 0x00001902U, 0x00201904U, 0x00001923U, 0x00001925U, 0x00001927U,
  /* LPASS (0x06, 0x16, 0xFF) */
  0x00001000U, 0x0080100CU, 0x00071100U, 0x00001120U, 0x00051128U,
  0x0001112AU, 0x00201040U, 0x0020104CU, 0x00001080U, 0x000410E0U,
  0x000010E5U, 0x000010E6U,
  /* QSPI (0x01) */
  0x00000020U,
  /* QUP0..3 (0x01, 0x16, 0x2D, 0x31) */
  0x00000522U, 0x00000538U, 0x00000539U, 0x00000525U,
  0x000000A2U, 0x000000B8U, 0x000000B9U, 0x000000A5U,
  0x00000422U, 0x00000438U, 0x00000439U, 0x00000425U,
  0x00000122U, 0x00000138U, 0x00000139U, 0x00000125U,
  /* SOCCP (0x3C) */
  0x00010560U, 0x00000564U, 0x00000565U, 0x00000566U,
  /* SP (0x1B) */
  0x00030580U,
  /* SENSORS (0x01, 0x06, 0x16) */
  0x000010A0U, 0x000010C2U, 0x000010CBU,
  /* VIDEO (0x09, 0x0A, 0x0B, 0x0C) */
  0x00041941U, 0x00001942U, 0x00001943U, 0x00001944U
};

static int
IsProtectedMdpDisplaySid (
  uint64_t SmmuBase,
  uint32_t StreamId
  )
{
  uint32_t MdpSmr;

  if (SmmuBase != SM8750_APPS_SMMU_BASE) {
    return 0;
  }
  MdpSmr = (((uint32_t)SM8750_APPS_SMMU_MDP_MASK << 16) | (uint32_t)SM8750_APPS_SMMU_MDP_SID);
  return SmrsOverlap (StreamId & 0x7FFF7FFFU, MdpSmr);
}

static int
IsNonHlosSid (
  uint64_t SmmuBase,
  uint32_t StreamId
  )
{
  uint32_t Target = StreamId & 0x7FFF7FFFU;
  uint32_t i;

  if (SmmuBase == SM8750_APPS_SMMU_BASE) {
    for (i = 0U; i < (uint32_t)(sizeof (mSm8750AppsNonHlosSids) / sizeof (mSm8750AppsNonHlosSids[0])); i++) {
      if (SmrsOverlap (Target, mSm8750AppsNonHlosSids[i])) {
        return 1;
      }
    }
  } else if (SmmuBase == SM8750_KGSL_SMMU_BASE) {
    /* KGSL_SMMU SID 2 (VMID 0x0A CP_P) & SID 3 (VMID 0x26 CP_CAMERA_PICS) are strictly non-HLOS */
    if (SmrsOverlap (Target, 0x00000002U) || SmrsOverlap (Target, 0x00000003U)) {
      return 1;
    }
  }

  return 0;
}

static uint32_t
AllocFreeCb (
  NP05J_HAL_IOMMU_STATE *S,
  NP05J_SMMU_INSTANCE   *Inst,
  uint32_t              *OutCbIdx
  )
{
  uint32_t StartCb = 0U;
  uint32_t EndCb   = Inst->num_cb;
  uint32_t i;

  if (IsAppsSmmu (Inst)) {
    StartCb = SM8750_APPS_SMMU_HLOS_CB_MIN;
    if (EndCb > (SM8750_APPS_SMMU_HLOS_CB_MAX + 1U)) {
      EndCb = SM8750_APPS_SMMU_HLOS_CB_MAX + 1U;
    }
  }

  for (i = StartCb; i < EndCb; i++) {
    uint32_t Cbar;
    uint32_t Type;
    uint32_t Vmid;

    if (MaskTestBit (Inst->cb_alloc_mask, i)) {
      continue;
    }

    Cbar = MmioR32 (S, Inst->base_addr, Gr1CbarOff (Inst, i));
    Type = (Cbar >> 16) & 0x3U;
    Vmid = Cbar & 0xFFU;

    /* Exact SM8750 free HLOS CB rule: TYPE == 0 || TYPE == 2 || (TYPE == 1 && VMID == 0xFF) */
    if (Type == 0U || Type == 2U || (Type == 1U && Vmid == 0xFFU)) {
      MaskSetBit (Inst->cb_alloc_mask, i);
      *OutCbIdx = i;
      return NP05J_IOMMU_ERR_OK;
    }
  }

  return NP05J_IOMMU_ERR_OUT_OF_RANGE;
}

static void
ReleaseCb (
  NP05J_HAL_IOMMU_STATE *S,
  NP05J_SMMU_INSTANCE   *Inst,
  uint32_t               CbIdx
  )
{
  uint32_t Cbar;
  uint32_t Fsr;

  if (CbIdx == NP05J_IOMMU_INVALID_CB || CbIdx >= Inst->num_cb || IsProtectedAppsCb (Inst, CbIdx)) {
    return;
  }

  MmioW32 (S, Inst->base_addr, CbOffset (Inst, CbIdx, SMMU_CB_SCTLR), NP05J_IOMMU_BYPASS_NON_CCA_SCTLR);
  DsbSy (S);
  MmioW32 (S, Inst->base_addr, CbOffset (Inst, CbIdx, SMMU_CB_TTBR0_LO), 0U);
  MmioW32 (S, Inst->base_addr, CbOffset (Inst, CbIdx, SMMU_CB_TTBR0_HI), 0U);
  MmioW32 (S, Inst->base_addr, CbOffset (Inst, CbIdx, SMMU_CB_TTBR1_LO), 0U);
  MmioW32 (S, Inst->base_addr, CbOffset (Inst, CbIdx, SMMU_CB_TTBR1_HI), 0U);
  MmioW32 (S, Inst->base_addr, CbOffset (Inst, CbIdx, SMMU_CB_TCR), 0U);
  Fsr = MmioR32 (S, Inst->base_addr, CbOffset (Inst, CbIdx, SMMU_CB_FSR));
  if (Fsr != 0U) {
    MmioW32 (S, Inst->base_addr, CbOffset (Inst, CbIdx, SMMU_CB_FSR), Fsr);
  }
  DsbSy (S);

  /* Restore unused HLOS sentinel CBAR: TYPE=1 (S1_CTX_S2_BYPASS), VMID=0xFF */
  Cbar = (1U << 16) | 0xFFU;
  MmioW32 (S, Inst->base_addr, Gr1CbarOff (Inst, CbIdx), Cbar);
  DsbSy (S);
  MaskClrBit (Inst->cb_alloc_mask, CbIdx);
}

static void
CbInvalidateAllAndSync (
  NP05J_HAL_IOMMU_STATE     *S,
  const NP05J_SMMU_INSTANCE *Inst,
  uint32_t                   CbIdx
  )
{
  uint32_t Spin;

  MmioW32 (S, Inst->base_addr, CbOffset (Inst, CbIdx, SMMU_CB_TLBIALL), 0U);
  DsbSy (S);
  MmioW32 (S, Inst->base_addr, CbOffset (Inst, CbIdx, SMMU_CB_TLBSYNC), 0U);
  DsbSy (S);

  for (Spin = 0; Spin < 10000U; Spin++) {
    if ((MmioR32 (S, Inst->base_addr, CbOffset (Inst, CbIdx, SMMU_CB_TLBSTATUS)) & 1U) == 0U) {
      break;
    }
    if (S->Ops.StallUs != NULL) {
      S->Ops.StallUs (S->Ops.Ctx, 1U);
    }
  }
}

static void
ProgramCb (
  NP05J_HAL_IOMMU_STATE               *S,
  const NP05J_SMMU_INSTANCE           *Inst,
  uint32_t                             CbIdx,
  const NP05J_HAL_IOMMU_DOMAIN_CONFIG *Cfg
  )
{
  uint32_t Cbar;
  uint32_t Cba2r;
  uint32_t Tcr2;
  uint32_t Fsr;

  if (CbIdx >= Inst->num_cb || IsProtectedAppsCb (Inst, CbIdx)) {
    return;
  }

  /* 1. GR1_CBARn: TYPE=1 (S1_CTX_S2_BYPASS), VMID=0, MEMATTR=0xF, preserve [31:18] & [11:8] (stock HALIOMMUDxe 0x1a60) */
  Cbar  = MmioR32 (S, Inst->base_addr, Gr1CbarOff (Inst, CbIdx));
  Cbar &= ~0x0003F0FFU;
  Cbar |= (1U << 16) | (0xFU << 12);
  MmioW32 (S, Inst->base_addr, Gr1CbarOff (Inst, CbIdx), Cbar);

  /* 2. GR1_CBA2Rn: VA64=1 */
  Cba2r = MmioR32 (S, Inst->base_addr, Gr1Cba2rOff (Inst, CbIdx));
  Cba2r |= 1U;
  MmioW32 (S, Inst->base_addr, Gr1Cba2rOff (Inst, CbIdx), Cba2r);
  DsbSy (S);

  /* 3. Disable M=0 safely before reprogramming table registers */
  MmioW32 (S, Inst->base_addr, CbOffset (Inst, CbIdx, SMMU_CB_SCTLR), NP05J_IOMMU_BYPASS_NON_CCA_SCTLR);
  DsbSy (S);

  /* 4. Page tables, MAIR0/1, TCR, TCR2 (clamp PASIZE against IDR2.OAS if probed) */
  Tcr2 = Cfg->config.domain_cfg64.TCR2;
  if (Inst->oas != 0U && (Tcr2 & 0x7U) > Inst->oas) {
    Tcr2 = (Tcr2 & ~0x7U) | (Inst->oas & 0x7U);
  }
  MmioW32 (S, Inst->base_addr, CbOffset (Inst, CbIdx, SMMU_CB_TTBR0_LO), (uint32_t)(Cfg->config.domain_cfg64.TTBR0 & 0xFFFFFFFFULL));
  MmioW32 (S, Inst->base_addr, CbOffset (Inst, CbIdx, SMMU_CB_TTBR0_HI), (uint32_t)(Cfg->config.domain_cfg64.TTBR0 >> 32));
  MmioW32 (S, Inst->base_addr, CbOffset (Inst, CbIdx, SMMU_CB_TTBR1_LO), (uint32_t)(Cfg->config.domain_cfg64.TTBR1 & 0xFFFFFFFFULL));
  MmioW32 (S, Inst->base_addr, CbOffset (Inst, CbIdx, SMMU_CB_TTBR1_HI), (uint32_t)(Cfg->config.domain_cfg64.TTBR1 >> 32));
  MmioW32 (S, Inst->base_addr, CbOffset (Inst, CbIdx, SMMU_CB_MAIR0), Cfg->config.domain_cfg64.MAIR0);
  MmioW32 (S, Inst->base_addr, CbOffset (Inst, CbIdx, SMMU_CB_MAIR1), Cfg->config.domain_cfg64.MAIR1);
  MmioW32 (S, Inst->base_addr, CbOffset (Inst, CbIdx, SMMU_CB_TCR), Cfg->config.domain_cfg64.TCR);
  MmioW32 (S, Inst->base_addr, CbOffset (Inst, CbIdx, SMMU_CB_TCR2), Tcr2);
  DsbSy (S);

  /* 5. Clear stale faults */
  Fsr = MmioR32 (S, Inst->base_addr, CbOffset (Inst, CbIdx, SMMU_CB_FSR));
  (void)Fsr;
  MmioW32 (S, Inst->base_addr, CbOffset (Inst, CbIdx, SMMU_CB_FSR), 0xFFFFFFFFU);
  DsbSy (S);

  /* 6. Invalidate TLB and sync before enabling translation / SMR */
  CbInvalidateAllAndSync (S, Inst, CbIdx);

  /* 7. Commit final SCTLR (M=1 in Mode B / Configure, M=0 in Mode A) */
  MmioW32 (S, Inst->base_addr, CbOffset (Inst, CbIdx, SMMU_CB_SCTLR), Cfg->config.domain_cfg64.SCTLR);
  DsbSy (S);
}

static int
SmrsOverlap (
  uint32_t SmrA,
  uint32_t SmrB
  )
{
  uint32_t IdA   = SmrA & 0x7FFFU;
  uint32_t MaskA = (SmrA >> 16) & 0x7FFFU;
  uint32_t IdB   = SmrB & 0x7FFFU;
  uint32_t MaskB = (SmrB >> 16) & 0x7FFFU;

  return (((IdA ^ IdB) & ~(MaskA | MaskB)) == 0U);
}

static int
HasExactProtectedAppsSmr (
  NP05J_HAL_IOMMU_STATE     *S,
  const NP05J_SMMU_INSTANCE *Inst,
  uint32_t                   StreamId
  )
{
  uint32_t TargetVal = (StreamId & 0x7FFF7FFFU) | 0x80000000U;
  uint32_t Limit;
  uint32_t i;

  if (!IsAppsSmmu (Inst)) {
    return 0;
  }

  Limit = (Inst->num_smrg < SM8750_APPS_SMMU_HLOS_SMR_MIN) ? Inst->num_smrg : SM8750_APPS_SMMU_HLOS_SMR_MIN;
  for (i = 0U; i < Limit; i++) {
    uint32_t Smr = MmioR32 (S, Inst->base_addr, SMMU_GR0_SMR (i));
    if (Smr == TargetVal) {
      return 1;
    }
  }
  return 0;
}

static uint32_t
ProgramSmrS2crToCb (
  NP05J_HAL_IOMMU_STATE     *S,
  const NP05J_SMMU_INSTANCE *Inst,
  uint32_t                   CbIdx,
  uint32_t                   StreamId
  )
{
  uint32_t TargetVal = (StreamId & 0x7FFF7FFFU) | 0x80000000U;
  uint32_t S2crVal   = (CbIdx & 0xFFU); /* TYPE = 0 (Translation Context), FIELD = CbIdx */
  uint32_t MatchSlot = 0xFFFFFFFFU;
  uint32_t FreeSlot  = 0xFFFFFFFFU;
  uint32_t MinFreeSmr;
  uint32_t MaxFreeSmr;
  uint32_t i;

  if (IsProtectedAppsCb (Inst, CbIdx) ||
      IsNonHlosSid (Inst->base_addr, StreamId) ||
      IsProtectedMdpDisplaySid (Inst->base_addr, StreamId))
  {
    return NP05J_IOMMU_ERR_UNSUPPORTED_INSTANCE;
  }

  MinFreeSmr = IsAppsSmmu (Inst) ? SM8750_APPS_SMMU_HLOS_SMR_MIN : 0U;
  MaxFreeSmr = (Inst->num_smrg > 1U) ? (Inst->num_smrg - 1U) : Inst->num_smrg;
  if (IsAppsSmmu (Inst) && MaxFreeSmr > (SM8750_APPS_SMMU_HLOS_SMR_MAX + 1U)) {
    MaxFreeSmr = SM8750_APPS_SMMU_HLOS_SMR_MAX + 1U;
  }

  /* Pass 1: fail-closed if ANY protected SMR (0..5 or 127) overlaps TargetVal */
  for (i = 0; i < Inst->num_smrg; i++) {
    uint32_t Smr = MmioR32 (S, Inst->base_addr, SMMU_GR0_SMR (i));
    if ((Smr & 0x80000000U) == 0U) {
      if (FreeSlot == 0xFFFFFFFFU && i >= MinFreeSmr && i < MaxFreeSmr) {
        FreeSlot = i;
      }
      continue;
    }

    if (SmrsOverlap (Smr, TargetVal)) {
      if (IsProtectedAppsSmr (Inst, i)) {
        return NP05J_IOMMU_ERR_OUT_OF_RANGE;
      }
      if (MatchSlot == 0xFFFFFFFFU) {
        MatchSlot = i;
      }
    }
  }

  /* Pass 2: clear any duplicate overlapping SMRs strictly outside protected slots */
  if (MatchSlot != 0xFFFFFFFFU) {
    for (i = MatchSlot + 1U; i < Inst->num_smrg; i++) {
      uint32_t Smr;
      if (IsProtectedAppsSmr (Inst, i)) {
        continue;
      }
      Smr = MmioR32 (S, Inst->base_addr, SMMU_GR0_SMR (i));
      if ((Smr & 0x80000000U) != 0U && SmrsOverlap (Smr, TargetVal)) {
        MmioW32 (S, Inst->base_addr, SMMU_GR0_SMR (i), 0U);
        MmioW32 (S, Inst->base_addr, SMMU_GR0_S2CR (i), 0U);
        DsbSy (S);
      }
    }

    /* Always clear SMRn.VALID=0 + DSB SY before updating S2CRn so live DMA never observes torn state */
    MmioW32 (S, Inst->base_addr, SMMU_GR0_SMR (MatchSlot), 0U);
    DsbSy (S);
    MmioW32 (S, Inst->base_addr, SMMU_GR0_S2CR (MatchSlot), S2crVal);
    DsbSy (S);
    MmioW32 (S, Inst->base_addr, SMMU_GR0_SMR (MatchSlot), TargetVal);
    DsbSy (S);
    return NP05J_IOMMU_ERR_OK;
  }

  if (FreeSlot == 0xFFFFFFFFU) {
    return NP05J_IOMMU_ERR_OUT_OF_RANGE;
  }

  /* Always write S2CRn BEFORE setting SMRn.VALID=1 */
  MmioW32 (S, Inst->base_addr, SMMU_GR0_S2CR (FreeSlot), S2crVal);
  DsbSy (S);
  MmioW32 (S, Inst->base_addr, SMMU_GR0_SMR (FreeSlot), TargetVal);
  DsbSy (S);
  return NP05J_IOMMU_ERR_OK;
}

static uint32_t
RemoveSmrS2cr (
  NP05J_HAL_IOMMU_STATE     *S,
  const NP05J_SMMU_INSTANCE *Inst,
  uint32_t                   StreamId
  )
{
  uint32_t TargetVal = (StreamId & 0x7FFF7FFFU) | 0x80000000U;
  uint32_t Found     = 0U;
  uint32_t i;

  if (IsProtectedMdpDisplaySid (Inst->base_addr, StreamId)) {
    return NP05J_IOMMU_ERR_UNSUPPORTED_INSTANCE;
  }

  for (i = 0; i < Inst->num_smrg; i++) {
    uint32_t Smr;
    if (IsProtectedAppsSmr (Inst, i)) {
      continue;
    }
    Smr = MmioR32 (S, Inst->base_addr, SMMU_GR0_SMR (i));
    if ((Smr & 0x80000000U) == 0U) {
      continue;
    }
    if (Smr == TargetVal) {
      MmioW32 (S, Inst->base_addr, SMMU_GR0_SMR (i), 0U);
      MmioW32 (S, Inst->base_addr, SMMU_GR0_S2CR (i), 0U);
      DsbSy (S);
      Found = 1U;
    }
  }

  return (Found != 0U) ? NP05J_IOMMU_ERR_OK : NP05J_IOMMU_ERR_SID_NOT_FOUND;
}

static uint32_t
LookupIortMapping (
  const NP05J_HAL_IOMMU_STATE  *S,
  const char                   *ClientName,
  uint32_t                      Arid,
  const NP05J_IORT_MAPPING    **OutMapping
  )
{
  uint32_t i;
  uint32_t j;

  if (ClientName == NULL || OutMapping == NULL) {
    return NP05J_IOMMU_ERR_NULL_POINTER;
  }

  for (i = 0; i < S->NumDevices; i++) {
    const NP05J_IORT_DEVICE *Dev = &S->Devices[i];
    if (StrEqBounded (Dev->name, ClientName, NP05J_IOMMU_CLIENT_NAME_MAX)) {
      for (j = 0; j < Dev->num_mappings; j++) {
        if ((Dev->mappings[j].input_base & 0xFFFFU) == (Arid & 0xFFFFU)) {
          *OutMapping = &Dev->mappings[j];
          return NP05J_IOMMU_ERR_OK;
        }
      }
      return NP05J_IOMMU_ERR_INVALID_PARAM;
    }
  }

  return NP05J_IOMMU_ERR_GET_IORT_INFO_FAILED;
}

static uint32_t
FindOrCreateDomainInst (
  NP05J_HAL_IOMMU_DOMAIN     *Dom,
  uint32_t                    InstIdx,
  NP05J_DOMAIN_INST_BINDING **OutBinding
  )
{
  uint32_t i;
  uint32_t FreeIdx = 0xFFFFFFFFU;

  for (i = 0; i < NP05J_IOMMU_MAX_INSTANCES; i++) {
    if (Dom->Inst[i].Used && Dom->Inst[i].InstIdx == InstIdx) {
      *OutBinding = &Dom->Inst[i];
      return NP05J_IOMMU_ERR_OK;
    }
    if (!Dom->Inst[i].Used && FreeIdx == 0xFFFFFFFFU) {
      FreeIdx = i;
    }
  }

  if (FreeIdx == 0xFFFFFFFFU) {
    return NP05J_IOMMU_ERR_OUT_OF_RANGE;
  }

  MemZero (&Dom->Inst[FreeIdx], sizeof (Dom->Inst[FreeIdx]));
  Dom->Inst[FreeIdx].Used    = 1U;
  Dom->Inst[FreeIdx].InstIdx = InstIdx;
  Dom->Inst[FreeIdx].CbIdx   = NP05J_IOMMU_INVALID_CB;
  *OutBinding = &Dom->Inst[FreeIdx];
  return NP05J_IOMMU_ERR_OK;
}

static uint32_t
AttachMappingImmediate (
  NP05J_HAL_IOMMU_STATE  *S,
  NP05J_HAL_IOMMU_DOMAIN *Dom,
  const char             *ClientName,
  uint32_t                Arid,
  uint32_t                Mask
  )
{
  const NP05J_IORT_MAPPING  *Map = NULL;
  uint32_t                   Err;
  uint32_t                   InstIdx = 0;
  NP05J_SMMU_INSTANCE       *Inst;
  NP05J_DOMAIN_INST_BINDING *Bind = NULL;
  uint32_t                   StreamId;
  uint32_t                   SmrMask;
  uint32_t                   i;
  uint32_t                   FreeSlot = 0xFFFFFFFFU;

  Err = LookupIortMapping (S, ClientName, Arid, &Map);
  if (Err != NP05J_IOMMU_ERR_OK) {
    return Err;
  }

  Err = EnsureInstanceProbed (S, Map->smmu_base, &InstIdx);
  if (Err != NP05J_IOMMU_ERR_OK) {
    return Err;
  }
  Inst = &S->Instances[InstIdx];

  Err = FindOrCreateDomainInst (Dom, InstIdx, &Bind);
  if (Err != NP05J_IOMMU_ERR_OK) {
    return Err;
  }

  if (Mask != 0U) {
    SmrMask = Mask & 0x7FFFU;
  } else if (Map->num_ids > 0U) {
    SmrMask = (Map->num_ids - 1U) & 0x7FFFU;
  } else {
    SmrMask = 0U;
  }
  StreamId = (Map->output_base & 0x7FFF7FFFU) | (SmrMask << 16);

  /* Hard-deny non-HLOS SIDs and protect XBL/ABL Display MdpCb (0x0800/0x0002) */
  if (IsNonHlosSid (Inst->base_addr, StreamId) ||
      IsProtectedMdpDisplaySid (Inst->base_addr, StreamId))
  {
    if (Bind->RefCount == 0U && Bind->CbIdx == NP05J_IOMMU_INVALID_CB) {
      Bind->Used = 0U;
    }
    return NP05J_IOMMU_ERR_UNSUPPORTED_INSTANCE;
  }

  /* Dedup same StreamId already bound to this domain/instance */
  for (i = 0; i < NP05J_IOMMU_MAX_ATTACH_PER_INST; i++) {
    if (Bind->StreamUsed[i] && Bind->StreamIds[i] == StreamId) {
      Bind->StreamRefCount[i]++;
      Dom->RefCount++;
      Bind->RefCount++;
      return NP05J_IOMMU_ERR_OK;
    }
    if (!Bind->StreamUsed[i] && FreeSlot == 0xFFFFFFFFU) {
      FreeSlot = i;
    }
  }
  if (FreeSlot == 0xFFFFFFFFU) {
    return NP05J_IOMMU_ERR_OUT_OF_RANGE;
  }

  /* If XBL/ABL already programmed an exact bypass SMR in protected SMR 0..5,
   * preserve it untouched (zero writes to SMR 0..5 / CB 0..5, zero multi-hit fault). */
  if (Dom->IsBypass != 0U && HasExactProtectedAppsSmr (S, Inst, StreamId)) {
    Bind->StreamUsed[FreeSlot]     = 1U;
    Bind->StreamIds[FreeSlot]      = StreamId;
    Bind->StreamRefCount[FreeSlot] = 1U;
    Bind->RefCount++;
    Dom->RefCount++;
    return NP05J_IOMMU_ERR_OK;
  }

  /* Allocate and program CB BEFORE writing S2CR/SMR */
  if (Bind->CbIdx == NP05J_IOMMU_INVALID_CB) {
    Err = AllocFreeCb (S, Inst, &Bind->CbIdx);
    if (Err != NP05J_IOMMU_ERR_OK) {
      if (Bind->RefCount == 0U) {
        Bind->Used = 0U;
      }
      return Err;
    }
    ProgramCb (S, Inst, Bind->CbIdx, &Dom->Config);
  }

  Err = ProgramSmrS2crToCb (S, Inst, Bind->CbIdx, StreamId);
  if (Err != NP05J_IOMMU_ERR_OK) {
    if (Bind->RefCount == 0U) {
      ReleaseCb (S, Inst, Bind->CbIdx);
      Bind->CbIdx = NP05J_IOMMU_INVALID_CB;
      Bind->Used  = 0U;
    }
    return Err;
  }

  Bind->StreamUsed[FreeSlot]     = 1U;
  Bind->StreamIds[FreeSlot]      = StreamId;
  Bind->StreamRefCount[FreeSlot] = 1U;
  Bind->RefCount++;
  Dom->RefCount++;
  return NP05J_IOMMU_ERR_OK;
}

#if NP05J_BYPASS_USE_S1_IDENTITY
static uint32_t
EnsureBypassIdentityTables (
  NP05J_HAL_IOMMU_STATE *S,
  uint32_t               IsCca,
  uint64_t              *OutTtbr0
  )
{
  uint32_t  Slot = (IsCca != 0U) ? 1U : 0U;
  uint64_t *L0;
  uint64_t *L1;
  uint64_t  L1Pa;
  uint64_t  BlockAttrs;
  uint32_t  i;

  if (S->BypassIdentL0[Slot] != NULL) {
    *OutTtbr0 = S->Ops.VirtToPhys (S->Ops.Ctx, S->BypassIdentL0[Slot]);
    return NP05J_IOMMU_ERR_OK;
  }

  L0 = (uint64_t *)S->Ops.AllocPage4K (S->Ops.Ctx);
  L1 = (uint64_t *)S->Ops.AllocPage4K (S->Ops.Ctx);
  if (L0 == NULL || L1 == NULL) {
    if (L0 != NULL && S->Ops.FreePage4K != NULL) {
      S->Ops.FreePage4K (S->Ops.Ctx, L0);
    }
    if (L1 != NULL && S->Ops.FreePage4K != NULL) {
      S->Ops.FreePage4K (S->Ops.Ctx, L1);
    }
    return NP05J_IOMMU_ERR_MALLOC_FAILED;
  }

  MemZero (L0, 4096U);
  MemZero (L1, 4096U);

  L1Pa  = S->Ops.VirtToPhys (S->Ops.Ctx, L1);
  L0[0] = (L1Pa & 0x0000FFFFFFFFF000ULL) | 0x3ULL; /* Valid Table Descriptor */

  if (IsCca != 0U) {
    /* CCA: Block (0x1) | AttrIndx=2 (0xFF WBWA) | NS (5) | AP=0b01 EL1+EL0 RW (6) | SH=2 Outer (8) | AF (10) | PXN (53) | UXN (54) */
    BlockAttrs = 0x1ULL | (2ULL << 2) | (1ULL << 5) | (1ULL << 6) | (2ULL << 8) | (1ULL << 10) | (1ULL << 53) | (1ULL << 54);
  } else {
    /* Non-CCA: Block (0x1) | AttrIndx=3 (0x44 Normal NC) | NS (5) | AP=0b01 EL1+EL0 RW (6) | SH=0 Non-Shareable | AF (10) | PXN (53) | UXN (54) */
    BlockAttrs = 0x1ULL | (3ULL << 2) | (1ULL << 5) | (1ULL << 6) | (0ULL << 8) | (1ULL << 10) | (1ULL << 53) | (1ULL << 54);
  }

  for (i = 0; i < 64U; i++) {
    L1[i] = ((uint64_t)i << 30) | BlockAttrs;
  }

  CleanPage (S, L1);
  CleanPage (S, L0);
  DsbSy (S);

  S->BypassIdentL0[Slot] = L0;
  S->BypassIdentL1[Slot] = L1;
  *OutTtbr0              = S->Ops.VirtToPhys (S->Ops.Ctx, L0);
  return NP05J_IOMMU_ERR_OK;
}
#endif

static uint32_t
FlushAndReconfigureDomain (
  NP05J_HAL_IOMMU_STATE  *S,
  NP05J_HAL_IOMMU_DOMAIN *Dom
  )
{
  uint32_t i;
  uint32_t Err;

  for (i = 0; i < NP05J_IOMMU_MAX_INSTANCES; i++) {
    if (Dom->Inst[i].Used && Dom->Inst[i].CbIdx != NP05J_IOMMU_INVALID_CB) {
      NP05J_SMMU_INSTANCE *Inst = &S->Instances[Dom->Inst[i].InstIdx];
      ProgramCb (S, Inst, Dom->Inst[i].CbIdx, &Dom->Config);
    }
  }

  for (i = 0; i < NP05J_IOMMU_MAX_PENDING_ATTACH; i++) {
    if (Dom->Pending[i].Used) {
      NP05J_PENDING_ATTACH Pend = Dom->Pending[i];
      Dom->Pending[i].Used      = 0U;
      Err = AttachMappingImmediate (S, Dom, Pend.ClientName, Pend.Arid, Pend.Mask);
      if (Err != NP05J_IOMMU_ERR_OK) {
        return Err;
      }
    }
  }

  return NP05J_IOMMU_ERR_OK;
}

void
Np05jIommuCoreInit (
  NP05J_HAL_IOMMU_STATE      *State,
  const NP05J_HAL_IOMMU_OPS  *Ops
  )
{
  if (State == NULL) {
    return;
  }
  MemZero (State, sizeof (*State));
  if (Ops != NULL) {
    State->Ops = *Ops;
  }
  State->Initialized = 1U;
}

uint32_t
Np05jIommuRegisterMapping (
  NP05J_HAL_IOMMU_STATE *State,
  const char            *DevName,
  uint32_t               InputBase,
  uint32_t               NumIds,
  uint32_t               OutputBase,
  uint64_t               SmmuBase
  )
{
  NP05J_IORT_DEVICE  *Dev = NULL;
  uint32_t            i;

  if (State == NULL || DevName == NULL || DevName[0] == '\0') {
    return NP05J_IOMMU_ERR_NULL_POINTER;
  }

  {
    uint32_t SmrMask  = (NumIds > 0U) ? ((NumIds - 1U) & 0x7FFFU) : 0U;
    uint32_t StreamId = (OutputBase & 0x7FFF7FFFU) | (SmrMask << 16);
    if (IsNonHlosSid (SmmuBase, StreamId)) {
      return NP05J_IOMMU_ERR_UNSUPPORTED_INSTANCE;
    }
  }

  for (i = 0; i < State->NumDevices; i++) {
    if (StrEqBounded (State->Devices[i].name, DevName, NP05J_IOMMU_CLIENT_NAME_MAX)) {
      Dev = &State->Devices[i];
      break;
    }
  }

  if (Dev == NULL) {
    if (State->NumDevices >= NP05J_IOMMU_MAX_DEVICES) {
      return NP05J_IOMMU_ERR_OUT_OF_RANGE;
    }
    Dev = &State->Devices[State->NumDevices++];
    MemZero (Dev, sizeof (*Dev));
    StrCopyBounded (Dev->name, DevName, NP05J_IOMMU_CLIENT_NAME_MAX);
  }

  for (i = 0; i < Dev->num_mappings; i++) {
    if ((Dev->mappings[i].input_base & 0xFFFFU) == (InputBase & 0xFFFFU)) {
      Dev->mappings[i].input_base  = InputBase;
      Dev->mappings[i].num_ids     = (NumIds != 0U) ? NumIds : 1U;
      Dev->mappings[i].output_base = OutputBase;
      Dev->mappings[i].smmu_base   = SmmuBase;
      return NP05J_IOMMU_ERR_OK;
    }
  }

  if (Dev->num_mappings >= NP05J_IOMMU_MAX_MAPPINGS) {
    return NP05J_IOMMU_ERR_OUT_OF_RANGE;
  }

  i = Dev->num_mappings++;
  Dev->mappings[i].input_base  = InputBase;
  Dev->mappings[i].num_ids     = (NumIds != 0U) ? NumIds : 1U;
  Dev->mappings[i].output_base = OutputBase;
  Dev->mappings[i].smmu_base   = SmmuBase;
  return NP05J_IOMMU_ERR_OK;
}

void
Np05jIommuLoadSm8750FallbackIort (
  NP05J_HAL_IOMMU_STATE *State
  )
{
  /* Verbatim SM8750 xbl_cfg_1.dts HLOS IORT named node mappings (non-HLOS DISPLAY 0x0801/0x0804 excluded) */
  Np05jIommuRegisterMapping (State, "UFS_MEM", 0x03000000U, 1U, 0x00000060U, SM8750_APPS_SMMU_BASE);
  Np05jIommuRegisterMapping (State, "USB0",    0x03000000U, 1U, 0x00000040U, SM8750_APPS_SMMU_BASE);
  Np05jIommuRegisterMapping (State, "PCIE0",   0x03000000U, 1U, 0x007F1400U, SM8750_APPS_SMMU_BASE);
  Np05jIommuRegisterMapping (State, "DISPLAY", 0x03000000U, 1U, 0x00020800U, SM8750_APPS_SMMU_BASE);
  Np05jIommuRegisterMapping (State, "SDC2",    0x03000000U, 1U, 0x00000540U, SM8750_APPS_SMMU_BASE);
  Np05jIommuRegisterMapping (State, "SDC4",    0x03000000U, 1U, 0x00000080U, SM8750_APPS_SMMU_BASE);
  Np05jIommuRegisterMapping (State, "QDSS",    0x03000000U, 1U, 0x000004E0U, SM8750_APPS_SMMU_BASE);
  Np05jIommuRegisterMapping (State, "QDSS",    0x03000001U, 1U, 0x00000500U, SM8750_APPS_SMMU_BASE);
  Np05jIommuRegisterMapping (State, "CRYPTO",   0x03000000U, 1U, 0x00000480U, SM8750_APPS_SMMU_BASE);
  Np05jIommuRegisterMapping (State, "CRYPTO",   0x03000001U, 1U, 0x00000481U, SM8750_APPS_SMMU_BASE);
  /* HLOS (VMID 0x03) QUP1/QUP2 GPI & SE DMA SIDs (non-HLOS QUP SIDs excluded & hard-denied) */
  Np05jIommuRegisterMapping (State, "QUP1_GPI", 0x03000000U, 1U, 0x000000B6U, SM8750_APPS_SMMU_BASE);
  Np05jIommuRegisterMapping (State, "QUP1_SE",  0x03000000U, 1U, 0x000000A3U, SM8750_APPS_SMMU_BASE);
  Np05jIommuRegisterMapping (State, "QUP2_GPI", 0x03000000U, 1U, 0x00000436U, SM8750_APPS_SMMU_BASE);
  Np05jIommuRegisterMapping (State, "QUP2_SE",  0x03000000U, 1U, 0x00000423U, SM8750_APPS_SMMU_BASE);
}

uint32_t
Np05jIommuDomainCreate (
  NP05J_HAL_IOMMU_STATE  *State,
  void                  **OutDomain
  )
{
  uint32_t i;

  if (State == NULL || OutDomain == NULL) {
    return NP05J_IOMMU_ERR_NULL_POINTER;
  }

  for (i = 0; i < NP05J_IOMMU_MAX_DOMAINS; i++) {
    if (!State->Domains[i].Used) {
      NP05J_HAL_IOMMU_DOMAIN *Dom = &State->Domains[i];
      MemZero (Dom, sizeof (*Dom));
      Dom->Used   = 1U;
      Dom->PtType = NP05J_IOMMU_ARM_ARCH_INVALID;
      *OutDomain  = (void *)Dom;
      return NP05J_IOMMU_ERR_OK;
    }
  }

  return NP05J_IOMMU_ERR_MALLOC_FAILED;
}

uint32_t
Np05jIommuDomainDelete (
  NP05J_HAL_IOMMU_STATE *State,
  void                  *Domain
  )
{
  NP05J_HAL_IOMMU_DOMAIN *Dom = (NP05J_HAL_IOMMU_DOMAIN *)Domain;
  uint32_t                i;
  uint32_t                j;

  if (State == NULL || Dom == NULL || !Dom->Used) {
    return NP05J_IOMMU_ERR_NULL_POINTER;
  }
  if (Dom->RefCount != 0U) {
    return NP05J_IOMMU_ERR_DOMAIN_IN_USE;
  }

  for (i = 0; i < NP05J_IOMMU_MAX_INSTANCES; i++) {
    if (Dom->Inst[i].Used) {
      NP05J_SMMU_INSTANCE *Inst = &State->Instances[Dom->Inst[i].InstIdx];
      for (j = 0; j < NP05J_IOMMU_MAX_ATTACH_PER_INST; j++) {
        if (Dom->Inst[i].StreamUsed[j]) {
          (void)RemoveSmrS2cr (State, Inst, Dom->Inst[i].StreamIds[j]);
        }
      }
      if (Dom->Inst[i].CbIdx != NP05J_IOMMU_INVALID_CB) {
        ReleaseCb (State, Inst, Dom->Inst[i].CbIdx);
      }
    }
  }

  MemZero (Dom, sizeof (*Dom));
  return NP05J_IOMMU_ERR_OK;
}

uint32_t
Np05jIommuConfigureBypassDomain (
  NP05J_HAL_IOMMU_STATE *State,
  void                  *Domain,
  uint32_t               BypassType
  )
{
  NP05J_HAL_IOMMU_DOMAIN *Dom = (NP05J_HAL_IOMMU_DOMAIN *)Domain;

  if (State == NULL || Dom == NULL || !Dom->Used || BypassType >= NP05J_IOMMU_DOMAIN_TYPE_INVALID) {
    return NP05J_IOMMU_ERR_INVALID_PARAM;
  }

  MemZero (&Dom->Config, sizeof (Dom->Config));
  Dom->PtType     = NP05J_IOMMU_ARM_ARCH_AARCH64;
  Dom->Config.vmsa = NP05J_IOMMU_ARM_ARCH_AARCH64;
  Dom->IsBypass   = 1U;
  Dom->BypassType = BypassType;

#if NP05J_BYPASS_USE_S1_IDENTITY
  {
    uint64_t Ttbr0 = 0ULL;
    uint32_t Err   = EnsureBypassIdentityTables (State, (BypassType == NP05J_IOMMU_CCA_DOMAIN_TYPE) ? 1U : 0U, &Ttbr0);
    if (Err != NP05J_IOMMU_ERR_OK) {
      return Err;
    }
    Dom->Config.config.domain_cfg64.TTBR0 = Ttbr0;
    Dom->Config.config.domain_cfg64.TTBR1 = 0ULL;
    Dom->Config.config.domain_cfg64.MAIR0 = NP05J_IOMMU_S1_MAIR0;
    Dom->Config.config.domain_cfg64.MAIR1 = NP05J_IOMMU_S1_MAIR1;
    Dom->Config.config.domain_cfg64.TCR2  = NP05J_IOMMU_S1_TCR2;
    if (BypassType == NP05J_IOMMU_CCA_DOMAIN_TYPE) {
      Dom->Config.config.domain_cfg64.TCR   = NP05J_IOMMU_S1_CCA_TCR;
      Dom->Config.config.domain_cfg64.SCTLR = NP05J_IOMMU_S1_CCA_SCTLR;
    } else {
      Dom->Config.config.domain_cfg64.TCR   = NP05J_IOMMU_S1_NON_CCA_TCR;
      Dom->Config.config.domain_cfg64.SCTLR = NP05J_IOMMU_S1_NON_CCA_SCTLR;
    }
  }
#else
  Dom->Config.config.domain_cfg64.SCTLR =
    (BypassType == NP05J_IOMMU_CCA_DOMAIN_TYPE)
      ? NP05J_IOMMU_BYPASS_CCA_SCTLR
      : NP05J_IOMMU_BYPASS_NON_CCA_SCTLR;
#endif

  Dom->Configured = 1U;
  return FlushAndReconfigureDomain (State, Dom);
}

uint32_t
Np05jIommuDomainConfigure (
  NP05J_HAL_IOMMU_STATE               *State,
  void                                *Domain,
  const NP05J_HAL_IOMMU_DOMAIN_CONFIG *Cfg
  )
{
  NP05J_HAL_IOMMU_DOMAIN *Dom = (NP05J_HAL_IOMMU_DOMAIN *)Domain;

  if (State == NULL || Dom == NULL || !Dom->Used || Cfg == NULL) {
    return NP05J_IOMMU_ERR_NULL_POINTER;
  }
  if (Cfg->vmsa != NP05J_IOMMU_ARM_ARCH_AARCH64) {
    return NP05J_IOMMU_ERR_UNSUPPORTED_INSTANCE;
  }

  Dom->PtType     = Cfg->vmsa;
  Dom->IsBypass   = 0U;
  Dom->Config     = *Cfg;
  Dom->Configured = 1U;
  return FlushAndReconfigureDomain (State, Dom);
}

uint32_t
Np05jIommuDomainAttachDevice (
  NP05J_HAL_IOMMU_STATE *State,
  void                  *Domain,
  void                  *ClientHandle,
  uint32_t               Arid,
  uint32_t               Mask
  )
{
  NP05J_HAL_IOMMU_DOMAIN *Dom        = (NP05J_HAL_IOMMU_DOMAIN *)Domain;
  const char             *ClientName = (const char *)ClientHandle;
  uint32_t                i;

  if (State == NULL || Dom == NULL || !Dom->Used || ClientName == NULL) {
    return NP05J_IOMMU_ERR_NULL_POINTER;
  }

  if (StrLenBounded (ClientName, NP05J_IOMMU_CLIENT_NAME_MAX) == 0U) {
    return NP05J_IOMMU_ERR_INVALID_PARAM;
  }

  if (!Dom->Configured) {
    const NP05J_IORT_MAPPING *Map = NULL;
    uint32_t                  Err = LookupIortMapping (State, ClientName, Arid, &Map);
    if (Err != NP05J_IOMMU_ERR_OK) {
      return Err;
    }
    for (i = 0; i < NP05J_IOMMU_MAX_PENDING_ATTACH; i++) {
      if (!Dom->Pending[i].Used) {
        Dom->Pending[i].Used = 1U;
        StrCopyBounded (Dom->Pending[i].ClientName, ClientName, NP05J_IOMMU_CLIENT_NAME_MAX);
        Dom->Pending[i].Arid = Arid;
        Dom->Pending[i].Mask = Mask;
        return NP05J_IOMMU_ERR_OK;
      }
    }
    return NP05J_IOMMU_ERR_OUT_OF_RANGE;
  }

  return AttachMappingImmediate (State, Dom, ClientName, Arid, Mask);
}

uint32_t
Np05jIommuDomainDetachDevice (
  NP05J_HAL_IOMMU_STATE *State,
  void                  *Domain,
  void                  *ClientHandle,
  uint32_t               Arid,
  uint32_t               Mask
  )
{
  NP05J_HAL_IOMMU_DOMAIN    *Dom        = (NP05J_HAL_IOMMU_DOMAIN *)Domain;
  const char                *ClientName = (const char *)ClientHandle;
  const NP05J_IORT_MAPPING  *Map        = NULL;
  uint32_t                   InstIdx    = 0;
  uint32_t                   StreamId;
  uint32_t                   SmrMask;
  uint32_t                   Err;
  uint32_t                   i;
  uint32_t                   j;

  if (State == NULL || Dom == NULL || !Dom->Used || ClientName == NULL) {
    return NP05J_IOMMU_ERR_NULL_POINTER;
  }

  /* Check pending unconfigured attachments first */
  for (i = 0; i < NP05J_IOMMU_MAX_PENDING_ATTACH; i++) {
    if (Dom->Pending[i].Used &&
        StrEqBounded (Dom->Pending[i].ClientName, ClientName, NP05J_IOMMU_CLIENT_NAME_MAX) &&
        (Dom->Pending[i].Arid & 0xFFFFU) == (Arid & 0xFFFFU))
    {
      Dom->Pending[i].Used = 0U;
      return NP05J_IOMMU_ERR_OK;
    }
  }

  Err = LookupIortMapping (State, ClientName, Arid, &Map);
  if (Err != NP05J_IOMMU_ERR_OK) {
    return Err;
  }

  Err = EnsureInstanceProbed (State, Map->smmu_base, &InstIdx);
  if (Err != NP05J_IOMMU_ERR_OK) {
    return Err;
  }

  if (Mask != 0U) {
    SmrMask = Mask & 0x7FFFU;
  } else if (Map->num_ids > 0U) {
    SmrMask = (Map->num_ids - 1U) & 0x7FFFU;
  } else {
    SmrMask = 0U;
  }
  StreamId = (Map->output_base & 0x7FFF7FFFU) | (SmrMask << 16);

  for (i = 0; i < NP05J_IOMMU_MAX_INSTANCES; i++) {
    NP05J_DOMAIN_INST_BINDING *Bind = &Dom->Inst[i];
    if (!Bind->Used || Bind->InstIdx != InstIdx) {
      continue;
    }
    for (j = 0; j < NP05J_IOMMU_MAX_ATTACH_PER_INST; j++) {
      if (Bind->StreamUsed[j] && Bind->StreamIds[j] == StreamId) {
        if (Bind->StreamRefCount[j] > 0U) {
          Bind->StreamRefCount[j]--;
        }
        if (Bind->RefCount > 0U) {
          Bind->RefCount--;
        }
        if (Dom->RefCount > 0U) {
          Dom->RefCount--;
        }
        if (Bind->StreamRefCount[j] > 0U) {
          return NP05J_IOMMU_ERR_OK;
        }
        (void)RemoveSmrS2cr (State, &State->Instances[InstIdx], StreamId);
        Bind->StreamUsed[j]     = 0U;
        Bind->StreamIds[j]      = 0U;
        Bind->StreamRefCount[j] = 0U;
        if (Bind->RefCount == 0U && Bind->CbIdx != NP05J_IOMMU_INVALID_CB) {
          CbInvalidateAllAndSync (State, &State->Instances[InstIdx], Bind->CbIdx);
          ReleaseCb (State, &State->Instances[InstIdx], Bind->CbIdx);
          Bind->CbIdx = NP05J_IOMMU_INVALID_CB;
          Bind->Used  = 0U;
        }
        return NP05J_IOMMU_ERR_OK;
      }
    }
  }

  return NP05J_IOMMU_ERR_SID_NOT_FOUND;
}

uint32_t
Np05jIommuFlushDomain (
  NP05J_HAL_IOMMU_STATE *State,
  void                  *Domain
  )
{
  NP05J_HAL_IOMMU_DOMAIN *Dom = (NP05J_HAL_IOMMU_DOMAIN *)Domain;
  uint32_t                i;

  if (State == NULL || Dom == NULL || !Dom->Used) {
    return NP05J_IOMMU_ERR_NULL_POINTER;
  }

  for (i = 0; i < NP05J_IOMMU_MAX_INSTANCES; i++) {
    if (Dom->Inst[i].Used && Dom->Inst[i].CbIdx != NP05J_IOMMU_INVALID_CB) {
      CbInvalidateAllAndSync (State, &State->Instances[Dom->Inst[i].InstIdx], Dom->Inst[i].CbIdx);
    }
  }
  DsbSy (State);
  return NP05J_IOMMU_ERR_OK;
}

uint32_t
Np05jIommuFlushDomainVaList (
  NP05J_HAL_IOMMU_STATE *State,
  void                  *Domain,
  uint8_t                LastLevel,
  uint32_t               Count,
  const uint64_t        *VaList
  )
{
  NP05J_HAL_IOMMU_DOMAIN *Dom = (NP05J_HAL_IOMMU_DOMAIN *)Domain;
  uint32_t                i;

  (void)LastLevel;
  if (State == NULL || Dom == NULL || !Dom->Used) {
    return NP05J_IOMMU_ERR_NULL_POINTER;
  }
  if (Count > 0U && VaList == NULL) {
    return NP05J_IOMMU_ERR_NULL_POINTER;
  }

  /* Always use CB_TLBIALL + TLBSYNC: avoids AArch64 VA64 64-bit CB_TLBIVA split-32b write hazards */
  for (i = 0; i < NP05J_IOMMU_MAX_INSTANCES; i++) {
    if (Dom->Inst[i].Used && Dom->Inst[i].CbIdx != NP05J_IOMMU_INVALID_CB) {
      NP05J_SMMU_INSTANCE *Inst = &State->Instances[Dom->Inst[i].InstIdx];
      CbInvalidateAllAndSync (State, Inst, Dom->Inst[i].CbIdx);
    }
  }
  DsbSy (State);
  return NP05J_IOMMU_ERR_OK;
}

uint32_t
Np05jIommuRegisterFaultHandler (
  NP05J_HAL_IOMMU_STATE *State,
  void                  *Domain,
  void                  *Handler,
  void                  *Context
  )
{
  NP05J_HAL_IOMMU_DOMAIN *Dom = (NP05J_HAL_IOMMU_DOMAIN *)Domain;

  if (State == NULL || Dom == NULL || !Dom->Used) {
    return NP05J_IOMMU_ERR_NULL_POINTER;
  }

  Dom->FaultHandler = Handler;
  Dom->FaultContext = Context;
  return NP05J_IOMMU_ERR_OK;
}

uint32_t
Np05jIommuIdiomDetach (
  NP05J_HAL_IOMMU_STATE *State,
  void                  *ClientHandle,
  uint32_t               Arid,
  uint32_t               Mask
  )
{
  const NP05J_IORT_MAPPING *Map = NULL;
  uint32_t                  InstIdx = 0;
  uint32_t                  StreamId;
  uint32_t                  SmrMask;
  uint32_t                  Err;
  uint32_t                  d;

  if (State == NULL || ClientHandle == NULL) {
    return NP05J_IOMMU_ERR_NULL_POINTER;
  }

  Err = LookupIortMapping (State, (const char *)ClientHandle, Arid, &Map);
  if (Err != NP05J_IOMMU_ERR_OK) {
    return Err;
  }
  Err = EnsureInstanceProbed (State, Map->smmu_base, &InstIdx);
  if (Err != NP05J_IOMMU_ERR_OK) {
    return Err;
  }

  SmrMask  = (Mask != 0U) ? (Mask & 0x7FFFU) : ((Map->num_ids > 0U) ? ((Map->num_ids - 1U) & 0x7FFFU) : 0U);
  StreamId = (Map->output_base & 0x7FFF7FFFU) | (SmrMask << 16);

  for (d = 0; d < NP05J_IOMMU_MAX_DOMAINS; d++) {
    if (!State->Domains[d].Used) {
      continue;
    }
    Err = Np05jIommuDomainDetachDevice (State, &State->Domains[d], ClientHandle, Arid, Mask);
    if (Err == NP05J_IOMMU_ERR_OK) {
      if (State->Domains[d].RefCount == 0U) {
        (void)Np05jIommuDomainDelete (State, &State->Domains[d]);
      }
      return NP05J_IOMMU_ERR_OK;
    }
  }

  /* Fallback: detach any pre-existing hardware SMR directly */
  return RemoveSmrS2cr (State, &State->Instances[InstIdx], StreamId);
}

/* ============================================================================
 * 4-Level AArch64 Stage-1 Page Table Engine (arch_mmu_*)
 * ============================================================================ */

static uint64_t
FlagsToPteAttrs (
  uint32_t Flags
  )
{
  uint64_t Attr = (1ULL << 10); /* AF = 1 */

  switch (Flags & NP05J_IOMMU_FLAG_CACHE_MASK) {
    case NP05J_IOMMU_FLAG_CACHED:
      Attr |= (2ULL << 2) | (2ULL << 8); /* AttrIndx=2 (MAIR 0xFF), SH=2 Outer Shareable */
      break;
    case NP05J_IOMMU_FLAG_UNCACHED:
      Attr |= (3ULL << 2) | (0ULL << 8); /* AttrIndx=3 (MAIR 0x44 Normal NC) */
      break;
    case NP05J_IOMMU_FLAG_UNCACHED_DEVICE:
      Attr |= (1ULL << 2) | (0ULL << 8); /* AttrIndx=1 (MAIR 0x04 Device-nGnRE) */
      break;
    default:
      Attr |= (3ULL << 2);
      break;
  }

  if ((Flags & NP05J_IOMMU_FLAG_PERM_NO_EXECUTE) != 0U) {
    Attr |= (1ULL << 53) | (1ULL << 54);
  }
  if ((Flags & NP05J_IOMMU_FLAG_PERM_RO) != 0U) {
    if ((Flags & NP05J_IOMMU_FLAG_PERM_USER) != 0U) {
      Attr |= (3ULL << 6); /* P_RO_U_RO */
    } else {
      Attr |= (2ULL << 6); /* P_RO_U_NA */
    }
  } else {
    if ((Flags & NP05J_IOMMU_FLAG_PERM_USER) != 0U) {
      Attr |= (1ULL << 6); /* P_RW_U_RW */
    }
  }
  if ((Flags & NP05J_IOMMU_FLAG_NS) != 0U) {
    Attr |= (1ULL << 5);
  }

  return Attr;
}

static uint64_t *
GetOrAllocChildTable (
  NP05J_HAL_IOMMU_STATE *State,
  uint64_t              *ParentTable,
  uint32_t               Idx
  )
{
  uint64_t  Entry = ParentTable[Idx];
  uint64_t  Type  = Entry & 0x3ULL;

  if (Type == 0x3ULL) {
    uint64_t ChildPa = Entry & 0x0000FFFFFFFFF000ULL;
    return (uint64_t *)State->Ops.PhysToVirt (State->Ops.Ctx, ChildPa);
  }
  if (Type == 0x1ULL) {
    /* Cannot descend into an active block descriptor cleanly here */
    return NULL;
  }

  void *Child = State->Ops.AllocPage4K (State->Ops.Ctx);
  if (Child == NULL) {
    return NULL;
  }
  MemZero (Child, 4096U);
  CleanPage (State, Child);
  DsbSy (State);

  ParentTable[Idx] = (State->Ops.VirtToPhys (State->Ops.Ctx, Child) & 0x0000FFFFFFFFF000ULL) | 0x3ULL;
  CleanPage (State, ParentTable);
  DsbSy (State);
  return (uint64_t *)Child;
}

static void
FreePtRecursive (
  NP05J_HAL_IOMMU_STATE *State,
  uint64_t              *Table,
  uint32_t               Level
  )
{
  uint32_t i;

  if (Table == NULL) {
    return;
  }
  if (Level < 3U) {
    for (i = 0; i < 512U; i++) {
      if ((Table[i] & 0x3ULL) == 0x3ULL) {
        uint64_t *Child = (uint64_t *)State->Ops.PhysToVirt (State->Ops.Ctx, Table[i] & 0x0000FFFFFFFFF000ULL);
        FreePtRecursive (State, Child, Level + 1U);
      }
    }
  }
  if (State->Ops.FreePage4K != NULL) {
    State->Ops.FreePage4K (State->Ops.Ctx, Table);
  }
}

uint32_t
Np05jIommuArchMmuInitAspace (
  NP05J_HAL_IOMMU_STATE  *State,
  void                  **OutAspace,
  uint64_t                Base,
  size_t                  Size
  )
{
  NP05J_ARCH_ASPACE *Asp;
  void              *L0;

  if (State == NULL || OutAspace == NULL) {
    return NP05J_IOMMU_ERR_NULL_POINTER;
  }
  if (Size == 0U || (Base & 0xFFFULL) != 0ULL || (Size & 0xFFFULL) != 0ULL) {
    return NP05J_IOMMU_ERR_INVALID_PARAM;
  }

  if (State->Ops.AllocPool == NULL || State->Ops.FreePool == NULL) {
    return NP05J_IOMMU_ERR_NULL_POINTER;
  }

  Asp = (NP05J_ARCH_ASPACE *)State->Ops.AllocPool (State->Ops.Ctx, sizeof (*Asp));
  if (Asp == NULL) {
    return NP05J_IOMMU_ERR_MALLOC_FAILED;
  }
  MemZero (Asp, sizeof (*Asp));

  L0 = State->Ops.AllocPage4K (State->Ops.Ctx);
  if (L0 == NULL) {
    State->Ops.FreePool (State->Ops.Ctx, Asp);
    return NP05J_IOMMU_ERR_MALLOC_FAILED;
  }
  MemZero (L0, 4096U);
  CleanPage (State, L0);
  DsbSy (State);

  Asp->Base   = Base;
  Asp->Size   = (uint64_t)Size;
  Asp->TtVirt = (uint64_t *)L0;
  Asp->TtPhys = State->Ops.VirtToPhys (State->Ops.Ctx, L0);
  *OutAspace  = (void *)Asp;
  return NP05J_IOMMU_ERR_OK;
}

uint32_t
Np05jIommuArchMmuDestroyAspace (
  NP05J_HAL_IOMMU_STATE *State,
  void                  *Aspace
  )
{
  NP05J_ARCH_ASPACE *Asp = (NP05J_ARCH_ASPACE *)Aspace;

  if (State == NULL || Asp == NULL || State->Ops.FreePool == NULL) {
    return NP05J_IOMMU_ERR_NULL_POINTER;
  }

  FreePtRecursive (State, Asp->TtVirt, 0U);
  State->Ops.FreePool (State->Ops.Ctx, Asp);
  return NP05J_IOMMU_ERR_OK;
}

uint32_t
Np05jIommuArchMmuMap (
  NP05J_HAL_IOMMU_STATE *State,
  void                  *Aspace,
  uint64_t               Vaddr,
  uint64_t               Paddr,
  uint32_t               Count,
  uint32_t               Flags
  )
{
  NP05J_ARCH_ASPACE *Asp = (NP05J_ARCH_ASPACE *)Aspace;
  uint64_t           Attrs;
  uint64_t           Rem;

  if (State == NULL || Asp == NULL || Asp->TtVirt == NULL) {
    return NP05J_IOMMU_ERR_NULL_POINTER;
  }
  if ((Vaddr & 0xFFFULL) != 0ULL || (Paddr & 0xFFFULL) != 0ULL) {
    return NP05J_IOMMU_ERR_BAD_ADDRESS;
  }
  if (Count == 0U) {
    return NP05J_IOMMU_ERR_OK;
  }
  Rem = (uint64_t)Count << 12;
  if (Vaddr < Asp->Base || (Vaddr - Asp->Base) > Asp->Size || Rem > (Asp->Size - (Vaddr - Asp->Base))) {
    return NP05J_IOMMU_ERR_OUT_OF_RANGE;
  }

  Attrs = FlagsToPteAttrs (Flags);

  {
    uint64_t *DirtyPage = NULL;

    while (Rem > 0ULL) {
      uint32_t  L0Idx = (uint32_t)((Vaddr >> 39) & 0x1FFU);
      uint32_t  L1Idx = (uint32_t)((Vaddr >> 30) & 0x1FFU);
      uint32_t  L2Idx = (uint32_t)((Vaddr >> 21) & 0x1FFU);
      uint32_t  L3Idx = (uint32_t)((Vaddr >> 12) & 0x1FFU);
      uint64_t *L1;
      uint64_t *L2;
      uint64_t *L3;

      L1 = GetOrAllocChildTable (State, Asp->TtVirt, L0Idx);
      if (L1 == NULL) {
        if (DirtyPage != NULL) {
          CleanPage (State, DirtyPage);
          DsbSy (State);
        }
        return NP05J_IOMMU_ERR_MAP_FAILED;
      }

      if (Rem >= (1ULL << 30) && (Vaddr & ((1ULL << 30) - 1ULL)) == 0ULL &&
          (Paddr & ((1ULL << 30) - 1ULL)) == 0ULL && L1[L1Idx] == 0ULL)
      {
        L1[L1Idx] = (Paddr & 0x0000FFFFC0000000ULL) | Attrs | 0x1ULL;
        if (DirtyPage != L1) {
          if (DirtyPage != NULL) {
            CleanPage (State, DirtyPage);
          }
          DirtyPage = L1;
        }
        Vaddr += (1ULL << 30);
        Paddr += (1ULL << 30);
        Rem   -= (1ULL << 30);
        continue;
      }

      L2 = GetOrAllocChildTable (State, L1, L1Idx);
      if (L2 == NULL) {
        if (DirtyPage != NULL) {
          CleanPage (State, DirtyPage);
          DsbSy (State);
        }
        return NP05J_IOMMU_ERR_MAP_FAILED;
      }

      if (Rem >= (1ULL << 21) && (Vaddr & ((1ULL << 21) - 1ULL)) == 0ULL &&
          (Paddr & ((1ULL << 21) - 1ULL)) == 0ULL && L2[L2Idx] == 0ULL)
      {
        L2[L2Idx] = (Paddr & 0x0000FFFFFFE00000ULL) | Attrs | 0x1ULL;
        if (DirtyPage != L2) {
          if (DirtyPage != NULL) {
            CleanPage (State, DirtyPage);
          }
          DirtyPage = L2;
        }
        Vaddr += (1ULL << 21);
        Paddr += (1ULL << 21);
        Rem   -= (1ULL << 21);
        continue;
      }

      L3 = GetOrAllocChildTable (State, L2, L2Idx);
      if (L3 == NULL) {
        if (DirtyPage != NULL) {
          CleanPage (State, DirtyPage);
          DsbSy (State);
        }
        return NP05J_IOMMU_ERR_MAP_FAILED;
      }

      L3[L3Idx] = (Paddr & 0x0000FFFFFFFFF000ULL) | Attrs | 0x3ULL;
      if (DirtyPage != L3) {
        if (DirtyPage != NULL) {
          CleanPage (State, DirtyPage);
        }
        DirtyPage = L3;
      }
      Vaddr += 4096ULL;
      Paddr += 4096ULL;
      Rem   -= 4096ULL;
    }

    if (DirtyPage != NULL) {
      CleanPage (State, DirtyPage);
    }
  }

  DsbSy (State);
  return NP05J_IOMMU_ERR_OK;
}

uint32_t
Np05jIommuArchMmuUnmap (
  NP05J_HAL_IOMMU_STATE *State,
  void                  *Aspace,
  uint64_t               Vaddr,
  uint32_t               Count
  )
{
  NP05J_ARCH_ASPACE *Asp = (NP05J_ARCH_ASPACE *)Aspace;
  uint64_t           Rem;

  if (State == NULL || Asp == NULL || Asp->TtVirt == NULL) {
    return NP05J_IOMMU_ERR_NULL_POINTER;
  }
  if ((Vaddr & 0xFFFULL) != 0ULL) {
    return NP05J_IOMMU_ERR_INVALID_PARAM;
  }
  Rem = (uint64_t)Count << 12;
  if (Vaddr < Asp->Base || (Vaddr - Asp->Base) > Asp->Size || Rem > (Asp->Size - (Vaddr - Asp->Base))) {
    return NP05J_IOMMU_ERR_OUT_OF_RANGE;
  }

  {
    uint64_t *DirtyPage = NULL;

    while (Rem > 0ULL) {
      uint32_t  L0Idx = (uint32_t)((Vaddr >> 39) & 0x1FFU);
      uint32_t  L1Idx = (uint32_t)((Vaddr >> 30) & 0x1FFU);
      uint32_t  L2Idx = (uint32_t)((Vaddr >> 21) & 0x1FFU);
      uint32_t  L3Idx = (uint32_t)((Vaddr >> 12) & 0x1FFU);
      uint64_t *L1;
      uint64_t *L2;
      uint64_t *L3;

      if ((Asp->TtVirt[L0Idx] & 0x3ULL) != 0x3ULL) {
        uint64_t Skip = (1ULL << 39) - (Vaddr & ((1ULL << 39) - 1ULL));
        uint64_t Step = (Rem < Skip) ? Rem : Skip;
        Vaddr += Step;
        Rem   -= Step;
        continue;
      }
      L1 = (uint64_t *)State->Ops.PhysToVirt (State->Ops.Ctx, Asp->TtVirt[L0Idx] & 0x0000FFFFFFFFF000ULL);
      if ((L1[L1Idx] & 0x3ULL) == 0x1ULL) {
        L1[L1Idx] = 0ULL;
        if (DirtyPage != L1) {
          if (DirtyPage != NULL) {
            CleanPage (State, DirtyPage);
          }
          DirtyPage = L1;
        }
        uint64_t Skip = (1ULL << 30) - (Vaddr & ((1ULL << 30) - 1ULL));
        uint64_t Step = (Rem < Skip) ? Rem : Skip;
        Vaddr += Step;
        Rem   -= Step;
        continue;
      }
      if ((L1[L1Idx] & 0x3ULL) != 0x3ULL) {
        uint64_t Skip = (1ULL << 30) - (Vaddr & ((1ULL << 30) - 1ULL));
        uint64_t Step = (Rem < Skip) ? Rem : Skip;
        Vaddr += Step;
        Rem   -= Step;
        continue;
      }
      L2 = (uint64_t *)State->Ops.PhysToVirt (State->Ops.Ctx, L1[L1Idx] & 0x0000FFFFFFFFF000ULL);
      if ((L2[L2Idx] & 0x3ULL) == 0x1ULL) {
        L2[L2Idx] = 0ULL;
        if (DirtyPage != L2) {
          if (DirtyPage != NULL) {
            CleanPage (State, DirtyPage);
          }
          DirtyPage = L2;
        }
        uint64_t Skip = (1ULL << 21) - (Vaddr & ((1ULL << 21) - 1ULL));
        uint64_t Step = (Rem < Skip) ? Rem : Skip;
        Vaddr += Step;
        Rem   -= Step;
        continue;
      }
      if ((L2[L2Idx] & 0x3ULL) != 0x3ULL) {
        uint64_t Skip = (1ULL << 21) - (Vaddr & ((1ULL << 21) - 1ULL));
        uint64_t Step = (Rem < Skip) ? Rem : Skip;
        Vaddr += Step;
        Rem   -= Step;
        continue;
      }
      L3 = (uint64_t *)State->Ops.PhysToVirt (State->Ops.Ctx, L2[L2Idx] & 0x0000FFFFFFFFF000ULL);
      if (L3[L3Idx] != 0ULL) {
        L3[L3Idx] = 0ULL;
        if (DirtyPage != L3) {
          if (DirtyPage != NULL) {
            CleanPage (State, DirtyPage);
          }
          DirtyPage = L3;
        }
      }
      Vaddr += 4096ULL;
      Rem   -= 4096ULL;
    }

    if (DirtyPage != NULL) {
      CleanPage (State, DirtyPage);
    }
  }

  DsbSy (State);
  return NP05J_IOMMU_ERR_OK;
}

uint32_t
Np05jIommuDomainUpdateAspace (
  NP05J_HAL_IOMMU_STATE         *State,
  NP05J_HAL_IOMMU_DOMAIN_CONFIG *Cfg,
  void                          *Aspace
  )
{
  NP05J_ARCH_ASPACE *Asp = (NP05J_ARCH_ASPACE *)Aspace;

  (void)State;
  if (Cfg == NULL || Asp == NULL) {
    return NP05J_IOMMU_ERR_NULL_POINTER;
  }

  Cfg->vmsa                        = NP05J_IOMMU_ARM_ARCH_AARCH64;
  Cfg->config.domain_cfg64.TTBR0   = Asp->TtPhys;
  Cfg->config.domain_cfg64.TTBR1   = 0ULL;
  Cfg->config.domain_cfg64.MAIR0   = NP05J_IOMMU_S1_MAIR0;
  Cfg->config.domain_cfg64.MAIR1   = NP05J_IOMMU_S1_MAIR1;
  Cfg->config.domain_cfg64.SCTLR   = NP05J_IOMMU_S1_CCA_SCTLR;
  Cfg->config.domain_cfg64.TCR     = NP05J_IOMMU_S1_CCA_TCR;
  Cfg->config.domain_cfg64.TCR2    = NP05J_IOMMU_S1_TCR2;
  return NP05J_IOMMU_ERR_OK;
}

uint32_t
Np05jIommuReadDomainCbFault (
  NP05J_HAL_IOMMU_STATE *State,
  void                  *Domain,
  uint32_t               BindingIdx,
  uint32_t              *OutCbIdx,
  uint32_t              *OutFsr,
  uint64_t              *OutFar,
  uint32_t              *OutFsynr0
  )
{
  NP05J_HAL_IOMMU_DOMAIN    *Dom = (NP05J_HAL_IOMMU_DOMAIN *)Domain;
  const NP05J_SMMU_INSTANCE *Inst;
  uint32_t                   CbIdx;
  uint32_t                   FarLo;
  uint32_t                   FarHi;

  if (State == NULL || Dom == NULL || !Dom->Used || BindingIdx >= NP05J_IOMMU_MAX_INSTANCES) {
    return NP05J_IOMMU_ERR_INVALID_PARAM;
  }
  if (!Dom->Inst[BindingIdx].Used || Dom->Inst[BindingIdx].CbIdx == NP05J_IOMMU_INVALID_CB) {
    return NP05J_IOMMU_ERR_SID_NOT_FOUND;
  }

  Inst  = &State->Instances[Dom->Inst[BindingIdx].InstIdx];
  CbIdx = Dom->Inst[BindingIdx].CbIdx;
  if (OutCbIdx != NULL) {
    *OutCbIdx = CbIdx;
  }
  if (OutFsr != NULL) {
    *OutFsr = MmioR32 (State, Inst->base_addr, CbOffset (Inst, CbIdx, SMMU_CB_FSR));
  }
  if (OutFar != NULL) {
    FarLo   = MmioR32 (State, Inst->base_addr, CbOffset (Inst, CbIdx, SMMU_CB_FAR0));
    FarHi   = MmioR32 (State, Inst->base_addr, CbOffset (Inst, CbIdx, SMMU_CB_FAR1));
    *OutFar = ((uint64_t)FarHi << 32) | (uint64_t)FarLo;
  }
  if (OutFsynr0 != NULL) {
    *OutFsynr0 = MmioR32 (State, Inst->base_addr, CbOffset (Inst, CbIdx, SMMU_CB_FSYNR0));
  }
  return NP05J_IOMMU_ERR_OK;
}

uint32_t
Np05jIommuQuiesceDomainCbForEbs (
  NP05J_HAL_IOMMU_STATE *State,
  void                  *Domain,
  uint32_t               BindingIdx
  )
{
  NP05J_HAL_IOMMU_DOMAIN    *Dom = (NP05J_HAL_IOMMU_DOMAIN *)Domain;
  const NP05J_SMMU_INSTANCE *Inst;
  uint32_t                   CbIdx;
  uint32_t                   Sctlr;
  uint32_t                   Fsr;

  if (State == NULL || Dom == NULL || !Dom->Used || BindingIdx >= NP05J_IOMMU_MAX_INSTANCES) {
    return NP05J_IOMMU_ERR_INVALID_PARAM;
  }
  if (!Dom->Inst[BindingIdx].Used || Dom->Inst[BindingIdx].CbIdx == NP05J_IOMMU_INVALID_CB) {
    return NP05J_IOMMU_ERR_SID_NOT_FOUND;
  }

  Inst  = &State->Instances[Dom->Inst[BindingIdx].InstIdx];
  CbIdx = Dom->Inst[BindingIdx].CbIdx;
  if (CbIdx >= Inst->num_cb || IsProtectedAppsCb (Inst, CbIdx)) {
    return NP05J_IOMMU_ERR_OUT_OF_RANGE;
  }

  /* Mask CFIE (BIT5) so no level-triggered CB fault IRQ storm survives ExitBootServices */
  Sctlr = MmioR32 (State, Inst->base_addr, CbOffset (Inst, CbIdx, SMMU_CB_SCTLR));
  if ((Sctlr & NP05J_IOMMU_CB_SCTLR_CFIE) != 0U) {
    MmioW32 (State, Inst->base_addr, CbOffset (Inst, CbIdx, SMMU_CB_SCTLR), Sctlr & ~NP05J_IOMMU_CB_SCTLR_CFIE);
  }

  /* W1C-clear any latched fault bits in CBn_FSR before OS SMMU handoff */
  Fsr = MmioR32 (State, Inst->base_addr, CbOffset (Inst, CbIdx, SMMU_CB_FSR));
  if ((Fsr & NP05J_IOMMU_CB_FSR_FAULT_MASK) != 0U) {
    MmioW32 (State, Inst->base_addr, CbOffset (Inst, CbIdx, SMMU_CB_FSR), Fsr);
  }
  DsbSy (State);
  return NP05J_IOMMU_ERR_OK;
}

uint32_t
Np05jIommuGetDomainSummary (
  const NP05J_HAL_IOMMU_STATE *State,
  const void                  *Domain,
  uint32_t                    *OutCbIdx,
  uint64_t                    *OutTtbr0,
  uint32_t                    *OutSctlr,
  uint32_t                    *OutTcr,
  uint32_t                    *OutTcr2
  )
{
  const NP05J_HAL_IOMMU_DOMAIN *Dom   = (const NP05J_HAL_IOMMU_DOMAIN *)Domain;
  uint32_t                      CbIdx = NP05J_IOMMU_INVALID_CB;
  uint32_t                      i;

  (void)State;
  if (State == NULL || Dom == NULL || !Dom->Used) {
    return NP05J_IOMMU_ERR_NULL_POINTER;
  }

  for (i = 0; i < NP05J_IOMMU_MAX_INSTANCES; i++) {
    if (Dom->Inst[i].Used && Dom->Inst[i].CbIdx != NP05J_IOMMU_INVALID_CB) {
      CbIdx = Dom->Inst[i].CbIdx;
      break;
    }
  }

  if (OutCbIdx != NULL) {
    *OutCbIdx = CbIdx;
  }
  if (OutTtbr0 != NULL) {
    *OutTtbr0 = Dom->Config.config.domain_cfg64.TTBR0;
  }
  if (OutSctlr != NULL) {
    *OutSctlr = Dom->Config.config.domain_cfg64.SCTLR;
  }
  if (OutTcr != NULL) {
    *OutTcr = Dom->Config.config.domain_cfg64.TCR;
  }
  if (OutTcr2 != NULL) {
    *OutTcr2 = Dom->Config.config.domain_cfg64.TCR2;
  }

  return NP05J_IOMMU_ERR_OK;
}
