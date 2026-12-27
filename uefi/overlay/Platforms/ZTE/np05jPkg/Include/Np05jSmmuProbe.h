/** @file
  Np05jSmmuProbe.h — Shared Stage A UEFI <-> Windows Np05jSmmuv2 v5 report
  layout for non-destructive EL1 probing of apps_smmu @ 0x15000000 on
  Qualcomm SM8750P (NP05J / REDMAGIC Astra).

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#ifndef NP05J_SMMU_PROBE_H_
#define NP05J_SMMU_PROBE_H_

#define NP05J_SMMU_PROBE_MAGIC        0x534D5550U /* "SMUP" */
#define NP05J_SMMU_PROBE_VERSION      1U
#define NP05J_SMMU_PROBE_FAULT_VAL    0xDEADFA07U
#define NP05J_SMMU_PROBE_SKIP_VAL     0xFFFFFFFFU

#define NP05J_APPS_SMMU_BASE          0x15000000ULL
#define NP05J_APPS_SMMU_MAX_SMR       128U
#define NP05J_APPS_SMMU_MAX_CB        112U

#define NP05J_SMMU_FLAG_GR0_READ_OK       (1U << 0)
#define NP05J_SMMU_FLAG_GR1_READ_OK       (1U << 1)
#define NP05J_SMMU_FLAG_CB_READ_OK        (1U << 2)
#define NP05J_SMMU_FLAG_CB_WRITE_OK       (1U << 3)
#define NP05J_SMMU_FLAG_SMR_WRITE_OK      (1U << 4)
#define NP05J_SMMU_FLAG_ANY_SYNC_FAULT    (1U << 5)
#define NP05J_SMMU_FLAG_ANY_SERROR        (1U << 6)
#define NP05J_SMMU_FLAG_DISPLAY_HANDOFF   (1U << 7)

/* Vendor GUID for UEFI Runtime Variable L"Np05jSmmuProbeV1" */
#define NP05J_SMMU_PROBE_VAR_GUID_INIT \
  { 0x4E503035U, 0x4A53U, 0x4D4DU, { 0x55, 0x50, 0x52, 0x4F, 0x42, 0x45, 0x87, 0x50 } }

#pragma pack(1)
typedef struct {
  UINT32 Magic;
  UINT32 Version;
  UINT64 BaseAddr;
  UINT32 Idr0;
  UINT32 Idr1;
  UINT32 Idr2;
  UINT32 Scr0;
  UINT32 NumCb;
  UINT32 NumSmg;
  UINT32 PageSize;
  UINT32 NumPages;
  UINT32 Flags;
  UINT32 SyncFaultCount;
  UINT32 SerrorCount;
  UINT32 LastFaultEsr;
  UINT64 LastFaultAddr;
  UINT64 CbFreeCbarMask[2]; /* Bits 0..111: HALIOMMUDxe free CB rule */
  UINT64 CbReadOkMask[2];   /* Bits 0..111: CBn_SCTLR read without fault */
  UINT64 CbWriteOkMask[2];  /* Bits 0..111: Safe HLOS writable CB candidates */
  UINT32 TestWriteCbIdx;    /* Disabled free CB tested for TTBR0 R/W/restore */
  UINT32 TestWriteSmrIdx;   /* Unused SMR tested for non-valid R/W/restore */
  UINT32 DisplaySmrIdx;     /* Active Display handoff SMR (SID 0x800/0x02) */
  UINT32 DisplayCbIdx;      /* CB bound to Display handoff SMR */
  UINT32 DisplaySmrVal;
  UINT32 DisplayS2crVal;
  UINT32 ActiveSmrCount;
  UINT32 FreeSmrCount;
  UINT32 SmrSnapshot[NP05J_APPS_SMMU_MAX_SMR];
  UINT32 S2crSnapshot[NP05J_APPS_SMMU_MAX_SMR];
  UINT32 CbarSnapshot[NP05J_APPS_SMMU_MAX_CB];
  UINT32 Cba2rSnapshot[NP05J_APPS_SMMU_MAX_CB];
  UINT32 CbSctlrSnapshot[NP05J_APPS_SMMU_MAX_CB];
} NP05J_SMMU_PROBE_REPORT;
#pragma pack()

#endif /* NP05J_SMMU_PROBE_H_ */
