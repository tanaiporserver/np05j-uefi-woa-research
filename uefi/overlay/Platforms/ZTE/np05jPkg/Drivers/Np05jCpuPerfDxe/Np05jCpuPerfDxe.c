/** @file
  Np05jCpuPerfDxe — Production Snapdragon 8 Elite (SM8750) CPU DVFS, 2x DDR/LLCC
  Bandwidth Unlock, Oryon AMU Safe EL1 Probe, and Dynamic ACPI _CPC v3 / _PSD
  SSDT Installer (Phase 2 + Phase 7C).

  Binary-verified from NP05J stock firmware:
    - ClockDxe.efi (0x47d4..0x4e20):
        * Domain 0 (NCC0): 6x Oryon Performance cores (up to 3.53 GHz), GetPA=0x17842068
        * Domain 1 (NCC1): 2x Oryon Prime cores (up to 4.32 GHz), GetPA=0x17842168
        * QcomScmiDxe PerformanceProtocol GUID {09B8BA84-3DD3-49A6-A05A-3134A5F07BAD},
          slot[10] (+0x50) DescribeFastChannel(This, Channel=2, DomainId, MsgId=7, &Desc)
    - DDRInfoDxe.efi (EFI_DDRGETINFO_PROTOCOL Revision >= 0x60000):
        * Unlocks DDR from boot 2092 MHz -> 4224 MHz & SHUB/LLCC -> 1066/1211 MHz (~2x BW)
        * NEVER invokes slot[13] GetDDRSCTConfig (NULL in NP05J DDRInfoDxe)
        * Logs MCCC frequency counter @ 0x240BA050 before/after
    - Oryon AMU Safe EL1 Probe (via CpuArchProtocol sync handler):
        * Probes ID_AA64PFR0_EL1[47:44] + AMCFGR/AMCR/AMCNTENSET0/AMEVCNTR00/01
        * Installs dynamic ACPI _CPC v3 + _PSD Rev 0 SSDT ("NP05JCPC") ONLY when
          AMU is untrapped and actively ticking in EL1!

  Completely non-fatal on every step so boot can never stall or fault.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>
#include <Guid/GlobalVariable.h>
#include <IndustryStandard/Acpi.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/DxeServicesTableLib.h>
#include <Library/IoLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include <Protocol/DevicePath.h>
#ifdef NP05J_ENABLE_EL2_AMU_CPC
#include <Protocol/AcpiTable.h>
#include <Protocol/Cpu.h>
#endif
#include <Protocol/EFIClock.h>
#include <Protocol/EFIDDRGetConfig.h>

/* Binary-verified QcomScmiDxe PerformanceProtocol GUID (ClockDxe @ 0x24138) */
STATIC EFI_GUID mQcomScmiPerfProtocolGuid = {
  0x09B8BA84, 0x3DD3, 0x49A6, { 0xA0, 0x5A, 0x31, 0x34, 0xA5, 0xF0, 0x7B, 0xAD }
};

/* Custom UEFI Runtime Variable GUID shared with Np05jStubPep.sys & Np05jThermalPerf.sys */
STATIC EFI_GUID mNp05jCpuPerfVarGuid = {
  0x4E503035, 0x4A87, 0x5043, { 0x50, 0x55, 0x50, 0x45, 0x52, 0x46, 0x01, 0x00 }
};

#define NP05J_CPU_PERF_MAGIC       0x354A504EU /* "NPJ5" */
#define NP05J_CPU_PERF_VERSION     3U
#define NP05J_CPU_DOMAIN_COUNT     2U
#define NP05J_MAX_OPP_LEVELS       48U
#define SCMI_CPUCP_CHANNEL_ID      2U
#define SCMI_PERF_MSG_LEVEL_SET    7U
#define SM8750_MCCC_FREQ_REG       0x240BA050ULL
#define NP05J_DDR_TARGET_MAX_KHZ   3187200U /* Efficient LPDDR5X-6400 boot/desktop bandwidth (less static thermal draw) */
#define NP05J_SHUB_TARGET_MAX_KHZ  810000U  /* Selects real SM8750 DT bin 806000 kHz (+34% LLCC bandwidth over 600 MHz) */

/* Cluster-aware two-phase OPP policy:
 *   Phase A (DXE entry -> BDS/PIL): Dom0 (BSP 6x Perf) @ 75% brisk boot; Dom1 (offline 2x Prime) @ MinLvl (cool UEFI)
 *   Phase B (ReadyToBoot -> OS):    Dom0 @ 60% & Dom1 @ 50% cool nominal handoff before qcpep8750 takes over */
#define NP05J_DOM0_BOOT_PCT        75U
#define NP05J_DOM0_HANDOFF_PCT     60U
#define NP05J_DOM1_HANDOFF_PCT     50U

extern UINT64 EFIAPI AmuReadIdAa64Pfr0Asm (VOID);
#ifdef NP05J_ENABLE_EL2_AMU_CPC
extern UINT32 EFIAPI AmuReadCurrentElAsm (VOID);
extern UINT64 EFIAPI AmuSafeReadSysRegAsm (IN UINT32 RegIdx);
extern UINT8         AmuProbeFaultStart;
extern UINT8         AmuProbeFaultEnd;
#endif

/* Binary-verified QcomScmiDxe PerformanceProtocol vtable layout (QcomArmScmiPerformanceProtocol.h:60-82, 404-417) */
typedef struct _QCOM_SCMI_PERF_PROTOCOL QCOM_SCMI_PERF_PROTOCOL;

#pragma pack(1)
/* SCMI PERF_DOMAIN_ATTRIBUTES response payload */
typedef struct {
  UINT32 Attributes;              /* +0x00 */
  UINT32 RateLimit;               /* +0x04 */
  UINT32 SustainedFreq;           /* +0x08 (kHz) */
  UINT32 SustainedPerfLevel;      /* +0x0C */
  UINT8  Name[16];                /* +0x10 */
} QCOM_SCMI_DOMAIN_ATTR;

/* Full 44-byte SCMI v3.2 PERF_DESCRIBE_FASTCHANNEL response payload */
typedef struct {
  UINT32 Attributes;              /* +0x00 */
  UINT32 RateLimit;               /* +0x04 */
  UINT32 AddrLow;                 /* +0x08 */
  UINT32 AddrHigh;                /* +0x0C */
  UINT32 Size;                    /* +0x10 */
  UINT32 DoorbellAddrLow;         /* +0x14 */
  UINT32 DoorbellAddrHigh;        /* +0x18 */
  UINT32 DoorbellSetMaskLow;      /* +0x1C */
  UINT32 DoorbellSetMaskHigh;     /* +0x20 */
  UINT32 DoorbellPreserveMaskLow; /* +0x24 */
  UINT32 DoorbellPreserveMaskHigh;/* +0x28 */
  UINT32 ReservedPad[5];          /* +0x2C..+0x3F (64B safe buffer) */
} QCOM_SCMI_FC_DESC;
#pragma pack()

typedef EFI_STATUS (EFIAPI *SCMI_PERF_GET_DOMAIN_ATTRIBUTES) (
  IN  QCOM_SCMI_PERF_PROTOCOL *This,
  IN  UINT32                   DestPlatform,
  IN  UINT32                   DomainId,
  OUT QCOM_SCMI_DOMAIN_ATTR   *DomainAttributes
  );

typedef EFI_STATUS (EFIAPI *SCMI_PERF_DESCRIBE_FASTCHANNEL) (
  IN  QCOM_SCMI_PERF_PROTOCOL *This,
  IN  UINT32                   ChannelId,
  IN  UINT32                   DomainId,
  IN  UINT32                   MessageId,
  OUT QCOM_SCMI_FC_DESC       *FastChannelDesc
  );

struct _QCOM_SCMI_PERF_PROTOCOL {
  VOID                            *Slot0_1[2];           /* +0x00..+0x08 (GetVersion, GetProtocolAttributes) */
  SCMI_PERF_GET_DOMAIN_ATTRIBUTES  GetDomainAttributes;  /* +0x10 slot[2] */
  VOID                            *Slot3_9[7];           /* +0x18..+0x48 */
  SCMI_PERF_DESCRIBE_FASTCHANNEL   DescribeFastChannel;  /* +0x50 slot[10] */
};

typedef EFI_STATUS (EFIAPI *NP05J_CLOCK_GET_CPU_PERF_LVL_FREQ64) (
  IN  EFI_CLOCK_PROTOCOL *This,
  IN  UINT32              nCPU,
  IN  UINT32              nPerfLevel,
  OUT UINT64             *pnFrequencyHz,
  OUT UINT64             *pnRequiredVoltage
  );

#define NP05J_CLOCK_PROTO_REV_1000B  0x1000BULL
#define NP05J_CLOCK_SLOT_FREQ64      34U

#pragma pack(1)
typedef struct {
  /* V1 prefix (backwards-compatible with V1/V2 readers) */
  UINT32 Magic;
  UINT32 Version;
  UINT32 DomainCount;
  UINT32 Reserved;
  UINT32 MinLevel[NP05J_CPU_DOMAIN_COUNT];
  UINT32 MaxLevel[NP05J_CPU_DOMAIN_COUNT];
  UINT32 AppliedLevel[NP05J_CPU_DOMAIN_COUNT];
  UINT32 FcSetPa[NP05J_CPU_DOMAIN_COUNT];
  UINT32 FcGetPa[NP05J_CPU_DOMAIN_COUNT];
  UINT64 MaxFreqHz[NP05J_CPU_DOMAIN_COUNT];
  /* V2 appended fields */
  UINT32 LevelCount[NP05J_CPU_DOMAIN_COUNT];
  UINT32 FreqMhz[NP05J_CPU_DOMAIN_COUNT][NP05J_MAX_OPP_LEVELS];
  /* V3 appended fields (Phase 2 DDR/LLCC + Phase 7C AMU/_CPC telemetry) */
  UINT32 GetRegObserved[NP05J_CPU_DOMAIN_COUNT];
  UINT32 GetRegVerified[NP05J_CPU_DOMAIN_COUNT];
  UINT32 DdrInitKhz;
  UINT32 DdrTargetKhz;
  UINT32 DdrFinalKhz;
  UINT32 ShubInitKhz;
  UINT32 ShubFinalKhz;
  UINT32 McccBefore;
  UINT32 McccAfter;
  UINT32 AmuAvailable;
  UINT32 AmuTrapped;
  UINT32 CpcSsdtInstalled;
  UINT64 AmuPfr0;
  UINT64 AmuCfgr;
  UINT64 AmuCr;
  UINT64 AmuCntEnSet0;
  UINT64 AmuEvCntr00Delta;
  UINT64 AmuEvCntr01Delta;
} NP05J_CPU_PERF_HANDOFF;
#pragma pack()

STATIC NP05J_CPU_PERF_HANDOFF mHandoff;
STATIC NP05J_CPU_PERF_HANDOFF mLastPublishedHandoff;
STATIC BOOLEAN                mHasPublishedHandoff = FALSE;
#ifdef NP05J_ENABLE_EL2_AMU_CPC
STATIC UINT32                 mSustainedPerfLevel[NP05J_CPU_DOMAIN_COUNT] = { 0U, 0U };
STATIC volatile BOOLEAN       mAmuProbeActive = FALSE;
STATIC volatile BOOLEAN       mAmuTrappedFlag = FALSE;
STATIC EFI_CPU_ARCH_PROTOCOL *mAmuCpuArch     = NULL;
#endif
STATIC VOID                  *mScmiNotifyReg = NULL;
STATIC EFI_EVENT              mScmiNotifyEvent = NULL;
STATIC EFI_EVENT              mReadyToBootEvent = NULL;
STATIC BOOLEAN                mDdrAndAmuDone = FALSE;
STATIC BOOLEAN                mOsHandoffDone = FALSE;

STATIC CONST EFI_GUID mUefiToolBootGuids[] = {
  /* MassStorage.efi */
  { 0xFB14ECD8, 0x9432, 0x48B8, { 0xA6, 0x92, 0xAE, 0x4B, 0xC1, 0x9D, 0x56, 0x8B } },
  /* Np05jFastbootApp.efi */
  { 0x4E503035, 0x4A46, 0x4241, { 0x50, 0x50, 0x46, 0x41, 0x53, 0x54, 0x42, 0x54 } },
  /* UFPLoader.efi */
  { 0xCC680C97, 0x94CE, 0x4C09, { 0xA3, 0x77, 0x4B, 0xED, 0x5E, 0x6E, 0x9C, 0xB9 } },
  /* EDK2 Shell.efi */
  { 0x7C04A583, 0x9E3E, 0x4F1C, { 0xAD, 0x65, 0xE0, 0x52, 0x68, 0xD0, 0xB4, 0xD1 } },
  /* PcBdsPkg Shell */
  { 0xC57AD6B7, 0x0515, 0x40A8, { 0x9D, 0x21, 0x55, 0x16, 0x52, 0x85, 0x4E, 0x37 } },
};

STATIC
BOOLEAN
IsCurrentBootOptionUefiTool (
  VOID
  )
{
  STATIC CONST CHAR16  HexDigits[] = L"0123456789ABCDEF";
  EFI_STATUS           Status;
  UINT16               BootCurrent = 0;
  UINTN                Size;
  CHAR16               VarName[9];
  UINT8                Buf[512];
  UINT16               FpLen;
  UINTN                Off;
  UINTN                End;
  UINTN                Idx;

  if (gRT == NULL || gRT->GetVariable == NULL) {
    return FALSE;
  }

  Size   = sizeof (BootCurrent);
  Status = gRT->GetVariable (L"BootCurrent", &gEfiGlobalVariableGuid, NULL, &Size, &BootCurrent);
  if (EFI_ERROR (Status) || Size != sizeof (BootCurrent)) {
    return FALSE;
  }

  VarName[0] = L'B';
  VarName[1] = L'o';
  VarName[2] = L'o';
  VarName[3] = L't';
  VarName[4] = HexDigits[(BootCurrent >> 12) & 0xFU];
  VarName[5] = HexDigits[(BootCurrent >> 8) & 0xFU];
  VarName[6] = HexDigits[(BootCurrent >> 4) & 0xFU];
  VarName[7] = HexDigits[BootCurrent & 0xFU];
  VarName[8] = L'\0';

  Size   = sizeof (Buf);
  Status = gRT->GetVariable (VarName, &gEfiGlobalVariableGuid, NULL, &Size, Buf);
  if (EFI_ERROR (Status) || Size < 10U) {
    return FALSE;
  }

  FpLen = (UINT16)Buf[4] | ((UINT16)Buf[5] << 8);
  Off   = 6U;
  while ((Off + 1U) < Size) {
    UINT16 Ch = (UINT16)Buf[Off] | ((UINT16)Buf[Off + 1U] << 8);
    Off += 2U;
    if (Ch == 0U) {
      break;
    }
  }

  End = Off + (UINTN)FpLen;
  if (End > Size) {
    End = Size;
  }

  while ((Off + 4U) <= End) {
    UINT8  DpType  = Buf[Off];
    UINT8  DpSub   = Buf[Off + 1U];
    UINT16 NodeLen = (UINT16)Buf[Off + 2U] | ((UINT16)Buf[Off + 3U] << 8);
    if (NodeLen < 4U || (Off + (UINTN)NodeLen) > End) {
      break;
    }
    if (DpType == END_DEVICE_PATH_TYPE && DpSub == END_ENTIRE_DEVICE_PATH_SUBTYPE) {
      break;
    }
    if (DpType == MEDIA_DEVICE_PATH && DpSub == MEDIA_PIWG_FW_FILE_DP && NodeLen >= 20U) {
      for (Idx = 0U; Idx < ARRAY_SIZE (mUefiToolBootGuids); Idx++) {
        if (CompareMem (&Buf[Off + 4U], &mUefiToolBootGuids[Idx], sizeof (EFI_GUID)) == 0) {
          return TRUE;
        }
      }
    }
    Off += (UINTN)NodeLen;
  }

  return FALSE;
}

STATIC
VOID
CloseScmiNotifyEvent (
  VOID
  )
{
  if (mScmiNotifyEvent != NULL) {
    (VOID)gBS->CloseEvent (mScmiNotifyEvent);
    mScmiNotifyEvent = NULL;
  }
}

/* ============================================================================
 * Helpers: Publish UEFI Variable + Fixed Monotonic 64-bit Frequency Unwrap
 * ============================================================================ */
STATIC
UINT32
SafeReadMcccFreq (
  VOID
  )
{
  EFI_GCD_MEMORY_SPACE_DESCRIPTOR Desc;

  if (gDS == NULL ||
      EFI_ERROR (gDS->GetMemorySpaceDescriptor (SM8750_MCCC_FREQ_REG & ~0xFFFULL, &Desc)) ||
      Desc.GcdMemoryType != EfiGcdMemoryTypeMemoryMappedIo)
  {
    return 0U;
  }

  return MmioRead32 (SM8750_MCCC_FREQ_REG);
}

STATIC
VOID
PublishCpuPerfVariable (
  VOID
  )
{
  EFI_STATUS Status;

  if (gRT == NULL || gRT->SetVariable == NULL) {
    return;
  }
  if (mHasPublishedHandoff &&
      CompareMem (&mLastPublishedHandoff, &mHandoff, sizeof (mHandoff)) == 0)
  {
    return;
  }
  Status = gRT->SetVariable (
                  L"Np05jCpuPerfInfo",
                  &mNp05jCpuPerfVarGuid,
                  EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS,
                  sizeof (mHandoff),
                  &mHandoff
                  );
  if (!EFI_ERROR (Status)) {
    CopyMem (&mLastPublishedHandoff, &mHandoff, sizeof (mHandoff));
    mHasPublishedHandoff = TRUE;
  }
  DEBUG ((DEBUG_INFO, "[Np05jCpuPerfDxe] Published Np05jCpuPerfInfo v%u (%u B): %r\n",
    mHandoff.Version, (UINT32)sizeof (mHandoff), Status));
}

STATIC
UINT64
UnwrapFreqHz64 (
  IN UINT32  RawFreqHz,
  IN UINT64  PrevHz,
  IN UINT32  PerfLevel
  )
{
  UINT64 Hz = (UINT64)RawFreqHz;

  /* ClockDxe truncates 64-bit Hz to UINT32; frequencies >= 4.294967 GHz wrap past 2^32.
   * Use strict monotonicity against PrevHz when scanning upward, plus fallback threshold
   * for initial top-down MaxLvl probe where PrevHz == 0. */
  if (RawFreqHz != 0U) {
    if (PrevHz != 0ULL && Hz < PrevHz) {
      Hz += 0x100000000ULL;
    } else if (PrevHz == 0ULL && PerfLevel >= 10U && RawFreqHz < 500000000U) {
      Hz += 0x100000000ULL;
    }
  }
  return Hz;
}

STATIC
UINT64
GetCpuPerfLevelFreqHzSafe (
  IN EFI_CLOCK_PROTOCOL  *ClockProto,
  IN UINT32               Cluster,
  IN UINT32               PerfLevel,
  IN UINT64               PrevHz
  )
{
  EFI_STATUS                           Status;
  UINT64                               FreqHz64 = 0ULL;
  UINT64                               VoltUv64 = 0ULL;
  UINT32                               FreqRaw  = 0U;
  UINT32                               VoltUv32 = 0U;
  NP05J_CLOCK_GET_CPU_PERF_LVL_FREQ64  GetFreq64;

  if (ClockProto == NULL) {
    return 0ULL;
  }

  if (ClockProto->Version >= NP05J_CLOCK_PROTO_REV_1000B) {
    GetFreq64 = (NP05J_CLOCK_GET_CPU_PERF_LVL_FREQ64)(((VOID **)ClockProto)[NP05J_CLOCK_SLOT_FREQ64]);
    if (GetFreq64 != NULL) {
      Status = GetFreq64 (ClockProto, Cluster, PerfLevel, &FreqHz64, &VoltUv64);
      if (!EFI_ERROR (Status) && FreqHz64 != 0ULL) {
        return FreqHz64;
      }
    }
  }

  if (ClockProto->GetCpuPerfLevelFrequency != NULL) {
    Status = ClockProto->GetCpuPerfLevelFrequency (ClockProto, Cluster, PerfLevel, &FreqRaw, &VoltUv32);
    if (!EFI_ERROR (Status) && FreqRaw != 0U) {
      return UnwrapFreqHz64 (FreqRaw, PrevHz, PerfLevel);
    }
  }

  return 0ULL;
}

STATIC
VOID
QueryScmiFastChannels (
  VOID
  )
{
  QCOM_SCMI_PERF_PROTOCOL *ScmiPerf = NULL;
  EFI_STATUS               Status;
  UINT32                   Cluster;

  Status = gBS->LocateProtocol (&mQcomScmiPerfProtocolGuid, NULL, (VOID **)&ScmiPerf);
  if (EFI_ERROR (Status) || ScmiPerf == NULL) {
    return;
  }

  for (Cluster = 0U; Cluster < NP05J_CPU_DOMAIN_COUNT; Cluster++) {
#ifdef NP05J_ENABLE_EL2_AMU_CPC
    if (mSustainedPerfLevel[Cluster] == 0U && ScmiPerf->GetDomainAttributes != NULL) {
      QCOM_SCMI_DOMAIN_ATTR DomAttr;
      ZeroMem (&DomAttr, sizeof (DomAttr));
      Status = ScmiPerf->GetDomainAttributes (ScmiPerf, SCMI_CPUCP_CHANNEL_ID, Cluster, &DomAttr);
      if (!EFI_ERROR (Status) && DomAttr.SustainedPerfLevel != 0U) {
        mSustainedPerfLevel[Cluster] = DomAttr.SustainedPerfLevel;
        DEBUG ((DEBUG_INFO,
          "[Np05jCpuPerfDxe] Cluster %u SCMI DomainAttr: SustainedLvl=%u SustainedFreq=%ukHz Attr=0x%x\n",
          Cluster, DomAttr.SustainedPerfLevel, DomAttr.SustainedFreq, DomAttr.Attributes));
      }
    }
#endif

    if (mHandoff.FcSetPa[Cluster] == 0U && ScmiPerf->DescribeFastChannel != NULL) {
      QCOM_SCMI_FC_DESC FcDesc;
      ZeroMem (&FcDesc, sizeof (FcDesc));
      Status = ScmiPerf->DescribeFastChannel (
                           ScmiPerf,
                           SCMI_CPUCP_CHANNEL_ID,
                           Cluster,
                           SCMI_PERF_MSG_LEVEL_SET,
                           &FcDesc
                           );
      if (!EFI_ERROR (Status) &&
          (FcDesc.Attributes & 1U) == 0U &&
          FcDesc.AddrHigh == 0U &&
          FcDesc.AddrLow >= 0x17800000U && FcDesc.AddrLow <= 0x178FFFFCU &&
          (FcDesc.AddrLow & 0x3U) == 0U)
      {
        mHandoff.FcSetPa[Cluster] = FcDesc.AddrLow;
        DEBUG ((DEBUG_INFO,
          "[Np05jCpuPerfDxe] Cluster %u SCMI FC SetPA=0x%08x Size=%u RateLimit=%u Attr=0x%x\n",
          Cluster, FcDesc.AddrLow, FcDesc.Size, FcDesc.RateLimit, FcDesc.Attributes));
      }
    }
  }

  if (mHandoff.FcSetPa[0] != 0U && mHandoff.FcSetPa[1] != 0U) {
    CloseScmiNotifyEvent ();
  }
}

STATIC
VOID
EFIAPI
OnScmiPerfProtocolAvailable (
  IN EFI_EVENT  Event,
  IN VOID      *Context
  )
{
  (VOID)Event;
  (VOID)Context;
  QueryScmiFastChannels ();
  PublishCpuPerfVariable ();
}

/* ============================================================================
 * Phase 2: 2x DDR (4224 MHz) & SHUB/LLCC (1066/1211 MHz) Bandwidth Unlock
 * Executed at ReadyToBoot (after DDRInfoDxe + ICBDxe + EnvDxeEnhanced).
 * NEVER calls NULL slot[13] GetDDRSCTConfig!
 * ============================================================================ */
STATIC
VOID
UnlockDdrAndShubBandwidth (
  VOID
  )
{
  EFI_STATUS               Status;
  EFI_DDRGETINFO_PROTOCOL *DdrInfo = NULL;
  UINT32                   CurDdr = 0;
  UINT32                   MaxDdr = 0;
  UINT32                   TargetDdr = 0;
  UINT32                   FinalDdr = 0;
  UINT32                   CurShub = 0;
  UINT32                   MaxShub = 0;
  UINT32                   FinalShub = 0;

  Status = gBS->LocateProtocol (&gEfiDDRGetInfoProtocolGuid, NULL, (VOID **)&DdrInfo);
  if (EFI_ERROR (Status) || DdrInfo == NULL || DdrInfo->Revision < 0x60000ULL) {
    DEBUG ((DEBUG_WARN, "[Np05jCpuPerfDxe] DDRGetInfo protocol unavailable (%r rev=0x%llx)\n",
      Status, (DdrInfo != NULL) ? (unsigned long long)DdrInfo->Revision : 0ULL));
    return;
  }

  /* Read MCCC frequency register only if GCD confirms MMIO space is mapped */
  mHandoff.McccBefore = SafeReadMcccFreq ();

  if (DdrInfo->GetDDRFreq != NULL) {
    DdrInfo->GetDDRFreq (DdrInfo, &CurDdr);
  }
  mHandoff.DdrInitKhz = CurDdr;

  if (DdrInfo->GetDDRMaxEnabledFreq != NULL) {
    DdrInfo->GetDDRMaxEnabledFreq (DdrInfo, &MaxDdr);
  }

  /* Single GetDDRFreqTable scan: resolves MaxDdr fallback and thermal-safe LPDDR5X-6400 cap */
  if (DdrInfo->GetDDRFreqTable != NULL) {
    ddr_freq_plan_entry DdrTbl;
    ZeroMem (&DdrTbl, sizeof (DdrTbl));
    if (!EFI_ERROR (DdrInfo->GetDDRFreqTable (DdrInfo, &DdrTbl))) {
      UINT32 i;
      UINT32 bestCapped = 0;
      UINT32 n = (DdrTbl.num_ddr_freqs <= 14U) ? DdrTbl.num_ddr_freqs : 14U;
      for (i = 0; i < n; i++) {
        UINT32 fk = DdrTbl.ddr_freq[i].freq_khz;
        if (DdrTbl.ddr_freq[i].enable == 0U) {
          continue;
        }
        if (fk > MaxDdr) {
          MaxDdr = fk;
        }
        if (fk <= NP05J_DDR_TARGET_MAX_KHZ && fk > bestCapped) {
          bestCapped = fk;
        }
      }
      if (bestCapped > 0U) {
        TargetDdr = bestCapped;
      }
    }
  }
  if (TargetDdr == 0U) {
    TargetDdr = (MaxDdr > NP05J_DDR_TARGET_MAX_KHZ) ? NP05J_DDR_TARGET_MAX_KHZ : MaxDdr;
  }
  mHandoff.DdrTargetKhz = TargetDdr;

  if (TargetDdr > 0U && TargetDdr != CurDdr && DdrInfo->SetDDRFreq != NULL) {
    Status = DdrInfo->SetDDRFreq (DdrInfo, TargetDdr);
    DEBUG ((DEBUG_INFO, "[Np05jCpuPerfDxe] SetDDRFreq(%u kHz, cur=%u, max=%u kHz) -> %r\n",
      TargetDdr, CurDdr, MaxDdr, Status));
  }

  if (DdrInfo->GetDDRFreq != NULL) {
    DdrInfo->GetDDRFreq (DdrInfo, &FinalDdr);
  }
  mHandoff.DdrFinalKhz = FinalDdr;

  /* SHUB / LLCC Clock: cap at 800 MHz Nominal (avoid static 1211 MHz Turbo VDD2H heat when idle) */
  if (DdrInfo->GetSHUBFreq != NULL) {
    DdrInfo->GetSHUBFreq (DdrInfo, &CurShub);
  }
  mHandoff.ShubInitKhz = CurShub;

  if (DdrInfo->GetSHUBFreqTable != NULL && DdrInfo->SetSHUBFreq != NULL) {
    shub_freq_plan_entry ShubTbl;
    ZeroMem (&ShubTbl, sizeof (ShubTbl));
    if (!EFI_ERROR (DdrInfo->GetSHUBFreqTable (DdrInfo, &ShubTbl))) {
      UINT32 i;
      UINT32 minAbove = 0xFFFFFFFFU;
      UINT32 n = (ShubTbl.num_shub_freqs <= MAX_SHUB_ENTRIES) ? ShubTbl.num_shub_freqs : MAX_SHUB_ENTRIES;
      for (i = 0; i < n; i++) {
        UINT32 fk = ShubTbl.shub_freq[i].freq_khz;
        if (ShubTbl.shub_freq[i].enable == 0U) {
          continue;
        }
        if (fk <= NP05J_SHUB_TARGET_MAX_KHZ && fk > MaxShub) {
          MaxShub = fk;
        }
        if (fk > CurShub && fk < minAbove) {
          minAbove = fk;
        }
      }
      if (MaxShub == 0U && minAbove != 0xFFFFFFFFU) {
        MaxShub = minAbove;
      }
      if (MaxShub > 0U && MaxShub != CurShub) {
        Status = DdrInfo->SetSHUBFreq (DdrInfo, MaxShub);
        DEBUG ((DEBUG_INFO, "[Np05jCpuPerfDxe] SetSHUBFreq(%u kHz, cur=%u) -> %r\n", MaxShub, CurShub, Status));
      }
    }
  }

  if (DdrInfo->GetSHUBFreq != NULL) {
    DdrInfo->GetSHUBFreq (DdrInfo, &FinalShub);
  }
  mHandoff.ShubFinalKhz = FinalShub;
  mHandoff.McccAfter    = SafeReadMcccFreq ();

  DEBUG ((DEBUG_INFO,
    "[Np05jCpuPerfDxe] 2x Memory BW: DDR %u -> %u kHz | SHUB %u -> %u kHz | MCCC 0x%08x -> 0x%08x\n",
    mHandoff.DdrInitKhz, mHandoff.DdrFinalKhz,
    mHandoff.ShubInitKhz, mHandoff.ShubFinalKhz,
    mHandoff.McccBefore, mHandoff.McccAfter));
}

/* ============================================================================
 * Phase 7C: Safe EL1 Oryon AMU Probe & Optional EL2 Dynamic _CPC v3 SSDT
 * On NP05J NS-EL1 Gunyah, AMU sysregs trap to EL2 (ESR_EL2=0x623af405); keep
 * the EL2 probe & AML SSDT builder gated under NP05J_ENABLE_EL2_AMU_CPC while
 * preserving the exact V3 Np05jCpuPerfInfo ABI (AmuTrapped=1, AmuAvailable=0).
 * ============================================================================ */
#ifdef NP05J_ENABLE_EL2_AMU_CPC
STATIC
VOID
EFIAPI
AmuProbeSyncHandler (
  IN CONST EFI_EXCEPTION_TYPE  InterruptType,
  IN CONST EFI_SYSTEM_CONTEXT  SystemContext
  )
{
  EFI_SYSTEM_CONTEXT_AARCH64 *Ctx = SystemContext.SystemContextAArch64;
  UINT64 StartPc = (UINT64)(UINTN)&AmuProbeFaultStart;
  UINT64 EndPc   = (UINT64)(UINTN)&AmuProbeFaultEnd;

  (VOID)InterruptType;
  if (Ctx != NULL && mAmuProbeActive && Ctx->ELR >= StartPc && Ctx->ELR < EndPc) {
    mAmuTrappedFlag = TRUE;
    Ctx->X0 = 0ULL;
    Ctx->ELR += 4ULL;
    return;
  }

  DEBUG ((DEBUG_ERROR, "[Np05jCpuPerfDxe] Unexpected sync exception in AMU probe (active=%d ELR=0x%llx ESR=0x%llx)\n",
    mAmuProbeActive,
    (unsigned long long)((Ctx != NULL) ? Ctx->ELR : 0ULL),
    (unsigned long long)((Ctx != NULL) ? Ctx->ESR : 0ULL)));
  mAmuProbeActive = FALSE;
  if (mAmuCpuArch != NULL) {
    mAmuCpuArch->RegisterInterruptHandler (mAmuCpuArch, EXCEPT_AARCH64_SYNCHRONOUS_EXCEPTIONS, NULL);
    mAmuCpuArch = NULL;
  }
  CpuDeadLoop ();
}

STATIC
VOID
ProbeOryonAmuEl1 (
  VOID
  )
{
  EFI_STATUS             Status;
  EFI_CPU_ARCH_PROTOCOL *CpuArch = NULL;
  BOOLEAN                SyncInstalled = FALSE;
  UINT64                 Pfr0;
  UINT32                 AmuField;
  UINT64                 C0a, C0b, C1a, C1b;

  Pfr0 = AmuReadIdAa64Pfr0Asm ();
  mHandoff.AmuPfr0 = Pfr0;
  if (AmuReadCurrentElAsm () == 1U) {
    mHandoff.AmuTrapped   = 1U;
    mHandoff.AmuAvailable = 0U;
    DEBUG ((DEBUG_INFO, "[Np05jCpuPerfDxe] NS-EL1 Gunyah: skipping AMU probe (zero EL2 trap)\n"));
    return;
  }
  AmuField = (UINT32)((Pfr0 >> 44) & 0xFULL);
  if (AmuField == 0U) {
    DEBUG ((DEBUG_INFO, "[Np05jCpuPerfDxe] AMU not advertised in ID_AA64PFR0_EL1 (0x%llx)\n",
      (unsigned long long)Pfr0));
    return;
  }

  Status = gBS->LocateProtocol (&gEfiCpuArchProtocolGuid, NULL, (VOID **)&CpuArch);
  if (EFI_ERROR (Status) || CpuArch == NULL) {
    return;
  }

  mAmuTrappedFlag = FALSE;
  mAmuProbeActive = TRUE;
  mAmuCpuArch     = CpuArch;

  Status = CpuArch->RegisterInterruptHandler (CpuArch, EXCEPT_AARCH64_SYNCHRONOUS_EXCEPTIONS, AmuProbeSyncHandler);
  if (Status == EFI_ALREADY_STARTED) {
    CpuArch->RegisterInterruptHandler (CpuArch, EXCEPT_AARCH64_SYNCHRONOUS_EXCEPTIONS, NULL);
    Status = CpuArch->RegisterInterruptHandler (CpuArch, EXCEPT_AARCH64_SYNCHRONOUS_EXCEPTIONS, AmuProbeSyncHandler);
  }
  SyncInstalled = !EFI_ERROR (Status);

  if (SyncInstalled) {
    mHandoff.AmuCfgr      = AmuSafeReadSysRegAsm (0U);
    mHandoff.AmuCr        = AmuSafeReadSysRegAsm (1U);
    mHandoff.AmuCntEnSet0 = AmuSafeReadSysRegAsm (2U);
    C0a = AmuSafeReadSysRegAsm (3U);
    C1a = AmuSafeReadSysRegAsm (4U);
    gBS->Stall (20U);
    C0b = AmuSafeReadSysRegAsm (3U);
    C1b = AmuSafeReadSysRegAsm (4U);

    mAmuProbeActive = FALSE;
    mAmuCpuArch     = NULL;
    CpuArch->RegisterInterruptHandler (CpuArch, EXCEPT_AARCH64_SYNCHRONOUS_EXCEPTIONS, NULL);

    mHandoff.AmuTrapped      = mAmuTrappedFlag ? 1U : 0U;
    mHandoff.AmuEvCntr00Delta = (C0b >= C0a) ? (C0b - C0a) : 0ULL;
    mHandoff.AmuEvCntr01Delta = (C1b >= C1a) ? (C1b - C1a) : 0ULL;

    if (!mAmuTrappedFlag &&
        (mHandoff.AmuCntEnSet0 & 0x3ULL) == 0x3ULL &&
        mHandoff.AmuEvCntr00Delta > 0ULL &&
        mHandoff.AmuEvCntr01Delta > 0ULL)
    {
      mHandoff.AmuAvailable = 1U;
    }
  } else {
    mAmuProbeActive = FALSE;
  }

  DEBUG ((DEBUG_INFO,
    "[Np05jCpuPerfDxe] AMU Probe: PFR0=0x%llx Trapped=%u En0=0x%llx dC0=%llu dC1=%llu Avail=%u\n",
    (unsigned long long)mHandoff.AmuPfr0, mHandoff.AmuTrapped,
    (unsigned long long)mHandoff.AmuCntEnSet0,
    (unsigned long long)mHandoff.AmuEvCntr00Delta,
    (unsigned long long)mHandoff.AmuEvCntr01Delta,
    mHandoff.AmuAvailable));
}

/* ============================================================================
 * Phase 7C: Dynamic ACPI _CPC v3 + _PSD Rev 0 SSDT ("NP05JCPC") Builder
 * Installed ONLY when Oryon AMU is verified untrapped & ticking in EL1.
 * ============================================================================ */
typedef struct {
  UINT8 *Buf;
  UINTN  Len;
  UINTN  Cap;
} AML_BUF;

STATIC VOID AmlEmitByte (AML_BUF *A, UINT8 B) {
  if (A->Len < A->Cap) A->Buf[A->Len++] = B;
}
STATIC VOID AmlEmitBytes (AML_BUF *A, CONST VOID *Src, UINTN N) {
  if (A->Len + N <= A->Cap) {
    CopyMem (A->Buf + A->Len, Src, N);
    A->Len += N;
  }
}
STATIC VOID AmlEmitPkgLen2 (AML_BUF *A, UINTN ContentLen) {
  /* 2-byte PkgLength encodes total length (ContentLen + 2) up to 4095 bytes */
  UINTN Total = ContentLen + 2U;
  AmlEmitByte (A, (UINT8)(0x40U | (Total & 0x0FU)));
  AmlEmitByte (A, (UINT8)((Total >> 4) & 0xFFU));
}
STATIC VOID AmlEmitDword (AML_BUF *A, UINT32 V) {
  AmlEmitByte (A, 0x0CU); /* DWordPrefix */
  AmlEmitByte (A, (UINT8)(V & 0xFFU));
  AmlEmitByte (A, (UINT8)((V >> 8) & 0xFFU));
  AmlEmitByte (A, (UINT8)((V >> 16) & 0xFFU));
  AmlEmitByte (A, (UINT8)((V >> 24) & 0xFFU));
}
STATIC VOID AmlEmitInt (AML_BUF *A, UINT32 V) {
  if (V == 0U) {
    AmlEmitByte (A, 0x00U);
  } else if (V == 1U) {
    AmlEmitByte (A, 0x01U);
  } else if (V <= 0xFFU) {
    AmlEmitByte (A, 0x0AU);
    AmlEmitByte (A, (UINT8)V);
  } else if (V <= 0xFFFFU) {
    AmlEmitByte (A, 0x0BU);
    AmlEmitByte (A, (UINT8)(V & 0xFFU));
    AmlEmitByte (A, (UINT8)((V >> 8) & 0xFFU));
  } else {
    AmlEmitDword (A, V);
  }
}
STATIC VOID AmlEmitGasBuffer (
  AML_BUF *A,
  UINT8    SpaceId,
  UINT8    BitWidth,
  UINT8    BitOffset,
  UINT8    AccessSize,
  UINT64   Addr
  )
{
  /* Buffer (0x11) { GenericRegisterDescriptor(15B) + EndTag(2B) } */
  UINT8 Raw[21] = {
    0x11, 0x14,       /* BufferOp, PkgLen=20 (2B hdr + 1B size + 17B data) */
    0x0A, 0x11,       /* BytePrefix, BufferSize=17 */
    0x82, 0x0C, 0x00, /* Generic Register Descriptor, Length=12 */
    SpaceId, BitWidth, BitOffset, AccessSize,
    (UINT8)(Addr >> 0),  (UINT8)(Addr >> 8),  (UINT8)(Addr >> 16), (UINT8)(Addr >> 24),
    (UINT8)(Addr >> 32), (UINT8)(Addr >> 40), (UINT8)(Addr >> 48), (UINT8)(Addr >> 56),
    0x79, 0x00        /* EndTag */
  };
  AmlEmitBytes (A, Raw, sizeof (Raw));
}

STATIC
VOID
InstallDynamicCpcSsdtIfEligible (
  VOID
  )
{
  EFI_STATUS                Status;
  EFI_ACPI_TABLE_PROTOCOL  *AcpiProto = NULL;
  UINT8                    *TblBuf;
  UINT8                     CpuBody[512];
  AML_BUF                   Out;
  UINT32                    CpuIdx;
  UINTN                     TableKey = 0;

  if (mHandoff.AmuAvailable == 0U ||
      mHandoff.FcSetPa[0] == 0U || mHandoff.FcSetPa[1] == 0U)
  {
    return;
  }

  Status = gBS->LocateProtocol (&gEfiAcpiTableProtocolGuid, NULL, (VOID **)&AcpiProto);
  if (EFI_ERROR (Status) || AcpiProto == NULL) {
    return;
  }

  TblBuf = AllocateZeroPool (4096U);
  if (TblBuf == NULL) {
    return;
  }

  /* Reserve 36-byte ACPI SDT header */
  Out.Buf = TblBuf;
  Out.Len = sizeof (EFI_ACPI_DESCRIPTION_HEADER);
  Out.Cap = 4096U;

  /* Scope (\_SB) { Name (CPCD, One) } — detected via CondRefOf(\_SB.CPCD) in DSDT _OSC */
  {
    UINT8 SbCpcd[] = {
      0x10, 0x0C,                   /* ScopeOp, PkgLen=12 (1B len + 5B path + 6B NameOp) */
      0x5C, '_', 'S', 'B', '_',     /* \_SB_ */
      0x08, 'C', 'P', 'C', 'D', 0x01/* Name (CPCD, One) */
    };
    AmlEmitBytes (&Out, SbCpcd, sizeof (SbCpcd));
  }

  /* Emit Scope (\_SB.CLU0.CPU0..CPU5) & Scope (\_SB.CLU1.CPU6..CPU7) matching
   * DSDT ACPI0010 cluster containers + PPTT.aslc with _PSD (Rev 0, SW_ANY) and _CPC (Rev 3, 23 elements) */
  for (CpuIdx = 0U; CpuIdx < 8U; CpuIdx++) {
    UINT32  Dom      = (CpuIdx < 6U) ? 0U : 1U;
    UINT32  NumProcs = (Dom == 0U) ? 6U : 2U;
    UINT32  RawMin   = mHandoff.MinLevel[Dom];
    UINT32  MinLvl   = (RawMin == 0U) ? 1U : RawMin;
    UINT32  MaxLvl   = (mHandoff.MaxLevel[Dom] >= MinLvl) ? mHandoff.MaxLevel[Dom] : MinLvl;
    UINT32  NomLvl   = (mSustainedPerfLevel[Dom] >= MinLvl && mSustainedPerfLevel[Dom] <= MaxLvl)
                         ? mSustainedPerfLevel[Dom]
                         : (MinLvl + (((MaxLvl - MinLvl) * 72U) / 100U));
    UINT32  LowIdx   = (MinLvl >= RawMin) ? (MinLvl - RawMin) : 0U;
    UINT32  NomIdx   = (NomLvl >= RawMin) ? (NomLvl - RawMin) : 0U;
    UINT32  LowMhz   = (LowIdx < mHandoff.LevelCount[Dom] && mHandoff.FreqMhz[Dom][LowIdx] > 0U)
                         ? mHandoff.FreqMhz[Dom][LowIdx]
                         : ((Dom == 0U) ? 748U : 1017U);
    UINT32  NomMhz   = (NomIdx < mHandoff.LevelCount[Dom] && mHandoff.FreqMhz[Dom][NomIdx] > 0U)
                         ? mHandoff.FreqMhz[Dom][NomIdx]
                         : (UINT32)(mHandoff.MaxFreqHz[Dom] / 1000000ULL);
    UINT64  SetPa    = (UINT64)mHandoff.FcSetPa[Dom];
    AML_BUF Body;
    AML_BUF CpcPkg;
    UINT8   CpcBytes[384];

    if (NomLvl > MaxLvl) {
      NomLvl = MaxLvl;
    }
    if (NomMhz < LowMhz || NomMhz > 5500U) {
      NomMhz = (Dom == 0U) ? 3532U : 4320U;
    }
    if (NomMhz < LowMhz) {
      NomMhz = LowMhz;
    }

    Body.Buf = CpuBody;
    Body.Len = 0;
    Body.Cap = sizeof (CpuBody);

    /* MultiNamePath (3 segments): \_SB_.CLU0.CPU0..5 or \_SB_.CLU1.CPU6..7 */
    AmlEmitByte (&Body, 0x5CU); /* RootChar '\' */
    AmlEmitByte (&Body, 0x2FU); /* MultiNamePrefix */
    AmlEmitByte (&Body, 0x03U); /* SegCount = 3 */
    AmlEmitBytes (&Body, "_SB_", 4U);
    AmlEmitBytes (&Body, (Dom == 0U) ? "CLU0" : "CLU1", 4U);
    AmlEmitBytes (&Body, "CPU", 3U);
    AmlEmitByte (&Body, (UINT8)('0' + CpuIdx));

    /* Name (_PSD, Package (1) { Package (5) { 5, 0, Dom, 0xFD, NumProcs } }) */
    {
      UINT8 Psd[] = {
        0x08, '_', 'P', 'S', 'D',
        0x12, 0x0E, 0x01,           /* Outer Package (1): PkgLen=14 (1+1+1+11) */
        0x12, 0x0B, 0x05,           /* Inner Package (5): PkgLen=11 (1+1+2+1+2+2+2) */
        0x0A, 0x05,                 /* NumEntries = 5 */
        0x00,                       /* Revision = 0 */
        0x0A, (UINT8)Dom,           /* Domain = 0 or 1 */
        0x0A, 0xFD,                 /* CoordType = SW_ANY (0xFD) */
        0x0A, (UINT8)NumProcs       /* NumProcessors = 6 or 2 */
      };
      AmlEmitBytes (&Body, Psd, sizeof (Psd));
    }

    /* Build _CPC Rev 3 Package (23 elements: NumEntries=23, Rev=3, 21 fields) */
    CpcPkg.Buf = CpcBytes;
    CpcPkg.Len = 0;
    CpcPkg.Cap = sizeof (CpcBytes);

    AmlEmitByte (&CpcPkg, 23U);     /* NumElements = 23 */
    AmlEmitInt (&CpcPkg, 23U);      /* [0] NumEntries = 23 */
    AmlEmitInt (&CpcPkg, 3U);       /* [1] Revision = 3 */
    AmlEmitInt (&CpcPkg, MaxLvl);   /* [2] HighestPerformance (SCMI level) */
    AmlEmitInt (&CpcPkg, NomLvl);   /* [3] NominalPerformance (72% OPP span) */
    AmlEmitInt (&CpcPkg, MinLvl);   /* [4] LowestNonlinearPerformance */
    AmlEmitInt (&CpcPkg, MinLvl);   /* [5] LowestPerformance */
    AmlEmitGasBuffer (&CpcPkg, 0x00, 0, 0, 0, 0ULL);          /* [6] GuaranteedPerfReg (null) */
    AmlEmitGasBuffer (&CpcPkg, 0x00, 32, 0, 3, SetPa);        /* [7] DesiredPerfReg (SystemMemory 32b) */
    AmlEmitGasBuffer (&CpcPkg, 0x00, 0, 0, 0, 0ULL);          /* [8] MinimumPerfReg (null) */
    AmlEmitGasBuffer (&CpcPkg, 0x00, 0, 0, 0, 0ULL);          /* [9] MaximumPerfReg (null) */
    AmlEmitGasBuffer (&CpcPkg, 0x00, 0, 0, 0, 0ULL);          /* [10] PerfReductionTolReg (null) */
    AmlEmitGasBuffer (&CpcPkg, 0x00, 0, 0, 0, 0ULL);          /* [11] TimeWindowReg (null) */
    AmlEmitInt (&CpcPkg, 0U);                                  /* [12] CounterWraparoundTime */
    /* ARM DEN0048 FFixedHW: SpaceId=0x7F, BitWidth=64, BitOffset=0, AccessSize=4 (QWord) */
    AmlEmitGasBuffer (&CpcPkg, 0x7F, 64, 0, 4, 0x1ULL);       /* [13] ReferencePerfCounter (AMU Const) */
    AmlEmitGasBuffer (&CpcPkg, 0x7F, 64, 0, 4, 0x0ULL);       /* [14] DeliveredPerfCounter (AMU Core) */
    AmlEmitGasBuffer (&CpcPkg, 0x00, 0, 0, 0, 0ULL);          /* [15] PerformanceLimitedReg (null) */
    AmlEmitGasBuffer (&CpcPkg, 0x00, 0, 0, 0, 0ULL);          /* [16] CPPCEnableReg (null) */
    AmlEmitInt (&CpcPkg, 0U);                                  /* [17] AutonomousSelectionEnable = 0 */
    AmlEmitGasBuffer (&CpcPkg, 0x00, 0, 0, 0, 0ULL);          /* [18] AutonomousActivityWindow (null) */
    AmlEmitGasBuffer (&CpcPkg, 0x00, 0, 0, 0, 0ULL);          /* [19] EnergyPerfPreferenceReg (null) */
    AmlEmitInt (&CpcPkg, 0U);                                  /* [20] ReferencePerformance = 0 */
    AmlEmitInt (&CpcPkg, LowMhz);                              /* [21] LowestFrequency (MHz) */
    AmlEmitInt (&CpcPkg, NomMhz);                              /* [22] NominalFrequency (MHz) */

    /* Name (_CPC, Package (23) { ... }) */
    AmlEmitByte (&Body, 0x08U);
    AmlEmitBytes (&Body, "_CPC", 4U);
    AmlEmitByte (&Body, 0x12U); /* PackageOp */
    AmlEmitPkgLen2 (&Body, CpcPkg.Len);
    AmlEmitBytes (&Body, CpcPkg.Buf, CpcPkg.Len);

    /* Wrap in ScopeOp */
    AmlEmitByte (&Out, 0x10U); /* ScopeOp */
    AmlEmitPkgLen2 (&Out, Body.Len);
    AmlEmitBytes (&Out, Body.Buf, Body.Len);
  }

  /* Populate ACPI SDT Header & Checksum */
  {
    EFI_ACPI_DESCRIPTION_HEADER *Hdr = (EFI_ACPI_DESCRIPTION_HEADER *)TblBuf;
    Hdr->Signature       = SIGNATURE_32 ('S', 'S', 'D', 'T');
    Hdr->Length          = (UINT32)Out.Len;
    Hdr->Revision        = 2U;
    Hdr->Checksum        = 0U;
    CopyMem (Hdr->OemId, "QCOM  ", 6U);
    Hdr->OemTableId      = SIGNATURE_64 ('N', 'P', '0', '5', 'J', 'C', 'P', 'C');
    Hdr->OemRevision     = 2U; /* Rev 2: \_SB.CLU0.CPU0..5 & \_SB.CLU1.CPU6..7 (ACPI0010) */
    Hdr->CreatorId       = SIGNATURE_32 ('N', 'P', '0', '5');
    Hdr->CreatorRevision = 1U;
    Hdr->Checksum        = CalculateCheckSum8 (TblBuf, Out.Len);
  }

  Status = AcpiProto->InstallAcpiTable (AcpiProto, TblBuf, Out.Len, &TableKey);
  if (!EFI_ERROR (Status)) {
    mHandoff.CpcSsdtInstalled = 1U;
    DEBUG ((DEBUG_INFO, "[Np05jCpuPerfDxe] Installed dynamic _CPC v3 / _PSD SSDT (NP05JCPC, %u B)!\n",
      (UINT32)Out.Len));
  } else {
    DEBUG ((DEBUG_WARN, "[Np05jCpuPerfDxe] InstallAcpiTable(NP05JCPC) failed: %r\n", Status));
  }

  FreePool (TblBuf);
}
#else
STATIC
VOID
ProbeOryonAmuEl1 (
  VOID
  )
{
  mHandoff.AmuPfr0          = AmuReadIdAa64Pfr0Asm ();
  mHandoff.AmuTrapped       = 1U;
  mHandoff.AmuAvailable     = 0U;
  mHandoff.CpcSsdtInstalled = 0U;
  DEBUG ((DEBUG_INFO, "[Np05jCpuPerfDxe] NS-EL1 Gunyah: AMU probe skipped (AmuTrapped=1, zero EL2 trap)\n"));
}

STATIC
VOID
InstallDynamicCpcSsdtIfEligible (
  VOID
  )
{
}
#endif

STATIC
VOID
ApplyCoolOsHandoffOpps (
  VOID
  )
{
  EFI_STATUS          Status;
  EFI_CLOCK_PROTOCOL *ClockProto = NULL;
  UINT32              Cluster;

  Status = gBS->LocateProtocol (&gEfiClockProtocolGuid, NULL, (VOID **)&ClockProto);
  if (EFI_ERROR (Status) || ClockProto == NULL || ClockProto->SetCpuPerfLevel == NULL) {
    return;
  }

  for (Cluster = 0U; Cluster < NP05J_CPU_DOMAIN_COUNT; Cluster++) {
    UINT32 MinLvl    = mHandoff.MinLevel[Cluster];
    UINT32 MaxLvl    = mHandoff.MaxLevel[Cluster];
    UINT32 Pct       = (Cluster == 0U) ? NP05J_DOM0_HANDOFF_PCT : NP05J_DOM1_HANDOFF_PCT;
    UINT32 TargetLvl;
    UINT32 ActualRaw = 0U;

    if (MaxLvl <= MinLvl) {
      continue;
    }

    TargetLvl = MinLvl + (((MaxLvl - MinLvl) * Pct) / 100U);
    if (TargetLvl == mHandoff.AppliedLevel[Cluster]) {
      continue;
    }

    Status = ClockProto->SetCpuPerfLevel (ClockProto, Cluster, TargetLvl, &ActualRaw);
    if (!EFI_ERROR (Status)) {
      gBS->Stall (50U);
      mHandoff.AppliedLevel[Cluster]   = TargetLvl;
      mHandoff.GetRegObserved[Cluster] = MmioRead32 ((UINTN)mHandoff.FcGetPa[Cluster]) & 0x3FU;
      mHandoff.GetRegVerified[Cluster] =
        (mHandoff.GetRegObserved[Cluster] >= MinLvl && mHandoff.GetRegObserved[Cluster] <= MaxLvl) ? 1U : 0U;
    }
    DEBUG ((
      DEBUG_INFO,
      "[Np05jCpuPerfDxe] ReadyToBoot cool handoff Cluster %u: Lvl=%u (%u%%) GetReg=0x%x(ok=%u) -> %r\n",
      Cluster, TargetLvl, Pct,
      mHandoff.GetRegObserved[Cluster], mHandoff.GetRegVerified[Cluster], Status
      ));
  }
}

STATIC
VOID
EFIAPI
OnReadyToBootCpuPerf (
  IN EFI_EVENT  Event,
  IN VOID      *Context
  )
{
  BOOLEAN IsUefiTool;

  (VOID)Event;
  (VOID)Context;

  /* Re-check SCMI FastChannel in case QcomScmiDxe arrived late, then close notify event */
  QueryScmiFastChannels ();
  CloseScmiNotifyEvent ();

  if (!mDdrAndAmuDone) {
    mDdrAndAmuDone = TRUE;

    /* 1. Unlock LPDDR5X-6400 (3187 MHz) & SHUB/LLCC (806 MHz) nominal bandwidth */
    UnlockDdrAndShubBandwidth ();

    /* 2. Populate Oryon AMU telemetry (EL1 skip / optional EL2 probe) */
    ProbeOryonAmuEl1 ();

    /* 3. Install dynamic _CPC v3 SSDT ONLY when compiled for EL2 & AMU verified */
    InstallDynamicCpcSsdtIfEligible ();
  }

  /* 4. Transition to cool OS handoff OPPs (Dom0=60%, Dom1=50%) only for OS boot;
   *    keep Dom1 parked at MinLvl while launching Fastboot/MassStorage/Shell tools. */
  IsUefiTool = IsCurrentBootOptionUefiTool ();
  if (!IsUefiTool && !mOsHandoffDone) {
    mOsHandoffDone = TRUE;
    ApplyCoolOsHandoffOpps ();
  }

  /* 5. Republish complete V3 handoff variable (with updated AppliedLevel[]) for Windows */
  PublishCpuPerfVariable ();
}

/* ============================================================================
 * DXE Entry Point
 * ============================================================================ */
EFI_STATUS
EFIAPI
Np05jCpuPerfEntry (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE *SystemTable
  )
{
  EFI_STATUS          Status;
  EFI_CLOCK_PROTOCOL *ClockProto = NULL;
  UINT32              Cluster;

  (VOID)ImageHandle;
  (VOID)SystemTable;

  ZeroMem (&mHandoff, sizeof (mHandoff));
  mHandoff.Magic       = NP05J_CPU_PERF_MAGIC;
  mHandoff.Version     = NP05J_CPU_PERF_VERSION;
  mHandoff.DomainCount = NP05J_CPU_DOMAIN_COUNT;
  mHandoff.FcGetPa[0]  = 0x17842068U; /* Verified from ClockDxe.efi Domain[0]+0x40 */
  mHandoff.FcGetPa[1]  = 0x17842168U; /* Verified from ClockDxe.efi Domain[1]+0x40 */

  /* Query SCMI FastChannel immediately (and register notify if QcomScmiDxe arrives later) */
  QueryScmiFastChannels ();
  if (mHandoff.FcSetPa[0] == 0U || mHandoff.FcSetPa[1] == 0U) {
    if (!EFI_ERROR (gBS->CreateEvent (EVT_NOTIFY_SIGNAL, TPL_CALLBACK, OnScmiPerfProtocolAvailable, NULL, &mScmiNotifyEvent))) {
      gBS->RegisterProtocolNotify (&mQcomScmiPerfProtocolGuid, mScmiNotifyEvent, &mScmiNotifyReg);
    }
  }

  Status = gBS->LocateProtocol (&gEfiClockProtocolGuid, NULL, (VOID **)&ClockProto);
  if (EFI_ERROR (Status) || ClockProto == NULL || ClockProto->Version < 0x10006) {
    DEBUG ((DEBUG_WARN, "[Np05jCpuPerfDxe] EFI_CLOCK_PROTOCOL unavailable (%r)\n", Status));
  } else {
    for (Cluster = 0U; Cluster < NP05J_CPU_DOMAIN_COUNT; Cluster++) {
      UINT32 MinLvl    = 0U;
      UINT32 MaxLvl    = 0U;
      UINT32 TargetLvl = 0U;
      UINT32 ApplyLvl  = 0U;
      UINT32 ActualRaw = 0U;
      UINT64 FreqHz64  = 0ULL;

      if (ClockProto->GetMinPerfLevel != NULL) {
        ClockProto->GetMinPerfLevel (ClockProto, Cluster, &MinLvl);
      }

      if (ClockProto->GetMaxPerfLevel == NULL ||
          EFI_ERROR (ClockProto->GetMaxPerfLevel (ClockProto, Cluster, &MaxLvl)) ||
          MaxLvl == 0U)
      {
        DEBUG ((DEBUG_WARN, "[Np05jCpuPerfDxe] Cluster %u GetMaxPerfLevel failed\n", Cluster));
        continue;
      }

      /* Validate inclusive upper bound via GetCpuPerfLevelFrequency64 / fallback 32b */
      TargetLvl = MaxLvl;
      if (ClockProto->GetCpuPerfLevelFrequency != NULL ||
          ClockProto->Version >= NP05J_CLOCK_PROTO_REV_1000B)
      {
        while (TargetLvl > MinLvl) {
          UINT64 ProbeHz = GetCpuPerfLevelFreqHzSafe (ClockProto, Cluster, TargetLvl, 0ULL);
          if (ProbeHz != 0ULL) {
            FreqHz64 = ProbeHz;
            break;
          }
          TargetLvl--;
        }

        /* Populate exact monotonic OPP MHz table [MinLvl..TargetLvl] */
        UINT32 OutIdx = 0U;
        UINT32 Lvl;
        UINT64 PrevHz = 0ULL;
        UINT32 PrevMhz = 0U;
        for (Lvl = MinLvl; Lvl <= TargetLvl && OutIdx < NP05J_MAX_OPP_LEVELS; Lvl++) {
          UINT64 Hz  = GetCpuPerfLevelFreqHzSafe (ClockProto, Cluster, Lvl, PrevHz);
          UINT32 Mhz = PrevMhz;
          if (Hz != 0ULL) {
            PrevHz = Hz;
            Mhz = (UINT32)(Hz / 1000000ULL);
          }
          if (Mhz == 0U) {
            Mhz = (PrevMhz != 0U) ? PrevMhz : ((Cluster == 0U) ? 384U : 614U);
          }
          if (Mhz < PrevMhz) {
            Mhz = PrevMhz;
          }
          mHandoff.FreqMhz[Cluster][OutIdx++] = Mhz;
          PrevMhz = Mhz;
        }
        mHandoff.LevelCount[Cluster] = OutIdx;
        if (PrevHz > FreqHz64) {
          FreqHz64 = PrevHz;
        }
      }

      /* Phase A (DXE entry -> BDS/PIL):
       *   - Cluster 0 (NCC0, active single-core BSP): 75% OPP span for crisp DXE/PIL/UFS speed
       *   - Cluster 1 (NCC1, offline 2x Prime in UEFI): MinLvl (~614 MHz) for cool UEFI/Fastboot/Menu;
       *     ReadyToBoot transitions Dom0->60% & Dom1->50% for cool Windows handoff before qcpep8750 loads. */
      if (Cluster == 0U) {
        ApplyLvl = MinLvl + (((TargetLvl - MinLvl) * NP05J_DOM0_BOOT_PCT) / 100U);
      } else {
        ApplyLvl = MinLvl;
      }

      if (ClockProto->SetCpuPerfLevel != NULL) {
        Status = ClockProto->SetCpuPerfLevel (ClockProto, Cluster, ApplyLvl, &ActualRaw);
        gBS->Stall (50U);
        /* Per Pakala ClockCPU.c:368-369, nPerfStatusAddr encodes perf level in bits [5:0] */
        mHandoff.GetRegObserved[Cluster] = MmioRead32 ((UINTN)mHandoff.FcGetPa[Cluster]) & 0x3FU;
        if (mHandoff.GetRegObserved[Cluster] >= MinLvl && mHandoff.GetRegObserved[Cluster] <= TargetLvl) {
          mHandoff.GetRegVerified[Cluster] = 1U;
        }
        DEBUG ((
          DEBUG_INFO,
          "[Np05jCpuPerfDxe] Cluster %u (NCC%u): Min=%u Max=%u Apply=%u Opps=%u Max=%luMHz GetReg=0x%x(ok=%u) Set=%r\n",
          Cluster, Cluster, MinLvl, TargetLvl, ApplyLvl,
          mHandoff.LevelCount[Cluster], (UINT64)(FreqHz64 / 1000000ULL),
          mHandoff.GetRegObserved[Cluster], mHandoff.GetRegVerified[Cluster], Status
          ));
      }

      mHandoff.MinLevel[Cluster]     = MinLvl;
      mHandoff.MaxLevel[Cluster]     = TargetLvl;
      mHandoff.AppliedLevel[Cluster] = ApplyLvl;
      mHandoff.MaxFreqHz[Cluster]    = FreqHz64;
    }
  }

  /* Publish initial variable early (before SMBIOS / early consumers) */
  PublishCpuPerfVariable ();

  /* Register ReadyToBoot callback for DDR/SHUB 2x unlock, AMU probe, and dynamic _CPC SSDT */
  gBS->CreateEventEx (
         EVT_NOTIFY_SIGNAL,
         TPL_CALLBACK,
         OnReadyToBootCpuPerf,
         NULL,
         &gEfiEventReadyToBootGuid,
         &mReadyToBootEvent
         );

  return EFI_SUCCESS;
}
