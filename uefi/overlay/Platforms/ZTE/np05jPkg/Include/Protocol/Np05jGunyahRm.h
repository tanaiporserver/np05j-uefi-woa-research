/** @file
  GunyahRmDxe.h — Shared ABI Definitions for Gunyah EL2 Telemetry (HYPM),
  NFDT Preservation, Persistent EL2/DDR Handoff (GRMH), HVC64 MsgQ Fast-Path,
  SMC64 Fallback, and Resource Manager (RM) RPC v3.0 for SM8750 NP05J.

  Mailbox layout inside FDT_MAILBOX (0x819F5000..0x819F5FFF, EfiReservedMemoryType):
    0x819F5F00..0x819F5F7F (128 B): GRMH — persistent Gunyah EL2/DDR handoff (survives EBS)
    0x819F5F80..0x819F5FA7 ( 40 B): HYPM — BootShim HYP_ASSIGN telemetry (scrubbed @ EBS)
    0x819F5FC0..0x819F5FDF ( 32 B): NFDT — ABL Merged FDT handoff (redirected to EfiReservedMemoryType copy)

  Supports both EDK2 (AARCH64 DXE_DRIVER) and host unit tests (-DNP05J_HOST_TEST).

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#ifndef GUNYAH_RM_DXE_H_
#define GUNYAH_RM_DXE_H_

#ifdef NP05J_HOST_TEST
  #include <stdbool.h>
  #include <stddef.h>
  #include <stdint.h>
  #ifndef VOID
    #define VOID void
  #endif
  #ifndef IN
    #define IN
    #define OUT
    #define OPTIONAL
    #define CONST const
    #define STATIC static
    #define EFIAPI
  #endif
  typedef uint8_t   UINT8;
  typedef uint16_t  UINT16;
  typedef uint32_t  UINT32;
  typedef uint64_t  UINT64;
  typedef int32_t   INT32;
  typedef int64_t   INT64;
  typedef uintptr_t UINTN;
  typedef char      CHAR8;
  typedef bool      BOOLEAN;
  typedef uint64_t  EFI_STATUS;
  typedef void     *EFI_EVENT;
  #ifndef TRUE
    #define TRUE  true
    #define FALSE false
  #endif
  #define EFI_SUCCESS            0ULL
  #define EFI_INVALID_PARAMETER  2ULL
  #define EFI_UNSUPPORTED        3ULL
  #define EFI_BUFFER_TOO_SMALL   5ULL
  #define EFI_NOT_READY          6ULL
  #define EFI_DEVICE_ERROR       7ULL
  #define EFI_OUT_OF_RESOURCES   9ULL
  #define EFI_NOT_FOUND          14ULL
  #define EFI_TIMEOUT            18ULL
  #define EFI_ABORTED            21ULL
  #define EFI_PROTOCOL_ERROR     24ULL
  #define EFI_CRC_ERROR          27ULL
  #define EFI_ERROR(s)           ((s) != EFI_SUCCESS)
#else
  #include <Uefi.h>
  #include <Library/BaseLib.h>
  #include <Library/BaseMemoryLib.h>
  #include <Library/CacheMaintenanceLib.h>
  #include <Library/IoLib.h>
  #include <Library/Np05jSmcLib.h>
  #include <Library/MemoryAllocationLib.h>
  #include <Library/UefiBootServicesTableLib.h>
  #include <Library/UefiRuntimeServicesTableLib.h>
  #include <Library/UefiLib.h>
  #include <Library/DebugLib.h>
  #include <Guid/EventGroup.h>
  #include <Guid/Fdt.h>
#endif

/* =========================================================================
 * 1. BootShim Mailboxes, GRMH Persistent Handoff & Gunyah HYP_ASSIGN Constants
 * ========================================================================= */
#ifndef NP05J_GUNYAH_EL2_HANDOFF_ADDR
  #define NP05J_GUNYAH_EL2_HANDOFF_ADDR    0x819F5F00ULL
#endif
#ifndef NP05J_HYP_TELEMETRY_ADDR
  #define NP05J_HYP_TELEMETRY_ADDR         0x819F5F80ULL
#endif
#ifndef NP05J_ABL_FDT_HANDOFF_ADDR
  #define NP05J_ABL_FDT_HANDOFF_ADDR       0x819F5FC0ULL
#endif

#define NP05J_GUNYAH_EL2_HANDOFF_MAGIC     0x484D5247U /* "GRMH" LE */
#define NP05J_GUNYAH_EL2_HANDOFF_VERSION   1U
#define NP05J_HYP_TELEMETRY_MAGIC          0x4D505948U /* "HYPM" LE */
#define NP05J_FDT_HANDOFF_MAGIC            0x5444464EU /* "NFDT" LE */
#define NP05J_FDT_HANDOFF_VERSION          1U
#define NP05J_FDT_MAX_SIZE                 (16U * 1024U * 1024U)

/* GRMH Flag Bits */
#define GRMH_FLAG_GUNYAH_ACTIVE            (1U << 0)
#define GRMH_FLAG_HYPM_OK                  (1U << 1)
#define GRMH_FLAG_HYPM_FALLBACK            (1U << 2)
#define GRMH_FLAG_NFDT_PRESERVED           (1U << 3)
#define GRMH_FLAG_RM_DT_FOUND              (1U << 4)
#define GRMH_FLAG_RM_SMOKE_OK              (1U << 5)
#define GRMH_FLAG_EBS_DONE                 (1U << 6)
#define GRMH_FLAG_FDT_CFGTABLE_INSTALLED   (1U << 7)
#define GRMH_FLAG_VM_SMOKE_RAN             (1U << 8)
#define GRMH_FLAG_VM_SMOKE_GO              (1U << 9)
#define GRMH_FLAG_PHASE0_WSL2_OK           (1U << 10)

#define NP05J_GUNYAH_VM_SMOKE_MAGIC        0x4D535647U /* "GVSM" LE */
#define NP05J_GUNYAH_VM_SMOKE_VERSION      1U
#define GUNYAH_VM_SMOKE_FLAG_RAN           (1U << 0)
#define GUNYAH_VM_SMOKE_FLAG_USED_SHARE    (1U << 1)
#define GUNYAH_VM_SMOKE_FLAG_USED_LEND     (1U << 2)
#define GUNYAH_VM_SMOKE_FLAG_GO            (1U << 3)
#define GUNYAH_VM_SMOKE_FLAG_PAGES_FREED   (1U << 4)
#define GUNYAH_VM_SMOKE_FLAG_POST_ASSIGN   (1U << 5)
#define GUNYAH_VM_SMOKE_FLAG_SKIPPED       (1U << 6)
#define GUNYAH_VM_SMOKE_FLAG_VDEV_SHARED   (1U << 7)
#define GUNYAH_VM_SMOKE_FLAG_HYP_PASS      (1U << 8)

/* Live-verified SM8750 NP05J DDR / EL2 Constants */
#ifndef NP05J_GLOBAL_SYNC_PA
  #define NP05J_GLOBAL_SYNC_PA             0x82600000ULL
#endif
#ifndef NP05J_GLOBAL_SYNC_SIZE
  #define NP05J_GLOBAL_SYNC_SIZE           0x00100000ULL
#endif
#ifndef NP05J_QHEE_HYP_ASSIGN_ADDR_LIMIT
  #define NP05J_QHEE_HYP_ASSIGN_ADDR_LIMIT 0x1000000000ULL /* 64 GiB */
#endif
#define NP05J_HYP_HIGH_CARVEOUT_BASE       0x08AF300000ULL
#ifndef NP05J_HYP_HIGH_CARVEOUT_SIZE
  #define NP05J_HYP_HIGH_CARVEOUT_SIZE     0x010D00000U
#endif

#define SMC_HYP_ASSIGN_64                  0x42000C16ULL
#define HYP_ASSIGN_ARG_INFO                0x00001117ULL
#define VMID_HLOS                          3U
#define VMID_CDSP                          0x1EU
#define VMID_QCOM_RM_MANAGED               0x3AU /* 58: hyp.img AC Rules 112/113/116/117 */
#define PERM_RW                            6U
#define PERM_RWX                           7U

#define SM8750_GICD_ICENABLER_BASE         0x16000180ULL /* GICD_ICENABLER0 (INTID 499 -> 0x160001BC bit 19) */
#define SM8750_GICD_ICPENDR_BASE           0x16000280ULL /* GICD_ICPENDR0   (INTID 499 -> 0x160002BC bit 19, 993 -> 0x160002FC bit 1) */
#define SM8750_GICD_ICACTIVER_BASE         0x16000380ULL /* GICD_ICACTIVER0 (INTID 499 -> 0x160003BC bit 19) */

#pragma pack(push, 1)
typedef struct {
  UINT32  Magic;         /* +0x00: "HYPM" (0x4D505948) */
  UINT32  CurrentEl;     /* +0x04: (CurrentEL >> 2) & 3 */
  UINT32  TotalEntries;  /* +0x08: .L_assign_table entries processed */
  UINT32  OkCount;       /* +0x0C: entries with SMC X0 == 0 */
  UINT64  FirstErrX0;    /* +0x10: first failing SMC X0 return */
  UINT64  FirstErrX1;    /* +0x18: first failing SMC X1 return */
  UINT32  FirstErrIdx;   /* +0x20: first failing entry idx (0xFFFFFFFF = none) */
  UINT32  Checksum;      /* +0x24: XOR32 of UINT32 words [0..8] (+0x00..+0x20) */
} NP05J_HYP_TELEMETRY;

typedef struct {
  UINT32  Magic;         /* +0x00: "NFDT" (0x5444464E) */
  UINT32  Version;       /* +0x04: 1 */
  UINT64  FdtPhysAddr;   /* +0x08: incoming ABL FDT PA (or preserved EfiReservedMemoryType PA) */
  UINT32  FdtTotalSize;  /* +0x10: validated FDT totalsize */
  UINT32  BootCurrentEl; /* +0x14: CurrentEL at BootShim entry */
  UINT64  Checksum;      /* +0x18: FdtPhysAddr ^ (FdtTotalSize << 32) ^ Magic ^ BootCurrentEl */
} NP05J_FDT_HANDOFF_HEADER;

typedef struct {
  UINT32  Magic;                  /* +0x00: "GRMH" (0x484D5247) */
  UINT32  Version;                /* +0x04: 1 */
  UINT32  Flags;                  /* +0x08: GRMH_FLAG_* bitmask */
  UINT32  CurrentEl;              /* +0x0C: (CurrentEL >> 2) & 3 */
  UINT64  ApiInfo;                /* +0x10: Gunyah HVC #0x6000 X0 */
  UINT64  TxCapId;                /* +0x18: Live per-boot RM RPC TX CapID */
  UINT64  RxCapId;                /* +0x20: Live per-boot RM RPC RX CapID */
  UINT32  TxVirq;                 /* +0x28: GIC SPI for RM TX (e.g., 960) */
  UINT32  RxVirq;                 /* +0x2C: GIC SPI for RM RX (e.g., 961) */
  UINT32  TxMsgSize;              /* +0x30: Max RM TX payload (e.g., 240) */
  UINT32  RxMsgSize;              /* +0x34: Max RM RX payload (e.g., 240) */
  UINT32  VmId;                   /* +0x38: HLOS VMID (3) */
  UINT32  HypAssignTotal;         /* +0x3C: BootShim/DXE HYP_ASSIGN entry count */
  UINT64  OriginalFdtPa;          /* +0x40: Original ABL FDT PA (e.g., 0xB759A000) */
  UINT64  PreservedFdtPa;         /* +0x48: EfiReservedMemoryType FDT copy PA */
  UINT32  PreservedFdtSize;       /* +0x50: Copied FDT totalsize */
  UINT32  HypAssignOk;            /* +0x54: HYP_ASSIGN entries succeeded */
  UINT32  HypAssignFirstErrIdx;   /* +0x58: 0xFFFFFFFF = none */
  INT32   SmokeRmErr;             /* +0x5C: RM VM_GET_ID smoke test status */
  UINT64  HypAssignFirstErrX0;    /* +0x60: First HYP_ASSIGN error X0 */
  UINT64  HypAssignAddrLimit;     /* +0x68: 0x1000000000 (64 GiB) */
  UINT64  HypHighCarveoutBase;    /* +0x70: 0x8AF300000 */
  UINT32  HypHighCarveoutSize;    /* +0x78: 0x10D00000 */
  UINT32  Checksum;               /* +0x7C: XOR32 of UINT32 words [0..30] (+0x00..+0x78) */
} NP05J_GUNYAH_EL2_HANDOFF;       /* Exact 128 (0x80) bytes */

typedef struct {
  UINT32  Magic;                  /* +0x00: "GVSM" (0x4D535647) */
  UINT32  Version;                /* +0x04: 1 */
  UINT32  Flags;                  /* +0x08: GUNYAH_VM_SMOKE_FLAG_* */
  UINT16  AllocatedVmid;          /* +0x0C: Dynamic VMID from VM_ALLOCATE */
  UINT16  FreeIrqStart;           /* +0x0E: qcom,free-irq-start from RM DTBO */
  UINT32  MemHandle;              /* +0x10: Memparcel handle from MEM_SHARE/MEM_LEND */
  UINT32  ResourceCount;          /* +0x14: Entries returned by VM_GET_HYP_RESOURCES */
  UINT32  VcpuCount;              /* +0x18: ResType == 4 (VCPU) entries */
  UINT32  FirstVcpuVirq;          /* +0x1C: First VCPU virq (if any) */
  UINT64  GuestBufPa;             /* +0x20: 2 MiB-aligned temporary guest RAM PA (<4 GiB) */
  UINT64  FirstVcpuCapId;         /* +0x28: First VCPU CapID returned by RM */
  INT32   AllocRmErr;             /* +0x30: VM_ALLOCATE (0x56000001) RM err */
  INT32   ShareRmErr;             /* +0x34: MEM_SHARE (0x51000013) RM err */
  INT32   LendRmErr;              /* +0x38: MEM_LEND (0x51000012) RM err */
  INT32   ConfigRmErr;            /* +0x3C: VM_CONFIG_IMAGE (0x56000009, auth=0) RM err */
  INT32   AddrLayoutRmErr;        /* +0x40: VM_SET_ADDRESS_LAYOUT (0x56000034) RM err */
  INT32   InitRmErr;              /* +0x44: VM_INIT (0x5600000B) RM err */
  INT32   GetResRmErr;            /* +0x48: VM_GET_HYP_RESOURCES (0x56000020) RM err */
  INT32   AltResRmErr;            /* +0x4C: Alternate 0x56000019 RM err (if probed) */
  INT32   ResetRmErr;             /* +0x50: VM_RESET (0x56000006) RM err */
  INT32   ReclaimRmErr;           /* +0x54: MEM_RECLAIM (0x51000015) RM err */
  INT32   DeallocRmErr;           /* +0x58: VM_DEALLOCATE (0x56000002) RM err */
  UINT32  LastStageReached;       /* +0x5C: Highest probe stage reached (0..9) */
  UINT64  PreAssignX0;            /* +0x60: Pre-share/lend HYP_ASSIGN X0 */
  UINT64  PreAssignX1;            /* +0x68: Pre-share/lend HYP_ASSIGN X1 */
  UINT64  PostAssignX0;           /* +0x70: Post-reclaim HYP_ASSIGN X0 */
  UINT32  PostAssignX1Low;        /* +0x78: Post-reclaim HYP_ASSIGN X1[31:0] */
  UINT32  Checksum;               /* +0x7C: XOR32 of UINT32 words [0..30] (+0x00..+0x78) */
} NP05J_GUNYAH_VM_SMOKE;          /* Exact 128 (0x80) bytes */
#pragma pack(pop)

#ifdef NP05J_HOST_TEST
  _Static_assert (sizeof (NP05J_HYP_TELEMETRY) == 40, "NP05J_HYP_TELEMETRY must be 40 bytes");
  _Static_assert (sizeof (NP05J_FDT_HANDOFF_HEADER) == 32, "NP05J_FDT_HANDOFF_HEADER must be 32 bytes");
  _Static_assert (sizeof (NP05J_GUNYAH_EL2_HANDOFF) == 128, "NP05J_GUNYAH_EL2_HANDOFF must be 128 bytes");
  _Static_assert (sizeof (NP05J_GUNYAH_VM_SMOKE) == 128, "NP05J_GUNYAH_VM_SMOKE must be 128 bytes");
#endif

static inline UINT32
Np05jComputeHypTelemetryChecksum (
  IN CONST NP05J_HYP_TELEMETRY  *Tel
  )
{
  CONST UINT32  *Words;
  UINT32         Acc;
  UINTN          Index;

  Words = (CONST UINT32 *)(CONST VOID *)Tel;
  Acc   = 0U;
  for (Index = 0U; Index < 9U; Index++) {
    Acc ^= Words[Index];
  }
  return Acc;
}

static inline BOOLEAN
Np05jValidateHypTelemetry (
  IN CONST NP05J_HYP_TELEMETRY  *Tel
  )
{
  if (Tel == NULL) {
    return FALSE;
  }
  if (Tel->Magic != NP05J_HYP_TELEMETRY_MAGIC) {
    return FALSE;
  }
  if (Tel->CurrentEl > 3U) {
    return FALSE;
  }
  if (Tel->OkCount > Tel->TotalEntries) {
    return FALSE;
  }
  if (Np05jComputeHypTelemetryChecksum (Tel) != Tel->Checksum) {
    return FALSE;
  }
  return TRUE;
}

static inline BOOLEAN
Np05jValidateOrRepairLegacyHypTelemetry (
  IN OUT NP05J_HYP_TELEMETRY  *Tel,
  OUT    BOOLEAN              *RepairedLegacy OPTIONAL
  )
{
  if (RepairedLegacy != NULL) {
    *RepairedLegacy = FALSE;
  }
  if (Np05jValidateHypTelemetry (Tel)) {
    return TRUE;
  }
  if ((Tel != NULL) &&
      (Tel->Magic == NP05J_HYP_TELEMETRY_MAGIC) &&
      (Tel->CurrentEl == 1U) &&
      (Tel->TotalEntries > 0U) &&
      (Tel->OkCount == Tel->TotalEntries) &&
      (Tel->Checksum == 0U)) {
    Tel->Checksum = Np05jComputeHypTelemetryChecksum (Tel);
    if (RepairedLegacy != NULL) {
      *RepairedLegacy = TRUE;
    }
    return TRUE;
  }
  return FALSE;
}

static inline VOID
Np05jWipeHypTelemetry (
  IN VOID  *MailboxAddr
  )
{
  if (MailboxAddr == NULL) {
    return;
  }
#ifdef NP05J_HOST_TEST
  __builtin_memset (MailboxAddr, 0, sizeof (NP05J_HYP_TELEMETRY));
#else
  ZeroMem (MailboxAddr, sizeof (NP05J_HYP_TELEMETRY));
  WriteBackDataCacheRange (MailboxAddr, sizeof (NP05J_HYP_TELEMETRY));
#endif
}

static inline UINT64
Np05jComputeFdtHandoffChecksum (
  IN CONST NP05J_FDT_HANDOFF_HEADER  *Hdr
  )
{
  return Hdr->FdtPhysAddr ^
         ((UINT64)Hdr->FdtTotalSize << 32) ^
         (UINT64)Hdr->Magic ^
         (UINT64)Hdr->BootCurrentEl;
}

static inline BOOLEAN
Np05jValidateFdtHandoffHeader (
  IN CONST NP05J_FDT_HANDOFF_HEADER  *Hdr
  )
{
  if (Hdr == NULL) {
    return FALSE;
  }
  if ((Hdr->Magic != NP05J_FDT_HANDOFF_MAGIC) ||
      (Hdr->Version != NP05J_FDT_HANDOFF_VERSION) ||
      (Hdr->FdtPhysAddr == 0ULL) ||
      (Hdr->FdtTotalSize < 40U) ||
      (Hdr->FdtTotalSize > NP05J_FDT_MAX_SIZE) ||
      (Hdr->BootCurrentEl > 3U)) {
    return FALSE;
  }
  return (Hdr->Checksum == Np05jComputeFdtHandoffChecksum (Hdr)) ? TRUE : FALSE;
}

static inline UINT32
Np05jComputeGrmhChecksum (
  IN CONST NP05J_GUNYAH_EL2_HANDOFF  *Handoff
  )
{
  CONST UINT32  *Words;
  UINT32         Acc;
  UINTN          Index;

  Words = (CONST UINT32 *)(CONST VOID *)Handoff;
  Acc   = 0U;
  for (Index = 0U; Index < 31U; Index++) {
    Acc ^= Words[Index];
  }
  return Acc;
}

static inline BOOLEAN
Np05jValidateGrmh (
  IN CONST NP05J_GUNYAH_EL2_HANDOFF  *Handoff
  )
{
  if (Handoff == NULL) {
    return FALSE;
  }
  if ((Handoff->Magic != NP05J_GUNYAH_EL2_HANDOFF_MAGIC) ||
      (Handoff->Version != NP05J_GUNYAH_EL2_HANDOFF_VERSION) ||
      (Handoff->CurrentEl > 3U)) {
    return FALSE;
  }
  return (Handoff->Checksum == Np05jComputeGrmhChecksum (Handoff)) ? TRUE : FALSE;
}

static inline UINT32
Np05jComputeVmSmokeChecksum (
  IN CONST NP05J_GUNYAH_VM_SMOKE  *Smoke
  )
{
  CONST UINT32  *Words;
  UINT32         Acc;
  UINTN          Index;

  Words = (CONST UINT32 *)(CONST VOID *)Smoke;
  Acc   = 0U;
  for (Index = 0U; Index < 31U; Index++) {
    Acc ^= Words[Index];
  }
  return Acc;
}

/* GICv3 GICD register helper for an SPI INTID (32..1019). */
static inline BOOLEAN
Np05jGicdRegForIntId (
  IN  UINT64   RegBase,
  IN  UINT32   IntId,
  OUT UINT64  *OutRegAddr,
  OUT UINT32  *OutBitMask
  )
{
  if ((IntId < 32U) || (IntId >= 1020U)) {
    return FALSE;
  }
  if (OutRegAddr != NULL) {
    *OutRegAddr = RegBase + ((UINT64)(IntId >> 5) * 4ULL);
  }
  if (OutBitMask != NULL) {
    *OutBitMask = (1U << (IntId & 31U));
  }
  return TRUE;
}

/* GICv3 GICD_ICPENDR<n> address for SPI `SpiNum` (INTID = SpiNum + 32):
 * GICD_ICPENDR0 is at GICD + 0x0280 (NOT 0x0200, which is GICD_ISPENDR0!). */
static inline BOOLEAN
Np05jGicdIcpendrForSpi (
  IN  UINT32   SpiNum,
  OUT UINT64  *OutRegAddr,
  OUT UINT32  *OutBitMask
  )
{
  return Np05jGicdRegForIntId (SM8750_GICD_ICPENDR_BASE, SpiNum + 32U, OutRegAddr, OutBitMask);
}

/* =========================================================================
 * 2. Gunyah HVC64 Fast-Path ABI & Error Codes (hvc #0x6000..#0x6069)
 * ========================================================================= */
#define GUNYAH_API_INFO_EXPECTED_PAKALA  0x5100000000008001ULL
#define GUNYAH_MSGQ_MAX_MSG_SIZE         240U
#define GUNYAH_MSGQ_SEND_FLAG_PUSH       1U

#define GUNYAH_ERR_OK                    0ULL
#define GUNYAH_ERR_UNIMPLEMENTED         1ULL
#define GUNYAH_ERR_RETRY                 2ULL
#define GUNYAH_ERR_ADDR_INVALID          12ULL
#define GUNYAH_ERR_DENIED                13ULL
#define GUNYAH_ERR_BUSY                  14ULL
#define GUNYAH_ERR_MSGQUEUE_EMPTY        0x3CULL /* 60 */
#define GUNYAH_ERR_MSGQUEUE_FULL         0x3DULL /* 61 */

typedef struct {
  UINT64  ApiInfo;
  UINT64  Flags0;
  UINT64  Flags1;
  UINT64  Flags2;
} GUNYAH_IDENTIFY_RESULT;

typedef struct {
  BOOLEAN  Found;
  UINT64   TxCapId;
  UINT64   RxCapId;
  UINT32   TxMsgSize;
  UINT32   RxMsgSize;
  UINT32   TxVirq;      /* GIC SPI number (e.g., 960 = 0x3c0), 0 if absent */
  UINT32   RxVirq;      /* GIC SPI number (e.g., 961 = 0x3c1), 0 if absent */
  UINT32   VmId;
  UINT32   FreeIrqStart; /* qcom,free-irq-start (e.g., 960 = 0x3c0), 0 if absent */
} GUNYAH_RM_DT_INFO;

/* =========================================================================
 * 3. Gunyah Resource Manager (RM) RPC Protocol
 * ========================================================================= */
#define GUNYAH_RM_API_VER_1              0x1U
#define GUNYAH_RM_HEADER_WORDS_2         0x2U
#define GUNYAH_RM_HDR_BYTE0_V1_W2        ((GUNYAH_RM_HEADER_WORDS_2 << 4) | GUNYAH_RM_API_VER_1)

#define GUNYAH_RM_MSG_TYPE_CONT          0U
#define GUNYAH_RM_MSG_TYPE_REQ           1U
#define GUNYAH_RM_MSG_TYPE_REPLY         2U
#define GUNYAH_RM_MSG_TYPE_NOTIF         3U

#define GUNYAH_RM_MAX_HDR_BYTES          8U
#define GUNYAH_RM_MAX_FRAG_PAYLOAD       (GUNYAH_MSGQ_MAX_MSG_SIZE - GUNYAH_RM_MAX_HDR_BYTES)

#define GUNYAH_RM_RPC_MEM_LEND              0x51000012U
#define GUNYAH_RM_RPC_MEM_SHARE             0x51000013U
#define GUNYAH_RM_RPC_MEM_RECLAIM           0x51000015U

#define GUNYAH_RM_RPC_VM_ALLOCATE           0x56000001U
#define GUNYAH_RM_RPC_VM_DEALLOCATE         0x56000002U
#define GUNYAH_RM_RPC_VM_RESET              0x56000006U
#define GUNYAH_RM_RPC_VM_CONFIG_IMAGE       0x56000009U
#define GUNYAH_RM_RPC_VM_INIT               0x5600000BU
#define GUNYAH_RM_RPC_VM_GET_ID             0x56000010U
#define GUNYAH_RM_RPC_VM_GET_HYP_RES_ALT    0x56000019U
#define GUNYAH_RM_RPC_VM_GET_HYP_RESOURCES  0x56000020U
#define GUNYAH_RM_RPC_VM_SET_ADDR_LAYOUT    0x56000034U

#define GUNYAH_VMID_SELF                    0x0000U
#define GUNYAH_VMID_INVAL                   0xFFFFU
#define GUNYAH_MEM_HANDLE_INVAL             0xFFFFFFFFU

#define GUNYAH_RM_VM_AUTH_NONE              0U
#define GUNYAH_RM_MEM_TYPE_NORMAL           0U
#define GUNYAH_RM_ACL_X                     1U
#define GUNYAH_RM_ACL_W                     2U
#define GUNYAH_RM_ACL_R                     4U
#define GUNYAH_RM_ACL_RW                    (GUNYAH_RM_ACL_R | GUNYAH_RM_ACL_W)
#define GUNYAH_RM_ACL_RWX                   7U
#define GUNYAH_RM_MEM_ACL_PERM_R            GUNYAH_RM_ACL_R
#define GUNYAH_RM_MEM_ACL_PERM_W            GUNYAH_RM_ACL_W
#define GUNYAH_RM_MEM_ACL_PERM_X            GUNYAH_RM_ACL_X
#define GUNYAH_RM_MEM_ACL_PERM_RW           GUNYAH_RM_ACL_RW
#define GUNYAH_RM_MEM_ACL_PERM_RWX          GUNYAH_RM_ACL_RWX
#define GUNYAH_RM_RES_TYPE_VCPU             4U
#define GUNYAH_RM_RANGE_ID_IMAGE            0U

/* SunP FDT[7] vdevice MEM_SHARE labels */
#define GUNYAH_VDEV_LABEL_VIRTIO_VSOCK      0x10U
#define GUNYAH_VDEV_LABEL_VIRTIO_BLK        0x11U
#define GUNYAH_VDEV_LABEL_SWIOTLB_SHM       0x12U

#define GUNYAH_PHASE0_STAGE_NONE            0U
#define GUNYAH_PHASE0_STAGE_DTB_VALID       1U
#define GUNYAH_PHASE0_STAGE_VM_ALLOCATED    2U
#define GUNYAH_PHASE0_STAGE_MEM_LENT        3U
#define GUNYAH_PHASE0_STAGE_IMAGE_CONFIGED  4U
#define GUNYAH_PHASE0_STAGE_VM_INITIALIZED  5U
#define GUNYAH_PHASE0_STAGE_CLEANED_UP      6U

/* Phase-0 (8-byte wfi stub) vs Phase-1 (trustedvm.b01 Linux 6.6.56 ARM64 Image) parcel layouts */
#define GUNYAH_RM_PAGE_SIZE                 0x00001000ULL /* 4 KiB (enforced by SM8750 rm.elf @ 0x42e94) */
#define GUNYAH_DTB_REGION_MIN_SIZE          0x00010000ULL /* 64 KiB (4 KiB-aligned + RM DTBO overlay headroom) */

#define GUNYAH_PHASE0_MIN_PARCEL_SIZE       0x00200000ULL /*  2 MiB */
#define GUNYAH_PHASE0_IMAGE_OFFSET          0x00000000ULL
#define GUNYAH_PHASE0_IMAGE_SIZE            0x00010000ULL /* 64 KiB stub window */
#define GUNYAH_PHASE0_DTB_OFFSET            0x00010000ULL /* 64 KiB */

#define GUNYAH_PHASE1_MIN_PARCEL_SIZE       0x04000000ULL /* 64 MiB (2 MiB-aligned) */
#define GUNYAH_PHASE1_IMAGE_OFFSET          0x00000000ULL
#define GUNYAH_PHASE1_DEFAULT_IMAGE_SIZE    0x00AB0000ULL /* trustedvm.b01 ARM64 Image.image_size */
#define GUNYAH_PHASE1_DTB_OFFSET            0x02000000ULL /* 32 MiB (trustedvm.mdt PHDR[2] paddr) */
#define GUNYAH_PHASE1_INITRD_OFFSET         0x02400000ULL /* 36 MiB (optional trustedvm.b03 CPIO) */

#define ARM64_LINUX_IMAGE_MAGIC             0x644D5241U   /* "ARM\x64" LE at offset +0x38 */
#define ARM64_LINUX_IMAGE_MIN_HEADER_SIZE   64U

typedef struct {
  UINT64  ImageOffset;
  UINT64  ImageSize;
  UINT64  DtbOffset;
  UINT64  MinParcelSize;
} NP05J_GUNYAH_GUEST_LAYOUT;

#pragma pack(push, 1)
typedef struct {
  UINT8   ApiVerHdrWords;
  UINT8   MsgTypeFragments;
  UINT16  SeqNum;
  UINT32  MsgId;
} GUNYAH_RM_RPC_HDR;

typedef struct {
  UINT16  Vmid;
  UINT16  Reserved;
} GUNYAH_RM_VMID_REQ_PAYLOAD;

typedef struct {
  UINT16  Vmid;
  UINT16  AuthMechanism; /* 0 = GUNYAH_RM_VM_AUTH_NONE */
  UINT32  MemHandle;
  UINT64  ImageOffset;
  UINT64  ImageSize;
  UINT64  DtbOffset;
  UINT64  DtbSize;
} GUNYAH_RM_VM_CONFIG_IMAGE_REQ; /* Exact 40 (0x28) bytes */

typedef struct {
  UINT16  Vmid;
  UINT16  Reserved;
  UINT32  RangeId;
  UINT64  RangeBase;
  UINT64  RangeSize;
} GUNYAH_RM_VM_SET_ADDR_LAYOUT_REQ; /* Exact 24 (0x18) bytes */

typedef struct {
  UINT32  MemHandle;
  UINT32  Flags;
} GUNYAH_RM_MEM_RECLAIM_REQ; /* Exact 8 bytes */

typedef struct {
  UINT8   MemType;
  UINT8   Reserved0;
  UINT8   Flags;
  UINT8   Reserved1;
  UINT32  Label;
} GUNYAH_RM_MEM_SHARE_HDR;

typedef struct {
  UINT16  Vmid;
  UINT8   Perms;
  UINT8   Reserved;
} GUNYAH_RM_ACL_ENTRY;

typedef GUNYAH_RM_ACL_ENTRY  GUNYAH_RM_MEM_ACL_ENTRY;

typedef struct {
  UINT64  IpaBase;
  UINT64  Size;
} GUNYAH_RM_SGL_ENTRY;

typedef GUNYAH_RM_SGL_ENTRY  GUNYAH_RM_MEM_SGL_ENTRY;

typedef struct {
  UINT8                    MemType;       /* +0x00: 0 = NORMAL */
  UINT8                    Reserved0;     /* +0x01: 0 */
  UINT8                    Flags;         /* +0x02: 0 */
  UINT8                    Reserved1;     /* +0x03: 0 */
  UINT32                   Label;         /* +0x04 */
  UINT32                   AclCount;      /* +0x08: 1 */
  GUNYAH_RM_MEM_ACL_ENTRY  Acl[1];        /* +0x0C: 4 B */
  UINT16                   SglCount;      /* +0x10: 1 */
  UINT16                   Reserved2;     /* +0x12: 0 */
  GUNYAH_RM_MEM_SGL_ENTRY  Sgl[1];        /* +0x14: 16 B */
  UINT16                   MemAttrCount;  /* +0x24: 0 */
  UINT16                   Reserved3;     /* +0x26: 0 */
} GUNYAH_RM_MEM_LEND_1ACL_1SGL_REQ; /* Exact 40 (0x28) bytes */

typedef struct {
  UINT8                    MemType;       /* +0x00: 0 = NORMAL */
  UINT8                    Reserved0;     /* +0x01: 0 */
  UINT8                    Flags;         /* +0x02: 0 */
  UINT8                    Reserved1;     /* +0x03: 0 */
  UINT32                   Label;         /* +0x04 */
  UINT32                   AclCount;      /* +0x08: 2 */
  GUNYAH_RM_MEM_ACL_ENTRY  Acl[2];        /* +0x0C: 8 B */
  UINT16                   SglCount;      /* +0x14: 1 */
  UINT16                   Reserved2;     /* +0x16: 0 */
  GUNYAH_RM_MEM_SGL_ENTRY  Sgl[1];        /* +0x18: 16 B */
  UINT16                   MemAttrCount;  /* +0x28: 0 */
  UINT16                   Reserved3;     /* +0x2A: 0 */
} GUNYAH_RM_MEM_SHARE_2ACL_1SGL_REQ; /* Exact 44 (0x2C) bytes */

typedef struct {
  UINT8   ResType;
  UINT8   Reserved0;
  UINT16  PartnerVmid;
  UINT32  ResourceHandle;
  UINT32  ResourceLabel;
  UINT32  CapIdLow;
  UINT32  CapIdHigh;
  UINT32  VirqHandle;
  UINT32  VirqNum;
  UINT64  Base;
  UINT64  Size;
} GUNYAH_RM_HYP_RESOURCE_ENTRY; /* Exact 44 (0x2c) bytes — matches SM8750 rsc_mgr.h */

typedef struct {
  UINT32  Magic;            /* "GP0R" (0x52305047) */
  UINT32  Version;          /* 1 */
  UINT32  StageReached;     /* GUNYAH_PHASE0_STAGE_* */
  UINT16  AllocatedVmid;    /* Dynamic VMID from VM_ALLOCATE */
  UINT16  TryVmInit;        /* 1 if VM_INIT was attempted */
  UINT32  MemHandle;        /* Parcel handle from MEM_LEND */
  UINT32  LastMsgId;        /* Last RM RPC MsgId issued */
  INT32   LastRmErr;        /* RM error code at failure (0 on full pass) */
  INT32   ResetRmErr;       /* Cleanup VM_RESET status (0 if not needed or OK) */
  INT32   ReclaimRmErr;     /* Cleanup MEM_RECLAIM status */
  INT32   DeallocRmErr;     /* Cleanup VM_DEALLOCATE status */
  UINT64  ParcelPa;         /* 2 MiB-aligned guest parcel PA */
  UINT64  ParcelSize;       /* Guest parcel byte length */
  UINT32  DtbSize;          /* Embedded SunP Phase-0 DTB size */
  UINT32  MemReclaimedOk;   /* 1 if pages safely returned to HLOS */
} NP05J_GUNYAH_PHASE0_RESULT; /* Exact 64 (0x40) bytes */
#define NP05J_GUNYAH_PHASE0_RESULT_MAGIC  0x52305047U /* "GP0R" LE */
#pragma pack(pop)

#ifdef NP05J_HOST_TEST
  _Static_assert (sizeof (GUNYAH_RM_VM_CONFIG_IMAGE_REQ) == 40, "VM_CONFIG_IMAGE req must be 40 bytes");
  _Static_assert (sizeof (GUNYAH_RM_VM_SET_ADDR_LAYOUT_REQ) == 24, "VM_SET_ADDR_LAYOUT req must be 24 bytes");
  _Static_assert (sizeof (GUNYAH_RM_MEM_RECLAIM_REQ) == 8, "MEM_RECLAIM req must be 8 bytes");
  _Static_assert (sizeof (GUNYAH_RM_MEM_LEND_1ACL_1SGL_REQ) == 40, "MEM_LEND(1ACL,1SGL) req must be 40 bytes");
  _Static_assert (sizeof (GUNYAH_RM_MEM_SHARE_2ACL_1SGL_REQ) == 44, "MEM_SHARE(2ACL,1SGL) req must be 44 bytes");
  _Static_assert (sizeof (GUNYAH_RM_HYP_RESOURCE_ENTRY) == 44, "HYP_RESOURCE_ENTRY must be 44 bytes");
  _Static_assert (sizeof (NP05J_GUNYAH_PHASE0_RESULT) == 64, "PHASE0_RESULT must be 64 bytes");
#endif

/* HVC64 Assembly Primitives (GunyahHcall.S) */
VOID
EFIAPI
GunyahHcallIdentify (
  OUT GUNYAH_IDENTIFY_RESULT  *Out
  );

UINT64
EFIAPI
GunyahHcallMsgqSend (
  IN  UINT64       TxCapId,
  IN  UINT64       Size,
  IN  CONST VOID  *Buf,
  IN  UINT32       SendFlags,
  OUT UINT64      *NotFull OPTIONAL
  );

UINT64
EFIAPI
GunyahHcallMsgqRecv (
  IN  UINT64   RxCapId,
  OUT VOID    *Buf,
  IN  UINT64   MaxSize,
  OUT UINT64  *RecvSize OPTIONAL,
  OUT UINT64  *NotEmpty OPTIONAL
  );

UINT64
EFIAPI
GunyahHcallDoorbellSend (
  IN  UINT64   CapId,
  IN  UINT64   FlagsMask,
  OUT UINT64  *OldFlags OPTIONAL
  );

typedef VOID *
(EFIAPI *GUNYAH_RESERVE_ALLOC_FN)(
  IN UINTN  SizeBytes,
  IN VOID  *Context OPTIONAL
  );

/* Pure-C & v3 Lifecycle Helpers */
EFI_STATUS
GunyahFdtFindRmNode (
  IN  CONST VOID         *Fdt,
  IN  UINT32              MaxBufSize,
  OUT GUNYAH_RM_DT_INFO  *Out
  );

EFI_STATUS
GunyahPreserveFdtBuffer (
  IN OUT NP05J_FDT_HANDOFF_HEADER  *NfdtHdr,
  IN     CONST VOID                *SrcFdt OPTIONAL,
  IN     GUNYAH_RESERVE_ALLOC_FN    AllocFn,
  IN     VOID                      *AllocCtx OPTIONAL,
  OUT    UINT64                    *OutOriginalPa OPTIONAL,
  OUT    VOID                     **OutPreservedPtr OPTIONAL,
  OUT    UINT32                    *OutPreservedSize OPTIONAL
  );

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
  );

BOOLEAN
GunyahEnsureGlobalSyncFromMailbox (
  IN OUT NP05J_HYP_TELEMETRY  *Mailbox,
  IN     UINT32                CurEl,
  OUT    NP05J_HYP_TELEMETRY  *OutTelemetry,
  OUT    BOOLEAN              *UsedSmcFallback OPTIONAL
  );

EFI_STATUS
EFIAPI
GunyahRmSendRpc (
  IN  UINT32       MsgId,
  IN  CONST VOID  *ReqPayload OPTIONAL,
  IN  UINTN        ReqPayloadSize,
  OUT INT32       *OutRmError OPTIONAL,
  OUT VOID        *RespPayload OPTIONAL,
  IN OUT UINTN    *RespPayloadSize OPTIONAL
  );

UINT32
EFIAPI
GunyahRmDrainRxQueue (
  VOID
  );

BOOLEAN
GunyahValidateSunpGuestDtb (
  IN  CONST VOID  *Dtb,
  IN  UINT32       DtbSize
  );

BOOLEAN
GunyahFdtGetChosenBootargs (
  IN  CONST VOID  *Dtb,
  IN  UINT32       DtbSize,
  OUT CHAR8       *OutBuf,
  IN  UINTN        OutBufSize
  );

BOOLEAN
GunyahValidateArm64KernelImage (
  IN  CONST VOID  *ImageBuf,
  IN  UINTN        ImageBufSize,
  OUT UINT64      *OutTextOffset OPTIONAL,
  OUT UINT64      *OutImageSize OPTIONAL,
  OUT UINT64      *OutFlags OPTIONAL
  );

EFI_STATUS
EFIAPI
GunyahRmSmokeVmGetId (
  OUT INT32   *OutRmErr,
  OUT UINT16  *OutQueriedVmid OPTIONAL
  );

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
  );

EFI_STATUS
EFIAPI
GunyahRmRunPhase0Wsl2SmokeTest (
  IN  CONST VOID                  *GuestDtb OPTIONAL,
  IN  UINT32                       GuestDtbSize,
  IN  UINT64                       ParcelPa,
  IN  UINT64                       ParcelSize,
  IN  BOOLEAN                      TryVmInit,
  OUT NP05J_GUNYAH_PHASE0_RESULT  *OutResult
  );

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
  );

/* =========================================================================
 * 4. Published DXE Protocol: gNp05jGunyahRmProtocolGuid (v3.0)
 * ========================================================================= */
/* {4E503035-4A47-554E-5941-48524D445845} */
#define NP05J_GUNYAH_RM_PROTOCOL_GUID \
  { 0x4E503035U, 0x4A47U, 0x554EU, { 0x59U, 0x41U, 0x48U, 0x52U, 0x4DU, 0x44U, 0x58U, 0x45U } }

#ifndef NP05J_HOST_TEST
extern EFI_GUID  gNp05jGunyahRmProtocolGuid;
#endif

typedef struct _NP05J_GUNYAH_RM_PROTOCOL NP05J_GUNYAH_RM_PROTOCOL;

typedef
EFI_STATUS
(EFIAPI *NP05J_GUNYAH_IDENTIFY)(
  IN  NP05J_GUNYAH_RM_PROTOCOL  *This,
  OUT GUNYAH_IDENTIFY_RESULT    *Identify
  );

typedef
EFI_STATUS
(EFIAPI *NP05J_GUNYAH_GET_TELEMETRY)(
  IN  NP05J_GUNYAH_RM_PROTOCOL  *This,
  OUT NP05J_HYP_TELEMETRY       *Telemetry
  );

typedef
EFI_STATUS
(EFIAPI *NP05J_GUNYAH_GET_RM_DT_INFO)(
  IN  NP05J_GUNYAH_RM_PROTOCOL  *This,
  OUT GUNYAH_RM_DT_INFO         *DtInfo
  );

typedef
EFI_STATUS
(EFIAPI *NP05J_GUNYAH_SEND_RPC)(
  IN     NP05J_GUNYAH_RM_PROTOCOL  *This,
  IN     UINT32                     MsgId,
  IN     CONST VOID                *ReqPayload OPTIONAL,
  IN     UINTN                      ReqPayloadSize,
  OUT    INT32                     *OutRmError OPTIONAL,
  OUT    VOID                      *RespPayload OPTIONAL,
  IN OUT UINTN                     *RespPayloadSize OPTIONAL
  );

typedef
EFI_STATUS
(EFIAPI *NP05J_GUNYAH_VM_GET_ID)(
  IN  NP05J_GUNYAH_RM_PROTOCOL  *This,
  IN  UINT16                     Vmid,
  OUT VOID                      *RespBuf,
  IN OUT UINTN                  *RespBufSize,
  OUT INT32                     *OutRmError OPTIONAL
  );

typedef
EFI_STATUS
(EFIAPI *NP05J_GUNYAH_VM_GET_HYP_RESOURCES)(
  IN  NP05J_GUNYAH_RM_PROTOCOL       *This,
  IN  UINT16                          Vmid,
  OUT GUNYAH_RM_HYP_RESOURCE_ENTRY   *Entries,
  IN OUT UINTN                       *EntryCount,
  OUT INT32                          *OutRmError OPTIONAL
  );

typedef
EFI_STATUS
(EFIAPI *NP05J_GUNYAH_GET_EL2_HANDOFF)(
  IN  NP05J_GUNYAH_RM_PROTOCOL  *This,
  OUT NP05J_GUNYAH_EL2_HANDOFF  *Handoff
  );

typedef
EFI_STATUS
(EFIAPI *NP05J_GUNYAH_RUN_PHASE0_WSL2)(
  IN  NP05J_GUNYAH_RM_PROTOCOL    *This,
  IN  BOOLEAN                      TryVmInit,
  OUT NP05J_GUNYAH_PHASE0_RESULT  *OutResult
  );

typedef
EFI_STATUS
(EFIAPI *NP05J_GUNYAH_RUN_PHASE1_WSL2)(
  IN  NP05J_GUNYAH_RM_PROTOCOL    *This,
  IN  CONST VOID                  *KernelImage,
  IN  UINTN                        KernelImageSize,
  IN  BOOLEAN                      TryVmInit,
  OUT NP05J_GUNYAH_PHASE0_RESULT  *OutResult
  );

struct _NP05J_GUNYAH_RM_PROTOCOL {
  UINT32                            Revision;            /* 0x00030002U */
  BOOLEAN                           IsGunyahActive;
  NP05J_GUNYAH_IDENTIFY             Identify;
  NP05J_GUNYAH_GET_TELEMETRY        GetHypTelemetry;
  NP05J_GUNYAH_GET_RM_DT_INFO       GetRmDtInfo;
  NP05J_GUNYAH_SEND_RPC             SendRpc;
  NP05J_GUNYAH_VM_GET_ID            VmGetId;
  NP05J_GUNYAH_VM_GET_HYP_RESOURCES VmGetHypResources;
  NP05J_GUNYAH_GET_EL2_HANDOFF      GetEl2Handoff;       /* Added in v3.0 */
  NP05J_GUNYAH_RUN_PHASE0_WSL2      RunPhase0Wsl2Smoke;  /* Added in v3.1 */
  NP05J_GUNYAH_RUN_PHASE1_WSL2      RunPhase1Wsl2Config; /* Added in v3.2 */
};

#endif /* GUNYAH_RM_DXE_H_ */
