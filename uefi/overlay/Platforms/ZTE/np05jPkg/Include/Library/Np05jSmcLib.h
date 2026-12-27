/** @file
  Np05jSmcLib.h — Unified, Audited SMCCC v1.2 / Qualcomm SCM Helper Library
  for nubia REDMAGIC Astra (NP05J / Qualcomm SM8750P EL1 under Gunyah).

  Modeled on official Glymur (SC8480XP) ScmDxe.efi SMC discipline:
    1. Enforce x7 = 0 (SMCCC v1.2 Client ID / session hygiene) & zero unused Arg8..Arg17
       before EVERY `smc #0` (including every retry iteration).
    2. Bounded retry loop (default max 64 retries) on Qualcomm QSEE_SMC_INTERRUPTED
       ((INT32)Arg0 > 0) for Qualcomm SiP/HYP calls — eliminates Glymur's unbounded loop
       hang risk while keeping PSCI Fast Calls strictly single-shot (never retrying on
       positive PSCI_FEATURES / PSCI_VERSION return values).
    3. Explicit `dsb sy; isb` memory/instruction barriers and PA-buffer cache maintenance
       (WriteBack / WriteBackInvalidate before SMC, optional Invalidate after SMC).
    4. Compile-time (`NP05J_SMC_STATIC_ASSERT_ALLOWED`) AND runtime (`Np05jSmcIsDenied`)
       deny-list blocking XPU/EL2/QFPROM/raw-DLOAD/TZ-lockout/L1-blocklist traps
       (`*3000922`, `0x02000101`, `0x02000108`, `0x02000121`, `0x02000501/502`,
       `0x02000801..803`, `0x02000C01..C05`, `0x02001902/1905`, `0x02001C01/1C02/1C06`,
       `0x0200FD4D`).
    5. ARM DEN0098 Firmware TRNG v1.0 SMCCC v1.2 single-shot wrappers (`0x84000050..53`,
       `0xC4000053`, up to 192 bits/call via Gunyah EL2 `CD_BTIMM.BIN @ 0x0477b0`).
    6. Canonical QCOM_SCM_PROTOCOL (`77ED108D-8524-4B8B-9D2E-34987AECB9C1`) wrappers
       (`Np05jScmSipSysCall`, `Np05jScmHypAssign`) eliminating duplicate protocol structs
       across GunyahRmDxe, Np05jUsbCTypeCDxe, and Np05jFastbootDxe.

  Supports both EDK2 AARCH64 builds and Linux host unit tests (-DNP05J_HOST_TEST).

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#ifndef NP05J_SMC_LIB_H_
#define NP05J_SMC_LIB_H_

#ifdef NP05J_HOST_TEST
  #include <stdint.h>
  #include <stddef.h>
  #include <stdbool.h>
  #ifndef STATIC
    #define STATIC static
  #endif
  #ifndef UINT8
    typedef uint8_t   UINT8;
    typedef uint16_t  UINT16;
    typedef uint32_t  UINT32;
    typedef uint64_t  UINT64;
    typedef int32_t   INT32;
    typedef int64_t   INT64;
    typedef size_t    UINTN;
    typedef intptr_t  INTN;
    typedef bool      BOOLEAN;
    typedef uint64_t  EFI_STATUS;
    #define VOID      void
    #define CONST     const
    #define IN
    #define OUT
    #define OPTIONAL
    #define EFIAPI
    #ifndef TRUE
      #define TRUE    true
      #define FALSE   false
    #endif
    #define EFI_SUCCESS             0ULL
    #define EFI_INVALID_PARAMETER   2ULL
    #define EFI_UNSUPPORTED         3ULL
    #define EFI_BUFFER_TOO_SMALL    5ULL
    #define EFI_NOT_READY           6ULL
    #define EFI_DEVICE_ERROR        7ULL
    #define EFI_OUT_OF_RESOURCES    9ULL
    #define EFI_NOT_FOUND           14ULL
    #define EFI_ACCESS_DENIED       15ULL
    #define EFI_TIMEOUT             18ULL
    #define EFI_ERROR(s)            ((s) != EFI_SUCCESS)
  #endif
  typedef struct {
    UINTN  Arg0;
    UINTN  Arg1;
    UINTN  Arg2;
    UINTN  Arg3;
    UINTN  Arg4;
    UINTN  Arg5;
    UINTN  Arg6;
    UINTN  Arg7;
    UINTN  Arg8;
    UINTN  Arg9;
    UINTN  Arg10;
    UINTN  Arg11;
    UINTN  Arg12;
    UINTN  Arg13;
    UINTN  Arg14;
    UINTN  Arg15;
    UINTN  Arg16;
    UINTN  Arg17;
  } ARM_SMC_ARGS;
#else
  #include <Uefi.h>
  #include <Library/ArmSmcLib.h>
#endif

/* ============================================================================
 * 1. Retry Cap, Call Flags & Cache Maintenance Flags
 * ============================================================================ */
#define NP05J_SMC_DEFAULT_MAX_RETRIES     64U

#define NP05J_SMC_FLAG_NONE               0U
#define NP05J_SMC_FLAG_BARRIER            (1U << 0) /* dsb sy; isb before & after SMC */
#define NP05J_SMC_FLAG_RETRY_INTERRUPTED  (1U << 1) /* Retry while (INT32)Arg0 > 0 */
#define NP05J_SMC_FLAG_ZERO_UNUSED_REGS   (1U << 2) /* Zero Arg8..Arg17 (Arg7 ALWAYS 0) */

#define NP05J_SMC_FLAG_QCOM_DEFAULT       (NP05J_SMC_FLAG_BARRIER | \
                                           NP05J_SMC_FLAG_RETRY_INTERRUPTED | \
                                           NP05J_SMC_FLAG_ZERO_UNUSED_REGS)
#define NP05J_SMC_FLAG_PSCI_DEFAULT       (NP05J_SMC_FLAG_BARRIER | \
                                           NP05J_SMC_FLAG_ZERO_UNUSED_REGS)

#define NP05J_SMC_CACHE_NONE              0U
#define NP05J_SMC_CACHE_WB_BEFORE         (1U << 0) /* WriteBackDataCacheRange before SMC */
#define NP05J_SMC_CACHE_WBINV_BEFORE      (1U << 1) /* WriteBackInvalidateDataCacheRange before SMC */
#define NP05J_SMC_CACHE_INV_AFTER         (1U << 2) /* InvalidateDataCacheRange after SMC */

/* ============================================================================
 * 2. Sanctioned SM8750 NP05J SMC / SCM IDs & Deny-List Macros
 * ============================================================================ */
#define NP05J_SMC_PSCI_FEATURES           0x8400000AULL
#define NP05J_SMC_PSCI_SYSTEM_OFF         0x84000008ULL
#define NP05J_SMC_PSCI_SYSTEM_RESET       0x84000009ULL
#define NP05J_SMC_PSCI_SYSTEM_RESET2      0x84000012ULL
#define NP05J_PSCI_RESET2_VENDOR_EDL      0x80000001ULL

/* ARM DEN0098 Firmware TRNG v1.0 (Observed in retail CD_BTIMM.BIN @ 0x0477b0 -> 0x047950):
 *   - Single-shot SMCCC Fast Calls (MUST use NP05J_SMC_FLAG_PSCI_DEFAULT, x7 = 0).
 *   - Gunyah EL2 enforces a per-window rate limit at 0x047994..0x0479dc:
 *     4 RND calls per 0x9AAFE CNTPCT ticks (~33 ms @ 19.2 MHz), returning -3 (NO_ENTROPY). */
#define NP05J_SMC_TRNG_VERSION            0x84000050ULL
#define NP05J_SMC_TRNG_FEATURES           0x84000051ULL
#define NP05J_SMC_TRNG_GET_UUID           0x84000052ULL
#define NP05J_SMC_TRNG_RND32              0x84000053ULL
#define NP05J_SMC_TRNG_RND64              0xC4000053ULL

#define NP05J_TRNG_MAX_BITS_32            96U
#define NP05J_TRNG_MAX_BITS_64            192U
#define NP05J_TRNG_MIN_VERSION_1_0        0x00010000U

#define NP05J_TRNG_STATUS_SUCCESS         0
#define NP05J_TRNG_STATUS_NOT_SUPPORTED   (-1)
#define NP05J_TRNG_STATUS_INVALID_PARAM   (-2)
#define NP05J_TRNG_STATUS_NO_ENTROPY      (-3)

#define NP05J_SCM_INFO_IS_SVC_AVAILABLE_ID 0x02000601U /* wire SMC64 0x42000601, ParamId 0x1 (read-only) */
#define NP05J_SCM_INFO_IS_SVC_PARAM_ID     0x00000001U
/* NO-GO on retail NP05J (Observed tz.img @ 0x15723038): arg2==1 sets one-way TZ SMC lockout
 * (0x157e7590=1) rejecting all non-0x02xx TZ SMCs until cold reset. Hard-blocked as Arg0 in
 * NP05J_SMC_IS_DENIED_CONST; permitted ONLY as read-only Arg2 query target for 0x42000601. */
#define NP05J_SCM_HYP_EXIT_EL2_ID          0x02000121U
#define NP05J_SCM_HYP_GET_BOOT_INFO_ID     0x02000609U /* wire SMC64 0x42000609 */
#define NP05J_SCM_MEM_PROT_ASSIGN_ID      0x02000C16U /* wire SMC64 0x42000C16 */
#define NP05J_SCM_MEM_PROT_PARAM_ID       0x00001117U

#define NP05J_SCM_VMID_HLOS               3U
#define NP05J_SCM_VMID_CDSP               0x1EU
#define NP05J_SCM_PERM_R                  4U
#define NP05J_SCM_PERM_W                  2U
#define NP05J_SCM_PERM_RW                 6U

/* Known EL2/XPU/TZ/QFPROM-dangerous & Gunyah-blocked SMCs denied at compile & run time:
 *   - *3000922 (0x03/0x43/0x83/0xC3) : non-manifest EL2 hyp/XPU/EDL trap
 *   - *2000101                       : TZ_MILESTONE_SET (premature TZ lockdown)
 *   - *2000108                       : TZ_SYS_CALL_DLOAD_MODE (raw legacy DLOAD cookie)
 *   - *2000121                       : One-way TZ SMC lockout (tz.img @ 0x15723038: arg2==1
 *                                      locks out all non-0x02xx TZ SMCs until cold reset)
 *   - *2000501 / *2000502            : TZ_IO_ACCESS_READ / WRITE (raw secure MMIO poke -> SEA)
 *   - *2000801..*2000803             : QFPROM fuse read/write/blow (strictly forbidden)
 *   - *2000C01..*2000C05             : Legacy TZ_PROTECT_MEMORY / XPU DDR lock
 *   - *2001902 / *2001905            : Gunyah L1 blocklist (CD_BTIMM.BIN @ 0x04f478 -> -1; KP/QRKS)
 *   - *2001C01 / *2001C02            : Gunyah L1 blocklist (CD_BTIMM.BIN @ 0x04f478 -> -1; HYP internal)
 *   - *2001C06                       : TZ HYP-only restricted (tz.img @ 0x156bf488, class 4 -> -0x7fffffff)
 *   - *200FD4D                       : Gunyah L1 blocklist (CD_BTIMM.BIN @ 0x04f478 -> -1; HYP internal)
 *
 * IMPORTANT NON-SMMU / NON-VM-API WARNINGS (Observed in CD_BTIMM.BIN & tz.img Deep Dives):
 *   - 0x02001801..0x0200180A are CameraSS & CAMNOC QoS (hyp_camera_ss_ops_t @ 0x0024b708),
 *     NOT SMMU v2 APIs! Never invoke them from qciommu8750, qcsmmu8750, Np05jHalIommuDxe, or Np05jSmmuv2.
 *   - 0x02001901..0x02001909 are Linux Kernel Protection (KP / QRKS, .head.text), NOT generic
 *     VM memory APIs (1902/1905 blocked at Gunyah L1; 1904/1906 return -1). Never invoke from Windows/UEFI.
 *   - 0x42002001 (SPU0) does not exist in retail CD_BTIMM.BIN or tz.img (keep SPOK=0x00 in DSDT).
 *
 * Masking off bits [31:30] (Fast/Yielding & SMC32/SMC64) catches all encoding variants
 * of Qualcomm SiP (OEN = 0x02) and OEM (OEN = 0x03). */
#define NP05J_SMC_SIP_BASE_ID(Id)         ((UINT32)((UINT64)(Id) & 0x3FFFFFFFULL))

#define NP05J_SMC_IS_DENIED_CONST(Id)     ( \
  ((UINT64)(Id) == 0ULL) || \
  (((UINT64)(Id) & ~0xFFFFFFFFULL) != 0ULL) || \
  (NP05J_SMC_SIP_BASE_ID (Id) == 0x03000922U) || \
  (NP05J_SMC_SIP_BASE_ID (Id) == 0x02000101U) || \
  (NP05J_SMC_SIP_BASE_ID (Id) == 0x02000108U) || \
  (NP05J_SMC_SIP_BASE_ID (Id) == 0x02000121U) || \
  (NP05J_SMC_SIP_BASE_ID (Id) == 0x02000501U) || \
  (NP05J_SMC_SIP_BASE_ID (Id) == 0x02000502U) || \
  ((NP05J_SMC_SIP_BASE_ID (Id) >= 0x02000801U) && (NP05J_SMC_SIP_BASE_ID (Id) <= 0x02000803U)) || \
  ((NP05J_SMC_SIP_BASE_ID (Id) >= 0x02000C01U) && (NP05J_SMC_SIP_BASE_ID (Id) <= 0x02000C05U)) || \
  (NP05J_SMC_SIP_BASE_ID (Id) == 0x02001902U) || \
  (NP05J_SMC_SIP_BASE_ID (Id) == 0x02001905U) || \
  (NP05J_SMC_SIP_BASE_ID (Id) == 0x02001C01U) || \
  (NP05J_SMC_SIP_BASE_ID (Id) == 0x02001C02U) || \
  (NP05J_SMC_SIP_BASE_ID (Id) == 0x02001C06U) || \
  (NP05J_SMC_SIP_BASE_ID (Id) == 0x0200FD4DU) \
  )

#if defined (__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
  #define NP05J_SMC_STATIC_ASSERT_ALLOWED(Id) \
    _Static_assert (!NP05J_SMC_IS_DENIED_CONST (Id), "SMC ID is on NP05J EL1/EL2 deny-list!")
#else
  #define NP05J_SMC_STATIC_ASSERT_ALLOWED(Id) \
    typedef char Np05jSmcAssert_##__LINE__[(NP05J_SMC_IS_DENIED_CONST (Id)) ? -1 : 1]
#endif

/* ============================================================================
 * 3. Core SMC APIs (BASE / Zero-BootServices — safe everywhere)
 * ============================================================================ */

/**
  Return TRUE if SmcId is on the NP05J defensive EL1/EL2/TZ deny-list.
**/
BOOLEAN
EFIAPI
Np05jSmcIsDenied (
  IN UINT64  SmcId
  );

/**
  Execute a guarded SMCCC v1.2 SMC call with deny-list validation, forced x7 = 0,
  optional dsb sy; isb barriers, and optional bounded retry on (INT32)Arg0 > 0.

  @param[in,out] Args        SMC register packet (Arg0..Arg17).
  @param[in]     Flags       Bitmask of NP05J_SMC_FLAG_*.
  @param[in]     MaxRetries  Retry cap when NP05J_SMC_FLAG_RETRY_INTERRUPTED is set
                             (0 uses NP05J_SMC_DEFAULT_MAX_RETRIES = 64).
  @param[out]    OutRetries  Optional count of interrupted retries performed.

  @retval EFI_SUCCESS            SMC completed without hitting deny-list or retry cap.
  @retval EFI_INVALID_PARAMETER  Args is NULL.
  @retval EFI_ACCESS_DENIED      Args->Arg0 is on the NP05J deny-list (Args->Arg0 set to -1).
  @retval EFI_TIMEOUT            QSEE_SMC_INTERRUPTED persisted beyond MaxRetries.
**/
EFI_STATUS
EFIAPI
Np05jSmcCallEx (
  IN OUT ARM_SMC_ARGS  *Args,
  IN     UINT32         Flags,
  IN     UINT32         MaxRetries,
  OUT    UINT32        *OutRetries OPTIONAL
  );

/**
  Execute a Qualcomm SiP / HYP SMC call using Glymur ScmDxe discipline:
  deny-list check + forced x7=0 + Arg8..17=0 + dsb sy; isb + bounded retry (max 64)
  on (INT32)Arg0 > 0.
**/
EFI_STATUS
EFIAPI
Np05jSmcCallQcom (
  IN OUT ARM_SMC_ARGS  *Args,
  OUT    UINT32        *OutRetries OPTIONAL
  );

/**
  Execute a single-shot ARM PSCI Fast Call (deny-list check + forced x7=0 +
  Arg8..17=0 + dsb sy; isb; never retries positive PSCI feature bitmasks).
**/
EFI_STATUS
EFIAPI
Np05jSmcCallPsci (
  IN OUT ARM_SMC_ARGS  *Args
  );

/**
  Execute a guarded SMC call with PA-passed shared buffer cache maintenance.
  Performs requested WriteBack / WriteBackInvalidate + barrier before SMC,
  and optional Invalidate + barrier after SMC.
**/
EFI_STATUS
EFIAPI
Np05jSmcCallWithBuffer (
  IN OUT ARM_SMC_ARGS  *Args,
  IN     UINT32         Flags,
  IN     VOID          *Buffer OPTIONAL,
  IN     UINTN          BufferSize,
  IN     UINT32         CacheOps,
  OUT    UINT32        *OutRetries OPTIONAL
  );

/* ============================================================================
 * 3b. ARM DEN0098 Firmware TRNG v1.0 Single-Shot Helpers (BASE / Zero-BS)
 * ============================================================================ */

/**
  Query ARM TRNG firmware interface version (SMC 0x84000050, single-shot, x7=0).
  On retail NP05J Gunyah EL2 (CD_BTIMM.BIN @ 0x0477b0), returns 0x00010000 (v1.0).
**/
EFI_STATUS
EFIAPI
Np05jSmcTrngVersion (
  OUT UINT32  *OutVersion
  );

/**
  Query ARM TRNG feature support (SMC 0x84000051, single-shot, x7=0).
  Returns EFI_SUCCESS when firmware reports TrngFuncId is supported (x0 >= 0),
  EFI_UNSUPPORTED when firmware returns TRNG_NOT_SUPPORTED (-1).
**/
EFI_STATUS
EFIAPI
Np05jSmcTrngFeatures (
  IN  UINT32   TrngFuncId,
  OUT INT32   *OutStatus OPTIONAL
  );

/**
  Query 128-bit ARM TRNG backend UUID (SMC 0x84000052, single-shot, x7=0).
  Writes x0..x3 into OutUuid[0..3].
**/
EFI_STATUS
EFIAPI
Np05jSmcTrngGetUuid (
  OUT UINT32  OutUuid[4]
  );

/**
  Request 1..96 bits of hardware entropy via TRNG_RND32 (SMC 0x84000053, single-shot, x7=0).
  Per ARM DEN0098 and retail CD_BTIMM.BIN @ 0x047b84, lowest-order entropy words are placed
  in Out[0] (from x3), Out[1] (from x2), and highest-order in Out[2] (from x1).
**/
EFI_STATUS
EFIAPI
Np05jSmcTrngRnd32 (
  IN  UINT32  Bits,
  OUT UINT32  Out[3]
  );

/**
  Request 1..192 bits of hardware entropy via TRNG_RND64 (SMC 0xC4000053, single-shot, x7=0).
  Per ARM DEN0098 and retail CD_BTIMM.BIN @ 0x047b84, lowest-order entropy qwords are placed
  in Out[0] (from x3), Out[1] (from x2), and highest-order in Out[2] (from x1).
  Returns EFI_NOT_READY if Gunyah EL2 returns TRNG_NO_ENTROPY (-3).
**/
EFI_STATUS
EFIAPI
Np05jSmcTrngRnd64 (
  IN  UINTN   Bits,
  OUT UINT64  Out[3]
  );

/* ============================================================================
 * 4. Canonical QCOM_SCM_PROTOCOL Helpers (DXE Boot-Time)
 * ============================================================================ */

#pragma pack(push, 1)
typedef struct {
  UINT64  Addr;
  UINT64  Size;
} NP05J_SCM_HYP_IPA_INFO;

typedef struct {
  UINT32  Vmid;
  UINT32  Perm;
  UINT64  Ctx;
  UINT64  CtxSize;
} NP05J_SCM_DEST_VM_PERM;
#pragma pack(pop)

#ifndef NP05J_HOST_TEST

typedef struct _NP05J_QCOM_SCM_PROTOCOL NP05J_QCOM_SCM_PROTOCOL;

typedef EFI_STATUS (EFIAPI *NP05J_SCM_SIP_SYS_CALL) (
  IN  NP05J_QCOM_SCM_PROTOCOL  *This,
  IN  UINT32                    SmcId,
  IN  UINT32                    ParamId,
  IN  UINT64                    Parameters[10],
  OUT UINT64                    Results[4]
  );

struct _NP05J_QCOM_SCM_PROTOCOL {
  UINT64                  Revision;       /* +0x00 */
  VOID                   *Slot1_6[6];     /* +0x08..+0x30 */
  NP05J_SCM_SIP_SYS_CALL  ScmSipSysCall;  /* +0x38 slot[7] (ScmDxeCompat/RmVmDxe verified) */
};

/**
  Return TRUE if Qualcomm QCOM_SCM_PROTOCOL (77ED108D-...) is installed with a valid
  ScmSipSysCall pointer.
**/
BOOLEAN
EFIAPI
Np05jScmIsAvailable (
  VOID
  );

/**
  Invoke QCOM_SCM_PROTOCOL->ScmSipSysCall after enforcing Np05jSmcIsDenied(SmcId)
  and explicit memory barriers.
**/
EFI_STATUS
EFIAPI
Np05jScmSipSysCall (
  IN  UINT32        SmcId,
  IN  UINT32        ParamId,
  IN  CONST UINT64  Parameters[10] OPTIONAL,
  OUT UINT64        Results[4] OPTIONAL
  );

/**
  Perform a validated, cacheline-isolated TZ_MEM_PROTECT_ASSIGN_ID (0x02000C16 /
  ParamId 0x1117) via QCOM_SCM_PROTOCOL.
  Validates 4K alignment, [0x80000000, 64 GiB) PA bounds, strictly ascending DstVms
  VMIDs, allocates an aligned 4 KiB descriptor page, performs WriteBackInvalidate +
  dsb sy; isb, invokes ScmSipSysCall, and frees the descriptor page.
**/
EFI_STATUS
EFIAPI
Np05jScmHypAssign (
  IN  UINT64                         BasePa,
  IN  UINT64                         Size,
  IN  CONST UINT32                  *SrcVms,
  IN  UINT32                         SrcCount,
  IN  CONST NP05J_SCM_DEST_VM_PERM  *DstVms,
  IN  UINT32                         DstCount,
  OUT UINT64                        *OutR0 OPTIONAL,
  OUT UINT64                        *OutR1 OPTIONAL
  );

#else /* NP05J_HOST_TEST hooks */

typedef VOID (*NP05J_SMC_HOST_HANDLER) (
  IN OUT ARM_SMC_ARGS  *Args,
  IN     VOID          *Context
  );

typedef struct {
  UINT32  WbBeforeCount;
  UINT32  WbInvBeforeCount;
  UINT32  InvAfterCount;
  UINT32  BarrierCount;
  UINT32  SmcInvokeCount;
  VOID   *LastBuf;
  UINTN   LastBufSize;
} NP05J_SMC_HOST_STATS;

VOID
Np05jSmcHostSetHandler (
  IN NP05J_SMC_HOST_HANDLER  Handler,
  IN VOID                   *Context
  );

VOID
Np05jSmcHostResetStats (
  VOID
  );

CONST NP05J_SMC_HOST_STATS *
Np05jSmcHostGetStats (
  VOID
  );

#endif /* NP05J_HOST_TEST */

#endif /* NP05J_SMC_LIB_H_ */
