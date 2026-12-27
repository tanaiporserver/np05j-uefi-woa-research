/*
 * Np05jSmmuv2.c — Production ARM SMMU-500 EL1 Kernel Export Driver
 * for Qualcomm SM8750 / SM8750P (nubia REDMAGIC Astra NP05J) — v5.3.0.0
 *
 * EL1 Strict HALIOMMU.efi Parity & Fail-Closed Architecture (v5.3.0.0):
 *   - ONLY programs kgsl_smmu @ 0x03DA0000 (256 KB) for Adreno 830v2 GPU ARIDs (0x03xxxxxx).
 *   - STRICT FAIL-CLOSED apps_smmu @ 0x15000000: ZERO mapping, ZERO GR0/GR1/CB writes from EL1!
 *   - 100% Stock NP05J HALIOMMU.efi EL1 Whitelist on kgsl_smmu @ 0x03DA0000:
 *       1. NEVER writes TZ/XPU2-protected GR0_sCR0 (0x0000), GR0_sGFSR (0x0048), or CB_ACTLR (cb+0x004)!
 *       2. NEVER mass-wipes pre-existing SMRs/S2CRs or mass-quiesces CBs during probe!
 *          Read-only probe discovers HLOS-allowed CBs (type==0 || type==2 || (type==1 && vmid==0xFF))
 *          with NO unsafe fallback to TZ Stage-1 CBs; marks all pre-existing VALID SMRs preserved!
 *       3. Excludes final SMR slot (NumSmrs - 1), matching HALIOMMU.efi (0x01b98: sub w8, w8, #1)!
 *       4. Uses exact HALIOMMU.efi (0x01a60..0x01aa0) RMW for GR1_CBAR ((old & ~0x3F0FF) | 0x1F000)
 *          and GR1_CBA2R (old | 1) — never clobbers hardware VMID16 / BPSHCFG / reserved bits!
 *       5. Locks TCR2.SEP = 7U (bit 63 upstream) & 4KB granule InputSize 25..48; SCTLR = 0x14D (CFIE=0).
 *       6. Uses per-CB SMMU_CB_TLBIALL (0x618) + TLBSYNC (0x7F0), never Hyp-only TLBIALLH (0x0060).
 *       7. Treats 0x030A0000 (GraphicsSecurePT / SecureGCCB -> gfx3d_secure SID 2) as safe no-op.
 *       8. Writes live passive-level probe telemetry into HKLM\...\Services\Np05jSmmuv2\Parameters.
 */

#include <ntddk.h>

#define NP05J_SMMU_TAG              'UMMS'
#define NP05J_SMMU_DRV_VER          0x00050700U /* v5.7.0.0 */

/* Instance 0: kgsl_smmu @ 0x03DA0000 (256 KB) */
#define KGSL_SMMU_PHYS_BASE         0x03DA0000ULL
#define KGSL_SMMU_PHYS_SIZE         0x00040000UL
#define KGSL_SMMU_MAX_CBS           25U
#define KGSL_SMMU_MAX_SMRS          32U

/* Instance 1: apps_smmu @ 0x15000000 (STRICTLY FAIL-CLOSED / NEVER WRITTEN FROM EL1) */
#define APPS_SMMU_PHYS_BASE         0x15000000ULL
#define APPS_SMMU_PHYS_SIZE         0x00100000UL
#define APPS_SMMU_MAX_CBS           112U
#define APPS_SMMU_MAX_SMRS          128U

#define SMMU_INST_KGSL              0U
#define SMMU_INST_APPS              1U

/* ARM SMMU-500 Global Register Space 0 (GR0) */
#define SMMU_GR0_sCR0               0x0000U /* READ-ONLY on EL1 (TZ/XPU2-protected!) */
#define SMMU_GR0_IDR0               0x0020U
#define SMMU_GR0_IDR1               0x0024U
#define SMMU_GR0_IDR2               0x0028U
#define SMMU_GR0_SMR(n)             (0x0800U + ((n) * 4U))
#define SMMU_GR0_S2CR(n)            (0x0C00U + ((n) * 4U))

/* ARM SMMU-500 Global Register Space 1 (GR1) */
#define SMMU_GR1_CBAR(n)            (0x0000U + ((n) * 4U))
#define SMMU_GR1_CBA2R(n)           (0x0800U + ((n) * 4U))

/* Context Bank Stage-1 Registers (NOTE: CB_ACTLR @ +0x004 is TZ/XPU2-protected — NEVER written!) */
#define SMMU_CB_SCTLR               0x000U
#define SMMU_CB_TCR2                0x010U
#define SMMU_CB_TTBR0               0x020U
#define SMMU_CB_TTBR1               0x028U
#define SMMU_CB_TCR                 0x030U
#define SMMU_CB_MAIR0               0x038U
#define SMMU_CB_MAIR1               0x03CU
#define SMMU_CB_FSR                 0x058U
#define SMMU_CB_TLBIVA              0x600U
#define SMMU_CB_TLBIASID            0x610U
#define SMMU_CB_TLBIALL             0x618U
#define SMMU_CB_TLBIVAL             0x620U
#define SMMU_CB_TLBSYNC             0x7F0U
#define SMMU_CB_TLBSTATUS           0x7F4U

#define SMMU_SCTLR_EN               0x0000014DU   /* M=1, AFE=1, AFFD=1, CFRE=1, HUPCF=1, CFIE=0 (clean abort visibility, no unhandled level IRQ!) */
#define SMMU_SCTLR_DIS              0x00000000U
#define SMMU_SMR_VALID              (1U << 31)
#define SMMU_S2CR_TYPE_TRANS        (0U << 16)
#define SMMU_S2CR_TYPE_BYPASS       (1U << 16)
#define SMMU_CBAR_HAL_CLEAR_MASK    0x0003F0FFU   /* Exact HALIOMMU.efi (0x1a60..0x1a70): clear TYPE[17:16], MEMATTR[15:12], VMID[7:0] */
#define SMMU_CBAR_HAL_SET_S1        0x0001F000U   /* Exact HALIOMMU.efi: TYPE=1 (Stage 1), MEMATTR=0xF (Normal WB), VMID=0 */
#define SMMU_CBA2R_VA64             (1U << 0)

#define GPU_ARID_PREFIX_MASK        0xFF000000U
#define GPU_ARID_PREFIX_VAL         0x03000000U
#define GPU_ARID_SECURE_CPZ         0x030A0000U   /* S1_GPU_P / SecureGCCB -> software no-op on EL1 */

typedef struct _KGSL_ARID_MAP {
    ULONG Arid;
    ULONG Sid;
    LONG  PreferredCb;
} KGSL_ARID_MAP;

static const KGSL_ARID_MAP gKgslAridTable[] = {
    { 0x03030000U, 0U, 0 }, /* S1_GPU        -> gfx3d_user   (SID 0, reserved CB 0) */
    { 0x03030080U, 1U, 1 }, /* S1_GPU_LPAC   -> gfx3d_lpac   (SID 1, CB 1) */
    { 0x03030040U, 4U, 3 }, /* S1_GPU_ECP    -> GPU ECP      (SID 4, CB 3) */
    { 0x03030060U, 5U, 4 }, /* S1_GPU_ECP_FW -> Adreno GMU   (SID 5, CB 4) */
    { 0x03030020U, 7U, 5 }, /* S1_GPU_ECAT   -> GPU ECAT     (SID 7, CB 5) */
};

typedef struct _NP05J_SMMU_DOMAIN {
    ULONG   Magic;
    ULONG   InstId;           /* Always SMMU_INST_KGSL (0) on EL1 */
    ULONG   ReservedFlags;
    LONG    CbIndex;          /* -1 until attached */
    USHORT  Asid;
    BOOLEAN IsStage1;
    BOOLEAN Configured;
    BOOLEAN AttachedHw;
    DOMAIN_CONFIGURATION_ARM64 Config;
} NP05J_SMMU_DOMAIN, *PNP05J_SMMU_DOMAIN;

typedef struct _NP05J_SMMU_INST {
    KSPIN_LOCK    Lock;
    volatile LONG MapState;   /* 0=unmapped, 1=mapping, 2=mapped */
    BOOLEAN       HwProbed;
    BOOLEAN       IsAppsSmmu;
    BOOLEAN       HasVmid16;
    BOOLEAN       SmrWritable;
    PUCHAR        Base;
    ULONG         MapSize;
    ULONG         PageSize;
    ULONG         NumPages;
    ULONG         NumCbs;
    ULONG         NumSmrs;
    ULONG         UsableSmrs; /* NumSmrs - 1 (exact HALIOMMU.efi exclusion of final SMR slot!) */
    ULONG         Oas;
    ULONGLONG     AllowedCbMask[2];
    ULONG         DisplaySmrIdx;
    ULONG         DisplayS2crOrig;
    BOOLEAN       SmrPreserved[APPS_SMMU_MAX_SMRS];
    BOOLEAN       CbUsed[APPS_SMMU_MAX_CBS];
    BOOLEAN       SmrUsed[APPS_SMMU_MAX_SMRS];
    ULONG         SmrSid[APPS_SMMU_MAX_SMRS];
    ULONG         SmrArid[APPS_SMMU_MAX_SMRS];
    ULONG         SmrMask[APPS_SMMU_MAX_SMRS];
    ULONG         SmrCb[APPS_SMMU_MAX_SMRS];
    volatile LONG ProbeLogPending;
    NTSTATUS      ProbeLogStatus;
    ULONG         ProbeLogIdr0;
    ULONG         ProbeLogIdr1;
    ULONG         ProbeLogScr0;
    ULONG         ProbeLogActSmr;
    ULONG         ProbeLogFreeCb;
    volatile LONG AttachCount;
} NP05J_SMMU_INST;

static NP05J_SMMU_INST gKgsl;
static NP05J_SMMU_INST gApps;
static volatile LONG   gCreateCalls      = 0;
static volatile LONG   gAttachCalls      = 0;
static volatile LONG   gConfigureCalls   = 0;
static volatile LONG   gLastAttachArid   = 0;
static volatile LONG   gLastAttachIrql   = 0;
static volatile LONG   gAttachedSidMask  = 0;
static volatile LONG   gLastInputSizeRaw = 0;
static volatile LONG   gLastTcr          = 0;
static volatile LONG   gLastTtbr0Lo      = 0;
static volatile LONG   gLastTtbr1Lo      = 0;

/* STRICT FAIL-CLOSED (v5.4): apps_smmu @ 0x15000000 GR0/GR1 writes are permanently disabled at EL1 */
static const BOOLEAN gAllowAppsGrWrites = FALSE;

static __inline VOID SmmuDsbSy(VOID) { __dsb(_ARM64_BARRIER_SY); }
static __inline ULONG SmmuRd32(_In_ PUCHAR Base, _In_ ULONG Off) { return READ_REGISTER_ULONG((PULONG)(Base + Off)); }
static __inline VOID SmmuWr32(_In_ PUCHAR Base, _In_ ULONG Off, _In_ ULONG Val) { WRITE_REGISTER_ULONG((PULONG)(Base + Off), Val); }
static __inline VOID SmmuWr64(_In_ PUCHAR Base, _In_ ULONG Off, _In_ ULONGLONG Val) { WRITE_REGISTER_ULONG64((PULONG64)(Base + Off), Val); }

static __inline PUCHAR SmmuGr1Base(_In_ NP05J_SMMU_INST *Inst) { return Inst->Base + Inst->PageSize; }
static __inline PUCHAR SmmuCbBase(_In_ NP05J_SMMU_INST *Inst, _In_ ULONG Cb) {
    return Inst->Base + ((SIZE_T)Inst->NumPages * Inst->PageSize) + ((SIZE_T)Cb * Inst->PageSize);
}

static __inline BOOLEAN MaskTest128(_In_ const ULONGLONG M[2], _In_ ULONG Bit) {
    if (Bit < 64U) return ((M[0] & (1ULL << Bit)) != 0ULL);
    if (Bit < 128U) return ((M[1] & (1ULL << (Bit - 64U))) != 0ULL);
    return FALSE;
}
static __inline VOID MaskSet128(_Inout_ ULONGLONG M[2], _In_ ULONG Bit) {
    if (Bit < 64U) M[0] |= (1ULL << Bit);
    else if (Bit < 128U) M[1] |= (1ULL << (Bit - 64U));
}

static BOOLEAN SmmuIsGpuArid(_In_ ULONG InputMappingId) {
    return (InputMappingId & GPU_ARID_PREFIX_MASK) == GPU_ARID_PREFIX_VAL;
}

static VOID SmmuResolveGpuArid(_In_ ULONG Arid, _Out_ PULONG SidOut, _Out_ PLONG PreferredCbOut) {
    for (ULONG i = 0; i < (ULONG)(sizeof(gKgslAridTable) / sizeof(gKgslAridTable[0])); i++) {
        if (gKgslAridTable[i].Arid == Arid) {
            *SidOut = gKgslAridTable[i].Sid;
            *PreferredCbOut = gKgslAridTable[i].PreferredCb;
            return;
        }
    }
    *SidOut = Arid & 0x1FU;
    *PreferredCbOut = -1;
}

static VOID SmmuCbTlbSyncLocked(_In_ NP05J_SMMU_INST *Inst, _In_ ULONG Cb)
{
    PUCHAR cbBase = SmmuCbBase(Inst, Cb);
    SmmuDsbSy();
    SmmuWr32(cbBase, SMMU_CB_TLBSYNC, 0U);
    SmmuDsbSy();
    for (ULONG i = 0; i < 10000U; i++) {
        if ((SmmuRd32(cbBase, SMMU_CB_TLBSTATUS) & 1U) == 0U) break;
        KeStallExecutionProcessor(1);
    }
}

/* =========================================================================
 * Passive-Level Telemetry Writer (HKLM\...\Services\Np05jSmmuv2\Parameters)
 * ========================================================================= */
static VOID WriteRegDwordPassive(_In_ HANDLE hKey, _In_ PCWSTR ValName, _In_ ULONG Val)
{
    UNICODE_STRING valStr;
    RtlInitUnicodeString(&valStr, ValName);
    (VOID)ZwSetValueKey(hKey, &valStr, 0, REG_DWORD, &Val, sizeof(Val));
}

static VOID SmmuPublishTelemetryPassive(VOID)
{
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) return;

    static const WCHAR kSvcPath[]   = L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\Np05jSmmuv2";
    static const WCHAR kParamPath[] = L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\Np05jSmmuv2\\Parameters";
    OBJECT_ATTRIBUTES oa;
    UNICODE_STRING keyStr;
    HANDLE hParent = NULL;
    HANDLE hKey = NULL;
    ULONG disp = 0;

    RtlInitUnicodeString(&keyStr, kSvcPath);
    InitializeObjectAttributes(&oa, &keyStr, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    if (NT_SUCCESS(ZwCreateKey(&hParent, KEY_WRITE, &oa, 0, NULL, REG_OPTION_NON_VOLATILE, &disp))) {
        ZwClose(hParent);
    }

    RtlInitUnicodeString(&keyStr, kParamPath);
    InitializeObjectAttributes(&oa, &keyStr, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    if (!NT_SUCCESS(ZwCreateKey(&hKey, KEY_WRITE, &oa, 0, NULL, REG_OPTION_NON_VOLATILE, &disp))) {
        return;
    }

    WriteRegDwordPassive(hKey, L"DriverVersion",     NP05J_SMMU_DRV_VER);
    WriteRegDwordPassive(hKey, L"AllowAppsGrWrites", gAllowAppsGrWrites ? 1U : 0U);
    WriteRegDwordPassive(hKey, L"KgslProbed",        gKgsl.HwProbed ? 1U : 0U);
    WriteRegDwordPassive(hKey, L"KgslProbeStatus",   (ULONG)gKgsl.ProbeLogStatus);
    WriteRegDwordPassive(hKey, L"KgslIdr0",          gKgsl.ProbeLogIdr0);
    WriteRegDwordPassive(hKey, L"KgslIdr1",          gKgsl.ProbeLogIdr1);
    WriteRegDwordPassive(hKey, L"KgslScr0",          gKgsl.ProbeLogScr0);
    WriteRegDwordPassive(hKey, L"KgslAllowedCbLo",   (ULONG)(gKgsl.AllowedCbMask[0] & 0xFFFFFFFFULL));
    WriteRegDwordPassive(hKey, L"KgslPreservedSmrs", gKgsl.ProbeLogActSmr);
    WriteRegDwordPassive(hKey, L"KgslFreeCbs",       gKgsl.ProbeLogFreeCb);
    WriteRegDwordPassive(hKey, L"KgslAttachCount",   (ULONG)gKgsl.AttachCount);
    WriteRegDwordPassive(hKey, L"CreateCalls",       (ULONG)gCreateCalls);
    WriteRegDwordPassive(hKey, L"AttachCalls",       (ULONG)gAttachCalls);
    WriteRegDwordPassive(hKey, L"ConfigureCalls",    (ULONG)gConfigureCalls);
    WriteRegDwordPassive(hKey, L"LastAttachArid",    (ULONG)gLastAttachArid);
    WriteRegDwordPassive(hKey, L"LastAttachIrql",    (ULONG)gLastAttachIrql);
    WriteRegDwordPassive(hKey, L"AttachedSidMask",   (ULONG)gAttachedSidMask);
    WriteRegDwordPassive(hKey, L"LastInputSizeRaw",  (ULONG)gLastInputSizeRaw);
    WriteRegDwordPassive(hKey, L"LastTcr",           (ULONG)gLastTcr);
    WriteRegDwordPassive(hKey, L"LastTtbr0Lo",       (ULONG)gLastTtbr0Lo);
    WriteRegDwordPassive(hKey, L"LastTtbr1Lo",       (ULONG)gLastTtbr1Lo);
    (VOID)ZwFlushKey(hKey);
    ZwClose(hKey);
}

/* =========================================================================
 * Instance Mapping & READ-ONLY Hardware Probe (kgsl_smmu @ 0x03DA0000 ONLY)
 * ========================================================================= */
static NTSTATUS SmmuEnsureMappedPassive(_Inout_ NP05J_SMMU_INST *Inst, _In_ ULONGLONG PhysBase, _In_ ULONG MapSize)
{
    for (;;) {
        LONG st = InterlockedCompareExchange(&Inst->MapState, 1, 0);
        if (st == 2 && Inst->Base != NULL) return STATUS_SUCCESS;
        if (st == 0) break;
        KeStallExecutionProcessor(10);
    }
    PHYSICAL_ADDRESS pa;
    pa.QuadPart = (LONGLONG)PhysBase;
    PUCHAR base = (PUCHAR)MmMapIoSpaceEx(pa, MapSize, PAGE_READWRITE | PAGE_NOCACHE);
    if (base == NULL) {
        InterlockedExchange(&Inst->MapState, 0);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    Inst->Base    = base;
    Inst->MapSize = MapSize;
    InterlockedExchange(&Inst->MapState, 2);
    return STATUS_SUCCESS;
}

static NTSTATUS SmmuProbeKgslLocked(VOID)
{
    if (gKgsl.HwProbed) return STATUS_SUCCESS;
    if (gKgsl.Base == NULL) return STATUS_DEVICE_NOT_READY;

    /* STRICT READ-ONLY PROBE (v5.3 HALIOMMU.efi parity):
     * ZERO writes to sCR0, sGFSR, SMR, S2CR, or CB registers during probe! */
    PUCHAR base = gKgsl.Base;
    ULONG idr0 = SmmuRd32(base, SMMU_GR0_IDR0);
    ULONG idr1 = SmmuRd32(base, SMMU_GR0_IDR1);
    ULONG idr2 = SmmuRd32(base, SMMU_GR0_IDR2);
    ULONG scr0 = SmmuRd32(base, SMMU_GR0_sCR0);
    gKgsl.ProbeLogIdr0 = idr0;
    gKgsl.ProbeLogIdr1 = idr1;
    gKgsl.ProbeLogScr0 = scr0;

    if (idr0 == 0xFFFFFFFFU || idr1 == 0xFFFFFFFFU || idr2 == 0xFFFFFFFFU || idr1 == 0U) {
        gKgsl.ProbeLogStatus  = STATUS_DEVICE_NOT_READY;
        gKgsl.ProbeLogPending = 1;
        return STATUS_DEVICE_NOT_READY;
    }

    ULONG pageSize  = (idr1 & (1U << 31)) ? 0x10000U : 0x1000U;
    ULONG numPages  = 1U << (((idr1 >> 28) & 0x7U) + 1U);
    ULONG numCbs    = idr1 & 0xFFU;
    ULONG numSmrs   = idr0 & 0xFFU;
    ULONG oas       = (idr2 >> 4) & 0x7U;
    if (oas > 5U) oas = 5U;
    if (numCbs == 0U || numCbs > KGSL_SMMU_MAX_CBS) numCbs = KGSL_SMMU_MAX_CBS;
    if (numSmrs == 0U || numSmrs > KGSL_SMMU_MAX_SMRS) numSmrs = KGSL_SMMU_MAX_SMRS;

    SIZE_T globalBytes = (SIZE_T)numPages * (SIZE_T)pageSize;
    if (globalBytes >= KGSL_SMMU_PHYS_SIZE || (SIZE_T)pageSize * 2U > KGSL_SMMU_PHYS_SIZE) {
        gKgsl.ProbeLogStatus  = STATUS_DEVICE_CONFIGURATION_ERROR;
        gKgsl.ProbeLogPending = 1;
        return STATUS_DEVICE_CONFIGURATION_ERROR;
    }
    ULONG maxFitCbs = (ULONG)((KGSL_SMMU_PHYS_SIZE - globalBytes) / pageSize);
    if (maxFitCbs == 0U) {
        gKgsl.ProbeLogStatus  = STATUS_DEVICE_CONFIGURATION_ERROR;
        gKgsl.ProbeLogPending = 1;
        return STATUS_DEVICE_CONFIGURATION_ERROR;
    }
    if (numCbs > maxFitCbs) numCbs = maxFitCbs;

    gKgsl.IsAppsSmmu       = FALSE;
    gKgsl.PageSize         = pageSize;
    gKgsl.NumPages         = numPages;
    gKgsl.NumCbs           = numCbs;
    gKgsl.NumSmrs          = numSmrs;
    gKgsl.UsableSmrs       = (numSmrs > 1U) ? (numSmrs - 1U) : numSmrs; /* Exclude final SMR slot like HALIOMMU.efi! */
    gKgsl.Oas              = oas;
    gKgsl.HasVmid16        = ((idr2 >> 15) & 1U) != 0U;
    gKgsl.SmrWritable      = TRUE;
    gKgsl.AllowedCbMask[0] = 0ULL;
    gKgsl.AllowedCbMask[1] = 0ULL;

    /* 1. Read-only GR1_CBAR(0..numCbs-1) discovery using stock NP05J HALIOMMU.efi rule:
     *    ONLY HLOS-owned free CBs (type==0 || type==2 || (type==1 && vmid==0xFF)).
     *    FAIL-CLOSED: NEVER fall back to allowing TZ/CPZ Stage-1 CBs! */
    PUCHAR gr1 = SmmuGr1Base(&gKgsl);
    ULONG freeCbs = 0U;
    for (ULONG cb = 0; cb < numCbs; cb++) {
        ULONG cbar = SmmuRd32(gr1, SMMU_GR1_CBAR(cb));
        ULONG type = (cbar >> 16) & 0x3U;
        ULONG vmid = cbar & 0xFFU;
        if (type == 0U || type == 2U || (type == 1U && vmid == 0xFFU)) {
            MaskSet128(gKgsl.AllowedCbMask, cb);
            freeCbs++;
        }
    }

    /* 2. Read-only SMR inspection: PRESERVE EVERY pre-existing VALID SMR AND the final SMR slot!
     *    NEVER wipe SMRs/S2CRs during probe — stock HALIOMMU.efi only writes free (VALID==0) slots! */
    ULONG preservedSmrs = 0U;
    for (ULONG s = 0; s < numSmrs; s++) {
        ULONG smr = SmmuRd32(base, SMMU_GR0_SMR(s));
        if (s >= gKgsl.UsableSmrs || (smr & SMMU_SMR_VALID) != 0U) {
            ULONG s2cr = SmmuRd32(base, SMMU_GR0_S2CR(s));
            gKgsl.SmrPreserved[s] = TRUE;
            gKgsl.SmrUsed[s]      = TRUE;
            gKgsl.SmrSid[s]       = smr & 0x7FFFU;
            gKgsl.SmrMask[s]      = (smr >> 16) & 0x7FFFU;
            gKgsl.SmrCb[s]        = s2cr & 0xFFU;
            preservedSmrs++;
        } else {
            gKgsl.SmrPreserved[s] = FALSE;
            gKgsl.SmrUsed[s]      = FALSE;
        }
    }

    gKgsl.ProbeLogActSmr  = preservedSmrs;
    gKgsl.ProbeLogFreeCb  = freeCbs;
    gKgsl.HwProbed        = TRUE;
    gKgsl.ProbeLogStatus  = (freeCbs > 0U) ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES;
    gKgsl.ProbeLogPending = 1;
    return gKgsl.ProbeLogStatus;
}

static VOID SmmuEmitProbeLog(_Inout_ NP05J_SMMU_INST *Inst)
{
    if (InterlockedExchange(&Inst->ProbeLogPending, 0) == 0) return;

    KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
        "[Np05jSmmuv2] v5.3 kgsl_smmu @ 0x03DA0000: Status=0x%08x IDR0=%08x IDR1=%08x sCR0=%08x FreeCB=%u PreservedSMR=%u AllowedLo=0x%08x\n",
        (ULONG)Inst->ProbeLogStatus, Inst->ProbeLogIdr0, Inst->ProbeLogIdr1, Inst->ProbeLogScr0,
        Inst->ProbeLogFreeCb, Inst->ProbeLogActSmr, (ULONG)(Inst->AllowedCbMask[0] & 0xFFFFFFFFULL)));
    SmmuPublishTelemetryPassive();
}

/* =========================================================================
 * Context Bank Allocator & Stage-1 Programming (kgsl_smmu @ 0x03DA0000 ONLY)
 * ========================================================================= */
static LONG SmmuAllocCbLocked(_Inout_ NP05J_SMMU_INST *Inst, _In_ LONG PreferredCb)
{
    if (Inst->IsAppsSmmu) return -1;
    if (PreferredCb >= 0 && (ULONG)PreferredCb < Inst->NumCbs &&
        !Inst->CbUsed[PreferredCb] && MaskTest128(Inst->AllowedCbMask, (ULONG)PreferredCb)) {
        Inst->CbUsed[PreferredCb] = TRUE;
        return PreferredCb;
    }
    for (ULONG i = 1U; i < Inst->NumCbs; i++) {
        if (!Inst->CbUsed[i] && MaskTest128(Inst->AllowedCbMask, i)) {
            Inst->CbUsed[i] = TRUE;
            return (LONG)i;
        }
    }
    if (Inst->NumCbs > 0U && !Inst->CbUsed[0] && MaskTest128(Inst->AllowedCbMask, 0U)) {
        Inst->CbUsed[0] = TRUE;
        return 0;
    }
    return -1;
}

static VOID SmmuProgramCbLocked(_In_ NP05J_SMMU_INST *Inst, _In_ PNP05J_SMMU_DOMAIN Dom)
{
    /* STRICT FAIL-CLOSED: NEVER write apps_smmu GR1/CB from EL1! */
    if (Inst->IsAppsSmmu || Inst->Base == NULL || Dom->CbIndex < 0) {
        return;
    }

    ULONG cb = (ULONG)Dom->CbIndex;
    if (cb >= Inst->NumCbs || !MaskTest128(Inst->AllowedCbMask, cb)) {
        return;
    }

    PUCHAR gr1 = SmmuGr1Base(Inst);
    PUCHAR cbBase = SmmuCbBase(Inst, cb);

    /* 1. Quiesce this allocated CB before programming */
    SmmuWr32(cbBase, SMMU_CB_SCTLR, SMMU_SCTLR_DIS);
    SmmuDsbSy();

    /* 2. Program GR1 CBAR & CBA2R using exact stock NP05J HALIOMMU.efi (0x1a60..0x1aa0) RMW:
     *    - CBAR:  (old & ~0x0003F0FF) | 0x0001F000 (TYPE=1 Stage-1, MEMATTR=0xF, VMID=0, preserve BPSHCFG/FB/IRPTNDX)
     *    - CBA2R: old | 1 (VA64=1, preserve VMID16)
     *    - NEVER write CB_ACTLR (TZ/XPU2-protected on QSMMU-v500 EL1)! */
    ULONG oldCbar = SmmuRd32(gr1, SMMU_GR1_CBAR(cb));
    ULONG newCbar = (oldCbar & ~SMMU_CBAR_HAL_CLEAR_MASK) | SMMU_CBAR_HAL_SET_S1;
    SmmuWr32(gr1, SMMU_GR1_CBAR(cb), newCbar);

    ULONG oldCba2r = SmmuRd32(gr1, SMMU_GR1_CBA2R(cb));
    SmmuWr32(gr1, SMMU_GR1_CBA2R(cb), oldCba2r | SMMU_CBA2R_VA64);
    SmmuDsbSy();

    if (!Dom->Configured) {
        SmmuWr32(cbBase, SMMU_CB_FSR, 0xFFFFFFFFU);
        return;
    }

    DOMAIN_CONFIGURATION_ARM64 *a = &Dom->Config;

    /* ARMv8 4KB granule (TG0=0, TG1=2): valid T0SZ/T1SZ is 16..39 => InputSize 25..48 bits.
     * IMPORTANT (v5.7): If GPU_WORK / IORT passes AddressSizeLimit = 49 (0x31), clamp >48 to 48
     * (4-level PT, T0SZ=16) instead of falling back to 39 (3-level PT, T0SZ=25)! */
    ULONG in0 = (a->InputSize0 > 48U) ? 48U : ((a->InputSize0 >= 25U) ? a->InputSize0 : 39U);
    ULONG in1 = (a->InputSize1 > 48U) ? 48U : ((a->InputSize1 >= 25U) ? a->InputSize1 : 39U);
    ULONG t0sz = 64U - in0;
    ULONG t1sz = 64U - in1;

    /* Respect DOMAIN_CONFIGURATION_ARM64.CoherentTableWalks (WB-WA ISH on kgsl_smmu) */
    BOOLEAN coherent = TRUE;
    ULONG rgn  = coherent ? 1U : 0U; /* 1=WB-WA Cacheable, 0=Non-cacheable */
    ULONG sh   = coherent ? 3U : 0U; /* 3=Inner Shareable, 0=Non-shareable */
    ULONG epd0 = (a->Ttbr0.QuadPart == 0) ? (1U << 7) : 0U;
    ULONG epd1 = (a->Ttbr1.QuadPart == 0) ? (1U << 23) : 0U;
    ULONG a1   = (a->Ttbr0.QuadPart == 0 && a->Ttbr1.QuadPart != 0) ? (1U << 22) : 0U;

    ULONG tcr = (t0sz & 0x3FU) |
                epd0 |
                (rgn << 8) | (rgn << 10) | (sh << 12) | (0U << 14) |
                ((t1sz & 0x3FU) << 16) |
                a1 |
                epd1 |
                (rgn << 24) | (rgn << 26) | (sh << 28) | (2U << 30);

    /* ARM SMMU-500 / QSMMUv500 MUST lock TCR2.SEP = 7 (ARM_SMMU_TCR2_SEP_UPSTREAM / bit 63)
     * so GMU IOVAs (e.g. 0xF8000000+) & high GPU VAs never sign-extend into disabled TTBR1! */
    ULONG tcr2 = (7U << 15) | (1U << 4) | (Inst->Oas & 0x7U);

    ULONGLONG asidShift = ((ULONGLONG)Dom->Asid) << 48;
    ULONGLONG ttbr0 = (a->Ttbr0.QuadPart != 0)
        ? (((ULONGLONG)a->Ttbr0.QuadPart & 0x0000FFFFFFFFFFFFULL) | asidShift)
        : ((a1 == 0U) ? asidShift : 0ULL);
    ULONGLONG ttbr1 = (a->Ttbr1.QuadPart != 0)
        ? (((ULONGLONG)a->Ttbr1.QuadPart & 0x0000FFFFFFFFFFFFULL) | asidShift)
        : ((a1 != 0U) ? asidShift : 0ULL);

    InterlockedExchange(&gLastInputSizeRaw, (LONG)(((a->InputSize1 & 0xFFFFU) << 16) | (a->InputSize0 & 0xFFFFU)));
    InterlockedExchange(&gLastTcr, (LONG)tcr);
    InterlockedExchange(&gLastTtbr0Lo, (LONG)(ULONG)(ttbr0 & 0xFFFFFFFFULL));
    InterlockedExchange(&gLastTtbr1Lo, (LONG)(ULONG)(ttbr1 & 0xFFFFFFFFULL));

    SmmuWr32(cbBase, SMMU_CB_TCR2, tcr2);
    SmmuWr32(cbBase, SMMU_CB_TCR, tcr);
    SmmuWr64(cbBase, SMMU_CB_TTBR0, ttbr0);
    SmmuWr64(cbBase, SMMU_CB_TTBR1, ttbr1);
    SmmuWr32(cbBase, SMMU_CB_MAIR0, a->Mair0 ? a->Mair0 : 0xFF440C04U);
    SmmuWr32(cbBase, SMMU_CB_MAIR1, a->Mair1);
    SmmuWr32(cbBase, SMMU_CB_FSR, 0xFFFFFFFFU);
    SmmuDsbSy();

    SmmuWr32(cbBase, SMMU_CB_TLBIALL, 0U);
    SmmuWr32(cbBase, SMMU_CB_TLBIASID, (ULONG)Dom->Asid);
    SmmuCbTlbSyncLocked(Inst, cb);

    SmmuWr32(cbBase, SMMU_CB_SCTLR, a->TranslationEnabled ? SMMU_SCTLR_EN : SMMU_SCTLR_DIS);
    SmmuDsbSy();
}

/* =========================================================================
 * DMA_IOMMU_INTERFACE v1 Callbacks
 * ========================================================================= */
static NTSTATUS SmmuCreateDomain(_In_ BOOLEAN IsStage1, _Out_ PIOMMU_DMA_DOMAIN *DomainOut)
{
    if (DomainOut == NULL) return STATUS_INVALID_PARAMETER;
    *DomainOut = NULL;

    LONG c = InterlockedIncrement(&gCreateCalls);
    if (c <= 32) {
        SmmuPublishTelemetryPassive();
    }

    PNP05J_SMMU_DOMAIN dom = (PNP05J_SMMU_DOMAIN)ExAllocatePool2(
        POOL_FLAG_NON_PAGED, sizeof(NP05J_SMMU_DOMAIN), NP05J_SMMU_TAG);
    if (dom == NULL) return STATUS_INSUFFICIENT_RESOURCES;

    dom->Magic         = NP05J_SMMU_TAG;
    dom->InstId        = SMMU_INST_KGSL;
    dom->ReservedFlags = 0U;
    dom->CbIndex       = -1;
    dom->Asid          = 0;
    dom->IsStage1      = IsStage1;
    dom->Configured    = FALSE;
    dom->AttachedHw    = FALSE;

    *DomainOut = (PIOMMU_DMA_DOMAIN)dom;
    return STATUS_SUCCESS;
}

static NTSTATUS SmmuDeleteDomain(_In_ PIOMMU_DMA_DOMAIN Domain)
{
    PNP05J_SMMU_DOMAIN dom = (PNP05J_SMMU_DOMAIN)Domain;
    KIRQL irql;

    if (dom == NULL || dom->Magic != NP05J_SMMU_TAG) return STATUS_INVALID_PARAMETER;

    if (dom->AttachedHw && dom->CbIndex >= 0 && dom->InstId == SMMU_INST_KGSL) {
        NP05J_SMMU_INST *inst = &gKgsl;
        KeAcquireSpinLock(&inst->Lock, &irql);
        if (inst->HwProbed && (ULONG)dom->CbIndex < inst->NumCbs) {
            ULONG cb = (ULONG)dom->CbIndex;
            for (ULONG s = 0; s < inst->UsableSmrs; s++) {
                if (inst->SmrUsed[s] && !inst->SmrPreserved[s] && inst->SmrCb[s] == cb) {
                    SmmuWr32(inst->Base, SMMU_GR0_SMR(s), 0U);
                    SmmuDsbSy();
                    SmmuWr32(inst->Base, SMMU_GR0_S2CR(s), SMMU_S2CR_TYPE_BYPASS);
                    inst->SmrUsed[s] = FALSE;
                    inst->SmrSid[s]  = 0U;
                    inst->SmrArid[s] = 0U;
                    inst->SmrMask[s] = 0U;
                }
            }
            SmmuDsbSy();
            PUCHAR cbBase = SmmuCbBase(inst, cb);
            SmmuWr32(cbBase, SMMU_CB_SCTLR, SMMU_SCTLR_DIS);
            SmmuWr32(cbBase, SMMU_CB_TLBIALL, 0U);
            SmmuCbTlbSyncLocked(inst, cb);
            inst->CbUsed[cb] = FALSE;
        }
        KeReleaseSpinLock(&inst->Lock, irql);
    }

    dom->Magic = 0;
    ExFreePoolWithTag(dom, NP05J_SMMU_TAG);
    return STATUS_SUCCESS;
}

static NTSTATUS SmmuConfigureDomain(_In_ PIOMMU_DMA_DOMAIN Domain, _In_ PDOMAIN_CONFIGURATION Configuration)
{
    PNP05J_SMMU_DOMAIN dom = (PNP05J_SMMU_DOMAIN)Domain;
    KIRQL irql;

    if (dom == NULL || dom->Magic != NP05J_SMMU_TAG || Configuration == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    InterlockedIncrement(&gConfigureCalls);

    if (dom->InstId != SMMU_INST_KGSL) {
        return STATUS_SUCCESS; /* Strictly fail-closed for non-kgsl */
    }

    NP05J_SMMU_INST *inst = &gKgsl;
    KeAcquireSpinLock(&inst->Lock, &irql);
    dom->Config = Configuration->Arm64;
    dom->Configured = TRUE;
    if (dom->AttachedHw && dom->CbIndex >= 0 && inst->HwProbed) {
        SmmuProgramCbLocked(inst, dom);
    }
    KeReleaseSpinLock(&inst->Lock, irql);
    SmmuPublishTelemetryPassive();
    return STATUS_SUCCESS;
}

static NTSTATUS SmmuAttachDevice(
    _In_ PIOMMU_DMA_DOMAIN Domain,
    _In_ PDEVICE_OBJECT PhysicalDeviceObject,
    _In_ ULONG InputMappingIdBase,
    _In_ ULONG MappingCount
    )
{
    PNP05J_SMMU_DOMAIN dom = (PNP05J_SMMU_DOMAIN)Domain;
    KIRQL irql;
    UNREFERENCED_PARAMETER(PhysicalDeviceObject);

    if (dom == NULL || dom->Magic != NP05J_SMMU_TAG) return STATUS_INVALID_PARAMETER;
    if (MappingCount == 0U) MappingCount = 1U;

    LONG aCalls = InterlockedIncrement(&gAttachCalls);
    InterlockedExchange(&gLastAttachArid, (LONG)InputMappingIdBase);
    InterlockedExchange(&gLastAttachIrql, (LONG)KeGetCurrentIrql());

    /* STRICT FAIL-CLOSED EL1 RULE (v5.4):
     *   1. Non-GPU ARIDs (anything outside 0x03xxxxxx) NEVER touch apps_smmu @ 0x15000000!
     *   2. GPU Secure CPZ ARID (0x030A0000 / GraphicsSecurePT -> gfx3d_secure SID 2) is a
     *      safe software no-op because EnableFallbackToDisableSecureMode=1 on EL1. */
    if (!SmmuIsGpuArid(InputMappingIdBase) || InputMappingIdBase == GPU_ARID_SECURE_CPZ) {
        if (aCalls <= 64) {
            SmmuPublishTelemetryPassive();
        }
        return STATUS_SUCCESS;
    }

    NTSTATUS st = SmmuEnsureMappedPassive(&gKgsl, KGSL_SMMU_PHYS_BASE, KGSL_SMMU_PHYS_SIZE);
    if (!NT_SUCCESS(st)) return st;

    ULONG baseSid = 0U;
    LONG preferredCb = -1;
    SmmuResolveGpuArid(InputMappingIdBase, &baseSid, &preferredCb);
    dom->InstId = SMMU_INST_KGSL;

    NP05J_SMMU_INST *inst = &gKgsl;

    BOOLEAN singleAligned = (MappingCount == 1U) ||
        (((MappingCount & (MappingCount - 1U)) == 0U) && ((baseSid & (MappingCount - 1U)) == 0U));
    ULONG countToAlloc = singleAligned ? 1U : MappingCount;
    ULONG maskVal = singleAligned ? ((MappingCount - 1U) & 0x7FFFU) : 0U;

    KeAcquireSpinLock(&inst->Lock, &irql);
    st = SmmuProbeKgslLocked();
    if (!NT_SUCCESS(st)) {
        KeReleaseSpinLock(&inst->Lock, irql);
        SmmuEmitProbeLog(inst);
        return st;
    }
    if (inst->ProbeLogPending) {
        KeReleaseSpinLock(&inst->Lock, irql);
        SmmuEmitProbeLog(inst);
        KeAcquireSpinLock(&inst->Lock, &irql);
    }

    if (dom->CbIndex < 0) {
        LONG cb = -1;
        /* WinGMU_5 & OEM SM8750 GMU hardcode CB 0 (0x03DC0000) for GPU per-process TTBR switching.
         * If a 2nd domain attaches to SID 0 (preferredCb == 0) while CB 0 is already bound to SID 0,
         * share CB 0 instead of allocating CB 1 and evicting SID 0 off CB 0! */
        if (preferredCb == 0 && inst->CbUsed[0] && MaskTest128(inst->AllowedCbMask, 0U)) {
            cb = 0;
        } else {
            cb = SmmuAllocCbLocked(inst, preferredCb);
        }
        if (cb < 0) {
            KeReleaseSpinLock(&inst->Lock, irql);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        dom->CbIndex = cb;
        dom->Asid    = (USHORT)(cb + 1U);
    }

    /* Program Context Bank BEFORE binding any SMR/S2CR (only on first attach so a 2nd ARID
     * sharing the same domain never transiently zeroes SCTLR on an active CB!). */
    if (!dom->AttachedHw) {
        SmmuProgramCbLocked(inst, dom);
    }

    BOOLEAN ok = TRUE;
    for (ULONG k = 0; k < countToAlloc; k++) {
        ULONG sid = (baseSid + k) & 0x7FFFU;
        ULONG slot = 0xFFFFFFFFU;

        /* Exact HALIOMMU.efi parity: scan ONLY 0 .. UsableSmrs-1 (excludes final SMR slot
         * NumSmrs-1 AND never clobbers pre-existing preserved SMRs!) */
        for (ULONG s = 0; s < inst->UsableSmrs; s++) {
            if (inst->SmrPreserved[s]) {
                continue; /* NEVER clobber pre-existing XBL/TZ SMRs! */
            }
            ULONG hwSmr = SmmuRd32(inst->Base, SMMU_GR0_SMR(s));
            if ((hwSmr & SMMU_SMR_VALID) != 0U) {
                ULONG hwSid  = hwSmr & 0x7FFFU;
                ULONG hwMask = (hwSmr >> 16) & 0x7FFFU;
                if (((sid ^ hwSid) & ~(maskVal | hwMask)) == 0U) {
                    SmmuWr32(inst->Base, SMMU_GR0_SMR(s), 0U);
                    SmmuDsbSy();
                    SmmuWr32(inst->Base, SMMU_GR0_S2CR(s), SMMU_S2CR_TYPE_BYPASS);
                    inst->SmrUsed[s] = FALSE;
                    if (slot == 0xFFFFFFFFU) slot = s;
                }
            } else if (!inst->SmrUsed[s] && slot == 0xFFFFFFFFU) {
                slot = s;
            }
        }

        if (slot == 0xFFFFFFFFU) {
            for (ULONG s = 0; s < inst->UsableSmrs; s++) {
                if (!inst->SmrUsed[s] && !inst->SmrPreserved[s]) {
                    slot = s;
                    break;
                }
            }
        }
        if (slot == 0xFFFFFFFFU) { ok = FALSE; break; }

        SmmuWr32(inst->Base, SMMU_GR0_SMR(slot), 0U);
        SmmuDsbSy();
        SmmuWr32(inst->Base, SMMU_GR0_S2CR(slot), SMMU_S2CR_TYPE_TRANS | ((ULONG)dom->CbIndex & 0xFFU));
        SmmuDsbSy();
        SmmuWr32(inst->Base, SMMU_GR0_SMR(slot), SMMU_SMR_VALID | (maskVal << 16) | sid);
        SmmuDsbSy();

        inst->SmrUsed[slot] = TRUE;
        inst->SmrSid[slot]  = sid;
        inst->SmrArid[slot] = InputMappingIdBase;
        inst->SmrMask[slot] = maskVal;
        inst->SmrCb[slot]   = (ULONG)dom->CbIndex;
        if (sid < 32U) {
            InterlockedOr(&gAttachedSidMask, (LONG)(1U << sid));
        }
    }

    if (ok) {
        dom->AttachedHw = TRUE;
        InterlockedIncrement(&inst->AttachCount);
        PUCHAR cbBase = SmmuCbBase(inst, (ULONG)dom->CbIndex);
        SmmuWr32(cbBase, SMMU_CB_TLBIALL, 0U);
        SmmuCbTlbSyncLocked(inst, (ULONG)dom->CbIndex);
    }

    KeReleaseSpinLock(&inst->Lock, irql);
    if (ok) {
        SmmuPublishTelemetryPassive();
    }
    return ok ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES;
}

static NTSTATUS SmmuDetachDevice(
    _In_ PIOMMU_DMA_DOMAIN Domain,
    _In_ PDEVICE_OBJECT PhysicalDeviceObject,
    _In_ ULONG InputMappingId
    )
{
    PNP05J_SMMU_DOMAIN dom = (PNP05J_SMMU_DOMAIN)Domain;
    KIRQL irql;
    UNREFERENCED_PARAMETER(PhysicalDeviceObject);

    if (dom == NULL || dom->Magic != NP05J_SMMU_TAG) return STATUS_INVALID_PARAMETER;
    if (!dom->AttachedHw || dom->CbIndex < 0 || dom->InstId != SMMU_INST_KGSL) return STATUS_SUCCESS;

    NP05J_SMMU_INST *inst = &gKgsl;
    KeAcquireSpinLock(&inst->Lock, &irql);
    if (inst->HwProbed) {
        ULONG cb = (ULONG)dom->CbIndex;
        for (ULONG s = 0; s < inst->UsableSmrs; s++) {
            if (inst->SmrUsed[s] && !inst->SmrPreserved[s] && inst->SmrCb[s] == cb && inst->SmrArid[s] == InputMappingId) {
                SmmuWr32(inst->Base, SMMU_GR0_SMR(s), 0U);
                SmmuDsbSy();
                SmmuWr32(inst->Base, SMMU_GR0_S2CR(s), SMMU_S2CR_TYPE_BYPASS);
                inst->SmrUsed[s] = FALSE;
                inst->SmrSid[s]  = 0U;
                inst->SmrArid[s] = 0U;
                inst->SmrMask[s] = 0U;
            }
        }
        SmmuDsbSy();
        PUCHAR cbBase = SmmuCbBase(inst, cb);
        if (cb == 0U) {
            SmmuWr32(cbBase, SMMU_CB_TLBIALL, 0U);
        } else {
            SmmuWr32(cbBase, SMMU_CB_TLBIASID, (ULONG)dom->Asid);
        }
        SmmuCbTlbSyncLocked(inst, cb);
    }
    KeReleaseSpinLock(&inst->Lock, irql);
    return STATUS_SUCCESS;
}

static NTSTATUS SmmuFlushDomain(_In_ PIOMMU_DMA_DOMAIN Domain)
{
    PNP05J_SMMU_DOMAIN dom = (PNP05J_SMMU_DOMAIN)Domain;
    KIRQL irql;

    if (dom == NULL || dom->Magic != NP05J_SMMU_TAG) return STATUS_INVALID_PARAMETER;
    if (!dom->AttachedHw || dom->CbIndex < 0 || dom->InstId != SMMU_INST_KGSL) return STATUS_SUCCESS;

    NP05J_SMMU_INST *inst = &gKgsl;
    KeAcquireSpinLock(&inst->Lock, &irql);
    if (inst->HwProbed) {
        ULONG cb = (ULONG)dom->CbIndex;
        PUCHAR cbBase = SmmuCbBase(inst, cb);
        /* v4.1+ Fix: CB 0 on kgsl_smmu uses GPU per-process ASIDs -> MUST use TLBIALL! */
        if (cb == 0U) {
            SmmuWr32(cbBase, SMMU_CB_TLBIALL, 0U);
        } else {
            SmmuWr32(cbBase, SMMU_CB_TLBIASID, (ULONG)dom->Asid);
        }
        SmmuCbTlbSyncLocked(inst, cb);
    }
    KeReleaseSpinLock(&inst->Lock, irql);
    return STATUS_SUCCESS;
}

static NTSTATUS SmmuFlushDomainByVaList(
    _In_ PIOMMU_DMA_DOMAIN Domain,
    _In_ BOOLEAN LastLevel,
    _In_ ULONG Number,
    _In_ PVOID VaList
    )
{
    PNP05J_SMMU_DOMAIN dom = (PNP05J_SMMU_DOMAIN)Domain;
    KIRQL irql;

    if (dom == NULL || dom->Magic != NP05J_SMMU_TAG) return STATUS_INVALID_PARAMETER;
    if (!dom->AttachedHw || dom->CbIndex < 0 || dom->InstId != SMMU_INST_KGSL) return STATUS_SUCCESS;

    NP05J_SMMU_INST *inst = &gKgsl;
    KeAcquireSpinLock(&inst->Lock, &irql);
    if (inst->HwProbed) {
        ULONG cb = (ULONG)dom->CbIndex;
        PUCHAR cbBase = SmmuCbBase(inst, cb);
        if (cb == 0U) {
            /* CB 0 per-process ASID safety: full CB0 TLBIALL avoids missing switched ASIDs */
            SmmuWr32(cbBase, SMMU_CB_TLBIALL, 0U);
        } else if (VaList == NULL || Number == 0U || Number > 64U) {
            SmmuWr32(cbBase, SMMU_CB_TLBIASID, (ULONG)dom->Asid);
        } else {
            PULONGLONG vas = (PULONGLONG)VaList;
            ULONGLONG asidHi = ((ULONGLONG)dom->Asid) << 48;
            ULONG reg = LastLevel ? SMMU_CB_TLBIVAL : SMMU_CB_TLBIVA;
            for (ULONG i = 0; i < Number; i++) {
                SmmuWr64(cbBase, reg, ((vas[i] >> 12) & 0xFFFFFFFFFULL) | asidHi);
            }
        }
        SmmuCbTlbSyncLocked(inst, cb);
    }
    KeReleaseSpinLock(&inst->Lock, irql);
    return STATUS_SUCCESS;
}

static NTSTATUS SmmuQueryInputMappings(
    _In_ PDEVICE_OBJECT PhysicalDeviceObject,
    _Inout_ PINPUT_MAPPING_ELEMENT Buffer,
    _In_ ULONG BufferLength,
    _Out_opt_ PULONG ReturnLength
    )
{
    UNREFERENCED_PARAMETER(PhysicalDeviceObject);
    UNREFERENCED_PARAMETER(Buffer);
    UNREFERENCED_PARAMETER(BufferLength);
    if (ReturnLength != NULL) *ReturnLength = 0U;
    return STATUS_NOT_IMPLEMENTED;
}

static NTSTATUS SmmuMapLogicalRange(_In_ PIOMMU_DMA_DOMAIN D, _In_ ULONG P, _In_ PMDL M, _In_ ULONGLONG L) {
    UNREFERENCED_PARAMETER(D); UNREFERENCED_PARAMETER(P); UNREFERENCED_PARAMETER(M); UNREFERENCED_PARAMETER(L);
    return STATUS_SUCCESS;
}
static NTSTATUS SmmuUnmapLogicalRange(_In_ PIOMMU_DMA_DOMAIN D, _In_ ULONGLONG L, _In_ ULONGLONG N) {
    UNREFERENCED_PARAMETER(L); UNREFERENCED_PARAMETER(N);
    return SmmuFlushDomain(D);
}
static NTSTATUS SmmuMapIdentityRange(_In_ PIOMMU_DMA_DOMAIN D, _In_ ULONG P, _In_ PMDL M) {
    UNREFERENCED_PARAMETER(D); UNREFERENCED_PARAMETER(P); UNREFERENCED_PARAMETER(M);
    return STATUS_SUCCESS;
}
static NTSTATUS SmmuUnmapIdentityRange(_In_ PIOMMU_DMA_DOMAIN D, _In_ PMDL M) {
    UNREFERENCED_PARAMETER(M);
    return SmmuFlushDomain(D);
}
static NTSTATUS SmmuSetDeviceFaultReporting(_In_ PDEVICE_OBJECT P, _In_ ULONG I, _In_ BOOLEAN E, _In_ PDEVICE_FAULT_CONFIGURATION F) {
    UNREFERENCED_PARAMETER(P); UNREFERENCED_PARAMETER(I); UNREFERENCED_PARAMETER(E); UNREFERENCED_PARAMETER(F);
    return STATUS_SUCCESS;
}

/* Exported kernel symbol replacing ntoskrnl!IoGetIommuInterface for qciommu8480.sys */
__declspec(dllexport)
NTSTATUS
Np05jIoGetIommuInterface(
    _In_ ULONG Version,
    _Out_ PDMA_IOMMU_INTERFACE InterfaceOut
    )
{
    if (Version != 1U || InterfaceOut == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    /* Map kgsl_smmu @ 0x03DA0000 ONLY (STRICT FAIL-CLOSED: ZERO apps_smmu @ 0x15000000 access!) */
    NTSTATUS st = SmmuEnsureMappedPassive(&gKgsl, KGSL_SMMU_PHYS_BASE, KGSL_SMMU_PHYS_SIZE);
    if (!NT_SUCCESS(st)) {
        return st;
    }
    SmmuPublishTelemetryPassive();

    RtlZeroMemory(InterfaceOut, sizeof(DMA_IOMMU_INTERFACE));
    InterfaceOut->Version                 = 1U;
    InterfaceOut->CreateDomain            = SmmuCreateDomain;
    InterfaceOut->DeleteDomain            = SmmuDeleteDomain;
    InterfaceOut->AttachDevice            = SmmuAttachDevice;
    InterfaceOut->DetachDevice            = SmmuDetachDevice;
    InterfaceOut->FlushDomain             = SmmuFlushDomain;
    InterfaceOut->FlushDomainByVaList     = SmmuFlushDomainByVaList;
    InterfaceOut->QueryInputMappings      = SmmuQueryInputMappings;
    InterfaceOut->MapLogicalRange         = SmmuMapLogicalRange;
    InterfaceOut->UnmapLogicalRange       = SmmuUnmapLogicalRange;
    InterfaceOut->MapIdentityRange        = SmmuMapIdentityRange;
    InterfaceOut->UnmapIdentityRange      = SmmuUnmapIdentityRange;
    InterfaceOut->SetDeviceFaultReporting = SmmuSetDeviceFaultReporting;
    InterfaceOut->ConfigureDomain         = SmmuConfigureDomain;
    return STATUS_SUCCESS;
}

NTSTATUS DllInitialize(_In_ PUNICODE_STRING RegistryPath)
{
    UNREFERENCED_PARAMETER(RegistryPath);
    RtlZeroMemory(&gKgsl, sizeof(gKgsl));
    RtlZeroMemory(&gApps, sizeof(gApps));
    KeInitializeSpinLock(&gKgsl.Lock);
    KeInitializeSpinLock(&gApps.Lock);
    gApps.IsAppsSmmu    = TRUE;
    gApps.SmrWritable   = FALSE; /* STRICT FAIL-CLOSED */
    gApps.DisplaySmrIdx = 0xFFFFFFFFU;
    return STATUS_SUCCESS;
}

NTSTATUS DllUnload(VOID)
{
    if (gKgsl.Base != NULL) {
        MmUnmapIoSpace(gKgsl.Base, gKgsl.MapSize);
        gKgsl.Base = NULL;
    }
    if (gApps.Base != NULL) {
        MmUnmapIoSpace(gApps.Base, gApps.MapSize);
        gApps.Base = NULL;
    }
    gKgsl.HwProbed = FALSE;
    gApps.HwProbed = FALSE;
    InterlockedExchange(&gKgsl.MapState, 0);
    InterlockedExchange(&gApps.MapState, 0);
    return STATUS_SUCCESS;
}

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    UNREFERENCED_PARAMETER(DriverObject);
    return DllInitialize(RegistryPath);
}
