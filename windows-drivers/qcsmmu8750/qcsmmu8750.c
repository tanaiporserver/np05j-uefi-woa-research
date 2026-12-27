/*
 * qcsmmu8750.c — Native SM8750P (sun / ZTE NP05J) ARM MMU-500 IOMMU Driver (Phase 1 Zero-UEFI Drop-In)
 *
 * KMDF 1.33 ARM64 driver incorporating all proven qciommu8750 v1.0.0.6 EL1 hardware invariants
 * plus all 5 Phase 1 native qcsmmu upgrades:
 *   1. Dual Device Interface GUIDs (ATCU {36079AE4} + MMU {9833C712}) + 'MMUI' V3(400B)/V4(408B)/V5(416B)
 *      binding to BOTH ACPI\QCOM0FF9 (Phase A \_SB.SMMU) and ACPI\QCOM0F09 (Phase B \_SB.MMU0/MMU1).
 *   2. Native 2-Component PoFx Runtime PM (Comp 0 = APPS_SMMU, Comp 1 = KGSL_SMMU) + SMMC.bin (AeoB).
 *   3. Full Live XBL SMR/CB Auto-Discovery (QcSmmuPopulateXblEntries) at PrepareHardware.
 *   4. OFFI / CTXI / S2CB Registry Policy Overlay strictly under the immutable 177-row hyp.img VMID 0x03 Firewall.
 *   5. Zero-Flush I/O-Coherent PTW Fast-Path (EnableIOCoherentPTW=1 -> dsb ishst) + 4KB/64KB/2MB superpages.
 */
#include "include/qcsmmu8750_internal.h"

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(QCSMMU_DEVICE_CTX, QcSmmuGetDeviceContext)

QCSMMU_DEVICE_CTX *g_QcSmmuCtx = NULL;

/* ==================== Platform Allocation / Lock / Cache Primitives ==================== */

PVOID QcSmmuAllocZero(SIZE_T Bytes) {
    PVOID p = ExAllocatePool2(POOL_FLAG_NON_PAGED, Bytes, QCSMMU_POOL_TAG);
    if (p) RtlZeroMemory(p, Bytes);
    return p;
}

void QcSmmuFree(PVOID Ptr) {
    if (Ptr) ExFreePoolWithTag(Ptr, QCSMMU_POOL_TAG);
}

PVOID QcSmmuAllocPhysPage(UINT64 *OutPa) {
    PHYSICAL_ADDRESS low, high, boundary;
    low.QuadPart      = 0LL;
    high.QuadPart     = 0x0000FFFFFFFFFFFFLL; /* 48-bit OAS */
    boundary.QuadPart = 0LL;

    PVOID va = MmAllocateContiguousMemorySpecifyCache(4096U, low, high, boundary, MmCached);
    if (!va) return NULL;
    RtlZeroMemory(va, 4096U);
    if (OutPa) {
        PHYSICAL_ADDRESS pa = MmGetPhysicalAddress(va);
        *OutPa = (UINT64)pa.QuadPart;
    }
    return va;
}

void QcSmmuFreePhysPage(PVOID Va) {
    if (Va) MmFreeContiguousMemory(Va);
}

void QcSmmuCleanCacheLine(PVOID Va, SIZE_T Bytes) {
    UINT8 *p   = (UINT8 *)((ULONG_PTR)Va & ~(ULONG_PTR)63U);
    UINT8 *end = (UINT8 *)Va + Bytes;
    while (p < end) {
        __asm__ __volatile__("dc cvac, %0" :: "r"(p) : "memory");
        p += 64U;
    }
    __asm__ __volatile__("dsb sy" ::: "memory");
}

void QcSmmuSpinLockInit(KSPIN_LOCK *Lock) {
    KeInitializeSpinLock(Lock);
}

KIRQL QcSmmuSpinLockAcquire(KSPIN_LOCK *Lock) {
    KIRQL irql;
    KeAcquireSpinLock(Lock, &irql);
    return irql;
}

void QcSmmuSpinLockRelease(KSPIN_LOCK *Lock, KIRQL OldIrql) {
    KeReleaseSpinLock(Lock, OldIrql);
}

LONG QcSmmuAtomicInc(volatile LONG *Val) {
    return InterlockedIncrement(Val);
}

LONG QcSmmuAtomicDec(volatile LONG *Val) {
    return InterlockedDecrement(Val);
}

/* ==================== Upgrade 2: Native Windows PoFx Platform Bridge ==================== */

static PO_FX_COMPONENT_IDLE_STATE g_PoFxAppsIdleStates[2] = {
    { 0ULL,     0ULL,     100U }, /* F0 Active */
    { 1000ULL,  50000ULL, 10U  }, /* F1 Idle (100us latency, 5ms residency) */
};

static PO_FX_COMPONENT_IDLE_STATE g_PoFxKgslIdleStates[2] = {
    { 0ULL,     0ULL,     100U }, /* F0 Active */
    { 1000ULL,  50000ULL, 0U   }, /* F1 Idle / Slumber (coordinates gpu_cc_cx_gdsc via SMMC.bin) */
};

static VOID PoFxCbComponentActiveCondition(PVOID Context, ULONG Component) {
    QcSmmuPoFxOnComponentActive((QCSMMU_DEVICE_CTX *)Context, (UINT32)Component);
}

static VOID PoFxCbComponentIdleCondition(PVOID Context, ULONG Component) {
    QcSmmuPoFxOnComponentIdleCondition((QCSMMU_DEVICE_CTX *)Context, (UINT32)Component);
}

static VOID PoFxCbComponentIdleState(PVOID Context, ULONG Component, ULONG State) {
    QcSmmuPoFxOnComponentIdleState((QCSMMU_DEVICE_CTX *)Context, (UINT32)Component, (UINT32)State);
}

static VOID PoFxCbDevicePowerRequired(PVOID Context) {
    QcSmmuPoFxOnDevicePowerRequired((QCSMMU_DEVICE_CTX *)Context);
}

static VOID PoFxCbDevicePowerNotRequired(PVOID Context) {
    QcSmmuPoFxOnDevicePowerNotRequired((QCSMMU_DEVICE_CTX *)Context);
}

void QcSmmuPlatformPoFxActivate(QCSMMU_DEVICE_CTX *Ctx, UINT32 Component) {
    if (!Ctx || !Ctx->PoFx.PoHandle) return;
    PoFxActivateComponent((POHANDLE)Ctx->PoFx.PoHandle, (ULONG)Component, 0U);
}

void QcSmmuPlatformPoFxIdle(QCSMMU_DEVICE_CTX *Ctx, UINT32 Component) {
    if (!Ctx || !Ctx->PoFx.PoHandle) return;
    PoFxIdleComponent((POHANDLE)Ctx->PoFx.PoHandle, (ULONG)Component, 0U);
}

void QcSmmuPlatformPoFxCompleteIdleCondition(QCSMMU_DEVICE_CTX *Ctx, UINT32 Component) {
    if (!Ctx || !Ctx->PoFx.PoHandle) return;
    PoFxCompleteIdleCondition((POHANDLE)Ctx->PoFx.PoHandle, (ULONG)Component);
}

void QcSmmuPlatformPoFxCompleteIdleState(QCSMMU_DEVICE_CTX *Ctx, UINT32 Component) {
    if (!Ctx || !Ctx->PoFx.PoHandle) return;
    PoFxCompleteIdleState((POHANDLE)Ctx->PoFx.PoHandle, (ULONG)Component);
}

void QcSmmuPlatformPoFxCompleteDevicePowerNotRequired(QCSMMU_DEVICE_CTX *Ctx) {
    if (!Ctx || !Ctx->PoFx.PoHandle) return;
    PoFxCompleteDevicePowerNotRequired((POHANDLE)Ctx->PoFx.PoHandle);
}

void QcSmmuPlatformPoFxReportDevicePoweredOn(QCSMMU_DEVICE_CTX *Ctx) {
    if (!Ctx || !Ctx->PoFx.PoHandle) return;
    PoFxReportDevicePoweredOn((POHANDLE)Ctx->PoFx.PoHandle);
}

static void register_pofx_device(WDFDEVICE Device, QCSMMU_DEVICE_CTX *Ctx) {
    QcSmmuPoFxInitState(Ctx, Ctx->PowerManaged);
    if (!Ctx->PowerManaged) return;

    PDEVICE_OBJECT pdo = WdfDeviceWdmGetPhysicalDevice(Device);
    if (!pdo) return;

    typedef struct _QCSMMU_POFX_DEVICE_2 {
        PO_FX_DEVICE_V1    Base;
        PO_FX_COMPONENT_V1 ExtraComp1;
    } QCSMMU_POFX_DEVICE_2;
    C_ASSERT(offsetof(QCSMMU_POFX_DEVICE_2, ExtraComp1) ==
             offsetof(PO_FX_DEVICE_V1, Components[0]) + sizeof(PO_FX_COMPONENT_V1));

    QCSMMU_POFX_DEVICE_2 dev2;
    RtlZeroMemory(&dev2, sizeof(dev2));

    PPO_FX_DEVICE_V1 pdev = &dev2.Base;
    pdev->Version                          = PO_FX_VERSION_V1;
    pdev->ComponentCount                   = QCSMMU_POFX_COMP_COUNT;
    pdev->ComponentActiveConditionCallback = PoFxCbComponentActiveCondition;
    pdev->ComponentIdleConditionCallback   = PoFxCbComponentIdleCondition;
    pdev->ComponentIdleStateCallback       = PoFxCbComponentIdleState;
    pdev->DevicePowerRequiredCallback      = PoFxCbDevicePowerRequired;
    pdev->DevicePowerNotRequiredCallback   = PoFxCbDevicePowerNotRequired;
    pdev->PowerControlCallback             = NULL;
    pdev->DeviceContext                    = (PVOID)Ctx;

    /* Component 0 = APPS_SMMU (0x15000000) */
    dev2.Base.Components[0].Id                       = QCSMMU_GUID_ATCU;
    dev2.Base.Components[0].IdleStateCount           = 2U;
    dev2.Base.Components[0].DeepestWakeableIdleState = 0U;
    dev2.Base.Components[0].IdleStates               = g_PoFxAppsIdleStates;

    /* Component 1 = KGSL_SMMU (0x03DA0000) */
    dev2.ExtraComp1.Id                               = QCSMMU_GUID_MMU;
    dev2.ExtraComp1.IdleStateCount                   = 2U;
    dev2.ExtraComp1.DeepestWakeableIdleState         = 0U;
    dev2.ExtraComp1.IdleStates                       = g_PoFxKgslIdleStates;

    POHANDLE po_handle = NULL;
    NTSTATUS st = PoFxRegisterDevice(pdo, (PPO_FX_DEVICE)pdev, &po_handle);
    if (NT_SUCCESS(st) && po_handle != NULL) {
        QcSmmuPoFxMarkRegistered(Ctx, (PVOID)po_handle);
        PoFxSetComponentLatency(po_handle, QCSMMU_POFX_COMP_APPS, 1000ULL);
        PoFxSetComponentResidency(po_handle, QCSMMU_POFX_COMP_APPS, 50000ULL);
        PoFxSetComponentLatency(po_handle, QCSMMU_POFX_COMP_KGSL, 1000ULL);
        PoFxSetComponentResidency(po_handle, QCSMMU_POFX_COMP_KGSL, 50000ULL);

        /*
         * Per Windows PoFx contract (verified in ARM64 ntoskrnl.exe @ RVA 0x517098..0x5170c0):
         * PoFxStartDevicePowerManagement internally calls PoFxIdleComponent on EVERY component!
         * Acquire AppsSystemSafetyHold (Comp 0: 1 -> 2) BEFORE Start so Comp 0 stays continuously
         * F0 Active (2 -> 1), while Comp 1 (KGSL_SMMU) drops cleanly 1 -> 0 to F1 Idle!
         */
        QcSmmuPoFxSetAppsSystemSafetyHold(Ctx, TRUE);
        PoFxStartDevicePowerManagement(po_handle);
        QcSmmuPoFxMarkStarted(Ctx);
    }
}

static void unregister_pofx_device(QCSMMU_DEVICE_CTX *Ctx) {
    if (!Ctx) return;
    POHANDLE po_handle = (POHANDLE)Ctx->PoFx.PoHandle;
    if (po_handle != NULL) {
        /* Release S0 hold cleanly while Registered=1 so PoFxUnregisterDevice sees balanced refs */
        QcSmmuPoFxSetAppsSystemSafetyHold(Ctx, FALSE);
        PoFxUnregisterDevice(po_handle);
    }
    QcSmmuPoFxTeardown(Ctx);
}

/* ==================== Registry Configuration & OFFI/CTXI/S2CB Overlay Loader ==================== */

static BOOLEAN read_reg_dword(WDFKEY Key, PCWSTR Name, UINT32 *OutVal) {
    UNICODE_STRING us;
    RtlInitUnicodeString(&us, Name);
    ULONG val = 0U;
    NTSTATUS st = WdfRegistryQueryULong(Key, &us, &val);
    if (NT_SUCCESS(st)) {
        *OutVal = val;
        return TRUE;
    }
    return FALSE;
}

static BOOLEAN read_reg_binary(WDFKEY ParentKey, PCWSTR SubKeyPath, PCWSTR ValueName,
                               UINT8 *OutBuf, ULONG BufCap, ULONG *OutLen)
{
    WDFKEY sub = NULL;
    UNICODE_STRING sub_us;
    RtlInitUnicodeString(&sub_us, SubKeyPath);
    if (!NT_SUCCESS(WdfRegistryOpenKey(ParentKey, &sub_us, KEY_READ, WDF_NO_OBJECT_ATTRIBUTES, &sub))) {
        return FALSE;
    }

    UNICODE_STRING val_us;
    RtlInitUnicodeString(&val_us, ValueName);
    ULONG queried = 0U;
    ULONG vtype   = 0U;
    NTSTATUS st = WdfRegistryQueryValue(sub, &val_us, BufCap, OutBuf, &queried, &vtype);
    WdfRegistryClose(sub);
    if (NT_SUCCESS(st) && vtype == REG_BINARY && queried > 0U && queried <= BufCap) {
        *OutLen = queried;
        return TRUE;
    }
    return FALSE;
}

static WCHAR hex_nibble(UINT8 v) {
    v &= 0x0FU;
    return (v < 10U) ? (WCHAR)(L'0' + v) : (WCHAR)(L'A' + (v - 10U));
}

/* Format L"0\\S2CB\\0xXX\\0xYY\\0xZZ" freestanding (zero CRT dependency) */
static void format_s2cb_subkey(QCSMMU_SMMU_TARGET Target, UINT8 ClientId, UINT8 Acvm, UINT8 CbIdx, WCHAR Out[32]) {
    Out[0]  = (Target == QCSMMU_TARGET_APPS_SMMU) ? L'0' : L'1';
    Out[1]  = L'\\';
    Out[2]  = L'S'; Out[3]  = L'2'; Out[4]  = L'C'; Out[5]  = L'B'; Out[6] = L'\\';
    Out[7]  = L'0'; Out[8]  = L'x'; Out[9]  = hex_nibble(ClientId >> 4); Out[10] = hex_nibble(ClientId);
    Out[11] = L'\\';
    Out[12] = L'0'; Out[13] = L'x'; Out[14] = hex_nibble(Acvm >> 4);     Out[15] = hex_nibble(Acvm);
    Out[16] = L'\\';
    Out[17] = L'0'; Out[18] = L'x'; Out[19] = hex_nibble(CbIdx >> 4);    Out[20] = hex_nibble(CbIdx);
    Out[21] = L'\0';
}

static void load_ctxi_s2cb_from_root(WDFKEY RootKey, QCSMMU_DEVICE_CTX *Ctx) {
    UINT8 bin_buf[256];
    ULONG bin_len = 0U;

    for (UINT32 tgt = 0U; tgt < 2U; tgt++) {
        PCWSTR ctxi_path = (tgt == 0U) ? L"0\\CTXI" : L"1\\CTXI";
        if (read_reg_binary(RootKey, ctxi_path, L"MAP", bin_buf, sizeof(bin_buf), &bin_len)) {
            UINT32 start_idx = Ctx->RegOverlay.CtxiCount[tgt];
            (void)QcSmmuRegParseCtxi(Ctx, (QCSMMU_SMMU_TARGET)tgt, bin_buf, bin_len);
            UINT32 end_idx = Ctx->RegOverlay.CtxiCount[tgt];
            for (UINT32 i = start_idx; i < end_idx; i++) {
                const QCSMMU_CTXI_ENTRY *ce = &Ctx->RegOverlay.Ctxi[tgt][i];
                WCHAR s2cb_path[32];
                format_s2cb_subkey((QCSMMU_SMMU_TARGET)tgt, ce->ClientId, ce->Acvm, ce->CbIdx, s2cb_path);
                UINT8 s2_buf[64];
                ULONG s2_len = 0U;
                if (read_reg_binary(RootKey, s2cb_path, L"MAP", s2_buf, sizeof(s2_buf), &s2_len)) {
                    (void)QcSmmuRegApplyS2cb(Ctx, (QCSMMU_SMMU_TARGET)tgt,
                                             ce->ClientId, ce->Acvm, ce->CbIdx, s2_buf, s2_len);
                }
            }
        }
    }
}

static void load_registry_config(WDFDEVICE Device, QCSMMU_DEVICE_CTX *Ctx) {
    Ctx->EnableMask          = QCSMMU_ENABLE_MASK_DEFAULT;
    Ctx->IoCoherentPtw       = TRUE;
    Ctx->EnablePtCaching     = TRUE;
    Ctx->EnableGuardPages    = TRUE;
    Ctx->EnableFastResume    = TRUE;
    Ctx->EnableStallOnFault  = FALSE;
    Ctx->DynamicCbAssignment = TRUE;
    Ctx->PowerManaged        = TRUE;
    Ctx->MdpArid             = 0x00030000U;
    QcSmmuRegOverlayInit(&Ctx->RegOverlay);

    WDFKEY key = NULL;
    if (NT_SUCCESS(WdfDriverOpenParametersRegistryKey(WdfDeviceGetDriver(Device), KEY_READ, WDF_NO_OBJECT_ATTRIBUTES, &key))) {
        UINT32 v = 0U;
        if (read_reg_dword(key, L"EnableMask", &v))             Ctx->EnableMask          = v;
        if (read_reg_dword(key, L"EnableIOCoherentPTW", &v))    Ctx->IoCoherentPtw       = (v != 0U);
        if (read_reg_dword(key, L"EnablePtCaching", &v))        Ctx->EnablePtCaching     = (v != 0U);
        if (read_reg_dword(key, L"EnableGuardPages", &v))       Ctx->EnableGuardPages    = (v != 0U);
        if (read_reg_dword(key, L"EnableFastResume", &v))       Ctx->EnableFastResume    = (v != 0U);
        if (read_reg_dword(key, L"DynamicCBAssignment", &v))    Ctx->DynamicCbAssignment = (v != 0U);
        if (read_reg_dword(key, L"PowerManaged", &v))           Ctx->PowerManaged        = (v != 0U);
        if (read_reg_dword(key, L"MdpAridFromIORTData", &v))    Ctx->MdpArid             = v;
        /* EnableSMMUStallOnFault stays 0 (HUPCF=1, CFCFG=0) to prevent NoC watchdog hangs */

        /* Load Parameters\0\OFFI and Parameters\1\OFFI (7-byte offset maps) */
        UINT8 offi_buf[16];
        ULONG offi_len = 0U;
        if (read_reg_binary(key, L"0\\OFFI", L"OFFSETS", offi_buf, sizeof(offi_buf), &offi_len)) {
            (void)QcSmmuRegParseOffi(Ctx, QCSMMU_TARGET_APPS_SMMU, offi_buf, offi_len);
        }
        if (read_reg_binary(key, L"1\\OFFI", L"OFFSETS", offi_buf, sizeof(offi_buf), &offi_len)) {
            (void)QcSmmuRegParseOffi(Ctx, QCSMMU_TARGET_KGSL_SMMU, offi_buf, offi_len);
        }

        /* Optional CTXI/S2CB overlay under Services\qcsmmu8750\Parameters */
        load_ctxi_s2cb_from_root(key, Ctx);
        WdfRegistryClose(key);
    }

    /* Also load optional CTXI/S2CB overlay from Software/Driver key (qcsmmu8380.inf schema) */
    WDFKEY drv_key = NULL;
    if (NT_SUCCESS(WdfDeviceOpenRegistryKey(Device, PLUGPLAY_REGKEY_DRIVER, KEY_READ, WDF_NO_OBJECT_ATTRIBUTES, &drv_key))) {
        load_ctxi_s2cb_from_root(drv_key, Ctx);
        WdfRegistryClose(drv_key);
    }
}

/* ==================== Diagnostic IOCTL Queue (\\.\QcSmmu8750) ==================== */

static VOID QcSmmuEvtIoDeviceControl(
    WDFQUEUE   Queue,
    WDFREQUEST Request,
    size_t     OutputBufferLength,
    size_t     InputBufferLength,
    ULONG      IoControlCode)
{
    (void)InputBufferLength;
    WDFDEVICE device = WdfIoQueueGetDevice(Queue);
    QCSMMU_DEVICE_CTX *ctx = QcSmmuGetDeviceContext(device);
    NTSTATUS st = STATUS_INVALID_DEVICE_REQUEST;
    size_t bytes_out = 0;

    if (IoControlCode == IOCTL_QCSMMU8750_GET_STATS) {
        if (OutputBufferLength < sizeof(QCSMMU8750_STATS)) {
            st = STATUS_BUFFER_TOO_SMALL;
        } else {
            PQCSMMU8750_STATS stats = NULL;
            st = WdfRequestRetrieveOutputBuffer(Request, sizeof(QCSMMU8750_STATS), (PVOID *)&stats, NULL);
            if (NT_SUCCESS(st)) {
                RtlZeroMemory(stats, sizeof(QCSMMU8750_STATS));
                QcSmmuHwFillStats(ctx, stats);
                bytes_out = sizeof(QCSMMU8750_STATS);
            }
        }
    } else if (IoControlCode == IOCTL_QCSMMU8750_GET_TABLE) {
        const size_t need = SM8750_HYP_TABLE_ROW_COUNT * 16U;
        if (OutputBufferLength < need) {
            st = STATUS_BUFFER_TOO_SMALL;
        } else {
            UINT8 *buf = NULL;
            st = WdfRequestRetrieveOutputBuffer(Request, need, (PVOID *)&buf, NULL);
            if (NT_SUCCESS(st)) {
                for (UINT32 i = 0; i < SM8750_HYP_TABLE_ROW_COUNT; i++) {
                    const SM8750_HYP_SMMU_ROW *r = &g_Sm8750HypSmmuTable[i];
                    UINT8 *o = buf + i * 16U;
                    o[0] = r->NodeIdx;
                    o[1] = r->EntryIdx;
                    o[2] = r->Vmid;
                    o[3] = r->F0Flags;
                    *(UINT16 *)(o + 4)  = r->SidBase;
                    *(UINT16 *)(o + 6)  = r->SmrMask;
                    o[8] = r->Target;
                    o[9] = r->Policy;
                    *(UINT16 *)(o + 10) = r->IdCount;
                    *(UINT32 *)(o + 12) = r->RawF0;
                }
                bytes_out = need;
            }
        }
    }

    WdfRequestCompleteWithInformation(Request, st, bytes_out);
}

/* ==================== PnP & Power Callbacks ==================== */

static NTSTATUS QcSmmuEvtPrepareHardware(
    WDFDEVICE    Device,
    WDFCMRESLIST ResourcesRaw,
    WDFCMRESLIST ResourcesTranslated)
{
    (void)ResourcesRaw; (void)ResourcesTranslated;
    QCSMMU_DEVICE_CTX *ctx = QcSmmuGetDeviceContext(Device);

    load_registry_config(Device, ctx);

    NTSTATUS st = QcSmmuHwInit(ctx);
    if (!NT_SUCCESS(st)) return st;

    /* Register 2-Component PoFx (both Comp 0 & Comp 1 start Active F0) */
    register_pofx_device(Device, ctx);

    /* Upgrade 3: Full Live Read-Only XBL SMR/CB Auto-Discovery on APPS_SMMU & KGSL_SMMU */
    QcSmmuPopulateXblEntries(ctx);

    st = QcSmmuInitDomains(ctx);
    if (!NT_SUCCESS(st)) {
        unregister_pofx_device(ctx);
        QcSmmuHwDeinit(ctx);
        return st;
    }

    /* Provision idempotent CCA S1-bypass CB+SMR for $QUP1 (0x00B6/0x00A3) */
    QcSmmuHwProvisionStaticBypass(ctx);

    /* Keep APPS_SMMU active (pcie_qtb opt-out-halting protection); allow KGSL_SMMU to idle to F1 until GPU attaches */
    QcSmmuPoFxFinishBootInit(ctx);

    g_QcSmmuCtx = ctx;
    return STATUS_SUCCESS;
}

static NTSTATUS QcSmmuEvtReleaseHardware(WDFDEVICE Device, WDFCMRESLIST ResourcesTranslated) {
    (void)ResourcesTranslated;
    QCSMMU_DEVICE_CTX *ctx = QcSmmuGetDeviceContext(Device);
    if (g_QcSmmuCtx == ctx) {
        g_QcSmmuCtx = NULL;
    }
    QcSmmuCleanupDomains(ctx);
    unregister_pofx_device(ctx);
    QcSmmuHwDeinit(ctx);
    return STATUS_SUCCESS;
}

static NTSTATUS QcSmmuEvtD0Entry(WDFDEVICE Device, WDF_POWER_DEVICE_STATE PreviousState) {
    QCSMMU_DEVICE_CTX *ctx = QcSmmuGetDeviceContext(Device);
    QcSmmuPoFxSetAppsSystemSafetyHold(ctx, TRUE);
    if (PreviousState == WdfPowerDeviceD3Final) {
        (void)QcSmmuSetMdpPassThrough(ctx, FALSE);
        QcSmmuHwProvisionStaticBypass(ctx);
        if (ctx->EnableFastResume) {
            QcSmmuHwRestoreAttachedDomains(ctx);
        }
    }
    return STATUS_SUCCESS;
}

static NTSTATUS QcSmmuEvtD0Exit(WDFDEVICE Device, WDF_POWER_DEVICE_STATE TargetState) {
    QCSMMU_DEVICE_CTX *ctx = QcSmmuGetDeviceContext(Device);
    if (TargetState >= WdfPowerDeviceD3Final) {
        (void)QcSmmuSetMdpPassThrough(ctx, TRUE);
        /* v2.0.0.2: Release APPS system safety hold ONLY on S5/removal (D3Final),
         * NEVER during Modern Standby D3 so pcie_qtb/Display/UFS/QUP1 never lose APPS_SMMU power! */
        QcSmmuPoFxSetAppsSystemSafetyHold(ctx, FALSE);
    }
    return STATUS_SUCCESS;
}

/* ==================== EvtDeviceAdd (ACPI\QCOM0FF9 & ACPI\QCOM0F09) ==================== */

static NTSTATUS QcSmmuEvtDeviceAdd(WDFDRIVER Driver, PWDFDEVICE_INIT DeviceInit) {
    (void)Driver;

    /* Unnamed PnP FDO + INF SDDL "D:P(A;;GA;;;SY)(A;;GA;;;BA)" + FILE_DEVICE_SECURE_OPEN */
    WdfDeviceInitSetCharacteristics(DeviceInit, FILE_DEVICE_SECURE_OPEN, FALSE);

    WDF_PNPPOWER_EVENT_CALLBACKS pnp;
    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&pnp);
    pnp.EvtDevicePrepareHardware = QcSmmuEvtPrepareHardware;
    pnp.EvtDeviceReleaseHardware = QcSmmuEvtReleaseHardware;
    pnp.EvtDeviceD0Entry         = QcSmmuEvtD0Entry;
    pnp.EvtDeviceD0Exit          = QcSmmuEvtD0Exit;
    WdfDeviceInitSetPnpPowerEventCallbacks(DeviceInit, &pnp);

    WDF_OBJECT_ATTRIBUTES attrs;
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attrs, QCSMMU_DEVICE_CTX);

    WDFDEVICE device = NULL;
    NTSTATUS st = WdfDeviceCreate(&DeviceInit, &attrs, &device);
    if (!NT_SUCCESS(st)) return st;

    QCSMMU_DEVICE_CTX *ctx = QcSmmuGetDeviceContext(device);
    RtlZeroMemory(ctx, sizeof(*ctx));
    ctx->BarkerFront = QCSMMU_CONFIG_BARKER_FRONT;
    ctx->BarkerBack  = QCSMMU_CONFIG_BARKER_BACK;
    ctx->WdfDevice   = (PVOID)device;

    /* Diagnostic symbolic link \\.\QcSmmu8750 */
    DECLARE_CONST_UNICODE_STRING(sym_link, L"\\DosDevices\\QcSmmu8750");
    (void)WdfDeviceCreateSymbolicLink(device, &sym_link);

    /* Non-power-managed IOCTL queue so diagnostics never stall on D-state */
    WDF_IO_QUEUE_CONFIG qcfg;
    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&qcfg, WdfIoQueueDispatchParallel);
    qcfg.PowerManaged       = WdfFalse;
    qcfg.EvtIoDeviceControl = QcSmmuEvtIoDeviceControl;
    st = WdfIoQueueCreate(device, &qcfg, WDF_NO_OBJECT_ATTRIBUTES, NULL);
    if (!NT_SUCCESS(st)) return st;

    /* Register ALL 3 'MMUI' QueryInterface GUIDs: V3 (400 B), V4 (408 B), V5 (416 B) */
    SMMU_DRIVER_INTERFACE_2 iface;
    WDF_QUERY_INTERFACE_CONFIG qi;

    QcSmmuInitInterfaceTable(&iface, ctx, WdfDeviceInterfaceReferenceNoOp, WdfDeviceInterfaceDereferenceNoOp,
                             (USHORT)SMMU_INTERFACE_V0_SIZE, (USHORT)SMMU_INTERFACE_V0_VERSION);
    WDF_QUERY_INTERFACE_CONFIG_INIT(&qi, (PINTERFACE)&iface, &QCSMMU_GUID_V3, NULL);
    st = WdfDeviceAddQueryInterface(device, &qi);
    if (!NT_SUCCESS(st)) return st;

    QcSmmuInitInterfaceTable(&iface, ctx, WdfDeviceInterfaceReferenceNoOp, WdfDeviceInterfaceDereferenceNoOp,
                             (USHORT)SMMU_INTERFACE_V1_SIZE, (USHORT)SMMU_INTERFACE_V1_VERSION);
    WDF_QUERY_INTERFACE_CONFIG_INIT(&qi, (PINTERFACE)&iface, &QCSMMU_GUID_V4, NULL);
    st = WdfDeviceAddQueryInterface(device, &qi);
    if (!NT_SUCCESS(st)) return st;

    QcSmmuInitInterfaceTable(&iface, ctx, WdfDeviceInterfaceReferenceNoOp, WdfDeviceInterfaceDereferenceNoOp,
                             (USHORT)SMMU_INTERFACE_V2_SIZE, (USHORT)SMMU_INTERFACE_V2_VERSION);
    WDF_QUERY_INTERFACE_CONFIG_INIT(&qi, (PINTERFACE)&iface, &QCSMMU_GUID_V5, NULL);
    st = WdfDeviceAddQueryInterface(device, &qi);
    if (!NT_SUCCESS(st)) return st;

    /* Upgrade 1: Publish BOTH ATCU ({36079AE4}) AND MMU ({9833C712}) Device Interfaces */
    st = WdfDeviceCreateDeviceInterface(device, &QCSMMU_GUID_ATCU, NULL);
    if (!NT_SUCCESS(st)) return st;

    st = WdfDeviceCreateDeviceInterface(device, &QCSMMU_GUID_MMU, NULL);
    if (!NT_SUCCESS(st)) return st;

    WDF_DEVICE_PNP_CAPABILITIES pnp_caps;
    WDF_DEVICE_PNP_CAPABILITIES_INIT(&pnp_caps);
    pnp_caps.Removable         = WdfFalse;
    pnp_caps.SurpriseRemovalOK = WdfFalse;
    WdfDeviceSetPnpCapabilities(device, &pnp_caps);

    return STATUS_SUCCESS;
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath) {
    WDF_DRIVER_CONFIG cfg;
    WDF_DRIVER_CONFIG_INIT(&cfg, QcSmmuEvtDeviceAdd);
    cfg.DriverPoolTag = QCSMMU_POOL_TAG;
    return WdfDriverCreate(DriverObject, RegistryPath, WDF_NO_OBJECT_ATTRIBUTES, &cfg, WDF_NO_HANDLE);
}
