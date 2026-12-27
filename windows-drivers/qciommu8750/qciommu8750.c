/*
 * qciommu8750.c — Native SM8750P (NP05J) Windows 11 ARM64 KMDF 1.33 IOMMU Driver
 *
 * Clean-room replacement for qciommu8480.sys (.niat patch) + np05j_smmu500.sys + qciommuext8480.inf
 * binding directly to ACPI\QCOM0FF9.
 *
 * Features:
 *   - Binary-exact Qualcomm SMMU_DRIVER_INTERFACE_2 (ATCU discovery + V3 400B, V4 408B, V5 416B)
 *   - Built-in 177-row SM8750P hyp.img IORT policy table (strictly VMID 0x03 HLOS only!)
 *   - Direct ARM CoreLink MMU-500 backend for APPS_SMMU (0x15000000, CB 6..82, SMR 6..126, MdpCb)
 *     and KGSL_SMMU (0x03DA0000, SIDs {0,1,4,5,7} only) — ZERO ntoskrnl / IORT dependency!
 *   - Admin/System SDDL-guarded diagnostic interface \\.\QcIommu8750
 */
#include "include/qciommu8750_internal.h"

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(QCIOMMU_DEVICE_CTX, QcIommuGetDeviceContext)

QCIOMMU_DEVICE_CTX *g_QcIommuCtx = NULL;

/* ==================== Platform Allocation / Lock / Cache Primitives ==================== */

PVOID QcIommuAllocZero(SIZE_T Bytes) {
    PVOID p = ExAllocatePool2(POOL_FLAG_NON_PAGED, Bytes, QCIOMMU_POOL_TAG);
    if (p) RtlZeroMemory(p, Bytes);
    return p;
}

void QcIommuFree(PVOID Ptr) {
    if (Ptr) ExFreePoolWithTag(Ptr, QCIOMMU_POOL_TAG);
}

PVOID QcIommuAllocPhysPage(UINT64 *OutPa) {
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

void QcIommuFreePhysPage(PVOID Va) {
    if (Va) MmFreeContiguousMemory(Va);
}

void QcIommuCleanCacheLine(PVOID Va, SIZE_T Bytes) {
    UINT8 *p   = (UINT8 *)((ULONG_PTR)Va & ~(ULONG_PTR)63U);
    UINT8 *end = (UINT8 *)Va + Bytes;
    while (p < end) {
        __asm__ __volatile__("dc cvac, %0" :: "r"(p) : "memory");
        p += 64U;
    }
    __asm__ __volatile__("dsb sy" ::: "memory");
}

void QcIommuSpinLockInit(KSPIN_LOCK *Lock) {
    KeInitializeSpinLock(Lock);
}

KIRQL QcIommuSpinLockAcquire(KSPIN_LOCK *Lock) {
    KIRQL irql;
    KeAcquireSpinLock(Lock, &irql);
    return irql;
}

void QcIommuSpinLockRelease(KSPIN_LOCK *Lock, KIRQL OldIrql) {
    KeReleaseSpinLock(Lock, OldIrql);
}

LONG QcIommuAtomicInc(volatile LONG *Val) {
    return InterlockedIncrement(Val);
}

LONG QcIommuAtomicDec(volatile LONG *Val) {
    return InterlockedDecrement(Val);
}

/* ==================== Registry Configuration Loader ==================== */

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

static void load_registry_config(WDFDEVICE Device, QCIOMMU_DEVICE_CTX *Ctx) {
    Ctx->EnableMask       = QCIOMMU_ENABLE_MASK_DEFAULT;
    Ctx->IoCoherentPtw    = TRUE;
    Ctx->EnablePtCaching  = TRUE;
    Ctx->EnableGuardPages = TRUE;
    Ctx->EnableFastResume = TRUE;
    Ctx->MdpArid          = 0x00030000U;

    WDFKEY key = NULL;
    if (NT_SUCCESS(WdfDriverOpenParametersRegistryKey(WdfDeviceGetDriver(Device), KEY_READ, WDF_NO_OBJECT_ATTRIBUTES, &key))) {
        UINT32 v = 0U;
        if (read_reg_dword(key, L"EnableMask", &v))           Ctx->EnableMask       = v;
        if (read_reg_dword(key, L"EnableIOCoherentPTW", &v))  Ctx->IoCoherentPtw    = (v != 0U);
        if (read_reg_dword(key, L"EnablePtCaching", &v))      Ctx->EnablePtCaching  = (v != 0U);
        if (read_reg_dword(key, L"EnableGuardPages", &v))     Ctx->EnableGuardPages = (v != 0U);
        if (read_reg_dword(key, L"EnableFastResume", &v))     Ctx->EnableFastResume = (v != 0U);
        if (read_reg_dword(key, L"MdpAridFromIORTData", &v))  Ctx->MdpArid          = v;
        WdfRegistryClose(key);
    }
}

/* ==================== Diagnostic IOCTL Queue (\\.\QcIommu8750) ==================== */

static VOID QcIommuEvtIoDeviceControl(
    WDFQUEUE   Queue,
    WDFREQUEST Request,
    size_t     OutputBufferLength,
    size_t     InputBufferLength,
    ULONG      IoControlCode)
{
    (void)InputBufferLength;
    WDFDEVICE device = WdfIoQueueGetDevice(Queue);
    QCIOMMU_DEVICE_CTX *ctx = QcIommuGetDeviceContext(device);
    NTSTATUS st = STATUS_INVALID_DEVICE_REQUEST;
    size_t bytes_out = 0;

    if (IoControlCode == IOCTL_QCIOMMU8750_GET_STATS) {
        if (OutputBufferLength < sizeof(QCIOMMU8750_STATS)) {
            st = STATUS_BUFFER_TOO_SMALL;
        } else {
            PQCIOMMU8750_STATS stats = NULL;
            st = WdfRequestRetrieveOutputBuffer(Request, sizeof(QCIOMMU8750_STATS), (PVOID *)&stats, NULL);
            if (NT_SUCCESS(st)) {
                RtlZeroMemory(stats, sizeof(QCIOMMU8750_STATS));
                QcIommuHwFillStats(ctx, stats);
                bytes_out = sizeof(QCIOMMU8750_STATS);
            }
        }
    } else if (IoControlCode == IOCTL_QCIOMMU8750_GET_TABLE) {
        /* Compact summary: 177 × 16-byte policy descriptors (NodeIdx,EntryIdx,Vmid,Flags,Sid,Mask,Target,Policy,RawF0,RawF2) */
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

static NTSTATUS QcIommuEvtPrepareHardware(
    WDFDEVICE    Device,
    WDFCMRESLIST ResourcesRaw,
    WDFCMRESLIST ResourcesTranslated)
{
    (void)ResourcesRaw; (void)ResourcesTranslated;
    QCIOMMU_DEVICE_CTX *ctx = QcIommuGetDeviceContext(Device);

    load_registry_config(Device, ctx);

    NTSTATUS st = QcIommuHwInit(ctx);
    if (!NT_SUCCESS(st)) return st;

    st = QcIommuInitDomains(ctx);
    if (!NT_SUCCESS(st)) {
        QcIommuHwDeinit(ctx);
        return st;
    }

    /* Provision CCA S1-bypass CB+SMR for $QUP1 VMID 0x03 DMA masters (gpi_dma1 0x00B6, qup1_se 0x00A3) */
    QcIommuHwProvisionStaticBypass(ctx);

    g_QcIommuCtx = ctx;
    return STATUS_SUCCESS;
}

static NTSTATUS QcIommuEvtReleaseHardware(WDFDEVICE Device, WDFCMRESLIST ResourcesTranslated) {
    (void)ResourcesTranslated;
    QCIOMMU_DEVICE_CTX *ctx = QcIommuGetDeviceContext(Device);
    if (g_QcIommuCtx == ctx) {
        g_QcIommuCtx = NULL;
    }
    QcIommuCleanupDomains(ctx);
    QcIommuHwDeinit(ctx);
    return STATUS_SUCCESS;
}

static NTSTATUS QcIommuEvtD0Entry(WDFDEVICE Device, WDF_POWER_DEVICE_STATE PreviousState) {
    QCIOMMU_DEVICE_CTX *ctx = QcIommuGetDeviceContext(Device);
    /* Exact qciommu8480 OnD0Entry (0x14000b680) parity: restore Display MdpCb & QUP1 bypass from D3Cold */
    if (PreviousState == WdfPowerDeviceD3Final) {
        (void)QcIommuSetMdpPassThrough(ctx, FALSE);
        QcIommuHwProvisionStaticBypass(ctx);
    }
    return STATUS_SUCCESS;
}

static NTSTATUS QcIommuEvtD0Exit(WDFDEVICE Device, WDF_POWER_DEVICE_STATE TargetState) {
    QCIOMMU_DEVICE_CTX *ctx = QcIommuGetDeviceContext(Device);
    /* Exact qciommu8480 OnD0Exit (0x14000c450) parity */
    if (TargetState == WdfPowerDeviceD3Final) {
        (void)QcIommuSetMdpPassThrough(ctx, TRUE);
    }
    return STATUS_SUCCESS;
}

/* ==================== EvtDeviceAdd (ACPI\QCOM0FF9) ==================== */

static NTSTATUS QcIommuEvtDeviceAdd(WDFDRIVER Driver, PWDFDEVICE_INIT DeviceInit) {
    (void)Driver;

    /*
     * Keep PnP FDO unnamed (exact parity with stock qciommu8480.sys OnDeviceAdd and
     * Np05jThermalPerf.c): calling WdfDeviceInitAssignSDDLString() on an unnamed
     * WDFDEVICE causes WdfDeviceCreate() to fail unconditionally with
     * STATUS_INVALID_SECURITY_DESCR (0xC0000079) per KMDF FxDevice::CreateDevice.
     * Device stack SDDL "D:P(A;;GA;;;SY)(A;;GA;;;BA)" is applied via INF
     * [QcIommu8750_HW_AddReg] HKR,,Security, and FILE_DEVICE_SECURE_OPEN enforces it
     * across relative opens.
     */
    WdfDeviceInitSetCharacteristics(DeviceInit, FILE_DEVICE_SECURE_OPEN, FALSE);

    WDF_PNPPOWER_EVENT_CALLBACKS pnp;
    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&pnp);
    pnp.EvtDevicePrepareHardware = QcIommuEvtPrepareHardware;
    pnp.EvtDeviceReleaseHardware = QcIommuEvtReleaseHardware;
    pnp.EvtDeviceD0Entry         = QcIommuEvtD0Entry;
    pnp.EvtDeviceD0Exit          = QcIommuEvtD0Exit;
    WdfDeviceInitSetPnpPowerEventCallbacks(DeviceInit, &pnp);

    WDF_OBJECT_ATTRIBUTES attrs;
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attrs, QCIOMMU_DEVICE_CTX);

    WDFDEVICE device = NULL;
    NTSTATUS st = WdfDeviceCreate(&DeviceInit, &attrs, &device);
    if (!NT_SUCCESS(st)) return st;

    QCIOMMU_DEVICE_CTX *ctx = QcIommuGetDeviceContext(device);
    RtlZeroMemory(ctx, sizeof(*ctx));
    ctx->BarkerFront = QCIOMMU_CONFIG_BARKER_FRONT;
    ctx->BarkerBack  = QCIOMMU_CONFIG_BARKER_BACK;
    ctx->WdfDevice   = (PVOID)device;

    /* Create diagnostic symbolic link \\.\QcIommu8750 (resolves PDO name on unnamed PnP FDO) */
    DECLARE_CONST_UNICODE_STRING(sym_link, L"\\DosDevices\\QcIommu8750");
    (void)WdfDeviceCreateSymbolicLink(device, &sym_link);

    /* Default IOCTL queue (non-power-managed so diagnostic reads never block on D-state) */
    WDF_IO_QUEUE_CONFIG qcfg;
    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&qcfg, WdfIoQueueDispatchParallel);
    qcfg.PowerManaged       = WdfFalse;
    qcfg.EvtIoDeviceControl = QcIommuEvtIoDeviceControl;
    st = WdfIoQueueCreate(device, &qcfg, WDF_NO_OBJECT_ATTRIBUTES, NULL);
    if (!NT_SUCCESS(st)) return st;

    /*
     * Register QueryInterface V0 (V3 GUID, 400 B), V1 (V4 GUID, 408 B), V2 (V5 GUID, 416 B).
     * Use WdfDeviceInterfaceReferenceNoOp / WdfDeviceInterfaceDereferenceNoOp matching stock
     * qciommu8480.sys (SmmuInterfaceReference/Dereference are no-ops) and qcpep8750.c, preventing
     * WDF_VIOLATION (0x10D, 0x7) if a client over-dereferences or leaks a ref across teardown.
     */
    SMMU_DRIVER_INTERFACE_2 iface;
    WDF_QUERY_INTERFACE_CONFIG qi;

    QcIommuInitInterfaceTable(&iface, ctx, WdfDeviceInterfaceReferenceNoOp, WdfDeviceInterfaceDereferenceNoOp,
                              (USHORT)SMMU_INTERFACE_V0_SIZE, (USHORT)SMMU_INTERFACE_V0_VERSION);
    WDF_QUERY_INTERFACE_CONFIG_INIT(&qi, (PINTERFACE)&iface, &QCIOMMU_GUID_V3, NULL);
    st = WdfDeviceAddQueryInterface(device, &qi);
    if (!NT_SUCCESS(st)) return st;

    QcIommuInitInterfaceTable(&iface, ctx, WdfDeviceInterfaceReferenceNoOp, WdfDeviceInterfaceDereferenceNoOp,
                              (USHORT)SMMU_INTERFACE_V1_SIZE, (USHORT)SMMU_INTERFACE_V1_VERSION);
    WDF_QUERY_INTERFACE_CONFIG_INIT(&qi, (PINTERFACE)&iface, &QCIOMMU_GUID_V4, NULL);
    st = WdfDeviceAddQueryInterface(device, &qi);
    if (!NT_SUCCESS(st)) return st;

    QcIommuInitInterfaceTable(&iface, ctx, WdfDeviceInterfaceReferenceNoOp, WdfDeviceInterfaceDereferenceNoOp,
                              (USHORT)SMMU_INTERFACE_V2_SIZE, (USHORT)SMMU_INTERFACE_V2_VERSION);
    WDF_QUERY_INTERFACE_CONFIG_INIT(&qi, (PINTERFACE)&iface, &QCIOMMU_GUID_V5, NULL);
    st = WdfDeviceAddQueryInterface(device, &qi);
    if (!NT_SUCCESS(st)) return st;

    /* Publish ATCU Device Interface for client discovery (qcdxkm/qcadsprpc/qcnspmcdm/qcadcm/qceva) */
    st = WdfDeviceCreateDeviceInterface(device, &QCIOMMU_GUID_ATCU, NULL);
    if (!NT_SUCCESS(st)) return st;

    /* Power/PnP capabilities matching qciommu8480 */
    WDF_DEVICE_PNP_CAPABILITIES pnp_caps;
    WDF_DEVICE_PNP_CAPABILITIES_INIT(&pnp_caps);
    pnp_caps.Removable         = WdfFalse;
    pnp_caps.SurpriseRemovalOK = WdfFalse;
    WdfDeviceSetPnpCapabilities(device, &pnp_caps);

    return STATUS_SUCCESS;
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath) {
    WDF_DRIVER_CONFIG cfg;
    WDF_DRIVER_CONFIG_INIT(&cfg, QcIommuEvtDeviceAdd);
    cfg.DriverPoolTag = QCIOMMU_POOL_TAG;
    return WdfDriverCreate(DriverObject, RegistryPath, WDF_NO_OBJECT_ATTRIBUTES, &cfg, WDF_NO_HANDLE);
}
