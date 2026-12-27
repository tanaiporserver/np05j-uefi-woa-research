/*
 * qcsyscache8750.c — Native SM8750P 6 MiB LLCC v6 System Cache Controller (KMDF 1.33)
 * Target: nubia REDMAGIC Astra (NP05J, Qualcomm SM8750P "Sun"/"Pakala", EL1 Gunyah)
 *         ACPI\VEN_QCOM&DEV_8783&SUBSYS_NUBI8750 / ACPI\QCOM8783
 *
 * Implements the Ghidra-verified qcdxkm8480.sys System Cache QueryInterface ABI:
 *   - DeviceInterface GUID: {48192C45-CCE1-4A40-864A-CBC9F78E10D8}
 *   - QueryInterface  GUID: {1643D540-05DC-46A9-AC5C-FCB5900E0AD8}
 *   - Two-phase fail-closed activation engine:
 *       Phase A (default, EnableHwActivation=0): zero MMIO maps/writes, spinlock refcounted.
 *       Phase B (opt-in,  EnableHwActivation=1): maps SM8750P LLCC bcast_or (0x26800000) &
 *                bcast_and (0x26C00000) and toggles TRP_ACT_CTRL_n / polls TRP_STATUS_n
 *                with bounded timeout (returns STATUS_IO_TIMEOUT safely; ZERO KeBugCheckEx!).
 *   - Read-only diagnostic IOCTL on \DosDevices\QcSysCache8750 (0x890).
 */

#include <ntddk.h>
#include <wdf.h>
#include "qcsyscache8750.h"

/* Compile-time ABI layout verification against qcdxkm8480.sys & qcsyscache8480.sys */
C_ASSERT(sizeof(SYSCACHE_SLICE_INFO) == 12U);
C_ASSERT(sizeof(SYSCACHE_INTERFACE) == SYSCACHE_INTERFACE_SIZE);
C_ASSERT(FIELD_OFFSET(SYSCACHE_INTERFACE, Signature) == 0x20U);
C_ASSERT(FIELD_OFFSET(SYSCACHE_INTERFACE, GetSliceInfo) == 0x28U);
C_ASSERT(FIELD_OFFSET(SYSCACHE_INTERFACE, ActivateSlice) == 0x30U);
C_ASSERT(FIELD_OFFSET(SYSCACHE_INTERFACE, DeactivateSlice) == 0x38U);

/* {48192C45-CCE1-4A40-864A-CBC9F78E10D8} */
static const GUID GUID_DEVINTERFACE_QCSYSCACHE = {
    0x48192c45U, 0xcce1U, 0x4a40U,
    { 0x86U, 0x4aU, 0xcbU, 0xc9U, 0xf7U, 0x8eU, 0x10U, 0xd8U }
};

/* {1643D540-05DC-46A9-AC5C-FCB5900E0AD8} */
static const GUID GUID_QUERYINTERFACE_QCSYSCACHE = {
    0x1643d540U, 0x05dcU, 0x46a9U,
    { 0xacU, 0x5cU, 0xfcU, 0xb5U, 0x90U, 0x0eU, 0x0aU, 0xd8U }
};

typedef struct _SYSCACHE_CTX {
    WDFDEVICE       Device;
    KSPIN_LOCK      Lock;
    PVOID           BcastOrBase;
    SIZE_T          BcastOrLen;
    PVOID           BcastAndBase;
    SIZE_T          BcastAndLen;
    QCSC_CORE_STATE Core;
} SYSCACHE_CTX, *PSYSCACHE_CTX;

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(SYSCACHE_CTX, GetSysCacheCtx)

EVT_WDF_DRIVER_DEVICE_ADD       SysCacheEvtDeviceAdd;
EVT_WDF_DEVICE_PREPARE_HARDWARE SysCacheEvtPrepareHardware;
EVT_WDF_DEVICE_RELEASE_HARDWARE SysCacheEvtReleaseHardware;
EVT_WDF_IO_QUEUE_IO_DEVICE_CONTROL SysCacheEvtIoDeviceControl;

/* ============================================================================
 * Phase B MMIO HAL Callbacks (invoked ONLY under SpinLock when EnableHwActivation == 1)
 * ============================================================================ */

static UINT32 SysCacheHalRead32(_In_ PVOID HalCtx, _In_ UINT32 Bank, _In_ UINT32 Offset)
{
    PSYSCACHE_CTX ctx = (PSYSCACHE_CTX)HalCtx;
    PVOID base;
    SIZE_T len;

    if (ctx == NULL || (Offset & 3U) != 0U) {
        return 0U;
    }
    if (Bank == QCSC_BANK_BCAST_OR) {
        base = ctx->BcastOrBase;
        len  = ctx->BcastOrLen;
    } else if (Bank == QCSC_BANK_BCAST_AND) {
        base = ctx->BcastAndBase;
        len  = ctx->BcastAndLen;
    } else {
        return 0U;
    }
    if (base == NULL || (SIZE_T)Offset + sizeof(ULONG) > len) {
        return 0U;
    }
    return (UINT32)READ_REGISTER_ULONG((volatile ULONG *)((PUCHAR)base + Offset));
}

static void SysCacheHalWrite32(
    _In_ PVOID  HalCtx,
    _In_ UINT32 Bank,
    _In_ UINT32 Offset,
    _In_ UINT32 Value
)
{
    PSYSCACHE_CTX ctx = (PSYSCACHE_CTX)HalCtx;
    PVOID base;
    SIZE_T len;

    if (ctx == NULL || (Offset & 3U) != 0U) {
        return;
    }
    if (Bank == QCSC_BANK_BCAST_OR) {
        base = ctx->BcastOrBase;
        len  = ctx->BcastOrLen;
    } else if (Bank == QCSC_BANK_BCAST_AND) {
        base = ctx->BcastAndBase;
        len  = ctx->BcastAndLen;
    } else {
        return;
    }
    if (base == NULL || (SIZE_T)Offset + sizeof(ULONG) > len) {
        return;
    }
    WRITE_REGISTER_ULONG((volatile ULONG *)((PUCHAR)base + Offset), (ULONG)Value);
}

static void SysCacheHalStallUs(_In_ PVOID HalCtx, _In_ UINT32 Microseconds)
{
    UNREFERENCED_PARAMETER(HalCtx);
    if (Microseconds > 0U && Microseconds <= 50U) {
        KeStallExecutionProcessor((ULONG)Microseconds);
    }
}

/* ============================================================================
 * QueryInterface Callbacks (DISPATCH_LEVEL-safe, NonPaged, SpinLock-protected)
 * ============================================================================ */

static VOID SysCacheInterfaceReference(_In_ PVOID Context)
{
    PSYSCACHE_CTX ctx = (PSYSCACHE_CTX)Context;
    KIRQL irql;

    if (ctx == NULL) {
        return;
    }
    KeAcquireSpinLock(&ctx->Lock, &irql);
    if (ctx->Core.InterfaceRefCount < 0xFFFFFFFFU) {
        ctx->Core.InterfaceRefCount++;
    }
    KeReleaseSpinLock(&ctx->Lock, irql);
}

static VOID SysCacheInterfaceDereference(_In_ PVOID Context)
{
    PSYSCACHE_CTX ctx = (PSYSCACHE_CTX)Context;
    KIRQL irql;

    if (ctx == NULL) {
        return;
    }
    KeAcquireSpinLock(&ctx->Lock, &irql);
    if (ctx->Core.InterfaceRefCount > 0U) {
        ctx->Core.InterfaceRefCount--;
    }
    KeReleaseSpinLock(&ctx->Lock, irql);
}

static NTSTATUS SysCacheGetSliceInfo(
    _In_    PVOID                Context,
    _Inout_ PSYSCACHE_SLICE_INFO SliceInfo
)
{
    PSYSCACHE_CTX ctx = (PSYSCACHE_CTX)Context;
    KIRQL irql;
    NTSTATUS status;

    if (ctx == NULL || SliceInfo == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    KeAcquireSpinLock(&ctx->Lock, &irql);
    status = QcSysCacheCoreGetSliceInfoLocked(&ctx->Core, SliceInfo);
    KeReleaseSpinLock(&ctx->Lock, irql);
    return status;
}

static NTSTATUS SysCacheActivateSlice(
    _In_ PVOID  Context,
    _In_ UINT32 ClientId
)
{
    PSYSCACHE_CTX ctx = (PSYSCACHE_CTX)Context;
    KIRQL irql;
    NTSTATUS status;

    if (ctx == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    KeAcquireSpinLock(&ctx->Lock, &irql);
    status = QcSysCacheCoreActivateSliceLocked(&ctx->Core, ClientId);
    KeReleaseSpinLock(&ctx->Lock, irql);
    return status;
}

static NTSTATUS SysCacheDeactivateSlice(
    _In_ PVOID  Context,
    _In_ UINT32 ClientId
)
{
    PSYSCACHE_CTX ctx = (PSYSCACHE_CTX)Context;
    KIRQL irql;
    NTSTATUS status;

    if (ctx == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    KeAcquireSpinLock(&ctx->Lock, &irql);
    status = QcSysCacheCoreDeactivateSliceLocked(&ctx->Core, ClientId);
    KeReleaseSpinLock(&ctx->Lock, irql);
    return status;
}

/* ============================================================================
 * Registry Parameters Loader (HKLM\...\Services\qcsyscache8750\Parameters)
 * ============================================================================ */

static VOID SysCacheLoadParameters(_In_ WDFDRIVER Driver, _Inout_ PSYSCACHE_CTX Ctx)
{
    WDFKEY key = NULL;
    UNICODE_STRING valName;
    ULONG val = 0U;
    UINT32 enableHw   = 0U;
    UINT32 baseOff    = QCSC_DEFAULT_ACT_CTRL_BASE_OFF;
    UINT32 stride     = QCSC_DEFAULT_ACT_CTRL_STRIDE;
    UINT32 timeoutUs  = QCSC_DEFAULT_POLL_TIMEOUT_US;
    UINT32 useAndCmpl = 1U;
    KIRQL irql;

    if (NT_SUCCESS(WdfDriverOpenParametersRegistryKey(
            Driver, KEY_READ, WDF_NO_OBJECT_ATTRIBUTES, &key)) &&
        key != NULL) {
        RtlInitUnicodeString(&valName, L"EnableHwActivation");
        if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
            enableHw = (val != 0U) ? 1U : 0U;
        }
        RtlInitUnicodeString(&valName, L"ActCtrlBaseOff");
        if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
            baseOff = val;
        }
        RtlInitUnicodeString(&valName, L"ActCtrlStride");
        if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
            stride = val;
        }
        RtlInitUnicodeString(&valName, L"PollTimeoutUs");
        if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
            timeoutUs = val;
        }
        RtlInitUnicodeString(&valName, L"UseBcastAndComplete");
        if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
            useAndCmpl = (val != 0U) ? 1U : 0U;
        }
        WdfRegistryClose(key);
    }

    KeAcquireSpinLock(&Ctx->Lock, &irql);
    QcSysCacheConfigureParams(&Ctx->Core, enableHw, baseOff, stride, timeoutUs, useAndCmpl);
    KeReleaseSpinLock(&Ctx->Lock, irql);
}

/* ============================================================================
 * Read-Only Diagnostic IOCTL Dispatcher (\DosDevices\QcSysCache8750)
 * ============================================================================ */

VOID SysCacheEvtIoDeviceControl(
    _In_ WDFQUEUE   Queue,
    _In_ WDFREQUEST Request,
    _In_ size_t     OutputBufferLength,
    _In_ size_t     InputBufferLength,
    _In_ ULONG      IoControlCode
)
{
    PSYSCACHE_CTX ctx = GetSysCacheCtx(WdfIoQueueGetDevice(Queue));
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    size_t info = 0U;

    UNREFERENCED_PARAMETER(InputBufferLength);
    UNREFERENCED_PARAMETER(OutputBufferLength);

    if (IoControlCode == IOCTL_QCSYSCACHE8750_GET_STATS) {
        PQCSYSCACHE8750_STATS out = NULL;
        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), (PVOID *)&out, NULL);
        if (NT_SUCCESS(status)) {
            KIRQL irql;
            RtlZeroMemory(out, sizeof(*out));
            KeAcquireSpinLock(&ctx->Lock, &irql);
            QcSysCacheCoreFillStatsLocked(&ctx->Core, out);
            KeReleaseSpinLock(&ctx->Lock, irql);
            info = sizeof(*out);
        }
    }

    WdfRequestCompleteWithInformation(Request, status, info);
}

/* ============================================================================
 * PnP PrepareHardware / ReleaseHardware / EvtDeviceAdd / DriverEntry
 * ============================================================================ */

NTSTATUS SysCacheEvtPrepareHardware(
    _In_ WDFDEVICE    Device,
    _In_ WDFCMRESLIST ResourcesRaw,
    _In_ WDFCMRESLIST ResourcesTranslated
)
{
    PSYSCACHE_CTX ctx = GetSysCacheCtx(Device);
    UINT32 enableHw = 0U;
    KIRQL irql;

    UNREFERENCED_PARAMETER(ResourcesRaw);
    UNREFERENCED_PARAMETER(ResourcesTranslated);

    SysCacheLoadParameters(WdfDeviceGetDriver(Device), ctx);

    KeAcquireSpinLock(&ctx->Lock, &irql);
    enableHw = ctx->Core.EnableHwActivation;
    KeReleaseSpinLock(&ctx->Lock, irql);

    /* Phase B opt-in ONLY: map bcast_or & bcast_and if EnableHwActivation == 1.
     * Phase A (default 0): zero MmMapIoSpaceEx calls and zero MMIO accesses! */
    if (enableHw != 0U && ctx->BcastOrBase == NULL && ctx->BcastAndBase == NULL) {
        PHYSICAL_ADDRESS paOr;
        PHYSICAL_ADDRESS paAnd;
        PVOID vaOr;
        PVOID vaAnd;

        paOr.QuadPart  = (LONGLONG)SM8750_LLCC_BCAST_OR_PA;
        paAnd.QuadPart = (LONGLONG)SM8750_LLCC_BCAST_AND_PA;

        vaOr = MmMapIoSpaceEx(paOr, SM8750_LLCC_BCAST_REGION_SIZE, PAGE_READWRITE | PAGE_NOCACHE);
        vaAnd = (vaOr != NULL)
            ? MmMapIoSpaceEx(paAnd, SM8750_LLCC_BCAST_REGION_SIZE, PAGE_READWRITE | PAGE_NOCACHE)
            : NULL;

        if (vaOr != NULL && vaAnd != NULL) {
            KeAcquireSpinLock(&ctx->Lock, &irql);
            ctx->BcastOrBase         = vaOr;
            ctx->BcastOrLen          = SM8750_LLCC_BCAST_REGION_SIZE;
            ctx->BcastAndBase        = vaAnd;
            ctx->BcastAndLen         = SM8750_LLCC_BCAST_REGION_SIZE;
            ctx->Core.MmioMappedMask = 0x03U;
            KeReleaseSpinLock(&ctx->Lock, irql);
        } else {
            if (vaAnd != NULL) {
                MmUnmapIoSpace(vaAnd, SM8750_LLCC_BCAST_REGION_SIZE);
            }
            if (vaOr != NULL) {
                MmUnmapIoSpace(vaOr, SM8750_LLCC_BCAST_REGION_SIZE);
            }
            KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
                "[qcsyscache8750] Phase B MMIO map failed; remaining in Phase A fail-safe mode\n"));
        }
    }

    KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
        "[qcsyscache8750] Prepared: hwAct=%u mapped=0x%x baseOff=0x%x stride=0x%x slices=%u\n",
        ctx->Core.EnableHwActivation, ctx->Core.MmioMappedMask,
        ctx->Core.ActCtrlBaseOff, ctx->Core.ActCtrlStride, QCSC_SLICE_COUNT));

    return STATUS_SUCCESS;
}

NTSTATUS SysCacheEvtReleaseHardware(
    _In_ WDFDEVICE    Device,
    _In_ WDFCMRESLIST ResourcesTranslated
)
{
    PSYSCACHE_CTX ctx = GetSysCacheCtx(Device);
    PVOID vaOr = NULL;
    SIZE_T lenOr = 0U;
    PVOID vaAnd = NULL;
    SIZE_T lenAnd = 0U;
    KIRQL irql;

    UNREFERENCED_PARAMETER(ResourcesTranslated);

    KeAcquireSpinLock(&ctx->Lock, &irql);
    vaOr   = ctx->BcastOrBase;
    lenOr  = ctx->BcastOrLen;
    vaAnd  = ctx->BcastAndBase;
    lenAnd = ctx->BcastAndLen;
    ctx->BcastOrBase         = NULL;
    ctx->BcastOrLen          = 0U;
    ctx->BcastAndBase        = NULL;
    ctx->BcastAndLen         = 0U;
    ctx->Core.MmioMappedMask = 0U;
    KeReleaseSpinLock(&ctx->Lock, irql);

    if (vaAnd != NULL && lenAnd > 0U) {
        MmUnmapIoSpace(vaAnd, lenAnd);
    }
    if (vaOr != NULL && lenOr > 0U) {
        MmUnmapIoSpace(vaOr, lenOr);
    }

    return STATUS_SUCCESS;
}

NTSTATUS SysCacheEvtDeviceAdd(
    _In_    WDFDRIVER       Driver,
    _Inout_ PWDFDEVICE_INIT DeviceInit
)
{
    WDF_PNPPOWER_EVENT_CALLBACKS pnp;
    WDF_OBJECT_ATTRIBUTES attrs;
    WDF_QUERY_INTERFACE_CONFIG qiCfg;
    WDF_IO_QUEUE_CONFIG qCfg;
    SYSCACHE_INTERFACE scIf;
    WDFDEVICE device;
    PSYSCACHE_CTX ctx;
    UNICODE_STRING symLink;
    NTSTATUS status;

    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&pnp);
    pnp.EvtDevicePrepareHardware = SysCacheEvtPrepareHardware;
    pnp.EvtDeviceReleaseHardware = SysCacheEvtReleaseHardware;
    WdfDeviceInitSetPnpPowerEventCallbacks(DeviceInit, &pnp);

    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attrs, SYSCACHE_CTX);
    status = WdfDeviceCreate(&DeviceInit, &attrs, &device);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    ctx = GetSysCacheCtx(device);
    ctx->Device       = device;
    ctx->BcastOrBase  = NULL;
    ctx->BcastOrLen   = 0U;
    ctx->BcastAndBase = NULL;
    ctx->BcastAndLen  = 0U;
    KeInitializeSpinLock(&ctx->Lock);

    QcSysCacheCoreInit(&ctx->Core);
    ctx->Core.Hal.HalCtx  = (PVOID)ctx;
    ctx->Core.Hal.Read32  = SysCacheHalRead32;
    ctx->Core.Hal.Write32 = SysCacheHalWrite32;
    ctx->Core.Hal.StallUs = SysCacheHalStallUs;

    SysCacheLoadParameters(Driver, ctx);

    /* Register QueryInterface {1643D540-05DC-46A9-AC5C-FCB5900E0AD8} BEFORE enabling DeviceInterface */
    RtlZeroMemory(&scIf, sizeof(scIf));
    scIf.InterfaceHeader.Size                 = sizeof(SYSCACHE_INTERFACE);
    scIf.InterfaceHeader.Version              = SYSCACHE_INTERFACE_VERSION;
    scIf.InterfaceHeader.Context              = (PVOID)ctx;
    scIf.InterfaceHeader.InterfaceReference   = SysCacheInterfaceReference;
    scIf.InterfaceHeader.InterfaceDereference = SysCacheInterfaceDereference;
    scIf.Signature                            = SYSCACHE_INTERFACE_SIGNATURE;
    scIf.Reserved                             = 0U;
    scIf.GetSliceInfo                         = SysCacheGetSliceInfo;
    scIf.ActivateSlice                        = SysCacheActivateSlice;
    scIf.DeactivateSlice                      = SysCacheDeactivateSlice;

    WDF_QUERY_INTERFACE_CONFIG_INIT(
        &qiCfg, (PINTERFACE)&scIf, &GUID_QUERYINTERFACE_QCSYSCACHE, NULL);
    status = WdfDeviceAddQueryInterface(device, &qiCfg);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    /* Register DeviceInterface {48192C45-CCE1-4A40-864A-CBC9F78E10D8} queried by qcdxkm8480.sys */
    status = WdfDeviceCreateDeviceInterface(device, &GUID_DEVINTERFACE_QCSYSCACHE, NULL);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    RtlInitUnicodeString(&symLink, QCSYSCACHE8750_SYMLINK);
    (VOID)WdfDeviceCreateSymbolicLink(device, &symLink);

    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&qCfg, WdfIoQueueDispatchParallel);
    qCfg.PowerManaged       = WdfFalse;
    qCfg.EvtIoDeviceControl = SysCacheEvtIoDeviceControl;
    return WdfIoQueueCreate(device, &qCfg, WDF_NO_OBJECT_ATTRIBUTES, WDF_NO_HANDLE);
}

NTSTATUS DriverEntry(
    _In_ PDRIVER_OBJECT  DriverObject,
    _In_ PUNICODE_STRING RegistryPath
)
{
    WDF_DRIVER_CONFIG cfg;
    WDF_DRIVER_CONFIG_INIT(&cfg, SysCacheEvtDeviceAdd);
    return WdfDriverCreate(DriverObject, RegistryPath, WDF_NO_OBJECT_ATTRIBUTES, &cfg, WDF_NO_HANDLE);
}
