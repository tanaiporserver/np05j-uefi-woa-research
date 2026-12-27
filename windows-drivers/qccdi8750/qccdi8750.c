/*
 * qccdi8750.c — Native SM8750P EL1-Safe Crash Dump Injector Driver (KMDF 1.33)
 * Target: nubia REDMAGIC Astra (NP05J, Qualcomm SM8750P "Sun"/"Pakala", EL1 Gunyah)
 *         ACPI\VEN_QCOM&DEV_0F2F&SUBSYS_NUBI8750 / ACPI\QCOM0F2F (DSDT.asl CDI0)
 *
 * Strictly EL1-safe, fail-closed replacement for stock qccdi8480.sys / qccdi8550.sys:
 *   - ZERO smc/hvc instructions.
 *   - ZERO writes to TZ/XPU-locked TCSR/dload/SDI/WDT registers (0x01FD9000, 0x16410000).
 *   - ZERO reads of XPU-locked subsystem carveout RAM (CDSP/ADSP/PIL_MPSS/TZ_LOG).
 *   - ZERO surprise-removal bugchecks (unlike stock qccdi8480.sys RVA 0x04E60).
 *   - Guarded with SDDL_DEVOBJ_SYS_ALL_ADM_ALL (Admin + SYSTEM only).
 *   - Exposes observed CDI DeviceInterfaces ({6EA2C81E-...} + {9B8EC8B5-...}) and
 *     \DosDevices\QcCdi8750, IOCTL_QCCDI8750_GET_DIAG (0x8A0), fail-closed
 *     IOCTL_QCCDI8750_INJECT_CRASH (0x8A1), and safe DMF CrashDump parity IOCTLs.
 *   - Registers KbCallbackSecondaryDumpData + KbCallbackTriageDumpData on static
 *     non-paged buffers, idempotently deregistered on ReleaseHardware/SurpriseRemoval/Unload.
 */

#include <ntddk.h>
#include <wdmsec.h>
#include <wdf.h>
#include "qccdi8750.h"

/* Compile-time ABI layout verification */
C_ASSERT(sizeof(QCCDI8750_SECONDARY_DUMP_BLOB) == QCCDI8750_BLOB_SIZE);
C_ASSERT(FIELD_OFFSET(QCCDI8750_SECONDARY_DUMP_BLOB, RingTail) == 0x100U);
C_ASSERT(sizeof(QCCDI8750_INJECT_REQUEST) == 0x30U);
C_ASSERT(sizeof(QCCDI8750_INJECT_RESPONSE) == 0x10U);

/* Observed qccdi8480.sys / qccdi8550.sys DeviceInterface GUID:
 * {6EA2C81E-AC5E-4583-8767-37D4DBFBD6AB} (qccdiCreate RVA 0x456E0) */
static const GUID GUID_DEVINTERFACE_QCCDI_LEGACY = {
    0x6ea2c81eU, 0xac5eU, 0x4583U,
    { 0x87U, 0x67U, 0x37U, 0xd4U, 0xdbU, 0xfbU, 0xd6U, 0xabU }
};

/* Observed qccdi8480.inf / qccdi8550.inf AddInterface GUID:
 * {9B8EC8B5-7F1B-4971-A38D-51901FECE0B5} */
static const GUID GUID_DEVINTERFACE_QCCDI_INF = {
    0x9b8ec8b5U, 0x7f1bU, 0x4971U,
    { 0xa3U, 0x8dU, 0x51U, 0x90U, 0x1fU, 0xecU, 0xe0U, 0xb5U }
};

/* Non-paged component names for KeRegisterBugCheckReasonCallback (.rdata is NonPaged) */
static const UCHAR g_SecondaryComponentName[] = "QcCdi8750";
static const UCHAR g_TriageComponentName[]    = "QcCdi8750Triage";

/*
 * Static Non-Paged BugCheck Callback State (lives in .data, NonPaged 0xC8000040).
 * Using static non-paged globals eliminates use-after-free risks across device
 * teardown and guarantees clean deregistration in both ReleaseHardware and Unload.
 */
static KBUGCHECK_REASON_CALLBACK_RECORD g_SecondaryBugCheckRecord;
static KBUGCHECK_REASON_CALLBACK_RECORD g_TriageBugCheckRecord;
static volatile LONG                    g_SecondaryRegistered = 0L;
static volatile LONG                    g_TriageRegistered    = 0L;
static volatile LONG                    g_TriageArrayReady    = 0L;
static QCCDI8750_SECONDARY_DUMP_BLOB    g_DumpBlob;
static DECLSPEC_ALIGN(16) UCHAR         g_TriageArrayBuf[256];

typedef NTSTATUS (*PFN_KE_INIT_TRIAGE_ARRAY)(
    _Out_writes_bytes_(Size) PKTRIAGE_DUMP_DATA_ARRAY KtriageDumpDataArray,
    _In_ ULONG Size
);
typedef NTSTATUS (*PFN_KE_ADD_TRIAGE_BLOCK)(
    _Inout_ PKTRIAGE_DUMP_DATA_ARRAY KtriageDumpDataArray,
    _In_reads_bytes_(Size) PVOID Address,
    _In_ SIZE_T Size
);

typedef struct _QCCDI_CTX {
    WDFDEVICE        Device;
    KSPIN_LOCK       Lock;
    QCCDI_CORE_STATE Core;
} QCCDI_CTX, *PQCCDI_CTX;

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(QCCDI_CTX, GetQcCdiCtx)

EVT_WDF_DRIVER_DEVICE_ADD          QcCdiEvtDeviceAdd;
EVT_WDF_DRIVER_UNLOAD              QcCdiEvtDriverUnload;
EVT_WDF_DEVICE_PREPARE_HARDWARE    QcCdiEvtPrepareHardware;
EVT_WDF_DEVICE_RELEASE_HARDWARE    QcCdiEvtReleaseHardware;
EVT_WDF_DEVICE_SURPRISE_REMOVAL    QcCdiEvtDeviceSurpriseRemoval;
EVT_WDF_OBJECT_CONTEXT_CLEANUP     QcCdiEvtDeviceContextCleanup;
EVT_WDF_IO_QUEUE_IO_DEVICE_CONTROL QcCdiEvtIoDeviceControl;

/* ============================================================================
 * Non-Paged BugCheck Reason Callbacks (HIGH_LEVEL: ZERO locks, ZERO MMIO, ZERO alloc)
 * ============================================================================ */

static VOID QcCdiBugCheckSecondaryCallback(
    _In_    KBUGCHECK_CALLBACK_REASON        Reason,
    _In_    PKBUGCHECK_REASON_CALLBACK_RECORD Record,
    _Inout_ PVOID                            ReasonSpecificData,
    _In_    ULONG                            ReasonSpecificDataLength
)
{
    PKBUGCHECK_SECONDARY_DUMP_DATA secData;
    QCCDI_SECONDARY_CB_ARGS args;

    UNREFERENCED_PARAMETER(Record);

    if (Reason != KbCallbackSecondaryDumpData ||
        ReasonSpecificData == NULL ||
        ReasonSpecificDataLength < sizeof(KBUGCHECK_SECONDARY_DUMP_DATA)) {
        return;
    }

    secData = (PKBUGCHECK_SECONDARY_DUMP_DATA)ReasonSpecificData;
    args.InBuffer        = secData->InBuffer;
    args.InBufferLength  = secData->InBufferLength;
    args.MaximumAllowed  = secData->MaximumAllowed;
    args.Guid            = secData->Guid;
    args.OutBuffer       = secData->OutBuffer;
    args.OutBufferLength = secData->OutBufferLength;

    if (QcCdiCoreHandleSecondaryBugCheck(&g_DumpBlob, &args)) {
        secData->Guid            = args.Guid;
        secData->OutBuffer       = args.OutBuffer;
        secData->OutBufferLength = args.OutBufferLength;
    } else {
        secData->OutBufferLength = 0U;
    }
}

static VOID QcCdiBugCheckTriageCallback(
    _In_    KBUGCHECK_CALLBACK_REASON        Reason,
    _In_    PKBUGCHECK_REASON_CALLBACK_RECORD Record,
    _Inout_ PVOID                            ReasonSpecificData,
    _In_    ULONG                            ReasonSpecificDataLength
)
{
    PKBUGCHECK_TRIAGE_DUMP_DATA triageData;
    BOOLEAN active;

    UNREFERENCED_PARAMETER(Record);

    if (Reason != KbCallbackTriageDumpData ||
        ReasonSpecificData == NULL ||
        ReasonSpecificDataLength < sizeof(KBUGCHECK_TRIAGE_DUMP_DATA)) {
        return;
    }

    triageData = (PKBUGCHECK_TRIAGE_DUMP_DATA)ReasonSpecificData;
    active = ((triageData->Flags & KB_TRIAGE_DUMP_DATA_FLAG_BUGCHECK_ACTIVE) != 0U)
        ? TRUE : FALSE;

    if (QcCdiCoreHandleTriageBugCheck(
            &g_DumpBlob,
            active,
            triageData->BugCheckCode,
            (UINT64)triageData->BugCheckParameter1,
            (UINT64)triageData->BugCheckParameter2,
            (UINT64)triageData->BugCheckParameter3,
            (UINT64)triageData->BugCheckParameter4)) {
        if (g_TriageArrayReady != 0L &&
            triageData->MaxVirtMemSize >= sizeof(g_DumpBlob)) {
            triageData->DataArray = (PKTRIAGE_DUMP_DATA_ARRAY)g_TriageArrayBuf;
        }
    }
}

/* ============================================================================
 * Idempotent BugCheck Callback Registration / Deregistration (ZERO BSOD 0xCE)
 * ============================================================================ */

static VOID QcCdiDeregisterBugCheckCallbacks(_In_opt_ PQCCDI_CTX Ctx)
{
    if (InterlockedCompareExchange(&g_TriageRegistered, 0L, 1L) == 1L) {
        (VOID)KeDeregisterBugCheckReasonCallback(&g_TriageBugCheckRecord);
    }
    if (InterlockedCompareExchange(&g_SecondaryRegistered, 0L, 1L) == 1L) {
        (VOID)KeDeregisterBugCheckReasonCallback(&g_SecondaryBugCheckRecord);
    }
    InterlockedExchange(&g_TriageArrayReady, 0L);

    if (Ctx != NULL) {
        KIRQL irql;
        KeAcquireSpinLock(&Ctx->Lock, &irql);
        Ctx->Core.BugCheckSecondaryRegistered = 0U;
        Ctx->Core.BugCheckTriageRegistered    = 0U;
        KeReleaseSpinLock(&Ctx->Lock, irql);
    }
}

static VOID QcCdiInitTriageArrayDynamic(VOID)
{
    UNICODE_STRING initName;
    UNICODE_STRING addName;
    PFN_KE_INIT_TRIAGE_ARRAY pfnInit;
    PFN_KE_ADD_TRIAGE_BLOCK  pfnAdd;
    PKTRIAGE_DUMP_DATA_ARRAY arr = (PKTRIAGE_DUMP_DATA_ARRAY)g_TriageArrayBuf;

    InterlockedExchange(&g_TriageArrayReady, 0L);
    RtlZeroMemory(g_TriageArrayBuf, sizeof(g_TriageArrayBuf));

    RtlInitUnicodeString(&initName, L"KeInitializeTriageDumpDataArray");
    RtlInitUnicodeString(&addName, L"KeAddTriageDumpDataBlock");

    pfnInit = (PFN_KE_INIT_TRIAGE_ARRAY)MmGetSystemRoutineAddress(&initName);
    pfnAdd  = (PFN_KE_ADD_TRIAGE_BLOCK)MmGetSystemRoutineAddress(&addName);

    if (pfnInit == NULL || pfnAdd == NULL) {
        return;
    }
    if (!NT_SUCCESS(pfnInit(arr, (ULONG)sizeof(g_TriageArrayBuf)))) {
        return;
    }
    if (!NT_SUCCESS(pfnAdd(arr, (PVOID)&g_DumpBlob, sizeof(g_DumpBlob)))) {
        return;
    }
    InterlockedExchange(&g_TriageArrayReady, 1L);
}

static VOID QcCdiRegisterBugCheckCallbacks(_Inout_ PQCCDI_CTX Ctx)
{
    UINT32 secReg = 0U;
    UINT32 triReg = 0U;
    KIRQL irql;

    /* Format the static non-paged blob before registering callbacks */
    KeAcquireSpinLock(&Ctx->Lock, &irql);
    QcCdiCoreFormatSecondaryDumpBlob(&Ctx->Core, &g_DumpBlob);
    KeReleaseSpinLock(&Ctx->Lock, irql);

    if (InterlockedCompareExchange(&g_SecondaryRegistered, 1L, 0L) == 0L) {
        KeInitializeCallbackRecord(&g_SecondaryBugCheckRecord);
        if (KeRegisterBugCheckReasonCallback(
                &g_SecondaryBugCheckRecord,
                QcCdiBugCheckSecondaryCallback,
                KbCallbackSecondaryDumpData,
                (PUCHAR)g_SecondaryComponentName)) {
            secReg = 1U;
        } else {
            InterlockedExchange(&g_SecondaryRegistered, 0L);
        }
    } else {
        secReg = 1U;
    }

    QcCdiInitTriageArrayDynamic();

    if (InterlockedCompareExchange(&g_TriageRegistered, 1L, 0L) == 0L) {
        KeInitializeCallbackRecord(&g_TriageBugCheckRecord);
        if (KeRegisterBugCheckReasonCallback(
                &g_TriageBugCheckRecord,
                QcCdiBugCheckTriageCallback,
                KbCallbackTriageDumpData,
                (PUCHAR)g_TriageComponentName)) {
            triReg = 1U;
        } else {
            InterlockedExchange(&g_TriageRegistered, 0L);
        }
    } else {
        triReg = 1U;
    }

    KeAcquireSpinLock(&Ctx->Lock, &irql);
    Ctx->Core.BugCheckSecondaryRegistered = secReg;
    Ctx->Core.BugCheckTriageRegistered    = triReg;
    QcCdiCoreFormatSecondaryDumpBlob(&Ctx->Core, &g_DumpBlob);
    KeReleaseSpinLock(&Ctx->Lock, irql);
}

/* ============================================================================
 * Registry Parameters Loader (HKLM\...\Services\qccdi8750\Parameters)
 * ============================================================================ */

static VOID QcCdiLoadParameters(_In_ WDFDRIVER Driver, _Inout_ PQCCDI_CTX Ctx)
{
    WDFKEY key = NULL;
    UNICODE_STRING valName;
    ULONG val = 0U;
    UINT32 enableHwDload = 0U;
    UINT32 enableImemRo  = 0U;
    UINT32 enableInject  = 0U;
    UINT32 enableBcCb    = 1U;
    KIRQL irql;

    if (NT_SUCCESS(WdfDriverOpenParametersRegistryKey(
            Driver, KEY_READ, WDF_NO_OBJECT_ATTRIBUTES, &key)) &&
        key != NULL) {
        RtlInitUnicodeString(&valName, L"EnableHwDloadCookie");
        if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
            enableHwDload = (val != 0U) ? 1U : 0U;
        }
        RtlInitUnicodeString(&valName, L"EnableImemReadOnly");
        if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
            enableImemRo = (val != 0U) ? 1U : 0U;
        }
        RtlInitUnicodeString(&valName, L"EnableInjectCrash");
        if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
            enableInject = (val != 0U) ? 1U : 0U;
        }
        RtlInitUnicodeString(&valName, L"EnableBugCheckCallback");
        if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
            enableBcCb = (val != 0U) ? 1U : 0U;
        }
        WdfRegistryClose(key);
    }

    KeAcquireSpinLock(&Ctx->Lock, &irql);
    QcCdiCoreConfigureParams(&Ctx->Core, enableHwDload, enableImemRo, enableInject, enableBcCb);
    KeReleaseSpinLock(&Ctx->Lock, irql);
}

/* ============================================================================
 * Read-Only IMEM Snapshot Helper (ONLY invoked on ACPI _CRS-verified EL1-safe PA)
 * ============================================================================ */

static VOID QcCdiCaptureSafeImemSnapshotOnce(
    _Inout_ PQCCDI_CTX Ctx,
    _In_    UINT64     Pa,
    _In_    UINT32     Len
)
{
    PHYSICAL_ADDRESS phys;
    PVOID va;
    UINT64 memDumpTable = 0ULL;
    UINT32 dloadType = 0U;
    UINT32 restartReason = 0U;
    UINT32 bootStats0 = 0U;
    KIRQL irql;

    if (!QcCdiIsPaEl1SafeImemReadOnly(Pa, Len)) {
        return;
    }

    phys.QuadPart = (LONGLONG)Pa;
    va = MmMapIoSpaceEx(phys, (SIZE_T)Len, PAGE_READONLY | PAGE_NOCACHE);
    if (va == NULL) {
        return;
    }

    /* Strictly bounds-checked read-only reads within the verified EL1-safe IMEM window */
    if (Pa == SM8750_IMEM_BASE_PA) {
        if (Len >= (SM8750_IMEM_OFF_MEM_DUMP_TABLE + 8U)) {
            UINT32 lo = (UINT32)READ_REGISTER_ULONG(
                (volatile ULONG *)((const UCHAR *)va + SM8750_IMEM_OFF_MEM_DUMP_TABLE));
            UINT32 hi = (UINT32)READ_REGISTER_ULONG(
                (volatile ULONG *)((const UCHAR *)va + SM8750_IMEM_OFF_MEM_DUMP_TABLE + 4U));
            memDumpTable = ((UINT64)hi << 32) | (UINT64)lo;
        }
        if (Len >= (SM8750_IMEM_OFF_DLOAD_TYPE + 4U)) {
            dloadType = (UINT32)READ_REGISTER_ULONG(
                (volatile ULONG *)((const UCHAR *)va + SM8750_IMEM_OFF_DLOAD_TYPE));
        }
        if (Len >= (SM8750_IMEM_OFF_RESTART_REASON + 4U)) {
            restartReason = (UINT32)READ_REGISTER_ULONG(
                (volatile ULONG *)((const UCHAR *)va + SM8750_IMEM_OFF_RESTART_REASON));
        }
        if (Len >= (SM8750_IMEM_OFF_BOOT_STATS + 4U)) {
            bootStats0 = (UINT32)READ_REGISTER_ULONG(
                (volatile ULONG *)((const UCHAR *)va + SM8750_IMEM_OFF_BOOT_STATS));
        }
    } else if (Len >= 4U) {
        dloadType = (UINT32)READ_REGISTER_ULONG((volatile ULONG *)va);
    }

    /* Immediately unmap so ZERO MMIO stays mapped during normal runtime or HIGH_LEVEL bugcheck */
    MmUnmapIoSpace(va, (SIZE_T)Len);

    KeAcquireSpinLock(&Ctx->Lock, &irql);
    QcCdiCoreSetImemSnapshot(&Ctx->Core, memDumpTable, dloadType, restartReason, bootStats0);
    KeReleaseSpinLock(&Ctx->Lock, irql);
}

/* ============================================================================
 * IOCTL Dispatcher (\DosDevices\QcCdi8750 + CDI DeviceInterfaces)
 * ============================================================================ */

VOID QcCdiEvtIoDeviceControl(
    _In_ WDFQUEUE   Queue,
    _In_ WDFREQUEST Request,
    _In_ size_t     OutputBufferLength,
    _In_ size_t     InputBufferLength,
    _In_ ULONG      IoControlCode
)
{
    PQCCDI_CTX ctx = GetQcCdiCtx(WdfIoQueueGetDevice(Queue));
    PVOID inBuf = NULL;
    PVOID outBuf = NULL;
    size_t inActual = 0U;
    size_t outActual = 0U;
    QCCDI_IOCTL_DISPATCH_RESULT res;
    KIRQL irql;

    if (InputBufferLength > 0U) {
        if (!NT_SUCCESS(WdfRequestRetrieveInputBuffer(Request, 1U, &inBuf, &inActual))) {
            inBuf    = NULL;
            inActual = 0U;
        }
    }
    if (OutputBufferLength > 0U) {
        if (!NT_SUCCESS(WdfRequestRetrieveOutputBuffer(Request, 1U, &outBuf, &outActual))) {
            outBuf    = NULL;
            outActual = 0U;
        }
    }

    KeAcquireSpinLock(&ctx->Lock, &irql);
    QcCdiCoreDispatchIoctl(
        &ctx->Core,
        &g_DumpBlob,
        IoControlCode,
        inBuf,
        inActual,
        outBuf,
        outActual,
        &res);
    KeReleaseSpinLock(&ctx->Lock, irql);

    if (res.ShouldTriggerBugCheck) {
        /* Reachable ONLY when registry EnableInjectCrash == 1 AND admin sent
         * IOCTL_QCCDI8750_INJECT_CRASH with exact magic, DryRun=0, Code=0xE2. */
        KeBugCheckEx(
            (ULONG)res.BugCheckCode,
            (ULONG_PTR)res.BugCheckParam1,
            (ULONG_PTR)res.BugCheckParam2,
            (ULONG_PTR)res.BugCheckParam3,
            (ULONG_PTR)res.BugCheckParam4);
    }

    WdfRequestCompleteWithInformation(Request, res.Status, res.BytesWritten);
}

/* ============================================================================
 * PnP / Lifecycle Callbacks
 * ============================================================================ */

NTSTATUS QcCdiEvtPrepareHardware(
    _In_ WDFDEVICE    Device,
    _In_ WDFCMRESLIST ResourcesRaw,
    _In_ WDFCMRESLIST ResourcesTranslated
)
{
    PQCCDI_CTX ctx = GetQcCdiCtx(Device);
    LARGE_INTEGER now;
    ULONG count;
    ULONG i;
    UINT32 enableBcCb = 1U;
    UINT64 safePa = 0ULL;
    UINT32 safeLen = 0U;
    BOOLEAN shouldSnap = FALSE;
    KIRQL irql;

    UNREFERENCED_PARAMETER(ResourcesRaw);

    QcCdiLoadParameters(WdfDeviceGetDriver(Device), ctx);

    KeQuerySystemTime(&now);

    KeAcquireSpinLock(&ctx->Lock, &irql);
    ctx->Core.BootTimestamp100ns = (UINT64)now.QuadPart;
    ctx->Core.AcpiResourceStatus = QCCDI_ACPI_RES_NONE;
    ctx->Core.ImemSnapshotValid  = 0U;
    ctx->Core.ImemMappedPa       = 0ULL;
    ctx->Core.ImemMappedSize     = 0U;

    count = (ResourcesTranslated != NULL) ? WdfCmResourceListGetCount(ResourcesTranslated) : 0U;
    for (i = 0U; i < count; i++) {
        PCM_PARTIAL_RESOURCE_DESCRIPTOR desc = WdfCmResourceListGetDescriptor(ResourcesTranslated, i);
        if (desc != NULL && desc->Type == CmResourceTypeMemory) {
            UINT64 pa  = (UINT64)desc->u.Memory.Start.QuadPart;
            UINT32 len = (UINT32)desc->u.Memory.Length;
            if (!shouldSnap && QcCdiCoreEvaluateAcpiMemResource(&ctx->Core, pa, len)) {
                safePa     = pa;
                safeLen    = len;
                shouldSnap = TRUE;
            }
        }
    }

    enableBcCb = ctx->Core.EnableBugCheckCallback;
    KeReleaseSpinLock(&ctx->Lock, irql);

    if (shouldSnap) {
        QcCdiCaptureSafeImemSnapshotOnce(ctx, safePa, safeLen);
    }

    if (enableBcCb != 0U) {
        QcCdiRegisterBugCheckCallbacks(ctx);
    } else {
        QcCdiDeregisterBugCheckCallbacks(ctx);
    }

    KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
        "[qccdi8750] Prepared: dloadCookie=%u imemRo=%u inject=%u bcCb=(%u/%u) acpiRes=0x%x\n",
        ctx->Core.EnableHwDloadCookie,
        ctx->Core.EnableImemReadOnly,
        ctx->Core.EnableInjectCrash,
        ctx->Core.BugCheckSecondaryRegistered,
        ctx->Core.BugCheckTriageRegistered,
        ctx->Core.AcpiResourceStatus));

    return STATUS_SUCCESS;
}

NTSTATUS QcCdiEvtReleaseHardware(
    _In_ WDFDEVICE    Device,
    _In_ WDFCMRESLIST ResourcesTranslated
)
{
    PQCCDI_CTX ctx = GetQcCdiCtx(Device);

    UNREFERENCED_PARAMETER(ResourcesTranslated);

    QcCdiDeregisterBugCheckCallbacks(ctx);
    return STATUS_SUCCESS;
}

VOID QcCdiEvtDeviceSurpriseRemoval(_In_ WDFDEVICE Device)
{
    PQCCDI_CTX ctx = GetQcCdiCtx(Device);

    /* Unlike stock qccdi8480.sys (which calls KeBugCheckEx(0x14E, 'qcdi')),
     * we safely deregister callbacks and NEVER crash the system! */
    QcCdiDeregisterBugCheckCallbacks(ctx);
    KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
        "[qccdi8750] SurpriseRemoval handled safely (zero bugcheck)\n"));
}

VOID QcCdiEvtDeviceContextCleanup(_In_ WDFOBJECT DeviceObject)
{
    PQCCDI_CTX ctx = GetQcCdiCtx((WDFDEVICE)DeviceObject);
    QcCdiDeregisterBugCheckCallbacks(ctx);
}

VOID QcCdiEvtDriverUnload(_In_ WDFDRIVER Driver)
{
    UNREFERENCED_PARAMETER(Driver);
    /* Final safety belt before image unmaps (prevents BSOD 0xCE) */
    QcCdiDeregisterBugCheckCallbacks(NULL);
}

NTSTATUS QcCdiEvtDeviceAdd(
    _In_    WDFDRIVER       Driver,
    _Inout_ PWDFDEVICE_INIT DeviceInit
)
{
    WDF_PNPPOWER_EVENT_CALLBACKS pnp;
    WDF_OBJECT_ATTRIBUTES attrs;
    WDF_IO_QUEUE_CONFIG qCfg;
    WDFDEVICE device;
    PQCCDI_CTX ctx;
    UNICODE_STRING symLink;
    UINT32 ifMask = 0U;
    NTSTATUS status;

    /* Keep PnP FDO unnamed (exact parity with qciommu8750.c & stock qccdi8480.sys):
     * calling WdfDeviceInitAssignSDDLString() on an unnamed WDFDEVICE causes
     * WdfDeviceCreate() to fail with STATUS_INVALID_SECURITY_DESCR (0xC0000079).
     * Admin + SYSTEM SDDL "D:P(A;;GA;;;SY)(A;;GA;;;BA)" is applied via INF
     * [qccdi8750_HW_AddReg] HKR,,Security, and FILE_DEVICE_SECURE_OPEN enforces it. */
    WdfDeviceInitSetCharacteristics(DeviceInit, FILE_DEVICE_SECURE_OPEN, FALSE);

    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&pnp);
    pnp.EvtDevicePrepareHardware = QcCdiEvtPrepareHardware;
    pnp.EvtDeviceReleaseHardware = QcCdiEvtReleaseHardware;
    pnp.EvtDeviceSurpriseRemoval = QcCdiEvtDeviceSurpriseRemoval;
    WdfDeviceInitSetPnpPowerEventCallbacks(DeviceInit, &pnp);

    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attrs, QCCDI_CTX);
    attrs.EvtCleanupCallback = QcCdiEvtDeviceContextCleanup;

    status = WdfDeviceCreate(&DeviceInit, &attrs, &device);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    ctx = GetQcCdiCtx(device);
    ctx->Device = device;
    KeInitializeSpinLock(&ctx->Lock);
    QcCdiCoreInit(&ctx->Core);
    QcCdiLoadParameters(Driver, ctx);

    /* Register observed stock qccdi8480/qccdi8550 DeviceInterface GUIDs */
    if (NT_SUCCESS(WdfDeviceCreateDeviceInterface(device, &GUID_DEVINTERFACE_QCCDI_LEGACY, NULL))) {
        ifMask |= QCCDI_DEVIF_LEGACY_6EA2C81E;
    }
    if (NT_SUCCESS(WdfDeviceCreateDeviceInterface(device, &GUID_DEVINTERFACE_QCCDI_INF, NULL))) {
        ifMask |= QCCDI_DEVIF_INF_9B8EC8B5;
    }

    RtlInitUnicodeString(&symLink, QCCDI8750_SYMLINK);
    if (NT_SUCCESS(WdfDeviceCreateSymbolicLink(device, &symLink))) {
        ifMask |= QCCDI_DEVIF_SYMLINK_QCCDI8750;
    }

    ctx->Core.DeviceInterfaceMask = ifMask;

    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&qCfg, WdfIoQueueDispatchParallel);
    qCfg.PowerManaged       = WdfFalse;
    qCfg.EvtIoDeviceControl = QcCdiEvtIoDeviceControl;

    return WdfIoQueueCreate(device, &qCfg, WDF_NO_OBJECT_ATTRIBUTES, WDF_NO_HANDLE);
}

NTSTATUS DriverEntry(
    _In_ PDRIVER_OBJECT  DriverObject,
    _In_ PUNICODE_STRING RegistryPath
)
{
    WDF_DRIVER_CONFIG cfg;

    WDF_DRIVER_CONFIG_INIT(&cfg, QcCdiEvtDeviceAdd);
    cfg.EvtDriverUnload = QcCdiEvtDriverUnload;

    return WdfDriverCreate(DriverObject, RegistryPath, WDF_NO_OBJECT_ATTRIBUTES, &cfg, WDF_NO_HANDLE);
}
