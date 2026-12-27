/*
 * qcspmi8750.c — Native SM8750P SPMI PMIC Arbiter v7 KMDF 1.33 Driver
 * Target: nubia REDMAGIC Astra (NP05J, Qualcomm SM8750P EL1, Windows 11 ARM64)
 *         ACPI\VEN_QCOM&DEV_0F0B&SUBSYS_NUBI8750 / ACPI\QCOM0F0B
 *
 * Key Safety & Compatibility Guarantees:
 *   - PnP Code 12 prevention: maps all 4 SM8750P SPMI v7 sub-regions internally via
 *     MmMapIoSpaceEx (0x0C402000 4K RO, 0x0C42D000 8K RO, 0x0C440000 32K RW,
 *     0x0C500000 4M RW) so ZERO overlapping Memory32Fixed _CRS entries are needed
 *     while THRM (Np05jUnifiedThermalGov) owns Stage 5 SPMI _CRS windows.
 *   - Coexists safely with Np05jUnifiedThermalGov via WDF spinlock + Np05jHwBus.h
 *     Observer CMD readback collision detection & 3x retry.
 *   - STRICT EE0 WRITE INTERLOCK: every channel write checks SpmiV7IsApidOwnedByEe0()
 *     and rejects ANY non-EE0 write with STATUS_ACCESS_DENIED (zero XPU/WHEA 0x124 risk).
 *   - SOC-2 ABI compatibility: Device Interface {A44DA282-4B15-4271-82C3-A69A08119097},
 *     QueryInterface {72C96E71-EB2D-48E3-99AC-9894A59F9C4C}, \DosDevices\QcSpmi8750,
 *     IOCTLs 0x85b5240c/10/14/18 + diagnostic IOCTL_QCSPMI8750_QUERY_INFO (0x891).
 */

#include <ntddk.h>
#include <wdf.h>
#include <initguid.h>
#include "../Common/Np05jHwBus.h"
#include "qcspmi8750.h"

DEFINE_GUID(
    GUID_DEVINTERFACE_QCSPMI8750,
    0xa44da282U, 0x4b15U, 0x4271U,
    0x82, 0xc3, 0xa6, 0x9a, 0x08, 0x11, 0x90, 0x97
    );

DEFINE_GUID(
    GUID_QCSPMI8750_BUS_INTERFACE,
    0x72c96e71U, 0xeb2dU, 0x48e3U,
    0x99, 0xac, 0x98, 0x94, 0xa5, 0x9f, 0x9c, 0x4c
    );

typedef struct _QCSPMI_CTX {
    NP05J_SPMI_V7 Spmi;
    WDFSPINLOCK   SpmiLock;
    ULONG         MappedMask;
    ULONG         TotalValidApids;
    ULONG         Ee0ApidCount;
    volatile LONG ReadCount;
    volatile LONG WriteCount;
    volatile LONG BlockedWriteCount;
    volatile LONG ErrorCount;
    volatile LONG InD3;
} QCSPMI_CTX, *PQCSPMI_CTX;

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(QCSPMI_CTX, GetQcSpmiCtx)

static PVOID QcSpmiMapRegion(_In_ ULONGLONG PhysAddr, _In_ SIZE_T Len, _In_ ULONG Protect)
{
    PHYSICAL_ADDRESS pa;
    pa.QuadPart = (LONGLONG)PhysAddr;
    return MmMapIoSpaceEx(pa, Len, Protect);
}

static VOID QcSpmiUnmapAll(_Inout_ PNP05J_SPMI_V7 Spmi)
{
    if (Spmi->ApidMapBase != NULL) {
        MmUnmapIoSpace(Spmi->ApidMapBase, Spmi->ApidMapLen);
        Spmi->ApidMapBase = NULL;
        Spmi->ApidMapLen  = 0;
    }
    if (Spmi->CnfgBase != NULL) {
        MmUnmapIoSpace(Spmi->CnfgBase, Spmi->CnfgLen);
        Spmi->CnfgBase = NULL;
        Spmi->CnfgLen  = 0;
    }
    if (Spmi->ObsrvrBase != NULL) {
        MmUnmapIoSpace(Spmi->ObsrvrBase, Spmi->ObsrvrLen);
        Spmi->ObsrvrBase = NULL;
        Spmi->ObsrvrLen  = 0;
    }
    if (Spmi->ChnlsBase != NULL) {
        MmUnmapIoSpace(Spmi->ChnlsBase, Spmi->ChnlsLen);
        Spmi->ChnlsBase = NULL;
        Spmi->ChnlsLen  = 0;
    }
}

/* Core synchronized SPMI v7 Read (safe at <= DISPATCH_LEVEL) */
static NTSTATUS QcSpmiReadInternal(
    _In_  PQCSPMI_CTX Ctx,
    _In_  UCHAR       Sid,
    _In_  USHORT      RegAddr16,
    _Out_writes_(Length) PUCHAR Buffer,
    _In_  ULONG       Length,
    _Out_opt_ PULONG  BytesRead
    )
{
    NTSTATUS status = STATUS_SUCCESS;
    ULONG    regOff = (ULONG)(RegAddr16 & 0xFFU);
    ULONG    done   = 0U;

    if (BytesRead != NULL) {
        *BytesRead = 0U;
    }
    if (Ctx == NULL || Buffer == NULL || Length == 0U ||
        Length > QCSPMI8750_MAX_XFER_LEN || (regOff + Length) > 0x100U) {
        return STATUS_INVALID_PARAMETER;
    }
    if (InterlockedCompareExchange(&Ctx->InD3, 0, 0) != 0) {
        return STATUS_DEVICE_NOT_READY;
    }

    WdfSpinLockAcquire(Ctx->SpmiLock);
    if (Ctx->Spmi.ApidMapBase == NULL || Ctx->Spmi.CnfgBase == NULL || Ctx->Spmi.ObsrvrBase == NULL) {
        status = STATUS_DEVICE_NOT_READY;
    } else {
        LONG apid = SpmiV7FindApid(&Ctx->Spmi, Sid, RegAddr16);
        if (apid < 0) {
            status = STATUS_NOT_FOUND;
        } else {
            for (ULONG i = 0U; i < Length; i++) {
                status = SpmiV7ReadByteByApid(&Ctx->Spmi, (ULONG)apid, (UCHAR)(regOff + i), &Buffer[i]);
                if (!NT_SUCCESS(status)) {
                    break;
                }
                done++;
            }
        }
    }
    WdfSpinLockRelease(Ctx->SpmiLock);

    if (NT_SUCCESS(status)) {
        InterlockedIncrement(&Ctx->ReadCount);
        if (BytesRead != NULL) {
            *BytesRead = done;
        }
    } else {
        InterlockedIncrement(&Ctx->ErrorCount);
    }
    return status;
}

/* Core synchronized SPMI v7 Write with STRICT EE0 Owner Interlock (safe at <= DISPATCH_LEVEL) */
static NTSTATUS QcSpmiWriteInternal(
    _In_ PQCSPMI_CTX Ctx,
    _In_ UCHAR       Sid,
    _In_ USHORT      RegAddr16,
    _In_reads_(Length) const UCHAR *Buffer,
    _In_ ULONG       Length
    )
{
    NTSTATUS status = STATUS_SUCCESS;
    ULONG    regOff = (ULONG)(RegAddr16 & 0xFFU);
    BOOLEAN  blocked = FALSE;

    if (Ctx == NULL || Buffer == NULL || Length == 0U ||
        Length > QCSPMI8750_MAX_XFER_LEN || (regOff + Length) > 0x100U) {
        return STATUS_INVALID_PARAMETER;
    }
    if (InterlockedCompareExchange(&Ctx->InD3, 0, 0) != 0) {
        return STATUS_DEVICE_NOT_READY;
    }

    WdfSpinLockAcquire(Ctx->SpmiLock);
    if (Ctx->Spmi.ApidMapBase == NULL || Ctx->Spmi.CnfgBase == NULL || Ctx->Spmi.ChnlsBase == NULL) {
        status = STATUS_DEVICE_NOT_READY;
    } else {
        LONG apid = SpmiV7FindApid(&Ctx->Spmi, Sid, RegAddr16);
        if (apid < 0) {
            status = STATUS_NOT_FOUND;
        } else if (!SpmiV7IsApidOwnedByEe0(&Ctx->Spmi, (ULONG)apid)) {
            /* STRICT EE0 WRITE INTERLOCK: NEVER touch non-APSS SPMI channels! */
            blocked = TRUE;
            status  = STATUS_ACCESS_DENIED;
        } else {
            for (ULONG i = 0U; i < Length; i++) {
                status = SpmiV7WriteByteByApid(&Ctx->Spmi, (ULONG)apid, (UCHAR)(regOff + i), Buffer[i]);
                if (!NT_SUCCESS(status)) {
                    if (status == STATUS_ACCESS_DENIED) {
                        blocked = TRUE;
                    }
                    break;
                }
            }
        }
    }
    WdfSpinLockRelease(Ctx->SpmiLock);

    if (blocked) {
        InterlockedIncrement(&Ctx->BlockedWriteCount);
    } else if (NT_SUCCESS(status)) {
        InterlockedIncrement(&Ctx->WriteCount);
    } else {
        InterlockedIncrement(&Ctx->ErrorCount);
    }
    return status;
}

static NTSTATUS QcSpmiQueryOwnerInternal(
    _In_      PQCSPMI_CTX Ctx,
    _In_      UCHAR       Sid,
    _In_      USHORT      PeriphAddr,
    _Out_     PLONG       OutApid,
    _Out_     PULONG      OutOwnerEe,
    _Out_opt_ PULONG      OutRawEntry
    )
{
    NTSTATUS status = STATUS_SUCCESS;
    LONG     apid   = -1;
    ULONG    owner  = 0xFFFFFFFFU;
    ULONG    rawEnt = 0U;

    if (OutApid != NULL)     *OutApid = -1;
    if (OutOwnerEe != NULL)  *OutOwnerEe = 0xFFFFFFFFU;
    if (OutRawEntry != NULL) *OutRawEntry = 0U;
    if (Ctx == NULL || OutApid == NULL || OutOwnerEe == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    WdfSpinLockAcquire(Ctx->SpmiLock);
    if (Ctx->Spmi.ApidMapBase == NULL || Ctx->Spmi.CnfgBase == NULL) {
        status = STATUS_DEVICE_NOT_READY;
    } else {
        apid = SpmiV7FindApid(&Ctx->Spmi, Sid, PeriphAddr);
        if (apid >= 0 && (ULONG)apid < QCSPMI8750_MAX_APIDS) {
            owner  = SpmiV7GetApidOwnerEe(&Ctx->Spmi, (ULONG)apid);
            rawEnt = READ_REGISTER_ULONG((PULONG)((PUCHAR)Ctx->Spmi.ApidMapBase + ((SIZE_T)apid * 4U)));
        }
    }
    WdfSpinLockRelease(Ctx->SpmiLock);

    *OutApid    = apid;
    *OutOwnerEe = owner;
    if (OutRawEntry != NULL) {
        *OutRawEntry = rawEnt;
    }
    return status;
}

/* ============================================================================
 * QueryInterface Callbacks ({72C96E71-EB2D-48E3-99AC-9894A59F9C4C})
 * ============================================================================ */

static NTSTATUS QcSpmiBusRead(
    _In_  PVOID  Context,
    _In_  UCHAR  Sid,
    _In_  USHORT RegAddr16,
    _Out_writes_(Length) PUCHAR Buffer,
    _In_  ULONG  Length,
    _Out_opt_ PULONG BytesRead
    )
{
    if (Context == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    return QcSpmiReadInternal(GetQcSpmiCtx((WDFDEVICE)Context), Sid, RegAddr16, Buffer, Length, BytesRead);
}

static NTSTATUS QcSpmiBusWrite(
    _In_ PVOID        Context,
    _In_ UCHAR        Sid,
    _In_ USHORT       RegAddr16,
    _In_reads_(Length) const UCHAR *Buffer,
    _In_ ULONG        Length
    )
{
    if (Context == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    return QcSpmiWriteInternal(GetQcSpmiCtx((WDFDEVICE)Context), Sid, RegAddr16, Buffer, Length);
}

static NTSTATUS QcSpmiBusQueryOwner(
    _In_  PVOID  Context,
    _In_  UCHAR  Sid,
    _In_  USHORT PeriphAddr,
    _Out_ PLONG  OutApid,
    _Out_ PULONG OutOwnerEe
    )
{
    if (Context == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    return QcSpmiQueryOwnerInternal(GetQcSpmiCtx((WDFDEVICE)Context), Sid, PeriphAddr, OutApid, OutOwnerEe, NULL);
}

/* ============================================================================
 * IOCTL Dispatch
 * ============================================================================ */

static VOID QcSpmiEvtIoDeviceControl(
    _In_ WDFQUEUE   Queue,
    _In_ WDFREQUEST Request,
    _In_ size_t     OutputBufferLength,
    _In_ size_t     InputBufferLength,
    _In_ ULONG      IoControlCode
    )
{
    PQCSPMI_CTX ctx    = GetQcSpmiCtx(WdfIoQueueGetDevice(Queue));
    NTSTATUS    status = STATUS_INVALID_DEVICE_REQUEST;
    size_t      info   = 0;

    switch (IoControlCode) {
    case IOCTL_QCSPMI_READ:
    case IOCTL_QCSPMI_EXT_READ:
    {
        PQCSPMI_XFER_HDR hdr    = NULL;
        PUCHAR           outBuf = NULL;
        ULONG            bytes  = 0U;

        status = WdfRequestRetrieveInputBuffer(Request, sizeof(QCSPMI_XFER_HDR), (PVOID *)&hdr, NULL);
        if (NT_SUCCESS(status)) {
            status = QcSpmiValidateXferBounds(
                hdr->SidBusFlags, hdr->RegAddr16, hdr->Length, FALSE,
                InputBufferLength, OutputBufferLength);
        }
        if (NT_SUCCESS(status)) {
            status = WdfRequestRetrieveOutputBuffer(Request, hdr->Length, (PVOID *)&outBuf, NULL);
        }
        if (NT_SUCCESS(status)) {
            UCHAR  sid    = QcSpmiExtractSid(hdr->SidBusFlags);
            USHORT addr16 = (USHORT)hdr->RegAddr16;
            ULONG  len    = hdr->Length;
            status = QcSpmiReadInternal(ctx, sid, addr16, outBuf, len, &bytes);
            if (NT_SUCCESS(status)) {
                info = bytes;
            }
        }
        break;
    }

    case IOCTL_QCSPMI_WRITE:
    case IOCTL_QCSPMI_EXT_WRITE:
    {
        PQCSPMI_XFER_HDR hdr = NULL;

        status = WdfRequestRetrieveInputBuffer(Request, sizeof(QCSPMI_XFER_HDR), (PVOID *)&hdr, NULL);
        if (NT_SUCCESS(status)) {
            status = QcSpmiValidateXferBounds(
                hdr->SidBusFlags, hdr->RegAddr16, hdr->Length, TRUE,
                InputBufferLength, OutputBufferLength);
        }
        if (NT_SUCCESS(status)) {
            const UCHAR *payload = (const UCHAR *)hdr + sizeof(QCSPMI_XFER_HDR);
            UCHAR        sid     = QcSpmiExtractSid(hdr->SidBusFlags);
            USHORT       addr16  = (USHORT)hdr->RegAddr16;
            ULONG        len     = hdr->Length;
            status = QcSpmiWriteInternal(ctx, sid, addr16, payload, len);
        }
        break;
    }

    case IOCTL_QCSPMI8750_QUERY_INFO:
    {
        PQCSPMI8750_INFO        outInfo = NULL;
        PQCSPMI8750_OWNER_QUERY inQuery = NULL;
        UCHAR  qSid   = 0U;
        USHORT qAddr  = 0U;
        BOOLEAN hasQ  = FALSE;

        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(QCSPMI8750_INFO), (PVOID *)&outInfo, NULL);
        if (NT_SUCCESS(status)) {
            if (InputBufferLength >= sizeof(QCSPMI8750_OWNER_QUERY)) {
                if (NT_SUCCESS(WdfRequestRetrieveInputBuffer(
                        Request, sizeof(QCSPMI8750_OWNER_QUERY), (PVOID *)&inQuery, NULL)) &&
                    inQuery != NULL) {
                    qSid  = (UCHAR)(inQuery->Sid & 0x0FU);
                    qAddr = inQuery->PeriphAddr;
                    hasQ  = TRUE;
                }
            }

            RtlZeroMemory(outInfo, sizeof(*outInfo));
            outInfo->Version           = QCSPMI8750_INFO_VERSION;
            outInfo->StructSize        = sizeof(*outInfo);
            outInfo->MappedMask        = ctx->MappedMask;
            outInfo->TotalValidApids   = ctx->TotalValidApids;
            outInfo->Ee0ApidCount      = ctx->Ee0ApidCount;
            outInfo->ReadCount         = (ULONG)InterlockedCompareExchange(&ctx->ReadCount, 0, 0);
            outInfo->WriteCount        = (ULONG)InterlockedCompareExchange(&ctx->WriteCount, 0, 0);
            outInfo->BlockedWriteCount = (ULONG)InterlockedCompareExchange(&ctx->BlockedWriteCount, 0, 0);
            outInfo->ErrorCount        = (ULONG)InterlockedCompareExchange(&ctx->ErrorCount, 0, 0);
            outInfo->QueryApid         = -1;
            outInfo->QueryOwnerEe      = 0xFFFFFFFFU;

            if (hasQ) {
                LONG  apid   = -1;
                ULONG owner  = 0xFFFFFFFFU;
                ULONG rawEnt = 0U;
                (VOID)QcSpmiQueryOwnerInternal(ctx, qSid, qAddr, &apid, &owner, &rawEnt);
                outInfo->QueryValid        = 1U;
                outInfo->QuerySid          = qSid;
                outInfo->QueryPeriphAddr   = qAddr;
                outInfo->QueryApid         = apid;
                outInfo->QueryOwnerEe      = owner;
                outInfo->QueryIsEe0        = (apid >= 0 && owner == QCSPMI8750_EE_APSS) ? 1U : 0U;
                outInfo->QueryRawApidEntry = rawEnt;
            }
            info = sizeof(*outInfo);
        }
        break;
    }

    default:
        break;
    }

    WdfRequestCompleteWithInformation(Request, status, info);
}

/* ============================================================================
 * PnP & Power Lifecycle
 * ============================================================================ */

static NTSTATUS QcSpmiEvtPrepareHardware(
    _In_ WDFDEVICE    Device,
    _In_ WDFCMRESLIST ResourcesRaw,
    _In_ WDFCMRESLIST ResourcesTranslated
    )
{
    PQCSPMI_CTX   ctx = GetQcSpmiCtx(Device);
    NP05J_SPMI_V7 spmi;
    ULONG         mappedMask = 0U;
    ULONG         totalValid = 0U;
    ULONG         ee0Count   = 0U;

    UNREFERENCED_PARAMETER(ResourcesRaw);
    UNREFERENCED_PARAMETER(ResourcesTranslated);

    RtlZeroMemory(&spmi, sizeof(spmi));

    /* Map all 4 SM8750P SPMI PMIC Arbiter v7 sub-regions internally (zero _CRS dependency -> zero Code 12!) */
    spmi.ApidMapBase = QcSpmiMapRegion(QCSPMI8750_APID_MAP_PA, QCSPMI8750_APID_MAP_LEN, PAGE_READONLY | PAGE_NOCACHE);
    if (spmi.ApidMapBase != NULL) {
        spmi.ApidMapLen = QCSPMI8750_APID_MAP_LEN;
        mappedMask |= QCSPMI8750_MAP_BIT_APIDMAP;
    }

    spmi.CnfgBase = QcSpmiMapRegion(QCSPMI8750_CNFG_PA, QCSPMI8750_CNFG_LEN, PAGE_READONLY | PAGE_NOCACHE);
    if (spmi.CnfgBase != NULL) {
        spmi.CnfgLen = QCSPMI8750_CNFG_LEN;
        mappedMask |= QCSPMI8750_MAP_BIT_CNFG;
    }

    spmi.ObsrvrBase = QcSpmiMapRegion(QCSPMI8750_OBSRVR_PA, QCSPMI8750_OBSRVR_LEN, PAGE_READWRITE | PAGE_NOCACHE);
    if (spmi.ObsrvrBase != NULL) {
        spmi.ObsrvrLen = QCSPMI8750_OBSRVR_LEN;
        mappedMask |= QCSPMI8750_MAP_BIT_OBSRVR;
    }

    spmi.ChnlsBase = QcSpmiMapRegion(QCSPMI8750_CHNLS_PA, QCSPMI8750_CHNLS_LEN, PAGE_READWRITE | PAGE_NOCACHE);
    if (spmi.ChnlsBase != NULL) {
        spmi.ChnlsLen = QCSPMI8750_CHNLS_LEN;
        mappedMask |= QCSPMI8750_MAP_BIT_CHNLS;
    }

    if (spmi.ApidMapBase != NULL && spmi.CnfgBase != NULL) {
        ULONG maxEntries = (ULONG)(spmi.ApidMapLen / 4U);
        if (maxEntries > QCSPMI8750_MAX_APIDS) {
            maxEntries = QCSPMI8750_MAX_APIDS;
        }
        for (ULONG apid = 0U; apid < maxEntries; apid++) {
            ULONG val = READ_REGISTER_ULONG((PULONG)((PUCHAR)spmi.ApidMapBase + ((SIZE_T)apid * 4U)));
            if (val == 0U) {
                continue;
            }
            totalValid++;
            if (SpmiV7IsApidOwnedByEe0(&spmi, apid)) {
                ee0Count++;
            }
        }
    }

    WdfSpinLockAcquire(ctx->SpmiLock);
    ctx->Spmi            = spmi;
    ctx->MappedMask      = mappedMask;
    ctx->TotalValidApids = totalValid;
    ctx->Ee0ApidCount    = ee0Count;
    WdfSpinLockRelease(ctx->SpmiLock);

    KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
        "[qcspmi8750] Prepared: mapped=0x%x validApids=%lu ee0Apids=%lu\n",
        mappedMask, totalValid, ee0Count));

    return STATUS_SUCCESS;
}

static NTSTATUS QcSpmiEvtReleaseHardware(
    _In_ WDFDEVICE    Device,
    _In_ WDFCMRESLIST ResourcesTranslated
    )
{
    PQCSPMI_CTX   ctx = GetQcSpmiCtx(Device);
    NP05J_SPMI_V7 oldSpmi;

    UNREFERENCED_PARAMETER(ResourcesTranslated);

    InterlockedExchange(&ctx->InD3, 1);

    WdfSpinLockAcquire(ctx->SpmiLock);
    oldSpmi         = ctx->Spmi;
    RtlZeroMemory(&ctx->Spmi, sizeof(ctx->Spmi));
    ctx->MappedMask = 0U;
    WdfSpinLockRelease(ctx->SpmiLock);

    QcSpmiUnmapAll(&oldSpmi);
    return STATUS_SUCCESS;
}

static NTSTATUS QcSpmiEvtD0Entry(
    _In_ WDFDEVICE              Device,
    _In_ WDF_POWER_DEVICE_STATE PreviousState
    )
{
    PQCSPMI_CTX ctx = GetQcSpmiCtx(Device);
    UNREFERENCED_PARAMETER(PreviousState);
    InterlockedExchange(&ctx->InD3, 0);
    return STATUS_SUCCESS;
}

static NTSTATUS QcSpmiEvtD0Exit(
    _In_ WDFDEVICE              Device,
    _In_ WDF_POWER_DEVICE_STATE TargetState
    )
{
    PQCSPMI_CTX ctx = GetQcSpmiCtx(Device);
    UNREFERENCED_PARAMETER(TargetState);
    InterlockedExchange(&ctx->InD3, 1);
    return STATUS_SUCCESS;
}

static NTSTATUS QcSpmiEvtDeviceAdd(
    _In_    WDFDRIVER       Driver,
    _Inout_ PWDFDEVICE_INIT DeviceInit
    )
{
    WDF_PNPPOWER_EVENT_CALLBACKS pnp;
    WDF_OBJECT_ATTRIBUTES        attrs;
    WDF_IO_QUEUE_CONFIG          qCfg;
    WDF_QUERY_INTERFACE_CONFIG   qiCfg;
    QCSPMI8750_BUS_INTERFACE     busIface;
    WDFDEVICE                    device = NULL;
    PQCSPMI_CTX                  ctx;
    NTSTATUS                     status;
    UNICODE_STRING               symLink;

    UNREFERENCED_PARAMETER(Driver);

    /* Keep PnP FDO unnamed (SDDL applied via INF HKR,,Security + FILE_DEVICE_SECURE_OPEN) */
    WdfDeviceInitSetCharacteristics(DeviceInit, FILE_DEVICE_SECURE_OPEN, FALSE);

    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&pnp);
    pnp.EvtDevicePrepareHardware = QcSpmiEvtPrepareHardware;
    pnp.EvtDeviceReleaseHardware = QcSpmiEvtReleaseHardware;
    pnp.EvtDeviceD0Entry         = QcSpmiEvtD0Entry;
    pnp.EvtDeviceD0Exit          = QcSpmiEvtD0Exit;
    WdfDeviceInitSetPnpPowerEventCallbacks(DeviceInit, &pnp);

    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attrs, QCSPMI_CTX);
    status = WdfDeviceCreate(&DeviceInit, &attrs, &device);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    ctx = GetQcSpmiCtx(device);
    RtlZeroMemory(ctx, sizeof(*ctx));
    ctx->InD3 = 1;

    WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
    attrs.ParentObject = device;
    status = WdfSpinLockCreate(&attrs, &ctx->SpmiLock);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    RtlInitUnicodeString(&symLink, QCSPMI8750_SYMLINK);
    (VOID)WdfDeviceCreateSymbolicLink(device, &symLink);

    (VOID)WdfDeviceCreateDeviceInterface(device, &GUID_DEVINTERFACE_QCSPMI8750, NULL);

    RtlZeroMemory(&busIface, sizeof(busIface));
    busIface.InterfaceHeader.Size                 = sizeof(busIface);
    busIface.InterfaceHeader.Version              = 1;
    busIface.InterfaceHeader.Context              = (PVOID)device;
    busIface.InterfaceHeader.InterfaceReference   = WdfDeviceInterfaceReferenceNoOp;
    busIface.InterfaceHeader.InterfaceDereference = WdfDeviceInterfaceDereferenceNoOp;
    busIface.Read                                 = QcSpmiBusRead;
    busIface.Write                                = QcSpmiBusWrite;
    busIface.QueryOwner                           = QcSpmiBusQueryOwner;

    WDF_QUERY_INTERFACE_CONFIG_INIT(&qiCfg, (PINTERFACE)&busIface, &GUID_QCSPMI8750_BUS_INTERFACE, NULL);
    status = WdfDeviceAddQueryInterface(device, &qiCfg);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&qCfg, WdfIoQueueDispatchParallel);
    qCfg.PowerManaged       = WdfFalse;
    qCfg.EvtIoDeviceControl = QcSpmiEvtIoDeviceControl;
    return WdfIoQueueCreate(device, &qCfg, WDF_NO_OBJECT_ATTRIBUTES, WDF_NO_HANDLE);
}

NTSTATUS DriverEntry(
    _In_ PDRIVER_OBJECT  DriverObject,
    _In_ PUNICODE_STRING RegistryPath
    )
{
    WDF_DRIVER_CONFIG cfg;
    WDF_DRIVER_CONFIG_INIT(&cfg, QcSpmiEvtDeviceAdd);
    return WdfDriverCreate(DriverObject, RegistryPath, WDF_NO_OBJECT_ATTRIBUTES, &cfg, WDF_NO_HANDLE);
}
