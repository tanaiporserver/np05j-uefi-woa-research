/*
 * qcpmicapps8750.c — Native SM8750P PMIC Apps Read-Only Telemetry KMDF 1.33 Driver
 * Target: nubia REDMAGIC Astra (NP05J, Qualcomm SM8750P EL1, Windows 11 ARM64)
 *         ACPI\VEN_QCOM&DEV_0F2C&SUBSYS_NUBI8750 / ACPI\QCOM0F2C
 *
 * Strictly Read-Only Telemetry (ZERO SPMI channel writes, ZERO UEFI NVRAM writes!):
 *   - Symbolic Link \DosDevices\QCOMPMICAPPS, Device Interface {CA95CEB1-A382-4F06-B65E-0A90115609A5}.
 *   - Maps ONLY SPMI v7 ApidMap (RO), Cnfg (RO), and EE0 Observer (RW for CMD trigger);
 *     SPMI Chnls (0x0C500000) is NEVER mapped, making channel writes physically impossible.
 *   - Reads PMK8550 PON_PBS (0x0800), PON_HLOS (0x1300), and RTC (0x6100 RDATA0..3)
 *     via Observer + safely queries UEFI NVRAM variable "RTCInfo" under
 *     QCOM_TOKEN_SPACE_GUID {882F8C2B-9646-435F-8DE5-F208FF80C1BD} at PASSIVE_LEVEL.
 *   - Exposes IOCTL_QCPMICAPPS8750_GET_INFO (0x896).
 */

#include <ntddk.h>
#include <wdf.h>
#include <initguid.h>
#include "../Common/Np05jHwBus.h"
#include "qcpmicapps8750.h"

#define QCPMICAPPS_SPMI_APID_MAP_PA   0x0C402000ULL
#define QCPMICAPPS_SPMI_APID_MAP_LEN  0x00001000U
#define QCPMICAPPS_SPMI_CNFG_PA       0x0C42D000ULL
#define QCPMICAPPS_SPMI_CNFG_LEN      0x00002000U
#define QCPMICAPPS_SPMI_OBSRVR_PA     0x0C440000ULL
#define QCPMICAPPS_SPMI_OBSRVR_LEN    0x00008000U

DEFINE_GUID(
    GUID_DEVINTERFACE_QCPMICAPPS8750,
    0xca95ceb1U, 0xa382U, 0x4f06U,
    0xb6, 0x5e, 0x0a, 0x90, 0x11, 0x56, 0x09, 0xa5
    );

static const GUID gQcomTokenSpaceGuid = QCOM_TOKEN_SPACE_GUID_INIT;

typedef struct _QCPMICAPPS_CTX {
    NP05J_SPMI_V7 Spmi;
    WDFSPINLOCK   SpmiLock;
    ULONG         MappedMask;
    LONG          ApidPonPbs;
    ULONG         OwnerPonPbs;
    LONG          ApidPonHlos;
    ULONG         OwnerPonHlos;
    LONG          ApidRtc;
    ULONG         OwnerRtc;
    volatile LONG InD3;
} QCPMICAPPS_CTX, *PQCPMICAPPS_CTX;

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(QCPMICAPPS_CTX, GetQcPmicAppsCtx)

static PVOID QcPmicAppsMapRegion(_In_ ULONGLONG PhysAddr, _In_ SIZE_T Len, _In_ ULONG Protect)
{
    PHYSICAL_ADDRESS pa;
    pa.QuadPart = (LONGLONG)PhysAddr;
    return MmMapIoSpaceEx(pa, Len, Protect);
}

static VOID QcPmicAppsUnmapAll(_Inout_ PNP05J_SPMI_V7 Spmi)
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
    Spmi->ChnlsBase = NULL;
    Spmi->ChnlsLen  = 0;
}

/* Read 4-byte RDATA0..3 consistently across 1-second carry boundary (caller holds SpmiLock) */
static BOOLEAN QcPmicAppsReadRtcConsistentLocked(
    _In_  PNP05J_SPMI_V7 Spmi,
    _In_  ULONG          RtcApid,
    _Out_ PULONG         OutSeconds
    )
{
    UCHAR a[4] = { 0, 0, 0, 0 };
    UCHAR b[4] = { 0, 0, 0, 0 };

    for (ULONG attempt = 0U; attempt < 3U; attempt++) {
        if (!NT_SUCCESS(SpmiV7ReadByteByApid(Spmi, RtcApid, PMK8550_RTC_REG_RDATA0, &a[0])) ||
            !NT_SUCCESS(SpmiV7ReadByteByApid(Spmi, RtcApid, PMK8550_RTC_REG_RDATA1, &a[1])) ||
            !NT_SUCCESS(SpmiV7ReadByteByApid(Spmi, RtcApid, PMK8550_RTC_REG_RDATA2, &a[2])) ||
            !NT_SUCCESS(SpmiV7ReadByteByApid(Spmi, RtcApid, PMK8550_RTC_REG_RDATA3, &a[3]))) {
            return FALSE;
        }
        if (!NT_SUCCESS(SpmiV7ReadByteByApid(Spmi, RtcApid, PMK8550_RTC_REG_RDATA0, &b[0])) ||
            !NT_SUCCESS(SpmiV7ReadByteByApid(Spmi, RtcApid, PMK8550_RTC_REG_RDATA1, &b[1])) ||
            !NT_SUCCESS(SpmiV7ReadByteByApid(Spmi, RtcApid, PMK8550_RTC_REG_RDATA2, &b[2])) ||
            !NT_SUCCESS(SpmiV7ReadByteByApid(Spmi, RtcApid, PMK8550_RTC_REG_RDATA3, &b[3]))) {
            return FALSE;
        }
        ULONG secA = QcPmicAppsAssembleRtcLe32(a);
        ULONG secB = QcPmicAppsAssembleRtcLe32(b);
        if (secA == secB) {
            *OutSeconds = secA;
            return TRUE;
        }
    }
    return FALSE;
}

/* Read-only snapshot of PON_PBS, PON_HLOS, RTC, and UEFI NVRAM RTCInfo (PASSIVE_LEVEL) */
static VOID QcPmicAppsCollectInfoPassive(
    _In_  PQCPMICAPPS_CTX     Ctx,
    _Out_ PQCPMICAPPS8750_INFO OutInfo
    )
{
    RtlZeroMemory(OutInfo, sizeof(*OutInfo));
    OutInfo->Version       = QCPMICAPPS8750_INFO_VERSION;
    OutInfo->StructSize    = sizeof(*OutInfo);
    OutInfo->PonPbsApid    = -1;
    OutInfo->PonPbsOwnerEe = 0xFFFFFFFFU;
    OutInfo->PonHlosApid   = -1;
    OutInfo->PonHlosOwnerEe = 0xFFFFFFFFU;
    OutInfo->RtcApid       = -1;
    OutInfo->RtcOwnerEe    = 0xFFFFFFFFU;
    OutInfo->RtcInfoNvStatus = (ULONG)STATUS_NOT_FOUND;

    /* 1. Read-only SPMI v7 Observer snapshot under spinlock */
    if (InterlockedCompareExchange(&Ctx->InD3, 0, 0) == 0) {
        WdfSpinLockAcquire(Ctx->SpmiLock);
        OutInfo->MappedMask    = Ctx->MappedMask;
        OutInfo->PonPbsApid    = Ctx->ApidPonPbs;
        OutInfo->PonPbsOwnerEe = Ctx->OwnerPonPbs;
        OutInfo->PonHlosApid   = Ctx->ApidPonHlos;
        OutInfo->PonHlosOwnerEe = Ctx->OwnerPonHlos;
        OutInfo->RtcApid       = Ctx->ApidRtc;
        OutInfo->RtcOwnerEe    = Ctx->OwnerRtc;

        if (Ctx->Spmi.ObsrvrBase != NULL) {
            if (Ctx->ApidPonPbs >= 0) {
                ULONG apid = (ULONG)Ctx->ApidPonPbs;
                if (NT_SUCCESS(SpmiV7ReadByteByApid(&Ctx->Spmi, apid, QCPMICAPPS_REG_PERPH_TYPE, &OutInfo->PonPbsType))) {
                    (VOID)SpmiV7ReadByteByApid(&Ctx->Spmi, apid, QCPMICAPPS_REG_PERPH_SUBTYPE,   &OutInfo->PonPbsSubtype);
                    (VOID)SpmiV7ReadByteByApid(&Ctx->Spmi, apid, PON_PBS_REG_PON_REASON1,        &OutInfo->PonReason1);
                    (VOID)SpmiV7ReadByteByApid(&Ctx->Spmi, apid, PON_PBS_REG_WARM_RESET_REASON1, &OutInfo->WarmResetReason1);
                    (VOID)SpmiV7ReadByteByApid(&Ctx->Spmi, apid, PON_PBS_REG_POFF_REASON1,       &OutInfo->PoffReason1);
                    (VOID)SpmiV7ReadByteByApid(&Ctx->Spmi, apid, PON_PBS_REG_FAULT_REASON1,      &OutInfo->FaultReason1);
                    OutInfo->ValidMask |= QCPMICAPPS_VALID_PON_PBS;
                }
            }

            if (Ctx->ApidPonHlos >= 0) {
                ULONG apid = (ULONG)Ctx->ApidPonHlos;
                if (NT_SUCCESS(SpmiV7ReadByteByApid(&Ctx->Spmi, apid, QCPMICAPPS_REG_PERPH_TYPE, &OutInfo->PonHlosType))) {
                    (VOID)SpmiV7ReadByteByApid(&Ctx->Spmi, apid, QCPMICAPPS_REG_PERPH_SUBTYPE, &OutInfo->PonHlosSubtype);
                    (VOID)SpmiV7ReadByteByApid(&Ctx->Spmi, apid, PON_HLOS_REG_INT_RT_STS,      &OutInfo->PonHlosRtSts);
                    OutInfo->ValidMask |= QCPMICAPPS_VALID_PON_HLOS;
                }
            }

            if (Ctx->ApidRtc >= 0) {
                ULONG apid = (ULONG)Ctx->ApidRtc;
                ULONG secs = 0U;
                if (NT_SUCCESS(SpmiV7ReadByteByApid(&Ctx->Spmi, apid, QCPMICAPPS_REG_PERPH_TYPE, &OutInfo->RtcType))) {
                    (VOID)SpmiV7ReadByteByApid(&Ctx->Spmi, apid, PMK8550_RTC_REG_CTRL, &OutInfo->RtcCtrl);
                    if (QcPmicAppsReadRtcConsistentLocked(&Ctx->Spmi, apid, &secs)) {
                        OutInfo->RtcSeconds = secs;
                        OutInfo->ValidMask |= QCPMICAPPS_VALID_RTC;
                    }
                }
            }
        }
        WdfSpinLockRelease(Ctx->SpmiLock);
    }

    /* 2. Read-only UEFI NVRAM query for "RTCInfo" under QCOM_TOKEN_SPACE_GUID (PASSIVE_LEVEL only) */
    if (KeGetCurrentIrql() == PASSIVE_LEVEL) {
        UNICODE_STRING varName;
        GUID           varGuid = gQcomTokenSpaceGuid;
        UCHAR          nvBuf[64];
        ULONG          nvLen   = sizeof(nvBuf);
        ULONG          nvAttrs = 0U;
        NTSTATUS       nvSt;

        RtlZeroMemory(nvBuf, sizeof(nvBuf));
        RtlInitUnicodeString(&varName, QCPMICAPPS_UEFI_VAR_RTCINFO);
        nvSt = ExGetFirmwareEnvironmentVariable(&varName, &varGuid, nvBuf, &nvLen, &nvAttrs);
        OutInfo->RtcInfoNvStatus = (ULONG)nvSt;
        OutInfo->RtcInfoNvLen    = nvLen;
        OutInfo->RtcInfoNvAttrs  = nvAttrs;
        if (NT_SUCCESS(nvSt) && nvLen > 0U) {
            ULONG copyLen = (nvLen > QCPMICAPPS_RTCINFO_RAW_BYTES) ? QCPMICAPPS_RTCINFO_RAW_BYTES : nvLen;
            RtlCopyMemory(OutInfo->RtcInfoRaw, nvBuf, copyLen);
            if (copyLen >= 4U) {
                OutInfo->RtcInfoOffsetSec = QcPmicAppsAssembleRtcLe32(OutInfo->RtcInfoRaw);
            }
            OutInfo->ValidMask |= QCPMICAPPS_VALID_RTCINFO_NV;
        }
    }
}

static VOID QcPmicAppsEvtIoDeviceControl(
    _In_ WDFQUEUE   Queue,
    _In_ WDFREQUEST Request,
    _In_ size_t     OutputBufferLength,
    _In_ size_t     InputBufferLength,
    _In_ ULONG      IoControlCode
    )
{
    PQCPMICAPPS_CTX ctx    = GetQcPmicAppsCtx(WdfIoQueueGetDevice(Queue));
    NTSTATUS        status = STATUS_INVALID_DEVICE_REQUEST;
    size_t          info   = 0;

    UNREFERENCED_PARAMETER(OutputBufferLength);
    UNREFERENCED_PARAMETER(InputBufferLength);

    switch (IoControlCode) {
    case IOCTL_QCPMICAPPS8750_GET_INFO:
    {
        PQCPMICAPPS8750_INFO outInfo = NULL;
        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*outInfo), (PVOID *)&outInfo, NULL);
        if (NT_SUCCESS(status)) {
            QcPmicAppsCollectInfoPassive(ctx, outInfo);
            info   = sizeof(*outInfo);
            status = STATUS_SUCCESS;
        }
        break;
    }

    default:
        break;
    }

    WdfRequestCompleteWithInformation(Request, status, info);
}

static NTSTATUS QcPmicAppsEvtPrepareHardware(
    _In_ WDFDEVICE    Device,
    _In_ WDFCMRESLIST ResourcesRaw,
    _In_ WDFCMRESLIST ResourcesTranslated
    )
{
    PQCPMICAPPS_CTX ctx = GetQcPmicAppsCtx(Device);
    NP05J_SPMI_V7   spmi;
    ULONG           mappedMask  = 0U;
    LONG            apidPonPbs  = -1;
    ULONG           ownerPonPbs = 0xFFFFFFFFU;
    LONG            apidPonHlos = -1;
    ULONG           ownerPonHlos = 0xFFFFFFFFU;
    LONG            apidRtc     = -1;
    ULONG           ownerRtc    = 0xFFFFFFFFU;

    UNREFERENCED_PARAMETER(ResourcesRaw);
    UNREFERENCED_PARAMETER(ResourcesTranslated);

    RtlZeroMemory(&spmi, sizeof(spmi));

    /* Map ONLY ApidMap (RO), Cnfg (RO), and Observer (RW); Chnls stays NULL (read-only guarantee!) */
    spmi.ApidMapBase = QcPmicAppsMapRegion(QCPMICAPPS_SPMI_APID_MAP_PA, QCPMICAPPS_SPMI_APID_MAP_LEN, PAGE_READONLY | PAGE_NOCACHE);
    if (spmi.ApidMapBase != NULL) {
        spmi.ApidMapLen = QCPMICAPPS_SPMI_APID_MAP_LEN;
        mappedMask |= (1U << 0);
    }
    spmi.CnfgBase = QcPmicAppsMapRegion(QCPMICAPPS_SPMI_CNFG_PA, QCPMICAPPS_SPMI_CNFG_LEN, PAGE_READONLY | PAGE_NOCACHE);
    if (spmi.CnfgBase != NULL) {
        spmi.CnfgLen = QCPMICAPPS_SPMI_CNFG_LEN;
        mappedMask |= (1U << 1);
    }
    spmi.ObsrvrBase = QcPmicAppsMapRegion(QCPMICAPPS_SPMI_OBSRVR_PA, QCPMICAPPS_SPMI_OBSRVR_LEN, PAGE_READWRITE | PAGE_NOCACHE);
    if (spmi.ObsrvrBase != NULL) {
        spmi.ObsrvrLen = QCPMICAPPS_SPMI_OBSRVR_LEN;
        mappedMask |= (1U << 2);
    }

    if (spmi.ApidMapBase != NULL && spmi.CnfgBase != NULL) {
        apidPonPbs  = SpmiV7FindApid(&spmi, QCPMICAPPS_PMK8550_SID, QCPMICAPPS_PON_PBS_ADDR);
        apidPonHlos = SpmiV7FindApid(&spmi, QCPMICAPPS_PMK8550_SID, QCPMICAPPS_PON_HLOS_ADDR);
        apidRtc     = SpmiV7FindApid(&spmi, QCPMICAPPS_PMK8550_SID, QCPMICAPPS_RTC_ADDR);

        if (apidPonPbs >= 0)  ownerPonPbs  = SpmiV7GetApidOwnerEe(&spmi, (ULONG)apidPonPbs);
        if (apidPonHlos >= 0) ownerPonHlos = SpmiV7GetApidOwnerEe(&spmi, (ULONG)apidPonHlos);
        if (apidRtc >= 0)     ownerRtc     = SpmiV7GetApidOwnerEe(&spmi, (ULONG)apidRtc);
    }

    WdfSpinLockAcquire(ctx->SpmiLock);
    ctx->Spmi         = spmi;
    ctx->MappedMask   = mappedMask;
    ctx->ApidPonPbs   = apidPonPbs;
    ctx->OwnerPonPbs  = ownerPonPbs;
    ctx->ApidPonHlos  = apidPonHlos;
    ctx->OwnerPonHlos = ownerPonHlos;
    ctx->ApidRtc      = apidRtc;
    ctx->OwnerRtc     = ownerRtc;
    WdfSpinLockRelease(ctx->SpmiLock);

    KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
        "[qcpmicapps8750] Prepared: mapped=0x%x ponPbs=%ld(ee%lu) ponHlos=%ld(ee%lu) rtc=%ld(ee%lu)\n",
        mappedMask, apidPonPbs, ownerPonPbs, apidPonHlos, ownerPonHlos, apidRtc, ownerRtc));

    return STATUS_SUCCESS;
}

static NTSTATUS QcPmicAppsEvtReleaseHardware(
    _In_ WDFDEVICE    Device,
    _In_ WDFCMRESLIST ResourcesTranslated
    )
{
    PQCPMICAPPS_CTX ctx = GetQcPmicAppsCtx(Device);
    NP05J_SPMI_V7   oldSpmi;

    UNREFERENCED_PARAMETER(ResourcesTranslated);

    InterlockedExchange(&ctx->InD3, 1);

    WdfSpinLockAcquire(ctx->SpmiLock);
    oldSpmi           = ctx->Spmi;
    RtlZeroMemory(&ctx->Spmi, sizeof(ctx->Spmi));
    ctx->MappedMask   = 0U;
    ctx->ApidPonPbs   = -1;
    ctx->ApidPonHlos  = -1;
    ctx->ApidRtc      = -1;
    WdfSpinLockRelease(ctx->SpmiLock);

    QcPmicAppsUnmapAll(&oldSpmi);
    return STATUS_SUCCESS;
}

static NTSTATUS QcPmicAppsEvtD0Entry(
    _In_ WDFDEVICE              Device,
    _In_ WDF_POWER_DEVICE_STATE PreviousState
    )
{
    PQCPMICAPPS_CTX ctx = GetQcPmicAppsCtx(Device);
    UNREFERENCED_PARAMETER(PreviousState);
    InterlockedExchange(&ctx->InD3, 0);
    return STATUS_SUCCESS;
}

static NTSTATUS QcPmicAppsEvtD0Exit(
    _In_ WDFDEVICE              Device,
    _In_ WDF_POWER_DEVICE_STATE TargetState
    )
{
    PQCPMICAPPS_CTX ctx = GetQcPmicAppsCtx(Device);
    UNREFERENCED_PARAMETER(TargetState);
    InterlockedExchange(&ctx->InD3, 1);
    return STATUS_SUCCESS;
}

static NTSTATUS QcPmicAppsEvtDeviceAdd(
    _In_    WDFDRIVER       Driver,
    _Inout_ PWDFDEVICE_INIT DeviceInit
    )
{
    WDF_PNPPOWER_EVENT_CALLBACKS pnp;
    WDF_OBJECT_ATTRIBUTES        attrs;
    WDF_IO_QUEUE_CONFIG          qCfg;
    WDFDEVICE                    device = NULL;
    PQCPMICAPPS_CTX              ctx;
    NTSTATUS                     status;
    UNICODE_STRING               symLink;

    UNREFERENCED_PARAMETER(Driver);

    WdfDeviceInitSetCharacteristics(DeviceInit, FILE_DEVICE_SECURE_OPEN, FALSE);

    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&pnp);
    pnp.EvtDevicePrepareHardware = QcPmicAppsEvtPrepareHardware;
    pnp.EvtDeviceReleaseHardware = QcPmicAppsEvtReleaseHardware;
    pnp.EvtDeviceD0Entry         = QcPmicAppsEvtD0Entry;
    pnp.EvtDeviceD0Exit          = QcPmicAppsEvtD0Exit;
    WdfDeviceInitSetPnpPowerEventCallbacks(DeviceInit, &pnp);

    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attrs, QCPMICAPPS_CTX);
    status = WdfDeviceCreate(&DeviceInit, &attrs, &device);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    ctx = GetQcPmicAppsCtx(device);
    RtlZeroMemory(ctx, sizeof(*ctx));
    ctx->ApidPonPbs   = -1;
    ctx->OwnerPonPbs  = 0xFFFFFFFFU;
    ctx->ApidPonHlos  = -1;
    ctx->OwnerPonHlos = 0xFFFFFFFFU;
    ctx->ApidRtc      = -1;
    ctx->OwnerRtc     = 0xFFFFFFFFU;
    ctx->InD3         = 1;

    WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
    attrs.ParentObject = device;
    status = WdfSpinLockCreate(&attrs, &ctx->SpmiLock);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    RtlInitUnicodeString(&symLink, QCPMICAPPS8750_SYMLINK);
    (VOID)WdfDeviceCreateSymbolicLink(device, &symLink);

    (VOID)WdfDeviceCreateDeviceInterface(device, &GUID_DEVINTERFACE_QCPMICAPPS8750, NULL);

    /* PASSIVE_LEVEL queue so ExGetFirmwareEnvironmentVariable ("RTCInfo") runs safely */
    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&qCfg, WdfIoQueueDispatchSequential);
    qCfg.PowerManaged       = WdfFalse;
    qCfg.EvtIoDeviceControl = QcPmicAppsEvtIoDeviceControl;
    WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
    attrs.ExecutionLevel = WdfExecutionLevelPassive;
    return WdfIoQueueCreate(device, &qCfg, &attrs, WDF_NO_HANDLE);
}

NTSTATUS DriverEntry(
    _In_ PDRIVER_OBJECT  DriverObject,
    _In_ PUNICODE_STRING RegistryPath
    )
{
    WDF_DRIVER_CONFIG cfg;
    WDF_DRIVER_CONFIG_INIT(&cfg, QcPmicAppsEvtDeviceAdd);
    return WdfDriverCreate(DriverObject, RegistryPath, WDF_NO_OBJECT_ATTRIBUTES, &cfg, WDF_NO_HANDLE);
}
