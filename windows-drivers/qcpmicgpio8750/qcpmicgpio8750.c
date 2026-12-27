/*
 * qcpmicgpio8750.c — Native SM8750P PMIC GPIO KMDF 1.33 Driver
 * Target: nubia REDMAGIC Astra (NP05J, Qualcomm SM8750P EL1, Windows 11 ARM64)
 *         ACPI\VEN_QCOM&DEV_0F2D&SUBSYS_NUBI8750 / ACPI\QCOM0F2D
 *
 * Key Guarantees:
 *   - Device Interface {720101D6-8233-4892-A82C-FDCFCD2B4A9A}, \DosDevices\QcPmicGpio8750.
 *   - Self-contained internal MmMapIoSpaceEx of SM8750P SPMI v7 sub-regions (zero Code 12).
 *   - Reads STATUS1 (+0x08), MODE_CTL (+0x40), DIG_OUT_SRC_CTL (+0x44), EN_CTL (+0x46),
 *     plus PERPH_TYPE/SUBTYPE/VIN/PULL safely via EE0 SPMI Observer under WDF spinlock.
 *   - STRICT ALLOWLIST + EE0 DOUBLE-GUARD on writes: ONLY PM8550 (SID 1) GPIO6 (0x8D00),
 *     GPIO9 (0x9000), GPIO11 (0x9200) and PMK8550 (SID 0) GPIO3 (0xBA00) may be written,
 *     AND only after confirming SpmiV7IsApidOwnedByEe0() == TRUE and PERPH_TYPE == 0x10!
 */

#include <ntddk.h>
#include <wdf.h>
#include <initguid.h>
#include "../Common/Np05jHwBus.h"
#include "qcpmicgpio8750.h"

#define QCPMICGPIO_SPMI_APID_MAP_PA   0x0C402000ULL
#define QCPMICGPIO_SPMI_APID_MAP_LEN  0x00001000U
#define QCPMICGPIO_SPMI_CNFG_PA       0x0C42D000ULL
#define QCPMICGPIO_SPMI_CNFG_LEN      0x00002000U
#define QCPMICGPIO_SPMI_OBSRVR_PA     0x0C440000ULL
#define QCPMICGPIO_SPMI_OBSRVR_LEN    0x00008000U
#define QCPMICGPIO_SPMI_CHNLS_PA      0x0C500000ULL
#define QCPMICGPIO_SPMI_CHNLS_LEN     0x00400000U

DEFINE_GUID(
    GUID_DEVINTERFACE_QCPMICGPIO8750,
    0x720101d6U, 0x8233U, 0x4892U,
    0xa8, 0x2c, 0xfd, 0xcf, 0xcd, 0x2b, 0x4a, 0x9a
    );

typedef struct _QCPMICGPIO_CTX {
    NP05J_SPMI_V7 Spmi;
    WDFSPINLOCK   SpmiLock;
    ULONG         MappedMask;
    volatile LONG ReadCount;
    volatile LONG WriteCount;
    volatile LONG BlockedWriteCount;
    volatile LONG InD3;
} QCPMICGPIO_CTX, *PQCPMICGPIO_CTX;

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(QCPMICGPIO_CTX, GetQcPmicGpioCtx)

static PVOID QcPmicGpioMapRegion(_In_ ULONGLONG PhysAddr, _In_ SIZE_T Len, _In_ ULONG Protect)
{
    PHYSICAL_ADDRESS pa;
    pa.QuadPart = (LONGLONG)PhysAddr;
    return MmMapIoSpaceEx(pa, Len, Protect);
}

static VOID QcPmicGpioUnmapAll(_Inout_ PNP05J_SPMI_V7 Spmi)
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

static NTSTATUS QcPmicGpioQueryPinInternal(
    _In_  PQCPMICGPIO_CTX           Ctx,
    _In_  UCHAR                     Sid,
    _In_  USHORT                    PeriphAddr,
    _Out_ PQCPMICGPIO8750_PIN_STATUS OutSt
    )
{
    NTSTATUS status = STATUS_SUCCESS;

    if ((PeriphAddr & 0x00FFU) != 0U || Sid > 0x0FU) {
        return STATUS_INVALID_PARAMETER;
    }
    if (InterlockedCompareExchange(&Ctx->InD3, 0, 0) != 0) {
        return STATUS_DEVICE_NOT_READY;
    }

    RtlZeroMemory(OutSt, sizeof(*OutSt));
    OutSt->Version    = QCPMICGPIO8750_STATUS_VERSION;
    OutSt->StructSize = sizeof(*OutSt);
    OutSt->Sid        = Sid;
    OutSt->PeriphAddr = PeriphAddr;
    OutSt->Apid       = -1;
    OutSt->OwnerEe    = 0xFFFFFFFFU;

    WdfSpinLockAcquire(Ctx->SpmiLock);
    OutSt->MappedMask = Ctx->MappedMask;
    if (Ctx->Spmi.ApidMapBase == NULL || Ctx->Spmi.CnfgBase == NULL || Ctx->Spmi.ObsrvrBase == NULL) {
        status = STATUS_DEVICE_NOT_READY;
    } else {
        LONG apid = SpmiV7FindApid(&Ctx->Spmi, Sid, PeriphAddr);
        if (apid < 0) {
            status = STATUS_NOT_FOUND;
        } else {
            ULONG uApid   = (ULONG)apid;
            ULONG ownerEe = SpmiV7GetApidOwnerEe(&Ctx->Spmi, uApid);

            OutSt->Apid         = apid;
            OutSt->OwnerEe      = ownerEe;
            OutSt->WriteAllowed = (QcPmicGpioIsPinAllowlisted(Sid, PeriphAddr) && ownerEe == 0U) ? 1U : 0U;

            status = SpmiV7ReadByteByApid(&Ctx->Spmi, uApid, PMIC_GPIO_REG_PERPH_TYPE, &OutSt->PerphType);
            if (NT_SUCCESS(status)) {
                (VOID)SpmiV7ReadByteByApid(&Ctx->Spmi, uApid, PMIC_GPIO_REG_PERPH_SUBTYPE,   &OutSt->PerphSubtype);
                (VOID)SpmiV7ReadByteByApid(&Ctx->Spmi, uApid, PMIC_GPIO_REG_STATUS1,         &OutSt->Status1);
                (VOID)SpmiV7ReadByteByApid(&Ctx->Spmi, uApid, PMIC_GPIO_REG_MODE_CTL,        &OutSt->ModeCtl);
                (VOID)SpmiV7ReadByteByApid(&Ctx->Spmi, uApid, PMIC_GPIO_REG_DIG_VIN_CTL,     &OutSt->DigVinCtl);
                (VOID)SpmiV7ReadByteByApid(&Ctx->Spmi, uApid, PMIC_GPIO_REG_DIG_PULL_CTL,    &OutSt->DigPullCtl);
                (VOID)SpmiV7ReadByteByApid(&Ctx->Spmi, uApid, PMIC_GPIO_REG_DIG_OUT_SRC_CTL, &OutSt->DigOutSrcCtl);
                (VOID)SpmiV7ReadByteByApid(&Ctx->Spmi, uApid, PMIC_GPIO_REG_EN_CTL,          &OutSt->EnCtl);
            }
        }
    }
    WdfSpinLockRelease(Ctx->SpmiLock);

    if (NT_SUCCESS(status)) {
        InterlockedIncrement(&Ctx->ReadCount);
    }
    OutSt->ReadCount         = (ULONG)InterlockedCompareExchange(&Ctx->ReadCount, 0, 0);
    OutSt->WriteCount        = (ULONG)InterlockedCompareExchange(&Ctx->WriteCount, 0, 0);
    OutSt->BlockedWriteCount = (ULONG)InterlockedCompareExchange(&Ctx->BlockedWriteCount, 0, 0);
    return status;
}

static NTSTATUS QcPmicGpioWritePinInternal(
    _In_ PQCPMICGPIO_CTX            Ctx,
    _In_ const QCPMICGPIO8750_WRITE_REQ *Req
    )
{
    NTSTATUS status  = STATUS_SUCCESS;
    BOOLEAN  blocked = FALSE;

    if (Req->Sid > 0x0FU || (Req->PeriphAddr & 0x00FFU) != 0U || !QcPmicGpioIsWritableReg(Req->RegOff)) {
        return STATUS_INVALID_PARAMETER;
    }
    if (!QcPmicGpioIsPinAllowlisted(Req->Sid, Req->PeriphAddr)) {
        InterlockedIncrement(&Ctx->BlockedWriteCount);
        return STATUS_ACCESS_DENIED;
    }
    if (InterlockedCompareExchange(&Ctx->InD3, 0, 0) != 0) {
        return STATUS_DEVICE_NOT_READY;
    }

    WdfSpinLockAcquire(Ctx->SpmiLock);
    if (Ctx->Spmi.ApidMapBase == NULL || Ctx->Spmi.CnfgBase == NULL ||
        Ctx->Spmi.ObsrvrBase == NULL || Ctx->Spmi.ChnlsBase == NULL) {
        status = STATUS_DEVICE_NOT_READY;
    } else {
        LONG apid = SpmiV7FindApid(&Ctx->Spmi, Req->Sid, Req->PeriphAddr);
        if (apid < 0) {
            status = STATUS_NOT_FOUND;
        } else if (!SpmiV7IsApidOwnedByEe0(&Ctx->Spmi, (ULONG)apid)) {
            /* DOUBLE-GUARD: even an allowlisted pin is rejected if hardware OwnerEE != 0! */
            blocked = TRUE;
            status  = STATUS_ACCESS_DENIED;
        } else {
            UCHAR ptype = 0U;
            status = SpmiV7ReadByteByApid(&Ctx->Spmi, (ULONG)apid, PMIC_GPIO_REG_PERPH_TYPE, &ptype);
            if (NT_SUCCESS(status)) {
                if (ptype != PMIC_GPIO_PERPH_TYPE_VALUE) {
                    status = STATUS_IO_DEVICE_ERROR;
                } else {
                    UCHAR writeVal = Req->Value;
                    if (Req->Mask != 0U && Req->Mask != 0xFFU) {
                        UCHAR cur = 0U;
                        status = SpmiV7ReadByteByApid(&Ctx->Spmi, (ULONG)apid, Req->RegOff, &cur);
                        if (NT_SUCCESS(status)) {
                            writeVal = QcPmicGpioApplyMask(cur, Req->Value, Req->Mask);
                        }
                    }
                    if (NT_SUCCESS(status)) {
                        status = SpmiV7WriteByteByApid(&Ctx->Spmi, (ULONG)apid, Req->RegOff, writeVal);
                        if (status == STATUS_ACCESS_DENIED) {
                            blocked = TRUE;
                        }
                    }
                }
            }
        }
    }
    WdfSpinLockRelease(Ctx->SpmiLock);

    if (blocked) {
        InterlockedIncrement(&Ctx->BlockedWriteCount);
    } else if (NT_SUCCESS(status)) {
        InterlockedIncrement(&Ctx->WriteCount);
    }
    return status;
}

static VOID QcPmicGpioEvtIoDeviceControl(
    _In_ WDFQUEUE   Queue,
    _In_ WDFREQUEST Request,
    _In_ size_t     OutputBufferLength,
    _In_ size_t     InputBufferLength,
    _In_ ULONG      IoControlCode
    )
{
    PQCPMICGPIO_CTX ctx    = GetQcPmicGpioCtx(WdfIoQueueGetDevice(Queue));
    NTSTATUS        status = STATUS_INVALID_DEVICE_REQUEST;
    size_t          info   = 0;

    UNREFERENCED_PARAMETER(InputBufferLength);

    switch (IoControlCode) {
    case IOCTL_QCPMICGPIO8750_QUERY_PIN:
    {
        PQCPMICGPIO8750_PIN_REQ    req   = NULL;
        PQCPMICGPIO8750_PIN_STATUS outSt = NULL;

        status = WdfRequestRetrieveInputBuffer(Request, sizeof(*req), (PVOID *)&req, NULL);
        if (NT_SUCCESS(status)) {
            status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*outSt), (PVOID *)&outSt, NULL);
        }
        if (NT_SUCCESS(status)) {
            status = QcPmicGpioQueryPinInternal(ctx, req->Sid, req->PeriphAddr, outSt);
            if (NT_SUCCESS(status)) {
                info = sizeof(*outSt);
            }
        }
        break;
    }

    case IOCTL_QCPMICGPIO8750_WRITE_PIN:
    {
        PQCPMICGPIO8750_WRITE_REQ req = NULL;

        status = WdfRequestRetrieveInputBuffer(Request, sizeof(*req), (PVOID *)&req, NULL);
        if (NT_SUCCESS(status)) {
            QCPMICGPIO8750_WRITE_REQ reqCopy = *req;
            status = QcPmicGpioWritePinInternal(ctx, &reqCopy);
            if (NT_SUCCESS(status) && OutputBufferLength >= sizeof(QCPMICGPIO8750_PIN_STATUS)) {
                PQCPMICGPIO8750_PIN_STATUS outSt = NULL;
                if (NT_SUCCESS(WdfRequestRetrieveOutputBuffer(Request, sizeof(*outSt), (PVOID *)&outSt, NULL))) {
                    if (NT_SUCCESS(QcPmicGpioQueryPinInternal(ctx, reqCopy.Sid, reqCopy.PeriphAddr, outSt))) {
                        info = sizeof(*outSt);
                    }
                }
            }
        }
        break;
    }

    default:
        break;
    }

    WdfRequestCompleteWithInformation(Request, status, info);
}

static NTSTATUS QcPmicGpioEvtPrepareHardware(
    _In_ WDFDEVICE    Device,
    _In_ WDFCMRESLIST ResourcesRaw,
    _In_ WDFCMRESLIST ResourcesTranslated
    )
{
    PQCPMICGPIO_CTX ctx = GetQcPmicGpioCtx(Device);
    NP05J_SPMI_V7   spmi;
    ULONG           mappedMask = 0U;

    UNREFERENCED_PARAMETER(ResourcesRaw);
    UNREFERENCED_PARAMETER(ResourcesTranslated);

    RtlZeroMemory(&spmi, sizeof(spmi));

    spmi.ApidMapBase = QcPmicGpioMapRegion(QCPMICGPIO_SPMI_APID_MAP_PA, QCPMICGPIO_SPMI_APID_MAP_LEN, PAGE_READONLY | PAGE_NOCACHE);
    if (spmi.ApidMapBase != NULL) {
        spmi.ApidMapLen = QCPMICGPIO_SPMI_APID_MAP_LEN;
        mappedMask |= (1U << 0);
    }
    spmi.CnfgBase = QcPmicGpioMapRegion(QCPMICGPIO_SPMI_CNFG_PA, QCPMICGPIO_SPMI_CNFG_LEN, PAGE_READONLY | PAGE_NOCACHE);
    if (spmi.CnfgBase != NULL) {
        spmi.CnfgLen = QCPMICGPIO_SPMI_CNFG_LEN;
        mappedMask |= (1U << 1);
    }
    spmi.ObsrvrBase = QcPmicGpioMapRegion(QCPMICGPIO_SPMI_OBSRVR_PA, QCPMICGPIO_SPMI_OBSRVR_LEN, PAGE_READWRITE | PAGE_NOCACHE);
    if (spmi.ObsrvrBase != NULL) {
        spmi.ObsrvrLen = QCPMICGPIO_SPMI_OBSRVR_LEN;
        mappedMask |= (1U << 2);
    }
    spmi.ChnlsBase = QcPmicGpioMapRegion(QCPMICGPIO_SPMI_CHNLS_PA, QCPMICGPIO_SPMI_CHNLS_LEN, PAGE_READWRITE | PAGE_NOCACHE);
    if (spmi.ChnlsBase != NULL) {
        spmi.ChnlsLen = QCPMICGPIO_SPMI_CHNLS_LEN;
        mappedMask |= (1U << 3);
    }

    WdfSpinLockAcquire(ctx->SpmiLock);
    ctx->Spmi       = spmi;
    ctx->MappedMask = mappedMask;
    WdfSpinLockRelease(ctx->SpmiLock);

    KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
        "[qcpmicgpio8750] Prepared: mapped=0x%x allowlistPins=%u\n",
        mappedMask, (ULONG)RTL_NUMBER_OF(gQcPmicGpioAllowlist)));

    return STATUS_SUCCESS;
}

static NTSTATUS QcPmicGpioEvtReleaseHardware(
    _In_ WDFDEVICE    Device,
    _In_ WDFCMRESLIST ResourcesTranslated
    )
{
    PQCPMICGPIO_CTX ctx = GetQcPmicGpioCtx(Device);
    NP05J_SPMI_V7   oldSpmi;

    UNREFERENCED_PARAMETER(ResourcesTranslated);

    InterlockedExchange(&ctx->InD3, 1);

    WdfSpinLockAcquire(ctx->SpmiLock);
    oldSpmi         = ctx->Spmi;
    RtlZeroMemory(&ctx->Spmi, sizeof(ctx->Spmi));
    ctx->MappedMask = 0U;
    WdfSpinLockRelease(ctx->SpmiLock);

    QcPmicGpioUnmapAll(&oldSpmi);
    return STATUS_SUCCESS;
}

static NTSTATUS QcPmicGpioEvtD0Entry(
    _In_ WDFDEVICE              Device,
    _In_ WDF_POWER_DEVICE_STATE PreviousState
    )
{
    PQCPMICGPIO_CTX ctx = GetQcPmicGpioCtx(Device);
    UNREFERENCED_PARAMETER(PreviousState);
    InterlockedExchange(&ctx->InD3, 0);
    return STATUS_SUCCESS;
}

static NTSTATUS QcPmicGpioEvtD0Exit(
    _In_ WDFDEVICE              Device,
    _In_ WDF_POWER_DEVICE_STATE TargetState
    )
{
    PQCPMICGPIO_CTX ctx = GetQcPmicGpioCtx(Device);
    UNREFERENCED_PARAMETER(TargetState);
    InterlockedExchange(&ctx->InD3, 1);
    return STATUS_SUCCESS;
}

static NTSTATUS QcPmicGpioEvtDeviceAdd(
    _In_    WDFDRIVER       Driver,
    _Inout_ PWDFDEVICE_INIT DeviceInit
    )
{
    WDF_PNPPOWER_EVENT_CALLBACKS pnp;
    WDF_OBJECT_ATTRIBUTES        attrs;
    WDF_IO_QUEUE_CONFIG          qCfg;
    WDFDEVICE                    device = NULL;
    PQCPMICGPIO_CTX              ctx;
    NTSTATUS                     status;
    UNICODE_STRING               symLink;

    UNREFERENCED_PARAMETER(Driver);

    WdfDeviceInitSetCharacteristics(DeviceInit, FILE_DEVICE_SECURE_OPEN, FALSE);

    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&pnp);
    pnp.EvtDevicePrepareHardware = QcPmicGpioEvtPrepareHardware;
    pnp.EvtDeviceReleaseHardware = QcPmicGpioEvtReleaseHardware;
    pnp.EvtDeviceD0Entry         = QcPmicGpioEvtD0Entry;
    pnp.EvtDeviceD0Exit          = QcPmicGpioEvtD0Exit;
    WdfDeviceInitSetPnpPowerEventCallbacks(DeviceInit, &pnp);

    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attrs, QCPMICGPIO_CTX);
    status = WdfDeviceCreate(&DeviceInit, &attrs, &device);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    ctx = GetQcPmicGpioCtx(device);
    RtlZeroMemory(ctx, sizeof(*ctx));
    ctx->InD3 = 1;

    WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
    attrs.ParentObject = device;
    status = WdfSpinLockCreate(&attrs, &ctx->SpmiLock);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    RtlInitUnicodeString(&symLink, QCPMICGPIO8750_SYMLINK);
    (VOID)WdfDeviceCreateSymbolicLink(device, &symLink);

    (VOID)WdfDeviceCreateDeviceInterface(device, &GUID_DEVINTERFACE_QCPMICGPIO8750, NULL);

    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&qCfg, WdfIoQueueDispatchParallel);
    qCfg.PowerManaged       = WdfFalse;
    qCfg.EvtIoDeviceControl = QcPmicGpioEvtIoDeviceControl;
    return WdfIoQueueCreate(device, &qCfg, WDF_NO_OBJECT_ATTRIBUTES, WDF_NO_HANDLE);
}

NTSTATUS DriverEntry(
    _In_ PDRIVER_OBJECT  DriverObject,
    _In_ PUNICODE_STRING RegistryPath
    )
{
    WDF_DRIVER_CONFIG cfg;
    WDF_DRIVER_CONFIG_INIT(&cfg, QcPmicGpioEvtDeviceAdd);
    return WdfDriverCreate(DriverObject, RegistryPath, WDF_NO_OBJECT_ATTRIBUTES, &cfg, WDF_NO_HANDLE);
}
