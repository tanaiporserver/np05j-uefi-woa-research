/*
 * qcadc8750.c — Native SM8750P PMK8550 ADC5-Gen3 SDAM KMDF 1.33 Driver
 * Target: nubia REDMAGIC Astra (NP05J, Qualcomm SM8750P EL1, Windows 11 ARM64)
 *         ACPI\VEN_QCOM&DEV_0F11&SUBSYS_NUBI8750 / ACPI\QCOM0F11
 *
 * Features:
 *   - SOC-2 ABI: \DosDevices\QCOM_ADC, Device Interface {DB7D6B42-5BCD-466B-8ABE-449704651A44},
 *     and all 7 0x8adc20xx IOCTLs (0x00, 0x04, 0x08, 0x40, 0x44, 0x48, 0x80).
 *   - Native IOCTL_QCADC8750_READ_ALL (0x892) returning all 9 NP05J channels
 *     (skin_therm, wlan_therm, xo_therm, usb_therm, pmk_die, pm8550_die,
 *      pa1_therm, sidekey_therm, vph_pwr) in milli-degC / mV + APID/owner metadata.
 *   - Self-contained internal MmMapIoSpaceEx of SM8750P SPMI v7 sub-regions
 *     (zero _CRS conflict with THRM) with strict EE0 ownership check before any
 *     PMK8550 SDAM (0x9000/0x9100, APID=593) conversion trigger.
 */

#include <ntddk.h>
#include <wdf.h>
#include <initguid.h>
#include "../Common/Np05jHwBus.h"
#include "qcadc8750.h"

#define QCADC_SPMI_APID_MAP_PA    0x0C402000ULL
#define QCADC_SPMI_APID_MAP_LEN   0x00001000U
#define QCADC_SPMI_CNFG_PA        0x0C42D000ULL
#define QCADC_SPMI_CNFG_LEN       0x00002000U
#define QCADC_SPMI_OBSRVR_PA      0x0C440000ULL
#define QCADC_SPMI_OBSRVR_LEN     0x00008000U
#define QCADC_SPMI_CHNLS_PA       0x0C500000ULL
#define QCADC_SPMI_CHNLS_LEN      0x00400000U

/* Cross-driver PMK8550 SDAM0 (0x9000) serialization lock shared with Np05jUnifiedThermalGov (v6.10.0.0+) */
#define NP05J_ADC_SDAM_LOCK_NAME     L"\\KernelObjects\\Np05jSpmiAdcSdamLock"
#define NP05J_ADC_SDAM_LOCK_WAIT_MS  250LL
#define QCADC_FAIL_STREAK_SKIP       3U

NTSYSAPI NTSTATUS NTAPI ZwCreateEvent(
    _Out_ PHANDLE EventHandle,
    _In_ ACCESS_MASK DesiredAccess,
    _In_opt_ POBJECT_ATTRIBUTES ObjectAttributes,
    _In_ EVENT_TYPE EventType,
    _In_ BOOLEAN InitialState
    );

DEFINE_GUID(
    GUID_DEVINTERFACE_QCADC8750,
    0xdb7d6b42U, 0x5bcdU, 0x466bU,
    0x8a, 0xbe, 0x44, 0x97, 0x04, 0x65, 0x1a, 0x44
    );

typedef struct _QCADC_CTX {
    NP05J_SPMI_V7 Spmi;
    WDFSPINLOCK   SpmiLock;
    WDFWAITLOCK   AdcLock;
    ULONG         MappedMask;
    LONG          ApidAdcSdam;
    ULONG         SdamOwnerEe;
    ULONG         SdamAddr;
    BOOLEAN       AdcSdamReady;
    ULONG         ValidMask;
    LONG          LastPhysical[QCADC_NUM_CHANNELS];
    USHORT        LastRawCode[QCADC_NUM_CHANNELS];
    ULONG         PollCount;
    ULONG         FaultCount;
    UCHAR         AdcChanFailStreak[QCADC_NUM_CHANNELS];
    HANDLE        AdcSdamLockHandle;
    PKEVENT       AdcSdamLock;
    volatile LONG InD3;
} QCADC_CTX, *PQCADC_CTX;

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(QCADC_CTX, GetQcAdcCtx)

static VOID QcAdcSdamLockOpen(_Inout_ PQCADC_CTX Ctx)
{
    UNICODE_STRING n;
    OBJECT_ATTRIBUTES oa;
    HANDLE h = NULL;
    PKEVENT ev = NULL;
    NTSTATUS st;

    if (Ctx->AdcSdamLock != NULL) {
        return;
    }
    RtlInitUnicodeString(&n, NP05J_ADC_SDAM_LOCK_NAME);
    InitializeObjectAttributes(&oa, &n, OBJ_KERNEL_HANDLE | OBJ_OPENIF | OBJ_CASE_INSENSITIVE, NULL, NULL);
    st = ZwCreateEvent(&h, EVENT_ALL_ACCESS, &oa, SynchronizationEvent, TRUE);
    if (!NT_SUCCESS(st)) {
        return;
    }
    st = ObReferenceObjectByHandle(h, EVENT_ALL_ACCESS, *ExEventObjectType, KernelMode, (PVOID *)&ev, NULL);
    if (!NT_SUCCESS(st)) {
        ZwClose(h);
        return;
    }
    Ctx->AdcSdamLockHandle = h;
    Ctx->AdcSdamLock       = ev;
}

static BOOLEAN QcAdcSdamLockAcquire(_In_ PQCADC_CTX Ctx)
{
    if (Ctx->AdcSdamLock == NULL) {
        return TRUE;
    }
    LARGE_INTEGER to;
    to.QuadPart = -(NP05J_ADC_SDAM_LOCK_WAIT_MS * 10000LL);
    return (KeWaitForSingleObject(Ctx->AdcSdamLock, Executive, KernelMode, FALSE, &to) == STATUS_SUCCESS) ? TRUE : FALSE;
}

static VOID QcAdcSdamLockRelease(_In_ PQCADC_CTX Ctx)
{
    if (Ctx->AdcSdamLock != NULL) {
        (VOID)KeSetEvent(Ctx->AdcSdamLock, IO_NO_INCREMENT, FALSE);
    }
}

static VOID QcAdcSdamLockClose(_Inout_ PQCADC_CTX Ctx)
{
    if (Ctx->AdcSdamLock != NULL) {
        ObDereferenceObject(Ctx->AdcSdamLock);
        Ctx->AdcSdamLock = NULL;
    }
    if (Ctx->AdcSdamLockHandle != NULL) {
        ZwClose(Ctx->AdcSdamLockHandle);
        Ctx->AdcSdamLockHandle = NULL;
    }
}

static PVOID QcAdcMapRegion(_In_ ULONGLONG PhysAddr, _In_ SIZE_T Len, _In_ ULONG Protect)
{
    PHYSICAL_ADDRESS pa;
    pa.QuadPart = (LONGLONG)PhysAddr;
    return MmMapIoSpaceEx(pa, Len, Protect);
}

static VOID QcAdcUnmapAll(_Inout_ PNP05J_SPMI_V7 Spmi)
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

static NTSTATUS QcAdcSpmiReadByte(_In_ PQCADC_CTX Ctx, _In_ ULONG Apid, _In_ UCHAR RegOff, _Out_ PUCHAR Val)
{
    NTSTATUS st;
    WdfSpinLockAcquire(Ctx->SpmiLock);
    st = SpmiV7ReadByteByApid(&Ctx->Spmi, Apid, RegOff, Val);
    WdfSpinLockRelease(Ctx->SpmiLock);
    return st;
}

static NTSTATUS QcAdcSpmiWriteByte(_In_ PQCADC_CTX Ctx, _In_ ULONG Apid, _In_ UCHAR RegOff, _In_ UCHAR Val)
{
    NTSTATUS st;
    WdfSpinLockAcquire(Ctx->SpmiLock);
    st = SpmiV7WriteByteByApid(&Ctx->Spmi, Apid, RegOff, Val);
    WdfSpinLockRelease(Ctx->SpmiLock);
    return st;
}

static BOOLEAN QcAdcSpmiIsEe0(_In_ PQCADC_CTX Ctx, _In_ ULONG Apid)
{
    BOOLEAN isEe0;
    WdfSpinLockAcquire(Ctx->SpmiLock);
    isEe0 = SpmiV7IsApidOwnedByEe0(&Ctx->Spmi, Apid);
    WdfSpinLockRelease(Ctx->SpmiLock);
    return isEe0;
}

/* Execute one EE0-safe PMK8550 ADC5-Gen3 SDAM conversion (caller holds AdcLock at PASSIVE_LEVEL) */
static BOOLEAN QcAdcReadRawPassiveLocked(
    _In_  PQCADC_CTX Ctx,
    _In_  UCHAR      TargetSid,
    _In_  UCHAR      Channel,
    _In_  UCHAR      CalMethod,
    _In_  UCHAR      HwSettleIdx,
    _Out_ PUSHORT    OutCode
    )
{
    LARGE_INTEGER delay500us;
    ULONG         apid;
    BOOLEAN       hsReady  = FALSE;
    BOOLEAN       done     = FALSE;
    BOOLEAN       fault    = FALSE;
    BOOLEAN       ok       = FALSE;
    BOOLEAN       lockHeld = FALSE;
    UCHAR         digParam = 0U;
    UCHAR         lo = 0U, hi = 0U;
    BOOLEAN       readOk;
    USHORT        code;

    delay500us.QuadPart = -5000LL; /* 500 us passive yield */

    if (KeGetCurrentIrql() != PASSIVE_LEVEL || !Ctx->AdcSdamReady ||
        Ctx->ApidAdcSdam < 0 || OutCode == NULL ||
        InterlockedCompareExchange(&Ctx->InD3, 0, 0) != 0) {
        return FALSE;
    }

    apid = (ULONG)Ctx->ApidAdcSdam;
    if (!QcAdcSpmiIsEe0(Ctx, apid)) {
        return FALSE;
    }

    /* Cross-driver SDAM0 0x9000 CHAN0 serialization (shared with Np05jUnifiedThermalGov) */
    if (!QcAdcSdamLockAcquire(Ctx)) {
        return FALSE;
    }
    lockHeld = TRUE;

    /* 1. Wait for PBS handshake ready (HS==0x01 && CONV_REQ==0x00, <= 20 ms) */
    for (ULONG i = 0U; i < 40U; i++) {
        UCHAR hs = 0U, req = 1U;
        if (InterlockedCompareExchange(&Ctx->InD3, 0, 0) != 0) {
            goto cleanup;
        }
        if (NT_SUCCESS(QcAdcSpmiReadByte(Ctx, apid, QCADC_REG_HS, &hs)) &&
            hs == QCADC_HS_READY &&
            NT_SUCCESS(QcAdcSpmiReadByte(Ctx, apid, QCADC_REG_CONV_REQ, &req)) &&
            req == 0U) {
            hsReady = TRUE;
            break;
        }
        KeDelayExecutionThread(KernelMode, FALSE, &delay500us);
    }
    if (!hsReady) {
        goto cleanup;
    }

    /* 2. Configure immediate conversion on CHAN0 (SDAM 0x4F..0x55) */
    (VOID)QcAdcSpmiReadByte(Ctx, apid, QCADC_REG_DIG_PARAM, &digParam);
    digParam = (UCHAR)((digParam & ~0x3CU) | (((CalMethod & 0x3U) << 4) | (2U << 2))); /* Decimation=2 */

    if (!NT_SUCCESS(QcAdcSpmiWriteByte(Ctx, apid, QCADC_REG_SID, (UCHAR)(TargetSid & 0x0FU))) ||
        !NT_SUCCESS(QcAdcSpmiWriteByte(Ctx, apid, QCADC_REG_PERPH_CH, 0x80U)) ||
        !NT_SUCCESS(QcAdcSpmiWriteByte(Ctx, apid, QCADC_REG_TIMER_SEL, 0x01U)) ||
        !NT_SUCCESS(QcAdcSpmiWriteByte(Ctx, apid, QCADC_REG_DIG_PARAM, digParam)) ||
        !NT_SUCCESS(QcAdcSpmiWriteByte(Ctx, apid, QCADC_REG_FAST_AVG, 0x80U)) ||
        !NT_SUCCESS(QcAdcSpmiWriteByte(Ctx, apid, QCADC_REG_CH_SEL_CTL, Channel)) ||
        !NT_SUCCESS(QcAdcSpmiWriteByte(Ctx, apid, QCADC_REG_DELAY_CTL, (UCHAR)(HwSettleIdx & 0x0FU))) ||
        !NT_SUCCESS(QcAdcSpmiWriteByte(Ctx, apid, QCADC_REG_CONV_REQ, 0x01U))) {
        goto cleanup;
    }

    /* 3. Poll EOC/FAULT completion (<= 40 ms) */
    for (ULONG i = 0U; i < 80U; i++) {
        UCHAR req = 1U, st1 = 0U, eoc = 0U;
        if (InterlockedCompareExchange(&Ctx->InD3, 0, 0) != 0) {
            goto cleanup;
        }
        if (NT_SUCCESS(QcAdcSpmiReadByte(Ctx, apid, QCADC_REG_CONV_REQ, &req)) && req == 0U) {
            (VOID)QcAdcSpmiReadByte(Ctx, apid, QCADC_REG_STATUS1, &st1);
            (VOID)QcAdcSpmiReadByte(Ctx, apid, QCADC_REG_EOC_STS, &eoc);
            if ((st1 & QCADC_STATUS1_CONV_FAULT) != 0U) {
                fault = TRUE;
                break;
            }
            if ((st1 & QCADC_STATUS1_EOC) != 0U || (eoc & 0x01U) != 0U) {
                done = TRUE;
                break;
            }
        }
        KeDelayExecutionThread(KernelMode, FALSE, &delay500us);
    }

    if (fault) {
        (VOID)QcAdcSpmiWriteByte(Ctx, apid, QCADC_REG_CONV_ERR_CLR, 0x01U);
        (VOID)QcAdcSpmiWriteByte(Ctx, apid, QCADC_REG_PERPH_CH, 0x00U);
        (VOID)QcAdcSpmiWriteByte(Ctx, apid, QCADC_REG_CONV_REQ, 0x01U);
        goto cleanup;
    }
    if (!done) {
        goto cleanup;
    }

    readOk = NT_SUCCESS(QcAdcSpmiReadByte(Ctx, apid, QCADC_REG_CH0_DATA0, &lo)) &&
             NT_SUCCESS(QcAdcSpmiReadByte(Ctx, apid, QCADC_REG_CH0_DATA1, &hi));

    /* 4. Clear EOC handshake cleanly */
    (VOID)QcAdcSpmiWriteByte(Ctx, apid, QCADC_REG_EOC_CLR, 0x01U);
    (VOID)QcAdcSpmiWriteByte(Ctx, apid, QCADC_REG_PERPH_CH, 0x00U);
    (VOID)QcAdcSpmiWriteByte(Ctx, apid, QCADC_REG_CONV_REQ, 0x01U);

    if (!readOk) {
        goto cleanup;
    }
    code = (USHORT)((USHORT)lo | ((USHORT)hi << 8));
    if (code == 0x0000U || code == 0x8000U || code == 0xFFFFU) {
        goto cleanup;
    }
    *OutCode = code;
    ok = TRUE;

cleanup:
    if (lockHeld) {
        QcAdcSdamLockRelease(Ctx);
    }
    return ok;
}

static BOOLEAN QcAdcReadSingleChannelLocked(
    _Inout_ PQCADC_CTX        Ctx,
    _In_    ULONG             ChanIdx,
    _Out_   PQCADC_READ_RESULT OutRes
    )
{
    const QCADC8750_CHAN_DEF *def;
    USHORT code = 0U;
    LONG   phys = 0;
    ULONG  uv   = 0U;

    RtlZeroMemory(OutRes, sizeof(*OutRes));
    OutRes->DeviceIdx  = 0U;
    OutRes->ChannelIdx = ChanIdx;
    OutRes->Status     = 1U;

    if (ChanIdx >= QCADC_NUM_CHANNELS) {
        return FALSE;
    }
    def = &gQcAdc8750Channels[ChanIdx];

    if (QcAdcReadRawPassiveLocked(Ctx, def->TargetSid, def->Channel, def->CalMethod, def->HwSettleIdx, &code) &&
        QcAdc5ScaleChannel(ChanIdx, code, &phys, &uv)) {
        Ctx->LastPhysical[ChanIdx]      = phys;
        Ctx->LastRawCode[ChanIdx]       = code;
        Ctx->ValidMask                 |= (1U << ChanIdx);
        Ctx->AdcChanFailStreak[ChanIdx] = 0U;

        OutRes->Status     = 0U;
        OutRes->Physical   = phys;
        OutRes->Percent    = (LONG)(((LONGLONG)code * 65535LL) / 32767LL);
        OutRes->Microvolts = uv;
        OutRes->RawCode    = (ULONG)code;
        return TRUE;
    }

    Ctx->FaultCount++;
    if (Ctx->AdcChanFailStreak[ChanIdx] < 255U) {
        Ctx->AdcChanFailStreak[ChanIdx]++;
    }
    return FALSE;
}

static VOID QcAdcSweepAllLocked(_Inout_ PQCADC_CTX Ctx, _Out_ PQCADC8750_ALL_READINGS OutAll)
{
    QCADC_READ_RESULT res;

    if (Ctx->AdcSdamReady) {
        for (ULONG i = 0U; i < QCADC_NUM_CHANNELS; i++) {
            /* Auto-skip channels with >= 3 consecutive failures so unpopulated channels never stall READ_ALL 120 ms */
            if (Ctx->AdcChanFailStreak[i] >= QCADC_FAIL_STREAK_SKIP) {
                continue;
            }
            (VOID)QcAdcReadSingleChannelLocked(Ctx, i, &res);
        }
        Ctx->PollCount++;
    }

    RtlZeroMemory(OutAll, sizeof(*OutAll));
    OutAll->Version            = QCADC8750_READ_ALL_VERSION;
    OutAll->StructSize         = sizeof(*OutAll);
    OutAll->AdcSdamReady       = Ctx->AdcSdamReady ? 1U : 0U;
    OutAll->SdamApid           = (Ctx->ApidAdcSdam >= 0) ? (ULONG)Ctx->ApidAdcSdam : 0U;
    OutAll->SdamOwnerEe        = Ctx->SdamOwnerEe;
    OutAll->SdamAddr           = Ctx->SdamAddr;
    OutAll->ValidMask          = Ctx->ValidMask;
    OutAll->PollCount          = Ctx->PollCount;
    OutAll->FaultCount         = Ctx->FaultCount;
    OutAll->MappedMask         = Ctx->MappedMask;
    OutAll->SkinThermMilliC    = Ctx->LastPhysical[0];
    OutAll->WlanThermMilliC    = Ctx->LastPhysical[1];
    OutAll->XoThermMilliC      = Ctx->LastPhysical[2];
    OutAll->UsbThermMilliC     = Ctx->LastPhysical[3];
    OutAll->PmkDieMilliC       = Ctx->LastPhysical[4];
    OutAll->Pm8550DieMilliC    = Ctx->LastPhysical[5];
    OutAll->Pa1ThermMilliC     = Ctx->LastPhysical[6];
    OutAll->SideKeyThermMilliC = Ctx->LastPhysical[7];
    OutAll->VphPwrMv           = (Ctx->LastPhysical[8] > 0) ? (ULONG)Ctx->LastPhysical[8] : 0U;
    for (ULONG i = 0U; i < QCADC_NUM_CHANNELS; i++) {
        OutAll->RawCode[i] = Ctx->LastRawCode[i];
    }
}

/* ============================================================================
 * IOCTL Dispatch (PASSIVE_LEVEL Queue)
 * ============================================================================ */

static VOID QcAdcEvtIoDeviceControl(
    _In_ WDFQUEUE   Queue,
    _In_ WDFREQUEST Request,
    _In_ size_t     OutputBufferLength,
    _In_ size_t     InputBufferLength,
    _In_ ULONG      IoControlCode
    )
{
    PQCADC_CTX ctx    = GetQcAdcCtx(WdfIoQueueGetDevice(Queue));
    NTSTATUS   status = STATUS_INVALID_DEVICE_REQUEST;
    size_t     info   = 0;

    switch (IoControlCode) {
    case IOCTL_QCADC_GET_CHANNEL_BY_NAME:
    {
        PVOID             inBuf = NULL;
        PQCADC_CHANNEL_ID outId = NULL;
        LONG              idx   = -1;

        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(QCADC_CHANNEL_ID), (PVOID *)&outId, NULL);
        if (!NT_SUCCESS(status)) {
            break;
        }
        if (InputBufferLength == 0U) {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        status = WdfRequestRetrieveInputBuffer(Request, 1, &inBuf, NULL);
        if (!NT_SUCCESS(status)) {
            break;
        }
        if (InputBufferLength == sizeof(ULONG)) {
            PVOID idBuf = NULL;
            if (NT_SUCCESS(WdfRequestRetrieveInputBuffer(Request, sizeof(ULONG), &idBuf, NULL))) {
                idx = QcAdcResolveChannelId(*(const ULONG *)idBuf);
            }
        }
        if (idx < 0) {
            idx = QcAdcLookupChannelByName((const char *)inBuf, InputBufferLength);
        }
        if (idx < 0) {
            status = STATUS_NOT_FOUND;
        } else {
            outId->DeviceIdx  = 0U;
            outId->ChannelIdx = (ULONG)idx;
            info   = sizeof(*outId);
            status = STATUS_SUCCESS;
        }
        break;
    }

    case IOCTL_QCADC_READ_CHANNEL:
    {
        PVOID              inBuf  = NULL;
        PQCADC_READ_RESULT outRes = NULL;
        LONG               idx    = -1;

        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(QCADC_READ_RESULT), (PVOID *)&outRes, NULL);
        if (!NT_SUCCESS(status)) {
            break;
        }
        if (InputBufferLength >= sizeof(QCADC_CHANNEL_ID)) {
            status = WdfRequestRetrieveInputBuffer(Request, sizeof(QCADC_CHANNEL_ID), &inBuf, NULL);
            if (NT_SUCCESS(status)) {
                const QCADC_CHANNEL_ID *cid = (const QCADC_CHANNEL_ID *)inBuf;
                idx = QcAdcResolveChannelId(cid->ChannelIdx);
            }
        } else if (InputBufferLength >= sizeof(ULONG)) {
            status = WdfRequestRetrieveInputBuffer(Request, sizeof(ULONG), &inBuf, NULL);
            if (NT_SUCCESS(status)) {
                idx = QcAdcResolveChannelId(*(const ULONG *)inBuf);
            }
        } else {
            status = STATUS_INVALID_PARAMETER;
        }

        if (NT_SUCCESS(status)) {
            if (idx < 0) {
                status = STATUS_NOT_FOUND;
            } else {
                WdfWaitLockAcquire(ctx->AdcLock, NULL);
                if (!ctx->AdcSdamReady) {
                    RtlZeroMemory(outRes, sizeof(*outRes));
                    outRes->ChannelIdx = (ULONG)idx;
                    outRes->Status     = 1U;
                    status = STATUS_DEVICE_NOT_READY;
                } else {
                    BOOLEAN ok = QcAdcReadSingleChannelLocked(ctx, (ULONG)idx, outRes);
                    info   = sizeof(*outRes);
                    status = ok ? STATUS_SUCCESS : STATUS_IO_DEVICE_ERROR;
                }
                WdfWaitLockRelease(ctx->AdcLock);
            }
        }
        break;
    }

    case IOCTL_QCADC_RECALIBRATE:
    {
        /* PMK8550 ADC5-Gen3 SDAM is hardware auto-calibrated by PBS; verify handshake ready */
        WdfWaitLockAcquire(ctx->AdcLock, NULL);
        if (!ctx->AdcSdamReady || ctx->ApidAdcSdam < 0) {
            status = STATUS_DEVICE_NOT_READY;
        } else {
            UCHAR hs = 0U;
            status = QcAdcSpmiReadByte(ctx, (ULONG)ctx->ApidAdcSdam, QCADC_REG_HS, &hs);
            if (NT_SUCCESS(status) && hs != QCADC_HS_READY) {
                status = STATUS_DEVICE_NOT_READY;
            }
        }
        WdfWaitLockRelease(ctx->AdcLock);
        break;
    }

    case IOCTL_QCADC_BATCH_READ:
    {
        ULONG maxOut = (ULONG)(OutputBufferLength / sizeof(QCADC_READ_RESULT));
        PQCADC_READ_RESULT outArr = NULL;

        if (maxOut == 0U) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        if (maxOut > QCADC_NUM_CHANNELS) {
            maxOut = QCADC_NUM_CHANNELS;
        }
        status = WdfRequestRetrieveOutputBuffer(Request, (size_t)maxOut * sizeof(QCADC_READ_RESULT), (PVOID *)&outArr, NULL);
        if (NT_SUCCESS(status)) {
            WdfWaitLockAcquire(ctx->AdcLock, NULL);
            if (!ctx->AdcSdamReady) {
                status = STATUS_DEVICE_NOT_READY;
            } else {
                for (ULONG i = 0U; i < maxOut; i++) {
                    if (ctx->AdcChanFailStreak[i] >= QCADC_FAIL_STREAK_SKIP) {
                        RtlZeroMemory(&outArr[i], sizeof(outArr[i]));
                        outArr[i].DeviceIdx  = 0U;
                        outArr[i].ChannelIdx = i;
                        outArr[i].Status     = 1U;
                        continue;
                    }
                    (VOID)QcAdcReadSingleChannelLocked(ctx, i, &outArr[i]);
                }
                ctx->PollCount++;
                info   = (size_t)maxOut * sizeof(QCADC_READ_RESULT);
                status = STATUS_SUCCESS;
            }
            WdfWaitLockRelease(ctx->AdcLock);
        }
        break;
    }

    case IOCTL_QCADC_GET_CHANNEL_LIST:
    {
        PQCADC_CHANNEL_META outList = NULL;
        ULONG maxOut = (ULONG)(OutputBufferLength / sizeof(QCADC_CHANNEL_META));

        if (maxOut == 0U) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        if (maxOut > QCADC_NUM_CHANNELS) {
            maxOut = QCADC_NUM_CHANNELS;
        }
        status = WdfRequestRetrieveOutputBuffer(Request, (size_t)maxOut * sizeof(QCADC_CHANNEL_META), (PVOID *)&outList, NULL);
        if (NT_SUCCESS(status)) {
            for (ULONG i = 0U; i < maxOut; i++) {
                const QCADC8750_CHAN_DEF *def = &gQcAdc8750Channels[i];
                RtlZeroMemory(&outList[i], sizeof(outList[i]));
                outList[i].Index     = def->Index;
                outList[i].FullRegId = def->FullRegId;
                outList[i].TargetSid = def->TargetSid;
                outList[i].Channel   = def->Channel;
                outList[i].CalMethod = def->CalMethod;
                outList[i].ScaleType = def->ScaleType;
                for (ULONG c = 0U; c < (sizeof(outList[i].Name) - 1U) && def->ShortName[c] != '\0'; c++) {
                    outList[i].Name[c] = def->ShortName[c];
                }
            }
            info   = (size_t)maxOut * sizeof(QCADC_CHANNEL_META);
            status = STATUS_SUCCESS;
        }
        break;
    }

    case IOCTL_QCADC_SET_THRESHOLD:
        /* Thermal threshold alerts are managed by Np05jUnifiedThermalGov; decline cleanly */
        status = STATUS_NOT_SUPPORTED;
        break;

    case IOCTL_QCADC_GET_STATUS:
    {
        PQCADC_STATUS_INFO outSt = NULL;
        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(QCADC_STATUS_INFO), (PVOID *)&outSt, NULL);
        if (NT_SUCCESS(status)) {
            WdfWaitLockAcquire(ctx->AdcLock, NULL);
            RtlZeroMemory(outSt, sizeof(*outSt));
            outSt->Version      = QCADC8750_READ_ALL_VERSION;
            outSt->StructSize   = sizeof(*outSt);
            outSt->AdcSdamReady = ctx->AdcSdamReady ? 1U : 0U;
            outSt->SdamApid     = (ctx->ApidAdcSdam >= 0) ? (ULONG)ctx->ApidAdcSdam : 0U;
            outSt->SdamOwnerEe  = ctx->SdamOwnerEe;
            outSt->SdamAddr     = ctx->SdamAddr;
            outSt->MappedMask   = ctx->MappedMask;
            outSt->ValidMask    = ctx->ValidMask;
            outSt->PollCount    = ctx->PollCount;
            outSt->FaultCount   = ctx->FaultCount;
            WdfWaitLockRelease(ctx->AdcLock);
            info   = sizeof(*outSt);
            status = STATUS_SUCCESS;
        }
        break;
    }

    case IOCTL_QCADC8750_READ_ALL:
    {
        PQCADC8750_ALL_READINGS outAll = NULL;
        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(QCADC8750_ALL_READINGS), (PVOID *)&outAll, NULL);
        if (NT_SUCCESS(status)) {
            WdfWaitLockAcquire(ctx->AdcLock, NULL);
            QcAdcSweepAllLocked(ctx, outAll);
            WdfWaitLockRelease(ctx->AdcLock);
            info   = sizeof(*outAll);
            status = STATUS_SUCCESS;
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

static NTSTATUS QcAdcEvtPrepareHardware(
    _In_ WDFDEVICE    Device,
    _In_ WDFCMRESLIST ResourcesRaw,
    _In_ WDFCMRESLIST ResourcesTranslated
    )
{
    PQCADC_CTX    ctx = GetQcAdcCtx(Device);
    NP05J_SPMI_V7 spmi;
    ULONG         mappedMask = 0U;

    UNREFERENCED_PARAMETER(ResourcesRaw);
    UNREFERENCED_PARAMETER(ResourcesTranslated);

    RtlZeroMemory(&spmi, sizeof(spmi));

    spmi.ApidMapBase = QcAdcMapRegion(QCADC_SPMI_APID_MAP_PA, QCADC_SPMI_APID_MAP_LEN, PAGE_READONLY | PAGE_NOCACHE);
    if (spmi.ApidMapBase != NULL) {
        spmi.ApidMapLen = QCADC_SPMI_APID_MAP_LEN;
        mappedMask |= (1U << 0);
    }
    spmi.CnfgBase = QcAdcMapRegion(QCADC_SPMI_CNFG_PA, QCADC_SPMI_CNFG_LEN, PAGE_READONLY | PAGE_NOCACHE);
    if (spmi.CnfgBase != NULL) {
        spmi.CnfgLen = QCADC_SPMI_CNFG_LEN;
        mappedMask |= (1U << 1);
    }
    spmi.ObsrvrBase = QcAdcMapRegion(QCADC_SPMI_OBSRVR_PA, QCADC_SPMI_OBSRVR_LEN, PAGE_READWRITE | PAGE_NOCACHE);
    if (spmi.ObsrvrBase != NULL) {
        spmi.ObsrvrLen = QCADC_SPMI_OBSRVR_LEN;
        mappedMask |= (1U << 2);
    }
    spmi.ChnlsBase = QcAdcMapRegion(QCADC_SPMI_CHNLS_PA, QCADC_SPMI_CHNLS_LEN, PAGE_READWRITE | PAGE_NOCACHE);
    if (spmi.ChnlsBase != NULL) {
        spmi.ChnlsLen = QCADC_SPMI_CHNLS_LEN;
        mappedMask |= (1U << 3);
    }

    WdfWaitLockAcquire(ctx->AdcLock, NULL);
    WdfSpinLockAcquire(ctx->SpmiLock);
    ctx->Spmi       = spmi;
    ctx->MappedMask = mappedMask;
    WdfSpinLockRelease(ctx->SpmiLock);

    ctx->ApidAdcSdam  = -1;
    ctx->SdamOwnerEe  = 0xFFFFFFFFU;
    ctx->SdamAddr     = 0U;
    ctx->AdcSdamReady = FALSE;
    RtlZeroMemory(ctx->AdcChanFailStreak, sizeof(ctx->AdcChanFailStreak));

    if (mappedMask == 0x0FU) {
        USHORT chosenAddr = QCADC_SDAM0_ADDR;
        LONG   apidAdc    = SpmiV7FindApid(&ctx->Spmi, QCADC_PMK8550_SID, QCADC_SDAM0_ADDR);
        if (apidAdc < 0 || !SpmiV7IsApidOwnedByEe0(&ctx->Spmi, (ULONG)apidAdc)) {
            chosenAddr = QCADC_SDAM1_ADDR;
            apidAdc    = SpmiV7FindApid(&ctx->Spmi, QCADC_PMK8550_SID, QCADC_SDAM1_ADDR);
        }
        if (apidAdc >= 0) {
            ctx->ApidAdcSdam = apidAdc;
            ctx->SdamOwnerEe = SpmiV7GetApidOwnerEe(&ctx->Spmi, (ULONG)apidAdc);
            ctx->SdamAddr    = chosenAddr;
            if (ctx->SdamOwnerEe == 0U) {
                UCHAR sdamType = 0U;
                if (NT_SUCCESS(QcAdcSpmiReadByte(ctx, (ULONG)apidAdc, QCADC_REG_PERPH_TYPE, &sdamType)) &&
                    sdamType != 0x00U && sdamType != 0xFFU) {
                    ctx->AdcSdamReady = TRUE;
                }
            }
        }
    }
    WdfWaitLockRelease(ctx->AdcLock);

    KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
        "[qcadc8750] v700.1.0.1 (SdamLock+FailStreakAutoSkip) Prepared: mapped=0x%x ready=%u apid=%ld ownerEe=%lu addr=0x%04lx\n",
        ctx->MappedMask, ctx->AdcSdamReady ? 1U : 0U, ctx->ApidAdcSdam, ctx->SdamOwnerEe, ctx->SdamAddr));

    return STATUS_SUCCESS;
}

static NTSTATUS QcAdcEvtReleaseHardware(
    _In_ WDFDEVICE    Device,
    _In_ WDFCMRESLIST ResourcesTranslated
    )
{
    PQCADC_CTX    ctx = GetQcAdcCtx(Device);
    NP05J_SPMI_V7 oldSpmi;

    UNREFERENCED_PARAMETER(ResourcesTranslated);

    InterlockedExchange(&ctx->InD3, 1);

    WdfWaitLockAcquire(ctx->AdcLock, NULL);
    WdfSpinLockAcquire(ctx->SpmiLock);
    oldSpmi           = ctx->Spmi;
    RtlZeroMemory(&ctx->Spmi, sizeof(ctx->Spmi));
    ctx->MappedMask   = 0U;
    ctx->AdcSdamReady = FALSE;
    ctx->ApidAdcSdam  = -1;
    WdfSpinLockRelease(ctx->SpmiLock);
    WdfWaitLockRelease(ctx->AdcLock);

    QcAdcUnmapAll(&oldSpmi);
    return STATUS_SUCCESS;
}

static NTSTATUS QcAdcEvtD0Entry(
    _In_ WDFDEVICE              Device,
    _In_ WDF_POWER_DEVICE_STATE PreviousState
    )
{
    PQCADC_CTX ctx = GetQcAdcCtx(Device);
    UNREFERENCED_PARAMETER(PreviousState);
    InterlockedExchange(&ctx->InD3, 0);
    return STATUS_SUCCESS;
}

static NTSTATUS QcAdcEvtD0Exit(
    _In_ WDFDEVICE              Device,
    _In_ WDF_POWER_DEVICE_STATE TargetState
    )
{
    PQCADC_CTX ctx = GetQcAdcCtx(Device);
    UNREFERENCED_PARAMETER(TargetState);
    InterlockedExchange(&ctx->InD3, 1);
    return STATUS_SUCCESS;
}

static VOID QcAdcEvtDeviceCleanup(_In_ WDFOBJECT DeviceObject)
{
    PQCADC_CTX ctx = GetQcAdcCtx(DeviceObject);
    QcAdcSdamLockClose(ctx);
}

static NTSTATUS QcAdcEvtDeviceAdd(
    _In_    WDFDRIVER       Driver,
    _Inout_ PWDFDEVICE_INIT DeviceInit
    )
{
    WDF_PNPPOWER_EVENT_CALLBACKS pnp;
    WDF_OBJECT_ATTRIBUTES        attrs;
    WDF_IO_QUEUE_CONFIG          qCfg;
    WDFDEVICE                    device = NULL;
    PQCADC_CTX                   ctx;
    NTSTATUS                     status;
    UNICODE_STRING               symLink;

    UNREFERENCED_PARAMETER(Driver);

    WdfDeviceInitSetCharacteristics(DeviceInit, FILE_DEVICE_SECURE_OPEN, FALSE);

    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&pnp);
    pnp.EvtDevicePrepareHardware = QcAdcEvtPrepareHardware;
    pnp.EvtDeviceReleaseHardware = QcAdcEvtReleaseHardware;
    pnp.EvtDeviceD0Entry         = QcAdcEvtD0Entry;
    pnp.EvtDeviceD0Exit          = QcAdcEvtD0Exit;
    WdfDeviceInitSetPnpPowerEventCallbacks(DeviceInit, &pnp);

    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attrs, QCADC_CTX);
    attrs.EvtCleanupCallback = QcAdcEvtDeviceCleanup;
    status = WdfDeviceCreate(&DeviceInit, &attrs, &device);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    ctx = GetQcAdcCtx(device);
    RtlZeroMemory(ctx, sizeof(*ctx));
    ctx->ApidAdcSdam = -1;
    ctx->SdamOwnerEe = 0xFFFFFFFFU;
    ctx->InD3        = 1;
    QcAdcSdamLockOpen(ctx);

    WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
    attrs.ParentObject = device;
    status = WdfSpinLockCreate(&attrs, &ctx->SpmiLock);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
    attrs.ParentObject = device;
    status = WdfWaitLockCreate(&attrs, &ctx->AdcLock);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    RtlInitUnicodeString(&symLink, QCADC8750_SYMLINK);
    (VOID)WdfDeviceCreateSymbolicLink(device, &symLink);

    (VOID)WdfDeviceCreateDeviceInterface(device, &GUID_DEVINTERFACE_QCADC8750, NULL);

    /* PASSIVE_LEVEL sequential queue so ADC5-Gen3 SDAM 500 us passive polls run safely */
    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&qCfg, WdfIoQueueDispatchSequential);
    qCfg.PowerManaged       = WdfFalse;
    qCfg.EvtIoDeviceControl = QcAdcEvtIoDeviceControl;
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
    WDF_DRIVER_CONFIG_INIT(&cfg, QcAdcEvtDeviceAdd);
    return WdfDriverCreate(DriverObject, RegistryPath, WDF_NO_OBJECT_ATTRIBUTES, &cfg, WDF_NO_HANDLE);
}
