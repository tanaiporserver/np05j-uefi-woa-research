/*
 * Np05jFmTag.c — KMDF 1.33 NFC/RF Tag Controller Driver for FM19511 / FMTag
 * Target: Nubia RedMagic Pad 3 Pro / Astra (NP05J, SM8750P)
 *         ACPI\NUBI0509 / ACPI\FMTAG57 (DSDT Device TAG0 on I2C8 @ 0x57)
 *
 * Features:
 *   - Primary Windows ResourceHub SPB I2C transport so TAG0 (@0x57) and
 *     BOS0 (@0x44) safely share \_SB.I2C8 without bus contention; direct
 *     GENI I2C8 (0x009A0000) fallback ONLY if SpbTarget is absent.
 *   - Primary ResourceHub GPIO_IO reset control (GPIO 81 = 0x51) with TLMM
 *     0x0F151000 fallback ONLY if GpioResetTarget is absent.
 *   - Exact fmtag.ko reset pulse timing (HIGH 200us -> LOW 5ms -> HIGH 20ms),
 *     raw ReadFile (clamped 1..101 B), raw WriteFile (1..260 B), and I2C_XFER IOCTL.
 *   - Graceful PnP probe: returns STATUS_SUCCESS even if pm8010m_l3 (3.3V) is
 *     unpowered or tag IC NACKs, keeping Device Manager clean.
 */

#include <ntddk.h>
#include <wdf.h>
#include <spb.h>
#define RESHUB_USE_HELPER_ROUTINES
#include <reshub.h>
#include <gpio.h>
#include "../Common/Np05jHwBus.h"
#include "Np05jFmTag.h"

#define FMTAG_SPB_TIMEOUT_MS    100
#define FMTAG_TLMM_CFG_OE_BIT   (1U << 9)
#define FMTAG_TLMM_INOUT_OUT_BIT (1U << 1)

typedef struct _FMTAG_CTX {
    WDFIOTARGET   SpbTarget;
    LARGE_INTEGER I2cConnId;
    BOOLEAN       I2cFound;

    WDFIOTARGET   GpioResetTarget;
    LARGE_INTEGER GpioConnId;
    BOOLEAN       GpioFound;

    PVOID         GeniI2cBase;
    SIZE_T        GeniI2cLen;
    PVOID         TlmmResetBase;
    SIZE_T        TlmmResetLen;

    WDFINTERRUPT  Interrupt;
    WDFWAITLOCK   Lock;

    BOOLEAN       ChipReady;
    BOOLEAN       ResetPinHigh;
    NTSTATUS                 LastProbeStatus;
    NP05J_I2C_HUB_CLOCK_DIAG ClkDiag;
    volatile LONG            IrqPending;
    volatile LONG            IrqCount;
    volatile LONG            InD3;
} FMTAG_CTX, *PFMTAG_CTX;

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(FMTAG_CTX, GetFmTagCtx)

static VOID FmTagDelayMs(_In_ ULONG Ms)
{
    LARGE_INTEGER interval;
    interval.QuadPart = -((LONGLONG)Ms * 10000LL);
    KeDelayExecutionThread(KernelMode, FALSE, &interval);
}

static NTSTATUS FmTagSetResetPin(_In_ PFMTAG_CTX Ctx, _In_ BOOLEAN High)
{
    NTSTATUS lastSt = STATUS_DEVICE_NOT_READY;

    if (Ctx->GpioResetTarget != NULL) {
        UCHAR val = High ? 1U : 0U;
        UCHAR outVal = 0U;
        WDF_MEMORY_DESCRIPTOR inDesc;
        WDF_MEMORY_DESCRIPTOR outDesc;
        WDF_REQUEST_SEND_OPTIONS opts;
        WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&inDesc, &val, sizeof(val));
        WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&outDesc, &outVal, sizeof(outVal));
        WDF_REQUEST_SEND_OPTIONS_INIT(&opts, WDF_REQUEST_SEND_OPTION_TIMEOUT);
        WDF_REQUEST_SEND_OPTIONS_SET_TIMEOUT(&opts, WDF_REL_TIMEOUT_IN_MS(FMTAG_SPB_TIMEOUT_MS));
        NTSTATUS st = WdfIoTargetSendIoctlSynchronously(
            Ctx->GpioResetTarget, NULL, IOCTL_GPIO_WRITE_PINS, &inDesc, &outDesc, &opts, NULL);
        if (NT_SUCCESS(st)) {
            Ctx->ResetPinHigh = High;
            return st;
        }
        lastSt = st;
    }

    if (Ctx->TlmmResetBase != NULL) {
        ULONG cfg = READ_REGISTER_ULONG((PULONG)((PUCHAR)Ctx->TlmmResetBase + 0x00));
        ULONG io  = READ_REGISTER_ULONG((PULONG)((PUCHAR)Ctx->TlmmResetBase + 0x04));
        cfg = (cfg & ~(0xFU << 2)) | FMTAG_TLMM_CFG_OE_BIT;
        if ((cfg & 0x0800U) != 0U) {
            cfg |= 0x1000U; /* SM8750 EGPIO_PRESENT -> EGPIO_ENABLE */
        }
        io = High ? (io | FMTAG_TLMM_INOUT_OUT_BIT) : (io & ~FMTAG_TLMM_INOUT_OUT_BIT);
        WRITE_REGISTER_ULONG((PULONG)((PUCHAR)Ctx->TlmmResetBase + 0x04), io);
        WRITE_REGISTER_ULONG((PULONG)((PUCHAR)Ctx->TlmmResetBase + 0x00), cfg);
        Ctx->ResetPinHigh = High;
        return STATUS_SUCCESS;
    }

    return lastSt;
}

static NTSTATUS FmTagResetPulseLocked(_In_ PFMTAG_CTX Ctx)
{
    NTSTATUS st = FmTagSetResetPin(Ctx, TRUE);
    if (!NT_SUCCESS(st)) {
        return st;
    }
    FmTagDelayMs(1); /* PASSIVE_LEVEL delay (avoids >50us KeStallExecutionProcessor) */

    st = FmTagSetResetPin(Ctx, FALSE);
    if (!NT_SUCCESS(st)) {
        return st;
    }
    FmTagDelayMs(FMTAG_RESET_LOW_MS);

    st = FmTagSetResetPin(Ctx, TRUE);
    if (!NT_SUCCESS(st)) {
        return st;
    }
    FmTagDelayMs(FMTAG_RESET_POST_HIGH_MS);
    return STATUS_SUCCESS;
}

static NTSTATUS FmTagRawReadLocked(
    _In_ PFMTAG_CTX Ctx,
    _Out_writes_bytes_(Len) PUCHAR Buf,
    _In_ ULONG Len,
    _Out_ PULONG BytesRead
    )
{
    *BytesRead = 0U;
    if (Len == 0U || Len > FMTAG_MAX_READ_LEN) {
        return STATUS_INVALID_PARAMETER;
    }

    if (Ctx->SpbTarget != NULL) {
        WDF_MEMORY_DESCRIPTOR outDesc;
        WDF_REQUEST_SEND_OPTIONS opts;
        ULONG_PTR actual = 0;

        WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&outDesc, Buf, Len);
        WDF_REQUEST_SEND_OPTIONS_INIT(&opts, WDF_REQUEST_SEND_OPTION_TIMEOUT);
        WDF_REQUEST_SEND_OPTIONS_SET_TIMEOUT(&opts, WDF_REL_TIMEOUT_IN_MS(FMTAG_SPB_TIMEOUT_MS));

        NTSTATUS st = WdfIoTargetSendReadSynchronously(
            Ctx->SpbTarget, NULL, &outDesc, NULL, &opts, &actual);
        if (NT_SUCCESS(st)) {
            *BytesRead = (ULONG)actual;
        }
        return st;
    }

    if (Ctx->GeniI2cBase != NULL) {
        if (!Np05jCheckQupI2cHubClockReady(8U, &Ctx->ClkDiag)) {
            return STATUS_DEVICE_NOT_READY;
        }
        NTSTATUS st = GeniI2cReadEx(Ctx->GeniI2cBase, FMTAG_I2C_ADDR, Buf, Len);
        if (NT_SUCCESS(st)) {
            *BytesRead = Len;
        }
        return st;
    }

    return STATUS_DEVICE_NOT_READY;
}

static NTSTATUS FmTagRawWriteLocked(
    _In_ PFMTAG_CTX Ctx,
    _In_reads_bytes_(Len) const UCHAR *Buf,
    _In_ ULONG Len,
    _Out_ PULONG BytesWritten
    )
{
    *BytesWritten = 0U;
    if (!FmTagValidateWriteLen(Len)) {
        return STATUS_INVALID_PARAMETER;
    }

    if (Ctx->SpbTarget != NULL) {
        WDF_MEMORY_DESCRIPTOR inDesc;
        WDF_REQUEST_SEND_OPTIONS opts;
        ULONG_PTR actual = 0;

        WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&inDesc, (PVOID)Buf, Len);
        WDF_REQUEST_SEND_OPTIONS_INIT(&opts, WDF_REQUEST_SEND_OPTION_TIMEOUT);
        WDF_REQUEST_SEND_OPTIONS_SET_TIMEOUT(&opts, WDF_REL_TIMEOUT_IN_MS(FMTAG_SPB_TIMEOUT_MS));

        NTSTATUS st = WdfIoTargetSendWriteSynchronously(
            Ctx->SpbTarget, NULL, &inDesc, NULL, &opts, &actual);
        if (NT_SUCCESS(st)) {
            *BytesWritten = (ULONG)actual;
        }
        return st;
    }

    if (Ctx->GeniI2cBase != NULL) {
        if (!Np05jCheckQupI2cHubClockReady(8U, &Ctx->ClkDiag)) {
            return STATUS_DEVICE_NOT_READY;
        }
        NTSTATUS st = GeniI2cWriteEx(Ctx->GeniI2cBase, FMTAG_I2C_ADDR, Buf, Len, FALSE);
        if (NT_SUCCESS(st)) {
            *BytesWritten = Len;
        }
        return st;
    }

    return STATUS_DEVICE_NOT_READY;
}

static NTSTATUS FmTagWriteReadLocked(
    _In_ PFMTAG_CTX Ctx,
    _In_reads_bytes_(TxLen) const UCHAR *TxBuf,
    _In_ ULONG TxLen,
    _Out_writes_bytes_(RxLen) PUCHAR RxBuf,
    _In_ ULONG RxLen
    )
{
    if (Ctx->SpbTarget != NULL) {
        SPB_TRANSFER_LIST_AND_ENTRIES(2) seq;
        WDF_MEMORY_DESCRIPTOR inDesc;
        WDF_REQUEST_SEND_OPTIONS opts;

        SPB_TRANSFER_LIST_INIT(&(seq.List), 2);
        seq.List.Transfers[0] = SPB_TRANSFER_LIST_ENTRY_INIT_SIMPLE(
            SpbTransferDirectionToDevice, 0, (PVOID)TxBuf, TxLen);
        seq.List.Transfers[1] = SPB_TRANSFER_LIST_ENTRY_INIT_SIMPLE(
            SpbTransferDirectionFromDevice, 0, RxBuf, RxLen);

        WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&inDesc, &seq, sizeof(seq));
        WDF_REQUEST_SEND_OPTIONS_INIT(&opts, WDF_REQUEST_SEND_OPTION_TIMEOUT);
        WDF_REQUEST_SEND_OPTIONS_SET_TIMEOUT(&opts, WDF_REL_TIMEOUT_IN_MS(FMTAG_SPB_TIMEOUT_MS));

        return WdfIoTargetSendIoctlSynchronously(
            Ctx->SpbTarget, NULL, IOCTL_SPB_EXECUTE_SEQUENCE, &inDesc, NULL, &opts, NULL);
    }

    if (Ctx->GeniI2cBase != NULL) {
        if (!Np05jCheckQupI2cHubClockReady(8U, &Ctx->ClkDiag)) {
            return STATUS_DEVICE_NOT_READY;
        }
        NTSTATUS st = GeniI2cWriteEx(Ctx->GeniI2cBase, FMTAG_I2C_ADDR, TxBuf, TxLen, TRUE);
        if (!NT_SUCCESS(st)) {
            return st;
        }
        KeStallExecutionProcessor(10);
        return GeniI2cReadEx(Ctx->GeniI2cBase, FMTAG_I2C_ADDR, RxBuf, RxLen);
    }

    return STATUS_DEVICE_NOT_READY;
}

static BOOLEAN FmTagEvtInterruptIsr(_In_ WDFINTERRUPT Interrupt, _In_ ULONG MessageID)
{
    PFMTAG_CTX ctx = GetFmTagCtx(WdfInterruptGetDevice(Interrupt));
    UNREFERENCED_PARAMETER(MessageID);

    InterlockedIncrement(&ctx->IrqCount);
    InterlockedExchange(&ctx->IrqPending, 1L);
    return TRUE;
}

static VOID FmTagEvtIoRead(
    _In_ WDFQUEUE Queue,
    _In_ WDFREQUEST Request,
    _In_ size_t Length
    )
{
    PFMTAG_CTX ctx = GetFmTagCtx(WdfIoQueueGetDevice(Queue));
    NTSTATUS status = STATUS_SUCCESS;
    PUCHAR outBuf = NULL;
    ULONG readLen = 0U;
    ULONG actual = 0U;

    if (InterlockedCompareExchange(&ctx->InD3, 0, 0) != 0) {
        WdfRequestCompleteWithInformation(Request, STATUS_DEVICE_POWERED_OFF, 0U);
        return;
    }

    if (Length == 0U) {
        WdfRequestCompleteWithInformation(Request, STATUS_SUCCESS, 0U);
        return;
    }

    readLen = FmTagClampReadLen((ULONG)((Length > FMTAG_MAX_READ_LEN) ? FMTAG_MAX_READ_LEN : Length));
    status = WdfRequestRetrieveOutputBuffer(Request, readLen, (PVOID *)&outBuf, NULL);
    if (NT_SUCCESS(status)) {
        WdfWaitLockAcquire(ctx->Lock, NULL);
        if (InterlockedCompareExchange(&ctx->InD3, 0, 0) != 0) {
            status = STATUS_DEVICE_POWERED_OFF;
        } else {
            status = FmTagRawReadLocked(ctx, outBuf, readLen, &actual);
            if (NT_SUCCESS(status)) {
                ctx->ChipReady = TRUE;
                InterlockedExchange(&ctx->IrqPending, 0L);
            }
        }
        WdfWaitLockRelease(ctx->Lock);
    }

    WdfRequestCompleteWithInformation(Request, status, NT_SUCCESS(status) ? actual : 0U);
}

static VOID FmTagEvtIoWrite(
    _In_ WDFQUEUE Queue,
    _In_ WDFREQUEST Request,
    _In_ size_t Length
    )
{
    PFMTAG_CTX ctx = GetFmTagCtx(WdfIoQueueGetDevice(Queue));
    NTSTATUS status = STATUS_INVALID_PARAMETER;
    PUCHAR inBuf = NULL;
    ULONG written = 0U;

    if (InterlockedCompareExchange(&ctx->InD3, 0, 0) != 0) {
        WdfRequestCompleteWithInformation(Request, STATUS_DEVICE_POWERED_OFF, 0U);
        return;
    }

    if (Length >= 1U && Length <= FMTAG_MAX_WRITE_LEN) {
        ULONG writeLen = (ULONG)Length;
        status = WdfRequestRetrieveInputBuffer(Request, writeLen, (PVOID *)&inBuf, NULL);
        if (NT_SUCCESS(status)) {
            WdfWaitLockAcquire(ctx->Lock, NULL);
            if (InterlockedCompareExchange(&ctx->InD3, 0, 0) != 0) {
                status = STATUS_DEVICE_POWERED_OFF;
            } else {
                status = FmTagRawWriteLocked(ctx, inBuf, writeLen, &written);
                if (NT_SUCCESS(status)) {
                    ctx->ChipReady = TRUE;
                }
            }
            WdfWaitLockRelease(ctx->Lock);
        }
    }

    WdfRequestCompleteWithInformation(Request, status, NT_SUCCESS(status) ? written : 0U);
}

static VOID FmTagEvtIoDeviceControl(
    _In_ WDFQUEUE Queue,
    _In_ WDFREQUEST Request,
    _In_ size_t OutputBufferLength,
    _In_ size_t InputBufferLength,
    _In_ ULONG IoControlCode
    )
{
    PFMTAG_CTX ctx = GetFmTagCtx(WdfIoQueueGetDevice(Queue));
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    size_t info = 0U;

    UNREFERENCED_PARAMETER(OutputBufferLength);
    UNREFERENCED_PARAMETER(InputBufferLength);

    if (InterlockedCompareExchange(&ctx->InD3, 0, 0) != 0 &&
        IoControlCode != IOCTL_NP05J_FMTAG_GET_STATUS) {
        WdfRequestCompleteWithInformation(Request, STATUS_DEVICE_POWERED_OFF, 0U);
        return;
    }

    switch (IoControlCode) {
    case IOCTL_NP05J_FMTAG_GET_STATUS:
    {
        NP05J_FMTAG_STATUS *out = NULL;
        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), (PVOID *)&out, NULL);
        if (NT_SUCCESS(status)) {
            WdfWaitLockAcquire(ctx->Lock, NULL);
            out->ChipReady        = ctx->ChipReady ? 1U : 0U;
            out->UsingSpb         = (ctx->SpbTarget != NULL) ? 1U : 0U;
            out->ResetPinHigh     = ctx->ResetPinHigh ? 1U : 0U;
            out->IrqPending       = (ctx->IrqPending != 0L) ? 1U : 0U;
            out->IrqCount         = (ULONG)ctx->IrqCount;
            out->LastProbeStatus  = (ULONG)ctx->LastProbeStatus;
            out->DirectClockReady = ctx->ClkDiag.Ready ? 1U : 0U;
            WdfWaitLockRelease(ctx->Lock);
            info = sizeof(*out);
        }
        break;
    }

    case IOCTL_NP05J_FMTAG_RESET:
    {
        WdfWaitLockAcquire(ctx->Lock, NULL);
        if (InterlockedCompareExchange(&ctx->InD3, 0, 0) != 0) {
            status = STATUS_DEVICE_POWERED_OFF;
        } else {
            status = FmTagResetPulseLocked(ctx);
        }
        WdfWaitLockRelease(ctx->Lock);
        break;
    }

    case IOCTL_NP05J_FMTAG_SET_RESET_PIN:
    {
        ULONG *pinVal = NULL;
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(*pinVal), (PVOID *)&pinVal, NULL);
        if (NT_SUCCESS(status)) {
            WdfWaitLockAcquire(ctx->Lock, NULL);
            if (InterlockedCompareExchange(&ctx->InD3, 0, 0) != 0) {
                status = STATUS_DEVICE_POWERED_OFF;
            } else {
                status = FmTagSetResetPin(ctx, (*pinVal != 0U) ? TRUE : FALSE);
            }
            WdfWaitLockRelease(ctx->Lock);
        }
        break;
    }

    case IOCTL_NP05J_FMTAG_I2C_XFER:
    {
        NP05J_FMTAG_I2C_XFER *inXfer = NULL;
        NP05J_FMTAG_I2C_XFER *outXfer = NULL;
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(*inXfer), (PVOID *)&inXfer, NULL);
        if (NT_SUCCESS(status)) {
            status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*outXfer), (PVOID *)&outXfer, NULL);
        }
        if (NT_SUCCESS(status)) {
            /* METHOD_BUFFERED aliases inXfer == outXfer: snapshot input onto stack BEFORE zeroing output! */
            NP05J_FMTAG_I2C_XFER reqCopy = *inXfer;
            if (!FmTagValidateXfer(reqCopy.TxLen, reqCopy.RxLen)) {
                status = STATUS_INVALID_PARAMETER;
                break;
            }
            RtlZeroMemory(outXfer, sizeof(*outXfer));
            outXfer->TxLen = reqCopy.TxLen;
            outXfer->RxLen = reqCopy.RxLen;
            if (reqCopy.TxLen > 0U) {
                RtlCopyMemory(outXfer->TxBuf, reqCopy.TxBuf, reqCopy.TxLen);
            }

            WdfWaitLockAcquire(ctx->Lock, NULL);
            if (InterlockedCompareExchange(&ctx->InD3, 0, 0) != 0) {
                status = STATUS_DEVICE_POWERED_OFF;
            } else {
                if (reqCopy.TxLen > 0U && reqCopy.RxLen > 0U) {
                    status = FmTagWriteReadLocked(
                        ctx, outXfer->TxBuf, reqCopy.TxLen, outXfer->RxBuf, reqCopy.RxLen);
                } else if (reqCopy.TxLen > 0U) {
                    ULONG wr = 0U;
                    status = FmTagRawWriteLocked(ctx, outXfer->TxBuf, reqCopy.TxLen, &wr);
                } else {
                    ULONG rd = 0U;
                    status = FmTagRawReadLocked(ctx, outXfer->RxBuf, reqCopy.RxLen, &rd);
                    outXfer->RxLen = rd;
                }
                if (NT_SUCCESS(status)) {
                    ctx->ChipReady = TRUE;
                    if (reqCopy.RxLen > 0U) {
                        InterlockedExchange(&ctx->IrqPending, 0L);
                    }
                }
            }
            WdfWaitLockRelease(ctx->Lock);

            if (NT_SUCCESS(status)) {
                info = sizeof(*outXfer);
            }
        }
        break;
    }

    default:
        break;
    }

    WdfRequestCompleteWithInformation(Request, status, info);
}

static NTSTATUS FmTagEvtPrepareHardware(
    _In_ WDFDEVICE Device,
    _In_ WDFCMRESLIST ResourcesRaw,
    _In_ WDFCMRESLIST ResourcesTranslated
    )
{
    PFMTAG_CTX ctx = GetFmTagCtx(Device);
    ULONG count = WdfCmResourceListGetCount(ResourcesTranslated);
    UNREFERENCED_PARAMETER(ResourcesRaw);

    ctx->I2cFound = FALSE;
    ctx->GpioFound = FALSE;

    for (ULONG i = 0; i < count; i++) {
        PCM_PARTIAL_RESOURCE_DESCRIPTOR desc = WdfCmResourceListGetDescriptor(ResourcesTranslated, i);
        if (desc->Type == CmResourceTypeConnection &&
            desc->u.Connection.Class == CM_RESOURCE_CONNECTION_CLASS_SERIAL &&
            desc->u.Connection.Type == CM_RESOURCE_CONNECTION_TYPE_SERIAL_I2C &&
            !ctx->I2cFound) {
            ctx->I2cConnId.LowPart  = desc->u.Connection.IdLowPart;
            ctx->I2cConnId.HighPart = desc->u.Connection.IdHighPart;
            ctx->I2cFound = TRUE;
        } else if (desc->Type == CmResourceTypeConnection &&
                   desc->u.Connection.Class == CM_RESOURCE_CONNECTION_CLASS_GPIO &&
                   desc->u.Connection.Type == CM_RESOURCE_CONNECTION_TYPE_GPIO_IO &&
                   !ctx->GpioFound) {
            ctx->GpioConnId.LowPart  = desc->u.Connection.IdLowPart;
            ctx->GpioConnId.HighPart = desc->u.Connection.IdHighPart;
            ctx->GpioFound = TRUE;
        }
    }

    if (ctx->I2cFound) {
        DECLARE_UNICODE_STRING_SIZE(path, 64);
        WDF_IO_TARGET_OPEN_PARAMS params;
        WDF_OBJECT_ATTRIBUTES tattrs;
        WDF_OBJECT_ATTRIBUTES_INIT(&tattrs);
        tattrs.ParentObject = Device;
        if (NT_SUCCESS(WdfIoTargetCreate(Device, &tattrs, &ctx->SpbTarget))) {
            RESOURCE_HUB_CREATE_PATH_FROM_ID(&path, ctx->I2cConnId.LowPart, ctx->I2cConnId.HighPart);
            WDF_IO_TARGET_OPEN_PARAMS_INIT_OPEN_BY_NAME(&params, &path, GENERIC_READ | GENERIC_WRITE);
            NTSTATUS openSt = STATUS_UNSUCCESSFUL;
            for (ULONG tries = 0; tries < 3U; tries++) {
                openSt = WdfIoTargetOpen(ctx->SpbTarget, &params);
                if (NT_SUCCESS(openSt)) break;
                FmTagDelayMs(15);
            }
            if (!NT_SUCCESS(openSt)) {
                WdfObjectDelete(ctx->SpbTarget);
                ctx->SpbTarget = NULL;
            }
        }
    }

    if (ctx->GpioFound) {
        DECLARE_UNICODE_STRING_SIZE(path, 64);
        WDF_IO_TARGET_OPEN_PARAMS params;
        WDF_OBJECT_ATTRIBUTES tattrs;
        WDF_OBJECT_ATTRIBUTES_INIT(&tattrs);
        tattrs.ParentObject = Device;
        if (NT_SUCCESS(WdfIoTargetCreate(Device, &tattrs, &ctx->GpioResetTarget))) {
            RESOURCE_HUB_CREATE_PATH_FROM_ID(&path, ctx->GpioConnId.LowPart, ctx->GpioConnId.HighPart);
            /* DSDT TAG0 declares GPIO 81 as IoRestrictionOutputOnly: open with GENERIC_WRITE only */
            WDF_IO_TARGET_OPEN_PARAMS_INIT_OPEN_BY_NAME(&params, &path, GENERIC_WRITE);
            NTSTATUS openSt = STATUS_UNSUCCESSFUL;
            for (ULONG tries = 0; tries < 3U; tries++) {
                openSt = WdfIoTargetOpen(ctx->GpioResetTarget, &params);
                if (NT_SUCCESS(openSt)) break;
                FmTagDelayMs(15);
            }
            if (!NT_SUCCESS(openSt)) {
                WdfObjectDelete(ctx->GpioResetTarget);
                ctx->GpioResetTarget = NULL;
            }
        }
    }

    /* Always evaluate GCC SE8 clock readiness for telemetry; NEVER touch GENI SE8 MMIO
     * if ACPI exposed an SPB I2C resource (owned by qci2c8480) OR if GCC SE8 clocks are gated! */
    (VOID)Np05jCheckQupI2cHubClockReady(8U, &ctx->ClkDiag);

    if (!ctx->I2cFound && ctx->SpbTarget == NULL) {
        if (ctx->ClkDiag.Ready) {
            PHYSICAL_ADDRESS pa;
            ULONG fwRev = 0;
            pa.QuadPart = (LONGLONG)FMTAG_GENI_I2C8_PA;
            ctx->GeniI2cBase = MmMapIoSpaceEx(pa, FMTAG_GENI_I2C8_SIZE, PAGE_READWRITE | PAGE_NOCACHE);
            if (ctx->GeniI2cBase != NULL) {
                ctx->GeniI2cLen = FMTAG_GENI_I2C8_SIZE;
                (VOID)GeniI2cInit(ctx->GeniI2cBase, TRUE, &fwRev);
            }
        } else {
            ctx->LastProbeStatus = STATUS_DEVICE_NOT_READY;
        }
    }

    if (!ctx->GpioFound && ctx->GpioResetTarget == NULL) {
        PHYSICAL_ADDRESS pa;
        pa.QuadPart = (LONGLONG)FMTAG_TLMM_RESET_PA;
        ctx->TlmmResetBase = MmMapIoSpaceEx(pa, 0x1000U, PAGE_READWRITE | PAGE_NOCACHE);
        if (ctx->TlmmResetBase != NULL) {
            ctx->TlmmResetLen = 0x1000U;
        }
    }

    /* Clean reset pulse (LOW 2ms -> HIGH 2ms) before non-destructive 1-byte probe */
    WdfWaitLockAcquire(ctx->Lock, NULL);
    if (ctx->SpbTarget != NULL || ctx->GeniI2cBase != NULL) {
        (VOID)FmTagSetResetPin(ctx, FALSE);
        FmTagDelayMs(2);
        (VOID)FmTagSetResetPin(ctx, TRUE);
        FmTagDelayMs(2);
        {
            UCHAR dummy = 0U;
            ULONG got = 0U;
            NTSTATUS probeSt = FmTagRawReadLocked(ctx, &dummy, 1U, &got);
            ctx->LastProbeStatus = probeSt;
            ctx->ChipReady = NT_SUCCESS(probeSt) ? TRUE : FALSE;
        }
    } else {
        ctx->LastProbeStatus = STATUS_DEVICE_NOT_READY;
        ctx->ChipReady = FALSE;
    }
    WdfWaitLockRelease(ctx->Lock);

    KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
        "[Np05jFmTag] Prepared: ready=%u clkReady=%u spb=%u probe=0x%08x\n",
        ctx->ChipReady ? 1U : 0U, ctx->ClkDiag.Ready ? 1U : 0U,
        (ctx->SpbTarget != NULL) ? 1U : 0U, (ULONG)ctx->LastProbeStatus));

    /* Graceful probe: always return STATUS_SUCCESS even if L3M 3.3V is off or unpopulated */
    return STATUS_SUCCESS;
}

static NTSTATUS FmTagEvtD0Entry(_In_ WDFDEVICE Device, _In_ WDF_POWER_DEVICE_STATE PreviousState)
{
    PFMTAG_CTX ctx = GetFmTagCtx(Device);
    if (PreviousState != WdfPowerDeviceD3Final && ctx->Lock != NULL) {
        ULONG fwRev = 0;
        WdfWaitLockAcquire(ctx->Lock, NULL);
        if (ctx->SpbTarget == NULL && ctx->GeniI2cBase != NULL) {
            if (Np05jCheckQupI2cHubClockReady(8U, &ctx->ClkDiag)) {
                (VOID)GeniI2cInit(ctx->GeniI2cBase, TRUE, &fwRev);
            } else {
                ctx->ChipReady = FALSE;
                ctx->LastProbeStatus = STATUS_DEVICE_NOT_READY;
            }
        }
        (VOID)FmTagSetResetPin(ctx, TRUE);
        WdfWaitLockRelease(ctx->Lock);
    }
    InterlockedExchange(&ctx->InD3, 0);
    return STATUS_SUCCESS;
}

static NTSTATUS FmTagEvtD0Exit(_In_ WDFDEVICE Device, _In_ WDF_POWER_DEVICE_STATE TargetState)
{
    PFMTAG_CTX ctx = GetFmTagCtx(Device);
    InterlockedExchange(&ctx->InD3, 1);
    if (ctx->Lock != NULL) {
        LONGLONG lockTo = WDF_REL_TIMEOUT_IN_MS(150);
        if (WdfWaitLockAcquire(ctx->Lock, &lockTo) == STATUS_SUCCESS) {
            if (TargetState >= WdfPowerDeviceD3Final) {
                (VOID)FmTagSetResetPin(ctx, FALSE);
            }
            WdfWaitLockRelease(ctx->Lock);
        } else if (TargetState >= WdfPowerDeviceD3Final && ctx->TlmmResetBase != NULL) {
            ULONG io = READ_REGISTER_ULONG((PULONG)((PUCHAR)ctx->TlmmResetBase + 0x04));
            WRITE_REGISTER_ULONG((PULONG)((PUCHAR)ctx->TlmmResetBase + 0x04), io & ~FMTAG_TLMM_INOUT_OUT_BIT);
            ctx->ResetPinHigh = FALSE;
        }
    }
    return STATUS_SUCCESS;
}

static NTSTATUS FmTagEvtReleaseHardware(_In_ WDFDEVICE Device, _In_ WDFCMRESLIST ResourcesTranslated)
{
    PFMTAG_CTX ctx = GetFmTagCtx(Device);
    UNREFERENCED_PARAMETER(ResourcesTranslated);

    InterlockedExchange(&ctx->InD3, 1);
    if (ctx->Lock != NULL) {
        WdfWaitLockAcquire(ctx->Lock, NULL);
        if (ctx->ResetPinHigh || ctx->ChipReady) {
            (VOID)FmTagSetResetPin(ctx, FALSE);
        }
        ctx->ChipReady = FALSE;
        if (ctx->SpbTarget != NULL) {
            WdfIoTargetClose(ctx->SpbTarget);
            WdfObjectDelete(ctx->SpbTarget);
            ctx->SpbTarget = NULL;
        }
        if (ctx->GpioResetTarget != NULL) {
            WdfIoTargetClose(ctx->GpioResetTarget);
            WdfObjectDelete(ctx->GpioResetTarget);
            ctx->GpioResetTarget = NULL;
        }
        if (ctx->GeniI2cBase != NULL) {
            MmUnmapIoSpace(ctx->GeniI2cBase, ctx->GeniI2cLen);
            ctx->GeniI2cBase = NULL;
            ctx->GeniI2cLen = 0;
        }
        if (ctx->TlmmResetBase != NULL) {
            MmUnmapIoSpace(ctx->TlmmResetBase, ctx->TlmmResetLen);
            ctx->TlmmResetBase = NULL;
            ctx->TlmmResetLen = 0;
        }
        WdfWaitLockRelease(ctx->Lock);
    }

    return STATUS_SUCCESS;
}

static NTSTATUS FmTagEvtDeviceAdd(_In_ WDFDRIVER Driver, _Inout_ PWDFDEVICE_INIT DeviceInit)
{
    WDF_PNPPOWER_EVENT_CALLBACKS pnp;
    WDF_OBJECT_ATTRIBUTES attrs;
    WDF_INTERRUPT_CONFIG irqCfg;
    WDF_IO_QUEUE_CONFIG qCfg;
    WDFDEVICE device;
    PFMTAG_CTX ctx;
    NTSTATUS status;
    UNICODE_STRING symLink;

    UNREFERENCED_PARAMETER(Driver);

    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&pnp);
    pnp.EvtDevicePrepareHardware = FmTagEvtPrepareHardware;
    pnp.EvtDeviceReleaseHardware = FmTagEvtReleaseHardware;
    pnp.EvtDeviceD0Entry         = FmTagEvtD0Entry;
    pnp.EvtDeviceD0Exit          = FmTagEvtD0Exit;
    WdfDeviceInitSetPnpPowerEventCallbacks(DeviceInit, &pnp);

    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attrs, FMTAG_CTX);
    status = WdfDeviceCreate(&DeviceInit, &attrs, &device);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    ctx = GetFmTagCtx(device);
    ctx->InD3 = 1;
    WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
    attrs.ParentObject = device;
    status = WdfWaitLockCreate(&attrs, &ctx->Lock);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    /* Passive-handling interrupt created once in EvtDeviceAdd (never manually deleted) */
    WDF_INTERRUPT_CONFIG_INIT(&irqCfg, FmTagEvtInterruptIsr, NULL);
    irqCfg.PassiveHandling = TRUE;
    status = WdfInterruptCreate(device, &irqCfg, WDF_NO_OBJECT_ATTRIBUTES, &ctx->Interrupt);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    RtlInitUnicodeString(&symLink, NP05J_FMTAG_SYMLINK);
    (VOID)WdfDeviceCreateSymbolicLink(device, &symLink);

    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&qCfg, WdfIoQueueDispatchSequential);
    qCfg.PowerManaged       = WdfFalse;
    qCfg.EvtIoRead          = FmTagEvtIoRead;
    qCfg.EvtIoWrite         = FmTagEvtIoWrite;
    qCfg.EvtIoDeviceControl = FmTagEvtIoDeviceControl;
    WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
    attrs.ExecutionLevel = WdfExecutionLevelPassive;
    return WdfIoQueueCreate(device, &qCfg, &attrs, WDF_NO_HANDLE);
}

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    WDF_DRIVER_CONFIG cfg;
    WDF_DRIVER_CONFIG_INIT(&cfg, FmTagEvtDeviceAdd);
    return WdfDriverCreate(DriverObject, RegistryPath, WDF_NO_OBJECT_ATTRIBUTES, &cfg, WDF_NO_HANDLE);
}
