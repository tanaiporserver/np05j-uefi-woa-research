/*
 * Np05jMicroPump.c — KMDF 1.33 Piezo Micro-Pump Driver for AW86320 / BOS1921
 * Target: Nubia RedMagic Pad 3 Pro / Astra (NP05J, SM8750P)
 *         ACPI\NUBI0508 / ACPI\BOS1921 (DSDT Device BOS0 on I2C8 @ 0x44)
 *
 * Features:
 *   - Primary Windows ResourceHub SPB I2C transport (IOCTL_SPB_EXECUTE_SEQUENCE)
 *     so BOS0 (@0x44) & TAG0 (@0x57) safely share \_SB.I2C8 without contention;
 *     direct GENI I2C8 (0x009A0000) fallback ONLY if SpbTarget is absent.
 *   - Primary ResourceHub GPIO_IO reset control (GPIO 60 = 0x3C) with TLMM
 *     0x0F13C000 fallback ONLY if GpioResetTarget is absent.
 *   - Exact zte_pump.ko init table, ATSIN0 encoder, play/stop FSM, and fault IRQ parser.
 *   - Graceful PnP probe: returns STATUS_SUCCESS even if chip is unpopulated/NACK
 *     so Device Manager remains error-free (ChipReady = FALSE in status telemetry).
 */

#include <ntddk.h>
#include <wdf.h>
#include <spb.h>
#define RESHUB_USE_HELPER_ROUTINES
#include <reshub.h>
#include <gpio.h>
#include "../Common/Np05jHwBus.h"
#include "Np05jMicroPump.h"

#define PUMP_I2C_RETRIES        5U
#define PUMP_SPB_TIMEOUT_MS     50
#define PUMP_TLMM_CFG_OE_BIT    (1U << 9)
#define PUMP_TLMM_INOUT_OUT_BIT (1U << 1)

typedef struct _PUMP_CTX {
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
    BOOLEAN       Playing;
    USHORT        ChipId;
    USHORT        LastIrqStatus;
    USHORT        LastSpeed;
    USHORT        LastFreqHz;
    USHORT        LastDuration;
    UCHAR         Atsin0Phase;
    UCHAR         Atsin0Polor;
    NTSTATUS                 LastProbeStatus;
    NP05J_I2C_HUB_CLOCK_DIAG ClkDiag;
    volatile LONG            IrqCount;
    volatile LONG            FaultCount;
    volatile LONG            InD3;
} PUMP_CTX, *PPUMP_CTX;

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(PUMP_CTX, GetPumpCtx)

static VOID PumpDelayMs(_In_ ULONG Ms)
{
    LARGE_INTEGER interval;
    interval.QuadPart = -((LONGLONG)Ms * 10000LL);
    KeDelayExecutionThread(KernelMode, FALSE, &interval);
}

static NTSTATUS PumpSetResetPin(_In_ PPUMP_CTX Ctx, _In_ BOOLEAN High)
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
        WDF_REQUEST_SEND_OPTIONS_SET_TIMEOUT(&opts, WDF_REL_TIMEOUT_IN_MS(PUMP_SPB_TIMEOUT_MS));
        NTSTATUS st = WdfIoTargetSendIoctlSynchronously(
            Ctx->GpioResetTarget, NULL, IOCTL_GPIO_WRITE_PINS, &inDesc, &outDesc, &opts, NULL);
        if (NT_SUCCESS(st)) {
            return st;
        }
        lastSt = st;
    }

    if (Ctx->TlmmResetBase != NULL) {
        ULONG cfg = READ_REGISTER_ULONG((PULONG)((PUCHAR)Ctx->TlmmResetBase + 0x00));
        ULONG io  = READ_REGISTER_ULONG((PULONG)((PUCHAR)Ctx->TlmmResetBase + 0x04));
        /* Clear FUNC_SEL[5:2] to GPIO (0), set OE (bit9), and enable SM8750 EGPIO_ENABLE (bit12) if present */
        cfg = (cfg & ~(0xFU << 2)) | PUMP_TLMM_CFG_OE_BIT;
        if ((cfg & 0x0800U) != 0U) {
            cfg |= 0x1000U;
        }
        io = High ? (io | PUMP_TLMM_INOUT_OUT_BIT) : (io & ~PUMP_TLMM_INOUT_OUT_BIT);
        WRITE_REGISTER_ULONG((PULONG)((PUCHAR)Ctx->TlmmResetBase + 0x04), io);
        WRITE_REGISTER_ULONG((PULONG)((PUCHAR)Ctx->TlmmResetBase + 0x00), cfg);
        return STATUS_SUCCESS;
    }

    return lastSt;
}

static NTSTATUS PumpReadReg16Once(_In_ PPUMP_CTX Ctx, _In_ UCHAR Reg, _Out_ PUSHORT Value)
{
    if (Ctx->SpbTarget != NULL) {
        SPB_TRANSFER_LIST_AND_ENTRIES(2) seq;
        UCHAR rx[2] = { 0, 0 };
        WDF_MEMORY_DESCRIPTOR inDesc;
        WDF_REQUEST_SEND_OPTIONS opts;

        SPB_TRANSFER_LIST_INIT(&(seq.List), 2);
        seq.List.Transfers[0] = SPB_TRANSFER_LIST_ENTRY_INIT_SIMPLE(
            SpbTransferDirectionToDevice, 0, &Reg, 1);
        seq.List.Transfers[1] = SPB_TRANSFER_LIST_ENTRY_INIT_SIMPLE(
            SpbTransferDirectionFromDevice, 0, rx, sizeof(rx));
        WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&inDesc, &seq, sizeof(seq));
        WDF_REQUEST_SEND_OPTIONS_INIT(&opts, WDF_REQUEST_SEND_OPTION_TIMEOUT);
        WDF_REQUEST_SEND_OPTIONS_SET_TIMEOUT(&opts, WDF_REL_TIMEOUT_IN_MS(PUMP_SPB_TIMEOUT_MS));

        NTSTATUS st = WdfIoTargetSendIoctlSynchronously(
            Ctx->SpbTarget, NULL, IOCTL_SPB_EXECUTE_SEQUENCE, &inDesc, NULL, &opts, NULL);
        if (NT_SUCCESS(st)) {
            *Value = Aw86320UnpackReg16Be(rx);
            return STATUS_SUCCESS;
        }
        return st;
    }

    if (Ctx->GeniI2cBase != NULL) {
        if (!Np05jCheckQupI2cHubClockReady(8U, &Ctx->ClkDiag)) {
            return STATUS_DEVICE_NOT_READY;
        }
        return GeniI2cReadReg16Be(Ctx->GeniI2cBase, AW86320_I2C_ADDR, Reg, Value);
    }

    return STATUS_DEVICE_NOT_READY;
}

static NTSTATUS PumpWriteReg16Once(_In_ PPUMP_CTX Ctx, _In_ UCHAR Reg, _In_ USHORT Value)
{
    if (Ctx->SpbTarget != NULL) {
        UCHAR tx[3];
        WDF_MEMORY_DESCRIPTOR desc;
        WDF_REQUEST_SEND_OPTIONS opts;

        Aw86320PackRegWriteBe(Reg, Value, tx);
        WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&desc, tx, sizeof(tx));
        WDF_REQUEST_SEND_OPTIONS_INIT(&opts, WDF_REQUEST_SEND_OPTION_TIMEOUT);
        WDF_REQUEST_SEND_OPTIONS_SET_TIMEOUT(&opts, WDF_REL_TIMEOUT_IN_MS(PUMP_SPB_TIMEOUT_MS));

        return WdfIoTargetSendWriteSynchronously(
            Ctx->SpbTarget, NULL, &desc, NULL, &opts, NULL);
    }

    if (Ctx->GeniI2cBase != NULL) {
        if (!Np05jCheckQupI2cHubClockReady(8U, &Ctx->ClkDiag)) {
            return STATUS_DEVICE_NOT_READY;
        }
        return GeniI2cWriteReg16Be(Ctx->GeniI2cBase, AW86320_I2C_ADDR, Reg, Value);
    }

    return STATUS_DEVICE_NOT_READY;
}

static NTSTATUS PumpReadReg16(_In_ PPUMP_CTX Ctx, _In_ UCHAR Reg, _Out_ PUSHORT Value)
{
    NTSTATUS st = STATUS_UNSUCCESSFUL;
    *Value = 0;
    for (ULONG attempt = 0; attempt < PUMP_I2C_RETRIES; attempt++) {
        st = PumpReadReg16Once(Ctx, Reg, Value);
        if (NT_SUCCESS(st)) {
            return st;
        }
        if (Ctx->SpbTarget == NULL && Ctx->GeniI2cBase == NULL) {
            break;
        }
        KeStallExecutionProcessor(50);
    }
    return st;
}

static NTSTATUS PumpWriteReg16(_In_ PPUMP_CTX Ctx, _In_ UCHAR Reg, _In_ USHORT Value)
{
    NTSTATUS st = STATUS_UNSUCCESSFUL;
    for (ULONG attempt = 0; attempt < PUMP_I2C_RETRIES; attempt++) {
        st = PumpWriteReg16Once(Ctx, Reg, Value);
        if (NT_SUCCESS(st)) {
            return st;
        }
        if (Ctx->SpbTarget == NULL && Ctx->GeniI2cBase == NULL) {
            break;
        }
        KeStallExecutionProcessor(50);
    }
    return st;
}

static NTSTATUS PumpUpdateBits16(
    _In_ PPUMP_CTX Ctx,
    _In_ UCHAR Reg,
    _In_ USHORT ClearMask,
    _In_ USHORT SetMask
    )
{
    USHORT cur = 0;
    NTSTATUS st = PumpReadReg16(Ctx, Reg, &cur);
    if (!NT_SUCCESS(st)) {
        return st;
    }
    USHORT next = (USHORT)((cur & ~ClearMask) | SetMask);
    return PumpWriteReg16(Ctx, Reg, next);
}

static NTSTATUS PumpPlayStopLocked(_In_ PPUMP_CTX Ctx)
{
    NTSTATUS st = PumpWriteReg16(Ctx, AW86320_REG_PLAY_STOP, AW86320_STOP_VAL);
    if (!NT_SUCCESS(st)) {
        return st;
    }
    st = PumpWriteReg16(Ctx, AW86320_REG_ATSIN0_DUR, 0x0000U);
    if (!NT_SUCCESS(st)) {
        return st;
    }

    PumpDelayMs(3);

    for (ULONG poll = 0; poll < 100U; poll++) {
        USHORT sysStat = 0;
        st = PumpReadReg16(Ctx, AW86320_REG_STATUS, &sysStat);
        if (!NT_SUCCESS(st)) {
            return st;
        }
        if ((sysStat & AW86320_STATUS_ACTIVE_MASK) == 0U) {
            break;
        }
        PumpDelayMs(2);
    }

    Ctx->Playing = FALSE;
    return STATUS_SUCCESS;
}

static NTSTATUS PumpPlayAtsin0Locked(
    _In_ PPUMP_CTX Ctx,
    _In_ USHORT Duration,
    _In_ USHORT Speed,
    _In_ USHORT FreqHz,
    _In_ UCHAR Phase,
    _In_ UCHAR Polor
    )
{
    if (!Ctx->ChipReady) {
        return STATUS_DEVICE_NOT_CONNECTED;
    }
    if (!Aw86320ValidateAtsin0(Duration, Speed, FreqHz)) {
        return STATUS_INVALID_PARAMETER;
    }

    USHORT ampReg  = Aw86320EncodeAmp(Speed);
    USHORT freqReg = Aw86320EncodeFreqReg(FreqHz, Phase, Polor);
    USHORT durReg  = Aw86320EncodeDurReg(Duration);

    (VOID)PumpPlayStopLocked(Ctx);

    NTSTATUS st = PumpWriteReg16(Ctx, AW86320_REG_ATSIN0_DUR, 0x0000U);
    if (!NT_SUCCESS(st)) return st;

    st = PumpWriteReg16(Ctx, AW86320_REG_ATSIN0_AMP, ampReg);
    if (!NT_SUCCESS(st)) return st;

    st = PumpWriteReg16(Ctx, AW86320_REG_ATSIN0_FREQ, freqReg);
    if (!NT_SUCCESS(st)) return st;

    st = PumpWriteReg16(Ctx, AW86320_REG_ATSIN0_DUR, durReg);
    if (!NT_SUCCESS(st)) return st;

    Ctx->LastSpeed    = Speed;
    Ctx->LastFreqHz   = FreqHz;
    Ctx->LastDuration = Duration;
    Ctx->Atsin0Phase  = Phase & 0x03U;
    Ctx->Atsin0Polor  = Polor & 0x03U;
    Ctx->Playing      = TRUE;
    return STATUS_SUCCESS;
}

static VOID PumpHardwareInitLocked(_In_ PPUMP_CTX Ctx)
{
    USHORT chipId = 0;

    if (Ctx->SpbTarget == NULL && Ctx->GeniI2cBase == NULL) {
        Ctx->ChipReady = FALSE;
        Ctx->LastProbeStatus = STATUS_DEVICE_NOT_READY;
        return;
    }

    /* Clean warm-reboot hardware reset pulse: LOW 2ms -> HIGH 2ms */
    (VOID)PumpSetResetPin(Ctx, FALSE);
    PumpDelayMs(2);
    (VOID)PumpSetResetPin(Ctx, TRUE);
    PumpDelayMs(2);

    /* Soft reset + 3.5ms settle -> read CHIPID REG 0x00 */
    NTSTATUS st = PumpWriteReg16(Ctx, AW86320_REG_CHIPID_RST, AW86320_SOFT_RESET_VAL);
    if (!NT_SUCCESS(st)) {
        Ctx->ChipReady = FALSE;
        Ctx->LastProbeStatus = st;
        return;
    }
    PumpDelayMs(4);

    st = PumpReadReg16(Ctx, AW86320_REG_CHIPID_RST, &chipId);
    Ctx->ChipId = chipId;
    Ctx->LastProbeStatus = st;
    if (!NT_SUCCESS(st) || chipId != AW86320_CHIP_ID) {
        Ctx->ChipReady = FALSE;
        return;
    }

    Ctx->ChipReady = TRUE;

    /* Exact 10-register probe table from zte_pump.ko aw_i2c_probe */
    for (ULONG i = 0; i < RTL_NUMBER_OF(Aw86320InitTable); i++) {
        (VOID)PumpWriteReg16(Ctx, Aw86320InitTable[i].Reg, Aw86320InitTable[i].Val);
        if (i == 0U) {
            PumpDelayMs(2);
        }
    }

    /* Configure SYSCTRL bits[5:4] = 01 and ensure stopped */
    (VOID)PumpUpdateBits16(Ctx, AW86320_REG_SYSCTRL, 0x0030U, 0x0010U);
    (VOID)PumpPlayStopLocked(Ctx);

    /* Unmask interrupts bits[9:3] in REG 0x05 */
    (VOID)PumpUpdateBits16(Ctx, AW86320_REG_INT_MASK, AW86320_IRQ_ALL_MASK, 0x0000U);
    (VOID)PumpReadReg16(Ctx, AW86320_REG_INT_STATUS, &Ctx->LastIrqStatus);
}

static BOOLEAN PumpEvtInterruptIsr(_In_ WDFINTERRUPT Interrupt, _In_ ULONG MessageID)
{
    PPUMP_CTX ctx = GetPumpCtx(WdfInterruptGetDevice(Interrupt));
    UNREFERENCED_PARAMETER(MessageID);

    InterlockedIncrement(&ctx->IrqCount);
    if (InterlockedCompareExchange(&ctx->InD3, 0, 0) != 0) {
        return TRUE;
    }

    WdfWaitLockAcquire(ctx->Lock, NULL);
    if (ctx->ChipReady && InterlockedCompareExchange(&ctx->InD3, 0, 0) == 0) {
        USHORT irqStat = 0;
        if (NT_SUCCESS(PumpReadReg16(ctx, AW86320_REG_INT_STATUS, &irqStat))) {
            ctx->LastIrqStatus = irqStat;
            if ((irqStat & AW86320_IRQ_FAULT_MASK) != 0U) {
                InterlockedIncrement(&ctx->FaultCount);
            }
            if ((irqStat & AW86320_IRQ_DONEC) != 0U) {
                ctx->Playing = FALSE;
            }
        }
    }
    WdfWaitLockRelease(ctx->Lock);
    return TRUE;
}

static VOID PumpEvtIoDeviceControl(
    _In_ WDFQUEUE Queue,
    _In_ WDFREQUEST Request,
    _In_ size_t OutputBufferLength,
    _In_ size_t InputBufferLength,
    _In_ ULONG IoControlCode
    )
{
    PPUMP_CTX ctx = GetPumpCtx(WdfIoQueueGetDevice(Queue));
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    size_t info = 0;

    UNREFERENCED_PARAMETER(InputBufferLength);
    UNREFERENCED_PARAMETER(OutputBufferLength);

    if (InterlockedCompareExchange(&ctx->InD3, 0, 0) != 0 &&
        IoControlCode != IOCTL_NP05J_PUMP_GET_STATUS) {
        WdfRequestCompleteWithInformation(Request, STATUS_DEVICE_POWERED_OFF, 0);
        return;
    }

    switch (IoControlCode) {
    case IOCTL_NP05J_PUMP_GET_STATUS:
    {
        NP05J_PUMP_STATUS *out = NULL;
        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), (PVOID *)&out, NULL);
        if (NT_SUCCESS(status)) {
            WdfWaitLockAcquire(ctx->Lock, NULL);
            out->ChipReady       = ctx->ChipReady ? 1U : 0U;
            out->UsingSpb        = (ctx->SpbTarget != NULL) ? 1U : 0U;
            out->Playing         = ctx->Playing ? 1U : 0U;
            out->ChipId          = ctx->ChipId;
            out->LastIrqStatus   = ctx->LastIrqStatus;
            out->LastSpeed       = ctx->LastSpeed;
            out->LastFreqHz      = ctx->LastFreqHz;
            out->LastDuration    = ctx->LastDuration;
            out->Flags           = ctx->ClkDiag.Ready ? NP05J_PUMP_FLAG_CLK_READY : 0U;
            out->IrqCount        = (ULONG)ctx->IrqCount;
            out->FaultCount      = (ULONG)ctx->FaultCount;
            out->LastProbeStatus = (ULONG)ctx->LastProbeStatus;
            WdfWaitLockRelease(ctx->Lock);
            info = sizeof(*out);
        }
        break;
    }

    case IOCTL_NP05J_PUMP_PLAY_ATSIN0:
    {
        NP05J_PUMP_PLAY_REQ *req = NULL;
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(*req), (PVOID *)&req, NULL);
        if (NT_SUCCESS(status)) {
            WdfWaitLockAcquire(ctx->Lock, NULL);
            if (InterlockedCompareExchange(&ctx->InD3, 0, 0) != 0) {
                status = STATUS_DEVICE_POWERED_OFF;
            } else {
                status = PumpPlayAtsin0Locked(ctx, req->Duration, req->Speed, req->FreqHz, req->Phase, req->Polor);
            }
            WdfWaitLockRelease(ctx->Lock);
        }
        break;
    }

    case IOCTL_NP05J_PUMP_STOP:
    {
        WdfWaitLockAcquire(ctx->Lock, NULL);
        if (InterlockedCompareExchange(&ctx->InD3, 0, 0) != 0) {
            status = STATUS_DEVICE_POWERED_OFF;
        } else {
            status = ctx->ChipReady ? PumpPlayStopLocked(ctx) : STATUS_DEVICE_NOT_CONNECTED;
        }
        WdfWaitLockRelease(ctx->Lock);
        break;
    }

    case IOCTL_NP05J_PUMP_REG_READ:
    {
        NP05J_PUMP_REG_IO *inReg = NULL;
        NP05J_PUMP_REG_IO *outReg = NULL;
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(*inReg), (PVOID *)&inReg, NULL);
        if (NT_SUCCESS(status)) {
            status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*outReg), (PVOID *)&outReg, NULL);
        }
        if (NT_SUCCESS(status)) {
            UCHAR regAddr = inReg->Reg;
            USHORT val = 0;
            WdfWaitLockAcquire(ctx->Lock, NULL);
            if (InterlockedCompareExchange(&ctx->InD3, 0, 0) != 0) {
                status = STATUS_DEVICE_POWERED_OFF;
            } else {
                status = PumpReadReg16(ctx, regAddr, &val);
            }
            WdfWaitLockRelease(ctx->Lock);
            if (NT_SUCCESS(status)) {
                outReg->Reg = regAddr;
                outReg->Reserved = 0U;
                outReg->Value = val;
                info = sizeof(*outReg);
            }
        }
        break;
    }

    case IOCTL_NP05J_PUMP_REG_WRITE:
    {
        NP05J_PUMP_REG_IO *inReg = NULL;
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(*inReg), (PVOID *)&inReg, NULL);
        if (NT_SUCCESS(status)) {
            WdfWaitLockAcquire(ctx->Lock, NULL);
            if (InterlockedCompareExchange(&ctx->InD3, 0, 0) != 0) {
                status = STATUS_DEVICE_POWERED_OFF;
            } else {
                status = ctx->ChipReady ? PumpWriteReg16(ctx, inReg->Reg, inReg->Value) : STATUS_DEVICE_NOT_CONNECTED;
            }
            WdfWaitLockRelease(ctx->Lock);
        }
        break;
    }

    default:
        break;
    }

    WdfRequestCompleteWithInformation(Request, status, info);
}

static NTSTATUS PumpEvtPrepareHardware(
    _In_ WDFDEVICE Device,
    _In_ WDFCMRESLIST ResourcesRaw,
    _In_ WDFCMRESLIST ResourcesTranslated
    )
{
    PPUMP_CTX ctx = GetPumpCtx(Device);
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
                PumpDelayMs(15);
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
            /* DSDT BOS0 declares GPIO 60 as IoRestrictionOutputOnly: open with GENERIC_WRITE only */
            WDF_IO_TARGET_OPEN_PARAMS_INIT_OPEN_BY_NAME(&params, &path, GENERIC_WRITE);
            NTSTATUS openSt = STATUS_UNSUCCESSFUL;
            for (ULONG tries = 0; tries < 3U; tries++) {
                openSt = WdfIoTargetOpen(ctx->GpioResetTarget, &params);
                if (NT_SUCCESS(openSt)) break;
                PumpDelayMs(15);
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
            pa.QuadPart = (LONGLONG)AW86320_GENI_I2C8_PA;
            ctx->GeniI2cBase = MmMapIoSpaceEx(pa, AW86320_GENI_I2C8_SIZE, PAGE_READWRITE | PAGE_NOCACHE);
            if (ctx->GeniI2cBase != NULL) {
                ctx->GeniI2cLen = AW86320_GENI_I2C8_SIZE;
                (VOID)GeniI2cInit(ctx->GeniI2cBase, TRUE, &fwRev);
            }
        } else {
            ctx->LastProbeStatus = STATUS_DEVICE_NOT_READY;
        }
    }

    if (!ctx->GpioFound && ctx->GpioResetTarget == NULL) {
        PHYSICAL_ADDRESS pa;
        pa.QuadPart = (LONGLONG)AW86320_TLMM_RESET_PA;
        ctx->TlmmResetBase = MmMapIoSpaceEx(pa, 0x1000U, PAGE_READWRITE | PAGE_NOCACHE);
        if (ctx->TlmmResetBase != NULL) {
            ctx->TlmmResetLen = 0x1000U;
        }
    }

    WdfWaitLockAcquire(ctx->Lock, NULL);
    PumpHardwareInitLocked(ctx);
    WdfWaitLockRelease(ctx->Lock);

    KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
        "[Np05jMicroPump] Prepared: ready=%u clkReady=%u chipId=0x%04x spb=%u probe=0x%08x\n",
        ctx->ChipReady ? 1U : 0U, ctx->ClkDiag.Ready ? 1U : 0U, ctx->ChipId,
        (ctx->SpbTarget != NULL) ? 1U : 0U, (ULONG)ctx->LastProbeStatus));

    /* Graceful probe: never fail PnP start if unpopulated or power-gated */
    return STATUS_SUCCESS;
}

static NTSTATUS PumpEvtD0Entry(_In_ WDFDEVICE Device, _In_ WDF_POWER_DEVICE_STATE PreviousState)
{
    PPUMP_CTX ctx = GetPumpCtx(Device);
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
        if (ctx->ChipReady) {
            PumpHardwareInitLocked(ctx);
        }
        WdfWaitLockRelease(ctx->Lock);
    }
    InterlockedExchange(&ctx->InD3, 0);
    return STATUS_SUCCESS;
}

static NTSTATUS PumpEvtD0Exit(_In_ WDFDEVICE Device, _In_ WDF_POWER_DEVICE_STATE TargetState)
{
    PPUMP_CTX ctx = GetPumpCtx(Device);
    InterlockedExchange(&ctx->InD3, 1);
    if (ctx->Lock != NULL) {
        LONGLONG lockTo = WDF_REL_TIMEOUT_IN_MS(150);
        if (WdfWaitLockAcquire(ctx->Lock, &lockTo) == STATUS_SUCCESS) {
            if (ctx->ChipReady && ctx->Playing) {
                (VOID)PumpPlayStopLocked(ctx);
            }
            if (TargetState >= WdfPowerDeviceD3Final) {
                (VOID)PumpSetResetPin(ctx, FALSE);
            }
            WdfWaitLockRelease(ctx->Lock);
        } else if (TargetState >= WdfPowerDeviceD3Final && ctx->TlmmResetBase != NULL) {
            ULONG io = READ_REGISTER_ULONG((PULONG)((PUCHAR)ctx->TlmmResetBase + 0x04));
            WRITE_REGISTER_ULONG((PULONG)((PUCHAR)ctx->TlmmResetBase + 0x04), io & ~PUMP_TLMM_INOUT_OUT_BIT);
        }
    }
    return STATUS_SUCCESS;
}

static NTSTATUS PumpEvtReleaseHardware(_In_ WDFDEVICE Device, _In_ WDFCMRESLIST ResourcesTranslated)
{
    PPUMP_CTX ctx = GetPumpCtx(Device);
    UNREFERENCED_PARAMETER(ResourcesTranslated);

    InterlockedExchange(&ctx->InD3, 1);
    if (ctx->Lock != NULL) {
        WdfWaitLockAcquire(ctx->Lock, NULL);
        if (ctx->ChipReady) {
            if (ctx->Playing) {
                (VOID)PumpPlayStopLocked(ctx);
            }
            (VOID)PumpSetResetPin(ctx, FALSE);
            ctx->ChipReady = FALSE;
        }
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

static NTSTATUS PumpEvtDeviceAdd(_In_ WDFDRIVER Driver, _Inout_ PWDFDEVICE_INIT DeviceInit)
{
    WDF_PNPPOWER_EVENT_CALLBACKS pnp;
    WDF_OBJECT_ATTRIBUTES attrs;
    WDF_INTERRUPT_CONFIG irqCfg;
    WDF_IO_QUEUE_CONFIG qCfg;
    WDFDEVICE device;
    PPUMP_CTX ctx;
    NTSTATUS status;
    UNICODE_STRING symLink;

    UNREFERENCED_PARAMETER(Driver);

    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&pnp);
    pnp.EvtDevicePrepareHardware = PumpEvtPrepareHardware;
    pnp.EvtDeviceReleaseHardware = PumpEvtReleaseHardware;
    pnp.EvtDeviceD0Entry         = PumpEvtD0Entry;
    pnp.EvtDeviceD0Exit          = PumpEvtD0Exit;
    WdfDeviceInitSetPnpPowerEventCallbacks(DeviceInit, &pnp);

    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attrs, PUMP_CTX);
    status = WdfDeviceCreate(&DeviceInit, &attrs, &device);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    ctx = GetPumpCtx(device);
    ctx->InD3         = 1;
    ctx->LastSpeed    = AW86320_DEFAULT_SPEED;
    ctx->LastFreqHz   = AW86320_DEFAULT_FREQ_HZ;
    ctx->LastDuration = AW86320_DEFAULT_DURATION;

    WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
    attrs.ParentObject = device;
    status = WdfWaitLockCreate(&attrs, &ctx->Lock);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    /* Passive-handling interrupt created once in EvtDeviceAdd (never manually deleted) */
    WDF_INTERRUPT_CONFIG_INIT(&irqCfg, PumpEvtInterruptIsr, NULL);
    irqCfg.PassiveHandling = TRUE;
    status = WdfInterruptCreate(device, &irqCfg, WDF_NO_OBJECT_ATTRIBUTES, &ctx->Interrupt);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    RtlInitUnicodeString(&symLink, NP05J_PUMP_SYMLINK);
    (VOID)WdfDeviceCreateSymbolicLink(device, &symLink);

    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&qCfg, WdfIoQueueDispatchSequential);
    qCfg.PowerManaged       = WdfFalse;
    qCfg.EvtIoDeviceControl = PumpEvtIoDeviceControl;
    WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
    attrs.ExecutionLevel = WdfExecutionLevelPassive;
    return WdfIoQueueCreate(device, &qCfg, &attrs, WDF_NO_HANDLE);
}

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    WDF_DRIVER_CONFIG cfg;
    WDF_DRIVER_CONFIG_INIT(&cfg, PumpEvtDeviceAdd);
    return WdfDriverCreate(DriverObject, RegistryPath, WDF_NO_OBJECT_ATTRIBUTES, &cfg, WDF_NO_HANDLE);
}
