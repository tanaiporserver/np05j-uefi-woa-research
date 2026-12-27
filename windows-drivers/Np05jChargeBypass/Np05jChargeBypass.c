/*
 * Np05jChargeBypass.c — REDMAGIC Astra Charge Separation (Bypass Charging) & 80% Charge Limit Driver
 * Target: nubia REDMAGIC Astra (NP05J, SM8750) — ACPI\NUBI0507, \\.\Np05jChargeBypass
 *
 * Dual-Tier Architecture via \DosDevices\Global\QCOMBATTMGR + patched qcpmicglink8480.sys (v685.13804.20.12+):
 *   - IOCTL 0x80092044: Charge Control Limit 12B { Enable, TargetSoc (55..100), DeltaSoc }
 *   - IOCTL 0x80092048: IOCTL_NP05J_PMIC_BC_RAW direct ADSP MSG_OWNER_BC (0x800A) bridge:
 *       * 0x30/0x31 BATT props: 0x18 (CHG_CTRL_EN), 0x19/0x1A (START/END_THR), 0x1E (FCC_USER), 0x25 (SCREEN_ON)
 *       * 0x32/0x33 USB props:  0x05 (USB_INPUT_CURR_LIMIT uA)
 *       * 0x47      BC_SHUTDOWN_NOTIFY
 */

#include <ntddk.h>
#include <wdf.h>
#include "../Common/Np05jPmicBcIoctl.h"
#include "SmartChargeBypass.h"

#define NP05J_CHARGE_SYMLINK            L"\\DosDevices\\Np05jChargeBypass"
#define IOCTL_NP05J_CHARGE_SET_BYPASS   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x840, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_CHARGE_SET_LIMIT    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x841, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_CHARGE_GET_STATE    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x842, METHOD_BUFFERED, FILE_ANY_ACCESS)

typedef struct _NP05J_THERMAL_BYPASS_MSG {
    ULONG Version;
    ULONG ChargeBypassRecommended;
    LONG  SkinDeciC;
    LONG  MaxDieDeciC;
} NP05J_THERMAL_BYPASS_MSG;

/* {6FE69556-704A-47A0-8F24-C28D936FDA47} — GUID_CONSOLE_DISPLAY_STATE (0=Off, 1=On, 2=Dimmed) */
static const GUID NP05J_GUID_CONSOLE_DISPLAY_STATE =
    { 0x6fe69556U, 0x704aU, 0x47a0U, { 0x8f, 0x24, 0xc2, 0x8d, 0x93, 0x6f, 0xda, 0x47 } };

/* Qualcomm Battery Manager (\DosDevices\Global\QCOMBATTMGR) verified IOCTLs */
#define QCOM_BATT_IOCTL_GET_TAG         0x80092004U
#define QCOM_BATT_IOCTL_GET_STATUS      0x80092008U
#define QCOM_BATT_IOCTL_QUERY_INFO      0x8009200CU
#define QCOM_BATT_IOCTL_CHARGE_LIMIT    0x80092044U

#define NP05J_MAX_FCC_MA                13000U      /* dtbo35 fragment@102 level 0 = 13,000,000 uA */
#define NP05J_SHUTDOWN_VOLT_MV          3200U       /* dtbo35 fragment@79 qcom,shutdown-voltage = 0xc80 */
#define NP05J_THERMAL_MITIGATION_STEP_UA 500000U    /* dtbo35 fragment@30 qcom,thermal-mitigation-step */

/* Verified 40-entry qcom,thermal-mitigation table from dtbo35_np05j_board.dts fragment@102 (L18490) */
static const ULONG gNp05jThermalMitigationUa[40] = {
    13000000U, 11000000U, 10000000U,  8000000U,  6000000U,
     5000000U,  4000000U,  2000000U,  1500000U,  1000000U,
    10000000U,  7000000U,  6000000U,  5000000U,  4000000U,
     3000000U,  1000000U,   800000U,   800000U,        0U,
    10000000U,  8000000U,  6000000U,  4000000U,  3000000U,
     2000000U,  1500000U,  1000000U,   500000U,   300000U,
     8000000U,  6000000U,  5000000U,  1000000U,  1000000U,
     1000000U,   800000U,   500000U,   500000U,   300000U
};

#pragma pack(push, 1)
typedef struct _QCOM_CHARGE_LIMIT_REQ {
    ULONG  Enable;
    ULONG  TargetSoc;  /* END_THR: 55..100 */
    ULONG  DeltaSoc;   /* END_THR - START_THR (default 5) */
} QCOM_CHARGE_LIMIT_REQ;
#pragma pack(pop)
C_ASSERT(sizeof(QCOM_CHARGE_LIMIT_REQ) == 12U);

typedef struct _NP05J_CHARGE_BYPASS_REQ {
    ULONG  BypassEnable;     /* 1 = Charge Separation ON (AC powers system, 0 mA to battery), 0 = Normal */
} NP05J_CHARGE_BYPASS_REQ;

typedef struct _NP05J_CHARGE_LIMIT_REQ {
    ULONG  LimitPercent;     /* 50..100 (100 = disabled / full charge, 80 = 80% battery health cap) */
    ULONG  MaxCurrentMa;     /* 0 = unchanged, >0 = FCC cap in mA */
} NP05J_CHARGE_LIMIT_REQ;

typedef struct _NP05J_CHARGE_STATE {
    ULONG  BypassEnabled;
    ULONG  LimitPercent;
    ULONG  MaxCurrentMa;
    ULONG  ActiveTier;       /* 0=NotYetApplied, 1=QCOMBATTMGR, 2=PMIC_BC_RAW */
    LONG   LastTier1Status;
    LONG   LastTier2Status;
    ULONG  ApplyCount;
} NP05J_CHARGE_STATE;

typedef struct _CHARGE_CTX {
    WDFDEVICE                 Device;
    WDFWAITLOCK               Lock;
    WDFTIMER                  PolicyTimer;
    WDFWORKITEM               PolicyWorkItem;
    WDFWORKITEM               ScreenNotifyWorkItem;
    PVOID                     DisplayPowerCbReg;
    PCALLBACK_OBJECT          ThermalBypassCbObj;
    PVOID                     ThermalBypassCbReg;
    PCALLBACK_OBJECT          BclEventCbObj;
    volatile LONG             ThermalBypassRequested;
    volatile LONG             LastThermalSkinDeciC;
    volatile LONG             DisplayOff;
    volatile LONG             PendingScreenOn;
    volatile LONG             ScreenNotifyDirty;
    ULONG                     StandbySkipCounter;
    volatile LONG             InD3;
    volatile LONG             PolicyWorkQueued;
    volatile LONG             ScreenWorkQueued;
    KEVENT                    PolicyWorkIdleEvent;
    KEVENT                    ScreenWorkIdleEvent;
    volatile LONG             ShutdownBypassDone;
    volatile LONG             ShutdownNotifySent;
    BOOLEAN                   ShutdownNotifRegistered;
    BOOLEAN                   ManualBypassRequested;
    BOOLEAN                   LimitBypassActive;
    BOOLEAN                   AgingCap48hEnabled;
    BOOLEAN                   ThermalAutoBypassEnabled;
    BOOLEAN                   StartupSyncDone;
    ULONGLONG                 PlugStart100Ns;
    ULONG                     CachedBattTag;
    ULONG                     CachedFullCapMwh;
    ULONG                     LastObservedSoc;
    ULONG                     LastAppliedIclMa;
    ULONG                     LastReadStartThr;
    ULONG                     LastReadEndThr;
    WDFIOTARGET               BattMgrTarget;
    BOOLEAN                   BattMgrTargetOpen;
    NP05J_SMART_CHARGE_BYPASS CoreScb;
    NP05J_CHARGE_STATE        State;
} CHARGE_CTX, *PCHARGE_CTX;

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(CHARGE_CTX, GetChargeCtx)

static NTSTATUS SendPmicBcRawForDevice(
    _In_      WDFDEVICE Device,
    _In_      ULONG     Opcode,
    _In_      ULONG     PropId,
    _In_      ULONG     Value,
    _Out_opt_ PULONG    OutValue
    )
{
    WDFIOTARGET target = NULL;
    WDF_IO_TARGET_OPEN_PARAMS openParams;
    WDF_MEMORY_DESCRIPTOR inDesc, outDesc;
    WDF_REQUEST_SEND_OPTIONS opts;
    NP05J_PMIC_BC_RAW_REQ req;
    NP05J_PMIC_BC_RAW_RESP resp;
    UNICODE_STRING uPath;
    NTSTATUS status;
    ULONG_PTR bytes = 0;

    if (OutValue != NULL) {
        *OutValue = 0U;
    }
    if (Device == NULL || KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return STATUS_INVALID_LEVEL;
    }

    RtlZeroMemory(&req, sizeof(req));
    RtlZeroMemory(&resp, sizeof(resp));
    req.Opcode     = Opcode;
    req.BatteryId  = 0U;
    req.PropertyId = PropId;
    req.Value      = Value;

    status = WdfIoTargetCreate(Device, WDF_NO_OBJECT_ATTRIBUTES, &target);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    RtlInitUnicodeString(&uPath, L"\\DosDevices\\Global\\QCOMBATTMGR");
    WDF_IO_TARGET_OPEN_PARAMS_INIT_OPEN_BY_NAME(&openParams, &uPath, GENERIC_READ | GENERIC_WRITE);
    openParams.ShareAccess = FILE_SHARE_READ | FILE_SHARE_WRITE;
    status = WdfIoTargetOpen(target, &openParams);
    if (!NT_SUCCESS(status)) {
        RtlInitUnicodeString(&uPath, L"\\DosDevices\\QCOMBATTMGR");
        WDF_IO_TARGET_OPEN_PARAMS_INIT_OPEN_BY_NAME(&openParams, &uPath, GENERIC_READ | GENERIC_WRITE);
        openParams.ShareAccess = FILE_SHARE_READ | FILE_SHARE_WRITE;
        status = WdfIoTargetOpen(target, &openParams);
    }

    if (NT_SUCCESS(status)) {
        WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&inDesc, &req, sizeof(req));
        WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&outDesc, &resp, sizeof(resp));
        WDF_REQUEST_SEND_OPTIONS_INIT(&opts, WDF_REQUEST_SEND_OPTION_TIMEOUT);
        WDF_REQUEST_SEND_OPTIONS_SET_TIMEOUT(&opts, WDF_REL_TIMEOUT_IN_MS(500));
        status = WdfIoTargetSendIoctlSynchronously(
            target, NULL, IOCTL_NP05J_PMIC_BC_RAW, &inDesc, &outDesc, &opts, &bytes);
        if (NT_SUCCESS(status)) {
            if (bytes < sizeof(resp)) {
                status = STATUS_INFO_LENGTH_MISMATCH;
            } else if (resp.RetCode != 0U) {
                status = STATUS_UNSUCCESSFUL;
            } else if (OutValue != NULL) {
                *OutValue = resp.Value;
            }
        }
        WdfIoTargetClose(target);
    }

    WdfObjectDelete(target);
    return status;
}

static NTSTATUS SendPmicBcRaw(
    _In_      PCHARGE_CTX Ctx,
    _In_      ULONG       Opcode,
    _In_      ULONG       PropId,
    _In_      ULONG       Value,
    _Out_opt_ PULONG      OutValue
    )
{
    if (Ctx == NULL || Ctx->Device == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    if (Ctx->BattMgrTarget != NULL && Ctx->BattMgrTargetOpen &&
        InterlockedCompareExchange(&Ctx->InD3, 0, 0) == 0 &&
        KeGetCurrentIrql() == PASSIVE_LEVEL) {
        NP05J_PMIC_BC_RAW_REQ req;
        NP05J_PMIC_BC_RAW_RESP resp;
        WDF_MEMORY_DESCRIPTOR inDesc, outDesc;
        WDF_REQUEST_SEND_OPTIONS opts;
        ULONG_PTR bytes = 0;
        NTSTATUS st;

        RtlZeroMemory(&req, sizeof(req));
        RtlZeroMemory(&resp, sizeof(resp));
        req.Opcode     = Opcode;
        req.BatteryId  = 0U;
        req.PropertyId = PropId;
        req.Value      = Value;
        WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&inDesc, &req, sizeof(req));
        WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&outDesc, &resp, sizeof(resp));
        WDF_REQUEST_SEND_OPTIONS_INIT(&opts, WDF_REQUEST_SEND_OPTION_TIMEOUT);
        WDF_REQUEST_SEND_OPTIONS_SET_TIMEOUT(&opts, WDF_REL_TIMEOUT_IN_MS(500));
        st = WdfIoTargetSendIoctlSynchronously(
            Ctx->BattMgrTarget, NULL, IOCTL_NP05J_PMIC_BC_RAW, &inDesc, &outDesc, &opts, &bytes);
        if (NT_SUCCESS(st)) {
            if (bytes < sizeof(resp)) {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            if (resp.RetCode != 0U) {
                return STATUS_UNSUCCESSFUL;
            }
            if (OutValue != NULL) {
                *OutValue = resp.Value;
            }
            return STATUS_SUCCESS;
        }
    }
    return SendPmicBcRawForDevice(Ctx->Device, Opcode, PropId, Value, OutValue);
}

static int ScbHalSetChargeDisable(void *Ctx, bool DisableCharging) {
    UNREFERENCED_PARAMETER(Ctx);
    UNREFERENCED_PARAMETER(DisableCharging);
    return 0;
}

static int ScbHalSetSuspendInput(void *Ctx, bool SuspendInput) {
    UNREFERENCED_PARAMETER(Ctx);
    UNREFERENCED_PARAMETER(SuspendInput);
    return 0;
}

static int ScbHalSetIclMa(void *Ctx, uint32_t Ma) {
    PCHARGE_CTX c = (PCHARGE_CTX)Ctx;
    ULONG uaVal;
    NTSTATUS st;

    if (c == NULL || c->Device == NULL || KeGetCurrentIrql() != PASSIVE_LEVEL ||
        InterlockedCompareExchange(&c->InD3, 0, 0) != 0) {
        return 0;
    }
    if (c->LastAppliedIclMa == Ma) {
        return 0;
    }

    if (Ma == 0U || Ma >= NP05J_MAX_FCC_MA) {
        uaVal = 0xFFFFFFFFU;
    } else {
        ULONGLONG rawUa = (ULONGLONG)Ma * 1000ULL;
        uaVal = (rawUa < 49000ULL) ? 49000U : (ULONG)rawUa;
        if (uaVal <= 2000U) {
            uaVal = 49000U;
        }
    }

    st = SendPmicBcRaw(c, NP05J_BC_OP_USB_STATUS_SET, NP05J_BC_USB_INPUT_CURR_LIMIT, uaVal, NULL);
    if (NT_SUCCESS(st)) {
        c->LastAppliedIclMa = Ma;
        return 0;
    }
    return -1;
}

static void ScbHalNotifyBclCritical(void *Ctx, bool Critical) {
    PCHARGE_CTX c = (PCHARGE_CTX)Ctx;
    if (c != NULL && c->BclEventCbObj != NULL && KeGetCurrentIrql() <= DISPATCH_LEVEL) {
        ExNotifyCallback(c->BclEventCbObj, (PVOID)(ULONG_PTR)(Critical ? 1U : 0U), NULL);
    }
}

static VOID ChargeThermalBypassCallback(
    _In_opt_ PVOID CallbackContext,
    _In_opt_ PVOID Argument1,
    _In_opt_ PVOID Argument2
    )
{
    PCHARGE_CTX ctx = (PCHARGE_CTX)CallbackContext;
    const NP05J_THERMAL_BYPASS_MSG *msg = (const NP05J_THERMAL_BYPASS_MSG *)Argument1;
    UNREFERENCED_PARAMETER(Argument2);
    if (ctx != NULL && msg != NULL && msg->Version == 1U) {
        InterlockedExchange(&ctx->ThermalBypassRequested, (msg->ChargeBypassRecommended != 0U) ? 1L : 0L);
        InterlockedExchange(&ctx->LastThermalSkinDeciC, msg->SkinDeciC);
    }
}

static NTSTATUS SendIoctlToNamedDevice(
    _In_ PCHARGE_CTX Ctx,
    _In_ PCWSTR DevicePath,
    _In_ ULONG IoctlCode,
    _In_reads_bytes_(InLen) PVOID InBuf,
    _In_ ULONG InLen
    )
{
    WDFIOTARGET target = NULL;
    WDF_IO_TARGET_OPEN_PARAMS openParams;
    WDF_MEMORY_DESCRIPTOR inDesc;
    WDF_REQUEST_SEND_OPTIONS opts;
    UNICODE_STRING uPath;
    NTSTATUS status;

    status = WdfIoTargetCreate(Ctx->Device, WDF_NO_OBJECT_ATTRIBUTES, &target);
    if (!NT_SUCCESS(status)) return status;

    RtlInitUnicodeString(&uPath, DevicePath);
    WDF_IO_TARGET_OPEN_PARAMS_INIT_OPEN_BY_NAME(&openParams, &uPath, GENERIC_READ | GENERIC_WRITE);
    openParams.ShareAccess = FILE_SHARE_READ | FILE_SHARE_WRITE;

    status = WdfIoTargetOpen(target, &openParams);
    if (NT_SUCCESS(status)) {
        WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&inDesc, InBuf, InLen);
        WDF_REQUEST_SEND_OPTIONS_INIT(&opts, WDF_REQUEST_SEND_OPTION_TIMEOUT);
        WDF_REQUEST_SEND_OPTIONS_SET_TIMEOUT(&opts, WDF_REL_TIMEOUT_IN_MS(500));
        status = WdfIoTargetSendIoctlSynchronously(target, NULL, IoctlCode, &inDesc, NULL, &opts, NULL);
        WdfIoTargetClose(target);
    }
    WdfObjectDelete(target);
    return status;
}

static NTSTATUS ApplyChargeBypass(_In_ PCHARGE_CTX Ctx, _In_ BOOLEAN Enable)
{
    QCOM_CHARGE_LIMIT_REQ limReq;
    ULONG fccUa;
    ULONG targetSoc;
    NTSTATUS t1, t2;

    /* Real Charge Separation via IOCTL_NP05J_PMIC_BC_RAW -> BATT_FCC_USER (0x1E): 0 = bypass */
    if (Enable) {
        fccUa = 0U;
    } else if (Ctx->State.MaxCurrentMa > 0U && Ctx->State.MaxCurrentMa < NP05J_MAX_FCC_MA) {
        fccUa = Ctx->State.MaxCurrentMa * 1000U;
    } else {
        fccUa = 0xFFFFFFFFU;
    }
    t2 = SendPmicBcRaw(Ctx, NP05J_BC_OP_BATTERY_STATUS_SET, NP05J_BC_PROP_FCC_USER, fccUa, NULL);

    /* Preserve any active LimitPercent < 100 on 0x80092044 (TargetSoc strictly clamped 55..100) */
    targetSoc = (Ctx->State.LimitPercent < 55U) ? 55U :
                ((Ctx->State.LimitPercent > 100U) ? 100U : Ctx->State.LimitPercent);
    limReq.Enable    = (Ctx->State.LimitPercent < 100U) ? 1U : 0U;
    limReq.TargetSoc = limReq.Enable ? targetSoc : 100U;
    limReq.DeltaSoc  = 5U;
    t1 = SendIoctlToNamedDevice(Ctx, L"\\DosDevices\\Global\\QCOMBATTMGR",
        QCOM_BATT_IOCTL_CHARGE_LIMIT, &limReq, sizeof(limReq));

    Ctx->State.LastTier1Status = t1;
    Ctx->State.LastTier2Status = t2;
    Ctx->State.ApplyCount++;

    if (NT_SUCCESS(t2)) {
        Ctx->State.BypassEnabled = Enable ? 1U : 0U;
        Ctx->State.ActiveTier    = 2U;
        return STATUS_SUCCESS;
    }
    /* Do NOT falsely report BypassEnabled when Tier-2 FCC_USER write failed! */
    Ctx->State.ActiveTier = NT_SUCCESS(t1) ? 1U : 0U;
    return t2;
}

static NTSTATUS ApplyChargeLimit(_In_ PCHARGE_CTX Ctx, _In_ ULONG Pct, _In_ ULONG MaxMa)
{
    ULONG thermalMaxMa = gNp05jThermalMitigationUa[0] / 1000U;
    ULONG targetSoc;
    QCOM_CHARGE_LIMIT_REQ limReq;
    NTSTATUS t1, t2 = STATUS_SUCCESS;

    if (Pct < 50U) Pct = 50U;
    if (Pct > 100U) Pct = 100U;
    if (MaxMa > 0U && MaxMa < 500U) MaxMa = 500U;
    if (MaxMa > thermalMaxMa) MaxMa = thermalMaxMa;

    targetSoc        = (Pct < 55U) ? 55U : Pct;
    limReq.Enable    = (Pct < 100U) ? 1U : 0U;
    limReq.TargetSoc = limReq.Enable ? targetSoc : 100U;
    limReq.DeltaSoc  = 5U;
    t1 = SendIoctlToNamedDevice(Ctx, L"\\DosDevices\\Global\\QCOMBATTMGR",
        QCOM_BATT_IOCTL_CHARGE_LIMIT, &limReq, sizeof(limReq));

    /* Sync ADSP CHG_CTRL_EN (0x18) and verify END_THR (0x1A) / START_THR (0x19) via 0x80092048 */
    t2 = SendPmicBcRaw(
        Ctx, NP05J_BC_OP_BATTERY_STATUS_SET, NP05J_BC_PROP_CHG_CTRL_EN,
        (Pct < 100U) ? 1U : 0U, NULL);
    if (NT_SUCCESS(t2) || NT_SUCCESS(t1)) {
        (VOID)SendPmicBcRaw(Ctx, NP05J_BC_OP_BATTERY_STATUS_GET, NP05J_BC_PROP_CHG_CTRL_START, 0U, &Ctx->LastReadStartThr);
        (VOID)SendPmicBcRaw(Ctx, NP05J_BC_OP_BATTERY_STATUS_GET, NP05J_BC_PROP_CHG_CTRL_END, 0U, &Ctx->LastReadEndThr);
    }

    if (MaxMa > 0U && !Ctx->State.BypassEnabled) {
        ULONG fccUa = (MaxMa >= NP05J_MAX_FCC_MA) ? 0xFFFFFFFFU : (MaxMa * 1000U);
        (VOID)SendPmicBcRaw(Ctx, NP05J_BC_OP_BATTERY_STATUS_SET, NP05J_BC_PROP_FCC_USER, fccUa, NULL);
        (VOID)ScbHalSetIclMa(Ctx, (MaxMa >= NP05J_MAX_FCC_MA) ? 0U : MaxMa);
    }

    Ctx->State.LastTier1Status = t1;
    Ctx->State.LastTier2Status = t2;
    Ctx->State.ApplyCount++;

    if (NT_SUCCESS(t1)) {
        Ctx->State.LimitPercent = Pct;
        if (MaxMa >= NP05J_MAX_FCC_MA) Ctx->State.MaxCurrentMa = 0U;
        else if (MaxMa > 0U) Ctx->State.MaxCurrentMa = MaxMa;
        Ctx->State.ActiveTier   = 1U;
        return STATUS_SUCCESS;
    }
    if (NT_SUCCESS(t2)) {
        Ctx->State.LimitPercent = Pct;
        if (MaxMa >= NP05J_MAX_FCC_MA) Ctx->State.MaxCurrentMa = 0U;
        else if (MaxMa > 0U) Ctx->State.MaxCurrentMa = MaxMa;
        Ctx->State.ActiveTier   = 2U;
        return STATUS_SUCCESS;
    }
    Ctx->State.ActiveTier = 0U;
    return t1;
}

static VOID CloseCachedBattMgrTarget(_Inout_ PCHARGE_CTX Ctx)
{
    if (Ctx->BattMgrTarget != NULL) {
        if (Ctx->BattMgrTargetOpen) {
            WdfIoTargetClose(Ctx->BattMgrTarget);
            Ctx->BattMgrTargetOpen = FALSE;
        }
        WdfObjectDelete(Ctx->BattMgrTarget);
        Ctx->BattMgrTarget = NULL;
    }
}

static NTSTATUS QueryBatterySocFromBattMgr(
    _In_  PCHARGE_CTX Ctx,
    _Out_ PULONG      SocOut,
    _Out_ LONG       *RateUwOut,
    _Out_ BOOLEAN    *BclCritOut,
    _Out_ BOOLEAN    *OnlineOut
    )
{
    WDF_IO_TARGET_OPEN_PARAMS openParams;
    WDF_MEMORY_DESCRIPTOR inDesc, outDesc;
    WDF_REQUEST_SEND_OPTIONS opts;
    UNICODE_STRING uPath;
    ULONG tag = Ctx->CachedBattTag;
    ULONG stIn[3] = { 0U, 0U, 0U };
    ULONG stOut[5];
    NTSTATUS status;
    ULONG_PTR bytes = 0;

    *SocOut     = 0U;
    *RateUwOut  = 0L;
    *BclCritOut = FALSE;
    *OnlineOut  = FALSE;
    if (InterlockedCompareExchange(&Ctx->InD3, 0, 0) != 0) {
        return STATUS_DEVICE_POWERED_OFF;
    }

    if (Ctx->BattMgrTarget == NULL || !Ctx->BattMgrTargetOpen) {
        CloseCachedBattMgrTarget(Ctx);
        status = WdfIoTargetCreate(Ctx->Device, WDF_NO_OBJECT_ATTRIBUTES, &Ctx->BattMgrTarget);
        if (!NT_SUCCESS(status)) {
            Ctx->BattMgrTarget = NULL;
            return status;
        }
        RtlInitUnicodeString(&uPath, L"\\DosDevices\\Global\\QCOMBATTMGR");
        WDF_IO_TARGET_OPEN_PARAMS_INIT_OPEN_BY_NAME(&openParams, &uPath, GENERIC_READ | GENERIC_WRITE);
        openParams.ShareAccess = FILE_SHARE_READ | FILE_SHARE_WRITE;
        status = WdfIoTargetOpen(Ctx->BattMgrTarget, &openParams);
        if (!NT_SUCCESS(status)) {
            CloseCachedBattMgrTarget(Ctx);
            return status;
        }
        Ctx->BattMgrTargetOpen = TRUE;
    }

    {
        WDFIOTARGET target = Ctx->BattMgrTarget;

        /* 1. Resolve battery tag if missing */
        if (tag == 0U) {
            ULONG newTag = 0U;
            WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&outDesc, &newTag, sizeof(newTag));
            WDF_REQUEST_SEND_OPTIONS_INIT(&opts, WDF_REQUEST_SEND_OPTION_TIMEOUT);
            WDF_REQUEST_SEND_OPTIONS_SET_TIMEOUT(&opts, WDF_REL_TIMEOUT_IN_MS(250));
            if (NT_SUCCESS(WdfIoTargetSendIoctlSynchronously(
                    target, NULL, QCOM_BATT_IOCTL_GET_TAG, NULL, &outDesc, &opts, &bytes)) &&
                newTag != 0U) {
                tag = newTag;
                Ctx->CachedBattTag = newTag;
            }
        }

        /* 2. Query FullChargedCapacity (mWh at ULONG offset [4]) if missing */
        if (Ctx->CachedFullCapMwh == 0U) {
            PVOID qBuf = ExAllocatePool2(POOL_FLAG_NON_PAGED, 512, 'BCPN');
            if (qBuf != NULL) {
                ULONG qIn[3] = { tag, 0U, 0U };
                RtlZeroMemory(qBuf, 512);
                bytes = 0;
                WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&inDesc, qIn, sizeof(qIn));
                WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&outDesc, qBuf, 512);
                WDF_REQUEST_SEND_OPTIONS_INIT(&opts, WDF_REQUEST_SEND_OPTION_TIMEOUT);
                WDF_REQUEST_SEND_OPTIONS_SET_TIMEOUT(&opts, WDF_REL_TIMEOUT_IN_MS(250));
                if (NT_SUCCESS(WdfIoTargetSendIoctlSynchronously(
                        target, NULL, QCOM_BATT_IOCTL_QUERY_INFO, &inDesc, &outDesc, &opts, &bytes)) &&
                    bytes >= 20U) {
                    ULONG fc = ((ULONG *)qBuf)[4];
                    if (fc > 0U && fc != 0xFFFFFFFFU) {
                        Ctx->CachedFullCapMwh = fc;
                    }
                }
                ExFreePoolWithTag(qBuf, 'BCPN');
            }
        }

        /* 3. Query BatteryStatus: stOut[0]=PowerState, [1]=Cap(mWh), [2]=Voltage(mV), [3]=Rate(mW) */
        stIn[0] = tag;
        RtlZeroMemory(stOut, sizeof(stOut));
        bytes = 0;
        WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&inDesc, stIn, 4U);
        WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&outDesc, stOut, sizeof(stOut));
        WDF_REQUEST_SEND_OPTIONS_INIT(&opts, WDF_REQUEST_SEND_OPTION_TIMEOUT);
        WDF_REQUEST_SEND_OPTIONS_SET_TIMEOUT(&opts, WDF_REL_TIMEOUT_IN_MS(250));
        status = WdfIoTargetSendIoctlSynchronously(
            target, NULL, QCOM_BATT_IOCTL_GET_STATUS, &inDesc, &outDesc, &opts, &bytes);
        if (!NT_SUCCESS(status) && status != STATUS_IO_TIMEOUT && status != STATUS_INVALID_DEVICE_STATE) {
            bytes = 0;
            WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&inDesc, stIn, sizeof(stIn));
            WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&outDesc, stOut, sizeof(stOut));
            status = WdfIoTargetSendIoctlSynchronously(
                target, NULL, QCOM_BATT_IOCTL_GET_STATUS, &inDesc, &outDesc, &opts, &bytes);
        }

        if (NT_SUCCESS(status) && bytes >= 16U) {
            ULONG capMwh = stOut[1];
            ULONG rawRate = stOut[3];
            LONG  rateMw = (LONG)rawRate;
            if (rawRate != 0xFFFFFFFFU && rawRate != 0x80000000U &&
                rateMw > -2000000L && rateMw < 2000000L) {
                *RateUwOut = rateMw * 1000L;
            }
            *OnlineOut = ((stOut[0] & 0x00000001U) != 0U) ? TRUE : FALSE;
            if ((stOut[0] & 0x00000008U) != 0U ||
                (stOut[2] > 0U && stOut[2] < NP05J_SHUTDOWN_VOLT_MV)) {
                *BclCritOut = TRUE;
            }
            if (capMwh != 0xFFFFFFFFU && Ctx->CachedFullCapMwh > 0U) {
                ULONGLONG num = ((ULONGLONG)capMwh * 100ULL) + ((ULONGLONG)Ctx->CachedFullCapMwh / 2ULL);
                ULONGLONG p64 = num / (ULONGLONG)Ctx->CachedFullCapMwh;
                *SocOut = (p64 > 100ULL) ? 100U : (ULONG)p64;
            } else {
                status = STATUS_DATA_ERROR;
            }
        } else {
            if (status == STATUS_NO_SUCH_DEVICE) {
                Ctx->CachedBattTag = 0U;
            }
            if (NT_SUCCESS(status)) {
                status = STATUS_DATA_ERROR;
            } else {
                /* Tear down broken target so the next 10s poll cleanly reconnects */
                CloseCachedBattMgrTarget(Ctx);
            }
        }
    }
    return status;
}

static VOID ChargePolicyWorkItemFunc(_In_ WDFWORKITEM WorkItem)
{
    PCHARGE_CTX ctx = GetChargeCtx(WdfWorkItemGetParentObject(WorkItem));
    ULONG soc = 0U;
    LONG rateUw = 0L;
    BOOLEAN bclCrit = FALSE;
    BOOLEAN online = FALSE;

    if (InterlockedCompareExchange(&ctx->InD3, 0, 0) != 0) {
        KeSetEvent(&ctx->PolicyWorkIdleEvent, IO_NO_INCREMENT, FALSE);
        InterlockedExchange(&ctx->PolicyWorkQueued, 0);
        return;
    }

    WdfWaitLockAcquire(ctx->Lock, NULL);
    if (InterlockedCompareExchange(&ctx->InD3, 0, 0) != 0 ||
        !NT_SUCCESS(QueryBatterySocFromBattMgr(ctx, &soc, &rateUw, &bclCrit, &online)) ||
        InterlockedCompareExchange(&ctx->InD3, 0, 0) != 0) {
        WdfWaitLockRelease(ctx->Lock);
        KeSetEvent(&ctx->PolicyWorkIdleEvent, IO_NO_INCREMENT, FALSE);
        InterlockedExchange(&ctx->PolicyWorkQueued, 0);
        return;
    }

    ctx->LastObservedSoc = soc;
    if (InterlockedCompareExchange(&ctx->InD3, 0, 0) == 0) {
        BOOLEAN thermReq = ctx->ThermalAutoBypassEnabled &&
                           (InterlockedCompareExchange(&ctx->ThermalBypassRequested, 0, 0) != 0);
        LONG    skinDc   = ctx->ThermalAutoBypassEnabled
                           ? InterlockedCompareExchange(&ctx->LastThermalSkinDeciC, 0, 0)
                           : 0;
        BOOLEAN prevSusp = (ctx->State.BypassEnabled != 0U);
        BOOLEAN wantBypass;
        ULONGLONG elapsedPlugSec = 0ULL;

        if (online) {
            ULONGLONG now100Ns = KeQueryInterruptTime();
            if (ctx->PlugStart100Ns == 0ULL) {
                ctx->PlugStart100Ns = now100Ns;
            }
            if (now100Ns > ctx->PlugStart100Ns) {
                elapsedPlugSec = (now100Ns - ctx->PlugStart100Ns) / 10000000ULL;
            }
        } else {
            ctx->PlugStart100Ns = 0ULL;
        }

        NpScbSetAgingPolicy(&ctx->CoreScb, ctx->AgingCap48hEnabled ? true : false, elapsedPlugSec);
        NpScbSetThermalBypass(&ctx->CoreScb, thermReq ? true : false);
        NpScbSetUserBypass(&ctx->CoreScb, ctx->ManualBypassRequested ? true : false);
        (VOID)NpScbEvaluate(&ctx->CoreScb, soc, (int32_t)rateUw, (int32_t)skinDc, bclCrit ? true : false);

        wantBypass = ctx->CoreScb.EffectiveSuspended ? TRUE : FALSE;
        ctx->LimitBypassActive = ctx->CoreScb.SocHystHold ? TRUE : FALSE;
        if (wantBypass != prevSusp) {
            (VOID)ApplyChargeBypass(ctx, wantBypass);
            ctx->StartupSyncDone = TRUE;
        } else if (!ctx->StartupSyncDone) {
            /* One-time startup recovery: release any stale ADSP FCC_USER=0 or 3A ICL clamp
             * left over from a previous session / driver reload so 50W PPS resumes immediately. */
            if (!wantBypass && ctx->State.MaxCurrentMa == 0U && !ctx->CoreScb.BclCritical) {
                ULONG curFcc = 0xFFFFFFFFU;
                ULONG curIcl = 0xFFFFFFFFU;
                if (NT_SUCCESS(SendPmicBcRaw(ctx, NP05J_BC_OP_BATTERY_STATUS_GET, NP05J_BC_PROP_FCC_USER, 0U, &curFcc)) &&
                    curFcc == 0U) {
                    (VOID)ApplyChargeBypass(ctx, FALSE);
                }
                if (NT_SUCCESS(SendPmicBcRaw(ctx, NP05J_BC_OP_USB_STATUS_GET, NP05J_BC_USB_INPUT_CURR_LIMIT, 0U, &curIcl)) &&
                    curIcl > 0U && curIcl < 5000000U) {
                    (VOID)ScbHalSetIclMa(ctx, 0U);
                }
            }
            ctx->StartupSyncDone = TRUE;
        }
    }
    WdfWaitLockRelease(ctx->Lock);
    KeSetEvent(&ctx->PolicyWorkIdleEvent, IO_NO_INCREMENT, FALSE);
    InterlockedExchange(&ctx->PolicyWorkQueued, 0);
}

static VOID ScreenNotifyWorkItemFunc(_In_ WDFWORKITEM WorkItem)
{
    PCHARGE_CTX ctx = GetChargeCtx(WdfWorkItemGetParentObject(WorkItem));
    for (;;) {
        while (InterlockedExchange(&ctx->ScreenNotifyDirty, 0) != 0) {
            if (InterlockedCompareExchange(&ctx->InD3, 0, 0) != 0) {
                break;
            }
            ULONG screenOn = (InterlockedCompareExchange(&ctx->PendingScreenOn, 1L, 1L) != 0) ? 1U : 0U;
            (VOID)SendPmicBcRawForDevice(
                ctx->Device, NP05J_BC_OP_BATTERY_STATUS_SET, NP05J_BC_PROP_SCREEN_ON, screenOn, NULL);
        }
        KeSetEvent(&ctx->ScreenWorkIdleEvent, IO_NO_INCREMENT, FALSE);
        InterlockedExchange(&ctx->ScreenWorkQueued, 0);
        if (InterlockedCompareExchange(&ctx->InD3, 0, 0) == 0 &&
            InterlockedCompareExchange(&ctx->ScreenNotifyDirty, 0, 0) != 0 &&
            InterlockedCompareExchange(&ctx->ScreenWorkQueued, 1, 0) == 0) {
            KeClearEvent(&ctx->ScreenWorkIdleEvent);
            continue;
        }
        return;
    }
}

static NTSTATUS ChargeDisplayPowerCallback(
    _In_ LPCGUID SettingGuid,
    _In_reads_bytes_(ValueLength) PVOID Value,
    _In_ ULONG ValueLength,
    _Inout_opt_ PVOID Context
    )
{
    PCHARGE_CTX ctx = (PCHARGE_CTX)Context;
    if (ctx != NULL && Value != NULL && ValueLength >= sizeof(ULONG) &&
        RtlCompareMemory(SettingGuid, &NP05J_GUID_CONSOLE_DISPLAY_STATE, sizeof(GUID)) == sizeof(GUID)) {
        ULONG val = *(const ULONG *)Value;
        LONG offVal = (val == 0U) ? 1L : 0L;
        LONG screenOn = (val == 0U) ? 0L : 1L;
        LONG prev = InterlockedExchange(&ctx->DisplayOff, offVal);
        InterlockedExchange(&ctx->PendingScreenOn, screenOn);
        if (offVal != prev) {
            InterlockedExchange(&ctx->ScreenNotifyDirty, 1);
            if (ctx->ScreenNotifyWorkItem != NULL &&
                InterlockedCompareExchange(&ctx->InD3, 0, 0) == 0 &&
                InterlockedCompareExchange(&ctx->ScreenWorkQueued, 1, 0) == 0) {
                KeClearEvent(&ctx->ScreenWorkIdleEvent);
                WdfWorkItemEnqueue(ctx->ScreenNotifyWorkItem);
            }
        }
    }
    return STATUS_SUCCESS;
}

static VOID ChargePolicyTimerFunc(_In_ WDFTIMER Timer)
{
    PCHARGE_CTX ctx = GetChargeCtx(WdfTimerGetParentObject(Timer));
    if (InterlockedCompareExchange(&ctx->InD3, 0, 0) != 0 || ctx->PolicyWorkItem == NULL) {
        return;
    }
    if (InterlockedCompareExchange(&ctx->DisplayOff, 0, 0) != 0) {
        ULONG modDiv = (ctx->State.LimitPercent < 100U || ctx->State.BypassEnabled != 0U) ? 3U : 6U;
        ctx->StandbySkipCounter++;
        if (ctx->StandbySkipCounter < modDiv) {
            return;
        }
        ctx->StandbySkipCounter = 0U;
    } else {
        ctx->StandbySkipCounter = 0U;
    }
    if (InterlockedCompareExchange(&ctx->PolicyWorkQueued, 1, 0) == 0) {
        KeClearEvent(&ctx->PolicyWorkIdleEvent);
        WdfWorkItemEnqueue(ctx->PolicyWorkItem);
    }
}

static NTSTATUS SendPmicGlinkShutdownNotify(_In_ WDFDEVICE Device)
{
    return SendPmicBcRawForDevice(Device, NP05J_BC_OP_SHUTDOWN_NOTIFY, 0U, 0U, NULL);
}

static NTSTATUS ChargeEvtShutdownPreprocess(_In_ WDFDEVICE Device, _Inout_ PIRP Irp)
{
    PCHARGE_CTX ctx = GetChargeCtx(Device);
    if (ctx != NULL) {
        InterlockedExchange(&ctx->InD3, 1);
        if (ctx->PolicyTimer != NULL) {
            (VOID)WdfTimerStop(ctx->PolicyTimer, TRUE);
        }
        if (InterlockedCompareExchange(&ctx->ShutdownBypassDone, 0, 0) == 0 && ctx->Lock != NULL) {
            LONGLONG lockTimeout = WDF_REL_TIMEOUT_IN_MS(300);
            if (KeGetCurrentIrql() == PASSIVE_LEVEL) {
                LARGE_INTEGER idleWait;
                idleWait.QuadPart = -3000000LL; /* Give in-flight PolicyWorkItem up to 300 ms to release Lock */
                (VOID)KeWaitForSingleObject(&ctx->PolicyWorkIdleEvent, Executive, KernelMode, FALSE, &idleWait);
            }
            if (WdfWaitLockAcquire(ctx->Lock, &lockTimeout) == STATUS_SUCCESS) {
                if (InterlockedCompareExchange(&ctx->ShutdownBypassDone, 0, 0) == 0) {
                    BOOLEAN restoredOk = TRUE;
                    if (ctx->State.BypassEnabled || ctx->LimitBypassActive) {
                        ctx->LimitBypassActive = FALSE;
                        NpScbSetUserBypass(&ctx->CoreScb, false);
                        NpScbSetThermalBypass(&ctx->CoreScb, false);
                        restoredOk = NT_SUCCESS(ApplyChargeBypass(ctx, FALSE));
                    }
                    if (restoredOk) {
                        InterlockedExchange(&ctx->ShutdownBypassDone, 1);
                    }
                }
                CloseCachedBattMgrTarget(ctx);
                WdfWaitLockRelease(ctx->Lock);
            }
        }
        if (InterlockedExchange(&ctx->ShutdownNotifySent, 1) == 0) {
            (VOID)SendPmicGlinkShutdownNotify(Device);
            if (KeGetCurrentIrql() == PASSIVE_LEVEL) {
                LARGE_INTEGER wait100ms;
                wait100ms.QuadPart = -100LL * 10000LL;
                KeDelayExecutionThread(KernelMode, FALSE, &wait100ms);
            }
        }
    }
    IoSkipCurrentIrpStackLocation(Irp);
    return WdfDeviceWdmDispatchPreprocessedIrp(Device, Irp);
}

static NTSTATUS ChargeEvtD0Entry(_In_ WDFDEVICE Device, _In_ WDF_POWER_DEVICE_STATE PreviousState)
{
    PCHARGE_CTX ctx = GetChargeCtx(Device);
    UNREFERENCED_PARAMETER(PreviousState);
    InterlockedExchange(&ctx->ShutdownBypassDone, 0);
    InterlockedExchange(&ctx->ShutdownNotifySent, 0);
    ctx->StartupSyncDone = FALSE;
    ctx->LastAppliedIclMa = 0xFFFFFFFFU;
    InterlockedExchange(&ctx->InD3, 0);
    if (ctx->ScreenNotifyWorkItem != NULL &&
        InterlockedCompareExchange(&ctx->ScreenNotifyDirty, 0, 0) != 0 &&
        InterlockedCompareExchange(&ctx->ScreenWorkQueued, 1, 0) == 0) {
        KeClearEvent(&ctx->ScreenWorkIdleEvent);
        WdfWorkItemEnqueue(ctx->ScreenNotifyWorkItem);
    }
    if (ctx->PolicyTimer != NULL) {
        (VOID)WdfTimerStart(ctx->PolicyTimer, WDF_REL_TIMEOUT_IN_MS(2000));
    }
    return STATUS_SUCCESS;
}

static NTSTATUS ChargeEvtD0Exit(_In_ WDFDEVICE Device, _In_ WDF_POWER_DEVICE_STATE TargetState)
{
    PCHARGE_CTX ctx = GetChargeCtx(Device);
    InterlockedExchange(&ctx->InD3, 1);
    if (ctx->PolicyTimer != NULL) {
        (VOID)WdfTimerStop(ctx->PolicyTimer, TRUE);
    }
    if (TargetState >= WdfPowerDeviceD3Final) {
        LARGE_INTEGER timeout;
        LONGLONG lockTimeout = WDF_REL_TIMEOUT_IN_MS(300);
        timeout.QuadPart = -3000000LL; /* 300 ms max S5 wait: avoid blocking Restart if QCOMBATTMGR already exited */
        (VOID)KeWaitForSingleObject(&ctx->PolicyWorkIdleEvent, Executive, KernelMode, FALSE, &timeout);
        timeout.QuadPart = -3000000LL;
        (VOID)KeWaitForSingleObject(&ctx->ScreenWorkIdleEvent, Executive, KernelMode, FALSE, &timeout);
        if (ctx->Lock != NULL && WdfWaitLockAcquire(ctx->Lock, &lockTimeout) == STATUS_SUCCESS) {
            if (InterlockedCompareExchange(&ctx->ShutdownBypassDone, 0, 0) == 0 &&
                (ctx->State.BypassEnabled || ctx->LimitBypassActive)) {
                ctx->LimitBypassActive = FALSE;
                NpScbSetUserBypass(&ctx->CoreScb, false);
                NpScbSetThermalBypass(&ctx->CoreScb, false);
                if (NT_SUCCESS(ApplyChargeBypass(ctx, FALSE))) {
                    InterlockedExchange(&ctx->ShutdownBypassDone, 1);
                }
            }
            CloseCachedBattMgrTarget(ctx);
            WdfWaitLockRelease(ctx->Lock);
        }
    } else {
        if (ctx->PolicyWorkItem != NULL) {
            WdfWorkItemFlush(ctx->PolicyWorkItem);
        }
        if (ctx->ScreenNotifyWorkItem != NULL) {
            WdfWorkItemFlush(ctx->ScreenNotifyWorkItem);
        }
        WdfWaitLockAcquire(ctx->Lock, NULL);
        if (TargetState >= WdfPowerDeviceD3) {
            if (ctx->State.BypassEnabled || ctx->LimitBypassActive) {
                ctx->LimitBypassActive = FALSE;
                (VOID)ApplyChargeBypass(ctx, FALSE);
            }
        }
        CloseCachedBattMgrTarget(ctx);
        WdfWaitLockRelease(ctx->Lock);
    }
    return STATUS_SUCCESS;
}

static VOID ChargeEvtIoDeviceControl(
    _In_ WDFQUEUE Queue, _In_ WDFREQUEST Request,
    _In_ size_t OutputBufferLength, _In_ size_t InputBufferLength, _In_ ULONG IoControlCode
    )
{
    PCHARGE_CTX ctx = GetChargeCtx(WdfIoQueueGetDevice(Queue));
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    size_t info = 0;

    if (InterlockedCompareExchange(&ctx->InD3, 0, 0) != 0 &&
        IoControlCode != IOCTL_NP05J_CHARGE_GET_STATE) {
        WdfRequestCompleteWithInformation(Request, STATUS_DEVICE_POWERED_OFF, 0);
        return;
    }

    if (IoControlCode == IOCTL_NP05J_CHARGE_SET_BYPASS && InputBufferLength >= sizeof(NP05J_CHARGE_BYPASS_REQ)) {
        NP05J_CHARGE_BYPASS_REQ *in = NULL;
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(*in), (PVOID *)&in, NULL);
        if (NT_SUCCESS(status)) {
            WdfWaitLockAcquire(ctx->Lock, NULL);
            if (InterlockedCompareExchange(&ctx->InD3, 0, 0) != 0) {
                status = STATUS_DEVICE_POWERED_OFF;
            } else {
                ctx->ManualBypassRequested = (in->BypassEnable != 0U);
                NpScbSetUserBypass(&ctx->CoreScb, ctx->ManualBypassRequested ? true : false);
                if (!ctx->ManualBypassRequested) {
                    ctx->LimitBypassActive = FALSE;
                }
                status = ApplyChargeBypass(ctx, ctx->ManualBypassRequested);
            }
            WdfWaitLockRelease(ctx->Lock);
        }
    } else if (IoControlCode == IOCTL_NP05J_CHARGE_SET_LIMIT && InputBufferLength >= sizeof(NP05J_CHARGE_LIMIT_REQ)) {
        NP05J_CHARGE_LIMIT_REQ *in = NULL;
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(*in), (PVOID *)&in, NULL);
        if (NT_SUCCESS(status)) {
            /* Normalize LimitPercent (50..100) and MaxCurrentMa (0 or 500..13000) once for both CoreScb and ADSP */
            ULONG normPct = in->LimitPercent;
            ULONG normMaxMa = in->MaxCurrentMa;
            if (normPct < 50U) normPct = 50U;
            if (normPct > 100U) normPct = 100U;
            if (normMaxMa > NP05J_MAX_FCC_MA) normMaxMa = NP05J_MAX_FCC_MA;
            else if (normMaxMa > 0U && normMaxMa < 500U) normMaxMa = 500U;

            WdfWaitLockAcquire(ctx->Lock, NULL);
            if (InterlockedCompareExchange(&ctx->InD3, 0, 0) != 0) {
                status = STATUS_DEVICE_POWERED_OFF;
            } else {
                NpScbSetLimit(&ctx->CoreScb, normPct, (normMaxMa > 0U) ? normMaxMa : ctx->CoreScb.MaxCurrentMa);
                status = ApplyChargeLimit(ctx, normPct, normMaxMa);
                if (normPct >= 100U && ctx->LimitBypassActive && !ctx->ManualBypassRequested) {
                    ctx->LimitBypassActive = FALSE;
                    (VOID)ApplyChargeBypass(ctx, FALSE);
                }
            }
            WdfWaitLockRelease(ctx->Lock);
        }
    } else if (IoControlCode == IOCTL_NP05J_CHARGE_GET_STATE && OutputBufferLength >= sizeof(NP05J_CHARGE_STATE)) {
        NP05J_CHARGE_STATE *out = NULL;
        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), (PVOID *)&out, NULL);
        if (NT_SUCCESS(status)) {
            WdfWaitLockAcquire(ctx->Lock, NULL);
            *out = ctx->State;
            WdfWaitLockRelease(ctx->Lock);
            info = sizeof(*out);
        }
    }

    WdfRequestCompleteWithInformation(Request, status, info);
}

static VOID ChargeEvtDeviceCleanup(_In_ WDFOBJECT DeviceObj)
{
    PCHARGE_CTX ctx = GetChargeCtx((WDFDEVICE)DeviceObj);
    if (ctx != NULL) {
        CloseCachedBattMgrTarget(ctx);
        if (ctx->ThermalBypassCbReg != NULL) {
            ExUnregisterCallback(ctx->ThermalBypassCbReg);
            ctx->ThermalBypassCbReg = NULL;
        }
        if (ctx->ThermalBypassCbObj != NULL) {
            ObDereferenceObject(ctx->ThermalBypassCbObj);
            ctx->ThermalBypassCbObj = NULL;
        }
        if (ctx->BclEventCbObj != NULL) {
            ObDereferenceObject(ctx->BclEventCbObj);
            ctx->BclEventCbObj = NULL;
        }
        if (ctx->ShutdownNotifRegistered) {
            ctx->ShutdownNotifRegistered = FALSE;
            IoUnregisterShutdownNotification(WdfDeviceWdmGetDeviceObject((WDFDEVICE)DeviceObj));
        }
        if (ctx->DisplayPowerCbReg != NULL) {
            (VOID)PoUnregisterPowerSettingCallback(ctx->DisplayPowerCbReg);
            ctx->DisplayPowerCbReg = NULL;
        }
    }
}

static NTSTATUS ChargeEvtPrepareHardware(
    _In_ WDFDEVICE Device,
    _In_ WDFCMRESLIST ResourcesRaw,
    _In_ WDFCMRESLIST ResourcesTranslated
    )
{
    PCHARGE_CTX ctx = GetChargeCtx(Device);
    UNREFERENCED_PARAMETER(ResourcesRaw);
    UNREFERENCED_PARAMETER(ResourcesTranslated);

    /* Symmetrically register callbacks here (unregistered in ChargeEvtReleaseHardware)
     * so PnP stop/rebalance never permanently drops thermal-bypass or display-power updates. */
    if (ctx->ThermalBypassCbObj != NULL && ctx->ThermalBypassCbReg == NULL) {
        ctx->ThermalBypassCbReg = ExRegisterCallback(
            ctx->ThermalBypassCbObj, ChargeThermalBypassCallback, ctx);
    }
    if (ctx->DisplayPowerCbReg == NULL) {
        (VOID)PoRegisterPowerSettingCallback(
            WdfDeviceWdmGetDeviceObject(Device),
            &NP05J_GUID_CONSOLE_DISPLAY_STATE,
            ChargeDisplayPowerCallback,
            ctx,
            &ctx->DisplayPowerCbReg
        );
    }
    return STATUS_SUCCESS;
}

static NTSTATUS ChargeEvtReleaseHardware(_In_ WDFDEVICE Device, _In_ WDFCMRESLIST ResourcesTranslated)
{
    PCHARGE_CTX ctx = GetChargeCtx(Device);
    UNREFERENCED_PARAMETER(ResourcesTranslated);
    InterlockedExchange(&ctx->InD3, 1);
    if (ctx->DisplayPowerCbReg != NULL) {
        (VOID)PoUnregisterPowerSettingCallback(ctx->DisplayPowerCbReg);
        ctx->DisplayPowerCbReg = NULL;
    }
    if (ctx->ThermalBypassCbReg != NULL) {
        ExUnregisterCallback(ctx->ThermalBypassCbReg);
        ctx->ThermalBypassCbReg = NULL;
    }
    if (ctx->PolicyTimer != NULL) {
        (VOID)WdfTimerStop(ctx->PolicyTimer, TRUE);
    }
    if (ctx->PolicyWorkItem != NULL) {
        WdfWorkItemFlush(ctx->PolicyWorkItem);
    }
    if (ctx->ScreenNotifyWorkItem != NULL) {
        WdfWorkItemFlush(ctx->ScreenNotifyWorkItem);
    }
    if (ctx->Lock != NULL) {
        WdfWaitLockAcquire(ctx->Lock, NULL);
        CloseCachedBattMgrTarget(ctx);
        WdfWaitLockRelease(ctx->Lock);
    }
    return STATUS_SUCCESS;
}

static NTSTATUS ChargeEvtDeviceAdd(_In_ WDFDRIVER Driver, _Inout_ PWDFDEVICE_INIT DeviceInit)
{
    WDF_PNPPOWER_EVENT_CALLBACKS pnpCallbacks;
    WDF_OBJECT_ATTRIBUTES attrs;
    WDF_OBJECT_ATTRIBUTES qAttrs;
    WDF_IO_QUEUE_CONFIG qCfg;
    WDFDEVICE device;
    PCHARGE_CTX ctx;
    NTSTATUS status;
    UNICODE_STRING symLink;
    UNICODE_STRING cbName;
    OBJECT_ATTRIBUTES oa;

    UNREFERENCED_PARAMETER(Driver);

    /* PnP FDO remains unnamed; device stack SDDL is applied via INF [DDInstall.HW] HKR,,Security */
    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&pnpCallbacks);
    pnpCallbacks.EvtDevicePrepareHardware = ChargeEvtPrepareHardware;
    pnpCallbacks.EvtDeviceReleaseHardware = ChargeEvtReleaseHardware;
    pnpCallbacks.EvtDeviceD0Entry         = ChargeEvtD0Entry;
    pnpCallbacks.EvtDeviceD0Exit          = ChargeEvtD0Exit;
    WdfDeviceInitSetPnpPowerEventCallbacks(DeviceInit, &pnpCallbacks);

    (VOID)WdfDeviceInitAssignWdmIrpPreprocessCallback(
        DeviceInit, ChargeEvtShutdownPreprocess, IRP_MJ_SHUTDOWN, NULL, 0);

    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attrs, CHARGE_CTX);
    attrs.EvtCleanupCallback = ChargeEvtDeviceCleanup;
    status = WdfDeviceCreate(&DeviceInit, &attrs, &device);
    if (!NT_SUCCESS(status)) return status;

    ctx = GetChargeCtx(device);
    ctx->Device                   = device;
    ctx->State.LimitPercent       = 100U;
    ctx->LastAppliedIclMa         = 0xFFFFFFFFU;
    ctx->ThermalAutoBypassEnabled = TRUE;
    InterlockedExchange(&ctx->InD3, 1); /* Stay in D3 until EvtDeviceD0Entry completes */
    KeInitializeEvent(&ctx->PolicyWorkIdleEvent, NotificationEvent, TRUE);
    KeInitializeEvent(&ctx->ScreenWorkIdleEvent, NotificationEvent, TRUE);
    if (NT_SUCCESS(IoRegisterShutdownNotification(WdfDeviceWdmGetDeviceObject(device)))) {
        ctx->ShutdownNotifRegistered = TRUE;
    }

    /* Optional registry overrides under Parameters\ (AgingCap48h, ThermalAutoBypass) */
    {
        UNICODE_STRING regPath, valName;
        OBJECT_ATTRIBUTES regOa;
        HANDLE hKey = NULL;
        RtlInitUnicodeString(&regPath,
            L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\Np05jChargeBypass\\Parameters");
        InitializeObjectAttributes(&regOa, &regPath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
        if (NT_SUCCESS(ZwOpenKey(&hKey, KEY_READ, &regOa)) && hKey != NULL) {
            UCHAR kvBuf[sizeof(KEY_VALUE_PARTIAL_INFORMATION) + sizeof(ULONG)];
            ULONG resLen = 0;
            RtlInitUnicodeString(&valName, L"AgingCap48h");
            if (NT_SUCCESS(ZwQueryValueKey(hKey, &valName, KeyValuePartialInformation, kvBuf, sizeof(kvBuf), &resLen))) {
                PKEY_VALUE_PARTIAL_INFORMATION info = (PKEY_VALUE_PARTIAL_INFORMATION)kvBuf;
                if (info->Type == REG_DWORD && info->DataLength == sizeof(ULONG)) {
                    ctx->AgingCap48hEnabled = (*(const ULONG *)info->Data != 0U) ? TRUE : FALSE;
                }
            }
            RtlInitUnicodeString(&valName, L"ThermalAutoBypass");
            resLen = 0;
            if (NT_SUCCESS(ZwQueryValueKey(hKey, &valName, KeyValuePartialInformation, kvBuf, sizeof(kvBuf), &resLen))) {
                PKEY_VALUE_PARTIAL_INFORMATION info = (PKEY_VALUE_PARTIAL_INFORMATION)kvBuf;
                if (info->Type == REG_DWORD && info->DataLength == sizeof(ULONG)) {
                    ctx->ThermalAutoBypassEnabled = (*(const ULONG *)info->Data != 0U) ? TRUE : FALSE;
                }
            }
            ZwClose(hKey);
        }
    }

    WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
    attrs.ParentObject = device;
    status = WdfWaitLockCreate(&attrs, &ctx->Lock);
    if (!NT_SUCCESS(status)) return status;

    {
        NP05J_CHARGE_HAL_OPS scbHal;
        RtlZeroMemory(&scbHal, sizeof(scbHal));
        scbHal.Ctx                 = ctx;
        scbHal.SetChargeDisable    = ScbHalSetChargeDisable;
        scbHal.SetSuspendInput     = ScbHalSetSuspendInput;
        scbHal.SetInputCurrentLimit = ScbHalSetIclMa;
        scbHal.NotifyBclCritical   = ScbHalNotifyBclCritical;
        NpScbInit(&ctx->CoreScb, &scbHal);
    }

    RtlInitUnicodeString(&cbName, L"\\Callback\\Np05jThermalChargeBypass");
    InitializeObjectAttributes(&oa, &cbName, OBJ_CASE_INSENSITIVE, NULL, NULL);
    (VOID)ExCreateCallback(&ctx->ThermalBypassCbObj, &oa, TRUE, TRUE);

    RtlInitUnicodeString(&cbName, L"\\Callback\\Np05jBclEvent");
    InitializeObjectAttributes(&oa, &cbName, OBJ_CASE_INSENSITIVE | OBJ_PERMANENT, NULL, NULL);
    (VOID)ExCreateCallback(&ctx->BclEventCbObj, &oa, TRUE, TRUE);

    {
        WDF_WORKITEM_CONFIG wiCfg;
        WDF_TIMER_CONFIG tCfg;
        WDF_WORKITEM_CONFIG_INIT(&wiCfg, ChargePolicyWorkItemFunc);
        WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
        attrs.ParentObject = device;
        status = WdfWorkItemCreate(&wiCfg, &attrs, &ctx->PolicyWorkItem);
        if (!NT_SUCCESS(status)) return status;

        WDF_WORKITEM_CONFIG_INIT(&wiCfg, ScreenNotifyWorkItemFunc);
        WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
        attrs.ParentObject = device;
        status = WdfWorkItemCreate(&wiCfg, &attrs, &ctx->ScreenNotifyWorkItem);
        if (!NT_SUCCESS(status)) return status;

        WDF_TIMER_CONFIG_INIT_PERIODIC(&tCfg, ChargePolicyTimerFunc, 10000U);
        tCfg.TolerableDelay = 1000U;
        WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
        attrs.ParentObject = device;
        status = WdfTimerCreate(&tCfg, &attrs, &ctx->PolicyTimer);
        if (!NT_SUCCESS(status)) return status;
    }

    KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
        "[Np05jChargeBypass] v3.6.2.0 (NoTransientTagReset+PostLockS5Latch+RebalanceSafeCbs+UnifiedLimitClamp): Aging48h=%u ThermAuto=%u MaxFCC=%umA Shutdown=%umV\n",
        ctx->AgingCap48hEnabled ? 1U : 0U, ctx->ThermalAutoBypassEnabled ? 1U : 0U,
        NP05J_MAX_FCC_MA, NP05J_SHUTDOWN_VOLT_MV));

    RtlInitUnicodeString(&symLink, NP05J_CHARGE_SYMLINK);
    (VOID)WdfDeviceCreateSymbolicLink(device, &symLink);

    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&qCfg, WdfIoQueueDispatchSequential);
    qCfg.PowerManaged       = WdfFalse;
    qCfg.EvtIoDeviceControl = ChargeEvtIoDeviceControl;
    WDF_OBJECT_ATTRIBUTES_INIT(&qAttrs);
    qAttrs.ExecutionLevel = WdfExecutionLevelPassive;
    return WdfIoQueueCreate(device, &qCfg, &qAttrs, WDF_NO_HANDLE);
}

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    WDF_DRIVER_CONFIG cfg;
    WDF_DRIVER_CONFIG_INIT(&cfg, ChargeEvtDeviceAdd);
    return WdfDriverCreate(DriverObject, RegistryPath, WDF_NO_OBJECT_ATTRIBUTES, &cfg, WDF_NO_HANDLE);
}
