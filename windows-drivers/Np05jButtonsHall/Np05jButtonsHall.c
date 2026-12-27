/*
 * Np05jButtonsHall.c — REDMAGIC Game Space Red Slide Switch, Dual Hall Cover Sensors
 *                      & PM8550 Hardware Keys (Volume Up / Volume Down / Power) VHF HID Driver
 * Target: nubia REDMAGIC Astra (NP05J, Qualcomm SM8750 "Sun"/"Pakala") — ACPI\NUBI0504
 *
 * Phase 5 Production Parity Upgrades (v2.0):
 *   - FIXED P0 Power Button Bug: wired NP05J_PMIC_KEY_POWER_BIT rising/falling edge to
 *     VHF System Control HID Report ID 2 (Usage 0x82 System Sleep on short tap, 0x81 Power Down on >=3s hold)
 *   - Dual Hall Smart Cover Sleep/Wake: debounced GPIO65/GPIO66 magnet-close triggers
 *     System Sleep HID (configurable via HallLidSleepEnable, default=1) + Wake notification
 *   - Split Game Space Slide Switch hotkeys: F13 (0x68) on ON, F14 (0x69) on OFF
 *   - Zero-CPU Inverted-Call IOCTL_NP05J_BTN_WAIT_EVENT (0x831) via Manual WDFQUEUE so
 *     Np05jHwDaemon.exe reacts atomically (<25 ms) with 0% CPU polling!
 *
 * v2.15 Clean Modern Standby Power Wake (Zero Keyboard Shift Injection):
 *   - Power short press (screen ON)  -> on RELEASE: System Power Down (HID 0x81 -> Modern Standby Sleep)
 *   - Power press (screen OFF/Sleep) -> single clean HID 0x81 System Power Down wake (ZERO Left Shift /
 *                                       ZERO keyboard HID report, wakes with Reason: Power Button!)
 *   - Power hold >= 1.5 s            -> NP05J_BTN_EVT_POWER_LONG -> Np05jHwDaemon launches
 *                                       SlideToShutDown.exe in the active user session
 *   - Power + Volume Up              -> Win + PrintScreen (screenshot to Pictures\Screenshots)
 *   - Power + Volume Down            -> Ctrl + Alt + Delete (secure attention sequence)
 *   - Volume keys are suppressed while Power is held so chords never change the volume.
 */

#include <ntddk.h>
#include <wdf.h>
#include <vhf.h>
#include "../Common/Np05jHwBus.h"

/* {6FE69556-704A-47A0-8F24-C28D936FDA47} — GUID_CONSOLE_DISPLAY_STATE (0=Off, 1=On, 2=Dimmed) */
static const GUID NP05J_GUID_CONSOLE_DISPLAY_STATE =
    { 0x6fe69556U, 0x704aU, 0x47a0U, { 0x8f, 0x24, 0xc2, 0x8d, 0x93, 0x6f, 0xda, 0x47 } };

#define TLMM_CFG_OFF                0x00U
#define TLMM_IN_OUT_OFF             0x04U
#define TLMM_CFG_OE_BIT             (1U << 9)
#define POLL_ACTIVE_MS              15U   /* Active screen-ON poll cadence when GpioInt is absent */
#define POLL_IDLE_MS                250U  /* 4 Hz coalesced low-power GPIO poll while screen OFF */
#define BTN_DEBOUNCE_MS             30U   /* ZTE 30 ms timestamp-based debounce (immune to dual-edge bounce) */
#define BTN_DEBOUNCE_100NS          MS_TO_100NS(BTN_DEBOUNCE_MS) /* 300000ULL 100ns ticks */
#define BTN_IRQ_MAX_COUNT           4U    /* GPIO 65, 66 (Hall) + GPIO 198, 199 (Game Switch) */
#define BTN_IRQ_DEBOUNCE_POLL_MS    15U   /* Debounce settle follow-up cadence when GpioInt is active */
#define BTN_IRQ_SAFETY_POLL_MS      2000U /* Low-power safety poll cadence while screen ON + GpioInt active */
#define BTN_IRQ_STANDBY_POLL_MS     30000U /* 30 s DRIPS-coalescible standby poll when screen OFF + GpioInt active */
#define BTN_STANDBY_TOLERABLE_MS    5000U
#define HALL_FLUTTER_GUARD_MS       1000U /* ah1898_hall.ko pm_wakeup_ws_event(ws, 1000, 0) cooldown */
#define POWER_GUARD_MS              800U  /* 800 ms cooldown after power-button sleep/toggle */
#define POWER_WAKE_GUARD_MS        1500U  /* 1500 ms wake-release guard prevents Modern Standby re-sleep bounce */
#define WAKE_ESCALATE_MS            500U  /* Stage 2 HID 0x83 retry window if DisplayState is still 0 */
#define POWER_LONG_DEFAULT_MS       1500U /* Surface-like hold-to-SlideToShutDown threshold */
#define MS_TO_100NS(ms)             ((ULONGLONG)(ms) * 10000ULL)

/* User-mode IOCTLs on \\.\Np05jButtonsHall */
#define NP05J_BTN_SYMLINK           L"\\DosDevices\\Np05jButtonsHall"
#define IOCTL_NP05J_GET_BTN_STATE   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x830, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_BTN_WAIT_EVENT  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x831, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_BTN_SET_CFG     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x832, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_GET_BTN_DIAG    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x833, METHOD_BUFFERED, FILE_ANY_ACCESS)

/* Event mask bits for IOCTL_NP05J_BTN_WAIT_EVENT */
#define NP05J_BTN_EVT_GAMESW        (1U << 0)
#define NP05J_BTN_EVT_HALL          (1U << 1)
#define NP05J_BTN_EVT_POWER         (1U << 2)
#define NP05J_BTN_EVT_VOLUME        (1U << 3)
#define NP05J_BTN_EVT_POWER_LONG    (1U << 4)
#define NP05J_BTN_EVT_CHORD         (1U << 5)

typedef struct _NP05J_BUTTONS_HALL_STATE {
    ULONG  GameSwitchOn;    /* 1 = REDMAGIC Red Switch ON (Game Space) */
    ULONG  Hall1Near;       /* 1 = Smart Cover Magnet 1 detected */
    ULONG  Hall2Near;       /* 1 = Smart Cover Magnet 2 detected */
    ULONG  PmicKeyMask;     /* Bit0=Power, Bit1=VolDown, Bit2=VolUp */
    ULONG  RawGpio198;
    ULONG  RawGpio199;
    ULONG  RawGpio65;
    ULONG  RawGpio66;
} NP05J_BUTTONS_HALL_STATE;

typedef struct _NP05J_BTN_EVENT {
    ULONG                    EventMask;
    ULONG                    Sequence;
    NP05J_BUTTONS_HALL_STATE State;
} NP05J_BTN_EVENT;

typedef struct _NP05J_BTN_CFG {
    ULONG  HallLidSleepEnable;  /* 1 = Smart cover close sends System Sleep */
    ULONG  PowerButtonEnable;   /* 1 = PM8550 power key sends System Sleep / PowerDown */
} NP05J_BTN_CFG;

#define NP05J_BTN_DIAG_VERSION      1U
typedef struct _NP05J_BTN_DIAG {
    ULONG  Version;             /* 1 */
    ULONG  StructSize;          /* sizeof(NP05J_BTN_DIAG) == 44 */
    LONG   DisplayState;        /* 0=Off, 1=On, 2=Dimmed */
    LONG   InD0;                /* 1 while in D0 */
    ULONG  WakeEscalateEnable;  /* Registry WakeEscalateEnable (0/1) */
    ULONG  WakePending;         /* 1 if waiting on Stage 2 wake timer */
    LONG   WakeAttempts;        /* Total wake attempts (power + hall) */
    LONG   WakeStage1Ok;        /* Wakes resolved cleanly by Stage 1 */
    LONG   WakeStage2Escalated; /* Wakes that escalated to Stage 2 HID 0x81 toggle */
    LONG   HallWakeAttempts;    /* Hall lid-open wake attempts */
    LONG   SleepRequests;       /* Power/Hall sleep transitions requested */
} NP05J_BTN_DIAG;

/* HID Report Descriptor:
 *   Report ID 1: Consumer Control (Bit0=VolUp 0xE9, Bit1=VolDown 0xEA, Bit2=Mute 0xE2)
 *   Report ID 2: System Control   (Bit0=System Sleep 0x82, Bit1=System Power Down 0x81, Bit2=System Wake Up 0x83)
 *   Report ID 3: Keyboard         (1 byte modifier + 1 keycode — F13=0x68 ON, F14=0x69 OFF)
 */
static const UCHAR gBtnHidDescriptor[] = {
    /* Collection 1: Consumer Control (Volume Up / Down) */
    0x05, 0x0C,       /* Usage Page (Consumer) */
    0x09, 0x01,       /* Usage (Consumer Control) */
    0xA1, 0x01,       /* Collection (Application) */
    0x85, 0x01,       /*   Report ID (1) */
    0x15, 0x00,       /*   Logical Minimum (0) */
    0x25, 0x01,       /*   Logical Maximum (1) */
    0x75, 0x01,       /*   Report Size (1) */
    0x95, 0x03,       /*   Report Count (3) */
    0x09, 0xE9,       /*   Usage (Volume Increment) */
    0x09, 0xEA,       /*   Usage (Volume Decrement) */
    0x09, 0xE2,       /*   Usage (Mute) */
    0x81, 0x02,       /*   Input (Data,Var,Abs) */
    0x75, 0x05,       /*   Report Size (5) padding */
    0x95, 0x01,       /*   Report Count (1) */
    0x81, 0x03,       /*   Input (Const,Var,Abs) */
    0xC0,             /* End Collection */

    /* Collection 2: System Control (Power / Sleep / Wake) */
    0x05, 0x01,       /* Usage Page (Generic Desktop) */
    0x09, 0x80,       /* Usage (System Control) */
    0xA1, 0x01,       /* Collection (Application) */
    0x85, 0x02,       /*   Report ID (2) */
    0x15, 0x00,       /*   Logical Minimum (0) */
    0x25, 0x01,       /*   Logical Maximum (1) */
    0x75, 0x01,       /*   Report Size (1) */
    0x95, 0x03,       /*   Report Count (3) */
    0x09, 0x82,       /*   Usage (System Sleep)      - Bit 0 */
    0x09, 0x81,       /*   Usage (System Power Down) - Bit 1 */
    0x09, 0x83,       /*   Usage (System Wake Up)    - Bit 2 */
    0x81, 0x02,       /*   Input (Data,Var,Abs) */
    0x75, 0x05,       /*   Report Size (5) padding */
    0x95, 0x01,       /*   Report Count (1) */
    0x81, 0x03,       /*   Input (Const,Var,Abs) */
    0xC0,             /* End Collection */

    /* Collection 3: Keyboard (REDMAGIC Game Space hotkey F13=ON / F14=OFF) */
    0x05, 0x01,       /* Usage Page (Generic Desktop) */
    0x09, 0x06,       /* Usage (Keyboard) */
    0xA1, 0x01,       /* Collection (Application) */
    0x85, 0x03,       /*   Report ID (3) */
    0x05, 0x07,       /*   Usage Page (Keyboard/Keypad) */
    0x19, 0xE0,       /*   Usage Minimum (Left Control) */
    0x29, 0xE7,       /*   Usage Maximum (Right GUI) */
    0x15, 0x00,       /*   Logical Minimum (0) */
    0x25, 0x01,       /*   Logical Maximum (1) */
    0x75, 0x01,       /*   Report Size (1) */
    0x95, 0x08,       /*   Report Count (8) */
    0x81, 0x02,       /*   Input (Data,Var,Abs) */
    0x75, 0x08,       /*   Report Size (8) */
    0x95, 0x01,       /*   Report Count (1) */
    0x15, 0x00,       /*   Logical Minimum (0) */
    0x25, 0x73,       /*   Logical Maximum (0x73 = F24) */
    0x19, 0x00,       /*   Usage Minimum (0) */
    0x29, 0x73,       /*   Usage Maximum (0x73) */
    0x81, 0x00,       /*   Input (Data,Arr,Abs) */
    0xC0              /* End Collection */
};

typedef struct _BTN_CTX {
    PVOID              GameSwBase;   /* TLMM GPIO198 (+0x0000) + GPIO199 (+0x1000) */
    SIZE_T             GameSwLen;
    PVOID              HallBase;     /* TLMM GPIO65 (+0x0000) + GPIO66 (+0x1000) */
    SIZE_T             HallLen;
    VHFHANDLE          VhfHandle;
    BOOLEAN            VhfStarted;
    WDFTIMER           PollTimer;
    WDFTIMER           StandbyPollTimer; /* Coalesced 30s safety poll in DisplayOff + GpioInt (zero DRIPS wakes) */
    WDFTIMER           ReleaseTimer; /* One-shot 50/100 ms HID pulse release timer */
    WDFDPC             PmicDpc;      /* Instant (<1 ms) PMIC key edge delivery DPC */
    WDFQUEUE           EventQueue;   /* Manual queue for inverted-call IOCTL 0x831 */
    /* v2.8 WP-4: optional GpioInt (GPIO 65/66 Hall + GPIO 198/199 GameSw) via \_SB.GIO0 */
    WDFINTERRUPT       Irq[BTN_IRQ_MAX_COUNT];
    ULONG              IrqConnected;
    volatile LONG      IrqHits;
    PCALLBACK_OBJECT   PmicCbObj;
    PVOID              PmicCbReg;
    PVOID              DisplayPowerCbReg;
    volatile LONG      PmicKeyMask;
    volatile LONG      DisplayState; /* 0=Off, 1=On, 2=Dimmed */
    volatile LONG      InD0;
    ULONGLONG          PowerGuardUntil100ns;
    ULONGLONG          HallGuardUntil100ns;
    ULONGLONG          PowerPressStart100ns;
    ULONGLONG          PowerLongPress100ns;
    ULONG              LastConsumerBits;
    ULONG              LastPowerBit;
    BOOLEAN            PowerLongSent;
    BOOLEAN            PowerPressActive;   /* Press began with screen ON: decide on release / hold */
    BOOLEAN            PowerChordUsed;     /* Power+Vol chord consumed this press */
    ULONG              SurfaceChordsEnable;
    ULONG              GameSwStable;
    ULONG              GameSwPending;
    ULONGLONG          GameSwPendingSince100ns;
    BOOLEAN            GameSwInitDone;
    ULONG              HallClosedStable;
    ULONG              HallClosedPending;
    ULONGLONG          HallPendingSince100ns;
    BOOLEAN            HallInitDone;
    ULONG              HallLidSleepEnable;
    ULONG              PowerButtonEnable;
    ULONG              InvertGameSwitch;
    UCHAR              ActiveSysCtrlBits;
    UCHAR              PwrPulseBits;
    ULONGLONG          PwrPulseDue100ns;
    UCHAR              HallPulseBits;
    ULONGLONG          HallPulseDue100ns;
    ULONGLONG          KeyReleaseDue100ns;
    ULONGLONG          PowerHoldDue100ns;
    ULONGLONG          PendingLongUntil100ns;
    ULONGLONG          LastWaitEventSeen100ns;
    ULONGLONG          WakeEscalateDue100ns;
    ULONG              WakeEscalateEnable;
    volatile LONG      WakeAttempts;
    volatile LONG      WakeStage1Ok;
    volatile LONG      WakeStage2Escalated;
    volatile LONG      HallWakeAttempts;
    volatile LONG      SleepRequests;
    volatile LONG      EventSequence;
    WDFSPINLOCK        ProcessLock;  /* Serializes PollTimer, PmicDpc, ReleaseTimer, D0Exit */
    WDFSPINLOCK        StateLock;    /* Protects State + config (always acquired inside/below ProcessLock) */
    NP05J_BUTTONS_HALL_STATE State;
} BTN_CTX, *PBTN_CTX;

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(BTN_CTX, GetBtnCtx)

static VOID SendConsumerReport(_In_ PBTN_CTX Ctx, _In_ UCHAR Bits)
{
    UCHAR buf[2] = { 0x01, Bits };
    HID_XFER_PACKET pkt;

    if (!Ctx->VhfStarted || Ctx->VhfHandle == NULL) return;
    pkt.reportBuffer    = buf;
    pkt.reportBufferLen = sizeof(buf);
    pkt.reportId        = 0x01;
    (VOID)VhfReadReportSubmit(Ctx->VhfHandle, &pkt);
}

static VOID SendSystemControlReport(_In_ PBTN_CTX Ctx, _In_ UCHAR Bits)
{
    UCHAR buf[2] = { 0x02, Bits };
    HID_XFER_PACKET pkt;

    if (!Ctx->VhfStarted || Ctx->VhfHandle == NULL) return;
    if (Bits == Ctx->ActiveSysCtrlBits) return;
    Ctx->ActiveSysCtrlBits = Bits;
    pkt.reportBuffer    = buf;
    pkt.reportBufferLen = sizeof(buf);
    pkt.reportId        = 0x02;
    (VOID)VhfReadReportSubmit(Ctx->VhfHandle, &pkt);
}

static VOID UpdateSystemControlState(_In_ PBTN_CTX Ctx)
{
    UCHAR pwrBit  = (Ctx->PwrPulseDue100ns != 0ULL) ? Ctx->PwrPulseBits : 0x00U;
    UCHAR hallBit = (Ctx->HallPulseDue100ns != 0ULL) ? Ctx->HallPulseBits : 0x00U;
    SendSystemControlReport(Ctx, (UCHAR)(pwrBit | hallBit));
}

/* Must be called with ProcessLock held */
static VOID ArmReleaseTimerLocked(_In_ PBTN_CTX Ctx, _In_ ULONGLONG Now100ns)
{
    ULONGLONG earliest = 0ULL;
    if (Ctx->KeyReleaseDue100ns != 0ULL) {
        earliest = Ctx->KeyReleaseDue100ns;
    }
    if (Ctx->PwrPulseDue100ns != 0ULL && (earliest == 0ULL || Ctx->PwrPulseDue100ns < earliest)) {
        earliest = Ctx->PwrPulseDue100ns;
    }
    if (Ctx->HallPulseDue100ns != 0ULL && (earliest == 0ULL || Ctx->HallPulseDue100ns < earliest)) {
        earliest = Ctx->HallPulseDue100ns;
    }
    if (Ctx->WakeEscalateDue100ns != 0ULL && (earliest == 0ULL || Ctx->WakeEscalateDue100ns < earliest)) {
        earliest = Ctx->WakeEscalateDue100ns;
    }
    if (Ctx->PowerHoldDue100ns != 0ULL && (earliest == 0ULL || Ctx->PowerHoldDue100ns < earliest)) {
        earliest = Ctx->PowerHoldDue100ns;
    }
    if (earliest != 0ULL && Ctx->ReleaseTimer != NULL) {
        LONGLONG delta = (earliest > Now100ns) ? (LONGLONG)(earliest - Now100ns) : 100000LL; /* >=10 ms */
        if (delta < 100000LL) delta = 100000LL;
        (VOID)WdfTimerStart(Ctx->ReleaseTimer, -delta);
    }
}

static VOID StartPwrSysPulseLocked(_In_ PBTN_CTX Ctx, _In_ UCHAR Bits, _In_ ULONGLONG Now100ns)
{
    Ctx->PwrPulseBits     = Bits;
    Ctx->PwrPulseDue100ns = Now100ns + MS_TO_100NS(50U); /* 50 ms pulse so Windows Power Manager latches transition */
    UpdateSystemControlState(Ctx);
    ArmReleaseTimerLocked(Ctx, Now100ns);
}

static VOID StartHallSysPulseLocked(_In_ PBTN_CTX Ctx, _In_ UCHAR Bits, _In_ ULONGLONG Now100ns)
{
    Ctx->HallPulseBits     = Bits;
    Ctx->HallPulseDue100ns = Now100ns + MS_TO_100NS(50U); /* 50 ms pulse so Windows Power Manager latches transition */
    UpdateSystemControlState(Ctx);
    ArmReleaseTimerLocked(Ctx, Now100ns);
}

static VOID SendKeyModReport(_In_ PBTN_CTX Ctx, _In_ UCHAR ModBits, _In_ UCHAR HidUsage)
{
    UCHAR rep[3] = { 0x03, ModBits, HidUsage };
    HID_XFER_PACKET pkt;

    if (!Ctx->VhfStarted || Ctx->VhfHandle == NULL) return;
    pkt.reportBuffer    = rep;
    pkt.reportBufferLen = sizeof(rep);
    pkt.reportId        = 0x03;
    (VOID)VhfReadReportSubmit(Ctx->VhfHandle, &pkt);
}

static VOID SendKeyReport(_In_ PBTN_CTX Ctx, _In_ UCHAR HidUsage)
{
    SendKeyModReport(Ctx, 0x00U, HidUsage);
}

static VOID StartKeyTapLocked(_In_ PBTN_CTX Ctx, _In_ UCHAR HidUsage, _In_ ULONGLONG Now100ns)
{
    SendKeyReport(Ctx, HidUsage);
    Ctx->KeyReleaseDue100ns = Now100ns + MS_TO_100NS(50U); /* 50 ms tap */
    ArmReleaseTimerLocked(Ctx, Now100ns);
}

/* Clean Modern Standby wake (v2.20 — Direct Stage 1 HID 0x83 System Wake Up!):
 *   Live BTN_DIAG telemetry proved Stage 1 HID 0x81 (System Power Down) never wakes Windows 11
 *   Modern Standby (Stg1Ok=0, Stg2Esc=2), wasting 900+ ms before Stage 2 HID 0x83 woke Windows in 27-51 ms.
 *   - When DisplayState == 0 (Modern Standby / Screen OFF): emit HID System Control 0x83
 *     (System Wake Up, bit 2 = 0x04) IMMEDIATELY on Stage 1 + PoSetSystemState -> instant ~50 ms wake
 *     with Reason: Power Button (ID=507) and ZERO keyboard Shift injection!
 *   - Stage 2 (500 ms fallback only if DisplayState is still 0): fresh HID 0x83 retry + PoSetSystemState.
 *   - When DisplayState == 2 (Dimmed, awake): call PoSetSystemState only (NEVER HID sleep while awake).
 *   - PowerWakeGuard (1500 ms) + BtnDisplayPowerCallback guard prevent any release re-sleep bounce. */
static VOID BtnTriggerWakeLocked(
    _In_ PBTN_CTX Ctx,
    _In_ ULONGLONG Now100ns,
    _In_ BOOLEAN IsHallWake
    )
{
    LONG disp = InterlockedCompareExchange(&Ctx->DisplayState, 0L, 0L);

    InterlockedIncrement(&Ctx->WakeAttempts);
    if (IsHallWake) {
        InterlockedIncrement(&Ctx->HallWakeAttempts);
    }

    PoSetSystemState(ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED);

    if (disp == 0L) {
        if (IsHallWake) {
            StartHallSysPulseLocked(Ctx, 0x04U, Now100ns);
        } else {
            StartPwrSysPulseLocked(Ctx, 0x04U, Now100ns);
        }
        if (Ctx->WakeEscalateEnable != 0U) {
            Ctx->WakeEscalateDue100ns = Now100ns + MS_TO_100NS(WAKE_ESCALATE_MS);
            ArmReleaseTimerLocked(Ctx, Now100ns);
        }
    }
}

static VOID StartKeyChordLocked(_In_ PBTN_CTX Ctx, _In_ UCHAR ModBits, _In_ UCHAR HidUsage, _In_ ULONGLONG Now100ns)
{
    SendKeyModReport(Ctx, ModBits, HidUsage);
    Ctx->KeyReleaseDue100ns = Now100ns + MS_TO_100NS(100U); /* 100 ms hold so Win32k latches modifiers + key */
    ArmReleaseTimerLocked(Ctx, Now100ns);
}

static NTSTATUS BtnDisplayPowerCallback(
    _In_ LPCGUID SettingGuid,
    _In_reads_bytes_(ValueLength) PVOID Value,
    _In_ ULONG ValueLength,
    _Inout_opt_ PVOID Context
    )
{
    PBTN_CTX ctx = (PBTN_CTX)Context;
    if (ctx != NULL && Value != NULL && ValueLength >= sizeof(ULONG) &&
        RtlCompareMemory(SettingGuid, &NP05J_GUID_CONSOLE_DISPLAY_STATE, sizeof(GUID)) == sizeof(GUID)) {
        ULONG val = *(const ULONG *)Value;
        LONG prev = InterlockedExchange(&ctx->DisplayState, (LONG)val);
        if (val != 0U) {
            ULONGLONG now100ns = KeQueryInterruptTime();
            ULONG keys = (ULONG)InterlockedCompareExchange(&ctx->PmicKeyMask, 0, 0);
            WdfSpinLockAcquire(ctx->ProcessLock);
            if (ctx->WakeEscalateDue100ns != 0ULL) {
                ctx->WakeEscalateDue100ns = 0ULL;
                InterlockedIncrement(&ctx->WakeStage1Ok);
            }
            if (prev == 0L) {
                /* Screen woke from OFF (Modern Standby): cancel any pending power press
                 * and latch current physical button state + 1000 ms guard so finger release
                 * never triggers HID 0x81 Power Down (re-sleep bounce). */
                ULONGLONG guardEnd = now100ns + MS_TO_100NS(POWER_WAKE_GUARD_MS);
                ctx->PowerPressActive  = FALSE;
                ctx->PowerHoldDue100ns = 0ULL;
                ctx->LastPowerBit      = (keys & NP05J_PMIC_KEY_POWER_BIT) ? 1U : 0U;
                if (guardEnd > ctx->PowerGuardUntil100ns) {
                    ctx->PowerGuardUntil100ns = guardEnd;
                }
            }
            WdfSpinLockRelease(ctx->ProcessLock);
        }
        WdfSpinLockAcquire(ctx->ProcessLock);
        if (InterlockedCompareExchange(&ctx->InD0, 0L, 0L) != 0L && ctx->PollTimer != NULL) {
            if (ctx->IrqConnected == 0U) {
                if (val == 1U && prev != 1L) {
                    (VOID)WdfTimerStart(ctx->PollTimer, WDF_REL_TIMEOUT_IN_MS(POLL_ACTIVE_MS));
                } else if (val == 0U && prev != 0L) {
                    (VOID)WdfTimerStart(ctx->PollTimer, WDF_REL_TIMEOUT_IN_MS(POLL_IDLE_MS));
                }
            } else if (val == 0U && prev != 0L) {
                if (ctx->StandbyPollTimer != NULL) {
                    (VOID)WdfTimerStop(ctx->PollTimer, FALSE);
                    (VOID)WdfTimerStart(ctx->StandbyPollTimer, WDF_REL_TIMEOUT_IN_MS(BTN_IRQ_STANDBY_POLL_MS));
                }
            } else if (val != 0U && prev == 0L) {
                if (ctx->StandbyPollTimer != NULL) {
                    (VOID)WdfTimerStop(ctx->StandbyPollTimer, FALSE);
                }
                (VOID)WdfTimerStart(ctx->PollTimer, WDF_REL_TIMEOUT_IN_MS(BTN_IRQ_SAFETY_POLL_MS));
            }
        }
        WdfSpinLockRelease(ctx->ProcessLock);
    }
    return STATUS_SUCCESS;
}

static ULONG CompleteWaitingEvents(_In_ PBTN_CTX Ctx, _In_ ULONG EventMask)
{
    WDFREQUEST req = NULL;
    ULONG delivered = 0;
    if (EventMask == 0 || Ctx->EventQueue == NULL) return 0;

    NP05J_BUTTONS_HALL_STATE snap;
    WdfSpinLockAcquire(Ctx->StateLock);
    snap = Ctx->State;
    WdfSpinLockRelease(Ctx->StateLock);

    ULONG seq = (ULONG)InterlockedIncrement(&Ctx->EventSequence);
    while (NT_SUCCESS(WdfIoQueueRetrieveNextRequest(Ctx->EventQueue, &req))) {
        NP05J_BTN_EVENT *ev = NULL;
        NTSTATUS st = WdfRequestRetrieveOutputBuffer(req, sizeof(*ev), (PVOID *)&ev, NULL);
        if (NT_SUCCESS(st) && ev != NULL) {
            ev->EventMask = EventMask;
            ev->Sequence  = seq;
            ev->State     = snap;
            WdfRequestCompleteWithInformation(req, STATUS_SUCCESS, sizeof(*ev));
            delivered++;
        } else {
            WdfRequestCompleteWithInformation(req, st, 0);
        }
    }
    if (delivered > 0U) {
        ULONGLONG now100ns = KeQueryInterruptTime();
        WdfSpinLockAcquire(Ctx->ProcessLock);
        Ctx->LastWaitEventSeen100ns = now100ns;
        WdfSpinLockRelease(Ctx->ProcessLock);
    }
    return delivered;
}

static VOID BtnHandleLongPressFallback(_In_ PBTN_CTX Ctx, _In_ ULONGLONG Now100ns);

static VOID BtnReleaseTimerFunc(_In_ WDFTIMER Timer)
{
    PBTN_CTX ctx = GetBtnCtx(WdfTimerGetParentObject(Timer));
    ULONGLONG now100ns = KeQueryInterruptTime();
    BOOLEAN triggerLong = FALSE;

    WdfSpinLockAcquire(ctx->ProcessLock);
    if (InterlockedCompareExchange(&ctx->InD0, 0L, 0L) == 0L) {
        WdfSpinLockRelease(ctx->ProcessLock);
        return;
    }
    if (ctx->KeyReleaseDue100ns != 0ULL && now100ns >= ctx->KeyReleaseDue100ns) {
        ctx->KeyReleaseDue100ns = 0ULL;
        SendKeyReport(ctx, 0x00U);
    }
    if (ctx->PwrPulseDue100ns != 0ULL && now100ns >= ctx->PwrPulseDue100ns) {
        ctx->PwrPulseDue100ns = 0ULL;
        ctx->PwrPulseBits = 0x00U;
        UpdateSystemControlState(ctx);
    }
    if (ctx->HallPulseDue100ns != 0ULL && now100ns >= ctx->HallPulseDue100ns) {
        ctx->HallPulseDue100ns = 0ULL;
        ctx->HallPulseBits = 0x00U;
        UpdateSystemControlState(ctx);
    }
    if (ctx->WakeEscalateDue100ns != 0ULL && now100ns >= ctx->WakeEscalateDue100ns) {
        ctx->WakeEscalateDue100ns = 0ULL;
        if (InterlockedCompareExchange(&ctx->DisplayState, 0L, 0L) == 0L) {
            /* v2.15: Safe non-keyboard fallback only (PoSetSystemState + HID 0x83 System Wake Up).
             * NEVER inject Left Shift (keyboard) and NEVER send a second HID 0x81 (could re-sleep). */
            InterlockedIncrement(&ctx->WakeStage2Escalated);
            PoSetSystemState(ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED);
            StartPwrSysPulseLocked(ctx, 0x04U, now100ns);
        }
    }
    if (ctx->PowerHoldDue100ns != 0ULL && now100ns >= ctx->PowerHoldDue100ns) {
        ctx->PowerHoldDue100ns = 0ULL;
        if (ctx->PowerPressActive && !ctx->PowerChordUsed && !ctx->PowerLongSent && ctx->LastPowerBit != 0U) {
            ctx->PowerLongSent        = TRUE;
            ctx->PowerGuardUntil100ns = now100ns + MS_TO_100NS(POWER_GUARD_MS);
            triggerLong               = TRUE;
        }
    }
    /* Re-arm if another pulse (e.g. 100 ms chord vs 50 ms sysctrl vs 400 ms wake vs 1500 ms hold) is still pending */
    ArmReleaseTimerLocked(ctx, now100ns);
    WdfSpinLockRelease(ctx->ProcessLock);

    if (triggerLong) {
        BtnHandleLongPressFallback(ctx, now100ns);
    }
}

/* Process PM8550 Volume Up / Down and Power keys (called from both instant PmicDpc and PollTimer) */
static ULONG BtnProcessPmicKeysLocked(
    _In_ PBTN_CTX Ctx,
    _In_ ULONGLONG Now100ns,
    _Out_ PBOOLEAN TriggerLongPress
    )
{
    ULONG evtMask = 0;
    *TriggerLongPress = FALSE;

    ULONG keys = (ULONG)InterlockedCompareExchange(&Ctx->PmicKeyMask, 0, 0);
    keys &= (NP05J_PMIC_KEY_POWER_BIT | NP05J_PMIC_KEY_VOLDOWN_BIT | NP05J_PMIC_KEY_VOLUP_BIT);

    /* Defensive bus-glitch sanity guard: reject impossible simultaneous 0x0 -> 0x7 all-3-keys jump */
    if (keys == (NP05J_PMIC_KEY_POWER_BIT | NP05J_PMIC_KEY_VOLDOWN_BIT | NP05J_PMIC_KEY_VOLUP_BIT) &&
        Ctx->LastPowerBit == 0U && Ctx->LastConsumerBits == 0U) {
        return 0U;
    }

    WdfSpinLockAcquire(Ctx->StateLock);
    Ctx->State.PmicKeyMask = keys;
    BOOLEAN pwrBtnEn = (Ctx->PowerButtonEnable != 0U);
    WdfSpinLockRelease(Ctx->StateLock);

    UCHAR consumerBits = 0;
    if (keys & NP05J_PMIC_KEY_VOLUP_BIT)   consumerBits |= 0x01;
    if (keys & NP05J_PMIC_KEY_VOLDOWN_BIT) consumerBits |= 0x02;

    ULONG pwrBit = (keys & NP05J_PMIC_KEY_POWER_BIT) ? 1U : 0U;

    /* 1. Power edge handling (Surface-style: decide short vs long on release / hold) */
    if (pwrBit != Ctx->LastPowerBit) {
        if (pwrBit == 1U) {
            Ctx->PowerPressActive     = FALSE;
            Ctx->PowerChordUsed       = FALSE;
            Ctx->PowerLongSent        = FALSE;
            Ctx->PowerHoldDue100ns    = 0ULL;
            Ctx->PowerPressStart100ns = Now100ns;
            if (pwrBtnEn && Now100ns >= Ctx->PowerGuardUntil100ns) {
                LONG disp = InterlockedCompareExchange(&Ctx->DisplayState, 0L, 0L);
                if (disp == 0L) {
                    /* Screen OFF: instant 2-stage wake on press (never Sleep 0x81 immediately) */
                    BtnTriggerWakeLocked(Ctx, Now100ns, FALSE);
                    Ctx->PowerGuardUntil100ns = Now100ns + MS_TO_100NS(POWER_WAKE_GUARD_MS);
                } else {
                    /* Screen ON or Dimmed: arm deterministic ReleaseTimer for long-press SlideToShutDown */
                    Ctx->PowerPressActive  = TRUE;
                    Ctx->PowerHoldDue100ns = Now100ns + Ctx->PowerLongPress100ns;
                    ArmReleaseTimerLocked(Ctx, Now100ns);
                }
            }
        } else {
            Ctx->PowerHoldDue100ns = 0ULL;
            if (Ctx->PowerPressActive && !Ctx->PowerChordUsed && !Ctx->PowerLongSent) {
                if (Now100ns >= Ctx->PowerPressStart100ns + Ctx->PowerLongPress100ns) {
                    /* Boundary race: held >= PowerLongPressMs before ReleaseTimer fired -> SlideToShutDown */
                    Ctx->PowerLongSent        = TRUE;
                    Ctx->PowerGuardUntil100ns = Now100ns + MS_TO_100NS(POWER_GUARD_MS);
                    *TriggerLongPress         = TRUE;
                } else {
                    /* Short press -> System Power Down mapped via PBUTTONACTION=1 to Modern Standby Sleep */
                    InterlockedIncrement(&Ctx->SleepRequests);
                    StartPwrSysPulseLocked(Ctx, 0x02U, Now100ns);
                    Ctx->PowerGuardUntil100ns = Now100ns + MS_TO_100NS(POWER_GUARD_MS);
                }
            }
            Ctx->PowerPressActive = FALSE;
        }
        Ctx->LastPowerBit = pwrBit;
        evtMask |= NP05J_BTN_EVT_POWER;
    }

    /* 2. While Power is held: chords + long-press SlideToShutDown (timestamp-based, tick-rate independent) */
    if (pwrBit == 1U && Ctx->PowerPressActive) {
        if (Ctx->SurfaceChordsEnable && !Ctx->PowerChordUsed && !Ctx->PowerLongSent) {
            if (consumerBits & 0x01U) {
                StartKeyChordLocked(Ctx, 0x08U /* Left GUI */, 0x46U /* PrintScreen */, Now100ns);
                Ctx->PowerChordUsed    = TRUE;
                Ctx->PowerHoldDue100ns = 0ULL;
                evtMask |= NP05J_BTN_EVT_CHORD;
            } else if (consumerBits & 0x02U) {
                StartKeyChordLocked(Ctx, 0x05U /* LCtrl+LAlt */, 0x4CU /* Delete */, Now100ns);
                Ctx->PowerChordUsed    = TRUE;
                Ctx->PowerHoldDue100ns = 0ULL;
                evtMask |= NP05J_BTN_EVT_CHORD;
            }
        }
        if (!Ctx->PowerChordUsed && !Ctx->PowerLongSent &&
            Now100ns >= Ctx->PowerPressStart100ns + Ctx->PowerLongPress100ns) {
            Ctx->PowerLongSent        = TRUE;
            Ctx->PowerHoldDue100ns    = 0ULL;
            Ctx->PowerGuardUntil100ns = Now100ns + MS_TO_100NS(POWER_GUARD_MS);
            *TriggerLongPress         = TRUE;
        }
    }

    /* 3. Volume keys (suppressed while Power is held so chords never change volume) */
    if (Ctx->PowerPressActive || Ctx->PowerChordUsed) {
        /* Keep suppressing until Power AND both volume keys are released */
        if (pwrBit == 0U && consumerBits == 0U) Ctx->PowerChordUsed = FALSE;
        consumerBits = 0;
    }
    if (consumerBits != (UCHAR)Ctx->LastConsumerBits) {
        Ctx->LastConsumerBits = consumerBits;
        SendConsumerReport(Ctx, consumerBits);
        evtMask |= NP05J_BTN_EVT_VOLUME;
    }

    return evtMask;
}

static VOID BtnHandleLongPressFallback(_In_ PBTN_CTX Ctx, _In_ ULONGLONG Now100ns)
{
    if (CompleteWaitingEvents(Ctx, NP05J_BTN_EVT_POWER_LONG | NP05J_BTN_EVT_POWER) == 0U) {
        WdfSpinLockAcquire(Ctx->ProcessLock);
        if (Ctx->LastWaitEventSeen100ns != 0ULL &&
            Now100ns <= Ctx->LastWaitEventSeen100ns + MS_TO_100NS(10000U)) {
            /* Daemon is alive and momentarily between IOCTL_NP05J_BTN_WAIT_EVENT calls:
             * latch PendingLongUntil100ns rather than erroneously firing HID 0x81 Sleep. */
            Ctx->PendingLongUntil100ns = Now100ns + MS_TO_100NS(1000U);
        } else if (InterlockedCompareExchange(&Ctx->InD0, 0L, 0L) != 0L) {
            /* No Np05jHwDaemon listening: fall back to Sleep/display toggle so the button never feels dead */
            StartPwrSysPulseLocked(Ctx, 0x02U, Now100ns);
        }
        WdfSpinLockRelease(Ctx->ProcessLock);
    }
}

static VOID PmicKeysDpcFunc(_In_ WDFDPC Dpc)
{
    PBTN_CTX ctx = GetBtnCtx(WdfDpcGetParentObject(Dpc));
    ULONGLONG now100ns = KeQueryInterruptTime();
    BOOLEAN triggerLong = FALSE;
    ULONG evtMask = 0;

    if (InterlockedCompareExchange(&ctx->InD0, 0L, 0L) == 0L) return;

    WdfSpinLockAcquire(ctx->ProcessLock);
    if (InterlockedCompareExchange(&ctx->InD0, 0L, 0L) != 0L) {
        evtMask = BtnProcessPmicKeysLocked(ctx, now100ns, &triggerLong);
    }
    WdfSpinLockRelease(ctx->ProcessLock);

    if (triggerLong) {
        BtnHandleLongPressFallback(ctx, now100ns);
    }
    if (evtMask != 0) {
        CompleteWaitingEvents(ctx, evtMask);
    }
}

static VOID PmicKeysCallbackFunc(_In_opt_ PVOID Context, _In_opt_ PVOID Arg1, _In_opt_ PVOID Arg2)
{
    PBTN_CTX ctx = (PBTN_CTX)Context;
    UNREFERENCED_PARAMETER(Arg2);
    if (ctx != NULL) {
        InterlockedExchange(&ctx->PmicKeyMask, (LONG)(ULONG_PTR)Arg1);
        /* Deliver PMIC key edges immediately (<1 ms) under ProcessLock so D0Exit cannot race WdfDpcEnqueue */
        WdfSpinLockAcquire(ctx->ProcessLock);
        if (InterlockedCompareExchange(&ctx->InD0, 0L, 0L) != 0L && ctx->PmicDpc != NULL) {
            (VOID)WdfDpcEnqueue(ctx->PmicDpc);
        }
        WdfSpinLockRelease(ctx->ProcessLock);
    }
}

static VOID BtnSampleAndProcess(_In_ PBTN_CTX ctx)
{
    ULONGLONG now100ns = KeQueryInterruptTime();
    BOOLEAN triggerLong = FALSE;
    ULONG evtMask = 0;

    if (InterlockedCompareExchange(&ctx->InD0, 0L, 0L) == 0L) return;

    WdfSpinLockAcquire(ctx->ProcessLock);
    if (InterlockedCompareExchange(&ctx->InD0, 0L, 0L) == 0L) {
        WdfSpinLockRelease(ctx->ProcessLock);
        return;
    }

    /* 1. Read Game Space Slide Switch (GPIO198 & GPIO199, differential pair) */
    if (ctx->GameSwBase != NULL && ctx->GameSwLen >= 0x2000) {
        ULONG g198 = READ_REGISTER_ULONG((PULONG)((PUCHAR)ctx->GameSwBase + 0x0000 + TLMM_IN_OUT_OFF)) & 1U;
        ULONG g199 = READ_REGISTER_ULONG((PULONG)((PUCHAR)ctx->GameSwBase + 0x1000 + TLMM_IN_OUT_OFF)) & 1U;
        WdfSpinLockAcquire(ctx->StateLock);
        ctx->State.RawGpio198 = g198;
        ctx->State.RawGpio199 = g199;
        WdfSpinLockRelease(ctx->StateLock);

        if (g198 != g199) {
            ULONG sw = (g198 == 0U && g199 == 1U) ? 1U : 0U;
            if (ctx->InvertGameSwitch) {
                sw ^= 1U;
            }
            if (!ctx->GameSwInitDone) {
                ctx->GameSwInitDone          = TRUE;
                ctx->GameSwStable            = sw;
                ctx->GameSwPending           = sw;
                ctx->GameSwPendingSince100ns = 0ULL;
                WdfSpinLockAcquire(ctx->StateLock);
                ctx->State.GameSwitchOn = sw;
                WdfSpinLockRelease(ctx->StateLock);
            } else if (sw != ctx->GameSwPending) {
                ctx->GameSwPending           = sw;
                ctx->GameSwPendingSince100ns = (sw != ctx->GameSwStable) ? now100ns : 0ULL;
            } else if (sw != ctx->GameSwStable) {
                if (ctx->GameSwPendingSince100ns == 0ULL) {
                    ctx->GameSwPendingSince100ns = now100ns;
                } else if (now100ns >= ctx->GameSwPendingSince100ns &&
                           (now100ns - ctx->GameSwPendingSince100ns) >= BTN_DEBOUNCE_100NS) {
                    ctx->GameSwStable            = sw;
                    ctx->GameSwPendingSince100ns = 0ULL;
                    WdfSpinLockAcquire(ctx->StateLock);
                    ctx->State.GameSwitchOn = sw;
                    WdfSpinLockRelease(ctx->StateLock);
                    /* Split F13 (0x68) ON vs F14 (0x69) OFF */
                    StartKeyTapLocked(ctx, sw ? 0x68U : 0x69U, now100ns);
                    evtMask |= NP05J_BTN_EVT_GAMESW;
                }
            }
        }
    }

    /* 2. Read Dual AH1898 Hall Magnetic Cover Sensors (GPIO65 & GPIO66, active-low) */
    if (ctx->HallBase != NULL && ctx->HallLen >= 0x2000) {
        ULONG g65 = READ_REGISTER_ULONG((PULONG)((PUCHAR)ctx->HallBase + 0x0000 + TLMM_IN_OUT_OFF)) & 1U;
        ULONG g66 = READ_REGISTER_ULONG((PULONG)((PUCHAR)ctx->HallBase + 0x1000 + TLMM_IN_OUT_OFF)) & 1U;
        ULONG h1 = (g65 == 0) ? 1U : 0U;
        ULONG h2 = (g66 == 0) ? 1U : 0U;
        WdfSpinLockAcquire(ctx->StateLock);
        ctx->State.RawGpio65 = g65;
        ctx->State.RawGpio66 = g66;
        ctx->State.Hall1Near = h1;
        ctx->State.Hall2Near = h2;
        WdfSpinLockRelease(ctx->StateLock);

        ULONG closed = (h1 || h2) ? 1U : 0U;
        if (!ctx->HallInitDone) {
            ctx->HallInitDone          = TRUE;
            ctx->HallClosedStable      = closed;
            ctx->HallClosedPending     = closed;
            ctx->HallPendingSince100ns = 0ULL;
        } else if (closed != ctx->HallClosedPending) {
            ctx->HallClosedPending     = closed;
            ctx->HallPendingSince100ns = (closed != ctx->HallClosedStable) ? now100ns : 0ULL;
        } else if (closed != ctx->HallClosedStable) {
            if (ctx->HallPendingSince100ns == 0ULL) {
                ctx->HallPendingSince100ns = now100ns;
            } else if (now100ns >= ctx->HallPendingSince100ns &&
                       (now100ns - ctx->HallPendingSince100ns) >= BTN_DEBOUNCE_100NS) {
                ctx->HallClosedStable      = closed;
                ctx->HallPendingSince100ns = 0ULL;
                evtMask |= NP05J_BTN_EVT_HALL;
                WdfSpinLockAcquire(ctx->StateLock);
                BOOLEAN hallSleepEn = (ctx->HallLidSleepEnable != 0U);
                WdfSpinLockRelease(ctx->StateLock);
                if (hallSleepEn && now100ns >= ctx->HallGuardUntil100ns) {
                    LONG disp = InterlockedCompareExchange(&ctx->DisplayState, 0L, 0L);
                    if (closed) {
                        if (disp != 0L) {
                            InterlockedIncrement(&ctx->SleepRequests);
                            StartHallSysPulseLocked(ctx, 0x01U, now100ns);
                            ctx->HallGuardUntil100ns = now100ns + MS_TO_100NS(HALL_FLUTTER_GUARD_MS);
                        }
                    } else {
                        if (disp != 1L) {
                            BtnTriggerWakeLocked(ctx, now100ns, TRUE);
                            ctx->HallGuardUntil100ns = now100ns + MS_TO_100NS(HALL_FLUTTER_GUARD_MS);
                        }
                    }
                }
            }
        }
    }

    /* 3. Evaluate PM8550 long-press hold timeout & state sync */
    evtMask |= BtnProcessPmicKeysLocked(ctx, now100ns, &triggerLong);

    WdfSpinLockRelease(ctx->ProcessLock);

    if (triggerLong) {
        BtnHandleLongPressFallback(ctx, now100ns);
    }
    if (evtMask != 0) {
        CompleteWaitingEvents(ctx, evtMask);
    }
}

static ULONG BtnSelectNextPollMs(_In_ PBTN_CTX ctx)
{
    if (ctx->IrqConnected > 0U) {
        BOOLEAN needInit = (!ctx->GameSwInitDone && ctx->GameSwBase != NULL && ctx->GameSwLen >= 0x2000U) ||
                           (!ctx->HallInitDone && ctx->HallBase != NULL && ctx->HallLen >= 0x2000U);
        BOOLEAN debouncing = needInit ||
                             (ctx->GameSwPending != ctx->GameSwStable) ||
                             (ctx->HallClosedPending != ctx->HallClosedStable);
        return debouncing ? BTN_IRQ_DEBOUNCE_POLL_MS : BTN_IRQ_SAFETY_POLL_MS;
    }
    return (InterlockedCompareExchange(&ctx->DisplayState, 0L, 0L) == 1L) ? POLL_ACTIVE_MS : POLL_IDLE_MS;
}

static VOID BtnArmPollTimerLocked(_In_ PBTN_CTX ctx)
{
    if (InterlockedCompareExchange(&ctx->InD0, 0L, 0L) == 0L || ctx->PollTimer == NULL) {
        return;
    }
    if (ctx->IrqConnected > 0U) {
        BOOLEAN needInit = (!ctx->GameSwInitDone && ctx->GameSwBase != NULL && ctx->GameSwLen >= 0x2000U) ||
                           (!ctx->HallInitDone && ctx->HallBase != NULL && ctx->HallLen >= 0x2000U);
        BOOLEAN debouncing = needInit ||
                             (ctx->GameSwPending != ctx->GameSwStable) ||
                             (ctx->HallClosedPending != ctx->HallClosedStable);
        if (!debouncing && InterlockedCompareExchange(&ctx->DisplayState, 0L, 0L) == 0L &&
            ctx->StandbyPollTimer != NULL) {
            (VOID)WdfTimerStop(ctx->PollTimer, FALSE);
            (VOID)WdfTimerStart(ctx->StandbyPollTimer, WDF_REL_TIMEOUT_IN_MS(BTN_IRQ_STANDBY_POLL_MS));
            return;
        }
        if (ctx->StandbyPollTimer != NULL) {
            (VOID)WdfTimerStop(ctx->StandbyPollTimer, FALSE);
        }
        (VOID)WdfTimerStart(ctx->PollTimer, WDF_REL_TIMEOUT_IN_MS(debouncing ? BTN_IRQ_DEBOUNCE_POLL_MS : BTN_IRQ_SAFETY_POLL_MS));
        return;
    }
    if (ctx->StandbyPollTimer != NULL) {
        (VOID)WdfTimerStop(ctx->StandbyPollTimer, FALSE);
    }
    (VOID)WdfTimerStart(ctx->PollTimer, WDF_REL_TIMEOUT_IN_MS(BtnSelectNextPollMs(ctx)));
}

static BOOLEAN BtnEvtGpioIsr(_In_ WDFINTERRUPT Interrupt, _In_ ULONG MessageID)
{
    PBTN_CTX ctx = GetBtnCtx(WdfInterruptGetDevice(Interrupt));
    UNREFERENCED_PARAMETER(MessageID);

    InterlockedIncrement(&ctx->IrqHits);
    if (InterlockedCompareExchange(&ctx->InD0, 0L, 0L) == 0L) {
        return TRUE;
    }
    BtnSampleAndProcess(ctx);
    WdfSpinLockAcquire(ctx->ProcessLock);
    if (InterlockedCompareExchange(&ctx->InD0, 0L, 0L) != 0L && ctx->PollTimer != NULL) {
        BOOLEAN needSettle = (!ctx->GameSwInitDone && ctx->GameSwBase != NULL && ctx->GameSwLen >= 0x2000U) ||
                             (!ctx->HallInitDone && ctx->HallBase != NULL && ctx->HallLen >= 0x2000U) ||
                             (ctx->GameSwPending != ctx->GameSwStable) ||
                             (ctx->HallClosedPending != ctx->HallClosedStable);
        if (needSettle) {
            if (ctx->StandbyPollTimer != NULL) {
                (VOID)WdfTimerStop(ctx->StandbyPollTimer, FALSE);
            }
            (VOID)WdfTimerStart(ctx->PollTimer, WDF_REL_TIMEOUT_IN_MS(BTN_IRQ_DEBOUNCE_POLL_MS));
        }
    }
    WdfSpinLockRelease(ctx->ProcessLock);
    return TRUE;
}

static VOID BtnPollTimerFunc(_In_ WDFTIMER Timer)
{
    PBTN_CTX ctx = GetBtnCtx(WdfTimerGetParentObject(Timer));
    BtnSampleAndProcess(ctx);
    WdfSpinLockAcquire(ctx->ProcessLock);
    BtnArmPollTimerLocked(ctx);
    WdfSpinLockRelease(ctx->ProcessLock);
}

static VOID BtnEvtIoDeviceControl(
    _In_ WDFQUEUE Queue,
    _In_ WDFREQUEST Request,
    _In_ size_t OutputBufferLength,
    _In_ size_t InputBufferLength,
    _In_ ULONG IoControlCode
    )
{
    PBTN_CTX ctx = GetBtnCtx(WdfIoQueueGetDevice(Queue));
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    size_t info = 0;

    if (IoControlCode == IOCTL_NP05J_GET_BTN_STATE && OutputBufferLength >= sizeof(NP05J_BUTTONS_HALL_STATE)) {
        NP05J_BUTTONS_HALL_STATE *out = NULL;
        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), (PVOID *)&out, NULL);
        if (NT_SUCCESS(status)) {
            WdfSpinLockAcquire(ctx->StateLock);
            *out = ctx->State;
            WdfSpinLockRelease(ctx->StateLock);
            info = sizeof(*out);
        }
    } else if (IoControlCode == IOCTL_NP05J_BTN_WAIT_EVENT && OutputBufferLength >= sizeof(NP05J_BTN_EVENT)) {
        /* Inverted-call: park request in manual queue until a hardware button/switch/hall event arrives */
        ULONGLONG now100ns = KeQueryInterruptTime();
        BOOLEAN deliverPendingLong = FALSE;

        WdfSpinLockAcquire(ctx->ProcessLock);
        ctx->LastWaitEventSeen100ns = now100ns;
        if (ctx->PendingLongUntil100ns != 0ULL) {
            if (now100ns <= ctx->PendingLongUntil100ns) {
                deliverPendingLong = TRUE;
            }
            ctx->PendingLongUntil100ns = 0ULL;
        }
        WdfSpinLockRelease(ctx->ProcessLock);

        if (deliverPendingLong) {
            NP05J_BTN_EVENT *ev = NULL;
            status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*ev), (PVOID *)&ev, NULL);
            if (NT_SUCCESS(status) && ev != NULL) {
                WdfSpinLockAcquire(ctx->StateLock);
                NP05J_BUTTONS_HALL_STATE snap = ctx->State;
                WdfSpinLockRelease(ctx->StateLock);
                ev->EventMask = NP05J_BTN_EVT_POWER_LONG | NP05J_BTN_EVT_POWER;
                ev->Sequence  = (ULONG)InterlockedIncrement(&ctx->EventSequence);
                ev->State     = snap;
                WdfRequestCompleteWithInformation(Request, STATUS_SUCCESS, sizeof(*ev));
                return;
            }
        }

        status = WdfRequestForwardToIoQueue(Request, ctx->EventQueue);
        if (NT_SUCCESS(status)) {
            /* Close race window between ProcessLock release and queue forward: if POWER_LONG latched
             * PendingLongUntil100ns in between, immediately complete our newly parked waiter! */
            BOOLEAN lateLong = FALSE;
            ULONGLONG now2 = KeQueryInterruptTime();
            WdfSpinLockAcquire(ctx->ProcessLock);
            if (ctx->PendingLongUntil100ns != 0ULL) {
                if (now2 <= ctx->PendingLongUntil100ns) {
                    lateLong = TRUE;
                }
                ctx->PendingLongUntil100ns = 0ULL;
            }
            WdfSpinLockRelease(ctx->ProcessLock);
            if (lateLong) {
                (VOID)CompleteWaitingEvents(ctx, NP05J_BTN_EVT_POWER_LONG | NP05J_BTN_EVT_POWER);
            }
            return;
        }
    } else if (IoControlCode == IOCTL_NP05J_BTN_SET_CFG && InputBufferLength >= sizeof(NP05J_BTN_CFG)) {
        NP05J_BTN_CFG *cfg = NULL;
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(*cfg), (PVOID *)&cfg, NULL);
        if (NT_SUCCESS(status)) {
            WdfSpinLockAcquire(ctx->StateLock);
            ctx->HallLidSleepEnable = cfg->HallLidSleepEnable ? 1U : 0U;
            ctx->PowerButtonEnable  = cfg->PowerButtonEnable ? 1U : 0U;
            WdfSpinLockRelease(ctx->StateLock);
        }
    } else if (IoControlCode == IOCTL_NP05J_GET_BTN_DIAG && OutputBufferLength >= sizeof(NP05J_BTN_DIAG)) {
        NP05J_BTN_DIAG *diag = NULL;
        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*diag), (PVOID *)&diag, NULL);
        if (NT_SUCCESS(status)) {
            WdfSpinLockAcquire(ctx->ProcessLock);
            BOOLEAN wakePending = (ctx->WakeEscalateDue100ns != 0ULL) ? TRUE : FALSE;
            ULONG wakeEscEn = ctx->WakeEscalateEnable;
            WdfSpinLockRelease(ctx->ProcessLock);

            RtlZeroMemory(diag, sizeof(*diag));
            diag->Version             = NP05J_BTN_DIAG_VERSION;
            diag->StructSize          = (ULONG)sizeof(*diag);
            diag->DisplayState        = InterlockedCompareExchange(&ctx->DisplayState, 0L, 0L);
            diag->InD0                = InterlockedCompareExchange(&ctx->InD0, 0L, 0L);
            diag->WakeEscalateEnable  = wakeEscEn;
            diag->WakePending         = wakePending ? 1U : 0U;
            diag->WakeAttempts        = InterlockedCompareExchange(&ctx->WakeAttempts, 0L, 0L);
            diag->WakeStage1Ok        = InterlockedCompareExchange(&ctx->WakeStage1Ok, 0L, 0L);
            diag->WakeStage2Escalated = InterlockedCompareExchange(&ctx->WakeStage2Escalated, 0L, 0L);
            diag->HallWakeAttempts    = InterlockedCompareExchange(&ctx->HallWakeAttempts, 0L, 0L);
            diag->SleepRequests       = InterlockedCompareExchange(&ctx->SleepRequests, 0L, 0L);
            info = sizeof(*diag);
        }
    }

    WdfRequestCompleteWithInformation(Request, status, info);
}

static VOID LoadButtonsRegistryOverrides(_In_ WDFDRIVER Driver, _Inout_ PBTN_CTX Ctx)
{
    WDFKEY key = NULL;
    UNICODE_STRING valName;
    ULONG val = 0;

    if (!NT_SUCCESS(WdfDriverOpenParametersRegistryKey(Driver, KEY_READ, WDF_NO_OBJECT_ATTRIBUTES, &key)) || key == NULL) {
        return;
    }
    RtlInitUnicodeString(&valName, L"InvertGameSwitch");
    if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
        Ctx->InvertGameSwitch = (val != 0U) ? 1U : 0U;
    }
    RtlInitUnicodeString(&valName, L"HallLidSleepEnable");
    if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
        Ctx->HallLidSleepEnable = (val != 0U) ? 1U : 0U;
    }
    RtlInitUnicodeString(&valName, L"PowerButtonEnable");
    if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
        Ctx->PowerButtonEnable = (val != 0U) ? 1U : 0U;
    }
    RtlInitUnicodeString(&valName, L"PowerLongPressMs");
    if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val)) && val >= 500U && val <= 8000U) {
        Ctx->PowerLongPress100ns = MS_TO_100NS(val);
    }
    RtlInitUnicodeString(&valName, L"SurfaceChordsEnable");
    if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
        Ctx->SurfaceChordsEnable = (val != 0U) ? 1U : 0U;
    }
    RtlInitUnicodeString(&valName, L"WakeEscalateEnable");
    if (NT_SUCCESS(WdfRegistryQueryULong(key, &valName, &val))) {
        Ctx->WakeEscalateEnable = (val != 0U) ? 1U : 0U;
    }
    WdfRegistryClose(key);
}

static NTSTATUS BtnEvtD0Entry(
    _In_ WDFDEVICE Device,
    _In_ WDF_POWER_DEVICE_STATE PreviousState
    )
{
    PBTN_CTX ctx = GetBtnCtx(Device);
    ULONG keys = (ULONG)InterlockedCompareExchange(&ctx->PmicKeyMask, 0, 0);
    ULONGLONG now100ns = KeQueryInterruptTime();
    UNREFERENCED_PARAMETER(PreviousState);

    WdfSpinLockAcquire(ctx->ProcessLock);
    ctx->PowerPressActive      = FALSE;
    ctx->PowerChordUsed        = FALSE;
    ctx->PowerLongSent         = FALSE;
    /* Seed from live PMIC key mask so a wake press still held across D0Entry
     * does NOT emit a spurious release -> HID 0x81 Power Down re-sleep bounce. */
    ctx->LastPowerBit          = (keys & NP05J_PMIC_KEY_POWER_BIT) ? 1U : 0U;
    ctx->LastConsumerBits      =
        ((keys & NP05J_PMIC_KEY_VOLUP_BIT)   ? 0x01U : 0U) |
        ((keys & NP05J_PMIC_KEY_VOLDOWN_BIT) ? 0x02U : 0U);
    ctx->KeyReleaseDue100ns    = 0ULL;
    ctx->PowerHoldDue100ns     = 0ULL;
    ctx->PendingLongUntil100ns = 0ULL;
    ctx->PwrPulseDue100ns      = 0ULL;
    ctx->HallPulseDue100ns     = 0ULL;
    ctx->WakeEscalateDue100ns  = 0ULL;
    ctx->PowerGuardUntil100ns  = now100ns + MS_TO_100NS(POWER_WAKE_GUARD_MS);
    ctx->HallGuardUntil100ns   = 0ULL;
    ctx->PwrPulseBits          = 0x00U;
    ctx->HallPulseBits         = 0x00U;
    /* HMI-17: Seed GameSwStable & HallClosedStable once in D0Entry so the first flip/Hall
     * trigger in the first 2 seconds after boot is never swallowed as an initial seed. */
    if (!ctx->GameSwInitDone && ctx->GameSwBase != NULL && ctx->GameSwLen >= 0x2000U) {
        ULONG g198 = READ_REGISTER_ULONG((PULONG)((PUCHAR)ctx->GameSwBase + 0x0000 + TLMM_IN_OUT_OFF)) & 1U;
        ULONG g199 = READ_REGISTER_ULONG((PULONG)((PUCHAR)ctx->GameSwBase + 0x1000 + TLMM_IN_OUT_OFF)) & 1U;
        WdfSpinLockAcquire(ctx->StateLock);
        ctx->State.RawGpio198 = g198;
        ctx->State.RawGpio199 = g199;
        if (g198 != g199) {
            ULONG sw = (g198 == 0U && g199 == 1U) ? 1U : 0U;
            if (ctx->InvertGameSwitch) sw ^= 1U;
            ctx->GameSwInitDone          = TRUE;
            ctx->GameSwStable            = sw;
            ctx->GameSwPending           = sw;
            ctx->GameSwPendingSince100ns = 0ULL;
            ctx->State.GameSwitchOn      = sw;
        }
        WdfSpinLockRelease(ctx->StateLock);
    } else if (ctx->GameSwInitDone) {
        ctx->GameSwPending           = ctx->GameSwStable;
        ctx->GameSwPendingSince100ns = 0ULL;
    }
    if (!ctx->HallInitDone && ctx->HallBase != NULL && ctx->HallLen >= 0x2000U) {
        ULONG g65 = READ_REGISTER_ULONG((PULONG)((PUCHAR)ctx->HallBase + 0x0000 + TLMM_IN_OUT_OFF)) & 1U;
        ULONG g66 = READ_REGISTER_ULONG((PULONG)((PUCHAR)ctx->HallBase + 0x1000 + TLMM_IN_OUT_OFF)) & 1U;
        ULONG h1 = (g65 == 0U) ? 1U : 0U;
        ULONG h2 = (g66 == 0U) ? 1U : 0U;
        ULONG closed = (h1 || h2) ? 1U : 0U;
        ctx->HallInitDone          = TRUE;
        ctx->HallClosedStable      = closed;
        ctx->HallClosedPending     = closed;
        ctx->HallPendingSince100ns = 0ULL;
        WdfSpinLockAcquire(ctx->StateLock);
        ctx->State.RawGpio65 = g65;
        ctx->State.RawGpio66 = g66;
        ctx->State.Hall1Near = h1;
        ctx->State.Hall2Near = h2;
        WdfSpinLockRelease(ctx->StateLock);
    } else if (ctx->HallInitDone) {
        ctx->HallClosedPending     = ctx->HallClosedStable;
        ctx->HallPendingSince100ns = 0ULL;
    }
    /* Ensure zero stuck keyboard modifiers/keys after resume */
    SendKeyReport(ctx, 0x00U);
    WdfSpinLockRelease(ctx->ProcessLock);

    if (ctx->EventQueue != NULL) {
        WdfIoQueueStart(ctx->EventQueue);
    }
    WdfSpinLockAcquire(ctx->ProcessLock);
    InterlockedExchange(&ctx->InD0, 1L);
    BtnArmPollTimerLocked(ctx);
    WdfSpinLockRelease(ctx->ProcessLock);
    return STATUS_SUCCESS;
}

static NTSTATUS BtnEvtD0Exit(
    _In_ WDFDEVICE Device,
    _In_ WDF_POWER_DEVICE_STATE TargetState
    )
{
    PBTN_CTX ctx = GetBtnCtx(Device);

    /* Clear InD0 under ProcessLock so no concurrent callback can re-arm PollTimer/ReleaseTimer/PmicDpc */
    WdfSpinLockAcquire(ctx->ProcessLock);
    InterlockedExchange(&ctx->InD0, 0L);
    WdfSpinLockRelease(ctx->ProcessLock);

    if (ctx->PollTimer != NULL)        (VOID)WdfTimerStop(ctx->PollTimer, TRUE);
    if (ctx->StandbyPollTimer != NULL) (VOID)WdfTimerStop(ctx->StandbyPollTimer, TRUE);
    if (ctx->ReleaseTimer != NULL)     (VOID)WdfTimerStop(ctx->ReleaseTimer, TRUE);
    if (ctx->PmicDpc != NULL)      (VOID)WdfDpcCancel(ctx->PmicDpc, TRUE);

    if (TargetState >= WdfPowerDeviceD3Final && ctx->EventQueue != NULL) {
        WdfIoQueuePurgeSynchronously(ctx->EventQueue);
    }

    /* Flush any held HID reports so Windows never sees stuck keys/buttons across suspend */
    WdfSpinLockAcquire(ctx->ProcessLock);
    ctx->WakeEscalateDue100ns = 0ULL;
    ctx->PowerHoldDue100ns    = 0ULL;
    ctx->PendingLongUntil100ns = 0ULL;
    ctx->KeyReleaseDue100ns   = 0ULL;
    SendKeyReport(ctx, 0x00U);
    if (ctx->PwrPulseDue100ns != 0ULL || ctx->HallPulseDue100ns != 0ULL || ctx->ActiveSysCtrlBits != 0x00U) {
        ctx->PwrPulseDue100ns  = 0ULL;
        ctx->HallPulseDue100ns = 0ULL;
        ctx->PwrPulseBits      = 0x00U;
        ctx->HallPulseBits     = 0x00U;
        SendSystemControlReport(ctx, 0x00U);
    }
    if (ctx->LastConsumerBits != 0U) {
        ctx->LastConsumerBits = 0U;
        SendConsumerReport(ctx, 0x00U);
    }
    ctx->PowerPressActive = FALSE;
    ctx->PowerChordUsed   = FALSE;
    ctx->PowerLongSent    = FALSE;
    ctx->LastPowerBit     = 0U;
    WdfSpinLockRelease(ctx->ProcessLock);

    return STATUS_SUCCESS;
}

/*
 * v2.8 WP-4 — connect up to 4 optional secondary GpioInt resources (Hall 65/66, GameSw 198/199)
 * routed through \_SB.GIO0. Current DSDT without GpioInt cleanly falls back to 200 ms polling.
 */
static VOID BtnCreateOptionalGpioInterrupts(
    _In_ WDFDEVICE Device,
    _Inout_ PBTN_CTX Ctx,
    _In_ WDFCMRESLIST ResourcesRaw,
    _In_ WDFCMRESLIST ResourcesTranslated
    )
{
    ULONG count = WdfCmResourceListGetCount(ResourcesTranslated);
    ULONG created = 0U;

    for (ULONG i = 0; i < count && created < BTN_IRQ_MAX_COUNT; i++) {
        PCM_PARTIAL_RESOURCE_DESCRIPTOR desc = WdfCmResourceListGetDescriptor(ResourcesTranslated, i);
        PCM_PARTIAL_RESOURCE_DESCRIPTOR raw  = WdfCmResourceListGetDescriptor(ResourcesRaw, i);
        WDF_INTERRUPT_CONFIG icfg;
        NTSTATUS st;

        if (desc == NULL || raw == NULL || desc->Type != CmResourceTypeInterrupt) {
            continue;
        }
        if ((desc->Flags & CM_RESOURCE_INTERRUPT_SECONDARY_INTERRUPT) == 0U) {
            continue;
        }
        /* HMI-18: Ignore level-sensitive GpioInt to prevent IRQ storms (match Np05jHaptics.c) */
        if ((desc->Flags & CM_RESOURCE_INTERRUPT_LATCHED) == 0U) {
            KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
                "[Np05jButtonsHall] GpioInt #%lu is level-sensitive — ignored (use Edge)\n", created));
            continue;
        }

        WDF_INTERRUPT_CONFIG_INIT(&icfg, BtnEvtGpioIsr, NULL);
        icfg.PassiveHandling     = TRUE;
        icfg.CanWakeDevice       = ((desc->Flags & CM_RESOURCE_INTERRUPT_WAKE_HINT) != 0U) ? TRUE : FALSE;
        icfg.InterruptRaw        = raw;
        icfg.InterruptTranslated = desc;
        st = WdfInterruptCreate(Device, &icfg, WDF_NO_OBJECT_ATTRIBUTES, &Ctx->Irq[created]);
        if (!NT_SUCCESS(st) && icfg.CanWakeDevice) {
            icfg.CanWakeDevice = FALSE;
            st = WdfInterruptCreate(Device, &icfg, WDF_NO_OBJECT_ATTRIBUTES, &Ctx->Irq[created]);
        }
        if (NT_SUCCESS(st)) {
            created++;
        } else {
            Ctx->Irq[created] = NULL;
            KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
                "[Np05jButtonsHall] WdfInterruptCreate(GpioInt #%lu) failed 0x%08x -> poll fallback\n",
                created, st));
        }
    }
    Ctx->IrqConnected = created;
}

static NTSTATUS BtnEvtPrepareHardware(
    _In_ WDFDEVICE Device,
    _In_ WDFCMRESLIST ResourcesRaw,
    _In_ WDFCMRESLIST ResourcesTranslated
    )
{
    PBTN_CTX ctx = GetBtnCtx(Device);
    ULONG count = WdfCmResourceListGetCount(ResourcesTranslated);
    UNICODE_STRING cbName;
    OBJECT_ATTRIBUTES oa;

    ctx->HallLidSleepEnable   = 1U;
    ctx->PowerButtonEnable    = 1U;
    ctx->InvertGameSwitch     = 0U;
    ctx->DisplayState         = 1L;
    ctx->InD0                 = 0L;
    ctx->PowerGuardUntil100ns   = 0ULL;
    ctx->PowerHoldDue100ns      = 0ULL;
    ctx->PendingLongUntil100ns  = 0ULL;
    ctx->LastWaitEventSeen100ns = 0ULL;
    ctx->PowerLongPress100ns    = MS_TO_100NS(POWER_LONG_DEFAULT_MS);
    ctx->SurfaceChordsEnable  = 1U;
    ctx->WakeEscalateEnable   = 1U;
    ctx->IrqHits              = 0;
    LoadButtonsRegistryOverrides(WdfGetDriver(), ctx);

    for (ULONG i = 0; i < count; i++) {
        PCM_PARTIAL_RESOURCE_DESCRIPTOR desc = WdfCmResourceListGetDescriptor(ResourcesTranslated, i);
        if (desc->Type != CmResourceTypeMemory) continue;

        ULONGLONG phys = (ULONGLONG)desc->u.Memory.Start.QuadPart;
        ULONG len = desc->u.Memory.Length;
        PVOID mapped = MmMapIoSpaceEx(desc->u.Memory.Start, len, PAGE_READWRITE | PAGE_NOCACHE);
        if (mapped == NULL) continue;

        if (phys == 0x0F1C6000ULL) {
            ctx->GameSwBase = mapped; ctx->GameSwLen = len;
        } else if (phys == 0x0F141000ULL) {
            ctx->HallBase = mapped; ctx->HallLen = len;
        } else {
            MmUnmapIoSpace(mapped, len);
        }
    }

    if (ctx->GameSwBase == NULL) {
        PHYSICAL_ADDRESS pa; pa.QuadPart = 0x0F1C6000LL;
        ctx->GameSwBase = MmMapIoSpaceEx(pa, 0x2000U, PAGE_READWRITE | PAGE_NOCACHE);
        if (ctx->GameSwBase != NULL) ctx->GameSwLen = 0x2000U;
    }
    if (ctx->HallBase == NULL) {
        PHYSICAL_ADDRESS pa; pa.QuadPart = 0x0F141000LL;
        ctx->HallBase = MmMapIoSpaceEx(pa, 0x2000U, PAGE_READWRITE | PAGE_NOCACHE);
        if (ctx->HallBase != NULL) ctx->HallLen = 0x2000U;
    }

    /* Safe TLMM input-enable verify: ensure OE bit 9 is clear without altering pull/drive */
    if (ctx->GameSwBase != NULL && ctx->GameSwLen >= 0x2000U) {
        for (ULONG g = 0; g < 2U; g++) {
            ULONG cfg = READ_REGISTER_ULONG((PULONG)((PUCHAR)ctx->GameSwBase + (g * 0x1000U) + TLMM_CFG_OFF));
            if ((cfg & TLMM_CFG_OE_BIT) != 0U) {
                WRITE_REGISTER_ULONG((PULONG)((PUCHAR)ctx->GameSwBase + (g * 0x1000U) + TLMM_CFG_OFF), cfg & ~TLMM_CFG_OE_BIT);
            }
        }
    }
    if (ctx->HallBase != NULL && ctx->HallLen >= 0x2000U) {
        for (ULONG g = 0; g < 2U; g++) {
            ULONG cfg = READ_REGISTER_ULONG((PULONG)((PUCHAR)ctx->HallBase + (g * 0x1000U) + TLMM_CFG_OFF));
            if ((cfg & TLMM_CFG_OE_BIT) != 0U) {
                WRITE_REGISTER_ULONG((PULONG)((PUCHAR)ctx->HallBase + (g * 0x1000U) + TLMM_CFG_OFF), cfg & ~TLMM_CFG_OE_BIT);
            }
        }
    }

    if (ctx->IrqConnected == 0U && ctx->Irq[0] == NULL) {
        BtnCreateOptionalGpioInterrupts(Device, ctx, ResourcesRaw, ResourcesTranslated);
    }

    RtlInitUnicodeString(&cbName, NP05J_PMIC_KEYS_CALLBACK_NAME);
    InitializeObjectAttributes(&oa, &cbName, OBJ_CASE_INSENSITIVE | OBJ_PERMANENT, NULL, NULL);
    if (NT_SUCCESS(ExCreateCallback(&ctx->PmicCbObj, &oa, TRUE, TRUE))) {
        ctx->PmicCbReg = ExRegisterCallback(ctx->PmicCbObj, PmicKeysCallbackFunc, ctx);
    }

    (VOID)PoRegisterPowerSettingCallback(
        WdfDeviceWdmGetDeviceObject(Device),
        &NP05J_GUID_CONSOLE_DISPLAY_STATE,
        BtnDisplayPowerCallback,
        ctx,
        &ctx->DisplayPowerCbReg
    );

    /* HMI-09: VHF lifecycle moved to BtnEvtSelfManagedIoInit / BtnEvtSelfManagedIoCleanup
     * so PnP resource rebalance NEVER calls VhfDelete(..., TRUE) inside ReleaseHardware (BSOD 0x9F). */

    /* PollTimer is started cleanly in BtnEvtD0Entry (avoids duplicate start before D0) */
    KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
        "[Np05jButtonsHall] v2.18 (TimestampDebounce+D0Seed+LatchedWakeIrq+VhfSelfManagedIo): GameSw=%p Hall=%p VHF=%u Irq=%lu PowerBtn=%u HallLid=%u InvSw=%u Disp=%ld\n",
        ctx->GameSwBase, ctx->HallBase, ctx->VhfStarted, ctx->IrqConnected,
        ctx->PowerButtonEnable, ctx->HallLidSleepEnable, ctx->InvertGameSwitch, ctx->DisplayState));
    return STATUS_SUCCESS;
}

static NTSTATUS BtnEvtSelfManagedIoInit(_In_ WDFDEVICE Device)
{
    PBTN_CTX ctx = GetBtnCtx(Device);

    if (ctx->VhfHandle == NULL) {
        VHF_CONFIG vhfCfg;
        VHFHANDLE h = NULL;
        NTSTATUS status;

        VHF_CONFIG_INIT(&vhfCfg, WdfDeviceWdmGetDeviceObject(Device), sizeof(gBtnHidDescriptor), (PUCHAR)gBtnHidDescriptor);
        vhfCfg.VendorID      = 0x19D2;
        vhfCfg.ProductID     = 0x0504;
        vhfCfg.VersionNumber = 0x0218;
        status = VhfCreate(&vhfCfg, &h);
        if (NT_SUCCESS(status)) {
            status = VhfStart(h);
            if (NT_SUCCESS(status)) {
                WdfSpinLockAcquire(ctx->ProcessLock);
                ctx->VhfHandle  = h;
                ctx->VhfStarted = TRUE;
                WdfSpinLockRelease(ctx->ProcessLock);
            } else {
                VhfDelete(h, TRUE);
            }
        }
        KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
            "[Np05jButtonsHall] SelfManagedIoInit: VHF started=%u status=0x%08x\n",
            ctx->VhfStarted, status));
    }
    return STATUS_SUCCESS;
}

static VOID BtnEvtSelfManagedIoCleanup(_In_ WDFDEVICE Device)
{
    PBTN_CTX ctx = GetBtnCtx(Device);
    VHFHANDLE h = NULL;

    if (ctx->ProcessLock != NULL) {
        WdfSpinLockAcquire(ctx->ProcessLock);
        h               = ctx->VhfHandle;
        ctx->VhfHandle  = NULL;
        ctx->VhfStarted = FALSE;
        WdfSpinLockRelease(ctx->ProcessLock);
    } else {
        h               = ctx->VhfHandle;
        ctx->VhfHandle  = NULL;
        ctx->VhfStarted = FALSE;
    }

    if (h != NULL) {
        VhfDelete(h, TRUE);
    }
}

static NTSTATUS BtnEvtReleaseHardware(_In_ WDFDEVICE Device, _In_ WDFCMRESLIST ResourcesTranslated)
{
    PBTN_CTX ctx = GetBtnCtx(Device);
    UNREFERENCED_PARAMETER(ResourcesTranslated);

    if (ctx->ProcessLock != NULL) {
        WdfSpinLockAcquire(ctx->ProcessLock);
        InterlockedExchange(&ctx->InD0, 0L);
        WdfSpinLockRelease(ctx->ProcessLock);
    } else {
        InterlockedExchange(&ctx->InD0, 0L);
    }

    if (ctx->DisplayPowerCbReg) { PoUnregisterPowerSettingCallback(ctx->DisplayPowerCbReg); ctx->DisplayPowerCbReg = NULL; }
    if (ctx->PmicCbReg) { ExUnregisterCallback(ctx->PmicCbReg); ctx->PmicCbReg = NULL; }

    if (ctx->PollTimer != NULL)        (VOID)WdfTimerStop(ctx->PollTimer, TRUE);
    if (ctx->StandbyPollTimer != NULL) (VOID)WdfTimerStop(ctx->StandbyPollTimer, TRUE);
    if (ctx->ReleaseTimer != NULL)     (VOID)WdfTimerStop(ctx->ReleaseTimer, TRUE);
    if (ctx->PmicDpc != NULL)      (VOID)WdfDpcCancel(ctx->PmicDpc, TRUE);

    if (ctx->EventQueue != NULL) {
        WdfIoQueuePurgeSynchronously(ctx->EventQueue);
    }

    /* WDFINTERRUPT objects are owned by WDF: preserve ctx->Irq[] across PnP rebalance (never duplicate!) */
    /* VHF handle is preserved across PnP rebalance and deleted once in BtnEvtSelfManagedIoCleanup (HMI-09). */

    if (ctx->PmicCbObj) { ObDereferenceObject(ctx->PmicCbObj); ctx->PmicCbObj = NULL; }
    if (ctx->GameSwBase){ MmUnmapIoSpace(ctx->GameSwBase, ctx->GameSwLen); ctx->GameSwBase = NULL; }
    if (ctx->HallBase)  { MmUnmapIoSpace(ctx->HallBase, ctx->HallLen); ctx->HallBase = NULL; }
    return STATUS_SUCCESS;
}

static NTSTATUS BtnEvtDeviceAdd(_In_ WDFDRIVER Driver, _Inout_ PWDFDEVICE_INIT DeviceInit)
{
    WDF_PNPPOWER_EVENT_CALLBACKS pnp;
    WDF_OBJECT_ATTRIBUTES attrs;
    WDF_TIMER_CONFIG timerCfg, relTimerCfg;
    WDF_DPC_CONFIG dpcCfg;
    WDF_IO_QUEUE_CONFIG qCfg, evQCfg;
    WDFDEVICE device;
    PBTN_CTX ctx;
    NTSTATUS status;
    UNICODE_STRING symLink;

    UNREFERENCED_PARAMETER(Driver);

    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&pnp);
    pnp.EvtDevicePrepareHardware      = BtnEvtPrepareHardware;
    pnp.EvtDeviceReleaseHardware      = BtnEvtReleaseHardware;
    pnp.EvtDeviceD0Entry              = BtnEvtD0Entry;
    pnp.EvtDeviceD0Exit               = BtnEvtD0Exit;
    pnp.EvtDeviceSelfManagedIoInit    = BtnEvtSelfManagedIoInit;
    pnp.EvtDeviceSelfManagedIoCleanup = BtnEvtSelfManagedIoCleanup;
    WdfDeviceInitSetPnpPowerEventCallbacks(DeviceInit, &pnp);

    /* PnP FDO remains unnamed; device stack SDDL is applied via INF [DDInstall.HW] HKR,,Security */

    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attrs, BTN_CTX);
    status = WdfDeviceCreate(&DeviceInit, &attrs, &device);
    if (!NT_SUCCESS(status)) return status;

    ctx = GetBtnCtx(device);

    {
        WDF_OBJECT_ATTRIBUTES lockAttrs;
        WDF_OBJECT_ATTRIBUTES_INIT(&lockAttrs);
        lockAttrs.ParentObject = device;
        status = WdfSpinLockCreate(&lockAttrs, &ctx->ProcessLock);
        if (!NT_SUCCESS(status)) return status;

        WDF_OBJECT_ATTRIBUTES_INIT(&lockAttrs);
        lockAttrs.ParentObject = device;
        status = WdfSpinLockCreate(&lockAttrs, &ctx->StateLock);
        if (!NT_SUCCESS(status)) return status;
    }

    RtlInitUnicodeString(&symLink, NP05J_BTN_SYMLINK);
    (VOID)WdfDeviceCreateSymbolicLink(device, &symLink);

    /* One-shot timer dynamically re-armed at 200 ms (fallback) or 2000 ms / 40 ms (GpioInt mode)
     * v2.19.0.0: UseHighResolutionTimer=TRUE (TolerableDelay=0) so DRIPS Idle Resiliency never
     * coalesces/freezes Hall lid wake or HID 0x81/0x83 wake pulse release & Stage-2 escalation! */
    WDF_TIMER_CONFIG_INIT(&timerCfg, BtnPollTimerFunc);
    timerCfg.TolerableDelay         = 0U;
    timerCfg.UseHighResolutionTimer = TRUE;
    WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
    attrs.ParentObject = device;
    status = WdfTimerCreate(&timerCfg, &attrs, &ctx->PollTimer);
    if (!NT_SUCCESS(status)) return status;

    WDF_TIMER_CONFIG_INIT(&timerCfg, BtnPollTimerFunc);
    timerCfg.TolerableDelay         = BTN_STANDBY_TOLERABLE_MS;
    timerCfg.UseHighResolutionTimer = FALSE;
    WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
    attrs.ParentObject = device;
    status = WdfTimerCreate(&timerCfg, &attrs, &ctx->StandbyPollTimer);
    if (!NT_SUCCESS(status)) return status;

    WDF_TIMER_CONFIG_INIT(&relTimerCfg, BtnReleaseTimerFunc);
    relTimerCfg.TolerableDelay         = 0U;
    relTimerCfg.UseHighResolutionTimer = TRUE;
    WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
    attrs.ParentObject = device;
    status = WdfTimerCreate(&relTimerCfg, &attrs, &ctx->ReleaseTimer);
    if (!NT_SUCCESS(status)) return status;

    WDF_DPC_CONFIG_INIT(&dpcCfg, PmicKeysDpcFunc);
    WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
    attrs.ParentObject = device;
    status = WdfDpcCreate(&dpcCfg, &attrs, &ctx->PmicDpc);
    if (!NT_SUCCESS(status)) return status;

    WDF_IO_QUEUE_CONFIG_INIT(&evQCfg, WdfIoQueueDispatchManual);
    evQCfg.PowerManaged = WdfFalse;
    status = WdfIoQueueCreate(device, &evQCfg, WDF_NO_OBJECT_ATTRIBUTES, &ctx->EventQueue);
    if (!NT_SUCCESS(status)) return status;

    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&qCfg, WdfIoQueueDispatchParallel);
    qCfg.PowerManaged       = WdfFalse;
    qCfg.EvtIoDeviceControl = BtnEvtIoDeviceControl;
    return WdfIoQueueCreate(device, &qCfg, WDF_NO_OBJECT_ATTRIBUTES, WDF_NO_HANDLE);
}

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    WDF_DRIVER_CONFIG cfg;
    WDF_DRIVER_CONFIG_INIT(&cfg, BtnEvtDeviceAdd);
    return WdfDriverCreate(DriverObject, RegistryPath, WDF_NO_OBJECT_ATTRIBUTES, &cfg, WDF_NO_HANDLE);
}
