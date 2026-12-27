/*
 * Np05jRgbLed.c — REDMAGIC Astra RGB LED & Fan Ring LED Controller (Awinic AW22xxx @ 0x6A)
 *                 + Windows 11 Dynamic Lighting (VHF HID LampArray Usage Page 0x59, 9 Lamps)
 * Target: nubia REDMAGIC Astra (NP05J, Qualcomm SM8750 "Sun"/"Pakala") — ACPI\NUBI0502
 *
 * v2.16.0.1 (Pack 18 / WP-1A, HARD GATE before DSDT enables \_SB.I2C3):
 *   - AW22xxx @ 0x6A is driven through a Windows SPB connection (Resource Hub WdfIoTarget, plain
 *     writes + IOCTL_SPB_EXECUTE_SEQUENCE for register reads) when RGB0 _CRS carries
 *     I2cSerialBusV2 (0x006A, ..., "\\_SB.I2C3"). In SPB mode the raw GENI SE at 0x0098C000 is never
 *     mapped/touched, GeniI2cInit is never called, and \KernelObjects\Np05jI2c3SpbOwned is published.
 *   - Legacy raw GENI path for 0x6A remains ONLY as fallback when RGB0 has NO SPB connection resource
 *     (old DSDT: Memory 0x0098C000 in _CRS). Every raw session holds the cross-driver
 *     \KernelObjects\Np05jI2c3RawGeniLock (shared with Np05jAudioAmp) and is refused while any SPB
 *     owner exists, so the raw path never runs concurrently with SPB.
 *   - REMOVED: dual NXP TFA98xx @ 0x34/0x35 support (tfa98xx.cnt parsing, TFA9874 power-up/watchdog,
 *     stream gate, Primary MI2S pinmux) — owned exclusively by Np05jAudioAmp (ACPI\NXP9874).
 *   - REMOVED: raw WCD9395/LPASS microphone bring-up MMIO (TLMM GPIO101 0x0F165000, LPASS LPI TLMM
 *     0x07760000, VA_MACRO 0x07660000, TX_MACRO 0x06AE0000, SWR2 0x07630000).
 *     Legacy IOCTLs 0x814..0x818 now return STATUS_NOT_SUPPORTED; NP05J_RGB_STATUS keeps its layout
 *     (TfaLeftRev/TfaRightRev always 0) for np05jctl / Np05jHwDaemon ABI compatibility.
 *
 * Phase 5 Production Parity features (kept):
 *   - Windows 11 Native Dynamic Lighting via VHF HID LampArray (Usage Page 0x59):
 *       * 9 addressable lamps: Lamps 0..7 = Rear Logo & Chassis Strip, Lamp 8 = Active Fan Ring
 *       * Full Feature Reports: ID 1 (LampArrayAttributes), ID 2/3 (LampAttributes Req/Resp),
 *         ID 4 (LampMultiUpdate), ID 5 (LampRangeUpdate), ID 6 (LampArrayControl AutonomousMode)
 *   - Seamless handoff: when Windows Dynamic Lighting sets AutonomousMode=0, LampArray RGB
 *     drives AW22xxx directly; when AutonomousMode=1, REDMAGIC Control Center effects take over!
 *   - IOCTL_NP05J_RGB_SET_LAMPS (0x813) for direct 9-lamp per-zone RGB updates from Control Center.
 */

#include <ntddk.h>
#include <wdf.h>
#include <vhf.h>
#include <spb.h>
#define RESHUB_USE_HELPER_ROUTINES
#include <reshub.h>
#include "../Common/Np05jHwBus.h"

/* GUID_CONSOLE_DISPLAY_STATE {6FE69556-704A-47A0-8F24-C28D936FDA47} (0=Off, 1=On, 2=Dimmed) */
static const GUID RGB_GUID_CONSOLE_DISPLAY_STATE =
    { 0x6fe69556U, 0x704aU, 0x47a0U, { 0x8f, 0x24, 0xc2, 0x8d, 0x93, 0x6f, 0xda, 0x47 } };

#define AW22XXX_I2C_ADDR            0x6AU
#define NP05J_I2C3_SE_PA            0x0098C000ULL /* legacy raw fallback only (no SPB resource) */
#define NP05J_AW22_RST_TLMM_PA      0x0F1AD000ULL /* APPS TLMM GPIO 173 (AW22xxx reset-n) */

#define TLMM_CFG_OFF                0x00U
#define TLMM_IN_OUT_OFF             0x04U
#define TLMM_CFG_OUT_6MA_PU         0x00000283U

#define RGB_ANIM_INTERVAL_MS        100U /* 10 Hz throttled animation to save I2C3 bandwidth */
#define NP05J_LAMP_COUNT            9U   /* Lamps 0..7 = Chassis/Logo, Lamp 8 = Fan Ring */

/* User-mode IOCTLs on \\.\Np05jRgbLed */
#define NP05J_RGB_SYMLINK           L"\\DosDevices\\Np05jRgbLed"
#define IOCTL_NP05J_RGB_SET_STATE   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x810, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_RGB_GET_STATE   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x811, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_RGB_SET_LAMPS   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x813, METHOD_BUFFERED, FILE_ANY_ACCESS)
/* Retired in v2.16.0.1 (WP-1A): TFA98xx -> Np05jAudioAmp, WCD9395 mic MMIO removed. Return STATUS_NOT_SUPPORTED. */
#define IOCTL_NP05J_TFA_GET_DIAG    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x814, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_TFA_REINIT      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x815, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_TFA_REARM       CTL_CODE(FILE_DEVICE_UNKNOWN, 0x816, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_MIC_INIT        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x817, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_MIC_DIAG        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x818, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_RGB_GET_REGS    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x819, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define RGB_MODE_OFF                0U
#define RGB_MODE_SOLID              1U
#define RGB_MODE_BREATHING          2U
#define RGB_MODE_RAINBOW            3U
#define RGB_MODE_GAMING_PULSE       4U
#define RGB_MODE_CYBER_NEON         5U

typedef struct _NP05J_RGB_STATE {
    ULONG  Mode;          /* 0=Off, 1=Solid, 2=Breathing, 3=Rainbow, 4=GamingPulse, 5=CyberNeon */
    UCHAR  R;
    UCHAR  G;
    UCHAR  B;
    UCHAR  Brightness;
    UCHAR  FanLedEnable;
    UCHAR  FanR;
    UCHAR  FanG;
    UCHAR  FanB;
    UCHAR  Speed;
    UCHAR  Imax;
    UCHAR  Reserved[2];
} NP05J_RGB_STATE;

typedef struct _NP05J_RGB_STATUS {
    ULONG            ChipDetected;
    UCHAR            ChipId;       /* 0x18=AW22118, 0x27=AW22127 */
    UCHAR            DynamicLightingActive; /* 1 = Win11 LampArray (AutonomousMode=0) */
    UCHAR            Reserved[2];
    USHORT           TfaLeftRev;
    USHORT           TfaRightRev;
    NP05J_RGB_STATE  Current;
} NP05J_RGB_STATUS;

typedef struct _NP05J_LAMP_COLOR {
    UCHAR R, G, B, Intensity;
} NP05J_LAMP_COLOR;

typedef struct _NP05J_LAMPS_REQ {
    NP05J_LAMP_COLOR Lamps[NP05J_LAMP_COUNT];
} NP05J_LAMPS_REQ;

/* Official Microsoft HID LampArray Report Descriptor (Usage Page 0x59, 6 Feature Reports) */
static const UCHAR gLampArrayHidDescriptor[] = {
    0x05, 0x59,                         /* Usage Page (Lighting and Illumination) */
    0x09, 0x01,                         /* Usage (LampArray) */
    0xA1, 0x01,                         /* Collection (Application) */

    /* Report ID 1: LampArrayAttributesReport (26 bytes payload) */
    0x85, 0x01,                         /*   Report ID (1) */
    0x09, 0x02,                         /*   Usage (LampArrayAttributesReport) */
    0xA1, 0x02,                         /*   Collection (Logical) */
    0x09, 0x03,                         /*     Usage (LampCount) */
    0x15, 0x00, 0x27, 0xFF, 0xFF, 0x00, 0x00,
    0x75, 0x10, 0x95, 0x01, 0xB1, 0x03, /*     Feature (Const,Var,Abs) 16-bit */
    0x09, 0x04,                         /*     Usage (BoundingBoxWidthInMicrometers) */
    0x09, 0x05,                         /*     Usage (BoundingBoxHeightInMicrometers) */
    0x09, 0x06,                         /*     Usage (BoundingBoxDepthInMicrometers) */
    0x09, 0x07,                         /*     Usage (LampArrayKind) */
    0x09, 0x08,                         /*     Usage (MinUpdateIntervalInMicroseconds) */
    0x15, 0x00, 0x27, 0xFF, 0xFF, 0xFF, 0x7F,
    0x75, 0x20, 0x95, 0x05, 0xB1, 0x03, /*     Feature (Const,Var,Abs) 5 x 32-bit */
    0xC0,                               /*   End Collection */

    /* Report ID 2: LampAttributesRequestReport (2 bytes payload) */
    0x85, 0x02,
    0x09, 0x20,                         /*   Usage (LampAttributesRequestReport) */
    0xA1, 0x02,
    0x09, 0x21,                         /*     Usage (LampId) */
    0x15, 0x00, 0x27, 0xFF, 0xFF, 0x00, 0x00,
    0x75, 0x10, 0x95, 0x01, 0xB1, 0x02, /*     Feature (Data,Var,Abs) 16-bit */
    0xC0,

    /* Report ID 3: LampAttributesResponseReport (27 bytes payload) */
    0x85, 0x03,
    0x09, 0x22,                         /*   Usage (LampAttributesResponseReport) */
    0xA1, 0x02,
    0x09, 0x21,                         /*     Usage (LampId) */
    0x15, 0x00, 0x27, 0xFF, 0xFF, 0x00, 0x00,
    0x75, 0x10, 0x95, 0x01, 0xB1, 0x02,
    0x09, 0x23,                         /*     Usage (PositionXInMicrometers) */
    0x09, 0x24,                         /*     Usage (PositionYInMicrometers) */
    0x09, 0x25,                         /*     Usage (PositionZInMicrometers) */
    0x09, 0x27,                         /*     Usage (UpdateLatencyInMicroseconds) */
    0x09, 0x26,                         /*     Usage (LampPurposes) */
    0x15, 0x00, 0x27, 0xFF, 0xFF, 0xFF, 0x7F,
    0x75, 0x20, 0x95, 0x05, 0xB1, 0x02,
    0x09, 0x28,                         /*     Usage (RedLevelCount) */
    0x09, 0x29,                         /*     Usage (GreenLevelCount) */
    0x09, 0x2A,                         /*     Usage (BlueLevelCount) */
    0x09, 0x2B,                         /*     Usage (IntensityLevelCount) */
    0x09, 0x2C,                         /*     Usage (IsProgrammable) */
    0x09, 0x2D,                         /*     Usage (InputBinding) */
    0x15, 0x00, 0x26, 0xFF, 0x00,
    0x75, 0x08, 0x95, 0x06, 0xB1, 0x02,
    0xC0,

    /* Report ID 4: LampMultiUpdateReport (up to 8 lamps per update: 50 bytes) */
    0x85, 0x04,
    0x09, 0x50,                         /*   Usage (LampMultiUpdateReport) */
    0xA1, 0x02,
    0x09, 0x03,                         /*     Usage (LampCount) */
    0x09, 0x55,                         /*     Usage (LampUpdateFlags) */
    0x15, 0x00, 0x25, 0x08,
    0x75, 0x08, 0x95, 0x02, 0xB1, 0x02,
    0x09, 0x21,                         /*     Usage (LampId) x 8 */
    0x15, 0x00, 0x27, 0xFF, 0xFF, 0x00, 0x00,
    0x75, 0x10, 0x95, 0x08, 0xB1, 0x02,
    0x09, 0x51, 0x09, 0x52, 0x09, 0x53, 0x09, 0x54, /* R,G,B,I #0 */
    0x09, 0x51, 0x09, 0x52, 0x09, 0x53, 0x09, 0x54, /* #1 */
    0x09, 0x51, 0x09, 0x52, 0x09, 0x53, 0x09, 0x54, /* #2 */
    0x09, 0x51, 0x09, 0x52, 0x09, 0x53, 0x09, 0x54, /* #3 */
    0x09, 0x51, 0x09, 0x52, 0x09, 0x53, 0x09, 0x54, /* #4 */
    0x09, 0x51, 0x09, 0x52, 0x09, 0x53, 0x09, 0x54, /* #5 */
    0x09, 0x51, 0x09, 0x52, 0x09, 0x53, 0x09, 0x54, /* #6 */
    0x09, 0x51, 0x09, 0x52, 0x09, 0x53, 0x09, 0x54, /* #7 */
    0x15, 0x00, 0x26, 0xFF, 0x00,
    0x75, 0x08, 0x95, 0x20, 0xB1, 0x02,
    0xC0,

    /* Report ID 5: LampRangeUpdateReport (9 bytes payload) */
    0x85, 0x05,
    0x09, 0x60,                         /*   Usage (LampRangeUpdateReport) */
    0xA1, 0x02,
    0x09, 0x55,                         /*     Usage (LampUpdateFlags) */
    0x15, 0x00, 0x25, 0x01,
    0x75, 0x08, 0x95, 0x01, 0xB1, 0x02,
    0x09, 0x61,                         /*     Usage (LampIdStart) */
    0x09, 0x62,                         /*     Usage (LampIdEnd) */
    0x15, 0x00, 0x27, 0xFF, 0xFF, 0x00, 0x00,
    0x75, 0x10, 0x95, 0x02, 0xB1, 0x02,
    0x09, 0x51, 0x09, 0x52, 0x09, 0x53, 0x09, 0x54,
    0x15, 0x00, 0x26, 0xFF, 0x00,
    0x75, 0x08, 0x95, 0x04, 0xB1, 0x02,
    0xC0,

    /* Report ID 6: LampArrayControlReport (1 byte payload) */
    0x85, 0x06,
    0x09, 0x70,                         /*   Usage (LampArrayControlReport) */
    0xA1, 0x02,
    0x09, 0x71,                         /*     Usage (AutonomousMode) */
    0x15, 0x00, 0x25, 0x01,
    0x75, 0x08, 0x95, 0x01, 0xB1, 0x02,
    0xC0,

    0xC0                                /* End Collection */
};

#pragma pack(push, 1)
typedef struct _HID_LAMP_ARRAY_ATTRS {
    UCHAR  ReportId;                    /* 1 */
    USHORT LampCount;                   /* 9 */
    ULONG  WidthUm;                     /* 224000 */
    ULONG  HeightUm;                    /* 140000 */
    ULONG  DepthUm;                     /* 10000 */
    ULONG  Kind;                        /* 5 = Chassis */
    ULONG  MinUpdateIntervalUs;         /* 33000 */
} HID_LAMP_ARRAY_ATTRS;

typedef struct _HID_LAMP_ATTR_RESP {
    UCHAR  ReportId;                    /* 3 */
    USHORT LampId;
    ULONG  PosXUm;
    ULONG  PosYUm;
    ULONG  PosZUm;
    ULONG  UpdateLatencyUs;
    ULONG  Purposes;                    /* 0x04 = Accent / 0x08 = Branding */
    UCHAR  RedLevels;
    UCHAR  GreenLevels;
    UCHAR  BlueLevels;
    UCHAR  IntensityLevels;
    UCHAR  IsProgrammable;
    UCHAR  InputBinding;
} HID_LAMP_ATTR_RESP;

typedef struct _HID_LAMP_MULTI_UPD {
    UCHAR  ReportId;                    /* 4 */
    UCHAR  LampCount;
    UCHAR  Flags;
    USHORT LampIds[8];
    NP05J_LAMP_COLOR Colors[8];
} HID_LAMP_MULTI_UPD;

typedef struct _HID_LAMP_RANGE_UPD {
    UCHAR  ReportId;                    /* 5 */
    UCHAR  Flags;
    USHORT LampIdStart;
    USHORT LampIdEnd;
    NP05J_LAMP_COLOR Color;
} HID_LAMP_RANGE_UPD;
#pragma pack(pop)

/* ============================================================================
 * I2C3 (QUP I2C Hub SE3 @ 0x0098C000) cross-driver arbitration (shared contract with Np05jAudioAmp)
 *   NP05J_I2C3_RAW_LOCK_NAME   : SynchronizationEvent used as a binary semaphore around every legacy
 *                                raw-GENI bus session (Np05jAudioAmp + Np05jRgbLed).
 *   NP05J_I2C3_SPB_MARKER_NAME : NotificationEvent that exists while any NP05J driver owns I2C3 via
 *                                SPB. While it exists, raw-GENI sessions are refused.
 * ============================================================================ */
#define NP05J_I2C3_RAW_LOCK_NAME     L"\\KernelObjects\\Np05jI2c3RawGeniLock"
#define NP05J_I2C3_SPB_MARKER_NAME   L"\\KernelObjects\\Np05jI2c3SpbOwned"
#define NP05J_I2C3_RAW_LOCK_WAIT_MS  250LL

NTSYSAPI NTSTATUS NTAPI ZwCreateEvent(
    _Out_ PHANDLE EventHandle, _In_ ACCESS_MASK DesiredAccess,
    _In_opt_ POBJECT_ATTRIBUTES ObjectAttributes, _In_ EVENT_TYPE EventType, _In_ BOOLEAN InitialState);

typedef struct _NP05J_I2C3_ARB {
    HANDLE  RawLockHandle;
    PKEVENT RawLock;          /* NULL if the named lock could not be created (legacy behaviour) */
    HANDLE  SpbMarkerHandle;  /* non-NULL only while THIS driver owns I2C3 via SPB */
} NP05J_I2C3_ARB;

static NTSTATUS Np05jArbCreateEvent(
    _In_z_ PCWSTR Name, _In_ EVENT_TYPE Type, _In_ BOOLEAN Initial,
    _Out_ PHANDLE OutHandle, _Out_opt_ PKEVENT *OutEvent)
{
    UNICODE_STRING n;
    OBJECT_ATTRIBUTES oa;
    HANDLE h = NULL;
    NTSTATUS st;

    *OutHandle = NULL;
    if (OutEvent != NULL) *OutEvent = NULL;
    RtlInitUnicodeString(&n, Name);
    InitializeObjectAttributes(&oa, &n, OBJ_KERNEL_HANDLE | OBJ_OPENIF, NULL, NULL);
    st = ZwCreateEvent(&h, EVENT_ALL_ACCESS, &oa, Type, Initial); /* OPENIF: shared with peer driver */
    if (!NT_SUCCESS(st)) return st;
    if (OutEvent != NULL) {
        PKEVENT ev = NULL;
        st = ObReferenceObjectByHandle(h, EVENT_ALL_ACCESS, *ExEventObjectType, KernelMode, (PVOID *)&ev, NULL);
        if (!NT_SUCCESS(st)) { ZwClose(h); return st; }
        *OutEvent = ev;
    }
    *OutHandle = h;
    return STATUS_SUCCESS;
}

static BOOLEAN Np05jArbSpbOwnedByAnyone(VOID)
{
    UNICODE_STRING n;
    OBJECT_ATTRIBUTES oa;
    HANDLE h = NULL;
    RtlInitUnicodeString(&n, NP05J_I2C3_SPB_MARKER_NAME);
    InitializeObjectAttributes(&oa, &n, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    if (NT_SUCCESS(ZwOpenEvent(&h, SYNCHRONIZE, &oa))) {
        ZwClose(h);
        return TRUE;
    }
    return FALSE;
}

/* Raw-GENI mode only: open the shared raw lock (best effort). */
static VOID Np05jArbOpenRawLock(_Inout_ NP05J_I2C3_ARB *Arb)
{
    if (Arb->RawLock == NULL) {
        (VOID)Np05jArbCreateEvent(NP05J_I2C3_RAW_LOCK_NAME, SynchronizationEvent, TRUE,
                                  &Arb->RawLockHandle, &Arb->RawLock);
    }
}

/* SPB mode: publish ownership, then drain any in-flight raw session of a peer driver. */
static VOID Np05jArbClaimSpb(_Inout_ NP05J_I2C3_ARB *Arb)
{
    HANDLE lockH = NULL;
    PKEVENT lock = NULL;
    if (Arb->SpbMarkerHandle == NULL) {
        (VOID)Np05jArbCreateEvent(NP05J_I2C3_SPB_MARKER_NAME, NotificationEvent, TRUE,
                                  &Arb->SpbMarkerHandle, NULL);
    }
    if (NT_SUCCESS(Np05jArbCreateEvent(NP05J_I2C3_RAW_LOCK_NAME, SynchronizationEvent, TRUE, &lockH, &lock))) {
        LARGE_INTEGER to;
        to.QuadPart = -(NP05J_I2C3_RAW_LOCK_WAIT_MS * 10000LL);
        if (KeWaitForSingleObject(lock, Executive, KernelMode, FALSE, &to) == STATUS_SUCCESS) {
            (VOID)KeSetEvent(lock, IO_NO_INCREMENT, FALSE);
        }
        ObDereferenceObject(lock);
        ZwClose(lockH);
    }
}

/* Raw-GENI session begin: refused while any SPB owner exists; serialized with peer raw users. PASSIVE_LEVEL. */
static NTSTATUS Np05jArbRawAcquire(_Inout_ NP05J_I2C3_ARB *Arb)
{
    if (Arb->SpbMarkerHandle != NULL || Np05jArbSpbOwnedByAnyone()) return STATUS_DEVICE_BUSY;
    if (Arb->RawLock != NULL) {
        LARGE_INTEGER to;
        to.QuadPart = -(NP05J_I2C3_RAW_LOCK_WAIT_MS * 10000LL);
        if (KeWaitForSingleObject(Arb->RawLock, Executive, KernelMode, FALSE, &to) != STATUS_SUCCESS) {
            return STATUS_IO_TIMEOUT;
        }
        if (Np05jArbSpbOwnedByAnyone()) { /* SPB owner appeared while we waited */
            (VOID)KeSetEvent(Arb->RawLock, IO_NO_INCREMENT, FALSE);
            return STATUS_DEVICE_BUSY;
        }
    }
    return STATUS_SUCCESS;
}

static VOID Np05jArbRawRelease(_Inout_ NP05J_I2C3_ARB *Arb)
{
    if (Arb->RawLock != NULL) (VOID)KeSetEvent(Arb->RawLock, IO_NO_INCREMENT, FALSE);
}

static VOID Np05jArbClose(_Inout_ NP05J_I2C3_ARB *Arb)
{
    if (Arb->SpbMarkerHandle != NULL) { ZwClose(Arb->SpbMarkerHandle); Arb->SpbMarkerHandle = NULL; }
    if (Arb->RawLock != NULL)         { ObDereferenceObject(Arb->RawLock); Arb->RawLock = NULL; }
    if (Arb->RawLockHandle != NULL)   { ZwClose(Arb->RawLockHandle); Arb->RawLockHandle = NULL; }
}

typedef struct _RGB_CTX {
    /* AW22xxx @ 0x6A transport: SPB (preferred) or legacy raw GENI (only when no SPB resource) */
    WDFIOTARGET      SpbTarget;
    LARGE_INTEGER    I2cConnId;
    BOOLEAN          UseSpb;            /* TRUE when RGB0 has an I2C connection resource -> raw forbidden */
    BOOLEAN          RawSessionActive;  /* raw mode only: TRUE while the I2C3 arbitration is held */
    NP05J_I2C3_ARB   Arb;
    PVOID            I2cBase;           /* raw GENI SE3 0x0098C000 (legacy fallback only) */
    SIZE_T           I2cLen;
    PVOID            GpioBase;
    SIZE_T           GpioLen;
    VHFHANDLE        VhfHandle;
    BOOLEAN          VhfStarted;
    WDFTIMER         AnimTimer;
    WDFTIMER         BootDelayTimer;
    BOOLEAN          AnimRunning;
    volatile LONG    InD3;
    WDFWORKITEM      UpdateWorkItem;
    WDFSPINLOCK      StateLock;
    WDFWAITLOCK      I2cLock;
    BOOLEAN          ChipReady;
    UCHAR            ChipId;
    UCHAR            LastProbeReg01;
    UCHAR            LastProbeReg00;
    UCHAR            LastProbeDiag;
    NTSTATUS         LastWriteStatus;
    NTSTATUS         LastReadStatus;
    volatile LONG    DisplayOff;        /* v2.13: screen OFF -> LEDs dark + animation timer stopped */
    PVOID            DisplayPowerReg;
    NP05J_RGB_STATE  State;
    ULONG            AnimPhase;
    BOOLEAN          ForceStaticApply;
    volatile LONG    RgbDirty;          /* v2.16: avoid redundant AW22xxx I2C3 writes */
    /* LampArray Dynamic Lighting state */
    BOOLEAN          AutonomousMode;    /* TRUE = REDMAGIC Control Center, FALSE = Win11 Dynamic Lighting */
    BOOLEAN          Aw22Recovering;
    ULONG            Aw22RecoverCount;
    USHORT           LastLampAttrReqId;
    NP05J_LAMP_COLOR Lamps[NP05J_LAMP_COUNT];
    /* v2.23.0.0: I2C3 delta cache + GPIO173 power gating + autonomous MCU breathing */
    BOOLEAN          LastAppliedValid;
    BOOLEAN          LastHwPowered;
    BOOLEAN          LastAppliedAutonomous;
    ULONG            LastAppliedMode;
    UCHAR            LastAppliedImaxCode;
    UCHAR            LastAppliedMain[4]; /* Br, R, G, B */
    UCHAR            LastAppliedFan[4];  /* Br, R, G, B */
    USHORT           LastAppliedBreathDurMs;
    ULONGLONG        LastDynApplyTicks;  /* 100ns interrupt-time ticks for Dynamic Lighting throttle */
    /* v2.29.0.0: ZTE AW22127 30 FPS per-channel 0xA0/0xC0 direct streaming (zero-flicker Dynamic Lighting) */
    BOOLEAN          DirectStreamActive;
    BOOLEAN          McuTaskRunning;
    UCHAR            LastDirectIled[NP05J_LAMP_COUNT * 3U];
    UCHAR            LastDirectPwm[NP05J_LAMP_COUNT * 3U];
    ULONG            DynFrameCount;
} RGB_CTX, *PRGB_CTX;

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(RGB_CTX, GetRgbCtx)

/* Verified from zte_led.ko aw22xxx_imax_code[13] / aw22xxx_imax_name[13]:
 *  0: 2mA(0x08), 1: 3mA(0x00), 2: 4mA(0x09), 3: 6mA(0x01), 4: 9mA(0x02),
 *  5:10mA(0x0B), 6:15mA(0x03), 7:20mA(0x0C), 8:30mA(0x04), 9:40mA(0x0E),
 * 10:45mA(0x05),11:60mA(0x06),12:75mA(0x07) */
static const UCHAR gAw22xxxImaxCode[13] = {
    0x08U, 0x00U, 0x09U, 0x01U, 0x02U, 0x0BU, 0x03U,
    0x0CU, 0x04U, 0x0EU, 0x05U, 0x06U, 0x07U
};

static UCHAR Aw22xxxEncodeImax(_In_ UCHAR LogicalIdx) {
    if (LogicalIdx >= 13U) {
        return gAw22xxxImaxCode[12];
    }
    return gAw22xxxImaxCode[LogicalIdx];
}

/* Exact ZTE leds-aw22xxx.c lamp_init + lamps_init.bin sequence (0x0C=0x00 audio input OFF) */
static const UCHAR gLampsInitPairs[] = {
    0xFF, 0x00,  0x02, 0x01,  0x0C, 0x00,  0x0B, 0x05,
    0x05, 0x01,  0x04, 0x01,  0x09, 0x11,  0x04, 0x03,
    0x05, 0x41
};

static const UCHAR gMainRgbPrefix[] = {
    0x00, 0x80, 0x01, 0x01, 0x07, 0x00, 0x00, 0x01, 0x01,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x08, 0x01, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05,
    0x06, 0x07, 0x01, 0xCC
};

static const UCHAR gFanRgbPrefix[] = {
    0x01, 0x81, 0x01, 0x01, 0x07, 0x00, 0x00, 0x01, 0x01,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x01, 0xCC
};

/* Binary-verified autonomous 4-keyframe breathing headers from aw_cfg1_1.bin & aw_fan1_1.bin */
static const UCHAR gMainBreathPrefix[29] = {
    0x00, 0x80, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00,
    0x01, 0x05, 0x05, 0x00, 0x01, 0x01, 0x04,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};

static const UCHAR gFanBreathPrefix[29] = {
    0x01, 0x81, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00,
    0x01, 0x01, 0x01, 0x00, 0x01, 0x01, 0x04,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};

static VOID Aw22DelayMs(_In_ ULONG Ms) {
    LARGE_INTEGER itv; itv.QuadPart = -((LONGLONG)Ms * 10000LL);
    KeDelayExecutionThread(KernelMode, FALSE, &itv);
}

/* Abortable sleep: wakes within ~15 ms when D0Exit/S5 sets InD3=1 so power transitions never stall 200+ ms */
static BOOLEAN Aw22DelayMsAbortable(_In_ PRGB_CTX Ctx, _In_ ULONG Ms) {
    ULONG rem = Ms;
    while (rem > 0U) {
        if (InterlockedCompareExchange(&Ctx->InD3, 0, 0) != 0) {
            return FALSE;
        }
        ULONG chunk = (rem > 15U) ? 15U : rem;
        Aw22DelayMs(chunk);
        rem -= chunk;
    }
    return (InterlockedCompareExchange(&Ctx->InD3, 0, 0) == 0) ? TRUE : FALSE;
}

/* ============================================================================
 * AW22xxx transport (SPB or legacy raw GENI). Callers hold I2cLock and an Aw22BusBegin() session.
 * ============================================================================ */
static BOOLEAN Aw22BusReady(_In_ PRGB_CTX Ctx)
{
    return Ctx->UseSpb ? (Ctx->SpbTarget != NULL) : (Ctx->I2cBase != NULL);
}

static NTSTATUS Aw22BusBegin(_In_ PRGB_CTX Ctx)
{
    if (Ctx->UseSpb) return (Ctx->SpbTarget != NULL) ? STATUS_SUCCESS : STATUS_DEVICE_NOT_CONNECTED;
    if (Ctx->I2cBase == NULL) return STATUS_DEVICE_NOT_READY;
    NTSTATUS st = Np05jArbRawAcquire(&Ctx->Arb);
    Ctx->RawSessionActive = NT_SUCCESS(st) ? TRUE : FALSE;
    return st;
}

static VOID Aw22BusEnd(_In_ PRGB_CTX Ctx)
{
    if (Ctx->RawSessionActive) {
        Ctx->RawSessionActive = FALSE;
        Np05jArbRawRelease(&Ctx->Arb);
    }
}

static NTSTATUS Aw22WriteReg8(_In_ PRGB_CTX Ctx, _In_ UCHAR Reg, _In_ UCHAR Val)
{
    if (Ctx->UseSpb) {
        UCHAR tx[2] = { Reg, Val };
        WDF_MEMORY_DESCRIPTOR desc;
        WDF_REQUEST_SEND_OPTIONS opts;
        if (Ctx->SpbTarget == NULL) return STATUS_DEVICE_NOT_CONNECTED;
        WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&desc, tx, sizeof(tx));
        WDF_REQUEST_SEND_OPTIONS_INIT(&opts, WDF_REQUEST_SEND_OPTION_TIMEOUT);
        WDF_REQUEST_SEND_OPTIONS_SET_TIMEOUT(&opts, WDF_REL_TIMEOUT_IN_MS(250));
        return WdfIoTargetSendWriteSynchronously(Ctx->SpbTarget, NULL, &desc, NULL, &opts, NULL);
    }
    if (Ctx->I2cBase != NULL && Ctx->RawSessionActive) {
        return GeniI2cWriteReg8(Ctx->I2cBase, AW22XXX_I2C_ADDR, Reg, Val);
    }
    return STATUS_DEVICE_NOT_READY;
}

static NTSTATUS Aw22ReadReg8(_In_ PRGB_CTX Ctx, _In_ UCHAR Reg, _Out_ PUCHAR Val)
{
    *Val = 0;
    if (Ctx->UseSpb) {
        SPB_TRANSFER_LIST_AND_ENTRIES(2) seq;
        UCHAR rx = 0;
        WDF_MEMORY_DESCRIPTOR inDesc;
        WDF_REQUEST_SEND_OPTIONS opts;
        NTSTATUS st;
        if (Ctx->SpbTarget == NULL) return STATUS_DEVICE_NOT_CONNECTED;
        SPB_TRANSFER_LIST_INIT(&(seq.List), 2);
        seq.List.Transfers[0] = SPB_TRANSFER_LIST_ENTRY_INIT_SIMPLE(SpbTransferDirectionToDevice, 0, &Reg, 1);
        seq.List.Transfers[1] = SPB_TRANSFER_LIST_ENTRY_INIT_SIMPLE(SpbTransferDirectionFromDevice, 0, &rx, 1);
        WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&inDesc, &seq, sizeof(seq));
        WDF_REQUEST_SEND_OPTIONS_INIT(&opts, WDF_REQUEST_SEND_OPTION_TIMEOUT);
        WDF_REQUEST_SEND_OPTIONS_SET_TIMEOUT(&opts, WDF_REL_TIMEOUT_IN_MS(250));
        st = WdfIoTargetSendIoctlSynchronously(Ctx->SpbTarget, NULL, IOCTL_SPB_EXECUTE_SEQUENCE, &inDesc, NULL, &opts, NULL);
        if (NT_SUCCESS(st)) *Val = rx;
        return st;
    }
    if (Ctx->I2cBase != NULL && Ctx->RawSessionActive) {
        return GeniI2cReadReg8(Ctx->I2cBase, AW22XXX_I2C_ADDR, Reg, Val);
    }
    return STATUS_DEVICE_NOT_READY;
}

static NTSTATUS Aw22WriteBits8(_In_ PRGB_CTX Ctx, _In_ UCHAR Reg, _In_ UCHAR AndMask, _In_ UCHAR OrVal)
{
    UCHAR cur = 0;
    NTSTATUS st = Aw22ReadReg8(Ctx, Reg, &cur);
    if (!NT_SUCCESS(st)) return st;
    return Aw22WriteReg8(Ctx, Reg, (UCHAR)((cur & AndMask) | OrVal));
}

static NTSTATUS Aw22SendPairs(_In_ PRGB_CTX Ctx, _In_reads_(PairCount * 2) const UCHAR *Pairs, _In_ ULONG PairCount) {
    UCHAR page = 0;
    for (ULONG i = 0; i < PairCount; i++) {
        UCHAR reg = Pairs[i * 2];
        UCHAR val = Pairs[i * 2 + 1];
        if (reg == 0xFFU) {
            page = val;
        }
        NTSTATUS st = Aw22WriteReg8(Ctx, reg, val);
        if (!NT_SUCCESS(st)) return st;
        /* ZTE leds-aw22xxx.c:491,1129: AW22127 requires 2.0-2.5ms after REG_GCR(0x02) CHIPEN=1 */
        if (page == 0U && reg == 0x02U && (val & 0x01U) != 0U) {
            Aw22DelayMs(3);
        }
    }
    return STATUS_SUCCESS;
}

/* Verified zte_led.ko clean MCU stop/disable sequence before sleep/recovery (SPB or raw) */
static VOID Aw22CleanDisableLocked(_In_ PRGB_CTX Ctx) {
    if (!NT_SUCCESS(Aw22WriteReg8(Ctx, 0xFFU, 0x00U))) return;
    if (!NT_SUCCESS(Aw22WriteBits8(Ctx, 0x04U, (UCHAR)~0x02U, 0x00U))) return; /* MCU work off */
    if (!NT_SUCCESS(Aw22WriteBits8(Ctx, 0x04U, (UCHAR)~0x01U, 0x00U))) return; /* MCU enable off */
    if (!NT_SUCCESS(Aw22WriteBits8(Ctx, 0x02U, (UCHAR)~0x01U, 0x00U))) return; /* Chip disable */
    Aw22DelayMs(2);
}

/* Verified zte_led.ko aw22xxx_read_chipid retry + REG 0x00 model read (SPB or raw) + diagnostics */
static BOOLEAN Aw22ReadChipIdWithRetry(_In_ PRGB_CTX Ctx, _Out_ PUCHAR ChipIdOut) {
    UCHAR rstStatus = 0xFFU, chipId = 0U;
    *ChipIdOut = 0;
    Ctx->LastProbeReg01 = 0xFFU;
    Ctx->LastProbeReg00 = 0x00U;
    for (ULONG attempt = 0; attempt < 5U; attempt++) {
        NTSTATUS st01, st00;
        if (attempt == 2U) {
            (VOID)Aw22WriteReg8(Ctx, 0x02U, 0x01U); /* CHIPEN wake fallback */
            Aw22DelayMs(2);
        } else if (attempt == 3U) {
            (VOID)Aw22WriteReg8(Ctx, 0xFFU, 0x00U);
            (VOID)Aw22WriteReg8(Ctx, 0x01U, 0x55U);
            Aw22DelayMs(5);
        }
        st01 = Aw22ReadReg8(Ctx, 0x01U, &rstStatus);
        if (NT_SUCCESS(st01)) {
            Ctx->LastProbeReg01 = rstStatus;
            Ctx->LastProbeDiag |= 0x08U;
            if (rstStatus == 0x76U) Ctx->LastProbeDiag |= 0x20U;
        }
        st00 = Aw22ReadReg8(Ctx, 0x00U, &chipId);
        if (NT_SUCCESS(st00)) {
            Ctx->LastProbeReg00 = chipId;
            Ctx->LastProbeDiag |= 0x10U;
            if (chipId == 0x18U || chipId == 0x27U) {
                Ctx->LastProbeDiag |= 0x40U;
                *ChipIdOut = chipId;
                return TRUE;
            }
        }
        Aw22DelayMs(5);
    }
    return FALSE;
}

static NTSTATUS Aw22WriteMcuTaskPacket(
    _In_ PRGB_CTX Ctx, _In_ UCHAR Reg0CVal, _In_ UCHAR Reg05Start, _In_ UCHAR Reg05Exec,
    _In_reads_(PrefixLen) const UCHAR *Prefix, _In_ ULONG PrefixLen,
    _In_ UCHAR Br, _In_ UCHAR R, _In_ UCHAR G, _In_ UCHAR B
    )
{
    NTSTATUS st;
    UCHAR tail[5] = { Br, Br, R, G, B };
    st = Aw22WriteReg8(Ctx, 0xFF, 0x00); if (!NT_SUCCESS(st)) return st;
    st = Aw22WriteReg8(Ctx, 0x0C, Reg0CVal); if (!NT_SUCCESS(st)) return st;
    st = Aw22WriteReg8(Ctx, 0x05, Reg05Start); if (!NT_SUCCESS(st)) return st;
    for (ULONG i = 0; i < PrefixLen; i++) {
        st = Aw22WriteReg8(Ctx, 0x06, Prefix[i]); if (!NT_SUCCESS(st)) return st;
        st = Aw22WriteReg8(Ctx, 0x04, 0x07); if (!NT_SUCCESS(st)) return st;
    }
    for (ULONG i = 0; i < 5; i++) {
        st = Aw22WriteReg8(Ctx, 0x06, tail[i]); if (!NT_SUCCESS(st)) return st;
        st = Aw22WriteReg8(Ctx, 0x04, 0x07); if (!NT_SUCCESS(st)) return st;
    }
    return Aw22WriteReg8(Ctx, 0x05, Reg05Exec);
}

static NTSTATUS Aw22WriteMcuBreathPacket(
    _In_ PRGB_CTX Ctx, _In_ UCHAR Reg0CVal, _In_ UCHAR Reg05Start, _In_ UCHAR Reg05Exec,
    _In_reads_(PrefixLen) const UCHAR *Prefix, _In_ ULONG PrefixLen,
    _In_ USHORT DurMs, _In_ UCHAR Br, _In_ UCHAR R, _In_ UCHAR G, _In_ UCHAR B
    )
{
    NTSTATUS st;
    UCHAR durHi = (UCHAR)((DurMs >> 8) & 0xFFU);
    UCHAR durLo = (UCHAR)(DurMs & 0xFFU);
    UCHAR kf[28] = {
        durHi, durLo, 0x00U, Br,    R, G, B,
        durHi, durLo, Br,    Br,    R, G, B,
        durHi, durLo, Br,    0x00U, R, G, B,
        durHi, durLo, 0x00U, 0x00U, R, G, B
    };
    st = Aw22WriteReg8(Ctx, 0xFF, 0x00); if (!NT_SUCCESS(st)) return st;
    st = Aw22WriteReg8(Ctx, 0x0C, Reg0CVal); if (!NT_SUCCESS(st)) return st;
    st = Aw22WriteReg8(Ctx, 0x05, Reg05Start); if (!NT_SUCCESS(st)) return st;
    for (ULONG i = 0; i < PrefixLen; i++) {
        st = Aw22WriteReg8(Ctx, 0x06, Prefix[i]); if (!NT_SUCCESS(st)) return st;
        st = Aw22WriteReg8(Ctx, 0x04, 0x07); if (!NT_SUCCESS(st)) return st;
    }
    for (ULONG i = 0; i < sizeof(kf); i++) {
        st = Aw22WriteReg8(Ctx, 0x06, kf[i]); if (!NT_SUCCESS(st)) return st;
        st = Aw22WriteReg8(Ctx, 0x04, 0x07); if (!NT_SUCCESS(st)) return st;
    }
    return Aw22WriteReg8(Ctx, 0x05, Reg05Exec);
}

/* ZTE leds-aw22xxx.c:238-337 real-time per-channel streaming:
 *   0x05 = 0xA0 + ch (ILED 0..26) / 0xC0 + ch (PWM 0..26), 0x06 = val, 0x04 = 0x07 (MCU wakeup latch).
 * Updates individual RGB LEDs at 30 FPS with ZERO MCU task restarts and ZERO blanking flicker. */
static NTSTATUS Aw22WriteDirectChannel(_In_ PRGB_CTX Ctx, _In_ UCHAR TaskReg, _In_ UCHAR Val)
{
    NTSTATUS st = Aw22WriteReg8(Ctx, 0x05U, TaskReg);
    if (!NT_SUCCESS(st)) return st;
    st = Aw22WriteReg8(Ctx, 0x06U, Val);
    if (!NT_SUCCESS(st)) return st;
    return Aw22WriteReg8(Ctx, 0x04U, 0x07U);
}

static NTSTATUS Aw22ApplyDirectStreamLocked(
    _Inout_ PRGB_CTX Ctx,
    _In_reads_(NP05J_LAMP_COUNT * 3U) const UCHAR *NewIled,
    _In_reads_(NP05J_LAMP_COUNT * 3U) const UCHAR *NewPwm,
    _In_ UCHAR ImaxCode,
    _In_ BOOLEAN FullWrite
    )
{
    NTSTATUS st;
    st = Aw22WriteReg8(Ctx, 0xFFU, 0x00U); if (!NT_SUCCESS(st)) return st;
    if (FullWrite) {
        st = Aw22WriteReg8(Ctx, 0x0CU, 0x00U); if (!NT_SUCCESS(st)) return st; /* AUDCTR=0 */
    }
    if (FullWrite || !Ctx->DirectStreamActive || Ctx->LastAppliedImaxCode != ImaxCode) {
        st = Aw22WriteReg8(Ctx, 0x0BU, ImaxCode); if (!NT_SUCCESS(st)) return st;
    }

    for (ULONG ch = 0; ch < (NP05J_LAMP_COUNT * 3U); ch++) {
        BOOLEAN diffIled = (FullWrite || !Ctx->DirectStreamActive || Ctx->LastDirectIled[ch] != NewIled[ch]) ? TRUE : FALSE;
        BOOLEAN diffPwm  = (FullWrite || !Ctx->DirectStreamActive || Ctx->LastDirectPwm[ch]  != NewPwm[ch])  ? TRUE : FALSE;
        if (!diffIled && !diffPwm) continue;

        if (NewPwm[ch] == 0U) {
            /* Turning dark: zero PWM first to avoid single-frame stale color flash */
            if (diffPwm) {
                st = Aw22WriteDirectChannel(Ctx, (UCHAR)(0xC0U + ch), 0U);
                if (!NT_SUCCESS(st)) return st;
            }
            if (diffIled) {
                st = Aw22WriteDirectChannel(Ctx, (UCHAR)(0xA0U + ch), NewIled[ch]);
                if (!NT_SUCCESS(st)) return st;
            }
        } else {
            /* Turning ON or changing color: update ILED color first, then PWM brightness */
            if (diffIled) {
                st = Aw22WriteDirectChannel(Ctx, (UCHAR)(0xA0U + ch), NewIled[ch]);
                if (!NT_SUCCESS(st)) return st;
            }
            if (diffPwm) {
                st = Aw22WriteDirectChannel(Ctx, (UCHAR)(0xC0U + ch), NewPwm[ch]);
                if (!NT_SUCCESS(st)) return st;
            }
        }
    }
    return STATUS_SUCCESS;
}

static VOID Aw22PowerDownHardwareLocked(_Inout_ PRGB_CTX Ctx)
{
    if (Ctx->ChipReady && Aw22BusReady(Ctx) && NT_SUCCESS(Aw22BusBegin(Ctx))) {
        Aw22CleanDisableLocked(Ctx);
        Aw22BusEnd(Ctx);
    }
    if (Ctx->GpioBase != NULL) {
        WRITE_REGISTER_ULONG((PULONG)((PUCHAR)Ctx->GpioBase + TLMM_IN_OUT_OFF), 0U); /* GPIO173 LOW */
    }
    Ctx->LastHwPowered      = FALSE;
    Ctx->LastAppliedValid   = FALSE;
    Ctx->DirectStreamActive = FALSE;
    Ctx->McuTaskRunning     = FALSE;
}

static VOID RgbTlmmWriteCfgAppsOwned(_In_ PVOID Base, _In_ ULONG CfgBits)
{
    PULONG reg = (PULONG)((PUCHAR)Base + TLMM_CFG_OFF);
    ULONG cur = READ_REGISTER_ULONG(reg);
    ULONG val = (cur & ~0x3FFU) | (CfgBits & 0x3FFU);
    if ((cur & 0x0800U) != 0U) {
        val |= 0x1000U; /* SM8750 EGPIO_PRESENT (bit11) -> set EGPIO_ENABLE (bit12) for APPS TLMM ownership */
    }
    WRITE_REGISTER_ULONG(reg, val);
}

static VOID Aw22PowerUpHardwareLocked(_Inout_ PRGB_CTX Ctx)
{
    if (InterlockedCompareExchange(&Ctx->InD3, 0, 0) != 0) {
        return;
    }
    if (Ctx->GpioBase != NULL) {
        RgbTlmmWriteCfgAppsOwned(Ctx->GpioBase, TLMM_CFG_OUT_6MA_PU);
        WRITE_REGISTER_ULONG((PULONG)((PUCHAR)Ctx->GpioBase + TLMM_IN_OUT_OFF), 2U); /* GPIO173 HIGH */
        if (!Aw22DelayMsAbortable(Ctx, 10)) {
            WRITE_REGISTER_ULONG((PULONG)((PUCHAR)Ctx->GpioBase + TLMM_IN_OUT_OFF), 0U);
            return;
        }
    }
    if (Ctx->ChipReady && Aw22BusReady(Ctx) && NT_SUCCESS(Aw22BusBegin(Ctx))) {
        NTSTATUS stInit = Aw22SendPairs(Ctx, gLampsInitPairs, sizeof(gLampsInitPairs) / 2);
        Aw22BusEnd(Ctx);
        if (NT_SUCCESS(stInit)) {
            if (!Aw22DelayMsAbortable(Ctx, 200)) {
                /* D0Exit arrived during 200ms 8051 MCU boot window: leave GPIO173 LOW cleanly */
                if (Ctx->GpioBase != NULL) {
                    WRITE_REGISTER_ULONG((PULONG)((PUCHAR)Ctx->GpioBase + TLMM_IN_OUT_OFF), 0U);
                }
                Ctx->LastHwPowered      = FALSE;
                Ctx->LastAppliedValid   = FALSE;
                Ctx->DirectStreamActive = FALSE;
                Ctx->McuTaskRunning     = FALSE;
                return;
            }
        }
    }
    Ctx->LastHwPowered      = TRUE;
    Ctx->LastAppliedValid   = FALSE;
    Ctx->DirectStreamActive = FALSE;
    Ctx->McuTaskRunning     = FALSE;
}

static VOID HsvToRgb(_In_ ULONG HueDeg, _Out_ PUCHAR R, _Out_ PUCHAR G, _Out_ PUCHAR B) {
    ULONG h = HueDeg % 360U, region = h / 60U, rem = ((h % 60U) * 255U) / 60U;
    switch (region) {
        case 0:  *R = 255; *G = (UCHAR)rem; *B = 0; break;
        case 1:  *R = (UCHAR)(255 - rem); *G = 255; *B = 0; break;
        case 2:  *R = 0; *G = 255; *B = (UCHAR)rem; break;
        case 3:  *R = 0; *G = (UCHAR)(255 - rem); *B = 255; break;
        case 4:  *R = (UCHAR)rem; *G = 0; *B = 255; break;
        default: *R = 255; *G = 0; *B = (UCHAR)(255 - rem); break;
    }
}

static VOID ApplyCurrentRgbToHardware(_In_ PRGB_CTX Ctx)
{
    NP05J_RGB_STATE st;
    NP05J_LAMP_COLOR lamps[NP05J_LAMP_COUNT];
    ULONG phase;
    BOOLEAN autonomous;
    BOOLEAN forceApply;
    BOOLEAN displayOff;

    if (!Ctx->ChipReady || !Aw22BusReady(Ctx)) return;

    WdfSpinLockAcquire(Ctx->StateLock);
    st = Ctx->State;
    phase = Ctx->AnimPhase;
    autonomous = Ctx->AutonomousMode;
    forceApply = Ctx->ForceStaticApply;
    Ctx->ForceStaticApply = FALSE;
    RtlCopyMemory(lamps, Ctx->Lamps, sizeof(lamps));
    WdfSpinLockRelease(Ctx->StateLock);

    displayOff = (InterlockedCompareExchange(&Ctx->DisplayOff, 0, 0) != 0) ? TRUE : FALSE;
    if (displayOff || (autonomous && st.Mode == RGB_MODE_OFF)) {
        WdfWaitLockAcquire(Ctx->I2cLock, NULL);
        if (InterlockedCompareExchange(&Ctx->InD3, 0, 0) == 0 &&
            (Ctx->LastHwPowered || forceApply)) {
            Aw22PowerDownHardwareLocked(Ctx);
        }
        WdfWaitLockRelease(Ctx->I2cLock);
        return;
    }

    UCHAR outR = 0, outG = 0, outB = 0, outBr = st.Brightness;
    UCHAR fanR = st.FanR, fanG = st.FanG, fanB = st.FanB;
    UCHAR fanBr = st.FanLedEnable ? st.Brightness : 0;
    BOOLEAN breathOffload = FALSE;
    USHORT breathDurMs = 500U;
    BOOLEAN useDirectStream = (!autonomous || st.Mode >= RGB_MODE_RAINBOW) ? TRUE : FALSE;
    UCHAR newIled[NP05J_LAMP_COUNT * 3U];
    UCHAR newPwm[NP05J_LAMP_COUNT * 3U];

    if (!autonomous) {
        /* Windows 11 Dynamic Lighting (LampArray): all 9 lamps (27 channels) streamed individually at 30 FPS! */
        for (ULONG i = 0; i < NP05J_LAMP_COUNT; i++) {
            UCHAR r = lamps[i].R, g = lamps[i].G, b = lamps[i].B, inten = lamps[i].Intensity;
            if (inten == 0U || (r == 0U && g == 0U && b == 0U)) {
                newIled[i * 3U + 0U] = 0U; newIled[i * 3U + 1U] = 0U; newIled[i * 3U + 2U] = 0U;
                newPwm[i * 3U + 0U]  = 0U; newPwm[i * 3U + 1U]  = 0U; newPwm[i * 3U + 2U]  = 0U;
            } else {
                newIled[i * 3U + 0U] = r;  newIled[i * 3U + 1U] = g;  newIled[i * 3U + 2U] = b;
                newPwm[i * 3U + 0U]  = inten; newPwm[i * 3U + 1U] = inten; newPwm[i * 3U + 2U] = inten;
            }
        }
    } else {
        ULONG tri = (phase < 180U) ? ((phase * 255U) / 180U) : (((360U - phase) * 255U) / 180U);
        switch (st.Mode) {
            case RGB_MODE_OFF:
                outBr = 0; outR = 0; outG = 0; outB = 0; fanBr = 0; break;
            case RGB_MODE_SOLID:
                outR = st.R; outG = st.G; outB = st.B; break;
            case RGB_MODE_BREATHING: {
                ULONG spd = (st.Speed >= 1U && st.Speed <= 10U) ? st.Speed : 4U;
                ULONG dMs = (11U - spd) * 100U;
                if (dMs < 200U) dMs = 200U;
                if (dMs > 1500U) dMs = 1500U;
                breathDurMs   = (USHORT)dMs;
                breathOffload = TRUE;
                outR = st.R; outG = st.G; outB = st.B;
                break;
            }
            case RGB_MODE_RAINBOW:
                HsvToRgb(phase, &outR, &outG, &outB);
                if (st.FanLedEnable) HsvToRgb((phase + 120U) % 360U, &fanR, &fanG, &fanB);
                break;
            case RGB_MODE_GAMING_PULSE:
                outBr = (UCHAR)((st.Brightness * (48U + ((tri * 207U) / 255U))) / 255U);
                outR = 255; outG = 12; outB = 24;
                if (st.FanLedEnable) { fanR = 255; fanG = 0; fanB = 20; }
                break;
            case RGB_MODE_CYBER_NEON:
                outR = (UCHAR)tri; outG = (UCHAR)(255U - tri); outB = 255;
                if (st.FanLedEnable) { fanR = (UCHAR)(255U - tri); fanG = (UCHAR)tri; fanB = 255; }
                break;
            default:
                outR = st.R; outG = st.G; outB = st.B; break;
        }
        if (useDirectStream) {
            for (ULONG i = 0; i < 8U; i++) {
                newIled[i * 3U + 0U] = outR; newIled[i * 3U + 1U] = outG; newIled[i * 3U + 2U] = outB;
                newPwm[i * 3U + 0U]  = outBr; newPwm[i * 3U + 1U] = outBr; newPwm[i * 3U + 2U] = outBr;
            }
            newIled[24] = fanR; newIled[25] = fanG; newIled[26] = fanB;
            newPwm[24]  = fanBr; newPwm[25] = fanBr; newPwm[26] = fanBr;
        }
    }

    UCHAR imaxCode = Aw22xxxEncodeImax((st.Imax <= 12U) ? st.Imax : 9U);

    WdfWaitLockAcquire(Ctx->I2cLock, NULL);
    if (InterlockedCompareExchange(&Ctx->InD3, 0, 0) != 0) {
        WdfWaitLockRelease(Ctx->I2cLock);
        return;
    }

    if (useDirectStream) {
        /* Delta check: skip I2C3 transaction completely when all 27 ILED + 27 PWM + IMAX already match */
        if (!forceApply && Ctx->LastHwPowered && Ctx->DirectStreamActive &&
            Ctx->LastAppliedImaxCode == imaxCode &&
            RtlCompareMemory(Ctx->LastDirectIled, newIled, sizeof(newIled)) == sizeof(newIled) &&
            RtlCompareMemory(Ctx->LastDirectPwm,  newPwm,  sizeof(newPwm))  == sizeof(newPwm)) {
            WdfWaitLockRelease(Ctx->I2cLock);
            return;
        }

        /* Light 25 ms (40 Hz) ceiling on Dynamic Lighting so 30 FPS frames glide through with zero jitter
         * while preventing misbehaving user apps from saturating shared I2C3; trailing timer lands final frame. */
        if (!autonomous && !forceApply && Ctx->LastHwPowered && Ctx->DirectStreamActive) {
            ULONGLONG nowTicks = KeQueryInterruptTime();
            const ULONGLONG minIntervalTicks = 25ULL * 10000ULL; /* 25 ms */
            if (nowTicks >= Ctx->LastDynApplyTicks && (nowTicks - Ctx->LastDynApplyTicks) < minIntervalTicks) {
                ULONG remMs = (ULONG)((minIntervalTicks - (nowTicks - Ctx->LastDynApplyTicks) + 9999ULL) / 10000ULL);
                if (remMs < 10U) remMs = 10U;
                /* HMI-12: Serialize BootDelayTimer arm with InD3 under StateLock so D0Exit/ReleaseHardware cannot race */
                if (Ctx->StateLock != NULL) {
                    WdfSpinLockAcquire(Ctx->StateLock);
                    if (InterlockedCompareExchange(&Ctx->InD3, 0, 0) == 0 &&
                        Ctx->ChipReady && Ctx->BootDelayTimer != NULL) {
                        (VOID)WdfTimerStart(Ctx->BootDelayTimer, WDF_REL_TIMEOUT_IN_MS(remMs));
                    }
                    WdfSpinLockRelease(Ctx->StateLock);
                }
                WdfWaitLockRelease(Ctx->I2cLock);
                return;
            }
        }

        BOOLEAN fullWrite = (forceApply || !Ctx->DirectStreamActive || !Ctx->LastHwPowered) ? TRUE : FALSE;

        if (!Ctx->LastHwPowered && Aw22BusReady(Ctx)) {
            Aw22PowerUpHardwareLocked(Ctx);
            if (InterlockedCompareExchange(&Ctx->InD3, 0, 0) != 0 || !Ctx->LastHwPowered) {
                WdfWaitLockRelease(Ctx->I2cLock);
                return;
            }
            fullWrite = TRUE;
        }

        if (Aw22BusReady(Ctx) && NT_SUCCESS(Aw22BusBegin(Ctx))) {
            NTSTATUS stLed = STATUS_SUCCESS;
            /* If 0x80/0x81 MCU task was previously running, cleanly return MCU to fresh idle once
             * so the old task never overwrites our 0xA0/0xC0 per-channel registers. */
            if (Ctx->McuTaskRunning) {
                Aw22CleanDisableLocked(Ctx);
                stLed = Aw22SendPairs(Ctx, gLampsInitPairs, sizeof(gLampsInitPairs) / 2);
                if (NT_SUCCESS(stLed)) {
                    if (!Aw22DelayMsAbortable(Ctx, 200)) stLed = STATUS_CANCELLED;
                }
                Ctx->McuTaskRunning     = FALSE;
                Ctx->DirectStreamActive = FALSE;
                fullWrite               = TRUE;
            }

            /* Periodic watchdog check every 16 frames (BIT 4 = 0x10 WTD only) */
            if (NT_SUCCESS(stLed) && ((++Ctx->DynFrameCount & 0x0FU) == 0U || fullWrite) && !Ctx->Aw22Recovering) {
                UCHAR isrVal = 0;
                if (NT_SUCCESS(Aw22ReadReg8(Ctx, 0x0AU, &isrVal)) && (isrVal & 0x10U) != 0U) {
                    Ctx->Aw22Recovering = TRUE;
                    Ctx->Aw22RecoverCount++;
                    Aw22CleanDisableLocked(Ctx);
                    stLed = Aw22SendPairs(Ctx, gLampsInitPairs, sizeof(gLampsInitPairs) / 2);
                    if (NT_SUCCESS(stLed) && !Aw22DelayMsAbortable(Ctx, 200)) stLed = STATUS_CANCELLED;
                    Ctx->DirectStreamActive = FALSE;
                    fullWrite = TRUE;
                    Ctx->Aw22Recovering = FALSE;
                }
            }

            if (NT_SUCCESS(stLed)) {
                stLed = Aw22ApplyDirectStreamLocked(Ctx, newIled, newPwm, imaxCode, fullWrite);
            }

            if (!NT_SUCCESS(stLed) && stLed != STATUS_CANCELLED && !Ctx->Aw22Recovering &&
                InterlockedCompareExchange(&Ctx->InD3, 0, 0) == 0) {
                Ctx->Aw22Recovering = TRUE;
                Ctx->Aw22RecoverCount++;
                Aw22CleanDisableLocked(Ctx);
                if (NT_SUCCESS(Aw22SendPairs(Ctx, gLampsInitPairs, sizeof(gLampsInitPairs) / 2))) {
                    if (Aw22DelayMsAbortable(Ctx, 200)) {
                        Ctx->DirectStreamActive = FALSE;
                        Ctx->McuTaskRunning     = FALSE;
                        stLed = Aw22ApplyDirectStreamLocked(Ctx, newIled, newPwm, imaxCode, TRUE);
                    }
                }
                Ctx->Aw22Recovering = FALSE;
            }

            Aw22BusEnd(Ctx);
            if (NT_SUCCESS(stLed)) {
                Ctx->LastAppliedValid      = TRUE;
                Ctx->LastHwPowered         = TRUE;
                Ctx->LastAppliedAutonomous = autonomous;
                Ctx->LastAppliedMode       = st.Mode;
                Ctx->LastAppliedImaxCode   = imaxCode;
                Ctx->DirectStreamActive    = TRUE;
                Ctx->McuTaskRunning        = FALSE;
                RtlCopyMemory(Ctx->LastDirectIled, newIled, sizeof(newIled));
                RtlCopyMemory(Ctx->LastDirectPwm,  newPwm,  sizeof(newPwm));
                Ctx->LastDynApplyTicks     = KeQueryInterruptTime();
            }
        }
        WdfWaitLockRelease(Ctx->I2cLock);
        return;
    }

    /* Autonomous MCU-offloaded modes (RGB_MODE_SOLID & RGB_MODE_BREATHING): zero-CPU 8051 tasks */
    UCHAR newMain[4] = { outBr, outR, outG, outB };
    UCHAR newFan[4]  = { fanBr, fanR, fanG, fanB };

    BOOLEAN mainSame = (Ctx->LastAppliedValid && Ctx->LastHwPowered && Ctx->McuTaskRunning &&
                        RtlCompareMemory(Ctx->LastAppliedMain, newMain, 4) == 4) ? TRUE : FALSE;
    BOOLEAN fanSame  = (Ctx->LastAppliedValid && Ctx->LastHwPowered && Ctx->McuTaskRunning &&
                        RtlCompareMemory(Ctx->LastAppliedFan,  newFan,  4) == 4) ? TRUE : FALSE;
    BOOLEAN modeSame = (Ctx->McuTaskRunning &&
                        Ctx->LastAppliedAutonomous == autonomous &&
                        Ctx->LastAppliedMode == st.Mode &&
                        (!breathOffload || Ctx->LastAppliedBreathDurMs == breathDurMs)) ? TRUE : FALSE;

    if (!forceApply && Ctx->LastAppliedValid && Ctx->LastHwPowered &&
        modeSame && Ctx->LastAppliedImaxCode == imaxCode && mainSame && fanSame) {
        WdfWaitLockRelease(Ctx->I2cLock);
        return;
    }

    BOOLEAN needMain = (forceApply || !Ctx->LastAppliedValid || !Ctx->LastHwPowered || !modeSame || !mainSame) ? TRUE : FALSE;
    BOOLEAN needFan  = (forceApply || !Ctx->LastAppliedValid || !Ctx->LastHwPowered || !modeSame || !fanSame)  ? TRUE : FALSE;

    if (!Ctx->LastHwPowered && Aw22BusReady(Ctx)) {
        Aw22PowerUpHardwareLocked(Ctx);
        if (InterlockedCompareExchange(&Ctx->InD3, 0, 0) != 0 || !Ctx->LastHwPowered) {
            WdfWaitLockRelease(Ctx->I2cLock);
            return;
        }
        needMain = TRUE;
        needFan  = TRUE;
    }

    if (Aw22BusReady(Ctx) && NT_SUCCESS(Aw22BusBegin(Ctx))) {
        UCHAR isrVal = 0;
        NTSTATUS stLed = STATUS_SUCCESS;
        if (Ctx->DirectStreamActive) {
            Aw22CleanDisableLocked(Ctx);
            stLed = Aw22SendPairs(Ctx, gLampsInitPairs, sizeof(gLampsInitPairs) / 2);
            if (NT_SUCCESS(stLed) && !Aw22DelayMsAbortable(Ctx, 200)) stLed = STATUS_CANCELLED;
            Ctx->DirectStreamActive = FALSE;
            needMain = TRUE;
            needFan  = TRUE;
        }
        /* Only recover on genuine Watchdog fault (BIT 4 = 0x10), NEVER on normal BIT 0 (FUNCMPE) */
        if (NT_SUCCESS(stLed) && NT_SUCCESS(Aw22ReadReg8(Ctx, 0x0AU, &isrVal)) &&
            (isrVal & 0x10U) != 0U && !Ctx->Aw22Recovering) {
            Ctx->Aw22Recovering = TRUE;
            Ctx->Aw22RecoverCount++;
            Aw22CleanDisableLocked(Ctx);
            stLed = Aw22SendPairs(Ctx, gLampsInitPairs, sizeof(gLampsInitPairs) / 2);
            if (NT_SUCCESS(stLed) && !Aw22DelayMsAbortable(Ctx, 200)) stLed = STATUS_CANCELLED;
            needMain = TRUE;
            needFan  = TRUE;
            Ctx->Aw22Recovering = FALSE;
        }
        if (NT_SUCCESS(stLed)) {
            stLed = Aw22WriteReg8(Ctx, 0xFF, 0x00);
        }
        if (NT_SUCCESS(stLed) && (!Ctx->LastAppliedValid || Ctx->LastAppliedImaxCode != imaxCode || forceApply)) {
            stLed = Aw22WriteReg8(Ctx, 0x0B, imaxCode);
        }
        if (NT_SUCCESS(stLed)) {
            if (breathOffload) {
                if (needMain) {
                    stLed = Aw22WriteMcuBreathPacket(Ctx, 0x00, 0x01, 0x80,
                        gMainBreathPrefix, sizeof(gMainBreathPrefix), breathDurMs, outBr, outR, outG, outB);
                }
                if (NT_SUCCESS(stLed) && needFan) {
                    if (needMain && !Aw22DelayMsAbortable(Ctx, 50)) stLed = STATUS_CANCELLED;
                    if (NT_SUCCESS(stLed)) {
                        stLed = Aw22WriteMcuBreathPacket(Ctx, 0x00, 0x41, 0x81,
                            gFanBreathPrefix, sizeof(gFanBreathPrefix), breathDurMs, fanBr, fanR, fanG, fanB);
                    }
                }
            } else {
                if (needMain) {
                    stLed = Aw22WriteMcuTaskPacket(Ctx, 0x00, 0x01, 0x80,
                        gMainRgbPrefix, sizeof(gMainRgbPrefix), outBr, outR, outG, outB);
                }
                if (NT_SUCCESS(stLed) && needFan) {
                    if (needMain && !Aw22DelayMsAbortable(Ctx, 50)) stLed = STATUS_CANCELLED;
                    if (NT_SUCCESS(stLed)) {
                        stLed = Aw22WriteMcuTaskPacket(Ctx, 0x00, 0x41, 0x81,
                            gFanRgbPrefix, sizeof(gFanRgbPrefix), fanBr, fanR, fanG, fanB);
                    }
                }
            }
            if (NT_SUCCESS(stLed)) {
                (VOID)Aw22WriteReg8(Ctx, 0xFF, 0x00);
                (VOID)Aw22WriteReg8(Ctx, 0x0B, imaxCode); /* ZTE leds-aw22xxx.c:1139 post-cfg IMAX */
            }
        }
        if (!NT_SUCCESS(stLed) && stLed != STATUS_CANCELLED && !Ctx->Aw22Recovering &&
            InterlockedCompareExchange(&Ctx->InD3, 0, 0) == 0) {
            /* Auto-recover MCU + re-apply on transient bus/ESD glitch */
            Ctx->Aw22Recovering = TRUE;
            Ctx->Aw22RecoverCount++;
            Aw22CleanDisableLocked(Ctx);
            if (NT_SUCCESS(Aw22SendPairs(Ctx, gLampsInitPairs, sizeof(gLampsInitPairs) / 2)) &&
                Aw22DelayMsAbortable(Ctx, 200)) {
                (VOID)Aw22WriteReg8(Ctx, 0xFF, 0x00);
                (VOID)Aw22WriteReg8(Ctx, 0x0B, imaxCode);
                if (breathOffload) {
                    stLed = Aw22WriteMcuBreathPacket(Ctx, 0x00, 0x01, 0x80,
                        gMainBreathPrefix, sizeof(gMainBreathPrefix), breathDurMs, outBr, outR, outG, outB);
                    if (NT_SUCCESS(stLed) && Aw22DelayMsAbortable(Ctx, 50)) {
                        stLed = Aw22WriteMcuBreathPacket(Ctx, 0x00, 0x41, 0x81,
                            gFanBreathPrefix, sizeof(gFanBreathPrefix), breathDurMs, fanBr, fanR, fanG, fanB);
                    }
                } else {
                    stLed = Aw22WriteMcuTaskPacket(Ctx, 0x00, 0x01, 0x80,
                        gMainRgbPrefix, sizeof(gMainRgbPrefix), outBr, outR, outG, outB);
                    if (NT_SUCCESS(stLed) && Aw22DelayMsAbortable(Ctx, 50)) {
                        stLed = Aw22WriteMcuTaskPacket(Ctx, 0x00, 0x41, 0x81,
                            gFanRgbPrefix, sizeof(gFanRgbPrefix), fanBr, fanR, fanG, fanB);
                    }
                }
                if (NT_SUCCESS(stLed)) {
                    (VOID)Aw22WriteReg8(Ctx, 0xFF, 0x00);
                    (VOID)Aw22WriteReg8(Ctx, 0x0B, imaxCode);
                }
            }
            Ctx->Aw22Recovering = FALSE;
        }
        Aw22BusEnd(Ctx);
        if (NT_SUCCESS(stLed)) {
            Ctx->LastAppliedValid       = TRUE;
            Ctx->LastHwPowered          = TRUE;
            Ctx->LastAppliedAutonomous  = autonomous;
            Ctx->LastAppliedMode        = st.Mode;
            Ctx->LastAppliedImaxCode    = imaxCode;
            Ctx->DirectStreamActive     = FALSE;
            Ctx->McuTaskRunning         = TRUE;
            RtlCopyMemory(Ctx->LastAppliedMain, newMain, 4);
            RtlCopyMemory(Ctx->LastAppliedFan,  newFan,  4);
            Ctx->LastAppliedBreathDurMs = breathDurMs;
            Ctx->LastDynApplyTicks      = KeQueryInterruptTime();
        }
    }
    WdfWaitLockRelease(Ctx->I2cLock);
}

/* ============================================================================
 * VHF HID LampArray Feature Report Callbacks (Windows 11 Dynamic Lighting)
 * ============================================================================ */

static VOID LampArrayEvtGetFeature(
    _In_ PVOID VhfClientContext,
    _In_ VHFOPERATIONHANDLE VhfOperationHandle,
    _In_opt_ PVOID VhfOperationContext,
    _In_ PHID_XFER_PACKET HidTransferPacket
    )
{
    PRGB_CTX ctx = (PRGB_CTX)VhfClientContext;
    NTSTATUS status = STATUS_INVALID_PARAMETER;
    UNREFERENCED_PARAMETER(VhfOperationContext);

    if (HidTransferPacket->reportId == 1U && HidTransferPacket->reportBufferLen >= sizeof(HID_LAMP_ARRAY_ATTRS)) {
        HID_LAMP_ARRAY_ATTRS *r = (HID_LAMP_ARRAY_ATTRS *)HidTransferPacket->reportBuffer;
        RtlZeroMemory(r, sizeof(*r));
        r->ReportId            = 1U;
        r->LampCount           = NP05J_LAMP_COUNT;
        r->WidthUm             = 224000U; /* 224 mm tablet width */
        r->HeightUm            = 140000U; /* 140 mm tablet height */
        r->DepthUm             = 10000U;  /* 10 mm depth */
        r->Kind                = 5U;      /* LampArrayKindChassis */
        r->MinUpdateIntervalUs = 33000U;  /* 30 Hz silky-smooth direct 0xA0/0xC0 streaming */
        status = STATUS_SUCCESS;
    } else if (HidTransferPacket->reportId == 3U && HidTransferPacket->reportBufferLen >= sizeof(HID_LAMP_ATTR_RESP)) {
        HID_LAMP_ATTR_RESP *r = (HID_LAMP_ATTR_RESP *)HidTransferPacket->reportBuffer;
        USHORT id;
        WdfSpinLockAcquire(ctx->StateLock);
        id = ctx->LastLampAttrReqId;
        if (id >= NP05J_LAMP_COUNT) id = 0;
        ctx->LastLampAttrReqId = (USHORT)((id + 1U) % NP05J_LAMP_COUNT);
        WdfSpinLockRelease(ctx->StateLock);

        RtlZeroMemory(r, sizeof(*r));
        r->ReportId        = 3U;
        r->LampId          = id;
        r->PosXUm          = (id < 8U) ? (30000U + id * 22000U) : 170000U;
        r->PosYUm          = (id < 8U) ? 70000U : 40000U;
        r->PosZUm          = 5000U;
        r->UpdateLatencyUs = 16000U;
        r->Purposes        = (id < 8U) ? 0x08U : 0x04U; /* Branding (Logo) vs Accent (Fan Ring) */
        r->RedLevels       = 255U;
        r->GreenLevels     = 255U;
        r->BlueLevels      = 255U;
        r->IntensityLevels = 255U;
        r->IsProgrammable  = 1U;
        r->InputBinding    = 0U;
        status = STATUS_SUCCESS;
    } else if (HidTransferPacket->reportId == 6U && HidTransferPacket->reportBufferLen >= 2U) {
        BOOLEAN isAuto = TRUE;
        if (ctx->StateLock != NULL) {
            WdfSpinLockAcquire(ctx->StateLock);
            isAuto = ctx->AutonomousMode;
            WdfSpinLockRelease(ctx->StateLock);
        }
        HidTransferPacket->reportBuffer[0] = 6U;
        HidTransferPacket->reportBuffer[1] = isAuto ? 1U : 0U;
        status = STATUS_SUCCESS;
    }

    (VOID)VhfAsyncOperationComplete(VhfOperationHandle, status);
}

static VOID RgbSyncAnimTimer(_In_ PRGB_CTX Ctx);

static VOID LampArrayEvtSetFeature(
    _In_ PVOID VhfClientContext,
    _In_ VHFOPERATIONHANDLE VhfOperationHandle,
    _In_opt_ PVOID VhfOperationContext,
    _In_ PHID_XFER_PACKET HidTransferPacket
    )
{
    PRGB_CTX ctx = (PRGB_CTX)VhfClientContext;
    NTSTATUS status = STATUS_SUCCESS;
    BOOLEAN triggerUpdate = FALSE;
    UNREFERENCED_PARAMETER(VhfOperationContext);

    if (HidTransferPacket->reportId == 2U && HidTransferPacket->reportBufferLen >= 3U) {
        USHORT reqId = (USHORT)(HidTransferPacket->reportBuffer[1] | (HidTransferPacket->reportBuffer[2] << 8));
        WdfSpinLockAcquire(ctx->StateLock);
        ctx->LastLampAttrReqId = (reqId < NP05J_LAMP_COUNT) ? reqId : 0;
        WdfSpinLockRelease(ctx->StateLock);
    } else if (HidTransferPacket->reportId == 4U && HidTransferPacket->reportBufferLen >= sizeof(HID_LAMP_MULTI_UPD)) {
        const HID_LAMP_MULTI_UPD *u = (const HID_LAMP_MULTI_UPD *)HidTransferPacket->reportBuffer;
        UCHAR cnt = (u->LampCount <= 8U) ? u->LampCount : 8U;
        WdfSpinLockAcquire(ctx->StateLock);
        for (UCHAR i = 0; i < cnt; i++) {
            USHORT lid = u->LampIds[i];
            if (lid < NP05J_LAMP_COUNT) ctx->Lamps[lid] = u->Colors[i];
        }
        /* Do NOT set ForceStaticApply: allow delta cache to suppress identical refreshes (zero flicker!) */
        WdfSpinLockRelease(ctx->StateLock);
        if (u->Flags & 0x01U) triggerUpdate = TRUE;
    } else if (HidTransferPacket->reportId == 5U && HidTransferPacket->reportBufferLen >= sizeof(HID_LAMP_RANGE_UPD)) {
        const HID_LAMP_RANGE_UPD *u = (const HID_LAMP_RANGE_UPD *)HidTransferPacket->reportBuffer;
        WdfSpinLockAcquire(ctx->StateLock);
        for (USHORT lid = u->LampIdStart; lid <= u->LampIdEnd && lid < NP05J_LAMP_COUNT; lid++) {
            ctx->Lamps[lid] = u->Color;
        }
        /* Do NOT set ForceStaticApply: allow delta cache to suppress identical refreshes (zero flicker!) */
        WdfSpinLockRelease(ctx->StateLock);
        if (u->Flags & 0x01U) triggerUpdate = TRUE;
    } else if (HidTransferPacket->reportId == 6U && HidTransferPacket->reportBufferLen >= 2U) {
        BOOLEAN newAuto = (HidTransferPacket->reportBuffer[1] != 0) ? TRUE : FALSE;
        BOOLEAN wasAuto;
        WdfSpinLockAcquire(ctx->StateLock);
        wasAuto = ctx->AutonomousMode;
        ctx->AutonomousMode = newAuto;
        if (newAuto && !wasAuto) {
            ctx->ForceStaticApply = TRUE;
            triggerUpdate = TRUE; /* returning to Control Center: restore local RGB state */
        }
        /* When entering Dynamic Lighting (newAuto=FALSE), wait smoothly for first Report 4/5 color update */
        WdfSpinLockRelease(ctx->StateLock);
        RgbSyncAnimTimer(ctx);
    } else {
        status = STATUS_INVALID_PARAMETER;
    }

    if (triggerUpdate && ctx->StateLock != NULL) {
        WdfSpinLockAcquire(ctx->StateLock);
        if (ctx->ChipReady && InterlockedCompareExchange(&ctx->InD3, 0, 0) == 0 &&
            ctx->UpdateWorkItem != NULL) {
            InterlockedExchange(&ctx->RgbDirty, 1);
            WdfWorkItemEnqueue(ctx->UpdateWorkItem);
        }
        WdfSpinLockRelease(ctx->StateLock);
    }
    (VOID)VhfAsyncOperationComplete(VhfOperationHandle, status);
}

static VOID RgbSyncAnimTimer(_In_ PRGB_CTX Ctx) {
    if (Ctx == NULL || Ctx->AnimTimer == NULL || Ctx->StateLock == NULL) {
        return;
    }
    /* HMI-12: Serialize AnimTimer start/stop strictly inside StateLock */
    WdfSpinLockAcquire(Ctx->StateLock);
    BOOLEAN wantAnim = (Ctx->ChipReady && InterlockedCompareExchange(&Ctx->InD3, 0, 0) == 0 &&
                        InterlockedCompareExchange(&Ctx->DisplayOff, 0, 0) == 0 &&
                        Ctx->AutonomousMode && Ctx->State.Mode >= RGB_MODE_RAINBOW) ? TRUE : FALSE;
    BOOLEAN curRunning = Ctx->AnimRunning;
    if (wantAnim != curRunning) {
        Ctx->AnimRunning = wantAnim;
        if (wantAnim) {
            (VOID)WdfTimerStart(Ctx->AnimTimer, WDF_REL_TIMEOUT_IN_MS(RGB_ANIM_INTERVAL_MS));
        } else {
            (VOID)WdfTimerStop(Ctx->AnimTimer, FALSE);
        }
    }
    WdfSpinLockRelease(Ctx->StateLock);
}

static NTSTATUS RgbDisplayPowerCallback(
    _In_ LPCGUID SettingGuid, _In_reads_bytes_(ValueLength) PVOID Value,
    _In_ ULONG ValueLength, _Inout_opt_ PVOID Context)
{
    PRGB_CTX ctx = (PRGB_CTX)Context;
    if (ctx != NULL && Value != NULL && ValueLength >= sizeof(ULONG) &&
        RtlCompareMemory(SettingGuid, &RGB_GUID_CONSOLE_DISPLAY_STATE, sizeof(GUID)) == sizeof(GUID)) {
        LONG off = (*(const ULONG *)Value == 0U) ? 1 : 0;
        if (InterlockedExchange(&ctx->DisplayOff, off) != off && ctx->StateLock != NULL) {
            WdfSpinLockAcquire(ctx->StateLock);
            ctx->ForceStaticApply = TRUE;
            if (InterlockedCompareExchange(&ctx->InD3, 0, 0) == 0 &&
                ctx->ChipReady && ctx->UpdateWorkItem != NULL) {
                InterlockedExchange(&ctx->RgbDirty, 1);
                WdfWorkItemEnqueue(ctx->UpdateWorkItem);
            }
            WdfSpinLockRelease(ctx->StateLock);
            RgbSyncAnimTimer(ctx);
        }
    }
    return STATUS_SUCCESS;
}

static VOID RgbUpdateWorkItemFunc(_In_ WDFWORKITEM WorkItem) {
    PRGB_CTX ctx = GetRgbCtx(WdfWorkItemGetParentObject(WorkItem));
    if (InterlockedCompareExchange(&ctx->InD3, 0, 0) != 0) {
        return;
    }
    if (ctx->ChipReady && InterlockedExchange(&ctx->RgbDirty, 0) != 0) {
        ApplyCurrentRgbToHardware(ctx);
    }
}

static VOID RgbAnimTimerFunc(_In_ WDFTIMER Timer) {
    PRGB_CTX ctx = GetRgbCtx(WdfTimerGetParentObject(Timer));

    /* HMI-12: Serialize AnimTimer stop & UpdateWorkItem enqueue strictly under StateLock */
    WdfSpinLockAcquire(ctx->StateLock);
    if (InterlockedCompareExchange(&ctx->InD3, 0, 0) != 0 ||
        InterlockedCompareExchange(&ctx->DisplayOff, 0, 0) != 0 ||
        !ctx->ChipReady || !ctx->AutonomousMode || ctx->State.Mode < RGB_MODE_RAINBOW) {
        ctx->AnimRunning = FALSE;
        (VOID)WdfTimerStop(ctx->AnimTimer, FALSE);
    } else {
        if (ctx->ForceStaticApply) {
            ctx->ForceStaticApply = FALSE;
        } else {
            ULONG step = (ctx->State.Speed >= 1 && ctx->State.Speed <= 10) ? (ctx->State.Speed * 4U) : 12U;
            ctx->AnimPhase = (ctx->AnimPhase + step) % 360U;
        }
        if (ctx->UpdateWorkItem != NULL) {
            InterlockedExchange(&ctx->RgbDirty, 1);
            WdfWorkItemEnqueue(ctx->UpdateWorkItem);
        }
    }
    WdfSpinLockRelease(ctx->StateLock);
}

/* v2.26.0.0: Defer initial AW22127 MCU init + RGB write 2.5s after PrepareHardware so
 * Np05jAudioAmp finishes TFA9874 bringup on shared I2C3 without bus contention at boot. */
static VOID RgbBootDelayTimerFunc(_In_ WDFTIMER Timer) {
    PRGB_CTX ctx = GetRgbCtx(WdfTimerGetParentObject(Timer));
    if (ctx->StateLock != NULL) {
        WdfSpinLockAcquire(ctx->StateLock);
        if (InterlockedCompareExchange(&ctx->InD3, 0, 0) == 0 && ctx->ChipReady && ctx->UpdateWorkItem != NULL) {
            InterlockedExchange(&ctx->RgbDirty, 1);
            WdfWorkItemEnqueue(ctx->UpdateWorkItem);
        }
        WdfSpinLockRelease(ctx->StateLock);
    }
}

static VOID RgbEvtIoDeviceControl(
    _In_ WDFQUEUE Queue, _In_ WDFREQUEST Request,
    _In_ size_t OutputBufferLength, _In_ size_t InputBufferLength, _In_ ULONG IoControlCode
    )
{
    PRGB_CTX ctx = GetRgbCtx(WdfIoQueueGetDevice(Queue));
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    size_t info = 0;

    if (IoControlCode == IOCTL_NP05J_RGB_SET_STATE && InputBufferLength >= sizeof(NP05J_RGB_STATE)) {
        NP05J_RGB_STATE *in = NULL;
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(*in), (PVOID *)&in, NULL);
        if (NT_SUCCESS(status)) {
            WdfSpinLockAcquire(ctx->StateLock);
            ctx->State = *in;
            if (ctx->State.Speed == 0) ctx->State.Speed = 4;
            if (ctx->State.Imax == 0 || ctx->State.Imax > 15) ctx->State.Imax = 9;
            ctx->AutonomousMode   = TRUE;
            ctx->ForceStaticApply = TRUE;
            if (InterlockedCompareExchange(&ctx->InD3, 0, 0) == 0 && ctx->ChipReady && ctx->UpdateWorkItem != NULL) {
                InterlockedExchange(&ctx->RgbDirty, 1);
                WdfWorkItemEnqueue(ctx->UpdateWorkItem);
            }
            WdfSpinLockRelease(ctx->StateLock);
            RgbSyncAnimTimer(ctx);
        }
    } else if (IoControlCode == IOCTL_NP05J_RGB_SET_LAMPS && InputBufferLength >= sizeof(NP05J_LAMPS_REQ)) {
        NP05J_LAMPS_REQ *in = NULL;
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(*in), (PVOID *)&in, NULL);
        if (NT_SUCCESS(status)) {
            WdfSpinLockAcquire(ctx->StateLock);
            RtlCopyMemory(ctx->Lamps, in->Lamps, sizeof(ctx->Lamps));
            ctx->AutonomousMode   = FALSE;
            ctx->ForceStaticApply = TRUE;
            if (InterlockedCompareExchange(&ctx->InD3, 0, 0) == 0 && ctx->ChipReady && ctx->UpdateWorkItem != NULL) {
                InterlockedExchange(&ctx->RgbDirty, 1);
                WdfWorkItemEnqueue(ctx->UpdateWorkItem);
            }
            WdfSpinLockRelease(ctx->StateLock);
            RgbSyncAnimTimer(ctx);
        }
    } else if (IoControlCode == IOCTL_NP05J_RGB_GET_STATE && OutputBufferLength >= sizeof(NP05J_RGB_STATUS)) {
        NP05J_RGB_STATUS *out = NULL;
        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(*out), (PVOID *)&out, NULL);
        if (NT_SUCCESS(status)) {
            RtlZeroMemory(out, sizeof(*out));          /* TfaLeftRev/TfaRightRev stay 0 when ChipReady */
            out->ChipDetected          = ctx->ChipReady ? 1U : 0U;
            out->ChipId                = ctx->ChipId;
            out->Reserved[0]           = ctx->LastProbeReg01;
            out->Reserved[1]           = ctx->LastProbeDiag;
            if (!ctx->ChipReady) {
                out->TfaLeftRev  = (USHORT)(ctx->LastWriteStatus & 0xFFFFU);
                out->TfaRightRev = (USHORT)(ctx->LastReadStatus  & 0xFFFFU);
            }
            WdfSpinLockAcquire(ctx->StateLock);
            out->DynamicLightingActive = ctx->AutonomousMode ? 0U : 1U;
            out->Current               = ctx->State;
            WdfSpinLockRelease(ctx->StateLock);
            info = sizeof(*out);
        }
    } else if (IoControlCode == IOCTL_NP05J_RGB_GET_REGS && OutputBufferLength >= 24U) {
        size_t wantLen = (OutputBufferLength >= 120U) ? 120U : 24U;
        UCHAR *out = NULL;
        status = WdfRequestRetrieveOutputBuffer(Request, wantLen, (PVOID *)&out, NULL);
        if (NT_SUCCESS(status)) {
            RtlZeroMemory(out, wantLen);
            WdfWaitLockAcquire(ctx->I2cLock, NULL);
            if (InterlockedCompareExchange(&ctx->InD3, 0, 0) == 0 && ctx->ChipReady &&
                Aw22BusReady(ctx) && NT_SUCCESS(Aw22BusBegin(ctx))) {
                BOOLEAN busOk = NT_SUCCESS(Aw22WriteReg8(ctx, 0xFFU, 0x00U));
                for (UCHAR r = 0; busOk && r < 16U; r++) {
                    UCHAR v = 0xFFU;
                    if (InterlockedCompareExchange(&ctx->InD3, 0, 0) != 0) {
                        busOk = FALSE;
                        break;
                    }
                    if (NT_SUCCESS(Aw22ReadReg8(ctx, r, &v))) {
                        out[r] = v;
                    } else {
                        /* Break immediately on first bus error/timeout so 112 reads never stall 28s */
                        busOk = FALSE;
                        break;
                    }
                }
                if (busOk && wantLen >= 120U) {
                    busOk = NT_SUCCESS(Aw22WriteReg8(ctx, 0xFFU, 0x01U));
                    for (UCHAR r = 0; busOk && r < 96U; r++) {
                        UCHAR v = 0xFFU;
                        if (InterlockedCompareExchange(&ctx->InD3, 0, 0) != 0) {
                            busOk = FALSE;
                            break;
                        }
                        if (NT_SUCCESS(Aw22ReadReg8(ctx, r, &v))) {
                            out[24U + r] = v;
                        } else {
                            busOk = FALSE;
                            break;
                        }
                    }
                    if (busOk) {
                        (VOID)Aw22WriteReg8(ctx, 0xFFU, 0x00U);
                    }
                }
                Aw22BusEnd(ctx);
            }
            out[16] = ctx->LastHwPowered ? 1U : 0U;
            out[17] = (ctx->LastAppliedValid ? 1U : 0U)
                    | (ctx->DirectStreamActive ? 2U : 0U)
                    | (ctx->McuTaskRunning ? 4U : 0U);
            out[18] = ctx->LastAppliedImaxCode;
            out[19] = ctx->ChipId;
            *(ULONG *)(out + 20) = ctx->Aw22RecoverCount;
            WdfWaitLockRelease(ctx->I2cLock);
            info = wantLen;
        }
    } else if (IoControlCode == IOCTL_NP05J_TFA_GET_DIAG || IoControlCode == IOCTL_NP05J_TFA_REINIT ||
               IoControlCode == IOCTL_NP05J_TFA_REARM    || IoControlCode == IOCTL_NP05J_MIC_INIT   ||
               IoControlCode == IOCTL_NP05J_MIC_DIAG) {
        status = STATUS_NOT_SUPPORTED; /* retired in v2.16.0.1 (WP-1A) */
    }

    WdfRequestCompleteWithInformation(Request, status, info);
}

static NTSTATUS RgbEvtPrepareHardware(
    _In_ WDFDEVICE Device, _In_ WDFCMRESLIST ResourcesRaw, _In_ WDFCMRESLIST ResourcesTranslated
    )
{
    PRGB_CTX ctx = GetRgbCtx(Device);
    ULONG count = WdfCmResourceListGetCount(ResourcesTranslated);
    ULONG fwRev = 0;
    BOOLEAN i2cFound = FALSE;
    PHYSICAL_ADDRESS rawPa;
    ULONG rawLen = 0;
    UNREFERENCED_PARAMETER(ResourcesRaw);

    rawPa.QuadPart = 0;
    WdfSpinLockAcquire(ctx->StateLock);
    InterlockedExchange(&ctx->InD3, 1);
    ctx->ChipReady      = FALSE;
    ctx->AutonomousMode = TRUE;
    WdfSpinLockRelease(ctx->StateLock);
    ctx->LastProbeReg01  = 0xEEU;
    ctx->LastProbeReg00  = 0x00U;
    ctx->LastProbeDiag   = 0x00U;
    ctx->LastWriteStatus = STATUS_UNSUCCESSFUL;
    ctx->LastReadStatus  = STATUS_UNSUCCESSFUL;

    for (ULONG i = 0; i < count; i++) {
        PCM_PARTIAL_RESOURCE_DESCRIPTOR desc = WdfCmResourceListGetDescriptor(ResourcesTranslated, i);
        if (desc == NULL) continue;
        if (desc->Type == CmResourceTypeConnection &&
            desc->u.Connection.Class == CM_RESOURCE_CONNECTION_CLASS_SERIAL &&
            desc->u.Connection.Type == CM_RESOURCE_CONNECTION_TYPE_SERIAL_I2C) {
            if (!i2cFound) { /* RGB0: first I2C connection = AW22xxx @ 0x6A on \_SB.I2C3 */
                ctx->I2cConnId.LowPart  = desc->u.Connection.IdLowPart;
                ctx->I2cConnId.HighPart = (LONG)desc->u.Connection.IdHighPart;
                i2cFound = TRUE;
            }
        } else if (desc->Type == CmResourceTypeMemory) {
            ULONGLONG phys = (ULONGLONG)desc->u.Memory.Start.QuadPart;
            if (phys == NP05J_I2C3_SE_PA) {
                rawPa = desc->u.Memory.Start; /* mapped later ONLY if no SPB resource exists */
                rawLen = desc->u.Memory.Length;
            } else if (phys == NP05J_AW22_RST_TLMM_PA && ctx->GpioBase == NULL) {
                ctx->GpioBase = MmMapIoSpaceEx(desc->u.Memory.Start, desc->u.Memory.Length, PAGE_READWRITE | PAGE_NOCACHE);
                if (ctx->GpioBase != NULL) ctx->GpioLen = desc->u.Memory.Length;
            }
        }
    }

    if (i2cFound) {
        /* ---- SPB mode: Windows I2C3 controller owns SE3. NO raw 0x0098C000 map, NO GeniI2cInit. ---- */
        DECLARE_UNICODE_STRING_SIZE(path, RESOURCE_HUB_PATH_SIZE);
        WDF_IO_TARGET_OPEN_PARAMS params;
        WDF_OBJECT_ATTRIBUTES tattrs;
        ctx->UseSpb = TRUE;
        ctx->LastProbeDiag |= 0x01U;
        Np05jArbClaimSpb(&ctx->Arb);
        WDF_OBJECT_ATTRIBUTES_INIT(&tattrs);
        tattrs.ParentObject = Device;
        if (NT_SUCCESS(WdfIoTargetCreate(Device, &tattrs, &ctx->SpbTarget))) {
            if (!NT_SUCCESS(RESOURCE_HUB_CREATE_PATH_FROM_ID(&path,
                    ctx->I2cConnId.LowPart, (ULONG)ctx->I2cConnId.HighPart))) {
                WdfObjectDelete(ctx->SpbTarget);
                ctx->SpbTarget = NULL;
            } else {
                WDF_IO_TARGET_OPEN_PARAMS_INIT_OPEN_BY_NAME(&params, &path, GENERIC_READ | GENERIC_WRITE);
                NTSTATUS openSt = STATUS_UNSUCCESSFUL;
                for (ULONG tries = 0; tries < 3U; tries++) {
                    openSt = WdfIoTargetOpen(ctx->SpbTarget, &params);
                    if (NT_SUCCESS(openSt)) break;
                    ctx->LastProbeDiag |= 0x80U;
                    Aw22DelayMs(20);
                }
                if (!NT_SUCCESS(openSt)) {
                    ctx->LastWriteStatus = openSt;
                    WdfObjectDelete(ctx->SpbTarget);
                    ctx->SpbTarget = NULL;
                } else {
                    ctx->LastProbeDiag |= 0x02U;
                }
            }
        } else {
            ctx->SpbTarget = NULL;
        }
    } else if (rawLen != 0U) {
        /* ---- Legacy raw fallback: RGB0 has no SPB resource (old DSDT with Memory 0x0098C000). ---- */
        ctx->UseSpb = FALSE;
        Np05jArbOpenRawLock(&ctx->Arb);
        ctx->I2cBase = MmMapIoSpaceEx(rawPa, rawLen, PAGE_READWRITE | PAGE_NOCACHE);
        if (ctx->I2cBase != NULL) ctx->I2cLen = rawLen;
    }

    if (ctx->GpioBase == NULL) {
        PHYSICAL_ADDRESS gpioPa; gpioPa.QuadPart = (LONGLONG)NP05J_AW22_RST_TLMM_PA;
        ctx->GpioBase = MmMapIoSpaceEx(gpioPa, 0x2000U, PAGE_READWRITE | PAGE_NOCACHE);
        if (ctx->GpioBase != NULL) ctx->GpioLen = 0x2000U;
    }

    ctx->State.Mode = RGB_MODE_SOLID;
    ctx->State.R = 0xFF; ctx->State.G = 0x10; ctx->State.B = 0x20;
    ctx->State.Brightness = 0xA0; ctx->State.FanLedEnable = 1;
    ctx->State.FanR = 0xFF; ctx->State.FanG = 0x10; ctx->State.FanB = 0x20;
    ctx->State.Speed = 4; ctx->State.Imax = 9;

    if (ctx->GpioBase != NULL) {
        WRITE_REGISTER_ULONG((PULONG)((PUCHAR)ctx->GpioBase + TLMM_IN_OUT_OFF), 0U);
        RgbTlmmWriteCfgAppsOwned(ctx->GpioBase, TLMM_CFG_OUT_6MA_PU);
        Aw22DelayMs(3);
        WRITE_REGISTER_ULONG((PULONG)((PUCHAR)ctx->GpioBase + TLMM_IN_OUT_OFF), 2U);
        Aw22DelayMs(10);
    }

    WdfWaitLockAcquire(ctx->I2cLock, NULL);
    if (Aw22BusReady(ctx) && NT_SUCCESS(Aw22BusBegin(ctx))) {
        BOOLEAN busOk = ctx->UseSpb ? TRUE : NT_SUCCESS(GeniI2cInit(ctx->I2cBase, TRUE, &fwRev));
        if (busOk) {
            UCHAR chipId = 0;
            (VOID)Aw22WriteReg8(ctx, 0xFF, 0x00);
            ctx->LastWriteStatus = Aw22WriteReg8(ctx, 0x01, 0x55);
            if (NT_SUCCESS(ctx->LastWriteStatus)) {
                ctx->LastProbeDiag |= 0x04U;
            }
            Aw22DelayMs(5);
            if (Aw22ReadChipIdWithRetry(ctx, &chipId)) {
                ctx->ChipId             = chipId;
                ctx->ChipReady          = TRUE;
                ctx->LastHwPowered      = FALSE; /* deferred 2.5s via BootDelayTimer to avoid I2C3 contention with TFA9874 at boot */
                ctx->LastAppliedValid   = FALSE;
                ctx->DirectStreamActive = FALSE;
                ctx->McuTaskRunning     = FALSE;
                (VOID)Aw22WriteReg8(ctx, 0xFFU, 0x00U);
                (VOID)Aw22WriteReg8(ctx, 0x0CU, 0x00U); /* ensure REG_AUDCTR=0 (audio input OFF) immediately */
            } else {
                UCHAR dummy = 0;
                ctx->LastReadStatus = Aw22ReadReg8(ctx, 0x00U, &dummy);
            }
        }
        Aw22BusEnd(ctx);
    }
    WdfWaitLockRelease(ctx->I2cLock);

    /* HMI-09: VHF HID LampArray lifecycle moved to RgbEvtSelfManagedIoInit / RgbEvtSelfManagedIoCleanup
     * so PnP resource rebalance NEVER calls VhfDelete(..., TRUE) inside ReleaseHardware (BSOD 0x9F). */

    if (ctx->DisplayPowerReg == NULL) {
        (VOID)PoRegisterPowerSettingCallback(WdfDeviceWdmGetDeviceObject(Device),
            &RGB_GUID_CONSOLE_DISPLAY_STATE, RgbDisplayPowerCallback, ctx, &ctx->DisplayPowerReg);
    }
    WdfSpinLockAcquire(ctx->StateLock);
    InterlockedExchange(&ctx->InD3, 0);
    ctx->AnimRunning = FALSE;
    InterlockedExchange(&ctx->RgbDirty, 0);
    if (ctx->ChipReady && ctx->BootDelayTimer != NULL) {
        (VOID)WdfTimerStart(ctx->BootDelayTimer, WDF_REL_TIMEOUT_IN_MS(2500));
    }
    WdfSpinLockRelease(ctx->StateLock);

    KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
        "[Np05jRgbLed] v2.31.0.0 (VhfSelfManagedIo + SerializedTimers + LockedOffInD3 + 30FPS DynLight): mode=%s AW22xxx=%u(0x%02x r01=0x%02x diag=0x%02x wr=0x%08x rd=0x%08x) VHF=%u\n",
        ctx->UseSpb ? (ctx->SpbTarget != NULL ? "SPB" : "SPB-OPEN-FAILED") : (ctx->I2cBase != NULL ? "RAW-GENI" : "NONE"),
        ctx->ChipReady, ctx->ChipId, ctx->LastProbeReg01, ctx->LastProbeDiag,
        (ULONG)ctx->LastWriteStatus, (ULONG)ctx->LastReadStatus, ctx->VhfStarted));
    return STATUS_SUCCESS;
}

static NTSTATUS RgbEvtSelfManagedIoInit(_In_ WDFDEVICE Device) {
    PRGB_CTX ctx = GetRgbCtx(Device);
    if (ctx->VhfHandle == NULL) {
        VHF_CONFIG vhfCfg;
        VHFHANDLE h = NULL;
        VHF_CONFIG_INIT(&vhfCfg, WdfDeviceWdmGetDeviceObject(Device),
            sizeof(gLampArrayHidDescriptor), (PUCHAR)gLampArrayHidDescriptor);
        vhfCfg.VendorID                       = 0x19D2;
        vhfCfg.ProductID                      = 0x0502;
        vhfCfg.VersionNumber                  = 0x0231;
        vhfCfg.VhfClientContext               = ctx;
        vhfCfg.EvtVhfAsyncOperationGetFeature = LampArrayEvtGetFeature;
        vhfCfg.EvtVhfAsyncOperationSetFeature = LampArrayEvtSetFeature;
        if (NT_SUCCESS(VhfCreate(&vhfCfg, &h))) {
            if (NT_SUCCESS(VhfStart(h))) {
                ctx->VhfHandle  = h;
                ctx->VhfStarted = TRUE;
            } else {
                VhfDelete(h, TRUE);
            }
        }
        KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
            "[Np05jRgbLed] SelfManagedIoInit: VHF LampArray started=%u\n", ctx->VhfStarted));
    }
    return STATUS_SUCCESS;
}

static VOID RgbEvtSelfManagedIoCleanup(_In_ WDFDEVICE Device) {
    PRGB_CTX ctx = GetRgbCtx(Device);
    VHFHANDLE h = ctx->VhfHandle;
    ctx->VhfHandle  = NULL;
    ctx->VhfStarted = FALSE;
    if (h != NULL) {
        VhfDelete(h, TRUE);
    }
}

static NTSTATUS RgbEvtD0Exit(_In_ WDFDEVICE Device, _In_ WDF_POWER_DEVICE_STATE TargetState) {
    PRGB_CTX ctx = GetRgbCtx(Device);

    /* HMI-12: Set InD3=1 under StateLock so no callback/timer/workitem can re-arm timers or enqueue work */
    if (ctx->StateLock != NULL) {
        WdfSpinLockAcquire(ctx->StateLock);
        InterlockedExchange(&ctx->InD3, 1);
        ctx->AnimRunning = FALSE;
        InterlockedExchange(&ctx->RgbDirty, 0);
        WdfSpinLockRelease(ctx->StateLock);
    } else {
        InterlockedExchange(&ctx->InD3, 1);
        ctx->AnimRunning = FALSE;
        InterlockedExchange(&ctx->RgbDirty, 0);
    }

    if (ctx->AnimTimer != NULL) {
        (VOID)WdfTimerStop(ctx->AnimTimer, TRUE);
    }
    /* HMI-12: Flush UpdateWorkItem BEFORE stopping BootDelayTimer so UpdateWorkItem cannot re-arm BootDelayTimer */
    if (ctx->UpdateWorkItem != NULL) {
        WdfWorkItemFlush(ctx->UpdateWorkItem);
    }
    if (ctx->BootDelayTimer != NULL) {
        (VOID)WdfTimerStop(ctx->BootDelayTimer, TRUE);
    }

    if (ctx->I2cLock != NULL) {
        LONGLONG lockTo = WDF_REL_TIMEOUT_IN_MS(150);
        if (WdfWaitLockAcquire(ctx->I2cLock, &lockTo) == STATUS_SUCCESS) {
            if (TargetState == WdfPowerDeviceD3Final || !ctx->ChipReady) {
                if (ctx->GpioBase != NULL) {
                    WRITE_REGISTER_ULONG((PULONG)((PUCHAR)ctx->GpioBase + TLMM_IN_OUT_OFF), 0U);
                }
                ctx->LastHwPowered      = FALSE;
                ctx->LastAppliedValid   = FALSE;
                ctx->DirectStreamActive = FALSE;
                ctx->McuTaskRunning     = FALSE;
            } else if (ctx->LastHwPowered) {
                Aw22PowerDownHardwareLocked(ctx);
            } else if (ctx->GpioBase != NULL) {
                WRITE_REGISTER_ULONG((PULONG)((PUCHAR)ctx->GpioBase + TLMM_IN_OUT_OFF), 0U);
            }
            WdfWaitLockRelease(ctx->I2cLock);
        } else {
            if (ctx->GpioBase != NULL) {
                WRITE_REGISTER_ULONG((PULONG)((PUCHAR)ctx->GpioBase + TLMM_IN_OUT_OFF), 0U);
            }
            ctx->LastHwPowered      = FALSE;
            ctx->LastAppliedValid   = FALSE;
            ctx->DirectStreamActive = FALSE;
            ctx->McuTaskRunning     = FALSE;
        }
    }
    return STATUS_SUCCESS;
}

static NTSTATUS RgbEvtD0Entry(_In_ WDFDEVICE Device, _In_ WDF_POWER_DEVICE_STATE PreviousState) {
    PRGB_CTX ctx = GetRgbCtx(Device);
    BOOLEAN wantPowerOn = FALSE;

    WdfSpinLockAcquire(ctx->StateLock);
    InterlockedExchange(&ctx->InD3, 0);
    ctx->ForceStaticApply = TRUE;
    wantPowerOn = (ctx->ChipReady &&
                   InterlockedCompareExchange(&ctx->DisplayOff, 0, 0) == 0 &&
                   !(ctx->AutonomousMode && ctx->State.Mode == RGB_MODE_OFF)) ? TRUE : FALSE;
    if (PreviousState != WdfPowerDeviceD3Final && wantPowerOn) {
        InterlockedExchange(&ctx->RgbDirty, 1);
    }
    WdfSpinLockRelease(ctx->StateLock);

    /* Keep D0Entry fast (<5ms): only re-init raw GENI if needed; defer 210ms AW22127 power-up to UpdateWorkItem */
    if (PreviousState != WdfPowerDeviceD3Final && wantPowerOn && !ctx->UseSpb && ctx->I2cBase != NULL) {
        ULONG fwRev = 0;
        WdfWaitLockAcquire(ctx->I2cLock, NULL);
        if (NT_SUCCESS(Aw22BusBegin(ctx))) {
            (VOID)GeniI2cInit(ctx->I2cBase, TRUE, &fwRev);
            Aw22BusEnd(ctx);
        }
        WdfWaitLockRelease(ctx->I2cLock);
    }

    RgbSyncAnimTimer(ctx);
    if (PreviousState != WdfPowerDeviceD3Final && wantPowerOn) {
        WdfSpinLockAcquire(ctx->StateLock);
        if (InterlockedCompareExchange(&ctx->InD3, 0, 0) == 0 && ctx->ChipReady && ctx->UpdateWorkItem != NULL) {
            InterlockedExchange(&ctx->RgbDirty, 1);
            WdfWorkItemEnqueue(ctx->UpdateWorkItem);
        }
        WdfSpinLockRelease(ctx->StateLock);
    }
    return STATUS_SUCCESS;
}

static NTSTATUS RgbEvtReleaseHardware(_In_ WDFDEVICE Device, _In_ WDFCMRESLIST ResourcesTranslated) {
    PRGB_CTX ctx = GetRgbCtx(Device);
    UNREFERENCED_PARAMETER(ResourcesTranslated);
    /* HMI-09: VHF handle is preserved across PnP rebalance and deleted once in RgbEvtSelfManagedIoCleanup.
     * Setting InD3=1 & ChipReady=FALSE under StateLock ensures any LampArray SetFeature stays a safe no-op. */
    if (ctx->DisplayPowerReg != NULL) {
        (VOID)PoUnregisterPowerSettingCallback(ctx->DisplayPowerReg);
        ctx->DisplayPowerReg = NULL;
    }
    if (ctx->StateLock != NULL) {
        WdfSpinLockAcquire(ctx->StateLock);
        InterlockedExchange(&ctx->InD3, 1);
        ctx->AnimRunning = FALSE;
        ctx->ChipReady = FALSE;
        InterlockedExchange(&ctx->RgbDirty, 0);
        WdfSpinLockRelease(ctx->StateLock);
    } else {
        InterlockedExchange(&ctx->InD3, 1);
        ctx->AnimRunning = FALSE;
        ctx->ChipReady = FALSE;
        InterlockedExchange(&ctx->RgbDirty, 0);
    }
    if (ctx->AnimTimer != NULL) {
        (VOID)WdfTimerStop(ctx->AnimTimer, TRUE);
    }
    /* Close SPB target BEFORE flushing work item so any pending synchronous SPB IRP cancels immediately */
    if (ctx->SpbTarget != NULL) {
        WdfIoTargetClose(ctx->SpbTarget);
    }
    /* HMI-12: Flush UpdateWorkItem BEFORE stopping BootDelayTimer */
    if (ctx->UpdateWorkItem != NULL) {
        WdfWorkItemFlush(ctx->UpdateWorkItem);
    }
    if (ctx->BootDelayTimer != NULL) {
        (VOID)WdfTimerStop(ctx->BootDelayTimer, TRUE);
    }
    if (ctx->I2cLock != NULL) {
        WdfWaitLockAcquire(ctx->I2cLock, NULL);
        if (ctx->GpioBase != NULL) {
            WRITE_REGISTER_ULONG((PULONG)((PUCHAR)ctx->GpioBase + TLMM_IN_OUT_OFF), 0U);
        }
        ctx->LastHwPowered      = FALSE;
        ctx->LastAppliedValid   = FALSE;
        ctx->DirectStreamActive = FALSE;
        ctx->McuTaskRunning     = FALSE;
        if (ctx->SpbTarget != NULL) { WdfObjectDelete(ctx->SpbTarget); ctx->SpbTarget = NULL; }
        if (ctx->I2cBase) { MmUnmapIoSpace(ctx->I2cBase, ctx->I2cLen); ctx->I2cBase = NULL; }
        if (ctx->GpioBase) { MmUnmapIoSpace(ctx->GpioBase, ctx->GpioLen); ctx->GpioBase = NULL; }
        ctx->UseSpb = FALSE;
        Np05jArbClose(&ctx->Arb);
        WdfWaitLockRelease(ctx->I2cLock);
    } else {
        if (ctx->GpioBase != NULL) {
            WRITE_REGISTER_ULONG((PULONG)((PUCHAR)ctx->GpioBase + TLMM_IN_OUT_OFF), 0U);
        }
        if (ctx->SpbTarget != NULL) { WdfObjectDelete(ctx->SpbTarget); ctx->SpbTarget = NULL; }
        if (ctx->I2cBase) { MmUnmapIoSpace(ctx->I2cBase, ctx->I2cLen); ctx->I2cBase = NULL; }
        if (ctx->GpioBase) { MmUnmapIoSpace(ctx->GpioBase, ctx->GpioLen); ctx->GpioBase = NULL; }
        ctx->UseSpb = FALSE;
    }
    return STATUS_SUCCESS;
}

/* Legacy qcadcm8480 stream-state writes ('1'/'0') are accepted and ignored: TFA9874 stream gating
 * is owned by Np05jAudioAmp (\\.\Np05jAudioAmp EvtIoWrite) since v2.16.0.1 (WP-1A). */
static VOID RgbEvtIoWrite(
    _In_ WDFQUEUE Queue,
    _In_ WDFREQUEST Request,
    _In_ size_t Length
    )
{
    UNREFERENCED_PARAMETER(Queue);
    WdfRequestCompleteWithInformation(Request, STATUS_SUCCESS, Length);
}

static NTSTATUS RgbEvtDeviceAdd(_In_ WDFDRIVER Driver, _Inout_ PWDFDEVICE_INIT DeviceInit) {
    WDF_PNPPOWER_EVENT_CALLBACKS pnp;
    WDF_OBJECT_ATTRIBUTES attrs;
    WDF_TIMER_CONFIG timerCfg;
    WDF_WORKITEM_CONFIG wiCfg;
    WDF_IO_QUEUE_CONFIG qCfg;
    WDFDEVICE device;
    PRGB_CTX ctx;
    NTSTATUS status;
    UNICODE_STRING symLink;
    UNREFERENCED_PARAMETER(Driver);

    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&pnp);
    pnp.EvtDevicePrepareHardware      = RgbEvtPrepareHardware;
    pnp.EvtDeviceReleaseHardware      = RgbEvtReleaseHardware;
    pnp.EvtDeviceD0Entry              = RgbEvtD0Entry;
    pnp.EvtDeviceD0Exit               = RgbEvtD0Exit;
    pnp.EvtDeviceSelfManagedIoInit    = RgbEvtSelfManagedIoInit;
    pnp.EvtDeviceSelfManagedIoCleanup = RgbEvtSelfManagedIoCleanup;
    WdfDeviceInitSetPnpPowerEventCallbacks(DeviceInit, &pnp);

    /* PnP FDO remains unnamed; device stack SDDL is applied via INF [DDInstall.HW] HKR,,Security */

    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attrs, RGB_CTX);
    status = WdfDeviceCreate(&DeviceInit, &attrs, &device);
    if (!NT_SUCCESS(status)) return status;

    ctx = GetRgbCtx(device);
    ctx->InD3 = 1;
    RtlInitUnicodeString(&symLink, NP05J_RGB_SYMLINK);
    (VOID)WdfDeviceCreateSymbolicLink(device, &symLink);

    WDF_OBJECT_ATTRIBUTES_INIT(&attrs); attrs.ParentObject = device;
    status = WdfSpinLockCreate(&attrs, &ctx->StateLock);
    if (!NT_SUCCESS(status)) return status;

    WDF_OBJECT_ATTRIBUTES_INIT(&attrs); attrs.ParentObject = device;
    status = WdfWaitLockCreate(&attrs, &ctx->I2cLock);
    if (!NT_SUCCESS(status)) return status;

    WDF_WORKITEM_CONFIG_INIT(&wiCfg, RgbUpdateWorkItemFunc);
    WDF_OBJECT_ATTRIBUTES_INIT(&attrs); attrs.ParentObject = device;
    status = WdfWorkItemCreate(&wiCfg, &attrs, &ctx->UpdateWorkItem);
    if (!NT_SUCCESS(status)) return status;

    WDF_TIMER_CONFIG_INIT_PERIODIC(&timerCfg, RgbAnimTimerFunc, RGB_ANIM_INTERVAL_MS);
    timerCfg.TolerableDelay = 16U;
    WDF_OBJECT_ATTRIBUTES_INIT(&attrs); attrs.ParentObject = device;
    status = WdfTimerCreate(&timerCfg, &attrs, &ctx->AnimTimer);
    if (!NT_SUCCESS(status)) return status;

    WDF_TIMER_CONFIG_INIT(&timerCfg, RgbBootDelayTimerFunc);
    timerCfg.TolerableDelay = 50U;
    WDF_OBJECT_ATTRIBUTES_INIT(&attrs); attrs.ParentObject = device;
    status = WdfTimerCreate(&timerCfg, &attrs, &ctx->BootDelayTimer);
    if (!NT_SUCCESS(status)) return status;

    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&qCfg, WdfIoQueueDispatchSequential);
    qCfg.PowerManaged       = WdfFalse;
    qCfg.EvtIoDeviceControl = RgbEvtIoDeviceControl;
    qCfg.EvtIoWrite         = RgbEvtIoWrite;
    WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
    attrs.ExecutionLevel = WdfExecutionLevelPassive;
    return WdfIoQueueCreate(device, &qCfg, &attrs, WDF_NO_HANDLE);
}

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath) {
    WDF_DRIVER_CONFIG cfg;
    WDF_DRIVER_CONFIG_INIT(&cfg, RgbEvtDeviceAdd);
    return WdfDriverCreate(DriverObject, RegistryPath, WDF_NO_OBJECT_ATTRIBUTES, &cfg, WDF_NO_HANDLE);
}
