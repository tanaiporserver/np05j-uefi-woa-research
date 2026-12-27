/*++
    Module Name:
        tcm/tcm_v2.h

    Abstract:
        Native Synaptics TouchComm v2 (TCM v2) protocol engine and official
        nubia/ZTE NP05J (REDMAGIC Astra) 10-field Dynamic Config tuning.
--*/

#pragma once

#include "../report.h"
#include "tcm_spi.h"

/* Synaptics TouchComm Protocol Constants (verified from zte_tpd.ko v1.8.4) */
#define TCM_V1_MESSAGE_MARKER               0xA5U
#define TCM_V2_MESSAGE_MARKER               0x5AU

#define TCM_CMD_ACK                         0x07U
#define TCM_CMD_IDENTIFY                    0x02U
#define TCM_CMD_RESET                       0x04U
#define TCM_CMD_ENABLE_REPORT               0x05U
#define TCM_CMD_DISABLE_REPORT              0x06U
#define TCM_CMD_GET_REPORT                  0x0AU
#define TCM_CMD_RUN_APP_FW                  0x14U
#define TCM_CMD_GET_APP_INFO                0x20U
#define TCM_CMD_GET_DYNAMIC_CONFIG          0x23U
#define TCM_CMD_SET_DYNAMIC_CONFIG          0x24U
#define TCM_CMD_GET_TOUCH_REPORT_CFG        0x25U
#define TCM_CMD_SET_TOUCH_REPORT_CFG        0x26U
#define TCM_CMD_REZERO                      0x27U /* zte_tpd.ko syna_tcm_rezero@0x1cdc4 */
#define TCM_CMD_ENTER_DEEP_SLEEP            0x2CU /* synaptics_touchcom_core_dev.h:305 */
#define TCM_CMD_EXIT_DEEP_SLEEP             0x2DU /* synaptics_touchcom_core_dev.h:306 */

/* Official ZTE NP05J 10-Field Dynamic Config IDs (zte_tpd.ko v1.8.4) */
#define TCM_DC_NO_DOZE                      0x01U /* 1 = Disable IC doze while active */
#define TCM_DC_ENABLE_CHARGER_CONNECTED     0x07U /* 1 = AC charger plugged in (noise immunity) */
#define TCM_DC_IN_WAKEUP_GESTURE_MODE       0x09U /* 0 = Normal, 1 = LPWG suspend */
#define ZTE_DC_DISPLAY_ROTATION             0xC8U /* 0=0deg, 1=90deg, 2=180deg, 3=270deg */
#define ZTE_DC_CORNER_SUPPRESSION_LVL       0xC9U /* 0..3 clamped */
#define ZTE_DC_EDGE_SUPPRESSION_EN          0xCAU /* 0..1 */
#define ZTE_DC_TP_REPORT_RATE               0xE6U /* 1=180Hz, 2=240Hz */
#define ZTE_DC_GAME_MODE_1                  0xEFU /* REDMAGIC Game Mode reg 1 */
#define ZTE_DC_GAME_MODE_2                  0xF8U /* REDMAGIC Game Mode reg 2 */
#define ZTE_DC_TUNING_PACKED                0xFAU /* sens[3:0] | follow[7:4] | stab[11:8] */

/* ZTE Dynamic Config bitmask bits (0x3FF = all 10 verified OK) */
#define ZTE_MASK_LPWG_EXIT                  (1U << 0)
#define ZTE_MASK_NO_DOZE                    (1U << 1)
#define ZTE_MASK_EDGE_SUPPRESSION           (1U << 2)
#define ZTE_MASK_CORNER_SUPPRESSION         (1U << 3)
#define ZTE_MASK_DISPLAY_ROTATION           (1U << 4)
#define ZTE_MASK_GAME_MODE_1                (1U << 5)
#define ZTE_MASK_GAME_MODE_2                (1U << 6)
#define ZTE_MASK_REPORT_RATE                (1U << 7)
#define ZTE_MASK_PACKED_TUNING              (1U << 8)
#define ZTE_MASK_CHARGER_CONNECTED          (1U << 9)
#define ZTE_MASK_ALL_10                     0x03FFU

/* Synaptics TCM Touch Object Classifications */
#define TCM_CLASS_LIFT                      0x00U
#define TCM_CLASS_FINGER                    0x01U
#define TCM_CLASS_GLOVED_FINGER             0x02U
#define TCM_CLASS_STYLUS                    0x03U
#define TCM_CLASS_ERASER                    0x04U
#define TCM_CLASS_PALM                      0x05U

/* TCM v2 Status / Report Codes */
#define TCM_STATUS_IDLE                     0x00U
#define TCM_STATUS_OK                       0x01U
#define TCM_STATUS_CONTINUED_READ           0x03U
#define TCM_STATUS_BUSY                     0x08U
#define TCM_STATUS_RETRY                    0xFEU

#define TCM_REPORT_IDENTIFY                 0x10U
#define TCM_REPORT_TOUCH                    0x11U
#define TCM_MODE_APPLICATION                0x01U

/* Touch Report Config Entity Codes */
#define TOUCH_REPORT_END                        0x00U
#define TOUCH_REPORT_FOREACH_ACTIVE_OBJECT      0x01U
#define TOUCH_REPORT_FOREACH_OBJECT             0x02U
#define TOUCH_REPORT_FOREACH_END                0x03U
#define TOUCH_REPORT_PAD_TO_NEXT_BYTE           0x04U
#define TOUCH_REPORT_TIMESTAMP                  0x05U
#define TOUCH_REPORT_OBJECT_N_INDEX             0x06U
#define TOUCH_REPORT_OBJECT_N_CLASSIFICATION    0x07U
#define TOUCH_REPORT_OBJECT_N_X_POSITION        0x08U
#define TOUCH_REPORT_OBJECT_N_Y_POSITION        0x09U
#define TOUCH_REPORT_OBJECT_N_Z                 0x0AU
#define TOUCH_REPORT_OBJECT_N_X_WIDTH           0x0BU
#define TOUCH_REPORT_OBJECT_N_Y_WIDTH           0x0CU
#define TOUCH_REPORT_OBJECT_N_TX_POS            0x0DU
#define TOUCH_REPORT_OBJECT_N_RX_POS            0x0EU
#define TOUCH_REPORT_0D_BUTTONS_STATE           0x0FU
#define TOUCH_REPORT_GESTURE_ID                 0x10U
#define TOUCH_REPORT_FRAME_RATE                 0x11U
#define TOUCH_REPORT_FORCE_MEASUREMENT          0x12U
#define TOUCH_REPORT_FP_AREA_MEET               0x13U
#define TOUCH_REPORT_SENSING_MODE               0x14U
#define TOUCH_REPORT_KNOB_DATA                  0x15U
#define TOUCH_REPORT_KNOB_CALIB_DATA            0x16U
#define TOUCH_REPORT_NUM_OF_ACTIVE_OBJECTS      0x18U

typedef enum _TOUCH_CHIP_PROTO
{
    TOUCH_PROTO_NONE = 0,
    TOUCH_PROTO_TCM_V2 = 1,
    TOUCH_PROTO_TCM_V1 = 2,
    TOUCH_PROTO_HIMAX_SPI = 3
} TOUCH_CHIP_PROTO;

typedef struct _TCM_TUNING_CONFIG
{
    ULONG ReportRateMode;           /* 1=180Hz, 2=240Hz (DC 0xE6) */
    ULONG SensibilityLevel;         /* 0..4, default 2 (DC 0xFA[3:0]) */
    ULONG FollowHandLevel;          /* 0..4, default 2 (DC 0xFA[7:4]) */
    ULONG StabilityLevel;           /* 0..4, default 2 (DC 0xFA[11:8]) */
    ULONG EdgeSuppression;          /* 0..1, default 1 (DC 0xCA) */
    ULONG CornerSuppression;        /* 0..3, default 2 (DC 0xC9) */
    ULONG DisplayRotation;          /* 0..3, default 1 Landscape (DC 0xC8) */
    ULONG GameMode;                 /* 0..1, default 0 (DC 0xEF & 0xF8) */
    ULONG NoDoze;                   /* 0..1, default 1 while active (DC 0x01) */
    ULONG JitterDeadbandPx;         /* 0..10, default 1 px (0 in GameMode) */
    ULONG JitterTimerMs;            /* 0..250, default 80 ms (dtbo_35 zte,tp_jitter_timer=0x50) */
    ULONG TouchAxisMode;            /* 0=Auto, 1=Direct, 2=90CW, 3=90CCW, 4=180 */
    ULONG EnableHwOffload;          /* 0..1, default 1 (QUPv3_1 SE4 + gpi_dma1 GPII 0) */
    ULONG GsiStrictBarriers;        /* 0..1, default 1 (CRD qcgpi8480 dsb sy on GPII MMIO reads) */
    ULONG GsiRingCacheMode;         /* 0=MmCached+DCache, 1=MmNonCached+aligned volatile copy */
    ULONG GsiSpiClockMhz;           /* 1..12, default 10 MHz (dtbo_35 spi-max-frequency=10MHz) */
    ULONG GpioSpiHalfTicks;         /* 1..20, default 3 ticks */
    ULONG TurnaroundUs;             /* 20..250, default 50 us */
    ULONG EnableAttnIrq;            /* 0..1, default 1 */
    ULONG EnableSplitRw;            /* 0..1, default 0 */
    ULONG EnableWakeGestureInSleep; /* 0..1, default 0 */
    ULONG ResetOnResume;            /* 0..1, default 1 */
    ULONG TriggerRezero;            /* Non-zero triggers CMD_REZERO (0x27) on hot-reload */
    ULONG ConfigGeneration;         /* Incremented on live hot-reload */
} TCM_TUNING_CONFIG, *PTCM_TUNING_CONFIG;

extern const UCHAR gNp05jCustomTouchFormat[15];

/* Pure protocol helpers (host-testable) */
UCHAR
TcmCalcCrc6(
    _In_reads_(3) const UCHAR *Hdr3,
    _In_ UCHAR SeqBit
    );

USHORT
TcmCalcCrc16(
    _In_reads_bytes_(Len) const UCHAR *Data,
    _In_ ULONG Len
    );

USHORT
TcmEncodeZtePackedTuning(
    _In_ ULONG SensibilityLevel,
    _In_ ULONG FollowHandLevel,
    _In_ ULONG StabilityLevel
    );

ULONG
TcmV2BuildPacketEx(
    _In_ BOOLEAN HasCrc,
    _Inout_ PUCHAR SeqState,
    _In_ UCHAR Cmd,
    _In_reads_bytes_opt_(PayloadLen) const UCHAR *Payload,
    _In_ USHORT PayloadLen,
    _In_ BOOLEAN IsRetry,
    _Out_writes_bytes_(MaxOut) PUCHAR OutBuf,
    _In_ ULONG MaxOut
    );

BOOLEAN
TcmV2VerifyHeaderEx(
    _In_ BOOLEAN HasCrc,
    _In_ UCHAR ExpectedSeq,
    _In_reads_(4) const UCHAR *Hdr,
    _In_ BOOLEAN CheckSeq
    );

VOID
TcmParseTouchReportToObjects(
    _In_reads_bytes_(CfgLen) const UCHAR *Cfg,
    _In_ ULONG CfgLen,
    _In_reads_bytes_(PayloadLen) const UCHAR *Payload,
    _In_ ULONG PayloadLen,
    _Out_ DETECTED_OBJECTS *OutObjects
    );

#ifndef NP05J_HOST_TEST

struct _DEVICE_EXTENSION;

typedef struct _TCM_CONTROLLER_CONTEXT
{
    struct _DEVICE_EXTENSION *DevExt;
    TCM_SPI_CONTEXT           Spi;

    WDFWAITLOCK               BusLock;
    WDFWAITLOCK               IrqCtlLock;
    WDFSPINLOCK               CfgLock;
    WDFWORKITEM               DiagWorkItem;
    volatile LONG             DiagWorkQueued;

    /* Detected IC protocol state */
    TOUCH_CHIP_PROTO          Proto;
    UCHAR                     TcmSeq;
    BOOLEAN                   TcmHasCrc;
    BOOLEAN                   TcmSupportsSplitRw;
    BOOLEAN                   TcmSplitRw;
    UCHAR                     TcmTurnaround;
    ULONG                     PredictedReadLen;
    ULONG                     TurnaroundUs;
    ULONG                     BaseTurnaroundUs;
    ULONG                     CleanTurnaroundStreak;
    ULONG                     CrcErrorStreak;
    ULONG                     SmallBurstStreak;
    USHORT                    SensorMaxX;
    USHORT                    SensorMaxY;
    UCHAR                     ReportCfg[128];
    ULONG                     ReportCfgLen;

    ULONG                     ConsecutiveSpiFails;
    ULONG                     ConsecutiveIdleWhileActive;
    ULONGLONG                 LastAttnHit100ns;
    ULONGLONG                 EmaAttnPeriod100ns;
    ULONGLONG                 LastDiagPublish100ns;

    /* Official ZTE NP05J vendor tuning */
    TCM_TUNING_CONFIG         Cfg;
    volatile LONG             NeedImmediateTuning;
    volatile LONG             NeedRezero;
    ULONG                     LastRezeroTrigger;

    /* Worker thread & power/suspend coordination */
    PETHREAD                  WorkerThread;
    PEX_TIMER                 PollTimer;
    KEVENT                    PollTimerEvent;
    KEVENT                    StopEvent;
    KEVENT                    SuspendEvent;
    KEVENT                    SuspendedAckEvent;
    volatile LONG             Stopping;
    volatile LONG             ProbeActive;
    volatile LONG             DeviceSuspended;
    volatile LONG             NeedResumeReinit;
    volatile LONG             EsdResetPending;
    volatile LONG             DisplayOff;
    volatile LONG             ChargerConnected;
    volatile LONG             ChargerStateDirty;
    volatile LONG             NeedDiagFlush;
    BOOLEAN                   InDeepSleep;

    /* Diagnostics telemetry */
    ULONG                     DiagProbeStage;
    ULONG                     DiagLastCmdStatus;
    ULONG                     DiagTcmVersion;
    ULONG                     DiagTcmMode;
    ULONG                     DiagTcmFlags;
    ULONG                     DiagHidStatus;
    ULONG                     DiagIrqHits;
    ULONG                     DiagRealIsrHits;
    ULONG                     DiagWorkerAttnHits;
    ULONG                     ConsecutiveWorkerAttnMisses;
    ULONGLONG                 LastRealIsrHit100ns;
    BOOLEAN                   RealIrqHealthy;
    ULONG                     DiagZteTuningMask;
    ULONG                     DiagReadbackReportRate;
    ULONG                     DiagReadbackPackedTuning;
    ULONG                     DiagActivePollUs;
    ULONG                     DiagSpiHalfTicks;
    ULONG                     DiagTurnaroundUs;
    ULONG                     DiagLastFrameReadUs;
    ULONG                     DiagAvgFrameReadUs;
    ULONG                     DiagMeasuredHz;
    ULONG                     DiagCrcRetries;
    ULONG                     DiagEsdResets;
    ULONG                     DiagStuckReleases;
    ULONG                     DiagRezeroCount;
    UCHAR                     DiagProbeRx[32];

    /* Wire transfer scratch buffers (serialized by BusLock) */
    UCHAR                     TxBuf[512];
    UCHAR                     RxBuf[512];
    UCHAR                     MsgBuf[512];
} TCM_CONTROLLER_CONTEXT, *PTCM_CONTROLLER_CONTEXT;

VOID
TcmSnapshotTuningConfig(
    _In_ PTCM_CONTROLLER_CONTEXT Tcm,
    _Out_ PTCM_TUNING_CONFIG Snap
    );

VOID
TcmApplyBusTuningLocked(
    _Inout_ PTCM_CONTROLLER_CONTEXT Tcm
    );

BOOLEAN
TcmControllerServiceAttnBurst(
    _Inout_ PTCM_CONTROLLER_CONTEXT Tcm,
    _In_ BOOLEAN FromIsr
    );

NTSTATUS
TcmControllerStartWorker(
    _Inout_ PTCM_CONTROLLER_CONTEXT Tcm
    );

VOID
TcmControllerStopWorker(
    _Inout_ PTCM_CONTROLLER_CONTEXT Tcm
    );

VOID
TcmControllerOnInterruptsConnected(
    _Inout_ PTCM_CONTROLLER_CONTEXT Tcm
    );

VOID
TcmControllerOnInterruptsDisconnecting(
    _Inout_ PTCM_CONTROLLER_CONTEXT Tcm
    );

VOID
TcmControllerEnterStandby(
    _Inout_ PTCM_CONTROLLER_CONTEXT Tcm,
    _In_ BOOLEAN IsFinalShutdown
    );

VOID
TcmControllerWakeFromStandby(
    _Inout_ PTCM_CONTROLLER_CONTEXT Tcm,
    _In_ BOOLEAN RequireReinit
    );

VOID
TcmControllerNotifyDisplayState(
    _Inout_ PTCM_CONTROLLER_CONTEXT Tcm,
    _In_ BOOLEAN IsDisplayOff
    );

VOID
TcmControllerNotifyChargerState(
    _Inout_ PTCM_CONTROLLER_CONTEXT Tcm,
    _In_ BOOLEAN IsAcConnected
    );

VOID
TcmControllerTriggerImmediateTuning(
    _Inout_ PTCM_CONTROLLER_CONTEXT Tcm
    );

VOID
TcmControllerTriggerRezero(
    _Inout_ PTCM_CONTROLLER_CONTEXT Tcm
    );

#endif /* !NP05J_HOST_TEST */
