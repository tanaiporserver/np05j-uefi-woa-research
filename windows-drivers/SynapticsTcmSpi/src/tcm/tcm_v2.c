/*++
    Module Name:
        tcm/tcm_v2.c

    Abstract:
        Native Synaptics TouchComm v2 (TCM v2) protocol engine + official
        nubia/ZTE NP05J (REDMAGIC Astra) 10-field Dynamic Config tuning
        (zte_tpd.ko v1.8.4) integrated directly into the WOA-Project/SynapticsTouch
        REPORT_CONTEXT pipeline.
--*/

#ifndef NP05J_HOST_TEST
#include <internal.h>
#else
#include <string.h>
#include <tcm/tcm_v2.h>
#endif

/* ============================================================================
 * Pure Synaptics TCM v2 Tables & Packet/Parser Functions (Host-Testable!)
 * ============================================================================ */

/* Exact NP05J custom_touch_format[15] extracted from zte_tpd.ko (.data+0x370) */
const UCHAR gNp05jCustomTouchFormat[15] = {
    0x10U, 0x08U,       /* GESTURE_ID (8 bits) */
    0x18U, 0x08U,       /* NUM_OF_ACTIVE_OBJECTS (8 bits) */
    0x01U,              /* FOREACH_ACTIVE_OBJECT */
    0x06U, 0x08U,       /*   OBJECT_N_INDEX (8 bits) */
    0x07U, 0x08U,       /*   OBJECT_N_CLASSIFICATION (8 bits) */
    0x08U, 0x10U,       /*   OBJECT_N_X_POSITION (16 bits) */
    0x09U, 0x10U,       /*   OBJECT_N_Y_POSITION (16 bits) */
    0x03U,              /* FOREACH_END */
    0x00U               /* END */
};

/* Exact CRC-6 nibble LUT extracted from zte_tpd.ko (.rodata.cst32) */
static const USHORT gTcmCrc6Table[16] = {
    0, 268, 536, 788, 1072, 1340, 1576, 1828,
    2144, 2412, 2680, 2932, 3152, 3420, 3656, 3908
};

/* Standard CRC-16-CCITT (poly 0x1021, MSB-first, zte_tpd.ko syna_tcm_crc16) */
static const USHORT gTcmCrc16Table[256] = {
    0x0000U, 0x1021U, 0x2042U, 0x3063U, 0x4084U, 0x50A5U, 0x60C6U, 0x70E7U,
    0x8108U, 0x9129U, 0xA14AU, 0xB16BU, 0xC18CU, 0xD1ADU, 0xE1CEU, 0xF1EFU,
    0x1231U, 0x0210U, 0x3273U, 0x2252U, 0x52B5U, 0x4294U, 0x72F7U, 0x62D6U,
    0x9339U, 0x8318U, 0xB37BU, 0xA35AU, 0xD3BDU, 0xC39CU, 0xF3FFU, 0xE3DEU,
    0x2462U, 0x3443U, 0x0420U, 0x1401U, 0x64E6U, 0x74C7U, 0x44A4U, 0x5485U,
    0xA56AU, 0xB54BU, 0x8528U, 0x9509U, 0xE5EEU, 0xF5CFU, 0xC5ACU, 0xD58DU,
    0x3653U, 0x2672U, 0x1611U, 0x0630U, 0x76D7U, 0x66F6U, 0x5695U, 0x46B4U,
    0xB75BU, 0xA77AU, 0x9719U, 0x8738U, 0xF7DFU, 0xE7FEU, 0xD79DU, 0xC7BCU,
    0x48C4U, 0x58E5U, 0x6886U, 0x78A7U, 0x0840U, 0x1861U, 0x2802U, 0x3823U,
    0xC9CCU, 0xD9EDU, 0xE98EU, 0xF9AFU, 0x8948U, 0x9969U, 0xA90AU, 0xB92BU,
    0x5AF5U, 0x4AD4U, 0x7AB7U, 0x6A96U, 0x1A71U, 0x0A50U, 0x3A33U, 0x2A12U,
    0xDBFDU, 0xCBDCU, 0xFBBFU, 0xEB9EU, 0x9B79U, 0x8B58U, 0xBB3BU, 0xAB1AU,
    0x6CA6U, 0x7C87U, 0x4CE4U, 0x5CC5U, 0x2C22U, 0x3C03U, 0x0C60U, 0x1C41U,
    0xEDAEU, 0xFD8FU, 0xCDECU, 0xDDCDU, 0xAD2AU, 0xBD0BU, 0x8D68U, 0x9D49U,
    0x7E97U, 0x6EB6U, 0x5ED5U, 0x4EF4U, 0x3E13U, 0x2E32U, 0x1E51U, 0x0E70U,
    0xFF9FU, 0xEFBEU, 0xDFDDU, 0xCFFCU, 0xBF1BU, 0xAF3AU, 0x9F59U, 0x8F78U,
    0x9188U, 0x81A9U, 0xB1CAU, 0xA1EBU, 0xD10CU, 0xC12DU, 0xF14EU, 0xE16FU,
    0x1080U, 0x00A1U, 0x30C2U, 0x20E3U, 0x5004U, 0x4025U, 0x7046U, 0x6067U,
    0x83B9U, 0x9398U, 0xA3FBU, 0xB3DAU, 0xC33DU, 0xD31CU, 0xE37FU, 0xF35EU,
    0x02B1U, 0x1290U, 0x22F3U, 0x32D2U, 0x4235U, 0x5214U, 0x6277U, 0x7256U,
    0xB5EAU, 0xA5CBU, 0x95A8U, 0x8589U, 0xF56EU, 0xE54FU, 0xD52CU, 0xC50DU,
    0x34E2U, 0x24C3U, 0x14A0U, 0x0481U, 0x7466U, 0x6447U, 0x5424U, 0x4405U,
    0xA7DBU, 0xB7FAU, 0x8799U, 0x97B8U, 0xE75FU, 0xF77EU, 0xC71DU, 0xD73CU,
    0x26D3U, 0x36F2U, 0x0691U, 0x16B0U, 0x6657U, 0x7676U, 0x4615U, 0x5634U,
    0xD94CU, 0xC96DU, 0xF90EU, 0xE92FU, 0x99C8U, 0x89E9U, 0xB98AU, 0xA9ABU,
    0x5844U, 0x4865U, 0x7806U, 0x6827U, 0x18C0U, 0x08E1U, 0x3882U, 0x28A3U,
    0xCB7DU, 0xDB5CU, 0xEB3FU, 0xFB1EU, 0x8BF9U, 0x9BD8U, 0xABBBU, 0xBB9AU,
    0x4A75U, 0x5A54U, 0x6A37U, 0x7A16U, 0x0AF1U, 0x1AD0U, 0x2AB3U, 0x3A92U,
    0xFD2EU, 0xED0FU, 0xDD6CU, 0xCD4DU, 0xBDAAU, 0xAD8BU, 0x9DE8U, 0x8DC9U,
    0x7C26U, 0x6C07U, 0x5C64U, 0x4C45U, 0x3CA2U, 0x2C83U, 0x1CE0U, 0x0CC1U,
    0xEF1FU, 0xFF3EU, 0xCF5DU, 0xDF7CU, 0xAF9BU, 0xBFBAU, 0x8FD9U, 0x9FF8U,
    0x6E17U, 0x7E36U, 0x4E55U, 0x5E74U, 0x2E93U, 0x3EB2U, 0x0ED1U, 0x1EF0U
};

UCHAR
TcmCalcCrc6(
    _In_reads_(3) const UCHAR *Hdr3,
    _In_ UCHAR SeqBit
    )
{
    ULONG crc = 0xFCU;
    for (ULONG i = 0; i < 3U; i++) {
        crc ^= (ULONG)Hdr3[i];
        crc = ((crc << 4) ^ (ULONG)gTcmCrc6Table[(crc >> 4) & 0x0FU]) & 0xFFFFU;
        crc = ((crc << 4) ^ (ULONG)gTcmCrc6Table[(crc >> 4) & 0x0FU]) & 0xFFFFU;
    }
    crc = (crc & 0x80U) ? (((crc << 1) ^ 0x0CU) & 0xFFU) : ((crc << 1) & 0xFFU);
    if ((SeqBit & 1U) != 0U) {
        crc ^= 0x80U;
    }
    crc = (crc & 0x80U) ? (((crc << 1) ^ 0x0CU) & 0xFFU) : ((crc << 1) & 0xFFU);
    return (UCHAR)((crc & 0xFCU) >> 2);
}

USHORT
TcmCalcCrc16(
    _In_reads_bytes_(Len) const UCHAR *Data,
    _In_ ULONG Len
    )
{
    USHORT crc = 0xFFFFU;
    for (ULONG i = 0; i < Len; i++) {
        UCHAR idx = (UCHAR)((crc >> 8) ^ Data[i]);
        crc = (USHORT)((crc << 8) ^ gTcmCrc16Table[idx]);
    }
    return crc;
}

USHORT
TcmEncodeZtePackedTuning(
    _In_ ULONG SensibilityLevel,
    _In_ ULONG FollowHandLevel,
    _In_ ULONG StabilityLevel
    )
{
    if (SensibilityLevel > 4U) SensibilityLevel = 4U;
    if (FollowHandLevel  > 4U) FollowHandLevel  = 4U;
    if (StabilityLevel   > 4U) StabilityLevel   = 4U;
    return (USHORT)((SensibilityLevel & 0x0FU) |
                    ((FollowHandLevel & 0x0FU) << 4) |
                    ((StabilityLevel  & 0x0FU) << 8));
}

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
    )
{
    ULONG totalLen = (PayloadLen == 0U) ? 4U : ((ULONG)PayloadLen + 6U);
    if (totalLen > MaxOut) {
        return 0U;
    }

    if (!IsRetry) {
        *SeqState = (UCHAR)(1U - (*SeqState & 1U));
    }

    OutBuf[0] = Cmd;
    OutBuf[1] = (UCHAR)(PayloadLen & 0xFFU);
    OutBuf[2] = (UCHAR)((PayloadLen >> 8) & 0xFFU);

    if (HasCrc) {
        UCHAR crc6 = TcmCalcCrc6(OutBuf, *SeqState);
        OutBuf[3] = (UCHAR)(((*SeqState & 1U) << 6) | (crc6 & 0x3FU));
    } else {
        OutBuf[3] = TCM_V2_MESSAGE_MARKER;
    }

    if (PayloadLen > 0U && Payload != NULL) {
        RtlCopyMemory(OutBuf + 4, Payload, PayloadLen);
        USHORT crc16 = TcmCalcCrc16(OutBuf, 4U + PayloadLen);
        OutBuf[4U + PayloadLen]      = (UCHAR)((crc16 >> 8) & 0xFFU);
        OutBuf[4U + PayloadLen + 1U] = (UCHAR)(crc16 & 0xFFU);
    }

    return totalLen;
}

BOOLEAN
TcmV2VerifyHeaderEx(
    _In_ BOOLEAN HasCrc,
    _In_ UCHAR ExpectedSeq,
    _In_reads_(4) const UCHAR *Hdr,
    _In_ BOOLEAN CheckSeq
    )
{
    if ((Hdr[0] == 0xFFU && Hdr[1] == 0xFFU && Hdr[2] == 0xFFU && Hdr[3] == 0xFFU) ||
        (Hdr[0] == 0x00U && Hdr[1] == 0x00U && Hdr[2] == 0x00U && Hdr[3] == 0x00U)) {
        return FALSE;
    }
    /* Check !HasCrc FIRST so valid CRC6 == 0x5A never bypasses CRC6/seq verification */
    if (!HasCrc) {
        return (Hdr[3] == TCM_V2_MESSAGE_MARKER);
    }

    UCHAR seq = (UCHAR)((Hdr[3] >> 6) & 1U);
    UCHAR expect = TcmCalcCrc6(Hdr, seq);
    if ((Hdr[3] & 0x3FU) != expect) {
        return FALSE;
    }
    if (CheckSeq && seq != (ExpectedSeq & 1U)) {
        return FALSE;
    }
    return TRUE;
}

static
ULONG
ReadBitsLe(
    _In_reads_bytes_(ByteLen) const UCHAR *Data,
    _In_ ULONG ByteLen,
    _In_ ULONG BitOffset,
    _In_ ULONG BitWidth
    )
{
    ULONG val = 0U;
    for (ULONG b = 0; b < BitWidth && b < 32U; b++) {
        ULONG pos = BitOffset + b;
        ULONG byteIdx = pos >> 3;
        ULONG bitIdx  = pos & 7U;
        if (byteIdx >= ByteLen) {
            break;
        }
        if (((Data[byteIdx] >> bitIdx) & 1U) != 0U) {
            val |= (1U << b);
        }
    }
    return val;
}

VOID
TcmParseTouchReportToObjects(
    _In_reads_bytes_(CfgLen) const UCHAR *Cfg,
    _In_ ULONG CfgLen,
    _In_reads_bytes_(PayloadLen) const UCHAR *Payload,
    _In_ ULONG PayloadLen,
    _Out_ DETECTED_OBJECTS *OutObjects
    )
{
    RtlZeroMemory(OutObjects, sizeof(*OutObjects));

    if (Cfg == NULL || CfgLen == 0U) {
        Cfg    = gNp05jCustomTouchFormat;
        CfgLen = sizeof(gNp05jCustomTouchFormat);
    }

    ULONG bitOff = 0U;
    ULONG totalBits = PayloadLen * 8U;
    ULONG idx = 0U;
    ULONG loopStartIdx = 0U;
    BOOLEAN inLoop = FALSE;
    BOOLEAN loopActiveOnly = FALSE;
    BOOLEAN haveActiveLimit = FALSE;
    ULONG activeLimit = 0U;
    ULONG loopIter = 0U;
    ULONG curObjIdx = 0U;
    ULONG curClass = 0U;
    ULONG curX = 0U;
    ULONG curY = 0U;
    BOOLEAN haveObj = FALSE;
    ULONG guard = 0U;

    while (idx < CfgLen && guard < 512U) {
        guard++;
        UCHAR code = Cfg[idx++];

        if (code == TOUCH_REPORT_END) {
            break;
        } else if (code == TOUCH_REPORT_FOREACH_ACTIVE_OBJECT || code == TOUCH_REPORT_FOREACH_OBJECT) {
            loopStartIdx   = idx;
            inLoop         = TRUE;
            loopActiveOnly = (code == TOUCH_REPORT_FOREACH_ACTIVE_OBJECT);
            loopIter       = 0U;
            curObjIdx      = 0U;
            curClass       = 0U;
            curX           = 0U;
            curY           = 0U;
            haveObj        = FALSE;

            if (bitOff >= totalBits || (loopActiveOnly && haveActiveLimit && activeLimit == 0U)) {
                while (idx < CfgLen && Cfg[idx] != TOUCH_REPORT_FOREACH_END) {
                    idx++;
                }
                if (idx < CfgLen) idx++;
                inLoop = FALSE;
            }
            continue;
        } else if (code == TOUCH_REPORT_FOREACH_END) {
            if (inLoop && haveObj && curObjIdx < TCM_MAX_FINGERS) {
                if (curClass == TCM_CLASS_PALM || curClass == TCM_CLASS_ERASER) {
                    OutObjects->States[curObjIdx] = OBJECT_STATE_PALM_REJECTED;
                } else if (curClass == TCM_CLASS_FINGER ||
                           curClass == TCM_CLASS_GLOVED_FINGER ||
                           curClass == TCM_CLASS_STYLUS) {
                    OutObjects->States[curObjIdx]      = OBJECT_STATE_FINGER_PRESENT_WITH_ACCURATE_POS;
                    OutObjects->Positions[curObjIdx].X = curX;
                    OutObjects->Positions[curObjIdx].Y = curY;
                } else {
                    OutObjects->States[curObjIdx] = OBJECT_STATE_NOT_PRESENT;
                }
            }

            loopIter++;
            if (inLoop && bitOff + 8U <= totalBits &&
                (!loopActiveOnly || !haveActiveLimit || loopIter < activeLimit)) {
                if (!loopActiveOnly) {
                    curObjIdx++;
                }
                curClass = 0U;
                curX     = 0U;
                curY     = 0U;
                haveObj  = FALSE;
                idx      = loopStartIdx;
                continue;
            }
            inLoop = FALSE;
            continue;
        } else if (code == TOUCH_REPORT_PAD_TO_NEXT_BYTE) {
            bitOff = (bitOff + 7U) & ~7U;
            continue;
        }

        if (idx >= CfgLen) {
            break;
        }
        UCHAR bits = Cfg[idx++];
        ULONG val = ReadBitsLe(Payload, PayloadLen, bitOff, bits);
        bitOff += bits;

        switch (code) {
        case TOUCH_REPORT_NUM_OF_ACTIVE_OBJECTS:
            activeLimit = val;
            haveActiveLimit = TRUE;
            break;
        case TOUCH_REPORT_OBJECT_N_INDEX:
            curObjIdx = val;
            haveObj = TRUE;
            break;
        case TOUCH_REPORT_OBJECT_N_CLASSIFICATION:
            curClass = val;
            haveObj = TRUE;
            break;
        case TOUCH_REPORT_OBJECT_N_X_POSITION:
            curX = val;
            break;
        case TOUCH_REPORT_OBJECT_N_Y_POSITION:
            curY = val;
            break;
        default:
            break;
        }
    }
}

#ifndef NP05J_HOST_TEST

/* ============================================================================
 * Kernel-Mode Synaptics TCM v2 Transport, ZTE 10-Field Tuning & Worker Engine
 * ============================================================================ */

VOID
TcmSnapshotTuningConfig(
    _In_ PTCM_CONTROLLER_CONTEXT Tcm,
    _Out_ PTCM_TUNING_CONFIG Snap
    )
{
    if (Tcm->CfgLock != NULL) {
        WdfSpinLockAcquire(Tcm->CfgLock);
    }
    *Snap = Tcm->Cfg;
    if (Tcm->CfgLock != NULL) {
        WdfSpinLockRelease(Tcm->CfgLock);
    }
}

/* S8: Apply CfgLock-owned tuning onto BusLock-owned Spi/ReportContext fields (caller holds BusLock or single-threaded init) */
VOID
TcmApplyBusTuningLocked(
    _Inout_ PTCM_CONTROLLER_CONTEXT Tcm
    )
{
    TCM_TUNING_CONFIG snap;
    if (Tcm == NULL) {
        return;
    }
    TcmSnapshotTuningConfig(Tcm, &snap);
    Tcm->Spi.EnableHwOffload   = snap.EnableHwOffload;
    Tcm->Spi.GsiStrictBarriers = snap.GsiStrictBarriers;
    Tcm->Spi.GsiRingCacheMode  = snap.GsiRingCacheMode;
    Tcm->Spi.GsiTargetMhz      = snap.GsiSpiClockMhz;
    Tcm->Spi.GpioSpiHalfTicks = snap.GpioSpiHalfTicks;
    Tcm->TurnaroundUs          = snap.TurnaroundUs;
    Tcm->BaseTurnaroundUs      = snap.TurnaroundUs;
    Tcm->CleanTurnaroundStreak = 0U;
    Tcm->DiagSpiHalfTicks      = snap.GpioSpiHalfTicks;
    Tcm->DiagTurnaroundUs      = snap.TurnaroundUs;
    Tcm->TcmSplitRw           = (snap.EnableSplitRw != 0U && Tcm->TcmSupportsSplitRw);
    if (Tcm->DevExt != NULL) {
        Tcm->DevExt->ReportContext.Props.TouchAxisMode = snap.TouchAxisMode;
        Tcm->DevExt->ReportContext.JitterTimer100ns    = (ULONGLONG)snap.JitterTimerMs * 10000ULL;
    }
}

static
BOOLEAN
TcmSleepMsInterruptible(
    _Inout_ PTCM_CONTROLLER_CONTEXT Tcm,
    _In_ ULONG Ms
    )
{
    if (Tcm == NULL ||
        InterlockedCompareExchange(&Tcm->Stopping, 0, 0) != 0 ||
        InterlockedCompareExchange(&Tcm->DeviceSuspended, 0, 0) != 0) {
        return FALSE;
    }

    LARGE_INTEGER li;
    li.QuadPart = -10000LL * (LONGLONG)Ms;
    PVOID waitObjs[2] = { &Tcm->StopEvent, &Tcm->SuspendEvent };
    NTSTATUS st = KeWaitForMultipleObjects(2, waitObjs, WaitAny, Executive, KernelMode, FALSE, &li, NULL);
    return (st == STATUS_TIMEOUT) ? TRUE : FALSE;
}

static
BOOLEAN
TcmIsReadyForIrq(
    _In_ PTCM_CONTROLLER_CONTEXT Tcm
    )
{
    return (Tcm != NULL &&
            InterlockedCompareExchange(&Tcm->Stopping, 0, 0) == 0 &&
            InterlockedCompareExchange(&Tcm->ProbeActive, 0, 0) == 0 &&
            InterlockedCompareExchange(&Tcm->DeviceSuspended, 0, 0) == 0 &&
            InterlockedCompareExchange(&Tcm->DisplayOff, 0, 0) == 0 &&
            InterlockedCompareExchange(&Tcm->NeedResumeReinit, 0, 0) == 0 &&
            InterlockedCompareExchange(&Tcm->EsdResetPending, 0, 0) == 0 &&
            Tcm->Proto != TOUCH_PROTO_NONE &&
            Tcm->Spi.BusMode != SPI_BUS_NONE) ? TRUE : FALSE;
}

/* Caller MUST NOT hold Tcm->BusLock (WdfInterruptDisable synchronizes with passive OnInterruptIsr). */
static
VOID
TcmSetIrqEnabled(
    _Inout_ PTCM_CONTROLLER_CONTEXT Tcm,
    _In_ BOOLEAN Enable
    )
{
    PDEVICE_EXTENSION dev = (Tcm != NULL) ? Tcm->DevExt : NULL;
    if (dev == NULL || dev->InterruptObject == NULL) {
        return;
    }

    if (Tcm->IrqCtlLock != NULL) {
        WdfWaitLockAcquire(Tcm->IrqCtlLock, NULL);
    }

    if (!Enable) {
        if (dev->IrqConnectedInD0 && !dev->IrqDriverDisabled) {
            WdfInterruptDisable(dev->InterruptObject);
            dev->IrqDriverDisabled = TRUE;
        }
    } else {
        if (dev->IrqConnectedInD0 && dev->IrqDriverDisabled && TcmIsReadyForIrq(Tcm)) {
            WdfInterruptEnable(dev->InterruptObject);
            dev->IrqDriverDisabled = FALSE;
        }
    }

    if (Tcm->IrqCtlLock != NULL) {
        WdfWaitLockRelease(Tcm->IrqCtlLock);
    }
}

VOID
TcmControllerOnInterruptsConnected(
    _Inout_ PTCM_CONTROLLER_CONTEXT Tcm
    )
{
    PDEVICE_EXTENSION dev = (Tcm != NULL) ? Tcm->DevExt : NULL;
    if (dev == NULL || dev->InterruptObject == NULL) {
        return;
    }

    if (Tcm->IrqCtlLock != NULL) {
        WdfWaitLockAcquire(Tcm->IrqCtlLock, NULL);
    }

    dev->IrqConnectedInD0 = TRUE;
    if (TcmIsReadyForIrq(Tcm)) {
        if (dev->IrqDriverDisabled) {
            WdfInterruptEnable(dev->InterruptObject);
            dev->IrqDriverDisabled = FALSE;
        }
    } else {
        if (!dev->IrqDriverDisabled) {
            WdfInterruptDisable(dev->InterruptObject);
            dev->IrqDriverDisabled = TRUE;
        }
    }

    if (Tcm->IrqCtlLock != NULL) {
        WdfWaitLockRelease(Tcm->IrqCtlLock);
    }
}

VOID
TcmControllerOnInterruptsDisconnecting(
    _Inout_ PTCM_CONTROLLER_CONTEXT Tcm
    )
{
    PDEVICE_EXTENSION dev = (Tcm != NULL) ? Tcm->DevExt : NULL;
    if (dev == NULL || dev->InterruptObject == NULL) {
        return;
    }

    if (Tcm->IrqCtlLock != NULL) {
        WdfWaitLockAcquire(Tcm->IrqCtlLock, NULL);
    }

    if (dev->IrqConnectedInD0 && !dev->IrqDriverDisabled) {
        WdfInterruptDisable(dev->InterruptObject);
        dev->IrqDriverDisabled = TRUE;
    }
    dev->IrqConnectedInD0 = FALSE;

    if (Tcm->IrqCtlLock != NULL) {
        WdfWaitLockRelease(Tcm->IrqCtlLock);
    }
}

static
VOID
TcmRecordCrcErrorAndMaybeGearshift(
    _Inout_ PTCM_CONTROLLER_CONTEXT Tcm,
    _In_ BOOLEAN SteadyState
    )
{
    Tcm->DiagCrcRetries++;
    if (!SteadyState) {
        return;
    }
    if (Tcm->Spi.BusMode == SPI_BUS_GENI_GSI_DMA) {
        Tcm->CrcErrorStreak++;
        if (Tcm->CrcErrorStreak >= 3U && Tcm->Spi.GsiClkDiv < 10U) {
            Tcm->CrcErrorStreak = 0U;
            USHORT nextDiv = (USHORT)(Tcm->Spi.GsiClkDiv + 2U);
            if (nextDiv > 10U) nextDiv = 10U;
            TcmSpiGsiSetClock(&Tcm->Spi, nextDiv, 55U);
        }
        return;
    }
    if (Tcm->Spi.BusMode != SPI_BUS_TLMM_GPIO_FAST) {
        return;
    }
    Tcm->CrcErrorStreak++;
    if (Tcm->CrcErrorStreak >= 3U) {
        Tcm->CrcErrorStreak = 0U;
        if (Tcm->Spi.GpioSpiHalfTicks < 5U) {
            Tcm->Spi.GpioSpiHalfTicks = 5U;
        } else if (Tcm->Spi.GpioSpiHalfTicks < 8U) {
            Tcm->Spi.GpioSpiHalfTicks = 8U;
        } else if (Tcm->Spi.GpioSpiHalfTicks < 12U) {
            Tcm->Spi.GpioSpiHalfTicks = 12U;
        }
        Tcm->DiagSpiHalfTicks = Tcm->Spi.GpioSpiHalfTicks;
    }
}

static
VOID
TcmStepTurnaroundUp(
    _Inout_ PTCM_CONTROLLER_CONTEXT Tcm
    )
{
    Tcm->CleanTurnaroundStreak = 0U;
    if (Tcm->TurnaroundUs < 120U) {
        Tcm->TurnaroundUs += 15U;
        if (Tcm->TurnaroundUs > 120U) {
            Tcm->TurnaroundUs = 120U;
        }
        Tcm->DiagTurnaroundUs = Tcm->TurnaroundUs;
    }
}

static
ULONG
TcmGetMaxBurstCap(
    _In_ const TCM_CONTROLLER_CONTEXT *Tcm
    )
{
    if (Tcm->ReportCfgLen == sizeof(gNp05jCustomTouchFormat) &&
        RtlCompareMemory(Tcm->ReportCfg, gNp05jCustomTouchFormat, sizeof(gNp05jCustomTouchFormat)) ==
        sizeof(gNp05jCustomTouchFormat)) {
        return 72U;
    }
    return 128U;
}

static
VOID
TcmUpdatePredictiveBurst(
    _Inout_ PTCM_CONTROLLER_CONTEXT Tcm,
    _In_ ULONG NeedTotal,
    _In_ ULONG ThisLen,
    _In_ ULONG MaxBurst
    )
{
    if (NeedTotal > ThisLen && NeedTotal <= MaxBurst) {
        ULONG nextPred = (NeedTotal + 7U) & ~7U;
        if (nextPred > MaxBurst) nextPred = MaxBurst;
        if (nextPred < 24U)      nextPred = 24U;
        Tcm->PredictedReadLen = nextPred;
        Tcm->SmallBurstStreak = 0U;
    } else if (NeedTotal <= 24U && Tcm->PredictedReadLen > 24U) {
        Tcm->SmallBurstStreak++;
        if (Tcm->SmallBurstStreak >= 64U) {
            Tcm->SmallBurstStreak = 0U;
            Tcm->PredictedReadLen = (Tcm->PredictedReadLen > 40U) ? 40U : 24U;
        }
    } else {
        Tcm->SmallBurstStreak = 0U;
    }
}

static
BOOLEAN
TcmV2Transact(
    _Inout_ PTCM_CONTROLLER_CONTEXT Tcm,
    _In_ UCHAR Cmd,
    _In_reads_bytes_opt_(PayloadLen) const UCHAR *Payload,
    _In_ USHORT PayloadLen,
    _Out_ PUCHAR OutStatus,
    _Out_writes_bytes_(MaxResp) PUCHAR OutResp,
    _In_ USHORT MaxResp,
    _Out_ PUSHORT OutRespLen,
    _In_ BOOLEAN CaptureProbeDiag
    )
{
    *OutStatus  = 0xFFU;
    *OutRespLen = 0U;

    BOOLEAN slowTurnaround = CaptureProbeDiag || (Cmd != TCM_CMD_GET_REPORT);
    BOOLEAN measureWire    = (!slowTurnaround && PayloadLen == 0U && Tcm->Spi.CntFreqHz > 0ULL);
    ULONGLONG tStart       = measureWire ? TcmReadCntvctDirect() : 0ULL;
    ULONG maxBurst         = TcmGetMaxBurstCap(Tcm);
    BOOLEAN useBurst       = (!slowTurnaround && PayloadLen == 0U &&
                              Tcm->PredictedReadLen >= 24U && Tcm->PredictedReadLen <= 128U);
    ULONG taTicks          = (ULONG)(((Tcm->Spi.CntFreqHz > 0ULL ? Tcm->Spi.CntFreqHz : 19200000ULL) *
                                      ((Tcm->TurnaroundUs >= 20U) ? Tcm->TurnaroundUs : 60ULL)) / 1000000ULL);

    for (ULONG attempt = 0; attempt < 5U; attempt++) {
        if (attempt > 0U && InterlockedCompareExchange(&Tcm->Stopping, 0, 0) != 0) {
            return FALSE;
        }
        ULONG pktLen = TcmV2BuildPacketEx(
            Tcm->TcmHasCrc,
            &Tcm->TcmSeq,
            Cmd,
            Payload,
            PayloadLen,
            (attempt > 0U),
            Tcm->TxBuf,
            sizeof(Tcm->TxBuf));
        if (pktLen == 0U) {
            return FALSE;
        }

        ULONG rdBurstLen = useBurst ? Tcm->PredictedReadLen : 4U;
        if (rdBurstLen > maxBurst)           rdBurstLen = maxBurst;
        if (rdBurstLen > sizeof(Tcm->RxBuf)) rdBurstLen = 4U;

        BOOLEAN hdrOk          = FALSE;
        BOOLEAN needRewrite    = FALSE;
        BOOLEAN gotFullInBurst = FALSE;
        PUCHAR rxView          = Tcm->RxBuf;
        BOOLEAN didSplitRw     = FALSE;

        /* Optional single-CS write_then_read path (EnableSplitRw=1 & supported by IC) */
        if (!slowTurnaround && PayloadLen == 0U && Tcm->TcmSplitRw && attempt == 0U) {
            ULONG taBytes = (Tcm->TcmTurnaround > 0U && Tcm->TcmTurnaround <= 16U) ? Tcm->TcmTurnaround : 2U;
            ULONG totalSplit = pktLen + taBytes + rdBurstLen;
            if (totalSplit <= sizeof(Tcm->TxBuf)) {
                RtlFillMemory(Tcm->TxBuf + pktLen, taBytes + rdBurstLen, 0xFFU);
                if (TcmSpiBusTransfer(&Tcm->Spi, Tcm->TxBuf, Tcm->RxBuf, totalSplit)) {
                    didSplitRw = TRUE;
                    rxView = Tcm->RxBuf + pktLen + taBytes;
                    if (TcmV2VerifyHeaderEx(Tcm->TcmHasCrc, Tcm->TcmSeq, rxView, TRUE)) {
                        if (rxView[0] == TCM_STATUS_RETRY || rxView[0] == TCM_STATUS_BUSY) {
                            needRewrite = TRUE;
                            Tcm->DiagCrcRetries++;
                        } else {
                            hdrOk = TRUE;
                            USHORT rlenCheck = (USHORT)(rxView[1] | ((USHORT)rxView[2] << 8));
                            ULONG needTotal  = (rlenCheck > 0U) ? (4U + (ULONG)rlenCheck + 2U) : 4U;
                            if (needTotal <= rdBurstLen) {
                                gotFullInBurst = TRUE;
                            }
                            TcmUpdatePredictiveBurst(Tcm, needTotal, rdBurstLen, maxBurst);
                        }
                    } else if (TcmV2VerifyHeaderEx(Tcm->TcmHasCrc, Tcm->TcmSeq, rxView, FALSE)) {
                        needRewrite = TRUE;
                        Tcm->DiagCrcRetries++;
                    }
                }
            }
        }

        if (InterlockedCompareExchange(&Tcm->Stopping, 0, 0) != 0) {
            return FALSE;
        }

        if (!didSplitRw) {
            if (!TcmSpiBusTransfer(&Tcm->Spi, Tcm->TxBuf, NULL, pktLen)) {
                continue;
            }

            if (slowTurnaround) {
                TcmSleepMs(4);
            } else if ((Tcm->Spi.BusMode == SPI_BUS_TLMM_GPIO_FAST || Tcm->Spi.BusMode == SPI_BUS_GENI_GSI_DMA) &&
                       taTicks > 0U) {
                TcmStallCntvctTicks((ULONGLONG)taTicks);
            } else {
                KeStallExecutionProcessor((Tcm->TurnaroundUs >= 20U) ? Tcm->TurnaroundUs : 50U);
            }

            for (ULONG rTry = 0; rTry < 6U; rTry++) {
                ULONG thisLen = (rTry == 0U) ? rdBurstLen : 4U;
                if (!TcmSpiBusTransfer(&Tcm->Spi, NULL, Tcm->RxBuf, thisLen)) {
                    break;
                }
                if (CaptureProbeDiag && attempt == 0U && rTry == 0U) {
                    RtlCopyMemory(Tcm->DiagProbeRx, Tcm->RxBuf, 4);
                }
                if (TcmV2VerifyHeaderEx(Tcm->TcmHasCrc, Tcm->TcmSeq, Tcm->RxBuf, TRUE)) {
                    if (Tcm->RxBuf[0] == TCM_STATUS_RETRY || Tcm->RxBuf[0] == TCM_STATUS_BUSY) {
                        needRewrite = TRUE;
                        Tcm->DiagCrcRetries++;
                        if (!slowTurnaround && attempt == 0U) {
                            TcmStepTurnaroundUp(Tcm);
                        }
                        break;
                    }
                    hdrOk = TRUE;
                    if (thisLen > 4U) {
                        USHORT rlenCheck = (USHORT)(Tcm->RxBuf[1] | ((USHORT)Tcm->RxBuf[2] << 8));
                        ULONG needTotal  = (rlenCheck > 0U) ? (4U + (ULONG)rlenCheck + 2U) : 4U;
                        if (needTotal <= thisLen) {
                            gotFullInBurst = TRUE;
                        }
                        TcmUpdatePredictiveBurst(Tcm, needTotal, thisLen, maxBurst);
                    }
                    break;
                }
                if (TcmV2VerifyHeaderEx(Tcm->TcmHasCrc, Tcm->TcmSeq, Tcm->RxBuf, FALSE)) {
                    needRewrite = TRUE;
                    if (!slowTurnaround && attempt == 0U) {
                        TcmStepTurnaroundUp(Tcm);
                    }
                    Tcm->DiagCrcRetries++;
                    break;
                }
                if (rTry == 0U && !slowTurnaround) {
                    TcmRecordCrcErrorAndMaybeGearshift(Tcm, TRUE);
                }
                if (slowTurnaround) {
                    TcmSleepMs(3);
                } else {
                    KeStallExecutionProcessor(80);
                }
            }
        }

        if (!hdrOk) {
            Tcm->DiagLastCmdStatus = ((ULONG)Cmd << 16) | ((ULONG)rxView[0] << 8) | (needRewrite ? 0xEEU : 0xFFU);
            if (!needRewrite) {
                TcmRecordCrcErrorAndMaybeGearshift(Tcm, !slowTurnaround);
            } else if (!slowTurnaround && attempt == 0U) {
                TcmStepTurnaroundUp(Tcm);
            }
            if (slowTurnaround) {
                TcmSleepMs(4);
            } else {
                KeStallExecutionProcessor(120);
            }
            continue;
        }

        UCHAR st    = rxView[0];
        USHORT rlen = (USHORT)(rxView[1] | ((USHORT)rxView[2] << 8));

        if (rlen > 0U) {
            ULONG rdTotal = 4U + (ULONG)rlen + 2U;
            if (rdTotal > sizeof(Tcm->RxBuf)) {
                TcmSleepMs(3);
                continue;
            }
            if (!gotFullInBurst) {
                KeStallExecutionProcessor(60);
                rxView = Tcm->RxBuf;
                if (!TcmSpiBusTransfer(&Tcm->Spi, NULL, Tcm->RxBuf, rdTotal)) {
                    continue;
                }
                if (CaptureProbeDiag) {
                    ULONG n = (rdTotal < sizeof(Tcm->DiagProbeRx)) ? rdTotal : sizeof(Tcm->DiagProbeRx);
                    RtlCopyMemory(Tcm->DiagProbeRx, Tcm->RxBuf, n);
                }
                if (!TcmV2VerifyHeaderEx(Tcm->TcmHasCrc, Tcm->TcmSeq, Tcm->RxBuf, TRUE)) {
                    Tcm->DiagLastCmdStatus = ((ULONG)Cmd << 16) | ((ULONG)Tcm->RxBuf[0] << 8) | 0xFCU;
                    TcmRecordCrcErrorAndMaybeGearshift(Tcm, !slowTurnaround);
                    if (slowTurnaround) TcmSleepMs(3); else KeStallExecutionProcessor(80);
                    continue;
                }
            }
            if (Tcm->TcmHasCrc) {
                USHORT rxCrc   = (USHORT)(((USHORT)rxView[4U + rlen] << 8) | rxView[4U + rlen + 1U]);
                USHORT calcCrc = TcmCalcCrc16(rxView, 4U + rlen);
                if (rxCrc != calcCrc) {
                    Tcm->DiagLastCmdStatus = ((ULONG)Cmd << 16) | ((ULONG)st << 8) | 0xFDU;
                    TcmRecordCrcErrorAndMaybeGearshift(Tcm, !slowTurnaround);
                    if (slowTurnaround) TcmSleepMs(3); else KeStallExecutionProcessor(80);
                    continue;
                }
            }
            USHORT copyLen = (rlen > MaxResp) ? MaxResp : rlen;
            RtlCopyMemory(OutResp, rxView + 4, copyLen);
            *OutRespLen = copyLen;
        }

        Tcm->CrcErrorStreak    = 0U;
        Tcm->DiagLastCmdStatus = ((ULONG)Cmd << 16) | ((ULONG)st << 8) | (rlen & 0xFFU);
        *OutStatus             = st;

        /* v4.4.2.0: Decay TurnaroundUs back toward configured base after 1000 clean zero-retry frames */
        if (!slowTurnaround && attempt == 0U) {
            ULONG baseTa = (Tcm->BaseTurnaroundUs >= 20U) ? Tcm->BaseTurnaroundUs : 25U;
            if (Tcm->TurnaroundUs > baseTa) {
                Tcm->CleanTurnaroundStreak++;
                if (Tcm->CleanTurnaroundStreak >= 1000U) {
                    Tcm->CleanTurnaroundStreak = 0U;
                    ULONG nextTa = (Tcm->TurnaroundUs > baseTa + 10U) ? (Tcm->TurnaroundUs - 10U) : baseTa;
                    Tcm->TurnaroundUs     = nextTa;
                    Tcm->DiagTurnaroundUs = nextTa;
                }
            } else {
                Tcm->CleanTurnaroundStreak = 0U;
            }
        }

        if (measureWire && tStart > 0ULL) {
            ULONGLONG dtTicks = TcmReadCntvctDirect() - tStart;
            ULONG us = (ULONG)((dtTicks * 1000000ULL) / Tcm->Spi.CntFreqHz);
            Tcm->DiagLastFrameReadUs = us;
            Tcm->DiagAvgFrameReadUs  = (Tcm->DiagAvgFrameReadUs == 0U)
                ? us
                : ((Tcm->DiagAvgFrameReadUs * 7U + us) >> 3);
        }

        return TRUE;
    }

    return FALSE;
}

static
BOOLEAN
TcmV2SetDynamicConfig(
    _Inout_ PTCM_CONTROLLER_CONTEXT Tcm,
    _In_ UCHAR FieldId,
    _In_ USHORT Value
    )
{
    UCHAR payload[3];
    UCHAR status = 0U;
    USHORT respLen = 0U;

    payload[0] = FieldId;
    payload[1] = (UCHAR)(Value & 0xFFU);
    payload[2] = (UCHAR)((Value >> 8) & 0xFFU);

    return (TcmV2Transact(Tcm, TCM_CMD_SET_DYNAMIC_CONFIG, payload, sizeof(payload),
                          &status, Tcm->MsgBuf, sizeof(Tcm->MsgBuf), &respLen, FALSE) &&
            status == TCM_STATUS_OK);
}

static
BOOLEAN
TcmV2GetDynamicConfig(
    _Inout_ PTCM_CONTROLLER_CONTEXT Tcm,
    _In_ UCHAR FieldId,
    _Out_ PUSHORT OutValue
    )
{
    UCHAR status = 0U;
    USHORT respLen = 0U;

    *OutValue = 0U;
    if (TcmV2Transact(Tcm, TCM_CMD_GET_DYNAMIC_CONFIG, &FieldId, 1,
                      &status, Tcm->MsgBuf, sizeof(Tcm->MsgBuf), &respLen, FALSE) &&
        status == TCM_STATUS_OK && respLen >= 2U) {
        *OutValue = (USHORT)(Tcm->MsgBuf[0] | ((USHORT)Tcm->MsgBuf[1] << 8));
        return TRUE;
    }
    return FALSE;
}

static
BOOLEAN
TcmV2Rezero(
    _Inout_ PTCM_CONTROLLER_CONTEXT Tcm
    )
{
    UCHAR status = 0U;
    USHORT respLen = 0U;

    if (Tcm->Proto != TOUCH_PROTO_TCM_V2) {
        return FALSE;
    }
    if (TcmV2Transact(Tcm, TCM_CMD_REZERO, NULL, 0, &status, Tcm->MsgBuf, sizeof(Tcm->MsgBuf), &respLen, FALSE) &&
        status == TCM_STATUS_OK) {
        Tcm->DiagRezeroCount++;
        return TRUE;
    }
    return FALSE;
}

static
VOID
TcmCalibrateAndStepUpGsiClock(
    _Inout_ PTCM_CONTROLLER_CONTEXT Tcm
    )
{
    if (Tcm->Spi.BusMode != SPI_BUS_GENI_GSI_DMA || Tcm->Proto != TOUCH_PROTO_TCM_V2) {
        return;
    }

    TCM_TUNING_CONFIG cfgSnap;
    TcmSnapshotTuningConfig(Tcm, &cfgSnap);
    ULONG targetMhz = cfgSnap.GsiSpiClockMhz;
    if (targetMhz < 1U)  targetMhz = 1U;
    if (targetMhz > 12U) targetMhz = 12U;

    /*
     * Infer actual SE4 root clock from probe 36-byte IDENTIFY wire time at div=10:
     *   - 50 MHz root -> 5 MHz SCLK -> ~11 us CS + 58 us wire (~70-110 us)
     *   - 19.2 MHz root -> 1.92 MHz SCLK -> ~29 us CS + 150 us wire (~170-220 us)
     */
    ULONG probeUs = Tcm->Spi.DiagGsiProbeXferUs;
    BOOLEAN rootIs19p2 = (probeUs >= 135U);
    ULONG rootKhz = rootIs19p2 ? 19200U : 50000U;
    ULONG targetKhz = targetMhz * 1000U;

    ULONG div = (rootKhz + targetKhz - 1U) / targetKhz;
    if (div < 1U) div = 1U;
    if (div > 100U) div = 100U;

    /* Exact dtbo_35 spi-cs-setup-ns = 11000 ns -> cs_clk_delay = ceil(11 us * actualSclkMhz) */
    ULONG actualKhz = rootKhz / div;
    ULONG csDelay = (actualKhz * 11U + 999U) / 1000U;
    if (csDelay < 20U)  csDelay = 20U;
    if (csDelay > 200U) csDelay = 200U;

    USHORT prevDiv = Tcm->Spi.GsiClkDiv;
    UCHAR prevCs   = Tcm->Spi.GsiCsClkDelay;

    TcmSpiGsiSetClock(&Tcm->Spi, (USHORT)div, (UCHAR)csDelay);

    /* Verify wire integrity at stepped-up clock with GET_DYNAMIC_CONFIG(0xE6) readback */
    USHORT rbRate = 0U;
    if (!TcmV2GetDynamicConfig(Tcm, ZTE_DC_TP_REPORT_RATE, &rbRate)) {
        /* Step back down to safe 5 MHz probe clock if 10 MHz fails verification */
        TcmSpiGsiSetClock(&Tcm->Spi, prevDiv, prevCs);
        KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
            "[SynapticsTcmSpi] GSI step-up div=%u failed verify (probeUs=%u); kept safe div=%u\n",
            div, probeUs, prevDiv));
    } else {
        Tcm->DiagReadbackReportRate = rbRate;
        KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
            "[SynapticsTcmSpi] GSI HWOffload active: root=%u kHz div=%u (~%u kHz) csDelay=%u probeUs=%u rbRate=%u\n",
            rootKhz, div, actualKhz, csDelay, probeUs, rbRate));
    }
}

static
VOID
ApplyZteVendorTouchTuning(
    _Inout_ PTCM_CONTROLLER_CONTEXT Tcm
    )
{
    if (Tcm->Proto != TOUCH_PROTO_TCM_V2) {
        return;
    }

    TCM_TUNING_CONFIG snap;
    TcmSnapshotTuningConfig(Tcm, &snap);

    ULONG okMask = 0U;
    USHORT effReportRate = (snap.GameMode != 0U) ? 2U : (USHORT)snap.ReportRateMode;
    USHORT effNoDoze     = (snap.GameMode != 0U) ? 1U : (USHORT)snap.NoDoze;
    USHORT effCornerLvl  = (USHORT)((snap.CornerSuppression > 3U) ? 3U : snap.CornerSuppression);
    USHORT packedTuning  = TcmEncodeZtePackedTuning(
        snap.SensibilityLevel,
        snap.FollowHandLevel,
        snap.StabilityLevel);

    /* Exact zte_tpd.ko v1.8.4 NP05J programming sequence (all 10 fields -> Mask 0x3FF) */
    if (TcmV2SetDynamicConfig(Tcm, TCM_DC_IN_WAKEUP_GESTURE_MODE, 0U)) {
        okMask |= ZTE_MASK_LPWG_EXIT;
    }
    if (TcmV2SetDynamicConfig(Tcm, TCM_DC_NO_DOZE, effNoDoze)) {
        okMask |= ZTE_MASK_NO_DOZE;
    }
    if (TcmV2SetDynamicConfig(Tcm, ZTE_DC_EDGE_SUPPRESSION_EN, (USHORT)snap.EdgeSuppression)) {
        okMask |= ZTE_MASK_EDGE_SUPPRESSION;
    }
    if (TcmV2SetDynamicConfig(Tcm, ZTE_DC_CORNER_SUPPRESSION_LVL, effCornerLvl)) {
        okMask |= ZTE_MASK_CORNER_SUPPRESSION;
    }
    if (TcmV2SetDynamicConfig(Tcm, ZTE_DC_DISPLAY_ROTATION, (USHORT)(snap.DisplayRotation & 3U))) {
        okMask |= ZTE_MASK_DISPLAY_ROTATION;
    }
    if (TcmV2SetDynamicConfig(Tcm, ZTE_DC_GAME_MODE_1, (USHORT)snap.GameMode)) {
        okMask |= ZTE_MASK_GAME_MODE_1;
    }
    if (TcmV2SetDynamicConfig(Tcm, ZTE_DC_GAME_MODE_2, (USHORT)snap.GameMode)) {
        okMask |= ZTE_MASK_GAME_MODE_2;
    }
    if (TcmV2SetDynamicConfig(Tcm, ZTE_DC_TP_REPORT_RATE, effReportRate)) {
        okMask |= ZTE_MASK_REPORT_RATE;
    }
    if (TcmV2SetDynamicConfig(Tcm, ZTE_DC_TUNING_PACKED, packedTuning)) {
        okMask |= ZTE_MASK_PACKED_TUNING;
    }
    {
        USHORT chgVal = (InterlockedCompareExchange(&Tcm->ChargerConnected, 0, 0) != 0) ? 1U : 0U;
        if (TcmV2SetDynamicConfig(Tcm, TCM_DC_ENABLE_CHARGER_CONNECTED, chgVal)) {
            okMask |= ZTE_MASK_CHARGER_CONNECTED;
        }
    }

    /* Hardware readback verification of ZTE report rate (0xE6) and packed tuning (0xFA) */
    USHORT rbRate = 0U, rbPacked = 0U;
    if (TcmV2GetDynamicConfig(Tcm, ZTE_DC_TP_REPORT_RATE, &rbRate)) {
        Tcm->DiagReadbackReportRate = rbRate;
    }
    if (TcmV2GetDynamicConfig(Tcm, ZTE_DC_TUNING_PACKED, &rbPacked)) {
        Tcm->DiagReadbackPackedTuning = rbPacked;
    }

    Tcm->DiagZteTuningMask = okMask;
    KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
        "[SynapticsTcmSpi] ZTE NP05J tuning applied: mask=0x%03x rate=%u(rb=%u) packed=0x%04x(rb=0x%04x) game=%u nodoze=%u\n",
        okMask, effReportRate, Tcm->DiagReadbackReportRate, packedTuning,
        Tcm->DiagReadbackPackedTuning, snap.GameMode, effNoDoze));
}

static
VOID
TcmV2ReconfigureActive(
    _Inout_ PTCM_CONTROLLER_CONTEXT Tcm,
    _In_ BOOLEAN CheckAppMode
    )
{
    UCHAR status = 0U;
    USHORT respLen = 0U;

    if (Tcm->Proto != TOUCH_PROTO_TCM_V2) {
        return;
    }

    if (CheckAppMode) {
        if (InterlockedCompareExchange(&Tcm->Stopping, 0, 0) != 0 ||
            InterlockedCompareExchange(&Tcm->DeviceSuspended, 0, 0) != 0) {
            return;
        }
        BOOLEAN idOk = (TcmV2Transact(Tcm, TCM_CMD_IDENTIFY, NULL, 0, &status, Tcm->MsgBuf, sizeof(Tcm->MsgBuf), &respLen, FALSE) &&
                        respLen >= 2U);
        if (!idOk) {
            if (InterlockedCompareExchange(&Tcm->Stopping, 0, 0) != 0 ||
                InterlockedCompareExchange(&Tcm->DeviceSuspended, 0, 0) != 0) {
                return;
            }
            TcmHardwareReset(&Tcm->Spi);
            Tcm->TcmSeq = 0U;
            if (InterlockedCompareExchange(&Tcm->Stopping, 0, 0) != 0 ||
                InterlockedCompareExchange(&Tcm->DeviceSuspended, 0, 0) != 0) {
                return;
            }
            idOk = (TcmV2Transact(Tcm, TCM_CMD_IDENTIFY, NULL, 0, &status, Tcm->MsgBuf, sizeof(Tcm->MsgBuf), &respLen, FALSE) &&
                    respLen >= 2U);
        }
        if (idOk) {
            Tcm->DiagTcmMode = Tcm->MsgBuf[1];
            if (Tcm->MsgBuf[1] != TCM_MODE_APPLICATION) {
                (VOID)TcmV2Transact(Tcm, TCM_CMD_RUN_APP_FW, NULL, 0, &status, Tcm->MsgBuf, sizeof(Tcm->MsgBuf), &respLen, FALSE);
                if (!TcmSleepMsInterruptible(Tcm, 120U)) {
                    return;
                }
                if (TcmV2Transact(Tcm, TCM_CMD_IDENTIFY, NULL, 0, &status, Tcm->MsgBuf, sizeof(Tcm->MsgBuf), &respLen, FALSE) &&
                    respLen >= 2U) {
                    Tcm->DiagTcmMode = Tcm->MsgBuf[1];
                }
            }
        }
    }

    if (InterlockedCompareExchange(&Tcm->Stopping, 0, 0) != 0 ||
        InterlockedCompareExchange(&Tcm->DeviceSuspended, 0, 0) != 0) {
        return;
    }

    /* Program exact NP05J custom_touch_format[15] & enable touch report 0x11 */
    if (TcmV2Transact(Tcm, TCM_CMD_SET_TOUCH_REPORT_CFG, gNp05jCustomTouchFormat,
            (USHORT)sizeof(gNp05jCustomTouchFormat), &status, Tcm->MsgBuf, sizeof(Tcm->MsgBuf), &respLen, FALSE) &&
        status == TCM_STATUS_OK) {
        RtlCopyMemory(Tcm->ReportCfg, gNp05jCustomTouchFormat, sizeof(gNp05jCustomTouchFormat));
        Tcm->ReportCfgLen   = sizeof(gNp05jCustomTouchFormat);
        Tcm->DiagProbeStage = 5U;
    } else if (TcmV2Transact(Tcm, TCM_CMD_GET_TOUCH_REPORT_CFG, NULL, 0,
            &status, Tcm->MsgBuf, sizeof(Tcm->MsgBuf), &respLen, FALSE) &&
        status == TCM_STATUS_OK && respLen > 0U) {
        ULONG n = (respLen > sizeof(Tcm->ReportCfg)) ? sizeof(Tcm->ReportCfg) : respLen;
        RtlCopyMemory(Tcm->ReportCfg, Tcm->MsgBuf, n);
        Tcm->ReportCfgLen = n;
    }

    UCHAR rptId = TCM_REPORT_TOUCH;
    (VOID)TcmV2Transact(Tcm, TCM_CMD_ENABLE_REPORT, &rptId, 1, &status, Tcm->MsgBuf, sizeof(Tcm->MsgBuf), &respLen, FALSE);

    ApplyZteVendorTouchTuning(Tcm);
    Tcm->DiagProbeStage = 6U;
}

static
BOOLEAN
ProbeSynapticsTcmV2(
    _Inout_ PTCM_CONTROLLER_CONTEXT Tcm
    )
{
    UCHAR status = 0U;
    USHORT respLen = 0U;

    if (!TcmSpiBusInit(&Tcm->Spi, 0 /* Mode 0 */)) {
        return FALSE;
    }

    Tcm->TcmHasCrc          = TRUE;
    Tcm->TcmSupportsSplitRw = FALSE;
    Tcm->TcmSplitRw         = FALSE;
    Tcm->TcmTurnaround      = 0U;
    Tcm->PredictedReadLen   = 24U;
    Tcm->SmallBurstStreak   = 0U;
    Tcm->CrcErrorStreak     = 0U;
    Tcm->TcmSeq             = 0U;

    BOOLEAN ok = TcmV2Transact(Tcm, TCM_CMD_GET_REPORT, NULL, 0, &status, Tcm->MsgBuf, sizeof(Tcm->MsgBuf), &respLen, TRUE);
    if (!ok || status != TCM_REPORT_IDENTIFY || respLen < 24U) {
        ok = TcmV2Transact(Tcm, TCM_CMD_IDENTIFY, NULL, 0, &status, Tcm->MsgBuf, sizeof(Tcm->MsgBuf), &respLen, TRUE);
    }

    if (!ok || (status != TCM_STATUS_OK && status != TCM_REPORT_IDENTIFY) || respLen < 24U) {
        Tcm->TcmHasCrc = FALSE;
        ok = TcmV2Transact(Tcm, TCM_CMD_IDENTIFY, NULL, 0, &status, Tcm->MsgBuf, sizeof(Tcm->MsgBuf), &respLen, TRUE);
        if (!ok || (status != TCM_STATUS_OK && status != TCM_REPORT_IDENTIFY) || respLen < 24U) {
            return FALSE;
        }
    }

    Tcm->DiagProbeStage = 3U;
    Tcm->DiagTcmVersion = Tcm->MsgBuf[0];
    Tcm->DiagTcmMode    = Tcm->MsgBuf[1];

    if (respLen >= 30U) {
        UCHAR extFlags = Tcm->MsgBuf[0x1C];
        Tcm->DiagTcmFlags       = extFlags;
        Tcm->TcmSupportsSplitRw = ((extFlags & 0x01U) != 0U || Tcm->MsgBuf[0x1D] > 0U);
        Tcm->TcmHasCrc          = ((extFlags & 0x02U) == 0U);
        Tcm->TcmTurnaround      = Tcm->MsgBuf[0x1D];
    }

    KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
        "[SynapticsTcmSpi] TCM v2 detected! bus=%u ver=%u mode=0x%02x flags=0x%02x crc=%u ta=%u\n",
        Tcm->Spi.BusMode, Tcm->DiagTcmVersion, Tcm->DiagTcmMode, Tcm->DiagTcmFlags, Tcm->TcmHasCrc, Tcm->TcmTurnaround));

    if (Tcm->DiagTcmMode != TCM_MODE_APPLICATION) {
        (VOID)TcmV2Transact(Tcm, TCM_CMD_RUN_APP_FW, NULL, 0, &status, Tcm->MsgBuf, sizeof(Tcm->MsgBuf), &respLen, FALSE);
        if (!TcmSleepMsInterruptible(Tcm, 120U)) {
            return FALSE;
        }
        if (TcmV2Transact(Tcm, TCM_CMD_IDENTIFY, NULL, 0, &status, Tcm->MsgBuf, sizeof(Tcm->MsgBuf), &respLen, FALSE) &&
            respLen >= 2U) {
            Tcm->DiagTcmMode = Tcm->MsgBuf[1];
        }
    }

    /* Query Application Info (CMD_GET_APP_INFO = 0x20): max_x @ +0x20, max_y @ +0x22 */
    if (TcmV2Transact(Tcm, TCM_CMD_GET_APP_INFO, NULL, 0, &status, Tcm->MsgBuf, sizeof(Tcm->MsgBuf), &respLen, FALSE) &&
        status == TCM_STATUS_OK && respLen >= 0x26U) {
        USHORT mx = (USHORT)(Tcm->MsgBuf[0x20] | ((USHORT)Tcm->MsgBuf[0x21] << 8));
        USHORT my = (USHORT)(Tcm->MsgBuf[0x22] | ((USHORT)Tcm->MsgBuf[0x23] << 8));
        if (mx > 100U && my > 100U) {
            Tcm->SensorMaxX = mx;
            Tcm->SensorMaxY = my;
            if (Tcm->DevExt != NULL) {
                TchUpdateSensorBounds(&Tcm->DevExt->ReportContext.Props, mx, my);
            }
        }
        Tcm->DiagProbeStage = 4U;
        KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
            "[SynapticsTcmSpi] TCM AppInfo: max_x=%u max_y=%u\n", Tcm->SensorMaxX, Tcm->SensorMaxY));
    }

    Tcm->Proto = TOUCH_PROTO_TCM_V2;
    (VOID)TchRegistryLoadZteTuning(Tcm, TRUE);
    TcmApplyBusTuningLocked(Tcm);
    TcmV2ReconfigureActive(Tcm, FALSE);
    return TRUE;
}

static
BOOLEAN
ProbeSynapticsTcmV1(
    _Inout_ PTCM_CONTROLLER_CONTEXT Tcm
    )
{
    if (!TcmSpiBusInit(&Tcm->Spi, 0)) {
        return FALSE;
    }

    UCHAR hdr[4];
    if (!TcmSpiBusTransfer(&Tcm->Spi, NULL, hdr, 4)) {
        return FALSE;
    }
    if (hdr[0] != TCM_V1_MESSAGE_MARKER) {
        return FALSE;
    }
    RtlCopyMemory(Tcm->DiagProbeRx + 4, hdr, 4);
    Tcm->Proto = TOUCH_PROTO_TCM_V1;
    RtlCopyMemory(Tcm->ReportCfg, gNp05jCustomTouchFormat, sizeof(gNp05jCustomTouchFormat));
    Tcm->ReportCfgLen = sizeof(gNp05jCustomTouchFormat);
    return TRUE;
}

static
VOID
RecordAttnTiming(
    _Inout_ PTCM_CONTROLLER_CONTEXT Tcm,
    _In_ ULONGLONG Now100ns
    )
{
    if (Tcm->LastAttnHit100ns != 0ULL && Now100ns > Tcm->LastAttnHit100ns) {
        ULONGLONG dt = Now100ns - Tcm->LastAttnHit100ns;
        /* Accept 40..666 Hz real touch frame intervals (15000..250000 * 100 ns) */
        if (dt >= 15000ULL && dt <= 250000ULL) {
            if (Tcm->EmaAttnPeriod100ns == 0ULL) {
                Tcm->EmaAttnPeriod100ns = dt;
            } else {
                Tcm->EmaAttnPeriod100ns = (Tcm->EmaAttnPeriod100ns * 3ULL + dt) >> 2;
            }
            if (Tcm->EmaAttnPeriod100ns > 0ULL) {
                Tcm->DiagMeasuredHz = (ULONG)(10000000ULL / Tcm->EmaAttnPeriod100ns);
            }
        }
    }
    Tcm->LastAttnHit100ns = Now100ns;
}

static
VOID
DispatchParsedTouchPayloadLocked(
    _Inout_ PTCM_CONTROLLER_CONTEXT Tcm,
    _In_reads_bytes_(PayloadLen) const UCHAR *Payload,
    _In_ ULONG PayloadLen
    )
{
    DETECTED_OBJECTS objects;
    TcmParseTouchReportToObjects(
        Tcm->ReportCfg,
        Tcm->ReportCfgLen,
        Payload,
        PayloadLen,
        &objects);

    TCM_TUNING_CONFIG cfgSnap;
    TcmSnapshotTuningConfig(Tcm, &cfgSnap);
    ULONG effJitterPx = (cfgSnap.GameMode != 0U) ? 0U : cfgSnap.JitterDeadbandPx;
    ULONGLONG now100ns = TcmQueryTime100nsPrecise();
    RecordAttnTiming(Tcm, now100ns);

    if (Tcm->DevExt != NULL) {
        PREPORT_CONTEXT rep = &Tcm->DevExt->ReportContext;
        ULONG prevActive = rep->LastActiveCount;
        ULONG prevFrames = rep->TouchFramesSubmitted;
        (VOID)ReportObjects(rep, &objects, now100ns, effJitterPx);
        Tcm->ConsecutiveIdleWhileActive = 0U;

        /* v4.2.4.0: Publish bringup diagnostics on frames 1 & 50, then ONLY on finger-lift
         * (active touch count -> 0 transition) throttled to >= 30 s (zero registry I/O during active gaming!) */
        BOOLEAN shouldPublish = FALSE;
        if (rep->TouchFramesSubmitted != prevFrames &&
            (rep->TouchFramesSubmitted == 1U || rep->TouchFramesSubmitted == 50U)) {
            shouldPublish = TRUE;
        } else if (prevActive > 0U && rep->LastActiveCount == 0U) {
            if (Tcm->LastDiagPublish100ns == 0ULL ||
                (now100ns >= Tcm->LastDiagPublish100ns &&
                 (now100ns - Tcm->LastDiagPublish100ns) >= 300000000ULL /* 30 s in 100 ns units */)) {
                shouldPublish = TRUE;
            }
        }
        if (shouldPublish) {
            Tcm->LastDiagPublish100ns = now100ns;
            TchRegistryPublishDiagAsync(Tcm);
        }
    }
}

/* Caller MUST hold Tcm->BusLock */
static
VOID
PollTouchEventOnceLocked(
    _Inout_ PTCM_CONTROLLER_CONTEXT Tcm,
    _In_ BOOLEAN FromIsr
    )
{
    PREPORT_CONTEXT rep = (Tcm->DevExt != NULL) ? &Tcm->DevExt->ReportContext : NULL;

    if (Tcm->Proto == TOUCH_PROTO_TCM_V2) {
        UCHAR status = 0U;
        USHORT len = 0U;
        if (TcmV2Transact(Tcm, TCM_CMD_GET_REPORT, NULL, 0, &status, Tcm->MsgBuf, sizeof(Tcm->MsgBuf), &len, FALSE)) {
            Tcm->ConsecutiveSpiFails = 0U;

            if (status == TCM_REPORT_TOUCH && len > 0U) {
                DispatchParsedTouchPayloadLocked(Tcm, Tcm->MsgBuf, len);
            } else if (status == TCM_REPORT_IDENTIFY) {
                /* Spontaneous ESD reset: release stuck contacts, defer >400 ms reconfigure off ISR */
                Tcm->DiagEsdResets++;
                if (rep != NULL) {
                    (VOID)ReportReleaseAllContacts(rep, TcmQueryTime100nsPrecise());
                }
                if (FromIsr) {
                    InterlockedCompareExchange(&Tcm->EsdResetPending, 1, 0);
                    KeSetEvent(&Tcm->PollTimerEvent, IO_NO_INCREMENT, FALSE);
                } else {
                    TcmV2ReconfigureActive(Tcm, TRUE);
                    TchRegistryPublishDiagAsync(Tcm);
                }
            } else if ((status == TCM_STATUS_IDLE || (status == TCM_STATUS_OK && len == 0U)) &&
                       rep != NULL && rep->Cache.SlotValid != 0U) {
                Tcm->ConsecutiveIdleWhileActive++;
                ULONGLONG now = TcmQueryTime100nsPrecise();
                if (Tcm->ConsecutiveIdleWhileActive >= 2U &&
                    (now - rep->LastValidTouch100ns) >= 160000ULL /* 16 ms */) {
                    Tcm->DiagStuckReleases++;
                    (VOID)ReportReleaseAllContacts(rep, now);
                    Tcm->ConsecutiveIdleWhileActive = 0U;
                }
            }
        } else {
            Tcm->ConsecutiveSpiFails++;
            if (Tcm->ConsecutiveSpiFails >= 8U) {
                Tcm->ConsecutiveSpiFails = 0U;
                if (rep != NULL) {
                    (VOID)ReportReleaseAllContacts(rep, TcmQueryTime100nsPrecise());
                }
                if (Tcm->Spi.BusMode == SPI_BUS_GENI_GSI_DMA) {
                    /* Fail-safe: fall back to TLMM GPIO48..51 if GSI hits persistent errors */
                    Tcm->Spi.DiagGsiFallbackReason = 0x0CU;
                    Tcm->Spi.ForceGpioSpi          = TRUE;
                    TcmSpiGsiTeardown(&Tcm->Spi);
                }
                if (Tcm->Spi.GpioSpiHalfTicks < 5U) {
                    Tcm->Spi.GpioSpiHalfTicks = 5U;
                } else if (Tcm->Spi.GpioSpiHalfTicks < 8U) {
                    Tcm->Spi.GpioSpiHalfTicks = 8U;
                }
                Tcm->DiagSpiHalfTicks  = Tcm->Spi.GpioSpiHalfTicks;
                Tcm->Spi.GpioDelayUs   = 2U;
                Tcm->Spi.GpioSlowClock = TRUE;

                if (FromIsr) {
                    /* Defer blocking 220 ms HW reset + reprobe off passive ISR onto worker thread */
                    InterlockedExchange(&Tcm->EsdResetPending, 2);
                    KeSetEvent(&Tcm->PollTimerEvent, IO_NO_INCREMENT, FALSE);
                } else if (InterlockedCompareExchange(&Tcm->Stopping, 0, 0) == 0 &&
                           InterlockedCompareExchange(&Tcm->DeviceSuspended, 0, 0) == 0) {
                    TcmHardwareReset(&Tcm->Spi);
                    Tcm->TcmSeq = 0U;
                    if (InterlockedCompareExchange(&Tcm->Stopping, 0, 0) == 0 &&
                        InterlockedCompareExchange(&Tcm->DeviceSuspended, 0, 0) == 0 &&
                        ProbeSynapticsTcmV2(Tcm)) {
                        if (Tcm->Spi.BusMode == SPI_BUS_TLMM_GPIO_SLOW) {
                            Tcm->Spi.GpioDelayUs   = 1U;
                            Tcm->Spi.GpioSlowClock = FALSE;
                            Tcm->Spi.BusMode       = SPI_BUS_TLMM_GPIO_FAST;
                        }
                        TchRegistryPublishDiagAsync(Tcm);
                    }
                }
            }
        }
    } else if (Tcm->Proto == TOUCH_PROTO_TCM_V1) {
        UCHAR hdr[4];
        if (TcmSpiBusTransfer(&Tcm->Spi, NULL, hdr, 4) && hdr[0] == TCM_V1_MESSAGE_MARKER) {
            USHORT len = (USHORT)(hdr[2] | ((USHORT)hdr[3] << 8));
            if (len > 0U && len <= sizeof(Tcm->MsgBuf) - 2U) {
                if (TcmSpiBusTransfer(&Tcm->Spi, NULL, Tcm->MsgBuf, len + 2U) && hdr[1] == TCM_REPORT_TOUCH) {
                    DispatchParsedTouchPayloadLocked(Tcm, Tcm->MsgBuf, len);
                }
            }
        }
    }
}

static
VOID
PollTouchEventOnce(
    _Inout_ PTCM_CONTROLLER_CONTEXT Tcm
    )
{
    if (Tcm->BusLock != NULL) {
        WdfWaitLockAcquire(Tcm->BusLock, NULL);
    }
    PollTouchEventOnceLocked(Tcm, FALSE);
    if (Tcm->BusLock != NULL) {
        WdfWaitLockRelease(Tcm->BusLock);
    }
}

BOOLEAN
TcmControllerServiceAttnBurst(
    _Inout_ PTCM_CONTROLLER_CONTEXT Tcm,
    _In_ BOOLEAN FromIsr
    )
{
    if (Tcm == NULL ||
        InterlockedCompareExchange(&Tcm->Stopping, 0, 0) != 0 ||
        InterlockedCompareExchange(&Tcm->DeviceSuspended, 0, 0) != 0) {
        return FALSE;
    }

    if (!FromIsr &&
        (InterlockedCompareExchange(&Tcm->DisplayOff, 0, 0) != 0 ||
         InterlockedCompareExchange(&Tcm->ProbeActive, 0, 0) != 0 ||
         InterlockedCompareExchange(&Tcm->NeedResumeReinit, 0, 0) != 0 ||
         InterlockedCompareExchange(&Tcm->EsdResetPending, 0, 0) != 0 ||
         Tcm->Proto == TOUCH_PROTO_NONE ||
         Tcm->Spi.BusMode == SPI_BUS_NONE)) {
        return FALSE;
    }

    if (Tcm->BusLock != NULL) {
        WdfWaitLockAcquire(Tcm->BusLock, NULL);
    }

    BOOLEAN hadContactsBefore = (Tcm->DevExt != NULL && Tcm->DevExt->ReportContext.Cache.SlotValid != 0U);
    BOOLEAN firstRealIsr      = FALSE;

    if (FromIsr) {
        Tcm->DiagRealIsrHits++;
        firstRealIsr = (Tcm->DiagRealIsrHits == 1U);
        Tcm->LastRealIsrHit100ns = TcmQueryTime100nsPrecise();
        Tcm->ConsecutiveWorkerAttnMisses = 0U;

        if (InterlockedCompareExchange(&Tcm->Stopping, 0, 0) != 0 ||
            InterlockedCompareExchange(&Tcm->DeviceSuspended, 0, 0) != 0 ||
            InterlockedCompareExchange(&Tcm->DisplayOff, 0, 0) != 0 ||
            InterlockedCompareExchange(&Tcm->ProbeActive, 0, 0) != 0 ||
            InterlockedCompareExchange(&Tcm->NeedResumeReinit, 0, 0) != 0 ||
            InterlockedCompareExchange(&Tcm->EsdResetPending, 0, 0) != 0 ||
            Tcm->Proto == TOUCH_PROTO_NONE ||
            Tcm->Spi.BusMode == SPI_BUS_NONE) {
            if (Tcm->BusLock != NULL) {
                WdfWaitLockRelease(Tcm->BusLock);
            }
            /* Edge-triggered GPIO162 IRQ: safely consume single edge during probe/standby/reset */
            return TRUE;
        }
    }

    BOOLEAN handled = FALSE;
    for (ULONG burst = 0; burst < 16U && TcmIsAttnAsserted(&Tcm->Spi); burst++) {
        if (InterlockedCompareExchange(&Tcm->Stopping, 0, 0) != 0 ||
            InterlockedCompareExchange(&Tcm->DeviceSuspended, 0, 0) != 0 ||
            InterlockedCompareExchange(&Tcm->DisplayOff, 0, 0) != 0 ||
            InterlockedCompareExchange(&Tcm->ProbeActive, 0, 0) != 0 ||
            InterlockedCompareExchange(&Tcm->NeedResumeReinit, 0, 0) != 0 ||
            InterlockedCompareExchange(&Tcm->EsdResetPending, 0, 0) != 0 ||
            Tcm->Spi.BusMode == SPI_BUS_NONE) {
            break;
        }
        handled = TRUE;
        Tcm->DiagIrqHits++;
        if (!FromIsr) {
            Tcm->DiagWorkerAttnHits++;
            if (Tcm->ConsecutiveWorkerAttnMisses < 1000U) {
                Tcm->ConsecutiveWorkerAttnMisses++;
            }
        }
        PollTouchEventOnceLocked(Tcm, FromIsr);

        if (TcmIsAttnAsserted(&Tcm->Spi) && Tcm->Spi.CntFreqHz > 0ULL) {
            TcmStallCntvctTicks((Tcm->Spi.CntFreqHz * 3ULL) / 1000000ULL);
        }
    }

    BOOLEAN attnStillLow     = TcmIsAttnAsserted(&Tcm->Spi);
    BOOLEAN hasContactsAfter = (Tcm->DevExt != NULL && Tcm->DevExt->ReportContext.Cache.SlotValid != 0U);
    if (FromIsr && attnStillLow) {
        /* Edge-triggered GPIO162 won't fire another falling edge while ATTN remains low;
         * clear isrFresh timestamp so worker drains remaining packets immediately! */
        Tcm->LastRealIsrHit100ns = 0ULL;
    }

    if (Tcm->BusLock != NULL) {
        WdfWaitLockRelease(Tcm->BusLock);
    }

    /*
     * v4.4.4.0: When running in pure HW-IRQ mode (zero timer polling while idle), nudge the worker on:
     *   - First proven real HW ISR (switches worker immediately into zero-timer mode & flushes diag ONCE)
     *   - Contact onset (arms 10 ms stuck-finger watchdog only while finger is down — ZERO registry writes!)
     *   - Contact lift (parks worker in INFINITE wait — lift diag publish is strictly 30 s throttled)
     *   - Residual ATTN still asserted after 16-frame burst (immediate handoff, zero missed lift edge!)
     */
    if (FromIsr && (firstRealIsr || attnStillLow || (!hadContactsBefore && hasContactsAfter) || (hadContactsBefore && !hasContactsAfter))) {
        if (firstRealIsr) {
            InterlockedExchange(&Tcm->NeedDiagFlush, 1);
        }
        KeSetEvent(&Tcm->PollTimerEvent, IO_MOUSE_INCREMENT, FALSE);
    }
    return FromIsr ? TRUE : handled;
}

static
VOID
TcmPollTimerCallback(
    _In_ PEX_TIMER Timer,
    _In_opt_ PVOID Context
    )
{
    UNREFERENCED_PARAMETER(Timer);
    PTCM_CONTROLLER_CONTEXT tcm = (PTCM_CONTROLLER_CONTEXT)Context;
    if (tcm != NULL) {
        KeSetEvent(&tcm->PollTimerEvent, IO_MOUSE_INCREMENT, FALSE);
    }
}

static
BOOLEAN
WaitPollIntervalOrStop(
    _Inout_ PTCM_CONTROLLER_CONTEXT Tcm,
    _In_ LONGLONG RelativeDue100ns
    )
{
    BOOLEAN anyActive = (Tcm->DevExt != NULL && Tcm->DevExt->ReportContext.Cache.SlotValid != 0U);

    if (Tcm->PollTimer != NULL) {
        EXT_SET_PARAMETERS setParams;
        ExInitializeSetTimerParameters(&setParams);
        TCM_TUNING_CONFIG cfgSnap;
        TcmSnapshotTuningConfig(Tcm, &cfgSnap);
        if (RelativeDue100ns <= -5000000LL) {
            setParams.NoWakeTolerance = 5000000ULL;
        } else if (RelativeDue100ns <= -500000LL) {
            setParams.NoWakeTolerance = 500000ULL;
        } else if (RelativeDue100ns <= -80000LL && cfgSnap.GameMode == 0U && !anyActive) {
            setParams.NoWakeTolerance = 10000ULL;
        } else {
            setParams.NoWakeTolerance = 0ULL;
        }

        KeClearEvent(&Tcm->PollTimerEvent);
        if (InterlockedCompareExchange(&Tcm->Stopping, 0, 0) != 0) {
            return TRUE;
        }
        if (InterlockedCompareExchange(&Tcm->DeviceSuspended, 0, 0) != 0 ||
            InterlockedCompareExchange(&Tcm->DisplayOff, 0, 0) != 0 ||
            InterlockedCompareExchange(&Tcm->NeedResumeReinit, 0, 0) != 0 ||
            InterlockedCompareExchange(&Tcm->EsdResetPending, 0, 0) != 0 ||
            InterlockedCompareExchange(&Tcm->NeedImmediateTuning, 0, 0) != 0 ||
            InterlockedCompareExchange(&Tcm->NeedRezero, 0, 0) != 0 ||
            InterlockedCompareExchange(&Tcm->ChargerStateDirty, 0, 0) != 0) {
            return FALSE;
        }

        (VOID)ExSetTimer(Tcm->PollTimer, RelativeDue100ns, 0, &setParams);

        PVOID waitObjs[2] = { &Tcm->StopEvent, &Tcm->PollTimerEvent };
        NTSTATUS st = KeWaitForMultipleObjects(2, waitObjs, WaitAny, Executive, KernelMode, FALSE, NULL, NULL);
        (VOID)ExCancelTimer(Tcm->PollTimer, NULL);
        if (st == STATUS_WAIT_0) {
            return TRUE;
        }
        return FALSE;
    }

    LARGE_INTEGER li;
    li.QuadPart = RelativeDue100ns;
    return (KeWaitForSingleObject(&Tcm->StopEvent, Executive, KernelMode, FALSE, &li) == STATUS_SUCCESS);
}

static
VOID
TouchWorkerThreadProc(
    _In_ PVOID StartContext
    )
{
    PTCM_CONTROLLER_CONTEXT tcm = (PTCM_CONTROLLER_CONTEXT)StartContext;
    PDEVICE_EXTENSION dev = tcm->DevExt;

    /* Priority 16 (LOW_REALTIME_PRIORITY) prevents 240 Hz touch starvation under GPU load */
    (VOID)KeSetPriorityThread(KeGetCurrentThread(), LOW_REALTIME_PRIORITY);

    TcmSpiCaptureInitialPinState(&tcm->Spi);

    /*
     * Probe Synaptics TCM v2 across transports:
     *   Pass 0 (if EnableHwOffload=1): QUPv3_1 SE4 + gpi_dma1 GPII 0 HW DMA Offload
     *   Pass 1: Direct TLMM GPIO48..51 safe 2 us
     *   Pass 2: Direct TLMM GPIO48..51 fast 1 us
     *   Pass 3: GENI FIFO / TCM v1 legacy fallback
     */
    InterlockedExchange(&tcm->ProbeActive, 1);
    TcmSetIrqEnabled(tcm, FALSE);

    if (tcm->BusLock != NULL) {
        WdfWaitLockAcquire(tcm->BusLock, NULL);
    }
    TCM_TUNING_CONFIG initSnap;
    TcmSnapshotTuningConfig(tcm, &initSnap);
    ULONG firstPass = (initSnap.EnableHwOffload != 0U) ? 0U : 1U;
    if (firstPass != 0U) {
        tcm->Spi.DiagGsiFallbackReason = 0x01U;
    }
    for (ULONG pass = firstPass;
         pass < 4U &&
         tcm->Proto == TOUCH_PROTO_NONE &&
         InterlockedCompareExchange(&tcm->Stopping, 0, 0) == 0 &&
         InterlockedCompareExchange(&tcm->DeviceSuspended, 0, 0) == 0;
         pass++) {
        if (pass == 0U) {
            tcm->Spi.EnableHwOffload = 1U;
            tcm->Spi.ForceGpioSpi    = FALSE;
        } else if (pass == 1U || pass == 2U) {
            tcm->Spi.ForceGpioSpi    = TRUE;
            tcm->Spi.GpioDelayUs     = (pass == 2U) ? 1U : 2U;
            tcm->Spi.GpioSlowClock   = (tcm->Spi.GpioDelayUs >= 2U);
        } else {
            tcm->Spi.EnableHwOffload = 0U;
            tcm->Spi.ForceGpioSpi    = FALSE;
        }

        TcmHardwareReset(&tcm->Spi);
        tcm->TcmSeq         = 0U;
        tcm->DiagProbeStage = 2U;

        if (InterlockedCompareExchange(&tcm->Stopping, 0, 0) != 0 ||
            InterlockedCompareExchange(&tcm->DeviceSuspended, 0, 0) != 0) {
            break;
        }

        if (ProbeSynapticsTcmV2(tcm)) {
            if (tcm->Spi.BusMode == SPI_BUS_GENI_GSI_DMA) {
                TcmCalibrateAndStepUpGsiClock(tcm);
            }
            break;
        }
        if (pass == 0U) {
            if (tcm->Spi.DiagGsiFallbackReason == 0U) {
                tcm->Spi.DiagGsiFallbackReason = 0x0BU; /* GSI init OK, TCM v2 wire probe failed */
            }
            TcmSpiGsiTeardown(&tcm->Spi);
        }
        if (pass == 3U && ProbeSynapticsTcmV1(tcm)) {
            break;
        }
        if (pass + 1U < 4U) {
            if (!TcmSleepMsInterruptible(tcm, 100U)) {
                break;
            }
        }
    }

    /* Engage steady-state high-speed CNTVCT_EL0 Mode 0 SPI4 gear (~2.0-2.5 MHz) if on GPIO fallback */
    TcmSnapshotTuningConfig(tcm, &initSnap);
    if (tcm->Proto == TOUCH_PROTO_TCM_V2 &&
        (tcm->Spi.BusMode == SPI_BUS_TLMM_GPIO_SLOW || tcm->Spi.BusMode == SPI_BUS_TLMM_GPIO_FAST)) {
        tcm->Spi.GpioDelayUs      = 1U;
        tcm->Spi.GpioSlowClock    = FALSE;
        tcm->Spi.GpioSpiHalfTicks = (initSnap.GpioSpiHalfTicks > 0U) ? initSnap.GpioSpiHalfTicks : 3U;
        tcm->DiagSpiHalfTicks     = tcm->Spi.GpioSpiHalfTicks;
        tcm->Spi.BusMode          = SPI_BUS_TLMM_GPIO_FAST;
    }
    InterlockedExchange(&tcm->ProbeActive, 0);
    if (tcm->BusLock != NULL) {
        WdfWaitLockRelease(tcm->BusLock);
    }

    tcm->EmaAttnPeriod100ns = (initSnap.GameMode != 0U || initSnap.ReportRateMode == 2U) ? 41667ULL : 55556ULL;
    tcm->DiagActivePollUs   = (tcm->PollTimer != NULL) ? 400U : 2000U;

    if (tcm->Proto == TOUCH_PROTO_NONE &&
        InterlockedCompareExchange(&tcm->DeviceSuspended, 0, 0) == 0) {
        TcmSpiSnapshotGpio162IrqRegs(&tcm->Spi);
        TchRegistryPublishDiagAsync(tcm);
        KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
            "[SynapticsTcmSpi] No Synaptics TCM IC responded (FW=0x%08x IF_DIS=0x%08x BUS=%u IRQ=%u)\n",
            tcm->Spi.DiagFwRev, tcm->Spi.DiagIfDisable, tcm->Spi.BusMode, tcm->Spi.DiagIrqPinAfterReset));
        KeSetEvent(&tcm->SuspendedAckEvent, IO_NO_INCREMENT, FALSE);
        PsTerminateSystemThread(STATUS_SUCCESS);
        return;
    }

    if (tcm->Proto != TOUCH_PROTO_NONE) {
        TcmSetIrqEnabled(tcm, TRUE);
        if (dev != NULL && dev->AttnIrqActive) {
            (VOID)TcmSpiEnsureGpio162TargetApps(&tcm->Spi);
        } else {
            TcmSpiSnapshotGpio162IrqRegs(&tcm->Spi);
        }
    }
    TchRegistryPublishDiagAsync(tcm);

    ULONGLONG lastTouch100ns     = TcmQueryTime100nsPrecise();
    ULONGLONG lastRegCheck100ns  = lastTouch100ns;
    ULONGLONG lastStuckPoll100ns = lastTouch100ns;
    if (dev != NULL) {
        dev->ReportContext.LastValidTouch100ns = lastTouch100ns;
    }

    ULONG fallbackPollTicks = 0U;
    ULONG fallbackAttempts  = 0U;
    BOOLEAN suspendedHandled = FALSE;

    while (InterlockedCompareExchange(&tcm->Stopping, 0, 0) == 0) {
        /* Clean D3 / Screen-OFF standby with IRQ disabled BEFORE BusLock & GSI teardown (S1/S5) */
        if (InterlockedCompareExchange(&tcm->DeviceSuspended, 0, 0) != 0 ||
            InterlockedCompareExchange(&tcm->DisplayOff, 0, 0) != 0) {
            if (!suspendedHandled) {
                TcmSetIrqEnabled(tcm, FALSE);
                if (tcm->PollTimer != NULL) {
                    (VOID)ExCancelTimer(tcm->PollTimer, NULL);
                }
                if (tcm->BusLock != NULL) WdfWaitLockAcquire(tcm->BusLock, NULL);
                if (dev != NULL) {
                    (VOID)ReportReleaseAllContacts(&dev->ReportContext, TcmQueryTime100nsPrecise());
                }
                if (tcm->Proto == TOUCH_PROTO_TCM_V2 && tcm->Spi.BusMode != SPI_BUS_NONE &&
                    InterlockedCompareExchange(&tcm->Stopping, 0, 0) == 0) {
                    TCM_TUNING_CONFIG sleepSnap;
                    TcmSnapshotTuningConfig(tcm, &sleepSnap);
                    if (sleepSnap.EnableWakeGestureInSleep == 0U) {
                        UCHAR rptId = TCM_REPORT_TOUCH;
                        UCHAR disSt = 0U;
                        USHORT disLen = 0U;
                        (VOID)TcmV2Transact(tcm, TCM_CMD_DISABLE_REPORT, &rptId, 1,
                                            &disSt, tcm->MsgBuf, sizeof(tcm->MsgBuf), &disLen, FALSE);
                    }
                    (VOID)TcmV2SetDynamicConfig(tcm, TCM_DC_IN_WAKEUP_GESTURE_MODE,
                        (sleepSnap.EnableWakeGestureInSleep != 0U) ? 1U : 0U);
                    (VOID)TcmV2SetDynamicConfig(tcm, TCM_DC_NO_DOZE, 0U);
                    if (sleepSnap.EnableWakeGestureInSleep == 0U &&
                        InterlockedCompareExchange(&tcm->Stopping, 0, 0) == 0) {
                        UCHAR dsSt = 0U;
                        USHORT dsLen = 0U;
                        if (TcmV2Transact(tcm, TCM_CMD_ENTER_DEEP_SLEEP, NULL, 0,
                                          &dsSt, tcm->MsgBuf, sizeof(tcm->MsgBuf), &dsLen, FALSE) &&
                            dsSt == TCM_STATUS_OK) {
                            tcm->InDeepSleep = TRUE;
                        }
                    }
                }
                if (tcm->Spi.GsiActive) {
                    TcmSpiGsiTeardown(&tcm->Spi);
                }
                if (tcm->BusLock != NULL) WdfWaitLockRelease(tcm->BusLock);
                suspendedHandled = TRUE;
            }
            if (InterlockedCompareExchange(&tcm->DeviceSuspended, 0, 0) != 0) {
                KeSetEvent(&tcm->SuspendedAckEvent, IO_NO_INCREMENT, FALSE);
            }
            if (InterlockedCompareExchange(&tcm->Stopping, 0, 0) != 0) {
                break;
            }
            if (InterlockedCompareExchange(&tcm->DeviceSuspended, 0, 0) == 0 &&
                InterlockedCompareExchange(&tcm->DisplayOff, 0, 0) == 0) {
                continue;
            }
            {
                PVOID waitObjs[2] = { &tcm->StopEvent, &tcm->PollTimerEvent };
                (VOID)KeWaitForMultipleObjects(2, waitObjs, WaitAny, Executive, KernelMode, FALSE, NULL, NULL);
                if (InterlockedCompareExchange(&tcm->Stopping, 0, 0) != 0) {
                    break;
                }
            }
            continue;
        }

        /* Resume / S0ix wake reconfiguration (S4: clear NeedResumeReinit ONLY after reconfigure inside BusLock) */
        {
            LONG resumeReinit = InterlockedCompareExchange(&tcm->NeedResumeReinit, 0, 0);
            if (suspendedHandled || resumeReinit != 0 || tcm->Proto == TOUCH_PROTO_NONE) {
                TCM_TUNING_CONFIG resSnap;
                TcmSnapshotTuningConfig(tcm, &resSnap);
                BOOLEAN doHwReset = (resumeReinit != 0 && resSnap.ResetOnResume != 0U) ? TRUE : FALSE;

                TcmSetIrqEnabled(tcm, FALSE);

                if (tcm->Proto == TOUCH_PROTO_NONE) {
                    InterlockedExchange(&tcm->ProbeActive, 1);
                    if (tcm->BusLock != NULL) WdfWaitLockAcquire(tcm->BusLock, NULL);
                    if (InterlockedCompareExchange(&tcm->Stopping, 0, 0) == 0 &&
                        InterlockedCompareExchange(&tcm->DeviceSuspended, 0, 0) == 0 &&
                        InterlockedCompareExchange(&tcm->DisplayOff, 0, 0) == 0) {
                        TcmHardwareReset(&tcm->Spi);
                        tcm->TcmSeq = 0U;
                        if (ProbeSynapticsTcmV2(tcm)) {
                            if (tcm->Spi.BusMode == SPI_BUS_GENI_GSI_DMA) {
                                TcmCalibrateAndStepUpGsiClock(tcm);
                            }
                        } else {
                            (VOID)ProbeSynapticsTcmV1(tcm);
                        }
                        suspendedHandled = FALSE;
                        InterlockedExchange(&tcm->NeedResumeReinit, 0);
                        InterlockedExchange(&tcm->EsdResetPending, 0);
                    }
                    InterlockedExchange(&tcm->ProbeActive, 0);
                    if (tcm->BusLock != NULL) WdfWaitLockRelease(tcm->BusLock);
                    TcmSetIrqEnabled(tcm, TRUE);
                    TchRegistryPublishDiagAsync(tcm);
                    if (tcm->Proto == TOUCH_PROTO_NONE &&
                        InterlockedCompareExchange(&tcm->Stopping, 0, 0) == 0 &&
                        InterlockedCompareExchange(&tcm->DeviceSuspended, 0, 0) == 0 &&
                        InterlockedCompareExchange(&tcm->DisplayOff, 0, 0) == 0) {
                        KeSetEvent(&tcm->SuspendedAckEvent, IO_NO_INCREMENT, FALSE);
                        PsTerminateSystemThread(STATUS_SUCCESS);
                        return;
                    }
                } else if (tcm->Proto == TOUCH_PROTO_TCM_V2) {
                    (VOID)TchRegistryLoadZteTuning(tcm, TRUE);
                    if (doHwReset) {
                        if (!TcmSleepMsInterruptible(tcm, 100U)) {
                            continue;
                        }
                    }

                    if (tcm->BusLock != NULL) WdfWaitLockAcquire(tcm->BusLock, NULL);
                    if (InterlockedCompareExchange(&tcm->Stopping, 0, 0) != 0 ||
                        InterlockedCompareExchange(&tcm->DeviceSuspended, 0, 0) != 0 ||
                        InterlockedCompareExchange(&tcm->DisplayOff, 0, 0) != 0) {
                        if (tcm->BusLock != NULL) WdfWaitLockRelease(tcm->BusLock);
                        continue;
                    }

                    TcmApplyBusTuningLocked(tcm);
                    TcmSnapshotTuningConfig(tcm, &resSnap);
                    suspendedHandled                = FALSE;
                    fallbackPollTicks               = 0U;
                    fallbackAttempts                = 0U;
                    tcm->ConsecutiveSpiFails        = 0U;
                    tcm->ConsecutiveIdleWhileActive = 0U;

                    if (tcm->Spi.BusMode == SPI_BUS_NONE || tcm->Spi.BusMode == SPI_BUS_GENI_GSI_DMA) {
                        BOOLEAN wantGsi = (resSnap.EnableHwOffload != 0U &&
                                           (tcm->Spi.DiagGsiFallbackReason == 0U ||
                                            tcm->Spi.DiagGsiFallbackReason == 0x0DU));
                        tcm->Spi.EnableHwOffload = wantGsi ? 1U : 0U;
                        tcm->Spi.ForceGpioSpi    = !wantGsi;
                        if (wantGsi) {
                            tcm->Spi.DiagGsiFallbackReason = 0U;
                        }
                        (VOID)TcmSpiBusInit(&tcm->Spi, 0);
                    }
                    if (doHwReset &&
                        InterlockedCompareExchange(&tcm->Stopping, 0, 0) == 0 &&
                        InterlockedCompareExchange(&tcm->DeviceSuspended, 0, 0) == 0) {
                        TcmHardwareReset(&tcm->Spi);
                        tcm->TcmSeq = 0U;
                        tcm->InDeepSleep = FALSE;
                    } else if (tcm->InDeepSleep &&
                               InterlockedCompareExchange(&tcm->Stopping, 0, 0) == 0 &&
                               InterlockedCompareExchange(&tcm->DeviceSuspended, 0, 0) == 0) {
                        UCHAR exSt = 0U;
                        USHORT exLen = 0U;
                        (VOID)TcmV2Transact(tcm, TCM_CMD_EXIT_DEEP_SLEEP, NULL, 0,
                                            &exSt, tcm->MsgBuf, sizeof(tcm->MsgBuf), &exLen, FALSE);
                        (VOID)TcmSleepMsInterruptible(tcm, 20U);
                        tcm->InDeepSleep = FALSE;
                    }
                    if (InterlockedCompareExchange(&tcm->Stopping, 0, 0) == 0 &&
                        InterlockedCompareExchange(&tcm->DeviceSuspended, 0, 0) == 0) {
                        TcmV2ReconfigureActive(tcm, TRUE);
                        if (tcm->Spi.BusMode == SPI_BUS_GENI_GSI_DMA) {
                            TcmCalibrateAndStepUpGsiClock(tcm);
                        }
                        /* Clear NeedResumeReinit ONLY after sleep + reconfigure complete inside BusLock */
                        InterlockedExchange(&tcm->NeedResumeReinit, 0);
                        InterlockedExchange(&tcm->EsdResetPending, 0);
                    }
                    if (tcm->BusLock != NULL) WdfWaitLockRelease(tcm->BusLock);

                    TcmSetIrqEnabled(tcm, TRUE);
                    if (dev != NULL && dev->AttnIrqActive) {
                        (VOID)TcmSpiEnsureGpio162TargetApps(&tcm->Spi);
                    }
                    TchRegistryPublishDiagAsync(tcm);
                } else {
                    suspendedHandled = FALSE;
                    InterlockedExchange(&tcm->NeedResumeReinit, 0);
                    InterlockedExchange(&tcm->EsdResetPending, 0);
                    TcmSetIrqEnabled(tcm, TRUE);
                }
                lastTouch100ns = TcmQueryTime100nsPrecise();
                if (dev != NULL) {
                    dev->ReportContext.LastValidTouch100ns = lastTouch100ns;
                }
            }
        }

        /* Deferred ESD / consecutive-SPI-fail recovery offloaded from passive OnInterruptIsr (S1) */
        {
            LONG esdReq = InterlockedCompareExchange(&tcm->EsdResetPending, 0, 0);
            if (esdReq != 0 && tcm->Proto != TOUCH_PROTO_NONE) {
                TcmSetIrqEnabled(tcm, FALSE);
                if (tcm->BusLock != NULL) WdfWaitLockAcquire(tcm->BusLock, NULL);
                if (InterlockedCompareExchange(&tcm->Stopping, 0, 0) == 0 &&
                    InterlockedCompareExchange(&tcm->DeviceSuspended, 0, 0) == 0 &&
                    InterlockedCompareExchange(&tcm->DisplayOff, 0, 0) == 0) {
                    if (esdReq >= 2) {
                        TcmHardwareReset(&tcm->Spi);
                        tcm->TcmSeq = 0U;
                        if (InterlockedCompareExchange(&tcm->Stopping, 0, 0) == 0 &&
                            InterlockedCompareExchange(&tcm->DeviceSuspended, 0, 0) == 0 &&
                            ProbeSynapticsTcmV2(tcm)) {
                            if (tcm->Spi.BusMode == SPI_BUS_TLMM_GPIO_SLOW) {
                                tcm->Spi.GpioDelayUs   = 1U;
                                tcm->Spi.GpioSlowClock = FALSE;
                                tcm->Spi.BusMode       = SPI_BUS_TLMM_GPIO_FAST;
                            }
                        }
                    } else {
                        TcmV2ReconfigureActive(tcm, TRUE);
                    }
                    InterlockedExchange(&tcm->EsdResetPending, 0);
                    TchRegistryPublishDiagAsync(tcm);
                }
                if (tcm->BusLock != NULL) WdfWaitLockRelease(tcm->BusLock);
                TcmSetIrqEnabled(tcm, TRUE);
            }
        }

        if (dev != NULL && dev->IrqDriverDisabled) {
            TcmSetIrqEnabled(tcm, TRUE);
        }

        /* <1 ms live IOCTL tuning apply from \\.\Np05jTouch */
        if (InterlockedExchange(&tcm->NeedImmediateTuning, 0) != 0) {
            if (tcm->Proto == TOUCH_PROTO_TCM_V2) {
                if (tcm->BusLock != NULL) WdfWaitLockAcquire(tcm->BusLock, NULL);
                TcmApplyBusTuningLocked(tcm);
                ApplyZteVendorTouchTuning(tcm);
                if (tcm->BusLock != NULL) WdfWaitLockRelease(tcm->BusLock);
                TchRegistryPublishDiagAsync(tcm);
            }
        }

        /* On-demand capacitive baseline recalibration (CMD_REZERO 0x27, zte_tpd.ko) */
        if (InterlockedExchange(&tcm->NeedRezero, 0) != 0) {
            if (tcm->Proto == TOUCH_PROTO_TCM_V2) {
                if (tcm->BusLock != NULL) WdfWaitLockAcquire(tcm->BusLock, NULL);
                (VOID)TcmV2Rezero(tcm);
                if (tcm->BusLock != NULL) WdfWaitLockRelease(tcm->BusLock);
                TchRegistryPublishDiagAsync(tcm);
            }
        }

        /* Live AC/DC charger noise-immunity update (DC 0x07) */
        if (InterlockedExchange(&tcm->ChargerStateDirty, 0) != 0) {
            if (tcm->Proto == TOUCH_PROTO_TCM_V2 &&
                InterlockedCompareExchange(&tcm->DisplayOff, 0, 0) == 0) {
                USHORT chgVal = (InterlockedCompareExchange(&tcm->ChargerConnected, 0, 0) != 0) ? 1U : 0U;
                if (tcm->BusLock != NULL) WdfWaitLockAcquire(tcm->BusLock, NULL);
                (VOID)TcmV2SetDynamicConfig(tcm, TCM_DC_ENABLE_CHARGER_CONNECTED, chgVal);
                if (tcm->BusLock != NULL) WdfWaitLockRelease(tcm->BusLock);
            }
        }

        /* Legacy pre-v5 UEFI self-heal ONLY before first proven HW ISR (read-only on UEFI v5) */
        if (dev != NULL && dev->AttnIrqActive && !tcm->RealIrqHealthy) {
            if (TcmSpiEnsureGpio162TargetApps(&tcm->Spi)) {
                TchRegistryPublishDiagAsync(tcm);
            }
        }

        /*
         * Zero-sleep multi-frame ATTN burst drain:
         * When proven HW IRQ is healthy and fired within the last 15 ms, let OnInterruptIsr own
         * ATTN directly with zero worker contention; otherwise service ATTN or stuck-finger guard.
         */
        ULONGLONG nowLoop100ns = TcmQueryTime100nsPrecise();
        BOOLEAN isrFresh = (tcm->RealIrqHealthy &&
                            tcm->LastRealIsrHit100ns != 0ULL &&
                            nowLoop100ns >= tcm->LastRealIsrHit100ns &&
                            (nowLoop100ns - tcm->LastRealIsrHit100ns) < 80000ULL);
        if (!isrFresh && TcmIsAttnAsserted(&tcm->Spi)) {
            if (TcmControllerServiceAttnBurst(tcm, FALSE)) {
                fallbackPollTicks  = 0U;
                fallbackAttempts   = 0U;
                lastTouch100ns     = TcmQueryTime100nsPrecise();
                lastStuckPoll100ns = lastTouch100ns;
            }
        } else if (dev != NULL && dev->ReportContext.Cache.SlotValid != 0U) {
            /* Time-gated 10 ms stuck-finger guard (zero SPI polls during 4.16 ms 240 Hz frames; releases stuck fast-swipe within <=20 ms) */
            ULONGLONG lastActivity = (tcm->LastRealIsrHit100ns > lastTouch100ns)
                ? tcm->LastRealIsrHit100ns : lastTouch100ns;
            if (nowLoop100ns >= lastActivity && (nowLoop100ns - lastActivity) >= 100000ULL &&
                nowLoop100ns >= lastStuckPoll100ns && (nowLoop100ns - lastStuckPoll100ns) >= 100000ULL) {
                lastStuckPoll100ns = nowLoop100ns;
                PollTouchEventOnce(tcm);
            }
        } else {
            if (dev != NULL && dev->ReportContext.TouchFramesSubmitted == 0U &&
                tcm->Proto == TOUCH_PROTO_TCM_V2 && fallbackAttempts < 40U) {
                fallbackPollTicks++;
                if (fallbackPollTicks >= 4U) {
                    fallbackPollTicks = 0U;
                    fallbackAttempts++;
                    PollTouchEventOnce(tcm);
                }
            }
            /* Check Registry ConfigGeneration & live GSI auto-promote every 5 s while idle (or on ISR lift flush) */
            BOOLEAN diagFlushReq = (InterlockedExchange(&tcm->NeedDiagFlush, 0) != 0);
            if (diagFlushReq || (nowLoop100ns - lastRegCheck100ns) >= 50000000ULL) {
                lastRegCheck100ns = nowLoop100ns;
                if (tcm->Proto == TOUCH_PROTO_TCM_V2 && TchRegistryLoadZteTuning(tcm, FALSE)) {
                    if (tcm->BusLock != NULL) WdfWaitLockAcquire(tcm->BusLock, NULL);
                    TcmApplyBusTuningLocked(tcm);
                    ApplyZteVendorTouchTuning(tcm);
                    if (tcm->BusLock != NULL) WdfWaitLockRelease(tcm->BusLock);
                    diagFlushReq = TRUE;
                }
                /* If boot deferred GSI due to missing SID 0x00B6 SMR (0x0D), auto-promote once qciommu8750 loads */
                {
                    TCM_TUNING_CONFIG promoSnap;
                    TcmSnapshotTuningConfig(tcm, &promoSnap);
                    if (tcm->Proto == TOUCH_PROTO_TCM_V2 &&
                        promoSnap.EnableHwOffload != 0U &&
                        tcm->Spi.BusMode != SPI_BUS_GENI_GSI_DMA &&
                        tcm->Spi.DiagGsiFallbackReason == 0x0DU &&
                        TcmSpiIsQup1SmmuReady(&tcm->Spi)) {
                    if (tcm->BusLock != NULL) WdfWaitLockAcquire(tcm->BusLock, NULL);
                    tcm->Spi.EnableHwOffload       = 1U;
                    tcm->Spi.ForceGpioSpi          = FALSE;
                    tcm->Spi.DiagGsiFallbackReason = 0U;
                    tcm->Spi.DiagGsiProbeXferUs    = 0U;
                    if (TcmSpiBusInit(&tcm->Spi, 0) && tcm->Spi.BusMode == SPI_BUS_GENI_GSI_DMA) {
                        USHORT rbRate = 0U;
                        if (TcmV2GetDynamicConfig(tcm, ZTE_DC_TP_REPORT_RATE, &rbRate)) {
                            TcmCalibrateAndStepUpGsiClock(tcm);
                        } else {
                            TcmSpiGsiTeardown(&tcm->Spi);
                            tcm->Spi.DiagGsiFallbackReason = 0x0EU;
                            tcm->Spi.ForceGpioSpi          = TRUE;
                            tcm->Spi.GpioDelayUs           = 1U;
                            tcm->Spi.GpioSlowClock         = FALSE;
                            (VOID)TcmSpiBusInit(&tcm->Spi, 0);
                            tcm->Spi.BusMode               = SPI_BUS_TLMM_GPIO_FAST;
                        }
                    } else {
                        tcm->Spi.ForceGpioSpi  = TRUE;
                        tcm->Spi.GpioDelayUs   = 1U;
                        tcm->Spi.GpioSlowClock = FALSE;
                        (VOID)TcmSpiBusInit(&tcm->Spi, 0);
                        tcm->Spi.BusMode       = SPI_BUS_TLMM_GPIO_FAST;
                    }
                    if (tcm->BusLock != NULL) WdfWaitLockRelease(tcm->BusLock);
                    diagFlushReq = TRUE;
                    }
                }
                if (diagFlushReq) {
                    tcm->LastDiagPublish100ns = nowLoop100ns;
                    TchRegistryPublishDiagAsync(tcm);
                }
            }
        }

        /*
         * Compute next wait:
         *   - When hardware GPIO162 ISR is PROVEN healthy (DiagRealIsrHits > 0 and worker is not
         *     catching missed ATTNs):
         *       * Active touch: 25 ms stuck-finger watchdog ONLY (OnInterruptIsr drives 240 Hz directly)
         *       * Idle (no contacts): INFINITE wait on {StopEvent, PollTimerEvent} -> ZERO timer wakes!
         *   - Otherwise self-heal immediately into phase-locked 240 Hz active EX_TIMER + fast
         *     2/4/8 ms single-MMIO-read idle watch (eliminates 78-82 Hz cap and 500 ms wake lag).
         */
        LONGLONG wait100ns;
        ULONGLONG nowForSched = TcmQueryTime100nsPrecise();
        BOOLEAN activeNow = (dev != NULL && dev->ReportContext.Cache.SlotValid != 0U);
        BOOLEAN realIrqHealthy = (dev != NULL &&
                                  dev->AttnIrqActive &&
                                  tcm->DiagRealIsrHits > 0U &&
                                  tcm->ConsecutiveWorkerAttnMisses < 2U);
        tcm->RealIrqHealthy   = realIrqHealthy;
        tcm->DiagActivePollUs = realIrqHealthy ? 0U : ((tcm->PollTimer != NULL) ? 400U : 2000U);

        if (realIrqHealthy && !activeNow) {
            /* Pure HW IRQ idle: ZERO timer wakes per second! Wakes only on StopEvent/PollTimerEvent. */
            if (tcm->PollTimer != NULL) {
                (VOID)ExCancelTimer(tcm->PollTimer, NULL);
            }
            KeClearEvent(&tcm->PollTimerEvent);
            if (InterlockedCompareExchange(&tcm->Stopping, 0, 0) != 0) {
                break;
            }
            if (InterlockedCompareExchange(&tcm->DeviceSuspended, 0, 0) != 0 ||
                InterlockedCompareExchange(&tcm->DisplayOff, 0, 0) != 0 ||
                InterlockedCompareExchange(&tcm->NeedResumeReinit, 0, 0) != 0 ||
                InterlockedCompareExchange(&tcm->EsdResetPending, 0, 0) != 0 ||
                InterlockedCompareExchange(&tcm->NeedImmediateTuning, 0, 0) != 0 ||
                InterlockedCompareExchange(&tcm->NeedRezero, 0, 0) != 0 ||
                InterlockedCompareExchange(&tcm->ChargerStateDirty, 0, 0) != 0 ||
                InterlockedCompareExchange(&tcm->NeedDiagFlush, 0, 0) != 0 ||
                (dev != NULL && dev->ReportContext.Cache.SlotValid != 0U)) {
                continue;
            }
            PVOID waitObjs[2] = { &tcm->StopEvent, &tcm->PollTimerEvent };
            NTSTATUS st = KeWaitForMultipleObjects(2, waitObjs, WaitAny, Executive, KernelMode, FALSE, NULL, NULL);
            if (st == STATUS_WAIT_0) {
                break;
            }
            continue;
        }

        TCM_TUNING_CONFIG schedSnap;
        TcmSnapshotTuningConfig(tcm, &schedSnap);
        if (realIrqHealthy) {
            wait100ns = -100000LL; /* Proven HW IRQ active: 10 ms stuck-finger watchdog only */
        } else if (activeNow) {
            BOOLEAN is240Hz   = (schedSnap.GameMode != 0U || schedSnap.ReportRateMode == 2U);
            ULONGLONG defPer  = is240Hz ? 41667ULL : 55556ULL;
            ULONGLONG minPer  = is240Hz ? 30000ULL : 42000ULL;
            ULONGLONG maxPer  = is240Hz ? 46000ULL : 62000ULL;
            ULONGLONG period  = (tcm->EmaAttnPeriod100ns >= minPer && tcm->EmaAttnPeriod100ns <= maxPer)
                ? tcm->EmaAttnPeriod100ns
                : defPer;
            ULONGLONG lead    = 3000ULL; /* Wake 300 us before next ATTN edge */
            ULONGLONG nextWake = tcm->LastAttnHit100ns + ((period > lead) ? (period - lead) : period);
            if (nextWake > nowForSched) {
                ULONGLONG delta = nextWake - nowForSched;
                ULONGLONG maxDelta = (period > lead) ? (period - lead) : 38000ULL;
                if (delta < 3000ULL)    delta = 3000ULL;
                if (delta > maxDelta)   delta = maxDelta;
                wait100ns = -(LONGLONG)delta;
            } else {
                wait100ns = -4000LL; /* 400 us fine catch-up when ATTN is due right now */
            }
        } else {
            ULONGLONG idle100ns = (nowForSched >= lastTouch100ns) ? (nowForSched - lastTouch100ns) : 0ULL;
            if (schedSnap.GameMode != 0U || idle100ns < 20000000ULL) {
                wait100ns = -20000LL; /* 2.0 ms (<2 ms instant touchdown for 2 s after lift / GameMode) */
            } else if (idle100ns < 100000000ULL) {
                wait100ns = -40000LL; /* 4.0 ms (2..10 s idle: instant tap wake, <0.01% CPU) */
            } else {
                wait100ns = -80000LL; /* 8.0 ms (>10 s idle: <8 ms tap wake, ultra-low power) */
            }
        }

        if (WaitPollIntervalOrStop(tcm, wait100ns)) {
            break;
        }
    }

    if (tcm->BusLock != NULL) WdfWaitLockAcquire(tcm->BusLock, NULL);
    if (dev != NULL) {
        (VOID)ReportReleaseAllContacts(&dev->ReportContext, TcmQueryTime100nsPrecise());
    }
    if (tcm->BusLock != NULL) WdfWaitLockRelease(tcm->BusLock);

    KeSetEvent(&tcm->SuspendedAckEvent, IO_NO_INCREMENT, FALSE);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

NTSTATUS
TcmControllerStartWorker(
    _Inout_ PTCM_CONTROLLER_CONTEXT Tcm
    )
{
    /* KEVENTs are initialized once in OnDeviceAdd; only reset state here (never clobber WaitListHead) */
    KeClearEvent(&Tcm->StopEvent);
    KeClearEvent(&Tcm->PollTimerEvent);
    KeClearEvent(&Tcm->SuspendEvent);
    KeClearEvent(&Tcm->SuspendedAckEvent);

    Tcm->Stopping         = 0;
    Tcm->ProbeActive      = 1;
    Tcm->DeviceSuspended  = 0;
    Tcm->NeedResumeReinit = 0;
    Tcm->EsdResetPending  = 0;

    if (Tcm->PollTimer == NULL) {
        Tcm->PollTimer = ExAllocateTimer(
            TcmPollTimerCallback,
            Tcm,
            EX_TIMER_HIGH_RESOLUTION | EX_TIMER_NO_WAKE);
    }

    if (Tcm->Spi.GeniBase == NULL && Tcm->Spi.TlmmSpiBase == NULL) {
        return STATUS_DEVICE_CONFIGURATION_ERROR;
    }

    HANDLE threadHandle = NULL;
    NTSTATUS status = PsCreateSystemThread(
        &threadHandle,
        THREAD_ALL_ACCESS,
        NULL,
        NULL,
        NULL,
        TouchWorkerThreadProc,
        Tcm);

    if (NT_SUCCESS(status) && threadHandle != NULL) {
        (VOID)ObReferenceObjectByHandle(
            threadHandle,
            SYNCHRONIZE,
            *PsThreadType,
            KernelMode,
            (PVOID *)&Tcm->WorkerThread,
            NULL);
        ZwClose(threadHandle);
    }

    return status;
}

VOID
TcmControllerStopWorker(
    _Inout_ PTCM_CONTROLLER_CONTEXT Tcm
    )
{
    InterlockedExchange(&Tcm->Stopping, 1);
    KeSetEvent(&Tcm->StopEvent, IO_NO_INCREMENT, FALSE);

    if (Tcm->WorkerThread != NULL) {
        KeWaitForSingleObject(Tcm->WorkerThread, Executive, KernelMode, FALSE, NULL);
        ObDereferenceObject(Tcm->WorkerThread);
        Tcm->WorkerThread = NULL;
    }

    if (Tcm->PollTimer != NULL) {
        (VOID)ExDeleteTimer(Tcm->PollTimer, TRUE, TRUE, NULL);
        Tcm->PollTimer = NULL;
    }
}

VOID
TcmControllerEnterStandby(
    _Inout_ PTCM_CONTROLLER_CONTEXT Tcm,
    _In_ BOOLEAN IsFinalShutdown
    )
{
    /* Disable GPIO162 ATTN IRQ BEFORE acquiring BusLock or tearing down GSI (S1/S5) */
    TcmSetIrqEnabled(Tcm, FALSE);

    KeClearEvent(&Tcm->SuspendedAckEvent);
    if (IsFinalShutdown) {
        /* S5 / D3Final: terminate worker fast without blocking SPI transactions or unbounded waits */
        InterlockedExchange(&Tcm->Stopping, 1);
    }
    InterlockedExchange(&Tcm->DeviceSuspended, 1);
    KeSetEvent(&Tcm->SuspendEvent, IO_NO_INCREMENT, FALSE);
    if (IsFinalShutdown) {
        KeSetEvent(&Tcm->StopEvent, IO_NO_INCREMENT, FALSE);
    }
    if (Tcm->PollTimer != NULL) {
        (VOID)ExCancelTimer(Tcm->PollTimer, NULL);
    }
    KeSetEvent(&Tcm->PollTimerEvent, IO_NO_INCREMENT, FALSE);

    /* Bounded wait for worker to enter standby/exit — NEVER infinite NULL wait in D0Exit! */
    if (Tcm->WorkerThread != NULL) {
        LARGE_INTEGER waitTo;
        waitTo.QuadPart = IsFinalShutdown ? -1500000LL : -5000000LL; /* 150 ms S5 / 500 ms D3 */
        PVOID waitObjs[2] = { &Tcm->SuspendedAckEvent, Tcm->WorkerThread };
        (VOID)KeWaitForMultipleObjects(2, waitObjs, WaitAny, Executive, KernelMode, FALSE, &waitTo, NULL);
    }

    /* Bounded BusLock drain; only touch GPII0 MMIO if GSI DMA was actually active */
    if (Tcm->Spi.GsiActive) {
        LONGLONG lockTo = WDF_REL_TIMEOUT_IN_MS(IsFinalShutdown ? 150 : 500);
        BOOLEAN gotLock = FALSE;
        if (Tcm->BusLock != NULL) {
            gotLock = (WdfWaitLockAcquire(Tcm->BusLock, &lockTo) == STATUS_SUCCESS) ? TRUE : FALSE;
        }
        if (gotLock || Tcm->BusLock == NULL) {
            if (Tcm->Spi.GsiActive) {
                TcmSpiGsiTeardown(&Tcm->Spi);
            }
            if (gotLock) {
                WdfWaitLockRelease(Tcm->BusLock);
            }
        }
    }
}

VOID
TcmControllerWakeFromStandby(
    _Inout_ PTCM_CONTROLLER_CONTEXT Tcm,
    _In_ BOOLEAN RequireReinit
    )
{
    KeClearEvent(&Tcm->SuspendedAckEvent);
    KeClearEvent(&Tcm->SuspendEvent);
    if (RequireReinit) {
        /* Set NeedResumeReinit BEFORE clearing DeviceSuspended so ISR never races resume reset */
        InterlockedExchange(&Tcm->NeedResumeReinit, 1);
    }
    Tcm->Spi.GsiTlmmVerified = FALSE;
    InterlockedExchange(&Tcm->DeviceSuspended, 0);
    KeSetEvent(&Tcm->PollTimerEvent, IO_MOUSE_INCREMENT, FALSE);
}

VOID
TcmControllerNotifyDisplayState(
    _Inout_ PTCM_CONTROLLER_CONTEXT Tcm,
    _In_ BOOLEAN IsDisplayOff
    )
{
    if (Tcm == NULL) return;
    InterlockedExchange(&Tcm->DisplayOff, IsDisplayOff ? 1 : 0);
    KeSetEvent(&Tcm->PollTimerEvent, IO_NO_INCREMENT, FALSE);
}

VOID
TcmControllerNotifyChargerState(
    _Inout_ PTCM_CONTROLLER_CONTEXT Tcm,
    _In_ BOOLEAN IsAcConnected
    )
{
    if (Tcm == NULL) return;
    LONG connected = IsAcConnected ? 1 : 0;
    if (InterlockedExchange(&Tcm->ChargerConnected, connected) != connected) {
        InterlockedExchange(&Tcm->ChargerStateDirty, 1);
        KeSetEvent(&Tcm->PollTimerEvent, IO_NO_INCREMENT, FALSE);
    }
}

VOID
TcmControllerTriggerImmediateTuning(
    _Inout_ PTCM_CONTROLLER_CONTEXT Tcm
    )
{
    if (Tcm == NULL) return;
    InterlockedExchange(&Tcm->NeedImmediateTuning, 1);
    KeSetEvent(&Tcm->PollTimerEvent, IO_NO_INCREMENT, FALSE);
}

VOID
TcmControllerTriggerRezero(
    _Inout_ PTCM_CONTROLLER_CONTEXT Tcm
    )
{
    if (Tcm == NULL) return;
    InterlockedExchange(&Tcm->NeedRezero, 1);
    KeSetEvent(&Tcm->PollTimerEvent, IO_NO_INCREMENT, FALSE);
}

#endif /* !NP05J_HOST_TEST */
