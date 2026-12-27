/*
 * Host-side ASan/UBSan unit test suite for NP05J SynapticsTcmSpi v4.1.0.0
 * (QUPv3_1 GSI DMA HWOffload TREs + WOA-Project/SynapticsTouch HID + Synaptics TCM v2 + ZTE tuning)
 */

#define NP05J_HOST_TEST 1

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Minimal Windows kernel typedef shim for host C11 testing */
typedef uint8_t  UCHAR, *PUCHAR;
typedef uint8_t  BOOLEAN;
typedef uint16_t USHORT, *PUSHORT;
typedef uint32_t ULONG, *PULONG, UINT32, *PUINT32;
typedef int32_t  INT32;
typedef uint64_t ULONGLONG;
typedef size_t   SIZE_T;
typedef void     VOID, *PVOID;

#define TRUE  1
#define FALSE 0
#define _In_
#define _Out_
#define _Inout_
#define _In_opt_
#define _In_reads_(x)
#define _In_reads_bytes_(x)
#define _In_reads_bytes_opt_(x)
#define _In_reads_opt_(x)
#define _Out_writes_bytes_(x)
#define _Out_writes_opt_(x)
#define _Inout_updates_bytes_(x)

#define RtlZeroMemory(p, n)     memset((p), 0, (n))
#define RtlCopyMemory(d, s, n)  memcpy((d), (s), (n))

#include "../include/tcm/tcm_v2.h"

/* Compile pure units directly into host test binary */
#include "../src/resolutions.c"
#include "../src/hid.c"
#include "../src/report.c"
#include "../src/tcm/tcm_spi.c"
#include "../src/tcm/tcm_v2.c"

static void test_tcm_v2_crc_and_framing(void)
{
    UCHAR seq = 0;
    UCHAR pkt[64];

    /* 1. Zero-payload IDENTIFY (0x02) -> 4 bytes, seq toggles 0 -> 1 */
    ULONG len = TcmV2BuildPacketEx(TRUE, &seq, TCM_CMD_IDENTIFY, NULL, 0, FALSE, pkt, sizeof(pkt));
    assert(len == 4U);
    assert(seq == 1U);
    assert(pkt[0] == TCM_CMD_IDENTIFY && pkt[1] == 0 && pkt[2] == 0);
    assert(((pkt[3] >> 6) & 1U) == 1U);
    assert(TcmV2VerifyHeaderEx(TRUE, seq, pkt, TRUE));
    assert(!TcmV2VerifyHeaderEx(TRUE, 0U, pkt, TRUE));  /* wrong seq rejected */
    assert(TcmV2VerifyHeaderEx(TRUE, 0U, pkt, FALSE));  /* CheckSeq=FALSE accepts valid CRC6 */

    /* Retry MUST preserve seq bit */
    UCHAR pktRetry[64];
    ULONG lenRetry = TcmV2BuildPacketEx(TRUE, &seq, TCM_CMD_IDENTIFY, NULL, 0, TRUE, pktRetry, sizeof(pktRetry));
    assert(lenRetry == 4U && seq == 1U);
    assert(memcmp(pkt, pktRetry, 4) == 0);

    /* Corrupt CRC6 bit -> rejected */
    pkt[3] ^= 0x01U;
    assert(!TcmV2VerifyHeaderEx(TRUE, seq, pkt, FALSE));

    /* All-0x00 and All-0xFF floating bus rejected */
    UCHAR z4[4] = {0, 0, 0, 0};
    UCHAR f4[4] = {0xFF, 0xFF, 0xFF, 0xFF};
    assert(!TcmV2VerifyHeaderEx(TRUE, 0, z4, FALSE));
    assert(!TcmV2VerifyHeaderEx(TRUE, 0, f4, FALSE));

    /* 2. Payload command SET_DYNAMIC_CONFIG (0x24): [0xFA, 0x22, 0x02] -> 4 + 3 + 2 = 9 bytes */
    USHORT packed = TcmEncodeZtePackedTuning(2, 2, 2);
    assert(packed == 0x0222U);
    assert(TcmEncodeZtePackedTuning(9, 9, 9) == 0x0444U);

    UCHAR payload[3] = { ZTE_DC_TUNING_PACKED, (UCHAR)(packed & 0xFFU), (UCHAR)(packed >> 8) };
    len = TcmV2BuildPacketEx(TRUE, &seq, TCM_CMD_SET_DYNAMIC_CONFIG, payload, 3, FALSE, pkt, sizeof(pkt));
    assert(len == 9U);
    assert(seq == 0U);
    assert(TcmV2VerifyHeaderEx(TRUE, seq, pkt, TRUE));
    USHORT expectCrc = TcmCalcCrc16(pkt, 7U);
    USHORT wireCrc   = (USHORT)(((USHORT)pkt[7] << 8) | pkt[8]);
    assert(wireCrc == expectCrc);

    /* 3. Non-CRC mode uses 0x5A marker */
    len = TcmV2BuildPacketEx(FALSE, &seq, TCM_CMD_IDENTIFY, NULL, 0, FALSE, pkt, sizeof(pkt));
    assert(len == 4U && pkt[3] == TCM_V2_MESSAGE_MARKER);
    assert(TcmV2VerifyHeaderEx(FALSE, seq, pkt, TRUE));

    printf("[PASS] test_tcm_v2_crc_and_framing\n");
}

static void test_hid_descriptor_patching_and_thqa(void)
{
    assert(sizeof(HID_TOUCH_FINGER) == 6U);
    assert(sizeof(HID_TOUCH_REPORT) == 63U);
    assert(sizeof(HID_INPUT_REPORT) == 64U);
    assert(sizeof(PTP_DEVICE_CAPS_FEATURE_REPORT) == 2U);
    assert(sizeof(PTP_DEVICE_HQA_CERTIFICATION_REPORT) == 257U);

    /* Verify full 256-byte THQA blob is populated (fixes WOA-Project comma-operator bug) */
    ULONG nonZero = 0;
    for (ULONG i = 0; i < 256U; i++) {
        if (gWinTouchThqaBlob[i] != 0U) nonZero++;
    }
    assert(nonZero > 240U);
    assert(gWinTouchThqaBlob[0] == 0xFCU && gWinTouchThqaBlob[255] == 0xC2U);

    /* Patch descriptor with NP05J native 10x sub-pixel defaults: 23999x15039 (zte_tpd.ko), 19500x12220 (10um) */
    TOUCH_SCREEN_PROPERTIES props;
    TchInitDefaultScreenProperties(&props);

    UCHAR *buf = (UCHAR *)malloc(gdwcbReportDescriptor);
    assert(buf != NULL);
    memcpy(buf, gReportDescriptor, gdwcbReportDescriptor);
    TchPatchHidReportDescriptor(buf, gdwcbReportDescriptor, &props);

    ULONG logXHits = 0, logYHits = 0, physXHits = 0, physYHits = 0;
    for (ULONG i = 0; i <= gdwcbReportDescriptor - 3U; i++) {
        /* No unpatched sentinels should remain */
        if (buf[i] == LOGICAL_MAXIMUM_2 || buf[i] == PHYSICAL_MAXIMUM_2) {
            assert(!(buf[i + 1] == 0xFEU && buf[i + 2] == 0xFEU));
            assert(!(buf[i + 1] == 0xFDU && buf[i + 2] == 0xFDU));
        }
        if (buf[i] == LOGICAL_MAXIMUM_2) {
            USHORT v = (USHORT)(buf[i + 1] | ((USHORT)buf[i + 2] << 8));
            if (v == 23999U) logXHits++;
            if (v == 15039U) logYHits++;
        } else if (buf[i] == PHYSICAL_MAXIMUM_2) {
            USHORT v = (USHORT)(buf[i + 1] | ((USHORT)buf[i + 2] << 8));
            if (v == 19500U) physXHits++;
            if (v == 12220U) physYHits++;
        }
    }
    assert(logXHits  == 10U);
    assert(logYHits  == 10U);
    assert(physXHits == 10U);
    assert(physYHits == 10U);

    free(buf);
    printf("[PASS] test_hid_descriptor_patching_and_thqa (desc=%u B, 10x patched 23999x15039)\n", gdwcbReportDescriptor);
}

static void test_coordinate_translations(void)
{
    TOUCH_SCREEN_PROPERTIES props;
    TchInitDefaultScreenProperties(&props);

    /* 1. Direct landscape 23999x15039 (10x sub-pixel) */
    TchUpdateSensorBounds(&props, 23999U, 15039U);
    USHORT x = 12000U, y = 7520U;
    TchTranslateToDisplayCoordinates(&x, &y, &props);
    assert(x == 12000U && y == 7520U);

    /* 2. Auto native S3930TB0A0 portrait sensor 15039x23999 -> lossless 90 deg CCW landscape 23999x15039 */
    TchUpdateSensorBounds(&props, 15039U, 23999U);
    x = 0U; y = 0U;
    TchTranslateToDisplayCoordinates(&x, &y, &props);
    assert(x == 0U && y == 15039U);

    x = 15039U; y = 23999U;
    TchTranslateToDisplayCoordinates(&x, &y, &props);
    assert(x == 23999U && y == 0U);

    /* Sub-pixel preservation: (1234, 5678) -> lossless (5678, 15039 - 1234 = 13805) */
    x = 1234U; y = 5678U;
    TchTranslateToDisplayCoordinates(&x, &y, &props);
    assert(x == 5678U && y == 13805U);

    /* 3. Explicit 180 deg rotation */
    TchUpdateSensorBounds(&props, 23999U, 15039U);
    props.TouchAxisMode = TOUCH_AXIS_MODE_ROT180;
    x = 1000U; y = 2000U;
    TchTranslateToDisplayCoordinates(&x, &y, &props);
    assert(x == 22999U && y == 13039U);

    /* 4. WOA-Project/SynapticsTouch SCREENPROPERTIES override (Swap + InvertX) */
    TchInitDefaultScreenProperties(&props);
    TchUpdateSensorBounds(&props, 15039U, 23999U);
    props.HasRegistryAxisOverride = 1U;
    props.TouchSwapAxes           = 1U;
    props.TouchInvertXAxis        = 1U;
    x = 15039U; y = 0U;
    TchTranslateToDisplayCoordinates(&x, &y, &props);
    assert(x == 23999U && y == 15039U);

    printf("[PASS] test_coordinate_translations (lossless 10x sub-pixel 15039x23999 -> 23999x15039)\n");
}

static void test_tcm_parser_and_10finger_zte_jitter_and_palm(void)
{
    REPORT_CONTEXT rep;
    memset(&rep, 0, sizeof(rep));
    TchInitDefaultScreenProperties(&rep.Props);
    TchUpdateSensorBounds(&rep.Props, 23999U, 15039U);

    /* Build a wire payload matching gNp05jCustomTouchFormat[15] with 10 simultaneous fingers */
    UCHAR payload[2 + 6 * 10];
    payload[0] = 0x00U; /* gesture_id */
    payload[1] = 10U;   /* num_active = 10 */
    for (UCHAR i = 0; i < 10U; i++) {
        USHORT fx = (USHORT)(1000U + i * 2000U);
        USHORT fy = (USHORT)(1500U + i * 1000U);
        payload[2 + i * 6 + 0] = i;
        payload[2 + i * 6 + 1] = TCM_CLASS_FINGER;
        payload[2 + i * 6 + 2] = (UCHAR)(fx & 0xFFU);
        payload[2 + i * 6 + 3] = (UCHAR)(fx >> 8);
        payload[2 + i * 6 + 4] = (UCHAR)(fy & 0xFFU);
        payload[2 + i * 6 + 5] = (UCHAR)(fy >> 8);
    }

    DETECTED_OBJECTS objs;
    TcmParseTouchReportToObjects(gNp05jCustomTouchFormat, sizeof(gNp05jCustomTouchFormat),
                                 payload, sizeof(payload), &objs);

    HID_INPUT_REPORT hid;
    ULONGLONG t0 = 10000000ULL; /* 1.0 s in 100ns units */
    assert(ReportBuildParallelTouchReport(&rep, &objs, t0, 1U, &hid));
    assert(hid.ReportID == REPORTID_FINGER);
    assert(hid.TouchReport.ContactCount == 10U);
    assert(hid.TouchReport.ScanTime == (USHORT)((t0 / 1000ULL) & 0xFFFFU));
    for (UCHAR i = 0; i < 10U; i++) {
        assert(hid.TouchReport.Contacts[i].ContactID == i);
        assert(hid.TouchReport.Contacts[i].Confidence == 1U);
        assert(hid.TouchReport.Contacts[i].TipSwitch == 1U);
        assert(hid.TouchReport.Contacts[i].X == (USHORT)(1000U + i * 2000U));
        assert(hid.TouchReport.Contacts[i].Y == (USHORT)(1500U + i * 1000U));
    }

    /* ZTE two-stage jitter check in native 10x sensor units (dtbo_35 zte,tp_jitter_check = 1, timer = 80 ms):
     *   - At t0 + 79 ms (<= 80 ms), 3 sub-pixel units (0.3 px) wobble on finger 0 MUST be anchored to 1000,1500 */
    objs.Positions[0].X = 1003U;
    objs.Positions[0].Y = 1502U;
    assert(ReportBuildParallelTouchReport(&rep, &objs, t0 + 790000ULL, 1U, &hid));
    assert(hid.TouchReport.Contacts[0].X == 1000U && hid.TouchReport.Contacts[0].Y == 1500U);

    /*   - At t0 + 81 ms (> 80 ms), 1 unit (0.1 px) stays anchored, 2 units (0.2 px) unlocks permanently */
    objs.Positions[0].X = 1001U;
    objs.Positions[0].Y = 1501U;
    assert(ReportBuildParallelTouchReport(&rep, &objs, t0 + 810000ULL, 1U, &hid));
    assert(hid.TouchReport.Contacts[0].X == 1000U && hid.TouchReport.Contacts[0].Y == 1500U);

    objs.Positions[0].X = 1002U;
    objs.Positions[0].Y = 1500U;
    assert(ReportBuildParallelTouchReport(&rep, &objs, t0 + 900000ULL, 1U, &hid));
    assert(hid.TouchReport.Contacts[0].X == 1002U && hid.TouchReport.Contacts[0].Y == 1500U);

    /*   - Once unlocked, 1 sub-pixel unit (0.1 px) move is reported 1:1 with zero drag latency */
    objs.Positions[0].X = 1003U;
    assert(ReportBuildParallelTouchReport(&rep, &objs, t0 + 1700000ULL, 1U, &hid));
    assert(hid.TouchReport.Contacts[0].X == 1003U);

    /* Palm rejection on slot 1: Confidence=0, TipSwitch=0; latched even if chip flickers back to Finger */
    objs.States[1] = OBJECT_STATE_PALM_REJECTED;
    assert(ReportBuildParallelTouchReport(&rep, &objs, t0 + 1800000ULL, 1U, &hid));
    assert(hid.TouchReport.Contacts[1].ContactID == 1U);
    assert(hid.TouchReport.Contacts[1].Confidence == 0U);
    assert(hid.TouchReport.Contacts[1].TipSwitch == 0U);
    assert(rep.PalmRejectCount == 1U);

    /* Flicker slot 1 back to FINGER without lifting -> MUST stay suppressed! */
    objs.States[1] = OBJECT_STATE_FINGER_PRESENT_WITH_ACCURATE_POS;
    assert(ReportBuildParallelTouchReport(&rep, &objs, t0 + 1900000ULL, 1U, &hid));
    assert(hid.TouchReport.ContactCount == 9U);
    for (UCHAR i = 0; i < hid.TouchReport.ContactCount; i++) {
        assert(hid.TouchReport.Contacts[i].ContactID != 1U);
    }

    /* Full lift of slot 1 clears palm latch, then new finger down works cleanly */
    objs.States[1] = OBJECT_STATE_NOT_PRESENT;
    assert(ReportBuildParallelTouchReport(&rep, &objs, t0 + 2000000ULL, 1U, &hid));
    objs.States[1] = OBJECT_STATE_FINGER_PRESENT_WITH_ACCURATE_POS;
    objs.Positions[1].X = 500U;
    objs.Positions[1].Y = 600U;
    /* GameMode (EffectiveJitterPx = 0) reports 1:1 immediately */
    assert(ReportBuildParallelTouchReport(&rep, &objs, t0 + 2100000ULL, 0U, &hid));
    assert(hid.TouchReport.ContactCount == 10U);
    assert(hid.TouchReport.Contacts[9].ContactID == 1U);
    assert(hid.TouchReport.Contacts[9].Confidence == 1U && hid.TouchReport.Contacts[9].TipSwitch == 1U);
    assert(hid.TouchReport.Contacts[9].X == 500U && hid.TouchReport.Contacts[9].Y == 600U);

    /* Lift ALL 10 fingers -> emits 10 clean lifts (Confidence=1, TipSwitch=0), next empty frame returns FALSE */
    memset(&objs, 0, sizeof(objs));
    assert(ReportBuildParallelTouchReport(&rep, &objs, t0 + 2200000ULL, 1U, &hid));
    assert(hid.TouchReport.ContactCount == 10U);
    for (UCHAR i = 0; i < 10U; i++) {
        assert(hid.TouchReport.Contacts[i].Confidence == 1U);
        assert(hid.TouchReport.Contacts[i].TipSwitch == 0U);
    }
    assert(!ReportBuildParallelTouchReport(&rep, &objs, t0 + 2300000ULL, 1U, &hid));
    assert(rep.Cache.DownCount == 0 && rep.Cache.SlotValid == 0U);

    printf("[PASS] test_tcm_parser_and_10finger_zte_jitter_and_palm\n");
}

static void test_gsi_spi_tre_encoding(void)
{
    TCM_GSI_TRE tre;

    /* 1. CONFIG0 TRE: Mode 0, 8-bit, csDelay=110 (0x6E @ 10MHz), interWord=0, clkIdx=0, clkDiv=5 */
    TcmGsiBuildConfig0Tre(0U, 8U, 110U, 0U, 0U, 5U, &tre);
    assert(tre.Dword[0] == 0x03000004U);
    assert(tre.Dword[1] == 0x00006E00U);
    assert(tre.Dword[2] == 0x00000005U);
    assert(tre.Dword[3] == 0x00220001U);

    /* CONFIG0 TRE with Mode 3 (CPOL=1, CPHA=1) -> flags = 0x30 -> d0 = 0x03003004 */
    TcmGsiBuildConfig0Tre(3U, 8U, 55U, 0U, 2U, 10U, &tre);
    assert(tre.Dword[0] == 0x03003004U);
    assert(tre.Dword[1] == 0x00003700U);
    assert(tre.Dword[2] == 0x0002000AU);
    assert(tre.Dword[3] == 0x00220001U);

    /* 2. GO TRE: TX_ONLY, RX_ONLY, FULL_DUPLEX (verified vs spi-msm-geni.ko 0x2e04..0x2e68) */
    TcmGsiBuildGoTre(SPI_OPCODE_TX_ONLY, 0U, 24U, 0U, &tre);
    assert(tre.Dword[0] == 0x00000001U && tre.Dword[1] == 0U && tre.Dword[2] == 0U && tre.Dword[3] == 0x00200001U);

    TcmGsiBuildGoTre(SPI_OPCODE_RX_ONLY, 0U, 24U, 0U, &tre);
    assert(tre.Dword[0] == 0x00000002U && tre.Dword[1] == 0U && tre.Dword[2] == 24U && tre.Dword[3] == 0x00200900U);

    TcmGsiBuildGoTre(SPI_OPCODE_FULL_DUPLEX, 0U, 36U, 0U, &tre);
    assert(tre.Dword[0] == 0x00000003U && tre.Dword[1] == 0U && tre.Dword[2] == 36U && tre.Dword[3] == 0x00200801U);

    /* 3. DMA_W_BUFFER TRE: TX (IEOT=1 -> 0x00100200) & RX (IEOT=0 -> 0x00100000) with 64-bit PA */
    TcmGsiBuildDmaTre(0x0000000180002000ULL, 4U, TRUE, &tre);
    assert(tre.Dword[0] == 0x80002000U && tre.Dword[1] == 0x00000001U && tre.Dword[2] == 4U && tre.Dword[3] == 0x00100200U);

    TcmGsiBuildDmaTre(0x0000000090002200ULL, 24U, FALSE, &tre);
    assert(tre.Dword[0] == 0x90002200U && tre.Dword[1] == 0x00000000U && tre.Dword[2] == 24U && tre.Dword[3] == 0x00100000U);

    /* 4. S7 GSI completion matcher: exact SM8750P msm_gpi.h TCE codes (SUCCESS=1, EOT=2, EOB=4) */
    const ULONGLONG txTrePa = 0x80001020ULL;
    const ULONGLONG oldGoPa = 0x80001010ULL;
    const ULONGLONG rxTrePa = 0x80001410ULL;
    assert(GSI_TCE_SUCCESS == 0x01U && GSI_TCE_EOT == 0x02U && GSI_TCE_EOB == 0x04U);
    assert(TcmGsiMatchesTxCompletion(GSI_EVT_XFER_COMPLETION, 0U, 0x02U, txTrePa, txTrePa) == TRUE);
    assert(TcmGsiMatchesTxCompletion(GSI_EVT_XFER_COMPLETION, 0U, 0x04U, txTrePa, txTrePa) == FALSE);
    assert(TcmGsiMatchesTxCompletion(GSI_EVT_XFER_COMPLETION, 0U, 0x01U, txTrePa, txTrePa) == FALSE);
    assert(TcmGsiMatchesTxCompletion(GSI_EVT_XFER_COMPLETION, 0U, 0x04U, oldGoPa, txTrePa) == FALSE);
    assert(TcmGsiMatchesTxCompletion(GSI_EVT_XFER_COMPLETION, 0U, 0x02U, oldGoPa, txTrePa) == FALSE);
    assert(TcmGsiMatchesTxCompletion(GSI_EVT_XFER_COMPLETION, 1U, 0x02U, txTrePa, txTrePa) == FALSE);
    assert(TcmGsiMatchesRxCompletion(GSI_EVT_XFER_COMPLETION, 1U, 0x02U, rxTrePa, rxTrePa) == TRUE);
    assert(TcmGsiMatchesRxCompletion(GSI_EVT_XFER_COMPLETION, 1U, 0x04U, rxTrePa, rxTrePa) == TRUE);
    assert(TcmGsiMatchesRxCompletion(GSI_EVT_XFER_COMPLETION, 1U, 0x01U, rxTrePa, rxTrePa) == TRUE);
    assert(TcmGsiMatchesRxCompletion(GSI_EVT_XFER_COMPLETION, 1U, 0x02U, rxTrePa - 16ULL, rxTrePa) == FALSE);
    assert(TcmGsiMatchesRxCompletion(GSI_EVT_XFER_COMPLETION, 0U, 0x02U, rxTrePa, rxTrePa) == FALSE);

    printf("[PASS] test_gsi_spi_tre_encoding (bit-exact vs spi-msm-geni.ko + S7 EOB/PA filter)\n");
}

static void test_smmu_smr_preflight_matching(void)
{
    /* Valid exact SID 0x00B6 -> CB 6 (TYPE=0) and Bypass (TYPE=1) both pass */
    assert(TcmSmrMatchesSid(0x800000B6U, 0x00000006U, SM8750_QUP1_GPI_SID) == TRUE);
    assert(TcmSmrMatchesSid(0x800000B6U, 0x00010000U, SM8750_QUP1_GPI_SID) == TRUE);
    /* Valid masked SMR covering 0x00B6 (mask=0x0002, id=0x00B4) passes */
    assert(TcmSmrMatchesSid(0x800200B4U, 0x00000007U, SM8750_QUP1_GPI_SID) == TRUE);
    /* Invalid SMR (bit 31 = 0) MUST fail */
    assert(TcmSmrMatchesSid(0x000000B6U, 0x00000006U, SM8750_QUP1_GPI_SID) == FALSE);
    /* FAULT S2CR (TYPE = 2) MUST fail */
    assert(TcmSmrMatchesSid(0x800000B6U, 0x00020006U, SM8750_QUP1_GPI_SID) == FALSE);
    /* Unrelated valid SID (0x00A3, 0x0800) MUST fail for GPI SID, and 0x00A3 MUST pass for SE SID */
    assert(TcmSmrMatchesSid(0x800000A3U, 0x00000006U, SM8750_QUP1_GPI_SID) == FALSE);
    assert(TcmSmrMatchesSid(0x800000A3U, 0x00000006U, SM8750_QUP1_SE_SID) == TRUE);
    assert(TcmSmrMatchesSid(0x80020800U, 0x00000002U, SM8750_QUP1_GPI_SID) == FALSE);
    printf("[PASS] test_smmu_smr_preflight_matching\n");
}

int main(void)
{
    test_tcm_v2_crc_and_framing();
    test_hid_descriptor_patching_and_thqa();
    test_coordinate_translations();
    test_tcm_parser_and_10finger_zte_jitter_and_palm();
    test_gsi_spi_tre_encoding();
    test_smmu_smr_preflight_matching();
    printf("[ALL HOST UNIT TESTS PASSED]\n");
    return 0;
}
