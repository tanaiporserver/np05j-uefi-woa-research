/*
 * test_pmic_soc_stack.c — Host Unit Test Suite for SM8750P Native PMIC/SPMI Stack
 *
 * Covers all 4 native KMDF 1.33 drivers:
 *   1. qcspmi8750     — EE0 write interlock, APID->PPID decode, EE0-preferred lookup, IOCTL bounds
 *   2. qcadc8750      — PMK8550 ADC5-Gen3 SDAM 9-channel table & milli-C / mV conversions
 *   3. qcpmicgpio8750 — Allowlist + EE0 double-guard & masked RMW logic
 *   4. qcpmicapps8750 — PON_PBS reason packing, PON_HLOS key decode & RTC 32-bit LE assembly
 *
 * Build & Run:
 *   gcc -std=c11 -fsanitize=address,undefined -Wall -Wextra -Werror \
 *       -O2 windows-drivers/qcspmi8750/test_pmic_soc_stack.c -o /tmp/test_pmic_soc_stack && /tmp/test_pmic_soc_stack
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "qcspmi8750.h"
#include "../qcadc8750/qcadc8750.h"
#include "../qcpmicgpio8750/qcpmicgpio8750.h"
#include "../qcpmicapps8750/qcpmicapps8750.h"

static int gTestsRun    = 0;
static int gTestsFailed = 0;

#define EXPECT_TRUE(cond) do { \
    gTestsRun++; \
    if (!(cond)) { \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        gTestsFailed++; \
    } \
} while (0)

#define EXPECT_EQ_U32(actual, expected) do { \
    ULONG _a = (ULONG)(actual); \
    ULONG _e = (ULONG)(expected); \
    gTestsRun++; \
    if (_a != _e) { \
        fprintf(stderr, "[FAIL] %s:%d: %s == 0x%x (%u), expected 0x%x (%u)\n", \
                __FILE__, __LINE__, #actual, _a, _a, _e, _e); \
        gTestsFailed++; \
    } \
} while (0)

#define EXPECT_EQ_I32(actual, expected) do { \
    LONG _a = (LONG)(actual); \
    LONG _e = (LONG)(expected); \
    gTestsRun++; \
    if (_a != _e) { \
        fprintf(stderr, "[FAIL] %s:%d: %s == %d, expected %d\n", \
                __FILE__, __LINE__, #actual, _a, _e); \
        gTestsFailed++; \
    } \
} while (0)

#define EXPECT_NEAR_I32(actual, expected, tol) do { \
    LONG _a = (LONG)(actual); \
    LONG _e = (LONG)(expected); \
    LONG _d = (_a >= _e) ? (_a - _e) : (_e - _a); \
    gTestsRun++; \
    if (_d > (LONG)(tol)) { \
        fprintf(stderr, "[FAIL] %s:%d: %s == %d, expected %d +/- %d\n", \
                __FILE__, __LINE__, #actual, _a, _e, (int)(tol)); \
        gTestsFailed++; \
    } \
} while (0)

/* ============================================================================
 * 1. qcspmi8750 Tests
 * ============================================================================ */

static void TestQcSpmi8750(void)
{
    /* 1a. EE0 Write Policy Enforcement */
    ULONG blocked = 0U;
    EXPECT_EQ_I32(QcSpmiEnforceEe0WritePolicy(0U, &blocked), STATUS_SUCCESS);
    EXPECT_EQ_U32(blocked, 0U);

    EXPECT_EQ_I32(QcSpmiEnforceEe0WritePolicy(1U, &blocked), STATUS_ACCESS_DENIED);
    EXPECT_EQ_U32(blocked, 1U);

    EXPECT_EQ_I32(QcSpmiEnforceEe0WritePolicy(2U, &blocked), STATUS_ACCESS_DENIED);
    EXPECT_EQ_U32(blocked, 2U);

    EXPECT_EQ_I32(QcSpmiEnforceEe0WritePolicy(3U, &blocked), STATUS_ACCESS_DENIED);
    EXPECT_EQ_U32(blocked, 3U);

    EXPECT_EQ_I32(QcSpmiEnforceEe0WritePolicy(0xFFFFFFFFU, &blocked), STATUS_ACCESS_DENIED);
    EXPECT_EQ_U32(blocked, 4U);

    /* 1b. APID -> PPID decode: 4-bit SID [19:16], 8-bit PPID [15:8] */
    UCHAR sid = 0xFFU, periph = 0xFFU;
    ULONG ppid = QcSpmiDecodeApidMapEntry(0x00009000U, &sid, &periph);
    EXPECT_EQ_U32(sid, 0U);
    EXPECT_EQ_U32(periph, 0x90U);
    EXPECT_EQ_U32(ppid, 0x090U);
    EXPECT_EQ_U32(QcSpmiEncodePpid(0U, 0x9000U), 0x090U);

    ppid = QcSpmiDecodeApidMapEntry(0x00019000U, &sid, &periph);
    EXPECT_EQ_U32(sid, 1U);
    EXPECT_EQ_U32(periph, 0x90U);
    EXPECT_EQ_U32(ppid, 0x190U);
    EXPECT_EQ_U32(QcSpmiEncodePpid(1U, 0x9044U), 0x190U);

    ppid = QcSpmiDecodeApidMapEntry(0x0007FD00U, &sid, &periph);
    EXPECT_EQ_U32(sid, 7U);
    EXPECT_EQ_U32(periph, 0xFDU);
    EXPECT_EQ_U32(ppid, 0x7FDU);

    /* Upper/lower unrelated bits must be masked cleanly */
    ppid = QcSpmiDecodeApidMapEntry(0xFFF00000U | 0x000FFF00U | 0x000000ABU, &sid, &periph);
    EXPECT_EQ_U32(sid, 15U);
    EXPECT_EQ_U32(periph, 0xFFU);
    EXPECT_EQ_U32(ppid, 0xFFFU);

    /* 1c. EE0-preferred APID resolution across duplicate PPIDs */
    ULONG apidMap[1024];
    ULONG ownerTbl[1024];
    memset(apidMap, 0, sizeof(apidMap));
    memset(ownerTbl, 0xFF, sizeof(ownerTbl));

    /* Duplicate PPID 0x090 (PMK8550 ADC SDAM0): APID 100 owned by EE2, APID 593 owned by EE0 */
    apidMap[100]  = (0U << 16) | (0x90U << 8);
    ownerTbl[100] = 2U;
    apidMap[593]  = (0U << 16) | (0x90U << 8);
    ownerTbl[593] = 0U;

    /* PMIH0108 SID 7 0x3100 (adc5-gen4) owned by EE2 only */
    apidMap[712]  = (7U << 16) | (0x31U << 8);
    ownerTbl[712] = 2U;

    EXPECT_EQ_I32(QcSpmiFindApidInTables(apidMap, ownerTbl, 1024U, 0U, 0x9000U), 593);
    EXPECT_EQ_I32(QcSpmiFindApidInTables(apidMap, ownerTbl, 1024U, 7U, 0x3100U), 712);
    EXPECT_EQ_I32(QcSpmiFindApidInTables(apidMap, ownerTbl, 1024U, 5U, 0x1200U), -1);

    /* 1d. IOCTL Bounds Validation */
    EXPECT_EQ_I32(QcSpmiValidateXferBounds(0U, 0x9000U, 1U,   FALSE, 12U, 1U),   STATUS_SUCCESS);
    EXPECT_EQ_I32(QcSpmiValidateXferBounds(1U, 0x9000U, 256U, FALSE, 12U, 256U), STATUS_SUCCESS);
    EXPECT_EQ_I32(QcSpmiValidateXferBounds(1U, 0x90FCU, 4U,   FALSE, 12U, 4U),   STATUS_SUCCESS);
    EXPECT_EQ_I32(QcSpmiValidateXferBounds(1U, 0x90FCU, 5U,   FALSE, 12U, 5U),   STATUS_INVALID_PARAMETER);
    EXPECT_EQ_I32(QcSpmiValidateXferBounds(1U, 0x9000U, 0U,   FALSE, 12U, 4U),   STATUS_INVALID_PARAMETER);
    EXPECT_EQ_I32(QcSpmiValidateXferBounds(1U, 0x9000U, 257U, FALSE, 12U, 257U), STATUS_INVALID_PARAMETER);
    EXPECT_EQ_I32(QcSpmiValidateXferBounds(1U, 0x10000U, 1U,  FALSE, 12U, 1U),   STATUS_INVALID_PARAMETER);
    EXPECT_EQ_I32(QcSpmiValidateXferBounds(1U, 0x9000U, 4U,   FALSE, 8U,  4U),   STATUS_BUFFER_TOO_SMALL);
    EXPECT_EQ_I32(QcSpmiValidateXferBounds(1U, 0x9000U, 4U,   FALSE, 12U, 3U),   STATUS_BUFFER_TOO_SMALL);
    EXPECT_EQ_I32(QcSpmiValidateXferBounds(1U, 0x9000U, 4U,   TRUE,  16U, 0U),   STATUS_SUCCESS);
    EXPECT_EQ_I32(QcSpmiValidateXferBounds(1U, 0x9000U, 4U,   TRUE,  15U, 0U),   STATUS_BUFFER_TOO_SMALL);

    /* 1e. ABI Constants */
    EXPECT_EQ_U32(IOCTL_QCSPMI_READ,           0x85b5240cU);
    EXPECT_EQ_U32(IOCTL_QCSPMI_WRITE,          0x85b52410U);
    EXPECT_EQ_U32(IOCTL_QCSPMI_EXT_READ,       0x85b52414U);
    EXPECT_EQ_U32(IOCTL_QCSPMI_EXT_WRITE,      0x85b52418U);
    EXPECT_EQ_U32(IOCTL_QCSPMI8750_QUERY_INFO, 0x00226244U);
    EXPECT_EQ_U32(sizeof(QCSPMI8750_INFO),     64U);
}

/* ============================================================================
 * 2. qcadc8750 Tests
 * ============================================================================ */

static void TestQcAdc8750(void)
{
    static const ULONG kExpectedRegIds[QCADC_NUM_CHANNELS] = {
        0x144U, 0x146U, 0x044U, 0x747U, 0x003U, 0x103U, 0x147U, 0x14BU, 0x18EU
    };
    static const char *kExpectedNames[QCADC_NUM_CHANNELS] = {
        "skin_therm", "wlan_therm", "xo_therm", "usb_therm",
        "pmk_die", "pm8550_die", "pa1_therm", "sidekey_therm", "vph_pwr"
    };

    /* 2a. Verify all 9 NP05J channel definitions & lookups */
    EXPECT_EQ_U32(RTL_NUMBER_OF(gQcAdc8750Channels), 9U);
    for (ULONG i = 0U; i < QCADC_NUM_CHANNELS; i++) {
        EXPECT_EQ_U32(gQcAdc8750Channels[i].Index, i);
        EXPECT_EQ_U32(gQcAdc8750Channels[i].FullRegId, kExpectedRegIds[i]);
        EXPECT_EQ_U32(
            (((ULONG)gQcAdc8750Channels[i].TargetSid << 8) | gQcAdc8750Channels[i].Channel),
            kExpectedRegIds[i]);
        EXPECT_TRUE(strcmp(gQcAdc8750Channels[i].ShortName, kExpectedNames[i]) == 0);
        EXPECT_EQ_I32(QcAdcLookupChannelByName(kExpectedNames[i], strlen(kExpectedNames[i])), (LONG)i);
        EXPECT_EQ_I32(QcAdcResolveChannelId(i), (LONG)i);
        EXPECT_EQ_I32(QcAdcResolveByRegId(kExpectedRegIds[i]), (LONG)i);
        EXPECT_EQ_I32(QcAdcResolveChannelId(QCADC_REGID_FLAG | kExpectedRegIds[i]), (LONG)i);
    }

    /* Case-insensitive & DT label lookup */
    EXPECT_EQ_I32(QcAdcLookupChannelByName("SKIN_THERM", 10U), 0);
    EXPECT_EQ_I32(QcAdcLookupChannelByName("pmih010x_usb_therm", 18U), 3);
    EXPECT_EQ_I32(QcAdcLookupChannelByName("PM8550_VPH_PWR", 14U), 8);
    EXPECT_EQ_I32(QcAdcLookupChannelByName("nonexistent", 11U), -1);
    EXPECT_EQ_I32(QcAdcResolveChannelId(0x999U), -1);

    /* 2b. Verify conversion accuracy across ALL 9 channels */
    LONG  phys = 0;
    ULONG uv   = 0U;

    /* 100k NTC channels: indices 0, 1, 2, 3, 6, 7 */
    static const ULONG kNtcChans[6] = { 0U, 1U, 2U, 3U, 6U, 7U };
    for (ULONG k = 0U; k < 6U; k++) {
        ULONG ch = kNtcChans[k];

        /* Code = 8192 -> R = 100,000 Ohm -> exact 25,600 mC */
        EXPECT_TRUE(QcAdc5ScaleChannel(ch, 8192U, &phys, &uv));
        EXPECT_EQ_I32(phys, 25600);
        EXPECT_NEAR_I32((LONG)uv, 937500, 10);

        /* Code = 5509 -> R ~= 50,681 Ohm -> ~40,960 mC */
        EXPECT_TRUE(QcAdc5ScaleChannel(ch, 5509U, &phys, &uv));
        EXPECT_NEAR_I32(phys, 40960, 50);

        /* Code = 12789 -> R ~= 355,744 Ohm -> ~0 mC */
        EXPECT_TRUE(QcAdc5ScaleChannel(ch, 12789U, &phys, &uv));
        EXPECT_NEAR_I32(phys, 0, 50);

        /* Invalid codes must be rejected cleanly */
        EXPECT_TRUE(!QcAdc5ScaleChannel(ch, 0U, &phys, &uv));
        EXPECT_TRUE(!QcAdc5ScaleChannel(ch, 16384U, &phys, &uv));
        EXPECT_TRUE(!QcAdc5ScaleChannel(ch, 0xFFFFU, &phys, &uv));
    }

    /* Monotonicity check on 100k NTC: increasing raw code -> increasing R -> decreasing temp */
    LONG prevTemp = 200000;
    for (USHORT c = 500U; c <= 15500U; c = (USHORT)(c + 500U)) {
        LONG curTemp = 0;
        EXPECT_TRUE(QcAdc5Scale100kMilliC(c, &curTemp));
        EXPECT_TRUE(curTemp <= prevTemp);
        prevTemp = curTemp;
    }

    /* Die temp channels: indices 4 (pmk_die), 5 (pm8550_die) */
    for (ULONG ch = 4U; ch <= 5U; ch++) {
        /* 0 C: uV = 551,500 -> code ~= 8500 */
        EXPECT_TRUE(QcAdc5ScaleChannel(ch, 8500U, &phys, &uv));
        EXPECT_NEAR_I32(phys, 0, 50);

        /* 40 C: uV = 629,300 -> code ~= 9700 */
        EXPECT_TRUE(QcAdc5ScaleChannel(ch, 9700U, &phys, &uv));
        EXPECT_NEAR_I32(phys, 40000, 50);

        /* 100 C: uV = 744,600 -> code ~= 11477 */
        EXPECT_TRUE(QcAdc5ScaleChannel(ch, 11477U, &phys, &uv));
        EXPECT_NEAR_I32(phys, 100000, 50);

        /* Invalid codes rejected */
        EXPECT_TRUE(!QcAdc5ScaleChannel(ch, 0U, &phys, &uv));
        EXPECT_TRUE(!QcAdc5ScaleChannel(ch, 0x8000U, &phys, &uv));
        EXPECT_TRUE(!QcAdc5ScaleChannel(ch, 0xFFFFU, &phys, &uv));
    }

    /* Die temp monotonicity: higher code -> higher voltage -> higher temperature */
    prevTemp = -100000;
    for (USHORT c = 6700U; c <= 13200U; c = (USHORT)(c + 500U)) {
        LONG curTemp = 0;
        EXPECT_TRUE(QcAdc5ScaleDieTempMilliC(c, &curTemp, NULL));
        EXPECT_TRUE(curTemp >= prevTemp);
        prevTemp = curTemp;
    }

    /* VPH_PWR channel: index 8 (0x18E, 1:3 prescaled mV) */
    /* 3800 mV -> code = 3800 * 28900 / 5625 = 19524 */
    EXPECT_TRUE(QcAdc5ScaleChannel(8U, 19524U, &phys, &uv));
    EXPECT_NEAR_I32(phys, 3800, 2);

    /* 4000 mV -> code = 4000 * 28900 / 5625 = 20551 */
    EXPECT_TRUE(QcAdc5ScaleChannel(8U, 20551U, &phys, &uv));
    EXPECT_NEAR_I32(phys, 4000, 2);

    /* 4400 mV -> code = 4400 * 28900 / 5625 = 22606 */
    EXPECT_TRUE(QcAdc5ScaleChannel(8U, 22606U, &phys, &uv));
    EXPECT_NEAR_I32(phys, 4400, 2);

    /* Out-of-bounds VPH_PWR codes rejected */
    EXPECT_TRUE(!QcAdc5ScaleChannel(8U, 0U, &phys, &uv));
    EXPECT_TRUE(!QcAdc5ScaleChannel(8U, 1000U, &phys, &uv));  /* ~194 mV < 2500 mV */
    EXPECT_TRUE(!QcAdc5ScaleChannel(8U, 30000U, &phys, &uv)); /* ~5839 mV > 5500 mV */
    EXPECT_TRUE(!QcAdc5ScaleChannel(8U, 0x8000U, &phys, &uv));

    /* 2c. ABI Constants */
    EXPECT_EQ_U32(IOCTL_QCADC8750_READ_ALL, 0x00226248U);
    EXPECT_EQ_U32(sizeof(QCADC8750_ALL_READINGS), 104U);
}

/* ============================================================================
 * 3. qcpmicgpio8750 Tests
 * ============================================================================ */

static void TestQcPmicGpio8750(void)
{
    /* 3a. Exact 4 allowlisted EE0 pins permitted ONLY when OwnerEe == 0 & reg is writable */
    static const struct { UCHAR Sid; USHORT Addr; } kAllowed[4] = {
        { 1U, 0x8D00U }, /* PM8550 GPIO6 */
        { 1U, 0x9000U }, /* PM8550 GPIO9 */
        { 1U, 0x9200U }, /* PM8550 GPIO11 */
        { 0U, 0xBA00U }, /* PMK8550 GPIO3 */
    };
    static const UCHAR kWritableRegs[5] = {
        PMIC_GPIO_REG_MODE_CTL,
        PMIC_GPIO_REG_DIG_VIN_CTL,
        PMIC_GPIO_REG_DIG_PULL_CTL,
        PMIC_GPIO_REG_DIG_OUT_SRC_CTL,
        PMIC_GPIO_REG_EN_CTL
    };

    for (ULONG i = 0U; i < 4U; i++) {
        EXPECT_TRUE(QcPmicGpioIsPinAllowlisted(kAllowed[i].Sid, kAllowed[i].Addr));
        for (ULONG r = 0U; r < 5U; r++) {
            EXPECT_EQ_I32(
                QcPmicGpioCheckWriteGuard(kAllowed[i].Sid, kAllowed[i].Addr, kWritableRegs[r], 0U),
                STATUS_SUCCESS);
        }
        /* EE0 double-guard MUST reject even allowlisted pins when OwnerEE != 0 */
        EXPECT_EQ_I32(
            QcPmicGpioCheckWriteGuard(kAllowed[i].Sid, kAllowed[i].Addr, PMIC_GPIO_REG_EN_CTL, 1U),
            STATUS_ACCESS_DENIED);
        EXPECT_EQ_I32(
            QcPmicGpioCheckWriteGuard(kAllowed[i].Sid, kAllowed[i].Addr, PMIC_GPIO_REG_EN_CTL, 2U),
            STATUS_ACCESS_DENIED);
        EXPECT_EQ_I32(
            QcPmicGpioCheckWriteGuard(kAllowed[i].Sid, kAllowed[i].Addr, PMIC_GPIO_REG_EN_CTL, 3U),
            STATUS_ACCESS_DENIED);
    }

    /* 3b. Non-allowlisted SIDs & GPIOs MUST be rejected even if OwnerEE == 0 */
    EXPECT_TRUE(!QcPmicGpioIsPinAllowlisted(1U, 0x8800U)); /* PM8550 GPIO1 */
    EXPECT_TRUE(!QcPmicGpioIsPinAllowlisted(1U, 0x8E00U)); /* PM8550 GPIO7 */
    EXPECT_TRUE(!QcPmicGpioIsPinAllowlisted(0U, 0xB800U)); /* PMK8550 GPIO1 */
    EXPECT_TRUE(!QcPmicGpioIsPinAllowlisted(0U, 0x8D00U)); /* Wrong SID for 0x8D00 */
    EXPECT_TRUE(!QcPmicGpioIsPinAllowlisted(5U, 0x8A00U)); /* PM8550VE BT_EN */
    EXPECT_TRUE(!QcPmicGpioIsPinAllowlisted(7U, 0x8800U)); /* PMIH0108 */
    EXPECT_TRUE(!QcPmicGpioIsPinAllowlisted(1U, 0x8D01U)); /* Unaligned address */

    EXPECT_EQ_I32(QcPmicGpioCheckWriteGuard(1U, 0x8800U, PMIC_GPIO_REG_EN_CTL, 0U), STATUS_ACCESS_DENIED);
    EXPECT_EQ_I32(QcPmicGpioCheckWriteGuard(0U, 0x8D00U, PMIC_GPIO_REG_EN_CTL, 0U), STATUS_ACCESS_DENIED);
    EXPECT_EQ_I32(QcPmicGpioCheckWriteGuard(5U, 0x8A00U, PMIC_GPIO_REG_EN_CTL, 0U), STATUS_ACCESS_DENIED);
    EXPECT_EQ_I32(QcPmicGpioCheckWriteGuard(1U, 0x8D01U, PMIC_GPIO_REG_EN_CTL, 0U), STATUS_ACCESS_DENIED);

    /* 3c. Read-only / non-control registers rejected with STATUS_INVALID_PARAMETER */
    EXPECT_EQ_I32(QcPmicGpioCheckWriteGuard(1U, 0x8D00U, PMIC_GPIO_REG_PERPH_TYPE, 0U), STATUS_INVALID_PARAMETER);
    EXPECT_EQ_I32(QcPmicGpioCheckWriteGuard(1U, 0x8D00U, PMIC_GPIO_REG_STATUS1,    0U), STATUS_INVALID_PARAMETER);
    EXPECT_EQ_I32(QcPmicGpioCheckWriteGuard(1U, 0x8D00U, 0x10U,                    0U), STATUS_INVALID_PARAMETER);

    /* 3d. Masked RMW helper */
    EXPECT_EQ_U32(QcPmicGpioApplyMask(0xA5U, 0x80U, 0x00U), 0x80U);
    EXPECT_EQ_U32(QcPmicGpioApplyMask(0xA5U, 0x80U, 0xFFU), 0x80U);
    EXPECT_EQ_U32(QcPmicGpioApplyMask(0xA5U, 0x00U, 0x80U), 0x25U);
    EXPECT_EQ_U32(QcPmicGpioApplyMask(0x25U, 0x82U, 0x82U), 0xA7U);

    /* 3e. ABI Constants */
    EXPECT_EQ_U32(IOCTL_QCPMICGPIO8750_QUERY_PIN, 0x0022624CU);
    EXPECT_EQ_U32(IOCTL_QCPMICGPIO8750_WRITE_PIN, 0x0022A250U);
    EXPECT_EQ_U32(sizeof(QCPMICGPIO8750_PIN_STATUS), 48U);
}

/* ============================================================================
 * 4. qcpmicapps8750 Tests
 * ============================================================================ */

static void TestQcPmicApps8750(void)
{
    /* 4a. RTC 32-bit LE assembly */
    const UCHAR r0[4] = { 0x00U, 0x00U, 0x00U, 0x00U };
    const UCHAR r1[4] = { 0x78U, 0x56U, 0x34U, 0x12U };
    const UCHAR r2[4] = { 0xEFU, 0xBEU, 0xADU, 0xDEU };
    const UCHAR r3[4] = { 0xFFU, 0xFFU, 0xFFU, 0xFFU };
    const UCHAR r4[4] = { 0x00U, 0x8AU, 0x48U, 0x69U }; /* 1766361600 = 0x69488A00 */

    EXPECT_EQ_U32(QcPmicAppsAssembleRtcLe32(r0), 0x00000000U);
    EXPECT_EQ_U32(QcPmicAppsAssembleRtcLe32(r1), 0x12345678U);
    EXPECT_EQ_U32(QcPmicAppsAssembleRtcLe32(r2), 0xDEADBEEFU);
    EXPECT_EQ_U32(QcPmicAppsAssembleRtcLe32(r3), 0xFFFFFFFFU);
    EXPECT_EQ_U32(QcPmicAppsAssembleRtcLe32(r4), 1766361600U);

    /* 4b. PON_PBS reason packing */
    EXPECT_EQ_U32(QcPmicAppsPackPonReasons(0x80U, 0x01U, 0x04U, 0x02U), 0x02040180U);
    EXPECT_EQ_U32(QcPmicAppsPackPonReasons(0x11U, 0x22U, 0x33U, 0x44U), 0x44332211U);

    /* 4c. PON_HLOS Gen3 key bits */
    EXPECT_EQ_U32(QcPmicAppsDecodeHlosKeys(0x00U), 0U);
    EXPECT_EQ_U32(QcPmicAppsDecodeHlosKeys(0x80U), 1U);
    EXPECT_EQ_U32(QcPmicAppsDecodeHlosKeys(0x40U), 2U);
    EXPECT_EQ_U32(QcPmicAppsDecodeHlosKeys(0xC0U), 3U);
    EXPECT_EQ_U32(QcPmicAppsDecodeHlosKeys(0x3FU), 0U);

    /* 4d. ABI Constants */
    EXPECT_EQ_U32(IOCTL_QCPMICAPPS8750_GET_INFO, 0x00226258U);
    EXPECT_EQ_U32(sizeof(QCPMICAPPS8750_INFO), 104U);
}

int main(void)
{
    TestQcSpmi8750();
    TestQcAdc8750();
    TestQcPmicGpio8750();
    TestQcPmicApps8750();

    if (gTestsFailed != 0) {
        fprintf(stderr, "[SUMMARY] FAILED %d / %d assertions\n", gTestsFailed, gTestsRun);
        return 1;
    }
    printf("[PASS] test_pmic_soc_stack: %d / %d assertions passed (0 failures)\n", gTestsRun, gTestsRun);
    return 0;
}
