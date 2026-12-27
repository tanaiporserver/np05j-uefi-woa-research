/*
 * qcadc8750.h — Native SM8750P PMK8550 ADC5-Gen3 SDAM Driver ABI & Channel Engine
 * Target: nubia REDMAGIC Astra (NP05J, Qualcomm SM8750P EL1, Windows 11 ARM64)
 *         ACPI\VEN_QCOM&DEV_0F11&SUBSYS_NUBI8750 / ACPI\QCOM0F11
 *
 * Matches NP05J's live-verified PMK8550 ADC5-Gen3 SDAM (0x9000/0x9100, APID=593)
 * channel table & Linux qcom-vadc-common.c scaling formulas from
 * windows-drivers/Np05jUnifiedThermalGov/Np05jUnifiedThermalGov.c + dtbo_35_id0x0.dts.
 */

#pragma once

#ifdef _KERNEL_MODE
#include <ntddk.h>
#include <wdf.h>
#else
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#ifndef _WINDOWS_HOST_SHIM_TYPES
#define _WINDOWS_HOST_SHIM_TYPES
typedef uint8_t  UCHAR;
typedef uint16_t USHORT;
typedef uint32_t ULONG;
typedef uint64_t ULONGLONG;
typedef int32_t  LONG;
typedef uint8_t  BOOLEAN;
typedef int32_t  NTSTATUS;
typedef void*    PVOID;
typedef size_t   SIZE_T;
typedef ULONG*   PULONG;
typedef UCHAR*   PUCHAR;
typedef USHORT*  PUSHORT;
#define _In_
#define _Out_
#define _Out_opt_
#define _Inout_
#define _In_reads_(x)
#define _Out_writes_(x)
#ifndef TRUE
#define TRUE  1
#define FALSE 0
#endif
#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS            ((NTSTATUS)0x00000000L)
#define STATUS_UNSUCCESSFUL       ((NTSTATUS)0xC0000001L)
#define STATUS_INVALID_PARAMETER  ((NTSTATUS)0xC000000DL)
#define STATUS_ACCESS_DENIED      ((NTSTATUS)0xC0000022L)
#define STATUS_DEVICE_NOT_READY   ((NTSTATUS)0xC00000A3L)
#define STATUS_IO_TIMEOUT         ((NTSTATUS)0xC00000B5L)
#define STATUS_IO_DEVICE_ERROR    ((NTSTATUS)0xC0000185L)
#define NT_SUCCESS(Status)        (((NTSTATUS)(Status)) >= 0)
#endif
#endif /* _WINDOWS_HOST_SHIM_TYPES */
#ifndef _NP05J_HOST_EXTRA_SHIM_TYPES
#define _NP05J_HOST_EXTRA_SHIM_TYPES
typedef int64_t  LONGLONG;
typedef LONG*    PLONG;
#ifndef STATUS_NOT_SUPPORTED
#define STATUS_NOT_SUPPORTED      ((NTSTATUS)0xC00000BBL)
#endif
#ifndef STATUS_BUFFER_TOO_SMALL
#define STATUS_BUFFER_TOO_SMALL   ((NTSTATUS)0xC0000023L)
#endif
#ifndef STATUS_NOT_FOUND
#define STATUS_NOT_FOUND          ((NTSTATUS)0xC0000225L)
#endif
#ifndef CTL_CODE
#define CTL_CODE(DeviceType, Function, Method, Access) \
    (((ULONG)(DeviceType) << 16) | ((ULONG)(Access) << 14) | ((ULONG)(Function) << 2) | (ULONG)(Method))
#endif
#ifndef FILE_DEVICE_UNKNOWN
#define FILE_DEVICE_UNKNOWN       0x00000022U
#endif
#ifndef METHOD_BUFFERED
#define METHOD_BUFFERED           0U
#endif
#ifndef FILE_ANY_ACCESS
#define FILE_ANY_ACCESS           0U
#endif
#ifndef FILE_READ_ACCESS
#define FILE_READ_ACCESS          1U
#endif
#ifndef FILE_WRITE_ACCESS
#define FILE_WRITE_ACCESS         2U
#endif
#ifndef RTL_NUMBER_OF
#define RTL_NUMBER_OF(a)          (sizeof(a) / sizeof((a)[0]))
#endif
#ifndef C_ASSERT
#define C_ASSERT(e)               _Static_assert((e), #e)
#endif
#endif /* _NP05J_HOST_EXTRA_SHIM_TYPES */
#endif /* _KERNEL_MODE */

/* ============================================================================
 * 1. Symbolic Link, Device Interface & SOC-2 / Native IOCTLs
 * ============================================================================ */

#define QCADC8750_SYMLINK                 L"\\DosDevices\\QCOM_ADC"

/* Device Interface: {DB7D6B42-5BCD-466B-8ABE-449704651A44} */
#define QCADC8750_DEVIF_GUID_INIT \
    { 0xdb7d6b42U, 0x5bcdU, 0x466bU, { 0x8a, 0xbe, 0x44, 0x97, 0x04, 0x65, 0x1a, 0x44 } }

#define IOCTL_QCADC_GET_CHANNEL_BY_NAME   0x8adc2000U
#define IOCTL_QCADC_READ_CHANNEL          0x8adc2004U
#define IOCTL_QCADC_RECALIBRATE           0x8adc2008U
#define IOCTL_QCADC_BATCH_READ            0x8adc2040U
#define IOCTL_QCADC_GET_CHANNEL_LIST      0x8adc2044U
#define IOCTL_QCADC_SET_THRESHOLD         0x8adc2048U
#define IOCTL_QCADC_GET_STATUS            0x8adc2080U
#define IOCTL_QCADC8750_READ_ALL          CTL_CODE(FILE_DEVICE_UNKNOWN, 0x892, METHOD_BUFFERED, FILE_READ_ACCESS)

C_ASSERT(IOCTL_QCADC8750_READ_ALL == 0x00226248U);

/* ============================================================================
 * 2. PMK8550 ADC5-Gen3 SDAM Registers & Constants (Live Verified APID=593)
 * ============================================================================ */

#define QCADC_PMK8550_SID                 0U
#define QCADC_SDAM0_ADDR                  0x9000U
#define QCADC_SDAM1_ADDR                  0x9100U
#define QCADC_REG_PERPH_TYPE              0x04U
#define QCADC_REG_HS                      0x45U
#define QCADC_HS_READY                    0x01U
#define QCADC_REG_STATUS1                 0x46U
#define QCADC_STATUS1_EOC                 0x01U
#define QCADC_STATUS1_CONV_FAULT          0x80U
#define QCADC_REG_EOC_STS                 0x4AU
#define QCADC_REG_EOC_CLR                 0x4BU
#define QCADC_REG_CONV_ERR_CLR            0x4EU
#define QCADC_REG_SID                     0x4FU
#define QCADC_REG_PERPH_CH                0x50U
#define QCADC_REG_TIMER_SEL               0x51U
#define QCADC_REG_DIG_PARAM               0x52U
#define QCADC_REG_FAST_AVG                0x53U
#define QCADC_REG_CH_SEL_CTL              0x54U
#define QCADC_REG_DELAY_CTL               0x55U
#define QCADC_REG_CH0_DATA0               0x5CU
#define QCADC_REG_CH0_DATA1               0x5DU
#define QCADC_REG_CONV_REQ                0xE5U

#define QCADC_CAL_RATIOMETRIC             1U
#define QCADC_CAL_ABSOLUTE                2U
#define QCADC_FULL_SCALE_VOLT             0x70E4LL /* 28900 -> 1.875 V full-scale */
#define QCADC_RATIO_MAX_ADC7              16384LL  /* 14-bit ratiometric code ceiling */
#define QCADC_R_PU_100K                   100000LL /* 100 kOhm pull-up */

#define QCADC_SCALE_100K_THERM            0U
#define QCADC_SCALE_DIE_TEMP              1U
#define QCADC_SCALE_VPH_PWR_MV            2U

#define QCADC_NUM_CHANNELS                9U

typedef struct _QCADC8750_CHAN_DEF {
    ULONG       Index;
    const char *ShortName;
    const char *DtLabel;
    UCHAR       TargetSid;
    UCHAR       Channel;
    UCHAR       CalMethod;
    UCHAR       HwSettleIdx;
    UCHAR       ScaleType;
    UCHAR       Reserved[3];
    ULONG       FullRegId; /* (TargetSid << 8) | Channel */
} QCADC8750_CHAN_DEF;

/* Exact 9 NP05J SM8750P PMK8550 ADC5-Gen3 SDAM channels (dtbo_35_id0x0.dts + TsensVadcHub/ThermalGov) */
static const QCADC8750_CHAN_DEF gQcAdc8750Channels[QCADC_NUM_CHANNELS] = {
    { 0U, "skin_therm",    "pm8550_skin_therm",    1U, 0x44U, QCADC_CAL_RATIOMETRIC, 2U, QCADC_SCALE_100K_THERM, {0,0,0}, 0x144U },
    { 1U, "wlan_therm",    "pm8550_wlan_therm",    1U, 0x46U, QCADC_CAL_RATIOMETRIC, 2U, QCADC_SCALE_100K_THERM, {0,0,0}, 0x146U },
    { 2U, "xo_therm",      "pmk8550_xo_therm",     0U, 0x44U, QCADC_CAL_RATIOMETRIC, 2U, QCADC_SCALE_100K_THERM, {0,0,0}, 0x044U },
    { 3U, "usb_therm",     "pmih010x_usb_therm",   7U, 0x47U, QCADC_CAL_RATIOMETRIC, 2U, QCADC_SCALE_100K_THERM, {0,0,0}, 0x747U },
    { 4U, "pmk_die",       "pmk8550_die_temp",     0U, 0x03U, QCADC_CAL_ABSOLUTE,    0U, QCADC_SCALE_DIE_TEMP,   {0,0,0}, 0x003U },
    { 5U, "pm8550_die",    "pm8550_die_temp",      1U, 0x03U, QCADC_CAL_ABSOLUTE,    0U, QCADC_SCALE_DIE_TEMP,   {0,0,0}, 0x103U },
    { 6U, "pa1_therm",     "pm8550_pa_therm1",     1U, 0x47U, QCADC_CAL_RATIOMETRIC, 2U, QCADC_SCALE_100K_THERM, {0,0,0}, 0x147U },
    { 7U, "sidekey_therm", "pm8550_sidekey_therm", 1U, 0x4BU, QCADC_CAL_RATIOMETRIC, 2U, QCADC_SCALE_100K_THERM, {0,0,0}, 0x14BU },
    { 8U, "vph_pwr",       "pm8550_vph_pwr",       1U, 0x8EU, QCADC_CAL_ABSOLUTE,    0U, QCADC_SCALE_VPH_PWR_MV, {0,0,0}, 0x18EU },
};

/* ============================================================================
 * 3. IOCTL Structures
 * ============================================================================ */

#define QCADC8750_READ_ALL_VERSION        1U

typedef struct _QCADC_CHANNEL_ID {
    ULONG DeviceIdx;  /* Always 0 (PMK8550 ADC5-Gen3 SDAM) */
    ULONG ChannelIdx; /* 0..8 */
} QCADC_CHANNEL_ID, *PQCADC_CHANNEL_ID;
C_ASSERT(sizeof(QCADC_CHANNEL_ID) == 8);

typedef struct _QCADC_READ_RESULT {
    ULONG Status;     /* 0 = VALID, non-zero = fault/error */
    ULONG DeviceIdx;  /* 0 */
    ULONG ChannelIdx; /* 0..8 */
    LONG  Physical;   /* milli-degC for thermistors/die temp, mV for vph_pwr */
    LONG  Percent;    /* 0..65535 normalized code ratio */
    ULONG Microvolts; /* Estimated uV (for absolute/die/voltage channels) */
    ULONG RawCode;    /* 16-bit raw ADC5-Gen3 SDAM code */
} QCADC_READ_RESULT, *PQCADC_READ_RESULT;
C_ASSERT(sizeof(QCADC_READ_RESULT) == 28);

typedef struct _QCADC_CHANNEL_META {
    ULONG Index;
    ULONG FullRegId;
    UCHAR TargetSid;
    UCHAR Channel;
    UCHAR CalMethod;
    UCHAR ScaleType;
    char  Name[24];
} QCADC_CHANNEL_META, *PQCADC_CHANNEL_META;
C_ASSERT(sizeof(QCADC_CHANNEL_META) == 36);

typedef struct _QCADC_STATUS_INFO {
    ULONG Version;
    ULONG StructSize;
    ULONG AdcSdamReady;
    ULONG SdamApid;
    ULONG SdamOwnerEe;
    ULONG SdamAddr;
    ULONG MappedMask;
    ULONG ValidMask;
    ULONG PollCount;
    ULONG FaultCount;
} QCADC_STATUS_INFO, *PQCADC_STATUS_INFO;
C_ASSERT(sizeof(QCADC_STATUS_INFO) == 40);

typedef struct _QCADC8750_ALL_READINGS {
    ULONG  Version;             /* +0x00: QCADC8750_READ_ALL_VERSION (1) */
    ULONG  StructSize;          /* +0x04: sizeof(QCADC8750_ALL_READINGS) == 104 */
    ULONG  AdcSdamReady;        /* +0x08: 1 if PMK8550 EE0 SDAM verified */
    ULONG  SdamApid;            /* +0x0C: EE0 SPMI APID (expected 593) */
    ULONG  SdamOwnerEe;         /* +0x10: EE0 owner (expected 0, 0xFFFFFFFF if absent) */
    ULONG  SdamAddr;            /* +0x14: 0x9000 or 0x9100 */
    ULONG  ValidMask;           /* +0x18: b0..b8 per-channel validity mask */
    ULONG  PollCount;           /* +0x1C: completed sweep count */
    ULONG  FaultCount;          /* +0x20: conversion fault / timeout count */
    ULONG  MappedMask;          /* +0x24: SPMI v7 MMIO mapped sub-region bitmask */
    LONG   SkinThermMilliC;     /* +0x28: pm8550_skin_therm    (0x144, milli-C) */
    LONG   WlanThermMilliC;     /* +0x2C: pm8550_wlan_therm    (0x146, milli-C) */
    LONG   XoThermMilliC;       /* +0x30: pmk8550_xo_therm     (0x044, milli-C) */
    LONG   UsbThermMilliC;      /* +0x34: pmih010x_usb_therm   (0x747, milli-C) */
    LONG   PmkDieMilliC;        /* +0x38: pmk8550_die_temp     (0x003, milli-C) */
    LONG   Pm8550DieMilliC;     /* +0x3C: pm8550_die_temp      (0x103, milli-C) */
    LONG   Pa1ThermMilliC;      /* +0x40: pm8550_pa_therm1     (0x147, milli-C) */
    LONG   SideKeyThermMilliC;  /* +0x44: pm8550_sidekey_therm (0x14B, milli-C) */
    ULONG  VphPwrMv;            /* +0x48: pm8550_vph_pwr       (0x18E, mV) */
    ULONG  Reserved0;           /* +0x4C: reserved (0) */
    USHORT RawCode[QCADC_NUM_CHANNELS]; /* +0x50..0x61: raw 16-bit codes */
    USHORT Reserved1[3];        /* +0x62..0x67: 8-byte alignment pad */
} QCADC8750_ALL_READINGS, *PQCADC8750_ALL_READINGS;
C_ASSERT(sizeof(QCADC8750_ALL_READINGS) == 104);

/* ============================================================================
 * 4. Portable Pure-C ADC5-Gen3 Conversion Formulas & Channel Lookup (Host-Tested)
 * ============================================================================ */

typedef struct _QCADC5_MAP_PT {
    LONG X;
    LONG Y;
} QCADC5_MAP_PT;

/* Exact descending-X piecewise linear interpolator matching Linux qcom-vadc-common.c */
static __inline LONG QcAdc5InterpDescMilliC(
    _In_reads_(Count) const QCADC5_MAP_PT *Pts,
    _In_ ULONG Count,
    _In_ LONG  X
    )
{
    if (Count == 0U) return 25000;
    if (X >= Pts[0].X) return Pts[0].Y;
    if (X <= Pts[Count - 1U].X) return Pts[Count - 1U].Y;
    for (ULONG i = 1U; i < Count; i++) {
        if (X >= Pts[i].X) {
            LONGLONG dx = (LONGLONG)Pts[i - 1U].X - (LONGLONG)Pts[i].X;
            if (dx <= 0) return Pts[i].Y;
            LONGLONG dy  = (LONGLONG)Pts[i].Y - (LONGLONG)Pts[i - 1U].Y;
            LONGLONG num = dy * ((LONGLONG)Pts[i - 1U].X - (LONGLONG)X);
            return Pts[i - 1U].Y + (LONG)(num / dx);
        }
    }
    return Pts[Count - 1U].Y;
}

/* Ratiometric 100k NTC thermistor raw code -> milli-degC (Linux adcmap7_100k[]) */
static __inline BOOLEAN QcAdc5Scale100kMilliC(
    _In_  USHORT Code,
    _Out_ PLONG  OutMilliC
    )
{
    static const QCADC5_MAP_PT kMap100k[] = {
        { 4250657, -40960 }, { 3005082, -35840 }, { 2149108, -30720 }, { 1553884, -25600 },
        { 1135290, -20480 }, {  837731, -15360 }, {  624032, -10240 }, {  469050,  -5120 },
        {  355598,      0 }, {  271806,   5120 }, {  209390,  10240 }, {  162519,  15360 },
        {  127046,  20480 }, {  100000,  25600 }, {   79232,  30720 }, {   63176,  35840 },
        {   50681,  40960 }, {   40897,  46080 }, {   33190,  51200 }, {   27082,  56320 },
        {   22216,  61440 }, {   18318,  66560 }, {   15180,  71680 }, {   12640,  76800 },
        {   10574,  81920 }, {    8886,  87040 }, {    7501,  92160 }, {    6358,  97280 },
        {    5412, 102400 }, {    4625, 107520 }, {    3968, 112640 }, {    3417, 117760 },
        {    2952, 122880 }, {    2560, 128000 }, {    2420, 130048 }
    };
    LONGLONG res;
    LONG     mC;

    if (OutMilliC == NULL || Code == 0U || Code >= (USHORT)QCADC_RATIO_MAX_ADC7) {
        return FALSE;
    }
    res = ((LONGLONG)Code * QCADC_R_PU_100K) / (QCADC_RATIO_MAX_ADC7 - (LONGLONG)Code);
    if (res <= 0 || res > 10000000LL) {
        return FALSE;
    }
    mC = QcAdc5InterpDescMilliC(kMap100k, (ULONG)RTL_NUMBER_OF(kMap100k), (LONG)res);
    if (mC < -41000 || mC > 130500) {
        return FALSE;
    }
    *OutMilliC = mC;
    return TRUE;
}

/* Absolute PMK8550/PM8550 die temp raw code -> milli-degC (Linux adcmap7_die_temp[]) */
static __inline BOOLEAN QcAdc5ScaleDieTempMilliC(
    _In_      USHORT Code,
    _Out_     PLONG  OutMilliC,
    _Out_opt_ PULONG OutMicrovolts
    )
{
    static const QCADC5_MAP_PT kMapDie[] = {
        { 857300, 160000 }, { 820100, 140000 }, { 782500, 120000 }, { 744600, 100000 },
        { 706400,  80000 }, { 667900,  60000 }, { 629300,  40000 }, { 590500,  20000 },
        { 551500,      0 }, { 512400, -20000 }, { 473100, -40000 }, { 433700, -60000 }
    };
    LONGLONG uv;
    LONG     mC;

    if (OutMilliC == NULL || Code == 0U || Code > 0x7FFFU) {
        return FALSE;
    }
    uv = ((LONGLONG)Code * 1875000LL) / QCADC_FULL_SCALE_VOLT;
    mC = QcAdc5InterpDescMilliC(kMapDie, (ULONG)RTL_NUMBER_OF(kMapDie), (LONG)uv);
    if (mC < -60000 || mC > 160000) {
        return FALSE;
    }
    *OutMilliC = mC;
    if (OutMicrovolts != NULL) {
        *OutMicrovolts = (ULONG)uv;
    }
    return TRUE;
}

/* Absolute VPH_PWR (1:3 prescaled) raw code -> mV (validates 2500..5500 mV) */
static __inline BOOLEAN QcAdc5ScaleVphPwrMv(
    _In_      USHORT Code,
    _Out_     PULONG OutMv,
    _Out_opt_ PULONG OutMicrovolts
    )
{
    LONGLONG mv;
    LONGLONG uv;

    if (OutMv == NULL || Code == 0U || Code > 0x7FFFU) {
        return FALSE;
    }
    mv = ((LONGLONG)Code * 1875LL * 3LL) / QCADC_FULL_SCALE_VOLT;
    uv = ((LONGLONG)Code * 1875000LL * 3LL) / QCADC_FULL_SCALE_VOLT;
    if (mv < 2500LL || mv > 5500LL) {
        return FALSE;
    }
    *OutMv = (ULONG)mv;
    if (OutMicrovolts != NULL) {
        *OutMicrovolts = (ULONG)uv;
    }
    return TRUE;
}

/* Unified channel scaler for any NP05J channel index (0..8) */
static __inline BOOLEAN QcAdc5ScaleChannel(
    _In_      ULONG  ChanIdx,
    _In_      USHORT Code,
    _Out_     PLONG  OutPhysical,
    _Out_opt_ PULONG OutMicrovolts
    )
{
    if (ChanIdx >= QCADC_NUM_CHANNELS || OutPhysical == NULL) {
        return FALSE;
    }
    if (OutMicrovolts != NULL) {
        *OutMicrovolts = 0U;
    }
    switch (gQcAdc8750Channels[ChanIdx].ScaleType) {
    case QCADC_SCALE_100K_THERM:
        if (!QcAdc5Scale100kMilliC(Code, OutPhysical)) {
            return FALSE;
        }
        if (OutMicrovolts != NULL) {
            *OutMicrovolts = (ULONG)(((LONGLONG)Code * 1875000LL) / QCADC_RATIO_MAX_ADC7);
        }
        return TRUE;
    case QCADC_SCALE_DIE_TEMP:
        return QcAdc5ScaleDieTempMilliC(Code, OutPhysical, OutMicrovolts);
    case QCADC_SCALE_VPH_PWR_MV:
    {
        ULONG mv = 0U;
        if (!QcAdc5ScaleVphPwrMv(Code, &mv, OutMicrovolts)) {
            return FALSE;
        }
        *OutPhysical = (LONG)mv;
        return TRUE;
    }
    default:
        return FALSE;
    }
}

static __inline UCHAR QcAdcAsciiLower(_In_ UCHAR C)
{
    return (C >= 'A' && C <= 'Z') ? (UCHAR)(C + ('a' - 'A')) : C;
}

static __inline BOOLEAN QcAdcStrEqualI(
    _In_ const char *A,
    _In_ const char *B,
    _In_ SIZE_T      MaxA
    )
{
    SIZE_T i = 0U;
    if (A == NULL || B == NULL) {
        return FALSE;
    }
    while (i < MaxA && A[i] != '\0' && B[i] != '\0') {
        if (QcAdcAsciiLower((UCHAR)A[i]) != QcAdcAsciiLower((UCHAR)B[i])) {
            return FALSE;
        }
        i++;
    }
    return ((i == MaxA || A[i] == '\0') && B[i] == '\0') ? TRUE : FALSE;
}

/* Lookup NP05J channel index (0..8) by ShortName or DtLabel (case-insensitive) */
static __inline LONG QcAdcLookupChannelByName(_In_reads_(NameLen) const char *Name, _In_ SIZE_T NameLen)
{
    if (Name == NULL || NameLen == 0U) {
        return -1;
    }
    for (ULONG i = 0U; i < QCADC_NUM_CHANNELS; i++) {
        if (QcAdcStrEqualI(Name, gQcAdc8750Channels[i].ShortName, NameLen) ||
            QcAdcStrEqualI(Name, gQcAdc8750Channels[i].DtLabel, NameLen)) {
            return (LONG)i;
        }
    }
    return -1;
}

/* Flag to force FullRegId lookup in QcAdcResolveChannelId (disambiguates 0x003 vs index 3) */
#define QCADC_REGID_FLAG 0x80000000U

/* Lookup NP05J channel index (0..8) strictly by FullRegId ((TargetSid << 8) | Channel) */
static __inline LONG QcAdcResolveByRegId(_In_ ULONG FullRegId)
{
    for (ULONG i = 0U; i < QCADC_NUM_CHANNELS; i++) {
        if (gQcAdc8750Channels[i].FullRegId == FullRegId) {
            return (LONG)i;
        }
    }
    return -1;
}

/* Lookup NP05J channel index (0..8) by index (0..8), flagged FullRegId, or FullRegId >= 9 */
static __inline LONG QcAdcResolveChannelId(_In_ ULONG IdOrReg)
{
    if ((IdOrReg & QCADC_REGID_FLAG) != 0U) {
        return QcAdcResolveByRegId(IdOrReg & 0xFFFFU);
    }
    if (IdOrReg < QCADC_NUM_CHANNELS) {
        return (LONG)IdOrReg;
    }
    return QcAdcResolveByRegId(IdOrReg);
}
