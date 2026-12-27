/*
 * Np05jPowerProfile.h — Shared Native SM8750 ("sun") Power Profile Contract & Pure-C Policy Engine
 *
 * Target: nubia REDMAGIC Astra (NP05J / Qualcomm SM8750P "sunp", EL1 under Gunyah EL2)
 * Used across:
 *   1. windows-drivers/qcpep8750/               (Kernel Authority + \Callback\Np05jPowerProfile publisher)
 *   2. windows-drivers/Np05jUnifiedThermalGov/  (Subscriber + ThermalPepArbiter + Live GPU Freq/BW Clamps)
 *   3. windows-drivers/Np05jControlCenter/      (Np05jHwDaemon.exe + np05jctl.exe)
 *   4. windows-drivers/Common/test_power_profile.c (Host GCC ASan/UBSan verification suite)
 *
 * Strictly freestanding C11/C++11 (zero CRT/stdlib/string.h dependencies so it compiles cleanly
 * in KMDF /kernel, no-UCRT Win32 Np05jHwDaemon, UCRT np05jctl, and Linux GCC host tests).
 */
#ifndef NP05J_POWER_PROFILE_H
#define NP05J_POWER_PROFILE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Portable CTL_CODE fallback for non-Windows host builds (matches WDK/SDK winioctl.h bit-for-bit) */
#ifndef FILE_DEVICE_UNKNOWN
#define FILE_DEVICE_UNKNOWN 0x00000022U
#endif
#ifndef METHOD_BUFFERED
#define METHOD_BUFFERED 0U
#endif
#ifndef FILE_ANY_ACCESS
#define FILE_ANY_ACCESS 0U
#endif
#ifndef CTL_CODE
#define CTL_CODE(DeviceType, Function, Method, Access) \
    (((uint32_t)(DeviceType) << 16) | ((uint32_t)(Access) << 14) | ((uint32_t)(Function) << 2) | (uint32_t)(Method))
#endif

#if defined(__cplusplus)
#define NP05J_PP_STATIC_ASSERT(cond, msg) static_assert((cond), msg)
#elif defined(_MSC_VER) && defined(C_ASSERT)
#define NP05J_PP_STATIC_ASSERT(cond, msg) C_ASSERT(cond)
#else
#define NP05J_PP_STATIC_ASSERT(cond, msg) _Static_assert((cond), msg)
#endif

/* =========================================================================
 * Shared Callback, Version, Enums & IOCTLs
 * ========================================================================= */

#define NP05J_POWER_PROFILE_CALLBACK_NAME L"\\Callback\\Np05jPowerProfile"
#define NP05J_POWER_PROFILE_VERSION       1U
#define NP05J_GPU_CLAMP_STATS_VERSION     1U

typedef enum _NP05J_POWER_PROFILE {
    NP05J_PWR_PROF_ECO      = 0,
    NP05J_PWR_PROF_BALANCED = 1,
    NP05J_PWR_PROF_RISE     = 2,
    NP05J_PWR_PROF_DIABLO   = 3,
    NP05J_PWR_PROF_COUNT    = 4
} NP05J_POWER_PROFILE;

typedef enum _NP05J_POWER_SOURCE {
    NP05J_PWR_SRC_WINSLIDER   = 0, /* Automatic: tracks Windows 11 Power Mode Slider + Energy Saver */
    NP05J_PWR_SRC_MANUAL_LOCK = 1, /* Explicit manual lock via np05jctl profile <eco|balance|rise|diablo> */
    NP05J_PWR_SRC_GAME_SWITCH = 2  /* Hardware Red Game Space Switch (ACPI\NUBI0504) */
} NP05J_POWER_SOURCE;

/* Mirrors WDK PO_EFFECTIVE_POWER_MODE / SDK EFFECTIVE_POWER_MODE (V2) */
typedef enum _NP05J_WIN_EFFECTIVE_POWER_MODE {
    NP05J_WIN_EPM_BATTERY_SAVER   = 0, /* EnergySaverHighSavings */
    NP05J_WIN_EPM_BETTER_BATTERY  = 1, /* EnergySaverStandard */
    NP05J_WIN_EPM_BALANCED        = 2,
    NP05J_WIN_EPM_HIGH_PERF       = 3,
    NP05J_WIN_EPM_MAX_PERF        = 4,
    NP05J_WIN_EPM_GAME_MODE       = 5,
    NP05J_WIN_EPM_MIXED_REALITY   = 6
} NP05J_WIN_EFFECTIVE_POWER_MODE;

/* SET_POWER_PROFILE operation selector (0..2 mirror NP05J_PWR_SRC_*) */
#define NP05J_SET_PROF_OP_SET_AUTO        0U /* Release manual lock -> Auto WinSlider (unless GameSwitch ON) */
#define NP05J_SET_PROF_OP_SET_MANUAL      1U /* Enable/disable manual lock (Profile=0..3, Enable=1/0) */
#define NP05J_SET_PROF_OP_SET_GAMESWITCH  2U /* Engage/release hardware Game Switch (Profile=2|3, Enable=1/0) */
#define NP05J_SET_PROF_OP_SYNC_WIN_EPM    3U /* Mirror Win32 PowerRegisterForEffectivePowerModeNotifications (Profile=0..6) */

/* NP05J_POWER_PROFILE_MSG.Flags bitmask */
#define NP05J_POWER_FLAG_GAMESWITCH_ACTIVE  (1U << 0)
#define NP05J_POWER_FLAG_MANUAL_LOCK_ACTIVE (1U << 1)
#define NP05J_POWER_FLAG_LOCK_NO_PARK       (1U << 2) /* 1=Fail-closed anti-vGIC no-park; 0=KEP5 unlocked */
#define NP05J_POWER_FLAG_WIN_EPM_REGISTERED (1U << 3) /* Kernel PoRegisterForEffectivePowerModeNotifications active */
#define NP05J_POWER_FLAG_KEP5_ACTIVE        (1U << 4) /* UEFI KEP5 GICv3 pre-mask verified active (asymmetric parking unlocked) */

/* =========================================================================
 * Shared UEFI <-> Kernel KEP5 Mailbox Contract (PA 0x819F5EC0..0x819F5EDF)
 * MUST match Mu-Silicium KernelErrataPatcherLib.c BIT-EXACTLY!
 * ========================================================================= */
#define NP05J_FDT_MAILBOX_PA              0x819F5000ULL
#define NP05J_KEP5_MBX_OFFSET             0x0EC0U       /* PA 0x819F5EC0..0x819F5EDF (32 B) */
#define NP05J_KEP5_MAGIC                  0x3550454BU   /* "KEP5" LE */
#define NP05J_KEP5_VERSION                1U
#define NP05J_KEP5_FLAG_GIC_PREMASK_ARMED (1U << 0)
#define NP05J_KEP5_FLAG_OSC_PARKING_ON    (1U << 1)
#define NP05J_KEP5_FLAG_GICD_QUIESCED     (1U << 2)
#define NP05J_KEP5_XOR_SALT               0xA55A8750U

/* HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750\Parameters\Kep5CoreParkingOverride */
#define NP05J_KEP5_OVERRIDE_AUTO          0U /* Auto-detect KEP5 mailbox (default) */
#define NP05J_KEP5_OVERRIDE_FORCE_LOCK    1U /* Force fail-closed no-park */
#define NP05J_KEP5_OVERRIDE_FORCE_UNLOCK  2U /* Force unlock asymmetric core parking */

typedef struct _NP05J_KEP5_MAILBOX {
    uint32_t Magic;
    uint32_t Version;
    uint32_t Flags;
    uint32_t ShellSz;
    uint64_t WinloadBase;
    uint32_t XorCheck; /* Magic ^ Version ^ Flags ^ ShellSz ^ (uint32_t)WinloadBase ^ (uint32_t)(WinloadBase >> 32) ^ 0xA55A8750U */
    uint32_t Reserved;
} NP05J_KEP5_MAILBOX; /* 32 bytes */
NP05J_PP_STATIC_ASSERT(sizeof(NP05J_KEP5_MAILBOX) == 32U, "NP05J_KEP5_MAILBOX ABI must be 32 bytes");

static inline uint32_t Np05jKep5ComputeXor(const NP05J_KEP5_MAILBOX *Mbx)
{
    if (Mbx == NULL) {
        return 0U;
    }
    return Mbx->Magic ^
           Mbx->Version ^
           Mbx->Flags ^
           Mbx->ShellSz ^
           (uint32_t)(Mbx->WinloadBase & 0xFFFFFFFFULL) ^
           (uint32_t)(Mbx->WinloadBase >> 32) ^
           NP05J_KEP5_XOR_SALT;
}

static inline uint32_t Np05jKep5ValidateMailbox(const NP05J_KEP5_MAILBOX *Mbx)
{
    if (Mbx == NULL) {
        return 0U;
    }
    if (Mbx->Magic != NP05J_KEP5_MAGIC || Mbx->Version != NP05J_KEP5_VERSION) {
        return 0U;
    }
    return (Mbx->XorCheck == Np05jKep5ComputeXor(Mbx)) ? 1U : 0U;
}

static inline uint32_t Np05jKep5IsGicPremaskArmed(const NP05J_KEP5_MAILBOX *Mbx)
{
    if (!Np05jKep5ValidateMailbox(Mbx)) {
        return 0U;
    }
    return ((Mbx->Flags & NP05J_KEP5_FLAG_GIC_PREMASK_ARMED) != 0U) ? 1U : 0U;
}

static inline uint32_t Np05jKep5ResolveActive(uint32_t MailboxArmed, uint32_t OverrideReg)
{
    if (OverrideReg == NP05J_KEP5_OVERRIDE_FORCE_LOCK) {
        return 0U;
    }
    if (OverrideReg == NP05J_KEP5_OVERRIDE_FORCE_UNLOCK) {
        return 1U;
    }
    return (MailboxArmed != 0U) ? 1U : 0U;
}

/* PEP IOCTLs on \\.\QCOM_PEPDriver (qcpep8750 v6.12.23.0+ / v6.13.0.0+) */
#define IOCTL_NP05J_PEP_SET_POWER_PROFILE CTL_CODE(FILE_DEVICE_UNKNOWN, 0x883, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_PEP_GET_POWER_PROFILE CTL_CODE(FILE_DEVICE_UNKNOWN, 0x884, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_PEP_GET_KEP5_AEOB     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x885, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define NP05J_KEP5_AEOB_STATS_VERSION     1U

/* ThermalGov IOCTL on \\.\Np05jUnifiedThermalGov / \\.\Np05jThermalPerf (v6.9.4.0+) */
#define IOCTL_NP05J_GET_GPU_CLAMP_STATS   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x809, METHOD_BUFFERED, FILE_ANY_ACCESS)

NP05J_PP_STATIC_ASSERT(IOCTL_NP05J_PEP_SET_POWER_PROFILE == 0x0022220CU, "IOCTL_NP05J_PEP_SET_POWER_PROFILE mismatch");
NP05J_PP_STATIC_ASSERT(IOCTL_NP05J_PEP_GET_POWER_PROFILE == 0x00222210U, "IOCTL_NP05J_PEP_GET_POWER_PROFILE mismatch");
NP05J_PP_STATIC_ASSERT(IOCTL_NP05J_PEP_GET_KEP5_AEOB     == 0x00222214U, "IOCTL_NP05J_PEP_GET_KEP5_AEOB mismatch");
NP05J_PP_STATIC_ASSERT(IOCTL_NP05J_GET_GPU_CLAMP_STATS   == 0x00222024U, "IOCTL_NP05J_GET_GPU_CLAMP_STATS mismatch");

/* =========================================================================
 * SM8750 ("sun") Adreno 830 v2 Verified P-State Limits (qcdxkmbase8480_ma_107.bin, Option A)
 *   GRAPHICS_FREQ_CONTROL: P0=1100, P1=967, P2=900, P3=832, P4=660, P5=443, P6=342, P7=222, P8=160 MHz (P9=0 forbidden)
 *   GRAPHICS_BW_CONTROL:   P0=19046 .. P4=10944, P5=8371 .. P9=2189, P10=800 MB/s (P11=0 forbidden)
 * ========================================================================= */
#define NP05J_GPU_FREQ_MAX_VALID_PSTATE   8U
#define NP05J_GPU_BW_MAX_VALID_PSTATE     10U

#define NP05J_MC0_MIN_MHZ                 547U
#define NP05J_MC0_MAX_MHZ                 4761U
#define NP05J_SH0_MIN_MHZ                 350U
#define NP05J_SH0_MAX_MHZ                 1211U

/* =========================================================================
 * Wire ABI Structures (fixed-width, zero implicit padding)
 * ========================================================================= */

/* Published via \Callback\Np05jPowerProfile (64 B, Version 1) */
typedef struct _NP05J_POWER_PROFILE_MSG {
    uint32_t Version;              /* +0x00: 1 */
    uint32_t StructSize;           /* +0x04: 64 */
    uint32_t Sequence;             /* +0x08: monotonic transition counter */
    uint32_t EffectiveProfile;     /* +0x0C: NP05J_PWR_PROF_* (0..3) */
    uint32_t ActiveSource;         /* +0x10: NP05J_PWR_SRC_* (0..2) */
    uint32_t WinEffectiveMode;     /* +0x14: NP05J_WIN_EPM_* (0..6) */
    uint32_t IsDcPower;            /* +0x18: 0=AC, 1=DC */
    uint32_t EnergySaverOn;        /* +0x1C: 0=Off, 1=On */
    uint32_t DisplayOff;           /* +0x20: 0=On, 1=DisplayOff/S0ix override */
    uint32_t Flags;                /* +0x24: NP05J_POWER_FLAG_* */
    uint16_t Dom0FloorPct;         /* +0x28: CLU0 floor % (0..100) */
    uint16_t Dom0CapPct;           /* +0x2A: CLU0 cap % (0..100) */
    uint16_t Dom1FloorPct;         /* +0x2C: CLU1 floor % (0..100) */
    uint16_t Dom1CapPct;           /* +0x2E: CLU1 cap % (0..100) */
    uint16_t Mc0MinMhz;            /* +0x30: LPDDR5X MC0 floor MHz */
    uint16_t Mc0MaxMhz;            /* +0x32: LPDDR5X MC0 ceiling MHz */
    uint16_t Sh0MinMhz;            /* +0x34: LLCC/SHUB SH0 floor MHz */
    uint16_t Sh0MaxMhz;            /* +0x36: LLCC/SHUB SH0 ceiling MHz */
    uint8_t  GpuFreqMinPstate;     /* +0x38: Adreno 830 Freq ceiling [0..8] */
    uint8_t  GpuFreqMaxPstate;     /* +0x39: Adreno 830 Freq floor   [0..8] */
    uint8_t  GpuBwMinPstate;       /* +0x3A: Adreno 830 BW ceiling   [0..10] */
    uint8_t  GpuBwMaxPstate;       /* +0x3B: Adreno 830 BW floor     [0..10] */
    uint16_t Dom0CurMhz;           /* +0x3C: active Dom0 MHz (0 if unavailable) */
    uint16_t Dom1CurMhz;           /* +0x3E: active Dom1 MHz (0 if unavailable) */
} NP05J_POWER_PROFILE_MSG, *PNP05J_POWER_PROFILE_MSG;
NP05J_PP_STATIC_ASSERT(sizeof(NP05J_POWER_PROFILE_MSG) == 64U, "NP05J_POWER_PROFILE_MSG ABI must be 64 bytes");

/* Input buffer for IOCTL_NP05J_PEP_SET_POWER_PROFILE (0x883, 16 B) */
typedef struct _NP05J_PEP_SET_PROFILE_REQ {
    uint32_t Version;              /* +0x00: 1 */
    uint32_t Op;                   /* +0x04: NP05J_SET_PROF_OP_* (0..3) */
    uint32_t Profile;              /* +0x08: 0..3 (or 0..6 for SYNC_WIN_EPM) */
    uint32_t Enable;               /* +0x0C: 1=engage, 0=release */
} NP05J_PEP_SET_PROFILE_REQ, *PNP05J_PEP_SET_PROFILE_REQ;
NP05J_PP_STATIC_ASSERT(sizeof(NP05J_PEP_SET_PROFILE_REQ) == 16U, "NP05J_PEP_SET_PROFILE_REQ ABI must be 16 bytes");

/* Output buffer for IOCTL_NP05J_PEP_GET_POWER_PROFILE (0x884, 96 B; 64 B prefix is NP05J_POWER_PROFILE_MSG) */
typedef struct _NP05J_PEP_POWER_PROFILE_STATUS {
    NP05J_POWER_PROFILE_MSG Msg;   /* +0x00..+0x3F (64 B) */
    uint32_t ManualProfile;        /* +0x40: stored manual lock profile (0..3) */
    uint32_t GameSwitchProfile;    /* +0x44: stored game switch profile (2..3) */
    uint32_t ActiveDdrMhz;         /* +0x48: live MC0 MHz */
    uint32_t ActiveShubMhz;        /* +0x4C: live SH0 MHz */
    uint32_t Dom0CapMhz;           /* +0x50: effective CLU0 ceiling MHz */
    uint32_t Dom1CapMhz;           /* +0x54: effective CLU1 ceiling MHz */
    uint32_t CallbackNotifyCount;  /* +0x58: \Callback\Np05jPowerProfile broadcasts */
    uint32_t WinEpmCallbackCount;  /* +0x5C: EffectivePowerMode notifications received */
} NP05J_PEP_POWER_PROFILE_STATUS, *PNP05J_PEP_POWER_PROFILE_STATUS;
NP05J_PP_STATIC_ASSERT(sizeof(NP05J_PEP_POWER_PROFILE_STATUS) == 96U, "NP05J_PEP_POWER_PROFILE_STATUS ABI must be 96 bytes");

/* Output buffer for IOCTL_NP05J_PEP_GET_KEP5_AEOB (0x885, 128 B, qcpep8750 v6.13.0.0+) */
typedef struct _NP05J_PEP_KEP5_AEOB_STATS {
    uint32_t Version;                  /* +0x00: 1 */
    uint32_t StructSize;               /* +0x04: 128 */
    uint32_t Kep5MailboxProbed;        /* +0x08: 1 if PA 0x819F5EC0 was mapped & read */
    uint32_t Kep5MailboxValid;         /* +0x0C: 1 if Magic=="KEP5", Ver==1, XorCheck OK */
    uint32_t Kep5MailboxArmed;         /* +0x10: 1 if Valid && FLAG_GIC_PREMASK_ARMED */
    uint32_t Kep5MailboxFlags;         /* +0x14: raw mailbox Flags */
    uint32_t Kep5MailboxShellSz;       /* +0x18: raw mailbox ShellSz */
    uint32_t Kep5Override;             /* +0x1C: 0=auto, 1=force lock, 2=force unlock */
    uint32_t Kep5AntiVgicActive;       /* +0x20: effective KEP5 state (1=unlocked, 0=fail-closed) */
    uint32_t LockIntSteerNoPark;       /* +0x24: mirror (!Kep5AntiVgicActive) */
    uint32_t Kep5RegPublished;         /* +0x28: 1 if Control\NP05J\Kep5Active written */
    uint32_t AeobGraphValid;           /* +0x2C: 1 if AeobParser v2 graph valid */
    uint32_t AeobSource;               /* +0x30: 1=embedded fallback, 2=reg binary, 3=reg file */
    uint32_t AeobDeviceCount;          /* +0x34: parsed 'AeoB' DEVICE count */
    uint32_t AeobAcpiPrepHits;         /* +0x38: PEP_NOTIFY_ACPI_PREPARE_DEVICE 'AeoB' matches */
    uint32_t AeobDpmRegCount;          /* +0x3C: PEP_DPM_REGISTER_DEVICE 'AeoB' SMMU matches */
    uint32_t AeobFStateExecCount;      /* +0x40: executed 'AeoB' FSTATE transitions */
    uint32_t Gpu0CxGdscVote;           /* +0x44: 1 if GPU0 holds gpu_cc_cx_gdsc vote */
    uint32_t SmmuCxGdscRefCount;       /* +0x48: active SMMU/MMU1 gpu_cc_cx_gdsc refcount */
    uint32_t CxGdscDeferCount;         /* +0x4C: collapse deferrals due to shared refcount > 0 */
    uint32_t CxGdscSmmuOnCount;        /* +0x50: SMMU FOOTSWITCH gpu_cc_cx_gdsc VOTE_ON count */
    uint32_t CxGdscSmmuOffCount;       /* +0x54: SMMU FOOTSWITCH gpu_cc_cx_gdsc VOTE_OFF count */
    uint32_t VclkMmuTcuRef;            /* +0x58: virtual refcount gcc_hlos1_vote_mmu_tcu_clk */
    uint32_t VclkMmuTcuVotes;          /* +0x5C: total ON+OFF votes gcc_hlos1_vote_mmu_tcu_clk */
    uint32_t VclkGpuCcSmmuRef;         /* +0x60: virtual refcount gpu_cc_hlos1_vote_gpu_smmu_clk */
    uint32_t VclkGpuCcSmmuVotes;       /* +0x64: total ON+OFF votes gpu_cc_hlos1_vote_gpu_smmu_clk */
    uint32_t VclkGccGpuSmmuRef;        /* +0x68: virtual refcount gcc_hlos1_vote_gpu_smmu_clk */
    uint32_t VclkGccGpuSmmuVotes;      /* +0x6C: total ON+OFF votes gcc_hlos1_vote_gpu_smmu_clk */
    uint32_t VclkTotalOnVotes;         /* +0x70: total virtual clock VOTE_ON count */
    uint32_t VclkTotalOffVotes;        /* +0x74: total virtual clock VOTE_OFF count */
    uint32_t Reserved0;                /* +0x78 */
    uint32_t Reserved1;                /* +0x7C */
} NP05J_PEP_KEP5_AEOB_STATS, *PNP05J_PEP_KEP5_AEOB_STATS;
NP05J_PP_STATIC_ASSERT(sizeof(NP05J_PEP_KEP5_AEOB_STATS) == 128U, "NP05J_PEP_KEP5_AEOB_STATS ABI must be 128 bytes");

/* Output buffer for IOCTL_NP05J_GET_GPU_CLAMP_STATS (0x809, 64 B) */
typedef struct _NP05J_GPU_CLAMP_STATS {
    uint32_t Version;              /* +0x00: 1 */
    uint32_t StructSize;           /* +0x04: 64 */
    uint32_t ActiveProfile;        /* +0x08: 0..3 */
    uint32_t ActiveSource;         /* +0x0C: 0..2 */
    uint32_t IsDcPower;            /* +0x10: 0=AC, 1=DC */
    uint32_t DisplayOff;           /* +0x14: 0=On, 1=Off */
    uint32_t FreqTargetMinPstate;  /* +0x18: target Freq AlgMinClampPstate [0..8] */
    uint32_t FreqTargetMaxPstate;  /* +0x1C: target Freq AlgMaxClampPstate [0..8] */
    uint32_t FreqAppliedMinPstate; /* +0x20: last applied Freq ceiling (0xFFFFFFFF if not yet written) */
    uint32_t FreqAppliedMaxPstate; /* +0x24: last applied Freq floor   (0xFFFFFFFF if not yet written) */
    uint32_t BwTargetMinPstate;    /* +0x28: target BW AlgMinClampPstate [0..10] */
    uint32_t BwTargetMaxPstate;    /* +0x2C: target BW AlgMaxClampPstate [0..10] */
    uint32_t BwAppliedMinPstate;   /* +0x30: last applied BW ceiling */
    uint32_t BwAppliedMaxPstate;   /* +0x34: last applied BW floor */
    uint32_t WriteCount;           /* +0x38: completed ZwSetValueKey clamp updates */
    uint32_t ProfileCbCount;       /* +0x3C: \Callback\Np05jPowerProfile rx count */
} NP05J_GPU_CLAMP_STATS, *PNP05J_GPU_CLAMP_STATS;
NP05J_PP_STATIC_ASSERT(sizeof(NP05J_GPU_CLAMP_STATS) == 64U, "NP05J_GPU_CLAMP_STATS ABI must be 64 bytes");

/* =========================================================================
 * Portable Pure-C SM8750 ("sun") Profile Bounds & Arbitration Helpers
 * ========================================================================= */

typedef struct _NP05J_SUN_PROFILE_BOUNDS {
    uint32_t Dom0FloorPct;
    uint32_t Dom0CapPct;
    uint32_t Dom0MaxMhz;           /* Explicit SM8750 discrete OPP cap MHz (0 = derive from CapPct) */
    uint32_t Dom1FloorPct;
    uint32_t Dom1CapPct;
    uint32_t Dom1MaxMhz;           /* Explicit SM8750 discrete OPP cap MHz (0 = derive from CapPct) */
    uint32_t GpuFreqMinPstate;     /* [0..8] ceiling */
    uint32_t GpuFreqMaxPstate;     /* [0..8] floor */
    uint32_t GpuBwMinPstate;       /* [0..10] ceiling */
    uint32_t GpuBwMaxPstate;       /* [0..10] floor */
    uint32_t Mc0MinMhz;
    uint32_t Mc0MaxMhz;
    uint32_t Sh0MinMhz;
    uint32_t Sh0MaxMhz;
    int32_t  SkinThreshDeciC[3];   /* Ascending 3-step pm8550_skin thresholds (0.1 C) */
    uint32_t SkinCapPct[3];        /* Matching CPU cap % at each skin threshold */
} NP05J_SUN_PROFILE_BOUNDS;

typedef struct _NP05J_POWER_ARB_INPUT {
    uint32_t WinEffectiveMode;     /* NP05J_WIN_EPM_* (0..6) */
    uint32_t EnergySaverOn;        /* 0 or 1 */
    uint32_t IsDcPower;            /* 0=AC, 1=DC */
    uint32_t ManualLockActive;     /* 0 or 1 */
    uint32_t ManualProfile;        /* 0..3 */
    uint32_t GameSwitchActive;     /* 0 or 1 */
    uint32_t GameSwitchProfile;    /* 2=Rise or 3=Diablo */
    uint32_t DisplayOff;           /* 0=On, 1=DisplayOff/S0ix override */
    uint32_t LockIntSteerNoPark;   /* Explicit force-lock (1=fail-closed no-park even if KEP5 set) */
    uint32_t Kep5AntiVgicActive;   /* 1 when UEFI KEP5 verified active, else 0 (fail-closed!) */
} NP05J_POWER_ARB_INPUT;

typedef struct _NP05J_POWER_ARB_OUTPUT {
    uint32_t                 EffectiveProfile;   /* 0..3 */
    uint32_t                 ActiveSource;       /* 0..2 */
    uint32_t                 IsDcPower;          /* 0 or 1 */
    uint32_t                 EnergySaverOn;      /* 0 or 1 */
    uint32_t                 DisplayOff;         /* 0 or 1 */
    uint32_t                 LockIntSteerNoPark; /* 1 when Kep5AntiVgicActive==0 (fail-closed), 0 when KEP5 active */
    uint32_t                 Kep5AntiVgicActive; /* 1 when KEP5 active & not force-locked, else 0 */
    NP05J_SUN_PROFILE_BOUNDS Bounds;
} NP05J_POWER_ARB_OUTPUT;

typedef struct _NP05J_GPU_CLAMP_WRITE_OP {
    uint8_t IsMaxClamp; /* 0 = AlgMinClampPstate (ceiling), 1 = AlgMaxClampPstate (floor) */
    uint8_t Value;      /* P-state index */
} NP05J_GPU_CLAMP_WRITE_OP;

typedef struct _NP05J_GPU_CLAMP_WRITE_PLAN {
    uint32_t                 Count; /* 0..3 ordered registry writes */
    NP05J_GPU_CLAMP_WRITE_OP Ops[3];
} NP05J_GPU_CLAMP_WRITE_PLAN;

static inline uint32_t Np05jGpuFreqPstateToMhz(uint32_t Pstate)
{
    static const uint32_t kFreqMhz[9] = { 1100U, 967U, 900U, 832U, 660U, 443U, 342U, 222U, 160U };
    return (Pstate <= NP05J_GPU_FREQ_MAX_VALID_PSTATE) ? kFreqMhz[Pstate] : 0U;
}

static inline uint32_t Np05jGpuBwPstateToMbs(uint32_t Pstate)
{
    static const uint32_t kBwMbs[11] = {
        19046U, 16896U, 14746U, 12749U, 10944U, 8371U, 6835U, 6221U, 5414U, 2189U, 800U
    };
    return (Pstate <= NP05J_GPU_BW_MAX_VALID_PSTATE) ? kBwMbs[Pstate] : 0U;
}

static inline const char *Np05jPowerProfileName(uint32_t Profile)
{
    static const char *const kNames[4] = { "Eco", "Balanced", "Rise", "Diablo" };
    return (Profile < NP05J_PWR_PROF_COUNT) ? kNames[Profile] : "Unknown";
}

static inline const char *Np05jPowerSourceName(uint32_t Source)
{
    static const char *const kNames[3] = { "WinSlider", "ManualLock", "GameSwitch" };
    return (Source <= NP05J_PWR_SRC_GAME_SWITCH) ? kNames[Source] : "Unknown";
}

static inline const char *Np05jWinEpmName(uint32_t WinMode)
{
    static const char *const kNames[7] = {
        "BatterySaver", "BetterBattery", "Balanced",
        "HighPerf", "MaxPerf", "GameMode", "MixedReality"
    };
    return (WinMode <= NP05J_WIN_EPM_MIXED_REALITY) ? kNames[WinMode] : "Unknown";
}

/* Map native Windows 11 PO_EFFECTIVE_POWER_MODE + Energy Saver flag -> SM8750 profile (0..2) */
static inline uint32_t Np05jMapWinEffectiveModeToProfile(uint32_t WinEffectiveMode, uint32_t EnergySaverOn)
{
    if (EnergySaverOn != 0U) {
        return (uint32_t)NP05J_PWR_PROF_ECO;
    }
    switch (WinEffectiveMode) {
        case NP05J_WIN_EPM_BATTERY_SAVER:
        case NP05J_WIN_EPM_BETTER_BATTERY:
            return (uint32_t)NP05J_PWR_PROF_ECO;
        case NP05J_WIN_EPM_BALANCED:
            return (uint32_t)NP05J_PWR_PROF_BALANCED;
        case NP05J_WIN_EPM_HIGH_PERF:
        case NP05J_WIN_EPM_MAX_PERF:
        case NP05J_WIN_EPM_GAME_MODE:
        case NP05J_WIN_EPM_MIXED_REALITY:
            return (uint32_t)NP05J_PWR_PROF_RISE;
        default:
            return (uint32_t)NP05J_PWR_PROF_BALANCED;
    }
}

/* Single authoritative SM8750 ("sun") 4-profile + AC/DC + Display-OFF lookup table */
static inline void Np05jGetSunProfileBounds(
    uint32_t Profile,
    uint32_t IsDcPower,
    uint32_t DisplayOff,
    NP05J_SUN_PROFILE_BOUNDS *Out)
{
    uint32_t p = (Profile < NP05J_PWR_PROF_COUNT) ? Profile : (uint32_t)NP05J_PWR_PROF_BALANCED;
    uint32_t dc = (IsDcPower != 0U) ? 1U : 0U;

    if (Out == NULL) {
        return;
    }

    switch (p) {
        case NP05J_PWR_PROF_ECO:
            Out->Dom0FloorPct       = 0U;
            Out->Dom0CapPct         = 70U;
            Out->Dom0MaxMhz         = dc ? 2092U : 2496U;
            Out->Dom1FloorPct       = 0U;
            Out->Dom1CapPct         = 55U;
            Out->Dom1MaxMhz         = dc ? 2035U : 2572U;
            Out->GpuFreqMinPstate   = dc ? 4U : 3U; /* [P4..P8] 160-660M DC; [P3..P8] 160-832M AC */
            Out->GpuFreqMaxPstate   = NP05J_GPU_FREQ_MAX_VALID_PSTATE;
            Out->GpuBwMinPstate     = 4U;           /* [P4..P10] <= 10944 MB/s */
            Out->GpuBwMaxPstate     = 10U;
            Out->Mc0MinMhz          = 547U;
            Out->Mc0MaxMhz          = dc ? 2736U : 3187U;
            Out->Sh0MinMhz          = 350U;
            Out->Sh0MaxMhz          = 806U;
            Out->SkinThreshDeciC[0] = 410; Out->SkinCapPct[0] = 80U;
            Out->SkinThreshDeciC[1] = 440; Out->SkinCapPct[1] = 65U;
            Out->SkinThreshDeciC[2] = 470; Out->SkinCapPct[2] = 50U;
            break;

        case NP05J_PWR_PROF_RISE:
            Out->Dom0FloorPct       = dc ? 15U : 25U;
            Out->Dom0CapPct         = 100U;
            Out->Dom0MaxMhz         = 3532U;
            Out->Dom1FloorPct       = dc ? 10U : 25U;
            Out->Dom1CapPct         = 100U;
            Out->Dom1MaxMhz         = 4320U;
            Out->GpuFreqMinPstate   = 0U;           /* [P0..P5] 443-1100 MHz */
            Out->GpuFreqMaxPstate   = 5U;
            Out->GpuBwMinPstate     = 0U;           /* [P0..P5] >= 8371 MB/s */
            Out->GpuBwMaxPstate     = 5U;
            Out->Mc0MinMhz          = dc ? 1555U : 2092U;
            Out->Mc0MaxMhz          = 4761U;
            Out->Sh0MinMhz          = dc ? 533U : 600U;
            Out->Sh0MaxMhz          = 1211U;
            Out->SkinThreshDeciC[0] = 450; Out->SkinCapPct[0] = 92U;
            Out->SkinThreshDeciC[1] = 480; Out->SkinCapPct[1] = 80U;
            Out->SkinThreshDeciC[2] = 510; Out->SkinCapPct[2] = 65U;
            break;

        case NP05J_PWR_PROF_DIABLO:
            Out->Dom0FloorPct       = 65U;
            Out->Dom0CapPct         = 100U;
            Out->Dom0MaxMhz         = 3532U;
            Out->Dom1FloorPct       = 65U;
            Out->Dom1CapPct         = 100U;
            Out->Dom1MaxMhz         = 4320U;
            Out->GpuFreqMinPstate   = 0U;           /* [P0..P4] 660-1100 MHz */
            Out->GpuFreqMaxPstate   = 4U;
            Out->GpuBwMinPstate     = 0U;           /* [P0..P2] >= 14746 MB/s */
            Out->GpuBwMaxPstate     = 2U;
            Out->Mc0MinMhz          = 3686U;
            Out->Mc0MaxMhz          = 4761U;
            Out->Sh0MinMhz          = 933U;
            Out->Sh0MaxMhz          = 1211U;
            Out->SkinThreshDeciC[0] = 470; Out->SkinCapPct[0] = 95U;
            Out->SkinThreshDeciC[1] = 500; Out->SkinCapPct[1] = 85U;
            Out->SkinThreshDeciC[2] = 520; Out->SkinCapPct[2] = 70U;
            break;

        case NP05J_PWR_PROF_BALANCED:
        default:
            Out->Dom0FloorPct       = 0U;
            Out->Dom0CapPct         = 100U;
            Out->Dom0MaxMhz         = 3532U;
            Out->Dom1FloorPct       = 0U;
            Out->Dom1CapPct         = dc ? 82U : 100U;
            Out->Dom1MaxMhz         = dc ? 3648U : 4320U;
            Out->GpuFreqMinPstate   = 0U;           /* [P0..P8] 160-1100 MHz */
            Out->GpuFreqMaxPstate   = NP05J_GPU_FREQ_MAX_VALID_PSTATE;
            Out->GpuBwMinPstate     = 0U;           /* [P0..P10] 800-19046 MB/s */
            Out->GpuBwMaxPstate     = 10U;
            Out->Mc0MinMhz          = 547U;
            Out->Mc0MaxMhz          = 4761U;
            Out->Sh0MinMhz          = 350U;
            Out->Sh0MaxMhz          = 1211U;
            Out->SkinThreshDeciC[0] = 430; Out->SkinCapPct[0] = 90U;
            Out->SkinThreshDeciC[1] = 470; Out->SkinCapPct[1] = 75U;
            Out->SkinThreshDeciC[2] = 500; Out->SkinCapPct[2] = 60U;
            break;
    }

    /* Hardware Safety Override (highest priority): Display OFF / S0ix
     * Wake-safe floor: [P6..P7] (222-342 MHz) & BW [P8..P9] (2189-3000 MB/s) so DWM/OLED wake
     * never stalls on sub-reset P8 (160 MHz @ vlvl 0x32) or 800 MB/s BW. */
    if (DisplayOff != 0U) {
        Out->Dom0FloorPct     = 0U;
        if (Out->Dom0CapPct > 20U) {
            Out->Dom0CapPct   = 20U;
        }
        Out->Dom0MaxMhz       = 0U;   /* Derive strictly from StandbyPerfCapPct (<=20%) */
        Out->Dom1FloorPct     = 0U;
        Out->Dom1CapPct       = 0U;
        Out->Dom1MaxMhz       = 0U;   /* Derive strictly from StandbyPrimeCapPct (0%) */
        Out->GpuFreqMinPstate = 6U;   /* [P6..P7] 222-342 MHz (wake-safe >= GpuResetValue) */
        Out->GpuFreqMaxPstate = 7U;
        Out->GpuBwMinPstate   = 8U;   /* [P8..P9] 2189-3000 MB/s (wake-safe DPU/GMU BW floor) */
        Out->GpuBwMaxPstate   = 9U;
        Out->Mc0MinMhz        = 547U;
        Out->Mc0MaxMhz        = 547U;
        Out->Sh0MinMhz        = 350U;
        Out->Sh0MaxMhz        = 350U;
    }
}

/* Deterministic Arbitration: HardwareSafety(DisplayOff) > GameSwitch > ManualLock > WinSlider+EnergySaver */
static inline void Np05jPowerProfileArbitrate(
    const NP05J_POWER_ARB_INPUT *In,
    NP05J_POWER_ARB_OUTPUT *Out)
{
    uint32_t prof;
    uint32_t src;
    uint32_t isDc;
    uint32_t saver;
    uint32_t dispOff;

    if (In == NULL || Out == NULL) {
        return;
    }

    isDc    = (In->IsDcPower != 0U) ? 1U : 0U;
    saver   = (In->EnergySaverOn != 0U) ? 1U : 0U;
    dispOff = (In->DisplayOff != 0U) ? 1U : 0U;

    if (In->GameSwitchActive != 0U) {
        src  = (uint32_t)NP05J_PWR_SRC_GAME_SWITCH;
        prof = (In->GameSwitchProfile == (uint32_t)NP05J_PWR_PROF_RISE)
            ? (uint32_t)NP05J_PWR_PROF_RISE
            : (uint32_t)NP05J_PWR_PROF_DIABLO;
    } else if (In->ManualLockActive != 0U) {
        src  = (uint32_t)NP05J_PWR_SRC_MANUAL_LOCK;
        prof = (In->ManualProfile < NP05J_PWR_PROF_COUNT)
            ? In->ManualProfile
            : (uint32_t)NP05J_PWR_PROF_BALANCED;
    } else {
        src  = (uint32_t)NP05J_PWR_SRC_WINSLIDER;
        prof = Np05jMapWinEffectiveModeToProfile(In->WinEffectiveMode, saver);
    }

    Out->EffectiveProfile   = prof;
    Out->ActiveSource       = src;
    Out->IsDcPower          = isDc;
    Out->EnergySaverOn      = saver;
    Out->DisplayOff         = dispOff;
    /* Fail-closed KEP5 invariant: LockIntSteerNoPark defaults to 1 when Kep5AntiVgicActive == 0,
     * and unlocks to 0 ONLY when Kep5AntiVgicActive == 1 (and not explicitly force-locked). */
    Out->Kep5AntiVgicActive = (In->Kep5AntiVgicActive != 0U && In->LockIntSteerNoPark == 0U) ? 1U : 0U;
    Out->LockIntSteerNoPark = (Out->Kep5AntiVgicActive != 0U) ? 0U : 1U;
    Np05jGetSunProfileBounds(prof, isDc, dispOff, &Out->Bounds);
}

/* Populate 64-byte NP05J_POWER_PROFILE_MSG from arbitration result */
static inline void Np05jFillPowerProfileMsg(
    const NP05J_POWER_ARB_OUTPUT *Arb,
    uint32_t Sequence,
    uint32_t WinEffectiveMode,
    uint32_t ExtraFlags,
    uint16_t Dom0CurMhz,
    uint16_t Dom1CurMhz,
    NP05J_POWER_PROFILE_MSG *Msg)
{
    if (Arb == NULL || Msg == NULL) {
        return;
    }
    Msg->Version          = NP05J_POWER_PROFILE_VERSION;
    Msg->StructSize       = (uint32_t)sizeof(NP05J_POWER_PROFILE_MSG);
    Msg->Sequence         = Sequence;
    Msg->EffectiveProfile = Arb->EffectiveProfile;
    Msg->ActiveSource     = Arb->ActiveSource;
    Msg->WinEffectiveMode = WinEffectiveMode;
    Msg->IsDcPower        = Arb->IsDcPower;
    Msg->EnergySaverOn    = Arb->EnergySaverOn;
    Msg->DisplayOff       = Arb->DisplayOff;
    Msg->Flags            = (ExtraFlags & ~(NP05J_POWER_FLAG_LOCK_NO_PARK | NP05J_POWER_FLAG_KEP5_ACTIVE)) |
                            (Arb->LockIntSteerNoPark ? NP05J_POWER_FLAG_LOCK_NO_PARK : 0U) |
                            (Arb->Kep5AntiVgicActive ? NP05J_POWER_FLAG_KEP5_ACTIVE : 0U);
    Msg->Dom0FloorPct     = (uint16_t)Arb->Bounds.Dom0FloorPct;
    Msg->Dom0CapPct       = (uint16_t)Arb->Bounds.Dom0CapPct;
    Msg->Dom1FloorPct     = (uint16_t)Arb->Bounds.Dom1FloorPct;
    Msg->Dom1CapPct       = (uint16_t)Arb->Bounds.Dom1CapPct;
    Msg->Mc0MinMhz        = (uint16_t)Arb->Bounds.Mc0MinMhz;
    Msg->Mc0MaxMhz        = (uint16_t)Arb->Bounds.Mc0MaxMhz;
    Msg->Sh0MinMhz        = (uint16_t)Arb->Bounds.Sh0MinMhz;
    Msg->Sh0MaxMhz        = (uint16_t)Arb->Bounds.Sh0MaxMhz;
    Msg->GpuFreqMinPstate = (uint8_t)Arb->Bounds.GpuFreqMinPstate;
    Msg->GpuFreqMaxPstate = (uint8_t)Arb->Bounds.GpuFreqMaxPstate;
    Msg->GpuBwMinPstate   = (uint8_t)Arb->Bounds.GpuBwMinPstate;
    Msg->GpuBwMaxPstate   = (uint8_t)Arb->Bounds.GpuBwMaxPstate;
    Msg->Dom0CurMhz       = Dom0CurMhz;
    Msg->Dom1CurMhz       = Dom1CurMhz;
}

/* Compute final CPU SCMI domain MHz applying Thermal, Profile (Pct + OPP MHz), BCL, and Display-OFF */
static inline uint32_t Np05jApplyCpuDomainBoundsMhz(
    uint32_t DesiredMhz,
    uint32_t MinMhz,
    uint32_t MaxMhz,
    uint32_t ThermalCapPct,
    uint32_t ProfCapPct,
    uint32_t ProfMaxMhz,
    uint32_t ProfFloorPct,
    uint32_t DisplayOff,
    uint32_t StandbyCapPct,
    uint32_t BclCritical,
    uint32_t BclCapPct,
    uint32_t *OutCapMhz,
    uint32_t *OutFloorMhz)
{
    uint32_t capPct   = (ThermalCapPct <= 100U) ? ThermalCapPct : 100U;
    uint32_t floorPct = (ProfFloorPct <= 100U) ? ProfFloorPct : 100U;
    uint32_t spanMhz  = (MaxMhz > MinMhz) ? (MaxMhz - MinMhz) : 0U;
    uint32_t capMhz;
    uint32_t floorMhz;
    uint32_t res = DesiredMhz;

    if (ProfCapPct < capPct) {
        capPct = ProfCapPct;
    }
    if (BclCritical != 0U) {
        if (capPct > BclCapPct) {
            capPct = BclCapPct;
        }
        floorPct = 0U;
    }
    if (DisplayOff != 0U) {
        uint32_t sb = (StandbyCapPct <= 100U) ? StandbyCapPct : 100U;
        if (capPct > sb) {
            capPct = sb;
        }
        floorPct = 0U;
    }
    if (floorPct > capPct) {
        floorPct = capPct;
    }

    capMhz = MinMhz + ((spanMhz * capPct) / 100U);
    if (DisplayOff == 0U && ProfMaxMhz > 0U && ProfMaxMhz < capMhz) {
        capMhz = ProfMaxMhz;
    }
    if (capMhz < MinMhz) {
        capMhz = MinMhz;
    }

    floorMhz = MinMhz + ((spanMhz * floorPct) / 100U);
    if (floorMhz > capMhz) {
        floorMhz = capMhz;
    }

    if (res > capMhz) {
        res = capMhz;
    }
    if (res < floorMhz) {
        res = floorMhz;
    }
    if (OutCapMhz != NULL) {
        *OutCapMhz = capMhz;
    }
    if (OutFloorMhz != NULL) {
        *OutFloorMhz = floorMhz;
    }
    return res;
}

/* Clamp raw MC0/SH0 RPMh targets against active profile bounds + Display-OFF override */
static inline void Np05jClampDdrShubMhz(
    uint32_t RawDdrMhz,
    uint32_t RawShubMhz,
    uint32_t Mc0MinMhz,
    uint32_t Mc0MaxMhz,
    uint32_t Sh0MinMhz,
    uint32_t Sh0MaxMhz,
    uint32_t DisplayOff,
    uint32_t *OutDdrMhz,
    uint32_t *OutShubMhz)
{
    uint32_t ddr  = RawDdrMhz;
    uint32_t shub = RawShubMhz;

    if (DisplayOff != 0U) {
        ddr  = NP05J_MC0_MIN_MHZ;
        shub = NP05J_SH0_MIN_MHZ;
    } else {
        if (Mc0MinMhz < NP05J_MC0_MIN_MHZ) Mc0MinMhz = NP05J_MC0_MIN_MHZ;
        if (Mc0MaxMhz > NP05J_MC0_MAX_MHZ || Mc0MaxMhz == 0U) Mc0MaxMhz = NP05J_MC0_MAX_MHZ;
        if (Mc0MinMhz > Mc0MaxMhz) Mc0MinMhz = Mc0MaxMhz;

        if (Sh0MinMhz < NP05J_SH0_MIN_MHZ) Sh0MinMhz = NP05J_SH0_MIN_MHZ;
        if (Sh0MaxMhz > NP05J_SH0_MAX_MHZ || Sh0MaxMhz == 0U) Sh0MaxMhz = NP05J_SH0_MAX_MHZ;
        if (Sh0MinMhz > Sh0MaxMhz) Sh0MinMhz = Sh0MaxMhz;

        if (ddr < Mc0MinMhz)  ddr  = Mc0MinMhz;
        if (ddr > Mc0MaxMhz)  ddr  = Mc0MaxMhz;
        if (shub < Sh0MinMhz) shub = Sh0MinMhz;
        if (shub > Sh0MaxMhz) shub = Sh0MaxMhz;
    }

    if (OutDdrMhz != NULL) {
        *OutDdrMhz = ddr;
    }
    if (OutShubMhz != NULL) {
        *OutShubMhz = shub;
    }
}

/* Compose final GPU Freq [P0..P8] and BW [P0..P10] clamps with thermal/BCL/Display-OFF safety */
static inline void Np05jComposeGpuClamps(
    uint32_t Profile,
    uint32_t IsDcPower,
    uint32_t DisplayOff,
    uint32_t BclCritical,
    uint32_t ThermalFreqMinPstate,
    uint32_t *OutFreqMin,
    uint32_t *OutFreqMax,
    uint32_t *OutBwMin,
    uint32_t *OutBwMax)
{
    NP05J_SUN_PROFILE_BOUNDS b;
    uint32_t fMin, fMax, bMin, bMax;

    Np05jGetSunProfileBounds(Profile, IsDcPower, DisplayOff, &b);

    fMin = b.GpuFreqMinPstate;
    fMax = b.GpuFreqMaxPstate;
    bMin = b.GpuBwMinPstate;
    bMax = b.GpuBwMaxPstate;

    if (DisplayOff == 0U) {
        if (ThermalFreqMinPstate > fMin) {
            fMin = ThermalFreqMinPstate;
        }
        if (BclCritical != 0U) {
            if (fMin < 3U) fMin = 3U; /* <= 832 MHz on brownout */
            fMax = NP05J_GPU_FREQ_MAX_VALID_PSTATE;
            if (bMin < 4U) bMin = 4U; /* <= 10944 MB/s on brownout */
            bMax = NP05J_GPU_BW_MAX_VALID_PSTATE;
        }
    }

    /* Strictly forbid zero-freq P9 (Freq) and P11 (BW) and guarantee 0 <= Min <= Max <= MaxValid */
    if (fMin > NP05J_GPU_FREQ_MAX_VALID_PSTATE) fMin = NP05J_GPU_FREQ_MAX_VALID_PSTATE;
    if (fMax > NP05J_GPU_FREQ_MAX_VALID_PSTATE) fMax = NP05J_GPU_FREQ_MAX_VALID_PSTATE;
    if (fMax < fMin) fMax = fMin;

    if (bMin > NP05J_GPU_BW_MAX_VALID_PSTATE) bMin = NP05J_GPU_BW_MAX_VALID_PSTATE;
    if (bMax > NP05J_GPU_BW_MAX_VALID_PSTATE) bMax = NP05J_GPU_BW_MAX_VALID_PSTATE;
    if (bMax < bMin) bMax = bMin;

    if (OutFreqMin != NULL) *OutFreqMin = fMin;
    if (OutFreqMax != NULL) *OutFreqMax = fMax;
    if (OutBwMin   != NULL) *OutBwMin   = bMin;
    if (OutBwMax   != NULL) *OutBwMax   = bMax;
}

/*
 * Plan ordering-safe registry writes for qcdxkm8480 ZwNotifyChangeKey invariant:
 *   0 <= AlgMinClampPstate <= AlgMaxClampPstate <= MaxValidPstate
 * at EVERY intermediate registry write!
 *   - Unknown prior state (CurMin/CurMax > MaxValid): widen Max=MaxValid -> Min=NewMin -> Max=NewMax.
 *   - Raising perf ceiling (NewMin < CurMin): write Min first, then Max (NewMin < CurMin <= CurMax).
 *   - Lowering/equal ceiling (NewMin >= CurMin): write Max first, then Min (CurMin <= NewMin <= NewMax).
 */
static inline void Np05jPlanGpuClampWrites(
    uint32_t CurMin,
    uint32_t CurMax,
    uint32_t NewMin,
    uint32_t NewMax,
    uint32_t MaxValidPstate,
    NP05J_GPU_CLAMP_WRITE_PLAN *Plan)
{
    uint32_t n = 0U;

    if (Plan == NULL) {
        return;
    }
    Plan->Count = 0U;

    if (NewMin > MaxValidPstate) NewMin = MaxValidPstate;
    if (NewMax > MaxValidPstate) NewMax = MaxValidPstate;
    if (NewMax < NewMin) NewMax = NewMin;

    if (CurMin > MaxValidPstate || CurMax > MaxValidPstate || CurMin > CurMax) {
        /* Cold/warm sync with unknown prior registry contents: widen floor first so any valid prior Min <= MaxValid */
        Plan->Ops[n].IsMaxClamp = 1U;
        Plan->Ops[n].Value      = (uint8_t)MaxValidPstate;
        n++;
        Plan->Ops[n].IsMaxClamp = 0U;
        Plan->Ops[n].Value      = (uint8_t)NewMin;
        n++;
        if (NewMax != MaxValidPstate) {
            Plan->Ops[n].IsMaxClamp = 1U;
            Plan->Ops[n].Value      = (uint8_t)NewMax;
            n++;
        }
        Plan->Count = n;
        return;
    }

    if (NewMin == CurMin && NewMax == CurMax) {
        return;
    }

    if (NewMin < CurMin) {
        /* Raising perf ceiling: write AlgMinClampPstate BEFORE AlgMaxClampPstate */
        Plan->Ops[n].IsMaxClamp = 0U;
        Plan->Ops[n].Value      = (uint8_t)NewMin;
        n++;
        if (NewMax != CurMax) {
            Plan->Ops[n].IsMaxClamp = 1U;
            Plan->Ops[n].Value      = (uint8_t)NewMax;
            n++;
        }
    } else {
        /* Lowering or unchanged ceiling: write AlgMaxClampPstate BEFORE AlgMinClampPstate */
        if (NewMax != CurMax) {
            Plan->Ops[n].IsMaxClamp = 1U;
            Plan->Ops[n].Value      = (uint8_t)NewMax;
            n++;
        }
        if (NewMin != CurMin) {
            Plan->Ops[n].IsMaxClamp = 0U;
            Plan->Ops[n].Value      = (uint8_t)NewMin;
            n++;
        }
    }

    Plan->Count = n;
}

#ifdef __cplusplus
}
#endif

#endif /* NP05J_POWER_PROFILE_H */
