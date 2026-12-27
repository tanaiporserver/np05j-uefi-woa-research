/*
 * Np05jGpuPolicy.h — Shared Adreno 830 (qcdx8480) + Np05jStubPep v4.6 power policy for NP05J
 * Used by np05jctl.exe (manual control) and Np05jHwDaemon.exe (enforcement + auto-rollback).
 *
 * Binary-verified A8x SleepMode enum (qcdxkm8480.sys 0x7850f4..0x785124):
 *   ONLY SleepMode=0 (GMU_ACTIVE / IFPC OFF) and SleepMode=3 (GMU_IFPC / IFPC ON) are valid.
 *   SleepMode values 1, 2, 4, 5, 6 are coerced to 0 (DisableIFPC=1) by A8xHwlDeviceGetChipInfo.
 *
 * Monotonic 5-tier power ladder (atomic across qcdx8480 A8x + Np05jStubPep\Parameters,
 * effective after reboot / GPU restart):
 *   Tier 0 SAFE    : DisableICG=1, SleepMode=0, GpuSlumberPepMode=0  (bring-up baseline)
 *   Tier 1 ICG     : DisableICG=0, SleepMode=0, GpuSlumberPepMode=0  (EL1-safe HW clock gating ON, IFPC OFF)
 *   Tier 2 IFPC    : DisableICG=0, SleepMode=3, GpuSlumberPepMode=0  (HWCG + GMU GX IFPC; zero PEP MMIO)
 *   Tier 3 SLUMBER : DisableICG=0, SleepMode=3, GpuSlumberPepMode=1  (DEFAULT: IFPC + PEP 6-clock gating on F0<->F1; Modern Standby safe)
 *   Tier 4 DEEP    : DisableICG=0, SleepMode=3, GpuSlumberPepMode=2  (Opt-in: IFPC + PEP 6-clock gating + CX GDSC)
 *
 * Np05jHwDaemon monitors Display/4101, WER-SystemErrorReporting/1001, and Kernel-Power/41 logged
 * after the active tier took effect, stepping GpuTierMaxSafe down by one tier per faulted boot.
 * Pending-reboot state is stored in a REG_OPTION_VOLATILE subkey (Parameters\Runtime) so same-boot
 * faults never cascade across tiers that have not booted yet (and immune to RTC/NTP clock jumps).
 *
 * No CRT dependencies (Np05jHwDaemon links without ucrt).
 */
#pragma once

#include <windows.h>

#define NP05J_DAEMON_PARAMS_KEY     L"SYSTEM\\CurrentControlSet\\Services\\Np05jHwDaemon\\Parameters"
#define NP05J_DAEMON_RUNTIME_KEY    L"SYSTEM\\CurrentControlSet\\Services\\Np05jHwDaemon\\Parameters\\Runtime"
#define NP05J_PEP_NATIVE_SVC_KEY    L"SYSTEM\\CurrentControlSet\\Services\\qcpep8750"
#define NP05J_PEP_NATIVE_PARAMS_KEY L"SYSTEM\\CurrentControlSet\\Services\\qcpep8750\\Parameters"
#define NP05J_PEP_LEGACY_SVC_KEY    L"SYSTEM\\CurrentControlSet\\Services\\Np05jStubPep"
#define NP05J_PEP_LEGACY_PARAMS_KEY L"SYSTEM\\CurrentControlSet\\Services\\Np05jStubPep\\Parameters"
#define NP05J_PEP_PARAMS_KEY        Np05jGetActivePepParamsKey()
#define NP05J_GPU_CLASS_BASE        L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}\\"

#define NP05J_GPU_TIER_SAFE       0U
#define NP05J_GPU_TIER_ICG        1U
#define NP05J_GPU_TIER_IFPC       2U
#define NP05J_GPU_TIER_SLUMBER    3U
#define NP05J_GPU_TIER_DEEP       4U
#define NP05J_GPU_TIER_DEFAULT    NP05J_GPU_TIER_SLUMBER
#define NP05J_GPU_TIER_MAX        NP05J_GPU_TIER_DEEP
#define NP05J_GPU_TIER_COUNT      5U

#define NP05J_GPU_PEP_MODE_STUB   0U
#define NP05J_GPU_PEP_MODE_CLOCKS 1U
#define NP05J_GPU_PEP_MODE_GDSC   2U
#define NP05J_GPU_PEP_MODE_MAX    NP05J_GPU_PEP_MODE_GDSC

#define NP05J_GPU_PRESET_ECO      0U
#define NP05J_GPU_PRESET_BALANCE  1U
#define NP05J_GPU_PRESET_RISE     2U
#define NP05J_GPU_PRESET_DIABLO   3U
#define NP05J_GPU_PRESET_DEFAULT  NP05J_GPU_PRESET_BALANCE

typedef struct _NP05J_GPU_DCVS_PRESET {
    DWORD SampleRate;        /* DCVS sampling Hz */
    DWORD TargetBusyPct;     /* Higher = stays at lower clocks longer (cooler) */
    DWORD IncreaseFilterBw;  /* Q16 Hz */
    DWORD DecreaseFilterBw;  /* Q16 Hz */
    DWORD GpuResetValue;     /* Hz used at start / after reset */
    DWORD BusResetValue;     /* MB/s */
    DWORD ForceMaxPerf;
} NP05J_GPU_DCVS_PRESET;

/* Balance matches cool, snappy native SM8750P ma_107.bin (Option A, P0..P8) DCVS defaults:
 * 120 Hz sampling, 48% busy target, 10 Hz up-ramp (655360) + 1.0 Hz down-ramp (65536, 4x faster cooldown),
 * 222 MHz (P7, matching SM8750P DTS qcom,initial-pwrlevel & qcdx8480.inf v126) / 3000 MB/s DDR reset floor.
 * Rise/Diablo remain aggressive. Live zero-reboot profile clamping is driven by Np05jUnifiedThermalGov
 * via ZwNotifyChangeKey on GRAPHICS_FREQ_CONTROL & GRAPHICS_BW_CONTROL (no boot DCVS registry clobber). */
static const NP05J_GPU_DCVS_PRESET kNp05jGpuPresets[4] = {
    {  90U, 62U,  393216U, 65536U,  222000000U,  3000U, 0U }, /* eco     */
    { 120U, 48U,  655360U, 65536U,  222000000U,  3000U, 0U }, /* balance (native SM8750P ma_107.bin Option A) */
    { 200U, 38U, 1572864U,  4915U, 1100000000U, 19046U, 0U }, /* rise    */
    { 240U, 25U, 2097152U,  3276U, 1100000000U, 19046U, 1U }, /* diablo  */
};
static const char* const kNp05jGpuPresetNames[4] = { "eco", "balance", "rise", "diablo" };
static const char* const kNp05jGpuTierNames[NP05J_GPU_TIER_COUNT] = { "safe", "icg", "ifpc", "slumber", "deep" };
static const char* const kNp05jGpuPepModeNames[3] = { "stub", "clocks", "gdsc" };

static inline void Np05jWcsCpy(WCHAR* d, size_t cch, LPCWSTR s)
{
    size_t i = 0;
    if (!d || cch == 0) return;
    while (s && s[i] && i + 1 < cch) { d[i] = s[i]; i++; }
    d[i] = L'\0';
}

static inline void Np05jWcsCat(WCHAR* d, size_t cch, LPCWSTR s)
{
    size_t n = 0, i = 0;
    if (!d || cch == 0) return;
    while (n < cch && d[n]) n++;
    while (s && s[i] && n + 1 < cch) d[n++] = s[i++];
    d[n] = L'\0';
}

static inline DWORD Np05jRegGetDw(LPCWSTR sub, LPCWSTR name, DWORD defVal)
{
    HKEY hk = NULL;
    DWORD v = defVal, sz = sizeof(v), type = 0;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub, 0, KEY_READ, &hk) == ERROR_SUCCESS) {
        if (RegQueryValueExW(hk, name, NULL, &type, (LPBYTE)&v, &sz) != ERROR_SUCCESS || type != REG_DWORD) v = defVal;
        RegCloseKey(hk);
    }
    return v;
}

static inline BOOL Np05jRegSetDw(LPCWSTR sub, LPCWSTR name, DWORD v)
{
    HKEY hk = NULL;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, sub, 0, NULL, 0, KEY_SET_VALUE, NULL, &hk, NULL) != ERROR_SUCCESS) return FALSE;
    LONG rc = RegSetValueExW(hk, name, 0, REG_DWORD, (const BYTE*)&v, sizeof(v));
    RegCloseKey(hk);
    return rc == ERROR_SUCCESS;
}

static inline BOOL Np05jRegKeyExists(LPCWSTR sub)
{
    HKEY hk = NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub, 0, KEY_READ, &hk) == ERROR_SUCCESS) {
        RegCloseKey(hk);
        return TRUE;
    }
    return FALSE;
}

static inline LPCWSTR Np05jGetActivePepParamsKey(void)
{
    BOOL hasNative = Np05jRegKeyExists(NP05J_PEP_NATIVE_SVC_KEY);
    BOOL hasLegacy = Np05jRegKeyExists(NP05J_PEP_LEGACY_SVC_KEY);
    if (hasNative) {
        DWORD natStart = Np05jRegGetDw(NP05J_PEP_NATIVE_SVC_KEY, L"Start", 0U);
        DWORD legStart = hasLegacy ? Np05jRegGetDw(NP05J_PEP_LEGACY_SVC_KEY, L"Start", 0U) : 4U;
        if (natStart != 4U || !hasLegacy || legStart == 4U) {
            return NP05J_PEP_NATIVE_PARAMS_KEY;
        }
        return NP05J_PEP_LEGACY_PARAMS_KEY;
    }
    return hasLegacy ? NP05J_PEP_LEGACY_PARAMS_KEY : NP05J_PEP_NATIVE_PARAMS_KEY;
}

static inline BOOL Np05jSetPepParamDw(LPCWSTR name, DWORD v)
{
    LPCWSTR active = Np05jGetActivePepParamsKey();
    BOOL ok = Np05jRegSetDw(active, name, v);
    if (Np05jRegKeyExists(NP05J_PEP_NATIVE_SVC_KEY)) {
        ok &= Np05jRegSetDw(NP05J_PEP_NATIVE_PARAMS_KEY, name, v);
    }
    if (Np05jRegKeyExists(NP05J_PEP_LEGACY_SVC_KEY)) {
        (void)Np05jRegSetDw(NP05J_PEP_LEGACY_PARAMS_KEY, name, v);
    }
    return ok;
}

static inline ULONGLONG Np05jRegGetQw(LPCWSTR sub, LPCWSTR name)
{
    HKEY hk = NULL;
    ULONGLONG v = 0; DWORD sz = sizeof(v), type = 0;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub, 0, KEY_READ, &hk) == ERROR_SUCCESS) {
        if (RegQueryValueExW(hk, name, NULL, &type, (LPBYTE)&v, &sz) != ERROR_SUCCESS || type != REG_QWORD) v = 0;
        RegCloseKey(hk);
    }
    return v;
}

static inline BOOL Np05jRegSetQw(LPCWSTR sub, LPCWSTR name, ULONGLONG v)
{
    HKEY hk = NULL;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, sub, 0, NULL, 0, KEY_SET_VALUE, NULL, &hk, NULL) != ERROR_SUCCESS) return FALSE;
    LONG rc = RegSetValueExW(hk, name, 0, REG_QWORD, (const BYTE*)&v, sizeof(v));
    RegCloseKey(hk);
    return rc == ERROR_SUCCESS;
}

/* Volatile per-boot runtime flags under Parameters\Runtime (auto-cleared by kernel on reboot) */
static inline DWORD Np05jRegGetRuntimeDw(LPCWSTR name, DWORD defVal)
{
    return Np05jRegGetDw(NP05J_DAEMON_RUNTIME_KEY, name, defVal);
}

static inline BOOL Np05jRegSetRuntimeDw(LPCWSTR name, DWORD v)
{
    HKEY hParent = NULL, hk = NULL;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, NP05J_DAEMON_PARAMS_KEY, 0, NULL, 0,
            KEY_CREATE_SUB_KEY, NULL, &hParent, NULL) != ERROR_SUCCESS) {
        return FALSE;
    }
    LONG rc = RegCreateKeyExW(hParent, L"Runtime", 0, NULL, REG_OPTION_VOLATILE,
        KEY_SET_VALUE, NULL, &hk, NULL);
    RegCloseKey(hParent);
    if (rc != ERROR_SUCCESS) return FALSE;
    rc = RegSetValueExW(hk, name, 0, REG_DWORD, (const BYTE*)&v, sizeof(v));
    RegCloseKey(hk);
    return rc == ERROR_SUCCESS;
}

/* Helper: validate that a display class index (e.g. L"0004") is an Adreno qcdx8480 key */
static inline BOOL Np05jGpuCheckClassIdx(LPCWSTR idx, WCHAR* out, size_t cch, WCHAR* outIdx, size_t cchIdx)
{
    WCHAR cand[256];
    HKEY hk = NULL;
    if (!idx || !idx[0]) return FALSE;
    Np05jWcsCpy(cand, 256, NP05J_GPU_CLASS_BASE);
    Np05jWcsCat(cand, 256, idx);
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, cand, 0, KEY_READ, &hk) == ERROR_SUCCESS) {
        DWORD type = 0, cb = 0;
        LONG rc = RegQueryValueExW(hk, L"AcpiBaseFile", NULL, &type, NULL, &cb);
        RegCloseKey(hk);
        if (rc == ERROR_SUCCESS && (type == REG_SZ || type == REG_EXPAND_SZ) && cb >= sizeof(WCHAR)) {
            Np05jWcsCpy(out, cch, cand);
            if (outIdx && cchIdx > 0) Np05jWcsCpy(outIdx, cchIdx, idx);
            return TRUE;
        }
    }
    return FALSE;
}

/* Case-insensitive substring check without CRT */
static inline BOOL Np05jWcsContainsI(LPCWSTR hay, LPCWSTR needle)
{
    if (!hay || !needle || !needle[0]) return FALSE;
    for (size_t i = 0; hay[i]; i++) {
        size_t j = 0;
        while (needle[j] && hay[i + j]) {
            WCHAR a = hay[i + j], b = needle[j];
            if (a >= L'a' && a <= L'z') a = (WCHAR)(a - (L'a' - L'A'));
            if (b >= L'a' && b <= L'z') b = (WCHAR)(b - (L'a' - L'A'));
            if (a != b) break;
            j++;
        }
        if (!needle[j]) return TRUE;
    }
    return FALSE;
}

/* Finds the ACTIVE Adreno adapter instance key (resolving PnP Enum\ACPI\*0F36* -> Driver first,
 * so stale old class keys like #0000 are never chosen over active #0004; fallback scans 31..0). */
static inline BOOL Np05jGpuFindKeyEx(WCHAR* out, size_t cch, WCHAR* outIdx, size_t cchIdx)
{
    static const LPCWSTR kKnownEnumPaths[] = {
        L"SYSTEM\\CurrentControlSet\\Enum\\ACPI\\VEN_QCOM&DEV_0F36&SUBSYS_NUBI8750&REV_00A8\\0",
        L"SYSTEM\\CurrentControlSet\\Enum\\ACPI\\QCOM0F36\\0",
    };
    for (size_t k = 0; k < 2; k++) {
        HKEY hk = NULL;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kKnownEnumPaths[k], 0, KEY_READ, &hk) == ERROR_SUCCESS) {
            WCHAR drvVal[128];
            DWORD type = 0, cb = sizeof(drvVal) - sizeof(WCHAR);
            if (RegQueryValueExW(hk, L"Driver", NULL, &type, (LPBYTE)drvVal, &cb) == ERROR_SUCCESS &&
                type == REG_SZ && cb >= sizeof(WCHAR)) {
                drvVal[cb / sizeof(WCHAR)] = L'\0';
                LPCWSTR slash = NULL;
                for (LPCWSTR p = drvVal; *p; p++) {
                    if (*p == L'\\') slash = p + 1;
                }
                if (slash && Np05jGpuCheckClassIdx(slash, out, cch, outIdx, cchIdx)) {
                    RegCloseKey(hk);
                    return TRUE;
                }
            }
            RegCloseKey(hk);
        }
    }

    /* Generic Enum\ACPI\*0F36*\0 scan in case ACPI REV/SUBSYS changes */
    HKEY hAcpi = NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Enum\\ACPI", 0, KEY_READ, &hAcpi) == ERROR_SUCCESS) {
        WCHAR subName[160];
        for (DWORD idx = 0; ; idx++) {
            DWORD subLen = 160;
            if (RegEnumKeyExW(hAcpi, idx, subName, &subLen, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break;
            if (!Np05jWcsContainsI(subName, L"0F36")) continue;
            WCHAR instPath[256];
            Np05jWcsCpy(instPath, 256, L"SYSTEM\\CurrentControlSet\\Enum\\ACPI\\");
            Np05jWcsCat(instPath, 256, subName);
            Np05jWcsCat(instPath, 256, L"\\0");
            HKEY hk = NULL;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, instPath, 0, KEY_READ, &hk) == ERROR_SUCCESS) {
                WCHAR drvVal[128];
                DWORD type = 0, cb = sizeof(drvVal) - sizeof(WCHAR);
                if (RegQueryValueExW(hk, L"Driver", NULL, &type, (LPBYTE)drvVal, &cb) == ERROR_SUCCESS &&
                    type == REG_SZ && cb >= sizeof(WCHAR)) {
                    drvVal[cb / sizeof(WCHAR)] = L'\0';
                    LPCWSTR slash = NULL;
                    for (LPCWSTR p = drvVal; *p; p++) {
                        if (*p == L'\\') slash = p + 1;
                    }
                    if (slash && Np05jGpuCheckClassIdx(slash, out, cch, outIdx, cchIdx)) {
                        RegCloseKey(hk);
                        RegCloseKey(hAcpi);
                        return TRUE;
                    }
                }
                RegCloseKey(hk);
            }
        }
        RegCloseKey(hAcpi);
    }

    /* Fallback: scan descending 0099..0000 so newest installed Adreno instance wins */
    for (int i = 99; i >= 0; i--) {
        WCHAR idx[8];
        idx[0] = L'0'; idx[1] = L'0';
        idx[2] = (WCHAR)(L'0' + (i / 10)); idx[3] = (WCHAR)(L'0' + (i % 10)); idx[4] = L'\0';
        if (Np05jGpuCheckClassIdx(idx, out, cch, outIdx, cchIdx)) return TRUE;
    }
    return FALSE;
}

static inline BOOL Np05jGpuFindKey(WCHAR* out, size_t cch)
{
    return Np05jGpuFindKeyEx(out, cch, NULL, 0);
}

static inline DWORD Np05jGpuTierIcgDisabled(DWORD tier)
{
    return (tier >= NP05J_GPU_TIER_ICG) ? 0U : 1U;
}

static inline DWORD Np05jGpuTierSleepMode(DWORD tier)
{
    /* Strictly 0 (IFPC off) or 3 (IFPC on); A8x coerces 1/2/4/5/6 to 0 */
    return (tier >= NP05J_GPU_TIER_IFPC) ? 3U : 0U;
}

static inline DWORD Np05jGpuTierPepMode(DWORD tier)
{
    if (tier >= NP05J_GPU_TIER_DEEP)    return NP05J_GPU_PEP_MODE_GDSC;
    if (tier >= NP05J_GPU_TIER_SLUMBER) return NP05J_GPU_PEP_MODE_CLOCKS;
    return NP05J_GPU_PEP_MODE_STUB;
}

/* Returns matching tier 0..4 if (disableIcg, sleepMode, pepMode) matches a standard tier, else 0xFFFFFFFF */
static inline DWORD Np05jGpuMatchExactTier(DWORD disableIcg, DWORD sleepMode, DWORD pepMode)
{
    for (DWORD t = 0; t <= NP05J_GPU_TIER_MAX; t++) {
        if (Np05jGpuTierIcgDisabled(t) == disableIcg &&
            Np05jGpuTierSleepMode(t)   == sleepMode &&
            Np05jGpuTierPepMode(t)     == pepMode) {
            return t;
        }
    }
    return 0xFFFFFFFFU;
}

/* Returns TRUE when reboot-sensitive GPU power keys (DisableICG, SleepMode, GpuSlumberPepMode) match tier */
static inline BOOL Np05jGpuPowerMatches(DWORD tier)
{
    WCHAR key[256], a8x[320];
    if (tier > NP05J_GPU_TIER_MAX) tier = NP05J_GPU_TIER_SAFE;
    if (Np05jRegGetDw(NP05J_PEP_PARAMS_KEY, L"GpuSlumberPepMode", 0xFFFFFFFFU) != Np05jGpuTierPepMode(tier)) {
        return FALSE;
    }
    if (!Np05jGpuFindKey(key, 256)) return TRUE;
    Np05jWcsCpy(a8x, 320, key); Np05jWcsCat(a8x, 320, L"\\Miniport\\GRAPHICS\\A8x");
    return Np05jRegGetDw(a8x, L"DisableICG", 0xFFFFFFFFU) == Np05jGpuTierIcgDisabled(tier) &&
           Np05jRegGetDw(a8x, L"SleepMode", 0xFFFFFFFFU)  == Np05jGpuTierSleepMode(tier);
}

/* Returns TRUE when both GPU power keys and DCVS preset (including ForceMaxPerf) match tier + preset */
static inline BOOL Np05jGpuPolicyMatches(DWORD tier, DWORD preset)
{
    WCHAR key[256], mp[320], dcvs[320];
    if (preset > 3U) preset = NP05J_GPU_PRESET_DEFAULT;
    if (!Np05jGpuPowerMatches(tier)) return FALSE;
    if (!Np05jGpuFindKey(key, 256)) return TRUE; /* nothing else to enforce */
    Np05jWcsCpy(mp, 320, key);   Np05jWcsCat(mp, 320, L"\\Miniport");
    Np05jWcsCpy(dcvs, 320, key); Np05jWcsCat(dcvs, 320, L"\\Miniport\\GRAPHICS\\DCVS");
    const NP05J_GPU_DCVS_PRESET* p = &kNp05jGpuPresets[preset];
    return Np05jRegGetDw(dcvs, L"SampleRate", 0U)       == p->SampleRate &&
           Np05jRegGetDw(dcvs, L"TargetBusyPct", 0U)    == p->TargetBusyPct &&
           Np05jRegGetDw(dcvs, L"DecreaseFilterBw", 0U) == p->DecreaseFilterBw &&
           Np05jRegGetDw(dcvs, L"GpuResetValue", 0U)    == p->GpuResetValue &&
           Np05jRegGetDw(dcvs, L"BusResetValue", 0U)    == p->BusResetValue &&
           Np05jRegGetDw(mp,   L"ForceMaxPerf", 0xFFFFFFFFU) == p->ForceMaxPerf;
}

/* Writes only the DCVS preset to the qcdx8480 adapter key (does not alter DisableICG/SleepMode/PEP) */
static inline BOOL Np05jGpuApplyDcvsPreset(DWORD preset)
{
    WCHAR key[256], mp[320], dcvs[320];
    if (preset > 3U) preset = NP05J_GPU_PRESET_DEFAULT;
    if (!Np05jGpuFindKey(key, 256)) return FALSE;
    Np05jWcsCpy(mp, 320, key);   Np05jWcsCat(mp, 320, L"\\Miniport");
    Np05jWcsCpy(dcvs, 320, key); Np05jWcsCat(dcvs, 320, L"\\Miniport\\GRAPHICS\\DCVS");
    const NP05J_GPU_DCVS_PRESET* p = &kNp05jGpuPresets[preset];
    BOOL ok = TRUE;
    ok &= Np05jRegSetDw(dcvs, L"SampleRate",       p->SampleRate);
    ok &= Np05jRegSetDw(dcvs, L"TargetBusyPct",    p->TargetBusyPct);
    ok &= Np05jRegSetDw(dcvs, L"IncreaseFilterBw", p->IncreaseFilterBw);
    ok &= Np05jRegSetDw(dcvs, L"DecreaseFilterBw", p->DecreaseFilterBw);
    ok &= Np05jRegSetDw(dcvs, L"GpuResetValue",    p->GpuResetValue);
    ok &= Np05jRegSetDw(dcvs, L"BusResetValue",    p->BusResetValue);
    ok &= Np05jRegSetDw(mp,   L"ForceMaxPerf",     p->ForceMaxPerf);
    return ok;
}

/* Writes ONLY reboot-sensitive GPU power tier keys (DisableICG + SleepMode + GpuSlumberPepMode)
 * without touching qcdx8480.inf v122 Tier B1 Miniport\GRAPHICS\DCVS keys! */
static inline BOOL Np05jGpuApplyPowerOnly(DWORD tier)
{
    WCHAR key[256], a8x[320];
    if (tier > NP05J_GPU_TIER_MAX) tier = NP05J_GPU_TIER_SAFE;

    BOOL hasGpuKey = Np05jGpuFindKey(key, 256);
    if (!hasGpuKey) {
        if (tier == NP05J_GPU_TIER_SAFE) {
            (void)Np05jSetPepParamDw(L"GpuSlumberPepMode", NP05J_GPU_PEP_MODE_STUB);
        }
        return FALSE;
    }

    BOOL ok = Np05jSetPepParamDw(L"GpuSlumberPepMode", Np05jGpuTierPepMode(tier));
    Np05jWcsCpy(a8x, 320, key); Np05jWcsCat(a8x, 320, L"\\Miniport\\GRAPHICS\\A8x");
    ok &= Np05jRegSetDw(a8x, L"DisableICG", Np05jGpuTierIcgDisabled(tier));
    ok &= Np05jRegSetDw(a8x, L"SleepMode",  Np05jGpuTierSleepMode(tier));
    return ok;
}

/* Writes tier (DisableICG + SleepMode + PEP GpuSlumberPepMode) + DCVS preset atomically */
static inline BOOL Np05jGpuApplyPolicy(DWORD tier, DWORD preset)
{
    if (preset > 3U) preset = NP05J_GPU_PRESET_DEFAULT;
    BOOL ok = Np05jGpuApplyPowerOnly(tier);
    if (!ok) return FALSE;
    ok &= Np05jGpuApplyDcvsPreset(preset);
    return ok;
}

/* Query latest EventRecordID in System channel (monotonic, 100% immune to pre-NTP RTC clock jumps). */
static inline ULONGLONG Np05jGetLatestSystemEventRecordId(void)
{
    typedef HANDLE (WINAPI *PFN_EQ)(HANDLE, LPCWSTR, LPCWSTR, DWORD);
    typedef BOOL   (WINAPI *PFN_EN)(HANDLE, DWORD, HANDLE*, DWORD, DWORD, PDWORD);
    typedef BOOL   (WINAPI *PFN_ER)(HANDLE, HANDLE, DWORD, DWORD, PVOID, PDWORD, PDWORD);
    typedef BOOL   (WINAPI *PFN_EC)(HANDLE);
    ULONGLONG recId = 0;
    HMODULE h = LoadLibraryW(L"wevtapi.dll");
    if (!h) return 0;
    PFN_EQ pQ = (PFN_EQ)GetProcAddress(h, "EvtQuery");
    PFN_EN pN = (PFN_EN)GetProcAddress(h, "EvtNext");
    PFN_ER pR = (PFN_ER)GetProcAddress(h, "EvtRender");
    PFN_EC pC = (PFN_EC)GetProcAddress(h, "EvtClose");
    if (pQ && pN && pR && pC) {
        /* 0x201 = EvtQueryChannelPath (0x1) | EvtQueryReverseDirection (0x200) */
        HANDLE rs = pQ(NULL, L"System", L"*", 0x201U);
        if (rs) {
            HANDLE ev = NULL;
            DWORD got = 0;
            if (pN(rs, 1, &ev, 1000, 0, &got) && got == 1 && ev) {
                WCHAR xml[2048];
                DWORD used = 0, propCnt = 0;
                /* 1 = EvtRenderEventXml */
                if (pR(NULL, ev, 1U, sizeof(xml) - sizeof(WCHAR), xml, &used, &propCnt) && used >= sizeof(WCHAR)) {
                    xml[used / sizeof(WCHAR)] = L'\0';
                    static const WCHAR tag[] = L"<EventRecordID>";
                    for (size_t i = 0; xml[i]; i++) {
                        size_t j = 0;
                        while (tag[j] && xml[i + j] == tag[j]) j++;
                        if (!tag[j]) {
                            ULONGLONG v = 0;
                            size_t k = i + j;
                            while (xml[k] >= L'0' && xml[k] <= L'9') {
                                v = v * 10ULL + (ULONGLONG)(xml[k] - L'0');
                                k++;
                            }
                            recId = v;
                            break;
                        }
                    }
                }
                pC(ev);
            }
            pC(rs);
        }
    }
    FreeLibrary(h);
    return recId;
}

static inline void Np05jGpuRecordApplied(DWORD tier, BOOL markPendingReboot)
{
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    ULONGLONG recId = Np05jGetLatestSystemEventRecordId();
    Np05jRegSetDw(NP05J_DAEMON_PARAMS_KEY, L"GpuTierApplied", tier);
    Np05jRegSetQw(NP05J_DAEMON_PARAMS_KEY, L"GpuTierAppliedTime",
        ((ULONGLONG)ft.dwHighDateTime << 32) | ft.dwLowDateTime);
    if (recId > 0ULL) {
        Np05jRegSetQw(NP05J_DAEMON_PARAMS_KEY, L"GpuTierAppliedRecId", recId);
    }
    if (markPendingReboot) {
        Np05jRegSetRuntimeDw(L"PendingReboot", 1U);
    }
}
