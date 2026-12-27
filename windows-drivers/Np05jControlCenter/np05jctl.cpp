/*
 * np05jctl.cpp — Native ARM64 Windows CLI for REDMAGIC Astra (NP05J, SM8750P)
 * Direct Win32 DeviceIoControl interface across all NP05J custom drivers & Phase 7 toggles.
 */

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "Np05jIoctls.h"
#include "Np05jGpuPolicy.h"

static BOOL SendDevIoctl(LPCWSTR path, DWORD ioctl, PVOID inBuf, DWORD inSz, PVOID outBuf, DWORD outSz)
{
    HANDLE h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD ret = 0;
    BOOL ok = DeviceIoControl(h, ioctl, inBuf, inSz, outBuf, outSz, &ret, NULL);
    CloseHandle(h);
    return ok;
}

static BOOL SendDevIoctlRead(LPCWSTR path, DWORD ioctl, PVOID outBuf, DWORD outSz, DWORD* outBytes)
{
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        h = CreateFileW(path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    }
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD ret = 0;
    BOOL ok = DeviceIoControl(h, ioctl, NULL, 0, outBuf, outSz, &ret, NULL);
    CloseHandle(h);
    if (outBytes) *outBytes = ret;
    return ok;
}

static BOOL WriteRegDword(LPCWSTR subkey, LPCWSTR name, DWORD val)
{
    HKEY hk = NULL;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, subkey, 0, NULL, 0, KEY_SET_VALUE, NULL, &hk, NULL) != ERROR_SUCCESS) {
        return FALSE;
    }
    LONG rc = RegSetValueExW(hk, name, 0, REG_DWORD, (const BYTE*)&val, sizeof(val));
    RegCloseKey(hk);
    return rc == ERROR_SUCCESS;
}

static DWORD ReadRegDword(LPCWSTR subkey, LPCWSTR name, DWORD defVal)
{
    HKEY hk = NULL;
    DWORD val = defVal, sz = sizeof(val);
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey, 0, KEY_READ, &hk) == ERROR_SUCCESS) {
        RegQueryValueExW(hk, name, NULL, NULL, (LPBYTE)&val, &sz);
        RegCloseKey(hk);
    }
    return val;
}

static void CopyWStr(WCHAR* dst, size_t cchDst, LPCWSTR src)
{
    size_t i = 0;
    if (!dst || cchDst == 0) return;
    while (src && src[i] && i + 1 < cchDst) {
        dst[i] = src[i];
        i++;
    }
    dst[i] = L'\0';
}

static void CatWStr(WCHAR* dst, size_t cchDst, LPCWSTR src)
{
    size_t len = 0;
    if (!dst || cchDst == 0) return;
    while (len < cchDst && dst[len]) len++;
    size_t i = 0;
    while (src && src[i] && len + 1 < cchDst) {
        dst[len++] = src[i++];
    }
    dst[len] = L'\0';
}

static void WStrToAscii(LPCWSTR src, char* dst, size_t cchDst)
{
    size_t i = 0;
    if (!dst || cchDst == 0) return;
    while (src && src[i] && i + 1 < cchDst) {
        WCHAR ch = src[i];
        dst[i] = (ch >= 0x20 && ch <= 0x7E) ? (char)ch : '?';
        i++;
    }
    dst[i] = '\0';
}

static BOOL FindGpuAdapterRegKey(WCHAR* outSubkey, size_t cchOut, WCHAR* outIdx = NULL, size_t cchIdx = 0)
{
    return Np05jGpuFindKeyEx(outSubkey, cchOut, outIdx, cchIdx);
}

static BOOL ReadRegStringAscii(LPCWSTR subkey, LPCWSTR name, char* outBuf, size_t cchOut)
{
    HKEY hk = NULL;
    WCHAR wbuf[256] = {};
    DWORD type = 0, cb = sizeof(wbuf) - sizeof(WCHAR);
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey, 0, KEY_READ, &hk) != ERROR_SUCCESS) {
        return FALSE;
    }
    LONG rc = RegQueryValueExW(hk, name, NULL, &type, (LPBYTE)wbuf, &cb);
    RegCloseKey(hk);
    if (rc != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ)) {
        return FALSE;
    }
    wbuf[255] = L'\0';
    WStrToAscii(wbuf, outBuf, cchOut);
    return TRUE;
}

static void PrintGpuClampStatsLine()
{
    NP05J_GPU_CLAMP_STATS gc = {};
    DWORD retBytes = 0;
    BOOL ok = SendDevIoctlRead(NP05J_UNIFIED_THERM_WIN32_PATH, IOCTL_NP05J_GET_GPU_CLAMP_STATS, &gc, sizeof(gc), &retBytes);
    if (!ok || retBytes < sizeof(gc)) {
        retBytes = 0;
        ok = SendDevIoctlRead(NP05J_THERM_WIN32_PATH, IOCTL_NP05J_GET_GPU_CLAMP_STATS, &gc, sizeof(gc), &retBytes);
    }
    if (ok && retBytes >= sizeof(gc) && gc.Version == NP05J_GPU_CLAMP_STATS_VERSION) {
        ULONG fMin = (gc.FreqAppliedMinPstate <= NP05J_GPU_FREQ_MAX_VALID_PSTATE) ? gc.FreqAppliedMinPstate : gc.FreqTargetMinPstate;
        ULONG fMax = (gc.FreqAppliedMaxPstate <= NP05J_GPU_FREQ_MAX_VALID_PSTATE) ? gc.FreqAppliedMaxPstate : gc.FreqTargetMaxPstate;
        ULONG bMin = (gc.BwAppliedMinPstate <= NP05J_GPU_BW_MAX_VALID_PSTATE) ? gc.BwAppliedMinPstate : gc.BwTargetMinPstate;
        ULONG bMax = (gc.BwAppliedMaxPstate <= NP05J_GPU_BW_MAX_VALID_PSTATE) ? gc.BwAppliedMaxPstate : gc.BwTargetMaxPstate;
        printf("[GPU Clmp] [FreqClamp]=[P%lu..P%lu](%lu..%luMHz) [BwClamp]=[P%lu..P%lu](%lu..%luMB/s) | Prof=%s(%s) %s DispOff=%lu | Writes=%lu Cb=%lu\n",
            fMin, fMax, (ULONG)Np05jGpuFreqPstateToMhz(fMin), (ULONG)Np05jGpuFreqPstateToMhz(fMax),
            bMin, bMax, (ULONG)Np05jGpuBwPstateToMbs(bMin), (ULONG)Np05jGpuBwPstateToMbs(bMax),
            Np05jPowerProfileName(gc.ActiveProfile), Np05jPowerSourceName(gc.ActiveSource),
            gc.IsDcPower ? "DC" : "AC", (ULONG)gc.DisplayOff, (ULONG)gc.WriteCount, (ULONG)gc.ProfileCbCount);
    } else {
        printf("[GPU Clmp] Live Freq/BW clamp telemetry unavailable (requires Np05jUnifiedThermalGov v6.9.4.0+)\n");
    }
}

static void PrintPowerProfileStatusLine(bool verbose)
{
    NP05J_PEP_POWER_PROFILE_STATUS ps = {};
    DWORD retBytes = 0;
    if (SendDevIoctlRead(NP05J_PEP_WIN32_PATH, IOCTL_NP05J_PEP_GET_POWER_PROFILE, &ps, sizeof(ps), &retBytes) &&
        retBytes >= sizeof(NP05J_POWER_PROFILE_MSG) &&
        ps.Msg.Version == NP05J_POWER_PROFILE_VERSION) {
        const NP05J_POWER_PROFILE_MSG& m = ps.Msg;
        bool hasExt = (retBytes >= sizeof(NP05J_PEP_POWER_PROFILE_STATUS));
        printf("[Profile ] %s (Src=%s WinEPM=%s %s ES=%s DispOff=%lu KEP5=%u NoPark=%u) | CLU0=%u..%u%%(%uM) CLU1=%u..%u%%(%uM) | DDR=%u..%uM(%luM) SH0=%u..%uM(%luM)\n",
            Np05jPowerProfileName(m.EffectiveProfile),
            Np05jPowerSourceName(m.ActiveSource),
            Np05jWinEpmName(m.WinEffectiveMode),
            m.IsDcPower ? "DC" : "AC",
            m.EnergySaverOn ? "ON" : "OFF",
            (ULONG)m.DisplayOff,
            (m.Flags & NP05J_POWER_FLAG_KEP5_ACTIVE) ? 1U : 0U,
            (m.Flags & NP05J_POWER_FLAG_LOCK_NO_PARK) ? 1U : 0U,
            (unsigned)m.Dom0FloorPct, (unsigned)m.Dom0CapPct, (unsigned)m.Dom0CurMhz,
            (unsigned)m.Dom1FloorPct, (unsigned)m.Dom1CapPct, (unsigned)m.Dom1CurMhz,
            (unsigned)m.Mc0MinMhz, (unsigned)m.Mc0MaxMhz, hasExt ? (ULONG)ps.ActiveDdrMhz : 0UL,
            (unsigned)m.Sh0MinMhz, (unsigned)m.Sh0MaxMhz, hasExt ? (ULONG)ps.ActiveShubMhz : 0UL);
        if (verbose && hasExt) {
            printf("  Target   : GPU [FreqClamp]=[P%u..P%u](%lu..%luMHz) [BwClamp]=[P%u..P%u](%lu..%luMB/s) | CapMhz=%lu/%lu | Manual=%s(%u) GameSw=%s(%u)\n",
                (unsigned)m.GpuFreqMinPstate, (unsigned)m.GpuFreqMaxPstate,
                (ULONG)Np05jGpuFreqPstateToMhz(m.GpuFreqMinPstate), (ULONG)Np05jGpuFreqPstateToMhz(m.GpuFreqMaxPstate),
                (unsigned)m.GpuBwMinPstate, (unsigned)m.GpuBwMaxPstate,
                (ULONG)Np05jGpuBwPstateToMbs(m.GpuBwMinPstate), (ULONG)Np05jGpuBwPstateToMbs(m.GpuBwMaxPstate),
                (ULONG)ps.Dom0CapMhz, (ULONG)ps.Dom1CapMhz,
                Np05jPowerProfileName(ps.ManualProfile), (m.Flags & NP05J_POWER_FLAG_MANUAL_LOCK_ACTIVE) ? 1U : 0U,
                Np05jPowerProfileName(ps.GameSwitchProfile), (m.Flags & NP05J_POWER_FLAG_GAMESWITCH_ACTIVE) ? 1U : 0U);
            printf("  Events   : Seq=%lu CallbackBcasts=%lu WinEpmCbs=%lu KernelEpmReg=%u\n",
                (ULONG)m.Sequence, (ULONG)ps.CallbackNotifyCount, (ULONG)ps.WinEpmCallbackCount,
                (m.Flags & NP05J_POWER_FLAG_WIN_EPM_REGISTERED) ? 1U : 0U);
        }
    } else {
        printf("[Profile ] Native PEP power profile unavailable (requires qcpep8750 v6.12.23.0+ & Admin)\n");
    }
}

static void PrintGpuStatus(BOOL hasTz, const NP05J_THERM_ZONES& tz)
{
    WCHAR gpuKey[256] = {}, idxW[16] = {};
    if (!FindGpuAdapterRegKey(gpuKey, 256, idxW, 16)) {
        printf("[GPU     ] Offline (Adreno 830 class key not present)\n");
        return;
    }

    WCHAR mpKey[320], dcvsKey[320], a8xKey[320];
    CopyWStr(mpKey, 320, gpuKey);   CatWStr(mpKey, 320, L"\\Miniport");
    CopyWStr(dcvsKey, 320, gpuKey); CatWStr(dcvsKey, 320, L"\\Miniport\\GRAPHICS\\DCVS");
    CopyWStr(a8xKey, 320, gpuKey);  CatWStr(a8xKey, 320, L"\\Miniport\\GRAPHICS\\A8x");

    char idxA[16] = {}, acpiFile[128] = "unknown";
    WStrToAscii(idxW, idxA, sizeof(idxA));
    ReadRegStringAscii(gpuKey, L"AcpiBaseFile", acpiFile, sizeof(acpiFile));

    DWORD sampleRate = ReadRegDword(dcvsKey, L"SampleRate", 165);
    DWORD busyPct    = ReadRegDword(dcvsKey, L"TargetBusyPct", 42);
    DWORD incBw      = ReadRegDword(dcvsKey, L"IncreaseFilterBw", 1048576);
    DWORD decBw      = ReadRegDword(dcvsKey, L"DecreaseFilterBw", 9830);
    DWORD gpuRst     = ReadRegDword(dcvsKey, L"GpuResetValue", 967000000);
    DWORD busRst     = ReadRegDword(dcvsKey, L"BusResetValue", 14745);
    DWORD maxPerf    = ReadRegDword(mpKey, L"ForceMaxPerf", 0);
    DWORD gmemPool   = ReadRegDword(a8xKey, L"GmemPreemptPoolSize", 0);

    if (hasTz) {
        printf("[GPU     ] #%s %s | DCVS %luHz Busy=%lu%% Inc/Dec=%.2f/%.2fHz | Rst=%luM/%luMBs | MaxPerf=%lu Preempt=%luMB | %.1fC\n",
            idxA, acpiFile, sampleRate, busyPct, incBw / 65536.0, decBw / 65536.0,
            gpuRst / 1000000UL, busRst, maxPerf, gmemPool, tz.GpuDeciC / 10.0);
    } else {
        printf("[GPU     ] #%s %s | DCVS %luHz Busy=%lu%% Inc/Dec=%.2f/%.2fHz | Rst=%luM/%luMBs | MaxPerf=%lu Preempt=%luMB\n",
            idxA, acpiFile, sampleRate, busyPct, incBw / 65536.0, decBw / 65536.0,
            gpuRst / 1000000UL, busRst, maxPerf, gmemPool);
    }
    PrintGpuClampStatsLine();
}

static int ApplyGpuMode(const char* mode, bool quiet)
{
    DWORD preset = 0xFFFFFFFFU;
    for (DWORD i = 0; i < 4; i++) {
        if (_stricmp(mode, kNp05jGpuPresetNames[i]) == 0) preset = i;
    }
    if (preset == 0xFFFFFFFFU) {
        if (!quiet) printf("Unknown GPU mode: %s (use eco|balance|rise|diablo)\n", mode);
        return 1;
    }
    Np05jRegSetDw(NP05J_DAEMON_PARAMS_KEY, L"GpuDcvsPreset", preset); /* daemon keeps it enforced */
    BOOL ok = Np05jGpuApplyDcvsPreset(preset);
    if (!quiet) {
        const NP05J_GPU_DCVS_PRESET* c = &kNp05jGpuPresets[preset];
        printf("[%s] GPU mode '%s' (DCVS=%luHz Busy=%lu%% Inc=%.1fHz Dec=%.2fHz Rst=%luMHz/%luMBs MaxPerf=%lu; reboot to apply)\n",
            ok ? "OK" : "ERR", mode, c->SampleRate, c->TargetBusyPct,
            c->IncreaseFilterBw / 65536.0, c->DecreaseFilterBw / 65536.0,
            c->GpuResetValue / 1000000UL, c->BusResetValue, c->ForceMaxPerf);
    }
    return ok ? 0 : 1;
}

static int ApplyGpuTier(const char* arg)
{
    DWORD tier = 0xFFFFFFFFU;
    bool aliasStock = false;
    if (_stricmp(arg, "stock") == 0) {
        tier = NP05J_GPU_TIER_ICG;
        aliasStock = true;
    } else {
        for (DWORD i = 0; i <= NP05J_GPU_TIER_MAX; i++) {
            if (_stricmp(arg, kNp05jGpuTierNames[i]) == 0 || (arg[0] == (char)('0' + i) && arg[1] == '\0')) {
                tier = i;
            }
        }
    }
    if (tier == 0xFFFFFFFFU) {
        printf("Unknown GPU tier: %s (use safe|icg|ifpc|slumber|deep|stock or 0..4)\n", arg);
        return 1;
    }
    DWORD enforceDcvs = Np05jRegGetDw(NP05J_DAEMON_PARAMS_KEY, L"EnforceDcvsRegistry", 0U);
    DWORD preset = Np05jRegGetDw(NP05J_DAEMON_PARAMS_KEY, L"GpuDcvsPreset", NP05J_GPU_PRESET_DEFAULT);
    if (preset > 3U) preset = NP05J_GPU_PRESET_DEFAULT;
    /* Explicit user choice clears custom mode and re-arms the auto-rollback ceiling */
    Np05jRegSetDw(NP05J_DAEMON_PARAMS_KEY, L"GpuPolicyCustom", 0U);
    Np05jRegSetDw(NP05J_DAEMON_PARAMS_KEY, L"GpuPowerTier", tier);
    Np05jRegSetDw(NP05J_DAEMON_PARAMS_KEY, L"GpuTierMaxSafe", NP05J_GPU_TIER_MAX);
    BOOL ok = enforceDcvs ? Np05jGpuApplyPolicy(tier, preset) : Np05jGpuApplyPowerOnly(tier);
    if (ok) Np05jGpuRecordApplied(tier, TRUE);
    printf("[%s] GPU power tier -> %s%s (DisableICG=%lu SleepMode=%lu GpuSlumberPepMode=%lu[%s]). Reboot to apply; auto-rollback armed.\n",
        ok ? "OK" : "ERR", kNp05jGpuTierNames[tier],
        aliasStock ? " (alias 'stock'; use 'slumber'/'deep' for PEP clock/CX-GDSC)" : "",
        Np05jGpuTierIcgDisabled(tier), Np05jGpuTierSleepMode(tier),
        Np05jGpuTierPepMode(tier), kNp05jGpuPepModeNames[Np05jGpuTierPepMode(tier)]);
    return ok ? 0 : 1;
}

static int ApplyGpuCustomTriple(DWORD disableIcg, DWORD sleepMode, DWORD pepMode)
{
    if (disableIcg > 1U || (sleepMode != 0U && sleepMode != 3U) || pepMode > NP05J_GPU_PEP_MODE_MAX) {
        printf("[ERR] Invalid GPU power tuple (DisableICG=%lu SleepMode=%lu PepMode=%lu)\n",
            disableIcg, sleepMode, pepMode);
        return 1;
    }
    DWORD matched = Np05jGpuMatchExactTier(disableIcg, sleepMode, pepMode);
    if (matched != 0xFFFFFFFFU) {
        return ApplyGpuTier(kNp05jGpuTierNames[matched]);
    }
    WCHAR key[256], a8x[320];
    BOOL ok = Np05jRegSetDw(NP05J_PEP_PARAMS_KEY, L"GpuSlumberPepMode", pepMode);
    if (Np05jGpuFindKey(key, 256)) {
        Np05jWcsCpy(a8x, 320, key); Np05jWcsCat(a8x, 320, L"\\Miniport\\GRAPHICS\\A8x");
        ok &= Np05jRegSetDw(a8x, L"DisableICG", disableIcg);
        ok &= Np05jRegSetDw(a8x, L"SleepMode",  sleepMode);
    } else {
        ok = FALSE;
    }
    if (ok) {
        FILETIME ft;
        GetSystemTimeAsFileTime(&ft);
        Np05jRegSetDw(NP05J_DAEMON_PARAMS_KEY, L"GpuPolicyCustom", 1U);
        Np05jRegSetDw(NP05J_DAEMON_PARAMS_KEY, L"GpuTierMaxSafe", NP05J_GPU_TIER_MAX);
        Np05jRegSetQw(NP05J_DAEMON_PARAMS_KEY, L"GpuTierAppliedTime",
            ((ULONGLONG)ft.dwHighDateTime << 32) | ft.dwLowDateTime);
        Np05jRegSetRuntimeDw(L"PendingReboot", 1U);
    }
    printf("[%s] Custom GPU power (DisableICG=%lu SleepMode=%lu GpuSlumberPepMode=%lu[%s]). Reboot to apply; auto-rollback armed.\n",
        ok ? "OK" : "ERR", disableIcg, sleepMode, pepMode, kNp05jGpuPepModeNames[pepMode]);
    return ok ? 0 : 1;
}

static void ReadCurrentGpuPowerTriple(DWORD* outDisableIcg, DWORD* outSleepMode, DWORD* outPepMode)
{
    WCHAR key[256], a8x[320];
    DWORD disIcg = 1U, sleep = 0U;
    if (Np05jGpuFindKey(key, 256)) {
        Np05jWcsCpy(a8x, 320, key); Np05jWcsCat(a8x, 320, L"\\Miniport\\GRAPHICS\\A8x");
        disIcg = Np05jRegGetDw(a8x, L"DisableICG", 1U);
        sleep  = Np05jRegGetDw(a8x, L"SleepMode", 0U);
    }
    DWORD pep = Np05jRegGetDw(NP05J_PEP_PARAMS_KEY, L"GpuSlumberPepMode", 0U);
    if (disIcg > 1U) disIcg = 1U;
    if (sleep != 3U) sleep = 0U;
    if (pep > NP05J_GPU_PEP_MODE_MAX) pep = 0U;
    if (outDisableIcg) *outDisableIcg = disIcg;
    if (outSleepMode)  *outSleepMode  = sleep;
    if (outPepMode)    *outPepMode    = pep;
}

static void PrintGpuPepStatsLine()
{
    NP05J_PEP_GPU_STATS st = {};
    DWORD retBytes = 0;
    if (SendDevIoctlRead(NP05J_PEP_WIN32_PATH, IOCTL_NP05J_PEP_GET_GPU_STATS, &st, sizeof(st), &retBytes) &&
        retBytes >= sizeof(st) &&
        st.Version == NP05J_PEP_GPU_STATS_VERSION &&
        st.StructSize >= sizeof(st)) {
        const char* modeName = (st.GpuSlumberPepMode <= NP05J_GPU_PEP_MODE_MAX)
            ? kNp05jGpuPepModeNames[st.GpuSlumberPepMode] : "?";
        ULONG gxPwr = (st.LiveGxGdscr >> 31) & 1UL;
        ULONG cxPwr = (st.LiveCxGdscr >> 31) & 1UL;
        ULONG gmuOff = (st.LiveGmuCbcr >> 31) & 1UL;
        const char* ifpcTag = ((st.MmioMappedMask & 4UL) && st.Comp1FState == 0UL && gxPwr == 0UL) ? ",IFPC" : "";
        printf("[GPU PEP ] Mode=%lu(%s) Reg=%lu FState=F%lu | Slumber=%lu/%lu | ClkGate=%lu/%lu(to=%lu) | CxGdsc=%lu/%lu(to=%lu) Rst=%lu\n",
            st.GpuSlumberPepMode, modeName, st.Gpu0Registered, st.Comp1FState,
            st.F0ToF1Count, st.F1ToF0Count,
            st.ClkGateCount, st.ClkUngateCount, st.ClkPollTimeouts,
            st.CxGdscCollapseCount, st.CxGdscUncollapseCount, st.CxGdscTimeouts,
            st.GfxResetCount);
        printf("[GPU Reg ] GX=0x%08lX(PWR=%lu%s) CX=0x%08lX(PWR=%lu) GMU_CBCR=0x%08lX(OFF=%lu) | MMIO=0x%lX Set0=%lu Set2=%lu\n",
            st.LiveGxGdscr, gxPwr, ifpcTag,
            st.LiveCxGdscr, cxPwr,
            st.LiveGmuCbcr, gmuOff,
            st.MmioMappedMask, st.Comp1PStateSet0, st.Comp1PStateSet2);
    } else {
        DWORD regPep = Np05jRegGetDw(NP05J_PEP_PARAMS_KEY, L"GpuSlumberPepMode", 0U);
        const char* modeName = (regPep <= NP05J_GPU_PEP_MODE_MAX) ? kNp05jGpuPepModeNames[regPep] : "?";
        printf("[GPU PEP ] Live telemetry unavailable (reg GpuSlumberPepMode=%lu(%s); requires qcpep8750 v6.0+ / Np05jStubPep & Admin)\n",
            regPep, modeName);
    }
}

static void PrintCpuPpmStatsLine()
{
    NP05J_PEP_PPM_STATS pm = {};
    DWORD retBytes = 0;
    if (SendDevIoctlRead(NP05J_PEP_WIN32_PATH, IOCTL_NP05J_PEP_GET_PPM_STATS, &pm, sizeof(pm), &retBytes) &&
        retBytes >= NP05J_PEP_PPM_STATS_V1_SIZE &&
        pm.Version >= 1UL &&
        pm.StructSize >= NP05J_PEP_PPM_STATS_V1_SIZE) {
        const char* regSrc = (pm.PoFxRegSource == 1UL) ? "DriverEntry"
                           : ((pm.PoFxRegSource == 2UL) ? "PrepareHw" : "None");
        if (pm.Version >= 2UL && retBytes >= sizeof(pm) && pm.StructSize >= sizeof(pm)) {
            printf("[CPU PPM ] PoFx=%s(0x%08lX) SCMI=%lu(var=0x%08lX/%luB) CPUs=0x%02lX Park=0x%02lX LPI=%lu | Dom0=%luMHz(%lu/%lu/%lu,%lu) Dom1=%luMHz(%lu/%lu/%lu,%lu) | Cap=%lu PerfSet=%lu Idle=%lu Fb=%lu ParkSel=%lu/%lu | Seen=0x%llX\n",
                regSrc, pm.PoFxRegStatus, pm.ScmiPepReady, pm.PpmUefiVarStatus, pm.PpmUefiVarLen,
                pm.CpuAcceptedMask, pm.ParkedCpuMask, pm.PpmLpiStateCount,
                pm.Dom0CurMhz, pm.Dom0MinMhz, pm.Dom0NomMhz, pm.Dom0MaxMhz, pm.Dom0StateCount,
                pm.Dom1CurMhz, pm.Dom1MinMhz, pm.Dom1NomMhz, pm.Dom1MaxMhz, pm.Dom1StateCount,
                pm.PpmQueryCapCount, pm.PpmPerfSetCount, pm.PpmIdleExecCount, pm.PpmFeedbackReadCount,
                pm.PpmParkSelCount, pm.PpmParkMaskCount, (unsigned long long)pm.PpmSeenMask);
        } else {
            printf("[CPU PPM ] PoFx=%s(0x%08lX) SCMI=%lu(var=0x%08lX/%luB) CPUs=0x%02lX Park=0x%02lX | Dom0=%luMHz(%lu..%lu,%lu) Dom1=%luMHz(%lu..%lu,%lu) | Cap=%lu PerfSet=%lu Idle=%lu ParkSel=%lu/%lu\n",
                regSrc, pm.PoFxRegStatus, pm.ScmiPepReady, pm.PpmUefiVarStatus, pm.PpmUefiVarLen,
                pm.CpuAcceptedMask, pm.ParkedCpuMask,
                pm.Dom0CurMhz, pm.Dom0MinMhz, pm.Dom0MaxMhz, pm.Dom0StateCount,
                pm.Dom1CurMhz, pm.Dom1MinMhz, pm.Dom1MaxMhz, pm.Dom1StateCount,
                pm.PpmQueryCapCount, pm.PpmPerfSetCount, pm.PpmIdleExecCount,
                pm.PpmParkSelCount, pm.PpmParkMaskCount);
        }
    } else {
        printf("[CPU PPM ] Live telemetry unavailable (requires qcpep8750 v6.0+ / Np05jStubPep & Admin)\n");
    }
}

static void PrintNativePepStatsLine()
{
    NP05J_PEP_NATIVE_STATS ns = {};
    DWORD retBytes = 0;
    if (SendDevIoctlRead(NP05J_PEP_WIN32_PATH, IOCTL_NP05J_PEP_GET_NATIVE_STATS, &ns, sizeof(ns), &retBytes) &&
        retBytes >= sizeof(ns) &&
        ns.Version == NP05J_PEP_NATIVE_STATS_VERSION) {
        printf("[PEP v6.0] DryRun=%lu S0ix=%lu QMP=%lu NoPark=%lu | CmdDB=%lu(VRM=%lu) | AMC=%lu Slp=%lu Wk=%lu TO=%lu | Sweep=0x%lX/Off=0x%lX/Blk=%lu | DPM=%lu(CD=%lu) | AOSD=%lu CXSD=%lu DDR=%lu | XPU_Blk=%lu QMP=%lu/%lu\n",
            ns.RailArbiterDryRun, ns.EnableCoordS0ix, ns.EnableAossQmp, ns.LockIntSteerNoPark,
            ns.CmdDbValid, ns.CmdDbVrmCount,
            ns.RpmhAmcSubmits, ns.RpmhSleepPrograms, ns.RpmhWakePrograms, ns.RpmhTimeouts,
            ns.RailSweepCandidates, ns.RailSweepActualOff, ns.RailSweepBlockedHardOff,
            ns.DpmActiveDevices, ns.DpmCrashdumpDevices,
            ns.AosdCount, ns.CxsdCount, ns.DdrSleepCount,
            ns.XpuBlockedTotal, ns.QmpTxCount, ns.QmpSuppressedCount);
    }
}

static void PrintKep5AeobStatsLine()
{
    NP05J_PEP_KEP5_AEOB_STATS ks = {};
    DWORD retBytes = 0;
    DWORD regKep5 = ReadRegDword(L"SYSTEM\\CurrentControlSet\\Control\\NP05J", L"Kep5Active", 0U);
    if (SendDevIoctlRead(NP05J_PEP_WIN32_PATH, IOCTL_NP05J_PEP_GET_KEP5_AEOB, &ks, sizeof(ks), &retBytes) &&
        retBytes >= sizeof(ks) &&
        ks.Version == NP05J_KEP5_AEOB_STATS_VERSION) {
        printf("[KEP5/AoB] KEP5=%lu(Mbx=%lu/%lu Flg=0x%lX Ovr=%lu Reg=%lu NoPark=%lu) | AeoB=%lu(src=%lu devs=%lu acpi=%lu dpm=%lu fs=%lu) | CX_GDSC(gpu=%lu smmu=%lu def=%lu on=%lu off=%lu) | VCLK(tcu=%lu/%lu gpucc=%lu/%lu gcc=%lu/%lu)\n",
            (ULONG)ks.Kep5AntiVgicActive, (ULONG)ks.Kep5MailboxValid, (ULONG)ks.Kep5MailboxArmed,
            (ULONG)ks.Kep5MailboxFlags, (ULONG)ks.Kep5Override, (ULONG)regKep5, (ULONG)ks.LockIntSteerNoPark,
            (ULONG)ks.AeobGraphValid, (ULONG)ks.AeobSource, (ULONG)ks.AeobDeviceCount,
            (ULONG)ks.AeobAcpiPrepHits, (ULONG)ks.AeobDpmRegCount, (ULONG)ks.AeobFStateExecCount,
            (ULONG)ks.Gpu0CxGdscVote, (ULONG)ks.SmmuCxGdscRefCount, (ULONG)ks.CxGdscDeferCount,
            (ULONG)ks.CxGdscSmmuOnCount, (ULONG)ks.CxGdscSmmuOffCount,
            (ULONG)ks.VclkMmuTcuRef, (ULONG)ks.VclkMmuTcuVotes,
            (ULONG)ks.VclkGpuCcSmmuRef, (ULONG)ks.VclkGpuCcSmmuVotes,
            (ULONG)ks.VclkGccGpuSmmuRef, (ULONG)ks.VclkGccGpuSmmuVotes);
    } else {
        printf("[KEP5/AoB] RegKep5Active=%lu (live KEP5/AeoB v2 telemetry requires qcpep8750 v6.13.0.0+ & Admin)\n",
            (ULONG)regKep5);
    }
}

static void PrintBtUar1TelemetryLine()
{
    DWORD regCnt  = Np05jRegGetDw(NP05J_PEP_PARAMS_KEY, L"Uar1RegCount", 0U);
    DWORD pwrCnt  = Np05jRegGetDw(NP05J_PEP_PARAMS_KEY, L"Uar1PwrCtrlCount", 0U);
    DWORD lastReq = Np05jRegGetDw(NP05J_PEP_PARAMS_KEY, L"Uar1LastReq", 0U);
    DWORD lastIdx = Np05jRegGetDw(NP05J_PEP_PARAMS_KEY, L"Uar1LastIdx", 0U);
    DWORD lastCfg = Np05jRegGetDw(NP05J_PEP_PARAMS_KEY, L"Uar1LastCfg", 0U);
    DWORD lastM   = Np05jRegGetDw(NP05J_PEP_PARAMS_KEY, L"Uar1LastM", 0U);
    DWORD lastN   = Np05jRegGetDw(NP05J_PEP_PARAMS_KEY, L"Uar1LastN", 0U);
    DWORD lastD   = Np05jRegGetDw(NP05J_PEP_PARAMS_KEY, L"Uar1LastD", 0U);
    DWORD lastDfs = Np05jRegGetDw(NP05J_PEP_PARAMS_KEY, L"Uar1LastDfsr", 0U);
    DWORD toCnt   = Np05jRegGetDw(NP05J_PEP_PARAMS_KEY, L"Uar1Timeouts", 0U);
    printf("[BT UAR1 ] Reg=%lu PwrCtrl=%lu LastReq=%lu Idx=%lu TO=%lu | CFG=0x%08lX M=0x%lX N=0x%lX D=0x%lX DFSR=0x%lX\n",
        regCnt, pwrCnt, lastReq, lastIdx, toCnt, lastCfg, lastM, lastN, lastD, lastDfs);
}

static void PrintGpuPolicyLine()
{
    DWORD req    = Np05jRegGetDw(NP05J_DAEMON_PARAMS_KEY, L"GpuPowerTier", NP05J_GPU_TIER_DEFAULT);
    DWORD app    = Np05jRegGetDw(NP05J_DAEMON_PARAMS_KEY, L"GpuTierApplied", 0xFFFFFFFFU);
    DWORD maxS   = Np05jRegGetDw(NP05J_DAEMON_PARAMS_KEY, L"GpuTierMaxSafe", NP05J_GPU_TIER_MAX);
    DWORD rb     = Np05jRegGetDw(NP05J_DAEMON_PARAMS_KEY, L"GpuRollbackCount", 0);
    DWORD autoRb = Np05jRegGetDw(NP05J_DAEMON_PARAMS_KEY, L"GpuAutoRollback", 1);
    DWORD custom = Np05jRegGetDw(NP05J_DAEMON_PARAMS_KEY, L"GpuPolicyCustom", 0);
    DWORD pr     = Np05jRegGetDw(NP05J_DAEMON_PARAMS_KEY, L"GpuDcvsPreset", NP05J_GPU_PRESET_DEFAULT);
    DWORD pend   = Np05jRegGetRuntimeDw(L"PendingReboot", 0);
    DWORD pep    = Np05jRegGetDw(NP05J_PEP_PARAMS_KEY, L"GpuSlumberPepMode", 0);
    WCHAR key[256], a8x[320];
    DWORD icgOff = 0xFFFFFFFFU, sleep = 0xFFFFFFFFU;
    if (Np05jGpuFindKey(key, 256)) {
        Np05jWcsCpy(a8x, 320, key); Np05jWcsCat(a8x, 320, L"\\Miniport\\GRAPHICS\\A8x");
        icgOff = Np05jRegGetDw(a8x, L"DisableICG", 0xFFFFFFFFU);
        sleep  = Np05jRegGetDw(a8x, L"SleepMode", 0xFFFFFFFFU);
    }
    const char* sleepDesc = (sleep == 0U) ? "OFF" : ((sleep == 3U) ? "IFPC" : ((sleep == 0xFFFFFFFFU) ? "?" : "coerced->0"));
    const char* pepDesc   = (pep <= NP05J_GPU_PEP_MODE_MAX) ? kNp05jGpuPepModeNames[pep] : "?";
    const char* stateTag  = custom ? (pend ? "custom,pending-reboot" : "custom") : (pend ? "pending-reboot" : "active");
    printf("[GPU Pol ] Tier req=%s applied=%s max=%s [%s] | ICG=%s Sleep=%ld(%s) Pep=%lu(%s) | Preset=%s | AutoRB=%s(%lu)\n",
        req <= NP05J_GPU_TIER_MAX ? kNp05jGpuTierNames[req] : "?",
        app <= NP05J_GPU_TIER_MAX ? kNp05jGpuTierNames[app] : "none",
        maxS <= NP05J_GPU_TIER_MAX ? kNp05jGpuTierNames[maxS] : "?",
        stateTag,
        icgOff == 0 ? "on" : (icgOff == 1 ? "off" : "?"),
        (long)sleep, sleepDesc,
        pep, pepDesc,
        pr <= 3 ? kNp05jGpuPresetNames[pr] : "?",
        autoRb ? "on" : "off", rb);
    PrintGpuPepStatsLine();
}

static int HandleGpuCommand(int argc, char** argv)
{
    if (argc < 3 || _stricmp(argv[2], "status") == 0) {
        NP05J_THERM_ZONES tz = {};
        BOOL hasTz = SendDevIoctl(NP05J_THERM_WIN32_PATH, IOCTL_NP05J_GET_THERMAL_ZONES, NULL, 0, &tz, sizeof(tz));
        PrintGpuStatus(hasTz, tz);
        PrintGpuPolicyLine();
        return 0;
    }
    if (_stricmp(argv[2], "mode") == 0 && argc >= 4) {
        return ApplyGpuMode(argv[3], false);
    }
    if (_stricmp(argv[2], "tier") == 0 && argc >= 4) {
        return ApplyGpuTier(argv[3]);
    }
    if (_stricmp(argv[2], "icg") == 0 && argc >= 4) {
        DWORD disIcg = 0, sleep = 0, pep = 0;
        ReadCurrentGpuPowerTriple(&disIcg, &sleep, &pep);
        if (_stricmp(argv[3], "on") == 0 || strcmp(argv[3], "1") == 0) {
            disIcg = 0U; /* DisableICG=0 -> ICG ON */
        } else if (_stricmp(argv[3], "off") == 0 || strcmp(argv[3], "0") == 0) {
            disIcg = 1U; /* DisableICG=1 -> ICG OFF */
        } else {
            printf("Unknown ICG setting: %s (use on|off)\n", argv[3]);
            return 1;
        }
        return ApplyGpuCustomTriple(disIcg, sleep, pep);
    }
    if (_stricmp(argv[2], "sleep") == 0 && argc >= 4) {
        DWORD disIcg = 0, sleep = 0, pep = 0;
        ReadCurrentGpuPowerTriple(&disIcg, &sleep, &pep);
        if (_stricmp(argv[3], "off") == 0 || strcmp(argv[3], "0") == 0) {
            sleep = 0U;
        } else if (_stricmp(argv[3], "ifpc") == 0 || strcmp(argv[3], "3") == 0) {
            sleep = 3U;
        } else {
            printf("[ERR] Invalid A8x SleepMode '%s': qcdxkm8480 coerces 1/2/4/5/6 to 0.\n"
                   "      Use 'off' (0) or 'ifpc' (3); for PEP Slumber use 'gpu-power tier slumber|deep' or 'gpu-power pep 1|2'.\n", argv[3]);
            return 1;
        }
        return ApplyGpuCustomTriple(disIcg, sleep, pep);
    }
    if (_stricmp(argv[2], "pep") == 0 && argc >= 4) {
        DWORD disIcg = 0, sleep = 0, pep = 0;
        ReadCurrentGpuPowerTriple(&disIcg, &sleep, &pep);
        if (_stricmp(argv[3], "stub") == 0 || strcmp(argv[3], "0") == 0) {
            pep = NP05J_GPU_PEP_MODE_STUB;
        } else if (_stricmp(argv[3], "clocks") == 0 || _stricmp(argv[3], "clk") == 0 || strcmp(argv[3], "1") == 0) {
            pep = NP05J_GPU_PEP_MODE_CLOCKS;
        } else if (_stricmp(argv[3], "gdsc") == 0 || _stricmp(argv[3], "deep") == 0 || strcmp(argv[3], "2") == 0) {
            pep = NP05J_GPU_PEP_MODE_GDSC;
        } else {
            printf("Unknown PEP GPU mode: %s (use 0|1|2 or stub|clocks|gdsc)\n", argv[3]);
            return 1;
        }
        return ApplyGpuCustomTriple(disIcg, sleep, pep);
    }
    if (_stricmp(argv[2], "rollback") == 0 && argc >= 4) {
        if (_stricmp(argv[3], "on") == 0 || strcmp(argv[3], "1") == 0) {
            BOOL ok = Np05jRegSetDw(NP05J_DAEMON_PARAMS_KEY, L"GpuAutoRollback", 1U);
            printf("[%s] GPU auto-rollback = ON\n", ok ? "OK" : "ERR");
            return ok ? 0 : 1;
        }
        if (_stricmp(argv[3], "off") == 0 || strcmp(argv[3], "0") == 0) {
            BOOL ok = Np05jRegSetDw(NP05J_DAEMON_PARAMS_KEY, L"GpuAutoRollback", 0U);
            printf("[%s] GPU auto-rollback = OFF\n", ok ? "OK" : "ERR");
            return ok ? 0 : 1;
        }
        if (_stricmp(argv[3], "reset") == 0) {
            BOOL ok = TRUE;
            ok &= Np05jRegSetDw(NP05J_DAEMON_PARAMS_KEY, L"GpuTierMaxSafe", NP05J_GPU_TIER_MAX);
            ok &= Np05jRegSetDw(NP05J_DAEMON_PARAMS_KEY, L"GpuRollbackCount", 0U);
            ok &= Np05jRegSetDw(NP05J_DAEMON_PARAMS_KEY, L"GpuLastRollbackFaults", 0U);
            ok &= Np05jRegSetDw(NP05J_DAEMON_PARAMS_KEY, L"GpuPolicyCustom", 0U);
            Np05jRegSetRuntimeDw(L"RolledBackThisBoot", 0U);
            printf("[%s] GPU auto-rollback ceiling reset to max=%s\n",
                ok ? "OK" : "ERR", kNp05jGpuTierNames[NP05J_GPU_TIER_MAX]);
            return ok ? 0 : 1;
        }
        printf("Unknown rollback action: %s (use on|off|reset)\n", argv[3]);
        return 1;
    }
    printf("Usage: np05jctl gpu-power <status | tier <safe|icg|ifpc|slumber|deep> | icg <on|off> | sleep <off|ifpc|0|3> | pep <0|1|2|stub|clocks|gdsc> | mode <eco|balance|rise|diablo> | rollback <on|off|reset>>\n");
    return 1;
}

static void PrintNativePepStatsLine();

static void PrintMicDiagDetail(const NP05J_MIC_DIAG& md, bool verbose)
{
    printf("[AudioMic] Stage=%lu/9 St=0x%08lX Adcm=%lu Lpass=%lu | SWR2=0x%lX Slv=0x%lX WcdDev=%lu Chip=%02X:%02X:%02X:%02X | TX1=0x%02lX TX2=0x%02lX\n",
        md.StageReached, md.LastStatus, md.AdcmLive, md.LpassFlagOk,
        md.SwrLinkStatus, md.SwrSlvStatus, md.WcdDevNum,
        md.WcdChipId[0], md.WcdChipId[1], md.WcdChipId[2], md.WcdChipId[3],
        md.TxMacroRegs[4], md.TxMacroRegs[5]);
    if (!verbose) return;
    printf("  GPIO101  : 0x%08lX | LPI_TLMM: G0=0x%04lX G1=0x%04lX G2=0x%04lX G14=0x%04lX | RouteProf=%lu\n",
        md.Gpio101Cur, md.LpiPinCfg[0], md.LpiPinCfg[1], md.LpiPinCfg[2], md.LpiPinCfg[3], md.RouteProfile);
    printf("  SWR2     : Ver=0x%08lX Mcp=0x%08lX DevId=%08lX:%08lX | CompP=0x%08lX DP=(0x%08lX,lane=%lu)\n",
        md.SwrHwVer, md.SwrMcpStatus, md.WcdDevIdHi, md.WcdDevIdLo,
        md.SwrCompParams, md.SwrPortCtrl[0], md.SwrPortCtrl[1]);
    printf("  SWR2_EX  : CFG=0x%02lX STAT=0x%08lX EE=0x%02lX CLK=0x%02lX | VA_MACRO: MCLK=0x%02lX FS=0x%02lX SWR=0x%02lX TOP=0x%02lX\n",
        md.SwrExtraRegs[0], md.SwrExtraRegs[1], md.SwrExtraRegs[2], md.SwrExtraRegs[3],
        md.VaMacroRegs[0], md.VaMacroRegs[1], md.VaMacroRegs[2], md.VaMacroRegs[3]);
    printf("  WCD9395  : BIAS=0x%02X MB1=0x%02X MB3=0x%02X MB4=0x%02X CH12=0x%02X ACLK=0x%02X DCLK=0x%02X MODE=0x%02X DP1EN=0x%02X\n",
        md.WcdRegs[0], md.WcdRegs[1], md.WcdRegs[2], md.WcdExtraRegs[6], md.WcdRegs[3],
        md.WcdRegs[4], md.WcdRegs[5], md.WcdRegs[6], md.WcdRegs[7]);
    printf("  TX_MACRO : MCLK=0x%02lX SWR=0x%02lX MUX1=0x%02lX MUX2=0x%02lX | VOL1=0x%02lX VOL2=0x%02lX SEC2=0x%02lX AMIC0=0x%02lX\n",
        md.TxMacroRegs[0], md.TxMacroRegs[1], md.TxMacroRegs[2], md.TxMacroRegs[3],
        md.TxExtraRegs[0], md.TxExtraRegs[1], md.TxExtraRegs[2], md.TxExtraRegs[3]);
}

static void PrintTfaDiagDetail(const NP05J_AMP_STATUS& as, bool hasAs, const NP05J_TFA_DIAG_V2& tdv, bool hasV2, bool hasV1)
{
    const NP05J_TFA_DIAG& td = tdv.Base;
    if (hasAs) {
        printf("[AudioAmp] TFA9874 L=0x%04X R=0x%04X | Profile=%lu Vol=%lu%% | CntFile=%lu(%luB) Writes=%lu\n",
            as.LeftRev, as.RightRev, as.CurrentProfile, as.VolumePct, as.CntLoaded, as.CntBytes, as.CntRegWritesApplied);
    }
    if (!hasV1) {
        if (!hasAs) printf("[AudioAmp] Offline (%ws not responding)\n", NP05J_AMP_WIN32_PATH);
        return;
    }
    printf("  Writes   : L=%lu R=%lu (CntLoaded=%lu CntSize=%lu B)\n",
        td.WritesLeft, td.WritesRight, td.CntLoaded, td.CntSize);
    for (int side = 0; side < 2; side++) {
        const USHORT* r = (side == 0) ? td.LeftRegs : td.RightRegs;
        USHORT rev = (side == 0) ? td.LeftRev : td.RightRev;
        const char* tag = (side == 0) ? "Left(0x34) " : "Right(0x35)";
        if (rev == 0) {
            printf("  %s: NOT DETECTED (rev=0x0000)\n", tag);
            continue;
        }
        USHORT sys0 = r[0], st0 = r[4], st1 = r[5];
        printf("  %s: rev=0x%04X SYS0=0x%04X(PWDN=%u,AMPE=%u,DCA=%u) ST0=0x%04X ST1=0x%04X(PLLS=%u,CLKS=%u,SWS=%u)\n",
            tag, rev, sys0, (sys0 & 1U) ? 1U : 0U, (sys0 & 8U) ? 1U : 0U, (sys0 & 16U) ? 1U : 0U,
            st0, st1, (st1 & (1U << 6)) ? 1U : 0U, (st1 & (1U << 7)) ? 1U : 0U, (st1 & (1U << 13)) ? 1U : 0U);
        printf("               TDM[20..23,26]=%04X,%04X,%04X,%04X,%04X | R02=%04X R61=%04X\n",
            r[10], r[11], r[12], r[13], r[14], r[2], r[15]);
        if (hasV2) {
            USHORT f0    = (side == 0) ? tdv.LeftFaultSticky0 : tdv.RightFaultSticky0;
            LONG   tc    = (side == 0) ? tdv.LeftTempC        : tdv.RightTempC;
            UCHAR  ov    = (side == 0) ? tdv.LeftOvds         : tdv.RightOvds;
            UCHAR  at    = (side == 0) ? tdv.LeftAttenSteps   : tdv.RightAttenSteps;
            ULONG  fc    = (side == 0) ? tdv.LeftFaultCount   : tdv.RightFaultCount;
            USHORT f0F0  = (side == 0) ? tdv.LeftMtp0F0       : tdv.RightMtp0F0;
            USHORT re25  = (side == 0) ? tdv.LeftRe25Mohm     : tdv.RightRe25Mohm;
            UCHAR  mtpEx = (side == 0) ? tdv.LeftMtpEx        : tdv.RightMtpEx;
            UCHAR  mtpOk = (side == 0) ? tdv.LeftMtpValid     : tdv.RightMtpValid;
            USHORT r16   = (side == 0) ? tdv.LeftReg16        : tdv.RightReg16;
            printf("               TempsC=%ld(R16=%04X) Fault0=%04X OVDS=%u AttenSteps=%u FaultCount=%lu | MTP=%u(MTPEX=%u F0=%04X) Re25=%u mOhm\n",
                tc, r16, f0, ov, at, fc, mtpOk, mtpEx, f0F0, re25);
        }
    }
    printf("  MI2S TLMM: Pre=[0x%04lX,0x%04lX,0x%04lX,0x%04lX] Cur=[0x%04lX,0x%04lX,0x%04lX,0x%04lX]\n",
        td.I2sTlmmPre[0], td.I2sTlmmPre[1], td.I2sTlmmPre[2], td.I2sTlmmPre[3],
        td.I2sTlmmCur[0], td.I2sTlmmCur[1], td.I2sTlmmCur[2], td.I2sTlmmCur[3]);
}

static int HandleAudioCommand(int argc, char** argv)
{
    const char* sub = (argc >= 3) ? argv[2] : "status";
    if (_stricmp(sub, "status") == 0 || _stricmp(sub, "diag") == 0) {
        NP05J_AMP_STATUS as = {};
        NP05J_TFA_DIAG_V2 tdv = {};
        DWORD retB = 0;
        BOOL hasAs = SendDevIoctl(NP05J_AMP_WIN32_PATH, IOCTL_NP05J_AMP_GET_STATUS, NULL, 0, &as, sizeof(as));
        BOOL okTd = SendDevIoctlRead(NP05J_AMP_WIN32_PATH, IOCTL_NP05J_TFA_GET_DIAG, &tdv, sizeof(tdv), &retB);
        if (!okTd || retB < sizeof(NP05J_TFA_DIAG)) {
            tdv = {};
            retB = 0;
            okTd = SendDevIoctlRead(NP05J_AMP_WIN32_PATH, IOCTL_NP05J_TFA_GET_DIAG, &tdv.Base, sizeof(tdv.Base), &retB);
        }
        bool hasV1 = (okTd != FALSE && retB >= sizeof(NP05J_TFA_DIAG));
        bool hasV2 = (okTd != FALSE && retB >= sizeof(NP05J_TFA_DIAG_V2) && tdv.Version >= 2U);
        PrintTfaDiagDetail(as, hasAs != FALSE, tdv, hasV2, hasV1);
        return (hasAs || hasV1) ? 0 : 1;
    }
    if (_stricmp(sub, "rearm") == 0) {
        BOOL ok = SendDevIoctl(NP05J_AMP_WIN32_PATH, IOCTL_NP05J_TFA_REARM, NULL, 0, NULL, 0);
        printf("[%s] TFA9874 re-arm issued\n", ok ? "OK" : "ERR");
        return ok ? 0 : 1;
    }
    if (_stricmp(sub, "reinit") == 0) {
        BOOL ok = SendDevIoctl(NP05J_AMP_WIN32_PATH, IOCTL_NP05J_TFA_REINIT, NULL, 0, NULL, 0);
        printf("[%s] TFA9874 re-init + soft reset issued\n", ok ? "OK" : "ERR");
        return ok ? 0 : 1;
    }
    ULONG p = 0;
    if (_stricmp(sub, "voice") == 0) p = 1;
    else if (_stricmp(sub, "game") == 0) p = 2;
    else if (_stricmp(sub, "standby") == 0) p = 3;
    else if (_stricmp(sub, "speaker") != 0) {
        printf("Unknown audio command: %s (use status|diag|rearm|reinit|speaker|voice|game|standby)\n", sub);
        return 1;
    }
    NP05J_AMP_PROFILE_REQ ar = { p, (argc >= 4) ? (ULONG)atoi(argv[3]) : 100U };
    BOOL ok = SendDevIoctl(NP05J_AMP_WIN32_PATH, IOCTL_NP05J_AMP_SET_PROFILE, &ar, sizeof(ar), NULL, 0);
    printf("[%s] AudioAmp profile=%lu vol=%lu%%\n", ok ? "OK" : "ERR", ar.Profile, ar.VolumePct);
    return ok ? 0 : 1;
}

static int HandleMicCommand(int argc, char** argv)
{
    const char* sub = (argc >= 3) ? argv[2] : "diag";
    if (_stricmp(sub, "diag") == 0 || _stricmp(sub, "status") == 0) {
        NP05J_MIC_DIAG md = {};
        DWORD retB = 0;
        BOOL ok = SendDevIoctlRead(NP05J_AMP_WIN32_PATH, IOCTL_NP05J_MIC_DIAG, &md, sizeof(md), &retB);
        if (!ok || retB < 100) {
            printf("[AudioMic] Offline or IOCTL failed (%ws ret=%lu err=%lu)\n", NP05J_AMP_WIN32_PATH, retB, GetLastError());
            return 1;
        }
        PrintMicDiagDetail(md, true);
        return 0;
    }
    if (_stricmp(sub, "init") == 0) {
        ULONG profile = 0;
        BOOL force = FALSE;
        for (int i = 3; i < argc; i++) {
            if (_stricmp(argv[i], "force") == 0) force = TRUE;
            else profile = (ULONG)atoi(argv[i]) & 0xFU;
        }
        if (profile > 5U) profile = 0U;
        ULONG inVal = (force ? 1U : 0U) | ((profile & 0xFU) << 4);
        NP05J_MIC_DIAG md = {};
        BOOL ok = SendDevIoctl(NP05J_AMP_WIN32_PATH, IOCTL_NP05J_MIC_INIT, &inVal, sizeof(inVal), &md, sizeof(md));
        if (!ok) {
            printf("[ERR] MIC_INIT IOCTL failed (%ws err=%lu)\n", NP05J_AMP_WIN32_PATH, GetLastError());
            return 1;
        }
        printf("[OK] WCD9395 Mic Init requested (profile=%lu, force=%u):\n", profile, force ? 1U : 0U);
        PrintMicDiagDetail(md, true);
        return (md.StageReached >= 9U && md.LastStatus == 0U) ? 0 : 1;
    }
    printf("Usage: np05jctl mic <diag | init [0..5] [force]>\n");
    return 1;
}

static const char* FmtBoardTemp(ULONG mask, ULONG bit, LONG deciC, char* buf, size_t sz)
{
    if ((mask & (1UL << bit)) == 0UL) {
        return "N/A";
    }
    snprintf(buf, sz, "%.1fC", deciC / 10.0);
    return buf;
}

static const char* FmtBoardMv(ULONG mask, ULONG bit, ULONG mv, char* buf, size_t sz)
{
    if ((mask & (1UL << bit)) == 0UL) {
        return "N/A";
    }
    snprintf(buf, sz, "%lumV", mv);
    return buf;
}

typedef BOOL (WINAPI *PFN_EnumDisplaySettingsW)(LPCWSTR, DWORD, DEVMODEW*);

static void CmdStatus()
{
    printf("=== REDMAGIC Astra (NP05J / SM8750P) Hardware Telemetry ===\n");

    NP05J_THERM_TELEMETRY tm = {};
    NP05J_THERM_ZONES tz = {};
    LPCWSTR thermPath = NP05J_UNIFIED_THERM_WIN32_PATH;
    BOOL hasTm = SendDevIoctl(thermPath, IOCTL_NP05J_GET_TELEMETRY, NULL, 0, &tm, sizeof(tm));
    BOOL hasTz = SendDevIoctl(thermPath, IOCTL_NP05J_GET_THERMAL_ZONES, NULL, 0, &tz, sizeof(tz));
    if (!hasTm && !hasTz) {
        thermPath = NP05J_THERM_WIN32_PATH;
        hasTm = SendDevIoctl(thermPath, IOCTL_NP05J_GET_TELEMETRY, NULL, 0, &tm, sizeof(tm));
        hasTz = SendDevIoctl(thermPath, IOCTL_NP05J_GET_THERMAL_ZONES, NULL, 0, &tz, sizeof(tz));
    }
    if (hasTz) {
        printf("[Thermal ] MaxSoC=%.1fC (Perf=%.1f Prime=%.1f GPU=%.1f Sys=%.1f) | Fan=%lu RPM (%lu%%) | Profile=%lu | StallKicks=%lu\n",
            tz.MaxDieDeciC / 10.0, tz.PerfCpuDeciC / 10.0, tz.PrimeCpuDeciC / 10.0,
            tz.GpuDeciC / 10.0, tz.SysDeciC / 10.0,
            hasTm ? tm.FanRpm : 0UL, hasTm ? tm.TargetFanDutyPct : 0UL,
            hasTm ? tm.PerfProfile : 0UL, tz.StallKickCount);
    } else if (hasTm) {
        printf("[Thermal ] MaxSoC=%.1fC | Fan=%lu RPM (%lu%%) | Profile=%lu\n",
            tm.MaxDieTempDeciC / 10.0, tm.FanRpm, tm.TargetFanDutyPct, tm.PerfProfile);
    } else {
        printf("[Thermal ] Offline (Np05jUnifiedThermalGov / Np05jThermalPerf not attached)\n");
    }

    NP05J_ADAPTIVE_STATUS ad = {};
    if (SendDevIoctl(thermPath, IOCTL_NP05J_GET_ADAPTIVE_STATUS, NULL, 0, &ad, sizeof(ad))) {
        printf("[Adaptive] Fused=%.1fC (Slope=%+.1fC/2s) | Target=%lu%% -> Slew=%lu%% | FastChgCool=%lu DispCool=%lu\n",
            ad.FusedTempDeciC / 10.0, ad.TempSlopeDeciC / 10.0,
            ad.TargetRawDutyPct, ad.AppliedDutyPct, ad.FastChargeCoolActive, ad.DisplayCoolActive);
        if (ad.BattAvailable) {
            printf("[Battery ] %lu%% (%lumWh / %lumWh) | %lumV | %+ldmW | %.1fC | State=0x%lX | Notify=%lu (0x%08lX)\n",
                ad.BattPercent, ad.BattCapacityMwh, ad.BattFullCapMwh, ad.BattVoltageMv,
                ad.BattRateMw, ad.BattTempDeciC / 10.0, ad.BattPowerState,
                ad.BattNotifyCount, (ULONG)ad.BattLastNotifyStatus);
        }
    }

    NP05J_UNIFIED_THERM_STATS ut = {};
    DWORD utBytes = 0;
    if (SendDevIoctlRead(thermPath, IOCTL_NP05J_GET_UNIFIED_THERM_STATS, &ut, sizeof(ut), &utBytes) &&
        utBytes >= sizeof(ut) &&
        ut.Version == NP05J_UNIFIED_THERM_STATS_VERSION) {
        printf("[UnifThrm] Skin=%.1fC Batt=%.1fC Fused=%.1fC (Slope=%+.1fC Outliers=%lu) | LDOM7=0x%08lX | Fan=%lu%%->%lu%% Kick=%lu | ChgBypRec=%lu | Cap=%lu%%/%lu%% Flr=%lu%%/%lu%%\n",
            ut.SkinDeciC / 10.0, ut.BattDeciC / 10.0, ut.FusedDeciC / 10.0, ut.SlopeDeciC / 10.0,
            ut.OutliersRejected, ut.Ldom7CmdDbAddr, ut.FanTargetRawDutyPct, ut.FanAppliedDutyPct,
            ut.FanStallKickCount, ut.ChargeBypassRecommended,
            ut.PerfCapPct, ut.PrimeCapPct, ut.PerfFloorPct, ut.PrimeFloorPct);
    }

    NP05J_BOARD_THERMISTORS bt = {};
    DWORD btBytes = 0;
    if (SendDevIoctlRead(thermPath, IOCTL_NP05J_GET_BOARD_THERMS, &bt, sizeof(bt), &btBytes) &&
        btBytes >= sizeof(bt) &&
        bt.Version == NP05J_BOARD_THERMS_VERSION) {
        char sSkin[16], sWlan[16], sXo[16], sUsb[16], sPmk[16], sPm8[16], sPa1[16], sKey[16], sVph[16];
        printf("[BoardADC] Ready=%lu APID=%lu Mask=0x%03lX | Skin=%s WLAN=%s XO=%s USB=%s | PMK=%s PM8550=%s PA1=%s Key=%s | VPH=%s (Polls=%lu Err=%lu)\n",
            bt.AdcSdamReady, bt.SdamApid, bt.ValidMask,
            FmtBoardTemp(bt.ValidMask, 0U, bt.SkinThermDeciC,    sSkin, sizeof(sSkin)),
            FmtBoardTemp(bt.ValidMask, 1U, bt.WlanThermDeciC,    sWlan, sizeof(sWlan)),
            FmtBoardTemp(bt.ValidMask, 2U, bt.XoThermDeciC,      sXo,   sizeof(sXo)),
            FmtBoardTemp(bt.ValidMask, 3U, bt.UsbThermDeciC,     sUsb,  sizeof(sUsb)),
            FmtBoardTemp(bt.ValidMask, 4U, bt.PmkDieDeciC,       sPmk,  sizeof(sPmk)),
            FmtBoardTemp(bt.ValidMask, 5U, bt.Pm8550DieDeciC,    sPm8,  sizeof(sPm8)),
            FmtBoardTemp(bt.ValidMask, 6U, bt.Pa1ThermDeciC,     sPa1,  sizeof(sPa1)),
            FmtBoardTemp(bt.ValidMask, 7U, bt.SideKeyThermDeciC, sKey,  sizeof(sKey)),
            FmtBoardMv(bt.ValidMask,   8U, bt.VphPwrMv,          sVph,  sizeof(sVph)),
            bt.PollCount, bt.FaultCount);
    }

    NP05J_DISP_INFO di = {};
    if (SendDevIoctl(NP05J_DISP_WIN32_PATH, IOCTL_NP05J_DISP_GET_INFO, NULL, 0, &di, sizeof(di))) {
        DWORD arr = ReadRegDword(L"SYSTEM\\CurrentControlSet\\Services\\Np05jIddDisplay\\Parameters", L"ArrEnabled", 1);
        printf("[Display ] %lux%lu @ %luHz (ARR=%lu) | DBV=0x%04lX (HBM=%lu) | Fmt=%s | SSPP=0x%lX CTL=%lu | Flips=%lu TE=%lu\n",
            di.Width, di.Height, di.CurrentHz, arr, di.CurrentDbv, di.HbmEnabled,
            di.PixelFormat ? "ABGR10-HDR10" : "BGRA8-SDR", di.ActiveSsppMask, di.ActiveCtlIndex, di.FlipCount, di.TeIrqCount);
    } else {
        BOOL printedLive = FALSE;
        HMODULE hUser32 = LoadLibraryW(L"user32.dll");
        if (hUser32) {
            PFN_EnumDisplaySettingsW pEnumDisp = (PFN_EnumDisplaySettingsW)GetProcAddress(hUser32, "EnumDisplaySettingsW");
            if (pEnumDisp) {
                DEVMODEW dm = {};
                dm.dmSize = sizeof(dm);
                if (pEnumDisp(NULL, ENUM_CURRENT_SETTINGS, &dm) && dm.dmPelsWidth > 0U && dm.dmPelsHeight > 0U) {
                    printf("[Display ] Native qcdx8480 OLED | %lux%lu@%luHz %lubpp\n",
                        dm.dmPelsWidth, dm.dmPelsHeight, dm.dmDisplayFrequency, dm.dmBitsPerPel);
                    printedLive = TRUE;
                }
            }
            FreeLibrary(hUser32);
        }
        if (!printedLive) {
            printf("[Display ] Offline (Np05jDisplayCtrl not attached)\n");
        }
    }

    NP05J_TOUCH_CFG tc = {};
    if (SendDevIoctl(NP05J_TOUCH_WIN32_PATH, IOCTL_NP05J_TOUCH_GET_CFG, NULL, 0, &tc, sizeof(tc))) {
        printf("[Touch   ] %sHz | GameMode=%lu | Rot=%lu | Sens=%lu Follow=%lu Stab=%lu | Frames=%lu Mask=0x%lX\n",
            tc.ReportRateMode == 2 ? "240" : "180", tc.GameMode, tc.DisplayRotation,
            tc.SensibilityLevel, tc.FollowHandLevel, tc.StabilityLevel, tc.DiagTouchFrames, tc.DiagZteTuningMask);
    } else {
        printf("[Touch   ] Offline (SynapticsTcmSpi not attached)\n");
    }

    NP05J_BUTTONS_HALL_STATE bs = {};
    if (SendDevIoctl(NP05J_BTN_WIN32_PATH, IOCTL_NP05J_GET_BTN_STATE, NULL, 0, &bs, sizeof(bs))) {
        ULONG r = hasTm ? tm.Reserved : 0UL;
        printf("[Buttons ] GameSwitch=%s (G198=%lu G199=%lu) | Hall=%lu/%lu (G65=%lu G66=%lu) | Keys=0x%lX [PON=%lu(g3=%lu sub=0x%02lX rt=0x%02lX) VU=%lu(st=0x%02lX)]\n",
            bs.GameSwitchOn ? "ON" : "OFF", bs.RawGpio198, bs.RawGpio199,
            bs.Hall1Near, bs.Hall2Near, bs.RawGpio65, bs.RawGpio66,
            bs.PmicKeyMask,
            (r & 1UL), ((r >> 2) & 1UL), ((r >> 24) & 0xFFUL), ((r >> 8) & 0xFFUL),
            ((r >> 1) & 1UL), ((r >> 16) & 0xFFUL));
    }

    NP05J_CHARGE_STATE cs = {};
    if (SendDevIoctl(NP05J_CHG_WIN32_PATH, IOCTL_NP05J_CHARGE_GET_STATE, NULL, 0, &cs, sizeof(cs))) {
        printf("[Charge  ] Bypass=%s | Limit=%lu%% | MaxCurr=%lumA | Tier=%lu (T1=0x%08lX T2=0x%08lX)\n",
            cs.BypassEnabled ? "ON" : "OFF", cs.LimitPercent, cs.MaxCurrentMa,
            cs.ActiveTier, cs.LastTier1Status, cs.LastTier2Status);
    }

    NP05J_RGB_STATUS rs = {};
    if (SendDevIoctl(NP05J_RGB_WIN32_PATH, IOCTL_NP05J_RGB_GET_STATE, NULL, 0, &rs, sizeof(rs))) {
        printf("[RGB LED ] Chip=0x%02X | DynLight=%u | Mode=%lu RGB=(%u,%u,%u) Br=%u | FanLED=%u\n",
            rs.ChipId, rs.DynamicLightingActive, rs.Current.Mode,
            rs.Current.R, rs.Current.G, rs.Current.B, rs.Current.Brightness, rs.Current.FanLedEnable);
    }

    NP05J_HAPTIC_STATUS hs = {};
    if (SendDevIoctl(NP05J_HAP_WIN32_PATH, IOCTL_NP05J_HAPTIC_STATUS, NULL, 0, &hs, sizeof(hs))) {
        DWORD h4d = ReadRegDword(NP05J_DAEMON_PARAMS_KEY, L"Haptics4DEnable", 0);
        NP05J_HAPTIC_TUNING ht = {};
        if (SendDevIoctl(NP05J_HAP_WIN32_PATH, IOCTL_NP05J_HAPTIC_GET_TUNING, NULL, 0, &ht, sizeof(ht))) {
            printf("[Haptics ] L=%lu R=%lu | RAM=%u (%lu B) | F0=%.1fHz | VHF=%lu | 4D=%s | Str=%lu%% Bst=0x%02lX Wave=#%lu MaxCont=0x%02lX\n",
                hs.LeftDetected, hs.RightDetected, hs.RamLoaded, hs.RamBytes,
                hs.F0TargetDhz / 10.0, hs.VhfHapticsActive, h4d ? "ON" : "OFF",
                ht.StrengthPct, ht.BstVol, ht.ClickWaveId, ht.MaxContDrv2);
        } else {
            printf("[Haptics ] L=%lu R=%lu | RAM=%u (%lu B) | F0=%.1fHz | VHF=%lu | 4D=%s\n",
                hs.LeftDetected, hs.RightDetected, hs.RamLoaded, hs.RamBytes,
                hs.F0TargetDhz / 10.0, hs.VhfHapticsActive, h4d ? "ON" : "OFF");
        }
    }

    NP05J_AMP_STATUS as = {};
    if (SendDevIoctl(NP05J_AMP_WIN32_PATH, IOCTL_NP05J_AMP_GET_STATUS, NULL, 0, &as, sizeof(as))) {
        printf("[AudioAmp] TFA9874 L=0x%04X R=0x%04X | Profile=%lu Vol=%lu%% | cnt=%lu B (%lu writes)\n",
            as.LeftRev, as.RightRev, as.CurrentProfile, as.VolumePct, as.CntBytes, as.CntRegWritesApplied);
    }
    NP05J_MIC_DIAG md = {};
    DWORD mdBytes = 0;
    if (SendDevIoctlRead(NP05J_AMP_WIN32_PATH, IOCTL_NP05J_MIC_DIAG, &md, sizeof(md), &mdBytes) && mdBytes >= 100) {
        PrintMicDiagDetail(md, false);
    }

    LPCWSTR pepKey = NP05J_PEP_PARAMS_KEY;
    DWORD smmuMode = ReadRegDword(L"SYSTEM\\CurrentControlSet\\Services\\qciommu_8480\\Parameters", L"AppsProbeMode", 0);
    DWORD smmuMask = ReadRegDword(L"SYSTEM\\CurrentControlSet\\Services\\qciommu_8480\\Parameters", L"AppsClientEnableMask", 0);
    DWORD psciC4   = ReadRegDword(pepKey, L"EnablePsciC4Retention", 0);
    DWORD dynDdr   = ReadRegDword(pepKey, L"EnableDynamicDdrRpmh", 0);
    DWORD gpuPep   = ReadRegDword(pepKey, L"GpuSlumberPepMode", 0);
    printf("[Phase 7 ] AppsProbeMode=%lu ClientMask=0x%lX | PsciC4=%lu | DynDdrRpmh=%lu | GpuPepMode=%lu\n",
        smmuMode, smmuMask, psciC4, dynDdr, gpuPep);

    PrintPowerProfileStatusLine(false);
    PrintCpuPpmStatsLine();
    PrintNativePepStatsLine();
    PrintKep5AeobStatsLine();
    PrintBtUar1TelemetryLine();
    PrintGpuStatus(hasTz, tz);
    PrintGpuPolicyLine();
}

static int ApplyProfile(const char* name)
{
    if (!name || _stricmp(name, "status") == 0) {
        PrintPowerProfileStatusLine(true);
        PrintGpuClampStatsLine();
        return 0;
    }

    if (_stricmp(name, "auto") == 0) {
        NP05J_PEP_SET_PROFILE_REQ pepReq = {};
        pepReq.Version = NP05J_POWER_PROFILE_VERSION;
        pepReq.Op      = NP05J_SET_PROF_OP_SET_AUTO;
        pepReq.Profile = NP05J_PWR_PROF_BALANCED;
        pepReq.Enable  = 0U;
        BOOL ok = SendDevIoctl(NP05J_PEP_WIN32_PATH, IOCTL_NP05J_PEP_SET_POWER_PROFILE, &pepReq, sizeof(pepReq), NULL, 0);
        printf("[%s] Power profile -> Auto (tracking Windows 11 Power Mode Slider + Energy Saver)\n", ok ? "OK" : "ERR");
        PrintPowerProfileStatusLine(false);
        PrintGpuClampStatsLine();
        return ok ? 0 : 1;
    }

    ULONG prof = 1, hz = 120, gameTouch = 0, ampProf = 0;
    if (_stricmp(name, "eco") == 0)                                     { prof = NP05J_PWR_PROF_ECO;      hz = 60;  gameTouch = 0; ampProf = 0; }
    else if (_stricmp(name, "balance") == 0 || _stricmp(name, "balanced") == 0) { prof = NP05J_PWR_PROF_BALANCED; hz = 120; gameTouch = 0; ampProf = 0; }
    else if (_stricmp(name, "rise") == 0 || _stricmp(name, "perf") == 0)        { prof = NP05J_PWR_PROF_RISE;     hz = 144; gameTouch = 1; ampProf = 2; }
    else if (_stricmp(name, "diablo") == 0)                             { prof = NP05J_PWR_PROF_DIABLO;   hz = 165; gameTouch = 1; ampProf = 2; }
    else { printf("Unknown profile: %s (use auto|eco|balance|rise|diablo|status)\n", name); return 1; }

    /* Native SM8750 PEP Kernel Authority (0x883 -> broadcasts \Callback\Np05jPowerProfile to ThermalGov for live GPU Freq/BW clamps) */
    NP05J_PEP_SET_PROFILE_REQ pepReq = {};
    pepReq.Version = NP05J_POWER_PROFILE_VERSION;
    pepReq.Op      = NP05J_SET_PROF_OP_SET_MANUAL;
    pepReq.Profile = prof;
    pepReq.Enable  = 1U;
    BOOL pepOk = SendDevIoctl(NP05J_PEP_WIN32_PATH, IOCTL_NP05J_PEP_SET_POWER_PROFILE, &pepReq, sizeof(pepReq), NULL, 0);
    if (!pepOk) {
        /* Fallback for legacy Np05jStubPep */
        NP05J_THERM_PROFILE_REQ pr = { prof };
        SendDevIoctl(NP05J_THERM_WIN32_PATH, IOCTL_NP05J_SET_PROFILE, &pr, sizeof(pr), NULL, 0);
    }

    NP05J_DISP_REFRESH_REQ dr = { hz };
    SendDevIoctl(NP05J_DISP_WIN32_PATH, IOCTL_NP05J_DISP_SET_REFRESH, &dr, sizeof(dr), NULL, 0);

    NP05J_TOUCH_CFG tc = {};
    if (SendDevIoctl(NP05J_TOUCH_WIN32_PATH, IOCTL_NP05J_TOUCH_GET_CFG, NULL, 0, &tc, sizeof(tc))) {
        tc.GameMode       = gameTouch;
        tc.ReportRateMode = gameTouch ? 2U : 1U;
        SendDevIoctl(NP05J_TOUCH_WIN32_PATH, IOCTL_NP05J_TOUCH_SET_CFG, &tc, sizeof(tc), NULL, 0);
    }

    NP05J_AMP_PROFILE_REQ ar = { ampProf, 100U };
    SendDevIoctl(NP05J_AMP_WIN32_PATH, IOCTL_NP05J_AMP_SET_PROFILE, &ar, sizeof(ar), NULL, 0);

    printf("[OK] Profile '%s' locked via %s (Prof=%lu, Display=%luHz, TouchGame=%lu, Amp=%lu; live GPU Freq/BW clamps active, zero DCVS clobber)\n",
        name, pepOk ? "qcpep8750(0x883)" : "ThermalPerf(0x803)", prof, hz, gameTouch, ampProf);
    PrintPowerProfileStatusLine(false);
    PrintGpuClampStatsLine();
    return 0;
}

static int HandleUefiDiagCommand()
{
    HANDLE hTok = NULL;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hTok)) {
        TOKEN_PRIVILEGES tp = {};
        if (LookupPrivilegeValueW(NULL, L"SeSystemEnvironmentPrivilege", &tp.Privileges[0].Luid)) {
            tp.PrivilegeCount = 1;
            tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            AdjustTokenPrivileges(hTok, FALSE, &tp, sizeof(tp), NULL, NULL);
        }
        CloseHandle(hTok);
    }

    struct {
        ULONG Magic, Version, PrepAttempted, UefiToolSkipped;
        ULONG CxEnabled, SmmuGdsOk, SmmuGdsTotal, ClksOk;
        ULONG ClksTotal, GmuFreqHz, AcpiGated, Reserved;
    } gd = {};
    DWORD n = GetFirmwareEnvironmentVariableW(
        L"Np05jGpuDiag", L"{4E503035-4A04-4750-5544-494147000001}", &gd, sizeof(gd));
    if (n >= sizeof(gd) && gd.Magic == 0x50474A4EU) {
        printf("[UEFI GPU ] v%lu Prep=%lu Skip=%lu CX=%lu SmmuGds=%lu/%lu Clks=%lu/%lu GMU=%luHz AcpiGated=%lu\n",
            gd.Version, gd.PrepAttempted, gd.UefiToolSkipped, gd.CxEnabled,
            gd.SmmuGdsOk, gd.SmmuGdsTotal, gd.ClksOk, gd.ClksTotal, gd.GmuFreqHz, gd.AcpiGated);
    } else {
        printf("[UEFI GPU ] Np05jGpuDiag absent / needs Admin + new UEFI (len=%lu err=%lu)\n", n, GetLastError());
    }

    ULONG pd[24] = {};
    n = GetFirmwareEnvironmentVariableW(
        L"Np05jPcieDiag", L"{4E503035-4A03-5043-4945-444941470001}", pd, sizeof(pd));
    if (n >= 22U * sizeof(ULONG)) {
        printf("[UEFI PCIe] v%lu Pcie=%lu Phy=%lu CfgAhb=%lu PipeClk=%lu Clks=%lu/%lu InitLTSSM=0x%08lX PostLTSSM=0x%08lX B0D0=0x%08lX B1D0=0x%08lX\n",
            pd[0], pd[5], pd[6], pd[7], pd[10], pd[11], pd[12], pd[14], pd[17], pd[18], pd[20]);
    } else {
        printf("[UEFI PCIe] Np05jPcieDiag absent / needs Admin + new UEFI (len=%lu err=%lu)\n", n, GetLastError());
    }

    struct {
        ULONG Magic, Version, Installed, GopReady;
        ULONGLONG FbBase;
        ULONG FbWidth, FbHeight, FbPitch, Reserved;
    } cd = {};
    n = GetFirmwareEnvironmentVariableW(
        L"Np05jCrashDiag", L"{4E503035-4A05-4352-4153-484449414701}", &cd, sizeof(cd));
    if (n >= sizeof(cd) && cd.Magic == 0x52434A4EU) {
        printf("[UEFI Crsh] v%lu Installed=%lu GopReady=%lu FB=0x%016llX %lux%lu pitch=%lu\n",
            cd.Version, cd.Installed, cd.GopReady, (unsigned long long)cd.FbBase,
            cd.FbWidth, cd.FbHeight, cd.FbPitch);
    } else {
        printf("[UEFI Crsh] Np05jCrashDiag absent / needs Admin + new UEFI (len=%lu err=%lu)\n", n, GetLastError());
    }
    return 0;
}

static int HandleCamDiagCommand()
{
    static const struct { const char* Label; LPCWSTR SvcKey; LPCWSTR ParamKey; LPCWSTR BinPath; } kCams[2] = {
        {
            "Rear ",
            L"SYSTEM\\CurrentControlSet\\Services\\Np05jCamRear",
            L"SYSTEM\\CurrentControlSet\\Services\\Np05jCamRear\\Parameters",
            L"C:\\Windows\\System32\\drivers\\np05j_cam_rear.bin",
        },
        {
            "Front",
            L"SYSTEM\\CurrentControlSet\\Services\\Np05jCamFront",
            L"SYSTEM\\CurrentControlSet\\Services\\Np05jCamFront\\Parameters",
            L"C:\\Windows\\System32\\drivers\\np05j_cam_front.bin",
        },
    };
    for (int i = 0; i < 2; i++) {
        char imgPath[256] = "not-installed";
        BOOL svcOk = ReadRegStringAscii(kCams[i].SvcKey, L"ImagePath", imgPath, sizeof(imgPath));
        DWORD rot = ReadRegDword(kCams[i].ParamKey, L"RotationDeg", 0xFFFFFFFFU);
        DWORD pat = ReadRegDword(kCams[i].ParamKey, L"TestPattern", 0xFFFFFFFFU);
        WIN32_FILE_ATTRIBUTE_DATA fad = {};
        BOOL hasBin = GetFileAttributesExW(kCams[i].BinPath, GetFileExInfoStandard, &fad);
        char magicStr[16] = "none";
        if (hasBin) {
            HANDLE hf = CreateFileW(kCams[i].BinPath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                char hdr[4] = {}; DWORD got = 0;
                if (ReadFile(hf, hdr, 4, &got, NULL) && got == 4 &&
                    hdr[0] == 'N' && hdr[1] == 'J' && hdr[2] == 'C' && hdr[3] == 'M') {
                    snprintf(magicStr, sizeof(magicStr), "NJCM(%luB)", fad.nFileSizeLow);
                } else {
                    snprintf(magicStr, sizeof(magicStr), "BAD(%luB)", fad.nFileSizeLow);
                }
                CloseHandle(hf);
            }
        }
        printf("[Cam %s] Svc=%s Image=%s | Rot=%lu TestPat=%lu | Table=%s\n",
            kCams[i].Label, svcOk ? "OK" : "MISSING", imgPath,
            rot == 0xFFFFFFFFU ? 0UL : rot, pat == 0xFFFFFFFFU ? 0UL : pat, magicStr);
    }
    return 0;
}

static int HandleUsbRoleCommand(int argc, char** argv)
{
    static const LPCWSTR kUrsKey  = L"SYSTEM\\CurrentControlSet\\Enum\\ACPI\\PNP0CA1\\0\\Device Parameters";
    static const LPCWSTR kLinkKey = L"SYSTEM\\CurrentControlSet\\Services\\Np05jLink\\Parameters";
    const char* sub = (argc >= 3) ? argv[2] : "status";
    if (_stricmp(sub, "status") == 0) {
        DWORD urs = ReadRegDword(kUrsKey, L"RoleSwitchMode", 0xFFFFFFFFU);
        DWORD des = ReadRegDword(kLinkKey, L"DesiredRole", 0xFFFFFFFFU);
        printf("[USB Role] ACPI\\PNP0CA1\\0 RoleSwitchMode=%lu | Np05jLink DesiredRole=%lu (1=Host 2=Function 6=UCM-Auto)\n",
            urs == 0xFFFFFFFFU ? 0UL : urs, des == 0xFFFFFFFFU ? 0UL : des);
        return 0;
    }
    DWORD target = 0;
    LPCWSTR flagName = NULL;
    if (_stricmp(sub, "host") == 0)          { target = 1U; flagName = L"C:\\ProgramData\\Np05jLink\\force_host.flag"; }
    else if (_stricmp(sub, "function") == 0) { target = 2U; flagName = L"C:\\ProgramData\\Np05jLink\\force_function.flag"; }
    else if (_stricmp(sub, "ucm") == 0)      { target = 6U; flagName = L"C:\\ProgramData\\Np05jLink\\force_ucm.flag"; }
    else {
        printf("Usage: np05jctl usb-role <status|ucm|host|function>\n");
        return 1;
    }
    BOOL ok1 = WriteRegDword(kUrsKey, L"RoleSwitchMode", target);
    BOOL ok2 = WriteRegDword(kLinkKey, L"DesiredRole", target);
    if (flagName && GetFileAttributesW(L"C:\\ProgramData\\Np05jLink") != INVALID_FILE_ATTRIBUTES) {
        HANDLE hf = CreateFileW(flagName, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    }
    printf("[%s] USB Role set to %s (%lu) (URS=%d Link=%d; reboot manually to apply — no auto-reboot)\n",
        (ok1 && ok2) ? "OK" : "ERR", sub, target, ok1 ? 1 : 0, ok2 ? 1 : 0);
    return (ok1 && ok2) ? 0 : 1;
}

static void Usage()
{
    printf(
        "np05jctl v2.21 — REDMAGIC Astra (NP05J SM8750P) Native ARM64 Hardware Control CLI\n"
        "Usage:\n"
        "  np05jctl status\n"
        "  np05jctl --version\n"
        "  np05jctl profile <auto|eco|balance|rise|diablo|status>\n"
        "  np05jctl gpu-power <status | tier <safe|icg|ifpc|slumber|deep> | icg <on|off> | sleep <off|ifpc|0|3> | pep <0|1|2> | rollback <on|off|reset>>\n"
        "  np05jctl gpu <status | mode <eco|balance|rise|diablo> | tier <safe|icg|ifpc|slumber|deep>>\n"
        "  np05jctl fan <auto|off|0..100>\n"
        "  np05jctl battery refresh\n"
        "  np05jctl buttons watch [sec]\n"
        "  np05jctl display brightness <0..100|0x19..0x1FFF> [hbm|lhbm]\n"
        "  np05jctl display hz <60|90|120|144|165>\n"
        "  np05jctl display arr <on|off>\n"
        "  np05jctl display hdr <on|off>\n"
        "  np05jctl display power <on|off>\n"
        "  np05jctl touch <game on|off | rate 180|240 | rot 0..3>\n"
        "  np05jctl charge <bypass on|off | limit 50..100 [max_ma]>\n"
        "  np05jctl rgb <off|solid|breath|rainbow|gaming|cyber> [R G B Br]\n"
        "  np05jctl haptics <click|double|ram <id>|rtp <L> <R> <ms>|stop|4d <on|off|status>|soft|medium|firm|strength <10..100> [bst 5..15] [wave 1..6]>\n"
        "  np05jctl audio <status|diag|rearm|reinit|speaker|voice|game|standby> [vol_pct]\n"
        "  np05jctl mic <diag|init [0..5] [force]>\n"
        "  np05jctl uefi-diag\n"
        "  np05jctl cam-diag\n"
        "  np05jctl usb-role <status|ucm|host|function>\n"
        "  np05jctl phase7 <smmu <0..3> [mask_hex] | c4 <0|1> | ddr <0|1> | cpc <0|1> | dryrun <0|1> | s0ix <0|1> | qmp <0|1> | kep5 <0|1|2> | nopark <0|1>>\n"
    );
}

int main(int argc, char** argv)
{
    if (argc < 2 || _stricmp(argv[1], "status") == 0) {
        CmdStatus();
        return 0;
    }
    if (_stricmp(argv[1], "--version") == 0 || _stricmp(argv[1], "-v") == 0) {
        printf("np05jctl v2.21\n");
        return 0;
    }

    if (_stricmp(argv[1], "profile") == 0) {
        return ApplyProfile((argc >= 3) ? argv[2] : "status");
    }
    if (_stricmp(argv[1], "gpu") == 0 || _stricmp(argv[1], "gpu-power") == 0) {
        return HandleGpuCommand(argc, argv);
    }
    if (_stricmp(argv[1], "fan") == 0 && argc >= 3) {
        NP05J_FAN_REQ fr = {};
        if (_stricmp(argv[2], "auto") == 0) {
            fr.Mode = 0; fr.Value = 0;
        } else if (_stricmp(argv[2], "off") == 0) {
            fr.Mode = 2; fr.Value = 0;
        } else if (_stricmp(argv[2], "level") == 0 && argc >= 4) {
            fr.Mode = 1; fr.Value = (ULONG)atoi(argv[3]);
        } else {
            fr.Mode = 2; fr.Value = (ULONG)atoi(argv[2]);
        }
        BOOL ok = SendDevIoctl(NP05J_THERM_WIN32_PATH, IOCTL_NP05J_SET_FAN, &fr, sizeof(fr), NULL, 0);
        printf("[%s] Fan mode=%lu value=%lu\n", ok ? "OK" : "ERR", fr.Mode, fr.Value);
        return ok ? 0 : 1;
    }
    if (_stricmp(argv[1], "display") == 0 && argc >= 4) {
        if (_stricmp(argv[2], "brightness") == 0) {
            ULONG val = (ULONG)strtoul(argv[3], NULL, 0);
            ULONG hbm = 0;
            if (argc >= 5) {
                if (_stricmp(argv[4], "hbm") == 0) hbm = 1;
                else if (_stricmp(argv[4], "lhbm") == 0) hbm = 2;
            }
            ULONG dbv = (val <= 100U && strncmp(argv[3], "0x", 2) != 0)
                ? (val == 0 ? 0U : (NP05J_DBV_MIN + ((val * ((hbm ? NP05J_DBV_HBM_MAX : NP05J_DBV_NORMAL_MAX) - NP05J_DBV_MIN)) / 100U)))
                : val;
            NP05J_DISP_BRIGHTNESS_REQ br = { dbv, 1U, hbm };
            BOOL ok = SendDevIoctl(NP05J_DISP_WIN32_PATH, IOCTL_NP05J_DISP_SET_BRIGHTNESS, &br, sizeof(br), NULL, 0);
            printf("[%s] Brightness DBV=0x%04lX (HBM=%lu)\n", ok ? "OK" : "ERR", dbv, hbm);
            return ok ? 0 : 1;
        }
        if (_stricmp(argv[2], "hz") == 0) {
            NP05J_DISP_REFRESH_REQ rr = { (ULONG)atoi(argv[3]) };
            BOOL ok = SendDevIoctl(NP05J_DISP_WIN32_PATH, IOCTL_NP05J_DISP_SET_REFRESH, &rr, sizeof(rr), NULL, 0);
            printf("[%s] Refresh=%lu Hz\n", ok ? "OK" : "ERR", rr.RefreshHz);
            return ok ? 0 : 1;
        }
        if (_stricmp(argv[2], "arr") == 0) {
            DWORD on = (_stricmp(argv[3], "on") == 0 || strcmp(argv[3], "1") == 0) ? 1 : 0;
            BOOL ok = WriteRegDword(L"SYSTEM\\CurrentControlSet\\Services\\Np05jIddDisplay\\Parameters", L"ArrEnabled", on);
            printf("[%s] Autonomous ARR=%s\n", ok ? "OK" : "ERR", on ? "ON" : "OFF");
            return ok ? 0 : 1;
        }
        if (_stricmp(argv[2], "hdr") == 0) {
            NP05J_DISP_PIXFMT_REQ pf = { (_stricmp(argv[3], "on") == 0) ? NP05J_PIXFMT_ABGR2101010 : NP05J_PIXFMT_BGRA8888 };
            BOOL ok = SendDevIoctl(NP05J_DISP_WIN32_PATH, IOCTL_NP05J_DISP_SET_PIXEL_FMT, &pf, sizeof(pf), NULL, 0);
            printf("[%s] PixelFormat=%s\n", ok ? "OK" : "ERR", pf.PixelFormat ? "ABGR10-HDR10" : "BGRA8-SDR");
            return ok ? 0 : 1;
        }
        if (_stricmp(argv[2], "power") == 0) {
            NP05J_DISP_POWER_REQ pw = { (_stricmp(argv[3], "on") == 0) ? 1U : 0U };
            BOOL ok = SendDevIoctl(NP05J_DISP_WIN32_PATH, IOCTL_NP05J_DISP_SET_POWER, &pw, sizeof(pw), NULL, 0);
            printf("[%s] PanelPower=%lu\n", ok ? "OK" : "ERR", pw.PowerOn);
            return ok ? 0 : 1;
        }
    }
    if (_stricmp(argv[1], "touch") == 0 && argc >= 4) {
        NP05J_TOUCH_CFG tc = {};
        SendDevIoctl(NP05J_TOUCH_WIN32_PATH, IOCTL_NP05J_TOUCH_GET_CFG, NULL, 0, &tc, sizeof(tc));
        if (_stricmp(argv[2], "game") == 0)      tc.GameMode = (_stricmp(argv[3], "on") == 0 || strcmp(argv[3], "1") == 0) ? 1U : 0U;
        else if (_stricmp(argv[2], "rate") == 0) tc.ReportRateMode = (atoi(argv[3]) >= 240) ? 2U : 1U;
        else if (_stricmp(argv[2], "rot") == 0)  tc.DisplayRotation = (ULONG)atoi(argv[3]) & 3U;
        BOOL ok = SendDevIoctl(NP05J_TOUCH_WIN32_PATH, IOCTL_NP05J_TOUCH_SET_CFG, &tc, sizeof(tc), NULL, 0);
        printf("[%s] Touch updated (Game=%lu Rate=%sHz Rot=%lu)\n", ok ? "OK" : "ERR",
            tc.GameMode, tc.ReportRateMode == 2 ? "240" : "180", tc.DisplayRotation);
        return ok ? 0 : 1;
    }
    if (_stricmp(argv[1], "charge") == 0 && argc >= 4) {
        if (_stricmp(argv[2], "bypass") == 0) {
            NP05J_CHARGE_BYPASS_REQ br = { (_stricmp(argv[3], "on") == 0 || strcmp(argv[3], "1") == 0) ? 1U : 0U };
            BOOL ok = SendDevIoctl(NP05J_CHG_WIN32_PATH, IOCTL_NP05J_CHARGE_SET_BYPASS, &br, sizeof(br), NULL, 0);
            printf("[%s] Charge Separation Bypass=%s\n", ok ? "OK" : "ERR", br.BypassEnable ? "ON" : "OFF");
            return ok ? 0 : 1;
        }
        if (_stricmp(argv[2], "limit") == 0) {
            NP05J_CHARGE_LIMIT_REQ lr = { (ULONG)atoi(argv[3]), (argc >= 5) ? (ULONG)atoi(argv[4]) : 0U };
            BOOL ok = SendDevIoctl(NP05J_CHG_WIN32_PATH, IOCTL_NP05J_CHARGE_SET_LIMIT, &lr, sizeof(lr), NULL, 0);
            printf("[%s] Charge Limit=%lu%% MaxCurrent=%lumA\n", ok ? "OK" : "ERR", lr.LimitPercent, lr.MaxCurrentMa);
            return ok ? 0 : 1;
        }
    }
    if (_stricmp(argv[1], "rgb") == 0 && argc >= 3) {
        NP05J_RGB_STATE st = {};
        st.Brightness = 0xC0; st.FanLedEnable = 1; st.Speed = 4; st.Imax = 9;
        st.R = 0xFF; st.G = 0x10; st.B = 0x20; st.FanR = 0xFF; st.FanG = 0x10; st.FanB = 0x20;
        if (_stricmp(argv[2], "off") == 0)          st.Mode = 0;
        else if (_stricmp(argv[2], "solid") == 0)   st.Mode = 1;
        else if (_stricmp(argv[2], "breath") == 0)  st.Mode = 2;
        else if (_stricmp(argv[2], "rainbow") == 0) st.Mode = 3;
        else if (_stricmp(argv[2], "gaming") == 0)  st.Mode = 4;
        else if (_stricmp(argv[2], "cyber") == 0)   st.Mode = 5;
        if (argc >= 6) {
            st.R = st.FanR = (UCHAR)atoi(argv[3]);
            st.G = st.FanG = (UCHAR)atoi(argv[4]);
            st.B = st.FanB = (UCHAR)atoi(argv[5]);
        }
        if (argc >= 7) st.Brightness = (UCHAR)atoi(argv[6]);
        BOOL ok = SendDevIoctl(NP05J_RGB_WIN32_PATH, IOCTL_NP05J_RGB_SET_STATE, &st, sizeof(st), NULL, 0);
        printf("[%s] RGB Mode=%lu (%u,%u,%u Br=%u)\n", ok ? "OK" : "ERR", st.Mode, st.R, st.G, st.B, st.Brightness);
        return ok ? 0 : 1;
    }
    if (_stricmp(argv[1], "haptics") == 0 && argc >= 3) {
        if (_stricmp(argv[2], "4d") == 0) {
            if (argc < 4 || _stricmp(argv[3], "status") == 0) {
                DWORD en = ReadRegDword(NP05J_DAEMON_PARAMS_KEY, L"Haptics4DEnable", 0);
                printf("[OK] Haptics 4D Audio-to-Haptics=%s\n", en ? "ON" : "OFF");
                return 0;
            }
            DWORD en = (_stricmp(argv[3], "on") == 0 || strcmp(argv[3], "1") == 0) ? 1U : 0U;
            BOOL ok = WriteRegDword(NP05J_DAEMON_PARAMS_KEY, L"Haptics4DEnable", en);
            WriteRegDword(L"SOFTWARE\\NP05J\\ControlCenter", L"Haptics4DEnabled", en);
            if (!en) {
                SendDevIoctl(NP05J_HAP_WIN32_PATH, IOCTL_NP05J_HAPTIC_STOP, NULL, 0, NULL, 0);
            }
            printf("[%s] Haptics 4D Audio-to-Haptics=%s\n", ok ? "OK" : "ERR", en ? "ON" : "OFF");
            return ok ? 0 : 1;
        }
        if (_stricmp(argv[2], "soft") == 0 || _stricmp(argv[2], "medium") == 0 ||
            _stricmp(argv[2], "firm") == 0 || _stricmp(argv[2], "strength") == 0) {
            NP05J_HAPTIC_TUNING ht = {};
            SendDevIoctl(NP05J_HAP_WIN32_PATH, IOCTL_NP05J_HAPTIC_GET_TUNING, NULL, 0, &ht, sizeof(ht));
            if (_stricmp(argv[2], "soft") == 0) {
                ht.StrengthPct = 50U; ht.BstVol = 9U;  ht.ClickWaveId = 4U; ht.MaxContDrv2 = 28U;
            } else if (_stricmp(argv[2], "medium") == 0) {
                ht.StrengthPct = 70U; ht.BstVol = 11U; ht.ClickWaveId = 3U; ht.MaxContDrv2 = 36U;
            } else if (_stricmp(argv[2], "firm") == 0) {
                ht.StrengthPct = 90U; ht.BstVol = 13U; ht.ClickWaveId = 2U; ht.MaxContDrv2 = 44U;
            } else if (argc >= 4) {
                ht.StrengthPct = (ULONG)atoi(argv[3]);
                if (argc >= 5) ht.BstVol      = (ULONG)atoi(argv[4]);
                if (argc >= 6) ht.ClickWaveId = (ULONG)atoi(argv[5]);
                if (argc >= 7) ht.MaxContDrv2 = (ULONG)atoi(argv[6]);
            }
            BOOL ok = SendDevIoctl(NP05J_HAP_WIN32_PATH, IOCTL_NP05J_HAPTIC_SET_TUNING, &ht, sizeof(ht), NULL, 0);
            NP05J_HAPTIC_TUNING rd = ht;
            SendDevIoctl(NP05J_HAP_WIN32_PATH, IOCTL_NP05J_HAPTIC_GET_TUNING, NULL, 0, &rd, sizeof(rd));
            printf("[%s] Haptics tuning: Strength=%lu%% BstVol=0x%02lX Wave=#%lu MaxCont=0x%02lX\n",
                ok ? "OK" : "ERR", rd.StrengthPct, rd.BstVol, rd.ClickWaveId, rd.MaxContDrv2);
            return ok ? 0 : 1;
        }
        BOOL ok = FALSE;
        if (_stricmp(argv[2], "stop") == 0) {
            ok = SendDevIoctl(NP05J_HAP_WIN32_PATH, IOCTL_NP05J_HAPTIC_STOP, NULL, 0, NULL, 0);
        } else if (_stricmp(argv[2], "ram") == 0 && argc >= 4) {
            NP05J_HAPTIC_RAM_REQ rr = { 3U, (ULONG)atoi(argv[3]), 0x80U, 0U };
            ok = SendDevIoctl(NP05J_HAP_WIN32_PATH, IOCTL_NP05J_HAPTIC_PLAY_RAM, &rr, sizeof(rr), NULL, 0);
        } else if (_stricmp(argv[2], "rtp") == 0 && argc >= 6) {
            NP05J_HAPTIC_RTP_REQ rt = { (UCHAR)atoi(argv[3]), (UCHAR)atoi(argv[4]), (USHORT)atoi(argv[5]) };
            ok = SendDevIoctl(NP05J_HAP_WIN32_PATH, IOCTL_NP05J_HAPTIC_PLAY_RTP, &rt, sizeof(rt), NULL, 0);
        } else {
            NP05J_HAPTIC_PLAY_REQ pr = { 3U, 35U, 180U, (_stricmp(argv[2], "double") == 0) ? 2U : 0U };
            ok = SendDevIoctl(NP05J_HAP_WIN32_PATH, IOCTL_NP05J_HAPTIC_PLAY, &pr, sizeof(pr), NULL, 0);
        }
        printf("[%s] Haptics command '%s'\n", ok ? "OK" : "ERR", argv[2]);
        return ok ? 0 : 1;
    }
    if (_stricmp(argv[1], "audio") == 0) {
        return HandleAudioCommand(argc, argv);
    }
    if (_stricmp(argv[1], "mic") == 0) {
        return HandleMicCommand(argc, argv);
    }
    if (_stricmp(argv[1], "uefi-diag") == 0) {
        return HandleUefiDiagCommand();
    }
    if (_stricmp(argv[1], "cam-diag") == 0) {
        return HandleCamDiagCommand();
    }
    if (_stricmp(argv[1], "usb-role") == 0) {
        return HandleUsbRoleCommand(argc, argv);
    }
    if (_stricmp(argv[1], "buttons") == 0 && argc >= 3 && _stricmp(argv[2], "watch") == 0) {
        ULONG sec = (argc >= 4) ? (ULONG)atoi(argv[3]) : 15U;
        if (sec < 1U) sec = 1U;
        if (sec > 300U) sec = 300U;
        ULONG ticks = sec * 20U;
        NP05J_BUTTONS_HALL_STATE prevBs = {};
        NP05J_THERM_TELEMETRY prevTm = {};
        BOOL hasPrev = FALSE;
        printf("Watching NP05J side buttons & Hall sensors for %lu s (press Power, Vol+, Vol-, slide switch, magnet)...\n", sec);
        for (ULONG t = 0; t <= ticks; t++) {
            NP05J_BUTTONS_HALL_STATE bs = {};
            NP05J_THERM_TELEMETRY tm = {};
            BOOL gotBs = SendDevIoctl(NP05J_BTN_WIN32_PATH, IOCTL_NP05J_GET_BTN_STATE, NULL, 0, &bs, sizeof(bs));
            BOOL gotTm = SendDevIoctl(NP05J_THERM_WIN32_PATH, IOCTL_NP05J_GET_TELEMETRY, NULL, 0, &tm, sizeof(tm));
            if (!gotBs && t == 0) {
                printf("[ERR] Cannot open %ws (Np05jButtonsHall not running?)\n", NP05J_BTN_WIN32_PATH);
                return 1;
            }
            ULONG rt = gotTm ? ((tm.Reserved >> 8) & 0xFFUL) : 0UL;
            ULONG vu = gotTm ? ((tm.Reserved >> 16) & 0xFFUL) : 0UL;
            ULONG prevRt = (prevTm.Reserved >> 8) & 0xFFUL;
            ULONG prevVu = (prevTm.Reserved >> 16) & 0xFFUL;
            if (!hasPrev || memcmp(&bs, &prevBs, sizeof(bs)) != 0 || rt != prevRt || vu != prevVu) {
                ULONG keys = bs.PmicKeyMask | (gotTm ? tm.PmicKeyMask : 0UL);
                printf("[%5.2fs] Power=%u VolDn=%u VolUp=%u GameSw=%s(198=%lu,199=%lu) Hall=%lu/%lu(65=%lu,66=%lu) | PON_RT=0x%02lX VU_STS=0x%02lX\n",
                    t * 0.05,
                    (keys & 1UL) ? 1U : 0U, (keys & 2UL) ? 1U : 0U, (keys & 4UL) ? 1U : 0U,
                    bs.GameSwitchOn ? "ON " : "OFF", bs.RawGpio198, bs.RawGpio199,
                    bs.Hall1Near, bs.Hall2Near, bs.RawGpio65, bs.RawGpio66,
                    rt, vu);
                fflush(stdout);
                prevBs = bs;
                prevTm = tm;
                hasPrev = TRUE;
            }
            Sleep(50);
        }
        return 0;
    }
    if (_stricmp(argv[1], "battery") == 0 && argc >= 3 && _stricmp(argv[2], "refresh") == 0) {
        BOOL ok = SendDevIoctl(NP05J_THERM_WIN32_PATH, IOCTL_NP05J_FORCE_BATT_NOTIFY, NULL, 0, NULL, 0);
        Sleep(350);
        NP05J_ADAPTIVE_STATUS ad = {};
        BOOL got = SendDevIoctl(NP05J_THERM_WIN32_PATH, IOCTL_NP05J_GET_ADAPTIVE_STATUS, NULL, 0, &ad, sizeof(ad));
        if (ok && got && ad.BattAvailable) {
            printf("[OK] Battery refresh: %lu%% (%lumWh/%lumWh, State=0x%lX, %+ldmW) | NotifyCount=%lu (0x%08lX)\n",
                ad.BattPercent, ad.BattCapacityMwh, ad.BattFullCapMwh, ad.BattPowerState, ad.BattRateMw,
                ad.BattNotifyCount, (ULONG)ad.BattLastNotifyStatus);
        } else {
            printf("[%s] Battery refresh requested (BattAvailable=%lu)\n", ok ? "OK" : "ERR", got ? ad.BattAvailable : 0UL);
        }
        return ok ? 0 : 1;
    }
    if (_stricmp(argv[1], "phase7") == 0 && argc >= 4) {
        if (_stricmp(argv[2], "smmu") == 0) {
            DWORD mode = (DWORD)strtoul(argv[3], NULL, 0);
            WriteRegDword(L"SYSTEM\\CurrentControlSet\\Services\\qciommu_8480\\Parameters", L"AppsProbeMode", mode);
            if (argc >= 5) {
                DWORD mask = (DWORD)strtoul(argv[4], NULL, 16);
                WriteRegDword(L"SYSTEM\\CurrentControlSet\\Services\\qciommu_8480\\Parameters", L"AppsClientEnableMask", mask);
            }
            printf("[OK] Phase 7 apps_smmu updated (reboot required for qciommu8480)\n");
            return 0;
        }
        if (_stricmp(argv[2], "c4") == 0) {
            Np05jSetPepParamDw(L"EnablePsciC4Retention", (DWORD)atoi(argv[3]));
            printf("[OK] EnablePsciC4Retention=%d (reboot required)\n", atoi(argv[3]));
            return 0;
        }
        if (_stricmp(argv[2], "ddr") == 0) {
            Np05jSetPepParamDw(L"EnableDynamicDdrRpmh", (DWORD)atoi(argv[3]));
            printf("[OK] EnableDynamicDdrRpmh=%d (reboot required)\n", atoi(argv[3]));
            return 0;
        }
        if (_stricmp(argv[2], "cpc") == 0) {
            Np05jSetPepParamDw(L"DisablePpmForCpc", (DWORD)atoi(argv[3]));
            printf("[OK] DisablePpmForCpc=%d (reboot required)\n", atoi(argv[3]));
            return 0;
        }
        if (_stricmp(argv[2], "dryrun") == 0) {
            Np05jSetPepParamDw(L"RailArbiterDryRun", (DWORD)atoi(argv[3]));
            printf("[OK] RailArbiterDryRun=%d (reboot required)\n", atoi(argv[3]));
            return 0;
        }
        if (_stricmp(argv[2], "s0ix") == 0) {
            Np05jSetPepParamDw(L"EnableCoordS0ix", (DWORD)atoi(argv[3]));
            printf("[OK] EnableCoordS0ix=%d (reboot required)\n", atoi(argv[3]));
            return 0;
        }
        if (_stricmp(argv[2], "qmp") == 0) {
            Np05jSetPepParamDw(L"EnableAossQmp", (DWORD)atoi(argv[3]));
            printf("[OK] EnableAossQmp=%d (reboot required)\n", atoi(argv[3]));
            return 0;
        }
        if (_stricmp(argv[2], "kep5") == 0) {
            int ovr = atoi(argv[3]);
            if (ovr < 0 || ovr > 2) ovr = 0;
            Np05jSetPepParamDw(L"Kep5CoreParkingOverride", (DWORD)ovr);
            printf("[OK] Kep5CoreParkingOverride=%d (0=auto, 1=force-lock, 2=force-unlock; reboot required)\n", ovr);
            return 0;
        }
        if (_stricmp(argv[2], "nopark") == 0) {
            int lockVal = atoi(argv[3]) ? 1 : 0;
            Np05jSetPepParamDw(L"Kep5CoreParkingOverride", (DWORD)lockVal);
            Np05jSetPepParamDw(L"LockIntSteerNoPark", (DWORD)lockVal);
            printf("[OK] Kep5CoreParkingOverride=%d (LockIntSteerNoPark=%d; reboot required)\n", lockVal, lockVal);
            return 0;
        }
    }

    Usage();
    return 1;
}

extern "C" void mainCRTStartup(void)
{
    char cmdCopy[4096];
    char* argv[64];
    int argc = 0;
    LPCSTR cmd = GetCommandLineA();
    size_t n = 0;
    while (cmd && cmd[n] && n + 1 < sizeof(cmdCopy)) { cmdCopy[n] = cmd[n]; n++; }
    cmdCopy[n] = '\0';

    char* p = cmdCopy;
    while (*p && argc < 64) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) break;
        if (*p == '"') {
            p++;
            argv[argc++] = p;
            while (*p && *p != '"') p++;
            if (*p == '"') *p++ = '\0';
        } else {
            argv[argc++] = p;
            while (*p && *p != ' ' && *p != '\t') p++;
            if (*p) *p++ = '\0';
        }
    }
    ExitProcess((UINT)main(argc, argv));
}
