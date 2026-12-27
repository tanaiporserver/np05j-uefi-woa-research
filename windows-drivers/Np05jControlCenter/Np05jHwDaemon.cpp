/*
 * Np05jHwDaemon.cpp — Native ARM64 Windows Service (LocalSystem) & Console Orchestrator
 * Target: nubia REDMAGIC Astra (NP05J, Qualcomm SM8750P "SunP")
 *
 * Production Features:
 *   1. Zero-CPU Inverted-Call Game Space Switch Orchestrator (\\.\Np05jButtonsHall IOCTL 0x831):
 *        - Red Switch ON  -> Atomic switch to Rise/Diablo + Fan Boost + Touch 240Hz GameMode +
 *                            Display 165Hz + Auto Charge Separation (if AC online) + Gaming RGB +
 *                            TFA9874 Game Audio + Double-Click Haptic Confirmation + 4D Audio-to-Haptics!
 *        - Red Switch OFF -> Atomic restore to Balance + Fan Auto + Touch 180Hz + Display 120Hz ARR +
 *                            Normal Charging + Solid Crimson RGB + Speaker Audio!
 *   2. Automatic Display Orientation -> Touch IC Rotation (DC 0xC8) Sync:
 *        - Monitors Windows Display Orientation (0/90/180/270 deg) and pushes exact rotation
 *          to \\.\Np05jTouch (IOCTL 0x860, <8 ms) so edge/corner palm rejection always matches!
 *   3. WASAPI Loopback 4D Stereo Audio-to-Haptics Engine (Dual AW86938 X-Axis LRAs):
 *        - Captures live stereo system audio via Windows CoreAudio WASAPI Loopback when
 *          Game Space is active and Haptics4DEnable=1, filters low-frequency bass impact (L/R),
 *          and streams low-latency stereo pulses to \\.\Np05jHaptics (IOCTL 0x824)!
 *   4. Supports both Windows Service (`Np05jHwDaemon`) and interactive console (`--console`).
 *   5. v2.4 Surface-style Power Button: on NP05J_BTN_EVT_POWER_LONG launches
 *      %SystemRoot%\System32\SlideToShutDown.exe inside the active console user session
 *      (WTSQueryUserToken + CreateProcessAsUserW on winsta0\default) + crisp haptic tick.
 *   6. v2.4 Thermal: registry reads cached (1 s) in the 4D haptics loop, orientation poll 1 s.
 *   7. v2.10 Production GPU power policy, PPM & daemon lifecycle fixes:
 *      - Enforces Np05jGpuPolicy 5-tier ladder (0:safe, 1:icg, 2:ifpc [SleepMode=3],
 *        3:slumber [default: DisableICG=0, SleepMode=3, GpuSlumberPepMode=1], 4:deep [PEP=2]) + DCVS preset.
 *      - Auto-rolls back one tier per faulted boot on Display/4101 or WER/1001 (excludes Kernel-Power/41
 *        so manual power-button resets or dead batteries never falsely blame GPU power policy),
 *        using a volatile Parameters\Runtime key so same-boot faults never cascade across unbooted tiers.
 *      - Preserves active Game Space DCVS preset (Rise/Diablo) while gGameSpaceActive == 1.
 *      - Uses FILE_FLAG_OVERLAPPED + CancelIoEx in ButtonEventThread and gStopEvent waits in
 *        Haptics4DThread for instant (<10 ms) service stop; serializes WriteDaemonLog with CRITICAL_SECTION.
 *      - EnsureCoolPowerSettingsOnce() uses direct dynamic powrprof.dll (SCHEDPOLICY=4, SHORTSCHEDPOLICY=3,
 *        CPMINCORES1=0) and EnsureUcmUcsiHealthyOnce() recovers ACPI\USBC000\0 (Code 43) once per boot.
 */

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <dbt.h>
#include <objbase.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include "Np05jIoctls.h"
#include "Np05jGpuPolicy.h"

typedef HDEVNOTIFY (WINAPI *PFN_RegisterDeviceNotificationW)(HANDLE, LPVOID, DWORD);
typedef BOOL       (WINAPI *PFN_UnregisterDeviceNotification)(HDEVNOTIFY);
typedef PVOID      (WINAPI *PFN_RegisterPowerSettingNotification)(HANDLE, LPCGUID, DWORD);
typedef BOOL       (WINAPI *PFN_UnregisterPowerSettingNotification)(PVOID);

#ifndef SERVICE_CONTROL_POWEREVENT
#define SERVICE_CONTROL_POWEREVENT 0x0000000D
#endif
#ifndef SERVICE_ACCEPT_POWEREVENT
#define SERVICE_ACCEPT_POWEREVENT  0x00000040
#endif
#ifndef PBT_POWERSETTINGCHANGE
#define PBT_POWERSETTINGCHANGE     0x8013
#endif

static const GUID GUID_CONSOLE_DISPLAY_STATE_Loc = {
    0x6FE69556, 0x704A, 0x47A0, { 0x8F, 0x24, 0xC2, 0x8D, 0x93, 0x6F, 0xDA, 0x47 }
};

typedef struct _NP05J_POWERBROADCAST_SETTING {
    GUID  PowerSetting;
    DWORD DataLength;
    UCHAR Data[1];
} NP05J_POWERBROADCAST_SETTING;

static const CLSID CLSID_MMDeviceEnumerator_Loc = { 0xBCDE0395, 0xE52F, 0x467C, { 0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E } };
static const IID   IID_IMMDeviceEnumerator_Loc  = { 0xA95664D2, 0x9614, 0x4F35, { 0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6 } };
static const IID   IID_IAudioClient_Loc         = { 0x1CB9AD4C, 0xDBFA, 0x4C32, { 0xB1, 0x78, 0xC2, 0xF5, 0x68, 0xA7, 0x03, 0xB2 } };
static const IID   IID_IAudioCaptureClient_Loc  = { 0xC8ADBD64, 0xE71E, 0x48A0, { 0xA4, 0xDE, 0x18, 0x5C, 0x39, 0x5C, 0xD3, 0x17 } };

static volatile LONG gStopping = 0;
static volatile LONG gGameSpaceActive = 0;
static HANDLE gStopEvent = NULL;
static HANDLE gGameSpaceEvent = NULL;
static SERVICE_STATUS_HANDLE gSvcStatusHandle = NULL;
static SERVICE_STATUS gSvcStatus = {};
static CRITICAL_SECTION gLogLock;
static CRITICAL_SECTION gPolicyLock;
static CRITICAL_SECTION gTouchCfgLock;
static CRITICAL_SECTION gDevHandleLock;
static volatile LONG gLocksInit = 0;

/* Dynamic PnP handle notification state (eliminates Kernel-PnP #225 on ACPI\NUBI0504 & NUBI0503!) */
static HMODULE    gUser32Mod       = NULL;
static PFN_RegisterDeviceNotificationW        gRegDevNotify     = NULL;
static PFN_UnregisterDeviceNotification       gUnregDevNotify   = NULL;
static PFN_RegisterPowerSettingNotification   gRegPowerNotify   = NULL;
static PFN_UnregisterPowerSettingNotification gUnregPowerNotify = NULL;
static PVOID      gDispPowerNotify = NULL;
static volatile LONG gDisplayOn    = 1;
static HANDLE     gDisplayWakeEvent = NULL;
static HANDLE     gBtnDevHandle    = INVALID_HANDLE_VALUE;
static HDEVNOTIFY gBtnDevNotify    = NULL;
static HANDLE     gBtnRemoveEvent  = NULL;
static HANDLE     gBtnClosedEvent  = NULL;
static HANDLE     gHapDevHandle    = INVALID_HANDLE_VALUE;
static HDEVNOTIFY gHapDevNotify    = NULL;
static HANDLE     gHapRemoveEvent  = NULL;
static HANDLE     gHapClosedEvent  = NULL;

static void InitDevNotifyApi(void)
{
    if (!gUser32Mod) {
        gUser32Mod = LoadLibraryW(L"user32.dll");
        if (gUser32Mod) {
            gRegDevNotify     = (PFN_RegisterDeviceNotificationW)GetProcAddress(gUser32Mod, "RegisterDeviceNotificationW");
            gUnregDevNotify   = (PFN_UnregisterDeviceNotification)GetProcAddress(gUser32Mod, "UnregisterDeviceNotification");
            gRegPowerNotify   = (PFN_RegisterPowerSettingNotification)GetProcAddress(gUser32Mod, "RegisterPowerSettingNotification");
            gUnregPowerNotify = (PFN_UnregisterPowerSettingNotification)GetProcAddress(gUser32Mod, "UnregisterPowerSettingNotification");
        }
    }
}

static HDEVNOTIFY RegisterHandlePnP(HANDLE hDev)
{
    if (!gSvcStatusHandle || !gRegDevNotify || hDev == INVALID_HANDLE_VALUE) return NULL;
    DEV_BROADCAST_HANDLE flt = {};
    flt.dbch_size       = sizeof(flt);
    flt.dbch_devicetype = DBT_DEVTYP_HANDLE;
    flt.dbch_handle     = hDev;
    return gRegDevNotify((HANDLE)gSvcStatusHandle, &flt, DEVICE_NOTIFY_SERVICE_HANDLE);
}

static void UnregisterHandlePnP(HDEVNOTIFY hNotify)
{
    if (hNotify && gUnregDevNotify) {
        (void)gUnregDevNotify(hNotify);
    }
}

static void WriteConsoleText(LPCSTR msg)
{
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (!hOut || hOut == INVALID_HANDLE_VALUE || !msg) return;
    DWORD len = 0;
    while (msg[len]) len++;
    DWORD written = 0;
    WriteFile(hOut, msg, len, &written, NULL);
}

static BOOL AsciiEqIgnoreCase(LPCSTR a, LPCSTR b)
{
    if (!a || !b) return FALSE;
    while (*a && *b) {
        char ca = *a++, cb = *b++;
        if (ca >= 'A' && ca <= 'Z') ca = (char)(ca + 32);
        if (cb >= 'A' && cb <= 'Z') cb = (char)(cb + 32);
        if (ca != cb) return FALSE;
    }
    return (*a == '\0' && *b == '\0');
}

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

static DWORD ReadDaemonReg(LPCWSTR name, DWORD defVal)
{
    HKEY hk = NULL;
    DWORD val = defVal, sz = sizeof(val);
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
            L"SYSTEM\\CurrentControlSet\\Services\\Np05jHwDaemon\\Parameters",
            0, KEY_READ, &hk) == ERROR_SUCCESS) {
        RegQueryValueExW(hk, name, NULL, NULL, (LPBYTE)&val, &sz);
        RegCloseKey(hk);
    }
    return val;
}

static void WriteDaemonLog(LPCSTR msg);
static void WriteDaemonLogDec(LPCSTR prefix, DWORD val);

static void ApplyGameSpaceMode(BOOL enable)
{
    InterlockedExchange(&gGameSpaceActive, enable ? 1 : 0);
    if (gGameSpaceEvent) SetEvent(gGameSpaceEvent);

    ULONG gameProf = ReadDaemonReg(L"GameProfile", NP05J_PWR_PROF_DIABLO); /* 2=Rise, 3=Diablo */
    ULONG gameHz   = ReadDaemonReg(L"GameRefreshHz", 165);
    ULONG autoByp  = ReadDaemonReg(L"AutoBypassInGame", 1);

    /* 1. Native SM8750 Power Profile Authority (qcpep8750 IOCTL 0x883 -> \Callback\Np05jPowerProfile):
     *    NEVER switch Windows power scheme away from Balanced and NEVER clobber DCVS registry!
     *    qcpep8750 broadcasts to Np05jUnifiedThermalGov for live zero-reboot GPU Freq/BW clamps + fan curve. */
    NP05J_PEP_SET_PROFILE_REQ pepReq = {};
    pepReq.Version = NP05J_POWER_PROFILE_VERSION;
    pepReq.Op      = NP05J_SET_PROF_OP_SET_GAMESWITCH;
    pepReq.Profile = (gameProf == NP05J_PWR_PROF_RISE) ? NP05J_PWR_PROF_RISE : NP05J_PWR_PROF_DIABLO;
    pepReq.Enable  = enable ? 1U : 0U;
    BOOL pepOk = SendDevIoctl(NP05J_PEP_WIN32_PATH, IOCTL_NP05J_PEP_SET_POWER_PROFILE, &pepReq, sizeof(pepReq), NULL, 0);
    if (!pepOk) {
        /* Fallback for legacy Np05jStubPep without IOCTL 0x883 */
        NP05J_THERM_PROFILE_REQ pr = { enable ? pepReq.Profile : (ULONG)NP05J_PWR_PROF_BALANCED };
        SendDevIoctl(NP05J_THERM_WIN32_PATH, IOCTL_NP05J_SET_PROFILE, &pr, sizeof(pr), NULL, 0);
    }
    WriteDaemonLogDec(enable ? "GAMESWITCH_ON prof=" : "GAMESWITCH_OFF prof=", pepReq.Profile);

    /* 2. Touch 240 Hz Gaming Mode (<8 ms instant IOCTL; serialized against OrientationSyncThread!) */
    EnterCriticalSection(&gTouchCfgLock);
    NP05J_TOUCH_CFG tc = {};
    if (SendDevIoctl(NP05J_TOUCH_WIN32_PATH, IOCTL_NP05J_TOUCH_GET_CFG, NULL, 0, &tc, sizeof(tc))) {
        tc.GameMode       = enable ? 1U : 0U;
        tc.ReportRateMode = enable ? 2U : 1U;
        SendDevIoctl(NP05J_TOUCH_WIN32_PATH, IOCTL_NP05J_TOUCH_SET_CFG, &tc, sizeof(tc), NULL, 0);
    }
    LeaveCriticalSection(&gTouchCfgLock);

    /* 3. Display Refresh Rate */
    NP05J_DISP_REFRESH_REQ rr = { enable ? gameHz : 120U };
    SendDevIoctl(NP05J_DISP_WIN32_PATH, IOCTL_NP05J_DISP_SET_REFRESH, &rr, sizeof(rr), NULL, 0);

    /* 4. Auto Charge Separation when AC connected in Game Space */
    if (autoByp) {
        SYSTEM_POWER_STATUS sps = {};
        BOOL acOnline = (GetSystemPowerStatus(&sps) && sps.ACLineStatus == 1);
        NP05J_CHARGE_BYPASS_REQ cb = { (enable && acOnline) ? 1U : 0U };
        SendDevIoctl(NP05J_CHG_WIN32_PATH, IOCTL_NP05J_CHARGE_SET_BYPASS, &cb, sizeof(cb), NULL, 0);
    }

    /* 5. TFA9874 Audio Profile (Game PowerBass vs Speaker) */
    NP05J_AMP_PROFILE_REQ ar = { enable ? 2U : 0U, 100U };
    SendDevIoctl(NP05J_AMP_WIN32_PATH, IOCTL_NP05J_AMP_SET_PROFILE, &ar, sizeof(ar), NULL, 0);

    /* 6. RGB LED Signature Pulse */
    NP05J_RGB_STATE rgb = {};
    rgb.Mode = enable ? 4U : 1U; /* GamingPulse vs Solid Crimson */
    rgb.R = 0xFF; rgb.G = 0x10; rgb.B = 0x20; rgb.Brightness = enable ? 0xE0 : 0xA0;
    rgb.FanLedEnable = 1; rgb.FanR = 0xFF; rgb.FanG = enable ? 0x00 : 0x10; rgb.FanB = 0x20;
    rgb.Speed = 5; rgb.Imax = 9;
    SendDevIoctl(NP05J_RGB_WIN32_PATH, IOCTL_NP05J_RGB_SET_STATE, &rgb, sizeof(rgb), NULL, 0);

    /* 7. Tactile Confirmation Haptic (Double-Click ON, Crisp Click OFF) */
    NP05J_HAPTIC_PLAY_REQ hp = { 3U, 30U, 190U, enable ? 2U : 0U };
    SendDevIoctl(NP05J_HAP_WIN32_PATH, IOCTL_NP05J_HAPTIC_PLAY, &hp, sizeof(hp), NULL, 0);
}

/* Surface-style SlideToShutDown launcher (service runs in session 0 -> spawn into user session) */
typedef BOOL (WINAPI *PFN_WTSQueryUserToken)(ULONG, PHANDLE);
typedef BOOL (WINAPI *PFN_CreateEnvironmentBlock)(LPVOID*, HANDLE, BOOL);
typedef BOOL (WINAPI *PFN_DestroyEnvironmentBlock)(LPVOID);
static void WriteDaemonLog(LPCSTR msg);
static void WriteDaemonLogDec(LPCSTR prefix, DWORD val);

static void LaunchSlideToShutDown(void)
{
    static DWORD sLastLaunchTick = 0;
    DWORD now = GetTickCount();
    if (sLastLaunchTick != 0 && (now - sLastLaunchTick) < 2500U) return;
    sLastLaunchTick = now;

    /* Crisp confirmation haptic (single click) */
    NP05J_HAPTIC_PLAY_REQ hp = { 3U, 18U, 200U, 0U };
    SendDevIoctl(NP05J_HAP_WIN32_PATH, IOCTL_NP05J_HAPTIC_PLAY, &hp, sizeof(hp), NULL, 0);

    wchar_t sysDir[MAX_PATH];
    wchar_t exe[MAX_PATH];
    UINT n = GetSystemDirectoryW(sysDir, MAX_PATH - 24);
    if (n == 0 || n >= MAX_PATH - 24) return;
    sysDir[n] = L'\0';
    for (UINT i = 0; i <= n; i++) exe[i] = sysDir[i];
    if (n > 0 && exe[n - 1] == L'\\') n--;
    const wchar_t* tail = L"\\SlideToShutDown.exe";
    for (UINT i = 0; tail[i]; i++) exe[n++] = tail[i];
    exe[n] = L'\0';

    STARTUPINFOW si = {};
    PROCESS_INFORMATION pi = {};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_SHOWNORMAL;
    si.lpDesktop = (LPWSTR)L"winsta0\\default";

    BOOL launched = FALSE;
    HMODULE hWts = LoadLibraryW(L"wtsapi32.dll");
    HMODULE hUserEnv = LoadLibraryW(L"userenv.dll");
    PFN_WTSQueryUserToken pQuery = hWts ? (PFN_WTSQueryUserToken)GetProcAddress(hWts, "WTSQueryUserToken") : NULL;
    PFN_CreateEnvironmentBlock pCreateEnv = hUserEnv ? (PFN_CreateEnvironmentBlock)GetProcAddress(hUserEnv, "CreateEnvironmentBlock") : NULL;
    PFN_DestroyEnvironmentBlock pDestroyEnv = hUserEnv ? (PFN_DestroyEnvironmentBlock)GetProcAddress(hUserEnv, "DestroyEnvironmentBlock") : NULL;

    DWORD sess = WTSGetActiveConsoleSessionId();

    /* Path 1: Active interactive console user token (unlocked desktop) */
    HANDLE hUser = NULL, hPrimary = NULL;
    if (pQuery && sess != 0xFFFFFFFFU && pQuery(sess, &hUser) && hUser) {
        if (DuplicateTokenEx(hUser, MAXIMUM_ALLOWED, NULL, SecurityImpersonation, TokenPrimary, &hPrimary) && hPrimary) {
            LPVOID env = NULL;
            if (pCreateEnv) {
                (void)pCreateEnv(&env, hPrimary, FALSE);
            }
            DWORD flags = (env ? CREATE_UNICODE_ENVIRONMENT : 0U) | NORMAL_PRIORITY_CLASS;
            if (CreateProcessAsUserW(hPrimary, exe, NULL, NULL, NULL, FALSE, flags, env, sysDir, &si, &pi)) {
                launched = TRUE;
                WriteDaemonLog("SLIDE_SHUTDOWN_USER_OK\r\n");
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            } else {
                WriteDaemonLogDec("SLIDE_SHUTDOWN_USER_FAIL err=", GetLastError());
            }
            if (env && pDestroyEnv) pDestroyEnv(env);
            CloseHandle(hPrimary);
        }
        CloseHandle(hUser);
    }

    /* Path 2: Lock screen / Winlogon / ERROR_NO_TOKEN fallback -> Session-targeted LocalSystem token */
    if (!launched && sess != 0xFFFFFFFFU) {
        HANDLE hSelf = NULL, hSysPrim = NULL;
        if (OpenProcessToken(GetCurrentProcess(),
                TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY | TOKEN_ADJUST_SESSIONID | TOKEN_ADJUST_DEFAULT,
                &hSelf) && hSelf) {
            if (DuplicateTokenEx(hSelf, MAXIMUM_ALLOWED, NULL, SecurityImpersonation, TokenPrimary, &hSysPrim) && hSysPrim) {
                (void)SetTokenInformation(hSysPrim, TokenSessionId, &sess, sizeof(sess));
                pi.hProcess = NULL; pi.hThread = NULL; pi.dwProcessId = 0; pi.dwThreadId = 0;
                if (CreateProcessAsUserW(hSysPrim, exe, NULL, NULL, NULL, FALSE,
                        NORMAL_PRIORITY_CLASS, NULL, sysDir, &si, &pi)) {
                    launched = TRUE;
                    WriteDaemonLog("SLIDE_SHUTDOWN_SYS_OK\r\n");
                    CloseHandle(pi.hThread);
                    CloseHandle(pi.hProcess);
                } else {
                    DWORD err1 = GetLastError();
                    si.lpDesktop = (LPWSTR)L"winsta0\\Winlogon";
                    pi.hProcess = NULL; pi.hThread = NULL; pi.dwProcessId = 0; pi.dwThreadId = 0;
                    if (CreateProcessAsUserW(hSysPrim, exe, NULL, NULL, NULL, FALSE,
                            NORMAL_PRIORITY_CLASS, NULL, sysDir, &si, &pi)) {
                        launched = TRUE;
                        WriteDaemonLog("SLIDE_SHUTDOWN_WINLOGON_OK\r\n");
                        CloseHandle(pi.hThread);
                        CloseHandle(pi.hProcess);
                    } else {
                        WriteDaemonLogDec("SLIDE_SHUTDOWN_SYS_FAIL err1=", err1);
                        WriteDaemonLogDec("SLIDE_SHUTDOWN_SYS_FAIL err2=", GetLastError());
                    }
                    si.lpDesktop = (LPWSTR)L"winsta0\\default";
                }
                CloseHandle(hSysPrim);
            }
            CloseHandle(hSelf);
        }
    }

    /* Path 3: Interactive --console fallback (never spawn invisibly inside Session 0) */
    if (!launched) {
        DWORD mySess = 0;
        if (ProcessIdToSessionId(GetCurrentProcessId(), &mySess) && mySess != 0U) {
            pi.hProcess = NULL; pi.hThread = NULL; pi.dwProcessId = 0; pi.dwThreadId = 0;
            if (CreateProcessW(exe, NULL, NULL, NULL, FALSE, NORMAL_PRIORITY_CLASS, NULL, sysDir, &si, &pi)) {
                WriteDaemonLog("SLIDE_SHUTDOWN_CONSOLE_OK\r\n");
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            } else {
                WriteDaemonLogDec("SLIDE_SHUTDOWN_CONSOLE_FAIL err=", GetLastError());
            }
        }
    }

    if (hUserEnv) FreeLibrary(hUserEnv);
    if (hWts)     FreeLibrary(hWts);
}

/* One-shot post-boot recovery if ACPI\NUBI0506\0 raced services.exe InitWudfDriverManagerRuntime.
 * Guardrails (v2.6 heat fix #1):
 *   - Skip completely when native Adreno 830 (qcdx8480) display adapter is present, unless the user
 *     explicitly sets Parameters\RecoverLegacyIddDisplay = 1.
 *   - Even when active (Path-B-only), ONLY recover CM_PROB_FAILED_START (10) or
 *     CM_PROB_FAILED_POST_START (43) with DN_HAS_PROBLEM set — NEVER re-enable a user-disabled
 *     device (CM_PROB_DISABLED = 22, CM_PROB_HARDWARE_DISABLED = 29, CM_PROB_DISABLED_SERVICE = 32)! */
typedef DWORD (WINAPI *PFN_CM_Locate_DevNodeW)(DWORD*, LPCWSTR, ULONG);
typedef DWORD (WINAPI *PFN_CM_Get_DevNode_Status)(ULONG*, ULONG*, DWORD, ULONG);
typedef DWORD (WINAPI *PFN_CM_Disable_DevNode)(DWORD, ULONG);
typedef DWORD (WINAPI *PFN_CM_Enable_DevNode)(DWORD, ULONG);

#define NP05J_DN_HAS_PROBLEM             0x00000400UL
#define NP05J_CM_PROB_FAILED_START       0x0000000AUL /* 10 */
#define NP05J_CM_PROB_DISABLED           0x00000016UL /* 22 */
#define NP05J_CM_PROB_HARDWARE_DISABLED  0x0000001DUL /* 29 */
#define NP05J_CM_PROB_FAILED_POST_START  0x0000002BUL /* 43 */

static BOOL RecoverDevNodeIfProblem(LPCWSTR instanceId, BOOL allowCode10, DWORD waitMs, DWORD* outProb)
{
    if (outProb) *outProb = 0;
    HMODULE hCfg = LoadLibraryW(L"cfgmgr32.dll");
    if (!hCfg) return FALSE;

    BOOL recovered = FALSE;
    PFN_CM_Locate_DevNodeW    pLocate  = (PFN_CM_Locate_DevNodeW)GetProcAddress(hCfg, "CM_Locate_DevNodeW");
    PFN_CM_Get_DevNode_Status pStatus  = (PFN_CM_Get_DevNode_Status)GetProcAddress(hCfg, "CM_Get_DevNode_Status");
    PFN_CM_Disable_DevNode    pDisable = (PFN_CM_Disable_DevNode)GetProcAddress(hCfg, "CM_Disable_DevNode");
    PFN_CM_Enable_DevNode     pEnable  = (PFN_CM_Enable_DevNode)GetProcAddress(hCfg, "CM_Enable_DevNode");
    if (pLocate && pStatus && pDisable && pEnable) {
        DWORD devInst = 0;
        if (pLocate(&devInst, instanceId, 0) == 0 && devInst != 0) {
            ULONG dnStatus = 0, prob = 0;
            if (pStatus(&dnStatus, &prob, devInst, 0) == 0 &&
                (dnStatus & NP05J_DN_HAS_PROBLEM) != 0 &&
                prob != NP05J_CM_PROB_DISABLED &&
                prob != NP05J_CM_PROB_HARDWARE_DISABLED &&
                ((allowCode10 && prob == NP05J_CM_PROB_FAILED_START) || prob == NP05J_CM_PROB_FAILED_POST_START)) {
                if (outProb) *outProb = prob;
                if (pDisable(devInst, 0) == 0) {
                    if (gStopEvent) (void)WaitForSingleObject(gStopEvent, waitMs);
                    else Sleep(waitMs);
                    (void)pEnable(devInst, 0);
                    recovered = TRUE;
                }
            }
        }
    }
    FreeLibrary(hCfg);
    return recovered;
}

static void EnsureIddDisplayStartedOnce(void)
{
    if (gStopEvent) {
        if (WaitForSingleObject(gStopEvent, 3000) == WAIT_OBJECT_0) return;
    } else {
        Sleep(3000);
    }
    if (gStopping) return;

    WCHAR nativeGpuKey[256];
    if (Np05jGpuFindKey(nativeGpuKey, 256) && ReadDaemonReg(L"RecoverLegacyIddDisplay", 0) == 0) {
        return;
    }
    (void)RecoverDevNodeIfProblem(L"ACPI\\NUBI0506\\0", TRUE, 400, NULL);
}

static void WriteDaemonLog(LPCSTR msg);
static void WriteDaemonLogDec(LPCSTR prefix, DWORD val);

static void EnsureUcmUcsiHealthyOnce(void)
{
    static volatile LONG sUcsiChecked = 0;
    if (InterlockedCompareExchange(&sUcsiChecked, 1, 0) != 0) return;
    if (!ReadDaemonReg(L"UcmUcsiAutoRecover", 1)) return;
    if (Np05jRegGetRuntimeDw(L"UcsiRecoveredThisBoot", 0) != 0) return;

    DWORD prob = 0;
    if (RecoverDevNodeIfProblem(L"ACPI\\USBC000\\0", FALSE, 600, &prob)) {
        Np05jRegSetRuntimeDw(L"UcsiRecoveredThisBoot", 1U);
        WriteDaemonLogDec("UCSI_RECOVER_DONE prob=", prob);
    }
}

/* TB522FU-inspired AbandonedBatteryCount=1 Self-Healing:
 * Wait 20s after boot, then check every 60s (max 2 attempts/boot).
 * If GetSystemPowerStatus reports BatteryFlag==128 (no system battery) or BatteryLifePercent==255
 * while ADSP is confirmed alive via Np05jThermalPerf or Np05jChargeBypass, restart ACPI\QCOM0F2A\0. */
static void CheckAndHealAbandonedBattery(void)
{
    static volatile LONG sAttempts = 0;
    if (sAttempts >= 2) return;
    DWORD regAttempts = Np05jRegGetRuntimeDw(L"BattHealAttempts", 0U);
    if (regAttempts >= 2U) {
        sAttempts = (LONG)regAttempts;
        return;
    }

    SYSTEM_POWER_STATUS sps = {};
    if (!GetSystemPowerStatus(&sps)) return;
    DWORD packedFlag = (DWORD)sps.BatteryFlag | ((DWORD)sps.BatteryLifePercent << 8);
    (void)Np05jRegSetRuntimeDw(L"BattLastPowerFlag", packedFlag);
    if (sps.BatteryFlag != 128 && sps.BatteryLifePercent != 255) return;

    /* Confirm ADSP/PMIC stack is responding before restarting battery miniclass */
    BOOL adspLive = FALSE;
    NP05J_ADAPTIVE_STATUS adap = {};
    NP05J_CHARGE_STATE chg = {};
    if (SendDevIoctl(NP05J_THERM_WIN32_PATH, IOCTL_NP05J_GET_ADAPTIVE_STATUS, NULL, 0, &adap, sizeof(adap))) {
        adspLive = TRUE;
    } else if (SendDevIoctl(NP05J_CHG_WIN32_PATH, IOCTL_NP05J_CHARGE_GET_STATE, NULL, 0, &chg, sizeof(chg))) {
        adspLive = TRUE;
    }
    if (!adspLive) {
        WriteDaemonLogDec("BATT_HEAL_SKIP_NO_ADSP flag=", packedFlag);
        return;
    }

    DWORD nextAttempt = regAttempts + 1U;
    sAttempts = (LONG)nextAttempt;
    (void)Np05jRegSetRuntimeDw(L"BattHealAttempts", nextAttempt);
    (void)Np05jRegSetRuntimeDw(L"BattLastHealTick", GetTickCount());
    WriteDaemonLogDec("BATT_HEAL_RESTART attempt=", nextAttempt);

    WCHAR cmd[] = L"pnputil.exe /restart-device \"ACPI\\QCOM0F2A\\0\"";
    STARTUPINFOW si = {};
    PROCESS_INFORMATION pi = {};
    si.cb = sizeof(si);
    if (CreateProcessW(L"C:\\Windows\\System32\\pnputil.exe", cmd, NULL, NULL, FALSE,
            CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 10000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

static DWORD WINAPI BatteryHealThread(LPVOID)
{
    if (gStopEvent) {
        if (WaitForSingleObject(gStopEvent, 20000) == WAIT_OBJECT_0) return 0;
    } else {
        Sleep(20000);
    }
    while (!gStopping) {
        CheckAndHealAbandonedBattery();
        if (Np05jRegGetRuntimeDw(L"BattHealAttempts", 0U) >= 2U) break;
        if (gStopEvent) {
            if (WaitForSingleObject(gStopEvent, 60000) == WAIT_OBJECT_0) break;
        } else {
            Sleep(60000);
        }
    }
    return 0;
}

/* Overlapped IOCTL helper that wakes immediately on gStopEvent OR PnP QueryRemove via CancelIoEx */
static BOOL OverlappedIoctlWaitStop(HANDLE h, HANDLE hExtraAbort, DWORD ioctl, PVOID inBuf, DWORD inSz, PVOID outBuf, DWORD outSz, DWORD* outRet)
{
    HANDLE hIoEv = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!hIoEv) return FALSE;

    OVERLAPPED ov = {};
    ov.hEvent = hIoEv;
    DWORD ret = 0;
    BOOL ok = DeviceIoControl(h, ioctl, inBuf, inSz, outBuf, outSz, &ret, &ov);
    if (!ok) {
        if (GetLastError() == ERROR_IO_PENDING) {
            HANDLE waits[3];
            DWORD nWaits = 0;
            if (gStopEvent)  waits[nWaits++] = gStopEvent;
            if (hExtraAbort) waits[nWaits++] = hExtraAbort;
            DWORD ioIdx = nWaits;
            waits[nWaits++] = hIoEv;
            DWORD wr = WaitForMultipleObjects(nWaits, waits, FALSE, INFINITE);
            if (wr != (WAIT_OBJECT_0 + ioIdx)) {
                CancelIoEx(h, &ov);
                GetOverlappedResult(h, &ov, &ret, TRUE);
                ok = FALSE;
            } else {
                ok = GetOverlappedResult(h, &ov, &ret, TRUE);
            }
        }
    }
    CloseHandle(hIoEv);
    if (outRet) *outRet = ret;
    return ok;
}

/* Thread 1: Zero-CPU Overlapped Inverted-Call Game Switch & Hall Cover Listener
 * Supports DBT_DEVICEQUERYREMOVE so PnP disable/update of ACPI\NUBI0504 has ZERO Kernel-PnP #225! */
static DWORD WINAPI ButtonEventThread(LPVOID)
{
    while (!gStopping) {
        if (gBtnRemoveEvent) ResetEvent(gBtnRemoveEvent);
        HANDLE h = CreateFileW(NP05J_BTN_WIN32_PATH, GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED, NULL);
        if (h == INVALID_HANDLE_VALUE) {
            if (gStopEvent) WaitForSingleObject(gStopEvent, 2000);
            else Sleep(2000);
            continue;
        }

        EnterCriticalSection(&gDevHandleLock);
        gBtnDevHandle = h;
        gBtnDevNotify = RegisterHandlePnP(h);
        if (gBtnClosedEvent) ResetEvent(gBtnClosedEvent);
        LeaveCriticalSection(&gDevHandleLock);

        /* Sync initial switch state on startup */
        NP05J_BUTTONS_HALL_STATE initSt = {};
        DWORD ret = 0;
        if (OverlappedIoctlWaitStop(h, gBtnRemoveEvent, IOCTL_NP05J_GET_BTN_STATE, NULL, 0, &initSt, sizeof(initSt), &ret)) {
            if (initSt.GameSwitchOn) ApplyGameSpaceMode(TRUE);
        }

        while (!gStopping && (!gBtnRemoveEvent || WaitForSingleObject(gBtnRemoveEvent, 0) != WAIT_OBJECT_0)) {
            NP05J_BTN_EVENT ev = {};
            ret = 0;
            if (!OverlappedIoctlWaitStop(h, gBtnRemoveEvent, IOCTL_NP05J_BTN_WAIT_EVENT, NULL, 0, &ev, sizeof(ev), &ret)) {
                break;
            }
            if (ev.EventMask & NP05J_BTN_EVT_GAMESW) {
                ApplyGameSpaceMode(ev.State.GameSwitchOn != 0);
            }
            if (ev.EventMask & NP05J_BTN_EVT_POWER_LONG) {
                WriteDaemonLog("BTN_POWER_LONG_RX\r\n");
                if (ReadDaemonReg(L"PowerLongSlideToShutdown", 1)) {
                    LaunchSlideToShutDown();
                }
            }
        }

        EnterCriticalSection(&gDevHandleLock);
        HDEVNOTIFY notifyToClose = gBtnDevNotify;
        gBtnDevNotify = NULL;
        gBtnDevHandle = INVALID_HANDLE_VALUE;
        LeaveCriticalSection(&gDevHandleLock);
        UnregisterHandlePnP(notifyToClose);
        CloseHandle(h);
        if (gBtnClosedEvent) SetEvent(gBtnClosedEvent);

        if (gStopping) break;
        DWORD reopenWait = (gBtnRemoveEvent && WaitForSingleObject(gBtnRemoveEvent, 0) == WAIT_OBJECT_0) ? 2500U : 500U;
        if (gStopEvent) WaitForSingleObject(gStopEvent, reopenWait);
        else Sleep(reopenWait);
    }
    return 0;
}

/* Thread 2: Auto-Sync Windows Display Orientation -> Synaptics TCM DC 0xC8 (dynamic user32.dll!) */
typedef BOOL (WINAPI *PFN_EnumDisplaySettingsW)(LPCWSTR, DWORD, DEVMODEW*);

static DWORD WINAPI OrientationSyncThread(LPVOID)
{
    HMODULE hUser32 = LoadLibraryW(L"user32.dll");
    PFN_EnumDisplaySettingsW pEnumDisp = hUser32
        ? (PFN_EnumDisplaySettingsW)GetProcAddress(hUser32, "EnumDisplaySettingsW")
        : NULL;
    if (!pEnumDisp) {
        if (hUser32) FreeLibrary(hUser32);
        return 0;
    }

    DWORD lastOrient = 0xFFFFFFFFU;
    while (!gStopping) {
        /* Modern Standby / Screen Off: sleep infinitely until display wakes (0 DRIPS CPU wakes!) */
        if (InterlockedCompareExchange(&gDisplayOn, 1, 1) == 0) {
            if (gStopEvent && gDisplayWakeEvent) {
                HANDLE waits[2] = { gStopEvent, gDisplayWakeEvent };
                WaitForMultipleObjects(2, waits, FALSE, INFINITE);
            } else if (gStopEvent) {
                WaitForSingleObject(gStopEvent, 1500);
            } else {
                Sleep(1500);
            }
            continue;
        }

        DEVMODEW dm = {};
        dm.dmSize = sizeof(dm);
        if (pEnumDisp(NULL, ENUM_CURRENT_SETTINGS, &dm)) {
            DWORD orient = dm.dmDisplayOrientation & 3U;
            if (orient != lastOrient) {
                EnterCriticalSection(&gTouchCfgLock);
                NP05J_TOUCH_CFG tc = {};
                if (SendDevIoctl(NP05J_TOUCH_WIN32_PATH, IOCTL_NP05J_TOUCH_GET_CFG, NULL, 0, &tc, sizeof(tc))) {
                    tc.DisplayRotation = orient;
                    if (SendDevIoctl(NP05J_TOUCH_WIN32_PATH, IOCTL_NP05J_TOUCH_SET_CFG, &tc, sizeof(tc), NULL, 0)) {
                        lastOrient = orient;
                    }
                }
                LeaveCriticalSection(&gTouchCfgLock);
            }
        }
        /* Active screen: fast 150 ms sync so Touch IC DC 0xC8 tracks rotation immediately */
        if (gStopEvent) WaitForSingleObject(gStopEvent, 150);
        else Sleep(150);
    }
    FreeLibrary(hUser32);
    return 0;
}

/* Thread 3: WASAPI Loopback 4D Stereo Audio-to-Haptics Engine (dynamic ole32.dll!) */
typedef HRESULT (WINAPI *PFN_CoInitializeEx)(LPVOID, DWORD);
typedef HRESULT (WINAPI *PFN_CoCreateInstance)(REFCLSID, LPUNKNOWN, DWORD, REFIID, LPVOID*);
typedef void    (WINAPI *PFN_CoTaskMemFree)(LPVOID);
typedef void    (WINAPI *PFN_CoUninitialize)(void);

static DWORD WINAPI Haptics4DThread(LPVOID)
{
    HMODULE hOle32 = LoadLibraryW(L"ole32.dll");
    if (!hOle32) return 0;
    PFN_CoInitializeEx   pCoInit   = (PFN_CoInitializeEx)GetProcAddress(hOle32, "CoInitializeEx");
    PFN_CoCreateInstance pCoCreate = (PFN_CoCreateInstance)GetProcAddress(hOle32, "CoCreateInstance");
    PFN_CoTaskMemFree    pCoFree   = (PFN_CoTaskMemFree)GetProcAddress(hOle32, "CoTaskMemFree");
    PFN_CoUninitialize   pCoUninit = (PFN_CoUninitialize)GetProcAddress(hOle32, "CoUninitialize");
    if (!pCoInit || !pCoCreate || !pCoFree || !pCoUninit) {
        FreeLibrary(hOle32);
        return 0;
    }

    HRESULT hrCo = pCoInit(NULL, COINIT_MULTITHREADED);

    while (!gStopping) {
        if (!gGameSpaceActive) {
            if (gStopEvent && gGameSpaceEvent) {
                HANDLE waits[2] = { gStopEvent, gGameSpaceEvent };
                WaitForMultipleObjects(2, waits, FALSE, INFINITE);
            } else {
                Sleep(300);
            }
            continue;
        }
        if (!ReadDaemonReg(L"Haptics4DEnable", 0)) {
            if (gStopEvent) WaitForSingleObject(gStopEvent, 2000);
            else Sleep(2000);
            continue;
        }

        IMMDeviceEnumerator* pEnum = NULL;
        IMMDevice* pDev = NULL;
        IAudioClient* pClient = NULL;
        IAudioCaptureClient* pCap = NULL;
        WAVEFORMATEX* pFmt = NULL;

        if (FAILED(pCoCreate(CLSID_MMDeviceEnumerator_Loc, NULL, CLSCTX_ALL, IID_IMMDeviceEnumerator_Loc, (void**)&pEnum)) || !pEnum) {
            if (gStopEvent) WaitForSingleObject(gStopEvent, 1000);
            else Sleep(1000);
            continue;
        }
        if (SUCCEEDED(pEnum->GetDefaultAudioEndpoint(eRender, eConsole, &pDev)) && pDev &&
            SUCCEEDED(pDev->Activate(IID_IAudioClient_Loc, CLSCTX_ALL, NULL, (void**)&pClient)) && pClient &&
            SUCCEEDED(pClient->GetMixFormat(&pFmt)) && pFmt &&
            SUCCEEDED(pClient->Initialize(AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_LOOPBACK, 500000, 0, pFmt, NULL)) &&
            SUCCEEDED(pClient->GetService(IID_IAudioCaptureClient_Loc, (void**)&pCap)) && pCap &&
            SUCCEEDED(pClient->Start())) {

            if (gHapRemoveEvent) ResetEvent(gHapRemoveEvent);
            HANDLE hHap = CreateFileW(NP05J_HAP_WIN32_PATH, GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hHap != INVALID_HANDLE_VALUE) {
                DWORD stopRet = 0;
                (void)DeviceIoControl(hHap, IOCTL_NP05J_HAPTIC_STOP, NULL, 0, NULL, 0, &stopRet, NULL);
                EnterCriticalSection(&gDevHandleLock);
                gHapDevHandle = hHap;
                gHapDevNotify = RegisterHandlePnP(hHap);
                if (gHapClosedEvent) ResetEvent(gHapClosedEvent);
                LeaveCriticalSection(&gDevHandleLock);
            }
            float lpL = 0.0f, lpR = 0.0f;
            const float alpha = 0.03f; /* ~140 Hz single-pole low-pass bass extractor @ 48 kHz */

            DWORD hapEnabled = 1, lastRegTick = GetTickCount();
            while (!gStopping && gGameSpaceActive && hapEnabled) {
                if (gHapRemoveEvent && hHap != INVALID_HANDLE_VALUE &&
                    WaitForSingleObject(gHapRemoveEvent, 0) == WAIT_OBJECT_0) {
                    EnterCriticalSection(&gDevHandleLock);
                    HDEVNOTIFY nToClose = gHapDevNotify;
                    gHapDevNotify = NULL;
                    gHapDevHandle = INVALID_HANDLE_VALUE;
                    LeaveCriticalSection(&gDevHandleLock);
                    UnregisterHandlePnP(nToClose);
                    CloseHandle(hHap);
                    hHap = INVALID_HANDLE_VALUE;
                    if (gHapClosedEvent) SetEvent(gHapClosedEvent);
                    break;
                }
                if (gStopEvent) {
                    HANDLE waits[2] = { gStopEvent, gHapRemoveEvent ? gHapRemoveEvent : gStopEvent };
                    DWORD nw = gHapRemoveEvent ? 2U : 1U;
                    DWORD wr = WaitForMultipleObjects(nw, waits, FALSE, 25);
                    if (wr == WAIT_OBJECT_0) break;
                } else {
                    Sleep(25);
                }
                if ((GetTickCount() - lastRegTick) >= 1000U) {
                    lastRegTick = GetTickCount();
                    hapEnabled = ReadDaemonReg(L"Haptics4DEnable", 0);
                }
                UINT32 pktLen = 0;
                float peakL = 0.0f, peakR = 0.0f;
                while (SUCCEEDED(pCap->GetNextPacketSize(&pktLen)) && pktLen > 0) {
                    BYTE* data = NULL;
                    UINT32 frames = 0;
                    DWORD flags = 0;
                    if (FAILED(pCap->GetBuffer(&data, &frames, &flags, NULL, NULL))) break;
                    if ((flags & AUDCLNT_BUFFERFLAGS_SILENT) == 0 && data && pFmt->nChannels >= 2 && pFmt->wBitsPerSample == 32) {
                        const float* f = (const float*)data;
                        UINT32 ch = pFmt->nChannels;
                        for (UINT32 i = 0; i < frames; i++) {
                            lpL += alpha * (f[i * ch + 0] - lpL);
                            lpR += alpha * (f[i * ch + 1] - lpR);
                            float aL = lpL < 0.0f ? -lpL : lpL;
                            float aR = lpR < 0.0f ? -lpR : lpR;
                            if (aL > peakL) peakL = aL;
                            if (aR > peakR) peakR = aR;
                        }
                    }
                    pCap->ReleaseBuffer(frames);
                }

                if (hHap != INVALID_HANDLE_VALUE && (peakL > 0.12f || peakR > 0.12f)) {
                    int lvlL = (int)(peakL * 420.0f); if (lvlL > 255) lvlL = 255; if (lvlL < 0) lvlL = 0;
                    int lvlR = (int)(peakR * 420.0f); if (lvlR > 255) lvlR = 255; if (lvlR < 0) lvlR = 0;
                    NP05J_HAPTIC_RTP_REQ rt = { (UCHAR)lvlL, (UCHAR)lvlR, 35U };
                    DWORD ret = 0;
                    DeviceIoControl(hHap, IOCTL_NP05J_HAPTIC_PLAY_RTP, &rt, sizeof(rt), NULL, 0, &ret, NULL);
                }
            }
            if (hHap != INVALID_HANDLE_VALUE) {
                DWORD stopRet = 0;
                (void)DeviceIoControl(hHap, IOCTL_NP05J_HAPTIC_STOP, NULL, 0, NULL, 0, &stopRet, NULL);
                EnterCriticalSection(&gDevHandleLock);
                HDEVNOTIFY nToClose = gHapDevNotify;
                gHapDevNotify = NULL;
                gHapDevHandle = INVALID_HANDLE_VALUE;
                LeaveCriticalSection(&gDevHandleLock);
                UnregisterHandlePnP(nToClose);
                CloseHandle(hHap);
                if (gHapClosedEvent) SetEvent(gHapClosedEvent);
            }
            pClient->Stop();
        }

        if (pFmt)    pCoFree(pFmt);
        if (pCap)    pCap->Release();
        if (pClient) pClient->Release();
        if (pDev)    pDev->Release();
        if (pEnum)   pEnum->Release();
        if (gStopping) break;
        if (gStopEvent) WaitForSingleObject(gStopEvent, 500);
        else Sleep(500);
    }

    if (SUCCEEDED(hrCo)) pCoUninit();
    FreeLibrary(hOle32);
    return 0;
}

/* ---------------- Thread 4: Production GPU power policy + auto-rollback ---------------- */
typedef HANDLE NP05J_EVT_HANDLE;
typedef NP05J_EVT_HANDLE (WINAPI *PFN_EvtQuery)(NP05J_EVT_HANDLE, LPCWSTR, LPCWSTR, DWORD);
typedef BOOL (WINAPI *PFN_EvtNext)(NP05J_EVT_HANDLE, DWORD, NP05J_EVT_HANDLE*, DWORD, DWORD, PDWORD);
typedef BOOL (WINAPI *PFN_EvtRender)(NP05J_EVT_HANDLE, NP05J_EVT_HANDLE, DWORD, DWORD, PVOID, PDWORD, PDWORD);
typedef BOOL (WINAPI *PFN_EvtClose)(NP05J_EVT_HANDLE);

static void AppendW(WCHAR* d, size_t cch, LPCWSTR s) { Np05jWcsCat(d, cch, s); }

static void AppendDec(WCHAR* d, size_t cch, DWORD v, int width)
{
    WCHAR tmp[12]; int n = 0;
    do { tmp[n++] = (WCHAR)(L'0' + (v % 10)); v /= 10; } while (v && n < 11);
    while (n < width && n < 11) tmp[n++] = L'0';
    WCHAR out[12]; int k = 0;
    while (n > 0) out[k++] = tmp[--n];
    out[k] = L'\0';
    AppendW(d, cch, out);
}

static void AppendU64(WCHAR* d, size_t cch, ULONGLONG v)
{
    WCHAR tmp[24]; int n = 0;
    do { tmp[n++] = (WCHAR)(L'0' + (v % 10ULL)); v /= 10ULL; } while (v && n < 22);
    WCHAR out[24]; int k = 0;
    while (n > 0) out[k++] = tmp[--n];
    out[k] = L'\0';
    AppendW(d, cch, out);
}

/* Filter WER-SystemErrorReporting/1001 strictly to GPU-related BugChecks (0x116/0x117/0x119/0x141/qcdxkm)
 * so unrelated kernel BSODs NEVER falsely trigger GPU power tier rollbacks! */
static BOOL IsEventGpuFault(PFN_EvtRender pRender, NP05J_EVT_HANDLE ev)
{
    if (!pRender || !ev) return TRUE;
    WCHAR xml[4096];
    DWORD used = 0, propCnt = 0;
    if (!pRender(NULL, ev, 1U /* EvtRenderEventXml */, sizeof(xml) - sizeof(WCHAR), xml, &used, &propCnt) || used < sizeof(WCHAR)) {
        return FALSE;
    }
    xml[used / sizeof(WCHAR)] = L'\0';
    /* Display/4101 is always a GPU TDR */
    if (Np05jWcsContainsI(xml, L"Name='Display'") || Np05jWcsContainsI(xml, L"Name=\"Display\"")) {
        return TRUE;
    }
    /* WER/1001: require explicit GPU BugCheck code or qcdxkm driver mention */
    if (Np05jWcsContainsI(xml, L"0x00000116") || Np05jWcsContainsI(xml, L"0x00000117") ||
        Np05jWcsContainsI(xml, L"0x00000119") || Np05jWcsContainsI(xml, L"0x00000141") ||
        Np05jWcsContainsI(xml, L"0x116") || Np05jWcsContainsI(xml, L"0x119") ||
        Np05jWcsContainsI(xml, L"0x141") || Np05jWcsContainsI(xml, L"qcdxkm")) {
        return TRUE;
    }
    return FALSE;
}

/* Counts genuine GPU faults logged in the System channel AFTER SinceRecId (monotonic, RTC-jump immune)
 * or fallback SinceFt (FILETIME, UTC) when RecId watermark is not yet recorded. */
static DWORD CountGpuFaultEvents(ULONGLONG sinceRecId, ULONGLONG sinceFt, BOOL includeBootFaults)
{
    HMODULE h = LoadLibraryW(L"wevtapi.dll");
    if (!h) return 0;
    PFN_EvtQuery  pQuery  = (PFN_EvtQuery)GetProcAddress(h, "EvtQuery");
    PFN_EvtNext   pNext   = (PFN_EvtNext)GetProcAddress(h, "EvtNext");
    PFN_EvtRender pRender = (PFN_EvtRender)GetProcAddress(h, "EvtRender");
    PFN_EvtClose  pClose  = (PFN_EvtClose)GetProcAddress(h, "EvtClose");
    DWORD total = 0;
    if (pQuery && pNext && pClose) {
        WCHAR q[640] = {};
        BOOL queryReady = FALSE;
        AppendW(q, 640, L"*[System[(");
        AppendW(q, 640, L"(Provider[@Name='Display'] and EventID=4101)");
        if (includeBootFaults) {
            AppendW(q, 640, L" or (Provider[@Name='Microsoft-Windows-WER-SystemErrorReporting'] and EventID=1001)");
        }
        if (sinceRecId > 0ULL) {
            AppendW(q, 640, L") and EventRecordID>");
            AppendU64(q, 640, sinceRecId);
            AppendW(q, 640, L"]]");
            queryReady = TRUE;
        } else {
            FILETIME ft; SYSTEMTIME st;
            ft.dwLowDateTime = (DWORD)sinceFt; ft.dwHighDateTime = (DWORD)(sinceFt >> 32);
            if (FileTimeToSystemTime(&ft, &st)) {
                WCHAR ts[40] = {};
                AppendDec(ts, 40, st.wYear, 4);  AppendW(ts, 40, L"-");
                AppendDec(ts, 40, st.wMonth, 2); AppendW(ts, 40, L"-");
                AppendDec(ts, 40, st.wDay, 2);   AppendW(ts, 40, L"T");
                AppendDec(ts, 40, st.wHour, 2);  AppendW(ts, 40, L":");
                AppendDec(ts, 40, st.wMinute, 2);AppendW(ts, 40, L":");
                AppendDec(ts, 40, st.wSecond, 2);AppendW(ts, 40, L".000Z");
                AppendW(q, 640, L") and TimeCreated[@SystemTime>='");
                AppendW(q, 640, ts);
                AppendW(q, 640, L"']]]");
                queryReady = TRUE;
            }
        }
        if (queryReady) {
            NP05J_EVT_HANDLE rs = pQuery(NULL, L"System", q, 0x1 /* EvtQueryChannelPath */);
            if (rs) {
                NP05J_EVT_HANDLE evs[16];
                DWORD got = 0;
                while (pNext(rs, 16, evs, 2000, 0, &got) && got > 0) {
                    for (DWORD i = 0; i < got; i++) {
                        if (IsEventGpuFault(pRender, evs[i])) {
                            total++;
                        }
                        pClose(evs[i]);
                    }
                    got = 0;
                    if (total > 64) break;
                }
                pClose(rs);
            }
        }
    }
    FreeLibrary(h);
    return total;
}

static void WriteDaemonLog(LPCSTR msg);
static void WriteDaemonLogDec(LPCSTR prefix, DWORD val);

static void EnforceGpuPolicyOnce(void)
{
    EnterCriticalSection(&gPolicyLock);
    DWORD requested   = ReadDaemonReg(L"GpuPowerTier", NP05J_GPU_TIER_DEFAULT);
    DWORD maxSafe     = ReadDaemonReg(L"GpuTierMaxSafe", NP05J_GPU_TIER_MAX);
    DWORD applied     = ReadDaemonReg(L"GpuTierApplied", 0xFFFFFFFFU);
    DWORD preset      = ReadDaemonReg(L"GpuDcvsPreset", NP05J_GPU_PRESET_DEFAULT);
    DWORD enforceDcvs = ReadDaemonReg(L"EnforceDcvsRegistry", 0); /* Default 0: preserve qcdx8480 v122 Tier B1 DCVS! */
    DWORD autoRb      = ReadDaemonReg(L"GpuAutoRollback", 1);
    DWORD custom      = ReadDaemonReg(L"GpuPolicyCustom", 0);
    ULONGLONG appliedFt    = Np05jRegGetQw(NP05J_DAEMON_PARAMS_KEY, L"GpuTierAppliedTime");
    ULONGLONG appliedRecId = Np05jRegGetQw(NP05J_DAEMON_PARAMS_KEY, L"GpuTierAppliedRecId");
    DWORD pendingReboot    = Np05jRegGetRuntimeDw(L"PendingReboot", 0);
    DWORD rolledBackBoot   = Np05jRegGetRuntimeDw(L"RolledBackThisBoot", 0);
    if (requested > NP05J_GPU_TIER_MAX) requested = NP05J_GPU_TIER_DEFAULT;
    if (maxSafe > NP05J_GPU_TIER_MAX) maxSafe = NP05J_GPU_TIER_MAX;
    if (preset > 3U) preset = NP05J_GPU_PRESET_DEFAULT;

    /* Only auto-rollback when the configured power tier is ACTUALLY active in this boot
     * (volatile PendingReboot == 0) and at most ONCE per boot (RolledBackThisBoot == 0),
     * using monotonic EventRecordID watermark + GPU-only WER filter. */
    if (autoRb && pendingReboot == 0 && rolledBackBoot == 0 && (appliedRecId != 0 || appliedFt != 0) &&
        (custom != 0 || (applied != 0xFFFFFFFFU && applied > NP05J_GPU_TIER_SAFE))) {
        DWORD faults = CountGpuFaultEvents(appliedRecId, appliedFt, TRUE);
        if (faults > 0) {
            DWORD newMax = NP05J_GPU_TIER_SAFE;
            if (custom != 0) {
                Np05jRegSetDw(NP05J_DAEMON_PARAMS_KEY, L"GpuPolicyCustom", 0);
                custom = 0;
                newMax = (applied != 0xFFFFFFFFU && applied > NP05J_GPU_TIER_SAFE && applied <= NP05J_GPU_TIER_MAX)
                    ? (applied - 1U) : NP05J_GPU_TIER_ICG;
            } else {
                newMax = (applied > NP05J_GPU_TIER_SAFE) ? (applied - 1U) : NP05J_GPU_TIER_SAFE;
            }
            if (newMax < maxSafe) maxSafe = newMax;
            Np05jRegSetDw(NP05J_DAEMON_PARAMS_KEY, L"GpuTierMaxSafe", maxSafe);
            Np05jRegSetDw(NP05J_DAEMON_PARAMS_KEY, L"GpuRollbackCount",
                ReadDaemonReg(L"GpuRollbackCount", 0) + 1U);
            Np05jRegSetDw(NP05J_DAEMON_PARAMS_KEY, L"GpuLastRollbackFaults", faults);
            Np05jRegSetRuntimeDw(L"RolledBackThisBoot", 1U);
            WriteDaemonLogDec("GPU_ROLLBACK faults=", faults);
            WriteDaemonLogDec("GPU_ROLLBACK new_max_tier=", maxSafe);

            DWORD effRb = (requested < maxSafe) ? requested : maxSafe;
            BOOL rbOk = enforceDcvs ? Np05jGpuApplyPolicy(effRb, preset) : Np05jGpuApplyPowerOnly(effRb);
            if (rbOk) {
                Np05jGpuRecordApplied(effRb, TRUE);
                WriteDaemonLogDec("GPU_ROLLBACK applied_tier=", effRb);
            }
            LeaveCriticalSection(&gPolicyLock);
            return;
        }
    }

    /* Respect explicit custom overrides from np05jctl gpu-power icg/sleep/pep until fault/reset */
    if (custom != 0) {
        LeaveCriticalSection(&gPolicyLock);
        return;
    }

    DWORD eff = (requested < maxSafe) ? requested : maxSafe;
    BOOL needsUpdate = enforceDcvs
        ? (eff != applied || !Np05jGpuPolicyMatches(eff, preset))
        : (eff != applied || !Np05jGpuPowerMatches(eff));
    if (needsUpdate) {
        BOOL pwrChanged = !Np05jGpuPowerMatches(eff);
        BOOL ok = enforceDcvs ? Np05jGpuApplyPolicy(eff, preset) : Np05jGpuApplyPowerOnly(eff);
        if (ok) {
            if (eff != applied || pwrChanged || appliedRecId == 0ULL) {
                Np05jGpuRecordApplied(eff, pwrChanged);
            }
            WriteDaemonLogDec("GPU_POLICY applied_tier=", eff);
        }
    } else if (appliedRecId == 0ULL) {
        ULONGLONG recId = Np05jGetLatestSystemEventRecordId();
        if (recId > 0ULL) {
            Np05jRegSetQw(NP05J_DAEMON_PARAMS_KEY, L"GpuTierAppliedRecId", recId);
        }
    }
    LeaveCriticalSection(&gPolicyLock);
}

static void EnsureCoolPowerSettingsOnce(void);

static DWORD WINAPI GpuPolicyThread(LPVOID)
{
    /* Run Path-B IDD fallback check after 3s (moved out of ButtonEventThread so button listening is instant),
     * then finish waiting ~20s total for Event Log boot faults (WER/1001, Display/4101) & umpo readiness. */
    EnsureIddDisplayStartedOnce();
    if (gStopEvent) WaitForSingleObject(gStopEvent, 17000);
    else for (int i = 0; i < 17 && !gStopping; i++) Sleep(1000);
    if (!gStopping) {
        EnsureCoolPowerSettingsOnce();
        EnsureUcmUcsiHealthyOnce();
        EnforceGpuPolicyOnce();
    }
    if (gStopEvent) WaitForSingleObject(gStopEvent, 40000);
    else for (int i = 0; i < 40 && !gStopping; i++) Sleep(1000);
    while (!gStopping) {
        EnforceGpuPolicyOnce();
        if (gStopEvent) WaitForSingleObject(gStopEvent, 300000);
        else for (int i = 0; i < 300 && !gStopping; i++) Sleep(1000);
    }
    return 0;
}

typedef DWORD (WINAPI *PFN_PowerGetActiveScheme)(HKEY UserRootPowerKey, GUID** ActivePolicyGuid);
typedef DWORD (WINAPI *PFN_PowerWriteACValueIndex)(HKEY RootPowerKey, const GUID* SchemeGuid,
    const GUID* SubGroupOfPowerSettingsGuid, const GUID* PowerSettingGuid, DWORD AcValueIndex);
typedef DWORD (WINAPI *PFN_PowerWriteDCValueIndex)(HKEY RootPowerKey, const GUID* SchemeGuid,
    const GUID* SubGroupOfPowerSettingsGuid, const GUID* PowerSettingGuid, DWORD DcValueIndex);
typedef DWORD (WINAPI *PFN_PowerSetActiveScheme)(HKEY UserRootPowerKey, const GUID* SchemeGuid);
typedef DWORD (WINAPI *PFN_PowerSetActiveOverlayScheme)(const GUID* OverlaySchemeGuid);

static BOOL RegSetSzValue(LPCWSTR sub, LPCWSTR name, LPCWSTR val)
{
    HKEY hk = NULL;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, sub, 0, NULL, 0, KEY_SET_VALUE, NULL, &hk, NULL) != ERROR_SUCCESS) {
        return FALSE;
    }
    DWORD cch = 0;
    while (val[cch]) cch++;
    LONG rc = RegSetValueExW(hk, name, 0, REG_SZ, (const BYTE*)val, (cch + 1U) * sizeof(WCHAR));
    RegCloseKey(hk);
    return rc == ERROR_SUCCESS;
}

static BOOL RegGetSzValue(LPCWSTR sub, LPCWSTR name, WCHAR* out, DWORD cchOut)
{
    HKEY hk = NULL;
    if (!out || cchOut == 0) return FALSE;
    out[0] = L'\0';
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub, 0, KEY_READ, &hk) != ERROR_SUCCESS) {
        return FALSE;
    }
    DWORD type = 0, cb = (cchOut - 1U) * sizeof(WCHAR);
    LONG rc = RegQueryValueExW(hk, name, NULL, &type, (LPBYTE)out, &cb);
    RegCloseKey(hk);
    if (rc != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ)) {
        out[0] = L'\0';
        return FALSE;
    }
    out[cb / sizeof(WCHAR)] = L'\0';
    return TRUE;
}

static BOOL GuidsEqual(const GUID* a, const GUID* b)
{
    if (!a || !b) return FALSE;
    if (a->Data1 != b->Data1 || a->Data2 != b->Data2 || a->Data3 != b->Data3) return FALSE;
    for (int i = 0; i < 8; i++) {
        if (a->Data4[i] != b->Data4[i]) return FALSE;
    }
    return TRUE;
}

static void EnsureCoolPowerSettingsOnce(void)
{
    static volatile LONG sPowerApplied = 0;
    static volatile LONG sPowerInProgress = 0;
    if (InterlockedCompareExchange(&sPowerApplied, 0, 0) != 0) return;
    if (!ReadDaemonReg(L"CoolPowerSettingsEnable", 1)) return;
    if (InterlockedCompareExchange(&sPowerInProgress, 1, 0) != 0) return;

    /* v2.19 Single-Authority PPM + KEP5 Guard + One-Time Migration:
     *   - Signed PPMSettings-8750Profiles.wd.ppkg is the SOLE authoritative source for
     *     Balanced / Better Battery / Best Performance PPM tuning (no PowerWriteAC/DC clobber!).
     *   - Reads HKLM\SYSTEM\CurrentControlSet\Control\NP05J\Kep5Active (published by qcpep8750):
     *       * Kep5Active == 1: enforce INTSTEERMODE = 6 (Unparked Processors Only), preserve .ppkg parking.
     *       * Kep5Active == 0 (or absent): FAIL-CLOSED to CPMINCORES=100, CPMINCORES1=100,
     *         INTSTEERMODE=4, INTSTEERLOAD=100 across all schemes & overlays.
     *   - Keeps Balanced (381b4222) active so Win11 Power Mode Slider works + Modern Standby buttons.
     *   - One-time PpkgOverlayResetV2 migration clears stale DefaultOverlayAc/DcPowerScheme to
     *     00000000-0000-0000-0000-000000000000 and resets GpuTierMaxSafe=4 (DEEP CxGdsc) past v123 VPU TDRs. */
    DWORD kep5Active = 0U;
    {
        HKEY hkKep = NULL;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\NP05J", 0, KEY_READ, &hkKep) == ERROR_SUCCESS && hkKep) {
            DWORD val = 0U, sz = sizeof(val), type = 0U;
            if (RegQueryValueExW(hkKep, L"Kep5Active", NULL, &type, (LPBYTE)&val, &sz) == ERROR_SUCCESS &&
                type == REG_DWORD && val != 0U) {
                kep5Active = 1U;
            }
            RegCloseKey(hkKep);
        }
    }
    WriteDaemonLogDec("COOL_POWER_KEP5 active=", kep5Active);

    static const GUID kBalancedScheme       = { 0x381b4222, 0xf694, 0x41f0, { 0x96, 0x85, 0xff, 0x5b, 0xb2, 0x60, 0xdf, 0x2e } };
    static const GUID kHighPerfScheme       = { 0x8c5e7fda, 0xe8bf, 0x4a96, { 0x9a, 0x85, 0xa6, 0xe2, 0x3a, 0x8c, 0x63, 0x5c } };
    static const GUID kPowerSavScheme       = { 0xa1841308, 0x3541, 0x4fab, { 0xbc, 0x81, 0xf7, 0x15, 0x56, 0xf2, 0x0b, 0x4a } };
    static const GUID kOverlayBetterBattery = { 0x961cc777, 0x2547, 0x4f9d, { 0x81, 0x74, 0x7d, 0x86, 0x18, 0x1b, 0x8a, 0x7a } };
    static const GUID kOverlayBestPerf      = { 0xded574b5, 0x45a0, 0x4f42, { 0x87, 0x37, 0x46, 0x34, 0x5c, 0x09, 0xc2, 0x38 } };
    static const GUID kOverlayBalancedZero  = { 0x00000000, 0x0000, 0x0000, { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 } };
    static const GUID kSubProc              = { 0x54533251, 0x82be, 0x4824, { 0x96, 0xc1, 0x47, 0xb6, 0x0b, 0x74, 0x0d, 0x00 } };
    static const GUID kSubIntSteer          = { 0x48672f38, 0x7a9a, 0x4bb2, { 0x8b, 0xf8, 0x3d, 0x85, 0xbe, 0x19, 0xde, 0x4e } };
    static const GUID kSubButtons           = { 0x4f971e89, 0xeebd, 0x4455, { 0xa8, 0xde, 0x9e, 0x59, 0x04, 0x0e, 0x73, 0x47 } };
    static const GUID kSubSleep             = { 0x238c9fa8, 0x0aad, 0x41ed, { 0x83, 0xf4, 0x97, 0xbe, 0x24, 0x2c, 0x8f, 0x20 } };

    static const GUID kCpMinCores           = { 0x0cc5b647, 0xc1df, 0x4637, { 0x89, 0x1a, 0xde, 0xc3, 0x5c, 0x31, 0x85, 0x83 } };
    static const GUID kCpMinCores1          = { 0x0cc5b647, 0xc1df, 0x4637, { 0x89, 0x1a, 0xde, 0xc3, 0x5c, 0x31, 0x85, 0x84 } };
    static const GUID kIntSteerMode         = { 0x2bfc24f9, 0x5ea2, 0x4801, { 0x82, 0x13, 0x3d, 0xba, 0xe0, 0x1a, 0xa3, 0x9d } };
    static const GUID kIntSteerLoad         = { 0x73cde64d, 0xd720, 0x4bb2, { 0xa8, 0x60, 0xc7, 0x55, 0xaf, 0xe7, 0x7e, 0xf2 } };
    static const GUID kPButtonAction        = { 0x7648efa3, 0xdd9c, 0x4e3e, { 0xb5, 0x66, 0x50, 0xf9, 0x29, 0x38, 0x62, 0x80 } };
    static const GUID kSButtonAction        = { 0x96996bc0, 0xad50, 0x47ec, { 0x92, 0x3b, 0x6f, 0x41, 0x87, 0x4d, 0xd9, 0xeb } };
    static const GUID kLidAction            = { 0x5ca83367, 0x6e45, 0x459f, { 0xa2, 0x7b, 0x47, 0x6b, 0x1d, 0x01, 0xc9, 0x36 } };
    static const GUID kHiberIdle            = { 0x9d7815a6, 0x7ee4, 0x497e, { 0x88, 0x88, 0x51, 0x5a, 0x05, 0xf0, 0x23, 0x64 } };

    /* Fail-closed Gunyah EL2 vgic_list_irq guards when Kep5Active == 0 (old/rescue UEFI) */
    struct {
        const GUID* SubGroup;
        const GUID* Setting;
        DWORD Val;
    } static const kVgicGuardSettings[4] = {
        { &kSubProc,     &kCpMinCores,   100U },
        { &kSubProc,     &kCpMinCores1,  100U },
        { &kSubIntSteer, &kIntSteerMode,   4U },
        { &kSubIntSteer, &kIntSteerLoad, 100U },
    };

    /* Modern Standby Sleep button + S4 Hibernate-off settings applied across ALL schemes */
    struct {
        const GUID* SubGroup;
        const GUID* Setting;
        DWORD Val;
    } static const kSleepBtnSettings[4] = {
        { &kSubButtons, &kPButtonAction, 1U }, /* 1 = Sleep */
        { &kSubButtons, &kSButtonAction, 1U }, /* 1 = Sleep */
        { &kSubButtons, &kLidAction,     1U }, /* 1 = Sleep */
        { &kSubSleep,   &kHiberIdle,     0U }, /* 0 = Disable broken S4 hibernate idle */
    };

    HMODULE hPowr = LoadLibraryW(L"powrprof.dll");
    if (!hPowr) {
        WriteDaemonLogDec("COOL_POWER_FAIL err=", GetLastError());
        InterlockedExchange(&sPowerInProgress, 0);
        return;
    }

    PFN_PowerGetActiveScheme        pGetActive    = (PFN_PowerGetActiveScheme)GetProcAddress(hPowr, "PowerGetActiveScheme");
    PFN_PowerWriteACValueIndex      pWriteAC      = (PFN_PowerWriteACValueIndex)GetProcAddress(hPowr, "PowerWriteACValueIndex");
    PFN_PowerWriteDCValueIndex      pWriteDC      = (PFN_PowerWriteDCValueIndex)GetProcAddress(hPowr, "PowerWriteDCValueIndex");
    PFN_PowerSetActiveScheme        pSetActive    = (PFN_PowerSetActiveScheme)GetProcAddress(hPowr, "PowerSetActiveScheme");
    PFN_PowerSetActiveOverlayScheme pSetOverlay   = (PFN_PowerSetActiveOverlayScheme)GetProcAddress(hPowr, "PowerSetActiveOverlayScheme");
    if (!pGetActive || !pWriteAC || !pWriteDC || !pSetActive) {
        WriteDaemonLogDec("COOL_POWER_FAIL err=", ERROR_PROC_NOT_FOUND);
        FreeLibrary(hPowr);
        InterlockedExchange(&sPowerInProgress, 0);
        return;
    }

    /* One-time migration (PpkgOverlayResetV2):
     *   1. Reset stale DefaultOverlayAcPowerScheme / DefaultOverlayDcPowerScheme -> 00000000-...
     *      (and clear stale legacy ActiveOverlayAc/DcPowerScheme if pinned to old ppkg GUIDs).
     *   2. Reset GpuTierMaxSafe -> 4 (DEEP CxGdsc) once when upgrading past v123 VPU TDR rollbacks,
     *      advancing GpuTierAppliedRecId past pre-upgrade EventLog entries. */
    if (ReadDaemonReg(L"PpkgOverlayResetV2", 0) == 0U) {
        static const LPCWSTR kPwrSchemesKey = L"SYSTEM\\CurrentControlSet\\Control\\Power\\User\\PowerSchemes";
        static const LPCWSTR kZeroGuidStr   = L"00000000-0000-0000-0000-000000000000";
        (void)RegSetSzValue(kPwrSchemesKey, L"DefaultOverlayAcPowerScheme", kZeroGuidStr);
        (void)RegSetSzValue(kPwrSchemesKey, L"DefaultOverlayDcPowerScheme", kZeroGuidStr);

        BOOL resetLiveOverlay = FALSE;
        WCHAR curOv[80] = {};
        if (RegGetSzValue(kPwrSchemesKey, L"ActiveOverlayAcPowerScheme", curOv, 80) &&
            Np05jWcsContainsI(curOv, L"ded574b5-45a0-4f42-8737-46345c09c238")) {
            (void)RegSetSzValue(kPwrSchemesKey, L"ActiveOverlayAcPowerScheme", kZeroGuidStr);
            resetLiveOverlay = TRUE;
        }
        if (RegGetSzValue(kPwrSchemesKey, L"ActiveOverlayDcPowerScheme", curOv, 80) &&
            Np05jWcsContainsI(curOv, L"3af9b8d9-7c97-431d-ad78-34a8bfea439f")) {
            (void)RegSetSzValue(kPwrSchemesKey, L"ActiveOverlayDcPowerScheme", kZeroGuidStr);
            resetLiveOverlay = TRUE;
        }
        if (resetLiveOverlay && pSetOverlay != NULL) {
            (void)pSetOverlay(&kOverlayBalancedZero);
        }

        EnterCriticalSection(&gPolicyLock);
        (void)Np05jRegSetDw(NP05J_DAEMON_PARAMS_KEY, L"GpuTierMaxSafe", NP05J_GPU_TIER_DEEP);
        ULONGLONG latestRecId = Np05jGetLatestSystemEventRecordId();
        if (latestRecId > 0ULL) {
            (void)Np05jRegSetQw(NP05J_DAEMON_PARAMS_KEY, L"GpuTierAppliedRecId", latestRecId);
        }
        (void)Np05jRegSetDw(NP05J_DAEMON_PARAMS_KEY, L"PpkgOverlayResetV2", 1U);
        LeaveCriticalSection(&gPolicyLock);
        WriteDaemonLog("PPKG_OVERLAY_RESET_V2_DONE\r\n");
    }

    GUID* activeGuid = NULL;
    DWORD rc = pGetActive(NULL, &activeGuid);
    if (rc != ERROR_SUCCESS || !activeGuid) {
        WriteDaemonLogDec("COOL_POWER_FAIL err=", rc ? rc : ERROR_INVALID_PARAMETER);
        if (activeGuid) LocalFree(activeGuid);
        FreeLibrary(hPowr);
        InterlockedExchange(&sPowerInProgress, 0);
        return;
    }

    /* KEP5-aware Interrupt Steering & fail-closed Core Parking guard across schemes & overlays:
     *   - Kep5Active == 1: enforce INTSTEERMODE = 6 (Unparked Processors Only), preserve .ppkg CPMINCORES/CPMINCORES1!
     *   - Kep5Active == 0: FAIL-CLOSED to CPMINCORES=100, CPMINCORES1=100, INTSTEERMODE=4, INTSTEERLOAD=100! */
    const GUID* guardTargets[6] = {
        &kBalancedScheme, &kOverlayBetterBattery, &kOverlayBestPerf,
        &kHighPerfScheme, &kPowerSavScheme, activeGuid
    };
    for (int s = 0; s < 6; s++) {
        if (s == 5 && (GuidsEqual(activeGuid, &kBalancedScheme) || GuidsEqual(activeGuid, &kHighPerfScheme) || GuidsEqual(activeGuid, &kPowerSavScheme))) {
            continue;
        }
        if (kep5Active != 0U) {
            (void)pWriteAC(NULL, guardTargets[s], &kSubIntSteer, &kIntSteerMode, 6U);
            (void)pWriteDC(NULL, guardTargets[s], &kSubIntSteer, &kIntSteerMode, 6U);
        } else {
            for (int g = 0; g < 4; g++) {
                (void)pWriteAC(NULL, guardTargets[s], kVgicGuardSettings[g].SubGroup, kVgicGuardSettings[g].Setting, kVgicGuardSettings[g].Val);
                (void)pWriteDC(NULL, guardTargets[s], kVgicGuardSettings[g].SubGroup, kVgicGuardSettings[g].Setting, kVgicGuardSettings[g].Val);
            }
        }
    }

    if (ReadDaemonReg(L"EnforceSleepButtons", 1) != 0) {
        const GUID* allSchemes[4] = { &kBalancedScheme, &kHighPerfScheme, &kPowerSavScheme, activeGuid };
        for (int s = 0; s < 4; s++) {
            if (s == 3 && (GuidsEqual(activeGuid, &kBalancedScheme) || GuidsEqual(activeGuid, &kHighPerfScheme) || GuidsEqual(activeGuid, &kPowerSavScheme))) {
                continue;
            }
            for (int b = 0; b < 4; b++) {
                (void)pWriteAC(NULL, allSchemes[s], kSleepBtnSettings[b].SubGroup, kSleepBtnSettings[b].Setting, kSleepBtnSettings[b].Val);
                (void)pWriteDC(NULL, allSchemes[s], kSleepBtnSettings[b].SubGroup, kSleepBtnSettings[b].Setting, kSleepBtnSettings[b].Val);
            }
        }
    }

    /* NEVER stay on High Performance / Power Saver (disables Win11 Power Mode Slider):
     * keep active scheme pinned to Balanced (381b4222-...) unless KeepBalancedScheme=0! */
    const GUID* targetScheme = activeGuid;
    if (ReadDaemonReg(L"KeepBalancedScheme", 1) != 0 && !GuidsEqual(activeGuid, &kBalancedScheme)) {
        targetScheme = &kBalancedScheme;
    }
    rc = pSetActive(NULL, targetScheme);
    LocalFree(activeGuid);
    FreeLibrary(hPowr);

    if (rc == ERROR_SUCCESS) {
        InterlockedExchange(&sPowerApplied, 1);
        WriteDaemonLogDec("COOL_POWER_APPLIED kep5=", kep5Active);
    } else {
        WriteDaemonLogDec("COOL_POWER_FAIL err=", rc);
    }
    InterlockedExchange(&sPowerInProgress, 0);
}

/* Dynamic Win32 Effective Power Mode Notification listener (powrprof.dll):
 * Tracks Windows 11 Power Mode Slider in Auto mode and mirrors transitions into qcpep8750 (0x883). */
typedef VOID    (WINAPI *PFN_NP05J_UM_EPM_CB)(ULONG Mode, PVOID Context);
typedef HRESULT (WINAPI *PFN_PowerRegEpm)(ULONG Version, PFN_NP05J_UM_EPM_CB Callback, PVOID Context, PVOID* RegistrationHandle);
typedef HRESULT (WINAPI *PFN_PowerUnregEpm)(PVOID RegistrationHandle);

static HMODULE          gPowrProfEpmMod   = NULL;
static PFN_PowerUnregEpm gWinEpmUnregFn   = NULL;
static PVOID            gWinEpmRegHandle  = NULL;
static volatile LONG    gLastWinEpmMode   = (LONG)NP05J_WIN_EPM_BALANCED;

static VOID WINAPI WinEffectivePowerModeCallback(ULONG Mode, PVOID Context)
{
    (void)Context;
    InterlockedExchange(&gLastWinEpmMode, (LONG)Mode);
    WriteDaemonLogDec("WIN_EPM_CB mode=", Mode);

    NP05J_PEP_SET_PROFILE_REQ req = {};
    req.Version = NP05J_POWER_PROFILE_VERSION;
    req.Op      = NP05J_SET_PROF_OP_SYNC_WIN_EPM;
    req.Profile = Mode;
    req.Enable  = 1U;
    BOOL ok = SendDevIoctl(NP05J_PEP_WIN32_PATH, IOCTL_NP05J_PEP_SET_POWER_PROFILE, &req, sizeof(req), NULL, 0);
    if (!ok && InterlockedCompareExchange(&gGameSpaceActive, 0, 0) == 0) {
        /* Legacy Np05jStubPep fallback when qcpep8750 0x883 is unavailable */
        NP05J_THERM_PROFILE_REQ pr = { (ULONG)Np05jMapWinEffectiveModeToProfile(Mode, 0U) };
        SendDevIoctl(NP05J_THERM_WIN32_PATH, IOCTL_NP05J_SET_PROFILE, &pr, sizeof(pr), NULL, 0);
    }
}

static void StartWinEffectivePowerModeMonitor(void)
{
    if (gWinEpmRegHandle != NULL) return;
    HMODULE hPowr = LoadLibraryW(L"powrprof.dll");
    if (!hPowr) return;
    PFN_PowerRegEpm pReg     = (PFN_PowerRegEpm)GetProcAddress(hPowr, "PowerRegisterForEffectivePowerModeNotifications");
    PFN_PowerUnregEpm pUnreg = (PFN_PowerUnregEpm)GetProcAddress(hPowr, "PowerUnregisterFromEffectivePowerModeNotifications");
    if (!pReg || !pUnreg) {
        FreeLibrary(hPowr);
        return;
    }
    PVOID handle = NULL;
    HRESULT hr = pReg(2U /* EFFECTIVE_POWER_MODE_V2 */, WinEffectivePowerModeCallback, NULL, &handle);
    if (FAILED(hr)) {
        hr = pReg(1U /* EFFECTIVE_POWER_MODE_V1 */, WinEffectivePowerModeCallback, NULL, &handle);
    }
    if (SUCCEEDED(hr) && handle != NULL) {
        gPowrProfEpmMod  = hPowr;
        gWinEpmUnregFn   = pUnreg;
        gWinEpmRegHandle = handle;
        WriteDaemonLog("WIN_EPM_REG_OK\r\n");
    } else {
        WriteDaemonLogDec("WIN_EPM_REG_FAIL hr=", (DWORD)hr);
        FreeLibrary(hPowr);
    }
}

static void StopWinEffectivePowerModeMonitor(void)
{
    if (gWinEpmRegHandle != NULL && gWinEpmUnregFn != NULL) {
        (void)gWinEpmUnregFn(gWinEpmRegHandle);
        gWinEpmRegHandle = NULL;
        gWinEpmUnregFn   = NULL;
    }
    if (gPowrProfEpmMod != NULL) {
        FreeLibrary(gPowrProfEpmMod);
        gPowrProfEpmMod = NULL;
    }
}

static void RunOrchestrator()
{
    InitDevNotifyApi();
    gStopEvent        = CreateEventW(NULL, TRUE, FALSE, NULL);
    gGameSpaceEvent   = CreateEventW(NULL, FALSE, FALSE, NULL);
    gDisplayWakeEvent = CreateEventW(NULL, FALSE, FALSE, NULL);
    gBtnRemoveEvent   = CreateEventW(NULL, TRUE, FALSE, NULL);
    gBtnClosedEvent   = CreateEventW(NULL, TRUE, TRUE,  NULL);
    gHapRemoveEvent   = CreateEventW(NULL, TRUE, FALSE, NULL);
    gHapClosedEvent   = CreateEventW(NULL, TRUE, TRUE,  NULL);
    InterlockedExchange(&gDisplayOn, 1);

    if (gSvcStatusHandle && gRegPowerNotify) {
        gDispPowerNotify = gRegPowerNotify((HANDLE)gSvcStatusHandle, &GUID_CONSOLE_DISPLAY_STATE_Loc, DEVICE_NOTIFY_SERVICE_HANDLE);
    }

    HANDLE threads[5];
    threads[0] = CreateThread(NULL, 0, ButtonEventThread,     NULL, 0, NULL);
    threads[1] = CreateThread(NULL, 0, OrientationSyncThread, NULL, 0, NULL);
    threads[2] = CreateThread(NULL, 0, Haptics4DThread,       NULL, 0, NULL);
    threads[3] = CreateThread(NULL, 0, GpuPolicyThread,       NULL, 0, NULL);
    threads[4] = CreateThread(NULL, 0, BatteryHealThread,     NULL, 0, NULL);

    EnsureCoolPowerSettingsOnce();
    StartWinEffectivePowerModeMonitor();

    if (gStopEvent) {
        while (!gStopping) {
            WaitForSingleObject(gStopEvent, INFINITE);
        }
    } else {
        while (!gStopping) Sleep(250);
    }
    StopWinEffectivePowerModeMonitor();
    if (gDispPowerNotify && gUnregPowerNotify) {
        (void)gUnregPowerNotify(gDispPowerNotify);
        gDispPowerNotify = NULL;
    }
    DWORD wr = WaitForMultipleObjects(5, threads, TRUE, 5000);
    for (int i = 0; i < 5; i++) if (threads[i]) CloseHandle(threads[i]);
    if (wr == WAIT_OBJECT_0) {
        if (gGameSpaceEvent)   { CloseHandle(gGameSpaceEvent);   gGameSpaceEvent = NULL; }
        if (gDisplayWakeEvent) { CloseHandle(gDisplayWakeEvent); gDisplayWakeEvent = NULL; }
        if (gStopEvent)        { CloseHandle(gStopEvent);        gStopEvent = NULL; }
        if (gBtnRemoveEvent) { CloseHandle(gBtnRemoveEvent); gBtnRemoveEvent = NULL; }
        if (gBtnClosedEvent) { CloseHandle(gBtnClosedEvent); gBtnClosedEvent = NULL; }
        if (gHapRemoveEvent) { CloseHandle(gHapRemoveEvent); gHapRemoveEvent = NULL; }
        if (gHapClosedEvent) { CloseHandle(gHapClosedEvent); gHapClosedEvent = NULL; }
    }
}

static void WriteDaemonLog(LPCSTR msg)
{
    static volatile LONG sDebugLogChecked = -1;
    if (!msg) return;
    if (InterlockedCompareExchange(&sDebugLogChecked, -1, -1) < 0) {
        LONG en = (ReadDaemonReg(L"DebugLogEnable", 0) != 0) ? 1 : 0;
        InterlockedExchange(&sDebugLogChecked, en);
    }
    if (InterlockedCompareExchange(&sDebugLogChecked, 0, 0) == 0) return;
    BOOL locked = (InterlockedCompareExchange(&gLocksInit, 0, 0) != 0);
    if (locked) {
        EnterCriticalSection(&gLogLock);
    }
    HANDLE h = CreateFileW(L"C:\\Windows\\Temp\\np05j_daemon.log",
        FILE_APPEND_DATA | FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        LARGE_INTEGER sz;
        sz.QuadPart = 0;
        if (GetFileSizeEx(h, &sz) && sz.QuadPart > 262144LL) {
            CloseHandle(h);
            h = CreateFileW(L"C:\\Windows\\Temp\\np05j_daemon.log",
                FILE_WRITE_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        }
        if (h != INVALID_HANDLE_VALUE) {
            DWORD len = 0;
            while (msg[len]) len++;
            DWORD wr = 0;
            WriteFile(h, msg, len, &wr, NULL);
            CloseHandle(h);
        }
    }
    if (locked) {
        LeaveCriticalSection(&gLogLock);
    }
}

static void WriteDaemonLogDec(LPCSTR prefix, DWORD val)
{
    char buf[96];
    int p = 0;
    while (prefix && prefix[p] && p < 70) { buf[p] = prefix[p]; p++; }
    char tmp[16];
    int n = 0;
    if (val == 0) { tmp[n++] = '0'; }
    else { while (val > 0 && n < 15) { tmp[n++] = (char)('0' + (val % 10)); val /= 10; } }
    while (n > 0) buf[p++] = tmp[--n];
    buf[p++] = '\r'; buf[p++] = '\n'; buf[p] = '\0';
    WriteDaemonLog(buf);
}

static DWORD WINAPI SvcCtrlHandlerEx(DWORD ctrl, DWORD eventType, LPVOID eventData, LPVOID)
{
    if (ctrl == SERVICE_CONTROL_STOP || ctrl == SERVICE_CONTROL_SHUTDOWN || ctrl == SERVICE_CONTROL_PRESHUTDOWN) {
        gSvcStatus.dwCurrentState = SERVICE_STOP_PENDING;
        gSvcStatus.dwWaitHint     = 3000;
        SetServiceStatus(gSvcStatusHandle, &gSvcStatus);
        InterlockedExchange(&gStopping, 1);
        if (gStopEvent) SetEvent(gStopEvent);
        return NO_ERROR;
    }
    if (ctrl == SERVICE_CONTROL_DEVICEEVENT && eventData != NULL &&
        (eventType == DBT_DEVICEQUERYREMOVE || eventType == DBT_DEVICEREMOVEPENDING || eventType == DBT_DEVICEREMOVECOMPLETE)) {
        PDEV_BROADCAST_HDR hdr = (PDEV_BROADCAST_HDR)eventData;
        if (hdr->dbch_devicetype == DBT_DEVTYP_HANDLE) {
            PDEV_BROADCAST_HANDLE hHdr = (PDEV_BROADCAST_HANDLE)eventData;
            HANDLE hBtnCancel = INVALID_HANDLE_VALUE;
            HANDLE hHapCancel = INVALID_HANDLE_VALUE;
            EnterCriticalSection(&gDevHandleLock);
            if (gBtnDevHandle != INVALID_HANDLE_VALUE && hHdr->dbch_handle == gBtnDevHandle) {
                hBtnCancel = gBtnDevHandle;
            }
            if (gHapDevHandle != INVALID_HANDLE_VALUE && hHdr->dbch_handle == gHapDevHandle) {
                hHapCancel = gHapDevHandle;
            }
            LeaveCriticalSection(&gDevHandleLock);
            if (hBtnCancel != INVALID_HANDLE_VALUE) {
                WriteDaemonLog("PNP_QUERYREMOVE_BTN_RELEASE\r\n");
                if (gBtnRemoveEvent) SetEvent(gBtnRemoveEvent);
                CancelIoEx(hBtnCancel, NULL);
                if (gBtnClosedEvent) (void)WaitForSingleObject(gBtnClosedEvent, 800);
            }
            if (hHapCancel != INVALID_HANDLE_VALUE) {
                WriteDaemonLog("PNP_QUERYREMOVE_HAP_RELEASE\r\n");
                if (gHapRemoveEvent) SetEvent(gHapRemoveEvent);
                if (gHapClosedEvent) (void)WaitForSingleObject(gHapClosedEvent, 800);
            }
        }
        return NO_ERROR;
    }
    if (ctrl == SERVICE_CONTROL_POWEREVENT) {
        if (eventType == PBT_POWERSETTINGCHANGE && eventData != NULL) {
            const NP05J_POWERBROADCAST_SETTING* pbs = (const NP05J_POWERBROADCAST_SETTING*)eventData;
            const BYTE* a = (const BYTE*)&pbs->PowerSetting;
            const BYTE* b = (const BYTE*)&GUID_CONSOLE_DISPLAY_STATE_Loc;
            BOOL eq = TRUE;
            for (int i = 0; i < 16; i++) {
                if (a[i] != b[i]) { eq = FALSE; break; }
            }
            if (eq && pbs->DataLength >= sizeof(DWORD)) {
                DWORD dispState = 1;
                const BYTE* d = pbs->Data;
                dispState = (DWORD)d[0] | ((DWORD)d[1] << 8) | ((DWORD)d[2] << 16) | ((DWORD)d[3] << 24);
                LONG isOn = (dispState != 0) ? 1 : 0;
                LONG prev = InterlockedExchange(&gDisplayOn, isOn);
                if (isOn && !prev && gDisplayWakeEvent) {
                    SetEvent(gDisplayWakeEvent);
                }
            }
        }
        return NO_ERROR;
    }
    if (ctrl == SERVICE_CONTROL_INTERROGATE) {
        SetServiceStatus(gSvcStatusHandle, &gSvcStatus);
        return NO_ERROR;
    }
    return ERROR_CALL_NOT_IMPLEMENTED;
}

static void WINAPI SvcMain(DWORD, LPWSTR*)
{
    WriteDaemonLog("SVCMAIN_ENTER\r\n");
    gSvcStatusHandle = RegisterServiceCtrlHandlerExW(L"Np05jHwDaemon", SvcCtrlHandlerEx, NULL);
    if (!gSvcStatusHandle) {
        WriteDaemonLogDec("REG_HANDLER_FAIL=", GetLastError());
        return;
    }

    gSvcStatus.dwServiceType             = SERVICE_WIN32_OWN_PROCESS;
    gSvcStatus.dwControlsAccepted        = 0;
    gSvcStatus.dwCurrentState            = SERVICE_START_PENDING;
    gSvcStatus.dwWin32ExitCode           = 0;
    gSvcStatus.dwServiceSpecificExitCode = 0;
    gSvcStatus.dwCheckPoint              = 1;
    gSvcStatus.dwWaitHint                = 5000;
    SetServiceStatus(gSvcStatusHandle, &gSvcStatus);

    gSvcStatus.dwControlsAccepted        = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_PRESHUTDOWN | SERVICE_ACCEPT_POWEREVENT;
    gSvcStatus.dwCurrentState            = SERVICE_RUNNING;
    gSvcStatus.dwCheckPoint              = 0;
    gSvcStatus.dwWaitHint                = 0;
    if (SetServiceStatus(gSvcStatusHandle, &gSvcStatus)) {
        WriteDaemonLog("SVCMAIN_RUNNING_OK\r\n");
    } else {
        WriteDaemonLogDec("SET_STATUS_FAIL=", GetLastError());
    }

    RunOrchestrator();

    gSvcStatus.dwCurrentState = SERVICE_STOPPED;
    SetServiceStatus(gSvcStatusHandle, &gSvcStatus);
}

/* Non-zero initialized .data + pointer relocation anchor so PE always has valid .data RawData + .reloc table */
static volatile ULONG gDaemonVersionTag = 0x02150000U;
static void (WINAPI * volatile gSvcMainAnchor)(DWORD, LPWSTR*) = SvcMain;

static int RunDaemonEntry(int argc, char** argv)
{
    for (int i = 1; i < argc; i++) {
        if (AsciiEqIgnoreCase(argv[i], "--probe")) {
            WriteDaemonLog("PROBE_OK v2.21\r\n");
            AttachConsole(ATTACH_PARENT_PROCESS);
            WriteConsoleText("NP05J_DAEMON_PROBE_OK v2.21\r\n");
            return 0;
        }
        if (AsciiEqIgnoreCase(argv[i], "--console")) {
            AttachConsole(ATTACH_PARENT_PROCESS);
            WriteConsoleText("[Np05jHwDaemon] Running in interactive console mode (Ctrl+C to stop)...\r\n");
            RunOrchestrator();
            return 0;
        }
    }

    WriteDaemonLogDec("DISPATCH_CALL tag=", gDaemonVersionTag);
    SERVICE_TABLE_ENTRYW tbl[2];
    tbl[0].lpServiceName = (LPWSTR)L"Np05jHwDaemon";
    tbl[0].lpServiceProc = gSvcMainAnchor;
    tbl[1].lpServiceName = NULL;
    tbl[1].lpServiceProc = NULL;
    if (!StartServiceCtrlDispatcherW(tbl)) {
        WriteDaemonLogDec("DISPATCH_FAIL err=", GetLastError());
        AttachConsole(ATTACH_PARENT_PROCESS);
        WriteConsoleText("[Np05jHwDaemon] Run as Windows Service or pass --console\r\n");
    } else {
        WriteDaemonLog("DISPATCH_EXIT_OK\r\n");
    }
    return 0;
}

extern "C" void WinMainCRTStartup(void)
{
    InitializeCriticalSection(&gLogLock);
    InitializeCriticalSection(&gPolicyLock);
    InitializeCriticalSection(&gTouchCfgLock);
    InitializeCriticalSection(&gDevHandleLock);
    InterlockedExchange(&gLocksInit, 1);
    WriteDaemonLog("ENTRY\r\n");
    char cmdCopy[1024];
    char* argv[32];
    int argc = 0;
    LPCSTR cmd = GetCommandLineA();
    size_t n = 0;
    while (cmd && cmd[n] && n + 1 < sizeof(cmdCopy)) { cmdCopy[n] = cmd[n]; n++; }
    cmdCopy[n] = '\0';
    char* p = cmdCopy;
    while (*p && argc < 32) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) break;
        if (*p == '"') {
            p++; argv[argc++] = p;
            while (*p && *p != '"') p++;
            if (*p == '"') *p++ = '\0';
        } else {
            argv[argc++] = p;
            while (*p && *p != ' ' && *p != '\t') p++;
            if (*p) *p++ = '\0';
        }
    }
    UINT rc = (UINT)RunDaemonEntry(argc, argv);
    ExitProcess(rc);
}

