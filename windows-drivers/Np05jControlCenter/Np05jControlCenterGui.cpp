/*
 * Np05jControlCenterGui.cpp — Self-Contained Dark-Mode Native ARM64 Win32 Control Center
 * Target: nubia REDMAGIC Astra (NP05J, Qualcomm SM8750P)
 *
 * Palette:
 *   Background : #14161B
 *   Card/Panel : #1E222B
 *   Text       : #E6EDF3
 *   Accent     : #E63946 (REDMAGIC Crimson)
 *
 * 6 Tabs (SysTabControl32):
 *   0. Overview & Power   (SoC/Board temps, Fan RPM, Battery %, Auto/Eco/Balance/Rise/Diablo)
 *   1. Fan & Charge       (Fan Auto/Off/30/60/100%, Bypass ON/OFF, Limit 80/100%, Batt Refresh)
 *   2. Display & Touch    (60/120/144/165 Hz, Touch GameMode ON/OFF, 180/240 Hz)
 *   3. RGB & Haptics      (Off/Solid/Breath/Rainbow/Gaming, Click/Double/Stop)
 *   4. Audio & Camera     (Speaker/Game/Re-Arm, Rear/Front camera service + NJCM table readout)
 *   5. USB & UEFI Diag    (UCM-Auto/Host/Function, Np05jGpuDiag/PcieDiag/CrashDiag live readout)
 */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <commctrl.h>
#include <stdio.h>
#include "Np05jIoctls.h"

#define COL_BG      RGB(0x14, 0x16, 0x1B)
#define COL_CARD    RGB(0x1E, 0x22, 0x2B)
#define COL_TEXT    RGB(0xE6, 0xED, 0xF3)
#define COL_MUTED   RGB(0x9A, 0xA4, 0xB2)
#define COL_ACCENT  RGB(0xE6, 0x39, 0x46)

#define IDC_TAB             100
#define IDC_INFO_LABEL      101
#define IDC_STATUS_BAR      102
#define IDC_BTN_BASE        200
#define TIMER_REFRESH_ID    1

/* Tab 0: Power */
#define IDB_PROF_AUTO       201
#define IDB_PROF_ECO        202
#define IDB_PROF_BAL        203
#define IDB_PROF_RISE       204
#define IDB_PROF_DIABLO     205
/* Tab 1: Fan & Charge */
#define IDB_FAN_AUTO        210
#define IDB_FAN_OFF         211
#define IDB_FAN_30          212
#define IDB_FAN_60          213
#define IDB_FAN_100         214
#define IDB_BYP_ON          215
#define IDB_BYP_OFF         216
#define IDB_LIM_80          217
#define IDB_LIM_100         218
#define IDB_BATT_REFRESH    219
/* Tab 2: Display & Touch */
#define IDB_HZ_60           220
#define IDB_HZ_120          221
#define IDB_HZ_144          222
#define IDB_HZ_165          223
#define IDB_TCH_GAME_ON     224
#define IDB_TCH_GAME_OFF    225
#define IDB_TCH_180         226
#define IDB_TCH_240         227
/* Tab 3: RGB & Haptics */
#define IDB_RGB_OFF         230
#define IDB_RGB_SOLID       231
#define IDB_RGB_BREATH      232
#define IDB_RGB_RAINBOW     233
#define IDB_RGB_GAMING      234
#define IDB_HAP_CLICK       235
#define IDB_HAP_DOUBLE      236
#define IDB_HAP_STOP        237
/* Tab 4: Audio & Camera */
#define IDB_AUD_SPK         240
#define IDB_AUD_GAME        241
#define IDB_AUD_REARM       242
/* Tab 5: USB & UEFI Diag */
#define IDB_USB_UCM         250
#define IDB_USB_HOST        251
#define IDB_USB_FUNC        252
#define IDB_DIAG_REFRESH    253

/* Non-zero initialized .data + pointer anchor for clean .reloc/.data RawData */
static volatile ULONG gGuiVersion = 0x01000000U;
static HBRUSH gBrBg = NULL;
static HBRUSH gBrCard = NULL;
static HFONT gFontUi = NULL;
static HFONT gFontMono = NULL;
static HFONT gFontTitle = NULL;
static HWND gTab = NULL;
static HWND gInfo = NULL;
static HWND gStatus = NULL;
static int gCurTab = 0;

struct TabBtn {
    int Tab;
    int Id;
    int X, Y, W, H;
    LPCWSTR Text;
    HWND Handle;
};

static TabBtn gButtons[] = {
    /* Tab 0: Overview & Power */
    { 0, IDB_PROF_AUTO,    30, 300, 120, 38, L"Auto",        NULL },
    { 0, IDB_PROF_ECO,    162, 300, 120, 38, L"Eco",         NULL },
    { 0, IDB_PROF_BAL,    294, 300, 120, 38, L"Balance",     NULL },
    { 0, IDB_PROF_RISE,   426, 300, 120, 38, L"Rise",        NULL },
    { 0, IDB_PROF_DIABLO, 558, 300, 120, 38, L"Diablo",      NULL },
    /* Tab 1: Fan & Charge */
    { 1, IDB_FAN_AUTO,     30, 260, 115, 36, L"Fan Auto",    NULL },
    { 1, IDB_FAN_OFF,     155, 260, 115, 36, L"Fan Off",     NULL },
    { 1, IDB_FAN_30,      280, 260, 115, 36, L"Fan 30%",     NULL },
    { 1, IDB_FAN_60,      405, 260, 115, 36, L"Fan 60%",     NULL },
    { 1, IDB_FAN_100,     530, 260, 115, 36, L"Fan 100%",    NULL },
    { 1, IDB_BYP_ON,       30, 310, 145, 36, L"Bypass ON",   NULL },
    { 1, IDB_BYP_OFF,     185, 310, 145, 36, L"Bypass OFF",  NULL },
    { 1, IDB_LIM_80,      340, 310, 125, 36, L"Limit 80%",   NULL },
    { 1, IDB_LIM_100,     475, 310, 125, 36, L"Limit 100%",  NULL },
    { 1, IDB_BATT_REFRESH, 30, 360, 180, 36, L"Refresh Battery", NULL },
    /* Tab 2: Display & Touch */
    { 2, IDB_HZ_60,        30, 260, 130, 36, L"60 Hz",       NULL },
    { 2, IDB_HZ_120,      172, 260, 130, 36, L"120 Hz",      NULL },
    { 2, IDB_HZ_144,      314, 260, 130, 36, L"144 Hz",      NULL },
    { 2, IDB_HZ_165,      456, 260, 130, 36, L"165 Hz",      NULL },
    { 2, IDB_TCH_GAME_ON,  30, 314, 150, 36, L"GameMode ON", NULL },
    { 2, IDB_TCH_GAME_OFF,192, 314, 150, 36, L"GameMode OFF",NULL },
    { 2, IDB_TCH_180,     354, 314, 140, 36, L"Touch 180Hz", NULL },
    { 2, IDB_TCH_240,     506, 314, 140, 36, L"Touch 240Hz", NULL },
    /* Tab 3: RGB & Haptics */
    { 3, IDB_RGB_OFF,      30, 260, 120, 36, L"RGB Off",     NULL },
    { 3, IDB_RGB_SOLID,   160, 260, 135, 36, L"Solid Red",   NULL },
    { 3, IDB_RGB_BREATH,  305, 260, 125, 36, L"Breath",      NULL },
    { 3, IDB_RGB_RAINBOW, 440, 260, 125, 36, L"Rainbow",     NULL },
    { 3, IDB_RGB_GAMING,  575, 260, 120, 36, L"Gaming",      NULL },
    { 3, IDB_HAP_CLICK,    30, 314, 150, 36, L"Haptic Click",NULL },
    { 3, IDB_HAP_DOUBLE,  192, 314, 150, 36, L"Double Click",NULL },
    { 3, IDB_HAP_STOP,    354, 314, 150, 36, L"Stop Haptics",NULL },
    /* Tab 4: Audio & Camera */
    { 4, IDB_AUD_SPK,      30, 310, 150, 36, L"Speaker",     NULL },
    { 4, IDB_AUD_GAME,    192, 310, 150, 36, L"Game Audio",  NULL },
    { 4, IDB_AUD_REARM,   354, 310, 150, 36, L"Re-Arm Amp",  NULL },
    /* Tab 5: USB & UEFI Diag */
    { 5, IDB_USB_UCM,      30, 330, 160, 36, L"UCM-Auto (6)",NULL },
    { 5, IDB_USB_HOST,    202, 330, 150, 36, L"Host (1)",    NULL },
    { 5, IDB_USB_FUNC,    364, 330, 160, 36, L"Function (2)",NULL },
    { 5, IDB_DIAG_REFRESH,536, 330, 140, 36, L"Refresh Now", NULL },
};

static BOOL SendIoctl(LPCWSTR path, DWORD code, PVOID inBuf, DWORD inSz, PVOID outBuf, DWORD outSz)
{
    HANDLE h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD ret = 0;
    BOOL ok = DeviceIoControl(h, code, inBuf, inSz, outBuf, outSz, &ret, NULL);
    CloseHandle(h);
    return ok;
}

static DWORD ReadRegDw(LPCWSTR subkey, LPCWSTR name, DWORD defVal)
{
    HKEY hk = NULL;
    DWORD val = defVal, sz = sizeof(val);
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey, 0, KEY_READ, &hk) == ERROR_SUCCESS && hk) {
        RegQueryValueExW(hk, name, NULL, NULL, (LPBYTE)&val, &sz);
        RegCloseKey(hk);
    }
    return val;
}

static BOOL WriteRegDw(LPCWSTR subkey, LPCWSTR name, DWORD val)
{
    HKEY hk = NULL;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, subkey, 0, NULL, 0, KEY_SET_VALUE, NULL, &hk, NULL) != ERROR_SUCCESS)
        return FALSE;
    LONG rc = RegSetValueExW(hk, name, 0, REG_DWORD, (const BYTE *)&val, sizeof(val));
    RegCloseKey(hk);
    return rc == ERROR_SUCCESS;
}

static void SetStatusText(LPCWSTR msg)
{
    if (gStatus) SetWindowTextW(gStatus, msg);
}

static void EnableSysEnvPriv(void)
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
}

static void RefreshInfo(void)
{
    if (!gInfo) return;
    wchar_t buf[2048];
    buf[0] = 0;

    if (gCurTab == 0) {
        NP05J_THERM_TELEMETRY tm = {};
        NP05J_THERM_ZONES tz = {};
        BOOL hasTm = SendIoctl(NP05J_UNIFIED_THERM_WIN32_PATH, IOCTL_NP05J_GET_TELEMETRY, NULL, 0, &tm, sizeof(tm)) ||
                     SendIoctl(NP05J_THERM_WIN32_PATH, IOCTL_NP05J_GET_TELEMETRY, NULL, 0, &tm, sizeof(tm));
        BOOL hasTz = SendIoctl(NP05J_UNIFIED_THERM_WIN32_PATH, IOCTL_NP05J_GET_THERMAL_ZONES, NULL, 0, &tz, sizeof(tz)) ||
                     SendIoctl(NP05J_THERM_WIN32_PATH, IOCTL_NP05J_GET_THERMAL_ZONES, NULL, 0, &tz, sizeof(tz));
        SYSTEM_POWER_STATUS sps = {};
        GetSystemPowerStatus(&sps);
        swprintf(buf, 2048,
            L"REDMAGIC Astra (NP05J / SM8750P) — Overview & Power\r\n\r\n"
            L"SoC Max Temp : %.1f C   (Perf %.1f C | Prime %.1f C | GPU %.1f C)\r\n"
            L"Fan Speed    : %lu RPM  (Target %lu%%)\r\n"
            L"Battery      : %u%%  (AC=%u, Flag=0x%02X)\r\n"
            L"Active Prof  : %lu\r\n\r\n"
            L"Select a power profile below (uses qcpep8750 0x883 with ThermalPerf fallback):",
            hasTz ? tz.MaxDieDeciC / 10.0 : (hasTm ? tm.MaxDieTempDeciC / 10.0 : 0.0),
            hasTz ? tz.PerfCpuDeciC / 10.0 : 0.0,
            hasTz ? tz.PrimeCpuDeciC / 10.0 : 0.0,
            hasTz ? tz.GpuDeciC / 10.0 : 0.0,
            hasTm ? tm.FanRpm : 0UL,
            hasTm ? tm.TargetFanDutyPct : 0UL,
            (unsigned)sps.BatteryLifePercent, (unsigned)sps.ACLineStatus, (unsigned)sps.BatteryFlag,
            hasTm ? tm.PerfProfile : 0UL);
    } else if (gCurTab == 1) {
        NP05J_THERM_TELEMETRY tm = {};
        NP05J_CHARGE_STATE cs = {};
        BOOL hasTm = SendIoctl(NP05J_THERM_WIN32_PATH, IOCTL_NP05J_GET_TELEMETRY, NULL, 0, &tm, sizeof(tm));
        BOOL hasCs = SendIoctl(NP05J_CHG_WIN32_PATH, IOCTL_NP05J_CHARGE_GET_STATE, NULL, 0, &cs, sizeof(cs));
        swprintf(buf, 2048,
            L"Cooling Fan & Charge Separation\r\n\r\n"
            L"Fan Telemetry : %lu RPM (Mode=%lu, Duty=%lu%%)\r\n"
            L"Charge Bypass : %s   |   Charge Limit : %lu%%\r\n"
            L"Max Current   : %lu mA   |   Tier : %lu\r\n"
            L"Auto-Heal     : BattHealAttempts=%lu",
            hasTm ? tm.FanRpm : 0UL, hasTm ? tm.FanMode : 0UL, hasTm ? tm.TargetFanDutyPct : 0UL,
            (hasCs && cs.BypassEnabled) ? L"ON" : L"OFF",
            hasCs ? cs.LimitPercent : 0UL,
            hasCs ? cs.MaxCurrentMa : 0UL,
            hasCs ? cs.ActiveTier : 0UL,
            ReadRegDw(L"SYSTEM\\CurrentControlSet\\Services\\Np05jHwDaemon\\Parameters\\Runtime", L"BattHealAttempts", 0));
    } else if (gCurTab == 2) {
        NP05J_DISP_INFO di = {};
        NP05J_TOUCH_CFG tc = {};
        BOOL hasDi = SendIoctl(NP05J_DISP_WIN32_PATH, IOCTL_NP05J_DISP_GET_INFO, NULL, 0, &di, sizeof(di));
        BOOL hasTc = SendIoctl(NP05J_TOUCH_WIN32_PATH, IOCTL_NP05J_TOUCH_GET_CFG, NULL, 0, &tc, sizeof(tc));
        swprintf(buf, 2048,
            L"Display (HX8874 2400x1504) & Touch Control\r\n\r\n"
            L"Display : %s (%lux%lu @ %lu Hz)\r\n"
            L"Touch   : %s (GameMode=%lu, Rate=%s Hz, Rot=%lu)",
            hasDi ? L"Online" : L"Native qcdx8480 / Offline Ctrl",
            hasDi ? di.Width : 2400UL, hasDi ? di.Height : 1504UL, hasDi ? di.CurrentHz : 0UL,
            hasTc ? L"Online" : L"Offline",
            hasTc ? tc.GameMode : 0UL,
            (hasTc && tc.ReportRateMode == 2) ? L"240" : L"180",
            hasTc ? tc.DisplayRotation : 0UL);
    } else if (gCurTab == 3) {
        NP05J_RGB_STATUS rs = {};
        NP05J_HAPTIC_STATUS hs = {};
        BOOL hasR = SendIoctl(NP05J_RGB_WIN32_PATH, IOCTL_NP05J_RGB_GET_STATE, NULL, 0, &rs, sizeof(rs));
        BOOL hasH = SendIoctl(NP05J_HAP_WIN32_PATH, IOCTL_NP05J_HAPTIC_STATUS, NULL, 0, &hs, sizeof(hs));
        swprintf(buf, 2048,
            L"RGB LED Lighting & Dual AW86938 Haptics\r\n\r\n"
            L"RGB LED : %s (Mode=%lu, RGB=%u,%u,%u, Br=%u)\r\n"
            L"Haptics : %s (L=%lu, R=%lu, F0=%.1f Hz)",
            hasR ? L"Online" : L"Offline",
            hasR ? rs.Current.Mode : 0UL,
            hasR ? rs.Current.R : 0U, hasR ? rs.Current.G : 0U, hasR ? rs.Current.B : 0U,
            hasR ? rs.Current.Brightness : 0U,
            hasH ? L"Online" : L"Offline",
            hasH ? hs.LeftDetected : 0UL, hasH ? hs.RightDetected : 0UL,
            hasH ? hs.F0TargetDhz / 10.0 : 0.0);
    } else if (gCurTab == 4) {
        NP05J_AMP_STATUS as = {};
        BOOL hasA = SendIoctl(NP05J_AMP_WIN32_PATH, IOCTL_NP05J_AMP_GET_STATUS, NULL, 0, &as, sizeof(as));
        DWORD rearRot = ReadRegDw(L"SYSTEM\\CurrentControlSet\\Services\\Np05jCamRear\\Parameters", L"RotationDeg", 999);
        DWORD frontRot = ReadRegDw(L"SYSTEM\\CurrentControlSet\\Services\\Np05jCamFront\\Parameters", L"RotationDeg", 999);
        BOOL rearBin = (GetFileAttributesW(L"C:\\Windows\\System32\\drivers\\np05j_cam_rear.bin") != INVALID_FILE_ATTRIBUTES);
        BOOL frontBin = (GetFileAttributesW(L"C:\\Windows\\System32\\drivers\\np05j_cam_front.bin") != INVALID_FILE_ATTRIBUTES);
        swprintf(buf, 2048,
            L"Audio SmartPA (TFA9874) & SM8750 CAMSS Cameras\r\n\r\n"
            L"AudioAmp : %s (L=0x%04X R=0x%04X Prof=%lu Vol=%lu%%)\r\n"
            L"Rear Cam : %s (Rot=%lu deg, NJCM=%s)\r\n"
            L"FrontCam : %s (Rot=%lu deg, NJCM=%s)\r\n"
            L"Note: WCD9395 mic init defaults OFF (EnableWcd9395SafeInit=0).",
            hasA ? L"Online" : L"Offline",
            hasA ? as.LeftRev : 0U, hasA ? as.RightRev : 0U,
            hasA ? as.CurrentProfile : 0UL, hasA ? as.VolumePct : 0UL,
            rearRot != 999 ? L"Installed" : L"Missing", rearRot != 999 ? rearRot : 0UL, rearBin ? L"Present" : L"Absent",
            frontRot != 999 ? L"Installed" : L"Missing", frontRot != 999 ? frontRot : 0UL, frontBin ? L"Present" : L"Absent");
    } else {
        DWORD urs = ReadRegDw(L"SYSTEM\\CurrentControlSet\\Enum\\ACPI\\PNP0CA1\\0\\Device Parameters", L"RoleSwitchMode", 0);
        DWORD des = ReadRegDw(L"SYSTEM\\CurrentControlSet\\Services\\Np05jLink\\Parameters", L"DesiredRole", 6);
        struct { ULONG Magic, Ver, Prep, Skip, Cx, SgOk, SgTot, CkOk, CkTot, Gmu, Gated, Rsv; } gd = {};
        ULONG pd[24] = {};
        struct { ULONG Magic, Ver, Inst, Gop; ULONGLONG Fb; ULONG W, H, P, Rsv; } cd = {};
        DWORD gn = GetFirmwareEnvironmentVariableW(L"Np05jGpuDiag", L"{4E503035-4A04-4750-5544-494147000001}", &gd, sizeof(gd));
        DWORD pn = GetFirmwareEnvironmentVariableW(L"Np05jPcieDiag", L"{4E503035-4A03-5043-4945-444941470001}", pd, sizeof(pd));
        DWORD cn = GetFirmwareEnvironmentVariableW(L"Np05jCrashDiag", L"{4E503035-4A05-4352-4153-484449414701}", &cd, sizeof(cd));
        swprintf(buf, 2048,
            L"USB Role & UEFI Runtime Diagnostics\r\n\r\n"
            L"USB Role      : URS=%lu | Np05jLink Desired=%lu (1=Host, 2=Func, 6=UCM)\r\n"
            L"Np05jGpuDiag  : %s (CX=%lu Smmu=%lu/%lu Clks=%lu/%lu Gated=%lu)\r\n"
            L"Np05jPcieDiag : %s (Pcie=%lu Phy=%lu PostLTSSM=0x%08lX)\r\n"
            L"Np05jCrashDiag: %s (Inst=%lu GOP=%lu %lux%lu)\r\n"
            L"Note: Role changes write registry + flag only (no auto-reboot).",
            urs, des,
            (gn >= sizeof(gd) && gd.Magic == 0x50474A4EU) ? L"OK" : L"N/A",
            gd.Cx, gd.SgOk, gd.SgTot, gd.CkOk, gd.CkTot, gd.Gated,
            (pn >= 22U * sizeof(ULONG)) ? L"OK" : L"N/A",
            pd[5], pd[6], pd[17],
            (cn >= sizeof(cd) && cd.Magic == 0x52434A4EU) ? L"OK" : L"N/A",
            cd.Inst, cd.Gop, cd.W, cd.H);
    }
    SetWindowTextW(gInfo, buf);
}

static void SyncTabVisibility(void)
{
    for (int i = 0; i < (int)(sizeof(gButtons) / sizeof(gButtons[0])); i++) {
        if (gButtons[i].Handle) {
            ShowWindow(gButtons[i].Handle, gButtons[i].Tab == gCurTab ? SW_SHOW : SW_HIDE);
        }
    }
    RefreshInfo();
}

static void HandleCommand(int id)
{
    BOOL ok = FALSE;
    switch (id) {
    case IDB_PROF_AUTO:
    case IDB_PROF_ECO:
    case IDB_PROF_BAL:
    case IDB_PROF_RISE:
    case IDB_PROF_DIABLO: {
        NP05J_PEP_SET_PROFILE_REQ req = {};
        req.Version = NP05J_POWER_PROFILE_VERSION;
        req.Op = (id == IDB_PROF_AUTO) ? NP05J_SET_PROF_OP_SET_AUTO : NP05J_SET_PROF_OP_SET_MANUAL;
        req.Profile = (id == IDB_PROF_ECO) ? NP05J_PWR_PROF_ECO :
                      (id == IDB_PROF_RISE) ? NP05J_PWR_PROF_RISE :
                      (id == IDB_PROF_DIABLO) ? NP05J_PWR_PROF_DIABLO : NP05J_PWR_PROF_BALANCED;
        req.Enable = (id == IDB_PROF_AUTO) ? 0U : 1U;
        ok = SendIoctl(NP05J_PEP_WIN32_PATH, IOCTL_NP05J_PEP_SET_POWER_PROFILE, &req, sizeof(req), NULL, 0);
        if (!ok && id != IDB_PROF_AUTO) {
            NP05J_THERM_PROFILE_REQ pr = { req.Profile };
            ok = SendIoctl(NP05J_THERM_WIN32_PATH, IOCTL_NP05J_SET_PROFILE, &pr, sizeof(pr), NULL, 0);
        }
        SetStatusText(ok ? L"[OK] Power profile applied" : L"[ERR] Power profile failed (Admin/driver required)");
        break;
    }
    case IDB_FAN_AUTO: case IDB_FAN_OFF: case IDB_FAN_30: case IDB_FAN_60: case IDB_FAN_100: {
        NP05J_FAN_REQ fr = {};
        if (id == IDB_FAN_AUTO) { fr.Mode = 0; fr.Value = 0; }
        else { fr.Mode = 2; fr.Value = (id == IDB_FAN_OFF) ? 0 : (id == IDB_FAN_30) ? 30 : (id == IDB_FAN_60) ? 60 : 100; }
        ok = SendIoctl(NP05J_THERM_WIN32_PATH, IOCTL_NP05J_SET_FAN, &fr, sizeof(fr), NULL, 0);
        SetStatusText(ok ? L"[OK] Fan updated" : L"[ERR] Fan IOCTL failed");
        break;
    }
    case IDB_BYP_ON: case IDB_BYP_OFF: {
        NP05J_CHARGE_BYPASS_REQ br = { (id == IDB_BYP_ON) ? 1U : 0U };
        ok = SendIoctl(NP05J_CHG_WIN32_PATH, IOCTL_NP05J_CHARGE_SET_BYPASS, &br, sizeof(br), NULL, 0);
        SetStatusText(ok ? L"[OK] Charge bypass updated" : L"[ERR] Charge bypass failed");
        break;
    }
    case IDB_LIM_80: case IDB_LIM_100: {
        NP05J_CHARGE_LIMIT_REQ lr = { (id == IDB_LIM_80) ? 80U : 100U, 0U };
        ok = SendIoctl(NP05J_CHG_WIN32_PATH, IOCTL_NP05J_CHARGE_SET_LIMIT, &lr, sizeof(lr), NULL, 0);
        SetStatusText(ok ? L"[OK] Charge limit updated" : L"[ERR] Charge limit failed");
        break;
    }
    case IDB_BATT_REFRESH:
        ok = SendIoctl(NP05J_THERM_WIN32_PATH, IOCTL_NP05J_FORCE_BATT_NOTIFY, NULL, 0, NULL, 0);
        SetStatusText(ok ? L"[OK] Battery notify triggered" : L"[ERR] Battery notify failed");
        break;
    case IDB_HZ_60: case IDB_HZ_120: case IDB_HZ_144: case IDB_HZ_165: {
        ULONG hz = (id == IDB_HZ_60) ? 60 : (id == IDB_HZ_120) ? 120 : (id == IDB_HZ_144) ? 144 : 165;
        NP05J_DISP_REFRESH_REQ dr = { hz };
        ok = SendIoctl(NP05J_DISP_WIN32_PATH, IOCTL_NP05J_DISP_SET_REFRESH, &dr, sizeof(dr), NULL, 0);
        SetStatusText(ok ? L"[OK] Display refresh updated" : L"[ERR] Display refresh IOCTL failed");
        break;
    }
    case IDB_TCH_GAME_ON: case IDB_TCH_GAME_OFF: case IDB_TCH_180: case IDB_TCH_240: {
        NP05J_TOUCH_CFG tc = {};
        SendIoctl(NP05J_TOUCH_WIN32_PATH, IOCTL_NP05J_TOUCH_GET_CFG, NULL, 0, &tc, sizeof(tc));
        if (id == IDB_TCH_GAME_ON) tc.GameMode = 1;
        else if (id == IDB_TCH_GAME_OFF) tc.GameMode = 0;
        else if (id == IDB_TCH_180) tc.ReportRateMode = 1;
        else tc.ReportRateMode = 2;
        ok = SendIoctl(NP05J_TOUCH_WIN32_PATH, IOCTL_NP05J_TOUCH_SET_CFG, &tc, sizeof(tc), NULL, 0);
        SetStatusText(ok ? L"[OK] Touch config updated" : L"[ERR] Touch IOCTL failed");
        break;
    }
    case IDB_RGB_OFF: case IDB_RGB_SOLID: case IDB_RGB_BREATH: case IDB_RGB_RAINBOW: case IDB_RGB_GAMING: {
        NP05J_RGB_STATE st = {};
        st.Mode = (ULONG)(id - IDB_RGB_OFF);
        st.R = st.FanR = 0xFF; st.G = st.FanG = 0x10; st.B = st.FanB = 0x20;
        st.Brightness = 0xC0; st.FanLedEnable = (st.Mode != 0); st.Speed = 4; st.Imax = 9;
        ok = SendIoctl(NP05J_RGB_WIN32_PATH, IOCTL_NP05J_RGB_SET_STATE, &st, sizeof(st), NULL, 0);
        SetStatusText(ok ? L"[OK] RGB state updated" : L"[ERR] RGB IOCTL failed");
        break;
    }
    case IDB_HAP_CLICK: case IDB_HAP_DOUBLE: {
        NP05J_HAPTIC_PLAY_REQ pr = { 3U, 35U, 180U, (id == IDB_HAP_DOUBLE) ? 2U : 0U };
        ok = SendIoctl(NP05J_HAP_WIN32_PATH, IOCTL_NP05J_HAPTIC_PLAY, &pr, sizeof(pr), NULL, 0);
        SetStatusText(ok ? L"[OK] Haptic pulse played" : L"[ERR] Haptics IOCTL failed");
        break;
    }
    case IDB_HAP_STOP:
        ok = SendIoctl(NP05J_HAP_WIN32_PATH, IOCTL_NP05J_HAPTIC_STOP, NULL, 0, NULL, 0);
        SetStatusText(ok ? L"[OK] Haptics stopped" : L"[ERR] Haptics stop failed");
        break;
    case IDB_AUD_SPK: case IDB_AUD_GAME: {
        NP05J_AMP_PROFILE_REQ ar = { (id == IDB_AUD_GAME) ? 2U : 0U, 100U };
        ok = SendIoctl(NP05J_AMP_WIN32_PATH, IOCTL_NP05J_AMP_SET_PROFILE, &ar, sizeof(ar), NULL, 0);
        SetStatusText(ok ? L"[OK] AudioAmp profile applied" : L"[ERR] AudioAmp IOCTL failed");
        break;
    }
    case IDB_AUD_REARM:
        ok = SendIoctl(NP05J_AMP_WIN32_PATH, IOCTL_NP05J_TFA_REARM, NULL, 0, NULL, 0);
        SetStatusText(ok ? L"[OK] TFA9874 re-arm sent" : L"[ERR] TFA9874 re-arm failed");
        break;
    case IDB_USB_UCM: case IDB_USB_HOST: case IDB_USB_FUNC: {
        DWORD role = (id == IDB_USB_HOST) ? 1U : (id == IDB_USB_FUNC) ? 2U : 6U;
        BOOL o1 = WriteRegDw(L"SYSTEM\\CurrentControlSet\\Enum\\ACPI\\PNP0CA1\\0\\Device Parameters", L"RoleSwitchMode", role);
        BOOL o2 = WriteRegDw(L"SYSTEM\\CurrentControlSet\\Services\\Np05jLink\\Parameters", L"DesiredRole", role);
        SetStatusText((o1 && o2) ? L"[OK] USB role saved (reboot manually to apply)" : L"[ERR] Admin required to change USB role");
        break;
    }
    case IDB_DIAG_REFRESH:
        SetStatusText(L"Diagnostics refreshed");
        break;
    default:
        break;
    }
    RefreshInfo();
}

static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_CREATE: {
        gBrBg = CreateSolidBrush(COL_BG);
        gBrCard = CreateSolidBrush(COL_CARD);
        gFontUi = CreateFontW(-15, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");
        gFontMono = CreateFontW(-14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, FIXED_PITCH, L"Consolas");
        gFontTitle = CreateFontW(-20, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");

        HWND hdr = CreateWindowExW(0, L"STATIC", L"NP05J REDMAGIC Astra Control Center",
            WS_CHILD | WS_VISIBLE, 20, 12, 680, 30, hwnd, NULL, NULL, NULL);
        SendMessageW(hdr, WM_SETFONT, (WPARAM)gFontTitle, TRUE);

        gTab = CreateWindowExW(0, WC_TABCONTROLW, L"",
            WS_CHILD | WS_VISIBLE | TCS_TABS, 16, 48, 708, 34, hwnd, (HMENU)(UINT_PTR)IDC_TAB, NULL, NULL);
        SendMessageW(gTab, WM_SETFONT, (WPARAM)gFontUi, TRUE);
        static const LPCWSTR kTabs[6] = {
            L"Power", L"Fan & Charge", L"Display & Touch", L"RGB & Haptics", L"Audio & Camera", L"USB & UEFI"
        };
        for (int i = 0; i < 6; i++) {
            TCITEMW ti = {};
            ti.mask = TCIF_TEXT;
            ti.pszText = (LPWSTR)kTabs[i];
            SendMessageW(gTab, TCM_INSERTITEMW, (WPARAM)i, (LPARAM)&ti);
        }

        gInfo = CreateWindowExW(0, L"STATIC", L"Loading hardware telemetry...",
            WS_CHILD | WS_VISIBLE | SS_LEFT, 26, 98, 688, 190, hwnd, (HMENU)(UINT_PTR)IDC_INFO_LABEL, NULL, NULL);
        SendMessageW(gInfo, WM_SETFONT, (WPARAM)gFontMono, TRUE);

        for (int i = 0; i < (int)(sizeof(gButtons) / sizeof(gButtons[0])); i++) {
            gButtons[i].Handle = CreateWindowExW(0, L"BUTTON", gButtons[i].Text,
                WS_CHILD | BS_PUSHBUTTON,
                gButtons[i].X, gButtons[i].Y, gButtons[i].W, gButtons[i].H,
                hwnd, (HMENU)(UINT_PTR)gButtons[i].Id, NULL, NULL);
            SendMessageW(gButtons[i].Handle, WM_SETFONT, (WPARAM)gFontUi, TRUE);
        }

        gStatus = CreateWindowExW(0, L"STATIC", L"Ready (direct Win32 DeviceIoControl)",
            WS_CHILD | WS_VISIBLE, 20, 424, 700, 24, hwnd, (HMENU)(UINT_PTR)IDC_STATUS_BAR, NULL, NULL);
        SendMessageW(gStatus, WM_SETFONT, (WPARAM)gFontUi, TRUE);

        EnableSysEnvPriv();
        SyncTabVisibility();
        SetTimer(hwnd, TIMER_REFRESH_ID, 1000, NULL);
        return 0;
    }
    case WM_CTLCOLORSTATIC: {
        HDC hdc = (HDC)wp;
        HWND ctrl = (HWND)lp;
        SetTextColor(hdc, (ctrl == gStatus) ? COL_ACCENT : COL_TEXT);
        if (ctrl == gInfo) {
            SetBkColor(hdc, COL_CARD);
            return (LRESULT)gBrCard;
        }
        SetBkColor(hdc, COL_BG);
        return (LRESULT)gBrBg;
    }
    case WM_ERASEBKGND: {
        RECT rc;
        GetClientRect(hwnd, &rc);
        FillRect((HDC)wp, &rc, gBrBg);
        RECT card = { 16, 88, 724, 412 };
        FillRect((HDC)wp, &card, gBrCard);
        return 1;
    }
    case WM_NOTIFY: {
        NMHDR *nh = (NMHDR *)lp;
        if (nh && nh->idFrom == IDC_TAB && nh->code == TCN_SELCHANGE) {
            gCurTab = (int)SendMessageW(gTab, TCM_GETCURSEL, 0, 0);
            SyncTabVisibility();
        }
        return 0;
    }
    case WM_COMMAND:
        HandleCommand(LOWORD(wp));
        return 0;
    case WM_TIMER:
        if (wp == TIMER_REFRESH_ID && IsWindowVisible(hwnd)) {
            RefreshInfo();
        }
        return 0;
    case WM_DESTROY:
        KillTimer(hwnd, TIMER_REFRESH_ID);
        if (gBrBg) DeleteObject(gBrBg);
        if (gBrCard) DeleteObject(gBrCard);
        if (gFontUi) DeleteObject(gFontUi);
        if (gFontMono) DeleteObject(gFontMono);
        if (gFontTitle) DeleteObject(gFontTitle);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static WNDPROC volatile gWndProcAnchor = WndProc;

extern "C" void WinMainCRTStartup(void)
{
    (void)gGuiVersion;
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_TAB_CLASSES };
    InitCommonControlsEx(&icc);

    HINSTANCE hInst = GetModuleHandleW(NULL);
    WNDCLASSEXW wc = {};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = gWndProcAnchor;
    wc.hInstance = hInst;
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.lpszClassName = L"Np05jCcGuiClass";
    wc.hbrBackground = NULL;
    RegisterClassExW(&wc);

    HWND hwnd = CreateWindowExW(
        0, L"Np05jCcGuiClass", L"NP05J REDMAGIC Astra Control Center",
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
        CW_USEDEFAULT, CW_USEDEFAULT, 756, 496,
        NULL, NULL, hInst, NULL);
    ShowWindow(hwnd, SW_SHOW);
    UpdateWindow(hwnd);

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    ExitProcess((UINT)msg.wParam);
}
