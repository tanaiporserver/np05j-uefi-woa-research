/*
 * np05jlink.c — NP05J SM8750P USB-Device-Mode Recovery Service (LocalSystem)
 * Derived from TB522FU-UEFI mojito_link.c, adapted for NP05J:
 *   - VID 0x1209 / PID 0x8753, Interface GUID {6D1E0B9A-4C2F-4B8E-9A8A-5E2F1C3D8750}
 *   - Targets ACPI\PNP0CA1\0\Device Parameters\RoleSwitchMode
 *   - Default DesiredRole = 6 (UCM-Auto; stays idle, never breaks DP Alt-Mode or USB Host)
 *   - Only activates USBFN bulk RPC when DesiredRole == 2 (Function mode)
 *   - Optional HKLM\...\Services\Np05jLink\Parameters\AuthToken (REG_SZ):
 *       when non-empty, EXEC(2)/READ(3)/WRITE(4)/SET_ROLE(5) require prior AUTH(0x10)
 *   - Watches C:\ProgramData\Np05jLink\force_{function,host,ucm}.flag
 *       (never force-reboots unless AutoRebootOnRoleSwitch=1 or force_reboot.flag exists)
 */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <cfgmgr32.h>

#define NP05JLINK_VID        0x1209U
#define NP05JLINK_PID        0x8753U
#define MAX_FRAME            60000UL
#define IOCTL_CLASS_INFO_EX  0x22C03AUL
#define IOCTL_ACTIVATE       0x22C02CUL
#define IOCTL_TRANSFER_OUT   0x22C016UL
#define IOCTL_TRANSFER_INZLP 0x22C011UL

#define ROLE_HOST            1UL
#define ROLE_FUNCTION        2UL
#define ROLE_UCM_AUTO        6UL

#define OP_PING              1U
#define OP_EXEC              2U
#define OP_READ              3U
#define OP_WRITE             4U
#define OP_SET_ROLE          5U
#define OP_AUTH              0x10U

static const GUID kIfaceGuid = {
    0x6D1E0B9AUL, 0x4C2FU, 0x4B8EU, { 0x9AU, 0x8AU, 0x5EU, 0x2FU, 0x1CU, 0x3DU, 0x87U, 0x50U }
};

static const wchar_t *kUrsKey = L"SYSTEM\\CurrentControlSet\\Enum\\ACPI\\PNP0CA1\\0\\Device Parameters";
static const wchar_t *kSvcKey = L"SYSTEM\\CurrentControlSet\\Services\\Np05jLink\\Parameters";
static const wchar_t *kFlagFunc   = L"C:\\ProgramData\\Np05jLink\\force_function.flag";
static const wchar_t *kFlagHost   = L"C:\\ProgramData\\Np05jLink\\force_host.flag";
static const wchar_t *kFlagUcm    = L"C:\\ProgramData\\Np05jLink\\force_ucm.flag";
static const wchar_t *kFlagReboot = L"C:\\ProgramData\\Np05jLink\\force_reboot.flag";

static volatile LONG gStop = 0;
static SERVICE_STATUS_HANDLE gSvcHandle = NULL;
static HANDLE gIoEvent = NULL;
static BOOL gSessionAuthed = FALSE;
static char gAuthToken[128] = { 0 };
static DWORD gAuthTokenLen = 0;

/* Non-zero initialized .data anchor for clean .reloc/.data RawData */
static volatile DWORD gVersionTag = 0x01000000U;

static void Put32(BYTE *b, DWORD v) {
    b[0] = (BYTE)v; b[1] = (BYTE)(v >> 8); b[2] = (BYTE)(v >> 16); b[3] = (BYTE)(v >> 24);
}
static DWORD Get32(const BYTE *b) {
    return (DWORD)b[0] | ((DWORD)b[1] << 8) | ((DWORD)b[2] << 16) | ((DWORD)b[3] << 24);
}
static DWORD WLen(const wchar_t *s) { DWORD n = 0; while (s && s[n]) n++; return n; }
static void WCopy(wchar_t *d, const wchar_t *s, DWORD cap) {
    DWORD i = 0; while (s && s[i] && i + 1 < cap) { d[i] = s[i]; i++; } if (cap) d[i] = 0;
}
static void AtoW(wchar_t *d, const char *s, DWORD cap) {
    DWORD i = 0; while (s && s[i] && i + 1 < cap) { d[i] = (wchar_t)(BYTE)s[i]; i++; } if (cap) d[i] = 0;
}

static HKEY OpenCreateHk(const wchar_t *path) {
    HKEY k = NULL; DWORD disp = 0;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, path, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, &disp) != ERROR_SUCCESS) return NULL;
    return k;
}
static void RegSetDw(const wchar_t *path, const wchar_t *name, DWORD val) {
    HKEY k = OpenCreateHk(path); if (!k) return;
    RegSetValueExW(k, name, 0, REG_DWORD, (const BYTE *)&val, 4);
    RegFlushKey(k);
    RegCloseKey(k);
}
static void RegSetSz(const wchar_t *path, const wchar_t *name, const wchar_t *val) {
    HKEY k = OpenCreateHk(path); if (!k) return;
    RegSetValueExW(k, name, 0, REG_SZ, (const BYTE *)val, (WLen(val) + 1) * 2);
    RegCloseKey(k);
}
static void RegSetBin(const wchar_t *path, const wchar_t *name, const BYTE *data, DWORD len) {
    HKEY k = OpenCreateHk(path); if (!k) return;
    RegSetValueExW(k, name, 0, REG_BINARY, data, len);
    RegCloseKey(k);
}
static void RegSetMulti(const wchar_t *path, const wchar_t *name, const wchar_t *val) {
    BYTE buf[64]; DWORD l = WLen(val);
    DWORD n = (l + 2) * 2;
    if (n > sizeof(buf)) n = sizeof(buf);
    ZeroMemory(buf, sizeof(buf));
    CopyMemory(buf, val, l * 2);
    HKEY k = OpenCreateHk(path); if (!k) return;
    RegSetValueExW(k, name, 0, REG_MULTI_SZ, buf, n);
    RegCloseKey(k);
}
static DWORD RegGetDw(const wchar_t *path, const wchar_t *name, DWORD defVal) {
    HKEY k = NULL; DWORD val = defVal, sz = 4, type = 0;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &k) != ERROR_SUCCESS || !k) return defVal;
    if (RegQueryValueExW(k, name, NULL, &type, (BYTE *)&val, &sz) != ERROR_SUCCESS || type != REG_DWORD || sz != 4) val = defVal;
    RegCloseKey(k);
    return val;
}
static void LoadAuthToken(void) {
    HKEY k = NULL; wchar_t wbuf[128]; DWORD sz = sizeof(wbuf), type = 0;
    ZeroMemory(gAuthToken, sizeof(gAuthToken));
    gAuthTokenLen = 0;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kSvcKey, 0, KEY_READ, &k) != ERROR_SUCCESS || !k) return;
    if (RegQueryValueExW(k, L"AuthToken", NULL, &type, (BYTE *)wbuf, &sz) == ERROR_SUCCESS && type == REG_SZ) {
        DWORD i = 0;
        while (i < 127 && wbuf[i] != 0) {
            gAuthToken[i] = (char)(wbuf[i] & 0xFF);
            i++;
        }
        gAuthToken[i] = 0;
        gAuthTokenLen = i;
    }
    RegCloseKey(k);
}

static BOOL AuthOk(void) {
    return (gAuthTokenLen == 0) || gSessionAuthed;
}

static BOOL CtEquals(const BYTE *a, const char *b, DWORD len) {
    BYTE diff = 0;
    for (DWORD i = 0; i < len; i++) diff |= (BYTE)(a[i] ^ (BYTE)b[i]);
    return diff == 0;
}

static void LogLine(const char *s) {
    HANDLE h = CreateFileW(L"C:\\Windows\\Temp\\np05j_link.log", FILE_APPEND_DATA,
        FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return;
    DWORD n = 0, wr = 0;
    while (s && s[n]) n++;
    if (n) WriteFile(h, s, n, &wr, NULL);
    CloseHandle(h);
}

static BOOL FlagPresent(LPCWSTR path) {
    DWORD attr = GetFileAttributesW(path);
    return (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) == 0);
}
static BOOL ConsumeFlag(LPCWSTR path) {
    if (!FlagPresent(path)) return FALSE;
    DeleteFileW(path);
    return TRUE;
}

static void ConfigureUsbfn(void) {
    static const BYTE desc[] = {
        9, 4, 0, 0, 2, 0xFF, 0, 0, 0,
        7, 5, 0x81, 2, 0, 2, 0,
        7, 5, 0x01, 2, 0, 2, 0
    };
    const wchar_t *base = L"SYSTEM\\CurrentControlSet\\Control\\USBFN";
    HKEY d = OpenCreateHk(L"SYSTEM\\CurrentControlSet\\Control\\USBFN\\Default");
    if (d) RegCloseKey(d);
    RegSetDw(base, L"idVendor", NP05JLINK_VID);
    RegSetDw(base, L"idProduct", NP05JLINK_PID);
    RegSetDw(base, L"bcdDevice", 0x0100U);
    RegSetSz(base, L"ManufacturerString", L"NP05J-WoA");
    RegSetSz(base, L"ProductString", L"NP05J Recovery Link");
    RegSetSz(base, L"SerialNumberString", L"NP05JLINK01");
    RegSetSz(base, L"CurrentConfiguration", L"Np05jLink");
    RegSetMulti(L"SYSTEM\\CurrentControlSet\\Control\\USBFN\\Configurations\\Default", L"InterfaceList", L"GenericUsbFn");
    RegSetMulti(L"SYSTEM\\CurrentControlSet\\Control\\USBFN\\Configurations\\Np05jLink", L"InterfaceList", L"GenericUsbFn");
    RegSetSz(L"SYSTEM\\CurrentControlSet\\Control\\USBFN\\Interfaces\\GenericUsbFn", L"InterfaceGuid",
             L"{6D1E0B9A-4C2F-4B8E-9A8A-5E2F1C3D8750}");
    RegSetBin(L"SYSTEM\\CurrentControlSet\\Control\\USBFN\\Interfaces\\GenericUsbFn", L"InterfaceDescriptor",
              desc, sizeof(desc));
    HKEY ik = OpenCreateHk(L"SYSTEM\\CurrentControlSet\\Control\\USBFN\\Interfaces\\GenericUsbFn");
    if (ik) { RegDeleteValueW(ik, L"InterfaceNumber"); RegCloseKey(ik); }
}

static void MaybeRebootForRole(void) {
    if (!ConsumeFlag(kFlagReboot) && RegGetDw(kSvcKey, L"AutoRebootOnRoleSwitch", 0) == 0) {
        LogLine("role updated (no auto-reboot; reboot manually to apply)\r\n");
        return;
    }
    STARTUPINFOW si; PROCESS_INFORMATION pi;
    wchar_t cmd[64];
    ZeroMemory(&si, sizeof(si)); si.cb = sizeof(si);
    ZeroMemory(&pi, sizeof(pi));
    WCopy(cmd, L"shutdown.exe /r /t 2 /f", 64);
    LogLine("rebooting for USB role switch\r\n");
    if (CreateProcessW(L"C:\\Windows\\System32\\shutdown.exe", cmd, NULL, NULL, FALSE,
            CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

static void ApplyRoleSwitch(DWORD role, const char *why) {
    LogLine(why);
    RegSetDw(kUrsKey, L"RoleSwitchMode", role);
    RegSetDw(kSvcKey, L"DesiredRole", role);
    RegSetDw(kSvcKey, L"PendingRole", role);
    MaybeRebootForRole();
}

static BOOL CheckFlags(void) {
    if (ConsumeFlag(kFlagFunc)) { ApplyRoleSwitch(ROLE_FUNCTION, "flag -> function(2)\r\n"); return TRUE; }
    if (ConsumeFlag(kFlagHost)) { ApplyRoleSwitch(ROLE_HOST,     "flag -> host(1)\r\n");     return TRUE; }
    if (ConsumeFlag(kFlagUcm))  { ApplyRoleSwitch(ROLE_UCM_AUTO, "flag -> ucm-auto(6)\r\n"); return TRUE; }
    return FALSE;
}

static int IoCall(HANDLE h, DWORD code, void *in, DWORD inLen, void *out, DWORD outLen, DWORD timeoutMs, DWORD *gotOut) {
    OVERLAPPED ov; DWORD got = 0; BOOL ok; DWORD err = 0;
    ZeroMemory(&ov, sizeof(ov));
    ov.hEvent = gIoEvent;
    ResetEvent(gIoEvent);
    ok = DeviceIoControl(h, code, in, inLen, out, outLen, &got, &ov);
    err = ok ? 0 : GetLastError();
    if (!ok && err == ERROR_IO_PENDING) {
        DWORD w = WaitForSingleObject(gIoEvent, timeoutMs);
        if (w == WAIT_OBJECT_0) {
            ok = GetOverlappedResult(h, &ov, &got, TRUE);
            if (!ok) err = GetLastError();
        } else {
            CancelIoEx(h, &ov);
            WaitForSingleObject(gIoEvent, 2000);
            if (gotOut) *gotOut = 0;
            return -1;
        }
    }
    if (gotOut) *gotOut = got;
    return ok ? 0 : -(int)(err ? err : 1);
}

static BOOL FindIface(wchar_t *out, DWORD maxW) {
    DWORD len = 0;
    if (CM_Get_Device_Interface_List_SizeW(&len, (LPGUID)&kIfaceGuid, NULL, 0) != CR_SUCCESS || len <= 1 || len > maxW)
        return FALSE;
    if (CM_Get_Device_Interface_ListW((LPGUID)&kIfaceGuid, NULL, out, len, 0) != CR_SUCCESS)
        return FALSE;
    out[maxW - 1] = 0;
    return out[0] != 0;
}

static BOOL GetPipes(HANDLE h, DWORD *pipeIn, DWORD *pipeOut) {
    static BYTE buf[4096];
    DWORD got = 0;
    ZeroMemory(buf, sizeof(buf));
    if (IoCall(h, IOCTL_CLASS_INFO_EX, NULL, 0, buf, sizeof(buf), 3000, &got) != 0) return FALSE;
    *pipeIn = *pipeOut = 0xFFFFFFFFUL;
    for (int sp = 2; sp >= 0; sp--) {
        DWORD base = (DWORD)sp * 196, cnt = buf[base + 2];
        for (DWORD i = 0; i < cnt && i < 16; i++) {
            DWORD p = base + 4 + i * 12;
            BYTE addr = buf[p + 2], attr = buf[p + 3];
            DWORD id = Get32(buf + p + 8);
            if ((attr & 3) != 2) continue;
            if (addr & 0x80) *pipeIn = id; else *pipeOut = id;
        }
        if (*pipeIn != 0xFFFFFFFFUL || *pipeOut != 0xFFFFFFFFUL) break;
    }
    return (*pipeIn != 0xFFFFFFFFUL && *pipeOut != 0xFFFFFFFFUL);
}

static DWORD RunCommand(const char *cmd, BYTE *out, DWORD cap, DWORD *outLen) {
    static wchar_t wcmd[4096];
    HANDLE hRead = NULL, hWrite = NULL;
    SECURITY_ATTRIBUTES sa; STARTUPINFOW si; PROCESS_INFORMATION pi;
    DWORD start, ec = 0xEE000000UL, total = 0;
    *outLen = 0;
    WCopy(wcmd, L"cmd.exe /c ", 4096);
    DWORD base = WLen(wcmd);
    AtoW(wcmd + base, cmd, 4096 - base);
    sa.nLength = sizeof(sa); sa.lpSecurityDescriptor = NULL; sa.bInheritHandle = TRUE;
    if (!CreatePipe(&hRead, &hWrite, &sa, 0)) return 0xEE000001UL;
    SetHandleInformation(hRead, HANDLE_FLAG_INHERIT, 0);
    ZeroMemory(&si, sizeof(si)); si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = hWrite; si.hStdError = hWrite;
    ZeroMemory(&pi, sizeof(pi));
    if (!CreateProcessW(L"C:\\Windows\\System32\\cmd.exe", wcmd, NULL, NULL, TRUE,
            CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        CloseHandle(hWrite); CloseHandle(hRead); return 0xEE000002UL;
    }
    CloseHandle(hWrite);
    start = GetTickCount();
    for (;;) {
        DWORD avail = 0, got = 0;
        if (PeekNamedPipe(hRead, NULL, 0, NULL, &avail, NULL) && avail > 0) {
            BYTE tmp[4096];
            DWORD want = avail > sizeof(tmp) ? sizeof(tmp) : avail;
            if (ReadFile(hRead, tmp, want, &got, NULL) && got > 0) {
                if (total < cap) {
                    DWORD n = cap - total; if (n > got) n = got;
                    CopyMemory(out + total, tmp, n); total += n;
                }
                continue;
            }
        }
        if (WaitForSingleObject(pi.hProcess, 10) == WAIT_OBJECT_0) {
            DWORD avail2 = 0;
            if (PeekNamedPipe(hRead, NULL, 0, NULL, &avail2, NULL) && avail2 > 0) continue;
            break;
        }
        if (gStop) { TerminateProcess(pi.hProcess, 1); break; }
        if (GetTickCount() - start > 120000UL) { TerminateProcess(pi.hProcess, 1); ec = 0xEE000003UL; break; }
    }
    GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess); CloseHandle(hRead);
    *outLen = total;
    return ec;
}

static void ReadFileCmd(const BYTE *data, DWORD len, BYTE *resp, DWORD *respLen) {
    if (len < 8) { Put32(resp, ERROR_INVALID_PARAMETER); *respLen = 4; return; }
    DWORD off = Get32(data), maxlen = Get32(data + 4);
    DWORD plen = len - 8; if (plen > 511) plen = 511;
    wchar_t wpath[512]; ZeroMemory(wpath, sizeof(wpath));
    for (DWORD i = 0; i < plen; i++) wpath[i] = (wchar_t)(BYTE)data[8 + i];
    if (maxlen > MAX_FRAME - 8) maxlen = MAX_FRAME - 8;
    HANDLE h = CreateFileW(wpath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) { Put32(resp, GetLastError()); *respLen = 4; return; }
    if (off) SetFilePointer(h, (LONG)off, NULL, FILE_BEGIN);
    DWORD got = 0;
    if (maxlen > 0) ReadFile(h, resp + 8, maxlen, &got, NULL);
    CloseHandle(h);
    Put32(resp, 0); Put32(resp + 4, got);
    *respLen = 8 + got;
}

static void WriteFileCmd(const BYTE *data, DWORD len, BYTE *resp, DWORD *respLen) {
    if (len < 5) { Put32(resp, ERROR_INVALID_PARAMETER); *respLen = 4; return; }
    DWORD off = Get32(data);
    const BYTE *p = data + 4; DWORD n = len - 4, i = 0;
    while (i < n && p[i]) i++;
    if (i == 0 || i >= n || i > 511) { Put32(resp, ERROR_INVALID_PARAMETER); *respLen = 4; return; }
    wchar_t wpath[512]; ZeroMemory(wpath, sizeof(wpath));
    for (DWORD j = 0; j < i; j++) wpath[j] = (wchar_t)(BYTE)p[j];
    HANDLE h = CreateFileW(wpath, GENERIC_WRITE, 0, NULL, off ? OPEN_EXISTING : CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) { Put32(resp, GetLastError()); *respLen = 4; return; }
    if (off) SetFilePointer(h, (LONG)off, NULL, FILE_BEGIN);
    DWORD rem = n - i - 1, written = 0;
    if (rem && !WriteFile(h, p + i + 1, rem, &written, NULL)) Put32(resp, GetLastError());
    else Put32(resp, 0);
    Put32(resp + 4, written);
    CloseHandle(h);
    *respLen = 8;
}

static int SendReply(HANDLE h, DWORD pipeIn, const BYTE *payload, DWORD len) {
    static BYTE frame[65536];
    DWORD total = 4 + len, got = 0;
    if (total > sizeof(frame) || total > 65000) return -1;
    Put32(frame, len);
    CopyMemory(frame + 4, payload, len);
    return IoCall(h, IOCTL_TRANSFER_INZLP, &pipeIn, 4, frame, total, 5000, &got);
}

static int HandleRequest(HANDLE h, DWORD pipeIn, const BYTE *payload, DWORD len) {
    static BYTE resp[MAX_FRAME + 16];
    DWORD respLen = 0, outLen = 0;
    if (len < 1) return 0;
    BYTE op = payload[0];
    if (op == OP_PING) {
        const char *msg = (gAuthTokenLen > 0) ? "np05j-link v1 (auth-required)\n" : "np05j-link v1\n";
        DWORD ml = 0; while (msg[ml]) ml++;
        Put32(resp, 0);
        CopyMemory(resp + 4, msg, ml);
        respLen = 4 + ml;
    } else if (op == OP_AUTH) {
        if (gAuthTokenLen == 0) {
            gSessionAuthed = TRUE;
            Put32(resp, 0); respLen = 4;
        } else if (len - 1 == gAuthTokenLen && CtEquals(payload + 1, gAuthToken, gAuthTokenLen)) {
            gSessionAuthed = TRUE;
            Put32(resp, 0); respLen = 4;
        } else {
            gSessionAuthed = FALSE;
            Put32(resp, ERROR_ACCESS_DENIED); respLen = 4;
        }
    } else if (!AuthOk()) {
        Put32(resp, ERROR_ACCESS_DENIED); respLen = 4;
    } else if (op == OP_EXEC) {
        static char cmd[4096];
        DWORD n = len - 1; if (n >= sizeof(cmd)) n = sizeof(cmd) - 1;
        CopyMemory(cmd, payload + 1, n); cmd[n] = 0;
        DWORD ec = RunCommand(cmd, resp + 8, MAX_FRAME - 8, &outLen);
        Put32(resp, 0); Put32(resp + 4, ec);
        respLen = 8 + outLen;
    } else if (op == OP_READ) {
        ReadFileCmd(payload + 1, len - 1, resp, &respLen);
    } else if (op == OP_WRITE) {
        WriteFileCmd(payload + 1, len - 1, resp, &respLen);
    } else if (op == OP_SET_ROLE && len >= 5) {
        DWORD role = Get32(payload + 1);
        if (role == ROLE_HOST || role == ROLE_FUNCTION || role == ROLE_UCM_AUTO) {
            Put32(resp, 0); respLen = 4;
            SendReply(h, pipeIn, resp, respLen);
            ApplyRoleSwitch(role, "rpc -> set_role\r\n");
            return 0;
        }
        Put32(resp, ERROR_INVALID_PARAMETER); respLen = 4;
    } else {
        Put32(resp, ERROR_INVALID_FUNCTION); respLen = 4;
    }
    return SendReply(h, pipeIn, resp, respLen);
}

static void LinkLoop(HANDLE h, DWORD pipeIn, DWORD pipeOut) {
    static BYTE rx[131072];
    static BYTE buf[65536];
    DWORD rxlen = 0, errors = 0, lastFlagCheck = 0;
    gSessionAuthed = FALSE;
    while (!gStop) {
        DWORD now = GetTickCount();
        if (now - lastFlagCheck > 1000) {
            lastFlagCheck = now;
            if (CheckFlags()) return;
        }
        DWORD inpipe = pipeOut, got = 0;
        int rc = IoCall(h, IOCTL_TRANSFER_OUT, &inpipe, 4, buf, sizeof(buf), 500, &got);
        if (rc == 0) {
            errors = 0;
            if (got > 0) {
                if (rxlen + got > sizeof(rx)) { rxlen = 0; }
                else { CopyMemory(rx + rxlen, buf, got); rxlen += got; }
                while (rxlen >= 4) {
                    DWORD flen = Get32(rx);
                    if (flen == 0 || flen > MAX_FRAME) { rxlen = 0; break; }
                    if (rxlen < 4 + flen) break;
                    if (HandleRequest(h, pipeIn, rx + 4, flen) != 0) { rxlen = 0; return; }
                    rxlen -= 4 + flen;
                    if (rxlen) MoveMemory(rx, rx + 4 + flen, rxlen);
                }
            }
        } else if (rc == -1) {
            errors = 0;
        } else {
            if (rc != -170 && rc != -995) {
                if (++errors > 50) return;
            } else {
                errors = 0;
            }
            Sleep(250);
        }
    }
}

static void WorkerLoop(void) {
    LoadAuthToken();
    DWORD role = RegGetDw(kSvcKey, L"DesiredRole", ROLE_UCM_AUTO);
    if (role != ROLE_HOST && role != ROLE_FUNCTION && role != ROLE_UCM_AUTO) role = ROLE_UCM_AUTO;
    RegSetDw(kSvcKey, L"DesiredRole", role);
    RegSetDw(kSvcKey, L"CurrentRole", role);
    if (role != ROLE_FUNCTION) {
        LogLine("idle (DesiredRole != 2; UCM-Auto/Host preserved)\r\n");
        while (!gStop) {
            if (CheckFlags()) return;
            Sleep(1000);
        }
        return;
    }
    ConfigureUsbfn();
    LogLine("usbfn configured (1209:8753, function mode)\r\n");
    while (!gStop) {
        if (CheckFlags()) return;
        wchar_t path[512];
        if (!FindIface(path, 512)) { Sleep(2000); continue; }
        HANDLE h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
            NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        if (h == INVALID_HANDLE_VALUE) { Sleep(1000); continue; }
        DWORD pin = 0, pout = 0;
        if (!GetPipes(h, &pin, &pout)) { CloseHandle(h); Sleep(1000); continue; }
        if (IoCall(h, IOCTL_ACTIVATE, NULL, 0, NULL, 0, 3000, NULL) != 0) {
            CloseHandle(h); Sleep(1000); continue;
        }
        LinkLoop(h, pin, pout);
        CloseHandle(h);
        Sleep(1000);
    }
}

static DWORD WINAPI SvcCtrl(DWORD ctrl, DWORD, LPVOID, LPVOID) {
    if (ctrl == SERVICE_CONTROL_STOP || ctrl == SERVICE_CONTROL_SHUTDOWN) InterlockedExchange(&gStop, 1);
    return NO_ERROR;
}

static void SetSvc(DWORD state, DWORD accept) {
    SERVICE_STATUS ss;
    ZeroMemory(&ss, sizeof(ss));
    ss.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    ss.dwCurrentState = state;
    ss.dwControlsAccepted = accept;
    SetServiceStatus(gSvcHandle, &ss);
}

static void WINAPI ServiceMain(DWORD, LPWSTR *) {
    InterlockedExchange(&gStop, 0);
    gSvcHandle = RegisterServiceCtrlHandlerExW(L"Np05jLink", SvcCtrl, NULL);
    if (!gSvcHandle) return;
    SetSvc(SERVICE_START_PENDING, 0);
    gIoEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!gIoEvent) { SetSvc(SERVICE_STOPPED, 0); return; }
    SetSvc(SERVICE_RUNNING, SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN);
    WorkerLoop();
    CloseHandle(gIoEvent);
    SetSvc(SERVICE_STOPPED, 0);
}

static void (WINAPI * volatile gSvcAnchor)(DWORD, LPWSTR *) = ServiceMain;

extern "C" void mainCRTStartup(void) {
    (void)gVersionTag;
    SERVICE_TABLE_ENTRYW table[2];
    table[0].lpServiceName = (LPWSTR)L"Np05jLink";
    table[0].lpServiceProc = gSvcAnchor;
    table[1].lpServiceName = NULL;
    table[1].lpServiceProc = NULL;
    StartServiceCtrlDispatcherW(table);
    ExitProcess(0);
}
