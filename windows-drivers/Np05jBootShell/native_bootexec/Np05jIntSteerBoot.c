/** @file
  Np05jIntSteerBoot.c — Autonomous Windows Native BootExecute Enforcer (ARM64) v2.1

  Runs inside smss.exe (BootExecute) AFTER Boot-Start qcpep8750.sys probes the UEFI KEP5
  mailbox and writes HKLM\SYSTEM\CurrentControlSet\Control\NP05J\Kep5Active.

  v2.1 KEP5-Aware Fail-Closed Policy:
    - Reads HKLM\SYSTEM\CurrentControlSet\Control\NP05J\Kep5Active (REG_DWORD, default 0):
        * Kep5Active == 1 (KEP5 GICv3 pre-mask verified active):
            - Enforce INTSTEERMODE = 6 (Unparked Processors Only, or user SteeringMode override).
            - DO NOT clobber CPMINCORES, CPMINCORES1, or INTSTEERLOAD back to 100 so
              PPMSettings-8750Profiles.wd.ppkg (16 / 0 / 50) unlocks asymmetric core parking!
        * Kep5Active == 0 (or absent — old/rescue UEFI):
            - FAIL-CLOSED: enforce INTSTEERMODE = 4 (Lock Interrupt Routing),
              INTSTEERLOAD = 100, CPMINCORES = 100, CPMINCORES1 = 100!
    - Always enforces HiberbootEnabled = 0 (Control\Session Manager\Power).
    - Keeps v2.0 Anti-Hang Fix: zero NtDisplayString(), strict read-before-write idempotency,
      snapshot scheme GUIDs before writing.

  User override:
    HKLM\SYSTEM\CurrentControlSet\Control\NP05J\IntSteerBoot\SteeringMode (REG_DWORD, 0..6)

  Always terminates cleanly via NtTerminateProcess((HANDLE)-1, 0).
**/

#include <stdint.h>
#include <stddef.h>

typedef uint8_t   UINT8;
typedef uint16_t  UINT16, WCHAR;
typedef uint32_t  UINT32, ULONG;
typedef uint64_t  UINT64, ULONG_PTR;
typedef int32_t   NTSTATUS;
typedef void     *HANDLE, *PVOID;

#define NTAPI __stdcall
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#define STATUS_NO_MORE_ENTRIES ((NTSTATUS)0x8000001A)

#define OBJ_CASE_INSENSITIVE    0x00000040U
#define REG_DWORD               4U
#define REG_OPTION_NON_VOLATILE 0U
#define KEY_QUERY_VALUE         0x0001U
#define KEY_SET_VALUE           0x0002U
#define KEY_CREATE_SUB_KEY      0x0004U
#define KEY_ENUMERATE_SUB_KEYS  0x0008U
#define KEY_READ_ONLY           (0x00020000U | KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS)
#define KEY_READ_WRITE          (0x00020000U | KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_CREATE_SUB_KEY | KEY_ENUMERATE_SUB_KEYS)

typedef struct {
  UINT16  Length;
  UINT16  MaximumLength;
  UINT32  Pad;
  WCHAR  *Buffer;
} UNICODE_STRING;

typedef struct {
  UINT32          Length;
  UINT32          Pad0;
  HANDLE          RootDirectory;
  UNICODE_STRING *ObjectName;
  UINT32          Attributes;
  UINT32          Pad1;
  PVOID           SecurityDescriptor;
  PVOID           SecurityQualityOfService;
} OBJECT_ATTRIBUTES;

typedef struct {
  int64_t LastWriteTime;
  UINT32  TitleIndex;
  UINT32  NameLength;
  WCHAR   Name[1];
} KEY_BASIC_INFORMATION;

typedef struct {
  UINT32  TitleIndex;
  UINT32  Type;
  UINT32  DataLength;
  UINT8   Data[1];
} KEY_VALUE_PARTIAL_INFORMATION;

__declspec(dllimport) NTSTATUS NTAPI NtOpenKey(HANDLE *KeyHandle, ULONG DesiredAccess, OBJECT_ATTRIBUTES *ObjectAttributes);
__declspec(dllimport) NTSTATUS NTAPI NtCreateKey(
  HANDLE *KeyHandle, ULONG DesiredAccess, OBJECT_ATTRIBUTES *ObjectAttributes,
  ULONG TitleIndex, UNICODE_STRING *Class, ULONG CreateOptions, ULONG *Disposition
);
__declspec(dllimport) NTSTATUS NTAPI NtEnumerateKey(
  HANDLE KeyHandle, ULONG Index, ULONG KeyInformationClass, PVOID KeyInformation, ULONG Length, ULONG *ResultLength
);
__declspec(dllimport) NTSTATUS NTAPI NtQueryValueKey(
  HANDLE KeyHandle, UNICODE_STRING *ValueName, ULONG KeyValueInformationClass, PVOID KeyValueInformation, ULONG Length, ULONG *ResultLength
);
__declspec(dllimport) NTSTATUS NTAPI NtSetValueKey(
  HANDLE KeyHandle, UNICODE_STRING *ValueName, ULONG TitleIndex, ULONG Type, PVOID Data, ULONG DataSize
);
__declspec(dllimport) NTSTATUS NTAPI NtClose(HANDLE Handle);
__declspec(dllimport) NTSTATUS NTAPI NtTerminateProcess(HANDLE ProcessHandle, NTSTATUS ExitStatus);

static void ZeroBuf(void *Ptr, size_t Len) {
  volatile UINT8 *p = (volatile UINT8 *)Ptr;
  for (size_t i = 0; i < Len; i++) p[i] = 0;
}

static size_t WLen(const WCHAR *s) {
  size_t n = 0;
  while (s[n] != 0) n++;
  return n;
}

static void InitUStr(UNICODE_STRING *u, const WCHAR *s, UINT16 maxBytes) {
  size_t chars = WLen(s);
  u->Length = (UINT16)(chars * 2U);
  u->MaximumLength = maxBytes ? maxBytes : (UINT16)((chars + 1U) * 2U);
  u->Pad = 0;
  u->Buffer = (WCHAR *)(uintptr_t)s;
}

static void InitObjAttr(OBJECT_ATTRIBUTES *oa, UNICODE_STRING *name, HANDLE root) {
  ZeroBuf(oa, sizeof(*oa));
  oa->Length = (UINT32)sizeof(*oa);
  oa->RootDirectory = root;
  oa->ObjectName = name;
  oa->Attributes = OBJ_CASE_INSENSITIVE;
}

static NTSTATUS RegOpenW(HANDLE root, const WCHAR *subPath, ULONG access, HANDLE *outKey) {
  UNICODE_STRING u;
  OBJECT_ATTRIBUTES oa;
  *outKey = NULL;
  InitUStr(&u, subPath, 0);
  InitObjAttr(&oa, &u, root);
  return NtOpenKey(outKey, access, &oa);
}

static NTSTATUS RegCreateOrOpenW(HANDLE root, const WCHAR *subPath, HANDLE *outKey) {
  UNICODE_STRING u;
  OBJECT_ATTRIBUTES oa;
  *outKey = NULL;
  InitUStr(&u, subPath, 0);
  InitObjAttr(&oa, &u, root);
  return NtCreateKey(outKey, KEY_READ_WRITE, &oa, 0, NULL, REG_OPTION_NON_VOLATILE, NULL);
}

static NTSTATUS RegEnsurePathW(HANDLE root, const WCHAR *path, HANDLE *outKey) {
  static const WCHAR kCcsPrefix[] = L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\";
  const size_t kCcsPrefixChars = (sizeof(kCcsPrefix) / sizeof(WCHAR)) - 1U;
  HANDLE cur = root;
  int ownsCur = 0;
  const WCHAR *p = path;

  *outKey = NULL;
  if (!path || path[0] == 0) return (NTSTATUS)0xC000000DU;

  /* Fast-path: try direct NtOpenKey first so existing deep paths take 1 syscall */
  if (NT_SUCCESS(RegOpenW(root, path, KEY_READ_WRITE, outKey)) && *outKey) {
    return 0;
  }

  if (root == NULL) {
    size_t i = 0;
    while (i < kCcsPrefixChars && p[i] == kCcsPrefix[i]) i++;
    if (i == kCcsPrefixChars) {
      WCHAR ccsRoot[64];
      for (size_t j = 0; j < kCcsPrefixChars - 1U; j++) ccsRoot[j] = kCcsPrefix[j];
      ccsRoot[kCcsPrefixChars - 1U] = 0;
      NTSTATUS st = RegOpenW(NULL, ccsRoot, KEY_READ_WRITE, &cur);
      if (!NT_SUCCESS(st)) st = RegCreateOrOpenW(NULL, ccsRoot, &cur);
      if (!NT_SUCCESS(st)) return st;
      ownsCur = 1;
      p += kCcsPrefixChars;
    } else {
      return RegCreateOrOpenW(NULL, path, outKey);
    }
  }

  while (*p != 0) {
    while (*p == L'\\') p++;
    if (*p == 0) break;

    WCHAR seg[96];
    size_t slen = 0;
    while (p[slen] != 0 && p[slen] != L'\\') {
      if (slen + 1U >= (sizeof(seg) / sizeof(WCHAR))) {
        if (ownsCur) NtClose(cur);
        return (NTSTATUS)0xC000000DU;
      }
      seg[slen] = p[slen];
      slen++;
    }
    seg[slen] = 0;
    p += slen;

    HANDLE next = NULL;
    NTSTATUS st = RegOpenW(cur, seg, KEY_READ_WRITE, &next);
    if (!NT_SUCCESS(st)) st = RegCreateOrOpenW(cur, seg, &next);
    if (!NT_SUCCESS(st)) {
      if (ownsCur) NtClose(cur);
      return st;
    }
    if (ownsCur) NtClose(cur);
    cur = next;
    ownsCur = 1;
  }

  if (!ownsCur) return (NTSTATUS)0xC000000DU;
  *outKey = cur;
  return 0;
}

static NTSTATUS RegSetDword(HANDLE key, const WCHAR *valName, UINT32 val) {
  UNICODE_STRING u;
  InitUStr(&u, valName, 0);
  return NtSetValueKey(key, &u, 0, REG_DWORD, &val, sizeof(UINT32));
}

static int RegQueryDword(HANDLE key, const WCHAR *valName, UINT32 *outVal) {
  UINT8 buf[64];
  UNICODE_STRING u;
  ULONG resLen = 0;
  ZeroBuf(buf, sizeof(buf));
  InitUStr(&u, valName, 0);
  NTSTATUS st = NtQueryValueKey(key, &u, 2 /* KeyValuePartialInformation */, buf, sizeof(buf), &resLen);
  if (!NT_SUCCESS(st)) return 0;
  KEY_VALUE_PARTIAL_INFORMATION *kv = (KEY_VALUE_PARTIAL_INFORMATION *)buf;
  if (kv->Type != REG_DWORD || kv->DataLength < 4) return 0;
  *outVal = (UINT32)kv->Data[0] | ((UINT32)kv->Data[1] << 8) |
            ((UINT32)kv->Data[2] << 16) | ((UINT32)kv->Data[3] << 24);
  return 1;
}

static void BuildSettingPath(WCHAR *dst, size_t maxChars, const WCHAR *schemeName, size_t schemeChars, const WCHAR *subAndSetting) {
  size_t pos = 0;
  for (size_t i = 0; i < schemeChars && pos + 2 < maxChars; i++) dst[pos++] = schemeName[i];
  if (pos + 2 < maxChars) dst[pos++] = L'\\';
  for (size_t i = 0; subAndSetting[i] != 0 && pos + 1 < maxChars; i++) dst[pos++] = subAndSetting[i];
  dst[pos] = 0;
}

/* Idempotent AC/DC enforcer: opens read-only first, skips all writes if already matching! */
static UINT32 EnsureAcDcDword(HANDLE schemesRoot, const WCHAR *subPath, UINT32 targetVal) {
  HANDLE hRo = NULL;
  if (NT_SUCCESS(RegOpenW(schemesRoot, subPath, KEY_READ_ONLY, &hRo)) && hRo) {
    UINT32 ac = 0, dc = 0;
    int hasAc = RegQueryDword(hRo, L"ACSettingIndex", &ac);
    int hasDc = RegQueryDword(hRo, L"DCSettingIndex", &dc);
    NtClose(hRo);
    if (hasAc && hasDc && ac == targetVal && dc == targetVal) {
      return 0U; /* Already locked — zero writes needed! */
    }
  }

  HANDLE hRw = NULL;
  if (NT_SUCCESS(RegEnsurePathW(schemesRoot, subPath, &hRw)) && hRw) {
    RegSetDword(hRw, L"ACSettingIndex", targetVal);
    RegSetDword(hRw, L"DCSettingIndex", targetVal);
    NtClose(hRw);
    return 1U;
  }
  return 0U;
}

static UINT32 EnforceSchemeSettings(
  HANDLE schemesRoot,
  const WCHAR *schemeGuid,
  size_t schemeChars,
  UINT32 steerMode,
  UINT32 kep5Active
) {
  WCHAR subPath[200];
  static const WCHAR kIntSteerModePath[] = L"48672f38-7a9a-4bb2-8bf8-3d85be19de4e\\2bfc24f9-5ea2-4801-8213-3dbae01aa39d";
  static const WCHAR kIntSteerLoadPath[] = L"48672f38-7a9a-4bb2-8bf8-3d85be19de4e\\73cde64d-d720-4bb2-a860-c755afe77ef2";
  static const WCHAR kCpMinCores0Path[]  = L"54533251-82be-4824-96c1-47b60b740d00\\0cc5b647-c1df-4637-891a-dec35c318583";
  static const WCHAR kCpMinCores1Path[]  = L"54533251-82be-4824-96c1-47b60b740d00\\0cc5b647-c1df-4637-891a-dec35c318584";
  UINT32 writes = 0U;

  BuildSettingPath(subPath, sizeof(subPath)/sizeof(WCHAR), schemeGuid, schemeChars, kIntSteerModePath);
  writes += EnsureAcDcDword(schemesRoot, subPath, steerMode);

  if (kep5Active == 0U) {
    /* Fail-closed anti-vGIC lock when KEP5 is absent or inactive */
    BuildSettingPath(subPath, sizeof(subPath)/sizeof(WCHAR), schemeGuid, schemeChars, kIntSteerLoadPath);
    writes += EnsureAcDcDword(schemesRoot, subPath, 100U);

    BuildSettingPath(subPath, sizeof(subPath)/sizeof(WCHAR), schemeGuid, schemeChars, kCpMinCores0Path);
    writes += EnsureAcDcDword(schemesRoot, subPath, 100U);

    BuildSettingPath(subPath, sizeof(subPath)/sizeof(WCHAR), schemeGuid, schemeChars, kCpMinCores1Path);
    writes += EnsureAcDcDword(schemesRoot, subPath, 100U);
  }

  return writes;
}

void NtProcessStartup(PVOID Peb) {
  (void)Peb;

  /* Fail-closed default: Kep5Active == 0 -> INTSTEERMODE=4 + CPMINCORES/CPMINCORES1/INTSTEERLOAD=100 */
  UINT32 kep5Active = 0U;
  UINT32 steerMode = 4U;
  UINT32 runCount = 0U;
  UINT32 schemesChecked = 0U;
  UINT32 writesDone = 0U;
  NTSTATUS lastSt = 0;

  /* 0. Read verified KEP5 state published by Boot-Start qcpep8750.sys */
  HANDLE hNpRoot = NULL;
  if (NT_SUCCESS(RegOpenW(NULL, L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\NP05J", KEY_READ_ONLY, &hNpRoot)) && hNpRoot) {
    UINT32 kv = 0U;
    if (RegQueryDword(hNpRoot, L"Kep5Active", &kv) && kv != 0U) {
      kep5Active = 1U;
      steerMode = 6U; /* Unparked Processors Only (KEP5 GICv3 pre-mask armed) */
    }
    NtClose(hNpRoot);
    hNpRoot = NULL;
  }

  /* 1. Read optional SteeringMode override (read-only first!) */
  HANDLE hNp = NULL;
  if (NT_SUCCESS(RegOpenW(NULL, L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\NP05J\\IntSteerBoot", KEY_READ_ONLY, &hNp)) && hNp) {
    UINT32 cfgMode = steerMode;
    if (RegQueryDword(hNp, L"SteeringMode", &cfgMode) && cfgMode <= 6U) {
      steerMode = cfgMode;
    }
    (void)RegQueryDword(hNp, L"RunCount", &runCount);
    NtClose(hNp);
    hNp = NULL;
  }
  runCount++;

  /* 2. Snapshot PowerSchemes GUIDs read-only BEFORE any writes (never mutate during enum!) */
  WCHAR schemeNames[24][48];
  size_t schemeLens[24];
  UINT32 schemeCount = 0U;

  HANDLE hSchemes = NULL;
  lastSt = RegOpenW(NULL, L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\Power\\User\\PowerSchemes", KEY_READ_ONLY, &hSchemes);
  if (NT_SUCCESS(lastSt) && hSchemes) {
    UINT8 infoBuf[256];
    for (ULONG idx = 0; idx < 32U && schemeCount < 24U; idx++) {
      ULONG resLen = 0;
      ZeroBuf(infoBuf, sizeof(infoBuf));
      NTSTATUS st = NtEnumerateKey(hSchemes, idx, 0 /* KeyBasicInformation */, infoBuf, sizeof(infoBuf) - 4U, &resLen);
      if (st == STATUS_NO_MORE_ENTRIES || !NT_SUCCESS(st)) break;
      KEY_BASIC_INFORMATION *kbi = (KEY_BASIC_INFORMATION *)infoBuf;
      size_t chars = kbi->NameLength / 2U;
      if (chars >= 32U && chars <= 46U) {
        for (size_t c = 0; c < chars; c++) schemeNames[schemeCount][c] = kbi->Name[c];
        schemeNames[schemeCount][chars] = 0;
        schemeLens[schemeCount] = chars;
        schemeCount++;
      }
    }
    NtClose(hSchemes);
    hSchemes = NULL;
  }

  /* Open PowerSchemes root for read-before-write enforcement */
  if (NT_SUCCESS(RegOpenW(NULL, L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\Power\\User\\PowerSchemes", KEY_READ_WRITE, &hSchemes)) && hSchemes) {
    for (UINT32 i = 0; i < schemeCount; i++) {
      writesDone += EnforceSchemeSettings(hSchemes, schemeNames[i], schemeLens[i], steerMode, kep5Active);
      schemesChecked++;
    }

    static const WCHAR *const kStockSchemes[3] = {
      L"381b4222-f694-41f0-9685-ff5bb260df2e",
      L"8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c",
      L"a1841308-3541-4fab-bc81-f71556f20b4a"
    };
    for (size_t s = 0; s < 3U; s++) {
      writesDone += EnforceSchemeSettings(hSchemes, kStockSchemes[s], WLen(kStockSchemes[s]), steerMode, kep5Active);
    }
    NtClose(hSchemes);
  }

  /* 3. Disable Fast Startup (HiberbootEnabled = 0) — read-before-write */
  HANDLE hPwr = NULL;
  if (NT_SUCCESS(RegOpenW(NULL, L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power", KEY_READ_ONLY, &hPwr)) && hPwr) {
    UINT32 hb = 1U;
    int hasHb = RegQueryDword(hPwr, L"HiberbootEnabled", &hb);
    NtClose(hPwr);
    hPwr = NULL;
    if (!hasHb || hb != 0U) {
      if (NT_SUCCESS(RegEnsurePathW(NULL, L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power", &hPwr)) && hPwr) {
        RegSetDword(hPwr, L"HiberbootEnabled", 0U);
        NtClose(hPwr);
        writesDone++;
      }
    }
  }

  /* 4. Lightweight telemetry breadcrumb (NO NtDisplayString — never touch UEFI GOP/bootvid!) */
  if (NT_SUCCESS(RegEnsurePathW(NULL, L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\NP05J\\IntSteerBoot", &hNp)) && hNp) {
    RegSetDword(hNp, L"AppliedSteeringMode", steerMode);
    RegSetDword(hNp, L"Kep5Active", kep5Active);
    RegSetDword(hNp, L"SchemesPatched", schemesChecked);
    RegSetDword(hNp, L"WritesDone", writesDone);
    RegSetDword(hNp, L"GuardVersion", 21U);
    RegSetDword(hNp, L"RunCount", runCount);
    RegSetDword(hNp, L"LastNtStatus", (UINT32)lastSt);
    NtClose(hNp);
  }

  NtTerminateProcess((HANDLE)(uintptr_t)-1, 0);
}
