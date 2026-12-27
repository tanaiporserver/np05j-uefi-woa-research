/* Host unit test for Np05jIntSteerBoot.c RegEnsurePathW() recursive key creation.
 * Compile with: gcc -fshort-wchar -D__stdcall= -O2 -Wall -Wextra test_reg_ensure_host.c -o /tmp/test_reg_ensure_host
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

#ifdef __declspec
#undef __declspec
#endif
#define __declspec(x)

#include "Np05jIntSteerBoot.c"

#define MAX_NODES 256
#define MAX_VALS  512

typedef struct {
  int used;
  int parent;
  char name[128];
} RegNode;

typedef struct {
  int nodeIdx;
  char name[64];
  UINT32 type;
  UINT32 val;
} RegVal;

static RegNode g_nodes[MAX_NODES];
static int g_numNodes = 1; /* index 0 = virtual root */
static RegVal g_vals[MAX_VALS];
static int g_numVals = 0;
static int g_openHandles = 0;
static int g_terminated = 0;
static int g_displayedBanner = 0;

static void utf16_to_ascii(const WCHAR *ws, size_t maxChars, char *out, size_t outSz) {
  size_t i = 0;
  while (i < maxChars && i + 1 < outSz && ws[i] != 0) {
    out[i] = (char)(ws[i] & 0xFFU);
    i++;
  }
  out[i] = '\0';
}

static void ascii_to_utf16(const char *s, WCHAR *out, size_t maxChars) {
  size_t i = 0;
  while (s[i] && i + 1 < maxChars) {
    out[i] = (WCHAR)(unsigned char)s[i];
    i++;
  }
  out[i] = 0;
}

static int find_or_create_node(int parent, const char *name, int create) {
  for (int i = 1; i < g_numNodes; i++) {
    if (g_nodes[i].used && g_nodes[i].parent == parent && strcasecmp(g_nodes[i].name, name) == 0) {
      return i;
    }
  }
  if (!create || g_numNodes >= MAX_NODES) return -1;
  int idx = g_numNodes++;
  g_nodes[idx].used = 1;
  g_nodes[idx].parent = parent;
  snprintf(g_nodes[idx].name, sizeof(g_nodes[idx].name), "%s", name);
  return idx;
}

static void init_stock_tree(void) {
  memset(g_nodes, 0, sizeof(g_nodes));
  memset(g_vals, 0, sizeof(g_vals));
  g_nodes[0].used = 1;
  g_nodes[0].parent = -1;
  strcpy(g_nodes[0].name, "<ROOT>");
  g_numNodes = 1;
  g_numVals = 0;
  g_openHandles = 0;
  g_terminated = 0;
  g_displayedBanner = 0;

  /* Populate minimal pre-existing NT tree matching real Windows SYSTEM hive:
   * Notice Control\NP05J does NOT exist yet, and PowerSchemes\custom-1234... has NO subkeys!
   */
  int r = find_or_create_node(0, "Registry", 1);
  int m = find_or_create_node(r, "Machine", 1);
  int sy = find_or_create_node(m, "SYSTEM", 1);
  int ccs = find_or_create_node(sy, "CurrentControlSet", 1);
  int ctrl = find_or_create_node(ccs, "Control", 1);
  int sm = find_or_create_node(ctrl, "Session Manager", 1);
  find_or_create_node(sm, "Power", 1);
  int pwr = find_or_create_node(ctrl, "Power", 1);
  int usr = find_or_create_node(pwr, "User", 1);
  int ps = find_or_create_node(usr, "PowerSchemes", 1);
  /* One custom power scheme with zero subgroup children pre-created */
  find_or_create_node(ps, "11111111-2222-3333-4444-555555555555", 1);
}

NTSTATUS NTAPI NtCreateKey(
  HANDLE *KeyHandle, ULONG DesiredAccess, OBJECT_ATTRIBUTES *ObjectAttributes,
  ULONG TitleIndex, UNICODE_STRING *Class, ULONG CreateOptions, ULONG *Disposition
) {
  (void)DesiredAccess; (void)TitleIndex; (void)Class; (void)CreateOptions;
  char path[256];
  utf16_to_ascii(ObjectAttributes->ObjectName->Buffer, ObjectAttributes->ObjectName->Length / 2U, path, sizeof(path));

  int parent = 0;
  const char *p = path;
  if (ObjectAttributes->RootDirectory != NULL) {
    parent = (int)(uintptr_t)ObjectAttributes->RootDirectory;
    /* STRICT CHECK: Real NT NtCreateKey fails with STATUS_OBJECT_NAME_NOT_FOUND (0xC0000034)
     * if a relative ObjectName contains '\\' whose intermediate parent key doesn't exist!
     * For testing, reject ANY backslash inside a relative path so RegEnsurePathW MUST split cleanly. */
    if (strchr(p, '\\') != NULL) {
      fprintf(stderr, "FAIL: Relative NtCreateKey called with unsplit path: '%s'\n", p);
      return (NTSTATUS)0xC0000034;
    }
    int child = find_or_create_node(parent, p, 1);
    if (child < 0) return (NTSTATUS)0xC0000034;
    *KeyHandle = (HANDLE)(uintptr_t)child;
    g_openHandles++;
    if (Disposition) *Disposition = 1;
    return 0;
  }

  /* Absolute path from root: intermediate parents MUST ALREADY exist! */
  if (p[0] == '\\') p++;
  char tmp[256];
  snprintf(tmp, sizeof(tmp), "%s", p);
  char *tok = tmp;
  char *slash = NULL;
  int cur = 0;
  while ((slash = strchr(tok, '\\')) != NULL) {
    *slash = '\0';
    cur = find_or_create_node(cur, tok, 0);
    if (cur < 0) {
      /* Real NT returns STATUS_OBJECT_NAME_NOT_FOUND / PATH_NOT_FOUND when intermediate missing! */
      return (NTSTATUS)0xC0000034;
    }
    tok = slash + 1;
  }
  cur = find_or_create_node(cur, tok, 1);
  if (cur < 0) return (NTSTATUS)0xC0000034;
  *KeyHandle = (HANDLE)(uintptr_t)cur;
  g_openHandles++;
  if (Disposition) *Disposition = 1;
  return 0;
}

NTSTATUS NTAPI NtOpenKey(HANDLE *KeyHandle, ULONG DesiredAccess, OBJECT_ATTRIBUTES *ObjectAttributes) {
  (void)DesiredAccess;
  char path[256];
  utf16_to_ascii(ObjectAttributes->ObjectName->Buffer, ObjectAttributes->ObjectName->Length / 2U, path, sizeof(path));

  int cur = (ObjectAttributes->RootDirectory != NULL) ? (int)(uintptr_t)ObjectAttributes->RootDirectory : 0;
  const char *p = path;
  if (ObjectAttributes->RootDirectory == NULL && p[0] == '\\') p++;

  char tmp[256];
  snprintf(tmp, sizeof(tmp), "%s", p);
  char *tok = tmp;
  char *slash = NULL;
  while ((slash = strchr(tok, '\\')) != NULL) {
    *slash = '\0';
    if (tok[0] != '\0') {
      cur = find_or_create_node(cur, tok, 0);
      if (cur < 0) return (NTSTATUS)0xC0000034;
    }
    tok = slash + 1;
  }
  if (tok[0] != '\0') {
    cur = find_or_create_node(cur, tok, 0);
    if (cur < 0) return (NTSTATUS)0xC0000034;
  }
  *KeyHandle = (HANDLE)(uintptr_t)cur;
  g_openHandles++;
  return 0;
}

NTSTATUS NTAPI NtEnumerateKey(
  HANDLE KeyHandle, ULONG Index, ULONG KeyInformationClass, PVOID KeyInformation, ULONG Length, ULONG *ResultLength
) {
  (void)KeyInformationClass; (void)Length;
  int parent = (int)(uintptr_t)KeyHandle;
  ULONG seen = 0;
  for (int i = 1; i < g_numNodes; i++) {
    if (g_nodes[i].used && g_nodes[i].parent == parent) {
      if (seen == Index) {
        KEY_BASIC_INFORMATION *kbi = (KEY_BASIC_INFORMATION *)KeyInformation;
        size_t n = strlen(g_nodes[i].name);
        kbi->NameLength = (UINT32)(n * 2U);
        ascii_to_utf16(g_nodes[i].name, kbi->Name, n + 1U);
        *ResultLength = (ULONG)(sizeof(KEY_BASIC_INFORMATION) + n * 2U);
        return 0;
      }
      seen++;
    }
  }
  return STATUS_NO_MORE_ENTRIES;
}

NTSTATUS NTAPI NtQueryValueKey(
  HANDLE KeyHandle, UNICODE_STRING *ValueName, ULONG KeyValueInformationClass, PVOID KeyValueInformation, ULONG Length, ULONG *ResultLength
) {
  (void)KeyValueInformationClass; (void)Length;
  int node = (int)(uintptr_t)KeyHandle;
  char vname[64];
  utf16_to_ascii(ValueName->Buffer, ValueName->Length / 2U, vname, sizeof(vname));
  for (int i = 0; i < g_numVals; i++) {
    if (g_vals[i].nodeIdx == node && strcasecmp(g_vals[i].name, vname) == 0) {
      KEY_VALUE_PARTIAL_INFORMATION *kv = (KEY_VALUE_PARTIAL_INFORMATION *)KeyValueInformation;
      kv->Type = g_vals[i].type;
      kv->DataLength = 4;
      memcpy(kv->Data, &g_vals[i].val, 4);
      *ResultLength = sizeof(KEY_VALUE_PARTIAL_INFORMATION) + 4;
      return 0;
    }
  }
  return (NTSTATUS)0xC0000034;
}

NTSTATUS NTAPI NtSetValueKey(
  HANDLE KeyHandle, UNICODE_STRING *ValueName, ULONG TitleIndex, ULONG Type, PVOID Data, ULONG DataSize
) {
  (void)TitleIndex; (void)DataSize;
  int node = (int)(uintptr_t)KeyHandle;
  char vname[64];
  utf16_to_ascii(ValueName->Buffer, ValueName->Length / 2U, vname, sizeof(vname));
  UINT32 v = *(UINT32 *)Data;
  for (int i = 0; i < g_numVals; i++) {
    if (g_vals[i].nodeIdx == node && strcasecmp(g_vals[i].name, vname) == 0) {
      g_vals[i].val = v;
      return 0;
    }
  }
  assert(g_numVals < MAX_VALS);
  g_vals[g_numVals].nodeIdx = node;
  snprintf(g_vals[g_numVals].name, sizeof(g_vals[g_numVals].name), "%s", vname);
  g_vals[g_numVals].type = Type;
  g_vals[g_numVals].val = v;
  g_numVals++;
  return 0;
}

NTSTATUS NTAPI NtClose(HANDLE Handle) {
  (void)Handle;
  g_openHandles--;
  return 0;
}

NTSTATUS NTAPI NtDisplayString(UNICODE_STRING *String) {
  (void)String;
  g_displayedBanner++;
  return 0;
}

NTSTATUS NTAPI NtTerminateProcess(HANDLE ProcessHandle, NTSTATUS ExitStatus) {
  (void)ProcessHandle;
  assert(ExitStatus == 0);
  g_terminated++;
  return 0;
}

static int find_path_node(const char *path) {
  char tmp[256];
  snprintf(tmp, sizeof(tmp), "%s", path);
  int cur = 0;
  char *tok = strtok(tmp, "\\");
  while (tok) {
    cur = find_or_create_node(cur, tok, 0);
    if (cur < 0) return -1;
    tok = strtok(NULL, "\\");
  }
  return cur;
}

static UINT32 must_get_dword(const char *path, const char *valName) {
  int n = find_path_node(path);
  assert(n >= 0);
  for (int i = 0; i < g_numVals; i++) {
    if (g_vals[i].nodeIdx == n && strcasecmp(g_vals[i].name, valName) == 0) {
      return g_vals[i].val;
    }
  }
  fprintf(stderr, "Missing value %s under %s\n", valName, path);
  abort();
}

static int has_dword(const char *path, const char *valName, UINT32 *outVal) {
  int n = find_path_node(path);
  if (n < 0) return 0;
  for (int i = 0; i < g_numVals; i++) {
    if (g_vals[i].nodeIdx == n && strcasecmp(g_vals[i].name, valName) == 0) {
      if (outVal) *outVal = g_vals[i].val;
      return 1;
    }
  }
  return 0;
}

static void set_test_dword(const char *path, const char *valName, UINT32 val) {
  char tmp[256];
  snprintf(tmp, sizeof(tmp), "%s", path);
  int cur = 0;
  char *tok = strtok(tmp, "\\");
  while (tok) {
    cur = find_or_create_node(cur, tok, 1);
    assert(cur >= 0);
    tok = strtok(NULL, "\\");
  }
  for (int i = 0; i < g_numVals; i++) {
    if (g_vals[i].nodeIdx == cur && strcasecmp(g_vals[i].name, valName) == 0) {
      g_vals[i].val = val;
      return;
    }
  }
  assert(g_numVals < MAX_VALS);
  g_vals[g_numVals].nodeIdx = cur;
  snprintf(g_vals[g_numVals].name, sizeof(g_vals[g_numVals].name), "%s", valName);
  g_vals[g_numVals].type = REG_DWORD;
  g_vals[g_numVals].val = val;
  g_numVals++;
}

int main(void) {
  /* === TEST 1: Fail-Closed when Control\NP05J\Kep5Active is ABSENT === */
  init_stock_tree();
  NtProcessStartup(NULL);

  assert(g_openHandles == 0);
  assert(g_terminated == 1);
  assert(g_displayedBanner == 0); /* v2.0+ anti-hang: zero NtDisplayString calls */

  assert(must_get_dword("Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\NP05J\\IntSteerBoot", "AppliedSteeringMode") == 4U);
  assert(must_get_dword("Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\NP05J\\IntSteerBoot", "Kep5Active") == 0U);
  assert(must_get_dword("Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\NP05J\\IntSteerBoot", "GuardVersion") == 21U);
  assert(must_get_dword("Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\NP05J\\IntSteerBoot", "RunCount") == 1U);
  assert(must_get_dword("Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\NP05J\\IntSteerBoot", "SchemesPatched") >= 1U);
  assert(must_get_dword("Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\NP05J\\IntSteerBoot", "LastNtStatus") == 0U);
  assert(must_get_dword("Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power", "HiberbootEnabled") == 0U);

  const char *schemes[4] = {
    "11111111-2222-3333-4444-555555555555",
    "381b4222-f694-41f0-9685-ff5bb260df2e",
    "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c",
    "a1841308-3541-4fab-bc81-f71556f20b4a"
  };
  for (int s = 0; s < 4; s++) {
    char p[256];
    snprintf(p, sizeof(p), "Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\Power\\User\\PowerSchemes\\%s\\48672f38-7a9a-4bb2-8bf8-3d85be19de4e\\2bfc24f9-5ea2-4801-8213-3dbae01aa39d", schemes[s]);
    assert(must_get_dword(p, "ACSettingIndex") == 4U && must_get_dword(p, "DCSettingIndex") == 4U);
    snprintf(p, sizeof(p), "Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\Power\\User\\PowerSchemes\\%s\\48672f38-7a9a-4bb2-8bf8-3d85be19de4e\\73cde64d-d720-4bb2-a860-c755afe77ef2", schemes[s]);
    assert(must_get_dword(p, "ACSettingIndex") == 100U && must_get_dword(p, "DCSettingIndex") == 100U);
    snprintf(p, sizeof(p), "Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\Power\\User\\PowerSchemes\\%s\\54533251-82be-4824-96c1-47b60b740d00\\0cc5b647-c1df-4637-891a-dec35c318583", schemes[s]);
    assert(must_get_dword(p, "ACSettingIndex") == 100U && must_get_dword(p, "DCSettingIndex") == 100U);
    snprintf(p, sizeof(p), "Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\Power\\User\\PowerSchemes\\%s\\54533251-82be-4824-96c1-47b60b740d00\\0cc5b647-c1df-4637-891a-dec35c318584", schemes[s]);
    assert(must_get_dword(p, "ACSettingIndex") == 100U && must_get_dword(p, "DCSettingIndex") == 100U);
  }

  /* Second run with identical fail-closed state must be 100% idempotent (WritesDone == 0) */
  NtProcessStartup(NULL);
  assert(g_openHandles == 0);
  assert(must_get_dword("Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\NP05J\\IntSteerBoot", "WritesDone") == 0U);
  assert(must_get_dword("Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\NP05J\\IntSteerBoot", "RunCount") == 2U);

  /* === TEST 2: KEP5 Active (Kep5Active == 1) -> INTSTEERMODE=6 and NO clobber of CPMINCORES/CPMINCORES1! === */
  init_stock_tree();
  set_test_dword("Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\NP05J", "Kep5Active", 1U);
  /* Simulate PPMSettings-8750Profiles.wd.ppkg unlocked values (16 / 0) already present on Balanced */
  set_test_dword("Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\Power\\User\\PowerSchemes\\381b4222-f694-41f0-9685-ff5bb260df2e\\54533251-82be-4824-96c1-47b60b740d00\\0cc5b647-c1df-4637-891a-dec35c318583", "ACSettingIndex", 16U);
  set_test_dword("Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\Power\\User\\PowerSchemes\\381b4222-f694-41f0-9685-ff5bb260df2e\\54533251-82be-4824-96c1-47b60b740d00\\0cc5b647-c1df-4637-891a-dec35c318583", "DCSettingIndex", 16U);
  set_test_dword("Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\Power\\User\\PowerSchemes\\381b4222-f694-41f0-9685-ff5bb260df2e\\54533251-82be-4824-96c1-47b60b740d00\\0cc5b647-c1df-4637-891a-dec35c318584", "ACSettingIndex", 0U);
  set_test_dword("Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\Power\\User\\PowerSchemes\\381b4222-f694-41f0-9685-ff5bb260df2e\\54533251-82be-4824-96c1-47b60b740d00\\0cc5b647-c1df-4637-891a-dec35c318584", "DCSettingIndex", 0U);

  NtProcessStartup(NULL);
  assert(g_openHandles == 0);
  assert(g_terminated == 1);
  assert(must_get_dword("Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\NP05J\\IntSteerBoot", "Kep5Active") == 1U);
  assert(must_get_dword("Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\NP05J\\IntSteerBoot", "AppliedSteeringMode") == 6U);

  for (int s = 0; s < 4; s++) {
    char p[256];
    snprintf(p, sizeof(p), "Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\Power\\User\\PowerSchemes\\%s\\48672f38-7a9a-4bb2-8bf8-3d85be19de4e\\2bfc24f9-5ea2-4801-8213-3dbae01aa39d", schemes[s]);
    assert(must_get_dword(p, "ACSettingIndex") == 6U && must_get_dword(p, "DCSettingIndex") == 6U);
  }
  /* Balanced 16/0 MUST NOT be clobbered to 100! */
  assert(must_get_dword("Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\Power\\User\\PowerSchemes\\381b4222-f694-41f0-9685-ff5bb260df2e\\54533251-82be-4824-96c1-47b60b740d00\\0cc5b647-c1df-4637-891a-dec35c318583", "ACSettingIndex") == 16U);
  assert(must_get_dword("Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\Power\\User\\PowerSchemes\\381b4222-f694-41f0-9685-ff5bb260df2e\\54533251-82be-4824-96c1-47b60b740d00\\0cc5b647-c1df-4637-891a-dec35c318584", "DCSettingIndex") == 0U);
  /* Custom scheme must NOT have CPMINCORES created at all under KEP5=1 */
  assert(!has_dword("Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\Power\\User\\PowerSchemes\\11111111-2222-3333-4444-555555555555\\54533251-82be-4824-96c1-47b60b740d00\\0cc5b647-c1df-4637-891a-dec35c318583", "ACSettingIndex", NULL));

  /* Verify SteeringMode override (0) still works when KEP5=1 */
  set_test_dword("Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\NP05J\\IntSteerBoot", "SteeringMode", 0U);
  NtProcessStartup(NULL);
  assert(g_openHandles == 0);
  assert(must_get_dword("Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\NP05J\\IntSteerBoot", "AppliedSteeringMode") == 0U);
  assert(must_get_dword("Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\Power\\User\\PowerSchemes\\381b4222-f694-41f0-9685-ff5bb260df2e\\48672f38-7a9a-4bb2-8bf8-3d85be19de4e\\2bfc24f9-5ea2-4801-8213-3dbae01aa39d", "ACSettingIndex") == 0U);

  printf("[HOST TEST PASS] Np05jIntSteerBoot v2.1 KEP5=0 fail-closed + KEP5=1 unlocked + idempotency + override ALL PASSED (0 leaked handles)\n");
  return 0;
}
