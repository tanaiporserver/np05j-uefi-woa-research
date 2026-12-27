/* Host-side WDF/ACPI shims for the actual PEP worker and subscription lifetime. */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#define NP05J_OLED_STANDBY 1
#define VOID void
#define _In_
#define _Inout_opt_
#define _In_reads_bytes_(n)
#define NP05J_SCMI_DOMAINS 2
#define FALSE 0
#define TRUE 1
#define STATUS_SUCCESS 0
#define DISPATCH_LEVEL 2
#define RtlCompareMemory(a, b, n) (memcmp(a, b, n) ? 0 : (n))
#define RtlCopyMemory memcpy
#define InterlockedExchange(p, v) __atomic_exchange_n(p, v, __ATOMIC_SEQ_CST)
#define InterlockedIncrement(p) __atomic_add_fetch(p, 1, __ATOMIC_SEQ_CST)
#define InterlockedCompareExchange(p, v, c) __atomic_load_n(p, __ATOMIC_SEQ_CST)
#define GetPepContext(x) (x)
#define WdfWorkItemGetParentObject(x) (x)
#define KeGetCurrentIrql() 0
#define Np05jTriggerDdrRescanImmediate() ((void)0)
#define Np05jPublishPldPepLimits() ((void)0)
typedef int KIRQL, NTSTATUS;
typedef uint32_t ULONG;
typedef int32_t LONG;
typedef void *PVOID, *PCALLBACK_OBJECT, *WDFWORKITEM;
typedef struct {
    ULONG a;
    uint16_t b, c;
    uint8_t d[8];
} GUID;
typedef const GUID *LPCGUID;
static GUID NP05J_GUID_CONSOLE_DISPLAY_STATE = {.a = 1};
#define CTL_CODE(t, f, m, a) (((t) << 16) | ((a) << 14) | ((f) << 2) | (m))
#define FILE_DEVICE_UNKNOWN 34U
#define METHOD_BUFFERED 0U
#define FILE_READ_ACCESS 1U
#define C_ASSERT(e) _Static_assert((e), #e)
#include "../windows-drivers/Common/Np05jOledWdf.h"
#define NT_SUCCESS(s) ((s) >= 0)
#define RtlZeroMemory(d, n) memset(d, 0, n)
#define WdfIoQueueGetDevice(q) (q)
typedef void *WDFDEVICE, *WDFQUEUE, *WDFREQUEST;
typedef void (*NOTIFY)(void *, ULONG);
typedef struct {
    void *Context;
    NTSTATUS (*RegisterForDeviceNotifications)(void *, NOTIFY, void *);
    void (*UnregisterForDeviceNotifications)(void *);
    void (*InterfaceDereference)(void *);
} ACPI, *PINTERFACE;
typedef struct {
    NP05J_OLED_STATS_V1 Oled;
    int StandbyLock, StandbyStopping, StandbyQueued, StandbyInD0;
    WDFWORKITEM StandbyWork;
    ACPI Acpi;
    PVOID ModernStandbyPowerReg;
} CTX, *PNP05J_PEP_CONTEXT;
static CTX device;
static ULONG queued, events, race, target[2];
static LONG gModernStandbyActive, gStandbyEnterCount, gStandbyExitCount, gSystemShutdownActive;
static LONG gScmiPepReady = 1, gDisablePpmForCpc;
static PCALLBACK_OBJECT gModernStandbyCbGlobal = &device;
static struct {
    ULONG Version, State, Reserved0, Reserved1;
} gModernStandbyPayload;
typedef struct {
    int Ready;
    void *SetReg;
    ULONG MinFreqMhz, NominalFreqMhz;
    LONG OsRequestedMhz;
} NP05J_SCMI_DOMAIN_STATE;
static NP05J_SCMI_DOMAIN_STATE gDom[2] = {{1, &device, 10, 20, 30}, {1, &device, 40, 50, 0}};
static void KeAcquireSpinLock(int *p, int *old) {
    assert(!*p);
    *old = 0;
    *p = 1;
}
static void KeReleaseSpinLock(int *p, int old) {
    assert(*p && !old);
    *p = 0;
}
static void WdfWorkItemEnqueue(void *p) {
    assert(p == &device && !queued);
    queued = 1;
}
static void Np05jApplyScmiDomainFreqMhz(ULONG d, ULONG mhz) {
    assert(!device.StandbyLock);
    target[d] = mhz;
}
static void NpStandbyNotify(void *, ULONG);
static void ExNotifyCallback(void *cb, void *payload, void *unused) {
    assert(cb == &device && !unused && !device.StandbyLock);
    assert(payload == &gModernStandbyPayload && sizeof(gModernStandbyPayload) == 16);
    assert(gModernStandbyPayload.Version == 1 && !gModernStandbyPayload.Reserved0 &&
           !gModernStandbyPayload.Reserved1);
    assert(gModernStandbyPayload.State == (ULONG)gModernStandbyActive);
    assert(target[0] == (gModernStandbyActive ? 10 : 30) &&
           target[1] == (gModernStandbyActive ? 40 : 50));
    events++;
    if (race && gModernStandbyActive)
        NpStandbyNotify(cb, NpWakeIntent);
}
static int fail, registered, referenced, console, completions;
static NTSTATUS subscribe(void *p, NOTIFY fn, void *ctx) {
    assert(p == &device && fn == NpStandbyNotify && ctx == p && !registered);
    if (fail & 2)
        return -1;
    registered = 1;
    fn(ctx, NpAllDisplaysOff);
    return 0;
}
static void unsubscribe(void *p) {
    assert(p == &device && registered);
    registered = 0;
}
static void release(void *p) {
    assert(p == &device && !registered && referenced);
    referenced = 0;
}
static NTSTATUS WdfFdoQueryForInterface(void *p, LPCGUID id, PINTERFACE out, size_t sz, int v,
                                        void *arg) {
    assert(p == &device && id == &NpAcpiStandard2 && sz == sizeof(*out) && v == 1 && !arg &&
           !referenced);
    if (fail & 1)
        return -1;
    *out = (ACPI){p, subscribe, unsubscribe, release};
    referenced = 1;
    return 0;
}
static NTSTATUS PoRegisterPowerSettingCallback(void *p, LPCGUID guid,
                                               NTSTATUS (*fn)(LPCGUID, void *, ULONG, void *),
                                               void *ctx, void **reg) {
    ULONG value = 0;
    assert(!p && guid == &NP05J_GUID_CONSOLE_DISPLAY_STATE && ctx == &device && !console);
    if (fail & 4)
        return -1;
    *reg = ctx;
    console = 1;
    return fn(guid, &value, 4, ctx);
}
static void PoUnregisterPowerSettingCallback(void *p) {
    assert(console && p == &device);
    console = 0;
}
static void service(void);
static void WdfWorkItemFlush(void *p) {
    assert(p == &device && !device.StandbyLock);
    if (queued)
        service();
}
static NTSTATUS WdfRequestRetrieveOutputBuffer(void *req, size_t length, void **out, void *arg) {
    assert(!arg && length == 60);
    *out = req;
    return req ? 0 : -1;
}
static void WdfRequestCompleteWithInformation(void *req, NTSTATUS s, size_t n) {
    assert(!device.StandbyLock && (req ? (s == 0 && n == 60) : (s < 0 && n == 0)));
    completions++;
}
#include "../windows-drivers/Common/Np05jOledWorker.h"
static void service(void) {
    assert(queued);
    queued = 0;
    NpStandbyWorker(&device);
    assert(!queued && !device.StandbyQueued);
}
static void display(ULONG value) {
    Np05jModernStandbyPowerSettingCb(&NP05J_GUID_CONSOLE_DISPLAY_STATE, &value, sizeof(value), &device);
}
int main(void) {
    ULONG off = 0;
    GUID wrong = {.a = 2};
    device.StandbyWork = &device;
    for (fail = 1; fail <= 7; ++fail) {
        NpStandbySubscribe(&device, &device);
        assert(device.Oled.Subscriptions == ((fail & 3 ? 0U : 1U) | (fail & 4 ? 0U : 2U)));
        NpStandbyEvent(&device, NpStandbyReset);
        display(0);
        NpStandbyNotify(&device, NpAllDisplaysOff);
        NpStandbyNotify(&device, NpSleepEntry);
        assert(!queued && !device.Oled.Target);
        NpStandbyUnsubscribe(&device);
        assert(!registered && !referenced && !console && !device.Oled.Subscriptions);
    }
    fail = 0;
    NpStandbySubscribe(&device, &device);
    assert(device.Oled.Subscriptions == 3 && !queued);
    NP05J_OLED_STATS_V1 stats;
    NpStandbyReadStats(&device, &stats);
    NpStandbyReadStats(&device, NULL);
    assert(completions == 2 && stats.Size == 60 && stats.Version == 1 && stats.Subscriptions == 3);
    NpStandbyEvent(&device, NpStandbyReset);
    Np05jModernStandbyPowerSettingCb(&wrong, &off, 4, &device);
    Np05jModernStandbyPowerSettingCb(&NP05J_GUID_CONSOLE_DISPLAY_STATE, &off, 1, &device);
    display(99);
    assert(!device.Oled.Phase.ConsoleOff);
    display(0);
    NpStandbyNotify(&device, 0x83);
    assert(!queued);
    NpStandbyNotify(&device, 0x87);
    NpStandbyNotify(&device, 0x89);
    service();
    assert(!events && !device.Oled.Applied);
    for (unsigned i = 0; i < 10000; ++i) {
        race = i & 1;
        display(1);
        NpStandbyNotify(&device, 0x83);
        NpStandbyNotify(&device, 0x87);
        assert(!queued);
        display(0);
        service();
        if (!race) {
            assert(device.Oled.Applied);
            NpStandbyNotify(&device, 0x87);
            assert(!queued);
            NpStandbyNotify(&device, 0x88);
            service();
        }
        assert(!device.Oled.Applied && !gModernStandbyActive);
        NpStandbyNotify(&device, 0x84);
    }
    assert(gStandbyEnterCount == 10000 && gStandbyExitCount == 10000 && events == 20000);
    display(0);
    NpStandbyNotify(&device, 0x83);
    NpStandbyNotify(&device, 0x87);
    NpStandbyQuiesce(&device);
    NpStandbyEvent(&device, NpStandbyReset);
    assert(!queued && !device.Oled.Target);
    display(0);
    NpStandbyNotify(&device, 0x83);
    NpStandbyNotify(&device, 0x87);
    NpStandbyUnsubscribe(&device);
    assert(!queued && !registered && !referenced && !console && !device.Oled.Subscriptions);
    puts("PASS 7 failed subscription combinations, synchronous callbacks, stats IOCTL and teardown");
    assert(events == 20000);
    puts("PASS PEP worker with simulated WDF, SCMI and callback subscribers: 5000 ordinary + 5000 "
         "reentrant wakes, cancel, D0 exit, teardown");
}
