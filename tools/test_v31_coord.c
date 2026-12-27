/* Same callback bodies, WDK PPM layouts and fixture on the host and QEMU. */
#include "Np05jXpuGuard.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#ifdef NP_TEST_EL1
#define CHECK(c)                                                                                       \
    do {                                                                                               \
        if (!(c))                                                                                      \
            return (__LINE__ % 254) + 1;                                                               \
    } while (0)
#define regs ((volatile uint32_t *)0x40700000U)
void *memset(void *p, int c, size_t n) {
    volatile uint8_t *b = p;
    while (n--)
        *b++ = c;
    return p;
}
void *memcpy(void *p, const void *src, size_t n) {
    volatile uint8_t *b = p;
    const uint8_t *s = src;
    while (n--)
        *b++ = *s++;
    return p;
}
#else
#include <assert.h>
#include <string.h>
#define CHECK(c) assert(c)
static volatile uint32_t regs[1024];
#endif
typedef uint8_t BOOLEAN, UCHAR, *PUCHAR;
typedef uint16_t USHORT;
typedef __WCHAR_TYPE__ WCHAR, *PWSTR;
typedef uint32_t ULONG, *PULONG;
typedef uint64_t ULONGLONG, ULONG64;
typedef int32_t LONG, NTSTATUS;
typedef void VOID, *PVOID, *POHANDLE;
#define TRUE 1
#define FALSE 0
#define CTL_CODE(t, f, m, a) (((t) << 16) | ((a) << 14) | ((f) << 2) | (m))
#define FILE_DEVICE_UNKNOWN 34U
#define METHOD_BUFFERED 0U
#define FILE_READ_ACCESS 1U
#define C_ASSERT(c) _Static_assert(c, #c)
#define _Field_range_(a, b)
#define _Field_size_part_(a, b)
#define _Field_size_(a)
#define _Field_size_full_(a)
#define __field_ecount_full(a)
#define ANYSIZE_ARRAY 1
typedef PVOID PEPHANDLE;
typedef ULONG SYSTEM_POWER_STATE, POWER_ACTION, DEVICE_POWER_STATE, *PDEVICE_POWER_STATE;
enum { PowerDeviceD0 = 1, PowerDeviceD3 = 4, PowerSystemShutdown = 6 };
enum { PowerActionShutdown = 4, PowerActionShutdownReset = 5, PowerActionShutdownOff = 6 };
static volatile LONG gLastSystemShutdownAction;
#include "wdk_ppm.h"
#define InterlockedCompareExchange(p, v, c) __sync_val_compare_and_swap(p, c, v)
#define InterlockedExchange(p, v) __atomic_exchange_n(p, v, __ATOMIC_SEQ_CST)
#define InterlockedIncrement(p) __atomic_add_fetch(p, 1, __ATOMIC_SEQ_CST)
#define RtlCopyMemory memcpy
#define READ_REGISTER_ULONG(p) (*(volatile ULONG *)(p))
#define ARM64_CNTVCT_EL0 1
#define ARM64_CNTFRQ_EL0 2
static uint64_t mockTicks, freq;
#define _ReadStatusReg(id) ((id) == 1 ? mockTicks : freq)
typedef struct {
    uint64_t QuadPart;
} PHYSICAL_ADDRESS;
typedef struct {
    ULONG Type, Flags;
    struct {
        struct {
            PHYSICAL_ADDRESS Start;
            ULONG Length;
        } Memory;
    } u;
} RESOURCE, *PCM_PARTIAL_RESOURCE_DESCRIPTOR;
typedef RESOURCE *WDFCMRESLIST;
#define WdfCmResourceListGetCount(p) (1U)
#define WdfCmResourceListGetDescriptor(p, i) (&(p)[i])
#define CmResourceTypeMemory 3
#define CM_RESOURCE_MEMORY_READ_ONLY 1
#define PAGE_READONLY 2
#define PAGE_NOCACHE 512
static unsigned maps;
static void *MmMapIoSpaceEx(PHYSICAL_ADDRESS pa, ULONG size, ULONG flags) {
    if (pa.QuadPart != SM8750_RPMH_STATS_PA || size != 0x400 || flags != 514)
        return NULL;
    ++maps;
#ifdef NP_TEST_EL1
    return (void *)(uintptr_t)pa.QuadPart;
#else
    return (void *)regs;
#endif
}
#define MmUnmapIoSpace(p, n) ((void)--maps)
typedef struct {
    ULONG IdleExecCount;
    BOOLEAN Registered;
    POHANDLE KernelHandle;
} CPU, *PNP05J_PEP_CPU;
static CPU gCpus[8];
static ULONG gEnableCoordS0ix, gEnablePepDirectPsciReset;
static unsigned resetCount;
/* Never issue a reset to the host or QEMU. Count final requests instead. */
static VOID Np05jFinalSystemReset(VOID) { ++resetCount; }
#define RtlZeroMemory(a, b) memset(a, 0, b)
static ULONG dom;

static volatile LONG gCpuAcceptedMask, gSystemShutdownActive;
#include "CoordPep.h"
static unsigned reads;
static uint32_t torn(void *ctx, uint32_t offset) {
    (void)ctx;
    return offset == 0x68 ? NP_CXSD : ++reads;
}
static void pair(unsigned i, uint64_t v) {
    regs[i] = v;
    regs[i + 1] = v >> 32;
}
static void record(uint32_t count, uint64_t enter, uint64_t exit, uint64_t ticks) {
    regs[0x6c / 4] = count;
    pair(0x70 / 4, enter);
    pair(0x78 / 4, exit);
    pair(0x80 / 4, ticks);
}

#define STATUS_SUCCESS 0
#define STATUS_DEVICE_NOT_READY (-1)
#define NT_SUCCESS(s) ((s) >= 0)
#define Np05jPsciC4HaltRoutine Np05jWfiHaltRoutine
typedef NTSTATUS (*PPROCESSOR_HALT_ROUTINE)(PVOID);
static ULONG gEnablePsciC4Retention, mockHalts;
static LONG gPpmIdleExecCount;
static NTSTATUS Np05jWfiHaltRoutine(PVOID context) {
    if (context)
        return -1;
    ++mockHalts;
    mockTicks += 19200020;
    record(100, 1000, 19201000, 19205000);
    return STATUS_SUCCESS;
}
static NTSTATUS mockHalt(ULONG flags, PVOID context, PPROCESSOR_HALT_ROUTINE routine) {
    if (flags != 6 || routine != Np05jWfiHaltRoutine)
        return -1;
    return routine(context);
}
static struct {
    NTSTATUS (*ProcessorHalt)(ULONG, PVOID, PPROCESSOR_HALT_ROUTINE);
} gKernelInfo = {mockHalt};
static BOOLEAN dispatch(PNP05J_PEP_CPU cpu, ULONG notification, PVOID Data) {
    BOOLEAN handled = FALSE;
    switch (notification) {
#include "ppm_dispatch.h"
    default:
        break;
    }
    return handled;
}
int main(void) {
    RESOURCE res = {
        CmResourceTypeMemory, CM_RESOURCE_MEMORY_READ_ONLY, {{{SM8750_RPMH_STATS_PA}, 0x400}}};
    NP_COORD_STATS_V1 out;
    PEP_PPM_QUERY_IDLE_STATES_V2 idle = {0};
    idle.Count = 1;
    CHECK(dispatch(&gCpus[0], PEP_NOTIFY_PPM_QUERY_IDLE_STATES_V2, &idle));
    CHECK(idle.IdleStates[0].Ulong == 0x87 && idle.IdleStates[0].Latency == 1 &&
          idle.IdleStates[0].BreakEvenDuration == 1);
    gEnablePepDirectPsciReset = 1;

    ULONG coordinated = 0;
    PEP_PPM_IDLE_EXECUTE_V2 execute = {-1, 0, 0, 1, &coordinated};
    PEP_PPM_ENTER_SYSTEM_STATE enter = {PowerSystemShutdown};
    NP_CX_SAMPLE sample;
    NP_COORD_WINDOW w = {0}, other = {0};
    PEP_PPM_QUERY_PLATFORM_STATES states = {0};
    PEP_PPM_QUERY_COORDINATED_STATES q = {0};
    PEP_PPM_QUERY_COORDINATED_DEPENDENCY dep = {0};
    PEP_PPM_TEST_IDLE_STATE test = {0};
    PEP_PPM_PLATFORM_STATE_RESIDENCY r = {0};
    PEP_PPM_PLATFORM_STATE_RESIDENCIES result = {1, &r};
    PEP_PPM_QUERY_STATE_NAME name = {0};
    PEP_PPM_QUERY_VETO_REASON veto = {0};
    PEP_PPM_QUERY_VETO_REASONS reasons = {0};
    WCHAR text[48];
    union {
        PEP_PPM_QUERY_PLATFORM_STATE q;
        uint8_t storage[512];
    } legacy = {0};
    CHECK(!NpCoordQuery(PEP_NOTIFY_PPM_QUERY_PLATFORM_STATES, &states));
    gEnableCoordS0ix = 1;
    CHECK(NpCoordQuery(PEP_NOTIFY_PPM_QUERY_PLATFORM_STATES, &states) &&
          states.PlatformStateCount == 1);
    CHECK(!NpCoordQuery(PEP_NOTIFY_PPM_QUERY_COORDINATED_STATES, &q));
    q.Count = 1;
    CHECK(NpCoordQuery(PEP_NOTIFY_PPM_QUERY_COORDINATED_STATES, &q) && q.Count == 1);
    CHECK(q.States[0].Latency == 44000 && q.States[0].BreakEvenDuration == 101500);
    CHECK(q.States[0].DependencyCount == 8 && q.States[0].MaximumDependencySize == 1);
    CHECK(!NpCoordQuery(PEP_NOTIFY_PPM_QUERY_COORDINATED_DEPENDENCY, &dep));
    dep.DependencySize = 1;
    CHECK(!NpCoordQuery(PEP_NOTIFY_PPM_QUERY_COORDINATED_DEPENDENCY, &dep));
    for (unsigned i = 0; i < 8; i++) {
        gCpus[i] = (CPU){.Registered = TRUE, .KernelHandle = &gCpus[i]};
        dep.DependencyIndex = i;
        CHECK(NpCoordQuery(PEP_NOTIFY_PPM_QUERY_COORDINATED_DEPENDENCY, &dep));
        CHECK(dep.TargetProcessor == &gCpus[i] && dep.DependencySizeUsed == 1);
        CHECK(!dep.Options[0].ExpectedStateIndex && dep.Options[0].InitiatingState &&
              dep.Options[0].DependentState && dep.Options[0].LooseDependency);
    }
    dep.DependencyIndex = 8;
    CHECK(!NpCoordQuery(PEP_NOTIFY_PPM_QUERY_COORDINATED_DEPENDENCY, &dep) && !dep.DependencySizeUsed);
    CHECK(!NpCoordQuery(PEP_NOTIFY_PPM_QUERY_PLATFORM_STATE, &legacy.q));
    legacy.q.State.DependencyArrayCount = 7;
    CHECK(NpCoordQuery(PEP_NOTIFY_PPM_QUERY_PLATFORM_STATE, &legacy.q) &&
          legacy.q.State.DependencyArrayUsed == 7);
    CHECK(NpCoordQuery(PEP_NOTIFY_PPM_QUERY_COORDINATED_STATE_NAME, &name) &&
          name.NameSize <= sizeof(text));
    name.Name = text;
    CHECK(NpCoordQuery(PEP_NOTIFY_PPM_QUERY_COORDINATED_STATE_NAME, &name) && text[0] == 'N');
    CHECK(NpCoordQuery(PEP_NOTIFY_PPM_QUERY_VETO_REASONS, &reasons) && reasons.VetoReasonCount == 1);
    veto.VetoReason = 1;
    CHECK(NpCoordQuery(PEP_NOTIFY_PPM_QUERY_VETO_REASON, &veto) && veto.NameSize > 0);
    CHECK(NpCoordQuery(PEP_NOTIFY_PPM_TEST_IDLE_STATE, &test) && test.VetoReason == 1);
    test.PlatformState = PEP_PLATFORM_IDLE_STATE_NONE;
    CHECK(NpCoordQuery(PEP_NOTIFY_PPM_TEST_IDLE_STATE, &test) && !test.VetoReason);
    NpCoordPrepare(&res);
    CHECK(!maps);
    freq = NP_XO_HZ;
    res.Flags = 0;
    NpCoordPrepare(&res);
    CHECK(!maps);
    res.Flags = 1;
    res.u.Memory.Start.QuadPart = 0x17850000;
    NpCoordPrepare(&res);
    CHECK(!maps);
    res.u.Memory.Start.QuadPart = SM8750_RPMH_STATS_PA;
    res.u.Memory.Length = 0x1000;
    NpCoordPrepare(&res);
    CHECK(!maps);
    res.u.Memory.Length = 0x400;
    NpCoordPrepare(&res);
    CHECK(maps == 1 && !gCoordMapped);
    CHECK(!NpXpuCheckMmioRange(0x0c330000, 4, 0) && !NpXpuCheckMmioRange(0x0c340000, 4, 0));
    CHECK(!NpXpuCheckMmioRange(SM8750_RPMH_STATS_PA, 4, 1));
    CHECK(!NpXpuCheckMmioRange(SM8750_RPMH_STATS_PA + 0x3ff, 4, 0));
    regs[0x48 / 4] = NP_AOSD;
    regs[0x68 / 4] = NP_CXSD;
    regs[0x88 / 4] = NP_CXSD;
    NpCoordPrepare(&res);
    CHECK(!gCoordMapped);
    regs[0x88 / 4] = 0;
    record(99, 900, 800, 5000);
    NpCoordPrepare(&res);
    CHECK(!gCoordMapped);
    record(99, 100, 800, 5000);
    NpCoordPrepare(&res);
    CHECK(gCoordMapped);
    gCoordOnline = 1;
    gCpuAcceptedMask = 127;
    CHECK(!NpCoordReady());
    CHECK(dispatch(&gCpus[0], PEP_NOTIFY_PPM_IDLE_PRE_EXECUTE, &execute) &&
          execute.Status == STATUS_DEVICE_NOT_READY);
    gCpuAcceptedMask = 255;
    CHECK(NpCoordReady());
    DEVICE_POWER_STATE minimum = PowerDeviceD3;
    PEP_DEVICE_PLATFORM_CONSTRAINTS dc = {0};
    dc.MinimumDStates = &minimum;
    dc.PlatformStateCount = 1;
    CHECK(!NpCoordCpuConstraint(&dc) && minimum == PowerDeviceD3);
    for (unsigned i = 0; i < 8; ++i) {
        dc.DeviceHandle = &gCpus[i];
        minimum = PowerDeviceD3;
        CHECK(NpCoordCpuConstraint(&dc) && minimum == PowerDeviceD0);
    }
    CHECK(!NpReadCxsd(torn, NULL, 0x68, &sample));
    CHECK(!NpReadCxsd(torn, NULL, 0x6c, &sample));
    CHECK(!NpCoordQuery(PEP_NOTIFY_PPM_QUERY_PLATFORM_STATE_RESIDENCIES, &result));
    CHECK(NpCoordSnapshot(&out) && out.Offset == 0x68 && !out.Ticks && out.LastCount == 99);
    NpCoordBegin(&w);
    NpCoordBegin(&other);
    CHECK(w.Owner && !other.Owner);
    mockTicks += 19200000;
    NpCoordEnd(&w, TRUE);
    CHECK(NpCoordQuery(PEP_NOTIFY_PPM_QUERY_PLATFORM_STATE_RESIDENCIES, &result) && !r.Residency);
    CHECK(dispatch(&gCpus[0], PEP_NOTIFY_PPM_IDLE_PRE_EXECUTE, &execute) &&
          execute.Status == STATUS_SUCCESS);
    execute.Status = -1;
    CHECK(dispatch(&gCpus[0], PEP_NOTIFY_PPM_IDLE_EXECUTE, &execute) &&
          execute.Status == STATUS_SUCCESS);
    CHECK(mockHalts == 1 && gCpus[0].IdleExecCount == 1);
    execute.PlatformState = PEP_PLATFORM_IDLE_STATE_NONE;
    execute.CoordinatedStateCount = 0;
    CHECK(dispatch(&gCpus[0], PEP_NOTIFY_PPM_IDLE_EXECUTE, &execute) && mockHalts == 2);
    CHECK(NpCoordSnapshot(&out) && out.Attempts == 2);
    CHECK(NpCoordQuery(PEP_NOTIFY_PPM_QUERY_PLATFORM_STATE_RESIDENCIES, &result));
    CHECK(r.Residency == 10000000 && r.TransitionCount == 1);
    NpCoordBegin(&w);
    record(1, 1, 2, 1);
    mockTicks += 100;
    NpCoordEnd(&w, TRUE);
    NpCoordBegin(&w);
    record(2, 3, 700, 699);
    mockTicks += 100;
    NpCoordEnd(&w, TRUE);
    NpCoordBegin(&w);
    record(3, 800, 810, 709);
    mockTicks += 100;
    NpCoordOffline();
    NpCoordEnd(&w, TRUE);
    CHECK(NpCoordSnapshot(&out) && out.Rejected == 3 && out.Transitions == 1 && out.Empty == 1);
    gCoordOnline = 1;
    gSystemShutdownActive = 1;
    NpCoordBegin(&w);
    CHECK(!w.Owner);
    gSystemShutdownActive = 0;
    record(UINT32_MAX, 1000, 2000, 0xffffffff);
    NpCoordBegin(&w);
    record(0, 2100, 2148, 0x10000002fULL);
    mockTicks += 100;
    NpCoordEnd(&w, TRUE);
    CHECK(NpCoordSnapshot(&out) && out.Residency100ns == 10000025 && out.Transitions == 2);
    /* A stale sample must not survive a contended before-read. */
    gCoordBusy = 1;
    NpCoordBegin(&w);
    CHECK(w.Owner && !w.Valid);
    gCoordBusy = 0;
    NpCoordEnd(&w, TRUE);
    CHECK(NpCoordSnapshot(&out) && out.Rejected == 4);
    CHECK(resetCount == 0);
    PEP_PPM_ENTER_SYSTEM_STATE sleep = {1};
    CHECK(dispatch(&gCpus[0], PEP_NOTIFY_PPM_ENTER_SYSTEM_STATE, &sleep));
    CHECK(!gSystemShutdownActive && resetCount == 0);
    NpCoordSystemPower(PowerSystemShutdown, PowerActionShutdownReset);
    CHECK(dispatch(&gCpus[0], PEP_NOTIFY_PPM_ENTER_SYSTEM_STATE, &sleep) && resetCount == 0);
    gEnablePepDirectPsciReset = 0;
    CHECK(dispatch(&gCpus[0], PEP_NOTIFY_PPM_ENTER_SYSTEM_STATE, &enter) && resetCount == 0);
    gEnablePepDirectPsciReset = 1;
    for (unsigned action = PowerActionShutdown; action <= PowerActionShutdownOff; ++action) {
        gCoordOnline = 1;
        gSystemShutdownActive = 0;
        NpCoordSystemPower(1, action);
        CHECK(!gSystemShutdownActive && !gLastSystemShutdownAction);
        NpCoordBegin(&w);
        CHECK(w.Owner && w.Valid);
        LONG epoch = gCoordEpoch;
        NpCoordSystemPower(PowerSystemShutdown, action);
        CHECK(resetCount == (action > PowerActionShutdownReset));
        CHECK(dispatch(&gCpus[0], PEP_NOTIFY_PPM_ENTER_SYSTEM_STATE, &sleep));
        CHECK(resetCount == (action > PowerActionShutdownReset));
        for (int i = 0; i < 8; ++i)
            CHECK(dispatch(&gCpus[i], PEP_NOTIFY_PPM_ENTER_SYSTEM_STATE, &enter));
        CHECK(resetCount == (action >= PowerActionShutdownReset));
        CHECK(!NpCoordReady() && gCoordEpoch == epoch + 1 && gLastSystemShutdownAction == (LONG)action);
        NpCoordEnd(&w, TRUE);
        CHECK(NpCoordSnapshot(&out) && out.Shutdown && out.Transitions == 2);
    }
    NpCoordRelease(FALSE);
    CHECK(!gCoordPage && !maps && !NpCoordReady());
    return 0;
}
