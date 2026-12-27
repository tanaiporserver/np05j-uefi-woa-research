/* NP05J v31. PoFx owns the multi-CPU rendezvous, Gunyah owns physical idle.
 * Include after the private PEP/CPU state definitions. No WDF calls, waits,
 * spinlocks or work queues in the idle and residency callbacks. */
#pragma once
#include "CoordIdle.h"

#define NP_COORD_STATS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x876, METHOD_BUFFERED, FILE_READ_ACCESS)
typedef struct {
    ULONG Version, Size, Requested, Mapped, Online, CpuMask, ClockHz, Offset;
    ULONGLONG Attempts, Empty, Rejected, Transitions, Ticks, Residency100ns;
    ULONG Vetoes, Contention, LastCount, Shutdown;
} NP_COORD_STATS_V1;
C_ASSERT(sizeof(NP_COORD_STATS_V1) == 96);
C_ASSERT(NP_COORD_STATS == 0x002261D8U);

static PVOID gCoordPage;
static ULONG gCoordOffset, gCoordClock, gCoordLastCount;
static volatile LONG gCoordMapped, gCoordOnline, gCoordEpoch;
static volatile LONG gCoordVetoes, gCoordContention, gCoordSampling, gCoordBusy;
static NP_CX_TOTAL gCoordTotal;

static __inline LONG NpCoordGet(volatile LONG *p)
{
    return InterlockedCompareExchange(p, 0, 0);
}

static uint32_t NpCoordRead(void *ctx, uint32_t offset)
{
    if ((offset & 3U) || offset > SM8750_RPMH_STATS_SIZE - 4U) return 0;
    return READ_REGISTER_ULONG((PULONG)((PUCHAR)ctx + offset));
}

static BOOLEAN NpCoordReady(VOID)
{
    return gEnableCoordS0ix && NpCoordGet(&gCoordOnline) && NpCoordGet(&gCoordMapped) &&
           NpCoordGet(&gCpuAcceptedMask) == 0xff && !NpCoordGet(&gSystemShutdownActive);
}

static VOID NpCoordOffline(VOID)
{
    InterlockedExchange(&gCoordOnline, 0);
    InterlockedIncrement(&gCoordEpoch);
}

/* Freeze new work on the first confirmed shutdown indication. ENTER_SYSTEM_STATE
 * is broadcast to all processors. No notification here waits on other cores. */
static VOID NpCoordShutdown(VOID)
{
    if (InterlockedExchange(&gSystemShutdownActive, 1) == 0)
        NpCoordOffline();
}

static VOID NpCoordSystemPower(SYSTEM_POWER_STATE state, POWER_ACTION action)
{
    if (state == PowerSystemShutdown &&
        (action == PowerActionShutdownReset || action == PowerActionShutdownOff ||
         action == PowerActionShutdown)) {
        InterlockedExchange(&gLastSystemShutdownAction, (LONG)action);
        NpCoordShutdown();
    } else {
        InterlockedExchange(&gLastSystemShutdownAction, 0);
    }
}

#ifdef NP05J_V311
static volatile LONG gCoordRestartIssued;

/* Called only by the final shutdown notification. A power IRP, a display
 * transition or a sleep request alone must never trigger a reset. */
static BOOLEAN NpCoordCommitRestart(VOID)
{
    return gEnablePepDirectPsciReset == 1U && NpCoordGet(&gSystemShutdownActive) &&
           NpCoordGet(&gLastSystemShutdownAction) == (LONG)PowerActionShutdownReset &&
           InterlockedCompareExchange(&gCoordRestartIssued, 1, 0) == 0;
}
#endif

static BOOLEAN NpCoordCpuConstraint(PPEP_DEVICE_PLATFORM_CONSTRAINTS dc)
{
    if (!gEnableCoordS0ix || !dc->MinimumDStates || dc->PlatformStateCount != 1)
        return FALSE;
    for (ULONG i = 0; i < NP_S0IX_CPUS; ++i) {
        if (dc->DeviceHandle == (PEPHANDLE)&gCpus[i]) {
            dc->MinimumDStates[0] = PowerDeviceD0;
            return TRUE;
        }
    }
    return FALSE;
}

static BOOLEAN NpCoordTryLock(VOID)
{
    if (InterlockedCompareExchange(&gCoordBusy, 1, 0) == 0) return TRUE;
    InterlockedIncrement(&gCoordContention);
    return FALSE;
}

static VOID NpCoordUnlock(VOID)
{
    InterlockedExchange(&gCoordBusy, 0);
}

/* The PoFx plugin is boot-lifetime. Revalidate the translated resource at
 * each prepare, and withdraw access before release, even if the VA is kept. */
static VOID NpCoordPrepare(WDFCMRESLIST list)
{
    NP_CX_SAMPLE sample;
    PHYSICAL_ADDRESS pa;
    ULONG matches = 0;
    NpCoordOffline();
    InterlockedExchange(&gCoordMapped, 0);
    if (!gEnableCoordS0ix || !list) return;
    for (ULONG i = 0; i < WdfCmResourceListGetCount(list); ++i) {
        PCM_PARTIAL_RESOURCE_DESCRIPTOR r = WdfCmResourceListGetDescriptor(list, i);
        if (!r || r->Type != CmResourceTypeMemory) continue;
        if (r->u.Memory.Start.QuadPart != SM8750_RPMH_STATS_PA ||
            r->u.Memory.Length != SM8750_RPMH_STATS_SIZE ||
            !(r->Flags & CM_RESOURCE_MEMORY_READ_ONLY)) return;
        ++matches;
    }
    if (matches != 1 || !NpXpuCheckMmioRange(SM8750_RPMH_STATS_PA,
                                              SM8750_RPMH_STATS_SIZE, false)) return;
    gCoordClock = (ULONG)_ReadStatusReg(ARM64_CNTFRQ_EL0);
    if (gCoordClock != NP_XO_HZ) return;
    pa.QuadPart = SM8750_RPMH_STATS_PA;
    if (!gCoordPage)
        gCoordPage = MmMapIoSpaceEx(pa, SM8750_RPMH_STATS_SIZE, PAGE_READONLY | PAGE_NOCACHE);
    if (!gCoordPage || !NpCoordTryLock()) return;
    uint32_t offset = 0;
    if (NpFindCxsd(NpCoordRead, gCoordPage, &offset) &&
        NpReadCxsd(NpCoordRead, gCoordPage, offset, &sample)) {
        gCoordOffset = offset;
        gCoordLastCount = sample.Count;
        InterlockedExchange(&gCoordMapped, 1);
    }
    NpCoordUnlock();
}

static VOID NpCoordRelease(BOOLEAN keep)
{
    NpCoordOffline();
    InterlockedExchange(&gCoordMapped, 0);
    if (!keep && gCoordPage) {
        /* No PoFx callbacks can exist if registration never succeeded. */
        MmUnmapIoSpace(gCoordPage, SM8750_RPMH_STATS_SIZE);
        gCoordPage = NULL;
    }
}

typedef struct {
    LONG Epoch;
    BOOLEAN Owner, Valid;
    ULONGLONG Start;
    NP_CX_SAMPLE Before;
} NP_COORD_WINDOW;

static VOID NpCoordBegin(NP_COORD_WINDOW *window)
{
    if (!NpCoordReady()) return;
    if (InterlockedCompareExchange(&gCoordSampling, 1, 0)) {
        InterlockedIncrement(&gCoordContention);
        return;
    }
    window->Owner = TRUE;
    window->Valid = FALSE;
    window->Epoch = NpCoordGet(&gCoordEpoch);
    window->Start = _ReadStatusReg(ARM64_CNTVCT_EL0);
    if (NpCoordTryLock()) {
        window->Valid = NpCoordReady() &&
            NpReadCxsd(NpCoordRead, gCoordPage, gCoordOffset, &window->Before);
        NpCoordUnlock();
    }
}

static VOID NpCoordEnd(NP_COORD_WINDOW *window, BOOLEAN success)
{
    if (!window->Owner) return;
    if (NpCoordTryLock()) {
        NP_CX_SAMPLE after = {0};
        BOOLEAN good = success && window->Valid && NpCoordReady() &&
            NpReadCxsd(NpCoordRead, gCoordPage, gCoordOffset, &after) &&
            NpCoordGet(&gCoordEpoch) == window->Epoch;
        ULONGLONG now = _ReadStatusReg(ARM64_CNTVCT_EL0);
        if (good) gCoordLastCount = after.Count;
        NpCreditCxsd(&gCoordTotal, &window->Before, &after, now - window->Start,
                     good && now >= window->Start);
        NpCoordUnlock();
    }
    window->Owner = FALSE;
    InterlockedExchange(&gCoordSampling, 0);
}

static BOOLEAN NpCoordSnapshot(NP_COORD_STATS_V1 *out)
{
    if (!NpCoordTryLock()) return FALSE;
    *out = (NP_COORD_STATS_V1) {
        1, sizeof(*out), gEnableCoordS0ix, (ULONG)NpCoordGet(&gCoordMapped), NpCoordReady(),
        (ULONG)NpCoordGet(&gCpuAcceptedMask), gCoordClock, gCoordOffset,
        gCoordTotal.Attempts, gCoordTotal.Empty, gCoordTotal.Rejected,
        gCoordTotal.Transitions, gCoordTotal.Ticks, NpTicks100ns(gCoordTotal.Ticks),
        (ULONG)NpCoordGet(&gCoordVetoes), (ULONG)NpCoordGet(&gCoordContention),
        gCoordLastCount, (ULONG)NpCoordGet(&gSystemShutdownActive)
    };
    NpCoordUnlock();
    return TRUE;
}

static BOOLEAN NpCoordName(PWSTR dst, USHORT *outCount, const WCHAR *src, USHORT reqCount, USHORT copyBytes)
{
    USHORT capacity = *outCount;
    *outCount = reqCount;
    if (dst && capacity >= reqCount) RtlCopyMemory(dst, src, copyBytes);
    return TRUE;
}

static BOOLEAN NpCoordQuery(ULONG notification, PVOID data)
{
    if (!data || !gEnableCoordS0ix) return FALSE;
    switch (notification) {
    case PEP_NOTIFY_PPM_QUERY_PLATFORM_STATES:
        ((PPEP_PPM_QUERY_PLATFORM_STATES)data)->PlatformStateCount = 1;
        return TRUE;
    case PEP_NOTIFY_PPM_QUERY_COORDINATED_STATES: {
        PPEP_PPM_QUERY_COORDINATED_STATES q = data;
        if (q->Count != 1) return FALSE;
        q->States[0] = (PEP_COORDINATED_IDLE_STATE) {
            NP_EXIT_100NS, NP_MIN_100NS, NP_S0IX_CPUS, 1
        };
        return TRUE;
    }
    case PEP_NOTIFY_PPM_QUERY_COORDINATED_DEPENDENCY: {
        PPEP_PPM_QUERY_COORDINATED_DEPENDENCY q = data;
        q->DependencySizeUsed = 0;
        if (q->StateIndex || q->DependencyIndex >= NP_S0IX_CPUS || !q->DependencySize)
            return FALSE;
        PNP05J_PEP_CPU cpu = &gCpus[q->DependencyIndex];
        if (!cpu->Registered || !cpu->KernelHandle) return FALSE;
        q->TargetProcessor = cpu->KernelHandle;
        /* WFI wakes spuriously. Any last CPU may initiate, all eight depend on C1. */
        q->Options[0] = (PEP_COORDINATED_DEPENDENCY_OPTION){0, TRUE, TRUE, TRUE};
        q->DependencySizeUsed = 1;
        return TRUE;
    }
    case PEP_NOTIFY_PPM_QUERY_PLATFORM_STATE: {
        PPEP_PPM_QUERY_PLATFORM_STATE q = data;
        q->State.DependencyArrayUsed = 0;
        if (q->StateIndex || q->State.DependencyArrayCount < NP_S0IX_CPUS - 1U) return FALSE;
        for (ULONG i = 0; i < NP_S0IX_CPUS; ++i)
            if (!gCpus[i].Registered || !gCpus[i].KernelHandle) return FALSE;
        q->State.InitiatingProcessor = gCpus[0].KernelHandle;
        q->State.InitiatingState = 0;
        q->State.Latency = NP_EXIT_100NS;
        q->State.BreakEvenDuration = NP_MIN_100NS;
        for (ULONG i = 1; i < NP_S0IX_CPUS; ++i)
            q->State.DependencyArray[i-1] = (PEP_PROCESSOR_IDLE_DEPENDENCY) {
                gCpus[i].KernelHandle, 0, FALSE, TRUE
            };
        q->State.DependencyArrayUsed = NP_S0IX_CPUS - 1U;
        return TRUE;
    }
    case PEP_NOTIFY_PPM_QUERY_COORDINATED_STATE_NAME: {
        static const WCHAR name[] = L"NP05J.GuestIdle";
        PPEP_PPM_QUERY_STATE_NAME q = data;
        /* Per WDK PEP_PPM_QUERY_STATE_NAME, NameSize is measured in WCHARs (including NUL). */
        return !q->StateIndex && NpCoordName(q->Name, &q->NameSize, name,
                                             (USHORT)(sizeof(name) / sizeof(name[0])),
                                             (USHORT)sizeof(name));
    }
    case PEP_NOTIFY_PPM_QUERY_VETO_REASONS:
        ((PPEP_PPM_QUERY_VETO_REASONS)data)->VetoReasonCount = 1;
        return TRUE;
    case PEP_NOTIFY_PPM_QUERY_VETO_REASON: {
        static const WCHAR reason[] = L"NP05J platform unavailable";
        PPEP_PPM_QUERY_VETO_REASON q = data;
        /* Per WDK PEP_PPM_QUERY_VETO_REASON, NameSize is measured in BYTES (including NUL). */
        return q->VetoReason == 1 && NpCoordName(q->Name, &q->NameSize, reason,
                                                 (USHORT)sizeof(reason),
                                                 (USHORT)sizeof(reason));
    }
    case PEP_NOTIFY_PPM_TEST_IDLE_STATE: {
        PPEP_PPM_TEST_IDLE_STATE q = data;
        q->VetoReason = PEP_IDLE_VETO_NONE;
        if (q->PlatformState != PEP_PLATFORM_IDLE_STATE_NONE &&
            (q->PlatformState != 0 || !NpCoordReady())) {
            q->VetoReason = 1;
            InterlockedIncrement(&gCoordVetoes);
        }
        return TRUE;
    }
    case PEP_NOTIFY_PPM_QUERY_PLATFORM_STATE_RESIDENCIES: {
        PPEP_PPM_PLATFORM_STATE_RESIDENCIES r = data;
        NP_COORD_STATS_V1 snapshot;
        if (r->Count != 1 || !r->States || !NpCoordSnapshot(&snapshot) ||
            !snapshot.Mapped || snapshot.Attempts == snapshot.Rejected) return FALSE;
        r->States[0].Residency = snapshot.Residency100ns;
        r->States[0].TransitionCount = snapshot.Transitions;
        return TRUE;
    }
    default:
        return FALSE;
    }
}
