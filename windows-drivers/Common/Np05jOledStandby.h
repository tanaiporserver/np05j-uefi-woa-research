/* The caller holds the state lock. This policy has no WDF or MMIO dependencies. */
#pragma once

enum {
    NpScreenOff = 0, NpScreenOn = 1, NpScreenDim = 2,
    NpAllDisplaysOff = 0x83, NpDisplayOn = 0x84,
    NpSleepEntry = 0x87, NpSleepExit = 0x88, NpWakeIntent = 0x89,
    NpStandbyReset = 0x100
};

typedef struct {
    unsigned ConsoleOff;
    unsigned AllOff;
    unsigned Sleeping;
    unsigned WakePending;
} NP05J_OLED_PHASE;

static unsigned NpOledUpdate(NP05J_OLED_PHASE *p, unsigned event)
{
    switch (event) {
    case NpScreenOff:
        p->ConsoleOff = 1;
        break;
    case NpScreenOn:
    case NpScreenDim:
    case NpStandbyReset:
        p->ConsoleOff = 0;
        p->AllOff = p->Sleeping = p->WakePending = 0;
        break;
    case NpAllDisplaysOff:
        if (!p->WakePending) p->AllOff = 1;
        break;
    case NpDisplayOn:
        /* The next session needs a fresh console and all-display off pair. */
        p->ConsoleOff = p->AllOff = p->Sleeping = p->WakePending = 0;
        break;
    case NpSleepEntry:
        if (p->AllOff && !p->WakePending) p->Sleeping = 1;
        break;
    case NpSleepExit:
        p->Sleeping = 0;
        break;
    case NpWakeIntent:
        if (p->AllOff) p->WakePending = 1;
        p->Sleeping = 0;
        break;
    default:
        break;
    }
    return p->ConsoleOff && p->AllOff && p->Sleeping && !p->WakePending;
}
