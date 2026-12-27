/* Exercise the same policy the PEP compiles. Run with cc and sanitizers. */
#include "../windows-drivers/Common/Np05jOledStandby.h"
#include <assert.h>
#include <stdio.h>

static unsigned count;
static void walk(NP05J_OLED_PHASE state, unsigned depth)
{
    static const unsigned inputs[] = {
        NpScreenOff, NpScreenOn, NpScreenDim, NpAllDisplaysOff, NpDisplayOn,
        NpSleepEntry, NpSleepExit, NpWakeIntent, NpStandbyReset, 0x99
    };
    if (!depth) return;
    for (unsigned i = 0; i < sizeof(inputs)/sizeof(inputs[0]); ++i) {
        NP05J_OLED_PHASE next = state;
        unsigned event = inputs[i];
        unsigned before = state.ConsoleOff && state.AllOff && state.Sleeping && !state.WakePending;
        unsigned active = NpOledUpdate(&next, event);
        ++count;
        assert(!next.Sleeping || (next.AllOff && !next.WakePending));
        if (active && !before) {
            assert((event == NpSleepEntry && state.AllOff && state.ConsoleOff) ||
                   (event == NpScreenOff && state.AllOff && state.Sleeping));
        }
        if (event == NpScreenOn || event == NpScreenDim || event == NpDisplayOn ||
            event == NpSleepExit || event == NpWakeIntent || event == NpStandbyReset)
            assert(!active);
        if (event == 0x99) assert(before == active);
        assert(NpOledUpdate(&next, event) == active);
        walk(next, depth-1);
    }
}

int main(void)
{
    NP05J_OLED_PHASE p = {0};
    walk(p, 6);
    for (unsigned i = 0; i < 10000; ++i) {
        unsigned first = i & 1 ? NpAllDisplaysOff : NpScreenOff;
        assert(!NpOledUpdate(&p, first));
        assert(!NpOledUpdate(&p, first == NpScreenOff ? NpAllDisplaysOff : NpScreenOff));
        assert(NpOledUpdate(&p, NpSleepEntry));
        assert(!NpOledUpdate(&p, NpSleepExit));
        assert(NpOledUpdate(&p, NpSleepEntry));
        assert(!NpOledUpdate(&p, NpWakeIntent));
        assert(!NpOledUpdate(&p, NpSleepEntry));
        assert(!NpOledUpdate(&p, NpDisplayOn));
        assert(!NpOledUpdate(&p, NpScreenOn));
    }
    printf("PASS %u transitions plus 10000 standby cycles\n", count);
    return 0;
}
