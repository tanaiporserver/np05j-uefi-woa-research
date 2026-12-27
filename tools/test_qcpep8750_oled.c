/* Link the native C11 core and exercise the same lab policy as the ARM64 package. */
#include "AossQmpClient.h"
#include "DpmStateMachine.h"
#include "PpmIdlePerf.h"
#include <assert.h>
#include <stdio.h>

#define VOID void
#define _In_
#define NP05J_OLED_STANDBY 1
#define UNREFERENCED_PARAMETER(p) ((void)(p))
typedef void *WDFDRIVER;
/* Start with all unsafe settings enabled, as if upgrading an older lab service. */
static unsigned gEnablePsciC4Retention = 1, gEnablePepDirectPsciReset = 1, gEnableDynamicDdrRpmh = 1,
                gStandbyDdrFloorEnable = 1, gEnableAmuFeedback = 1, gEnableCpussSleepStats = 1,
                gGpuSlumberPepMode = 2, gEnableGpuIcbScaling = 1, gEnableSleepGpioPark = 1,
                gEnableCoordS0ix = 1, gEnableAossQmp = 1, gRailArbiterDryRun = 0,
                gLockIntSteerNoPark = 0;
#ifdef NP05J_COORD_S0IX
#include <wchar.h>
typedef void *WDFKEY;
typedef const wchar_t *UNICODE_STRING;
typedef unsigned ULONG;
static int valueInRegistry;
#define NT_SUCCESS(s) ((s)>=0)
#define WdfDriverOpenParametersRegistryKey(d,a,b,k) (*(k)=&valueInRegistry,0)
#define RtlInitUnicodeString(p,str) (*(p)=(str))
static int resetValue = -1;
static int queryDword(UNICODE_STRING name, ULONG *p) {
    int v = !wcscmp(name,L"EnableCoordS0ix") ? valueInRegistry :
            !wcscmp(name,L"EnablePepDirectPsciReset") ? resetValue : -1;
    if (v < 0) return -1;
    *p=(ULONG)v;
    return 0;
}
#define WdfRegistryQueryULong(k,n,p) queryDword(*(n),p)
#define WdfRegistryClose(k) ((void)(k))
#endif
#include "lab_config.h"

static void reject_write(void *ctx, uint64_t base, uint32_t offset, uint32_t value) {
    (void)ctx;
    (void)base;
    (void)offset;
    (void)value;
    assert(0 && "unexpected write during guest idle");
}
int main(void) {
    NP05J_HAL_OPS hal = {.Write32 = reject_write};
    NP05J_PEP_CONFIG cfg;
    NP05J_PPM_MANAGER ppm;
    NP05J_DPM_MACHINE dpm;
    NP05J_AOSS_QMP_CLIENT qmp;
    unsigned expected = 0;
#ifdef NP05J_COORD_S0IX
    for (int i=-1; i<=2; ++i) {
        valueInRegistry=i;
        LoadNp05jPepRegistryOverrides(NULL);
        assert(gEnableCoordS0ix==(i==1));
    }
#ifdef NP05J_V311
    valueInRegistry=0;
    for (resetValue=-1; resetValue<=2; ++resetValue) {
        LoadNp05jPepRegistryOverrides(NULL);
        assert(gEnablePepDirectPsciReset==(resetValue==1) && !gEnableCoordS0ix);
    }
    resetValue=0;
    puts("PASS v31.1 restart option missing/0/1/2 independent from sleep");
#endif
    valueInRegistry=1;
    expected=1;
    puts("PASS v31 registry missing/0/1/2, only DWORD 1 enables coordinated idle");
#endif
    LoadNp05jPepRegistryOverrides(NULL);
#include "core_config.h"
    assert(cfg.RailArbiterDryRun == 1 && cfg.LockIntSteerNoPark == 1);
    assert(cfg.EnableCoordS0ix==expected && !cfg.EnableDynamicDdrRpmh && !cfg.GpuSlumberPepMode);
    assert(!cfg.EnablePsciC4 && !cfg.EnableAossQmp && !gEnablePepDirectPsciReset);
    assert(!gStandbyDdrFloorEnable && !gEnableAmuFeedback && !gEnableCpussSleepStats);
    assert(!gEnableGpuIcbScaling && !gEnableSleepGpioPark);
    assert(NpPpmInit(&ppm, &cfg, cfg.EnablePsciC4) == NP_OK);
    for (unsigned i = 0; i < 8; ++i)
        assert(NpPpmAcceptProcessor(&ppm, i) == NP_OK);
    assert(ppm.AcceptedCpuMask == 255 && ppm.EnableCoordS0ix==expected && !ppm.EnablePsciC4);
    for (unsigned i = 0; i < 256; ++i) {
        uint32_t mask = 255;
        assert(NpPpmSetParkMask(&ppm, i, &mask) == NP_OK && !mask);
    }
    assert(NpAossQmpInit(&qmp, &hal, cfg.EnableAossQmp) == NP_OK);
    assert(NpAossQmpSendKeyVal(&qmp, "test", "mock", "state", 0) == NP_OK);
    assert(qmp.SuppressedCount == 1 && qmp.TxCount == 0);
    assert(NpDpmInit(&dpm, &hal, NULL, NULL, cfg.EnableCoordS0ix) == NP_OK);
    assert(NpDpmRegisterDevice(&dpm, 1, "\\_SB.GPU0", 2) == NP_OK);
    assert(NpDpmRegisterDevice(&dpm, 2, "\\_SB.UFS0", 1) == NP_OK);
    NP05J_DPM_DEVICE *gpu = NpDpmFindDevice(&dpm, 1);
    assert(gpu && gpu->DevClass == NP05J_DEV_GPU0);
    for (unsigned i = 0; i < 10000; ++i) {
        unsigned now = 4 * i + 1;
        assert(NpDpmSetComponentFState(&dpm, 1, 1, 1, now) == NP_OK);
        assert(NpDpmSetDeviceDState(&dpm, 1, 4, now + 1) == NP_OK);
        assert(NpDpmSetDeviceDState(&dpm, 1, 1, now + 2) == NP_OK);
        assert(NpDpmSetComponentFState(&dpm, 1, 1, 0, now + 3) == NP_OK);
        assert(gpu->CurrentDState == 1 && gpu->CompFState[1] == 0);
        assert(NpDpmFindDevice(&dpm, 2)->CurrentDState == 1);
    }
    assert(gpu->FStateTransitions == 20000 && gpu->DStateTransitions == 20000);
    assert(dpm.EnableCoordS0ix==expected && !ppm.TotalResidencyUs && !dpm.LastSocStats.CxsdCount);
    puts("PASS qcpep8750 native core, pinned lab flags, 256 park masks, QMP suppressed, 10000 mocked "
         "GPU D/F cycles, UFS stays D0");
    return 0;
}
