/*
 * DpmStateMachine.c — DPM Device/Component Lifecycle, Constraints & QCOM_SOC DRIPS.SS1
 */
#include "DpmStateMachine.h"

static char DpmUpper(char c) {
    if (c >= 'a' && c <= 'z') {
        return (char)(c - 'a' + 'A');
    }
    return c;
}

static bool DpmContains(const char *Haystack, const char *Needle) {
    if (Haystack == NULL || Needle == NULL || Needle[0] == '\0') {
        return false;
    }
    for (size_t i = 0U; i < NP05J_DPM_PATH_CAP && Haystack[i] != '\0'; i++) {
        size_t j = 0U;
        while (Needle[j] != '\0') {
            char c1 = Haystack[i + j];
            char c2 = Needle[j];
            if (c1 == '\0') {
                return false;
            }
            if (DpmUpper(c1) != DpmUpper(c2)) {
                break;
            }
            j++;
        }
        if (Needle[j] == '\0') {
            return true;
        }
    }
    return false;
}

static NP05J_DPM_DEV_CLASS ClassifyPath(const char *Path) {
    if (DpmContains(Path, "GPU_") || DpmContains(Path, "VIDEO_") || DpmContains(Path, "VIDEO2_")) {
        return NP05J_DEV_TELEMETRY;
    }
    if (DpmContains(Path, "GPU0") || DpmContains(Path, "GFX")) {
        return NP05J_DEV_GPU0;
    }
    if (DpmContains(Path, "UFS")) {
        return NP05J_DEV_UFS0;
    }
    if (DpmContains(Path, "PCI")) {
        return NP05J_DEV_PCI0;
    }
    if (DpmContains(Path, "UAR1")) {
        return NP05J_DEV_UAR1;
    }
    if (DpmContains(Path, "SPI") || DpmContains(Path, "SYNA")) {
        return NP05J_DEV_SPI;
    }
    if (DpmContains(Path, "ADSS") || DpmContains(Path, "CDSS") || DpmContains(Path, "SOCS") || DpmContains(Path, "SPSS") || DpmContains(Path, "CDSP")) {
        return NP05J_DEV_DSP;
    }
    if (DpmContains(Path, "USB") || DpmContains(Path, "URS0") || DpmContains(Path, "XHCI") || DpmContains(Path, "UFN")) {
        return NP05J_DEV_USB;
    }
    if (DpmContains(Path, "AUD") || DpmContains(Path, "ADCM") || DpmContains(Path, "AUCD")) {
        return NP05J_DEV_AUDIO;
    }
    if (DpmContains(Path, "DISP") || DpmContains(Path, "MDP")) {
        return NP05J_DEV_DISPLAY;
    }
    return NP05J_DEV_GENERIC;
}

int NpDpmInit(
    NP05J_DPM_MACHINE    *Dpm,
    const NP05J_HAL_OPS  *Hal,
    NP05J_ACPI_PR_BRIDGE *PrBridge,
    NP05J_CLOCK_GDSC_MGR *ClkMgr,
    bool                  EnableCoordS0ix) {
    if (Dpm == NULL || Hal == NULL) {
        return NP_ERR_INVAL;
    }
    NpPepZeroMem(Dpm, sizeof(*Dpm));
    Dpm->Hal = *Hal;
    Dpm->PrBridge = PrBridge;
    Dpm->ClkMgr = ClkMgr;
    Dpm->EnableCoordS0ix = EnableCoordS0ix;
    return NP_OK;
}

NP05J_DPM_DEVICE *NpDpmFindDevice(NP05J_DPM_MACHINE *Dpm, uint64_t HandleId) {
    if (Dpm == NULL || HandleId == 0ULL) {
        return NULL;
    }
    for (uint32_t i = 0U; i < NP05J_DPM_MAX_DEVS; i++) {
        if (Dpm->Devices[i].InUse && Dpm->Devices[i].HandleId == HandleId) {
            return &Dpm->Devices[i];
        }
    }
    return NULL;
}

int NpDpmRegisterDevice(
    NP05J_DPM_MACHINE *Dpm,
    uint64_t           HandleId,
    const char        *AcpiPath,
    uint32_t           ComponentCount) {
    int free_slot = -1;
    NP05J_DPM_DEVICE *dev;

    if (Dpm == NULL || HandleId == 0ULL) {
        return NP_ERR_INVAL;
    }

    dev = NpDpmFindDevice(Dpm, HandleId);
    if (dev == NULL) {
        for (uint32_t i = 0U; i < NP05J_DPM_MAX_DEVS; i++) {
            if (!Dpm->Devices[i].InUse) {
                free_slot = (int)i;
                break;
            }
        }
        if (free_slot < 0) {
            return NP_ERR_NOMEM;
        }
        dev = &Dpm->Devices[free_slot];
        NpPepZeroMem(dev, sizeof(*dev));
        dev->InUse = true;
        dev->HandleId = HandleId;
        dev->CurrentDState = 1U; /* D0 on registration */
        Dpm->ActiveDevCount++;
    }

    NpPepCopyStr(dev->AcpiPath, sizeof(dev->AcpiPath), (AcpiPath != NULL) ? AcpiPath : "\\_SB.UNKNOWN");
    dev->DevClass = ClassifyPath(dev->AcpiPath);
    dev->ComponentCount = (ComponentCount > NP05J_DPM_MAX_COMPS) ? NP05J_DPM_MAX_COMPS : ComponentCount;
    return NP_OK;
}

int NpDpmUnregisterDevice(NP05J_DPM_MACHINE *Dpm, uint64_t HandleId) {
    NP05J_DPM_DEVICE *dev = NpDpmFindDevice(Dpm, HandleId);
    if (dev == NULL) {
        return NP_ERR_NOENT;
    }
    if (dev->IsCrashdump && Dpm->CrashdumpDevCount > 0U) {
        Dpm->CrashdumpDevCount--;
    }
    if (Dpm->ActiveDevCount > 0U) {
        Dpm->ActiveDevCount--;
    }
    NpPepZeroMem(dev, sizeof(*dev));
    return NP_OK;
}

static bool DpmIsConstrainedBlocking(const NP05J_DPM_DEVICE *Dev) {
    if (Dev == NULL || !Dev->InUse || Dev->IsCrashdump) {
        return false;
    }
    /* Matches NpDpmQueryDeviceIdleConstraints / NpDpmQueryComponentIdleConstraints for Platform State 0:
     * only GPU0 Component 1 (Graphics) imposes an F1 idle constraint on Platform State 0 (DRIPS). */
    return (Dev->DevClass == NP05J_DEV_GPU0 &&
            Dev->CurrentDState == 1U &&
            Dev->CompFState[1] == 0U);
}

int NpDpmSetDeviceDState(
    NP05J_DPM_MACHINE *Dpm,
    uint64_t           HandleId,
    uint32_t           PowerState,
    uint64_t           NowUs) {
    NP05J_DPM_DEVICE *dev = NpDpmFindDevice(Dpm, HandleId);
    bool going_active;

    if (dev == NULL || PowerState == 0U || PowerState > 5U) {
        return NP_ERR_INVAL;
    }

    going_active = (PowerState == 1U);
    if (dev->DevClass == NP05J_DEV_GPU0) {
        if (dev->CurrentDState == 1U && !going_active) {
            if (dev->CompFState[1] == 0U && dev->ActiveStartUs != 0ULL && NowUs > dev->ActiveStartUs) {
                dev->BlockingTimeUs += (NowUs - dev->ActiveStartUs);
            }
            dev->ActiveStartUs = 0ULL;
        } else if (dev->CurrentDState != 1U && going_active) {
            dev->ActiveStartUs = (dev->CompFState[1] == 0U) ? NowUs : 0ULL;
        }
    }

    if (dev->CurrentDState != PowerState) {
        dev->CurrentDState = PowerState;
        dev->DStateTransitions++;
        if (Dpm->PrBridge != NULL) {
            (void)NpAcpiPrSetResourceState(
                Dpm->PrBridge,
                dev->AcpiPath,
                (uint32_t)(dev - Dpm->Devices) + 1U,
                going_active);
        }
        if (Dpm->ClkMgr != NULL && dev->DevClass == NP05J_DEV_UAR1) {
            (void)NpClkGdscSetUar1State(Dpm->ClkMgr, going_active, 0U);
        }
    }
    return NP_OK;
}

int NpDpmSetComponentFState(
    NP05J_DPM_MACHINE *Dpm,
    uint64_t           HandleId,
    uint32_t           Component,
    uint32_t           FState,
    uint64_t           NowUs) {
    NP05J_DPM_DEVICE *dev = NpDpmFindDevice(Dpm, HandleId);
    uint32_t prev;

    if (dev == NULL || Component >= NP05J_DPM_MAX_COMPS) {
        return NP_ERR_INVAL;
    }

    prev = dev->CompFState[Component];
    /* Only account DRIPS blocking time for the platform-idle-constrained component (GPU0 Comp 1).
     * Previously Comp 0/1/2 all shared dev->ActiveStartUs and accumulated across boot, producing
     * bogus >100% (413%) NoHwDrips.GPU0 reports in SleepStudy. */
    if (dev->DevClass == NP05J_DEV_GPU0 && Component == 1U) {
        if (prev == 0U && FState != 0U) {
            if (dev->ActiveStartUs != 0ULL && NowUs > dev->ActiveStartUs) {
                dev->BlockingTimeUs += (NowUs - dev->ActiveStartUs);
            }
            dev->ActiveStartUs = 0ULL;
        } else if (prev != 0U && FState == 0U) {
            dev->ActiveStartUs = (dev->CurrentDState == 1U) ? NowUs : 0ULL;
        }
    }

    if (prev != FState) {
        dev->CompFState[Component] = FState;
        dev->FStateTransitions++;
        if (Dpm->ClkMgr != NULL && dev->DevClass == NP05J_DEV_GPU0 && Component == 1U) {
            (void)NpClkGdscSetGpuActive(Dpm->ClkMgr, (FState == 0U));
        }
    }
    return NP_OK;
}

int NpDpmSetComponentPState(
    NP05J_DPM_MACHINE *Dpm,
    uint64_t           HandleId,
    uint32_t           Component,
    uint32_t           PerfSet,
    uint64_t           Value) {
    NP05J_DPM_DEVICE *dev = NpDpmFindDevice(Dpm, HandleId);
    if (dev == NULL || Component >= NP05J_DPM_MAX_COMPS || PerfSet >= NP05J_DPM_MAX_PSETS) {
        return NP_ERR_INVAL;
    }
    dev->CompPState[Component][PerfSet] = Value;
    return NP_OK;
}

int NpDpmSetCrashdumpDevice(NP05J_DPM_MACHINE *Dpm, uint64_t HandleId, bool IsCrashdump) {
    NP05J_DPM_DEVICE *dev = NpDpmFindDevice(Dpm, HandleId);
    if (dev == NULL) {
        return NP_ERR_NOENT;
    }
    if (!dev->IsCrashdump && IsCrashdump) {
        dev->IsCrashdump = true;
        Dpm->CrashdumpDevCount++;
    } else if (dev->IsCrashdump && !IsCrashdump) {
        dev->IsCrashdump = false;
        if (Dpm->CrashdumpDevCount > 0U) {
            Dpm->CrashdumpDevCount--;
        }
    }
    return NP_OK;
}

int NpDpmPowerOnCrashdump(NP05J_DPM_MACHINE *Dpm, uint64_t HandleId) {
    NP05J_DPM_DEVICE *dev = NpDpmFindDevice(Dpm, HandleId);
    if (dev == NULL) {
        return NP_ERR_NOENT;
    }
    dev->CurrentDState = 1U;
    dev->CompFState[0] = 0U;
    Dpm->CrashdumpWakeCount++;
    if (Dpm->PrBridge != NULL) {
        (void)NpAcpiPrSetResourceState(Dpm->PrBridge, dev->AcpiPath, (uint32_t)(dev - Dpm->Devices) + 1U, true);
    }
    return NP_OK;
}

int NpDpmQueryDeviceIdleConstraints(
    NP05J_DPM_MACHINE *Dpm,
    uint64_t           HandleId,
    uint32_t           PlatformStateCount,
    uint32_t          *OutMinDStates) {
    NP05J_DPM_DEVICE *dev = NpDpmFindDevice(Dpm, HandleId);
    if (dev == NULL || OutMinDStates == NULL || PlatformStateCount == 0U) {
        return NP_ERR_INVAL;
    }
    for (uint32_t s = 0U; s < PlatformStateCount; s++) {
        /* 1 = PowerDeviceD0, 4 = PowerDeviceD3.
         * Platform State 0 (NP05J.GuestIdle / SW DRIPS) coordinates CPU idle + WDDM F-states;
         * CPUs, PIL DSPs (ADSS/CDSS/SOCS/SPSS), Audio/SPI/UAR1, telemetry stubs, and WDDM 3.x
         * multi-component GPU0 must not impose artificial Device D3 vetoes on Platform State 0. */
        if (s == 0U ||
            dev->IsCrashdump ||
            dev->DevClass == NP05J_DEV_UFS0 ||
            dev->DevClass == NP05J_DEV_TELEMETRY) {
            OutMinDStates[s] = 1U;
        } else {
            OutMinDStates[s] = 4U;
        }
    }
    return NP_OK;
}

int NpDpmQueryComponentIdleConstraints(
    NP05J_DPM_MACHINE *Dpm,
    uint64_t           HandleId,
    uint32_t           Component,
    uint32_t           PlatformStateCount,
    uint32_t          *OutMinFStates) {
    NP05J_DPM_DEVICE *dev = NpDpmFindDevice(Dpm, HandleId);
    if (dev == NULL || OutMinFStates == NULL || PlatformStateCount == 0U || Component >= NP05J_DPM_MAX_COMPS) {
        return NP_ERR_INVAL;
    }
    for (uint32_t s = 0U; s < PlatformStateCount; s++) {
        /* Safe default: require F1 for GPU0 Comp1 on deepest platform state (including PlatformStateCount==1) */
        if (!Dpm->EnableCoordS0ix || dev->IsCrashdump || dev->DevClass == NP05J_DEV_TELEMETRY) {
            OutMinFStates[s] = 0U;
        } else {
            OutMinFStates[s] = ((s > 0U || PlatformStateCount == 1U) && dev->DevClass == NP05J_DEV_GPU0 && Component == 1U) ? 1U : 0U;
        }
    }
    return NP_OK;
}

static const char *kSocSubsysNames[NP05J_SOC_SUBSYS_COUNT] = {
    "DRIPS.SS1", "GPU0", "UFS0", "PCI0", "ADSS", "CDSS", "USB", "DISP"
};

uint32_t NpDpmGetSocSubsystemCount(const NP05J_DPM_MACHINE *Dpm, uint32_t PlatformIdleIdx) {
    (void)PlatformIdleIdx;
    if (Dpm == NULL) {
        return 0U;
    }
    return NP05J_SOC_SUBSYS_COUNT;
}

int NpDpmResetSocSubsystemAccounting(NP05J_DPM_MACHINE *Dpm, uint64_t NowUs) {
    if (Dpm == NULL) {
        return NP_ERR_INVAL;
    }
    Dpm->AccountingResetUs = NowUs;
    Dpm->AccountingResetCount++;
    for (uint32_t i = 0U; i < NP05J_DPM_MAX_DEVS; i++) {
        NP05J_DPM_DEVICE *dev = &Dpm->Devices[i];
        if (!dev->InUse) {
            continue;
        }
        dev->BlockingTimeUs = 0ULL;
        dev->ActiveStartUs = DpmIsConstrainedBlocking(dev) ? NowUs : 0ULL;
    }
    return NP_OK;
}

int NpDpmQuerySocSubsystemAt(
    const NP05J_DPM_MACHINE *Dpm,
    uint32_t                 PlatformIdleIdx,
    uint32_t                 SubsystemIdx,
    uint64_t                 NowUs,
    NP05J_SOC_SUBSYS_INFO   *OutInfo) {
    uint64_t blk = 0ULL;
    (void)PlatformIdleIdx;

    if (Dpm == NULL || OutInfo == NULL || SubsystemIdx >= NP05J_SOC_SUBSYS_COUNT) {
        return NP_ERR_INVAL;
    }

    for (uint32_t i = 0U; i < NP05J_DPM_MAX_DEVS; i++) {
        const NP05J_DPM_DEVICE *dev = &Dpm->Devices[i];
        if (!dev->InUse) {
            continue;
        }
        if ((SubsystemIdx == 1U && dev->DevClass == NP05J_DEV_GPU0) ||
            (SubsystemIdx == 2U && dev->DevClass == NP05J_DEV_UFS0) ||
            (SubsystemIdx == 3U && dev->DevClass == NP05J_DEV_PCI0) ||
            (SubsystemIdx == 4U && DpmContains(dev->AcpiPath, "ADSS")) ||
            (SubsystemIdx == 5U && DpmContains(dev->AcpiPath, "CDSS")) ||
            (SubsystemIdx == 6U && dev->DevClass == NP05J_DEV_USB) ||
            (SubsystemIdx == 7U && dev->DevClass == NP05J_DEV_DISPLAY)) {
            uint64_t devBlk = dev->BlockingTimeUs;
            if (NowUs != 0ULL && DpmIsConstrainedBlocking(dev) &&
                dev->ActiveStartUs != 0ULL && NowUs > dev->ActiveStartUs) {
                devBlk += (NowUs - dev->ActiveStartUs);
            }
            blk += devBlk;
        }
    }
    if (SubsystemIdx == 0U) {
        blk = 0ULL;
    } else if (NowUs != 0ULL && Dpm->AccountingResetUs != 0ULL && NowUs >= Dpm->AccountingResetUs) {
        uint64_t maxSpan = NowUs - Dpm->AccountingResetUs;
        if (blk > maxSpan) {
            blk = maxSpan;
        }
    }

    OutInfo->Index = SubsystemIdx;
    OutInfo->ParentName = "QCOM_SOC";
    OutInfo->SubsystemName = kSocSubsysNames[SubsystemIdx];
    OutInfo->BlockingTimeUs = blk;
    return NP_OK;
}

int NpDpmQuerySocSubsystem(
    const NP05J_DPM_MACHINE *Dpm,
    uint32_t                 PlatformIdleIdx,
    uint32_t                 SubsystemIdx,
    NP05J_SOC_SUBSYS_INFO   *OutInfo) {
    return NpDpmQuerySocSubsystemAt(Dpm, PlatformIdleIdx, SubsystemIdx, 0ULL, OutInfo);
}

int NpDpmReadSocResidency(NP05J_DPM_MACHINE *Dpm, NP05J_SOC_RESIDENCY *OutStats) {
    NP05J_SOC_RESIDENCY st;

    if (Dpm == NULL || Dpm->Hal.Read32 == NULL) {
        return NP_ERR_INVAL;
    }
    if (!NpXpuCheckMmioRange(SM8750_RPMH_STATS_PA, SM8750_RPMH_STATS_SIZE, false)) {
        return NP_ERR_GUARD;
    }

    NpPepZeroMem(&st, sizeof(st));
    st.Mapped = true;
    /* SM8750 rpmh-stats-v4 (0x0C3F0000, hyp.img RO, no XPU lock; qcom_stats.c rpmh_v4_data):
     * 3 x 32-byte records starting at +0x48: [0]=tag ('aosd'/'cxsd'/'ddr '), [1]=count,
     * [2..3]=last_entered, [4..5]=last_exited, [6..7]=accumulated 19.2 MHz XO ticks. */
    for (uint32_t i = 0U; i < 3U; ++i) {
        uint32_t base = 0x48U + i * 0x20U;
        uint32_t tag = Dpm->Hal.Read32(Dpm->Hal.Ctx, SM8750_RPMH_STATS_PA, base) | 0x20202020U;
        uint32_t cnt = Dpm->Hal.Read32(Dpm->Hal.Ctx, SM8750_RPMH_STATS_PA, base + 0x04U);
        uint32_t lo  = Dpm->Hal.Read32(Dpm->Hal.Ctx, SM8750_RPMH_STATS_PA, base + 0x18U);
        uint32_t hi  = Dpm->Hal.Read32(Dpm->Hal.Ctx, SM8750_RPMH_STATS_PA, base + 0x1CU);
        uint32_t cnt2 = Dpm->Hal.Read32(Dpm->Hal.Ctx, SM8750_RPMH_STATS_PA, base + 0x04U);
        if (cnt2 != cnt) {
            cnt = cnt2;
            lo  = Dpm->Hal.Read32(Dpm->Hal.Ctx, SM8750_RPMH_STATS_PA, base + 0x18U);
            hi  = Dpm->Hal.Read32(Dpm->Hal.Ctx, SM8750_RPMH_STATS_PA, base + 0x1CU);
        }
        uint64_t accum = ((uint64_t)hi << 32) | (uint64_t)lo;
        if (tag == 0x64736F61U) {          /* "aosd" */
            st.AosdCount = cnt;
            st.AosdAccumTicks = accum;
        } else if (tag == 0x64737863U) {   /* "cxsd" */
            st.CxsdCount = cnt;
            st.CxsdAccumTicks = accum;
        } else if (tag == 0x20726464U || (tag & 0x00FFFFFFU) == 0x00726464U) { /* "ddr " / "ddr\0" */
            st.DdrSleepCount = cnt;
        }
    }

    /* Convert 19.2 MHz XO ticks -> microseconds cleanly without 64-bit overflow */
    Dpm->DripsTargetResidencyUs = (st.CxsdAccumTicks / 192ULL) * 10ULL +
                                  ((st.CxsdAccumTicks % 192ULL) * 10ULL) / 192ULL;
    Dpm->LastSocStats = st;
    if (OutStats != NULL) {
        *OutStats = st;
    }
    return NP_OK;
}
