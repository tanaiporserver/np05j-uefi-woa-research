#include <assert.h>
#include <stdio.h>
#include "../windows-drivers/Np05jUsbFnFilter/core/UsbFnGen2Core.h"
#include "../windows-drivers/Np05jUsbFnFilter/core/Sm8750QmpInitSeq.h"

static void test_snps_id(void) {
    assert(UsbFnIsValidSnpsId(0x5533330AU));
    assert(UsbFnIsValidSnpsId(0x3331200AU));
    assert(UsbFnIsValidSnpsId(0x3332100AU));
    assert(!UsbFnIsValidSnpsId(0x00000000U));
    assert(!UsbFnIsValidSnpsId(0xFFFFFFFFU));
    assert(!UsbFnIsValidSnpsId(0x12345678U));
}

static void test_qmp_table_and_predicates(void) {
    assert(NP05J_QMP_USB3_INIT_COUNT == 166U);
    assert(g_Sm8750QmpUsb3InitSeq[0].off == 0x1000U);
    assert(g_Sm8750QmpUsb3InitSeq[0].val == 0xC0U);
    assert(g_Sm8750QmpUsb3InitSeq[165].off == 0x2144U);
    assert(g_Sm8750QmpUsb3InitSeq[165].val == 0x00U);
    for (uint32_t i = 0U; i < NP05J_QMP_USB3_INIT_COUNT; i++) {
        assert(g_Sm8750QmpUsb3InitSeq[i].off >= 0x1000U);
        assert(g_Sm8750QmpUsb3InitSeq[i].off <= 0x2144U);
    }

    assert(UsbFnIsQmpAuxClkOn(0x00000001U));
    assert(!UsbFnIsQmpAuxClkOn(0x80000001U)); /* CLK_OFF=1 */
    assert(!UsbFnIsQmpAuxClkOn(0x00000000U)); /* CLK_ENABLE=0 */

    assert(UsbFnIsQmpLocked(0x00000000U));
    assert(UsbFnIsQmpLocked(0x000000BFU));
    assert(!UsbFnIsQmpLocked(0x00000040U));

    assert(UsbFnTypeCCtrlFromGpio61(0x00U) == 0x02U);
    assert(UsbFnTypeCCtrlFromGpio61(0x02U) == 0x03U);

    /* Already powered, USB3 mode, locked, matching orientation -> skip re-init */
    assert(!UsbFnNeedQmpReinit(1U, 1U, 0x00U, 0x02U, 0x02U));
    /* First boot check when locked -> skip re-init */
    assert(!UsbFnNeedQmpReinit(1U, 1U, 0x00U, 0x00U, 0x03U));
    /* Orientation changed (CC1 -> CC2) -> MUST re-init! */
    assert(UsbFnNeedQmpReinit(1U, 1U, 0x00U, 0x02U, 0x03U));
    /* PCS_STATUS1.BIT6 = 1 (unlocked) -> MUST re-init! */
    assert(UsbFnNeedQmpReinit(1U, 1U, 0x40U, 0x02U, 0x02U));
    /* Power down = 0 -> MUST re-init! */
    assert(UsbFnNeedQmpReinit(0U, 1U, 0x00U, 0x02U, 0x02U));
    /* DP-only mode (2) -> MUST re-init! */
    assert(UsbFnNeedQmpReinit(1U, 2U, 0x00U, 0x02U, 0x02U));
}

static void test_host_regs_qmp_locked_and_fallback(void) {
    USBFN_GEN2_POLICY pol = {true, true, true};
    USBFN_GEN2_REGS r = {
        .gsnpsid   = 0x5533330AU,
        .gcfg      = 0x00000129U,
        .hspc      = 0x10900005U,
        .sspc      = 0x01000012U,
        .gsbuscfg1 = 0x00000000U,
        .grxthrcfg = 0x00000000U,
        .gctl      = 0x30C02000U, /* Device PRTCAPDIR=2 */
        .guctl1    = 0x00800001U, /* old IP_GAP=4 */
        .u2pc      = 0x00001540U,
        .u3pp      = 0x00060004U,
        .guctl3    = 0x00000000U,
        .dcfg      = 0x00400004U,
        .dctl      = 0x00001E01U,
        .dsts      = 0x00400004U,
        .lu3lfps   = 0x00000000U,
        .lluctl    = 0x00000403U,
    };

    /* Case 1: QMP locked -> GCFG clears BIT0|BIT3|BIT8 */
    UsbFnComputeHostRegs(&r, &pol, true);
    assert((r.gcfg & NP05J_QSCRATCH_BAD_PIPE_MASK) == 0U);
    assert((r.gcfg & 0x20U) == 0x20U);
    assert((r.hspc & (NP05J_QSCRATCH_DEV_VBUS_MASK | NP05J_QSCRATCH_LEGACY_BUG_BIT23)) == 0U);
    assert((r.sspc & NP05J_QSCRATCH_LANE0_PWR_PRESENT) == 0U);
    assert((r.gctl & NP05J_DWC3_GCTL_PRTCAPDIR_MASK) == NP05J_DWC3_GCTL_PRTCAP_HOST);
    assert((r.gctl & (NP05J_DWC3_GCTL_DSBLCLKGTNG | NP05J_DWC3_GCTL_U2EXIT_LFPS)) ==
           (NP05J_DWC3_GCTL_DSBLCLKGTNG | NP05J_DWC3_GCTL_U2EXIT_LFPS));
    assert((r.u2pc & (NP05J_DWC3_GUSB2PHYCFG_SUSPHY | NP05J_DWC3_GUSB2PHYCFG_ENBLSLPM)) == 0U);
    assert((r.u3pp & (NP05J_DWC3_GUSB3PIPE_SUSPHY | NP05J_DWC3_GUSB3PIPE_DEPOCHANGE)) == 0U);
    assert((r.u3pp & 0x0A000400U) == 0x0A000400U);
    assert(r.guctl1 == 0x81600401U);
    assert((r.guctl3 & NP05J_DWC3_GUCTL3_USB20_RETRY_DISABLE) == NP05J_DWC3_GUCTL3_USB20_RETRY_DISABLE);
    assert((r.gsbuscfg1 & NP05J_DWC3_GSBUSCFG1_HOST_BITS) == NP05J_DWC3_GSBUSCFG1_HOST_BITS);
    assert((r.grxthrcfg & NP05J_DWC3_GRXTHRCFG_HOST_BITS) == NP05J_DWC3_GRXTHRCFG_HOST_BITS);
    assert(r.lu3lfps == 0x00060005U);
    assert((r.lluctl & NP05J_DWC3_LLUCTL_FORCE_GEN1) == 0U);
    /* Host path must NEVER modify Device-only DCTL or DCFG (THRM-07) */
    assert(r.dctl == 0x00001E01U);
    assert(r.dcfg == 0x00400004U);

    /* Case 2: QMP NOT locked -> GCFG sets UTMI fallback (BIT0|BIT3), clears BIT8 */
    r.gcfg = 0x00000120U;
    UsbFnComputeHostRegs(&r, &pol, false);
    assert(r.gcfg == 0x00000029U);
}

static void test_d0_entry_device_regs(void) {
    USBFN_GEN2_POLICY pol = {true, true, true};
    USBFN_GEN2_REGS r = {
        .gsnpsid = 0x5533330AU,
        .gcfg    = 0x00000129U, /* BIT0 | BIT3 | BIT5 | BIT8 */
        .hspc    = 0x00800005U, /* legacy stale BIT23 set + low bits */
        .sspc    = 0x00000012U,
        .gctl    = 0x30C01000U, /* Host PRTCAPDIR=1 */
        .u2pc    = 0x00001540U, /* SUSPHY (BIT6) + ENBLSLPM (BIT8) */
        .u3pp    = 0x00060004U, /* SUSPHY (BIT17) + DEPOCHANGE (BIT18) */
        .dcfg    = 0x00400004U, /* Gen1 DEVSPD=4 + LPMCAP (BIT22) */
        .dctl    = 0x00001E01U, /* U1/U2 bits [12:9] + bit0 */
        .dsts    = 0x00400004U,
        .lluctl  = 0x00000403U, /* FORCE_GEN1 (BIT10) + low bits */
    };

    UsbFnComputeDeviceRegs(&r, &pol, false);

    assert((r.gcfg & NP05J_QSCRATCH_BAD_PIPE_MASK) == 0U);
    assert((r.gcfg & 0x20U) == 0x20U);

    assert((r.hspc & NP05J_QSCRATCH_LEGACY_BUG_BIT23) == 0U);
    assert((r.hspc & NP05J_QSCRATCH_DEV_VBUS_MASK) == NP05J_QSCRATCH_DEV_VBUS_MASK);
    assert((r.hspc & 0x5U) == 0x5U);

    assert((r.sspc & NP05J_QSCRATCH_LANE0_PWR_PRESENT) == NP05J_QSCRATCH_LANE0_PWR_PRESENT);
    assert((r.sspc & 0x12U) == 0x12U);

    assert((r.gctl & NP05J_DWC3_GCTL_PRTCAPDIR_MASK) == NP05J_DWC3_GCTL_PRTCAP_DEVICE);
    assert((r.gctl & (NP05J_DWC3_GCTL_DSBLCLKGTNG | NP05J_DWC3_GCTL_U2EXIT_LFPS)) ==
           (NP05J_DWC3_GCTL_DSBLCLKGTNG | NP05J_DWC3_GCTL_U2EXIT_LFPS));

    assert((r.u2pc & (NP05J_DWC3_GUSB2PHYCFG_SUSPHY | NP05J_DWC3_GUSB2PHYCFG_ENBLSLPM)) == 0U);
    assert((r.u2pc & 0x1000U) == 0x1000U);

    assert((r.u3pp & (NP05J_DWC3_GUSB3PIPE_SUSPHY | NP05J_DWC3_GUSB3PIPE_DEPOCHANGE)) == 0U);
    assert((r.u3pp & NP05J_DWC3_GUSB3PIPE_U1U2EXITFAIL_TO_RECOV) ==
           NP05J_DWC3_GUSB3PIPE_U1U2EXITFAIL_TO_RECOV);
    assert((r.u3pp & 0x4U) == 0x4U);

    assert((r.dcfg & NP05J_DWC3_DCFG_DEVSPD_MASK) == NP05J_DWC3_DCFG_DEVSPD_SSP_GEN2);
    assert((r.dcfg & NP05J_DWC3_DCFG_LPMCAP) == 0U);
    assert((r.lluctl & NP05J_DWC3_LLUCTL_FORCE_GEN1) == 0U);
    assert((r.lluctl & 0x3U) == 0x3U);
    assert((r.dctl & NP05J_DWC3_DCTL_U1U2_MASK) == 0U);
    assert((r.dctl & 0x1U) == 0x1U);
}

static void test_post_reset_dcfg_gating(void) {
    assert(!UsbFnShouldPatchDcfg(0x4U, NP05J_DWC3_DCTL_CSFTRST, 0x00140004U, true));
    assert(UsbFnShouldPatchDcfg(0x4U, 0x0U, 0x00000004U, true));
    assert(UsbFnShouldPatchDcfg(0x4U, NP05J_DWC3_DCTL_RUN_STOP, (5U << 18) | 4U, true));
    assert(!UsbFnShouldPatchDcfg(0x4U, NP05J_DWC3_DCTL_RUN_STOP, (0U << 18) | 4U, true));
    assert(!UsbFnShouldPatchDcfg(0x5U, 0x0U, 0x00140005U, true));

    USBFN_GEN2_POLICY pol = {true, true, true};
    USBFN_GEN2_REGS active = {
        .gsnpsid = 0x5533330AU,
        .gctl = NP05J_DWC3_GCTL_PRTCAP_DEVICE,
        .dcfg = 0x00400004U,
        .dctl = NP05J_DWC3_DCTL_RUN_STOP | NP05J_DWC3_DCTL_U1U2_MASK,
        .dsts = (0U << 18) | 4U,
    };
    UsbFnComputeDeviceRegs(&active, &pol, true);
    assert((active.dcfg & NP05J_DWC3_DCFG_DEVSPD_MASK) == 4U);
    assert((active.dctl & NP05J_DWC3_DCTL_RUN_STOP) == NP05J_DWC3_DCTL_RUN_STOP);
    assert((active.dctl & NP05J_DWC3_DCTL_U1U2_MASK) == 0U);
}

static void test_exit_cleanup_and_repeater(void) {
    USBFN_GEN2_REGS r = {
        .hspc = 0x109000A5U,
        .sspc = 0x0100005AU,
    };
    UsbFnComputeExitCleanup(&r);
    assert(r.hspc == 0x000000A5U);
    assert(r.sspc == 0x0000005AU);

    assert(UsbFnComputeRepeaterForceByte(0xFFU, false) == 0xBFU);
    assert(UsbFnComputeRepeaterForceByte(0x25U, false) == 0x25U);
    assert(UsbFnComputeRepeaterForceByte(0x25U, true) == 0x65U);
    assert(UsbFnComputeRepeaterForceByte(0x00U, true) == 0x40U);

    assert(UsbFnNextReapplyDelayMs(0U) == 20U);
    assert(UsbFnNextReapplyDelayMs(1U) == 100U);
    assert(UsbFnNextReapplyDelayMs(2U) == 300U);
    assert(UsbFnNextReapplyDelayMs(3U) == 0U);
    assert(UsbFnNextReapplyDelayMs(99U) == 0U);
}

int main(void) {
    test_snps_id();
    test_qmp_table_and_predicates();
    test_host_regs_qmp_locked_and_fallback();
    test_d0_entry_device_regs();
    test_post_reset_dcfg_gating();
    test_exit_cleanup_and_repeater();
    printf("[PASS] test_usbfn_gen2_core v2.0: all SM8750 USB 3.2 Gen 2 Host + Function + QMP + Repeater invariants verified!\n");
    return 0;
}
