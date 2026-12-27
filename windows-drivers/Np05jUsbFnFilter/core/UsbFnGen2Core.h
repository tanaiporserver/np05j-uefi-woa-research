#ifndef NP05J_USBFN_GEN2_CORE_H
#define NP05J_USBFN_GEN2_CORE_H

#include <stdbool.h>
#include <stdint.h>

/* SM8750 DWC3 + QSCRATCH physical block (URS0._CRS) */
#define NP05J_DWC3_PHYS_BASE           0x0A600000ULL
#define NP05J_DWC3_PHYS_LEN            0x00100000U

/* SM8750 QMP USB3/DP Combo PHY physical block (vendor_boot_5.dts ssphy@88e8000) */
#define NP05J_QMP_PHYS_BASE            0x088E8000ULL
#define NP05J_QMP_PHYS_LEN             0x00003000U
#define NP05J_QMP_COM_PHY_MODE_CTRL    0x0000U
#define NP05J_QMP_COM_SW_RESET         0x0004U
#define NP05J_QMP_COM_POWER_DOWN_CTRL  0x0008U
#define NP05J_QMP_COM_TYPEC_CTRL       0x0010U
#define NP05J_QMP_COM_SWI_CTRL         0x001CU
#define NP05J_QMP_PCS_SW_RESET         0x1E00U
#define NP05J_QMP_PCS_STATUS1          0x1E14U
#define NP05J_QMP_PCS_STATUS1_PHYSTAT  0x00000040U /* BIT6: 0 = PHY READY/LOCKED, 1 = NOT READY */
#define NP05J_QMP_PCS_PWR_DN_CTRL      0x1E40U
#define NP05J_QMP_PCS_START_CTRL       0x1E44U

/* SM8750 GCC CBCR for gcc_usb3_prim_phy_com_aux_clk (gcc-sun.c halt_reg 0x39068) */
#define NP05J_GCC_QMP_AUX_CBCR_PAGE    0x00139000ULL
#define NP05J_GCC_QMP_AUX_CBCR_LEN     0x00001000U
#define NP05J_GCC_QMP_AUX_CBCR_OFF     0x0068U
#define NP05J_GCC_CBCR_CLK_ENABLE      0x00000001U
#define NP05J_GCC_CBCR_CLK_OFF         0x80000000U

/* SM8750 TLMM GPIO 61 (usb_phy_ps CC orientation, BIT1 = CC2 Flipped) */
#define NP05J_TLMM_GPIO61_PAGE         0x0F13D000ULL
#define NP05J_TLMM_GPIO61_LEN          0x00001000U
#define NP05J_TLMM_GPIO61_IN_OUT_OFF   0x0004U

/* DWC3 Global, Host, & Device registers (offsets from 0x0A600000) */
#define NP05J_DWC3_GSBUSCFG1           0xC104U
#define NP05J_DWC3_GSBUSCFG1_HOST_BITS 0x00001E00U

#define NP05J_DWC3_GRXTHRCFG           0xC10CU
#define NP05J_DWC3_GRXTHRCFG_HOST_BITS 0x04630000U

#define NP05J_DWC3_GCTL                0xC110U
#define NP05J_DWC3_GCTL_PRTCAPDIR_MASK 0x00003000U
#define NP05J_DWC3_GCTL_PRTCAP_HOST    0x00001000U
#define NP05J_DWC3_GCTL_PRTCAP_DEVICE  0x00002000U
#define NP05J_DWC3_GCTL_DSBLCLKGTNG    0x00000001U
#define NP05J_DWC3_GCTL_U2EXIT_LFPS    0x00000004U

#define NP05J_DWC3_GUCTL1              0xC11CU
#define NP05J_DWC3_GUCTL1_IPGAP_MASK   0x00E00000U
#define NP05J_DWC3_GUCTL1_HOST_BITS    0x81600400U /* BIT31|BIT24|IP_GAP_ADD_ON=3|BIT10 RESUME_OPMODE_HS_HOST */

#define NP05J_DWC3_GSNPSID             0xC120U

#define NP05J_DWC3_GUSB2PHYCFG0        0xC200U
#define NP05J_DWC3_GUSB2PHYCFG_SUSPHY  0x00000040U
#define NP05J_DWC3_GUSB2PHYCFG_ENBLSLPM 0x00000100U

#define NP05J_DWC3_GUSB3PIPECTL0       0xC2C0U
#define NP05J_DWC3_GUSB3PIPE_TXDEEMPH  0x00000400U
#define NP05J_DWC3_GUSB3PIPE_SUSPHY    0x00020000U
#define NP05J_DWC3_GUSB3PIPE_DEPOCHANGE 0x00040000U
#define NP05J_DWC3_GUSB3PIPE_U1U2EXITFAIL_TO_RECOV 0x02000000U
#define NP05J_DWC3_GUSB3PIPE_UX_EXIT_IN_PX 0x08000000U

#define NP05J_DWC3_GUCTL3              0xC60CU
#define NP05J_DWC3_GUCTL3_USB20_RETRY_DISABLE 0x00010000U /* BIT16 (STAR 9001346572) */

#define NP05J_DWC3_DCFG                0xC700U
#define NP05J_DWC3_DCFG_DEVSPD_MASK    0x00000007U
#define NP05J_DWC3_DCFG_DEVSPD_HS      0U
#define NP05J_DWC3_DCFG_DEVSPD_FS      1U
#define NP05J_DWC3_DCFG_DEVSPD_SS      4U
#define NP05J_DWC3_DCFG_DEVSPD_SSP_GEN2 5U
#define NP05J_DWC3_DCFG_LPMCAP         0x00400000U

#define NP05J_DWC3_DCTL                0xC704U
#define NP05J_DWC3_DCTL_RUN_STOP       0x80000000U
#define NP05J_DWC3_DCTL_CSFTRST        0x40000000U
#define NP05J_DWC3_DCTL_U1U2_MASK      0x00001E00U
#define NP05J_DWC3_DCTL_ULSTCHNGREQ_MASK 0x000001E0U

#define NP05J_DWC3_DSTS                0xC70CU
#define NP05J_DWC3_DSTS_CONNECTSPD_MASK 0x00000007U
#define NP05J_DWC3_DSTS_USBLNKST_SHIFT 18U
#define NP05J_DWC3_DSTS_USBLNKST_MASK  0x0000000FU
#define NP05J_DWC3_DSTS_DEVCTRLHLT     0x00400000U

#define NP05J_DWC31_LINK_LU3LFPSRXTIM  0xD010U
#define NP05J_DWC31_LU3LFPS_MASK       0x00FF00FFU
#define NP05J_DWC31_LU3LFPS_VAL        0x00060005U /* GEN1[7:0]=5, GEN2[23:16]=6 */

#define NP05J_DWC3_LLUCTL              0xD024U
#define NP05J_DWC3_LLUCTL_FORCE_GEN1   0x00000400U

/* QSCRATCH wrapper registers (offsets from 0x0A600000) */
#define NP05J_QSCRATCH_GENERAL_CFG     0x0F8808U
#define NP05J_QSCRATCH_BAD_PIPE_MASK   0x00000109U /* BIT8 | BIT3 | BIT0 */
#define NP05J_QSCRATCH_UTMI_FALLBACK   0x00000009U /* BIT3 PIPE3_PHYSTATUS_SW | BIT0 PIPE_UTMI_CLK_SEL */
#define NP05J_QSCRATCH_PIPE_CLK_DIS    0x00000100U /* BIT8 PIPE_UTMI_CLK_DIS */

#define NP05J_QSCRATCH_HS_PHY_CTRL     0x0F8810U
#define NP05J_QSCRATCH_UTMI_OTG_VBUS_VALID 0x00100000U
#define NP05J_QSCRATCH_SW_SESSVLD_SEL  0x10000000U
#define NP05J_QSCRATCH_DEV_VBUS_MASK   0x10100000U
#define NP05J_QSCRATCH_LEGACY_BUG_BIT23 0x00800000U

#define NP05J_QSCRATCH_SS_PHY_CTRL     0x0F8830U
#define NP05J_QSCRATCH_LANE0_PWR_PRESENT 0x01000000U

/* PMIC eUSB2 Repeater over SPMI v7 (PMIH0108 SID 7 @ 0xFD00, dtbo_35_id0x0.dts) */
#define NP05J_EUSB2_RPTR_SID           7U
#define NP05J_EUSB2_RPTR_PERIPH        0xFD00U
#define NP05J_EUSB2_REG_STATUS         0x08U
#define NP05J_EUSB2_RPTR_OK_BIT        0x80U
#define NP05J_EUSB2_REG_EN_CTL1        0x46U
#define NP05J_EUSB2_RPTR_EN_BIT        0x80U
#define NP05J_EUSB2_REG_TUNE_IUSB2     0x51U
#define NP05J_EUSB2_VAL_TUNE_IUSB2     0x0AU /* dtbo_35 qcom,param-override-seq */
#define NP05J_EUSB2_REG_TUNE_HSDISC    0x53U
#define NP05J_EUSB2_VAL_TUNE_HSDISC    0x02U /* dtbo_35 qcom,param-override-seq */
#define NP05J_EUSB2_REG_FORCE_EN_5     0xE8U
#define NP05J_EUSB2_REG_FORCE_VAL_5    0xEDU
#define NP05J_EUSB2_CLK_19P2M_BIT      0x40U

typedef enum _NP05J_FILTER_ROLE {
    NP05J_ROLE_UNKNOWN  = 0U,
    NP05J_ROLE_HOST     = 1U,
    NP05J_ROLE_FUNCTION = 2U
} NP05J_FILTER_ROLE;

typedef struct _USBFN_GEN2_POLICY {
    bool enable_gen2_ssp;
    bool disable_u1u2;
    bool disable_lpm;
} USBFN_GEN2_POLICY;

typedef struct _USBFN_GEN2_REGS {
    uint32_t gsnpsid;
    uint32_t gcfg;
    uint32_t hspc;
    uint32_t sspc;
    uint32_t gsbuscfg1;
    uint32_t grxthrcfg;
    uint32_t gctl;
    uint32_t guctl1;
    uint32_t u2pc;
    uint32_t u3pp;
    uint32_t guctl3;
    uint32_t dcfg;
    uint32_t dctl;
    uint32_t dsts;
    uint32_t lu3lfps;
    uint32_t lluctl;
} USBFN_GEN2_REGS;

static inline bool UsbFnIsValidSnpsId(uint32_t gsnpsid) {
    uint32_t id = (gsnpsid >> 16U) & 0xFFFFU;
    return (id == 0x5533U) || (id == 0x3331U) || (id == 0x3332U);
}

static inline bool UsbFnIsQmpAuxClkOn(uint32_t cbcr) {
    return ((cbcr & NP05J_GCC_CBCR_CLK_ENABLE) != 0U) &&
           ((cbcr & NP05J_GCC_CBCR_CLK_OFF) == 0U);
}

static inline bool UsbFnIsQmpLocked(uint32_t pcs_status1) {
    return (pcs_status1 & NP05J_QMP_PCS_STATUS1_PHYSTAT) == 0U;
}

static inline uint32_t UsbFnTypeCCtrlFromGpio61(uint32_t gpio61_in_out) {
    return ((gpio61_in_out & 0x00000002U) != 0U) ? 0x03U : 0x02U;
}

static inline bool UsbFnIsHostModeGctl(uint32_t gctl) {
    return (gctl & NP05J_DWC3_GCTL_PRTCAPDIR_MASK) == NP05J_DWC3_GCTL_PRTCAP_HOST;
}

static inline bool UsbFnIsSoftResetActive(uint32_t dctl) {
    return (dctl & NP05J_DWC3_DCTL_CSFTRST) != 0U;
}

static inline bool UsbFnNeedQmpReinitEx(
    uint32_t cur_pwr_dn,
    uint32_t cur_mode,
    uint32_t pcs_status1,
    uint32_t cur_typec,
    uint32_t last_init_typec,
    uint32_t desired_typec
) {
    if ((cur_pwr_dn & 1U) == 0U) {
        return true;
    }
    if ((cur_mode & 1U) == 0U) {
        return true;
    }
    if (!UsbFnIsQmpLocked(pcs_status1)) {
        return true;
    }
    /* Compare live QMP_COM_TYPEC_CTRL[1:0] unconditionally (including first D0Entry when last_init_typec == 0) */
    if ((cur_typec & 0x03U) != (desired_typec & 0x03U)) {
        return true;
    }
    if (last_init_typec != 0U && last_init_typec != desired_typec) {
        return true;
    }
    return false;
}

static inline bool UsbFnNeedQmpReinit(
    uint32_t cur_pwr_dn,
    uint32_t cur_mode,
    uint32_t pcs_status1,
    uint32_t last_init_typec,
    uint32_t desired_typec
) {
    return UsbFnNeedQmpReinitEx(
        cur_pwr_dn,
        cur_mode,
        pcs_status1,
        (last_init_typec != 0U) ? last_init_typec : desired_typec,
        last_init_typec,
        desired_typec
    );
}

static inline uint32_t UsbFnComputeGcfg(uint32_t cur_gcfg, bool qmp_locked) {
    if (qmp_locked) {
        return cur_gcfg & ~NP05J_QSCRATCH_BAD_PIPE_MASK;
    }
    return (cur_gcfg & ~NP05J_QSCRATCH_PIPE_CLK_DIS) | NP05J_QSCRATCH_UTMI_FALLBACK;
}

static inline uint32_t UsbFnDecodeSpeed(uint32_t reg_val) {
    return reg_val & NP05J_DWC3_DSTS_CONNECTSPD_MASK;
}

static inline uint32_t UsbFnDecodeLinkState(uint32_t dsts) {
    return (dsts >> NP05J_DWC3_DSTS_USBLNKST_SHIFT) & NP05J_DWC3_DSTS_USBLNKST_MASK;
}

static inline bool UsbFnShouldPatchDcfg(uint32_t dcfg, uint32_t dctl, uint32_t dsts, bool allow_gen2) {
    uint32_t target;

    if ((dctl & NP05J_DWC3_DCTL_CSFTRST) != 0U) {
        return false;
    }

    target = allow_gen2 ? NP05J_DWC3_DCFG_DEVSPD_SSP_GEN2 : NP05J_DWC3_DCFG_DEVSPD_SS;
    if ((dcfg & NP05J_DWC3_DCFG_DEVSPD_MASK) == target) {
        return false;
    }

    if ((dctl & NP05J_DWC3_DCTL_RUN_STOP) == 0U) {
        return true;
    }

    return (UsbFnDecodeLinkState(dsts) != 0U) && (UsbFnDecodeSpeed(dsts) != target);
}

static inline void UsbFnComputeHostRegs(USBFN_GEN2_REGS *r, const USBFN_GEN2_POLICY *pol, bool qmp_locked) {
    if (r == NULL || pol == NULL) {
        return;
    }

    r->gcfg = UsbFnComputeGcfg(r->gcfg, qmp_locked);
    r->hspc &= ~(NP05J_QSCRATCH_DEV_VBUS_MASK | NP05J_QSCRATCH_LEGACY_BUG_BIT23);
    r->sspc &= ~NP05J_QSCRATCH_LANE0_PWR_PRESENT;

    r->gctl = (r->gctl & ~NP05J_DWC3_GCTL_PRTCAPDIR_MASK) |
              NP05J_DWC3_GCTL_PRTCAP_HOST |
              NP05J_DWC3_GCTL_DSBLCLKGTNG |
              NP05J_DWC3_GCTL_U2EXIT_LFPS;

    r->u2pc &= ~(NP05J_DWC3_GUSB2PHYCFG_SUSPHY | NP05J_DWC3_GUSB2PHYCFG_ENBLSLPM);
    r->u3pp = (r->u3pp & ~(NP05J_DWC3_GUSB3PIPE_SUSPHY | NP05J_DWC3_GUSB3PIPE_DEPOCHANGE)) |
              NP05J_DWC3_GUSB3PIPE_TXDEEMPH |
              NP05J_DWC3_GUSB3PIPE_U1U2EXITFAIL_TO_RECOV |
              NP05J_DWC3_GUSB3PIPE_UX_EXIT_IN_PX;

    r->guctl1    = (r->guctl1 & ~NP05J_DWC3_GUCTL1_IPGAP_MASK) | NP05J_DWC3_GUCTL1_HOST_BITS;
    r->guctl3   |= NP05J_DWC3_GUCTL3_USB20_RETRY_DISABLE;
    r->gsbuscfg1 |= NP05J_DWC3_GSBUSCFG1_HOST_BITS;
    r->grxthrcfg |= NP05J_DWC3_GRXTHRCFG_HOST_BITS;
    r->lu3lfps   = (r->lu3lfps & ~NP05J_DWC31_LU3LFPS_MASK) | NP05J_DWC31_LU3LFPS_VAL;

    if (pol->enable_gen2_ssp) {
        r->lluctl &= ~NP05J_DWC3_LLUCTL_FORCE_GEN1;
    }
    /* Never modify Device-only DCTL (0xC704) while in Host mode */
}

static inline void UsbFnComputeDeviceRegsEx(
    USBFN_GEN2_REGS *r,
    const USBFN_GEN2_POLICY *pol,
    bool is_post_reset,
    bool qmp_locked
) {
    uint32_t target_speed;

    if (r == NULL || pol == NULL) {
        return;
    }

    r->gcfg = UsbFnComputeGcfg(r->gcfg, qmp_locked);
    r->hspc = (r->hspc & ~NP05J_QSCRATCH_LEGACY_BUG_BIT23) | NP05J_QSCRATCH_DEV_VBUS_MASK;
    r->sspc |= NP05J_QSCRATCH_LANE0_PWR_PRESENT;

    if (!is_post_reset || ((r->gctl & NP05J_DWC3_GCTL_PRTCAPDIR_MASK) != NP05J_DWC3_GCTL_PRTCAP_DEVICE)) {
        r->gctl = (r->gctl & ~NP05J_DWC3_GCTL_PRTCAPDIR_MASK) |
                  NP05J_DWC3_GCTL_PRTCAP_DEVICE |
                  NP05J_DWC3_GCTL_DSBLCLKGTNG |
                  NP05J_DWC3_GCTL_U2EXIT_LFPS;
    }

    r->u2pc &= ~(NP05J_DWC3_GUSB2PHYCFG_SUSPHY | NP05J_DWC3_GUSB2PHYCFG_ENBLSLPM);
    r->u3pp = (r->u3pp & ~(NP05J_DWC3_GUSB3PIPE_SUSPHY | NP05J_DWC3_GUSB3PIPE_DEPOCHANGE)) |
              NP05J_DWC3_GUSB3PIPE_U1U2EXITFAIL_TO_RECOV;

    if (pol->enable_gen2_ssp) {
        r->lluctl &= ~NP05J_DWC3_LLUCTL_FORCE_GEN1;
    }

    if (pol->disable_u1u2 &&
        !UsbFnIsSoftResetActive(r->dctl) &&
        !UsbFnIsHostModeGctl(r->gctl) &&
        (r->dctl & NP05J_DWC3_DCTL_U1U2_MASK) != 0U) {
        r->dctl &= ~(NP05J_DWC3_DCTL_U1U2_MASK |
                     NP05J_DWC3_DCTL_CSFTRST |
                     NP05J_DWC3_DCTL_ULSTCHNGREQ_MASK);
    }

    target_speed = pol->enable_gen2_ssp ? NP05J_DWC3_DCFG_DEVSPD_SSP_GEN2 : NP05J_DWC3_DCFG_DEVSPD_SS;
    if (UsbFnShouldPatchDcfg(r->dcfg, r->dctl, r->dsts, pol->enable_gen2_ssp)) {
        r->dcfg = (r->dcfg & ~NP05J_DWC3_DCFG_DEVSPD_MASK) | target_speed;
        if (pol->disable_lpm) {
            r->dcfg &= ~NP05J_DWC3_DCFG_LPMCAP;
        }
    }
}

static inline void UsbFnComputeDeviceRegs(USBFN_GEN2_REGS *r, const USBFN_GEN2_POLICY *pol, bool is_post_reset) {
    UsbFnComputeDeviceRegsEx(r, pol, is_post_reset, true);
}

static inline void UsbFnComputeExitCleanup(USBFN_GEN2_REGS *r) {
    if (r == NULL) {
        return;
    }
    r->hspc &= ~(NP05J_QSCRATCH_DEV_VBUS_MASK | NP05J_QSCRATCH_LEGACY_BUG_BIT23);
    r->sspc &= ~NP05J_QSCRATCH_LANE0_PWR_PRESENT;
}

static inline uint8_t UsbFnComputeRepeaterForceByte(uint8_t cur, bool host_mode) {
    if (host_mode) {
        return (uint8_t)(cur | NP05J_EUSB2_CLK_19P2M_BIT);
    }
    return (uint8_t)(cur & (uint8_t)(~NP05J_EUSB2_CLK_19P2M_BIT));
}

static inline uint32_t UsbFnNextReapplyDelayMs(uint32_t step) {
    switch (step) {
        case 0U: return 20U;
        case 1U: return 100U;
        case 2U: return 300U;
        default: return 0U;
    }
}

#endif /* NP05J_USBFN_GEN2_CORE_H */
