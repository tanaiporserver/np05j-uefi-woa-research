/*
 * dp_phy_3nm_xlat.c — Standalone AArch64 SM8750 (Pakala/Sun) 3nm QMP USB3+DP Combo PHY
 * HAL Implementation for qcdxkm8480.sys v32.0.181.120 (.xlat section #13).
 *
 * Replaces SC8480XP USB4/DP PHY HAL (PA 0x00FD0000, +0x5000/+0x7000/+0x7400/+0x9000/+0xA000)
 * with SM8750 3nm QMP USB3+DP Combo PHY (PA 0x088E8000, size 0x4000):
 *   +0x0000 : usb3_dp_com  (0x088E8000, 0x20 B)
 *   +0x3000 : dp_pll       (0x088EB000, QSERDES_COM)
 *   +0x3400 : dp_ln_tx0    (0x088EB400, DP TX0)
 *   +0x3800 : dp_ln_tx1    (0x088EB800, DP TX1)
 *   +0x3C00 : dp_phy       (0x088EBC00, DP PHY PCS/AUX)
 *
 * Register values & sequences derived 100% from Observed NP05J SM8750 silicon artifacts:
 *   - dp_pll_3nm.c (pll_params_v1, dp_config_vco_rate_3nm, dp_pll_enable_3nm, set_vco_div)
 *   - dp_catalog_v420.c (dp_catalog_aux_setup_v420, dp_catalog_ctrl_update_vx_px_v420)
 *   - dp_catalog.c (dp_catalog_ctrl_late_phy_init: 1/2/4-lane TX bias/highz & 0x18->2ms->0x19)
 *   - dtbo_35_id0x0.dts (qcom,phy-version=0x800, AUX_CFG0..9, HBR/RBR & HBR2/3 swing/pre-emp)
 *
 * v118 behavioral fixes over v112-v117 (preserving 100% of SM8750 3nm register offsets):
 *   1. Fixed HAL_DP_PHY_CFG +0x0C/+0x10 field order (+0x0C=uVoltageSwingLevel, +0x10=uPreEmphasisLevel).
 *   2. Masked all QMP/DP-PHY read-modify-write & status reads (& 0x03U / & 0xFFU) for live
 *      SM8750 byte-replicated 32-bit MMIO reads (0x01010101 / 0x02020202).
 *   3. Added uOverrideMode==0x10 (custom LUT) and uOverrideMode==2 (scale %) parity in SetupPeSw.
 *   4. Re-asserted TXn_TX_POL_INV (0x005C) = 0x0A after PHY_READY in Phase 2 (dp_catalog.c:561-565).
 *   5. Extended Dp3nm_Power power-down to handle both PHY (bit0) and PLL-only (bit2) cleanly.
 *   6. Extended Dp3nm_HookSetHpdInfo to track both HPD IN (0x633fc) and HPD OUT (0x63128).
 *
 * v120 external DP0 bring-up fixes (preserving 100% of v118 3nm PHY + v119 Path B):
 *   7. Mapped ACPI Notify 0x90/0x91/0x94/0x95/0x96 to dispId=4U (EXTERNAL1 / DP0, BIT17=1)
 *      instead of dispId=1U (INTERNAL DSI0 OLED, BIT16=1/BIT17=0) in Dp3nm_MapAcpiEventToDispId
 *      and Dp3nm_HookSetHpdInfo.
 *   8. Added Dp3nm_HookInitPanelParser (guarded by DP3NM_V120_HOOK_INIT_PANEL_PARSER) hooked
 *      at VA 0x1401A7E44: resets stale DPConnectionType/DPColorFormat before OrigInitPanelParser
 *      (preventing ghost EXTERNAL2..6 targets) and supplies Qualcomm's own XML_TagDefType defaults
 *      (DPConnectionType=0x11 MDP_DISPLAY_CONNECT_DP_0, DPColorFormat=0x03 RGB_888_24BPP) for
 *      dispId=4U when DSDT GPU0.ROE1 XML is absent.
 *   9. Paired in patch_qcdx_v120.py with Branch B (EXTERNAL-ONLY, BIT17=1) F-state restore
 *      at 0x140062720/0x140062764/0x140062784/0x1400627a4 (Primary OLED Branch A 100% untouched).
 *
 * Build constraints (enforced fail-closed by patch_qcdx_v120.py):
 *   - Zero relocations (all externs resolved via PC-relative ADRP+LDR / BL)
 *   - Zero x18 (Windows ARM64 KPCR) register references (-ffixed-x18)
 *   - Zero FP/SIMD instructions (-mgeneral-regs-only; IEEE-754 doubles encoded as u64)
 *   - Zero dynamic allocations; safe at PASSIVE/APC/DISPATCH IRQL
 */

typedef unsigned char      u8;
typedef unsigned short     u16;
typedef unsigned int       u32;
typedef unsigned long long u64;
typedef signed int         s32;

/* ============================================================================
 * External symbols inside qcdxkm8480.sys (resolved in vpu_dp_xlat_v112.ld)
 * ============================================================================ */
typedef u64 (*PFN_KeQueryPerformanceCounter)(u64 *PerformanceFrequency);
extern PFN_KeQueryPerformanceCounter const IAT_KeQueryPerformanceCounter;

/* Mapped VA of 0x57eaf8 (patched PA 0x088E8000, sz 0x4000), stored by 0x185050 */
extern u8 *volatile gDpPhyBasePtr;

/* Dedicated 128-byte non-paged RW telemetry block in .CRT+0x140 (VA 0x1406EE140) */
typedef struct {
    u32 Magic;              /* +0x00: 'DP3N' (0x4E335044) */
    u32 Version;            /* +0x04: 3 (v120) */
    u32 AcpiNotifyCount;    /* +0x08 */
    u32 LastAcpiCode;       /* +0x0C: raw 0x90/0x94/0x95/0x96/0x91 */
    u32 LastOrient;         /* +0x10: 1=CC1 Normal, 2=CC2 Flipped */
    u32 LastPinAssign;      /* +0x14: 3=Pin C (4L), 4=Pin D (2L+USB3) */
    u32 AuxInitCount;       /* +0x18 */
    u32 ResetCount;         /* +0x1C */
    u32 LastResetMode;      /* +0x20 */
    u32 ConfigPhase1Count;  /* +0x24 */
    u32 ConfigPhase2Count;  /* +0x28 */
    u32 LastLinkRateMbps;   /* +0x2C: 1620 / 2700 / 5400 / 8100 */
    u32 LastNumLanes;       /* +0x30: 1 / 2 / 4 */
    u32 LastInverted;       /* +0x34: 0=CC1, 1=CC2 */
    u32 PllLockOkCount;     /* +0x38 */
    u32 PllLockFailCount;   /* +0x3C */
    u32 PhyReadyOkCount;    /* +0x40 */
    u32 PhyReadyFailCount;  /* +0x44 */
    u32 PeSwCount;          /* +0x48 */
    u32 LastSwingLvl;       /* +0x4C */
    u32 LastPreEmpLvl;      /* +0x50 */
    u32 LastCmnStatus;      /* +0x54: QSERDES_COM_CMN_STATUS (+0x32C8) */
    u32 LastPhyStatus;      /* +0x58: DP_PHY_STATUS (+0x3CE4) */
    u32 LastQmpMode;        /* +0x5C: USB3_DP_COM_PHY_MODE_CTRL (+0x0000) */
    u32 PowerCount;         /* +0x60 */
    u32 CalcPixClkCount;    /* +0x64 */
    u32 LastFailStage;      /* +0x68: 1=C_READY 2=FREQ 3=PLL 4=TSYNC 5=PHY_RDY 6=RATE */
    u32 HpdInCount;         /* +0x6C: DP0 HPD IN calls via 0x633fc */
    u32 HpdOutCount;        /* +0x70: DP0 HPD OUT calls via 0x63128 */
    u32 LastTxDrvLvl;       /* +0x74: last programmed TXn_TX_DRV_LVL */
    u32 LastTxEmpLvl;       /* +0x78: last programmed TXn_TX_EMP_POST1_LVL */
    u32 FeatureFlags;       /* +0x7C: bit0=PeSwFix,bit1=Cdiv8200,bit2=HpdOut91,bit3=QmpMask,bit4=DispId4,bit5=Dp0XmlDef,bit6=ExtFState */
} DP_XLAT_SLOT;

_Static_assert(sizeof(DP_XLAT_SLOT) == 128, "DP_XLAT_SLOT must be exactly 128 bytes");

extern volatile DP_XLAT_SLOT gDpXlatSlot;

/* ============================================================================
 * SM8750 3nm QMP USB3+DP Combo PHY Register Map (relative to 0x088E8000)
 * ============================================================================ */
#define OFF_COM                         0x0000U
#define OFF_PLL                         0x3000U
#define OFF_TX0                         0x3400U
#define OFF_TX1                         0x3800U
#define OFF_PHY                         0x3C00U

/* USB3_DP_COM (+0x0000) */
#define COM_PHY_MODE_CTRL               0x0000U
#define COM_SW_RESET                    0x0004U
#define COM_POWER_DOWN_CTRL             0x0008U
#define COM_SWI_CTRL                    0x000CU
#define COM_TYPEC_CTRL                  0x0010U
#define COM_RESET_OVRD_CTRL             0x001CU

/* QSERDES_COM DP PLL (+0x3000) */
#define PLL_HSCLK_SEL_1                 0x003CU
#define PLL_BIN_VCOCAL_CMP_CODE1_MODE0  0x0058U
#define PLL_BIN_VCOCAL_CMP_CODE2_MODE0  0x005CU
#define PLL_SSC_STEP_SIZE1_MODE0        0x0060U
#define PLL_SSC_STEP_SIZE2_MODE0        0x0064U
#define PLL_CP_CTRL_MODE0               0x0070U
#define PLL_RCTRL_MODE0                 0x0074U
#define PLL_CCTRL_MODE0                 0x0078U
#define PLL_CORECLK_DIV_MODE0           0x007CU
#define PLL_LOCK_CMP1_MODE0             0x0080U
#define PLL_LOCK_CMP2_MODE0             0x0084U
#define PLL_DEC_START_MODE0             0x0088U
#define PLL_DIV_FRAC_START1_MODE0       0x0090U
#define PLL_DIV_FRAC_START2_MODE0       0x0094U
#define PLL_DIV_FRAC_START3_MODE0       0x0098U
#define PLL_INTEGLOOP_GAIN0_MODE0       0x00A0U
#define PLL_INTEGLOOP_GAIN1_MODE0       0x00A4U
#define PLL_BG_TIMER                    0x00BCU
#define PLL_SSC_EN_CENTER               0x00C0U
#define PLL_SSC_ADJ_PER1                0x00C4U
#define PLL_SSC_PER1                    0x00CCU
#define PLL_SSC_PER2                    0x00D0U
#define PLL_BIAS_EN_CLKBUFLR_EN         0x00DCU
#define PLL_CLK_ENABLE1                 0x00E0U
#define PLL_SYS_CLK_CTRL                0x00E4U
#define PLL_SYSCLK_BUF_ENABLE           0x00E8U
#define PLL_IVCO                        0x00F4U
#define PLL_SYSCLK_EN_SEL               0x0110U
#define PLL_RESETSM_CNTRL               0x0118U
#define PLL_LOCK_CMP_EN                 0x0120U
#define PLL_VCO_TUNE_CTRL               0x013CU
#define PLL_VCO_TUNE_MAP                0x0140U
#define PLL_CLK_SEL                     0x0164U
#define PLL_CORE_CLK_EN                 0x0170U
#define PLL_CMN_CONFIG_1                0x0174U
#define PLL_SVS_MODE_CLK_SEL            0x017CU
#define PLL_CMN_STATUS                  0x02C8U
#define PLL_C_READY_STATUS              0x02F0U

/* DP_LN_TX0 (+0x3400) / DP_LN_TX1 (+0x3800) */
#define TXn_CLKBUF_ENABLE               0x0008U
#define TXn_TX_EMP_POST1_LVL            0x000CU
#define TXn_TX_DRV_LVL                  0x0014U
#define TXn_RESET_TSYNC_EN              0x001CU
#define TXn_PRE_STALL_LDO_BOOST_EN      0x0020U
#define TXn_TX_BAND                     0x0024U
#define TXn_INTERFACE_SELECT            0x002CU
#define TXn_RES_CODE_LANE_OFFSET_TX     0x003CU
#define TXn_RES_CODE_LANE_OFFSET_RX     0x0040U
#define TXn_TRANSCEIVER_BIAS_EN         0x0054U
#define TXn_HIGHZ_DRVR_EN               0x0058U
#define TXn_TX_POL_INV                  0x005CU
#define TXn_PARRATE_REC_DETECT_IDLE_EN  0x0060U
#define TXn_TRAN_DRVR_EMP_EN            0x00C0U
#define TXn_TX_INTERFACE_MODE           0x00C4U

/* DP_PHY (+0x3C00) */
#define PHY_CFG                         0x0010U
#define PHY_CFG_1                       0x0014U
#define PHY_PD_CTL                      0x0018U
#define PHY_MODE                        0x001CU
#define PHY_AUX_CFG0                    0x0020U
#define PHY_AUX_CFG1                    0x0024U
#define PHY_AUX_CFG2                    0x0028U
#define PHY_AUX_CFG3                    0x002CU
#define PHY_AUX_CFG4                    0x0030U
#define PHY_AUX_CFG5                    0x0034U
#define PHY_AUX_CFG6                    0x0038U
#define PHY_AUX_CFG7                    0x003CU
#define PHY_AUX_CFG8                    0x0040U
#define PHY_AUX_CFG9                    0x0044U
#define PHY_AUX_INTERRUPT_MASK          0x0054U
#define PHY_VCO_DIV                     0x0070U
#define PHY_TX0_TX1_LANE_CTL            0x0078U
#define PHY_TX2_TX3_LANE_CTL            0x009CU
#define PHY_SPARE0                      0x00C8U
#define PHY_STATUS                      0x00E4U

/* Status bits (dp_pll_3nm.c:119-123) */
#define DP_3NM_C_READY                  (1U << 0)
#define DP_3NM_FREQ_DONE                (1U << 0)
#define DP_3NM_PLL_LOCKED               (1U << 1)
#define DP_3NM_TSYNC_DONE               (1U << 0)
#define DP_3NM_PHY_READY                (1U << 1)

/* ============================================================================
 * qcdxkm8480.sys ABI Structs (100% Binary-Verified from 0x1d1fe8, 0x208a00, 0x209510)
 * ============================================================================ */
typedef struct {
    u32 uNumLanes;          /* +0x00: 1, 2, 4 */
    u32 uLinkRateMbps;      /* +0x04: 1620, 2700, 5400, 8100 */
    u32 uDesiredClkMHz;     /* +0x08 */
    u32 uVoltageSwingLevel; /* +0x0C: 0..3 (binary-verified via 0x1d2014/0x209258/0x208a18) */
    u32 uPreEmphasisLevel;  /* +0x10: 0..3 */
    u32 uModeOrSsc;         /* +0x14 */
    u32 bInverted;          /* +0x18: 0=CC1 Normal, 1=CC2 Flipped */
    u32 uLaneMapping;       /* +0x1C */
    u32 uConfigFlags;       /* +0x20: bit2=SSC, bit3=skipComReset, bit4=UHBR, bit5=Phase2Tx */
} HAL_DP_PHY_CFG;

typedef struct {
    u32 uVoltageSwingLevel; /* +0x00: 0..3 */
    u32 uPreEmphasisLevel;  /* +0x04: 0..3 */
    u32 bFailSwing;         /* +0x08: OUT */
    u32 bFailPreEmp;        /* +0x0C: OUT */
    u32 uOverrideMode;      /* +0x10: 0=LUT, 2=scale%, 0x10=custom table */
    u16 aCustomLut[32];     /* +0x14..+0x53 */
    u16 uPreEmpScalePct;    /* +0x54 (binary-verified via 0x208b08) */
    u16 uSwingScalePct;     /* +0x56 (binary-verified via 0x208b24) */
    u32 uLinkRateKhz;       /* +0x58: 162000, 270000, 540000, 810000 */
    u32 uNumLanes;          /* +0x5C: 1, 2, 4 */
    u32 bInverted;          /* +0x60: 0=CC1, 1=CC2 */
    u32 uReserved;          /* +0x64 */
} HAL_DP_PESW_CFG;

typedef struct {
    u32 uLinkRateMbps;      /* +0x00: IN (1620/2700/5400/8100) */
    u32 uVcoDivClkMHz;      /* +0x04: OUT (810 / 1350) */
    u32 bSscEnabled;        /* +0x08: IN */
    u32 uMode;              /* +0x0C: IN (4=eDP, else DP) */
} HAL_DP_PIXCLK_IN;

typedef struct {
    u64 dVcoDivClkMHzBits;  /* +0x00: IEEE-754 double (810.0 / 1350.0) */
    u64 dLinkClkMHzBits;    /* +0x08: IEEE-754 double (162.0 / 270.0 / 540.0 / 810.0) */
    u32 uLinkDiv;           /* +0x10: 20 (0x14) */
    u32 uLinkClkDiv;        /* +0x14: 4 (RBR), 2 (HBR/HBR2/HBR3) */
    u32 uIntfDiv;           /* +0x18: 1 (RBR/HBR), 2 (HBR2), 4 (HBR3) */
} HAL_DP_PIXCLK_OUT;

/* ============================================================================
 * SM8750 3nm PLL & TX LUTs (dp_pll_3nm.c:125-134 + dtbo_35_id0x0.dts:12280-12306)
 * ============================================================================ */
typedef struct {
    u8 hsclk_sel;
    u8 integloop_gain0;
    u8 integloop_gain1;
    u8 lock_cmp_en;
    u8 phy_vco_div;
    u8 dec_start;
    u8 div_frac1;
    u8 div_frac2;
    u8 div_frac3;
    u8 lock_cmp1;
    u8 lock_cmp2;
    u8 ssc_step1;
    u8 ssc_step2;
    u8 ssc_per1;
    u8 ssc_per2;
    u8 cmp_code1;
    u8 cmp_code2;
    u8 pll_ivco;
    u8 bg_timer;
    u8 core_clk_en;
    u8 lane_offset_tx;
    u8 lane_offset_rx;
} DP_3NM_PLL_PARAMS;

static const DP_3NM_PLL_PARAMS kPllParams3nm[4] = {
    /* [0] RBR 1.62 Gbps (VCO 8.1 GHz / hsclk 5, vco_div 1 -> 810 MHz) */
    { 0x05, 0x3F, 0x00, 0x04, 0x01, 0x34, 0x00, 0xC0, 0x0B, 0x37, 0x04,
      0x92, 0x01, 0x6B, 0x02, 0x71, 0x0C, 0x07, 0x0A, 0x0F, 0x0C, 0x0C },
    /* [1] HBR 2.70 Gbps (VCO 8.1 GHz / hsclk 3, vco_div 1 -> 1350 MHz) */
    { 0x03, 0x3F, 0x00, 0x08, 0x01, 0x34, 0x00, 0xC0, 0x0B, 0x07, 0x07,
      0x92, 0x01, 0x6B, 0x02, 0x71, 0x0C, 0x07, 0x0A, 0x0F, 0x0C, 0x0C },
    /* [2] HBR2 5.40 Gbps (VCO 10.8 GHz / hsclk 2, vco_div 2 -> 1350 MHz) */
    { 0x01, 0x3F, 0x00, 0x08, 0x02, 0x46, 0x00, 0x00, 0x05, 0x0F, 0x0E,
      0x18, 0x02, 0x6B, 0x02, 0x97, 0x10, 0x07, 0x0A, 0x0F, 0x0C, 0x0C },
    /* [3] HBR3 8.10 Gbps (VCO 8.1 GHz / hsclk 1, vco_div 0 -> 1350 MHz) */
    { 0x00, 0x3F, 0x00, 0x08, 0x00, 0x34, 0x00, 0xC0, 0x0B, 0x17, 0x15,
      0x92, 0x01, 0x6B, 0x02, 0x71, 0x0C, 0x07, 0x0A, 0x0F, 0x0C, 0x0C },
};

/* dtbo_35_id0x0.dts:12280-12283 exact SM8750 NP05J Swing & Pre-Emphasis LUTs */
static const u8 kSwingHbrRbr[4][4] = {
    { 0x27, 0x2F, 0x36, 0x3F },
    { 0x31, 0x3E, 0x3F, 0xFF },
    { 0x36, 0x3F, 0xFF, 0xFF },
    { 0x3F, 0xFF, 0xFF, 0xFF },
};
static const u8 kPreEmpHbrRbr[4][4] = {
    { 0x20, 0x2D, 0x34, 0x3A },
    { 0x20, 0x2E, 0x35, 0xFF },
    { 0x20, 0x2E, 0xFF, 0xFF },
    { 0x22, 0xFF, 0xFF, 0xFF },
};
static const u8 kSwingHbr23[4][4] = {
    { 0x22, 0x32, 0x36, 0x3A },
    { 0x29, 0x39, 0x3F, 0xFF },
    { 0x30, 0x3F, 0xFF, 0xFF },
    { 0x3F, 0xFF, 0xFF, 0xFF },
};
static const u8 kPreEmpHbr23[4][4] = {
    { 0x20, 0x2C, 0x35, 0x3B },
    { 0x22, 0x2E, 0x36, 0xFF },
    { 0x22, 0x31, 0xFF, 0xFF },
    { 0x24, 0xFF, 0xFF, 0xFF },
};

/* ============================================================================
 * Inline MMIO & Microsecond Timing Helpers (Zero FP/SIMD, IRQL-Safe)
 * ============================================================================ */
static inline void dp_wmb(void) {
    __asm__ volatile("dsb sy" ::: "memory");
}

static inline u32 dp_rd32(u8 *base, u32 block_off, u32 reg_off) {
    return *(volatile u32 *)(base + block_off + reg_off);
}

/* SM8750 3nm QMP/DP-PHY 8-bit registers return byte-replicated 32-bit reads (e.g. 0x01010101).
 * Mask to low 8 bits on all read-modify-write & status paths to prevent corrupted writes. */
static inline u32 dp_rd8_masked(u8 *base, u32 block_off, u32 reg_off) {
    return dp_rd32(base, block_off, reg_off) & 0xFFU;
}

static inline void dp_wr32(u8 *base, u32 block_off, u32 reg_off, u32 val) {
    *(volatile u32 *)(base + block_off + reg_off) = val;
}

static void dp_delay_us(u32 us) {
    u64 freq = 0;
    u64 start = IAT_KeQueryPerformanceCounter(&freq);
    u64 ticks;
    if (freq == 0) {
        freq = 19200000ULL;
    }
    ticks = (freq * (u64)us) / 1000000ULL;
    if (ticks == 0) {
        ticks = 1;
    }
    while ((IAT_KeQueryPerformanceCounter((u64 *)0) - start) < ticks) {
        __asm__ volatile("yield" ::: "memory");
    }
}

static int dp_poll_bit(u8 *base, u32 block_off, u32 reg_off, u32 mask, u32 timeout_us, u32 *out_val) {
    u64 freq = 0;
    u64 start = IAT_KeQueryPerformanceCounter(&freq);
    u64 ticks;
    u32 val;
    if (freq == 0) {
        freq = 19200000ULL;
    }
    ticks = (freq * (u64)timeout_us) / 1000000ULL;
    for (;;) {
        val = dp_rd8_masked(base, block_off, reg_off);
        if ((val & mask) != 0U) {
            if (out_val) {
                *out_val = val;
            }
            return 1;
        }
        if ((IAT_KeQueryPerformanceCounter((u64 *)0) - start) >= ticks) {
            if (out_val) {
                *out_val = val;
            }
            return 0;
        }
        __asm__ volatile("yield" ::: "memory");
    }
}

static inline int dp_rate_to_idx(u32 rate_mbps) {
    if (rate_mbps == 1620U) return 0;
    if (rate_mbps == 2700U) return 1;
    if (rate_mbps == 5400U) return 2;
    if (rate_mbps == 8100U) return 3;
    return -1;
}

static void dp_tx_init_block(u8 *base, u32 tx_off, const DP_3NM_PLL_PARAMS *p) {
    dp_wr32(base, tx_off, TXn_PRE_STALL_LDO_BOOST_EN,     0x30U);
    dp_wr32(base, tx_off, TXn_INTERFACE_SELECT,           0x3BU);
    dp_wr32(base, tx_off, TXn_CLKBUF_ENABLE,              0x0FU);
    dp_wr32(base, tx_off, TXn_RESET_TSYNC_EN,             0x03U);
    dp_wr32(base, tx_off, TXn_TRAN_DRVR_EMP_EN,           0x0FU);
    dp_wr32(base, tx_off, TXn_PARRATE_REC_DETECT_IDLE_EN, 0x00U);
    dp_wr32(base, tx_off, TXn_TX_INTERFACE_MODE,          0x00U);
    dp_wr32(base, tx_off, TXn_RES_CODE_LANE_OFFSET_TX,    p->lane_offset_tx);
    dp_wr32(base, tx_off, TXn_RES_CODE_LANE_OFFSET_RX,    p->lane_offset_rx);
    dp_wr32(base, tx_off, TXn_TX_BAND,                    0x04U);
    dp_wr32(base, tx_off, TXn_TX_POL_INV,                 0x0AU);
    dp_wmb();
}

static int dp_pll_start_and_lock(u8 *base) {
    u32 st = 0;

    dp_wr32(base, OFF_PHY, PHY_CFG, 0x01U);
    dp_wr32(base, OFF_PHY, PHY_CFG, 0x05U);
    dp_wr32(base, OFF_PHY, PHY_CFG, 0x01U);
    dp_wr32(base, OFF_PHY, PHY_CFG, 0x09U);
    dp_wr32(base, OFF_PLL, PLL_RESETSM_CNTRL, 0x20U);
    dp_wmb();

    if (!dp_poll_bit(base, OFF_PLL, PLL_C_READY_STATUS, DP_3NM_C_READY, 10000U, &st)) {
        gDpXlatSlot.LastCmnStatus = st;
        gDpXlatSlot.LastFailStage = 1U;
        gDpXlatSlot.PllLockFailCount++;
        return 0;
    }
    if (!dp_poll_bit(base, OFF_PLL, PLL_CMN_STATUS, DP_3NM_FREQ_DONE, 10000U, &st)) {
        gDpXlatSlot.LastCmnStatus = st;
        gDpXlatSlot.LastFailStage = 2U;
        gDpXlatSlot.PllLockFailCount++;
        return 0;
    }
    if (!dp_poll_bit(base, OFF_PLL, PLL_CMN_STATUS, DP_3NM_PLL_LOCKED, 10000U, &st)) {
        gDpXlatSlot.LastCmnStatus = st;
        gDpXlatSlot.LastFailStage = 3U;
        gDpXlatSlot.PllLockFailCount++;
        return 0;
    }

    gDpXlatSlot.LastCmnStatus = st;
    gDpXlatSlot.PllLockOkCount++;
    return 1;
}

static int dp_phy_enable_and_wait_ready(u8 *base, u32 lanes, u32 inverted) {
    u32 drvr0, bias0, drvr1, bias1;
    u32 st = 0;

    /* Exact SM8750 dp_catalog.c:514-548 late PHY init sequence */
    if (lanes == 1U) {
        drvr0 = inverted ? 0x13U : 0x10U;
        bias0 = inverted ? 0x3EU : 0x15U;
        drvr1 = inverted ? 0x10U : 0x13U;
        bias1 = inverted ? 0x15U : 0x3EU;
    } else if (lanes == 2U) {
        drvr0 = 0x10U;
        bias0 = inverted ? 0x3FU : 0x15U;
        drvr1 = 0x10U;
        bias1 = inverted ? 0x15U : 0x3FU;
    } else {
        drvr0 = 0x10U;
        bias0 = 0x3FU;
        drvr1 = 0x10U;
        bias1 = 0x3FU;
    }

    dp_wr32(base, OFF_TX0, TXn_HIGHZ_DRVR_EN,       drvr0);
    dp_wr32(base, OFF_TX0, TXn_TRANSCEIVER_BIAS_EN, bias0);
    dp_wr32(base, OFF_TX1, TXn_HIGHZ_DRVR_EN,       drvr1);
    dp_wr32(base, OFF_TX1, TXn_TRANSCEIVER_BIAS_EN, bias1);
    dp_wmb();

    dp_wr32(base, OFF_PHY, PHY_CFG, 0x18U);
    dp_wmb();
    dp_delay_us(2000U);
    dp_wr32(base, OFF_PHY, PHY_CFG, 0x19U);
    dp_wmb();

    if (!dp_poll_bit(base, OFF_PHY, PHY_STATUS, DP_3NM_TSYNC_DONE, 10000U, &st)) {
        gDpXlatSlot.LastPhyStatus = st;
        gDpXlatSlot.LastFailStage = 4U;
        gDpXlatSlot.PhyReadyFailCount++;
        return 0;
    }
    if (!dp_poll_bit(base, OFF_PHY, PHY_STATUS, DP_3NM_PHY_READY, 10000U, &st)) {
        gDpXlatSlot.LastPhyStatus = st;
        gDpXlatSlot.LastFailStage = 5U;
        gDpXlatSlot.PhyReadyFailCount++;
        return 0;
    }

    /* dp_catalog.c:561-565: re-assert TX_POL_INV = 0x0A after PHY_READY */
    dp_wr32(base, OFF_TX0, TXn_TX_POL_INV, 0x0AU);
    dp_wr32(base, OFF_TX1, TXn_TX_POL_INV, 0x0AU);
    dp_wmb();

    gDpXlatSlot.LastPhyStatus = st;
    gDpXlatSlot.PhyReadyOkCount++;
    return 1;
}

/* ============================================================================
 * Slot +0x18 (0x208a00): HAL_DP_PHY_SetupPeSw
 * Supports uOverrideMode == 0 (LUT), 2 (scale %), and 0x10 (custom 4x4 table).
 * ============================================================================ */
u32 Dp3nm_SetupPeSw(u32 eDeviceId, u32 uMode, HAL_DP_PESW_CFG *pPeSw) {
    u8 *base;
    u32 sw, pe, high, ovr;
    u32 drv, emp;
    u32 en_tx0, en_tx1;

    (void)uMode;
    if (eDeviceId != 1U || pPeSw == (HAL_DP_PESW_CFG *)0) {
        return 1U;
    }

    pPeSw->bFailSwing  = 0U;
    pPeSw->bFailPreEmp = 0U;

    sw = pPeSw->uVoltageSwingLevel;
    pe = pPeSw->uPreEmphasisLevel;
    if (pe >= 4U) {
        pPeSw->bFailPreEmp = 1U;
        return 1U;
    }
    if (sw >= 4U) {
        pPeSw->bFailSwing = 1U;
        return 1U;
    }

    ovr = pPeSw->uOverrideMode;
    if (ovr == 0x10U) {
        /* Custom 4x4 table (0x208a70..0x208a88): [pe*8 + sw*2 + {0=emp, 1=drv}] */
        u32 idx = (pe * 8U) + (sw * 2U);
        emp = (u32)pPeSw->aCustomLut[idx];
        drv = (u32)pPeSw->aCustomLut[idx + 1U];
        if (emp == 0U && drv == 0U) {
            pPeSw->bFailSwing = 1U;
            return 1U;
        }
        if (emp > 0x1FU) emp = 0x1FU;
        if (drv > 0x1FU) drv = 0x1FU;
        drv |= 0x20U;
        emp |= 0x20U;
    } else {
        u8 lut_drv, lut_emp;
        high = (pPeSw->uLinkRateKhz >= 540000U) ? 1U : 0U;
        if (high) {
            lut_drv = kSwingHbr23[sw][pe];
            lut_emp = kPreEmpHbr23[sw][pe];
        } else {
            lut_drv = kSwingHbrRbr[sw][pe];
            lut_emp = kPreEmpHbrRbr[sw][pe];
        }

        if (lut_drv == 0xFFU || lut_emp == 0xFFU) {
            pPeSw->bFailSwing = 1U;
            return 1U;
        }
        drv = (u32)(lut_drv & 0x1FU);
        emp = (u32)(lut_emp & 0x1FU);
        if (ovr == 2U) {
            /* Percentage scale override matching pristine 0x208b08..0x208b38 */
            if (pPeSw->uPreEmpScalePct != 0U) {
                emp = ((emp * (u32)pPeSw->uPreEmpScalePct) + 99U) / 100U;
            }
            if (pPeSw->uSwingScalePct != 0U) {
                drv = ((drv * (u32)pPeSw->uSwingScalePct) + 99U) / 100U;
            }
            if (emp > 0x1FU) emp = 0x1FU;
            if (drv > 0x1FU) drv = 0x1FU;
        }
        /* dp_catalog_v420.c:252-273: OR BIT(5) MUX enable */
        drv |= 0x20U;
        emp |= 0x20U;
    }

    base = gDpPhyBasePtr;
    if (base == (u8 *)0) {
        return 1U;
    }

    en_tx0 = 1U;
    en_tx1 = 1U;
    if (pPeSw->uNumLanes != 4U) {
        if (pPeSw->bInverted != 0U) {
            en_tx1 = 0U; /* CC2 Flipped 1L/2L: TX0 */
        } else {
            en_tx0 = 0U; /* CC1 Normal  1L/2L: TX1 */
        }
    }

    if (en_tx0) {
        dp_wr32(base, OFF_TX0, TXn_TX_DRV_LVL,       0x2AU);
        dp_wr32(base, OFF_TX0, TXn_TX_EMP_POST1_LVL, 0x20U);
        dp_wr32(base, OFF_TX0, TXn_TX_DRV_LVL,       drv);
        dp_wr32(base, OFF_TX0, TXn_TX_EMP_POST1_LVL, emp);
    }
    if (en_tx1) {
        dp_wr32(base, OFF_TX1, TXn_TX_DRV_LVL,       0x2AU);
        dp_wr32(base, OFF_TX1, TXn_TX_EMP_POST1_LVL, 0x20U);
        dp_wr32(base, OFF_TX1, TXn_TX_DRV_LVL,       drv);
        dp_wr32(base, OFF_TX1, TXn_TX_EMP_POST1_LVL, emp);
    }
    dp_wmb();

    gDpXlatSlot.PeSwCount++;
    gDpXlatSlot.LastSwingLvl  = sw;
    gDpXlatSlot.LastPreEmpLvl = pe;
    gDpXlatSlot.LastTxDrvLvl  = drv;
    gDpXlatSlot.LastTxEmpLvl  = emp;
    return 0U;
}

/* ============================================================================
 * Slot +0x00 (0x208c40): HAL_DP_PHY_Config (Two-Phase: Phase1=PLL, Phase2=TX+PHY)
 * Returns 1 (TRUE) on success, 0 (FALSE) on failure.
 * ============================================================================ */
u32 Dp3nm_PhyConfig(u32 eDeviceId, const HAL_DP_PHY_CFG *pCfg, u32 uFlags) {
    u8 *base;
    u32 lanes, rate, inv, cflags;
    int ridx;
    const DP_3NM_PLL_PARAMS *p;

    if (eDeviceId != 1U || pCfg == (const HAL_DP_PHY_CFG *)0) {
        return 0U;
    }
    base = gDpPhyBasePtr;
    if (base == (u8 *)0) {
        return 0U;
    }

    lanes  = pCfg->uNumLanes;
    rate   = pCfg->uLinkRateMbps;
    inv    = (pCfg->bInverted != 0U) ? 1U : 0U;
    cflags = pCfg->uConfigFlags;

    /* Reject DP2.0 UHBR (bit4) or unsupported rates on SM8750 DP 1.4 3nm PHY */
    if ((cflags & 0x10U) != 0U) {
        gDpXlatSlot.LastFailStage = 6U;
        return 0U;
    }
    ridx = dp_rate_to_idx(rate);
    if (ridx < 0) {
        gDpXlatSlot.LastLinkRateMbps = rate;
        gDpXlatSlot.LastFailStage    = 6U;
        return 0U;
    }
    p = &kPllParams3nm[ridx];

    gDpXlatSlot.LastLinkRateMbps = rate;
    gDpXlatSlot.LastNumLanes     = lanes;
    gDpXlatSlot.LastInverted     = inv;

    /* ---- PHASE 2 (cflags & 0x20): Late TX lane enable, PHY_READY & Swing/Pre-Emp ---- */
    if ((cflags & 0x20U) != 0U) {
        HAL_DP_PESW_CFG pesw;
        gDpXlatSlot.ConfigPhase2Count++;

        if (!dp_phy_enable_and_wait_ready(base, lanes, inv)) {
            dp_wr32(base, OFF_PHY, PHY_PD_CTL, 0x02U);
            dp_wmb();
            return 0U;
        }

        pesw.uVoltageSwingLevel = pCfg->uVoltageSwingLevel;
        pesw.uPreEmphasisLevel  = pCfg->uPreEmphasisLevel;
        pesw.bFailSwing         = 0U;
        pesw.bFailPreEmp        = 0U;
        pesw.uOverrideMode      = 0U;
        pesw.uSwingScalePct     = 0U;
        pesw.uPreEmpScalePct    = 0U;
        pesw.uLinkRateKhz       = rate * 100U; /* Mbps -> symbol kHz (1620 -> 162000) */
        pesw.uNumLanes          = lanes;
        pesw.bInverted          = inv;
        pesw.uReserved          = 0U;
        (void)Dp3nm_SetupPeSw(eDeviceId, uFlags, &pesw);
        return 1U;
    }

    /* ---- PHASE 1 (!(cflags & 0x20)): COM + 3nm PLL + TX pre-config + Lock ---- */
    gDpXlatSlot.ConfigPhase1Count++;

    if ((cflags & 0x08U) == 0U) {
        u32 cur_mode = dp_rd8_masked(base, OFF_COM, COM_PHY_MODE_CTRL) & 0x03U;
        u32 want_mode = (lanes == 4U) ? 0x02U : 0x03U;
        /* Preserve USB3 bit0 if already active in combo mode and lanes < 4 */
        if (lanes < 4U) {
            want_mode = (cur_mode | 0x03U) & 0x03U;
        }
        dp_wr32(base, OFF_COM, COM_POWER_DOWN_CTRL, 0x01U);
        dp_wr32(base, OFF_COM, COM_TYPEC_CTRL, inv ? 0x03U : 0x02U);
        if (cur_mode != want_mode) {
            dp_wr32(base, OFF_COM, COM_PHY_MODE_CTRL, want_mode);
        }
        dp_wmb();
        gDpXlatSlot.LastQmpMode = dp_rd8_masked(base, OFF_COM, COM_PHY_MODE_CTRL);
    }

    dp_wr32(base, OFF_PHY, PHY_CFG_1, 0x0FU);
    dp_wr32(base, OFF_PHY, PHY_SPARE0, (lanes & 0x0FU) | ((inv ? 2U : 1U) << 4));

    if (lanes == 4U) {
        dp_wr32(base, OFF_PHY, PHY_PD_CTL, 0x7DU);
    } else if (inv) {
        dp_wr32(base, OFF_PHY, PHY_PD_CTL, 0x6DU);
    } else {
        dp_wr32(base, OFF_PHY, PHY_PD_CTL, 0x75U);
    }
    dp_wmb();

    /* QSERDES_COM 3nm PLL programming (dp_pll_3nm.c:261-322) */
    dp_wr32(base, OFF_PLL, PLL_SVS_MODE_CLK_SEL,  0x15U);
    dp_wr32(base, OFF_PLL, PLL_SYSCLK_EN_SEL,     0x3BU);
    dp_wr32(base, OFF_PLL, PLL_SYS_CLK_CTRL,      0x02U);
    dp_wr32(base, OFF_PLL, PLL_CLK_ENABLE1,       0x0CU);
    dp_wr32(base, OFF_PLL, PLL_SYSCLK_BUF_ENABLE, 0x06U);
    dp_wr32(base, OFF_PLL, PLL_CLK_SEL,           0x30U);
    dp_wmb();

    dp_wr32(base, OFF_PLL, PLL_IVCO,              p->pll_ivco);
    dp_wr32(base, OFF_PLL, PLL_CCTRL_MODE0,       0x36U);
    dp_wr32(base, OFF_PLL, PLL_RCTRL_MODE0,       0x16U);
    dp_wr32(base, OFF_PLL, PLL_CP_CTRL_MODE0,     0x06U);
    dp_wmb();

    dp_wr32(base, OFF_PLL, PLL_HSCLK_SEL_1,       p->hsclk_sel);
    dp_wr32(base, OFF_PLL, PLL_DEC_START_MODE0,   p->dec_start);
    dp_wr32(base, OFF_PLL, PLL_DIV_FRAC_START1_MODE0, p->div_frac1);
    dp_wr32(base, OFF_PLL, PLL_DIV_FRAC_START2_MODE0, p->div_frac2);
    dp_wr32(base, OFF_PLL, PLL_DIV_FRAC_START3_MODE0, p->div_frac3);
    dp_wr32(base, OFF_PLL, PLL_LOCK_CMP1_MODE0,   p->lock_cmp1);
    dp_wr32(base, OFF_PLL, PLL_LOCK_CMP2_MODE0,   p->lock_cmp2);
    dp_wr32(base, OFF_PLL, PLL_LOCK_CMP_EN,       p->lock_cmp_en);
    dp_wr32(base, OFF_PHY, PHY_VCO_DIV,           p->phy_vco_div);
    dp_wmb();

    dp_wr32(base, OFF_PLL, PLL_CMN_CONFIG_1,      0x12U);
    dp_wr32(base, OFF_PLL, PLL_INTEGLOOP_GAIN0_MODE0, p->integloop_gain0);
    dp_wr32(base, OFF_PLL, PLL_INTEGLOOP_GAIN1_MODE0, p->integloop_gain1);
    dp_wr32(base, OFF_PLL, PLL_VCO_TUNE_MAP,      0x00U);
    dp_wmb();

    dp_wr32(base, OFF_PLL, PLL_BG_TIMER,          p->bg_timer);
    dp_wr32(base, OFF_PLL, PLL_CORECLK_DIV_MODE0, 0x14U);
    dp_wr32(base, OFF_PLL, PLL_VCO_TUNE_CTRL,     0x00U);
    dp_wr32(base, OFF_PLL, PLL_BIAS_EN_CLKBUFLR_EN, 0x17U);
    dp_wr32(base, OFF_PLL, PLL_CORE_CLK_EN,       p->core_clk_en);
    dp_wr32(base, OFF_PLL, PLL_BIN_VCOCAL_CMP_CODE1_MODE0, p->cmp_code1);
    dp_wr32(base, OFF_PLL, PLL_BIN_VCOCAL_CMP_CODE2_MODE0, p->cmp_code2);
    dp_wmb();

    if ((cflags & 0x04U) != 0U) {
        dp_wr32(base, OFF_PLL, PLL_SSC_EN_CENTER,        0x01U);
        dp_wr32(base, OFF_PLL, PLL_SSC_ADJ_PER1,         0x00U);
        dp_wr32(base, OFF_PLL, PLL_SSC_PER1,             p->ssc_per1);
        dp_wr32(base, OFF_PLL, PLL_SSC_PER2,             p->ssc_per2);
        dp_wr32(base, OFF_PLL, PLL_SSC_STEP_SIZE1_MODE0, p->ssc_step1);
        dp_wr32(base, OFF_PLL, PLL_SSC_STEP_SIZE2_MODE0, p->ssc_step2);
    } else {
        dp_wr32(base, OFF_PLL, PLL_SSC_EN_CENTER,        0x00U);
    }

    dp_wr32(base, OFF_PHY, PHY_MODE,     inv ? 0x4CU : 0x5CU);
    dp_wr32(base, OFF_PHY, PHY_AUX_CFG1, 0x13U);
    dp_wr32(base, OFF_PHY, PHY_AUX_CFG2, 0xA4U);
    dp_wmb();

    /* TX0 & TX1 configuration (dp_pll_3nm.c:335-362) */
    dp_wr32(base, OFF_PHY, PHY_TX0_TX1_LANE_CTL, 0x05U);
    dp_tx_init_block(base, OFF_TX0, p);
    dp_wr32(base, OFF_PHY, PHY_TX2_TX3_LANE_CTL, 0x05U);
    dp_tx_init_block(base, OFF_TX1, p);

    if (!dp_pll_start_and_lock(base)) {
        dp_wr32(base, OFF_PHY, PHY_PD_CTL, 0x02U);
        dp_wmb();
        return 0U;
    }
    return 1U;
}

/* ============================================================================
 * Slot +0x10 (0x2092c0): HAL_DP_PHY_AUX_Init
 * ============================================================================ */
void Dp3nm_AuxInit(u32 eDeviceId, u32 uMode) {
    u8 *base;
    u32 cur_mode;

    if (eDeviceId != 1U) {
        return;
    }
    base = gDpPhyBasePtr;
    if (base == (u8 *)0) {
        return;
    }

    /* Ensure QMP COM powered up & DP mode bit1 set without disturbing USB3 bit0 */
    dp_wr32(base, OFF_COM, COM_POWER_DOWN_CTRL, 0x01U);
    cur_mode = dp_rd8_masked(base, OFF_COM, COM_PHY_MODE_CTRL) & 0x03U;
    if ((cur_mode & 0x02U) == 0U) {
        dp_wr32(base, OFF_COM, COM_PHY_MODE_CTRL, (cur_mode | 0x02U) & 0x03U);
    }
    dp_wmb();
    gDpXlatSlot.LastQmpMode = dp_rd8_masked(base, OFF_COM, COM_PHY_MODE_CTRL);

    /* dp_catalog_v420.c:70-96 + dtbo_35_id0x0.dts:12297-12306 */
    dp_wr32(base, OFF_PHY, PHY_PD_CTL, 0x02U);
    dp_wmb();
    dp_wr32(base, OFF_PHY, PHY_PD_CTL, 0x67U);
    dp_wmb();

    dp_wr32(base, OFF_PLL, PLL_BIAS_EN_CLKBUFLR_EN, 0x17U);
    dp_wmb();

    dp_wr32(base, OFF_PHY, PHY_AUX_CFG0, 0x00U);
    dp_wr32(base, OFF_PHY, PHY_AUX_CFG1, 0x13U);
    dp_wr32(base, OFF_PHY, PHY_AUX_CFG2, 0xA4U);
    dp_wr32(base, OFF_PHY, PHY_AUX_CFG3, 0x00U);
    dp_wr32(base, OFF_PHY, PHY_AUX_CFG4, 0x0AU);
    dp_wr32(base, OFF_PHY, PHY_AUX_CFG5, 0x26U);
    dp_wr32(base, OFF_PHY, PHY_AUX_CFG6, 0x0AU);
    dp_wr32(base, OFF_PHY, PHY_AUX_CFG7, 0x03U);
    dp_wr32(base, OFF_PHY, PHY_AUX_CFG8, (uMode == 2U) ? 0x37U : 0xB7U);
    dp_wr32(base, OFF_PHY, PHY_AUX_CFG9, 0x03U);
    dp_wmb();

    dp_wr32(base, OFF_PHY, PHY_AUX_INTERRUPT_MASK, 0x1FU);
    dp_wmb();

    gDpXlatSlot.AuxInitCount++;
}

/* ============================================================================
 * Slot +0x30 (0x2093c0): HAL_DP_PHY_Reset
 * eMode: 1=USB3-only, 2=DP-only, 3=Combo USB3+DP, 4/5/6=COM misc
 * ============================================================================ */
void Dp3nm_Reset(u32 eDeviceId, u32 eMode) {
    u8 *base;
    u32 cur_mode;

    if (eDeviceId != 1U) {
        return;
    }
    base = gDpPhyBasePtr;
    if (base == (u8 *)0) {
        return;
    }

    gDpXlatSlot.ResetCount++;
    gDpXlatSlot.LastResetMode = eMode;

    cur_mode = dp_rd8_masked(base, OFF_COM, COM_PHY_MODE_CTRL) & 0x03U;

    if (eMode == 1U) {
        /* Teardown DP, keep USB3 active (NEVER assert COM_SW_RESET -> breaks USB3!) */
        dp_wr32(base, OFF_PHY, PHY_PD_CTL, 0x02U);
        dp_wr32(base, OFF_COM, COM_PHY_MODE_CTRL, 0x01U);
    } else if (eMode == 2U) {
        /* DP-only init: if USB3 is already active (bit0), stay in Combo (0x03) safely! */
        dp_wr32(base, OFF_COM, COM_POWER_DOWN_CTRL, 0x01U);
        if ((cur_mode & 0x01U) != 0U) {
            dp_wr32(base, OFF_COM, COM_PHY_MODE_CTRL, 0x03U);
        } else {
            dp_wr32(base, OFF_COM, COM_SW_RESET, 0x01U);
            dp_wmb();
            dp_wr32(base, OFF_COM, COM_PHY_MODE_CTRL, 0x02U);
            dp_wmb();
            dp_wr32(base, OFF_COM, COM_SW_RESET, 0x00U);
        }
    } else if (eMode == 3U) {
        dp_wr32(base, OFF_COM, COM_POWER_DOWN_CTRL, 0x01U);
        dp_wr32(base, OFF_COM, COM_PHY_MODE_CTRL, 0x03U);
    }
    dp_wmb();
    gDpXlatSlot.LastQmpMode = dp_rd8_masked(base, OFF_COM, COM_PHY_MODE_CTRL);
}

/* ============================================================================
 * Slot +0x38 (0x208840): HAL_DP_PHY_Power
 * uModules: bit0=PHY, bit2=PLL, bit3=AUX(noop). Returns 0 on success.
 * ============================================================================ */
u32 Dp3nm_Power(u32 eDeviceId, u32 bPowerOn, u32 uModules) {
    u8 *base;
    u32 pd;

    if (eDeviceId != 1U) {
        return 0U;
    }
    if ((uModules & 0x05U) == 0U) {
        return 0U;
    }
    base = gDpPhyBasePtr;
    if (base == (u8 *)0) {
        return 1U;
    }

    gDpXlatSlot.PowerCount++;

    pd = dp_rd8_masked(base, OFF_PHY, PHY_PD_CTL);

    if (bPowerOn == 0U) {
        if ((uModules & 0x01U) != 0U) {
            pd = 0x02U;
        } else if ((uModules & 0x04U) != 0U) {
            pd &= ~0x20U;
        }
        dp_wr32(base, OFF_PHY, PHY_PD_CTL, pd & 0xFFU);
        dp_wmb();
        return 0U;
    }

    if ((uModules & 0x01U) != 0U) {
        pd = (pd & ~0x02U) | 0x7DU;
    }
    if ((uModules & 0x04U) != 0U) {
        pd |= 0x20U;
    }
    dp_wr32(base, OFF_PHY, PHY_PD_CTL, pd & 0xFFU);
    dp_wmb();

    if ((uModules & 0x04U) != 0U) {
        if (!dp_pll_start_and_lock(base)) {
            return 1U;
        }
        dp_wr32(base, OFF_PHY, PHY_CFG, 0x19U);
        dp_wmb();
    }

    if ((uModules & 0x01U) != 0U) {
        u32 st = 0;
        if (!dp_poll_bit(base, OFF_PHY, PHY_STATUS, DP_3NM_PHY_READY, 10000U, &st)) {
            gDpXlatSlot.LastPhyStatus = st;
            gDpXlatSlot.LastFailStage = 5U;
            gDpXlatSlot.PhyReadyFailCount++;
            return 1U;
        }
        gDpXlatSlot.LastPhyStatus = st;
    }
    return 0U;
}

/* ============================================================================
 * Slot +0x40 (0x208800): HAL_DP_PHY_GetPLLStatus
 * ============================================================================ */
void Dp3nm_GetPllStatus(u32 eDeviceId, u32 *pLocked) {
    u8 *base;
    u32 cmn;

    if (pLocked == (u32 *)0) {
        return;
    }
    if (eDeviceId != 1U) {
        *pLocked = 0U;
        return;
    }
    base = gDpPhyBasePtr;
    if (base == (u8 *)0) {
        *pLocked = 0U;
        return;
    }
    cmn = dp_rd8_masked(base, OFF_PLL, PLL_CMN_STATUS);
    gDpXlatSlot.LastCmnStatus = cmn;
    *pLocked = ((cmn & DP_3NM_PLL_LOCKED) != 0U) ? 1U : 0U;
}

/* ============================================================================
 * Slot +0x48 (0x209510): HAL_DP_PHY_CalcPixelClk (Zero FP/SIMD!)
 * Exact SM8750 3nm vco_div_clk rates:
 *   RBR  1620 Mbps -> vco_div_clk =  810.0 MHz, link_clk = 162.0 MHz (div 4, 1)
 *   HBR  2700 Mbps -> vco_div_clk = 1350.0 MHz, link_clk = 270.0 MHz (div 2, 1)
 *   HBR2 5400 Mbps -> vco_div_clk = 1350.0 MHz, link_clk = 540.0 MHz (div 2, 2)
 *   HBR3 8100 Mbps -> vco_div_clk = 1350.0 MHz, link_clk = 810.0 MHz (div 2, 4)
 * Returns 0 on success, 5 on unsupported rate, 6 on NULL ptr.
 * ============================================================================ */
u32 Dp3nm_CalcPixelClk(u32 eDeviceId, HAL_DP_PIXCLK_IN *pIn, HAL_DP_PIXCLK_OUT *pOut) {
    (void)eDeviceId;
    if (pIn == (HAL_DP_PIXCLK_IN *)0 || pOut == (HAL_DP_PIXCLK_OUT *)0) {
        return 6U;
    }

    gDpXlatSlot.CalcPixClkCount++;

    switch (pIn->uLinkRateMbps) {
    case 1620U:
        pIn->uVcoDivClkMHz      = 810U;
        pOut->dVcoDivClkMHzBits = 0x4089500000000000ULL; /*  810.0 */
        pOut->dLinkClkMHzBits   = 0x4064400000000000ULL; /*  162.0 */
        pOut->uLinkDiv          = 20U;
        pOut->uLinkClkDiv       = 4U;
        pOut->uIntfDiv          = 1U;
        return 0U;
    case 2700U:
        pIn->uVcoDivClkMHz      = 1350U;
        pOut->dVcoDivClkMHzBits = 0x4095180000000000ULL; /* 1350.0 */
        pOut->dLinkClkMHzBits   = 0x4070E00000000000ULL; /*  270.0 */
        pOut->uLinkDiv          = 20U;
        pOut->uLinkClkDiv       = 2U;
        pOut->uIntfDiv          = 1U;
        return 0U;
    case 5400U:
        pIn->uVcoDivClkMHz      = 1350U;
        pOut->dVcoDivClkMHzBits = 0x4095180000000000ULL; /* 1350.0 */
        pOut->dLinkClkMHzBits   = 0x4080E00000000000ULL; /*  540.0 */
        pOut->uLinkDiv          = 20U;
        pOut->uLinkClkDiv       = 2U;
        pOut->uIntfDiv          = 2U;
        return 0U;
    case 8100U:
        pIn->uVcoDivClkMHz      = 1350U;
        pOut->dVcoDivClkMHzBits = 0x4095180000000000ULL; /* 1350.0 */
        pOut->dLinkClkMHzBits   = 0x4089500000000000ULL; /*  810.0 */
        pOut->uLinkDiv          = 20U;
        pOut->uLinkClkDiv       = 2U;
        pOut->uIntfDiv          = 4U;
        return 0U;
    default:
        return 5U;
    }
}

/* ============================================================================
 * Slot +0x50 (0x2097b0): HAL_DP_PHY_SetVcoDiv
 * Safe no-op (prevents SC8480XP out-of-bounds read at +0x72fc!).
 * ============================================================================ */
void Dp3nm_SetVcoDiv(u32 eDeviceId, u32 uLinkRateKhz, u32 uPixelClkHz, u32 uMode) {
    (void)eDeviceId;
    (void)uLinkRateKhz;
    (void)uPixelClkHz;
    (void)uMode;
}

/* ============================================================================
 * ACPI Notify Multi-Orientation / Pin-Assignment Hook (0x693d8 + 0x633e8):
 *   0x90 -> DP0 (dispId=4, EXTERNAL1) HPD IN: CC1 Normal,  4-Lane (Pin C) -> {1, 3}
 *   0x94 -> DP0 (dispId=4, EXTERNAL1) HPD IN: CC2 Flipped, 4-Lane (Pin C) -> {2, 3}
 *   0x95 -> DP0 (dispId=4, EXTERNAL1) HPD IN: CC1 Normal,  2-Lane+USB3 (Pin D) -> {1, 4}
 *   0x96 -> DP0 (dispId=4, EXTERNAL1) HPD IN: CC2 Flipped, 2-Lane+USB3 (Pin D) -> {2, 4}
 *   0x91 -> DP0 (dispId=4, EXTERNAL1) HPD OUT
 * ============================================================================ */
u32 Dp3nm_MapAcpiEventToDispId(u32 eventCode) {
    if (eventCode == 0x90U || eventCode == 0x91U ||
        eventCode == 0x94U || eventCode == 0x95U || eventCode == 0x96U) {
        gDpXlatSlot.AcpiNotifyCount++;
        gDpXlatSlot.LastAcpiCode = eventCode;
        return 4U; /* MDP_DISPLAY_EXTERNAL (EXTERNAL1 / DP0, BIT17=1) */
    }
    if (eventCode == 0x92U || eventCode == 0x93U) {
        return 4U;
    }
    if (eventCode == 0xB0U || eventCode == 0xB1U) {
        return 5U;
    }
    if (eventCode == 0xC0U || eventCode == 0xC1U) {
        return 6U;
    }
    if (eventCode == 0xD0U || eventCode == 0xD1U) {
        return 9U;
    }
    return 0U;
}

/* Original MDP_SetHpdInfo @ 0x140136098 (resolved in vpu_dp_xlat_v112.ld) */
extern u32 OrigMdpSetHpdInfo(u32 dispId, u32 bPlugged, void *pHpdInfo);

/* Hook at 0x633fc (HPD IN) & 0x63128 (HPD OUT):
 *   - On DP0 (dispId=4) HPD IN: replaces hardcoded {orient=1, pin=3} with live USB-C
 *     orientation & pin assignment encoded in ACPI Notify 0x90/0x94/0x95/0x96.
 *   - On DP0 (dispId=4) HPD OUT: tracks HpdOutCount and clears cached orient/pin before
 *     calling OrigMdpSetHpdInfo(4, 0, NULL). */
u32 Dp3nm_HookSetHpdInfo(u32 dispId, u32 bPlugged, void *pHpdInfo) {
    if (dispId == 4U) {
        if (bPlugged == 1U && pHpdInfo != (void *)0) {
            u32 code   = gDpXlatSlot.LastAcpiCode;
            u32 orient = 1U; /* CC1 Normal */
            u32 pin    = 3U; /* Pin C (4-Lane DP) */

            if (code == 0x94U) {
                orient = 2U; /* CC2 Flipped */
                pin    = 3U; /* Pin C (4-Lane DP) */
            } else if (code == 0x95U) {
                orient = 1U; /* CC1 Normal */
                pin    = 4U; /* Pin D (2-Lane DP + USB3) */
            } else if (code == 0x96U) {
                orient = 2U; /* CC2 Flipped */
                pin    = 4U; /* Pin D (2-Lane DP + USB3) */
            }

            *(u32 *)((u8 *)pHpdInfo + 0x1CU) = orient;
            *(u32 *)((u8 *)pHpdInfo + 0x20U) = pin;
            gDpXlatSlot.LastOrient    = orient;
            gDpXlatSlot.LastPinAssign = pin;
            gDpXlatSlot.HpdInCount++;
        } else if (bPlugged == 0U) {
            gDpXlatSlot.LastOrient    = 0U;
            gDpXlatSlot.LastPinAssign = 0U;
            gDpXlatSlot.HpdOutCount++;
        }
    }
    return OrigMdpSetHpdInfo(dispId, bPlugged, pHpdInfo);
}

#ifdef DP3NM_V120_HOOK_INIT_PANEL_PARSER
/* ============================================================================
 * v120 External DP0 Panel Parser Default Hook (called from VA 0x1401A7E44):
 *   - OrigInitPanelParser @ 0x1401A7568 (initializePanelParser)
 *   - gDpXmlConnType      @ 0x1405C9358 (XML_TagDefType[15] DPConnectionType, default 0x11)
 *   - gDpXmlColorFmt      @ 0x1405C935C (XML_TagDefType[16] DPColorFormat,    default 0x03)
 *
 * When DSDT GPU0.ROE1 is absent, OrigInitPanelParser returns 0 without running XML_Parser,
 * leaving gDpXmlConnType/gDpXmlColorFmt at 0 (or stale from an earlier display!).
 * Clearing both before OrigInitPanelParser ensures EXTERNAL2..6 (dispId 5,6,8,9,10) never
 * inherit stale DP0 values (0 ghost targets), while populating Qualcomm's own defaults for
 * dispId==4U (EXTERNAL1 / DP0) enables WDDM target enumeration without modifying DSDT.
 * ============================================================================ */
extern u32 OrigInitPanelParser(u32 dispId);
extern volatile u32 gDpXmlConnType;
extern volatile u32 gDpXmlColorFmt;

u32 Dp3nm_HookInitPanelParser(u32 dispId) {
    gDpXmlConnType = 0U;
    gDpXmlColorFmt = 0U;
    u32 rc = OrigInitPanelParser(dispId);
    if (dispId == 4U) {
        if (gDpXmlConnType == 0U) {
            gDpXmlConnType = 0x11U; /* MDP_DISPLAY_CONNECT_DP_0 */
        }
        if (gDpXmlColorFmt == 0U) {
            gDpXmlColorFmt = 0x03U; /* MDP_PIXEL_FORMAT_RGB_888_24BPP */
        }
    }
    return rc;
}
#endif
