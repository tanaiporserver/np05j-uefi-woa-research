/*
 * np05j_cam_hw.h — NP05J (nubia REDMAGIC Astra / SM8750P "sun") CAMSS Hardware Definitions
 *
 * Verified strictly against:
 *   - extracted/dtbo_dts/dtbo_35_id0x0.dts (fragment@67, 68, 69, 70)
 *   - extracted/dts/vendor_boot_5.dts (camcc, cambistmclkcc, cci0/1, csiphy0..5, csid0, ife0, cmd-db)
 *   - windows-drivers/qcsmmu8750/include/qcsmmu8750_sm8750_table.h ($CAMERA SID 0x1C00)
 *
 * SPDX-License-Identifier: BSD-2-Clause-Patent
 */
#pragma once

#include <ntddk.h>

/* ---- Shared SM8750P CAMSS / TLMM / Clock / RPMh Base Addresses ---- */
#define NP05J_TLMM_BASE             0x0F100000ULL
#define NP05J_TLMM_SIZE             0x00102000U
#define NP05J_TLMM_BIT_OE           (1U << 9)
#define NP05J_TLMM_IO_OUT           (1U << 1)
#define NP05J_TLMM_IO_IN            (1U << 0)
#define NP05J_TLMM_PULL_UP          0x3U
#define NP05J_TLMM_FUNC_GPIO        0U
#define NP05J_TLMM_DRV_2MA          (0U << 6)

#define NP05J_GCC_BASE              0x00100000ULL
#define NP05J_GCC_SIZE              0x00100000U
#define NP05J_GCC_CAM_BIST_AHB      0x000A0004U
#define NP05J_GCC_CAM_AHB           0x00026004U
#define NP05J_GCC_CAM_HF_AXI        0x00026014U
#define NP05J_GCC_CAM_XO            0x00026034U

#define NP05J_CAMCC_BASE            0x0ADE0000ULL
#define NP05J_CAMCC_SIZE            0x00020000U
#define NP05J_CAMCC_TFE0_GDSCR      0x00011004U
#define NP05J_CAMCC_TFE0_CFG        0x00011008U
#define NP05J_CAMCC_TITAN_GDSCR     0x0001134CU
#define NP05J_CAMCC_TITAN_CFG       0x00011350U

#define NP05J_BIST_BASE             0x01760000ULL
#define NP05J_BIST_SIZE             0x00006000U
#define NP05J_BIST_SLEEP_BR         0x000040F8U

/* Taycan ELU / Lucid Evo PLL0 registers in CAMBISTMCLKCC */
#define NP05J_PLL_MODE_REG          0x00U
#define NP05J_PLL_OPMODE_REG        0x04U
#define NP05J_PLL_STATUS_REG        0x0CU
#define NP05J_PLL_L_REG             0x10U
#define NP05J_PLL_USER_CTL_REG      0x14U
#define NP05J_PLL_CONFIG_REG        0x1CU
#define NP05J_PLL_CONFIG_U_REG      0x20U
#define NP05J_PLL_CONFIG_U1_REG     0x24U

/* Verified SM8750 CMD_DB (vendor_boot_5.dts: aop_cmd_db_region@81c60000, size 0x20000) */
#define NP05J_CMD_DB_BASE           0x81C60000ULL
#define NP05J_CMD_DB_SIZE           0x00020000U
#define NP05J_APPS_RSC_BASE         0x16520000ULL
#define NP05J_APPS_RSC_SIZE         0x00010000U
#define NP05J_RSC_TCS_OFF           0x0D00U
#define NP05J_RSC_TCS_STRIDE        672U
#define NP05J_RSC_TCS_CONTROL       0x24U
#define NP05J_RSC_TCS_CMD_EN        0x2CU
#define NP05J_RSC_TCS_CMD_MSGID     0x34U
#define NP05J_RSC_TCS_CMD_ADDR      0x38U
#define NP05J_RSC_TCS_CMD_DATA      0x3CU
#define NP05J_RSC_IRQ_EN            0x00U
#define NP05J_RSC_IRQ_ST            0x04U
#define NP05J_RSC_IRQ_CLR           0x08U

/* Verified SM8750 CSID0 & IFE0/VFE0 bases (vendor_boot_5.dts L24367, L24371) */
#define NP05J_CSID0_BASE            0x0AD27000ULL
#define NP05J_CSID0_SIZE            0x00003000U
#define NP05J_VFE0_BASE             0x0AC86000ULL
#define NP05J_VFE0_SIZE             0x00010000U

/* Verified NP05J Rear Camera (cam-sensor0, dtbo_35 fragment@69 + vendor_boot_5) */
#define NP05J_REAR_CSIPHY_BASE      0x0ADAD000ULL /* qcom,csiphy2@adad000 */
#define NP05J_REAR_CSIPHY_SIZE      0x00002000U
#define NP05J_REAR_CSIPHY_IDX       2U
#define NP05J_REAR_CSID_PHY_SEL     3U            /* CSID0 RX_CFG0 phy_sel for CSIPHY2 */
#define NP05J_REAR_CCI_BASE         0x0AC7B000ULL /* qcom,cci0@ac7b000 Master 1 */
#define NP05J_REAR_SDA_GPIO         115U          /* cci_i2c_sda1 */
#define NP05J_REAR_SCL_GPIO         116U          /* cci_i2c_scl1 */
#define NP05J_REAR_MCLK_GPIO        91U           /* cam_asc_mclk2 (0x5B) */
#define NP05J_REAR_RESET_GPIO       3U            /* CAM_RESET2 */
#define NP05J_REAR_VANA_EN_GPIO     110U          /* CAM_VANA1 (0x6E) */
#define NP05J_REAR_DEFAULT_ROT_DEG  90U           /* DTBO roll=0x5A (90) */
/* CAMBISTMCLKCC MCLK2 RCG (stride 0x1C from RCG1 @ 0x401C -> RCG2 @ 0x4038, RCG3 @ 0x4054) */
#define NP05J_REAR_BIST_RCG_CMD     0x4038U
#define NP05J_REAR_BIST_BRANCH      0x4050U
/* CAMCC CSIPHY2 branch & csi2phytimer offsets (csi2 @ 0x10044/0x1005C/0x10060; csi3 @ 0x10064/0x1007C/0x10080) */
#define NP05J_REAR_TIMER_RCG_CMD    0x10044U
#define NP05J_REAR_TIMER_BRANCH     0x1005CU
#define NP05J_REAR_CSIPHY_BRANCH    0x10060U

/* Verified NP05J Front Camera (cam-sensor1, dtbo_35 fragment@70 + vendor_boot_5) */
#define NP05J_FRONT_CSIPHY_BASE     0x0ADAF000ULL /* qcom,csiphy3@adaf000 */
#define NP05J_FRONT_CSIPHY_SIZE     0x00002000U
#define NP05J_FRONT_CSIPHY_IDX      3U
#define NP05J_FRONT_CSID_PHY_SEL    4U            /* CSID0 RX_CFG0 phy_sel for CSIPHY3 (matches TB522FU) */
#define NP05J_FRONT_CCI_BASE        0x0AC7C000ULL /* qcom,cci1@ac7c000 Master 0 */
#define NP05J_FRONT_SDA_GPIO        117U          /* cci_i2c_sda2 */
#define NP05J_FRONT_SCL_GPIO        118U          /* cci_i2c_scl2 */
#define NP05J_FRONT_MCLK_GPIO       93U           /* cam_asc_mclk4 (0x5D) */
#define NP05J_FRONT_RESET_GPIO      7U            /* CAM_RESET4 */
#define NP05J_FRONT_AUX_GPIO        4U            /* DTBO extra GPIO 4 */
#define NP05J_FRONT_DEFAULT_ROT_DEG 270U          /* DTBO roll=0x10E (270) */
/* CAMBISTMCLKCC MCLK4 RCG (RCG3 @ 0x4054 + 0x1C = 0x4070) */
#define NP05J_FRONT_BIST_RCG_CMD    0x4070U
#define NP05J_FRONT_BIST_BRANCH     0x4088U
/* CAMCC CSIPHY3 branch & csi3phytimer offsets (verified in TB522FU mojito_cam_front.c) */
#define NP05J_FRONT_TIMER_RCG_CMD   0x10064U
#define NP05J_FRONT_TIMER_BRANCH    0x1007CU
#define NP05J_FRONT_CSIPHY_BRANCH   0x10080U

/* TZ-reserved GPIOs — NEVER touch (AGENTS.md invariant #8) */
#define NP05J_IS_TZ_GPIO(g) \
    ((g) == 40U || (g) == 41U || (g) == 42U || (g) == 43U || (g) == 74U)

/* Output stream defaults (NV12 ONLY — NEVER YUY2, avoids FrameServer 0x887A0005) */
#define NP05J_CAM_OUT_W             1600U
#define NP05J_CAM_OUT_H             1200U
#define NP05J_CAM_OUT_BYTES         (NP05J_CAM_OUT_W * NP05J_CAM_OUT_H * 3U / 2U)
#define NP05J_CAM_FPS               30U
#define NP05J_CAM_FRAME_TIME        333667LL      /* 100 ns units (~29.97 fps) */
#define NP05J_CAM_FOURCC_NV12       0x3231564EU   /* 'NV12' */

#define NP05J_CAM_RAW_SLOTS         3U
#define NP05J_CAM_RAW_STRIDE        0x00280000U   /* 2.5 MiB per slot (fits 1600x1200 RAW10) */
#define NP05J_CAM_RAW_TOTAL         0x00800000U   /* 8 MiB contiguous MmCached ring */

/* ---- External Sensor & DPHY Register Blob Format ('NJCM' v1) ---- */
#define NP05J_CAM_BLOB_MAGIC        0x4D434A4EU   /* 'NJCM' LE */
#define NP05J_CAM_BLOB_VERSION      1U
#define NP05J_CAM_BLOB_MAX_BYTES    (256U * 1024U)

#define NP05J_BAYER_BGGR            0U
#define NP05J_BAYER_RGGB            1U
#define NP05J_BAYER_GBRG            2U
#define NP05J_BAYER_GRBG            3U

#pragma pack(push, 1)
typedef struct _NP05J_CAM_DPHY_OP {
    UINT32 RegOff;
    UINT32 Val;
    UINT32 DelayUs;
    UINT32 ParamType; /* 0=literal, 2=settle_cnt, 7=zero */
} NP05J_CAM_DPHY_OP;

typedef struct _NP05J_CAM_REG_OP {
    UINT16 Reg;
    UINT16 Val;       /* low 8 bits used when DataWidth==1 */
    UINT16 DelayUs;
    UINT16 Flags;     /* bit0=1: 16-bit data write, bit1=1: 8-bit reg addr */
} NP05J_CAM_REG_OP;

typedef struct _NP05J_CAM_BLOB_HDR {
    UINT32 Magic;             /* NP05J_CAM_BLOB_MAGIC ('NJCM') */
    UINT32 Version;           /* NP05J_CAM_BLOB_VERSION (1) */
    UINT32 Role;              /* 0 = Rear, 1 = Front */
    UINT32 SlaveAddr7;        /* 7-bit I2C slave address */
    UINT32 RegAddrBytes;      /* 1 or 2 */
    UINT32 RegDataBytes;      /* 1 or 2 */
    UINT32 ExpectedChipId;    /* Chip ID read from ChipIdReg */
    UINT32 ChipIdReg;         /* Register address of chip ID */
    UINT32 ChipIdBytes;       /* 1 or 2 */
    UINT32 RawWidth;          /* e.g. 1600 */
    UINT32 RawHeight;         /* e.g. 1200 */
    UINT32 RawStrideBytes;    /* e.g. 2000 for 1600 px RAW10 */
    UINT32 Lanes;             /* 1, 2, or 4 */
    UINT32 LaneAssign;        /* e.g. 0x3210 for 4 lanes */
    UINT32 DataType;          /* MIPI DT, e.g. 0x2B for RAW10 */
    UINT32 BayerOrder;        /* NP05J_BAYER_* */
    UINT32 MclkHz;            /* e.g. 24000000 */
    UINT32 SettleCsiRateHz;   /* e.g. 330000000 */
    UINT32 DefaultRotation;   /* 0, 90, 180, 270 */
    UINT32 DphyCount;
    UINT32 InitCount;
    UINT32 StreamOnCount;
    UINT32 StreamOffCount;
    UINT32 AeExpRegHi;
    UINT32 AeExpRegLo;
    UINT32 AeGainReg;
    UINT32 AeExpMin;
    UINT32 AeExpMax;
    UINT32 AeGainMin;
    UINT32 AeGainMax;
    UINT32 Reserved[2];
    /* Followed immediately by:
     *   NP05J_CAM_DPHY_OP Dphy[DphyCount];
     *   NP05J_CAM_REG_OP  Init[InitCount];
     *   NP05J_CAM_REG_OP  StreamOn[StreamOnCount];
     *   NP05J_CAM_REG_OP  StreamOff[StreamOffCount];
     */
} NP05J_CAM_BLOB_HDR;
#pragma pack(pop)

C_ASSERT(sizeof(NP05J_CAM_DPHY_OP) == 16U);
C_ASSERT(sizeof(NP05J_CAM_REG_OP) == 8U);
C_ASSERT(sizeof(NP05J_CAM_BLOB_HDR) == 128U);
