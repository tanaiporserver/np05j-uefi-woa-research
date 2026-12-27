/*
 * Np05jPepTypes.h — Freestanding C11 Hardware, CMD_DB, RPMh DRV2 & Policy Types
 * Target: ZTE Nubia RedMagic Astra (NP05J) SM8750 Pakala (EL1 under Gunyah + TZ)
 */
#ifndef NP05J_PEP_TYPES_H
#define NP05J_PEP_TYPES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Generic freestanding status codes */
#define NP_OK               0
#define NP_ERR_INVAL       (-1)
#define NP_ERR_NOENT       (-2)
#define NP_ERR_BUSY        (-3)
#define NP_ERR_TIMEOUT     (-4)
#define NP_ERR_GUARD       (-5)
#define NP_ERR_NOMEM       (-6)
#define NP_ERR_DENIED      (-7)

/* SM8750 CMD_DB (0x81C60000, 128 KiB) */
#define NP05J_CMD_DB_PHYS_BASE   0x81C60000ULL
#define NP05J_CMD_DB_PHYS_SIZE   0x00020000U
#define NP05J_CMD_DB_MAGIC       0x0C0330DBU
#define NP05J_CMD_DB_HDR_SIZE    144U
#define NP05J_CMD_DB_ENTRY_SIZE  24U
#define NP05J_CMD_DB_MAX_SLV_ID  8U

#define CMD_DB_SLV_ID_ARC        3U
#define CMD_DB_SLV_ID_VRM        4U
#define CMD_DB_SLV_ID_BCM        5U
#define NP05J_BCM_DB_AUX_MIN     7U

/* SM8750 apps_rsc drv@2 (vendor_boot_5.dts:6971-6999) */
#define NP05J_RPMH_DRV2_PHYS     0x16520000ULL
#define NP05J_RPMH_DRV2_SIZE     0x00010000U
#define NP05J_RPMH_TCS_OFFSET    0x00000D00U
#define NP05J_RPMH_TCS_DISTANCE  0x000002A0U

#define NP05J_RPMH_AMC_START     0U
#define NP05J_RPMH_AMC_COUNT     3U   /* TCS 0..2 */
#define NP05J_RPMH_SLEEP_START   3U
#define NP05J_RPMH_SLEEP_COUNT   2U   /* TCS 3..4 */
#define NP05J_RPMH_WAKE_START    5U
#define NP05J_RPMH_WAKE_COUNT    2U   /* TCS 5..6 */
#define NP05J_RPMH_TCS_TOTAL     7U
#define NP05J_RPMH_MAX_CMDS      16U

#define NP05J_TCS_IRQ_ENABLE_OFF       0x00U
#define NP05J_TCS_IRQ_STATUS_OFF       0x04U
#define NP05J_TCS_IRQ_CLEAR_OFF        0x08U
#define NP05J_TCS_CMD_WAIT_CMPL_OFF    0x20U
#define NP05J_TCS_CONTROL_OFF          0x24U
#define NP05J_TCS_STATUS_OFF           0x28U
#define NP05J_TCS_CMD_ENABLE_OFF       0x2CU
#define NP05J_TCS_CMD0_MSGID_OFF       0x34U
#define NP05J_TCS_CMD0_ADDR_OFF        0x38U
#define NP05J_TCS_CMD0_DATA_OFF        0x3CU
#define NP05J_TCS_CMD_STRIDE           0x18U

#define NP05J_TCS_STATUS_IDLE_BIT      (1U << 0)
#define NP05J_TCS_CTRL_AMC_EN_BIT      (1U << 16)
#define NP05J_TCS_CTRL_TRIGGER_BIT     (1U << 24)
#define NP05J_RPMH_MSGID_WRITE         0x00010108U

/* BCM Vote encoding (pep.zip FUN_140260508 + FUN_14025f8a8) */
#define NP05J_BCM_VOTE_VALID_BIT       (1U << 29)  /* 0x20000000 */
#define NP05J_BCM_VOTE_COMMIT_BIT      (1U << 30)  /* 0x40000000 (NEVER Bit 31!) */
#define NP05J_BCM_FIELD_MASK           0x00003FFFU

/* GPU_CC CX GDSC & GX_CLKCTL (RO) + QCOM_SOC RPMh stats + AOP MSGRAM */
#define NP05J_GPU_CC_CX_GDSC_BASE      0x03D99080ULL
#define NP05J_GPU_CC_CX_GDSC_SIZE      0x00001000U
#define NP05J_GPU_CC_CX_GDSCR_OFF      0x00U
#define NP05J_GPU_CC_CX_GDSC_CFG_OFF   0x04U
#define NP05J_GPU_CC_CX_GDSC_HWCTL_OFF 0x14U
#define NP05J_GPU_CC_CX_RETAIN_FF      0x00000800U

#define NP05J_GX_CLKCTL_BASE           0x03D68000ULL
#define NP05J_GX_CLKCTL_SIZE           0x00001000U
#define NP05J_GX_GDSCR_OFF             0x0024U

/* WARNING: 0x17850000..0x17850FFF is TZ XPU-locked (0x80000001) & unmapped in hyp.img!
 * Reading 0x17850000 at NS-EL1 triggers immediate WHEA 0x124 (Param1=0x11, SEA).
 * ONLY 0x17851000 (4 KiB) is mapped RW in HLOS hyp.img (0x0ddc90).
 * 0x0C3F0000..0x0C3F0FFF (rpmh-stats-v4) is mapped perm=4 (RO) in hyp.img, no XPU lock. */
#define SM8750_CPUSS_SLEEP_STATS_PA          0x17850000ULL /* DO NOT MAP/READ AT EL1! */
#define SM8750_CPUSS_SLEEP_STATS_HLOS_PA     0x17851000ULL /* ONLY HLOS RW page (hyp.img 0x0ddc90) */
#define SM8750_CPUSS_SLEEP_STATS_HLOS_SIZE   0x00001000U
#define SM8750_RPMH_STATS_PA                 0x0C3F0000ULL /* rpmh-stats-v4 (hyp.img RO, no XPU lock) */
#define SM8750_RPMH_STATS_SIZE               0x00000400U

#define NP05J_QCOM_SOC_STATS_PHYS            SM8750_CPUSS_SLEEP_STATS_HLOS_PA
#define NP05J_QCOM_SOC_STATS_SIZE            SM8750_CPUSS_SLEEP_STATS_HLOS_SIZE

#define NP05J_AOP_MSGRAM_QMP_PHYS            0x0C300000ULL
#define NP05J_AOP_MSGRAM_QMP_SIZE            0x00000400U
#define NP05J_IPCC_MPROC_PHYS                0x00406000ULL
#define NP05J_IPCC_MPROC_SIZE                0x00001000U
#define NP05J_IPCC_REG_SEND_ID_OFF           0x000CU
#define NP05J_IPCC_CLIENT_AOP                0U
#define NP05J_IPCC_SIGNAL_AOP_QMP            0U

/* Oryon SM8750 topology */
#define NP05J_CPU_COUNT                8U
#define NP05J_PERF_CLUSTER_CPUS        6U
#define NP05J_PRIME_CLUSTER_CPUS       2U

typedef enum _NP05J_RPMH_STATE {
    NP05J_RPMH_ACTIVE = 0,
    NP05J_RPMH_SLEEP  = 1,
    NP05J_RPMH_WAKE   = 2
} NP05J_RPMH_STATE;

typedef struct _NP05J_RPMH_CMD {
    uint32_t Addr;
    uint32_t Data;
    uint8_t  WaitForCmpl;
    uint8_t  Reserved[3];
} NP05J_RPMH_CMD;

/* Registry-configurable safe boot policy defaults */
typedef struct _NP05J_PEP_CONFIG {
    uint32_t RailArbiterDryRun;    /* Default: 1 */
    uint32_t EnableCoordS0ix;      /* Default: 0 */
    uint32_t EnableDynamicDdrRpmh; /* Default: 0 */
    uint32_t GpuSlumberPepMode;    /* Default: 0 */
    uint32_t EnableAossQmp;        /* Default: 0 */
    uint32_t EnablePsciC4;         /* Default: 0 */
    uint32_t LockIntSteerNoPark;   /* Default: 1 */
} NP05J_PEP_CONFIG;

/* Platform-agnostic HAL hooks for standalone host tests & KMDF */
typedef uint32_t (*NP05J_MMIO_READ32_FN)(void *Ctx, uint64_t PhysAddr, uint32_t Offset);
typedef void (*NP05J_MMIO_WRITE32_FN)(void *Ctx, uint64_t PhysAddr, uint32_t Offset, uint32_t Value);
typedef void (*NP05J_UDELAY_FN)(void *Ctx, uint32_t Microseconds);
typedef void (*NP05J_LOCK_FN)(void *Ctx);

typedef struct _NP05J_HAL_OPS {
    void                  *Ctx;
    NP05J_MMIO_READ32_FN   Read32;
    NP05J_MMIO_WRITE32_FN  Write32;
    NP05J_UDELAY_FN        Udelay;
    NP05J_LOCK_FN          Lock;
    NP05J_LOCK_FN          Unlock;
} NP05J_HAL_OPS;

/* Freestanding memory & ASCII helpers (no stdlib / floating point) */
static inline void NpPepZeroMem(void *Dst, size_t Len) {
    uint8_t *p = (uint8_t *)Dst;
    for (size_t i = 0; i < Len; i++) {
        p[i] = 0U;
    }
}

static inline void NpPepCopyMem(void *Dst, const void *Src, size_t Len) {
    uint8_t *d = (uint8_t *)Dst;
    const uint8_t *s = (const uint8_t *)Src;
    for (size_t i = 0; i < Len; i++) {
        d[i] = s[i];
    }
}

static inline size_t NpPepStrLenMax(const char *Str, size_t MaxLen) {
    size_t i = 0U;
    if (Str == NULL) {
        return 0U;
    }
    while (i < MaxLen && Str[i] != '\0') {
        i++;
    }
    return i;
}

static inline bool NpPepStrEqual(const char *A, const char *B) {
    size_t i = 0U;
    if (A == NULL || B == NULL) {
        return A == B;
    }
    while (A[i] != '\0' && B[i] != '\0') {
        if (A[i] != B[i]) {
            return false;
        }
        i++;
    }
    return A[i] == B[i];
}

static inline void NpPepCopyStr(char *Dst, size_t Cap, const char *Src) {
    size_t i = 0U;
    if (Dst == NULL || Cap == 0U) {
        return;
    }
    if (Src != NULL) {
        while (i + 1U < Cap && Src[i] != '\0') {
            Dst[i] = Src[i];
            i++;
        }
    }
    Dst[i] = '\0';
}

static inline uint16_t NpPepReadLe16(const uint8_t *P) {
    return (uint16_t)((uint16_t)P[0] | ((uint16_t)P[1] << 8));
}

static inline uint32_t NpPepReadLe32(const uint8_t *P) {
    return (uint32_t)P[0] |
           ((uint32_t)P[1] << 8) |
           ((uint32_t)P[2] << 16) |
           ((uint32_t)P[3] << 24);
}

static inline void NpPepInitDefaultConfig(NP05J_PEP_CONFIG *Cfg) {
    if (Cfg == NULL) {
        return;
    }
    Cfg->RailArbiterDryRun = 1U;
    Cfg->EnableCoordS0ix = 0U;
    Cfg->EnableDynamicDdrRpmh = 0U;
    Cfg->GpuSlumberPepMode = 0U;
    Cfg->EnableAossQmp = 0U;
    Cfg->EnablePsciC4 = 0U;
    Cfg->LockIntSteerNoPark = 1U;
}

#ifdef __cplusplus
}
#endif

#endif /* NP05J_PEP_TYPES_H */
