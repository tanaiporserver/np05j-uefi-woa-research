/*
 * np05j_el2_el3_ext_structs.h
 *
 * Reconstructed Extended EL2 (KP/QRKS, Gunyah Vendor Hyp, L1 Intercepts) and
 * EL3 TrustZone (QUPv3, DCVS, ES/ICE, LMH, SMMU_PROG, QSEEOS/RPMB) Structures,
 * Globals & Function Prototypes for nubia REDMAGIC Astra (NP05J / SM8750P).
 *
 * Provenance (Observed, Read-Only):
 *   - CD_BTIMM.BIN (base VA 0x0401e8) & tz.img (ELF64)
 *   - Ghidra 12.2 multi-level decompilation (115 root SMCs + 183 callees).
 *
 * Scope: Strictly Defensive / OS-UEFI ABI Interoperability Documentation.
 */

#ifndef NP05J_EL2_EL3_EXT_STRUCTS_H_
#define NP05J_EL2_EL3_EXT_STRUCTS_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * 1. EL2 Qualcomm Kernel Protection (KP / QRKS: 0x02001901..0x02001909)
 * ============================================================================ */
#define HYP_VA_KP_KERNEL_PA         0x00249850ULL /* uint64_t g_kp_kernel_pa */
#define HYP_VA_KP_LOCKED            0x00249870ULL /* uint8_t  g_kp_locked (1 = locked) */

typedef struct {
    uint64_t kernel_pa;     /* Physical base of HLOS kernel image (0x02001901) */
    uint64_t kernel_size;
    uint64_t flags;
} hyp_kp_init_args_t;

typedef struct {
    uint64_t status;        /* 0 on success, -1 if g_kp_locked == 1 */
    uint64_t aux;
} hyp_kp_out_t;

/* ============================================================================
 * 2. EL2 Gunyah Vendor Hyp & L1 Intercepts (0x860000xx, 0x02000609, 2403/2404)
 * ============================================================================ */
#define GUNYAH_VENDOR_HYP_UUID_0    0xcd8fd5c1U
#define GUNYAH_VENDOR_HYP_UUID_1    0xdb5f53a4U
#define GUNYAH_VENDOR_HYP_UUID_2    0x36ce6592U
#define GUNYAH_VENDOR_HYP_UUID_3    0x145f3d67U
#define GUNYAH_VENDOR_HYP_API_REV   0x5100000000008001ULL

/* ============================================================================
 * 3. EL3 TrustZone Platform Globals (tz.img Observed VAs)
 * ============================================================================ */
#define TZ_VA_DCVS_HIGH_THRESH      0x157e05b4ULL /* uint32_t g_dcvs_hi[5] = {10000...} */
#define TZ_VA_DCVS_LOW_THRESH       0x157e05c8ULL /* uint32_t g_dcvs_lo[5] = {5000...}  */
#define TZ_VA_DCVS_STATE_WORDS      0x157e05dcULL /* uint32_t g_dcvs_state[4]           */
#define TZ_VA_LMH_MODE_FLAG         0x157e4fd4ULL /* uint32_t g_lmh_mode_flag           */
#define TZ_VA_LMH_HW_REG            0x16400e2cULL /* MMIO: LMH hardware config register */
#define TZ_VA_LMH_FUSE_LOCK         0x221c20ccULL /* MMIO: bit 12 locks LMH SMC         */

typedef struct {
    uint32_t high_thresh[5]; /* Initialized to 10000 by 0x02000d07 @ 0x156bf860 */
    uint32_t low_thresh[5];  /* Initialized to  5000 by 0x02000d07 @ 0x156bf860 */
    uint32_t state[4];       /* Zeroed by 0x02000d07 */
} tz_dcvs_cfg_t;

typedef struct {
    uint32_t cmd_id;         /* QSEEOS command (Owner 0x32, e.g. 0x0101..0x0605) */
    uint64_t req_buf_pa;     /* Physical address of QSEE request buffer (RW) */
    uint64_t req_buf_len;    /* Byte length of request buffer */
    uint64_t resp_buf_pa;    /* Optional physical address of response buffer */
    uint64_t resp_buf_len;
} tz_qseeos_msg_t;

/* ============================================================================
 * 4. Observed Internal Helper Prototypes (CD_BTIMM.BIN & tz.img)
 * ============================================================================ */
/* CD_BTIMM.BIN */
/* 0x0004f840 */ uint64_t gunyah_smc_boot_info_paddr(void);
/* 0x0005ca2c */ int64_t  gunyah_psci_set_suspend_mode(uint32_t mode);
/* 0x0008c450 */ int32_t  hyp_smcinvoke_get_client_env(void **out_env);
/* 0x000c396c */ int64_t  kp_set_kernel_pa_smc(uint64_t kernel_pa, uint64_t a1, uint64_t a2, hyp_kp_out_t *out);
/* 0x000c3c9c */ void     kp_init_qrks_client_smc(void);
/* 0x000c41b4 */ void     kp_protect_kernel_sections_smc(void);
/* 0x000c5340 */ int32_t  kp_alloc_el2_report_region(void);

/* tz.img */
/* 0x1565f5fc */ void     tz_diag_log(uint32_t level, uint64_t fmt_va, ...);
/* 0x156bf860 */ uint64_t tz_dcvs_reset_thresholds_smc(void);
/* 0x156d1e18 */ uint64_t tz_qupv3_check_perms_smc(int32_t qup_id);
/* 0x156ef164 */ uint64_t tz_lmh_set_profile_smc(uint32_t profile);
/* 0x156fc064 */ int32_t  tz_rpmb_check_erase_policy(void);
/* 0x1572f63c */ void     tz_qseeos_rpmb_erase_smc(int64_t *out_status);

#ifdef __cplusplus
}
#endif

#endif /* NP05J_EL2_EL3_EXT_STRUCTS_H_ */
