/*
 * np05j_hyp_core_structs.h
 *
 * Reconstructed EL2 QHEE HYP Data Structures, Error Codes, Globals & Function Prototypes
 * for nubia REDMAGIC Astra (NP05J / Qualcomm SM8750P / Sun / Pakala).
 *
 * Provenance (Observed, Read-Only):
 *   - CD_BTIMM.BIN (2,097,152 B, base VA 0x0401e8, SHA-256: 52204253a6eba99da86705dec3471e49930b9bfd07b3c130e18b3e53ebe276ee)
 *   - Decompiled with Ghidra 12.2 (DecompInterface) across 24 root SMCs + 66 multi-hop callees.
 *
 * Scope: Strictly Defensive / OS-UEFI ABI Interoperability Documentation.
 */

#ifndef NP05J_HYP_CORE_STRUCTS_H_
#define NP05J_HYP_CORE_STRUCTS_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * 1. Observed Global Symbol Addresses in CD_BTIMM.BIN (ELF VA, base 0x0401e8)
 * ============================================================================ */
#define HYP_VA_STACK_CANARY         0x002040f0ULL /* uint64_t g_stack_canary */
#define HYP_VA_AC_PRIMARY_RULES     0x0020e880ULL /* 127 primary rules (62 allow_hlos==1) */
#define HYP_VA_AC_SHM_RULES         0x00211648ULL /* 20 SHM create rules (12 allow_hlos==1) */
#define HYP_VA_SMC_DISPATCH_TABLE   0x00213000ULL /* 47-entry hyp_smc_entry_t[] */
#define HYP_VA_PIL_SUBSYS_TABLE     0x00249a80ULL /* hyp_pil_subsys_t *g_pil_subsys_table[0x35] */
#define HYP_VA_PIL_SUBSYS_LOCKS     0x00249c80ULL /* hyp_mutex_t g_pil_subsys_locks[0x35] (stride 0x80) */
#define HYP_VA_CAMERA_SS_OPS        0x0024b708ULL /* const hyp_camera_ss_ops_t *g_camera_ss_ops */
#define HYP_VA_HYP_ASSIGN_LOCK      0x0025c700ULL /* atomic lock acquired by Gunyah L1 for 0x02000c16 */

/* ============================================================================
 * 2. Observed Return / Error Codes
 * ============================================================================ */
typedef enum {
    HYP_SMC_OK                   = 0,
    HYP_SMC_INTERRUPTED          = 1,
    HYP_SMC_ERR_EPERM            = -1,
    HYP_SMC_ERR_EINVAL           = -2,
    HYP_SMC_ERR_ENOTSUP          = -3,
    HYP_SMC_ERR_EACCES           = -4,
    HYP_SMC_ERR_RETRY_TZ         = -12, /* 0xfffffff4: retry hyp_make_smc loop */
    HYP_SMC_ERR_FALLBACK_EL3     = -14, /* 0xfffffffffffffff2: 0x02000601 fallback to tz.img */
    HYP_SMC_ERR_NULL_OUTBUF      = -18, /* 0xffffffee: NULL output register pointer */
} hyp_smc_status_t;

typedef enum {
    HYP_AC_ERR_OK                = 0x00000000U,
    HYP_AC_ERR_SPARE_NONZERO     = 0x10000012U, /* Observed in ACAssign @ 0x000b4e68 */
    HYP_CAM_ERR_GENERIC          = 0x80000001U, /* Observed in CameraSS_* @ 0x000cb880..0x000cb97c */
} hyp_ac_status_t;

typedef enum {
    HYP_PIL_OK                   = 0x00000000U,
    HYP_PIL_ERR_MEM_AREA_PARAM   = 0x00300019U, /* Observed @ 0x000c8ec4 (pas_id >= 0x35 or wrap) */
    HYP_PIL_ERR_UNLOCK_PARAM     = 0x0030001AU, /* Observed @ 0x000c90f0 (pas_id >= 0x35) */
    HYP_PIL_ERR_NOT_SUPPORTED    = 0x00300040U, /* Observed @ 0x000c8ba4 (pil_is_supported) */
    HYP_PIL_ERR_MEM_AREA_FAIL    = 0x0030006AU, /* Observed @ 0x000c8ec4 */
    HYP_PIL_ERR_UNLOCK_FAIL      = 0x0030006BU, /* Observed @ 0x000c90f0 */
} hyp_pil_status_t;

/* ============================================================================
 * 3. Access Control: HYP_ASSIGN (0x02000c16) & SHM Bridge (0x02000c1c..0c1f)
 * ============================================================================ */
#define HYP_VMID_HLOS               3U
#define HYP_VMID_CP_TOUCH           4U
#define HYP_VMID_MSS_MSA            15U
#define HYP_VMID_CDSP               30U /* 0x1E */

#define HYP_PERM_EXEC               (1U << 0)
#define HYP_PERM_WRITE              (1U << 1)
#define HYP_PERM_READ               (1U << 2)
#define HYP_PERM_RW                 (HYP_PERM_READ | HYP_PERM_WRITE)

typedef struct {
    uint64_t ipa_addr;      /* 4 KiB aligned DDR physical address (>= 0x80000000) */
    uint64_t ipa_size;      /* 4 KiB aligned byte size (> 0) */
} hyp_ipa_range_t;

typedef struct {
    uint32_t vmid;          /* Destination VMID (must be sorted strictly ascending) */
    uint32_t perm;          /* HYP_PERM_* bitmask */
    uint64_t ctx;           /* Optional context pointer (0 for standard HLOS) */
    uint32_t ctx_size;      /* Size of ctx in bytes */
    uint32_t reserved;
} hyp_vm_perm_t;

typedef struct {
    uint64_t pfn_and_ns_perm;   /* [63:12] PFN / addr, low bits = NS perm */
    uint64_t ipfn_and_s_perm;   /* [63:12] size/pages, low bits = S perm */
    uint64_t size_and_flags;    /* byte size & SHM bridge flags */
    uint64_t ns_vmids;          /* packed NS destination VMIDs (up to 4 x 16-bit) */
} hyp_shm_bridge_create_args_t;

typedef struct {
    uint64_t ret0;          /* API status or SHM bridge handle */
    uint64_t ret1;
    uint64_t ret2;
} hyp_smc_out3_t;

/* ============================================================================
 * 4. PIL / PAS Subsystem Table (0x02000201..0x0200021c)
 * ============================================================================ */
#define HYP_PIL_MAX_SUBSYS          0x35U /* Observed bound: pas_id < 0x35 (53 entries) */
#define HYP_PIL_MUTEX_STRIDE        0x80U /* Observed lock array stride @ 0x249c80 */

typedef struct {
    uint8_t opaque[HYP_PIL_MUTEX_STRIDE];
} hyp_pil_mutex_t;

typedef struct hyp_pil_subsys {
    uint8_t opaque[0x100];  /* Per-subsystem PIL descriptor pointed to by g_pil_subsys_table[pas_id] */
} hyp_pil_subsys_t;

/* ============================================================================
 * 5. CameraSS Secure Subsystem Vtable (0x02001801..0x0200180a, @ 0x0024b708)
 * ============================================================================ */
typedef struct hyp_camera_ss_ops {
    int      (*pre_phy_protect)(uint32_t phy_id);                           /* +0x00 */
    int      (*post_phy_protect)(uint32_t phy_id, int tz_ret);              /* +0x08 */
    uint64_t (*security_status)(uint32_t *out_status);                      /* +0x10 (0x02001801) */
    uint64_t (*reg_read)(uint32_t reg_id, uint32_t *out_val);               /* +0x18 (0x02001802) */
    uint64_t (*reg_write)(uint32_t reg_id, uint32_t val);                   /* +0x20 (0x02001803) */
    uint64_t (*reset_hw_block)(uint32_t block_id);                          /* +0x28 (0x02001805) */
} hyp_camera_ss_ops_t;

/* ============================================================================
 * 6. SMMUSecureModeSwitch Device ID (0x02000c18 -> 0x000a4e8c)
 * ============================================================================ */
#define TZ_DEVICE_CPP               0x1AU /* Observed: only supported device in SMMUSecureModeSwitch */

/* ============================================================================
 * 7. Observed Internal HYP Helper Prototypes (CD_BTIMM.BIN)
 * ============================================================================ */
/* 0x0008a54c */ void     hyp_log_printf(uint32_t level, uint64_t fmt_va, ...);
/* 0x0008b890 */ int32_t  hyp_make_smc(uint32_t smc_id, uint32_t param_id, int32_t vmid,
                                       int32_t nargs_flag, int32_t flags, ...);
/* 0x000cdd38 */ void     hyp_mutex_lock(hyp_pil_mutex_t *lock);
/* 0x000cdd58 */ void     hyp_mutex_unlock(hyp_pil_mutex_t *lock);
/* 0x000bf4f8 */ uint64_t ACIsShmBridgeEnabled(void);
/* 0x000b5ab8 */ uint64_t ACCreateSHMBridge(uint64_t *pfn_ns, uint64_t ipfn_s, uint64_t sz_flags,
                                            uint64_t ns_vmids, uint32_t caller_vmid,
                                            uint64_t *out_handle, uint32_t extra);
/* 0x000b5fec */ uint32_t ACDeleteSHMBridge(uint32_t handle, int32_t caller_vmid);
/* 0x000c8ba4 */ uint32_t pil_is_supported(uint32_t pas_id);
/* 0x000c8ec4 */ int32_t  pil_mem_area_api_ns(uint32_t pas_id, uint64_t start_pa, uint64_t size);
/* 0x000c90f0 */ int32_t  pil_unlock_area_api_ns(uint32_t pas_id);
/* 0x000c93d8 */ int32_t  pil_resume_image_api_ns(uint32_t pas_id);
/* 0x000c94f0 */ int32_t  pil_init_image_api_ns(uint32_t pas_id, uint64_t mdt_pa);
/* 0x000c970c */ int32_t  pil_auth_reset_api_ns(uint32_t pas_id);

#ifdef __cplusplus
}
#endif

#endif /* NP05J_HYP_CORE_STRUCTS_H_ */
