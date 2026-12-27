#ifndef EMU_CONFIG_H
#define EMU_CONFIG_H

/* Shared physical addresses (QEMU -M virt -m 3G maps RAM at 0x40000000..0xFFFFFFFF) */
#define EMU_EL2_BASE             0x40400000ULL
#define EMU_CFG_ADDR             0x40500000ULL
#define EMU_STACK_TOP            0x405F0000ULL
#define EMU_S2_POOL_BASE         0x40600000ULL
#define EMU_S2_POOL_SIZE         0x00200000ULL
#define EMU_PROBE_REPORT_ADDR    0xA7500000ULL
#define EMU_PROBE_SCRATCH_ADDR   0xA7500100ULL
#define EMU_CDSP_DIAG_OUT_ADDR   0xA7500400ULL
#define EMU_HYP_TEL_OUT_ADDR     0xA7500500ULL
#define EMU_HOST_META_ADDR       0xA7500580ULL
#define EMU_DXE_EFI_ADDR         0xA7200000ULL
#define EMU_RM_DXE_EFI_ADDR      0xA7280000ULL
#define EMU_DXE_IMAGE_LOAD_ADDR  0xB9100000ULL
#define EMU_RM_DXE_IMAGE_LOAD_ADDR 0xB9180000ULL
#define EMU_DXE_PAGE_POOL_BASE   0xB9200000ULL
#define EMU_DXE_STACK_TOP        0xA764D000ULL
#define EMU_ACPI_EFI_ADDR        0xA7300000ULL
#define EMU_PMIC_EFI_ADDR        0xA7340000ULL
#define EMU_DSDT_ADDR            0xA7380000ULL

/* x2 is the fixture number only in real-DXE scenarios. Zero is legacy. */
#define TEST_V29              1U
#define TEST_USB_FIRST        2U
#define TEST_MISSING94        3U
#define TEST_ZERO_VALID       4U
#define TEST_BAD_COUNT        5U
#define TEST_BAD_VERSION      6U
#define TEST_MISSING480       7U
#define TEST_BAD_SIZE         8U
#define TEST_STALE            9U
#define TEST_QMP             10U
#define TEST_NPA             11U
#define TEST_PIL_DTB         12U
#define TEST_PIL_FW          13U
#define TEST_ADSP            14U
#define TEST_ROLLBACK        15U
#define TEST_IMEM            16U

#define EMU_UART0_BASE           0x09000000ULL

/* SM8750 NP05J hardware & BootShim handoff addresses */
#define NP05J_HYP_TELEMETRY_ADDR 0x819F5F80ULL
#define NP05J_HYP_MAGIC          0x4D505948U /* "HYPM" */

#define NP05J_FDT_MAILBOX_ADDR   0x819F5FC0ULL
#define NP05J_NFDT_MAGIC         0x5444464EU /* "NFDT" */
#define NP05J_NFDT_VERSION       1U

#define NP05J_XBL_DT_ADDR        0x81A00000ULL
#define NP05J_UCSI_OPM_ADDR      0x819FC000ULL

#define NP05J_SMEM_BASE          0x81D00000ULL
#define NP05J_SMEM_SIZE          0x00200000ULL
#define NP05J_SMEM_TOC_ADDR      0x81EFF000ULL
#define NP05J_SMEM_PART_05_OFF   0x00020000U
#define NP05J_SMEM_PART_05_SIZE  0x00020000U

#define NP05J_GLOBAL_SYNC_ADDR   0x82600000ULL
#define NP05J_GLOBAL_SYNC_SIZE   0x00100000ULL

#define NP05J_FD_BASE            0xA7100000ULL
#define NP05J_FD_SIZE            0x00300000ULL

#define NP05J_MMU_PT_BASE        0xA7602000ULL
#define NP05J_DXE_HEAP_BASE      0xB90C0000ULL
#define NP05J_FB_BASE            0xFC800000ULL
#define NP05J_FB_SIZE            0x02B00000ULL

/* SM8750 SoC MMIO Subsystems */
#define NP05J_IPCC_BASE          0x00406000ULL
#define NP05J_IPCC_SIZE          0x00001000ULL
#define NP05J_SMMU_GFX_BASE      0x03DA0000ULL
#define NP05J_SMMU_GFX_SIZE      0x00020000ULL
#define NP05J_QMP_PHY_BASE       0x088E8000ULL
#define NP05J_QMP_PHY_SIZE       0x00005000ULL
#define NP05J_DWC3_BASE          0x0A600000ULL
#define NP05J_DWC3_SIZE          0x00200000ULL
#define NP05J_MDSS_DP_BASE       0x0AF54000ULL
#define NP05J_MDSS_DP_SIZE       0x00004000ULL
#define NP05J_AOSS_QMP_BASE      0x0C300000ULL
#define NP05J_AOSS_QMP_SIZE      0x00000400ULL
#define NP05J_TLMM_BASE          0x0F100000ULL
#define NP05J_TLMM_SIZE          0x00102000ULL
#define NP05J_IMEM_BASE          0x14680000ULL
#define NP05J_IMEM_SIZE          0x00040000ULL
#define NP05J_IMEM_PIL_BASE      0x1468094CULL
#define NP05J_SMMU_APP_BASE      0x15000000ULL
#define NP05J_SMMU_APP_SIZE      0x00080000ULL
#define NP05J_GICD_BASE          0x16000000ULL
#define NP05J_GICD_SIZE          0x00010000ULL
#define NP05J_GICR_BASE          0x16080000ULL
#define NP05J_GICR_SIZE          0x00200000ULL
#define NP05J_GICR_STRIDE        0x00040000ULL /* SM8750 GICv4/v3 256 KiB redistributor stride */
#define NP05J_APSS_QTMR_BASE     0x16802000ULL
#define NP05J_APSS_QTMR_SIZE     0x00001000ULL
#define NP05J_MPM_PS_HOLD_BASE   0x0C264000ULL
#define NP05J_MPM_PS_HOLD_SIZE   0x00001000ULL
#define NP05J_XPU_AOSS_BASE      0x0C330000ULL
#define NP05J_XPU_AOSS_SIZE      0x00020000ULL
#define NP05J_XPU_CPUSS_BASE     0x17850000ULL
#define NP05J_XPU_CPUSS_SIZE     0x00001000ULL

#define EMU_CFG_MAGIC            0x454D5531U /* "EMU1" */
#define PROBE_REPORT_MAGIC       0x50524231U /* "PRB1" */
#define S2_ENFORCE_MAGIC         0x53324531U /* "S2E1" */
#define HOST_META_MAGIC          0x484D5431U /* "HMT1" */

/* Emulation modes */
#define MODE_PROBE_NORMAL          0U
#define MODE_PROBE_HYP_FAIL        1U
#define MODE_PROBE_HYP_INTERRUPTED 2U
#define MODE_PROBE_EL2_DIRECT      3U
#define MODE_PROBE_BAD_DTB         4U
#define MODE_REAL_UEFI_FD          5U
#define MODE_S2_ENFORCE            6U
#define MODE_REAL_DXE_OK           7U
#define MODE_REAL_DXE_HYP_FAIL_REC 8U
#define MODE_REAL_DXE_BOTH_FAIL    9U
#define MODE_REAL_GUNYAH_CHAIN     10U
#define MODE_QHYP_HYP_MM           11U

/* Np05jUsbCTypeCDxe.c Step 0 decisions */
#define DXE_DECISION_SKIP_DUPLICATE  1U
#define DXE_DECISION_FALLBACK_CALLED 2U

/* Hypercall immediates */
#define EMU_PROBE_DONE_IMM       0x55AAU
#define EMU_FAULT_QUERY_IMM      0x55ABU

#ifndef __ASSEMBLER__
#include <stdint.h>

struct __attribute__((packed)) emu_config {
    uint32_t magic;
    uint32_t mode;
    uint64_t load_addr;
    uint64_t dtb_addr;
    uint64_t x2_init;
    uint64_t x3_init;
    uint32_t enable_el1_mmu_cache;
    uint32_t expected_fd_crc32;
    uint32_t expected_fd_size;
    uint32_t is_debug_uefi;
    uint64_t fd_base;
    int64_t  smc_fail_x0;
    int64_t  smc_fail_x1;
    uint32_t expect_nfdt_valid;
    uint32_t simulate_dxe_consumer;
    uint64_t reserved;
    uint32_t dxe_efi_size;
    uint32_t rm_dxe_efi_size;
    char     fb_dump_path[128];
};

struct __attribute__((packed)) probe_report {
    uint32_t magic;
    uint32_t current_el;
    uint64_t entry_pc;
    uint64_t x0;
    uint64_t x1;
    uint64_t x2;
    uint64_t x3;
    uint64_t sctlr_el1;
    uint32_t fd_crc32;
    uint32_t dxe_decision;
    int64_t  dxe_fallback_x0;
    int64_t  dxe_fallback_x1;
};

struct __attribute__((packed)) nfdt_mailbox {
    uint32_t magic;
    uint32_t version;
    uint64_t fdt_phys_addr;
    uint32_t fdt_total_size;
    uint32_t boot_current_el;
    uint64_t checksum;
};

struct __attribute__((packed)) hypm_telemetry {
    uint32_t magic;
    uint32_t current_el;
    uint32_t total_entries;
    uint32_t ok_count;
    int64_t  first_err_x0;
    int64_t  first_err_x1;
    int32_t  first_err_idx;
    uint32_t checksum;
};

struct __attribute__((packed)) host_dxe_meta {
    uint32_t magic;
    uint32_t wdt_disarm_cnt;
    uint32_t rm_proto_found;
    uint32_t ebs_fired;
    uint32_t cdok;
    uint32_t cdok_initial;
    uint32_t rollback;
    uint32_t pmic_ok;
};

struct __attribute__((packed)) np05j_cdsp_diag {
    uint32_t magic;
    uint32_t version;
    uint32_t flags;
    uint32_t npa_mask;
    uint32_t hyp_status;
    uint32_t hyp_r0;
    uint32_t hyp_r1;
    uint32_t qmp_status;
    uint32_t pil25_status;
    uint32_t pil12_status;
    uint32_t wait_ms;
    uint32_t smem_item_count;
    uint32_t smem478_w[4];
    uint32_t smem480_w[2];
    uint32_t smem94_magic;
    uint32_t smem94_valid;
    uint32_t smem601_first4;
    uint32_t imem_post0;
};

struct __attribute__((packed)) s2_enforce_report {
    uint32_t magic;
    uint32_t rw_init_ok;
    uint32_t ro_read_ok;
    uint32_t ro_write_dfsc;
    uint64_t ro_write_ipa;
    uint32_t unmap_read_dfsc;
    uint32_t reclaim_rw_ok;
    uint64_t unmap_read_ipa;
    int64_t  legacy_assign_x0;
    int64_t  legacy_assign_x1;
    uint64_t shm_handle;
    int64_t  shm_del_x0;
    int64_t  stub_smc_x0;
    int64_t  hvc_rm_x0;
    uint32_t smmu_strict_blocked;
    uint32_t gfx_gdsc_fault_cnt;
    uint32_t gfx_gdsc_dfsc;
    uint32_t reserved;
};
#endif

#endif /* EMU_CONFIG_H */
