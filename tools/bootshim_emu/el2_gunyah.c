#include "emu_config.h"

extern void el2_drop_to_el1(
    uint64_t entry,
    uint64_t x0,
    uint64_t x1,
    uint64_t x2,
    uint64_t x3,
    uint64_t spsr);

extern void el2_jump_in_el2(
    uint64_t entry,
    uint64_t x0,
    uint64_t x1,
    uint64_t x2,
    uint64_t x3);

extern void qemu_semihost_exit(uint64_t code) __attribute__((noreturn));
extern uint64_t qemu_semihost_call(uint64_t op, uint64_t arg);

#ifdef QHYP_HYP_MM_HOOK
extern uint64_t qhyp_emu_build_stage2(uint64_t parange, uint64_t *vtcr_out);
extern int qhyp_emu_on_lower_abort(uint64_t esr, uint64_t far, uint64_t ipa, uint64_t *elr, uint64_t *spsr);
extern int qhyp_emu_handle_smc64(uint64_t x[30], uint64_t *elr, uint64_t *spsr);
extern void qhyp_emu_probe_done(void) __attribute__((noreturn));
#endif

struct trap_frame {
    uint64_t x[30];
    uint64_t lr;
    uint64_t elr;
    uint64_t spsr;
    uint64_t esr;
    uint64_t far;
    uint64_t hpfar;
};

/* ---------- PL011 UART0 Helpers ---------- */
static void uart_putc(char c) {
    volatile uint32_t *dr = (volatile uint32_t *)(uintptr_t)(EMU_UART0_BASE + 0x00U);
    volatile uint32_t *fr = (volatile uint32_t *)(uintptr_t)(EMU_UART0_BASE + 0x18U);
    if (c == '\n') {
        while (*fr & (1U << 5)) {}
        *dr = '\r';
    }
    while (*fr & (1U << 5)) {}
    *dr = (uint32_t)(uint8_t)c;
}

static void uart_puts(const char *s) {
    while (*s) {
        uart_putc(*s++);
    }
}

static void uart_hex64(uint64_t v) {
    static const char hex[] = "0123456789abcdef";
    uart_puts("0x");
    int started = 0;
    for (int sh = 60; sh >= 0; sh -= 4) {
        uint32_t d = (uint32_t)((v >> sh) & 0xFU);
        if (d || started || sh == 0) {
            uart_putc(hex[d]);
            started = 1;
        }
    }
}

static void uart_dec(uint64_t v) {
    char buf[24];
    int n = 0;
    if (v == 0) {
        uart_putc('0');
        return;
    }
    while (v > 0) {
        buf[n++] = (char)('0' + (v % 10ULL));
        v /= 10ULL;
    }
    while (n > 0) {
        uart_putc(buf[--n]);
    }
}

static void uart_sdec(int64_t v) {
    if (v < 0) {
        uart_putc('-');
        uart_dec((uint64_t)(-(v + 1)) + 1ULL);
    } else {
        uart_dec((uint64_t)v);
    }
}

/* ---------- Memory & Cache Utilities ---------- */
static void memzero64(void *dst, uint64_t bytes) {
    volatile uint64_t *p = (volatile uint64_t *)dst;
    for (uint64_t i = 0; i < (bytes / 8ULL); i++) {
        p[i] = 0ULL;
    }
}

static uint64_t cstrlen(const volatile char *s, uint64_t max_len) {
    uint64_t n = 0;
    while (n < max_len && s[n] != '\0') {
        n++;
    }
    return n;
}

static void invalidate_poc(uint64_t addr, uint64_t len) {
    for (uint64_t off = 0; off < len; off += 64ULL) {
        uint64_t a = (addr + off) & ~63ULL;
        asm volatile("dc civac, %0" :: "r"(a) : "memory");
    }
    asm volatile("dsb sy; isb" ::: "memory");
}

static void clean_poc(uint64_t addr, uint64_t len) {
    for (uint64_t off = 0; off < len; off += 64ULL) {
        uint64_t a = (addr + off) & ~63ULL;
        asm volatile("dc cvac, %0" :: "r"(a) : "memory");
    }
    asm volatile("dsb sy; isb" ::: "memory");
}

static void dump_framebuffer_if_configured(uint32_t cur_y) {
    const volatile struct emu_config *cfg =
        (const volatile struct emu_config *)(uintptr_t)EMU_CFG_ADDR;
    if (cfg->fb_dump_path[0] == '\0' || cur_y == 0U) {
        return;
    }
    char path[128];
    uint64_t plen = cstrlen(cfg->fb_dump_path, sizeof(path) - 1U);
    for (uint64_t i = 0; i < plen; i++) {
        path[i] = cfg->fb_dump_path[i];
    }
    path[plen] = '\0';

    uint32_t rows = (cur_y + 2U) * 24U;
    if (rows > 1504U) {
        rows = 1504U;
    }
    uint64_t bytes = (uint64_t)rows * 2400ULL * 4ULL;

    uint64_t oargs[3] = { (uint64_t)(uintptr_t)path, 5ULL /* "wb" */, plen };
    int64_t fd = (int64_t)qemu_semihost_call(0x01ULL, (uint64_t)(uintptr_t)oargs);
    if (fd <= 0) {
        return;
    }
    uint64_t wargs[3] = { (uint64_t)fd, NP05J_FB_BASE, bytes };
    (void)qemu_semihost_call(0x05ULL, (uint64_t)(uintptr_t)wargs);
    uint64_t cargs[1] = { (uint64_t)fd };
    (void)qemu_semihost_call(0x02ULL, (uint64_t)(uintptr_t)cargs);
}

/* ---------- Stage-2 Page Table Allocator & Live Mutator ---------- */
static uint64_t g_s2_pool_next = EMU_S2_POOL_BASE;
static uint64_t *g_s2_l1 = (uint64_t *)0;

static uint64_t *s2_alloc_page(void) {
    if (g_s2_pool_next + 0x1000ULL > EMU_S2_POOL_BASE + EMU_S2_POOL_SIZE) {
        uart_puts("[EL2_FATAL] Stage-2 page pool exhausted\n");
        qemu_semihost_exit(2);
    }
    uint64_t *p = (uint64_t *)(uintptr_t)g_s2_pool_next;
    g_s2_pool_next += 0x1000ULL;
    memzero64(p, 0x1000ULL);
    return p;
}

static uint64_t *s2_get_or_alloc_table(uint64_t *parent, uint64_t idx) {
    uint64_t ent = parent[idx];
    if ((ent & 3ULL) == 3ULL) {
        return (uint64_t *)(uintptr_t)(ent & 0x0000FFFFFFFFF000ULL);
    }
    uint64_t *tbl = s2_alloc_page();
    parent[idx] = ((uint64_t)(uintptr_t)tbl & 0x0000FFFFFFFFF000ULL) | 0x3ULL;
    return tbl;
}

static uint64_t *s2_split_l2_to_l3(uint64_t *l2, uint64_t l2_idx) {
    uint64_t ent = l2[l2_idx];
    if ((ent & 3ULL) == 3ULL) {
        return (uint64_t *)(uintptr_t)(ent & 0x0000FFFFFFFFF000ULL);
    }
    uint64_t *l3 = s2_alloc_page();
    if ((ent & 3ULL) == 1ULL) {
        uint64_t base_pa = ent & 0x0000FFFFFFE00000ULL;
        uint64_t upper_attrs = ent & 0xFFF0000000000000ULL;
        uint64_t lower_attrs = ent & 0x0000000000000FFCULL;
        for (uint64_t j = 0; j < 512ULL; j++) {
            l3[j] = (base_pa + (j << 12)) | upper_attrs | lower_attrs | 0x3ULL;
        }
    }
    l2[l2_idx] = ((uint64_t)(uintptr_t)l3 & 0x0000FFFFFFFFF000ULL) | 0x3ULL;
    return l3;
}

static void s2_map_range(uint64_t *l1, uint64_t ipa, uint64_t size, uint64_t mem_attr) {
    uint64_t end = ipa + size;
    while (ipa < end) {
        uint64_t rem = end - ipa;
        uint64_t l1_idx = (ipa >> 30) & 0x1FFULL;
        uint64_t l2_idx = (ipa >> 21) & 0x1FFULL;
        uint64_t l3_idx = (ipa >> 12) & 0x1FFULL;
        uint64_t *l2 = s2_get_or_alloc_table(l1, l1_idx);

        if ((ipa & 0x1FFFFFULL) == 0ULL && rem >= 0x200000ULL && (l2[l2_idx] & 3ULL) == 0ULL) {
            uint64_t desc = (ipa & 0x0000FFFFFFE00000ULL) |
                            (1ULL << 10) |          /* AF */
                            (3ULL << 8)  |          /* Inner Shareable */
                            (3ULL << 6)  |          /* S2AP = RW */
                            ((mem_attr & 0xFULL) << 2) |
                            0x1ULL;                 /* Block */
            l2[l2_idx] = desc;
            ipa += 0x200000ULL;
        } else {
            uint64_t *l3 = s2_split_l2_to_l3(l2, l2_idx);
            uint64_t desc = (ipa & 0x0000FFFFFFFFF000ULL) |
                            (1ULL << 10) |          /* AF */
                            (3ULL << 8)  |          /* Inner Shareable */
                            (3ULL << 6)  |          /* S2AP = RW */
                            ((mem_attr & 0xFULL) << 2) |
                            0x3ULL;                 /* Page */
            l3[l3_idx] = desc;
            ipa += 0x1000ULL;
        }
    }
}

static void s2_update_hlos_mapping(uint64_t pa, uint64_t size, int mapped, uint32_t hlos_perm) {
    if (g_s2_l1 == (uint64_t *)0) {
        return;
    }
    uint64_t s2ap = 0ULL;
    if ((hlos_perm & 6U) == 6U) s2ap = 3ULL;       /* RW */
    else if ((hlos_perm & 6U) == 4U) s2ap = 1ULL;  /* RO */
    else if ((hlos_perm & 6U) == 2U) s2ap = 2ULL;  /* WO */
    uint64_t xn = ((hlos_perm & 1U) == 0U) ? (1ULL << 54) : 0ULL;

    for (uint64_t off = 0; off < size; off += 0x1000ULL) {
        uint64_t cur = pa + off;
        uint64_t l1_idx = (cur >> 30) & 0x1FFULL;
        uint64_t l2_idx = (cur >> 21) & 0x1FFULL;
        uint64_t l3_idx = (cur >> 12) & 0x1FFULL;
        uint64_t *l2 = s2_get_or_alloc_table(g_s2_l1, l1_idx);
        uint64_t *l3 = s2_split_l2_to_l3(l2, l2_idx);
        if (!mapped || s2ap == 0ULL) {
            l3[l3_idx] = 0ULL;
        } else {
            l3[l3_idx] = (cur & 0x0000FFFFFFFFF000ULL) |
                         xn |
                         (1ULL << 10) |
                         (3ULL << 8)  |
                         (s2ap << 6)  |
                         (0xFULL << 2) |
                         0x3ULL;
        }
    }
    asm volatile("dsb sy; tlbi vmalls12e1; dsb sy; isb" ::: "memory");
}

static uint64_t s2_init_sm8750_map(void) {
    g_s2_pool_next = EMU_S2_POOL_BASE;
    uint64_t *l1 = s2_alloc_page();
    g_s2_l1 = l1;

    s2_map_range(l1, 0x81960000ULL, 0x000A0000ULL, 0xFULL); /* RSRV0, FDT_MAILBOX, PLD_PEP, USB_UCSI_OPM */
    s2_map_range(l1, 0x81A00000ULL, 0x00040000ULL, 0xFULL); /* XBL_DT */
    s2_map_range(l1, 0x81C00000ULL, 0x000A0000ULL, 0xFULL); /* AOP */
    s2_map_range(l1, 0x81CE4000ULL, 0x00010000ULL, 0xFULL); /* UEFI_Log */
    s2_map_range(l1, 0x81D00000ULL, 0x00200000ULL, 0xFULL); /* SMEM */
    s2_map_range(l1, 0x82600000ULL, 0x00100000ULL, 0xFULL); /* Global_SYNC */
    s2_map_range(l1, 0x89D80000ULL, 0x01C80000ULL, 0xFULL); /* HLOS Window #11 */
    s2_map_range(l1, 0x9B080000ULL, 0x0B100000ULL, 0xFULL); /* PIL_Reserved + Window #12 + Demura */
    s2_map_range(l1, 0xA7000000ULL, 0x2DE23000ULL, 0xFULL); /* FD, Kernel, XBL_Ramdump, DBI_Dump, DXE_Heap */
    s2_map_range(l1, 0xE4A00000ULL, 0x00200000ULL, 0xFULL); /* Ramoops */
    s2_map_range(l1, 0xFC800000ULL, 0x02B00000ULL, 0xFULL); /* Display_Reserved FrameBuffer */

    return (uint64_t)(uintptr_t)l1;
}

static void init_el1_stage1_identity(uint64_t ps, uint64_t load) {
    /* Never initialize the emulator page table over an incoming image. */
    uint64_t base = NP05J_MMU_PT_BASE;
    if (load < base + 4096 && load + 0x400 + NP05J_FD_SIZE > base)
        base = 0xA7800000ULL;
    uint64_t *pt = (uint64_t *)(uintptr_t)base;
    memzero64(pt, 0x1000ULL);
    pt[0] = 0x00000000ULL | (1ULL << 54) | (1ULL << 53) | (1ULL << 10) | (1ULL << 2) | 1ULL;
    pt[1] = 0x40000000ULL | (1ULL << 10) | (3ULL << 8) | 1ULL;
    pt[2] = 0x80000000ULL | (1ULL << 10) | (3ULL << 8) | 1ULL;
    pt[3] = 0xC0000000ULL | (1ULL << 10) | (3ULL << 8) | 1ULL;

    clean_poc((uint64_t)(uintptr_t)pt, 64ULL);

    uint64_t mair = 0x00000000000000FFULL;
    uint64_t tcr  = 25ULL | (1ULL << 8) | (1ULL << 10) | (3ULL << 12) | (1ULL << 23) | ((ps & 0x7ULL) << 32);
    uint64_t sctlr = 0x30D00800ULL | (1ULL << 12) | (1ULL << 2) | (1ULL << 0);

    asm volatile("msr mair_el1, %0" :: "r"(mair));
    asm volatile("msr tcr_el1, %0"  :: "r"(tcr));
    asm volatile("msr ttbr0_el1, %0" :: "r"(base));
    asm volatile("msr ttbr1_el1, xzr");
    asm volatile("isb");
    asm volatile("tlbi vmalle1; dsb sy; isb" ::: "memory");
    asm volatile("msr sctlr_el1, %0" :: "r"(sctlr));
    asm volatile("isb");
}

/* ---------- Hardware Model State ---------- */
static const volatile struct emu_config *g_cfg =
    (const volatile struct emu_config *)(uintptr_t)EMU_CFG_ADDR;

struct s2_region_owner {
    uint64_t ipa;
    uint64_t size;
    uint64_t owner_mask;
    uint8_t  perm[64];
};

#define MAX_S2_REGIONS 16U
static struct s2_region_owner g_s2_regions[MAX_S2_REGIONS];
static uint32_t g_s2_num_regions = 0U;

static uint64_t g_global_sync_owners = (1ULL << 3);
static uint32_t g_smc_count = 0U;
static uint32_t g_hyp_call_num = 0U;
static uint64_t g_shm_handle_seq = 0U;
static uint64_t g_shm_active_mask = 0ULL;

/* Fault counters for MODE_S2_ENFORCE */
static uint32_t g_s2_fault_cnt = 0U;
static uint32_t g_s2_last_dfsc = 0U;
static uint64_t g_s2_last_ipa = 0ULL;
static uint32_t g_s2_last_wnr = 0U;
static uint32_t g_gpu_gdsc_on = 0U;

/* Virtual SMMU_APP (0x15000000): 128 SMRs, 112 CBs */
static uint32_t g_smr[128];
static uint32_t g_s2cr[128];
static uint32_t g_cbar[112];
static uint32_t g_cba2r[112];
static uint32_t g_cb_sctlr[112];
static uint64_t g_cb_ttbr0[112];
static uint64_t g_cb_ttbr1[112];
static uint32_t g_cb_tcr[112];
static uint32_t g_cb_fsr[112];

static uint32_t g_smmu_reads = 0U;
static uint32_t g_smmu_writes = 0U;
static uint32_t g_smmu_hlos_detached = 0U;
static uint32_t g_smmu_strict_blocked = 0U;

/* Virtual AOSS QMP (0x0C300000) + IMEM (0x14680000) + Peripherals */
static uint32_t g_qmp_mem[256];
static uint32_t g_qmp_cdsp_on = 0U;
static uint32_t g_imem_page[1024];
static uint32_t g_dwc3_regs[512];
static uint32_t g_qmp_phy_regs[256];
static uint32_t g_mdss_dp_regs[256];
static uint32_t g_qtmr_regs[16];

static uint32_t g_pil_cdsp_dtb_ok = 0U;
static uint32_t g_pil_cdsp_ok = 0U;
static uint32_t g_pil_adsp_dtb_ok = 0U;
static uint32_t g_pil_adsp_ok = 0U;

/* SM8750 TZ PSCI 1.1 + MPM_PS_HOLD + GICR 256 KiB stride hardware model */
static uint32_t g_mpm_ps_hold = 1U;
static uint32_t g_psci_reset_cnt = 0U;
static uint32_t g_psci_off_cnt = 0U;
static uint32_t g_psci_cpu_off_cnt = 0U;
static uint32_t g_psci_last_action = 0U;
static uint32_t g_gicr_ispendr0[8];
static uint32_t g_gicr_isenabler0[8];

/* Gunyah HVC64 fast-path & Resource Manager MsgQ model state */
static uint32_t g_hvc_identify_cnt = 0U;
static uint32_t g_hvc_msgq_tx_cnt = 0U;
static uint32_t g_hvc_msgq_rx_cnt = 0U;
static uint8_t  g_rm_rx_buf[256];
static uint32_t g_rm_rx_len = 0U;
static uint32_t g_rm_rx_valid = 0U;

static void init_s2_regions(void) {
    static const struct { uint64_t ipa; uint64_t size; } init_list[5] = {
        { NP05J_GLOBAL_SYNC_ADDR, NP05J_GLOBAL_SYNC_SIZE },
        { 0x9EB00000ULL, 0x00080000ULL }, /* CDSP_DTB */
        { 0x9D200000ULL, 0x01900000ULL }, /* CDSP */
        { 0x9ED80000ULL, 0x00080000ULL }, /* ADSP_DTB */
        { 0x9EE00000ULL, 0x03A80000ULL }, /* ADSP */
    };
    g_s2_num_regions = 5U;
    for (uint32_t i = 0; i < MAX_S2_REGIONS; i++) {
        g_s2_regions[i].ipa = 0ULL;
        g_s2_regions[i].size = 0ULL;
        g_s2_regions[i].owner_mask = 0ULL;
        for (int v = 0; v < 64; v++) g_s2_regions[i].perm[v] = 0;
        if (i < 5U) {
            g_s2_regions[i].ipa = init_list[i].ipa;
            g_s2_regions[i].size = init_list[i].size;
            g_s2_regions[i].owner_mask = (1ULL << 3);
            g_s2_regions[i].perm[3] = 6U;
        }
    }
    g_global_sync_owners = (1ULL << 3);
}

static struct s2_region_owner *find_or_create_region(uint64_t ipa, uint64_t size) {
    for (uint32_t i = 0; i < g_s2_num_regions; i++) {
        uint64_t r0 = g_s2_regions[i].ipa;
        uint64_t r1 = r0 + g_s2_regions[i].size;
        if (ipa >= r0 && (ipa + size) <= r1) {
            return &g_s2_regions[i];
        }
    }
    if (g_s2_num_regions < MAX_S2_REGIONS && ipa >= 0x81960000ULL && (ipa + size) <= 0xD4E23000ULL) {
        struct s2_region_owner *reg = &g_s2_regions[g_s2_num_regions++];
        reg->ipa = ipa;
        reg->size = size;
        reg->owner_mask = (1ULL << 3);
        reg->perm[3] = 6U;
        return reg;
    }
    return (struct s2_region_owner *)0;
}

static void init_smem_v12(void) {
    memzero64((void *)(uintptr_t)NP05J_SMEM_BASE, NP05J_SMEM_SIZE);
    volatile uint32_t *toc = (volatile uint32_t *)(uintptr_t)NP05J_SMEM_TOC_ADDR;
    toc[0] = 0x434F5424U; /* "$TOC" */
    toc[1] = 1U;          /* Version */
    toc[2] = 1U;          /* NumEntries */
    /* Entry[0] at +0x20 (8 uint32 words, stride 11 uint32 words = 44B):
     * Offset=0x20000, Size=0x20000, Flags=0, Host0=0, Host1=5, Cacheline=64 */
    toc[8]  = NP05J_SMEM_PART_05_OFF;
    toc[9]  = NP05J_SMEM_PART_05_SIZE;
    toc[10] = 0U;
    toc[11] = ((uint32_t)5U << 16) | 0U;
    toc[12] = 64U;

    volatile uint32_t *phdr = (volatile uint32_t *)(uintptr_t)(NP05J_SMEM_BASE + NP05J_SMEM_PART_05_OFF);
    phdr[0] = 0x54525024U;               /* "$PRT" */
    phdr[1] = ((uint32_t)5U << 16) | 0U; /* Host0=0, Host1=5 */
    phdr[2] = NP05J_SMEM_PART_05_SIZE;
    phdr[3] = 32U;                       /* OffsetFreeUncached */
    phdr[4] = NP05J_SMEM_PART_05_SIZE;   /* OffsetFreeCached */

    clean_poc(NP05J_SMEM_TOC_ADDR, 128ULL);
    clean_poc(NP05J_SMEM_BASE + NP05J_SMEM_PART_05_OFF, 64ULL);
}

static void publish_virtual_cdsp_smem_and_imem(void) {
    /* 1. Publish "cdsp" marker into IMEM @ 0x1468094C */
    g_imem_page[(0x94CU) >> 2] = 0x70736463U; /* "cdsp" */

    /* 2. Populate SMEM partition (0,5) items 478 (16B), 480 (8B), and 94 (16B) */
    uint64_t pbase = NP05J_SMEM_BASE + NP05J_SMEM_PART_05_OFF;
    volatile uint32_t *phdr = (volatile uint32_t *)(uintptr_t)pbase;
    uint32_t cur = 32U;

    struct {
        uint16_t item;
        uint32_t w[10];
        uint32_t sz;
    } items[3] = {
        { 478U, { 0x00000040U, 0x00000040U, 0x00000010U, 0x00000010U }, 16U },
        { 480U, { 0x00010000U, 0x00000007U, 0U, 0U }, 8U },
        { 94U,  { 0x504D5324U, 0x00000001U, 0x00000005U, 0x00010000U }, 16U },
    };

    /* Keep x2=0 for v28 replay. Model a complete SMP2P header and entry
     * for v29, then change only the input named by the test. */
    if (g_cfg->x2_init) {
        items[2].w[3] = 0x00010001U;
        items[2].sz = 40;
        switch (g_cfg->x2_init) {
        case TEST_MISSING94:   items[2].item = 95; break;
        case TEST_ZERO_VALID:  items[2].w[3] = 1; break;
        case TEST_BAD_COUNT:   items[2].w[3] = 0x00020001U; break;
        case TEST_BAD_VERSION: items[1].w[0] = 0x00020000U; break;
        case TEST_MISSING480:  items[1].item = 481; break;
        case TEST_BAD_SIZE:    items[2].sz = 16; break;
        default: break;
        }
    }

    for (int k = 0; k < 3; k++) {
        volatile uint8_t *ep = (volatile uint8_t *)(uintptr_t)(pbase + cur);
        *(volatile uint16_t *)(ep + 0)  = 0xA5A5U;
        *(volatile uint16_t *)(ep + 2)  = items[k].item;
        *(volatile uint32_t *)(ep + 4)  = items[k].sz;
        *(volatile uint16_t *)(ep + 8)  = 0U; /* PaddingData */
        *(volatile uint16_t *)(ep + 10) = 0U; /* PaddingHdr */
        *(volatile uint16_t *)(ep + 12) = 0U; /* Host0 */
        *(volatile uint16_t *)(ep + 14) = 5U; /* Host1 */
        volatile uint32_t *data = (volatile uint32_t *)(ep + 16U);
        for (uint32_t w = 0; w < (items[k].sz / 4U); w++) {
            data[w] = items[k].w[w];
        }
        cur += 16U + items[k].sz;
    }
    phdr[3] = cur; /* OffsetFreeUncached */
    clean_poc(pbase, 256ULL);
}

static void init_smmu_and_peripherals(void) {
    for (uint32_t i = 0; i < 128U; i++) {
        g_smr[i] = 0U;
        g_s2cr[i] = 0U;
    }
    for (uint32_t i = 0; i < 112U; i++) {
        g_cbar[i] = (2U << 16) | 0xFFU; /* S1_TRANS_S2_FAULT, VMID=0xFF */
        g_cba2r[i] = 1U;                /* VA64 */
        g_cb_sctlr[i] = 0U;
        g_cb_ttbr0[i] = 0ULL;
        g_cb_ttbr1[i] = 0ULL;
        g_cb_tcr[i] = 0U;
        g_cb_fsr[i] = 0U;
    }
    /* Real SM8750 boot-handed-off streams */
    static const uint16_t mdp_sids[4] = { 0x800U, 0x801U, 0x802U, 0x804U };
    for (uint32_t i = 0; i < 4U; i++) {
        g_smr[i]  = (1U << 31) | mdp_sids[i];
        g_s2cr[i] = 2U; /* CB 2 */
    }
    g_cbar[2] = (1U << 16) | 3U; /* HLOS VMID 3 */

    g_smr[4]  = (1U << 31) | 0x0060U; /* UFS */
    g_s2cr[4] = 1U;
    g_cbar[1] = (1U << 16) | 3U;

    g_smr[5]  = (1U << 31) | 0x0040U; /* USB0 */
    g_s2cr[5] = 3U;
    g_cbar[3] = (1U << 16) | 3U;

    g_smr[6]  = (1U << 31) | 0x0C00U; /* CDSP nsp_qtb -> Strict_Virtualization */
    g_s2cr[6] = 99U;
    g_cbar[99] = (1U << 16) | 0x1EU;  /* VMID 0x1E */

    g_smmu_reads = 0U;
    g_smmu_writes = 0U;
    g_smmu_hlos_detached = 0U;
    g_smmu_strict_blocked = 0U;

    /* AOSS QMP aop_apps@0x0C300000 */
    for (uint32_t i = 0; i < 256U; i++) g_qmp_mem[i] = 0U;
    g_qmp_mem[0x00U >> 2] = 0x4D41494CU; /* "MAIL" */
    g_qmp_mem[0x04U >> 2] = 1U;          /* Ver = 1 */
    g_qmp_mem[0x0CU >> 2] = 0x0000FFFFU; /* uCoreLink = UP */
    g_qmp_mem[0x14U >> 2] = 0x0000FFFFU; /* uCoreCh   = UP */
    g_qmp_mem[0x34U >> 2] = 0x44U;       /* mCoreMbxSize = 0x44 */
    g_qmp_mem[0x38U >> 2] = 0x3CU;       /* mCoreMbxOffset = 0x3C */
    g_qmp_cdsp_on = 0U;

    for (uint32_t i = 0; i < 1024U; i++) g_imem_page[i] = 0U;
    g_imem_page[0x6DCU >> 2] = 0x53444247U; /* "SDBG" */

    for (uint32_t i = 0; i < 512U; i++) g_dwc3_regs[i] = 0U;
    g_dwc3_regs[0x0120U >> 2] = 0x5533330AU; /* GSNPSID: DWC_usb31 v3.30a */
    g_dwc3_regs[0x0110U >> 2] = (2U << 12);  /* GCTL initial Device */
    for (uint32_t i = 0; i < 256U; i++) {
        g_qmp_phy_regs[i] = 0U;
        g_mdss_dp_regs[i] = 0U;
    }
    for (uint32_t i = 0; i < 16U; i++) g_qtmr_regs[i] = 0U;

    g_pil_cdsp_dtb_ok = 0U;
    g_pil_cdsp_ok = 0U;
    g_pil_adsp_dtb_ok = 0U;
    g_pil_adsp_ok = 0U;
    g_hvc_identify_cnt = 0U;
    g_hvc_msgq_tx_cnt = 0U;
    g_hvc_msgq_rx_cnt = 0U;
    g_rm_rx_len = 0U;
    g_rm_rx_valid = 0U;
    g_gpu_gdsc_on = 0U;
    g_s2_fault_cnt = 0U;
    g_s2_last_dfsc = 0U;
    g_s2_last_ipa = 0ULL;
    g_s2_last_wnr = 0U;
    g_mpm_ps_hold = 1U;
    g_psci_reset_cnt = 0U;
    g_psci_off_cnt = 0U;
    g_psci_cpu_off_cnt = 0U;
    g_psci_last_action = 0U;
    for (uint32_t i = 0; i < 8U; i++) {
        g_gicr_ispendr0[i] = 0U;
        g_gicr_isenabler0[i] = 0U;
    }
}

static int addr_in_hlos_ram(uint64_t p) {
    return (p >= 0x81960000ULL && p < 0xD4E23000ULL);
}

static uint32_t hypm_crc_ok(const volatile struct hypm_telemetry *hm) {
    uint32_t acc = hm->magic ^
                   hm->current_el ^
                   hm->total_entries ^
                   hm->ok_count ^
                   (uint32_t)(uint64_t)hm->first_err_x0 ^
                   (uint32_t)((uint64_t)hm->first_err_x0 >> 32) ^
                   (uint32_t)(uint64_t)hm->first_err_x1 ^
                   (uint32_t)((uint64_t)hm->first_err_x1 >> 32) ^
                   (uint32_t)hm->first_err_idx;
    return (acc == hm->checksum) ? 1U : 0U;
}

static uint32_t expected_nfdt_ok(uint64_t dtb_pa) {
    const volatile struct nfdt_mailbox *mb =
        (const volatile struct nfdt_mailbox *)(uintptr_t)NP05J_FDT_MAILBOX_ADDR;
    invalidate_poc(NP05J_FDT_MAILBOX_ADDR, sizeof(*mb));
    if (mb->magic != NP05J_NFDT_MAGIC) return 0U;
    if (mb->version != NP05J_NFDT_VERSION) return 0U;
    if (mb->fdt_phys_addr != dtb_pa) return 0U;
    if (mb->boot_current_el != 1U && mb->boot_current_el != 2U) return 0U;
    if (mb->fdt_total_size < 0x28U || mb->fdt_total_size > 0x01000000U) return 0U;
    uint64_t chk = ((uint64_t)mb->fdt_total_size << 32) ^
                   mb->fdt_phys_addr ^
                   (uint64_t)mb->magic ^
                   (uint64_t)mb->boot_current_el;
    return (mb->checksum == chk) ? 1U : 0U;
}

/* ---------- SMC64 Dispatch Table (Gunyah QHEE) ---------- */
static void handle_hyp_assign(struct trap_frame *tf) {
    g_hyp_call_num++;

    uint64_t arg_info    = tf->x[1];
    uint64_t ipa_pa      = tf->x[2];
    uint64_t ipa_sz      = tf->x[3];
    uint64_t src_pa      = tf->x[4];
    uint64_t indirect_pa = tf->x[5];
    uint64_t x6          = tf->x[6];
    uint64_t x7          = tf->x[7];

    if (arg_info != 0x00001117ULL || x6 != 0ULL || x7 != 0ULL ||
        ipa_sz == 0ULL || (ipa_sz % 16ULL) != 0ULL || ipa_sz > 128ULL ||
        (ipa_pa & 7ULL) || (src_pa & 3ULL) || (indirect_pa & 7ULL) ||
        !addr_in_hlos_ram(ipa_pa) || !addr_in_hlos_ram(src_pa) || !addr_in_hlos_ram(indirect_pa)) {
        tf->x[0] = (uint64_t)-2LL;
        tf->x[1] = (uint64_t)-22LL;
        return;
    }

    invalidate_poc(ipa_pa, ipa_sz);
    invalidate_poc(indirect_pa, 32ULL);

    const volatile uint64_t *ind = (const volatile uint64_t *)(uintptr_t)indirect_pa;
    uint64_t src_list_sz = ind[0];
    uint64_t dst_list_pa = ind[1];
    uint64_t dst_list_sz = ind[2];
    uint64_t spare       = ind[3];

    if (src_list_sz == 0ULL || (src_list_sz % 4ULL) != 0ULL || src_list_sz > 32ULL ||
        dst_list_sz == 0ULL || (dst_list_sz % 24ULL) != 0ULL || dst_list_sz > 192ULL ||
        spare != 0ULL || (dst_list_pa & 7ULL) || !addr_in_hlos_ram(dst_list_pa)) {
        tf->x[0] = (uint64_t)-2LL;
        tf->x[1] = (uint64_t)-22LL;
        return;
    }

    invalidate_poc(src_pa, src_list_sz);
    invalidate_poc(dst_list_pa, dst_list_sz);

    uint32_t src_cnt = (uint32_t)(src_list_sz / 4ULL);
    uint64_t src_mask = 0ULL;
    for (uint32_t j = 0; j < src_cnt; j++) {
        uint32_t svm = *(const volatile uint32_t *)(uintptr_t)(src_pa + (uint64_t)j * 4ULL);
        if (svm >= 64U) {
            tf->x[0] = (uint64_t)-2LL;
            tf->x[1] = (uint64_t)-22LL;
            return;
        }
        src_mask |= (1ULL << svm);
    }

    uint32_t dst_cnt = (uint32_t)(dst_list_sz / 24ULL);
    uint64_t new_mask = 0ULL;
    uint8_t new_perm[64];
    for (int v = 0; v < 64; v++) new_perm[v] = 0U;
    uint32_t prev_vm = 0U;

    for (uint32_t i = 0; i < dst_cnt; i++) {
        uint64_t entry_pa = dst_list_pa + (uint64_t)i * 24ULL;
        uint32_t vm       = *(const volatile uint32_t *)(uintptr_t)(entry_pa + 0ULL);
        uint32_t perm     = *(const volatile uint32_t *)(uintptr_t)(entry_pa + 4ULL);
        uint64_t ctx      = *(const volatile uint64_t *)(uintptr_t)(entry_pa + 8ULL);
        uint64_t ctx_sz   = *(const volatile uint64_t *)(uintptr_t)(entry_pa + 16ULL);

        if (ctx != 0ULL || ctx_sz != 0ULL || perm < 1U || perm > 7U || vm >= 64U ||
            (i > 0U && vm <= prev_vm)) {
            tf->x[0] = (uint64_t)-2LL;
            tf->x[1] = (uint64_t)-22LL;
            return;
        }
        prev_vm = vm;
        new_mask |= (1ULL << vm);
        new_perm[vm] = (uint8_t)perm;
    }

    uint32_t ipa_cnt = (uint32_t)(ipa_sz / 16ULL);
    uint64_t first_ipa  = *(const volatile uint64_t *)(uintptr_t)(ipa_pa + 0ULL);
    uint64_t first_size = *(const volatile uint64_t *)(uintptr_t)(ipa_pa + 8ULL);

    uart_puts("[GUNYAH_SMC] HYP_ASSIGN #");
    uart_dec(g_hyp_call_num);
    uart_puts(" ipa="); uart_hex64(first_ipa);
    uart_puts(" size="); uart_hex64(first_size);
    uart_puts(" src_mask="); uart_hex64(src_mask);
    uart_puts(" dst_mask="); uart_hex64(new_mask);
    uart_puts(" hlos_perm="); uart_dec(new_perm[3]);
    uart_puts("\n");

    if (g_cfg->mode == MODE_REAL_DXE_BOTH_FAIL) {
        uart_puts("[GUNYAH_SMC] MODE_REAL_DXE_BOTH_FAIL rejecting HYP_ASSIGN\n");
        tf->x[0] = (uint64_t)g_cfg->smc_fail_x0;
        tf->x[1] = (uint64_t)g_cfg->smc_fail_x1;
        return;
    }

    if (g_hyp_call_num == 1U) {
        if (g_cfg->mode == MODE_PROBE_HYP_FAIL || g_cfg->mode == MODE_REAL_DXE_HYP_FAIL_REC) {
            uart_puts("[GUNYAH_SMC] Injecting failure on HYP_ASSIGN call #1\n");
            tf->x[0] = (uint64_t)g_cfg->smc_fail_x0;
            tf->x[1] = (uint64_t)g_cfg->smc_fail_x1;
            return;
        }
        if (g_cfg->mode == MODE_PROBE_HYP_INTERRUPTED) {
            uart_puts("[GUNYAH_SMC] Injecting QCOM_SCM_INTERRUPTED (x0=1) on call #1\n");
            tf->x[0] = 1ULL;
            tf->x[1] = 0ULL;
            return;
        }
    }

    /* Validate src ownership across all IPA entries, then mutate Stage-2 PTEs */
    for (uint32_t idx = 0; idx < ipa_cnt; idx++) {
        uint64_t r_pa = *(const volatile uint64_t *)(uintptr_t)(ipa_pa + (uint64_t)idx * 16ULL + 0ULL);
        uint64_t r_sz = *(const volatile uint64_t *)(uintptr_t)(ipa_pa + (uint64_t)idx * 16ULL + 8ULL);
        if ((r_pa & 0xFFFULL) || r_sz == 0ULL || (r_sz & 0xFFFULL)) {
            tf->x[0] = (uint64_t)-2LL;
            tf->x[1] = (uint64_t)-22LL;
            return;
        }
        struct s2_region_owner *reg = find_or_create_region(r_pa, r_sz);
        if (reg == (struct s2_region_owner *)0 || reg->owner_mask != src_mask) {
            uart_puts("[GUNYAH_SMC] Rejected HYP_ASSIGN: ownership mismatch expected=");
            uart_hex64(reg ? reg->owner_mask : 0ULL);
            uart_puts(" got="); uart_hex64(src_mask); uart_puts("\n");
            tf->x[0] = (uint64_t)-2LL;
            tf->x[1] = (uint64_t)-22LL;
            return;
        }
    }

    for (uint32_t idx = 0; idx < ipa_cnt; idx++) {
        uint64_t r_pa = *(const volatile uint64_t *)(uintptr_t)(ipa_pa + (uint64_t)idx * 16ULL + 0ULL);
        uint64_t r_sz = *(const volatile uint64_t *)(uintptr_t)(ipa_pa + (uint64_t)idx * 16ULL + 8ULL);
        struct s2_region_owner *reg = find_or_create_region(r_pa, r_sz);
        reg->owner_mask = new_mask;
        for (int v = 0; v < 64; v++) reg->perm[v] = new_perm[v];
        int hlos_mapped = (new_mask & (1ULL << 3)) ? 1 : 0;
        s2_update_hlos_mapping(r_pa, r_sz, hlos_mapped, new_perm[3]);
    }

    g_global_sync_owners = g_s2_regions[0].owner_mask;
    tf->x[0] = 0ULL;
    tf->x[1] = 0ULL;
}

static void handle_smc64(struct trap_frame *tf) {
    tf->elr += 4ULL; /* Advance past SMC #0 */
    g_smc_count++;

    uint64_t smc_id = tf->x[0];

    /* Hard SM8750 Safety Invariant: NEVER allow EDL/Ramdump SMC 0xC3000922 */
    if ((uint32_t)smc_id == 0xC3000922U) {
        uart_puts("[EL2_FATAL] BANNED SM8750 EDL/RAMDUMP SMC 0xC3000922 ISSUED! elr=");
        uart_hex64(tf->elr - 4ULL);
        uart_puts("\n");
        qemu_semihost_exit(99);
    }

#ifdef QHYP_HYP_MM_HOOK
    if (g_cfg->mode == MODE_QHYP_HYP_MM && qhyp_emu_handle_smc64(tf->x, &tf->elr, &tf->spsr)) {
        return;
    }
#endif

    if (smc_id == 0x80000000ULL) { tf->x[0] = 0x00010001ULL; return; }
    /* SM8750 TZ PSCI 1.1 state machine */
    if (smc_id == 0x84000000ULL) { tf->x[0] = 0x00010001ULL; return; } /* PSCI_VERSION 1.1 */
    if (smc_id == 0x8400000AULL) { /* PSCI_FEATURES */
        uint32_t fid = (uint32_t)tf->x[1];
        if (fid == 0x84000000U || fid == 0x84000002U || fid == 0xC4000003U ||
            fid == 0x84000008U || fid == 0x84000009U || fid == 0x8400000AU ||
            fid == 0xC4000001U) {
            tf->x[0] = 0ULL;
        } else {
            tf->x[0] = (uint64_t)-1LL; /* PSCI_NOT_SUPPORTED (e.g., SYSTEM_RESET2 0xC4000012) */
        }
        return;
    }
    if (smc_id == 0x84000002ULL) { /* PSCI_CPU_OFF */
        g_psci_cpu_off_cnt++;
        if (g_gicr_ispendr0[0] != 0U) {
            uart_puts("[TZ_PSCI_WARN] CPU_OFF with pending GICR_ISPENDR0=");
            uart_hex64(g_gicr_ispendr0[0]);
            uart_puts("\n");
        }
        tf->x[0] = 0ULL;
        return;
    }
    if (smc_id == 0x84000008ULL) { /* PSCI_SYSTEM_OFF */
        g_psci_off_cnt++;
        g_psci_last_action = 0x84000008U;
        uart_puts("[TZ_PSCI] SYSTEM_OFF (0x84000008)\n");
        tf->x[0] = 0ULL;
        return;
    }
    if (smc_id == 0x84000009ULL) { /* PSCI_SYSTEM_RESET */
        g_psci_reset_cnt++;
        g_psci_last_action = 0x84000009U;
        uart_puts("[TZ_PSCI] SYSTEM_RESET (0x84000009)\n");
        tf->x[0] = 0ULL;
        return;
    }

    uint32_t masked = (uint32_t)(smc_id & 0x3F00FFFFULL);

    if (masked == 0x02000C16U) {
        handle_hyp_assign(tf);
        return;
    }

    /* 0x42000c1a: Legacy assign blocked on secure boot device (x1=0x4c) */
    if (masked == 0x02000C1AU) {
        tf->x[0] = (uint64_t)-2LL;
        tf->x[1] = 0x4CULL;
        return;
    }

    /* ShmBridge Create / Delete / Enable */
    if (masked == 0x02000C1EU) {
        if (g_shm_handle_seq < 60U) {
            uint64_t h = ++g_shm_handle_seq;
            g_shm_active_mask |= (1ULL << h);
            tf->x[0] = 0ULL;
            tf->x[1] = h;
        } else {
            tf->x[0] = (uint64_t)-12LL;
        }
        return;
    }
    if (masked == 0x02000C1DU) {
        uint64_t h = tf->x[2];
        if (h > 0U && h <= 60U && (g_shm_active_mask & (1ULL << h))) {
            g_shm_active_mask &= ~(1ULL << h);
            tf->x[0] = 0ULL;
        } else {
            tf->x[0] = (uint64_t)-22LL;
        }
        return;
    }
    if (masked == 0x02000C1CU || masked == 0x02000C18U || masked == 0x02000C1FU) {
        tf->x[0] = 0ULL;
        tf->x[1] = 0ULL;
        return;
    }

    /* TZ_INFO_IS_SVC_AVAILABLE (0x02000601 / 0x42000601) */
    if (masked == 0x02000601U) {
        uint32_t q = (uint32_t)(tf->x[2] & 0x3F00FFFFU);
        uint32_t avail = (q == 0x02000C16U || q == 0x02000C1EU || q == 0x02000C1DU ||
                          q == 0x02000201U || q == 0x02000202U || q == 0x02000205U ||
                          q == 0x02000206U || q == 0x02000601U || q == 0x02000602U ||
                          q == 0x02000A01U) ? 1U : 0U;
        tf->x[0] = 0ULL;
        tf->x[1] = avail;
        return;
    }

    /* TZ_PRNG_GETDATA_ID (0x02000A01) */
    if (masked == 0x02000A01U) {
        uint64_t dst = tf->x[2];
        uint64_t len = tf->x[3];
        if (!addr_in_hlos_ram(dst) || len < 8ULL || len > 64ULL || (dst + len) > 0xD4E23000ULL) {
            tf->x[0] = (uint64_t)-2LL;
            tf->x[1] = (uint64_t)-22LL;
            return;
        }
        uint64_t pct = 0ULL;
        asm volatile("mrs %0, cntpct_el0" : "=r"(pct));
        uint64_t seed = pct ^ 0x875050524E472026ULL;
        volatile uint8_t *out = (volatile uint8_t *)(uintptr_t)dst;
        for (uint64_t i = 0; i < len; i++) {
            seed = seed * 6364136223846793005ULL + 1442695040888963407ULL + i;
            uint8_t b = (uint8_t)((seed >> 32) ^ (seed >> 16) ^ (0x5AU + i));
            if (b == 0U) {
                b = (uint8_t)(0xA5U ^ (uint8_t)i);
            }
            out[i] = b;
        }
        clean_poc(dst, len);
        tf->x[0] = 0ULL;
        tf->x[1] = 0ULL;
        return;
    }

    if (masked == 0x02801202U) {
        tf->x[0] = 0ULL;
        tf->x[1] = 0ULL;
        return;
    }

    /* PAS / PIL Interceptors */
    if (masked == 0x02000201U || masked == 0x02000202U || masked == 0x02000206U ||
        masked == 0x02000207U || masked == 0x02000208U) {
        tf->x[0] = 0ULL;
        tf->x[1] = 0ULL;
        return;
    }
    if (masked == 0x02000205U) { /* pil_auth_reset */
        uint32_t subsys = (uint32_t)tf->x[2];
        uart_puts("[GUNYAH_PIL] pil_auth_reset subsys="); uart_hex64(subsys); uart_puts("\n");
        if (g_cfg->mode == MODE_REAL_GUNYAH_CHAIN &&
            ((g_cfg->x2_init == TEST_PIL_DTB && subsys == 0x25U) ||
             (g_cfg->x2_init == TEST_PIL_FW && subsys == 0x12U) ||
             (g_cfg->x2_init == TEST_ADSP && subsys == 0x01U))) {
            tf->x[0] = (uint64_t)-1LL;
            return;
        }
        if (subsys == 0x25U) { g_pil_cdsp_dtb_ok = 1U; }
        else if (subsys == 0x24U) { g_pil_adsp_dtb_ok = 1U; }
        else if (subsys == 0x01U) { g_pil_adsp_ok = 1U; }
        else if (subsys == 0x12U) { /* FULL_CDSP: enforce 1:1 Global_SYNC share + AOSS QMP/CDTB */
            uint64_t expected_owners = (1ULL << 3) | (1ULL << 0x1EU);
            if ((g_s2_regions[0].owner_mask & expected_owners) != expected_owners ||
                (g_s2_regions[0].perm[0x1E] & 6U) != 6U) {
                uart_puts("[GUNYAH_PIL] CDSP cdsp_bring_up rejected: Global_SYNC not RW-shared with VMID 0x1E\n");
                tf->x[0] = (uint64_t)-2LL;
                tf->x[1] = (uint64_t)-13LL;
                return;
            }
            g_pil_cdsp_ok = 1U;
            publish_virtual_cdsp_smem_and_imem();
        }
        tf->x[0] = 0ULL;
        tf->x[1] = 0ULL;
        return;
    }

    /* 9 Gunyah E_NOT_SUPPORTED (-3) stubbed SMCs */
    if (masked == 0x02000C17U || masked == 0x02000C0FU || masked == 0x02000C19U ||
        masked == 0x02000A02U || masked == 0x02001504U || masked == 0x0200090BU ||
        masked == 0x02000C26U || masked == 0x02001507U || masked == 0x02001903U) {
        tf->x[0] = (uint64_t)-3LL;
        return;
    }

    uart_puts("[GUNYAH_SMC] Unsupported SMC id=");
    uart_hex64(smc_id);
    uart_puts("\n");
    tf->x[0] = (uint64_t)-3LL;
}

/* ---------- AOSS QMP + SM8750 Peripheral MMIO Emulation ---------- */
static void process_qmp_mproc_doorbell(void) {
    if (g_qmp_mem[0x24U >> 2] == 0x0000FFFFU) {
        g_qmp_mem[0x28U >> 2] = 0x0000FFFFU; /* mCoreLinkAck = UP */
    }
    if (g_qmp_mem[0x2CU >> 2] == 0x0000FFFFU) {
        g_qmp_mem[0x14U >> 2] = 0x0000FFFFU;
        g_qmp_mem[0x30U >> 2] = 0x0000FFFFU; /* mCoreChAck = UP */
    }
    uint32_t mlen = g_qmp_mem[0x3CU >> 2];
    if (mlen > 0U && mlen <= 64U) {
        char msg[68];
        const char *src = (const char *)(const void *)&g_qmp_mem[0x40U >> 2];
        for (uint32_t i = 0; i < mlen; i++) msg[i] = src[i];
        msg[mlen] = '\0';
        uart_puts("[AOSS_QMP] RX: "); uart_puts(msg); uart_puts("\n");
        if (g_cfg->mode == MODE_REAL_GUNYAH_CHAIN && g_cfg->x2_init == TEST_QMP) return;
        g_qmp_cdsp_on = 1U;
        g_qmp_mem[0x3CU >> 2] = 0U; /* ACK msg consumed */
    }
}

static uint64_t mmio_read_val(struct trap_frame *tf, uint32_t sas, uint32_t srt, uint64_t val) {
    if (srt < 30U) tf->x[srt] = (sas == 3U) ? val : (uint32_t)val;
    else if (srt == 30U) tf->lr = (sas == 3U) ? val : (uint32_t)val;
    return val;
}

static uint64_t mmio_write_val(const struct trap_frame *tf, uint32_t sas, uint32_t srt) {
    uint64_t val = 0ULL;
    if (srt < 30U) val = tf->x[srt];
    else if (srt == 30U) val = tf->lr;
    if (sas == 2U) val &= 0xFFFFFFFFULL;
    else if (sas == 1U) val &= 0xFFFFULL;
    else if (sas == 0U) val &= 0xFFULL;
    return val;
}

static void handle_smmu_trap(struct trap_frame *tf, uint64_t ipa) {
    uint64_t esr = tf->esr;
    uint32_t isv = (uint32_t)((esr >> 24) & 1U);
    uint32_t sas = (uint32_t)((esr >> 22) & 3U);
    uint32_t srt = (uint32_t)((esr >> 16) & 0x1FU);
    uint32_t wnr = (uint32_t)((esr >> 6) & 1U);

    if (!isv) {
        uart_puts("[EL2_FATAL] SMMU trap ISV=0 ipa="); uart_hex64(ipa);
        uart_puts(" elr="); uart_hex64(tf->elr); uart_puts("\n");
        qemu_semihost_exit(3);
    }

    uint64_t off = ipa - NP05J_SMMU_APP_BASE;
    if (!wnr) {
        g_smmu_reads++;
        uint64_t val = 0ULL;
        if (off == 0x020ULL) val = 0x00000080ULL;             /* ID0: 128 SMRGs */
        else if (off == 0x024ULL) val = (3ULL << 28) | 0x70ULL; /* ID1: 4K pages, 16 global pages, 112 CBs */
        else if (off == 0x074ULL) val = 0ULL;
        else if (off >= 0x800ULL && off < 0xA00ULL) val = g_smr[(off - 0x800ULL) >> 2];
        else if (off >= 0xC00ULL && off < 0xE00ULL) val = g_s2cr[(off - 0xC00ULL) >> 2];
        else if (off >= 0x1000ULL && off < 0x11C0ULL) val = g_cbar[(off - 0x1000ULL) >> 2];
        else if (off >= 0x1800ULL && off < 0x19C0ULL) val = g_cba2r[(off - 0x1800ULL) >> 2];
        else if (off >= 0x10000ULL && off < 0x80000ULL) {
            uint32_t cb = (uint32_t)((off - 0x10000ULL) >> 12);
            uint32_t reg = (uint32_t)(off & 0xFFFULL);
            if (cb < 112U) {
                if (reg == 0x00U) val = g_cb_sctlr[cb];
                else if (reg == 0x20U) val = g_cb_ttbr0[cb];
                else if (reg == 0x28U) val = g_cb_ttbr1[cb];
                else if (reg == 0x30U) val = g_cb_tcr[cb];
                else if (reg == 0x58U) val = g_cb_fsr[cb];
            }
        }
        (void)mmio_read_val(tf, sas, srt, val);
    } else {
        g_smmu_writes++;
        uint64_t val = mmio_write_val(tf, sas, srt);
        if (off >= 0x800ULL && off < 0xA00ULL) {
            uint32_t idx = (uint32_t)((off - 0x800ULL) >> 2);
            if (idx == 6U) {
                if (g_smmu_strict_blocked < 2U) {
                    uart_puts("[GUNYAH_SMMU] Strict_Virtualization: Invalid SID=0x00000c00, sid_vmid=0x1e, cpu_vmid=0x3\n");
                }
                g_smmu_strict_blocked++;
            } else {
                if ((idx == 4U || idx == 5U) && ((uint32_t)val & (1U << 31)) == 0U) {
                    g_smmu_hlos_detached = 1U;
                }
                g_smr[idx] = (uint32_t)val;
            }
        } else if (off >= 0xC00ULL && off < 0xE00ULL) {
            uint32_t idx = (uint32_t)((off - 0xC00ULL) >> 2);
            if (idx == 6U) g_smmu_strict_blocked++;
            else g_s2cr[idx] = (uint32_t)val;
        } else if (off >= 0x1000ULL && off < 0x11C0ULL) {
            uint32_t idx = (uint32_t)((off - 0x1000ULL) >> 2);
            if (idx == 99U) g_smmu_strict_blocked++;
            else g_cbar[idx] = (uint32_t)val;
        } else if (off >= 0x1800ULL && off < 0x19C0ULL) {
            uint32_t idx = (uint32_t)((off - 0x1800ULL) >> 2);
            if (idx == 99U) g_smmu_strict_blocked++;
            else g_cba2r[idx] = (uint32_t)val;
        } else if (off >= 0x10000ULL && off < 0x80000ULL) {
            uint32_t cb = (uint32_t)((off - 0x10000ULL) >> 12);
            uint32_t reg = (uint32_t)(off & 0xFFFULL);
            if (cb < 112U) {
                if (cb == 99U) g_smmu_strict_blocked++;
                else {
                    if (reg == 0x00U) g_cb_sctlr[cb] = (uint32_t)val;
                    else if (reg == 0x20U) g_cb_ttbr0[cb] = val;
                    else if (reg == 0x28U) g_cb_ttbr1[cb] = val;
                    else if (reg == 0x30U) g_cb_tcr[cb] = (uint32_t)val;
                    else if (reg == 0x58U) g_cb_fsr[cb] &= ~(uint32_t)val;
                }
            }
        }
    }
    tf->elr += 4ULL;
}

static int handle_peripheral_mmio(struct trap_frame *tf, uint64_t ipa) {
    uint64_t esr = tf->esr;
    uint32_t isv = (uint32_t)((esr >> 24) & 1U);
    uint32_t sas = (uint32_t)((esr >> 22) & 3U);
    uint32_t srt = (uint32_t)((esr >> 16) & 0x1FU);
    uint32_t wnr = (uint32_t)((esr >> 6) & 1U);
    if (!isv) return 0;

    /* Hard SM8750 XPU Safety Enforcement: 0x0C330000..0x0C34FFFF & 0x17850000..0x17850FFF */
    if ((ipa >= NP05J_XPU_AOSS_BASE && ipa < NP05J_XPU_AOSS_BASE + NP05J_XPU_AOSS_SIZE) ||
        (ipa >= NP05J_XPU_CPUSS_BASE && ipa < NP05J_XPU_CPUSS_BASE + NP05J_XPU_CPUSS_SIZE)) {
        uart_puts("[EL2_FATAL] SM8750_XPU_VIOLATION ipa="); uart_hex64(ipa);
        uart_puts(" wnr="); uart_dec(wnr);
        uart_puts(" elr="); uart_hex64(tf->elr); uart_puts("\n");
        qemu_semihost_exit(98);
    }

    /* SM8750 MPM_POWER_STATE_HOLD (0x0C264000) */
    if (ipa >= NP05J_MPM_PS_HOLD_BASE && ipa < NP05J_MPM_PS_HOLD_BASE + NP05J_MPM_PS_HOLD_SIZE) {
        if (!wnr) {
            mmio_read_val(tf, sas, srt, g_mpm_ps_hold);
        } else {
            uint32_t v = (uint32_t)mmio_write_val(tf, sas, srt);
            g_mpm_ps_hold = v & 1U;
            if (g_mpm_ps_hold == 0U) {
                uart_puts("[SM8750_MPM] PS_HOLD deasserted (0x0C264000 = 0)\n");
            }
        }
        tf->elr += 4ULL;
        return 1;
    }

    if (ipa >= NP05J_AOSS_QMP_BASE && ipa < NP05J_AOSS_QMP_BASE + NP05J_AOSS_QMP_SIZE) {
        uint32_t off = (uint32_t)(ipa - NP05J_AOSS_QMP_BASE);
        if (!wnr) mmio_read_val(tf, sas, srt, g_qmp_mem[off >> 2]);
        else g_qmp_mem[off >> 2] = (uint32_t)mmio_write_val(tf, sas, srt);
        tf->elr += 4ULL;
        return 1;
    }

    if (ipa >= NP05J_IPCC_BASE && ipa < NP05J_IPCC_BASE + NP05J_IPCC_SIZE) {
        if (!wnr) mmio_read_val(tf, sas, srt, 0ULL);
        else process_qmp_mproc_doorbell();
        tf->elr += 4ULL;
        return 1;
    }

    if (ipa >= NP05J_IMEM_BASE && ipa < NP05J_IMEM_BASE + NP05J_IMEM_SIZE) {
        uint64_t off = ipa - NP05J_IMEM_BASE;
        /* The image marker is scanned with LDRB, including offsets 1..3. */
        uint8_t *bytes = (uint8_t *)g_imem_page;
        uint64_t v = wnr ? mmio_write_val(tf, sas, srt) : 0;
        for (uint32_t i = 0; i < (1U << sas) && off + i < sizeof(g_imem_page); ++i) {
            if (wnr) bytes[off+i] = (uint8_t)(v >> (8*i));
            else v |= (uint64_t)bytes[off+i] << (8*i);
        }
        if (!wnr) mmio_read_val(tf, sas, srt, v);
        tf->elr += 4ULL;
        return 1;
    }

    if (ipa >= NP05J_APSS_QTMR_BASE && ipa < NP05J_APSS_QTMR_BASE + NP05J_APSS_QTMR_SIZE) {
        uint32_t off = (uint32_t)(ipa - NP05J_APSS_QTMR_BASE);
        if (!wnr) {
            uint64_t val = 0ULL;
            uint64_t pct = 0ULL;
            asm volatile("mrs %0, cntpct_el0" : "=r"(pct));
            if (off == 0x00U) val = (uint32_t)pct;
            else if (off == 0x04U) val = (uint32_t)(pct >> 32);
            else if (off == 0x10U) val = 19200000ULL;
            else if (off < 64U) val = g_qtmr_regs[off >> 2];
            mmio_read_val(tf, sas, srt, val);
        } else if (off < 64U) {
            g_qtmr_regs[off >> 2] = (uint32_t)mmio_write_val(tf, sas, srt);
        }
        tf->elr += 4ULL;
        return 1;
    }

    if (ipa >= NP05J_GICD_BASE && ipa < NP05J_GICD_BASE + NP05J_GICD_SIZE) {
        uint32_t off = (uint32_t)(ipa - NP05J_GICD_BASE);
        if (!wnr) {
            uint64_t val = 0ULL;
            if (off == 0x0004U) val = 0x0000000FULL;
            else if (off == 0xFFE8U) val = 0x00000030ULL;
            mmio_read_val(tf, sas, srt, val);
        }
        tf->elr += 4ULL;
        return 1;
    }

    if (ipa >= NP05J_GICR_BASE && ipa < NP05J_GICR_BASE + NP05J_GICR_SIZE) {
        uint32_t cpu = (uint32_t)((ipa - NP05J_GICR_BASE) / NP05J_GICR_STRIDE);
        uint32_t off = (uint32_t)((ipa - NP05J_GICR_BASE) & (NP05J_GICR_STRIDE - 1ULL));
        if (cpu >= 8U) cpu = 7U;
        if (!wnr) {
            uint64_t val = 0ULL;
            if (off == 0x0008U) val = (cpu == 7U) ? 0x00000010ULL : 0x00000000ULL; /* Last = 1 on CPU 7 (GICv4 256 KiB stride) */
            else if (off == 0xFFE8U) val = 0x00000030ULL;
            else if (off == 0x10100U || off == 0x10180U) val = g_gicr_isenabler0[cpu];
            else if (off == 0x10200U || off == 0x10280U) val = g_gicr_ispendr0[cpu];
            mmio_read_val(tf, sas, srt, val);
        } else {
            uint32_t v = (uint32_t)mmio_write_val(tf, sas, srt);
            if (off == 0x10100U) g_gicr_isenabler0[cpu] |= v;
            else if (off == 0x10180U) g_gicr_isenabler0[cpu] &= ~v;
            else if (off == 0x10200U) g_gicr_ispendr0[cpu] |= v;
            else if (off == 0x10280U) g_gicr_ispendr0[cpu] &= ~v;
        }
        tf->elr += 4ULL;
        return 1;
    }

    /* USB0 DWC3 / QMP PHY / MDSS DP / TLMM shadow handling */
    if (ipa >= NP05J_DWC3_BASE && ipa < NP05J_DWC3_BASE + NP05J_DWC3_SIZE) {
        uint64_t off = ipa - NP05J_DWC3_BASE;
        if (off >= 0xC000ULL && off < 0xC800ULL) {
            uint32_t idx = (uint32_t)((off - 0xC000ULL) >> 2);
            if (!wnr) mmio_read_val(tf, sas, srt, g_dwc3_regs[idx]);
            else g_dwc3_regs[idx] = (uint32_t)mmio_write_val(tf, sas, srt);
        } else if (!wnr) {
            mmio_read_val(tf, sas, srt, 0ULL);
        }
        tf->elr += 4ULL;
        return 1;
    }

    if (ipa >= NP05J_QMP_PHY_BASE && ipa < NP05J_QMP_PHY_BASE + NP05J_QMP_PHY_SIZE) {
        uint32_t idx = (uint32_t)((ipa - NP05J_QMP_PHY_BASE) >> 2);
        if (idx < 256U) {
            if (!wnr) mmio_read_val(tf, sas, srt, g_qmp_phy_regs[idx]);
            else g_qmp_phy_regs[idx] = (uint32_t)mmio_write_val(tf, sas, srt);
        } else if (!wnr) {
            mmio_read_val(tf, sas, srt, 0ULL);
        }
        tf->elr += 4ULL;
        return 1;
    }

    if (ipa >= NP05J_MDSS_DP_BASE && ipa < NP05J_MDSS_DP_BASE + NP05J_MDSS_DP_SIZE) {
        uint32_t off = (uint32_t)(ipa - NP05J_MDSS_DP_BASE);
        if (!wnr) mmio_read_val(tf, sas, srt, (off == 0x0200U) ? 0ULL : g_mdss_dp_regs[(off >> 2) & 0xFFU]);
        else g_mdss_dp_regs[(off >> 2) & 0xFFU] = (uint32_t)mmio_write_val(tf, sas, srt);
        tf->elr += 4ULL;
        return 1;
    }

    if (ipa >= NP05J_TLMM_BASE && ipa < NP05J_TLMM_BASE + NP05J_TLMM_SIZE) {
        uint32_t pin = (uint32_t)((ipa - NP05J_TLMM_BASE) >> 12);
        if ((pin >= 40U && pin <= 43U) || pin == 74U) {
            uart_puts("[EL2_FATAL] SM8750_XPU_GPIO_VIOLATION TZ-reserved GPIO pin=");
            uart_dec(pin);
            uart_puts(" elr="); uart_hex64(tf->elr); uart_puts("\n");
            qemu_semihost_exit(97);
        }
        if (!wnr) mmio_read_val(tf, sas, srt, 0ULL);
        tf->elr += 4ULL;
        return 1;
    }

    return 0;
}

/* ---------- Probe & Milestone Completion Handlers ---------- */
static void handle_s2_enforce_done(void) {
    invalidate_poc(EMU_PROBE_REPORT_ADDR, sizeof(struct s2_enforce_report));
    const volatile struct s2_enforce_report *sr =
        (const volatile struct s2_enforce_report *)(uintptr_t)EMU_PROBE_REPORT_ADDR;

    int pass = 1;
    if (sr->magic != S2_ENFORCE_MAGIC) pass = 0;
    if (sr->rw_init_ok != 1U || sr->ro_read_ok != 1U) pass = 0;
    if (sr->ro_write_dfsc != 0x0FU || sr->ro_write_ipa != NP05J_GLOBAL_SYNC_ADDR) pass = 0;
    if (sr->unmap_read_dfsc != 0x07U || sr->unmap_read_ipa != NP05J_GLOBAL_SYNC_ADDR) pass = 0;
    if (sr->reclaim_rw_ok != 1U) pass = 0;
    if (sr->legacy_assign_x0 != -2 || sr->legacy_assign_x1 != 0x4C) pass = 0;
    if (sr->shm_handle == 0ULL || sr->shm_del_x0 != 0) pass = 0;
    if (sr->stub_smc_x0 != -3 || sr->hvc_rm_x0 != (int64_t)0x5100000000008001ULL) pass = 0;
    if (sr->smmu_strict_blocked == 0U || g_smmu_strict_blocked == 0U) pass = 0;
    if (sr->gfx_gdsc_fault_cnt == 0U || (sr->gfx_gdsc_dfsc != 0x05U && sr->gfx_gdsc_dfsc != 0x06U)) pass = 0;

    uart_puts("[S2_ENFORCE_RESULT] pass="); uart_dec((uint64_t)pass);
    uart_puts(" rw_init="); uart_dec(sr->rw_init_ok);
    uart_puts(" ro_read="); uart_dec(sr->ro_read_ok);
    uart_puts(" ro_wr_dfsc="); uart_hex64(sr->ro_write_dfsc);
    uart_puts(" unmap_rd_dfsc="); uart_hex64(sr->unmap_read_dfsc);
    uart_puts(" reclaim_rw="); uart_dec(sr->reclaim_rw_ok);
    uart_puts(" leg_x1="); uart_hex64((uint64_t)sr->legacy_assign_x1);
    uart_puts(" shm_h="); uart_dec(sr->shm_handle);
    uart_puts(" stub_x0="); uart_sdec(sr->stub_smc_x0);
    uart_puts(" hvc_rm_x0="); uart_hex64((uint64_t)sr->hvc_rm_x0);
    uart_puts(" strict_blk="); uart_dec(g_smmu_strict_blocked);
    uart_puts(" gfx_faults="); uart_dec(sr->gfx_gdsc_fault_cnt);
    uart_puts(" gfx_dfsc="); uart_hex64(sr->gfx_gdsc_dfsc);
    uart_puts("\n");

    qemu_semihost_exit(pass ? 0ULL : 1ULL);
}

static void handle_real_dxe_done(void) {
    invalidate_poc(EMU_PROBE_REPORT_ADDR, sizeof(struct probe_report));
    invalidate_poc(EMU_CDSP_DIAG_OUT_ADDR, sizeof(struct np05j_cdsp_diag));
    invalidate_poc(EMU_HYP_TEL_OUT_ADDR, sizeof(struct hypm_telemetry));
    invalidate_poc(EMU_HOST_META_ADDR, sizeof(struct host_dxe_meta));
    invalidate_poc(NP05J_HYP_TELEMETRY_ADDR, sizeof(struct hypm_telemetry));
    invalidate_poc(NP05J_FDT_MAILBOX_ADDR, sizeof(struct nfdt_mailbox));

    const volatile struct probe_report *pr =
        (const volatile struct probe_report *)(uintptr_t)EMU_PROBE_REPORT_ADDR;
    const volatile struct np05j_cdsp_diag *diag =
        (const volatile struct np05j_cdsp_diag *)(uintptr_t)EMU_CDSP_DIAG_OUT_ADDR;
    const volatile struct hypm_telemetry *hm =
        (const volatile struct hypm_telemetry *)(uintptr_t)NP05J_HYP_TELEMETRY_ADDR;
    const volatile struct hypm_telemetry *saved_hm =
        (const volatile struct hypm_telemetry *)(uintptr_t)EMU_HYP_TEL_OUT_ADDR;
    const volatile struct host_dxe_meta *meta =
        (const volatile struct host_dxe_meta *)(uintptr_t)EMU_HOST_META_ADDR;

    uint32_t nfdt_ok = expected_nfdt_ok(g_cfg->dtb_addr);
    const volatile uint32_t *cur =
        (const volatile uint32_t *)(uintptr_t)(NP05J_FB_BASE + NP05J_FB_SIZE - 8ULL);
    uint32_t cur_x = cur[0], cur_y = cur[1];
    dump_framebuffer_if_configured(cur_y);

    int pass = 1;
    uint64_t hcr, vttbr;
    asm volatile("mrs %0, hcr_el2" : "=r"(hcr));
    asm volatile("mrs %0, vttbr_el2" : "=r"(vttbr));
    if (pr->current_el != 1 || !(hcr & 1) || vttbr != (uintptr_t)g_s2_l1) pass = 0;
    if (g_cfg->enable_el1_mmu_cache && (pr->sctlr_el1 & 0x1005) != 0x1005) pass = 0;
    if (pr->magic != PROBE_REPORT_MAGIC || diag->magic != 0x50534443U) pass = 0;
    if (!nfdt_ok) pass = 0;
    /* Warm-reboot hygiene: physical HYPM @ 0x819F5F80 MUST be wiped once consumed by UEFI DXE */
    if (hm->magic != 0U || hm->checksum != 0U) pass = 0;
    /* Layer-4 Watchdog Guard: Entry + ReadyToBoot + ExitBootServices must disarm watchdog */
    if (meta->magic != HOST_META_MAGIC || meta->wdt_disarm_cnt < 2U || meta->ebs_fired != 1U) pass = 0;

    uint32_t test = g_cfg->x2_init;
    uint32_t link_flag = test ? 0x40U : 0;
    if (g_cfg->mode == MODE_REAL_DXE_OK) {
        if (g_hyp_call_num != 1U || diag->flags != (0x22EU | link_flag)) pass = 0;
        if (diag->npa_mask != 0x1FU || diag->qmp_status != 0U) pass = 0;
        if (diag->pil25_status != 0U || diag->pil12_status != 0U) pass = 0;
        if (diag->smem480_w[0] != 0x00010000U || diag->smem480_w[1] != 7U) pass = 0;
        if (diag->smem94_magic != 0x504D5324U || diag->smem94_valid != 1U) pass = 0;
        if (diag->imem_post0 != 0x70736463U || !g_qmp_cdsp_on) pass = 0;
        if (!g_pil_cdsp_dtb_ok || !g_pil_cdsp_ok || !g_pil_adsp_dtb_ok || !g_pil_adsp_ok) pass = 0;
        if (g_global_sync_owners != ((1ULL << 3) | (1ULL << 0x1EU))) pass = 0;
    } else if (g_cfg->mode == MODE_REAL_GUNYAH_CHAIN) {
        if (g_hvc_identify_cnt < 1U) pass = 0;
        if (g_cfg->is_debug_uefi) {
            if (g_hvc_msgq_tx_cnt < 1U || g_hvc_msgq_rx_cnt < 1U) pass = 0;
        } else {
            if (g_hvc_msgq_tx_cnt != 0U || g_hvc_msgq_rx_cnt != 0U) pass = 0;
        }
        if (meta->rm_proto_found != 1U) pass = 0;
        if (saved_hm->magic != NP05J_HYP_MAGIC || !hypm_crc_ok(saved_hm)) pass = 0;
        if (g_hyp_call_num != 1U) pass = 0;
        if (test && (meta->pmic_ok != 1 || meta->cdok_initial != 0xff)) pass = 0;
        if (test && meta->cdok != ((test <= TEST_USB_FIRST || test == TEST_ZERO_VALID) ? 15U : (test == TEST_ROLLBACK ? 255U : 0U))) pass = 0;
        if (meta->rollback != (test == TEST_ROLLBACK)) pass = 0;
        if (!g_pil_adsp_dtb_ok || g_pil_adsp_ok != (test != TEST_ADSP)) pass = 0;
        if (test == TEST_IMEM) {
            if (diag->flags != 0x101 || diag->imem_post0 != 0x70736463 || g_qmp_cdsp_on ||
                g_pil_cdsp_dtb_ok || g_pil_cdsp_ok || diag->npa_mask) pass = 0;
        } else {
            if (diag->hyp_status != 0 || !(diag->flags & 0x20)) pass = 0;
            if (test == TEST_QMP) {
                if (!diag->qmp_status || diag->npa_mask || g_qmp_cdsp_on) pass = 0;
            } else {
                if (diag->qmp_status || !g_qmp_cdsp_on || diag->npa_mask != (test == TEST_NPA ? 15U : 31U)) pass = 0;
            }
            if (test >= TEST_QMP && test <= TEST_PIL_FW) {
                if (diag->flags != (test == TEST_QMP ? 0x22U : 0x222U) || g_pil_cdsp_ok || diag->wait_ms) pass = 0;
                if (g_pil_cdsp_dtb_ok != (test == TEST_PIL_FW)) pass = 0;
                if (test <= TEST_NPA && diag->pil25_status != 0xffffffffU) pass = 0;
                if (test == TEST_PIL_DTB && diag->pil25_status != 0x80000007U) pass = 0;
                if (diag->pil12_status != (test == TEST_PIL_FW ? 0x80000007U : 0xffffffffU)) pass = 0;
            } else {
                if (diag->pil25_status || diag->pil12_status || !g_pil_cdsp_dtb_ok || !g_pil_cdsp_ok) pass = 0;
                if (diag->imem_post0 != 0x70736463U) pass = 0;
                if (test >= TEST_MISSING94 && test <= TEST_STALE && test != TEST_ZERO_VALID) {
                    if (diag->wait_ms != 1500 || (diag->flags & 0x2C0U) != 0x280U) pass = 0;
                    if ((test == TEST_STALE) != !!(diag->flags & 0x100)) pass = 0;
                    if (test == TEST_MISSING94 && diag->smem94_magic) pass = 0;
                    if (test == TEST_BAD_COUNT && diag->smem94_valid != 2) pass = 0;
                    if (test == TEST_BAD_VERSION && diag->smem480_w[0] != 0x20000) pass = 0;
                    if (test == TEST_MISSING480 && diag->smem480_w[0]) pass = 0;
                    if (test == TEST_BAD_SIZE && (diag->flags & 8)) pass = 0;
                } else {
                    if (diag->flags != (0x22EU | link_flag) || diag->wait_ms) pass = 0;
                    if (diag->smem480_w[0] != 0x00010000U || diag->smem480_w[1] != 7U) pass = 0;
                    if (diag->smem94_magic != 0x504D5324U || diag->smem94_valid != (test == TEST_ZERO_VALID ? 0U : 1U)) pass = 0;
                }
            }
        }
        if (g_global_sync_owners != ((1ULL << 3) | (1ULL << 0x1EU))) pass = 0;
    } else if (g_cfg->mode == MODE_REAL_DXE_HYP_FAIL_REC) {
        if (g_hyp_call_num != 2U || diag->flags != (0x20EU | link_flag)) pass = 0;
        if (diag->hyp_status != 0U || diag->npa_mask != 0x1FU || diag->qmp_status != 0U) pass = 0;
        if (diag->pil25_status != 0U || diag->pil12_status != 0U) pass = 0;
        if (diag->imem_post0 != 0x70736463U || !g_pil_cdsp_ok) pass = 0;
        if (g_global_sync_owners != ((1ULL << 3) | (1ULL << 0x1EU))) pass = 0;
    } else if (g_cfg->mode == MODE_REAL_DXE_BOTH_FAIL) {
        if (g_hyp_call_num != 2U || diag->flags != 0x02U) pass = 0;
        if ((diag->hyp_status & 0x80000000U) == 0U || g_qmp_cdsp_on != 0U) pass = 0;
        if (g_pil_cdsp_dtb_ok != 0U || g_pil_cdsp_ok != 0U) pass = 0;
        if (g_global_sync_owners != (1ULL << 3)) pass = 0;
    }

    uart_puts("[REAL_DXE_RESULT] pass="); uart_dec((uint64_t)pass);
    uart_puts(" mode="); uart_dec(g_cfg->mode);
    uart_puts(" el="); uart_dec(pr->current_el);
    uart_puts(" s2="); uart_dec(hcr & 1);
    uart_puts(" vttbr="); uart_hex64(vttbr);
    uart_puts(" sctlr="); uart_hex64(pr->sctlr_el1);
    uart_puts(" hyp_cnt="); uart_dec(g_hyp_call_num);
    uart_puts(" hvc_id="); uart_dec(g_hvc_identify_cnt);
    uart_puts(" tx="); uart_dec(g_hvc_msgq_tx_cnt);
    uart_puts(" rx="); uart_dec(g_hvc_msgq_rx_cnt);
    uart_puts(" wdt_clr="); uart_dec(meta->wdt_disarm_cnt);
    uart_puts(" hypm_wiped="); uart_dec((hm->magic == 0U && hm->checksum == 0U) ? 1U : 0U);
    if (test) {
        uart_puts(" test="); uart_dec(test);
        uart_puts(" pmic="); uart_dec(meta->pmic_ok);
        uart_puts(" cdok="); uart_dec(meta->cdok);
        uart_puts(" initial="); uart_dec(meta->cdok_initial);
        uart_puts(" rollback="); uart_dec(meta->rollback);
        uart_puts(" valid="); uart_dec(diag->smem94_valid);
        uart_puts(" wait="); uart_dec(diag->wait_ms);
    }
    uart_puts(" diag_flags="); uart_hex64(diag->flags);
    uart_puts(" hyp_st="); uart_hex64(diag->hyp_status);
    uart_puts(" qmp_st="); uart_hex64(diag->qmp_status);
    uart_puts(" npa="); uart_hex64(diag->npa_mask);
    uart_puts(" pil25="); uart_hex64(diag->pil25_status);
    uart_puts(" pil12="); uart_hex64(diag->pil12_status);
    uart_puts(" smem480="); uart_hex64(diag->smem480_w[0]); uart_putc('/'); uart_dec(diag->smem480_w[1]);
    uart_puts(" smem94="); uart_hex64(diag->smem94_magic);
    uart_puts(" imem="); uart_hex64(diag->imem_post0);
    uart_puts(" fb_cur="); uart_dec(cur_x); uart_putc(','); uart_dec(cur_y);
    uart_puts(" owners="); uart_hex64(g_global_sync_owners);
    uart_puts("\n");

    qemu_semihost_exit(pass ? 0ULL : 1ULL);
}

static void handle_probe_done(void) {
#ifdef QHYP_HYP_MM_HOOK
    if (g_cfg->mode == MODE_QHYP_HYP_MM) {
        qhyp_emu_probe_done();
    }
#endif
    if (g_cfg->mode == MODE_S2_ENFORCE) {
        handle_s2_enforce_done();
        return;
    }
    if (g_cfg->mode >= MODE_REAL_DXE_OK && g_cfg->mode <= MODE_REAL_GUNYAH_CHAIN) {
        handle_real_dxe_done();
        return;
    }

    invalidate_poc(EMU_PROBE_REPORT_ADDR, sizeof(struct probe_report));
    invalidate_poc(NP05J_HYP_TELEMETRY_ADDR, sizeof(struct hypm_telemetry));
    invalidate_poc(NP05J_FDT_MAILBOX_ADDR, sizeof(struct nfdt_mailbox));

    const volatile struct probe_report *pr =
        (const volatile struct probe_report *)(uintptr_t)EMU_PROBE_REPORT_ADDR;
    const volatile struct hypm_telemetry *hm =
        (const volatile struct hypm_telemetry *)(uintptr_t)NP05J_HYP_TELEMETRY_ADDR;
    const volatile struct nfdt_mailbox *nf =
        (const volatile struct nfdt_mailbox *)(uintptr_t)NP05J_FDT_MAILBOX_ADDR;

    uint32_t nfdt_valid = expected_nfdt_ok(g_cfg->dtb_addr);
    uint32_t hcrc_ok = hypm_crc_ok(hm);
    uint64_t expected_entry = g_cfg->fd_base;

    int pass = 1;
    if (pr->magic != PROBE_REPORT_MAGIC) pass = 0;
    if (pr->entry_pc != expected_entry) pass = 0;
    if (pr->x0 != g_cfg->dtb_addr) pass = 0;
    if (pr->x2 != g_cfg->x2_init || pr->x3 != g_cfg->x3_init) pass = 0;
    if (pr->fd_crc32 != g_cfg->expected_fd_crc32) pass = 0;
    if (hm->magic != NP05J_HYP_MAGIC || !hcrc_ok) pass = 0;

    uint64_t shared_mask = (1ULL << 3) | (1ULL << 0x1E);

    if (g_cfg->mode == MODE_PROBE_NORMAL || g_cfg->mode == MODE_PROBE_BAD_DTB) {
        if (pr->current_el != 1U || hm->current_el != 1U) pass = 0;
        if (hm->total_entries != 1U || hm->ok_count != 1U || hm->first_err_idx != -1) pass = 0;
        if (g_hyp_call_num != 1U || g_global_sync_owners != shared_mask) pass = 0;
        if (pr->dxe_decision != DXE_DECISION_SKIP_DUPLICATE) pass = 0;
        if (g_cfg->mode == MODE_PROBE_NORMAL && nfdt_valid != 1U) pass = 0;
        if (g_cfg->mode == MODE_PROBE_BAD_DTB && nf->magic == NP05J_NFDT_MAGIC) pass = 0;
    } else if (g_cfg->mode == MODE_PROBE_HYP_FAIL) {
        if (pr->current_el != 1U || hm->current_el != 1U) pass = 0;
        if (hm->total_entries != 1U || hm->ok_count != 0U || hm->first_err_idx != 0) pass = 0;
        if (hm->first_err_x0 != g_cfg->smc_fail_x0 || hm->first_err_x1 != g_cfg->smc_fail_x1) pass = 0;
        if (pr->dxe_decision != DXE_DECISION_FALLBACK_CALLED) pass = 0;
        if (pr->dxe_fallback_x0 != 0 || pr->dxe_fallback_x1 != 0) pass = 0;
        if (g_hyp_call_num != 2U || g_global_sync_owners != shared_mask) pass = 0;
    } else if (g_cfg->mode == MODE_PROBE_HYP_INTERRUPTED) {
        if (pr->current_el != 1U || hm->current_el != 1U) pass = 0;
        if (pr->dxe_decision != DXE_DECISION_FALLBACK_CALLED) pass = 0;
        if (g_global_sync_owners != shared_mask) pass = 0;
    } else if (g_cfg->mode == MODE_PROBE_EL2_DIRECT) {
        if (pr->current_el != 2U || hm->current_el != 2U) pass = 0;
        if (hm->total_entries != 0U || hm->ok_count != 0U || g_smc_count != 0U) pass = 0;
        if (g_global_sync_owners != (1ULL << 3)) pass = 0;
    }

    uart_puts("[PROBE_RESULT] pass="); uart_dec((uint64_t)pass);
    uart_puts(" mode="); uart_dec(g_cfg->mode);
    uart_puts(" el="); uart_dec(pr->current_el);
    uart_puts(" entry_pc="); uart_hex64(pr->entry_pc);
    uart_puts(" x0="); uart_hex64(pr->x0);
    uart_puts(" x1="); uart_hex64(pr->x1);
    uart_puts(" sctlr="); uart_hex64(pr->sctlr_el1);
    uart_puts(" crc="); uart_hex64(pr->fd_crc32);
    uart_puts(" hypm_el="); uart_dec(hm->current_el);
    uart_puts(" hypm_tot="); uart_dec(hm->total_entries);
    uart_puts(" hypm_ok="); uart_dec(hm->ok_count);
    uart_puts(" hypm_crc="); uart_dec(hcrc_ok);
    uart_puts(" hypm_err_idx="); uart_sdec(hm->first_err_idx);
    uart_puts(" hypm_err_x0="); uart_sdec(hm->first_err_x0);
    uart_puts(" nfdt_magic="); uart_hex64(nf->magic);
    uart_puts(" nfdt_ok="); uart_dec(nfdt_valid);
    uart_puts(" dxe_dec="); uart_dec(pr->dxe_decision);
    uart_puts(" dxe_fb_x0="); uart_sdec(pr->dxe_fallback_x0);
    uart_puts(" smc_cnt="); uart_dec(g_smc_count);
    uart_puts(" owners="); uart_hex64(g_global_sync_owners);
    uart_puts("\n");

    qemu_semihost_exit(pass ? 0ULL : 1ULL);
}

static void handle_real_uefi_milestone(struct trap_frame *tf, uint64_t ipa) {
    uint64_t sctlr_el1, vbar_el1, ttbr0_el1;
    asm volatile("mrs %0, sctlr_el1" : "=r"(sctlr_el1));
    asm volatile("mrs %0, vbar_el1"  : "=r"(vbar_el1));
    asm volatile("mrs %0, ttbr0_el1" : "=r"(ttbr0_el1));

    invalidate_poc(NP05J_HYP_TELEMETRY_ADDR, sizeof(struct hypm_telemetry));
    invalidate_poc(NP05J_FDT_MAILBOX_ADDR, sizeof(struct nfdt_mailbox));
    invalidate_poc(NP05J_DXE_HEAP_BASE, 64ULL);
    invalidate_poc(NP05J_XBL_DT_ADDR, 0x200ULL);

    const volatile uint32_t *dt = (const volatile uint32_t *)(uintptr_t)NP05J_XBL_DT_ADDR;
    uint32_t iort_ufs_ok = 0U;
    for (uint32_t i = (0x38U >> 2); i < (0x100U >> 2) - 4U; i++) {
        if (dt[i] == 0x03000000U && dt[i + 1] == 0x04000000U &&
            dt[i + 2] == 0x00000000U && dt[i + 3] == 0x01000000U) {
            iort_ufs_ok = 1U;
            break;
        }
    }

    const volatile struct hypm_telemetry *hm =
        (const volatile struct hypm_telemetry *)(uintptr_t)NP05J_HYP_TELEMETRY_ADDR;
    uint32_t nfdt_ok = expected_nfdt_ok(g_cfg->dtb_addr);
    uint32_t hypm_ok = (hm->magic == NP05J_HYP_MAGIC && hm->current_el == 1U &&
                        hm->total_entries == 1U && hm->ok_count == 1U &&
                        hm->first_err_idx == -1 && hypm_crc_ok(hm)) ? 1U : 0U;

    uint16_t hob_type = *(const volatile uint16_t *)(uintptr_t)NP05J_DXE_HEAP_BASE;
    uint32_t hob_ok = (hob_type == 1U) ? 1U : 0U;

    uint32_t mdp_preserved = ((g_smr[0] & (1U << 31)) && (g_smr[1] & (1U << 31)) &&
                              (g_smr[2] & (1U << 31)) && (g_smr[3] & (1U << 31))) ? 1U : 0U;
    uint32_t smmu_ok = (g_smmu_reads > 0U && g_smmu_hlos_detached == 1U &&
                        g_smmu_strict_blocked > 0U && mdp_preserved == 1U) ? 1U : 0U;

    uint32_t fb_nonzero = 0U;
    uint32_t fb_cur_x = 0U, fb_cur_y = 0U;
    if (g_cfg->is_debug_uefi) {
        const volatile uint32_t *cur =
            (const volatile uint32_t *)(uintptr_t)(NP05J_FB_BASE + NP05J_FB_SIZE - 8ULL);
        fb_cur_x = cur[0];
        fb_cur_y = cur[1];
        const volatile uint32_t *fb = (const volatile uint32_t *)(uintptr_t)NP05J_FB_BASE;
        for (uint32_t idx = 0U; idx < 2400U * 400U; idx++) {
            if (fb[idx] != 0U) fb_nonzero++;
        }
        dump_framebuffer_if_configured(fb_cur_y);
    }

    int pass = 1;
    if ((sctlr_el1 & 1ULL) == 0ULL) pass = 0;
    if (!hypm_ok || !nfdt_ok || !hob_ok || !smmu_ok || !iort_ufs_ok) pass = 0;
    if (g_hyp_call_num != 1U || g_global_sync_owners != ((1ULL << 3) | (1ULL << 0x1EU))) pass = 0;
    if (g_cfg->is_debug_uefi && (fb_nonzero == 0U || fb_cur_y == 0U)) pass = 0;

    uart_puts("[REAL_UEFI_RESULT] pass="); uart_dec((uint64_t)pass);
    uart_puts(" debug="); uart_dec(g_cfg->is_debug_uefi);
    uart_puts(" fault_ipa="); uart_hex64(ipa);
    uart_puts(" elr="); uart_hex64(tf->elr);
    uart_puts(" sctlr_el1="); uart_hex64(sctlr_el1);
    uart_puts(" vbar_el1="); uart_hex64(vbar_el1);
    uart_puts(" ttbr0_el1="); uart_hex64(ttbr0_el1);
    uart_puts(" hypm_ok="); uart_dec(hypm_ok);
    uart_puts(" nfdt_ok="); uart_dec(nfdt_ok);
    uart_puts(" hob_ok="); uart_dec(hob_ok);
    uart_puts(" iort_ufs="); uart_dec(iort_ufs_ok);
    uart_puts(" hyp_cnt="); uart_dec(g_hyp_call_num);
    uart_puts(" smc_cnt="); uart_dec(g_smc_count);
    uart_puts(" smmu_reads="); uart_dec(g_smmu_reads);
    uart_puts(" smmu_writes="); uart_dec(g_smmu_writes);
    uart_puts(" detached="); uart_dec(g_smmu_hlos_detached);
    uart_puts(" strict_blk="); uart_dec(g_smmu_strict_blocked);
    uart_puts(" mdp_kept="); uart_dec(mdp_preserved);
    uart_puts(" fb_nonzero="); uart_dec(fb_nonzero);
    uart_puts(" fb_cur="); uart_dec(fb_cur_x); uart_putc(','); uart_dec(fb_cur_y);
    uart_puts(" owners="); uart_hex64(g_global_sync_owners);
    uart_puts("\n");

    qemu_semihost_exit(pass ? 0ULL : 1ULL);
}

static void handle_gunyah_hvc(struct trap_frame *tf, uint32_t imm16) {
    uint64_t a0 = tf->x[0];
    uint64_t a1 = tf->x[1];
    uint64_t a2 = tf->x[2];
    uint64_t a3 = tf->x[3];
    uint64_t a4 = tf->x[4];

    /* 1:1 Gunyah EL2 fast-path clobber: x9..x18 destroyed unless guest HVC wrapper saves x18 */
    for (uint32_t k = 9U; k <= 18U; k++) {
        tf->x[k] = 0xDEADBEEF18181818ULL;
    }

    if (imm16 == 0x6000U) { /* hypervisor_identify */
        g_hvc_identify_cnt++;
        tf->x[0] = 0x5100000000008001ULL;
        tf->x[1] = 0x0000000010010FFFULL;
        tf->x[2] = 0x0000000000000002ULL;
        tf->x[3] = 0ULL;
        return;
    }

    if (imm16 == 0x601BU) { /* msgqueue_send */
        if (a4 != 0ULL) {
            tf->x[0] = 13ULL; /* DENIED */
            return;
        }
        if (a1 < 8ULL || a1 > 240ULL || !addr_in_hlos_ram(a2)) {
            tf->x[0] = 12ULL; /* ADDR_INVALID */
            return;
        }
        invalidate_poc(a2, a1);
        const volatile uint8_t *tx = (const volatile uint8_t *)(uintptr_t)a2;
        if (a1 >= 12ULL) {
            uint16_t seq = (uint16_t)tx[2] | ((uint16_t)tx[3] << 8);
            uint32_t msg_id = (uint32_t)tx[4] | ((uint32_t)tx[5] << 8) |
                              ((uint32_t)tx[6] << 16) | ((uint32_t)tx[7] << 24);
            if (msg_id == 0x56000010U) { /* VM_GET_ID */
                g_rm_rx_buf[0]  = 0x21U;
                g_rm_rx_buf[1]  = 0x02U; /* REPLY, 0 cont frags */
                g_rm_rx_buf[2]  = (uint8_t)(seq & 0xFFU);
                g_rm_rx_buf[3]  = (uint8_t)(seq >> 8);
                g_rm_rx_buf[4]  = 0x10U;
                g_rm_rx_buf[5]  = 0x00U;
                g_rm_rx_buf[6]  = 0x00U;
                g_rm_rx_buf[7]  = 0x56U;
                g_rm_rx_buf[8]  = 0U; g_rm_rx_buf[9]  = 0U; g_rm_rx_buf[10] = 0U; g_rm_rx_buf[11] = 0U; /* rm_err=0 */
                g_rm_rx_buf[12] = 1U; g_rm_rx_buf[13] = 0U; g_rm_rx_buf[14] = 0U; g_rm_rx_buf[15] = 0U; /* entries=1 */
                g_rm_rx_buf[16] = 1U; g_rm_rx_buf[17] = 0U; g_rm_rx_buf[18] = 4U; g_rm_rx_buf[19] = 0U; /* type=1, len=4 */
                g_rm_rx_buf[20] = 'H'; g_rm_rx_buf[21] = 'L'; g_rm_rx_buf[22] = 'O'; g_rm_rx_buf[23] = 'S';
                g_rm_rx_len = 24U;
                g_rm_rx_valid = 1U;
            } else if (msg_id == 0x56000020U) { /* VM_GET_HYP_RESOURCES */
                g_rm_rx_buf[0]  = 0x21U;
                g_rm_rx_buf[1]  = 0x02U; /* REPLY, 0 cont frags */
                g_rm_rx_buf[2]  = (uint8_t)(seq & 0xFFU);
                g_rm_rx_buf[3]  = (uint8_t)(seq >> 8);
                g_rm_rx_buf[4]  = 0x20U;
                g_rm_rx_buf[5]  = 0x00U;
                g_rm_rx_buf[6]  = 0x00U;
                g_rm_rx_buf[7]  = 0x56U;
                g_rm_rx_buf[8]  = 0U; g_rm_rx_buf[9]  = 0U; g_rm_rx_buf[10] = 0U; g_rm_rx_buf[11] = 0U; /* rm_err=0 */
                g_rm_rx_buf[12] = 0U; g_rm_rx_buf[13] = 0U; g_rm_rx_buf[14] = 0U; g_rm_rx_buf[15] = 0U; /* count=0 */
                g_rm_rx_len = 16U;
                g_rm_rx_valid = 1U;
            }
        }
        (void)a0;
        g_hvc_msgq_tx_cnt++;
        tf->x[0] = 0ULL;
        tf->x[1] = 1ULL; /* not_full */
        return;
    }

    if (imm16 == 0x601CU) { /* msgqueue_receive */
        if (a3 != 0ULL) {
            tf->x[0] = 13ULL; /* DENIED */
            return;
        }
        if (!g_rm_rx_valid) {
            tf->x[0] = 0x3CULL; /* MSGQUEUE_EMPTY */
            return;
        }
        if (!addr_in_hlos_ram(a1) || a2 < g_rm_rx_len) {
            tf->x[0] = 12ULL; /* ADDR_INVALID */
            return;
        }
        volatile uint8_t *rx = (volatile uint8_t *)(uintptr_t)a1;
        for (uint32_t i = 0U; i < g_rm_rx_len; i++) {
            rx[i] = g_rm_rx_buf[i];
        }
        clean_poc(a1, g_rm_rx_len);
        uint32_t copy_len = g_rm_rx_len;
        g_rm_rx_valid = 0U;
        g_hvc_msgq_rx_cnt++;
        tf->x[0] = 0ULL;
        tf->x[1] = (uint64_t)copy_len;
        tf->x[2] = 0ULL; /* not_empty */
        return;
    }

    uart_puts("[GUNYAH_HVC] RM fast-path imm="); uart_hex64(imm16); uart_puts("\n");
    tf->x[0] = (uint64_t)-1LL;
}

/* ---------- EL2 Synchronous Exception Dispatcher ---------- */
void el2_sync_handler(struct trap_frame *tf) {
    uint32_t ec = (uint32_t)((tf->esr >> 26) & 0x3FU);
    uint32_t imm16 = (uint32_t)(tf->esr & 0xFFFFU);

    if (ec == 0x17U) { /* SMC64 */
        handle_smc64(tf);
        return;
    }

    if (ec == 0x16U && imm16 >= 0x6000U && imm16 <= 0x6069U) { /* Gunyah RM HVC64 fast-path */
        handle_gunyah_hvc(tf, imm16);
        return; /* ELR_EL2 already points to hvc + 4 */
    }

    if (ec == 0x16U && imm16 == EMU_FAULT_QUERY_IMM) { /* Fault telemetry query */
        tf->x[0] = g_s2_fault_cnt;
        tf->x[1] = g_s2_last_dfsc;
        tf->x[2] = g_s2_last_ipa;
        tf->x[3] = g_s2_last_wnr;
        return;
    }

    if ((ec == 0x16U || ec == 0x3CU) && imm16 == EMU_PROBE_DONE_IMM) {
        handle_probe_done();
        return;
    }

    if (ec == 0x24U) { /* Data Abort from Lower EL */
        uint64_t ipa = ((tf->hpfar & 0xFFFFFFFFF0ULL) << 8) | (tf->far & 0xFFFULL);
#ifdef QHYP_HYP_MM_HOOK
        if (g_cfg->mode == MODE_QHYP_HYP_MM) {
            int arc = qhyp_emu_on_lower_abort(tf->esr, tf->far, ipa, &tf->elr, &tf->spsr);
            if (arc == 1) {
                tf->elr += 4ULL;
                return;
            }
            if (arc == 2) {
                return;
            }
        }
#endif
        if (ipa >= NP05J_SMMU_APP_BASE && ipa < NP05J_SMMU_APP_BASE + NP05J_SMMU_APP_SIZE) {
            handle_smmu_trap(tf, ipa);
            return;
        }
        if (g_cfg->mode == MODE_S2_ENFORCE) {
            uint32_t dfsc = (uint32_t)(tf->esr & 0x3FU);
            uint32_t wnr  = (uint32_t)((tf->esr >> 6) & 1U);
            uint32_t isv  = (uint32_t)((tf->esr >> 24) & 1U);
            uint32_t sas  = (uint32_t)((tf->esr >> 22) & 3U);
            uint32_t srt  = (uint32_t)((tf->esr >> 16) & 0x1FU);
            if ((ipa >= NP05J_GLOBAL_SYNC_ADDR && ipa < NP05J_GLOBAL_SYNC_ADDR + NP05J_GLOBAL_SYNC_SIZE) ||
                (ipa >= NP05J_SMMU_GFX_BASE && ipa < NP05J_SMMU_GFX_BASE + NP05J_SMMU_GFX_SIZE && !g_gpu_gdsc_on)) {
                g_s2_fault_cnt++;
                g_s2_last_dfsc = dfsc;
                g_s2_last_ipa  = ipa;
                g_s2_last_wnr  = wnr;
                uart_puts("[GUNYAH_S2_FAULT] #"); uart_dec(g_s2_fault_cnt);
                uart_puts(" ipa="); uart_hex64(ipa);
                uart_puts(" wnr="); uart_dec(wnr);
                uart_puts(" dfsc="); uart_hex64(dfsc);
                uart_puts("\n");
                if (!wnr && isv) mmio_read_val(tf, sas, srt, 0xDEADFA07ULL);
                tf->elr += 4ULL;
                return;
            }
        }
        if (g_cfg->mode != MODE_REAL_UEFI_FD && handle_peripheral_mmio(tf, ipa)) {
            return;
        }
        if (g_cfg->mode == MODE_REAL_UEFI_FD) {
            /* Emulate GICD/GICR, then stop cleanly at APSS_QTMR inside EnvDxeEnhanced (post-IortDtDxe) */
            if (ipa >= NP05J_GICD_BASE && ipa < NP05J_GICD_BASE + NP05J_GICD_SIZE) {
                (void)handle_peripheral_mmio(tf, ipa);
                return;
            }
            if (ipa >= NP05J_GICR_BASE && ipa < NP05J_GICR_BASE + NP05J_GICR_SIZE) {
                (void)handle_peripheral_mmio(tf, ipa);
                return;
            }
            handle_real_uefi_milestone(tf, ipa);
            return;
        }
        uart_puts("[EL2_FATAL] Data Abort ipa="); uart_hex64(ipa);
        uart_puts(" far="); uart_hex64(tf->far);
        uart_puts(" elr="); uart_hex64(tf->elr);
        uart_puts(" esr="); uart_hex64(tf->esr);
        uart_puts("\n");
        qemu_semihost_exit(4);
    }

    uart_puts("[EL2_FATAL] Unhandled sync trap ec="); uart_hex64(ec);
    uart_puts(" esr="); uart_hex64(tf->esr);
    uart_puts(" elr="); uart_hex64(tf->elr);
    uart_puts(" far="); uart_hex64(tf->far);
    uart_puts(" hpfar="); uart_hex64(tf->hpfar);
    uart_puts("\n");
    qemu_semihost_exit(5);
}

void el2_unexpected_vector(uint64_t vec_id, uint64_t esr, uint64_t elr, uint64_t far) {
    uart_puts("[EL2_FATAL] Unexpected vector="); uart_dec(vec_id);
    uart_puts(" esr="); uart_hex64(esr);
    uart_puts(" elr="); uart_hex64(elr);
    uart_puts(" far="); uart_hex64(far);
    uart_puts("\n");
    qemu_semihost_exit(6);
}

/* ---------- EL2 Initialization Entry ---------- */
void el2_main(void) {
    if (g_cfg->magic != EMU_CFG_MAGIC) {
        uart_puts("[EL2_FATAL] Missing EMU1 config header at 0x40500000\n");
        qemu_semihost_exit(7);
    }

    memzero64((void *)(uintptr_t)NP05J_HYP_TELEMETRY_ADDR, 128ULL);
    clean_poc(NP05J_HYP_TELEMETRY_ADDR, 128ULL);
    /* A probe image can span the report area before relocation. The
     * probe writes its report only after checking the relocated FD. */
    if (g_cfg->load_addr >= EMU_CDSP_DIAG_OUT_ADDR + 512ULL ||
        g_cfg->load_addr + 0x400ULL + NP05J_FD_SIZE <= EMU_PROBE_REPORT_ADDR) {
        memzero64((void *)(uintptr_t)EMU_PROBE_REPORT_ADDR, 256ULL);
        memzero64((void *)(uintptr_t)EMU_CDSP_DIAG_OUT_ADDR, 512ULL);
        clean_poc(EMU_PROBE_REPORT_ADDR, 512ULL);
        clean_poc(EMU_CDSP_DIAG_OUT_ADDR, 512ULL);
    }

    init_s2_regions();
    init_smmu_and_peripherals();
    init_smem_v12();
    if (g_cfg->mode == MODE_REAL_GUNYAH_CHAIN && g_cfg->x2_init == TEST_IMEM)
        g_imem_page[0x94C >> 2] = 0x70736463U;
    if (g_cfg->mode == MODE_REAL_GUNYAH_CHAIN && g_cfg->x2_init == TEST_STALE) {
        publish_virtual_cdsp_smem_and_imem();
        g_imem_page[0x94C >> 2] = 0;
    }

    if (g_cfg->mode == MODE_PROBE_EL2_DIRECT) {
        asm volatile("msr hcr_el2, xzr; isb");
        uart_puts("[EL2] Jumping to BootShim in CurrentEL=2 load=");
        uart_hex64(g_cfg->load_addr);
        uart_puts("\n");
        el2_jump_in_el2(g_cfg->load_addr, g_cfg->dtb_addr, 0ULL, g_cfg->x2_init, g_cfg->x3_init);
        qemu_semihost_exit(8);
    }

    uint64_t mmfr0, midr, mpidr;
    asm volatile("mrs %0, id_aa64mmfr0_el1" : "=r"(mmfr0));
    asm volatile("mrs %0, midr_el1" : "=r"(midr));
    asm volatile("mrs %0, mpidr_el1" : "=r"(mpidr));

    uint64_t parange = mmfr0 & 0xFULL;
    uint64_t ps = (parange > 5ULL) ? 5ULL : parange;

    uint64_t l1_pa = 0ULL;
    uint64_t vtcr = 0ULL;
#ifdef QHYP_HYP_MM_HOOK
    if (g_cfg->mode == MODE_QHYP_HYP_MM) {
        l1_pa = qhyp_emu_build_stage2(parange, &vtcr);
        if (!l1_pa) qemu_semihost_exit(20);
    } else
#endif
    {
        l1_pa = s2_init_sm8750_map();
        vtcr = (1ULL << 31) |
               (ps << 16)   |
               (0ULL << 14) |
               (3ULL << 12) |
               (1ULL << 10) |
               (1ULL << 8)  |
               (1ULL << 6)  |
               25ULL;
    }

    uint64_t hcr = (1ULL << 31) |
                   (1ULL << 19) |
                   (1ULL << 0);

    asm volatile("msr vpidr_el2, %0"  :: "r"(midr));
    asm volatile("msr vmpidr_el2, %0" :: "r"(mpidr));
    asm volatile("msr cnthctl_el2, %0" :: "r"(3ULL));
    asm volatile("msr cntvoff_el2, xzr");
    asm volatile("msr cptr_el2, xzr");
    asm volatile("msr mdcr_el2, xzr");
    asm volatile("msr vttbr_el2, %0"  :: "r"(l1_pa));
    asm volatile("msr vtcr_el2, %0"   :: "r"(vtcr));
    asm volatile("msr hcr_el2, %0"    :: "r"(hcr));
    asm volatile("dsb sy; tlbi vmalls12e1; dsb sy; isb" ::: "memory");

    asm volatile("msr vbar_el1, xzr");
    asm volatile("msr cpacr_el1, xzr");
    asm volatile("msr ttbr0_el1, xzr");
    asm volatile("msr ttbr1_el1, xzr");
    asm volatile("msr tcr_el1, xzr");
    asm volatile("msr mair_el1, xzr");
    asm volatile("msr sctlr_el1, %0" :: "r"(0x30D00800ULL));
    asm volatile("isb");

    if (g_cfg->enable_el1_mmu_cache) {
        init_el1_stage1_identity(ps, g_cfg->load_addr);
    }

    uart_puts("[EL2] Dropping to NS-EL1 mode="); uart_dec(g_cfg->mode);
    uart_puts(" load="); uart_hex64(g_cfg->load_addr);
    uart_puts(" dtb="); uart_hex64(g_cfg->dtb_addr);
    uart_puts("\n");

    el2_drop_to_el1(g_cfg->load_addr, g_cfg->dtb_addr, 0ULL, g_cfg->x2_init, g_cfg->x3_init, 0x3C5ULL);
    qemu_semihost_exit(9);
}
