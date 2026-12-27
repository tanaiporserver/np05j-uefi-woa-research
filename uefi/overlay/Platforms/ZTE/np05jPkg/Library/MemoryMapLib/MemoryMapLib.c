#include <Library/MemoryMapLib.h>

/*
 * MemoryMapLib for nubia REDMAGIC Astra (NP05J, Qualcomm SM8750 "Sun"/"Pakala")
 * Derived directly from NP05J xbl_cfg_1.dts + cross-checked against all 45 static
 * no-map reserved regions in vendor_boot_3.dts (verified by tools/verify_memory_map.py).
 *
 * Critical EL1 fix:
 *   Stock XBL DXE_Heap (0xB90C0000, size 0x1D500000 -> end 0xD65C0000) overlaps
 *   hwfence-shbuf@0xD4E23000. Clamped to size 0x1BD63000 (end 0xD4E23000) and all
 *   Gunyah/TrustZone/VM/Display carve-outs explicitly declared as Reserv/MEM_RES.
 */
STATIC
EFI_MEMORY_REGION_DESCRIPTOR
gMemoryDescriptor[] = {
  // Name,               Address,    Length,     HobOption, ResourceAttribute, ArmAttributes, ResourceType, MemoryType

  // DDR Reserved & Firmware Regions (0x80000000 .. 0xA7000000)
  // Critical EL1 fix: Explicitly declare NOMAP (0x80000000..0x81960000: Gunyah Hyp + CpuSys VM + CPUCP)
  // and every static no-map carve-out (TME, Scandump, Hyp_Mem_DB, PIL_MPSS, WLAN_MSA) as HobOnlyNoCacheSetting
  // MEM_RES so RamManagerDxe NEVER maps them as EfiConventionalMemory and EL1 MMU never speculates into them!
  //   - PLD_PEP (0x819F6000, 24 KiB) is carved out of clean live-DT window #1 right below USB_UCSI_OPM (UNCACHED_UNBUFFERED_XN).
  //   - Clean HLOS live-DT windows #11 (0x89D80000..0x8BA00000, 28.5 MiB) and head of #12 (0xA2880000..0xA3500000, 12.5 MiB)
  //     are intentionally left uncovered so RamManagerDxe reclaims +41.0 MiB of low-4GB RAM as EfiConventionalMemory,
  //     while all 47 NP05J static no-map carve-outs remain 100% covered.
  {"NOMAP",              0x80000000, 0x01960000, HobOnlyNoCacheSetting, MEM_RES, UNCACHEABLE, Reserv, UNCACHED_UNBUFFERED_XN}, /* HYP_CORE 8M + GUNYAH_RM 5.5M + tail */
  {"RSRV0",              0x81960000, 0x00095000, AddMem, SYS_MEM, SYS_MEM_CAP, Reserv, WRITE_BACK_XN},
  {"FDT_MAILBOX",        0x819F5000, 0x00001000, AddMem, MEM_RES, UNCACHEABLE, Reserv, UNCACHED_UNBUFFERED_XN},
  {"PLD_PEP",            0x819F6000, 0x00006000, AddMem, MEM_RES, UNCACHEABLE, Reserv, UNCACHED_UNBUFFERED_XN},
  {"USB_UCSI_OPM",       0x819FC000, 0x00004000, AddMem, MEM_RES, UNCACHEABLE, Reserv, UNCACHED_UNBUFFERED_XN},
  {"XBL_DT",             0x81A00000, 0x00040000, AddMem, MEM_RES, SYS_MEM_CAP, Reserv, WRITE_BACK_XN},
  {"RSRV1",              0x81A40000, 0x001C0000, HobOnlyNoCacheSetting, MEM_RES, UNCACHEABLE, Reserv, UNCACHED_UNBUFFERED_XN},
  {"AOP_Image",          0x81C00000, 0x00060000, HobOnlyNoCacheSetting, MEM_RES, UNCACHEABLE, Reserv, UNCACHED_UNBUFFERED_XN},
  {"AOP_CmdDB",          0x81C60000, 0x00020000, AddMem, MEM_RES, UNCACHEABLE, Reserv, UNCACHED_UNBUFFERED_XN},
  {"AOP_TME_Misc",       0x81C80000, 0x00020000, AddMem, MEM_RES, UNCACHEABLE, Reserv, UNCACHED_UNBUFFERED_XN},
  {"TME_Dump_Log",       0x81CA0000, 0x00044000, HobOnlyNoCacheSetting, MEM_RES, UNCACHEABLE, Reserv, UNCACHED_UNBUFFERED_XN},
  {"UEFI_Log",           0x81CE4000, 0x00010000, AddMem, MEM_RES, UNCACHEABLE, Reserv, UNCACHED_UNBUFFERED_XN},
  {"RSRV2",              0x81CF4000, 0x0000C000, HobOnlyNoCacheSetting, MEM_RES, UNCACHEABLE, Reserv, UNCACHED_UNBUFFERED_XN},
  {"SMEM",               0x81D00000, 0x00200000, AddMem, MEM_RES, UNCACHEABLE, Reserv, UNCACHED_UNBUFFERED_XN},
  {"PDP_NS",             0x81F00000, 0x00100000, AddMem, MEM_RES, UNCACHEABLE, Reserv, NS_DEVICE},
  {"CPUCP_Scandump",     0x82000000, 0x004A0000, HobOnlyNoCacheSetting, MEM_RES, UNCACHEABLE, Reserv, UNCACHED_UNBUFFERED_XN},
  {"PvmFw",              0x824A0000, 0x00100000, HobOnlyNoCacheSetting, MEM_RES, UNCACHEABLE, Reserv, UNCACHED_UNBUFFERED_XN},
  {"Hyp_Mem_DB",         0x825A0000, 0x00060000, HobOnlyNoCacheSetting, MEM_RES, UNCACHEABLE, Reserv, UNCACHED_UNBUFFERED_XN},
  {"Global_SYNC",        0x82600000, 0x00100000, AddMem, MEM_RES, UNCACHEABLE, Reserv, UNCACHED_UNBUFFERED_XN},
  {"TZ_Stat",            0x82700000, 0x00100000, HobOnlyNoCacheSetting, MEM_RES, UNCACHEABLE, Reserv, UNCACHED_UNBUFFERED_XN},
  {"QDSS",               0x82800000, 0x02000000, HobOnlyNoCacheSetting, MEM_RES, UNCACHEABLE, Reserv, UNCACHED_UNBUFFERED_XN},
  {"RSRV3",              0x84800000, 0x00200000, HobOnlyNoCacheSetting, MEM_RES, UNCACHEABLE, Reserv, UNCACHED_UNBUFFERED_XN},
  {"DSM_Partitions",     0x84A00000, 0x05380000, HobOnlyNoCacheSetting, MEM_RES, UNCACHEABLE, Reserv, UNCACHED_UNBUFFERED_XN},
  // Clean HLOS DT window #11 (0x89D80000..0x8BA00000, 28.5 MiB) reclaimed by RamManagerDxe
  {"PIL_MPSS",           0x8BA00000, 0x0F680000, HobOnlyNoCacheSetting, MEM_RES, UNCACHEABLE, Reserv, UNCACHED_UNBUFFERED_XN},
  {"PIL_Reserved",       0x9B080000, 0x07800000, AddMem, MEM_RES, UNCACHEABLE, Reserv, UNCACHED_UNBUFFERED_XN},
  // Clean HLOS DT window #12 head (0xA2880000..0xA3500000, 12.5 MiB) reclaimed by RamManagerDxe
  {"Display_Demura",     0xA3500000, 0x02C80000, HobOnlyNoCacheSetting, MEM_RES, UNCACHEABLE, Reserv, UNCACHED_UNBUFFERED_XN},
  {"WLAN_MSA",           0xA6180000, 0x00E80000, HobOnlyNoCacheSetting, MEM_RES, UNCACHEABLE, Reserv, UNCACHED_UNBUFFERED_XN},

  // UEFI FD & Runtime/Boot Services Regions (0xA7000000 .. 0xA8000000)
  {"FD_Reserved",        0xA7000000, 0x00100000, AddMem, SYS_MEM, SYS_MEM_CAP, BsData, WRITE_BACK},
  {"UEFI_FD",            0xA7100000, 0x00300000, AddMem, SYS_MEM, SYS_MEM_CAP, BsData, WRITE_BACK},
  {"UEFI_FD_Reserved",   0xA7400000, 0x00200000, AddMem, SYS_MEM, SYS_MEM_CAP, BsData, WRITE_BACK},
  {"CPU_Vectors",        0xA7600000, 0x00001000, AddMem, SYS_MEM, SYS_MEM_CAP, BsData, WRITE_BACK},
  {"Info_Blk",           0xA7601000, 0x00001000, AddMem, SYS_MEM, SYS_MEM_CAP, RtData, ARM_MEMORY_REGION_ATTRIBUTE_WRITE_BACK_XP},
  {"MMU_PageTables",     0xA7602000, 0x00003000, AddMem, SYS_MEM, SYS_MEM_CAP, BsData, ARM_MEMORY_REGION_ATTRIBUTE_WRITE_BACK_XP},
  {"Log_Buffer",         0xA7605000, 0x00008000, AddMem, SYS_MEM, SYS_MEM_CAP, RtData, ARM_MEMORY_REGION_ATTRIBUTE_WRITE_BACK_XP},
  {"UEFI_Stack",         0xA760D000, 0x00040000, AddMem, SYS_MEM, SYS_MEM_CAP, BsData, ARM_MEMORY_REGION_ATTRIBUTE_WRITE_BACK_XP},
  {"SEC_Heap",           0xA764D000, 0x0008C000, AddMem, SYS_MEM, SYS_MEM_CAP, BsData, WRITE_BACK_XN},
  {"Sched_Heap",         0xA76D9000, 0x00400000, AddMem, SYS_MEM, SYS_MEM_CAP, BsData, WRITE_BACK_XN},
  {"FV_Region",          0xA7AD9000, 0x00400000, AddMem, SYS_MEM, SYS_MEM_CAP, BsData, WRITE_BACK_XN},
  {"UEFI_RESV",          0xA7ED9000, 0x00127000, AddMem, SYS_MEM, SYS_MEM_CAP, BsData, WRITE_BACK_XN},

  // Kernel (+256 MiB contiguous reclaimed as BsData after ExitBootServices)
  {"Kernel",             0xA8000000, 0x10000000, AddMem, SYS_MEM, SYS_MEM_CAP, BsData, WRITE_BACK_XN},
  {"XBL_Ramdump",        0xB8000000, 0x001C0000, AddMem, MEM_RES, UNCACHEABLE, Reserv, UNCACHED_UNBUFFERED_XN},
  {"DBI_Dump",           0xB81C0000, 0x00F00000, AddMem, MEM_RES, UNCACHEABLE, Reserv, UNCACHED_UNBUFFERED_XN},
  {"DXE_Heap",           0xB90C0000, 0x1BD63000, AddMem, SYS_MEM, SYS_MEM_CAP, Conv,   WRITE_BACK_XN},

  // Upper 32-bit Carve-outs (0xD4E23000 .. 0x100000000)
  {"HWFence_Shbuf",      0xD4E23000, 0x002DD000, HobOnlyNoCacheSetting, MEM_RES, UNCACHEABLE, Reserv, UNCACHED_UNBUFFERED_XN},
  {"TZ_Merged",          0xD8000000, 0x00600000, HobOnlyNoCacheSetting, MEM_RES, UNCACHEABLE, Reserv, UNCACHED_UNBUFFERED_XN},
  {"Ramoops",            0xE4A00000, 0x00200000, AddMem, MEM_RES, UNCACHEABLE, Reserv, UNCACHED_UNBUFFERED_XN},
  {"TrustUI_VM",         0xF3800000, 0x04400000, HobOnlyNoCacheSetting, MEM_RES, UNCACHEABLE, Reserv, UNCACHED_UNBUFFERED_XN},
  {"OEM_VM",             0xF7C00000, 0x04C00000, HobOnlyNoCacheSetting, MEM_RES, UNCACHEABLE, Reserv, UNCACHED_UNBUFFERED_XN},
  {"Display_Reserved",   0xFC800000, 0x02B00000, AddMem, MEM_RES, SYS_MEM_CAP, Reserv, WRITE_THROUGH_XN},
  {"LLCC_LPI",           0xFF800000, 0x00800000, HobOnlyNoCacheSetting, MEM_RES, UNCACHEABLE, Reserv, UNCACHED_UNBUFFERED_XN},

  // High-DDR Gunyah EL2 Carveout (protects EL2 L3 PTEs 0x8B12C0000..0x8B32BFFFF & HYP AC Heap 0x8B32E0000+2M)
  {"HYP_HIGH_CARVEOUT",  0x08AF300000, 0x0010D00000, HobOnlyNoCacheSetting, MEM_RES, UNCACHEABLE, Reserv, UNCACHED_UNBUFFERED_XN},

  // Other Memory Regions (OCIMEM)
  {"IMEM_Base",          0x14680000, 0x0002A000, NoHob,  MMAP_IO, INITIALIZED, Conv,   NS_DEVICE},
  {"IMEM_Cookie_Base",   0x146AA000, 0x00016000, AddDev, MMAP_IO, INITIALIZED, Conv,   NS_DEVICE},

  // MMIO Register Regions (VMID 0x2d, unmapped Gunyah GIC holes, & HW WDT 0x16410000 explicitly excluded)
  {"IPC_ROUTER_TOP_LO",  0x00400000, 0x00007000, AddDev, MMAP_IO, UNCACHEABLE, MmIO,   NS_DEVICE},
  // Excluded: 0x00407000..0x00407FFF (VMID 0x2d exclusive IPCC slot)
  {"IPC_ROUTER_TOP_HI",  0x00408000, 0x00138000, AddDev, MMAP_IO, UNCACHEABLE, MmIO,   NS_DEVICE},
  {"SECURITY_CONTROL",   0x00780000, 0x00007000, AddDev, MMAP_IO, UNCACHEABLE, MmIO,   NS_DEVICE},
  {"QUP_LO",             0x00800000, 0x00024000, AddDev, MMAP_IO, UNCACHEABLE, MmIO,   NS_DEVICE},
  // Excluded: 0x00824000..0x00827FFF (VMID 0x2d exclusive gpi_dma2 channel)
  {"QUP_MID",            0x00828000, 0x001FC000, AddDev, MMAP_IO, UNCACHEABLE, MmIO,   NS_DEVICE},
  // Excluded: 0x00A24000..0x00A27FFF (VMID 0x2d exclusive gpi_dma1 channel)
  {"QUP_HI",             0x00A28000, 0x000D8000, AddDev, MMAP_IO, UNCACHEABLE, MmIO,   NS_DEVICE},
  {"PRNG_CFG_PRNG",      0x010C0000, 0x0000C000, AddDev, MMAP_IO, UNCACHEABLE, MmIO,   NS_DEVICE},
  {"PCIE0",              0x01C00000, 0x00020000, AddDev, MMAP_IO, UNCACHEABLE, MmIO,   NS_DEVICE},
  {"UFS",                0x01D80000, 0x00020000, AddDev, MMAP_IO, UNCACHEABLE, MmIO,   NS_DEVICE},
  {"CRYPTO0_CRYPTO",     0x01DC0000, 0x00040000, AddDev, MMAP_IO, UNCACHEABLE, MmIO,   NS_DEVICE},
  {"CLK_TCSR_TCSR_REGS", 0x01F00000, 0x00100000, AddDev, MMAP_IO, UNCACHEABLE, MmIO,   NS_DEVICE},
  {"GPU",                0x03D00000, 0x00100000, AddDev, MMAP_IO, UNCACHEABLE, MmIO,   NS_DEVICE},
  {"PERIPH_SS",          0x08800000, 0x00100000, AddDev, MMAP_IO, UNCACHEABLE, MmIO,   NS_DEVICE},
  {"USB",                0x0A600000, 0x00200000, AddDev, MMAP_IO, UNCACHEABLE, MmIO,   NS_DEVICE},
  {"MDSS",               0x0AE00000, 0x00200000, AddDev, MMAP_IO, UNCACHEABLE, MmIO,   NS_DEVICE},
  {"AOSS_LO",            0x0B000000, 0x01264000, AddDev, MMAP_IO, UNCACHEABLE, MmIO,   NS_DEVICE},
  {"MPM_PS_HOLD",        0x0C264000, 0x00001000, AddDev, MMAP_IO, UNCACHEABLE, MmIO,   NS_DEVICE},
  {"AOSS_MID",           0x0C265000, 0x000CB000, AddDev, MMAP_IO, UNCACHEABLE, MmIO,   NS_DEVICE},
  // Excluded: 0x0C330000..0x0C34FFFF (XPU-protected aop_cdsp + aop_adsp MSGRAMs, Rule #16)
  {"AOSS_HI",            0x0C350000, 0x02CB0000, AddDev, MMAP_IO, UNCACHEABLE, MmIO,   NS_DEVICE},
  {"TLMM",               0x0F000000, 0x01000000, AddDev, MMAP_IO, UNCACHEABLE, MmIO,   NS_DEVICE},
  {"SMMU",               0x15000000, 0x00100000, AddDev, MMAP_IO, UNCACHEABLE, MmIO,   NS_DEVICE},
  {"GICD",               0x16000000, 0x00010000, AddDev, MMAP_IO, UNCACHEABLE, MmIO,   NS_DEVICE},
  // Excluded: 0x16010000..0x1603FFFF (Unmapped GICv2m hole inside Gunyah GIC memextent)
  {"GIC_ITS",            0x16040000, 0x00020000, AddDev, MMAP_IO, UNCACHEABLE, MmIO,   NS_DEVICE},
  {"GICR",               0x16080000, 0x00200000, AddDev, MMAP_IO, UNCACHEABLE, MmIO,   NS_DEVICE},
  // Excluded: 0x16280000..0x1628FFFF (Gunyah GIC memextent tail)
  {"APSS_HM_LO",         0x16290000, 0x00180000, AddDev, MMAP_IO, UNCACHEABLE, MmIO,   NS_DEVICE},
  // Excluded: 0x16410000..0x16410FFF (Gunyah-disabled HW WDT)
  {"APSS_HM_MID",        0x16411000, 0x0143F000, AddDev, MMAP_IO, UNCACHEABLE, MmIO,   NS_DEVICE},
  // Excluded: 0x17850000..0x17853FFF (XPU-protected cpuss-sleep-stats@17850000, vendor_boot_5.dts:8810)
  {"APSS_HM_HI",         0x17854000, 0x047AC000, AddDev, MMAP_IO, UNCACHEABLE, MmIO,   NS_DEVICE},
  {"PCIE0_ECAM",         0x40000000, 0x00200000, AddDev, MMAP_IO, UNCACHEABLE, MmIO,   NS_DEVICE}
};

VOID
GetMemoryMap (
  OUT EFI_MEMORY_REGION_DESCRIPTOR **MemoryDescriptor,
  OUT UINT8                         *MemoryDescriptorCount)
{
  *MemoryDescriptor      = gMemoryDescriptor;
  *MemoryDescriptorCount = ARRAY_SIZE (gMemoryDescriptor);
}
