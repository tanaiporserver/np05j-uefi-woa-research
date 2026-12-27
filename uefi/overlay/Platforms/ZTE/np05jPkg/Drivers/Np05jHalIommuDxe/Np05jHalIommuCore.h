/** @file
  Np05jHalIommuCore.h — Portable SM8750 SMMUv2 (ARM MMU-500) Core Engine.

  Implements the 15-method EFI_HAL_IOMMU_PROTOCOL (Revision 0x10002) with:
    - Live /soc/iort FDT mapping registration + SM8750 NP05J fallback table
    - In-place SMR update + duplicate overlapping SMR cleanup (anti-multi-hit)
    - Strict Context Bank programming order (CBAR -> CBA2R -> SCTLR(M=0) ->
      TTBR0/1 -> MAIR0/1 -> TCR -> TCR2 -> FSR clear -> TLBIALL -> TLBSYNC -> SCTLR)
    - Dual-mode hal_iommu_configure_bypass_domain():
        * NP05J_BYPASS_USE_S1_IDENTITY == 1 (Mode B, default):
            64 GiB 1 GiB-block Stage-1 Identity with Outer Shareable (SH=2)
            and AP[2:1]=0b01 (EL1+EL0 RW), MAIR0=0x44FF0400,
            TCR=0x00802010 (CCA) / 0x00800010 (Non-CCA),
            TCR2=0x0003C072 (clamped by IDR2.OAS),
            SCTLR=0x0A800027 (CCA) / 0x00000027 (Non-CCA) (CFCFG=0).
        * NP05J_BYPASS_USE_S1_IDENTITY == 0 (Mode A):
            Hardware S1 bypass: SCTLR=0x0A9F00E0 (CCA) / 0x000000E0 (Non-CCA).
    - Full 4-level 4 KiB-granule S1 page table engine (arch_mmu_*)

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#ifndef __NP05J_HAL_IOMMU_CORE_H__
#define __NP05J_HAL_IOMMU_CORE_H__

#ifdef NP05J_HOST_TEST
  #include <stddef.h>
  #include <stdint.h>
#else
  #include <Base.h>
  typedef UINT8  uint8_t;
  typedef UINT16 uint16_t;
  typedef UINT32 uint32_t;
  typedef UINT64 uint64_t;
  typedef INT32  int32_t;
  typedef UINTN  size_t;
#endif

#ifndef NP05J_BYPASS_USE_S1_IDENTITY
#define NP05J_BYPASS_USE_S1_IDENTITY 1
#endif

#define NP05J_HAL_IOMMU_REVISION        0x0000000000010002ULL

/* Return codes matching BOOT.MXF.2.5.1 prot_inc/HALIOMMU.h */
#define NP05J_IOMMU_ERR_OK                         0U
#define NP05J_IOMMU_ERR_GENERIC_ERROR              1U
#define NP05J_IOMMU_ERR_INVALID_PARAM              2U
#define NP05J_IOMMU_ERR_NULL_POINTER               3U
#define NP05J_IOMMU_ERR_OUT_OF_RANGE               4U
#define NP05J_IOMMU_ERR_REDUNDANT_CONFIGURATION    5U
#define NP05J_IOMMU_ERR_MAP_FAILED                 13U
#define NP05J_IOMMU_ERR_UNMAP_FAILED               14U
#define NP05J_IOMMU_ERR_MALLOC_FAILED              19U
#define NP05J_IOMMU_ERR_GET_IORT_INFO_FAILED       20U
#define NP05J_IOMMU_ERR_UNSUPPORTED_INSTANCE       21U
#define NP05J_IOMMU_ERR_DOMAIN_IN_USE              22U
#define NP05J_IOMMU_ERR_SID_NOT_FOUND              23U
#define NP05J_IOMMU_ERR_BAD_ADDRESS                30U
#define NP05J_IOMMU_ERR_PTE_NOT_FOUND              31U

/* Bypass types & VMSA enums */
#define NP05J_IOMMU_NON_CCA_DOMAIN_TYPE            0U
#define NP05J_IOMMU_CCA_DOMAIN_TYPE                1U
#define NP05J_IOMMU_DOMAIN_TYPE_INVALID            2U

#define NP05J_IOMMU_ARM_ARCH_AARCH64               0U
#define NP05J_IOMMU_ARM_ARCH_INVALID               1U

/* Arch MMU flags (EFIHALIOMMUProtocol.h) */
#define NP05J_IOMMU_FLAG_CACHED                    (0U << 0)
#define NP05J_IOMMU_FLAG_UNCACHED                  (1U << 0)
#define NP05J_IOMMU_FLAG_UNCACHED_DEVICE           (2U << 0)
#define NP05J_IOMMU_FLAG_CACHE_MASK                (3U << 0)
#define NP05J_IOMMU_FLAG_PERM_USER                 (1U << 2)
#define NP05J_IOMMU_FLAG_PERM_RO                   (1U << 3)
#define NP05J_IOMMU_FLAG_PERM_NO_EXECUTE           (1U << 4)
#define NP05J_IOMMU_FLAG_NS                        (1U << 5)

/* SMMUv2 Bypass & Mode B S1-Identity Constants (CFIE BIT5 intentionally cleared to prevent fault IRQ storms) */
#define NP05J_IOMMU_BYPASS_NON_CCA_SCTLR           0x000000C0U
#define NP05J_IOMMU_BYPASS_CCA_SCTLR               0x0A9F00C0U

#define NP05J_IOMMU_S1_MAIR0                       0x44FF0400U
#define NP05J_IOMMU_S1_MAIR1                       0x00000000U
#define NP05J_IOMMU_S1_CCA_TCR                     0x00802010U
#define NP05J_IOMMU_S1_NON_CCA_TCR                 0x00800010U
#define NP05J_IOMMU_S1_TCR2                        0x0003C072U
#define NP05J_IOMMU_S1_CCA_SCTLR                   0x0A800007U
#define NP05J_IOMMU_S1_NON_CCA_SCTLR               0x00000007U

/* APPS_SMMU (0x15000000) HLOS dynamic windows matching qciommu8750 v1.0.0.0 & hyp.img IORT */
#define SM8750_KGSL_SMMU_BASE                      0x03DA0000ULL
#define SM8750_APPS_SMMU_HLOS_CB_MIN               6U
#define SM8750_APPS_SMMU_HLOS_CB_MAX               82U
#define SM8750_APPS_SMMU_HLOS_SMR_MIN              6U
#define SM8750_APPS_SMMU_HLOS_SMR_MAX              126U
#define SM8750_APPS_SMMU_MDP_SID                   0x0800U
#define SM8750_APPS_SMMU_MDP_MASK                  0x0002U
#define NP05J_IOMMU_CB_SCTLR_CFIE                  (1U << 5)
#define NP05J_IOMMU_CB_FSR_FAULT_MASK              0xC00001FFU

/* Hardware Register Offsets (ARM MMU-500 / SMMUv2) */
#define SMMU_GR0_IDR0                              0x0020U
#define SMMU_GR0_IDR1                              0x0024U
#define SMMU_GR0_IDR2                              0x0028U
#define SMMU_GR0_SMR(n)                            (0x0800U + ((n) * 4U))
#define SMMU_GR0_S2CR(n)                           (0x0C00U + ((n) * 4U))

#define SMMU_GR1_OFF                               0x1000U
#define SMMU_GR1_CBAR_OFF(gr1, n)                  ((gr1) + 0x0000U + ((n) * 4U))
#define SMMU_GR1_CBA2R_OFF(gr1, n)                 ((gr1) + 0x0800U + ((n) * 4U))
#define SMMU_GR1_CBAR(n)                           SMMU_GR1_CBAR_OFF (SMMU_GR1_OFF, (n))
#define SMMU_GR1_CBA2R(n)                          SMMU_GR1_CBA2R_OFF (SMMU_GR1_OFF, (n))

#define SMMU_CB_SCTLR                              0x0000U
#define SMMU_CB_TCR2                               0x0010U
#define SMMU_CB_TTBR0_LO                           0x0020U
#define SMMU_CB_TTBR0_HI                           0x0024U
#define SMMU_CB_TTBR1_LO                           0x0028U
#define SMMU_CB_TTBR1_HI                           0x002CU
#define SMMU_CB_TCR                                0x0030U
#define SMMU_CB_MAIR0                              0x0038U
#define SMMU_CB_MAIR1                              0x003CU
#define SMMU_CB_FSR                                0x0058U
#define SMMU_CB_FAR0                               0x0060U
#define SMMU_CB_FAR1                               0x0064U
#define SMMU_CB_FSYNR0                             0x0068U
#define SMMU_CB_TLBIVA                             0x0600U
#define SMMU_CB_TLBIALL                            0x0618U
#define SMMU_CB_TLBSYNC                            0x07F0U
#define SMMU_CB_TLBSTATUS                          0x07F4U

/* SM8750 SMMU physical bases */
#define SM8750_APPS_SMMU_BASE                      0x15000000ULL
#define SM8750_GPU_SMMU_BASE                       0x03DA0000ULL

#define NP05J_IOMMU_INVALID_CB                     0xFFFFFFFFU
#define NP05J_IOMMU_MAX_DEVICES                    32U
#define NP05J_IOMMU_MAX_MAPPINGS                   16U
#define NP05J_IOMMU_MAX_INSTANCES                  4U
#define NP05J_IOMMU_MAX_DOMAINS                    32U
#define NP05J_IOMMU_MAX_ATTACH_PER_INST            16U
#define NP05J_IOMMU_MAX_PENDING_ATTACH             16U
#define NP05J_IOMMU_CLIENT_NAME_MAX                32U

/* ABI-exact structs mirroring QcomSdkPkg prot_inc/HALIOMMU.h */
typedef struct {
  uint64_t TTBR0;
  uint64_t TTBR1;
  uint32_t MAIR0;
  uint32_t MAIR1;
  uint32_t SCTLR;
  uint32_t TCR;
  uint32_t TCR2;
} NP05J_HAL_IOMMU_DOMAIN_AARCH64;

typedef struct {
  uint32_t vmsa;
  union {
    NP05J_HAL_IOMMU_DOMAIN_AARCH64 domain_cfg64;
  } config;
} NP05J_HAL_IOMMU_DOMAIN_CONFIG;

typedef struct {
  uint32_t input_base;
  uint32_t num_ids;
  uint32_t output_base;
  uint64_t smmu_base;
} NP05J_IORT_MAPPING;

typedef struct {
  char               name[NP05J_IOMMU_CLIENT_NAME_MAX];
  uint32_t           num_mappings;
  NP05J_IORT_MAPPING mappings[NP05J_IOMMU_MAX_MAPPINGS];
} NP05J_IORT_DEVICE;

typedef struct {
  uint64_t base_addr;
  uint32_t gr1_off;
  uint32_t cb_space_off;
  uint32_t cb_stride;
  uint32_t num_cb;
  uint32_t num_smrg;
  uint32_t oas;
  uint8_t  hw_probed;
  uint64_t cb_alloc_mask[2];
} NP05J_SMMU_INSTANCE;

typedef struct {
  uint64_t Base;
  uint64_t Size;
  uint64_t *TtVirt;
  uint64_t TtPhys;
} NP05J_ARCH_ASPACE;

typedef struct {
  uint8_t  Used;
  uint32_t InstIdx;
  uint32_t CbIdx;
  uint32_t RefCount;
  uint32_t StreamIds[NP05J_IOMMU_MAX_ATTACH_PER_INST];
  uint32_t StreamRefCount[NP05J_IOMMU_MAX_ATTACH_PER_INST];
  uint8_t  StreamUsed[NP05J_IOMMU_MAX_ATTACH_PER_INST];
} NP05J_DOMAIN_INST_BINDING;

typedef struct {
  uint8_t  Used;
  char     ClientName[NP05J_IOMMU_CLIENT_NAME_MAX];
  uint32_t Arid;
  uint32_t Mask;
} NP05J_PENDING_ATTACH;

typedef struct {
  uint8_t                       Used;
  uint8_t                       Configured;
  uint8_t                       IsBypass;
  uint32_t                      BypassType;
  uint32_t                      PtType;
  uint32_t                      RefCount;
  NP05J_HAL_IOMMU_DOMAIN_CONFIG Config;
  NP05J_DOMAIN_INST_BINDING     Inst[NP05J_IOMMU_MAX_INSTANCES];
  NP05J_PENDING_ATTACH          Pending[NP05J_IOMMU_MAX_PENDING_ATTACH];
  void                         *FaultHandler;
  void                         *FaultContext;
} NP05J_HAL_IOMMU_DOMAIN;

typedef struct {
  void     *Ctx;
  uint32_t (*MmioRead32)(void *Ctx, uint64_t Base, uint32_t Offset);
  void     (*MmioWrite32)(void *Ctx, uint64_t Base, uint32_t Offset, uint32_t Val);
  void     (*DataSyncBarrier)(void *Ctx);
  void    *(*AllocPage4K)(void *Ctx);
  void     (*FreePage4K)(void *Ctx, void *Page);
  void     (*CleanPage4K)(void *Ctx, void *Page);
  void    *(*AllocPool)(void *Ctx, size_t Size);
  void     (*FreePool)(void *Ctx, void *Ptr);
  uint64_t (*VirtToPhys)(void *Ctx, const void *Ptr);
  void    *(*PhysToVirt)(void *Ctx, uint64_t Phys);
  void     (*StallUs)(void *Ctx, uint32_t Us);
} NP05J_HAL_IOMMU_OPS;

typedef struct {
  uint32_t            Initialized;
  NP05J_HAL_IOMMU_OPS Ops;
  NP05J_IORT_DEVICE   Devices[NP05J_IOMMU_MAX_DEVICES];
  uint32_t            NumDevices;
  NP05J_SMMU_INSTANCE Instances[NP05J_IOMMU_MAX_INSTANCES];
  uint32_t            NumInstances;
  NP05J_HAL_IOMMU_DOMAIN Domains[NP05J_IOMMU_MAX_DOMAINS];
  uint64_t           *BypassIdentL0[2];
  uint64_t           *BypassIdentL1[2];
} NP05J_HAL_IOMMU_STATE;

void     Np05jIommuCoreInit(NP05J_HAL_IOMMU_STATE *State, const NP05J_HAL_IOMMU_OPS *Ops);
void     Np05jIommuLoadSm8750FallbackIort(NP05J_HAL_IOMMU_STATE *State);
uint32_t Np05jIommuRegisterMapping(
  NP05J_HAL_IOMMU_STATE *State,
  const char            *DevName,
  uint32_t               InputBase,
  uint32_t               NumIds,
  uint32_t               OutputBase,
  uint64_t               SmmuBase
  );

uint32_t Np05jIommuDomainCreate(NP05J_HAL_IOMMU_STATE *State, void **OutDomain);
uint32_t Np05jIommuDomainDelete(NP05J_HAL_IOMMU_STATE *State, void *Domain);
uint32_t Np05jIommuDomainAttachDevice(NP05J_HAL_IOMMU_STATE *State, void *Domain, void *ClientHandle, uint32_t Arid, uint32_t Mask);
uint32_t Np05jIommuDomainDetachDevice(NP05J_HAL_IOMMU_STATE *State, void *Domain, void *ClientHandle, uint32_t Arid, uint32_t Mask);
uint32_t Np05jIommuDomainConfigure(NP05J_HAL_IOMMU_STATE *State, void *Domain, const NP05J_HAL_IOMMU_DOMAIN_CONFIG *Cfg);
uint32_t Np05jIommuFlushDomain(NP05J_HAL_IOMMU_STATE *State, void *Domain);
uint32_t Np05jIommuFlushDomainVaList(NP05J_HAL_IOMMU_STATE *State, void *Domain, uint8_t LastLevel, uint32_t Count, const uint64_t *VaList);
uint32_t Np05jIommuRegisterFaultHandler(NP05J_HAL_IOMMU_STATE *State, void *Domain, void *Handler, void *Context);
uint32_t Np05jIommuConfigureBypassDomain(NP05J_HAL_IOMMU_STATE *State, void *Domain, uint32_t BypassType);
uint32_t Np05jIommuIdiomDetach(NP05J_HAL_IOMMU_STATE *State, void *ClientHandle, uint32_t Arid, uint32_t Mask);

uint32_t Np05jIommuArchMmuInitAspace(NP05J_HAL_IOMMU_STATE *State, void **OutAspace, uint64_t Base, size_t Size);
uint32_t Np05jIommuArchMmuDestroyAspace(NP05J_HAL_IOMMU_STATE *State, void *Aspace);
uint32_t Np05jIommuArchMmuMap(NP05J_HAL_IOMMU_STATE *State, void *Aspace, uint64_t Vaddr, uint64_t Paddr, uint32_t Count, uint32_t Flags);
uint32_t Np05jIommuArchMmuUnmap(NP05J_HAL_IOMMU_STATE *State, void *Aspace, uint64_t Vaddr, uint32_t Count);
uint32_t Np05jIommuDomainUpdateAspace(NP05J_HAL_IOMMU_STATE *State, NP05J_HAL_IOMMU_DOMAIN_CONFIG *Cfg, void *Aspace);

uint32_t Np05jIommuReadDomainCbFault(
  NP05J_HAL_IOMMU_STATE *State,
  void                  *Domain,
  uint32_t               BindingIdx,
  uint32_t              *OutCbIdx,
  uint32_t              *OutFsr,
  uint64_t              *OutFar,
  uint32_t              *OutFsynr0
  );

uint32_t Np05jIommuQuiesceDomainCbForEbs(
  NP05J_HAL_IOMMU_STATE *State,
  void                  *Domain,
  uint32_t               BindingIdx
  );

uint32_t Np05jIommuGetDomainSummary(
  const NP05J_HAL_IOMMU_STATE *State,
  const void                  *Domain,
  uint32_t                    *OutCbIdx,
  uint64_t                    *OutTtbr0,
  uint32_t                    *OutSctlr,
  uint32_t                    *OutTcr,
  uint32_t                    *OutTcr2
  );

#endif /* __NP05J_HAL_IOMMU_CORE_H__ */
