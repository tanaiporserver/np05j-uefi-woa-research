/*
 * np05j_smmu500.c — Real-Hardware ARM SMMU-500 (QSMMUv500) DMA_IOMMU_INTERFACE v1 Provider
 * for Qualcomm SM8750P (nubia REDMAGIC Astra / NP05J) kgsl_smmu @ 0x03DA0000 (v10.27 / hyp.img IORT parity).
 *
 * Why this exists:
 *   On Windows 11 24H2 ARM64 (Build 26100/26300), ntoskrnl!HalpIommuInitializeAll
 *   hardcodes HalpIommuMode = 1 (SMMUv3 only) and skips all ACPI IORT Type 3 (SMMUv2)
 *   nodes when running at EL1 without Hyper-V (hvaa64.exe). On Android/Gunyah devices
 *   like NP05J, Windows runs at EL1, so IoGetIommuInterface -> DomainCreate fails and
 *   qciommu8480.sys (IMM0) fails with Code 31 (0xC0000001). Without kgsl_smmu Stage-1
 *   translation for GMU (SID 5) and Adreno 830v2 (SID 0,1,2,4,7), GMU hits an immediate
 *   Unidentified Stream Fault (sGFSR=0x80000002) on 0x03DA0000 -> ZTE RAMDUMP.
 *
 * What this driver does:
 *   - Kernel Export Driver loaded synchronously by qciommu8480.sys.
 *   - kgsl_smmu @ 0x03DA0000 (Span 0x40000 = NP05J vendor_boot DTS reg <0x3da0000 0x40000>,
 *     25 CBs, 32 SMRs, HLOS-writable at EL1): GPU/GMU Stage-1 CBs + deferred-safe SMR/S2CR bindings.
 *   - apps_smmu @ 0x15000000 (Span 0x100000 = NP05J vendor_boot DTS reg <0x15000000 0x100000>;
 *     GR0/GR1 in the low half, CB space at NUMPAGE*PAGESIZE = +0x80000):
 *       * Display HLOS (ARID 0x00030000/01): reuses the XBL-handed-off SID 0x800 CB (read-only GR0/GR1
 *         probe; only the CB page is reprogrammed; ZERO GR0 SMR/S2CR writes for Display/MdpCb!).
 *       * Audio / ADSP FastRPC / CDSP NPU / Sensors / Crypto / Video / EVA / Camera / QDSS HLOS ARIDs:
 *         dynamically allocated free CBs >= 6 (CBA2R/CBAR RMW + CB page) and unused, non-preserved
 *         SMR/S2CR slots only, individually gated via HKLM\...\Services\np05j_smmu500\EnableMask.
 *       * NEVER writes sCR0, sGFSR, TLBIALLH, CB_ACTLR, Display CB SMR/S2CR/GR1, any XBL/TZ-preserved
 *         SMR, or any CP_P/CP_B/CP_NP (VMID 0x09/0x0A/0x0B) secure stream or absent Video AV1E (0x1B).
 *   - Programs real ARMv8L Stage-1 Context Banks (CBA2R, CBAR, TCR2, TCR, TTBR0, TTBR1, MAIR0,
 *     MAIR1, SCTLR=0x14D; CB_ACTLR left as configured by XBL/TZ) and SMR/S2CR stream bindings
 *     using the exact page tables already built by qciommu8480.sys and passed via DomainConfigure().
 */

#include <stdint.h>
#include <stddef.h>

typedef int32_t  NTSTATUS;
typedef uint8_t  UCHAR, BOOLEAN, KIRQL;
typedef uint16_t USHORT;
typedef uint32_t ULONG;
typedef uint64_t ULONG64, ULONGLONG, SIZE_T, ULONG_PTR;
typedef int64_t  LONGLONG;
typedef void    *PVOID, *HANDLE;

typedef union _LARGE_INTEGER {
    struct {
        ULONG LowPart;
        int32_t HighPart;
    };
    LONGLONG QuadPart;
} LARGE_INTEGER, PHYSICAL_ADDRESS;

typedef struct _UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    uint16_t *Buffer;
} UNICODE_STRING, *PUNICODE_STRING;

typedef struct _OBJECT_ATTRIBUTES {
    ULONG Length;
    HANDLE RootDirectory;
    PUNICODE_STRING ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OBJECT_ATTRIBUTES, *POBJECT_ATTRIBUTES;

typedef struct _KEY_VALUE_PARTIAL_INFORMATION {
    ULONG TitleIndex;
    ULONG Type;
    ULONG DataLength;
    UCHAR Data[1];
} KEY_VALUE_PARTIAL_INFORMATION;

typedef struct _DRIVER_OBJECT DRIVER_OBJECT, *PDRIVER_OBJECT;
typedef struct _DEVICE_OBJECT DEVICE_OBJECT, *PDEVICE_OBJECT;
typedef struct _MDL MDL, *PMDL;
typedef ULONG_PTR KSPIN_LOCK, *PKSPIN_LOCK;

#define STATUS_SUCCESS                ((NTSTATUS)0x00000000L)
#define STATUS_UNSUCCESSFUL           ((NTSTATUS)0xC0000001L)
#define STATUS_NOT_IMPLEMENTED        ((NTSTATUS)0xC0000002L)
#define STATUS_INVALID_PARAMETER      ((NTSTATUS)0xC000000DL)
#define STATUS_INSUFFICIENT_RESOURCES ((NTSTATUS)0xC000009AL)
#define STATUS_DEVICE_BUSY            ((NTSTATUS)0x80000011L)

#define OBJ_CASE_INSENSITIVE          0x00000040U
#define OBJ_KERNEL_HANDLE             0x00000200U
#define KEY_QUERY_VALUE               0x00000001U
#define REG_DWORD_TYPE                4U
#define KEY_VALUE_PARTIAL_INFO_CLASS  2U

#define PAGE_READWRITE 0x04U
#define PAGE_NOCACHE   0x200U
#define POOL_FLAG_NON_PAGED 0x0000000000000040ULL
#define NP05J_SMMU_TAG 0x554D534EU /* 'NSMU' */

/* ntoskrnl.exe imports */
__declspec(dllimport) PVOID ExAllocatePool2(ULONG64 Flags, SIZE_T NumberOfBytes, ULONG Tag);
__declspec(dllimport) void  ExFreePoolWithTag(PVOID P, ULONG Tag);
__declspec(dllimport) void  KeInitializeSpinLock(PKSPIN_LOCK SpinLock);
__declspec(dllimport) KIRQL KeAcquireSpinLockRaiseToDpc(PKSPIN_LOCK SpinLock);
__declspec(dllimport) void  KeReleaseSpinLock(PKSPIN_LOCK SpinLock, KIRQL NewIrql);
__declspec(dllimport) PVOID MmMapIoSpaceEx(PHYSICAL_ADDRESS PhysicalAddress, SIZE_T NumberOfBytes, ULONG Protect);
__declspec(dllimport) void  MmUnmapIoSpace(PVOID BaseAddress, SIZE_T NumberOfBytes);
#ifdef NP05J_DEBUG_LOG
__declspec(dllimport) ULONG DbgPrintEx(ULONG ComponentId, ULONG Level, const char *Format, ...);
#else
#define DbgPrintEx(...) ((ULONG)0)
#endif
__declspec(dllimport) NTSTATUS ZwOpenKey(HANDLE *KeyHandle, ULONG DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes);
__declspec(dllimport) NTSTATUS ZwQueryValueKey(HANDLE KeyHandle, PUNICODE_STRING ValueName, ULONG KeyValueInformationClass, PVOID KeyValueInformation, ULONG Length, ULONG *ResultLength);
__declspec(dllimport) NTSTATUS ZwClose(HANDLE Handle);

/* WDK DMA_IOMMU_INTERFACE Version 1 structures (exact ARM64 layout verified against qciommu8480.sys) */
typedef struct _IOMMU_DMA_DOMAIN *PIOMMU_DMA_DOMAIN;

typedef enum _DOMAIN_CONFIGURATION_ARCH {
    DomainConfigurationArm64 = 0,
    DomainConfigurationInvalid = 1
} DOMAIN_CONFIGURATION_ARCH;

typedef struct _DOMAIN_CONFIGURATION_ARM64 {
    PHYSICAL_ADDRESS Ttbr0;       /* +0x00 */
    PHYSICAL_ADDRESS Ttbr1;       /* +0x08 */
    ULONG Mair0;                  /* +0x10 */
    ULONG Mair1;                  /* +0x14 */
    UCHAR InputSize0;             /* +0x18 (VA bit-width 25..48, e.g. 32 or 39; ARMv8 TCR T0SZ = 64 - InputSize0) */
    UCHAR InputSize1;             /* +0x19 (VA bit-width 25..48; ARMv8 TCR T1SZ = 64 - InputSize1) */
    BOOLEAN CoherentTableWalks;   /* +0x1A */
    BOOLEAN TranslationEnabled;   /* +0x1B */
} DOMAIN_CONFIGURATION_ARM64;

typedef struct _DOMAIN_CONFIGURATION {
    DOMAIN_CONFIGURATION_ARCH Type; /* +0x00 (4 bytes + 4 bytes padding) */
    union {
        DOMAIN_CONFIGURATION_ARM64 Arm64; /* +0x08 */
    };
} DOMAIN_CONFIGURATION, *PDOMAIN_CONFIGURATION;

typedef struct _DMA_IOMMU_INTERFACE {
    ULONG Version; /* +0x00 (+4B pad) */
    NTSTATUS (*DomainCreate)(BOOLEAN IsRemappingDomain, PIOMMU_DMA_DOMAIN *DomainOut);
    NTSTATUS (*DomainDelete)(PIOMMU_DMA_DOMAIN Domain);
    NTSTATUS (*DomainAttachDevice)(PIOMMU_DMA_DOMAIN Domain, PDEVICE_OBJECT Pdo, ULONG InputMappingIdBase, ULONG MappingCount);
    NTSTATUS (*DomainDetachDevice)(PIOMMU_DMA_DOMAIN Domain, PDEVICE_OBJECT Pdo, ULONG InputMappingId);
    NTSTATUS (*FlushDomain)(PIOMMU_DMA_DOMAIN Domain);
    NTSTATUS (*FlushDomainByVaList)(PIOMMU_DMA_DOMAIN Domain, BOOLEAN LastLevel, ULONG Number, PVOID VaList);
    NTSTATUS (*QueryInputMappings)(PDEVICE_OBJECT Pdo, PVOID Buffer, ULONG BufferLength, ULONG *ReturnLength);
    NTSTATUS (*MapLogicalRange)(PIOMMU_DMA_DOMAIN Domain, ULONG Permissions, PMDL Mdl, ULONG64 LogicalAddress);
    NTSTATUS (*UnmapLogicalRange)(PIOMMU_DMA_DOMAIN Domain, ULONG64 LogicalAddress, SIZE_T NumberOfPages);
    NTSTATUS (*MapIdentityRange)(PIOMMU_DMA_DOMAIN Domain, ULONG Permissions, PMDL Mdl);
    NTSTATUS (*UnmapIdentityRange)(PIOMMU_DMA_DOMAIN Domain, PMDL Mdl);
    NTSTATUS (*SetDeviceFaultReporting)(PDEVICE_OBJECT Pdo, ULONG InputMappingIdBase, BOOLEAN Enable, PVOID FaultConfig);
    NTSTATUS (*DomainConfigure)(PIOMMU_DMA_DOMAIN Domain, PDOMAIN_CONFIGURATION Configuration);
} DMA_IOMMU_INTERFACE, *PDMA_IOMMU_INTERFACE;

/* Hardware constants for SM8750P (NP05J) kgsl_smmu (QSMMUv500 / ARM SMMU-500) */
#define KGSL_SMMU_PA        0x03DA0000ULL
#define KGSL_SMMU_SPAN      0x00040000ULL
#define KGSL_SMMU_MAX_CB    32U
#define KGSL_SMMU_MAX_SMR   64U
#define KGSL_SMMU_ACTLR_VAL 0x0000032BU /* sm8750-nubia-np05j.dtb qcom,actlr = <0x0 0x3ff 0x32b> */

/*
 * Per-subsystem feature bitmask (overridable via REG_DWORD HKLM\SYSTEM\CurrentControlSet\Services\np05j_smmu500\EnableMask
 * or ...\np05j_smmu500\Parameters\EnableMask). Allows isolating CDSP (Gunyah EL2 0x0C00 policy) or enabling Wave 2-4
 * HLOS clients (Crypto/Video/EVA/Camera/QDSS) without recompiling.
 */
#define SMMU_EN_DISPLAY          (1U << 0)  /* 0x001: Display HLOS (MdpCb, 32-bit mdp_hf_qtb) */
#define SMMU_EN_AUDIO            (1U << 1)  /* 0x002: LPASS Audio HLOS (32-bit lpass_qtb) */
#define SMMU_EN_ADSP             (1U << 2)  /* 0x004: ADSP FastRPC HLOS (32-bit lpass_qtb) */
#define SMMU_EN_CDSP             (1U << 3)  /* 0x008: CDSP NPU HLOS (34-bit nsp_qtb) */
#define SMMU_EN_SENSORS          (1U << 4)  /* 0x010: Sensors QUP SSC HLOS (32-bit lpass_qtb) */
#define SMMU_EN_CRYPTO           (1U << 5)  /* 0x020: Crypto QCE0 HLOS (36-bit anoc_qtb) */
#define SMMU_EN_VIDEO            (1U << 6)  /* 0x040: Video Iris HLOS (36-bit sf_qtb) */
#define SMMU_EN_EVA              (1U << 7)  /* 0x080: EVA/CVP HLOS (36-bit sf_qtb) */
#define SMMU_EN_CAMERA           (1U << 8)  /* 0x100: Camera IFE/ICP/CDM/JPEG HLOS (36-bit cam_hf_qtb) */
#define SMMU_EN_QDSS             (1U << 9)  /* 0x200: QDSS ETR HLOS (36-bit anoc_qtb) */
#define SMMU_EN_SOCCP            (1U << 10) /* 0x400: SOCCP HLOS (36-bit anoc_qtb, hyp.img IORT 0x0562/0x1) */
#define SMMU_ENABLE_MASK_DEFAULT (SMMU_EN_DISPLAY | SMMU_EN_AUDIO | SMMU_EN_ADSP | SMMU_EN_CDSP | SMMU_EN_SENSORS)

/* SM8750P apps_smmu @ 0x15000000:
 *   - Display HLOS (ARID 0x00030000/01): READ-ONLY GR0 scan for XBL-handed-off SID 0x800 CB (CB 2).
 *     STRICT EL1 GUARD (v10.25+): NEVER writes any apps_smmu GR0 SMR/S2CR targeting Display/MdpCb!
 *   - Audio HLOS   (ARID 0x07030000/20): S1_AUDIO_1 + S1_AUDIO_USB (32-bit lpass_qtb).
 *   - ADSP FastRPC (ARID 0x17030000..A0): S1_ADSP_1..6 (32-bit lpass_qtb).
 *   - CDSP NPU     (ARID 0x18030000..140): S1_COMPUTE_1..8,10..12 (34-bit nsp_qtb).
 *   - Sensors SSC  (ARID 0x16030000/20): S1_QUP_SSC_GSI = 0x10D6, S1_QUP_SSC_SE = 0x10C3 (SM8750 SE+0x13=GSI!).
 *   - Wave 2-4 opt-in HLOS clients (gated via EnableMask): Crypto QCE0 (0x480/0x481), Video Iris (0x1940/0x1947),
 *     EVA/CVP (0x1920/0x20), Camera IFE/ICP/CDM/JPEG (0x1820/0x1800+0xC0/0x1980/0x1860/0x1C00/0x18A0), QDSS (0x4E0/0x500).
 *   - CP_P/CP_B/CP_NP secure ARIDs (VMID 0x09/0x0A/0x0B) & Video AV1E (0x1B, absent on SM8750) stay software no-ops.
 *   - All HLOS clients use free CBs >= 6 & unused non-preserved SMRs only.
 *   - NEVER writes sCR0, sGFSR, TLBIALLH, CB_ACTLR, Display CB SMR/S2CR/GR1, or any TZ/XBL preserved SMR/CB!
 *
 * APPS_SMMU_SPAN MUST stay 0x100000 (vendor_boot_6.dts apps-smmu@15000000 reg = <0x15000000 0x100000>).
 */
#define APPS_SMMU_PA          0x15000000ULL
#define APPS_SMMU_SPAN        0x00100000ULL
#define APPS_SMMU_MAX_CB      112U
#define APPS_SMMU_HLOS_CB_MIN 6U
#define APPS_SMMU_HLOS_CB_MAX 82U
#define APPS_SMMU_MAX_SMR     160U
#define APPS_SMMU_MDP_SID    0x0800U
#define ARID_DISPLAY_HLOS    0x00030000U
#define ARID_AUDIO_HLOS      0x07030000U
#define APPS_DOM_MAX_SMRS    16U
#define APPS_DOM_MAX_PENDING 8U

typedef struct _APPS_SMMU_SMR_PAIR {
    uint16_t Sid;
    uint16_t Mask;
} APPS_SMMU_SMR_PAIR;

typedef struct _APPS_SMMU_CLIENT {
    ULONG              AridBase;    /* matched against (InputMappingIdBase & 0xFFFFFFE0U) */
    ULONG              EnableBit;   /* SMMU_EN_* bitmask flag */
    UCHAR              MaxIovaBits; /* QTB qcom,iova-width ceiling from SM8750 vendor_boot_5.dts */
    UCHAR              NumSmrs;
    APPS_SMMU_SMR_PAIR Smrs[5];
} APPS_SMMU_CLIENT;

/* Exact SM8750 NP05J hyp.img Embedded IORT + qciommuext8480.inf HLOS StreamIDs (31 clients, 77 SMRs, 0 overlaps!) */
static const APPS_SMMU_CLIENT g_AppsHlosClients[] = {
    /* LPASS Audio HLOS (S1_AUDIO_1 + S1_AUDIO_USB, lpass_qtb 32-bit) */
    { 0x07030000U, SMMU_EN_AUDIO,   32U, 2U, { {0x1001U, 0x0080U}, {0x1041U, 0x0020U} } },
    { 0x07030020U, SMMU_EN_AUDIO,   32U, 1U, { {0x100BU, 0x0000U} } },
    /* ADSP FastRPC HLOS (S1_ADSP_1..6 -> sensor_pd / adsprpcd / libadsprpc, lpass_qtb 32-bit) */
    { 0x17030000U, SMMU_EN_ADSP,    32U, 2U, { {0x1003U, 0x0080U}, {0x1043U, 0x0020U} } },
    { 0x17030020U, SMMU_EN_ADSP,    32U, 2U, { {0x1004U, 0x0080U}, {0x1044U, 0x0020U} } },
    { 0x17030040U, SMMU_EN_ADSP,    32U, 2U, { {0x1005U, 0x0080U}, {0x1045U, 0x0020U} } },
    { 0x17030060U, SMMU_EN_ADSP,    32U, 2U, { {0x1006U, 0x0080U}, {0x1046U, 0x0020U} } },
    { 0x17030080U, SMMU_EN_ADSP,    32U, 3U, { {0x1007U, 0x0040U}, {0x1067U, 0x0000U}, {0x1087U, 0x0000U} } },
    { 0x170300A0U, SMMU_EN_ADSP,    32U, 2U, { {0x1008U, 0x0080U}, {0x1048U, 0x0020U} } },
    /* CDSP Hexagon V79 NPU FastRPC HLOS (S1_COMPUTE_1..8, 10..12 -> qcnspmcdm8480 / libcdsprpc, nsp_qtb 34-bit)
     * v10.27 hyp.img IORT parity: added 0x1961 to S1_COMPUTE_1 & moved misplaced 0x0C2E from D (0x18030040) to E (0x18030060) */
    { 0x18030000U, SMMU_EN_CDSP,    34U, 4U, { {0x1961U, 0x0000U}, {0x19C1U, 0x0000U}, {0x0C21U, 0x0000U}, {0x0C01U, 0x0040U} } },
    { 0x18030080U, SMMU_EN_CDSP,    34U, 4U, { {0x1962U, 0x0000U}, {0x0C02U, 0x0020U}, {0x0C42U, 0x0000U}, {0x19C2U, 0x0000U} } },
    { 0x180300A0U, SMMU_EN_CDSP,    34U, 4U, { {0x1963U, 0x0000U}, {0x0C23U, 0x0000U}, {0x0C03U, 0x0040U}, {0x19C3U, 0x0000U} } },
    { 0x180300C0U, SMMU_EN_CDSP,    34U, 4U, { {0x1964U, 0x0000U}, {0x0C24U, 0x0000U}, {0x0C04U, 0x0040U}, {0x19C4U, 0x0000U} } },
    { 0x180300E0U, SMMU_EN_CDSP,    34U, 4U, { {0x1965U, 0x0000U}, {0x0C25U, 0x0000U}, {0x0C05U, 0x0040U}, {0x19C5U, 0x0000U} } },
    { 0x18030100U, SMMU_EN_CDSP,    34U, 4U, { {0x1966U, 0x0000U}, {0x0C06U, 0x0020U}, {0x0C46U, 0x0000U}, {0x19C6U, 0x0000U} } },
    { 0x18030120U, SMMU_EN_CDSP,    34U, 4U, { {0x1967U, 0x0000U}, {0x0C27U, 0x0000U}, {0x0C07U, 0x0040U}, {0x19C7U, 0x0000U} } },
    { 0x18030140U, SMMU_EN_CDSP,    34U, 4U, { {0x1968U, 0x0000U}, {0x0C08U, 0x0020U}, {0x0C48U, 0x0000U}, {0x19C8U, 0x0000U} } },
    { 0x18030020U, SMMU_EN_CDSP,    34U, 4U, { {0x196CU, 0x0000U}, {0x0C2CU, 0x0000U}, {0x0C0CU, 0x0040U}, {0x19CCU, 0x0000U} } },
    { 0x18030040U, SMMU_EN_CDSP,    34U, 4U, { {0x196DU, 0x0000U}, {0x0C0DU, 0x0020U}, {0x0C4DU, 0x0000U}, {0x19CDU, 0x0000U} } },
    { 0x18030060U, SMMU_EN_CDSP,    34U, 4U, { {0x196EU, 0x0000U}, {0x0C2EU, 0x0000U}, {0x0C0EU, 0x0040U}, {0x19CEU, 0x0000U} } },
    /* Sensors QUP SSC HLOS (SM8750 QUP invariant: SE = 0x..3, GSI = SE + 0x13 -> 0x10D6=GSI, 0x10C3=SE!) */
    { 0x16030000U, SMMU_EN_SENSORS, 32U, 1U, { {0x10D6U, 0x0000U} } }, /* S1_QUP_SSC_GSI */
    { 0x16030020U, SMMU_EN_SENSORS, 32U, 1U, { {0x10C3U, 0x0000U} } }, /* S1_QUP_SSC_SE  */
    /* Wave 2-4 Opt-In HLOS Clients (enable via HKLM\...\Services\np05j_smmu500\EnableMask) */
    { 0x0C030000U, SMMU_EN_CRYPTO,  36U, 1U, { {0x0480U, 0x0000U} } }, /* S1_CRYPTO_KERNEL (QCE0) */
    { 0x0C030020U, SMMU_EN_CRYPTO,  36U, 1U, { {0x0481U, 0x0000U} } }, /* S1_CRYPTO_USER (qcom_cedev_ns_cb) */
    { 0x04030000U, SMMU_EN_VIDEO,   36U, 1U, { {0x1940U, 0x0000U} } }, /* S1_VIDEO_HLOS (non_secure_cb) */
    { 0x04030040U, SMMU_EN_VIDEO,   36U, 1U, { {0x1947U, 0x0000U} } }, /* S1_VIDEO_HLOS_P (non_secure_pixel_cb) */
    { 0x1A030000U, SMMU_EN_EVA,     36U, 1U, { {0x1900U, 0x0020U} } }, /* S1_EVA_HLOS (cvp_non_secure_cb; canonical 0x1900/0x20 == DTS 0x1920/0x20) */
    { 0x01030000U, SMMU_EN_CAMERA,  36U, 4U, { {0x1820U, 0x0000U}, {0x1800U, 0x00C0U}, {0x1980U, 0x0000U}, {0x1860U, 0x0000U} } }, /* S1_ICP_IPE_BPS_CDM */
    { 0x01030020U, SMMU_EN_CAMERA,  36U, 1U, { {0x1C00U, 0x0000U} } }, /* S1_IFE_HLOS */
    { 0x02030000U, SMMU_EN_CAMERA,  36U, 2U, { {0x18A0U, 0x0000U}, {0x18E0U, 0x0000U} } }, /* S1_JPEG_HLOS (hyp.img $CAMERA 0x18A0+0x18E0, Glymur JPGE=0x18E0) */
    { 0x19030000U, SMMU_EN_QDSS,    36U, 2U, { {0x04E0U, 0x0000U}, {0x0500U, 0x0000U} } }, /* S1_QDSS_ETR */
    { 0x1C030000U, SMMU_EN_SOCCP,   36U, 1U, { {0x0562U, 0x0001U} } }, /* S1_SOCCP_HLOS (hyp.img $SOCCP 0x0562/0x1 VMID=3) */
};

/* Global Register Space 0 offsets */
#define SMMU_GR0_sCR0       0x0000U
#define SMMU_GR0_IDR0       0x0020U
#define SMMU_GR0_IDR1       0x0024U
#define SMMU_GR0_IDR2       0x0028U
#define SMMU_GR0_sGFSR      0x0048U
#define SMMU_GR0_sTLBGSYNC  0x0070U
#define SMMU_GR0_sTLBGSTATUS 0x0074U
#define SMMU_GR0_SMR(n)     (0x0800U + ((n) * 4U))
#define SMMU_GR0_S2CR(n)    (0x0C00U + ((n) * 4U))

/* Global Register Space 1 offsets (relative to base + pagesize) */
#define SMMU_GR1_CBAR(n)    (0x0000U + ((n) * 4U))
#define SMMU_GR1_CBA2R(n)   (0x0800U + ((n) * 4U))

/* Context Bank register offsets (relative to cb_space + cb * pagesize) */
#define SMMU_CB_SCTLR       0x0000U
#define SMMU_CB_ACTLR       0x0004U
#define SMMU_CB_TCR2        0x0010U
#define SMMU_CB_TTBR0_LO    0x0020U
#define SMMU_CB_TTBR0_HI    0x0024U
#define SMMU_CB_TTBR1_LO    0x0028U
#define SMMU_CB_TTBR1_HI    0x002CU
#define SMMU_CB_TCR         0x0030U
#define SMMU_CB_MAIR0       0x0038U
#define SMMU_CB_MAIR1       0x003CU
#define SMMU_CB_FSR         0x0058U
#define SMMU_CB_TLBIVA      0x0600U
#define SMMU_CB_TLBIVAA     0x0608U /* All-ASID VA invalidation (ARMv8L VA64=1 safe for per-process ASIDs) */
#define SMMU_CB_TLBIASID    0x0610U
#define SMMU_CB_TLBIALL     0x0618U
#define SMMU_CB_TLBIVAL     0x0620U
#define SMMU_CB_TLBIVAAL    0x0628U /* All-ASID last-level VA invalidation */
#define SMMU_CB_TLBSYNC     0x07F0U
#define SMMU_CB_TLBSTATUS   0x07F4U

/* CB_SCTLR bits: M(0) | AFE(2) | AFFD(3) | CFRE(6) | HUPCF(8) (no CFIE=5 -> no unhandled fault IRQ storm) */
#define SMMU_CB_SCTLR_ENABLE 0x0000014DU

typedef struct _NP05J_SMMU_DOMAIN {
    ULONG    Magic;
    volatile int32_t  CbIndex;    /* -1 if not bound to hardware (atomic release/acquire) */
    volatile uint16_t Asid;       /* Active hardware ASID programmed into TTBR0/TTBR1[63:48] */
    BOOLEAN  Configured;
    volatile BOOLEAN AttachedHw;  /* Published last on attach / cleared first on detach/delete */
    volatile BOOLEAN IsAppsSmmu;  /* 1 = apps_smmu @ 0x15000000, 0 = kgsl_smmu @ 0x03DA0000 */
    BOOLEAN  IsAppsHlos;          /* 1 = apps_smmu dynamically allocated HLOS CB >= 6 */
    BOOLEAN  SharedKgslCb0;       /* 1 = sharing kgsl_smmu CB 0 via KgslCb0RefCount */
    UCHAR    MaxIovaBits;         /* QTB qcom,iova-width ceiling (32/34/36/48) for diagnostics */
    BOOLEAN  IovaWarned;
    ULONG    AttachedSidMask;     /* bitmask of HW-bound kgsl_smmu SIDs (0..31) */
    ULONG    PendingKgslSidMask;  /* bitmask of kgsl_smmu SIDs deferred until DomainConfigure() */
    ULONG    AppsSmrCount;
    ULONG    AppsAttachCount;
    int32_t  AppsSmrSlots[APPS_DOM_MAX_SMRS];
    ULONG    PendingHlosCount;
    ULONG    PendingHlosArids[APPS_DOM_MAX_PENDING];
    DOMAIN_CONFIGURATION_ARM64 Cfg;
} NP05J_SMMU_DOMAIN;

typedef struct _NP05J_APPS_SMMU_HW {
    BOOLEAN       Initialized;
    volatile int32_t Ready;
    KSPIN_LOCK    Lock;
    KSPIN_LOCK    CbLock[APPS_SMMU_MAX_CB];
    volatile uint8_t * volatile Base;
    ULONG         PageSize;
    ULONG         CbSpaceOff;
    ULONG         NumCb;
    ULONG         NumSmr;
    ULONG         UsableSmrs; /* NumSmr - 1: never touch final SMR slot (HALIOMMU.efi parity) */
    ULONG         Oas;
    BOOLEAN       HasVmid16;
    int32_t       MdpCb;     /* XBL DisplayDxe handoff CB for SID 0x800 (-1 if not found) */
    uint64_t      AllowedCbMask[2];
    uint64_t      CbUsedMask[2];
    BOOLEAN       SmrPreserved[APPS_SMMU_MAX_SMR];
    int32_t       SmrOwnerCb[APPS_SMMU_MAX_SMR];
} NP05J_APPS_SMMU_HW;

typedef struct _NP05J_SMMU_HW {
    BOOLEAN       Initialized;
    volatile int32_t Ready;
    KSPIN_LOCK    Lock;
    KSPIN_LOCK    CbLock[KGSL_SMMU_MAX_CB];
    volatile uint8_t * volatile Base;
    ULONG         PageSize;
    ULONG         CbSpaceOff;
    ULONG         NumCb;
    ULONG         NumSmr;
    ULONG         UsableSmrs; /* NumSmr - 1: never touch final SMR slot (HALIOMMU.efi parity) */
    ULONG         Oas;        /* IDR2.OAS (clamped <= 5 = 48-bit) */
    BOOLEAN       HasVmid16;  /* IDR0.EXIDS / SMMUv2.1 VMID16 */
    ULONG         AllowedCbMask;
    ULONG         CbUsedMask;
    ULONG         KgslCb0RefCount;
    BOOLEAN       SmrPreserved[KGSL_SMMU_MAX_SMR];
    int32_t       SmrOwnerCb[KGSL_SMMU_MAX_SMR];
    uint16_t      SmrSid[KGSL_SMMU_MAX_SMR];
} NP05J_SMMU_HW;

static NP05J_SMMU_HW g_Smmu;
static NP05J_APPS_SMMU_HW g_AppsSmmu;
static volatile int32_t g_LockInit = 0;
static volatile ULONG g_EnableMask = SMMU_ENABLE_MASK_DEFAULT;
static volatile int32_t g_EnableMaskLoaded = 0;

static __inline ULONG smmu_get_enable_mask(void) {
    return __atomic_load_n(&g_EnableMask, __ATOMIC_ACQUIRE);
}

static BOOLEAN smmu_read_reg_dword_passive(const uint16_t *key_path, USHORT key_bytes, const uint16_t *val_name, USHORT val_bytes, ULONG *out_val) {
    UNICODE_STRING key_us;
    UNICODE_STRING val_us;
    OBJECT_ATTRIBUTES oa;
    HANDLE hkey = NULL;
    UCHAR buf[64];
    ULONG res_len = 0U;

    key_us.Length        = key_bytes;
    key_us.MaximumLength = (USHORT)(key_bytes + 2U);
    key_us.Buffer        = (uint16_t *)(uintptr_t)key_path;

    oa.Length                   = (ULONG)sizeof(OBJECT_ATTRIBUTES);
    oa.RootDirectory            = NULL;
    oa.ObjectName               = &key_us;
    oa.Attributes               = OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE;
    oa.SecurityDescriptor       = NULL;
    oa.SecurityQualityOfService = NULL;

    if (ZwOpenKey(&hkey, KEY_QUERY_VALUE, &oa) < 0 || !hkey) {
        return 0;
    }

    val_us.Length        = val_bytes;
    val_us.MaximumLength = (USHORT)(val_bytes + 2U);
    val_us.Buffer        = (uint16_t *)(uintptr_t)val_name;

    NTSTATUS st = ZwQueryValueKey(
        hkey, &val_us, KEY_VALUE_PARTIAL_INFO_CLASS, buf, (ULONG)sizeof(buf), &res_len);
    ZwClose(hkey);
    if (st < 0) return 0;

    const KEY_VALUE_PARTIAL_INFORMATION *info = (const KEY_VALUE_PARTIAL_INFORMATION *)buf;
    if (info->Type != REG_DWORD_TYPE || info->DataLength < 4U) return 0;

    ULONG v = (ULONG)info->Data[0]
            | ((ULONG)info->Data[1] << 8)
            | ((ULONG)info->Data[2] << 16)
            | ((ULONG)info->Data[3] << 24);
    *out_val = v;
    return 1;
}

static void smmu_load_enable_mask_passive(void) {
    if (__atomic_load_n(&g_EnableMaskLoaded, __ATOMIC_ACQUIRE) != 0) return;

    static const uint16_t kSvcPath[]      = L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\np05j_smmu500";
    static const uint16_t kParamPath[]    = L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\np05j_smmu500\\Parameters";
    static const uint16_t kIommuParam[]   = L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\qciommu_8480\\Parameters";
    static const uint16_t kValName[]      = L"EnableMask";
    static const uint16_t kAltValName[]   = L"Np05jSmmuEnableMask";

    ULONG mask = SMMU_ENABLE_MASK_DEFAULT;
    ULONG alt  = 0U;
    if (!smmu_read_reg_dword_passive(
            kSvcPath, (USHORT)(sizeof(kSvcPath) - 2U),
            kValName, (USHORT)(sizeof(kValName) - 2U), &mask) &&
        !smmu_read_reg_dword_passive(
            kParamPath, (USHORT)(sizeof(kParamPath) - 2U),
            kValName, (USHORT)(sizeof(kValName) - 2U), &mask)) {
        /* Fallback: Handoff v4 Np05jSmmuEnableMask (bit0=KGSL, bit1=Display..bit10=QDSS -> shift >> 1) */
        if (smmu_read_reg_dword_passive(
                kIommuParam, (USHORT)(sizeof(kIommuParam) - 2U),
                kAltValName, (USHORT)(sizeof(kAltValName) - 2U), &alt) ||
            smmu_read_reg_dword_passive(
                kParamPath, (USHORT)(sizeof(kParamPath) - 2U),
                kAltValName, (USHORT)(sizeof(kAltValName) - 2U), &alt) ||
            smmu_read_reg_dword_passive(
                kSvcPath, (USHORT)(sizeof(kSvcPath) - 2U),
                kAltValName, (USHORT)(sizeof(kAltValName) - 2U), &alt)) {
            mask = (alt >> 1) & 0x3FFU;
        }
    }
    __atomic_store_n(&g_EnableMask, mask, __ATOMIC_RELEASE);
    __atomic_store_n(&g_EnableMaskLoaded, 1, __ATOMIC_RELEASE);
}

/*
 * ARMv8L 4KB Stage-1 TCR.TxSZ (= 64 - InputSize) with safe same-level QTB IOVA-width clamping:
 *   - Within the 3-level L1-start band (31..39b), clamping (e.g. 39b -> 32/34/36b) keeps L1-start intact.
 *   - For 4-level L0-start tables (>=40b) on a <=39b QTB, clamps ONLY to 40b (min L0-start) so root walk
 *     level never corrupts qciommu8480.sys page tables.
 */
static ULONG smmu_compute_txsz(UCHAR req_bits, UCHAR qtb_max_bits, UCHAR default_bits) {
    ULONG hw_cap = qtb_max_bits;
    if (hw_cap == 0U || hw_cap > 48U) hw_cap = 48U;

    ULONG bits;
    if (req_bits < 25U) {
        bits = (default_bits >= 25U && default_bits <= 48U) ? (ULONG)default_bits : 32U;
    } else if (req_bits > 48U) {
        bits = 48U;
    } else {
        bits = (ULONG)req_bits;
    }

    if (bits > hw_cap) {
        if (bits <= 39U && hw_cap >= 31U) {
            bits = hw_cap; /* Safe same-level 3-level (L1-start) clamp */
        } else if (bits >= 40U && hw_cap <= 39U) {
            bits = 40U;    /* Preserve 4-level (L0-start) root walk */
        } else {
            bits = hw_cap;
        }
    }
    return 64U - bits;
}

static __inline void dsb_sy(void) {
    __asm__ __volatile__("dsb sy" ::: "memory");
}

static __inline ULONG mmio_read32(volatile uint8_t *base, ULONG off) {
    ULONG v = *(volatile ULONG *)(base + off);
    __asm__ __volatile__("dsb ld" ::: "memory");
    return v;
}

static __inline ULONG mmio_read32_relaxed(volatile uint8_t *base, ULONG off) {
    return *(volatile const ULONG *)(base + off);
}

static __inline void mmio_write32(volatile uint8_t *base, ULONG off, ULONG val) {
    __asm__ __volatile__("dsb st" ::: "memory");
    *(volatile ULONG *)(base + off) = val;
}

static __inline void mmio_write32_relaxed(volatile uint8_t *base, ULONG off, ULONG val) {
    *(volatile ULONG *)(base + off) = val;
}

static __inline void mmio_write64_relaxed(volatile uint8_t *base, ULONG off, ULONG64 val) {
    *(volatile ULONG64 *)(base + off) = val;
}

static void zero_mem(void *dst, SIZE_T n) {
    uint8_t *p = (uint8_t *)dst;
    for (SIZE_T i = 0; i < n; i++) p[i] = 0;
}

static void smmu_flush_cb_locked(ULONG cb) {
    volatile uint8_t *base = __atomic_load_n(&g_Smmu.Base, __ATOMIC_ACQUIRE);
    if (!__atomic_load_n(&g_Smmu.Ready, __ATOMIC_ACQUIRE) || !base || cb >= g_Smmu.NumCb) return;
    ULONG cb_off = g_Smmu.CbSpaceOff + cb * g_Smmu.PageSize;
    /* Flush programmed ASID (cb + 1), any live per-process TTBR0 ASID (Adreno 830 CP/GMU
     * dynamically swaps TTBR0+ASID on CB 0!), ASID 0 on CB 0, AND CBn_TLBIALL (0x618)
     * with relaxed pipelined device stores before a single TLBSYNC (Linux arm-smmu.c parity). */
    ULONG asid = (cb + 1U) & 0xFFFFU;
    ULONG live_asid = (mmio_read32_relaxed(base, cb_off + SMMU_CB_TTBR0_HI) >> 16) & 0xFFFFU;
    dsb_sy();
    mmio_write32_relaxed(base, cb_off + SMMU_CB_TLBIASID, asid);
    if (live_asid != asid) {
        mmio_write32_relaxed(base, cb_off + SMMU_CB_TLBIASID, live_asid);
    }
    if (cb == 0U && live_asid != 0U) {
        mmio_write32_relaxed(base, cb_off + SMMU_CB_TLBIASID, 0U);
    }
    mmio_write32_relaxed(base, cb_off + SMMU_CB_TLBIALL, 0U);
    dsb_sy();
    mmio_write32_relaxed(base, cb_off + SMMU_CB_TLBSYNC, 0U);
    dsb_sy();
    for (ULONG i = 0; i < 2000U; i++) {
        if ((mmio_read32_relaxed(base, cb_off + SMMU_CB_TLBSTATUS) & 1U) == 0U) break;
        __asm__ __volatile__("yield" ::: "memory");
    }
    __asm__ __volatile__("dsb ld" ::: "memory");
}

static BOOLEAN smmu_map_va_passive(void) {
    smmu_load_enable_mask_passive();

    if (!__atomic_load_n(&g_Smmu.Base, __ATOMIC_ACQUIRE)) {
        PHYSICAL_ADDRESS pa;
        pa.QuadPart = (LONGLONG)KGSL_SMMU_PA;
        volatile uint8_t *base = (volatile uint8_t *)MmMapIoSpaceEx(
            pa, (SIZE_T)KGSL_SMMU_SPAN, PAGE_READWRITE | PAGE_NOCACHE);
        if (!base) {
            DbgPrintEx(0, 0, "[NP05J-SMMU500] MmMapIoSpaceEx(0x03DA0000) failed\n");
            return 0;
        }

        KIRQL irql = KeAcquireSpinLockRaiseToDpc(&g_Smmu.Lock);
        if (!g_Smmu.Base) {
            for (ULONG i = 0; i < KGSL_SMMU_MAX_SMR; i++) {
                g_Smmu.SmrOwnerCb[i] = -1;
                g_Smmu.SmrSid[i]     = 0xFFFFU;
            }
            __atomic_store_n(&g_Smmu.Base, base, __ATOMIC_RELEASE);
            base = NULL;
        }
        KeReleaseSpinLock(&g_Smmu.Lock, irql);
        if (base) {
            MmUnmapIoSpace((PVOID)base, (SIZE_T)KGSL_SMMU_SPAN);
        }
    }

    /* Also map apps_smmu @ 0x15000000 at PASSIVE_LEVEL (ZERO MMIO reads/writes until Display ARID attaches) */
    if (!__atomic_load_n(&g_AppsSmmu.Base, __ATOMIC_ACQUIRE)) {
        PHYSICAL_ADDRESS apa;
        apa.QuadPart = (LONGLONG)APPS_SMMU_PA;
        volatile uint8_t *abase = (volatile uint8_t *)MmMapIoSpaceEx(
            apa, (SIZE_T)APPS_SMMU_SPAN, PAGE_READWRITE | PAGE_NOCACHE);
        if (abase) {
            KIRQL irql = KeAcquireSpinLockRaiseToDpc(&g_AppsSmmu.Lock);
            if (!g_AppsSmmu.Base) {
                g_AppsSmmu.MdpCb = -1;
                __atomic_store_n(&g_AppsSmmu.Base, abase, __ATOMIC_RELEASE);
                abase = NULL;
            }
            KeReleaseSpinLock(&g_AppsSmmu.Lock, irql);
            if (abase) {
                MmUnmapIoSpace((PVOID)abase, (SIZE_T)APPS_SMMU_SPAN);
            }
        }
    }

    return 1;
}

static void apps_smmu_flush_cb_locked(ULONG cb) {
    volatile uint8_t *base = __atomic_load_n(&g_AppsSmmu.Base, __ATOMIC_ACQUIRE);
    if (!__atomic_load_n(&g_AppsSmmu.Ready, __ATOMIC_ACQUIRE) || !base || cb >= g_AppsSmmu.NumCb) return;
    ULONG cb_off = g_AppsSmmu.CbSpaceOff + cb * g_AppsSmmu.PageSize;
    /* Invalidate programmed ASID ((cb + 1) & 0xFF), live TTBR0 ASID (e.g. XBL MdpCb ASID=0),
     * AND CBn_TLBIALL (0x618) with relaxed pipelined stores before a single TLBSYNC. */
    ULONG asid = (cb + 1U) & 0xFFU;
    ULONG live_asid = (mmio_read32_relaxed(base, cb_off + SMMU_CB_TTBR0_HI) >> 16) & 0xFFFFU;
    dsb_sy();
    mmio_write32_relaxed(base, cb_off + SMMU_CB_TLBIASID, asid);
    if (live_asid != asid) {
        mmio_write32_relaxed(base, cb_off + SMMU_CB_TLBIASID, live_asid);
    }
    if ((int32_t)cb == g_AppsSmmu.MdpCb && live_asid != 0U) {
        mmio_write32_relaxed(base, cb_off + SMMU_CB_TLBIASID, 0U);
    }
    mmio_write32_relaxed(base, cb_off + SMMU_CB_TLBIALL, 0U);
    dsb_sy();
    mmio_write32_relaxed(base, cb_off + SMMU_CB_TLBSYNC, 0U);
    dsb_sy();
    for (ULONG i = 0; i < 2000U; i++) {
        if ((mmio_read32_relaxed(base, cb_off + SMMU_CB_TLBSTATUS) & 1U) == 0U) break;
        __asm__ __volatile__("yield" ::: "memory");
    }
    __asm__ __volatile__("dsb ld" ::: "memory");
}

static void smmu_flush_cb_va_list_locked(
    volatile uint8_t *base,
    ULONG cb_off,
    uint16_t asid,
    BOOLEAN all_asid,
    BOOLEAN last_level,
    ULONG count,
    const ULONG64 *va_list)
{
    ULONG reg;
    if (all_asid) {
        reg = last_level ? SMMU_CB_TLBIVAAL : SMMU_CB_TLBIVAA;
    } else {
        reg = last_level ? SMMU_CB_TLBIVAL : SMMU_CB_TLBIVA;
    }
    /* Single leading dsb_sy ensures prior page-table writes are globally visible; relaxed
     * device stores keep VA invalidations pipelined before the single trailing dsb_sy + TLBSYNC. */
    dsb_sy();
    for (ULONG i = 0; i < count; i++) {
        ULONG64 val = (va_list[i] >> 12) & 0x00000FFFFFFFFFFFULL;
        if (!all_asid) {
            val |= ((ULONG64)asid << 48);
        }
        mmio_write64_relaxed(base, cb_off + reg, val);
    }
    dsb_sy();
    mmio_write32_relaxed(base, cb_off + SMMU_CB_TLBSYNC, 0U);
    dsb_sy();
    for (ULONG i = 0; i < 2000U; i++) {
        if ((mmio_read32_relaxed(base, cb_off + SMMU_CB_TLBSTATUS) & 1U) == 0U) break;
        __asm__ __volatile__("yield" ::: "memory");
    }
    __asm__ __volatile__("dsb ld" ::: "memory");
}

static __inline BOOLEAN mask128_test(const uint64_t m[2], ULONG bit) {
    if (bit < 64U) return ((m[0] & (1ULL << bit)) != 0ULL);
    if (bit < 128U) return ((m[1] & (1ULL << (bit - 64U))) != 0ULL);
    return 0;
}

static __inline void mask128_set(uint64_t m[2], ULONG bit) {
    if (bit < 64U) m[0] |= (1ULL << bit);
    else if (bit < 128U) m[1] |= (1ULL << (bit - 64U));
}

static __inline void mask128_clear(uint64_t m[2], ULONG bit) {
    if (bit < 64U) m[0] &= ~(1ULL << bit);
    else if (bit < 128U) m[1] &= ~(1ULL << (bit - 64U));
}

/*
 * STRICT READ-ONLY GR0 + GR1 probe on apps_smmu @ 0x15000000:
 *   - Locates XBL DisplayDxe's handed-off Context Bank for MDP SID 0x800 (preserved by ArmSmmuDetach).
 *   - Marks ALL pre-existing VALID SMRs (and final slot NumSmr-1) as preserved so TZ/XBL/Display
 *     SMRs are NEVER modified.
 *   - Discovers free HLOS Context Banks (cb >= 6, cb != MdpCb, CBAR type==0 || type==2 || (type==1 && vmid==0xFF))
 *     matching NP05J real-hardware fastboot oem smmu-probe (77 free CBs 6..82, 122 free SMRs 6..127).
 * NEVER writes apps_smmu GR0 (sCR0/SMR/S2CR/sTLBGSYNC) or GR1 (CBAR/CBA2R) during probe!
 */
static BOOLEAN apps_smmu_probe_mdp_cb_locked(void) {
    if (g_AppsSmmu.Initialized) return (BOOLEAN)(__atomic_load_n(&g_AppsSmmu.Ready, __ATOMIC_ACQUIRE) != 0);
    if (!g_AppsSmmu.Base) return 0;

    volatile uint8_t *base = g_AppsSmmu.Base;
    g_AppsSmmu.Initialized      = 1;
    __atomic_store_n(&g_AppsSmmu.Ready, 0, __ATOMIC_RELAXED);
    g_AppsSmmu.MdpCb            = -1;
    g_AppsSmmu.AllowedCbMask[0] = 0ULL;
    g_AppsSmmu.AllowedCbMask[1] = 0ULL;
    g_AppsSmmu.CbUsedMask[0]    = 0ULL;
    g_AppsSmmu.CbUsedMask[1]    = 0ULL;
    for (ULONG s = 0; s < APPS_SMMU_MAX_SMR; s++) {
        g_AppsSmmu.SmrOwnerCb[s] = -1;
    }

    ULONG idr0 = mmio_read32(base, SMMU_GR0_IDR0);
    ULONG idr1 = mmio_read32(base, SMMU_GR0_IDR1);
    ULONG idr2 = mmio_read32(base, SMMU_GR0_IDR2);

    ULONG pagesize = (idr1 & (1U << 31)) ? 0x10000U : 0x1000U;
    ULONG numpage  = 1U << (((idr1 >> 28) & 7U) + 1U);
    ULONG cb_space = numpage * pagesize;
    ULONG num_cb   = idr1 & 0xFFU;
    ULONG num_smr  = idr0 & 0xFFU;
    ULONG oas      = (idr2 >> 4) & 0xFU;

    if (num_cb == 0U || num_smr == 0U || cb_space == 0U ||
        (cb_space + num_cb * pagesize) > APPS_SMMU_SPAN) {
        return 0;
    }
    if (num_cb > APPS_SMMU_MAX_CB) num_cb = APPS_SMMU_MAX_CB;
    if (num_smr > APPS_SMMU_MAX_SMR) num_smr = APPS_SMMU_MAX_SMR;
    if (oas == 0U || oas > 5U) oas = 5U;

    g_AppsSmmu.PageSize   = pagesize;
    g_AppsSmmu.CbSpaceOff = cb_space;
    g_AppsSmmu.NumCb      = num_cb;
    g_AppsSmmu.NumSmr     = num_smr;
    {
        ULONG usable = (num_smr > 1U) ? (num_smr - 1U) : num_smr;
        if (usable > 127U) usable = 127U;
        g_AppsSmmu.UsableSmrs = usable;
    }
    g_AppsSmmu.Oas        = oas;
    g_AppsSmmu.HasVmid16  = ((idr2 & (1U << 15)) != 0U) ? 1 : 0;

    /* Scan GR0 SMR/S2CR READ-ONLY across ALL 0..num_smr-1 (including 128..131!) to preserve
     * pre-existing SMRs, mark EVERY S2CR-referenced CB in preserved_cb_mask, & locate Display MdpCb */
    uint64_t preserved_cb_mask[2] = { 0ULL, 0ULL };
    for (ULONG i = 0; i < num_smr; i++) {
        ULONG smr = mmio_read32(base, SMMU_GR0_SMR(i));
        if (i < APPS_SMMU_HLOS_CB_MIN || i >= g_AppsSmmu.UsableSmrs || (smr & (1U << 31)) != 0U) {
            g_AppsSmmu.SmrPreserved[i] = 1;
        } else {
            g_AppsSmmu.SmrPreserved[i] = 0;
        }
        if ((smr & (1U << 31)) == 0U) continue;
        ULONG s2cr      = mmio_read32(base, SMMU_GR0_S2CR(i));
        ULONG s2cr_type = (s2cr >> 16) & 3U;
        ULONG cb        = s2cr & 0xFFU;
        if (s2cr_type == 0U && cb < num_cb) {
            mask128_set(preserved_cb_mask, cb);
            uint16_t cur_id   = (uint16_t)(smr & 0x7FFFU);
            uint16_t cur_mask = (uint16_t)((smr >> 16) & 0x7FFFU);
            if (g_AppsSmmu.MdpCb < 0 &&
                (cur_id & ~cur_mask) == (APPS_SMMU_MDP_SID & ~cur_mask)) {
                g_AppsSmmu.MdpCb = (int32_t)cb;
            }
        }
    }

    /* Scan GR1 CBAR STRICTLY clamped to HLOS window CB 6..82 (NEVER into TZ/EL2 CBs 83..127!) */
    ULONG gr1_off = pagesize;
    ULONG cb_hi = (num_cb - 1U < APPS_SMMU_HLOS_CB_MAX) ? (num_cb - 1U) : APPS_SMMU_HLOS_CB_MAX;
    for (ULONG cb = APPS_SMMU_HLOS_CB_MIN; cb <= cb_hi; cb++) {
        if ((int32_t)cb == g_AppsSmmu.MdpCb || mask128_test(preserved_cb_mask, cb)) continue;
        ULONG cbar = mmio_read32(base, gr1_off + SMMU_GR1_CBAR(cb));
        ULONG type = (cbar >> 16) & 3U;
        ULONG vmid = cbar & 0xFFU;
        if (type == 0U || type == 2U || (type == 1U && vmid == 0xFFU)) {
            mask128_set(g_AppsSmmu.AllowedCbMask, cb);
        }
    }

    __atomic_store_n(&g_AppsSmmu.Ready, 1, __ATOMIC_RELEASE);
    return 1;
}

/*
 * Program ONLY the HLOS-owned Display Context Bank page (TTBR0/TTBR1/TCR/TCR2/MAIR/SCTLR/TLBIALL).
 * NEVER touches apps_smmu GR0, GR1 (CBAR/CBA2R), or CB_ACTLR (all pre-configured by XBL/TZ).
 */
static void apps_smmu_program_cb_raw(ULONG cb, const DOMAIN_CONFIGURATION_ARM64 *cfg, UCHAR max_iova_bits, BOOLEAN *warned) {
    if (!__atomic_load_n(&g_AppsSmmu.Ready, __ATOMIC_ACQUIRE) || cb >= g_AppsSmmu.NumCb) return;

    ULONG cb_off = g_AppsSmmu.CbSpaceOff + cb * g_AppsSmmu.PageSize;
    ULONG asid   = (cb + 1U) & 0xFFU;

    /* Compute all target registers BEFORE touching SCTLR so an active Display MdpCb
     * with unchanged page tables never drops M=0 mid-scanout during Modern Standby wake. */
    ULONG tcr2 = (g_AppsSmmu.Oas & 7U) | (1U << 4) | (7U << 15);

    /* TCR: 4KB granule, WB-WA Inner-Shareable walks (apps_smmu is dma-coherent), TxSZ = 64 - InputSize.
     * NOTE: Never mutate TxSZ across ARMv8L walk-level boundaries (2-level <=30b, 3-level 31..39b,
     * 4-level 40..48b) because TTBR0 points to the root level built by qciommu8480.sys; log a one-shot
     * diagnostic warning if InputSize exceeds the QTB's hardware qcom,iova-width ceiling. */
    uint64_t ttbr0_pa = (uint64_t)cfg->Ttbr0.QuadPart & 0x0000FFFFFFFFFFFFULL;
    uint64_t ttbr1_pa = (uint64_t)cfg->Ttbr1.QuadPart & 0x0000FFFFFFFFFFFFULL;

    ULONG epd0 = (ttbr0_pa == 0ULL) ? 1U : 0U;
    ULONG epd1 = (ttbr1_pa == 0ULL) ? 1U : 0U;
    ULONG a1   = (epd0 != 0U && epd1 == 0U) ? 1U : 0U;
    UCHAR cap  = max_iova_bits ? max_iova_bits : 32U;
    ULONG t0sz = (epd0 == 0U) ? smmu_compute_txsz(cfg->InputSize0, cap, 32U) : 32U;
    ULONG t1sz = (epd1 == 0U) ? smmu_compute_txsz(cfg->InputSize1, cap, 32U) : 32U;
    if (max_iova_bits != 0U && warned != NULL && !(*warned) &&
        ((epd0 == 0U && cfg->InputSize0 > max_iova_bits) ||
         (epd1 == 0U && cfg->InputSize1 > max_iova_bits))) {
        *warned = 1;
        DbgPrintEx(0, 0, "[NP05J-SMMU500] CB%lu InputSize (%u/%u) clamped for QTB iova-width (%u) -> t0sz=%lu t1sz=%lu\n",
                   cb, (ULONG)cfg->InputSize0, (ULONG)cfg->InputSize1, (ULONG)max_iova_bits, t0sz, t1sz);
    }

    ULONG irgn = 1U;
    ULONG orgn = 1U;
    ULONG sh   = 3U;
    ULONG tcr = t0sz
              | (epd0 << 7)
              | (irgn << 8)
              | (orgn << 10)
              | (sh   << 12)
              | (0U   << 14)
              | (t1sz << 16)
              | (a1   << 22)
              | (epd1 << 23)
              | (irgn << 24)
              | (orgn << 26)
              | (sh   << 28)
              | (2U   << 30);

    uint64_t ttbr0_reg = ttbr0_pa | ((uint64_t)asid << 48);
    uint64_t ttbr1_reg = ttbr1_pa | ((uint64_t)asid << 48);
    ULONG ttbr0_lo = (ULONG)(ttbr0_reg & 0xFFFFFFFFULL);
    ULONG ttbr0_hi = (ULONG)(ttbr0_reg >> 32);
    ULONG ttbr1_lo = (ULONG)(ttbr1_reg & 0xFFFFFFFFULL);
    ULONG ttbr1_hi = (ULONG)(ttbr1_reg >> 32);
    ULONG mair0    = cfg->Mair0 ? cfg->Mair0 : 0xFF440C04U;
    ULONG mair1    = cfg->Mair1;
    ULONG sctlr    = cfg->TranslationEnabled ? SMMU_CB_SCTLR_ENABLE : 0U;

    ULONG old_sctlr = mmio_read32(g_AppsSmmu.Base, cb_off + SMMU_CB_SCTLR);
    if ((int32_t)cb == g_AppsSmmu.MdpCb && (old_sctlr & 1U) != 0U && cfg->TranslationEnabled) {
        if (mmio_read32(g_AppsSmmu.Base, cb_off + SMMU_CB_TTBR0_LO) == ttbr0_lo &&
            mmio_read32(g_AppsSmmu.Base, cb_off + SMMU_CB_TTBR0_HI) == ttbr0_hi &&
            mmio_read32(g_AppsSmmu.Base, cb_off + SMMU_CB_TTBR1_LO) == ttbr1_lo &&
            mmio_read32(g_AppsSmmu.Base, cb_off + SMMU_CB_TTBR1_HI) == ttbr1_hi &&
            mmio_read32(g_AppsSmmu.Base, cb_off + SMMU_CB_TCR)      == tcr      &&
            mmio_read32(g_AppsSmmu.Base, cb_off + SMMU_CB_TCR2)     == tcr2     &&
            mmio_read32(g_AppsSmmu.Base, cb_off + SMMU_CB_MAIR0)    == mair0    &&
            mmio_read32(g_AppsSmmu.Base, cb_off + SMMU_CB_MAIR1)    == mair1) {
            /* Live Display CB already programmed identically — flush TLB without clearing SCTLR.M! */
            mmio_write32(g_AppsSmmu.Base, cb_off + SMMU_CB_FSR, 0xFFFFFFFFU);
            apps_smmu_flush_cb_locked(cb);
            if ((old_sctlr & SMMU_CB_SCTLR_ENABLE) != SMMU_CB_SCTLR_ENABLE) {
                mmio_write32(g_AppsSmmu.Base, cb_off + SMMU_CB_SCTLR, old_sctlr | SMMU_CB_SCTLR_ENABLE);
            }
            dsb_sy();
            return;
        }
    }

    /* 1. Temporarily clear M (bypass) while swapping TTBR0/TCR/MAIR */
    mmio_write32(g_AppsSmmu.Base, cb_off + SMMU_CB_SCTLR, old_sctlr & ~1U);
    dsb_sy();

    /* 2. TCR2: PA = OAS (bits 2:0), AS = 1 (16-bit ASID), SEP = 7 */
    mmio_write32(g_AppsSmmu.Base, cb_off + SMMU_CB_TCR2, tcr2);

    /* 3. TCR */
    mmio_write32(g_AppsSmmu.Base, cb_off + SMMU_CB_TCR, tcr);

    /* 4. TTBR0 & TTBR1 */
    mmio_write32(g_AppsSmmu.Base, cb_off + SMMU_CB_TTBR0_LO, ttbr0_lo);
    mmio_write32(g_AppsSmmu.Base, cb_off + SMMU_CB_TTBR0_HI, ttbr0_hi);
    mmio_write32(g_AppsSmmu.Base, cb_off + SMMU_CB_TTBR1_LO, ttbr1_lo);
    mmio_write32(g_AppsSmmu.Base, cb_off + SMMU_CB_TTBR1_HI, ttbr1_hi);

    /* 5. MAIR0 & MAIR1 */
    mmio_write32(g_AppsSmmu.Base, cb_off + SMMU_CB_MAIR0, mair0);
    mmio_write32(g_AppsSmmu.Base, cb_off + SMMU_CB_MAIR1, mair1);

    /* 6. Clear stale faults, flush CB TLB, enable Stage-1 non-fatal (M|AFE|CFRE|HUPCF) */
    mmio_write32(g_AppsSmmu.Base, cb_off + SMMU_CB_FSR, 0xFFFFFFFFU);
    apps_smmu_flush_cb_locked(cb);

    mmio_write32(g_AppsSmmu.Base, cb_off + SMMU_CB_SCTLR, sctlr);
    dsb_sy();
}

static void apps_smmu_program_cb_locked(ULONG cb, const DOMAIN_CONFIGURATION_ARM64 *cfg, UCHAR max_iova_bits, BOOLEAN *warned) {
    if (!__atomic_load_n(&g_AppsSmmu.Ready, __ATOMIC_ACQUIRE) || cb >= g_AppsSmmu.NumCb) return;
    KIRQL cb_irql = KeAcquireSpinLockRaiseToDpc(&g_AppsSmmu.CbLock[cb]);
    apps_smmu_program_cb_raw(cb, cfg, max_iova_bits, warned);
    KeReleaseSpinLock(&g_AppsSmmu.CbLock[cb], cb_irql);
}

/*
 * Allocate a free, disabled HLOS Context Bank (>= 6, != MdpCb) on apps_smmu for Audio (ARID 0x07030000).
 */
static int32_t apps_smmu_alloc_audio_cb_locked(void) {
    if (!__atomic_load_n(&g_AppsSmmu.Ready, __ATOMIC_ACQUIRE)) return -1;
    ULONG cb_hi = (g_AppsSmmu.NumCb - 1U < APPS_SMMU_HLOS_CB_MAX) ? (g_AppsSmmu.NumCb - 1U) : APPS_SMMU_HLOS_CB_MAX;
    for (ULONG cb = APPS_SMMU_HLOS_CB_MIN; cb <= cb_hi; cb++) {
        if ((int32_t)cb == g_AppsSmmu.MdpCb) continue;
        if (!mask128_test(g_AppsSmmu.AllowedCbMask, cb)) continue;
        if (mask128_test(g_AppsSmmu.CbUsedMask, cb)) continue;
        ULONG cb_off = g_AppsSmmu.CbSpaceOff + cb * g_AppsSmmu.PageSize;
        if ((mmio_read32(g_AppsSmmu.Base, cb_off + SMMU_CB_SCTLR) & 1U) != 0U) continue;
        mask128_set(g_AppsSmmu.CbUsedMask, cb);
        return (int32_t)cb;
    }
    return -1;
}

/*
 * Program a freshly allocated HLOS Context Bank (6..82) on apps_smmu:
 *   - Configures GR1_CBA2R (VA64=1) & GR1_CBAR (Stage-1 S2-bypass, Normal WB, unique VMID) via RMW
 *     (exact HALIOMMU.efi / kgsl_smmu parity; NEVER writes CB_ACTLR, sCR0, or sGFSR!).
 *   - Configures TTBR0/TTBR1/TCR2/TCR/MAIR0/MAIR1/SCTLR with dma-coherent WB-WA IS walks.
 */
static void apps_smmu_program_audio_cb_locked(ULONG cb, const DOMAIN_CONFIGURATION_ARM64 *cfg, UCHAR max_iova_bits, BOOLEAN *warned) {
    if (!__atomic_load_n(&g_AppsSmmu.Ready, __ATOMIC_ACQUIRE) ||
        cb < APPS_SMMU_HLOS_CB_MIN || cb > APPS_SMMU_HLOS_CB_MAX ||
        cb >= g_AppsSmmu.NumCb || (int32_t)cb == g_AppsSmmu.MdpCb) {
        return;
    }
    ULONG gr1_off = g_AppsSmmu.PageSize;
    ULONG cb_off  = g_AppsSmmu.CbSpaceOff + cb * g_AppsSmmu.PageSize;
    ULONG vmid    = cb + 1U;

    KIRQL cb_irql = KeAcquireSpinLockRaiseToDpc(&g_AppsSmmu.CbLock[cb]);
    /* 1. Disable CB translation cleanly before GR1/CB programming */
    mmio_write32(g_AppsSmmu.Base, cb_off + SMMU_CB_SCTLR, 0U);
    dsb_sy();

    /* 2. GR1 CBA2R (VA64=1) & CBAR (S1_TRANS_S2_BYPASS | MEMATTR=0xF | SHCFG=NSH | VMID) RMW */
    ULONG old_cba2r = mmio_read32(g_AppsSmmu.Base, gr1_off + SMMU_GR1_CBA2R(cb));
    ULONG cba2r = (old_cba2r & ~(g_AppsSmmu.HasVmid16 ? 0xFFFF0001U : 1U)) | 1U;
    if (g_AppsSmmu.HasVmid16) {
        cba2r |= ((vmid & 0xFFFFU) << 16);
    }
    mmio_write32(g_AppsSmmu.Base, gr1_off + SMMU_GR1_CBA2R(cb), cba2r);

    ULONG old_cbar = mmio_read32(g_AppsSmmu.Base, gr1_off + SMMU_GR1_CBAR(cb));
    ULONG cbar = (old_cbar & ~0x3F3FFU) | (1U << 16) | 0xF300U | (vmid & 0xFFU);
    mmio_write32(g_AppsSmmu.Base, gr1_off + SMMU_GR1_CBAR(cb), cbar);
    dsb_sy();

    /* 3. Program Stage-1 translation registers & enable CB */
    apps_smmu_program_cb_raw(cb, cfg, max_iova_bits, warned);
    KeReleaseSpinLock(&g_AppsSmmu.CbLock[cb], cb_irql);
}

static const APPS_SMMU_CLIENT *apps_smmu_find_hlos_client(ULONG input_id) {
    ULONG base = input_id & 0xFFFFFFE0U;
    ULONG n = (ULONG)(sizeof(g_AppsHlosClients) / sizeof(g_AppsHlosClients[0]));
    for (ULONG i = 0; i < n; i++) {
        if (g_AppsHlosClients[i].AridBase == base) {
            return &g_AppsHlosClients[i];
        }
    }
    return NULL;
}

/*
 * Bind a masked StreamID (sid, mask) to an HLOS CB (>= 6) on apps_smmu using an unused non-preserved SMR slot.
 * Guards:
 *   1. NEVER touches any pre-existing TZ/XBL/Display preserved SMR or final SMR slot (NumSmr - 1).
 *   2. Checks every preserved SMR for potential StreamID overlap -> aborts cleanly instead of causing SMCF!
 *   3. Reuses existing HLOS SMR slot if the exact (sid, mask) is already bound to this CB (sub-ARID re-attach).
 */
static int32_t apps_smmu_bind_smr_masked_locked(uint16_t sid, uint16_t mask, ULONG cb) {
    if (!g_AppsSmmu.Ready || cb < APPS_SMMU_HLOS_CB_MIN || cb > APPS_SMMU_HLOS_CB_MAX || cb >= g_AppsSmmu.NumCb) return -1;

    int32_t reuse_slot = -1;
    int32_t first_free = -1;
    uint8_t dup_slots[APPS_SMMU_MAX_SMR];
    ULONG dup_count = 0U;
    ULONG want_smr = (1U << 31) | (((ULONG)mask & 0x7FFFU) << 16) | ((ULONG)sid & 0x7FFFU);

    /* Pass 1 (READ-ONLY): scan ALL 0..NumSmr-1 (including 128..131!) before ANY MMIO write! */
    for (ULONG i = 0; i < g_AppsSmmu.NumSmr; i++) {
        ULONG cur = mmio_read32(g_AppsSmmu.Base, SMMU_GR0_SMR(i));
        if ((cur & (1U << 31)) != 0U) {
            uint16_t cur_id   = (uint16_t)(cur & 0x7FFFU);
            uint16_t cur_mask = (uint16_t)((cur >> 16) & 0x7FFFU);
            uint16_t comb     = (uint16_t)(~(cur_mask | mask) & 0x7FFFU);
            if ((cur_id & comb) == (sid & comb)) {
                if (g_AppsSmmu.SmrPreserved[i] || i >= g_AppsSmmu.UsableSmrs) {
                    /* Preserved XBL/TZ SMR already covers this StreamID — NEVER trigger SMCF! */
                    return -1;
                }
                if (g_AppsSmmu.SmrOwnerCb[i] >= 0 && g_AppsSmmu.SmrOwnerCb[i] != (int32_t)cb) {
                    /* Owned by another active CB — never steal another domain's SMR! */
                    return -1;
                }
                if (reuse_slot < 0) {
                    reuse_slot = (int32_t)i;
                } else {
                    dup_slots[dup_count++] = (uint8_t)i;
                }
            }
        } else if (i < g_AppsSmmu.UsableSmrs && !g_AppsSmmu.SmrPreserved[i] &&
                   g_AppsSmmu.SmrOwnerCb[i] < 0 && first_free < 0) {
            first_free = (int32_t)i;
        }
    }

    int32_t slot = (reuse_slot >= 0) ? reuse_slot : first_free;
    if (slot < 0) return -1;

    /* Pass 2 (MUTATE): clear any secondary duplicates only after full Pass 1 succeeded */
    for (ULONG d = 0; d < dup_count; d++) {
        ULONG di = (ULONG)dup_slots[d];
        mmio_write32(g_AppsSmmu.Base, SMMU_GR0_SMR(di), 0U);
        dsb_sy();
        mmio_write32(g_AppsSmmu.Base, SMMU_GR0_S2CR(di), (1U << 16));
        dsb_sy();
        g_AppsSmmu.SmrOwnerCb[di] = -1;
    }

    /* Fast path: exact SMR already valid and owned by this CB */
    if (reuse_slot >= 0 && g_AppsSmmu.SmrOwnerCb[reuse_slot] == (int32_t)cb &&
        mmio_read32(g_AppsSmmu.Base, SMMU_GR0_SMR((ULONG)reuse_slot)) == want_smr) {
        return reuse_slot;
    }

    ULONG s2cr = (0U << 16) | (cb & 0xFFU);
    mmio_write32(g_AppsSmmu.Base, SMMU_GR0_SMR((ULONG)slot), 0U);
    dsb_sy();
    mmio_write32(g_AppsSmmu.Base, SMMU_GR0_S2CR((ULONG)slot), s2cr);
    dsb_sy();
    mmio_write32(g_AppsSmmu.Base, SMMU_GR0_SMR((ULONG)slot), want_smr);
    dsb_sy();

    g_AppsSmmu.SmrOwnerCb[slot] = (int32_t)cb;
    return slot;
}

static void apps_smmu_record_dom_smr(NP05J_SMMU_DOMAIN *dom, int32_t slot) {
    if (slot < 0) return;
    for (ULONG i = 0; i < dom->AppsSmrCount; i++) {
        if (dom->AppsSmrSlots[i] == slot) return;
    }
    if (dom->AppsSmrCount < APPS_DOM_MAX_SMRS) {
        dom->AppsSmrSlots[dom->AppsSmrCount++] = slot;
    }
}

static void apps_smmu_unbind_hlos_locked(NP05J_SMMU_DOMAIN *dom) {
    if (!g_AppsSmmu.Ready || !dom) return;
    for (ULONG k = 0; k < dom->AppsSmrCount && k < APPS_DOM_MAX_SMRS; k++) {
        int32_t slot = dom->AppsSmrSlots[k];
        if (slot >= 0 && (ULONG)slot < g_AppsSmmu.UsableSmrs && !g_AppsSmmu.SmrPreserved[slot] &&
            g_AppsSmmu.SmrOwnerCb[slot] == dom->CbIndex) {
            mmio_write32(g_AppsSmmu.Base, SMMU_GR0_SMR((ULONG)slot), 0U);
            dsb_sy();
            mmio_write32(g_AppsSmmu.Base, SMMU_GR0_S2CR((ULONG)slot), (1U << 16)); /* BYPASS */
            dsb_sy();
            g_AppsSmmu.SmrOwnerCb[slot] = -1;
        }
        dom->AppsSmrSlots[k] = -1;
    }
    dom->AppsSmrCount = 0U;
    dom->PendingHlosCount = 0U;
    int32_t cb = dom->CbIndex;
    if (cb >= (int32_t)APPS_SMMU_HLOS_CB_MIN && cb <= (int32_t)APPS_SMMU_HLOS_CB_MAX &&
        (ULONG)cb < g_AppsSmmu.NumCb && cb != g_AppsSmmu.MdpCb) {
        ULONG gr1_off = g_AppsSmmu.PageSize;
        ULONG cb_off = g_AppsSmmu.CbSpaceOff + (ULONG)cb * g_AppsSmmu.PageSize;
        KIRQL cb_irql = KeAcquireSpinLockRaiseToDpc(&g_AppsSmmu.CbLock[(ULONG)cb]);
        mmio_write32(g_AppsSmmu.Base, cb_off + SMMU_CB_SCTLR, 0U);
        apps_smmu_flush_cb_locked((ULONG)cb);
        /* Restore CBAR VMID=0xFF so warm-reload probes recognize this CB as free */
        ULONG old_cbar = mmio_read32(g_AppsSmmu.Base, gr1_off + SMMU_GR1_CBAR((ULONG)cb));
        mmio_write32(g_AppsSmmu.Base, gr1_off + SMMU_GR1_CBAR((ULONG)cb), (old_cbar & ~0xFFU) | 0xFFU);
        dsb_sy();
        KeReleaseSpinLock(&g_AppsSmmu.CbLock[(ULONG)cb], cb_irql);
        mask128_clear(g_AppsSmmu.CbUsedMask, (ULONG)cb);
    }
}

static BOOLEAN apps_smmu_bind_client_with_rollback_locked(
    NP05J_SMMU_DOMAIN *dom,
    const APPS_SMMU_CLIENT *hlos_cli,
    ULONG cb)
{
    int32_t added_slots[5];
    BOOLEAN was_already_owned[5];
    ULONG added_count = 0U;

    for (ULONG k = 0; k < (ULONG)hlos_cli->NumSmrs && k < 5U; k++) {
        int32_t slot = apps_smmu_bind_smr_masked_locked(
            hlos_cli->Smrs[k].Sid, hlos_cli->Smrs[k].Mask, cb);
        BOOLEAN seen = 0;
        if (slot >= 0) {
            for (ULONG d = 0; d < dom->AppsSmrCount; d++) {
                if (dom->AppsSmrSlots[d] == slot) { seen = 1; break; }
            }
        }
        /* Reject if bind failed OR if tracking array would overflow (prevents untracked HW SMR leak!) */
        if (slot < 0 || (!seen && dom->AppsSmrCount >= APPS_DOM_MAX_SMRS)) {
            if (slot >= 0 && !seen && (ULONG)slot < g_AppsSmmu.UsableSmrs &&
                !g_AppsSmmu.SmrPreserved[slot] && g_AppsSmmu.SmrOwnerCb[slot] == (int32_t)cb) {
                mmio_write32(g_AppsSmmu.Base, SMMU_GR0_SMR((ULONG)slot), 0U);
                dsb_sy();
                mmio_write32(g_AppsSmmu.Base, SMMU_GR0_S2CR((ULONG)slot), (1U << 16));
                dsb_sy();
                g_AppsSmmu.SmrOwnerCb[slot] = -1;
            }
            /* Roll back newly bound SMRs from this batch */
            for (ULONG r = 0; r < added_count; r++) {
                if (!was_already_owned[r]) {
                    int32_t rslot = added_slots[r];
                    if (rslot >= 0 && (ULONG)rslot < g_AppsSmmu.UsableSmrs &&
                        !g_AppsSmmu.SmrPreserved[rslot] &&
                        g_AppsSmmu.SmrOwnerCb[rslot] == (int32_t)cb) {
                        mmio_write32(g_AppsSmmu.Base, SMMU_GR0_SMR((ULONG)rslot), 0U);
                        dsb_sy();
                        mmio_write32(g_AppsSmmu.Base, SMMU_GR0_S2CR((ULONG)rslot), (1U << 16));
                        dsb_sy();
                        g_AppsSmmu.SmrOwnerCb[rslot] = -1;
                    }
                    for (ULONG d = 0; d < dom->AppsSmrCount; d++) {
                        if (dom->AppsSmrSlots[d] == rslot) {
                            dom->AppsSmrSlots[d] = dom->AppsSmrSlots[dom->AppsSmrCount - 1U];
                            dom->AppsSmrSlots[dom->AppsSmrCount - 1U] = -1;
                            dom->AppsSmrCount--;
                            break;
                        }
                    }
                }
            }
            return 0;
        }
        added_slots[added_count]       = slot;
        was_already_owned[added_count] = seen;
        added_count++;
        if (!seen) {
            apps_smmu_record_dom_smr(dom, slot);
        }
    }
    return 1;
}

static BOOLEAN smmu_probe_hw_locked(void) {
    if (g_Smmu.Initialized) return (BOOLEAN)(__atomic_load_n(&g_Smmu.Ready, __ATOMIC_ACQUIRE) != 0);
    if (!g_Smmu.Base) return 0;

    volatile uint8_t *base = g_Smmu.Base;
    g_Smmu.Initialized = 1;
    ULONG idr0 = mmio_read32(base, SMMU_GR0_IDR0);
    ULONG idr1 = mmio_read32(base, SMMU_GR0_IDR1);
    ULONG idr2 = mmio_read32(base, SMMU_GR0_IDR2);

    ULONG pagesize = (idr1 & (1U << 31)) ? 0x10000U : 0x1000U;
    ULONG numpage  = 1U << (((idr1 >> 28) & 7U) + 1U);
    ULONG cb_space = numpage * pagesize;
    ULONG num_cb   = idr1 & 0xFFU;
    ULONG num_smr  = idr0 & 0xFFU;
    ULONG oas      = (idr2 >> 4) & 0xFU;

    /* Guard against unexpected hardware readings while preserving dynamic probe */
    if (num_cb == 0U || num_cb > KGSL_SMMU_MAX_CB ||
        num_smr == 0U || num_smr > KGSL_SMMU_MAX_SMR ||
        cb_space == 0U || (cb_space + num_cb * pagesize) > KGSL_SMMU_SPAN) {
        pagesize = 0x1000U;
        cb_space = 0x20000U;
        num_cb   = 25U;
        num_smr  = 32U;
    }
    if (oas == 0U || oas > 5U) oas = 5U; /* 48-bit OAS */

    g_Smmu.PageSize        = pagesize;
    g_Smmu.CbSpaceOff      = cb_space;
    g_Smmu.NumCb           = num_cb;
    g_Smmu.NumSmr          = num_smr;
    g_Smmu.UsableSmrs      = (num_smr > 1U) ? (num_smr - 1U) : num_smr;
    g_Smmu.Oas             = oas;
    g_Smmu.HasVmid16       = ((idr2 & (1U << 15)) != 0U) ? 1 : 0;
    g_Smmu.AllowedCbMask   = 0U;
    g_Smmu.CbUsedMask      = 0U;
    g_Smmu.KgslCb0RefCount = 0U;

    /*
     * STRICT READ-ONLY PROBE matching NP05J HALIOMMU.efi EL1 whitelist:
     *   - NEVER writes SMMU_GR0_sCR0 (0x0000), SMMU_GR0_sGFSR (0x0048), or TLBIALLH (0x0060).
     *   - Probes GR1_CBAR(0..num_cb-1) read-only for HLOS-usable CBs
     *     (type==0 || type==2 || (type==1 && vmid==0xFF)).
     *   - Marks any pre-existing VALID SMR (and final SMR slot num_smr-1) as preserved
     *     so TZ/XBL SMRs are never clobbered at EL1.
     */
    ULONG gr1_off = pagesize;
    for (ULONG cb = 0; cb < num_cb && cb < 32U; cb++) {
        ULONG cbar = mmio_read32(base, gr1_off + SMMU_GR1_CBAR(cb));
        ULONG type = (cbar >> 16) & 3U;
        ULONG vmid = cbar & 0xFFU;
        if (type == 0U || type == 2U || (type == 1U && vmid == 0xFFU)) {
            g_Smmu.AllowedCbMask |= (1U << cb);
        }
    }
    if (g_Smmu.AllowedCbMask == 0U) {
        for (ULONG cb = 0; cb < num_cb && cb < 32U; cb++) {
            if (cb == 2U) continue; /* NEVER claim TZ CPZ Secure CB 2 in fallback mask! */
            ULONG cbar = mmio_read32(base, gr1_off + SMMU_GR1_CBAR(cb));
            ULONG type = (cbar >> 16) & 3U;
            if (type != 3U) {
                g_Smmu.AllowedCbMask |= (1U << cb);
            }
        }
    }

    for (ULONG s = 0; s < num_smr; s++) {
        ULONG smr = mmio_read32(base, SMMU_GR0_SMR(s));
        if (s >= g_Smmu.UsableSmrs || (smr & (1U << 31)) != 0U) {
            g_Smmu.SmrPreserved[s] = 1;
        } else {
            g_Smmu.SmrPreserved[s] = 0;
        }
    }

    __atomic_store_n(&g_Smmu.Ready, 1, __ATOMIC_RELEASE);
    return 1;
}

/*
 * Map qciommuext8480.inf InputMappingIdBase -> kgsl_smmu @ 0x03DA0000 StreamID + preferred CB.
 * Returns 1 if this ARID belongs to kgsl_smmu (0x03xxxxxx) HLOS streams, 0 otherwise.
 * 0x030A0000 (S1_GPU_P / SecureGCCB -> gfx3d_secure SID 2) is treated as a safe software no-op at EL1.
 */
static BOOLEAN map_arid_to_kgsl_sid(ULONG input_id, uint16_t *out_sid, int32_t *out_pref_cb) {
    if ((input_id & 0xFF000000U) != 0x03000000U) {
        return 0; /* Display / Video / NPU / LPASS / etc. -> NOT kgsl_smmu! */
    }
    if (input_id == 0x030A0000U) {
        return 0; /* S1_GPU_P / SecureGCCB (TZ CPZ SID 2) -> software no-op on EL1 */
    }
    switch (input_id) {
    case 0x03030000U: *out_sid = 0U; *out_pref_cb = 0; return 1; /* S1_GPU (gfx3d_user) -> CB 0! */
    case 0x03030080U: *out_sid = 1U; *out_pref_cb = 1; return 1; /* S1_GPU_LPAC */
    case 0x03030040U: *out_sid = 4U; *out_pref_cb = 3; return 1; /* S1_GPU_ECP (GmuUserSpaceCB) */
    case 0x03030060U: *out_sid = 5U; *out_pref_cb = 4; return 1; /* S1_GPU_ECP_FW (GMU FW!) */
    case 0x03030020U: *out_sid = 7U; *out_pref_cb = 5; return 1; /* S1_GPU_ECAT */
    default:
        *out_sid = (uint16_t)(input_id & 0x1FU);
        *out_pref_cb = -1;
        return 1;
    }
}

static int32_t alloc_cb_locked(int32_t pref_cb) {
    if (pref_cb >= 0 && (ULONG)pref_cb < g_Smmu.NumCb &&
        (g_Smmu.AllowedCbMask & (1U << (ULONG)pref_cb)) != 0U &&
        (g_Smmu.CbUsedMask & (1U << (ULONG)pref_cb)) == 0U) {
        g_Smmu.CbUsedMask |= (1U << (ULONG)pref_cb);
        return pref_cb;
    }
    /* Reserve CB 0 exclusively for SID 0 (gfx3d_user) unless pref_cb == 0 */
    ULONG start = (pref_cb == 0) ? 0U : 1U;
    for (ULONG cb = start; cb < g_Smmu.NumCb && cb < 32U; cb++) {
        if ((g_Smmu.AllowedCbMask & (1U << cb)) != 0U &&
            (g_Smmu.CbUsedMask & (1U << cb)) == 0U) {
            g_Smmu.CbUsedMask |= (1U << cb);
            return (int32_t)cb;
        }
    }
    return -1;
}

static void program_cb_locked(ULONG cb, const DOMAIN_CONFIGURATION_ARM64 *cfg) {
    if (!g_Smmu.Ready || cb >= g_Smmu.NumCb) return;
    if ((g_Smmu.AllowedCbMask & (1U << cb)) == 0U) return;

    ULONG gr1_off = g_Smmu.PageSize;
    ULONG cb_off  = g_Smmu.CbSpaceOff + cb * g_Smmu.PageSize;
    ULONG vmid    = cb + 1U;
    ULONG asid    = cb + 1U;

    KIRQL cb_irql = KeAcquireSpinLockRaiseToDpc(&g_Smmu.CbLock[cb]);

    /* 1. Disable CB translation cleanly before reprogramming */
    mmio_write32(g_Smmu.Base, cb_off + SMMU_CB_SCTLR, 0U);
    dsb_sy();

    /* 2. Global Register Space 1 RMW (HALIOMMU.efi parity): CBA2R (VA64=1) + CBAR (S1_TRANS_S2_BYPASS | WB | NSH)
     *    NOTE: NEVER write SMMU_CB_ACTLR (+0x004) at EL1 — TZ/XPU2-locked on SM8750 NP05J!
     */
    ULONG old_cba2r = mmio_read32(g_Smmu.Base, gr1_off + SMMU_GR1_CBA2R(cb));
    ULONG cba2r = (old_cba2r & ~(g_Smmu.HasVmid16 ? 0xFFFF0001U : 1U)) | 1U;
    if (g_Smmu.HasVmid16) {
        cba2r |= ((vmid & 0xFFFFU) << 16);
    }
    mmio_write32(g_Smmu.Base, gr1_off + SMMU_GR1_CBA2R(cb), cba2r);

    ULONG old_cbar = mmio_read32(g_Smmu.Base, gr1_off + SMMU_GR1_CBAR(cb));
    ULONG cbar = (old_cbar & ~0x3F3FFU) | (1U << 16) | 0xF300U | (vmid & 0xFFU);
    mmio_write32(g_Smmu.Base, gr1_off + SMMU_GR1_CBAR(cb), cbar);
    dsb_sy();

    /* 3. TCR2: PA = OAS (bits 2:0), AS = 1 (bit 4 = 16-bit ASID), SEP = 7 (ARM_SMMU_TCR2_SEP_UPSTREAM) */
    ULONG tcr2 = (g_Smmu.Oas & 7U) | (1U << 4) | (7U << 15);
    mmio_write32(g_Smmu.Base, cb_off + SMMU_CB_TCR2, tcr2);

    /* 4. TCR: 4KB granule (TG0=0, TG1=2), WB-WA Inner-Shareable walks (kgsl_smmu is dma-coherent)
     * NOTE: WDK DOMAIN_CONFIGURATION_ARM64.InputSize0/1 are VA bit-widths (25..48),
     *       so ARMv8 TCR TxSZ = 64 - InputSize (valid 4KB range: 16..39).
     */
    uint64_t ttbr0_pa = (uint64_t)cfg->Ttbr0.QuadPart & 0x0000FFFFFFFFFFFFULL;
    uint64_t ttbr1_pa = (uint64_t)cfg->Ttbr1.QuadPart & 0x0000FFFFFFFFFFFFULL;

    ULONG epd0 = (ttbr0_pa == 0ULL) ? 1U : 0U;
    ULONG epd1 = (ttbr1_pa == 0ULL) ? 1U : 0U;
    ULONG a1   = (epd0 != 0U && epd1 == 0U) ? 1U : 0U;
    ULONG t0sz = 16U;
    ULONG t1sz = 16U;
    if (epd0 == 0U && cfg->InputSize0 >= 25U && cfg->InputSize0 <= 48U) {
        t0sz = 64U - (ULONG)cfg->InputSize0;
    }
    if (epd1 == 0U && cfg->InputSize1 >= 25U && cfg->InputSize1 <= 48U) {
        t1sz = 64U - (ULONG)cfg->InputSize1;
    }

    ULONG irgn = 1U; /* Normal WB-WA */
    ULONG orgn = 1U;
    ULONG sh   = 3U; /* Inner Shareable */

    ULONG tcr = t0sz
              | (epd0 << 7)
              | (irgn << 8)
              | (orgn << 10)
              | (sh   << 12)
              | (0U   << 14) /* TG0 = 0b00 (4KB) */
              | (t1sz << 16)
              | (a1   << 22) /* A1 = 1 only when TTBR0 disabled and TTBR1 active */
              | (epd1 << 23)
              | (irgn << 24)
              | (orgn << 26)
              | (sh   << 28)
              | (2U   << 30); /* TG1 = 0b10 (4KB!) */
    mmio_write32(g_Smmu.Base, cb_off + SMMU_CB_TCR, tcr);

    /* 5. TTBR0 & TTBR1 (64-bit split into lo/hi with 16-bit ASID in [63:48]) */
    uint64_t ttbr0_reg = ttbr0_pa | ((uint64_t)(asid & 0xFFFFU) << 48);
    uint64_t ttbr1_reg = ttbr1_pa | ((uint64_t)(asid & 0xFFFFU) << 48);
    mmio_write32(g_Smmu.Base, cb_off + SMMU_CB_TTBR0_LO, (ULONG)(ttbr0_reg & 0xFFFFFFFFULL));
    mmio_write32(g_Smmu.Base, cb_off + SMMU_CB_TTBR0_HI, (ULONG)(ttbr0_reg >> 32));
    mmio_write32(g_Smmu.Base, cb_off + SMMU_CB_TTBR1_LO, (ULONG)(ttbr1_reg & 0xFFFFFFFFULL));
    mmio_write32(g_Smmu.Base, cb_off + SMMU_CB_TTBR1_HI, (ULONG)(ttbr1_reg >> 32));

    /* 6. MAIR0 & MAIR1 directly from qciommu8480.sys */
    mmio_write32(g_Smmu.Base, cb_off + SMMU_CB_MAIR0, cfg->Mair0 ? cfg->Mair0 : 0xFF440C04U);
    mmio_write32(g_Smmu.Base, cb_off + SMMU_CB_MAIR1, cfg->Mair1);

    /* 7. Clear stale CB faults, invalidate CB TLB, then enable SCTLR */
    mmio_write32(g_Smmu.Base, cb_off + SMMU_CB_FSR, 0xFFFFFFFFU);
    smmu_flush_cb_locked(cb);

    ULONG sctlr = cfg->TranslationEnabled ? SMMU_CB_SCTLR_ENABLE : 0U;
    mmio_write32(g_Smmu.Base, cb_off + SMMU_CB_SCTLR, sctlr);
    dsb_sy();
    KeReleaseSpinLock(&g_Smmu.CbLock[cb], cb_irql);
}

static int32_t bind_sid_to_cb_locked(uint16_t sid, ULONG cb) {
    if (!g_Smmu.Ready) return -1;

    int32_t slot = -1;
    int32_t first_free = -1;
    uint8_t dup_slots[KGSL_SMMU_MAX_SMR];
    ULONG dup_count = 0U;

    /* Pass 1 (READ-ONLY): scan ALL NumSmr entries for preserved/cross-CB conflicts before ANY MMIO write! */
    for (ULONG i = 0; i < g_Smmu.NumSmr; i++) {
        ULONG smr = mmio_read32(g_Smmu.Base, SMMU_GR0_SMR(i));
        if ((smr & (1U << 31)) != 0U) {
            uint16_t cur_id   = (uint16_t)(smr & 0x7FFFU);
            uint16_t cur_mask = (uint16_t)((smr >> 16) & 0x7FFFU);
            if ((cur_id & ~cur_mask) == (sid & ~cur_mask)) {
                if (g_Smmu.SmrPreserved[i] || i >= g_Smmu.UsableSmrs) {
                    /* Preserved TZ/XBL/reserved SMR already owns this StreamID — abort to avoid SMCF! */
                    return -1;
                }
                if (g_Smmu.SmrOwnerCb[i] >= 0 && g_Smmu.SmrOwnerCb[i] != (int32_t)cb) {
                    /* Owned by another active CB — never steal another domain's SMR! */
                    return -1;
                }
                if (slot < 0) {
                    slot = (int32_t)i;
                } else {
                    dup_slots[dup_count++] = (uint8_t)i;
                }
            }
        } else if (i < g_Smmu.UsableSmrs && !g_Smmu.SmrPreserved[i] &&
                   g_Smmu.SmrOwnerCb[i] < 0 && first_free < 0) {
            first_free = (int32_t)i;
        }
    }
    if (slot < 0) slot = first_free;
    if (slot < 0) return -1;

    /* Pass 2 (MUTATE): clear secondary duplicates owned by this CB only after full Pass 1 succeeded */
    for (ULONG d = 0; d < dup_count; d++) {
        ULONG di = (ULONG)dup_slots[d];
        mmio_write32(g_Smmu.Base, SMMU_GR0_SMR(di), 0U);
        dsb_sy();
        mmio_write32(g_Smmu.Base, SMMU_GR0_S2CR(di), (1U << 16));
        dsb_sy();
        g_Smmu.SmrOwnerCb[di] = -1;
        g_Smmu.SmrSid[di]     = 0xFFFFU;
    }

    /* Atomically disable SMR first, write S2CR (TYPE=0 Translation -> cb), then enable SMR! */
    ULONG s2cr = (0U << 16) | (cb & 0xFFU);
    ULONG smr  = (1U << 31) | ((ULONG)sid & 0x7FFFU);
    mmio_write32(g_Smmu.Base, SMMU_GR0_SMR((ULONG)slot), 0U);
    dsb_sy();
    mmio_write32(g_Smmu.Base, SMMU_GR0_S2CR((ULONG)slot), s2cr);
    dsb_sy();
    mmio_write32(g_Smmu.Base, SMMU_GR0_SMR((ULONG)slot), smr);
    dsb_sy();

    g_Smmu.SmrOwnerCb[slot] = (int32_t)cb;
    g_Smmu.SmrSid[slot]     = sid;
    return slot;
}

static void unbind_sid_locked(uint16_t sid) {
    if (!g_Smmu.Ready) return;
    for (ULONG i = 0; i < g_Smmu.UsableSmrs; i++) {
        if (!g_Smmu.SmrPreserved[i] && g_Smmu.SmrSid[i] == sid && g_Smmu.SmrOwnerCb[i] >= 0) {
            mmio_write32(g_Smmu.Base, SMMU_GR0_SMR(i), 0U);
            dsb_sy();
            mmio_write32(g_Smmu.Base, SMMU_GR0_S2CR(i), (1U << 16)); /* BYPASS */
            dsb_sy();
            g_Smmu.SmrOwnerCb[i] = -1;
            g_Smmu.SmrSid[i]     = 0xFFFFU;
        }
    }
}

static void kgsl_release_cb_locked(ULONG cb, BOOLEAN shared_cb0) {
    if (cb == 0U && shared_cb0) {
        if (g_Smmu.KgslCb0RefCount > 0U) {
            g_Smmu.KgslCb0RefCount--;
        }
        if (g_Smmu.KgslCb0RefCount > 0U) {
            return; /* Another domain still shares CB 0 */
        }
    }
    if (g_Smmu.Ready && cb < g_Smmu.NumCb) {
        ULONG gr1_off = g_Smmu.PageSize;
        ULONG cb_off = g_Smmu.CbSpaceOff + cb * g_Smmu.PageSize;
        KIRQL cb_irql = KeAcquireSpinLockRaiseToDpc(&g_Smmu.CbLock[cb]);
        mmio_write32(g_Smmu.Base, cb_off + SMMU_CB_SCTLR, 0U);
        smmu_flush_cb_locked(cb);
        /* Restore CBAR VMID=0xFF so warm-reload probes recognize this CB as free */
        ULONG old_cbar = mmio_read32(g_Smmu.Base, gr1_off + SMMU_GR1_CBAR(cb));
        mmio_write32(g_Smmu.Base, gr1_off + SMMU_GR1_CBAR(cb), (old_cbar & ~0xFFU) | 0xFFU);
        dsb_sy();
        KeReleaseSpinLock(&g_Smmu.CbLock[cb], cb_irql);
    }
    g_Smmu.CbUsedMask &= ~(1U << cb);
}

/* ==================== DMA_IOMMU_INTERFACE v1 Callbacks ==================== */

static NTSTATUS SmmuDomainCreate(BOOLEAN IsRemappingDomain, PIOMMU_DMA_DOMAIN *DomainOut) {
    (void)IsRemappingDomain;
    if (!DomainOut) return STATUS_INVALID_PARAMETER;

    NP05J_SMMU_DOMAIN *dom = (NP05J_SMMU_DOMAIN *)ExAllocatePool2(
        POOL_FLAG_NON_PAGED, sizeof(NP05J_SMMU_DOMAIN), NP05J_SMMU_TAG);
    if (!dom) return STATUS_INSUFFICIENT_RESOURCES;

    zero_mem(dom, sizeof(*dom));
    dom->Magic   = NP05J_SMMU_TAG;
    dom->CbIndex = -1;
    for (ULONG i = 0; i < APPS_DOM_MAX_SMRS; i++) {
        dom->AppsSmrSlots[i] = -1;
    }
    *DomainOut   = (PIOMMU_DMA_DOMAIN)dom;
    return STATUS_SUCCESS;
}

static NTSTATUS SmmuDomainDelete(PIOMMU_DMA_DOMAIN Domain) {
    NP05J_SMMU_DOMAIN *dom = (NP05J_SMMU_DOMAIN *)Domain;
    if (!dom || dom->Magic != NP05J_SMMU_TAG) return STATUS_INVALID_PARAMETER;

    BOOLEAN was_apps = __atomic_load_n(&dom->IsAppsSmmu, __ATOMIC_ACQUIRE);
    int32_t old_cb   = -1;

    if (was_apps) {
        KIRQL irql = KeAcquireSpinLockRaiseToDpc(&g_AppsSmmu.Lock);
        old_cb = __atomic_load_n(&dom->CbIndex, __ATOMIC_RELAXED);
        __atomic_store_n(&dom->AttachedHw, 0, __ATOMIC_RELEASE);
        if (dom->IsAppsHlos) {
            apps_smmu_unbind_hlos_locked(dom);
            dom->IsAppsHlos = 0;
        }
        /* Never touch apps_smmu Display handoff SMR/S2CR or disable Display CB on delete */
        __atomic_store_n(&dom->CbIndex, -1, __ATOMIC_RELEASE);
        __atomic_store_n(&dom->Asid, 0U, __ATOMIC_RELEASE);
        KeReleaseSpinLock(&g_AppsSmmu.Lock, irql);

        /* Drain any in-flight SmmuFlushDomain/ByVaList on old_cb before freeing dom */
        if (old_cb >= 0 && (ULONG)old_cb < APPS_SMMU_MAX_CB) {
            KIRQL cb_irql = KeAcquireSpinLockRaiseToDpc(&g_AppsSmmu.CbLock[(ULONG)old_cb]);
            KeReleaseSpinLock(&g_AppsSmmu.CbLock[(ULONG)old_cb], cb_irql);
        }
    } else {
        KIRQL irql = KeAcquireSpinLockRaiseToDpc(&g_Smmu.Lock);
        old_cb = __atomic_load_n(&dom->CbIndex, __ATOMIC_RELAXED);
        __atomic_store_n(&dom->AttachedHw, 0, __ATOMIC_RELEASE);
        if (old_cb >= 0 && (ULONG)old_cb < g_Smmu.NumCb) {
            ULONG cb = (ULONG)old_cb;
            BOOLEAN last_cb0_user = !(cb == 0U && dom->SharedKgslCb0 && g_Smmu.KgslCb0RefCount > 1U);
            if (last_cb0_user) {
                for (ULONG s = 0; s < 32U; s++) {
                    if ((dom->AttachedSidMask & (1U << s)) != 0U) {
                        unbind_sid_locked((uint16_t)s);
                    }
                }
            }
            kgsl_release_cb_locked(cb, dom->SharedKgslCb0);
            dom->SharedKgslCb0      = 0;
            dom->AttachedSidMask    = 0U;
            dom->PendingKgslSidMask = 0U;
            __atomic_store_n(&dom->CbIndex, -1, __ATOMIC_RELEASE);
        } else {
            dom->PendingKgslSidMask = 0U;
        }
        __atomic_store_n(&dom->Asid, 0U, __ATOMIC_RELEASE);
        KeReleaseSpinLock(&g_Smmu.Lock, irql);

        /* Drain any in-flight SmmuFlushDomain/ByVaList on old_cb before freeing dom */
        if (old_cb >= 0 && (ULONG)old_cb < KGSL_SMMU_MAX_CB) {
            KIRQL cb_irql = KeAcquireSpinLockRaiseToDpc(&g_Smmu.CbLock[(ULONG)old_cb]);
            KeReleaseSpinLock(&g_Smmu.CbLock[(ULONG)old_cb], cb_irql);
        }
    }

    dom->Magic = 0U;
    ExFreePoolWithTag(dom, NP05J_SMMU_TAG);
    return STATUS_SUCCESS;
}

static NTSTATUS SmmuDomainConfigure(PIOMMU_DMA_DOMAIN Domain, PDOMAIN_CONFIGURATION Configuration) {
    NP05J_SMMU_DOMAIN *dom = (NP05J_SMMU_DOMAIN *)Domain;
    if (!dom || dom->Magic != NP05J_SMMU_TAG || !Configuration) {
        return STATUS_INVALID_PARAMETER;
    }
    if (Configuration->Type != DomainConfigurationArm64) {
        return STATUS_INVALID_PARAMETER;
    }

    /* Fixed global lock order: g_AppsSmmu.Lock -> g_Smmu.Lock.
     * If IsAppsSmmu == 0, acquire g_Smmu.Lock and re-check IsAppsSmmu in case a concurrent
     * SmmuDomainAttachDevice transitioned the domain to apps_smmu (0 -> 1). */
    if (!__atomic_load_n(&dom->IsAppsSmmu, __ATOMIC_ACQUIRE)) {
        NTSTATUS st = STATUS_SUCCESS;
        KIRQL irql = KeAcquireSpinLockRaiseToDpc(&g_Smmu.Lock);
        if (!__atomic_load_n(&dom->IsAppsSmmu, __ATOMIC_ACQUIRE)) {
            dom->Cfg        = Configuration->Arm64;
            dom->Configured = 1;
            int32_t cur_cb  = __atomic_load_n(&dom->CbIndex, __ATOMIC_RELAXED);
            if (__atomic_load_n(&dom->AttachedHw, __ATOMIC_RELAXED) && cur_cb >= 0 &&
                __atomic_load_n(&g_Smmu.Ready, __ATOMIC_ACQUIRE)) {
                ULONG cb = (ULONG)cur_cb;
                program_cb_locked(cb, &dom->Cfg);
                __atomic_store_n(&dom->Asid, (uint16_t)(cb + 1U), __ATOMIC_RELEASE);

                /* Now that CB page tables are live, bind any kgsl_smmu SIDs deferred from Attach-before-Configure */
                ULONG pending = dom->PendingKgslSidMask;
                if (pending != 0U) {
                    ULONG newly_bound = 0U;
                    for (ULONG s = 0; s < 32U; s++) {
                        if ((pending & (1U << s)) == 0U) continue;
                        if (bind_sid_to_cb_locked((uint16_t)s, cb) < 0) {
                            for (ULONG r = 0; r < s; r++) {
                                if ((newly_bound & (1U << r)) != 0U) {
                                    unbind_sid_locked((uint16_t)r);
                                    dom->AttachedSidMask &= ~(1U << r);
                                }
                            }
                            st = STATUS_INSUFFICIENT_RESOURCES;
                            break;
                        }
                        if ((dom->AttachedSidMask & (1U << s)) == 0U) {
                            newly_bound |= (1U << s);
                        }
                        dom->AttachedSidMask |= (1U << s);
                    }
                    if (st == STATUS_SUCCESS) {
                        dom->PendingKgslSidMask = 0U;
                        KIRQL cb_irql = KeAcquireSpinLockRaiseToDpc(&g_Smmu.CbLock[cb]);
                        smmu_flush_cb_locked(cb);
                        KeReleaseSpinLock(&g_Smmu.CbLock[cb], cb_irql);
                    }
                }
            }
            KeReleaseSpinLock(&g_Smmu.Lock, irql);
            return st;
        }
        KeReleaseSpinLock(&g_Smmu.Lock, irql);
    }

    {
        NTSTATUS st = STATUS_SUCCESS;
        KIRQL irql = KeAcquireSpinLockRaiseToDpc(&g_AppsSmmu.Lock);
        dom->Cfg        = Configuration->Arm64;
        dom->Configured = 1;
        int32_t cur_cb  = __atomic_load_n(&dom->CbIndex, __ATOMIC_RELAXED);
        if (__atomic_load_n(&dom->AttachedHw, __ATOMIC_RELAXED) && cur_cb >= 0 &&
            __atomic_load_n(&g_AppsSmmu.Ready, __ATOMIC_ACQUIRE)) {
            ULONG cb = (ULONG)cur_cb;
            if (dom->IsAppsHlos) {
                apps_smmu_program_audio_cb_locked(cb, &dom->Cfg, dom->MaxIovaBits, &dom->IovaWarned);
                /* Bind any HLOS SMRs that were deferred until CB page tables were configured */
                ULONG en_mask = smmu_get_enable_mask();
                for (ULONG p = 0; p < dom->PendingHlosCount; p++) {
                    const APPS_SMMU_CLIENT *cli = apps_smmu_find_hlos_client(dom->PendingHlosArids[p]);
                    if (cli != NULL && (en_mask & cli->EnableBit) != 0U &&
                        !apps_smmu_bind_client_with_rollback_locked(dom, cli, cb)) {
                        st = STATUS_INSUFFICIENT_RESOURCES;
                        break;
                    }
                }
                dom->PendingHlosCount = 0U;
                KIRQL cb_irql = KeAcquireSpinLockRaiseToDpc(&g_AppsSmmu.CbLock[cb]);
                apps_smmu_flush_cb_locked(cb);
                KeReleaseSpinLock(&g_AppsSmmu.CbLock[cb], cb_irql);
            } else {
                apps_smmu_program_cb_locked(cb, &dom->Cfg, dom->MaxIovaBits, &dom->IovaWarned);
            }
            __atomic_store_n(&dom->Asid, (uint16_t)((cb + 1U) & 0xFFU), __ATOMIC_RELEASE);
        }
        KeReleaseSpinLock(&g_AppsSmmu.Lock, irql);
        return st;
    }
}

static NTSTATUS SmmuDomainAttachDevice(
    PIOMMU_DMA_DOMAIN Domain,
    PDEVICE_OBJECT Pdo,
    ULONG InputMappingIdBase,
    ULONG MappingCount)
{
    (void)Pdo;
    NP05J_SMMU_DOMAIN *dom = (NP05J_SMMU_DOMAIN *)Domain;
    if (!dom || dom->Magic != NP05J_SMMU_TAG) return STATUS_INVALID_PARAMETER;

    ULONG en_mask = smmu_get_enable_mask();

    /* Display HLOS (MdpNonSecurePT, ARID 0x00030000/01 -> apps_smmu SID 0x800 handoff CB) */
    if ((InputMappingIdBase & 0xFFFFFFE0U) == ARID_DISPLAY_HLOS) {
        if ((en_mask & SMMU_EN_DISPLAY) == 0U) {
            return STATUS_SUCCESS; /* Masked off via EnableMask -> clean software no-op */
        }
        KIRQL irql = KeAcquireSpinLockRaiseToDpc(&g_AppsSmmu.Lock);
        if (apps_smmu_probe_mdp_cb_locked() && g_AppsSmmu.MdpCb >= 0) {
            /* Serialize 0->1 IsAppsSmmu transition against concurrent SmmuDomainConfigure on g_Smmu.Lock */
            if (!__atomic_load_n(&dom->IsAppsSmmu, __ATOMIC_RELAXED)) {
                KIRQL s_irql = KeAcquireSpinLockRaiseToDpc(&g_Smmu.Lock);
                __atomic_store_n(&dom->IsAppsSmmu, 1, __ATOMIC_RELEASE);
                KeReleaseSpinLock(&g_Smmu.Lock, s_irql);
            }
            dom->IsAppsHlos  = 0;
            dom->MaxIovaBits = 32U; /* mdp_hf_qtb @ 0x17d0000: qcom,iova-width = 32 */
            __atomic_store_n(&dom->CbIndex, g_AppsSmmu.MdpCb, __ATOMIC_RELAXED);
            __atomic_store_n(&dom->Asid, (uint16_t)(((ULONG)g_AppsSmmu.MdpCb + 1U) & 0xFFU), __ATOMIC_RELAXED);
            if (dom->Configured) {
                apps_smmu_program_cb_locked((ULONG)g_AppsSmmu.MdpCb, &dom->Cfg, dom->MaxIovaBits, &dom->IovaWarned);
            }
            __atomic_store_n(&dom->AttachedHw, 1, __ATOMIC_RELEASE);
        }
        KeReleaseSpinLock(&g_AppsSmmu.Lock, irql);
        return STATUS_SUCCESS;
    }

    /* apps_smmu HLOS clients (Audio / ADSP / CDSP / Sensors + EnableMask-gated Crypto/Video/EVA/Camera/QDSS) */
    const APPS_SMMU_CLIENT *hlos_cli = apps_smmu_find_hlos_client(InputMappingIdBase);
    if (hlos_cli != NULL) {
        if ((en_mask & hlos_cli->EnableBit) == 0U) {
            return STATUS_SUCCESS; /* Masked off via EnableMask -> clean software no-op */
        }
        NTSTATUS st = STATUS_SUCCESS;
        KIRQL irql = KeAcquireSpinLockRaiseToDpc(&g_AppsSmmu.Lock);
        if (!apps_smmu_probe_mdp_cb_locked()) {
            KeReleaseSpinLock(&g_AppsSmmu.Lock, irql);
            return STATUS_UNSUCCESSFUL;
        }
        BOOLEAN was_attached = __atomic_load_n(&dom->AttachedHw, __ATOMIC_RELAXED);
        int32_t cur_cb       = __atomic_load_n(&dom->CbIndex, __ATOMIC_RELAXED);
        if (cur_cb < 0) {
            cur_cb = apps_smmu_alloc_audio_cb_locked();
            __atomic_store_n(&dom->CbIndex, cur_cb, __ATOMIC_RELAXED);
        }
        if (cur_cb < 6) {
            KeReleaseSpinLock(&g_AppsSmmu.Lock, irql);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        ULONG cb = (ULONG)cur_cb;
        /* Serialize 0->1 IsAppsSmmu transition against concurrent SmmuDomainConfigure on g_Smmu.Lock */
        if (!__atomic_load_n(&dom->IsAppsSmmu, __ATOMIC_RELAXED)) {
            KIRQL s_irql = KeAcquireSpinLockRaiseToDpc(&g_Smmu.Lock);
            __atomic_store_n(&dom->IsAppsSmmu, 1, __ATOMIC_RELEASE);
            KeReleaseSpinLock(&g_Smmu.Lock, s_irql);
        }
        dom->IsAppsHlos = 1;
        if (dom->MaxIovaBits == 0U || hlos_cli->MaxIovaBits < dom->MaxIovaBits) {
            dom->MaxIovaBits = hlos_cli->MaxIovaBits;
        }
        __atomic_store_n(&dom->Asid, (uint16_t)((cb + 1U) & 0xFFU), __ATOMIC_RELAXED);
        if (!was_attached) {
            dom->AppsAttachCount = 0U;
            if (dom->Configured) {
                apps_smmu_program_audio_cb_locked(cb, &dom->Cfg, dom->MaxIovaBits, &dom->IovaWarned);
            }
        }
        if (dom->Configured) {
            /* CB page tables are ready — bind SMRs with atomic rollback on failure */
            if (!apps_smmu_bind_client_with_rollback_locked(dom, hlos_cli, cb)) {
                if (!was_attached) {
                    apps_smmu_unbind_hlos_locked(dom);
                    dom->IsAppsHlos = 0;
                    __atomic_store_n(&dom->AttachedHw, 0, __ATOMIC_RELEASE);
                    __atomic_store_n(&dom->CbIndex, -1, __ATOMIC_RELEASE);
                    __atomic_store_n(&dom->Asid, 0U, __ATOMIC_RELEASE);
                }
                st = STATUS_INSUFFICIENT_RESOURCES;
            } else {
                dom->AppsAttachCount++;
                __atomic_store_n(&dom->AttachedHw, 1, __ATOMIC_RELEASE);
                KIRQL cb_irql = KeAcquireSpinLockRaiseToDpc(&g_AppsSmmu.CbLock[cb]);
                apps_smmu_flush_cb_locked(cb);
                KeReleaseSpinLock(&g_AppsSmmu.CbLock[cb], cb_irql);
            }
        } else {
            /* Defer SMR.VALID=1 until SmmuDomainConfigure() programs TTBR0/TCR/SCTLR */
            if (dom->PendingHlosCount >= APPS_DOM_MAX_PENDING) {
                if (!was_attached) {
                    apps_smmu_unbind_hlos_locked(dom);
                    dom->IsAppsHlos = 0;
                    __atomic_store_n(&dom->AttachedHw, 0, __ATOMIC_RELEASE);
                    __atomic_store_n(&dom->CbIndex, -1, __ATOMIC_RELEASE);
                    __atomic_store_n(&dom->Asid, 0U, __ATOMIC_RELEASE);
                }
                st = STATUS_INSUFFICIENT_RESOURCES;
            } else {
                dom->PendingHlosArids[dom->PendingHlosCount++] = InputMappingIdBase;
                dom->AppsAttachCount++;
                __atomic_store_n(&dom->AttachedHw, 1, __ATOMIC_RELEASE);
            }
        }
        KeReleaseSpinLock(&g_AppsSmmu.Lock, irql);
        return st;
    }

    uint16_t base_sid = 0U;
    int32_t  pref_cb  = -1;
    if (!map_arid_to_kgsl_sid(InputMappingIdBase, &base_sid, &pref_cb)) {
        /* Secure VMIDs (0x09/0x0A/0x0B), absent Video AV1E (0x1B), or unmapped ARIDs: software-only success */
        return STATUS_SUCCESS;
    }

    if (MappingCount == 0U) MappingCount = 1U;

    KIRQL irql = KeAcquireSpinLockRaiseToDpc(&g_Smmu.Lock);
    if (!smmu_probe_hw_locked()) {
        KeReleaseSpinLock(&g_Smmu.Lock, irql);
        return STATUS_UNSUCCESSFUL;
    }

    BOOLEAN newly_shared_cb0 = 0;
    int32_t cur_cb = __atomic_load_n(&dom->CbIndex, __ATOMIC_RELAXED);
    if (cur_cb < 0) {
        if (pref_cb == 0 && (g_Smmu.AllowedCbMask & 1U) != 0U && (g_Smmu.CbUsedMask & 1U) != 0U) {
            /* Share CB 0 across SID 0 domains so GMU/GFX S1_GPU is never evicted to CB 1! */
            cur_cb             = 0;
            dom->SharedKgslCb0 = 1;
            g_Smmu.KgslCb0RefCount++;
            newly_shared_cb0   = 1;
        } else {
            cur_cb = alloc_cb_locked(pref_cb);
            if (cur_cb < 0) {
                KeReleaseSpinLock(&g_Smmu.Lock, irql);
                return STATUS_INSUFFICIENT_RESOURCES;
            }
            if (cur_cb == 0) {
                dom->SharedKgslCb0     = 1;
                g_Smmu.KgslCb0RefCount = 1U;
            }
        }
        __atomic_store_n(&dom->CbIndex, cur_cb, __ATOMIC_RELAXED);
    }

    ULONG cb = (ULONG)cur_cb;
    BOOLEAN was_attached = __atomic_load_n(&dom->AttachedHw, __ATOMIC_RELAXED);
    __atomic_store_n(&dom->IsAppsSmmu, 0, __ATOMIC_RELAXED);
    dom->MaxIovaBits = 48U; /* gpu_qtb @ 0x3de8000: qcom,iova-width = 49 (ARMv8 48-bit) */
    __atomic_store_n(&dom->Asid, (uint16_t)(cb + 1U), __ATOMIC_RELAXED);

    /* Never expose SMR.VALID=1 pointing at an unprogrammed CB!
     * If Attach arrives before Configure (and this is not an already-active shared CB 0),
     * defer bind_sid_to_cb_locked() into PendingKgslSidMask until SmmuDomainConfigure() runs. */
    if (!dom->Configured && !newly_shared_cb0) {
        for (ULONG i = 0; i < MappingCount; i++) {
            uint16_t sid = (uint16_t)(base_sid + i);
            if (sid < 32U) {
                dom->PendingKgslSidMask |= (1U << sid);
            }
        }
        __atomic_store_n(&dom->AttachedHw, 1, __ATOMIC_RELEASE);
        KeReleaseSpinLock(&g_Smmu.Lock, irql);
        return STATUS_SUCCESS;
    }

    /* Program Context Bank FIRST before exposing StreamID via SMR.VALID=1
     * (only on first attach and not clobbering an already-active shared CB 0!). */
    if (dom->Configured && !was_attached && !newly_shared_cb0) {
        program_cb_locked(cb, &dom->Cfg);
    }

    ULONG newly_bound_mask = 0U;
    for (ULONG i = 0; i < MappingCount; i++) {
        uint16_t sid = (uint16_t)(base_sid + i);
        if (bind_sid_to_cb_locked(sid, cb) < 0) {
            for (ULONG j = 0; j < i; j++) {
                uint16_t rb_sid = (uint16_t)(base_sid + j);
                if (rb_sid < 32U && (newly_bound_mask & (1U << rb_sid)) != 0U) {
                    unbind_sid_locked(rb_sid);
                    dom->AttachedSidMask &= ~(1U << rb_sid);
                }
            }
            if (!was_attached && (dom->AttachedSidMask | dom->PendingKgslSidMask) == 0U) {
                kgsl_release_cb_locked(cb, dom->SharedKgslCb0);
                dom->SharedKgslCb0 = 0;
                __atomic_store_n(&dom->AttachedHw, 0, __ATOMIC_RELEASE);
                __atomic_store_n(&dom->CbIndex, -1, __ATOMIC_RELEASE);
                __atomic_store_n(&dom->Asid, 0U, __ATOMIC_RELEASE);
            }
            KeReleaseSpinLock(&g_Smmu.Lock, irql);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        if (sid < 32U) {
            if ((dom->AttachedSidMask & (1U << sid)) == 0U) {
                newly_bound_mask |= (1U << sid);
            }
            dom->AttachedSidMask    |= (1U << sid);
            dom->PendingKgslSidMask &= ~(1U << sid);
        }
    }

    __atomic_store_n(&dom->AttachedHw, 1, __ATOMIC_RELEASE);
    {
        KIRQL cb_irql = KeAcquireSpinLockRaiseToDpc(&g_Smmu.CbLock[cb]);
        smmu_flush_cb_locked(cb);
        KeReleaseSpinLock(&g_Smmu.CbLock[cb], cb_irql);
    }
    KeReleaseSpinLock(&g_Smmu.Lock, irql);
    return STATUS_SUCCESS;
}

static NTSTATUS SmmuDomainDetachDevice(
    PIOMMU_DMA_DOMAIN Domain,
    PDEVICE_OBJECT Pdo,
    ULONG InputMappingId)
{
    (void)Pdo;
    NP05J_SMMU_DOMAIN *dom = (NP05J_SMMU_DOMAIN *)Domain;
    if (!dom || dom->Magic != NP05J_SMMU_TAG) return STATUS_INVALID_PARAMETER;

    if (__atomic_load_n(&dom->IsAppsSmmu, __ATOMIC_ACQUIRE) ||
        (InputMappingId & 0xFFFFFFE0U) == ARID_DISPLAY_HLOS ||
        apps_smmu_find_hlos_client(InputMappingId) != NULL) {
        KIRQL irql = KeAcquireSpinLockRaiseToDpc(&g_AppsSmmu.Lock);
        if (dom->IsAppsHlos) {
            /* If detached before DomainConfigure(), scrub matching entry from PendingHlosArids[] */
            for (ULONG p = 0; p < dom->PendingHlosCount; p++) {
                if (dom->PendingHlosArids[p] == InputMappingId ||
                    (dom->PendingHlosArids[p] & 0xFFFFFFE0U) == (InputMappingId & 0xFFFFFFE0U)) {
                    for (ULONG q = p + 1U; q < dom->PendingHlosCount; q++) {
                        dom->PendingHlosArids[q - 1U] = dom->PendingHlosArids[q];
                    }
                    dom->PendingHlosCount--;
                    break;
                }
            }
            if (dom->AppsAttachCount > 0U) {
                dom->AppsAttachCount--;
            }
            int32_t cur_cb = __atomic_load_n(&dom->CbIndex, __ATOMIC_RELAXED);
            if (dom->AppsAttachCount == 0U) {
                __atomic_store_n(&dom->AttachedHw, 0, __ATOMIC_RELEASE);
                apps_smmu_unbind_hlos_locked(dom);
                dom->IsAppsHlos = 0;
                __atomic_store_n(&dom->CbIndex, -1, __ATOMIC_RELEASE);
                __atomic_store_n(&dom->Asid, 0U, __ATOMIC_RELEASE);
            } else if (cur_cb >= 0 && (ULONG)cur_cb < g_AppsSmmu.NumCb) {
                ULONG cb = (ULONG)cur_cb;
                KIRQL cb_irql = KeAcquireSpinLockRaiseToDpc(&g_AppsSmmu.CbLock[cb]);
                apps_smmu_flush_cb_locked(cb);
                KeReleaseSpinLock(&g_AppsSmmu.CbLock[cb], cb_irql);
            }
        } else {
            /* Display HLOS (MdpNonSecurePT, ARID 0x00030000/01): keep AttachedHw/CbIndex live
             * across transient S0ix/D3 detach so SmmuFlushDomain/ByVaList never silently drop
             * TLB invalidations on the active MdpCb; SmmuDomainDelete handles final teardown. */
            int32_t cur_cb = __atomic_load_n(&dom->CbIndex, __ATOMIC_RELAXED);
            if (cur_cb >= 0 && (ULONG)cur_cb < g_AppsSmmu.NumCb &&
                __atomic_load_n(&g_AppsSmmu.Ready, __ATOMIC_ACQUIRE)) {
                ULONG cb = (ULONG)cur_cb;
                KIRQL cb_irql = KeAcquireSpinLockRaiseToDpc(&g_AppsSmmu.CbLock[cb]);
                apps_smmu_flush_cb_locked(cb);
                KeReleaseSpinLock(&g_AppsSmmu.CbLock[cb], cb_irql);
            }
        }
        KeReleaseSpinLock(&g_AppsSmmu.Lock, irql);
        return STATUS_SUCCESS;
    }

    uint16_t sid = 0U;
    int32_t  pref_cb = -1;
    if (!map_arid_to_kgsl_sid(InputMappingId, &sid, &pref_cb)) {
        return STATUS_SUCCESS;
    }

    KIRQL irql = KeAcquireSpinLockRaiseToDpc(&g_Smmu.Lock);
    int32_t cur_cb = __atomic_load_n(&dom->CbIndex, __ATOMIC_RELAXED);
    BOOLEAN shared_still_active = (cur_cb == 0 && dom->SharedKgslCb0 && g_Smmu.KgslCb0RefCount > 1U);
    if (sid < 32U && (dom->AttachedSidMask & (1U << sid)) != 0U && !shared_still_active) {
        unbind_sid_locked(sid);
    }
    if (sid < 32U) {
        dom->AttachedSidMask    &= ~(1U << sid);
        dom->PendingKgslSidMask &= ~(1U << sid);
    }
    if (cur_cb >= 0 && (ULONG)cur_cb < g_Smmu.NumCb) {
        ULONG cb = (ULONG)cur_cb;
        if ((dom->AttachedSidMask | dom->PendingKgslSidMask) == 0U) {
            __atomic_store_n(&dom->AttachedHw, 0, __ATOMIC_RELEASE);
            kgsl_release_cb_locked(cb, dom->SharedKgslCb0);
            dom->SharedKgslCb0 = 0;
            __atomic_store_n(&dom->CbIndex, -1, __ATOMIC_RELEASE);
            __atomic_store_n(&dom->Asid, 0U, __ATOMIC_RELEASE);
        } else if (dom->AttachedSidMask != 0U) {
            KIRQL cb_irql = KeAcquireSpinLockRaiseToDpc(&g_Smmu.CbLock[cb]);
            smmu_flush_cb_locked(cb);
            KeReleaseSpinLock(&g_Smmu.CbLock[cb], cb_irql);
        }
    }
    KeReleaseSpinLock(&g_Smmu.Lock, irql);
    return STATUS_SUCCESS;
}

static NTSTATUS SmmuFlushDomain(PIOMMU_DMA_DOMAIN Domain) {
    NP05J_SMMU_DOMAIN *dom = (NP05J_SMMU_DOMAIN *)Domain;
    if (!dom || dom->Magic != NP05J_SMMU_TAG) return STATUS_INVALID_PARAMETER;
    if (!__atomic_load_n(&dom->AttachedHw, __ATOMIC_ACQUIRE)) return STATUS_SUCCESS;

    BOOLEAN is_apps = __atomic_load_n(&dom->IsAppsSmmu, __ATOMIC_ACQUIRE);
    int32_t cb_i    = __atomic_load_n(&dom->CbIndex, __ATOMIC_ACQUIRE);
    if (cb_i < 0) return STATUS_SUCCESS;

    ULONG cb = (ULONG)cb_i;
    if (is_apps) {
        if (cb >= APPS_SMMU_MAX_CB) return STATUS_SUCCESS;
        /* Per-CB spinlock: zero cross-subsystem contention; re-validate dom state under lock */
        KIRQL irql = KeAcquireSpinLockRaiseToDpc(&g_AppsSmmu.CbLock[cb]);
        if (__atomic_load_n(&dom->AttachedHw, __ATOMIC_ACQUIRE) &&
            __atomic_load_n(&dom->CbIndex, __ATOMIC_ACQUIRE) == cb_i &&
            __atomic_load_n(&g_AppsSmmu.Ready, __ATOMIC_ACQUIRE) &&
            __atomic_load_n(&g_AppsSmmu.Base, __ATOMIC_ACQUIRE) && cb < g_AppsSmmu.NumCb) {
            apps_smmu_flush_cb_locked(cb);
        }
        KeReleaseSpinLock(&g_AppsSmmu.CbLock[cb], irql);
    } else {
        if (cb >= KGSL_SMMU_MAX_CB) return STATUS_SUCCESS;
        KIRQL irql = KeAcquireSpinLockRaiseToDpc(&g_Smmu.CbLock[cb]);
        if (__atomic_load_n(&dom->AttachedHw, __ATOMIC_ACQUIRE) &&
            __atomic_load_n(&dom->CbIndex, __ATOMIC_ACQUIRE) == cb_i &&
            __atomic_load_n(&g_Smmu.Ready, __ATOMIC_ACQUIRE) &&
            __atomic_load_n(&g_Smmu.Base, __ATOMIC_ACQUIRE) && cb < g_Smmu.NumCb) {
            smmu_flush_cb_locked(cb);
        }
        KeReleaseSpinLock(&g_Smmu.CbLock[cb], irql);
    }
    return STATUS_SUCCESS;
}

static NTSTATUS SmmuFlushDomainByVaList(PIOMMU_DMA_DOMAIN Domain, BOOLEAN LastLevel, ULONG Number, PVOID VaList) {
    NP05J_SMMU_DOMAIN *dom = (NP05J_SMMU_DOMAIN *)Domain;
    if (!dom || dom->Magic != NP05J_SMMU_TAG) return STATUS_INVALID_PARAMETER;
    if (!__atomic_load_n(&dom->AttachedHw, __ATOMIC_ACQUIRE)) return STATUS_SUCCESS;

    /* Fall back to full CB flush above 32 pages (faster than 33..256 MMIO VA writes) */
    if (!VaList || Number == 0U || Number > 32U) {
        return SmmuFlushDomain(Domain);
    }

    BOOLEAN is_apps = __atomic_load_n(&dom->IsAppsSmmu, __ATOMIC_ACQUIRE);
    int32_t cb_i    = __atomic_load_n(&dom->CbIndex, __ATOMIC_ACQUIRE);
    if (cb_i < 0) return STATUS_SUCCESS;

    const ULONG64 *vas = (const ULONG64 *)VaList;
    ULONG cb = (ULONG)cb_i;
    if (is_apps) {
        if (cb >= APPS_SMMU_MAX_CB) return STATUS_SUCCESS;
        KIRQL irql = KeAcquireSpinLockRaiseToDpc(&g_AppsSmmu.CbLock[cb]);
        volatile uint8_t *base = __atomic_load_n(&g_AppsSmmu.Base, __ATOMIC_ACQUIRE);
        if (__atomic_load_n(&dom->AttachedHw, __ATOMIC_ACQUIRE) &&
            __atomic_load_n(&dom->CbIndex, __ATOMIC_ACQUIRE) == cb_i &&
            __atomic_load_n(&g_AppsSmmu.Ready, __ATOMIC_ACQUIRE) && base && cb < g_AppsSmmu.NumCb) {
            ULONG cb_off = g_AppsSmmu.CbSpaceOff + cb * g_AppsSmmu.PageSize;
            uint16_t raw_asid = __atomic_load_n(&dom->Asid, __ATOMIC_ACQUIRE);
            uint16_t asid = raw_asid ? raw_asid : (uint16_t)((cb + 1U) & 0xFFU);
            /* Use All-ASID TLBIVAA/TLBIVAAL on XBL-handed-off Display MdpCb */
            BOOLEAN all_asid = ((int32_t)cb == g_AppsSmmu.MdpCb) ? 1 : 0;
            smmu_flush_cb_va_list_locked(base, cb_off, asid, all_asid, LastLevel, Number, vas);
        }
        KeReleaseSpinLock(&g_AppsSmmu.CbLock[cb], irql);
    } else {
        if (cb >= KGSL_SMMU_MAX_CB) return STATUS_SUCCESS;
        KIRQL irql = KeAcquireSpinLockRaiseToDpc(&g_Smmu.CbLock[cb]);
        volatile uint8_t *base = __atomic_load_n(&g_Smmu.Base, __ATOMIC_ACQUIRE);
        if (__atomic_load_n(&dom->AttachedHw, __ATOMIC_ACQUIRE) &&
            __atomic_load_n(&dom->CbIndex, __ATOMIC_ACQUIRE) == cb_i &&
            __atomic_load_n(&g_Smmu.Ready, __ATOMIC_ACQUIRE) && base && cb < g_Smmu.NumCb) {
            ULONG cb_off = g_Smmu.CbSpaceOff + cb * g_Smmu.PageSize;
            uint16_t raw_asid = __atomic_load_n(&dom->Asid, __ATOMIC_ACQUIRE);
            uint16_t asid = raw_asid ? raw_asid : (uint16_t)(cb + 1U);
            /* Use All-ASID TLBIVAA/TLBIVAAL on Adreno 830 CB 0 (dynamic per-process ASIDs!) */
            BOOLEAN all_asid = (cb == 0U) ? 1 : 0;
            smmu_flush_cb_va_list_locked(base, cb_off, asid, all_asid, LastLevel, Number, vas);
        }
        KeReleaseSpinLock(&g_Smmu.CbLock[cb], irql);
    }
    return STATUS_SUCCESS;
}

static NTSTATUS SmmuQueryInputMappings(PDEVICE_OBJECT Pdo, PVOID Buffer, ULONG BufferLength, ULONG *ReturnLength) {
    (void)Pdo; (void)Buffer; (void)BufferLength;
    if (ReturnLength) *ReturnLength = 0U;
    return STATUS_NOT_IMPLEMENTED;
}

static NTSTATUS SmmuMapLogicalRange(PIOMMU_DMA_DOMAIN Domain, ULONG Permissions, PMDL Mdl, ULONG64 LogicalAddress) {
    (void)Domain; (void)Permissions; (void)Mdl; (void)LogicalAddress;
    return STATUS_SUCCESS;
}

static NTSTATUS SmmuUnmapLogicalRange(PIOMMU_DMA_DOMAIN Domain, ULONG64 LogicalAddress, SIZE_T NumberOfPages) {
    if (NumberOfPages > 0U && NumberOfPages <= 32U) {
        ULONG64 vas[32];
        ULONG64 base_va = LogicalAddress & ~0xFFFULL;
        for (SIZE_T i = 0; i < NumberOfPages; i++) {
            vas[i] = base_va + ((ULONG64)i << 12);
        }
        return SmmuFlushDomainByVaList(Domain, 1, (ULONG)NumberOfPages, vas);
    }
    return SmmuFlushDomain(Domain);
}

static NTSTATUS SmmuMapIdentityRange(PIOMMU_DMA_DOMAIN Domain, ULONG Permissions, PMDL Mdl) {
    (void)Domain; (void)Permissions; (void)Mdl;
    return STATUS_SUCCESS;
}

static NTSTATUS SmmuUnmapIdentityRange(PIOMMU_DMA_DOMAIN Domain, PMDL Mdl) {
    (void)Mdl;
    return SmmuFlushDomain(Domain);
}

static NTSTATUS SmmuSetDeviceFaultReporting(
    PDEVICE_OBJECT Pdo,
    ULONG InputMappingIdBase,
    BOOLEAN Enable,
    PVOID FaultConfig)
{
    (void)Pdo; (void)InputMappingIdBase; (void)Enable; (void)FaultConfig;
    return STATUS_SUCCESS;
}

/* ==================== Exported API & Kernel Export Driver Lifecycle ==================== */

static void ensure_initialized(void) {
    int32_t st = __atomic_load_n(&g_LockInit, __ATOMIC_ACQUIRE);
    if (st == 2) return;
    int32_t expected = 0;
    if (__atomic_compare_exchange_n(&g_LockInit, &expected, 1, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        KeInitializeSpinLock(&g_Smmu.Lock);
        for (ULONG i = 0; i < KGSL_SMMU_MAX_CB; i++) {
            KeInitializeSpinLock(&g_Smmu.CbLock[i]);
        }
        KeInitializeSpinLock(&g_AppsSmmu.Lock);
        for (ULONG i = 0; i < APPS_SMMU_MAX_CB; i++) {
            KeInitializeSpinLock(&g_AppsSmmu.CbLock[i]);
        }
        __atomic_store_n(&g_LockInit, 2, __ATOMIC_RELEASE);
    } else {
        while (__atomic_load_n(&g_LockInit, __ATOMIC_ACQUIRE) != 2) {
            __asm__ __volatile__("yield" ::: "memory");
        }
    }
}

static const DMA_IOMMU_INTERFACE g_InterfaceTemplate = {
    1U,
    SmmuDomainCreate,
    SmmuDomainDelete,
    SmmuDomainAttachDevice,
    SmmuDomainDetachDevice,
    SmmuFlushDomain,
    SmmuFlushDomainByVaList,
    SmmuQueryInputMappings,
    SmmuMapLogicalRange,
    SmmuUnmapLogicalRange,
    SmmuMapIdentityRange,
    SmmuUnmapIdentityRange,
    SmmuSetDeviceFaultReporting,
    SmmuDomainConfigure
};

__declspec(dllexport)
NTSTATUS Np05jGetIommuInterface(ULONG Version, PDMA_IOMMU_INTERFACE Interface) {
    if (Version != 1U || !Interface) {
        return STATUS_INVALID_PARAMETER;
    }
    ensure_initialized();

    /* Map VA for kgsl_smmu @ 0x03DA0000 at PASSIVE_LEVEL without touching MMIO registers yet!
     * Hardware MMIO probing is deferred lazily to SmmuDomainAttachDevice() once GPU0 is awake.
     */
    if (!smmu_map_va_passive()) {
        return STATUS_UNSUCCESSFUL;
    }

    *Interface = g_InterfaceTemplate;
    return STATUS_SUCCESS;
}

NTSTATUS DllInitialize(PUNICODE_STRING RegistryPath) {
    (void)RegistryPath;
    ensure_initialized();
    return STATUS_SUCCESS;
}

NTSTATUS DllUnload(void) {
    ensure_initialized();
    KIRQL irql1 = KeAcquireSpinLockRaiseToDpc(&g_Smmu.Lock);
    volatile uint8_t *smmuBase = __atomic_load_n(&g_Smmu.Base, __ATOMIC_ACQUIRE);
    __atomic_store_n(&g_Smmu.Ready, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_Smmu.Base, NULL, __ATOMIC_RELEASE);
    g_Smmu.Initialized     = 0;
    g_Smmu.CbUsedMask      = 0U;
    g_Smmu.KgslCb0RefCount = 0U;
    KeReleaseSpinLock(&g_Smmu.Lock, irql1);
    for (ULONG i = 0; i < KGSL_SMMU_MAX_CB; i++) {
        KIRQL ci = KeAcquireSpinLockRaiseToDpc(&g_Smmu.CbLock[i]);
        KeReleaseSpinLock(&g_Smmu.CbLock[i], ci);
    }
    if (smmuBase) {
        MmUnmapIoSpace((PVOID)smmuBase, (SIZE_T)KGSL_SMMU_SPAN);
    }

    KIRQL irql2 = KeAcquireSpinLockRaiseToDpc(&g_AppsSmmu.Lock);
    volatile uint8_t *appsBase = __atomic_load_n(&g_AppsSmmu.Base, __ATOMIC_ACQUIRE);
    __atomic_store_n(&g_AppsSmmu.Ready, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_AppsSmmu.Base, NULL, __ATOMIC_RELEASE);
    g_AppsSmmu.Initialized   = 0;
    g_AppsSmmu.MdpCb         = -1;
    g_AppsSmmu.CbUsedMask[0] = 0ULL;
    g_AppsSmmu.CbUsedMask[1] = 0ULL;
    KeReleaseSpinLock(&g_AppsSmmu.Lock, irql2);
    for (ULONG i = 0; i < APPS_SMMU_MAX_CB; i++) {
        KIRQL ci = KeAcquireSpinLockRaiseToDpc(&g_AppsSmmu.CbLock[i]);
        KeReleaseSpinLock(&g_AppsSmmu.CbLock[i], ci);
    }
    if (appsBase) {
        MmUnmapIoSpace((PVOID)appsBase, (SIZE_T)APPS_SMMU_SPAN);
    }
    return STATUS_SUCCESS;
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath) {
    (void)DriverObject;
    (void)RegistryPath;
    ensure_initialized();
    return STATUS_SUCCESS;
}
