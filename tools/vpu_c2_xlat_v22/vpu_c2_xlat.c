/*
 * vpu_c2_xlat.c — Standalone In-Binary Windows EL1 Runtime Translator
 * Embedded directly inside qcdxkm8480.sys (v32.0.181.81) at VA 0x1400EF100
 * (dead SC8480XP-only Ved2Av1eHwl non-paged .text cave, 0 DVRT/reloc/IAT overlap).
 *
 * Translates SC8480XP DXVA-HFIv2 <-> SM8750 Iris VPU35 Android C2 HFIv2 (vpu35_4v.mbn):
 *   - 100% KASLR-safe (PC-relative ADRP+LDR/BL only, ZERO absolute relocations)
 *   - 100% self-contained inside qcdxkm8480.sys (ZERO external driver dependency)
 *   - Built-in ITU-T H.264 Annex-B SPS (NAL 7) + PPS (NAL 8) Bitwriter from DXVA_PicParams_H264
 *   - Uses qcdxkm8480's own VedVcmAlloc (SMMU CB#13) for CODEC_CONFIG & internal C2 buffers
 *   - Full IPSC -> OPSC -> START(RAW) -> RESUME(DRC) -> HFI_BUFFER_RAW -> SyncBuffer fence completion
 */
#include <stdint.h>
#include <stddef.h>

#ifndef XLAT_ENABLE_HEVC
#define XLAT_ENABLE_HEVC 0
#endif
#ifndef XLAT_ENABLE_AV1
#define XLAT_ENABLE_AV1 0
#endif

#ifdef XLAT_HOST_TEST
#include <string.h>
#define XLAT_ENTRY_ATTR
#else
#define XLAT_ENTRY_ATTR __attribute__((section(".text.entry")))
#endif

typedef uint8_t  u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int8_t   s8;
#ifndef XLAT_S16_TYPEDEF
#define XLAT_S16_TYPEDEF
typedef int16_t  s16;
#endif
typedef int32_t  s32;
typedef int64_t  s64;
typedef u32      NTSTATUS;

#define STATUS_SUCCESS          0x00000000U
#define STATUS_UNSUCCESSFUL     0xC0000001U

#define FENCE_WAIT_CTRL         0U
#define FENCE_WAIT_RAW          1U
#define FENCE_WAIT_BS           2U
#define FENCE_WAIT_CLOSE        3U
#define FENCE_WAIT_RAW_ZERO     4U

/* IAT function pointer slots inside qcdxkm8480.sys (.rdata, fixed PC-relative distance!) */
typedef void *(*PFN_ExAllocatePool2)(u64 Flags, u64 NumberOfBytes, u32 Tag);
typedef void  (*PFN_KeInitializeSpinLock)(u64 *Lock);
typedef u8    (*PFN_KeAcquireSpinLockRaiseToDpc)(u64 *Lock);
typedef void  (*PFN_KeReleaseSpinLock)(u64 *Lock, u8 OldIrql);
typedef u32   (*PFN_DbgPrintEx)(u32 ComponentId, u32 Level, const char *Fmt, ...);
typedef s64   (*PFN_KeQueryPerformanceCounter)(s64 *Freq);
#if XLAT_ENABLE_HEVC || XLAT_ENABLE_AV1
typedef u8    (*PFN_KeGetCurrentIrql)(void);
typedef void *(*PFN_MmMapLockedPagesSpecifyCache)(void *Mdl, u8 AccessMode, u32 CacheType,
                                                  void *RequestedAddress, u32 BugCheckOnFailure, u32 Priority);
typedef NTSTATUS (*PFN_VedVcmMapMemory)(void *pEngine, void *pVcmHandle, void *pMdl);
typedef NTSTATUS (*PFN_VedVcmUnMapMemory)(void *pEngine, void *pVcmHandle);
typedef NTSTATUS (*PFN_VedVcmAlloc)(void *pEngine, void *pAlloc, u32 nAllocLen, u32 nAlignBytes,
                                    u32 engineAddr, u32 bReserveAt, u32 bKMRequired);
typedef NTSTATUS (*PFN_VedVcmFree)(void *pEngine, void *pVcmHandle);
typedef NTSTATUS (*PFN_VedVcmReserve)(void *pEngine, u32 nAllocLen, u32 nAlignLog2, void *pReserved,
                                      void **ppVcmHandle, u32 engineAddr, u32 bReserveAt, u32 bAutoRes,
                                      u32 cbDomainType);
typedef void *   (*PFN_MmAllocatePagesForMdlEx)(u64 LowAddress, u64 HighAddress, u64 SkipBytes,
                                                u64 TotalBytes, u32 CacheType, u32 Flags);
#endif

extern volatile PFN_ExAllocatePool2             IAT_ExAllocatePool2;
extern volatile PFN_KeInitializeSpinLock        IAT_KeInitializeSpinLock;
extern volatile PFN_KeAcquireSpinLockRaiseToDpc IAT_KeAcquireSpinLockRaiseToDpc;
extern volatile PFN_KeReleaseSpinLock           IAT_KeReleaseSpinLock;
extern volatile PFN_DbgPrintEx                  IAT_DbgPrintEx;
extern volatile PFN_KeQueryPerformanceCounter   IAT_KeQueryPerformanceCounter;
#if XLAT_ENABLE_HEVC || XLAT_ENABLE_AV1
extern volatile PFN_KeGetCurrentIrql            IAT_KeGetCurrentIrql;
extern volatile PFN_MmMapLockedPagesSpecifyCache IAT_MmMapLockedPagesSpecifyCache;
extern volatile PFN_MmAllocatePagesForMdlEx     IAT_MmAllocatePagesForMdlEx;
#endif
#ifndef XLAT_HOST_TEST
typedef void (*PFN_KeInitializeTimer)(void *Timer);
typedef void (*PFN_KeInitializeDpc)(void *Dpc, void (*DeferredRoutine)(void *, void *, void *, void *), void *DeferredContext);
typedef u8   (*PFN_KeSetTimer)(void *Timer, s64 DueTime, void *Dpc);
typedef u8   (*PFN_KeCancelTimer)(void *Timer);
extern volatile PFN_KeInitializeTimer           IAT_KeInitializeTimer;
extern volatile PFN_KeInitializeDpc             IAT_KeInitializeDpc;
extern volatile PFN_KeSetTimer                  IAT_KeSetTimer;
extern volatile PFN_KeCancelTimer               IAT_KeCancelTimer;
#endif

/* Original qcdxkm8480.sys queue trampolines in DxKmdAto */
extern NTSTATUS OrigWriteTramp(void *pQueue, void *pQueueBufVA, void *pPacket, u32 *pOutNeedIntr, void *pEngine);
extern NTSTATUS OrigReadTramp(void *pQueue, void *pQueueBufVA, void *pOutBuf, u32 MaxDwords, u32 *pOutPending, void *pEngine);

/* Non-paged qcdxkm8480.sys WPP ASCII logger (31f76e7f #12), fixed 5 register args (x0..x4), DPC-safe */
extern void DxkmWppLog(const char *Fmt, u64 A1, u64 A2, u64 A3, u64 A4);

/* Display / MDSS Standby GSIV 0x73 Anti-Storm Guard externs (all non-paged .text/.data) */
#ifndef XLAT_HOST_TEST
extern NTSTATUS OrigDisplayDecodeAndClearIntr(void *pDispLib, void *pOutDispIntr);
extern u64      OrigMdpInterruptGet(u32 eIntType, u32 eDisplayId);
extern void     OrigMdpInterruptClear(u32 eIntType, u32 eDisplayId, u64 intrMask, u32 flags);
extern u32      OrigExtDispInterruptClear(u32 eDisplayId, u64 intrMask);
extern u32      OrigHalMdpCheckIntfValid(u32 intfId);
extern u64      OrigHalMdpGetIntfBaseOffset(u32 intfId);
extern u8 * volatile gMdssBasePtr;
extern u8 * volatile gDispClkCtxPtr;
extern volatile u32  gQdiDisp1PowerState;
extern volatile u32  gQdiDisp1PoweredOff;

/* Pre-PAS_SHUTDOWN(9) VPU Hardware Power-Off Hook externs (v114, prevents SID 0x1942 CB 104 fault) */
typedef struct _XLAT_UNICODE_STRING {
    u16        Length;
    u16        MaximumLength;
    u32        Pad;
    const u16 *Buffer;
} XLAT_UNICODE_STRING;
typedef struct _XLAT_IO_STATUS_BLOCK {
    u64 Status;
    u64 Information;
} XLAT_IO_STATUS_BLOCK;
typedef void     (*PFN_RtlInitUnicodeString)(XLAT_UNICODE_STRING *Dest, const u16 *Src);
typedef NTSTATUS (*PFN_IoGetDeviceObjectPointer)(XLAT_UNICODE_STRING *ObjectName, u32 DesiredAccess, void **FileObject, void **DeviceObject);
typedef void     (*PFN_KeInitializeEvent)(void *Event, u32 Type, u8 State);
typedef void *   (*PFN_IoBuildDeviceIoControlRequest)(u32 IoControlCode, void *DeviceObject, void *InBuf, u32 InLen, void *OutBuf, u32 OutLen, u8 Internal, void *Event, XLAT_IO_STATUS_BLOCK *Iosb);
typedef NTSTATUS (*PFN_IofCallDriver)(void *DeviceObject, void *Irp);
typedef NTSTATUS (*PFN_KeWaitForSingleObject)(void *Object, u32 WaitReason, u8 WaitMode, u8 Alertable, s64 *Timeout);
typedef void     (*PFN_ObfDereferenceObject)(void *Object);

extern volatile PFN_RtlInitUnicodeString          IAT_RtlInitUnicodeString;
extern volatile PFN_IoGetDeviceObjectPointer      IAT_IoGetDeviceObjectPointer;
extern volatile PFN_KeInitializeEvent             IAT_KeInitializeEvent;
extern volatile PFN_IoBuildDeviceIoControlRequest IAT_IoBuildDeviceIoControlRequest;
extern volatile PFN_IofCallDriver                 IAT_IofCallDriver;
extern volatile PFN_KeWaitForSingleObject         IAT_KeWaitForSingleObject;
extern volatile PFN_ObfDereferenceObject          IAT_ObfDereferenceObject;
extern NTSTATUS OrigVedPilUnload(void *pEngine);
extern NTSTATUS OrigVedInitVideoCore(void *pSubEngine, u32 ePowerTransType);
extern NTSTATUS OrigVedDeInitVideoCore(void *pSubEngine, u32 ePowerTransType);
extern NTSTATUS OrigVedProcessInterrupts(void *a0, void *a1, void *a2, u32 a3, u32 a4, u32 a5);
extern NTSTATUS OrigVidlibDecodeAndClearIntr(void **pSubEngines, void *pOutArray, u32 Count);
extern NTSTATUS OrigVedDecodeTramp(void *pSubEngine, void *pOutResult);
extern void     OrigVedFaultDump(void *pEngine);
#endif

/* HFI Gen2 (Android C2) wire IDs — verified against Linux iris_hfi_gen2_defines.h & vpu35_4v.mbn */
#define HFI_CMD_INIT                    0x01000001U
#define HFI_CMD_POWER_COLLAPSE          0x01000002U
#define HFI_CMD_OPEN                    0x01000003U
#define HFI_CMD_CLOSE                   0x01000004U
#define HFI_CMD_START                   0x01000005U
#define HFI_CMD_STOP                    0x01000006U
#define HFI_CMD_DRAIN                   0x01000007U
#define HFI_CMD_RESUME                  0x01000008U
#define HFI_CMD_BUFFER                  0x01000009U
#define HFI_CMD_SUBSCRIBE_MODE          0x0100000BU
#define HFI_CMD_SETTINGS_CHANGE         0x0100000CU
#define HFI_CMD_FLUSH                   0x01000010U

#define HFI_PROP_IMAGE_VERSION          0x03000001U
#define HFI_PROP_UBWC_MAX_CHANNELS      0x03000003U
#define HFI_PROP_UBWC_MAL_LENGTH        0x03000004U
#define HFI_PROP_UBWC_HBB               0x03000005U
#define HFI_PROP_UBWC_BANK_SWZL_LEVEL1  0x03000006U
#define HFI_PROP_UBWC_BANK_SWZL_LEVEL2  0x03000007U
#define HFI_PROP_UBWC_BANK_SWZL_LEVEL3  0x03000008U
#define HFI_PROP_UBWC_BANK_SPREADING    0x03000009U
#define HFI_PROP_DEBUG_CONFIG           0x0300000AU
#define HFI_PROP_DEBUG_LOG_LEVEL        0x0300000BU
#define HFI_PROP_CODEC                  0x03000100U
#define HFI_PROP_COLOR_FORMAT           0x03000101U
#define HFI_PROP_SECURE                 0x03000102U
#define HFI_PROP_BITSTREAM_RESOLUTION   0x03000103U
#define HFI_PROP_LINEAR_STRIDE_SCANLINE 0x03000104U
#define HFI_PROP_CROP_OFFSETS           0x03000105U
#define HFI_PROP_PROFILE                0x03000107U
#define HFI_PROP_LEVEL                  0x03000108U
#define HFI_PROP_TIER                   0x03000109U
#define HFI_PROP_STAGE                  0x0300010AU
#define HFI_PROP_PIPE                   0x0300010BU
#define HFI_PROP_FRAME_RATE             0x0300010CU
#define HFI_PROP_LUMA_CHROMA_BIT_DEPTH  0x0300010FU
#define HFI_PROP_CODED_FRAMES           0x03000120U
#define HFI_PROP_CABAC_SESSION          0x03000121U
#define HFI_PROP_8X8_TRANSFORM          0x03000122U
#define HFI_PROP_BUFFER_HOST_MAX_COUNT  0x03000123U
#define HFI_PROP_BUFFER_FW_MIN_OUT_CNT  0x03000124U
#define HFI_PROP_MAX_NUM_REORDER_FRAMES 0x03000127U
#define HFI_PROP_PIC_ORDER_CNT_TYPE     0x03000128U
#define HFI_PROP_DEBLOCKING_MODE        0x03000129U
#define HFI_PROP_RATE_CONTROL           0x0300012AU
#define HFI_PROP_QP_PACKED              0x0300012EU
#define HFI_PROP_MIN_QP_PACKED          0x0300012FU
#define HFI_PROP_MAX_QP_PACKED          0x03000130U
#define HFI_PROP_IR_RANDOM_PERIOD       0x03000131U
#define HFI_PROP_MULTI_SLICE_MB_COUNT   0x03000132U
#define HFI_PROP_MULTI_SLICE_BYTES_CNT  0x03000133U
#define HFI_PROP_LTR_COUNT              0x03000134U
#define HFI_PROP_LTR_MARK               0x03000135U
#define HFI_PROP_LTR_USE                0x03000136U
#define HFI_PROP_LAYER_COUNT            0x03000139U
#define HFI_PROP_TOTAL_BITRATE          0x0300013BU
#define HFI_PROP_REQUEST_SYNC_FRAME     0x03000145U
#define HFI_PROP_MAX_GOP_FRAMES         0x03000146U
#define HFI_PROP_MAX_B_FRAMES           0x03000147U
#define HFI_PROP_QUALITY_MODE           0x03000148U
#define HFI_PROP_SEQ_HEADER_MODE        0x03000149U
#define HFI_PROP_AUD                    0x03000151U
#define HFI_PROP_SIGNAL_COLOR_INFO      0x03000155U
#define HFI_PROP_DECODE_ORDER_OUTPUT    0x0300015BU
#define HFI_PROP_PICTURE_TYPE           0x03000162U
#define HFI_PROP_DEC_DEFAULT_HEADER     0x03000168U
#define HFI_PROP_NO_OUTPUT              0x0300016AU
#define HFI_PROP_BUFFER_MARK            0x0300016CU
#define HFI_PROP_WORST_COMPRESSION_RAT  0x03000174U
#define HFI_PROP_RAW_RESOLUTION         0x03000178U
typedef NTSTATUS (*PFN_DxkmNotifyInterruptFromSubEngine)(void *hDxkmHandle, void *pResults80);

#define HFI_PROP_AV1_FILM_GRAIN_PRESENT 0x03000180U
#define HFI_PROP_AV1_SUPER_BLOCK_EN     0x03000181U
#define HFI_PROP_OPB_ENABLE             0x03000184U
#define HFI_PROP_AV1_DRAP_CONFIG        0x03000189U
#define HFI_PROP_UBWC_STRIDE_SCANLINE   0x03000190U
#define HFI_PROP_COMV_BUFFER_COUNT      0x03000193U
#define HFI_PROP_DISABLE_VUI_TIMING     0x03000194U
#define HFI_PROP_ENC_RING_BIN_BUF       0x0300019CU

#define HFI_CODEC_DECODE_AVC            1U
#define HFI_CODEC_ENCODE_AVC            2U
#define HFI_CODEC_DECODE_HEVC           3U
#define HFI_CODEC_ENCODE_HEVC           4U
#define HFI_CODEC_DECODE_VP9            5U
#define HFI_CODEC_DECODE_AV1            7U

/* SC8480XP DXVA-HFIv2 commands intercepted from qcdxkm8480.sys */
#define DXVA_CMD_START_FENCE_V2         0x02000001U
#define DXVA_CMD_CLOSE_FENCE_V2         0x02000002U
#define DXVA_CMD_CREATE_SESSION         0x02000005U
#define DXVA_CMD_SESSION_END_V2         0x00010001U
#define DXVA_CMD_DECODE_FRAME_V2        0x00011001U
#define DXVA_CMD_ENCODE_FRAME_V2        0x00011002U
#define DXVA_CMD_ENC_FLUSH_DONE_V2      0x00011003U
#define DXVA_CMD_ENC_EOS_V2             0x00011004U
#define DXVA_CMD_ENC_FLUSH_V2           0x00011005U
#define DXVA_CMD_SESSION_PROP_V2        0x00011007U
#define DXVA_CMD_SET_BUFFERS_V2         0x00011008U
#define DXVA_CMD_ENC_SEQ_HDR_V2         0x00011009U
#define DXVA_MSG_EVENT_NOTIFY           0x00021001U
#define HFI_FW_FLAGS_SYSTEM_ERROR       0x00000008U

#define HFI_PORT_NONE                   0U
#define HFI_PORT_BITSTREAM              1U
#define HFI_PORT_RAW                    2U

#define HFI_MODE_PORT_SETTINGS_CHANGE   1U
#define HFI_MODE_PROPERTY               2U

#define HFI_PAYLOAD_NONE                0U
#define HFI_PAYLOAD_U32                 1U
#define HFI_PAYLOAD_U64                 3U
#define HFI_PAYLOAD_STRUCTURE           5U
#define HFI_PAYLOAD_Q16                 8U
#define HFI_PAYLOAD_U32_ENUM            9U
#define HFI_PAYLOAD_32_PACKED           10U
#define HFI_PAYLOAD_U32_ARRAY           11U
#define HFI_PAYLOAD_64_PACKED           13U

#define HFI_HOST_FLAGS_NONE             0U
#define HFI_HOST_FLAGS_INTR_REQUIRED    1U
#define HFI_HOST_FLAGS_RESP_REQUIRED    2U
#define HFI_HOST_FLAGS_NON_DISCARDABLE  4U
#define HFI_HOST_FLAGS_GET_PROPERTY     8U

#define HFI_BUFFER_BITSTREAM            1U
#define HFI_BUFFER_RAW                  2U
#define HFI_BUFFER_PARTIAL_DATA         5U
#define HFI_BUFFER_DPB                  6U
#define HFI_BUFFER_BIN                  7U
#define HFI_BUFFER_LINE                 8U
#define HFI_BUFFER_ARP                  9U
#define HFI_BUFFER_COMV                 10U
#define HFI_BUFFER_NON_COMV             11U
#define HFI_BUFFER_PERSIST              12U
#define HFI_BUFFER_VPSS                 13U

#define HFI_BUF_HOST_FLAG_RELEASE         0x00000001U
#define HFI_BUF_HOST_FLAG_EOS             0x00000002U
#define HFI_BUF_HOST_FLAG_READONLY        0x00000010U
#define HFI_BUF_HOST_FLAG_CODEC_CONFIG    0x00000100U
#define HFI_BUF_HOST_FLAGS_CB_NON_SEC     0x00000200U
#define HFI_BUF_HOST_FLAGS_CB_NON_SEC_PXL 0x00002000U
#define HFI_BUF_FW_FLAG_RELEASE_DONE      0x00000001U
#define HFI_BUF_FW_FLAG_READONLY          0x00000010U
#define HFI_BUF_FW_FLAG_CODEC_CONFIG      0x00000100U
#define HFI_BUF_FW_FLAG_LAST              0x10000000U

#define HFI_COLOR_FMT_NV12              1U
#define HFI_COLOR_FMT_NV12_UBWC         2U
#define HFI_COLOR_FMT_P010              3U
#define HFI_COLOR_FMT_TP10_UBWC         4U

/* Wire structures */
typedef struct __attribute__((packed)) {
    u32 size;
    u32 session_id;
    u32 header_id;
    u32 reserved[4];
    u32 num_packets;
} HFI_HDR;

typedef struct __attribute__((packed)) {
    u32 size;
    u32 type;
    u32 flags;
    u32 payload_info;
    u32 port;
    u32 packet_id;
    u32 reserved[2];
} HFI_PKT;

typedef struct __attribute__((packed)) {
    u32 type;
    u32 index;
    u64 base_address;
    u32 addr_offset;
    u32 buffer_size;
    u32 data_offset;
    u32 data_size;
    u64 timestamp;
    u32 flags;
    u32 reserved[5];
} HFI_BUF;

/* Exact Microsoft DXVA_PicParams_H264 (first 228 bytes = 0xE4) */
typedef struct __attribute__((packed)) {
    u16 wFrameWidthInMbsMinus1;             /* +0x00 */
    u16 wFrameHeightInMbsMinus1;            /* +0x02 */
    u8  CurrPic;                            /* +0x04: Index7Bits = bits[6:0] */
    u8  num_ref_frames;                     /* +0x05 */
    u16 wBitFields;                         /* +0x06 */
    u8  bit_depth_luma_minus8;              /* +0x08 */
    u8  bit_depth_chroma_minus8;            /* +0x09 */
    u16 Reserved16Bits;                     /* +0x0A */
    u32 StatusReportFeedbackNumber;         /* +0x0C */
    u8  RefFrameList[16];                   /* +0x10 */
    s32 CurrFieldOrderCnt[2];               /* +0x20 */
    s32 FieldOrderCntList[16][2];           /* +0x28 */
    s8  pic_init_qs_minus26;                /* +0xA8 */
    s8  chroma_qp_index_offset;             /* +0xA9 */
    s8  second_chroma_qp_index_offset;      /* +0xAA */
    u8  ContinuationFlag;                   /* +0xAB */
    s8  pic_init_qp_minus26;                /* +0xAC */
    u8  num_ref_idx_l0_active_minus1;       /* +0xAD */
    u8  num_ref_idx_l1_active_minus1;       /* +0xAE */
    u8  Reserved8BitsA;                     /* +0xAF */
    u16 FrameNumList[16];                   /* +0xB0 */
    u32 UsedForReferenceFlags;              /* +0xD0 */
    u16 NonExistingFrameFlags;              /* +0xD4 */
    u16 frame_num;                          /* +0xD6 */
    u8  log2_max_frame_num_minus4;          /* +0xD8 */
    u8  pic_order_cnt_type;                 /* +0xD9 */
    u8  log2_max_pic_order_cnt_lsb_minus4;  /* +0xDA */
    u8  delta_pic_order_always_zero_flag;   /* +0xDB */
    u8  direct_8x8_inference_flag;          /* +0xDC */
    u8  entropy_coding_mode_flag;           /* +0xDD */
    u8  pic_order_present_flag;             /* +0xDE */
    u8  num_slice_groups_minus1;            /* +0xDF */
    u8  slice_group_map_type;               /* +0xE0 */
    u8  deblocking_filter_control_present;  /* +0xE1 */
    u8  redundant_pic_cnt_present_flag;     /* +0xE2 */
    u8  Reserved8BitsB;                     /* +0xE3 */
} DXVA_H264_PP;

/* Control block stored in .CRT+0x100 (VA 0x1406EE100, 64 B reserved: +0x00..+0x3F) */
typedef struct {
    u32   Magic;                     /* +0x00: 'NPX2' (0x3258504E) */
    u32   Version;                   /* +0x04: 2 */
    void *Ctx;                       /* +0x08: Allocated NonPaged XLAT_CTX* */
    u32   Flags;                     /* +0x10: bit0=disabled, bit1=dbglog_unclamped */
    u32   StandbyMdssChecks;         /* +0x14: count of Standby ISR checks passing MDSS power gate */
    u32   StandbyMdssIrqRescues;     /* +0x18: count of Standby GSIV 0x73 anti-storm rescues */
    u32   StandbyMdssFallbackClears; /* +0x1C: count of Tier-B direct MDP/INTF fallback clears */
    u32   LastStandbyHwIntr;         /* +0x20: last MDSS_HW_INTR_STATUS caught in Standby */
    u32   LastStandbyHwIntrAfter;    /* +0x24: MDSS_HW_INTR_STATUS after clearing (expect 0) */
    u32   LastStandbyMdpSt1;         /* +0x28: last MDP_INTR_STATUS swept by Tier-B */
    u32   LastStandbyMdpSt2;         /* +0x2C: last MDP_INTR2_STATUS swept by Tier-B */
    u32   VpuPowerOff;               /* +0x30: bit0=OFF (PilUnload->PreInit), bits[31:16]=DIRQL/DPC InFlight refcnt */
    u32   VpuPreInitCalls;           /* +0x34: count of XlatVedInitVideoCore PRE_INIT calls */
    u32   VpuIrqGuardsHit;           /* +0x38: count of VedProcessInterrupts skipped while VpuPowerOff=1 */
    u32   VpuStaleDrops;             /* +0x3C: count of stale/un-acked HFI session packets dropped */
} XLAT_CRT_SLOT;

extern volatile XLAT_CRT_SLOT gXlatSlot;

#define MAX_SESSIONS 8
#define MAX_DPB      32

/* Shared read-only PSC / property subscription tables (eliminates per-call stack copies) */
static const u32 kPscAvc[10] = {
    HFI_MODE_PORT_SETTINGS_CHANGE,
    HFI_PROP_BITSTREAM_RESOLUTION, HFI_PROP_CROP_OFFSETS,
    HFI_PROP_LUMA_CHROMA_BIT_DEPTH, HFI_PROP_CODED_FRAMES,
    HFI_PROP_BUFFER_FW_MIN_OUT_CNT, HFI_PROP_PIC_ORDER_CNT_TYPE,
    HFI_PROP_PROFILE, HFI_PROP_LEVEL, HFI_PROP_SIGNAL_COLOR_INFO
};
static const u32 kPscVp9[7] = {
    HFI_MODE_PORT_SETTINGS_CHANGE,
    HFI_PROP_BITSTREAM_RESOLUTION, HFI_PROP_CROP_OFFSETS,
    HFI_PROP_LUMA_CHROMA_BIT_DEPTH, HFI_PROP_BUFFER_FW_MIN_OUT_CNT,
    HFI_PROP_PROFILE, HFI_PROP_LEVEL
};
#if XLAT_ENABLE_HEVC
static const u32 kPscHevc[10] = {
    HFI_MODE_PORT_SETTINGS_CHANGE,
    HFI_PROP_BITSTREAM_RESOLUTION, HFI_PROP_CROP_OFFSETS,
    HFI_PROP_LUMA_CHROMA_BIT_DEPTH, HFI_PROP_BUFFER_FW_MIN_OUT_CNT,
    HFI_PROP_PROFILE, HFI_PROP_LEVEL, HFI_PROP_TIER,
    HFI_PROP_SIGNAL_COLOR_INFO, HFI_PROP_MAX_NUM_REORDER_FRAMES
};
#endif
#if XLAT_ENABLE_AV1
static const u32 kPscAv1[11] = {
    HFI_MODE_PORT_SETTINGS_CHANGE,
    HFI_PROP_BITSTREAM_RESOLUTION, HFI_PROP_CROP_OFFSETS,
    HFI_PROP_LUMA_CHROMA_BIT_DEPTH, HFI_PROP_BUFFER_FW_MIN_OUT_CNT,
    HFI_PROP_PROFILE, HFI_PROP_LEVEL, HFI_PROP_TIER,
    HFI_PROP_AV1_FILM_GRAIN_PRESENT, HFI_PROP_AV1_SUPER_BLOCK_EN,
    HFI_PROP_SIGNAL_COLOR_INFO
};
#endif
static const u32 kInProp[2]     = { HFI_MODE_PROPERTY, HFI_PROP_NO_OUTPUT };
static const u32 kOutPropAvc[3] = { HFI_MODE_PROPERTY, HFI_PROP_PICTURE_TYPE, HFI_PROP_CABAC_SESSION };
static const u32 kOutPropVp9[2] = { HFI_MODE_PROPERTY, HFI_PROP_PICTURE_TYPE };
static const u32 kEncOutProp[4] = { HFI_MODE_PROPERTY, HFI_PROP_PICTURE_TYPE, HFI_PROP_BUFFER_MARK, HFI_PROP_WORST_COMPRESSION_RAT };
/* SM8750 (sun) UBWC v5 config — 100% verified silicon truth:
 *   - stock RedMagicOS Linux kernel msm_vidc_sun.c:2760 & sun.c:1698: UBWC_CONFIG(8, 32, 16, 0, 1, 1, 1)
 *   - upstream Qualcomm video-driver hfi_packet.c:429: payload = qcom_ubwc_macrotile_mode ? 8 : 4
 *   - NP05J DPU DTS sun-sde-common.dtsi:172: qcom,sde-macrotile-mode = <0x1> (8 UBWC channels) */
static const u32 kUbwcSun[7]    = { 8U, 32U, 16U, 0U, 1U, 1U, 1U };

#ifndef XLAT_HOST_TEST
/* Fast 64-bit / 32-byte unrolled freestanding memset/memcpy (0 FP/SIMD, alignment-safe) */
__attribute__((noinline))
void *memset(void *dst, int val, size_t n) {
    u8 *p = (u8 *)dst;
    u8 b  = (u8)val;
    while (n > 0U && (((uintptr_t)p & 7U) != 0U)) {
        *p++ = b;
        n--;
    }
    if (n >= 8U) {
        u64 w = (u64)b * 0x0101010101010101ULL;
        u64 *q = (u64 *)p;
        while (n >= 32U) {
            q[0] = w; q[1] = w; q[2] = w; q[3] = w;
            q += 4;
            n -= 32U;
        }
        while (n >= 8U) {
            *q++ = w;
            n -= 8U;
        }
        p = (u8 *)q;
    }
    while (n > 0U) {
        *p++ = b;
        n--;
    }
    return dst;
}

__attribute__((noinline))
void *memcpy(void *dst, const void *src, size_t n) {
    u8 *d = (u8 *)dst;
    const u8 *s = (const u8 *)src;
    if (n >= 16U && ((((uintptr_t)d ^ (uintptr_t)s) & 7U) == 0U)) {
        while (((uintptr_t)d & 7U) != 0U) {
            *d++ = *s++;
            n--;
        }
        u64 *dq = (u64 *)d;
        const u64 *sq = (const u64 *)s;
        while (n >= 32U) {
            u64 v0 = sq[0], v1 = sq[1], v2 = sq[2], v3 = sq[3];
            dq[0] = v0; dq[1] = v1; dq[2] = v2; dq[3] = v3;
            sq += 4; dq += 4;
            n -= 32U;
        }
        while (n >= 8U) {
            *dq++ = *sq++;
            n -= 8U;
        }
        d = (u8 *)dq;
        s = (const u8 *)sq;
    } else if (n >= 8U && ((((uintptr_t)d ^ (uintptr_t)s) & 3U) == 0U)) {
        while (((uintptr_t)d & 3U) != 0U) {
            *d++ = *s++;
            n--;
        }
        u32 *dw = (u32 *)d;
        const u32 *sw = (const u32 *)s;
        while (n >= 4U) {
            *dw++ = *sw++;
            n -= 4U;
        }
        d = (u8 *)dw;
        s = (const u8 *)sw;
    }
    while (n > 0U) {
        *d++ = *s++;
        n--;
    }
    return dst;
}
#endif

static inline void xmemset(void *dst, u8 val, u32 n) {
    memset(dst, (int)val, (size_t)n);
}

static inline void xmemcpy(void *dst, const void *src, u32 n) {
    memcpy(dst, src, (size_t)n);
}

static inline void dmb_ish(void) {
#ifdef XLAT_HOST_TEST
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
#else
    __asm__ volatile("dmb ish" ::: "memory");
#endif
}

static inline void dsb_sy(void) {
#ifdef XLAT_HOST_TEST
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
#else
    __asm__ volatile("dsb sy" ::: "memory");
#endif
}

/* Lock-free DIRQL/DPC <-> PASSIVE_LEVEL VPU MMIO quiesce gate (fixes 0x0AAB000C / 0x0AAB0010 NOCERR!).
 * Layout of gXlatSlot.VpuPowerOff (+0x30):
 *   bit 0      (0x00000001): OFF flag (set before MVS0C GDSC collapse, cleared after PRE_INIT)
 *   bits 31:16 (0x00010000): active DIRQL/DPC/MMIO reader refcount (re-entrant, deadlock-free) */
#define XLAT_VPU_OFF_BIT       0x00000001U
#define XLAT_VPU_INFLIGHT_STEP 0x00010000U

static inline u32 XlatVpuIsOff(void) {
    return (__atomic_load_n(&gXlatSlot.VpuPowerOff, __ATOMIC_ACQUIRE) & XLAT_VPU_OFF_BIT);
}

static inline u32 XlatVpuTryEnterMmio(void) {
    u32 cur = __atomic_load_n(&gXlatSlot.VpuPowerOff, __ATOMIC_ACQUIRE);
    for (;;) {
        if ((cur & XLAT_VPU_OFF_BIT) != 0U) {
            return 0U;
        }
        if (__atomic_compare_exchange_n(&gXlatSlot.VpuPowerOff, &cur,
                                        cur + XLAT_VPU_INFLIGHT_STEP, 0,
                                        __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            return 1U;
        }
    }
}

static inline void XlatVpuLeaveMmio(void) {
    __atomic_fetch_sub(&gXlatSlot.VpuPowerOff, XLAT_VPU_INFLIGHT_STEP, __ATOMIC_RELEASE);
}

#ifndef XLAT_HOST_TEST
static __attribute__((noinline)) void XlatVpuQuiesceAndSetOff(void) {
    __atomic_fetch_or(&gXlatSlot.VpuPowerOff, XLAT_VPU_OFF_BIT, __ATOMIC_ACQ_REL);
    dsb_sy();
    for (u32 spin = 0U; spin < 500000U; ++spin) {
        if ((__atomic_load_n(&gXlatSlot.VpuPowerOff, __ATOMIC_ACQUIRE) >> 16) == 0U) {
            break;
        }
        __asm__ volatile("yield" ::: "memory");
    }
    dsb_sy();
}

static __attribute__((noinline)) void XlatVpuSetOn(void) {
    dsb_sy();
    __atomic_fetch_and(&gXlatSlot.VpuPowerOff, ~XLAT_VPU_OFF_BIT, __ATOMIC_RELEASE);
    dsb_sy();
}
#endif

static inline u32 XlatAlignUp(u32 v, u32 a) {
    return (v + a - 1U) & ~(a - 1U);
}

#if XLAT_ENABLE_HEVC
#include "vpu_xlat_hevc.h"
#endif
#if XLAT_ENABLE_AV1
#include "vpu_xlat_av1.h"
#endif

#define XLAT_FIFO_CAP    64U  /* v119 VM-P2-1: widened 16 -> 64 (> 32 HFI_PROP_BUFFER_HOST_MAX_COUNT) */
#define XLAT_FIFO_MASK   (XLAT_FIFO_CAP - 1U)
#define MAX_ENC_INFLIGHT 16U
#define ENC_INFLIGHT_MSK (MAX_ENC_INFLIGHT - 1U)

typedef struct {
    u32 InUse;
    u32 InputY;
    u32 InputUV;
    u32 OutputIova;
    u32 InputTag;
    u64 Pts;
    u32 IsEos;
} XLAT_ENC_JOB;

typedef struct {
    u32 FrameType;
    u32 FilledLen;
    u32 OutputIova;
    u32 OutputRelIova;
    u32 InputY;
    u32 InputUV;
    u32 InputTag;
    u64 Pts;
    u64 Dts;
    u32 SeqHdrLen;
} XLAT_ENC_RX_OUT;

#define XLAT_ENC_RX_Q_CAP  64U
#define XLAT_ENC_RX_Q_MSK  (XLAT_ENC_RX_Q_CAP - 1U)

typedef struct {
    u32 RxType;
    u32 DxvaId;
    XLAT_ENC_RX_OUT Out;
} XLAT_ENC_RX_ITEM;

typedef struct {
    u32 BsIdx;
    u32 TxIova;
    u32 TxAlloc;
    u32 TxOff;
    u32 TxFill;
    u32 FrameSeq;
    u32 DpbIdx;
    u32 OpbIova;
    u32 OpbSize;
    u32 CfgIova;
    u32 CfgAlloc;
    u32 CfgLen;
    u8  OpbSlot;
    u8  QueueRaw;
    u8  IsOpbSplit;
    u8  DrainBarrier;
} XLAT_DEF_DEC;

#if XLAT_ENABLE_AV1
typedef struct {
    u32 Active;
    u32 FrameSeq;
    u32 DpbIdx;
    u32 OpbIova;
    u32 FilledLen;
    u32 NumTiles;
    u32 FrameType;
    u32 ShowFrame;
    u32 EffectiveShow;
    u32 EmitSeq;
    u32 SeqHash;
    u32 RawIova;
    u8 *RawVa;
    u8  Pp[0x390];
    u8  Tiles[128 * 16];
} XLAT_AV1_HOLD;
#endif

typedef struct {
    u32   InUse;
    u32   SlotIdx;          /* 0..7 -> StageAlloc primary; SyncBuffer+0x740+SlotIdx*0x100 fallback */
    u32   DxvaSessId;
    u32   C2SessId;
    u32   Codec;            /* 1=AVC Dec, 2=AVC Enc, 3=HEVC Dec, 4=HEVC Enc, 5=VP9 Dec, 7=AV1 Dec */
    u32   IsEncode;         /* 0=Decode (Node 3 +0x70D0), 1=Encode (Node 4 +0x70D8) */
    u32   Width;
    u32   Height;
    u32   DispW;            /* Non-mod16 display width from VedSetFrameSize (prop 0x1001) */
    u32   DispH;            /* Non-mod16 display height from VedSetFrameSize (prop 0x1001) */
    u32   BitDepth;         /* 8 or 10 */
    u32   DpbFmtCode;       /* DXVA_CMD_SESSION_PROP_V2 (0x00011007) prop 0x1003 bufType 2 */
    u32   State;            /* 0=idle, 1=open_sent, 2=bs_started, 3=ipsc_seen/drc, 4=running, 5=closing */
    u32   OpenAcked;        /* 1 after vfw-3.5 ACKs HFI_CMD_OPEN with FLAG_SUCCESS */
    u32   CodecPropsSent;   /* 1 once HFI_PROP_CODEC [+ DEC_DEFAULT_HEADER / SECURE] sent */
    u32   SysGen;           /* Matches ctx->SysGen at HFI_CMD_OPEN time */
    u32   FrameSeq;
    u32   SubmittedBsSeq;   /* v131 D3: highest FrameSeq actually submitted to HFI_PORT_BITSTREAM */
    u32   DpbCount;
    u32   DpbSize;
    u32   DpbIova[MAX_DPB];
    u32   DpbCbFlag[MAX_DPB]; /* Cached HFI_BUF_HOST_FLAGS_CB_NON_SEC[_PXL] per DPB slot */
    u32   RawInFlightMask;  /* bit i set while HFI_BUFFER_RAW[i] is owned by Xtensa */
    u32   RawReadOnlyMask;  /* v122 GPU-1: bit i set when OPB_ENABLE=0 fallback returned HFI_BUF_FW_FLAG_READONLY */
    /* v131 D1: Exact KMD DPB plane geometry from VedSetPlaneInfo(propId=0x1002, bufType=2) */
    u32   DpbPlaneValid;
    u32   DpbNumPlanes;     /* 2=Linear NV12/P010, 4=UBWC */
    u32   DpbStrideY;
    u32   DpbHeightY;
    u32   DpbStrideUV;
    u32   DpbHeightUV;
    u32   DpbMetaStrideY;
    u32   DpbMetaHeightY;
    u32   DpbMetaStrideUV;
    u32   DpbMetaHeightUV;
    /* Split-OPB (OUTPUT2 / VedDecodeSetDownsample) state: Linear/UBWC OPB -> HFI_BUFFER_RAW, DPB -> HFI_BUFFER_DPB */
    u32   OpbEnabled;       /* 1 when VedSetPlaneInfo(bufType=3) or DECODE_FRAME_V2 opbIova != 0 seen */
    u32   OpbSplitActive;   /* 1 when active on HFI_PORT_RAW (OPB_ENABLE=1 with Windows DPB[] + OPB) */
    u32   OpbNumPlanes;     /* 2=Linear NV12/P010, 4=UBWC */
    u32   OpbStrideY;
    u32   OpbHeightY;
    u32   OpbStrideUV;
    u32   OpbHeightUV;
    u32   OpbMetaStrideY;
    u32   OpbMetaHeightY;
    u32   OpbMetaStrideUV;
    u32   OpbMetaHeightUV;
    u32   OpbFmtCode;
    u32   OpbDpbSentIova[MAX_DPB]; /* IOVA already queued as HFI_BUFFER_DPB per slot */
    u32   LastOpbIova[MAX_DPB];
    u32   LastOpbSize[MAX_DPB];
    u32   PendingOpbIova[XLAT_FIFO_CAP];
    u32   PendingOpbSize[XLAT_FIFO_CAP];
    /* v131 D3: Atomic deferred decode queue (BITSTREAM + RAW paired 1:1 until dpbIdx free/released) */
    u32          DefDecHead;
    u32          DefDecTail;
    XLAT_DEF_DEC DefDecQ[XLAT_FIFO_CAP];
    /* v131 D4A: Mid-stream Dynamic Resolution Change (2nd IPSC) state */
    u32   DrcPending;       /* 1 after 2nd IPSC while STOP(RAW) -> release -> START(RAW) -> RESUME pending */
    u32   DrcStopSent;      /* 1 while HFI_CMD_STOP(HFI_PORT_RAW) is in-flight for DRC */
    /* v131 D4B: Live H.264 SPS/PPS tracking (re-emit mid-stream on any param/pps_id/QMatrix change) */
    u32   AvcCfgValid;
    u32   AvcCfgHash;
    u32   AvcLastPpsId;
    u32   HevcCfgValid;
    u32   HevcCfgHash;
    u32   Av1SeqValid;
    u32   Av1SeqHash;
    u32   Av1BarrierInFlight;
    u32   BinIova, BinSize;
    u32   Scratch1Iova, Scratch1Size;
    u32   Scratch2Iova, Scratch2Size;
    u32   PersistIova, PersistSize;
    /* v136: Native CB_1947 (MSM_VIDC_NON_SECURE_PIXEL) PixDpbPool Split-DPB + CB_1940 FgPool internal buffers */
    u32   PrivDpbActive;      /* 1 when PixDpbPool (CB_1947) provides private HFI_BUFFER_DPB slots (OPB_ENABLE=1) */
    u32   PrivDpbCount;       /* Number of private HFI_BUFFER_DPB slots queued from PixDpbPool */
    u32   PrivDpbBaseIova;    /* Base CB_1947 IOVA of this session's private HFI_BUFFER_DPB slab */
    u32   PrivDpbSlotSize;    /* 4 KiB-aligned UBWC size per private HFI_BUFFER_DPB slot */
    u32   FgBlkStart;         /* v134: Multi-session 256 KiB FgPool (CB_1940) slab start block (0..255) */
    u32   FgBlkCount;         /* v134: Number of 256 KiB blocks owned by this session in FgPool */
    u32   PixBlkStart;        /* v136: Multi-session 256 KiB PixDpbPool (CB_1947) slab start block (0..383) */
    u32   PixBlkCount;        /* v136: Number of 256 KiB blocks owned by this session in PixDpbPool */
    u32   PartPixBlkStart;    /* v187_v20: Dedicated CB_1947 PixDpbPool slab for synthetic AV1 PARTIAL_DATA */
    u32   PartPixBlkCount;    /* v187_v20: Kept across IPSC/DRC; freed only on close/reset in XlatFgPoolFreeLocked */
#if XLAT_ENABLE_AV1
    u32   PartialIova, PartialSize; /* eBufType == 5 (AV1 IBC HFI_BUFFER_PARTIAL_DATA) */
    u32   FgSplitActive;            /* Legacy mirror of PrivDpbActive for AV1 Film Grain */
    u32   FgDpbCount;
    AV1_XLAT_STATE Av1State;
    XLAT_AV1_HOLD  Av1Hold;
    u32   Av1HoldExactHits;
    u32   Av1HoldTimerFlushes;
#endif
    /* Held frames waiting for IPSC -> START(RAW) -> RESUME(DRC) */
    u32   PendingRawHead;
    u32   PendingRawTail;
    u8    PendingRawQueue[XLAT_FIFO_CAP];
    /* Subscribed PSC values echoed back on PORT_RAW */
    u32   PscRes;
    u32   PscCrop[2];
    u32   PscCodedFrames;
    u32   PscBitDepth;
    u32   PscMinOut;
    u32   PscProfile;
    u32   PscLevel;
    u32   PscTier;
    u32   PscPocType;
    u32   PscColorInfo;
#if XLAT_ENABLE_HEVC
    u32   PscMaxReorder;
#endif
    u32   PscFilmGrain;
    u32   PscSuperBlock;
    /* Pending decode/encode frames awaiting CloseActiveFenceV2 (64 deep) */
    u32   PendingDecodeFrames;
    u32   PendHead;
    u32   PendTail;
    u8    PendWaitMode[XLAT_FIFO_CAP];
    u8    PendDpbIdx[XLAT_FIFO_CAP];       /* v122 GPU-1: expected RAW index for strict 1-to-1 pairing */
    u32   PendBsSeq[XLAT_FIFO_CAP];
    /* Pipelined DXVA fence FIFO (64 deep) completed in order as RAW / BS frames return */
    u32   FenceHead;
    u32   FenceTail;
    u32   FenceUniqueSyncId[XLAT_FIFO_CAP];
    u32   FenceId[XLAT_FIFO_CAP];
    u32   FenceSyncBufIova[XLAT_FIFO_CAP];
    u8    FenceWaitMode[XLAT_FIFO_CAP];    /* 0=CTRL, 1=WAIT_RAW, 2=WAIT_BS, 3=WAIT_CLOSE */
    u8    FenceDpbIdx[XLAT_FIFO_CAP];      /* v122 GPU-1: expected RAW index (0xFF=any/non-frame) */
    u32   FenceBsSeq[XLAT_FIFO_CAP];
    u32   LastSyncBufIova;
    u32   LastBsDoneSeq;
    u32   CloseDeferred;
    u32   StopPendingMask;
    /* Internal/persist buffer tracking for HFI_CMD_STOP -> RELEASE -> HFI_CMD_CLOSE teardown */
    u32   IntBufQueuedMask;     /* bit0=PERSIST,1=BIN,2=COMV,3=NON_COMV,4=LINE,5=PARTIAL,6=DPB,7=ARP,8=VPSS */
    u32   IntBufReturnedMask;
    u32   RelSentMask;
    u32   SentPersIova,  SentPersSize;
    u32   SentBinIova,   SentBinSize;
    u32   SentComvIova,  SentComvSize;
    u32   SentNcomvIova, SentNcomvSize;
    u32   SentLineIova,  SentLineSize;
    u32   SentPartIova,  SentPartSize;
    u32   SentArpIova,   SentArpSize;
    u32   SentVpssIova,  SentVpssSize;
    /* v122 GPU-3: Iris 3.5 H.264/HEVC Encode Phase 1 state */
    u32   EncStarted;
    u32   EncBitrate;
    u32   EncRcMode;
    u32   EncGopFrames;
    u32   EncBFrames;
    u32   EncFpsQ16;
    u32   EncProfile;
    u32   EncLevel;
    u32   EncTier;
    u32   EncDisableVui;    /* Already inverted for HFI_PROP_DISABLE_VUI_TIMING_INFO (1=disable, 0=enable) */
    u32   EncPrependSpsPps;
    u32   EncPrependExplicitZero; /* v130 Fix E8: set only if host explicitly sends 0x02004002=0 */
    u32   EncCabac;
    u32   EncAud;
    u32   EncLowPower;
    u32   EncLtrCount;
    u32   EncMinQp;
    u32   EncMaxQp;
    u32   EncDeblock;
    u32   EncFmtCode;
    u32   EncStrideY;
    u32   EncHeightY;
    u32   EncStrideUV;
    u32   EncHeightUV;
    u32   EncSeqHdrIova;
    u32   EncSeqHdrSize;
    u32   EncSeqHdrPending;
    u32   EncSeqHdrStageIova; /* v128 Fix E6: STAGE_BUF IOVA (>= FTB min) substituted for 512B KMD seqHdrAlloc */
    u32   EncSeqHdrStageSize; /* v128 Fix E6: allocated stage bytes for bounds-checked CODEC_CONFIG copy */
    u8   *EncSeqHdrStageVa;   /* v128 Fix E6: kernel CPU VA of staged seqHdr buffer */
    u32   EncFlushPending;
    u32   EncEosPending;
    u32   EncDrainAcked;
    u32   EncLastPicType;
    u32   EncReconCnt;
    XLAT_ENC_JOB EncJobs[MAX_ENC_INFLIGHT];
} XLAT_SESSION;

#if XLAT_ENABLE_HEVC || XLAT_ENABLE_AV1
#define MAX_MDL_ENTRIES     1024U      /* v119 VM-P1-3: 4x capacity + LRU eviction (zero silent drops) */
#define STAGE_BUF_SIZE      0x800000U  /* v119 VM-P1-4: 8 MiB permanent non-paged CPU+CB#13 staging ring */
#define MAX_STAGE_INFLIGHT  64U        /* v119 VM-P1-4: active DMA range tracking against wrap clobber */
#define FG_POOL_SIZE        0x4000000U /* v122 GPU-1: 64 MiB CB_1940 pool for COMV/NON_COMV/LINE/PERSIST + Encode scratch */
#define PIX_POOL_SIZE_HI    0x6000000U /* v136: 96 MiB CB_1947 pixel pool for Split-DPB (HEVC/H.264/AV1, 0 kernel PTEs) */
#define PIX_POOL_SIZE_LO    0x4000000U /* v136: 64 MiB CB_1947 pixel pool fallback */

typedef struct {
    u32   Iova;
    u32   Size;
    u32   CbIdx;            /* pVcmHandle + 0x5C: 0=CB_1940 NON_SECURE, 1=CB_1947 NON_SECURE_PIXEL */
    u32   LastUsed;         /* v119 VM-P1-3: monotonic LRU access stamp */
    void *Mdl;
} XLAT_MDL_ENTRY;

typedef struct {
    u32   Offset;
    u32   Size;
    u32   C2SessId;
    u32   InUse;
} XLAT_STAGE_INFLIGHT;
#endif

typedef struct {
    u32   Magic;            /* 'NPX2' */
    u32   Inited;
    u64   Lock;
    u32   HeaderId;
    u32   PacketId;
    void *CmdQueue;
    void *CmdQueueBufVA;
    void *MsgQueue;
    void *MsgQueueBufVA;
    void *Engine;
    u32   TxTotal;
    u32   RxTotal;
    u32   C2TxTotal;
    u32   C2RxTotal;
    u32   FramesSubmitted;
    u32   FramesCompleted;
    u32   IpscCount;
    u32   LastErrorType;
    u32   LastErrorSess;
    u32   LastFenceCompleted;
    u32   LastSyncIdCompleted;
    u32   ActiveSessIdx;
    u32   PendingCloseFenceSlot; /* 1..MAX_SESSIONS when last DXVA cmd was DXVA_CMD_SESSION_END_V2 */
#if XLAT_ENABLE_HEVC || XLAT_ENABLE_AV1
    u32   StageState;       /* 0=uninit, 1=allocating, 2=ready, 3=failed */
    u32   StageIova;
    u32   StageSize;
    u32   StageCursor;
    u32   StageBusyDrops;   /* v119 VM-P1-4: fail-closed drops if all 8 MiB / 64 slots are in-flight */
    u8   *StageVa;
    _Alignas(8) u8 StageVcm[0x80];
    XLAT_STAGE_INFLIGHT StageInFlight[MAX_STAGE_INFLIGHT];
    u32   Av1Seen;
    u32   FgPoolState;      /* 0=uninit, 1=allocating, 2=ready, 3=failed */
    u32   FgPoolIova;
    u32   FgPoolSize;
    u64   FgPoolBits[4];    /* v134: 256-bit occupancy bitmap (256 x 256 KiB = 64 MiB CB_1940 pool) */
    _Alignas(8) u8 FgPoolVcm[0x80];
    u32   PixPoolState;     /* v136: 0=uninit, 1=allocating, 2=ready, 3=failed (CB_1947 NON_SECURE_PIXEL) */
    u32   PixPoolIova;
    u32   PixPoolSize;
    u64   PixPoolBits[6];   /* v136: 384-bit occupancy bitmap (384 x 256 KiB = 96 MiB CB_1947 pixel DPB pool) */
    _Alignas(8) u8 PixPoolVcm[0x80];
    u32   MdlMapHigh;       /* High-water mark (0..MAX_MDL_ENTRIES) for fast MdlMap scans */
    u32   MdlLastHit;       /* MRU hit index for O(1) sequential bitstream VA lookup */
    u32   MdlClock;         /* v119 VM-P1-3: monotonic LRU timestamp */
    u32   MdlEvictions;     /* v119 VM-P1-3: telemetry count of LRU evictions when table full */
    XLAT_MDL_ENTRY MdlMap[MAX_MDL_ENTRIES];
#endif
    u32   DirectFenceNotifies;     /* Telemetry: frames completed via DxkmNotifyInterruptFromSubEngine (0 nudge IRQ!) */
    u32   NudgeFenceFallbacks;     /* Telemetry: fences completed via legacy XlatNudgeIrq fallback */
    u32   RawMismatchCount;        /* v122 GPU-1: telemetry count of RAW_DONE index != expected FenceDpbIdx */
    u64   NotifyLock;              /* Serializes DxkmNotifyInterruptFromSubEngine + MaxFenceNotified (prevents 0x119 P1=1!) */
    u32   MaxFenceNotified[2];     /* v122 GPU-3: Independent monotonic fence tracking [0]=Node3 Dec(+0x70D0), [1]=Node4 Enc(+0x70D8) */
    u32   OutOfOrderFencesBlocked; /* Telemetry: stale/out-of-order fence notifies suppressed */
    u32   SysGen;                  /* Incremented on every HFI_CMD_INIT / XlatVedPilUnload epoch */
    u32   SysInited;               /* 1 ONLY after HFI_CMD_INIT ACK received from vfw-3.5 */
    u32   ShuttingDown;            /* 1 from XlatVedPilUnload until XlatVedInitVideoCore PRE_INIT completes */
    /* WDDM Preemption Fence state per node ([0]=Node 3 Decode, [1]=Node 4 Encode) */
    u32   PreemptPending[2];
    u32   PreemptFenceId[2];
    u32   PreemptUniqueSync[2];
    u32   PreemptSyncIova[2];
    u32   PreemptNotifies;
    /* v126 Fix E2: Multi-event Encode RX FIFO (prevents EOS/Flush/Frame overwrite in batched HFI headers) */
    u32   EncRxHead;
    u32   EncRxTail;
    XLAT_ENC_RX_ITEM EncRxQ[XLAT_ENC_RX_Q_CAP];
#if XLAT_ENABLE_HEVC
    u8    HevcRbspBuf[2048]; /* v187_v12 P1: 2 KiB non-paged RBSP scratch (zero kernel stack growth!) */
#endif
#if XLAT_ENABLE_AV1
    _Alignas(16) u64 Av1HoldTimer[16];
    _Alignas(16) u64 Av1HoldDpc[16];
    u32              Av1HoldTimerInited;
#endif
    XLAT_SESSION Sess[MAX_SESSIONS];
} XLAT_CTX;

#if XLAT_ENABLE_AV1 && !defined(XLAT_HOST_TEST)
static void XlatAv1HoldDpc(void *Dpc, void *DeferredContext, void *Arg1, void *Arg2);
#endif

static XLAT_CTX *XlatGetCtx(void) {
    XLAT_CTX *ctx = (XLAT_CTX *)gXlatSlot.Ctx;
    if (ctx != NULL) return ctx;

    PFN_ExAllocatePool2 allocFn = IAT_ExAllocatePool2;
    PFN_KeInitializeSpinLock initLockFn = IAT_KeInitializeSpinLock;
    if (!allocFn || !initLockFn) return NULL;

    /* ExAllocatePool2(POOL_FLAG_NON_PAGED = 0x40, sizeof(XLAT_CTX), '2XPN') */
    ctx = (XLAT_CTX *)allocFn(0x40ULL, sizeof(XLAT_CTX), 0x3258504EU);
    if (!ctx) return NULL;
    xmemset(ctx, 0, sizeof(XLAT_CTX));
    ctx->Magic    = 0x3258504EU;
    ctx->Inited   = 1U;
    ctx->HeaderId = 0x1000U;
    ctx->PacketId = 0x1000U;
    initLockFn(&ctx->Lock);
    initLockFn(&ctx->NotifyLock);
#if XLAT_ENABLE_AV1 && !defined(XLAT_HOST_TEST)
    if (IAT_KeInitializeTimer && IAT_KeInitializeDpc) {
        IAT_KeInitializeTimer(&ctx->Av1HoldTimer);
        IAT_KeInitializeDpc(&ctx->Av1HoldDpc, XlatAv1HoldDpc, ctx);
        ctx->Av1HoldTimerInited = 1U;
    }
#endif

    /* Atomic publish into .CRT+0x108 */
    void *expected = NULL;
    if (!__atomic_compare_exchange_n((void **)&gXlatSlot.Ctx, &expected, ctx, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        ctx = (XLAT_CTX *)expected;
    }
    return ctx;
}

/* Exact SM8750 Iris VPU35 doorbell using pEngine's own MMIO mapping (qcdxkm8480.sys.c:107849) */
static __attribute__((noinline)) void XlatRingDoorbell(void *pEngine) {
    if (!pEngine || !XlatVpuTryEnterMmio()) return;
    u8 *eng = (u8 *)pEngine;
    u32 sz0 = *(u32 *)(eng + 0x6D18);
    u8 *mmio = NULL;
    if (sz0 >= 0xA0151U) {
        mmio = *(u8 **)(eng + 0x6780);
    } else {
        u32 baseOff = *(u32 *)(eng + 0x6798);
        u32 sz1     = *(u32 *)(eng + 0x6D1C);
        if (baseOff <= 0xA0148U && sz1 >= 0xA0151U) {
            mmio = *(u8 **)(eng + 0x6788) - (u64)baseOff;
        }
    }
    if (mmio) {
        dmb_ish();
        *(volatile u32 *)(mmio + 0xA0148U) = 1U;
        dmb_ish();
        *(volatile u32 *)(mmio + 0xA0150U) = 1U;
        dmb_ish();
    }
    XlatVpuLeaveMmio();
}

static __attribute__((noinline)) void XlatLogAscii(const char *fmt, const volatile u8 *src, u32 maxLen) {
    char msg[120];
    if (maxLen > sizeof(msg) - 1U) maxLen = (u32)(sizeof(msg) - 1U);
    u32 n = 0;
    for (u32 i = 0; i < maxLen; i++) {
        u8 c = src[i];
        if (c == 0) break;
        msg[n++] = (c >= 32U && c < 127U) ? (char)c : ' ';
    }
    msg[n] = '\0';
    if (n > 0) {
        DxkmWppLog(fmt, (u64)(uintptr_t)msg, 0, 0, 0);
    }
}

/* Safely log live VPU35 SFR string via qcdxkm8480 WPP without touching any MMIO! */
static __attribute__((noinline)) void XlatLogSfr(void *pEngine) {
    if (!pEngine) return;
    u8 *eng = (u8 *)pEngine;
    u32 sbIova = *(u32 *)(eng + 0x1C4);
    u8 *sbVa   = *(u8 **)(eng + 0x1C8);
    if (!sbVa || sbIova != 0xDF0620C0U) return;
    /* SFR is 4KB-aligned at 0xDF061000 = SyncBuffer VA (0xDF0620C0) - 0x10C0 */
    const volatile u8 *sfrVa = sbVa - 0x10C0U;
    u32 sfrSize = *(const volatile u32 *)sfrVa;
    if (sfrSize != 0x1000U) {
        DxkmWppLog("C2XLAT SFR bad header=0x%x", (u64)sfrSize, 0, 0, 0);
        return;
    }
    XlatLogAscii("C2XLAT SFR: %s", sfrVa + 4U, 119U);
}

/* Send one C2 HFIv2 packet into real CMDQ via OrigWriteTramp (caller holds ctx->Lock!) */
static NTSTATUS XlatSendC2One(
    XLAT_CTX *ctx,
    u32 sessId,
    u32 pktType,
    u32 flags,
    u32 payloadInfo,
    u32 port,
    const void *payload,
    u32 payloadSize
) {
    u8 txBuf[256];
    if (!ctx || !ctx->CmdQueue || !ctx->CmdQueueBufVA || !ctx->Engine) return STATUS_UNSUCCESSFUL;
    if (sizeof(HFI_HDR) + sizeof(HFI_PKT) + payloadSize > sizeof(txBuf)) return STATUS_UNSUCCESSFUL;

    HFI_HDR *hdr = (HFI_HDR *)txBuf;
    HFI_PKT *pkt = (HFI_PKT *)(txBuf + sizeof(HFI_HDR));
    u32 total = (u32)(sizeof(HFI_HDR) + sizeof(HFI_PKT) + payloadSize);

    xmemset(txBuf, 0, total);
    hdr->size        = total;
    hdr->session_id  = sessId;
    hdr->header_id   = ++ctx->HeaderId;
    hdr->num_packets = 1U;

    pkt->size         = (u32)(sizeof(HFI_PKT) + payloadSize);
    pkt->type         = pktType;
    pkt->flags        = flags;
    pkt->payload_info = payloadInfo;
    pkt->port         = port;
    pkt->packet_id    = ++ctx->PacketId;
    if (payload && payloadSize > 0) {
        xmemcpy(txBuf + sizeof(HFI_HDR) + sizeof(HFI_PKT), payload, payloadSize);
    }

    u32 needIntr = 0;
    NTSTATUS st = OrigWriteTramp(ctx->CmdQueue, ctx->CmdQueueBufVA, txBuf, &needIntr, ctx->Engine);
    if (st == STATUS_SUCCESS) {
        ctx->C2TxTotal++;
    }
    return st;
}

/*
 * Complete active DXVA fence via SyncBuffer VA (*(pEngine + 0x1C8), qcdxkm8480.sys.c:77065)
 * AND queue an HFI_PROP_IMAGE_VERSION GET_PROPERTY nudge so Xtensa raises a real hardware IRQ
 * -> Vidlib_DecodeAndClearInterrupts sees updated SyncBuffer[2] -> DxgkCbNotifyInterrupt(DMA_COMPLETED)!
 */
static inline u32 XlatSubEngineOff(u32 nodeIdx) {
    return nodeIdx ? 0x70D8U : 0x70D0U;
}

static void XlatWriteSyncReg(XLAT_CTX *ctx, u32 nodeIdx, u32 fenceId, u32 uniqueSync, u32 syncIova) {
    u32 nIdx = nodeIdx ? 1U : 0U;
    u32 curMax = __atomic_load_n(&ctx->MaxFenceNotified[nIdx], __ATOMIC_ACQUIRE);
    if (curMax != 0U && (s32)(fenceId - curMax) <= 0) {
        return; /* Never regress SyncBuffer[0] backwards below an already-notified fence */
    }
    u8 *eng = (u8 *)ctx->Engine;
    u32 baseIova = *(u32 *)(eng + 0x1C4);
    u8 *baseVa   = *(u8 **)(eng + 0x1C8);
    if (!baseVa) return;
    u32 delta = (syncIova >= baseIova && (syncIova - baseIova) < 0x1000U) ? (syncIova - baseIova) : 0U;
    volatile u32 *sb = (volatile u32 *)(baseVa + delta);
    sb[0] = fenceId;
    dmb_ish();
    sb[2] = uniqueSync;
    dmb_ish();
    ctx->LastFenceCompleted  = fenceId;
    ctx->LastSyncIdCompleted = uniqueSync;
}

/*
 * Direct zero-roundtrip fence completion via SubEngine callback table:
 *   nodeIdx=0 -> pSub = *(pEngine + 0x70D0) (Node 3 Video Decode)
 *   nodeIdx=1 -> pSub = *(pEngine + 0x70D8) (Node 4 Video Encode)
 *
 * 32.0.187.1 (v2026.12.1) shifted all VPU pSub fields by +0x10 (observed in
 * OrigVidlibDecodeAndClearIntr @ 0x72fa8 & OrigVedProcessInterrupts @ 0x85de8).
 */
#ifdef QCDX_187_1
#define PSUB_OFF_LAST_DMA     0xF04U
#define PSUB_OFF_UNIQUE_SYNC  0xF08U
#define PSUB_OFF_PFENCE       0xF0CU
#define PSUB_OFF_SYNC_TBL     0xF20U
#define PSUB_OFF_UNIQUE_SYNC2 0xF28U
#define PSUB_OFF_FENCE_ID2    0xF30U
#define PSUB_OFF_LAST_DMA2    0xF34U
#define PSUB_OFF_SYNC_CNT     0xF3CU
#define PSUB_OFF_HDXKM        0xF48U
#define PSUB_OFF_PFN_NOTIFY   0xF78U
#else
#define PSUB_OFF_LAST_DMA     0xEF4U
#define PSUB_OFF_UNIQUE_SYNC  0xEF8U
#define PSUB_OFF_PFENCE       0xEFCU
#define PSUB_OFF_SYNC_TBL     0xF10U
#define PSUB_OFF_UNIQUE_SYNC2 0xF18U
#define PSUB_OFF_FENCE_ID2    0xF20U
#define PSUB_OFF_LAST_DMA2    0xF24U
#define PSUB_OFF_SYNC_CNT     0xF2CU
#define PSUB_OFF_HDXKM        0xF38U
#define PSUB_OFF_PFN_NOTIFY   0xF68U
#endif

static u32 XlatTryDirectFenceMarkLocked(XLAT_CTX *ctx, u32 nodeIdx, u32 fenceId, u32 uniqueSync, u32 syncIova, u32 *pOutDirectFence) {
    if (!ctx || !ctx->Engine || !pOutDirectFence || (gXlatSlot.Flags & 4U)) return 0U;
    u32 nIdx = nodeIdx ? 1U : 0U;
    u8 *eng = (u8 *)ctx->Engine;
    u8 *pSub = *(u8 **)(eng + XlatSubEngineOff(nIdx));
    if (!pSub) return 0U;
    void *hDxkm = *(void **)(pSub + PSUB_OFF_HDXKM);
    PFN_DxkmNotifyInterruptFromSubEngine pfn = *(PFN_DxkmNotifyInterruptFromSubEngine *)(pSub + PSUB_OFF_PFN_NOTIFY);
    u8 *syncTbl = *(u8 **)(pSub + PSUB_OFF_SYNC_TBL);
    u32 syncCnt = *(const u32 *)(pSub + PSUB_OFF_SYNC_CNT);
    if (!hDxkm || !pfn || !syncTbl || uniqueSync >= syncCnt) return 0U;

    u8 *entry = syncTbl + ((u64)uniqueSync * 0x30U);
    u8 cur = __atomic_load_n(entry, __ATOMIC_ACQUIRE);
    for (;;) {
        if (cur & 1U) return 0U; /* Preempted -> fall back to Vidlib_DecodeAndClearInterrupts via XlatNudgeIrq */
        if (cur & 2U) break;     /* Already marked completed */
        u8 next = (u8)(cur | 2U);
        if (__atomic_compare_exchange_n(entry, &cur, next, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            break;
        }
    }
    u32 curMax = __atomic_load_n(&ctx->MaxFenceNotified[nIdx], __ATOMIC_ACQUIRE);
    if (curMax != 0U && (s32)(fenceId - curMax) <= 0) {
        /* Already surpassed on this VPU node (e.g. concurrent close/drain); bit 1 set so ISR skips it too */
        ctx->OutOfOrderFencesBlocked++;
        return 1U;
    }
    *(u32 *)(pSub + PSUB_OFF_UNIQUE_SYNC)  = uniqueSync;
    *(u32 *)(pSub + PSUB_OFF_UNIQUE_SYNC2) = uniqueSync;
    *(u32 *)(pSub + PSUB_OFF_LAST_DMA)     = fenceId;
    *(u32 *)(pSub + PSUB_OFF_FENCE_ID2)    = fenceId;
    dmb_ish();
    /* Mirror into SyncBuffer AFTER bit 1 is set so diagnostic readers see latest fence while ISR skips double-notify */
    XlatWriteSyncReg(ctx, nIdx, fenceId, uniqueSync, syncIova);
    if (*pOutDirectFence == 0U || (s32)(fenceId - *pOutDirectFence) > 0) {
        *pOutDirectFence = fenceId;
    }
    return 1U;
}

static __attribute__((noinline)) void XlatNotifyDirectFence(XLAT_CTX *ctx, void *pEngine, u32 nodeIdx, u32 fenceId) {
    if (!pEngine || fenceId == 0U) return;
    u32 nIdx = nodeIdx ? 1U : 0U;
    u8 *eng = (u8 *)pEngine;
    u8 *pSub = *(u8 **)(eng + XlatSubEngineOff(nIdx));
    if (!pSub) return;
    void *hDxkm = *(void **)(pSub + PSUB_OFF_HDXKM);
    PFN_DxkmNotifyInterruptFromSubEngine pfn = *(PFN_DxkmNotifyInterruptFromSubEngine *)(pSub + PSUB_OFF_PFN_NOTIFY);
    if (!hDxkm || !pfn) return;
    PFN_KeAcquireSpinLockRaiseToDpc acqFn = IAT_KeAcquireSpinLockRaiseToDpc;
    PFN_KeReleaseSpinLock           relFn = IAT_KeReleaseSpinLock;
    u8 oldIrql = (ctx && acqFn) ? acqFn(&ctx->NotifyLock) : 0U;
    if (ctx) {
        u32 prevMax = __atomic_load_n(&ctx->MaxFenceNotified[nIdx], __ATOMIC_ACQUIRE);
        if (prevMax != 0U && (s32)(fenceId - prevMax) <= 0) {
            ctx->OutOfOrderFencesBlocked++;
            if (relFn) relFn(&ctx->NotifyLock, oldIrql);
            return;
        }
        __atomic_store_n(&ctx->MaxFenceNotified[nIdx], fenceId, __ATOMIC_RELEASE);
    }
    u32 res[32];
    xmemset(res, 0, sizeof(res));
    res[0] = 1U; /* DMA_COMPLETED (0x140006168) */
    res[1] = 1U; /* non-zero, != 2 (0x140005ee8 / 0x1400060b4) */
    res[2] = fenceId;
    (void)pfn(hDxkm, res);
    if (ctx) {
        ctx->DirectFenceNotifies++;
        if (relFn) relFn(&ctx->NotifyLock, oldIrql);
    }
}

/*
 * Direct WDDM Preemption Fence completion per node ([0]=Node 3 Decode, [1]=Node 4 Encode)
 */
static u32 XlatAnySessionHasPendingFenceLocked(const XLAT_CTX *ctx, u32 nodeIdx) {
    if (!ctx) return 0U;
    u32 nIdx = nodeIdx ? 1U : 0U;
    for (u32 i = 0U; i < MAX_SESSIONS; i++) {
        const XLAT_SESSION *c = &ctx->Sess[i];
        if (c->InUse && (c->IsEncode ? 1U : 0U) == nIdx && c->FenceHead != c->FenceTail) return 1U;
    }
    return 0U;
}

static void XlatCompletePreemptLocked(XLAT_CTX *ctx, u32 nodeIdx, u32 lastDmaHint, u32 *pOutPreemptFence, u32 *pOutPreemptLastDma) {
    u32 nIdx = nodeIdx ? 1U : 0U;
    if (!ctx || !ctx->PreemptPending[nIdx] || !ctx->Engine) return;
    u8 *eng  = (u8 *)ctx->Engine;
    u8 *pSub = *(u8 **)(eng + XlatSubEngineOff(nIdx));
    u32 pFence = ctx->PreemptFenceId[nIdx];
    u32 uSync  = ctx->PreemptUniqueSync[nIdx];
    u32 sbIova = ctx->PreemptSyncIova[nIdx];
    ctx->PreemptPending[nIdx] = 0U;

    u32 lastDma = __atomic_load_n(&ctx->MaxFenceNotified[nIdx], __ATOMIC_ACQUIRE);
    if (lastDmaHint != 0U && (lastDma == 0U || (s32)(lastDmaHint - lastDma) > 0)) {
        lastDma = lastDmaHint;
    }
    if (pSub) {
        if (lastDma == 0U) lastDma = *(const u32 *)(pSub + PSUB_OFF_LAST_DMA);
        if (pFence == 0U)  pFence  = *(const u32 *)(pSub + PSUB_OFF_PFENCE);
        u8 *syncTbl = *(u8 **)(pSub + PSUB_OFF_SYNC_TBL);
        u32 syncCnt = *(const u32 *)(pSub + PSUB_OFF_SYNC_CNT);
        if (syncTbl && syncCnt > 0U && syncCnt <= 256U) {
            for (u32 i = 0U; i < syncCnt; i++) {
                u8 *ent = syncTbl + ((u64)i * 0x30U);
                u8 cur = __atomic_load_n(ent, __ATOMIC_ACQUIRE);
                while (!(cur & 2U)) {
                    u8 nxt = (u8)(cur | 2U);
                    if (__atomic_compare_exchange_n(ent, &cur, nxt, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) break;
                }
            }
        }
        *(u32 *)(pSub + PSUB_OFF_UNIQUE_SYNC)  = uSync;
        *(u32 *)(pSub + PSUB_OFF_UNIQUE_SYNC2) = uSync;
        *(u32 *)(pSub + PSUB_OFF_LAST_DMA)     = lastDma;
        *(u32 *)(pSub + PSUB_OFF_FENCE_ID2)    = lastDma;
        *(u32 *)(pSub + PSUB_OFF_LAST_DMA2)    = lastDma;
        dmb_ish();
    }
    /* Mirror lastDma (NOT PreemptionFenceId!) + uSync into SyncBuffer */
    u32 baseIova = *(u32 *)(eng + 0x1C4U);
    u8 *baseVa   = *(u8 **)(eng + 0x1C8U);
    if (baseVa) {
        u32 delta = (sbIova >= baseIova && (sbIova - baseIova) < 0x1000U) ? (sbIova - baseIova) : 0U;
        volatile u32 *sb = (volatile u32 *)(baseVa + delta);
        sb[0] = lastDma;
        dmb_ish();
        sb[2] = uSync;
        dmb_ish();
    }
    if (pOutPreemptFence)   *pOutPreemptFence   = pFence;
    if (pOutPreemptLastDma) *pOutPreemptLastDma = lastDma;
    DxkmWppLog("C2XLAT PREEMPT_DONE: n=%u pf=0x%x dma=0x%x s=0x%x", (u64)nIdx, (u64)pFence, (u64)lastDma, (u64)uSync);
}

static __attribute__((noinline)) void XlatNotifyDirectPreempt(XLAT_CTX *ctx, void *pEngine, u32 nodeIdx, u32 preemptFenceId, u32 lastCompletedDmaFence) {
    if (!pEngine || preemptFenceId == 0U) return;
    u32 nIdx = nodeIdx ? 1U : 0U;
    u8 *eng  = (u8 *)pEngine;
    u8 *pSub = *(u8 **)(eng + XlatSubEngineOff(nIdx));
    if (!pSub) return;
    void *hDxkm = *(void **)(pSub + PSUB_OFF_HDXKM);
    PFN_DxkmNotifyInterruptFromSubEngine pfn = *(PFN_DxkmNotifyInterruptFromSubEngine *)(pSub + PSUB_OFF_PFN_NOTIFY);
    if (!hDxkm || !pfn) return;
    PFN_KeAcquireSpinLockRaiseToDpc acqFn = IAT_KeAcquireSpinLockRaiseToDpc;
    PFN_KeReleaseSpinLock           relFn = IAT_KeReleaseSpinLock;
    u8 oldIrql = (ctx && acqFn) ? acqFn(&ctx->NotifyLock) : 0U;
    u32 lastDma = lastCompletedDmaFence;
    if (ctx) {
        u32 curMax = __atomic_load_n(&ctx->MaxFenceNotified[nIdx], __ATOMIC_ACQUIRE);
        if (curMax != 0U && (lastDma == 0U || (s32)(lastDma - curMax) < 0)) {
            lastDma = curMax;
        } else if (lastDma != 0U && (curMax == 0U || (s32)(lastDma - curMax) > 0)) {
            __atomic_store_n(&ctx->MaxFenceNotified[nIdx], lastDma, __ATOMIC_RELEASE);
        }
    }
    u32 res[32];
    xmemset(res, 0, sizeof(res));
    res[0] = 4U;              /* bit 2: DXGK_INTERRUPT_DMA_PREEMPTED (0x1400060dc) */
    res[1] = 1U;              /* non-zero, != 2 (0x140005ee8 / 0x1400060b4) */
    res[4] = preemptFenceId;  /* x22 + 0x18 -> DmaPreempted.PreemptionFenceId */
    res[5] = lastDma;         /* x22 + 0x1C -> DmaPreempted.LastCompletedFenceId */
    res[6] = 0U;              /* x22 + 0x20 -> Status = STATUS_SUCCESS */
    (void)pfn(hDxkm, res);
    if (ctx) {
        ctx->PreemptNotifies++;
        if (relFn) relFn(&ctx->NotifyLock, oldIrql);
    }
}

static void XlatNudgeIrq(XLAT_CTX *ctx) {
    XlatSendC2One(ctx, 0U, HFI_PROP_IMAGE_VERSION,
                  HFI_HOST_FLAGS_INTR_REQUIRED | HFI_HOST_FLAGS_RESP_REQUIRED | HFI_HOST_FLAGS_GET_PROPERTY,
                  HFI_PAYLOAD_NONE, HFI_PORT_NONE, NULL, 0U);
    if (ctx) ctx->NudgeFenceFallbacks++;
}

/* Per-node fence ordering barrier: only compare sessions on the SAME node (Decode vs Encode isolated!) */
static u32 XlatHasOlderPendingFenceLocked(const XLAT_CTX *ctx, const XLAT_SESSION *skipSess, u32 fenceId) {
    if (!ctx || !skipSess || fenceId == 0U) return 0U;
    u32 skipNode = skipSess->IsEncode ? 1U : 0U;
    for (u32 i = 0U; i < MAX_SESSIONS; i++) {
        const XLAT_SESSION *c = &ctx->Sess[i];
        if (!c->InUse || c == skipSess || c->FenceHead == c->FenceTail) continue;
        if ((c->IsEncode ? 1U : 0U) != skipNode) continue;
        u32 headF = c->FenceId[c->FenceHead & XLAT_FIFO_MASK];
        if (headF != 0U && (s32)(headF - fenceId) < 0) {
            return 1U;
        }
    }
    return 0U;
}

/*
 * mode == 0: drain leading CTRL (and already-satisfied WAIT_BS) fences only
 * mode == 1: complete ONE WAIT_RAW / WAIT_RAW_ZERO fence (plus any trailing CTRL / satisfied WAIT_BS)
 * mode == 2: complete head WAIT_BS fence(s) with FenceBsSeq <= bsDoneSeq (plus trailing CTRL)
 * mode == 3: force-drain ALL fences (used on HFI_CMD_CLOSE)
 * mode == 4: NO_OUTPUT completion (completes WAIT_BS or WAIT_RAW_ZERO with FenceBsSeq <= bsDoneSeq)
 * mode == 5: complete ONE WAIT_RAW_ZERO fence ONLY (never pops FENCE_WAIT_RAW!)
 */
static u32 XlatCompleteFences(XLAT_CTX *ctx, XLAT_SESSION *s, u32 mode, u32 bsDoneSeq, u32 *pOutDirectFence) {
    if (!ctx || !s || s->FenceHead == s->FenceTail || !ctx->Engine) return 0U;
    u32 nodeIdx = s->IsEncode ? 1U : 0U;
    u32 needNudge = 0U;
    u32 rawConsumed = 0U;
    u32 poppedAny = 0U;
    while (s->FenceHead != s->FenceTail) {
        u32 idx = s->FenceHead & XLAT_FIFO_MASK;
        u8  wm  = s->FenceWaitMode[idx];
        u32 canPop = 0U;
        if (mode == 3U) {
            canPop = 1U;
        } else if (wm == FENCE_WAIT_CTRL) {
            canPop = 1U;
        } else if (wm == FENCE_WAIT_BS) {
            if (((mode == 2U || mode == 4U) && s->FenceBsSeq[idx] <= bsDoneSeq) ||
                (s->LastBsDoneSeq != 0U && s->FenceBsSeq[idx] <= s->LastBsDoneSeq)) {
                canPop = 1U;
            }
        } else if (wm == FENCE_WAIT_RAW) {
            if (mode == 1U && !rawConsumed) {
                canPop = 1U;
                rawConsumed = 1U;
            }
        } else if (wm == FENCE_WAIT_RAW_ZERO) {
            if (((mode == 1U || mode == 5U) && !rawConsumed) ||
                (mode == 4U && s->FenceBsSeq[idx] <= bsDoneSeq)) {
                canPop = 1U;
                if (mode == 1U || mode == 5U) rawConsumed = 1U;
            }
        }
        if (!canPop) break;
        u32 fenceId = s->FenceId[idx];
        if (mode != 3U && XlatHasOlderPendingFenceLocked(ctx, s, fenceId)) {
            if (wm == FENCE_WAIT_RAW || wm == FENCE_WAIT_BS || wm == FENCE_WAIT_RAW_ZERO) {
                s->FenceWaitMode[idx] = FENCE_WAIT_CTRL;
                ctx->FramesCompleted++;
            }
            break;
        }
        u32 uniqueSync = s->FenceUniqueSyncId[idx];
        u32 syncIova   = s->FenceSyncBufIova[idx];
        s->FenceHead++;
        poppedAny = 1U;
        if (pOutDirectFence && XlatTryDirectFenceMarkLocked(ctx, nodeIdx, fenceId, uniqueSync, syncIova, pOutDirectFence)) {
            /* Claimed atomically for serialized direct DxkmNotifyInterruptFromSubEngine after lock release */
        } else {
            XlatWriteSyncReg(ctx, nodeIdx, fenceId, uniqueSync, syncIova);
            needNudge = 1U;
        }
        if (wm == FENCE_WAIT_RAW || wm == FENCE_WAIT_BS || wm == FENCE_WAIT_RAW_ZERO) ctx->FramesCompleted++;
        DxkmWppLog("C2XLAT FENCE_DONE: f=0x%x s=0x%x d=%u n=%u",
                   (u64)fenceId, (u64)uniqueSync, (u64)((nodeIdx << 4) | wm), (u64)ctx->FramesCompleted);
    }
    /* Release any other session's deferred ready fences on the SAME node in strict monotonic FenceId order */
    if (poppedAny) {
        for (u32 pass = 0U; pass < MAX_SESSIONS; pass++) {
            u32 progress = 0U;
            for (u32 si = 0U; si < MAX_SESSIONS; si++) {
                XLAT_SESSION *o = &ctx->Sess[si];
                if (!o->InUse || o == s || o->FenceHead == o->FenceTail) continue;
                if ((o->IsEncode ? 1U : 0U) != nodeIdx) continue;
                while (o->FenceHead != o->FenceTail) {
                    u32 oIdx = o->FenceHead & XLAT_FIFO_MASK;
                    u8  oWm  = o->FenceWaitMode[oIdx];
                    u32 oReady = (oWm == FENCE_WAIT_CTRL) ||
                                 (oWm == FENCE_WAIT_BS && o->LastBsDoneSeq != 0U && o->FenceBsSeq[oIdx] <= o->LastBsDoneSeq);
                    if (!oReady) break;
                    u32 oFid = o->FenceId[oIdx];
                    if (XlatHasOlderPendingFenceLocked(ctx, o, oFid)) break;
                    u32 oSync = o->FenceUniqueSyncId[oIdx];
                    u32 oIova = o->FenceSyncBufIova[oIdx];
                    o->FenceHead++;
                    progress = 1U;
                    if (pOutDirectFence && XlatTryDirectFenceMarkLocked(ctx, nodeIdx, oFid, oSync, oIova, pOutDirectFence)) {
                        /* Coalesced into *pOutDirectFence */
                    } else {
                        XlatWriteSyncReg(ctx, nodeIdx, oFid, oSync, oIova);
                        needNudge = 1U;
                    }
                    if (oWm == FENCE_WAIT_BS) ctx->FramesCompleted++;
                }
            }
            if (!progress) break;
        }
    }
    if (!needNudge) return 0U;
    XlatNudgeIrq(ctx);
    return 1U;
}

static u32 XlatHasPendingDecodeFence(const XLAT_SESSION *s) {
    if (!s) return 0U;
    if (s->PendHead != s->PendTail) return 1U;
    if (s->DefDecHead != s->DefDecTail) return 1U;
    for (u32 h = s->FenceHead; h != s->FenceTail; h++) {
        u8 wm = s->FenceWaitMode[h & XLAT_FIFO_MASK];
        if (wm == FENCE_WAIT_RAW || wm == FENCE_WAIT_BS || wm == FENCE_WAIT_RAW_ZERO) return 1U;
    }
    return 0U;
}

static u32 XlatIntBufBit(u32 bufType) {
    if (bufType == HFI_BUFFER_PERSIST)      return 0x01U;
    if (bufType == HFI_BUFFER_BIN)          return 0x02U;
    if (bufType == HFI_BUFFER_COMV)         return 0x04U;
    if (bufType == HFI_BUFFER_NON_COMV)     return 0x08U;
    if (bufType == HFI_BUFFER_LINE)         return 0x10U;
    if (bufType == HFI_BUFFER_PARTIAL_DATA) return 0x20U;
    if (bufType == HFI_BUFFER_DPB)          return 0x40U;
    if (bufType == HFI_BUFFER_ARP)          return 0x80U;
    if (bufType == HFI_BUFFER_VPSS)         return 0x100U;
    return 0U;
}

static u32 XlatSelectCbFlag(XLAT_CTX *ctx, u32 bufType, u32 iova) {
    /* v133: Match Qualcomm msm_vidc_memory_ext.c:379-382 — RAW, DPB, and AV1 PARTIAL_DATA
     * can live on MSM_VIDC_NON_SECURE_PIXEL (CB_1947, 0x2000). */
    if (bufType != HFI_BUFFER_RAW && bufType != HFI_BUFFER_DPB && bufType != HFI_BUFFER_PARTIAL_DATA) {
        return HFI_BUF_HOST_FLAGS_CB_NON_SEC;
    }
#if XLAT_ENABLE_HEVC || XLAT_ENABLE_AV1
    if (ctx && iova) {
        /* v187_v20: Synthetic PixDpbPool (CB_1947) slabs (PrivDpb & AV1 PARTIAL_DATA) always live on CB_NON_SEC_PXL */
        if (ctx->PixPoolIova && ctx->PixPoolSize &&
            iova >= ctx->PixPoolIova && (u64)(iova - ctx->PixPoolIova) < (u64)ctx->PixPoolSize) {
            return HFI_BUF_HOST_FLAGS_CB_NON_SEC_PXL;
        }
        u32 lim = ctx->MdlMapHigh;
        if (lim > MAX_MDL_ENTRIES) lim = MAX_MDL_ENTRIES;
        u32 seenCb0 = 0U;
        for (u32 i = 0U; i < lim; i++) {
            XLAT_MDL_ENTRY *e = &ctx->MdlMap[i];
            if (!e->Iova || !e->Size) continue;
            if (iova >= e->Iova && (u64)(iova - e->Iova) < (u64)e->Size) {
                e->LastUsed = ++ctx->MdlClock;
                /* CB#13 (CbIdx=0, SID 0x1940) and CB#14 (CbIdx=1, SID 0x1947) are separate IOVA
                 * spaces that both start at 0x25800000! Always prefer CbIdx==1 for pixel buffers. */
                if (e->CbIdx == 1U) return HFI_BUF_HOST_FLAGS_CB_NON_SEC_PXL;
                seenCb0 = 1U;
            }
        }
        if (seenCb0) return HFI_BUF_HOST_FLAGS_CB_NON_SEC;
    }
#else
    (void)ctx;
    (void)iova;
#endif
    /* Default per Linux msm_vidc_memory.c:564 / hfi_packet.c for RAW & DPB pixel buffers on SID 0x1947 */
    return HFI_BUF_HOST_FLAGS_CB_NON_SEC_PXL;
}

static u32 XlatLookupMappedSize(XLAT_CTX *ctx, u32 iova, u32 wantCbIdx) {
#if XLAT_ENABLE_HEVC || XLAT_ENABLE_AV1
    if (ctx && iova) {
        u32 lim = ctx->MdlMapHigh;
        if (lim > MAX_MDL_ENTRIES) lim = MAX_MDL_ENTRIES;
        for (u32 i = 0U; i < lim; i++) {
            XLAT_MDL_ENTRY *e = &ctx->MdlMap[i];
            if (e->Iova == iova && e->CbIdx == wantCbIdx && e->Size) {
                e->LastUsed = ++ctx->MdlClock;
                return e->Size;
            }
        }
    }
#else
    (void)ctx;
    (void)iova;
    (void)wantCbIdx;
#endif
    return 0U;
}

#if XLAT_ENABLE_AV1
static void XlatAv1DiscardHeldLocked(XLAT_CTX *ctx, XLAT_SESSION *s);
static void XlatCancelAv1HoldTimerLocked(XLAT_CTX *ctx);
#endif

static void XlatBeginSessionClose(XLAT_CTX *ctx, XLAT_SESSION *s) {
    u32 ndFlags = HFI_HOST_FLAGS_INTR_REQUIRED | HFI_HOST_FLAGS_RESP_REQUIRED | HFI_HOST_FLAGS_NON_DISCARDABLE;
#if XLAT_ENABLE_AV1
    XlatAv1DiscardHeldLocked(ctx, s);
#endif
    s->CloseDeferred = 0U;
    s->DefDecHead = 0U;
    s->DefDecTail = 0U;
    s->Av1BarrierInFlight = 0U;
    if (s->DrcStopSent && s->State >= 2U) {
        /* v131 D4A: STOP(RAW) is already in-flight for DRC; wait for its ACK before stopping BITSTREAM
         * sequentially (never send concurrent port stops -> avoids 0x05000003 firmware assert!). */
        s->DrcPending      = 0U;
        s->DrcStopSent     = 0U;
        s->StopPendingMask = 3U;
        s->State           = 5U;
        DxkmWppLog("C2XLAT TX_STOP_DRC_CLOSE: dx=%u c2=0x%x", (u64)s->DxvaSessId, (u64)s->C2SessId, 0, 0);
        return;
    }
    s->DrcPending  = 0U;
    s->DrcStopSent = 0U;
    if (s->State >= 2U) {
        /* v123: Serialize HFI_CMD_STOP (Input port FIRST, then Output port on STOP ACK)
         * to prevent concurrent port-stop firmware assertion (0x05000003) on Iris VPU 3.5! */
        u32 firstPort = s->IsEncode ? HFI_PORT_RAW : HFI_PORT_BITSTREAM;
        if (s->State >= 4U) {
            s->StopPendingMask = 3U; /* bit0=BITSTREAM, bit1=RAW; second port sent on first ACK */
        } else {
            s->StopPendingMask = s->IsEncode ? 2U : 1U;
        }
        XlatSendC2One(ctx, s->C2SessId, HFI_CMD_STOP, ndFlags, HFI_PAYLOAD_NONE, firstPort, NULL, 0U);
        s->State = 5U;
        DxkmWppLog("C2XLAT TX_STOP: dx=%u c2=0x%x m=%u p=%u",
                   (u64)s->DxvaSessId, (u64)s->C2SessId, (u64)s->StopPendingMask, (u64)firstPort);
    } else {
        s->StopPendingMask = 0U;
        s->State = 5U;
        XlatSendC2One(ctx, s->C2SessId, HFI_CMD_CLOSE, ndFlags, HFI_PAYLOAD_NONE, HFI_PORT_NONE, NULL, 0U);
        DxkmWppLog("C2XLAT TX_CLOSE: dx=%u c2=0x%x", (u64)s->DxvaSessId, (u64)s->C2SessId, 0, 0);
    }
}

static u32 XlatWriteSyncDirect(XLAT_CTX *ctx, u32 nodeIdx, u32 fenceId, u32 uniqueSync, u32 syncIova) {
    if (!ctx || !ctx->Engine) return 0U;
    u32 nIdx = nodeIdx ? 1U : 0U;
    u32 curMax = __atomic_load_n(&ctx->MaxFenceNotified[nIdx], __ATOMIC_ACQUIRE);
    if (curMax != 0U && (s32)(fenceId - curMax) <= 0) {
        ctx->OutOfOrderFencesBlocked++;
        return 0U;
    }
    XlatWriteSyncReg(ctx, nIdx, fenceId, uniqueSync, syncIova);
    XlatNudgeIrq(ctx);
    return 1U;
}

static NTSTATUS XlatSendC2Buf(
    XLAT_CTX *ctx,
    u32 c2SessId,
    u32 bufType,
    u32 port,
    u32 index,
    u32 iova,
    u32 bufSize,
    u32 dataOffset,
    u32 dataSize,
    u64 ts,
    u32 extraFlags
) {
    /*
     * Per iris_hfi_gen2_packet.h:
     *   base_address MUST be 4KB aligned;
     *   addr_offset MUST be 256B aligned for bitstream buffers;
     *   buffer_size MUST be 256B aligned for decoder bitstream buffers.
     */
    u32 base4k = iova & ~0xFFFU;
    u32 sub4k  = iova & 0xFFFU;
    u32 aOff   = sub4k & ~0xFFU;
    u32 dOff   = dataOffset + (sub4k & 0xFFU);

    HFI_BUF b;
    xmemset(&b, 0, sizeof(b));
    b.type         = bufType;
    b.index        = index;
    b.base_address = (u64)base4k;
    b.addr_offset  = aOff;
    b.buffer_size  = (bufType == HFI_BUFFER_BITSTREAM && dataSize > 0U) ? ((bufSize + 255U) & ~255U) : bufSize;
    b.data_offset  = dOff;
    b.data_size    = dataSize;
    b.timestamp    = ts;
    u32 cbFlag   = (extraFlags & (HFI_BUF_HOST_FLAGS_CB_NON_SEC | HFI_BUF_HOST_FLAGS_CB_NON_SEC_PXL))
                 ? 0U
                 : XlatSelectCbFlag(ctx, bufType, iova);
    u32 pktFlags = (extraFlags & HFI_BUF_HOST_FLAG_RELEASE)
                 ? (HFI_HOST_FLAGS_INTR_REQUIRED | HFI_HOST_FLAGS_RESP_REQUIRED)
                 : HFI_HOST_FLAGS_INTR_REQUIRED;
    b.flags      = cbFlag | extraFlags;
    return XlatSendC2One(ctx, c2SessId, HFI_CMD_BUFFER, pktFlags,
                         HFI_PAYLOAD_STRUCTURE, port, &b, sizeof(b));
}

static __attribute__((noinline)) void XlatReleaseUnretIntBufs(XLAT_CTX *ctx, XLAT_SESSION *s) {
    u32 unrel = (s->IntBufQueuedMask & 0x1BEU) & ~s->IntBufReturnedMask;
    if (unrel == 0U) return;
    if ((unrel & 0x02U) && s->SentBinIova && s->SentBinSize) {
        XlatSendC2Buf(ctx, s->C2SessId, HFI_BUFFER_BIN, HFI_PORT_BITSTREAM, 0U,
                      s->SentBinIova, s->SentBinSize, 0U, 0U, 0ULL, HFI_BUF_HOST_FLAG_RELEASE);
        s->RelSentMask |= 0x02U;
    }
    if ((unrel & 0x04U) && s->SentComvIova && s->SentComvSize) {
        XlatSendC2Buf(ctx, s->C2SessId, HFI_BUFFER_COMV, HFI_PORT_BITSTREAM, 0U,
                      s->SentComvIova, s->SentComvSize, 0U, 0U, 0ULL, HFI_BUF_HOST_FLAG_RELEASE);
        s->RelSentMask |= 0x04U;
    }
    if ((unrel & 0x08U) && s->SentNcomvIova && s->SentNcomvSize) {
        XlatSendC2Buf(ctx, s->C2SessId, HFI_BUFFER_NON_COMV, HFI_PORT_BITSTREAM, 0U,
                      s->SentNcomvIova, s->SentNcomvSize, 0U, 0U, 0ULL, HFI_BUF_HOST_FLAG_RELEASE);
        s->RelSentMask |= 0x08U;
    }
    if ((unrel & 0x10U) && s->SentLineIova && s->SentLineSize) {
        XlatSendC2Buf(ctx, s->C2SessId, HFI_BUFFER_LINE, HFI_PORT_BITSTREAM, 0U,
                      s->SentLineIova, s->SentLineSize, 0U, 0U, 0ULL, HFI_BUF_HOST_FLAG_RELEASE);
        s->RelSentMask |= 0x10U;
    }
    if ((unrel & 0x20U) && s->SentPartIova && s->SentPartSize) {
        XlatSendC2Buf(ctx, s->C2SessId, HFI_BUFFER_PARTIAL_DATA, HFI_PORT_BITSTREAM, 0U,
                      s->SentPartIova, s->SentPartSize, 0U, 0U, 0ULL, HFI_BUF_HOST_FLAG_RELEASE);
        s->RelSentMask |= 0x20U;
    }
    if ((unrel & 0x80U) && s->SentArpIova && s->SentArpSize) {
        XlatSendC2Buf(ctx, s->C2SessId, HFI_BUFFER_ARP, HFI_PORT_NONE, 0U,
                      s->SentArpIova, s->SentArpSize, 0U, 0U, 0ULL,
                      HFI_BUF_HOST_FLAG_RELEASE | HFI_BUF_HOST_FLAGS_CB_NON_SEC);
        s->RelSentMask |= 0x80U;
    }
    if ((unrel & 0x100U) && s->SentVpssIova && s->SentVpssSize) {
        XlatSendC2Buf(ctx, s->C2SessId, HFI_BUFFER_VPSS, HFI_PORT_RAW, 0U,
                      s->SentVpssIova, s->SentVpssSize, 0U, 0U, 0ULL,
                      HFI_BUF_HOST_FLAG_RELEASE | HFI_BUF_HOST_FLAGS_CB_NON_SEC);
        s->RelSentMask |= 0x100U;
    }
#if XLAT_ENABLE_HEVC || XLAT_ENABLE_AV1
    if ((unrel & 0x40U) && s->PrivDpbCount > 0U && s->PrivDpbBaseIova && s->PrivDpbSlotSize) {
        u32 dpbPort = s->IsEncode ? HFI_PORT_BITSTREAM : HFI_PORT_RAW;
        for (u32 di = 0U; di < s->PrivDpbCount && di < MAX_DPB; di++) {
            XlatSendC2Buf(ctx, s->C2SessId, HFI_BUFFER_DPB, dpbPort,
                          di, s->PrivDpbBaseIova + di * s->PrivDpbSlotSize, s->PrivDpbSlotSize,
                          0U, 0U, 0ULL, HFI_BUF_HOST_FLAGS_CB_NON_SEC_PXL | HFI_BUF_HOST_FLAG_RELEASE);
        }
        s->RelSentMask |= 0x40U;
    }
#endif
}

static __attribute__((noinline)) void XlatSendProp(XLAT_CTX *ctx, u32 sessId, u32 propOff, u32 payloadInfo, u32 port, u32 val) {
    XlatSendC2One(ctx, sessId, 0x03000100U | propOff, HFI_HOST_FLAGS_NONE, payloadInfo, port, &val, 4U);
}

static __attribute__((noinline)) void XlatSendSub(XLAT_CTX *ctx, u32 sessId, u32 port, const u32 *arr, u32 sz) {
    XlatSendC2One(ctx, sessId, HFI_CMD_SUBSCRIBE_MODE,
                  HFI_HOST_FLAGS_INTR_REQUIRED | HFI_HOST_FLAGS_RESP_REQUIRED,
                  HFI_PAYLOAD_U32_ARRAY, port, arr, sz);
}

static __attribute__((noinline)) void XlatSendPscSub(XLAT_CTX *ctx, const XLAT_SESSION *s, u32 port) {
    const u32 *ptr = kPscAvc;
    u32 sz = sizeof(kPscAvc);
    if (s->Codec == HFI_CODEC_DECODE_VP9) { ptr = kPscVp9; sz = sizeof(kPscVp9); }
#if XLAT_ENABLE_HEVC
    else if (s->Codec == HFI_CODEC_DECODE_HEVC) { ptr = kPscHevc; sz = sizeof(kPscHevc); }
#endif
#if XLAT_ENABLE_AV1
    else if (s->Codec == HFI_CODEC_DECODE_AV1) { ptr = kPscAv1; sz = sizeof(kPscAv1); }
#endif
    XlatSendSub(ctx, s->C2SessId, port, ptr, sz);
}

static __attribute__((noinline)) void XlatSendZeroBuf(XLAT_CTX *ctx, u32 sessId, u32 bufType, u32 port, u32 idx, u32 iova, u32 sz) {
    if (iova && sz) {
        XlatSendC2Buf(ctx, sessId, bufType, port, idx, iova, sz, 0U, 0U, 0ULL, 0U);
    }
}

static __attribute__((noinline)) void XlatSendRawBuf(XLAT_CTX *ctx, XLAT_SESSION *s, u32 idx) {
    if (idx < s->DpbCount && s->DpbIova[idx] && s->DpbSize) {
        u32 cb = s->DpbCbFlag[idx];
        /* v135: Match Linux msm_vidc_driver.c:2220-2229 + hfi_packet.c:326-327 + Iris35 vDec_QBuf (0x63448/0x63c4a):
         * Re-queuing a RAW buffer previously returned with HFI_BUF_FW_FLAG_READONLY (0x10) MUST carry
         * HFI_BUF_HOST_FLAG_READONLY (0x10) so VPU35 returns the existing activePool handle in-place via
         * VBUF_ReleaseByPtrEx instead of diverting it to the secondary pool (which stalled zero-reorder VP9 seq=17!). */
        u32 rawBit = (idx < 32U) ? (1U << idx) : 0U;
        if (rawBit && (s->RawReadOnlyMask & rawBit) != 0U) {
            cb |= HFI_BUF_HOST_FLAG_READONLY;
            s->RawReadOnlyMask &= ~rawBit;
        }
        XlatSendC2Buf(ctx, s->C2SessId, HFI_BUFFER_RAW, HFI_PORT_RAW,
                      idx, s->DpbIova[idx], s->DpbSize, 0U, 0U, 0ULL, cb);
    }
}

static __attribute__((noinline)) void XlatSendOpbRawBuf(XLAT_CTX *ctx, XLAT_SESSION *s, u32 slot, u32 opbIova, u32 opbSize) {
    if (opbIova && opbSize) {
        u32 idx = slot & 31U;
        u32 cb  = XlatSelectCbFlag(ctx, HFI_BUFFER_RAW, opbIova);
        s->LastOpbIova[idx] = opbIova;
        s->LastOpbSize[idx] = opbSize;
        XlatSendC2Buf(ctx, s->C2SessId, HFI_BUFFER_RAW, HFI_PORT_RAW,
                      idx, opbIova, opbSize, 0U, 0U, 0ULL, cb);
    }
}

static __attribute__((noinline)) u32 XlatQueueNewOpbDpbs(XLAT_CTX *ctx, XLAT_SESSION *s) {
    u32 queued = 0U;
    if (!s || !s->OpbSplitActive || s->PrivDpbActive || !s->DpbSize) return 0U;
    for (u32 i = 0U; i < s->DpbCount && i < MAX_DPB; i++) {
        u32 iova = s->DpbIova[i];
        if (iova && iova != s->OpbDpbSentIova[i]) {
            u32 cb = s->DpbCbFlag[i] ? s->DpbCbFlag[i] : XlatSelectCbFlag(ctx, HFI_BUFFER_DPB, iova);
            XlatSendC2Buf(ctx, s->C2SessId, HFI_BUFFER_DPB, HFI_PORT_RAW,
                          i, iova, s->DpbSize, 0U, 0U, 0ULL, cb);
            s->OpbDpbSentIova[i] = iova;
            s->IntBufQueuedMask |= 0x40U;
            queued++;
        }
    }
    return queued;
}

static __attribute__((noinline)) void XlatSendPortCmd(XLAT_CTX *ctx, u32 sessId, u32 cmd, u32 port) {
    XlatSendC2One(ctx, sessId, cmd, HFI_HOST_FLAGS_INTR_REQUIRED | HFI_HOST_FLAGS_RESP_REQUIRED,
                  HFI_PAYLOAD_NONE, port, NULL, 0U);
}

static __attribute__((noinline)) void XlatSendResumeDrc(XLAT_CTX *ctx, u32 sessId, u32 port) {
    u32 drc = HFI_CMD_SETTINGS_CHANGE;
    XlatSendC2One(ctx, sessId, HFI_CMD_RESUME, HFI_HOST_FLAGS_INTR_REQUIRED | HFI_HOST_FLAGS_RESP_REQUIRED,
                  HFI_PAYLOAD_U32, port, &drc, 4U);
}

static __attribute__((noinline)) void XlatMaybeDeferredClose(XLAT_CTX *ctx, XLAT_SESSION *s, u32 *pNeedBell) {
    if (s->CloseDeferred && !XlatHasPendingDecodeFence(s)) {
        XlatBeginSessionClose(ctx, s);
        *pNeedBell = 1U;
    }
}

typedef struct {
    u32 vals[9]; /* 0:res, 1:bd, 2:minOut, 3:prof, 4:lvl, 5:cf, 6:poc, 7:colInfo, 8:comvCnt */
    u32 crop[2];
} XLAT_PORT_CFG;

static const u8 kCfgPropOff[9] = {
    0x03U, 0x0FU, 0x24U, 0x07U, 0x08U, 0x20U, 0x28U, 0x55U, 0x93U
};
static const u8 kCfgPropFmt[9] = {
    HFI_PAYLOAD_U32, HFI_PAYLOAD_U32, HFI_PAYLOAD_U32,
    HFI_PAYLOAD_U32_ENUM, HFI_PAYLOAD_U32_ENUM,
    HFI_PAYLOAD_U32, HFI_PAYLOAD_U32, HFI_PAYLOAD_32_PACKED, HFI_PAYLOAD_U32
};

/* Emit common + codec-specific BITSTREAM/RAW port properties (shared between TX_START and IPSC) */
static __attribute__((noinline)) void XlatSendPortCfg(XLAT_CTX *ctx, const XLAT_SESSION *s, u32 port, const XLAT_PORT_CFG *c) {
    u32 sid = s->C2SessId;
    u32 cnt = 5U;
    if (s->Codec == HFI_CODEC_DECODE_AVC) {
        cnt = (port == HFI_PORT_BITSTREAM) ? 9U : 8U;
    }
    XlatSendC2One(ctx, sid, HFI_PROP_CROP_OFFSETS, HFI_HOST_FLAGS_NONE, HFI_PAYLOAD_64_PACKED, port, c->crop, 8U);
    for (u32 i = 0; i < cnt; i++) {
        XlatSendProp(ctx, sid, (u32)kCfgPropOff[i], (u32)kCfgPropFmt[i], port, c->vals[i]);
    }
#if XLAT_ENABLE_HEVC || XLAT_ENABLE_AV1
    if (s->Codec == HFI_CODEC_DECODE_HEVC || s->Codec == HFI_CODEC_DECODE_AV1) {
        u32 defTier = (s->Codec == HFI_CODEC_DECODE_AV1) ? 1U : 0U;
        u32 tier = (port == HFI_PORT_RAW) ? s->PscTier : defTier;
        XlatSendProp(ctx, sid, HFI_PROP_TIER & 0xFFU,              HFI_PAYLOAD_U32_ENUM,  port, tier);
        XlatSendProp(ctx, sid, HFI_PROP_SIGNAL_COLOR_INFO & 0xFFU, HFI_PAYLOAD_32_PACKED, port, c->vals[7]);
        if (port == HFI_PORT_BITSTREAM && c->vals[8] > 0U) {
            XlatSendProp(ctx, sid, HFI_PROP_COMV_BUFFER_COUNT & 0xFFU, HFI_PAYLOAD_U32, port, c->vals[8]);
        }
#if XLAT_ENABLE_HEVC
        if (s->Codec == HFI_CODEC_DECODE_HEVC && port == HFI_PORT_RAW) {
            XlatSendProp(ctx, sid, HFI_PROP_MAX_NUM_REORDER_FRAMES & 0xFFU, HFI_PAYLOAD_U32, port, s->PscMaxReorder);
        }
#endif
#if XLAT_ENABLE_AV1
        if (s->Codec == HFI_CODEC_DECODE_AV1) {
            if (port == HFI_PORT_BITSTREAM) {
                /* CRITICAL SM8750 Iris35 AV1 fix (msm_vidc_buffer_iris35.c:228 & iris_hfi_gen2.c:1018):
                 * Explicitly disable DRAP (0) so FW uses HFI_BUFFER_PERSIST_AV1D(0,0,0) = 0x1EE000
                 * instead of 188.7 MiB (197,937,152 B -> vDec_Start error 1009)! */
                XlatSendProp(ctx, sid, HFI_PROP_AV1_DRAP_CONFIG & 0xFFU, HFI_PAYLOAD_U32, HFI_PORT_BITSTREAM, 0U);
            }
            XlatSendProp(ctx, sid, HFI_PROP_AV1_FILM_GRAIN_PRESENT & 0xFFU, HFI_PAYLOAD_U32_ENUM, port, s->PscFilmGrain);
            XlatSendProp(ctx, sid, HFI_PROP_AV1_SUPER_BLOCK_EN & 0xFFU,     HFI_PAYLOAD_U32_ENUM, port, s->PscSuperBlock);
        }
#endif
    }
#endif
}

/* ============================================================================
 * ITU-T H.264 Annex-B SPS (NAL 7) + PPS (NAL 8) Bitwriter from DXVA_PicParams_H264
 * v131 D4B: Streaming zero-overflow EPB writer (32 B stack), real slice pps_id,
 * optional DXVA_Qmatrix_H264 (6x16 + 2x64 zig-zag scaling lists), and live re-emit hash.
 * ============================================================================ */
typedef struct {
    u8  *out;
    u32  maxOut;
    u32  pos;
    u32  bitPos;
    u8   curByte;
    u8   zeros;
    u8   overflow;
} BS_WR;

static void bs_begin_annexb(BS_WR *w, u8 *out, u32 maxOut, u8 nalHdr) {
    w->out      = out;
    w->maxOut   = maxOut;
    w->pos      = 0U;
    w->bitPos   = 0U;
    w->curByte  = 0U;
    w->zeros    = 0U;
    w->overflow = 0U;
    if (maxOut < 6U) {
        w->overflow = 1U;
        return;
    }
    out[0] = 0x00U;
    out[1] = 0x00U;
    out[2] = 0x00U;
    out[3] = 0x01U;
    out[4] = nalHdr;
    w->pos = 5U;
}

static void bs_put_byte_epb(BS_WR *w, u8 b) {
    if (w->overflow) return;
    if (w->zeros == 2U && b <= 3U) {
        if (w->pos >= w->maxOut) { w->overflow = 1U; return; }
        w->out[w->pos++] = 0x03U;
        w->zeros = 0U;
    }
    if (w->pos >= w->maxOut) { w->overflow = 1U; return; }
    w->out[w->pos++] = b;
    w->zeros = (b == 0U) ? (u8)(w->zeros + 1U) : 0U;
}

static void bs_put_bits(BS_WR *w, u32 val, u32 nbits) {
    while (nbits > 0U && !w->overflow) {
        nbits--;
        u32 b = (val >> nbits) & 1U;
        u32 shift = 7U - (w->bitPos & 7U);
        w->curByte |= (u8)(b << shift);
        w->bitPos++;
        if ((w->bitPos & 7U) == 0U) {
            bs_put_byte_epb(w, w->curByte);
            w->curByte = 0U;
        }
    }
}

static void bs_put_ue(BS_WR *w, u32 v) {
    u32 code = v + 1U;
    u32 bits = 0U;
    for (u32 t = code; t > 0U; t >>= 1) bits++;
    if (bits > 1U) bs_put_bits(w, 0U, bits - 1U);
    bs_put_bits(w, code, bits);
}

static __attribute__((noinline)) void bs_put_se(BS_WR *w, s32 v) {
    u32 mapped = (v <= 0) ? (u32)(-2 * v) : (u32)(2 * v - 1);
    bs_put_ue(w, mapped);
}

static void bs_finish_rbsp(BS_WR *w) {
    bs_put_bits(w, 1U, 1U);
    u32 rem = (8U - (w->bitPos & 7U)) & 7U;
    if (rem > 0U) bs_put_bits(w, 0U, rem);
}

/* ITU-T H.264 Table 8-13 & 8-14 zig-zag scan tables (DXVA_Qmatrix_H264 stores raster order) */
static const u8 kH264ZigZag4x4[16] = {
    0, 1, 4, 8, 5, 2, 3, 6, 9, 12, 13, 10, 7, 11, 14, 15
};
static const u8 kH264ZigZag8x8[64] = {
     0,  1,  8, 16,  9,  2,  3, 10, 17, 24, 32, 25, 18, 11,  4,  5,
    12, 19, 26, 33, 40, 48, 41, 34, 27, 20, 13,  6,  7, 14, 21, 28,
    35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51,
    58, 59, 52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63
};

static u32 XlatH264QmIsCustom(const u8 *qm, u32 transform8x8) {
    if (!qm) return 0U;
    u32 nCheck = transform8x8 ? 224U : 96U;
    u32 hasNon16 = 0U;
    for (u32 i = 0U; i < nCheck; i++) {
        u8 v = qm[i];
        if (v == 0U) return 0U; /* Uninitialized / zeroed QMatrix -> do not emit */
        if (v != 16U) hasNon16 = 1U;
    }
    return hasNon16;
}

static __attribute__((noinline)) void XlatH264PutScalingList(BS_WR *w, const u8 *rasterList, const u8 *scan, u32 n) {
    s32 lastScale = 8;
    for (u32 j = 0U; j < n; j++) {
        s32 target = (s32)rasterList[scan[j]];
        if (target < 1) target = 16;
        s32 delta = target - lastScale;
        if (delta > 127) delta -= 256;
        else if (delta < -128) delta += 256;
        bs_put_se(w, delta);
        lastScale = target;
    }
}

/* Parse real pic_parameter_set_id from first VCL slice NAL (type 1 or 5) in Annex-B bitstream */
static __attribute__((noinline)) u32 XlatH264ExtractSlicePpsId(const u8 *buf, u32 len) {
    if (!buf || len < 5U) return 0U;
    u32 scanLim = (len > 2048U) ? 2048U : len;
    u32 i = 0U;
    while (i + 4U < scanLim) {
        u32 scLen = 0U;
        if (buf[i] == 0U && buf[i + 1U] == 0U) {
            if (buf[i + 2U] == 1U) {
                scLen = 3U;
            } else if (i + 4U < scanLim && buf[i + 2U] == 0U && buf[i + 3U] == 1U) {
                scLen = 4U;
            }
        }
        if (scLen == 0U) { i++; continue; }
        u32 nalOff = i + scLen;
        if (nalOff + 1U >= len) break;
        u32 nalType = (u32)(buf[nalOff] & 0x1FU);
        if (nalType == 1U || nalType == 5U) {
            /* Unescape first 16 RBSP bytes after NAL header */
            u8 rbsp[16];
            u32 rLen = 0U, zeros = 0U;
            for (u32 p = nalOff + 1U; p < len && rLen < 16U; p++) {
                u8 b = buf[p];
                if (zeros == 2U && b == 3U) { zeros = 0U; continue; }
                rbsp[rLen++] = b;
                zeros = (b == 0U) ? (zeros + 1U) : 0U;
            }
            u32 bp = 0U, totalBits = rLen * 8U, eof = 0U;
            /* Read 3 Exp-Golomb ue(v): first_mb_in_slice, slice_type, pic_parameter_set_id */
            u32 vals[3] = { 0U, 0U, 0U };
            for (u32 k = 0U; k < 3U && !eof; k++) {
                u32 z = 0U;
                while (bp < totalBits && z < 16U) {
                    u32 bit = ((u32)rbsp[bp >> 3] >> (7U - (bp & 7U))) & 1U;
                    bp++;
                    if (bit) break;
                    z++;
                }
                if (z >= 16U || bp + z > totalBits) { eof = 1U; break; }
                u32 suf = 0U;
                for (u32 b = 0U; b < z; b++) {
                    u32 bit = ((u32)rbsp[bp >> 3] >> (7U - (bp & 7U))) & 1U;
                    bp++;
                    suf = (suf << 1) | bit;
                }
                vals[k] = ((1U << z) - 1U) + suf;
            }
            if (!eof && vals[2] <= 255U) return vals[2];
            return 0U;
        }
        i = nalOff + 1U;
    }
    return 0U;
}

static inline u32 xlat_fnv1a_u32(u32 h, u32 v) {
    h ^= (v & 0xFFU);         h *= 16777619U;
    h ^= ((v >> 8) & 0xFFU);  h *= 16777619U;
    h ^= ((v >> 16) & 0xFFU); h *= 16777619U;
    h ^= ((v >> 24) & 0xFFU); h *= 16777619U;
    return h;
}

static __attribute__((noinline)) u32 XlatHashH264Cfg(const DXVA_H264_PP *pp, const u8 *qm, u32 hasQm,
                                                     u32 ppsId, u32 dispW, u32 dispH) {
    u32 h = 2166136261U;
    h = xlat_fnv1a_u32(h, ((u32)pp->wFrameWidthInMbsMinus1 << 16) | (u32)pp->wFrameHeightInMbsMinus1);
    h = xlat_fnv1a_u32(h, (dispW << 16) | (dispH & 0xFFFFU));
    /* v132 D4B: Mask wBitFields strictly to SPS/PPS fields read by XlatSynthH264SpsPps:
     * bit 1 (mbaff), bits 4..5 (chromaIdc), bit 7 (constrIntra), bit 8 (weightedPred),
     * bits 9..10 (weightedBi), bit 12 (frameMbsOnly), bit 13 (transform8x8) -> 0x37B2U.
     * Excludes per-frame RefPicFlag (bit 6) & IntraPicFlag (bit 15) so I/P/B frames
     * NEVER trigger spurious mid-stream CODEC_CONFIG re-emissions! */
    h = xlat_fnv1a_u32(h, ((u32)pp->num_ref_frames << 16) | ((u32)pp->wBitFields & 0x37B2U));
    h = xlat_fnv1a_u32(h, ((u32)pp->bit_depth_luma_minus8 << 8) | (u32)pp->bit_depth_chroma_minus8);
    h = xlat_fnv1a_u32(h, ((u32)(u8)pp->pic_init_qs_minus26 << 24) |
                          ((u32)(u8)pp->chroma_qp_index_offset << 16) |
                          ((u32)(u8)pp->second_chroma_qp_index_offset << 8) |
                          (u32)(u8)pp->pic_init_qp_minus26);
    h = xlat_fnv1a_u32(h, ((u32)pp->num_ref_idx_l0_active_minus1 << 8) | (u32)pp->num_ref_idx_l1_active_minus1);
    h = xlat_fnv1a_u32(h, ((u32)pp->log2_max_frame_num_minus4 << 24) |
                          ((u32)pp->pic_order_cnt_type << 16) |
                          ((u32)pp->log2_max_pic_order_cnt_lsb_minus4 << 8) |
                          (u32)pp->delta_pic_order_always_zero_flag);
    h = xlat_fnv1a_u32(h, ((u32)pp->direct_8x8_inference_flag << 24) |
                          ((u32)pp->entropy_coding_mode_flag << 16) |
                          ((u32)pp->pic_order_present_flag << 8) |
                          (u32)pp->deblocking_filter_control_present);
    h = xlat_fnv1a_u32(h, ((u32)pp->redundant_pic_cnt_present_flag << 16) | (hasQm << 8) | (ppsId & 0xFFU));
    if (hasQm && qm) {
        for (u32 i = 0U; i < 224U; i++) {
            h ^= (u32)qm[i];
            h *= 16777619U;
        }
    }
    return h;
}

static __attribute__((noinline)) u32 XlatSynthH264SpsPps(const DXVA_H264_PP *pp, const u8 *qm, u32 ppsId,
                                                         u32 dispW, u32 dispH, u8 *outBuf, u32 maxOut) {
    u32 chromaIdc     = (pp->wBitFields >> 4) & 3U;
    u32 constrIntra   = (pp->wBitFields >> 7) & 1U;
    u32 weightedPred  = (pp->wBitFields >> 8) & 1U;
    u32 weightedBi    = (pp->wBitFields >> 9) & 3U;
    u32 frameMbsOnly  = (pp->wBitFields >> 12) & 1U;
    u32 transform8x8  = (pp->wBitFields >> 13) & 1U;
    u32 mbaff         = (pp->wBitFields >> 1) & 1U;
    u32 hasQm         = (qm != NULL && XlatH264QmIsCustom(qm, transform8x8)) ? 1U : 0U;
    u32 isHigh        = (transform8x8 || hasQm || pp->bit_depth_luma_minus8 || pp->bit_depth_chroma_minus8 || chromaIdc != 1U) ? 1U : 0U;
    u32 profileIdc    = isHigh ? 100U : (pp->entropy_coding_mode_flag ? 77U : 66U);
    u32 spsId         = 0U;
    if (ppsId > 255U) ppsId = 0U;

    BS_WR w;
    bs_begin_annexb(&w, outBuf, maxOut, 0x67U);
    bs_put_bits(&w, (profileIdc << 16) | 51U, 24U); /* profile_idc(8) | constraint=0(8) | level_idc=51(8) */
    bs_put_ue(&w, spsId);
    if (isHigh) {
        bs_put_ue(&w, chromaIdc);
        bs_put_ue(&w, pp->bit_depth_luma_minus8);
        bs_put_ue(&w, pp->bit_depth_chroma_minus8);
        bs_put_bits(&w, hasQm, 2U); /* qpprime_y_zero_transform_bypass=0, seq_scaling_matrix_present_flag=hasQm */
        if (hasQm) {
            u32 nLists = transform8x8 ? 8U : 6U;
            for (u32 li = 0U; li < nLists; li++) {
                bs_put_bits(&w, 1U, 1U); /* seq_scaling_list_present_flag[li] = 1 */
                if (li < 6U) {
                    XlatH264PutScalingList(&w, qm + li * 16U, kH264ZigZag4x4, 16U);
                } else {
                    XlatH264PutScalingList(&w, qm + 96U + (li - 6U) * 64U, kH264ZigZag8x8, 64U);
                }
            }
        }
    }
    bs_put_ue(&w, pp->log2_max_frame_num_minus4 & 0xFU);
    bs_put_ue(&w, pp->pic_order_cnt_type & 3U);
    if (pp->pic_order_cnt_type == 0U) {
        bs_put_ue(&w, pp->log2_max_pic_order_cnt_lsb_minus4 & 0xFU);
    } else if (pp->pic_order_cnt_type == 1U) {
        /* delta_pic_order_always_zero(1), se(0)='1', se(0)='1', ue(0)='1' -> 4 bits */
        bs_put_bits(&w, ((pp->delta_pic_order_always_zero_flag & 1U) << 3) | 7U, 4U);
    }
    bs_put_ue(&w, pp->num_ref_frames);
    bs_put_bits(&w, 1U, 1U); /* gaps_in_frame_num_value_allowed_flag */
    bs_put_ue(&w, pp->wFrameWidthInMbsMinus1);
    u32 hMapUnits = frameMbsOnly ? (u32)pp->wFrameHeightInMbsMinus1
                                 : ((((u32)pp->wFrameHeightInMbsMinus1 + 1U) >> 1) - 1U);
    bs_put_ue(&w, hMapUnits);
    bs_put_bits(&w, frameMbsOnly, 1U);
    if (!frameMbsOnly) bs_put_bits(&w, mbaff, 1U);
    /* direct_8x8(1) + frame_cropping_flag(1) (ITU-T H.264 7.4.2.1.1 for non-mod16 e.g. 1920x1080!) */
    u32 mbW = ((u32)pp->wFrameWidthInMbsMinus1 + 1U) * 16U;
    u32 mbH = ((u32)pp->wFrameHeightInMbsMinus1 + 1U) * 16U;
    u32 cropUnitX = (chromaIdc == 1U || chromaIdc == 2U) ? 2U : 1U;
    u32 cropUnitY = ((chromaIdc == 1U) ? 2U : 1U) * (2U - frameMbsOnly);
    u32 cropRight  = (dispW > 0U && dispW < mbW) ? ((mbW - dispW) / cropUnitX) : 0U;
    u32 cropBottom = (dispH > 0U && dispH < mbH) ? ((mbH - dispH) / cropUnitY) : 0U;
    u32 cropFlag   = (cropRight > 0U || cropBottom > 0U) ? 1U : 0U;
    bs_put_bits(&w, ((pp->direct_8x8_inference_flag & 1U) << 1) | cropFlag, 2U);
    if (cropFlag) {
        bs_put_ue(&w, 0U);          /* frame_crop_left_offset */
        bs_put_ue(&w, cropRight);   /* frame_crop_right_offset */
        bs_put_ue(&w, 0U);          /* frame_crop_top_offset */
        bs_put_ue(&w, cropBottom);  /* frame_crop_bottom_offset (e.g. 1080p: (1088-1080)/2 = 4) */
    }
    /* VUI with bitstream_restriction_flag=1 so FW uses actual max_dec_frame_buffering (not L5.1 default 16+2=18!) */
    u32 maxDecBuf = pp->num_ref_frames;
    if (maxDecBuf < 1U) maxDecBuf = 1U;
    if (maxDecBuf > 16U) maxDecBuf = 16U;
    u32 maxReorder = (pp->pic_order_cnt_type == 2U) ? 0U : maxDecBuf;
    /* vui=1(1) + 8*0(8) + bs_restr=1(1) + mv_bound=1(1) + ue(0)*2(2) + ue(16)*2(18) -> 31 bits = 0x403C2211 */
    bs_put_bits(&w, 0x403C2211U, 31U);
    bs_put_ue(&w, maxReorder); /* max_num_reorder_frames */
    bs_put_ue(&w, maxDecBuf);  /* max_dec_frame_buffering */
    bs_finish_rbsp(&w);
    if (w.overflow) return 0U;
    u32 n1 = w.pos;

    bs_begin_annexb(&w, outBuf + n1, maxOut - n1, 0x68U);
    bs_put_ue(&w, ppsId);
    bs_put_ue(&w, spsId);
    bs_put_bits(&w, ((pp->entropy_coding_mode_flag & 1U) << 1) | (pp->pic_order_present_flag & 1U), 2U);
    bs_put_ue(&w, 0U); /* num_slice_groups_minus1 = 0 */
    bs_put_ue(&w, pp->num_ref_idx_l0_active_minus1 & 0x1FU);
    bs_put_ue(&w, pp->num_ref_idx_l1_active_minus1 & 0x1FU);
    bs_put_bits(&w, (weightedPred << 2) | weightedBi, 3U);
    bs_put_se(&w, pp->pic_init_qp_minus26);
    bs_put_se(&w, pp->pic_init_qs_minus26);
    bs_put_se(&w, pp->chroma_qp_index_offset);
    bs_put_bits(&w, ((pp->deblocking_filter_control_present & 1U) << 2) |
                    (constrIntra << 1) | (pp->redundant_pic_cnt_present_flag & 1U), 3U);
    if (isHigh) {
        bs_put_bits(&w, transform8x8 << 1, 2U); /* transform_8x8(1) | pic_scaling_matrix=0(1) */
        bs_put_se(&w, pp->second_chroma_qp_index_offset);
    }
    bs_finish_rbsp(&w);
    if (w.overflow) return 0U;
    return n1 + w.pos;
}

#if XLAT_ENABLE_HEVC || XLAT_ENABLE_AV1
/*
 * Lazily allocate permanent 4 MiB CPU+CB#13 staging ring (HEVC slice rewrite + AV1 OBU synthesis)
 * and, once an AV1 session is seen, a 36 MiB CB#13 Film Grain DPB pool (bKMRequired=0, 0 PTEs).
 * MUST ONLY be called at PASSIVE_LEVEL (IRQL == 0) with ctx->Lock NOT held!
 */
static __attribute__((noinline)) void XlatEnsureVcmPools(XLAT_CTX *ctx, void *pEngine) {
    if (!ctx || !pEngine) return;
    PFN_KeGetCurrentIrql irqlFn = IAT_KeGetCurrentIrql;
    if (irqlFn && irqlFn() != 0U) return;
    u8 *vtbl = *(u8 **)((u8 *)pEngine + 0x6D20U);
    if (!vtbl) return;
    PFN_VedVcmAlloc allocFn = *(PFN_VedVcmAlloc *)(vtbl + 0x38U);
    if (!allocFn) return;

    u32 expected = 0U;
    if (__atomic_compare_exchange_n(&ctx->StageState, &expected, 1U, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        xmemset(ctx->StageVcm, 0, sizeof(ctx->StageVcm));
        NTSTATUS st = allocFn(pEngine, ctx->StageVcm, STAGE_BUF_SIZE, 0x1000U, 0U, 0U, 1U);
        u32 iova = *(u32 *)(ctx->StageVcm + 0x0CU);
        u8 *va   = *(u8 **)(ctx->StageVcm + 0x10U);
        if (st == STATUS_SUCCESS && iova && va) {
            ctx->StageIova   = iova;
            ctx->StageVa     = va;
            ctx->StageSize   = STAGE_BUF_SIZE;
            ctx->StageCursor = 0U;
            dmb_ish();
            __atomic_store_n(&ctx->StageState, 2U, __ATOMIC_RELEASE);
            DxkmWppLog("C2XLAT STAGE_OK: iova=0x%x sz=0x%x", (u64)iova, (u64)STAGE_BUF_SIZE, 0, 0);
        } else {
            __atomic_store_n(&ctx->StageState, 3U, __ATOMIC_RELEASE);
            DxkmWppLog("C2XLAT STAGE_FAIL: st=0x%x iova=0x%x", (u64)st, (u64)iova, 0, 0);
        }
    }

    /* v122 GPU-1/GPU-3: Eagerly allocate 64 MiB CB_1940 FgPool for Decode internal buffers & Encode scratch (0 PTEs). */
    expected = 0U;
    if (__atomic_compare_exchange_n(&ctx->FgPoolState, &expected, 1U, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        xmemset(ctx->FgPoolVcm, 0, sizeof(ctx->FgPoolVcm));
        NTSTATUS st = allocFn(pEngine, ctx->FgPoolVcm, FG_POOL_SIZE, 0x1000U, 0U, 0U, 0U);
        u32 iova = *(u32 *)(ctx->FgPoolVcm + 0x0CU);
        if (st == STATUS_SUCCESS && iova) {
            ctx->FgPoolIova = iova;
            ctx->FgPoolSize = FG_POOL_SIZE;
            dmb_ish();
            __atomic_store_n(&ctx->FgPoolState, 2U, __ATOMIC_RELEASE);
            DxkmWppLog("C2XLAT FGPOOL_OK: iova=0x%x sz=0x%x", (u64)iova, (u64)FG_POOL_SIZE, 0, 0);
        } else {
            __atomic_store_n(&ctx->FgPoolState, 3U, __ATOMIC_RELEASE);
            DxkmWppLog("C2XLAT FGPOOL_FAIL: st=0x%x", (u64)st, 0, 0, 0);
        }
    }

    /* v136: Eagerly allocate 96 MiB (fallback 64 MiB) native CB_1947 (MSM_VIDC_NON_SECURE_PIXEL) PixDpbPool
     * via VedVcmReserve(vtbl+0x50, pxlDomType) + MmAllocatePagesForMdlEx(WC) + VedVcmMapMemory(vtbl+0x60).
     * Eliminates HEVC/H.264/AV1 Unified-DPB tight-slot reuse deadlocks (0x141 watchdog) with 0 kernel PTEs! */
    expected = 0U;
    if (__atomic_compare_exchange_n(&ctx->PixPoolState, &expected, 1U, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        PFN_VedVcmFree              freeFn       = *(PFN_VedVcmFree *)(vtbl + 0x48U);
        PFN_VedVcmReserve           reserveFn    = *(PFN_VedVcmReserve *)(vtbl + 0x50U);
        PFN_VedVcmMapMemory         mapFn        = *(PFN_VedVcmMapMemory *)(vtbl + 0x60U);
        PFN_MmAllocatePagesForMdlEx allocPagesFn = IAT_MmAllocatePagesForMdlEx;
        const u8 *domList = *(const u8 * const *)((const u8 *)pEngine + 0xB8U);
        u32 ok = 0U, lastSt = STATUS_UNSUCCESSFUL, lastCb = 0xFFU, pxlDomType = 0U;
        if (reserveFn && mapFn && allocPagesFn && domList && *(const u32 *)domList >= 2U) {
            u32 dom0Type = *(const u32 *)(domList + 0x10U + 0x04U);
            pxlDomType   = *(const u32 *)(domList + 0x10U + 0x48U + 0x04U);
            if (pxlDomType != dom0Type) {
                static const u32 kTrySz[2] = { PIX_POOL_SIZE_HI, PIX_POOL_SIZE_LO };
                for (u32 ti = 0U; ti < 2U; ti++) {
                    u32 trySz = kTrySz[ti];
                    xmemset(ctx->PixPoolVcm, 0, sizeof(ctx->PixPoolVcm));
                    void *pVcm = (void *)ctx->PixPoolVcm;
                    NTSTATUS st = reserveFn(pEngine, trySz, 2U, NULL, &pVcm, 0U, 0U, 1U, pxlDomType);
                    u32 iova  = *(const u32 *)(ctx->PixPoolVcm + 0x0CU);
                    u32 cbIdx = *(const u32 *)(ctx->PixPoolVcm + 0x5CU);
                    lastSt = st;
                    lastCb = cbIdx;
                    if (st != STATUS_SUCCESS || !iova || cbIdx != 1U) {
                        if (st == STATUS_SUCCESS && freeFn) freeFn(pEngine, ctx->PixPoolVcm);
                        continue;
                    }
                    void *pMdl = allocPagesFn(0ULL, ~0ULL, 0ULL, (u64)trySz, 2U, 4U);
                    if (!pMdl) {
                        lastSt = 0xC000009AU; /* STATUS_INSUFFICIENT_RESOURCES */
                        if (freeFn) freeFn(pEngine, ctx->PixPoolVcm);
                        continue;
                    }
                    *(void **)(ctx->PixPoolVcm + 0x28U) = pMdl;
                    *(u32 *)(ctx->PixPoolVcm + 0x30U)  |= 2U;
                    st = mapFn(pEngine, ctx->PixPoolVcm, pMdl);
                    lastSt = st;
                    if (st == STATUS_SUCCESS) {
                        ctx->PixPoolIova = iova;
                        ctx->PixPoolSize = trySz;
                        dmb_ish();
                        __atomic_store_n(&ctx->PixPoolState, 2U, __ATOMIC_RELEASE);
                        DxkmWppLog("C2XLAT PIXPOOL_OK: iova=0x%x sz=0x%x cb=%u dom=%u",
                                   (u64)iova, (u64)trySz, (u64)cbIdx, (u64)pxlDomType);
                        ok = 1U;
                        break;
                    }
                    if (freeFn) freeFn(pEngine, ctx->PixPoolVcm);
                }
            }
        }
        if (!ok) {
            __atomic_store_n(&ctx->PixPoolState, 3U, __ATOMIC_RELEASE);
            DxkmWppLog("C2XLAT PIXPOOL_FAIL: st=0x%x cb=%u dom=%u", (u64)lastSt, (u64)lastCb, (u64)pxlDomType, 0ULL);
        }
    }
}

/*
 * ENTRY #3: XlatCallVcmMap — replaces blr x15 @ 0x14006d6b4 in VedMapMemRegion (PASSIVE_LEVEL)
 * Tracks (iova, size, pMdl) for on-demand bitstream CPU-VA mapping in XlatOnWrite.
 */
NTSTATUS XlatCallVcmMap(void *pEngine, void *pVcmHandle, void *pMdl) {
    if (!pEngine) return STATUS_UNSUCCESSFUL;
    u8 *vtbl = *(u8 **)((u8 *)pEngine + 0x6D20U);
    if (!vtbl) return STATUS_UNSUCCESSFUL;
    PFN_VedVcmMapMemory origMap = *(PFN_VedVcmMapMemory *)(vtbl + 0x60U);
    NTSTATUS st = origMap(pEngine, pVcmHandle, pMdl);
    if (st == STATUS_SUCCESS && pVcmHandle && pMdl && !(gXlatSlot.Flags & 1U)) {
        XLAT_CTX *ctx = XlatGetCtx();
        if (ctx) {
            u32 iova  = *(const u32 *)((const u8 *)pVcmHandle + 0x0CU);
            u32 size  = *(const u32 *)((const u8 *)pVcmHandle + 0x04U);
            u32 cbIdx = *(const u32 *)((const u8 *)pVcmHandle + 0x5CU);
            if (iova && size) {
                PFN_KeAcquireSpinLockRaiseToDpc acqFn = IAT_KeAcquireSpinLockRaiseToDpc;
                PFN_KeReleaseSpinLock           relFn = IAT_KeReleaseSpinLock;
                u8 oldIrql = acqFn ? acqFn(&ctx->Lock) : 0U;
                u32 evictedIova = 0U, evCnt = 0U;
                u32 freeSlot = MAX_MDL_ENTRIES;
                for (u32 i = 0U; i < MAX_MDL_ENTRIES; i++) {
                    if (ctx->MdlMap[i].Iova == iova && ctx->MdlMap[i].CbIdx == cbIdx) {
                        freeSlot = i;
                        break;
                    }
                    if (ctx->MdlMap[i].Iova == 0U && freeSlot == MAX_MDL_ENTRIES) {
                        freeSlot = i;
                    }
                }
                if (freeSlot == MAX_MDL_ENTRIES) {
                    /* v119 VM-P1-3: Table full -> LRU-evict oldest entry not pinned by an active session */
                    u32 bestAny = 0U, bestIdle = MAX_MDL_ENTRIES;
                    u32 oldestAny = ctx->MdlMap[0].LastUsed;
                    u32 oldestIdle = 0U;
                    for (u32 i = 0U; i < MAX_MDL_ENTRIES; i++) {
                        u32 candIo = ctx->MdlMap[i].Iova;
                        u32 candTs = ctx->MdlMap[i].LastUsed;
                        if ((s32)(candTs - oldestAny) < 0) {
                            oldestAny = candTs;
                            bestAny = i;
                        }
                        u32 pinned = 0U;
                        for (u32 si = 0U; si < MAX_SESSIONS; si++) {
                            const XLAT_SESSION *sc = &ctx->Sess[si];
                            if (!sc->InUse) continue;
                            if (candIo == sc->SentPersIova || candIo == sc->SentBinIova ||
                                candIo == sc->SentComvIova || candIo == sc->SentLineIova) {
                                pinned = 1U;
                                break;
                            }
                        }
                        if (!pinned && (bestIdle == MAX_MDL_ENTRIES || (s32)(candTs - oldestIdle) < 0)) {
                            oldestIdle = candTs;
                            bestIdle = i;
                        }
                    }
                    freeSlot = (bestIdle < MAX_MDL_ENTRIES) ? bestIdle : bestAny;
                    evictedIova = ctx->MdlMap[freeSlot].Iova;
                    evCnt = ++ctx->MdlEvictions;
                }
                ctx->MdlMap[freeSlot].Iova     = iova;
                ctx->MdlMap[freeSlot].Size     = size;
                ctx->MdlMap[freeSlot].CbIdx    = cbIdx;
                ctx->MdlMap[freeSlot].LastUsed = ++ctx->MdlClock;
                ctx->MdlMap[freeSlot].Mdl      = pMdl;
                if (freeSlot + 1U > ctx->MdlMapHigh) {
                    ctx->MdlMapHigh = freeSlot + 1U;
                }
                if (relFn) relFn(&ctx->Lock, oldIrql);
                if (evCnt) {
                    DxkmWppLog("C2XLAT MDL_EVICT: ev=%u old=0x%x new=0x%x",
                               (u64)evCnt, (u64)evictedIova, (u64)iova, 0ULL);
                }
            }
            XlatEnsureVcmPools(ctx, pEngine);
        }
    }
    return st;
}

/*
 * ENTRY #4: XlatCallVcmUnmap — replaces blr x15 @ 0x14006e08c in VedUnmapMemRegion (PASSIVE_LEVEL)
 * Removes iova from MdlMap BEFORE VedVcmUnMapMemory runs so XlatOnWrite never sees stale pMdl.
 */
NTSTATUS XlatCallVcmUnmap(void *pEngine, void *pVcmHandle) {
    if (!pEngine) return STATUS_UNSUCCESSFUL;
    if (pVcmHandle && !(gXlatSlot.Flags & 1U)) {
        XLAT_CTX *ctx = (XLAT_CTX *)gXlatSlot.Ctx;
        if (ctx) {
            u32 iova  = *(const u32 *)((const u8 *)pVcmHandle + 0x0CU);
            u32 cbIdx = *(const u32 *)((const u8 *)pVcmHandle + 0x5CU);
            if (iova) {
                PFN_KeAcquireSpinLockRaiseToDpc acqFn = IAT_KeAcquireSpinLockRaiseToDpc;
                PFN_KeReleaseSpinLock           relFn = IAT_KeReleaseSpinLock;
                u8 oldIrql = acqFn ? acqFn(&ctx->Lock) : 0U;
                u32 raceFound = 0U, raceSt = 0U, raceQm = 0U, raceRm = 0U;
                u32 lim = ctx->MdlMapHigh;
                if (lim > MAX_MDL_ENTRIES) lim = MAX_MDL_ENTRIES;
                for (u32 i = 0U; i < lim; i++) {
                    if (ctx->MdlMap[i].Iova == iova && ctx->MdlMap[i].CbIdx == cbIdx) {
                        ctx->MdlMap[i].Iova  = 0U;
                        ctx->MdlMap[i].Size  = 0U;
                        ctx->MdlMap[i].CbIdx = 0U;
                        ctx->MdlMap[i].Mdl   = NULL;
                    }
                }
                while (ctx->MdlMapHigh > 0U && ctx->MdlMap[ctx->MdlMapHigh - 1U].Iova == 0U) {
                    ctx->MdlMapHigh--;
                }
                for (u32 si = 0U; si < MAX_SESSIONS; si++) {
                    const XLAT_SESSION *sc = &ctx->Sess[si];
                    if (!sc->InUse || sc->IntBufQueuedMask == 0U) continue;
                    if (iova == sc->SentPersIova || iova == sc->SentBinIova ||
                        iova == sc->SentComvIova || iova == sc->SentLineIova) {
                        raceFound = 1U;
                        raceSt = sc->State;
                        raceQm = sc->IntBufQueuedMask;
                        raceRm = sc->IntBufReturnedMask;
                        break;
                    }
                }
                if (relFn) relFn(&ctx->Lock, oldIrql);
                if (raceFound) {
                    DxkmWppLog("C2XLAT UNMAP_RACE: iova=0x%x st=%u qm=0x%x rm=0x%x",
                               (u64)iova, (u64)raceSt, (u64)raceQm, (u64)raceRm);
                }
            }
        }
    }
    u8 *vtbl = *(u8 **)((u8 *)pEngine + 0x6D20U);
    if (!vtbl) return STATUS_UNSUCCESSFUL;
    PFN_VedVcmUnMapMemory origUnmap = *(PFN_VedVcmUnMapMemory *)(vtbl + 0x68U);
    return origUnmap(pEngine, pVcmHandle);
}

/* Map input bitstream IOVA -> Kernel CPU VA on demand (caller holds ctx->Lock; <= DISPATCH_LEVEL safe) */
static __attribute__((noinline)) const u8 *XlatMapInputVa(XLAT_CTX *ctx, u32 inputIova, u32 dataOff, u32 filledLen) {
    if (!ctx || !inputIova || !filledLen) return NULL;
    u32 lim = ctx->MdlMapHigh;
    if (lim > MAX_MDL_ENTRIES) lim = MAX_MDL_ENTRIES;
    /* Check MRU slot first for O(1) hit on sequential frames */
    u32 last = ctx->MdlLastHit;
    for (u32 pass = 0U; pass < 2U; pass++) {
        u32 start = (pass == 0U) ? last : 0U;
        u32 end   = (pass == 0U) ? ((last < lim) ? (last + 1U) : 0U) : lim;
        for (u32 i = start; i < end; i++) {
            if (pass == 1U && i == last) continue;
            XLAT_MDL_ENTRY *e = &ctx->MdlMap[i];
            if (!e->Iova || !e->Mdl || e->CbIdx != 0U) continue;
            if (inputIova < e->Iova) continue;
            u64 rel = (u64)(inputIova - e->Iova) + (u64)dataOff;
            if (rel + (u64)filledLen > (u64)e->Size) continue;
            ctx->MdlLastHit = i;
            e->LastUsed = ++ctx->MdlClock;
            u8 *mdl = (u8 *)e->Mdl;
            u16 mflags = *(const u16 *)(mdl + 0x0AU);
            u8 *sysVa = (mflags & 0x0005U) ? *(u8 **)(mdl + 0x18U) : NULL;
            if (!sysVa) {
                PFN_MmMapLockedPagesSpecifyCache mapFn = IAT_MmMapLockedPagesSpecifyCache;
                if (!mapFn) return NULL;
                /* [FIX-INPUT-CACHE]: DXVA bitstream MDLs are Write-Combined; try MmWriteCombined (2) first
                 * to prevent stale L2 cache reads when user-mode reuses an IOVA across frames, falling back to MmCached (1). */
                sysVa = (u8 *)mapFn(e->Mdl, 0U, 2U, NULL, 0U, 0x40000010U);
                if (!sysVa) {
                    sysVa = (u8 *)mapFn(e->Mdl, 0U, 1U, NULL, 0U, 0x40000010U);
                }
            }
            return sysVa ? (sysVa + (u32)rel) : NULL;
        }
    }
    return NULL;
}

/* v119 VM-P1-4: Track in-flight CB#13 staging ranges so ring wrap NEVER overwrites active DMA */
static void XlatStageResetInFlight(XLAT_CTX *ctx) {
    if (!ctx) return;
    xmemset(ctx->StageInFlight, 0, sizeof(ctx->StageInFlight));
    ctx->StageCursor = 0U;
}

static void XlatStageReleaseByIova(XLAT_CTX *ctx, u32 iova) {
    if (!ctx || !ctx->StageIova || !ctx->StageSize) return;
    if (iova < ctx->StageIova || iova >= ctx->StageIova + ctx->StageSize) return;
    u32 rel = iova - ctx->StageIova;
    for (u32 i = 0U; i < MAX_STAGE_INFLIGHT; i++) {
        if (ctx->StageInFlight[i].InUse && ctx->StageInFlight[i].Offset == rel) {
            ctx->StageInFlight[i].InUse = 0U;
            return;
        }
    }
    /* v125 defense-in-depth: match interior IOVA if exact offset didn't match */
    for (u32 i = 0U; i < MAX_STAGE_INFLIGHT; i++) {
        XLAT_STAGE_INFLIGHT *e = &ctx->StageInFlight[i];
        if (e->InUse && rel >= e->Offset && rel < e->Offset + e->Size) {
            e->InUse = 0U;
            return;
        }
    }
}

static void XlatStageReleaseBySess(XLAT_CTX *ctx, u32 c2SessId) {
    if (!ctx || !c2SessId) return;
    for (u32 i = 0U; i < MAX_STAGE_INFLIGHT; i++) {
        if (ctx->StageInFlight[i].InUse && ctx->StageInFlight[i].C2SessId == c2SessId) {
            ctx->StageInFlight[i].InUse = 0U;
        }
    }
}

/* Reserve a 256B-aligned non-overlapping slot inside the 8 MiB permanent staging ring (caller holds ctx->Lock) */
static __attribute__((noinline)) u32 XlatStageAlloc(XLAT_CTX *ctx, u32 c2SessId, u32 needBytes, u8 **outVa, u32 *outIova) {
    if (!ctx || __atomic_load_n(&ctx->StageState, __ATOMIC_ACQUIRE) != 2U) return 0U;
    if (!ctx->StageVa || !ctx->StageIova || needBytes == 0U) return 0U;
    u32 aligned = XlatAlignUp(needBytes, 256U);
    if (aligned == 0U || aligned > ctx->StageSize) return 0U;

    u32 freeIdx = MAX_STAGE_INFLIGHT;
    for (u32 i = 0U; i < MAX_STAGE_INFLIGHT; i++) {
        if (!ctx->StageInFlight[i].InUse) {
            freeIdx = i;
            break;
        }
    }
    if (freeIdx == MAX_STAGE_INFLIGHT) {
        ctx->StageBusyDrops++;
        return 0U;
    }

    u32 off = ctx->StageCursor;
    u32 wrapped = 0U;
    if (off + aligned > ctx->StageSize) {
        off = 0U;
        wrapped = 1U;
    }
    for (u32 tries = 0U; tries <= MAX_STAGE_INFLIGHT; tries++) {
        u32 conflict = 0U;
        u32 nextOff = off;
        for (u32 i = 0U; i < MAX_STAGE_INFLIGHT; i++) {
            const XLAT_STAGE_INFLIGHT *e = &ctx->StageInFlight[i];
            if (!e->InUse) continue;
            if (off < (e->Offset + e->Size) && (off + aligned) > e->Offset) {
                u32 cand = XlatAlignUp(e->Offset + e->Size, 256U);
                if (cand > nextOff) nextOff = cand;
                conflict = 1U;
            }
        }
        if (!conflict) {
            ctx->StageInFlight[freeIdx].Offset   = off;
            ctx->StageInFlight[freeIdx].Size     = aligned;
            ctx->StageInFlight[freeIdx].C2SessId = c2SessId;
            ctx->StageInFlight[freeIdx].InUse    = 1U;
            ctx->StageCursor = off + aligned;
            if (ctx->StageCursor >= ctx->StageSize) ctx->StageCursor = 0U;
            *outVa   = ctx->StageVa + off;
            *outIova = ctx->StageIova + off;
            return 1U;
        }
        off = nextOff;
        if (off + aligned > ctx->StageSize) {
            if (wrapped) break;
            off = 0U;
            wrapped = 1U;
        }
    }
    ctx->StageBusyDrops++;
    return 0U;
}

/* v134: Multi-session 256 KiB slab allocator over the 64 MiB CB#13 (MSM_VIDC_NON_SECURE) FgPool.
 * Supplies exact Iris 3.5 COMV / NON_COMV / LINE / PERSIST internal buffers across concurrent
 * AV1 / H.264 / HEVC / VP9 Decode & Encode sessions without clobbering or leaking blocks! */
static void XlatPoolFreeBlksLocked(u64 *bits, u32 maxBlks, u32 *pStart, u32 *pCount) {
    if (!bits || !pStart || !pCount || *pCount == 0U) return;
    u32 start = *pStart;
    u32 end   = start + *pCount;
    if (end > maxBlks) end = maxBlks;
    for (u32 b = start; b < end; b++) {
        bits[b >> 6] &= ~(1ULL << (b & 63U));
    }
    *pStart = 0U;
    *pCount = 0U;
}

static __attribute__((noinline)) u32 XlatPoolAllocBlksLocked(u64 *bits, u32 maxBlks, u32 poolIova,
                                                             u32 poolSize, u32 *pStart, u32 *pCount, u32 bytes) {
    if (!bits || !poolIova || !pStart || !pCount || bytes == 0U) return 0U;
    if (*pCount != 0U) XlatPoolFreeBlksLocked(bits, maxBlks, pStart, pCount);
    u32 totalBlks = poolSize >> 18U;
    if (totalBlks > maxBlks) totalBlks = maxBlks;
    u32 needBlks = (bytes + 0x3FFFFU) >> 18U;
    if (needBlks == 0U || needBlks > totalBlks) return 0U;
    u32 run = 0U, runStart = 0U;
    for (u32 b = 0U; b < totalBlks; b++) {
        if ((bits[b >> 6] & (1ULL << (b & 63U))) == 0ULL) {
            if (run == 0U) runStart = b;
            run++;
            if (run == needBlks) {
                for (u32 k = runStart; k < runStart + needBlks; k++) {
                    bits[k >> 6] |= (1ULL << (k & 63U));
                }
                *pStart = runStart;
                *pCount = needBlks;
                return poolIova + (runStart << 18U);
            }
        } else {
            run = 0U;
        }
    }
    return 0U;
}

static void XlatFgPoolResetAllLocked(XLAT_CTX *ctx) {
    if (!ctx) return;
    xmemset(ctx->FgPoolBits, 0, sizeof(ctx->FgPoolBits));
    xmemset(ctx->PixPoolBits, 0, sizeof(ctx->PixPoolBits));
}

static void XlatPixPoolFreeLocked(XLAT_CTX *ctx, XLAT_SESSION *s) {
    if (!ctx || !s) return;
    XlatPoolFreeBlksLocked(ctx->PixPoolBits, 384U, &s->PixBlkStart, &s->PixBlkCount);
    s->PrivDpbActive   = 0U;
    s->PrivDpbCount    = 0U;
    s->PrivDpbBaseIova = 0U;
    s->PrivDpbSlotSize = 0U;
#if XLAT_ENABLE_AV1
    s->FgSplitActive   = 0U;
    s->FgDpbCount      = 0U;
#endif
}

static void XlatFgPoolFreeLocked(XLAT_CTX *ctx, XLAT_SESSION *s) {
    if (!ctx || !s) return;
    XlatPoolFreeBlksLocked(ctx->FgPoolBits, 256U, &s->FgBlkStart, &s->FgBlkCount);
    XlatPoolFreeBlksLocked(ctx->PixPoolBits, 384U, &s->PartPixBlkStart, &s->PartPixBlkCount);
    XlatPixPoolFreeLocked(ctx, s);
}

static u32 XlatFgPoolAllocLocked(XLAT_CTX *ctx, XLAT_SESSION *s, u32 bytes) {
    if (!ctx || !s) return 0U;
    if (__atomic_load_n(&ctx->FgPoolState, __ATOMIC_ACQUIRE) != 2U || !ctx->FgPoolIova) return 0U;
    return XlatPoolAllocBlksLocked(ctx->FgPoolBits, 256U, ctx->FgPoolIova, ctx->FgPoolSize,
                                   &s->FgBlkStart, &s->FgBlkCount, bytes);
}

static u32 XlatPixPoolAllocLocked(XLAT_CTX *ctx, XLAT_SESSION *s, u32 bytes) {
    if (!ctx || !s) return 0U;
    if (__atomic_load_n(&ctx->PixPoolState, __ATOMIC_ACQUIRE) != 2U || !ctx->PixPoolIova) return 0U;
    return XlatPoolAllocBlksLocked(ctx->PixPoolBits, 384U, ctx->PixPoolIova, ctx->PixPoolSize,
                                   &s->PixBlkStart, &s->PixBlkCount, bytes);
}
#endif

static __attribute__((noinline)) XLAT_SESSION *XlatFindSessByDxva(XLAT_CTX *ctx, u32 dxvaId, u32 createIfMissing) {
    for (u32 i = 0; i < MAX_SESSIONS; i++) {
        if (ctx->Sess[i].InUse && ctx->Sess[i].DxvaSessId == dxvaId) return &ctx->Sess[i];
    }
    if (!createIfMissing) return NULL;
    u32 slot = MAX_SESSIONS;
    for (u32 i = 0; i < MAX_SESSIONS; i++) {
        if (!ctx->Sess[i].InUse) { slot = i; break; }
    }
    if (slot >= MAX_SESSIONS) return NULL;
    XLAT_SESSION *s = &ctx->Sess[slot];
    xmemset(s, 0, sizeof(XLAT_SESSION));
    s->InUse      = 1U;
    s->SlotIdx    = slot;
    s->DxvaSessId = dxvaId;
    s->C2SessId   = 0x20000U + dxvaId;
    ctx->ActiveSessIdx = slot;
    return s;
}

static XLAT_SESSION *XlatFindSessByC2(XLAT_CTX *ctx, u32 c2Id) {
    for (u32 i = 0; i < MAX_SESSIONS; i++) {
        if (ctx->Sess[i].InUse && ctx->Sess[i].C2SessId == c2Id) return &ctx->Sess[i];
    }
    return NULL;
}

static u32 XlatIsSystemInit(const void *pPacket, u32 pktBytes) {
    if (!pPacket || pktBytes < sizeof(HFI_HDR) + sizeof(HFI_PKT)) return 0U;
    const HFI_HDR *h = (const HFI_HDR *)pPacket;
    if (h->session_id != 0U || h->num_packets == 0U) return 0U;
    const HFI_PKT *p = (const HFI_PKT *)((const u8 *)pPacket + sizeof(HFI_HDR));
    /* Do NOT pass our own fence-wakeup IMAGE_VERSION nudge (packet_id >= 0x1000) to VedDPC */
    if (p->type == HFI_PROP_IMAGE_VERSION && p->packet_id >= 0x1000U) {
        return 0U;
    }
    /* Drop Windows-specific HFI_PROP_DEBUG_CONFIG (0x0300000A); keep DEBUG_LOG_LEVEL (0x0300000B) */
    if (p->type == HFI_PROP_DEBUG_CONFIG) {
        return 0U;
    }
    if (p->type == HFI_CMD_INIT ||
        p->type == HFI_CMD_POWER_COLLAPSE ||
        (p->type >= HFI_PROP_IMAGE_VERSION && p->type <= HFI_PROP_DEBUG_LOG_LEVEL)) {
        return 1U;
    }
    return 0U;
}

static __attribute__((noinline)) void XlatAppendU32Pkt(u8 *buf, u32 *pOff, u32 type, u32 flags, u32 pktId, u32 val) {
    HFI_PKT *p = (HFI_PKT *)(buf + *pOff);
    p->size         = (u32)(sizeof(HFI_PKT) + 4U);
    p->type         = type;
    p->flags        = flags;
    p->payload_info = HFI_PAYLOAD_U32;
    p->port         = HFI_PORT_NONE;
    p->packet_id    = pktId;
    *(u32 *)(buf + *pOff + sizeof(HFI_PKT)) = val;
    *pOff += p->size;
}

/* Exact Iris 3.5 HFI_BUFFER_COMV_H264D per-frame size (hfi_buffer_iris35.h:391-420) */
static u32 XlatAvcCalcPerComv(u32 w, u32 h) {
    u32 mw = (w + 15U) >> 4;
    u32 mh = (h + 15U) >> 4;
    u32 halfH = (mh + 1U) >> 1;
    u32 cw = XlatAlignUp(mw << 7, 16U);
    u32 zw = XlatAlignUp(mw << 2, 16U);
    u32 zs = XlatAlignUp(XlatAlignUp(zw * halfH, 64U) << 1, 512U);
    u32 cs = XlatAlignUp(XlatAlignUp(cw * halfH, 64U) << 1, 512U);
    return cs + zs + 512U; /* SIZE_H264D_BUFTAB_T * 2 */
}

/* Exact Iris 3.5 HFI_BUFFER_NON_COMV_H264D size (hfi_buffer_iris35.h:372-433), 4KB-aligned.
 * Prevents vDec_AttachInternalBuffers(959): mem->vpp_buf pty->size_vpp(921600) > total_size! */
static u32 XlatAvcCalcNonComvSize(u32 w, u32 h) {
    (void)w;
    u32 ah = XlatAlignUp(h, 32U);
    u32 slices = ((ah + 15U) >> 4) * 48U;
    if (slices > 1800U) slices = 1800U;
    u32 bse = slices * 128U;
    u32 vpp = slices * 512U;
    if (vpp > 0x100000U) vpp = 0x100000U;
    u32 hwpic = 32U * 2048U;
    return XlatAlignUp(XlatAlignUp(bse, 256U) + XlatAlignUp(vpp, 256U) + XlatAlignUp(hwpic, 256U), 0x1000U);
}

/* Exact Iris 3.5 HFI_BUFFER_LINE_{H264D,H265D,VP9D,AV1D} (pipes=4, hfi_buffer_iris35.h), 4KB-aligned.
 * Handles both landscape (16:9) and portrait (9:16 vertical Shorts) at any resolution up to 8K! */
static __attribute__((noinline)) u32 XlatCalcDecLineSize(u32 codec, u32 w, u32 h, u32 isOpb) {
    const u32 pipes = 4U;
    u32 sz = 0U;
    if (codec == HFI_CODEC_DECODE_AVC) {
        u32 mw = (w + 15U) >> 4;
        u32 mh = (h + 15U) >> 4;
        sz = XlatAlignUp(640U * XlatAlignUp(w, 16U) * 3U, 256U)
           + XlatAlignUp(64U * mw, 256U)
           + XlatAlignUp(64U * mh, 256U) * pipes
           + XlatAlignUp(16U * mw, 256U)
           + XlatAlignUp(16U * mh, 256U) * pipes
           + XlatAlignUp(384U * mw, 256U)
           + XlatAlignUp(mw << 7, 256U)
           + XlatAlignUp(XlatAlignUp(h, 16U) * 32U, 256U) * 2U
           + XlatAlignUp(((w + 63U) >> 6) * ((h + 63U) >> 6) * 128U, 256U);
    } else if (codec == HFI_CODEC_DECODE_HEVC) {
        u32 aw64 = XlatAlignUp(w, 64U);
        u32 ah64 = XlatAlignUp(h, 64U);
        u32 seL  = ((h + 63U) >> 3) * 16U;
        sz = XlatAlignUp(640U * (aw64 + 8U) * 2U, 256U)
           + XlatAlignUp(64U * (aw64 >> 4), 256U)
           + XlatAlignUp(64U * (ah64 >> 4), 256U) * pipes
           + XlatAlignUp(seL, 256U) * pipes
           + XlatAlignUp(128U * ((w + 15U) >> 4), 256U)
           + XlatAlignUp(384U * ((w + 15U) >> 4), 256U)
           + XlatAlignUp(((w + 63U) >> 6) * 128U, 256U)
           + XlatAlignUp(((h + 63U) >> 6) * 128U, 256U) * pipes
           + XlatAlignUp(XlatAlignUp(h, 16U) * 32U, 256U) * 4U
           + XlatAlignUp(((w + 63U) >> 6) * ((h + 63U) >> 6) * 128U, 256U);
    } else if (codec == HFI_CODEC_DECODE_VP9) {
        u32 aw64 = XlatAlignUp(XlatAlignUp(w, 8U), 64U);
        sz = XlatAlignUp(((h + 15U) >> 4) * 64U, 256U) * pipes
           + XlatAlignUp(((h + 15U) >> 4) * 16U, 256U) * pipes
           + XlatAlignUp((aw64 >> 6) * 512U + 256U, 256U)
           + XlatAlignUp((XlatAlignUp(w, 64U) + 8U) * 20U, 256U)
           + XlatAlignUp(XlatAlignUp((XlatAlignUp(h, 8U) >> 1) * 64U, 32U), 256U) * 2U
           + XlatAlignUp(((w + 15U) >> 4) * 64U, 256U)
           + XlatAlignUp((aw64 >> 6) * 176U, 256U)
           + XlatAlignUp((aw64 + 8U) * 20U, 256U)
           + XlatAlignUp(((w + 63U) >> 6) * ((h + 63U) >> 6) * 128U, 256U);
    } else {
        /* HFI_CODEC_DECODE_AV1 (hfi_buffer_iris35.h:884-1064) */
        u32 aw128 = XlatAlignUp(w, 128U);
        u32 ah128 = XlatAlignUp(h, 128U);
        u32 feLeft = 32U * (ah128 + (ah128 >> 6) * 16U)
                   + 32U * ((ah128 >> 1) + (ah128 >> 6) * 8U)
                   + 24U * (ah128 + (ah128 >> 6) * 16U)
                   + 48U * ((ah128 >> 1) + (ah128 >> 6) * 12U)
                   + 24U * (ah128 + (ah128 >> 6) * 16U)
                   + 16U * (ah128 + (ah128 >> 6) * 16U)
                   + 32U * ((ah128 >> 1) + (ah128 >> 6) * 12U);
        u32 feLeftCtrl = 16U * ((ah128 >> 4) + (ah128 >> 6)) + 48U * (ah128 >> 6);
        u32 peTop1 = ((w + 15U) >> 4) * 96U;
        u32 peTop2 = ((w + 31U) >> 5) * 192U;
        u32 peTop3 = ((w + 63U) >> 6) * 384U;
        u32 peTop  = (peTop1 > peTop2) ? peTop1 : peTop2;
        if (peTop3 > peTop) peTop = peTop3;
        u32 vsp1 = ((w + 63U) >> 6) * 1280U;
        u32 vsp2 = ((w + 127U) >> 7) * 2304U;
        u32 vsp  = (vsp1 > vsp2) ? vsp1 : vsp2;
        u32 yw8  = XlatAlignUp(w, 128U);
        u32 opb8 = 256U * (((yw8 + 31U) >> 5) + 63U);
        u32 yw10 = XlatAlignUp((((w + 2U) / 3U) * 4U), 256U);
        u32 opb10 = 256U * (((yw10 + 47U) / 48U) + 63U);
        u32 opbWr = (opb8 > opb10) ? opb8 : opb10;
        sz = XlatAlignUp(aw128 * 20U + (aw128 >> 1) * 24U, 256U)
           + XlatAlignUp(160U * ((w + 63U) >> 6), 256U)
           + XlatAlignUp(feLeft, 256U) * pipes
           + XlatAlignUp(feLeftCtrl, 256U) * pipes
           + XlatAlignUp(((h + 15U) >> 4) * 16U, 256U) * pipes
           + XlatAlignUp(((w + 7U) >> 3) * 16U, 256U)
           + XlatAlignUp(peTop, 256U)
           + XlatAlignUp(vsp, 256U)
           + XlatAlignUp((XlatAlignUp(h, 8U) >> 1) * 64U, 256U) * 2U
           + XlatAlignUp(((w + 63U) >> 6) * ((h + 63U) >> 6) * 128U, 256U);
        sz = XlatAlignUp(sz + opbWr, 256U);
    }
    if (isOpb) {
        u32 top  = XlatAlignUp((XlatAlignUp(w, 32U) >> 5) * 256U, 256U) + 31U * 256U;
        u32 left = 32U * XlatAlignUp(h, 8U);
        if (left > top) top = left;
        u32 lb = XlatAlignUp((XlatAlignUp(h, 8U) >> 1) * 64U, 32U);
        sz = XlatAlignUp(sz + 2U * top + 2U * lb, 256U);
    }
    return XlatAlignUp(sz, 0x1000U);
}

#ifdef XLAT_HOST_TEST
static u32 XlatCalcDecLineOpbSize(u32 codec, u32 w, u32 h) {
    return XlatCalcDecLineSize(codec, w, h, 1U);
}
#endif

/*
 * v122 GPU-1: VP9 bit-exact show_frame=0 -> shown output via WC StageVa + superframe [altref + show_existing_frame(slot)].
 *
 * Why superframe instead of naive 1-bit flip on byte 0:
 *   1. VP9 Section 6.2 reads `intra_only = f(1)` right after `error_resilient_mode` ONLY when `show_frame == 0`
 *      (a naive 1-bit flip shifts the entire uncompressed header by 1 bit and corrupts 29/30 frames!).
 *   2. VP9 Section 6.2 `use_prev_frame_mvs` checks `last_show_frame` (flipping `show_frame` to 1 corrupts
 *      temporal MVs of the following inter frame!).
 *   3. Packing [untouched altref (show_frame=0) + 1B/2B show_existing_frame(slot)] into a standard VP9 superframe
 *      (10-byte index 0xD9 + u32 len1 + u32 len2 + 0xD9) preserves last_show_frame==0 (0/30 pixel errors verified
 *      bit-exact on ffmpeg VP9 profiles 0 & 2!) AND triggers vpu35_4v.mbn Stage-2 OPB write + RAW_DONE (FENCE_WAIT_RAW)!
 */
static inline u32 XlatVp9ReadBits(const u8 *buf, u32 len, u32 bitPos, u32 nBits) {
    u32 v = 0U;
    for (u32 i = 0U; i < nBits; i++) {
        u32 bp = bitPos + i;
        u32 by = bp >> 3;
        u32 b  = (by < len) ? (((u32)buf[by] >> (7U - (bp & 7U))) & 1U) : 0U;
        v = (v << 1) | b;
    }
    return v;
}

static u32 XlatVp9BuildShowExistingFrame(u32 prof, u32 slot, u8 out[2]) {
    u32 pLo = prof & 1U;
    u32 pHi = (prof >> 1) & 1U;
    if (prof < 3U) {
        out[0] = (u8)(0x80U | (pLo << 5) | (pHi << 4) | 0x08U | (slot & 7U));
        return 1U;
    }
    out[0] = (u8)(0xE4U | ((slot >> 1) & 3U));
    out[1] = (u8)((slot & 1U) << 7);
    return 2U;
}

static __attribute__((noinline)) u32 XlatStageVp9Frame(const u8 *inVa, u32 inLen, u32 forceShow,
                                                       u8 *outVa, u32 maxOut, u32 *pOutWillShow) {
    if (!inVa || !outVa || inLen == 0U || inLen > maxOut) return 0U;
    xmemcpy(outVa, inVa, inLen);
    u32 willShow = 1U;
    /* v124: Detect native VP9 superframe (trailing marker 0xC0..0xDF with matching leading marker):
     * a native superframe always carries a visible final frame, never misclassify as hidden! */
    if (inLen >= 4U && (inVa[inLen - 1U] & 0xE0U) == 0xC0U) {
        u32 sfMark = (u32)inVa[inLen - 1U];
        u32 bsz    = ((sfMark >> 3) & 3U) + 1U;
        u32 cnt    = (sfMark & 7U) + 1U;
        u32 idxSz  = 2U + cnt * bsz;
        if (inLen > idxSz && (u32)inVa[inLen - idxSz] == sfMark) {
            if (pOutWillShow) *pOutWillShow = 1U;
            return inLen;
        }
    }
    if (inLen >= 2U && (inVa[0] & 0xC0U) == 0x80U) {
        u32 pLo  = (inVa[0] >> 5) & 1U;
        u32 pHi  = (inVa[0] >> 4) & 1U;
        u32 prof = (pHi << 1) | pLo;
        u32 pos  = (prof == 3U) ? 5U : 4U;
        u32 sef  = XlatVp9ReadBits(inVa, inLen, pos, 1U);
        pos++;
        if (sef == 0U) {
            u32 ft  = XlatVp9ReadBits(inVa, inLen, pos, 1U);
            u32 sf  = XlatVp9ReadBits(inVa, inLen, pos + 1U, 1U);
            u32 erm = XlatVp9ReadBits(inVa, inLen, pos + 2U, 1U);
            pos += 3U;
            willShow = sf;
            if (sf == 0U && forceShow && inLen + 12U <= maxOut) {
                u32 foundSlot = 0xFFU;
                if (ft == 0U) {
                    /* KEY_FRAME with show=0 refreshes all 8 slots -> show slot 0 */
                    foundSlot = 0U;
                } else {
                    u32 intraOnly = XlatVp9ReadBits(inVa, inLen, pos, 1U);
                    pos++;
                    if (intraOnly == 0U) {
                        if (erm == 0U) pos += 2U; /* reset_frame_context */
                        u32 rf = XlatVp9ReadBits(inVa, inLen, pos, 8U);
                        for (u32 k = 0U; k < 8U; k++) {
                            if (rf & (1U << k)) { foundSlot = k; break; }
                        }
                    }
                }
                if (foundSlot < 8U) {
                    u8 sefBytes[2];
                    u32 sefLen = XlatVp9BuildShowExistingFrame(prof, foundSlot, sefBytes);
                    u32 p = inLen;
                    outVa[p++] = sefBytes[0];
                    if (sefLen == 2U) outVa[p++] = sefBytes[1];
                    /* Standard VP9 superframe marker: 0xC0 | (3<<3)[4B sizes] | 1[2 frames] = 0xD9 */
                    outVa[p++] = 0xD9U;
                    outVa[p++] = (u8)(inLen & 0xFFU);
                    outVa[p++] = (u8)((inLen >> 8) & 0xFFU);
                    outVa[p++] = (u8)((inLen >> 16) & 0xFFU);
                    outVa[p++] = (u8)((inLen >> 24) & 0xFFU);
                    outVa[p++] = (u8)(sefLen & 0xFFU);
                    outVa[p++] = 0U;
                    outVa[p++] = 0U;
                    outVa[p++] = 0U;
                    outVa[p++] = 0xD9U;
                    if (pOutWillShow) *pOutWillShow = 1U;
                    return p;
                }
            }
        }
    }
    if (pOutWillShow) *pOutWillShow = willShow;
    return inLen;
}

/* ============================================================================
 * v122 GPU-3: Iris VPU 3.5 H.264 + HEVC Hardware Encode Phase 1 Helpers
 * ============================================================================ */
static u32 XlatMapWinRcToHfi(u32 winRc) {
    /* Windows HFIv1/v2 RC enum: 1=OFF, 2=VBR_VFR, 3=VBR_CFR, 4=CBR_VFR, 5=CBR_CFR, 8=CQ
     * Iris 3.5 HFI Gen2: 0=VBR_CFR, 1=CBR_CFR, 2=CQ, 3=OFF, 4=CBR_VFR */
    if (winRc == 1U) return 3U; /* HFI_RC_OFF */
    if (winRc == 4U) return 4U; /* HFI_RC_CBR_VFR */
    if (winRc == 5U || winRc == 6U) return 1U; /* HFI_RC_CBR_CFR */
    if (winRc == 8U) return 2U; /* HFI_RC_CQ */
    return 0U;                  /* HFI_RC_VBR_CFR default */
}

static u32 XlatMapWinEncProfile(u32 isHevc, u32 winProf, u32 is10Bit) {
    if (isHevc) {
        /* Windows HFIv2: 1=MAIN, 2=MAIN10/STILL, 4=MAIN10 -> Iris HFI Gen2: 0=MAIN, 2=MAIN_10 */
        if (is10Bit || winProf == 2U || winProf == 4U) return 2U;
        return 0U;
    }
    /* Windows HFIv2 H.264: 1=BASELINE, 2=MAIN, 4=HIGH, 8=CONSTRAINED_BASE, 0x10=CONSTRAINED_HIGH
     * Iris HFI Gen2 H.264 (V4L2): 0=BASELINE, 1=CONSTRAINED_BASELINE, 2=MAIN, 4=HIGH */
    if (winProf == 0U) return 4U;
    if (winProf == 1U) return 0U;
    if (winProf == 8U) return 1U;
    if (winProf == 2U) return 2U;
    return 4U;
}

static u32 XlatMapWinEncLevel(u32 isHevc, u32 winLvl) {
    /* Windows HFIv2 often passes one-hot bitmask levels (0x1..0x20000) or 0/auto.
     * Iris HFI Gen2 expects V4L2/HFI level enum (AVC 0..17, HEVC 0..12).
     * Map bitmask/0/too-low values to L5.1 (AVC=15 / HEVC=8) so FW never rejects 720p..4K! */
    if (isHevc) {
        if (winLvl >= 5U && winLvl <= 12U) return winLvl;
        return 8U; /* HFI_LEVEL_HEVC_51 */
    }
    if (winLvl >= 9U && winLvl <= 16U) return winLvl;
    return 15U; /* HFI_LEVEL_H264_51 */
}

static void XlatApplyOneEncPropLocked(XLAT_CTX *ctx, XLAT_SESSION *s, u32 propId,
                                      const u8 *pay, u32 avail, u32 *pRingBell) {
    if (!pay || avail < 4U) return;
    u32 v0 = *(const u32 *)(pay + 0x00U);
    u32 v1 = (avail >= 8U)  ? *(const u32 *)(pay + 0x04U) : 0U;
    u32 v2 = (avail >= 12U) ? *(const u32 *)(pay + 0x08U) : 0U;

    /* Defensively NOP legacy partition-ID properties (0x01003001 / 0x01003004 / 0x00101002) */
    if (propId == 0x01003001U || propId == 0x01003004U || propId == 0x00101002U) {
        return;
    }

    if (propId == 0x00001001U && avail >= 12U) {
        /* VedSetFrameSize / packed [pEngine+0x5360/0x5368]: v0=bufType (1=IN, 2=OUT), v1=w, v2=h */
        if (v1 && v2) {
            if (v0 == 1U || s->Width == 0U) { s->Width = v1; s->Height = v2; }
            if (v0 == 2U || s->DispW == 0U) { s->DispW = v1; s->DispH = v2; }
        }
    } else if (propId == 0x00001002U && avail >= 0x28U) {
        /* VedSetPlaneInfo(bufType=1 INPUT): strideY=+0x14, hY=+0x18, strideUV=+0x24, hUV=+0x28 relative to pay (pl+0x24) */
        s->EncStrideY  = *(const u32 *)(pay + 0x10U);
        s->EncHeightY  = *(const u32 *)(pay + 0x14U);
        s->EncStrideUV = *(const u32 *)(pay + 0x20U);
        s->EncHeightUV = *(const u32 *)(pay + 0x24U);
    } else if (propId == 0x00001003U && avail >= 8U) {
        s->EncFmtCode = v1;
        if (v1 == 3U || v1 == 4U || v1 == 0xC002U) s->BitDepth = 10U;
        else if (s->BitDepth == 0U) s->BitDepth = 8U;
    } else if (propId == 0x00001005U && avail >= 8U) {
        s->EncProfile = v0;
        s->EncLevel   = v1;
    } else if (propId == 0x00002001U && avail >= 8U) {
        /* Packed Master Encoder Prop #0: FRAME_RATE (v0=bufType=1, v1=fpsQ16) */
        u32 fps = v1 ? v1 : v0;
        if (fps) s->EncFpsQ16 = (fps < 1024U) ? (fps << 16) : fps;
        if (s->EncStarted && s->EncFpsQ16) {
            XlatSendProp(ctx, s->C2SessId, HFI_PROP_FRAME_RATE & 0xFFU, HFI_PAYLOAD_Q16, HFI_PORT_BITSTREAM, s->EncFpsQ16);
            *pRingBell = 1U;
        }
    } else if (propId == 0x02004001U || propId == 0x02005001U || propId == 0x02005002U) {
        /* v130 Fix E9: Master Prop #1 (0x02004001, size 0x18 @ qcdxkm8480.sys 0x1400ae278..0x1400ae28c)
         * packs v0=nLayerId (1) and v1=MeanBitRate (e.g. 4000000 bps). Standalone 0x02005001/2 may put
         * bitrate in v0 or v1. Avoid overwriting EncBitrate with nLayerId=1! */
        u32 brVal = (v0 <= 8U && v1 >= 1000U) ? v1 : v0;
        if (brVal >= 1000U) s->EncBitrate = brVal;
        if (s->EncStarted && s->EncBitrate) {
            XlatSendProp(ctx, s->C2SessId, HFI_PROP_TOTAL_BITRATE & 0xFFU, HFI_PAYLOAD_U32, HFI_PORT_BITSTREAM, s->EncBitrate);
            *pRingBell = 1U;
        }
    } else if (propId == 0x02004003U || propId == 0x02000031U || propId == 0x02000034U || propId == 0x02000036U) {
        /* Master Prop #2 (0x02004003) & RCMode */
        s->EncRcMode = XlatMapWinRcToHfi(v0);
        if (s->EncStarted) {
            XlatSendProp(ctx, s->C2SessId, HFI_PROP_RATE_CONTROL & 0xFFU, HFI_PAYLOAD_U32_ENUM, HFI_PORT_BITSTREAM, s->EncRcMode);
            *pRingBell = 1U;
        }
    } else if (propId == 0x02004002U) {
        s->EncPrependSpsPps = v0 ? 1U : 0U;
        s->EncPrependExplicitZero = (v0 == 0U) ? 1U : 0U;
    } else if (propId == 0x02004007U) {
        /* CRITICAL: KMD 0x02004007 sends VUI_TIMING_ENABLE (1=enable, 0=disable);
         * Iris 3.5 HFI_PROP_DISABLE_VUI_TIMING_INFO (0x03000194) is INVERTED (1=disable, 0=enable)! */
        s->EncDisableVui = v0 ? 0U : 1U;
    } else if (propId == 0x02004009U) {
        s->EncLtrCount = v0;
    } else if (propId == 0x0200400BU) {
        s->EncCabac = v0 ? 1U : 0U;
    } else if (propId == 0x0200400DU) {
        s->EncDeblock = v0;
    } else if (propId == 0x0200400EU) {
        s->EncMinQp = v0;
        s->EncMaxQp = v1;
    } else if (propId == 0x02004013U) {
        if (v0) s->EncGopFrames = v0;
        s->EncBFrames = v1;
    } else if (propId == 0x02004014U) {
        s->EncAud = v0 ? 1U : 0U;
    } else if (propId == 0x02005003U) {
        /* Master Prop #4 / Dynamic INTRA_PERIOD: v0=nPFrames (0x0FFFFFFF=infinite), v1=nBFrames */
        if (v0 && v0 < 0x0FFFF000U) s->EncGopFrames = v0 + 1U;
        if (v1 <= 4U) s->EncBFrames = v1;
        if (s->EncStarted && s->EncGopFrames) {
            XlatSendProp(ctx, s->C2SessId, HFI_PROP_MAX_GOP_FRAMES & 0xFFU, HFI_PAYLOAD_U32, HFI_PORT_BITSTREAM, s->EncGopFrames);
            *pRingBell = 1U;
        }
    } else if (propId == 0x02005004U) {
        /* Request IDR / sync frame dynamically */
        if (s->EncStarted) {
            u32 isHevc = (s->Codec == HFI_CODEC_ENCODE_HEVC) ? 1U : 0U;
            u32 prefixSeq = (s->EncPrependSpsPps != 0U || (isHevc && !s->EncPrependExplicitZero)) ? 1U : 0U;
            u32 syncMode = prefixSeq ? 2U : 1U;
            XlatSendProp(ctx, s->C2SessId, HFI_PROP_REQUEST_SYNC_FRAME & 0xFFU, HFI_PAYLOAD_U32_ENUM, HFI_PORT_BITSTREAM, syncMode);
            *pRingBell = 1U;
        }
    } else if (propId == 0x02005005U && avail == 8U) {
        /* Packed Master Prop #12 (size 8B): Entropy/CABAC enable flag (1=CABAC, 0=CAVLC, see 0x0ae9e8) */
        s->EncCabac = v0 ? 1U : 0U;
    } else if (propId == 0x02005005U || propId == 0x00001004U) {
        /* Standalone Frame rate (Q16.16 in v1 or v0) -> HFI_PORT_BITSTREAM + HFI_PAYLOAD_Q16! */
        u32 fps = (propId == 0x00001004U && v1) ? v1 : v0;
        if (fps) s->EncFpsQ16 = (fps < 1024U) ? (fps << 16) : fps;
        if (s->EncStarted && s->EncFpsQ16) {
            XlatSendProp(ctx, s->C2SessId, HFI_PROP_FRAME_RATE & 0xFFU, HFI_PAYLOAD_Q16, HFI_PORT_BITSTREAM, s->EncFpsQ16);
            *pRingBell = 1U;
        }
    } else if (propId == 0x02005006U && s->EncStarted) {
        XlatSendProp(ctx, s->C2SessId, HFI_PROP_LTR_MARK & 0xFFU, HFI_PAYLOAD_U32, HFI_PORT_RAW, v0);
        *pRingBell = 1U;
    } else if (propId == 0x02005007U && s->EncStarted) {
        XlatSendProp(ctx, s->C2SessId, HFI_PROP_LTR_USE & 0xFFU, HFI_PAYLOAD_U32, HFI_PORT_RAW, v0);
        *pRingBell = 1U;
    } else if (propId == 0x02005008U && s->EncStarted) {
        XlatSendProp(ctx, s->C2SessId, HFI_PROP_IR_RANDOM_PERIOD & 0xFFU, HFI_PAYLOAD_U32, HFI_PORT_BITSTREAM, v0);
        *pRingBell = 1U;
    } else if (propId == 0x02005009U) {
        if (v0) s->EncGopFrames = v0;
    } else if (propId == 0x0200500AU) {
        s->EncLowPower = (v0 == 1U) ? 1U : 0U;
    }
}

static u32 XlatEncMasterPropPaySize(u32 propId) {
    /* Exact HFIv2 packed payload sizes from qcdxkm8480.sys PAGE:0x7e5310..0x7e6024 ([pEngine+0x52e0/+0x5308]) */
    if (propId == 0x01003003U) return 0x08U;
    if (propId == 0x01003002U) return 0x08U;
    if (propId == 0x00002001U) return 0x10U;
    if (propId == 0x02004001U) return 0x18U;
    if (propId == 0x02004003U) return 0x04U;
    if (propId == 0x0200500BU) return 0x18U;
    if (propId == 0x02005003U) return 0x10U;
    if (propId == 0x00001005U) return 0x10U;
    if (propId == 0x02004006U) return 0x10U;
    if (propId == 0x00001001U) return 0x1CU;
    if (propId == 0x00001002U) return 0x28U;
    if (propId == 0x02004004U) return 0x40U;
    if (propId == 0x02004008U) return 0x10U;
    if (propId == 0x0200400AU) return 0x2CU;
    if (propId == 0x02005005U) return 0x08U;
    if (propId == 0x03006001U) return 0x10U;
    return 0U;
}

static __attribute__((noinline)) void XlatHandleEncPropLocked(XLAT_CTX *ctx, XLAT_SESSION *s,
                                                              const u8 *pl, u32 plSize, u32 *pRingBell) {
    if (!ctx || !s || plSize < 0x28U) return;
    /* Fix E4 (v127): qcdxkm8480.sys PAGE:0x7e6024 stores nNumProperties at pl+0x1C ([pEngine+0x52e0/+0x5308])!
     * Keep pl+0x0C as fallback for legacy packets. */
    u32 numProps = *(const u32 *)(pl + 0x1CU);
    if (numProps <= 1U || numProps > 32U) {
        numProps = *(const u32 *)(pl + 0x0CU);
    }
    if (numProps > 1U && numProps <= 32U) {
        /* Walk multi-property master encoder config packet ([pEngine+0x5308] n=14 or [+0x52e0] n=3) */
        u32 pos = 0x20U;
        for (u32 pi = 0U; pi < numProps && pos + 8U <= plSize; pi++) {
            u32 pid = *(const u32 *)(pl + pos);
            u32 psz = XlatEncMasterPropPaySize(pid);
            if (psz == 0U || pos + 4U + psz > plSize) break;
            XlatApplyOneEncPropLocked(ctx, s, pid, pl + pos + 4U, psz, pRingBell);
            pos += 4U + psz;
        }
        DxkmWppLog("C2XLAT ENC_MPROP: n=%u res=0x%x br=%u prf=%u",
                   (u64)numProps, (u64)((s->Width << 16) | (s->Height & 0xFFFFU)),
                   (u64)s->EncBitrate, (u64)((s->EncProfile << 16) | (s->EncLevel & 0xFFFFU)));
        return;
    }
    u32 propId = *(const u32 *)(pl + 0x20U);
    XlatApplyOneEncPropLocked(ctx, s, propId, pl + 0x24U, plSize - 0x24U, pRingBell);
}

static __attribute__((noinline)) u32 XlatStartEncSessionLocked(XLAT_CTX *ctx, XLAT_SESSION *s, u32 cropW, u32 cropH) {
    if (!ctx || !s || s->EncStarted) return 0U;
    u32 rawW = s->Width  ? s->Width  : (cropW ? cropW : 1920U);
    u32 rawH = s->Height ? s->Height : (cropH ? cropH : 1080U);
    u32 outW = cropW ? cropW : (s->DispW ? s->DispW : rawW);
    u32 outH = cropH ? cropH : (s->DispH ? s->DispH : rawH);
    if (outW > rawW) outW = rawW;
    if (outH > rawH) outH = rawH;
    u32 isHevc  = (s->Codec == HFI_CODEC_ENCODE_HEVC) ? 1U : 0U;
    u32 is10Bit = (isHevc && (s->BitDepth >= 10U || s->EncProfile == 2U || s->EncProfile == 4U)) ? 1U : 0U;
    u32 bd      = is10Bit ? 10U : 8U;
    u32 stage   = (s->EncBFrames > 0U) ? 2U : 1U; /* stage=1 low-latency (B=0), stage=2 (B>0) */
    u32 sid     = s->C2SessId;

    if (!s->CodecPropsSent) {
        XlatSendProp(ctx, sid, HFI_PROP_CODEC & 0xFFU,  HFI_PAYLOAD_U32_ENUM, HFI_PORT_NONE, s->Codec);
        XlatSendProp(ctx, sid, HFI_PROP_SECURE & 0xFFU, HFI_PAYLOAD_U32,      HFI_PORT_NONE, 0U);
        s->CodecPropsSent = 1U;
    }

    /* Common session properties: PIPE=4, STAGE=1|2 */
    XlatSendProp(ctx, sid, HFI_PROP_PIPE & 0xFFU,  HFI_PAYLOAD_U32, HFI_PORT_NONE, 4U);
    XlatSendProp(ctx, sid, HFI_PROP_STAGE & 0xFFU, HFI_PAYLOAD_U32, HFI_PORT_NONE, stage);

    /* Input PORT_RAW properties (exact Linux iris_hfi_gen2_command.c parity!) */
    u32 rawFmt = is10Bit ? HFI_COLOR_FMT_P010 : HFI_COLOR_FMT_NV12;
    u32 rawRes = (rawW << 16) | (rawH & 0xFFFFU);
    u32 rawCrop[2] = { 0U, ((rawW - outW) << 16) | ((rawH - outH) & 0xFFFFU) };
    u32 stY  = s->EncStrideY  ? s->EncStrideY  : (is10Bit ? XlatAlignUp(rawW * 2U, 512U) : XlatAlignUp(rawW, 128U));
    u32 hY   = s->EncHeightY  ? s->EncHeightY  : XlatAlignUp(rawH, 32U);
    u32 stUV = s->EncStrideUV ? s->EncStrideUV : stY;
    u32 hUV  = s->EncHeightUV ? s->EncHeightUV : ((hY + 1U) >> 1);
    u32 lin[2] = { (stY << 16) | (hY & 0xFFFFU), (stUV << 16) | (hUV & 0xFFFFU) };
    u32 fpsQ16 = s->EncFpsQ16 ? s->EncFpsQ16 : (30U << 16);

    XlatSendProp(ctx, sid, HFI_PROP_COLOR_FORMAT & 0xFFU,          HFI_PAYLOAD_U32_ENUM,  HFI_PORT_RAW, rawFmt);
    XlatSendProp(ctx, sid, HFI_PROP_RAW_RESOLUTION & 0xFFU,        HFI_PAYLOAD_32_PACKED, HFI_PORT_RAW, rawRes);
    XlatSendC2One(ctx, sid, HFI_PROP_CROP_OFFSETS, HFI_HOST_FLAGS_NONE, HFI_PAYLOAD_64_PACKED, HFI_PORT_RAW, rawCrop, 8U);
    /* v124: HFI_PAYLOAD_64_PACKED (exact iris_hfi_gen2_command.c:542 — fixes venc_c2SetProperty(4703)!) */
    XlatSendC2One(ctx, sid, HFI_PROP_LINEAR_STRIDE_SCANLINE, HFI_HOST_FLAGS_NONE, HFI_PAYLOAD_64_PACKED, HFI_PORT_RAW, lin, 8U);
    XlatSendProp(ctx, sid, HFI_PROP_SIGNAL_COLOR_INFO & 0xFFU,     HFI_PAYLOAD_32_PACKED, HFI_PORT_RAW, 3U | (5U << 26));
    XlatSendProp(ctx, sid, HFI_PROP_BUFFER_HOST_MAX_COUNT & 0xFFU, HFI_PAYLOAD_U32,       HFI_PORT_RAW, 32U);

    /* Output PORT_BITSTREAM properties (exact Linux iris_hfi_gen2_command.c:186-265 & 622-629!) */
    u32 lcu    = isHevc ? 32U : 16U;
    u32 cw     = XlatAlignUp(outW, lcu);
    u32 ch     = XlatAlignUp(outH, lcu);
    u32 outRes = (cw << 16) | (ch & 0xFFFFU);
    u32 outCrop[2] = { 0U, ((cw - outW) << 16) | ((ch - outH) & 0xFFFFU) };
    u32 prof   = XlatMapWinEncProfile(isHevc, s->EncProfile, is10Bit);
    u32 lvl    = XlatMapWinEncLevel(isHevc, s->EncLevel);
    u32 br     = s->EncBitrate ? s->EncBitrate : 4000000U;
    u32 gop    = s->EncGopFrames ? s->EncGopFrames : 30U;
    /* v129 Fix E7 + v130 Fix E8: Match Qualcomm Iris Gen2 msm_vidc_platform.c:3521 priority.
     * Prioritize PREFIX_WITH_SYNC_FRAME (4) over SEPARATE_FRAME (1). Windows HEVC MFT does not emit
     * 0x02004002 yet mfmp4srcsnk.dll requires in-band VPS+SPS+PPS on Frame 1 IDR to build hvcC, so
     * default HEVC to prefix mode unless host explicitly disables it via 0x02004002=0. */
    u32 prefixSeq = (s->EncPrependSpsPps != 0U || (isHevc && !s->EncPrependExplicitZero)) ? 1U : 0U;
    u32 seqHdr = prefixSeq ? 4U : (s->EncSeqHdrPending ? 1U : 2U);

    /* v124: Aligned BITSTREAM_RESOLUTION + CROP_OFFSETS + FRAME_RATE (HFI_PORT_BITSTREAM + HFI_PAYLOAD_Q16!) */
    XlatSendProp(ctx, sid, HFI_PROP_BITSTREAM_RESOLUTION & 0xFFU,  HFI_PAYLOAD_32_PACKED, HFI_PORT_BITSTREAM, outRes);
    XlatSendC2One(ctx, sid, HFI_PROP_CROP_OFFSETS, HFI_HOST_FLAGS_NONE, HFI_PAYLOAD_64_PACKED, HFI_PORT_BITSTREAM, outCrop, 8U);
    XlatSendProp(ctx, sid, HFI_PROP_FRAME_RATE & 0xFFU,            HFI_PAYLOAD_Q16,       HFI_PORT_BITSTREAM, fpsQ16);
    XlatSendProp(ctx, sid, HFI_PROP_PROFILE & 0xFFU,               HFI_PAYLOAD_U32_ENUM,  HFI_PORT_BITSTREAM, prof);
    XlatSendProp(ctx, sid, HFI_PROP_LEVEL & 0xFFU,                 HFI_PAYLOAD_U32_ENUM,  HFI_PORT_BITSTREAM, lvl);
    if (isHevc) {
        XlatSendProp(ctx, sid, HFI_PROP_TIER & 0xFFU,              HFI_PAYLOAD_U32_ENUM,  HFI_PORT_BITSTREAM, s->EncTier);
    } else {
        /* v124: HFI_PROP_CABAC_SESSION uses HFI_PAYLOAD_U32 and MUST be 0 on Baseline (prof < 2)! */
        u32 cabac = (prof >= 2U) ? (s->EncCabac ? 1U : 0U) : 0U;
        XlatSendProp(ctx, sid, HFI_PROP_CABAC_SESSION & 0xFFU,     HFI_PAYLOAD_U32,       HFI_PORT_BITSTREAM, cabac);
    }
    XlatSendProp(ctx, sid, HFI_PROP_LUMA_CHROMA_BIT_DEPTH & 0xFFU, HFI_PAYLOAD_U32,       HFI_PORT_BITSTREAM, (bd << 16) | bd);
    XlatSendProp(ctx, sid, HFI_PROP_RATE_CONTROL & 0xFFU,          HFI_PAYLOAD_U32_ENUM,  HFI_PORT_BITSTREAM, s->EncRcMode);
    XlatSendProp(ctx, sid, HFI_PROP_TOTAL_BITRATE & 0xFFU,         HFI_PAYLOAD_U32,       HFI_PORT_BITSTREAM, br);
    XlatSendProp(ctx, sid, HFI_PROP_MAX_GOP_FRAMES & 0xFFU,        HFI_PAYLOAD_U32,       HFI_PORT_BITSTREAM, gop);
    XlatSendProp(ctx, sid, HFI_PROP_MAX_B_FRAMES & 0xFFU,          HFI_PAYLOAD_U32,       HFI_PORT_BITSTREAM, s->EncBFrames);
    XlatSendProp(ctx, sid, HFI_PROP_SEQ_HEADER_MODE & 0xFFU,       HFI_PAYLOAD_U32_ENUM,  HFI_PORT_BITSTREAM, seqHdr);
    XlatSendProp(ctx, sid, HFI_PROP_DISABLE_VUI_TIMING & 0xFFU,    HFI_PAYLOAD_U32,       HFI_PORT_BITSTREAM, s->EncDisableVui);
    XlatSendProp(ctx, sid, HFI_PROP_ENC_RING_BIN_BUF & 0xFFU,      HFI_PAYLOAD_U32,       HFI_PORT_BITSTREAM, 0U);
    XlatSendProp(ctx, sid, HFI_PROP_AUD & 0xFFU,                   HFI_PAYLOAD_U32,       HFI_PORT_BITSTREAM, s->EncAud);
    XlatSendProp(ctx, sid, HFI_PROP_QUALITY_MODE & 0xFFU,          HFI_PAYLOAD_U32_ENUM,  HFI_PORT_BITSTREAM, s->EncLowPower ? 2U : 1U);
    XlatSendProp(ctx, sid, HFI_PROP_BUFFER_HOST_MAX_COUNT & 0xFFU, HFI_PAYLOAD_U32,       HFI_PORT_BITSTREAM, 32U);
    if (s->EncLtrCount) {
        XlatSendProp(ctx, sid, HFI_PROP_LTR_COUNT & 0xFFU,         HFI_PAYLOAD_U32,       HFI_PORT_BITSTREAM, s->EncLtrCount);
    }

    /* Compute Iris 3.5 encoder internal buffer sizes (hfi_buffer_iris35.h, pipes=4, ring=0) */
    u32 recon  = (s->EncBFrames ? 3U : 2U) + s->EncLtrCount;
    if (recon > 6U) recon = 6U;
    s->EncReconCnt = recon;

    u32 arpSz   = 204800U; /* 0x32000 exact HFI_BUFFER_ARP_ENC */
    u32 pxTier  = (cw * ch <= 1280U * 736U) ? 0U : ((cw * ch <= 1920U * 1088U) ? 1U : ((cw * ch <= 2560U * 1440U) ? 2U : 3U));
    static const u32 kBinS1[4] = { 0x5B0000U, 0xC80000U, 0x1610000U, 0x3180000U };
    static const u32 kBinS2[4] = { 0x7A0000U, 0x10E0000U, 0x1DB0000U, 0x42A0000U };
    u32 binSz   = (stage == 2U) ? kBinS2[pxTier] : kBinS1[pxTier];
    u32 comvSz  = XlatAlignUp(((cw / lcu) * (ch / lcu) * (isHevc ? 64U : 48U) + 1024U) * recon +
                              (((outW + 127U) >> 7) * 32U * ((outH + 15U) >> 4) + 512U) * 6U, 0x1000U);
    /* NON_COMV: exact upper bound + mandatory +8192 B HDR10_LUT_TBL_SIZE guard for HEVC Main10! */
    static const u32 kNcBase[4] = { 0x060000U, 0x088000U, 0x0B8000U, 0x148000U };
    u32 ncomvSz = kNcBase[pxTier] + ((isHevc && is10Bit) ? 8192U : 0U);
    ncomvSz = XlatAlignUp(ncomvSz, 0x1000U);
    static const u32 kEncLine[4] = { 0x0D0000U, 0x0F8000U, 0x118000U, 0x168000U };
    u32 lineSz  = kEncLine[pxTier];
    u32 dpbOne  = XlatAlignUp((XlatAlignUp(outW, is10Bit ? 256U : 128U) * (XlatAlignUp(outH, 32U) + XlatAlignUp((outH + 1U) >> 1, 32U)) * (is10Bit ? 4U : 3U)) / 3U + 0x20000U, 0x1000U);
    u32 vpssSz  = (outW != rawW || outH != rawH) ? dpbOne : 0U;

    /* v134 + v187_v12 P0: Carve CB_1940 internal scratch from FgPool (64 MiB) and carve
     * 4K Encode Recon HFI_BUFFER_DPB from PixDpbPool (CB_1947, 96 MiB) so 4K encode never
     * exhausts the 64 MiB FgPool! Falls back cleanly to FgPool / Scratch1 if PixDpbPool absent. */
    u32 poolBase = 0U, poolSize = 0U, poolOff = 0U;
    u32 reconPixBase = 0U, reconPixSize = 0U, reconPixOff = 0U;
#if XLAT_ENABLE_HEVC || XLAT_ENABLE_AV1
    {
        u32 needBinPool = (s->Scratch1Iova && s->Scratch1Size >= binSz) ? 0U : XlatAlignUp(binSz, 0x1000U);
        u32 needReconCnt = 0U;
        for (u32 di = 0U; di < recon; di++) {
            if (!(di < s->DpbCount && s->DpbIova[di] && s->DpbSize >= dpbOne)) {
                needReconCnt++;
            }
        }
        u32 needReconPool = needReconCnt * XlatAlignUp(dpbOne, 0x1000U);
        if (needReconPool > 0U) {
            reconPixBase = XlatPixPoolAllocLocked(ctx, s, needReconPool);
            if (reconPixBase != 0U) {
                reconPixSize = s->PixBlkCount << 18U;
            }
        }
        u32 encPoolNeed = XlatAlignUp(arpSz, 0x1000U) + XlatAlignUp(vpssSz, 0x1000U) + needBinPool
                        + XlatAlignUp(comvSz, 0x1000U) + XlatAlignUp(ncomvSz, 0x1000U)
                        + XlatAlignUp(lineSz, 0x1000U) + (reconPixBase ? 0U : needReconPool);
        poolBase = XlatFgPoolAllocLocked(ctx, s, encPoolNeed);
        if (poolBase != 0U) {
            poolSize = s->FgBlkCount << 18U;
        }
    }
#endif
    if (!poolBase && s->Scratch1Iova && s->Scratch1Size) {
        poolBase = s->Scratch1Iova;
        poolSize = s->Scratch1Size;
    }

    s->IntBufQueuedMask = 0U;
    s->IntBufReturnedMask = 0U;
    s->RelSentMask = 0U;
    s->PrivDpbBaseIova = 0U;
    s->PrivDpbSlotSize = 0U;
    s->PrivDpbCount    = 0U;
    if (poolBase) {
        /* 1. ARP (204,800 B) on PORT_NONE */
        if (poolOff + arpSz <= poolSize) {
            s->SentArpIova = poolBase + poolOff; s->SentArpSize = arpSz;
            poolOff = XlatAlignUp(poolOff + arpSz, 0x1000U);
            s->IntBufQueuedMask |= 0x80U;
            XlatSendC2Buf(ctx, sid, HFI_BUFFER_ARP, HFI_PORT_NONE, 0U,
                          s->SentArpIova, s->SentArpSize, 0U, 0U, 0ULL, HFI_BUF_HOST_FLAGS_CB_NON_SEC);
        }
        /* 2. VPSS on PORT_RAW (if downscale/crop active) */
        if (vpssSz && poolOff + vpssSz <= poolSize) {
            s->SentVpssIova = poolBase + poolOff; s->SentVpssSize = vpssSz;
            poolOff = XlatAlignUp(poolOff + vpssSz, 0x1000U);
            s->IntBufQueuedMask |= 0x100U;
            XlatSendC2Buf(ctx, sid, HFI_BUFFER_VPSS, HFI_PORT_RAW, 0U,
                          s->SentVpssIova, s->SentVpssSize, 0U, 0U, 0ULL, HFI_BUF_HOST_FLAGS_CB_NON_SEC);
        }
        /* 3. BIN / COMV / NON_COMV / LINE on PORT_BITSTREAM */
        u32 binAddr = (s->Scratch1Iova && s->Scratch1Size >= binSz && s->Scratch1Iova != poolBase) ? s->Scratch1Iova : 0U;
        if (!binAddr && poolOff + binSz <= poolSize) { binAddr = poolBase + poolOff; poolOff = XlatAlignUp(poolOff + binSz, 0x1000U); }
        if (binAddr) {
            s->SentBinIova = binAddr; s->SentBinSize = binSz;
            s->IntBufQueuedMask |= 0x02U;
            XlatSendC2Buf(ctx, sid, HFI_BUFFER_BIN, HFI_PORT_BITSTREAM, 0U,
                          binAddr, binSz, 0U, 0U, 0ULL, HFI_BUF_HOST_FLAGS_CB_NON_SEC);
        }
        if (poolOff + comvSz <= poolSize) {
            s->SentComvIova = poolBase + poolOff; s->SentComvSize = comvSz;
            poolOff = XlatAlignUp(poolOff + comvSz, 0x1000U);
            s->IntBufQueuedMask |= 0x04U;
            XlatSendC2Buf(ctx, sid, HFI_BUFFER_COMV, HFI_PORT_BITSTREAM, 0U,
                          s->SentComvIova, comvSz, 0U, 0U, 0ULL, HFI_BUF_HOST_FLAGS_CB_NON_SEC);
        }
        if (poolOff + ncomvSz <= poolSize) {
            s->SentNcomvIova = poolBase + poolOff; s->SentNcomvSize = ncomvSz;
            poolOff = XlatAlignUp(poolOff + ncomvSz, 0x1000U);
            s->IntBufQueuedMask |= 0x08U;
            XlatSendC2Buf(ctx, sid, HFI_BUFFER_NON_COMV, HFI_PORT_BITSTREAM, 0U,
                          s->SentNcomvIova, ncomvSz, 0U, 0U, 0ULL, HFI_BUF_HOST_FLAGS_CB_NON_SEC);
        }
        if (poolOff + lineSz <= poolSize) {
            s->SentLineIova = poolBase + poolOff; s->SentLineSize = lineSz;
            poolOff = XlatAlignUp(poolOff + lineSz, 0x1000U);
            s->IntBufQueuedMask |= 0x10U;
            XlatSendC2Buf(ctx, sid, HFI_BUFFER_LINE, HFI_PORT_BITSTREAM, 0U,
                          s->SentLineIova, lineSz, 0U, 0U, 0ULL, HFI_BUF_HOST_FLAGS_CB_NON_SEC);
        }
        /* 4. Recon DPBs on PORT_BITSTREAM (prefer KMD DPBs, else PixDpbPool CB_1947, else FgPool) */
        u32 dpbStep = XlatAlignUp(dpbOne, 0x1000U);
        for (u32 di = 0U; di < recon; di++) {
            u32 dAddr = 0U, dSz = dpbOne, dCb = HFI_BUF_HOST_FLAGS_CB_NON_SEC;
            if (di < s->DpbCount && s->DpbIova[di] && s->DpbSize >= dpbOne) {
                dAddr = s->DpbIova[di];
                dSz   = s->DpbSize;
                dCb   = s->DpbCbFlag[di] ? s->DpbCbFlag[di] : XlatSelectCbFlag(ctx, HFI_BUFFER_DPB, dAddr);
            } else if (reconPixBase && reconPixOff + dpbStep <= reconPixSize) {
                dAddr = reconPixBase + reconPixOff;
                reconPixOff += dpbStep;
                dCb   = HFI_BUF_HOST_FLAGS_CB_NON_SEC_PXL;
                if (!s->PrivDpbBaseIova) {
                    s->PrivDpbBaseIova = dAddr;
                    s->PrivDpbSlotSize = dpbStep;
                }
                s->PrivDpbCount++;
            } else if (poolOff + dpbOne <= poolSize) {
                dAddr = poolBase + poolOff;
                poolOff = XlatAlignUp(poolOff + dpbOne, 0x1000U);
            }
            if (dAddr) {
                s->IntBufQueuedMask |= 0x40U;
                XlatSendC2Buf(ctx, sid, HFI_BUFFER_DPB, HFI_PORT_BITSTREAM, di, dAddr, dSz, 0U, 0U, 0ULL, dCb);
            }
        }
    }

    /* Subscribe PORT_BITSTREAM output properties only (matches Linux iris_hfi_gen2_command.c:1062) */
    XlatSendSub(ctx, sid, HFI_PORT_BITSTREAM, kEncOutProp, sizeof(kEncOutProp));

    /* START(PORT_RAW) + START(PORT_BITSTREAM) */
    XlatSendPortCmd(ctx, sid, HFI_CMD_START, HFI_PORT_RAW);
    XlatSendPortCmd(ctx, sid, HFI_CMD_START, HFI_PORT_BITSTREAM);

    s->EncStarted = 1U;
    s->State      = 4U;
    DxkmWppLog("C2XLAT ENC_START: c=%u res=0x%x rc=%u stg=%u",
               (u64)s->Codec, (u64)outRes, (u64)s->EncRcMode, (u64)((is10Bit << 8) | stage));
    return 1U;
}

static __attribute__((noinline)) u8 *XlatLookupSeqHdrCpuVa(void *pEngine, u32 dxvaSessId,
                                                           u32 expectedIova, u32 *outCap) {
    if (!pEngine || !expectedIova) return NULL;
    u8 *eng = (u8 *)pEngine;
    u8 *sub = *(u8 **)(eng + 0x67E0U);
    u32 idx = dxvaSessId;
    if (sub && *(const u32 *)(sub + 0x58U) == 1U) {
        if (dxvaSessId == 0U || (dxvaSessId - 1U) > 0xFEU) return NULL;
        idx = dxvaSessId - 1U;
    } else {
        if (dxvaSessId >= 0x100U) return NULL;
    }
    u8 *pSess = *(u8 **)(eng + 0x220U + (u64)idx * 0x30U);
    if (!pSess) return NULL;
    /* Fail-closed verification against exact VCM struct at pSession + 0x7D80
     * (verified qcdxkm8480.sys PAGE:0x7cac50, .text:0x083c54, .text:0x0d92c0). */
    u32 vcmSize = *(const u32 *)(pSess + 0x7D84U);
    u32 vcmIova = *(const u32 *)(pSess + 0x7D8CU);
    u8 *vcmVa   = *(u8 **)(pSess + 0x7D90U);
    if (vcmIova != expectedIova || !vcmVa || vcmSize == 0U || vcmSize > 0x10000U) {
        return NULL;
    }
    if (outCap) *outCap = vcmSize;
    return vcmVa;
}

static void XlatEncRxPush(XLAT_CTX *ctx, u32 rxType, u32 dxvaId, const XLAT_ENC_RX_OUT *eo);

static __attribute__((noinline)) void XlatHandleEncSeqHdrLocked(XLAT_CTX *ctx, XLAT_SESSION *s,
                                                                u32 seqIova, u32 seqSz, u32 *pRingBell) {
    if (!ctx || !s || !seqIova) return;
    if (seqSz == 0U) seqSz = 0x200U;
    s->EncSeqHdrIova    = seqIova;
    s->EncSeqHdrSize    = seqSz;
    u32 isHevc = (s->Codec == HFI_CODEC_ENCODE_HEVC) ? 1U : 0U;
    u32 prefixSeq = (s->EncPrependSpsPps != 0U || (isHevc && !s->EncPrependExplicitZero)) ? 1U : 0U;
    s->EncSeqHdrPending = prefixSeq ? 0U : 1U;
    XlatStartEncSessionLocked(ctx, s, 0U, 0U);
    if (prefixSeq) {
        /* v129 Fix E7 / v130 Fix E8 + v187_v12 P1: Under HFI_SEQ_HEADER_PREFIX_WITH_SYNC_FRAME (4),
         * VPU35 prepends SPS/PPS/VPS directly onto every sync/IDR frame (no separate CODEC_CONFIG FTB),
         * AND we synthesize DXVA_CMD_ENC_SEQ_HDR_V2 (SeqHdrLen=0) + IRQ nudge so VenusEncodeDevice::HandleSeqHdrDone
         * advances state *(this+0x88)=3 and never hangs callers querying MF_MT_MPEG_SEQUENCE_HEADER! */
        XLAT_ENC_RX_OUT eo;
        xmemset(&eo, 0, sizeof(eo));
        XlatEncRxPush(ctx, DXVA_CMD_ENC_SEQ_HDR_V2, s->DxvaSessId, &eo);
        XlatNudgeIrq(ctx);
        DxkmWppLog("C2XLAT ENC_SEQHDR_PREFIX: dx=%u mode=%u kmd=0x%x sz=0x%x",
                   (u64)s->DxvaSessId, 4ULL, (u64)seqIova, (u64)seqSz);
        *pRingBell = 1U;
        return;
    }
    /* v128 Fix E6: VPU35 VenusVencCodecFillThisBuffer rejects 512B KMD seqHdrAlloc (< cw*ch*3/4).
     * Stage on 8 MiB CB#13 STAGE_BUF with allocLen >= cw*ch*3/4 + 256 KiB, then copy the
     * returned CODEC_CONFIG SPS/PPS/VPS bytes into KMD's verified pSession+0x7D90 CPU VA in XlatOnRead! */
    u32 submitIova = seqIova;
    u32 submitSz   = seqSz;
#if XLAT_ENABLE_HEVC || XLAT_ENABLE_AV1
    if (s->EncSeqHdrStageIova) {
        XlatStageReleaseByIova(ctx, s->EncSeqHdrStageIova);
        s->EncSeqHdrStageIova = 0U;
        s->EncSeqHdrStageSize = 0U;
        s->EncSeqHdrStageVa   = NULL;
    }
    u32 rawW   = s->Width  ? s->Width  : (s->DispW ? s->DispW : 1920U);
    u32 rawH   = s->Height ? s->Height : (s->DispH ? s->DispH : 1080U);
    u32 cw     = XlatAlignUp(rawW, 32U);
    u32 ch     = XlatAlignUp(rawH, 32U);
    u32 needSz = XlatAlignUp(((cw * ch) / 4U) * 3U + 0x40000U, 0x1000U);
    if (needSz < 0x180000U) needSz = 0x180000U;
    if (ctx->StageSize && needSz > ctx->StageSize) needSz = ctx->StageSize;
    u8 *stVa = NULL;
    u32 stIova = 0U;
    if (XlatStageAlloc(ctx, s->C2SessId, needSz, &stVa, &stIova)) {
        u32 clrLen = (seqSz <= 0x1000U) ? seqSz : 0x1000U;
        xmemset(stVa, 0, clrLen);
        dsb_sy();
        s->EncSeqHdrStageIova = stIova;
        s->EncSeqHdrStageSize = needSz;
        s->EncSeqHdrStageVa   = stVa;
        submitIova = stIova;
        submitSz   = needSz;
    }
#endif
    /* Queue output BITSTREAM buffer so FW returns CODEC_CONFIG (0x100) -> synthesized 0x00011009 SeqHdrDone! */
    XlatSendC2Buf(ctx, s->C2SessId, HFI_BUFFER_BITSTREAM, HFI_PORT_BITSTREAM,
                  0U, submitIova, submitSz, 0U, 0U, 0ULL, HFI_BUF_HOST_FLAGS_CB_NON_SEC);
    DxkmWppLog("C2XLAT ENC_SEQHDR_TX: dx=%u kmd=0x%x stg=0x%x sz=0x%x",
               (u64)s->DxvaSessId, (u64)seqIova, (u64)submitIova, (u64)submitSz);
    *pRingBell = 1U;
}

static u32 XlatEncHasInflightOut(const XLAT_SESSION *s);
static void XlatEncRxPush(XLAT_CTX *ctx, u32 rxType, u32 dxvaId, const XLAT_ENC_RX_OUT *eo);
static __attribute__((noinline)) void XlatSendEncDrain(XLAT_CTX *ctx, u32 c2SessId);

static __attribute__((noinline)) void XlatHandleEncFrameLocked(XLAT_CTX *ctx, XLAT_SESSION *s,
                                                               const u8 *pl, u32 plSize, u32 *pRingBell) {
    if (!ctx || !s || plSize < 0x40U) return;
    u32 ptsHi    = *(const u32 *)(pl + 0x0CU);
    u32 ptsLo    = *(const u32 *)(pl + 0x10U);
    u32 cropW    = *(const u32 *)(pl + 0x14U);
    u32 cropH    = *(const u32 *)(pl + 0x18U);
    u32 inY      = *(const u32 *)(pl + 0x1CU);
    u32 inUV     = *(const u32 *)(pl + 0x20U);
    u32 outSzB   = *(const u32 *)(pl + 0x2CU);
    u32 outIova  = *(const u32 *)(pl + 0x30U);
    u32 outSzA   = *(const u32 *)(pl + 0x34U);
    u32 inTag    = *(const u32 *)(pl + 0x38U);
    u32 bEos     = *(const u32 *)(pl + 0x3CU);
    u64 pts      = ((u64)ptsHi << 32) | (u64)ptsLo;

    /* Derive exact linear NV12 plane stride/scanline from inUV-inY (PackOffset1) before first START! */
    if (!s->EncStarted && inY && inUV > inY && s->EncHeightY == 0U) {
        u32 is10P = (s->BitDepth >= 10U) ? 1U : 0U;
        u32 rwP   = s->Width ? s->Width : (cropW ? cropW : 1920U);
        u32 stP   = s->EncStrideY ? s->EncStrideY : (is10P ? XlatAlignUp(rwP * 2U, 512U) : XlatAlignUp(rwP, 128U));
        u32 ySpan = inUV - inY;
        if (stP > 0U && (ySpan % stP) == 0U) {
            u32 derHY = ySpan / stP;
            if (derHY >= (cropH ? cropH : 16U) && derHY <= 4352U) {
                s->EncStrideY  = stP;
                s->EncHeightY  = derHY;
                s->EncStrideUV = stP;
                s->EncHeightUV = (derHY + 1U) >> 1;
            }
        }
    }

    if (!s->EncStarted) {
        XlatStartEncSessionLocked(ctx, s, cropW, cropH);
    }

    u32 outMap  = outIova ? XlatLookupMappedSize(ctx, outIova, 0U) : 0U;
    if (outIova && !outMap) outMap = XlatLookupMappedSize(ctx, outIova, 1U);
    u32 outSize = outSzA ? outSzA : outSzB;
    if (outMap > outSize) outSize = outMap;
    outSize &= ~255U; /* FTB buffer_size 256B-aligned without exceeding allocation */

    s->FrameSeq++;
    u32 jSlot = (s->FrameSeq - 1U) & ENC_INFLIGHT_MSK;
    XLAT_ENC_JOB *job = &s->EncJobs[jSlot];
    job->InUse      = (outIova ? 1U : 0U) | (inY ? 2U : 0U);
    job->InputY     = inY;
    job->InputUV    = inUV;
    job->OutputIova = outIova;
    job->InputTag   = inTag;
    job->Pts        = pts;
    job->IsEos      = bEos;

    if ((s->PendTail - s->PendHead) < XLAT_FIFO_CAP) {
        u32 pSlot = s->PendTail & XLAT_FIFO_MASK;
        s->PendWaitMode[pSlot] = FENCE_WAIT_RAW;
        s->PendDpbIdx[pSlot]   = (u8)jSlot;
        s->PendBsSeq[pSlot]    = s->FrameSeq;
        s->PendTail++;
        s->PendingDecodeFrames = s->PendTail - s->PendHead;
    }
    ctx->FramesSubmitted++;

    if (outIova && outSize) {
        u32 outCb = XlatSelectCbFlag(ctx, HFI_BUFFER_BITSTREAM, outIova);
        XlatSendC2Buf(ctx, s->C2SessId, HFI_BUFFER_BITSTREAM, HFI_PORT_BITSTREAM,
                      jSlot, outIova, outSize, 0U, 0U, pts, outCb);
    }
    if (inY) {
        u32 is10  = (s->BitDepth >= 10U) ? 1U : 0U;
        u32 rw    = s->Width  ? s->Width  : (cropW ? cropW : 1920U);
        u32 rh    = s->Height ? s->Height : (cropH ? cropH : 1080U);
        u32 stY   = s->EncStrideY  ? s->EncStrideY  : (is10 ? XlatAlignUp(rw * 2U, 512U) : XlatAlignUp(rw, 128U));
        u32 hY    = s->EncHeightY  ? s->EncHeightY  : XlatAlignUp(rh, 32U);
        u32 stUV  = s->EncStrideUV ? s->EncStrideUV : stY;
        u32 hUV   = s->EncHeightUV ? s->EncHeightUV : ((hY + 1U) >> 1);
        u32 rawSz = stY * hY + stUV * hUV;
        u32 mapSz = XlatLookupMappedSize(ctx, inY, 1U);
        if (!mapSz) mapSz = XlatLookupMappedSize(ctx, inY, 0U);
        if (mapSz >= rawSz && mapSz > 0U) rawSz = mapSz;
        u32 rawCb = XlatSelectCbFlag(ctx, HFI_BUFFER_RAW, inY);
        u32 eosFl = bEos ? HFI_BUF_HOST_FLAG_EOS : 0U;
        XlatSendC2Buf(ctx, s->C2SessId, HFI_BUFFER_RAW, HFI_PORT_RAW,
                      jSlot, inY, rawSz, 0U, rawSz, pts, rawCb | eosFl);
        DxkmWppLog("C2XLAT ENC_TX: seq=%u in=0x%x out=0x%x sz=0x%x",
                   (u64)s->FrameSeq, (u64)inY, (u64)outIova, (u64)outSize);
    } else if (bEos) {
        if (XlatEncHasInflightOut(s)) {
            s->EncEosPending = 1U;
            s->EncDrainAcked = 1U;
            XlatSendEncDrain(ctx, s->C2SessId);
        } else {
            s->EncEosPending = 0U;
            s->EncDrainAcked = 0U;
            XlatEncRxPush(ctx, DXVA_CMD_ENC_EOS_V2, s->DxvaSessId, NULL);
            XlatNudgeIrq(ctx);
        }
    }
    *pRingBell = 1U;
}

static u32 XlatEncHasInflightOut(const XLAT_SESSION *s) {
    if (!s) return 0U;
    for (u32 i = 0U; i < MAX_ENC_INFLIGHT; i++) {
        if ((s->EncJobs[i].InUse & 1U) != 0U) return 1U;
    }
    return 0U;
}

static void XlatEncRxPush(XLAT_CTX *ctx, u32 rxType, u32 dxvaId, const XLAT_ENC_RX_OUT *eo) {
    if (!ctx || !rxType) return;
    /* Coalesce RAW input-release + BITSTREAM output-ready of the same job when both arrive before drain */
    if (rxType == DXVA_CMD_ENCODE_FRAME_V2 && eo) {
        u32 isRawOnly = (eo->OutputIova == 0U && eo->InputY != 0U) ? 1U : 0U;
        u32 isOutOnly = (eo->OutputIova != 0U && eo->InputY == 0U) ? 1U : 0U;
        if (isRawOnly || isOutOnly) {
            for (u32 pos = ctx->EncRxHead; pos != ctx->EncRxTail; pos++) {
                XLAT_ENC_RX_ITEM *it = &ctx->EncRxQ[pos & XLAT_ENC_RX_Q_MSK];
                if (it->RxType != DXVA_CMD_ENCODE_FRAME_V2 || it->DxvaId != dxvaId) continue;
                if (it->Out.InputTag && eo->InputTag && it->Out.InputTag != eo->InputTag) continue;
                if (isRawOnly && it->Out.OutputIova != 0U && it->Out.InputY == 0U) {
                    it->Out.InputY  = eo->InputY;
                    it->Out.InputUV = eo->InputUV;
                    if (!it->Out.InputTag) it->Out.InputTag = eo->InputTag;
                    return;
                }
                if (isOutOnly && it->Out.InputY != 0U && it->Out.OutputIova == 0U) {
                    it->Out.FrameType     = eo->FrameType;
                    it->Out.FilledLen     = eo->FilledLen;
                    it->Out.OutputIova    = eo->OutputIova;
                    it->Out.OutputRelIova = eo->OutputRelIova;
                    it->Out.Pts           = eo->Pts;
                    it->Out.Dts           = eo->Dts;
                    if (!it->Out.InputTag) it->Out.InputTag = eo->InputTag;
                    return;
                }
            }
        }
    }
    if ((ctx->EncRxTail - ctx->EncRxHead) >= XLAT_ENC_RX_Q_CAP) {
        ctx->EncRxHead++;
    }
    XLAT_ENC_RX_ITEM *slot = &ctx->EncRxQ[ctx->EncRxTail & XLAT_ENC_RX_Q_MSK];
    slot->RxType = rxType;
    slot->DxvaId = dxvaId;
    if (eo) {
        xmemcpy(&slot->Out, eo, sizeof(slot->Out));
    } else {
        xmemset(&slot->Out, 0, sizeof(slot->Out));
    }
    ctx->EncRxTail++;
}

static void XlatEncRxPurgeSess(XLAT_CTX *ctx, u32 dxvaId) {
    if (!ctx || ctx->EncRxHead == ctx->EncRxTail) return;
    u32 newTail = ctx->EncRxHead;
    for (u32 pos = ctx->EncRxHead; pos != ctx->EncRxTail; pos++) {
        u32 srcIdx = pos & XLAT_ENC_RX_Q_MSK;
        if (ctx->EncRxQ[srcIdx].DxvaId != dxvaId) {
            u32 dstIdx = newTail & XLAT_ENC_RX_Q_MSK;
            if (dstIdx != srcIdx) {
                xmemcpy(&ctx->EncRxQ[dstIdx], &ctx->EncRxQ[srcIdx], sizeof(XLAT_ENC_RX_ITEM));
            }
            newTail++;
        }
    }
    ctx->EncRxTail = newTail;
}

static __attribute__((noinline)) void XlatSendEncDrain(XLAT_CTX *ctx, u32 c2SessId) {
    XlatSendC2One(ctx, c2SessId, HFI_CMD_DRAIN,
                  HFI_HOST_FLAGS_INTR_REQUIRED | HFI_HOST_FLAGS_RESP_REQUIRED | HFI_HOST_FLAGS_NON_DISCARDABLE,
                  HFI_PAYLOAD_NONE, HFI_PORT_RAW, NULL, 0U);
}

static __attribute__((noinline)) void XlatBuildEncRxDonePkt(void *pOutBuf, u32 rxType, u32 dxvaId, const XLAT_ENC_RX_OUT *eo) {
    u32 paySz = 0x10U;
    if (rxType == DXVA_CMD_ENCODE_FRAME_V2) paySz = 0x44U;
    else if (rxType == DXVA_CMD_ENC_SEQ_HDR_V2) paySz = 0x18U;
    xmemset(pOutBuf, 0, sizeof(HFI_HDR) + sizeof(HFI_PKT) + paySz);
    HFI_HDR *oh = (HFI_HDR *)pOutBuf;
    HFI_PKT *op = (HFI_PKT *)((u8 *)pOutBuf + sizeof(HFI_HDR));
    u32 *ipl    = (u32 *)((u8 *)pOutBuf + sizeof(HFI_HDR) + sizeof(HFI_PKT));
    oh->size        = (u32)(sizeof(HFI_HDR) + sizeof(HFI_PKT) + paySz);
    oh->session_id  = dxvaId;
    oh->num_packets = 1U;
    op->size        = (u32)(sizeof(HFI_PKT) + paySz);
    op->type        = rxType;
    op->flags       = 1U; /* HFI_FW_FLAGS_SUCCESS */
    ipl[0] = paySz;
    ipl[1] = rxType;
    ipl[2] = dxvaId;
    ipl[3] = 0U; /* eErrorType = STATUS_SUCCESS */
    if (rxType == DXVA_CMD_ENC_SEQ_HDR_V2 && eo) {
        ipl[4] = eo->SeqHdrLen; /* [pEngine + 0x32F8] HeaderLen */
    } else if (rxType == DXVA_CMD_ENCODE_FRAME_V2 && eo) {
        /* Exact VedEncodeFrameDoneCallback layout @ pEngine + 0x32E8 (verified 0x1400da450..0x1400dac90) */
        ipl[4]  = eo->FrameType ? eo->FrameType : 2U; /* 1=IDR, 2=P, 4=B, 8=I */
        ipl[5]  = eo->FilledLen;
        ipl[6]  = eo->OutputIova;                     /* outputAvailable if non-zero */
        ipl[7]  = 0U;
        ipl[8]  = (u32)(eo->Dts >> 32);
        ipl[9]  = (u32)(eo->Dts & 0xFFFFFFFFULL);
        ipl[10] = (u32)(eo->Pts >> 32);
        ipl[11] = (u32)(eo->Pts & 0xFFFFFFFFULL);
        ipl[12] = eo->InputY;                         /* inputReleased requires BOTH InputY & InputUV != 0! */
        ipl[13] = eo->InputUV;
        ipl[14] = eo->InputTag;
        ipl[15] = eo->OutputRelIova;                  /* outputReleased if non-zero */
        ipl[16] = 0U;                                 /* LTR */
    }
}

/* ============================================================================
 * v131/v132 D1/D3/D4A Helpers: Atomic Deferred Decode Drain + DRC Port Reconfigure
 * ============================================================================ */
static __attribute__((noinline)) void XlatTryDrainDefDecLocked(XLAT_CTX *ctx, XLAT_SESSION *s, u32 *pNeedBell) {
    if (!ctx || !s || s->IsEncode || s->State >= 5U) return;
    while (s->DefDecHead != s->DefDecTail) {
        if (s->State == 3U || s->DrcPending) break; /* Hold frames while mid-stream DRC STOP(RAW) is in flight */
        XLAT_DEF_DEC *d = &s->DefDecQ[s->DefDecHead & XLAT_FIFO_MASK];
        if (s->State < 4U) {
            /* Pre-1st-IPSC (State == 2): submit BITSTREAM now and hold RAW in PendingRawQueue.
             * v187_v26: Hold subsequent frames in DefDecQ once 1 frame is queued in PendingRawQueue
             * so IPSC drain never bursts 2+ RAW buffers onto HFI_PORT_RAW simultaneously. */
            if (s->PendingRawTail != s->PendingRawHead) break;
            if (d->CfgIova && d->CfgLen) {
                XlatSendC2Buf(ctx, s->C2SessId, HFI_BUFFER_BITSTREAM, HFI_PORT_BITSTREAM,
                              0U, d->CfgIova, d->CfgAlloc, 0U, d->CfgLen, 0ULL,
                              HFI_BUF_HOST_FLAG_CODEC_CONFIG);
            }
            XlatSendC2Buf(ctx, s->C2SessId, HFI_BUFFER_BITSTREAM, HFI_PORT_BITSTREAM,
                          d->BsIdx, d->TxIova, d->TxAlloc, d->TxOff, d->TxFill, (u64)d->FrameSeq, 0U);
            s->SubmittedBsSeq = d->FrameSeq;
            if (d->QueueRaw) {
                if (d->IsOpbSplit) {
                    if (d->OpbIova && d->OpbSize && (s->PendingRawTail - s->PendingRawHead) < XLAT_FIFO_CAP) {
                        u32 qSlot = s->PendingRawTail & XLAT_FIFO_MASK;
                        s->PendingRawQueue[qSlot] = d->OpbSlot;
                        s->PendingOpbIova[qSlot]  = d->OpbIova;
                        s->PendingOpbSize[qSlot]  = d->OpbSize;
                        s->PendingRawTail++;
                    }
                } else {
                    u32 dup = 0U;
                    for (u32 q = s->PendingRawHead; q != s->PendingRawTail; q++) {
                        if (s->PendingRawQueue[q & XLAT_FIFO_MASK] == (u8)d->DpbIdx) { dup = 1U; break; }
                    }
                    if (!dup && (s->PendingRawTail - s->PendingRawHead) < XLAT_FIFO_CAP) {
                        s->PendingRawQueue[s->PendingRawTail & XLAT_FIFO_MASK] = (u8)d->DpbIdx;
                        s->PendingRawTail++;
                    }
                }
            }
            s->DefDecHead++;
            *pNeedBell = 1U;
            continue;
        }
        /* Running (State == 4): enforce 1:1 BS+RAW atomic readiness (ZERO FIFO shift, ZERO live RO overwrite!) */
        /* v187_v14 AV1-3b: Drain barrier across AV1 KEY_FRAME/SWITCH_FRAME/SeqHdr boundaries so
         * no pipelined multi-frame AltRef burst overlaps a KEY_FRAME boundary on PORT_RAW! */
        if (s->Av1BarrierInFlight) {
            if (s->RawInFlightMask != 0U) break;
            s->Av1BarrierInFlight = 0U;
        }
        /* v187_v26: Serialize ALL OPB/PrivDpb frames 1-in-flight on HFI_PORT_RAW so Iris35
         * multi-pipe VPP can never complete two pipelined B-frames/OPB frames out-of-order
         * and swap DXVA output textures (fixes HEVC/H.264/AV1/VP9 frame-swap stutter!). */
        if ((d->DrainBarrier || ((s->PrivDpbActive || d->IsOpbSplit) && d->QueueRaw)) &&
            s->RawInFlightMask != 0U) break;
        if (d->QueueRaw) {
            if (d->IsOpbSplit) {
                u32 rawBit = 1U << (d->OpbSlot & 31U);
                if ((s->RawInFlightMask & rawBit) != 0U) break;
            } else {
                u32 rawBit = (d->DpbIdx < 32U) ? (1U << d->DpbIdx) : 0U;
                if (rawBit && (s->RawInFlightMask & rawBit) != 0U) break;
                if (rawBit && !s->PrivDpbActive && (s->RawReadOnlyMask & rawBit) != 0U) {
                    /* v132 D3b: Gate RO_DRAIN_REUSE strictly on submitted bitstream completion
                     * (LastBsDoneSeq < SubmittedBsSeq), NEVER on Fence[] (which contains both
                     * DefDecQ's own unsubmitted FENCE_WAIT_RAW and B-frame reorder holds). Once
                     * LastBsDoneSeq >= SubmittedBsSeq, every submitted decode pass on Xtensa has
                     * finished reading references -> deadlock-safe & corruption-free reuse! */
                    u32 pipeBusy = (s->LastBsDoneSeq < s->SubmittedBsSeq) ? 1U : 0U;
                    if (pipeBusy) break;
                    u32 roFl = (d->DpbIdx < s->DpbCount ? s->DpbCbFlag[d->DpbIdx] : 0U) | HFI_BUF_HOST_FLAG_READONLY;
                    DxkmWppLog("C2XLAT RO_DRAIN_REUSE: c=%u dpb=%u seq=%u fl=0x%x",
                               (u64)s->Codec, (u64)d->DpbIdx, (u64)d->FrameSeq, (u64)roFl);
                    /* v135: Keep RawReadOnlyMask[d->DpbIdx] set until XlatSendRawBuf() atomically
                     * attaches HFI_BUF_HOST_FLAG_READONLY (0x10) and clears the bit. */
                }
            }
        }
        if (d->CfgIova && d->CfgLen) {
            XlatSendC2Buf(ctx, s->C2SessId, HFI_BUFFER_BITSTREAM, HFI_PORT_BITSTREAM,
                          0U, d->CfgIova, d->CfgAlloc, 0U, d->CfgLen, 0ULL,
                          HFI_BUF_HOST_FLAG_CODEC_CONFIG);
        }
        XlatSendC2Buf(ctx, s->C2SessId, HFI_BUFFER_BITSTREAM, HFI_PORT_BITSTREAM,
                      d->BsIdx, d->TxIova, d->TxAlloc, d->TxOff, d->TxFill, (u64)d->FrameSeq, 0U);
        s->SubmittedBsSeq = d->FrameSeq;
        if (d->QueueRaw) {
            if (d->IsOpbSplit) {
                XlatQueueNewOpbDpbs(ctx, s);
                if (d->OpbIova && d->OpbSize) {
                    u32 oi = d->OpbSlot & 31U;
                    s->RawInFlightMask |= (1U << oi);
                    XlatSendOpbRawBuf(ctx, s, oi, d->OpbIova, d->OpbSize);
                }
            } else if (d->DpbIdx < s->DpbCount && s->DpbIova[d->DpbIdx]) {
                s->RawInFlightMask |= (1U << d->DpbIdx);
                XlatSendRawBuf(ctx, s, d->DpbIdx);
            }
        }
        if (d->DrainBarrier && d->QueueRaw) {
            s->Av1BarrierInFlight = 1U;
        }
        s->DefDecHead++;
        *pNeedBell = 1U;
    }
}

#if XLAT_ENABLE_AV1
static void XlatArmAv1HoldTimerLocked(XLAT_CTX *ctx) {
#ifndef XLAT_HOST_TEST
    if (ctx && ctx->Av1HoldTimerInited && IAT_KeSetTimer && !ctx->ShuttingDown) {
        long long due = -500000LL; /* 50 ms for hidden AltRefs */
        for (u32 i = 0U; i < MAX_SESSIONS; i++) {
            const XLAT_SESSION *c = &ctx->Sess[i];
            if (c->InUse && c->Codec == HFI_CODEC_DECODE_AV1 &&
                c->Av1Hold.Active && c->Av1Hold.ShowFrame != 0U) {
                due = -120000LL; /* 12 ms for shown frames */
                break;
            }
        }
        (void)IAT_KeSetTimer(&ctx->Av1HoldTimer, due, &ctx->Av1HoldDpc);
    }
#else
    (void)ctx;
#endif
}

static void XlatCancelAv1HoldTimerLocked(XLAT_CTX *ctx) {
#ifndef XLAT_HOST_TEST
    if (ctx && ctx->Av1HoldTimerInited && IAT_KeCancelTimer) {
        (void)IAT_KeCancelTimer(&ctx->Av1HoldTimer);
    }
#else
    (void)ctx;
#endif
}

static void XlatCancelAv1HoldTimerIfIdleLocked(XLAT_CTX *ctx) {
    if (!ctx) return;
    for (u32 i = 0U; i < MAX_SESSIONS; i++) {
        const XLAT_SESSION *c = &ctx->Sess[i];
        if (c->InUse && c->Codec == HFI_CODEC_DECODE_AV1 && c->Av1Hold.Active) {
            return;
        }
    }
    XlatCancelAv1HoldTimerLocked(ctx);
}

static void XlatAv1DiscardHeldLocked(XLAT_CTX *ctx, XLAT_SESSION *s) {
    if (!ctx || !s || !s->Av1Hold.Active) return;
    u32 rawIova = s->Av1Hold.RawIova;
    s->Av1Hold.Active  = 0U;
    s->Av1Hold.RawIova = 0U;
    s->Av1Hold.RawVa   = NULL;
    if (rawIova) {
        XlatStageReleaseByIova(ctx, rawIova);
    }
    XlatCancelAv1HoldTimerIfIdleLocked(ctx);
}

static void XlatLogAv1Hdr(u32 seq, const AV1_XLAT_STATE *st) {
    if (!st) return;
    if (seq <= 32U || (seq & 15U) == 0U) {
        DxkmWppLog("C2XLAT AV1_H1: seq=%u wh=0x%x cf=0x%x ff=0x%x",
                   (u64)seq, (u64)st->lastDiag[0], (u64)st->lastDiag[1], (u64)st->lastDiag[2]);
        DxkmWppLog("C2XLAT AV1_H2: seq=%u lr=0x%x qs=0x%x misc=0x%x",
                   (u64)seq, (u64)st->lastDiag[3], (u64)st->lastDiag[4], (u64)st->lastDiag[5]);
        DxkmWppLog("C2XLAT AV1_H3: seq=%u t=0x%x vr=0x%x dm=0x%x",
                   (u64)seq, (u64)st->lastDiag[6], (u64)st->lastDiag[7], (u64)st->lastDiag[8]);
    }
}

static __attribute__((noinline)) void XlatAv1CommitHeldLocked(
    XLAT_CTX *ctx, XLAT_SESSION *s, s32 exactRefresh, u32 *pRingBell
) {
    if (!ctx || !s || !s->Av1Hold.Active) return;
    XLAT_AV1_HOLD *h = &s->Av1Hold;
    u32 maxOut = h->FilledLen + 4096U + h->NumTiles * 8U;
    u8 *stVa = NULL;
    u32 stIova = 0U;
    u32 txIova = 0U, txAlloc = 0U, txFill = 0U;
    u32 usePrivDpb = (s->OpbSplitActive || s->PrivDpbActive) ? 1U : 0U;
    u32 prevMiss = s->Av1State.av1RefMisses;
    if (exactRefresh >= 0) s->Av1HoldExactHits++;
    else                   s->Av1HoldTimerFlushes++;

    if (h->RawVa && h->FilledLen > 0U && h->NumTiles > 0U &&
        XlatStageAlloc(ctx, s->C2SessId, maxOut, &stVa, &stIova)) {
        u32 obuLen = XlatSynthAv1FrameEx(h->Pp, h->Tiles, h->NumTiles, s->PscFilmGrain,
                                         h->EmitSeq, usePrivDpb, exactRefresh,
                                         &s->Av1State, h->RawVa, h->FilledLen, stVa, maxOut);
        if (s->Av1State.av1RefMisses > prevMiss) {
            DxkmWppLog("C2XLAT AV1_REF_MISS: seq=%u delta=%u tot=%u dpb=%u",
                       (u64)h->FrameSeq, (u64)(s->Av1State.av1RefMisses - prevMiss),
                       (u64)s->Av1State.av1RefMisses, (u64)h->DpbIdx);
        }
        if (exactRefresh < 0) {
            DxkmWppLog("C2XLAT AV1_HOLD_TMO: seq=%u dpb=%u miss=%u tot=%u",
                       (u64)h->FrameSeq, (u64)h->DpbIdx,
                       (u64)(s->Av1State.av1RefMisses - prevMiss), (u64)s->Av1HoldTimerFlushes);
        }
        if (obuLen > 0U) {
            dsb_sy();
            XlatLogAv1Hdr(h->FrameSeq, &s->Av1State);
            s->Av1SeqValid = 1U;
            s->Av1SeqHash  = h->SeqHash;
            txIova  = stIova;
            txAlloc = XlatAlignUp(obuLen, 256U);
            txFill  = obuLen;
        } else {
            XlatStageReleaseByIova(ctx, stIova);
            DxkmWppLog("C2XLAT AV1_HOLD_FB: seq=%u obu=0 len=%u tiles=%u",
                       (u64)h->FrameSeq, (u64)h->FilledLen, (u64)h->NumTiles, 0ULL);
        }
    } else {
        DxkmWppLog("C2XLAT AV1_HOLD_FB: seq=%u st=%u len=%u tiles=%u",
                   (u64)h->FrameSeq, (u64)ctx->StageState, (u64)h->FilledLen, (u64)h->NumTiles);
    }

    u32 holdRawIova = h->RawIova;
    u32 holdSeq     = h->FrameSeq;
    u32 holdDpb     = h->DpbIdx;
    u32 holdOpb     = h->OpbIova;
    u32 holdEffShow = h->EffectiveShow;
    u32 holdEmitSeq = h->EmitSeq;
    u32 holdFt      = h->FrameType;
    u32 holdW       = av1_rd32(h->Pp + 0x000);
    u32 holdH       = av1_rd32(h->Pp + 0x004);
    u32 holdFill    = h->FilledLen;
    h->Active  = 0U;
    h->RawIova = 0U;
    h->RawVa   = NULL;

    if (txIova != 0U) {
        if (holdRawIova) XlatStageReleaseByIova(ctx, holdRawIova);
    } else {
        txIova  = holdRawIova;
        txAlloc = XlatAlignUp(holdFill, 256U);
        txFill  = holdFill;
    }

    u32 bsIdx = 1U + ((holdSeq - 1U) % 31U);
    XLAT_DEF_DEC dItem;
    xmemset(&dItem, 0, sizeof(dItem));
    dItem.BsIdx        = bsIdx;
    dItem.TxIova       = txIova;
    dItem.TxAlloc      = txAlloc;
    dItem.TxOff        = 0U;
    dItem.TxFill       = txFill;
    dItem.FrameSeq     = holdSeq;
    dItem.DpbIdx       = holdDpb;
    dItem.IsOpbSplit   = s->OpbSplitActive ? 1U : 0U;
    dItem.DrainBarrier = (holdFt == 0U || holdFt == 3U || holdEmitSeq) ? 1U : 0U;

    if (s->OpbSplitActive) {
        if (holdOpb && holdEffShow) {
            u32 opbSlot = (holdSeq - 1U) & 31U;
            u32 is10Opb = (s->BitDepth >= 10U || s->DpbFmtCode == 0xC002U || s->OpbFmtCode == 0xC002U) ? 1U : 0U;
            u32 stY     = s->OpbStrideY  ? s->OpbStrideY  : (is10Opb ? XlatAlignUp(holdW * 2U, 512U) : XlatAlignUp(holdW, 128U));
            u32 hY      = s->OpbHeightY  ? s->OpbHeightY  : XlatAlignUp(holdH, 32U);
            u32 stUV    = s->OpbStrideUV ? s->OpbStrideUV : stY;
            u32 hUV     = s->OpbHeightUV ? s->OpbHeightUV : ((hY + 1U) >> 1);
            u32 calcSz  = stY * hY + stUV * hUV;
            u32 mapSz   = XlatLookupMappedSize(ctx, holdOpb, 1U);
            u32 opbSz   = (mapSz >= calcSz && mapSz > 0U) ? mapSz : (calcSz ? calcSz : s->DpbSize);
            dItem.OpbSlot  = (u8)opbSlot;
            dItem.OpbIova  = holdOpb;
            dItem.OpbSize  = opbSz;
            dItem.QueueRaw = 1U;
        }
    } else {
        u32 rawIova = (holdDpb < s->DpbCount) ? s->DpbIova[holdDpb] : 0U;
        u32 skipHiddenRaw = ((s->PrivDpbActive || s->FgSplitActive) && !holdEffShow) ? 1U : 0U;
        if (rawIova && holdDpb < 32U && !skipHiddenRaw) {
            dItem.QueueRaw = 1U;
        }
    }

    if ((s->DefDecTail - s->DefDecHead) < XLAT_FIFO_CAP) {
        s->DefDecQ[s->DefDecTail & XLAT_FIFO_MASK] = dItem;
        s->DefDecTail++;
    }
    XlatTryDrainDefDecLocked(ctx, s, pRingBell);
    DxkmWppLog("C2XLAT TX_FRAME: c=%u seq=%u dpb=%u opb=0x%x",
               (u64)s->Codec, (u64)holdSeq, (u64)((holdDpb << 8) | holdEffShow), (u64)holdOpb);
}

#ifndef XLAT_HOST_TEST
static void XlatAv1HoldDpc(void *Dpc, void *DeferredContext, void *Arg1, void *Arg2) {
    (void)Dpc; (void)Arg1; (void)Arg2;
    XLAT_CTX *ctx = (XLAT_CTX *)DeferredContext;
    if (!ctx) return;
    PFN_KeAcquireSpinLockRaiseToDpc acqFn = IAT_KeAcquireSpinLockRaiseToDpc;
    PFN_KeReleaseSpinLock           relFn = IAT_KeReleaseSpinLock;
    u8 irql = acqFn ? acqFn(&ctx->Lock) : 0U;
    if (ctx->ShuttingDown || !ctx->SysInited || XlatVpuIsOff()) {
        if (relFn) relFn(&ctx->Lock, irql);
        return;
    }
    u32 needBell = 0U;
    for (u32 i = 0U; i < MAX_SESSIONS; i++) {
        XLAT_SESSION *s = &ctx->Sess[i];
        if (s->InUse && s->Codec == HFI_CODEC_DECODE_AV1 && s->State == 4U &&
            s->SysGen == ctx->SysGen && s->Av1Hold.Active &&
            s->RawInFlightMask == 0U && s->DefDecHead == s->DefDecTail) {
            XlatAv1CommitHeldLocked(ctx, s, -1, &needBell);
        }
    }
    void *eng = ctx->Engine;
    if (XlatVpuIsOff()) needBell = 0U;
    if (relFn) relFn(&ctx->Lock, irql);
    if (needBell && eng) {
        XlatRingDoorbell(eng);
    }
}
#endif
#endif

static __attribute__((noinline)) void XlatReleaseRawPortDpbs(XLAT_CTX *ctx, XLAT_SESSION *s) {
    if (!ctx || !s) return;
    if (s->OpbSplitActive && !s->PrivDpbActive) {
        for (u32 i = 0U; i < MAX_DPB; i++) {
            u32 iova = s->OpbDpbSentIova[i];
            if (iova && s->DpbSize) {
                u32 cb = s->DpbCbFlag[i] ? s->DpbCbFlag[i] : XlatSelectCbFlag(ctx, HFI_BUFFER_DPB, iova);
                XlatSendC2Buf(ctx, s->C2SessId, HFI_BUFFER_DPB, HFI_PORT_RAW,
                              i, iova, s->DpbSize, 0U, 0U, 0ULL, cb | HFI_BUF_HOST_FLAG_RELEASE);
            }
            s->OpbDpbSentIova[i] = 0U;
        }
    }
#if XLAT_ENABLE_HEVC || XLAT_ENABLE_AV1
    if (s->PrivDpbCount > 0U && s->PrivDpbBaseIova && s->PrivDpbSlotSize) {
        for (u32 di = 0U; di < s->PrivDpbCount && di < MAX_DPB; di++) {
            XlatSendC2Buf(ctx, s->C2SessId, HFI_BUFFER_DPB, HFI_PORT_RAW,
                          di, s->PrivDpbBaseIova + di * s->PrivDpbSlotSize, s->PrivDpbSlotSize,
                          0U, 0U, 0ULL, HFI_BUF_HOST_FLAGS_CB_NON_SEC_PXL | HFI_BUF_HOST_FLAG_RELEASE);
        }
        XlatPixPoolFreeLocked(ctx, s);
    }
#endif
    s->RawInFlightMask    = 0U;
    s->RawReadOnlyMask    = 0U;
    s->Av1BarrierInFlight = 0U;
}

#if XLAT_ENABLE_HEVC || XLAT_ENABLE_AV1
static u32 XlatCalcUbwcDpbSize(u32 rw, u32 rh, u32 is10Bit) {
    u32 stY, scY, scUV, msY, mscY, msUV, mscUV;
    if (is10Bit) {
        u32 w192 = ((rw + 191U) / 192U) * 192U;
        stY   = XlatAlignUp((w192 * 4U) / 3U, 256U);
        scY   = XlatAlignUp(rh, 16U);
        scUV  = XlatAlignUp((rh + 1U) >> 1, 16U);
        msY   = XlatAlignUp((rw + 47U) / 48U, 64U);
        mscY  = XlatAlignUp((rh + 3U) / 4U, 16U);
        msUV  = XlatAlignUp((((rw + 1U) >> 1) + 23U) / 24U, 64U);
        mscUV = XlatAlignUp((((rh + 1U) >> 1) + 3U) / 4U, 16U);
    } else {
        stY   = XlatAlignUp(rw, 128U);
        scY   = XlatAlignUp(rh, 32U);
        scUV  = XlatAlignUp((rh + 1U) >> 1, 32U);
        msY   = XlatAlignUp((rw + 31U) / 32U, 64U);
        mscY  = XlatAlignUp((rh + 7U) / 8U, 16U);
        msUV  = XlatAlignUp((((rw + 1U) >> 1) + 15U) / 16U, 64U);
        mscUV = XlatAlignUp((((rh + 1U) >> 1) + 7U) / 8U, 16U);
    }
    return XlatAlignUp(stY * scY, 4096U) + XlatAlignUp(msY * mscY, 4096U) +
           XlatAlignUp(stY * scUV, 4096U) + XlatAlignUp(msUV * mscUV, 4096U);
}

static u32 XlatCalcAv1PartialSize(u32 w, u32 h) {
    u32 aw = XlatAlignUp(w, 128U);
    u32 ah = XlatAlignUp(h, 128U);
    u32 s8  = XlatCalcUbwcDpbSize(aw, ah, 0U);
    u32 s10 = XlatCalcUbwcDpbSize(aw, ah, 1U);
    return XlatAlignUp((s10 > s8) ? s10 : s8, 4096U);
}
#endif

static __attribute__((noinline)) void XlatConfigAndStartRawPort(XLAT_CTX *ctx, XLAT_SESSION *s, u32 *pNeedBell) {
    u32 bdVal = (s->BitDepth >= 10U) ? 10U : 8U;
    XLAT_PORT_CFG ocfg;
    ocfg.vals[0] = s->PscRes ? s->PscRes : ((s->Width << 16) | (s->Height & 0xFFFFU));
    ocfg.vals[1] = s->PscBitDepth ? s->PscBitDepth : ((bdVal << 16) | bdVal);
    ocfg.vals[2] = s->PscMinOut ? s->PscMinOut : ((s->Codec == HFI_CODEC_DECODE_VP9) ? 9U : 4U);
    ocfg.vals[3] = s->PscProfile;
    ocfg.vals[4] = s->PscLevel;
    ocfg.vals[5] = s->PscCodedFrames ? s->PscCodedFrames : 1U;
    ocfg.vals[6] = s->PscPocType;
    ocfg.vals[7] = s->PscColorInfo ? s->PscColorInfo : (3U | (5U << 26));
    ocfg.vals[8] = 0U;
    ocfg.crop[0] = s->PscCrop[0];
    ocfg.crop[1] = s->PscCrop[1];
    u32 rw       = (ocfg.vals[0] >> 16) & 0xFFFFU;
    u32 rh       = ocfg.vals[0] & 0xFFFFU;
    u32 is10Bit  = ((ocfg.vals[1] & 0xFFFFU) >= 10U) ? 1U : 0U;
    if (rw && rh) {
        s->Width  = rw;
        s->Height = rh;
    }
    s->BitDepth = is10Bit ? 10U : 8U;

    u32 fmt        = (is10Bit || s->DpbFmtCode == 0xC002U) ? HFI_COLOR_FMT_TP10_UBWC : HFI_COLOR_FMT_NV12_UBWC;
    u32 opbEn      = 0U;
    u32 privDpbCnt = 0U;
    if (s->OpbSplitActive) {
        opbEn = 1U;
        if (s->OpbNumPlanes != 4U) {
            fmt = (is10Bit || s->DpbFmtCode == 0xC002U || s->OpbFmtCode == 0xC002U) ? HFI_COLOR_FMT_P010 : HFI_COLOR_FMT_NV12;
        }
    } else {
        /* v131 D1: Respect KMD Linear NV12/P010 DPB allocation if VedSetPlaneInfo(bufType=2) reports 2 planes */
        if (s->DpbPlaneValid && s->DpbNumPlanes == 2U) {
            fmt = (is10Bit || s->DpbFmtCode == 0xC002U) ? HFI_COLOR_FMT_P010 : HFI_COLOR_FMT_NV12;
        }
    }
#if XLAT_ENABLE_HEVC || XLAT_ENABLE_AV1
    XlatPixPoolFreeLocked(ctx, s);
    /* v136 + v187_v20: Native CB_1947 PixDpbPool Split-DPB for:
     *   1) ALL codecs (including VP9 8b/10b!) whenever OpbSplitActive==1 (eliminates lazy KMD DpbIova[]
     *      starvation where cnt=1..4 < minOut=7..11 caused 15s TDR resets on VP9-10b & HEVC-10b!), AND
     *   2) HEVC / H.264 / AV1 in non-OPB mode (VP9 non-OPB stays Unified + v135 RO).
     * Emergency kill-switch: gXlatSlot.Flags bit 3 (0x8) disables PixDpbPool Split-DPB. */
    if ((gXlatSlot.Flags & 8U) == 0U &&
        (s->OpbSplitActive || s->Codec != HFI_CODEC_DECODE_VP9) &&
        __atomic_load_n(&ctx->PixPoolState, __ATOMIC_ACQUIRE) == 2U && ctx->PixPoolIova) {
        u32 ubwcSz   = (rw && rh) ? XlatCalcUbwcDpbSize(rw, rh, is10Bit) : 0U;
        u32 dpbFloor = (s->DpbSize > ubwcSz) ? s->DpbSize : ubwcSz;
        u32 slotSz   = dpbFloor ? XlatAlignUp(dpbFloor, 0x1000U) : 0U;
        u32 minNeed  = (ocfg.vals[2] >= 4U) ? ocfg.vals[2] : 4U;
        u32 wantCnt  = (minNeed + 1U <= MAX_DPB) ? (minNeed + 1U) : MAX_DPB;
        if (slotSz) {
            u32 tryCnts[2] = { wantCnt, minNeed };
            for (u32 ti = 0U; ti < 2U; ti++) {
                u32 tc = tryCnts[ti];
                if (ti == 1U && tc == tryCnts[0]) break;
                u32 totalBytes = tc * slotSz;
                if (totalBytes / slotSz != tc) continue;
                u32 privBase = XlatPixPoolAllocLocked(ctx, s, totalBytes);
                if (privBase != 0U) {
                    opbEn              = 1U;
                    privDpbCnt         = tc;
                    s->PrivDpbActive   = 1U;
                    s->PrivDpbBaseIova = privBase;
                    s->PrivDpbSlotSize = slotSz;
#if XLAT_ENABLE_AV1
                    if (s->Codec == HFI_CODEC_DECODE_AV1) s->FgSplitActive = 1U;
#endif
                    break;
                }
            }
        }
    }
#endif

    DxkmWppLog("C2XLAT IPSC: c=%u res=0x%x minOut=%u fmt=%u",
               (u64)s->Codec, (u64)ocfg.vals[0], (u64)ocfg.vals[2], (u64)((opbEn << 8) | fmt));

    XlatSendProp(ctx, s->C2SessId, HFI_PROP_BUFFER_HOST_MAX_COUNT & 0xFFU, HFI_PAYLOAD_U32,      HFI_PORT_RAW, 32U);
    XlatSendProp(ctx, s->C2SessId, HFI_PROP_OPB_ENABLE & 0xFFU,            HFI_PAYLOAD_U32,      HFI_PORT_RAW, opbEn);
    XlatSendProp(ctx, s->C2SessId, HFI_PROP_COLOR_FORMAT & 0xFFU,          HFI_PAYLOAD_U32_ENUM, HFI_PORT_RAW, fmt);
    if (fmt == HFI_COLOR_FMT_NV12 || fmt == HFI_COLOR_FMT_P010) {
        u32 lw = rw, lh = rh;
        u32 kStY  = s->OpbSplitActive ? s->OpbStrideY  : (s->DpbPlaneValid ? s->DpbStrideY  : 0U);
        u32 kHY   = s->OpbSplitActive ? s->OpbHeightY  : (s->DpbPlaneValid ? s->DpbHeightY  : 0U);
        u32 kStUV = s->OpbSplitActive ? s->OpbStrideUV : (s->DpbPlaneValid ? s->DpbStrideUV : 0U);
        u32 kHUV  = s->OpbSplitActive ? s->OpbHeightUV : (s->DpbPlaneValid ? s->DpbHeightUV : 0U);
        u32 isP010 = (fmt == HFI_COLOR_FMT_P010) ? 1U : 0U;
        u32 minStY = isP010 ? (lw * 2U) : lw;
        u32 useKmd = (kStY >= minStY && kHY >= lh && kStY > 0U && kHY > 0U) ? 1U : 0U;
        /* v187_v20: Linux iris_hfi_gen2_command.c:520 + iris_hfi_gen2_response.c:558:
         * HFI_PROP_LINEAR_STRIDE_SCANLINE expects PIXEL stride (not bytesperline) for HFI_COLOR_FMT_P010!
         * KMD VedSetPlaneInfo passes byte stride (0xA00=2560 for 1280px P010); halve to pixel stride (0x500=1280)
         * so Iris35 FW does NOT double-stride (5120 B/row -> 5.65 MB overflow + half-luma + TDR)! */
        u32 stY  = useKmd ? (isP010 ? (kStY >> 1) : kStY) : XlatAlignUp(lw, 128U);
        u32 hY   = useKmd ? kHY   : XlatAlignUp(lh, 32U);
        u32 stUV = (useKmd && kStUV) ? (isP010 ? (kStUV >> 1) : kStUV) : stY;
        u32 hUV  = (useKmd && kHUV)  ? kHUV  : ((hY + 1U) >> 1);
        u32 lin[2] = { (stY << 16) | (hY & 0xFFFFU), (stUV << 16) | (hUV & 0xFFFFU) };
        XlatSendC2One(ctx, s->C2SessId, HFI_PROP_LINEAR_STRIDE_SCANLINE, HFI_HOST_FLAGS_NONE,
                      HFI_PAYLOAD_64_PACKED, HFI_PORT_RAW, lin, sizeof(lin));
        DxkmWppLog("C2XLAT LIN_STRIDE: y=0x%x uv=0x%x kmd=%u", (u64)lin[0], (u64)lin[1], (u64)useKmd, 0);
    }

    /* v131 D1: Emit HFI_PROP_UBWC_STRIDE_SCANLINE using exact KMD VedSetPlaneInfo(bufType=2/3)
     * strides/scanlines/meta whenever captured and valid for (rw, rh), falling back to Iris35 formulas! */
    if (rw && rh && (fmt == HFI_COLOR_FMT_NV12_UBWC || fmt == HFI_COLOR_FMT_TP10_UBWC)) {
        u32 stY, scY, stUV, scUV, msY, mscY, msUV, mscUV;
        if (is10Bit) {
            u32 w192 = ((rw + 191U) / 192U) * 192U;
            stY   = XlatAlignUp((w192 * 4U) / 3U, 256U);
            scY   = XlatAlignUp(rh, 16U);
            stUV  = stY;
            scUV  = XlatAlignUp((rh + 1U) >> 1, 16U);
            msY   = XlatAlignUp((rw + 47U) / 48U, 64U);
            mscY  = XlatAlignUp((rh + 3U) / 4U, 16U);
            msUV  = XlatAlignUp((((rw + 1U) >> 1) + 23U) / 24U, 64U);
            mscUV = XlatAlignUp((((rh + 1U) >> 1) + 3U) / 4U, 16U);
        } else {
            stY   = XlatAlignUp(rw, 128U);
            scY   = XlatAlignUp(rh, 32U);
            stUV  = stY;
            scUV  = XlatAlignUp((rh + 1U) >> 1, 32U);
            msY   = XlatAlignUp((rw + 31U) / 32U, 64U);
            mscY  = XlatAlignUp((rh + 7U) / 8U, 16U);
            msUV  = XlatAlignUp((((rw + 1U) >> 1) + 15U) / 16U, 64U);
            mscUV = XlatAlignUp((((rh + 1U) >> 1) + 7U) / 8U, 16U);
        }
        u32 useKmdUbwc = 0U;
        if (s->OpbSplitActive && s->OpbNumPlanes >= 4U && s->OpbStrideY >= rw && s->OpbHeightY >= rh) {
            stY = s->OpbStrideY; scY = s->OpbHeightY;
            if (s->OpbStrideUV)    stUV  = s->OpbStrideUV;
            if (s->OpbHeightUV)    scUV  = s->OpbHeightUV;
            if (s->OpbMetaStrideY) msY   = s->OpbMetaStrideY;
            if (s->OpbMetaHeightY) mscY  = s->OpbMetaHeightY;
            if (s->OpbMetaStrideUV) msUV = s->OpbMetaStrideUV;
            if (s->OpbMetaHeightUV) mscUV = s->OpbMetaHeightUV;
            useKmdUbwc = 2U;
        } else if (!s->OpbSplitActive && s->DpbPlaneValid && s->DpbNumPlanes >= 4U &&
                   s->DpbStrideY >= rw && s->DpbHeightY >= rh) {
            stY = s->DpbStrideY; scY = s->DpbHeightY;
            if (s->DpbStrideUV)    stUV  = s->DpbStrideUV;
            if (s->DpbHeightUV)    scUV  = s->DpbHeightUV;
            if (s->DpbMetaStrideY) msY   = s->DpbMetaStrideY;
            if (s->DpbMetaHeightY) mscY  = s->DpbMetaHeightY;
            if (s->DpbMetaStrideUV) msUV = s->DpbMetaStrideUV;
            if (s->DpbMetaHeightUV) mscUV = s->DpbMetaHeightUV;
            useKmdUbwc = 1U;
        }
        u32 ubwc[4] = {
            (stY << 16) | (scY & 0xFFFFU),
            (stUV << 16) | (scUV & 0xFFFFU),
            (msY << 16) | (mscY & 0xFFFFU),
            (msUV << 16) | (mscUV & 0xFFFFU)
        };
        XlatSendC2One(ctx, s->C2SessId, HFI_PROP_UBWC_STRIDE_SCANLINE, HFI_HOST_FLAGS_NONE,
                      HFI_PAYLOAD_U32_ARRAY, HFI_PORT_RAW, ubwc, sizeof(ubwc));
        DxkmWppLog("C2XLAT UBWC_STRIDE: y=0x%x uv=0x%x my=0x%x src=%u",
                   (u64)ubwc[0], (u64)ubwc[1], (u64)ubwc[2], (u64)useKmdUbwc);
    }

    XlatSendPscSub(ctx, s, HFI_PORT_RAW);
    XlatSendPortCfg(ctx, s, HFI_PORT_RAW, &ocfg);
    if (s->Codec == HFI_CODEC_DECODE_AVC) {
        XlatSendSub(ctx, s->C2SessId, HFI_PORT_RAW, kOutPropAvc, sizeof(kOutPropAvc));
    } else {
        XlatSendSub(ctx, s->C2SessId, HFI_PORT_RAW, kOutPropVp9, sizeof(kOutPropVp9));
    }

    XlatSendPortCmd(ctx, s->C2SessId, HFI_CMD_START, HFI_PORT_RAW);
#if XLAT_ENABLE_HEVC || XLAT_ENABLE_AV1
    if (opbEn && privDpbCnt > 0U && s->PrivDpbBaseIova && s->PrivDpbSlotSize) {
        s->PrivDpbCount = privDpbCnt;
#if XLAT_ENABLE_AV1
        s->FgDpbCount = privDpbCnt;
#endif
        s->IntBufQueuedMask |= 0x40U;
        for (u32 di = 0U; di < privDpbCnt; di++) {
            XlatSendC2Buf(ctx, s->C2SessId, HFI_BUFFER_DPB, HFI_PORT_RAW,
                          di, s->PrivDpbBaseIova + di * s->PrivDpbSlotSize, s->PrivDpbSlotSize,
                          0U, 0U, 0ULL, HFI_BUF_HOST_FLAGS_CB_NON_SEC_PXL);
        }
        DxkmWppLog("C2XLAT PRIV_DPB: c=%u cnt=%u sz=0x%x base=0x%x",
                   (u64)s->Codec, (u64)privDpbCnt, (u64)s->PrivDpbSlotSize, (u64)s->PrivDpbBaseIova);
    } else
#endif
    if (s->OpbSplitActive) {
        u32 qd = XlatQueueNewOpbDpbs(ctx, s);
        DxkmWppLog("C2XLAT OPB_DPB: cnt=%u sz=0x%x d0=0x%x",
                   (u64)qd, (u64)s->DpbSize, (u64)s->DpbIova[0], 0);
    }
    XlatSendResumeDrc(ctx, s->C2SessId, HFI_PORT_BITSTREAM);

    s->State = 4U; /* running */
    while (s->PendingRawHead != s->PendingRawTail) {
        u32 qSlot   = s->PendingRawHead & XLAT_FIFO_MASK;
        u32 pIdxRaw = (u32)s->PendingRawQueue[qSlot];
        u32 pOpbIo  = s->PendingOpbIova[qSlot];
        u32 pOpbSz  = s->PendingOpbSize[qSlot];
        s->PendingRawHead++;
        u32 rawBit = (pIdxRaw < 32U) ? (1U << pIdxRaw) : 0U;
        if (s->OpbSplitActive) {
            if (pOpbIo && pOpbSz && !(s->RawInFlightMask & rawBit)) {
                s->RawInFlightMask |= rawBit;
                XlatSendOpbRawBuf(ctx, s, pIdxRaw, pOpbIo, pOpbSz);
                u32 rawFl = XlatSelectCbFlag(ctx, HFI_BUFFER_RAW, pOpbIo);
                DxkmWppLog("C2XLAT TX_OPB: idx=%u iova=0x%x sz=0x%x fl=0x%x",
                           (u64)pIdxRaw, (u64)pOpbIo, (u64)pOpbSz, (u64)rawFl);
            }
        } else if (pIdxRaw < s->DpbCount && s->DpbIova[pIdxRaw] && !(s->RawInFlightMask & rawBit)) {
            s->RawInFlightMask |= rawBit;
            XlatSendRawBuf(ctx, s, pIdxRaw);
            u32 rawFl = s->DpbCbFlag[pIdxRaw] ? s->DpbCbFlag[pIdxRaw] : XlatSelectCbFlag(ctx, HFI_BUFFER_RAW, s->DpbIova[pIdxRaw]);
            DxkmWppLog("C2XLAT TX_RAW: idx=%u iova=0x%x sz=0x%x fl=0x%x",
                       (u64)pIdxRaw, (u64)s->DpbIova[pIdxRaw], (u64)s->DpbSize, (u64)rawFl);
        }
    }
    XlatTryDrainDefDecLocked(ctx, s, pNeedBell);
    *pNeedBell = 1U;
}

/* ============================================================================
 * ENTRY #1: XlatOnWrite — replaces VedHfiWQueueTryWrite (0x14009a730)
 * ============================================================================ */
XLAT_ENTRY_ATTR
NTSTATUS XlatOnWrite(void *pQueue, void *pQueueBufVA, void *pPacket, u32 *pOutNeedIntr, void *pEngine) {
    if (gXlatSlot.Flags & 1U) {
        return OrigWriteTramp(pQueue, pQueueBufVA, pPacket, pOutNeedIntr, pEngine);
    }

    XLAT_CTX *ctx = XlatGetCtx();
    if (!ctx || !pPacket) {
        return OrigWriteTramp(pQueue, pQueueBufVA, pPacket, pOutNeedIntr, pEngine);
    }

    const HFI_HDR *hdr = (const HFI_HDR *)pPacket;
    u32 totalBytes = hdr->size;
    if (totalBytes > 4096U) totalBytes = 4096U;

    /* Record live CMDQ pointers */
    ctx->CmdQueue      = pQueue;
    ctx->CmdQueueBufVA = pQueueBufVA;
    ctx->Engine        = pEngine;

    /* Intercept Windows HFI_CMD_INIT (payload=2, 0 UBWC) -> exact SM8750 Linux/sun HFI_CMD_INIT
     * (arch=1 HFI_VIDEO_ARCH_LX + ubwc_config_sun: 8, 32, 16, 0, 1, 1, 1) */
    if (totalBytes >= sizeof(HFI_HDR) + sizeof(HFI_PKT) && hdr->session_id == 0U && hdr->num_packets > 0U) {
        const HFI_PKT *sp = (const HFI_PKT *)((const u8 *)pPacket + sizeof(HFI_HDR));
        if (sp->type == HFI_CMD_INIT) {
            u32 origArch = (sp->size >= sizeof(HFI_PKT) + 4U)
                         ? *(const u32 *)((const u8 *)sp + sizeof(HFI_PKT)) : 0U;
            u8 initBuf[384];
            xmemset(initBuf, 0, sizeof(initBuf));
            HFI_HDR *ih = (HFI_HDR *)initBuf;
            ih->session_id  = 0U;
            ih->header_id   = hdr->header_id;
            ih->num_packets = 8U;
            u32 off = (u32)sizeof(HFI_HDR);
            u32 baseId = sp->packet_id;
            XlatAppendU32Pkt(initBuf, &off, HFI_CMD_INIT,
                             HFI_HOST_FLAGS_INTR_REQUIRED | HFI_HOST_FLAGS_RESP_REQUIRED | HFI_HOST_FLAGS_NON_DISCARDABLE,
                             baseId, 1U); /* HFI_VIDEO_ARCH_LX */
            for (u32 ui = 0; ui < 7U; ui++) {
                XlatAppendU32Pkt(initBuf, &off, HFI_PROP_UBWC_MAX_CHANNELS + ui, 0U, baseId + 1U + ui, kUbwcSun[ui]);
            }
            ih->size = off;
            PFN_KeAcquireSpinLockRaiseToDpc acqI = IAT_KeAcquireSpinLockRaiseToDpc;
            PFN_KeReleaseSpinLock           relI = IAT_KeReleaseSpinLock;
            u8 irqlI = acqI ? acqI(&ctx->Lock) : 0U;
            ctx->ShuttingDown = 0U;
            ctx->SysInited = 0U;
            ctx->SysGen++;
#if XLAT_ENABLE_AV1
            XlatCancelAv1HoldTimerLocked(ctx);
#endif
            xmemset(ctx->Sess, 0, sizeof(ctx->Sess));
#if XLAT_ENABLE_HEVC || XLAT_ENABLE_AV1
            XlatStageResetInFlight(ctx);
#endif
            ctx->ActiveSessIdx = 0U;
            ctx->PendingCloseFenceSlot = 0U;
            ctx->PreemptPending[0] = 0U;
            ctx->PreemptPending[1] = 0U;
            ctx->EncRxHead = 0U;
            ctx->EncRxTail = 0U;
#if XLAT_ENABLE_HEVC || XLAT_ENABLE_AV1
            XlatFgPoolResetAllLocked(ctx);
#endif
            if (relI) relI(&ctx->Lock, irqlI);
            ctx->TxTotal++;
            DxkmWppLog("C2XLAT TX_INIT: arch=1 ubwc=8/32/16 gen=%u sz=%u",
                       (u64)ctx->SysGen, (u64)off, 0, 0);
            (void)origArch;
            return OrigWriteTramp(pQueue, pQueueBufVA, initBuf, pOutNeedIntr, pEngine);
        }
        if (sp->type == HFI_PROP_DEBUG_LOG_LEVEL && !(gXlatSlot.Flags & 2U) &&
            totalBytes <= 96U && sp->size >= sizeof(HFI_PKT) + 4U) {
            /* Clamp verbose 0x3F3F debug log level to HFI_DEBUG_MSG_ERROR(0x08)|FATAL(0x10) = 0x0018
             * unless Flags bit 1 requests verbose. Eliminates ~661 us/frame of VedDPC DBGQ drain spam! */
            u8 dbgBuf[96];
            xmemcpy(dbgBuf, pPacket, totalBytes);
            *(u32 *)(dbgBuf + sizeof(HFI_HDR) + sizeof(HFI_PKT)) = 0x00000018U;
            ctx->TxTotal++;
            return OrigWriteTramp(pQueue, pQueueBufVA, dbgBuf, pOutNeedIntr, pEngine);
        }
    }

    /* Pass remaining system packets (IMAGE_VERSION, DEBUG_LOG_LEVEL, POWER_COLLAPSE) straight through */
    if (XlatIsSystemInit(pPacket, totalBytes)) {
        ctx->TxTotal++;
        return OrigWriteTramp(pQueue, pQueueBufVA, pPacket, pOutNeedIntr, pEngine);
    }

    if (totalBytes < sizeof(HFI_HDR) + sizeof(HFI_PKT)) {
        if (pOutNeedIntr) *pOutNeedIntr = 0;
        return STATUS_SUCCESS;
    }

    const HFI_PKT *pkt = (const HFI_PKT *)((const u8 *)pPacket + sizeof(HFI_HDR));
    const u8 *pl = (const u8 *)pkt + sizeof(HFI_PKT);
    u32 plSize = (pkt->size > sizeof(HFI_PKT)) ? (pkt->size - (u32)sizeof(HFI_PKT)) : 0U;
    u32 ringBell = 0U;
    u32 txDirectFence[2] = { 0U, 0U };
    u32 txPreemptFence[2] = { 0U, 0U };
    u32 txPreemptLastDma[2] = { 0U, 0U };

#if XLAT_ENABLE_HEVC || XLAT_ENABLE_AV1
    /* Ensure lazy 8 MiB StageBuf, 64 MiB CB_1940 FgPool, & 96 MiB CB_1947 PixDpbPool at PASSIVE_LEVEL */
    if (__atomic_load_n(&ctx->StageState, __ATOMIC_ACQUIRE) == 0U ||
        __atomic_load_n(&ctx->FgPoolState, __ATOMIC_ACQUIRE) == 0U ||
        __atomic_load_n(&ctx->PixPoolState, __ATOMIC_ACQUIRE) == 0U) {
        XlatEnsureVcmPools(ctx, pEngine);
    }
#endif

    PFN_KeAcquireSpinLockRaiseToDpc acqFn = IAT_KeAcquireSpinLockRaiseToDpc;
    PFN_KeReleaseSpinLock           relFn = IAT_KeReleaseSpinLock;
    u8 oldIrql = acqFn ? acqFn(&ctx->Lock) : 0U;

    ctx->TxTotal++;
    /* Only an immediately following DXVA_CMD_CLOSE_FENCE_V2 pairs with DXVA_CMD_SESSION_END_V2 */
    if (pkt->type != DXVA_CMD_CLOSE_FENCE_V2 && pkt->type != DXVA_CMD_SESSION_END_V2 &&
        pkt->type != DXVA_CMD_START_FENCE_V2) {
        ctx->PendingCloseFenceSlot = 0U;
    }

    /* 1. VedHfiCmdCreateSession (0x02000005): payload = [dxvaSessId, hfiCodec]
     * Send HFI_CMD_OPEN first; upon HFI_CMD_OPEN ACK in XlatOnRead, emit HFI_PROP_CODEC +
     * HFI_PROP_DEC_DEFAULT_HEADER strictly serialized!
     */
    if (pkt->type == DXVA_CMD_CREATE_SESSION && plSize >= 8U) {
        u32 dxvaId = *(const u32 *)(pl + 0);
        u32 codec  = *(const u32 *)(pl + 4);
        if (ctx->ShuttingDown || !ctx->SysInited || XlatVpuIsOff()) {
            __atomic_fetch_add(&gXlatSlot.VpuStaleDrops, 1U, __ATOMIC_RELAXED);
            DxkmWppLog("C2XLAT DROP_OPEN: dx=%u init=%u sd=%u po=%u",
                       (u64)dxvaId, (u64)ctx->SysInited, (u64)ctx->ShuttingDown, (u64)gXlatSlot.VpuPowerOff);
        } else {
            XLAT_SESSION *s = XlatFindSessByDxva(ctx, dxvaId, 1U);
            if (s) {
                s->Codec          = codec ? codec : 1U;
                s->IsEncode       = (s->Codec == HFI_CODEC_ENCODE_AVC || s->Codec == HFI_CODEC_ENCODE_HEVC) ? 1U : 0U;
                s->State          = 1U;
                s->OpenAcked      = 0U;
                s->CodecPropsSent = 0U;
                s->SysGen         = ctx->SysGen;
#if XLAT_ENABLE_AV1
                if (s->Codec == HFI_CODEC_DECODE_AV1) {
                    ctx->Av1Seen = 1U;
                    XlatAv1ResetState(&s->Av1State);
                }
#endif
                u32 c2Id = s->C2SessId;
                NTSTATUS openSt = XlatSendC2One(ctx, 0U, HFI_CMD_OPEN,
                                                HFI_HOST_FLAGS_INTR_REQUIRED | HFI_HOST_FLAGS_RESP_REQUIRED,
                                                HFI_PAYLOAD_U32, HFI_PORT_NONE, &c2Id, 4U);
                if (openSt != STATUS_SUCCESS) {
                    s->InUse = 0U;
                    __atomic_fetch_add(&gXlatSlot.VpuStaleDrops, 1U, __ATOMIC_RELAXED);
                    DxkmWppLog("C2XLAT TX_OPEN_FAIL: dxva=%u c2=0x%x st=0x%x",
                               (u64)dxvaId, (u64)c2Id, (u64)openSt, 0);
                } else {
                    DxkmWppLog("C2XLAT TX_OPEN: dxva=%u c2=0x%x codec=%u gen=%u",
                               (u64)dxvaId, (u64)c2Id, (u64)s->Codec, (u64)s->SysGen);
                    ringBell = 1U;
                }
            } else {
                __atomic_fetch_add(&gXlatSlot.VpuStaleDrops, 1U, __ATOMIC_RELAXED);
                DxkmWppLog("C2XLAT DROP_OPEN_FULL: dx=%u max=%u", (u64)dxvaId, (u64)MAX_SESSIONS, 0, 0);
            }
        }
    }
    /* 1b. SessionProp V2 (0x00011007): decode DPB/OPB/FrameSize props + full Encode HFI Gen2 prop translation */
    else if (pkt->type == DXVA_CMD_SESSION_PROP_V2 && plSize >= 0x28U) {
        u32 dxvaId = *(const u32 *)(pl + 0x08);
        XLAT_SESSION *s = XlatFindSessByDxva(ctx, dxvaId, 0U);
        if (s) {
            if (s->IsEncode) {
                XlatHandleEncPropLocked(ctx, s, pl, plSize, &ringBell);
            } else if (plSize >= 0x2CU) {
                u32 propId  = *(const u32 *)(pl + 0x20);
                u32 bufType = *(const u32 *)(pl + 0x24);
                u32 fmtCode = *(const u32 *)(pl + 0x28);
                if (propId == 0x1001U && plSize >= 0x30U) {
                    /* VedSetFrameSize: capture non-mod16 display dimensions (e.g. 1920x1080 for H.264 crop!) */
                    u32 fw = *(const u32 *)(pl + 0x28);
                    u32 fh = *(const u32 *)(pl + 0x2C);
                    if (fw && fh) { s->DispW = fw; s->DispH = fh; }
                } else if (propId == 0x1003U && bufType == 2U) {
                    s->DpbFmtCode = fmtCode;
                    DxkmWppLog("C2XLAT FMT: c=%u f=0x%x", (u64)s->Codec, (u64)fmtCode, 0, 0);
                } else if (propId == 0x1003U && bufType == 3U) {
                    s->OpbFmtCode = fmtCode;
                    s->OpbEnabled = 1U;
                } else if (propId == 0x1002U && bufType == 2U && plSize >= 0x4CU) {
                    /* v131 D1: VedSetPlaneInfo(eBufferType=2 OUTPUT/DPB, hfi_ver=1):
                     * numPlanes=+0x28, Y=+0x34/+0x38, UV=+0x44/+0x48, MetaY=+0x54/+0x58, MetaUV=+0x64/+0x68 */
                    s->DpbPlaneValid = 1U;
                    s->DpbNumPlanes  = fmtCode;
                    s->DpbStrideY    = *(const u32 *)(pl + 0x34);
                    s->DpbHeightY    = *(const u32 *)(pl + 0x38);
                    s->DpbStrideUV   = *(const u32 *)(pl + 0x44);
                    s->DpbHeightUV   = *(const u32 *)(pl + 0x48);
                    if (fmtCode >= 4U && plSize >= 0x6CU) {
                        s->DpbMetaStrideY  = *(const u32 *)(pl + 0x54);
                        s->DpbMetaHeightY  = *(const u32 *)(pl + 0x58);
                        s->DpbMetaStrideUV = *(const u32 *)(pl + 0x64);
                        s->DpbMetaHeightUV = *(const u32 *)(pl + 0x68);
                    } else {
                        s->DpbMetaStrideY = 0U; s->DpbMetaHeightY = 0U;
                        s->DpbMetaStrideUV = 0U; s->DpbMetaHeightUV = 0U;
                    }
                    DxkmWppLog("C2XLAT DPB_PLANE: np=%u stY=0x%x hY=0x%x msY=0x%x",
                               (u64)s->DpbNumPlanes, (u64)s->DpbStrideY, (u64)s->DpbHeightY, (u64)s->DpbMetaStrideY);
                } else if (propId == 0x1002U && bufType == 3U && plSize >= 0x4CU) {
                    /* VedSetPlaneInfo(eBufferType=3 OUTPUT2/OPB): numPlanes=+0x28, strideY=+0x34, hY=+0x38, strideUV=+0x44, hUV=+0x48 */
                    s->OpbEnabled   = 1U;
                    s->OpbNumPlanes = fmtCode;
                    s->OpbStrideY   = *(const u32 *)(pl + 0x34);
                    s->OpbHeightY   = *(const u32 *)(pl + 0x38);
                    s->OpbStrideUV  = *(const u32 *)(pl + 0x44);
                    s->OpbHeightUV  = *(const u32 *)(pl + 0x48);
                    if (fmtCode >= 4U && plSize >= 0x6CU) {
                        s->OpbMetaStrideY  = *(const u32 *)(pl + 0x54);
                        s->OpbMetaHeightY  = *(const u32 *)(pl + 0x58);
                        s->OpbMetaStrideUV = *(const u32 *)(pl + 0x64);
                        s->OpbMetaHeightUV = *(const u32 *)(pl + 0x68);
                    } else {
                        s->OpbMetaStrideY = 0U; s->OpbMetaHeightY = 0U;
                        s->OpbMetaStrideUV = 0U; s->OpbMetaHeightUV = 0U;
                    }
                    DxkmWppLog("C2XLAT OPB_PLANE: np=%u stY=0x%x hY=0x%x hUV=0x%x",
                               (u64)s->OpbNumPlanes, (u64)s->OpbStrideY, (u64)s->OpbHeightY, (u64)s->OpbHeightUV);
                }
            }
        }
    }
    /* 2. SetBuffers V2 (0x00011008 wrapped by PrependPacket at pl) */
    else if (pkt->type == DXVA_CMD_SET_BUFFERS_V2 && plSize >= 0x34U) {
        u32 dxvaId   = *(const u32 *)(pl + 0x08);
        u32 eBufType = *(const u32 *)(pl + 0x0C);
        u32 bufSize  = *(const u32 *)(pl + 0x10);
        XLAT_SESSION *s = XlatFindSessByDxva(ctx, dxvaId, 0U);
        if (s) {
            u32 cnt  = *(const u32 *)(pl + 0x2C);
            u32 a0   = *(const u32 *)(pl + 0x30);
            if (s->Codec != HFI_CODEC_DECODE_AVC) {
                DxkmWppLog("C2XLAT SET_BUF: c=%u t=0x%x cnt=%u sz=0x%x",
                           (u64)s->Codec, (u64)eBufType, (u64)cnt, (u64)bufSize);
            }
            if (eBufType == 2U) {
                /* DPB UBWC pool: count at +0x2C, entries at +0x30 stride 0x18 */
                if (cnt > MAX_DPB) cnt = MAX_DPB;
                s->DpbCount = cnt;
                s->DpbSize  = bufSize;
                for (u32 i = 0; i < cnt; i++) {
                    u32 off = 0x30U + i * 0x18U;
                    if (off + 4U <= plSize) {
                        u32 dIova = *(const u32 *)(pl + off);
                        if (i < 32U && s->DpbIova[i] != dIova) {
                            /* v135: Brand-new IOVA is not in VPU35's RO pool; never send stale HOST_FLAG_READONLY */
                            s->RawReadOnlyMask &= ~(1U << i);
                        }
                        s->DpbIova[i]   = dIova;
                        s->DpbCbFlag[i] = dIova ? XlatSelectCbFlag(ctx, HFI_BUFFER_RAW, dIova) : 0U;
                    }
                }
                DxkmWppLog("C2XLAT DPB_SET: cnt=%u sz=0x%x d0=0x%x d1=0x%x",
                           (u64)cnt, (u64)bufSize, (u64)s->DpbIova[0], (u64)(cnt > 1U ? s->DpbIova[1] : 0U));
                if (s->State >= 4U && s->OpbSplitActive) {
                    if (XlatQueueNewOpbDpbs(ctx, s) > 0U) ringBell = 1U;
                }
            } else if (eBufType == 4U) {
                s->PersistIova = a0;
                s->PersistSize = bufSize;
#if XLAT_ENABLE_AV1
            } else if (eBufType == 5U) {
                /* AV1 IBC partial-data buffer (nPartialDataBufferSize) */
                s->PartialIova = a0;
                s->PartialSize = bufSize;
#endif
            } else if (eBufType == 6U || eBufType == 8U) {
                s->Scratch1Iova = a0;
                s->Scratch1Size = bufSize;
#if XLAT_ENABLE_HEVC || XLAT_ENABLE_AV1
            } else if (eBufType == 0x10U || eBufType == 0x2000102U || eBufType == 9U || eBufType == 0x0DU) {
                s->Scratch2Iova = a0;
                s->Scratch2Size = bufSize;
#endif
            } else if (eBufType == 7U || eBufType == 0x2000001U) {
                s->BinIova = a0;
                s->BinSize = bufSize;
            }
        }
    }
    /* 3. Multi-codec DecodeFrame V2 (0x00011001 wrapped by PrependPacket at pl)
     * Verified qcdxkm8480.sys offsets:
     *   AVC(1):  pp=pl+0x10 (0xE4),  in=+0x100 alloc=+0x104 fill=+0x108 off=+0x10C
     *   HEVC(3): pp=pl+0x10 (0xE8),  in=+0x104 alloc=+0x108 fill=+0x10C off=+0x110 [qmatrix=+0x128 if pl+0x0C==1]
     *   VP9(5):  pp=pl+0x0C (0x110), in=+0x12C alloc=+0x130 fill=+0x134 off=+0x138
     *   AV1(7):  pp=pl+0x0C (0x390), in=+0x39C alloc=+0x3A0 fill=+0x3A4 off=+0x3A8 tiles=+0x3C0 (cnt=+0x3BC) */
    else if (pkt->type == DXVA_CMD_DECODE_FRAME_V2 && plSize >= 0x110U) {
        u32 dxvaId = *(const u32 *)(pl + 0x08);
        XLAT_SESSION *s = XlatFindSessByDxva(ctx, dxvaId, 0U);
        if (!s || s->SysGen != ctx->SysGen || s->State >= 5U ||
            !ctx->SysInited || ctx->ShuttingDown || XlatVpuIsOff()) {
            __atomic_fetch_add(&gXlatSlot.VpuStaleDrops, 1U, __ATOMIC_RELAXED);
            DxkmWppLog("C2XLAT DROP_DECODE: dx=%u gen=%u init=%u sd=%u",
                       (u64)dxvaId, (u64)(s ? s->SysGen : 0U), (u64)ctx->SysInited, (u64)ctx->ShuttingDown);
        } else if (s->Codec == HFI_CODEC_DECODE_AVC ||
                   s->Codec == HFI_CODEC_DECODE_VP9
#if XLAT_ENABLE_HEVC
                   || s->Codec == HFI_CODEC_DECODE_HEVC
#endif
#if XLAT_ENABLE_AV1
                   || s->Codec == HFI_CODEC_DECODE_AV1
#endif
                   ) {
            const u8 *pp = NULL;
            const u8 *h264Qm = NULL;
            u32 w = 0U, h = 0U, dpbIdx = 0U, bd = 8U;
            u32 inputIova = 0U, allocLen = 0U, filledLen = 0U, dataOff = 0U, opbIova = 0U;
            u32 prof = 0U, lvl = 15U, poc = 0U, comvCnt = 6U;
            u32 showFrame = 1U;
#if XLAT_ENABLE_HEVC
            const u8 *hevcQm = NULL;
#endif
#if XLAT_ENABLE_AV1
            u32 filmGrain = 0U, superBlock = 0U, av1FrameType = 0U, av1NumTiles = 0U;
            const u8 *av1TilesBuf = NULL;
#endif
            u32 validFrame = 0U;

            if (s->Codec == HFI_CODEC_DECODE_AVC && plSize >= 0x110U) {
                const DXVA_H264_PP *h264 = (const DXVA_H264_PP *)(pl + 0x10);
                pp        = (const u8 *)h264;
                w         = ((u32)h264->wFrameWidthInMbsMinus1 + 1U) * 16U;
                h         = ((u32)h264->wFrameHeightInMbsMinus1 + 1U) * 16U;
                dpbIdx    = (u32)(h264->CurrPic & 0x7FU);
                bd        = 8U + (u32)h264->bit_depth_luma_minus8;
                poc       = (u32)(h264->pic_order_cnt_type & 3U);
                prof      = 4U;  /* V4L2_MPEG_VIDEO_H264_PROFILE_HIGH */
                lvl       = 15U; /* V4L2_MPEG_VIDEO_H264_LEVEL_5_1 */
                u32 numRef = h264->num_ref_frames ? (u32)h264->num_ref_frames : 1U;
                comvCnt   = numRef + 3U;
                if (comvCnt < 6U) comvCnt = 6U;
                if (comvCnt > 16U) comvCnt = 16U;
                inputIova = *(const u32 *)(pl + 0x100);
                allocLen  = *(const u32 *)(pl + 0x104);
                filledLen = *(const u32 *)(pl + 0x108);
                dataOff   = *(const u32 *)(pl + 0x10C);
                opbIova   = (plSize >= 0x114U) ? *(const u32 *)(pl + 0x110) : 0U;
                /* v131 D4B: Verified qcdxkm8480.sys VedH264DecodeFrame (0x1400bd418, hfi_ver=1 tbl@0x57a380):
                 * DXVA_Qmatrix_H264 (0xE0 = 224 B) is copied to pl + 0x130 when pl + 0x0C == 1! */
                if (*(const u32 *)(pl + 0x0CU) == 1U && plSize >= 0x210U) {
                    h264Qm = pl + 0x130U;
                }
                validFrame = 1U;
            }
#if XLAT_ENABLE_HEVC
            else if (s->Codec == HFI_CODEC_DECODE_HEVC && plSize >= 0x114U) {
                pp        = pl + 0x10;
                u16 fmtFl = *(const u16 *)(pp + 0x04);
                u32 bdL   = (fmtFl >> 3) & 7U;
                u32 minCb = 1U << ((pp[0x08] & 3U) + 3U);
                w         = (u32)(*(const u16 *)(pp + 0x00)) * minCb;
                h         = (u32)(*(const u16 *)(pp + 0x02)) * minCb;
                dpbIdx    = (u32)(pp[0x06] & 0x7FU);
                bd        = 8U + bdL;
                prof      = (bd >= 10U) ? 2U : 0U; /* HEVC MAIN_10 / MAIN */
                lvl       = 12U;                   /* HEVC LEVEL_6_2 (supports up to 8K) */
                u32 mbsW  = (w + 15U) >> 4;
                u32 mbsH  = (h + 15U) >> 4;
                u32 oneComv = XlatAlignUp(mbsW * mbsH * 256U, 512U);
                u32 maxSlots = (s->BinSize > 512U && oneComv) ? ((s->BinSize - 512U) / oneComv) : 6U;
                if (maxSlots < 1U) maxSlots = 1U;
                u32 numRef = (pp[0x07] & 0xFU) ? (u32)(pp[0x07] & 0xFU) : 4U;
                comvCnt   = numRef + 4U;
                if (comvCnt < 6U) comvCnt = 6U;
                if (comvCnt > 16U) comvCnt = 16U;
                if (comvCnt > maxSlots && (gXlatSlot.Flags & 4U) != 0U) comvCnt = maxSlots;
                if (*(const u32 *)(pl + 0x0C) == 1U && plSize >= 0x510U) {
                    hevcQm = pl + 0x128;
                }
                inputIova = *(const u32 *)(pl + 0x104);
                allocLen  = *(const u32 *)(pl + 0x108);
                filledLen = *(const u32 *)(pl + 0x10C);
                dataOff   = *(const u32 *)(pl + 0x110);
                opbIova   = (plSize >= 0x118U) ? *(const u32 *)(pl + 0x114) : 0U;
                validFrame = 1U;
            }
#endif
            else if (s->Codec == HFI_CODEC_DECODE_VP9 && plSize >= 0x13CU) {
                pp        = pl + 0x0C;
                u16 vp9Fl = *(const u16 *)(pp + 0x02);
                dpbIdx    = (u32)(pp[0x00] & 0x7FU);
                u32 vProf = (u32)(pp[0x01] & 3U);
                showFrame = (vp9Fl >> 1) & 1U;
                w         = *(const u32 *)(pp + 0x04);
                h         = *(const u32 *)(pp + 0x08);
                bd        = 8U + (u32)pp[0x0C];
                prof      = (bd >= 10U || vProf >= 2U) ? 2U : 0U; /* VP9 PROFILE_2 / PROFILE_0 */
                lvl       = 11U;                                  /* VP9 LEVEL_6_0 */
                inputIova = *(const u32 *)(pl + 0x12C);
                allocLen  = *(const u32 *)(pl + 0x130);
                filledLen = *(const u32 *)(pl + 0x134);
                dataOff   = *(const u32 *)(pl + 0x138);
                opbIova   = (plSize >= 0x140U) ? *(const u32 *)(pl + 0x13C) : 0U;
                validFrame = 1U;
            }
#if XLAT_ENABLE_AV1
            else if (s->Codec == HFI_CODEC_DECODE_AV1 && plSize >= 0x3C0U) {
                pp           = pl + 0x0C;
                w            = *(const u32 *)(pp + 0x00);
                h            = *(const u32 *)(pp + 0x04);
                dpbIdx       = (u32)(pp[0x10] & 0x7FU);
                bd           = pp[0x12] ? (u32)pp[0x12] : 8U;
                prof         = 0U;   /* SM8750 AV1 decoder supports HFI_AV1_PROFILE_MAIN=0 (8/10-bit 4:2:0) */
                lvl          = 17U;  /* AV1 LEVEL_6_1 */
                u32 cFlags   = *(const u32 *)(pp + 0x118);
                u32 fFlags   = (u32)pp[0x11C];
                av1FrameType = fFlags & 3U;
                superBlock   = (cFlags >> 0) & 1U;
                filmGrain    = (cFlags >> 11) & 1U;
                showFrame    = (fFlags >> 2) & 1U;
                u32 perComv  = XlatAv1CalcPerComv(w, h);
                comvCnt      = (perComv && s->BinSize >= perComv) ? (s->BinSize / perComv) : 11U;
                if (comvCnt < 1U) comvCnt = 1U;
                inputIova    = *(const u32 *)(pl + 0x39C);
                allocLen     = *(const u32 *)(pl + 0x3A0);
                filledLen    = *(const u32 *)(pl + 0x3A4);
                dataOff      = *(const u32 *)(pl + 0x3A8);
                opbIova      = (plSize >= 0x3B0U) ? *(const u32 *)(pl + 0x3AC) : 0U;
                av1NumTiles  = *(const u32 *)(pl + 0x3BC);
                u32 maxTiles = (plSize - 0x3C0U) / 16U;
                if (av1NumTiles > maxTiles) av1NumTiles = maxTiles;
                if (av1NumTiles > 128U) av1NumTiles = 128U;
                av1TilesBuf  = pl + 0x3C0;
                validFrame   = 1U;
            }
#endif

            if (validFrame && w && h) {
                if (allocLen < filledLen) allocLen = filledLen;
                if (dpbIdx >= MAX_DPB) dpbIdx = 0U;
                if (bd < 8U) bd = 8U;
                if (bd > 10U) bd = 10U;

#if XLAT_ENABLE_AV1
                if (s->Codec == HFI_CODEC_DECODE_AV1 && s->Av1Hold.Active) {
                    s32 exactRef = XlatAv1ComputeExactRefresh(s->Av1Hold.Pp, pp, &s->Av1State);
                    XlatAv1CommitHeldLocked(ctx, s, exactRef, &ringBell);
                    XlatCancelAv1HoldTimerIfIdleLocked(ctx);
                }
#endif

                u32 wasFirstFrame = (s->State == 1U) ? 1U : 0U;

                /* First frame: BITSTREAM config + ALL internal bufs + subscribe + START(BITSTREAM) + optional CODEC_CONFIG */
                if (wasFirstFrame) {
                    s->Width         = w;
                    s->Height        = h;
                    s->BitDepth      = bd;
                    s->PscProfile    = prof;
                    s->PscLevel      = lvl;
                    if (opbIova != 0U) s->OpbEnabled = 1U;
                    s->OpbSplitActive = (s->OpbEnabled && opbIova != 0U) ? 1U : 0U;
                    s->PrivDpbActive = 0U;
                    s->PrivDpbBaseIova = 0U;
                    s->PrivDpbSlotSize = 0U;
#if XLAT_ENABLE_AV1
                    s->PscSuperBlock = superBlock;
                    if (s->Codec == HFI_CODEC_DECODE_AV1) {
                        s->FgSplitActive = 0U;
                        s->PscFilmGrain  = s->OpbSplitActive ? (filmGrain ? 1U : 0U) : 0U;
                    }
#endif

                    XLAT_PORT_CFG cfg;
                    cfg.vals[0] = (w << 16) | (h & 0xFFFFU);
                    cfg.vals[1] = (bd << 16) | bd;
                    /* Use msm_vidc_sun.c default 4U on PORT_BITSTREAM so VP9/HEVC/AV1 always fire IPSC! */
                    cfg.vals[2] = 4U;
                    cfg.vals[3] = prof;
                    cfg.vals[4] = lvl;
                    cfg.vals[5] = 1U;
                    cfg.vals[6] = poc;
                    cfg.vals[7] = 3U | (5U << 26); /* reserved matrix + unspecified format */
                    cfg.vals[8] = comvCnt;
                    cfg.crop[0] = 0U;
                    cfg.crop[1] = 0U;

                    if (!s->CodecPropsSent) {
                        /* HFI_CMD_OPEN is already ahead in FIFO CMDQ (same SysGen); emit CODEC + DEC_DEFAULT_HEADER
                         * inline so fast post-TDR keyframe submissions are NEVER dropped before OPEN ACK returns! */
                        XlatSendProp(ctx, s->C2SessId, HFI_PROP_CODEC & 0xFFU,              HFI_PAYLOAD_U32_ENUM, HFI_PORT_NONE,      s->Codec);
                        XlatSendProp(ctx, s->C2SessId, HFI_PROP_DEC_DEFAULT_HEADER & 0xFFU, HFI_PAYLOAD_U32,      HFI_PORT_BITSTREAM, 0U);
                        s->CodecPropsSent = 1U;
                        DxkmWppLog("C2XLAT EARLY_CODEC: dx=%u c=%u", (u64)s->DxvaSessId, (u64)s->Codec, 0, 0);
                    }
                    XlatSendProp(ctx, s->C2SessId, HFI_PROP_BUFFER_HOST_MAX_COUNT & 0xFFU, HFI_PAYLOAD_U32, HFI_PORT_BITSTREAM, 32U);
                    XlatSendProp(ctx, s->C2SessId, HFI_PROP_STAGE & 0xFFU,                 HFI_PAYLOAD_U32, HFI_PORT_NONE,      2U);
                    XlatSendProp(ctx, s->C2SessId, HFI_PROP_PIPE & 0xFFU,                  HFI_PAYLOAD_U32, HFI_PORT_NONE,      4U);
                    XlatSendProp(ctx, s->C2SessId, HFI_PROP_DECODE_ORDER_OUTPUT & 0xFFU,   HFI_PAYLOAD_U32, HFI_PORT_BITSTREAM, 1U);

                    /* v134: Exact Iris 3.5 internal buffer allocation (hfi_buffer_iris35.h) across ALL 4 Decode codecs!
                     * Fixes:
                     *   1) AV1 COMV: SC8480XP KMD allocates only 9*perComv (0xB9A000 @ 1440p) while Iris35 FW
                     *      av1DecCalcBufReq(1701) requires >= 11 ("host 9 < fw 11" -> HFI_ERROR_FATAL -> 0x141 TDR!).
                     *      Now auto-allocates 14x (<=1440p) / 12x (4K, step-down >=11x) from CB#13 FgPool!
                     *   2) H.264 NON_COMV/LINE/COMV: Fixes vDec_AttachInternalBuffers(959) size_vpp(921600) > 836096
                     *      (START port 1 error 0x4000005) by verifying exact Iris35 sizes and supplementing any
                     *      shortfall cleanly from CB#13 FgPool (MSM_VIDC_NON_SECURE, exact CB match!).
                     *   3) HEVC & VP9: Verifies exact COMV/NON_COMV/LINE/PERSIST sizes (including portrait video)
                     *      and supplements from multi-session CB#13 FgPool whenever KMD allocation is undersized! */
                    u32 binAddr = s->Scratch1Iova, binSz = s->Scratch1Size;
                    u32 comvAddr = 0U, comvLen = 0U;
                    u32 lineAddr = 0U, lineLen = 0U;
                    u32 persAddr = s->PersistIova, persLen = s->PersistSize;
                    u32 ncomvAddr = 0U, ncomvLen = 0U;
                    u32 fgUsed = 0U;
                    u32 allowFgBoost = 1U;
#if XLAT_ENABLE_HEVC || XLAT_ENABLE_AV1
                    u32 pixReady = ((gXlatSlot.Flags & 8U) == 0U &&
                                    __atomic_load_n(&ctx->PixPoolState, __ATOMIC_ACQUIRE) == 2U &&
                                    ctx->PixPoolIova != 0U) ? 1U : 0U;
#else
                    u32 pixReady = 0U;
#endif
                    u32 lineIsOpb = (s->OpbSplitActive || pixReady) ? 1U : 0U;

                    if (s->Codec == HFI_CODEC_DECODE_AVC) {
                        u32 needPers  = 0xC6000U; /* HFI_BUFFER_PERSIST_H264D(0) = 0xC5A00 */
                        u32 perComv   = XlatAvcCalcPerComv(w, h);
                        u32 needComv  = XlatAlignUp(perComv * comvCnt + 512U, 0x1000U);
                        u32 needNcomv = XlatAvcCalcNonComvSize(w, h);
                        u32 needLine  = XlatCalcDecLineSize(HFI_CODEC_DECODE_AVC, w, h, lineIsOpb);

                        u32 pOff = 0U, bOff = 0U;
                        persAddr = 0U; persLen = 0U;
                        if (s->PersistIova && s->PersistSize >= needPers) {
                            persAddr = s->PersistIova;
                            persLen  = needPers;
                            pOff     = needPers;
                        }
                        if (s->BinIova && s->BinSize >= needComv) {
                            comvAddr = s->BinIova;
                            comvLen  = needComv;
                            bOff     = needComv;
                        }
                        if (s->PersistIova && s->PersistSize >= pOff + needNcomv) {
                            ncomvAddr = s->PersistIova + pOff;
                            ncomvLen  = needNcomv;
                            pOff     += needNcomv;
                        } else if (s->BinIova && s->BinSize >= bOff + needNcomv) {
                            ncomvAddr = s->BinIova + bOff;
                            ncomvLen  = needNcomv;
                            bOff     += needNcomv;
                        }
                        if (s->BinIova && s->BinSize >= bOff + needLine) {
                            lineAddr = s->BinIova + bOff;
                            lineLen  = s->BinSize - bOff;
                        } else if (s->PersistIova && s->PersistSize >= pOff + needLine) {
                            lineAddr = s->PersistIova + pOff;
                            lineLen  = s->PersistSize - pOff;
                        }
#if XLAT_ENABLE_HEVC || XLAT_ENABLE_AV1
                        if (allowFgBoost && (!persAddr || !comvAddr || !ncomvAddr || !lineAddr)) {
                            u32 fgNeed = (persAddr  ? 0U : needPers)
                                       + (comvAddr  ? 0U : needComv)
                                       + (ncomvAddr ? 0U : needNcomv)
                                       + (lineAddr  ? 0U : needLine);
                            u32 fgBase = XlatFgPoolAllocLocked(ctx, s, fgNeed);
                            if (fgBase != 0U) {
                                u32 fo = 0U;
                                if (!persAddr)  { persAddr  = fgBase + fo; persLen  = needPers;  fo += needPers;  }
                                if (!comvAddr)  { comvAddr  = fgBase + fo; comvLen  = needComv;  fo += needComv;  }
                                if (!ncomvAddr) { ncomvAddr = fgBase + fo; ncomvLen = needNcomv; fo += needNcomv; }
                                if (!lineAddr)  { lineAddr  = fgBase + fo; lineLen  = needLine;  fo += needLine;  }
                                fgUsed = 1U;
                            }
                        }
#endif
                        /* Legacy fallback if FgPool unavailable or Flags & 4U (opt-in PrivDpb) */
                        if (!persAddr || !comvAddr || !ncomvAddr || !lineAddr) {
                            persAddr = s->PersistIova; persLen = s->PersistSize;
                            if (comvCnt > 12U) {
                                comvCnt  = 12U;
                                needComv = XlatAlignUp(perComv * comvCnt + 512U, 0x1000U);
                            }
                            if (s->BinIova && s->BinSize > needComv + 0x40000U) {
                                comvAddr = s->BinIova;
                                comvLen  = needComv;
                                u32 rem  = s->BinSize - needComv;
                                if (s->PersistIova && s->PersistSize >= needPers + needNcomv) {
                                    persAddr  = s->PersistIova;
                                    persLen   = needPers;
                                    ncomvAddr = s->PersistIova + needPers;
                                    ncomvLen  = s->PersistSize - needPers;
                                    lineAddr  = s->BinIova + needComv;
                                    lineLen   = rem;
                                } else if (rem > needNcomv + 0x40000U) {
                                    ncomvAddr = s->BinIova + needComv;
                                    ncomvLen  = needNcomv;
                                    lineAddr  = s->BinIova + needComv + needNcomv;
                                    lineLen   = rem - needNcomv;
                                } else {
                                    u32 hrem  = (rem / 2U) & ~0xFFFU;
                                    ncomvAddr = s->BinIova + needComv;
                                    ncomvLen  = hrem;
                                    lineAddr  = s->BinIova + needComv + hrem;
                                    lineLen   = rem - hrem;
                                }
                            } else if (s->Scratch1Iova && s->Scratch1Size >= 0x80000U) {
                                u32 q = (s->Scratch1Size / 4U) & ~0xFFFU;
                                binAddr   = s->Scratch1Iova;           binSz    = q;
                                comvAddr  = s->Scratch1Iova + q;       comvLen  = q;
                                ncomvAddr = s->Scratch1Iova + 2U * q;  ncomvLen = q;
                                lineAddr  = s->Scratch1Iova + 3U * q;  lineLen  = s->Scratch1Size - 3U * q;
                            }
                        }
                        cfg.vals[8] = comvCnt;
                    } else if (s->Codec == HFI_CODEC_DECODE_VP9) {
                        /* SM8750 Iris35 VP9: PERSIST <- Bin (0x8E0000), BIN <- Scratch1 (uncarved), LINE <- Persist (or FgPool) */
                        persAddr  = s->BinIova;      persLen  = s->BinSize;
                        binAddr   = s->Scratch1Iova; binSz    = s->Scratch1Size;
                        u32 needLine = XlatCalcDecLineSize(HFI_CODEC_DECODE_VP9, w, h, s->OpbSplitActive);
                        if (s->PersistIova && s->PersistSize >= needLine) {
                            lineAddr = s->PersistIova;
                            lineLen  = s->PersistSize;
                        } else {
#if XLAT_ENABLE_HEVC || XLAT_ENABLE_AV1
                            u32 fgLine = allowFgBoost ? XlatFgPoolAllocLocked(ctx, s, needLine) : 0U;
                            if (fgLine != 0U) {
                                lineAddr = fgLine;
                                lineLen  = needLine;
                                fgUsed   = 1U;
                            } else
#endif
                            {
                                lineAddr = s->PersistIova;
                                lineLen  = s->PersistSize;
                            }
                        }
                    }
#if XLAT_ENABLE_HEVC
                    else if (s->Codec == HFI_CODEC_DECODE_HEVC) {
                        /* SM8750 Iris35 HEVC: BIN <- Scratch1, COMV <- Bin (or FgPool if undersized),
                         * PERSIST (0xAE000) + NON_COMV + LINE carved from PersistIova (or FgPool if undersized) */
                        binAddr = s->Scratch1Iova; binSz = s->Scratch1Size;
                        u32 needPers  = 0xAE000U;
                        u32 needNcomv = XlatAlignUp(XlatHevcCalcNonComvSize(w, h), 0x1000U);
                        u32 needLine  = XlatCalcDecLineSize(HFI_CODEC_DECODE_HEVC, w, h, lineIsOpb);
                        u32 oneComv   = XlatAlignUp((((w + 15U) >> 4) * ((h + 15U) >> 4)) << 8, 512U);
                        u32 needComv  = XlatAlignUp(oneComv * comvCnt + 512U, 0x1000U);
                        u32 pOff = 0U;
                        persAddr = 0U; persLen = 0U;
                        if (s->BinIova && s->BinSize >= needComv) {
                            comvAddr = s->BinIova;
                            comvLen  = s->BinSize;
                        }
                        if (s->PersistIova && s->PersistSize >= needPers) {
                            persAddr = s->PersistIova;
                            persLen  = needPers;
                            pOff     = needPers;
                        }
                        if (s->PersistIova && s->PersistSize >= pOff + needNcomv) {
                            ncomvAddr = s->PersistIova + pOff;
                            ncomvLen  = needNcomv;
                            pOff     += needNcomv;
                        }
                        if (s->PersistIova && s->PersistSize >= pOff + needLine) {
                            lineAddr = s->PersistIova + pOff;
                            lineLen  = s->PersistSize - pOff;
                        }
                        if (allowFgBoost && (!persAddr || !comvAddr || !ncomvAddr || !lineAddr)) {
                            u32 fgNeed = (persAddr  ? 0U : needPers)
                                       + (comvAddr  ? 0U : needComv)
                                       + (ncomvAddr ? 0U : needNcomv)
                                       + (lineAddr  ? 0U : needLine);
                            u32 fgBase = XlatFgPoolAllocLocked(ctx, s, fgNeed);
                            if (fgBase != 0U) {
                                u32 fo = 0U;
                                if (!persAddr)  { persAddr  = fgBase + fo; persLen  = needPers;  fo += needPers;  }
                                if (!comvAddr)  { comvAddr  = fgBase + fo; comvLen  = needComv;  fo += needComv;  }
                                if (!ncomvAddr) { ncomvAddr = fgBase + fo; ncomvLen = needNcomv; fo += needNcomv; }
                                if (!lineAddr)  { lineAddr  = fgBase + fo; lineLen  = needLine;  fo += needLine;  }
                                fgUsed = 1U;
                            }
                        }
                        if (!comvAddr) {
                            comvAddr = s->BinIova;
                            comvLen  = s->BinSize;
                            u32 fit  = (s->BinSize > 512U && oneComv) ? ((s->BinSize - 512U) / oneComv) : 6U;
                            if (fit < 1U) fit = 1U;
                            if (comvCnt > fit) comvCnt = fit;
                        }
                        if (!persAddr || !ncomvAddr || !lineAddr) {
                            if (s->PersistIova && s->PersistSize > needPers + needNcomv) {
                                persAddr  = s->PersistIova;
                                persLen   = needPers;
                                ncomvAddr = s->PersistIova + needPers;
                                ncomvLen  = needNcomv;
                                lineAddr  = ncomvAddr + needNcomv;
                                lineLen   = s->PersistSize - needPers - needNcomv;
                            }
                        }
                        cfg.vals[8] = comvCnt;
                    }
#endif
#if XLAT_ENABLE_AV1
                    else if (s->Codec == HFI_CODEC_DECODE_AV1) {
                        /* SM8750 Iris35 AV1 (v134 fix for av1DecCalcBufReq(1701) "host 9 < fw 11" -> HFI_ERROR_FATAL!):
                         *   - BIN <- Scratch1 (uncarved), PARTIAL_DATA <- Partial (eBufType==5, CB_1947).
                         *   - PERSIST (0x1EE000) + LINE (exact HFI_BUFFER_LINE_AV1D) from Persist or FgPool.
                         *   - COMV: Iris35 FW requires >= 11 slots (msm_vidc_buffer_iris35.c:78 uses min_count+7=11..18).
                         *     Target 14x (<=1440p, fits 3 concurrent 1440p sessions in 64 MiB FgPool) or 12x (4K, step-down 11x)
                         *     on CB_1940 FgPool whenever Windows KMD's BinSize holds < 11 slots! */
                        binAddr   = s->Scratch1Iova; binSz   = s->Scratch1Size;
                        ncomvAddr = 0U;              ncomvLen = 0U;
                        u32 needPers = 0x1EE000U;
                        u32 needLine = XlatCalcDecLineSize(HFI_CODEC_DECODE_AV1, w, h, lineIsOpb);
                        if (lineIsOpb && filmGrain) s->PscFilmGrain = 1U;
                        u32 perComv  = XlatAv1CalcPerComv(w, h);
                        u32 minFwComv = 11U;
                        u32 targetComv = ((u64)w * (u64)h <= 2560ULL * 1440ULL) ? 14U : 12U;

                        u32 pOff = 0U;
                        persAddr = 0U; persLen = 0U;
                        if (s->PersistIova && s->PersistSize >= needPers) {
                            persAddr = s->PersistIova;
                            persLen  = needPers;
                            pOff     = needPers;
                        }
                        if (s->PersistIova && s->PersistSize >= pOff + needLine) {
                            lineAddr = s->PersistIova + pOff;
                            lineLen  = s->PersistSize - pOff;
                        }
                        if (perComv && s->BinIova && s->BinSize >= minFwComv * perComv) {
                            comvCnt  = s->BinSize / perComv;
                            if (comvCnt > 18U) comvCnt = 18U;
                            comvAddr = s->BinIova;
                            comvLen  = s->BinSize;
                        }
                        if (allowFgBoost && (!persAddr || !lineAddr || !comvAddr)) {
                            u32 fgExtra = (persAddr ? 0U : needPers) + (lineAddr ? 0U : needLine);
                            u32 fgBase  = 0U;
                            if (!comvAddr && perComv) {
                                u32 tryCnts[2] = { targetComv, minFwComv };
                                for (u32 ti = 0U; ti < 2U; ti++) {
                                    u32 tc = tryCnts[ti];
                                    if (ti == 1U && tc == tryCnts[0]) break;
                                    u32 needComv = XlatAlignUp(tc * perComv, 0x1000U);
                                    fgBase = XlatFgPoolAllocLocked(ctx, s, needComv + fgExtra);
                                    if (fgBase != 0U) {
                                        comvCnt  = tc;
                                        comvAddr = fgBase;
                                        comvLen  = needComv;
                                        u32 fo   = needComv;
                                        if (!persAddr) { persAddr = fgBase + fo; persLen = needPers; fo += needPers; }
                                        if (!lineAddr) { lineAddr = fgBase + fo; lineLen = needLine; fo += needLine; }
                                        fgUsed = 1U;
                                        break;
                                    }
                                }
                            } else if (fgExtra > 0U) {
                                fgBase = XlatFgPoolAllocLocked(ctx, s, fgExtra);
                                if (fgBase != 0U) {
                                    u32 fo = 0U;
                                    if (!persAddr) { persAddr = fgBase + fo; persLen = needPers; fo += needPers; }
                                    if (!lineAddr) { lineAddr = fgBase + fo; lineLen = needLine; fo += needLine; }
                                    fgUsed = 1U;
                                }
                            }
                        }
                        if (!comvAddr) {
                            comvAddr = s->BinIova;
                            comvLen  = s->BinSize;
                            comvCnt  = (perComv && s->BinSize >= perComv) ? (s->BinSize / perComv) : minFwComv;
                            if (comvCnt < 1U) comvCnt = 1U;
                        }
                        if (!persAddr || !lineAddr) {
                            if (s->PersistIova && s->PersistSize > needPers) {
                                persAddr = s->PersistIova;
                                persLen  = needPers;
                                lineAddr = s->PersistIova + needPers;
                                lineLen  = s->PersistSize - needPers;
                            }
                        }
                        cfg.vals[8] = comvCnt;
                    }
#endif

                    XlatSendPortCfg(ctx, s, HFI_PORT_BITSTREAM, &cfg);

                    s->SentPersIova  = persAddr;  s->SentPersSize  = persLen;
                    s->SentBinIova   = binAddr;   s->SentBinSize   = binSz;
                    s->SentComvIova  = comvAddr;  s->SentComvSize  = comvLen;
                    s->SentNcomvIova = ncomvAddr; s->SentNcomvSize = ncomvLen;
                    s->SentLineIova  = lineAddr;  s->SentLineSize  = lineLen;
                    s->IntBufQueuedMask = 0U;
                    s->IntBufReturnedMask = 0U;
                    s->RelSentMask = 0U;
                    if (persAddr  && persLen)  { s->IntBufQueuedMask |= 0x01U; XlatSendZeroBuf(ctx, s->C2SessId, HFI_BUFFER_PERSIST,  HFI_PORT_NONE,      0U, persAddr,  persLen); }
                    if (binAddr   && binSz)    { s->IntBufQueuedMask |= 0x02U; XlatSendZeroBuf(ctx, s->C2SessId, HFI_BUFFER_BIN,      HFI_PORT_BITSTREAM, 0U, binAddr,   binSz); }
                    if (comvAddr  && comvLen)  { s->IntBufQueuedMask |= 0x04U; XlatSendZeroBuf(ctx, s->C2SessId, HFI_BUFFER_COMV,     HFI_PORT_BITSTREAM, 0U, comvAddr,  comvLen); }
                    if (ncomvAddr && ncomvLen) { s->IntBufQueuedMask |= 0x08U; XlatSendZeroBuf(ctx, s->C2SessId, HFI_BUFFER_NON_COMV, HFI_PORT_BITSTREAM, 0U, ncomvAddr, ncomvLen); }
                    if (lineAddr  && lineLen)  { s->IntBufQueuedMask |= 0x10U; XlatSendZeroBuf(ctx, s->C2SessId, HFI_BUFFER_LINE,     HFI_PORT_BITSTREAM, 0U, lineAddr,  lineLen); }
#if XLAT_ENABLE_AV1
                    if (s->Codec == HFI_CODEC_DECODE_AV1) {
                        u32 partIova = s->PartialIova;
                        u32 partSize = s->PartialSize;
                        u32 synthPart = 0U;
                        if ((!partIova || !partSize) &&
                            __atomic_load_n(&ctx->PixPoolState, __ATOMIC_ACQUIRE) == 2U && ctx->PixPoolIova) {
                            /* v187_v20: When KMD/UMD omits eBufType==5 (scratch2 / PARTIAL_DATA, e.g. under OUTPUT2/OPB),
                             * Iris35 FW rejects START(PORT_BITSTREAM) with "Start internal buffer not set 2f expected 3f"
                             * (ERR 0x4000006 -> SESS_ERR_UNWIND -> all-zero AV1 frames!). Allocate exact AV1 IBC
                             * HFI_BUFFER_PARTIAL_DATA on CB_1947 PixDpbPool using dedicated PartPixBlk slab! */
                            u32 needPart = XlatCalcAv1PartialSize(w, h);
                            u32 allocIo = XlatPoolAllocBlksLocked(ctx->PixPoolBits, 384U, ctx->PixPoolIova,
                                                                  ctx->PixPoolSize, &s->PartPixBlkStart,
                                                                  &s->PartPixBlkCount, needPart);
                            if (allocIo) {
                                partIova = allocIo;
                                partSize = needPart;
                                synthPart = 1U;
                            }
                        }
                        if (partIova && partSize) {
                            s->SentPartIova = partIova;
                            s->SentPartSize = partSize;
                            s->IntBufQueuedMask |= 0x20U;
                            if (synthPart) {
                                XlatSendC2Buf(ctx, s->C2SessId, HFI_BUFFER_PARTIAL_DATA, HFI_PORT_BITSTREAM, 0U,
                                              partIova, partSize, 0U, 0U, 0ULL, HFI_BUF_HOST_FLAGS_CB_NON_SEC_PXL);
                                DxkmWppLog("C2XLAT AV1_PARTIAL_SYNTH: iova=0x%x sz=0x%x blk=%u",
                                           (u64)partIova, (u64)partSize, (u64)s->PartPixBlkCount, 0ULL);
                            } else {
                                XlatSendZeroBuf(ctx, s->C2SessId, HFI_BUFFER_PARTIAL_DATA, HFI_PORT_BITSTREAM, 0U,
                                                partIova, partSize);
                            }
                        }
                    }
#endif
                    DxkmWppLog("C2XLAT TX_INTBUF: bin=0x%x comv=0x%x ncomv=0x%x line=0x%x",
                               (u64)binSz, (u64)comvLen, (u64)ncomvLen, (u64)lineLen);
                    if (comvLen || fgUsed) {
                        DxkmWppLog("C2XLAT TX_COMV: c=%u cnt=%u fg=%u blk=%u",
                                   (u64)s->Codec, (u64)cfg.vals[8], (u64)fgUsed, (u64)s->FgBlkCount);
                    }

                    /* Subscribe IPSC + BITSTREAM properties, THEN START(BITSTREAM) */
                    XlatSendPscSub(ctx, s, HFI_PORT_BITSTREAM);
                    XlatSendSub(ctx, s->C2SessId, HFI_PORT_BITSTREAM, kInProp, sizeof(kInProp));
                    XlatSendPortCmd(ctx, s->C2SessId, HFI_CMD_START, HFI_PORT_BITSTREAM);

                    DxkmWppLog("C2XLAT TX_START: c=%u res=0x%x cfgLen=%u bd=%u",
                               (u64)s->Codec, (u64)cfg.vals[0], 0ULL, (u64)bd);
                    s->State = 2U; /* bs_started */
                }

                /* v131 D4B + v187_v12 P1: Live H.264 & HEVC codec-config synthesis
                 * (Frame 1 + ANY mid-stream SPS/PPS/VPS/QMatrix/resolution change!) */
                u32 avcCfgIova = 0U, avcCfgAlloc = 0U, avcCfgLen = 0U;
#if XLAT_ENABLE_HEVC
                if (pEngine && s->Codec == HFI_CODEC_DECODE_HEVC) {
                    u32 hHash = 2166136261U;
                    /* v187_v21: Hash ONLY SPS/PPS fields in DXVA_PicParams_HEVC!
                     * CRITICAL: Skip per-frame CurrPic (+0x06), slice RPS (+0x13..+0x17),
                     * IrapPicFlag/IdrPicFlag/IntraPicFlag/ReservedBits4 (+0x1E..+0x1F inside
                     * dwCodingSettingPicturePropertyFlags!), and POC/RefPicList (>= +0x78).
                     * Hashing +0x1E caused spurious HEVC_VPS_REEMIT on Frame 1 (IDR->P/B),
                     * which reset Iris35 FW's HEVC DPB and wiped Frame 0 reference! */
                    for (u32 bi = 0U; bi < 0x78U; bi++) {
                        if (bi == 0x06U || (bi >= 0x13U && bi <= 0x17U) || bi == 0x1EU || bi == 0x1FU) continue;
                        hHash ^= (u32)pp[bi];
                        hHash *= 16777619U;
                    }
                    if (hevcQm) {
                        hHash ^= 0xA55A0001U;
                        for (u32 bi = 0U; bi < 0x100U; bi++) {
                            hHash ^= (u32)hevcQm[bi];
                            hHash *= 16777619U;
                        }
                    }
                    hHash ^= (s->DispW << 16) | (s->DispH & 0xFFFFU);
                    hHash *= 16777619U;
                    if (wasFirstFrame || !s->HevcCfgValid || hHash != s->HevcCfgHash) {
                        u8 *cfgVa = NULL;
                        u32 cfgIova = 0U, cfgMax = 0U, useStage = 0U;
                        u32 cfgNeed = hevcQm ? 2560U : 512U;
                        if (XlatStageAlloc(ctx, s->C2SessId, cfgNeed, &cfgVa, &cfgIova)) {
                            cfgMax   = cfgNeed;
                            useStage = 1U;
                        }
                        if (!cfgVa) {
                            u8 *eng = (u8 *)pEngine;
                            u32 sbIova = *(u32 *)(eng + 0x1C4);
                            u8 *sbVa   = *(u8 **)(eng + 0x1C8);
                            if (sbIova && sbVa) {
                                u32 slotOff = 0x740U + (s->SlotIdx & 7U) * 0x100U;
                                cfgIova = sbIova + slotOff;
                                cfgVa   = sbVa + slotOff;
                                cfgMax  = 256U;
                            }
                        }
                        if (cfgVa && cfgIova && cfgMax) {
                            u32 cLen = XlatSynthHevcVpsSpsPps(pp, hevcQm, s->DispW, s->DispH, cfgVa, cfgMax);
                            if (useStage) dsb_sy(); else dmb_ish();
                            if (cLen > 0U) {
                                avcCfgIova  = cfgIova;
                                avcCfgAlloc = cfgMax;
                                avcCfgLen   = cLen;
                                s->HevcCfgValid = 1U;
                                s->HevcCfgHash  = hHash;
                                if (!wasFirstFrame) {
                                    DxkmWppLog("C2XLAT HEVC_VPS_REEMIT: res=0x%x qm=%u len=%u",
                                               (u64)((w << 16) | (h & 0xFFFFU)), (u64)(hevcQm != NULL), (u64)cLen, 0ULL);
                                }
                            } else if (useStage) {
                                XlatStageReleaseByIova(ctx, cfgIova);
                            }
                        }
                    }
                }
#endif
                if (pEngine && s->Codec == HFI_CODEC_DECODE_AVC) {
                    const DXVA_H264_PP *h264Pp = (const DXVA_H264_PP *)pp;
                    u32 ppsId = s->AvcLastPpsId;
#if XLAT_ENABLE_HEVC || XLAT_ENABLE_AV1
                    if (filledLen > 0U) {
                        const u8 *inVaAvc = XlatMapInputVa(ctx, inputIova, dataOff, filledLen);
                        if (inVaAvc) {
                            ppsId = XlatH264ExtractSlicePpsId(inVaAvc, filledLen);
                        }
                    }
#endif
                    u32 t8x8  = (h264Pp->wBitFields >> 13) & 1U;
                    u32 hasQm = (h264Qm != NULL && XlatH264QmIsCustom(h264Qm, t8x8)) ? 1U : 0U;
                    u32 cfgHash = XlatHashH264Cfg(h264Pp, h264Qm, hasQm, ppsId, s->DispW, s->DispH);
                    if (wasFirstFrame || !s->AvcCfgValid || cfgHash != s->AvcCfgHash) {
                        u8 *cfgVa = NULL;
                        u32 cfgIova = 0U, cfgMax = 0U, useStage = 0U;
                        u32 cfgNeed = hasQm ? 1024U : 512U;
#if XLAT_ENABLE_HEVC || XLAT_ENABLE_AV1
                        if (XlatStageAlloc(ctx, s->C2SessId, cfgNeed, &cfgVa, &cfgIova)) {
                            cfgMax   = cfgNeed;
                            useStage = 1U;
                        }
#endif
                        if (!cfgVa) {
                            u8 *eng = (u8 *)pEngine;
                            u32 sbIova = *(u32 *)(eng + 0x1C4);
                            u8 *sbVa   = *(u8 **)(eng + 0x1C8);
                            if (sbIova && sbVa) {
                                u32 slotOff = 0x740U + (s->SlotIdx & 7U) * 0x100U;
                                cfgIova = sbIova + slotOff;
                                cfgVa   = sbVa + slotOff;
                                cfgMax  = 256U;
                            }
                        }
                        if (cfgVa && cfgIova && cfgMax) {
                            u32 cLen = XlatSynthH264SpsPps(h264Pp, hasQm ? h264Qm : NULL, ppsId,
                                                           s->DispW, s->DispH, cfgVa, cfgMax);
                            if (useStage) dsb_sy(); else dmb_ish();
                            if (cLen > 0U) {
                                avcCfgIova  = cfgIova;
                                avcCfgAlloc = cfgMax;
                                avcCfgLen   = cLen;
                                s->AvcCfgValid  = 1U;
                                s->AvcCfgHash   = cfgHash;
                                s->AvcLastPpsId = ppsId;
                                if (!wasFirstFrame) {
                                    DxkmWppLog("C2XLAT AVC_SPS_REEMIT: res=0x%x pps=%u qm=%u len=%u",
                                               (u64)((w << 16) | (h & 0xFFFFU)), (u64)ppsId, (u64)hasQm, (u64)cLen);
                                }
                            }
#if XLAT_ENABLE_HEVC || XLAT_ENABLE_AV1
                            else if (useStage) {
                                XlatStageReleaseByIova(ctx, cfgIova);
                            }
#endif
                        }
                    }
                }

                /* Prepare final compressed bitstream (HEVC inline-RPS rewrite / VP9 WC staging + altref superframe / AV1 OBU synthesis) */
                u32 txIova = inputIova, txAlloc = allocLen, txOff = dataOff, txFill = filledLen;
                u32 effectiveShow = showFrame;
#if XLAT_ENABLE_HEVC || XLAT_ENABLE_AV1
                if (s->Codec == HFI_CODEC_DECODE_VP9 && filledLen > 0U) {
                    const u8 *inVa = XlatMapInputVa(ctx, inputIova, dataOff, filledLen);
                    u32 maxOut = filledLen + 64U;
                    u8 *stVa = NULL;
                    u32 stIova = 0U;
                    if (inVa && XlatStageAlloc(ctx, s->C2SessId, maxOut, &stVa, &stIova)) {
                        /* v123: Never force show_frame=1 / synthetic superframe on hidden VP9 altrefs
                         * when PrivDpb / OpbSplit is active; VPU decodes altref into internal DPB cleanly. */
                        u32 forceVp9Show = 0U;
                        u32 vp9WillShow = showFrame;
                        u32 stLen = XlatStageVp9Frame(inVa, filledLen, forceVp9Show, stVa, maxOut, &vp9WillShow);
                        if (stLen > 0U) {
                            dsb_sy();
                            txIova  = stIova;
                            txAlloc = XlatAlignUp(stLen, 256U);
                            txOff   = 0U;
                            txFill  = stLen;
                            effectiveShow = vp9WillShow;
                        } else {
                            XlatStageReleaseByIova(ctx, stIova);
                        }
                    }
                }
#endif
#if XLAT_ENABLE_HEVC
                if (s->Codec == HFI_CODEC_DECODE_HEVC && filledLen > 0U) {
                    const u8 *inVa = XlatMapInputVa(ctx, inputIova, dataOff, filledLen);
                    u32 maxOut = filledLen + 4096U;
                    u8 *stVa = NULL;
                    u32 stIova = 0U;
                    if (inVa && XlatStageAlloc(ctx, s->C2SessId, maxOut, &stVa, &stIova)) {
                        u32 rwLen = XlatRewriteHevcFrame(pp, inVa, filledLen, stVa, maxOut,
                                                         ctx->HevcRbspBuf, (u32)sizeof(ctx->HevcRbspBuf));
                        if (rwLen > 0U) {
                            dsb_sy();
                            txIova  = stIova;
                            txAlloc = XlatAlignUp(rwLen, 256U);
                            txOff   = 0U;
                            txFill  = rwLen;
                        } else {
                            XlatStageReleaseByIova(ctx, stIova);
                        }
                    } else {
                        DxkmWppLog("C2XLAT HEVC_RAW_FB: inVa=%u st=%u fill=%u",
                                   (u64)(inVa != NULL), (u64)ctx->StageState, (u64)filledLen, 0);
                    }
                }
#endif
#if XLAT_ENABLE_AV1
                u32 av1EmitSeq = 0U;
                u32 av1Held = 0U;
                if (s->Codec == HFI_CODEC_DECODE_AV1 && filledLen > 0U && av1NumTiles > 0U && av1TilesBuf) {
                    const u8 *inVa = XlatMapInputVa(ctx, inputIova, dataOff, filledLen);
                    u32 av1SeqHash = XlatHashAv1SeqHdr(pp, s->PscFilmGrain);
                    u32 emitSeq = (wasFirstFrame || !s->Av1SeqValid || av1SeqHash != s->Av1SeqHash) ? 1U : 0U;
                    av1EmitSeq = emitSeq;
                    if (av1FrameType == 1U || av1FrameType == 2U) {
                        effectiveShow = 1U; /* Forced show_frame=1 in av1_emit_frame_hdr_obu */
                    }
                    u8 *rawVa = NULL;
                    u32 rawIova = 0U;
                    if (s->State == 4U && !wasFirstFrame && !av1EmitSeq && av1FrameType == 1U &&
                        av1NumTiles <= 128U && inVa && XlatAv1NeedsLookahead(pp, &s->Av1State) &&
                        XlatStageAlloc(ctx, s->C2SessId, filledLen, &rawVa, &rawIova)) {
                        XLAT_AV1_HOLD *h = &s->Av1Hold;
                        xmemcpy(rawVa, inVa, filledLen);
                        dsb_sy();
                        xmemcpy(h->Pp, pp, 0x390U);
                        xmemcpy(h->Tiles, av1TilesBuf, av1NumTiles * 16U);
                        h->FrameSeq      = s->FrameSeq + 1U;
                        h->DpbIdx        = dpbIdx;
                        h->OpbIova       = opbIova;
                        h->FilledLen     = filledLen;
                        h->NumTiles      = av1NumTiles;
                        h->FrameType     = av1FrameType;
                        h->ShowFrame     = showFrame;
                        h->EffectiveShow = effectiveShow;
                        h->EmitSeq       = av1EmitSeq;
                        h->SeqHash       = av1SeqHash;
                        h->RawIova       = rawIova;
                        h->RawVa         = rawVa;
                        h->Active        = 1U;
                        av1Held          = 1U;
                        if (s->RawInFlightMask == 0U && s->DefDecHead == s->DefDecTail) {
                            XlatArmAv1HoldTimerLocked(ctx);
                        }
                    } else {
                        u32 maxOut = filledLen + 4096U + av1NumTiles * 8U;
                        u8 *stVa = NULL;
                        u32 stIova = 0U;
                        if (inVa && XlatStageAlloc(ctx, s->C2SessId, maxOut, &stVa, &stIova)) {
                            u32 usePrivDpb = (s->OpbSplitActive || s->PrivDpbActive) ? 1U : 0U;
                            u32 prevMiss = s->Av1State.av1RefMisses;
                            u32 obuLen = XlatSynthAv1Frame(pp, av1TilesBuf, av1NumTiles, s->PscFilmGrain, emitSeq,
                                                           usePrivDpb, &s->Av1State, inVa, filledLen, stVa, maxOut);
                            if (s->Av1State.av1RefMisses > prevMiss) {
                                DxkmWppLog("C2XLAT AV1_REF_MISS: seq=%u delta=%u tot=%u dpb=%u",
                                           (u64)(s->FrameSeq + 1U), (u64)(s->Av1State.av1RefMisses - prevMiss),
                                           (u64)s->Av1State.av1RefMisses, (u64)dpbIdx);
                            }
                            if (obuLen > 0U) {
                                dsb_sy();
                                XlatLogAv1Hdr(s->FrameSeq + 1U, &s->Av1State);
                                s->Av1SeqValid = 1U;
                                s->Av1SeqHash  = av1SeqHash;
                                txIova  = stIova;
                                txAlloc = XlatAlignUp(obuLen, 256U);
                                txOff   = 0U;
                                txFill  = obuLen;
                            } else {
                                XlatStageReleaseByIova(ctx, stIova);
                            }
                        } else {
                            DxkmWppLog("C2XLAT AV1_RAW_FB: inVa=%u st=%u tiles=%u",
                                       (u64)(inVa != NULL), (u64)ctx->StageState, (u64)av1NumTiles, 0);
                        }
                    }
                }
#endif

                /* Queue current frame's compressed bitstream + paired output RAW atomically via DefDecQ!
                 * v131 D3:
                 *   1) Under Unified DPB (PrivDpbActive==0), VPU35 retains hidden VP9 altref RAW[dpbIdx]
                 *      as an internal reference and completes via BS_DONE / NO_OUTPUT (so fence uses
                 *      FENCE_WAIT_BS to avoid deadlock, while RawInFlightMask + DefDecQ strictly block
                 *      premature slot reuse until VPU returns RAW[dpbIdx]!). Under PrivDpbActive==1,
                 *      VPU returns 0-byte RAW[dpbIdx] immediately -> FENCE_WAIT_RAW_ZERO.
                 *   2) NEVER skip queuing RAW while queuing BS (eliminates permanent BS-to-RAW FIFO shift)!
                 *   3) NEVER overwrite a live READONLY reference while earlier frames are in flight! */
                s->FrameSeq++;
                u32 expectedRawIdx = s->OpbSplitActive ? ((s->FrameSeq - 1U) & 31U) : dpbIdx;
                u32 vp9ZeroRawWait = (s->Codec == HFI_CODEC_DECODE_VP9 && !effectiveShow &&
                                      !s->OpbSplitActive && s->PrivDpbActive) ? 1U : 0U;
                if ((s->PendTail - s->PendHead) < XLAT_FIFO_CAP) {
                    u32 pSlot = s->PendTail & XLAT_FIFO_MASK;
                    s->PendWaitMode[pSlot] = effectiveShow ? FENCE_WAIT_RAW
                                           : (vp9ZeroRawWait ? FENCE_WAIT_RAW_ZERO : FENCE_WAIT_BS);
                    s->PendDpbIdx[pSlot]   = (u8)((effectiveShow || vp9ZeroRawWait) ? expectedRawIdx : 0xFFU);
                    s->PendBsSeq[pSlot]    = s->FrameSeq;
                    s->PendTail++;
                    s->PendingDecodeFrames = s->PendTail - s->PendHead;
                }
                ctx->FramesSubmitted++;
#if XLAT_ENABLE_AV1
                if (av1Held) {
                    /* Held in s->Av1Hold awaiting frame N+1 exact refresh_frame_flags or 4 ms timer flush */
                } else
#endif
                {
                u32 bsIdx = 1U + ((s->FrameSeq - 1U) % 31U);

                XLAT_DEF_DEC dItem;
                xmemset(&dItem, 0, sizeof(dItem));
                dItem.BsIdx      = bsIdx;
                dItem.TxIova     = txIova;
                dItem.TxAlloc    = txAlloc;
                dItem.TxOff      = txOff;
                dItem.TxFill     = txFill;
                dItem.FrameSeq   = s->FrameSeq;
                dItem.DpbIdx     = dpbIdx;
                dItem.CfgIova    = avcCfgIova;
                dItem.CfgAlloc   = avcCfgAlloc;
                dItem.CfgLen     = avcCfgLen;
                dItem.IsOpbSplit = s->OpbSplitActive ? 1U : 0U;
#if XLAT_ENABLE_AV1
                dItem.DrainBarrier = (s->Codec == HFI_CODEC_DECODE_AV1 && !wasFirstFrame &&
                                      (av1FrameType == 0U || av1FrameType == 3U || av1EmitSeq)) ? 1U : 0U;
#endif

                if (s->OpbSplitActive) {
                    if (opbIova && (effectiveShow || (s->Codec != HFI_CODEC_DECODE_AV1 && s->Codec != HFI_CODEC_DECODE_VP9))) {
                        u32 opbSlot = (s->FrameSeq - 1U) & 31U;
                        u32 is10Opb = (s->BitDepth >= 10U || s->DpbFmtCode == 0xC002U || s->OpbFmtCode == 0xC002U) ? 1U : 0U;
                        u32 stY     = s->OpbStrideY  ? s->OpbStrideY  : (is10Opb ? XlatAlignUp(w * 2U, 512U) : XlatAlignUp(w, 128U));
                        u32 hY      = s->OpbHeightY  ? s->OpbHeightY  : XlatAlignUp(h, 32U);
                        u32 stUV    = s->OpbStrideUV ? s->OpbStrideUV : stY;
                        u32 hUV     = s->OpbHeightUV ? s->OpbHeightUV : ((hY + 1U) >> 1);
                        u32 calcSz  = stY * hY + stUV * hUV;
                        u32 mapSz   = XlatLookupMappedSize(ctx, opbIova, 1U);
                        u32 opbSz   = (mapSz >= calcSz && mapSz > 0U) ? mapSz : (calcSz ? calcSz : s->DpbSize);
                        dItem.OpbSlot  = (u8)opbSlot;
                        dItem.OpbIova  = opbIova;
                        dItem.OpbSize  = opbSz;
                        dItem.QueueRaw = 1U;
                    }
                } else {
                    u32 rawIova = (dpbIdx < s->DpbCount) ? s->DpbIova[dpbIdx] : 0U;
                    u32 skipHiddenRaw = (s->Codec == HFI_CODEC_DECODE_AV1 &&
                                         (s->PrivDpbActive
#if XLAT_ENABLE_AV1
                                          || s->FgSplitActive
#endif
                                          ) && !effectiveShow) ? 1U : 0U;
                    if (rawIova && dpbIdx < 32U && !skipHiddenRaw) {
                        dItem.QueueRaw = 1U;
                    }
                }

                if ((s->DefDecTail - s->DefDecHead) < XLAT_FIFO_CAP) {
                    s->DefDecQ[s->DefDecTail & XLAT_FIFO_MASK] = dItem;
                    s->DefDecTail++;
                }
                XlatTryDrainDefDecLocked(ctx, s, &ringBell);
                DxkmWppLog("C2XLAT TX_FRAME: c=%u seq=%u dpb=%u opb=0x%x",
                           (u64)s->Codec, (u64)s->FrameSeq, (u64)((dpbIdx << 8) | effectiveShow), (u64)opbIova);
                }
            }
        }
    }
    /* 3b. v122 GPU-3: Encode TX commands (0x00011002 EncodeFrame, 0x00011009/0x00011003 GetSeqHdr, 0x00011005 Flush, 0x00011004 EOS) */
    else if (pkt->type == DXVA_CMD_ENCODE_FRAME_V2 && plSize >= 0x40U) {
        u32 dxvaId = *(const u32 *)(pl + 0x08);
        XLAT_SESSION *s = XlatFindSessByDxva(ctx, dxvaId, 0U);
        if (s && s->IsEncode && s->SysGen == ctx->SysGen && s->State < 5U &&
            ctx->SysInited && !ctx->ShuttingDown && !XlatVpuIsOff()) {
            XlatHandleEncFrameLocked(ctx, s, pl, plSize, &ringBell);
        }
    }
    else if ((pkt->type == DXVA_CMD_ENC_SEQ_HDR_V2 || pkt->type == DXVA_CMD_ENC_FLUSH_DONE_V2) && plSize >= 0x14U) {
        u32 dxvaId  = *(const u32 *)(pl + 0x08);
        u32 seqSz   = *(const u32 *)(pl + 0x0C);
        u32 seqIova = *(const u32 *)(pl + 0x10);
        XLAT_SESSION *s = XlatFindSessByDxva(ctx, dxvaId, 0U);
        if (s && s->IsEncode && s->SysGen == ctx->SysGen && s->State < 5U &&
            ctx->SysInited && !ctx->ShuttingDown && !XlatVpuIsOff()) {
            XlatHandleEncSeqHdrLocked(ctx, s, seqIova, seqSz, &ringBell);
        }
    }
    else if (pkt->type == DXVA_CMD_ENC_FLUSH_V2 && plSize >= 0x0CU) {
        u32 dxvaId = *(const u32 *)(pl + 0x08);
        XLAT_SESSION *s = XlatFindSessByDxva(ctx, dxvaId, 0U);
        if (s && s->IsEncode && s->SysGen == ctx->SysGen && s->State < 5U &&
            ctx->SysInited && !ctx->ShuttingDown && !XlatVpuIsOff()) {
            if (s->EncStarted && XlatEncHasInflightOut(s)) {
                s->EncFlushPending = 1U;
                s->EncDrainAcked   = 1U;
                XlatSendEncDrain(ctx, s->C2SessId);
                ringBell = 1U;
            } else {
                s->EncFlushPending = 0U;
                s->EncDrainAcked   = 0U;
                XlatEncRxPush(ctx, DXVA_CMD_ENC_FLUSH_DONE_V2, s->DxvaSessId, NULL);
                XlatNudgeIrq(ctx);
                ringBell = 1U;
            }
        }
    }
    else if (pkt->type == DXVA_CMD_ENC_EOS_V2 && plSize >= 0x0CU) {
        u32 dxvaId = *(const u32 *)(pl + 0x08);
        XLAT_SESSION *s = XlatFindSessByDxva(ctx, dxvaId, 0U);
        if (s && s->IsEncode && s->SysGen == ctx->SysGen && s->State < 5U &&
            ctx->SysInited && !ctx->ShuttingDown && !XlatVpuIsOff()) {
            /* Fix E5 (v127): Windows MFT pairs 1:1 input/output buffers and NEVER queues an extra
             * empty BITSTREAM buffer for VPU35 HFI_BUF_FW_FLAG_LAST. When frames are still in flight,
             * send HFI_CMD_DRAIN with EncDrainAcked=1 so EOS fires immediately upon final bitstream
             * completion; when 0 outputs are in flight, push DXVA_CMD_ENC_EOS_V2 + nudge IRQ now! */
            if (s->EncStarted && XlatEncHasInflightOut(s)) {
                s->EncEosPending = 1U;
                s->EncDrainAcked = 1U;
                XlatSendEncDrain(ctx, s->C2SessId);
                ringBell = 1U;
            } else {
                s->EncEosPending = 0U;
                s->EncDrainAcked = 0U;
                XlatEncRxPush(ctx, DXVA_CMD_ENC_EOS_V2, s->DxvaSessId, NULL);
                XlatNudgeIrq(ctx);
                ringBell = 1U;
            }
        }
    }
    /* 4. CloseActiveFenceV2 (0x02000002): payload = [flags(+0), fenceId(+4), uniqueSyncId(+8), syncBufIova(+12)] */
    else if (pkt->type == DXVA_CMD_CLOSE_FENCE_V2 && plSize >= 16U) {
        u32 fFlags = *(const u32 *)(pl + 0);
        u32 fId    = *(const u32 *)(pl + 4);
        u32 uSync  = *(const u32 *)(pl + 8);
        u32 sbIova = *(const u32 *)(pl + 12);
        /* Determine which VPU node (0=Node3 Decode +0x70D0, 1=Node4 Encode +0x70D8) owns this fence */
        u32 closeSlot = ctx->PendingCloseFenceSlot;
        XLAT_SESSION *sHint = (closeSlot != 0U && closeSlot <= MAX_SESSIONS) ? &ctx->Sess[closeSlot - 1U] : NULL;
        if (!sHint) {
            for (u32 i = 0; i < MAX_SESSIONS; i++) {
                XLAT_SESSION *c = &ctx->Sess[i];
                if (c->InUse && c->State < 5U && c->PendHead != c->PendTail) {
                    if (sbIova && c->LastSyncBufIova == sbIova) { sHint = c; break; }
                    if (!sHint) sHint = c;
                }
            }
        }
        if (!sHint && ctx->Sess[ctx->ActiveSessIdx].InUse) {
            sHint = &ctx->Sess[ctx->ActiveSessIdx];
        }
        u32 nodeIdx = (sHint && sHint->IsEncode) ? 1U : 0U;
        u32 isPreempt = ((fFlags & 2U) != 0U) ? 1U : 0U;
        if (ctx->Engine) {
            /* Check syncTable preempt bit on detected node first, then alternate node */
            for (u32 ni = 0U; ni < 2U && !isPreempt; ni++) {
                u32 candN = (ni == 0U) ? nodeIdx : (nodeIdx ^ 1U);
                u8 *pSubChk = *(u8 **)((u8 *)ctx->Engine + XlatSubEngineOff(candN));
                if (pSubChk) {
                    u8 *stbl = *(u8 **)(pSubChk + PSUB_OFF_SYNC_TBL);
                    u32 scnt = *(const u32 *)(pSubChk + PSUB_OFF_SYNC_CNT);
                    if (stbl && uSync < scnt && (__atomic_load_n(stbl + ((u64)uSync * 0x30U), __ATOMIC_ACQUIRE) & 1U)) {
                        isPreempt = 1U;
                        nodeIdx = candN;
                    }
                }
            }
        }
        if (isPreempt) {
#if XLAT_ENABLE_AV1
            u32 preBell = 0U;
            if (nodeIdx == 0U) {
                for (u32 i = 0U; i < MAX_SESSIONS; i++) {
                    XLAT_SESSION *c = &ctx->Sess[i];
                    if (c->InUse && c->Codec == HFI_CODEC_DECODE_AV1 && c->State == 4U && c->Av1Hold.Active) {
                        XlatAv1CommitHeldLocked(ctx, c, -1, &preBell);
                    }
                }
                XlatCancelAv1HoldTimerLocked(ctx);
            }
#endif
            ctx->PreemptPending[nodeIdx]    = 1U;
            ctx->PreemptFenceId[nodeIdx]    = fId;
            ctx->PreemptUniqueSync[nodeIdx] = uSync;
            ctx->PreemptSyncIova[nodeIdx]   = sbIova;
            if (!XlatAnySessionHasPendingFenceLocked(ctx, nodeIdx)) {
                XlatCompletePreemptLocked(ctx, nodeIdx, txDirectFence[nodeIdx],
                                          &txPreemptFence[nodeIdx], &txPreemptLastDma[nodeIdx]);
                ringBell = 0U;
            } else {
                DxkmWppLog("C2XLAT PREEMPT_HOLD: n=%u pf=0x%x s=0x%x fl=0x%x", (u64)nodeIdx, (u64)fId, (u64)uSync, (u64)fFlags);
#if XLAT_ENABLE_AV1
                ringBell = preBell;
#else
                ringBell = 0U;
#endif
            }
        } else {
        ctx->PendingCloseFenceSlot = 0U;
        XLAT_SESSION *sc = (closeSlot != 0U && closeSlot <= MAX_SESSIONS) ? &ctx->Sess[closeSlot - 1U] : NULL;
        if (sc && sc->InUse && sc->IntBufQueuedMask != 0U && ((sc->FenceTail - sc->FenceHead) < XLAT_FIFO_CAP)) {
            u32 slot = sc->FenceTail & XLAT_FIFO_MASK;
            sc->FenceId[slot]           = fId;
            sc->FenceUniqueSyncId[slot] = uSync;
            sc->FenceSyncBufIova[slot]  = sbIova;
            sc->FenceWaitMode[slot]     = FENCE_WAIT_CLOSE;
            sc->FenceDpbIdx[slot]       = 0xFFU;
            sc->FenceBsSeq[slot]        = 0U;
            sc->FenceTail++;
            if (sbIova) sc->LastSyncBufIova = sbIova;
            DxkmWppLog("C2XLAT CLOSE_HOLD: dx=%u f=0x%x st=%u sp=%u",
                       (u64)sc->DxvaSessId, (u64)fId, (u64)sc->State, (u64)sc->StopPendingMask);
            ringBell = 0U;
        } else {
            XLAT_SESSION *sPendSync = NULL, *sPend = NULL;
            for (u32 i = 0; i < MAX_SESSIONS; i++) {
                XLAT_SESSION *c = &ctx->Sess[i];
                if (!c->InUse || c->State >= 5U) continue;
                if (c->PendHead == c->PendTail) continue;
                u32 matchSb = (sbIova && c->LastSyncBufIova == sbIova) ? 1U : 0U;
                if (matchSb && !sPendSync) sPendSync = c;
                if (!sPend) sPend = c;
            }
            XLAT_SESSION *s = sPendSync ? sPendSync : (sPend ? sPend : &ctx->Sess[ctx->ActiveSessIdx]);
            if (s->InUse && s->State < 5U && ((s->FenceTail - s->FenceHead) < XLAT_FIFO_CAP)) {
                u32 sNode = s->IsEncode ? 1U : 0U;
                u32 wasEmpty = (s->FenceHead == s->FenceTail) ? 1U : 0U;
                u32 slot = s->FenceTail & XLAT_FIFO_MASK;
                u8  waitMode = FENCE_WAIT_CTRL;
                u8  dpbExpect = 0xFFU;
                u32 bsSeq    = 0U;
                if (s->PendHead != s->PendTail) {
                    u32 pSlot = s->PendHead & XLAT_FIFO_MASK;
                    waitMode  = s->PendWaitMode[pSlot];
                    dpbExpect = s->PendDpbIdx[pSlot];
                    bsSeq     = s->PendBsSeq[pSlot];
                    s->PendHead++;
                    s->PendingDecodeFrames = s->PendTail - s->PendHead;
                }
                s->FenceId[slot]           = fId;
                s->FenceUniqueSyncId[slot] = uSync;
                s->FenceSyncBufIova[slot]  = sbIova;
                s->FenceWaitMode[slot]     = waitMode;
                s->FenceDpbIdx[slot]       = dpbExpect;
                s->FenceBsSeq[slot]        = bsSeq;
                s->FenceTail++;
                if (sbIova) s->LastSyncBufIova = sbIova;
                if (wasEmpty && (waitMode == FENCE_WAIT_CTRL ||
                                 (waitMode == FENCE_WAIT_BS && s->LastBsDoneSeq != 0U && bsSeq <= s->LastBsDoneSeq))) {
                    ringBell |= XlatCompleteFences(ctx, s, 0U, 0U, &txDirectFence[sNode]);
                } else {
                    ringBell = 0U;
                }
            } else {
                if (!XlatTryDirectFenceMarkLocked(ctx, nodeIdx, fId, uSync, sbIova, &txDirectFence[nodeIdx])) {
                    ringBell |= XlatWriteSyncDirect(ctx, nodeIdx, fId, uSync, sbIova);
                }
            }
        }
        }
    }
    /* 5. Session End (0x00010001): begin HFI_CMD_STOP immediately while holding FENCE_WAIT_CLOSE
     * until RX_CLOSE! Prevents 5s TDR deadlock if a frame produced NO_OUTPUT or client aborted mid-stream,
     * while still keeping CB_1940 internal/persist buffers mapped until Xtensa completes STOP+RELEASE+CLOSE. */
    else if (pkt->type == DXVA_CMD_SESSION_END_V2 && plSize >= 12U) {
        u32 dxvaId = *(const u32 *)(pl + 8);
        XLAT_SESSION *s = XlatFindSessByDxva(ctx, dxvaId, 0U);
        if (s) {
            if (s->SysGen != ctx->SysGen || !ctx->SysInited || ctx->ShuttingDown || XlatVpuIsOff()) {
                u32 sNode = s->IsEncode ? 1U : 0U;
                if (s->FenceHead != s->FenceTail) {
                    u32 df = 0U;
                    (void)XlatCompleteFences(ctx, s, 3U, 0U, &df);
                    if (df != 0U && (txDirectFence[sNode] == 0U || (s32)(df - txDirectFence[sNode]) > 0)) {
                        txDirectFence[sNode] = df;
                    }
                }
#if XLAT_ENABLE_AV1
                XlatAv1DiscardHeldLocked(ctx, s);
#endif
#if XLAT_ENABLE_HEVC || XLAT_ENABLE_AV1
                XlatStageReleaseBySess(ctx, s->C2SessId);
                XlatFgPoolFreeLocked(ctx, s);
#endif
                XlatEncRxPurgeSess(ctx, dxvaId);
                s->InUse = 0U;
                ctx->PendingCloseFenceSlot = 0U;
                /* v187_v12 P0: Always pass back DXVA_CMD_SESSION_END_V2 so VedDPC fires KeSetEvent(pEngine+0x58B8)
                 * and VedDestroySession never hangs indefinitely on stale/powered-off close! */
                XlatEncRxPush(ctx, DXVA_CMD_SESSION_END_V2, dxvaId, NULL);
                XlatNudgeIrq(ctx);
                __atomic_fetch_add(&gXlatSlot.VpuStaleDrops, 1U, __ATOMIC_RELAXED);
                DxkmWppLog("C2XLAT DROP_END: dx=%u gen=%u init=%u sd=%u",
                           (u64)dxvaId, (u64)s->SysGen, (u64)ctx->SysInited, (u64)ctx->ShuttingDown);
            } else {
                ctx->PendingCloseFenceSlot = (s->IntBufQueuedMask != 0U) ? (s->SlotIdx + 1U) : 0U;
                if (s->State < 5U) {
                    XlatBeginSessionClose(ctx, s);
                    ringBell = 1U;
                }
            }
        }
    }

    for (u32 ni = 0U; ni < 2U; ni++) {
        if (ctx->PreemptPending[ni] && !XlatAnySessionHasPendingFenceLocked(ctx, ni)) {
            XlatCompletePreemptLocked(ctx, ni, txDirectFence[ni], &txPreemptFence[ni], &txPreemptLastDma[ni]);
        }
    }

    if (XlatVpuIsOff() != 0U) {
        ringBell = 0U;
    }

    if (relFn) relFn(&ctx->Lock, oldIrql);
    for (u32 ni = 0U; ni < 2U; ni++) {
        if (txDirectFence[ni])  XlatNotifyDirectFence(ctx, pEngine, ni, txDirectFence[ni]);
        if (txPreemptFence[ni]) XlatNotifyDirectPreempt(ctx, pEngine, ni, txPreemptFence[ni], txPreemptLastDma[ni]);
    }

    if (pOutNeedIntr) *pOutNeedIntr = ringBell;
    return STATUS_SUCCESS;
}

/* ============================================================================
 * ENTRY #2: XlatOnRead — replaces VedHfiWQueueTryRead (0x1400996b8)
 * Runs inside qcdxkm8480.sys VedDPC (serialized by qcdxkm8480's own lock!)
 * ============================================================================ */
NTSTATUS XlatOnRead(void *pQueue, void *pQueueBufVA, void *pOutBuf, u32 MaxDwords, u32 *pOutPending, void *pEngine) {
    if (gXlatSlot.Flags & 1U) {
        return OrigReadTramp(pQueue, pQueueBufVA, pOutBuf, MaxDwords, pOutPending, pEngine);
    }

    /* CRITICAL: VedHfiWQueueTryRead is called for BOTH MSGQ (*(pEngine+0xF0)) AND DBGQ (*(pEngine+0x108))!
     * Pass DBGQ straight through AND mirror its ASCII log text into qcdxkm8480 WPP (VFW_DBG)! */
    if (pEngine && pQueue != *(void **)((u8 *)pEngine + 0xF0)) {
        NTSTATUS st = OrigReadTramp(pQueue, pQueueBufVA, pOutBuf, MaxDwords, pOutPending, pEngine);
        if (st == STATUS_SUCCESS && pOutBuf && MaxDwords >= 8U) {
            u32 sz = *(const u32 *)pOutBuf;
            if (sz > 16U) {
                XlatLogAscii("VFW_DBG: %s", (const volatile u8 *)pOutBuf + 16U, sz - 16U);
            }
        }
        return st;
    }

    XLAT_CTX *ctx = XlatGetCtx();
    if (!ctx) {
        return OrigReadTramp(pQueue, pQueueBufVA, pOutBuf, MaxDwords, pOutPending, pEngine);
    }
    ctx->MsgQueue      = pQueue;
    ctx->MsgQueueBufVA = pQueueBufVA;
    ctx->Engine        = pEngine;

    PFN_KeAcquireSpinLockRaiseToDpc acqFn = IAT_KeAcquireSpinLockRaiseToDpc;
    PFN_KeReleaseSpinLock           relFn = IAT_KeReleaseSpinLock;

    /* v126 Fix E2: Drain queued multi-event Encode RX items (e.g. EOS right after final frame) */
    if (pOutBuf && MaxDwords >= 34U) {
        u8 irqlQ = acqFn ? acqFn(&ctx->Lock) : 0U;
        if (ctx->EncRxHead != ctx->EncRxTail) {
            XLAT_ENC_RX_ITEM item;
            xmemcpy(&item, &ctx->EncRxQ[ctx->EncRxHead & XLAT_ENC_RX_Q_MSK], sizeof(item));
            ctx->EncRxHead++;
            u32 moreEnc = (ctx->EncRxHead != ctx->EncRxTail) ? 1U : 0U;
            if (relFn) relFn(&ctx->Lock, irqlQ);
            XlatBuildEncRxDonePkt(pOutBuf, item.RxType, item.DxvaId, &item.Out);
            if (pOutPending) {
                u32 hwPending = (pQueue && (*(volatile u32 *)((u8 *)pQueue + 0x30U) != *(volatile u32 *)((u8 *)pQueue + 0x34U))) ? 1U : 0U;
                *pOutPending = (moreEnc || hwPending) ? 1U : 0U;
            }
            return STATUS_SUCCESS;
        }
        if (relFn) relFn(&ctx->Lock, irqlQ);
    }

    u32 batchBell = 0U;
    u32 batchLogSfr = 0U;
    u32 batchDirectFence[2] = { 0U, 0U };
    u32 batchPreemptFence[2] = { 0U, 0U };
    u32 batchPreemptLastDma[2] = { 0U, 0U };

    for (u32 iter = 0; iter < 256U; iter++) {
        NTSTATUS st = OrigReadTramp(pQueue, pQueueBufVA, pOutBuf, MaxDwords, pOutPending, pEngine);
        if (pQueue) {
            *(volatile u32 *)((u8 *)pQueue + 0x20U) = 1U;
            dmb_ish();
        }
        if (st != STATUS_SUCCESS) {
            if (pQueue && (*(volatile u32 *)((u8 *)pQueue + 0x30U) != *(volatile u32 *)((u8 *)pQueue + 0x34U))) {
                continue;
            }
            if (batchLogSfr) XlatLogSfr(pEngine);
            for (u32 ni = 0U; ni < 2U; ni++) {
                if (batchDirectFence[ni])  XlatNotifyDirectFence(ctx, pEngine, ni, batchDirectFence[ni]);
                if (batchPreemptFence[ni]) XlatNotifyDirectPreempt(ctx, pEngine, ni, batchPreemptFence[ni], batchPreemptLastDma[ni]);
            }
            if (batchBell) XlatRingDoorbell(pEngine);
            return st;
        }

        const HFI_HDR *hdr = (const HFI_HDR *)pOutBuf;
        u32 totalBytes = hdr->size;
        if (totalBytes > MaxDwords * 4U) totalBytes = MaxDwords * 4U;

        /* Pass HFI_CMD_INIT / system init replies straight through to qcdxkm8480 */
        if (XlatIsSystemInit(pOutBuf, totalBytes)) {
            const HFI_PKT *sp = (const HFI_PKT *)((const u8 *)pOutBuf + sizeof(HFI_HDR));
            if (sp->type == HFI_CMD_INIT && (sp->flags & 0x0CU) == 0U) {
                u8 irqlInit = acqFn ? acqFn(&ctx->Lock) : 0U;
                ctx->SysInited = 1U;
                ctx->ShuttingDown = 0U;
                if (relFn) relFn(&ctx->Lock, irqlInit);
                DxkmWppLog("C2XLAT RX_INIT_OK: gen=%u fl=0x%x", (u64)ctx->SysGen, (u64)sp->flags, 0, 0);
            }
            if (batchLogSfr) XlatLogSfr(pEngine);
            for (u32 ni = 0U; ni < 2U; ni++) {
                if (batchDirectFence[ni])  XlatNotifyDirectFence(ctx, pEngine, ni, batchDirectFence[ni]);
                if (batchPreemptFence[ni]) XlatNotifyDirectPreempt(ctx, pEngine, ni, batchPreemptFence[ni], batchPreemptLastDma[ni]);
            }
            if (batchBell) XlatRingDoorbell(pEngine);
            ctx->RxTotal++;
            return st;
        }

        u8 oldIrql = acqFn ? acqFn(&ctx->Lock) : 0U;
        ctx->RxTotal++;
        ctx->C2RxTotal++;
        XLAT_SESSION *s = XlatFindSessByC2(ctx, hdr->session_id);
        u32 sNode = (s && s->IsEncode) ? 1U : 0U;
        u32 needBell = 0U;
        u32 passBackType = 0U;
        u32 passBackDxvaId = 0U;
        u32 passBackFlags = 1U; /* HFI_FW_FLAGS_SUCCESS */
        u32 passBackErr = 0U;
        u32 fatalSysErr = 0U;
        u32 fatalErr0 = 0U;
        u32 fatalErr1 = 0U;
        XLAT_ENC_RX_OUT encRx;
        xmemset(&encRx, 0, sizeof(encRx));
        u32 logSfrNow = 0U;
        u32 gotIpsc = 0U;
        u32 gotOpsc = 0U;
        u32 bsDoneSeen = 0U;
        u32 gotNoOutput = 0U;
        u32 directFenceNow = 0U;
        u32 fatalFenceNow[2] = { 0U, 0U };

        /* v126 Fix E1: Pre-scan HFI_PROP_PICTURE_TYPE (0x03000162) BEFORE HFI_CMD_BUFFER!
         * VPU35 packs HFI_CMD_BUFFER ahead of HFI_PROP_PICTURE_TYPE in the same hfi_header. */
        u32 msgPicType = 0U;
        if (s && s->IsEncode) {
            u32 scanOff = (u32)sizeof(HFI_HDR);
            for (u32 spIdx = 0; spIdx < hdr->num_packets && scanOff + sizeof(HFI_PKT) <= totalBytes; spIdx++) {
                const HFI_PKT *sp = (const HFI_PKT *)((const u8 *)pOutBuf + scanOff);
                if (sp->size < sizeof(HFI_PKT) || scanOff + sp->size > totalBytes) break;
                if (sp->type == HFI_PROP_PICTURE_TYPE && sp->size >= sizeof(HFI_PKT) + 4U) {
                    msgPicType = *(const u32 *)((const u8 *)sp + sizeof(HFI_PKT));
                    s->EncLastPicType = msgPicType;
                }
                scanOff += sp->size;
            }
        }

        /* Walk all sub-packets in this HFI response header (capture ALL PSC/prop packets before acting!) */
        u32 sessRejErr = 0U;
        u32 off = (u32)sizeof(HFI_HDR);
        for (u32 pIdx = 0; pIdx < hdr->num_packets && off + sizeof(HFI_PKT) <= totalBytes; pIdx++) {
            const HFI_PKT *pkt = (const HFI_PKT *)((const u8 *)pOutBuf + off);
            if (pkt->size < sizeof(HFI_PKT) || off + pkt->size > totalBytes) break;
            const u8 *pl = (const u8 *)pkt + sizeof(HFI_PKT);
            u32 plSz = pkt->size - (u32)sizeof(HFI_PKT);

            if ((pkt->type & 0xFF000000U) == 0x04000000U || (pkt->type & 0xFF000000U) == 0x05000000U) {
                ctx->LastErrorType = pkt->type;
                ctx->LastErrorSess = hdr->session_id;
                u32 e0 = (plSz >= 4U) ? *(const u32 *)(pl + 0) : 0U;
                u32 e1 = (plSz >= 8U) ? *(const u32 *)(pl + 4) : 0U;
                DxkmWppLog("C2XLAT ERR: t=0x%x fl=0x%x p0=0x%x p1=0x%x",
                           (u64)pkt->type, (u64)pkt->flags, (u64)e0, (u64)e1);
                if ((pkt->type & 0xFF000000U) == 0x05000000U) {
                    /* v123: Fatal system error (0x05000001 WD_TIMEOUT / 0x05000002 NOC / 0x05000003 FATAL):
                     * Always mark system uninitialized, log SFR, unwind dead sessions, and pass through to KMD! */
                    logSfrNow   = 1U;
                    ctx->SysInited = 0U;
                    fatalSysErr = pkt->type;
                    fatalErr0   = e0;
                    fatalErr1   = e1;
                } else if (pkt->type == 0x04000001U || pkt->type == 0x04000002U ||
                           pkt->type == 0x04000004U || pkt->type == 0x04000005U ||
                           pkt->type == 0x04000006U || pkt->type == 0x04000007U) {
                    /* v134: Session-level rejection (UNKNOWN/MAX_SESS/INVALID_STATE/INSUFF_RES/BUF_NOT_SET/DRAP):
                     * firmware rejected command/buffer and will never complete pending fences on this session! */
                    sessRejErr = pkt->type;
                }
            }

            if (s) {
                u32 pt = pkt->type;
                if ((pt & 0xFFFFFF00U) == 0x03000100U) {
                    u32 pOff = pt & 0xFFU;
                    if (pOff == 0x6AU) {
                        gotNoOutput = 1U;
                    } else if (plSz >= 4U) {
                        u32 v = *(const u32 *)pl;
                        if (pOff == 0x03U)      s->PscRes = v;
                        else if (pOff == 0x05U && plSz >= 8U) { s->PscCrop[0] = v; s->PscCrop[1] = *(const u32 *)(pl + 4); }
                        else if (pOff == 0x20U) s->PscCodedFrames = v;
                        else if (pOff == 0x0FU) s->PscBitDepth = v;
                        else if (pOff == 0x24U) s->PscMinOut = v;
                        else if (pOff == 0x28U) s->PscPocType = v;
                        else if (pOff == 0x07U) s->PscProfile = v;
                        else if (pOff == 0x08U) s->PscLevel = v;
                        /* v126 Fix E1: HFI_PROP_PICTURE_TYPE (0x62) for encode is captured in pre-pass so consuming it never leaks */
#if XLAT_ENABLE_HEVC || XLAT_ENABLE_AV1
                        else if (pOff == 0x09U) s->PscTier = v;
#endif
#if XLAT_ENABLE_HEVC
                        else if (pOff == 0x27U) s->PscMaxReorder = v;
#endif
#if XLAT_ENABLE_AV1
                        else if (pOff == 0x80U) s->PscFilmGrain = v;
                        else if (pOff == 0x81U) s->PscSuperBlock = v;
#endif
                        else if (pOff == 0x55U) s->PscColorInfo = v;
                    }
                }
                else if (pt == HFI_CMD_OPEN) {
                    if ((pkt->flags & 1U) != 0U && s->SysGen == ctx->SysGen && ctx->SysInited && !ctx->ShuttingDown) {
                        s->OpenAcked = 1U;
                        if (s->State < 5U && !s->CodecPropsSent) {
                            XlatSendProp(ctx, s->C2SessId, HFI_PROP_CODEC & 0xFFU, HFI_PAYLOAD_U32_ENUM, HFI_PORT_NONE, s->Codec);
                            if (s->IsEncode) {
                                XlatSendProp(ctx, s->C2SessId, HFI_PROP_SECURE & 0xFFU, HFI_PAYLOAD_U32, HFI_PORT_NONE, 0U);
                            } else {
                                XlatSendProp(ctx, s->C2SessId, HFI_PROP_DEC_DEFAULT_HEADER & 0xFFU, HFI_PAYLOAD_U32, HFI_PORT_BITSTREAM, 0U);
                            }
                            s->CodecPropsSent = 1U;
                            needBell = 1U;
                        }
                        passBackType = DXVA_CMD_CREATE_SESSION;
                        passBackDxvaId = s->DxvaSessId;
                    } else {
                        DxkmWppLog("C2XLAT RX_OPEN_FAIL: dx=%u c2=0x%x fl=0x%x gen=%u",
                                   (u64)s->DxvaSessId, (u64)s->C2SessId, (u64)pkt->flags, (u64)s->SysGen);
                        s->OpenAcked = 0U;
#if XLAT_ENABLE_HEVC || XLAT_ENABLE_AV1
                        XlatStageReleaseBySess(ctx, s->C2SessId);
                        XlatFgPoolFreeLocked(ctx, s);
#endif
                        s->InUse = 0U;
                    }
                }
                else if (pt == HFI_CMD_STOP) {
                    if (pkt->port == HFI_PORT_RAW && s->State != 5U && s->DrcPending) {
                        /* v131 D4A: Mid-stream DRC STOP(RAW) ACK -> release old DPBs, update dims,
                         * reconfigure PORT_RAW, START(RAW), RESUME(DRC), and drain deferred frames! */
                        s->DrcPending  = 0U;
                        s->DrcStopSent = 0U;
                        XlatReleaseRawPortDpbs(ctx, s);
                        XlatConfigAndStartRawPort(ctx, s, &needBell);
                        DxkmWppLog("C2XLAT DRC_RESTART: c=%u res=0x%x",
                                   (u64)s->Codec, (u64)((s->Width << 16) | (s->Height & 0xFFFFU)), 0, 0);
                    } else {
                        u32 prevMask = s->StopPendingMask;
                        if (pkt->port == HFI_PORT_BITSTREAM) s->StopPendingMask &= ~1U;
                        else if (pkt->port == HFI_PORT_RAW)  s->StopPendingMask &= ~2U;
                        if (s->State == 5U && prevMask != 0U && s->StopPendingMask != prevMask) {
                            u32 ndFlags = HFI_HOST_FLAGS_INTR_REQUIRED | HFI_HOST_FLAGS_RESP_REQUIRED | HFI_HOST_FLAGS_NON_DISCARDABLE;
                            if (s->StopPendingMask != 0U) {
                                /* v123: INPUT port stopped cleanly; now send sequential STOP for OUTPUT port! */
                                u32 nextPort = (s->StopPendingMask & 2U) ? HFI_PORT_RAW : HFI_PORT_BITSTREAM;
                                XlatSendC2One(ctx, s->C2SessId, HFI_CMD_STOP, ndFlags, HFI_PAYLOAD_NONE, nextPort, NULL, 0U);
                                DxkmWppLog("C2XLAT TX_STOP2: dx=%u c2=0x%x p=%u m=%u",
                                           (u64)s->DxvaSessId, (u64)s->C2SessId, (u64)nextPort, (u64)s->StopPendingMask);
                                needBell = 1U;
                            } else {
                                XlatReleaseUnretIntBufs(ctx, s);
                                XlatSendC2One(ctx, s->C2SessId, HFI_CMD_CLOSE, ndFlags, HFI_PAYLOAD_NONE, HFI_PORT_NONE, NULL, 0U);
                                DxkmWppLog("C2XLAT TX_CLOSE: dx=%u qm=0x%x rm=0x%x rel=0x%x",
                                           (u64)s->DxvaSessId, (u64)s->IntBufQueuedMask, (u64)s->IntBufReturnedMask, (u64)s->RelSentMask);
                                needBell = 1U;
                            }
                        }
                    }
                }
                else if (pt == HFI_CMD_CLOSE) {
                    DxkmWppLog("C2XLAT RX_CLOSE: dx=%u qm=0x%x rm=0x%x f=%u",
                               (u64)s->DxvaSessId, (u64)s->IntBufQueuedMask, (u64)s->IntBufReturnedMask,
                               (u64)(s->FenceTail - s->FenceHead));
                    if (ctx->PendingCloseFenceSlot == (s->SlotIdx + 1U)) {
                        ctx->PendingCloseFenceSlot = 0U;
                    }
                    if (s->FenceHead != s->FenceTail) {
                        needBell |= XlatCompleteFences(ctx, s, 3U, 0U, &directFenceNow);
                    }
                    passBackType = DXVA_CMD_SESSION_END_V2;
                    passBackDxvaId = s->DxvaSessId;
#if XLAT_ENABLE_HEVC || XLAT_ENABLE_AV1
                    XlatStageReleaseBySess(ctx, s->C2SessId);
                    XlatFgPoolFreeLocked(ctx, s);
#endif
                    XlatEncRxPurgeSess(ctx, s->DxvaSessId);
                    s->InUse = 0U;
                }
                else if ((pt == HFI_CMD_DRAIN || pt == HFI_CMD_FLUSH) && s->IsEncode) {
                    if (s->EncFlushPending || s->EncEosPending || pt == HFI_CMD_FLUSH) {
                        s->EncDrainAcked = 1U;
                        if (!XlatEncHasInflightOut(s)) {
                            u32 doneType = (s->EncFlushPending || pt == HFI_CMD_FLUSH)
                                         ? DXVA_CMD_ENC_FLUSH_DONE_V2 : DXVA_CMD_ENC_EOS_V2;
                            XlatEncRxPush(ctx, doneType, s->DxvaSessId, NULL);
                            s->EncFlushPending = 0U;
                            s->EncEosPending   = 0U;
                            s->EncDrainAcked   = 0U;
                        }
                    }
                }
                else if (pt == HFI_CMD_SETTINGS_CHANGE && !s->IsEncode) {
                    if (pkt->port == HFI_PORT_BITSTREAM) gotIpsc = 1U;
                    else if (pkt->port == HFI_PORT_RAW)  gotOpsc = 1U;
                }
                else if (pt == HFI_CMD_BUFFER && plSz >= sizeof(HFI_BUF)) {
                    const HFI_BUF *rb = (const HFI_BUF *)pl;
                    if (s->IsEncode) {
                        /* v126 GPU-3: Encode RX completions queued in EncRxQ FIFO -> SeqHdrDone (0x11009), EncodeFrameDone (0x11002), EOS (0x11004) */
                        if (rb->type == HFI_BUFFER_BITSTREAM) {
                            u32 outIo = (u32)(rb->base_address + (u64)rb->addr_offset);
                            if ((rb->flags & HFI_BUF_FW_FLAG_CODEC_CONFIG) != 0U ||
                                (s->EncSeqHdrStageIova != 0U && outIo == s->EncSeqHdrStageIova)) {
                                s->EncSeqHdrPending = 0U;
                                u32 copyLen = rb->data_size;
                                u32 b0 = 0U;
                                if (s->EncSeqHdrStageIova != 0U) {
                                    if (copyLen > 0U && s->EncSeqHdrStageVa != NULL &&
                                        (u64)rb->data_offset + (u64)copyLen <= (u64)s->EncSeqHdrStageSize) {
                                        u32 dstCap = s->EncSeqHdrSize ? s->EncSeqHdrSize : 0x200U;
                                        u32 vcmCap = 0U;
                                        u8 *dstVa = XlatLookupSeqHdrCpuVa(ctx->Engine, s->DxvaSessId, s->EncSeqHdrIova, &vcmCap);
                                        if (dstVa) {
                                            if (vcmCap && vcmCap < dstCap) dstCap = vcmCap;
                                            if (copyLen > dstCap) copyLen = dstCap;
                                            dsb_sy();
                                            xmemcpy(dstVa, s->EncSeqHdrStageVa + rb->data_offset, copyLen);
                                            dsb_sy();
                                            if (copyLen >= 4U) {
                                                b0 = *(const u32 *)dstVa;
                                            }
                                        } else {
                                            copyLen = 0U;
                                        }
                                    } else {
                                        copyLen = 0U;
                                    }
#if XLAT_ENABLE_HEVC || XLAT_ENABLE_AV1
                                    XlatStageReleaseByIova(ctx, s->EncSeqHdrStageIova);
#endif
                                    s->EncSeqHdrStageIova = 0U;
                                    s->EncSeqHdrStageSize = 0U;
                                    s->EncSeqHdrStageVa   = NULL;
                                } else if (s->EncSeqHdrSize && copyLen > s->EncSeqHdrSize) {
                                    copyLen = s->EncSeqHdrSize;
                                }
                                DxkmWppLog("C2XLAT ENC_SEQHDR_RX: dx=%u len=%u b0=0x%x fl=0x%x",
                                           (u64)s->DxvaSessId, (u64)copyLen, (u64)b0, (u64)rb->flags);
                                XLAT_ENC_RX_OUT eo;
                                xmemset(&eo, 0, sizeof(eo));
                                eo.SeqHdrLen = copyLen;
                                XlatEncRxPush(ctx, DXVA_CMD_ENC_SEQ_HDR_V2, s->DxvaSessId, &eo);
                            } else {
                                u32 jIdx = rb->index & ENC_INFLIGHT_MSK;
                                XLAT_ENC_JOB *job = &s->EncJobs[jIdx];
                                if (!(job->InUse & 1U) || (job->OutputIova && outIo && job->OutputIova != outIo)) {
                                    for (u32 ji = 0U; ji < MAX_ENC_INFLIGHT; ji++) {
                                        if ((s->EncJobs[ji].InUse & 1U) && s->EncJobs[ji].OutputIova == outIo) {
                                            job = &s->EncJobs[ji];
                                            break;
                                        }
                                    }
                                }
                                u32 isLast = ((rb->flags & HFI_BUF_FW_FLAG_LAST) != 0U) ? 1U : 0U;
                                if (!isLast || rb->data_size > 0U) {
                                    /* Fix E1: Pre-scanned msgPicType first; map IDR(0x01)|I(0x08)|CRA(0x10)|BLA(0x20) -> 1, B(0x04) -> 4, else P -> 2; clear stale EncLastPicType */
                                    u32 ptMap = msgPicType ? msgPicType : s->EncLastPicType;
                                    u32 fType = (ptMap & (0x01U | 0x08U | 0x10U | 0x20U)) ? 1U
                                              : ((ptMap & 0x04U) ? 4U : 2U);
                                    s->EncLastPicType = 0U;
                                    msgPicType = 0U;
                                    XLAT_ENC_RX_OUT eo;
                                    xmemset(&eo, 0, sizeof(eo));
                                    eo.FrameType     = fType;
                                    eo.FilledLen     = rb->data_size;
                                    eo.OutputIova    = job->OutputIova ? job->OutputIova : outIo;
                                    eo.OutputRelIova = eo.OutputIova;
                                    eo.Pts           = rb->timestamp ? rb->timestamp : job->Pts;
                                    eo.Dts           = eo.Pts;
                                    eo.InputTag      = job->InputTag;
                                    XlatEncRxPush(ctx, DXVA_CMD_ENCODE_FRAME_V2, s->DxvaSessId, &eo);
                                    if (s->State < 5U) {
                                        needBell |= XlatCompleteFences(ctx, s, 1U, 0U, &directFenceNow);
                                        XlatMaybeDeferredClose(ctx, s, &needBell);
                                    }
                                }
                                job->InUse &= ~1U;
                                if (isLast) {
                                    u32 doneType = s->EncFlushPending ? DXVA_CMD_ENC_FLUSH_DONE_V2 : DXVA_CMD_ENC_EOS_V2;
                                    XlatEncRxPush(ctx, doneType, s->DxvaSessId, NULL);
                                    s->EncFlushPending = 0U;
                                    s->EncEosPending   = 0U;
                                    s->EncDrainAcked   = 0U;
                                } else if (s->EncDrainAcked && !XlatEncHasInflightOut(s)) {
                                    if (s->EncFlushPending || s->EncEosPending) {
                                        u32 doneType = s->EncFlushPending ? DXVA_CMD_ENC_FLUSH_DONE_V2 : DXVA_CMD_ENC_EOS_V2;
                                        XlatEncRxPush(ctx, doneType, s->DxvaSessId, NULL);
                                    }
                                    s->EncFlushPending = 0U;
                                    s->EncEosPending   = 0U;
                                    s->EncDrainAcked   = 0U;
                                }
                            }
                        } else if (rb->type == HFI_BUFFER_RAW) {
                            u32 jIdx = rb->index & ENC_INFLIGHT_MSK;
                            XLAT_ENC_JOB *job = &s->EncJobs[jIdx];
                            u32 inIo = (u32)(rb->base_address + (u64)rb->addr_offset);
                            if (!(job->InUse & 2U) || (job->InputY && inIo && job->InputY != inIo)) {
                                for (u32 ji = 0U; ji < MAX_ENC_INFLIGHT; ji++) {
                                    if ((s->EncJobs[ji].InUse & 2U) && s->EncJobs[ji].InputY == inIo) {
                                        job = &s->EncJobs[ji];
                                        break;
                                    }
                                }
                            }
                            XLAT_ENC_RX_OUT eo;
                            xmemset(&eo, 0, sizeof(eo));
                            eo.InputY   = job->InputY  ? job->InputY  : inIo;
                            eo.InputUV  = job->InputUV ? job->InputUV : eo.InputY;
                            eo.InputTag = job->InputTag;
                            job->InUse &= ~2U;
                            XlatEncRxPush(ctx, DXVA_CMD_ENCODE_FRAME_V2, s->DxvaSessId, &eo);
                        } else {
                            u32 ibit = XlatIntBufBit(rb->type);
                            if (ibit) s->IntBufReturnedMask |= ibit;
                        }
                    } else if (pkt->port == HFI_PORT_BITSTREAM && rb->type == HFI_BUFFER_BITSTREAM) {
#if XLAT_ENABLE_HEVC || XLAT_ENABLE_AV1
                        XlatStageReleaseByIova(ctx, (u32)rb->base_address + rb->addr_offset);
#endif
                        u32 doneSeq = (u32)rb->timestamp;
                        if (doneSeq > 0U) {
                            bsDoneSeen = 1U;
                            if (doneSeq > s->LastBsDoneSeq) s->LastBsDoneSeq = doneSeq;
                            if (s->State < 5U) {
                                needBell |= XlatCompleteFences(ctx, s, 2U, doneSeq, &directFenceNow);
                                XlatTryDrainDefDecLocked(ctx, s, &needBell);
                                XlatMaybeDeferredClose(ctx, s, &needBell);
                            }
                        }
                    } else if (pkt->port == HFI_PORT_RAW && rb->type == HFI_BUFFER_RAW) {
                        u32 rawBit = (rb->index < 32U) ? (1U << rb->index) : 0U;
                        /* v131 D3: Match Linux venus_hfi_response.c:1098 — HFI_BUF_FW_FLAG_RELEASE_DONE is a pure
                         * read-only reference release notification, NOT a frame completion! Never touch RawInFlightMask
                         * or steal FENCE_WAIT_RAW_ZERO on RELEASE_DONE; just clear RawReadOnlyMask & drain DefDecQ! */
                        if ((rb->flags & HFI_BUF_FW_FLAG_RELEASE_DONE) != 0U) {
                            s->RawReadOnlyMask &= ~rawBit;
                            DxkmWppLog("C2XLAT RAW_REL_DONE: idx=%u fl=0x%x ro=0x%x",
                                       (u64)rb->index, (u64)rb->flags, (u64)s->RawReadOnlyMask, 0);
                            if (s->State < 5U) {
                                XlatTryDrainDefDecLocked(ctx, s, &needBell);
#if XLAT_ENABLE_AV1
                                if (s->Codec == HFI_CODEC_DECODE_AV1 && s->State == 4U &&
                                    s->Av1Hold.Active && s->RawInFlightMask == 0U &&
                                    s->DefDecHead == s->DefDecTail) {
                                    XlatArmAv1HoldTimerLocked(ctx);
                                }
#endif
                            }
                        } else {
                            s->RawInFlightMask &= ~rawBit;
                            if ((rb->flags & HFI_BUF_FW_FLAG_READONLY) != 0U) {
                                s->RawReadOnlyMask |= rawBit;
                            } else {
                                /* Linux venus_hfi_response.c:1107 handle_non_read_only_buffer */
                                s->RawReadOnlyMask &= ~rawBit;
                            }
                            DxkmWppLog("C2XLAT RAW_DONE: idx=%u filled=%u fl=0x%x ts=%u",
                                       (u64)rb->index, (u64)rb->data_size, (u64)rb->flags, (u64)(u32)rb->timestamp);
                            if (rb->data_size == 0U) {
                                if ((rb->flags & 0x20000000U) && s->State < 5U && !s->DrcPending) {
                                    if (s->OpbSplitActive) {
                                        u32 oi = rb->index & 31U;
                                        if (s->LastOpbIova[oi] && s->LastOpbSize[oi]) {
                                            s->RawInFlightMask |= (1U << oi);
                                            XlatSendOpbRawBuf(ctx, s, oi, s->LastOpbIova[oi], s->LastOpbSize[oi]);
                                            needBell = 1U;
                                        }
                                    } else if (rb->index < s->DpbCount && s->DpbIova[rb->index]) {
                                        s->RawInFlightMask |= rawBit;
                                        XlatSendRawBuf(ctx, s, rb->index);
                                        needBell = 1U;
                                    }
                                } else if (s->Codec == HFI_CODEC_DECODE_VP9 && s->State < 5U && !s->DrcPending && rb->timestamp > 0ULL) {
                                    /* v124 + v131 D3: VP9 hidden altref (both Unified DPB & PrivDpb) returns
                                     * RAW_DONE(data_size=0, ts=seq): verify 1-to-1 FenceDpbIdx and complete
                                     * ONLY FENCE_WAIT_RAW_ZERO (mode 5U) — NEVER steal an earlier FENCE_WAIT_RAW! */
                                    u32 tsSeq = (u32)rb->timestamp;
                                    u32 firstNonCtrlSeen = 0U;
                                    for (u32 fh = s->FenceHead; fh != s->FenceTail; fh++) {
                                        u32 fIdx = fh & XLAT_FIFO_MASK;
                                        u8  fwm  = s->FenceWaitMode[fIdx];
                                        if (fwm == FENCE_WAIT_CTRL) continue;
                                        if (!firstNonCtrlSeen) {
                                            firstNonCtrlSeen = 1U;
                                            if (fwm == FENCE_WAIT_RAW_ZERO) {
                                                u8 expDpb = s->FenceDpbIdx[fIdx];
                                                if (expDpb != 0xFFU && rb->index != (u32)expDpb) {
                                                    ctx->RawMismatchCount++;
                                                    DxkmWppLog("C2XLAT RAW_MISMATCH: exp=%u got=%u seq=%u fl=0x%x",
                                                               (u64)expDpb, (u64)rb->index, (u64)s->FenceBsSeq[fIdx], (u64)rb->flags);
                                                }
                                                needBell |= XlatCompleteFences(ctx, s, 5U, 0U, &directFenceNow);
                                                XlatMaybeDeferredClose(ctx, s, &needBell);
                                                break;
                                            }
                                        } else if (fwm == FENCE_WAIT_RAW_ZERO && s->FenceBsSeq[fIdx] == tsSeq) {
                                            u8 expDpb = s->FenceDpbIdx[fIdx];
                                            if (expDpb != 0xFFU && rb->index != (u32)expDpb) {
                                                ctx->RawMismatchCount++;
                                                DxkmWppLog("C2XLAT RAW_MISMATCH: exp=%u got=%u seq=%u fl=0x%x",
                                                           (u64)expDpb, (u64)rb->index, (u64)s->FenceBsSeq[fIdx], (u64)rb->flags);
                                            }
                                            s->FenceWaitMode[fIdx] = FENCE_WAIT_CTRL;
                                            ctx->FramesCompleted++;
                                            break;
                                        }
                                    }
                                }
                            } else if (s->State < 5U) {
                                /* v122 GPU-1 + v187_v14 AV1-3c: Strict 1-to-1 FenceDpbIdx verification on RAW_DONE!
                                 * Do NOT prematurely pop FenceHead on RAW_MISMATCH while expDpb is still in
                                 * RawInFlightMask — promote the matching later slot to FENCE_WAIT_CTRL so both
                                 * retire monotonically once expDpb finishes. */
                                u32 holdMismatchFence = 0U;
                                for (u32 fh = s->FenceHead; fh != s->FenceTail; fh++) {
                                    u32 fIdx = fh & XLAT_FIFO_MASK;
                                    if (s->FenceWaitMode[fIdx] == FENCE_WAIT_RAW) {
                                        u8 expDpb = s->FenceDpbIdx[fIdx];
                                        if (expDpb != 0xFFU && rb->index != (u32)expDpb) {
                                            ctx->RawMismatchCount++;
                                            DxkmWppLog("C2XLAT RAW_MISMATCH: exp=%u got=%u seq=%u fl=0x%x",
                                                       (u64)expDpb, (u64)rb->index, (u64)s->FenceBsSeq[fIdx], (u64)rb->flags);
                                            if (expDpb < 32U && (s->RawInFlightMask & (1U << expDpb)) != 0U) {
                                                for (u32 fh2 = fh + 1U; fh2 != s->FenceTail; fh2++) {
                                                    u32 fIdx2 = fh2 & XLAT_FIFO_MASK;
                                                    if (s->FenceWaitMode[fIdx2] == FENCE_WAIT_RAW &&
                                                        s->FenceDpbIdx[fIdx2] == (u8)rb->index) {
                                                        s->FenceWaitMode[fIdx2] = FENCE_WAIT_CTRL;
                                                        ctx->FramesCompleted++;
                                                        holdMismatchFence = 1U;
                                                        break;
                                                    }
                                                }
                                            }
                                        }
                                        break;
                                    }
                                }
                                if (!holdMismatchFence) {
                                    needBell |= XlatCompleteFences(ctx, s, 1U, 0U, &directFenceNow);
                                    XlatMaybeDeferredClose(ctx, s, &needBell);
                                }
                            }
                            if (s->State < 5U) {
                                XlatTryDrainDefDecLocked(ctx, s, &needBell);
#if XLAT_ENABLE_AV1
                                if (s->Codec == HFI_CODEC_DECODE_AV1 && s->State == 4U &&
                                    s->Av1Hold.Active && s->RawInFlightMask == 0U &&
                                    s->DefDecHead == s->DefDecTail) {
                                    XlatArmAv1HoldTimerLocked(ctx);
                                }
#endif
                            }
                        }
                    } else {
                        u32 ibit = XlatIntBufBit(rb->type);
                        if (ibit) {
                            s->IntBufReturnedMask |= ibit;
                        }
                    }
                }
            }
            off += pkt->size;
        }

        if (gotNoOutput && !bsDoneSeen && s && !s->IsEncode && s->State < 5U) {
            if (s->FenceHead != s->FenceTail) {
                u32 hIdx = s->FenceHead & XLAT_FIFO_MASK;
                if (s->FenceWaitMode[hIdx] == FENCE_WAIT_BS || s->FenceWaitMode[hIdx] == FENCE_WAIT_RAW_ZERO) {
                    u32 noOutSeq = s->FenceBsSeq[hIdx];
                    if (noOutSeq > s->LastBsDoneSeq) s->LastBsDoneSeq = noOutSeq;
                    needBell |= XlatCompleteFences(ctx, s, 4U, noOutSeq, &directFenceNow);
                    XlatTryDrainDefDecLocked(ctx, s, &needBell);
                    XlatMaybeDeferredClose(ctx, s, &needBell);
                }
            }
        }

        /* v187_v12 P0: Handle session rejection (0x0400000x) for BOTH Decode & Encode AND closing State >= 5U! */
        if (fatalSysErr == 0U && sessRejErr != 0U && s) {
            if (s->State >= 5U) {
                if (ctx->PendingCloseFenceSlot == (s->SlotIdx + 1U)) {
                    ctx->PendingCloseFenceSlot = 0U;
                }
                if (s->FenceHead != s->FenceTail) {
                    needBell |= XlatCompleteFences(ctx, s, 3U, 0U, &directFenceNow);
                }
#if XLAT_ENABLE_AV1
                XlatAv1DiscardHeldLocked(ctx, s);
#endif
#if XLAT_ENABLE_HEVC || XLAT_ENABLE_AV1
                XlatStageReleaseBySess(ctx, s->C2SessId);
                XlatFgPoolFreeLocked(ctx, s);
#endif
                XlatEncRxPurgeSess(ctx, s->DxvaSessId);
                if (passBackType == 0U) {
                    passBackType   = DXVA_CMD_SESSION_END_V2;
                    passBackDxvaId = s->DxvaSessId;
                    passBackFlags  = 1U;
                    passBackErr    = 0U;
                } else {
                    XlatEncRxPush(ctx, DXVA_CMD_SESSION_END_V2, s->DxvaSessId, NULL);
                    XlatNudgeIrq(ctx);
                }
                DxkmWppLog("C2XLAT SESS_ERR_CLOSE_ABORT: dx=%u err=0x%x enc=%u",
                           (u64)s->DxvaSessId, (u64)sessRejErr, (u64)s->IsEncode, 0ULL);
                s->InUse = 0U;
            } else if (!gotIpsc) {
                if (s->FenceHead != s->FenceTail) {
                    needBell |= XlatCompleteFences(ctx, s, 3U, 0U, &directFenceNow);
                    s->DefDecHead = 0U;
                    s->DefDecTail = 0U;
                    XlatMaybeDeferredClose(ctx, s, &needBell);
                    DxkmWppLog("C2XLAT SESS_ERR_UNWIND: dx=%u err=0x%x enc=%u",
                               (u64)s->DxvaSessId, (u64)sessRejErr, (u64)s->IsEncode, 0ULL);
                }
                if (s->IsEncode) {
                    s->EncSeqHdrPending = 0U;
                    s->EncFlushPending  = 0U;
                    s->EncEosPending    = 0U;
                    if (passBackType == 0U) {
                        passBackType   = DXVA_MSG_EVENT_NOTIFY;
                        passBackDxvaId = s->DxvaSessId;
                        passBackFlags  = 1U;
                        passBackErr    = sessRejErr;
                    }
                }
            }
        }

        if (gotOpsc && s) {
            DxkmWppLog("C2XLAT OPSC: resume port 2 minOut=%u", (u64)s->PscMinOut, 0, 0, 0);
            XlatSendResumeDrc(ctx, s->C2SessId, HFI_PORT_RAW);
            needBell = 1U;
        }

        if (gotIpsc && s && s->State < 5U) {
            ctx->IpscCount++;
            if (s->State == 4U) {
                /* v131 D4A: 2nd / mid-stream IPSC (Dynamic Resolution Change)!
                 * NEVER send START(RAW) on an already-started PORT_RAW -> send STOP(RAW), wait for ACK,
                 * release old DPBs, update dims/strides, START(RAW), RESUME(DRC), and drain DefDecQ! */
                u32 ndFlags = HFI_HOST_FLAGS_INTR_REQUIRED | HFI_HOST_FLAGS_RESP_REQUIRED | HFI_HOST_FLAGS_NON_DISCARDABLE;
                s->DrcPending  = 1U;
                s->DrcStopSent = 1U;
                s->State       = 3U;
                XlatSendC2One(ctx, s->C2SessId, HFI_CMD_STOP, ndFlags, HFI_PAYLOAD_NONE, HFI_PORT_RAW, NULL, 0U);
                DxkmWppLog("C2XLAT DRC_STOP_RAW: c=%u old=0x%x new=0x%x",
                           (u64)s->Codec, (u64)((s->Width << 16) | (s->Height & 0xFFFFU)), (u64)s->PscRes, 0);
                needBell = 1U;
            } else if (!s->DrcPending) {
                XlatConfigAndStartRawPort(ctx, s, &needBell);
            }
        }

        /* v123: Fatal 0x0500000x (WD_TIMEOUT / NOC / HFI_SYS_ERROR_FATAL) clean pass-through recovery:
         * Complete pending fences on dead sessions, free staging/FgPool ownership, unblock closing/opening
         * sessions cleanly, and pass through DXVA_MSG_EVENT_NOTIFY (0x00021001) to KMD VedDPC so it never hangs! */
        if (fatalSysErr != 0U) {
            u32 fatalDxvaId = s ? s->DxvaSessId : 0U;
#if XLAT_ENABLE_AV1
            XlatCancelAv1HoldTimerLocked(ctx);
#endif
            ctx->PendingCloseFenceSlot = 0U;
            ctx->EncRxHead = 0U;
            ctx->EncRxTail = 0U;
            for (u32 si = 0U; si < MAX_SESSIONS; si++) {
                XLAT_SESSION *c = &ctx->Sess[si];
                if (!c->InUse) continue;
#if XLAT_ENABLE_AV1
                c->Av1Hold.Active  = 0U;
                c->Av1Hold.RawIova = 0U;
                c->Av1Hold.RawVa   = NULL;
#endif
                u32 cNode = c->IsEncode ? 1U : 0U;
                if (fatalDxvaId == 0U) fatalDxvaId = c->DxvaSessId;
                if (c->FenceHead != c->FenceTail) {
                    u32 df = 0U;
                    (void)XlatCompleteFences(ctx, c, 3U, 0U, &df);
                    if (df != 0U && (fatalFenceNow[cNode] == 0U || (s32)(df - fatalFenceNow[cNode]) > 0)) {
                        fatalFenceNow[cNode] = df;
                    }
                }
#if XLAT_ENABLE_HEVC || XLAT_ENABLE_AV1
                XlatStageReleaseBySess(ctx, c->C2SessId);
                XlatFgPoolFreeLocked(ctx, c);
#endif
                if (passBackType == 0U) {
                    if (c->State >= 5U) {
                        passBackType   = DXVA_CMD_SESSION_END_V2;
                        passBackDxvaId = c->DxvaSessId;
                        passBackFlags  = 1U;
                        passBackErr    = fatalSysErr;
                    } else if (c->State == 1U && !c->OpenAcked) {
                        passBackType   = DXVA_CMD_CREATE_SESSION;
                        passBackDxvaId = c->DxvaSessId;
                        passBackFlags  = 0U; /* Failure -> unblock VedCreateSession */
                        passBackErr    = fatalSysErr;
                    }
                }
                c->InUse = 0U;
            }
            if (passBackType == 0U) {
                passBackType   = DXVA_MSG_EVENT_NOTIFY;
                passBackDxvaId = fatalDxvaId;
                passBackFlags  = HFI_FW_FLAGS_SYSTEM_ERROR;
                passBackErr    = fatalSysErr;
            }
#if XLAT_ENABLE_HEVC || XLAT_ENABLE_AV1
            XlatFgPoolResetAllLocked(ctx);
#endif
            needBell = 0U; /* Xtensa firmware is halted; do not ring doorbell */
            DxkmWppLog("C2XLAT FATAL_REC: err=0x%x pb=0x%x dx=%u",
                       (u64)fatalSysErr, (u64)passBackType, (u64)passBackDxvaId, 0ULL);
        }

        for (u32 ni = 0U; ni < 2U; ni++) {
            if (ctx->PreemptPending[ni] && !XlatAnySessionHasPendingFenceLocked(ctx, ni)) {
                u32 lastDmaHint = batchDirectFence[ni];
                if (ni == sNode && directFenceNow != 0U && (lastDmaHint == 0U || (s32)(directFenceNow - lastDmaHint) > 0)) {
                    lastDmaHint = directFenceNow;
                }
                if (fatalFenceNow[ni] != 0U && (lastDmaHint == 0U || (s32)(fatalFenceNow[ni] - lastDmaHint) > 0)) {
                    lastDmaHint = fatalFenceNow[ni];
                }
                XlatCompletePreemptLocked(ctx, ni, lastDmaHint, &batchPreemptFence[ni], &batchPreemptLastDma[ni]);
            }
        }

        u32 encRxMore = 0U;
        if (passBackType == 0U && ctx->EncRxHead != ctx->EncRxTail && MaxDwords >= 34U) {
            const XLAT_ENC_RX_ITEM *qIt = &ctx->EncRxQ[ctx->EncRxHead & XLAT_ENC_RX_Q_MSK];
            passBackType   = qIt->RxType;
            passBackDxvaId = qIt->DxvaId;
            xmemcpy(&encRx, &qIt->Out, sizeof(encRx));
            ctx->EncRxHead++;
        }
        encRxMore = (ctx->EncRxHead != ctx->EncRxTail) ? 1U : 0U;

        if (relFn) relFn(&ctx->Lock, oldIrql);

        batchBell   |= needBell;
        batchLogSfr |= logSfrNow;
        if (directFenceNow != 0U) {
            if (batchDirectFence[sNode] == 0U || (s32)(directFenceNow - batchDirectFence[sNode]) > 0) {
                batchDirectFence[sNode] = directFenceNow;
            }
        }
        for (u32 ni = 0U; ni < 2U; ni++) {
            if (fatalFenceNow[ni] != 0U) {
                if (batchDirectFence[ni] == 0U || (s32)(fatalFenceNow[ni] - batchDirectFence[ni]) > 0) {
                    batchDirectFence[ni] = fatalFenceNow[ni];
                }
            }
        }

        if (passBackType && MaxDwords >= 34U) {
            if (batchLogSfr) XlatLogSfr(pEngine);
            for (u32 ni = 0U; ni < 2U; ni++) {
                if (batchDirectFence[ni])  XlatNotifyDirectFence(ctx, pEngine, ni, batchDirectFence[ni]);
                if (batchPreemptFence[ni]) XlatNotifyDirectPreempt(ctx, pEngine, ni, batchPreemptFence[ni], batchPreemptLastDma[ni]);
            }
            if (batchBell) XlatRingDoorbell(pEngine);
            if (passBackType == DXVA_CMD_ENCODE_FRAME_V2 || passBackType == DXVA_CMD_ENC_SEQ_HDR_V2 ||
                passBackType == DXVA_CMD_ENC_FLUSH_DONE_V2 || passBackType == DXVA_CMD_ENC_EOS_V2) {
                XlatBuildEncRxDonePkt(pOutBuf, passBackType, passBackDxvaId, &encRx);
            } else if (passBackType == DXVA_MSG_EVENT_NOTIFY) {
                u32 paySz = 24U;
                xmemset(pOutBuf, 0, sizeof(HFI_HDR) + sizeof(HFI_PKT) + paySz);
                HFI_HDR *oh = (HFI_HDR *)pOutBuf;
                HFI_PKT *op = (HFI_PKT *)((u8 *)pOutBuf + sizeof(HFI_HDR));
                u32 *ipl    = (u32 *)((u8 *)pOutBuf + sizeof(HFI_HDR) + sizeof(HFI_PKT));
                oh->size        = (u32)(sizeof(HFI_HDR) + sizeof(HFI_PKT) + paySz);
                oh->session_id  = passBackDxvaId;
                oh->num_packets = 1U;
                op->size        = (u32)(sizeof(HFI_PKT) + paySz);
                op->type        = DXVA_MSG_EVENT_NOTIFY;
                op->flags       = passBackFlags;
                ipl[0] = paySz;
                ipl[1] = DXVA_MSG_EVENT_NOTIFY;
                ipl[2] = passBackDxvaId;
                ipl[3] = passBackErr; /* nEventID (e.g. 0x05000003) -> VedDPC [x20, #0xc] */
                ipl[4] = fatalErr0;   /* eventData1 -> VedDPC [x20, #0x10] */
                ipl[5] = fatalErr1;   /* eventData2 -> VedDPC [x20, #0x14] */
            } else {
                u32 paySz = (passBackType == DXVA_CMD_SESSION_END_V2) ? 16U : 0U;
                xmemset(pOutBuf, 0, sizeof(HFI_HDR) + sizeof(HFI_PKT) + paySz);
                HFI_HDR *oh = (HFI_HDR *)pOutBuf;
                HFI_PKT *op = (HFI_PKT *)((u8 *)pOutBuf + sizeof(HFI_HDR));
                oh->size        = (u32)(sizeof(HFI_HDR) + sizeof(HFI_PKT) + paySz);
                oh->session_id  = passBackDxvaId;
                oh->num_packets = 1U;
                op->size        = (u32)(sizeof(HFI_PKT) + paySz);
                op->type        = passBackType;
                op->flags       = passBackFlags;
                if (paySz) {
                    u32 *ipl = (u32 *)((u8 *)pOutBuf + sizeof(HFI_HDR) + sizeof(HFI_PKT));
                    ipl[0] = 16U;
                    ipl[1] = DXVA_CMD_SESSION_END_V2;
                    ipl[2] = passBackDxvaId;
                    ipl[3] = passBackErr; /* eErrorType (0 on clean CLOSE, 0x0500000x on fatal abort) */
                }
            }
            if (pOutPending && encRxMore) *pOutPending = 1U;
            return STATUS_SUCCESS;
        }
        /* Consumed C2 packet -> continue draining MSGQ */
    }

    if (batchLogSfr) XlatLogSfr(pEngine);
    for (u32 ni = 0U; ni < 2U; ni++) {
        if (batchDirectFence[ni])  XlatNotifyDirectFence(ctx, pEngine, ni, batchDirectFence[ni]);
        if (batchPreemptFence[ni]) XlatNotifyDirectPreempt(ctx, pEngine, ni, batchPreemptFence[ni], batchPreemptLastDma[ni]);
    }
    if (batchBell) XlatRingDoorbell(pEngine);
    if (pOutPending) *pOutPending = 0U;
    return STATUS_UNSUCCESSFUL;
}

#ifndef XLAT_HOST_TEST
/*
 * ENTRY #5: XlatDecodeDisplayIntrGuard — replaces bl #0x52d58 @ 0x1400175A0 inside
 * DxKmDdiInterruptRoutine (DIRQL, non-paged .text).
 *
 * Fixes Modern Standby BSOD 0x00000133 (DPC_WATCHDOG_VIOLATION, Param1=1):
 *   Because [P8c3] keeps Primary OLED MDSS/DSI0 clocks alive during Modern Standby
 *   while WiredDisplay::HandlePowerChange (+0x7A6A7C) sets pWiredDisplay->bSuspended=1 (+0x8C8),
 *   DisplayLib::IsClockedOn (0x52920 -> WiredDisplay::IsClockedOn 0x56F60) returns 0 during
 *   Standby, causing DisplayLibrary::DecodeAndClearInterrupt (0x52E4C) to skip clearing
 *   level-triggered MDSS GSIV 0x73 -> 2.36 kHz ISR storm for 120s -> 0x133 bugcheck!
 *
 * Strategy (100% DIRQL-safe, zero active-display overhead, zero WHEA 0x124 risk):
 *   1. Always call original DisplayLibrary::DecodeAndClearInterrupt(pDispLib, pOutDispIntr).
 *   2. Fast path: if active display recognized the IRQ (out32[0] != 0) or error -> return immediately.
 *   3. Standby check: verify at least one WiredDisplay has bSuspended != 0 (+0x8C8).
 *   4. WHEA 0x124 safety gate: verify MDSS_BASE != NULL AND QDI clock refcount sum > 0.
 *   5. Read MDSS_HW_INTR_STATUS (+0x10): if 0 (not MDSS IRQ), return unmodified.
 *   6. Tier A: clear via QDI's DIRQL-safe MDP_Interrupt_Get(1, did) + MDP_Interrupt_Clear(1, did, m, 0)
 *      (and ExtDispInterruptClear if non-MDP bits remain).
 *   7. Tier B: if MDSS_HW_INTR_STATUS still non-zero, sweep observed MDP/MDP2/INTF/TEAR/WB2
 *      W1C status registers without touching interrupt enable masks.
 *   8. Return Status=1, pDispArray=NULL, NumDisplays=0 so DxKmDdiInterruptRoutine (0x175EC..0x17600
 *      -> 0x17A74 -> 0x17A90) marks bRecognized=TRUE without calling DxgkCbNotifyInterrupt or
 *      queueing Display DPCs during Modern Standby!
 */
__attribute__((used))
NTSTATUS XlatDecodeDisplayIntrGuard(void *pDispLib, void *pOutDispIntr) {
    NTSTATUS st = OrigDisplayDecodeAndClearIntr(pDispLib, pOutDispIntr);
    if (st != STATUS_SUCCESS || !pDispLib || !pOutDispIntr) {
        return st;
    }

    u32 *out32 = (u32 *)pOutDispIntr;
    if (out32[0] != 0U) {
        return st;
    }

    u8 *dl = (u8 *)pDispLib;
    u32 numDisp = *(const volatile u32 *)(dl + 0xF90U);
    u8 *dispArr = *(u8 * const volatile *)(dl + 0xFA0U);
    if (numDisp == 0U || numDisp > 8U || !dispArr) {
        return st;
    }

    u32 anySuspended = 0U;
    u32 suspDispIds[8];
    u32 suspCount = 0U;
    for (u32 i = 0U; i < numDisp; ++i) {
        u8 *pWired = *(u8 * const volatile *)(dispArr + (u64)i * 0x330U + 0x318U);
        if (!pWired) {
            continue;
        }
        if (*(const volatile u32 *)(pWired + 0x8C8U) != 0U) {
            anySuspended = 1U;
            u32 dispId = *(const volatile u32 *)(pWired + 0x5E0U);
            if (dispId < 11U && suspCount < 8U) {
                suspDispIds[suspCount++] = dispId;
            }
        }
    }
    if (!anySuspended) {
        return st;
    }

    /* WHEA 0x124 Safety Gate (live-verified via arm64 kd.exe -kl):
     *   - gMdssBasePtr (+0x597A88) != NULL
     *   - Primary QDI domain 1 PowerState (+0x62C3E4) == 2 AND bMdssPoweredOff (+0x636D30) == 0,
     *     OR QDI clkRef[0..3] (+0xD1F0) > 0.
     *   (Live kd proved +0xD1F0[0..3] stays 0 on cold boot / [P8c3], while +0x62C3E4==2 & +0x636D30==0!)
     */
    u8 *mdss = gMdssBasePtr;
    if (!mdss) {
        return st;
    }
    u32 mdssAlive = (gQdiDisp1PowerState == 2U && gQdiDisp1PoweredOff == 0U) ? 1U : 0U;
    if (!mdssAlive) {
        u8 *clkCtx = gDispClkCtxPtr;
        if (clkCtx) {
            for (u32 d = 0U; d < 4U; ++d) {
                if (*(const volatile u32 *)(clkCtx + 0xD1F0U + (u64)d * 4U) != 0U) {
                    mdssAlive = 1U;
                    break;
                }
            }
        }
    }
    if (!mdssAlive) {
        return st;
    }

    gXlatSlot.StandbyMdssChecks += 1U;
    u32 hwIntr = *(const volatile u32 *)(mdss + 0x0010U);
    if (hwIntr == 0U) {
        return st;
    }

    /* Tier A: QDI DIRQL-safe MDP_Interrupt_Get + MDP_Interrupt_Clear */
    u64 extMasks[8];
    for (u32 k = 0U; k < suspCount; ++k) {
        u32 did = suspDispIds[k];
        u64 m1 = OrigMdpInterruptGet(1U, did);
        extMasks[k] = m1;
        if (m1 != 0ULL) {
            OrigMdpInterruptClear(1U, did, m1, 0U);
        }
    }

    __asm__ volatile("dsb sy" ::: "memory");
    u32 hwAfter = *(const volatile u32 *)(mdss + 0x0010U);

    /* If external (DSI/DP) bits remain asserted, invoke QDI ExtDisp clear callback */
    if ((hwAfter & ~1U) != 0U) {
        for (u32 k = 0U; k < suspCount; ++k) {
            if (extMasks[k] != 0ULL) {
                OrigExtDispInterruptClear(suspDispIds[k], extMasks[k]);
            }
        }
        __asm__ volatile("dsb sy" ::: "memory");
        hwAfter = *(const volatile u32 *)(mdss + 0x0010U);
    }

    /* Tier B: Direct observed W1C status sweep on remaining MDP/INTF/TEAR/WB2 sources */
    if (hwAfter != 0U) {
        u32 fbSt1 = 0U;
        u32 fbSt2 = 0U;
        if (hwAfter & 0x00000001U) {
            u32 s1 = *(const volatile u32 *)(mdss + 0x1014U);
            if (s1 != 0U) {
                *(volatile u32 *)(mdss + 0x1018U) = s1;
                fbSt1 = s1;
            }
            u32 s2 = *(const volatile u32 *)(mdss + 0x1020U);
            if (s2 != 0U) {
                *(volatile u32 *)(mdss + 0x1024U) = s2;
                fbSt2 = s2;
            }
            for (u32 intf = 1U; intf <= 8U; ++intf) {
                if (OrigHalMdpCheckIntfValid(intf) == 0U) {
                    u64 off = OrigHalMdpGetIntfBaseOffset(intf);
                    u32 is = *(const volatile u32 *)(mdss + 0x351C4U + off);
                    if (is != 0U) {
                        *(volatile u32 *)(mdss + 0x351C8U + off) = is;
                    }
                }
            }
            u32 t1 = *(const volatile u32 *)(mdss + 0x36804U);
            if (t1 != 0U) {
                *(volatile u32 *)(mdss + 0x36808U) = t1;
            }
            u32 t2 = *(const volatile u32 *)(mdss + 0x37804U);
            if (t2 != 0U) {
                *(volatile u32 *)(mdss + 0x37808U) = t2;
            }
            u32 wb = *(const volatile u32 *)(mdss + 0xA9034U);
            if (wb != 0U) {
                *(volatile u32 *)(mdss + 0xA9038U) = wb;
            }
        }
        __asm__ volatile("dsb sy" ::: "memory");
        hwAfter = *(const volatile u32 *)(mdss + 0x0010U);
        gXlatSlot.StandbyMdssFallbackClears += 1U;
        gXlatSlot.LastStandbyMdpSt1 = fbSt1;
        gXlatSlot.LastStandbyMdpSt2 = fbSt2;
    }

    gXlatSlot.StandbyMdssIrqRescues += 1U;
    gXlatSlot.LastStandbyHwIntr = hwIntr;
    gXlatSlot.LastStandbyHwIntrAfter = hwAfter;

    /* Recognize cleanly in DxKmDdiInterruptRoutine with ZERO DxgkCbNotifyInterrupt & ZERO DPC */
    out32[0] = 1U;
    *(volatile u64 *)((u8 *)pOutDispIntr + 0x08U) = 0ULL;
    out32[4] = 0U;
    return STATUS_SUCCESS;
}

/* ============================================================================
 * ENTRY #6 (v114): XlatVedPilUnload — replaces `bl VedPilUnload` @ 0x1407e30d4
 * Guarantees SM8750 Iris VPU35 MVS0+MVS0C GDSC power-off + 4-ARES + BCR reset
 * via qcpep8750 IOCTL 0x002221FC BEFORE PAS_SHUTDOWN(PAS_ID=9) unmaps APPS_SMMU
 * Stage-2 CB 104 (VMID 0x0C), matching Linux venus_hfi.c:860-861 and preventing
 * SID 0x1942 MMSS_NOC/CB 104 fault -> Gunyah EL2 Secure WDOG ramdump.
 * ============================================================================ */
static NTSTATUS __attribute__((noinline)) XlatCallPepVideoIoctl(u32 ioctlCode, u32 *outCnt) {
    static const u16 kPepDevName[] = {
        '\\','D','e','v','i','c','e','\\','Q','C','O','M','_','P','E','P','D','r','i','v','e','r', 0
    };
    u32 cnt = 0U;
    NTSTATUS pepSt = 0xC0000001U;

    if (IAT_KeGetCurrentIrql && IAT_KeGetCurrentIrql() == 0U &&
        IAT_RtlInitUnicodeString && IAT_IoGetDeviceObjectPointer &&
        IAT_KeInitializeEvent && IAT_IoBuildDeviceIoControlRequest &&
        IAT_IofCallDriver && IAT_KeWaitForSingleObject && IAT_ObfDereferenceObject) {
        XLAT_UNICODE_STRING devName;
        void *fileObj = NULL;
        void *devObj = NULL;

        IAT_RtlInitUnicodeString(&devName, kPepDevName);
        pepSt = IAT_IoGetDeviceObjectPointer(&devName, 0x0003U, &fileObj, &devObj);
        if ((pepSt & 0x80000000U) == 0U && devObj != NULL) {
            u64 evtBuf[4] = { 0ULL, 0ULL, 0ULL, 0ULL };
            XLAT_IO_STATUS_BLOCK iosb = { 0ULL, 0ULL };
            IAT_KeInitializeEvent(evtBuf, 0U, 0U);
            void *irp = IAT_IoBuildDeviceIoControlRequest(
                ioctlCode, devObj, NULL, 0U, &cnt, (u32)sizeof(cnt), 0U, evtBuf, &iosb);
            if (irp != NULL) {
                pepSt = IAT_IofCallDriver(devObj, irp);
                if (pepSt == 0x00000103U) {
                    (void)IAT_KeWaitForSingleObject(evtBuf, 0U, 0U, 0U, NULL);
                    pepSt = (NTSTATUS)(iosb.Status & 0xFFFFFFFFULL);
                }
            }
            if (fileObj != NULL) {
                IAT_ObfDereferenceObject(fileObj);
            }
        }
    }
    if (outCnt) *outCnt = cnt;
    return pepSt;
}

NTSTATUS __attribute__((noinline)) XlatVedPilUnload(void *pEngine) {
    XLAT_CTX *ctx = (XLAT_CTX *)gXlatSlot.Ctx;
    if (ctx) {
        PFN_KeAcquireSpinLockRaiseToDpc acqFn = IAT_KeAcquireSpinLockRaiseToDpc;
        PFN_KeReleaseSpinLock           relFn = IAT_KeReleaseSpinLock;
        u8 irql = acqFn ? acqFn(&ctx->Lock) : 0U;
        ctx->ShuttingDown = 1U;
        ctx->SysInited    = 0U;
        ctx->SysGen++;
#if XLAT_ENABLE_AV1
        XlatCancelAv1HoldTimerLocked(ctx);
#endif
        xmemset(ctx->Sess, 0, sizeof(ctx->Sess));
#if XLAT_ENABLE_HEVC || XLAT_ENABLE_AV1
        XlatStageResetInFlight(ctx);
#endif
        ctx->ActiveSessIdx = 0U;
        ctx->PendingCloseFenceSlot = 0U;
        ctx->PreemptPending[0] = 0U;
        ctx->PreemptPending[1] = 0U;
#if XLAT_ENABLE_HEVC || XLAT_ENABLE_AV1
        XlatFgPoolResetAllLocked(ctx);
#endif
        if (relFn) relFn(&ctx->Lock, irql);
    }
    XlatVpuQuiesceAndSetOff();

    u32 preCnt = 0U;
    NTSTATUS pepSt = XlatCallPepVideoIoctl(0x002221FCU /* IOCTL_NP05J_PEP_VIDEO_PRE_PAS_SHUTDOWN */, &preCnt);
    DxkmWppLog("XLAT PrePasShutdown(9) pepSt=0x%x cnt=%u", (u64)pepSt, (u64)preCnt, 0ULL, 0ULL);

    return OrigVedPilUnload(pEngine);
}

NTSTATUS __attribute__((noinline)) XlatVedInitVideoCore(void *pSubEngine, u32 ePowerTransType) {
    XLAT_CTX *ctx = (XLAT_CTX *)gXlatSlot.Ctx;
    /* v124: Dead-VPU 0x1003 recovery! After a fatal 0x0500000x (WD_TIMEOUT/FATAL), HFI_CTRL_INIT=1 and
     * HFI_CTRL_STATUS=0x3, causing VedHandlePowerChange (0x7bdff8) to emit ePowerTransType=0x1003
     * which skips VedPilLoadAndReset & HFI_CMD_INIT forever (SysInited stuck at 0, WD_INTR storm).
     * Force clean PIL unload + MVS0/MVS0C GDSC/4-ARES/BCR reset + cold 0x1001 reload when !SysInited! */
    if (ePowerTransType == 0x1003U && ctx && !ctx->SysInited && pSubEngine) {
        void *pEngine = *(void **)((u8 *)pSubEngine + 8U);
        if (pEngine) {
            DxkmWppLog("XLAT ColdRecov 0x1003->0x1001 gen=%u", (u64)ctx->SysGen, 0ULL, 0ULL, 0ULL);
            (void)XlatVedPilUnload(pEngine);
            ePowerTransType = 0x1001U;
        }
    }
    u32 preInitCnt = 0U;
    NTSTATUS pepSt = XlatCallPepVideoIoctl(0x00222200U /* IOCTL_NP05J_PEP_VIDEO_PRE_INIT */, &preInitCnt);
    __atomic_fetch_add(&gXlatSlot.VpuPreInitCalls, 1U, __ATOMIC_RELAXED);
    XlatVpuSetOn();
    if (ctx) {
        PFN_KeAcquireSpinLockRaiseToDpc acqFn = IAT_KeAcquireSpinLockRaiseToDpc;
        PFN_KeReleaseSpinLock           relFn = IAT_KeReleaseSpinLock;
        u8 irql = acqFn ? acqFn(&ctx->Lock) : 0U;
        ctx->ShuttingDown = 0U;
        if (relFn) relFn(&ctx->Lock, irql);
    }
    DxkmWppLog("XLAT PreInitVideoCore(0x%x) pepSt=0x%x cnt=%u", (u64)ePowerTransType, (u64)pepSt, (u64)preInitCnt, 0ULL);
    return OrigVedInitVideoCore(pSubEngine, ePowerTransType);
}

NTSTATUS __attribute__((noinline)) XlatVedDeInitVideoCore(void *pSubEngine, u32 ePowerTransType) {
    if (XlatVpuIsOff() != 0U) {
        /* Guard against double-DeInit hitting WRAPPER_INTR_MASK (0x0AAB0010 @ 0x1407de9f4)
         * while MVS0C GDSC is already collapsed; keep DIRQL OFF bit armed during teardown. */
        u32 preInitCnt = 0U;
        (void)XlatCallPepVideoIoctl(0x00222200U /* IOCTL_NP05J_PEP_VIDEO_PRE_INIT */, &preInitCnt);
    }
    return OrigVedDeInitVideoCore(pSubEngine, ePowerTransType);
}

NTSTATUS __attribute__((noinline)) XlatVedProcessInterrupts(void *a0, void *a1, void *a2, u32 a3, u32 a4, u32 a5) {
    if (!XlatVpuTryEnterMmio()) {
        __atomic_fetch_add(&gXlatSlot.VpuIrqGuardsHit, 1U, __ATOMIC_RELAXED);
        return STATUS_SUCCESS;
    }
    NTSTATUS st = OrigVedProcessInterrupts(a0, a1, a2, a3, a4, a5);
    XlatVpuLeaveMmio();
    return st;
}

/* DIRQL-safe guard for DxKmDdiInterruptRoutine -> bl Vidlib_DecodeAndClearInterrupts (0x1400173e8 -> 0x140072b38).
 * Blocks 0x0AAB000C (WRAPPER_INTR_STATUS) & 0x0AAB0010 (WRAPPER_INTR_MASK) reads/writes when MVS0C is OFF! */
NTSTATUS __attribute__((noinline)) XlatVidlibDecodeAndClearInterrupts(void **pSubEngines, void *pOutArray, u32 Count) {
    if (!XlatVpuTryEnterMmio()) {
        __atomic_fetch_add(&gXlatSlot.VpuIrqGuardsHit, 1U, __ATOMIC_RELAXED);
        if (pOutArray && Count > 0U) {
            u32 n = (Count > 4U) ? 4U : Count;
            u8 *out = (u8 *)pOutArray;
            for (u32 i = 0U; i < n; ++i) {
                *(u32 *)(out + 0x00U) &= ~1U;
                *(u32 *)(out + 0x04U) = 0U;
                *(u64 *)(out + 0x58U) = 0ULL;
                out += 0x80U;
            }
        }
        return STATUS_SUCCESS;
    }
    NTSTATUS st = OrigVidlibDecodeAndClearIntr(pSubEngines, pOutArray, Count);
    XlatVpuLeaveMmio();
    return st;
}

/* DIRQL-safe guard for CFG-valid VedDecodeAndClearInterrupts (0x140071330, vtable [x26,#0x28]). */
NTSTATUS __attribute__((noinline)) XlatVedDecodeAndClearInterrupts(void *pSubEngine, void *pOutResult) {
    if (!XlatVpuTryEnterMmio()) {
        __atomic_fetch_add(&gXlatSlot.VpuIrqGuardsHit, 1U, __ATOMIC_RELAXED);
        if (pOutResult) {
            u8 *out = (u8 *)pOutResult;
            *(u32 *)(out + 0x00U) &= ~1U;
            *(u32 *)(out + 0x04U) = 0U;
            *(u64 *)(out + 0x58U) = 0ULL;
        }
        return STATUS_SUCCESS;
    }
    NTSTATUS st = OrigVedDecodeTramp(pSubEngine, pOutResult);
    XlatVpuLeaveMmio();
    return st;
}

/* Guard for SMMU/permission fault debug dump (0x1400a471c & 0x1400a4a50 -> bl 0x1400a4b90). */
void __attribute__((noinline)) XlatVedFaultDumpGuard(void *pEngine) {
    if (!XlatVpuTryEnterMmio()) {
        __atomic_fetch_add(&gXlatSlot.VpuIrqGuardsHit, 1U, __ATOMIC_RELAXED);
        return;
    }
    OrigVedFaultDump(pEngine);
    XlatVpuLeaveMmio();
}
#endif
