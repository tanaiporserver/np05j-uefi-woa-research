/*++
    Module Name:
        tcm/tcm_spi.h

    Abstract:
        SM8750 Tri-Transport SPI4 Hardware Layer:
          1. Primary (HWOffload): QUPv3_1 SE4 (0x00A90000) + gpi_dma1 GPII 0
             (0x00A10000) Hardware GSI DMA Engine up to 10 MHz (dtbo_35 + msm_gpi.ko)
          2. Fallback: Direct TLMM GPIO48..51 (0x0F130000) CNTVCT_EL0 timed Mode 0
          3. Fallback: QUPv3_1 SE4 GENI FIFO Engine (when unlocked)
        Plus TLMM GPIO161/162 Reset/ATTN interface.
--*/

#pragma once

/* SM8750 QUPv3_1 SE4 GENI SPI4 Register Map (0x00A90000, spi-msm-geni.ko) */
#define SM8750_QUP1_SE4_GENI_PA         0x00A90000LL
#define GENI_STATUS                     0x0040U
#define GENI_M_CMD_ACTIVE               (1U << 0)
#define GENI_SER_M_CLK_CFG              0x0048U
#define GENI_IF_DISABLE_RO              0x0064U
#define GENI_FIFO_IF_DISABLE            (1U << 0)
#define GENI_FW_REVISION_RO             0x0068U
#define GENI_CLK_SEL                    0x007CU
#define GENI_FW_PROTO_SHIFT             8U
#define GENI_FW_PROTO_MASK              0xFFU
#define GENI_PROTO_SPI                  1U

#define SE_SPI_CPHA                     0x0224U
#define SE_SPI_LOOPBACK                 0x022CU
#define SE_SPI_CPOL                     0x0230U
#define SE_SPI_DEMUX_OUTPUT_INV         0x024CU
#define SE_SPI_DEMUX_SEL                0x0250U
#define SE_GENI_BYTE_GRAN               0x0254U
#define SE_GENI_DMA_MODE_EN             0x0258U
#define SE_SPI_TRANS_CFG                0x025CU
#define SE_GENI_TX_PACKING_CFG0         0x0260U
#define SE_GENI_TX_PACKING_CFG1         0x0264U
#define SE_SPI_WORD_LEN                 0x0268U
#define SE_SPI_TX_TRANS_LEN             0x026CU
#define SE_SPI_RX_TRANS_LEN             0x0270U
#define SE_SPI_PRE_POST_CMD_DLY         0x0274U
#define SE_GENI_RX_PACKING_CFG0         0x0284U
#define SE_GENI_RX_PACKING_CFG1         0x0288U

#define SE_GENI_M_CMD0                  0x0600U
#define SE_GENI_M_CMD_CTRL_REG          0x0604U
#define SE_GENI_M_IRQ_STATUS            0x0610U
#define SE_GENI_M_IRQ_EN                0x0614U
#define SE_GENI_M_IRQ_CLEAR             0x0618U
#define SE_GENI_S_IRQ_CLEAR             0x0648U
#define SE_GENI_TX_FIFOn                0x0700U
#define SE_GENI_RX_FIFOn                0x0780U
#define SE_GENI_TX_FIFO_STATUS          0x0800U
#define SE_GENI_RX_FIFO_STATUS          0x0804U
#define SE_GENI_TX_WATERMARK_REG        0x080CU
#define SE_GENI_RX_WATERMARK_REG        0x0810U
#define SE_DMA_TX_IRQ_CLR               0x0C44U
#define SE_DMA_RX_IRQ_CLR               0x0D44U
#define SE_GSI_EVENT_EN                 0x0E18U
#define SE_IRQ_EN                       0x0E1CU
#define SE_HW_PARAM_0                   0x0E24U

#define GENI_FIFO_WC_MSK                0x01FFFFFFU
#define GENI_M_CMD_OPCODE_SHIFT         27U
#define SPI_OPCODE_TX_ONLY              1U
#define SPI_OPCODE_RX_ONLY              2U
#define SPI_OPCODE_FULL_DUPLEX          3U

#define M_CMD_ABORT_BIT                 (1U << 1)
#define M_CMD_CANCEL_BIT                (1U << 2)
#define M_CMD_DONE_EN                   (1U << 0)
#define M_CMD_CANCEL_EN                 (1U << 4)
#define M_CMD_ABORT_EN                  (1U << 5)
#define M_RX_FIFO_WATERMARK_EN          (1U << 26)
#define M_RX_FIFO_LAST_EN               (1U << 27)
#define M_TX_FIFO_WATERMARK_EN          (1U << 30)

#define GENI_PACK_8BIT_1WORD_CFG0       0x000000FFU
#define GENI_PACK_8BIT_1WORD_CFG1       0x00000000U

/*
 * SM8750 gpi_dma1 GPII 0 Hardware Offload Map (vendor_boot_5.dts + msm_gpi.ko)
 *   qcom,gpi-dma@a00000, ee-offset=0x10000 -> ee_base=0x009F0000
 *   spi@a90000 dmas: args[4]=0x02 -> gpii=0 (static-gpii-mask=0x01)
 *   GPII 0 Base = 0x009F0000 + 0x20000 + 0*0x4000 = 0x00A10000 (size 0x4000)
 *   100% inside HLOS QUP_MID (0x00828000..0x00A23FFF); NEVER touches VMID 0x2d GPII 5 (0x00A24000)
 */
#define SM8750_QUP1_GPII0_PA            0x00A10000LL
#define SM8750_QUP1_GPII0_LEN           0x4000U

#define GSI_CH0_BASE                    0x0000U
#define GSI_CH1_BASE                    0x0080U
#define GSI_CH_CNTXT_0                  0x0000U
#define GSI_CH_CNTXT_1                  0x0004U
#define GSI_CH_CNTXT_2                  0x0008U
#define GSI_CH_CNTXT_3                  0x000CU
#define GSI_CH_CNTXT_4                  0x0010U
#define GSI_CH_CNTXT_6                  0x0018U
#define GSI_CH_QOS                      0x005CU
#define GSI_CH_SCRATCH_0                0x0060U
#define GSI_CH_SCRATCH_1                0x0064U
#define GSI_CH_SCRATCH_2                0x0068U
#define GSI_CH_SCRATCH_3                0x006CU

/* SE4 (se_id=4) | QCOM_GPI_SPI (protocol=1 << 4) | is_tx (bit 16) */
#define GSI_CH_SCRATCH_0_TX             0x00010014U
#define GSI_CH_SCRATCH_0_RX             0x00000014U
#define GSI_CH_CNTXT_0_TX_VAL           0x1000000AU /* elem=16, dir=1(TX), chtype=2(GPI) */
#define GSI_CH_CNTXT_0_RX_VAL           0x10000002U /* elem=16, dir=0(RX), chtype=2(GPI) */

#define GSI_EV0_BASE                    0x1000U
#define GSI_EV_CNTXT_0                  0x0000U
#define GSI_EV_CNTXT_1                  0x0004U
#define GSI_EV_CNTXT_2                  0x0008U
#define GSI_EV_CNTXT_3                  0x000CU
#define GSI_EV_CNTXT_4                  0x0010U /* RP LSB */
#define GSI_EV_CNTXT_8                  0x0020U
#define GSI_EV_CNTXT_10                 0x0028U
#define GSI_EV_CNTXT_11                 0x002CU
#define GSI_EV_CNTXT_12                 0x0030U
#define GSI_EV_CNTXT_13                 0x0034U
#define GSI_EV_CNTXT_0_VAL              0x10010002U /* elem=16, inttype=1(IRQ), chtype=2(GPI) */

#define GSI_CH0_DOORBELL_0              0x2000U
#define GSI_CH0_DOORBELL_1              0x2004U
#define GSI_CH1_DOORBELL_0              0x2008U
#define GSI_CH1_DOORBELL_1              0x200CU
#define GSI_EV0_DOORBELL_0              0x2100U
#define GSI_EV0_DOORBELL_1              0x2104U

#define GSI_CH_CMD                      0x3008U
#define GSI_EV_CH_CMD                   0x3010U
#define GSI_CNTXT_TYPE_IRQ              0x3080U
#define GSI_CNTXT_TYPE_IRQ_MSK          0x3088U
#define GSI_CNTXT_SRC_GSI_CH_IRQ        0x3090U
#define GSI_CNTXT_SRC_EV_CH_IRQ         0x3094U
#define GSI_CNTXT_SRC_GSI_CH_IRQ_MSK    0x3098U
#define GSI_CNTXT_SRC_EV_CH_IRQ_MSK     0x309CU
#define GSI_CNTXT_SRC_GSI_CH_IRQ_CLR    0x30A0U
#define GSI_CNTXT_SRC_EV_CH_IRQ_CLR     0x30A4U
#define GSI_CNTXT_SRC_IEOB_IRQ          0x30B0U
#define GSI_CNTXT_SRC_IEOB_IRQ_MSK      0x30B8U
#define GSI_CNTXT_SRC_IEOB_IRQ_CLR      0x30C0U
#define GSI_CNTXT_GLOB_IRQ_STTS         0x3100U
#define GSI_CNTXT_GLOB_IRQ_EN           0x3108U
#define GSI_CNTXT_GLOB_IRQ_CLR          0x3110U
#define GSI_CNTXT_GSI_IRQ_STTS          0x3118U
#define GSI_CNTXT_GSI_IRQ_EN            0x3120U
#define GSI_CNTXT_GSI_IRQ_CLR           0x3128U
#define GSI_CNTXT_INTSET                0x3180U
#define GSI_CNTXT_MSI_BASE_LSB          0x3188U
#define GSI_CNTXT_MSI_BASE_MSB          0x318CU
#define GSI_ERROR_LOG                   0x3200U
#define GSI_ERROR_LOG_CLR               0x3210U
#define GSI_CNTXT_SCRATCH_0             0x3400U
#define GSI_CNTXT_SCRATCH_1             0x3404U

/* Verified msm_gpi.ko .rodata+0x4e8 command opcodes & channel states */
#define GSI_CMD_ALLOC                   0x00U
#define GSI_CMD_START                   0x01U
#define GSI_CMD_STOP                    0x02U
#define GSI_CMD_RESET                   0x09U
#define GSI_CMD_DEALLOC                 0x0AU

#define GSI_STATE_NOT_ALLOC             0U
#define GSI_STATE_ALLOCATED             1U
#define GSI_STATE_STARTED               2U
#define GSI_STATE_STOPPED               3U
#define GSI_STATE_ERROR                 15U

/* Event types (msm_gpi.ko gpi_process_events jump table) */
#define GSI_EVT_XFER_COMPLETION         0x22U
#define GSI_EVT_IMMEDIATE_DATA          0x30U
#define GSI_EVT_QUP_NOTIF               0x31U
#define GSI_EVT_CMD_STATUS              0x35U
#define GSI_EVT_ERROR                   0x36U

/* Exact SM8750P GSI TCE completion codes (msm_gpi.h:342-347 enum msm_gpi_tce_code) */
#define GSI_TCE_SUCCESS                 0x01U
#define GSI_TCE_EOT                     0x02U
#define GSI_TCE_EOB                     0x04U
#define GSI_TCE_EOB_END                 0x04U
#define GSI_TCE_UNEXP_ERR               0x10U

/* Ring geometry inside single 16 KiB contiguous MmCached DMA pool */
#define GSI_EV_RING_ELEMS               128U
#define GSI_CH_RING_ELEMS               64U
#define GSI_TRE_SIZE                    16U
#define GSI_EV_RING_BYTES               (GSI_EV_RING_ELEMS * GSI_TRE_SIZE) /* 0x0800 */
#define GSI_CH_RING_BYTES               (GSI_CH_RING_ELEMS * GSI_TRE_SIZE) /* 0x0400 */

#define GSI_POOL_OFF_EV_RING            0x0000U /* 4 KiB aligned, 2 KiB */
#define GSI_POOL_OFF_TX_RING            0x1000U /* 4 KiB aligned, 1 KiB */
#define GSI_POOL_OFF_RX_RING            0x1400U /* 1 KiB aligned, 1 KiB */
#define GSI_POOL_OFF_TX_BUF             0x2000U /* 4 KiB aligned, 512 B */
#define GSI_POOL_OFF_RX_BUF             0x2200U /* 512 B aligned, 512 B */
#define GSI_POOL_TOTAL_BYTES            0x4000U /* 16 KiB contiguous */

/* SM8750 TLMM Direct GPIO Map (pinctrl-sun.ko sun_groups[]) */
#define SM8750_TLMM_SPI4_PA             0x0F130000LL
#define SM8750_TLMM_SPI4_LEN            0x4000U
#define TLMM_OFF_SPI_MISO_CFG           0x0000U
#define TLMM_OFF_SPI_MISO_IO            0x0004U
#define TLMM_OFF_SPI_MOSI_CFG           0x1000U
#define TLMM_OFF_SPI_MOSI_IO            0x1004U
#define TLMM_OFF_SPI_CLK_CFG            0x2000U
#define TLMM_OFF_SPI_CLK_IO             0x2004U
#define TLMM_OFF_SPI_CS_CFG             0x3000U
#define TLMM_OFF_SPI_CS_IO              0x3004U

#define TLMM_CFG_QUP1_SE4_SPI           0x00000085U /* PULL=DOWN, FUNC=1 (QUP1_SE4), DRV=6mA */
#define TLMM_CFG_GPIO_MISO_IN           0x00000081U /* PULL=DOWN, FUNC=0, DRV=6mA, OE=0 */
#define TLMM_CFG_GPIO_OUT_6MA           0x00000280U /* PULL=NONE, FUNC=0, DRV=6mA, OE=1 */
#define TLMM_CFG_GPIO_CS_OUT            0x00000283U /* PULL=UP,   FUNC=0, DRV=6mA, OE=1 */

#define SM8750_TLMM_TOUCH_PA            0x0F1A1000LL
#define SM8750_TLMM_TOUCH_LEN           0x2000U
#define TLMM_OFF_GPIO161_CFG            0x0000U
#define TLMM_OFF_GPIO161_IN_OUT         0x0004U
#define TLMM_OFF_GPIO162_CFG            0x1000U
#define TLMM_OFF_GPIO162_IN_OUT         0x1004U
#define TLMM_OFF_GPIO162_INTR_CFG       0x1008U
#define TLMM_OFF_GPIO162_INTR_STATUS    0x100CU
/* SM8750 TLMM_GPIO_INTR_CFG (pinctrl-sun.c:35-44, pinctrl-msm.c:1836):
 *   bit 0 = INTR_ENABLE, bits [10:8] = INTR_TARGET_PROC (3-bit, KPSS/APPS = 3 -> 0x0300) */
#define TLMM_INTR_CFG_ENABLE_BIT        0x00000001U
#define TLMM_INTR_CFG_TARGET_MASK       0x00000700U
#define TLMM_INTR_CFG_TARGET_APPS       0x00000300U
#define TLMM_INTR_CFG_TARGET_NONE       0x00000700U
#define TLMM_CFG_RESET_OUT              0x000002C3U /* PULL=UP, FUNC=0, DRV=8mA, OE=1 */
#define TLMM_CFG_IRQ_IN                 0x000000C3U /* PULL=UP, FUNC=0, DRV=8mA, OE=0 */
#define TLMM_IO_LOW                     0x00000000U
#define TLMM_IO_HIGH                    0x00000002U

/* Verified SM8750 Interrupt Vectors */
#define SM8750_QUP1_SE4_SPI_GSIV        0x0185U /* 389: QUP1_SE4 SPI controller IRQ (SKIP!) */
#define SM8750_GPIO162_PDC_GSIV         0x028CU /* 652: GPIO162 -> PDC 0x6D -> GIC SPI 620 */

typedef enum _SPI_BUS_TRANSPORT
{
    SPI_BUS_NONE = 0,
    SPI_BUS_GENI_FIFO = 1,
    SPI_BUS_TLMM_GPIO_FAST = 2,
    SPI_BUS_TLMM_GPIO_SLOW = 3,
    SPI_BUS_GENI_GSI_DMA = 4
} SPI_BUS_TRANSPORT;

typedef struct _TCM_GSI_TRE
{
    ULONG Dword[4];
} TCM_GSI_TRE, *PTCM_GSI_TRE;

/* Read-only APPS_SMMU GR0 pre-flight check (never writes SMMU; prevents 700241 USF if SID 0x00B6 unbound) */
#define SM8750_APPS_SMMU_GR0_PA         0x15000000LL
#define SM8750_APPS_SMMU_GR0_LEN        0x1000U
#define SM8750_QUP1_GPI_SID             0x00B6U
#define SM8750_QUP1_SE_SID              0x00A3U
#define SMMU_GR0_IDR0_OFF               0x0020U
#define SMMU_GR0_SMR_OFF(n)             (0x0800U + ((n) * 4U))
#define SMMU_GR0_S2CR_OFF(n)            (0x0C00U + ((n) * 4U))

/* Pure host-testable GSI SPI TRE builders & SMMU SMR matcher */
BOOLEAN
TcmSmrMatchesSid(
    _In_ ULONG SmrVal,
    _In_ ULONG S2crVal,
    _In_ USHORT Sid
    );

VOID
TcmGsiBuildConfig0Tre(
    _In_ UCHAR SpiMode,
    _In_ UCHAR BitsPerWord,
    _In_ UCHAR CsClkDelay,
    _In_ UCHAR InterWordsDelay,
    _In_ UCHAR ClkIdx,
    _In_ USHORT ClkDiv,
    _Out_ PTCM_GSI_TRE OutTre
    );

VOID
TcmGsiBuildGoTre(
    _In_ UCHAR Cmd,
    _In_ UCHAR Cs,
    _In_ ULONG RxLen,
    _In_ UCHAR GoFlags,
    _Out_ PTCM_GSI_TRE OutTre
    );

VOID
TcmGsiBuildDmaTre(
    _In_ ULONGLONG BufPa,
    _In_ ULONG Len,
    _In_ BOOLEAN IsTx,
    _Out_ PTCM_GSI_TRE OutTre
    );

BOOLEAN
TcmGsiMatchesTxCompletion(
    _In_ UCHAR EvType,
    _In_ UCHAR ChId,
    _In_ UCHAR Code,
    _In_ ULONGLONG EvPtr,
    _In_ ULONGLONG ExpectedTxTrePa
    );

BOOLEAN
TcmGsiMatchesRxCompletion(
    _In_ UCHAR EvType,
    _In_ UCHAR ChId,
    _In_ UCHAR Code,
    _In_ ULONGLONG EvPtr,
    _In_ ULONGLONG ExpectedRxTrePa
    );

#ifndef NP05J_HOST_TEST

typedef struct _TCM_SPI_CONTEXT
{
    /* MMIO bases */
    PUCHAR            GeniBase;
    SIZE_T            GeniLen;
    PUCHAR            GpiiBase;
    SIZE_T            GpiiLen;
    PUCHAR            AppsSmmuGr0Base;
    SIZE_T            AppsSmmuGr0Len;
    PUCHAR            TlmmSpiBase;
    SIZE_T            TlmmSpiLen;
    PUCHAR            TlmmTouchBase;
    SIZE_T            TlmmTouchLen;

    /* Contiguous DMA pool for QUPv3_1 gpi_dma1 GPII 0 (MmCached or MmNonCached A/B) */
    PUCHAR            GsiPoolVa;
    ULONGLONG         GsiPoolPa;
    SIZE_T            GsiPoolLen;
    MEMORY_CACHING_TYPE GsiPoolCacheType;
    ULONG             GsiTxWpIdx;
    ULONG             GsiRxWpIdx;
    ULONG             GsiEvRpIdx;
    ULONG             GsiEvWpIdx;
    BOOLEAN           GsiActive;
    BOOLEAN           GsiCfgDirty;
    BOOLEAN           GsiTlmmVerified;
    UCHAR             GsiClkIdx;
    USHORT            GsiClkDiv;
    UCHAR             GsiCsClkDelay;
    ULONG             GsiTargetMhz;
    ULONG             EnableHwOffload;
    ULONG             GsiStrictBarriers;
    ULONG             GsiRingCacheMode;

    /* ARM64 CNTVCT_EL0 timing calibration */
    ULONGLONG         CntFreqHz;
    ULONGLONG         Ticks11p5Us;
    ULONGLONG         Ticks1Us;
    ULONGLONG         Ticks3Us;
    ULONGLONG         Ticks5Us;

    /* Active SPI transport parameters */
    SPI_BUS_TRANSPORT BusMode;
    UCHAR             SpiMode;           /* 0 = Mode 0 (TCM v2/v1), 1 = Mode 1 (Himax fallback) */
    ULONG             TxFifoDepth;
    BOOLEAN           ForceGpioSpi;
    BOOLEAN           GpioSlowClock;
    ULONG             GpioDelayUs;       /* 2 us probe/recovery, 1 us steady fast */
    ULONG             GpioSpiHalfTicks;  /* Live steady-state CNTVCT half-period ticks */

    /* Diagnostics captured during init/probe & runtime */
    ULONG             DiagFwRev;
    ULONG             DiagIfDisable;
    ULONG             DiagInitGpio48Cfg;
    ULONG             DiagInitGpio161Cfg;
    ULONG             DiagInitGpio162Cfg;
    ULONG             DiagInitGpio162IntrCfg;
    ULONG             DiagLiveGpio162IntrCfg;
    ULONG             DiagLiveGpio162IntrStatus;
    ULONG             DiagIrqPinAfterReset;
    ULONG             DiagGsiTransfers;
    ULONG             DiagGsiErrors;
    ULONG             DiagGsiClockDiv;
    ULONG             DiagGsiFallbackReason;
    ULONG             DiagGsiLastErrReg;
    ULONG             DiagGsiProbeXferUs;
    ULONG             DiagGsiChState;
    ULONG             DiagGsiEvState;
} TCM_SPI_CONTEXT, *PTCM_SPI_CONTEXT;

ULONGLONG
TcmQueryTime100nsPrecise(
    VOID
    );

ULONGLONG
TcmReadCntvctDirect(
    VOID
    );

VOID
TcmStallCntvctTicks(
    _In_ ULONGLONG Ticks
    );

VOID
TcmSleepMs(
    _In_ ULONG Ms
    );

VOID
TcmSpiCalibrateTimer(
    _Inout_ PTCM_SPI_CONTEXT Spi
    );

VOID
TcmSpiCaptureInitialPinState(
    _Inout_ PTCM_SPI_CONTEXT Spi
    );

VOID
TcmSpiSnapshotGpio162IrqRegs(
    _Inout_ PTCM_SPI_CONTEXT Spi
    );

BOOLEAN
TcmSpiEnsureGpio162TargetApps(
    _Inout_ PTCM_SPI_CONTEXT Spi
    );

VOID
TcmSpiGsiTeardown(
    _Inout_ PTCM_SPI_CONTEXT Spi
    );

BOOLEAN
TcmSpiIsQup1SmmuReady(
    _Inout_ PTCM_SPI_CONTEXT Spi
    );

VOID
TcmSpiGsiSetClock(
    _Inout_ PTCM_SPI_CONTEXT Spi,
    _In_ USHORT ClkDiv,
    _In_ UCHAR CsClkDelay
    );

VOID
TcmSpiUnmapResources(
    _Inout_ PTCM_SPI_CONTEXT Spi
    );

BOOLEAN
TcmSpiBusInit(
    _Inout_ PTCM_SPI_CONTEXT Spi,
    _In_ UCHAR SpiMode
    );

BOOLEAN
TcmSpiBusTransfer(
    _Inout_ PTCM_SPI_CONTEXT Spi,
    _In_reads_opt_(Len) const UCHAR *Tx,
    _Out_writes_opt_(Len) PUCHAR Rx,
    _In_ ULONG Len
    );

VOID
TcmHardwareReset(
    _Inout_ PTCM_SPI_CONTEXT Spi
    );

BOOLEAN
TcmIsAttnAsserted(
    _In_ PTCM_SPI_CONTEXT Spi
    );

#endif /* !NP05J_HOST_TEST */
