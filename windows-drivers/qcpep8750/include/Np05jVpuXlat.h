/*
 * Np05jVpuXlat.h — SM8750 Iris VPU35 (vpu35_4v.mbn) Windows EL1 Kernel Runtime Translator
 *
 * Bridges qcdxkm8480.sys (SC8480XP DXVA-HFIv2) <-> SM8750 vpu35_4v.mbn (Android C2 HFIv2)
 * via fail-closed trampolines in qcdxkm8480.sys v32.0.181.80+ (DxKmdAto + .CRT HookBlock).
 *
 * Copyright (c) 2026 NP05J WoA Project.
 */
#pragma once

#include <ntddk.h>
#include <wdf.h>

/* IOCTL codes on \\.\QCOM_PEPDriver (\Device\QCOM_PEPDriver) */
#define IOCTL_NP05J_VPU_XLAT_CTL    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x879, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_VPU_XLAT_LOG    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x87A, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_VPU_C2_SEND     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x87B, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_VPU_MSGQ_PEEK   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x87C, METHOD_BUFFERED, FILE_ANY_ACCESS)

/* Fixed RVA & Magic of NP05J_VPU_HOOK_BLOCK in qcdxkm8480.sys v32.0.181.80 (.CRT+0x100) */
#define NP05J_VPU_HOOK_BLOCK_RVA    0x006EE100UL
#define NP05J_VPU_HOOK_MAGIC        0x4C58504EUL  /* 'NPXL' */
#define NP05J_VPU_HOOK_VERSION      1UL

/* Operating modes */
#define NP05J_VPU_MODE_PASSTHROUGH  0UL  /* Log only, pass everything straight through to vpu35_4v.mbn */
#define NP05J_VPU_MODE_CAPTURE_SAFE 1UL  /* Pass INIT, safely capture+swallow SC8480XP DXVA cmds, consume C2 replies */
#define NP05J_VPU_MODE_C2_TRANSLATE 2UL  /* Live DXVA-HFIv2 <-> Android C2 HFIv2 translator */

/* CTL input command (optional; 0-byte input = query only) */
typedef struct _NP05J_VPU_XLAT_CTL_IN {
    ULONG SetMode;      /* 0xFFFFFFFF = don't change; 0/1/2 = set mode */
    ULONG ClearLog;     /* non-zero = clear capture ring */
    ULONG Reserved[2];
} NP05J_VPU_XLAT_CTL_IN, *PNP05J_VPU_XLAT_CTL_IN;

/* CTL output telemetry (128 bytes) */
typedef struct _NP05J_VPU_XLAT_STATUS {
    ULONG     Magic;            /* 'NPXL' */
    ULONG     Version;          /* 1 */
    ULONG     Armed;            /* 1 if qcdxkm8480.sys HookBlock armed */
    ULONG     Mode;             /* 0=passthrough, 1=capture_safe, 2=c2_translate */
    ULONGLONG QcdxBase;         /* Runtime KASLR base of qcdxkm8480.sys */
    ULONGLONG CmdQueueVa;       /* Live CMDQ hfi_queue_header VA */
    ULONGLONG CmdQueueBufVa;    /* Live CMDQ ring buffer VA */
    ULONGLONG MsgQueueVa;       /* Live MSGQ hfi_queue_header VA */
    ULONGLONG MsgQueueBufVa;    /* Live MSGQ ring buffer VA */
    ULONGLONG EngineVa;         /* Live pEngine VA */
    ULONG     CmdQStartAddr;    /* CMDQ IOVA from qhdr->start_addr */
    ULONG     MsgQStartAddr;    /* MSGQ IOVA from qhdr->start_addr */
    ULONG     TxCount;          /* Total VedHfiWQueueTryWrite calls */
    ULONG     RxCount;          /* Total VedHfiWQueueTryRead packets read */
    ULONG     InitCount;        /* HFI_CMD_INIT packets passed through */
    ULONG     InterceptCount;   /* Non-INIT DXVA packets intercepted */
    ULONG     C2SentCount;      /* C2 packets injected via IOCTL/translator */
    ULONG     C2RxCount;        /* C2 responses consumed from MSGQ */
    ULONG     LogBytesUsed;     /* Current bytes waiting in capture ring */
    ULONG     LogDropped;       /* Packets dropped due to ring full */
    ULONG     LastSyncBufIova;  /* Last seen nSyncBufferEngineAddr */
    ULONG     LastFenceId;      /* Last seen fenceId */
    ULONG     DoorbellMapped;   /* 1 if CPU_CS 0x0AAA0000 RW mapped */
    ULONG     DoorbellCount;    /* H2A CPU_IC_SOFTINT writes */
    ULONG     LastC2Status;     /* NTSTATUS of last C2 send */
    ULONG     Reserved;
} NP05J_VPU_XLAT_STATUS, *PNP05J_VPU_XLAT_STATUS;

/* Binary record header in IOCTL_NP05J_VPU_XLAT_LOG output buffer */
#define NP05J_VPU_LOG_REC_MAGIC 0x524C504EUL  /* 'NPLR' */
#define NP05J_VPU_LOG_DIR_TX    1UL           /* qcdxkm8480 -> CMDQ (or intercepted) */
#define NP05J_VPU_LOG_DIR_RX    2UL           /* MSGQ -> qcdxkm8480 (or C2 reply) */
#define NP05J_VPU_LOG_DIR_C2TX  3UL           /* Translator/IOCTL -> CMDQ */

typedef struct _NP05J_VPU_LOG_RECORD {
    ULONG     Magic;        /* 'NPLR' */
    ULONG     Dir;          /* 1=TX, 2=RX, 3=C2TX */
    ULONG     Seq;          /* Monotonic sequence number */
    ULONG     TotalLen;     /* Original packet byte length */
    ULONG     CapturedLen;  /* Bytes stored right after this header (4-byte aligned) */
    ULONG     Flags;        /* bit0=swallowed, bit1=c2_consumed, bit2=init */
    ULONGLONG Timestamp100ns;
} NP05J_VPU_LOG_RECORD, *PNP05J_VPU_LOG_RECORD;

/* C2 raw packet injection request */
typedef struct _NP05J_VPU_C2_SEND_IN {
    ULONG RingDoorbell;     /* 1 = write CPU_IC_SOFTINT (0x0AAA0150) = 1 */
    ULONG DrainMsgQ;        /* 1 = also poll MSGQ synchronously for WaitMs */
    ULONG WaitMs;           /* Max ms to wait for MSGQ reply (0..500) */
    ULONG PacketBytes;      /* Size of HFI header+packets immediately following */
    /* UCHAR PacketData[PacketBytes]; */
} NP05J_VPU_C2_SEND_IN, *PNP05J_VPU_C2_SEND_IN;

VOID     Np05jVpuXlatInit(VOID);
VOID     Np05jVpuXlatUnload(VOID);
BOOLEAN  Np05jVpuXlatHandleIoctl(
    _In_ WDFREQUEST Request,
    _In_ ULONG      IoControlCode,
    _In_ SIZE_T     InputBufferLength,
    _In_ SIZE_T     OutputBufferLength
);
