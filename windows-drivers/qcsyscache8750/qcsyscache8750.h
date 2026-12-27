/*
 * qcsyscache8750.h — Native SM8750P (6 MiB LLCC v6) System Cache ABI & Core State Machine
 * Target: nubia REDMAGIC Astra (NP05J, Qualcomm SM8750P "Sun"/"Pakala", EL1 Gunyah)
 *         ACPI\VEN_QCOM&DEV_8783&SUBSYS_NUBI8750 / ACPI\QCOM8783
 *
 * Evidence Basis:
 *   - Observed ABI (qcdxkm8480.sys VedSysCacheActivate + qcsyscache8480.sys 0x6600/0x10FE0/0x113C0/0x11550):
 *       DeviceInterface GUID: {48192C45-CCE1-4A40-864A-CBC9F78E10D8}
 *       QueryInterface  GUID: {1643D540-05DC-46A9-AC5C-FCB5900E0AD8}
 *       SYSCACHE_INTERFACE:   Size=0x40, Version=0, Signature='LLCI' (0x49434C4C) @ +0x20,
 *                             GetSliceInfo @ +0x28, ActivateSlice @ +0x30, DeactivateSlice @ +0x38.
 *       SYSCACHE_SLICE_INFO:  { UINT32 ClientId; UINT32 MaxCapacity; UINT32 Scid; } (12 bytes, KB).
 *   - Observed SM8750P LLCC v6 Hardware (vendor_boot_5.dts:6719, xbl_cfg_1.dts:6089,
 *     msm-kernel/drivers/soc/qcom/llcc-qcom.c sun_cfg / llcc_v6_reg_offset / llcc_update_act_ctrl):
 *       llcc_broadcast_or_base  = 0x26800000 (size 0x200000)
 *       llcc_broadcast_and_base = 0x26C00000 (size 0x200000)
 *       LLCC_TRP_ACT_CTRL_n(n)  = BaseOff + n * Stride + 0x00 (default BaseOff=0x0, Stride=0x1000)
 *       LLCC_TRP_STATUS_n(n)    = BaseOff + n * Stride + 0x04
 *       LLCC_TRP_ACT_CLEAR_n(n) = BaseOff + n * Stride + 0x08
 *       Activate:   write 0x03 -> 0x02 to bcast_or; poll bcast_and STATUS & 0x10;
 *                   poll bcast_or STATUS & 0x02 == 0; write 0x01 to bcast_or ACT_CLEAR.
 *       Deactivate: write 0x05 -> 0x04 to bcast_or; poll bcast_and STATUS & 0x10;
 *                   poll bcast_or STATUS & 0x01 == 0; write 0x01 to bcast_or ACT_CLEAR.
 *
 * Safety Invariants:
 *   - ZERO KeBugCheckEx calls.
 *   - ZERO TRP_ATTR* / TRP_ALGO* / LLCC_COMMON_* / EDAC writes (XBL/AOP already configures SCIDs).
 *   - ZERO ECC ISR.
 *   - Phase A default (EnableHwActivation == 0): ZERO MMIO mappings or accesses.
 *
 * Compiles cleanly under both Windows KMDF 1.33 (_KERNEL_MODE) and POSIX host unit tests.
 */

#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef _KERNEL_MODE
#include <ntddk.h>
#define QCSC_INLINE static __inline
#else
#ifndef _QCSC_HOST_NT_SHIM
#define _QCSC_HOST_NT_SHIM
typedef uint8_t  UCHAR;
typedef uint16_t USHORT;
typedef uint32_t UINT32;
typedef uint32_t ULONG;
typedef uint64_t UINT64;
typedef uint64_t ULONGLONG;
typedef int32_t  NTSTATUS;
typedef uint8_t  BOOLEAN;
typedef void    *PVOID;

#ifndef TRUE
#define TRUE  1U
#define FALSE 0U
#endif

#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS              ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER    ((NTSTATUS)0xC000000DL)
#endif
#ifndef STATUS_NOT_FOUND
#define STATUS_NOT_FOUND            ((NTSTATUS)0xC0000225L)
#endif
#ifndef STATUS_IO_TIMEOUT
#define STATUS_IO_TIMEOUT           ((NTSTATUS)0xC00000B5L)
#endif
#ifndef STATUS_INTEGER_OVERFLOW
#define STATUS_INTEGER_OVERFLOW     ((NTSTATUS)0xC0000095L)
#endif

typedef void (*PINTERFACE_REFERENCE)(PVOID Context);
typedef void (*PINTERFACE_DEREFERENCE)(PVOID Context);

typedef struct _INTERFACE {
    USHORT                 Size;
    USHORT                 Version;
    PVOID                  Context;
    PINTERFACE_REFERENCE   InterfaceReference;
    PINTERFACE_DEREFERENCE InterfaceDereference;
} INTERFACE, *PINTERFACE;

#ifndef CTL_CODE
#define CTL_CODE(DeviceType, Function, Method, Access) \
    (((DeviceType) << 16) | ((Access) << 14) | ((Function) << 2) | (Method))
#define FILE_DEVICE_UNKNOWN 0x00000022U
#define METHOD_BUFFERED     0U
#define FILE_READ_ACCESS    0x0001U
#endif
#endif /* _QCSC_HOST_NT_SHIM */
#define QCSC_INLINE static inline
#endif /* _KERNEL_MODE */

/* ============================================================================
 * 1. SM8750P LLCC Hardware Constants (Observed: vendor_boot_5.dts + llcc-qcom.c)
 * ============================================================================ */

#define SM8750_LLCC_BCAST_OR_PA             0x26800000ULL
#define SM8750_LLCC_BCAST_AND_PA            0x26C00000ULL
#define SM8750_LLCC_BCAST_REGION_SIZE       0x00200000U   /* 2 MiB each */
#define SM8750_LLCC_V6_COMMON_REG_OFF       0x00064000U   /* Observed, read-only reference */

#define QCSC_DEFAULT_ACT_CTRL_BASE_OFF      0x00000000U
#define QCSC_DEFAULT_ACT_CTRL_STRIDE        0x00001000U   /* SZ_4K per SCID */
#define QCSC_MIN_ACT_CTRL_STRIDE            0x00000010U
#define QCSC_MAX_ACT_CTRL_STRIDE            0x00010000U
#define QCSC_DEFAULT_POLL_TIMEOUT_US        200U          /* Bounded DISPATCH_LEVEL poll */
#define QCSC_MIN_POLL_TIMEOUT_US            10U
#define QCSC_MAX_POLL_TIMEOUT_US            2000U

#define QCSC_REG_ACT_CTRL_REL               0x00U
#define QCSC_REG_STATUS_REL                 0x04U
#define QCSC_REG_ACT_CLEAR_REL              0x08U
#define QCSC_REG_WINDOW_BYTES               0x0CU

/* Activation Control / Status bits (Observed: llcc-qcom.c lines 22-30, 801-850) */
#define QCSC_ACT_TRIG_BIT                   0x00000001U
#define QCSC_OPCODE_ACTIVATE                0x00000002U   /* (1 << 1) */
#define QCSC_OPCODE_DEACTIVATE              0x00000004U   /* (2 << 1) */
#define QCSC_ACT_CTRL_ACTIVATE_TRIG         (QCSC_OPCODE_ACTIVATE | QCSC_ACT_TRIG_BIT)     /* 0x03 */
#define QCSC_ACT_CTRL_ACTIVATE_CLEAR        (QCSC_OPCODE_ACTIVATE)                         /* 0x02 */
#define QCSC_ACT_CTRL_DEACTIVATE_TRIG       (QCSC_OPCODE_DEACTIVATE | QCSC_ACT_TRIG_BIT)   /* 0x05 */
#define QCSC_ACT_CTRL_DEACTIVATE_CLEAR      (QCSC_OPCODE_DEACTIVATE)                       /* 0x04 */
#define QCSC_STATUS_ACTIVATE_BIT            0x00000001U   /* BIT(0): slice active */
#define QCSC_STATUS_DEACTIVATE_BIT          0x00000002U   /* BIT(1): slice deactivated */
#define QCSC_STATUS_ACT_COMPLETE_BIT        0x00000010U   /* BIT(4): LLCC >= v4.1 complete */
#define QCSC_ACT_CLEAR_BIT                  0x00000001U   /* BIT(0): clear complete latch */

/* ============================================================================
 * 2. Ghidra-Verified qcdxkm8480.sys / qcsyscache QueryInterface ABI (Observed)
 * ============================================================================ */

#define SYSCACHE_INTERFACE_SIGNATURE        0x49434C4CU   /* 'LLCI' */
#define SYSCACHE_INTERFACE_VERSION          0U
#define SYSCACHE_INTERFACE_SIZE             0x40U

typedef struct _SYSCACHE_SLICE_INFO {
    UINT32 ClientId;
    UINT32 MaxCapacity;   /* Maximum slice capacity in KiB */
    UINT32 Scid;          /* Hardware Sub-Cache ID (0..63) */
} SYSCACHE_SLICE_INFO, *PSYSCACHE_SLICE_INFO;

typedef NTSTATUS (*PFN_SYSCACHE_GET_SLICE_INFO)(
    PVOID                Context,
    PSYSCACHE_SLICE_INFO SliceInfo
);

typedef NTSTATUS (*PFN_SYSCACHE_ACTIVATE_SLICE)(
    PVOID  Context,
    UINT32 ClientId
);

typedef NTSTATUS (*PFN_SYSCACHE_DEACTIVATE_SLICE)(
    PVOID  Context,
    UINT32 ClientId
);

typedef struct _SYSCACHE_INTERFACE {
    INTERFACE                     InterfaceHeader; /* +0x00 (0x20 bytes on 64-bit) */
    UINT32                        Signature;       /* +0x20 ('LLCI' = 0x49434C4C) */
    UINT32                        Reserved;        /* +0x24 (0) */
    PFN_SYSCACHE_GET_SLICE_INFO   GetSliceInfo;    /* +0x28 */
    PFN_SYSCACHE_ACTIVATE_SLICE   ActivateSlice;   /* +0x30 */
    PFN_SYSCACHE_DEACTIVATE_SLICE DeactivateSlice; /* +0x38 */
} SYSCACHE_INTERFACE, *PSYSCACHE_INTERFACE;

/* ============================================================================
 * 3. SM8750P Slice Configuration Table (Observed: xbl_cfg_1.dts + sun_data)
 * ============================================================================ */

#define QCSC_CLIENT_VIDSC0                  2U
#define QCSC_CLIENT_VIDSC1                  3U    /* Unsupported on SM8750P -> STATUS_NOT_FOUND */
#define QCSC_CLIENT_VIDFW                   4U
#define QCSC_CLIENT_DISPLAY                 5U
#define QCSC_CLIENT_GPUHTW                  6U
#define QCSC_CLIENT_GPU                     7U
#define QCSC_CLIENT_AUDIO_ALT               8U    /* Unsupported on SM8750P -> STATUS_NOT_FOUND */
#define QCSC_CLIENT_MMUHWT                  13U
#define QCSC_CLIENT_LEGACY_41               0x41U /* Unsupported on SM8750P -> STATUS_NOT_FOUND */
#define QCSC_CLIENT_VID_CAM_GROUP           0x46U

#define QCSC_SLICE_COUNT                    7U
#define QCSC_MAX_SCID                       63U

typedef struct _QCSC_SLICE_SPEC {
    UINT32 ClientId;
    UINT32 Scid;
    UINT32 MaxCapacityKb;
} QCSC_SLICE_SPEC;

static const QCSC_SLICE_SPEC g_Sm8750Slices[QCSC_SLICE_COUNT] = {
    { QCSC_CLIENT_GPU,           0x09U, 5632U }, /* GPU:           5.5 MiB (xbl_cfg_1.dts scid@9) */
    { QCSC_CLIENT_GPUHTW,        0x0BU,  512U }, /* GPUHTW:        512 KiB (xbl_cfg_1.dts scid@b) */
    { QCSC_CLIENT_VIDSC0,        0x02U,  512U }, /* VIDSC0:        512 KiB (xbl_cfg_1.dts scid@2) */
    { QCSC_CLIENT_VID_CAM_GROUP, 0x05U, 6144U }, /* VID/CAM Group: 6.0 MiB (xbl_cfg_1.dts scid@5) */
    { QCSC_CLIENT_DISPLAY,       0x10U, 7168U }, /* DISPLAY:       7.0 MiB (xbl_cfg_1.dts scid@10) */
    { QCSC_CLIENT_MMUHWT,        0x12U,  768U }, /* MMUHWT:        768 KiB (xbl_cfg_1.dts scid@12) */
    { QCSC_CLIENT_VIDFW,         0x11U,    0U }, /* VIDFW:           0 KiB (xbl_cfg_1.dts scid@11) */
};

/* ============================================================================
 * 4. Diagnostic IOCTL Contract (\\.\QcSysCache8750)
 * ============================================================================ */

#define QCSYSCACHE8750_SYMLINK              L"\\DosDevices\\QcSysCache8750"
#define QCSYSCACHE8750_STATS_VERSION        1U

#define IOCTL_QCSYSCACHE8750_GET_STATS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x890U, METHOD_BUFFERED, FILE_READ_ACCESS)

typedef struct _QCSC_SLICE_STAT_ENTRY {
    UINT32 ClientId;
    UINT32 Scid;
    UINT32 MaxCapacityKb;
    UINT32 RefCount;
} QCSC_SLICE_STAT_ENTRY;

typedef struct _QCSYSCACHE8750_STATS {
    UINT32                Version;
    UINT32                StructSize;
    UINT32                EnableHwActivation;
    UINT32                MmioMappedMask;         /* bit0=bcast_or, bit1=bcast_and */
    UINT32                ActCtrlBaseOff;
    UINT32                ActCtrlStride;
    UINT32                PollTimeoutUs;
    UINT32                UseBcastAndComplete;
    UINT32                SliceCount;
    UINT32                InterfaceRefCount;
    UINT64                ActiveSliceMask;        /* Bitmask indexed by Scid */
    UINT32                GetSliceInfoCount;
    UINT32                GetSliceNotFoundCount;
    UINT32                ActivateCalls;
    UINT32                DeactivateCalls;
    UINT32                HwActivateCount;
    UINT32                HwDeactivateCount;
    UINT32                TimeoutCount;
    UINT32                UnderflowIgnoredCount;
    QCSC_SLICE_STAT_ENTRY Slices[QCSC_SLICE_COUNT];
} QCSYSCACHE8750_STATS, *PQCSYSCACHE8750_STATS;

/* ============================================================================
 * 5. Pure-C Core State Machine & Pluggable Phase-B MMIO Engine
 * ============================================================================ */

typedef UINT32 (*PFN_QCSC_MMIO_READ32)(PVOID HalCtx, UINT32 Bank, UINT32 Offset);
typedef void   (*PFN_QCSC_MMIO_WRITE32)(PVOID HalCtx, UINT32 Bank, UINT32 Offset, UINT32 Value);
typedef void   (*PFN_QCSC_STALL_US)(PVOID HalCtx, UINT32 Microseconds);

#define QCSC_BANK_BCAST_OR                  0U
#define QCSC_BANK_BCAST_AND                 1U

typedef struct _QCSC_HAL_OPS {
    PVOID                 HalCtx;
    PFN_QCSC_MMIO_READ32  Read32;
    PFN_QCSC_MMIO_WRITE32 Write32;
    PFN_QCSC_STALL_US     StallUs;
} QCSC_HAL_OPS;

typedef struct _QCSC_CORE_STATE {
    UINT32       EnableHwActivation;    /* Default 0 (Phase A fail-safe) */
    UINT32       MmioMappedMask;        /* bit0=bcast_or, bit1=bcast_and */
    UINT32       ActCtrlBaseOff;        /* Default 0x0 */
    UINT32       ActCtrlStride;         /* Default 0x1000 */
    UINT32       PollTimeoutUs;         /* Default 200 us */
    UINT32       UseBcastAndComplete;   /* Default 1 (LLCC v6 bcast_and ACT_COMPLETE + ACT_CLEAR) */
    UINT32       InterfaceRefCount;
    UINT64       ActiveSliceMask;       /* Bitmask by Scid */
    UINT32       SliceRefCounts[QCSC_SLICE_COUNT];
    UINT32       GetSliceInfoCount;
    UINT32       GetSliceNotFoundCount;
    UINT32       ActivateCalls;
    UINT32       DeactivateCalls;
    UINT32       HwActivateCount;
    UINT32       HwDeactivateCount;
    UINT32       TimeoutCount;
    UINT32       UnderflowIgnoredCount;
    QCSC_HAL_OPS Hal;
} QCSC_CORE_STATE;

QCSC_INLINE void QcSysCacheCoreInit(QCSC_CORE_STATE *State)
{
    size_t i;
    if (State == NULL) {
        return;
    }
    State->EnableHwActivation    = 0U;
    State->MmioMappedMask        = 0U;
    State->ActCtrlBaseOff        = QCSC_DEFAULT_ACT_CTRL_BASE_OFF;
    State->ActCtrlStride         = QCSC_DEFAULT_ACT_CTRL_STRIDE;
    State->PollTimeoutUs         = QCSC_DEFAULT_POLL_TIMEOUT_US;
    State->UseBcastAndComplete   = 1U;
    State->InterfaceRefCount     = 0U;
    State->ActiveSliceMask       = 0ULL;
    State->GetSliceInfoCount     = 0U;
    State->GetSliceNotFoundCount = 0U;
    State->ActivateCalls         = 0U;
    State->DeactivateCalls       = 0U;
    State->HwActivateCount       = 0U;
    State->HwDeactivateCount     = 0U;
    State->TimeoutCount          = 0U;
    State->UnderflowIgnoredCount = 0U;
    State->Hal.HalCtx            = NULL;
    State->Hal.Read32            = NULL;
    State->Hal.Write32           = NULL;
    State->Hal.StallUs           = NULL;
    for (i = 0U; i < QCSC_SLICE_COUNT; i++) {
        State->SliceRefCounts[i] = 0U;
    }
}

QCSC_INLINE void QcSysCacheConfigureParams(
    QCSC_CORE_STATE *State,
    UINT32           EnableHwActivation,
    UINT32           ActCtrlBaseOff,
    UINT32           ActCtrlStride,
    UINT32           PollTimeoutUs,
    UINT32           UseBcastAndComplete
)
{
    if (State == NULL) {
        return;
    }
    State->EnableHwActivation  = (EnableHwActivation != 0U) ? 1U : 0U;
    State->UseBcastAndComplete = (UseBcastAndComplete != 0U) ? 1U : 0U;

    if ((ActCtrlBaseOff & 3U) == 0U && ActCtrlBaseOff < (SM8750_LLCC_BCAST_REGION_SIZE / 2U)) {
        State->ActCtrlBaseOff = ActCtrlBaseOff;
    }
    if ((ActCtrlStride & 3U) == 0U &&
        ActCtrlStride >= QCSC_MIN_ACT_CTRL_STRIDE &&
        ActCtrlStride <= QCSC_MAX_ACT_CTRL_STRIDE) {
        State->ActCtrlStride = ActCtrlStride;
    }
    if (PollTimeoutUs >= QCSC_MIN_POLL_TIMEOUT_US && PollTimeoutUs <= QCSC_MAX_POLL_TIMEOUT_US) {
        State->PollTimeoutUs = PollTimeoutUs;
    }
}

QCSC_INLINE int QcSysCacheFindSliceIndex(UINT32 ClientId)
{
    UINT32 i;
    for (i = 0U; i < QCSC_SLICE_COUNT; i++) {
        if (g_Sm8750Slices[i].ClientId == ClientId) {
            return (int)i;
        }
    }
    return -1;
}

QCSC_INLINE BOOLEAN QcSysCacheComputeRegBase(
    const QCSC_CORE_STATE *State,
    UINT32                 Scid,
    UINT32                *OutBaseOff
)
{
    UINT64 off;
    if (State == NULL || OutBaseOff == NULL || Scid > QCSC_MAX_SCID) {
        return FALSE;
    }
    off = (UINT64)State->ActCtrlBaseOff + ((UINT64)Scid * (UINT64)State->ActCtrlStride);
    if (off + (UINT64)QCSC_REG_WINDOW_BYTES > (UINT64)SM8750_LLCC_BCAST_REGION_SIZE) {
        return FALSE;
    }
    *OutBaseOff = (UINT32)off;
    return TRUE;
}

QCSC_INLINE NTSTATUS QcSysCacheHwToggleSliceLocked(
    QCSC_CORE_STATE *State,
    UINT32           Scid,
    BOOLEAN          Activate
)
{
    UINT32 regBase = 0U;
    UINT32 trigVal;
    UINT32 clearVal;
    UINT32 waitClearMask;
    UINT32 poll;
    BOOLEAN done;

    if (State == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    if (State->EnableHwActivation == 0U) {
        /* Phase A fail-safe: zero MMIO writes */
        return STATUS_SUCCESS;
    }
    if ((State->MmioMappedMask & 0x03U) != 0x03U ||
        State->Hal.Read32 == NULL ||
        State->Hal.Write32 == NULL) {
        /* Fail-closed: if HW mapping unavailable, stay in Phase A software refcount mode */
        return STATUS_SUCCESS;
    }
    if (!QcSysCacheComputeRegBase(State, Scid, &regBase)) {
        return STATUS_INVALID_PARAMETER;
    }

    if (Activate) {
        trigVal       = QCSC_ACT_CTRL_ACTIVATE_TRIG;    /* 0x03 */
        clearVal      = QCSC_ACT_CTRL_ACTIVATE_CLEAR;   /* 0x02 */
        waitClearMask = QCSC_STATUS_DEACTIVATE_BIT;     /* wait !(status & 0x02) */
    } else {
        trigVal       = QCSC_ACT_CTRL_DEACTIVATE_TRIG;  /* 0x05 */
        clearVal      = QCSC_ACT_CTRL_DEACTIVATE_CLEAR; /* 0x04 */
        waitClearMask = QCSC_STATUS_ACTIVATE_BIT;       /* wait !(status & 0x01) */
    }

    /* Step 1: Set ACT_TRIG in bcast_or TRP_ACT_CTRL_n */
    State->Hal.Write32(State->Hal.HalCtx, QCSC_BANK_BCAST_OR, regBase + QCSC_REG_ACT_CTRL_REL, trigVal);

    /* Step 2: Clear ACT_TRIG in bcast_or TRP_ACT_CTRL_n */
    State->Hal.Write32(State->Hal.HalCtx, QCSC_BANK_BCAST_OR, regBase + QCSC_REG_ACT_CTRL_REL, clearVal);

    /* Step 3 (LLCC >= v4.1 / v6 Sun): Poll bcast_and TRP_STATUS_n for ACT_COMPLETE (BIT 4 = 0x10) */
    if (State->UseBcastAndComplete != 0U) {
        done = FALSE;
        for (poll = 0U; poll <= State->PollTimeoutUs; poll++) {
            UINT32 stAnd = State->Hal.Read32(
                State->Hal.HalCtx, QCSC_BANK_BCAST_AND, regBase + QCSC_REG_STATUS_REL);
            if ((stAnd & QCSC_STATUS_ACT_COMPLETE_BIT) != 0U) {
                done = TRUE;
                break;
            }
            if (poll < State->PollTimeoutUs && State->Hal.StallUs != NULL) {
                State->Hal.StallUs(State->Hal.HalCtx, 1U);
            }
        }
        if (!done) {
            State->TimeoutCount++;
            return STATUS_IO_TIMEOUT;
        }
    }

    /* Step 4: Poll bcast_or TRP_STATUS_n until opposing state bit clears */
    done = FALSE;
    for (poll = 0U; poll <= State->PollTimeoutUs; poll++) {
        UINT32 stOr = State->Hal.Read32(
            State->Hal.HalCtx, QCSC_BANK_BCAST_OR, regBase + QCSC_REG_STATUS_REL);
        if ((stOr & waitClearMask) == 0U) {
            done = TRUE;
            break;
        }
        if (poll < State->PollTimeoutUs && State->Hal.StallUs != NULL) {
            State->Hal.StallUs(State->Hal.HalCtx, 1U);
        }
    }
    if (!done) {
        State->TimeoutCount++;
        return STATUS_IO_TIMEOUT;
    }

    /* Step 5 (LLCC >= v4.1 / v6 Sun): Acknowledge completion in bcast_or TRP_ACT_CLEAR_n (+0x08) */
    if (State->UseBcastAndComplete != 0U) {
        State->Hal.Write32(
            State->Hal.HalCtx, QCSC_BANK_BCAST_OR, regBase + QCSC_REG_ACT_CLEAR_REL, QCSC_ACT_CLEAR_BIT);
    }

    if (Activate) {
        State->HwActivateCount++;
    } else {
        State->HwDeactivateCount++;
    }
    return STATUS_SUCCESS;
}

QCSC_INLINE NTSTATUS QcSysCacheCoreGetSliceInfoLocked(
    QCSC_CORE_STATE      *State,
    PSYSCACHE_SLICE_INFO  SliceInfo
)
{
    int idx;
    if (State == NULL || SliceInfo == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    State->GetSliceInfoCount++;
    idx = QcSysCacheFindSliceIndex(SliceInfo->ClientId);
    if (idx < 0) {
        State->GetSliceNotFoundCount++;
        return STATUS_NOT_FOUND;
    }

    SliceInfo->MaxCapacity = g_Sm8750Slices[idx].MaxCapacityKb;
    SliceInfo->Scid        = g_Sm8750Slices[idx].Scid;
    return STATUS_SUCCESS;
}

QCSC_INLINE NTSTATUS QcSysCacheCoreActivateSliceLocked(
    QCSC_CORE_STATE *State,
    UINT32           ClientId
)
{
    int idx;
    UINT32 scid;
    NTSTATUS status;

    if (State == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    State->ActivateCalls++;
    idx = QcSysCacheFindSliceIndex(ClientId);
    if (idx < 0) {
        State->GetSliceNotFoundCount++;
        return STATUS_NOT_FOUND;
    }

    if (State->SliceRefCounts[idx] == 0xFFFFFFFFU) {
        return STATUS_INTEGER_OVERFLOW;
    }

    if (State->SliceRefCounts[idx] > 0U) {
        State->SliceRefCounts[idx]++;
        return STATUS_SUCCESS;
    }

    /* 0 -> 1 transition */
    scid = g_Sm8750Slices[idx].Scid;
    status = QcSysCacheHwToggleSliceLocked(State, scid, TRUE);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    State->SliceRefCounts[idx] = 1U;
    State->ActiveSliceMask |= (1ULL << scid);
    return STATUS_SUCCESS;
}

QCSC_INLINE NTSTATUS QcSysCacheCoreDeactivateSliceLocked(
    QCSC_CORE_STATE *State,
    UINT32           ClientId
)
{
    int idx;
    UINT32 scid;
    NTSTATUS status;

    if (State == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    State->DeactivateCalls++;
    idx = QcSysCacheFindSliceIndex(ClientId);
    if (idx < 0) {
        State->GetSliceNotFoundCount++;
        return STATUS_NOT_FOUND;
    }

    if (State->SliceRefCounts[idx] == 0U) {
        State->UnderflowIgnoredCount++;
        return STATUS_SUCCESS;
    }

    if (State->SliceRefCounts[idx] > 1U) {
        State->SliceRefCounts[idx]--;
        return STATUS_SUCCESS;
    }

    /* 1 -> 0 transition */
    scid = g_Sm8750Slices[idx].Scid;
    status = QcSysCacheHwToggleSliceLocked(State, scid, FALSE);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    State->SliceRefCounts[idx] = 0U;
    State->ActiveSliceMask &= ~(1ULL << scid);
    return STATUS_SUCCESS;
}

QCSC_INLINE void QcSysCacheCoreFillStatsLocked(
    const QCSC_CORE_STATE *State,
    QCSYSCACHE8750_STATS  *Out
)
{
    UINT32 i;
    if (State == NULL || Out == NULL) {
        return;
    }
    Out->Version               = QCSYSCACHE8750_STATS_VERSION;
    Out->StructSize            = (UINT32)sizeof(QCSYSCACHE8750_STATS);
    Out->EnableHwActivation    = State->EnableHwActivation;
    Out->MmioMappedMask        = State->MmioMappedMask;
    Out->ActCtrlBaseOff        = State->ActCtrlBaseOff;
    Out->ActCtrlStride         = State->ActCtrlStride;
    Out->PollTimeoutUs         = State->PollTimeoutUs;
    Out->UseBcastAndComplete   = State->UseBcastAndComplete;
    Out->SliceCount            = QCSC_SLICE_COUNT;
    Out->InterfaceRefCount     = State->InterfaceRefCount;
    Out->ActiveSliceMask       = State->ActiveSliceMask;
    Out->GetSliceInfoCount     = State->GetSliceInfoCount;
    Out->GetSliceNotFoundCount = State->GetSliceNotFoundCount;
    Out->ActivateCalls         = State->ActivateCalls;
    Out->DeactivateCalls       = State->DeactivateCalls;
    Out->HwActivateCount       = State->HwActivateCount;
    Out->HwDeactivateCount     = State->HwDeactivateCount;
    Out->TimeoutCount          = State->TimeoutCount;
    Out->UnderflowIgnoredCount = State->UnderflowIgnoredCount;
    for (i = 0U; i < QCSC_SLICE_COUNT; i++) {
        Out->Slices[i].ClientId      = g_Sm8750Slices[i].ClientId;
        Out->Slices[i].Scid          = g_Sm8750Slices[i].Scid;
        Out->Slices[i].MaxCapacityKb = g_Sm8750Slices[i].MaxCapacityKb;
        Out->Slices[i].RefCount      = State->SliceRefCounts[i];
    }
}
