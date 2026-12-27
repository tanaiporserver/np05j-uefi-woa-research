/*
 * Np05jRailArbiterTypes.h — Real NP05J SM8750 Rail Graph & Arbiter Types
 */
#ifndef NP05J_RAIL_ARBITER_TYPES_H
#define NP05J_RAIL_ARBITER_TYPES_H

#include "Np05jPepTypes.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum _NP05J_RAIL_ID {
    NP05J_RAIL_MX_LVL = 0,
    NP05J_RAIL_CX_LVL,
    NP05J_RAIL_GFX_LVL,
    NP05J_RAIL_GPU_CX_GDSC,
    NP05J_RAIL_LDOM7_FAN,
    NP05J_RAIL_LDOB1_HALL,
    NP05J_RAIL_LDOB4_TOUCH_VIO,
    NP05J_RAIL_LDOB14_TOUCH_AVDD,
    NP05J_RAIL_LDOB5_USBC_PHY,
    NP05J_RAIL_LDOB15_USBC_WCD,
    NP05J_RAIL_LDOM3_I2C8,
    /* dtbo_35_id0x0.dts:3976-3981 verified Camera-only PM8010M LDOs (zero non-camera consumers) */
    NP05J_RAIL_LDOM1_CAM,
    NP05J_RAIL_LDOM2_CAM,
    NP05J_RAIL_LDOM4_CAM,
    NP05J_RAIL_LDOM5_CAM,
    NP05J_RAIL_LDOM6_CAM,
    NP05J_RAIL_COUNT
} NP05J_RAIL_ID;

typedef enum _NP05J_RAIL_KIND {
    NP05J_RAIL_KIND_ARC = 0,
    NP05J_RAIL_KIND_VRM,
    NP05J_RAIL_KIND_GDSC
} NP05J_RAIL_KIND;

#define NP05J_RAIL_MAX_CLIENTS  16U
#define NP05J_RAIL_NO_PARENT    0xFFU

typedef struct _NP05J_RAIL_DESC {
    NP05J_RAIL_ID   Id;
    const char     *Name;
    NP05J_RAIL_KIND Kind;
    uint8_t         CmdDbSlvId;
    uint8_t         ParentRail;      /* NP05J_RAIL_NO_PARENT or parent ID */
    uint8_t         Flags;
    bool            AllowHardOff;    /* CRITICAL: ldob5 = false, ldob1 = false */
    uint32_t        DefaultMv;
    uint32_t        MinMv;
    uint32_t        MaxMv;
    uint32_t        DefaultMode;
    uint32_t        DefaultHeadroomMv;
    uint64_t        MmioBase;        /* For GDSC rails */
} NP05J_RAIL_DESC;

typedef struct _NP05J_RAIL_VOTE_SLOT {
    bool     InUse;
    uint32_t ClientTag;
    bool     Enable;
    uint32_t MinMv;
    uint32_t Mode;
    uint32_t HeadroomMv;
} NP05J_RAIL_VOTE_SLOT;

typedef struct _NP05J_RAIL_RUNTIME {
    uint32_t             CmdDbAddr;
    uint32_t             RefCount;
    uint32_t             AppliedEnable;
    uint32_t             AppliedMv;
    uint32_t             AppliedMode;
    uint32_t             AppliedHeadroomMv;
    uint32_t             ChangeCount;
    NP05J_RAIL_VOTE_SLOT Clients[NP05J_RAIL_MAX_CLIENTS];
} NP05J_RAIL_RUNTIME;

typedef struct _NP05J_SWEEP_REPORT {
    uint32_t DryRun;
    uint32_t RailsInspected;
    uint32_t CandidateOffCount;
    uint32_t ActualOffCount;
    uint32_t BlockedHardOffCount;
    uint32_t CandidateMask;
    uint32_t ActualOffMask;
} NP05J_SWEEP_REPORT;

#ifdef __cplusplus
}
#endif

#endif /* NP05J_RAIL_ARBITER_TYPES_H */
