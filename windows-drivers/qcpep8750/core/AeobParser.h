/*
 * AeobParser.h — AeobParser v2: Qualcomm 'AeoB' Recursive TLV Resource Graph Parser
 *                + Legacy "AEOB" Flat Record & ASCII Constraint Table Compatibility
 *
 * Target: nubia REDMAGIC Astra (NP05J / Qualcomm SM8750P "sunp", EL1 under Gunyah EL2)
 * Zero heap allocation, bounded recursion depth <= 8, strict bounds validation.
 */
#ifndef NP05J_AEOB_PARSER_H
#define NP05J_AEOB_PARSER_H

#include "Np05jPepTypes.h"

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * Legacy Flat "AEOB" / ASCII Constraint Table API (100% Backward Compatible)
 * ========================================================================= */

#define NP05J_MAX_AEOB_RULES 16U

typedef struct _NP05J_AEOB_RULE {
    char     SubsysName[16];
    uint32_t MinDStateForSs1;
    uint32_t RailFloorMv;
    uint32_t Flags;
} NP05J_AEOB_RULE;

typedef struct _NP05J_AEOB_TABLE {
    bool            Valid;
    uint32_t        RuleCount;
    NP05J_AEOB_RULE Rules[NP05J_MAX_AEOB_RULES];
} NP05J_AEOB_TABLE;

/* Parses compact binary "AEOB" (0x424F4541), real Qualcomm 'AeoB' (0x426F6541)
 * device summary, or ASCII fallback ("GPU0=4,0;...") without dynamic allocation. */
int NpAeobParseBuffer(NP05J_AEOB_TABLE *Table, const void *Buf, uint32_t Len);
int NpAeobFindRule(const NP05J_AEOB_TABLE *Table, const char *SubsysName, NP05J_AEOB_RULE *OutRule);

/* =========================================================================
 * AeobParser v2: Real Qualcomm 'AeoB' (0x426F6541 LE) Recursive TLV Graph
 *   Header (12 B): <4s "AeoB", u32 total_sz, u32 root_cnt>
 *   TLV    ( 4 B): <u16 type, u16 len>
 *     0x0000 = UINT64 LE (len == 8)
 *     0x0001 = NUL-terminated ASCII string (len >= 1, payload[len-1] == '\0')
 *     0x0003 = Nested PKG (len == sum of child TLV sizes)
 *   Schema: DEVICE -> COMPONENT (0..N) -> FSTATE (0..M) -> CLOCK / FOOTSWITCH
 * ========================================================================= */

#define NP05J_AEOB_V2_MAGIC          0x426F6541U /* "AeoB" LE */
#define NP05J_AEOB_LEGACY_MAGIC      0x424F4541U /* "AEOB" LE */
#define NP05J_AEOB_V2_HEADER_SIZE    12U

#define NP05J_AEOB_TLV_INT           0x0000U
#define NP05J_AEOB_TLV_STR           0x0001U
#define NP05J_AEOB_TLV_PKG           0x0003U

#define NP05J_AEOB_MAX_DEPTH         8U
#define NP05J_AEOB_MAX_ROOTS         64U
#define NP05J_AEOB_MAX_DEVICES       8U
#define NP05J_AEOB_MAX_COMPONENTS    4U
#define NP05J_AEOB_MAX_FSTATES       4U
#define NP05J_AEOB_MAX_ACTIONS       8U
#define NP05J_AEOB_DEV_PATH_CAP      32U
#define NP05J_AEOB_NAME_CAP          48U
#define NP05J_AEOB_MAX_VCLK_SLOTS    16U

#define NP05J_AEOB_ACTION_VOTE_ON    1U
#define NP05J_AEOB_ACTION_VOTE_OFF   2U

typedef enum _NP05J_AEOB_RES_KIND {
    NP05J_AEOB_RES_UNKNOWN    = 0,
    NP05J_AEOB_RES_CLOCK      = 1,
    NP05J_AEOB_RES_FOOTSWITCH = 2
} NP05J_AEOB_RES_KIND;

typedef struct _NP05J_AEOB_ACTION {
    NP05J_AEOB_RES_KIND Kind;
    uint32_t            Action; /* 1=VOTE_ON, 2=VOTE_OFF */
    char                Name[NP05J_AEOB_NAME_CAP];
} NP05J_AEOB_ACTION;

typedef struct _NP05J_AEOB_FSTATE {
    uint32_t          FStateIndex;
    uint32_t          ActionCount;
    NP05J_AEOB_ACTION Actions[NP05J_AEOB_MAX_ACTIONS];
} NP05J_AEOB_FSTATE;

typedef struct _NP05J_AEOB_COMPONENT {
    uint32_t          ComponentIndex;
    uint32_t          FStateCount;
    NP05J_AEOB_FSTATE FStates[NP05J_AEOB_MAX_FSTATES];
} NP05J_AEOB_COMPONENT;

typedef struct _NP05J_AEOB_DEVICE {
    char                 DevicePath[NP05J_AEOB_DEV_PATH_CAP];
    uint32_t             ComponentCount;
    NP05J_AEOB_COMPONENT Components[NP05J_AEOB_MAX_COMPONENTS];
} NP05J_AEOB_DEVICE;

typedef struct _NP05J_AEOB_GRAPH {
    bool              Valid;
    uint32_t          TotalBytes;
    uint32_t          RootCount;
    uint32_t          DeviceCount;
    NP05J_AEOB_DEVICE Devices[NP05J_AEOB_MAX_DEVICES];
} NP05J_AEOB_GRAPH;

/* Virtual refcount-tracked vote table (0 unverified MMIO writes — 100% XPU-safe) */
typedef struct _NP05J_AEOB_VCLK_ENTRY {
    NP05J_AEOB_RES_KIND Kind;
    uint32_t            RefCount;
    uint32_t            VoteOnCount;
    uint32_t            VoteOffCount;
    char                Name[NP05J_AEOB_NAME_CAP];
} NP05J_AEOB_VCLK_ENTRY;

typedef struct _NP05J_AEOB_VCLK_TABLE {
    uint32_t              Count;
    uint32_t              TotalOnVotes;
    uint32_t              TotalOffVotes;
    uint32_t              OverflowDrops;
    NP05J_AEOB_VCLK_ENTRY Entries[NP05J_AEOB_MAX_VCLK_SLOTS];
} NP05J_AEOB_VCLK_TABLE;

/* Parse real Qualcomm 'AeoB' TLV blob into fixed zero-alloc graph */
int NpAeobParseGraph(NP05J_AEOB_GRAPH *Graph, const void *Buf, uint32_t Len);

/* Lookup helpers (case-insensitive ACPI path / suffix match) */
const NP05J_AEOB_DEVICE *NpAeobFindDevice(const NP05J_AEOB_GRAPH *Graph, const char *DevicePath);
const NP05J_AEOB_COMPONENT *NpAeobFindComponent(
    const NP05J_AEOB_DEVICE *Device,
    uint32_t                 ComponentIndex);
const NP05J_AEOB_FSTATE *NpAeobFindFState(
    const NP05J_AEOB_GRAPH *Graph,
    const char             *DevicePath,
    uint32_t                ComponentIndex,
    uint32_t                FStateIndex);

/* Embedded native SM8750P SMMC.bin fallback (byte-exact mirror of out/qcsmmu8750_design/SMMC.bin) */
void NpAeobGetDefaultSm8750Smmc(const uint8_t **OutBuf, uint32_t *OutLen);

/* Virtual refcount-tracked clock/resource vote engine */
void NpAeobVclkInit(NP05J_AEOB_VCLK_TABLE *Tbl);
int NpAeobVclkVote(
    NP05J_AEOB_VCLK_TABLE *Tbl,
    NP05J_AEOB_RES_KIND    Kind,
    const char            *Name,
    uint32_t               Action,
    uint32_t              *OutNewRef);
const NP05J_AEOB_VCLK_ENTRY *NpAeobVclkFind(const NP05J_AEOB_VCLK_TABLE *Tbl, const char *Name);

#ifdef __cplusplus
}
#endif

#endif /* NP05J_AEOB_PARSER_H */
