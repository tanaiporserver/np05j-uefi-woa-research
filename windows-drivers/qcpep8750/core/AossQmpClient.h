/*
 * AossQmpClient.h — SM8750P Real Hardware AOSS QMP (0x0C300000) + IPCC Doorbell (0x0040600C) Client
 * Matches Linux qcom_aoss.c + qcom-ipcc.c protocol.
 * Default boot setting: EnableAossQmp = 0 (Phase 0 RO descriptor snapshot active; writes suppressed).
 */
#ifndef NP05J_AOSS_QMP_CLIENT_H
#define NP05J_AOSS_QMP_CLIENT_H

#include "Np05jPepTypes.h"
#include "Np05jXpuGuard.h"

#ifdef __cplusplus
extern "C" {
#endif

/* QMP protocol constants (qcom_aoss.c) */
#define NP05J_QMP_MAX_PAYLOAD               100U        /* 0x64 = 25 x 32-bit words */
#define NP05J_QMP_MSG_LEN                   0x64U
#define NP05J_QMP_MAGIC                     0x4D41494CU /* "MAIL" */
#define NP05J_QMP_VERSION                   1U
#define NP05J_QMP_STATE_UP                  0x0000FFFFU
#define NP05J_QMP_STATE_DOWN                0xFFFF0000U
#define NP05J_QMP_MIN_MBOX_OFFSET           0x40U

/* QMP shared descriptor offsets within 0x0C300000 (0x400 B) */
#define QMP_DESC_MAGIC_OFF                  0x00U
#define QMP_DESC_VERSION_OFF                0x04U
#define QMP_DESC_FEATURES_OFF               0x08U
#define QMP_DESC_UCORE_LINK_STATE_OFF       0x0CU
#define QMP_DESC_UCORE_LINK_STATE_ACK_OFF   0x10U
#define QMP_DESC_UCORE_CH_STATE_OFF         0x14U
#define QMP_DESC_UCORE_CH_STATE_ACK_OFF     0x18U
#define QMP_DESC_UCORE_MBOX_SIZE_OFF        0x1CU
#define QMP_DESC_UCORE_MBOX_OFFSET_OFF      0x20U
#define QMP_DESC_MCORE_LINK_STATE_OFF       0x24U
#define QMP_DESC_MCORE_LINK_STATE_ACK_OFF   0x28U
#define QMP_DESC_MCORE_CH_STATE_OFF         0x2CU
#define QMP_DESC_MCORE_CH_STATE_ACK_OFF     0x30U
#define QMP_DESC_MCORE_MBOX_SIZE_OFF        0x34U
#define QMP_DESC_MCORE_MBOX_OFFSET_OFF      0x38U

typedef struct _NP05J_AOSS_QMP_SNAPSHOT {
    uint32_t Magic;
    uint32_t Version;
    uint32_t Features;
    uint32_t UcoreLinkState;
    uint32_t UcoreLinkAck;
    uint32_t UcoreChState;
    uint32_t UcoreChAck;
    uint32_t UcoreMboxSize;
    uint32_t UcoreMboxOffset;
    uint32_t McoreLinkState;
    uint32_t McoreLinkAck;
    uint32_t McoreChState;
    uint32_t McoreChAck;
    uint32_t McoreMboxSize;
    uint32_t McoreMboxOffset;
    uint32_t McoreMboxLenWord;
    bool     HeaderValid;
    bool     ChannelAlreadyUp;
} NP05J_AOSS_QMP_SNAPSHOT;

typedef struct _NP05J_AOSS_QMP_CLIENT {
    NP05J_HAL_OPS           Hal;
    bool                    Enabled;
    bool                    ChannelOpen;
    bool                    ReusedExistingChannel;
    uint32_t                McoreMboxOffset;
    uint32_t                McoreMboxSize;
    uint32_t                TxCount;
    uint32_t                SuppressedCount;
    uint32_t                TimeoutCount;
    uint32_t                OpenErrorCount;
    uint32_t                DoorbellKickCount;
    uint32_t                LastLen;
    char                    LastMsg[NP05J_QMP_MAX_PAYLOAD];
    NP05J_AOSS_QMP_SNAPSHOT LastSnapshot;
} NP05J_AOSS_QMP_CLIENT;

int NpAossQmpReadSnapshot(
    NP05J_AOSS_QMP_CLIENT   *Client,
    NP05J_AOSS_QMP_SNAPSHOT *OutSnap);

int NpAossQmpOpen(
    NP05J_AOSS_QMP_CLIENT *Client);

int NpAossQmpInit(
    NP05J_AOSS_QMP_CLIENT *Client,
    const NP05J_HAL_OPS   *Hal,
    bool                   Enabled);

int NpAossQmpSendRaw(
    NP05J_AOSS_QMP_CLIENT *Client,
    const char            *RawMsg);

int NpAossQmpSendKeyVal(
    NP05J_AOSS_QMP_CLIENT *Client,
    const char            *ClassName,
    const char            *Resource,
    const char            *Key,
    uint32_t               Value);

#ifdef __cplusplus
}
#endif

#endif /* NP05J_AOSS_QMP_CLIENT_H */
