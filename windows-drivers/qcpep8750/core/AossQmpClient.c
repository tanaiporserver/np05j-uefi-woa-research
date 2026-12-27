/*
 * AossQmpClient.c — SM8750P Real Hardware AOSS QMP + IPCC Doorbell Client
 * Implements qcom_aoss.c protocol:
 *   - Phase 0 RO descriptor snapshot @ 0x0C300000 (+0x00..+0x3B) even when EnableAossQmp=0
 *   - Fail-closed MAGIC ("MAIL"), VERSION (1), and McoreMboxOffset/Size bounds check
 *   - Reuse-if-already-UP check + 3-step link/channel open handshake
 *   - Aligned 25x32-bit payload write to mboxOff+4 FIRST, length 0x64 to mboxOff SECOND,
 *     read-back barrier, IPCC APSS->AOP doorbell (0x0040600C <- 0x0), and poll clear.
 */
#include "AossQmpClient.h"

#define QMP_OPEN_POLL_US        100U
#define QMP_OPEN_MAX_POLLS      1000U /* 100 ms per handshake step */
#define QMP_TX_PRE_POLL_US      50U
#define QMP_TX_PRE_MAX_POLLS    100U  /* 5 ms wait for prior slot clear */
#define QMP_TX_ACK_POLL_US      50U
#define QMP_TX_ACK_MAX_POLLS    1000U /* 50 ms wait for AOP consumption */

static void AppendStr(char *Buf, uint32_t Cap, uint32_t *Pos, const char *Str) {
    if (Str == NULL) {
        return;
    }
    while (*Str != '\0' && (*Pos + 1U) < Cap) {
        Buf[*Pos] = *Str++;
        (*Pos)++;
    }
}

static void AppendU32(char *Buf, uint32_t Cap, uint32_t *Pos, uint32_t Val) {
    char tmp[12];
    uint32_t n = 0U;
    if (Val == 0U) {
        if (*Pos + 1U < Cap) {
            Buf[*Pos] = '0';
            (*Pos)++;
        }
        return;
    }
    while (Val > 0U && n < sizeof(tmp)) {
        tmp[n++] = (char)('0' + (Val % 10U));
        Val /= 10U;
    }
    while (n > 0U && (*Pos + 1U) < Cap) {
        Buf[*Pos] = tmp[--n];
        (*Pos)++;
    }
}

static inline uint32_t QmpRead32(const NP05J_AOSS_QMP_CLIENT *Client, uint32_t Offset) {
    return Client->Hal.Read32(Client->Hal.Ctx, NP05J_AOP_MSGRAM_QMP_PHYS, Offset);
}

static inline void QmpWrite32(const NP05J_AOSS_QMP_CLIENT *Client, uint32_t Offset, uint32_t Value) {
    Client->Hal.Write32(Client->Hal.Ctx, NP05J_AOP_MSGRAM_QMP_PHYS, Offset, Value);
}

static inline void QmpDelayUs(const NP05J_AOSS_QMP_CLIENT *Client, uint32_t Us) {
    if (Client->Hal.Udelay != NULL) {
        Client->Hal.Udelay(Client->Hal.Ctx, Us);
    }
}

static void QmpKickIpcc(NP05J_AOSS_QMP_CLIENT *Client) {
    uint32_t val = ((NP05J_IPCC_CLIENT_AOP & 0xFFFFU) << 16) | (NP05J_IPCC_SIGNAL_AOP_QMP & 0xFFFFU);
    Client->Hal.Write32(Client->Hal.Ctx, NP05J_IPCC_MPROC_PHYS, NP05J_IPCC_REG_SEND_ID_OFF, val);
    Client->DoorbellKickCount++;
}

static bool QmpValidateBounds(uint32_t MboxOff, uint32_t MboxSize) {
    if (MboxOff < NP05J_QMP_MIN_MBOX_OFFSET) {
        return false;
    }
    if ((MboxOff & 3U) != 0U) {
        return false;
    }
    if (MboxSize < NP05J_QMP_MSG_LEN) {
        return false;
    }
    if (MboxOff > NP05J_AOP_MSGRAM_QMP_SIZE ||
        (NP05J_AOP_MSGRAM_QMP_SIZE - MboxOff) < (4U + NP05J_QMP_MSG_LEN)) {
        return false;
    }
    return true;
}

static bool QmpPollRegEq(
    const NP05J_AOSS_QMP_CLIENT *Client,
    uint32_t                     Offset,
    uint32_t                     Expected,
    uint32_t                     StepUs,
    uint32_t                     MaxPolls) {
    for (uint32_t i = 0U; i <= MaxPolls; i++) {
        if (QmpRead32(Client, Offset) == Expected) {
            return true;
        }
        if (i < MaxPolls) {
            QmpDelayUs(Client, StepUs);
        }
    }
    return false;
}

int NpAossQmpReadSnapshot(
    NP05J_AOSS_QMP_CLIENT   *Client,
    NP05J_AOSS_QMP_SNAPSHOT *OutSnap) {
    NP05J_AOSS_QMP_SNAPSHOT snap;

    if (Client == NULL || Client->Hal.Read32 == NULL) {
        return NP_ERR_INVAL;
    }
    if (!NpXpuCheckMmioRange(NP05J_AOP_MSGRAM_QMP_PHYS, NP05J_AOP_MSGRAM_QMP_SIZE, false)) {
        return NP_ERR_GUARD;
    }

    NpPepZeroMem(&snap, sizeof(snap));
    snap.Magic           = QmpRead32(Client, QMP_DESC_MAGIC_OFF);
    snap.Version         = QmpRead32(Client, QMP_DESC_VERSION_OFF);
    snap.Features        = QmpRead32(Client, QMP_DESC_FEATURES_OFF);
    snap.UcoreLinkState  = QmpRead32(Client, QMP_DESC_UCORE_LINK_STATE_OFF);
    snap.UcoreLinkAck    = QmpRead32(Client, QMP_DESC_UCORE_LINK_STATE_ACK_OFF);
    snap.UcoreChState    = QmpRead32(Client, QMP_DESC_UCORE_CH_STATE_OFF);
    snap.UcoreChAck      = QmpRead32(Client, QMP_DESC_UCORE_CH_STATE_ACK_OFF);
    snap.UcoreMboxSize   = QmpRead32(Client, QMP_DESC_UCORE_MBOX_SIZE_OFF);
    snap.UcoreMboxOffset = QmpRead32(Client, QMP_DESC_UCORE_MBOX_OFFSET_OFF);
    snap.McoreLinkState  = QmpRead32(Client, QMP_DESC_MCORE_LINK_STATE_OFF);
    snap.McoreLinkAck    = QmpRead32(Client, QMP_DESC_MCORE_LINK_STATE_ACK_OFF);
    snap.McoreChState    = QmpRead32(Client, QMP_DESC_MCORE_CH_STATE_OFF);
    snap.McoreChAck      = QmpRead32(Client, QMP_DESC_MCORE_CH_STATE_ACK_OFF);
    snap.McoreMboxSize   = QmpRead32(Client, QMP_DESC_MCORE_MBOX_SIZE_OFF);
    snap.McoreMboxOffset = QmpRead32(Client, QMP_DESC_MCORE_MBOX_OFFSET_OFF);

    snap.HeaderValid =
        (snap.Magic == NP05J_QMP_MAGIC) &&
        (snap.Version == NP05J_QMP_VERSION) &&
        QmpValidateBounds(snap.McoreMboxOffset, snap.McoreMboxSize);

    if (snap.HeaderValid) {
        snap.McoreMboxLenWord = QmpRead32(Client, snap.McoreMboxOffset);
        snap.ChannelAlreadyUp =
            (snap.McoreLinkAck == NP05J_QMP_STATE_UP) &&
            (snap.UcoreChState == NP05J_QMP_STATE_UP) &&
            (snap.McoreChAck == NP05J_QMP_STATE_UP);
    }

    Client->LastSnapshot = snap;
    if (OutSnap != NULL) {
        *OutSnap = snap;
    }
    return NP_OK;
}

int NpAossQmpOpen(NP05J_AOSS_QMP_CLIENT *Client) {
    NP05J_AOSS_QMP_SNAPSHOT snap;
    int rc;

    if (Client == NULL || Client->Hal.Read32 == NULL || Client->Hal.Write32 == NULL) {
        return NP_ERR_INVAL;
    }
    if (!Client->Enabled) {
        Client->ChannelOpen = false;
        return NP_OK;
    }
    if (!NpXpuCheckMmioRange(NP05J_AOP_MSGRAM_QMP_PHYS, NP05J_AOP_MSGRAM_QMP_SIZE, true) ||
        !NpXpuCheckMmioRange(NP05J_IPCC_MPROC_PHYS, NP05J_IPCC_MPROC_SIZE, true)) {
        Client->ChannelOpen = false;
        Client->OpenErrorCount++;
        return NP_ERR_GUARD;
    }

    rc = NpAossQmpReadSnapshot(Client, &snap);
    if (rc != NP_OK || !snap.HeaderValid) {
        Client->ChannelOpen = false;
        Client->OpenErrorCount++;
        return NP_ERR_GUARD;
    }

    Client->McoreMboxOffset = snap.McoreMboxOffset;
    Client->McoreMboxSize   = snap.McoreMboxSize;

    /* Reuse already-open UEFI/AOP QMP channel without tearing it down */
    if (snap.ChannelAlreadyUp) {
        Client->ChannelOpen = true;
        Client->ReusedExistingChannel = true;
        return NP_OK;
    }

    /* Step A (Link UP): ack ucore link, set mcore link UP, kick IPCC, poll mcore link ack */
    QmpWrite32(Client, QMP_DESC_UCORE_LINK_STATE_ACK_OFF, snap.UcoreLinkState);
    QmpWrite32(Client, QMP_DESC_MCORE_LINK_STATE_OFF, NP05J_QMP_STATE_UP);
    (void)QmpRead32(Client, QMP_DESC_MCORE_LINK_STATE_OFF);
    QmpKickIpcc(Client);
    if (!QmpPollRegEq(Client, QMP_DESC_MCORE_LINK_STATE_ACK_OFF, NP05J_QMP_STATE_UP,
                      QMP_OPEN_POLL_US, QMP_OPEN_MAX_POLLS)) {
        Client->ChannelOpen = false;
        Client->OpenErrorCount++;
        return NP_ERR_TIMEOUT;
    }

    /* Step B (Channel Open): set mcore channel UP, kick IPCC, poll ucore channel UP */
    QmpWrite32(Client, QMP_DESC_MCORE_CH_STATE_OFF, NP05J_QMP_STATE_UP);
    (void)QmpRead32(Client, QMP_DESC_MCORE_CH_STATE_OFF);
    QmpKickIpcc(Client);
    if (!QmpPollRegEq(Client, QMP_DESC_UCORE_CH_STATE_OFF, NP05J_QMP_STATE_UP,
                      QMP_OPEN_POLL_US, QMP_OPEN_MAX_POLLS)) {
        Client->ChannelOpen = false;
        Client->OpenErrorCount++;
        return NP_ERR_TIMEOUT;
    }

    /* Step C (Channel Ack): ack ucore channel UP, kick IPCC, poll mcore channel ack */
    QmpWrite32(Client, QMP_DESC_UCORE_CH_STATE_ACK_OFF, NP05J_QMP_STATE_UP);
    (void)QmpRead32(Client, QMP_DESC_UCORE_CH_STATE_ACK_OFF);
    QmpKickIpcc(Client);
    if (!QmpPollRegEq(Client, QMP_DESC_MCORE_CH_STATE_ACK_OFF, NP05J_QMP_STATE_UP,
                      QMP_OPEN_POLL_US, QMP_OPEN_MAX_POLLS)) {
        Client->ChannelOpen = false;
        Client->OpenErrorCount++;
        return NP_ERR_TIMEOUT;
    }

    Client->ChannelOpen = true;
    Client->ReusedExistingChannel = false;
    (void)NpAossQmpReadSnapshot(Client, NULL);
    return NP_OK;
}

int NpAossQmpInit(
    NP05J_AOSS_QMP_CLIENT *Client,
    const NP05J_HAL_OPS   *Hal,
    bool                   Enabled) {
    if (Client == NULL || Hal == NULL || Hal->Read32 == NULL) {
        return NP_ERR_INVAL;
    }
    if (Enabled && Hal->Write32 == NULL) {
        return NP_ERR_INVAL;
    }
    if (!NpXpuCheckMmioRange(NP05J_AOP_MSGRAM_QMP_PHYS, NP05J_AOP_MSGRAM_QMP_SIZE, Enabled)) {
        return NP_ERR_GUARD;
    }
    if (Enabled && !NpXpuCheckMmioRange(NP05J_IPCC_MPROC_PHYS, NP05J_IPCC_MPROC_SIZE, true)) {
        return NP_ERR_GUARD;
    }

    NpPepZeroMem(Client, sizeof(*Client));
    Client->Hal = *Hal;
    Client->Enabled = Enabled;

    /* Phase 0: always take RO descriptor snapshot even when EnableAossQmp == 0 */
    (void)NpAossQmpReadSnapshot(Client, NULL);
    if (Client->LastSnapshot.HeaderValid) {
        Client->McoreMboxOffset = Client->LastSnapshot.McoreMboxOffset;
        Client->McoreMboxSize   = Client->LastSnapshot.McoreMboxSize;
    }

    if (Enabled) {
        return NpAossQmpOpen(Client);
    }
    return NP_OK;
}

static int QmpTransmitBuffer(
    NP05J_AOSS_QMP_CLIENT *Client,
    const char             Msg[NP05J_QMP_MAX_PAYLOAD],
    uint32_t               Len) {
    uint32_t mboxOff;

    NpPepCopyMem(Client->LastMsg, Msg, NP05J_QMP_MAX_PAYLOAD);
    Client->LastLen = Len;

    if (!Client->Enabled || !Client->ChannelOpen) {
        Client->SuppressedCount++;
        return NP_OK;
    }
    if (Client->Hal.Read32 == NULL || Client->Hal.Write32 == NULL) {
        return NP_ERR_INVAL;
    }
    if (!NpXpuCheckMmioRange(NP05J_AOP_MSGRAM_QMP_PHYS, NP05J_AOP_MSGRAM_QMP_SIZE, true) ||
        !NpXpuCheckMmioRange(NP05J_IPCC_MPROC_PHYS, NP05J_IPCC_MPROC_SIZE, true)) {
        return NP_ERR_GUARD;
    }

    mboxOff = Client->McoreMboxOffset;
    if (!QmpValidateBounds(mboxOff, Client->McoreMboxSize)) {
        Client->ChannelOpen = false;
        return NP_ERR_GUARD;
    }

    /* Wait for any previous message length word to clear to 0 (up to 5 ms) */
    if (!QmpPollRegEq(Client, mboxOff, 0U, QMP_TX_PRE_POLL_US, QMP_TX_PRE_MAX_POLLS)) {
        Client->TimeoutCount++;
        return NP_ERR_BUSY;
    }

    /* 1. Write 25 aligned 32-bit zero-padded payload words to mboxOff + 4 FIRST */
    for (uint32_t i = 0U; i < (NP05J_QMP_MSG_LEN / 4U); i++) {
        uint32_t off = i * 4U;
        uint32_t w = ((uint32_t)(uint8_t)Msg[off]) |
                     ((uint32_t)(uint8_t)Msg[off + 1U] << 8) |
                     ((uint32_t)(uint8_t)Msg[off + 2U] << 16) |
                     ((uint32_t)(uint8_t)Msg[off + 3U] << 24);
        QmpWrite32(Client, mboxOff + 4U + off, w);
    }

    /* 2. Write fixed QMP message length (0x64) to mboxOff SECOND */
    QmpWrite32(Client, mboxOff, NP05J_QMP_MSG_LEN);

    /* 3. Memory barrier read-back before ringing doorbell */
    (void)QmpRead32(Client, mboxOff);

    /* 4. Kick SM8750P IPCC APSS->AOP doorbell (0x0040600C <- 0x0) */
    QmpKickIpcc(Client);

    /* 5. Poll AOP consumption (length word returns to 0, up to 50 ms) */
    if (QmpPollRegEq(Client, mboxOff, 0U, QMP_TX_ACK_POLL_US, QMP_TX_ACK_MAX_POLLS)) {
        Client->TxCount++;
        return NP_OK;
    }

    /* Timeout: clear stale message length word per qcom_aoss.c L270 */
    QmpWrite32(Client, mboxOff, 0U);
    (void)QmpRead32(Client, mboxOff);
    Client->TimeoutCount++;
    return NP_ERR_TIMEOUT;
}

int NpAossQmpSendRaw(
    NP05J_AOSS_QMP_CLIENT *Client,
    const char            *RawMsg) {
    char msg[NP05J_QMP_MAX_PAYLOAD];
    uint32_t pos = 0U;

    if (Client == NULL || RawMsg == NULL || RawMsg[0] == '\0') {
        return NP_ERR_INVAL;
    }

    NpPepZeroMem(msg, sizeof(msg));
    AppendStr(msg, sizeof(msg), &pos, RawMsg);
    msg[pos] = '\0';
    return QmpTransmitBuffer(Client, msg, pos);
}

int NpAossQmpSendKeyVal(
    NP05J_AOSS_QMP_CLIENT *Client,
    const char            *ClassName,
    const char            *Resource,
    const char            *Key,
    uint32_t               Value) {
    char msg[NP05J_QMP_MAX_PAYLOAD];
    uint32_t pos = 0U;

    if (Client == NULL || ClassName == NULL || Resource == NULL || Key == NULL) {
        return NP_ERR_INVAL;
    }

    NpPepZeroMem(msg, sizeof(msg));
    AppendStr(msg, sizeof(msg), &pos, "{\"class\":\"");
    AppendStr(msg, sizeof(msg), &pos, ClassName);
    AppendStr(msg, sizeof(msg), &pos, "\",\"res\":\"");
    AppendStr(msg, sizeof(msg), &pos, Resource);
    AppendStr(msg, sizeof(msg), &pos, "\",\"");
    AppendStr(msg, sizeof(msg), &pos, Key);
    AppendStr(msg, sizeof(msg), &pos, "\":");
    AppendU32(msg, sizeof(msg), &pos, Value);
    AppendStr(msg, sizeof(msg), &pos, "}");
    msg[pos] = '\0';

    return QmpTransmitBuffer(Client, msg, pos);
}
