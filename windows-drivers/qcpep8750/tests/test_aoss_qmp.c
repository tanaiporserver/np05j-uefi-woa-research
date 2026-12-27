/*
 * test_aoss_qmp.c — Host unit test for SM8750P AossQmpClient.c (v6.22.0.0)
 * Verifies Phase 0 RO snapshot, fail-closed header/bounds guard, channel reuse,
 * 3-step qcom_aoss.c link/channel handshake, 25x32b payload-before-length write
 * ordering, IPCC doorbell 0x0040600C <- 0x0, and timeout stale-length clear.
 */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "AossQmpClient.h"

typedef struct {
    uint32_t MsgRam[NP05J_AOP_MSGRAM_QMP_SIZE / 4U];
    uint32_t WriteCount;
    uint32_t IpccKickCount;
    uint32_t LastIpccVal;
    bool     AutoAckHandshake;
    bool     AutoConsumeTx;
    bool     SawLenWrite;
    uint32_t PayloadWritesBeforeLen;
    uint32_t MboxOff;
} MOCK_QMP_HW;

static uint32_t MockRead32(void *Ctx, uint64_t PhysAddr, uint32_t Offset) {
    MOCK_QMP_HW *hw = (MOCK_QMP_HW *)Ctx;
    if (PhysAddr == NP05J_AOP_MSGRAM_QMP_PHYS && Offset + 4U <= NP05J_AOP_MSGRAM_QMP_SIZE) {
        return hw->MsgRam[Offset / 4U];
    }
    return 0U;
}

static void MockWrite32(void *Ctx, uint64_t PhysAddr, uint32_t Offset, uint32_t Value) {
    MOCK_QMP_HW *hw = (MOCK_QMP_HW *)Ctx;
    hw->WriteCount++;
    if (PhysAddr == NP05J_AOP_MSGRAM_QMP_PHYS && Offset + 4U <= NP05J_AOP_MSGRAM_QMP_SIZE) {
        if (Offset == hw->MboxOff && Value == NP05J_QMP_MSG_LEN) {
            hw->SawLenWrite = true;
        } else if (Offset >= hw->MboxOff + 4U && Offset < hw->MboxOff + 4U + NP05J_QMP_MSG_LEN) {
            if (!hw->SawLenWrite) {
                hw->PayloadWritesBeforeLen++;
            }
        }
        hw->MsgRam[Offset / 4U] = Value;
        return;
    }
    if (PhysAddr == NP05J_IPCC_MPROC_PHYS && Offset == NP05J_IPCC_REG_SEND_ID_OFF) {
        hw->IpccKickCount++;
        hw->LastIpccVal = Value;
        if (hw->AutoAckHandshake) {
            if (hw->MsgRam[QMP_DESC_MCORE_LINK_STATE_OFF / 4U] == NP05J_QMP_STATE_UP &&
                hw->MsgRam[QMP_DESC_MCORE_LINK_STATE_ACK_OFF / 4U] != NP05J_QMP_STATE_UP) {
                hw->MsgRam[QMP_DESC_MCORE_LINK_STATE_ACK_OFF / 4U] = NP05J_QMP_STATE_UP;
            } else if (hw->MsgRam[QMP_DESC_MCORE_CH_STATE_OFF / 4U] == NP05J_QMP_STATE_UP &&
                       hw->MsgRam[QMP_DESC_UCORE_CH_STATE_OFF / 4U] != NP05J_QMP_STATE_UP) {
                hw->MsgRam[QMP_DESC_UCORE_CH_STATE_OFF / 4U] = NP05J_QMP_STATE_UP;
            } else if (hw->MsgRam[QMP_DESC_UCORE_CH_STATE_ACK_OFF / 4U] == NP05J_QMP_STATE_UP &&
                       hw->MsgRam[QMP_DESC_MCORE_CH_STATE_ACK_OFF / 4U] != NP05J_QMP_STATE_UP) {
                hw->MsgRam[QMP_DESC_MCORE_CH_STATE_ACK_OFF / 4U] = NP05J_QMP_STATE_UP;
            }
        }
        if (hw->AutoConsumeTx && hw->MsgRam[hw->MboxOff / 4U] == NP05J_QMP_MSG_LEN) {
            hw->MsgRam[hw->MboxOff / 4U] = 0U;
        }
    }
}

static void MockDelayUs(void *Ctx, uint32_t Us) {
    (void)Ctx;
    (void)Us;
}

static void SetupValidHeader(MOCK_QMP_HW *hw, uint32_t mboxOff, uint32_t mboxSize, bool alreadyUp) {
    memset(hw, 0, sizeof(*hw));
    hw->MboxOff = mboxOff;
    hw->MsgRam[QMP_DESC_MAGIC_OFF / 4U]             = NP05J_QMP_MAGIC;
    hw->MsgRam[QMP_DESC_VERSION_OFF / 4U]           = NP05J_QMP_VERSION;
    hw->MsgRam[QMP_DESC_UCORE_LINK_STATE_OFF / 4U]  = NP05J_QMP_STATE_UP;
    hw->MsgRam[QMP_DESC_MCORE_MBOX_SIZE_OFF / 4U]   = mboxSize;
    hw->MsgRam[QMP_DESC_MCORE_MBOX_OFFSET_OFF / 4U] = mboxOff;
    if (alreadyUp) {
        hw->MsgRam[QMP_DESC_MCORE_LINK_STATE_ACK_OFF / 4U] = NP05J_QMP_STATE_UP;
        hw->MsgRam[QMP_DESC_UCORE_CH_STATE_OFF / 4U]       = NP05J_QMP_STATE_UP;
        hw->MsgRam[QMP_DESC_MCORE_CH_STATE_ACK_OFF / 4U]   = NP05J_QMP_STATE_UP;
    }
}

int main(void) {
    MOCK_QMP_HW hw;
    NP05J_HAL_OPS hal;
    NP05J_AOSS_QMP_CLIENT cli;
    int rc;

    memset(&hal, 0, sizeof(hal));
    hal.Ctx     = &hw;
    hal.Read32  = MockRead32;
    hal.Write32 = MockWrite32;
    hal.Udelay  = MockDelayUs;

    /* 1. Phase 0 RO snapshot with EnableAossQmp=0: reads header, performs ZERO writes */
    SetupValidHeader(&hw, 0x0100U, 0x0064U, false);
    rc = NpAossQmpInit(&cli, &hal, false);
    assert(rc == NP_OK);
    assert(cli.LastSnapshot.HeaderValid);
    assert(cli.LastSnapshot.Magic == NP05J_QMP_MAGIC);
    assert(!cli.ChannelOpen);
    assert(hw.WriteCount == 0U);
    rc = NpAossQmpSendKeyVal(&cli, "ddr", "mc0", "khz", 1000);
    assert(rc == NP_OK);
    assert(cli.SuppressedCount == 1U);
    assert(hw.WriteCount == 0U);

    /* 2. Fail-closed on corrupt MAGIC or out-of-bounds offset: ZERO writes */
    SetupValidHeader(&hw, 0x0100U, 0x0064U, false);
    hw.MsgRam[QMP_DESC_MAGIC_OFF / 4U] = 0xDEADBEEFU;
    rc = NpAossQmpInit(&cli, &hal, true);
    assert(rc == NP_ERR_GUARD);
    assert(!cli.ChannelOpen);
    assert(hw.WriteCount == 0U);

    SetupValidHeader(&hw, 0x03B0U, 0x0064U, false); /* 0x3B0 + 4 + 0x64 = 0x418 > 0x400 */
    rc = NpAossQmpInit(&cli, &hal, true);
    assert(rc == NP_ERR_GUARD);
    assert(hw.WriteCount == 0U);

    /* 3. Reuse already-UP channel without tearing down */
    SetupValidHeader(&hw, 0x0100U, 0x0064U, true);
    rc = NpAossQmpInit(&cli, &hal, true);
    assert(rc == NP_OK);
    assert(cli.ChannelOpen);
    assert(cli.ReusedExistingChannel);
    assert(hw.IpccKickCount == 0U);

    /* 4. Full 3-step handshake + TX write order + IPCC doorbell + AOP consume */
    SetupValidHeader(&hw, 0x0120U, 0x0064U, false);
    hw.AutoAckHandshake = true;
    hw.AutoConsumeTx    = true;
    rc = NpAossQmpInit(&cli, &hal, true);
    assert(rc == NP_OK);
    assert(cli.ChannelOpen);
    assert(!cli.ReusedExistingChannel);
    assert(hw.IpccKickCount == 3U);
    assert(hw.LastIpccVal == 0U);
    assert(hw.MsgRam[QMP_DESC_MAGIC_OFF / 4U] == NP05J_QMP_MAGIC);

    rc = NpAossQmpSendKeyVal(&cli, "ddr", "mc0", "khz", 4761);
    assert(rc == NP_OK);
    assert(cli.TxCount == 1U);
    assert(hw.PayloadWritesBeforeLen == 25U);
    assert(hw.SawLenWrite);
    assert(hw.IpccKickCount == 4U);
    assert(hw.MsgRam[QMP_DESC_MAGIC_OFF / 4U] == NP05J_QMP_MAGIC);
    assert(strncmp((const char *)&hw.MsgRam[(0x0120U + 4U) / 4U],
                   "{\"class\":\"ddr\",\"res\":\"mc0\",\"khz\":4761}", 39) == 0);

    /* 5. Timeout clears stale mbox length word back to 0 */
    hw.AutoConsumeTx = false;
    hw.SawLenWrite = false;
    hw.PayloadWritesBeforeLen = 0U;
    rc = NpAossQmpSendKeyVal(&cli, "ddr", "mc0", "khz", 547);
    assert(rc == NP_ERR_TIMEOUT);
    assert(cli.TimeoutCount == 1U);
    assert(hw.MsgRam[0x0120U / 4U] == 0U);

    /* 6. Raw QMP command (matching qcom_stats.ko {class: misc_debug, res: cx_vote}) */
    hw.AutoConsumeTx = true;
    hw.SawLenWrite = false;
    hw.PayloadWritesBeforeLen = 0U;
    rc = NpAossQmpSendRaw(&cli, "{class: misc_debug, res: cx_vote}");
    assert(rc == NP_OK);
    assert(cli.TxCount == 2U);
    assert(hw.PayloadWritesBeforeLen == 25U);
    assert(hw.SawLenWrite);
    assert(strncmp((const char *)&hw.MsgRam[(0x0120U + 4U) / 4U],
                   "{class: misc_debug, res: cx_vote}", 33) == 0);

    printf("[PASS] test_aoss_qmp: all 6 SM8750P AOSS QMP + IPCC tests passed!\n");
    return 0;
}
