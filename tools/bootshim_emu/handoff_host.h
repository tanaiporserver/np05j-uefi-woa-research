/* Synthetic ACPI and GLink providers for the *unmodified* platform DXEs.
 * No hardware access. The test FD holds a private copy of the image's AML. */
#include <Protocol/AcpiSystemDescriptionTable.h>
#include <Protocol/AcpiTable.h>
#include "Np05jGlinkAbi.h"
#include "Np05jPmicGlinkMsg.h"

static EFI_GUID sdt_guid = EFI_ACPI_SDT_PROTOCOL_GUID;
static EFI_GUID table_guid = EFI_ACPI_TABLE_PROTOCOL_GUID;
static EFI_GUID link_guid = EFI_GLINK_PROTOCOL_GUID;
static EFI_GUID pmic_guid = {0x7429eb07,0xf2e3,0x4a6b,{0xaa,0x96,0xc9,9,0xcd,0x95,0x6e,0xf7}};
static EFI_ACPI_SDT_HEADER *dsdt = (void *)EMU_DSDT_ADDR;
static UINTN key = 1;
static BOOLEAN installed = TRUE, rolled_back, install_failed;
static UINT32 fixture, received, polls, closes, deregisters, request, releases;
static glink_open_config_type channel, old_channel;
static UINT32 pmic_ok;
static BOOLEAN tx_pending;
static EFI_TPL tpl = TPL_APPLICATION;

static EFI_TPL EFIAPI raise_tpl(EFI_TPL next) {
    EFI_TPL prev = tpl;
    tpl = next;
    return prev;
}
static VOID EFIAPI restore_tpl(EFI_TPL prev) { tpl = prev; }

static UINT32 cdok(VOID) {
    if (!installed || dsdt->Length > 0x40000 || dsdt->Length < 36) return 0x100;
    UINT8 *p = (UINT8 *)dsdt;
    UINT8 sum = 0;
    UINT32 result = 0x100;
    for (UINTN i = 0; i < dsdt->Length; i++) {
        sum += p[i];
        if (i + 7 <= dsdt->Length && p[i] == 8 && p[i+1] == 'C' && p[i+2] == 'D' &&
            p[i+3] == 'O' && p[i+4] == 'K' && p[i+5] == 0x0a) result = p[i+6];
    }
    return sum ? 0x101 : result;
}
static EFI_STATUS EFIAPI get_table(UINTN index, EFI_ACPI_SDT_HEADER **t,
                                   EFI_ACPI_TABLE_VERSION *v, UINTN *k) {
    if (!installed || index) return EFI_NOT_FOUND;
    *t = dsdt;
    *k = key;
    *v = 1;
    return EFI_SUCCESS;
}
static EFI_STATUS EFIAPI remove_table(EFI_ACPI_TABLE_PROTOCOL *self, UINTN k) {
    (void)self;
    if (!installed || k != key) return EFI_NOT_FOUND;
    installed = FALSE;
    memset(dsdt, 0, dsdt->Length);
    return EFI_SUCCESS;
}
static EFI_STATUS EFIAPI add_table(EFI_ACPI_TABLE_PROTOCOL *self, VOID *t, UINTN n, UINTN *k) {
    (void)self;
    if (installed || n > 0x40000 || n < 36) return EFI_INVALID_PARAMETER;
    if (fixture == TEST_ROLLBACK && key == 2 && !install_failed) {
        install_failed = TRUE;
        return EFI_OUT_OF_RESOURCES;
    }
    memcpy(dsdt, t, n);
    installed = TRUE;
    *k = ++key;
    if (install_failed && cdok() == 0xff) rolled_back = TRUE;
    return EFI_SUCCESS;
}
static EFI_ACPI_SDT_PROTOCOL sdt = {.GetAcpiTable = get_table};
static EFI_ACPI_TABLE_PROTOCOL tables = {add_table, remove_table};

static EFI_STATUS EFIAPI reg_link(glink_link_id_type *id, void *priv, glink_err_type *r) {
    glink_link_info_type info = {"SMEM", "lpass", GLINK_LINK_STATE_UP};
    id->handle = id;
    *r = GLINK_STATUS_SUCCESS;
    id->link_notifier(&info, priv);
    return EFI_SUCCESS;
}
static EFI_STATUS EFIAPI dereg_link(void *h, glink_err_type *r) {
    (void)h;
    ++deregisters;
    *r = GLINK_STATUS_SUCCESS;
    return EFI_SUCCESS;
}
static EFI_STATUS EFIAPI poll_link(void *h, glink_link_state_type *state, glink_err_type *r) {
    (void)h;
    *state = GLINK_LINK_STATE_UP;
    *r = GLINK_STATUS_SUCCESS;
    return EFI_SUCCESS;
}
static EFI_STATUS EFIAPI open_link(glink_open_config_type *cfg, void **h, glink_err_type *r) {
    old_channel = channel;
    channel = *cfg;
    *h = &channel;
    *r = GLINK_STATUS_SUCCESS;
    channel.notify_state(*h, channel.priv, GLINK_CONNECTED);
    return EFI_SUCCESS;
}
static EFI_STATUS EFIAPI close_link(void *h, glink_err_type *r) {
    ++closes;
    tx_pending = FALSE;
    *r = GLINK_STATUS_SUCCESS;
    channel.notify_state(h, channel.priv, GLINK_LOCAL_DISCONNECTED);
    return EFI_SUCCESS;
}
static EFI_STATUS EFIAPI queue_rx(void *h, const void *pkt, UINTN size, glink_err_type *r) {
    (void)h; (void)pkt; (void)size;
    *r = GLINK_STATUS_SUCCESS;
    return EFI_SUCCESS;
}
static EFI_STATUS EFIAPI rx_done(void *h, const void *ptr, BOOLEAN reuse, glink_err_type *r) {
    (void)h; (void)ptr; (void)reuse;
    ++releases;
    *r = GLINK_STATUS_SUCCESS;
    return EFI_SUCCESS;
}
static EFI_STATUS EFIAPI tx(void *h, const void *ticket, const void *ptr,
                            UINTN size, UINT32 flags, glink_err_type *r) {
    (void)flags;
    *r = GLINK_STATUS_SUCCESS;
    ++request;
    tx_pending = TRUE;
    polls = 0;
    channel.notify_tx_done(h, channel.priv, ticket, ptr, size);
    return EFI_SUCCESS;
}
static EFI_STATUS EFIAPI poll_rx(void *h, glink_err_type *r) {
    *r = GLINK_STATUS_SUCCESS;
    if (!tx_pending) return EFI_SUCCESS;
    ++polls;
    if (request == 5) return EFI_SUCCESS;
    if (request == 3) {
        channel.notify_state(h, channel.priv, GLINK_REMOTE_DISCONNECTED);
        return EFI_SUCCESS;
    }
    battman_get_charger_power_resp_msg msg = {
        {PMIC_GLINK_MSG_OWNER_CHARGER, PMIC_GLINK_MSG_TYPE_REQ_RESP, BATT_MNGR_GET_CHARGER_POWER_REQ},
        1, 9000, 2000, 0
    };
    UINTN size = sizeof(msg);
    const void *priv = channel.priv;
    if (request == 1) {
        if (polls == 1) size = 4;
        if (polls == 2) msg.header.msg_owner++;
        if (polls == 3) msg.header.opcode++;
        if (polls == 4) msg.header.msg_type = PMIC_GLINK_MSG_TYPE_NOTIFICATION;
        if (polls == 5) size--;
    } else if (request == 2) {
        msg.return_code = 1;
    } else if (request == 4 && polls == 1) {
        priv = old_channel.priv;
        msg.voltage_mv = 1;
    }
    ++received;
    channel.notify_rx(h, priv, NULL, &msg, size, 0);
    return EFI_SUCCESS;
}
static EFI_GLINK_PROTOCOL link = {
    .Revision = EFI_GLINK_PROTOCOL_REVISION, .GlinkRegisterLinkStateCB = reg_link,
    .GlinkDeregisterLinkStateCB = dereg_link, .GlinkOpen = open_link, .GlinkClose = close_link,
    .GlinkTx = tx, .GlinkQueueRxIntent = queue_rx, .GlinkRxDone = rx_done,
    .GlinkLinkStatePoll = poll_link, .GlinkRxPoll = poll_rx
};
static BOOLEAN check_pmic(EFI_PMIC_GLINK_PROTOCOL *p) {
    EFI_PM_GLINK_CHARGER_POWER power = {0};
    if (!p || EFI_ERROR(p->GetChargerPower(&power)) || polls != 6 || power.voltage_mv != 9000) return FALSE;
    power.voltage_mv = 123;
    if (p->GetChargerPower(&power) != EFI_DEVICE_ERROR || power.voltage_mv != 123) return FALSE;
    if (p->GetChargerPower(&power) != EFI_DEVICE_ERROR || closes != 1 || deregisters != 1) return FALSE;
    if (EFI_ERROR(p->Connect()) || EFI_ERROR(p->GetChargerPower(&power)) || polls != 2) return FALSE;
    if (power.voltage_mv != 9000 || received != releases || tpl != TPL_APPLICATION) return FALSE;
    if (fixture == TEST_USB_FIRST) {
        // No wire reply. The next request must use a newly opened session.
        if (p->GetChargerPower(&power) != EFI_TIMEOUT || closes != 2 || deregisters != 2) return FALSE;
        if (EFI_ERROR(p->Connect()) || EFI_ERROR(p->GetChargerPower(&power))) return FALSE;
    }
    return received == releases && tpl == TPL_APPLICATION;
}
