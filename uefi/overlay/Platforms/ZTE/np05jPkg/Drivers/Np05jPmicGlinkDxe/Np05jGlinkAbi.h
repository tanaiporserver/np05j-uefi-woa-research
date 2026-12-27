/** @file
  Np05jGlinkAbi.h — Exact Binary ABI for Qualcomm GLinkDXE Protocol (Rev 0x10001).

  Matches BOOT.MXF.2.5.1 QcomSdkPkg/Include/Protocol/EFIGLink.h and glink_common.h.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#ifndef __NP05J_GLINK_ABI_H__
#define __NP05J_GLINK_ABI_H__

#include <Uefi.h>

#define EFI_GLINK_PROTOCOL_GUID \
  { 0x3BFCF64D, 0x00CD, 0x41CB, { 0xBE, 0xA5, 0xA7, 0x6C, 0x3A, 0x24, 0x3D, 0xED } }

#define EFI_GLINK_PROTOCOL_REVISION  0x0000000000010001ULL
#define GLINK_LINK_ID_VER            0x00000001U
#define GLINK_CH_NAME_LEN            32U

#define GLINK_TX_NO_OPTIONS          0U
#define GLINK_TX_REQ_INTENT          0x00000001U
#define GLINK_TX_SINGLE_THREADED     0x00000002U

typedef enum {
  GLINK_STATUS_SUCCESS                 = 0,
  GLINK_STATUS_INVALID_PARAM           = -1,
  GLINK_STATUS_NOT_INIT                = -2,
  GLINK_STATUS_OUT_OF_RESOURCES        = -3,
  GLINK_STATUS_NO_TRANSPORT            = -4,
  GLINK_STATUS_NO_REMOTE_INTENT_FOUND  = -5,
  GLINK_STATUS_CH_NOT_FULLY_OPENED     = -6,
  GLINK_STATUS_CH_ALREADY_CLOSED       = -7,
  GLINK_STATUS_API_NOT_SUPPORTED       = -8,
  GLINK_STATUS_QOS_FAILURE             = -9,
  GLINK_STATUS_TX_CMD_FAILURE          = -10,
  GLINK_STATUS_FAILURE                 = -11,
  GLINK_STATUS_TIMEOUT                 = -12,
  GLINK_STATUS_CH_TX_BUSY              = -13
} glink_err_type;

typedef enum {
  GLINK_LINK_STATE_UP = 0,
  GLINK_LINK_STATE_DOWN
} glink_link_state_type;

typedef struct glink_link_info_t {
  const char            *xport;
  const char            *remote_ss;
  glink_link_state_type  link_state;
} glink_link_info_type;

typedef void (*glink_link_state_notif_cb)(
  glink_link_info_type *link_info,
  void                 *priv
  );

typedef void *glink_link_handle_type;

typedef struct glink_link_id_t {
  UINT32                    version;
  const char               *xport;
  const char               *remote_ss;
  glink_link_state_notif_cb link_notifier;
  glink_link_handle_type    handle;
} glink_link_id_type;

typedef void *glink_handle_type;

typedef enum {
  GLINK_CONNECTED = 0,
  GLINK_LOCAL_DISCONNECTED,
  GLINK_REMOTE_DISCONNECTED
} glink_channel_event_type;

typedef void *(*glink_buffer_provider_fn)(
  void   *iovec,
  UINTN   offset,
  UINTN  *size
  );

typedef void (*glink_rx_notification_cb)(
  glink_handle_type  handle,
  const void        *priv,
  const void        *pkt_priv,
  const void        *ptr,
  UINTN              size,
  UINTN              intent_used
  );

typedef void (*glink_rx_tracer_pkt_notification_cb)(
  glink_handle_type  handle,
  const void        *priv,
  const void        *pkt_priv,
  const void        *ptr,
  UINTN              size
  );

typedef void (*glink_rxv_notification_cb)(
  glink_handle_type        handle,
  const void              *priv,
  const void              *pkt_priv,
  void                    *iovec,
  UINTN                    size,
  UINTN                    intent_used,
  glink_buffer_provider_fn vprovider,
  glink_buffer_provider_fn pprovider
  );

typedef void (*glink_tx_notification_cb)(
  glink_handle_type  handle,
  const void        *priv,
  const void        *pkt_priv,
  const void        *ptr,
  UINTN              size
  );

typedef void (*glink_state_notification_cb)(
  glink_handle_type        handle,
  const void              *priv,
  glink_channel_event_type event
  );

typedef BOOLEAN (*glink_notify_rx_intent_req_cb)(
  glink_handle_type  handle,
  const void        *priv,
  UINTN              req_size
  );

typedef void (*glink_notify_rx_intent_cb)(
  glink_handle_type  handle,
  const void        *priv,
  UINTN              size
  );

typedef void (*glink_notify_rx_sigs_cb)(
  glink_handle_type  handle,
  const void        *priv,
  UINT32             prev,
  UINT32             curr
  );

typedef void (*glink_notify_rx_abort_cb)(
  glink_handle_type  handle,
  const void        *priv,
  const void        *pkt_priv
  );

typedef void (*glink_notify_tx_abort_cb)(
  glink_handle_type  handle,
  const void        *priv,
  const void        *pkt_priv
  );

typedef glink_err_type (*glink_notify_allocate_cb)(
  glink_handle_type   handle,
  const void         *priv,
  const void         *pkt_priv,
  UINTN               intent_size,
  void              **buffer_ptr
  );

typedef void (*glink_notify_deallocate_cb)(
  glink_handle_type  handle,
  const void        *priv,
  const void        *pkt_priv,
  UINTN              intent_size,
  void              *buffer_ptr
  );

typedef struct {
  const char                          *transport;
  const char                          *remote_ss;
  const char                          *name;
  UINT32                               options;
  const void                          *priv;
  glink_rx_notification_cb             notify_rx;
  glink_rx_tracer_pkt_notification_cb  notify_rx_tracer_pkt;
  glink_rxv_notification_cb            notify_rxv;
  glink_tx_notification_cb             notify_tx_done;
  glink_state_notification_cb          notify_state;
  glink_notify_rx_intent_req_cb        notify_rx_intent_req;
  glink_notify_rx_intent_cb            notify_rx_intent;
  glink_notify_rx_sigs_cb              notify_rx_sigs;
  glink_notify_rx_abort_cb             notify_rx_abort;
  glink_notify_tx_abort_cb             notify_tx_abort;
  UINT32                               rm_intent_timeout;
  glink_notify_allocate_cb             notify_allocate;
  glink_notify_deallocate_cb           notify_deallocate;
} glink_open_config_type;

typedef EFI_STATUS (EFIAPI *EFI_GLINK_REGISTER_LINK_STATE_CB)(
  glink_link_id_type *link_id,
  void               *priv,
  glink_err_type     *ret
  );

typedef EFI_STATUS (EFIAPI *EFI_GLINK_DEREGISTER_LINK_STATE_CB)(
  glink_link_handle_type  handle,
  glink_err_type         *ret
  );

typedef EFI_STATUS (EFIAPI *EFI_GLINK_OPEN)(
  glink_open_config_type *cfg_ptr,
  glink_handle_type      *handle,
  glink_err_type         *ret
  );

typedef EFI_STATUS (EFIAPI *EFI_GLINK_CLOSE)(
  glink_handle_type  handle,
  glink_err_type    *ret
  );

typedef EFI_STATUS (EFIAPI *EFI_GLINK_TX)(
  glink_handle_type  handle,
  const void        *pkt_priv,
  const void        *data,
  UINTN              size,
  UINT32             options,
  glink_err_type    *ret
  );

typedef EFI_STATUS (EFIAPI *EFI_GLINK_TXV)(
  glink_handle_type         handle,
  const void               *pkt_priv,
  void                     *iovec,
  UINTN                     size,
  glink_buffer_provider_fn  vprovider,
  glink_buffer_provider_fn  pprovider,
  UINT32                    options,
  glink_err_type           *ret
  );

typedef EFI_STATUS (EFIAPI *EFI_GLINK_QUEUE_RX_INTENT)(
  glink_handle_type  handle,
  const void        *pkt_priv,
  UINTN              size,
  glink_err_type    *ret
  );

typedef EFI_STATUS (EFIAPI *EFI_GLINK_RX_DONE)(
  glink_handle_type  handle,
  const void        *ptr,
  BOOLEAN            reuse,
  glink_err_type    *ret
  );

typedef EFI_STATUS (EFIAPI *EFI_GLINK_SIGS_SET)(
  glink_handle_type  handle,
  UINT32             sig_value,
  glink_err_type    *ret
  );

typedef EFI_STATUS (EFIAPI *EFI_GLINK_SIGS_LOCAL_GET)(
  glink_handle_type  handle,
  UINT32            *sig_value,
  glink_err_type    *ret
  );

typedef EFI_STATUS (EFIAPI *EFI_GLINK_SIGS_REMOTE_GET)(
  glink_handle_type  handle,
  UINT32            *sig_value,
  glink_err_type    *ret
  );

typedef EFI_STATUS (EFIAPI *EFI_GLINK_RPM_RX_POLL)(
  glink_handle_type  handle,
  glink_err_type    *ret
  );

typedef EFI_STATUS (EFIAPI *EFI_GLINK_RPM_MASK_RX_INTERRUPT)(
  glink_handle_type  handle,
  BOOLEAN            mask,
  void              *platform_struct,
  glink_err_type    *ret
  );

typedef EFI_STATUS (EFIAPI *EFI_GLINK_RPM_TEARDOWN)(
  void
  );

typedef EFI_STATUS (EFIAPI *EFI_GLINK_LINK_STATE_POLL)(
  glink_link_handle_type  handle,
  glink_link_state_type  *state,
  glink_err_type         *ret
  );

typedef EFI_STATUS (EFIAPI *EFI_GLINK_RX_POLL)(
  glink_handle_type  handle,
  glink_err_type    *ret
  );

typedef EFI_STATUS (EFIAPI *EFI_GLINK_SSR)(
  const char *remote_ss
  );

typedef struct _EFI_GLINK_PROTOCOL {
  UINT64                             Revision;
  EFI_GLINK_REGISTER_LINK_STATE_CB   GlinkRegisterLinkStateCB;
  EFI_GLINK_DEREGISTER_LINK_STATE_CB GlinkDeregisterLinkStateCB;
  EFI_GLINK_OPEN                     GlinkOpen;
  EFI_GLINK_CLOSE                    GlinkClose;
  EFI_GLINK_TX                       GlinkTx;
  EFI_GLINK_TXV                      GlinkTxV;
  EFI_GLINK_QUEUE_RX_INTENT          GlinkQueueRxIntent;
  EFI_GLINK_RX_DONE                  GlinkRxDone;
  EFI_GLINK_SIGS_SET                 GlinkSigsSet;
  EFI_GLINK_SIGS_LOCAL_GET           GlinkSigsLocalGet;
  EFI_GLINK_SIGS_REMOTE_GET          GlinkSigsRemoteGet;
  EFI_GLINK_RPM_RX_POLL              GlinkRpmRxPoll;
  EFI_GLINK_RPM_MASK_RX_INTERRUPT    GlinkRpmMaskRxInterrupt;
  EFI_GLINK_RPM_TEARDOWN             GlinkRpmTeardown;
  EFI_GLINK_LINK_STATE_POLL          GlinkLinkStatePoll;
  EFI_GLINK_RX_POLL                  GlinkRxPoll;
  EFI_GLINK_SSR                      GlinkSsr;
} EFI_GLINK_PROTOCOL;

extern EFI_GUID gEfiGLINKProtocolGuid;

#endif /* __NP05J_GLINK_ABI_H__ */
