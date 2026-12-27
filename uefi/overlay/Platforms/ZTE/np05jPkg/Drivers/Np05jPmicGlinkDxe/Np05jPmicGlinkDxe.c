/** @file
  Np05jPmicGlinkDxe.c — Source-built WP PmicGlinkDxe for SM8750 NP05J WoA.

  Implements the 23-slot EFI_PMIC_GLINK_PROTOCOL (Rev 0x1000B) over Qualcomm
  GLinkDXE ("SMEM" / "lpass" / "PMIC_RTR_ADSP_APPS") with:
    - Fast 50 ms link-down/open timeout so early boot never stalls
    - Bounded buffer copies & format-safe logging
    - Bounded BeforeExitBootServices() GLinkClose + GlinkDeregisterLinkStateCB
      so Windows qcpmicglink8480.sys inherits a clean SMEM channel.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>
#include <Guid/EventGroup.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/TimerLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Protocol/ResetNotification.h>

#include "Np05jGlinkAbi.h"
#include "Np05jPmicGlinkMsg.h"

#define KELVIN_ZERO_C                 273
#define NP05J_PMIC_LINK_INIT_WAIT_US  5000U   /* 5 ms initial link poll (subsequent down checks: 0 us) */
#define NP05J_PMIC_OPEN_WAIT_US       50000U  /* 50 ms bounded channel open / close handshake */
#define NP05J_PMIC_TX_RETRY_US        50000U  /* 50 ms bounded transient TX intent/busy retry */
#define NP05J_PMIC_RPC_WAIT_US        300000U /* 300 ms bounded RPC budget (down from 1000 ms) */

typedef struct {
  BOOLEAN                        IsPmicLinkUp;
  BOOLEAN                        IsPmicChannelOpen;
  BOOLEAN                        TxDone;
  BOOLEAN                        RxNotified;
  UINT32                         BatteryCount;
  UINT32                         LatestFullCapacity;
  UINT32                         PrevRemainingCap;
  UINT32                         BatteryState;
  UINT32                         BatteryPercentage;
  UINT32                         BatteryPercentageCentiPct;
  INT32                          Ibatt;
  UINT32                         Vbatt;
  UINT32                         PowerState;
  EFI_PMIC_GLINK_CHARGING_SOURCE ChargingSource;
  INT32                          BatteryTemperature;
  UINT32                         BatteryOcv;
  UINT32                         ChargerVoltageMv;
  UINT32                         ChargerCurrentMa;
  UINT8                          UcsiDataBuffer[UCSI_BUFFER_SIZE];
  UINT8                          UsbcDataBuffer[USBC_READ_BUFFER_SIZE];
  BOOLEAN                        UcsiDataWritten;
  BOOLEAN                        UsbcDataWritten;
  UINT32                         OemDataBuffer[MAX_OEM_PROPERTY_DATA_SIZE];
  BOOLEAN                        OemDataWritten;
  UINT8                          QcMbDataBuffer[QCMB_BUFFER_SIZE];
  UINT32                         QcMbReqRtnCode;
} NP05J_PMIC_GLINK_CTX;

STATIC EFI_GLINK_PROTOCOL     *mGlink           = NULL;
STATIC glink_link_id_type      mLinkId;
STATIC glink_open_config_type  mOpenCfg;
STATIC glink_handle_type       mChannelHandle   = NULL;
STATIC NP05J_PMIC_GLINK_CTX    mCtx;
STATIC BOOLEAN                 mAtRuntime       = FALSE;
STATIC EFI_HANDLE              mProtocolHandle  = NULL;
STATIC EFI_EVENT               mEbsEvent        = NULL;
STATIC EFI_EVENT               mResetNotifyEvt  = NULL;
STATIC VOID                   *mResetNotifyReg  = NULL;

// GLink owns the TX bytes through TX_DONE. Never lend it a caller's stack.
// Separate link and channel epochs keep persistent link notifications live across
// channel reopen/retries while still rejecting stale callbacks on recycled handles.
STATIC UINTN mLinkEpoch;
STATIC UINTN mChanEpoch;
STATIC UINTN mTicket;
STATIC BOOLEAN mClosing;
STATIC BOOLEAN mQuarantined;
STATIC struct {
  BOOLEAN Active;
  BOOLEAN Awaiting;
  EFI_STATUS Status;
  UINTN Length;
  UINT32 Data[sizeof (usbc_read_buffer_resp_msg) / sizeof (UINT32)];
} mRpc;

STATIC
UINT32
PmicGlinkStepDelayUs (
  IN UINT32  ElapsedUs
  )
{
  if (ElapsedUs < 1000U) {
    return 50U;
  }
  if (ElapsedUs < 20000U) {
    return 250U;
  }
  return 1000U;
}

STATIC
EFI_STATUS
EnsureGlinkProtocol (
  VOID
  )
{
  if (mGlink != NULL) {
    return EFI_SUCCESS;
  }
  return gBS->LocateProtocol (&gEfiGLINKProtocolGuid, NULL, (VOID **)&mGlink);
}

STATIC
void
OnGlinkLinkStateNotif (
  glink_link_info_type *LinkInfo,
  void                 *Priv
  )
{
  if ((UINTN)Priv != mLinkEpoch || mAtRuntime || LinkInfo == NULL || LinkInfo->remote_ss == NULL) {
    return;
  }
  if (AsciiStrCmp (PMIC_GLINK_REMOTE_SS_NAME, LinkInfo->remote_ss) == 0) {
    if (LinkInfo->link_state == GLINK_LINK_STATE_UP) {
      DEBUG ((DEBUG_WARN, "[Np05jPmicGlinkDxe] GLINK_LINK_STATE_UP (%a via %a)\n",
        LinkInfo->remote_ss,
        (LinkInfo->xport != NULL) ? LinkInfo->xport : "?"));
      mCtx.IsPmicLinkUp = TRUE;
    } else if (LinkInfo->link_state == GLINK_LINK_STATE_DOWN) {
      ZeroMem (&mCtx, sizeof (mCtx));
    }
  }
}

STATIC
void
OnGlinkNotifyTxDone (
  glink_handle_type  Handle,
  const void        *Priv,
  const void        *PktPriv,
  const void        *Ptr,
  UINTN              Size
  )
{
  if (mRpc.Active && !mAtRuntime && (UINTN)Priv == mChanEpoch &&
      (UINTN)PktPriv == mTicket && Handle == mChannelHandle &&
      Ptr == mRpc.Data && Size == mRpc.Length) {
    mCtx.TxDone = TRUE;
  }
}

STATIC
void
OnGlinkStateChange (
  glink_handle_type         Handle,
  const void               *Priv,
  glink_channel_event_type  Event
  )
{
  glink_err_type Ret = GLINK_STATUS_FAILURE;
  UINT32         i;
  EFI_STATUS     Status;

  if ((UINTN)Priv != mChanEpoch || Handle == NULL ||
      (mChannelHandle != NULL && Handle != mChannelHandle)) {
    return;
  }
  if (Event == GLINK_LOCAL_DISCONNECTED) {
    mChannelHandle = NULL;
    mCtx.IsPmicChannelOpen = FALSE;
    return;
  }
  if (mAtRuntime || mClosing) {
    return;
  }
  if (mChannelHandle == NULL) {
    mChannelHandle = Handle;
  }

  if (Event == GLINK_CONNECTED) {
    mCtx.IsPmicChannelOpen = TRUE;
    if (mGlink != NULL && mChannelHandle != NULL) {
      for (i = 0U; i < PMIC_GLINK_RX_FIFO_DEPTH; i++) {
        Status = mGlink->GlinkQueueRxIntent (mChannelHandle, &mCtx, PMIC_GLINK_PKT_SIZE, &Ret);
        if (EFI_ERROR (Status) || Ret != GLINK_STATUS_SUCCESS) {
          DEBUG ((DEBUG_WARN, "[Np05jPmicGlinkDxe] QueueRxIntent[%u] failed: %r (%d)\n", i, Status, (INT32)Ret));
        }
      }
    }
  } else {
    mCtx.IsPmicChannelOpen = FALSE;
    // Never recursively close from a channel callback.
    mCtx.LatestFullCapacity = 0U;
    mCtx.PrevRemainingCap = 0U;
  }
}

STATIC
EFI_STATUS
ProcessRxPayload (
  const PMIC_GLINK_HEADER_TYPE *Hdr,
  UINTN                         Size
  )
{
  const PMIC_GLINK_HEADER_TYPE *Expected = (CONST VOID *)mRpc.Data;

  if (Hdr == NULL || Size < sizeof (*Hdr) || Size > PMIC_GLINK_PKT_SIZE ||
      Hdr->msg_type != PMIC_GLINK_MSG_TYPE_REQ_RESP ||
      Hdr->msg_type != Expected->msg_type || Hdr->msg_owner != Expected->msg_owner ||
      Hdr->opcode != Expected->opcode) {
    return EFI_NOT_READY;
  }

  if (Hdr->msg_owner == PMIC_GLINK_MSG_OWNER_CHARGER) {
    switch (Hdr->opcode) {
      case BATT_MNGR_GET_BATT_ID_REQ:
        if (Size >= sizeof (batt_mngr_get_batt_id_resp_msg)) {
          const batt_mngr_get_batt_id_resp_msg *Resp = (const batt_mngr_get_batt_id_resp_msg *)Hdr;
          mCtx.BatteryCount = Resp->battery_id;
          return EFI_SUCCESS;
        }
        break;

      case BATT_MNGR_GET_CHARGER_STATUS_REQ:
        if (Size >= sizeof (batt_mngr_get_charger_status_resp_msg)) {
          const batt_mngr_get_charger_status_resp_msg *Resp = (const batt_mngr_get_charger_status_resp_msg *)Hdr;
          UINT32                                       Cap  = Resp->capacity;

          mCtx.ChargingSource = (EFI_PMIC_GLINK_CHARGING_SOURCE)Resp->charging_source;
          mCtx.BatteryState   = Resp->battery_state;
          if (mCtx.LatestFullCapacity == 0U) {
            mCtx.BatteryPercentage         = 5U;
            mCtx.BatteryPercentageCentiPct = 500U;
          } else {
            if (Cap == 0U) {
              Cap = mCtx.PrevRemainingCap;
            } else if (Cap == 0xFFFFFFFFU) {
              Cap = 0U;
            } else {
              mCtx.PrevRemainingCap = Cap;
            }
            mCtx.BatteryPercentage         = (UINT32)(((UINT64)Cap * 100U) / mCtx.LatestFullCapacity);
            mCtx.BatteryPercentageCentiPct = (UINT32)(((UINT64)Cap * 10000U) / mCtx.LatestFullCapacity);
            if (mCtx.BatteryPercentage > 100U) {
              mCtx.BatteryPercentage = 100U;
            }
            if (mCtx.BatteryPercentageCentiPct > 10000U) {
              mCtx.BatteryPercentageCentiPct = 10000U;
            }
          }
          mCtx.Vbatt = Resp->battery_voltage;
          mCtx.Ibatt = 0;
          if (mCtx.Vbatt != 0U) {
            INT64 TempRate = (INT64)Resp->rate * 1000;
            mCtx.Ibatt = (INT32)(TempRate / mCtx.Vbatt);
          }
          mCtx.PowerState         = Resp->power_state;
          mCtx.BatteryTemperature = (INT32)(Resp->battery_temperature / 10U) - KELVIN_ZERO_C;
          return EFI_SUCCESS;
        }
        break;

      case BATT_MNGR_GET_BATTERY_INFORMATION_REQ:
        if (Size >= sizeof (batt_mngr_get_battery_information_resp_msg)) {
          const batt_mngr_get_battery_information_resp_msg *Info =
            (const batt_mngr_get_battery_information_resp_msg *)Hdr;
          const batt_mngr_get_battery_information_req_msg *Req = (const VOID *)mRpc.Data;
          if (Info->battery_id != Req->battery_id) {
            return EFI_NOT_READY;
          }
          if (Info->last_full_capacity != 0U) {
            mCtx.LatestFullCapacity = Info->last_full_capacity;
          }
          return EFI_SUCCESS;
        }
        break;

      case BATT_MNGR_POWER_SUPPLY_GET_REQ:
        if (Size >= sizeof (power_supply_property_resp_msg)) {
          const power_supply_property_resp_msg *Ps = (const power_supply_property_resp_msg *)Hdr;
          if (Ps->property_id != POWER_SUPPLY_OCV) {
            return EFI_NOT_READY;
          }
          if (Ps->return_code != 0U) {
            return EFI_DEVICE_ERROR;
          }
          mCtx.BatteryOcv = Ps->value / 1000U;
          return EFI_SUCCESS;
        }
        break;

      case BATT_MNGR_GET_CHARGER_POWER_REQ:
        if (Size >= sizeof (battman_get_charger_power_resp_msg)) {
          const battman_get_charger_power_resp_msg *Pwr = (const battman_get_charger_power_resp_msg *)Hdr;
          if (Pwr->return_code != 0U) {
            return EFI_DEVICE_ERROR;
          }
          mCtx.ChargingSource   = (EFI_PMIC_GLINK_CHARGING_SOURCE)Pwr->charging_source;
          mCtx.ChargerVoltageMv = Pwr->voltage_mv;
          mCtx.ChargerCurrentMa = Pwr->current_ma;
          return EFI_SUCCESS;
        }
        break;

      default:
        break;
    }
  } else if (Hdr->msg_owner == PMIC_GLINK_MSG_OWNER_USB_TYPE_C) {
    switch (Hdr->opcode) {
      case UCSI_READ_BUFFER_REQ:
        if (Size >= sizeof (ucsi_read_buffer_resp_msg)) {
          const ucsi_read_buffer_resp_msg *Resp = (const ucsi_read_buffer_resp_msg *)Hdr;
          if (Resp->return_code != 0U) {
            return EFI_DEVICE_ERROR;
          }
          CopyMem (mCtx.UcsiDataBuffer, Resp->read_buffer, UCSI_BUFFER_SIZE);
          return EFI_SUCCESS;
        }
        break;

      case UCSI_WRITE_BUFFER_REQ:
        if (Size >= sizeof (ucsi_usbc_write_buffer_resp_msg)) {
          const ucsi_usbc_write_buffer_resp_msg *Resp = (const ucsi_usbc_write_buffer_resp_msg *)Hdr;
          if (Resp->return_code != 0U) {
            return EFI_DEVICE_ERROR;
          }
          mCtx.UcsiDataWritten = TRUE;
          return EFI_SUCCESS;
        }
        break;

      default:
        break;
    }
  } else if (Hdr->msg_owner == PMIC_GLINK_MSG_OWNER_USBC_PAN) {
    switch (Hdr->opcode) {
      case USBC_CMD_READ_REQ:
        if (Size >= sizeof (usbc_read_buffer_resp_msg)) {
          const usbc_read_buffer_resp_msg *Resp = (const usbc_read_buffer_resp_msg *)Hdr;
          if (Resp->return_code != 0U) {
            return EFI_DEVICE_ERROR;
          }
          CopyMem (mCtx.UsbcDataBuffer, Resp->read_buffer, USBC_READ_BUFFER_SIZE);
          return EFI_SUCCESS;
        }
        break;

      case USBC_CMD_WRITE_REQ:
        if (Size >= sizeof (ucsi_usbc_write_buffer_resp_msg)) {
          const ucsi_usbc_write_buffer_resp_msg *Resp = (const ucsi_usbc_write_buffer_resp_msg *)Hdr;
          if (Resp->return_code != 0U) {
            return EFI_DEVICE_ERROR;
          }
          mCtx.UsbcDataWritten = TRUE;
          return EFI_SUCCESS;
        }
        break;

      default:
        break;
    }
  } else if (Hdr->msg_owner == PMIC_GLINK_MSG_OWNER_OEM) {
    if (Hdr->opcode == OEM_OPCODE_SEND_RECEIVE_BUFFER &&
        Size >= sizeof (battman_oem_send_receive_req_resp_msg))
    {
      const battman_oem_send_receive_req_resp_msg *Resp =
        (const battman_oem_send_receive_req_resp_msg *)Hdr;
      const battman_oem_send_receive_req_resp_msg *Req = (const VOID *)mRpc.Data;
      if (Resp->data_size != 0U && Resp->data_size <= MAX_OEM_PROPERTY_DATA_SIZE &&
          Resp->data_size == Req->data_size) {
        mCtx.OemDataWritten = TRUE;
        CopyMem (mCtx.OemDataBuffer, Resp->oem_buffer, Resp->data_size * sizeof (UINT32));
        return EFI_SUCCESS;
      }
    }
  } else if (Hdr->msg_owner == PMIC_GLINK_MSG_OWNER_MISC) {
    if (Hdr->opcode == QCMB_READ_BUFFER_REQ && Size >= sizeof (qcmb_read_buffer_resp_msg)) {
      const qcmb_read_buffer_resp_msg *Resp = (const qcmb_read_buffer_resp_msg *)Hdr;
      if (Resp->return_code != 0U) {
        return EFI_DEVICE_ERROR;
      }
      CopyMem (mCtx.QcMbDataBuffer, Resp->read_buffer, QCMB_BUFFER_SIZE);
      mCtx.QcMbReqRtnCode = Resp->return_code;
      return Resp->return_code == 0U ? EFI_SUCCESS : EFI_DEVICE_ERROR;
    } else if (Hdr->opcode == QCMB_WRITE_BUFFER_REQ && Size >= sizeof (qcmb_write_buffer_resp_msg)) {
      const qcmb_write_buffer_resp_msg *Resp = (const qcmb_write_buffer_resp_msg *)Hdr;
      mCtx.QcMbReqRtnCode = Resp->return_code;
      return Resp->return_code == 0U ? EFI_SUCCESS : EFI_DEVICE_ERROR;
    }
  }
  return EFI_NOT_READY;
}

STATIC
void
OnGlinkNotifyRx (
  glink_handle_type  Handle,
  const void        *Priv,
  const void        *PktPriv,
  const void        *Ptr,
  UINTN              Size,
  UINTN              IntentUsed
  )
{
  glink_err_type Ret = GLINK_STATUS_FAILURE;
  EFI_STATUS Status;
  BOOLEAN Current = (UINTN)Priv == mChanEpoch && Handle == mChannelHandle && !mClosing && !mAtRuntime;

  (VOID)PktPriv;
  (VOID)IntentUsed;
  if (Current && mRpc.Active && mRpc.Awaiting && !mCtx.RxNotified && mCtx.IsPmicChannelOpen) {
    Status = ProcessRxPayload (Ptr, Size);
    if (Status != EFI_NOT_READY) {
      mRpc.Status = Status;
      mCtx.RxNotified = TRUE;
    }
  }
  // Always release the intent on its originating channel, even for an indication.
  if (mGlink != NULL && Handle != NULL && Ptr != NULL) {
    (VOID)mGlink->GlinkRxDone (Handle, Ptr, Current, &Ret);
  }
}

STATIC
VOID
PmicGlinkDisconnectInternal (
  IN BOOLEAN  DeregisterLink
  )
{
  glink_err_type Ret       = GLINK_STATUS_FAILURE;
  UINT32         ElapsedUs = 0U;
  BOOLEAN        KeepLinkUp;

  if (mClosing || mGlink == NULL) {
    return;
  }
  mClosing      = TRUE;
  mRpc.Active   = FALSE;
  mRpc.Awaiting = FALSE;
  if (mChannelHandle != NULL) {
    EFI_STATUS CloseSt = mGlink->GlinkClose (mChannelHandle, &Ret);
    if (!EFI_ERROR (CloseSt) && Ret == GLINK_STATUS_SUCCESS) {
      while (mChannelHandle != NULL) {
        UINT32 StepUs;
        (VOID)mGlink->GlinkRxPoll (mChannelHandle, &Ret);
        if (mChannelHandle == NULL || ElapsedUs >= NP05J_PMIC_OPEN_WAIT_US) {
          break;
        }
        StepUs = PmicGlinkStepDelayUs (ElapsedUs);
        (VOID)MicroSecondDelay (StepUs);
        ElapsedUs += StepUs;
      }
    }
    // Never recycle a pending TX buffer on an unconfirmed close.
    if (mChannelHandle != NULL) {
      mQuarantined = TRUE;
      mChannelHandle = NULL;
    }
    ++mChanEpoch;
  }
  if (DeregisterLink) {
    if (mLinkId.handle != NULL) {
      if (EFI_ERROR (mGlink->GlinkDeregisterLinkStateCB (mLinkId.handle, &Ret)) ||
          Ret != GLINK_STATUS_SUCCESS) {
        mQuarantined = TRUE;
      }
      mLinkId.handle = NULL;
    }
    ++mLinkEpoch;
    ZeroMem (&mCtx, sizeof (mCtx));
  } else {
    KeepLinkUp = mCtx.IsPmicLinkUp;
    ZeroMem (&mCtx, sizeof (mCtx));
    mCtx.IsPmicLinkUp = KeepLinkUp;
  }
  mClosing = FALSE;
}

STATIC
EFI_STATUS
PmicGlinkConnectInternal (
  VOID
  )
{
  EFI_STATUS            Status;
  glink_err_type        Ret       = GLINK_STATUS_FAILURE;
  glink_link_state_type LinkState = GLINK_LINK_STATE_DOWN;
  UINT32                ElapsedUs = 0U;

  if (mAtRuntime || mClosing || mQuarantined || mRpc.Active) {
    return EFI_NOT_READY;
  }

  if (mCtx.IsPmicChannelOpen && mChannelHandle != NULL && mCtx.IsPmicLinkUp) {
    return EFI_SUCCESS;
  }

  Status = EnsureGlinkProtocol ();
  if (EFI_ERROR (Status) || mGlink == NULL) {
    return EFI_NOT_READY;
  }

  if (mChannelHandle != NULL) {
    PmicGlinkDisconnectInternal (FALSE);
  }

  if (mQuarantined) {
    return EFI_DEVICE_ERROR;
  }

  /* Register link-state callback once and keep mLinkId.handle alive across link-down
   * retries (until BeforeExitBootServices/ResetNotify) so repeated pre-ADSP calls cost
   * 0 us instead of 50 ms each. mLinkEpoch stays stable while mLinkId.handle is live. */
  if (mLinkId.handle == NULL) {
    ++mLinkEpoch;
    ZeroMem (&mLinkId, sizeof (mLinkId));
    mLinkId.version       = GLINK_LINK_ID_VER;
    mLinkId.xport         = PMIC_GLINK_XPORT_NAME;
    mLinkId.remote_ss     = PMIC_GLINK_REMOTE_SS_NAME;
    mLinkId.link_notifier = OnGlinkLinkStateNotif;
    mLinkId.handle        = NULL;

    mCtx.IsPmicLinkUp      = FALSE;
    mCtx.IsPmicChannelOpen = FALSE;

    Status = mGlink->GlinkRegisterLinkStateCB (&mLinkId, (VOID *)mLinkEpoch, &Ret);
    if (EFI_ERROR (Status) || Ret != GLINK_STATUS_SUCCESS || mLinkId.handle == NULL) {
      DEBUG ((DEBUG_INFO, "[Np05jPmicGlinkDxe] GlinkRegisterLinkStateCB failed: %r (%d)\n", Status, (INT32)Ret));
      return EFI_NOT_READY;
    }

    ElapsedUs = 0U;
    for (;;) {
      UINT32 StepUs;
      Status = mGlink->GlinkLinkStatePoll (mLinkId.handle, &LinkState, &Ret);
      if (mCtx.IsPmicLinkUp && LinkState == GLINK_LINK_STATE_UP && Ret == GLINK_STATUS_SUCCESS && !EFI_ERROR (Status)) {
        break;
      }
      if (ElapsedUs >= NP05J_PMIC_LINK_INIT_WAIT_US) {
        break;
      }
      StepUs = PmicGlinkStepDelayUs (ElapsedUs);
      (VOID)MicroSecondDelay (StepUs);
      ElapsedUs += StepUs;
    }

    if (!mCtx.IsPmicLinkUp) {
      DEBUG ((DEBUG_INFO, "[Np05jPmicGlinkDxe] lpass SMEM link down (5ms initial fast-fail; link cb retained).\n"));
      return EFI_NOT_READY;
    }
  } else if (!mCtx.IsPmicLinkUp) {
    Status = mGlink->GlinkLinkStatePoll (mLinkId.handle, &LinkState, &Ret);
    if (!mCtx.IsPmicLinkUp || LinkState != GLINK_LINK_STATE_UP || Ret != GLINK_STATUS_SUCCESS || EFI_ERROR (Status)) {
      return EFI_NOT_READY;
    }
  }

  ++mChanEpoch;
  ZeroMem (&mOpenCfg, sizeof (mOpenCfg));
  mOpenCfg.transport      = PMIC_GLINK_XPORT_NAME;
  mOpenCfg.remote_ss      = PMIC_GLINK_REMOTE_SS_NAME;
  mOpenCfg.name           = PMIC_GLINK_COMM_ADSP_PORT_NAME;
  mOpenCfg.priv           = (VOID *)mChanEpoch;
  mOpenCfg.notify_rx      = OnGlinkNotifyRx;
  mOpenCfg.notify_tx_done = OnGlinkNotifyTxDone;
  mOpenCfg.notify_state   = OnGlinkStateChange;

  Status = mGlink->GlinkOpen (&mOpenCfg, &mChannelHandle, &Ret);
  if (EFI_ERROR (Status) || Ret != GLINK_STATUS_SUCCESS || mChannelHandle == NULL) {
    DEBUG ((DEBUG_WARN, "[Np05jPmicGlinkDxe] GlinkOpen failed: %r (%d)\n", Status, (INT32)Ret));
    PmicGlinkDisconnectInternal (FALSE);
    return EFI_DEVICE_ERROR;
  }

  ElapsedUs = 0U;
  for (;;) {
    UINT32 StepUs;
    if (mChannelHandle == NULL || !mCtx.IsPmicLinkUp) {
      break;
    }
    Status = mGlink->GlinkRxPoll (mChannelHandle, &Ret);
    if (mCtx.IsPmicChannelOpen && Ret == GLINK_STATUS_SUCCESS && !EFI_ERROR (Status)) {
      break;
    }
    if (ElapsedUs >= NP05J_PMIC_OPEN_WAIT_US) {
      break;
    }
    StepUs = PmicGlinkStepDelayUs (ElapsedUs);
    (VOID)MicroSecondDelay (StepUs);
    ElapsedUs += StepUs;
  }

  if (!mCtx.IsPmicChannelOpen) {
    DEBUG ((DEBUG_INFO, "[Np05jPmicGlinkDxe] GlinkOpen handshake timeout (50ms).\n"));
    PmicGlinkDisconnectInternal (FALSE);
    return EFI_NOT_READY;
  }

  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
PmicGlinkSyncSendReceive (
  IN const VOID *TxBuf,
  IN UINTN       TxSize
  )
{
  const PMIC_GLINK_HEADER_TYPE *Req = TxBuf;
  EFI_STATUS Status = EFI_NOT_READY;
  glink_err_type Ret = GLINK_STATUS_FAILURE;
  UINT32 ElapsedUs = 0U;
  EFI_TPL OrigTpl;
  BOOLEAN Sent = FALSE;

  if (TxBuf == NULL || TxSize < sizeof (*Req) || TxSize > sizeof (mRpc.Data)) {
    return EFI_INVALID_PARAMETER;
  }
  if (mAtRuntime) {
    return EFI_NOT_READY;
  }
  if (!mClosing && !mQuarantined && !mRpc.Active &&
      (!mCtx.IsPmicChannelOpen || mChannelHandle == NULL || !mCtx.IsPmicLinkUp)) {
    (VOID)PmicGlinkConnectInternal ();
  }
  OrigTpl = gBS->RaiseTPL (TPL_CALLBACK);
  if (mAtRuntime || mClosing || mRpc.Active || mQuarantined || mGlink == NULL ||
      mChannelHandle == NULL || !mCtx.IsPmicChannelOpen || !mCtx.IsPmicLinkUp) {
    goto Done;
  }
  ++mTicket;
  CopyMem (mRpc.Data, TxBuf, TxSize);
  mRpc.Length = TxSize;
  mRpc.Status = EFI_NOT_READY;
  mCtx.TxDone = FALSE;
  mCtx.RxNotified = FALSE;
  mRpc.Active = TRUE;
  // One bounded 300 ms budget covers submission and both completions, polling BEFORE sleeping.
  Status = EFI_TIMEOUT;
  for (;;) {
    UINT32 StepUs;
    if (!mCtx.IsPmicLinkUp || !mCtx.IsPmicChannelOpen || mChannelHandle == NULL ||
        !mRpc.Active || mAtRuntime) {
      Status = EFI_DEVICE_ERROR;
      break;
    }
    if (!Sent) {
      EFI_STATUS TxSt;
      mRpc.Awaiting = TRUE;
      Ret = GLINK_STATUS_FAILURE;
      TxSt = mGlink->GlinkTx (mChannelHandle, (VOID *)mTicket,
                              mRpc.Data, TxSize, GLINK_TX_NO_OPTIONS, &Ret);
      Sent = !EFI_ERROR (TxSt) && Ret == GLINK_STATUS_SUCCESS;
      if (!Sent) {
        mRpc.Awaiting = FALSE;
        mCtx.TxDone = FALSE;
        mCtx.RxNotified = FALSE;
        if (Ret != GLINK_STATUS_NO_REMOTE_INTENT_FOUND &&
            Ret != GLINK_STATUS_CH_TX_BUSY &&
            Ret != GLINK_STATUS_OUT_OF_RESOURCES) {
          Status = EFI_DEVICE_ERROR;
          break;
        }
        if (ElapsedUs >= NP05J_PMIC_TX_RETRY_US) {
          Status = EFI_DEVICE_ERROR;
          break;
        }
      }
    }
    if (Sent && mCtx.TxDone) {
      if (Req->msg_type == PMIC_GLINK_MSG_TYPE_NOTIFICATION) {
        Status = EFI_SUCCESS;
        break;
      }
      if (mCtx.RxNotified) {
        Status = mRpc.Status;
        break;
      }
    }
    if (mChannelHandle == NULL || !mCtx.IsPmicChannelOpen) {
      Status = EFI_DEVICE_ERROR;
      break;
    }
    (VOID)mGlink->GlinkRxPoll (mChannelHandle, &Ret);
    if (Sent && mCtx.TxDone) {
      if (Req->msg_type == PMIC_GLINK_MSG_TYPE_NOTIFICATION) {
        Status = EFI_SUCCESS;
        break;
      }
      if (mCtx.RxNotified) {
        Status = mRpc.Status;
        break;
      }
    }
    if (ElapsedUs >= NP05J_PMIC_RPC_WAIT_US) {
      break;
    }
    StepUs = PmicGlinkStepDelayUs (ElapsedUs);
    (VOID)MicroSecondDelay (StepUs);
    ElapsedUs += StepUs;
  }
  mRpc.Active   = FALSE;
  mRpc.Awaiting = FALSE;
  if (EFI_ERROR (Status) && (!mCtx.RxNotified || !mCtx.TxDone || !mCtx.IsPmicChannelOpen)) {
    PmicGlinkDisconnectInternal (FALSE);
  }
Done:
  gBS->RestoreTPL (OrigTpl);
  return Status;
}

/* ============================================================================
 * 23-Slot EFI_PMIC_GLINK_PROTOCOL (NO `This` pointer per Qualcomm ABI)
 * ============================================================================ */

STATIC EFI_STATUS EFIAPI ProtoUcsiReadBuffer (OUT UINT8 **ppReadBuffer, IN UINT8 Size)
{
  ucsi_read_buffer_resp_msg Req;
  EFI_STATUS                Status;
  UINTN                     CopyLen;

  if (ppReadBuffer == NULL || *ppReadBuffer == NULL || Size == 0U) {
    return EFI_INVALID_PARAMETER;
  }

  ZeroMem (&Req, sizeof (Req));
  Req.header.msg_owner = PMIC_GLINK_MSG_OWNER_USB_TYPE_C;
  Req.header.msg_type  = PMIC_GLINK_MSG_TYPE_REQ_RESP;
  Req.header.opcode    = UCSI_READ_BUFFER_REQ;

  Status = PmicGlinkSyncSendReceive (&Req, sizeof (Req));
  if (!EFI_ERROR (Status)) {
    CopyLen = ((UINTN)Size < UCSI_BUFFER_SIZE) ? (UINTN)Size : UCSI_BUFFER_SIZE;
    CopyMem (*ppReadBuffer, mCtx.UcsiDataBuffer, CopyLen);
  }
  return Status;
}

STATIC EFI_STATUS EFIAPI ProtoUcsiWriteBuffer (IN UINT8 *pWriteBuffer, IN UINT8 Size)
{
  ucsi_write_buffer_req_msg Req;
  EFI_STATUS                Status;
  UINTN                     CopyLen;

  if (pWriteBuffer == NULL || Size == 0U || Size > UCSI_BUFFER_SIZE) {
    return EFI_INVALID_PARAMETER;
  }

  mCtx.UcsiDataWritten = FALSE;
  ZeroMem (&Req, sizeof (Req));
  Req.header.msg_owner = PMIC_GLINK_MSG_OWNER_USB_TYPE_C;
  Req.header.msg_type  = PMIC_GLINK_MSG_TYPE_REQ_RESP;
  Req.header.opcode    = UCSI_WRITE_BUFFER_REQ;
  CopyLen              = (UINTN)Size;
  CopyMem (Req.write_buffer, pWriteBuffer, CopyLen);

  Status = PmicGlinkSyncSendReceive (&Req, sizeof (Req));
  if (!EFI_ERROR (Status) && mCtx.UcsiDataWritten) {
    return EFI_SUCCESS;
  }
  return EFI_ERROR (Status) ? Status : EFI_DEVICE_ERROR;
}

STATIC EFI_STATUS EFIAPI ProtoUsbcReadBuffer (IN OUT UINT8 **ppReadBuffer, IN UINT8 Size)
{
  usbc_read_buffer_resp_msg Req;
  EFI_STATUS                Status;
  UINTN                     CopyLen;

  if (ppReadBuffer == NULL || *ppReadBuffer == NULL || Size == 0U) {
    return EFI_INVALID_PARAMETER;
  }

  ZeroMem (&Req, sizeof (Req));
  Req.header.msg_owner = PMIC_GLINK_MSG_OWNER_USBC_PAN;
  Req.header.msg_type  = PMIC_GLINK_MSG_TYPE_REQ_RESP;
  Req.header.opcode    = USBC_CMD_READ_REQ;

  Status = PmicGlinkSyncSendReceive (&Req, sizeof (Req));
  if (!EFI_ERROR (Status)) {
    CopyLen = ((UINTN)Size < USBC_READ_BUFFER_SIZE) ? (UINTN)Size : USBC_READ_BUFFER_SIZE;
    CopyMem (*ppReadBuffer, mCtx.UsbcDataBuffer, CopyLen);
  }
  return Status;
}

STATIC EFI_STATUS EFIAPI ProtoUsbcWriteBuffer (IN UINT8 *pWriteBuffer, IN UINT8 Size)
{
  usbc_write_buffer_req_msg Req;
  EFI_STATUS                Status;
  UINTN                     CopyLen;

  if (pWriteBuffer == NULL || Size == 0U || Size > USBC_WRITE_BUFFER_SIZE) {
    return EFI_INVALID_PARAMETER;
  }

  mCtx.UsbcDataWritten = FALSE;
  ZeroMem (&Req, sizeof (Req));
  Req.header.msg_owner = PMIC_GLINK_MSG_OWNER_USBC_PAN;
  Req.header.msg_type  = PMIC_GLINK_MSG_TYPE_REQ_RESP;
  Req.header.opcode    = USBC_CMD_WRITE_REQ;
  CopyLen              = (UINTN)Size;
  CopyMem (Req.write_buffer, pWriteBuffer, CopyLen);

  Status = PmicGlinkSyncSendReceive (&Req, sizeof (Req));
  if (!EFI_ERROR (Status) && mCtx.UsbcDataWritten) {
    return EFI_SUCCESS;
  }
  return EFI_ERROR (Status) ? Status : EFI_DEVICE_ERROR;
}

STATIC EFI_STATUS EFIAPI ProtoGetBatteryCount (OUT UINT32 *BatteryCount)
{
  batt_mngr_get_batt_id_resp_msg Req;
  EFI_STATUS                     Status;

  if (BatteryCount == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  ZeroMem (&Req, sizeof (Req));
  Req.header.msg_owner = PMIC_GLINK_MSG_OWNER_CHARGER;
  Req.header.msg_type  = PMIC_GLINK_MSG_TYPE_REQ_RESP;
  Req.header.opcode    = BATT_MNGR_GET_BATT_ID_REQ;

  Status = PmicGlinkSyncSendReceive (&Req, sizeof (Req));
  if (!EFI_ERROR (Status)) {
    *BatteryCount = mCtx.BatteryCount;
  }
  return Status;
}

STATIC EFI_STATUS EFIAPI ProtoGetBatteryStatus (IN UINT32 BatteryIndex, OUT EFI_PM_GLINK_BATT_STATUS_INFO *pBattStsInfo)
{
  batt_mngr_get_charger_status_req_msg Req;
  EFI_STATUS                           Status;

  if (pBattStsInfo == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  if (mCtx.LatestFullCapacity == 0U) {
    batt_mngr_get_battery_information_req_msg InfoReq;
    ZeroMem (&InfoReq, sizeof (InfoReq));
    InfoReq.header.msg_owner = PMIC_GLINK_MSG_OWNER_CHARGER;
    InfoReq.header.msg_type  = PMIC_GLINK_MSG_TYPE_REQ_RESP;
    InfoReq.header.opcode    = BATT_MNGR_GET_BATTERY_INFORMATION_REQ;
    InfoReq.battery_id       = BatteryIndex;
    Status = PmicGlinkSyncSendReceive (&InfoReq, sizeof (InfoReq));
    if (EFI_ERROR (Status)) {
      return Status;
    }
  }

  ZeroMem (&Req, sizeof (Req));
  Req.header.msg_owner = PMIC_GLINK_MSG_OWNER_CHARGER;
  Req.header.msg_type  = PMIC_GLINK_MSG_TYPE_REQ_RESP;
  Req.header.opcode    = BATT_MNGR_GET_CHARGER_STATUS_REQ;
  Req.battery_id       = BatteryIndex;

  Status = PmicGlinkSyncSendReceive (&Req, sizeof (Req));
  if (!EFI_ERROR (Status)) {
    pBattStsInfo->StateOfCharge         = mCtx.BatteryPercentage;
    pBattStsInfo->StateOfChargeCentiPct = mCtx.BatteryPercentageCentiPct;
    pBattStsInfo->ChargeCurrent         = mCtx.Ibatt;
    pBattStsInfo->BatteryVoltage        = (INT32)mCtx.Vbatt;
    pBattStsInfo->BatteryTemperature    = mCtx.BatteryTemperature;
    pBattStsInfo->PowerState            = mCtx.PowerState;
    pBattStsInfo->ChargingSource        = mCtx.ChargingSource;
  }
  return Status;
}

STATIC EFI_STATUS EFIAPI ProtoIsBatteryPresent (IN UINT32 BatteryIndex, OUT BOOLEAN *pBatteryPresent)
{
  UINT32     Count = 0U;
  EFI_STATUS Status;

  if (pBatteryPresent == NULL) {
    return EFI_INVALID_PARAMETER;
  }
  *pBatteryPresent = FALSE;

  Status = ProtoGetBatteryCount (&Count);
  if (!EFI_ERROR (Status)) {
    *pBatteryPresent = (Count > BatteryIndex) ? TRUE : FALSE;
  }
  return Status;
}

STATIC EFI_STATUS EFIAPI ProtoConnect (VOID)
{
  return PmicGlinkConnectInternal ();
}

STATIC EFI_STATUS EFIAPI ProtoLinkStatus (OUT EFI_PM_GLINK_LINK_STATUS *PmicGLinkStatus)
{
  if (PmicGLinkStatus == NULL) {
    return EFI_INVALID_PARAMETER;
  }
  PmicGLinkStatus->IsPMICChannelOpen = mCtx.IsPmicChannelOpen;
  return EFI_SUCCESS;
}

STATIC EFI_STATUS EFIAPI ProtoCpdlogConnect (VOID)
{
  return EFI_UNSUPPORTED;
}

STATIC EFI_STATUS EFIAPI ProtoCpdlogLinkStatus (OUT EFI_PM_GLINK_LINK_STATUS *PmicGLinkStatus)
{
  if (PmicGLinkStatus == NULL) {
    return EFI_INVALID_PARAMETER;
  }
  PmicGLinkStatus->IsPMICChannelOpen = FALSE;
  return EFI_SUCCESS;
}

STATIC EFI_STATUS EFIAPI ProtoCpdlogSetProperties (IN UINT64 Categories, IN UINT32 Level)
{
  (VOID)Categories;
  (VOID)Level;
  return EFI_UNSUPPORTED;
}

STATIC EFI_STATUS EFIAPI ProtoCpdlogGetBuffer (IN UINT32 MaxLogSize, OUT CHAR8 *ReceivedBuffer)
{
  (VOID)MaxLogSize;
  if (ReceivedBuffer != NULL && MaxLogSize > 0U) {
    ReceivedBuffer[0] = '\0';
  }
  return EFI_UNSUPPORTED;
}

STATIC EFI_STATUS EFIAPI ProtoCpdlogGetQbgDump (
  OUT UINT32 *ReceivedQbgDumpSize,
  OUT UINT32 *ReceivedQbgDump,
  IN  UINT32  BatteryCellId,
  IN  UINT8   QbgDumpSelection
  )
{
  (VOID)BatteryCellId;
  (VOID)QbgDumpSelection;
  if (ReceivedQbgDumpSize != NULL) {
    *ReceivedQbgDumpSize = 0U;
  }
  (VOID)ReceivedQbgDump;
  return EFI_UNSUPPORTED;
}

STATIC EFI_STATUS EFIAPI ProtoGetBatteryStatusExt (OUT UINT32 *BatteryOcv)
{
  power_supply_property_req_msg Req;
  EFI_STATUS                    Status;

  if (BatteryOcv == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  ZeroMem (&Req, sizeof (Req));
  Req.header.msg_owner = PMIC_GLINK_MSG_OWNER_CHARGER;
  Req.header.msg_type  = PMIC_GLINK_MSG_TYPE_REQ_RESP;
  Req.header.opcode    = BATT_MNGR_POWER_SUPPLY_GET_REQ;
  Req.property_id      = POWER_SUPPLY_OCV;

  Status = PmicGlinkSyncSendReceive (&Req, sizeof (Req));
  if (!EFI_ERROR (Status)) {
    *BatteryOcv = mCtx.BatteryOcv;
  }
  return Status;
}

STATIC EFI_STATUS EFIAPI ProtoDisconnect (VOID)
{
  PmicGlinkDisconnectInternal (TRUE);
  return EFI_SUCCESS;
}

STATIC EFI_STATUS EFIAPI ProtoCpdlogDisconnect (VOID)
{
  return EFI_SUCCESS;
}

STATIC EFI_STATUS EFIAPI ProtoGetChargerPower (OUT EFI_PM_GLINK_CHARGER_POWER *pChargerPower)
{
  battman_get_charger_power_req_msg Req;
  EFI_STATUS                        Status;

  if (pChargerPower == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  ZeroMem (&Req, sizeof (Req));
  Req.header.msg_owner = PMIC_GLINK_MSG_OWNER_CHARGER;
  Req.header.msg_type  = PMIC_GLINK_MSG_TYPE_REQ_RESP;
  Req.header.opcode    = BATT_MNGR_GET_CHARGER_POWER_REQ;

  Status = PmicGlinkSyncSendReceive (&Req, sizeof (Req));
  if (!EFI_ERROR (Status)) {
    pChargerPower->charging_source = mCtx.ChargingSource;
    pChargerPower->voltage_mv      = mCtx.ChargerVoltageMv;
    pChargerPower->current_ma      = mCtx.ChargerCurrentMa;
  }
  return Status;
}

STATIC EFI_STATUS EFIAPI ProtoSendShdnNotification (VOID)
{
  battman_shutdown_notify_msg Req;

  ZeroMem (&Req, sizeof (Req));
  Req.header.msg_owner = PMIC_GLINK_MSG_OWNER_CHARGER;
  Req.header.msg_type  = PMIC_GLINK_MSG_TYPE_NOTIFICATION;
  Req.header.opcode    = BATT_MNGR_NOTIFY_SHUTDOWN;
  Req.notification     = 0U;
  return PmicGlinkSyncSendReceive (&Req, sizeof (Req));
}

STATIC EFI_STATUS EFIAPI ProtoCpdlogGetInitBuffer (IN UINT32 MaxLogSize, OUT CHAR8 *ReceivedBuffer)
{
  (VOID)MaxLogSize;
  if (ReceivedBuffer != NULL && MaxLogSize > 0U) {
    ReceivedBuffer[0] = '\0';
  }
  return EFI_UNSUPPORTED;
}

STATIC EFI_STATUS EFIAPI ProtoOemExtension (IN OUT UINT32 *pDataBuffer, IN UINT8 Size)
{
  battman_oem_send_receive_req_resp_msg Req;
  EFI_STATUS                            Status;
  UINTN                                 WordCount;

  if (pDataBuffer == NULL || Size == 0U || Size > MAX_OEM_PROPERTY_DATA_SIZE) {
    return EFI_INVALID_PARAMETER;
  }

  WordCount = (UINTN)Size;
  mCtx.OemDataWritten = FALSE;
  ZeroMem (&Req, sizeof (Req));
  Req.header.msg_owner = PMIC_GLINK_MSG_OWNER_OEM;
  Req.header.msg_type  = PMIC_GLINK_MSG_TYPE_REQ_RESP;
  Req.header.opcode    = OEM_OPCODE_SEND_RECEIVE_BUFFER;
  Req.data_size        = Size;
  CopyMem (Req.oem_buffer, pDataBuffer, WordCount * sizeof (UINT32));

  Status = PmicGlinkSyncSendReceive (&Req, sizeof (Req));
  if (!EFI_ERROR (Status) && mCtx.OemDataWritten) {
    CopyMem (pDataBuffer, mCtx.OemDataBuffer, WordCount * sizeof (UINT32));
    return EFI_SUCCESS;
  }
  return EFI_ERROR (Status) ? Status : EFI_DEVICE_ERROR;
}

STATIC EFI_STATUS EFIAPI ProtoQcMbRead (OUT UINT8 *pData, OUT UINT8 *Size)
{
  qcmb_read_buffer_req_msg Req;
  EFI_STATUS               Status;

  if (pData == NULL || Size == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  ZeroMem (&Req, sizeof (Req));
  Req.header.msg_owner = PMIC_GLINK_MSG_OWNER_MISC;
  Req.header.msg_type  = PMIC_GLINK_MSG_TYPE_REQ_RESP;
  Req.header.opcode    = QCMB_READ_BUFFER_REQ;

  Status = PmicGlinkSyncSendReceive (&Req, sizeof (Req));
  if (EFI_ERROR (Status) || mCtx.QcMbReqRtnCode != 0U) {
    return EFI_ERROR (Status) ? Status : EFI_DEVICE_ERROR;
  }

  CopyMem (pData, mCtx.QcMbDataBuffer, QCMB_BUFFER_SIZE);
  *Size = QCMB_BUFFER_SIZE;
  return EFI_SUCCESS;
}

STATIC EFI_STATUS EFIAPI ProtoQcMbWrite (IN UINT8 *pData, IN UINT8 Size)
{
  qcmb_write_buffer_req_msg Req;
  EFI_STATUS                Status;
  UINTN                     CopyLen;

  if (pData == NULL || Size == 0U || Size > QCMB_BUFFER_SIZE) {
    return EFI_INVALID_PARAMETER;
  }

  ZeroMem (&Req, sizeof (Req));
  Req.header.msg_owner = PMIC_GLINK_MSG_OWNER_MISC;
  Req.header.msg_type  = PMIC_GLINK_MSG_TYPE_REQ_RESP;
  Req.header.opcode    = QCMB_WRITE_BUFFER_REQ;
  CopyLen              = (UINTN)Size;
  CopyMem (Req.write_buffer, pData, CopyLen);

  Status = PmicGlinkSyncSendReceive (&Req, sizeof (Req));
  if (EFI_ERROR (Status) || mCtx.QcMbReqRtnCode != 0U) {
    return EFI_ERROR (Status) ? Status : EFI_DEVICE_ERROR;
  }
  return EFI_SUCCESS;
}

STATIC EFI_PMIC_GLINK_PROTOCOL mPmicGlinkProtocol = {
  EFI_PMICGLINK_PROTOCOL_REVISION_B,
  ProtoUcsiReadBuffer,
  ProtoUcsiWriteBuffer,
  ProtoUsbcReadBuffer,
  ProtoUsbcWriteBuffer,
  ProtoGetBatteryCount,
  ProtoGetBatteryStatus,
  ProtoIsBatteryPresent,
  ProtoConnect,
  ProtoLinkStatus,
  ProtoCpdlogConnect,
  ProtoCpdlogLinkStatus,
  ProtoCpdlogSetProperties,
  ProtoCpdlogGetBuffer,
  ProtoCpdlogGetQbgDump,
  ProtoGetBatteryStatusExt,
  ProtoDisconnect,
  ProtoCpdlogDisconnect,
  ProtoGetChargerPower,
  ProtoSendShdnNotification,
  ProtoCpdlogGetInitBuffer,
  ProtoOemExtension,
  ProtoQcMbRead,
  ProtoQcMbWrite
};

STATIC
VOID
EFIAPI
OnPmicGlinkResetNotify (
  IN EFI_RESET_TYPE  ResetType,
  IN EFI_STATUS      ResetStatus,
  IN UINTN           DataSize,
  IN VOID           *ResetData OPTIONAL
  )
{
  (VOID)ResetStatus;
  (VOID)DataSize;
  (VOID)ResetData;

  /* Boot-time only (unregistered at BeforeExitBootServices): notify ADSP ChargerPD on
   * shutdown AND cleanly disconnect GLink channel + link-state CB on Shutdown/Warm/Cold
   * reset so ADSP/GLinkDxe never inherit stale callbacks or channels across reboot. */
  if (!mAtRuntime && !mClosing && !mQuarantined) {
    if (ResetType == EfiResetShutdown &&
        mCtx.IsPmicLinkUp &&
        mCtx.IsPmicChannelOpen &&
        mChannelHandle != NULL)
    {
      (VOID)ProtoSendShdnNotification ();
    }
    if (mChannelHandle != NULL || mLinkId.handle != NULL) {
      PmicGlinkDisconnectInternal (TRUE);
    }
  }
}

STATIC
VOID
EFIAPI
OnPmicGlinkResetNotifyAvail (
  IN EFI_EVENT  Event,
  IN VOID      *Context
  )
{
  EFI_RESET_NOTIFICATION_PROTOCOL *ResetNotify = NULL;

  (VOID)Event;
  (VOID)Context;

  if (mAtRuntime) {
    return;
  }

  if (!EFI_ERROR (gBS->LocateProtocol (&gEfiResetNotificationProtocolGuid, NULL, (VOID **)&ResetNotify)) &&
      ResetNotify != NULL && ResetNotify->RegisterResetNotify != NULL)
  {
    (VOID)ResetNotify->RegisterResetNotify (ResetNotify, OnPmicGlinkResetNotify);
  }
}

STATIC
VOID
RegisterPmicGlinkResetNotify (
  VOID
  )
{
  EFI_RESET_NOTIFICATION_PROTOCOL *ResetNotify = NULL;
  EFI_STATUS                       Status;

  Status = gBS->LocateProtocol (&gEfiResetNotificationProtocolGuid, NULL, (VOID **)&ResetNotify);
  if (!EFI_ERROR (Status) && ResetNotify != NULL && ResetNotify->RegisterResetNotify != NULL) {
    (VOID)ResetNotify->RegisterResetNotify (ResetNotify, OnPmicGlinkResetNotify);
    return;
  }

  Status = gBS->CreateEvent (
                  EVT_NOTIFY_SIGNAL,
                  TPL_CALLBACK,
                  OnPmicGlinkResetNotifyAvail,
                  NULL,
                  &mResetNotifyEvt
                  );
  if (!EFI_ERROR (Status) && mResetNotifyEvt != NULL) {
    (VOID)gBS->RegisterProtocolNotify (
                 &gEfiResetNotificationProtocolGuid,
                 mResetNotifyEvt,
                 &mResetNotifyReg
                 );
  }
}

STATIC
VOID
EFIAPI
OnPmicGlinkExitBootServices (
  IN EFI_EVENT  Event,
  IN VOID      *Context
  )
{
  EFI_RESET_NOTIFICATION_PROTOCOL *ResetNotify = NULL;

  (VOID)Event;
  (VOID)Context;
  if (!mAtRuntime) {
    mAtRuntime = TRUE;
    if (!EFI_ERROR (gBS->LocateProtocol (&gEfiResetNotificationProtocolGuid, NULL, (VOID **)&ResetNotify)) &&
        ResetNotify != NULL && ResetNotify->UnregisterResetNotify != NULL)
    {
      (VOID)ResetNotify->UnregisterResetNotify (ResetNotify, OnPmicGlinkResetNotify);
    }
    if (mResetNotifyEvt != NULL) {
      (VOID)gBS->CloseEvent (mResetNotifyEvt);
      mResetNotifyEvt = NULL;
    }
    PmicGlinkDisconnectInternal (TRUE);
  }
}

EFI_STATUS
EFIAPI
Np05jPmicGlinkEntry (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE *SystemTable
  )
{
  EFI_STATUS Status;

  (VOID)ImageHandle;
  (VOID)SystemTable;

  ZeroMem (&mCtx, sizeof (mCtx));
  ZeroMem (&mLinkId, sizeof (mLinkId));
  ZeroMem (&mOpenCfg, sizeof (mOpenCfg));

  Status = gBS->CreateEventEx (EVT_NOTIFY_SIGNAL, TPL_CALLBACK, OnPmicGlinkExitBootServices,
                   NULL, &gEfiEventBeforeExitBootServicesGuid, &mEbsEvent);
  if (EFI_ERROR (Status)) {
    return Status;
  }
  Status = gBS->InstallMultipleProtocolInterfaces (&mProtocolHandle,
                  &gQcomPmicGlinkProtocolGuid, &mPmicGlinkProtocol, NULL);
  if (EFI_ERROR (Status)) {
    gBS->CloseEvent (mEbsEvent);
    return Status;
  }
  RegisterPmicGlinkResetNotify ();
  DEBUG ((DEBUG_WARN, "[Np05jPmicGlinkDxe] Ready (Rev 0x%lx, LazyConnect=1, BootShutdownNotify=1).\n",
    EFI_PMICGLINK_PROTOCOL_REVISION_B));

  return EFI_SUCCESS;
}
