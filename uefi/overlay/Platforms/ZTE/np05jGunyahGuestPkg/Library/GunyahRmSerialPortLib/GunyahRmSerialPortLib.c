/*
 * GunyahRmSerialPortLib.c — EDK2 SerialPortLib over Gunyah Guest RM Console (hvc0)
 *
 * Reads the RM-patched Guest DTB at Mailbox->DtbIpa (default 0x82000000) without heap,
 * discovers /hypervisor/qcom,resource-mgr TX/RX CapIDs & qcom,vmid / qcom,owner-vmid,
 * opens Guest console via VM_CONSOLE_OPEN (0x56000081, vmid=0 = GH_VMID_SELF, matching
 * trustedvm.b01 hvc_gunyah_init @ 0x926aa4), caches state in shared mailbox @ 0x800F0000,
 * and streams all EDK2 SEC/DXE/BDS/Post-EBS output live over hvc0 via VM_CONSOLE_WRITE
 * (0x56000083) + VM_CONSOLE_FLUSH (0x56000084).
 *
 * SPDX-License-Identifier: BSD-2-Clause-Patent
 */
#include <Base.h>
#include <Library/BaseLib.h>
#include <Library/SerialPortLib.h>
#include <GunyahGuestMailbox.h>

#define FDT_MAGIC                    0xD00DFEEDU
#define FDT_BEGIN_NODE               0x00000001U
#define FDT_END_NODE                 0x00000002U
#define FDT_PROP                     0x00000003U
#define FDT_NOP                      0x00000004U
#define FDT_END                      0x00000009U

#define GH_RM_HDR_V1_W2              0x21U
#define GH_RM_MSG_REQ                1U
#define GH_RM_MSG_REPLY              2U
#define GH_RM_RPC_VM_CONSOLE_OPEN    0x56000081U
#define GH_RM_RPC_VM_CONSOLE_WRITE   0x56000083U
#define GH_RM_RPC_VM_CONSOLE_FLUSH   0x56000084U
#define GH_ERR_OK                    0ULL
#define GH_ERR_MSGQ_EMPTY            60ULL
#define GH_ERR_MSGQ_FULL             61ULL

#define GH_VMID_SELF                 0U

#pragma pack(push, 1)
typedef struct _GH_RM_HDR {
  UINT8   ApiVerHdrWords;
  UINT8   MsgTypeFrags;
  UINT16  SeqNum;
  UINT32  MsgId;
} GH_RM_HDR;

typedef struct _GH_CON_COMMON_REQ {
  UINT16  Vmid;
  UINT16  Reserved;
} GH_CON_COMMON_REQ;

typedef struct _GH_CON_WRITE_HDR {
  UINT16  Vmid;
  UINT16  NumBytes;
} GH_CON_WRITE_HDR;
#pragma pack(pop)

STATIC
VOID
ByteCopy (
  OUT UINT8        *Dst,
  IN  CONST UINT8  *Src,
  IN  UINTN        Len
  )
{
  UINTN  i;

  for (i = 0U; i < Len; i++) {
    Dst[i] = Src[i];
  }
}

STATIC
VOID
ByteZero (
  OUT UINT8  *Dst,
  IN  UINTN  Len
  )
{
  UINTN  i;

  for (i = 0U; i < Len; i++) {
    Dst[i] = 0U;
  }
}

STATIC
UINT32
ReadBe32 (
  IN CONST UINT8  *P
  )
{
  return ((UINT32)P[0] << 24) | ((UINT32)P[1] << 16) | ((UINT32)P[2] << 8) | (UINT32)P[3];
}

STATIC
UINT64
ReadBe64 (
  IN CONST UINT8  *P
  )
{
  return ((UINT64)ReadBe32 (P) << 32) | (UINT64)ReadBe32 (P + 4);
}

STATIC
BOOLEAN
MemContainsAscii (
  IN CONST UINT8  *Hay,
  IN UINT32       HayLen,
  IN CONST CHAR8  *Needle
  )
{
  UINT32  NLen = (UINT32)AsciiStrLen (Needle);
  UINT32  i, j;

  if (NLen == 0U || HayLen < NLen) {
    return FALSE;
  }
  for (i = 0U; i <= (HayLen - NLen); i++) {
    BOOLEAN  Match = TRUE;
    for (j = 0U; j < NLen; j++) {
      if (Hay[i + j] != (UINT8)Needle[j]) {
        Match = FALSE;
        break;
      }
    }
    if (Match) {
      return TRUE;
    }
  }
  return FALSE;
}

STATIC
UINT32
SendRmConsoleRpc (
  IN volatile GUNYAH_GUEST_MAILBOX  *Mbox,
  IN UINT32                         MsgId,
  IN CONST VOID                     *Payload,
  IN UINT32                         PayloadLen
  )
{
  UINT8      TxBuf[240];
  UINT8      RxBuf[240];
  GH_RM_HDR  *Hdr;
  UINT16     Seq;
  UINT64     GhErr;
  UINT32     Retry;
  UINT32     RmErr = 0xFFFFFFFFU;

  if (Mbox == NULL || PayloadLen > 232U) {
    return RmErr;
  }

  Seq = (UINT16)(Mbox->SeqNum++);
  if (Mbox->SeqNum == 0U || (Mbox->SeqNum & 0xFFFFU) == 0U) {
    Mbox->SeqNum = 1U;
  }

  ByteZero (TxBuf, sizeof (TxBuf));
  Hdr                 = (GH_RM_HDR *)TxBuf;
  Hdr->ApiVerHdrWords = GH_RM_HDR_V1_W2;
  Hdr->MsgTypeFrags   = GH_RM_MSG_REQ;
  Hdr->SeqNum         = Seq;
  Hdr->MsgId          = MsgId;
  if (PayloadLen > 0U && Payload != NULL) {
    ByteCopy (TxBuf + sizeof (GH_RM_HDR), (CONST UINT8 *)Payload, PayloadLen);
  }

  for (Retry = 0U; Retry < 128U; Retry++) {
    UINT64  NotFull = 0ULL;
    GhErr = GunyahGuestHcallMsgqSend (
              Mbox->RmTxCapId,
              sizeof (GH_RM_HDR) + PayloadLen,
              TxBuf,
              1U,
              &NotFull
              );
    if (GhErr == GH_ERR_OK) {
      break;
    }
    if (GhErr != GH_ERR_MSGQ_FULL && GhErr != 2ULL && GhErr != 14ULL) {
      return (UINT32)GhErr;
    }
    CpuPause ();
  }

  /* Drain RM reply matching our SeqNum/MsgId */
  for (Retry = 0U; Retry < 4000U; Retry++) {
    UINT64  RecvSz   = 0ULL;
    UINT64  NotEmpty = 0ULL;
    GhErr = GunyahGuestHcallMsgqRecv (Mbox->RmRxCapId, RxBuf, sizeof (RxBuf), &RecvSz, &NotEmpty);
    if (GhErr == GH_ERR_OK) {
      if (RecvSz >= sizeof (GH_RM_HDR)) {
        CONST GH_RM_HDR  *Rh = (CONST GH_RM_HDR *)RxBuf;
        if ((Rh->MsgTypeFrags & 0x3U) == GH_RM_MSG_REPLY && Rh->SeqNum == Seq && Rh->MsgId == MsgId) {
          if (RecvSz >= 12U) {
            RmErr = (UINT32)RxBuf[8] |
                    ((UINT32)RxBuf[9] << 8) |
                    ((UINT32)RxBuf[10] << 16) |
                    ((UINT32)RxBuf[11] << 24);
          } else {
            RmErr = 0U;
          }
          break;
        }
      }
    } else if (GhErr == GH_ERR_MSGQ_EMPTY) {
      CpuPause ();
    } else {
      break;
    }
  }
  return RmErr;
}

STATIC
VOID
ParseGuestDtbForRmCaps (
  IN OUT volatile GUNYAH_GUEST_MAILBOX  *Mbox
  )
{
  UINT64       DtbAddr = Mbox->DtbIpa;
  CONST UINT8  *Fdt;
  UINT32       TotalSz, OffStruct, OffStrings, SzStruct;
  UINT32       Pos;
  BOOLEAN      InRmNode        = FALSE;
  BOOLEAN      InVmIdNode      = FALSE;
  UINT64       PendingRegTx    = 0ULL;
  UINT64       PendingRegRx    = 0ULL;
  BOOLEAN      HasPendingReg   = FALSE;
  UINT32       PendingVmid     = 0U;
  UINT32       PendingOwner    = 0U;
  BOOLEAN      HasPendingOwner = FALSE;

  if (DtbAddr < 0x80000000ULL || DtbAddr >= 0x90000000ULL) {
    DtbAddr = GUNYAH_GUEST_DEFAULT_DTB_IPA;
  }
  Fdt = (CONST UINT8 *)(UINTN)DtbAddr;
  if (ReadBe32 (Fdt) != FDT_MAGIC) {
    Fdt = (CONST UINT8 *)(UINTN)GUNYAH_GUEST_DEFAULT_DTB_IPA;
    if (ReadBe32 (Fdt) != FDT_MAGIC) {
      return;
    }
    Mbox->DtbIpa = GUNYAH_GUEST_DEFAULT_DTB_IPA;
  }

  TotalSz    = ReadBe32 (Fdt + 4);
  OffStruct  = ReadBe32 (Fdt + 8);
  OffStrings = ReadBe32 (Fdt + 12);
  SzStruct   = ReadBe32 (Fdt + 36);
  if (TotalSz < 64U || TotalSz > 0x100000U || (OffStruct + SzStruct) > TotalSz) {
    return;
  }

  Mbox->OwnerVmid = 3U;
  Pos             = OffStruct;

  while (Pos + 4U <= (OffStruct + SzStruct)) {
    UINT32  Token = ReadBe32 (Fdt + Pos);
    Pos += 4U;

    if (Token == FDT_BEGIN_NODE) {
      CONST CHAR8  *NodeName = (CONST CHAR8 *)(Fdt + Pos);
      UINT32       NameLen   = (UINT32)AsciiStrLen (NodeName);
      InRmNode        = (AsciiStrStr (NodeName, "resource-mgr") != NULL ||
                         AsciiStrStr (NodeName, "resource-manager") != NULL);
      InVmIdNode      = (AsciiStrStr (NodeName, "vm-id") != NULL ||
                         AsciiStrStr (NodeName, "vmid") != NULL ||
                         AsciiStrStr (NodeName, "gunyah-vm") != NULL);
      HasPendingReg   = FALSE;
      HasPendingOwner = FALSE;
      PendingRegTx    = 0ULL;
      PendingRegRx    = 0ULL;
      PendingVmid     = 0U;
      PendingOwner    = 0U;
      Pos            += (NameLen + 1U + 3U) & ~3U;
    } else if (Token == FDT_PROP) {
      UINT32       PropLen;
      UINT32       NameOff;
      CONST CHAR8  *PropName;
      CONST UINT8  *PropVal;

      if (Pos + 8U > (OffStruct + SzStruct)) {
        break;
      }
      PropLen  = ReadBe32 (Fdt + Pos);
      NameOff  = ReadBe32 (Fdt + Pos + 4);
      Pos     += 8U;
      if ((OffStrings + NameOff) >= TotalSz || (Pos + PropLen) > (OffStruct + SzStruct)) {
        break;
      }
      PropName = (CONST CHAR8 *)(Fdt + OffStrings + NameOff);
      PropVal  = Fdt + Pos;

      if (AsciiStrCmp (PropName, "compatible") == 0) {
        if (MemContainsAscii (PropVal, PropLen, "gunyah-resource-manager") ||
            MemContainsAscii (PropVal, PropLen, "qcom,resource-manager")) {
          InRmNode = TRUE;
        }
        if (MemContainsAscii (PropVal, PropLen, "gunyah-vm-id") ||
            MemContainsAscii (PropVal, PropLen, "haven-vm-id")) {
          InVmIdNode = TRUE;
        }
      } else if (AsciiStrCmp (PropName, "reg") == 0 && PropLen >= 16U) {
        PendingRegTx  = ReadBe64 (PropVal);
        PendingRegRx  = ReadBe64 (PropVal + 8);
        HasPendingReg = TRUE;
      } else if (AsciiStrCmp (PropName, "qcom,vmid") == 0 && PropLen == 4U) {
        PendingVmid = ReadBe32 (PropVal);
      } else if (AsciiStrCmp (PropName, "qcom,owner-vmid") == 0 && PropLen == 4U) {
        PendingOwner    = ReadBe32 (PropVal);
        HasPendingOwner = TRUE;
      }

      if (InRmNode && HasPendingReg && PendingRegTx != 0ULL && PendingRegRx != 0ULL) {
        Mbox->RmTxCapId = PendingRegTx;
        Mbox->RmRxCapId = PendingRegRx;
      }
      if (InVmIdNode) {
        if (PendingVmid != 0U) {
          Mbox->GuestVmid = PendingVmid;
        }
        if (HasPendingOwner) {
          Mbox->OwnerVmid = PendingOwner;
        }
      }

      Pos += (PropLen + 3U) & ~3U;
    } else if (Token == FDT_END_NODE) {
      InRmNode   = FALSE;
      InVmIdNode = FALSE;
    } else if (Token == FDT_NOP) {
      continue;
    } else {
      break;
    }
  }

  if (Mbox->RmTxCapId != 0ULL && Mbox->RmRxCapId != 0ULL) {
    UINT64            Ident[4] = { 0, 0, 0, 0 };
    GH_CON_COMMON_REQ OpenReq;

    GunyahGuestHcallIdentify (Ident);
    Mbox->ApiInfo = Ident[0];
    if (Mbox->SeqNum == 0U) {
      Mbox->SeqNum = 1U;
    }

    /* Open Guest's own Gunyah RM console (Vmid=0 = GH_VMID_SELF, matching trustedvm.b01 @ 0x926aa4) */
    OpenReq.Vmid         = GH_VMID_SELF;
    OpenReq.Reserved     = 0U;
    Mbox->ConsoleOpenErr = SendRmConsoleRpc (Mbox, GH_RM_RPC_VM_CONSOLE_OPEN, &OpenReq, sizeof (OpenReq));
    Mbox->ConsoleVmid    = GH_VMID_SELF;

    /* Verify whether VM_CONSOLE_WRITE accepts Vmid=0 (SELF) or OwnerVmid (3) after OPEN(0) */
    {
      UINT8             Probe[8];
      GH_CON_WRITE_HDR  *Pwh = (GH_CON_WRITE_HDR *)Probe;
      UINT32            WrErr;
      Pwh->Vmid     = GH_VMID_SELF;
      Pwh->NumBytes = 1U;
      Probe[4]      = '\n';
      WrErr         = SendRmConsoleRpc (Mbox, GH_RM_RPC_VM_CONSOLE_WRITE, Probe, 5U);
      if (WrErr != 0U) {
        Pwh->Vmid = (UINT16)Mbox->OwnerVmid;
        if (SendRmConsoleRpc (Mbox, GH_RM_RPC_VM_CONSOLE_WRITE, Probe, 5U) == 0U) {
          Mbox->ConsoleVmid = Mbox->OwnerVmid;
        }
      }
    }

    Mbox->RmReady = 1U;
  }
}

STATIC
volatile GUNYAH_GUEST_MAILBOX *
EnsureRmMailboxReady (
  VOID
  )
{
  volatile GUNYAH_GUEST_MAILBOX  *Mbox = (volatile GUNYAH_GUEST_MAILBOX *)(UINTN)GUNYAH_GUEST_MAILBOX_IPA;

  if (Mbox->RmReady == 1U && Mbox->RmTxCapId != 0ULL && Mbox->RmRxCapId != 0ULL) {
    return Mbox;
  }
  ParseGuestDtbForRmCaps (Mbox);
  return (Mbox->RmReady == 1U) ? Mbox : NULL;
}

VOID
EFIAPI
GunyahRmConsoleFlush (
  VOID
  )
{
  volatile GUNYAH_GUEST_MAILBOX  *Mbox = EnsureRmMailboxReady ();
  GH_CON_COMMON_REQ              Req;

  if (Mbox == NULL) {
    return;
  }
  Req.Vmid     = (UINT16)Mbox->ConsoleVmid;
  Req.Reserved = 0U;
  (VOID)SendRmConsoleRpc (Mbox, GH_RM_RPC_VM_CONSOLE_FLUSH, &Req, sizeof (Req));
}

RETURN_STATUS
EFIAPI
SerialPortInitialize (
  VOID
  )
{
  (VOID)EnsureRmMailboxReady ();
  return RETURN_SUCCESS;
}

UINTN
EFIAPI
SerialPortWrite (
  IN UINT8  *Buffer,
  IN UINTN  NumberOfBytes
  )
{
  volatile GUNYAH_GUEST_MAILBOX  *Mbox;
  UINTN                          Off        = 0U;
  BOOLEAN                        SawNewline = FALSE;

  if (Buffer == NULL || NumberOfBytes == 0U) {
    return 0U;
  }

  Mbox = EnsureRmMailboxReady ();
  if (Mbox == NULL) {
    return NumberOfBytes;
  }

  while (Off < NumberOfBytes) {
    UINT8             Pkt[232];
    GH_CON_WRITE_HDR  *Wh    = (GH_CON_WRITE_HDR *)Pkt;
    UINTN             Chunk  = NumberOfBytes - Off;
    UINTN             i;

    if (Chunk > 220U) {
      Chunk = 220U;
    }
    Wh->Vmid     = (UINT16)Mbox->ConsoleVmid;
    Wh->NumBytes = (UINT16)Chunk;
    ByteCopy (Pkt + sizeof (*Wh), Buffer + Off, Chunk);

    for (i = 0U; i < Chunk; i++) {
      if (Buffer[Off + i] == '\n') {
        SawNewline = TRUE;
      }
    }

    (VOID)SendRmConsoleRpc (Mbox, GH_RM_RPC_VM_CONSOLE_WRITE, Pkt, (UINT32)(sizeof (*Wh) + Chunk));
    Off += Chunk;
  }

  if (SawNewline) {
    GunyahRmConsoleFlush ();
  }
  return NumberOfBytes;
}

UINTN
EFIAPI
SerialPortRead (
  OUT UINT8  *Buffer,
  IN  UINTN  NumberOfBytes
  )
{
  return 0U;
}

BOOLEAN
EFIAPI
SerialPortPoll (
  VOID
  )
{
  return FALSE;
}

RETURN_STATUS
EFIAPI
SerialPortSetControl (
  IN UINT32  Control
  )
{
  return RETURN_SUCCESS;
}

RETURN_STATUS
EFIAPI
SerialPortGetControl (
  OUT UINT32  *Control
  )
{
  if (Control != NULL) {
    *Control = 0U;
  }
  return RETURN_SUCCESS;
}

RETURN_STATUS
EFIAPI
SerialPortSetAttributes (
  IN OUT UINT64              *BaudRate,
  IN OUT UINT32              *ReceiveFifoDepth,
  IN OUT UINT32              *Timeout,
  IN OUT EFI_PARITY_TYPE     *Parity,
  IN OUT UINT8               *DataBits,
  IN OUT EFI_STOP_BITS_TYPE  *StopBits
  )
{
  return RETURN_SUCCESS;
}
