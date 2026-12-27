/*
 * GunyahGuestMailbox.h — Shared Guest EL1 BootShim <-> EDK2 SEC <-> DXE <-> Post-EBS Mailbox
 * Fixed IPA: 0x800F0000 (4 KiB EfiReservedMemoryType inside Gunyah Guest RAM 0x80000000..0x84000000)
 *
 * SPDX-License-Identifier: BSD-2-Clause-Patent
 */
#ifndef NP05J_GUNYAH_GUEST_MAILBOX_H_
#define NP05J_GUNYAH_GUEST_MAILBOX_H_

#include <Uefi.h>

#define GUNYAH_GUEST_MAILBOX_IPA      0x800F0000ULL
#define GUNYAH_GUEST_MAILBOX_MAGIC    0x46455547U /* "GUEF" LE */
#define GUNYAH_GUEST_DEFAULT_DTB_IPA  0x82000000ULL
#define GUNYAH_GUEST_POST_EBS_MARKER  0x4542534FU /* "EBSO" LE */

#pragma pack(push, 1)
typedef struct _GUNYAH_GUEST_MAILBOX {
  UINT32  Magic;              /* +0x00: "GUEF" written by GunyahGuestBootShim.S */
  UINT32  CurrentEl;          /* +0x04: CurrentEL >> 2 at BootShim entry */
  UINT64  DtbIpa;             /* +0x08: Incoming x0 from Gunyah EL2 (RM-patched Guest DTB IPA) */
  UINT64  MidrEl1;            /* +0x10: MIDR_EL1 (Oryon 0x000f0480) */
  UINT64  CntfrqEl0;          /* +0x18: CNTFRQ_EL0 (19200000 Hz) */
  UINT64  RmTxCapId;          /* +0x20: Guest RM MsgQ TX CapID from /hypervisor/qcom,resource-mgr */
  UINT64  RmRxCapId;          /* +0x28: Guest RM MsgQ RX CapID from /hypervisor/qcom,resource-mgr */
  UINT32  GuestVmid;          /* +0x30: qcom,vmid (e.g. 0x80 = 128) */
  UINT32  OwnerVmid;          /* +0x34: qcom,owner-vmid (3 = HLOS/Windows) */
  UINT32  RmReady;            /* +0x38: 1 once GunyahRmSerialPortLib resolved Tx/Rx caps */
  UINT32  SeqNum;             /* +0x3C: Monotonic RM RPC sequence counter across SEC/DXE/Post-EBS */
  UINT64  ApiInfo;            /* +0x40: HVC #0x6000 ApiInfo */
  UINT32  EbsCallbackFired;   /* +0x48: Set to 1 inside EVT_SIGNAL_EXIT_BOOT_SERVICES */
  UINT32  PostEbsMarker;      /* +0x4C: Set to 0x4542534F ("EBSO") by Post-EBS stage */
  UINT32  ConsoleVmid;        /* +0x50: Active VMID for VM_CONSOLE_WRITE/FLUSH (0=SELF) */
  UINT32  ConsoleOpenErr;     /* +0x54: RM error code from VM_CONSOLE_OPEN(0) */
} GUNYAH_GUEST_MAILBOX;
#pragma pack(pop)

/* Low-level Gunyah EL2 HVC64 / PSCI SMC helpers (GunyahGuestHcall.S) */
VOID
EFIAPI
GunyahGuestHcallIdentify (
  OUT UINT64  Out[4]
  );

UINT64
EFIAPI
GunyahGuestHcallMsgqSend (
  IN  UINT64      TxCapId,
  IN  UINT64      Size,
  IN  CONST VOID  *Buf,
  IN  UINT32      SendFlags,
  OUT UINT64      *NotFull OPTIONAL
  );

UINT64
EFIAPI
GunyahGuestHcallMsgqRecv (
  IN  UINT64  RxCapId,
  OUT VOID    *Buf,
  IN  UINT64  MaxSize,
  OUT UINT64  *RecvSize OPTIONAL,
  OUT UINT64  *NotEmpty OPTIONAL
  );

VOID
EFIAPI
GunyahGuestPsciSystemOff (
  VOID
  );

VOID
EFIAPI
GunyahRmConsoleFlush (
  VOID
  );

#endif
