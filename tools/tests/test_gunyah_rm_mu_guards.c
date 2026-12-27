/*
 * Real-Source ASan + UBSan Host Unit Tests for Live Mu-Silicium GunyahRmDxe.c
 * Verifies MU-1, MU-3, MU-4, and MU-6 directly against the production C source
 * compiled with -DNP05J_HOST_TEST.
 */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <Protocol/Np05jGunyahRm.h>
#include "Np05jSunpWsl2GuestDtb.h"

extern VOID
GunyahRmHostSetTestState (
  IN BOOLEAN                   IsActive,
  IN CONST GUNYAH_RM_DT_INFO  *RmDt
  );

extern EFI_STATUS
GunyahRmDecodeHypResourcesReply (
  IN     INT32                          RmErr,
  OUT    INT32                         *OutRmError OPTIONAL,
  IN     CONST UINT8                   *RawBuf,
  IN     UINTN                          RawLen,
  OUT    GUNYAH_RM_HYP_RESOURCE_ENTRY  *Entries,
  IN OUT UINTN                         *EntryCount
  );

extern BOOLEAN
GunyahAlignWbRangeChecked (
  IN  UINT64   Base,
  IN  UINT64   Length,
  OUT UINT64  *OutPageBase,
  OUT UINT64  *OutPageLen
  );

/* ---- Mock HVC64 / Host Hooks ---- */
typedef struct {
  UINT8   Data[GUNYAH_MSGQ_MAX_MSG_SIZE];
  UINT64  ReportedSize;
  UINT64  RetErr;
} MOCK_RX_FRAME;

static MOCK_RX_FRAME  gRxQueue[32];
static UINTN          gRxHead = 0;
static UINTN          gRxTail = 0;
static UINT16         gLastTxSeq = 0;
static UINT32         gLastTxMsgId = 0;

static void MockResetQueue (void) {
  gRxHead = 0;
  gRxTail = 0;
  gLastTxSeq = 0;
  gLastTxMsgId = 0;
}

static void MockPushRx (const void *Frame, size_t CopyLen, UINT64 ReportedSize, UINT64 RetErr) {
  assert (gRxTail < 32);
  memset (&gRxQueue[gRxTail], 0, sizeof (gRxQueue[gRxTail]));
  if (Frame != NULL && CopyLen > 0) {
    assert (CopyLen <= sizeof (gRxQueue[gRxTail].Data));
    memcpy (gRxQueue[gRxTail].Data, Frame, CopyLen);
  }
  gRxQueue[gRxTail].ReportedSize = ReportedSize;
  gRxQueue[gRxTail].RetErr       = RetErr;
  gRxTail++;
}

VOID EFIAPI GunyahHcallIdentify (OUT GUNYAH_IDENTIFY_RESULT *Out) {
  memset (Out, 0, sizeof (*Out));
  Out->ApiInfo = GUNYAH_API_INFO_EXPECTED_PAKALA;
}

UINT64 EFIAPI GunyahHcallMsgqSend (
  IN  UINT64       TxCapId,
  IN  UINT64       Size,
  IN  CONST VOID  *Buf,
  IN  UINT32       SendFlags,
  OUT UINT64      *NotFull OPTIONAL
  )
{
  (void)TxCapId;
  (void)SendFlags;
  if (NotFull != NULL) {
    *NotFull = 1ULL;
  }
  if (Buf != NULL && Size >= sizeof (GUNYAH_RM_RPC_HDR)) {
    const GUNYAH_RM_RPC_HDR *Hdr = (const GUNYAH_RM_RPC_HDR *)Buf;
    gLastTxSeq   = Hdr->SeqNum;
    gLastTxMsgId = Hdr->MsgId;
  }
  return GUNYAH_ERR_OK;
}

UINT64 EFIAPI GunyahHcallMsgqRecv (
  IN  UINT64   RxCapId,
  OUT VOID    *Buf,
  IN  UINT64   MaxSize,
  OUT UINT64  *RecvSize OPTIONAL,
  OUT UINT64  *NotEmpty OPTIONAL
  )
{
  (void)RxCapId;
  if (gRxHead >= gRxTail) {
    if (RecvSize != NULL) *RecvSize = 0ULL;
    if (NotEmpty != NULL) *NotEmpty = 0ULL;
    return GUNYAH_ERR_MSGQUEUE_EMPTY;
  }
  const MOCK_RX_FRAME *F = &gRxQueue[gRxHead++];
  if (F->RetErr != GUNYAH_ERR_OK) {
    if (RecvSize != NULL) *RecvSize = 0ULL;
    if (NotEmpty != NULL) *NotEmpty = 0ULL;
    return F->RetErr;
  }
  size_t ToCopy = (size_t)((F->ReportedSize < MaxSize) ? F->ReportedSize : MaxSize);
  if (ToCopy > sizeof (F->Data)) {
    ToCopy = sizeof (F->Data);
  }
  if (Buf != NULL && ToCopy > 0) {
    memcpy (Buf, F->Data, ToCopy);
  }
  if (RecvSize != NULL) {
    *RecvSize = F->ReportedSize;
  }
  if (NotEmpty != NULL) {
    *NotEmpty = (gRxHead < gRxTail) ? 1ULL : 0ULL;
  }
  return GUNYAH_ERR_OK;
}

UINT64 EFIAPI GunyahHcallDoorbellSend (
  IN  UINT64   CapId,
  IN  UINT64   FlagsMask,
  OUT UINT64  *OldFlags OPTIONAL
  )
{
  (void)CapId;
  (void)FlagsMask;
  if (OldFlags != NULL) *OldFlags = 0ULL;
  return GUNYAH_ERR_OK;
}

VOID Np05jHostStallUs (UINTN Microseconds) {
  (void)Microseconds;
}

UINT64 Np05jHostSmcHypAssign64 (VOID) {
  return 0ULL;
}

static void WriteBe32 (uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v >> 24);
  p[1] = (uint8_t)(v >> 16);
  p[2] = (uint8_t)(v >> 8);
  p[3] = (uint8_t)(v & 0xFFU);
}

/* Build a minimal raw FDT blob with caller-supplied struct & strings slices. */
static uint8_t *BuildFdt (
  const uint8_t *StructData,
  uint32_t       StructLen,
  const uint8_t *StringsData,
  uint32_t       StringsLen,
  uint32_t      *OutTotalSize
  )
{
  uint32_t OffRsv    = 40U;
  uint32_t OffStruct = OffRsv + 16U;
  uint32_t OffStr    = OffStruct + StructLen;
  uint32_t Total     = OffStr + StringsLen;
  uint8_t *Buf       = (uint8_t *)calloc (1U, Total);
  assert (Buf != NULL);

  WriteBe32 (Buf + 0,  0xD00DFEEDU);
  WriteBe32 (Buf + 4,  Total);
  WriteBe32 (Buf + 8,  OffStruct);
  WriteBe32 (Buf + 12, OffStr);
  WriteBe32 (Buf + 16, OffRsv);
  WriteBe32 (Buf + 20, 17U);
  WriteBe32 (Buf + 24, 16U);
  WriteBe32 (Buf + 28, 0U);
  WriteBe32 (Buf + 32, StringsLen);
  WriteBe32 (Buf + 36, StructLen);
  if (StructLen > 0) memcpy (Buf + OffStruct, StructData, StructLen);
  if (StringsLen > 0) memcpy (Buf + OffStr, StringsData, StringsLen);
  *OutTotalSize = Total;
  return Buf;
}

int main (void) {
  int passed = 0;

  /* ==== 1. MU-1: GunyahRmSendRpc RecvSize upper-bound & assembly overflow ==== */
  {
    GUNYAH_RM_DT_INFO Dt;
    memset (&Dt, 0, sizeof (Dt));
    Dt.Found     = TRUE;
    Dt.TxCapId   = 0x1001ULL;
    Dt.RxCapId   = 0x1002ULL;
    Dt.TxMsgSize = GUNYAH_MSGQ_MAX_MSG_SIZE;
    Dt.RxMsgSize = GUNYAH_MSGQ_MAX_MSG_SIZE;
    Dt.VmId      = 3U;

    /* 1a. Oversized RecvSize = 244 (> 240) must return EFI_PROTOCOL_ERROR without stack OOB */
    GunyahRmHostSetTestState (TRUE, &Dt);
    MockResetQueue ();
    uint8_t Frame[GUNYAH_MSGQ_MAX_MSG_SIZE];
    memset (Frame, 0x5A, sizeof (Frame));
    GUNYAH_RM_RPC_HDR *H = (GUNYAH_RM_RPC_HDR *)Frame;
    H->ApiVerHdrWords   = GUNYAH_RM_HDR_BYTE0_V1_W2;
    H->MsgTypeFragments = GUNYAH_RM_MSG_TYPE_REPLY;
    H->SeqNum           = 1U;
    H->MsgId            = GUNYAH_RM_RPC_VM_GET_ID;
    MockPushRx (Frame, sizeof (Frame), 244ULL, GUNYAH_ERR_OK);

    INT32 RmErr = 99;
    uint8_t Resp[256];
    UINTN RespLen = sizeof (Resp);
    EFI_STATUS St = GunyahRmSendRpc (GUNYAH_RM_RPC_VM_GET_ID, NULL, 0U, &RmErr, Resp, &RespLen);
    assert (St == EFI_PROTOCOL_ERROR);
    passed++;

    /* 1b. UINT64_MAX RecvSize must return EFI_PROTOCOL_ERROR without wrap */
    GunyahRmHostSetTestState (TRUE, &Dt);
    MockResetQueue ();
    MockPushRx (Frame, sizeof (Frame), 0xFFFFFFFFFFFFFFFFULL, GUNYAH_ERR_OK);
    RespLen = sizeof (Resp);
    St = GunyahRmSendRpc (GUNYAH_RM_RPC_VM_GET_ID, NULL, 0U, &RmErr, Resp, &RespLen);
    assert (St == EFI_PROTOCOL_ERROR);
    passed++;

    /* 1c. Exact max RecvSize = 240 (8B hdr + 4B RmErr + 228B payload) succeeds */
    GunyahRmHostSetTestState (TRUE, &Dt);
    MockResetQueue ();
    memset (Frame, 0x33, sizeof (Frame));
    H->ApiVerHdrWords   = GUNYAH_RM_HDR_BYTE0_V1_W2;
    H->MsgTypeFragments = GUNYAH_RM_MSG_TYPE_REPLY;
    H->SeqNum           = 1U;
    H->MsgId            = GUNYAH_RM_RPC_VM_GET_ID;
    INT32 ZeroErr = 0;
    memcpy (Frame + GUNYAH_RM_MAX_HDR_BYTES, &ZeroErr, sizeof (ZeroErr));
    MockPushRx (Frame, sizeof (Frame), 240ULL, GUNYAH_ERR_OK);

    RespLen = sizeof (Resp);
    RmErr = -1;
    St = GunyahRmSendRpc (GUNYAH_RM_RPC_VM_GET_ID, NULL, 0U, &RmErr, Resp, &RespLen);
    assert (St == EFI_SUCCESS && RmErr == 0 && RespLen == 228U);
    assert (Resp[0] == 0x33 && Resp[227] == 0x33);
    passed++;

    /* 1d. Multi-fragment reply exceeding RM_MAX_FRAGMENTS (NumFrags = 16) rejected */
    GunyahRmHostSetTestState (TRUE, &Dt);
    MockResetQueue ();
    H->MsgTypeFragments = (UINT8)((16U << 2) | GUNYAH_RM_MSG_TYPE_REPLY);
    MockPushRx (Frame, sizeof (Frame), 240ULL, GUNYAH_ERR_OK);
    RespLen = sizeof (Resp);
    St = GunyahRmSendRpc (GUNYAH_RM_RPC_VM_GET_ID, NULL, 0U, &RmErr, Resp, &RespLen);
    assert (St == EFI_BUFFER_TOO_SMALL);
    passed++;
  }

  /* ==== 2. MU-3: All 3 live FDT parsers (Align4 overflow, StructEnd overrun, unterminated string) ==== */
  {
    /* 2a. PropLen=5 with StructEnd = Pos + 5 -> Align4(5)=8 overruns StructEnd by 3 B */
    uint8_t StPropOverrun[17];
    memset (StPropOverrun, 0, sizeof (StPropOverrun));
    WriteBe32 (StPropOverrun + 0, 3U); /* FDT_PROP */
    WriteBe32 (StPropOverrun + 4, 5U); /* PropLen = 5 */
    WriteBe32 (StPropOverrun + 8, 0U); /* NameOff = 0 */
    const uint8_t StrOk[] = "compatible\0";
    uint32_t Total = 0;
    uint8_t *Blob = BuildFdt (StPropOverrun, sizeof (StPropOverrun), StrOk, sizeof (StrOk), &Total);

    GUNYAH_RM_DT_INFO RmOut;
    CHAR8 BootArgs[32];
    assert (GunyahFdtFindRmNode (Blob, Total, &RmOut) == EFI_ABORTED);
    assert (GunyahValidateSunpGuestDtb (Blob, Total) == FALSE);
    assert (GunyahFdtGetChosenBootargs (Blob, Total, BootArgs, sizeof (BootArgs)) == FALSE);
    free (Blob);
    passed += 3;

    /* 2b. PropLen = 0xFFFFFFFD -> Align4 32-bit wrap to 0 must be rejected */
    uint8_t StWrap[16];
    memset (StWrap, 0, sizeof (StWrap));
    WriteBe32 (StWrap + 0, 3U);          /* FDT_PROP */
    WriteBe32 (StWrap + 4, 0xFFFFFFFDU); /* wraps Align4 */
    WriteBe32 (StWrap + 8, 0U);
    Blob = BuildFdt (StWrap, sizeof (StWrap), StrOk, sizeof (StrOk), &Total);
    assert (GunyahFdtFindRmNode (Blob, Total, &RmOut) == EFI_ABORTED);
    assert (GunyahValidateSunpGuestDtb (Blob, Total) == FALSE);
    assert (GunyahFdtGetChosenBootargs (Blob, Total, BootArgs, sizeof (BootArgs)) == FALSE);
    free (Blob);
    passed += 3;

    /* 2c. FDT_BEGIN_NODE name ending 1 byte before StructEnd -> Align4(Pos+1) overruns StructEnd */
    uint8_t StNodeOverrun[6];
    WriteBe32 (StNodeOverrun + 0, 1U); /* FDT_BEGIN_NODE */
    StNodeOverrun[4] = 'a';
    StNodeOverrun[5] = '\0';           /* Pos+1 = 6 -> Align4(6)=8 > 6 */
    Blob = BuildFdt (StNodeOverrun, sizeof (StNodeOverrun), StrOk, sizeof (StrOk), &Total);
    assert (GunyahFdtFindRmNode (Blob, Total, &RmOut) == EFI_ABORTED);
    assert (GunyahValidateSunpGuestDtb (Blob, Total) == FALSE);
    assert (GunyahFdtGetChosenBootargs (Blob, Total, BootArgs, sizeof (BootArgs)) == FALSE);
    free (Blob);
    passed += 3;

    /* 2d. Unterminated strings block: "compatible" (10 B, NO trailing NUL) must NOT OOB read */
    uint8_t StUnterm[64];
    size_t Off = 0;
    /* / { hypervisor { qcom,resource-manager-rpc { compatible = "gunyah-resource-manager"; }; }; }; */
    WriteBe32 (StUnterm + Off, 1U); Off += 4; /* BEGIN root "" */
    StUnterm[Off] = 0; Off += 4;
    WriteBe32 (StUnterm + Off, 1U); Off += 4; /* BEGIN "chosen" */
    memcpy (StUnterm + Off, "chosen\0", 7); Off += 8;
    WriteBe32 (StUnterm + Off, 3U); Off += 4; /* FDT_PROP */
    WriteBe32 (StUnterm + Off, 4U); Off += 4; /* PropLen = 4 */
    WriteBe32 (StUnterm + Off, 0U); Off += 4; /* NameOff = 0 */
    memcpy (StUnterm + Off, "ok\0", 3); Off += 4;
    WriteBe32 (StUnterm + Off, 2U); Off += 4;
    WriteBe32 (StUnterm + Off, 2U); Off += 4;
    WriteBe32 (StUnterm + Off, 9U); Off += 4;

    const uint8_t UntermBootargs[8] = { 'b','o','o','t','a','r','g','s' }; /* NO NUL! */
    Blob = BuildFdt (StUnterm, (uint32_t)Off, UntermBootargs, sizeof (UntermBootargs), &Total);
    /* Under ASan, any read past Blob + Total immediately aborts! */
    assert (GunyahFdtGetChosenBootargs (Blob, Total, BootArgs, sizeof (BootArgs)) == FALSE);
    assert (GunyahFdtFindRmNode (Blob, Total, &RmOut) == EFI_NOT_FOUND);
    assert (GunyahValidateSunpGuestDtb (Blob, Total) == FALSE);
    free (Blob);
    passed += 3;

    /* 2e. Valid embedded SunP WSL2 guest DTB still passes GunyahValidateSunpGuestDtb */
    assert (GunyahValidateSunpGuestDtb (gNp05jSunpWsl2GuestDtb, NP05J_SUNP_WSL2_GUEST_DTB_SIZE) == TRUE);
    passed++;

    /* 2f. Valid live RM FDT sample still parses cleanly */
    FILE *Fp = fopen ("/home/antigravity/np05j-woa/tools/bootshim_emu/live_rm_fdt_sample.dtb", "rb");
    assert (Fp != NULL);
    fseek (Fp, 0, SEEK_END);
    long Sz = ftell (Fp);
    assert (Sz > 40);
    fseek (Fp, 0, SEEK_SET);
    uint8_t *LiveDtb = (uint8_t *)malloc ((size_t)Sz);
    assert (LiveDtb != NULL);
    assert (fread (LiveDtb, 1U, (size_t)Sz, Fp) == (size_t)Sz);
    fclose (Fp);
    memset (&RmOut, 0, sizeof (RmOut));
    assert (GunyahFdtFindRmNode (LiveDtb, (UINT32)Sz, &RmOut) == EFI_SUCCESS);
    assert (RmOut.Found == TRUE && RmOut.TxCapId != 0ULL && RmOut.RxCapId != 0ULL);
    free (LiveDtb);
    passed++;
  }

  /* ==== 3. MU-4: GunyahRmDecodeHypResourcesReply (RmErr != 0 with NULL OutRmError + mul overflow) ==== */
  {
    uint8_t Raw[4 + sizeof (GUNYAH_RM_HYP_RESOURCE_ENTRY)];
    memset (Raw, 0, sizeof (Raw));
    UINTN Cnt = 1U;
    GUNYAH_RM_HYP_RESOURCE_ENTRY Ent;

    /* Non-zero RmErr with OutRmError == NULL MUST fail closed */
    assert (GunyahRmDecodeHypResourcesReply (-10, NULL, Raw, 4U, &Ent, &Cnt) == EFI_DEVICE_ERROR);
    passed++;

    /* Non-zero RmErr with non-NULL OutRmError propagates error and fails closed */
    INT32 GotErr = 0;
    assert (GunyahRmDecodeHypResourcesReply (-13, &GotErr, Raw, 4U, &Ent, &Cnt) == EFI_DEVICE_ERROR);
    assert (GotErr == -13);
    passed++;

    /* Count overflow / mismatch rejected cleanly */
    UINT32 BadCount = 0xFFFFFFFFU;
    memcpy (Raw, &BadCount, sizeof (BadCount));
    Cnt = 1U;
    assert (GunyahRmDecodeHypResourcesReply (0, &GotErr, Raw, sizeof (Raw), &Ent, &Cnt) == EFI_DEVICE_ERROR);
    passed++;

    /* Valid 0-entry reply succeeds */
    UINT32 ZeroCount = 0U;
    memcpy (Raw, &ZeroCount, sizeof (ZeroCount));
    Cnt = 1U;
    assert (GunyahRmDecodeHypResourcesReply (0, &GotErr, Raw, 4U, &Ent, &Cnt) == EFI_SUCCESS);
    assert (GotErr == 0 && Cnt == 0U);
    passed++;

    /* Valid 1-entry reply succeeds */
    UINT32 OneCount = 1U;
    GUNYAH_RM_HYP_RESOURCE_ENTRY InEnt;
    memset (&InEnt, 0, sizeof (InEnt));
    InEnt.ResType = GUNYAH_RM_RES_TYPE_VCPU;
    InEnt.CapIdLow = 0x12345678U;
    memcpy (Raw, &OneCount, sizeof (OneCount));
    memcpy (Raw + 4U, &InEnt, sizeof (InEnt));
    Cnt = 1U;
    memset (&Ent, 0, sizeof (Ent));
    assert (GunyahRmDecodeHypResourcesReply (0, &GotErr, Raw, sizeof (Raw), &Ent, &Cnt) == EFI_SUCCESS);
    assert (Cnt == 1U && Ent.ResType == GUNYAH_RM_RES_TYPE_VCPU && Ent.CapIdLow == 0x12345678U);
    passed++;
  }

  /* ==== 4. MU-6: GunyahAlignWbRangeChecked (36-bit PA bounds & alignment overflow) ==== */
  {
    UINT64 PB = 0ULL, PL = 0ULL;
    assert (GunyahAlignWbRangeChecked (0x40000000ULL, 0x1000ULL, &PB, &PL) == FALSE);
    assert (GunyahAlignWbRangeChecked (0x80000000ULL, 0ULL, &PB, &PL) == FALSE);
    assert (GunyahAlignWbRangeChecked (0x0000000FFFFFF000ULL, 0x2000ULL, &PB, &PL) == FALSE);
    assert (GunyahAlignWbRangeChecked (0x819F5F00ULL, 0xFFFFFFFFFFFFFFFFULL, &PB, &PL) == FALSE);
    assert (GunyahAlignWbRangeChecked (0x819F5F00ULL, 0x100ULL, &PB, &PL) == TRUE);
    assert (PB == 0x819F5000ULL && PL == 0x1000ULL);
    assert (GunyahAlignWbRangeChecked (0x0000000FFFFFF000ULL, 0x1000ULL, &PB, &PL) == TRUE);
    assert (PB == 0x0000000FFFFFF000ULL && PL == 0x1000ULL);
    passed += 6;
  }

  printf ("[PASS] Real-source GunyahRmDxe.c MU-1/MU-3/MU-4/MU-6 tests: %d/%d PASS under ASan+UBSan!\n", passed, passed);
  return 0;
}
