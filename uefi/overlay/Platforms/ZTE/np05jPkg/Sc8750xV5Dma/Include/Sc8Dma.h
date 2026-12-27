// SPDX-License-Identifier: BSD-2-Clause-Patent
// Synchronous Boot Services only. No caller-supplied device addresses or TREs.
#ifndef NP05J_SC8_DMA_H
#define NP05J_SC8_DMA_H
#include "Sc8.h"

#define SC_DMA_REVISION       0x10000U
#define SC_DMA_MARK           SIGNATURE_32('D','M','A','1')
#define SC_DMA_MAX            512U
#define SC_DMA_SPI_INSTANCE   21U  // XB01 10 + 8 + SE2 + 1
#define SC_DMA_I2C_TEST       1U   // GPI1 outbound NOP, no GENI command
#define SC_DMA_SPI_TEST       2U   // GPI2 internal loopback if preconfigured, else NOP
#define SC_DMA_I2C            3U   // requested offset read or write
#define SC_DMA_SPI            4U   // requested transfer on QUP2 SE2

// Flags are observations. A transfer is successful only after teardown succeeds.
#define DM_CLOCKS        BIT0
#define DM_GSI_READY     BIT1
#define DM_IDLE          BIT2
#define DM_MAPPED        BIT3
#define DM_ATTACHED      BIT4
#define DM_ER_ALLOC      BIT5
#define DM_RUNNING       BIT6
#define DM_RX_POSTED     BIT7
#define DM_TX_POSTED     BIT8
#define DM_TX_EVENT      BIT9
#define DM_RX_EVENT      BIT10
#define DM_LOOP_OK       BIT11
#define DM_RELEASED      BIT12
#define DM_CLEAN         BIT13
#define DM_NOP           BIT14
#define DM_QUARANTINE    BIT15

typedef enum {
  DmaNone, DmaValidate, DmaChip, DmaProvider, DmaClock, DmaReady,
  DmaBusy, DmaSerial, DmaPage, DmaSpace, DmaMap, DmaConfig, DmaAttach,
  DmaFlush, DmaEvent, DmaTxAlloc, DmaRxAlloc, DmaTxStart, DmaRxStart,
  DmaPost, DmaWait, DmaEventData, DmaCheck, DmaStop, DmaDetach,
  DmaUnmap, DmaRestore, DmaDone
} SC_DMA_STAGE;

typedef struct {
  UINT32 Flags, Stage, Detail, TxDone, RxDone, LastCode, Slot, SerialRevision;
} SC_DMA_RESULT;
typedef struct {
  UINT32 Operation;
  UINT32 Port;       // I2C ACPI UID, or the SPI firmware instance
  UINT32 Frequency;  // I2C kHz, SPI Hz
  UINT32 Address;    // 7-bit address or CS
  UINT32 Mode;       // SPI CPHA at bit 0, CPOL at bit 1
  UINT32 Loopback;
  UINT32 TxLength, RxLength;
  CONST UINT8 *Tx;
  UINT8 *Rx;
} SC_DMA_REQUEST;
typedef EFI_STATUS (EFIAPI *SC_DMA_RUN)(CONST SC8_VIEW *View, CONST SC_DMA_REQUEST *Request,
                                        SC_DMA_RESULT *Result);
typedef struct {
  UINT32 Revision, Size;
  SC_DMA_RUN Run;
} SC_DMA_PROTOCOL;
extern EFI_GUID gNpScDmaProtocolGuid;

STATIC inline EFI_STATUS
ScDmaRequest (CONST SC8_VIEW *View, CONST SC_DMA_REQUEST *Request, SC_DMA_RESULT *Result)
{
  SC_DMA_PROTOCOL *Api;
  EFI_STATUS S;
  if (!Result) { return EFI_INVALID_PARAMETER; }
  ZeroMem (Result, sizeof (*Result));
  Result->Stage = DmaProvider;
  S = ScLocate (&gNpScDmaProtocolGuid, (VOID **)&Api);
  if (S != EFI_SUCCESS) { return S; }
  if (Api->Revision != SC_DMA_REVISION || Api->Size != sizeof (*Api) || !Api->Run) {
    return EFI_INCOMPATIBLE_VERSION;
  }
  return Api->Run (View, Request, Result);
}

STATIC inline UINT32
ScDmaPack (CONST SC_DMA_RESULT *R)
{
  return (R->Flags & 0xffffU) | ((R->Stage & 255U) << 16) | ((R->Slot & 15U) << 24) |
         ((R->LastCode & 15U) << 28);
}
#endif
