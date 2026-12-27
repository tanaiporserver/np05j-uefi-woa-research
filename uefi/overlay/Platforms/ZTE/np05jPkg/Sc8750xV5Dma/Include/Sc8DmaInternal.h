// SPDX-License-Identifier: BSD-2-Clause-Patent
#ifndef NP05J_DMA_INTERNAL_H
#define NP05J_DMA_INTERNAL_H
#include "Sc8Bus.h"
#include <Library/IoLib.h>
#include <Library/CacheMaintenanceLib.h>

// V00 grants the GPI stream the 1-2 MiB IOVA window. Map ONE private page.
// This address is never a CPU pointer. V092 receives the allocated page separately.
#define DM_IOVA          0x110000U
#define DM_TX_RING       0x000U
#define DM_RX_RING       0x100U
#define DM_EVENTS        0x200U
#define DM_TX_BYTES      0x400U
#define DM_RX_BYTES      0x800U
#define DM_ELEMS         16U
#define DM_EVENTS_N      32U
#define DM_SPI           1U
#define DM_I2C           3U
#define DM_CLOCK_HZ      19200000U

typedef struct {
  UINT32 Low, High, Size, Control;
} DM_ELEMENT;
STATIC_ASSERT (sizeof (DM_ELEMENT) == 16, "GSI v3 ring element");
STATIC_ASSERT (DM_EVENTS + DM_EVENTS_N * 16 <= DM_TX_BYTES &&
               DM_TX_BYTES + SC_DMA_MAX <= DM_RX_BYTES &&
               DM_RX_BYTES + SC_DMA_MAX <= EFI_PAGE_SIZE, "private page layout");

typedef struct _DM_CLOCK DM_CLOCK;
struct _DM_CLOCK {
  UINT64 Revision;
  EFI_STATUS (EFIAPI *GetId)(DM_CLOCK *, CONST CHAR8 *, UINTN *);
  EFI_STATUS (EFIAPI *Enable)(DM_CLOCK *, UINTN);
  EFI_STATUS (EFIAPI *Disable)(DM_CLOCK *, UINTN);
  EFI_STATUS (EFIAPI *Enabled)(DM_CLOCK *, UINTN, BOOLEAN *);
  EFI_STATUS (EFIAPI *On)(DM_CLOCK *, UINTN, BOOLEAN *);
  EFI_STATUS (EFIAPI *SetHz)(DM_CLOCK *, UINTN, UINT32, UINT32, UINT32 *);
  EFI_STATUS (EFIAPI *GetHz)(DM_CLOCK *, UINTN, UINT32 *);
};

typedef struct _DM_HAL_FUNCTIONS DM_HAL_FUNCTIONS;
typedef struct {
  DM_HAL_FUNCTIONS *Fns;
  VOID *Domain, *Space;
  EFI_PHYSICAL_ADDRESS Page;
  CONST CHAR8 *Device;
  UINT64 Root;
  UINT32 Stream;
  BOOLEAN Translated, Attached;
} DM_MAPPING;

typedef struct {
  SC_DMA_REQUEST Q;
  SC_DMA_RESULT *R;
  DM_MAPPING Map;
  UINTN Gsi, Ee, Serial;
  UINT32 Wrapper, Engine, Protocol;
  DM_CLOCK *Clock;
  UINTN Votes[5];
  UINT32 VoteCount, OwnedVotes, OldHz;
  BOOLEAN RateChanged;
  VOID *Handle;
  UINT32 (EFIAPI *Close)(VOID *);
  BOOLEAN SerialSaved;
  UINT32 SavedMode, SavedIrq, SavedEvents, SavedOutput, SavedMaster, SkipReason;
  CONST UINT16 *Config;
  UINT32 ConfigCount, SavedSerial[21];
  UINT32 IrqSave[12];
  UINT32 Allocated, Pending;
  BOOLEAN Saved, Tainted;
  UINT32 ExpectTx, ExpectRx, EventIndex;
} DM_CONTEXT;

STATIC inline UINT8 *
DmPage (DM_CONTEXT *C, UINT32 Offset)
{
  return (UINT8 *)(UINTN)C->Map.Page + Offset;
}

STATIC inline VOID
DmCleanupFault (DM_CONTEXT *C, SC_DMA_STAGE Where, UINT32 Why)
{
  if (!C->Tainted) {
    C->R->Stage = Where;
    C->R->Detail = Why;
  }
  C->Tainted = TRUE;
  C->R->Flags |= DM_QUARANTINE;
}

STATIC inline VOID
DmBarrier (VOID)
{
  __asm__ __volatile__ ("dsb sy" ::: "memory");
}

EFI_STATUS DmInstall (EFI_HANDLE Image, SC8_GPI_API *Gpi);
EFI_STATUS DmFindHal (DM_CONTEXT *C);
EFI_STATUS DmCheckStream (DM_CONTEXT *C);
EFI_STATUS DmMap (DM_CONTEXT *C);
VOID DmUnmap (DM_CONTEXT *C);
EFI_STATUS DmSelect (DM_CONTEXT *C);
EFI_STATUS DmSubmit (DM_CONTEXT *C);
VOID DmRelease (DM_CONTEXT *C);
EFI_STATUS DmNativeRoute (DM_CONTEXT *C, CONST CHAR8 *Clock);
EFI_STATUS DmOpenSerial (DM_CONTEXT *C);
EFI_STATUS DmCloseSerial (DM_CONTEXT *C);
EFI_STATUS DmClockVote (DM_CONTEXT *C, CONST CHAR8 *Name);
VOID DmBuild (DM_CONTEXT *C);
#endif
