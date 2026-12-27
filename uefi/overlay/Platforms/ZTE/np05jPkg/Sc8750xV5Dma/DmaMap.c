// SPDX-License-Identifier: BSD-2-Clause-Patent
// V092 (NP05J HAL IOMMU 1.2) publishes a void initializer and a 15-entry
// vector. Use the translated-domain functions only. No direct SMMU programming.
#include "Sc8DmaInternal.h"

STATIC EFI_GUID mHal = { 0x54b6d3b4,0x5d33,0x4f91,{0x86,0,0x6c,0x41,0xd5,0xde,0xb1,0x9a} };

typedef struct {
  UINT64 Revision;
  VOID (EFIAPI *Init)(DM_HAL_FUNCTIONS **Functions);
  VOID (EFIAPI *Deinit)(VOID);
} DM_HAL;
typedef struct {
  UINT32 Architecture, Pad;
  UINT64 Ttbr0, Ttbr1;
  UINT32 Mair0, Mair1, Sctlr, Tcr, Tcr2, EndPad;
} DM_CONFIG;
STATIC_ASSERT (sizeof (DM_CONFIG) == 48 && OFFSET_OF (DM_CONFIG, Tcr2) == 40, "V092 config");

typedef UINT32 (EFIAPI *DM_DOMAIN_IO)(VOID *, CONST CHAR8 *, UINT32, UINT32);
struct _DM_HAL_FUNCTIONS {
  UINT32 (EFIAPI *Create)(VOID **);
  UINT32 (EFIAPI *Delete)(VOID *);
  DM_DOMAIN_IO Attach;
  DM_DOMAIN_IO Detach;
  UINT32 (EFIAPI *Configure)(VOID *, DM_CONFIG *);
  UINT32 (EFIAPI *Flush)(VOID *);
  VOID *Unused[4];
  UINT32 (EFIAPI *AddressSpace)(VOID **, UINT64, UINTN);
  UINT32 (EFIAPI *Destroy)(VOID *);
  UINT32 (EFIAPI *Map)(VOID *, UINT64, UINT64, UINT32, UINT32);
  UINT32 (EFIAPI *Unmap)(VOID *, UINT64, UINT32);
  UINT32 (EFIAPI *Update)(DM_CONFIG *, VOID *);
};
STATIC_ASSERT (OFFSET_OF (DM_HAL_FUNCTIONS, Map) == 0x60 && sizeof (DM_HAL_FUNCTIONS) == 0x78,
               "V092 HAL slots");

EFI_STATUS
DmFindHal (DM_CONTEXT *C)
{
  EFI_STATUS S;
  DM_HAL *Hal;
  DM_HAL_FUNCTIONS *F = NULL;
  C->R->Stage = DmaProvider;
  S = ScLocate (&mHal, (VOID **)&Hal);
  if (S != EFI_SUCCESS) { return S; }
  if (!ScVector (Hal, 0x10002, 2)) { return EFI_INCOMPATIBLE_VERSION; }
  Hal->Init (&F);
  if (!F || !F->Create || !F->Delete || !F->Attach || !F->Detach ||
      !F->Configure || !F->Flush || !F->AddressSpace || !F->Destroy ||
      !F->Map || !F->Unmap || !F->Update) { return EFI_UNSUPPORTED; }
  C->Map.Fns = F;
  C->Map.Device = C->Wrapper == 1 ? "QUP1_GPI" : "QUP2_GPI";
  return EFI_SUCCESS;
}

// V092 Attach is a binding operation, not an ownership query. A pre-existing
// matching SMR (including a masked match) must never be replaced. This driver
// only reads the NS status of the NP05J apps SMMU. V092 owns all updates.
#define APPS_SMMU       0x15000000U
#define STREAM_REG(O)   MmioRead32 (APPS_SMMU + (O))
#define STREAM_ENTRY(I) STREAM_REG (0x800U + 4U * (I))

STATIC EFI_STATUS
AuditStream (DM_CONTEXT *C, BOOLEAN Bound)
{
  UINT32 Control = STREAM_REG (0);
  UINT32 Id0 = STREAM_REG (0x20);
  UINT32 Count = Id0 & 0xffU;
  UINT32 I, Entry, Matches = 0, Index = 0, Sid = C->Map.Stream;
  UINT32 Free = 0, Id1, Bank, Rule, Off;
  UINT64 Root;
  Id1 = STREAM_REG (0x24);
  // The packed v5 SEC maps the first MiB only. Limit the entire context
  // bank array before invoking V092, including the last possible bank.
  if ((Id1 & BIT31) || !(Id1 & 255U) ||
      ((0x1000U << (1U + ((Id1 >> 28) & 7U))) + ((Id1 & 255U) << 12)) > 0x100000U) {
    C->R->Detail = 0x58000000U | (Id1 & 255U);
    return EFI_UNSUPPORTED;
  }
  // Only the standard 15-bit match format and enabled stage 1 translation.
  if ((Control & (BIT0 | BIT3)) || (Id0 & (BIT27 | BIT30)) != (BIT27 | BIT30) ||
      Count <= 6 || Count > 128) {
    C->R->Detail = 0x51000000U | ((Control & 255) << 8) | Count;
    return EFI_UNSUPPORTED;
  }
  for (I = 0; I < Count; ++I) {
    Entry = STREAM_ENTRY (I);
    if (!(Entry & BIT31)) {
      if (I >= 6 && I < 127) { ++Free; }
      continue;
    }
    if (((Entry ^ Sid) & ~(Entry >> 16) & 0x7fffU) != 0) { continue; }
    if (!Bound || Entry != (BIT31 | Sid) || Matches) {
      C->R->Detail = 0x52000000U | (I << 16) | Sid;
      return EFI_ACCESS_DENIED;
    }
    ++Matches;
    Index = I;
  }
  if (!Bound) {
    if (Free) { return EFI_SUCCESS; }
    C->R->Detail = 0x53000000U | Sid;
    return EFI_OUT_OF_RESOURCES;
  }
  if (!Matches) {
    C->R->Detail = 0x54000000U | Sid;
    return EFI_NO_MAPPING;
  }
  Rule = STREAM_REG (0xc00U + 4U * Index);
  Bank = Rule & 255U;
  Id1 = STREAM_REG (0x24);
  if ((Rule & (BIT16 | BIT17)) || (Id1 & BIT31) || Bank >= (Id1 & 255U)) {
    C->R->Detail = 0x55000000U | (Index << 16) | Bank;
    return EFI_NO_MAPPING;
  }
  Off = (0x1000U << (1U + ((Id1 >> 28) & 7U))) + (Bank << 12);
  if (Off >= 0x100000U || !(STREAM_REG (Off) & BIT0)) {
    C->R->Detail = 0x56000000U | Bank;
    return EFI_NO_MAPPING;
  }
  Root = STREAM_REG (Off + 0x20);
  Root |= LShiftU64 ((UINT64)(STREAM_REG (Off + 0x24) & 0xffffU), 32);
  if ((Root & ~((UINT64)EFI_PAGE_MASK)) != C->Map.Root) {
    C->R->Detail = 0x57000000U | Bank;
    return EFI_NO_MAPPING;
  }
  return EFI_SUCCESS;
}

EFI_STATUS
DmCheckStream (DM_CONTEXT *C)
{
  C->R->Stage = DmaAttach;
  C->Map.Stream = C->Wrapper == 1 ? 0xb6U : 0x436U;
  return AuditStream (C, FALSE);
}

EFI_STATUS
DmMap (DM_CONTEXT *C)
{
  DM_MAPPING *M = &C->Map;
  DM_HAL_FUNCTIONS *F = M->Fns;
  DM_CONFIG Config;
  EFI_PHYSICAL_ADDRESS Page = MAX_UINT32;
  EFI_STATUS S;
  UINT32 Rc;

  // Reserved until it is known safe to return this page, including on timeout.
  C->R->Stage = DmaPage;
  S = gBS->AllocatePages (AllocateMaxAddress, EfiReservedMemoryType, 1, &Page);
  if (S != EFI_SUCCESS) { return S; }
  if (!Page || Page > MAX_UINT32 || (Page & EFI_PAGE_MASK) != 0) {
    if (gBS->FreePages (Page, 1) != EFI_SUCCESS) { DmCleanupFault (C, DmaPage, 1); }
    return EFI_NO_MAPPING;
  }
  M->Page = Page;
  ZeroMem (DmPage (C, 0), EFI_PAGE_SIZE);
  WriteBackInvalidateDataCacheRange (DmPage (C, 0), EFI_PAGE_SIZE);
  DmBarrier ();

  C->R->Stage = DmaSpace;
  Rc = F->Create (&M->Domain);
  if (Rc || !M->Domain) { M->Domain = NULL; goto Failed; }
  Rc = F->AddressSpace (&M->Space, DM_IOVA, EFI_PAGE_SIZE);
  if (Rc || !M->Space) { M->Space = NULL; goto Failed; }
  // One normal cached, non-secure, execute-never page. The core performs
  // cache maintenance even where the board advertises coherent transactions.
  C->R->Stage = DmaMap;
  Rc = F->Map (M->Space, DM_IOVA, M->Page, 1, BIT5 | BIT4);
  if (Rc) { goto Failed; }
  M->Translated = TRUE;
  C->R->Flags |= DM_MAPPED;
  C->R->Stage = DmaConfig;
  ZeroMem (&Config, sizeof (Config));
  Rc = F->Update (&Config, M->Space);
  if (Rc || Config.Architecture != 0 || !Config.Ttbr0 || !(Config.Sctlr & BIT0)) { goto Failed; }
  M->Root = Config.Ttbr0 & 0x0000fffffffff000ULL;
  if (!M->Root) { goto Failed; }
  Rc = F->Configure (M->Domain, &Config);
  if (Rc) { goto Failed; }

  // V092 names the GPI client separately from the SE client, ARID 0.
  // Only bind after the engine and both channels have been checked idle.
  // Re-check after native open and allocation, immediately before binding.
  C->R->Stage = DmaAttach;
  S = AuditStream (C, FALSE);
  if (S != EFI_SUCCESS) { return S; }
  Rc = F->Attach (M->Domain, M->Device, 0, 0);
  if (Rc) { goto Failed; }
  M->Attached = TRUE;
  C->R->Flags |= DM_ATTACHED;
  C->R->Stage = DmaFlush;
  Rc = F->Flush (M->Domain);
  if (Rc) { goto Failed; }
  DmBarrier ();
  return AuditStream (C, TRUE);

Failed:
  C->R->Detail = Rc ? Rc : MAX_UINT32;
  return EFI_NO_MAPPING;
}

VOID
DmUnmap (DM_CONTEXT *C)
{
  DM_MAPPING *M = &C->Map;
  DM_HAL_FUNCTIONS *F = M->Fns;
  UINT32 Rc;
  EFI_STATUS S;
  if (!F) { return; }
  DmBarrier ();
  if (C->Saved && C->Tainted) {
    // An unretired command could still reference this translation. Leave
    // its private reserved page and V092 tables in place, never recycle them.
    return;
  }
  if (M->Attached) {
    Rc = F->Detach (M->Domain, M->Device, 0, 0);
    if (Rc) {
      // A named device might still reference this domain. Keep the page and
      // translation tables alive and block further submissions.
      DmCleanupFault (C, DmaDetach, Rc);
      return;
    }
    DmBarrier ();
    if (AuditStream (C, FALSE) != EFI_SUCCESS) {
      DmCleanupFault (C, DmaDetach, C->R->Detail);
      return;
    }
    M->Attached = FALSE;
  }
  if (M->Domain) {
    Rc = F->Delete (M->Domain);
    if (Rc) { DmCleanupFault (C, DmaDetach, 0x10000U | Rc); return; }
    M->Domain = NULL;
  }
  if (M->Translated) {
    Rc = F->Unmap (M->Space, DM_IOVA, 1);
    if (Rc) { DmCleanupFault (C, DmaUnmap, Rc); return; }
    M->Translated = FALSE;
  }
  if (M->Space) {
    Rc = F->Destroy (M->Space);
    if (Rc) { DmCleanupFault (C, DmaUnmap, 0x10000U | Rc); return; }
    M->Space = NULL;
  }
  if (M->Page && !C->Tainted) {
    ZeroMem (DmPage (C, 0), EFI_PAGE_SIZE);
    WriteBackInvalidateDataCacheRange (DmPage (C, 0), EFI_PAGE_SIZE);
    DmBarrier ();
    S = gBS->FreePages (M->Page, 1);
    if (S != EFI_SUCCESS) { DmCleanupFault (C, DmaUnmap, ScStatus (S)); return; }
    M->Page = 0;
  }
}
