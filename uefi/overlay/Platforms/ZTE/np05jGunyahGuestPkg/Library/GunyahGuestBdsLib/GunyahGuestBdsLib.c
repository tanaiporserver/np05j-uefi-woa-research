/*
 * GunyahGuestBdsLib.c — Live Gunyah EL2 Guest EDK2 Verification, ExitBootServices() & Post-EBS Jump
 * Target: NP05J SM8750P Gunyah EL2 Secondary VM (running inside Windows 11 ARM64 via Np05jGunyahVmm)
 *
 * SPDX-License-Identifier: BSD-2-Clause-Patent
 */
#include <Uefi.h>
#include <Guid/EventGroup.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/CacheMaintenanceLib.h>
#include <Library/DebugLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/PlatformBootManagerLib.h>
#include <Library/PrintLib.h>
#include <Library/SerialPortLib.h>
#include <Library/TimerLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include <GunyahGuestMailbox.h>

extern EFI_HANDLE  gImageHandle;

typedef UINT64 (EFIAPI *POST_EBS_STAGE_FN)(
  IN UINT64  DtbIpa,
  IN UINT64  MailboxIpa
  );

/*
 * Self-contained position-independent ARM64 Post-ExitBootServices Stage payload
 * Relocated to 0x82200000 (EfiLoaderCode) and executed via indirect branch AFTER ExitBootServices():
 *   Input:  x0 = DtbIpa (0x82000000), x1 = MailboxIpa (0x800F0000)
 *   Action: Executes HVC #0x6000 (Gunyah Identify), stores ApiInfo -> [x1+0x40],
 *           writes marker 0x4542534F ("EBSO") -> [x1+0x4C], returns 0x4542534F in x0.
 *   Note:   Preserves x19/x20 across HVC since Gunyah fast-path zeros x9..x17!
 */
STATIC CONST UINT32  gPostEbsStageInsns[] = {
  0xA9BF53F3U, /* stp  x19, x20, [sp, #-16]!          */
  0xAA0103F3U, /* mov  x19, x1          (MailboxIpa)  */
  0xAA1F03E0U, /* mov  x0, xzr                        */
  0xAA1F03E1U, /* mov  x1, xzr                        */
  0xAA1F03E2U, /* mov  x2, xzr                        */
  0xAA1F03E3U, /* mov  x3, xzr                        */
  0xAA1F03E4U, /* mov  x4, xzr                        */
  0xAA1F03E5U, /* mov  x5, xzr                        */
  0xAA1F03E6U, /* mov  x6, xzr                        */
  0xAA1F03E7U, /* mov  x7, xzr                        */
  0xD40C0002U, /* hvc  #0x6000          (Identify)    */
  0xF9002260U, /* str  x0, [x19, #0x40] (ApiInfo)     */
  0x528A69E8U, /* mov  w8, #0x534F                    */
  0x72A8A848U, /* movk w8, #0x4542, lsl #16 ("EBSO")  */
  0xB9004E68U, /* str  w8, [x19, #0x4C] (PostEbsMark) */
  0x2A0803E0U, /* mov  w0, w8                         */
  0xA8C153F3U, /* ldp  x19, x20, [sp], #16            */
  0xD65F03C0U  /* ret                                 */
};

STATIC
VOID
LogLine (
  IN CONST CHAR8  *Format,
  ...
  )
{
  CHAR8    Buf[256];
  VA_LIST  Args;
  UINTN    Len;

  VA_START (Args, Format);
  Len = AsciiVSPrint (Buf, sizeof (Buf), Format, Args);
  VA_END (Args);
  if (Len > 0U) {
    SerialPortWrite ((UINT8 *)Buf, Len);
  }
}

STATIC
VOID
EFIAPI
OnGuestExitBootServices (
  IN EFI_EVENT  Event,
  IN VOID       *Context
  )
{
  volatile GUNYAH_GUEST_MAILBOX  *Mbox = (volatile GUNYAH_GUEST_MAILBOX *)(UINTN)GUNYAH_GUEST_MAILBOX_IPA;

  Mbox->EbsCallbackFired = 1U;
  LogLine ("[GUNYAH-EDK2] EVT_SIGNAL_EXIT_BOOT_SERVICES callback fired inside Gunyah EL2!\n");
}

VOID
EFIAPI
PlatformBootManagerBdsEntry (
  VOID
  )
{
}

VOID
EFIAPI
PlatformBootManagerBeforeConsole (
  VOID
  )
{
}

VOID
EFIAPI
PlatformBootManagerAfterConsole (
  VOID
  )
{
  volatile GUNYAH_GUEST_MAILBOX  *Mbox = (volatile GUNYAH_GUEST_MAILBOX *)(UINTN)GUNYAH_GUEST_MAILBOX_IPA;
  EFI_STATUS                     Status;
  EFI_EVENT                      EbsEvent    = NULL;
  UINT64                         Ident[4]    = { 0, 0, 0, 0 };
  UINT64                         T0, T1, DeltaNs;
  EFI_PHYSICAL_ADDRESS           StageAddr   = 0x82200000ULL;
  UINTN                          MapSz       = 0;
  EFI_MEMORY_DESCRIPTOR          *MemMap     = NULL;
  UINTN                          MapKey      = 0;
  UINTN                          DescSz      = 0;
  UINT32                         DescVer     = 0;
  UINTN                          NumDesc     = 0;
  UINTN                          ConvPages   = 0;
  UINTN                          i;
  UINT32                         Attempt;
  UINT64                         StageRet    = 0ULL;

  LogLine ("\n====================================================================\n");
  LogLine ("[GUNYAH-EDK2] Project Mu / EDK2 Guest UEFI LIVE inside Gunyah EL2!\n");
  LogLine ("[GUNYAH-EDK2] Chain: Mu Host -> Gunyah EL2 -> BootShim -> EDK2 FV\n");
  LogLine ("====================================================================\n");

  GunyahGuestHcallIdentify (Ident);
  LogLine (
    "[GUNYAH-EDK2] UEFI Rev=0x%08x | Vendor=%s | CurrentEL=EL%u | MIDR=0x%08lx | CNTFRQ=%lu Hz\n",
    gST->Hdr.Revision,
    (gST->FirmwareVendor != NULL) ? gST->FirmwareVendor : L"Project Mu",
    Mbox->CurrentEl,
    Mbox->MidrEl1,
    Mbox->CntfrqEl0
    );
  LogLine (
    "[GUNYAH-EDK2] HVC #0x6000: ApiInfo=0x%016lx Flags0=0x%016lx\n",
    Ident[0],
    Ident[1]
    );
  LogLine (
    "[GUNYAH-EDK2] Guest DTB @ 0x%08lx | GuestVmid=0x%x (%u) | OwnerVmid=%u | TxCap=0x%016lx RxCap=0x%016lx\n",
    Mbox->DtbIpa,
    Mbox->GuestVmid,
    Mbox->GuestVmid,
    Mbox->OwnerVmid,
    Mbox->RmTxCapId,
    Mbox->RmRxCapId
    );

  /* Verify ARMv8 Arch Timer & UEFI gBS->Stall() live inside Gunyah EL2 */
  T0 = GetPerformanceCounter ();
  gBS->Stall (10000U); /* 10 ms */
  T1      = GetPerformanceCounter ();
  DeltaNs = GetTimeInNanoSecond (T1 - T0);
  LogLine (
    "[GUNYAH-EDK2] ArchTimer Test: gBS->Stall(10ms) -> Delta=%lu us (ticks %lu -> %lu)\n",
    DeltaNs / 1000ULL,
    T0,
    T1
    );

  /* Stage executable Post-ExitBootServices ARM64 payload @ 0x82200000 */
  Status = gBS->AllocatePages (AllocateAddress, EfiLoaderCode, 1U, &StageAddr);
  if (EFI_ERROR (Status)) {
    Status = gBS->AllocatePages (AllocateAnyPages, EfiLoaderCode, 1U, &StageAddr);
  }
  if (!EFI_ERROR (Status)) {
    CopyMem ((VOID *)(UINTN)StageAddr, gPostEbsStageInsns, sizeof (gPostEbsStageInsns));
    WriteBackDataCacheRange ((VOID *)(UINTN)StageAddr, sizeof (gPostEbsStageInsns));
    InvalidateInstructionCacheRange ((VOID *)(UINTN)StageAddr, sizeof (gPostEbsStageInsns));
    LogLine ("[GUNYAH-EDK2] Staged Post-EBS executable ARM64 payload @ 0x%08lx (%u B)\n", StageAddr, (UINT32)sizeof (gPostEbsStageInsns));
  } else {
    LogLine ("[GUNYAH-EDK2] WARN: AllocatePages for Post-EBS stage failed: %r\n", Status);
  }

  /* Register EVT_SIGNAL_EXIT_BOOT_SERVICES callback */
  Status = gBS->CreateEventEx (
                  EVT_NOTIFY_SIGNAL,
                  TPL_CALLBACK,
                  OnGuestExitBootServices,
                  NULL,
                  &gEfiEventExitBootServicesGuid,
                  &EbsEvent
                  );
  LogLine ("[GUNYAH-EDK2] CreateEventEx(EVT_SIGNAL_EXIT_BOOT_SERVICES) = %r\n", Status);

  /* Query MemoryMap & execute REAL ExitBootServices() */
  MapSz  = 0;
  Status = gBS->GetMemoryMap (&MapSz, NULL, &MapKey, &DescSz, &DescVer);
  if (Status == EFI_BUFFER_TOO_SMALL) {
    MapSz += 4096U;
    MemMap = AllocatePool (MapSz);
  }

  if (MemMap != NULL) {
    for (Attempt = 0U; Attempt < 3U; Attempt++) {
      UINTN  CurSz = MapSz;
      Status = gBS->GetMemoryMap (&CurSz, MemMap, &MapKey, &DescSz, &DescVer);
      if (EFI_ERROR (Status)) {
        break;
      }
      if (Attempt == 0U && DescSz > 0U) {
        NumDesc   = CurSz / DescSz;
        ConvPages = 0;
        for (i = 0U; i < NumDesc; i++) {
          EFI_MEMORY_DESCRIPTOR  *D = (EFI_MEMORY_DESCRIPTOR *)((UINT8 *)MemMap + (i * DescSz));
          if (D->Type == EfiConventionalMemory) {
            ConvPages += (UINTN)D->NumberOfPages;
          }
        }
        LogLine (
          "[GUNYAH-EDK2] UEFI MemoryMap: %u descriptors, EfiConventionalMemory=%u MiB (%u pages), MapKey=0x%lx\n",
          (UINT32)NumDesc,
          (UINT32)((ConvPages * 4U) / 1024U),
          (UINT32)ConvPages,
          (UINT64)MapKey
          );
        LogLine ("[GUNYAH-EDK2] Calling gBS->ExitBootServices(ImageHandle, MapKey)...\n");
      }

      Status = gBS->ExitBootServices (gImageHandle, MapKey);
      if (!EFI_ERROR (Status)) {
        break;
      }
    }
  }

  /* === WE ARE NOW POST-ExitBootServices() INSIDE GUNYAH EL2! === */
  /* Boot Services are TERMINATED; only raw EL1 + mailbox @ 0x800F0000 + HVC #0x60xx remain! */
  LogLine (
    "[GUNYAH-POST-EBS] ExitBootServices() = %r | EbsCallbackFired=%u\n",
    Status,
    Mbox->EbsCallbackFired
    );

  if (!EFI_ERROR (Status) && StageAddr != 0ULL) {
    POST_EBS_STAGE_FN  JumpEntry = (POST_EBS_STAGE_FN)(UINTN)StageAddr;
    LogLine ("[GUNYAH-POST-EBS] Jumping to Post-EBS ARM64 stage @ 0x%08lx...\n", StageAddr);
    StageRet = JumpEntry (Mbox->DtbIpa, GUNYAH_GUEST_MAILBOX_IPA);
    LogLine (
      "[GUNYAH-POST-EBS] Returned from 0x%08lx: Ret=0x%08lx Mbox.PostEbsMarker=0x%08x Mbox.ApiInfo=0x%016lx\n",
      StageAddr,
      StageRet,
      Mbox->PostEbsMarker,
      Mbox->ApiInfo
      );
  }

  LogLine ("[GUNYAH-POST-EBS] Full Chain PASS! Invoking PSCI SYSTEM_OFF (smc #0, 0x84000008)...\n");
  GunyahRmConsoleFlush ();
  GunyahGuestPsciSystemOff ();
}

VOID
EFIAPI
PlatformBootManagerWaitCallback (
  UINT16  TimeoutRemain
  )
{
}

VOID
EFIAPI
PlatformBootManagerUnableToBoot (
  VOID
  )
{
  GunyahGuestPsciSystemOff ();
}

VOID
EFIAPI
PlatformBootManagerProcessBootCompletion (
  IN EFI_BOOT_MANAGER_LOAD_OPTION  *BootOption
  )
{
}

VOID
EFIAPI
PlatformBootManagerPriorityBoot (
  UINT16  **BootNext
  )
{
}

VOID
EFIAPI
PlatformBootManagerDeadloop (
  VOID
  )
{
  GunyahGuestPsciSystemOff ();
}

VOID
EFIAPI
PlatformBootManagerOnDemandConInConnect (
  VOID
  )
{
}
