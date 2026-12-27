/** @file
  Np05jCrashDumpDxe — UEFI GOP Framebuffer Crash Dumper for NP05J (SM8750P EL1)
  Uses EFI_CPU_ARCH_PROTOCOL.RegisterInterruptHandler (never overwrites VBAR_EL1),
  draws a bottom-220px dark-red (0xFF7A0C18) exception banner with 5x7 ASCII font,
  cleans D-cache via `dc cvac` + `dsb sy` ONLY, publishes volatile RT var
  `Np05jCrashDiag`, and unregisters cleanly at ExitBootServices().

  Zero hooks on ExitBootServices / SetVirtualAddressMap / winload.efi.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>
#include <Guid/EventGroup.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/PrintLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include <Protocol/Cpu.h>
#include <Protocol/DebugSupport.h>
#include <Protocol/GraphicsOutput.h>

#define NP05J_CRASH_MAGIC       0x52434A4EU /* 'NJCR' */
#define NP05J_CRASH_VERSION     1U
#define NP05J_CRASH_VAR_NAME    L"Np05jCrashDiag"
#define NP05J_BANNER_HEIGHT     220U
#define NP05J_BANNER_BG_ARGB    0xFF7A0C18U
#define NP05J_BANNER_FG_ARGB    0xFFF8F9FAU
#define NP05J_BANNER_HDR_ARGB   0xFFFFD166U

extern VOID EFIAPI Np05jCleanDcacheRange (
  IN VOID  *Addr,
  IN UINTN  Len
  );

STATIC EFI_GUID mNp05jCrashDiagGuid = {
  0x4E503035, 0x4A05, 0x4352, { 0x41, 0x53, 0x48, 0x44, 0x49, 0x41, 0x47, 0x01 }
};

typedef struct {
  UINT32 Magic;
  UINT32 Version;
  UINT32 Installed;
  UINT32 GopReady;
  UINT64 FbBase;
  UINT32 FbWidth;
  UINT32 FbHeight;
  UINT32 FbPitch;
  UINT32 Reserved;
} NP05J_CRASH_DIAG_VAR;

typedef struct {
  UINT32 Magic;
  UINT32 ExcType;
  UINT64 Elr;
  UINT64 Esr;
  UINT64 Far;
  UINT64 Spsr;
  UINT64 Sp;
  UINT64 Lr;
  UINT64 X[8];
} NP05J_CRASH_RECORD;

STATIC EFI_CPU_ARCH_PROTOCOL *mCpuArch     = NULL;
STATIC EFI_EVENT              mGopEvent    = NULL;
STATIC VOID                  *mGopReg      = NULL;
STATIC EFI_EVENT              mEbsEvent    = NULL;
STATIC BOOLEAN                mHandlersSet = FALSE;
STATIC NP05J_CRASH_RECORD     mLastCrash;

STATIC NP05J_CRASH_DIAG_VAR mCrashVar = {
  NP05J_CRASH_MAGIC,
  NP05J_CRASH_VERSION,
  0U, 0U,
  0ULL,
  0U, 0U, 0U, 0U
};

/* Compact 5x7 column-major ASCII font for 0x20 (' ') .. 0x5F ('_') */
STATIC CONST UINT8 mFont5x7[64][5] = {
  { 0x00, 0x00, 0x00, 0x00, 0x00 }, /*   */
  { 0x00, 0x00, 0x5F, 0x00, 0x00 }, /* ! */
  { 0x00, 0x07, 0x00, 0x07, 0x00 }, /* " */
  { 0x14, 0x7F, 0x14, 0x7F, 0x14 }, /* # */
  { 0x24, 0x2A, 0x7F, 0x2A, 0x12 }, /* $ */
  { 0x23, 0x13, 0x08, 0x64, 0x62 }, /* % */
  { 0x36, 0x49, 0x55, 0x22, 0x50 }, /* & */
  { 0x00, 0x05, 0x03, 0x00, 0x00 }, /* ' */
  { 0x00, 0x1C, 0x22, 0x41, 0x00 }, /* ( */
  { 0x00, 0x41, 0x22, 0x1C, 0x00 }, /* ) */
  { 0x14, 0x08, 0x3E, 0x08, 0x14 }, /* * */
  { 0x08, 0x08, 0x3E, 0x08, 0x08 }, /* + */
  { 0x00, 0x50, 0x30, 0x00, 0x00 }, /* , */
  { 0x08, 0x08, 0x08, 0x08, 0x08 }, /* - */
  { 0x00, 0x60, 0x60, 0x00, 0x00 }, /* . */
  { 0x20, 0x10, 0x08, 0x04, 0x02 }, /* / */
  { 0x3E, 0x51, 0x49, 0x45, 0x3E }, /* 0 */
  { 0x00, 0x42, 0x7F, 0x40, 0x00 }, /* 1 */
  { 0x42, 0x61, 0x51, 0x49, 0x46 }, /* 2 */
  { 0x21, 0x41, 0x45, 0x4B, 0x31 }, /* 3 */
  { 0x18, 0x14, 0x12, 0x7F, 0x10 }, /* 4 */
  { 0x27, 0x45, 0x45, 0x45, 0x39 }, /* 5 */
  { 0x3C, 0x4A, 0x49, 0x49, 0x30 }, /* 6 */
  { 0x01, 0x71, 0x09, 0x05, 0x03 }, /* 7 */
  { 0x36, 0x49, 0x49, 0x49, 0x36 }, /* 8 */
  { 0x06, 0x49, 0x49, 0x29, 0x1E }, /* 9 */
  { 0x00, 0x36, 0x36, 0x00, 0x00 }, /* : */
  { 0x00, 0x56, 0x36, 0x00, 0x00 }, /* ; */
  { 0x08, 0x14, 0x22, 0x41, 0x00 }, /* < */
  { 0x14, 0x14, 0x14, 0x14, 0x14 }, /* = */
  { 0x00, 0x41, 0x22, 0x14, 0x08 }, /* > */
  { 0x02, 0x01, 0x51, 0x09, 0x06 }, /* ? */
  { 0x32, 0x49, 0x79, 0x41, 0x3E }, /* @ */
  { 0x7E, 0x11, 0x11, 0x11, 0x7E }, /* A */
  { 0x7F, 0x49, 0x49, 0x49, 0x36 }, /* B */
  { 0x3E, 0x41, 0x41, 0x41, 0x22 }, /* C */
  { 0x7F, 0x41, 0x41, 0x22, 0x1C }, /* D */
  { 0x7F, 0x49, 0x49, 0x49, 0x41 }, /* E */
  { 0x7F, 0x09, 0x09, 0x09, 0x01 }, /* F */
  { 0x3E, 0x41, 0x49, 0x49, 0x7A }, /* G */
  { 0x7F, 0x08, 0x08, 0x08, 0x7F }, /* H */
  { 0x00, 0x41, 0x7F, 0x41, 0x00 }, /* I */
  { 0x20, 0x40, 0x41, 0x3F, 0x01 }, /* J */
  { 0x7F, 0x08, 0x14, 0x22, 0x41 }, /* K */
  { 0x7F, 0x40, 0x40, 0x40, 0x40 }, /* L */
  { 0x7F, 0x02, 0x0C, 0x02, 0x7F }, /* M */
  { 0x7F, 0x04, 0x08, 0x10, 0x7F }, /* N */
  { 0x3E, 0x41, 0x41, 0x41, 0x3E }, /* O */
  { 0x7F, 0x09, 0x09, 0x09, 0x06 }, /* P */
  { 0x3E, 0x41, 0x51, 0x21, 0x5E }, /* Q */
  { 0x7F, 0x09, 0x19, 0x29, 0x46 }, /* R */
  { 0x46, 0x49, 0x49, 0x49, 0x31 }, /* S */
  { 0x01, 0x01, 0x7F, 0x01, 0x01 }, /* T */
  { 0x3F, 0x40, 0x40, 0x40, 0x3F }, /* U */
  { 0x1F, 0x20, 0x40, 0x20, 0x1F }, /* V */
  { 0x3F, 0x40, 0x38, 0x40, 0x3F }, /* W */
  { 0x63, 0x14, 0x08, 0x14, 0x63 }, /* X */
  { 0x07, 0x08, 0x70, 0x08, 0x07 }, /* Y */
  { 0x61, 0x51, 0x49, 0x45, 0x43 }, /* Z */
  { 0x00, 0x7F, 0x41, 0x41, 0x00 }, /* [ */
  { 0x02, 0x04, 0x08, 0x10, 0x20 }, /* \ */
  { 0x00, 0x41, 0x41, 0x7F, 0x00 }, /* ] */
  { 0x04, 0x02, 0x01, 0x02, 0x04 }, /* ^ */
  { 0x40, 0x40, 0x40, 0x40, 0x40 }  /* _ */
};

STATIC
VOID
PublishCrashDiagVar (
  VOID
  )
{
  (VOID)gRT->SetVariable (
               NP05J_CRASH_VAR_NAME,
               &mNp05jCrashDiagGuid,
               EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS,
               sizeof (mCrashVar),
               &mCrashVar
               );
}

STATIC
VOID
TryCaptureGop (
  VOID
  )
{
  EFI_GRAPHICS_OUTPUT_PROTOCOL *Gop = NULL;

  if (EFI_ERROR (gBS->LocateProtocol (&gEfiGraphicsOutputProtocolGuid, NULL, (VOID **)&Gop)) ||
      Gop == NULL || Gop->Mode == NULL || Gop->Mode->Info == NULL ||
      Gop->Mode->FrameBufferBase == 0ULL) {
    return;
  }

  mCrashVar.GopReady = 1U;
  mCrashVar.FbBase   = (UINT64)Gop->Mode->FrameBufferBase;
  mCrashVar.FbWidth  = Gop->Mode->Info->HorizontalResolution;
  mCrashVar.FbHeight = Gop->Mode->Info->VerticalResolution;
  mCrashVar.FbPitch  = Gop->Mode->Info->PixelsPerScanLine * 4U;
  PublishCrashDiagVar ();
}

STATIC
VOID
EFIAPI
OnGopAvailable (
  IN EFI_EVENT Event,
  IN VOID     *Context
  )
{
  (VOID)Event;
  (VOID)Context;
  TryCaptureGop ();
}

STATIC
VOID
FbDrawChar (
  IN UINT32      *Fb,
  IN UINT32       PitchPx,
  IN UINT32       W,
  IN UINT32       H,
  IN UINT32       X0,
  IN UINT32       Y0,
  IN CHAR8        Ch,
  IN UINT32       Color
  )
{
  UINT32 Col;
  UINT32 Row;
  UINT32 Sy;
  UINT32 Sx;
  UINT8  Bits;

  if (Ch >= 'a' && Ch <= 'z') {
    Ch = (CHAR8)(Ch - 'a' + 'A');
  }
  if (Ch < 0x20 || Ch > 0x5F) {
    Ch = ' ';
  }
  for (Col = 0U; Col < 5U; Col++) {
    Bits = mFont5x7[(UINTN)(Ch - 0x20)][Col];
    for (Row = 0U; Row < 7U; Row++) {
      if ((Bits & (1U << Row)) == 0U) {
        continue;
      }
      for (Sy = 0U; Sy < 2U; Sy++) {
        UINT32 Py = Y0 + Row * 2U + Sy;
        if (Py >= H) {
          continue;
        }
        for (Sx = 0U; Sx < 2U; Sx++) {
          UINT32 Px = X0 + Col * 2U + Sx;
          if (Px < W) {
            Fb[(UINTN)Py * PitchPx + Px] = Color;
          }
        }
      }
    }
  }
}

STATIC
VOID
FbDrawStr (
  IN UINT32      *Fb,
  IN UINT32       PitchPx,
  IN UINT32       W,
  IN UINT32       H,
  IN UINT32       X0,
  IN UINT32       Y0,
  IN CONST CHAR8 *Str,
  IN UINT32       Color
  )
{
  UINT32 X = X0;

  while (*Str != '\0' && (X + 12U) < W) {
    FbDrawChar (Fb, PitchPx, W, H, X, Y0, *Str, Color);
    X += 12U;
    Str++;
  }
}

STATIC
VOID
EFIAPI
Np05jOnCpuException (
  IN EFI_EXCEPTION_TYPE ExceptionType,
  IN EFI_SYSTEM_CONTEXT SystemContext
  )
{
  EFI_SYSTEM_CONTEXT_AARCH64 *Ctx = SystemContext.SystemContextAArch64;

  mLastCrash.Magic   = NP05J_CRASH_MAGIC;
  mLastCrash.ExcType = (UINT32)ExceptionType;
  if (Ctx != NULL) {
    mLastCrash.Elr  = Ctx->ELR;
    mLastCrash.Esr  = Ctx->ESR;
    mLastCrash.Far  = Ctx->FAR;
    mLastCrash.Spsr = Ctx->SPSR;
    mLastCrash.Sp   = Ctx->SP;
    mLastCrash.Lr   = Ctx->LR;
    mLastCrash.X[0] = Ctx->X0;
    mLastCrash.X[1] = Ctx->X1;
    mLastCrash.X[2] = Ctx->X2;
    mLastCrash.X[3] = Ctx->X3;
    mLastCrash.X[4] = Ctx->X4;
    mLastCrash.X[5] = Ctx->X5;
    mLastCrash.X[6] = Ctx->X6;
    mLastCrash.X[7] = Ctx->X7;
  }

  DEBUG ((DEBUG_ERROR,
    "[Np05jCrashDumpDxe] EXC=%u ELR=0x%016lx ESR=0x%016lx FAR=0x%016lx SPSR=0x%016lx SP=0x%016lx LR=0x%016lx\n",
    mLastCrash.ExcType, mLastCrash.Elr, mLastCrash.Esr, mLastCrash.Far,
    mLastCrash.Spsr, mLastCrash.Sp, mLastCrash.Lr));

  if (mCrashVar.GopReady && mCrashVar.FbBase != 0ULL &&
      mCrashVar.FbWidth >= 320U && mCrashVar.FbHeight >= NP05J_BANNER_HEIGHT &&
      mCrashVar.FbPitch >= mCrashVar.FbWidth * 4U) {
    UINT32 *Fb      = (UINT32 *)(UINTN)mCrashVar.FbBase;
    UINT32  PitchPx = mCrashVar.FbPitch / 4U;
    UINT32  YStart  = mCrashVar.FbHeight - NP05J_BANNER_HEIGHT;
    UINT32  Y;
    UINT32  X;
    CHAR8   Line[160];

    for (Y = YStart; Y < mCrashVar.FbHeight; Y++) {
      UINT32 *RowPtr = Fb + (UINTN)Y * PitchPx;
      for (X = 0U; X < mCrashVar.FbWidth; X++) {
        RowPtr[X] = NP05J_BANNER_BG_ARGB;
      }
    }

    AsciiSPrint (Line, sizeof (Line), "NP05J UEFI EXCEPTION  TYPE=%u", mLastCrash.ExcType);
    FbDrawStr (Fb, PitchPx, mCrashVar.FbWidth, mCrashVar.FbHeight, 24U, YStart + 18U, Line, NP05J_BANNER_HDR_ARGB);

    AsciiSPrint (Line, sizeof (Line), "ELR=0x%016lx  ESR=0x%016lx  FAR=0x%016lx",
      mLastCrash.Elr, mLastCrash.Esr, mLastCrash.Far);
    FbDrawStr (Fb, PitchPx, mCrashVar.FbWidth, mCrashVar.FbHeight, 24U, YStart + 46U, Line, NP05J_BANNER_FG_ARGB);

    AsciiSPrint (Line, sizeof (Line), "SPSR=0x%016lx SP=0x%016lx  LR=0x%016lx",
      mLastCrash.Spsr, mLastCrash.Sp, mLastCrash.Lr);
    FbDrawStr (Fb, PitchPx, mCrashVar.FbWidth, mCrashVar.FbHeight, 24U, YStart + 74U, Line, NP05J_BANNER_FG_ARGB);

    AsciiSPrint (Line, sizeof (Line), "X0=%016lx X1=%016lx X2=%016lx X3=%016lx",
      mLastCrash.X[0], mLastCrash.X[1], mLastCrash.X[2], mLastCrash.X[3]);
    FbDrawStr (Fb, PitchPx, mCrashVar.FbWidth, mCrashVar.FbHeight, 24U, YStart + 110U, Line, NP05J_BANNER_FG_ARGB);

    AsciiSPrint (Line, sizeof (Line), "X4=%016lx X5=%016lx X6=%016lx X7=%016lx",
      mLastCrash.X[4], mLastCrash.X[5], mLastCrash.X[6], mLastCrash.X[7]);
    FbDrawStr (Fb, PitchPx, mCrashVar.FbWidth, mCrashVar.FbHeight, 24U, YStart + 138U, Line, NP05J_BANNER_FG_ARGB);

    FbDrawStr (Fb, PitchPx, mCrashVar.FbWidth, mCrashVar.FbHeight, 24U, YStart + 178U,
      "HALTED (DC CVAC FLUSHED) - HOLD POWER TO RESET", NP05J_BANNER_HDR_ARGB);

    Np05jCleanDcacheRange (
      Fb + (UINTN)YStart * PitchPx,
      (UINTN)NP05J_BANNER_HEIGHT * mCrashVar.FbPitch
      );
  }

  CpuDeadLoop ();
}

STATIC
VOID
EFIAPI
OnExitBootServicesUnreg (
  IN EFI_EVENT Event,
  IN VOID     *Context
  )
{
  (VOID)Event;
  (VOID)Context;

  if (mCpuArch != NULL && mHandlersSet) {
    (VOID)mCpuArch->RegisterInterruptHandler (mCpuArch, EXCEPT_AARCH64_SYNCHRONOUS_EXCEPTIONS, NULL);
    (VOID)mCpuArch->RegisterInterruptHandler (mCpuArch, EXCEPT_AARCH64_SERROR, NULL);
    mHandlersSet = FALSE;
  }
}

EFI_STATUS
EFIAPI
Np05jCrashDumpEntry (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE *SystemTable
  )
{
  EFI_STATUS St1;
  EFI_STATUS St2;

  (VOID)ImageHandle;
  (VOID)SystemTable;

  ZeroMem (&mLastCrash, sizeof (mLastCrash));
  TryCaptureGop ();

  if (mCrashVar.GopReady == 0U) {
    if (!EFI_ERROR (gBS->CreateEvent (EVT_NOTIFY_SIGNAL, TPL_CALLBACK, OnGopAvailable, NULL, &mGopEvent))) {
      (VOID)gBS->RegisterProtocolNotify (&gEfiGraphicsOutputProtocolGuid, mGopEvent, &mGopReg);
    }
  }

  if (!EFI_ERROR (gBS->LocateProtocol (&gEfiCpuArchProtocolGuid, NULL, (VOID **)&mCpuArch)) &&
      mCpuArch != NULL && mCpuArch->RegisterInterruptHandler != NULL) {
    St1 = mCpuArch->RegisterInterruptHandler (
                      mCpuArch,
                      EXCEPT_AARCH64_SYNCHRONOUS_EXCEPTIONS,
                      Np05jOnCpuException
                      );
    St2 = mCpuArch->RegisterInterruptHandler (
                      mCpuArch,
                      EXCEPT_AARCH64_SERROR,
                      Np05jOnCpuException
                      );
    if (!EFI_ERROR (St1) || !EFI_ERROR (St2)) {
      mHandlersSet        = TRUE;
      mCrashVar.Installed = 1U;
    }
    DEBUG ((DEBUG_INFO, "[Np05jCrashDumpDxe] Registered CPU handlers: SYNC=%r SERR=%r\n", St1, St2));
  }

  (VOID)gBS->CreateEventEx (
               EVT_NOTIFY_SIGNAL,
               TPL_CALLBACK,
               OnExitBootServicesUnreg,
               NULL,
               &gEfiEventExitBootServicesGuid,
               &mEbsEvent
               );

  PublishCrashDiagVar ();
  return EFI_SUCCESS;
}
