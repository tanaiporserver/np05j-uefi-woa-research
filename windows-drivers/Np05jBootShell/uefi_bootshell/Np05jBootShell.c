/** @file
  Np05jBootShell.c — Pre-OS Autonomous Safety & BootShell Chainer for NP05J (SM8750)

  Executed before Windows bootmgfw.efi (via startup.nsh or ESP\EFI\Boot\BOOTAA64.EFI
  or ESP\EFI\Microsoft\Boot\bootmgfw.efi -> bootmgfw_orig.efi):
    1. Reads CurrentEL, NFDT (@ 0x819F5FC0), HYPM (@ 0x819F5F80), and SM8750 GCC
       QUPv3 I2C8 CBCRs (0x00123000, 0x00123004, 0x001170E4).
    2. Safety Net A (HYP_ASSIGN): If CurrentEL == 1 and HYPM is absent/unassigned,
       executes SMC64 0x42000c16 to assign Global_SYNC (0x82600000, 1 MiB) to
       {VMID_HLOS: RW, VMID_CDSP: RW} and writes XOR32-validated HYPM @ 0x819F5F80.
    3. Safety Net B (I2C8 Clocks): If any of the 3 I2C8 GCC CBCRs is gated, latches
       GCC_APCS_CLOCK_BRANCH_ENA_VOTE (0x00152008 |= 0x180, 0x00152010 |= 0x4000).
    4. Checks ESP for \EFI\NP05J\intsteer_guard.flag (prints clear diagnostic banner
       and short 1.5s notice if BootExecute INTSTEERMODE guard is not yet staged).
    5. Chains cleanly via LoadImage() + StartImage() to \EFI\Microsoft\Boot\bootmgfw_orig.efi
       (fallback: \EFI\Microsoft\Boot\bootmgfw.efi).

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include "UefiBootShell.h"

#define NP05J_HYP_TELEMETRY_ADDR      0x819F5F80ULL
#define NP05J_ABL_FDT_HANDOFF_ADDR    0x819F5FC0ULL
#define NP05J_HYP_TELEMETRY_MAGIC     0x4D505948U /* "HYPM" */
#define NP05J_FDT_HANDOFF_MAGIC       0x5444464EU /* "NFDT" */
#define NP05J_GLOBAL_SYNC_PA          0x82600000ULL
#define NP05J_GLOBAL_SYNC_SIZE        0x00100000ULL
#define SMC_HYP_ASSIGN_64             0x42000C16ULL
#define HYP_ASSIGN_ARG_INFO           0x00001117ULL

/* Verified SM8750 GCC QUPv3 I2C Hub SE8 registers (GCC_CLK_CTL_REG = 0x00110000) */
#define GCC_QUPV3_I2C_S_AHB_CBCR      0x00123000ULL
#define GCC_QUPV3_I2C_CORE_CBCR       0x00123004ULL
#define GCC_QUPV3_I2C_S8_CBCR         0x001170E4ULL
#define GCC_APCS_VOTE_08              0x00152008ULL
#define GCC_APCS_VOTE_10              0x00152010ULL
#define GCC_VOTE_AHB_CORE_MASK        ((1U << 7) | (1U << 8)) /* 0x180 */
#define GCC_VOTE_S8_MASK              (1U << 14)              /* 0x4000 */

#pragma pack(push, 1)
typedef struct {
  UINT32 Magic;
  UINT32 CurrentEl;
  UINT32 TotalEntries;
  UINT32 OkCount;
  UINT64 FirstErrX0;
  UINT64 FirstErrX1;
  UINT32 FirstErrIdx;
  UINT32 Checksum;
} NP05J_HYP_TELEMETRY;

typedef struct {
  UINT32 Magic;
  UINT32 Version;
  UINT64 FdtPhysAddr;
  UINT32 FdtTotalSize;
  UINT32 BootCurrentEl;
  UINT64 Checksum;
} NP05J_FDT_HANDOFF;
#pragma pack(pop)

static EFI_GUID gLoadedImageGuid = { 0x5B1B31A1U, 0x9562U, 0x11D2U, { 0x8EU, 0x3FU, 0x00U, 0xA0U, 0xC9U, 0x69U, 0x72U, 0x3BU } };
static EFI_GUID gSimpleFsGuid    = { 0x0964E5B22U, 0x6459U, 0x11D2U, { 0x8EU, 0x39U, 0x00U, 0xA0U, 0xC9U, 0x69U, 0x72U, 0x3BU } };
static EFI_GUID gDevPathGuid     = { 0x09576E91U, 0x6D3FU, 0x11D2U, { 0x8EU, 0x39U, 0x00U, 0xA0U, 0xC9U, 0x69U, 0x72U, 0x3BU } };

static inline UINT32 ReadMmio32(UINT64 Addr) {
  return *(volatile const UINT32 *)(UINTN)Addr;
}

static inline VOID WriteMmio32(UINT64 Addr, UINT32 Val) {
  *(volatile UINT32 *)(UINTN)Addr = Val;
}

static inline BOOLEAN HalClkIsOn(UINT32 Cbcr) {
  UINT32 Fsm = (Cbcr >> 28) & 0xFU;
  return (Fsm == 0U || Fsm == 2U) ? TRUE : FALSE;
}

static VOID ConPrint(EFI_SYSTEM_TABLE *St, CONST CHAR16 *Str) {
  if (St && St->ConOut && St->ConOut->OutputString) {
    St->ConOut->OutputString(St->ConOut, (CHAR16 *)Str);
  }
}

static VOID ConPrintHex64(EFI_SYSTEM_TABLE *St, UINT64 Val) {
  CHAR16 Buf[19];
  static CONST CHAR16 Hex[] = u"0123456789ABCDEF";
  Buf[0] = u'0'; Buf[1] = u'x';
  for (int i = 0; i < 16; i++) {
    Buf[2 + i] = Hex[(Val >> ((15 - i) * 4)) & 0xFU];
  }
  Buf[18] = 0;
  ConPrint(St, Buf);
}

static VOID MemZero(VOID *Dst, UINTN Len) {
  UINT8 *p = (UINT8 *)Dst;
  for (UINTN i = 0; i < Len; i++) p[i] = 0U;
}

static VOID MemCopy(VOID *Dst, CONST VOID *Src, UINTN Len) {
  UINT8 *d = (UINT8 *)Dst;
  CONST UINT8 *s = (CONST UINT8 *)Src;
  for (UINTN i = 0; i < Len; i++) d[i] = s[i];
}

static VOID CleanDcacheRange(CONST VOID *Addr, UINTN Len) {
  UINTN p = ((UINTN)Addr) & ~63ULL;
  UINTN end = ((UINTN)Addr) + Len;
  while (p < end) {
    __asm__ __volatile__("dc cvac, %0" : : "r"(p) : "memory");
    p += 64U;
  }
  __asm__ __volatile__("dsb sy\n isb" : : : "memory");
}

static VOID InvalidateDcacheRange(CONST VOID *Addr, UINTN Len) {
  UINTN p = ((UINTN)Addr) & ~63ULL;
  UINTN end = ((UINTN)Addr) + Len;
  while (p < end) {
    __asm__ __volatile__("dc civac, %0" : : "r"(p) : "memory");
    p += 64U;
  }
  __asm__ __volatile__("dsb sy\n isb" : : : "memory");
}

static UINT32 ReadCurrentEl(VOID) {
  UINT64 El = 0;
  __asm__ __volatile__("mrs %0, CurrentEL" : "=r"(El));
  return (UINT32)((El >> 2) & 3U);
}

static UINT32 ComputeHypmCsum(CONST NP05J_HYP_TELEMETRY *T) {
  CONST UINT32 *W = (CONST UINT32 *)T;
  UINT32 Acc = 0U;
  for (UINTN i = 0; i < 9U; i++) Acc ^= W[i];
  return Acc;
}

static BOOLEAN RunHypAssignFallbackIfNeeded(EFI_SYSTEM_TABLE *St, UINT32 CurEl) {
  volatile NP05J_HYP_TELEMETRY *Mb = (volatile NP05J_HYP_TELEMETRY *)(UINTN)NP05J_HYP_TELEMETRY_ADDR;
  NP05J_HYP_TELEMETRY Snap;
  InvalidateDcacheRange((CONST VOID *)Mb, sizeof(Snap));
  MemCopy(&Snap, (CONST VOID *)Mb, sizeof(Snap));

  if (Snap.Magic == NP05J_HYP_TELEMETRY_MAGIC && Snap.CurrentEl == 1U &&
      Snap.TotalEntries > 0U && Snap.OkCount == Snap.TotalEntries &&
      Snap.Checksum == ComputeHypmCsum(&Snap)) {
    return TRUE;
  }
  if (CurEl != 1U) return FALSE;

  typedef struct {
    UINT64 Pa, Size;
    UINT32 SrcVm, Pad0;
    struct { UINT32 Vm, Perm; UINT64 Ctx, CtxSz; } Dst[2];
    UINT64 SrcSz, DstPtr, DstSz, Pad1;
  } HYP_SCRATCH;
  static HYP_SCRATCH __attribute__((aligned(64))) Sc;

  MemZero(&Sc, sizeof(Sc));
  Sc.Pa = NP05J_GLOBAL_SYNC_PA;
  Sc.Size = NP05J_GLOBAL_SYNC_SIZE;
  Sc.SrcVm = 3U;      /* VMID_HLOS */
  Sc.Dst[0].Vm = 3U;  Sc.Dst[0].Perm = 6U;
  Sc.Dst[1].Vm = 30U; Sc.Dst[1].Perm = 6U;
  Sc.SrcSz = 4U;
  Sc.DstPtr = (UINT64)(UINTN)&Sc.Dst[0];
  Sc.DstSz = sizeof(Sc.Dst);
  CleanDcacheRange(&Sc, sizeof(Sc));

  register UINT64 x0 __asm__("x0") = SMC_HYP_ASSIGN_64;
  register UINT64 x1 __asm__("x1") = HYP_ASSIGN_ARG_INFO;
  register UINT64 x2 __asm__("x2") = (UINT64)(UINTN)&Sc.Pa;
  register UINT64 x3 __asm__("x3") = 16ULL;
  register UINT64 x4 __asm__("x4") = (UINT64)(UINTN)&Sc.SrcVm;
  register UINT64 x5 __asm__("x5") = (UINT64)(UINTN)&Sc.SrcSz;
  register UINT64 x6 __asm__("x6") = 0ULL;
  register UINT64 x7 __asm__("x7") = 0ULL;
  __asm__ __volatile__("smc #0" : "+r"(x0), "+r"(x1) : "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x6), "r"(x7) : "memory");

  MemZero(&Snap, sizeof(Snap));
  Snap.Magic = NP05J_HYP_TELEMETRY_MAGIC;
  Snap.CurrentEl = CurEl;
  Snap.TotalEntries = 1U;
  Snap.OkCount = (x0 == 0ULL) ? 1U : 0U;
  Snap.FirstErrX0 = x0;
  Snap.FirstErrX1 = x1;
  Snap.FirstErrIdx = (x0 == 0ULL) ? 0xFFFFFFFFU : 0U;
  Snap.Checksum = ComputeHypmCsum(&Snap);
  MemCopy((VOID *)Mb, &Snap, sizeof(Snap));
  CleanDcacheRange((CONST VOID *)Mb, sizeof(Snap));

  ConPrint(St, (x0 == 0ULL) ? u"[BootShell] HYPM SMC64 fallback OK (0x82600000 assigned)\r\n"
                            : u"[BootShell] HYPM SMC64 fallback returned err\r\n");
  return (x0 == 0ULL) ? TRUE : FALSE;
}

static EFI_DEVICE_PATH_PROTOCOL *BuildChildFileDevicePath(
  EFI_BOOT_SERVICES *Bs, EFI_HANDLE DeviceHandle, CONST CHAR16 *FilePathStr
) {
  EFI_DEVICE_PATH_PROTOCOL *BaseDp = NULL;
  if (EFI_ERROR(Bs->HandleProtocol(DeviceHandle, &gDevPathGuid, (VOID **)&BaseDp)) || !BaseDp) {
    return NULL;
  }
  /* Walk to End-of-Entire-Device-Path node (0x7F, 0xFF) */
  UINTN PrefixLen = 0U;
  EFI_DEVICE_PATH_PROTOCOL *Cur = BaseDp;
  while (!(Cur->Type == 0x7FU && Cur->SubType == 0xFFU)) {
    UINT16 Len = (UINT16)Cur->Length[0] | ((UINT16)Cur->Length[1] << 8);
    if (Len < 4U) break;
    PrefixLen += Len;
    Cur = (EFI_DEVICE_PATH_PROTOCOL *)((UINT8 *)Cur + Len);
  }
  UINTN StrChars = 0U;
  while (FilePathStr[StrChars] != 0) StrChars++;
  UINTN FileNodeBytes = 4U + (StrChars + 1U) * 2U;
  UINTN TotalBytes = PrefixLen + FileNodeBytes + 4U;

  UINT8 *Out = NULL;
  if (EFI_ERROR(Bs->AllocatePool(EfiLoaderData, TotalBytes, (VOID **)&Out)) || !Out) {
    return NULL;
  }
  MemCopy(Out, BaseDp, PrefixLen);
  EFI_DEVICE_PATH_PROTOCOL *Fn = (EFI_DEVICE_PATH_PROTOCOL *)(Out + PrefixLen);
  Fn->Type = 4U; Fn->SubType = 4U;
  Fn->Length[0] = (UINT8)(FileNodeBytes & 0xFFU);
  Fn->Length[1] = (UINT8)((FileNodeBytes >> 8) & 0xFFU);
  MemCopy(Out + PrefixLen + 4U, FilePathStr, (StrChars + 1U) * 2U);
  UINT8 *End = Out + PrefixLen + FileNodeBytes;
  End[0] = 0x7FU; End[1] = 0xFFU; End[2] = 4U; End[3] = 0U;
  return (EFI_DEVICE_PATH_PROTOCOL *)Out;
}

static EFI_STATUS TryLoadAndStartEfi(
  EFI_HANDLE ParentHandle, EFI_BOOT_SERVICES *Bs,
  EFI_HANDLE DevHandle, EFI_FILE_PROTOCOL *Root, CONST CHAR16 *Path
) {
  EFI_FILE_PROTOCOL *File = NULL;
  EFI_STATUS St = Root->Open(Root, &File, (CHAR16 *)Path, EFI_OPEN_FILE_READ, 0ULL);
  if (EFI_ERROR(St) || !File) return St;

  /* Read into a growing buffer (max 16 MiB for bootmgfw.efi) */
  UINTN Cap = 4U * 1024U * 1024U;
  VOID *Buf = NULL;
  St = Bs->AllocatePool(EfiLoaderData, Cap, &Buf);
  if (EFI_ERROR(St) || !Buf) { File->Close(File); return St; }

  UINTN Total = 0U;
  for (;;) {
    UINTN Chunk = Cap - Total;
    if (Chunk == 0U) {
      UINTN NewCap = Cap * 2U;
      VOID *NewBuf = NULL;
      if (NewCap > 16U * 1024U * 1024U || EFI_ERROR(Bs->AllocatePool(EfiLoaderData, NewCap, &NewBuf))) {
        Bs->FreePool(Buf); File->Close(File); return EFI_NOT_FOUND;
      }
      MemCopy(NewBuf, Buf, Total);
      Bs->FreePool(Buf);
      Buf = NewBuf; Cap = NewCap; Chunk = Cap - Total;
    }
    UINTN ReadBytes = Chunk;
    St = File->Read(File, &ReadBytes, (UINT8 *)Buf + Total);
    if (EFI_ERROR(St) || ReadBytes == 0U) break;
    Total += ReadBytes;
  }
  File->Close(File);

  if (Total < 512U) { Bs->FreePool(Buf); return EFI_NOT_FOUND; }

  EFI_DEVICE_PATH_PROTOCOL *Dp = BuildChildFileDevicePath(Bs, DevHandle, Path);
  EFI_HANDLE Child = NULL;
  St = Bs->LoadImage(FALSE, ParentHandle, Dp, Buf, Total, &Child);
  if (Dp) Bs->FreePool(Dp);
  Bs->FreePool(Buf);
  if (EFI_ERROR(St) || !Child) return St;

  Bs->SetWatchdogTimer(0U, 0ULL, 0U, NULL);
  return Bs->StartImage(Child, NULL, NULL);
}

EFI_STATUS EFIAPI EfiMain(IN EFI_HANDLE ImageHandle, IN EFI_SYSTEM_TABLE *SystemTable) {
  EFI_BOOT_SERVICES *Bs = SystemTable->BootServices;
  UINT32 CurEl = ReadCurrentEl();

  ConPrint(SystemTable, u"\r\n=== NP05J SM8750 Autonomous BootShell (Round-2) ===\r\n");
  ConPrint(SystemTable, u"[BootShell] CurrentEL = ");
  ConPrintHex64(SystemTable, (UINT64)CurEl);

  volatile NP05J_FDT_HANDOFF *Nfdt = (volatile NP05J_FDT_HANDOFF *)(UINTN)NP05J_ABL_FDT_HANDOFF_ADDR;
  ConPrint(SystemTable, (Nfdt->Magic == NP05J_FDT_HANDOFF_MAGIC) ? u" | NFDT=OK" : u" | NFDT=MISSING");
  (VOID)RunHypAssignFallbackIfNeeded(SystemTable, CurEl);

  /* Latch APCS QUPv3 I2C8 votes if any CBCR is gated */
  UINT32 cAhb = ReadMmio32(GCC_QUPV3_I2C_S_AHB_CBCR);
  UINT32 cCore = ReadMmio32(GCC_QUPV3_I2C_CORE_CBCR);
  UINT32 cS8 = ReadMmio32(GCC_QUPV3_I2C_S8_CBCR);
  if (!HalClkIsOn(cAhb) || !HalClkIsOn(cCore) || !HalClkIsOn(cS8)) {
    WriteMmio32(GCC_APCS_VOTE_08, ReadMmio32(GCC_APCS_VOTE_08) | GCC_VOTE_AHB_CORE_MASK);
    WriteMmio32(GCC_APCS_VOTE_10, ReadMmio32(GCC_APCS_VOTE_10) | GCC_VOTE_S8_MASK);
    Bs->Stall(50U);
    ConPrint(SystemTable, u"[BootShell] I2C8 GCC APCS votes latched\r\n");
  } else {
    ConPrint(SystemTable, u"[BootShell] I2C8 GCC clocks ON\r\n");
  }

  EFI_LOADED_IMAGE_PROTOCOL *Loaded = NULL;
  EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *Sfs = NULL;
  EFI_FILE_PROTOCOL *Root = NULL;
  if (!EFI_ERROR(Bs->HandleProtocol(ImageHandle, &gLoadedImageGuid, (VOID **)&Loaded)) && Loaded && Loaded->DeviceHandle) {
    if (!EFI_ERROR(Bs->HandleProtocol(Loaded->DeviceHandle, &gSimpleFsGuid, (VOID **)&Sfs)) && Sfs) {
      if (!EFI_ERROR(Sfs->OpenVolume(Sfs, &Root)) && Root) {
        EFI_FILE_PROTOCOL *Flag = NULL;
        if (!EFI_ERROR(Root->Open(Root, &Flag, u"\\EFI\\NP05J\\intsteer_guard.flag", EFI_OPEN_FILE_READ, 0ULL)) && Flag) {
          Flag->Close(Flag);
          ConPrint(SystemTable, u"[BootShell] Windows INTSTEER guard flag verified on ESP\r\n");
        } else {
          ConPrint(SystemTable, u"[BootShell] WARN: \\EFI\\NP05J\\intsteer_guard.flag absent (run BootShell_NP05J_IntSteering.ps1)\r\n");
          Bs->Stall(1200000U);
        }

        EFI_STATUS ChainSt = TryLoadAndStartEfi(ImageHandle, Bs, Loaded->DeviceHandle, Root, u"\\EFI\\Microsoft\\Boot\\bootmgfw_orig.efi");
        if (EFI_ERROR(ChainSt)) {
          ChainSt = TryLoadAndStartEfi(ImageHandle, Bs, Loaded->DeviceHandle, Root, u"\\EFI\\Microsoft\\Boot\\bootmgfw.efi");
        }
        Root->Close(Root);
        if (!EFI_ERROR(ChainSt)) return ChainSt;
      }
    }
  }

  ConPrint(SystemTable, u"[BootShell] WARN: Could not chain Windows bootmgfw, returning to shell\r\n");
  return EFI_NOT_FOUND;
}
