/** @file
  Np05jDisplayBlt.c — High-speed 64-bit GOP Blt implementation with dirty-row
  WriteBackDataCacheRange() for SM8750 Dual-DSI Continuous-Splash Auto-Refresh.

  Since XBL/ABL leaves Display_Reserved (0xFC800000, WRITE_THROUGH_XN) mapped
  and MDP INTF_1/2 Auto-Refresh continuously scanning BGRA32 (PixelBlueGreenRed
  Reserved8BitPerColor), direct 64-bit pixel copies + dirty-row cache clean
  deliver fast, tear-free UEFI Boot Menu / Fastboot UI rendering without
  disturbing MDP CTL_0 or DSI state.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>
#include <Library/BaseMemoryLib.h>
#include <Library/CacheMaintenanceLib.h>
#include <Library/UefiBootServicesTableLib.h>

#include "Np05jDisplayHw.h"

STATIC
VOID
Np05jFillRow32 (
  OUT UINT32 *Dst,
  IN  UINTN   PixelCount,
  IN  UINT32  Pixel32
  )
{
  UINT64 Pixel64 = ((UINT64)Pixel32 << 32) | (UINT64)Pixel32;
  UINTN  Idx     = 0;

  if ((((UINTN)Dst & 7U) != 0U) && (PixelCount > 0U)) {
    Dst[0] = Pixel32;
    Dst++;
    PixelCount--;
  }

  while ((Idx + 4U) <= PixelCount) {
    UINT64 *Dst64 = (UINT64 *)&Dst[Idx];
    Dst64[0] = Pixel64;
    Dst64[1] = Pixel64;
    Idx += 4U;
  }

  while ((Idx + 2U) <= PixelCount) {
    *(UINT64 *)&Dst[Idx] = Pixel64;
    Idx += 2U;
  }

  while (Idx < PixelCount) {
    Dst[Idx++] = Pixel32;
  }
}

STATIC
VOID
Np05jFlushDirtyRect (
  IN UINTN DestinationX,
  IN UINTN DestinationY,
  IN UINTN Width,
  IN UINTN Height
  )
{
  UINT8 *FbBase;
  UINTN  Stride;
  UINTN  RowBytes;
  UINTN  Row;

  if ((Width == 0U) || (Height == 0U) || (gNp05jDispCtx.FrameBufferBase == 0ULL)) {
    return;
  }

  FbBase   = (UINT8 *)(UINTN)gNp05jDispCtx.FrameBufferBase;
  Stride   = (UINTN)gNp05jDispCtx.StrideBytes;
  RowBytes = Width * NP05J_DISP_BYTES_PER_PIXEL;

  if (((DestinationX == 0U) && (Width == (UINTN)gNp05jDispCtx.Width)) ||
      (RowBytes >= (Stride / 2U)))
  {
    WriteBackDataCacheRange (FbBase + (DestinationY * Stride), Height * Stride);
    return;
  }

  for (Row = 0U; Row < Height; Row++) {
    UINT8 *RowAddr = FbBase + ((DestinationY + Row) * Stride) +
                     (DestinationX * NP05J_DISP_BYTES_PER_PIXEL);
    WriteBackDataCacheRange (RowAddr, RowBytes);
  }
}

VOID
Np05jDisplayBlankFbBlack (
  VOID
  )
{
  UINT8 *Fb;

  if ((gNp05jDispCtx.FrameBufferBase == 0ULL) || (gNp05jDispCtx.FrameBufferSize == 0U)) {
    return;
  }

  Fb = (UINT8 *)(UINTN)gNp05jDispCtx.FrameBufferBase;
  ZeroMem (Fb, gNp05jDispCtx.FrameBufferSize);
  WriteBackDataCacheRange (Fb, gNp05jDispCtx.FrameBufferSize);
}

EFI_STATUS
EFIAPI
Np05jDisplayGopBlt (
  IN EFI_GRAPHICS_OUTPUT_PROTOCOL      *This,
  IN EFI_GRAPHICS_OUTPUT_BLT_PIXEL     *BltBuffer OPTIONAL,
  IN EFI_GRAPHICS_OUTPUT_BLT_OPERATION BltOperation,
  IN UINTN                             SourceX,
  IN UINTN                             SourceY,
  IN UINTN                             DestinationX,
  IN UINTN                             DestinationY,
  IN UINTN                             Width,
  IN UINTN                             Height,
  IN UINTN                             Delta OPTIONAL
  )
{
  EFI_TPL OldTpl;
  UINTN   FbWidth;
  UINTN   FbHeight;
  UINTN   FbStride;
  UINTN   BufDelta;
  UINT8  *FbBase;
  UINTN   Row;

  if ((This == NULL) || ((UINTN)BltOperation >= EfiGraphicsOutputBltOperationMax)) {
    return EFI_INVALID_PARAMETER;
  }

  if ((Width == 0U) || (Height == 0U)) {
    return EFI_SUCCESS;
  }

  FbWidth  = gNp05jDispCtx.Width;
  FbHeight = gNp05jDispCtx.Height;
  FbStride = gNp05jDispCtx.StrideBytes;
  FbBase   = (UINT8 *)(UINTN)gNp05jDispCtx.FrameBufferBase;

  if ((FbBase == NULL) || (FbWidth == 0U) || (FbHeight == 0U)) {
    return EFI_DEVICE_ERROR;
  }

  if ((BltOperation != EfiBltVideoToVideo) && (BltBuffer == NULL)) {
    return EFI_INVALID_PARAMETER;
  }

  BufDelta = (Delta == 0U) ? (Width * sizeof (EFI_GRAPHICS_OUTPUT_BLT_PIXEL)) : Delta;

  if ((BltOperation == EfiBltVideoToBltBuffer) || (BltOperation == EfiBltVideoToVideo)) {
    if ((SourceX >= FbWidth) || (SourceY >= FbHeight) ||
        (Width > (FbWidth - SourceX)) || (Height > (FbHeight - SourceY)))
    {
      return EFI_INVALID_PARAMETER;
    }
  }

  if ((BltOperation == EfiBltVideoFill) ||
      (BltOperation == EfiBltBufferToVideo) ||
      (BltOperation == EfiBltVideoToVideo))
  {
    if ((DestinationX >= FbWidth) || (DestinationY >= FbHeight) ||
        (Width > (FbWidth - DestinationX)) || (Height > (FbHeight - DestinationY)))
    {
      return EFI_INVALID_PARAMETER;
    }
  }

  OldTpl = gBS->RaiseTPL (TPL_NOTIFY);

  switch (BltOperation) {
    case EfiBltVideoFill:
    {
      UINT32 Pixel32;
      CopyMem (&Pixel32, BltBuffer, sizeof (Pixel32));
      if ((DestinationX == 0U) && (Width == FbWidth)) {
        UINT32 *DstStart = (UINT32 *)(FbBase + (DestinationY * FbStride));
        Np05jFillRow32 (DstStart, Width * Height, Pixel32);
      } else {
        for (Row = 0U; Row < Height; Row++) {
          UINT32 *DstRow = (UINT32 *)(FbBase + ((DestinationY + Row) * FbStride) +
                                      (DestinationX * NP05J_DISP_BYTES_PER_PIXEL));
          Np05jFillRow32 (DstRow, Width, Pixel32);
        }
      }
      Np05jFlushDirtyRect (DestinationX, DestinationY, Width, Height);
      break;
    }

    case EfiBltBufferToVideo:
    {
      UINT8 *SrcBase  = (UINT8 *)BltBuffer;
      UINTN  RowBytes = Width * NP05J_DISP_BYTES_PER_PIXEL;
      if ((SourceX == 0U) && (DestinationX == 0U) && (Width == FbWidth) && (BufDelta == FbStride)) {
        CopyMem (
          FbBase + (DestinationY * FbStride),
          SrcBase + (SourceY * BufDelta),
          Height * FbStride
          );
      } else {
        for (Row = 0U; Row < Height; Row++) {
          UINT8 *SrcRow = SrcBase + ((SourceY + Row) * BufDelta) +
                          (SourceX * sizeof (EFI_GRAPHICS_OUTPUT_BLT_PIXEL));
          UINT8 *DstRow = FbBase + ((DestinationY + Row) * FbStride) +
                          (DestinationX * NP05J_DISP_BYTES_PER_PIXEL);
          CopyMem (DstRow, SrcRow, RowBytes);
        }
      }
      Np05jFlushDirtyRect (DestinationX, DestinationY, Width, Height);
      break;
    }

    case EfiBltVideoToBltBuffer:
    {
      UINT8 *DstBase  = (UINT8 *)BltBuffer;
      UINTN  RowBytes = Width * NP05J_DISP_BYTES_PER_PIXEL;
      if ((SourceX == 0U) && (DestinationX == 0U) && (Width == FbWidth) && (BufDelta == FbStride)) {
        CopyMem (
          DstBase + (DestinationY * BufDelta),
          FbBase + (SourceY * FbStride),
          Height * FbStride
          );
      } else {
        for (Row = 0U; Row < Height; Row++) {
          UINT8 *SrcRow = FbBase + ((SourceY + Row) * FbStride) +
                          (SourceX * NP05J_DISP_BYTES_PER_PIXEL);
          UINT8 *DstRow = DstBase + ((DestinationY + Row) * BufDelta) +
                          (DestinationX * sizeof (EFI_GRAPHICS_OUTPUT_BLT_PIXEL));
          CopyMem (DstRow, SrcRow, RowBytes);
        }
      }
      break;
    }

    case EfiBltVideoToVideo:
    {
      UINTN RowBytes = Width * NP05J_DISP_BYTES_PER_PIXEL;
      if (DestinationY > SourceY) {
        for (Row = Height; Row > 0U; Row--) {
          UINTN  Idx    = Row - 1U;
          UINT8 *SrcRow = FbBase + ((SourceY + Idx) * FbStride) +
                          (SourceX * NP05J_DISP_BYTES_PER_PIXEL);
          UINT8 *DstRow = FbBase + ((DestinationY + Idx) * FbStride) +
                          (DestinationX * NP05J_DISP_BYTES_PER_PIXEL);
          CopyMem (DstRow, SrcRow, RowBytes);
        }
      } else {
        for (Row = 0U; Row < Height; Row++) {
          UINT8 *SrcRow = FbBase + ((SourceY + Row) * FbStride) +
                          (SourceX * NP05J_DISP_BYTES_PER_PIXEL);
          UINT8 *DstRow = FbBase + ((DestinationY + Row) * FbStride) +
                          (DestinationX * NP05J_DISP_BYTES_PER_PIXEL);
          CopyMem (DstRow, SrcRow, RowBytes);
        }
      }
      Np05jFlushDirtyRect (DestinationX, DestinationY, Width, Height);
      break;
    }

    default:
      break;
  }

  gBS->RestoreTPL (OldTpl);
  return EFI_SUCCESS;
}
