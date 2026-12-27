/** @file
  Np05jNvPersistDxe.c — Zero-Repartition A/B CRC32 Persistent NV Store DXE.

  Persists allowlisted UEFI boot variables (BootOrder, BootNext, Timeout,
  Boot0000..Boot00FF, Np05j*) in \EFI\NP05J\NvVarsA.bin and NvVarsB.bin on the
  internal UFS EFI System Partition.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>
#include <Guid/EventGroup.h>
#include <Guid/FileInfo.h>
#include <Guid/GlobalVariable.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include <Protocol/BlockIo.h>
#include <Protocol/Np05jNvPersist.h>
#include <Protocol/PartitionInfo.h>
#include <Protocol/ResetNotification.h>
#include <Protocol/SimpleFileSystem.h>

#include "Np05jNvPersistCore.h"

#define NP05J_NV_SLOT_A_PATH  L"\\EFI\\NP05J\\NvVarsA.bin"
#define NP05J_NV_SLOT_B_PATH  L"\\EFI\\NP05J\\NvVarsB.bin"

STATIC EFI_HANDLE                       mPersistHandle    = NULL;
STATIC EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *mEspFs            = NULL;
STATIC BOOLEAN                          mAtRuntime        = FALSE;
STATIC BOOLEAN                          mRestored         = FALSE;
STATIC BOOLEAN                          mHasBaseline      = FALSE;
STATIC UINT32                           mLastSeq          = 0U;
STATIC INT32                            mLastSlot         = -1;
STATIC UINT32                           mLastPayloadCrc   = 0U;
STATIC UINT32                           mLastPayloadSize  = 0U;
STATIC EFI_EVENT                        mReadyToBootEvent = NULL;
STATIC EFI_EVENT                        mBeforeEbsEvent   = NULL;
STATIC EFI_EVENT                        mEbsEvent         = NULL;
STATIC EFI_EVENT                        mResetNotifyEvent = NULL;
STATIC VOID                            *mResetNotifyReg   = NULL;

STATIC
BOOLEAN
FsFileExists (
  IN EFI_FILE_PROTOCOL *Root,
  IN CHAR16            *Path
  )
{
  EFI_STATUS         Status;
  EFI_FILE_PROTOCOL *File = NULL;

  if (Root == NULL || Path == NULL) {
    return FALSE;
  }

  Status = Root->Open (Root, &File, Path, EFI_FILE_MODE_READ, 0ULL);
  if (!EFI_ERROR (Status) && File != NULL) {
    (VOID)File->Close (File);
    return TRUE;
  }
  return FALSE;
}

STATIC
EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *
FindBestEspOnCurrentHandles (
  VOID
  )
{
  EFI_STATUS                       Status;
  EFI_HANDLE                      *Handles    = NULL;
  UINTN                            NumHandles = 0;
  UINTN                            i;
  EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *BestFs     = NULL;
  INT32                            BestScore  = -1;

  Status = gBS->LocateHandleBuffer (
                  ByProtocol,
                  &gEfiSimpleFileSystemProtocolGuid,
                  NULL,
                  &NumHandles,
                  &Handles
                  );
  if (EFI_ERROR (Status) || Handles == NULL || NumHandles == 0) {
    return NULL;
  }

  for (i = 0; i < NumHandles; i++) {
    EFI_BLOCK_IO_PROTOCOL           *BlockIo  = NULL;
    EFI_PARTITION_INFO_PROTOCOL     *PartInfo = NULL;
    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *Fs       = NULL;
    EFI_FILE_PROTOCOL               *Root     = NULL;
    INT32                            Score    = 0;

    if (!EFI_ERROR (gBS->HandleProtocol (Handles[i], &gEfiBlockIoProtocolGuid, (VOID **)&BlockIo)) &&
        BlockIo != NULL && BlockIo->Media != NULL)
    {
      if (BlockIo->Media->RemovableMedia || !BlockIo->Media->MediaPresent) {
        continue;
      }
    }

    if (!EFI_ERROR (gBS->HandleProtocol (Handles[i], &gEfiPartitionInfoProtocolGuid, (VOID **)&PartInfo)) &&
        PartInfo != NULL)
    {
      if (PartInfo->Type == PARTITION_TYPE_GPT && PartInfo->System == 1) {
        Score += 10;
      }
    }

    if (EFI_ERROR (gBS->HandleProtocol (Handles[i], &gEfiSimpleFileSystemProtocolGuid, (VOID **)&Fs)) || Fs == NULL) {
      continue;
    }

    Status = Fs->OpenVolume (Fs, &Root);
    if (EFI_ERROR (Status) || Root == NULL) {
      continue;
    }

    if (FsFileExists (Root, L"\\EFI\\Microsoft\\Boot\\bootmgfw.efi") ||
        FsFileExists (Root, L"\\EFI\\BOOT\\BOOTAA64.EFI"))
    {
      Score += 20;
    }
    if (FsFileExists (Root, NP05J_NV_SLOT_A_PATH) ||
        FsFileExists (Root, NP05J_NV_SLOT_B_PATH))
    {
      Score += 5;
    }

    (VOID)Root->Close (Root);

    if (Score >= 10 && Score > BestScore) {
      BestScore = Score;
      BestFs    = Fs;
    }
  }

  FreePool (Handles);
  return BestFs;
}

STATIC
EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *
LocateInternalEspFs (
  VOID
  )
{
  EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *Fs;
  EFI_STATUS                       Status;
  EFI_HANDLE                      *BlockHandles = NULL;
  UINTN                            NumBlocks    = 0;
  UINTN                            i;

  if (mAtRuntime) {
    return NULL;
  }
  if (mEspFs != NULL) {
    return mEspFs;
  }

  Fs = FindBestEspOnCurrentHandles ();
  if (Fs != NULL) {
    mEspFs = Fs;
    return mEspFs;
  }

  /* Connect non-removable BlockIo handles (UFS) once if BDS hasn't connected all partitions yet */
  Status = gBS->LocateHandleBuffer (
                  ByProtocol,
                  &gEfiBlockIoProtocolGuid,
                  NULL,
                  &NumBlocks,
                  &BlockHandles
                  );
  if (!EFI_ERROR (Status) && BlockHandles != NULL) {
    for (i = 0; i < NumBlocks; i++) {
      EFI_BLOCK_IO_PROTOCOL *BlockIo = NULL;
      if (!EFI_ERROR (gBS->HandleProtocol (BlockHandles[i], &gEfiBlockIoProtocolGuid, (VOID **)&BlockIo)) &&
          BlockIo != NULL && BlockIo->Media != NULL &&
          !BlockIo->Media->RemovableMedia && BlockIo->Media->MediaPresent)
      {
        (VOID)gBS->ConnectController (BlockHandles[i], NULL, NULL, TRUE);
      }
    }
    FreePool (BlockHandles);
  }

  mEspFs = FindBestEspOnCurrentHandles ();
  return mEspFs;
}

STATIC
EFI_STATUS
ReadFileBounded (
  IN  EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *Fs,
  IN  CHAR16                          *Path,
  OUT UINT8                          **OutBuf,
  OUT UINTN                           *OutLen
  )
{
  EFI_STATUS         Status;
  EFI_FILE_PROTOCOL *Root = NULL;
  EFI_FILE_PROTOCOL *File = NULL;
  UINT8              InfoBuf[sizeof (EFI_FILE_INFO) + 128];
  UINTN              InfoSize = sizeof (InfoBuf);
  EFI_FILE_INFO     *Info;
  UINTN              ReadSize;
  UINT8             *Buf;

  *OutBuf = NULL;
  *OutLen = 0;

  Status = Fs->OpenVolume (Fs, &Root);
  if (EFI_ERROR (Status) || Root == NULL) {
    return EFI_DEVICE_ERROR;
  }

  Status = Root->Open (Root, &File, Path, EFI_FILE_MODE_READ, 0ULL);
  (VOID)Root->Close (Root);
  if (EFI_ERROR (Status) || File == NULL) {
    return Status;
  }

  ZeroMem (InfoBuf, sizeof (InfoBuf));
  Status = File->GetInfo (File, &gEfiFileInfoGuid, &InfoSize, InfoBuf);
  if (EFI_ERROR (Status)) {
    (VOID)File->Close (File);
    return Status;
  }

  Info = (EFI_FILE_INFO *)InfoBuf;
  if (Info->FileSize < sizeof (NP05J_NV_HEADER) || Info->FileSize > NP05J_NV_MAX_BLOB_SIZE) {
    (VOID)File->Close (File);
    return EFI_BAD_BUFFER_SIZE;
  }

  ReadSize = (UINTN)Info->FileSize;
  Buf      = AllocateZeroPool (ReadSize);
  if (Buf == NULL) {
    (VOID)File->Close (File);
    return EFI_OUT_OF_RESOURCES;
  }

  Status = File->Read (File, &ReadSize, Buf);
  (VOID)File->Close (File);
  if (EFI_ERROR (Status) || ReadSize != (UINTN)Info->FileSize) {
    FreePool (Buf);
    return EFI_ERROR (Status) ? Status : EFI_DEVICE_ERROR;
  }

  *OutBuf = Buf;
  *OutLen = ReadSize;
  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
EnsureDirExists (
  IN EFI_FILE_PROTOCOL *Root,
  IN CHAR16            *DirPath
  )
{
  EFI_STATUS         Status;
  EFI_FILE_PROTOCOL *Dir = NULL;

  Status = Root->Open (Root, &Dir, DirPath, EFI_FILE_MODE_READ | EFI_FILE_MODE_WRITE, EFI_FILE_DIRECTORY);
  if (EFI_ERROR (Status)) {
    Status = Root->Open (
                     Root,
                     &Dir,
                     DirPath,
                     EFI_FILE_MODE_READ | EFI_FILE_MODE_WRITE | EFI_FILE_MODE_CREATE,
                     EFI_FILE_DIRECTORY
                     );
  }
  if (!EFI_ERROR (Status) && Dir != NULL) {
    (VOID)Dir->Close (Dir);
    return EFI_SUCCESS;
  }
  return Status;
}

STATIC
EFI_STATUS
WriteFileExact (
  IN EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *Fs,
  IN CHAR16                          *Path,
  IN CONST UINT8                     *Data,
  IN UINTN                            Len
  )
{
  EFI_STATUS         Status;
  EFI_FILE_PROTOCOL *Root    = NULL;
  EFI_FILE_PROTOCOL *File    = NULL;
  UINTN              Written = Len;

  Status = Fs->OpenVolume (Fs, &Root);
  if (EFI_ERROR (Status) || Root == NULL) {
    return EFI_DEVICE_ERROR;
  }

  Status = EnsureDirExists (Root, L"\\EFI");
  if (!EFI_ERROR (Status)) {
    Status = EnsureDirExists (Root, L"\\EFI\\NP05J");
  }
  if (EFI_ERROR (Status)) {
    (VOID)Root->Close (Root);
    return Status;
  }

  /* Delete existing file first so length shrinks cleanly on smaller payloads */
  if (!EFI_ERROR (Root->Open (Root, &File, Path, EFI_FILE_MODE_READ | EFI_FILE_MODE_WRITE, 0ULL)) &&
      File != NULL)
  {
    (VOID)File->Delete (File);
    File = NULL;
  }

  Status = Root->Open (
                   Root,
                   &File,
                   Path,
                   EFI_FILE_MODE_READ | EFI_FILE_MODE_WRITE | EFI_FILE_MODE_CREATE,
                   0ULL
                   );
  if (EFI_ERROR (Status) || File == NULL) {
    (VOID)Root->Close (Root);
    return EFI_ERROR (Status) ? Status : EFI_DEVICE_ERROR;
  }

  Status = File->Write (File, &Written, (VOID *)(UINTN)Data);
  if (!EFI_ERROR (Status) && Written == Len) {
    Status = File->Flush (File);
  } else if (!EFI_ERROR (Status)) {
    Status = EFI_DEVICE_ERROR;
  }

  (VOID)File->Close (File);
  (VOID)Root->Close (Root);
  return Status;
}

STATIC
int
ApplyDecodedRecord (
  void           *Ctx,
  const uint8_t   VendorGuid[16],
  uint32_t        Attributes,
  const uint16_t *Name,
  size_t          NameCharsWithNul,
  const uint8_t  *Data,
  uint32_t        DataSize
  )
{
  EFI_STATUS Status;
  EFI_GUID   Guid;
  UINT32     VarAttr;
  UINT32    *RestoredCount = (UINT32 *)Ctx;

  (VOID)NameCharsWithNul;
  CopyMem (&Guid, VendorGuid, sizeof (EFI_GUID));

  VarAttr = Attributes |
            EFI_VARIABLE_BOOTSERVICE_ACCESS |
            EFI_VARIABLE_RUNTIME_ACCESS |
            EFI_VARIABLE_NON_VOLATILE;

  Status = gRT->SetVariable (
                  (CHAR16 *)(UINTN)Name,
                  &Guid,
                  VarAttr,
                  (UINTN)DataSize,
                  (VOID *)(UINTN)Data
                  );
  if (!EFI_ERROR (Status)) {
    if (RestoredCount != NULL) {
      (*RestoredCount)++;
    }
  } else {
    DEBUG ((DEBUG_WARN, "[Np05jNvPersistDxe] SetVariable(%s) failed: %r\n", Name, Status));
  }

  return 0;
}

STATIC
EFI_STATUS
EFIAPI
Np05jNvPersistRestore (
  IN NP05J_NV_PERSIST_PROTOCOL *This
  )
{
  EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *Fs;
  UINT8                           *BufA = NULL;
  UINT8                           *BufB = NULL;
  UINTN                            LenA = 0;
  UINTN                            LenB = 0;
  INT32                            Best;
  UINT32                           BestSeq = 0;
  CONST UINT8                     *ChosenBuf;
  UINTN                            ChosenLen;
  NP05J_NV_HEADER                  Hdr;
  UINT32                           RestoredCount = 0;

  (VOID)This;

  if (mRestored || mAtRuntime) {
    return EFI_SUCCESS;
  }

  Fs = LocateInternalEspFs ();
  if (Fs == NULL) {
    DEBUG ((DEBUG_INFO, "[Np05jNvPersistDxe] Internal ESP not found; skipping restore.\n"));
    return EFI_NOT_FOUND;
  }

  (VOID)ReadFileBounded (Fs, NP05J_NV_SLOT_A_PATH, &BufA, &LenA);
  (VOID)ReadFileBounded (Fs, NP05J_NV_SLOT_B_PATH, &BufB, &LenB);

  Best = Np05jNvSelectBestSlotEx (BufA, LenA, BufB, LenB, &Hdr);
  if (Best < 0) {
    if (BufA != NULL) {
      FreePool (BufA);
    }
    if (BufB != NULL) {
      FreePool (BufB);
    }
    DEBUG ((DEBUG_INFO, "[Np05jNvPersistDxe] No valid NvVarsA/B store found on ESP yet.\n"));
    return EFI_NOT_FOUND;
  }

  BestSeq   = Hdr.Sequence;
  (VOID)BestSeq;
  ChosenBuf = (Best == 0) ? BufA : BufB;
  ChosenLen = (Best == 0) ? LenA : LenB;

  if (Np05jNvWalkValidatedRecords (ChosenBuf, ChosenLen, &Hdr, ApplyDecodedRecord, &RestoredCount) == 0) {
    mLastSlot        = Best;
    mLastSeq         = Hdr.Sequence;
    mLastPayloadCrc  = Hdr.PayloadCrc32;
    mLastPayloadSize = Hdr.PayloadSize;
    mHasBaseline     = TRUE;
    mRestored        = TRUE;
    DEBUG ((DEBUG_WARN, "[Np05jNvPersistDxe] Restored %u vars from slot %a (seq=%u).\n",
      RestoredCount, (Best == 0) ? "A" : "B", Hdr.Sequence));
  }

  if (BufA != NULL) {
    FreePool (BufA);
  }
  if (BufB != NULL) {
    FreePool (BufB);
  }

  return mRestored ? EFI_SUCCESS : EFI_DEVICE_ERROR;
}

STATIC
EFI_STATUS
EFIAPI
Np05jNvPersistFlush (
  IN NP05J_NV_PERSIST_PROTOCOL *This
  )
{
  EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *Fs;
  NP05J_NV_RECORD_VIEW            *Recs      = NULL;
  VOID                           **DataPtrs  = NULL;
  CHAR16                          *NamePool  = NULL;
  UINT32                           RecCount  = 0;
  CHAR16                          *VarName    = NULL;
  UINTN                            VarNameCap = 512U;
  UINTN                            VarNameSize;
  EFI_GUID                         VendorGuid;
  EFI_STATUS                       Status;
  UINT8                           *OutBlob   = NULL;
  UINTN                            OutLen    = 0;
  NP05J_NV_HEADER                  NewHdr;
  INT32                            NextSlot;
  CHAR16                          *TargetPath;
  UINT32                           i;

  (VOID)This;

  /* Hard runtime guard: zero disk I/O at or after ExitBootServices() */
  if (mAtRuntime) {
    return EFI_SUCCESS;
  }

  Fs = LocateInternalEspFs ();
  if (Fs == NULL) {
    return EFI_NOT_FOUND;
  }

  Recs     = AllocateZeroPool (sizeof (NP05J_NV_RECORD_VIEW) * NP05J_NV_MAX_RECORDS);
  DataPtrs = AllocateZeroPool (sizeof (VOID *) * NP05J_NV_MAX_RECORDS);
  NamePool = AllocateZeroPool (sizeof (CHAR16) * NP05J_NV_MAX_NAME_CHARS * NP05J_NV_MAX_RECORDS);
  OutBlob  = AllocateZeroPool (NP05J_NV_MAX_BLOB_SIZE);
  VarName  = AllocateZeroPool (VarNameCap);
  if (Recs == NULL || DataPtrs == NULL || NamePool == NULL || OutBlob == NULL || VarName == NULL) {
    Status = EFI_OUT_OF_RESOURCES;
    goto Cleanup;
  }

  ZeroMem (&VendorGuid, sizeof (VendorGuid));

  while (TRUE) {
    UINT8   GuidBytes[16];
    UINTN   Chars;
    UINTN   DataSize = 0;
    UINT32  Attrs    = 0;
    VOID   *DataBuf;

    VarNameSize = VarNameCap;
    Status = gRT->GetNextVariableName (&VarNameSize, VarName, &VendorGuid);
    while (Status == EFI_BUFFER_TOO_SMALL) {
      CHAR16 *NewVarName;

      if (VarNameSize <= VarNameCap || VarNameSize > 65536U) {
        Status = EFI_BAD_BUFFER_SIZE;
        break;
      }
      NewVarName = ReallocatePool (VarNameCap, VarNameSize, VarName);
      if (NewVarName == NULL) {
        Status = EFI_OUT_OF_RESOURCES;
        goto Cleanup;
      }
      VarName    = NewVarName;
      VarNameCap = VarNameSize;
      Status     = gRT->GetNextVariableName (&VarNameSize, VarName, &VendorGuid);
    }
    if (Status == EFI_NOT_FOUND) {
      break;
    }
    if (EFI_ERROR (Status)) {
      goto Cleanup;
    }

    Chars = StrLen (VarName);
    if (Chars >= NP05J_NV_MAX_NAME_CHARS) {
      continue;
    }
    CopyMem (GuidBytes, &VendorGuid, sizeof (GuidBytes));
    if (!Np05jNvIsAllowedVar (GuidBytes, VarName, Chars)) {
      continue;
    }
    if (RecCount >= NP05J_NV_MAX_RECORDS) {
      break;
    }

    Status = gRT->GetVariable (VarName, &VendorGuid, &Attrs, &DataSize, NULL);
    if (Status != EFI_BUFFER_TOO_SMALL || DataSize == 0U || DataSize > NP05J_NV_MAX_BLOB_SIZE) {
      continue;
    }

    DataBuf = AllocateZeroPool (DataSize);
    if (DataBuf == NULL) {
      Status = EFI_OUT_OF_RESOURCES;
      goto Cleanup;
    }

    Status = gRT->GetVariable (VarName, &VendorGuid, &Attrs, &DataSize, DataBuf);
    if (EFI_ERROR (Status)) {
      FreePool (DataBuf);
      continue;
    }

    /* Skip transient MsBootPolicy probe option ("MsTemp") to avoid redundant ESP flushes */
    if (Chars == 8U &&
        CompareMem (VarName, L"Boot", 4U * sizeof (CHAR16)) == 0 &&
        DataSize >= (6U + sizeof (L"MsTemp")) &&
        CompareMem ((CONST UINT8 *)DataBuf + 6U, L"MsTemp", sizeof (L"MsTemp")) == 0)
    {
      FreePool (DataBuf);
      continue;
    }

    CopyMem (&NamePool[RecCount * NP05J_NV_MAX_NAME_CHARS], VarName, (Chars + 1U) * sizeof (CHAR16));
    CopyMem (Recs[RecCount].VendorGuid, GuidBytes, sizeof (GuidBytes));
    Recs[RecCount].Attributes = Attrs;
    Recs[RecCount].Name       = &NamePool[RecCount * NP05J_NV_MAX_NAME_CHARS];
    Recs[RecCount].Data       = (const uint8_t *)DataBuf;
    Recs[RecCount].DataSize   = (UINT32)DataSize;
    DataPtrs[RecCount]        = DataBuf;
    RecCount++;
  }

  if (Np05jNvEncodeBlob (Recs, RecCount, mLastSeq + 1U, OutBlob, NP05J_NV_MAX_BLOB_SIZE, &OutLen) != 0 ||
      OutLen < sizeof (NP05J_NV_HEADER))
  {
    Status = EFI_DEVICE_ERROR;
    goto Cleanup;
  }
  CopyMem (&NewHdr, OutBlob, sizeof (NewHdr));

  if (mHasBaseline &&
      NewHdr.PayloadSize == mLastPayloadSize &&
      NewHdr.PayloadCrc32 == mLastPayloadCrc)
  {
    Status = EFI_SUCCESS;
    goto Cleanup;
  }

  NextSlot   = (mLastSlot == 0) ? 1 : 0;
  TargetPath = (NextSlot == 0) ? NP05J_NV_SLOT_A_PATH : NP05J_NV_SLOT_B_PATH;

  Status = WriteFileExact (Fs, TargetPath, OutBlob, OutLen);
  if (!EFI_ERROR (Status)) {
    mLastSlot        = NextSlot;
    mLastSeq         = NewHdr.Sequence;
    mLastPayloadCrc  = NewHdr.PayloadCrc32;
    mLastPayloadSize = NewHdr.PayloadSize;
    mHasBaseline     = TRUE;
    DEBUG ((DEBUG_WARN, "[Np05jNvPersistDxe] Flushed %u vars (%u B) to slot %a (seq=%u).\n",
      RecCount, (UINT32)OutLen, (NextSlot == 0) ? "A" : "B", NewHdr.Sequence));
  } else {
    DEBUG ((DEBUG_WARN, "[Np05jNvPersistDxe] WriteFileExact(%s) failed: %r\n", TargetPath, Status));
  }

Cleanup:
  if (VarName != NULL) {
    FreePool (VarName);
  }
  if (DataPtrs != NULL) {
    for (i = 0; i < RecCount; i++) {
      if (DataPtrs[i] != NULL) {
        FreePool (DataPtrs[i]);
      }
    }
    FreePool (DataPtrs);
  }
  if (Recs != NULL) {
    FreePool (Recs);
  }
  if (NamePool != NULL) {
    FreePool (NamePool);
  }
  if (OutBlob != NULL) {
    FreePool (OutBlob);
  }
  return Status;
}

STATIC NP05J_NV_PERSIST_PROTOCOL mNvPersistProtocol = {
  NP05J_NV_PERSIST_PROTOCOL_REVISION,
  Np05jNvPersistRestore,
  Np05jNvPersistFlush
};

STATIC
VOID
EFIAPI
OnReadyToBootFlush (
  IN EFI_EVENT  Event,
  IN VOID      *Context
  )
{
  (VOID)Event;
  (VOID)Context;
  if (!mAtRuntime) {
    (VOID)Np05jNvPersistFlush (&mNvPersistProtocol);
  }
}

STATIC
VOID
EFIAPI
OnExitBootServices (
  IN EFI_EVENT  Event,
  IN VOID      *Context
  )
{
  (VOID)Event;
  (VOID)Context;
  mAtRuntime = TRUE;
  mEspFs     = NULL;
}

STATIC
VOID
EFIAPI
OnNvResetNotify (
  IN EFI_RESET_TYPE  ResetType,
  IN EFI_STATUS      ResetStatus,
  IN UINTN           DataSize,
  IN VOID           *ResetData OPTIONAL
  )
{
  (VOID)ResetType;
  (VOID)ResetStatus;
  (VOID)DataSize;
  (VOID)ResetData;

  if (!mAtRuntime) {
    (VOID)Np05jNvPersistFlush (&mNvPersistProtocol);
  }
}

STATIC
VOID
EFIAPI
OnNvBeforeExitBootServices (
  IN EFI_EVENT  Event,
  IN VOID      *Context
  )
{
  EFI_RESET_NOTIFICATION_PROTOCOL *ResetNotify = NULL;

  (VOID)Event;
  (VOID)Context;

  mAtRuntime = TRUE;
  if (!EFI_ERROR (gBS->LocateProtocol (&gEfiResetNotificationProtocolGuid, NULL, (VOID **)&ResetNotify)) &&
      ResetNotify != NULL && ResetNotify->UnregisterResetNotify != NULL)
  {
    (VOID)ResetNotify->UnregisterResetNotify (ResetNotify, OnNvResetNotify);
  }
  if (mResetNotifyEvent != NULL) {
    (VOID)gBS->CloseEvent (mResetNotifyEvent);
    mResetNotifyEvent = NULL;
  }
}

STATIC
VOID
EFIAPI
OnResetNotifyProtocolAvailable (
  IN EFI_EVENT  Event,
  IN VOID      *Context
  )
{
  EFI_STATUS                       Status;
  EFI_RESET_NOTIFICATION_PROTOCOL *ResetNotify = NULL;

  (VOID)Event;
  (VOID)Context;

  if (mAtRuntime) {
    return;
  }

  Status = gBS->LocateProtocol (&gEfiResetNotificationProtocolGuid, NULL, (VOID **)&ResetNotify);
  if (!EFI_ERROR (Status) && ResetNotify != NULL && ResetNotify->RegisterResetNotify != NULL) {
    (VOID)ResetNotify->RegisterResetNotify (ResetNotify, OnNvResetNotify);
  }
}

EFI_STATUS
EFIAPI
Np05jNvPersistEntry (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE *SystemTable
  )
{
  EFI_STATUS                       Status;
  EFI_RESET_NOTIFICATION_PROTOCOL *ResetNotify = NULL;

  (VOID)ImageHandle;
  (VOID)SystemTable;

  Status = gBS->InstallMultipleProtocolInterfaces (
                  &mPersistHandle,
                  &gNp05jNvPersistProtocolGuid,
                  &mNvPersistProtocol,
                  NULL
                  );
  if (EFI_ERROR (Status)) {
    return Status;
  }

  (VOID)gBS->CreateEventEx (
               EVT_NOTIFY_SIGNAL,
               TPL_CALLBACK,
               OnReadyToBootFlush,
               NULL,
               &gEfiEventReadyToBootGuid,
               &mReadyToBootEvent
               );

  (VOID)gBS->CreateEventEx (
               EVT_NOTIFY_SIGNAL,
               TPL_CALLBACK,
               OnNvBeforeExitBootServices,
               NULL,
               &gEfiEventBeforeExitBootServicesGuid,
               &mBeforeEbsEvent
               );

  (VOID)gBS->CreateEventEx (
               EVT_NOTIFY_SIGNAL,
               TPL_CALLBACK,
               OnExitBootServices,
               NULL,
               &gEfiEventExitBootServicesGuid,
               &mEbsEvent
               );

  Status = gBS->LocateProtocol (&gEfiResetNotificationProtocolGuid, NULL, (VOID **)&ResetNotify);
  if (!EFI_ERROR (Status) && ResetNotify != NULL && ResetNotify->RegisterResetNotify != NULL) {
    (VOID)ResetNotify->RegisterResetNotify (ResetNotify, OnNvResetNotify);
  } else {
    Status = gBS->CreateEvent (
                    EVT_NOTIFY_SIGNAL,
                    TPL_CALLBACK,
                    OnResetNotifyProtocolAvailable,
                    NULL,
                    &mResetNotifyEvent
                    );
    if (!EFI_ERROR (Status) && mResetNotifyEvent != NULL) {
      (VOID)gBS->RegisterProtocolNotify (
                   &gEfiResetNotificationProtocolGuid,
                   mResetNotifyEvent,
                   &mResetNotifyReg
                   );
    }
  }

  return EFI_SUCCESS;
}
