/** @file
  Np05jNvPersistCore.c — Portable A/B CRC32 Persistent NV Store Implementation.

  Freestanding C with zero libc calls (safe for CLANGPDB AArch64 and host ASan).

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include "Np05jNvPersistCore.h"

typedef char Np05jNvHdrSizeCheck[(sizeof (NP05J_NV_HEADER) == 32U) ? 1 : -1];
typedef char Np05jNvRecHdrSizeCheck[(sizeof (NP05J_NV_REC_HDR) == 28U) ? 1 : -1];

/* gEfiGlobalVariableGuid = { 0x8BE4DF61, 0x93CA, 0x11D2, { 0xAA, 0x0D, 0x00, 0xE0, 0x98, 0x03, 0x2B, 0x8C }} */
static const uint8_t mGlobalVarGuidBytes[16] = {
  0x61U, 0xDFU, 0xE4U, 0x8BU, 0xCAU, 0x93U, 0xD2U, 0x11U,
  0xAAU, 0x0DU, 0x00U, 0xE0U, 0x98U, 0x03U, 0x2BU, 0x8CU
};

/* gNp05jNvStoreGuid = { 0x4E503035, 0x4A4E, 0x5656, { 0x41, 0x52, 0x53, 0x00, 0x00, 0x00, 0x87, 0x50 }} */
static const uint8_t mNp05jStoreGuidBytes[16] = {
  0x35U, 0x30U, 0x50U, 0x4EU, 0x4EU, 0x4AU, 0x56U, 0x56U,
  0x41U, 0x52U, 0x53U, 0x00U, 0x00U, 0x00U, 0x87U, 0x50U
};

static void
CopyBytes (
  uint8_t       *Dst,
  const uint8_t *Src,
  size_t         Len
  )
{
  size_t i;

  for (i = 0U; i < Len; i++) {
    Dst[i] = Src[i];
  }
}

static int
CompareBytes (
  const uint8_t *A,
  const uint8_t *B,
  size_t         Len
  )
{
  size_t i;

  for (i = 0U; i < Len; i++) {
    if (A[i] < B[i]) {
      return -1;
    }
    if (A[i] > B[i]) {
      return 1;
    }
  }
  return 0;
}

static size_t
Utf16StrLenBounded (
  const uint16_t *Str,
  size_t          MaxChars
  )
{
  size_t n = 0U;

  if (Str == NULL) {
    return 0U;
  }
  while (n < MaxChars && Str[n] != 0U) {
    n++;
  }
  return n;
}

static int
Utf16EqualsAscii (
  const uint16_t *U16,
  size_t          U16Len,
  const char     *Ascii
  )
{
  size_t i;

  for (i = 0U; i < U16Len; i++) {
    if (Ascii[i] == '\0' || U16[i] != (uint16_t)(uint8_t)Ascii[i]) {
      return 0;
    }
  }
  return (Ascii[U16Len] == '\0');
}

static int
CompareU16Strings (
  const uint16_t *A,
  const uint16_t *B
  )
{
  size_t i;

  for (i = 0U; i < NP05J_NV_MAX_NAME_CHARS; i++) {
    if (A[i] < B[i]) {
      return -1;
    }
    if (A[i] > B[i]) {
      return 1;
    }
    if (A[i] == 0U) {
      return 0;
    }
  }
  return 0;
}

static int
IsUpperHexDigit (
  uint16_t Ch
  )
{
  return ((Ch >= (uint16_t)'0' && Ch <= (uint16_t)'9') ||
          (Ch >= (uint16_t)'A' && Ch <= (uint16_t)'F'));
}

uint32_t
Np05jNvCrc32 (
  const uint8_t *Data,
  size_t         Len
  )
{
  uint32_t Crc = 0xFFFFFFFFU;
  size_t   i;
  uint32_t b;

  if (Data == NULL && Len > 0U) {
    return 0U;
  }

  for (i = 0U; i < Len; i++) {
    Crc ^= (uint32_t)Data[i];
    for (b = 0U; b < 8U; b++) {
      uint32_t Mask = (uint32_t)(-(int32_t)(Crc & 1U));
      Crc = (Crc >> 1) ^ (0xEDB88320U & Mask);
    }
  }

  return ~Crc;
}

int
Np05jNvIsAllowedVar (
  const uint8_t   VendorGuid[16],
  const uint16_t *Name,
  size_t          NameCharsWithoutNul
  )
{
  if (VendorGuid == NULL || Name == NULL || NameCharsWithoutNul == 0U ||
      NameCharsWithoutNul >= NP05J_NV_MAX_NAME_CHARS)
  {
    return 0;
  }

  if (CompareBytes (VendorGuid, mGlobalVarGuidBytes, 16U) == 0) {
    if (Utf16EqualsAscii (Name, NameCharsWithoutNul, "BootOrder") ||
        Utf16EqualsAscii (Name, NameCharsWithoutNul, "BootNext") ||
        Utf16EqualsAscii (Name, NameCharsWithoutNul, "Timeout"))
    {
      return 1;
    }
    if (NameCharsWithoutNul == 8U &&
        Name[0] == (uint16_t)'B' &&
        Name[1] == (uint16_t)'o' &&
        Name[2] == (uint16_t)'o' &&
        Name[3] == (uint16_t)'t' &&
        Name[4] == (uint16_t)'0' &&
        Name[5] == (uint16_t)'0' &&
        IsUpperHexDigit (Name[6]) &&
        IsUpperHexDigit (Name[7]))
    {
      return 1;
    }
    return 0;
  }

  if (CompareBytes (VendorGuid, mNp05jStoreGuidBytes, 16U) == 0) {
    if (NameCharsWithoutNul >= 5U &&
        Name[0] == (uint16_t)'N' &&
        Name[1] == (uint16_t)'p' &&
        Name[2] == (uint16_t)'0' &&
        Name[3] == (uint16_t)'5' &&
        Name[4] == (uint16_t)'j')
    {
      return 1;
    }
    return 0;
  }

  return 0;
}

static int
ValidateAndOptionallyWalk (
  const uint8_t      *Blob,
  size_t              BlobLen,
  NP05J_NV_HEADER    *OutHdr,
  NP05J_NV_DECODE_CB  Cb,
  void               *Ctx
  )
{
  NP05J_NV_HEADER Hdr;
  uint32_t        HdrCrc;
  uint32_t        PayCrc;
  size_t          Off = 0U;
  const uint8_t  *Payload;
  uint32_t        r;

  if (Blob == NULL || BlobLen < sizeof (NP05J_NV_HEADER) || BlobLen > NP05J_NV_MAX_BLOB_SIZE) {
    return -1;
  }

  CopyBytes ((uint8_t *)&Hdr, Blob, sizeof (NP05J_NV_HEADER));

  if (Hdr.Magic[0] != NP05J_NV_MAGIC_0 || Hdr.Magic[1] != NP05J_NV_MAGIC_1 ||
      Hdr.Magic[2] != NP05J_NV_MAGIC_2 || Hdr.Magic[3] != NP05J_NV_MAGIC_3 ||
      Hdr.Magic[4] != NP05J_NV_MAGIC_4 || Hdr.Magic[5] != NP05J_NV_MAGIC_5 ||
      Hdr.Magic[6] != NP05J_NV_MAGIC_6 || Hdr.Magic[7] != NP05J_NV_MAGIC_7)
  {
    return -1;
  }

  if (Hdr.Version != NP05J_NV_VERSION || Hdr.RecordCount > NP05J_NV_MAX_RECORDS) {
    return -1;
  }

  if ((Hdr.PayloadSize & 3U) != 0U ||
      (size_t)Hdr.PayloadSize != (BlobLen - sizeof (NP05J_NV_HEADER)))
  {
    return -1;
  }

  HdrCrc = Np05jNvCrc32 (Blob, sizeof (NP05J_NV_HEADER) - sizeof (uint32_t));
  if (HdrCrc != Hdr.HeaderCrc32) {
    return -1;
  }

  Payload = Blob + sizeof (NP05J_NV_HEADER);
  PayCrc  = Np05jNvCrc32 (Payload, (size_t)Hdr.PayloadSize);
  if (PayCrc != Hdr.PayloadCrc32) {
    return -1;
  }

  /* Pass 1 always validates structural integrity + allowlist before any callback fires */
  Off = 0U;
  for (r = 0U; r < Hdr.RecordCount; r++) {
    NP05J_NV_REC_HDR Rec;
    uint16_t         NameBuf[NP05J_NV_MAX_NAME_CHARS];
    size_t           NameChars;
    size_t           RawLen;
    size_t           PaddedLen;
    size_t           c;

    if (((size_t)Hdr.PayloadSize - Off) < sizeof (NP05J_NV_REC_HDR)) {
      return -1;
    }

    CopyBytes ((uint8_t *)&Rec, Payload + Off, sizeof (NP05J_NV_REC_HDR));
    if (Rec.NameBytes < 2U ||
        (Rec.NameBytes & 1U) != 0U ||
        Rec.NameBytes > (NP05J_NV_MAX_NAME_CHARS * 2U) ||
        Rec.DataSize > Hdr.PayloadSize)
    {
      return -1;
    }

    RawLen = sizeof (NP05J_NV_REC_HDR) + (size_t)Rec.NameBytes + (size_t)Rec.DataSize;
    if (RawLen > ((size_t)Hdr.PayloadSize - Off)) {
      return -1;
    }
    PaddedLen = (RawLen + 3U) & ~(size_t)3U;
    if (PaddedLen < RawLen || PaddedLen > ((size_t)Hdr.PayloadSize - Off)) {
      return -1;
    }

    NameChars = (size_t)Rec.NameBytes / 2U;
    CopyBytes ((uint8_t *)NameBuf, Payload + Off + sizeof (NP05J_NV_REC_HDR), (size_t)Rec.NameBytes);
    if (NameBuf[NameChars - 1U] != 0U) {
      return -1;
    }
    for (c = 0U; c < (NameChars - 1U); c++) {
      if (NameBuf[c] == 0U) {
        return -1;
      }
    }

    if (!Np05jNvIsAllowedVar (Rec.VendorGuid, NameBuf, NameChars - 1U)) {
      return -1;
    }

    Off += PaddedLen;
  }

  if (Off != (size_t)Hdr.PayloadSize) {
    return -1;
  }

  if (OutHdr != NULL) {
    *OutHdr = Hdr;
  }

  if (Cb != NULL) {
    Off = 0U;
    for (r = 0U; r < Hdr.RecordCount; r++) {
      NP05J_NV_REC_HDR Rec;
      uint16_t         NameBuf[NP05J_NV_MAX_NAME_CHARS];
      const uint8_t   *DataPtr;
      size_t           RawLen;
      size_t           PaddedLen;
      int              CbRc;

      CopyBytes ((uint8_t *)&Rec, Payload + Off, sizeof (NP05J_NV_REC_HDR));
      CopyBytes ((uint8_t *)NameBuf, Payload + Off + sizeof (NP05J_NV_REC_HDR), (size_t)Rec.NameBytes);
      DataPtr   = Payload + Off + sizeof (NP05J_NV_REC_HDR) + (size_t)Rec.NameBytes;
      RawLen    = sizeof (NP05J_NV_REC_HDR) + (size_t)Rec.NameBytes + (size_t)Rec.DataSize;
      PaddedLen = (RawLen + 3U) & ~(size_t)3U;

      CbRc = Cb (Ctx, Rec.VendorGuid, Rec.Attributes, NameBuf, (size_t)Rec.NameBytes / 2U, DataPtr, Rec.DataSize);
      if (CbRc != 0) {
        return CbRc;
      }

      Off += PaddedLen;
    }
  }

  return 0;
}

int
Np05jNvValidateBlob (
  const uint8_t   *Blob,
  size_t           BlobLen,
  NP05J_NV_HEADER *OutHdr
  )
{
  return ValidateAndOptionallyWalk (Blob, BlobLen, OutHdr, NULL, NULL);
}

int
Np05jNvSelectBestSlotEx (
  const uint8_t   *BlobA,
  size_t           LenA,
  const uint8_t   *BlobB,
  size_t           LenB,
  NP05J_NV_HEADER *OutHdr
  )
{
  NP05J_NV_HEADER HdrA;
  NP05J_NV_HEADER HdrB;
  int             ValidA = (Np05jNvValidateBlob (BlobA, LenA, &HdrA) == 0);
  int             ValidB = (Np05jNvValidateBlob (BlobB, LenB, &HdrB) == 0);

  if (ValidA && !ValidB) {
    if (OutHdr != NULL) {
      *OutHdr = HdrA;
    }
    return 0;
  }
  if (!ValidA && ValidB) {
    if (OutHdr != NULL) {
      *OutHdr = HdrB;
    }
    return 1;
  }
  if (!ValidA && !ValidB) {
    return -1;
  }

  if ((int32_t)(HdrA.Sequence - HdrB.Sequence) >= 0) {
    if (OutHdr != NULL) {
      *OutHdr = HdrA;
    }
    return 0;
  }

  if (OutHdr != NULL) {
    *OutHdr = HdrB;
  }
  return 1;
}

int
Np05jNvSelectBestSlot (
  const uint8_t *BlobA,
  size_t         LenA,
  const uint8_t *BlobB,
  size_t         LenB,
  uint32_t      *OutSeq
  )
{
  NP05J_NV_HEADER Hdr;
  int             Slot = Np05jNvSelectBestSlotEx (BlobA, LenA, BlobB, LenB, &Hdr);

  if (Slot >= 0 && OutSeq != NULL) {
    *OutSeq = Hdr.Sequence;
  }
  return Slot;
}

int
Np05jNvEncodeBlob (
  const NP05J_NV_RECORD_VIEW *Recs,
  uint32_t                    Count,
  uint32_t                    Sequence,
  uint8_t                    *OutBuf,
  size_t                      OutCap,
  size_t                     *OutLen
  )
{
  uint32_t        Indices[NP05J_NV_MAX_RECORDS];
  size_t          NameChars[NP05J_NV_MAX_RECORDS];
  uint32_t        Kept = 0U;
  uint32_t        i;
  uint32_t        j;
  size_t          PayloadSize = 0U;
  size_t          Off         = sizeof (NP05J_NV_HEADER);
  NP05J_NV_HEADER Hdr;

  if (OutBuf == NULL || OutLen == NULL || OutCap < sizeof (NP05J_NV_HEADER)) {
    return -1;
  }
  if (Count > 0U && Recs == NULL) {
    return -1;
  }

  for (i = 0U; i < Count; i++) {
    size_t Chars;

    if (Recs[i].Name == NULL) {
      return -1;
    }
    if (Recs[i].DataSize > 0U && Recs[i].Data == NULL) {
      return -1;
    }
    Chars = Utf16StrLenBounded (Recs[i].Name, NP05J_NV_MAX_NAME_CHARS);
    if (Chars == 0U || Chars >= NP05J_NV_MAX_NAME_CHARS || Recs[i].Name[Chars] != 0U) {
      continue;
    }
    if (!Np05jNvIsAllowedVar (Recs[i].VendorGuid, Recs[i].Name, Chars)) {
      continue;
    }
    if (Kept >= NP05J_NV_MAX_RECORDS) {
      return -1;
    }
    Indices[Kept]   = i;
    NameChars[Kept] = Chars;
    Kept++;
  }

  /* Insertion sort by (VendorGuid, Name) for order-independent dirty checks */
  for (i = 1U; i < Kept; i++) {
    uint32_t KeyIdx   = Indices[i];
    size_t   KeyChars = NameChars[i];
    j = i;
    while (j > 0U) {
      const NP05J_NV_RECORD_VIEW *Prev = &Recs[Indices[j - 1U]];
      const NP05J_NV_RECORD_VIEW *Curr = &Recs[KeyIdx];
      int Cmp = CompareBytes (Prev->VendorGuid, Curr->VendorGuid, 16U);
      if (Cmp == 0) {
        Cmp = CompareU16Strings (Prev->Name, Curr->Name);
      }
      if (Cmp <= 0) {
        break;
      }
      Indices[j]   = Indices[j - 1U];
      NameChars[j] = NameChars[j - 1U];
      j--;
    }
    Indices[j]   = KeyIdx;
    NameChars[j] = KeyChars;
  }

  for (i = 0U; i < Kept; i++) {
    uint32_t Idx       = Indices[i];
    size_t   NameBytes = (NameChars[i] + 1U) * 2U;
    size_t   RawLen    = sizeof (NP05J_NV_REC_HDR) + NameBytes + (size_t)Recs[Idx].DataSize;
    size_t   PaddedLen = (RawLen + 3U) & ~(size_t)3U;

    if (Recs[Idx].DataSize > NP05J_NV_MAX_BLOB_SIZE || PaddedLen < RawLen) {
      return -1;
    }
    if ((NP05J_NV_MAX_BLOB_SIZE - sizeof (NP05J_NV_HEADER) - PayloadSize) < PaddedLen) {
      return -1;
    }
    PayloadSize += PaddedLen;
  }

  if (OutCap < (sizeof (NP05J_NV_HEADER) + PayloadSize)) {
    return -1;
  }

  for (i = 0U; i < Kept; i++) {
    const NP05J_NV_RECORD_VIEW *R         = &Recs[Indices[i]];
    size_t                      NameBytes = (NameChars[i] + 1U) * 2U;
    size_t                      RawLen    = sizeof (NP05J_NV_REC_HDR) + NameBytes + (size_t)R->DataSize;
    size_t                      PaddedLen = (RawLen + 3U) & ~(size_t)3U;
    size_t                      PadBytes  = PaddedLen - RawLen;
    NP05J_NV_REC_HDR            RecHdr;
    size_t                      p;

    CopyBytes (RecHdr.VendorGuid, R->VendorGuid, 16U);
    RecHdr.Attributes = R->Attributes;
    RecHdr.NameBytes  = (uint32_t)NameBytes;
    RecHdr.DataSize   = R->DataSize;

    CopyBytes (OutBuf + Off, (const uint8_t *)&RecHdr, sizeof (RecHdr));
    Off += sizeof (RecHdr);
    CopyBytes (OutBuf + Off, (const uint8_t *)R->Name, NameBytes);
    Off += NameBytes;
    if (R->DataSize > 0U) {
      CopyBytes (OutBuf + Off, R->Data, (size_t)R->DataSize);
      Off += (size_t)R->DataSize;
    }
    for (p = 0U; p < PadBytes; p++) {
      OutBuf[Off++] = 0U;
    }
  }

  Hdr.Magic[0]     = NP05J_NV_MAGIC_0;
  Hdr.Magic[1]     = NP05J_NV_MAGIC_1;
  Hdr.Magic[2]     = NP05J_NV_MAGIC_2;
  Hdr.Magic[3]     = NP05J_NV_MAGIC_3;
  Hdr.Magic[4]     = NP05J_NV_MAGIC_4;
  Hdr.Magic[5]     = NP05J_NV_MAGIC_5;
  Hdr.Magic[6]     = NP05J_NV_MAGIC_6;
  Hdr.Magic[7]     = NP05J_NV_MAGIC_7;
  Hdr.Version      = NP05J_NV_VERSION;
  Hdr.Sequence     = Sequence;
  Hdr.RecordCount  = Kept;
  Hdr.PayloadSize  = (uint32_t)PayloadSize;
  Hdr.PayloadCrc32 = Np05jNvCrc32 (OutBuf + sizeof (NP05J_NV_HEADER), PayloadSize);
  Hdr.HeaderCrc32  = 0U;
  Hdr.HeaderCrc32  = Np05jNvCrc32 ((const uint8_t *)&Hdr, sizeof (NP05J_NV_HEADER) - sizeof (uint32_t));

  CopyBytes (OutBuf, (const uint8_t *)&Hdr, sizeof (NP05J_NV_HEADER));
  *OutLen = sizeof (NP05J_NV_HEADER) + PayloadSize;
  return 0;
}

int
Np05jNvDecodeRecords (
  const uint8_t      *Blob,
  size_t              BlobLen,
  NP05J_NV_DECODE_CB  Cb,
  void               *Ctx
  )
{
  return ValidateAndOptionallyWalk (Blob, BlobLen, NULL, Cb, Ctx);
}

int
Np05jNvWalkValidatedRecords (
  const uint8_t         *Blob,
  size_t                 BlobLen,
  const NP05J_NV_HEADER *Hdr,
  NP05J_NV_DECODE_CB     Cb,
  void                  *Ctx
  )
{
  const uint8_t *Payload;
  size_t         Off = 0U;
  uint32_t       i;

  if (Blob == NULL || Hdr == NULL || Cb == NULL) {
    return -1;
  }
  if (BlobLen < sizeof (NP05J_NV_HEADER) ||
      Hdr->RecordCount > NP05J_NV_MAX_RECORDS ||
      (size_t)Hdr->PayloadSize > (BlobLen - sizeof (NP05J_NV_HEADER)))
  {
    return -1;
  }

  Payload = Blob + sizeof (NP05J_NV_HEADER);
  for (i = 0U; i < Hdr->RecordCount; i++) {
    NP05J_NV_REC_HDR Rec;
    uint16_t         NameBuf[NP05J_NV_MAX_NAME_CHARS];
    const uint8_t   *DataPtr;
    size_t           RawLen;
    size_t           PaddedLen;
    int              CbRc;

    if (Off > (size_t)Hdr->PayloadSize || ((size_t)Hdr->PayloadSize - Off) < sizeof (NP05J_NV_REC_HDR)) {
      return -1;
    }
    CopyBytes ((uint8_t *)&Rec, Payload + Off, sizeof (NP05J_NV_REC_HDR));
    if (Rec.NameBytes < 4U || (Rec.NameBytes & 1U) != 0U ||
        (Rec.NameBytes / 2U) > NP05J_NV_MAX_NAME_CHARS)
    {
      return -1;
    }
    RawLen    = sizeof (NP05J_NV_REC_HDR) + (size_t)Rec.NameBytes + (size_t)Rec.DataSize;
    PaddedLen = (RawLen + 3U) & ~(size_t)3U;
    if (RawLen < sizeof (NP05J_NV_REC_HDR) || PaddedLen < RawLen ||
        PaddedLen > ((size_t)Hdr->PayloadSize - Off))
    {
      return -1;
    }

    CopyBytes ((uint8_t *)NameBuf, Payload + Off + sizeof (NP05J_NV_REC_HDR), (size_t)Rec.NameBytes);
    DataPtr = Payload + Off + sizeof (NP05J_NV_REC_HDR) + (size_t)Rec.NameBytes;
    CbRc    = Cb (Ctx, Rec.VendorGuid, Rec.Attributes, NameBuf, (size_t)Rec.NameBytes / 2U, DataPtr, Rec.DataSize);
    if (CbRc != 0) {
      return CbRc;
    }
    Off += PaddedLen;
  }

  return (Off == (size_t)Hdr->PayloadSize) ? 0 : -1;
}
