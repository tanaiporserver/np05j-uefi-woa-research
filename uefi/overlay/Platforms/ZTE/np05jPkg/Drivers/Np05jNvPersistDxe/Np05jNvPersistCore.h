/** @file
  Np05jNvPersistCore.h — Portable A/B CRC32 Persistent NV Store Core.

  Zero-repartition persistent UEFI variable store for BootOrder, Boot0000..Boot00FF,
  BootNext, Timeout, and Np05j* variables across warm/cold reboots.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#ifndef __NP05J_NV_PERSIST_CORE_H__
#define __NP05J_NV_PERSIST_CORE_H__

#ifdef NP05J_HOST_TEST
  #include <stddef.h>
  #include <stdint.h>
#else
  #include <Base.h>
  typedef UINT8  uint8_t;
  typedef UINT16 uint16_t;
  typedef UINT32 uint32_t;
  typedef UINT64 uint64_t;
  typedef INT32  int32_t;
  typedef UINTN  size_t;
#endif

#define NP05J_NV_MAGIC_0           'N'
#define NP05J_NV_MAGIC_1           'P'
#define NP05J_NV_MAGIC_2           '5'
#define NP05J_NV_MAGIC_3           'J'
#define NP05J_NV_MAGIC_4           'N'
#define NP05J_NV_MAGIC_5           'V'
#define NP05J_NV_MAGIC_6           '0'
#define NP05J_NV_MAGIC_7           '1'

#define NP05J_NV_VERSION           1U
#define NP05J_NV_MAX_BLOB_SIZE     65536U
#define NP05J_NV_MAX_RECORDS       128U
#define NP05J_NV_MAX_NAME_CHARS    64U

#pragma pack(push, 1)

typedef struct {
  uint8_t  Magic[8];
  uint32_t Version;
  uint32_t Sequence;
  uint32_t RecordCount;
  uint32_t PayloadSize;
  uint32_t PayloadCrc32;
  uint32_t HeaderCrc32;
} NP05J_NV_HEADER;

typedef struct {
  uint8_t  VendorGuid[16];
  uint32_t Attributes;
  uint32_t NameBytes;
  uint32_t DataSize;
} NP05J_NV_REC_HDR;

#pragma pack(pop)

typedef struct {
  uint8_t         VendorGuid[16];
  uint32_t        Attributes;
  const uint16_t *Name;       /* NUL-terminated UTF-16LE */
  const uint8_t  *Data;
  uint32_t        DataSize;
} NP05J_NV_RECORD_VIEW;

typedef int (*NP05J_NV_DECODE_CB)(
  void           *Ctx,
  const uint8_t   VendorGuid[16],
  uint32_t        Attributes,
  const uint16_t *Name,
  size_t          NameCharsWithNul,
  const uint8_t  *Data,
  uint32_t        DataSize
  );

uint32_t
Np05jNvCrc32 (
  const uint8_t *Data,
  size_t         Len
  );

int
Np05jNvIsAllowedVar (
  const uint8_t   VendorGuid[16],
  const uint16_t *Name,
  size_t          NameCharsWithoutNul
  );

int
Np05jNvValidateBlob (
  const uint8_t   *Blob,
  size_t           BlobLen,
  NP05J_NV_HEADER *OutHdr
  );

int
Np05jNvSelectBestSlot (
  const uint8_t *BlobA,
  size_t         LenA,
  const uint8_t *BlobB,
  size_t         LenB,
  uint32_t      *OutSeq
  );

int
Np05jNvSelectBestSlotEx (
  const uint8_t   *BlobA,
  size_t           LenA,
  const uint8_t   *BlobB,
  size_t           LenB,
  NP05J_NV_HEADER *OutHdr
  );

int
Np05jNvEncodeBlob (
  const NP05J_NV_RECORD_VIEW *Recs,
  uint32_t                    Count,
  uint32_t                    Sequence,
  uint8_t                    *OutBuf,
  size_t                      OutCap,
  size_t                     *OutLen
  );

int
Np05jNvDecodeRecords (
  const uint8_t      *Blob,
  size_t              BlobLen,
  NP05J_NV_DECODE_CB  Cb,
  void               *Ctx
  );

int
Np05jNvWalkValidatedRecords (
  const uint8_t         *Blob,
  size_t                 BlobLen,
  const NP05J_NV_HEADER *Hdr,
  NP05J_NV_DECODE_CB     Cb,
  void                  *Ctx
  );

#endif /* __NP05J_NV_PERSIST_CORE_H__ */
