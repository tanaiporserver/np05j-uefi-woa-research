/** @file
  Np05jAcpiPlatformCore.c — Portable AML Variable & DSDT Patch Engine.

  Freestanding C with zero libc calls (safe for CLANGPDB AArch64 and host ASan).

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include "Np05jAcpiPlatformCore.h"

#ifndef AML_ZERO_OP
#define AML_ZERO_OP         0x00U
#endif
#ifndef AML_ONE_OP
#define AML_ONE_OP          0x01U
#endif
#ifndef AML_NAME_OP
#define AML_NAME_OP         0x08U
#endif
#ifndef AML_BYTE_PREFIX
#define AML_BYTE_PREFIX     0x0AU
#endif
#ifndef AML_WORD_PREFIX
#define AML_WORD_PREFIX     0x0BU
#endif
#ifndef AML_DWORD_PREFIX
#define AML_DWORD_PREFIX    0x0CU
#endif
#ifndef AML_STRING_PREFIX
#define AML_STRING_PREFIX   0x0DU
#endif
#ifndef AML_QWORD_PREFIX
#define AML_QWORD_PREFIX    0x0EU
#endif
#ifndef AML_METHOD_OP
#define AML_METHOD_OP       0x14U
#endif
#ifndef AML_BUFFER_OP
#define AML_BUFFER_OP       0x11U
#endif
#ifndef AML_EXT_OP_PREFIX
#define AML_EXT_OP_PREFIX   0x5BU
#endif
#ifndef AML_DEVICE_OP
#define AML_DEVICE_OP       0x82U
#endif
#ifndef AML_RETURN_OP
#define AML_RETURN_OP       0xA4U
#endif

#define ACPI_STD_HDR_LEN    36U
#define ACPI_CHK_OFFSET     9U

static void
MemZeroLocal (
  uint8_t *Dst,
  size_t   Len
  )
{
  size_t i;

  for (i = 0U; i < Len; i++) {
    Dst[i] = 0U;
  }
}

static void
MemCopyLocal (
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
DecodePkgLength (
  const uint8_t *Buf,
  size_t         Avail,
  size_t        *OutPkgLen,
  size_t        *OutHdrBytes
  )
{
  uint8_t Lead;
  size_t  Extra;
  size_t  PkgLen;
  size_t  i;

  if (Buf == NULL || Avail == 0U || OutPkgLen == NULL || OutHdrBytes == NULL) {
    return -1;
  }

  Lead  = Buf[0];
  Extra = (size_t)((Lead >> 6) & 0x3U);
  if (Avail < (1U + Extra)) {
    return -1;
  }

  if (Extra == 0U) {
    PkgLen = (size_t)(Lead & 0x3FU);
  } else {
    PkgLen = (size_t)(Lead & 0x0FU);
    for (i = 0U; i < Extra; i++) {
      PkgLen |= ((size_t)Buf[1U + i]) << (4U + (i * 8U));
    }
  }

  if (PkgLen < (1U + Extra) || PkgLen > Avail) {
    return -1;
  }

  *OutPkgLen   = PkgLen;
  *OutHdrBytes = 1U + Extra;
  return 0;
}

static int
ClassifyDataObj (
  const uint8_t     *Aml,
  size_t             AmlLen,
  size_t             ObjOffset,
  NP05J_AML_VAR_LOC *OutLoc
  )
{
  size_t  Rem;
  uint8_t Prefix;

  if (ObjOffset + NP05J_ACPI_AML_HDR_SIZE > AmlLen) {
    return -1;
  }

  Rem    = AmlLen - ObjOffset;
  Prefix = Aml[ObjOffset + 5U];

  OutLoc->ObjOffset = ObjOffset;
  OutLoc->PrefixOp  = Prefix;

  switch (Prefix) {
    case AML_ZERO_OP:
      OutLoc->Kind        = NP05J_AML_VAL_ZERO;
      OutLoc->ObjSize     = NP05J_ACPI_AML_HDR_SIZE;
      OutLoc->PayloadSize = 0U;
      return 0;

    case AML_ONE_OP:
      OutLoc->Kind        = NP05J_AML_VAL_ONE;
      OutLoc->ObjSize     = NP05J_ACPI_AML_HDR_SIZE;
      OutLoc->PayloadSize = 0U;
      return 0;

    case AML_BYTE_PREFIX:
      if (Rem < (NP05J_ACPI_AML_HDR_SIZE + 1U)) {
        return -1;
      }
      OutLoc->Kind        = NP05J_AML_VAL_BYTE;
      OutLoc->ObjSize     = NP05J_ACPI_AML_HDR_SIZE + 1U;
      OutLoc->PayloadSize = 1U;
      return 0;

    case AML_WORD_PREFIX:
      if (Rem < (NP05J_ACPI_AML_HDR_SIZE + 2U)) {
        return -1;
      }
      OutLoc->Kind        = NP05J_AML_VAL_WORD;
      OutLoc->ObjSize     = NP05J_ACPI_AML_HDR_SIZE + 2U;
      OutLoc->PayloadSize = 2U;
      return 0;

    case AML_DWORD_PREFIX:
      if (Rem < (NP05J_ACPI_AML_HDR_SIZE + 4U)) {
        return -1;
      }
      OutLoc->Kind        = NP05J_AML_VAL_DWORD;
      OutLoc->ObjSize     = NP05J_ACPI_AML_HDR_SIZE + 4U;
      OutLoc->PayloadSize = 4U;
      return 0;

    case AML_QWORD_PREFIX:
      if (Rem < (NP05J_ACPI_AML_HDR_SIZE + 8U)) {
        return -1;
      }
      OutLoc->Kind        = NP05J_AML_VAL_QWORD;
      OutLoc->ObjSize     = NP05J_ACPI_AML_HDR_SIZE + 8U;
      OutLoc->PayloadSize = 8U;
      return 0;

    case AML_STRING_PREFIX:
    {
      size_t s = NP05J_ACPI_AML_HDR_SIZE;
      while (s < Rem && Aml[ObjOffset + s] != 0U) {
        s++;
      }
      if (s >= Rem) {
        return -1;
      }
      OutLoc->Kind        = NP05J_AML_VAL_STRING;
      OutLoc->ObjSize     = s + 1U;
      OutLoc->PayloadSize = (s + 1U) - NP05J_ACPI_AML_HDR_SIZE;
      return 0;
    }

    case AML_BUFFER_OP:
    {
      size_t PkgLen  = 0U;
      size_t HdrLen  = 0U;
      if (Rem <= NP05J_ACPI_AML_HDR_SIZE ||
          DecodePkgLength (Aml + ObjOffset + NP05J_ACPI_AML_HDR_SIZE, Rem - NP05J_ACPI_AML_HDR_SIZE, &PkgLen, &HdrLen) != 0)
      {
        return -1;
      }
      OutLoc->Kind        = NP05J_AML_VAL_BUFFER;
      OutLoc->ObjSize     = NP05J_ACPI_AML_HDR_SIZE + PkgLen;
      OutLoc->PayloadSize = PkgLen;
      return 0;
    }

    default:
      return -1;
  }
}

void
Np05jAcpiUpdateChecksum (
  uint8_t *Table,
  size_t   TableLen
  )
{
  uint8_t Sum = 0U;
  size_t  i;

  if (Table == NULL || TableLen < ACPI_STD_HDR_LEN) {
    return;
  }

  Table[ACPI_CHK_OFFSET] = 0U;
  for (i = 0U; i < TableLen; i++) {
    Sum = (uint8_t)(Sum + Table[i]);
  }
  Table[ACPI_CHK_OFFSET] = (uint8_t)(0U - Sum);
}

int
Np05jAcpiFindNameOp (
  const uint8_t     *Aml,
  size_t             AmlLen,
  const char         Name4[NP05J_ACPI_NAME_SEG_LEN],
  NP05J_AML_VAR_LOC *OutLoc
  )
{
  size_t i;

  if (Aml == NULL || Name4 == NULL || OutLoc == NULL || AmlLen < NP05J_ACPI_AML_HDR_SIZE) {
    return -1;
  }

  for (i = 0U; (i + NP05J_ACPI_AML_HDR_SIZE) <= AmlLen; i++) {
    if (Aml[i] == AML_NAME_OP &&
        Aml[i + 1U] == (uint8_t)Name4[0] &&
        Aml[i + 2U] == (uint8_t)Name4[1] &&
        Aml[i + 3U] == (uint8_t)Name4[2] &&
        Aml[i + 4U] == (uint8_t)Name4[3])
    {
      if (ClassifyDataObj (Aml, AmlLen, i, OutLoc) == 0) {
        return 0;
      }
    }
  }

  return -1;
}

int
Np05jAcpiSetIntegerVarIfChangedNoChecksum (
  uint8_t    *Table,
  size_t      TableLen,
  const char  Name4[NP05J_ACPI_NAME_SEG_LEN],
  uint64_t    Value,
  int        *OutChanged
  )
{
  NP05J_AML_VAR_LOC Loc;
  size_t            StartOff;
  size_t            i;
  int               Changed = 0;

  if (OutChanged != NULL) {
    *OutChanged = 0;
  }
  if (Table == NULL || TableLen <= ACPI_STD_HDR_LEN) {
    return -1;
  }

  StartOff = ACPI_STD_HDR_LEN;
  if (Np05jAcpiFindNameOp (Table + StartOff, TableLen - StartOff, Name4, &Loc) != 0) {
    return -1;
  }
  Loc.ObjOffset += StartOff;

  switch (Loc.Kind) {
    case NP05J_AML_VAL_ZERO:
    case NP05J_AML_VAL_ONE:
      {
        uint8_t NewOp = (Value != 0ULL) ? AML_ONE_OP : AML_ZERO_OP;
        if (Table[Loc.ObjOffset + 5U] != NewOp) {
          Table[Loc.ObjOffset + 5U] = NewOp;
          Changed = 1;
        }
      }
      if (OutChanged != NULL) {
        *OutChanged = Changed;
      }
      return 0;

    case NP05J_AML_VAL_BYTE:
    case NP05J_AML_VAL_WORD:
    case NP05J_AML_VAL_DWORD:
    case NP05J_AML_VAL_QWORD:
      for (i = 0U; i < Loc.PayloadSize; i++) {
        uint8_t ByteVal = (uint8_t)((Value >> (i * 8U)) & 0xFFU);
        if (Table[Loc.ObjOffset + NP05J_ACPI_AML_HDR_SIZE + i] != ByteVal) {
          Table[Loc.ObjOffset + NP05J_ACPI_AML_HDR_SIZE + i] = ByteVal;
          Changed = 1;
        }
      }
      if (OutChanged != NULL) {
        *OutChanged = Changed;
      }
      return 0;

    default:
      return -1;
  }
}

int
Np05jAcpiSetIntegerVarNoChecksum (
  uint8_t    *Table,
  size_t      TableLen,
  const char  Name4[NP05J_ACPI_NAME_SEG_LEN],
  uint64_t    Value
  )
{
  return Np05jAcpiSetIntegerVarIfChangedNoChecksum (Table, TableLen, Name4, Value, NULL);
}

int
Np05jAcpiSetIntegerVar (
  uint8_t    *Table,
  size_t      TableLen,
  const char  Name4[NP05J_ACPI_NAME_SEG_LEN],
  uint64_t    Value
  )
{
  if (Np05jAcpiSetIntegerVarNoChecksum (Table, TableLen, Name4, Value) != 0) {
    return -1;
  }
  Np05jAcpiUpdateChecksum (Table, TableLen);
  return 0;
}

int
Np05jAcpiInvokeAmlVarCallbacks (
  uint8_t          *Table,
  size_t            TableLen,
  const char        Name4[NP05J_ACPI_NAME_SEG_LEN],
  uint32_t          GetMode,
  NP05J_AML_GET_CB  GetCb,
  NP05J_AML_SET_CB  SetCb,
  void             *Context
  )
{
  NP05J_AML_VAR_LOC Loc;
  uint8_t           Scratch[512];
  void             *BufPtr;
  size_t            CopyLen;
  int               Rc;

  if (Table == NULL || TableLen <= ACPI_STD_HDR_LEN || Name4 == NULL) {
    return -1;
  }

  if (Np05jAcpiFindNameOp (Table + ACPI_STD_HDR_LEN, TableLen - ACPI_STD_HDR_LEN, Name4, &Loc) != 0) {
    return -1;
  }
  Loc.ObjOffset += ACPI_STD_HDR_LEN;

  if (Loc.ObjSize > sizeof (Scratch)) {
    return -1;
  }

  MemZeroLocal (Scratch, sizeof (Scratch));
  MemCopyLocal (Scratch, Table + Loc.ObjOffset, Loc.ObjSize);

  if (GetCb != NULL && (GetMode & NP05J_ACPI_GETMODE_PREFIX) != 0U) {
    Rc = GetCb (Scratch, Loc.ObjSize, 1, Context);
    if (Rc != 0) {
      return Rc;
    }
  }

  if (SetCb != NULL) {
    BufPtr = (void *)Scratch;
    Rc = SetCb (&BufPtr, Loc.ObjSize, Context);
    if (Rc != 0) {
      return Rc;
    }
    if (BufPtr == NULL) {
      return -1;
    }

    {
      const uint8_t *Src = (const uint8_t *)BufPtr;
      if (Loc.Kind == NP05J_AML_VAL_ZERO || Loc.Kind == NP05J_AML_VAL_ONE) {
        /* Guard Src[6] behind BufPtr == Scratch so exact 6-byte heap buffers never OOB read */
        uint8_t NewVal = (((BufPtr == (void *)Scratch) && (Src[6] != 0U)) || (Src[5] == AML_ONE_OP))
                           ? AML_ONE_OP
                           : AML_ZERO_OP;
        Table[Loc.ObjOffset + 5U] = NewVal;
      } else if (Loc.Kind == NP05J_AML_VAL_BYTE || Loc.Kind == NP05J_AML_VAL_WORD ||
                 Loc.Kind == NP05J_AML_VAL_DWORD || Loc.Kind == NP05J_AML_VAL_QWORD)
      {
        CopyLen = Loc.PayloadSize;
        MemCopyLocal (Table + Loc.ObjOffset + NP05J_ACPI_AML_HDR_SIZE, Src + NP05J_ACPI_AML_HDR_SIZE, CopyLen);
      } else {
        MemCopyLocal (Table + Loc.ObjOffset, Src, Loc.ObjSize);
      }
    }

    Np05jAcpiUpdateChecksum (Table, TableLen);
  }

  if (GetCb != NULL && (GetMode & NP05J_ACPI_GETMODE_POSTFIX) != 0U) {
    MemZeroLocal (Scratch, sizeof (Scratch));
    MemCopyLocal (Scratch, Table + Loc.ObjOffset, Loc.ObjSize);
    Rc = GetCb (Scratch, Loc.ObjSize, 0, Context);
    if (Rc != 0) {
      return Rc;
    }
  }

  return 0;
}

static void
ExtractLeafNameSeg (
  const char *DeviceName,
  char        OutSeg[NP05J_ACPI_NAME_SEG_LEN]
  )
{
  size_t      Len = 0U;
  size_t      LastSep = 0U;
  int         HasSep  = 0;
  const char *Leaf;
  size_t      i;

  OutSeg[0] = '_';
  OutSeg[1] = '_';
  OutSeg[2] = '_';
  OutSeg[3] = '_';

  if (DeviceName == NULL) {
    return;
  }

  while (DeviceName[Len] != '\0' && Len < NP05J_ACPI_MAX_DEV_NAME) {
    if (DeviceName[Len] == '.' || DeviceName[Len] == '\\') {
      LastSep = Len;
      HasSep  = 1;
    }
    Len++;
  }

  Leaf = HasSep ? (DeviceName + LastSep + 1U) : DeviceName;
  for (i = 0U; i < NP05J_ACPI_NAME_SEG_LEN && Leaf[i] != '\0'; i++) {
    OutSeg[i] = Leaf[i];
  }
}

int
Np05jAcpiPatchDeviceSta (
  uint8_t    *Table,
  size_t      TableLen,
  const char *DeviceName,
  uint8_t     StaStatus
  )
{
  char   TargetSeg[NP05J_ACPI_NAME_SEG_LEN];
  size_t i;
  uint8_t MappedVal = (StaStatus != 0U) ? 0x0FU : 0x00U;

  if (Table == NULL || TableLen <= ACPI_STD_HDR_LEN || DeviceName == NULL || DeviceName[0] == '\0') {
    return -1;
  }

  /* Allow exact AML integer values (e.g. 0x0F, 0x0B, 0x00) as well as 0/1 boolean callers */
  if (StaStatus > 1U) {
    MappedVal = StaStatus;
  }

  ExtractLeafNameSeg (DeviceName, TargetSeg);

  for (i = ACPI_STD_HDR_LEN; (i + 8U) < TableLen; i++) {
    size_t PkgLen = 0U;
    size_t HdrLen = 0U;
    size_t NameOff;
    size_t BodyStart;
    size_t BodyEnd;
    size_t j;

    if (Table[i] != AML_EXT_OP_PREFIX || Table[i + 1U] != AML_DEVICE_OP) {
      continue;
    }
    if (DecodePkgLength (Table + i + 2U, TableLen - (i + 2U), &PkgLen, &HdrLen) != 0) {
      continue;
    }

    NameOff = i + 2U + HdrLen;
    if ((NameOff + NP05J_ACPI_NAME_SEG_LEN) > TableLen) {
      continue;
    }
    if (Table[NameOff] != (uint8_t)TargetSeg[0] ||
        Table[NameOff + 1U] != (uint8_t)TargetSeg[1] ||
        Table[NameOff + 2U] != (uint8_t)TargetSeg[2] ||
        Table[NameOff + 3U] != (uint8_t)TargetSeg[3])
    {
      continue;
    }

    BodyStart = NameOff + NP05J_ACPI_NAME_SEG_LEN;
    BodyEnd   = i + 2U + PkgLen;
    if (BodyEnd > TableLen || BodyStart >= BodyEnd) {
      continue;
    }

    for (j = BodyStart; (j + 6U) <= BodyEnd; j++) {
      /* Case 1: Name (_STA, <ZeroOp|OneOp|BytePrefix>) */
      if (Table[j] == AML_NAME_OP &&
          Table[j + 1U] == (uint8_t)'_' &&
          Table[j + 2U] == (uint8_t)'S' &&
          Table[j + 3U] == (uint8_t)'T' &&
          Table[j + 4U] == (uint8_t)'A')
      {
        if (Table[j + 5U] == AML_BYTE_PREFIX && (j + 7U) <= BodyEnd) {
          Table[j + 6U] = MappedVal;
          Np05jAcpiUpdateChecksum (Table, TableLen);
          return 0;
        }
        if ((Table[j + 5U] == AML_ZERO_OP || Table[j + 5U] == AML_ONE_OP) &&
            (MappedVal == 0U || MappedVal == 1U))
        {
          Table[j + 5U] = (MappedVal != 0U) ? AML_ONE_OP : AML_ZERO_OP;
          Np05jAcpiUpdateChecksum (Table, TableLen);
          return 0;
        }
      }

      /* Case 2: Method (_STA, 0, ...) { Return (<BytePrefix val>) } */
      if (Table[j] == AML_METHOD_OP) {
        size_t MPkgLen = 0U;
        size_t MHdrLen = 0U;
        if (DecodePkgLength (Table + j + 1U, BodyEnd - (j + 1U), &MPkgLen, &MHdrLen) == 0) {
          size_t MNameOff = j + 1U + MHdrLen;
          size_t MEnd     = j + 1U + MPkgLen;
          if ((MNameOff + 5U) <= MEnd &&
              Table[MNameOff] == (uint8_t)'_' &&
              Table[MNameOff + 1U] == (uint8_t)'S' &&
              Table[MNameOff + 2U] == (uint8_t)'T' &&
              Table[MNameOff + 3U] == (uint8_t)'A')
          {
            size_t k;
            for (k = MNameOff + 5U; (k + 2U) <= MEnd; k++) {
              if (Table[k] == AML_RETURN_OP) {
                if (Table[k + 1U] == AML_BYTE_PREFIX && (k + 3U) <= MEnd) {
                  Table[k + 2U] = MappedVal;
                  Np05jAcpiUpdateChecksum (Table, TableLen);
                  return 0;
                }
                if ((Table[k + 1U] == AML_ZERO_OP || Table[k + 1U] == AML_ONE_OP) &&
                    (MappedVal == 0U || MappedVal == 1U))
                {
                  Table[k + 1U] = (MappedVal != 0U) ? AML_ONE_OP : AML_ZERO_OP;
                  Np05jAcpiUpdateChecksum (Table, TableLen);
                  return 0;
                }
              }
            }
          }
        }
      }
    }
  }

  return -1;
}
