// SPDX-License-Identifier: BSD-2-Clause-Patent
// Native Open() counts instances from one across QUPs. If the XBL tree
// differs from the board, do not ask a FIFO provider to select any pins.
#include "Sc8DmaInternal.h"

STATIC EFI_GUID mDtb = { 0x0389b776,0x625f,0x11eb,{0x83,0xbe,0xc7,0x41,0xa9,0x13,0xde,0x34} };
typedef struct { CONST VOID *Blob; INT32 Offset; } DM_NODE;
typedef INT32 (EFIAPI *DM_GET32)(DM_NODE *, CONST CHAR8 *, UINT32 *);
typedef struct {
  UINT64 Revision;
  VOID *Unused0[5];
  INT32 (EFIAPI *GetNode)(DM_NODE *, CONST CHAR8 *);
  VOID *Unused1[11];
  DM_GET32 Size;
  INT32 (EFIAPI *String)(DM_NODE *, CONST CHAR8 *, CHAR8 *, UINT32);
  DM_GET32 U32;
  VOID *Unused2[4];
  INT32 (EFIAPI *U8)(DM_NODE *, CONST CHAR8 *, UINT8 *);
} DM_DT;
STATIC_ASSERT (sizeof (DM_NODE) == 16 && OFFSET_OF (DM_DT, GetNode) == 0x30 &&
               OFFSET_OF (DM_DT, Size) == 0x90 && OFFSET_OF (DM_DT, U32) == 0xa0 &&
               OFFSET_OF (DM_DT, U8) == 0xc8, "N001 / V006 DtbExtn slots");

STATIC BOOLEAN
Scalar (DM_DT *Dt, DM_NODE *Node, CONST CHAR8 *Key, UINT32 Len, UINT32 Value)
{
  UINT32 Bytes = 0, V = 0;
  UINT8 B = 0;
  if (Dt->Size (Node, Key, &Bytes) || Bytes != Len) { return FALSE; }
  if (Len == 1) { return (BOOLEAN)(!Dt->U8 (Node, Key, &B) && B == Value); }
  return (BOOLEAN)(!Dt->U32 (Node, Key, &V) && V == Value);
}

STATIC BOOLEAN
StringIs (DM_DT *Dt, DM_NODE *Node, CONST CHAR8 *Key, CONST CHAR8 *Value)
{
  CHAR8 Text[48];
  UINT32 Bytes = 0;
  if (Dt->Size (Node, Key, &Bytes) || Bytes != AsciiStrSize (Value) || Bytes > sizeof (Text)) {
    return FALSE;
  }
  SetMem (Text, sizeof (Text), 0xff);
  return (BOOLEAN)(!Dt->String (Node, Key, Text, Bytes) && !CompareMem (Text, Value, Bytes));
}

EFI_STATUS
DmNativeRoute (DM_CONTEXT *C, CONST CHAR8 *Clock)
{
  STATIC CONST CHAR8 *CONST Names[] = { "/soc/TOP_QUP_0", "/soc/TOP_QUP_1", "/soc/TOP_QUP_2" };
  DM_DT *Dt;
  DM_NODE Node;
  CONST CHAR8 *Path;
  EFI_STATUS S;
  UINT32 I, Base = C->Gsi - 0x4000U;
  CONST VOID *Tree = NULL;
  C->R->Detail = 0x44000001U;
  S = ScLocate (&mDtb, (VOID **)&Dt);
  if (S != EFI_SUCCESS) { return S; }
  if (Dt->Revision != 0x10003 || !Dt->GetNode || !Dt->Size || !Dt->U8 || !Dt->U32 || !Dt->String) {
    return EFI_INCOMPATIBLE_VERSION;
  }
  for (I = 0; I <= C->Wrapper; ++I) {
    C->R->Detail = 0x44000100U + I;
    ZeroMem (&Node, sizeof (Node));
    if (Dt->GetNode (&Node, Names[I]) || !Node.Blob || Node.Offset < 0 ||
        (Tree && Tree != Node.Blob) || !Scalar (Dt, &Node, "qup_id", 1, I) ||
        !Scalar (Dt, &Node, "num_se", 1, I ? 8 : 10)) { return EFI_NO_MAPPING; }
    Tree = Node.Blob;
  }
  C->R->Detail = 0x44000200U + C->Wrapper;
  if (!Scalar (Dt, &Node, "core_base_addr", 4, Base) ||
      !Scalar (Dt, &Node, "common_base_addr", 4, Base + 0xc0000U) ||
      !Scalar (Dt, &Node, "se_wrapper_base_addr", 4, Base + 0x80000U) ||
      !StringIs (Dt, &Node, "status", "okay")) { return EFI_NO_MAPPING; }
  Path = C->Wrapper == 2 ? "/soc/TOP_QUP_2/TOP_QUP_2_SE_2" :
         C->Engine == 3 ? "/soc/TOP_QUP_1/TOP_QUP_1_SE_3" : "/soc/TOP_QUP_1/TOP_QUP_1_SE_5";
  ZeroMem (&Node, sizeof (Node));
  C->R->Detail = 0x44000300U + C->Engine;
  if (Dt->GetNode (&Node, Path) || Node.Blob != Tree || Node.Offset < 0 ||
      !Scalar (Dt, &Node, "se_index", 1, C->Engine) ||
      !Scalar (Dt, &Node, "core_offset", 4, 0x4000U * C->Engine) ||
      !Scalar (Dt, &Node, "SE_EXCLUSIVE", 1, 1) || !Scalar (Dt, &Node, "FIFO_MODE", 1, 1) ||
      !Scalar (Dt, &Node, "gpi_index", 1, 0xff) || !Scalar (Dt, &Node, "i2c_hub", 1, 0) ||
      !Scalar (Dt, &Node, "protocol_supported", 1, 14) ||
      !StringIs (Dt, &Node, "status", "okay") || !StringIs (Dt, &Node, "se_clock", Clock)) {
    return EFI_NO_MAPPING;
  }
  C->R->Detail = 0;
  return EFI_SUCCESS;
}
