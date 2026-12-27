// SPDX-License-Identifier: BSD-2-Clause-Patent
// Resolve S071's eight independent interfaces on the V079 provider.
// A successful lookup is not a request to vote, reset or load firmware.
#include "Sc8Pil.h"

STATIC EFI_GUID mIds[SC8_PROXY_COUNT] = {
  { 0x45e14c04, 0xd134, 0x4ee4, { 0xac, 0x13, 0x70, 0x98, 0xf0, 0xa9, 0xf2, 0x61 } }, // gPILProxyCDSPGuid
  { 0x973f30f9, 0xb696, 0x4252, { 0xa8, 0x40, 0xf4, 0xeb, 0x99, 0xfd, 0x13, 0x0f } }, // gPILProxyCDSPDtbGuid
  { 0x61513695, 0xe0c6, 0x4f07, { 0xbf, 0x41, 0xa5, 0x1a, 0x77, 0x70, 0x64, 0x0e } }, // gPILProxyModemGuid
  { 0x476571ca, 0x9239, 0x4daf, { 0xbf, 0x65, 0xd3, 0x26, 0xec, 0xa4, 0x3a, 0xeb } }, // gPILProxyModemDtbGuid
  { 0x1caaeca0, 0x978b, 0x4472, { 0x8b, 0x36, 0x1a, 0xcd, 0x7f, 0x06, 0xb7, 0x13 } }, // gPILProxyWPSSGuid
  { 0x36fe27e1, 0x33e9, 0x45ad, { 0x98, 0xda, 0xc8, 0x84, 0x38, 0xca, 0x88, 0x16 } }, // gPILProxyAdspGuid
  { 0x7860b2df, 0x3a7b, 0x45ce, { 0xaf, 0xe4, 0x14, 0x71, 0x01, 0x2c, 0xfc, 0x08 } }, // gPILProxyAdspDtbGuid
  { 0xb2dcfc34, 0xb2a0, 0x4bb7, { 0xbd, 0xb0, 0x31, 0xdb, 0x01, 0xe3, 0xcc, 0x2a } }, // gPILProxySlpiGuid
};

STATIC EFI_STATUS EFIAPI
Resolve (UINTN Index, EFI_GUID *Id, SC8_NATIVE_PROXY **Proxy)
{
  EFI_STATUS S;
  SC8_NATIVE_PROXY *P;
  if (Proxy == NULL || Id == NULL || Index >= SC8_PROXY_COUNT) {
    return EFI_INVALID_PARAMETER;
  }
  *Proxy = NULL;
  CopyMem (Id, &mIds[Index], sizeof (*Id));
  S = ScLocate (Id, (VOID **)&P);
  if (S != EFI_SUCCESS) {
    return S;
  }
  if (!ScVector (P, 0x10000, 1)) {
    return EFI_INCOMPATIBLE_VERSION;
  }
  *Proxy = P;
  return EFI_SUCCESS;
}

STATIC EFI_STATUS EFIAPI
Collect (CONST SC8_VIEW *View, SC8_TABLE_DATA *Table)
{
  SC8_RECORD *R = &Table->Record[SC8_PROXY];
  EFI_GUID Id;
  SC8_NATIVE_PROXY *P;
  EFI_STATUS S, Last = EFI_SUCCESS;
  UINTN I;
  for (I = 0; I < SC8_PROXY_COUNT; ++I) {
    S = Resolve (I, &Id, &P);
    R->Value[4 + I] = ScStatus (S);
    if (S == EFI_SUCCESS) {
      R->Value[0] |= 1U << I;
      R->NativeRevision = (UINT32)P->Revision;
    } else {
      R->Value[1] |= 1U << I;
      Last = S;
    }
  }
  if (R->Value[0] == 0xffU) {
    R->Flags |= SC8_NATIVE_ABI;
  } else {
    R->Flags |= SC8_PARTIAL;
  }
  return Last;
}

STATIC SC8_PIL_PROXY mApi = { { SC8_REVISION, 71, Collect }, Resolve };

EFI_STATUS EFIAPI
ScPilProxyEntry (EFI_HANDLE Image, EFI_SYSTEM_TABLE *System)
{
  return ScInstall (Image, &gNpScPilProxyProtocolGuid, &mApi);
}
