/** @file
  Np05jNvPersist.h — Protocol for NP05J Zero-Repartition A/B Persistent NV Store.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#ifndef __NP05J_NV_PERSIST_PROTOCOL_H__
#define __NP05J_NV_PERSIST_PROTOCOL_H__

#include <Uefi.h>

#define NP05J_NV_PERSIST_PROTOCOL_REVISION  0x00010000ULL

#define NP05J_NV_PERSIST_PROTOCOL_GUID \
  { 0x4E503035, 0x4A4E, 0x5650, { 0x45, 0x52, 0x53, 0x49, 0x53, 0x54, 0x87, 0x50 } }

#define NP05J_NV_STORE_GUID \
  { 0x4E503035, 0x4A4E, 0x5656, { 0x41, 0x52, 0x53, 0x00, 0x00, 0x00, 0x87, 0x50 } }

typedef struct _NP05J_NV_PERSIST_PROTOCOL NP05J_NV_PERSIST_PROTOCOL;

typedef
EFI_STATUS
(EFIAPI *NP05J_NV_PERSIST_RESTORE)(
  IN NP05J_NV_PERSIST_PROTOCOL *This
  );

typedef
EFI_STATUS
(EFIAPI *NP05J_NV_PERSIST_FLUSH)(
  IN NP05J_NV_PERSIST_PROTOCOL *This
  );

struct _NP05J_NV_PERSIST_PROTOCOL {
  UINT64                   Revision;
  NP05J_NV_PERSIST_RESTORE Restore;
  NP05J_NV_PERSIST_FLUSH   Flush;
};

extern EFI_GUID gNp05jNvPersistProtocolGuid;
extern EFI_GUID gNp05jNvStoreGuid;

#endif /* __NP05J_NV_PERSIST_PROTOCOL_H__ */
