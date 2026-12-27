// SPDX-License-Identifier: BSD-2-Clause-Patent
#ifndef NP05J_SC8_PIL_H
#define NP05J_SC8_PIL_H
#include "Sc8.h"

#define SC8_PROXY_COUNT 8
#define SC8_PIL_COUNT 5
#define SC8_SLOT_A 1
#define SC8_SLOT_B 2
#define SC8_NO_PROXY 0xff

typedef struct {
  UINT64 Revision;
  EFI_STATUS (EFIAPI *Handle)(UINT32 Event, VOID *Context);
} SC8_NATIVE_PROXY;

typedef struct {
  SC8_PROVIDER Base;
  EFI_STATUS (EFIAPI *Resolve)(UINTN Index, EFI_GUID *Id, SC8_NATIVE_PROXY **Proxy);
} SC8_PIL_PROXY;

// Exact V078 version-5 copy layout used by +0x28 and +0x30.
typedef struct {
  UINT64 Version;
  UINT32 Type;
  CHAR16 Name[32];
  CHAR16 Partition[32];
  EFI_GUID Root;
  EFI_GUID Guid;
  CHAR16 Path[32];
  UINT32 Subsystem;
  UINT64 Start;
  UINT64 Size;
  BOOLEAN Info;
  BOOLEAN Unlock;
  BOOLEAN Override;
  EFI_GUID Proxy;
  CHAR16 Backup[32];
  EFI_GUID BackupRoot;
  EFI_GUID BackupGuid;
  CHAR16 Pre[32];
  CHAR16 Post[32];
  CHAR16 Media[32];
  BOOLEAN Compressed;
  BOOLEAN NonFatal;
} SC8_PIL_CFG;
STATIC_ASSERT (OFFSET_OF (SC8_PIL_CFG, Start) == 0xf0, "PIL start");
STATIC_ASSERT (OFFSET_OF (SC8_PIL_CFG, Proxy) == 0x104, "PIL proxy");
STATIC_ASSERT (OFFSET_OF (SC8_PIL_CFG, NonFatal) == 0x235, "PIL nonfatal");
STATIC_ASSERT (sizeof (SC8_PIL_CFG) == 0x238, "PIL v5 ABI");

typedef struct {
  UINT64 Revision;
  VOID   *Process, *ProcessExt, *Auth, *Shutdown;
  EFI_STATUS (EFIAPI *Loaded)(UINT32 Id, SC8_PIL_CFG *Cfg);
  EFI_STATUS (EFIAPI *ByName)(CHAR16 *Name, SC8_PIL_CFG *Cfg);
} SC8_NATIVE_PIL;

typedef struct {
  SC8_PIL_CFG Item[2];  // DTB first, then the matching image
  UINT32      Loaded;   // Bit n means the data came from the live context
  UINT32      ByName;   // Bit n means a matching config, not a loaded image
  UINT32      Slot;     // 0 unknown, 1 modem_a, 2 modem_b
} SC8_PIL_PAIR;

typedef struct {
  SC8_PROVIDER Base;
  // Returns a coherent copy only. It cannot start or stop a subsystem.
  EFI_STATUS (EFIAPI *SelectPair)(UINT32 ImageId, UINT32 Slot, BOOLEAN AllowConfig,
                                  SC8_PIL_PAIR *Pair);
} SC8_PIL_API;
#endif
