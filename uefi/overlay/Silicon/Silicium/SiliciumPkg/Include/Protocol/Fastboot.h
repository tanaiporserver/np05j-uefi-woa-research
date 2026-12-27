/** @file
  Fastboot.h — Public UEFI Fastboot Protocol interface for Mu-Silicium / NP05J SM8750.

  Provides USB 2.0 High-Speed (480 Mbps) Android Fastboot Protocol flashing for
  4Kn UFS GPT partitions (raw & Android Sparse v1.0 0xED26FF3A images), callable from:
    - Hold Volume Down (SCAN_DOWN) during BDS boot countdown
    - Mu Boot Manager Menu ("Fastboot Mode (USB High-Speed)")

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#ifndef __SILICIUM_FASTBOOT_PROTOCOL_H__
#define __SILICIUM_FASTBOOT_PROTOCOL_H__

#include <Uefi.h>

#define SILICIUM_FASTBOOT_PROTOCOL_REVISION  0x00010000ULL

#define SILICIUM_FASTBOOT_PROTOCOL_GUID \
  { 0x4E503035, 0x4A46, 0x4254, { 0x46, 0x41, 0x53, 0x54, 0x42, 0x4F, 0x4F, 0x54 } }

extern EFI_GUID gSiliciumFastbootProtocolGuid;

typedef struct _SILICIUM_FASTBOOT_PROTOCOL SILICIUM_FASTBOOT_PROTOCOL;

typedef struct {
  BOOLEAN Active;
  BOOLEAN UsbConnected;
  BOOLEAN HighSpeedForced;
  BOOLEAN CriticalFlashAllowed;
  UINT64  MaxDownloadSize;
  UINT64  LastDownloadBytes;
  UINT64  TotalBytesFlashed;
  CHAR8   LastCommand[65];
} SILICIUM_FASTBOOT_STATUS;

typedef EFI_STATUS (EFIAPI *SILICIUM_FASTBOOT_START)(
  IN SILICIUM_FASTBOOT_PROTOCOL  *This,
  IN BOOLEAN                      ForceHighSpeed
  );

typedef EFI_STATUS (EFIAPI *SILICIUM_FASTBOOT_STOP)(
  IN SILICIUM_FASTBOOT_PROTOCOL  *This
  );

typedef EFI_STATUS (EFIAPI *SILICIUM_FASTBOOT_GET_STATUS)(
  IN  SILICIUM_FASTBOOT_PROTOCOL  *This,
  OUT SILICIUM_FASTBOOT_STATUS    *StatusOut
  );

typedef EFI_STATUS (EFIAPI *SILICIUM_FASTBOOT_FLASH_BUFFER)(
  IN  SILICIUM_FASTBOOT_PROTOCOL  *This,
  IN  CONST CHAR8                 *PartitionName,
  IN  CONST VOID                  *ImageBuffer,
  IN  UINTN                        ImageSize,
  OUT CHAR8                       *ErrorMessage   OPTIONAL,
  IN  UINTN                        ErrorMsgSize
  );

struct _SILICIUM_FASTBOOT_PROTOCOL {
  UINT64                          Revision;
  SILICIUM_FASTBOOT_START         StartFastboot;
  SILICIUM_FASTBOOT_STOP          StopFastboot;
  SILICIUM_FASTBOOT_GET_STATUS    GetStatus;
  SILICIUM_FASTBOOT_FLASH_BUFFER  FlashBuffer;
};

#endif /* __SILICIUM_FASTBOOT_PROTOCOL_H__ */
