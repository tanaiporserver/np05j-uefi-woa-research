/** @file
  UefiBootShell.h — Minimal Freestanding AArch64 UEFI 2.x ABI Definitions
  for Np05jBootShell.efi (compiled with clang + lld-link on macOS/Linux/Windows).
**/

#ifndef NP05J_UEFI_BOOTSHELL_H_
#define NP05J_UEFI_BOOTSHELL_H_

#include <stdint.h>
#include <stddef.h>

typedef uint8_t   BOOLEAN;
typedef uint8_t   UINT8;
typedef uint16_t  UINT16;
typedef uint16_t  CHAR16;
typedef uint32_t  UINT32;
typedef uint64_t  UINT64;
typedef int64_t   INTN;
typedef uint64_t  UINTN;
typedef void      VOID;
typedef UINT64    EFI_STATUS;
typedef VOID     *EFI_HANDLE;
typedef VOID     *EFI_EVENT;
typedef UINT64    EFI_PHYSICAL_ADDRESS;
typedef UINT64    EFI_TPL;

#define EFIAPI
#define IN
#define OUT
#define OPTIONAL
#define CONST const
#define TRUE  1U
#define FALSE 0U

#define EFI_SUCCESS            0ULL
#define EFI_NOT_FOUND          0x800000000000000EULL
#define EFI_ERROR(s)           (((INTN)(s)) < 0)

#define EfiLoaderData          2U
#define EFI_OPEN_FILE_READ     0x0000000000000001ULL

typedef struct {
  UINT32 Data1;
  UINT16 Data2;
  UINT16 Data3;
  UINT8  Data4[8];
} EFI_GUID;

typedef struct {
  UINT64 Signature;
  UINT32 Revision;
  UINT32 HeaderSize;
  UINT32 CRC32;
  UINT32 Reserved;
} EFI_TABLE_HEADER;

typedef struct _EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL;
typedef EFI_STATUS (EFIAPI *EFI_TEXT_STRING)(
  IN EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *This,
  IN CHAR16 *String
);

struct _EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL {
  VOID            *Reset;
  EFI_TEXT_STRING  OutputString;
  VOID            *TestString;
  VOID            *QueryMode;
  VOID            *SetMode;
  VOID            *SetAttribute;
  VOID            *ClearScreen;
  VOID            *SetCursorPosition;
  VOID            *EnableCursor;
  VOID            *Mode;
};

#pragma pack(push, 1)
typedef struct {
  UINT8 Type;
  UINT8 SubType;
  UINT8 Length[2];
} EFI_DEVICE_PATH_PROTOCOL;
#pragma pack(pop)

typedef EFI_STATUS (EFIAPI *EFI_ALLOCATE_POOL)(IN UINT32 PoolType, IN UINTN Size, OUT VOID **Buffer);
typedef EFI_STATUS (EFIAPI *EFI_FREE_POOL)(IN VOID *Buffer);
typedef EFI_STATUS (EFIAPI *EFI_HANDLE_PROTOCOL)(IN EFI_HANDLE Handle, IN EFI_GUID *Protocol, OUT VOID **Interface);
typedef EFI_STATUS (EFIAPI *EFI_LOAD_IMAGE)(
  IN BOOLEAN BootPolicy,
  IN EFI_HANDLE ParentImageHandle,
  IN EFI_DEVICE_PATH_PROTOCOL *DevicePath,
  IN VOID *SourceBuffer OPTIONAL,
  IN UINTN SourceSize,
  OUT EFI_HANDLE *ImageHandle
);
typedef EFI_STATUS (EFIAPI *EFI_START_IMAGE)(IN EFI_HANDLE ImageHandle, OUT UINTN *ExitDataSize, OUT CHAR16 **ExitData OPTIONAL);
typedef EFI_STATUS (EFIAPI *EFI_UNLOAD_IMAGE)(IN EFI_HANDLE ImageHandle);
typedef EFI_STATUS (EFIAPI *EFI_STALL)(IN UINTN Microseconds);
typedef EFI_STATUS (EFIAPI *EFI_SET_WATCHDOG_TIMER)(IN UINTN Timeout, IN UINT64 WatchdogCode, IN UINTN DataSize, IN CHAR16 *WatchdogData OPTIONAL);
typedef EFI_STATUS (EFIAPI *EFI_LOCATE_PROTOCOL)(IN EFI_GUID *Protocol, IN VOID *Registration OPTIONAL, OUT VOID **Interface);

typedef struct {
  EFI_TABLE_HEADER        Hdr;
  VOID                   *RaiseTPL;
  VOID                   *RestoreTPL;
  VOID                   *AllocatePages;
  VOID                   *FreePages;
  VOID                   *GetMemoryMap;
  EFI_ALLOCATE_POOL       AllocatePool;
  EFI_FREE_POOL           FreePool;
  VOID                   *CreateEvent;
  VOID                   *SetTimer;
  VOID                   *WaitForEvent;
  VOID                   *SignalEvent;
  VOID                   *CloseEvent;
  VOID                   *CheckEvent;
  VOID                   *InstallProtocolInterface;
  VOID                   *ReinstallProtocolInterface;
  VOID                   *UninstallProtocolInterface;
  EFI_HANDLE_PROTOCOL     HandleProtocol;
  VOID                   *Reserved;
  VOID                   *RegisterProtocolNotify;
  VOID                   *LocateHandle;
  VOID                   *LocateDevicePath;
  VOID                   *InstallConfigurationTable;
  EFI_LOAD_IMAGE          LoadImage;
  EFI_START_IMAGE         StartImage;
  VOID                   *Exit;
  EFI_UNLOAD_IMAGE        UnloadImage;
  VOID                   *ExitBootServices;
  VOID                   *GetNextMonotonicCount;
  EFI_STALL               Stall;
  EFI_SET_WATCHDOG_TIMER  SetWatchdogTimer;
  VOID                   *ConnectController;
  VOID                   *DisconnectController;
  VOID                   *OpenProtocol;
  VOID                   *CloseProtocol;
  VOID                   *OpenProtocolInformation;
  VOID                   *ProtocolsPerHandle;
  VOID                   *LocateHandleBuffer;
  EFI_LOCATE_PROTOCOL     LocateProtocol;
} EFI_BOOT_SERVICES;

typedef struct {
  EFI_TABLE_HEADER                 Hdr;
  CHAR16                          *FirmwareVendor;
  UINT32                           FirmwareRevision;
  EFI_HANDLE                       ConsoleInHandle;
  VOID                            *ConIn;
  EFI_HANDLE                       ConsoleOutHandle;
  EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *ConOut;
  EFI_HANDLE                       StandardErrorHandle;
  EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *StdErr;
  VOID                            *RuntimeServices;
  EFI_BOOT_SERVICES               *BootServices;
} EFI_SYSTEM_TABLE;

typedef struct {
  UINT32                    Revision;
  EFI_HANDLE                ParentHandle;
  EFI_SYSTEM_TABLE         *SystemTable;
  EFI_HANDLE                DeviceHandle;
  EFI_DEVICE_PATH_PROTOCOL *FilePath;
} EFI_LOADED_IMAGE_PROTOCOL;

typedef struct _EFI_FILE_PROTOCOL EFI_FILE_PROTOCOL;
typedef EFI_STATUS (EFIAPI *EFI_FILE_OPEN)(
  IN EFI_FILE_PROTOCOL *This, OUT EFI_FILE_PROTOCOL **NewHandle,
  IN CHAR16 *FileName, IN UINT64 OpenMode, IN UINT64 Attributes
);
typedef EFI_STATUS (EFIAPI *EFI_FILE_CLOSE)(IN EFI_FILE_PROTOCOL *This);
typedef EFI_STATUS (EFIAPI *EFI_FILE_READ)(IN EFI_FILE_PROTOCOL *This, IN OUT UINTN *BufferSize, OUT VOID *Buffer);

struct _EFI_FILE_PROTOCOL {
  UINT64          Revision;
  EFI_FILE_OPEN   Open;
  EFI_FILE_CLOSE  Close;
  VOID           *Delete;
  EFI_FILE_READ   Read;
};

typedef struct _EFI_SIMPLE_FILE_SYSTEM_PROTOCOL EFI_SIMPLE_FILE_SYSTEM_PROTOCOL;
typedef EFI_STATUS (EFIAPI *EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_OPEN_VOLUME)(
  IN EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *This, OUT EFI_FILE_PROTOCOL **Root
);

struct _EFI_SIMPLE_FILE_SYSTEM_PROTOCOL {
  UINT64                                       Revision;
  EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_OPEN_VOLUME  OpenVolume;
};

#endif /* NP05J_UEFI_BOOTSHELL_H_ */
