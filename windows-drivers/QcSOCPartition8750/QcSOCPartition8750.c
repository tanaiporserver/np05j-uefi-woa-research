/*
 * QcSOCPartition8750.c — Native Read-Only Virtual QcSOCPartition Driver (KMDF 1.33)
 * Target: nubia REDMAGIC Astra (NP05J, Qualcomm SM8750P "Sun"/"Pakala", EL1 Gunyah)
 *         ACPI\VEN_QCOM&DEV_0FFD&SUBSYS_NUBI8750 / ACPI\QCOM0FFD
 *
 * STRICT SAFETY INVARIANT:
 *   - NEVER opens \Device\Harddisk* or issues ANY raw disk/GPT/partition write or read.
 *   - Zero conflict with SanPolicy = 3 Android UFS EDL protection.
 *   - Serves read-only DPP items strictly from \SystemRoot\System32\drivers\np05j_dpp\
 *     with fail-closed path traversal validation.
 *   - ALL write/format/delete/raw-GPT IOCTLs strictly return STATUS_ACCESS_DENIED.
 */

#include <ntddk.h>
#include <wdf.h>
#include "QcSOCPartition8750.h"

#define QCSP_POOL_TAG 'PSQN'

/* Compile-time ABI verification against staged QcSOCPartition8480.sys */
C_ASSERT(sizeof(QCSOCPART_OUT_HDR) == 0x14U);
C_ASSERT(sizeof(QCSOCPART_RWFS_HEADER) == QCSOCPART_RWFS_HEADER_SIZE);
C_ASSERT(sizeof(QCSOCPART_RWFS_ITEM) == QCSOCPART_RWFS_ITEM_SIZE);
C_ASSERT(FIELD_OFFSET(QCSOCPART_RWFS_ITEM, TypeName) == 0x62U);
C_ASSERT(FIELD_OFFSET(QCSOCPART_RWFS_ITEM, Flags) == 0xC4U);
C_ASSERT(FIELD_OFFSET(QCSOCPART_RWFS_ITEM, Size) == 0xC8U);
C_ASSERT(FIELD_OFFSET(QCSOCPART_RWFS_ITEM, Valid) == 0xCCU);
C_ASSERT(FIELD_OFFSET(QCSOCPART_RWFS_ITEM, Offset) == 0xD0U);

#ifndef FILE_LIST_DIRECTORY
#define FILE_LIST_DIRECTORY             0x0001U
#endif
#ifndef FILE_DIRECTORY_FILE
#define FILE_DIRECTORY_FILE             0x00000001U
#endif
#ifndef FILE_ATTRIBUTE_DIRECTORY
#define FILE_ATTRIBUTE_DIRECTORY        0x00000010U
#endif
#ifndef STATUS_NO_MORE_FILES
#define STATUS_NO_MORE_FILES            ((NTSTATUS)0x80000006L)
#endif

/* Exact ntifs.h FILE_DIRECTORY_INFORMATION layout & ZwQueryDirectoryFile export (ntoskrnl.lib) */
typedef struct _QCSP_FILE_DIRECTORY_INFORMATION {
    ULONG         NextEntryOffset;
    ULONG         FileIndex;
    LARGE_INTEGER CreationTime;
    LARGE_INTEGER LastAccessTime;
    LARGE_INTEGER LastWriteTime;
    LARGE_INTEGER ChangeTime;
    LARGE_INTEGER EndOfFile;
    LARGE_INTEGER AllocationSize;
    ULONG         FileAttributes;
    ULONG         FileNameLength;
    WCHAR         FileName[1];
} QCSP_FILE_DIRECTORY_INFORMATION, *PQCSP_FILE_DIRECTORY_INFORMATION;

NTSYSAPI
NTSTATUS
NTAPI
ZwQueryDirectoryFile(
    _In_     HANDLE                 FileHandle,
    _In_opt_ HANDLE                 Event,
    _In_opt_ PIO_APC_ROUTINE        ApcRoutine,
    _In_opt_ PVOID                  ApcContext,
    _Out_    PIO_STATUS_BLOCK       IoStatusBlock,
    _Out_writes_bytes_(Length) PVOID FileInformation,
    _In_     ULONG                  Length,
    _In_     FILE_INFORMATION_CLASS FileInformationClass,
    _In_     BOOLEAN                ReturnSingleEntry,
    _In_opt_ PUNICODE_STRING        FileName,
    _In_     BOOLEAN                RestartScan
);

/* {5F797E8F-E6A4-41F0-B5A8-560A4D0BBC20} */
static const GUID GUID_DEVINTERFACE_QCSOCPARTITION = {
    0x5f797e8fU, 0xe6a4U, 0x41f0U,
    { 0xb5U, 0xa8U, 0x56U, 0x0aU, 0x4dU, 0x0bU, 0xbcU, 0x20U }
};

typedef struct _SOCPART_CTX {
    WDFDEVICE            Device;
    WDFWAITLOCK          Lock;
    QCSOCPART_CORE_STATE Core;
} SOCPART_CTX, *PSOCPART_CTX;

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(SOCPART_CTX, GetSocPartCtx)

EVT_WDF_DRIVER_DEVICE_ADD          SocPartEvtDeviceAdd;
EVT_WDF_DEVICE_PREPARE_HARDWARE    SocPartEvtPrepareHardware;
EVT_WDF_IO_QUEUE_IO_DEVICE_CONTROL SocPartEvtIoDeviceControl;

/* ============================================================================
 * Read-Only Kernel VFS Helpers (\SystemRoot\System32\drivers\np05j_dpp\)
 * ============================================================================ */

static BOOLEAN SocPartBuildNtFullPath(
    _In_  const uint16_t *RelName,
    _Out_writes_(CapChars) WCHAR *FullBuf,
    _In_  size_t CapChars,
    _Out_ PUNICODE_STRING OutUs
)
{
    static const WCHAR kPrefix[] = QCSOCPART8750_DPP_DIR_PREFIX;
    size_t pLen = (sizeof(kPrefix) / sizeof(kPrefix[0])) - 1U;
    size_t rLen = 0U;
    size_t i;

    while (rLen <= QCSOCPART_MAX_NAME_CHARS && RelName[rLen] != 0U) {
        rLen++;
    }
    if (rLen == 0U || rLen > QCSOCPART_MAX_NAME_CHARS || (pLen + rLen + 1U) > CapChars) {
        return FALSE;
    }

    for (i = 0U; i < pLen; i++) {
        FullBuf[i] = kPrefix[i];
    }
    for (i = 0U; i < rLen; i++) {
        FullBuf[pLen + i] = (WCHAR)RelName[i];
    }
    FullBuf[pLen + rLen] = L'\0';

    OutUs->Buffer        = FullBuf;
    OutUs->Length        = (USHORT)((pLen + rLen) * sizeof(WCHAR));
    OutUs->MaximumLength = (USHORT)((pLen + rLen + 1U) * sizeof(WCHAR));
    return TRUE;
}

static NTSTATUS SocPartOpenDppFileReadOnly(
    _In_  const QCSOCPART_SANITIZED_PATH *Path,
    _Out_ PHANDLE OutHandle
)
{
    WCHAR fullBuf[256];
    UNICODE_STRING ntPath;
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK iosb;
    NTSTATUS status;

    *OutHandle = NULL;

    if (!SocPartBuildNtFullPath(Path->Nested, fullBuf, RTL_NUMBER_OF(fullBuf), &ntPath)) {
        return STATUS_OBJECT_NAME_INVALID;
    }

    InitializeObjectAttributes(&oa, &ntPath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    status = ZwCreateFile(
        OutHandle,
        FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        &oa,
        &iosb,
        NULL,
        FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_READ,
        FILE_OPEN,
        FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
        NULL,
        0U);

    /* If nested relative path absent, also check safe flattened filename ("sub_item") */
    if (!NT_SUCCESS(status) && Path->HasSubdir &&
        (status == STATUS_OBJECT_NAME_NOT_FOUND || status == STATUS_OBJECT_PATH_NOT_FOUND)) {
        if (SocPartBuildNtFullPath(Path->Flat, fullBuf, RTL_NUMBER_OF(fullBuf), &ntPath)) {
            InitializeObjectAttributes(&oa, &ntPath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
            status = ZwCreateFile(
                OutHandle,
                FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                &oa,
                &iosb,
                NULL,
                FILE_ATTRIBUTE_NORMAL,
                FILE_SHARE_READ,
                FILE_OPEN,
                FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
                NULL,
                0U);
        }
    }

    return status;
}

static NTSTATUS SocPartVfsQuerySize(
    _In_  PVOID                           VfsCtx,
    _In_  const QCSOCPART_SANITIZED_PATH *Path,
    _Out_ UINT32                         *OutSizeBytes
)
{
    HANDLE hFile = NULL;
    IO_STATUS_BLOCK iosb;
    FILE_STANDARD_INFORMATION fsi;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(VfsCtx);
    *OutSizeBytes = 0U;

    status = SocPartOpenDppFileReadOnly(Path, &hFile);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    RtlZeroMemory(&fsi, sizeof(fsi));
    status = ZwQueryInformationFile(hFile, &iosb, &fsi, sizeof(fsi), FileStandardInformation);
    ZwClose(hFile);

    if (!NT_SUCCESS(status)) {
        return status;
    }
    if (fsi.Directory || fsi.EndOfFile.QuadPart < 0LL) {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    if (fsi.EndOfFile.QuadPart > (LONGLONG)QCSOCPART_MAX_READ_BYTES) {
        *OutSizeBytes = QCSOCPART_MAX_READ_BYTES;
    } else {
        *OutSizeBytes = (UINT32)fsi.EndOfFile.QuadPart;
    }
    return STATUS_SUCCESS;
}

static NTSTATUS SocPartVfsReadFile(
    _In_  PVOID                           VfsCtx,
    _In_  const QCSOCPART_SANITIZED_PATH *Path,
    _Out_writes_bytes_(OutBufCap) UCHAR  *OutBuf,
    _In_  UINT32                          OutBufCap,
    _Out_ UINT32                         *OutBytesRead,
    _Out_ UINT32                         *OutFileSize
)
{
    HANDLE hFile = NULL;
    IO_STATUS_BLOCK iosb;
    FILE_STANDARD_INFORMATION fsi;
    LARGE_INTEGER offset;
    UINT32 fileSize;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(VfsCtx);
    *OutBytesRead = 0U;
    *OutFileSize  = 0U;

    status = SocPartOpenDppFileReadOnly(Path, &hFile);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    RtlZeroMemory(&fsi, sizeof(fsi));
    status = ZwQueryInformationFile(hFile, &iosb, &fsi, sizeof(fsi), FileStandardInformation);
    if (!NT_SUCCESS(status) || fsi.Directory || fsi.EndOfFile.QuadPart < 0LL) {
        ZwClose(hFile);
        return NT_SUCCESS(status) ? STATUS_OBJECT_NAME_NOT_FOUND : status;
    }

    if (fsi.EndOfFile.QuadPart > (LONGLONG)QCSOCPART_MAX_READ_BYTES) {
        ZwClose(hFile);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    fileSize = (UINT32)fsi.EndOfFile.QuadPart;
    *OutFileSize = fileSize;

    if (fileSize == 0U) {
        ZwClose(hFile);
        return STATUS_SUCCESS;
    }
    if (OutBufCap < fileSize) {
        ZwClose(hFile);
        return STATUS_BUFFER_TOO_SMALL;
    }

    offset.QuadPart = 0LL;
    status = ZwReadFile(hFile, NULL, NULL, NULL, &iosb, OutBuf, fileSize, &offset, NULL);
    ZwClose(hFile);

    if (NT_SUCCESS(status)) {
        *OutBytesRead = (UINT32)iosb.Information;
    }
    return status;
}

static BOOLEAN SocPartAsciiLowerEq(_In_ uint16_t A, _In_ uint16_t B)
{
    if (A >= (uint16_t)'A' && A <= (uint16_t)'Z') {
        A = (uint16_t)(A + 32U);
    }
    if (B >= (uint16_t)'A' && B <= (uint16_t)'Z') {
        B = (uint16_t)(B + 32U);
    }
    return (A == B) ? TRUE : FALSE;
}

static BOOLEAN SocPartHasPrefixInsensitive(
    _In_reads_(NameChars) const WCHAR *Name,
    _In_ size_t NameChars,
    _In_opt_ const uint16_t *Prefix
)
{
    size_t i = 0U;
    if (Prefix == NULL || Prefix[0] == 0U) {
        return TRUE;
    }
    while (Prefix[i] != 0U) {
        if (i >= NameChars || !SocPartAsciiLowerEq((uint16_t)Name[i], Prefix[i])) {
            return FALSE;
        }
        i++;
    }
    return TRUE;
}

static NTSTATUS SocPartVfsEnumFiles(
    _In_     PVOID                VfsCtx,
    _In_opt_ const uint16_t      *Prefix,
    _Out_writes_opt_(MaxItems) QCSOCPART_RWFS_ITEM *OutItems,
    _In_     UINT32               MaxItems,
    _Out_    UINT32              *OutTotalMatched,
    _Out_    UINT32              *OutTotalBytes
)
{
    UNICODE_STRING dirPath;
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK iosb;
    HANDLE hDir = NULL;
    PUCHAR dirBuf = NULL;
    BOOLEAN restart = TRUE;
    UINT32 matched = 0U;
    UINT32 totalBytes = 0U;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(VfsCtx);
    *OutTotalMatched = 0U;
    *OutTotalBytes   = 0U;

    RtlInitUnicodeString(&dirPath, QCSOCPART8750_DPP_DIR_NT);
    InitializeObjectAttributes(&oa, &dirPath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    status = ZwCreateFile(
        &hDir,
        FILE_LIST_DIRECTORY | SYNCHRONIZE,
        &oa,
        &iosb,
        NULL,
        FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_OPEN,
        FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
        NULL,
        0U);
    if (!NT_SUCCESS(status)) {
        /* Missing np05j_dpp directory is non-fatal: report 0 virtual items cleanly */
        return STATUS_SUCCESS;
    }

    dirBuf = (PUCHAR)ExAllocatePool2(POOL_FLAG_NON_PAGED, 4096U, QCSP_POOL_TAG);
    if (dirBuf == NULL) {
        ZwClose(hDir);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    for (;;) {
        ULONG offset = 0U;
        status = ZwQueryDirectoryFile(
            hDir,
            NULL,
            NULL,
            NULL,
            &iosb,
            dirBuf,
            4096U,
            (FILE_INFORMATION_CLASS)1, /* FileDirectoryInformation */
            FALSE,
            NULL,
            restart);
        restart = FALSE;

        if (status == STATUS_NO_MORE_FILES) {
            status = STATUS_SUCCESS;
            break;
        }
        if (!NT_SUCCESS(status)) {
            break;
        }

        for (;;) {
            PQCSP_FILE_DIRECTORY_INFORMATION entry;
            size_t nameChars;

            if (offset + FIELD_OFFSET(QCSP_FILE_DIRECTORY_INFORMATION, FileName) > 4096U) {
                break;
            }
            entry = (PQCSP_FILE_DIRECTORY_INFORMATION)(dirBuf + offset);
            nameChars = entry->FileNameLength / sizeof(WCHAR);

            if ((entry->FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0U &&
                nameChars > 0U &&
                nameChars <= QCSOCPART_MAX_NAME_CHARS &&
                (offset + FIELD_OFFSET(QCSP_FILE_DIRECTORY_INFORMATION, FileName) + entry->FileNameLength) <= 4096U) {
                if (SocPartHasPrefixInsensitive(entry->FileName, nameChars, Prefix)) {
                    UINT32 fileSz = (entry->EndOfFile.QuadPart > 0LL &&
                                     entry->EndOfFile.QuadPart <= (LONGLONG)QCSOCPART_MAX_READ_BYTES)
                                        ? (UINT32)entry->EndOfFile.QuadPart
                                        : 0U;
                    if (matched < QCSOCPART_MAX_ENUM_ITEMS) {
                        if (OutItems != NULL && matched < MaxItems) {
                            QCSOCPART_RWFS_ITEM *dst = &OutItems[matched];
                            size_t copyChars = (nameChars < 48U) ? nameChars : 48U;
                            size_t c;
                            RtlZeroMemory(dst, sizeof(*dst));
                            for (c = 0U; c < copyChars; c++) {
                                dst->ItemName[c] = (uint16_t)entry->FileName[c];
                            }
                            dst->ItemName[copyChars] = 0U;
                            dst->Flags  = QCSOCPART_RWFS_FLAG_READONLY;
                            dst->Size   = fileSz;
                            dst->Valid  = 1U;
                            dst->Offset = 0U;
                        }
                        matched++;
                        if (totalBytes <= (0xFFFFFFFFU - fileSz)) {
                            totalBytes += fileSz;
                        }
                    }
                }
            }

            if (entry->NextEntryOffset == 0U) {
                break;
            }
            if (entry->NextEntryOffset > (4096U - offset)) {
                break;
            }
            offset += entry->NextEntryOffset;
        }
    }

    ExFreePoolWithTag(dirBuf, QCSP_POOL_TAG);
    ZwClose(hDir);

    *OutTotalMatched = matched;
    *OutTotalBytes   = totalBytes;
    return status;
}

static BOOLEAN SocPartCheckBackingDirExists(VOID)
{
    UNICODE_STRING dirPath;
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK iosb;
    HANDLE hDir = NULL;
    NTSTATUS status;

    RtlInitUnicodeString(&dirPath, QCSOCPART8750_DPP_DIR_NT);
    InitializeObjectAttributes(&oa, &dirPath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    status = ZwCreateFile(
        &hDir,
        FILE_LIST_DIRECTORY | SYNCHRONIZE,
        &oa,
        &iosb,
        NULL,
        FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_OPEN,
        FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
        NULL,
        0U);
    if (NT_SUCCESS(status)) {
        ZwClose(hDir);
        return TRUE;
    }
    return FALSE;
}

/* ============================================================================
 * IOCTL Dispatch & PnP Callbacks
 * ============================================================================ */

VOID SocPartEvtIoDeviceControl(
    _In_ WDFQUEUE   Queue,
    _In_ WDFREQUEST Request,
    _In_ size_t     OutputBufferLength,
    _In_ size_t     InputBufferLength,
    _In_ ULONG      IoControlCode
)
{
    PSOCPART_CTX ctx = GetSocPartCtx(WdfIoQueueGetDevice(Queue));
    PVOID inBuf = NULL;
    size_t inLen = 0U;
    PVOID outBuf = NULL;
    size_t outLen = 0U;
    size_t info = 0U;
    NTSTATUS status;

    if (InputBufferLength > 0U) {
        if (!NT_SUCCESS(WdfRequestRetrieveInputBuffer(Request, 1U, &inBuf, &inLen))) {
            inBuf = NULL;
            inLen = 0U;
        }
    }
    if (OutputBufferLength > 0U) {
        if (!NT_SUCCESS(WdfRequestRetrieveOutputBuffer(Request, 1U, &outBuf, &outLen))) {
            outBuf = NULL;
            outLen = 0U;
        }
    }

    WdfWaitLockAcquire(ctx->Lock, NULL);
    status = QcSocPartCoreDispatchIoctl(
        &ctx->Core,
        (UINT32)IoControlCode,
        (const UCHAR *)inBuf,
        inLen,
        (UCHAR *)outBuf,
        outLen,
        &info);
    WdfWaitLockRelease(ctx->Lock);

    WdfRequestCompleteWithInformation(Request, status, info);
}

NTSTATUS SocPartEvtPrepareHardware(
    _In_ WDFDEVICE    Device,
    _In_ WDFCMRESLIST ResourcesRaw,
    _In_ WDFCMRESLIST ResourcesTranslated
)
{
    PSOCPART_CTX ctx = GetSocPartCtx(Device);
    BOOLEAN dirPresent;

    UNREFERENCED_PARAMETER(ResourcesRaw);
    UNREFERENCED_PARAMETER(ResourcesTranslated);

    dirPresent = SocPartCheckBackingDirExists();

    WdfWaitLockAcquire(ctx->Lock, NULL);
    ctx->Core.BackingDirExists = dirPresent ? 1U : 0U;
    WdfWaitLockRelease(ctx->Lock);

    KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
        "[QcSOCPartition8750] Read-only virtual DPP active (np05j_dpp present=%u, raw disk I/O=DISABLED)\n",
        dirPresent ? 1U : 0U));

    return STATUS_SUCCESS;
}

NTSTATUS SocPartEvtDeviceAdd(
    _In_    WDFDRIVER       Driver,
    _Inout_ PWDFDEVICE_INIT DeviceInit
)
{
    WDF_PNPPOWER_EVENT_CALLBACKS pnp;
    WDF_OBJECT_ATTRIBUTES attrs;
    WDF_IO_QUEUE_CONFIG qCfg;
    WDFDEVICE device;
    PSOCPART_CTX ctx;
    UNICODE_STRING symLink;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(Driver);

    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&pnp);
    pnp.EvtDevicePrepareHardware = SocPartEvtPrepareHardware;
    WdfDeviceInitSetPnpPowerEventCallbacks(DeviceInit, &pnp);

    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attrs, SOCPART_CTX);
    status = WdfDeviceCreate(&DeviceInit, &attrs, &device);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    ctx = GetSocPartCtx(device);
    ctx->Device = device;
    QcSocPartCoreInit(&ctx->Core);
    ctx->Core.Vfs.VfsCtx    = (PVOID)ctx;
    ctx->Core.Vfs.QuerySize = SocPartVfsQuerySize;
    ctx->Core.Vfs.ReadFile  = SocPartVfsReadFile;
    ctx->Core.Vfs.EnumFiles = SocPartVfsEnumFiles;

    WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
    attrs.ParentObject = device;
    status = WdfWaitLockCreate(&attrs, &ctx->Lock);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    RtlInitUnicodeString(&symLink, QCSOCPART8750_SYMLINK);
    status = WdfDeviceCreateSymbolicLink(device, &symLink);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = WdfDeviceCreateDeviceInterface(device, &GUID_DEVINTERFACE_QCSOCPARTITION, NULL);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    /* Passive-level sequential queue: required for ZwCreateFile/ZwReadFile/ZwQueryDirectoryFile */
    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&qCfg, WdfIoQueueDispatchSequential);
    qCfg.PowerManaged       = WdfFalse;
    qCfg.EvtIoDeviceControl = SocPartEvtIoDeviceControl;
    WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
    attrs.ExecutionLevel = WdfExecutionLevelPassive;
    return WdfIoQueueCreate(device, &qCfg, &attrs, WDF_NO_HANDLE);
}

NTSTATUS DriverEntry(
    _In_ PDRIVER_OBJECT  DriverObject,
    _In_ PUNICODE_STRING RegistryPath
)
{
    WDF_DRIVER_CONFIG cfg;
    WDF_DRIVER_CONFIG_INIT(&cfg, SocPartEvtDeviceAdd);
    return WdfDriverCreate(DriverObject, RegistryPath, WDF_NO_OBJECT_ATTRIBUTES, &cfg, WDF_NO_HANDLE);
}
