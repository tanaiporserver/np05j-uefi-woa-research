/*
 * test_qcsocpart8750.c — Host ASan+UBSan Unit Tests for QcSOCPartition8750
 *
 * Build & Run:
 *   gcc -std=c11 -O1 -g -fsanitize=address,undefined -Wall -Wextra -Werror \
 *       test_qcsocpart8750.c -o /tmp/test_qcsocpart8750 && /tmp/test_qcsocpart8750
 */

#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "QcSOCPartition8750.h"

/* Compile-time ABI layout assertions matching QcSOCPartition8480.sys */
_Static_assert(sizeof(QCSOCPART_OUT_HDR) == 0x14U, "Output envelope must be 0x14 bytes");
_Static_assert(sizeof(QCSOCPART_RWFS_HEADER) == 0x88U, "RWFS header must be 0x88 bytes");
_Static_assert(sizeof(QCSOCPART_RWFS_ITEM) == 0xF4U, "RWFS item must be 0xF4 bytes");
_Static_assert(offsetof(QCSOCPART_RWFS_ITEM, TypeName) == 0x62U, "TypeName offset");
_Static_assert(offsetof(QCSOCPART_RWFS_ITEM, Flags) == 0xC4U, "Flags offset");
_Static_assert(offsetof(QCSOCPART_RWFS_ITEM, Size) == 0xC8U, "Size offset");
_Static_assert(offsetof(QCSOCPART_RWFS_ITEM, Valid) == 0xCCU, "Valid offset");
_Static_assert(offsetof(QCSOCPART_RWFS_ITEM, Offset) == 0xD0U, "Offset offset");

/* ============================================================================
 * Mock Read-Only Virtual DPP Backing Store
 * ============================================================================ */

typedef struct _MOCK_DPP_FILE {
    const char *Name;
    const char *Data;
    UINT32      Size;
} MOCK_DPP_FILE;

typedef struct _MOCK_VFS {
    const MOCK_DPP_FILE *Files;
    size_t               Count;
} MOCK_VFS;

static BOOLEAN Utf16EqualsAsciiI(const uint16_t *U16, const char *Ascii)
{
    size_t i = 0U;
    while (U16[i] != 0U && Ascii[i] != '\0') {
        uint16_t a = U16[i];
        uint16_t b = (uint8_t)Ascii[i];
        if (a >= 'A' && a <= 'Z') a = (uint16_t)(a + 32U);
        if (b >= 'A' && b <= 'Z') b = (uint16_t)(b + 32U);
        if (a != b) return FALSE;
        i++;
    }
    return (U16[i] == 0U && Ascii[i] == '\0') ? TRUE : FALSE;
}

static BOOLEAN AsciiHasPrefixUtf16I(const char *Ascii, const uint16_t *Prefix)
{
    size_t i = 0U;
    if (Prefix == NULL || Prefix[0] == 0U) {
        return TRUE;
    }
    while (Prefix[i] != 0U) {
        uint16_t a;
        uint16_t b;
        if (Ascii[i] == '\0') return FALSE;
        a = (uint8_t)Ascii[i];
        b = Prefix[i];
        if (a >= 'A' && a <= 'Z') a = (uint16_t)(a + 32U);
        if (b >= 'A' && b <= 'Z') b = (uint16_t)(b + 32U);
        if (a != b) return FALSE;
        i++;
    }
    return TRUE;
}

static const MOCK_DPP_FILE *MockFindFile(const MOCK_VFS *Vfs, const QCSOCPART_SANITIZED_PATH *Path)
{
    size_t i;
    for (i = 0U; i < Vfs->Count; i++) {
        if (Utf16EqualsAsciiI(Path->Nested, Vfs->Files[i].Name) ||
            (Path->HasSubdir && Utf16EqualsAsciiI(Path->Flat, Vfs->Files[i].Name))) {
            return &Vfs->Files[i];
        }
    }
    return NULL;
}

static NTSTATUS MockQuerySize(PVOID Ctx, const QCSOCPART_SANITIZED_PATH *Path, UINT32 *OutSize)
{
    const MOCK_DPP_FILE *f = MockFindFile((const MOCK_VFS *)Ctx, Path);
    if (f == NULL) {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    *OutSize = f->Size;
    return STATUS_SUCCESS;
}

static NTSTATUS MockReadFile(
    PVOID                           Ctx,
    const QCSOCPART_SANITIZED_PATH *Path,
    UCHAR                          *OutBuf,
    UINT32                          OutCap,
    UINT32                         *OutRead,
    UINT32                         *OutFileSize
)
{
    const MOCK_DPP_FILE *f = MockFindFile((const MOCK_VFS *)Ctx, Path);
    if (f == NULL) {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    *OutFileSize = f->Size;
    if (OutCap < f->Size) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    memcpy(OutBuf, f->Data, f->Size);
    *OutRead = f->Size;
    return STATUS_SUCCESS;
}

static NTSTATUS MockEnumFiles(
    PVOID                Ctx,
    const uint16_t      *Prefix,
    QCSOCPART_RWFS_ITEM *OutItems,
    UINT32               MaxItems,
    UINT32              *OutMatched,
    UINT32              *OutBytes
)
{
    const MOCK_VFS *vfs = (const MOCK_VFS *)Ctx;
    UINT32 matched = 0U;
    UINT32 bytes = 0U;
    size_t i;

    for (i = 0U; i < vfs->Count; i++) {
        if (AsciiHasPrefixUtf16I(vfs->Files[i].Name, Prefix)) {
            if (OutItems != NULL && matched < MaxItems) {
                QCSOCPART_RWFS_ITEM *dst = &OutItems[matched];
                size_t len = strlen(vfs->Files[i].Name);
                size_t c;
                if (len > 48U) len = 48U;
                memset(dst, 0, sizeof(*dst));
                for (c = 0U; c < len; c++) {
                    dst->ItemName[c] = (uint8_t)vfs->Files[i].Name[c];
                }
                dst->Flags = QCSOCPART_RWFS_FLAG_READONLY;
                dst->Size  = vfs->Files[i].Size;
                dst->Valid = 1U;
            }
            matched++;
            bytes += vfs->Files[i].Size;
        }
    }

    *OutMatched = matched;
    *OutBytes   = bytes;
    return STATUS_SUCCESS;
}

static void WriteUtf16At(UCHAR *Buf, size_t Offset, const char *Ascii)
{
    size_t i = 0U;
    while (Ascii[i] != '\0') {
        Buf[Offset + i * 2U]      = (UCHAR)Ascii[i];
        Buf[Offset + i * 2U + 1U] = 0U;
        i++;
    }
    Buf[Offset + i * 2U]      = 0U;
    Buf[Offset + i * 2U + 1U] = 0U;
}

static void TestPathSanitizer(void)
{
    QCSOCPART_SANITIZED_PATH sp;
    const char *badPaths[] = {
        "",
        "..",
        ".",
        "..\\secret.bin",
        "../secret.bin",
        "QCOM\\..\\secret.bin",
        "a\\b\\..",
        "a\\.",
        "\\leading.bin",
        "/leading.bin",
        "trailing\\",
        "trailing/",
        "double\\\\slash.bin",
        "C:\\Windows\\win.ini",
        "item.bin:ads",
        "wild*.bin",
        "quest?.bin",
        "pipe|.bin",
        "angle<>.bin",
        "quote\".bin",
        "ctrl\x01name.bin",
        "del\x7fname.bin",
        "traildot.",
        "trailspace ",
    };
    size_t i;

    for (i = 0U; i < sizeof(badPaths) / sizeof(badPaths[0]); i++) {
        uint16_t u16[256];
        size_t len = strlen(badPaths[i]);
        size_t j;
        for (j = 0U; j < len; j++) {
            u16[j] = (uint8_t)badPaths[i][j];
        }
        assert(!QcSocPartSanitizeNameLen(u16, len, &sp));
    }

    /* Embedded NUL inside explicit length MUST be rejected */
    {
        uint16_t nulPath[8] = { 'o', 'k', 0, 'e', 'v', 'i', 'l', 'x' };
        assert(!QcSocPartSanitizeNameLen(nulPath, 8U, &sp));
    }

    /* Overflow > 128 chars MUST be rejected */
    {
        UCHAR bigIn[0x58U + 300U];
        memset(bigIn, 0, sizeof(bigIn));
        for (i = 0U; i < 129U; i++) {
            bigIn[0x58U + i * 2U] = 'a';
        }
        assert(!QcSocPartExtractNameFromIoctl(bigIn, sizeof(bigIn), &sp));
    }

    /* Non-null-terminated input buffer MUST be rejected */
    {
        UCHAR unterminated[0x58U + 8U];
        memset(unterminated, 0, sizeof(unterminated));
        unterminated[0x58U + 0U] = 'a';
        unterminated[0x58U + 2U] = 'b';
        unterminated[0x58U + 4U] = 'c';
        unterminated[0x58U + 6U] = 'd';
        assert(!QcSocPartExtractNameFromIoctl(unterminated, sizeof(unterminated), &sp));
    }

    /* Valid single-level and nested safe relative paths MUST pass */
    {
        UCHAR okIn[0x120U];
        memset(okIn, 0, sizeof(okIn));
        WriteUtf16At(okIn, 0x58U, "QCOM/wlan_mac.bin");
        assert(QcSocPartExtractNameFromIoctl(okIn, sizeof(okIn), &sp));
        assert(sp.HasSubdir == TRUE);
        assert(Utf16EqualsAsciiI(sp.Nested, "QCOM\\wlan_mac.bin"));
        assert(Utf16EqualsAsciiI(sp.Flat, "QCOM_wlan_mac.bin"));
    }

    printf("[PASS] TestPathSanitizer (traversal, drive, ADS, control, NUL, >128B overflow rejected)\n");
}

static void TestBlockedWriteAndRawGptIoctls(void)
{
    QCSOCPART_CORE_STATE st;
    UCHAR inBuf[0x140U];
    UCHAR outBuf[0x100U];
    size_t info = 0U;
    const UINT32 blocked[] = {
        0xECAF2B3EU, 0xECAF2B42U, 0xECAF2B46U, 0xECAF2B4AU,
        0xECAF2B4EU, 0xECAF2B52U, 0xECAF2B56U, 0xECAF2B5AU,
        0xECAF2B5EU,
        IOCTL_QCSOCPART_RWFS_FORMAT,
        IOCTL_QCSOCPART_RWFS_WRITE_ITEM,
        IOCTL_QCSOCPART_RWFS_DELETE_ITEM,
    };
    size_t i;

    QcSocPartCoreInit(&st);
    memset(inBuf, 0, sizeof(inBuf));

    for (i = 0U; i < sizeof(blocked) / sizeof(blocked[0]); i++) {
        memset(outBuf, 0, sizeof(outBuf));
        NTSTATUS rc = QcSocPartCoreDispatchIoctl(
            &st, blocked[i], inBuf, sizeof(inBuf), outBuf, sizeof(outBuf), &info);
        assert(rc == STATUS_ACCESS_DENIED);
        assert(((const QCSOCPART_OUT_HDR *)outBuf)->IoctlCode == blocked[i]);
        assert(((const QCSOCPART_OUT_HDR *)outBuf)->Status == (INT32)STATUS_ACCESS_DENIED);
    }

    /* Also verify denial when caller supplies NULL / zero-length output buffer */
    assert(QcSocPartCoreDispatchIoctl(
        &st, IOCTL_QCSOCPART_RWFS_WRITE_ITEM, inBuf, sizeof(inBuf), NULL, 0U, &info) == STATUS_ACCESS_DENIED);
    assert(st.BlockedWriteCount == (UINT32)(sizeof(blocked) / sizeof(blocked[0])) + 1U);

    printf("[PASS] TestBlockedWriteAndRawGptIoctls (all %u write/format/delete/raw-GPT IOCTLs DENIED)\n",
           st.BlockedWriteCount);
}

static void TestVirtualReadQueryEnumHeaderAndStats(void)
{
    static const MOCK_DPP_FILE kFiles[] = {
        { "QCOM\\wlan_mac.bin", "WIFI-MAC-NP05J", 14U },
        { "QCOM_bt_nv.bin",     "BTNV1234",        8U },
        { "calib_disp.dat",     "OLED165HZ",       9U },
    };
    MOCK_VFS vfs = { kFiles, sizeof(kFiles) / sizeof(kFiles[0]) };
    QCSOCPART_CORE_STATE st;
    UCHAR inBuf[0x140U];
    UCHAR outBuf[1024U];
    QCSOCPART_OUT_HDR *hdr = (QCSOCPART_OUT_HDR *)outBuf;
    size_t info = 0U;

    QcSocPartCoreInit(&st);
    st.BackingDirExists = 1U;
    st.Vfs.VfsCtx       = &vfs;
    st.Vfs.QuerySize    = MockQuerySize;
    st.Vfs.ReadFile     = MockReadFile;
    st.Vfs.EnumFiles    = MockEnumFiles;

    /* 1. 0xECAF32C2 Read nested virtual DPP file */
    memset(inBuf, 0, sizeof(inBuf));
    memset(outBuf, 0, sizeof(outBuf));
    WriteUtf16At(inBuf, 0x58U, "QCOM\\wlan_mac.bin");
    assert(QcSocPartCoreDispatchIoctl(
        &st, IOCTL_QCSOCPART_RWFS_READ_ITEM, inBuf, sizeof(inBuf), outBuf, sizeof(outBuf), &info) == STATUS_SUCCESS);
    assert(hdr->DataSize == 14U);
    assert(info == sizeof(QCSOCPART_OUT_HDR) + 14U);
    assert(memcmp(outBuf + sizeof(QCSOCPART_OUT_HDR), "WIFI-MAC-NP05J", 14U) == 0);

    /* 2. 0xECAF32C2 Flattened fallback ("QCOM\bt_nv.bin" -> "QCOM_bt_nv.bin") */
    memset(inBuf, 0, sizeof(inBuf));
    memset(outBuf, 0, sizeof(outBuf));
    WriteUtf16At(inBuf, 0x58U, "QCOM\\bt_nv.bin");
    assert(QcSocPartCoreDispatchIoctl(
        &st, IOCTL_QCSOCPART_RWFS_READ_ITEM, inBuf, sizeof(inBuf), outBuf, sizeof(outBuf), &info) == STATUS_SUCCESS);
    assert(hdr->DataSize == 8U);
    assert(memcmp(outBuf + sizeof(QCSOCPART_OUT_HDR), "BTNV1234", 8U) == 0);

    /* 3a. 0xECAF32C2 Buffer too small (by OutLen) reports exact RequiredSize */
    memset(outBuf, 0, sizeof(outBuf));
    assert(QcSocPartCoreDispatchIoctl(
        &st, IOCTL_QCSOCPART_RWFS_READ_ITEM, inBuf, sizeof(inBuf),
        outBuf, sizeof(QCSOCPART_OUT_HDR) + 4U, &info) == STATUS_BUFFER_TOO_SMALL);
    assert(hdr->RequiredSize == 8U);

    /* 3b. 0xECAF32C2 Buffer too small (by explicit matching IoctlCode + DataSize) */
    memset(outBuf, 0, sizeof(outBuf));
    hdr->IoctlCode = IOCTL_QCSOCPART_RWFS_READ_ITEM;
    hdr->DataSize  = 4U;
    assert(QcSocPartCoreDispatchIoctl(
        &st, IOCTL_QCSOCPART_RWFS_READ_ITEM, inBuf, sizeof(inBuf), outBuf, sizeof(outBuf), &info) == STATUS_BUFFER_TOO_SMALL);
    assert(hdr->RequiredSize == 8U);

    /* 3c. 0xECAF32C2 Uninitialized OutBuf garbage must NOT trigger false BUFFER_TOO_SMALL */
    memset(outBuf, 0xA5, sizeof(outBuf));
    assert(QcSocPartCoreDispatchIoctl(
        &st, IOCTL_QCSOCPART_RWFS_READ_ITEM, inBuf, sizeof(inBuf), outBuf, sizeof(outBuf), &info) == STATUS_SUCCESS);
    assert(hdr->DataSize == 8U);
    assert(memcmp(outBuf + sizeof(QCSOCPART_OUT_HDR), "BTNV1234", 8U) == 0);

    /* 4. 0xECAF32C2 Missing file returns STATUS_OBJECT_NAME_NOT_FOUND */
    memset(inBuf, 0, sizeof(inBuf));
    memset(outBuf, 0, sizeof(outBuf));
    WriteUtf16At(inBuf, 0x58U, "missing.bin");
    assert(QcSocPartCoreDispatchIoctl(
        &st, IOCTL_QCSOCPART_RWFS_READ_ITEM, inBuf, sizeof(inBuf), outBuf, sizeof(outBuf), &info) == STATUS_OBJECT_NAME_NOT_FOUND);

    /* 5. 0xECAF32C2 Path traversal returns STATUS_OBJECT_NAME_INVALID */
    memset(inBuf, 0, sizeof(inBuf));
    memset(outBuf, 0, sizeof(outBuf));
    WriteUtf16At(inBuf, 0x58U, "..\\..\\sam");
    assert(QcSocPartCoreDispatchIoctl(
        &st, IOCTL_QCSOCPART_RWFS_READ_ITEM, inBuf, sizeof(inBuf), outBuf, sizeof(outBuf), &info) == STATUS_OBJECT_NAME_INVALID);
    assert(st.PathRejectedCount == 1U);

    /* 6. 0xECAF32C6 Query DPP item property (prop 1=flags, 2=size, 3=offset, 4=index) */
    memset(inBuf, 0, sizeof(inBuf));
    WriteUtf16At(inBuf, 0x58U, "calib_disp.dat");
    QcSocPartWriteLe32(inBuf, QCSOCPART_IN_PROP_ID_OFFSET, QCSOCPART_PROP_SIZE);
    memset(outBuf, 0, sizeof(outBuf));
    assert(QcSocPartCoreDispatchIoctl(
        &st, IOCTL_QCSOCPART_RWFS_QUERY_PROP, inBuf, sizeof(inBuf), outBuf, sizeof(outBuf), &info) == STATUS_SUCCESS);
    assert(hdr->DataSize == 4U);
    assert(QcSocPartReadLe32(outBuf, sizeof(QCSOCPART_OUT_HDR)) == 9U);

    QcSocPartWriteLe32(inBuf, QCSOCPART_IN_PROP_ID_OFFSET, QCSOCPART_PROP_FLAGS);
    memset(outBuf, 0, sizeof(outBuf));
    assert(QcSocPartCoreDispatchIoctl(
        &st, IOCTL_QCSOCPART_RWFS_QUERY_PROP, inBuf, sizeof(inBuf), outBuf, sizeof(outBuf), &info) == STATUS_SUCCESS);
    assert(QcSocPartReadLe32(outBuf, sizeof(QCSOCPART_OUT_HDR)) == QCSOCPART_RWFS_FLAG_READONLY);

    /* 7. 0xECAF32B2 Read synthetic read-only 'RWFS' header */
    memset(outBuf, 0, sizeof(outBuf));
    assert(QcSocPartCoreDispatchIoctl(
        &st, IOCTL_QCSOCPART_RWFS_READ_HEADER, NULL, 0U, outBuf, sizeof(outBuf), &info) == STATUS_SUCCESS);
    assert(hdr->DataSize == sizeof(QCSOCPART_RWFS_HEADER));
    assert(QcSocPartReadLe32(outBuf, sizeof(QCSOCPART_OUT_HDR)) == QCSOCPART_RWFS_MAGIC);

    /* 8. 0xECAF32CE Enumerate with prefix "QCOM" -> matches 2 items */
    memset(inBuf, 0, sizeof(inBuf));
    memset(outBuf, 0, sizeof(outBuf));
    WriteUtf16At(inBuf, 0x58U, "QCOM");
    assert(QcSocPartCoreDispatchIoctl(
        &st, IOCTL_QCSOCPART_RWFS_ENUM_ITEMS, inBuf, sizeof(inBuf), outBuf, sizeof(outBuf), &info) == STATUS_SUCCESS);
    assert(hdr->DataSize == 2U * sizeof(QCSOCPART_RWFS_ITEM));

    /* 9. 0xECAF32CE Enumerate with "." -> matches all 3 items */
    memset(inBuf, 0, sizeof(inBuf));
    memset(outBuf, 0, sizeof(outBuf));
    WriteUtf16At(inBuf, 0x58U, ".");
    assert(QcSocPartCoreDispatchIoctl(
        &st, IOCTL_QCSOCPART_RWFS_ENUM_ITEMS, inBuf, sizeof(inBuf), outBuf, sizeof(outBuf), &info) == STATUS_SUCCESS);
    assert(hdr->DataSize == 3U * sizeof(QCSOCPART_RWFS_ITEM));

    /* 10. 0xECAF32CA Query stats (StatId 10 = count 3, StatId 14 = total bytes 31) */
    memset(inBuf, 0, sizeof(inBuf));
    memset(outBuf, 0, sizeof(outBuf));
    QcSocPartWriteLe32(inBuf, QCSOCPART_IN_STAT_ID_OFFSET, 10U);
    assert(QcSocPartCoreDispatchIoctl(
        &st, IOCTL_QCSOCPART_RWFS_QUERY_STATS, inBuf, sizeof(inBuf), outBuf, sizeof(outBuf), &info) == STATUS_SUCCESS);
    assert(QcSocPartReadLe32(outBuf, sizeof(QCSOCPART_OUT_HDR)) == 3U);

    memset(outBuf, 0, sizeof(outBuf));
    QcSocPartWriteLe32(inBuf, QCSOCPART_IN_STAT_ID_OFFSET, 14U);
    assert(QcSocPartCoreDispatchIoctl(
        &st, IOCTL_QCSOCPART_RWFS_QUERY_STATS, inBuf, sizeof(inBuf), outBuf, sizeof(outBuf), &info) == STATUS_SUCCESS);
    assert(QcSocPartReadLe32(outBuf, sizeof(QCSOCPART_OUT_HDR)) == 31U);

    /* 11. Diagnostic IOCTL_QCSOCPART8750_GET_STATS */
    memset(outBuf, 0, sizeof(outBuf));
    assert(QcSocPartCoreDispatchIoctl(
        &st, IOCTL_QCSOCPART8750_GET_STATS, NULL, 0U, outBuf, sizeof(outBuf), &info) == STATUS_SUCCESS);
    assert(info == sizeof(QCSOCPART8750_STATS));
    {
        const QCSOCPART8750_STATS *diag = (const QCSOCPART8750_STATS *)outBuf;
        assert(diag->Version == QCSOCPART8750_STATS_VERSION);
        assert(diag->ReadOnlyEnforced == 1U);
        assert(diag->BackingDirExists == 1U);
        assert(diag->NotFoundCount == 1U);
        assert(diag->PathRejectedCount == 1U);
        assert(diag->BlockedWriteCount == 0U);
    }

    printf("[PASS] TestVirtualReadQueryEnumHeaderAndStats (0x32B2/32C2/32C6/32CA/32CE + diag 0x895)\n");
}

int main(void)
{
    TestPathSanitizer();
    TestBlockedWriteAndRawGptIoctls();
    TestVirtualReadQueryEnumHeaderAndStats();
    printf("[ALL PASS] QcSOCPartition8750 host ASan+UBSan test suite succeeded!\n");
    return 0;
}
