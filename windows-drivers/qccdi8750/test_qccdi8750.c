/*
 * test_qccdi8750.c — Host C11 ASan/UBSan Unit Tests for qccdi8750.h Core Logic
 *
 * Build & run:
 *   gcc -std=c11 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer \
 *       -Wall -Wextra -Werror test_qccdi8750.c -o test_qccdi8750 && ./test_qccdi8750
 */

#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "qccdi8750.h"

_Static_assert(sizeof(QCCDI8750_SECONDARY_DUMP_BLOB) == QCCDI8750_BLOB_SIZE, "Blob must be 512 bytes");
_Static_assert(offsetof(QCCDI8750_SECONDARY_DUMP_BLOB, RingTail) == 0x100U, "RingTail offset must be 0x100");
_Static_assert(IOCTL_QCCDI8750_GET_DIAG == 0x00226280U, "GET_DIAG IOCTL mismatch");
_Static_assert(IOCTL_QCCDI8750_INJECT_CRASH == 0x0022A284U, "INJECT_CRASH IOCTL mismatch");
_Static_assert(IOCTL_QCCDI_DMF_DATA_SOURCE_CREATE == 0x0022A000U, "DMF CREATE mismatch");
_Static_assert(IOCTL_QCCDI_DMF_DATA_SOURCE_DESTROY == 0x0022A004U, "DMF DESTROY mismatch");
_Static_assert(IOCTL_QCCDI_DMF_DATA_SOURCE_WRITE == 0x0022A008U, "DMF WRITE mismatch");
_Static_assert(IOCTL_QCCDI_DMF_DATA_SOURCE_READ == 0x00226010U, "DMF READ mismatch");
_Static_assert(IOCTL_QCCDI_DMF_DATA_SOURCE_CAPTURE == 0x00226014U, "DMF CAPTURE mismatch");
_Static_assert(IOCTL_QCCDI_DMF_DATA_SOURCE_CAPTURE_SECONDARY == 0x00226018U, "DMF CAPTURE_SEC mismatch");
_Static_assert(IOCTL_QCCDI_DMF_BRANCHTRACK_QUERY == 0x0022CB00U, "DMF BRANCHTRACK mismatch");

static void test_defaults_and_fail_closed_policy(void)
{
    QCCDI_CORE_STATE core;
    QcCdiCoreInit(&core);

    assert(core.EnableHwDloadCookie == 0U);
    assert(core.EnableImemReadOnly == 0U);
    assert(core.EnableInjectCrash == 0U);
    assert(core.EnableBugCheckCallback == 1U);
    assert(core.AcpiResourceStatus == QCCDI_ACPI_RES_NONE);
    assert(core.ImemSnapshotValid == 0U);

    /* Even if registry requests EnableHwDloadCookie=1, SM8750P EL1 forces it to 0 */
    QcCdiCoreConfigureParams(&core, 1U, 1U, 1U, 0U);
    assert(core.EnableHwDloadCookie == 0U);
    assert(core.EnableImemReadOnly == 1U);
    assert(core.EnableInjectCrash == 1U);
    assert(core.EnableBugCheckCallback == 0U);

    printf("[PASS] test_defaults_and_fail_closed_policy\n");
}

static void test_pa_xpu_denylist_and_imem_whitelist(void)
{
    /* Known TZ/XPU/Gunyah-excluded PAs MUST be rejected */
    assert(QcCdiIsPaXpuForbidden(0x01FD9000ULL, 4U) == TRUE);       /* SM8750P TCSR_BOOT_MISC_DETECT */
    assert(QcCdiIsPaXpuForbidden(0x0193D000ULL, 4U) == TRUE);       /* Legacy SDM845 TCSR dload */
    assert(QcCdiIsPaXpuForbidden(0x01940000ULL, 0x100U) == TRUE);   /* Legacy TCSR window */
    assert(QcCdiIsPaXpuForbidden(0x16410000ULL, 0x18U) == TRUE);    /* Gunyah-disabled HW WDT */
    assert(QcCdiIsPaXpuForbidden(0x0C330000ULL, 0x1000U) == TRUE);  /* AOP CDSP MSGRAM XPU */
    assert(QcCdiIsPaXpuForbidden(0x17850000ULL, 0x100U) == TRUE);   /* cpuss-sleep-stats XPU */
    assert(QcCdiIsPaXpuForbidden(0x14680720ULL, 0x1000U) == TRUE);  /* TZ_LOG inside OCIMEM */
    assert(QcCdiIsPaXpuForbidden(0x14680000ULL, 0x1000U) == TRUE);  /* Full IMEM overlaps TZ_LOG @ +0x720! */
    assert(QcCdiIsPaXpuForbidden(0x80000000ULL, 0x1000U) == TRUE);  /* Gunyah NOMAP */
    assert(QcCdiIsPaXpuForbidden(0x8BA00000ULL, 0x1000U) == TRUE);  /* PIL_MPSS XPU */
    assert(QcCdiIsPaXpuForbidden(0xD8000000ULL, 0x1000U) == TRUE);  /* TZ_Merged */
    assert(QcCdiIsPaXpuForbidden(UINT64_MAX - 8ULL, 16U) == TRUE);  /* Wrap-around overflow */
    assert(QcCdiIsPaXpuForbidden(0x14680000ULL, 0U) == TRUE);       /* Zero-size fail-closed */

    /* EL1-safe IMEM read-only whitelist */
    assert(QcCdiIsPaEl1SafeImemReadOnly(0x14680000ULL, 0x700U) == TRUE);   /* Strictly below TZ_LOG */
    assert(QcCdiIsPaEl1SafeImemReadOnly(0x14680000ULL, 0x1000U) == FALSE); /* Spills into TZ_LOG */
    assert(QcCdiIsPaEl1SafeImemReadOnly(0x146AA000ULL, 0x1000U) == TRUE);  /* IMEM_Cookie_Base AddDev */
    assert(QcCdiIsPaEl1SafeImemReadOnly(0x146AA001ULL, 0x100U) == FALSE);  /* Unaligned PA */
    assert(QcCdiIsPaEl1SafeImemReadOnly(0x01FD9000ULL, 0x100U) == FALSE);  /* TCSR */
    assert(QcCdiIsPaEl1SafeImemReadOnly(0x146AA000ULL, 0x20000U) == FALSE);/* Exceeds window */

    /* ACPI _CRS evaluation gating */
    QCCDI_CORE_STATE core;
    QcCdiCoreInit(&core);
    /* Policy default EnableImemReadOnly=0 skips even valid PA */
    assert(QcCdiCoreEvaluateAcpiMemResource(&core, 0x14680000ULL, 0x700U) == FALSE);
    assert((core.AcpiResourceStatus & QCCDI_ACPI_RES_RO_SKIPPED_BY_POLICY) != 0U);
    assert(core.ImemMappedPa == 0ULL);

    /* Unsafe PA is rejected even with EnableImemReadOnly=1 */
    QcCdiCoreInit(&core);
    QcCdiCoreConfigureParams(&core, 0U, 1U, 0U, 1U);
    assert(QcCdiCoreEvaluateAcpiMemResource(&core, 0x01FD9000ULL, 0x1000U) == FALSE);
    assert((core.AcpiResourceStatus & QCCDI_ACPI_RES_UNSAFE_PA_REJECTED) != 0U);

    /* Safe PA with EnableImemReadOnly=1 succeeds */
    assert(QcCdiCoreEvaluateAcpiMemResource(&core, 0x14680000ULL, 0x700U) == TRUE);
    assert((core.AcpiResourceStatus & QCCDI_ACPI_RES_IMEM_RO_VERIFIED) != 0U);
    assert(core.ImemMappedPa == 0x14680000ULL);
    assert(core.ImemMappedSize == 0x700U);

    printf("[PASS] test_pa_xpu_denylist_and_imem_whitelist\n");
}

static void test_diag_ioctl_and_bounds(void)
{
    QCCDI_CORE_STATE core;
    QCCDI8750_SECONDARY_DUMP_BLOB blob;
    QCCDI_IOCTL_DISPATCH_RESULT res;
    QCCDI8750_DIAG_INFO diag;
    UCHAR tinyBuf[16];

    QcCdiCoreInit(&core);
    memset(&blob, 0, sizeof(blob));
    core.BootTimestamp100ns          = 0x01DB543210ABCDEFULL;
    core.DeviceInterfaceMask         = QCCDI_DEVIF_LEGACY_6EA2C81E | QCCDI_DEVIF_INF_9B8EC8B5 | QCCDI_DEVIF_SYMLINK_QCCDI8750;
    core.BugCheckSecondaryRegistered = 1U;
    core.BugCheckTriageRegistered    = 1U;
    QcCdiCoreSetImemSnapshot(&core, 0x00000000B8000000ULL, 0x00000010U, 0x77665501U, 0x12345678U);

    /* Too-small output buffer fails closed */
    QcCdiCoreDispatchIoctl(&core, &blob, IOCTL_QCCDI8750_GET_DIAG, NULL, 0U, tinyBuf, sizeof(tinyBuf), &res);
    assert(res.Status == STATUS_BUFFER_TOO_SMALL);
    assert(res.BytesWritten == 0U);
    assert(res.ShouldTriggerBugCheck == FALSE);

    /* Valid GET_DIAG readback */
    memset(&diag, 0xAA, sizeof(diag));
    QcCdiCoreDispatchIoctl(&core, &blob, IOCTL_QCCDI8750_GET_DIAG, NULL, 0U, &diag, sizeof(diag), &res);
    assert(res.Status == STATUS_SUCCESS);
    assert(res.BytesWritten == sizeof(diag));
    assert(diag.Version == QCCDI8750_DIAG_VERSION);
    assert(diag.StructSize == sizeof(diag));
    assert(diag.DriverVersionMajor == 700U);
    assert(diag.DriverVersionMinor == 1U);
    assert(diag.EnableHwDloadCookie == 0U);
    assert(diag.EnableInjectCrash == 0U);
    assert(diag.BugCheckSecondaryRegistered == 1U);
    assert(diag.BugCheckTriageRegistered == 1U);
    assert(diag.ImemSnapshotValid == 1U);
    assert(diag.ImemMemDumpTable == 0x00000000B8000000ULL);
    assert(diag.ImemDloadType == 0x10U);
    assert(diag.ImemRestartReason == 0x77665501U);
    assert(diag.ImemBootStats0 == 0x12345678U);
    assert(diag.BootTimestamp100ns == 0x01DB543210ABCDEFULL);
    assert(diag.SecondaryDumpHeaderMagic == QCCDI8750_BLOB_MAGIC);
    assert(diag.SecondaryDumpSize == QCCDI8750_BLOB_SIZE);
    assert(diag.IoctlDiagCount == 1U);

    printf("[PASS] test_diag_ioctl_and_bounds\n");
}

static void test_fail_closed_crash_injection_guard(void)
{
    QCCDI_CORE_STATE core;
    QCCDI8750_SECONDARY_DUMP_BLOB blob;
    QCCDI_IOCTL_DISPATCH_RESULT res;
    QCCDI8750_INJECT_REQUEST req;
    QCCDI8750_INJECT_RESPONSE resp;

    QcCdiCoreInit(&core);
    memset(&blob, 0, sizeof(blob));

    /* 1. Default policy (EnableInjectCrash=0) MUST block real crash trigger */
    memset(&req, 0, sizeof(req));
    req.Magic        = QCCDI8750_INJECT_MAGIC;
    req.Flags        = 0U;
    req.BugCheckCode = QCCDI8750_MANUAL_BUGCHECK_CODE;
    req.Parameter1   = 0x1111ULL;

    memset(&resp, 0, sizeof(resp));
    QcCdiCoreDispatchIoctl(&core, &blob, IOCTL_QCCDI8750_INJECT_CRASH, &req, sizeof(req), &resp, sizeof(resp), &res);
    assert(res.Status == STATUS_ACCESS_DENIED);
    assert(res.ShouldTriggerBugCheck == FALSE);
    assert(res.BytesWritten == sizeof(resp));
    assert(resp.Blocked == 1U);
    assert(resp.ReasonCode == QCCDI_INJECT_REASON_POLICY_DISABLED);
    assert(core.IoctlInjectBlockedCount == 1U);
    assert(core.IoctlInjectAllowedCount == 0U);

    /* 2. Dry-run flag returns STATUS_SUCCESS no-op ack without bugcheck */
    req.Flags = QCCDI_INJECT_FLAG_DRY_RUN;
    QcCdiCoreDispatchIoctl(&core, &blob, IOCTL_QCCDI8750_INJECT_CRASH, &req, sizeof(req), &resp, sizeof(resp), &res);
    assert(res.Status == STATUS_SUCCESS);
    assert(res.ShouldTriggerBugCheck == FALSE);
    assert(resp.Blocked == 1U);
    assert(resp.DryRun == 1U);
    assert(resp.ReasonCode == QCCDI_INJECT_REASON_DRY_RUN);

    /* 3. Bad magic rejected even when opted in */
    QcCdiCoreConfigureParams(&core, 0U, 0U, 1U, 1U);
    req.Flags = 0U;
    req.Magic = 0xDEADBEEFU;
    QcCdiCoreDispatchIoctl(&core, &blob, IOCTL_QCCDI8750_INJECT_CRASH, &req, sizeof(req), &resp, sizeof(resp), &res);
    assert(res.Status == STATUS_INVALID_PARAMETER);
    assert(res.ShouldTriggerBugCheck == FALSE);

    /* 4. Non-0xE2 bugcheck code rejected even when opted in */
    req.Magic        = QCCDI8750_INJECT_MAGIC;
    req.BugCheckCode = 0x00000124U;
    QcCdiCoreDispatchIoctl(&core, &blob, IOCTL_QCCDI8750_INJECT_CRASH, &req, sizeof(req), &resp, sizeof(resp), &res);
    assert(res.Status == STATUS_INVALID_PARAMETER);
    assert(res.ShouldTriggerBugCheck == FALSE);
    assert(resp.Blocked == 1U);
    assert(resp.ReasonCode == QCCDI_INJECT_REASON_INVALID_CODE);

    /* 5. Truncated input rejected */
    QcCdiCoreDispatchIoctl(&core, &blob, IOCTL_QCCDI8750_INJECT_CRASH, &req, 8U, &resp, sizeof(resp), &res);
    assert(res.Status == STATUS_BUFFER_TOO_SMALL);
    assert(res.ShouldTriggerBugCheck == FALSE);

    /* 6. Armed ONLY when EnableInjectCrash=1 + valid magic + non-dry-run + 0xE2 */
    req.BugCheckCode = QCCDI8750_MANUAL_BUGCHECK_CODE;
    req.Parameter1   = 0xCAFEBABEULL;
    req.Parameter2   = 0x8750ULL;
    QcCdiCoreDispatchIoctl(&core, &blob, IOCTL_QCCDI8750_INJECT_CRASH, &req, sizeof(req), &resp, sizeof(resp), &res);
    assert(res.Status == STATUS_SUCCESS);
    assert(res.ShouldTriggerBugCheck == TRUE);
    assert(res.BugCheckCode == QCCDI8750_MANUAL_BUGCHECK_CODE);
    assert(res.BugCheckParam1 == 0xCAFEBABEULL);
    assert(res.BugCheckParam2 == 0x8750ULL);
    assert(resp.Blocked == 0U);
    assert(resp.ReasonCode == QCCDI_INJECT_REASON_ARMED);
    assert(core.IoctlInjectAllowedCount == 1U);

    printf("[PASS] test_fail_closed_crash_injection_guard\n");
}

static void test_dmf_crashdump_parity_ioctls(void)
{
    QCCDI_CORE_STATE core;
    QCCDI8750_SECONDARY_DUMP_BLOB blob;
    QCCDI_IOCTL_DISPATCH_RESULT res;
    UCHAR createReq[0x18];
    UCHAR bigWrite[300];
    UCHAR readOut[300];
    UCHAR capOut[0x18];
    QCCDI8750_SECONDARY_DUMP_BLOB secOut;
    size_t i;

    QcCdiCoreInit(&core);
    memset(&blob, 0, sizeof(blob));
    memset(createReq, 0x5A, sizeof(createReq));

    /* CREATE: bounds check & success */
    QcCdiCoreDispatchIoctl(&core, &blob, IOCTL_QCCDI_DMF_DATA_SOURCE_CREATE, createReq, 8U, NULL, 0U, &res);
    assert(res.Status == STATUS_BUFFER_TOO_SMALL);

    QcCdiCoreDispatchIoctl(&core, &blob, IOCTL_QCCDI_DMF_DATA_SOURCE_CREATE, createReq, sizeof(createReq), NULL, 0U, &res);
    assert(res.Status == STATUS_SUCCESS);
    assert(core.DataSourceCount == 1U);

    /* WRITE: >256 B keeps last 256 bytes safely with zero overflow */
    for (i = 0U; i < sizeof(bigWrite); i++) {
        bigWrite[i] = (UCHAR)(i & 0xFFU);
    }
    QcCdiCoreDispatchIoctl(&core, &blob, IOCTL_QCCDI_DMF_DATA_SOURCE_WRITE, bigWrite, sizeof(bigWrite), NULL, 0U, &res);
    assert(res.Status == STATUS_SUCCESS);
    assert(core.RingUsedBytes == QCCDI8750_RING_CAPACITY);

    /* READ: returns stored 256-byte tail */
    memset(readOut, 0, sizeof(readOut));
    QcCdiCoreDispatchIoctl(&core, &blob, IOCTL_QCCDI_DMF_DATA_SOURCE_READ, NULL, 0U, readOut, sizeof(readOut), &res);
    assert(res.Status == STATUS_SUCCESS);
    assert(res.BytesWritten == QCCDI8750_RING_CAPACITY);
    assert(memcmp(readOut, bigWrite + (sizeof(bigWrite) - QCCDI8750_RING_CAPACITY), QCCDI8750_RING_CAPACITY) == 0);

    /* CAPTURE: bounds check + safe zeroed ack */
    QcCdiCoreDispatchIoctl(&core, &blob, IOCTL_QCCDI_DMF_DATA_SOURCE_CAPTURE, createReq, 8U, capOut, sizeof(capOut), &res);
    assert(res.Status == STATUS_BUFFER_TOO_SMALL);
    memset(capOut, 0xFF, sizeof(capOut));
    QcCdiCoreDispatchIoctl(&core, &blob, IOCTL_QCCDI_DMF_DATA_SOURCE_CAPTURE, createReq, sizeof(createReq), capOut, sizeof(capOut), &res);
    assert(res.Status == STATUS_SUCCESS);
    assert(res.BytesWritten == QCCDI_DMF_CAPTURE_MIN_BYTES);
    assert(capOut[0] == 0U && capOut[0x17] == 0U);

    /* CAPTURE_SECONDARY: returns formatted 512-byte blob with RingTail */
    memset(&secOut, 0, sizeof(secOut));
    QcCdiCoreDispatchIoctl(&core, &blob, IOCTL_QCCDI_DMF_DATA_SOURCE_CAPTURE_SECONDARY, NULL, 0U, &secOut, sizeof(secOut), &res);
    assert(res.Status == STATUS_SUCCESS);
    assert(res.BytesWritten == sizeof(secOut));
    assert(secOut.Magic == QCCDI8750_BLOB_MAGIC);
    assert(secOut.RingUsedBytes == QCCDI8750_RING_CAPACITY);
    assert(memcmp(secOut.RingTail, readOut, QCCDI8750_RING_CAPACITY) == 0);

    /* BRANCHTRACK_QUERY: safe ack */
    QcCdiCoreDispatchIoctl(&core, &blob, IOCTL_QCCDI_DMF_BRANCHTRACK_QUERY, NULL, 0U, capOut, sizeof(capOut), &res);
    assert(res.Status == STATUS_SUCCESS);

    /* DESTROY: clears ring when last data source closes */
    QcCdiCoreDispatchIoctl(&core, &blob, IOCTL_QCCDI_DMF_DATA_SOURCE_DESTROY, NULL, 0U, NULL, 0U, &res);
    assert(res.Status == STATUS_SUCCESS);
    assert(core.DataSourceCount == 0U);
    assert(core.RingUsedBytes == 0U);

    /* Unknown IOCTL fails cleanly */
    QcCdiCoreDispatchIoctl(&core, &blob, 0x0022FFFFU, NULL, 0U, NULL, 0U, &res);
    assert(res.Status == STATUS_INVALID_DEVICE_REQUEST);
    assert(core.IoctlUnknownCount == 1U);

    printf("[PASS] test_dmf_crashdump_parity_ioctls\n");
}

static void test_bugcheck_secondary_and_triage_callbacks(void)
{
    QCCDI_CORE_STATE core;
    QCCDI8750_SECONDARY_DUMP_BLOB blob;
    QCCDI_SECONDARY_CB_ARGS cbArgs;
    UCHAR scratch[1024];
    UINT32 expectedCsum;

    QcCdiCoreInit(&core);
    core.BootTimestamp100ns = 0x1122334455667788ULL;
    memset(&blob, 0, sizeof(blob));
    QcCdiCoreFormatSecondaryDumpBlob(&core, &blob);

    assert(blob.Magic == QCCDI8750_BLOB_MAGIC);
    assert(blob.BlobSize == QCCDI8750_BLOB_SIZE);
    assert(strcmp(blob.PlatformTag, "NP05J-SM8750P-EL1") == 0);
    expectedCsum = QcCdiFnv1a32(((const UCHAR *)&blob) + 0x10U, sizeof(blob) - 0x10U);
    assert(blob.Checksum == expectedCsum);

    /* Triage callback: inactive flag ignored */
    assert(QcCdiCoreHandleTriageBugCheck(&blob, FALSE, 0x9FU, 1U, 2U, 3U, 4U) == FALSE);
    assert(blob.TriageInvocations == 0U);

    /* Triage callback: active flag records BugCheckCode + Params and updates checksum */
    assert(QcCdiCoreHandleTriageBugCheck(&blob, TRUE, 0x124U, 0x11ULL, 0x22ULL, 0x33ULL, 0x44ULL) == TRUE);
    assert(blob.TriageInvocations == 1U);
    assert(blob.LastBugCheckCode == 0x124U);
    assert(blob.LastBugCheckParams[0] == 0x11ULL);
    assert(blob.LastBugCheckParams[3] == 0x44ULL);
    assert(blob.Checksum == QcCdiFnv1a32(((const UCHAR *)&blob) + 0x10U, sizeof(blob) - 0x10U));

    /* Secondary dump callback: MaximumAllowed too small -> safely declines */
    memset(&cbArgs, 0, sizeof(cbArgs));
    cbArgs.MaximumAllowed = 128U;
    assert(QcCdiCoreHandleSecondaryBugCheck(&blob, &cbArgs) == FALSE);
    assert(cbArgs.OutBufferLength == 0U);

    /* Secondary dump callback Pass 1 (sizing: OutBuffer == NULL) */
    memset(&cbArgs, 0, sizeof(cbArgs));
    cbArgs.InBuffer       = scratch;
    cbArgs.InBufferLength = sizeof(scratch);
    cbArgs.MaximumAllowed = 4096U;
    cbArgs.OutBuffer      = NULL;
    assert(QcCdiCoreHandleSecondaryBugCheck(&blob, &cbArgs) == TRUE);
    assert(cbArgs.OutBufferLength == sizeof(blob));
    assert(cbArgs.OutBuffer == NULL);
    assert(memcmp(&cbArgs.Guid, &GUID_QCCDI8750_SECONDARY_DUMP, sizeof(GUID)) == 0);
    assert(blob.SecondaryInvocations == 0U);

    /* Secondary dump callback Pass 2 (write: OutBuffer == InBuffer) */
    memset(scratch, 0, sizeof(scratch));
    cbArgs.OutBuffer = cbArgs.InBuffer;
    assert(QcCdiCoreHandleSecondaryBugCheck(&blob, &cbArgs) == TRUE);
    assert(cbArgs.OutBuffer == scratch);
    assert(cbArgs.OutBufferLength == sizeof(blob));
    assert(blob.SecondaryInvocations == 1U);
    assert(memcmp(scratch, &blob, sizeof(blob)) == 0);

    /* Secondary dump callback Pass 2 with small InBuffer falls back to resident blob pointer */
    cbArgs.InBuffer       = scratch;
    cbArgs.InBufferLength = 64U;
    cbArgs.OutBuffer      = scratch;
    assert(QcCdiCoreHandleSecondaryBugCheck(&blob, &cbArgs) == TRUE);
    assert(cbArgs.OutBuffer == (PVOID)&blob);
    assert(cbArgs.OutBufferLength == sizeof(blob));
    assert(blob.SecondaryInvocations == 2U);

    printf("[PASS] test_bugcheck_secondary_and_triage_callbacks\n");
}

int main(void)
{
    test_defaults_and_fail_closed_policy();
    test_pa_xpu_denylist_and_imem_whitelist();
    test_diag_ioctl_and_bounds();
    test_fail_closed_crash_injection_guard();
    test_dmf_crashdump_parity_ioctls();
    test_bugcheck_secondary_and_triage_callbacks();
    printf("ALL qccdi8750 HOST UNIT TESTS PASSED (6/6)\n");
    return 0;
}
