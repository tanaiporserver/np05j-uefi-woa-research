#include <Uefi.h>
#include <stdarg.h>
#include "emu_config.h"

extern UINT64 smc64_call(UINT64 regs[8]);
extern VOID   arm_icache_sync_all(VOID);

/* Freestanding memcpy / memset so GCC intrinsic calls always resolve */
VOID *memcpy(VOID *dst, const VOID *src, UINTN n) {
    UINT8 *d = (UINT8 *)dst;
    const UINT8 *s = (const UINT8 *)src;
    for (UINTN i = 0; i < n; i++) {
        d[i] = s[i];
    }
    return dst;
}

VOID *memset(VOID *dst, INT32 c, UINTN n) {
    UINT8 *d = (UINT8 *)dst;
    for (UINTN i = 0; i < n; i++) {
        d[i] = (UINT8)c;
    }
    return dst;
}

STATIC VOID clean_dcache(UINT64 addr, UINT64 len) {
    for (UINT64 off = 0; off < len; off += 64ULL) {
        UINT64 a = (addr + off) & ~63ULL;
        __asm__ volatile("dc cvac, %0" :: "r"(a) : "memory");
    }
    __asm__ volatile("dsb sy; isb" ::: "memory");
}

STATIC BOOLEAN guids_equal(const EFI_GUID *a, const EFI_GUID *b) {
    const UINT64 *pa = (const UINT64 *)a;
    const UINT64 *pb = (const UINT64 *)b;
    return (pa[0] == pb[0] && pa[1] == pb[1]) ? TRUE : FALSE;
}

STATIC BOOLEAN utf16_eq_ascii(const CHAR16 *u16, const char *asc) {
    UINTN i = 0;
    while (asc[i] != '\0') {
        if ((UINT16)u16[i] != (UINT16)(UINT8)asc[i]) return FALSE;
        i++;
    }
    return (u16[i] == 0) ? TRUE : FALSE;
}

/* ---------- Physical Bump Allocator inside DXE_Heap ---------- */
STATIC UINT64 mNextPageAddr = EMU_DXE_PAGE_POOL_BASE;

STATIC EFI_STATUS EFIAPI host_allocate_pages(
    IN     EFI_ALLOCATE_TYPE     Type,
    IN     EFI_MEMORY_TYPE       MemoryType,
    IN     UINTN                 Pages,
    IN OUT EFI_PHYSICAL_ADDRESS *Memory)
{
    (VOID)Type;
    (VOID)MemoryType;
    if (Memory == NULL || Pages == 0) return EFI_INVALID_PARAMETER;
    UINT64 addr = (mNextPageAddr + 0xFFFULL) & ~0xFFFULL;
    UINT64 sz   = (UINT64)Pages * 4096ULL;
    mNextPageAddr = addr + sz;
    memset((VOID *)(UINTN)addr, 0, (UINTN)sz);
    *Memory = addr;
    return EFI_SUCCESS;
}

STATIC EFI_STATUS EFIAPI host_free_pages(IN EFI_PHYSICAL_ADDRESS Memory, IN UINTN Pages) {
    (VOID)Memory;
    (VOID)Pages;
    return EFI_SUCCESS;
}

STATIC EFI_STATUS EFIAPI host_allocate_pool(IN EFI_MEMORY_TYPE PoolType, IN UINTN Size, OUT VOID **Buffer) {
    (VOID)PoolType;
    if (Buffer == NULL) return EFI_INVALID_PARAMETER;
    UINT64 addr = (mNextPageAddr + 15ULL) & ~15ULL;
    mNextPageAddr = addr + ((Size + 15ULL) & ~15ULL);
    memset((VOID *)(UINTN)addr, 0, Size);
    *Buffer = (VOID *)(UINTN)addr;
    return EFI_SUCCESS;
}

STATIC EFI_STATUS EFIAPI host_free_pool(IN VOID *Buffer) {
    (VOID)Buffer;
    return EFI_SUCCESS;
}

#include "handoff_host.h"

static const EFI_GUID end_guid = {0x02ce967a,0xdd7e,0x4ffc,{0x9e,0xe7,0x81,0x0c,0xf0,0x47,8,0x80}};
static const EFI_GUID before_guid = {0x8be0e274,0x3970,0x4b44,{0x80,0xc5,0x1a,0xb9,0x50,0x2f,0x3b,0xfc}};
static EFI_EVENT_NOTIFY end_fn, before_fn, acpi_fn;
static EFI_EVENT acpi_event = (EFI_EVENT)(UINTN)0x1400;
static EFI_EVENT end_event = (EFI_EVENT)(UINTN)0x1401;
static EFI_EVENT before_event = (EFI_EVENT)(UINTN)0x1402;

STATIC const EFI_GUID mReadyToBootGuid = {
    0x7CE15741, 0x0586, 0x455E, { 0x87, 0x37, 0xF3, 0x99, 0x56, 0xBD, 0xB8, 0xEC }
};
/* EDK2 standard gEfiEventReadyToBootGuid (7CE15741 vs 7CE88FB3 - double-checked cleanly!) */
STATIC const EFI_GUID mEdk2ReadyToBootGuid = {
    0x7CE88FB3, 0x4BD7, 0x4679, { 0x87, 0xA8, 0xA8, 0xD8, 0xDE, 0xE5, 0x0D, 0x2B }
};
STATIC const EFI_GUID mExitBootServicesGuid = {
    0x27ABF055, 0xB1B8, 0x4C26, { 0x80, 0x48, 0x74, 0x8F, 0x37, 0xBA, 0xA2, 0xDF }
};
STATIC const EFI_GUID mQcomScmGuid = {
    0x77ED108D, 0x8524, 0x4B8B, { 0x9D, 0x2E, 0x34, 0x98, 0x7A, 0xEC, 0xB9, 0xC1 }
};
STATIC const EFI_GUID mQcomPilGuid = {
    0x1F4F1DA3, 0x4D8D, 0x4894, { 0xBA, 0x2A, 0x13, 0xD3, 0x20, 0x7F, 0x97, 0x39 }
};
STATIC const EFI_GUID mUsbcNpaGuid = {
    0x79D6C870, 0x725E, 0x489E, { 0xA0, 0xA1, 0x27, 0xE7, 0xA5, 0xD0, 0xCB, 0x35 }
};
STATIC const EFI_GUID mCdspDiagGuid = {
    0x4E503035, 0x4A43, 0x4453, { 0x50, 0x44, 0x49, 0x41, 0x47, 0x30, 0x31, 0x00 }
};
STATIC const EFI_GUID mGunyahRmGuid = {
    0x4E503035, 0x4A47, 0x554E, { 0x59, 0x41, 0x48, 0x52, 0x4D, 0x44, 0x58, 0x45 }
};

typedef struct {
    EFI_GUID  Guid;
    VOID     *Interface;
} DYN_PROTO_ENTRY;

#define MAX_DYN_PROTOS 16U
STATIC DYN_PROTO_ENTRY mDynProtos[MAX_DYN_PROTOS];
STATIC UINTN mDynProtoCount = 0U;

#define MAX_EBS_CALLBACKS 8U
STATIC EFI_EVENT_NOTIFY mReadyToBootFn = NULL;
STATIC VOID *mReadyToBootCtx = NULL;
STATIC EFI_EVENT mReadyToBootEv = (EFI_EVENT)(UINTN)0x1001ULL;
STATIC EFI_EVENT_NOTIFY mEbsFns[MAX_EBS_CALLBACKS];
STATIC VOID *mEbsCtxs[MAX_EBS_CALLBACKS];
STATIC EFI_EVENT mEbsEvs[MAX_EBS_CALLBACKS];
STATIC UINTN mEbsCount = 0U;
STATIC UINTN mEventSeq = 0x2000ULL;
STATIC UINT32 mWdtDisarmCnt = 0U;

STATIC EFI_STATUS EFIAPI host_create_event(
    IN  UINT32           Type,
    IN  EFI_TPL          NotifyTpl,
    IN  EFI_EVENT_NOTIFY NotifyFunction,
    IN  VOID            *NotifyContext,
    OUT EFI_EVENT       *Event)
{
    (VOID)Type; (VOID)NotifyTpl; (VOID)NotifyFunction; (VOID)NotifyContext;
    if (Event != NULL) *Event = (EFI_EVENT)(UINTN)(++mEventSeq);
    return EFI_SUCCESS;
}

STATIC EFI_STATUS EFIAPI host_create_event_ex(
    IN  UINT32           Type,
    IN  EFI_TPL          NotifyTpl,
    IN  EFI_EVENT_NOTIFY NotifyFunction,
    IN  CONST VOID      *NotifyContext,
    IN  CONST EFI_GUID  *EventGroup,
    OUT EFI_EVENT       *Event)
{
    (VOID)Type; (VOID)NotifyTpl;
    if (EventGroup != NULL &&
        (guids_equal(EventGroup, &mEdk2ReadyToBootGuid) || guids_equal(EventGroup, &mReadyToBootGuid))) {
        if (mReadyToBootFn != NULL) {
            acpi_fn = NotifyFunction;
            *Event = acpi_event;
            return EFI_SUCCESS;
        }
        mReadyToBootFn = NotifyFunction;
        mReadyToBootCtx = (VOID *)NotifyContext;
        if (Event != NULL) *Event = mReadyToBootEv;
        return EFI_SUCCESS;
    }
    if (EventGroup && guids_equal(EventGroup, &end_guid)) {
        end_fn = NotifyFunction;
        *Event = end_event;
        return EFI_SUCCESS;
    }
    if (EventGroup && guids_equal(EventGroup, &before_guid)) {
        before_fn = NotifyFunction;
        *Event = before_event;
        return EFI_SUCCESS;
    }
    if (EventGroup != NULL && guids_equal(EventGroup, &mExitBootServicesGuid)) {
        EFI_EVENT ev = (EFI_EVENT)(UINTN)(++mEventSeq);
        if (mEbsCount < MAX_EBS_CALLBACKS && NotifyFunction != NULL) {
            mEbsFns[mEbsCount]  = NotifyFunction;
            mEbsCtxs[mEbsCount] = (VOID *)NotifyContext;
            mEbsEvs[mEbsCount]  = ev;
            mEbsCount++;
        }
        if (Event != NULL) *Event = ev;
        return EFI_SUCCESS;
    }
    if (Event != NULL) *Event = (EFI_EVENT)(UINTN)(++mEventSeq);
    return EFI_SUCCESS;
}

STATIC EFI_STATUS EFIAPI host_set_timer(IN EFI_EVENT Event, IN EFI_TIMER_DELAY Type, IN UINT64 TriggerTime) {
    (VOID)Event; (VOID)Type; (VOID)TriggerTime;
    return EFI_SUCCESS;
}

STATIC EFI_STATUS EFIAPI host_close_event(IN EFI_EVENT Event) {
    (VOID)Event;
    return EFI_SUCCESS;
}

STATIC EFI_STATUS EFIAPI host_stall(IN UINTN Microseconds) {
    (VOID)Microseconds;
    return EFI_SUCCESS;
}

STATIC EFI_STATUS EFIAPI host_set_watchdog_timer(
    IN UINTN   Timeout,
    IN UINT64  WatchdogCode,
    IN UINTN   DataSize,
    IN CHAR16 *WatchdogData OPTIONAL)
{
    (VOID)WatchdogCode; (VOID)DataSize; (VOID)WatchdogData;
    if (Timeout == 0U) {
        mWdtDisarmCnt++;
    }
    return EFI_SUCCESS;
}

STATIC VOID EFIAPI host_copy_mem(IN VOID *Destination, IN VOID *Source, IN UINTN Length) {
    memcpy(Destination, Source, Length);
}

STATIC VOID EFIAPI host_set_mem(IN VOID *Buffer, IN UINTN Size, IN UINT8 Value) {
    memset(Buffer, (INT32)Value, Size);
}

STATIC EFI_STATUS EFIAPI host_locate_handle_buffer(
    IN     EFI_LOCATE_SEARCH_TYPE SearchType,
    IN     EFI_GUID              *Protocol,
    IN     VOID                  *SearchKey,
    IN OUT UINTN                 *NoHandles,
    OUT    EFI_HANDLE            **Buffer)
{
    (VOID)SearchType; (VOID)Protocol; (VOID)SearchKey;
    if (NoHandles != NULL) *NoHandles = 0U;
    if (Buffer != NULL) *Buffer = NULL;
    return EFI_NOT_FOUND;
}

STATIC EFI_STATUS EFIAPI host_install_multiple_proto(IN OUT EFI_HANDLE *Handle, ...) {
    if (Handle != NULL && *Handle == NULL) {
        *Handle = (EFI_HANDLE)(UINTN)(0x3001ULL + mDynProtoCount);
    }
    va_list ap;
    va_start(ap, Handle);
    for (;;) {
        const EFI_GUID *guid = va_arg(ap, const EFI_GUID *);
        if (guid == NULL) {
            break;
        }
        VOID *iface = va_arg(ap, VOID *);
        if (mDynProtoCount < MAX_DYN_PROTOS) {
            mDynProtos[mDynProtoCount].Guid = *guid;
            mDynProtos[mDynProtoCount].Interface = iface;
            mDynProtoCount++;
        }
    }
    va_end(ap);
    return EFI_SUCCESS;
}

/* ---------- Authentic Qualcomm UEFI Protocol Implementations ---------- */
/* 1. USBC_QCOM_SCM_PROTOCOL (matches ScmDxeCompat.efi RVA 0x21dc..0x22c8) */
typedef EFI_STATUS (EFIAPI *USBC_SCM_SIP_SYS_CALL)(
    IN  VOID   *This,
    IN  UINT32  SmcId,
    IN  UINT32  ParamId,
    IN  UINT64  Parameters[10],
    OUT UINT64  Results[4]);

typedef struct {
    UINT64                Revision;
    VOID                 *Slot1_6[6];
    USBC_SCM_SIP_SYS_CALL ScmSipSysCall;
} HOST_SCM_PROTOCOL;

STATIC UINT64 mScmIndirect[8] __attribute__((aligned(64)));

STATIC EFI_STATUS EFIAPI host_scm_sip_sys_call(
    IN  VOID   *This,
    IN  UINT32  SmcId,
    IN  UINT32  ParamId,
    IN  UINT64  Parameters[10],
    OUT UINT64  Results[4])
{
    (VOID)This;
    UINT32 nargs = ParamId & 0xFU;
    UINT64 regs[8] = { 0 };

    regs[0] = (UINT64)(0x40000000U | SmcId);
    regs[1] = (UINT64)ParamId;
    if (nargs >= 1U) regs[2] = Parameters[0];
    if (nargs >= 2U) regs[3] = Parameters[1];
    if (nargs >= 3U) regs[4] = Parameters[2];
    if (nargs >= 4U) {
        for (UINT32 i = 0; i < (nargs - 3U) && i < 7U; i++) {
            mScmIndirect[i] = Parameters[3U + i];
        }
        clean_dcache((UINT64)(UINTN)mScmIndirect, sizeof(mScmIndirect));
        regs[5] = (UINT64)(UINTN)mScmIndirect;
    }

    (void)smc64_call(regs);

    if (Results != NULL) {
        if (regs[0] == 0ULL) {
            Results[0] = 1ULL;
            Results[1] = regs[1];
            Results[2] = regs[2];
            Results[3] = regs[3];
        } else {
            Results[0] = regs[0];
            Results[1] = regs[1];
            Results[2] = 0ULL;
            Results[3] = 0ULL;
        }
    }
    return (regs[0] == 0ULL) ? EFI_SUCCESS : EFI_DEVICE_ERROR;
}

STATIC HOST_SCM_PROTOCOL mHostScmProto = {
    0x00010002ULL,
    { NULL, NULL, NULL, NULL, NULL, NULL },
    host_scm_sip_sys_call
};

/* 2. QCOM_PIL_PROTOCOL (forwards 0x42000201 / 0x42000202 / 0x42000205 to Gunyah EL2) */
typedef EFI_STATUS (EFIAPI *HOST_PIL_PROCESS_EXT)(IN VOID *Cfg);

typedef struct {
    UINT64                Revision;
    VOID                 *ProcessPilImage;
    HOST_PIL_PROCESS_EXT  ProcessPilImageExt;
} HOST_PIL_PROTOCOL;

STATIC EFI_STATUS EFIAPI host_pil_process_ext(IN VOID *CfgVoid) {
    const UINT8 *cfg = (const UINT8 *)CfgVoid;
    UINT32 subsys = *(const UINT32 *)(cfg + 0xEC);
    UINT64 rstart = *(const UINT64 *)(cfg + 0xF0);
    UINT64 rsize  = *(const UINT64 *)(cfg + 0xF8);

    UINT64 regs[8];

    /* 1. pil_init_image_api_ns (0x42000201) */
    memset(regs, 0, sizeof(regs));
    regs[0] = 0x42000201ULL;
    regs[1] = 0x82ULL;
    regs[2] = subsys;
    (void)smc64_call(regs);
    if (regs[0] != 0ULL) return EFI_DEVICE_ERROR;

    /* 2. pil_mem_area_api_ns (0x42000202) */
    memset(regs, 0, sizeof(regs));
    regs[0] = 0x42000202ULL;
    regs[1] = 3ULL;
    regs[2] = subsys;
    regs[3] = rstart;
    regs[4] = rsize;
    (void)smc64_call(regs);
    if (regs[0] != 0ULL) return EFI_DEVICE_ERROR;

    /* 3. pil_auth_reset_api_ns (0x42000205) */
    memset(regs, 0, sizeof(regs));
    regs[0] = 0x42000205ULL;
    regs[1] = 1ULL;
    regs[2] = subsys;
    (void)smc64_call(regs);
    if (regs[0] != 0ULL) return EFI_DEVICE_ERROR;

    return EFI_SUCCESS;
}

STATIC HOST_PIL_PROTOCOL mHostPilProto = {
    0x00010005ULL,
    NULL,
    host_pil_process_ext
};

/* 3. USBC_NPA_PROTOCOL */
typedef EFI_STATUS (EFIAPI *HOST_NPA_CREATE)(
    IN const CHAR8 *ResourceName, IN const CHAR8 *ClientName,
    IN UINT32 ClientType, IN UINT32 ClientValue, IN VOID *ClientRef, OUT VOID **Handle);
typedef EFI_STATUS (EFIAPI *HOST_NPA_REQ)(IN VOID *Handle, IN UINT32 State);

typedef struct {
    UINT64          Revision;
    VOID           *Slot1;
    HOST_NPA_CREATE CreateSyncClientEx;
    VOID           *Slot3_4[2];
    HOST_NPA_REQ    IssueRequiredRequest;
} HOST_NPA_PROTOCOL;

STATIC UINTN mNpaHandleSeq = 0x4000ULL;

STATIC EFI_STATUS EFIAPI host_npa_create(
    IN const CHAR8 *ResourceName, IN const CHAR8 *ClientName,
    IN UINT32 ClientType, IN UINT32 ClientValue, IN VOID *ClientRef, OUT VOID **Handle)
{
    (VOID)ResourceName; (VOID)ClientName; (VOID)ClientType; (VOID)ClientValue; (VOID)ClientRef;
    if (Handle == NULL) return EFI_INVALID_PARAMETER;
    if (fixture == TEST_NPA && mNpaHandleSeq == 0x4004) return EFI_OUT_OF_RESOURCES;
    *Handle = (VOID *)(UINTN)(++mNpaHandleSeq);
    return EFI_SUCCESS;
}

STATIC EFI_STATUS EFIAPI host_npa_req(IN VOID *Handle, IN UINT32 State) {
    (VOID)Handle; (VOID)State;
    return EFI_SUCCESS;
}

STATIC HOST_NPA_PROTOCOL mHostNpaProto = {
    0x00010000ULL,
    NULL,
    host_npa_create,
    { NULL, NULL },
    host_npa_req
};

STATIC EFI_STATUS EFIAPI host_locate_protocol(
    IN  EFI_GUID *Protocol,
    IN  VOID     *Registration,
    OUT VOID    **Interface)
{
    (VOID)Registration;
    if (Protocol == NULL || Interface == NULL) return EFI_INVALID_PARAMETER;
    for (UINTN i = 0; i < mDynProtoCount; i++) {
        if (guids_equal(Protocol, &mDynProtos[i].Guid)) {
            *Interface = mDynProtos[i].Interface;
            return EFI_SUCCESS;
        }
    }
    if (guids_equal(Protocol, &sdt_guid)) { *Interface = &sdt; return EFI_SUCCESS; }
    if (guids_equal(Protocol, &table_guid)) { *Interface = &tables; return EFI_SUCCESS; }
    if (guids_equal(Protocol, &link_guid)) { *Interface = &link; return EFI_SUCCESS; }
    if (guids_equal(Protocol, &mQcomScmGuid)) { *Interface = &mHostScmProto; return EFI_SUCCESS; }
    if (guids_equal(Protocol, &mQcomPilGuid)) { *Interface = &mHostPilProto; return EFI_SUCCESS; }
    if (guids_equal(Protocol, &mUsbcNpaGuid)) { *Interface = &mHostNpaProto; return EFI_SUCCESS; }
    *Interface = NULL;
    return EFI_NOT_FOUND;
}

STATIC EFI_STATUS EFIAPI host_get_variable(
    IN     CHAR16   *VariableName,
    IN     EFI_GUID *VendorGuid,
    OUT    UINT32   *Attributes,
    IN OUT UINTN    *DataSize,
    OUT    VOID     *Data)
{
    (VOID)VariableName; (VOID)VendorGuid; (VOID)Attributes; (VOID)DataSize; (VOID)Data;
    return EFI_NOT_FOUND;
}

STATIC EFI_STATUS EFIAPI host_set_variable(
    IN CHAR16   *VariableName,
    IN EFI_GUID *VendorGuid,
    IN UINT32    Attributes,
    IN UINTN     DataSize,
    IN VOID     *Data)
{
    (VOID)Attributes;
    if (VariableName != NULL && VendorGuid != NULL && Data != NULL) {
        if (utf16_eq_ascii(VariableName, "Np05jCdspDiag") || guids_equal(VendorGuid, &mCdspDiagGuid)) {
            UINTN cp = (DataSize < sizeof(struct np05j_cdsp_diag)) ? DataSize : sizeof(struct np05j_cdsp_diag);
            memcpy((VOID *)(UINTN)EMU_CDSP_DIAG_OUT_ADDR, Data, cp);
            clean_dcache(EMU_CDSP_DIAG_OUT_ADDR, sizeof(struct np05j_cdsp_diag));
        } else if (utf16_eq_ascii(VariableName, "Np05jHypTelemetry")) {
            UINTN cp = (DataSize < sizeof(struct hypm_telemetry)) ? DataSize : sizeof(struct hypm_telemetry);
            memcpy((VOID *)(UINTN)EMU_HYP_TEL_OUT_ADDR, Data, cp);
            clean_dcache(EMU_HYP_TEL_OUT_ADDR, sizeof(struct hypm_telemetry));
        }
    }
    return EFI_SUCCESS;
}

STATIC EFI_STATUS EFIAPI host_unimpl(VOID) {
    return EFI_UNSUPPORTED;
}

STATIC const EFI_GUID mDxeServicesTableGuid = {
    0x05AD34BA, 0x6F02, 0x4214, { 0x95, 0x2E, 0x4D, 0xA0, 0x39, 0x8E, 0x2B, 0xB9 }
};
STATIC UINT64 mDxeServicesTable[32];
STATIC EFI_CONFIGURATION_TABLE mConfigTables[1];

STATIC EFI_BOOT_SERVICES mBootServices;
STATIC EFI_RUNTIME_SERVICES mRuntimeServices;
STATIC EFI_SYSTEM_TABLE mSystemTable;

STATIC VOID init_uefi_tables(VOID) {
    UINT64 *bs_words = (UINT64 *)&mBootServices;
    for (UINTN i = 0; i < sizeof(mBootServices) / 8U; i++) {
        bs_words[i] = (UINT64)(UINTN)host_unimpl;
    }
    mBootServices.Hdr.Signature = EFI_BOOT_SERVICES_SIGNATURE;
    mBootServices.Hdr.Revision  = EFI_BOOT_SERVICES_REVISION;
    mBootServices.Hdr.HeaderSize = sizeof(EFI_BOOT_SERVICES);
    mBootServices.AllocatePages = host_allocate_pages;
    mBootServices.FreePages     = host_free_pages;
    mBootServices.AllocatePool  = host_allocate_pool;
    mBootServices.FreePool      = host_free_pool;
    mBootServices.RaiseTPL = raise_tpl;
    mBootServices.RestoreTPL = restore_tpl;
    mBootServices.CreateEvent   = host_create_event;
    mBootServices.SetTimer      = host_set_timer;
    mBootServices.CloseEvent    = host_close_event;
    mBootServices.Stall         = host_stall;
    mBootServices.SetWatchdogTimer = host_set_watchdog_timer;
    mBootServices.CopyMem       = host_copy_mem;
    mBootServices.SetMem        = host_set_mem;
    mBootServices.InstallMultipleProtocolInterfaces = host_install_multiple_proto;
    mBootServices.LocateHandleBuffer = host_locate_handle_buffer;
    mBootServices.LocateProtocol     = host_locate_protocol;
    mBootServices.CreateEventEx      = host_create_event_ex;

    UINT64 *rt_words = (UINT64 *)&mRuntimeServices;
    for (UINTN i = 0; i < sizeof(mRuntimeServices) / 8U; i++) {
        rt_words[i] = (UINT64)(UINTN)host_unimpl;
    }
    mRuntimeServices.Hdr.Signature = EFI_RUNTIME_SERVICES_SIGNATURE;
    mRuntimeServices.Hdr.Revision  = EFI_RUNTIME_SERVICES_REVISION;
    mRuntimeServices.Hdr.HeaderSize = sizeof(EFI_RUNTIME_SERVICES);
    mRuntimeServices.GetVariable   = host_get_variable;
    mRuntimeServices.SetVariable   = host_set_variable;

    for (UINTN i = 0; i < 32U; i++) {
        mDxeServicesTable[i] = (UINT64)(UINTN)host_unimpl;
    }
    mConfigTables[0].VendorGuid  = mDxeServicesTableGuid;
    mConfigTables[0].VendorTable = mDxeServicesTable;

    memset(&mSystemTable, 0, sizeof(mSystemTable));
    mSystemTable.Hdr.Signature = EFI_SYSTEM_TABLE_SIGNATURE;
    mSystemTable.Hdr.Revision  = EFI_SYSTEM_TABLE_REVISION;
    mSystemTable.Hdr.HeaderSize = sizeof(EFI_SYSTEM_TABLE);
    mSystemTable.BootServices         = &mBootServices;
    mSystemTable.RuntimeServices      = &mRuntimeServices;
    mSystemTable.NumberOfTableEntries = 1U;
    mSystemTable.ConfigurationTable   = mConfigTables;
}

/* ---------- Minimal PE32+ AArch64 Image Relocator ---------- */
typedef EFI_STATUS (EFIAPI *PE_ENTRY_FN)(IN EFI_HANDLE ImageHandle, IN EFI_SYSTEM_TABLE *SystemTable);

STATIC EFI_STATUS load_and_run_pe(UINT64 pe_src, UINT64 load_base) {
    const UINT8 *src = (const UINT8 *)(UINTN)pe_src;
    if (src[0] != 'M' || src[1] != 'Z') return EFI_LOAD_ERROR;
    UINT32 pe_off = *(const UINT32 *)(src + 0x3C);
    const UINT8 *pe = src + pe_off;
    if (pe[0] != 'P' || pe[1] != 'E' || pe[2] != 0 || pe[3] != 0) return EFI_LOAD_ERROR;

    UINT16 num_sec = *(const UINT16 *)(pe + 6);
    UINT16 opt_sz  = *(const UINT16 *)(pe + 20);
    const UINT8 *opt = pe + 24;
    if (*(const UINT16 *)opt != 0x020BU) return EFI_UNSUPPORTED; /* Not PE32+ */

    UINT32 entry_rva   = *(const UINT32 *)(opt + 16);
    UINT64 orig_base   = *(const UINT64 *)(opt + 24);
    UINT32 size_img    = *(const UINT32 *)(opt + 56);
    UINT32 size_hdrs   = *(const UINT32 *)(opt + 60);
    UINT32 reloc_rva   = *(const UINT32 *)(opt + 152);
    UINT32 reloc_sz    = *(const UINT32 *)(opt + 156);

    UINT8 *dest = (UINT8 *)(UINTN)load_base;
    memset(dest, 0, size_img);
    memcpy(dest, src, size_hdrs);

    const UINT8 *sec = opt + opt_sz;
    for (UINT16 i = 0; i < num_sec; i++, sec += 40) {
        UINT32 va   = *(const UINT32 *)(sec + 12);
        UINT32 rsz  = *(const UINT32 *)(sec + 16);
        UINT32 roff = *(const UINT32 *)(sec + 20);
        if (rsz > 0U && (va + rsz) <= size_img) {
            memcpy(dest + va, src + roff, rsz);
        }
    }

    INT64 delta = (INT64)((UINT64)(UINTN)dest - orig_base);
    if (delta != 0 && reloc_rva != 0U && reloc_sz >= 8U) {
        UINT32 off = 0U;
        while (off + 8U <= reloc_sz) {
            UINT32 page_rva = *(const UINT32 *)(dest + reloc_rva + off + 0U);
            UINT32 blk_sz   = *(const UINT32 *)(dest + reloc_rva + off + 4U);
            if (blk_sz < 8U || (off + blk_sz) > reloc_sz) break;
            UINT32 cnt = (blk_sz - 8U) / 2U;
            const UINT16 *ents = (const UINT16 *)(dest + reloc_rva + off + 8U);
            for (UINT32 j = 0; j < cnt; j++) {
                UINT16 e = ents[j];
                UINT16 tp = e >> 12;
                UINT32 rva = page_rva + (e & 0x0FFFU);
                if (tp == 10U) { /* IMAGE_REL_BASED_DIR64 */
                    *(UINT64 *)(dest + rva) += (UINT64)delta;
                }
            }
            off += blk_sz;
        }
    }

    clean_dcache((UINT64)(UINTN)dest, size_img);
    arm_icache_sync_all();

    PE_ENTRY_FN entry = (PE_ENTRY_FN)(dest + entry_rva);
    return entry((EFI_HANDLE)dest, &mSystemTable);
}

VOID dxe_host_main(UINT64 x0, UINT64 x1, UINT64 x2, UINT64 x3) {
    /* Clear active FrameBuffer scanlines + trailing cursor for FrameBufferSerialPortLib */
    memset((VOID *)(UINTN)NP05J_FB_BASE, 0, 2400U * 600U * 4U);
    memset((VOID *)(UINTN)(NP05J_FB_BASE + NP05J_FB_SIZE - 8ULL), 0, 8U);
    clean_dcache(NP05J_FB_BASE, 2400U * 600U * 4U);
    clean_dcache(NP05J_FB_BASE + NP05J_FB_SIZE - 8ULL, 8U);

    fixture = x2;
    init_uefi_tables();

    const UINT8 *rm_pe = (const UINT8 *)(UINTN)EMU_RM_DXE_EFI_ADDR;
    UINT32 rm_proto_ok = 0U;
    if (rm_pe[0] == 'M' && rm_pe[1] == 'Z') {
        (void)load_and_run_pe(EMU_RM_DXE_EFI_ADDR, EMU_RM_DXE_IMAGE_LOAD_ADDR);
        VOID *rm_iface = NULL;
        if (!EFI_ERROR(host_locate_protocol((EFI_GUID *)&mGunyahRmGuid, NULL, &rm_iface)) && rm_iface != NULL) {
            rm_proto_ok = 1U;
        }
    }

    EFI_STATUS usbc_st = load_and_run_pe(EMU_DXE_EFI_ADDR, EMU_DXE_IMAGE_LOAD_ADDR);
    UINT32 initial = 0x100;
    if (*(const UINT16 *)EMU_ACPI_EFI_ADDR == 0x5a4d) {
        VOID *p = NULL;
        if (!EFI_ERROR(load_and_run_pe(EMU_PMIC_EFI_ADDR, 0xB9340000)) &&
            !EFI_ERROR(host_locate_protocol(&pmic_guid, NULL, &p))) {
            pmic_ok = check_pmic(p);
        }
        if (!EFI_ERROR(load_and_run_pe(EMU_ACPI_EFI_ADDR, 0xB9300000)) && end_fn) {
            end_fn(end_event, NULL);
            initial = cdok();
        }
    }
    if (!EFI_ERROR(usbc_st) && mReadyToBootFn != NULL) {
        if (acpi_fn && fixture != TEST_USB_FIRST) acpi_fn(acpi_event, NULL);
        mReadyToBootFn(mReadyToBootEv, mReadyToBootCtx);
        if (acpi_fn && fixture == TEST_USB_FIRST) acpi_fn(acpi_event, NULL);
    }
    if (before_fn) {
        before_fn(before_event, NULL);
        before_fn(before_event, NULL);
    }

    for (UINTN i = 0; i < mEbsCount; i++) {
        if (mEbsFns[i] != NULL) {
            mEbsFns[i](mEbsEvs[i], mEbsCtxs[i]);
        }
    }

    volatile struct host_dxe_meta *meta =
        (volatile struct host_dxe_meta *)(UINTN)EMU_HOST_META_ADDR;
    meta->magic          = HOST_META_MAGIC;
    meta->wdt_disarm_cnt = mWdtDisarmCnt;
    meta->rm_proto_found = rm_proto_ok;
    meta->ebs_fired      = (mEbsCount > 0U) ? 1U : 0U;
    meta->cdok = cdok();
    meta->cdok_initial = initial;
    meta->rollback = rolled_back;
    UINT32 expected_closes = fixture == TEST_USB_FIRST ? 3U : 2U;
    meta->pmic_ok = pmic_ok && closes == expected_closes && deregisters == expected_closes;
    clean_dcache(EMU_HOST_META_ADDR, sizeof(*meta));

    const volatile struct np05j_cdsp_diag *diag =
        (const volatile struct np05j_cdsp_diag *)(UINTN)EMU_CDSP_DIAG_OUT_ADDR;
    volatile struct probe_report *pr =
        (volatile struct probe_report *)(UINTN)EMU_PROBE_REPORT_ADDR;

    pr->magic      = PROBE_REPORT_MAGIC;
    UINT64 current_el, sctlr;
    __asm__ volatile("mrs %0, CurrentEL" : "=r"(current_el));
    __asm__ volatile("mrs %0, sctlr_el1" : "=r"(sctlr));
    pr->current_el = (current_el >> 2) & 3U;
    pr->entry_pc   = NP05J_FD_BASE;
    pr->x0         = x0;
    pr->x1         = x1;
    pr->x2         = x2;
    pr->x3         = x3;
    pr->sctlr_el1  = sctlr;
    pr->fd_crc32   = 0U;
    pr->dxe_decision    = (diag->flags & 0x20U) ? DXE_DECISION_SKIP_DUPLICATE : DXE_DECISION_FALLBACK_CALLED;
    pr->dxe_fallback_x0 = (INT64)diag->hyp_r0;
    pr->dxe_fallback_x1 = (INT64)diag->hyp_r1;

    clean_dcache(EMU_PROBE_REPORT_ADDR, sizeof(*pr));
}
