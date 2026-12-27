/*
 * Np05jGunyahVmmIoctl.h — Shared User/Kernel ABI for Np05jGunyahVmm.sys (\\.\Np05jGunyahVmm)
 * Target: Nubia RedMagic Astra (NP05J, Qualcomm SM8750P "SunP", Gunyah EL2 TZ.XF.5.29)
 *
 * Sanctioned Gunyah EL2 Hypercalls (HVC #0x60xx) + Resource Manager (RM) MsgQ RPCs ONLY.
 * SPDX-License-Identifier: BSD-2-Clause-Patent
 */
#ifndef NP05J_GUNYAH_VMM_IOCTL_H_
#define NP05J_GUNYAH_VMM_IOCTL_H_

#define NP05J_GUNYAH_VMM_DEVICE_WIN32   L"\\\\.\\Np05jGunyahVmm"
#define NP05J_GUNYAH_VMM_VERSION        0x00020200U

/* IOCTL codes (FILE_DEVICE_UNKNOWN, METHOD_BUFFERED, FILE_ANY_ACCESS) */
#define IOCTL_NP05J_GH_GET_INFO             CTL_CODE(FILE_DEVICE_UNKNOWN, 0x890, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_GH_SET_HANDOFF          CTL_CODE(FILE_DEVICE_UNKNOWN, 0x891, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_GH_PREPARE_VM           CTL_CODE(FILE_DEVICE_UNKNOWN, 0x892, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_GH_WRITE_GUEST_MEM      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x893, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_GH_START_VM             CTL_CODE(FILE_DEVICE_UNKNOWN, 0x894, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_GH_STOP_VM              CTL_CODE(FILE_DEVICE_UNKNOWN, 0x895, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_GH_GET_RESOURCES        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x896, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_GH_CONSOLE_READ         CTL_CODE(FILE_DEVICE_UNKNOWN, 0x897, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_GH_CONSOLE_WRITE        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x898, METHOD_BUFFERED, FILE_ANY_ACCESS)
/* v2.0 Hyper-V WHP / VirtIO VMM IOCTLs */
#define IOCTL_NP05J_GH_RW_SHARED_MEM        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x899, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_GH_VCPU_RUN             CTL_CODE(FILE_DEVICE_UNKNOWN, 0x89A, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_GH_VCPU_CANCEL          CTL_CODE(FILE_DEVICE_UNKNOWN, 0x89B, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_GH_DOORBELL_SEND        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x89C, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_GH_REGISTER_DOORBELL    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x89D, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_GH_UNREGISTER_DOORBELL  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x89E, METHOD_BUFFERED, FILE_ANY_ACCESS)
/* v2.1 Gunyah Native VirtIO-MMIO Backend IOCTLs (Base=0x70001000/0x70002000 + HVC #0x604e..0x6055) */
#define IOCTL_NP05J_GH_LAUNCH_VM            CTL_CODE(FILE_DEVICE_UNKNOWN, 0x89F, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_GH_VIRTIO_RW_REGS       CTL_CODE(FILE_DEVICE_UNKNOWN, 0x8A0, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_GH_VIRTIO_CONFIGURE     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x8A1, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_GH_VIRTIO_POLL          CTL_CODE(FILE_DEVICE_UNKNOWN, 0x8A2, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_GH_VIRTIO_GET_QUEUE     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x8A3, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_NP05J_GH_VIRTIO_NOTIFY        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x8A4, METHOD_BUFFERED, FILE_ANY_ACCESS)

/* Boot configuration flags */
#define NP05J_GH_BOOT_FLAG_EMBEDDED_DTB        (1U << 0) /* Copy v3.2.1 SunP Guest DTB (2,841 B) at DtbOffset */
#define NP05J_GH_BOOT_FLAG_SHARE_VDEVS         (1U << 1) /* MEM_SHARE 0x11 (blk), 0x10 (vsock), 0x12 (swiotlb) */
#define NP05J_GH_BOOT_FLAG_OPEN_CONSOLE        (1U << 2) /* Call VM_CONSOLE_OPEN (0x56000081) */
#define NP05J_GH_BOOT_FLAG_START_VCPUS         (1U << 3) /* Call VM_START (0x56000004) + spawn vCPU runner threads */
#define NP05J_GH_BOOT_FLAG_STUB_PAYLOAD        (1U << 4) /* Load built-in ARM64 EL1 HVC+PSCI_OFF test stub at +0 */
#define NP05J_GH_BOOT_FLAG_EXTERNAL_VCPU_RUN   (1U << 5) /* VM_START without kernel vCPU threads; user drives IOCTL_VCPU_RUN */
#define NP05J_GH_BOOT_FLAG_SHARE_MAIN_RAM      (1U << 6) /* Use MEM_SHARE (HLOS RW + Guest RWX) for Main RAM */
#define NP05J_GH_BOOT_FLAG_ALLOW_LEND_FALLBACK (1U << 7) /* If SHARE_MAIN_RAM rejected by RM, fall back to MEM_LEND */
#define NP05J_GH_BOOT_FLAG_DEFER_VM_START      (1U << 8) /* Stop after VM_GET_HYP_RESOURCES + VirtIO map; call LAUNCH_VM */

/* Shared memory region selectors for IOCTL_NP05J_GH_RW_SHARED_MEM */
#define NP05J_GH_MEM_REGION_VDEV_0x11          0U /* 16 KiB  @ Guest IPA 0x40003000 (virtio-blk / WHP reg block) */
#define NP05J_GH_MEM_REGION_VDEV_0x10          1U /* 64 KiB  @ Guest IPA 0x40007000 (virtio-vsock / IPC) */
#define NP05J_GH_MEM_REGION_VDEV_0x12          2U /* 2 MiB   @ Guest IPA 0x40200000 (swiotlb / VirtIO DMA) */
#define NP05J_GH_MEM_REGION_MAIN_RAM           3U /* Main RAM (PREPARED always; RUNNING only if MainRamIsShared) */

/* VCPU_RUN request flags */
#define NP05J_GH_VCPU_RUN_FLAG_HAS_RESUME_DATA  (1U << 0)
#define NP05J_GH_VCPU_RUN_FLAG_RETURN_ON_WAKEUP (1U << 1)
#define NP05J_GH_VCPU_RUN_FLAG_SINGLE_STEP      (1U << 2)

/* Doorbell registration match flags */
#define NP05J_GH_DOORBELL_FLAG_MATCH_VALUE     (1U << 0)
#define NP05J_GH_DOORBELL_FLAG_MATCH_LENGTH    (1U << 1)

/* VM Lifecycle states */
#define NP05J_GH_VM_STATE_IDLE              0U
#define NP05J_GH_VM_STATE_PREPARED          1U
#define NP05J_GH_VM_STATE_RUNNING           2U
#define NP05J_GH_VM_STATE_STOPPING          3U
#define NP05J_GH_VM_STATE_INITED            4U

#define NP05J_GH_MAX_VCPUS                  8U
#define NP05J_GH_MAX_RESOURCES              32U
#define NP05J_GH_MAX_DOORBELLS              32U
#define NP05J_GH_MAX_VIRTIO_DEVS            4U

/* Gunyah VirtIO-MMIO NotifyReason bits (Observed in gunyah_loader.ko + gunyah_api.md) */
#define NP05J_GH_VIRTIO_NOTIFY_NEW_BUFFER   (1ULL << 0)
#define NP05J_GH_VIRTIO_NOTIFY_RESET_RQST   (1ULL << 1)
#define NP05J_GH_VIRTIO_NOTIFY_INT_ACK      (1ULL << 2)
#define NP05J_GH_VIRTIO_NOTIFY_DRIVER_OK    (1ULL << 3)
#define NP05J_GH_VIRTIO_NOTIFY_FAILED       (1ULL << 4)

/* IOCTL_NP05J_GH_VIRTIO_NOTIFY ops */
#define NP05J_GH_VIRTIO_OP_ASSERT_VIRQ      0U /* HVC #0x604e (NotifyStatus = 1 VRING, 2 CONFIG) */
#define NP05J_GH_VIRTIO_OP_ACK_RESET        1U /* HVC #0x6054 */
#define NP05J_GH_VIRTIO_OP_UPDATE_STATUS    2U /* HVC #0x6055 */

#pragma pack(push, 1)

/* Persistent 128-byte GRMH handoff (matches Mu-Silicium Np05jGunyahRm.h) */
typedef struct _NP05J_GRMH_HANDOFF {
    UINT32  Magic;                  /* +0x00: "GRMH" (0x484D5247) */
    UINT32  Version;                /* +0x04: 1 */
    UINT32  Flags;                  /* +0x08 */
    UINT32  CurrentEl;              /* +0x0C */
    UINT64  ApiInfo;                /* +0x10 */
    UINT64  TxCapId;                /* +0x18 */
    UINT64  RxCapId;                /* +0x20 */
    UINT32  TxVirq;                 /* +0x28 */
    UINT32  RxVirq;                 /* +0x2C */
    UINT32  TxMsgSize;              /* +0x30 */
    UINT32  RxMsgSize;              /* +0x34 */
    UINT32  VmId;                   /* +0x38 */
    UINT32  HypAssignTotal;         /* +0x3C */
    UINT64  OriginalFdtPa;          /* +0x40 */
    UINT64  PreservedFdtPa;         /* +0x48 */
    UINT32  PreservedFdtSize;       /* +0x50 */
    UINT32  HypAssignOk;            /* +0x54 */
    UINT32  HypAssignFirstErrIdx;   /* +0x58 */
    INT32   SmokeRmErr;             /* +0x5C */
    UINT64  HypAssignFirstErrX0;    /* +0x60 */
    UINT64  HypAssignAddrLimit;     /* +0x68 */
    UINT64  HypHighCarveoutBase;    /* +0x70 */
    UINT32  HypHighCarveoutSize;    /* +0x78 */
    UINT32  Checksum;               /* +0x7C */
} NP05J_GRMH_HANDOFF;

typedef struct _NP05J_GH_RESOURCE_DESC {
    UINT8   ResType;
    UINT8   Reserved0;
    UINT16  PartnerVmid;
    UINT32  ResourceHandle;
    UINT32  ResourceLabel;
    UINT32  CapIdLow;
    UINT32  CapIdHigh;
    UINT32  VirqHandle;
    UINT32  VirqNum;
    UINT64  Base;
    UINT64  Size;
} NP05J_GH_RESOURCE_DESC; /* Exact 44 bytes */

typedef struct _NP05J_GH_INFO_OUT {
    UINT32  Version;
    UINT32  StructSize;
    UINT32  HandoffValid;
    UINT32  GunyahActive;
    UINT64  LiveApiInfo;
    UINT64  LiveFlags0;
    UINT64  TxCapId;
    UINT64  RxCapId;
    UINT32  HostVmid;
    UINT32  RmSmokeErr;
    UINT32  VmState;
    UINT16  GuestVmid;
    UINT16  VcpuCount;
    UINT32  ResourceCount;
    UINT32  BootFlags;
    UINT64  GuestRamPa;
    UINT64  GuestRamSize;
    UINT32  MainMemHandle;
    UINT32  VdevSharedMask;
    INT32   LastAllocErr;
    INT32   LastLendErr;
    INT32   LastShareErr;
    INT32   LastConfigErr;
    INT32   LastLayoutErr;
    INT32   LastInitErr;
    INT32   LastGetResErr;
    INT32   LastConsoleOpenErr;
    INT32   LastStartErr;
    INT32   LastStopErr;
    INT32   LastResetErr;
    INT32   LastReclaimErr;
    INT32   LastDeallocErr;
    UINT32  VmExited;
    UINT32  LastExitType;
    UINT32  LastVmStatus;
    UINT32  LastOsStatus;
    UINT32  RmNotifCount;
    UINT32  ConsoleRxTotal;
    UINT32  ConsoleBuffered;
    UINT32  ConsoleDropped;
    UINT32  PagesLeaked;
    UINT64  VcpuCapId[NP05J_GH_MAX_VCPUS];
    UINT64  VcpuRunCount[NP05J_GH_MAX_VCPUS];
    UINT64  VcpuLastErr[NP05J_GH_MAX_VCPUS];
    UINT64  VcpuLastState[NP05J_GH_MAX_VCPUS];
    UINT64  VcpuLastData0[NP05J_GH_MAX_VCPUS];
    UINT64  VmmioExitCount;
    UINT64  LastVmmioAddr;
    UINT64  LastVmmioData;
} NP05J_GH_INFO_OUT;

typedef struct _NP05J_GH_PREPARE_REQ {
    UINT64  RamSize;        /* 2 MiB..256 MiB, 2 MiB-aligned (e.g. 0x400000 or 0x4000000) */
    UINT64  ImageOffset;    /* Usually 0x0 */
    UINT64  ImageSize;      /* 0x10000 for stub, or ARM64 Image.image_size (e.g. 0xAB0000) */
    UINT64  DtbOffset;      /* 4 KiB-aligned (0x10000 for Phase-0, 0x02000000 for Phase-1) */
    UINT64  DtbRegionSize;  /* 0 -> auto >= 0x10000 (4 KiB-aligned) */
    UINT32  Flags;          /* NP05J_GH_BOOT_FLAG_* */
    UINT32  Reserved;
} NP05J_GH_PREPARE_REQ;

typedef struct _NP05J_GH_PREPARE_OUT {
    UINT64  GuestRamPa;
    UINT64  GuestRamSize;
    UINT64  VdevBasePa;
    UINT32  DtbEmbeddedSize;
    UINT32  Reserved;
} NP05J_GH_PREPARE_OUT;

typedef struct _NP05J_GH_WRITE_MEM_REQ {
    UINT64  Offset;         /* Byte offset inside Guest RAM */
    UINT32  Length;         /* Payload byte length following header */
    UINT32  Reserved;
    /* Followed immediately by UINT8 Data[Length] */
} NP05J_GH_WRITE_MEM_REQ;

typedef struct _NP05J_GH_RESOURCES_OUT {
    UINT32                  Count;
    UINT32                  Reserved;
    NP05J_GH_RESOURCE_DESC  Entries[NP05J_GH_MAX_RESOURCES];
} NP05J_GH_RESOURCES_OUT;

typedef struct _NP05J_GH_RW_SHARED_REQ {
    UINT32  Region;         /* NP05J_GH_MEM_REGION_* */
    UINT32  IsWrite;        /* 0 = Read into OutputBuffer, 1 = Write Data[Length] following header */
    UINT64  Offset;         /* Byte offset inside selected region */
    UINT32  Length;         /* Byte length */
    UINT32  Reserved;
    /* If IsWrite == 1, followed immediately by UINT8 Data[Length] */
} NP05J_GH_RW_SHARED_REQ;

typedef struct _NP05J_GH_VCPU_RUN_REQ {
    UINT32  VcpuIdx;        /* 0..VcpuCount-1 */
    UINT32  Flags;          /* NP05J_GH_VCPU_RUN_FLAG_* */
    UINT64  ResumeData[3];  /* Passed to HVC #0x6065 x1..x3 when HAS_RESUME_DATA set */
    UINT32  TimeoutMs;      /* 0 = default 5000 ms bounded wait */
    UINT32  Reserved;
} NP05J_GH_VCPU_RUN_REQ;

typedef struct _NP05J_GH_VCPU_RUN_OUT {
    UINT64  HcallErr;       /* GUNYAH_ERR_* */
    UINT64  VcpuState;      /* 0=READY, 1=WAKEUP, 2=POWERED_OFF, 3=BLOCKED, 4=VMMIO_RD, 5=VMMIO_WR, 7=PF */
    UINT64  SuspendState;   /* resp[2] */
    UINT64  Data[3];        /* resp[3..5]: VMMIO IPA, AccessLen, WriteData */
    UINT32  Canceled;       /* 1 if woken by IOCTL_NP05J_GH_VCPU_CANCEL or StopRequested */
    UINT32  VmExitType;     /* From RM Notif 0x56100001 if VM exited */
    UINT32  DoorbellHits;   /* In-kernel fast-path doorbell matches handled during this call */
    UINT32  RunIters;       /* Number of HVC #0x6065 iterations executed in this call */
} NP05J_GH_VCPU_RUN_OUT;

typedef struct _NP05J_GH_VCPU_CANCEL_REQ {
    UINT32  VcpuIdx;        /* 0..VcpuCount-1, or 0xFFFFFFFF for all vCPUs */
    UINT32  Reserved;
} NP05J_GH_VCPU_CANCEL_REQ;

typedef struct _NP05J_GH_DOORBELL_SEND_REQ {
    UINT64  CapId;          /* Must match a valid capability in active VM Resources[] */
    UINT64  FlagsMask;      /* Bitmask passed to HVC #0x6012 x1 */
} NP05J_GH_DOORBELL_SEND_REQ;

typedef struct _NP05J_GH_DOORBELL_SEND_OUT {
    UINT64  HcallErr;       /* GUNYAH_ERR_* */
    UINT64  OldFlags;       /* Returned x1 from HVC #0x6012 */
} NP05J_GH_DOORBELL_SEND_OUT;

typedef struct _NP05J_GH_REGISTER_DOORBELL_REQ {
    UINT64  GpaAddress;     /* Guest IPA to match on VMMIO_WRITE */
    UINT64  MatchValue;     /* Value to match if NP05J_GH_DOORBELL_FLAG_MATCH_VALUE */
    UINT32  Length;         /* Access length if NP05J_GH_DOORBELL_FLAG_MATCH_LENGTH */
    UINT32  Flags;          /* NP05J_GH_DOORBELL_FLAG_* */
    UINT64  EventHandle;    /* User-mode Win32 Event HANDLE */
} NP05J_GH_REGISTER_DOORBELL_REQ;

typedef struct _NP05J_GH_UNREGISTER_DOORBELL_REQ {
    UINT64  GpaAddress;
    UINT64  MatchValue;
    UINT32  Length;
    UINT32  Flags;
} NP05J_GH_UNREGISTER_DOORBELL_REQ;

/* v2.1 Gunyah Native VirtIO-MMIO Backend Request/Response Structs */
typedef struct _NP05J_GH_VIRTIO_RW_REGS_REQ {
    UINT32  Label;          /* 0x11 (virtio-blk @ 0x70001000) or 0x10 (virtio-vsock @ 0x70002000) */
    UINT32  IsWrite;        /* 0 = Read 32-bit regs into OutputBuffer, 1 = Write Data[Length] following header */
    UINT32  Offset;         /* 4-byte aligned offset inside 4 KiB MMIO page */
    UINT32  Length;         /* 4-byte aligned byte length */
    /* If IsWrite == 1, followed immediately by UINT8 Data[Length] */
} NP05J_GH_VIRTIO_RW_REGS_REQ;

typedef struct _NP05J_GH_VIRTIO_CONFIG_REQ {
    UINT32  Label;          /* 0x11 or 0x10 */
    UINT32  Flags;          /* bit 0 = call HVC #0x6054 ack_reset after setting features/queues */
    UINT32  DevFeaturesLo;  /* HVC #0x604f sel=0 */
    UINT32  DevFeaturesHi;  /* HVC #0x604f sel=1 (must include bit 0 = VIRTIO_F_VERSION_1!) */
    UINT32  NumQueues;      /* 1..4 */
    UINT32  QueueNumMax[4]; /* HVC #0x6050 qsel=0..NumQueues-1 */
} NP05J_GH_VIRTIO_CONFIG_REQ;

typedef struct _NP05J_GH_VIRTIO_CONFIG_OUT {
    UINT64  FeatLoErr;
    UINT64  FeatHiErr;
    UINT64  QueueMaxErr[4];
    UINT64  AckResetErr;
} NP05J_GH_VIRTIO_CONFIG_OUT;

typedef struct _NP05J_GH_VIRTIO_POLL_REQ {
    UINT32  Label;
    UINT32  Reserved;
} NP05J_GH_VIRTIO_POLL_REQ;

typedef struct _NP05J_GH_VIRTIO_POLL_OUT {
    UINT64  HcallErr;
    UINT64  VqsBitmap;      /* HVC #0x6053 x1 */
    UINT64  NotifyReason;   /* HVC #0x6053 x2 (NP05J_GH_VIRTIO_NOTIFY_*) */
    UINT32  StatusReg;      /* Live read of Base + 0x70 */
    UINT32  IntAckReg;      /* Live read of Base + 0x64 */
} NP05J_GH_VIRTIO_POLL_OUT;

typedef struct _NP05J_GH_VIRTIO_GET_QUEUE_REQ {
    UINT32  Label;
    UINT32  QueueSel;       /* 0..3 */
} NP05J_GH_VIRTIO_GET_QUEUE_REQ;

typedef struct _NP05J_GH_VIRTIO_GET_QUEUE_OUT {
    UINT64  HcallErr;
    UINT64  QueueSize;      /* HVC #0x6052 x1 */
    UINT64  QueueReady;     /* HVC #0x6052 x2 */
    UINT64  QueueDesc;      /* HVC #0x6052 x3 */
    UINT64  QueueDriver;    /* HVC #0x6052 x4 */
    UINT64  QueueDevice;    /* HVC #0x6052 x5 */
    UINT64  DrvFeaturesLo;  /* HVC #0x6051 sel=0 */
    UINT64  DrvFeaturesHi;  /* HVC #0x6051 sel=1 */
} NP05J_GH_VIRTIO_GET_QUEUE_OUT;

typedef struct _NP05J_GH_VIRTIO_NOTIFY_REQ {
    UINT32  Label;
    UINT32  Op;             /* NP05J_GH_VIRTIO_OP_* */
    UINT64  Arg0;           /* NotifyStatus (Op=0) or Status (Op=2) */
    UINT64  Arg1;           /* NotifyFlags  (Op=0) */
} NP05J_GH_VIRTIO_NOTIFY_REQ;

typedef struct _NP05J_GH_VIRTIO_NOTIFY_OUT {
    UINT64  HcallErr;
} NP05J_GH_VIRTIO_NOTIFY_OUT;

#pragma pack(pop)

#endif /* NP05J_GUNYAH_VMM_IOCTL_H_ */
