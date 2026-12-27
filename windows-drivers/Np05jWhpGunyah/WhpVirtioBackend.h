/*
 * WhpVirtioBackend.h — Gunyah EL2 Native VirtIO-Blk (Label 0x11, 0x70001000, Raw/.vhdx) +
 * Bidirectional VirtIO-Vsock (Label 0x10, 0x70002000, TCP/NamedPipe/Echo Bridge) +
 * hvc0 Console Backend for Drop-In WinHvPlatform.dll.
 *
 * Driven strictly via sanctioned \\.\Np05jGunyahVmm v2.1 IOCTLs (HVC #0x604e..#0x6055 + MEM_SHARE).
 * SPDX-License-Identifier: BSD-2-Clause-Patent
 */
#ifndef WHP_VIRTIO_BACKEND_H_
#define WHP_VIRTIO_BACKEND_H_

#include <windows.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define WHP_VIRTIO_LABEL_BLK            0x11U /* Base=0x70001000, Guest=0x40001000, MEM_SHARE 0x11 @ 0x40003000 */
#define WHP_VIRTIO_LABEL_VSOCK          0x10U /* Base=0x70002000, Guest=0x40002000, MEM_SHARE 0x10 @ 0x40007000 */

#define WHP_VSOCK_HOST_CID              2ULL
#define WHP_VSOCK_DEFAULT_GUEST_CID     3ULL
#define WHP_VSOCK_DEFAULT_ECHO_PORT     7U
#define WHP_VSOCK_MAX_TCP_FORWARDS      8U
#define WHP_VSOCK_MAX_PIPE_RULES        8U
#define WHP_VSOCK_MAX_CONNS             32U

/* Environment variables read by WhpVirtioLoadConfigFromEnv / WhpVirtioCreateAndConfigure:
 *   NP05J_WHP_DISK            : Path to raw .img OR MS-VHDX .vhdx (auto-detected via "vhdxfile" signature)
 *   NP05J_WHP_DISK_RO         : "1" to force read-only virtio-blk attachment
 *   NP05J_WHP_VSOCK           : "1" to enable virtio-vsock (auto-enabled when disk or vsock bridge is set)
 *   NP05J_WHP_VSOCK_CID       : Guest CID override (default 3; must be >= 3)
 *   NP05J_WHP_VSOCK_TCP       : Comma-separated "<host_port>:<guest_port>" localhost TCP->VSOCK listeners
 *   NP05J_WHP_VSOCK_PIPE      : Comma-separated "[srv:]<port>:<pipe_name>" Windows Named Pipe bridge rules
 *   NP05J_WHP_VSOCK_ECHO_PORT : Built-in CID=2 loopback echo port (default 7; "0" disables)
 *   NP05J_WHP_VSOCK_HOST_FWD  : "0" (default) disables guest CID=2 -> 127.0.0.1:<dst_port>; "1" enables (opt-in)
 *   NP05J_WHP_CONSOLE         : "1" to stream hvc0 console to stdout
 *   NP05J_WHP_CONSOLE_LOG     : Path to mirror hvc0 console bytes to a file
 */

typedef struct _WHP_VSOCK_TCP_FORWARD {
    uint16_t HostPort;       /* Localhost 127.0.0.1:<HostPort> TCP listener */
    uint16_t Reserved;
    uint32_t GuestPort;      /* Target AF_VSOCK port on Guest CID */
} WHP_VSOCK_TCP_FORWARD;

typedef struct _WHP_VSOCK_PIPE_RULE {
    uint32_t Port;           /* GuestPort when HostServer=TRUE; Host CID=2 port when HostServer=FALSE */
    BOOL     HostServer;     /* TRUE: CreateNamedPipe -> guest; FALSE: guest CID=2 -> open existing pipe */
    char     PipeName[128];  /* Full \\.\pipe\... path or short name (auto-prefixed) */
} WHP_VSOCK_PIPE_RULE;

typedef struct _WHP_VIRTIO_CONFIG {
    const char            *DiskPath;          /* NULL disables virtio-blk; auto-detects .vhdx vs raw .img */
    BOOL                   DiskReadOnly;
    BOOL                   VsockEnabled;
    uint64_t               VsockGuestCid;     /* 0 -> WHP_VSOCK_DEFAULT_GUEST_CID (3) */
    BOOL                   VsockAllowHostFwd; /* Allow guest CID=2 -> 127.0.0.1:<dst_port> */
    uint32_t               VsockEchoPort;     /* Built-in CID=2 echo service port (0 disables) */
    uint32_t               TcpForwardCount;
    WHP_VSOCK_TCP_FORWARD  TcpForwards[WHP_VSOCK_MAX_TCP_FORWARDS];
    uint32_t               PipeRuleCount;
    WHP_VSOCK_PIPE_RULE    PipeRules[WHP_VSOCK_MAX_PIPE_RULES];
    BOOL                   ConsoleEnabled;
    const char            *ConsoleLogPath;
    BOOL                   ReserveVdev11FirstPage; /* TRUE in BootShim mode: reserve 0x40003000..0x40003FFF */
    BOOL                   Verbose;
} WHP_VIRTIO_CONFIG;

typedef struct _WHP_VIRTIO_CTX WHP_VIRTIO_CTX;

/*
 * Check env vars (NP05J_WHP_DISK, NP05J_WHP_VSOCK, NP05J_WHP_VSOCK_TCP, NP05J_WHP_VSOCK_PIPE).
 * Returns TRUE if VirtIO backend should configure devices before VM_START (DEFER_VM_START).
 */
BOOL WhpVirtioShouldDeferStart(void);

/*
 * Populate a WHP_VIRTIO_CONFIG from process environment variables.
 * Returns TRUE if any VirtIO or console feature is enabled.
 */
BOOL WhpVirtioLoadConfigFromEnv(
    WHP_VIRTIO_CONFIG *outCfg,
    char              *diskPathBuf,
    size_t             diskBufCap,
    char              *logPathBuf,
    size_t             logBufCap
    );

/*
 * Create & configure VirtIO-Blk (Raw/.vhdx) and VirtIO-Vsock (TCP/NamedPipe/Echo bridge)
 * using explicit WHP_VIRTIO_CONFIG while VM is in NP05J_GH_VM_STATE_INITED (before LAUNCH_VM).
 */
WHP_VIRTIO_CTX *WhpVirtioCreateAndConfigureEx(HANDLE hDev, const WHP_VIRTIO_CONFIG *cfg);

/*
 * Convenience wrappers used by WinHvPlatform.dll: loads config from environment and configures devices.
 * When reserveVdev11FirstPage is TRUE (Cooperative BootShim mode), MEM_SHARE 0x11 offset 0x0000..0x0FFF
 * is reserved exclusively for GH_WHP_REG_BLOCK so VirtIO-Blk DMA can never overlap/corrupt it.
 */
WHP_VIRTIO_CTX *WhpVirtioCreateAndConfigureForMode(HANDLE hDev, BOOL reserveVdev11FirstPage);
WHP_VIRTIO_CTX *WhpVirtioCreateAndConfigure(HANDLE hDev);

/*
 * Start background VirtIO polling/network bridge + hvc0 console streaming threads right after LAUNCH_VM.
 */
BOOL WhpVirtioStartThreads(WHP_VIRTIO_CTX *ctx);

/*
 * Stop threads cleanly, flush disk/VHDX metadata, close all sockets/pipes, print stats, and free resources.
 */
void WhpVirtioStopAndDestroy(WHP_VIRTIO_CTX *ctx);

#ifdef __cplusplus
}
#endif

#endif /* WHP_VIRTIO_BACKEND_H_ */
