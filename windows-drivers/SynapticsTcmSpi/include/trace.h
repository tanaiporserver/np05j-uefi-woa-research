/*++
    Module Name:
        trace.h

    Abstract:
        Lightweight KdPrintEx tracing replacing WPP .tmh for Linux clang-cl
        ARM64 KMDF builds (zero runtime overhead in DBG=0 production builds).
--*/

#pragma once

#define TRACE_LEVEL_CRITICAL    1
#define TRACE_LEVEL_ERROR       2
#define TRACE_LEVEL_WARNING     3
#define TRACE_LEVEL_INFORMATION 4
#define TRACE_LEVEL_VERBOSE     5

#define TRACE_INIT              0x0001
#define TRACE_DRIVER            0x0002
#define TRACE_DEVICE            0x0004
#define TRACE_HID               0x0008
#define TRACE_REPORTING         0x0010
#define TRACE_SAMPLES           0x0020
#define TRACE_IDLE              0x0040
#define TRACE_POWER             0x0080
#define TRACE_TCM               0x0100
#define TRACE_SPI               0x0200
#define TRACE_REGISTRY          0x0400

#ifndef NP05J_HOST_TEST
#if DBG
#define Trace(Level, Flags, Fmt, ...) \
    do { \
        ULONG _dpLevel = ((Level) <= TRACE_LEVEL_ERROR) ? DPFLTR_ERROR_LEVEL : \
                         ((Level) == TRACE_LEVEL_WARNING) ? DPFLTR_WARNING_LEVEL : \
                         ((Level) == TRACE_LEVEL_INFORMATION) ? DPFLTR_INFO_LEVEL : DPFLTR_TRACE_LEVEL; \
        UNREFERENCED_PARAMETER(Flags); \
        KdPrintEx((DPFLTR_IHVDRIVER_ID, _dpLevel, "[SynapticsTcmSpi] " Fmt "\n", ##__VA_ARGS__)); \
    } while (0)
#else
#define Trace(Level, Flags, Fmt, ...) \
    do { \
        if ((Level) <= TRACE_LEVEL_ERROR) { \
            KdPrintEx((DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "[SynapticsTcmSpi] " Fmt "\n", ##__VA_ARGS__)); \
        } \
    } while (0)
#endif
#else
#define Trace(Level, Flags, Fmt, ...) ((void)0)
#endif
