/* Minimal vadefs.h shim for Linux clang-cl ARM64 Windows UMDF/Win32 builds */
#pragma once

#ifndef _VA_LIST_DEFINED
#define _VA_LIST_DEFINED
typedef char* va_list;
#endif

#ifndef _ADDRESSOF
#ifdef __cplusplus
#define _ADDRESSOF(v) (&const_cast<char&>(reinterpret_cast<const volatile char&>(v)))
#else
#define _ADDRESSOF(v) (&(v))
#endif
#endif

#ifndef __crt_va_start_a
#define __crt_va_start_a(ap, v) ((void)(__builtin_va_start(ap, v)))
#define __crt_va_arg(ap, t)     __builtin_va_arg(ap, t)
#define __crt_va_end(ap)        ((void)(__builtin_va_end(ap)))
#define __crt_va_start(ap, x)   __crt_va_start_a(ap, x)
#endif
