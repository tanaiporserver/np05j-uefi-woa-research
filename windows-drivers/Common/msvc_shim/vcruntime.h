/* Minimal MSVC vcruntime.h shim for cross-compiling ARM64 Windows UMDF/Win32 binaries on Linux with clang-cl */
#pragma once

#include <sal.h>
#include <vadefs.h>

#ifndef _VCRTIMP
#define _VCRTIMP
#endif
#ifndef _CRTIMP
#define _CRTIMP
#endif
#ifndef _ACRTIMP
#define _ACRTIMP __declspec(dllimport)
#endif
#ifndef _DCRTIMP
#define _DCRTIMP
#endif
#ifndef __CRTDECL
#define __CRTDECL __cdecl
#endif
#ifndef _CRT_BEGIN_C_HEADER
#ifdef __cplusplus
#define _CRT_BEGIN_C_HEADER extern "C" {
#define _CRT_END_C_HEADER   }
#else
#define _CRT_BEGIN_C_HEADER
#define _CRT_END_C_HEADER
#endif
#endif
#ifndef _CRT_PACKING
#define _CRT_PACKING 8
#endif
#ifndef _CRT_WARNING_DISABLE_PUSH
#define _CRT_WARNING_DISABLE_PUSH(x, y)
#define _CRT_WARNING_POP
#endif
#ifndef _CRT_DEPRECATE_TEXT
#define _CRT_DEPRECATE_TEXT(_Text)
#endif
#ifndef _CRT_INSECURE_DEPRECATE
#define _CRT_INSECURE_DEPRECATE(_Replacement)
#endif
#ifndef _CRT_INSECURE_DEPRECATE_MEMORY
#define _CRT_INSECURE_DEPRECATE_MEMORY(_Replacement)
#endif
#ifndef _CRT_NONSTDC_DEPRECATE
#define _CRT_NONSTDC_DEPRECATE(_NewName)
#endif
#ifndef _CRT_OBSOLETE
#define _CRT_OBSOLETE(_NewItem)
#endif
#ifndef _CRT_NOEXCEPT
#ifdef __cplusplus
#define _CRT_NOEXCEPT noexcept
#else
#define _CRT_NOEXCEPT
#endif
#endif
#ifndef _NODISCARD
#define _NODISCARD
#endif
#ifndef _CRT_GUARDOVERFLOW
#define _CRT_GUARDOVERFLOW
#endif
#ifndef _CRT_HYBRIDPATCHABLE
#define _CRT_HYBRIDPATCHABLE
#endif
#ifndef _CRT_RESTRICT
#define _CRT_RESTRICT __declspec(restrict)
#endif
#ifndef _CRT_ALLOCATOR
#define _CRT_ALLOCATOR
#endif
#ifndef _CRT_JIT_INTRINSIC
#define _CRT_JIT_INTRINSIC
#endif
#ifndef _VCRT_ALLOCATOR
#define _VCRT_ALLOCATOR
#endif
#ifndef _VCRT_ALIGN
#define _VCRT_ALIGN(x) __declspec(align(x))
#endif
#ifndef _CRT_ALIGN
#define _CRT_ALIGN(x) __declspec(align(x))
#endif
#ifndef _VCRTIMP_ALT
#define _VCRTIMP_ALT _VCRTIMP
#endif
#ifndef _UCRT_DISABLE_CLANG_WARNINGS
#define _UCRT_DISABLE_CLANG_WARNINGS
#define _UCRT_RESTORE_CLANG_WARNINGS
#endif
#ifndef _CRT_USE_WINAPI_FAMILY_DESKTOP_APP
#define _CRT_USE_WINAPI_FAMILY_DESKTOP_APP
#endif
#ifndef _CRT_INTERNAL_NONSTDC_NAMES
#define _CRT_INTERNAL_NONSTDC_NAMES 1
#endif
#ifndef _CRT_INTERNAL_STDIO_SYMBOL_PREFIX
#define _CRT_INTERNAL_STDIO_SYMBOL_PREFIX ""
#endif
#ifndef _CRT_INTERNAL_PRINTF_LEGACY_VSPRINTF_NULL_TERMINATION
#define _CRT_INTERNAL_PRINTF_LEGACY_VSPRINTF_NULL_TERMINATION 0x0001ULL
#define _CRT_INTERNAL_PRINTF_STANDARD_SNPRINTF_BEHAVIOR       0x0002ULL
#define _CRT_INTERNAL_PRINTF_LEGACY_WIDE_SPECIFIERS           0x0004ULL
#define _CRT_INTERNAL_PRINTF_LEGACY_MSVCRT_COMPATIBILITY      0x0008ULL
#define _CRT_INTERNAL_PRINTF_LEGACY_THREE_DIGIT_EXPONENTS     0x0010ULL
#define _CRT_INTERNAL_PRINTF_STANDARD_ROUNDING                0x0020ULL
#endif
#ifndef _CRT_INTERNAL_SCANF_SECURECRT
#define _CRT_INTERNAL_SCANF_SECURECRT                         0x0001ULL
#define _CRT_INTERNAL_SCANF_LEGACY_WIDE_SPECIFIERS            0x0002ULL
#define _CRT_INTERNAL_SCANF_LEGACY_MSVCRT_COMPATIBILITY       0x0004ULL
#endif
#ifndef _CRT_INTERNAL_LOCAL_PRINTF_OPTIONS
#define _CRT_INTERNAL_LOCAL_PRINTF_OPTIONS 0ULL
#define _CRT_INTERNAL_LOCAL_SCANF_OPTIONS  0ULL
#endif
#ifndef _CRT_SECURITYCRITICAL_ATTRIBUTE
#define _CRT_SECURITYCRITICAL_ATTRIBUTE
#endif
#ifndef _SECURITY_CRITICAL_ATTRIBUTE
#define _SECURITY_CRITICAL_ATTRIBUTE
#endif
#ifndef _CRT_STRINGIZE
#define __CRT_STRINGIZE(x) #x
#define _CRT_STRINGIZE(x) __CRT_STRINGIZE(x)
#endif
#ifndef _CRT_WIDE
#define __CRT_WIDE(s) L ## s
#define _CRT_WIDE(s) __CRT_WIDE(s)
#endif
#ifndef _CRT_CONCATENATE
#define __CRT_CONCATENATE(a, b) a ## b
#define _CRT_CONCATENATE(a, b) __CRT_CONCATENATE(a, b)
#endif
#ifndef _CRT_UNPARENTHESIZE
#define _CRT_UNPARENTHESIZE(...) __VA_ARGS__
#endif
#ifndef _WCHAR_T_DEFINED
#define _WCHAR_T_DEFINED
#ifndef __cplusplus
typedef unsigned short wchar_t;
#endif
#endif

typedef unsigned __int64 size_t;
typedef __int64          ptrdiff_t;
typedef __int64          intptr_t;
typedef unsigned __int64 uintptr_t;

#ifndef NULL
#ifdef __cplusplus
#define NULL 0
#else
#define NULL ((void*)0)
#endif
#endif

#ifndef _CRT_UNUSED
#define _CRT_UNUSED(x) (void)(x)
#endif
#ifndef __crt_countof
#define __crt_countof(a) (sizeof(a) / sizeof((a)[0]))
#endif
#ifndef _VCRT_BUILD
#define _VCRT_BUILD 0
#endif
