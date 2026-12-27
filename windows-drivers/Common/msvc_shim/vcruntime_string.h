/* Minimal vcruntime_string.h shim for Linux clang-cl ARM64 Windows UMDF/Win32 builds */
#pragma once
#include <vcruntime.h>

_CRT_BEGIN_C_HEADER
_VCRTIMP void*  __cdecl memchr(const void* _Buf, int _Val, size_t _MaxCount);
int             __cdecl memcmp(const void* _Buf1, const void* _Buf2, size_t _Size);
void*           __cdecl memcpy(void* _Dst, const void* _Src, size_t _Size);
_VCRTIMP void*  __cdecl memmove(void* _Dst, const void* _Src, size_t _Size);
void*           __cdecl memset(void* _Dst, int _Val, size_t _Size);
_VCRTIMP char*  __cdecl strchr(const char* _Str, int _Val);
_VCRTIMP char*  __cdecl strrchr(const char* _Str, int _Ch);
_VCRTIMP char*  __cdecl strstr(const char* _Str, const char* _SubStr);
_VCRTIMP wchar_t* __cdecl wcschr(const wchar_t* _Str, wchar_t _Ch);
_VCRTIMP wchar_t* __cdecl wcsrchr(const wchar_t* _Str, wchar_t _Ch);
_VCRTIMP wchar_t* __cdecl wcsstr(const wchar_t* _Str, const wchar_t* _SubStr);
_CRT_END_C_HEADER
