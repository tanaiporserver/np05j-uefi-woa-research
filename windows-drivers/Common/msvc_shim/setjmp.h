/* Minimal MSVC ARM64 setjmp.h shim for Linux clang-cl UMDF/Win32 builds */
#pragma once
#ifndef _INC_SETJMP
#define _INC_SETJMP

#include <vcruntime.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct __declspec(align(16)) _JUMP_BUFFER {
    unsigned __int64 Frame;
    unsigned __int64 Reserved;
    unsigned __int64 X19;
    unsigned __int64 X20;
    unsigned __int64 X21;
    unsigned __int64 X22;
    unsigned __int64 X23;
    unsigned __int64 X24;
    unsigned __int64 X25;
    unsigned __int64 X26;
    unsigned __int64 X27;
    unsigned __int64 X28;
    unsigned __int64 Fp;
    unsigned __int64 Lr;
    unsigned __int64 Sp;
    unsigned __int32 Fpcr;
    unsigned __int32 Fpsr;
    double D[8];
} _JUMP_BUFFER;

#define _JBLEN  24
#define _JBTYPE unsigned __int64
typedef _JBTYPE jmp_buf[_JBLEN];

int __cdecl _setjmp(jmp_buf _Buf);
__declspec(noreturn) void __cdecl longjmp(jmp_buf _Buf, int _Value);

#define setjmp _setjmp

#ifdef __cplusplus
}
#endif

#endif /* _INC_SETJMP */
