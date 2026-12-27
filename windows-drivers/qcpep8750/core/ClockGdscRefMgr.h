/*
 * ClockGdscRefMgr.h — GPU_CC/GCC Clock Gate + CX GDSC (0x03D99080) + UAR1 RCG Refcount Manager
 */
#ifndef NP05J_CLOCK_GDSC_REF_MGR_H
#define NP05J_CLOCK_GDSC_REF_MGR_H

#include "Np05jPepTypes.h"
#include "Np05jXpuGuard.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NP05J_GPU_CC_PHYS_BASE    0x03D90000ULL
#define NP05J_GPU_CC_PHYS_SIZE    0x00010000U
#define NP05J_GCC_PHYS_BASE       0x00100000ULL
#define NP05J_GCC_PHYS_SIZE       0x000C0000U

/* Offset inside GPU_CC (0x03D90000..0x03D9FFFF): 0x03D99080 => +0x9080 */
#define NP05J_GPUCC_CX_GDSCR_OFF  0x9080U
#define NP05J_GPUCC_CX_CFG_OFF    0x9084U
#define NP05J_GPUCC_CX_HWCTL_OFF  0x9094U
#define NP05J_GPUCC_GMU_CBCR_OFF  0x90D4U

typedef struct _NP05J_CLOCK_GDSC_MGR {
    NP05J_HAL_OPS Hal;
    uint32_t      GpuSlumberPepMode; /* 0=IFPC-safe no-op, 1=clocks, 2=clocks+CX_GDSC */
    uint32_t      GpuRefCount;
    uint32_t      Uar1Active;
    uint32_t      Uar1BaudHz;
    uint32_t      ClkGateCount;
    uint32_t      ClkUngateCount;
    uint32_t      ClkPollTimeouts;
    uint32_t      CxGdscCollapseCount;
    uint32_t      CxGdscUncollapseCount;
    uint32_t      CxGdscTimeouts;
    uint32_t      LiveCxGdscr;
    uint32_t      LiveGxGdscr;
    uint32_t      LiveGmuCbcr;
    bool          Initialized;
} NP05J_CLOCK_GDSC_MGR;

int NpClkGdscInit(
    NP05J_CLOCK_GDSC_MGR *Mgr,
    const NP05J_HAL_OPS  *Hal,
    uint32_t              GpuSlumberPepMode);

int NpClkGdscSetGpuActive(NP05J_CLOCK_GDSC_MGR *Mgr, bool Active);
int NpClkGdscRefreshTelemetry(NP05J_CLOCK_GDSC_MGR *Mgr, bool GpuIsAwake);
int NpClkGdscSetUar1State(NP05J_CLOCK_GDSC_MGR *Mgr, bool Active, uint32_t BaudHz);

#ifdef __cplusplus
}
#endif

#endif /* NP05J_CLOCK_GDSC_REF_MGR_H */
