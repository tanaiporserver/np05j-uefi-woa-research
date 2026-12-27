//
// Np05jCrashCache.S — EL1-safe D-cache clean helper for GOP crash banner
// Uses `dc cvac` + `dsb sy` ONLY (ZERO dc cvau, ZERO ic ialluis, ZERO SMC/HVC).
// SPDX-License-Identifier: BSD-2-Clause-Patent
//

.text
.align 2
.global ASM_PFX(Np05jCleanDcacheRange)

ASM_PFX(Np05jCleanDcacheRange):
    add     x1, x0, x1
    and     x0, x0, #~63
1:
    cmp     x0, x1
    b.hs    2f
    dc      cvac, x0
    add     x0, x0, #64
    b       1b
2:
    dsb     sy
    ret
