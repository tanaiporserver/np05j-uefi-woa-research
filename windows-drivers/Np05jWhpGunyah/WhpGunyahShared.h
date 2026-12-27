/*
 * WhpGunyahShared.h — Cooperative WHP-to-Gunyah Guest Register Seeding Contract
 * Shared between Drop-In WinHvPlatform.dll (Host EL0) and WhpGuestTrampoline.S (Guest EL1).
 *
 * Placement inside MEM_SHARE Label 0x11 (VDEV_0x11, 16 KiB @ Guest IPA 0x40003000..0x40006FFF):
 *   - Cooperative BootShim mode (!directBoot):
 *       0x40003000..0x400031FF (512 B):  GH_WHP_REG_BLOCK (initial vCPU0 registers & status)
 *       0x40003200..0x40003FFF (3.5 KiB): Guest-to-Host diagnostic / test mailbox
 *       0x40004000..0x40006FFF (12 KiB): VirtIO-Blk DMA pool (offset >= GH_WHP_REG_BLOCK_RESERVED_SIZE)
 *   - Direct Native Linux Boot (directBoot):
 *       GH_WHP_REG_BLOCK is unused; full 0x40003000..0x40006FFF belongs to virtio-mmio@0 (dma_base 0x0).
 *
 * SPDX-License-Identifier: BSD-2-Clause-Patent
 */
#ifndef WHP_GUNYAH_SHARED_H_
#define WHP_GUNYAH_SHARED_H_

#include <stdint.h>

#define GH_WHP_GUEST_RAM_BASE        0x80000000ULL
#define GH_WHP_TRAMPOLINE_OFFSET     0x01F00000ULL /* 31 MiB inside 64 MiB parcel -> IPA 0x81F00000 */
#define GH_WHP_TRAMPOLINE_GPA        (GH_WHP_GUEST_RAM_BASE + GH_WHP_TRAMPOLINE_OFFSET)
#define GH_WHP_TRAMPOLINE_SIZE       0x00010000ULL /* 64 KiB RM image window */
#define GH_WHP_DTB_OFFSET            0x02000000ULL /* 32 MiB -> IPA 0x82000000 */
#define GH_WHP_MIN_RAM_SIZE          0x04000000ULL /* 64 MiB */

#define GH_WHP_REG_BLOCK_GPA           0x40003000ULL /* MEM_SHARE Label 0x11 (VDEV_0x11 + 0x0) */
#define GH_WHP_REG_BLOCK_RESERVED_SIZE 0x00001000ULL /* First 4 KiB page reserved when BootShim active */
#define GH_WHP_REG_BLOCK_MAGIC         0x52504857U   /* "WHPR" LE */
#define GH_WHP_REG_BLOCK_VERSION     1U

#define GH_WHP_REG_FLAG_SET_MMU      (1U << 0)
#define GH_WHP_REG_FLAG_SET_VBAR     (1U << 1)
#define GH_WHP_REG_FLAG_SET_SP       (1U << 2)
#define GH_WHP_REG_FLAG_PASS_DTB_X0  (1U << 3) /* Keep Gunyah RM incoming x0 (DTB) */

#pragma pack(push, 1)
typedef struct _GH_WHP_REG_BLOCK {
    uint32_t Magic;          /* +0x000: "WHPR" (0x52504857) */
    uint32_t Version;        /* +0x004: 1 */
    uint32_t Flags;          /* +0x008: GH_WHP_REG_FLAG_* */
    uint32_t Active;         /* +0x00C: Set to 1 by Guest Trampoline on entry */
    uint64_t Pc;             /* +0x010: Target Guest Entry PC (WHvArm64RegisterPc) */
    uint64_t SpEl1;          /* +0x018: Target SP_EL1 (WHvArm64RegisterSp / SpEl1) */
    uint64_t Pstate;         /* +0x020: Target PSTATE */
    uint64_t SctlrEl1;       /* +0x028 */
    uint64_t TcrEl1;         /* +0x030 */
    uint64_t Ttbr0El1;       /* +0x038 */
    uint64_t Ttbr1El1;       /* +0x040 */
    uint64_t MairEl1;        /* +0x048 */
    uint64_t VbarEl1;        /* +0x050 */
    uint64_t IncomingDtbPa;  /* +0x058: Written by Trampoline = incoming RM x0 */
    uint64_t X[31];          /* +0x060..+0x157: X0..X30 */
    uint64_t Reserved[21];   /* +0x158..+0x1FF: Pad to 512 bytes */
} GH_WHP_REG_BLOCK;
#pragma pack(pop)

#ifdef _MSC_VER
C_ASSERT(sizeof(GH_WHP_REG_BLOCK) == 512);
#else
_Static_assert(sizeof(GH_WHP_REG_BLOCK) == 512, "GH_WHP_REG_BLOCK must be 512 bytes");
#endif

#endif /* WHP_GUNYAH_SHARED_H_ */
