#!/usr/bin/env python3
"""
patch_qcpmicglink_v2014.py — Fail-closed builder & Unicorn ARM64 verifier for
qcpmicglink8480.sys v685.13804.20.14 (NP05J SM8750P Battery Stability Release).

Preserves 100% of v685.13804.20.12 SM8750 ADSP ChargerPD + UCM-UCSI + SSR +
FastShutdown (0x9F) + IOCTL 0x80092048 (BC_RAW) patches, and adds 5 verified
root-cause battery stability fixes on top:

  1. Event 521 Bug 1B (VA 0x14000472c, off 0x03b2c -> hook_rx_op00_hdr):
     Strict 3-field header check on CommData[0].Buffer (x20) for opcode 0x00:
       [x20,#0x0]==0x800a (MSG_OWNER_BC), [x20,#0x4]==1 (MSG_TYPE_REQ_RESP), [x20,#0x8]==0.
     Prevents zeroed CommData[0].Buffer on stale RX_EVENT from overwriting batt_id -> 0.
  2. Event 521 Bug 1A (VA 0x140005508, off 0x04908 -> hook_senddata_clear_events):
     Calls ntoskrnl!KeClearEvent(0x14002c880 [RX_EVENT]) and KeClearEvent(0x14002c8e0 [TX_DONE])
     inside PmicGlink_SendData right before glink_tx (0x140005538).
     (Note: opcode 0x47 BC_SHUTDOWN_NOTIFY remains MSG_TYPE_NOTIFY w4=0 because ADSP does not
     reply and PmicGlink_RetrieveRxData has no opcode 0x47 handler; pre-TX event clearing ensures
     zero stale signal bleed.)
  3. Event 521 Cache Amplifier (VA 0x140011bf0, off 0x10ff0 -> hook_get_tag_cache):
     Never serve batt_id == 0 from the 500ms GET_TAG cache; fall through to query ADSP.
  4. 13% -> 42% SoC^2 Jump & g_Np05jBc Race (hook_batt_ext + hook_retrieve_rx_op30):
     - Remove buggy [x19,#0x28] (RemainingCapacity) fallback in .Lscale_soc: always use
       FullChargedCapacity ([x19,#0x48]), falling back to DesignedCapacity ([x19,#0x44])
       if 0/0xFFFFFFFF, else skip rescaling.
     - Dedicated CapSlot at g_Np05jBc+0x40..+0x4c (CapPropId/CapValue/CapRetCode/CapSeq) for
       hook_batt_ext (opcode 0x30, prop 4) isolated from IOCTL 0x80092048 RawSlot (+0x18..+0x24, +0x38),
       with RawInFlight flag at g_Np05jBc+0x50 so concurrent BC_RAW callers never race.
  5. 2x FullChargedCapacity (61,877 vs 31,160 mWh) & RemainingCap Safeguard:
     - VA 0x140004950 (off 0x03d50 -> hook_rx_op09_fcc): if DesignCap valid and
       FCC > DesignCap + (DesignCap >> 1), halve FCC >>= 1 before storing [x19,#0x48].
     - VA 0x140004678 (off 0x03a78 -> hook_rx_op01_remcap) + hook_batt_ext skip path:
       if FCC valid and RemainingCap > FCC + (FCC >> 2), halve RemainingCap >>= 1.

Outputs complete signed driver package to /home/antigravity/np05j-woa/out/qcpmicglink_v2013/
(NEVER modifies extracted/ or Stage4_SubsysPilAudioPower/QcPmicGlink8480_WHQL/).
"""
from __future__ import annotations

import hashlib
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path("/home/antigravity/np05j-woa")
PY_DEPS = str(ROOT / "scratch" / "v30" / "py")
if PY_DEPS not in sys.path:
    sys.path.insert(0, PY_DEPS)
sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))

import capstone
import pefile
import unicorn as uc
from unicorn import arm64_const as arm
from build_cat_v2 import build_signed_cat_v2, flat_sha256  # noqa: E402

CERT_DIR = ROOT / "out" / "testsign_certs"
BACKUP_ORIG_SYS = ROOT / "extracted" / "backups" / "qcpmicglink8480.sys.orig"
STAGE4_INF = (
    ROOT
    / "out"
    / "np05j_driver_staging"
    / "Stage4_SubsysPilAudioPower"
    / "QcPmicGlink8480_WHQL"
    / "qcpmicglink8480.inf"
)
OUT_DIR = ROOT / "out" / "qcpmicglink_v2014"

DRIVER_VER_STR = "685.13804.20.14"
DRIVER_DATE_VER = f"12/22/2026,{DRIVER_VER_STR}"
VER_MS_NEW = (685 << 16) | 13804   # 0x02AD35EC
VER_LS_NEW = (20 << 16) | 14       # 0x0014000D

IMAGE_BASE = 0x140000000
DATA_VSIZE_ORIG = 0x5918
DATA_VSIZE_NEW = 0x59C0
FOTHK_CAVE_FILE_OFF = 0x23500
FOTHK_CAVE_FILE_END = 0x24400

# All 12 base v20.12 binary patches (preserved verbatim)
PATCHES = [
    (0x22C48, b"soccp\x00", b"lpass\x00"),
    (0x22C50, b"PMIC_RTR_SOCCP_APPS\x00", b"PMIC_RTR_ADSP_APPS\x00\x00"),
    (0x22CC8, b"PMIC_LOGS_SOCCP_APPS\x00", b"PMIC_LOGS_ADSP_APPS\x00\x00"),
    # UCSI READ size compat (>= 4B) @ VA 0x140005d88
    (0x05188, b"\x60\x18\x4c\xfa\x61\x36\x00\x54", b"\x60\x18\x44\xfa\x63\x36\x00\x54"),
    # PAN_EN port_index = 0 @ VA 0x1400039ec
    (0x02DEC, b"\x28\x19\x00\x33", b"\x08\x00\x80\x52"),
    # UCSI_NOTIFY receiver=1 APSS forwarding @ VA 0x1400025d8
    (0x019D8, b"\xb8\x01\x00\x34", b"\x0d\x00\x00\x14"),
    # 12B QCOM_CHARGE_LIMIT_REQ (IOCTL 0x80092044) @ VA 0x140005ccc
    (0x050CC, b"\x60\x18\x44\xfa", b"\x60\x18\x4c\xfa"),
    # Always transmit SET_STATUS_NOTIFY_CRITERIA (opcode 4) @ VA 0x140005aec
    (0x04EEC, b"\xa0\x01\x00\x54", b"\x0d\x00\x00\x14"),
    # SendData TX/RX timeout 900ms -> 2000ms (#0x2d -> #0x64) @ VA 0x1400056c0 & 0x1400057ec
    (0x04AC0, b"\x9f\xb6\x00\x71", b"\x9f\x92\x01\x71"),
    (0x04BEC, b"\xbf\xb6\x00\x71", b"\xbf\x92\x01\x71"),
    # GLink-up settle delay 50ms -> 2500ms @ VA 0x140003d08
    (0x03108, b"\xe0\x5e\xf8\xff\xff\xff\xff\xff", b"\xc0\x87\x82\xfe\xff\xff\xff\xff"),
    # S5/Restart 0x9F fixes: PowerManaged=WdfFalse @ VA 0x140030430, PurgeSynchronously @ VA 0x14002fa0c
    (0x29230, b"\x01\x00\x00\x00\x02\x00\x00\x00", b"\x01\x00\x00\x00\x00\x00\x00\x00"),
    (0x2880C, b"\x08\x71\x42\xf9", b"\x08\x91\x42\xf9"),
    # Modern Standby callback (0x14000dbb0) @ VA 0x14000dc28 (off 0x0D028):
    # Skip SC8480XP SOCCP-only GIO WR (owner=0x8011, opcode=0x91, param=0x00030150, WaitForResp=1)
    # which SM8750P ADSP ChargerPD does not implement and stalled PopBroadcastPowerSetting for 3.21-3.23s!
    # Replace `bl #0x140009c60` (0e f0 ff 97) with `mov w0, #0` (00 00 80 52, STATUS_SUCCESS).
    (0x0D028, b"\x0e\xf0\xff\x97", b"\x00\x00\x80\x52"),
]

# Hook call/branch sites (A..I from v20.12 + J..N new in v20.13)
HOOK_SITES: dict[str, tuple[int, int, bytes]] = {
    # sec_name: (file_off, rva, orig_bytes)
    ".hook_a": (0x0400C, 0x04C0C, bytes.fromhex("21390054")),  # b.ne #0x140005330
    ".hook_b": (0x11714, 0x12314, bytes.fromhex("85cdff97")),  # bl #0x140005928
    ".hook_c": (0x28430, 0x2F630, bytes.fromhex("e0013fd6")),  # blr x15 (WdfDeviceAssignS0IdleSettings)
    ".hook_d": (0x03C60, 0x04860, bytes.fromhex("030680d2")),  # mov x3, #0x30
    ".hook_e": (0x0AC00, 0x0B800, bytes.fromhex("4ae8ff9711000014")),  # bl 0x140005928; b 0x14000b848
    ".hook_f": (0x0ADAC, 0x0B9AC, bytes.fromhex("dfe7ff97480380b9030680d2f703002a")),
    ".hook_g": (0x02F7C, 0x03B7C, bytes.fromhex("6b070094")),  # bl #0x140005928
    ".hook_h": (0x02F84, 0x03B84, bytes.fromhex("9ba77939")),  # ldrb w27, [x28, #0xe69]
    ".hook_i": (0x11924, 0x12524, bytes.fromhex("a80000b0")),  # adrp x8, #0x140027000
    # --- NEW v20.13 hooks ---
    ".hook_j": (0x03B2C, 0x0472C, bytes.fromhex("880a40b9")),  # ldr w8, [x20, #8]   (Fix 1: op00 hdr)
    ".hook_k": (0x04908, 0x05508, bytes.fromhex("080100f0")),  # adrp x8, #0x140028000 (Fix 2: clear events)
    ".hook_l": (0x10FF0, 0x11BF0, bytes.fromhex("890200b5")),  # cbnz x9, #0x140011c40 (Fix 3: GET_TAG cache)
    ".hook_m": (0x03D50, 0x04950, bytes.fromhex("684a00b9")),  # str w8, [x19, #0x48]  (Fix 5A: op09 2x FCC)
    ".hook_n": (0x03A78, 0x04678, bytes.fromhex("682a00b9")),  # str w8, [x19, #0x28]  (Fix 5B: op01 2x RemCap)
}

CAVE_LAYOUT: dict[str, tuple[int, int, int]] = {
    # sec_name: (file_off, rva, max_len)
    ".hook_rx":      (0x23500, 0x24100, 0x0C0),
    ".hook_batt":    (0x235C0, 0x241C0, 0x180),
    ".hook_s0idle":  (0x23740, 0x24340, 0x020),
    ".hook_ucsi11":  (0x23760, 0x24360, 0x0A0),
    ".hook_ucsi_rd": (0x23800, 0x24400, 0x140),
    ".hook_ucsi_wr": (0x23940, 0x24540, 0x1C0),
    ".hook_batt_ext":(0x23B00, 0x24700, 0x200),
    ".hook_ssr":     (0x23D00, 0x24900, 0x100),
    ".hook_bc_raw":  (0x23E00, 0x24A00, 0x200),  # strictly < 0x24c00!
    ".hook_v2013":   (0x24000, 0x24C00, 0x400),  # 1,024B zeroed fothk slack!
}

ARM64_V2013_ASM = r"""
.arch armv8.3-a

.section .hook_a, "ax"
    b.ne    hook_retrieve_rx_op30

.section .hook_b, "ax"
    bl      hook_batt_get_status

.section .hook_c, "ax"
    bl      hook_s0idle_disable

.section .hook_d, "ax"
    b       hook_retrieve_rx_ucsi11

.section .hook_e, "ax"
    bl      hook_ucsi_write
    b       ucsi_write_epilogue

.section .hook_f, "ax"
    bl      hook_ucsi_read
    mov     w23, w0
    cbz     w23, ucsi_read_log_ok
    b       ucsi_read_epilogue

.section .hook_g, "ax"
    bl      hook_ssr_ucsi_replay

.section .hook_h, "ax"
    bl      hook_ssr_invalidate_cache

.section .hook_i, "ax"
    b       hook_ioctl_bc_raw

.section .hook_j, "ax"
    b       hook_rx_op00_hdr

.section .hook_k, "ax"
    bl      hook_senddata_clear_events

.section .hook_l, "ax"
    b       hook_get_tag_cache

.section .hook_m, "ax"
    bl      hook_rx_op09_fcc

.section .hook_n, "ax"
    bl      hook_rx_op01_remcap

/* ============================================================================
 * .hook_rx (VA 0x140024100): ADSP MSG_OWNER_BC (0x800A) opcodes 0x30..0x33 RX
 * ============================================================================ */
.section .hook_rx, "ax"
.global hook_retrieve_rx_op30
hook_retrieve_rx_op30:
    sub     w8, w21, #0x30
    cmp     w8, #3
    b.hi    ret_default

    add     x8, x21, x21, lsl #1
    add     x24, x19, x8, lsl #3
    ldr     x22, [x24, #0x1600]
    cbz     x22, ret_default
    ldr     w8, [x22, #0x8]
    cmp     w8, w21
    b.ne    ret_default

    /* Acquire ctx->Lock ([x19 + 0xb30]) using stock WDF + CFG dispatch sequence */
    adrp    x23, PAGE_27000
    ldr     x8, [x23, #0x878]
    adrp    x20, PAGE_27000
    ldr     x0, [x20, #0x8a8]
    ldr     x1, [x19, #0xb30]
    ldr     x15, [x8, #0x9e0]
    adrp    x16, PAGE_25000
    ldr     x16, [x16, #0x250]
    blr     x16
    blr     x15

    mov     w27, #0xc0000001
    ldrh    w8, [x24, #0x1608]
    cmp     w8, #0x18
    b.lo    shared_clear_release
    ldr     w8, [x22, #0x8]
    cmp     w8, w21
    b.ne    shared_clear_release

    ldr     w9, [x22, #0x0c]
    ldr     w10, [x22, #0x10]
    ldr     w11, [x22, #0x14]
    adrp    x12, PAGE_2C000
    add     x12, x12, #0x940
    b       hook_rx_op30_store

/* ============================================================================
 * .hook_batt (VA 0x1400241C0): Battery Status Rate uW->mW + Sign + SoC Bridge
 * ============================================================================ */
.section .hook_batt, "ax"
.global hook_batt_get_status
hook_batt_get_status:
    pacibsp
    stp     x29, x30, [sp, #-0x50]!
    stp     x19, x20, [sp, #0x10]
    stp     x21, x22, [sp, #0x20]
    mov     x29, sp

    mov     x19, x0
    bl      PmicGlink_SyncSendReceive
    mov     w20, w0
    tbnz    w20, #31, hook_batt_done

    /* Fix ADSP Rate ([x19, #0x30]): SM8750 ADSP reports uW -> convert uW -> mW
     * unconditionally for every non-sentinel value, then align sign with PowerState. */
    ldr     w8, [x19, #0x30]
    mov     w9, #0x80000000
    cmp     w8, w9
    b.eq    .Lrate_done
    mov     w11, #1000
    sdiv    w8, w8, w11
.Lrate_sign:
    ldr     w9, [x19, #0x24]
    tst     w9, #2
    b.eq    .Lchk_charging
    cmp     w8, #0
    cneg    w8, w8, gt
    b       .Lstore_rate
.Lchk_charging:
    tst     w9, #4
    b.eq    .Lstore_rate
    cmp     w8, #0
    cneg    w8, w8, lt
.Lstore_rate:
    str     w8, [x19, #0x30]
.Lrate_done:
    b       hook_batt_ext

.global hook_batt_done
hook_batt_done:
    mov     w0, w20
    ldp     x21, x22, [sp, #0x20]
    ldp     x19, x20, [sp, #0x10]
    ldp     x29, x30, [sp], #0x50
    autibsp
    ret

/* ============================================================================
 * .hook_batt_ext (VA 0x140024700): Dedicated CapSlot + Fixed .Lscale_soc
 * ============================================================================ */
.section .hook_batt_ext, "ax"
.global hook_batt_ext
hook_batt_ext:
    /* 5-second cache TTL on Android BC_BATTERY_STATUS_GET (opcode=0x30, prop_id=4) using
     * KUSER_SHARED_DATA.InterruptTime (0xFFFFF78000000008, 100ns ticks; 5s = 0x02FAF080).
     * g_Np05jBc (0x14002c940) layout:
     *   +0x18..+0x24, +0x38: RawSlot (IOCTL 0x80092048)
     *   +0x28 LastPowerState, +0x2C CachedSoc, +0x30 LastTick64
     *   +0x40 CapPropId, +0x44 CapValue, +0x48 CapRetCode, +0x4C CapSeq (DEDICATED to hook_batt_ext!)
     *   +0x50 RawInFlight */
    adrp    x21, PAGE_2C000
    add     x21, x21, #0x940

    movz    x14, #0x0008
    movk    x14, #0xf780, lsl #32
    movk    x14, #0xffff, lsl #48
    ldr     x15, [x14]
    ldr     x10, [x21, #0x30]
    cbz     x10, .Lquery_op30
    ldr     w11, [x19, #0x24]
    ldr     w12, [x21, #0x28]
    cmp     w11, w12
    b.ne    .Lquery_op30
    sub     x13, x15, x10
    movz    x12, #0xf080
    movk    x12, #0x02fa, lsl #16
    cmp     x13, x12
    b.hi    .Lquery_op30
    ldr     w9, [x21, #0x2c]
    mov     w10, #10000
    cmp     w9, w10
    b.ls    .Lscale_soc

.Lquery_op30:
    /* Build 24B opcode=0x30, prop=4 request on per-thread stack [sp, #0x30..#0x47] */
    add     x2, sp, #0x30
    mov     w8, #0x800a
    mov     w9, #1
    stp     w8, w9, [x2, #0x00]
    mov     w10, #0x30
    stp     w10, wzr, [x2, #0x08]
    mov     w11, #4
    stp     w11, wzr, [x2, #0x10]

    dmb     ishld
    ldr     w22, [x21, #0x4c]       /* CapSeq snapshot (dedicated slot!) */

    mov     x0, x19
    mov     w1, #0x30
    mov     x3, #0x18
    mov     w4, #1
    bl      PmicGlink_SendData

    cbnz    w0, .Lskip_scale_clamp
    dmb     ishld
    ldr     w8, [x21, #0x4c]        /* CapSeq */
    cmp     w8, w22
    b.eq    .Lskip_scale_clamp
    ldr     w8, [x21, #0x48]        /* CapRetCode */
    cbnz    w8, .Lskip_scale_clamp
    ldr     w8, [x21, #0x40]        /* CapPropId */
    cmp     w8, #4
    b.ne    .Lskip_scale_clamp
    ldr     w9, [x21, #0x44]        /* CapValue (centi-percent 0..10000) */
    mov     w10, #10000
    cmp     w9, w10
    b.hi    .Lskip_scale_clamp

    /* Update 5s SOC cache */
    movz    x14, #0x0008
    movk    x14, #0xf780, lsl #32
    movk    x14, #0xffff, lsl #48
    ldr     x15, [x14]
    ldr     w11, [x19, #0x24]
    str     w11, [x21, #0x28]
    str     w9,  [x21, #0x2c]
    str     x15, [x21, #0x30]

.global hook_batt_scale_soc
hook_batt_scale_soc:
.Lscale_soc:
    /* Fix 4A: NEVER fall back to RemainingCapacity ([x19, #0x28])!
     * Always scale against FullChargedCapacity ([x19, #0x48]); if 0 or 0xFFFFFFFF,
     * fall back to DesignedCapacity ([x19, #0x44]); if still 0 or 0xFFFFFFFF, skip. */
    ldr     w11, [x19, #0x48]       /* FullChargedCapacity */
    cbz     w11, .Ltry_design_cap
    cmn     w11, #1
    b.ne    .Lhave_fcc
.Ltry_design_cap:
    ldr     w11, [x19, #0x44]       /* DesignedCapacity */
    cbz     w11, hook_batt_done
    cmn     w11, #1
    b.eq    hook_batt_done
.Lhave_fcc:
    mov     x12, #5000
    umaddl  x8, w11, w9, x12
    mov     x13, #10000
    udiv    x8, x8, x13

    cbz     w9, .Lchk_max
    cmp     w8, #0
    cinc    w8, w8, eq
.Lchk_max:
    uxtw    x11, w11
    cmp     x8, x11
    csel    x8, x11, x8, hi
    str     w8, [x19, #0x28]
    b       hook_batt_done

.Lskip_scale_clamp:
    /* Fix 5B safeguard when SoC scaling is skipped: halve any 2x RemainingCapacity > 1.25*FCC */
    ldr     w8, [x19, #0x28]
    bl      hook_rx_op01_remcap
    b       hook_batt_done

/* ============================================================================
 * .hook_s0idle (VA 0x140024340): Disable S0 Idle D3
 * ============================================================================ */
.section .hook_s0idle, "ax"
.global hook_s0idle_disable
hook_s0idle_disable:
    mov     w8, #1                  /* IdleDoNotAllowUserControl (1) */
    str     w8, [x2, #0x10]         /* UserControlOfIdleSettings */
    str     wzr, [x2, #0x14]        /* Enabled = WdfFalse (0) */
    br      x15

/* ============================================================================
 * .hook_ucsi11 (VA 0x140024360): Spinlock-Protected UCSI_READ 0x11 Copy
 * ============================================================================ */
.section .hook_ucsi11, "ax"
.global hook_retrieve_rx_ucsi11
hook_retrieve_rx_ucsi11:
    adrp    x24, PAGE_27000
    ldr     x8, [x24, #0x878]
    adrp    x23, PAGE_27000
    ldr     x0, [x23, #0x8a8]
    ldr     x1, [x19, #0xb30]
    ldr     x15, [x8, #0x9e0]
    adrp    x16, PAGE_25000
    ldr     x16, [x16, #0x250]
    blr     x16
    blr     x15

    mov     w27, #0xc0000001
    ldr     x9, [x20, #0x1600]
    cbz     x9, .Lucsi11_notfound
    ldrh    w8, [x20, #0x1608]
    cmp     w8, #0x40
    b.lo    .Lucsi11_clear_release
    ldr     w8, [x9, #0x8]
    cmp     w8, w21
    b.ne    .Lucsi11_clear_release

    add     x13, x9, #0x0c
    add     x12, x19, #0xe70
    ldp     x10, x11, [x13, #0x00]
    stp     x10, x11, [x12, #0x00]
    ldp     x10, x11, [x13, #0x10]
    stp     x10, x11, [x12, #0x10]
    ldp     x10, x11, [x13, #0x20]
    stp     x10, x11, [x12, #0x20]
    ldr     w27, [x9, #0x3c]

.Lucsi11_clear_release:
    b       ret_ucsi11_locked_zero

.Lucsi11_notfound:
    ldr     x0, [x23, #0x8a8]
    ldr     x8, [x24, #0x878]
    ldr     x1, [x19, #0xb30]
    ldr     x15, [x8, #0x9e8]
    adrp    x16, PAGE_25000
    ldr     x16, [x16, #0x250]
    blr     x16
    blr     x15
    b       ret_default

/* ============================================================================
 * .hook_ucsi_wr (VA 0x140024540): UCSI_WRITE Retry + PPM_RESET CCI Poll
 * ============================================================================ */
.section .hook_ucsi_wr, "ax"
.global hook_ucsi_write
hook_ucsi_write:
    pacibsp
    stp     x29, x30, [sp, #-0x10]!
    mov     x29, sp
    bl      hook_ucsi_write_core
    cbz     x22, .Lucsi_wr_out
    str     xzr, [x22]
.Lucsi_wr_out:
    ldp     x29, x30, [sp], #0x10
    autibsp
    ret

.global hook_ucsi_write_core
hook_ucsi_write_core:
    pacibsp
    stp     x29, x30, [sp, #-0x50]!
    stp     x19, x20, [sp, #0x10]
    stp     x21, x22, [sp, #0x20]
    stp     x23, x24, [sp, #0x30]
    mov     x29, sp

    mov     x19, x0
    mov     w20, w1
    mov     x21, x2
    mov     x22, x3

    bl      PmicGlink_SyncSendReceive
    cbz     w0, .Lucsi_wr_sent

    ldrb    w8, [x19, #0xe69]
    cbz     w8, .Lucsi_wr_err
    mov     x0, x19
    mov     w1, w20
    mov     x2, x21
    mov     x3, x22
    bl      PmicGlink_SyncSendReceive
    cbz     w0, .Lucsi_wr_sent

.Lucsi_wr_err:
    tbnz    w0, #31, .Lucsi_wr_done
    movz    w0, #0x00b5
    movk    w0, #0xc000, lsl #16
    b       .Lucsi_wr_done

.Lucsi_wr_sent:
    cmp     x22, #0x10
    b.lo    .Lucsi_wr_ok
    ldrb    w8, [x21, #0x08]
    cmp     w8, #1
    b.ne    .Lucsi_wr_ok
    ldrb    w8, [x19, #0xe69]
    cbz     w8, .Lucsi_wr_ok

    movn    x8, #0x423f
    movk    x8, #0xfff0, lsl #16
    str     x8, [sp, #0x40]
    mov     w8, #0x30
    str     w8, [sp, #0x48]
    mov     w23, #0
    mov     w24, #10

.Lucsi_wr_poll_loop:
    mov     w0, #0
    mov     w1, #0
    add     x2, sp, #0x40
    adrp    x8, PAGE_25000
    ldr     x8, [x8, #0x1f0]
    blr     x8
    add     w23, w23, #1

    ldrb    w8, [x19, #0xe69]
    cbz     w8, .Lucsi_wr_ok

    mov     x0, x19
    movz    w1, #0x2008
    movk    w1, #0x8033, lsl #16
    add     x2, sp, #0x48
    mov     x3, #4
    bl      PmicGlink_SyncSendReceive
    cbnz    w0, .Lucsi_wr_rd_fail

    ldr     w8, [x19, #0xe74]
    tbnz    w8, #27, .Lucsi_wr_ok
    b       .Lucsi_wr_chk_budget

.Lucsi_wr_rd_fail:
    add     w23, w23, #19
    mov     w24, #1

.Lucsi_wr_chk_budget:
    cmp     w23, #40
    b.hs    .Lucsi_wr_ok
    subs    w24, w24, #1
    b.gt    .Lucsi_wr_poll_loop

    mov     w24, #10
    mov     x0, x19
    mov     w1, w20
    mov     x2, x21
    mov     x3, x22
    bl      PmicGlink_SyncSendReceive
    cbz     w0, .Lucsi_wr_poll_loop
    add     w23, w23, #19
    cmp     w23, #40
    b.lo    .Lucsi_wr_poll_loop

.Lucsi_wr_ok:
    mov     w0, #0

.Lucsi_wr_done:
    ldp     x23, x24, [sp, #0x30]
    ldp     x21, x22, [sp, #0x20]
    ldp     x19, x20, [sp, #0x10]
    ldp     x29, x30, [sp], #0x50
    autibsp
    ret

/* ============================================================================
 * .hook_ucsi_rd (VA 0x140024400): UCSI_READ Retry + Locked Copy
 * ============================================================================ */
.section .hook_ucsi_rd, "ax"
.global hook_ucsi_read
hook_ucsi_read:
    pacibsp
    stp     x29, x30, [sp, #-0x30]!
    stp     x19, x20, [sp, #0x10]
    stp     x21, x22, [sp, #0x20]
    mov     x29, sp

    mov     x19, x0
    mov     w20, w1
    mov     x21, x2
    mov     x22, x3

    bl      PmicGlink_SyncSendReceive
    cbz     w0, .Lucsi_rd_ok

    ldrb    w8, [x19, #0xe69]
    cbz     w8, .Lucsi_rd_err
    mov     x0, x19
    mov     w1, w20
    mov     x2, x21
    mov     x3, x22
    bl      PmicGlink_SyncSendReceive
    cbz     w0, .Lucsi_rd_ok

.Lucsi_rd_err:
    tbnz    w0, #31, .Lucsi_rd_zero_len
    movz    w0, #0x00b5
    movk    w0, #0xc000, lsl #16
.Lucsi_rd_zero_len:
    str     xzr, [x24]
    b       .Lucsi_rd_done

.Lucsi_rd_ok:
    adrp    x9, PAGE_27000
    ldr     x8, [x9, #0x878]
    ldr     x0, [x9, #0x8a8]
    ldr     x1, [x19, #0xb30]
    ldr     x15, [x8, #0x9e0]
    adrp    x16, PAGE_25000
    ldr     x16, [x16, #0x250]
    blr     x16
    blr     x15

    add     x12, x19, #0xe70
    ldp     x8, x9, [x12, #0x00]
    stp     x8, x9, [x25, #0x00]
    ldp     x8, x9, [x12, #0x10]
    stp     x8, x9, [x25, #0x10]
    ldp     x8, x9, [x12, #0x20]
    stp     x8, x9, [x25, #0x20]

    adrp    x9, PAGE_27000
    ldr     x8, [x9, #0x878]
    ldr     x0, [x9, #0x8a8]
    ldr     x1, [x19, #0xb30]
    ldr     x15, [x8, #0x9e8]
    adrp    x16, PAGE_25000
    ldr     x16, [x16, #0x250]
    blr     x16
    blr     x15

    mov     x8, #0x30
    str     x8, [x24]
    mov     w0, #0

.Lucsi_rd_done:
    ldp     x21, x22, [sp, #0x20]
    ldp     x19, x20, [sp, #0x10]
    ldp     x29, x30, [sp], #0x30
    autibsp
    ret

/* ============================================================================
 * .hook_ssr (VA 0x140024900): SSR UCSI Replay + Cache Invalidation
 * ============================================================================ */
.section .hook_ssr, "ax"
.global hook_ssr_ucsi_replay
hook_ssr_ucsi_replay:
    pacibsp
    stp     x29, x30, [sp, #-0x20]!
    stp     x19, x20, [sp, #0x10]
    mov     x29, sp

    bl      hook_ucsi_write_core
    mov     w19, w0

    adrp    x8, PAGE_2C000
    add     x9, x8, #0x688
    stp     xzr, xzr, [x9, #0x00]
    stp     xzr, xzr, [x9, #0x10]
    stp     xzr, xzr, [x9, #0x20]

    add     x9, x8, #0x940
    str     xzr, [x9, #0x30]

    mov     w0, w19
    ldp     x19, x20, [sp, #0x10]
    ldp     x29, x30, [sp], #0x20
    autibsp
    ret

.global hook_ssr_invalidate_cache
hook_ssr_invalidate_cache:
    adrp    x9, PAGE_2C000
    add     x9, x9, #0x940
    str     xzr, [x9, #0x30]
    ldrb    w27, [x28, #0xe69]
    ret

/* ============================================================================
 * .hook_bc_raw (VA 0x140024A00; core @ 0x140024A70): IOCTL 0x80092048 BC_RAW
 * ============================================================================ */
.section .hook_bc_raw, "ax"
.global hook_ioctl_bc_raw
hook_ioctl_bc_raw:
    movz    w8, #0x2048
    movk    w8, #0x8009, lsl #16    /* IOCTL_NP05J_PMIC_BC_RAW = 0x80092048 */
    cmp     w22, w8
    b.eq    .Lbc_raw_match
    adrp    x8, PAGE_27000
    b       ioctl_dispatch_resume

.Lbc_raw_match:
    ldrb    w8, [x21, #0xe69]
    cbnz    w8, .Lbc_raw_chk_buf
    movz    w20, #0x00a3
    movk    w20, #0xc000, lsl #16   /* STATUS_DEVICE_NOT_READY */
    b       ioctl_complete

.Lbc_raw_chk_buf:
    cbz     x26, .Lbc_raw_inval
    cmp     x24, #0x10
    b.ne    .Lbc_raw_inval
    cbz     x19, .Lbc_raw_inval
    ldr     x8, [sp, #0x70]
    cmp     x8, #0x10
    b.lo    .Lbc_raw_inval

    mov     x0, x21
    mov     x1, x26
    mov     x2, x19
    add     x3, sp, #0x50
    bl      hook_bc_raw_core
    mov     w20, w0
    b       ioctl_complete

.Lbc_raw_inval:
    movz    w20, #0x000d
    movk    w20, #0xc000, lsl #16   /* STATUS_INVALID_PARAMETER */
    b       ioctl_complete

.global hook_bc_raw_core
hook_bc_raw_core:
    pacibsp
    stp     x29, x30, [sp, #-0x60]!
    stp     x19, x20, [sp, #0x10]
    stp     x21, x22, [sp, #0x20]
    stp     x23, x24, [sp, #0x30]
    mov     x29, sp

    mov     x19, x0
    mov     x20, x2
    mov     x21, x3
    ldp     w22, w8, [x1, #0x00]
    ldp     w9, w10, [x1, #0x08]

    cmp     w22, #0x47              /* BC_SHUTDOWN_NOTIFY (MSG_TYPE_NOTIFY, one-way) */
    b.ne    .Lbc_chk_op30

    add     x2, sp, #0x40
    mov     w11, #0x800a
    mov     w12, #2
    stp     w11, w12, [x2, #0x00]
    stp     w22, w10, [x2, #0x08]
    mov     x0, x19
    mov     w1, #0x47
    mov     x3, #0x10
    mov     w4, #0                  /* wait=0: one-way notify (no RetrieveRxData 0x47 case) */
    bl      PmicGlink_SendData
    cbz     w0, .Lbc_47_done
    tbnz    w0, #31, .Lbc_47_done
    movz    w0, #0x00b5
    movk    w0, #0xc000, lsl #16
.Lbc_47_done:
    stp     w22, wzr, [x20, #0x00]
    stp     wzr, w0,  [x20, #0x08]
    mov     x11, #0x10
    str     x11, [x21]
    b       .Lbc_ret

.Lbc_chk_op30:
    sub     w11, w22, #0x30
    cmp     w11, #3
    b.ls    .Lbc_do_req
    movz    w0, #0x000d
    movk    w0, #0xc000, lsl #16
    b       .Lbc_ret

.Lbc_do_req:
    add     x2, sp, #0x40
    mov     w11, #0x800a
    mov     w12, #1
    stp     w11, w12, [x2, #0x00]
    stp     w22, w8,  [x2, #0x08]
    stp     w9,  w10, [x2, #0x10]

    adrp    x23, PAGE_2C000
    add     x23, x23, #0x940        /* g_Np05jBc */
    dmb     ishld
    ldr     w24, [x23, #0x24]       /* RawSeq snapshot */
    mov     w11, #1
    str     w11, [x23, #0x50]       /* RawInFlight = 1 */
    dmb     ishst

    mov     x0, x19
    mov     w1, w22
    mov     x3, #0x18
    mov     w4, #1
    bl      PmicGlink_SendData
    cbz     w0, .Lbc_rx_chk
    tbnz    w0, #31, .Lbc_req_ret
    movz    w0, #0x00b5
    movk    w0, #0xc000, lsl #16
    b       .Lbc_req_ret

.Lbc_rx_chk:
    dmb     ishld
    ldr     w11, [x23, #0x24]
    cmp     w11, w24
    b.ne    .Lbc_rx_ok
    movz    w0, #0x00b5
    movk    w0, #0xc000, lsl #16
    b       .Lbc_req_ret

.Lbc_rx_ok:
    ldr     w8,  [x23, #0x38]
    ldr     w9,  [x23, #0x18]
    ldr     w10, [x23, #0x1c]
    ldr     w11, [x23, #0x20]
    stp     w8,  w9,  [x20, #0x00]
    stp     w10, w11, [x20, #0x08]
    mov     x12, #0x10
    str     x12, [x21]
    movz    w13, #0x0001
    movk    w13, #0xc000, lsl #16
    cmp     w11, #0
    csel    w0, wzr, w13, eq

.Lbc_req_ret:
    str     wzr, [x23, #0x50]       /* RawInFlight = 0 */
.Lbc_ret:
    ldp     x23, x24, [sp, #0x30]
    ldp     x21, x22, [sp, #0x20]
    ldp     x19, x20, [sp, #0x10]
    ldp     x29, x30, [sp], #0x60
    autibsp
    ret

/* ============================================================================
 * .hook_v2013 (VA 0x140024C00..0x140025000): All 5 v20.13 Stability Caves
 * ============================================================================ */
.section .hook_v2013, "ax"

/* Fix 1 (Event 521 Bug 1B): Strict 3-field header check on CommData[0].Buffer (x20) */
.global hook_rx_op00_hdr
hook_rx_op00_hdr:
    ldr     w8, [x20, #0x0]         /* hdr.owner */
    mov     w9, #0x800a             /* MSG_OWNER_BC */
    cmp     w8, w9
    b.ne    ret_default             /* 0x140005330 (*bRetrieved stays 0) */
    ldr     w8, [x20, #0x4]         /* hdr.type */
    cmp     w8, #1                  /* MSG_TYPE_REQ_RESP */
    b.ne    ret_default
    ldr     w8, [x20, #0x8]         /* hdr.opcode */
    cbnz    w8, ret_default         /* must be 0x00 */
    b       op00_hdr_ok             /* 0x140004734 */

/* Fix 2 (Event 521 Bug 1A): Clear stale RX_EVENT & TX_DONE before glink_tx */
.global hook_senddata_clear_events
hook_senddata_clear_events:
    pacibsp
    stp     x29, x30, [sp, #-0x10]!
    mov     x29, sp

    adrp    x8, PAGE_2C000
    add     x0, x8, #0x880          /* RX_EVENT (0x14002c880) */
    adrp    x8, PAGE_25000
    ldr     x8, [x8, #0x0a8]        /* ntoskrnl!KeClearEvent */
    blr     x8

    adrp    x8, PAGE_2C000
    add     x0, x8, #0x8e0          /* TX_DONE  (0x14002c8e0) */
    adrp    x8, PAGE_25000
    ldr     x8, [x8, #0x0a8]        /* ntoskrnl!KeClearEvent */
    blr     x8

    adrp    x8, PAGE_28000          /* Restore replaced insn @ 0x140005508 */
    ldp     x29, x30, [sp], #0x10
    autibsp
    ret

/* Fix 3 (Event 521 Cache Amplifier): Never serve batt_id == 0 from 500ms GET_TAG cache */
.global hook_get_tag_cache
hook_get_tag_cache:
    cbz     x9, get_tag_query_adsp  /* cold cache (last_tick == 0) */
    ldr     w8, [x21, #0x20]        /* cached ctx->BattMngrData.BattId.batt_id */
    cbz     w8, get_tag_query_adsp  /* batt_id == 0 -> bypass cache, query ADSP! */
    b       get_tag_cache_hit       /* 0x140011c40 */

/* Fix 4B (g_Np05jBc Race Isolation): Split CapSlot (+0x40..+0x4c) vs RawSlot (+0x18..+0x24,+0x38) */
.global hook_rx_op30_store
hook_rx_op30_store:
    /* Inputs: w21=Opcode (0x30..0x33), w9=PropId, w10=Value, w11=RetCode, x12=g_Np05jBc */
    cmp     w21, #0x30
    b.ne    .Lstore_raw_slot
    cmp     w9, #4                  /* NP05J_BC_PROP_BATT_CAPACITY */
    b.ne    .Lstore_raw_slot

    /* Dedicated hook_batt_ext CapSlot (+0x40..+0x4c) */
    str     w9,  [x12, #0x40]
    str     w10, [x12, #0x44]
    str     w11, [x12, #0x48]
    dmb     ishst
    ldr     w13, [x12, #0x4c]
    add     w13, w13, #1
    str     w13, [x12, #0x4c]

    /* Mirror to RawSlot ONLY if an IOCTL 0x80092048 BC_RAW request is in flight */
    ldr     w14, [x12, #0x50]
    cbz     w14, .Lrx30_store_done

.Lstore_raw_slot:
    str     w9,  [x12, #0x18]
    str     w10, [x12, #0x1c]
    str     w11, [x12, #0x20]
    str     w21, [x12, #0x38]
    dmb     ishst
    ldr     w13, [x12, #0x24]
    add     w13, w13, #1
    str     w13, [x12, #0x24]

.Lrx30_store_done:
    cmp     w11, #0
    csel    w27, wzr, w27, eq
    b       shared_clear_release    /* 0x1400045f8 */

/* Fix 5A (2x FullChargedCapacity): Normalize FCC > 1.5 * DesignCap -> FCC >>= 1 */
.global hook_rx_op09_fcc
hook_rx_op09_fcc:
    /* Inputs: x19=ctx ([x19,#0x44]=DesignCap), w8=raw FCC. Preserves x0..x7 (x1..x3 live!). */
    ldr     w9, [x19, #0x44]        /* DesignedCapacity */
    cbz     w9, .Lop09_store_fcc
    cmn     w9, #1                  /* DesignCap == 0xFFFFFFFF ? */
    b.eq    .Lop09_store_fcc
    cmn     w8, #1                  /* FCC == 0xFFFFFFFF ? */
    b.eq    .Lop09_store_fcc
    uxtw    x9, w9
    add     x10, x9, x9, lsr #1     /* x10 = DesignCap + (DesignCap >> 1) */
    uxtw    x9, w8
    cmp     x9, x10
    b.ls    .Lop09_store_fcc
    lsr     w8, w8, #1              /* FCC >>= 1 */
.Lop09_store_fcc:
    str     w8, [x19, #0x48]
    ret

/* Fix 5B (2x RemainingCapacity): Normalize RemainingCap > 1.25 * FCC -> RemainingCap >>= 1 */
.global hook_rx_op01_remcap
hook_rx_op01_remcap:
    /* Inputs: x19=ctx ([x19,#0x48]=FCC), w8=raw RemainingCap. Preserves x0..x7 (w1=0 live!). */
    ldr     w9, [x19, #0x48]        /* FullChargedCapacity */
    cbz     w9, .Lop01_store_rem
    cmn     w9, #1                  /* FCC == 0xFFFFFFFF ? */
    b.eq    .Lop01_store_rem
    cmn     w8, #1                  /* RemainingCap == 0xFFFFFFFF ? */
    b.eq    .Lop01_store_rem
    uxtw    x9, w9
    add     x10, x9, x9, lsr #2     /* x10 = FCC + (FCC >> 2) */
    uxtw    x9, w8
    cmp     x9, x10
    b.ls    .Lop01_store_rem
    lsr     w8, w8, #1              /* RemainingCap >>= 1 */
.Lop01_store_rem:
    str     w8, [x19, #0x28]
    ret
"""

LINKER_SCRIPT = """
ret_default = 0x140005330;
ret_ucsi11_locked_zero = 0x1400052e8;
shared_clear_release = 0x1400045f8;
op00_hdr_ok = 0x140004734;
get_tag_query_adsp = 0x140011bf4;
get_tag_cache_hit = 0x140011c40;
ucsi_write_epilogue = 0x14000b8bc;
ucsi_read_log_ok = 0x14000ba28;
ucsi_read_epilogue = 0x14000bb00;
ioctl_dispatch_resume = 0x140012528;
ioctl_complete = 0x140012744;
PmicGlink_SyncSendReceive = 0x140005928;
PmicGlink_SendData = 0x140005368;
PAGE_25000 = 0x140025000;
PAGE_27000 = 0x140027000;
PAGE_28000 = 0x140028000;
PAGE_2C000 = 0x14002c000;

SECTIONS {
    . = 0x140003b7c;
    .hook_g : { *(.hook_g) }
    . = 0x140003b84;
    .hook_h : { *(.hook_h) }
    . = 0x140004678;
    .hook_n : { *(.hook_n) }
    . = 0x14000472c;
    .hook_j : { *(.hook_j) }
    . = 0x140004860;
    .hook_d : { *(.hook_d) }
    . = 0x140004950;
    .hook_m : { *(.hook_m) }
    . = 0x140004c0c;
    .hook_a : { *(.hook_a) }
    . = 0x140005508;
    .hook_k : { *(.hook_k) }
    . = 0x14000b800;
    .hook_e : { *(.hook_e) }
    . = 0x14000b9ac;
    .hook_f : { *(.hook_f) }
    . = 0x140011bf0;
    .hook_l : { *(.hook_l) }
    . = 0x140012314;
    .hook_b : { *(.hook_b) }
    . = 0x140012524;
    .hook_i : { *(.hook_i) }
    . = 0x140024100;
    .hook_rx : { *(.hook_rx) }
    . = 0x1400241c0;
    .hook_batt : { *(.hook_batt) }
    . = 0x140024340;
    .hook_s0idle : { *(.hook_s0idle) }
    . = 0x140024360;
    .hook_ucsi11 : { *(.hook_ucsi11) }
    . = 0x140024400;
    .hook_ucsi_rd : { *(.hook_ucsi_rd) }
    . = 0x140024540;
    .hook_ucsi_wr : { *(.hook_ucsi_wr) }
    . = 0x140024700;
    .hook_batt_ext : { *(.hook_batt_ext) }
    . = 0x140024900;
    .hook_ssr : { *(.hook_ssr) }
    . = 0x140024a00;
    .hook_bc_raw : { *(.hook_bc_raw) }
    . = 0x140024c00;
    .hook_v2013 : { *(.hook_v2013) }
    . = 0x14002f630;
    .hook_c : { *(.hook_c) }
}
"""


def run_checked(cmd: list[str]) -> str:
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        print(f"[FAIL] {' '.join(cmd)}", file=sys.stderr)
        print(res.stdout, file=sys.stderr)
        print(res.stderr, file=sys.stderr)
        sys.exit(res.returncode)
    return res.stdout


def assemble_v2013_hooks(tdp: Path) -> tuple[dict[str, bytes], dict[str, int]]:
    asm_p = tdp / "v2013_hooks.s"
    obj_p = tdp / "v2013_hooks.o"
    lds_p = tdp / "v2013_hooks.ld"
    elf_p = tdp / "v2013_hooks.elf"

    asm_p.write_text(ARM64_V2013_ASM, encoding="utf-8")
    lds_p.write_text(LINKER_SCRIPT, encoding="utf-8")
    run_checked(["aarch64-linux-gnu-as", "-o", str(obj_p), str(asm_p)])
    run_checked(["ld.lld", "-T", str(lds_p), "-o", str(elf_p), str(obj_p)])

    # Extract symbol table VAs for exact Capstone & Unicorn verification
    nm_out = run_checked(["llvm-nm", "--defined-only", str(elf_p)])
    syms: dict[str, int] = {}
    for line in nm_out.splitlines():
        parts = line.split()
        if len(parts) >= 3:
            syms[parts[2]] = int(parts[0], 16)

    assert syms["hook_ioctl_bc_raw"] == 0x140024A00, f"hook_ioctl_bc_raw drifted: {syms['hook_ioctl_bc_raw']:#x}"
    assert syms["hook_bc_raw_core"] == 0x140024A70, f"hook_bc_raw_core drifted: {syms['hook_bc_raw_core']:#x}"

    out: dict[str, bytes] = {}
    for sec in tuple(HOOK_SITES.keys()) + tuple(CAVE_LAYOUT.keys()):
        bin_p = tdp / f"{sec.lstrip('.')}.bin"
        run_checked(["llvm-objcopy", "-O", "binary", f"--only-section={sec}", str(elf_p), str(bin_p)])
        out[sec] = bin_p.read_bytes()

    for sec, (_, _, orig) in HOOK_SITES.items():
        assert len(out[sec]) == len(orig), f"{sec} len {len(out[sec])} != {len(orig)}"
    for sec, (_, _, max_len) in CAVE_LAYOUT.items():
        assert len(out[sec]) <= max_len, f"{sec} overflow ({len(out[sec])}B > {max_len}B)!"

    return out, syms


def bump_version_resource_inplace(data: bytearray, ver_str: str, ver_ms: int, ver_ls: int) -> None:
    """
    Fail-closed in-place update of .rsrc VS_VERSION_INFO inside existing 0x400 RawSize:
      - VS_FIXEDFILEINFO FileVersionMS/LS & ProductVersionMS/LS -> ver_ms / ver_ls
      - StringTable FileVersion & ProductVersion -> ver_str ("685.13804.20.14")
      - Exact wLength, wValueLength, IMAGE_RESOURCE_DATA_ENTRY.Size updated (0x380 -> 0x390)
    """
    rsrc_off = 0x3D200
    rsrc_raw = 0x400
    vinfo_off = rsrc_off + 0x60  # 0x3d260

    # Verify pristine resource directory data entry & VS_FIXEDFILEINFO signature
    data_rva, data_sz = struct.unpack_from("<II", data, rsrc_off + 0x48)
    assert data_rva == 0x45060 and data_sz == 0x380, f"Unexpected .rsrc data entry: {data_rva:#x}, {data_sz:#x}"
    assert struct.unpack_from("<H", data, vinfo_off)[0] == 0x380, "Unexpected VS_VERSION_INFO wLength"
    vfi_off = vinfo_off + 0x28  # 0x3d288
    assert struct.unpack_from("<I", data, vfi_off)[0] == 0xFEEF04BD, "Missing VS_FIXEDFILEINFO signature"
    assert struct.unpack_from("<II", data, vfi_off + 8) == (0x02AD35EC, 0x00140000), "Unexpected orig FileVersion"
    assert struct.unpack_from("<II", data, vfi_off + 16) == (0x00060001, 0x1DB04001), "Unexpected orig ProductVersion"

    # Verify StringFileInfo & StringTable offsets and lengths
    sfi_off = 0x3D2BC
    st_off = 0x3D2E0
    assert struct.unpack_from("<H", data, sfi_off)[0] == 0x2E0
    assert struct.unpack_from("<H", data, st_off)[0] == 0x2BC

    # Verify FileVersion (0x3d39c) & ProductVersion (0x3d560) & VarFileInfo (0x3d59c)
    fv_off = 0x3D39C
    fv_end = 0x3D3D4
    pv_off = 0x3D560
    pv_end = 0x3D59C
    vfi_tail_off = 0x3D59C
    vfi_tail_end = 0x3D5E0

    assert struct.unpack_from("<HH", data, fv_off) == (0x38, 0x0C)
    assert data[fv_off + 6 : fv_off + 30] == "FileVersion\x00".encode("utf-16-le")
    assert data[fv_off + 32 : fv_end] == "1.0.0.11414\x00".encode("utf-16-le")

    assert struct.unpack_from("<HH", data, pv_off) == (0x3C, 0x0C)
    assert data[pv_off + 6 : pv_off + 36] == "ProductVersion\x00".encode("utf-16-le")
    assert data[pv_off + 36 : pv_end] == "1.0.0.11414\x00".encode("utf-16-le")

    assert struct.unpack_from("<H", data, vfi_tail_off)[0] == 0x44
    assert all(b == 0 for b in data[vfi_tail_end : rsrc_off + rsrc_raw]), ".rsrc trailing slack not zero!"

    new_val_u16 = (ver_str + "\x00").encode("utf-16-le")
    new_val_wchars = len(ver_str) + 1
    assert len(new_val_u16) == 32 and new_val_wchars == 16  # +8B per string (+16B total)

    fv_hdr = struct.pack("<HHH", 32 + len(new_val_u16), new_val_wchars, 1)
    fv_block = fv_hdr + "FileVersion\x00".encode("utf-16-le") + b"\x00\x00" + new_val_u16
    assert len(fv_block) == 0x40

    pv_hdr = struct.pack("<HHH", 36 + len(new_val_u16), new_val_wchars, 1)
    pv_block = pv_hdr + "ProductVersion\x00".encode("utf-16-le") + new_val_u16
    assert len(pv_block) == 0x44

    # Reassemble .rsrc payload (preserving prefix, middle entries, and VarFileInfo)
    mid_entries = bytes(data[fv_end:pv_off])
    var_info = bytes(data[vfi_tail_off:vfi_tail_end])

    # Update VS_FIXEDFILEINFO before copying prefix
    struct.pack_into("<IIII", data, vfi_off + 8, ver_ms, ver_ls, ver_ms, ver_ls)

    # Update lengths (+0x10 bytes total)
    new_vinfo_sz = 0x380 + 0x10  # 0x390
    struct.pack_into("<I", data, rsrc_off + 0x4C, new_vinfo_sz)
    struct.pack_into("<H", data, vinfo_off, new_vinfo_sz)
    struct.pack_into("<H", data, sfi_off, 0x2E0 + 0x10)
    struct.pack_into("<H", data, st_off, 0x2BC + 0x10)

    rebuilt_tail = fv_block + mid_entries + pv_block + var_info
    new_end = fv_off + len(rebuilt_tail)
    assert new_end == rsrc_off + 0x3F0 and new_end <= rsrc_off + rsrc_raw
    data[fv_off:new_end] = rebuilt_tail
    data[new_end : rsrc_off + rsrc_raw] = b"\x00" * (rsrc_off + rsrc_raw - new_end)


def ensure_leaf_cert() -> tuple[Path, Path, Path, Path]:
    root_crt = CERT_DIR / "np05j_testsign.crt"
    leaf_key = CERT_DIR / "np05j_leaf.key"
    leaf_crt = CERT_DIR / "np05j_leaf.crt"
    chain_pem = CERT_DIR / "np05j_leaf_chain.pem"
    for p in (root_crt, leaf_key, leaf_crt, chain_pem):
        assert p.exists(), f"Missing signing cert material: {p}"
    txt = run_checked(["openssl", "x509", "-in", str(leaf_crt), "-noout", "-text"])
    assert "CA:FALSE" in txt and "Code Signing" in txt
    run_checked(["openssl", "verify", "-CAfile", str(root_crt), str(leaf_crt)])
    return root_crt, leaf_key, leaf_crt, chain_pem


def verify_capstone_hooks_and_caves(sys_path: Path, syms: dict[str, int]) -> None:
    """Disassemble and assert EVERY new v20.13 hook and cave with Capstone ARM64."""
    pe = pefile.PE(str(sys_path), fast_load=False)
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)

    def dis(rva: int, nbytes: int) -> list[tuple[int, str, str]]:
        off = pe.get_offset_from_rva(rva)
        insns = list(md.disasm(pe.__data__[off : off + nbytes], IMAGE_BASE + rva))
        assert len(insns) * 4 == nbytes, f"Undecoded insn in RVA {rva:#x}..{rva+nbytes:#x}"
        return [(i.address, i.mnemonic, i.op_str) for i in insns]

    print("\n=== CAPSTONE DISASSEMBLY (ALL NEW v20.13 HOOKS & CAVES) ===")
    checks = [
        ("Hook J (Fix 1: op00 hdr)",      0x0472C, 4,  [("b",  f"#{syms['hook_rx_op00_hdr']:#x}")]),
        ("Hook K (Fix 2: clear events)",  0x05508, 4,  [("bl", f"#{syms['hook_senddata_clear_events']:#x}")]),
        ("Hook L (Fix 3: GET_TAG cache)", 0x11BF0, 4,  [("b",  f"#{syms['hook_get_tag_cache']:#x}")]),
        ("Hook M (Fix 5A: op09 2x FCC)",  0x04950, 4,  [("bl", f"#{syms['hook_rx_op09_fcc']:#x}")]),
        ("Hook N (Fix 5B: op01 RemCap)",  0x04678, 4,  [("bl", f"#{syms['hook_rx_op01_remcap']:#x}")]),
    ]
    for label, rva, nbytes, expected in checks:
        d = dis(rva, nbytes)
        print(f"  {label}:")
        for addr, mnem, op in d:
            print(f"    {addr:#010x}: {mnem:8s} {op}")
        assert [(m, o) for _, m, o in d] == expected, f"{label} mismatch: {d} != {expected}"

    # Verify v20.13 cave routines & modified .Lscale_soc (full length including ret/branch)
    caves_to_print = [
        ("hook_rx_op00_hdr",           syms["hook_rx_op00_hdr"] - IMAGE_BASE,           40),
        ("hook_senddata_clear_events", syms["hook_senddata_clear_events"] - IMAGE_BASE, 68),
        ("hook_get_tag_cache",         syms["hook_get_tag_cache"] - IMAGE_BASE,         16),
        ("hook_rx_op30_store",         syms["hook_rx_op30_store"] - IMAGE_BASE,         96),
        ("hook_rx_op09_fcc",           syms["hook_rx_op09_fcc"] - IMAGE_BASE,           56),
        ("hook_rx_op01_remcap",        syms["hook_rx_op01_remcap"] - IMAGE_BASE,        56),
        ("hook_batt_scale_soc",        syms["hook_batt_scale_soc"] - IMAGE_BASE,        92),
    ]
    for label, rva, nbytes in caves_to_print:
        d = dis(rva, nbytes)
        print(f"  [{label} @ {IMAGE_BASE + rva:#x}]:")
        for addr, mnem, op in d:
            print(f"    {addr:#010x}: {mnem:8s} {op}")

    # Assert buggy [x19, #0x28] read is completely absent from .Lscale_soc
    scale_d = dis(syms["hook_batt_scale_soc"] - IMAGE_BASE, 80)
    assert not any(m == "ldr" and "[x19, #0x28]" in o for _, m, o in scale_d), "Buggy RemCap fallback still present!"
    assert any(m == "ldr" and "[x19, #0x48]" in o for _, m, o in scale_d), "Missing FCC [x19, #0x48] load!"
    assert any(m == "ldr" and "[x19, #0x44]" in o for _, m, o in scale_d), "Missing DesignCap [x19, #0x44] fallback!"

    pe.close()


def verify_unicorn_v2013_suite(sys_path: Path, syms: dict[str, int]) -> dict[str, object]:
    """
    Execute ALL 5 v20.13 battery stability paths directly on the built & signed
    out/qcpmicglink_v2013/qcpmicglink8480.sys inside Unicorn ARM64.
    """
    pe = pefile.PE(str(sys_path), fast_load=False)
    base = pe.OPTIONAL_HEADER.ImageBase
    img = bytearray(pe.get_memory_mapped_image())
    img_sz = (len(img) + 0xFFF) & ~0xFFF
    pe.close()

    # Shared memory layout for Unicorn harness
    CTX_ADDR = 0x61000000     # 16 KiB device context (covers CommData[0..0x33] @ +0x1600)
    BUF_ADDR = 0x62000000     # 16 KiB RX/IOCTL scratch buffers
    STACK_BASE = 0x63000000   # 128 KiB stack
    STUB_BASE = 0x64000000    # 4 KiB stub trampoline page for IAT / WDF / CFG calls
    KUSD_PAGE = 0xFFFFF78000000000  # KUSER_SHARED_DATA (InterruptTime @ +0x8)

    # Stub addresses (each 4B = `ret` = 0xd65f03c0, hooked by UC_HOOK_CODE)
    STUB_CFG_CHECK      = STUB_BASE + 0x00
    STUB_SPIN_ACQUIRE   = STUB_BASE + 0x10
    STUB_SPIN_RELEASE   = STUB_BASE + 0x20
    STUB_KE_CLEAR_EVENT = STUB_BASE + 0x30
    STUB_RET_SENTINEL   = STUB_BASE + 0x40
    STUB_MEMSET         = base + 0x24040  # fothk!memset thunk

    # Populate WDF/CFG/IAT pointers inside mapped image
    WDF_FUNCS_ADDR = BUF_ADDR + 0x3000
    struct.pack_into("<Q", img, 0x25250, STUB_CFG_CHECK)      # __guard_dispatch_icall_fptr
    struct.pack_into("<Q", img, 0x250A8, STUB_KE_CLEAR_EVENT) # ntoskrnl!KeClearEvent
    struct.pack_into("<Q", img, 0x27878, WDF_FUNCS_ADDR)      # WdfFunctions
    struct.pack_into("<Q", img, 0x278A8, 0xDEADBEEF)          # WdfDriverGlobals

    def make_emu():
        mu = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
        mu.mem_map(base, img_sz)
        mu.mem_write(base, bytes(img))
        mu.mem_map(CTX_ADDR, 0x4000)
        mu.mem_map(BUF_ADDR, 0x4000)
        mu.mem_map(STACK_BASE, 0x20000)
        mu.mem_map(STUB_BASE, 0x1000)
        mu.mem_map(KUSD_PAGE, 0x1000)
        # Fill stub page with ARM64 `ret` instructions
        mu.mem_write(STUB_BASE, struct.pack("<I", 0xD65F03C0) * (0x1000 // 4))
        # WDF spinlock function table entries
        mu.mem_write(WDF_FUNCS_ADDR + 0x9E0, struct.pack("<Q", STUB_SPIN_ACQUIRE))
        mu.mem_write(WDF_FUNCS_ADDR + 0x9E8, struct.pack("<Q", STUB_SPIN_RELEASE))
        return mu

    results: dict[str, object] = {}
    print("\n=== UNICORN ARM64 VERIFICATION SUITE ===")

    # ------------------------------------------------------------------
    # TEST 1: opcode 0x00 strict header check (VA 0x14000471c..0x140005330)
    # ------------------------------------------------------------------
    def run_op00(hdr_words: tuple[int, int, int, int], init_batt_id: int) -> tuple[int, int, bytes]:
        mu = make_emu()
        rx_buf = BUF_ADDR + 0x100
        bret_ptr = BUF_ADDR + 0x200
        mu.mem_write(rx_buf, struct.pack("<IIII", *hdr_words))
        mu.mem_write(bret_ptr, b"\x00")
        mu.mem_write(CTX_ADDR + 0x20, struct.pack("<I", init_batt_id))
        mu.mem_write(CTX_ADDR + 0xB30, struct.pack("<Q", 0xCAFE0001))
        # CommData[0] is at ctx + 0x1600 (Buffer ptr @ +0, Size u16 @ +8)
        mu.mem_write(CTX_ADDR + 0x1600, struct.pack("<QH", rx_buf, 16))
        sp = STACK_BASE + 0x1E000

        # Hook fothk!memset @ 0x140024040 so CommData[0].Buffer gets genuinely zeroed
        def h_memset(u, pc, sz, _):
            dst = u.reg_read(arm.UC_ARM64_REG_X0)
            val = u.reg_read(arm.UC_ARM64_REG_W1) & 0xFF
            cnt = u.reg_read(arm.UC_ARM64_REG_W2) & 0xFFFF
            u.mem_write(dst, bytes([val]) * cnt)
            u.reg_write(arm.UC_ARM64_REG_PC, u.reg_read(arm.UC_ARM64_REG_LR))

        mu.hook_add(uc.UC_HOOK_CODE, h_memset, begin=STUB_MEMSET, end=STUB_MEMSET + 4)
        mu.reg_write(arm.UC_ARM64_REG_SP, sp)
        mu.reg_write(arm.UC_ARM64_REG_X19, CTX_ADDR)
        mu.reg_write(arm.UC_ARM64_REG_X21, 0)         # opcode = 0
        mu.reg_write(arm.UC_ARM64_REG_X26, bret_ptr)  # &bRetrieved
        mu.reg_write(arm.UC_ARM64_REG_W27, 0)         # NTSTATUS = 0
        mu.emu_start(base + 0x0471C, base + 0x05330, count=500)
        batt_id = struct.unpack_from("<I", mu.mem_read(CTX_ADDR + 0x20, 4), 0)[0]
        bret = mu.mem_read(bret_ptr, 1)[0]
        buf_after = bytes(mu.mem_read(rx_buf, 16))
        return batt_id, bret, buf_after

    # 1a: zeroed buffer -> must reject & keep batt_id=1, bRetrieved=0
    bid_z, bret_z, _ = run_op00((0, 0, 0, 0), init_batt_id=1)
    assert bid_z == 1 and bret_z == 0, f"Test 1a FAIL: batt_id={bid_z}, bRetrieved={bret_z}"
    # 1b: bad type / bad opcode -> must reject & keep batt_id=1, bRetrieved=0
    bid_bt, bret_bt, _ = run_op00((0x800A, 2, 0, 0), init_batt_id=1)
    assert bid_bt == 1 and bret_bt == 0, f"Test 1b(type) FAIL: batt_id={bid_bt}, bRetrieved={bret_bt}"
    bid_bo, bret_bo, _ = run_op00((0x800A, 1, 9, 0), init_batt_id=1)
    assert bid_bo == 1 and bret_bo == 0, f"Test 1b(op) FAIL: batt_id={bid_bo}, bRetrieved={bret_bo}"
    # 1c: valid {0x800a, 1, 0, batt_id=1} -> must accept, store 1, zero buffer, bRetrieved=1
    bid_ok, bret_ok, buf_ok = run_op00((0x800A, 1, 0, 1), init_batt_id=0)
    assert bid_ok == 1 and bret_ok == 1 and buf_ok == b"\x00" * 16, (
        f"Test 1c FAIL: batt_id={bid_ok}, bRetrieved={bret_ok}, buf={buf_ok.hex()}"
    )
    print("  [PASS] Test 1 (Fix 1 op00 strict hdr): zeroed/bad-type/bad-op rejected (batt_id=1 untouched, bRet=0); valid {0x800a,1,0,1} accepted (batt_id=1, bRet=1)")
    results["test1_op00_hdr"] = "PASS"

    # ------------------------------------------------------------------
    # TEST 2: PmicGlink_SendData pre-glink_tx KeClearEvent(RX_EVENT & TX_DONE)
    # ------------------------------------------------------------------
    mu2 = make_emu()
    cleared_events: list[int] = []

    def h_ke_clear(u, pc, sz, _):
        cleared_events.append(u.reg_read(arm.UC_ARM64_REG_X0))

    mu2.hook_add(uc.UC_HOOK_CODE, h_ke_clear, begin=STUB_KE_CLEAR_EVENT, end=STUB_KE_CLEAR_EVENT + 4)
    mu2.mem_write(base + 0x2820C, struct.pack("<i", 42))  # req_id = 42
    mu2.reg_write(arm.UC_ARM64_REG_SP, STACK_BASE + 0x1E000)
    mu2.emu_start(base + 0x05508, base + 0x05510, count=200)
    assert cleared_events == [base + 0x2C880, base + 0x2C8E0], f"Test 2 FAIL: cleared={list(map(hex, cleared_events))}"
    assert mu2.reg_read(arm.UC_ARM64_REG_X8) == base + 0x28000, "Test 2 FAIL: x8 != PAGE_28000"
    assert mu2.reg_read(arm.UC_ARM64_REG_X1) == 42, f"Test 2 FAIL: req_id x1={mu2.reg_read(arm.UC_ARM64_REG_X1)}"
    print("  [PASS] Test 2 (Fix 2 SendData pre-TX): KeClearEvent(0x14002c880 RX_EVENT) & KeClearEvent(0x14002c8e0 TX_DONE) + req_id=42 restored")
    results["test2_senddata_clear_events"] = "PASS"

    # ------------------------------------------------------------------
    # TEST 3: GET_TAG 500ms cache guard (VA 0x140011bd8..0x140011bf4 / 0x140011c40)
    # ------------------------------------------------------------------
    def run_get_tag_cache(now_ms: int, last_ms: int, cached_batt_id: int) -> str:
        mu = make_emu()
        mu.mem_write(CTX_ADDR + 0x20, struct.pack("<I", cached_batt_id))
        outcome: list[str] = []

        def h_branch(u, pc, sz, _):
            if pc == base + 0x11BF4:
                outcome.append("query_adsp")
                u.emu_stop()
            elif pc == base + 0x11C40:
                outcome.append("cache_hit")
                u.emu_stop()

        mu.hook_add(uc.UC_HOOK_CODE, h_branch, begin=base + 0x11BF4, end=base + 0x11BF8)
        mu.hook_add(uc.UC_HOOK_CODE, h_branch, begin=base + 0x11C40, end=base + 0x11C44)
        mu.reg_write(arm.UC_ARM64_REG_X28, now_ms)
        mu.reg_write(arm.UC_ARM64_REG_X9, last_ms)
        mu.reg_write(arm.UC_ARM64_REG_X21, CTX_ADDR)
        mu.emu_start(base + 0x11BD8, 0, count=100)
        return outcome[0]

    assert run_get_tag_cache(1000, 900, 0) == "query_adsp", "Test 3a FAIL: batt_id=0 hit cache!"
    assert run_get_tag_cache(1000, 900, 1) == "cache_hit",  "Test 3b FAIL: batt_id=1 missed valid cache!"
    assert run_get_tag_cache(1000, 0, 1)   == "query_adsp", "Test 3c FAIL: cold cache hit!"
    assert run_get_tag_cache(1500, 900, 1) == "query_adsp", "Test 3d FAIL: expired (>=500ms) cache hit!"
    assert run_get_tag_cache(900, 900, 0)  == "query_adsp", "Test 3e FAIL: now<=last with batt_id=0 hit cache!"
    print("  [PASS] Test 3 (Fix 3 GET_TAG 500ms cache): batt_id=0 -> query_adsp; batt_id=1 (<500ms) -> cache_hit; cold/expired -> query_adsp")
    results["test3_get_tag_cache"] = "PASS"

    # ------------------------------------------------------------------
    # TEST 4: opcode 0x09 2x FCC normalization & opcode 0x01 2x RemCap normalization
    # ------------------------------------------------------------------
    def run_op09_fcc(design: int, fcc: int) -> tuple[int, int]:
        mu = make_emu()
        msg_buf = BUF_ADDR + 0x300
        mu.mem_write(msg_buf + 0x10, struct.pack("<II", design, fcc))
        mu.reg_write(arm.UC_ARM64_REG_SP, STACK_BASE + 0x1E000)
        mu.reg_write(arm.UC_ARM64_REG_X19, CTX_ADDR)
        mu.reg_write(arm.UC_ARM64_REG_X20, msg_buf)
        # Sentinel values in live registers x1, x2, x3 (must be preserved!)
        mu.reg_write(arm.UC_ARM64_REG_X1, 0x80)
        mu.reg_write(arm.UC_ARM64_REG_X2, 0x11223344)
        mu.reg_write(arm.UC_ARM64_REG_X3, 0x80)
        mu.emu_start(base + 0x04944, base + 0x04954, count=100)
        assert mu.reg_read(arm.UC_ARM64_REG_X1) == 0x80
        assert mu.reg_read(arm.UC_ARM64_REG_X2) == 0x11223344
        assert mu.reg_read(arm.UC_ARM64_REG_X3) == 0x80
        d_out, f_out = struct.unpack_from("<II", mu.mem_read(CTX_ADDR + 0x44, 8), 0)
        return d_out, f_out

    assert run_op09_fcc(31160, 61877) == (31160, 30938), "Test 4a FAIL: 61877 not halved to 30938!"
    assert run_op09_fcc(31160, 30500) == (31160, 30500), "Test 4b FAIL: normal 30500 modified!"
    assert run_op09_fcc(31160, 0xFFFFFFFF) == (31160, 0xFFFFFFFF), "Test 4c FAIL: sentinel FCC modified!"
    assert run_op09_fcc(0, 61877) == (0, 61877), "Test 4d FAIL: DesignCap=0 modified FCC!"

    def run_op01_remcap(fcc: int, raw_rem: int) -> int:
        mu = make_emu()
        msg_buf = BUF_ADDR + 0x400
        mu.mem_write(CTX_ADDR + 0x48, struct.pack("<I", fcc))
        mu.mem_write(msg_buf + 0x10, struct.pack("<I", raw_rem))
        mu.reg_write(arm.UC_ARM64_REG_SP, STACK_BASE + 0x1E000)
        mu.reg_write(arm.UC_ARM64_REG_X19, CTX_ADDR)
        mu.reg_write(arm.UC_ARM64_REG_X22, msg_buf)
        mu.reg_write(arm.UC_ARM64_REG_W1, 0)  # w1=0 is live for memset!
        mu.emu_start(base + 0x04674, base + 0x0467C, count=100)
        assert (mu.reg_read(arm.UC_ARM64_REG_W1) & 0xFFFFFFFF) == 0, "Test 4e FAIL: w1 clobbered!"
        return struct.unpack_from("<I", mu.mem_read(CTX_ADDR + 0x28, 4), 0)[0]

    assert run_op01_remcap(30938, 55000) == 27500, "Test 4e FAIL: 55000 not halved to 27500!"
    assert run_op01_remcap(30938, 25000) == 25000, "Test 4f FAIL: normal 25000 modified!"
    assert run_op01_remcap(30938, 0xFFFFFFFF) == 0xFFFFFFFF, "Test 4g FAIL: sentinel RemCap modified!"
    print("  [PASS] Test 4 (Fix 5 2x FCC & RemCap): op09 (31160,61877)->30938 & (31160,30500)->30500; op01 (30938,55000)->27500 & (30938,25000)->25000")
    results["test4_2x_fcc_remcap"] = "PASS"

    # ------------------------------------------------------------------
    # TEST 5: hook_batt_ext .Lscale_soc (no SoC^2!) + g_Np05jBc CapSlot/RawSlot isolation + BC_RAW
    # ------------------------------------------------------------------
    def run_batt_ext_soc(from_fw: int, init_rem: int, fcc: int, design: int, soc_cp: int, send_status: int = 0) -> int:
        mu = make_emu()
        sp = STACK_BASE + 0x1E000
        mu.mem_write(CTX_ADDR + 0x24, struct.pack("<I", 2))          # PowerState = Discharging
        mu.mem_write(CTX_ADDR + 0x28, struct.pack("<I", init_rem))   # RemainingCapacity
        mu.mem_write(CTX_ADDR + 0x30, struct.pack("<i", -5000000))   # Rate = -5,000,000 uW -> -5000 mW
        mu.mem_write(CTX_ADDR + 0x44, struct.pack("<I", design))     # DesignedCapacity
        mu.mem_write(CTX_ADDR + 0x48, struct.pack("<I", fcc))        # FullChargedCapacity
        mu.mem_write(CTX_ADDR + 0x13F0, struct.pack("<B", from_fw))  # fromFW flag
        mu.mem_write(KUSD_PAGE + 8, struct.pack("<Q", 100_000_000))  # InterruptTime

        # Mock PmicGlink_SyncSendReceive (returns 0 without touching ctx fields)
        def h_sync(u, pc, sz, _):
            u.reg_write(arm.UC_ARM64_REG_X0, 0)
            u.reg_write(arm.UC_ARM64_REG_PC, u.reg_read(arm.UC_ARM64_REG_LR))

        # Mock PmicGlink_SendData: write response into dedicated CapSlot (+0x40..+0x4c)
        def h_send(u, pc, sz, _):
            if send_status == 0:
                bc_base = base + 0x2C940
                seq = struct.unpack_from("<I", u.mem_read(bc_base + 0x4C, 4), 0)[0] + 1
                u.mem_write(bc_base + 0x40, struct.pack("<IIII", 4, soc_cp, 0, seq))
            u.reg_write(arm.UC_ARM64_REG_X0, send_status)
            u.reg_write(arm.UC_ARM64_REG_PC, u.reg_read(arm.UC_ARM64_REG_LR))

        mu.hook_add(uc.UC_HOOK_CODE, h_sync, begin=base + 0x05928, end=base + 0x0592C)
        mu.hook_add(uc.UC_HOOK_CODE, h_send, begin=base + 0x05368, end=base + 0x0536C)
        mu.reg_write(arm.UC_ARM64_REG_SP, sp)
        mu.reg_write(arm.UC_ARM64_REG_X0, CTX_ADDR)
        mu.reg_write(arm.UC_ARM64_REG_LR, STUB_RET_SENTINEL)
        mu.emu_start(base + 0x241C0, STUB_RET_SENTINEL, count=1000)
        # Also verify Rate uW -> mW still intact (-5000 mW)
        rate_mw = struct.unpack_from("<i", mu.mem_read(CTX_ADDR + 0x30, 4), 0)[0]
        assert rate_mw == -5000, f"Rate uW->mW regression: {rate_mw}"
        return struct.unpack_from("<I", mu.mem_read(CTX_ADDR + 0x28, 4), 0)[0]

    # 5a: fromFW=0, Remaining=12000, FCC=30938, SoC=4200 -> 30938*4200/10000 = 12994 (NOT 5040 SoC^2!)
    r5a = run_batt_ext_soc(from_fw=0, init_rem=12000, fcc=30938, design=31160, soc_cp=4200)
    assert r5a == 12994, f"Test 5a FAIL: expected 12994, got {r5a}"
    # 5b: fromFW=0, Remaining=12000, FCC=0, Design=31160, SoC=3600 -> 31160*3600/10000 = 11218 (36%, NOT 13%!)
    r5b = run_batt_ext_soc(from_fw=0, init_rem=12000, fcc=0, design=31160, soc_cp=3600)
    assert r5b == 11218, f"Test 5b FAIL: expected 11218, got {r5b}"
    # 5c: fromFW=0, FCC=0xFFFFFFFF, Design=31160, SoC=3600 -> 11218
    r5c = run_batt_ext_soc(from_fw=0, init_rem=12000, fcc=0xFFFFFFFF, design=31160, soc_cp=3600)
    assert r5c == 11218, f"Test 5c FAIL: expected 11218, got {r5c}"
    # 5d: fromFW=0, FCC=0, Design=0, SoC=3600 -> skips rescaling (12000 untouched)
    r5d = run_batt_ext_soc(from_fw=0, init_rem=12000, fcc=0, design=0, soc_cp=3600)
    assert r5d == 12000, f"Test 5d FAIL: expected 12000 untouched, got {r5d}"
    # 5e: SendData fails (0x102 timeout) with 2x Remaining=55000, FCC=30938 -> safeguard halves to 27500
    r5e = run_batt_ext_soc(from_fw=0, init_rem=55000, fcc=30938, design=31160, soc_cp=4200, send_status=0x102)
    assert r5e == 27500, f"Test 5e FAIL: expected 27500 safeguarded, got {r5e}"

    # 5f: Real hook_retrieve_rx_op30 + hook_rx_op30_store slot isolation!
    mu5 = make_emu()
    bc_base = base + 0x2C940

    def run_rx_op30(op: int, prop_id: int, val: int, ret_code: int, raw_in_flight: int) -> None:
        rx_buf = BUF_ADDR + 0x600
        mu5.mem_write(rx_buf, struct.pack("<IIIIII", 0x800A, 1, op, prop_id, val, ret_code))
        comm_off = 0x1600 + op * 24
        mu5.mem_write(CTX_ADDR + comm_off, struct.pack("<QH", rx_buf, 24))
        mu5.mem_write(bc_base + 0x50, struct.pack("<I", raw_in_flight))
        mu5.reg_write(arm.UC_ARM64_REG_SP, STACK_BASE + 0x1E000)
        mu5.reg_write(arm.UC_ARM64_REG_X19, CTX_ADDR)
        mu5.reg_write(arm.UC_ARM64_REG_X21, op)
        mu5.emu_start(base + 0x24100, base + 0x045F8, count=300)

    # Seed RawSlot with ThermalGov BATT_TEMP (op=0x30, prop=0x0c, val=3730)
    run_rx_op30(0x30, 0x0C, 3730, 0, raw_in_flight=1)
    assert struct.unpack_from("<IIII", mu5.mem_read(bc_base + 0x18, 16), 0) == (0x0C, 3730, 0, 1)
    assert struct.unpack_from("<IIII", mu5.mem_read(bc_base + 0x40, 16), 0) == (0, 0, 0, 0)

    # Now hook_batt_ext receives (op=0x30, prop=4, val=4200) with RawInFlight=0 -> ONLY CapSlot updated!
    run_rx_op30(0x30, 4, 4200, 0, raw_in_flight=0)
    assert struct.unpack_from("<IIII", mu5.mem_read(bc_base + 0x40, 16), 0) == (4, 4200, 0, 1)
    assert struct.unpack_from("<IIII", mu5.mem_read(bc_base + 0x18, 16), 0) == (0x0C, 3730, 0, 1), "CapSlot clobbered RawSlot!"

    # Now ThermalGov receives SKIN_TEMP (op=0x32, prop=0x2a, val=31800) -> ONLY RawSlot updated, CapSlot untouched!
    run_rx_op30(0x32, 0x2A, 31800, 0, raw_in_flight=1)
    assert struct.unpack_from("<IIII", mu5.mem_read(bc_base + 0x18, 16), 0) == (0x2A, 31800, 0, 2)
    assert struct.unpack_from("<I", mu5.mem_read(bc_base + 0x38, 4), 0)[0] == 0x32
    assert struct.unpack_from("<IIII", mu5.mem_read(bc_base + 0x40, 16), 0) == (4, 4200, 0, 1), "RawSlot clobbered CapSlot!"

    # Now BC_RAW explicitly queries (op=0x30, prop=4, val=4300) with RawInFlight=1 -> BOTH slots updated!
    run_rx_op30(0x30, 4, 4300, 0, raw_in_flight=1)
    assert struct.unpack_from("<IIII", mu5.mem_read(bc_base + 0x40, 16), 0) == (4, 4300, 0, 2)
    assert struct.unpack_from("<IIII", mu5.mem_read(bc_base + 0x18, 16), 0) == (4, 4300, 0, 3)

    # 5g: Verify IOCTL 0x80092048 (hook_ioctl_bc_raw) sets & clears RawInFlight (+0x50) and keeps op 0x47 wait=0
    mu6 = make_emu()
    in_buf = BUF_ADDR + 0x800
    out_buf = BUF_ADDR + 0x900
    seen_in_flight: list[int] = []
    seen_wait: list[int] = []

    def h_send_bc(u, pc, sz, _):
        op = u.reg_read(arm.UC_ARM64_REG_W1) & 0xFFFFFFFF
        pkt = bytes(u.mem_read(u.reg_read(arm.UC_ARM64_REG_X2), u.reg_read(arm.UC_ARM64_REG_X3)))
        seen_wait.append(u.reg_read(arm.UC_ARM64_REG_W4) & 0xFFFFFFFF)
        seen_in_flight.append(struct.unpack_from("<I", u.mem_read(base + 0x2C940 + 0x50, 4), 0)[0])
        if 0x30 <= op <= 0x33:
            seq = struct.unpack_from("<I", u.mem_read(base + 0x2C940 + 0x24, 4), 0)[0] + 1
            prop = struct.unpack_from("<I", pkt, 16)[0]
            u.mem_write(base + 0x2C940 + 0x18, struct.pack("<IIII", prop, 31800, 0, seq))
            u.mem_write(base + 0x2C940 + 0x38, struct.pack("<I", op))
        u.reg_write(arm.UC_ARM64_REG_X0, 0)
        u.reg_write(arm.UC_ARM64_REG_PC, u.reg_read(arm.UC_ARM64_REG_LR))

    mu6.hook_add(uc.UC_HOOK_CODE, h_send_bc, begin=base + 0x05368, end=base + 0x0536C)

    for req_tuple, exp_wait, exp_if, exp_out in [
        ((0x47, 0, 0, 1),    0, 0, (0x47, 0, 0, 0)),
        ((0x32, 0, 0x2A, 0), 1, 1, (0x32, 0x2A, 31800, 0)),
    ]:
        seen_in_flight.clear()
        seen_wait.clear()
        sp6 = STACK_BASE + 0x1E000
        mu6.mem_write(CTX_ADDR + 0xE69, b"\x01")
        mu6.mem_write(in_buf, struct.pack("<IIII", *req_tuple))
        mu6.mem_write(out_buf, b"\x00" * 16)
        mu6.mem_write(sp6 + 0x50, struct.pack("<Q", 0))
        mu6.mem_write(sp6 + 0x70, struct.pack("<Q", 16))
        mu6.reg_write(arm.UC_ARM64_REG_SP, sp6)
        mu6.reg_write(arm.UC_ARM64_REG_X21, CTX_ADDR)
        mu6.reg_write(arm.UC_ARM64_REG_W22, 0x80092048)
        mu6.reg_write(arm.UC_ARM64_REG_X24, 16)
        mu6.reg_write(arm.UC_ARM64_REG_X26, in_buf)
        mu6.reg_write(arm.UC_ARM64_REG_X19, out_buf)
        mu6.emu_start(base + 0x24A00, base + 0x12744, count=1000)
        assert (mu6.reg_read(arm.UC_ARM64_REG_W20) & 0xFFFFFFFF) == 0
        assert seen_wait == [exp_wait] and seen_in_flight == [exp_if]
        assert struct.unpack_from("<IIII", mu6.mem_read(out_buf, 16), 0) == exp_out
        assert struct.unpack_from("<I", mu6.mem_read(base + 0x2C940 + 0x50, 4), 0)[0] == 0, "RawInFlight leaked!"

    print(
        f"  [PASS] Test 5 (Fix 4 .Lscale_soc & CapSlot/RawSlot): "
        f"(FCC=30938,SoC=4200)->{r5a}, (FCC=0,Design=31160,SoC=3600)->{r5b}, "
        f"skip->{r5d}, timeout-clamp->{r5e}, CapSlot/RawSlot 100% isolated, BC_RAW 0x47/0x32 PASS"
    )
    results["test5_scale_soc_and_isolation"] = "PASS"

    # --- Test 6: Modern Standby callback (0x14000dbb0) skips SOCCP GIO WR (0x140009c60) ---
    mu7 = make_emu()
    cb_ctx = CTX_ADDR
    cb_payload = BUF_ADDR + 0xA00
    wpp_head = base + 0x270D8
    mu7.mem_write(wpp_head, struct.pack("<Q", wpp_head))  # empty WPP list head
    mu7.mem_write(cb_ctx + 0x302C, struct.pack("<I", 1))  # previous State = 1 (Standby)
    mu7.mem_write(cb_payload, struct.pack("<IIII", 1, 0, 0, 0))  # new State = 0 (Wake/Active)

    called_9c60 = []
    def h_trap_9c60(u, pc, sz, _):
        called_9c60.append(pc)
        u.emu_stop()
    mu7.hook_add(uc.UC_HOOK_CODE, h_trap_9c60, begin=base + 0x09C60, end=base + 0x09C64)

    sentinel_lr = base + 0x0DBAC  # udf after previous fn
    mu7.reg_write(arm.UC_ARM64_REG_SP, STACK_BASE + 0x1E000)
    mu7.reg_write(arm.UC_ARM64_REG_X0, cb_ctx)
    mu7.reg_write(arm.UC_ARM64_REG_X1, cb_payload)
    mu7.reg_write(arm.UC_ARM64_REG_LR, sentinel_lr)
    mu7.emu_start(base + 0x0DBB4, base + 0x0DC64, count=200)  # skip pacibsp, stop at autibsp/ret? Wait: start at 0xDBB4, stop at 0xDC64 (autibsp)
    assert not called_9c60, f"Test 6 FAIL: 0x140009c60 was called at {called_9c60}!"
    st_after_wake = struct.unpack_from("<I", mu7.mem_read(cb_ctx + 0x302C, 4), 0)[0]
    assert st_after_wake == 0, f"Test 6 FAIL: expected state 0 after wake, got {st_after_wake}"

    # Also test sleep entry (0 -> 1)
    mu7.mem_write(cb_payload, struct.pack("<IIII", 1, 1, 0, 0))
    mu7.reg_write(arm.UC_ARM64_REG_SP, STACK_BASE + 0x1E000)
    mu7.reg_write(arm.UC_ARM64_REG_X0, cb_ctx)
    mu7.reg_write(arm.UC_ARM64_REG_X1, cb_payload)
    mu7.emu_start(base + 0x0DBB4, base + 0x0DC64, count=200)
    assert not called_9c60, f"Test 6 FAIL on sleep: 0x140009c60 called!"
    st_after_sleep = struct.unpack_from("<I", mu7.mem_read(cb_ctx + 0x302C, 4), 0)[0]
    assert st_after_sleep == 1, f"Test 6 FAIL: expected state 1 after sleep, got {st_after_sleep}"
    print("  [PASS] Test 6 (v20.14 FastWake): ModernStandby callback 0x14000dbb0 updates [ctx+0x302c] (1->0->1) with 0 calls to SOCCP GIO WR 0x140009c60")
    results["test6_fastwake_skip_soccp_gio"] = "PASS"
    return results


def build_v2013() -> None:
    assert BACKUP_ORIG_SYS.exists(), f"Missing pristine backup: {BACKUP_ORIG_SYS}"
    assert STAGE4_INF.exists(), f"Missing source INF: {STAGE4_INF}"
    root_crt, leaf_key, leaf_crt, chain_pem = ensure_leaf_cert()

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    out_sys = OUT_DIR / "qcpmicglink8480.sys"
    out_inf = OUT_DIR / "qcpmicglink8480.inf"
    out_cat = OUT_DIR / "qcpmicglink8480.cat"

    with tempfile.TemporaryDirectory(prefix="qcpmicglink_v2014_") as td:
        tdp = Path(td)
        stripped = tdp / "qcpmicglink8480.stripped.sys"
        patched = tdp / "qcpmicglink8480.patched.sys"
        signed = tdp / "qcpmicglink8480.signed.sys"

        # 1. Strip pristine WHQL Authenticode signature cleanly (read-only input!)
        run_checked(["osslsigncode", "remove-signature", "-in", str(BACKUP_ORIG_SYS), "-out", str(stripped)])
        data = bytearray(stripped.read_bytes())

        # 2. Apply all 13 base SM8750 v20.12 binary patches (fail-closed)
        for off, old_b, new_b in PATCHES:
            assert len(old_b) == len(new_b), f"Length mismatch at {off:#x}"
            actual = bytes(data[off : off + len(old_b)])
            assert actual == old_b, f"Mismatch at {off:#x}: expected {old_b.hex()}, found {actual.hex()}"
            data[off : off + len(new_b)] = new_b

        # 3. Verify fothk cave slack & all 14 hook sites (A..N) fail-closed
        assert all(b == 0 for b in data[FOTHK_CAVE_FILE_OFF:FOTHK_CAVE_FILE_END]), "fothk cave not clean!"
        for sec, (foff, _, orig_b) in HOOK_SITES.items():
            actual = bytes(data[foff : foff + len(orig_b)])
            assert actual == orig_b, f"{sec} @ {foff:#x} mismatch: {actual.hex()} != {orig_b.hex()}"

        hooks, syms = assemble_v2013_hooks(tdp)
        for sec, (foff, _, orig_b) in HOOK_SITES.items():
            data[foff : foff + len(orig_b)] = hooks[sec]
        for sec, (foff, _, _) in CAVE_LAYOUT.items():
            blob = hooks[sec]
            data[foff : foff + len(blob)] = blob

        print("[PATCH] Applied 13 base patches + 14 hooks (A..N) + 10 fothk caves:")
        for sec, (_, rva, max_len) in CAVE_LAYOUT.items():
            print(f"        {sec:14s} VA={IMAGE_BASE+rva:#x}  {len(hooks[sec]):3d}B / {max_len:4d}B")

        # 4. Bump VS_VERSION_INFO FileVersion & ProductVersion -> 685.13804.20.14 in-place inside .rsrc
        bump_version_resource_inplace(data, DRIVER_VER_STR, VER_MS_NEW, VER_LS_NEW)

        # 5. Update .data Misc_VirtualSize (0x5918 -> 0x59C0), .rsrc Misc_VirtualSize (0x3e0 -> 0x3f0),
        #    DataDirectory[RESOURCE].Size (0x3e0 -> 0x3f0), and recompute PE CheckSum
        pe = pefile.PE(data=bytes(data), fast_load=False)
        assert pe.FILE_HEADER.Machine == 0xAA64, "Not ARM64 PE!"
        dsec = [s for s in pe.sections if s.Name.rstrip(b"\x00") == b".data"][0]
        rsec = [s for s in pe.sections if s.Name.rstrip(b"\x00") == b".rsrc"][0]
        assert dsec.Misc_VirtualSize == DATA_VSIZE_ORIG
        assert rsec.Misc_VirtualSize == 0x3E0
        dsec.Misc_VirtualSize = DATA_VSIZE_NEW
        rsec.Misc_VirtualSize = 0x3F0
        rsrc_dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]]
        assert rsrc_dd.Size == 0x3E0
        rsrc_dd.Size = 0x3F0
        pe_bytes = bytearray(pe.write())
        pe.close()

        pe_ck = pefile.PE(data=bytes(pe_bytes), fast_load=False)
        pe_ck.OPTIONAL_HEADER.CheckSum = pe_ck.generate_checksum()
        pe_ck.write(str(patched))
        pe_ck.close()

        # 6. Leaf-sign with CA:FALSE cert chain (SHA-256, backdated timestamp 1704067200)
        run_checked([
            "osslsigncode", "sign",
            "-certs", str(chain_pem),
            "-key", str(leaf_key),
            "-h", "sha256",
            "-st", "1704067200",
            "-n", f"NP05J SM8750 Patched qcpmicglink8480.sys v{DRIVER_VER_STR} (FastWakeNoSoccpGio)",
            "-in", str(patched),
            "-out", str(signed),
        ])

        # 7. Strictly verify final signed PE structure, CheckSum, VS_FIXEDFILEINFO, StringTable, and signature
        final_bytes = signed.read_bytes()
        assert b"PMIC_RTR_SOCCP_APPS" not in final_bytes
        assert b"PMIC_LOGS_SOCCP_APPS" not in final_bytes
        pe2 = pefile.PE(data=final_bytes, fast_load=False)
        assert pe2.verify_checksum(), "Final signed PE CheckSum verification failed!"
        assert pe2.OPTIONAL_HEADER.SizeOfImage == 0x47000
        dsec2 = [s for s in pe2.sections if s.Name.rstrip(b"\x00") == b".data"][0]
        fsec2 = [s for s in pe2.sections if s.Name.rstrip(b"\x00") == b"fothk"][0]
        rsec2 = [s for s in pe2.sections if s.Name.rstrip(b"\x00") == b".rsrc"][0]
        assert dsec2.Misc_VirtualSize == DATA_VSIZE_NEW
        assert rsec2.Misc_VirtualSize == 0x3F0
        assert (fsec2.Characteristics & 0x68000020) == 0x68000020 and (fsec2.Characteristics & 0x80000000) == 0

        ffi = pe2.VS_FIXEDFILEINFO[0]
        assert (ffi.FileVersionMS, ffi.FileVersionLS, ffi.ProductVersionMS, ffi.ProductVersionLS) == (
            VER_MS_NEW, VER_LS_NEW, VER_MS_NEW, VER_LS_NEW
        ), f"VS_FIXEDFILEINFO mismatch: {ffi}"
        st_entries = {
            k.decode(): v.decode()
            for fi_list in pe2.FileInfo
            for fi in fi_list
            if hasattr(fi, "StringTable")
            for st in fi.StringTable
            for k, v in st.entries.items()
        }
        assert st_entries["FileVersion"] == DRIVER_VER_STR, f"StringTable FileVersion={st_entries['FileVersion']}"
        assert st_entries["ProductVersion"] == DRIVER_VER_STR, f"StringTable ProductVersion={st_entries['ProductVersion']}"
        pe2.close()

        run_checked(["osslsigncode", "verify", "-CAfile", str(root_crt), "-in", str(signed)])
        shutil.copy2(signed, out_sys)

    # 8. Emit updated qcpmicglink8480.inf (UTF-16LE + BOM + pure CRLF, DriverVer = 12/22/2026,685.13804.20.14)
    raw_inf = STAGE4_INF.read_bytes()
    txt = raw_inf.decode("utf-16-le").lstrip("\ufeff")
    new_lines: list[str] = []
    bumped = False
    has_idle = False
    for line in txt.splitlines():
        s = line.strip()
        if "catalogfile=" in s.lower() and "qcpmicglink8480.cat" in s.lower():
            new_lines.append("CatalogFile=qcpmicglink8480.cat\r\n")
        elif s.lower().startswith("driverver"):
            new_lines.append(f"DriverVer = {DRIVER_DATE_VER}\r\n")
            bumped = True
        elif '"idleinworkingstate"' in s.lower():
            if not has_idle:
                new_lines.append(
                    'HKR,"WDF","IdleInWorkingState",%REG_DWORD%,0 ;0: disabled to keep GLINK/UCM-UCSI channel online\r\n'
                )
                has_idle = True
        else:
            new_lines.append(f"{line}\r\n")
    assert bumped and has_idle
    out_inf.write_bytes(b"\xff\xfe" + "".join(new_lines).encode("utf-16-le"))

    # 9. Build & verify signed CatalogVersion 2.0 qcpmicglink8480.cat covering .sys + .inf
    build_signed_cat_v2(
        [
            ("qcpmicglink8480.sys", str(out_sys), False),
            ("qcpmicglink8480.inf", str(out_inf), False),
        ],
        ["acpi\\qcom0f8e"],
        str(out_cat),
        str(leaf_crt),
        str(leaf_key),
        str(root_crt),
    )
    cat_v = run_checked(["osslsigncode", "verify", "-CAfile", str(root_crt), "-in", str(out_cat)])
    assert "Jan  1 00:00:00 2024 GMT" in cat_v
    sys_cat_v = run_checked(["osslsigncode", "verify", "-CAfile", str(root_crt), "-catalog", str(out_cat), "-in", str(out_sys)])
    assert "Succeeded" in sys_cat_v
    assert flat_sha256(str(out_inf)) in out_cat.read_bytes()

    # 10. Capstone disassembly & Unicorn ARM64 execution verification directly on final signed out_sys
    verify_capstone_hooks_and_caves(out_sys, syms)
    verify_unicorn_v2013_suite(out_sys, syms)

    print("\n=== FINAL DELIVERABLE SHA-256 SUMMARY ===")
    for p in (out_sys, out_inf, out_cat):
        b = p.read_bytes()
        print(f"  {p} ({len(b):,} B)  SHA256={hashlib.sha256(b).hexdigest()}")
    print("[ALL PASS] qcpmicglink8480 v685.13804.20.14 built, signed, catalog-verified, Capstone-audited, and Unicorn-verified!")


if __name__ == "__main__":
    build_v2013()
