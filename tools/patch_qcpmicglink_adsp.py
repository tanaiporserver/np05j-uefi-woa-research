#!/usr/bin/env python3
"""
patch_qcpmicglink_adsp.py — Binary-patch Qualcomm SC8480XP qcpmicglink8480.sys
for SM8750 (NP05J) ADSP ChargerPD (USB-C PD 3.0 / PPS 56W+ + Real Windows Battery + UCM-UCSI)
and issue a CA:FALSE leaf code-signing certificate chained to np05j_testsign.crt.

Exact binary patches (verified on qcpmicglink8480.sys v685.13804.00020.00000):
  - 0x22c48: b"soccp\\x00"                -> b"lpass\\x00"
  - 0x22c50: b"PMIC_RTR_SOCCP_APPS\\x00"  -> b"PMIC_RTR_ADSP_APPS\\x00\\x00"
  - 0x22cc8: b"PMIC_LOGS_SOCCP_APPS\\x00" -> b"PMIC_LOGS_ADSP_APPS\\x00\\x00"
  - 0x05188: UCSI READ size compat (>= 4B)
  - 0x02dec: PAN_EN port_index = 0
  - 0x019d8: UCSI_NOTIFY receiver=1 APSS forwarding
  - 0x050cc: 12B QCOM_CHARGE_LIMIT_REQ (IOCTL 0x80092044)
  - 0x04eec: always transmit SET_STATUS_NOTIFY_CRITERIA (opcode 4)
  - v685.13804.20.6 Live Battery SOC + Rate Fix (ADSP ChargerPD opcode=0x30 bridge):
      * Bump .data Misc_VirtualSize 0x5918 -> 0x59c0 for g_Np05jBc @ 0x14002c940
      * Inject hook_retrieve_rx_op30 @ fothk VA 0x140024100 (file off 0x23500)
      * Inject hook_batt_get_status @ fothk VA 0x1400241c0 (file off 0x235c0)
      * 0x0400c (VA 0x140004c0c): b.ne 0x140005330 -> b.ne 0x140024100 (opcode 0x30 RX)
      * 0x11714 (VA 0x140012314): bl 0x140005928   -> bl 0x1400241c0 (Rate uW->mW & live SOC scaling)
  - v685.13804.20.7 UCM-UCSI Stability Fix:
      * 0x04ac0 (VA 0x1400056c0) & 0x04bec (VA 0x1400057ec): SendData TX/RX timeout 900ms -> 2000ms (#0x2d -> #0x64)
      * 0x28430 (VA 0x14002f630): blr x15 -> bl hook_s0idle_disable @ fothk VA 0x140024340 (disable S0 idle D3)
      * 0x03c60 (VA 0x140004860): b hook_retrieve_rx_ucsi11 @ fothk VA 0x140024360 (spinlock-protect UCSI_READ 0x11 copy)
      * 0x0ac00 (VA 0x14000b800): bl hook_ucsi_write @ fothk VA 0x1400244c0 (retry + PPM_RESET CCI wait + real NTSTATUS)
      * 0x0adac (VA 0x14000b9ac): bl hook_ucsi_read  @ fothk VA 0x140024400 (retry + STATUS_IO_TIMEOUT + zero stale copy)
  - v685.13804.20.8 UCM-UCSI Boot-Time & Runtime PpmReset Timeout Fix (Code 43):
      * 0x03108 (VA 0x140003d08): GLink-up settle delay 50ms (-500,000) -> 2500ms (-25,000,000) before PAN_EN + PMGL.LKST(1)
      * hook_ucsi_write @ fothk VA 0x1400244c0: when UCSI CTRL command == 0x01 (PPM_RESET), poll UCSI_READ (0x11)
        every 100ms up to 4.0s (re-sending PPM_RESET every 1.0s, capped safely inside UcmUcsiCx's 10s _DSM(1) budget)
        until ADSP sets CCI bit 27 (ResetCompletedIndicator), eliminating UcmUcsiCx's 640ms 20-poll PpmReset timeout.

Then strips original Authenticode signature, recomputes PE CheckSum, signs with
the CA:FALSE leaf certificate (np05j_leaf_chain.pem + np05j_leaf.key), verifies
with osslsigncode against np05j_testsign.crt, and updates qcpmicglink8480.inf
(UTF-16LE) to set CatalogFile=qcpmicglink8480.cat, IdleInWorkingState=0, and v685.13804.20.8.
"""

import hashlib
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import pefile

ROOT = Path("/home/antigravity/np05j-woa")
CERT_DIR = ROOT / "out" / "testsign_certs"
PMIC_DIR = ROOT / "out" / "np05j_driver_staging" / "Stage4_SubsysPilAudioPower" / "QcPmicGlink8480_WHQL"
BACKUP_DIR = ROOT / "extracted" / "backups"

PATCHES = [
    (0x22C48, b"soccp\x00", b"lpass\x00"),
    (0x22C50, b"PMIC_RTR_SOCCP_APPS\x00", b"PMIC_RTR_ADSP_APPS\x00\x00"),
    (0x22CC8, b"PMIC_LOGS_SOCCP_APPS\x00", b"PMIC_LOGS_ADSP_APPS\x00\x00"),
    # Fix UCM-UCSI Code 43 (Command: PpmReset) timeout when bridged via qcabd8480.sys:
    # qcabd8480 @ 0x140003750 calls IOCTL 0x80330fa4 (UCSI READ) with 4-byte InputBuffer (&0x30),
    # which qcpmicglink8480 @ 0x14000b99c forwards to 0x140005928(0x80332008, inBuf, inLen=4).
    # At VA 0x140005d88 (file off 0x5188), stock driver required inLen == 0xC even though it never
    # reads inBuf and builds a fixed 12B {0x800B, 1, 0x11} GLink header. Accept inLen >= 4 (both
    # 4B from qcabd8480 and 12B from direct callers):
    #   ccmp x3, #0xc, #0x0, ne (60 18 4c fa) -> ccmp x3, #0x4, #0x0, ne (60 18 44 fa)
    #   b.ne 0x140006458        (61 36 00 54) -> b.lo 0x140006458        (63 36 00 54)
    (0x05188, b"\x60\x18\x4c\xfa\x61\x36\x00\x54", b"\x60\x18\x44\xfa\x63\x36\x00\x54"),
    # Fix SM8750 ADSP dpm_usbc_cmd_write @ 0x60105e54 rejecting PAN_EN (0x800C/0x15) with 0x203
    # INVALID_PARAMETER: SC8480XP packs (OSType<<3)|Ver = 0x09 into payload[4], which SM8750 ADSP
    # validates as port_index <= 3 (blocking UPAN & causing 1,500ms PPM_RESET stall!):
    #   VA 0x1400039ec (file off 0x02dec): bfxil w8, w9, #0, #7 (28 19 00 33) -> mov w8, #0 (08 00 80 52)
    (0x02DEC, b"\x28\x19\x00\x33", b"\x08\x00\x80\x52"),
    # Fix UCM-UCSI Code 43 (Command: PpmReset) notification drop on SM8750 ADSP:
    # At VA 0x1400022f4, driver loads w24 = *(u32*)(ucsi_notify_ind_msg + 0x10) (receiver field).
    # SC8480XP SOCCP sets receiver=0, whereas SM8750 ADSP sets receiver=1 (APSS). At VA 0x1400025d8
    # (file off 0x019D8), `cbz w24, 0x14000260c` dropped 100% of ADSP UCSI_NOTIFY (0x800B) messages
    # and never evaluated ACPI PMGL.USBN(0x80)! Unconditionally branch to 0x14000260c:
    #   VA 0x1400025d8 (file off 0x019d8): cbz w24, #0x14000260c (b8 01 00 34) -> b #0x14000260c (0d 00 00 14)
    (0x019D8, b"\xb8\x01\x00\x34", b"\x0d\x00\x00\x14"),
    # Fix IOCTL 0x80092044 (QCOM_CHARGE_LIMIT_REQ, 12B) rejected because SC8480XP checked inLen == 4B:
    #   VA 0x140005ccc (file off 0x050cc): ccmp x3, #4, #0, ne (60 18 44 fa) -> ccmp x3, #0xc, #0, ne (60 18 4c fa)
    (0x050CC, b"\x60\x18\x44\xfa", b"\x60\x18\x4c\xfa"),
    # Fix Battery 100%-stuck notify drop on ADSP ChargerPD:
    # At VA 0x140005adc..0x140005b1c, IOCTL 0x80092014 (SET_STATUS_NOTIFY_CRITERIA, opcode 4) skipped
    # transmitting to ADSP once [ctx+0xb44]==1 with matching criteria, leaving ADSP [ctx+0x3c0]==0 if
    # early boot raced or criteria re-armed. Unconditionally transmit criteria to ADSP:
    #   VA 0x140005aec (file off 0x04eec): b.eq #0x140005b20 (a0 01 00 54) -> b #0x140005b20 (0d 00 00 14)
    (0x04EEC, b"\xa0\x01\x00\x54", b"\x0d\x00\x00\x14"),
    # Fix UCM-UCSI spurious 900ms GLINK timeouts during PD/VDM negotiation or concurrent battery polling:
    # PmicGlink_SendData waits up to N * 20ms in Loop 1 (0x1400056c0) and Loop 2 (0x1400057ec).
    # Increase 0x2d (45 * 20ms = 900ms) -> 0x64 (100 * 20ms = 2,000ms), fitting 1 retry within UcmUcsi 5s timeout:
    (0x04AC0, b"\x9f\xb6\x00\x71", b"\x9f\x92\x01\x71"),
    (0x04BEC, b"\xbf\xb6\x00\x71", b"\xbf\x92\x01\x71"),
    # Fix UCM-UCSI boot-time PpmReset Code 43 race on SM8750 ADSP ChargerPD:
    # GLink-connected work item (0x1400038c0) slept only 50ms (-500,000 @ VA 0x140003d08, sole ref 0x1400039f4)
    # before queuing PAN_EN and calling PMGL.LKST(1) -> Notify(\_SB.UCSI, 1), waking UcmUcsiCx while ADSP
    # ChargerPD was still initializing. Increase settle delay 50ms -> 2,500ms (-25,000,000 = 0xfffffffffe8287c0):
    (0x03108, b"\xe0\x5e\xf8\xff\xff\xff\xff\xff", b"\xc0\x87\x82\xfe\xff\xff\xff\xff"),
    # Fix S5/Restart 180s BugCheck 0x9F (DRIVER_POWER_STATE_FAILURE) shutdown deadlock:
    # 1. VA 0x140030430 (file off 0x29230): WDF_IO_QUEUE_CONFIG {DispatchType=1 (Sequential), PowerManaged=2 (WdfUseDefault->WdfTrue)}
    #    -> PowerManaged=0 (WdfFalse), matching qcabd8480.sys so KMDF never silently freezes sibling IOCTLs (qcbattminiclass8480,
    #    Np05jThermalPerf, UcmUcsiAcpiClient) in FxIoQueuePowerOff during S5->D3 shutdown.
    (0x29230, b"\x01\x00\x00\x00\x02\x00\x00\x00", b"\x01\x00\x00\x00\x00\x00\x00\x00"),
    # 2. VA 0x14002fa0c (file off 0x2880c) in EvtDeviceSelfManagedIoSuspend:
    #    ldr x8, [x8, #0x4e0] (WdfIoQueueStopSynchronously — holds new requests forever!)
    #    -> ldr x8, [x8, #0x520] (WdfIoQueuePurgeSynchronously — immediately fails new requests with STATUS_INVALID_DEVICE_STATE
    #    and cancels queued requests; EvtDeviceSelfManagedIoRestart & D0Entry already call WdfIoQueueStart on D3->D0 resume).
    (0x2880C, b"\x08\x71\x42\xf9", b"\x08\x91\x42\xf9"),
]

DESKTOP_PMIC_DIR = ROOT / "out" / "np05j_desktop_driver_pack_work" / "components" / "QC8750" / "Drivers" / "SOC" / "PMIC" / "GLINK"
BATT_DIR = ROOT / "out" / "np05j_driver_staging" / "Stage4_SubsysPilAudioPower" / "qcbattminiclass8480"
DESKTOP_BATT_DIR = ROOT / "out" / "np05j_desktop_driver_pack_work" / "components" / "QC8750" / "Drivers" / "Battery" / "BatteryManager"
sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))
from build_cat_v2 import build_signed_cat_v2, flat_sha256  # noqa: E402

DATA_VSIZE_ORIG = 0x5918
DATA_VSIZE_NEW = 0x59C0
FOTHK_CAVE_FILE_OFF = 0x23500
FOTHK_CAVE_FILE_END = 0x24400
HOOK_A_FILE_OFF = 0x0400C  # VA 0x140004c0c
HOOK_A_ORIG = bytes.fromhex("21390054")  # b.ne #0x140005330
HOOK_B_FILE_OFF = 0x11714  # VA 0x140012314
HOOK_B_ORIG = bytes.fromhex("85cdff97")  # bl #0x140005928
HOOK_C_FILE_OFF = 0x28430  # PAGE VA 0x14002f630
HOOK_C_ORIG = bytes.fromhex("e0013fd6")  # blr x15 (WdfDeviceAssignS0IdleSettings)
HOOK_D_FILE_OFF = 0x03C60  # VA 0x140004860
HOOK_D_ORIG = bytes.fromhex("030680d2")  # mov x3, #0x30
HOOK_E_FILE_OFF = 0x0AC00  # VA 0x14000b800 (8B)
HOOK_E_ORIG = bytes.fromhex("4ae8ff9711000014")  # bl 0x140005928; b 0x14000b848
HOOK_F_FILE_OFF = 0x0ADAC  # VA 0x14000b9ac (16B)
HOOK_F_ORIG = bytes.fromhex("dfe7ff97480380b9030680d2f703002a")  # bl 0x140005928; ldrsw x8,[x26]; mov x3,#0x30; mov w23,w0
HOOK_G_FILE_OFF = 0x02F7C  # VA 0x140003b7c (4B): SSR buffered UCSI_WRITE replay
HOOK_G_ORIG = bytes.fromhex("6b070094")  # bl #0x140005928
HOOK_H_FILE_OFF = 0x02F84  # VA 0x140003b84 (4B): GLink link-state change (connect & disconnect)
HOOK_H_ORIG = bytes.fromhex("9ba77939")  # ldrb w27, [x28, #0xe69]
HOOK_I_FILE_OFF = 0x11924  # VA 0x140012524 (4B): 0x8009* IOCTL dispatch tail (before unknown fallthrough)
HOOK_I_ORIG = bytes.fromhex("a80000b0")  # adrp x8, #0x140027000

ARM64_BATTERY_ASM = r"""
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

.section .hook_rx, "ax"
.global hook_retrieve_rx_op30
hook_retrieve_rx_op30:
    /* Handle ADSP MSG_OWNER_BC (0x800A) opcodes 0x30..0x33 */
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
    str     w9, [x12, #0x18]
    str     w10, [x12, #0x1c]
    str     w11, [x12, #0x20]
    str     w21, [x12, #0x38]
    dmb     ishst
    ldr     w13, [x12, #0x24]
    add     w13, w13, #1
    str     w13, [x12, #0x24]

    cmp     w11, #0
    csel    w27, wzr, w27, eq
    b       shared_clear_release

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

    /* Fix ADSP Rate ([x19, #0x30]): SM8750 ADSP always reports uW -> convert uW -> mW
     * unconditionally for every non-sentinel value (eliminates <1000 uW discontinuity),
     * then align sign with PowerState ([x19, #0x24]). */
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

.section .hook_batt_ext, "ax"
.global hook_batt_ext
hook_batt_ext:
    /* 5-second cache TTL on Android BC_BATTERY_STATUS_GET (opcode=0x30, prop_id=4) using
     * KUSER_SHARED_DATA.InterruptTime (0xFFFFF78000000008, 100ns ticks; 5s = 0x02FAF080).
     * Cache slots in g_Np05jBc (PAGE_2C000 + 0x940): +0x28 LastPowerState, +0x2C CachedSoc, +0x30 LastTick64.
     * TX request packet is built on the caller stack [sp, #0x30..#0x47] to prevent concurrent TX races. */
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
    /* Build 24B opcode=0x30 request on per-thread stack [sp, #0x30..#0x47] */
    add     x2, sp, #0x30
    mov     w8, #0x800a
    mov     w9, #1
    stp     w8, w9, [x2, #0x00]
    mov     w10, #0x30
    stp     w10, wzr, [x2, #0x08]
    mov     w11, #4
    stp     w11, wzr, [x2, #0x10]

    dmb     ishld
    ldr     w22, [x21, #0x24]

    mov     x0, x19
    mov     w1, #0x30
    mov     x3, #0x18
    mov     w4, #1
    bl      PmicGlink_SendData

    cbnz    w0, hook_batt_done
    dmb     ishld
    ldr     w8, [x21, #0x24]
    cmp     w8, w22
    b.eq    hook_batt_done
    ldr     w8, [x21, #0x20]
    cbnz    w8, hook_batt_done
    ldr     w8, [x21, #0x18]
    cmp     w8, #4
    b.ne    hook_batt_done
    ldr     w9, [x21, #0x1c]
    mov     w10, #10000
    cmp     w9, w10
    b.hi    hook_batt_done

    /* Update 5s SOC cache */
    movz    x14, #0x0008
    movk    x14, #0xf780, lsl #32
    movk    x14, #0xffff, lsl #48
    ldr     x15, [x14]
    ldr     w11, [x19, #0x24]
    str     w11, [x21, #0x28]
    str     w9,  [x21, #0x2c]
    str     x15, [x21, #0x30]

.Lscale_soc:
    mov     x8, #0x13f0
    ldrb    w8, [x19, x8]
    cbnz    w8, .Luse_fcc
    ldr     w11, [x19, #0x28]
    cbz     w11, .Luse_fcc
    cmn     w11, #1
    b.ne    .Lhave_fcc
.Luse_fcc:
    ldr     w11, [x19, #0x48]
.Lhave_fcc:
    cbz     w11, hook_batt_done
    cmn     w11, #1
    b.eq    hook_batt_done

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

.section .hook_s0idle, "ax"
.global hook_s0idle_disable
hook_s0idle_disable:
    mov     w8, #1                  /* IdleDoNotAllowUserControl (1) */
    str     w8, [x2, #0x10]         /* UserControlOfIdleSettings */
    str     wzr, [x2, #0x14]        /* Enabled = WdfFalse (0) */
    br      x15                     /* Tail-call CFG-validated WdfDeviceAssignS0IdleSettings */

.section .hook_ucsi11, "ax"
.global hook_retrieve_rx_ucsi11
hook_retrieve_rx_ucsi11:
    adrp    x24, PAGE_27000
    ldr     x8, [x24, #0x878]
    adrp    x23, PAGE_27000
    ldr     x0, [x23, #0x8a8]
    ldr     x1, [x19, #0xb30]
    ldr     x15, [x8, #0x9e0]       /* WdfSpinLockAcquire */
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

    /* Copy 48B [x9+0x0c..+0x3b] -> [x19+0xe70..+0xe9f] atomically under spinlock */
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
    ldr     x15, [x8, #0x9e8]       /* WdfSpinLockRelease */
    adrp    x16, PAGE_25000
    ldr     x16, [x16, #0x250]
    blr     x16
    blr     x15
    b       ret_default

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

    mov     x19, x0                 /* ctx */
    mov     w20, w1                 /* 0x80332004 (UCSI_WRITE) */
    mov     x21, x2                 /* inBuf (48B UCSI block: [8..15]=CTRL) */
    mov     x22, x3                 /* inLen (0x30) */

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
    /* If UCSI command == 0x01 (PPM_RESET), wait inside _DSM(1)'s 10s budget until ADSP sets
       CCI bit 27 (ResetCompletedIndicator = 0x08000000), preventing UcmUcsiCx's 640ms 20-poll timeout. */
    cmp     x22, #0x10
    b.lo    .Lucsi_wr_ok
    ldrb    w8, [x21, #0x08]        /* CTRL.Command */
    cmp     w8, #1                  /* UCSI_CMD_PPM_RESET */
    b.ne    .Lucsi_wr_ok
    ldrb    w8, [x19, #0xe69]       /* GLinkConnected */
    cbz     w8, .Lucsi_wr_ok

    /* [sp, #0x40] = -1,000,000 (-100ms in 100ns units); [sp, #0x48] = 0x30 (dummy4 for UCSI_READ) */
    movn    x8, #0x423f
    movk    x8, #0xfff0, lsl #16
    str     x8, [sp, #0x40]
    mov     w8, #0x30
    str     w8, [sp, #0x48]
    mov     w23, #0                 /* elapsed budget in 100ms ticks (cap = 40 => 4.0s max) */
    mov     w24, #10                /* ticks until PPM_RESET resend (every 1.0s) */

.Lucsi_wr_poll_loop:
    mov     w0, #0                  /* KernelMode */
    mov     w1, #0                  /* Alertable = FALSE */
    add     x2, sp, #0x40           /* &interval (-100ms) */
    adrp    x8, PAGE_25000
    ldr     x8, [x8, #0x1f0]        /* ntoskrnl!KeDelayExecutionThread */
    blr     x8
    add     w23, w23, #1

    ldrb    w8, [x19, #0xe69]
    cbz     w8, .Lucsi_wr_ok

    mov     x0, x19
    movz    w1, #0x2008
    movk    w1, #0x8033, lsl #16    /* 0x80332008 (UCSI_READ 0x11) */
    add     x2, sp, #0x48           /* &dummy4 */
    mov     x3, #4
    bl      PmicGlink_SyncSendReceive
    cbnz    w0, .Lucsi_wr_rd_fail

    ldr     w8, [x19, #0xe74]       /* live CCI from ADSP UCSI_READ */
    tbnz    w8, #27, .Lucsi_wr_ok   /* ResetCompletedIndicator == 1 -> done! */
    b       .Lucsi_wr_chk_budget

.Lucsi_wr_rd_fail:
    /* Account for ~2s SyncSendReceive timeout so wall time stays strictly < 10s _DSM(1) limit */
    add     w23, w23, #19
    mov     w24, #1

.Lucsi_wr_chk_budget:
    cmp     w23, #40
    b.hs    .Lucsi_wr_ok
    subs    w24, w24, #1
    b.gt    .Lucsi_wr_poll_loop

    /* Re-send UCSI_WRITE(PPM_RESET) in case ADSP dropped earlier reset during ChargerPD init */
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
    /* Acquire ctx->Lock ([x19 + 0xb30]) before copying 48B [x19+0xe70..+0xe9f] -> [x25]
       so concurrent UCSI_READ / RX DPC never produces a torn CCI/MESSAGE_IN block. */
    adrp    x9, PAGE_27000
    ldr     x8, [x9, #0x878]
    ldr     x0, [x9, #0x8a8]
    ldr     x1, [x19, #0xb30]
    ldr     x15, [x8, #0x9e0]       /* WdfSpinLockAcquire */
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
    ldr     x15, [x8, #0x9e8]       /* WdfSpinLockRelease */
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

.section .hook_ssr, "ax"
.global hook_ssr_ucsi_replay
hook_ssr_ucsi_replay:
    pacibsp
    stp     x29, x30, [sp, #-0x20]!
    stp     x19, x20, [sp, #0x10]
    mov     x29, sp

    /* Replay buffered offline UCSI_WRITE via hook_ucsi_write_core (retry + PPM_RESET CCI wait),
       then zero DAT_14002c688 (48B) so future SSRs never replay a stale command. */
    bl      hook_ucsi_write_core
    mov     w19, w0

    adrp    x8, PAGE_2C000
    add     x9, x8, #0x688
    stp     xzr, xzr, [x9, #0x00]
    stp     xzr, xzr, [x9, #0x10]
    stp     xzr, xzr, [x9, #0x20]

    /* Also invalidate 5s battery SOC cache timestamp */
    add     x9, x8, #0x940
    str     xzr, [x9, #0x30]

    mov     w0, w19
    ldp     x19, x20, [sp, #0x10]
    ldp     x29, x30, [sp], #0x20
    autibsp
    ret

.global hook_ssr_invalidate_cache
hook_ssr_invalidate_cache:
    /* Called at VA 0x140003b84 (BOTH GLink connect & disconnect). Preserve x8 (live across call)! */
    adrp    x9, PAGE_2C000
    add     x9, x9, #0x940
    str     xzr, [x9, #0x30]
    ldrb    w27, [x28, #0xe69]
    ret

.section .hook_bc_raw, "ax"
.global hook_ioctl_bc_raw
hook_ioctl_bc_raw:
    /* Entered at VA 0x140012524 (orig: adrp x8, PAGE_27000):
       w22=IoControlCode, x21=ctx, x27=WDFREQUEST, x26=inBuf, x24=inLen, x19=outBuf, [sp,#0x70]=outLen */
    movz    w8, #0x2048
    movk    w8, #0x8009, lsl #16    /* IOCTL_NP05J_PMIC_BC_RAW = 0x80092048 */
    cmp     w22, w8
    b.eq    .Lbc_raw_match
    adrp    x8, PAGE_27000
    b       ioctl_dispatch_resume   /* 0x140012528 */

.Lbc_raw_match:
    ldrb    w8, [x21, #0xe69]       /* GLinkConnected */
    cbnz    w8, .Lbc_raw_chk_buf
    movz    w20, #0x00a3
    movk    w20, #0xc000, lsl #16   /* STATUS_DEVICE_NOT_READY (0xC00000A3) */
    b       ioctl_complete          /* 0x140012744 */

.Lbc_raw_chk_buf:
    cbz     x26, .Lbc_raw_inval
    cmp     x24, #0x10
    b.ne    .Lbc_raw_inval
    cbz     x19, .Lbc_raw_inval
    ldr     x8, [sp, #0x70]
    cmp     x8, #0x10
    b.lo    .Lbc_raw_inval

    mov     x0, x21                 /* ctx */
    mov     x1, x26                 /* inBuf  (16B) */
    mov     x2, x19                 /* outBuf (>=16B) */
    add     x3, sp, #0x50           /* &bytesReturned */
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

    mov     x19, x0                 /* ctx */
    mov     x20, x2                 /* outBuf */
    mov     x21, x3                 /* &bytesReturned */
    ldp     w22, w8, [x1, #0x00]    /* w22=Opcode, w8=BatteryId */
    ldp     w9, w10, [x1, #0x08]    /* w9=PropertyId, w10=Value */

    cmp     w22, #0x47              /* BC_SHUTDOWN_NOTIFY */
    b.ne    .Lbc_chk_op30

    /* 16B notify packet: {0x800A, 2 (MSG_TYPE_NOTIFY), 0x47, Val} */
    add     x2, sp, #0x40
    mov     w11, #0x800a
    mov     w12, #2
    stp     w11, w12, [x2, #0x00]
    stp     w22, w10, [x2, #0x08]
    mov     x0, x19
    mov     w1, #0x47
    mov     x3, #0x10
    mov     w4, #0                  /* wait=0 (TX_DONE only) */
    bl      PmicGlink_SendData
    cbz     w0, .Lbc_47_done
    tbnz    w0, #31, .Lbc_47_done
    movz    w0, #0x00b5
    movk    w0, #0xc000, lsl #16    /* STATUS_IO_TIMEOUT */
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
    movk    w0, #0xc000, lsl #16    /* STATUS_INVALID_PARAMETER */
    b       .Lbc_ret

.Lbc_do_req:
    /* 24B request packet: {0x800A, 1 (REQ_RESP), Opcode, BatteryId, PropId, Val} */
    add     x2, sp, #0x40
    mov     w11, #0x800a
    mov     w12, #1
    stp     w11, w12, [x2, #0x00]
    stp     w22, w8,  [x2, #0x08]
    stp     w9,  w10, [x2, #0x10]

    adrp    x23, PAGE_2C000
    add     x23, x23, #0x940        /* g_Np05jBc */
    dmb     ishld
    ldr     w24, [x23, #0x24]       /* seq snapshot */

    mov     x0, x19
    mov     w1, w22                 /* opcode */
    mov     x3, #0x18
    mov     w4, #1                  /* wait=1 (TX + RX) */
    bl      PmicGlink_SendData
    cbz     w0, .Lbc_rx_chk
    tbnz    w0, #31, .Lbc_ret
    movz    w0, #0x00b5
    movk    w0, #0xc000, lsl #16    /* map STATUS_TIMEOUT -> STATUS_IO_TIMEOUT */
    b       .Lbc_ret

.Lbc_rx_chk:
    dmb     ishld
    ldr     w11, [x23, #0x24]
    cmp     w11, w24
    b.ne    .Lbc_rx_ok
    movz    w0, #0x00b5
    movk    w0, #0xc000, lsl #16
    b       .Lbc_ret

.Lbc_rx_ok:
    ldr     w8,  [x23, #0x38]       /* resp Opcode */
    ldr     w9,  [x23, #0x18]       /* resp PropertyId */
    ldr     w10, [x23, #0x1c]       /* resp Value */
    ldr     w11, [x23, #0x20]       /* resp RetCode */
    stp     w8,  w9,  [x20, #0x00]
    stp     w10, w11, [x20, #0x08]
    mov     x12, #0x10
    str     x12, [x21]
    movz    w13, #0x0001
    movk    w13, #0xc000, lsl #16   /* STATUS_UNSUCCESSFUL if RetCode != 0 */
    cmp     w11, #0
    csel    w0, wzr, w13, eq

.Lbc_ret:
    ldp     x23, x24, [sp, #0x30]
    ldp     x21, x22, [sp, #0x20]
    ldp     x19, x20, [sp, #0x10]
    ldp     x29, x30, [sp], #0x60
    autibsp
    ret
"""

LINKER_SCRIPT = """
ret_default = 0x140005330;
ret_ucsi11_locked_zero = 0x1400052e8;
shared_clear_release = 0x1400045f8;
ucsi_write_epilogue = 0x14000b8bc;
ucsi_read_log_ok = 0x14000ba28;
ucsi_read_epilogue = 0x14000bb00;
ioctl_dispatch_resume = 0x140012528;
ioctl_complete = 0x140012744;
PmicGlink_SyncSendReceive = 0x140005928;
PmicGlink_SendData = 0x140005368;
PAGE_25000 = 0x140025000;
PAGE_27000 = 0x140027000;
PAGE_2C000 = 0x14002c000;

SECTIONS {
    . = 0x140003b7c;
    .hook_g : { *(.hook_g) }
    . = 0x140003b84;
    .hook_h : { *(.hook_h) }
    . = 0x140004860;
    .hook_d : { *(.hook_d) }
    . = 0x140004c0c;
    .hook_a : { *(.hook_a) }
    . = 0x14000b800;
    .hook_e : { *(.hook_e) }
    . = 0x14000b9ac;
    .hook_f : { *(.hook_f) }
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
    . = 0x14002f630;
    .hook_c : { *(.hook_c) }
}
"""


def assemble_battery_hooks(tdp: Path) -> dict[str, bytes]:
    asm_p = tdp / "batt_hooks.s"
    obj_p = tdp / "batt_hooks.o"
    lds_p = tdp / "batt_hooks.ld"
    elf_p = tdp / "batt_hooks.elf"

    asm_p.write_text(ARM64_BATTERY_ASM, encoding="utf-8")
    lds_p.write_text(LINKER_SCRIPT, encoding="utf-8")
    run_checked(["aarch64-linux-gnu-as", "-o", str(obj_p), str(asm_p)])
    run_checked(["ld.lld", "-T", str(lds_p), "-o", str(elf_p), str(obj_p)])

    out: dict[str, bytes] = {}
    secs = (
        ".hook_a", ".hook_b", ".hook_c", ".hook_d", ".hook_e", ".hook_f", ".hook_g", ".hook_h", ".hook_i",
        ".hook_rx", ".hook_batt", ".hook_batt_ext", ".hook_s0idle", ".hook_ucsi11",
        ".hook_ucsi_wr", ".hook_ucsi_rd", ".hook_ssr", ".hook_bc_raw",
    )
    for sec in secs:
        bin_p = tdp / f"{sec.lstrip('.')}.bin"
        run_checked(["llvm-objcopy", "-O", "binary", f"--only-section={sec}", str(elf_p), str(bin_p)])
        out[sec] = bin_p.read_bytes()

    assert len(out[".hook_a"]) == 4, f".hook_a unexpected len {len(out['.hook_a'])}"
    assert len(out[".hook_b"]) == 4, f".hook_b unexpected len {len(out['.hook_b'])}"
    assert len(out[".hook_c"]) == 4, f".hook_c unexpected len {len(out['.hook_c'])}"
    assert len(out[".hook_d"]) == 4, f".hook_d unexpected len {len(out['.hook_d'])}"
    assert len(out[".hook_e"]) == 8, f".hook_e unexpected len {len(out['.hook_e'])}"
    assert len(out[".hook_f"]) == 16, f".hook_f unexpected len {len(out['.hook_f'])}"
    assert len(out[".hook_g"]) == 4, f".hook_g unexpected len {len(out['.hook_g'])}"
    assert len(out[".hook_h"]) == 4, f".hook_h unexpected len {len(out['.hook_h'])}"
    assert len(out[".hook_i"]) == 4, f".hook_i unexpected len {len(out['.hook_i'])}"
    assert len(out[".hook_rx"]) <= 0xC0, f".hook_rx overflow ({len(out['.hook_rx'])}B > 192B)!"
    assert len(out[".hook_batt"]) <= 0x180, f".hook_batt overflow ({len(out['.hook_batt'])}B > 384B)!"
    assert len(out[".hook_s0idle"]) <= 0x20, f".hook_s0idle overflow ({len(out['.hook_s0idle'])}B > 32B)!"
    assert len(out[".hook_ucsi11"]) <= 0xA0, f".hook_ucsi11 overflow ({len(out['.hook_ucsi11'])}B > 160B)!"
    assert len(out[".hook_ucsi_rd"]) <= 0x140, f".hook_ucsi_rd overflow ({len(out['.hook_ucsi_rd'])}B > 320B)!"
    assert len(out[".hook_ucsi_wr"]) <= 0x1C0, f".hook_ucsi_wr overflow ({len(out['.hook_ucsi_wr'])}B > 448B)!"
    assert len(out[".hook_batt_ext"]) <= 0x200, f".hook_batt_ext overflow ({len(out['.hook_batt_ext'])}B > 512B)!"
    assert len(out[".hook_ssr"]) <= 0x100, f".hook_ssr overflow ({len(out['.hook_ssr'])}B > 256B)!"
    assert len(out[".hook_bc_raw"]) <= 0x300, f".hook_bc_raw overflow ({len(out['.hook_bc_raw'])}B > 768B)!"
    return out


def run_checked(cmd: list[str]):
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        print(f"[FAIL] {' '.join(cmd)}", file=sys.stderr)
        print(res.stdout, file=sys.stderr)
        print(res.stderr, file=sys.stderr)
        sys.exit(res.returncode)
    return res.stdout


def ensure_leaf_cert() -> tuple[Path, Path, Path, Path]:
    from datetime import datetime, timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    root_crt = CERT_DIR / "np05j_testsign.crt"
    root_key = CERT_DIR / "np05j_testsign.key"
    leaf_key = CERT_DIR / "np05j_leaf.key"
    leaf_crt = CERT_DIR / "np05j_leaf.crt"
    chain_pem = CERT_DIR / "np05j_leaf_chain.pem"

    assert root_crt.exists() and root_key.exists(), "Missing np05j_testsign Root CA!"

    need_regen = not (leaf_key.exists() and leaf_crt.exists() and chain_pem.exists())
    if not need_regen:
        existing = x509.load_pem_x509_certificate(leaf_crt.read_bytes())
        if existing.not_valid_before_utc.year > 2015:
            need_regen = True

    if need_regen:
        print("[CERT] Generating backdated 2015-2045 CA:FALSE leaf code-signing cert chained to np05j_testsign.crt...")
        ca_cert = x509.load_pem_x509_certificate(root_crt.read_bytes())
        ca_priv = serialization.load_pem_private_key(root_key.read_bytes(), password=None)

        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, "NP05J-WoA Kernel Driver Signer"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "NP05J-WoA"),
        ])
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(ca_cert.subject)
            .public_key(priv.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime(2015, 1, 1, 0, 0, 0, tzinfo=timezone.utc))
            .not_valid_after(datetime(2045, 1, 1, 0, 0, 0, tzinfo=timezone.utc))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(priv.public_key()), critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()),
                critical=False,
            )
            .sign(private_key=ca_priv, algorithm=hashes.SHA256())
        )

        leaf_key.write_bytes(
            priv.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        leaf_crt.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        chain_pem.write_text(
            leaf_crt.read_text(encoding="utf-8") + "\n" + root_crt.read_text(encoding="utf-8"),
            encoding="utf-8",
        )

    # Verify leaf cert is CA:FALSE, 2015-2045, and chains cleanly to Root CA
    txt = run_checked(["openssl", "x509", "-in", str(leaf_crt), "-noout", "-text"])
    assert "CA:FALSE" in txt, "Leaf cert MUST have CA:FALSE!"
    assert "Code Signing" in txt, "Leaf cert MUST have Code Signing EKU!"
    assert "2015" in txt and "2045" in txt, "Leaf cert MUST be backdated 2015-2045!"
    run_checked(["openssl", "verify", "-CAfile", str(root_crt), str(leaf_crt)])
    print(f"[CERT OK] {leaf_crt.name} (CA:FALSE, 2015-2045, Code Signing) verified against {root_crt.name}")
    return root_crt, leaf_key, leaf_crt, chain_pem


def patch_qcpmicglink():
    root_crt, leaf_key, leaf_crt, chain_pem = ensure_leaf_cert()
    sys_path = PMIC_DIR / "qcpmicglink8480.sys"
    inf_path = PMIC_DIR / "qcpmicglink8480.inf"
    cat_path = PMIC_DIR / "qcpmicglink8480.cat"

    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    orig_backup = BACKUP_DIR / "qcpmicglink8480.sys.orig"
    if not orig_backup.exists():
        shutil.copy2(sys_path, orig_backup)
        print(f"[BACKUP] Saved clean original -> {orig_backup}")

    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        stripped = tdp / "qcpmicglink8480.stripped.sys"
        patched = tdp / "qcpmicglink8480.patched.sys"
        signed = tdp / "qcpmicglink8480.signed.sys"

        # 1. Strip existing WHQL Authenticode signature cleanly
        run_checked(["osslsigncode", "remove-signature", "-in", str(orig_backup), "-out", str(stripped)])

        # 2. Apply all 8 base SM8750 ADSP ChargerPD + UCSI READ + PAN_EN + Charge Limit + Battery Notify binary patches
        data = bytearray(stripped.read_bytes())
        for off, old_b, new_b in PATCHES:
            assert len(old_b) == len(new_b), f"Length mismatch at {off:#x}"
            actual = bytes(data[off:off + len(old_b)])
            assert actual == old_b, f"Mismatch at {off:#x}: expected {old_b!r}, found {actual!r}"
            data[off:off + len(new_b)] = new_b
            print(f"[PATCH] {off:#07x}: {old_b!r} -> {new_b!r}")

        # 2b. Apply v20.6..20.10 Live Battery SOC (opcode 0x30) + Rate uW->mW + UCM-UCSI + SSR patches
        assert all(b == 0 for b in data[FOTHK_CAVE_FILE_OFF:FOTHK_CAVE_FILE_END]), "fothk cave not clean!"
        assert bytes(data[HOOK_A_FILE_OFF:HOOK_A_FILE_OFF + 4]) == HOOK_A_ORIG, "Hook A bytes mismatch!"
        assert bytes(data[HOOK_B_FILE_OFF:HOOK_B_FILE_OFF + 4]) == HOOK_B_ORIG, "Hook B bytes mismatch!"
        assert bytes(data[HOOK_C_FILE_OFF:HOOK_C_FILE_OFF + 4]) == HOOK_C_ORIG, "Hook C bytes mismatch!"
        assert bytes(data[HOOK_D_FILE_OFF:HOOK_D_FILE_OFF + 4]) == HOOK_D_ORIG, "Hook D bytes mismatch!"
        assert bytes(data[HOOK_E_FILE_OFF:HOOK_E_FILE_OFF + 8]) == HOOK_E_ORIG, "Hook E bytes mismatch!"
        assert bytes(data[HOOK_F_FILE_OFF:HOOK_F_FILE_OFF + 16]) == HOOK_F_ORIG, "Hook F bytes mismatch!"
        assert bytes(data[HOOK_G_FILE_OFF:HOOK_G_FILE_OFF + 4]) == HOOK_G_ORIG, "Hook G bytes mismatch!"
        assert bytes(data[HOOK_H_FILE_OFF:HOOK_H_FILE_OFF + 4]) == HOOK_H_ORIG, "Hook H bytes mismatch!"
        assert bytes(data[HOOK_I_FILE_OFF:HOOK_I_FILE_OFF + 4]) == HOOK_I_ORIG, "Hook I bytes mismatch!"

        hooks = assemble_battery_hooks(tdp)
        data[HOOK_A_FILE_OFF:HOOK_A_FILE_OFF + 4] = hooks[".hook_a"]
        data[HOOK_B_FILE_OFF:HOOK_B_FILE_OFF + 4] = hooks[".hook_b"]
        data[HOOK_C_FILE_OFF:HOOK_C_FILE_OFF + 4] = hooks[".hook_c"]
        data[HOOK_D_FILE_OFF:HOOK_D_FILE_OFF + 4] = hooks[".hook_d"]
        data[HOOK_E_FILE_OFF:HOOK_E_FILE_OFF + 8] = hooks[".hook_e"]
        data[HOOK_F_FILE_OFF:HOOK_F_FILE_OFF + 16] = hooks[".hook_f"]
        data[HOOK_G_FILE_OFF:HOOK_G_FILE_OFF + 4] = hooks[".hook_g"]
        data[HOOK_H_FILE_OFF:HOOK_H_FILE_OFF + 4] = hooks[".hook_h"]
        data[HOOK_I_FILE_OFF:HOOK_I_FILE_OFF + 4] = hooks[".hook_i"]
        data[0x23500:0x23500 + len(hooks[".hook_rx"])] = hooks[".hook_rx"]
        data[0x235C0:0x235C0 + len(hooks[".hook_batt"])] = hooks[".hook_batt"]
        data[0x23740:0x23740 + len(hooks[".hook_s0idle"])] = hooks[".hook_s0idle"]
        data[0x23760:0x23760 + len(hooks[".hook_ucsi11"])] = hooks[".hook_ucsi11"]
        data[0x23800:0x23800 + len(hooks[".hook_ucsi_rd"])] = hooks[".hook_ucsi_rd"]
        data[0x23940:0x23940 + len(hooks[".hook_ucsi_wr"])] = hooks[".hook_ucsi_wr"]
        data[0x23B00:0x23B00 + len(hooks[".hook_batt_ext"])] = hooks[".hook_batt_ext"]
        data[0x23D00:0x23D00 + len(hooks[".hook_ssr"])] = hooks[".hook_ssr"]
        data[0x23E00:0x23E00 + len(hooks[".hook_bc_raw"])] = hooks[".hook_bc_raw"]
        print(
            f"[PATCH] Battery+UCSI+SSR+BC_RAW hooks: .hook_a={hooks['.hook_a'].hex()} .hook_b={hooks['.hook_b'].hex()} "
            f".hook_c={hooks['.hook_c'].hex()} .hook_d={hooks['.hook_d'].hex()} "
            f".hook_e={hooks['.hook_e'].hex()} .hook_f={hooks['.hook_f'].hex()} "
            f".hook_g={hooks['.hook_g'].hex()} .hook_h={hooks['.hook_h'].hex()} "
            f".hook_i={hooks['.hook_i'].hex()}"
        )
        print(
            f"        caves: rx={len(hooks['.hook_rx'])}B batt={len(hooks['.hook_batt'])}B "
            f"s0idle={len(hooks['.hook_s0idle'])}B ucsi11={len(hooks['.hook_ucsi11'])}B "
            f"rd={len(hooks['.hook_ucsi_rd'])}B wr={len(hooks['.hook_ucsi_wr'])}B "
            f"ext={len(hooks['.hook_batt_ext'])}B ssr={len(hooks['.hook_ssr'])}B "
            f"bc_raw={len(hooks['.hook_bc_raw'])}B"
        )

        # 3. Bump .data Misc_VirtualSize 0x5918 -> 0x59c0 (for g_Np05jBc @ 0x14002c940) & recompute PE CheckSum
        pe = pefile.PE(data=bytes(data), fast_load=False)
        assert pe.FILE_HEADER.Machine == 0xAA64, "Not ARM64 PE!"
        data_secs = [s for s in pe.sections if s.Name.rstrip(b"\x00") == b".data"]
        assert len(data_secs) == 1, "Expected single .data section!"
        dsec = data_secs[0]
        assert dsec.Misc_VirtualSize == DATA_VSIZE_ORIG, f".data Misc_VirtualSize {dsec.Misc_VirtualSize:#x} != {DATA_VSIZE_ORIG:#x}"
        dsec.Misc_VirtualSize = DATA_VSIZE_NEW
        pe_bytes = bytearray(pe.write())
        pe.close()

        pe_ck = pefile.PE(data=bytes(pe_bytes), fast_load=False)
        pe_ck.OPTIONAL_HEADER.CheckSum = pe_ck.generate_checksum()
        pe_ck.write(str(patched))
        pe_ck.close()

        # 4. Sign with CA:FALSE leaf certificate chain (SHA-256)
        run_checked([
            "osslsigncode", "sign",
            "-certs", str(chain_pem),
            "-key", str(leaf_key),
            "-h", "sha256",
            "-st", "1704067200",
            "-n", "NP05J SM8750 Patched qcpmicglink8480.sys (ADSP ChargerPD + UcsiStable + SSRSafe + RawBc0x80092048)",
            "-in", str(patched),
            "-out", str(signed),
        ])

        # 5. Strictly verify PE CheckSum, patched bytes, disassembly targets, and Authenticode signature
        final_bytes = signed.read_bytes()
        for off, _, new_b in PATCHES:
            assert final_bytes[off:off + len(new_b)] == new_b, f"Verify failed at {off:#x}"
        assert final_bytes[HOOK_A_FILE_OFF:HOOK_A_FILE_OFF + 4] == hooks[".hook_a"]
        assert final_bytes[HOOK_B_FILE_OFF:HOOK_B_FILE_OFF + 4] == hooks[".hook_b"]
        assert final_bytes[HOOK_C_FILE_OFF:HOOK_C_FILE_OFF + 4] == hooks[".hook_c"]
        assert final_bytes[HOOK_D_FILE_OFF:HOOK_D_FILE_OFF + 4] == hooks[".hook_d"]
        assert final_bytes[HOOK_E_FILE_OFF:HOOK_E_FILE_OFF + 8] == hooks[".hook_e"]
        assert final_bytes[HOOK_F_FILE_OFF:HOOK_F_FILE_OFF + 16] == hooks[".hook_f"]
        assert final_bytes[HOOK_G_FILE_OFF:HOOK_G_FILE_OFF + 4] == hooks[".hook_g"]
        assert final_bytes[HOOK_H_FILE_OFF:HOOK_H_FILE_OFF + 4] == hooks[".hook_h"]
        assert final_bytes[HOOK_I_FILE_OFF:HOOK_I_FILE_OFF + 4] == hooks[".hook_i"]
        assert final_bytes[0x23500:0x23500 + len(hooks[".hook_rx"])] == hooks[".hook_rx"]
        assert final_bytes[0x235C0:0x235C0 + len(hooks[".hook_batt"])] == hooks[".hook_batt"]
        assert final_bytes[0x23740:0x23740 + len(hooks[".hook_s0idle"])] == hooks[".hook_s0idle"]
        assert final_bytes[0x23760:0x23760 + len(hooks[".hook_ucsi11"])] == hooks[".hook_ucsi11"]
        assert final_bytes[0x23800:0x23800 + len(hooks[".hook_ucsi_rd"])] == hooks[".hook_ucsi_rd"]
        assert final_bytes[0x23940:0x23940 + len(hooks[".hook_ucsi_wr"])] == hooks[".hook_ucsi_wr"]
        assert final_bytes[0x23B00:0x23B00 + len(hooks[".hook_batt_ext"])] == hooks[".hook_batt_ext"]
        assert final_bytes[0x23D00:0x23D00 + len(hooks[".hook_ssr"])] == hooks[".hook_ssr"]
        assert final_bytes[0x23E00:0x23E00 + len(hooks[".hook_bc_raw"])] == hooks[".hook_bc_raw"]
        assert b"PMIC_RTR_SOCCP_APPS" not in final_bytes
        assert b"PMIC_LOGS_SOCCP_APPS" not in final_bytes

        pe2 = pefile.PE(data=final_bytes, fast_load=False)
        assert pe2.verify_checksum(), "Final signed PE CheckSum verification failed!"
        dsec2 = [s for s in pe2.sections if s.Name.rstrip(b"\x00") == b".data"][0]
        fsec2 = [s for s in pe2.sections if s.Name.rstrip(b"\x00") == b"fothk"][0]
        assert dsec2.Misc_VirtualSize == DATA_VSIZE_NEW, f"Final .data VSize {dsec2.Misc_VirtualSize:#x} != {DATA_VSIZE_NEW:#x}"
        assert pe2.OPTIONAL_HEADER.SizeOfImage == 0x47000, f"SizeOfImage drifted: {pe2.OPTIONAL_HEADER.SizeOfImage:#x}"
        assert (fsec2.Characteristics & 0x68000020) == 0x68000020 and (fsec2.Characteristics & 0x80000000) == 0
        pe2.close()

        dis_a = run_checked(["llvm-objdump", "-d", "--start-address=0x140004c08", "--stop-address=0x140004c14", str(signed)])
        assert "b.ne\t0x140024100" in dis_a, f"Unexpected Hook A disasm:\n{dis_a}"
        dis_b = run_checked(["llvm-objdump", "-d", "--start-address=0x140012310", "--stop-address=0x14001231c", str(signed)])
        assert "bl\t0x1400241c0" in dis_b, f"Unexpected Hook B disasm:\n{dis_b}"
        dis_c = run_checked(["llvm-objdump", "-d", "--start-address=0x14002f628", "--stop-address=0x14002f638", str(signed)])
        assert "bl\t0x140024340" in dis_c, f"Unexpected Hook C disasm:\n{dis_c}"
        dis_d = run_checked(["llvm-objdump", "-d", "--start-address=0x14000485c", "--stop-address=0x140004868", str(signed)])
        assert "b\t0x140024360" in dis_d, f"Unexpected Hook D disasm:\n{dis_d}"
        dis_e = run_checked(["llvm-objdump", "-d", "--start-address=0x14000b7fc", "--stop-address=0x14000b80c", str(signed)])
        assert "bl\t0x140024540" in dis_e and "b\t0x14000b8bc" in dis_e, f"Unexpected Hook E disasm:\n{dis_e}"
        dis_f = run_checked(["llvm-objdump", "-d", "--start-address=0x14000b9a8", "--stop-address=0x14000b9c0", str(signed)])
        assert (
            "bl\t0x140024400" in dis_f
            and "mov\tw23, w0" in dis_f
            and "cbz\tw23, 0x14000ba28" in dis_f
            and "b\t0x14000bb00" in dis_f
        ), f"Unexpected Hook F disasm:\n{dis_f}"
        dis_gh = run_checked(["llvm-objdump", "-d", "--start-address=0x140003b78", "--stop-address=0x140003b8c", str(signed)])
        assert "bl\t0x140024900" in dis_gh and "bl\t0x140024948" in dis_gh or "bl\t0x1400249" in dis_gh, f"Unexpected Hook G/H disasm:\n{dis_gh}"
        dis_i = run_checked(["llvm-objdump", "-d", "--start-address=0x140012520", "--stop-address=0x140012530", str(signed)])
        assert "b\t0x140024a00" in dis_i, f"Unexpected Hook I disasm:\n{dis_i}"
        dis_t1 = run_checked(["llvm-objdump", "-d", "--start-address=0x1400056bc", "--stop-address=0x1400056c8", str(signed)])
        assert "cmp\tw20, #0x64" in dis_t1, f"Unexpected Loop1 timeout disasm:\n{dis_t1}"
        dis_t2 = run_checked(["llvm-objdump", "-d", "--start-address=0x1400057e8", "--stop-address=0x1400057f4", str(signed)])
        assert "cmp\tw21, #0x64" in dis_t2, f"Unexpected Loop2 timeout disasm:\n{dis_t2}"
        assert struct.unpack_from("<q", final_bytes, 0x03108)[0] == -25_000_000, "GLink-up settle delay mismatch!"
        assert struct.unpack_from("<II", final_bytes, 0x29230) == (1, 0), "PowerManaged=WdfFalse patch mismatch!"
        dis_susp = run_checked(["llvm-objdump", "-d", "--start-address=0x14002fa08", "--stop-address=0x14002fa14", str(signed)])
        assert "ldr\tx8, [x8, #0x520]" in dis_susp, f"Unexpected SelfManagedIoSuspend disasm:\n{dis_susp}"
        dis_cave = run_checked(["llvm-objdump", "-d", "--start-address=0x140024100", "--stop-address=0x140024d00", str(signed)])
        assert "0x140005330" in dis_cave and "0x1400045f8" in dis_cave, f"Missing RX branch targets:\n{dis_cave}"
        assert "0x1400052e8" in dis_cave, f"Missing UCSI 0x11 locked zero target:\n{dis_cave}"
        assert "0x140005928" in dis_cave and "0x140005368" in dis_cave, f"Missing Batt/UCSI calls:\n{dis_cave}"
        assert "0x14002c000" in dis_cave and "0x140027000" in dis_cave and "0x140025000" in dis_cave
        assert "0x140012528" in dis_cave and "0x140012744" in dis_cave, f"Missing RawBC IOCTL dispatch targets:\n{dis_cave}"
        assert "tbnz\tw8, #0x1b" in dis_cave and "ldr\tx8, [x8, #0x1f0]" in dis_cave, f"Missing PPM_RESET poll loop:\n{dis_cave}"

        run_checked(["osslsigncode", "verify", "-CAfile", str(root_crt), "-in", str(signed)])

        shutil.copy2(signed, sys_path)
        print(
            f"[SIGNED OK] {sys_path.name} ({len(final_bytes):,} B) | "
            f"SHA256={hashlib.sha256(final_bytes).hexdigest()[:16]}... | osslsigncode=PASS"
        )

    # 6. Bump DriverVer -> 12/15/2026,685.13804.20.12 (pure CRLF), ensure CatalogFile=qcpmicglink8480.cat,
    #    and ensure IdleInWorkingState=0 under [PGACL_PlatConfig_Reg]
    raw_inf = inf_path.read_bytes()
    txt = raw_inf.decode("utf-16-le").lstrip("\ufeff")
    new_lines = []
    bumped = False
    has_idle_reg = False
    for line in txt.splitlines():
        s = line.strip()
        if "catalogfile=" in s.lower() and "qcpmicglink8480.cat" in s.lower():
            new_lines.append("CatalogFile=qcpmicglink8480.cat\r\n")
        elif s.lower().startswith("driverver"):
            new_lines.append("DriverVer = 12/15/2026,685.13804.20.12\r\n")
            bumped = True
        elif '"idleinworkingstate"' in s.lower():
            if not has_idle_reg:
                new_lines.append('HKR,"WDF","IdleInWorkingState",%REG_DWORD%,0 ;0: disabled to keep GLINK/UCM-UCSI channel online\r\n')
                has_idle_reg = True
        else:
            new_lines.append(f"{line}\r\n")
    if not has_idle_reg:
        injected = []
        for l in new_lines:
            injected.append(l)
            if l.strip().lower() == "[pgacl_platconfig_reg]":
                injected.append('HKR,"WDF","IdleInWorkingState",%REG_DWORD%,0 ;0: disabled to keep GLINK/UCM-UCSI channel online\r\n')
                has_idle_reg = True
        new_lines = injected
    assert bumped, "DriverVer not found in qcpmicglink8480.inf!"
    assert has_idle_reg, "Could not add IdleInWorkingState=0 in qcpmicglink8480.inf!"
    out_bytes = b"\xff\xfe" + "".join(new_lines).encode("utf-16-le")
    inf_path.write_bytes(out_bytes)
    print(f"[INF OK] Updated DriverVer (12/15/2026,685.13804.20.12), CatalogFile, and WDF\\IdleInWorkingState=0 in {inf_path.name}")

    # 7. Rebuild signed CatalogVersion 2.0 qcpmicglink8480.cat covering .sys + .inf
    build_signed_cat_v2(
        [
            ("qcpmicglink8480.sys", str(sys_path), False),
            ("qcpmicglink8480.inf", str(inf_path), False),
        ],
        ["acpi\\qcom0f8e"],
        str(cat_path),
        str(leaf_crt),
        str(leaf_key),
        str(root_crt),
    )
    cat_v = run_checked(["osslsigncode", "verify", "-CAfile", str(root_crt), "-in", str(cat_path)])
    assert "Jan  1 00:00:00 2024 GMT" in cat_v
    run_checked(["osslsigncode", "verify", "-CAfile", str(root_crt), "-catalog", str(cat_path), "-in", str(sys_path)])
    assert flat_sha256(str(inf_path)) in cat_path.read_bytes()
    print(f"[CAT OK] Verified 2-file CatalogVersion 2.0 {cat_path} ({cat_path.stat().st_size:,} B)")

    # 8. Sync to Desktop Driver Pack
    if DESKTOP_PMIC_DIR.is_dir():
        for fn in ("qcpmicglink8480.sys", "qcpmicglink8480.inf", "qcpmicglink8480.cat"):
            shutil.copy2(PMIC_DIR / fn, DESKTOP_PMIC_DIR / fn)
        print(f"[SYNC OK] Synced QcPmicGlink8480 v685.13804.20.12 -> {DESKTOP_PMIC_DIR}")


BATT_PATCHES = [
    # Fix S5/Restart 180s BugCheck 0x9F shutdown deadlock in qcbattminiclass8480.sys:
    # 1. VA 0x14001ea00 (file off 0x1c800): WDF_IO_QUEUE_CONFIG {DispatchType=1 (Sequential), PowerManaged=2 (WdfUseDefault->WdfTrue)}
    #    -> PowerManaged=0 (WdfFalse) so incoming 0x800A* notifications never freeze in FxIoQueuePowerOff during S5->D3.
    (0x1C800, b"\x01\x00\x00\x00\x02\x00\x00\x00", b"\x01\x00\x00\x00\x00\x00\x00\x00"),
    # 2. VA 0x14001dbdc (file off 0x1b9dc) in EvtDeviceSelfManagedIoSuspend:
    #    ldr x8, [x8, #0x4e0] (WdfIoQueueStopSynchronously) -> ldr x8, [x8, #0x520] (WdfIoQueuePurgeSynchronously)
    #    so incoming requests immediately receive STATUS_INVALID_DEVICE_STATE; D0Entry/SelfManagedIoRestart call WdfIoQueueStart.
    (0x1B9DC, b"\x08\x71\x42\xf9", b"\x08\x91\x42\xf9"),
]


def patch_qcbattminiclass() -> None:
    root_crt, leaf_key, leaf_crt, chain_pem = ensure_leaf_cert()
    sys_path = BATT_DIR / "qcbattminiclass8480.sys"
    inf_path = BATT_DIR / "qcbattminiclass8480.inf"
    cat_path = BATT_DIR / "qcbattminiclass8480.cat"
    assert sys_path.exists() and inf_path.exists(), f"Missing qcbattminiclass8480 in {BATT_DIR}"

    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    orig_backup = BACKUP_DIR / "qcbattminiclass8480.sys.orig"
    if not orig_backup.exists():
        shutil.copy2(sys_path, orig_backup)
        print(f"[BACKUP] Saved pristine {orig_backup} ({orig_backup.stat().st_size:,} B)")

    with tempfile.TemporaryDirectory(prefix="qcbatt_patch_") as td:
        tdp = Path(td)
        unsigned = tdp / "qcbattminiclass8480.unsigned.sys"
        patched = tdp / "qcbattminiclass8480.patched.sys"
        signed = tdp / "qcbattminiclass8480.signed.sys"

        run_checked(["osslsigncode", "remove-signature", "-in", str(orig_backup), "-out", str(unsigned)])
        data = bytearray(unsigned.read_bytes())

        for off, old_b, new_b in BATT_PATCHES:
            cur = bytes(data[off:off + len(old_b)])
            assert cur == old_b, f"qcbatt mismatch at {off:#x}: got {cur.hex()}, expected {old_b.hex()}"
            data[off:off + len(new_b)] = new_b
            print(f"[PATCH qcbatt] {off:#07x}: {old_b.hex()} -> {new_b.hex()}")

        pe_ck = pefile.PE(data=bytes(data), fast_load=False)
        assert pe_ck.FILE_HEADER.Machine == 0xAA64, "qcbattminiclass8480.sys is not ARM64!"
        pe_ck.OPTIONAL_HEADER.CheckSum = pe_ck.generate_checksum()
        pe_ck.write(str(patched))
        pe_ck.close()

        run_checked([
            "osslsigncode", "sign",
            "-certs", str(chain_pem),
            "-key", str(leaf_key),
            "-h", "sha256",
            "-st", "1704067200",
            "-n", "NP05J SM8750 Patched qcbattminiclass8480.sys (FastShutdown 0x9F Fix)",
            "-in", str(patched),
            "-out", str(signed),
        ])

        final_bytes = signed.read_bytes()
        for off, _, new_b in BATT_PATCHES:
            assert final_bytes[off:off + len(new_b)] == new_b, f"qcbatt verify failed at {off:#x}"
        pe2 = pefile.PE(data=final_bytes, fast_load=False)
        assert pe2.verify_checksum(), "qcbatt final PE CheckSum verification failed!"
        pe2.close()

        dis_susp = run_checked(["llvm-objdump", "-d", "--start-address=0x14001dbd8", "--stop-address=0x14001dbe4", str(signed)])
        assert "ldr\tx8, [x8, #0x520]" in dis_susp, f"Unexpected qcbatt SelfManagedIoSuspend disasm:\n{dis_susp}"
        run_checked(["osslsigncode", "verify", "-CAfile", str(root_crt), "-in", str(signed)])

        shutil.copy2(signed, sys_path)
        print(
            f"[SIGNED OK] {sys_path.name} ({len(final_bytes):,} B) | "
            f"SHA256={hashlib.sha256(final_bytes).hexdigest()[:16]}... | osslsigncode=PASS"
        )

    raw_inf = inf_path.read_bytes()
    txt = raw_inf.decode("utf-16-le").lstrip("\ufeff")
    new_lines = []
    bumped = False
    for line in txt.splitlines():
        s = line.strip()
        if s.lower().startswith("driverver"):
            new_lines.append("DriverVer = 12/14/2026,685.13804.10.2\r\n")
            bumped = True
        else:
            new_lines.append(f"{line}\r\n")
    assert bumped, "DriverVer not found in qcbattminiclass8480.inf!"
    inf_path.write_bytes(b"\xff\xfe" + "".join(new_lines).encode("utf-16-le"))
    print(f"[INF OK] Updated DriverVer (12/14/2026,685.13804.10.2) in {inf_path.name}")

    build_signed_cat_v2(
        [
            ("qcbattminiclass8480.sys", str(sys_path), False),
            ("qcbattminiclass8480.inf", str(inf_path), False),
        ],
        ["acpi\\qcom0f2a"],
        str(cat_path),
        str(leaf_crt),
        str(leaf_key),
        str(root_crt),
    )
    cat_v = run_checked(["osslsigncode", "verify", "-CAfile", str(root_crt), "-in", str(cat_path)])
    assert "Jan  1 00:00:00 2024 GMT" in cat_v
    run_checked(["osslsigncode", "verify", "-CAfile", str(root_crt), "-catalog", str(cat_path), "-in", str(sys_path)])
    assert flat_sha256(str(inf_path)) in cat_path.read_bytes()
    print(f"[CAT OK] Verified 2-file CatalogVersion 2.0 {cat_path} ({cat_path.stat().st_size:,} B)")

    if DESKTOP_BATT_DIR.is_dir():
        for fn in ("qcbattminiclass8480.sys", "qcbattminiclass8480.inf", "qcbattminiclass8480.cat"):
            shutil.copy2(BATT_DIR / fn, DESKTOP_BATT_DIR / fn)
        print(f"[SYNC OK] Synced qcbattminiclass8480 v685.13804.10.2 -> {DESKTOP_BATT_DIR}")


if __name__ == "__main__":
    patch_qcpmicglink()
    patch_qcbattminiclass()
