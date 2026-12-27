#!/usr/bin/env python3
"""
build_qcaucd_btswr_v107.py — Upgrade qcaucd8480.sys v685.13804.10.6 -> v685.13804.10.7
Wires the 4 BT SoundWire opcodes from qcbluetooth8480.sys ({EC873017-41C8-40C3-AA26-C44A5B008F20}):
  - 0x0F cdc_slave_bt_enumerate    (RVA 0x042600)
  - 0x10 bt_enable_soundwire_if    (RVA 0x067858)
  - 0x11 bt_disable_soundwire_if   (RVA 0x067F60)
  - 0x12 cdc_slave_bt_de_enumerate (RVA 0x042820)
to forward cleanly via IOCTL_NP05J_BTSWR_CMD (0x00222080) to \\DosDevices\\Np05jAudioAmp
(Np05jAudioAmp.sys v2.7.0.0 SM8750 BT SoundWire Master v2.1.0 Engine).

Zero LPASS MMIO inside qcaucd8480.sys (all MMIO stays behind Np05jAudioAmp's strict
adcm_lpass.ok '1B' clock interlock!). 100% fail-closed if Np05jAudioAmp is not ready.
"""
from __future__ import annotations

import hashlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import pefile
from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

ROOT = Path("/home/antigravity/np05j-woa")
CERT_DIR = ROOT / "out" / "testsign_certs"
BACKUP_DIR = ROOT / "extracted" / "backups"
AUCD_DIR = ROOT / "out" / "np05j_driver_staging" / "Stage4_SubsysPilAudioPower" / "qcaucd8480_WHQL"
DESKTOP_AUCD = ROOT / "out" / "np05j_desktop_driver_pack_work" / "components" / "QC8750" / "Drivers" / "Audio" / "AUCD"

sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))
from build_cat_v2 import build_signed_cat_v2, flat_sha256  # noqa: E402

CAVE_ENUM_VA = 0x140042600
CAVE_ENUM_MAX = 0x042820 - 0x042600  # 544 bytes

CAVE_DEENUM_VA = 0x140042820
CAVE_DEENUM_MAX = 0x20

CAVE_EN_VA = 0x140067858
CAVE_EN_MAX = 0x40

CAVE_DIS_VA = 0x140067F60
CAVE_DIS_MAX = 0x40

BTSWR_ASM = r"""
.text

/* ============================================================================
 * Slot 1 @ 0x140042600 (544 B): cdc_slave_bt_enumerate + Np05jBtSwrForward
 * ============================================================================ */
.section .s_enum, "ax"
.global cdc_slave_bt_enumerate
cdc_slave_bt_enumerate:
    mov     x4, x0                      /* x4 = uint32_t *outDevNum */
    mov     w0, #0x0F                   /* NP05J_BTSWR_OP_ENUMERATE */
    mov     w1, #0
    mov     w2, #0
    mov     w3, #0
    b       Np05jBtSwrForward

/* Np05jBtSwrForward(w0=Op, w1=PortId, w2=Dir, w3=Rate, x4=OutDevNumPtr) -> w0 = NTSTATUS */
.global Np05jBtSwrForward
Np05jBtSwrForward:
    sub     sp, sp, #0x110
    stp     x29, x30, [sp, #0xD0]
    stp     x19, x20, [sp, #0xE0]
    stp     x21, x22, [sp, #0xF0]
    mov     x29, sp

    mov     x19, x4                     /* x19 = OutDevNumPtr */
    /* Local stack layout (sp+0x00..0x0F reserved for 9th stack arg!):
     *   sp+0x10..0x1F: UNICODE_STRING devName (16 B)
     *   sp+0x20..0x2F: NP05J_BTSWR_REQ req    (16 B: Op, PortId, Dir, Rate)
     *   sp+0x30..0x37: PFILE_OBJECT fileObj   (8 B)
     *   sp+0x38..0x3F: PDEVICE_OBJECT devObj  (8 B)
     *   sp+0x40..0x4F: IO_STATUS_BLOCK iosb   (16 B)
     *   sp+0x50..0x6F: KEVENT event           (32 B)
     *   sp+0x70..0xAF: NP05J_BTSWR_RSP rsp    (64 B, DevNum at +0x70) */
    stp     w0, w1, [sp, #0x20]
    stp     w2, w3, [sp, #0x28]
    stp     xzr, xzr, [sp, #0x30]       /* fileObj=NULL, devObj=NULL */
    stp     xzr, xzr, [sp, #0x40]       /* iosb = 0 */
    str     wzr, [sp, #0x70]            /* rsp.DevNum = 0 */

    /* 1. RtlInitUnicodeString(&devName, L"\\DosDevices\\Np05jAudioAmp") */
    add     x0, sp, #0x10
    adr     x1, str_audioamp
    adrp    x16, IAT_PAGE
    ldr     x16, [x16, #0x240]          /* RtlInitUnicodeString */
    blr     x16

    /* 2. IoGetDeviceObjectPointer(&devName, 0x3, &fileObj, &devObj) */
    add     x0, sp, #0x10
    mov     w1, #3                      /* FILE_READ_DATA | FILE_WRITE_DATA */
    add     x2, sp, #0x30               /* &fileObj */
    add     x3, sp, #0x38               /* &devObj */
    adrp    x16, IAT_PAGE
    ldr     x16, [x16, #0x290]          /* IoGetDeviceObjectPointer */
    blr     x16
    mov     w20, w0
    tbnz    w20, #31, .Lfwd_ret         /* if (st < 0) return st */

    /* 3. KeInitializeEvent(&event, NotificationEvent=0, FALSE) */
    add     x0, sp, #0x50
    mov     w1, #0
    mov     w2, #0
    adrp    x16, IAT_PAGE
    ldr     x16, [x16, #0x0d0]          /* KeInitializeEvent */
    blr     x16

    /* 4. IoBuildDeviceIoControlRequest(0x00222080, devObj, &req, 16, &rsp, 64, FALSE, &event, &iosb) */
    add     x8, sp, #0x40               /* &iosb -> 9th arg at [sp+0x00] */
    str     x8, [sp, #0x00]
    movz    w0, #0x2080
    movk    w0, #0x0022, lsl #16        /* IOCTL_NP05J_BTSWR_CMD = 0x00222080 */
    ldr     x1, [sp, #0x38]             /* devObj */
    add     x2, sp, #0x20               /* &req */
    mov     w3, #16
    add     x4, sp, #0x70               /* &rsp */
    mov     w5, #64
    mov     w6, #0                      /* InternalDeviceIoControl = FALSE */
    add     x7, sp, #0x50               /* &event */
    adrp    x16, IAT_PAGE
    ldr     x16, [x16, #0x158]          /* IoBuildDeviceIoControlRequest */
    blr     x16
    cbnz    x0, .Lfwd_call
    movz    w20, #0x009a
    movk    w20, #0xc000, lsl #16       /* STATUS_INSUFFICIENT_RESOURCES */
    b       .Lfwd_deref

.Lfwd_call:
    /* 5. IofCallDriver(devObj, irp) */
    mov     x1, x0                      /* irp */
    ldr     x0, [sp, #0x38]             /* devObj */
    adrp    x16, IAT_PAGE
    ldr     x16, [x16, #0x0b8]          /* IofCallDriver */
    blr     x16
    mov     w20, w0
    cmp     w20, #0x103                 /* STATUS_PENDING? */
    b.ne    .Lfwd_deref

    /* 6. KeWaitForSingleObject(&event, Executive=0, KernelMode=0, FALSE, NULL) */
    add     x0, sp, #0x50
    mov     w1, #0
    mov     w2, #0
    mov     w3, #0
    mov     x4, #0
    adrp    x16, IAT_PAGE
    ldr     x16, [x16, #0x0e8]          /* KeWaitForSingleObject */
    blr     x16
    ldr     w20, [sp, #0x40]            /* iosb.Status */

.Lfwd_deref:
    /* 7. ObfDereferenceObject(fileObj) */
    ldr     x0, [sp, #0x30]
    cbz     x0, .Lfwd_out
    adrp    x16, IAT_PAGE
    ldr     x16, [x16, #0x250]          /* ObfDereferenceObject */
    blr     x16

.Lfwd_out:
    tbnz    w20, #31, .Lfwd_ret
    cbz     x19, .Lfwd_ret
    ldr     w8, [sp, #0x70]             /* rsp.DevNum */
    str     w8, [x19]

.Lfwd_ret:
    mov     w0, w20
    ldp     x21, x22, [sp, #0xF0]
    ldp     x19, x20, [sp, #0xE0]
    ldp     x29, x30, [sp, #0xD0]
    add     sp, sp, #0x110
    ret

.balign 4
.global str_audioamp
str_audioamp:
    /* L"\\DosDevices\\Np05jAudioAmp\0" */
    .hword 92,68,111,115,68,101,118,105,99,101,115,92,78,112,48,53,106,65,117,100,105,111,65,109,112,0

/* ============================================================================
 * Slot 2 @ 0x140042820: cdc_slave_bt_de_enumerate(void)
 * ============================================================================ */
.section .s_deenum, "ax"
.global cdc_slave_bt_de_enumerate
cdc_slave_bt_de_enumerate:
    mov     w0, #0x12                   /* NP05J_BTSWR_OP_DEENUMERATE */
    mov     w1, #0
    mov     w2, #0
    mov     w3, #0
    mov     x4, #0
    b       Np05jBtSwrForward

/* ============================================================================
 * Slot 3 @ 0x140067858: bt_enable_soundwire_if(BT_SWR_PORT_REQ *req)
 *   req+0x08: uint32_t *portIdList
 *   req+0x10: uint32_t direction (1=RX, 0=TX)
 *   req+0x14: uint32_t sampleRate
 * ============================================================================ */
.section .s_en, "ax"
.global bt_enable_soundwire_if
bt_enable_soundwire_if:
    mov     w1, #0
    mov     w2, #1
    movz    w3, #0xbb80
    cbz     x0, .Len_go
    ldr     x8, [x0, #0x08]
    cbz     x8, .Len_nop
    ldr     w1, [x8]
.Len_nop:
    ldr     w2, [x0, #0x10]
    ldr     w3, [x0, #0x14]
.Len_go:
    mov     w0, #0x10                   /* NP05J_BTSWR_OP_ENABLE_PORT */
    mov     x4, #0
    b       Np05jBtSwrForward

/* ============================================================================
 * Slot 4 @ 0x140067F60: bt_disable_soundwire_if(BT_SWR_PORT_REQ *req)
 * ============================================================================ */
.section .s_dis, "ax"
.global bt_disable_soundwire_if
bt_disable_soundwire_if:
    mov     w1, #0
    mov     w2, #1
    movz    w3, #0xbb80
    cbz     x0, .Ldis_go
    ldr     x8, [x0, #0x08]
    cbz     x8, .Ldis_nop
    ldr     w1, [x8]
.Ldis_nop:
    ldr     w2, [x0, #0x10]
    ldr     w3, [x0, #0x14]
.Ldis_go:
    mov     w0, #0x11                   /* NP05J_BTSWR_OP_DISABLE_PORT */
    mov     x4, #0
    b       Np05jBtSwrForward
"""

LINKER_SCRIPT = """
IAT_PAGE = 0x14001d000;
SECTIONS {
    . = 0x140042600;
    .s_enum   : { *(.s_enum) }
    . = 0x140042820;
    .s_deenum : { *(.s_deenum) }
    . = 0x140067858;
    .s_en     : { *(.s_en) }
    . = 0x140067F60;
    .s_dis    : { *(.s_dis) }
}
"""


def run_checked(cmd: list[str]) -> str:
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        print(f"[FAIL] {' '.join(cmd)}", file=sys.stderr)
        print(res.stdout, file=sys.stderr)
        print(res.stderr, file=sys.stderr)
        sys.exit(res.returncode)
    return res.stdout + res.stderr


def main() -> None:
    print("=== Building qcaucd8480 v685.13804.10.7 (BT SoundWire 0x0F..0x12 Forwarder -> Np05jAudioAmp) ===")
    sys_p = AUCD_DIR / "qcaucd8480.sys"
    inf_p = AUCD_DIR / "qcaucd8480.inf"
    cat_p = AUCD_DIR / "qcaucd8480.cat"
    ca_crt = CERT_DIR / "np05j_testsign.crt"
    leaf_crt = CERT_DIR / "np05j_leaf.crt"
    leaf_key = CERT_DIR / "np05j_leaf.key"
    chain_pem = CERT_DIR / "np05j_leaf_chain.pem"

    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    bak_sys = BACKUP_DIR / "qcaucd8480.sys.v10_6"
    bak_inf = BACKUP_DIR / "qcaucd8480.inf.v10_6"
    if not bak_sys.exists():
        shutil.copy2(sys_p, bak_sys)
    if not bak_inf.exists():
        shutil.copy2(inf_p, bak_inf)

    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        asm_p = tdp / "btswr.s"
        obj_p = tdp / "btswr.o"
        lds_p = tdp / "btswr.ld"
        elf_p = tdp / "btswr.elf"
        asm_p.write_text(BTSWR_ASM, encoding="utf-8")
        lds_p.write_text(LINKER_SCRIPT, encoding="utf-8")

        run_checked(["aarch64-linux-gnu-as", "-o", str(obj_p), str(asm_p)])
        run_checked(["ld.lld", "-T", str(lds_p), "-o", str(elf_p), str(obj_p)])

        nm_out = run_checked(["llvm-nm", str(elf_p)])
        syms = {parts[2]: int(parts[0], 16) for line in nm_out.splitlines() if len(parts := line.split()) >= 3}

        sections_spec = [
            (".s_enum",   CAVE_ENUM_VA,   CAVE_ENUM_MAX,   syms["str_audioamp"] - CAVE_ENUM_VA),
            (".s_deenum", CAVE_DEENUM_VA, CAVE_DEENUM_MAX, None),
            (".s_en",     CAVE_EN_VA,     CAVE_EN_MAX,     None),
            (".s_dis",    CAVE_DIS_VA,    CAVE_DIS_MAX,    None),
        ]
        blobs = {}
        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        for sname, sva, smax, code_limit in sections_spec:
            bp = tdp / f"{sname[1:]}.bin"
            run_checked(["llvm-objcopy", "-O", "binary", f"--only-section={sname}", str(elf_p), str(bp)])
            b = bp.read_bytes()
            assert len(b) <= smax, f"{sname} overflow: {len(b)} > {smax}"
            clen = code_limit if code_limit is not None else len(b)
            insns = list(md.disasm(b[:clen], sva))
            assert len(insns) * 4 == clen, f"Capstone decode failed in {sname} ({len(insns)*4} != {clen})"
            blobs[sname] = (sva, b)
            print(f"  [CAPSTONE OK] {sname:8s} @ 0x{sva:x}: {len(b)} B / {smax} B max (code={clen} B)")

        stripped = tdp / "qcaucd8480.stripped.sys"
        patched = tdp / "qcaucd8480.patched.sys"
        signed = tdp / "qcaucd8480.signed.sys"
        run_checked(["osslsigncode", "remove-signature", "-in", str(bak_sys), "-out", str(stripped)])

        buf = bytearray(stripped.read_bytes())
        pe = pefile.PE(data=bytes(buf), fast_load=False)
        ib = pe.OPTIONAL_HEADER.ImageBase

        # Fail-closed verify that the 4 entry points currently hold our v10.6 stubs (mov w0,#0; ret)
        for rva in (0x042600, 0x042820, 0x067858, 0x067F60):
            fo = pe.get_offset_from_rva(rva)
            w0, w1 = struct.unpack_from("<II", buf, fo)
            assert w0 == 0x52800000 and w1 == 0xD65F03C0, f"Unexpected stub at 0x{rva:x}: {w0:#x} {w1:#x}"

        for sname, (sva, b) in blobs.items():
            rva = sva - ib
            fo = pe.get_offset_from_rva(rva)
            buf[fo:fo + len(b)] = b
        pe.close()

        pe2 = pefile.PE(data=bytes(buf), fast_load=False)
        pe2.OPTIONAL_HEADER.CheckSum = pe2.generate_checksum()
        pe2.write(str(patched))
        pe2.close()

        run_checked([
            "osslsigncode", "sign",
            "-certs", str(chain_pem), "-key", str(leaf_key),
            "-h", "sha256", "-st", "1704067200",
            "-n", "NP05J SM8750 EL1 qcaucd8480.sys v10.7 (BT SoundWire 0x0F..0x12 Forwarder -> Np05jAudioAmp)",
            "-in", str(patched), "-out", str(signed),
        ])
        v = run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-in", str(signed)])
        assert "Jan  1 00:00:00 2024 GMT" in v
        shutil.copy2(signed, sys_p)

    # Bump INF DriverVer -> 12/17/2026,685.13804.10.7
    raw = bak_inf.read_bytes()
    enc = "utf-16le" if (raw.startswith(b"\xff\xfe") or b"\x00" in raw[:64]) else "utf-8"
    bom = b"\xff\xfe" if raw.startswith(b"\xff\xfe") else (b"\xef\xbb\xbf" if raw.startswith(b"\xef\xbb\xbf") else b"")
    txt = raw[len(bom):].decode(enc)
    txt, n = re.subn(r"(?im)^DriverVer\s*=.*$", "DriverVer = 12/17/2026,685.13804.10.7", txt, count=1)
    assert n == 1
    assert re.search(r'"IdleInWorkingState"\s*,[^,\r\n]*,\s*0\b', txt)
    inf_p.write_bytes(bom + txt.encode(enc))

    if cat_p.exists():
        cat_p.unlink()
    entries = []
    for p in sorted(AUCD_DIR.rglob("*")):
        if p.is_file() and p.suffix.lower() != ".cat":
            entries.append((str(p.relative_to(AUCD_DIR)).replace("/", "\\"), str(p), False))
    aucd_hwids = [
        "adcm\\ven_qcom&dev_0fcd&subsys_nubi8750",
        "adcm\\qcom0fcd",
        "adcm\\ven_qcom&dev_0fcd",
        "acpi\\qcom0fcd",
    ]
    build_signed_cat_v2(entries, aucd_hwids, str(cat_p), str(leaf_crt), str(leaf_key), str(ca_crt))
    run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-catalog", str(cat_p), "-in", str(sys_p)])
    assert flat_sha256(str(inf_p)) in cat_p.read_bytes()

    if DESKTOP_AUCD.is_dir():
        for fn in ("qcaucd8480.sys", "qcaucd8480.inf", "qcaucd8480.cat"):
            shutil.copy2(AUCD_DIR / fn, DESKTOP_AUCD / fn)

    sha = hashlib.sha256(sys_p.read_bytes()).hexdigest().upper()
    print(f"=== [PASS] qcaucd8480 v685.13804.10.7 ({sys_p.stat().st_size:,} B, SHA256={sha}) ===")


if __name__ == "__main__":
    main()
