#!/usr/bin/env python3
"""
Deterministic fail-closed ARM64 PE/EFI binary patcher for porting Qualcomm
MTP8750 (BOOT.MXF.2.5.1-00187-PAKALA-1) ClockDxe, UFSDxe, and PmicDxe onto
nubia REDMAGIC Astra (NP05J, SM8750) Mu-Silicium UEFI (v12 / WP-2D).

Applies EVERY NP05J EL1 safety patch verified in docs/np05j_dxe_patch_report.md:
  1. ClockDxe (00187): Skip boot-loop Clock_InitCESTAInstance (0x0C9A4 -> mov w0, wzr)
     to preserve ABL live Dual-DSI continuous splash & UFS clocks, while keeping
     00187 Pakala v2 GXGFX3D 1200 MHz FMax, QSPI +16 freqs, and versioned CESTA
     microcode (disp_cesta br_PLL_RESET_N 0x0AC, pcie_cesta 99w/21br) intact.
  2. PmicDxeLa (00187): Skip pm_minimal_init (0x04158 -> nop), pm_peripheral_disable
     (0x04160 -> nop), stub pm_oem_init (0x134D0 -> mov w0, wzr; ret) to prevent
     SID7 0x4F44 QBG XPU abort, and skip pm_coincell_enable (0x1E928 -> mov w0, wzr),
     while bringing 00187's 7 new PmicDtConfig keys + is_sort_spmi_config_array +
     pm_app_chg_get_temp.
  3. UFSDxe (00187): Replace bl ufs_sleep (0x0AA58) with mov w1, #1; bl ufs_wakeup
     (0x0C190), bypass cached sleep flag ldrb w8, [x0, #0x4a9] (0x107A8 -> mov w8, wzr),
     append 4 KiB executable .extra section @ VA 0x26000 with relocated UFS Link Wakeup
     trampoline (ufs_link_wakeup=0x10790, link_init=0x11344, resume=0x119E0,
     log_error=0x0EE54), and redirect 0x119DC -> b #0x26000, while bringing 00187's
     vccq2_{on,off} regulator sequencing & RefClock2x fallback.
"""

import hashlib
import json
import struct
from pathlib import Path

import pefile
from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

ROOT = Path("/home/antigravity/np05j-woa")
SRC_DIR = ROOT / "extracted" / "mtp8750_00187_dxes"
OUT_BINS = ROOT / "Mu-Silicium" / "Binaries" / "np05j"
REPORT_PATH = ROOT / "docs" / "np05j_mtp00187_wp2d_report.md"

NOP = 0xD503201F
RET = 0xD65F03C0
MOV_W0_WZR = 0x2A1F03E0
MOV_W8_WZR = 0x2A1F03E8
MOV_W1_1 = 0x52800021
MOV_X0_X19 = 0xAA1303E0
MOV_X1_X0 = 0xAA0003E1
MOV_X0_X1 = 0xAA0103E0


def enc_b(pc: int, target: int) -> int:
    imm26 = ((target - pc) // 4) & 0x03FFFFFF
    return 0x14000000 | imm26


def enc_bl(pc: int, target: int) -> int:
    imm26 = ((target - pc) // 4) & 0x03FFFFFF
    return 0x94000000 | imm26


def enc_cbnz_w0(pc: int, target: int) -> int:
    imm19 = ((target - pc) // 4) & 0x7FFFF
    return 0x35000000 | (imm19 << 5) | 0


def dis1(word: int, rva: int) -> str:
    ins = list(md.disasm(struct.pack("<I", word), rva))
    return f"{ins[0].mnemonic} {ins[0].op_str}".strip() if ins else f".word {word:#010x}"


def update_pe_checksum(buf: bytearray) -> int:
    pe = pefile.PE(data=bytes(buf))
    cksum = pe.generate_checksum()
    pe_off = struct.unpack_from("<I", buf, 0x3C)[0]
    struct.pack_into("<I", buf, pe_off + 24 + 64, cksum)
    pe2 = pefile.PE(data=bytes(buf))
    assert pe2.verify_checksum(), "PE CheckSum verification failed!"
    return cksum


def add_ufs00187_extra_section(buf: bytearray) -> bytearray:
    """Append 4 KiB executable .extra section at VA=0x26000 for MTP 00187 UFSDxe."""
    pe = pefile.PE(data=bytes(buf))
    assert pe.FILE_HEADER.NumberOfSections == 3, f"Unexpected section count {pe.FILE_HEADER.NumberOfSections}"
    last = pe.sections[-1]
    extra_va = (last.VirtualAddress + max(last.Misc_VirtualSize, last.SizeOfRawData) + 0xFFF) & ~0xFFF
    extra_raw = (last.PointerToRawData + last.SizeOfRawData + 0xFFF) & ~0xFFF
    assert extra_va == 0x26000 and extra_raw == len(buf), (
        f"Expected 0x26000, got va={extra_va:#x} raw={extra_raw:#x} len={len(buf):#x}"
    )

    pe_off = struct.unpack_from("<I", buf, 0x3C)[0]
    struct.pack_into("<H", buf, pe_off + 6, 4)
    struct.pack_into("<I", buf, pe_off + 24 + 56, extra_va + 0x1000)  # SizeOfImage = 0x27000

    sec_tbl_off = pe_off + 24 + pe.FILE_HEADER.SizeOfOptionalHeader
    new_sec_off = sec_tbl_off + 3 * 40
    assert buf[new_sec_off : new_sec_off + 40] == b"\x00" * 40, "Section header slot not empty!"
    sec_hdr = struct.pack(
        "<8sIIIIIIHHI",
        b".extra\x00\x00",
        0x1000,
        extra_va,
        0x1000,
        extra_raw,
        0, 0, 0, 0,
        0x60000020,  # IMAGE_SCN_CNT_CODE | MEM_EXECUTE | MEM_READ
    )
    buf[new_sec_off : new_sec_off + 40] = sec_hdr

    # Relocated UFS Link Wakeup trampoline @ 0x26000 (MTP 00187 RVAs):
    #   0x26000: bl   #0x10790    ; ufs_link_wakeup(x0)
    #   0x26004: cbnz w0, #0x26014
    #   0x26008: mov  x0, x19
    #   0x2600c: bl   #0x11344    ; original link init
    #   0x26010: b    #0x119e0    ; resume after original call
    #   0x26014: mov  x1, x0
    #   0x26018: mov  x0, x19
    #   0x2601c: bl   #0xee54     ; log_error
    #   0x26020: mov  x0, x1
    #   0x26024: ret
    tramp = [
        enc_bl(0x26000, 0x10790),
        enc_cbnz_w0(0x26004, 0x26014),
        MOV_X0_X19,
        enc_bl(0x2600C, 0x11344),
        enc_b(0x26010, 0x119E0),
        MOV_X1_X0,
        MOV_X0_X19,
        enc_bl(0x2601C, 0x0EE54),
        MOV_X0_X1,
        RET,
    ]
    extra_sec = bytearray(0x1000)
    for i, w in enumerate(tramp):
        struct.pack_into("<I", extra_sec, i * 4, w)
    buf.extend(extra_sec)
    return buf


SPECS = [
    {
        "name": "ClockDxe",
        "src": SRC_DIR / "ClockDxe_00187.efi",
        "dst": OUT_BINS / "QcomPkg/Drivers/ClockDxe/ClockDxe.patched.efi",
        "expect_sha256_prefix": "9e5368067fa5a107",
        "patches": [
            (0x0C9A4, "bl #0xc5c4", MOV_W0_WZR, "Skip boot-loop Clock_InitCESTAInstance (0xC5C4) -> mov w0, wzr"),
        ],
    },
    {
        "name": "PmicDxeLa",
        "src": SRC_DIR / "PmicDxe_00187.efi",
        "dst": OUT_BINS / "QcomPkg/Drivers/PmicDxe/PmicDxeLa.patched.efi",
        "expect_sha256_prefix": "269ff21258714e8f",
        "patches": [
            (0x04158, "bl #0x139a0", NOP, "Skip pm_minimal_init (0x139A0) -> nop"),
            (0x04160, "bl #0x121a0", NOP, "Skip pm_peripheral_disable (0x121A0) -> nop"),
            (0x134D0, "stp x29, x30", MOV_W0_WZR, "Stub pm_oem_init (SID7 0x4F44 QBG XPU abort) -> mov w0, wzr"),
            (0x134D4, "str x19, [sp, #0x10]", RET, "Stub pm_oem_init -> ret"),
            (0x1E928, "bl #0x9648", MOV_W0_WZR, "Skip pm_coincell_enable (0x9648) -> mov w0, wzr"),
        ],
    },
    {
        "name": "UFSDxe",
        "src": SRC_DIR / "UFSDxe_00187.efi",
        "dst": OUT_BINS / "QcomPkg/Drivers/UFSDxe/UFSDxe.patched.efi",
        "expect_sha256_prefix": "d8825b4fa81a3cc3",
        "add_extra": True,
        "patches": [
            (0x0AA58, "bl #0xc064", MOV_W1_1, "Replace bl ufs_sleep (0xC064) -> mov w1, #1"),
            (0x0AA5C, "cbnz w0, #0xaa0c", enc_bl(0x0AA5C, 0x0C190), "Replace cbnz w0 -> bl ufs_wakeup (0xC190)"),
            (0x107A8, "ldrb w8, [x0, #0x4a9]", MOV_W8_WZR, "Bypass cached sleep flag [x0, #0x4a9] -> mov w8, wzr"),
            (0x119DC, "bl #0x11344", enc_b(0x119DC, 0x26000), "Redirect link init -> b .extra trampoline (0x26000)"),
        ],
    },
]


def main():
    lines = [
        "# NP05J WP-2D: MTP8750 (`BOOT.MXF.2.5.1-00187-PAKALA-1`) DXE Port Report",
        "",
        "Fail-closed port of `ClockDxe`, `PmicDxeLa`, and `UFSDxe` from `MTP8750 Android 15 firmware/images/uefi_a.img` (`60bbb559ea51b01f...`) with all NP05J EL1 safety patches relocated and Capstone-verified.",
        "",
    ]
    for spec in SPECS:
        buf = bytearray(spec["src"].read_bytes())
        orig_sha = hashlib.sha256(buf).hexdigest()
        assert orig_sha.startswith(spec["expect_sha256_prefix"]), (
            f"[{spec['name']}] Input SHA-256 mismatch: {orig_sha}"
        )
        if spec.get("add_extra"):
            buf = add_ufs00187_extra_section(buf)

        lines.append(f"## {spec['name']} (MTP8750 `00187`)")
        lines.append(f"- Input: `{spec['src'].name}` (`{len(spec['src'].read_bytes()):,} B`, SHA-256 `{orig_sha}`)")
        lines.append("")
        lines.append("| RVA | Description | Original | Patched |")
        lines.append("|---|---|---|---|")

        for off, exp, new_w, desc in spec["patches"]:
            orig_w = struct.unpack_from("<I", buf, off)[0]
            orig_d = dis1(orig_w, off)
            assert exp in orig_d, f"[{spec['name']}] Mismatch at {off:#x}: got '{orig_d}', expected '{exp}'"
            struct.pack_into("<I", buf, off, new_w)
            new_d = dis1(new_w, off)
            lines.append(f"| `{off:#07x}` | {desc} | `{orig_d}` (`{orig_w:#010x}`) | `{new_d}` (`{new_w:#010x}`) |")

        if spec.get("add_extra"):
            lines.append("")
            lines.append("`.extra` trampoline @ `0x26000`:")
            lines.append("```asm")
            for ins in md.disasm(bytes(buf[0x26000:0x26028]), 0x26000):
                lines.append(f"0x{ins.address:05x}: {ins.mnemonic:8s} {ins.op_str}")
            lines.append("```")

        cksum = update_pe_checksum(buf)
        spec["dst"].write_bytes(buf)
        new_sha = hashlib.sha256(buf).hexdigest()
        lines.append("")
        lines.append(f"- Output: `{spec['dst'].relative_to(ROOT)}` (`{len(buf):,} B`, CheckSum `{cksum:#010x}`, SHA-256 `{new_sha}`)")
        lines.append("")
        print(f"[PASS] {spec['name']:10s} -> {spec['dst'].name} ({len(buf):,} B, cksum={cksum:#010x}, sha256={new_sha[:16]})")

    REPORT_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[OK] Report written to {REPORT_PATH}")


if __name__ == "__main__":
    main()
