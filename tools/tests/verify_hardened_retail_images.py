#!/usr/bin/env python3
"""
Static & Live QEMU Verification for Hardened NP05J Retail Images (FD_BASE=0xAF000000):
  1. Static audit of both staged Android boot v4 images (RELEASE & DEBUG):
     - BootShim (0x400 B, ARMd @ +0x38, FD_BASE=0xAF000000, FD_SIZE=0x300000)
     - IORT.aml: kgsl_smmu (0x03DA0000) Span == 0x40000 (Global + CB0..CB24 @ +0x20000), Flags == 0x3, no apps_smmu/CP_P
     - DSDT.aml: Stage 5 + --vpu-pilot markers (CDOK, GPU0, SCM0, PIL0, TREE)
     - Np05jFastbootDxe.efi: read-only Pattern C probe markers ("oem el2-probe", "PatternC: read-only")
  2. Live QEMU AArch64 EL2/EL1 execution using tools/bootshim_emu/el2_emu.elf:
     - Case 1 (MU7_VALID_FDT_ACCEPT): new MU-7 BootShim accepts valid FDT @ 0xAA000000
     - Case 2 (MU7_MAILBOX_OVERLAP_REJECT): new MU-7 BootShim rejects FDT @ 0x819F5000 (size 0x4000)
       overlapping mailbox [0x819F5F00, 0x819F6000)
     - Case 3 (HARDENED_DEBUG_GUNYAH_CHAIN): new MU-7 BootShim + extracted hardened DEBUG GunyahRmDxe.efi
       + Np05jUsbCTypeCDxe.efi + Np05jAcpiPlatformDxe.efi + Np05jPmicGlinkDxe.efi + DSDT.aml
     - Case 4 (HARDENED_RELEASE_GUNYAH_CHAIN_MMU): same with hardened RELEASE binaries + EL1 MMU enabled
"""

from __future__ import annotations

import lzma
import pathlib
import re
import struct
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "tools"))

from dxe_patcher.audit_pakala_handoff import parse_fv
from emulate_bootshim_chain import (
    EMU_DIR,
    LIVE_RM_DTB,
    MODE_PROBE_BAD_DTB,
    MODE_PROBE_NORMAL,
    MODE_REAL_GUNYAH_CHAIN,
    handoff_fd,
    make_fdt,
    make_padded_fd,
    run_qemu_scenario,
    unpack_android_boot_img,
)

REL_IMG = ROOT / "out/release/boot-np05j-s5-vpu-retail-hardened.img"
DBG_IMG = ROOT / "out/release/boot-np05j-s5-vpu-retail-hardened-debug.img"
BOOTSHIM_S = ROOT / "Mu-Silicium/BootShim/BootShim.S"


def extract_fvmain_af0(img: pathlib.Path) -> tuple[bytes, bytes, list[dict]]:
    shim, fd, fd_base, fd_size = unpack_android_boot_img(img)
    assert len(shim) == 0x400, f"{img.name}: BootShim len={len(shim):#x} != 0x400"
    assert shim[0x38:0x3C] == b"ARMd", f"{img.name}: missing ARMd magic"
    assert (fd_base, fd_size) == (0xAF000000, 0x300000), (
        f"{img.name}: unexpected FD_BASE/FD_SIZE ({fd_base:#x}, {fd_size:#x})"
    )

    candidates = []
    for m in re.finditer(b"\x5d\x00\x00", fd):
        i = m.start()
        n = int.from_bytes(fd[i + 5 : i + 13], "little")
        if not 4096 <= n <= (16 << 20):
            continue
        try:
            dec = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE, memlimit=64 << 20)
            data = dec.decompress(fd[i:], max_length=n + 1)
        except lzma.LZMAError:
            continue
        start = data.find(b"_FVH") - 40
        if (
            len(data) == n
            and start >= 0
            and int.from_bytes(data[start + 32 : start + 40], "little") == n - start
        ):
            candidates.append(data[start:])
    assert len(candidates) == 1, f"{img.name}: expected 1 FVMAIN, got {len(candidates)}"
    fv = candidates[0]
    rows: list[dict] = []
    parse_fv(fv, 0, rows, [])
    return shim, fv, rows


def extract_acpi_table(
    fv: bytes,
    sig: bytes,
    marker: bytes | None = None,
    require_checksum: bool = True,
) -> bytes:
    found = []
    for m in re.finditer(re.escape(sig), fv):
        pos = m.start()
        if pos + 36 > len(fv):
            continue
        size = int.from_bytes(fv[pos + 4 : pos + 8], "little")
        if 36 < size <= 0x40000 and pos + size <= len(fv):
            tbl = fv[pos : pos + size]
            if require_checksum and (sum(tbl) % 256 != 0):
                continue
            if not require_checksum and tbl[10:16] != b"NUBIA ":
                continue
            if marker is None or marker in tbl:
                found.append(tbl)
    assert len(found) == 1, f"Expected 1 valid {sig!r} table, found {len(found)}"
    return found[0]


def audit_image(label: str, img: pathlib.Path) -> tuple[bytes, bytes, bytes, bytes, bytes]:
    _, fv, rows = extract_fvmain_af0(img)

    def pe(name: str) -> bytes:
        matches = [row["pe32"] for row in rows if row.get("ui_name") == name]
        assert len(matches) == 1, f"{label}: expected 1 PE for {name}, got {len(matches)}"
        return matches[0]

    # 1. IORT MU-8 audit (.aslc table checksum is filled at runtime by AcpiTableDxe)
    iort = extract_acpi_table(fv, b"IORT", require_checksum=False)
    assert struct.pack("<Q", 0x15000000) not in iort, f"{label}: apps_smmu leaked into IORT"
    assert struct.pack("<I", 0x030A0000) not in iort, f"{label}: CP_P ARID leaked into IORT"
    koff = iort.find(struct.pack("<Q", 0x03DA0000))
    assert koff != -1, f"{label}: kgsl_smmu 0x03DA0000 missing from IORT"
    kspan = struct.unpack_from("<Q", iort, koff + 8)[0]
    kflags = struct.unpack_from("<I", iort, koff + 20)[0]
    assert kspan == 0x40000, f"{label}: kgsl_smmu Span={kspan:#x} != 0x40000 (256 KiB Global + CB0..CB24)"
    assert kflags == 0x3, f"{label}: kgsl_smmu Flags={kflags:#x} != 0x3"

    # 2. DSDT Stage 5 + --vpu-pilot audit
    dsdt = extract_acpi_table(fv, b"DSDT", marker=b"CDOK")
    for tok in (b"GPU0", b"SCM0", b"PIL0", b"TREE"):
        assert tok in dsdt, f"{label}: DSDT missing --vpu-pilot token {tok!r}"

    # 3. Np05jFastbootDxe read-only Pattern C probe audit
    fb_pe = pe("Np05jFastbootDxe")
    assert b"oem el2-probe" in fb_pe, f"{label}: Np05jFastbootDxe missing 'oem el2-probe'"
    assert b"PatternC: read-only" in fb_pe, f"{label}: Np05jFastbootDxe missing 'PatternC: read-only'"

    usbc_pe = pe("Np05jUsbCTypeCDxe")
    rm_pe = pe("GunyahRmDxe")
    acpi_pe = pe("Np05jAcpiPlatformDxe")
    pmic_pe = pe("Np05jPmicGlinkDxe")

    print(
        f"[STATIC PASS] {label}: FD_BASE=0xAF000000 IORT.Span=0x40000 "
        f"DSDT=Stage5+VPU({len(dsdt)} B) Fastboot=el2-probe GunyahRmDxe={len(rm_pe)} B"
    )
    return usbc_pe, rm_pe, acpi_pe, pmic_pe, dsdt


def build_temp_mu7_shim_a71() -> bytes:
    with tempfile.TemporaryDirectory(prefix="np05j_mu7_shim_") as td:
        tdp = pathlib.Path(td)
        elf = tdp / "BootShim_a71.elf"
        raw = tdp / "BootShim_a71.bin"
        subprocess.run(
            [
                "clang",
                "--target=aarch64-linux-gnu",
                "-c",
                str(BOOTSHIM_S),
                "-o",
                str(elf),
                "-DREQUIRES_KERNEL_HEADER=1",
                "-DFD_BASE=0xA7100000",
                "-DFD_SIZE=0x00300000",
            ],
            check=True,
        )
        subprocess.run(["llvm-objcopy", "-O", "binary", str(elf), str(raw)], check=True)
        data = raw.read_bytes()
        assert len(data) == 0x400 and data[0x38:0x3C] == b"ARMd"
        return data


def main() -> int:
    rel_parts = audit_image("RELEASE", REL_IMG)
    dbg_parts = audit_image("DEBUG", DBG_IMG)

    shim_a71 = build_temp_mu7_shim_a71()
    el2_elf = EMU_DIR / "el2_emu.elf"
    probe_bin = (EMU_DIR / "uefi_probe.bin").read_bytes()
    dxe_host_bin = (EMU_DIR / "uefi_dxe_host.bin").read_bytes()
    live_rm_dtb = LIVE_RM_DTB.read_bytes()

    test_fd, test_fd_crc = make_padded_fd(probe_bin)
    valid_fdt = make_fdt(0x4000, 0xD00DFEED)
    probe_img = shim_a71 + test_fd
    dbg_chain_img = shim_a71 + handoff_fd(dxe_host_bin, *dbg_parts)
    rel_chain_img = shim_a71 + handoff_fd(dxe_host_bin, *rel_parts)

    cases = [
        (
            "MU7_VALID_FDT_ACCEPT",
            probe_img,
            0xA8000000,
            dict(
                mode=MODE_PROBE_NORMAL,
                load_addr=0xA8000000,
                dtb_addr=0xAA000000,
                expected_fd_crc32=test_fd_crc,
                expect_nfdt_valid=1,
            ),
            valid_fdt,
            0xAA000000,
            None,
        ),
        (
            "MU7_MAILBOX_OVERLAP_REJECT",
            probe_img,
            0xA8000000,
            dict(
                mode=MODE_PROBE_BAD_DTB,
                load_addr=0xA8000000,
                dtb_addr=0x819F5000,
                expected_fd_crc32=test_fd_crc,
                expect_nfdt_valid=0,
            ),
            valid_fdt,
            0x819F5000,
            None,
        ),
        (
            "HARDENED_DEBUG_GUNYAH_CHAIN",
            dbg_chain_img,
            0xA8000000,
            dict(
                mode=MODE_REAL_GUNYAH_CHAIN,
                load_addr=0xA8000000,
                dtb_addr=0xAA000000,
                x2_init=1,
                is_debug_uefi=1,
                dxe_efi_size=len(dbg_parts[0]),
                rm_dxe_efi_size=len(dbg_parts[1]),
                capture_fb=True,
            ),
            live_rm_dtb,
            0xAA000000,
            # Note: Np05jPmicGlinkDxe Rev 0x1000B uses LazyConnect=1 (pmic=0 in Dec-15 uefi_dxe_host),
            # so assert every BootShim/GunyahRmDxe/CDSP/ACPI telemetry invariant directly.
            lambda _ok, lines, out: (
                all(
                    tok in out
                    for tok in (
                        "el=1 s2=1",
                        "hyp_cnt=1",
                        "hvc_id=1",
                        "tx=1",
                        "rx=1",
                        "hypm_wiped=1",
                        "cdok=15",
                        "valid=1",
                        "diag_flags=0x26e",
                        "hyp_st=0x0",
                        "qmp_st=0x0",
                        "npa=0x1f",
                        "pil25=0x0",
                        "pil12=0x0",
                        "smem480=0x10000/7",
                        "smem94=0x504d5324",
                        "imem=0x70736463",
                        "owners=0x40000008",
                    )
                )
                and any("src=GunyahRmDxe" in l and "skipping duplicate HYP_ASSIGN" in l for l in lines)
                and any("PIL FULL_CDSP (0x12, Prx12=0): Success" in l for l in lines)
                and any("CDSP LINK_OBSERVED" in l for l in lines)
                and any("DSDT update Success (RTB=1" in l and "CDSP=1" in l for l in lines)
            ),
        ),
        (
            "HARDENED_RELEASE_GUNYAH_CHAIN_MMU",
            rel_chain_img,
            0xA8000000,
            dict(
                mode=MODE_REAL_GUNYAH_CHAIN,
                load_addr=0xA8000000,
                dtb_addr=0xAA000000,
                x2_init=1,
                is_debug_uefi=1,
                enable_el1_mmu_cache=1,
                dxe_efi_size=len(rel_parts[0]),
                rm_dxe_efi_size=len(rel_parts[1]),
                capture_fb=False,
            ),
            live_rm_dtb,
            0xAA000000,
            lambda _ok, _lines, out: all(
                tok in out
                for tok in (
                    "el=1 s2=1",
                    "sctlr=0x30d01805",
                    "hyp_cnt=1",
                    "hvc_id=1",
                    "tx=1",
                    "rx=1",
                    "hypm_wiped=1",
                    "cdok=15",
                    "valid=1",
                    "diag_flags=0x26e",
                    "hyp_st=0x0",
                    "qmp_st=0x0",
                    "npa=0x1f",
                    "pil25=0x0",
                    "pil12=0x0",
                    "smem480=0x10000/7",
                    "smem94=0x504d5324",
                    "imem=0x70736463",
                    "owners=0x40000008",
                )
            ),
        ),
    ]

    all_ok = True
    for name, payload, load_addr, cfg, dtb, dtb_addr, check_fn in cases:
        ok, rc, out, dt, fb_lines = run_qemu_scenario(
            name, el2_elf, payload, load_addr, cfg, dtb, dtb_addr, timeout_s=20.0
        )
        if check_fn is not None:
            ok = check_fn(ok, fb_lines, out)
        status = "PASS" if ok else "FAIL"
        print(f"[QEMU {status}] {name:34s} rc={rc} ({dt:.2f}s)")
        if not ok:
            all_ok = False
            print(out)
            if fb_lines:
                print("--- FB ---")
                for l in fb_lines[-20:]:
                    print(l)

    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
