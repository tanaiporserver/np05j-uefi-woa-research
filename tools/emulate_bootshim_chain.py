#!/usr/bin/env python3
"""
QEMU ARM64 SM8750 EL2/EL1 boot and handoff tests.
By default both boot images, the DSDT and all four tested DXEs come from opt-v29.
Set NP05J_TEST_IMAGES to a directory with DEBUG.img and RELEASE.img for staging.
The real-FD tests stop at the modeled EnvDxeEnhanced milestone. The multi-driver
tests use synthetic UEFI services and exercise the actual PE files separately.
"""

from __future__ import annotations

import os
import pathlib
import random
import re
import struct
import subprocess
import sys
import tempfile
import time
import zlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
EMU_DIR = ROOT / "tools" / "bootshim_emu"
IMAGES = os.environ.get("NP05J_TEST_IMAGES")
OPT_V29_REL = pathlib.Path(IMAGES) / "RELEASE.img" if IMAGES else ROOT / "out/release/boot-np05j-s5-opt-v29.img"
OPT_V29_DBG = pathlib.Path(IMAGES) / "DEBUG.img" if IMAGES else ROOT / "out/release/boot-np05j-s5-opt-v29-debug.img"
REAL_RM_DXE = ROOT / "Mu-Silicium/Build/np05jPkg/DEBUG_CLANGPDB/AARCH64/GunyahRmDxe.efi"
REAL_USBC_DXE = ROOT / "Mu-Silicium/Build/np05jPkg/DEBUG_CLANGPDB/AARCH64/Np05jUsbCTypeCDxe.efi"
LIVE_RM_DTB = EMU_DIR / "live_rm_fdt_sample.dtb"
FONT_H = ROOT / "Mu-Silicium/Silicon/Silicium/SiliciumPkg/Library/FrameBufferSerialPortLib/Font.h"

EMU_CFG_ADDR = 0x40500000
EMU_CFG_MAGIC = 0x454D5531  # "EMU1"

NP05J_FD_BASE = 0xA7100000
NP05J_FD_SIZE = 0x00300000
NP05J_XBL_DT_ADDR = 0x81A00000

MODE_PROBE_NORMAL = 0
MODE_PROBE_HYP_FAIL = 1
MODE_PROBE_HYP_INTERRUPTED = 2
MODE_PROBE_EL2_DIRECT = 3
MODE_PROBE_BAD_DTB = 4
MODE_REAL_UEFI_FD = 5
MODE_S2_ENFORCE = 6
MODE_REAL_DXE_OK = 7
MODE_REAL_DXE_HYP_FAIL_REC = 8
MODE_REAL_DXE_BOTH_FAIL = 9
MODE_REAL_GUNYAH_CHAIN = 10


def unpack_android_boot_img(img_path: pathlib.Path) -> tuple[bytes, bytes, int, int]:
    data = img_path.read_bytes()
    hdr = data[:4096]
    if hdr[:8] != b"ANDROID!":
        raise RuntimeError(f"{img_path}: invalid ANDROID! magic")
    header_ver = struct.unpack_from("<I", hdr, 40)[0]
    if header_ver != 4:
        raise RuntimeError(f"{img_path}: unsupported header version {header_ver}")
    ksize = struct.unpack_from("<I", hdr, 8)[0]
    raw_kernel = zlib.decompress(data[4096 : 4096 + ksize], 16 + zlib.MAX_WBITS)
    if raw_kernel[0x38:0x3C] != b"ARMd":
        raise RuntimeError(f"{img_path}: missing ARMd magic in BootShim header")
    fd_base, fd_size = struct.unpack_from("<QQ", raw_kernel, 8)
    insn0 = struct.unpack_from("<I", raw_kernel, 0)[0]
    pay_off = (((insn0 >> 5) & 0x7FFFF) << 2) | ((insn0 >> 29) & 0x3)
    shim = raw_kernel[:pay_off]
    fd = raw_kernel[pay_off:]
    if len(shim) != 0x400 or len(fd) != NP05J_FD_SIZE:
        raise RuntimeError(
            f"{img_path}: unexpected split sizes shim={len(shim):#x}, fd={len(fd):#x}"
        )
    return shim, fd, fd_base, fd_size


def make_fdt(total_size: int = 0x4000, magic: int = 0xD00DFEED, header_total_size: int | None = None) -> bytes:
    reported_size = total_size if header_total_size is None else header_total_size
    off_mem_rsvmap = 0x28
    off_dt_struct = 0x38
    off_dt_strings = 0x48
    dt_struct = struct.pack(">IIII", 1, 0, 2, 9)
    hdr = struct.pack(
        ">IIIIIIIIII",
        magic,
        reported_size,
        off_dt_struct,
        off_dt_strings,
        off_mem_rsvmap,
        17,
        16,
        0,
        0,
        len(dt_struct),
    )
    rsvmap = struct.pack(">QQ", 0, 0)
    blob = hdr + rsvmap + dt_struct
    if len(blob) < total_size:
        blob += b"\x00" * (total_size - len(blob))
    return blob


def make_xbl_dt_fdt(total_size: int = 0x4000) -> bytes:
    """Build valid XBL_DT FDT containing /soc/iort/NAMEDNODE_UFS_95MEM (CacheCoherency = <0>)."""
    strings = b"CacheCoherency\x00"
    def pad4(b: bytes) -> bytes:
        return b + (b"\x00" * ((4 - (len(b) % 4)) % 4))

    st = bytearray()
    for name in (b"", b"soc", b"iort", b"NAMEDNODE_UFS_95MEM"):
        st.extend(struct.pack(">I", 1))
        st.extend(pad4(name + b"\x00"))
    st.extend(struct.pack(">III", 3, 4, 0))  # FDT_PROP len=4, nameoff=0 ("CacheCoherency")
    st.extend(struct.pack(">I", 0))          # CacheCoherency = 0 (updated to 1 by IortDtDxe)
    st.extend(struct.pack(">IIII", 2, 2, 2, 2))
    st.extend(struct.pack(">I", 9))

    off_mem_rsvmap = 0x28
    rsvmap = struct.pack(">QQ", 0, 0)
    off_dt_struct = off_mem_rsvmap + len(rsvmap)
    off_dt_strings = off_dt_struct + len(st)
    hdr = struct.pack(
        ">IIIIIIIIII",
        0xD00DFEED,
        total_size,
        off_dt_struct,
        off_dt_strings,
        off_mem_rsvmap,
        17,
        16,
        0,
        len(strings),
        len(st),
    )
    blob = hdr + rsvmap + bytes(st) + strings
    if len(blob) < total_size:
        blob += b"\x00" * (total_size - len(blob))
    return blob


def make_padded_fd(bin_bytes: bytes, seed: int = 0x87502026) -> tuple[bytes, int]:
    if len(bin_bytes) > NP05J_FD_SIZE:
        raise RuntimeError(f"Probe binary too large: {len(bin_bytes)} B")
    if bin_bytes[0x28:0x2C] != b"_FVH":
        raise RuntimeError("Probe binary missing _FVH signature at +0x28")
    pad_len = NP05J_FD_SIZE - len(bin_bytes)
    rng = random.Random(seed)
    fd = bin_bytes + rng.randbytes(pad_len)
    crc = zlib.crc32(fd) & 0xFFFFFFFF
    return fd, crc


def make_real_dxe_fd(host_bin: bytes, usbc_efi: bytes, rm_efi: bytes | None = None) -> bytes:
    if len(host_bin) > 0x100000:
        raise RuntimeError(f"uefi_dxe_host.bin too large: {len(host_bin)} B")
    if len(usbc_efi) > 0x080000:
        raise RuntimeError(f"Np05jUsbCTypeCDxe.efi too large: {len(usbc_efi)} B")
    if host_bin[0x28:0x2C] != b"_FVH":
        raise RuntimeError("uefi_dxe_host.bin missing _FVH signature at +0x28")
    part0 = host_bin + b"\x00" * (0x100000 - len(host_bin))
    part1 = usbc_efi + b"\x00" * (0x080000 - len(usbc_efi))
    rm_bytes = rm_efi or b""
    if len(rm_bytes) > 0x180000:
        raise RuntimeError(f"GunyahRmDxe.efi too large: {len(rm_bytes)} B")
    part2 = rm_bytes + b"\x00" * (0x180000 - len(rm_bytes))
    return part0 + part1 + part2


def build_font_lut() -> dict[int, str]:
    txt = FONT_H.read_text(encoding="utf-8")
    m = re.search(r"#define\s+GLYPH_FONT\s+\\(.*?);", txt, re.S)
    if not m:
        raise RuntimeError("Failed to parse GLYPH_FONT from Font.h")
    vals = [int(x, 16) for x in re.findall(r"0x[0-9A-Fa-f]+", m.group(1))]
    lut: dict[int, str] = {}
    for idx, glyph in enumerate(vals):
        top = (glyph >> 32) & 0xFFFFFFFF
        bot = glyph & 0xFFFFFFFF
        mask = 0
        row_data = top
        for r in range(12):
            if r == 6:
                row_data = bot
            for j in range(5):
                if row_data & (1 << j):
                    mask |= 1 << (r * 5 + j)
            row_data >>= 5
        lut.setdefault(mask, chr(32 + idx))
    return lut


FONT_LUT = build_font_lut()


def decode_fb_raw(fb_path: pathlib.Path) -> list[str]:
    if not fb_path.exists():
        return []
    raw = fb_path.read_bytes()
    width = 2400
    stride_bytes = width * 4
    total_px_rows = len(raw) // stride_bytes
    text_rows = total_px_rows // 24
    cols = width // 12  # 200 cols
    lines: list[str] = []
    for tr in range(text_rows):
        base_y = tr * 24
        row_chars: list[str] = []
        for c in range(cols):
            base_x = c * 12
            mask = 0
            for r in range(12):
                py = base_y + r * 2
                row_off = py * stride_bytes + base_x * 4
                for j in range(5):
                    px = struct.unpack_from("<I", raw, row_off + j * 8)[0]
                    if px:
                        mask |= 1 << (r * 5 + j)
            row_chars.append(FONT_LUT.get(mask, "?"))
        lines.append("".join(row_chars).rstrip())
    while lines and not lines[-1]:
        lines.pop()
    return lines


def pack_emu_config(
    mode: int,
    load_addr: int,
    dtb_addr: int,
    x2_init: int = 0,
    x3_init: int = 0,
    enable_el1_mmu_cache: int = 0,
    expected_fd_crc32: int = 0,
    expected_fd_size: int = NP05J_FD_SIZE,
    is_debug_uefi: int = 0,
    fd_base: int = NP05J_FD_BASE,
    smc_fail_x0: int = 0,
    smc_fail_x1: int = 0,
    expect_nfdt_valid: int = 1,
    simulate_dxe_consumer: int = 1,
    dxe_efi_size: int = 0,
    rm_dxe_efi_size: int = 0,
    fb_dump_path: str = "",
) -> bytes:
    fb_b = fb_dump_path.encode("utf-8")
    if len(fb_b) >= 128:
        raise RuntimeError("fb_dump_path too long")
    return struct.pack(
        "<IIQQQQIIIIQqqIIQII128s",
        EMU_CFG_MAGIC,
        mode,
        load_addr,
        dtb_addr,
        x2_init,
        x3_init,
        enable_el1_mmu_cache,
        expected_fd_crc32,
        expected_fd_size,
        is_debug_uefi,
        fd_base,
        smc_fail_x0,
        smc_fail_x1,
        expect_nfdt_valid,
        simulate_dxe_consumer,
        0,
        dxe_efi_size,
        rm_dxe_efi_size,
        fb_b,
    )


def run_qemu_scenario(
    name: str,
    el2_elf: pathlib.Path,
    payload: bytes,
    load_addr: int,
    cfg_kwargs: dict,
    dtb_bytes: bytes | None = None,
    dtb_load_addr: int | None = None,
    xbl_dt_bytes: bytes | None = None,
    timeout_s: float = 15.0,
) -> tuple[bool, int, str, float, list[str]]:
    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix=f"np05j_emu_{name}_") as td:
        tmp = pathlib.Path(td)
        fb_path = tmp / "fb_dump.raw"
        kw = dict(cfg_kwargs)
        if kw.pop("capture_fb", False):
            kw["fb_dump_path"] = str(fb_path)
        cfg_bytes = pack_emu_config(**kw)

        cfg_path = tmp / "cfg.bin"
        img_path = tmp / "kernel.bin"
        cfg_path.write_bytes(cfg_bytes)
        img_path.write_bytes(payload)

        cmd = [
            "qemu-system-aarch64",
            "-M", "virt,virtualization=on,gic-version=3,secure=off",
            "-cpu", "max",
            "-m", "3G",
            "-nographic",
            "-no-reboot",
            "-monitor", "none",
            "-semihosting-config", "enable=on,target=native",
            "-kernel", str(el2_elf),
            "-device", f"loader,file={cfg_path},addr={EMU_CFG_ADDR:#x},force-raw=on",
            "-device", f"loader,file={img_path},addr={load_addr:#x},force-raw=on",
        ]
        if dtb_bytes is not None and dtb_load_addr is not None and dtb_load_addr != 0:
            dtb_path = tmp / "dtb.bin"
            dtb_path.write_bytes(dtb_bytes)
            cmd.extend(["-device", f"loader,file={dtb_path},addr={dtb_load_addr:#x},force-raw=on"])
        if xbl_dt_bytes is not None:
            xbl_path = tmp / "xbl_dt.bin"
            xbl_path.write_bytes(xbl_dt_bytes)
            cmd.extend(["-device", f"loader,file={xbl_path},addr={NP05J_XBL_DT_ADDR:#x},force-raw=on"])

        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout_s,
            )
            dt = time.monotonic() - t0
            out = (proc.stdout or "") + (proc.stderr or "")
            fb_lines = decode_fb_raw(fb_path)
            return (proc.returncode == 0), proc.returncode, out.strip(), dt, fb_lines
        except subprocess.TimeoutExpired as exc:
            dt = time.monotonic() - t0
            out = ""
            if exc.stdout:
                out += exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else exc.stdout
            if exc.stderr:
                out += exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else exc.stderr
            return False, -1, f"TIMEOUT after {timeout_s:.1f}s\n{out.strip()}", dt, []


def extract_summary_line(out: str) -> str:
    for line in out.splitlines():
        if line.startswith(("[PROBE_RESULT]", "[REAL_UEFI_RESULT]", "[S2_ENFORCE_RESULT]", "[REAL_DXE_RESULT]", "[EL2_FATAL]")):
            return line
    lines = [l for l in out.splitlines() if l.strip()]
    return lines[-1] if lines else "(no output)"


def handoff_parts(img: pathlib.Path) -> tuple[bytes, bytes, bytes, bytes, bytes]:
    from dxe_patcher.audit_pakala_handoff import mu_volume, parse_fv

    fv = mu_volume(img)
    rows = []
    parse_fv(fv, 0, rows, [])

    def pe(name: str) -> bytes:
        (binary,) = [row["pe32"] for row in rows if row.get("ui_name") == name]
        return binary

    tables = []
    for match in re.finditer(b"DSDT", fv):
        pos = match.start()
        size = int.from_bytes(fv[pos+4:pos+8], "little")
        if 36 < size <= 0x40000:
            table = fv[pos:pos+size]
            if len(table) == size and sum(table) % 256 == 0 and b"CDOK" in table:
                tables.append(table)
    (dsdt,) = tables
    return pe("Np05jUsbCTypeCDxe"), pe("GunyahRmDxe"), pe("Np05jAcpiPlatformDxe"), pe("Np05jPmicGlinkDxe"), dsdt


def handoff_fd(host, usbc, rm, acpi, pmic, dsdt):
    if len(rm) > 0x80000:
        raise ValueError("RM overlaps ACPI fixture")
    fd = bytearray(make_real_dxe_fd(host, usbc, rm))
    for offset, data in ((0x200000, acpi), (0x240000, pmic), (0x280000, dsdt)):
        if len(data) > 0x40000:
            raise ValueError("handoff fixture slot overflow")
        fd[offset:offset + len(data)] = data
    return bytes(fd)


def main() -> int:
    label = pathlib.Path(IMAGES).resolve().name if IMAGES else "OPT_V29"
    print("=== Building BootShim EL2/EL1 Emulator & Real DXE Host ===")
    mk = subprocess.run(
        ["make", "-C", str(EMU_DIR), "clean", "all"],
        capture_output=True,
        text=True,
    )
    if mk.returncode != 0:
        print(mk.stdout)
        print(mk.stderr)
        return 1
    if mk.stderr.strip():
        print(mk.stderr.strip())

    el2_elf = EMU_DIR / "el2_emu.elf"
    probe_bin = (EMU_DIR / "uefi_probe.bin").read_bytes()
    s2_probe_bin = (EMU_DIR / "s2_enforce_probe.bin").read_bytes()
    dxe_host_bin = (EMU_DIR / "uefi_dxe_host.bin").read_bytes()
    dbg = handoff_parts(OPT_V29_DBG)
    rel = handoff_parts(OPT_V29_REL)
    real_usbc_efi, real_rm_efi = dbg[:2]
    live_rm_dtb = LIVE_RM_DTB.read_bytes()

    test_fd, test_fd_crc = make_padded_fd(probe_bin)
    s2_fd, _ = make_padded_fd(s2_probe_bin, seed=0x11223344)
    dxe_fd = make_real_dxe_fd(dxe_host_bin, real_usbc_efi)
    rm_dxe_fd = handoff_fd(dxe_host_bin, *dbg)

    valid_fdt = make_fdt(0x4000, 0xD00DFEED)
    xbl_dt_fdt = make_xbl_dt_fdt(0x4000)

    shim_rel, real_fd_rel, fd_base_rel, fd_size_rel = unpack_android_boot_img(OPT_V29_REL)
    shim_dbg, real_fd_dbg, fd_base_dbg, fd_size_dbg = unpack_android_boot_img(OPT_V29_DBG)
    assert fd_base_rel == NP05J_FD_BASE and fd_size_rel == NP05J_FD_SIZE
    assert fd_base_dbg == NP05J_FD_BASE and fd_size_dbg == NP05J_FD_SIZE

    assert shim_rel == shim_dbg and dbg[-1] == rel[-1]
    probe_img = shim_rel + test_fd
    s2_img = shim_rel + s2_fd
    dxe_img = shim_rel + dxe_fd
    rm_dxe_img = shim_rel + rm_dxe_fd
    real_img_rel = shim_rel + real_fd_rel
    real_img_dbg = shim_dbg + real_fd_dbg

    print(
        f"Loaded BootShim ({len(shim_rel)} B) + Real GunyahRmDxe.efi ({len(real_rm_efi)} B) "
        f"+ Real Np05jUsbCTypeCDxe.efi ({len(real_usbc_efi)} B) "
        f"+ {label} RELEASE & DEBUG FDs ({len(real_fd_rel)} B).\n"
    )

    results: list[tuple[str, bool, bool, str, float]] = []

    def add_case(
        name: str,
        required: bool,
        payload: bytes,
        load_addr: int,
        cfg_kwargs: dict,
        dtb_bytes: bytes | None = None,
        dtb_load_addr: int | None = None,
        xbl_dt_bytes: bytes | None = None,
        timeout_s: float = 15.0,
        fb_check=None,
    ) -> None:
        ok, rc, out, dt, fb_lines = run_qemu_scenario(
            name, el2_elf, payload, load_addr, cfg_kwargs, dtb_bytes, dtb_load_addr, xbl_dt_bytes, timeout_s
        )
        if ok and fb_check is not None:
            ok = fb_check(fb_lines)
        line = extract_summary_line(out)
        ok = ok and "pass=1 " in line and "[EL2_FATAL]" not in out
        if cfg_kwargs["mode"] >= MODE_REAL_DXE_OK:
            ok = ok and not any("NPU ready" in msg for msg in fb_lines)
        results.append((name, required, ok, line, dt))
        tag = "PASS" if ok else ("FAIL" if required else "ADVISORY")
        print(f"[{tag:8s}] {name:30s} ({dt:.2f}s) -> {line}")
        if fb_lines:
            print(f"    [VIRTUAL_SCREEN {len(fb_lines)} lines decoded via Font.h]:")
            for fl in fb_lines:
                print(f"      | {fl}")
        if not ok:
            for extra in out.splitlines():
                if extra != line:
                    print(f"    {extra}")

    # 1..5: BootShim relocation & MMU scenarios
    add_case("1_ABL_REAL_HIGH_0xA8000000", True, probe_img, 0xA8000000,
             dict(mode=MODE_PROBE_NORMAL, load_addr=0xA8000000, dtb_addr=0xAA000000,
                  x2_init=0x1122334455667788, x3_init=0x99AABBCCDDEEFF00, expected_fd_crc32=test_fd_crc),
             valid_fdt, 0xAA000000)

    add_case("2_ABL_LOW_HLOS_0x89F00000", True, probe_img, 0x89F00000,
             dict(mode=MODE_PROBE_NORMAL, load_addr=0x89F00000, dtb_addr=0x89E00000,
                  x2_init=0xCAFEBABE12345678, x3_init=0x00000000DEADC0DE, expected_fd_crc32=test_fd_crc),
             valid_fdt, 0x89E00000)

    add_case("3_ABL_OVERLAP_BWD_0xA7000000", True, probe_img, 0xA7000000,
             dict(mode=MODE_PROBE_NORMAL, load_addr=0xA7000000, dtb_addr=0xAA000000,
                  expected_fd_crc32=test_fd_crc),
             valid_fdt, 0xAA000000)

    add_case("4_ABL_INPLACE_0xA70FFC00", True, probe_img, 0xA70FFC00,
             dict(mode=MODE_PROBE_NORMAL, load_addr=0xA70FFC00, dtb_addr=0xAA000000,
                  expected_fd_crc32=test_fd_crc),
             valid_fdt, 0xAA000000)

    add_case("5_ABL_CACHED_MMU_ON", True, probe_img, 0xA8000000,
             dict(mode=MODE_PROBE_NORMAL, load_addr=0xA8000000, dtb_addr=0xAA000000,
                  enable_el1_mmu_cache=1, expected_fd_crc32=test_fd_crc),
             valid_fdt, 0xAA000000)

    # 6: Gunyah failure + fallback
    add_case("6_GUNYAH_HYP_FAIL_FALLBACK", True, probe_img, 0xA8000000,
             dict(mode=MODE_PROBE_HYP_FAIL, load_addr=0xA8000000, dtb_addr=0xAA000000,
                  expected_fd_crc32=test_fd_crc, smc_fail_x0=-2, smc_fail_x1=-13),
             valid_fdt, 0xAA000000)

    # 7: EL2 direct jump
    add_case("7_EL2_DIRECT_SKIP_SMC", True, probe_img, 0xA8000000,
             dict(mode=MODE_PROBE_EL2_DIRECT, load_addr=0xA8000000, dtb_addr=0xAA000000,
                  expected_fd_crc32=test_fd_crc),
             valid_fdt, 0xAA000000)

    # 8a..8e: DTB bounds & corrupt magic guards
    for sname, dtb_a, dtb_b in (
        ("8a_BAD_DTB_NULL", 0, None),
        ("8b_BAD_DTB_BELOW_DDR", 0x70000000, None),
        ("8c_BAD_DTB_UNALIGNED", 0x89E00004, valid_fdt),
        ("8d_BAD_DTB_MAGIC", 0x89E00000, make_fdt(0x4000, magic=0xDEADBEEF)),
        ("8e_BAD_DTB_OVERSIZE_32MB", 0x89E00000, make_fdt(0x4000, magic=0xD00DFEED, header_total_size=0x02000000)),
    ):
        add_case(sname, True, probe_img, 0xA8000000,
                 dict(mode=MODE_PROBE_BAD_DTB, load_addr=0xA8000000, dtb_addr=dtb_a,
                      expected_fd_crc32=test_fd_crc, expect_nfdt_valid=0),
                 dtb_b, dtb_a if dtb_b else None)

    # Overlap and interruption must pass, including final FD CRC.
    add_case("9a_SELF_OVERLAP_FD_BASE", True, probe_img, 0xA7100000,
             dict(mode=MODE_PROBE_NORMAL, load_addr=0xA7100000, dtb_addr=0xAA000000,
                  expected_fd_crc32=test_fd_crc),
             valid_fdt, 0xAA000000, timeout_s=5.0)

    add_case("9b_SCM_INTERRUPTED", True, probe_img, 0xA8000000,
             dict(mode=MODE_PROBE_HYP_INTERRUPTED, load_addr=0xA8000000, dtb_addr=0xAA000000,
                  expected_fd_crc32=test_fd_crc),
             valid_fdt, 0xAA000000)

    for addr in (0xA7100000, 0xA7200000, 0xA73FF000, 0xA70FFE00, 0xA7000000, 0xA70FFC00):
        add_case(f"9c_CACHED_{addr:#x}", True, probe_img, addr,
                 dict(mode=MODE_PROBE_NORMAL, load_addr=addr, dtb_addr=0xAA000000,
                      enable_el1_mmu_cache=1, x2_init=0x11223344, x3_init=0x55667788,
                      expected_fd_crc32=test_fd_crc), valid_fdt, 0xAA000000)

    # 10a..10b: Unmodified real UEFI images + XBL_DT + lossless FrameBuffer decode
    add_case(
        f"10a_REAL_UEFI_{label}_DEBUG", True, real_img_dbg, 0xA8000000,
        dict(mode=MODE_REAL_UEFI_FD, load_addr=0xA8000000, dtb_addr=0xAA000000,
             is_debug_uefi=1, capture_fb=True),
        valid_fdt, 0xAA000000, xbl_dt_bytes=xbl_dt_fdt, timeout_s=15.0,
        fb_check=lambda lines: (
            any("IortDtDxe.efi" in l for l in lines)
            and any("Successfully Enabled UFS Cache Coherency" in l for l in lines)
            and any("EnvDxeEnhanced.efi" in l for l in lines)
        ),
    )

    add_case(
        f"10b_REAL_UEFI_{label}_RELEASE", True, real_img_rel, 0xA8000000,
        dict(mode=MODE_REAL_UEFI_FD, load_addr=0xA8000000, dtb_addr=0xAA000000,
             is_debug_uefi=0),
        valid_fdt, 0xAA000000, xbl_dt_bytes=xbl_dt_fdt, timeout_s=15.0,
    )

    # 11: Real hardware ARM64 Stage-2 enforcement + Gunyah SMC/HVC/SMMU_APP/SMMU_GFX
    add_case(
        "11_GUNYAH_STAGE2_HW_ENFORCE", True, s2_img, 0xA8000000,
        dict(mode=MODE_S2_ENFORCE, load_addr=0xA8000000, dtb_addr=0xAA000000),
        valid_fdt, 0xAA000000, timeout_s=15.0,
    )

    # 12a..12c: 1:1 Real BootShim -> Gunyah EL2 -> Real Compiled Np05jUsbCTypeCDxe.efi -> CDSP bringup
    add_case(
        "12a_REAL_DXE_CHAIN_BOOTSHIM_OK", True, dxe_img, 0xA8000000,
        dict(mode=MODE_REAL_DXE_OK, load_addr=0xA8000000, dtb_addr=0xAA000000,
             x2_init=1, dxe_efi_size=len(real_usbc_efi), capture_fb=True),
        valid_fdt, 0xAA000000, timeout_s=15.0,
        fb_check=lambda lines: any("skipping duplicate HYP_ASSIGN" in l for l in lines),
    )

    add_case(
        "12b_REAL_DXE_CHAIN_HYP_FAIL_REC", True, dxe_img, 0xA8000000,
        dict(mode=MODE_REAL_DXE_HYP_FAIL_REC, load_addr=0xA8000000, dtb_addr=0xAA000000,
             smc_fail_x0=-2, smc_fail_x1=-13, x2_init=1, dxe_efi_size=len(real_usbc_efi), capture_fb=True),
        valid_fdt, 0xAA000000, timeout_s=15.0,
        fb_check=lambda lines: any("calling HYP_ASSIGN" in l for l in lines) and any("PIL FULL_CDSP (0x12, Prx12=0): Success" in l for l in lines),
    )

    add_case(
        "12c_REAL_DXE_CHAIN_BOTH_FAIL", True, dxe_img, 0xA8000000,
        dict(mode=MODE_REAL_DXE_BOTH_FAIL, load_addr=0xA8000000, dtb_addr=0xAA000000,
             smc_fail_x0=-2, smc_fail_x1=-13, x2_init=1, dxe_efi_size=len(real_usbc_efi), capture_fb=True),
        valid_fdt, 0xAA000000, timeout_s=15.0,
        fb_check=lambda lines: any("Aborting FULL_CDSP boot" in l for l in lines),
    )

    # 13: Full Dual-DXE Chain (BootShim XOR32 HYPM -> GunyahRmDxe HVC64/MsgQ/Wipe -> Np05jUsbCTypeCDxe/WatchdogGuard/CDSP)
    add_case(
        "13_REAL_GUNYAH_RM_AND_USBC_CHAIN", True, rm_dxe_img, 0xA8000000,
        dict(mode=MODE_REAL_GUNYAH_CHAIN, load_addr=0xA8000000, dtb_addr=0xAA000000,
             x2_init=1, is_debug_uefi=1, dxe_efi_size=len(real_usbc_efi), rm_dxe_efi_size=len(real_rm_efi), capture_fb=True),
        live_rm_dtb, 0xAA000000, timeout_s=15.0,
        fb_check=lambda lines: (
            any("Gunyah HVC #0x6000 active" in l for l in lines)
            and any("RM MsgQ DT found" in l for l in lines)
            and any("Smoke VM_GET_ID(0xFFFF): EFI=Success RmErr=0" in l for l in lines)
            and any("src=GunyahRmDxe" in l and "skipping duplicate HYP_ASSIGN" in l for l in lines)
        ),
    )

    fixtures = ["ACPI_FIRST", "USB_FIRST", "MISSING94", "ZERO_VALID", "BAD_COUNT",
                "BAD_VERSION", "MISSING480", "SHORT94", "STALE", "QMP_TIMEOUT",
                "PARTIAL_NPA", "PIL_DTB_FAIL", "PIL_FW_FAIL", "ADSP_FAIL", "DSDT_ROLLBACK", "PREEXISTING_IMEM"]
    for mode, parts in (("DEBUG", dbg), ("RELEASE", rel)):
        payload = shim_rel + handoff_fd(dxe_host_bin, *parts)
        for case, label in enumerate(fixtures, 1):
            if mode == "DEBUG" and case == 1:
                continue  # exercised above in scenario 13 with framebuffer checks
            check = None
            if mode == "DEBUG" and case == 4:
                check = lambda lines: bool(lines) and not any("CDSP TIMEOUT after 1500ms" in msg for msg in lines)
            elif mode == "DEBUG" and 3 <= case <= 9:
                check = lambda lines: any("CDSP TIMEOUT after 1500ms" in msg for msg in lines)
            add_case(f"14_{mode}_{label}", True, payload, 0xA8000000,
                     dict(mode=MODE_REAL_GUNYAH_CHAIN, x2_init=case, load_addr=0xA8000000,
                          dtb_addr=0xAA000000, is_debug_uefi=(1 if mode == "DEBUG" else 0),
                          dxe_efi_size=len(parts[0]), rm_dxe_efi_size=len(parts[1]),
                          capture_fb=mode == "DEBUG"),
                     live_rm_dtb, 0xAA000000, timeout_s=20, fb_check=check)

        add_case(f"15_{mode}_EL1_MMU_STAGE2", True, payload, 0xA8000000,
                 dict(mode=MODE_REAL_GUNYAH_CHAIN, x2_init=1, load_addr=0xA8000000,
                      dtb_addr=0xAA000000, is_debug_uefi=(1 if mode == "DEBUG" else 0),
                      dxe_efi_size=len(parts[0]), rm_dxe_efi_size=len(parts[1]),
                      enable_el1_mmu_cache=1, capture_fb=mode == "DEBUG"),
                 live_rm_dtb, 0xAA000000, timeout_s=20)

    req_total = sum(1 for _, req, _, _, _ in results if req)
    req_pass = sum(1 for _, req, ok, _, _ in results if req and ok)
    adv_total = sum(1 for _, req, _, _, _ in results if not req)

    print("\n======================================================================")
    print(f"  REQUIRED SCENARIOS: {req_pass}/{req_total} PASSED | ADVISORY: {adv_total}")
    print("======================================================================")
    for name, req, ok, _, dt in results:
        status = "PASS" if ok else ("FAIL" if req else "NOTE")
        kind = "REQ" if req else "ADV"
        print(f"  [{status:4s}] [{kind}] {name:30s} ({dt:.2f}s)")
    print("======================================================================")

    return 0 if req_pass == req_total else 1


if __name__ == "__main__":
    sys.exit(main())
