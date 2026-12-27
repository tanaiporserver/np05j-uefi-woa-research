#!/usr/bin/env python3
r"""
optimize_sc8480_stack_v3.py — Full-Stack SC8480XP -> SM8750 NP05J Optimization & Staging Sync (v2612.11-r35)

Performs all Phase B4 binary patches, INF optimizations, CatalogVersion 2.0 rebuilds/verifications,
and staging synchronizations across Stages 1-6:
  0. Syncs Stage3 qcbluetooth8480 (v30.8) & Stage2 qcuart8480 (v30.3 CRLF + cat).
  1. Syncs all 10 custom NP05J drivers from windows-drivers/ into out/np05j_driver_staging/.
  2. Patches Stage4 qcsubsys8480 -> v685.13804.70.11 (CDSP state fix + BTI c landing pads + strip 0x0F37F8 trace hook).
  3. Syncs qcsubsys_ext_cdsp8480 v70.1 & qcSensorsConfigCrd8480 v5132.1216.0.4 (+90 deg Z + 72 LF JSONs) -> Stage4.
  4. Patches Stage4 qcadsprpc8480.inf [ARPCREG_8480] -> v685.13804.10.2 (6 ADSP CBs + 11 CDSP sessions, drop 0x0C0F).
  5. Patches Stage4 qcnspmcdm8480 -> v30.0.220.11014 (0x4159C lsl #32 VA fix, 0x10EEE0 IORT \_SB.NSPM VA-bits fallback=0x24,
     SMEM/fastrpcglink-apps-dsp transport + 16x128B RX intents + glink_rx_done reuse=1, DxKmDdiCreateDevice resilience,
     WPP EtwUnregister unload 0xCE fix, VS_FIXEDFILEINFO sync, Autologger=0, sorted recursive 34-file cat).
  6. Patches Stage4 AcxProxyAPO.dll -> v5118.125.0.1 (NULL m_spAudioModulesList E_POINTER guards @ 0x32f00/0x32f20)
     and qcasd_CRD_Extension8480.inf -> v685.13804.20.12 (strip unsupported EFX/Offload PKEYs).
  7. Silences synchronous stream log traps in qcadcm8480 (v5133.748.0.11) & qcasd8480 (v5118.125.0.5).
  8. Stage 2/4/6 stability & idle power hardening:
     - HKR,"WDF","IdleInWorkingState",0x00010001,0 on qcipcc8480, qcglink8480, qcabd8480, qcipcrouter8480, qcrpen8480.
     - qccdi8480.sys 0x45974 -> mov w9, #1 -> v10.1.
     - ufnserialcomposite.inf StartType=0 -> StartType=3 -> v10.1.
     - qcipcrouter8480.inf NumTransports=3 (lpass, cdsp, soccp) -> v10.1.
     - qcfgbclext8480.inf PollTimer 60 -> 600 -> v10.1.
     - Global WMI Autologger\*,Start=1 -> 0 scrub across all Stages 2-6 INFs.
     - Stage 6 qcsp8480 (nvm_app3_addr=0, subsys_spu_fw_load=0), QcTreeExtOem8480, QcTreeExtQcom8480, qceva_ext8480 (+ SUBSYS_NUBI8750).
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone
import pefile

ROOT = Path("/home/antigravity/np05j-woa")
STAGING = ROOT / "out" / "np05j_driver_staging"
WIN_DRV = ROOT / "windows-drivers"
CERT_DIR = ROOT / "out" / "testsign_certs"
CA_CRT = CERT_DIR / "np05j_testsign.crt"
LEAF_CRT = CERT_DIR / "np05j_leaf.crt"
LEAF_KEY = CERT_DIR / "np05j_leaf.key"
CHAIN_PEM = CERT_DIR / "np05j_leaf_chain.pem"

sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))
from build_cat_v2 import build_signed_cat_v2, flat_sha256, is_pe_file  # noqa: E402


def run_checked(cmd: list[str]) -> str:
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"Command failed: {' '.join(cmd)}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")
    return res.stdout + res.stderr


def read_inf_text(p: Path) -> tuple[str, str, bytes]:
    raw = p.read_bytes()
    if raw[:2] == b"\xff\xfe":
        return raw[2:].decode("utf-16-le").replace("\r\n", "\n"), "utf-16-le", b"\xff\xfe"
    if raw[:2] == b"\xfe\xff":
        return raw[2:].decode("utf-16-be").replace("\r\n", "\n"), "utf-16-be", b"\xfe\xff"
    if b"\x00" in raw[:64]:
        return raw.decode("utf-16-le").replace("\r\n", "\n"), "utf-16-le", b""
    if raw[:3] == b"\xef\xbb\xbf":
        return raw[3:].decode("utf-8").replace("\r\n", "\n"), "utf-8", b"\xef\xbb\xbf"
    return raw.decode("utf-8").replace("\r\n", "\n"), "utf-8", b""


def write_inf_text(p: Path, txt: str, enc: str, bom: bytes) -> None:
    crlf = txt.replace("\r\n", "\n").replace("\n", "\r\n")
    p.write_bytes(bom + crlf.encode(enc))


def get_cat_and_hwids(inf_path: Path) -> tuple[str, list[str]]:
    txt, _, _ = read_inf_text(inf_path)
    cat_name = inf_path.with_suffix(".cat").name
    hwids: list[str] = []
    seen: set[str] = set()
    for line in txt.splitlines():
        s = line.strip()
        if not s or s.startswith(";"):
            continue
        if s.lower().startswith("catalogfile"):
            m = re.match(r"(?i)^catalogfile(?:\.[^=]+)?\s*=\s*([^;\r\n]+)", s)
            if m:
                cat_name = m.group(1).strip()
        elif "=" in s and not s.startswith("["):
            for m in re.finditer(r"((?:acpi|pci|usb|usbfn|swc|qca|adsp|qcasd|aucd|gdsc|arm|root)\\[A-Za-z0-9_&{}\-]+)", s, re.I):
                h = m.group(1).lower()
                if h not in seen:
                    seen.add(h)
                    hwids.append(h)
    if not hwids:
        hwids = [f"root\\{inf_path.stem.lower()}"]
    return cat_name, hwids


def bump_driverver_value(old_ver: str) -> str:
    if old_ver.strip().startswith("12/12/2026"):
        return old_ver.strip()
    parts = [p.strip() for p in old_ver.split(",")]
    if len(parts) != 2:
        return "12/12/2026,00685.13804.00010.00002"
    ver_nums = parts[1].split(".")
    if len(ver_nums) == 4 and all(v.isdigit() for v in ver_nums):
        last_w = len(ver_nums[3])
        new_last = str(int(ver_nums[3]) + 1).zfill(last_w)
        ver_nums[3] = new_last
        return f"12/12/2026,{'.'.join(ver_nums)}"
    return "12/12/2026," + parts[1]


def set_driverver(txt: str, exact_ver: str | None = None) -> tuple[str, str]:
    m = re.search(r"(?im)^DriverVer\s*=\s*([^\r\n;]+)", txt)
    assert m, "Missing DriverVer in INF"
    new_val = exact_ver if exact_ver is not None else bump_driverver_value(m.group(1).strip())
    new_txt, n = re.subn(r"(?im)^DriverVer\s*=.*$", f"DriverVer = {new_val}", txt, count=1)
    assert n == 1
    return new_txt, new_val


def rebuild_dir_cat(pkg_dir: Path, inf_path: Path | None = None) -> Path:
    infs = sorted(pkg_dir.glob("*.inf"))
    assert infs, f"No .inf in {pkg_dir}"
    if inf_path is None:
        inf_path = infs[0]
    cat_name, hwids = get_cat_and_hwids(inf_path)

    for old_cat in pkg_dir.glob("*.cat"):
        old_cat.unlink()

    entries: list[tuple[str, str, bool]] = []
    pe_files: list[Path] = []
    inf_files: list[Path] = []
    for p in sorted(pkg_dir.rglob("*")):
        if not p.is_file() or p.suffix.lower() in (".cat", ".pdb"):
            continue
        rel = p.relative_to(pkg_dir).as_posix().replace("/", "\\")
        entries.append((rel, str(p), False))
        if p.suffix.lower() in (".sys", ".dll", ".exe") and is_pe_file(str(p)):
            pe_files.append(p)
        elif p.suffix.lower() == ".inf":
            inf_files.append(p)

    cat_path = pkg_dir / cat_name
    build_signed_cat_v2(
        entries=entries,
        hwids=hwids,
        out_cat=str(cat_path),
        leaf_cert=str(LEAF_CRT),
        leaf_key=str(LEAF_KEY),
        ca_cert=str(CA_CRT),
    )
    out = run_checked(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(cat_path)])
    assert "Jan  1 00:00:00 2024 GMT" in out, f"Bad cat signing time: {cat_path}"
    cat_raw = cat_path.read_bytes()
    for ip in inf_files:
        assert flat_sha256(str(ip)) in cat_raw, f"{ip.name} missing from {cat_path.name}"
    for pf in pe_files:
        run_checked(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-catalog", str(cat_path), "-in", str(pf)])
    return cat_path


def check_dvrt_and_relocs(pe: pefile.PE, ranges: list[tuple[int, int]], label: str) -> None:
    relocs: set[int] = set()
    if hasattr(pe, "DIRECTORY_ENTRY_BASERELOC"):
        for blk in pe.DIRECTORY_ENTRY_BASERELOC:
            for e in blk.entries:
                relocs.add(e.rva)
    for lo, hi in ranges:
        for r in relocs:
            assert not (lo <= r < hi), f"{label}: reloc overlap at {r:#x} in [{lo:#x}, {hi:#x})"

    dvrt_rvas: list[int] = []
    if hasattr(pe, "DIRECTORY_ENTRY_LOAD_CONFIG"):
        lc = pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct
        d_sec = getattr(lc, "DynamicValueRelocTableSection", 0)
        d_off = getattr(lc, "DynamicValueRelocTableOffset", 0)
        if d_sec > 0 and d_off > 0:
            sec = pe.sections[d_sec - 1]
            raw_start = sec.PointerToRawData + d_off
            raw = pe.__data__
            ver, tbl_sz = struct.unpack_from("<II", raw, raw_start)
            assert ver == 1, f"{label}: DVRT version {ver}"
            pos = raw_start + 8
            end = pos + tbl_sz
            while pos + 12 <= end:
                sym, sz = struct.unpack_from("<QI", raw, pos)
                pos += 12
                if sz == 0:
                    break
                blk_end = pos + sz
                if sym == 3:
                    while pos + 8 <= blk_end:
                        page_rva, page_sz = struct.unpack_from("<II", raw, pos)
                        if page_sz < 8:
                            break
                        ep = pos + 8
                        while ep + 4 <= pos + page_sz:
                            entry = struct.unpack_from("<I", raw, ep)[0]
                            if entry != 0:
                                dvrt_rvas.append(page_rva + (entry & 0xFFF))
                            ep += 4
                        pos += page_sz
                pos = blk_end
            for lo, hi in ranges:
                for r in dvrt_rvas:
                    assert not (lo <= r < hi), f"{label}: DVRT overlap at {r:#x} in [{lo:#x}, {hi:#x})"


def strip_and_patch_pe(
    src_pe: Path,
    dst_pe: Path,
    desc: str,
    mutate_fn,
) -> None:
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        stripped = tdp / "stripped.bin"
        patched = tdp / "patched.bin"
        signed = tdp / "signed.bin"
        run_checked(["osslsigncode", "remove-signature", "-in", str(src_pe), "-out", str(stripped)])
        buf = bytearray(stripped.read_bytes())
        pe = pefile.PE(data=bytes(buf), fast_load=False)
        ranges = mutate_fn(pe, buf)
        check_dvrt_and_relocs(pe, ranges, src_pe.name)
        pe.close()

        patched.write_bytes(bytes(buf))
        pe2 = pefile.PE(str(patched), fast_load=False)
        pe2.OPTIONAL_HEADER.CheckSum = pe2.generate_checksum()
        pe2.write(str(patched))
        pe2.close()

        run_checked([
            "osslsigncode", "sign",
            "-certs", str(CHAIN_PEM),
            "-key", str(LEAF_KEY),
            "-h", "sha256",
            "-st", "1704067200",
            "-n", desc,
            "-in", str(patched),
            "-out", str(signed),
        ])
        out = run_checked(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(signed)])
        assert "Jan  1 00:00:00 2024 GMT" in out
        pe3 = pefile.PE(str(signed), fast_load=False)
        assert pe3.verify_checksum(), f"CheckSum failed after signing {dst_pe.name}"
        pe3.close()
        shutil.copy2(signed, dst_pe)


def enc_b(src: int, dst: int) -> int:
    d = dst - src
    assert d % 4 == 0 and -(1 << 27) <= d < (1 << 27)
    return 0x14000000 | ((d >> 2) & 0x03FFFFFF)


def enc_cbz(src: int, dst: int, rt: int, is64: bool = True) -> int:
    d = dst - src
    assert d % 4 == 0 and -(1 << 20) <= d < (1 << 20)
    op = 0xB4000000 if is64 else 0x34000000
    return op | (((d >> 2) & 0x7FFFF) << 5) | (rt & 0x1F)


def enc_cbnz(src: int, dst: int, rt: int, is64: bool = True) -> int:
    d = dst - src
    assert d % 4 == 0 and -(1 << 20) <= d < (1 << 20)
    op = 0xB5000000 if is64 else 0x35000000
    return op | (((d >> 2) & 0x7FFFF) << 5) | (rt & 0x1F)


def enc_bl(src: int, dst: int) -> int:
    d = dst - src
    assert d % 4 == 0 and -(1 << 27) <= d < (1 << 27)
    return 0x94000000 | ((d >> 2) & 0x03FFFFFF)


def enc_bcond(src: int, dst: int, cond: int) -> int:
    d = dst - src
    assert d % 4 == 0 and -(1 << 20) <= d < (1 << 20)
    return 0x54000000 | (((d >> 2) & 0x7FFFF) << 5) | (cond & 0xF)


def enc_adrp(src: int, dst: int, rd: int) -> int:
    imm = ((dst & ~0xFFF) - (src & ~0xFFF)) >> 12
    assert -(1 << 20) <= imm < (1 << 20)
    immlo = imm & 3
    immhi = (imm >> 2) & 0x7FFFF
    return 0x90000000 | (immlo << 29) | (immhi << 5) | (rd & 0x1F)


def enc_adr(src: int, dst: int, rd: int) -> int:
    d = dst - src
    assert -(1 << 20) <= d < (1 << 20)
    immlo = d & 3
    immhi = (d >> 2) & 0x7FFFF
    return 0x10000000 | (immlo << 29) | (immhi << 5) | (rd & 0x1F)


def step0_sync_bt_and_uart() -> None:
    print("\n=== [0/8] Syncing Stage3 qcbluetooth8480 v30.10 (Pristine+Peri+ACKDrain) & Stage2 qcuart8480 v30.3 (CRLF) ===")
    bt_src = ROOT / "out" / "bt_v20_work" / "qcbluetooth8480"
    bt_dst = STAGING / "Stage3_WlanBtPcie" / "qcbluetooth8480_WHQL"
    assert (bt_src / "qcbluetooth8480.sys").is_file()
    if bt_dst.exists():
        shutil.rmtree(bt_dst)
    shutil.copytree(bt_src, bt_dst)
    bt_inf = bt_dst / "qcbluetooth8480.inf"
    btxt, benc, bbom = read_inf_text(bt_inf)
    assert "00030.00010" in btxt, "Expected qcbluetooth8480 v30.10 from build_bt_v20.py!"
    assert "BaudRate,0x10001,3200000" in btxt, "Expected BaudRate=3200000 in qcbluetooth8480.inf!"
    cat_bt = rebuild_dir_cat(bt_dst, bt_inf)
    print(f"  [SYNC] Stage3 qcbluetooth8480 v30.10 (3.2M + DebugFlags=0): {sum(1 for x in bt_dst.iterdir() if x.is_file())} files, cat={cat_bt.name}")

    uart_src = ROOT / "out" / "bt_v19_work" / "qcuart8480"
    uart_dst = STAGING / "Stage2_CoreBusGpioUsbCThermal" / "qcuart8480"
    assert (uart_src / "qcuart8480.sys").is_file()
    if uart_dst.exists():
        shutil.rmtree(uart_dst)
    shutil.copytree(uart_src, uart_dst)
    uinf = uart_dst / "qcuart8480.inf"
    txt, enc, bom = read_inf_text(uinf)
    write_inf_text(uinf, txt, enc, bom)
    cat_u = rebuild_dir_cat(uart_dst, uinf)
    print(f"  [SYNC] Stage2 qcuart8480 v30.3 (CRLF): {sum(1 for x in uart_dst.iterdir() if x.is_file())} files, cat={cat_u.name}")


def step1_sync_custom_drivers() -> None:
    print("\n=== [1/8] Syncing All 10 Custom NP05J Drivers into out/np05j_driver_staging/ ===")
    allow_ext = {".inf", ".cat", ".sys", ".dll", ".cnt", ".bin"}
    mapping = [
        ("Np05jStubPep",     "Stage1_Np05jStubPep/Np05jStubPep"),
        ("SynapticsTcmSpi",  "Stage2_CoreBusGpioUsbCThermal/SynapticsTcmSpi"),
        ("Np05jThermalPerf", "Stage2_CoreBusGpioUsbCThermal/Np05jThermalPerf"),
        ("Np05jRgbLed",      "Stage2_CoreBusGpioUsbCThermal/Np05jRgbLed"),
        ("Np05jHaptics",     "Stage2_CoreBusGpioUsbCThermal/Np05jHaptics"),
        ("Np05jButtonsHall", "Stage2_CoreBusGpioUsbCThermal/Np05jButtonsHall"),
        ("Np05jAudioAmp",    "Stage4_SubsysPilAudioPower/Np05jAudioAmp"),
        ("Np05jChargeBypass","Stage4_SubsysPilAudioPower/Np05jChargeBypass"),
        ("Np05jDisplayCtrl", "Stage5_GpuAdreno830Full/Np05jDisplayCtrl"),
        ("Np05jIddDisplay",  "Stage5_GpuAdreno830Full/Np05jIddDisplay"),
    ]
    for src_name, dst_rel in mapping:
        src_dir = WIN_DRV / src_name
        dst_dir = STAGING / dst_rel
        assert src_dir.is_dir(), f"Missing {src_dir}"
        if dst_dir.exists():
            shutil.rmtree(dst_dir)
        dst_dir.mkdir(parents=True, exist_ok=True)
        copied = 0
        for f in sorted(src_dir.iterdir()):
            if f.is_file() and f.suffix.lower() in allow_ext:
                shutil.copy2(f, dst_dir / f.name)
                copied += 1
        cat_p = rebuild_dir_cat(dst_dir)
        shutil.copy2(cat_p, src_dir / cat_p.name)
        print(f"  [SYNC] {dst_rel:48s} ({copied} runtime files, sorted cat v2+PE verified)")


def step2_patch_qcsubsys() -> None:
    print("\n=== [2/8] Patching Stage4 qcsubsys8480 -> v685.13804.70.12 (0xC2738 NULL-Guard + BTI c + Strip Trace Hook + ETW Off) ===")
    pkg = STAGING / "Stage4_SubsysPilAudioPower" / "qcsubsys8480"
    src_v70_10 = ROOT / "out" / "sensors_npu_v1_work" / "qcsubsys8480" / "qcsubsys8480.sys"
    assert src_v70_10.is_file(), f"Missing superset base {src_v70_10}"
    sys_p = pkg / "qcsubsys8480.sys"

    def mutate(pe: pefile.PE, buf: bytearray) -> list[tuple[int, int]]:
        ranges: list[tuple[int, int]] = []
        # 1. CheckAllPilImagesReady @ 0x0C2738..0x0C2758: add `cbz x0, #0x0C2754` NULL guard before `ldr w8, [x0, #4]`!
        #    When x0 == NULL, jumps straight to `ret` @ 0x0C2754 returning x0 = 0 (FALSE) safely.
        off_cdsp = pe.get_offset_from_rva(0x0C2738)
        cur_cdsp = struct.unpack_from("<7I", buf, off_cdsp)
        assert cur_cdsp[0] == 0xB9400408 and cur_cdsp[1] == 0x121E7908, (
            f"Unexpected CheckAllPilImagesReady @ 0x0C2738: {[hex(x) for x in cur_cdsp]}"
        )
        new_cdsp = [
            enc_cbz(0x0C2738, 0x0C2754, 0, True),  # 0x0C2738: cbz  x0, #0x0C2754 (return 0 if NULL)
            0xB9400408,                             # 0x0C273C: ldr  w8, [x0, #4]
            0x121E7908,                             # 0x0C2740: and  w8, w8, #0xfffffffd (L"AD" or L"CD")
            0x52800829,                             # 0x0C2744: mov  w9, #0x41
            0x72A00889,                             # 0x0C2748: movk w9, #0x44, lsl #16
            0x6B09011F,                             # 0x0C274C: cmp  w8, w9
            0x1A9F17E0,                             # 0x0C2750: cset w0, eq
            0xD65F03C0,                             # 0x0C2754: ret
        ]
        struct.pack_into("<8I", buf, off_cdsp, *new_cdsp)
        ranges.append((0x0C2738, 0x0C2758))

        # 2. GuardCF BTI c landing pads on 0x107450 & 0x0FD760
        for rva in (0x107450, 0x0FD760):
            off = pe.get_offset_from_rva(rva)
            cur = struct.unpack_from("<3I", buf, off)
            assert cur in ((0x52800000, 0xD65F03C0, 0xA90153F3), (0xD503245F, 0x52800000, 0xD65F03C0)), (
                f"Unexpected words at {rva:#x}: {[hex(x) for x in cur]}"
            )
            struct.pack_into("<3I", buf, off, 0xD503245F, 0x52800000, 0xD65F03C0)
            ranges.append((rva, rva + 12))

        # 3. Verify 0x0D8DF0 is ret (not in GFID table)
        assert struct.unpack_from("<I", buf, pe.get_offset_from_rva(0x0D8DF0))[0] == 0xD65F03C0

        # 4. Strip per-event registry trace hook at 0x0F37F8 -> restore original `blr x15` (0xD63F01E0)
        off_tr = pe.get_offset_from_rva(0x0F37F8)
        cur_tr = struct.unpack_from("<I", buf, off_tr)[0]
        assert cur_tr in (0x97FF08C2, 0xD63F01E0), f"Unexpected insn at 0x0F37F8: {cur_tr:#x}"
        struct.pack_into("<I", buf, off_tr, 0xD63F01E0)
        ranges.append((0x0F37F8, 0x0F37FC))
        return ranges

    strip_and_patch_pe(src_v70_10, sys_p, "NP05J SM8750 EL1 qcsubsys8480.sys v70.12 (NULL-Safe CheckAllPilImagesReady)", mutate)
    raw_s = sys_p.read_bytes()
    pe_s = pefile.PE(data=raw_s, fast_load=True)
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    ins_s = list(md.disasm(raw_s[pe_s.get_offset_from_rva(0x0C2738) : pe_s.get_offset_from_rva(0x0C2738) + 32], 0x0C2738))
    assert len(ins_s) == 8 and ins_s[0].mnemonic == "cbz" and "#0xc2754" in ins_s[0].op_str and ins_s[-1].mnemonic == "ret"
    pe_s.close()

    inf_p = pkg / "qcsubsys8480.inf"
    txt, enc, bom = read_inf_text(inf_p)
    # Disable Qualcomm-Combined-Subsystem-Driver/Operational ETW channel (Enabled = 1 -> 0)
    txt = re.sub(r"(?im)^(\s*Enabled\s*=\s*)1\b", r"\g<1>0", txt)
    txt, _ = set_driverver(txt, "12/12/2026,00685.13804.00070.00012")
    write_inf_text(inf_p, txt, enc, bom)
    cat_p = rebuild_dir_cat(pkg, inf_p)
    print(f"  [PASS] qcsubsys8480 v685.13804.70.12 (0xC2738 cbz x0 + ETW Enabled=0) + {cat_p.name}")


def step3_sync_sensors_cdsp_ext() -> None:
    print("\n=== [3/8] Syncing & Hardening CDSPExt (cdspr.jsn PDSR), SensorsConfigCrd (prune 8480_*.json), & qcSensors8480 ===")
    swork = ROOT / "out" / "sensors_npu_v1_work"
    pairs = [
        ("qcsubsys_ext_cdsp8480", "Stage4_SubsysPilAudioPower/qcsubsys_ext_cdsp8480"),
        ("qcSensorsConfigCrd8480", "Stage4_SubsysPilAudioPower/qcSensorsConfigCrd8480_nosensor_WHQL"),
    ]
    for src_sub, dst_rel in pairs:
        src = swork / src_sub
        dst = STAGING / dst_rel
        assert src.is_dir(), f"Missing {src}"
        if dst.exists():
            shutil.rmtree(dst)
        shutil.copytree(src, dst)
        for stale in dst.rglob("*.orig"):
            stale.unlink()

    # 3a. Wire cdspr.jsn -> ACPI\QCOM0FFA (PDSR_Device_JSN_EXT) in qcsubsys_ext_cdsp8480
    cdsp_dst = STAGING / "Stage4_SubsysPilAudioPower" / "qcsubsys_ext_cdsp8480"
    cdspr_src = ROOT / "extracted" / "firmware" / "modem" / "image" / "cdspr.jsn"
    assert cdspr_src.is_file(), f"Missing {cdspr_src}"
    shutil.copy2(cdspr_src, cdsp_dst / "cdspr.jsn")
    cdsp_inf = cdsp_dst / "qcsubsys_ext_cdsp8480.inf"
    ctxt, cenc, cbom = read_inf_text(cdsp_inf)
    if "PDSR_Device_JSN_EXT" not in ctxt:
        ctxt = ctxt.replace(
            "Files_CDSP = 13",
            "Files_CDSP = 13\nJSON_Files = 13",
            1,
        )
        ctxt = ctxt.replace(
            "RCDS.bin=1",
            "RCDS.bin=1\ncdspr.jsn=1",
            1,
        )
        pdsr_models = (
            "%PDSR.DeviceDesc%=PDSR_Device_JSN_EXT, ACPI\\VEN_QCOM&DEV_0FFA&SUBSYS_NUBI8750\n"
            "%PDSR.DeviceDesc%=PDSR_Device_JSN_EXT, ACPI\\VEN_QCOM&DEV_0FFA&SUBSYS_CRD08480\n"
            "%PDSR.DeviceDesc%=PDSR_Device_JSN_EXT, ACPI\\VEN_QCOM&DEV_0FFA&SUBSYS_CDPS8480\n"
            "%PDSR.DeviceDesc%=PDSR_Device_JSN_EXT, ACPI\\VEN_QCOM&DEV_0FFA&SUBSYS_QCB08480\n"
        )
        ctxt = ctxt.replace(
            "[SUBSYS_Device_CDSP_ext.NT]",
            pdsr_models + "\n[SUBSYS_Device_CDSP_ext.NT]",
            1,
        )
        pdsr_sec = (
            "\n[PDSR_Device_JSN_EXT.NT]\n"
            "AddReg=JSON_PathMapping\n"
            "CopyFiles=JSON_Files\n\n"
            "[PDSR_Device_JSN_EXT.NT.HW]\n\n"
            "[JSON_Files]\n"
            "cdspr.jsn\n\n"
            "[JSON_PathMapping]\n"
            'HKR,json\\cdspr,"path",%REG_SZ%,%13%\\cdspr.jsn\n\n'
        )
        ctxt = ctxt.replace("[Strings]", pdsr_sec + "[Strings]", 1)
        ctxt = ctxt.replace(
            'CDSP.DeviceDesc = "Qualcomm Compute DSP Subsystem Device"',
            'CDSP.DeviceDesc = "Qualcomm Compute DSP Subsystem Device"\nPDSR.DeviceDesc = "Qualcomm(R) Protection Domain Service Registry Device"',
            1,
        )
    ctxt, _ = set_driverver(ctxt, "12/12/2026,00685.13804.00070.00002")
    write_inf_text(cdsp_inf, ctxt, cenc, cbom)
    cat_cdsp = rebuild_dir_cat(cdsp_dst, cdsp_inf)
    print(f"  [PASS] qcsubsys_ext_cdsp8480 v70.2 (+cdspr.jsn PDSR QCOM0FFA) + {cat_cdsp.name}")

    # 3b. Prune dead 8480_*.json laptop sensor configs from qcSensorsConfigCrd8480
    sens_cfg_dst = STAGING / "Stage4_SubsysPilAudioPower" / "qcSensorsConfigCrd8480_nosensor_WHQL"
    pruned_js = []
    for jf in sorted(sens_cfg_dst.glob("8480_*.json")):
        pruned_js.append(jf.name.lower())
        jf.unlink()
    sc_inf = sens_cfg_dst / "qcSensorsConfigCrd8480.inf"
    stxt, senc, sbom = read_inf_text(sc_inf)
    if pruned_js:
        stxt = "\n".join(
            ln for ln in stxt.replace("\r\n", "\n").split("\n")
            if not any(pj in ln.lower() for pj in pruned_js)
        )
    stxt, _ = set_driverver(stxt, "12/12/2026,5132.1216.0.5")
    write_inf_text(sc_inf, stxt, senc, sbom)
    cat_sc = rebuild_dir_cat(sens_cfg_dst, sc_inf)
    print(f"  [PASS] qcSensorsConfigCrd8480 v5132.1216.0.5 (pruned {len(pruned_js)} dead 8480_*.json) + {cat_sc.name}")

    # 3c. Prune phantom laptop sensors & silence WMI Autologger provider in qcSensors8480.inf
    sens_pkg = STAGING / "Stage4_SubsysPilAudioPower" / "qcSensors8480_WHQL"
    sens_inf = sens_pkg / "qcSensors8480.inf"
    s2txt, s2enc, s2bom = read_inf_text(sens_inf)
    s2txt, n_reg = re.subn(
        r'(?im)^HKR,,"REGISTERED_SENSORS",%REG_MULTI_SZ%,.*$',
        'HKR,,"REGISTERED_SENSORS",%REG_MULTI_SZ%,"rotv","gyro_cal","mag_cal","gravity","accel","gyro","mag","ambient_light","proximity","game_rv","color"',
        s2txt,
        count=1,
    )
    assert n_reg == 1, "Failed updating REGISTERED_SENSORS in qcSensors8480.inf!"
    s2txt, n_not = re.subn(
        r'(?im)^HKR,,"NOTIFIER_SENSORS",%REG_MULTI_SZ%,.*$',
        'HKR,,"NOTIFIER_SENSORS",%REG_MULTI_SZ%,"device_orient"',
        s2txt,
        count=1,
    )
    assert n_not == 1, "Failed updating NOTIFIER_SENSORS in qcSensors8480.inf!"
    s2txt = re.sub(
        r"(?im)^(HKLM,SYSTEM\\CurrentControlSet\\Control\\WMI\\Autologger\\qcSensors\\\{[^}]+\},Enabled,%REG_DWORD%,).*$",
        r"\g<1>0",
        s2txt,
    )
    s2txt = re.sub(
        r"(?im)^(HKLM,SYSTEM\\CurrentControlSet\\Control\\WMI\\Autologger\\qcSensors\\\{[^}]+\},EnableLevel,%REG_DWORD%,).*$",
        r"\g<1>0",
        s2txt,
    )
    s2txt = re.sub(
        r"(?im)^(HKLM,SYSTEM\\CurrentControlSet\\Control\\WMI\\Autologger\\qcSensors\\\{[^}]+\},EnableFlags,%REG_DWORD%,).*$",
        r"\g<1>0x0",
        s2txt,
    )
    s2txt, _ = set_driverver(s2txt, "12/12/2026,00685.13804.00010.00002")
    write_inf_text(sens_inf, s2txt, s2enc, s2bom)
    cat_sens = rebuild_dir_cat(sens_pkg, sens_inf)
    print(f"  [PASS] qcSensors8480 v685.13804.10.2 (pruned phantom laptop sensors + Autologger=0) + {cat_sens.name}")


def step4_patch_qcadsprpc() -> None:
    print("\n=== [4/8] Patching Stage4 qcadsprpc8480 -> v685.13804.10.4 (0x28C50 lsl #32 + 0x3ABC anti-0x14E + Exact CDSPAridBase Order) ===")
    pkg = STAGING / "Stage4_SubsysPilAudioPower" / "qcadsprpc8480_WHQL"
    src_sys = ROOT / "extracted" / "hp_sc8480" / "unpacked" / "sp171771" / "src" / "Driver" / "qcadsprpc8480_WHQL" / "qcadsprpc8480.sys"
    sys_p = pkg / "qcadsprpc8480.sys"
    inf_p = pkg / "qcadsprpc8480.inf"
    assert src_sys.is_file(), f"Missing pristine qcadsprpc8480.sys: {src_sys}"

    def mutate(pe: pefile.PE, buf: bytearray) -> list[tuple[int, int]]:
        # 1. FastRPCDriverDeInit @ 0x003ABC..0x003AD0: replace unconditional KeBugCheckEx(0x14E, 'rpcd')
        #    with clean spinlock release (bl 0xc638) + epilogue jump (b 0x3a48).
        off_deinit = pe.get_offset_from_rva(0x003ABC)
        cur_deinit = struct.unpack_from("<5I", buf, off_deinit)
        exp_deinit = (0x90000288, 0xF9422D08, 0xD2800004, 0xD2800003, 0xD2800002)
        assert cur_deinit == exp_deinit, f"Unexpected pristine insns at 0x003ABC: {[hex(x) for x in cur_deinit]}"
        struct.pack_into("<5I", buf, off_deinit, 0x52800002, 0x910043E1, 0xAA1703E0, 0x940022DC, 0x17FFFFDF)

        # 2. FastRPCVcmGetAddr @ 0x028C50: SM8750 apps_smmu SID_POS lsl #56 -> lsl #32
        #    Fixes AEE_EQURTMEMMAPCREATE (0x8000054D) in ADSP sensorspd & CDSP FastRPC!
        off_sid = pe.get_offset_from_rva(0x028C50)
        cur_sid = struct.unpack_from("<I", buf, off_sid)[0]
        assert cur_sid == 0xAA08E129, f"Unexpected pristine insn at 0x028C50: {cur_sid:#x}"
        struct.pack_into("<I", buf, off_sid, 0xAA088129)  # orr x9, x9, x8, lsl #32

        return [(0x003ABC, 0x003AD0), (0x028C50, 0x028C54)]

    strip_and_patch_pe(src_sys, sys_p, "NP05J SM8750 EL1 qcadsprpc8480.sys v10.4 (SID_POS=32 + anti-0x14E DeInit)", mutate)

    # Capstone verify both patched sites on final signed PE
    raw_final = sys_p.read_bytes()
    pe_chk = pefile.PE(data=raw_final, fast_load=True)
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    off_d = pe_chk.get_offset_from_rva(0x003ABC)
    ins_d = list(md.disasm(raw_final[off_d : off_d + 20], 0x140003ABC))
    assert [i.mnemonic for i in ins_d] == ["mov", "add", "mov", "bl", "b"], f"DeInit disasm mismatch: {ins_d}"
    off_s = pe_chk.get_offset_from_rva(0x028C50)
    ins_s = list(md.disasm(raw_final[off_s : off_s + 4], 0x140028C50))
    assert len(ins_s) == 1 and ins_s[0].mnemonic == "orr" and "#32" in ins_s[0].op_str, f"SID disasm mismatch: {ins_s}"
    pe_chk.close()
    print(f"  [CAPSTONE OK] 0x028C50: {ins_s[0].mnemonic} {ins_s[0].op_str} | 0x003ABC: {[i.mnemonic for i in ins_d]}")

    txt, enc, bom = read_inf_text(inf_p)

    m = re.search(r"(?ims)^(\[ARPCREG_8480\]\r?\n)(.*?)(?=\r?\n\[|\Z)", txt)
    assert m, "Missing [ARPCREG_8480] in qcadsprpc8480.inf!"
    sec_body = m.group(2)

    # Exact 1:1 ordering matching FastRPCCDSPSidInfo (0x0C01..0x0C08, 0x0C0C, 0x0C0D, 0x0C0E) & IORT.aslc:
    #   0x0C01->0x00, 0x0C02->0x80, 0x0C03->0xA0, 0x0C04->0xC0, 0x0C05->0xE0,
    #   0x0C06->0x100, 0x0C07->0x120, 0x0C08->0x140, 0x0C0C->0x20, 0x0C0D->0x40, 0x0C0E->0x60
    replacements = [
        ("FastRPCADSPCbIndex", 'HKR,ARPC\\SMMU,"FastRPCADSPCbIndex",%REG_BINARY%,0x06,0x20,0x21,0x22,0x23,0x24,0x25'),
        (
            "FastRPCCDSPAridBase",
            'HKR,ARPC\\SMMU,"FastRPCCDSPAridBase",%REG_BINARY%,0x0B,0x18,0x03,0x00,0x00,0x18,0x03,0x00,0x80,0x18,0x03,0x00,0xA0,0x18,0x03,0x00,0xC0,0x18,0x03,0x00,0xE0,0x18,0x03,0x01,0x00,0x18,0x03,0x01,0x20,0x18,0x03,0x01,0x40,0x18,0x03,0x00,0x20,0x18,0x03,0x00,0x40,0x18,0x03,0x00,0x60',
        ),
        ("FastRPCCDSPCbIndex", 'HKR,ARPC\\SMMU,"FastRPCCDSPCbIndex",%REG_BINARY%,0x0B,0x14,0x15,0x16,0x17,0x18,0x19,0x1A,0x1B,0x1C,0x1D,0x1E'),
        ("FastRPCCDSPSidInfo", 'HKR,ARPC\\SMMU,"FastRPCCDSPSidInfo",%REG_BINARY%,0x0B,0x0C,0x01,0x0C,0x02,0x0C,0x03,0x0C,0x04,0x0C,0x05,0x0C,0x06,0x0C,0x07,0x0C,0x08,0x0C,0x0C,0x0C,0x0D,0x0C,0x0E'),
        ("FastRPCEnabledDSPInfo", 'HKR,ARPC\\INFO,"FastRPCEnabledDSPInfo",%REG_BINARY%,0x01'),
    ]
    for key, new_line in replacements:
        sec_body, n = re.subn(
            rf'(?im)^HKR\s*,[^\r\n]*"{key}"[^\r\n]*$',
            lambda _m, nl=new_line: nl,
            sec_body,
            count=1,
        )
        assert n == 1, f"Failed replacing {key} in [ARPCREG_8480]"

    txt = txt[: m.start(2)] + sec_body + txt[m.end(2) :]
    txt, _ = set_driverver(txt, "12/12/2026,00685.13804.00010.00004")
    write_inf_text(inf_p, txt, enc, bom)
    cat_p = rebuild_dir_cat(pkg, inf_p)
    print(f"  [PASS] qcadsprpc8480 v685.13804.10.4 (SID_POS=32 + anti-0x14E + Exact AridBase Order) + {cat_p.name}")


def step5_patch_qcnspmcdm() -> None:
    print(
        "\n=== [5/8] Patching Stage4 qcnspmcdm8480 -> v30.0.220.11021 "
        "(FastRPCHandleRXV Clamp + 64x512B RX Intents + All-Path Recycle + Spurious-Wakeup Retry + 3s Timeout + KmGetDspAttributes V79 Fix + VFI Sync) ==="
    )
    pkg = STAGING / "Stage4_SubsysPilAudioPower" / "qcnspmcdm8480"
    src_sys = ROOT / "extracted" / "hp_sc8480" / "unpacked" / "sp171771" / "src" / "Driver" / "qcnspmcdm8480" / "qcnspmcdm8480.sys"
    sys_p = pkg / "qcnspmcdm8480.sys"
    assert src_sys.is_file(), f"Missing pristine qcnspmcdm8480.sys: {src_sys}"

    def mutate(pe: pefile.PE, buf: bytearray) -> list[tuple[int, int]]:
        # 1. SM8750 apps_smmu SID_POS: lsl #56 -> lsl #32
        off = pe.get_offset_from_rva(0x4159C)
        cur = struct.unpack_from("<I", buf, off)[0]
        assert cur == 0xAA08E009, f"Unexpected pristine insn at 0x4159C: {cur:#x}"
        struct.pack_into("<I", buf, off, 0xAA088009)  # orr x9, x0, x8, lsl #32

        # 2. GetNumVirtualAddressBitsFromIORT (0x10ECF8): if \_SB.NSPM absent in ACPI IORT,
        # fall back to 0x20 (32-bit SM8750 CDSP compute-cb IOVA; min with INF 0x20 -> 32-bit) and return 0.
        iort_off = pe.get_offset_from_rva(0x10EEE0)
        cur_iort = struct.unpack_from("<4I", buf, iort_off)
        assert cur_iort == (0x7100029F, 0x1A9FB294, 0xD503229F, 0xD0FFFAE8), (
            f"Unexpected pristine insns at 0x10EEE0: {[hex(x) for x in cur_iort]}"
        )
        struct.pack_into("<4I", buf, iort_off, 0x52800408, 0x39000308, 0x52800014, 0x1400002A)

        # 3. SM8750 CDSP cdsp_dtbs.elf only exposes edge-01 ("SMEM", 478/479/480, "fastrpcglink-apps-dsp"),
        # NOT SC8480XP edge-02 ("SMEM_INTENTLESS_LOWLATENCY", 500/501, "fastrpcintentless-apps-cdsp").
        # Switch transport/channel strings in-place and bump GLINK wait timeout 100ms -> 500ms.
        off_xprt = pe.get_offset_from_rva(0x637B8)
        assert buf[off_xprt : off_xprt + 27] == b"SMEM_INTENTLESS_LOWLATENCY\x00"
        buf[off_xprt : off_xprt + 27] = b"SMEM\x00" + b"\x00" * 22

        off_chan = pe.get_offset_from_rva(0x63820)
        assert buf[off_chan : off_chan + 28] == b"fastrpcintentless-apps-cdsp\x00"
        buf[off_chan : off_chan + 28] = b"fastrpcglink-apps-dsp\x00" + b"\x00" * 6

        off_tmo = pe.get_offset_from_rva(0x1ABF0)
        assert struct.unpack_from("<q", buf, off_tmo)[0] == -1000000
        struct.pack_into("<q", buf, off_tmo, -5000000)  # 500 ms

        # 4. Standard "SMEM" GLINK RX intent pre-queue (64 x 512B on GLINK_CONNECTED) +
        # ALL-PATH glink_rx_done(handle, iovec, reuse=TRUE) at notify_rxv shared epilogue 0x19F80
        # (prevents RX intent leaks on malformed/oversized/error packets!), placed in .text slack 0x66344..0x663FC.
        off_slack = pe.get_offset_from_rva(0x66344)
        assert all(b == 0 for b in buf[off_slack : off_slack + 188]), "Non-zero .text slack at 0x66344!"

        # Hook 4a @ 0x1AA80 (GLINK_CONNECTED success in FastRPCGlinkOpenTransport_Locked)
        off_open_ok = pe.get_offset_from_rva(0x1AA80)
        assert struct.unpack_from("<I", buf, off_open_ok)[0] == 0x2A1403F3  # mov w19, w20
        struct.pack_into("<I", buf, off_open_ok, enc_bl(0x1AA80, 0x66344))

        # Hook 4b @ 0x19D14 (notify_rxv entry: save x0=glink_handle into [sp,#0x18] AND x3=iovec into [x29,#0x38])
        off_rxv_ent = pe.get_offset_from_rva(0x19D14)
        assert struct.unpack_from("<I", buf, off_rxv_ent)[0] == 0xAA0303F3  # mov x19, x3
        struct.pack_into("<I", buf, off_rxv_ent, enc_bl(0x19D14, 0x663A0))

        # Hook 4c @ 0x19F80 (notify_rxv shared epilogue reached by happy path AND all 8 error paths!)
        off_rxv_epi = pe.get_offset_from_rva(0x19F80)
        assert struct.unpack_from("<I", buf, off_rxv_epi)[0] == 0x910183FF  # add sp, sp, #0x60
        struct.pack_into("<I", buf, off_rxv_epi, enc_bl(0x19F80, 0x663B0))

        # Cave 4a @ 0x66344..0x663A0: np05j_queue_rx_intents (23 insns = 92 B; 64 x 512 B)
        cave_q = [
            0xA9BE7BFD,                        # 0x66344: stp x29, x30, [sp, #-0x20]!
            0xA90157F4,                        # 0x66348: stp x20, x21, [sp, #0x10]
            0xF9407EE8,                        # 0x6634C: ldr x8, [x23, #0xf8]
            0x9B362388,                        # 0x66350: smaddl x8, w28, w22, x8
            0xF9408113,                        # 0x66354: ldr x19, [x8, #0x100] (glink_handle)
            enc_cbz(0x66358, 0x66390, 19),     # 0x66358: cbz x19, done
            0xF94042F4,                        # 0x6635C: ldr x20, [x23, #0x80] (glink_queue_rx_intent)
            enc_cbz(0x66360, 0x66390, 20),     # 0x66360: cbz x20, done
            0x52800815,                        # 0x66364: mov w21, #0x40 (64 intents — prevents concurrent QNN burst starvation)
            0xAA1303E0,                        # 0x66368: mov x0, x19 (handle)
            0xD2800001,                        # 0x6636C: mov x1, #0 (pkt_priv = NULL)
            0xD2804002,                        # 0x66370: mov x2, #0x200 (512 B — prevents control/sysmon stalls)
            0xAA1403EF,                        # 0x66374: mov x15, x20
            enc_adrp(0x66378, 0x67000, 16),    # 0x66378: adrp x16, #0x140067000
            0xF942BA10,                        # 0x6637C: ldr x16, [x16, #0x570] (__guard_check_icall_fptr)
            0xD63F0200,                        # 0x66380: blr x16
            0xD63F01E0,                        # 0x66384: blr x15
            0x710006B5,                        # 0x66388: subs w21, w21, #1
            enc_bcond(0x6638C, 0x66368, 1),    # 0x6638C: b.ne loop
            0xA94157F4,                        # 0x66390: ldp x20, x21, [sp, #0x10]
            0xA8C27BFD,                        # 0x66394: ldp x29, x30, [sp], #0x20
            0x2A1403F3,                        # 0x66398: mov w19, w20 (orig @ 0x1AA80)
            0xD65F03C0,                        # 0x6639C: ret
        ]
        # Cave 4b @ 0x663A0..0x663B0: np05j_rxv_save_handle_and_iovec (4 insns = 16 B)
        cave_sv = [
            0xF9000FE0,                        # 0x663A0: str x0, [sp, #0x18]   (glink_handle)
            0xF9001FA3,                        # 0x663A4: str x3, [x29, #0x38]  (iovec — immune to error-path x19 clobber!)
            0xAA0303F3,                        # 0x663A8: mov x19, x3           (orig @ 0x19D14)
            0xD65F03C0,                        # 0x663AC: ret
        ]
        # Cave 4c @ 0x663B0..0x663F4: np05j_rxv_epilogue_rx_done (17 insns = 68 B)
        cave_rd = [
            0xA9BF7BFD,                        # 0x663B0: stp x29, x30, [sp, #-0x10]!
            0xF94017E0,                        # 0x663B4: ldr x0, [sp, #0x28]   (caller [sp+#0x18] = glink_handle)
            enc_cbz(0x663B8, 0x663E8, 0),      # 0x663B8: cbz x0, done
            0xF9401FA1,                        # 0x663BC: ldr x1, [x29, #0x38]  (caller [x29+#0x38] = iovec)
            enc_cbz(0x663C0, 0x663E8, 1),      # 0x663C0: cbz x1, done (NULL iovec guard)
            enc_adrp(0x663C4, 0x103000, 8),    # 0x663C4: adrp x8, #0x140103000
            0x91194108,                        # 0x663C8: add x8, x8, #0x650  (g_FastRPC)
            0xF940450F,                        # 0x663CC: ldr x15, [x8, #0x88] (glink_rx_done)
            enc_cbz(0x663D0, 0x663E8, 15),     # 0x663D0: cbz x15, done
            0x52800022,                        # 0x663D4: mov w2, #1            (reuse = TRUE)
            enc_adrp(0x663D8, 0x67000, 16),    # 0x663D8: adrp x16, #0x140067000
            0xF942BA10,                        # 0x663DC: ldr x16, [x16, #0x570]
            0xD63F0200,                        # 0x663E0: blr x16
            0xD63F01E0,                        # 0x663E4: blr x15 (glink_rx_done)
            0xA8C17BFD,                        # 0x663E8: ldp x29, x30, [sp], #0x10
            0x910183FF,                        # 0x663EC: add sp, sp, #0x60     (orig @ 0x19F80)
            0xD65F03C0,                        # 0x663F0: ret
        ]
        # Cave 4d @ 0x663F4..0x663FC: FastRPCWaitForCompletion timeout exit (2 insns = 8 B)
        cave_to = [
            0x2A0003F3,                        # 0x663F4: mov w19, w0           (0xC00000BB)
            enc_b(0x663F8, 0x0B518),           # 0x663F8: b   0x0B518           (error exit)
        ]
        all_text_cave = cave_q + cave_sv + cave_rd + cave_to
        assert len(all_text_cave) == 46 and len(all_text_cave) * 4 <= 188
        for i, w in enumerate(all_text_cave):
            struct.pack_into("<I", buf, off_slack + 4 * i, w)

        # 5. DxKmDdiCreateDevice boot resilience (when CDSP isn't booted yet or KmGetDspAttributes fails):
        # Keep SystemDevice alive and return STATUS_SUCCESS instead of failing dxgkrnl AddAdapter (Code 43).
        off_p1_chk = pe.get_offset_from_rva(0x10B198)
        assert struct.unpack_from("<2I", buf, off_p1_chk) == (0x36F80435, 0x14000002)
        struct.pack_into("<2I", buf, off_p1_chk, 0x52800015, enc_b(0x10B19C, 0x10B21C))

        off_p1_attr = pe.get_offset_from_rva(0x10B158)
        assert struct.unpack_from("<I", buf, off_p1_attr)[0] == enc_b(0x10B158, 0x10B1A4)
        struct.pack_into("<I", buf, off_p1_attr, enc_b(0x10B158, 0x124740))

        # 5b. KmGetDspAttributes (0x10ACC0..0x10B158) V79 unsigned PD attribute query fixes:
        #   - 0x10ACD0..0x10ACD8: check CDSP GLINK_CONNECTED ([g_FastRpc+0x70fb4]==3) instead of RPE state (0x70fa0==6)
        #   - 0x10AE44..0x10AE4C: do not abort KmGetDspAttributes when RPE query (0x140045580) returns 0xC0000225
        #   - 0x10B110..0x10B118: check AdapterCtx+0x360 (UNSIGNED_PD_SUPPORT) != 0 instead of w21 (clobbered by Close)
        off_kd_glink = pe.get_offset_from_rva(0x10ACD0)
        cur_kd_glink = struct.unpack_from("<2I", buf, off_kd_glink)
        assert cur_kd_glink == (0xB94FA108, 0x7100191F), f"Unexpected 0x10ACD0: {[hex(x) for x in cur_kd_glink]}"
        struct.pack_into("<2I", buf, off_kd_glink, 0xB94FB508, 0x71000D1F)

        off_kd_rpe = pe.get_offset_from_rva(0x10AE44)
        cur_kd_rpe = struct.unpack_from("<2I", buf, off_kd_rpe)
        assert cur_kd_rpe == (0x1A9500F5, 0x54001680), f"Unexpected 0x10AE44: {[hex(x) for x in cur_kd_rpe]}"
        struct.pack_into("<2I", buf, off_kd_rpe, 0xD503201F, 0xD503201F)

        off_kd_attr = pe.get_offset_from_rva(0x10B110)
        cur_kd_attr = struct.unpack_from("<2I", buf, off_kd_attr)
        assert cur_kd_attr == (0x2A1503E7, 0x36F80435), f"Unexpected 0x10B110: {[hex(x) for x in cur_kd_attr]}"
        struct.pack_into("<2I", buf, off_kd_attr, 0xB9436388, 0x35000428)

        # 6. Fix Qualcomm's 0xCE DRIVER_UNLOADED_WITHOUT_CANCELLING_PENDING_OPERATIONS BSOD:
        # Stock DxgkDdiUnload (0x10E0E0) is bare `ret` and never calls EtwUnregister on WPP_MAIN_CB.
        off_unload = pe.get_offset_from_rva(0x10E0E0)
        assert struct.unpack_from("<I", buf, off_unload)[0] == 0xD65F03C0  # ret
        struct.pack_into("<I", buf, off_unload, enc_b(0x10E0E0, 0x124760))

        # 6b. Fix Qualcomm's infinite loop in FastRPCInvoke -> FastRPCWaitForCompletion (0x0B340..0x0B38C):
        # KeWaitForSingleObject waits 3.0s ([0x0B768]=-30000000) and returns STATUS_SUCCESS (0) or STATUS_TIMEOUT (0x102).
        # If w0 == 0 (spurious wakeup while state != 7), retry wait loop @ 0x0B340;
        # if w0 != 0 (STATUS_TIMEOUT 0x102), load 0xC00000BB ([0x0B774]) and exit cleanly via Cave 4d -> 0x0B518!
        off_wait_tmo = pe.get_offset_from_rva(0x0B768)
        assert struct.unpack_from("<q", buf, off_wait_tmo)[0] == -5000000
        off_not_supp = pe.get_offset_from_rva(0x0B774)
        assert struct.unpack_from("<I", buf, off_not_supp)[0] == 0xC00000BB
        struct.pack_into("<q", buf, off_wait_tmo, -30000000)

        off_wait_loop = pe.get_offset_from_rva(0x0B384)
        cur_wl = struct.unpack_from("<3I", buf, off_wait_loop)
        assert cur_wl == (0xB9424EA8, 0x71001D1F, 0x54FFFDA1), (
            f"Unexpected pristine insns at qcnspmcdm 0x0B384: {[hex(x) for x in cur_wl]}"
        )
        # 0x0B384: cbz w0, #0x0B340; 0x0B388: ldr w0, #0x0B774; 0x0B38C: b #0x663F4
        ldr_w0_b774 = 0x18000000 | ((((0x0B774 - 0x0B388) >> 2) & 0x7FFFF) << 5) | 0
        struct.pack_into("<3I", buf, off_wait_loop, enc_cbz(0x0B384, 0x0B340, 0, False), ldr_w0_b774, enc_b(0x0B38C, 0x663F4))

        # 6c. Fix FastRPCHandleRXV (0x19DD8 + 0x19ED0) STATUS_INVALID_BUFFER_SIZE (0xC0000206) drop on SM8750 CDSP:
        # Cave 4a queues 512 B RX intents, and qcglink's glink_iovec_vprovider returns elem->size (512 B),
        # NOT clamped to pkt_size (x23 = 0x18 for SM8750 smq_invoke_rsp_v2, already validated 1 <= x23 <= 0x40 at 0x19D5C).
        # Clamp frag_size = min(frag_size, x23) in both the first-fragment and multi-fragment paths so memcpy copies
        # exactly pkt_size bytes into the 64 B stack buffer and hands the 24 B smq_invoke_rsp_v2 to 0x062D8.
        off_rxv_s1 = pe.get_offset_from_rva(0x19DD8)
        cur_s1 = struct.unpack_from("<3I", buf, off_rxv_s1)
        assert cur_s1 == (0x54000149, 0x18000E74, 0xF0000288), (
            f"Unexpected pristine insns at qcnspmcdm 0x19DD8: {[hex(x) for x in cur_s1]}"
        )
        # 0x19DD8: csel x8, x23, x8, hi; 0x19DDC: str x8, [sp, #0x10]; 0x19DE0: b #0x19E00
        struct.pack_into("<3I", buf, off_rxv_s1, 0x9A8882E8, 0xF9000BE8, enc_b(0x19DE0, 0x19E00))

        off_rxv_s2 = pe.get_offset_from_rva(0x19ED0)
        cur_s2 = struct.unpack_from("<3I", buf, off_rxv_s2)
        assert cur_s2 == (0xF94057F8, 0x180006B4, 0xF0000288), (
            f"Unexpected pristine insns at qcnspmcdm 0x19ED0: {[hex(x) for x in cur_s2]}"
        )
        # 0x19ED0: sub x2, x23, x22; 0x19ED4: str x2, [sp, #0x10]; 0x19ED8: b #0x19E68
        struct.pack_into("<3I", buf, off_rxv_s2, 0xCB1602E2, 0xF9000BE2, enc_b(0x19ED8, 0x19E68))

        off_pslack = pe.get_offset_from_rva(0x124740)
        assert all(b == 0 for b in buf[off_pslack : off_pslack + 192]), "Non-zero PAGE slack at 0x124740!"

        # PAGE Cave P1 @ 0x124740..0x124758 (KmGetDspAttributes error -> free pStaticControlDevice only, return 0)
        cave_p1 = [
            0xF944F780,                        # 0x124740: ldr x0, [x28, #0x9e8]
            enc_cbz(0x124744, 0x124750, 0),    # 0x124744: cbz x0, +12
            enc_bl(0x124748, 0x23B70),         # 0x124748: bl KmDestroyDevice
            0xF904F79F,                        # 0x12474C: str xzr, [x28, #0x9e8]
            0x52800015,                        # 0x124750: mov w21, #0
            enc_b(0x124754, 0x10B21C),         # 0x124754: b DxKmDdiCreateDevice_ret
        ]
        for i, w in enumerate(cave_p1):
            struct.pack_into("<I", buf, off_pslack + 4 * i, w)

        # PAGE Cave P2 @ 0x124760..0x1247E4 (DxgkDdiUnload -> EtwUnregister all WPP_MAIN_CB entries)
        cave_p2 = [
            enc_adrp(0x124760, 0x6C000, 8),    # 0x124760: adrp x8, #0x14006c000
            0x910BA101,                        # 0x124764: add x1, x8, #0x2e8 (&WPP_GLOBAL_Control)
            0xF9400022,                        # 0x124768: ldr x2, [x1]
            0xEB01005F,                        # 0x12476C: cmp x2, x1
            enc_bcond(0x124770, 0x1247E0, 0),  # 0x124770: b.eq ret_early
            enc_adrp(0x124774, 0x103000, 8),   # 0x124774: adrp x8, #0x140103000
            0xB9464508,                        # 0x124778: ldr w8, [x8, #0x644] (WPP mode)
            0x7100111F,                        # 0x12477C: cmp w8, #4 (Win10/11 ETW)
            enc_bcond(0x124780, 0x1247E0, 1),  # 0x124780: b.ne ret_early
            0xA9BE7BFD,                        # 0x124784: stp x29, x30, [sp, #-0x20]!
            0xA90153F3,                        # 0x124788: stp x19, x20, [sp, #0x10]
            0xAA0203F3,                        # 0x12478C: mov x19, x2 (WPP_MAIN_CB head)
            0xAA0103F4,                        # 0x124790: mov x20, x1 (&WPP_GLOBAL_Control)
            enc_cbz(0x124794, 0x1247C8, 19),   # 0x124794: cbz x19, done
            0xF9401E60,                        # 0x124798: ldr x0, [x19, #0x38] (RegHandle)
            enc_cbz(0x12479C, 0x1247C0, 0),    # 0x12479C: cbz x0, next
            enc_adrp(0x1247A0, 0x105000, 8),   # 0x1247A0: adrp x8, #0x140105000
            0xF944050F,                        # 0x1247A4: ldr x15, [x8, #0x808] (EtwUnregister)
            enc_cbz(0x1247A8, 0x1247C0, 15),   # 0x1247A8: cbz x15, next
            enc_adrp(0x1247AC, 0x67000, 16),   # 0x1247AC: adrp x16, #0x140067000
            0xF942BA10,                        # 0x1247B0: ldr x16, [x16, #0x570]
            0xD63F0200,                        # 0x1247B4: blr x16
            0xD63F01E0,                        # 0x1247B8: blr x15 (EtwUnregister)
            0xF9001E7F,                        # 0x1247BC: str xzr, [x19, #0x38]
            0xF9400A73,                        # 0x1247C0: ldr x19, [x19, #0x10] (next)
            enc_cbnz(0x1247C4, 0x124794, 19),  # 0x1247C4: cbnz x19, loop
            enc_adrp(0x1247C8, 0x6C000, 8),    # 0x1247C8: adrp x8, #0x14006c000
            0x910E4108,                        # 0x1247CC: add x8, x8, #0x390
            0xF9000108,                        # 0x1247D0: str x8, [x8]
            0xF9000294,                        # 0x1247D4: str x20, [x20]
            0xA94153F3,                        # 0x1247D8: ldp x19, x20, [sp, #0x10]
            0xA8C27BFD,                        # 0x1247DC: ldp x29, x30, [sp], #0x20
            0xD65F03C0,                        # 0x1247E0: ret
        ]
        off_p2 = pe.get_offset_from_rva(0x124760)
        for i, w in enumerate(cave_p2):
            struct.pack_into("<I", buf, off_p2 + 4 * i, w)

        # Bump .text (0x65344 -> 0x65400) and PAGE (0x1C740 -> 0x1C800) Misc_VirtualSize within existing RawSize
        pe_off = struct.unpack_from("<I", buf, 0x3C)[0]
        opt_sz = struct.unpack_from("<H", buf, pe_off + 20)[0]
        num_sec = struct.unpack_from("<H", buf, pe_off + 6)[0]
        sec_base = pe_off + 24 + opt_sz
        for si in range(num_sec):
            so = sec_base + 40 * si
            sname = buf[so : so + 8].rstrip(b"\x00")
            if sname == b".text":
                vsz, rsz = struct.unpack_from("<I", buf, so + 8)[0], struct.unpack_from("<I", buf, so + 16)[0]
                assert vsz <= 0x65400 <= rsz
                struct.pack_into("<I", buf, so + 8, 0x65400)
            elif sname == b"PAGE":
                vsz, rsz = struct.unpack_from("<I", buf, so + 8)[0], struct.unpack_from("<I", buf, so + 16)[0]
                assert vsz <= 0x1C800 <= rsz
                struct.pack_into("<I", buf, so + 8, 0x1C800)

        # 7. Sync VS_FIXEDFILEINFO & UTF-16LE FileVersion/ProductVersion -> 30.0.220.11021
        vfi_off = buf.find(b"\xbd\x04\xef\xfe")
        assert vfi_off > 0, "Missing VS_FIXEDFILEINFO in qcnspmcdm8480.sys!"
        fms, fls = struct.unpack_from("<II", buf, vfi_off + 8)
        assert fms == 0x001E0000 and fls == 0x00DC2B02, f"Unexpected pristine FileVer: {fms:#x}.{fls:#x}"
        struct.pack_into("<I", buf, vfi_off + 12, 0x00DC2B0D)  # 30.0.220.11021

        old_u16 = "30.0.220.11010".encode("utf-16-le")
        new_u16 = "30.0.220.11021".encode("utf-16-le")
        pos = 0
        hits = 0
        while True:
            idx = buf.find(old_u16, pos)
            if idx < 0:
                break
            buf[idx : idx + len(new_u16)] = new_u16
            pos = idx + len(new_u16)
            hits += 1
        assert hits == 2, f"Expected 2 UTF-16LE version strings, got {hits}"

        return [
            (0x0B384, 0x0B390),
            (0x0B768, 0x0B770),
            (0x19D14, 0x19D18),
            (0x19DD8, 0x19DE4),
            (0x19ED0, 0x19EDC),
            (0x19F80, 0x19F84),
            (0x1AA80, 0x1AA84),
            (0x1ABF0, 0x1ABF8),
            (0x4159C, 0x415A0),
            (0x637B8, 0x637D3),
            (0x63820, 0x6383C),
            (0x66344, 0x663FC),
            (0x10ACD0, 0x10ACD8),
            (0x10AE44, 0x10AE4C),
            (0x10B110, 0x10B118),
            (0x10B158, 0x10B15C),
            (0x10B198, 0x10B1A0),
            (0x10E0E0, 0x10E0E4),
            (0x10EEE0, 0x10EEF0),
            (0x124740, 0x1247E4),
        ]

    strip_and_patch_pe(src_sys, sys_p, "NP05J SM8750 qcnspmcdm8480.sys v30.0.220.11021", mutate)
    raw_final = sys_p.read_bytes()
    pe_chk = pefile.PE(data=raw_final, fast_load=False)
    vfi = pe_chk.VS_FIXEDFILEINFO[0]
    assert vfi.FileVersionMS == 0x001E0000 and vfi.FileVersionLS == 0x00DC2B0D, "VS_FIXEDFILEINFO sync failed!"
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    off_wl = pe_chk.get_offset_from_rva(0x0B384)
    ins_wl = list(md.disasm(raw_final[off_wl : off_wl + 12], 0x0B384))
    assert (
        len(ins_wl) == 3
        and ins_wl[0].mnemonic == "cbz" and "#0xb340" in ins_wl[0].op_str
        and ins_wl[1].mnemonic == "ldr" and "#0xb774" in ins_wl[1].op_str
        and ins_wl[2].mnemonic == "b" and "#0x663f4" in ins_wl[2].op_str
    ), f"Unexpected 0x0B384 disasm: {[(x.mnemonic, x.op_str) for x in ins_wl]}"
    off_s1 = pe_chk.get_offset_from_rva(0x19DD8)
    ins_s1 = list(md.disasm(raw_final[off_s1 : off_s1 + 12], 0x19DD8))
    assert (
        len(ins_s1) == 3
        and ins_s1[0].mnemonic == "csel" and "hi" in ins_s1[0].op_str
        and ins_s1[1].mnemonic == "str" and "#0x10" in ins_s1[1].op_str
        and ins_s1[2].mnemonic == "b" and "#0x19e00" in ins_s1[2].op_str
    ), f"Unexpected 0x19DD8 disasm: {[(x.mnemonic, x.op_str) for x in ins_s1]}"
    off_s2 = pe_chk.get_offset_from_rva(0x19ED0)
    ins_s2 = list(md.disasm(raw_final[off_s2 : off_s2 + 12], 0x19ED0))
    assert (
        len(ins_s2) == 3
        and ins_s2[0].mnemonic == "sub" and "x2, x23, x22" in ins_s2[0].op_str
        and ins_s2[1].mnemonic == "str" and "#0x10" in ins_s2[1].op_str
        and ins_s2[2].mnemonic == "b" and "#0x19e68" in ins_s2[2].op_str
    ), f"Unexpected 0x19ED0 disasm: {[(x.mnemonic, x.op_str) for x in ins_s2]}"
    off_epi = pe_chk.get_offset_from_rva(0x19F80)
    ins_epi = list(md.disasm(raw_final[off_epi : off_epi + 4], 0x19F80))
    assert len(ins_epi) == 1 and ins_epi[0].mnemonic == "bl" and "#0x663b0" in ins_epi[0].op_str
    off_c = pe_chk.get_offset_from_rva(0x66344)
    ins_c = list(md.disasm(raw_final[off_c : off_c + 184], 0x66344))
    assert len(ins_c) == 46, f"Expected 46 cave insns, got {len(ins_c)}"
    off_kd1 = pe_chk.get_offset_from_rva(0x10ACD0)
    ins_kd1 = list(md.disasm(raw_final[off_kd1 : off_kd1 + 8], 0x10ACD0))
    assert (
        len(ins_kd1) == 2
        and ins_kd1[0].mnemonic == "ldr" and "#0xfb4" in ins_kd1[0].op_str
        and ins_kd1[1].mnemonic == "cmp" and "#3" in ins_kd1[1].op_str
    ), f"Unexpected 0x10ACD0 disasm: {[(x.mnemonic, x.op_str) for x in ins_kd1]}"
    off_kd2 = pe_chk.get_offset_from_rva(0x10AE44)
    ins_kd2 = list(md.disasm(raw_final[off_kd2 : off_kd2 + 8], 0x10AE44))
    assert len(ins_kd2) == 2 and ins_kd2[0].mnemonic == "nop" and ins_kd2[1].mnemonic == "nop", (
        f"Unexpected 0x10AE44 disasm: {[(x.mnemonic, x.op_str) for x in ins_kd2]}"
    )
    off_kd3 = pe_chk.get_offset_from_rva(0x10B110)
    ins_kd3 = list(md.disasm(raw_final[off_kd3 : off_kd3 + 8], 0x10B110))
    assert (
        len(ins_kd3) == 2
        and ins_kd3[0].mnemonic == "ldr" and "#0x360" in ins_kd3[0].op_str
        and ins_kd3[1].mnemonic == "cbnz" and "#0x10b198" in ins_kd3[1].op_str
    ), f"Unexpected 0x10B110 disasm: {[(x.mnemonic, x.op_str) for x in ins_kd3]}"
    pe_chk.close()

    inf_p = pkg / "qcnspmcdm8480.inf"
    txt, enc, bom = read_inf_text(inf_p)
    txt = re.sub(r"(?im)^(HKLM\s*,\s*SYSTEM\\CurrentControlSet\\Control\\WMI\\Autologger\\nspmcdm\s*,\s*Start\s*,[^,]+,\s*).*$", r"\g<1>0x00000000", txt)
    txt = re.sub(r"(?im)^(HKLM\s*,\s*SYSTEM\\CurrentControlSet\\Control\\WMI\\Autologger\\nspmcdm\\\{E141B051-393C-4272-AE3D-F37D49546D61\}\s*,\s*Enabled\s*,[^,]+,\s*).*$", r"\g<1>0", txt)
    txt = re.sub(r'(?im)^(HKR\s*,\s*NSPM\\CNTRL\s*,\s*"DSPQueueMaxBatch"\s*,[^,]+,\s*).*$', r"\g<1>0x00000010", txt)
    old_adsp_cb = 'HKR,NSPM\\SMMU,"FastRPCADSPCbIndex",%REG_BINARY%,0x05,0x20,0x21,0x22,0x23,0x24'
    new_adsp_cb = 'HKR,NSPM\\SMMU,"FastRPCADSPCbIndex",%REG_BINARY%,0x06,0x20,0x21,0x22,0x23,0x24,0x25'
    if old_adsp_cb in txt:
        txt = txt.replace(old_adsp_cb, new_adsp_cb, 1)
    assert new_adsp_cb in txt, "Failed to update FastRPCADSPCbIndex -> 0x06 (+0x25) in qcnspmcdm8480.inf!"
    old_cb = 'HKR,NSPM\\SMMU,"FastRPCCDSPCbIndex",%REG_BINARY%,0x0C,0x14,0x15,0x16,0x17,0x18,0x19,0x1A,0x1B,0x1C,0x1D,0x1E,0x1F'
    new_cb = 'HKR,NSPM\\SMMU,"FastRPCCDSPCbIndex",%REG_BINARY%,0x0B,0x14,0x15,0x16,0x17,0x18,0x19,0x1A,0x1B,0x1C,0x1D,0x1E'
    if old_cb in txt:
        txt = txt.replace(old_cb, new_cb, 1)
    assert new_cb in txt, "Failed to update FastRPCCDSPCbIndex -> 0x0B in qcnspmcdm8480.inf!"

    new_va = 'HKR,NSPM\\SMMU,"FastRPCSMMUVABits",%REG_BINARY%,0x0B,0x20'
    new_bounds = 'HKR,NSPM\\SMMU,"FastRPCCDSPBounds",%REG_BINARY%,0x0B,0x02,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x7F,0xFF,0xF0,0x00,0x00,0x00,0x00,0x00,0x80,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x7F,0xFF,0xF0,0x00'
    new_coh = 'HKR,NSPM\\CNTRL,"EnableIOCacheCoherency",%REG_DWORD%,0x00000009'
    out_lines = []
    for line in txt.splitlines(keepends=True):
        stripped = line.rstrip("\r\n")
        eol = line[len(stripped):]
        lead = stripped[:len(stripped) - len(stripped.lstrip(" \t"))]
        low = stripped.lstrip(" \t").lower()
        if low.startswith('hkr,nspm\\smmu,"fastrpcsmmuvabits",'):
            out_lines.append(lead + new_va + eol)
        elif low.startswith('hkr,nspm\\smmu,"fastrpccdspbounds",'):
            out_lines.append(lead + new_bounds + eol)
        elif low.startswith('hkr,nspm\\cntrl,"enableiocachecoherency",'):
            out_lines.append(lead + new_coh + eol)
        else:
            out_lines.append(line)
    txt = "".join(out_lines)
    assert new_va in txt, "Failed to enforce FastRPCSMMUVABits -> 0x0B,0x20 in qcnspmcdm8480.inf!"
    assert new_bounds in txt, "Failed to enforce 2-bound 4GiB FastRPCCDSPBounds in qcnspmcdm8480.inf!"
    assert new_coh in txt, "Failed to enforce EnableIOCacheCoherency -> 9 in qcnspmcdm8480.inf!"
    assert "libQnnHtpV79Skel.so" in txt, "CDSP/libQnnHtpV79Skel.so missing from qcnspmcdm8480.inf!"
    txt, _ = set_driverver(txt, "12/13/2026,30.0.220.11021")
    write_inf_text(inf_p, txt, enc, bom)
    cat_p = rebuild_dir_cat(pkg, inf_p)
    cnt = sum(1 for x in pkg.rglob("*") if x.is_file() and x.suffix.lower() != ".cat")
    print(f"  [PASS] qcnspmcdm8480 v30.0.220.11021 (FastRPCHandleRXV Clamp + 64x512B RX + All-Path Recycle + Spurious-Retry + 3s + KmGetDspAttributes + VFI==INF) + {cat_p.name} ({cnt} members)")


def step6_patch_acx_apo_and_crd_ext() -> None:
    print("\n=== [6/8] Patching AcxProxyAPO.dll (v5118.125.0.1 NULL-Guard) & qcasd_CRD_Extension8480.inf (v20.12) ===")
    apo_pkg = STAGING / "Stage4_SubsysPilAudioPower" / "qcasd_apo8480_4500_WHQL"
    dll_p = apo_pkg / "AcxProxyAPO.dll"
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)

    def mutate_apo(pe: pefile.PE, buf: bytearray) -> list[tuple[int, int]]:
        off_a = pe.get_offset_from_rva(0x1F4C0)
        off_b = pe.get_offset_from_rva(0x2A404)
        off_c = pe.get_offset_from_rva(0x32F00)
        cur_a = struct.unpack_from("<I", buf, off_a)[0]
        cur_b = struct.unpack_from("<I", buf, off_b)[0]
        assert cur_a in (0xF9409668, enc_b(0x1F4C0, 0x32F00)), f"Unexpected 0x1f4c0: {cur_a:#x}"
        assert cur_b in (0xF9409668, enc_b(0x2A404, 0x32F20)), f"Unexpected 0x2a404: {cur_b:#x}"
        if cur_a == 0xF9409668:
            assert all(b == 0 for b in buf[off_c : off_c + 0x38]), "Non-zero AcxProxyAPO .text slack!"

        # Cave A @ 0x32F00 (guards [x19 + 0x128] dereference in CAcxProxyAPOEFX/MFX #1)
        cave_a = [
            0xF9409668,                 # +0x00: ldr x8, [x19, #0x128]
            enc_cbz(0x32F04, 0x32F0C, 8),  # +0x04: cbz x8, +8 (NULL -> set E_POINTER)
            enc_b(0x32F08, 0x1F4C4),    # +0x08: b 0x1f4c4 (resume normal path)
            0x52880060,                 # +0x0C: movz w0, #0x4003
            0x72B00000,                 # +0x10: movk w0, #0x8000, lsl #16 (0x80004003 E_POINTER)
            enc_b(0x32F14, 0x1F4EC),    # +0x14: b 0x1f4ec (store hr & cleanup)
        ]
        cave_b = [
            0xF9409668,                 # +0x00: ldr x8, [x19, #0x128]
            enc_cbz(0x32F24, 0x32F2C, 8),  # +0x04: cbz x8, +8
            enc_b(0x32F28, 0x2A408),    # +0x08: b 0x2a408
            0x52880060,                 # +0x0C: movz w0, #0x4003
            0x72B00000,                 # +0x10: movk w0, #0x8000, lsl #16
            enc_b(0x32F34, 0x2A430),    # +0x14: b 0x2a430
        ]
        struct.pack_into("<I", buf, off_a, enc_b(0x1F4C0, 0x32F00))
        struct.pack_into("<I", buf, off_b, enc_b(0x2A404, 0x32F20))
        for i, w in enumerate(cave_a):
            struct.pack_into("<I", buf, off_c + 4 * i, w)
        for i, w in enumerate(cave_b):
            struct.pack_into("<I", buf, off_c + 0x20 + 4 * i, w)

        # Bump .text Misc_VirtualSize from 0x31efc -> 0x31f38
        pe_off = struct.unpack_from("<I", buf, 0x3C)[0]
        opt_sz = struct.unpack_from("<H", buf, pe_off + 20)[0]
        sec0 = pe_off + 24 + opt_sz
        assert buf[sec0 : sec0 + 5] == b".text"
        vsz = struct.unpack_from("<I", buf, sec0 + 8)[0]
        if vsz < 0x31F38:
            struct.pack_into("<I", buf, sec0 + 8, 0x31F38)

        insns = list(md.disasm(bytes(buf[off_c : off_c + 0x18]), 0x32F00))
        assert len(insns) == 6 and insns[1].mnemonic == "cbz" and "0x32f0c" in insns[1].op_str
        return [(0x1F4C0, 0x1F4C4), (0x2A404, 0x2A408), (0x32F00, 0x32F38)]

    strip_and_patch_pe(dll_p, dll_p, "NP05J SM8750 AcxProxyAPO.dll v5118.125.0.1 (NULL Guard)", mutate_apo)
    apo_inf = apo_pkg / "qcasd_apo8480.inf"
    txt, enc, bom = read_inf_text(apo_inf)
    txt, _ = set_driverver(txt, "12/11/2026,5118.125.0.1")
    write_inf_text(apo_inf, txt, enc, bom)
    cat_apo = rebuild_dir_cat(apo_pkg, apo_inf)
    print(f"  [PASS] AcxProxyAPO.dll v5118.125.0.1 + {cat_apo.name}")

    crd_pkg = STAGING / "Stage4_SubsysPilAudioPower" / "qcasd_CRD_HWoffload_WHQL"
    crd_inf = crd_pkg / "qcasd_CRD_Extension8480.inf"
    ctxt, cenc, cbom = read_inf_text(crd_inf)
    new_lines = [
        ln for ln in ctxt.replace("\r\n", "\n").split("\n")
        if (
            "%PKEY_EFX_ProcessingModes_Supported_For_Streaming%" not in ln
            and "%PKEY_MFX_Offload_ProcessingModes_Supported_For_Streaming%" not in ln
        )
        or ln.strip().startswith("PKEY_")
    ]
    ctxt2 = "\n".join(new_lines)
    ctxt2, _ = set_driverver(ctxt2, "12/11/2026,00685.13804.00020.00012")
    write_inf_text(crd_inf, ctxt2, cenc, cbom)
    cat_crd = rebuild_dir_cat(crd_pkg, crd_inf)
    print(f"  [PASS] qcasd_CRD_Extension8480 v685.13804.20.12 (stripped EFX/Offload) + {cat_crd.name}")


def step7_silence_audio_stream_logs() -> None:
    print("\n=== [7/8] Silencing Synchronous Audio Log Traps (qcadcm8480 v5133.748.0.11 + qcasd8480 v5118.125.0.5) ===")
    adcm_pkg = STAGING / "Stage4_SubsysPilAudioPower" / "qcadcm8480_NoSound_WHQL"
    adcm_sys = adcm_pkg / "qcadcm8480.sys"

    def mutate_adcm(pe: pefile.PE, buf: bytearray) -> list[tuple[int, int]]:
        o1 = pe.get_offset_from_rva(0x006AC0)
        o2 = pe.get_offset_from_rva(0x006B24)
        w1 = struct.unpack_from("<I", buf, o1)[0]
        w2 = struct.unpack_from("<I", buf, o2)[0]
        assert w1 in (0x12000C11, 0xD65F03C0), f"Unexpected qcadcm 0x006ac0: {w1:#x}"
        assert w2 in (0x97FFFFA7, 0xD503201F), f"Unexpected qcadcm 0x006b24: {w2:#x}"
        struct.pack_into("<I", buf, o1, 0xD65F03C0)  # ret (Np05jLogTagStat early return)
        struct.pack_into("<I", buf, o2, 0xD503201F)  # nop (Np05jLogTag skips adcm.log, still writes adcm_lpass.ok on PRM)
        return [(0x006AC0, 0x006AC4), (0x006B24, 0x006B28)]

    adcm_inf = adcm_pkg / "qcadcm8480.inf"
    t, e, b = read_inf_text(adcm_inf)
    if "5133.748.0.13" in t:
        strip_and_patch_pe(adcm_sys, adcm_sys, "NP05J SM8750 qcadcm8480.sys v5133.748.0.13 (Atomic PRM + Rollback + Silent Log)", mutate_adcm)
        rebuild_dir_cat(adcm_pkg, adcm_inf)
        print("  [PASS] qcadcm8480 v5133.748.0.13 preserved (Atomic PRM + Rollback + Silent Log)")
    elif "5133.748.0.12" in t:
        strip_and_patch_pe(adcm_sys, adcm_sys, "NP05J SM8750 qcadcm8480.sys v5133.748.0.12 (Silent Log + PRM Release)", mutate_adcm)
        rebuild_dir_cat(adcm_pkg, adcm_inf)
        print("  [PASS] qcadcm8480 v5133.748.0.12 preserved (Silent Log + PRM Release)")
    else:
        strip_and_patch_pe(adcm_sys, adcm_sys, "NP05J SM8750 qcadcm8480.sys v5133.748.0.11 (Silent Log)", mutate_adcm)
        t, _ = set_driverver(t, "12/11/2026,5133.748.0.11")
        write_inf_text(adcm_inf, t, e, b)
        rebuild_dir_cat(adcm_pkg, adcm_inf)
        print("  [PASS] qcadcm8480 v5133.748.0.11")

    asd_pkg = STAGING / "Stage4_SubsysPilAudioPower" / "qcasd8480_4500_WHQL"
    asd_sys = asd_pkg / "qcasd8480.sys"

    def mutate_asd(pe: pefile.PE, buf: bytearray) -> list[tuple[int, int]]:
        o = pe.get_offset_from_rva(0x0AFE44)
        w = struct.unpack_from("<I", buf, o)[0]
        assert w in (0xD10243FF, 0xD65F03C0), f"Unexpected qcasd 0x0AFE44: {w:#x}"
        struct.pack_into("<I", buf, o, 0xD65F03C0)  # ret (qcasd_log early return)
        return [(0x0AFE44, 0x0AFE48)]

    strip_and_patch_pe(asd_sys, asd_sys, "NP05J SM8750 qcasd8480.sys v5118.125.0.6 (Silent Log)", mutate_asd)
    asd_inf = asd_pkg / "qcasd8480.inf"
    t2, e2, b2 = read_inf_text(asd_inf)
    t2_lines = [
        ln for ln in t2.replace("\r\n", "\n").split("\n")
        if (ln.strip().startswith(";") or (
            "%PKEY_EFX_ProcessingModes_Supported_For_Streaming%" not in ln
            and "{D3993A3F-99C2-4402-B5EC-A92A0367664B},11" not in ln
        ))
    ]
    t2 = "\n".join(t2_lines)
    t2, _ = set_driverver(t2, "12/12/2026,5118.125.0.6")
    write_inf_text(asd_inf, t2, e2, b2)
    rebuild_dir_cat(asd_pkg, asd_inf)
    print("  [PASS] qcasd8480 v5118.125.0.6 (Silent Log + stripped EFX/Offload PKEYs)")


def step8_stage2_4_6_hardening_and_autologgers() -> None:
    print("\n=== [8/8] Hardening Stage 2/4/5/6 (qcabd, QcSocService, ADSPExt/SOCCP/SPSS, IPCRouter, IOMMUExt, RPEN, CDI, QCSP & Autologgers) ===")
    dirty_pkgs: dict[Path, Path] = {}  # pkg_dir -> inf_path

    # 8a. Add IdleInWorkingState=0 to 5 Stage2 IPC/ACPI INFs + RPEN SubsystemNotificationTimeout=200
    s2 = STAGING / "Stage2_CoreBusGpioUsbCThermal"
    hw_sections = [
        ("qcipcc8480_WHQL/qcipcc8480.inf", "[IPCCACL]"),
        ("qcglink8480_WHQL/qcglink8480.inf", "[GLINKACL]"),
        ("qcabd8480_WHQL/qcabd8480.inf", "[AbdACL]"),
        ("qcipcrouter8480_WHQL/qcipcrouter8480.inf", "[IPC_ROUTER]"),
        ("qcrpen8480_WHQL/qcrpen8480.inf", "[RPENACL]"),
    ]
    for rel, sec_hdr in hw_sections:
        inf_p = s2 / rel
        txt, enc, bom = read_inf_text(inf_p)
        if 'IdleInWorkingState' not in txt:
            m = re.search(rf"(?im)^({re.escape(sec_hdr)}\r?\n)", txt)
            assert m, f"Missing {sec_hdr} in {inf_p.name}"
            txt = txt[: m.end()] + 'HKR,"WDF","IdleInWorkingState",0x00010001,0\n' + txt[m.end() :]
        dirty_pkgs[inf_p.parent] = inf_p
        write_inf_text(inf_p, txt, enc, bom)

    # 8a2. qcrpen8480.inf -> SubsystemNotificationTimeout=200
    rpen_inf = s2 / "qcrpen8480_WHQL" / "qcrpen8480.inf"
    rtxt, renc, rbom = read_inf_text(rpen_inf)
    if "SubsystemNotificationTimeout" not in rtxt:
        rtxt = rtxt.replace(
            'HKR,Parameters,"WppRecorder_UseTimeStamp",%REG_DWORD%,1',
            'HKR,Parameters,"WppRecorder_UseTimeStamp",%REG_DWORD%,1\nHKR,Parameters,"SubsystemNotificationTimeout",%REG_DWORD%,200',
            1,
        )
        assert "SubsystemNotificationTimeout" in rtxt
        write_inf_text(rpen_inf, rtxt, renc, rbom)
    dirty_pkgs[rpen_inf.parent] = rpen_inf
    print("  [PASS] qcrpen8480.inf SubsystemNotificationTimeout=200")

    # 8a3. qcabd8480.sys (from pristine sp171771):
    #   Fix 1: 0x29A0 cbnz w8->nop + 0x2A20->CaveA @ 0x4F80 so GUID_DEVICE_INTERFACE_REMOVAL
    #          can reach Active==1 entries while duplicate ARRIVAL skips already-Active entries!
    #   Fix 2: 0x415C & 0x4184 -> branch to 0x41A8 (ExFreePoolWithTag(x22, w23)) fixing 4 KiB DSDT pool leak!
    abd_pkg = s2 / "qcabd8480_WHQL"
    abd_src = ROOT / "extracted" / "hp_sc8480" / "unpacked" / "sp171771" / "src" / "Driver" / "qcabd8480_WHQL" / "qcabd8480.sys"
    abd_sys = abd_pkg / "qcabd8480.sys"
    assert abd_src.is_file(), f"Missing pristine {abd_src}"

    def mutate_abd(pe: pefile.PE, buf: bytearray) -> list[tuple[int, int]]:
        off_loop = pe.get_offset_from_rva(0x29A0)
        assert struct.unpack_from("<I", buf, off_loop)[0] == 0x350001C8, "Unexpected qcabd 0x29A0!"
        struct.pack_into("<I", buf, off_loop, 0xD503201F)  # nop

        off_arr = pe.get_offset_from_rva(0x2A20)
        assert struct.unpack_from("<I", buf, off_arr)[0] == 0xF9401700, "Unexpected qcabd 0x2A20!"
        struct.pack_into("<I", buf, off_arr, enc_b(0x2A20, 0x4F80))

        off_cave = pe.get_offset_from_rva(0x4F80)
        assert all(b == 0 for b in buf[off_cave : off_cave + 24]), "Non-zero qcabd .text slack at 0x4F80!"
        cave_a = [
            0x9B1B7EEA,                         # 0x4F80: mul  x10, x23, x27
            0x38736948,                         # 0x4F84: ldrb w8, [x10, x19]
            enc_cbnz(0x4F88, 0x2BB4, 8, False), # 0x4F88: cbnz w8, #0x2BB4 (skip duplicate ARRIVAL)
            0xF9401700,                         # 0x4F8C: ldr  x0, [x24, #0x28] (orig @ 0x2A20)
            enc_b(0x4F90, 0x2A24),              # 0x4F90: b    #0x2A24
        ]
        for i, w in enumerate(cave_a):
            struct.pack_into("<I", buf, off_cave + 4 * i, w)

        off_lk1 = pe.get_offset_from_rva(0x415C)
        off_lk2 = pe.get_offset_from_rva(0x4184)
        assert struct.unpack_from("<I", buf, off_lk1)[0] == 0xB4000593, "Unexpected qcabd 0x415C!"
        assert struct.unpack_from("<I", buf, off_lk2)[0] == 0x14000022, "Unexpected qcabd 0x4184!"
        struct.pack_into("<I", buf, off_lk1, enc_cbz(0x415C, 0x41A8, 19, True))
        struct.pack_into("<I", buf, off_lk2, enc_b(0x4184, 0x41A8))

        # Bump .text Misc_VirtualSize 0x3F80 -> 0x3FA0 inside RawSize 0x4000
        pe_off = struct.unpack_from("<I", buf, 0x3C)[0]
        opt_sz = struct.unpack_from("<H", buf, pe_off + 20)[0]
        sec0 = pe_off + 24 + opt_sz
        assert buf[sec0 : sec0 + 5] == b".text"
        vsz, rsz = struct.unpack_from("<I", buf, sec0 + 8)[0], struct.unpack_from("<I", buf, sec0 + 16)[0]
        assert vsz <= 0x3FA0 <= rsz
        struct.pack_into("<I", buf, sec0 + 8, 0x3FA0)
        return [(0x29A0, 0x29A4), (0x2A20, 0x2A24), (0x415C, 0x4160), (0x4184, 0x4188), (0x4F80, 0x4F94)]

    strip_and_patch_pe(abd_src, abd_sys, "NP05J SM8750 qcabd8480.sys v10.2 (REMOVAL Fix + DSDT Pool-Leak Fix)", mutate_abd)
    raw_abd = abd_sys.read_bytes()
    pe_abd = pefile.PE(data=raw_abd, fast_load=True)
    md_abd = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    ins_abd = list(md_abd.disasm(raw_abd[pe_abd.get_offset_from_rva(0x4F80) : pe_abd.get_offset_from_rva(0x4F80) + 20], 0x4F80))
    assert [i.mnemonic for i in ins_abd] == ["mul", "ldrb", "cbnz", "ldr", "b"], f"qcabd CaveA mismatch: {ins_abd}"
    pe_abd.close()
    dirty_pkgs[abd_pkg] = abd_pkg / "qcabd8480.inf"
    print("  [PASS] qcabd8480.sys (GUID_DEVICE_INTERFACE_REMOVAL fix + 4KiB DSDT pool-leak fix)")

    # 8a4/8b (QcSocServiceKMDF8480 v10.3 & qcipcrouter8480 v10.3) are handled explicitly by step8_patch_soc_and_ipcr() below.

    # 8c. qccdi8480.sys -> 0x45974 = mov w9, #1 + EL1-safe INF (WDBaseAddress=0, ArmWDForSSDumps=0, MiniDumpConfigRegValue=0x10)
    cdi_pkg = s2 / "qccdi8480_WHQL"
    cdi_sys = cdi_pkg / "qccdi8480.sys"

    def mutate_cdi(pe: pefile.PE, buf: bytearray) -> list[tuple[int, int]]:
        off = pe.get_offset_from_rva(0x45974)
        w = struct.unpack_from("<I", buf, off)[0]
        assert w in (0x1A9F17E9, 0x52800029), f"Unexpected qccdi 0x45974: {w:#x}"
        struct.pack_into("<I", buf, off, 0x52800029)  # mov w9, #1
        return [(0x45974, 0x45978)]

    strip_and_patch_pe(cdi_sys, cdi_sys, "NP05J SM8750 qccdi8480.sys v10.2", mutate_cdi)
    cdi_inf = cdi_pkg / "qccdi8480.inf"
    cditxt, cdienc, cdibom = read_inf_text(cdi_inf)
    cditxt = re.sub(r"(?im)^(HKR,\s*Parameters,\s*WDBaseAddress,\s*%REG_DWORD%,\s*)0x[0-9a-fA-F]+", r"\g<1>0x0", cditxt)
    cditxt = re.sub(r"(?im)^;?HKR,\s*Parameters,\s*ArmWDForSSDumps,\s*%REG_DWORD%,\s*[0-9]+", "HKR,Parameters, ArmWDForSSDumps,%REG_DWORD%,0", cditxt)
    cditxt = re.sub(r"(?im)^(HKR,\s*Parameters,\s*MiniDumpConfigRegValue,\s*%REG_DWORD%,\s*)0x[0-9a-fA-F]+", r"\g<1>0x10", cditxt)
    write_inf_text(cdi_inf, cditxt, cdienc, cdibom)
    dirty_pkgs[cdi_pkg] = cdi_inf
    print("  [PASS] qccdi8480.sys 0x45974=mov w9,#1 + INF (WDBaseAddress=0x0, ArmWDForSSDumps=0, MiniDump=0x10)")

    # 8d. ufnserialcomposite.inf StartType=0 -> StartType=3
    ufn_pkg = s2 / "ufnserialcomposite_WHQL"
    ufn_inf = ufn_pkg / "ufnserialcomposite.inf"
    utxt, uenc, ubom = read_inf_text(ufn_inf)
    utxt, _ = re.subn(r"(?im)^(StartType\s*=\s*)0\b", r"\g<1>3", utxt)
    write_inf_text(ufn_inf, utxt, uenc, ubom)
    dirty_pkgs[ufn_pkg] = ufn_inf
    print("  [PASS] ufnserialcomposite.inf StartType=3")

    # 8e. Stage4 qcfgbclext8480.inf PollTimer 60 -> 600
    s4 = STAGING / "Stage4_SubsysPilAudioPower"
    fg_pkg = s4 / "qcfgbclext8480_WHQL"
    fg_inf = fg_pkg / "qcfgbclext8480.inf"
    ftxt, fenc, fbom = read_inf_text(fg_inf)
    ftxt, _ = re.subn(r'(?im)^(.*,"PollTimer",%REG_DWORD%,\s*)60\b', r"\g<1>600", ftxt)
    write_inf_text(fg_inf, ftxt, fenc, fbom)
    dirty_pkgs[fg_pkg] = fg_inf
    print("  [PASS] qcfgbclext8480.inf PollTimer=600s")

    # 8e2. Stage4 ADSPExt: merge all 77 SM8750 .so blobs from ADSP_NP05J/ into ADSP/ (preserving libtfadsp_rx/tx.so),
    #      add any new .so files into [SourceDisksFiles], [SOFILES_ADSP], and [HashMapping_ADSP], delete ADSP_NP05J/!
    adsp_ext_pkg = s4 / "qcsubsys_ext_adsp8480_4500R_HDCP_WHQL"
    adsp_dir = adsp_ext_pkg / "ADSP"
    adsp_np05j_dir = adsp_ext_pkg / "ADSP_NP05J"
    adsp_ext_inf = adsp_ext_pkg / "qcsubsys_ext_adsp8480.inf"
    if adsp_np05j_dir.is_dir():
        added_sos = []
        for so_f in sorted(adsp_np05j_dir.iterdir()):
            if so_f.is_file():
                existed = (adsp_dir / so_f.name).exists()
                shutil.copy2(so_f, adsp_dir / so_f.name)
                if not existed:
                    added_sos.append(so_f.name)
        shutil.rmtree(adsp_np05j_dir)
        atxt, aenc, abom = read_inf_text(adsp_ext_inf)
        atxt_n = atxt.replace("\r\n", "\n")
        for so_name in added_sos:
            if so_name not in atxt_n:
                atxt_n = atxt_n.replace("libtfadsp_tx.so = 1,\\ADSP", f"libtfadsp_tx.so = 1,\\ADSP\n{so_name} = 1,\\ADSP", 1)
                atxt_n = atxt_n.replace("libtfadsp_tx.so\n", f"libtfadsp_tx.so\n{so_name}\n", 1)
            h1 = hashlib.sha256(f"\\adsp\\{so_name}".encode("utf-8")).hexdigest()
            h2 = hashlib.sha256(f"\\vendor\\lib\\rfsa\\adsp\\{so_name}".encode("utf-8")).hexdigest()
            if h1 not in atxt_n:
                hm_block = (
                    f'HKR,Mappings\\FASTRPC\\Default\\{h1},"Local",%REG_SZ%, %13%\\adsp\\{so_name}\n'
                    f'HKR,Mappings\\FASTRPC\\Default\\{h1},"Remote",%REG_SZ%,\\adsp\\{so_name}\n'
                    f'HKR,Mappings\\FASTRPC\\Default\\{h2},"Local",%REG_SZ%, %13%\\adsp\\{so_name}\n'
                    f'HKR,Mappings\\FASTRPC\\Default\\{h2},"Remote",%REG_SZ%,\\vendor\\lib\\rfsa\\adsp\\{so_name}\n'
                )
                atxt_n = atxt_n.replace("[HashMapping_ADSP]\n", "[HashMapping_ADSP]\n" + hm_block, 1)
        write_inf_text(adsp_ext_inf, atxt_n, aenc, abom)
        dirty_pkgs[adsp_ext_pkg] = adsp_ext_inf
        print(f"  [PASS] ADSPExt merged 77 SM8750 .so blobs (+{len(added_sos)} new + HashMapping_ADSP) & pruned ADSP_NP05J/")

    # 8e3. Stage4 SOCCPExt & SPSSExt SM8750 exact PIL carveouts (sm8750_np05j_hw.h)
    soccp_pkg = s4 / "qcsubsys_ext_soccp8480"
    soccp_inf = soccp_pkg / "qcsubsys_ext_soccp8480.inf"
    sctxt, scenc, scbom = read_inf_text(soccp_inf)
    sctxt = re.sub(r"(?im)^(HKR\s*,SubsystemLoad\\SOCCP,MemoryReservation,%REG_DWORD%,)0x00400000\b", r"\g<1>0x00180000", sctxt)
    sctxt = re.sub(r"(?im)^(HKR\s*,SubsystemLoad\\SOCCP_BOOT,MemoryReservation,%REG_DWORD%,)0x00400000\b", r"\g<1>0x00180000", sctxt)
    sctxt = "\n".join(ln for ln in sctxt.replace("\r\n", "\n").split("\n") if "SOCCP_BOOT_DTB" not in ln)
    write_inf_text(soccp_inf, sctxt, scenc, scbom)
    dirty_pkgs[soccp_pkg] = soccp_inf

    spss_pkg = s4 / "qcsubsys_ext_spss8480"
    spss_inf = spss_pkg / "qcsubsys_ext_spss8480.inf"
    sptxt, spenc, spbom = read_inf_text(spss_inf)
    sptxt = re.sub(r"(?im)^(HKR\s*,SubsystemLoad\\SPSS,MemoryReservation,%REG_DWORD%,)0x00400000\b", r"\g<1>0x001E0000", sptxt)
    write_inf_text(spss_inf, sptxt, spenc, spbom)
    dirty_pkgs[spss_pkg] = spss_inf
    print("  [PASS] SOCCPExt (0x00180000, pruned 0x89200000 SOCCP_BOOT_DTB) & SPSSExt (0x001E0000)")

    # 8e4. Stage5 qciommuext8480.inf -> EnablePtCaching=1
    iommu_ext_pkg = STAGING / "Stage5_GpuAdreno830Full" / "qciommuext8480_WHQL"
    iommu_ext_inf = iommu_ext_pkg / "qciommuext8480.inf"
    iotxt, ioenc, iobom = read_inf_text(iommu_ext_inf)
    if "EnablePtCaching" not in iotxt:
        iotxt = iotxt.replace(
            "HKR,Parameters,EnableFastResume, %REG_DWORD%, 1",
            "HKR,Parameters,EnableFastResume, %REG_DWORD%, 1\nHKR,Parameters,EnablePtCaching, %REG_DWORD%, 1",
            1,
        )
        assert "EnablePtCaching" in iotxt
        write_inf_text(iommu_ext_inf, iotxt, ioenc, iobom)
    dirty_pkgs[iommu_ext_pkg] = iommu_ext_inf
    print("  [PASS] qciommuext8480.inf EnablePtCaching=1")

    # 8f. Stage6 qcsp8480 + QcTreeExtOem8480 + QcTreeExtQcom8480 + qceva_ext8480
    s6 = STAGING / "Stage6_ExperimentalEl1PilNpuEvaScm"
    spu_pkg = s6 / "qcsp8480"
    spu_inf = spu_pkg / "qcsp8480.inf"
    stxt, senc, sbom = read_inf_text(spu_inf)
    stxt = re.sub(r'(?im)^(.*,"nvm_app2_addr",\s*%REG_DWORD%,\s*)0x9B2C0000\b', r"\g<1>0x00000000", stxt)
    stxt = re.sub(r'(?im)^(.*,"nvm_app3_addr",\s*%REG_DWORD%,\s*)0x84944000\b', r"\g<1>0x00000000", stxt)
    stxt = re.sub(r'(?im)^(.*,"subsys_spu_fw_load",\s*%REG_DWORD%,\s*)1\b', r"\g<1>0", stxt)
    stxt = re.sub(r'(?im)^(.*,"hw_platform",\s*%REG_DWORD%,\s*)8480\b', r"\g<1>8750", stxt)
    stxt = re.sub(r'(?im)^(.*,"wpp_log_enable",\s*%REG_DWORD%,\s*)1\b', r"\g<1>0", stxt)
    stxt = re.sub(r'(?im)^(.*,"spcom_log_severity",\s*%REG_DWORD%,\s*)3\b', r"\g<1>1", stxt)
    stxt = re.sub(r'(?im)^(.*,"splogger_severity",\s*%REG_DWORD%,\s*)3\b', r"\g<1>1", stxt)
    write_inf_text(spu_inf, stxt, senc, sbom)
    dirty_pkgs[spu_pkg] = spu_inf

    for sub_dir, inf_n, anchor, nubi in [
        (
            "QcTreeExtOem8480_WHQL",
            "QcTreeExtOem8480.inf",
            r"%QcTrEE.DeviceDesc%=QcTrEE_Oem_ext, ACPI\VEN_QCOM&DEV_103E&SUBSYS_IDP08480",
            r"%QcTrEE.DeviceDesc%=QcTrEE_Oem_ext, ACPI\VEN_QCOM&DEV_103E&SUBSYS_NUBI8750",
        ),
        (
            "QcTreeExtQcom8480_hpkey_WHQL",
            "QcTreeExtQcom8480.inf",
            r"%QcTrEE.DeviceDesc%=QcTrEE_Qcom_ext, ACPI\VEN_QCOM&DEV_103E&SUBSYS_IDP08480",
            r"%QcTrEE.DeviceDesc%=QcTrEE_Qcom_ext, ACPI\VEN_QCOM&DEV_103E&SUBSYS_NUBI8750",
        ),
        (
            "qceva_ext8480",
            "qceva_ext8480.inf",
            r"%EVA.DeviceDesc%=QcEVA_Device, ACPI\VEN_QCOM&DEV_0FD7&SUBSYS_MTP08480",
            r"%EVA.DeviceDesc%=QcEVA_Device, ACPI\VEN_QCOM&DEV_0FD7&SUBSYS_NUBI8750",
        ),
    ]:
        p = s6 / sub_dir / inf_n
        t, e, b = read_inf_text(p)
        if "SUBSYS_NUBI8750" not in t:
            assert anchor in t, f"Missing anchor {anchor} in {inf_n}"
            t = t.replace(anchor, nubi + "\r\n" + anchor, 1)
            write_inf_text(p, t, e, b)
        dirty_pkgs[p.parent] = p
    print("  [PASS] Stage 6 qcsp8480 (hw_platform=8750, nvm_app2=0), QcTreeExtOem/Qcom, qceva_ext8480 hardened")

    # 8g. Global WMI Autologger\*,Start=1 -> 0 scrub across Stages 2-6
    scrub_cnt = 0
    for stage_glob in (
        "Stage2_CoreBusGpioUsbCThermal",
        "Stage3_WlanBtPcie",
        "Stage4_SubsysPilAudioPower",
        "Stage5_GpuAdreno830Full",
        "Stage6_ExperimentalEl1PilNpuEvaScm",
    ):
        for inf_p in sorted((STAGING / stage_glob).rglob("*.inf")):
            t, e, b = read_inf_text(inf_p)
            t2, n = re.subn(
                r"(?im)^(HKLM\s*,\s*SYSTEM\\CurrentControlSet\\Control\\WMI\\Autologger\\[^,]+,\s*Start\s*,[^,]+,\s*)(?:0x0*1|1)\b",
                r"\g<1>0x00000000",
                t,
            )
            if n > 0:
                write_inf_text(inf_p, t2, e, b)
                dirty_pkgs[inf_p.parent] = inf_p
                scrub_cnt += n
    print(f"  [PASS] Global WMI Autologger Scrub: disabled {scrub_cnt} Start=1 autologger entries across Stages 2-6")

    # Bump DriverVer & rebuild/verify CatalogVersion 2.0 .cat for EVERY touched package in Step 8
    # (qcipcc8480_WHQL, QcSocServiceKMDF8480_WHQL, and qcipcrouter8480_WHQL are handled explicitly right below)
    dirty_pkgs.pop(s2 / "qcipcc8480_WHQL", None)
    dirty_pkgs.pop(s2 / "QcSocServiceKMDF8480_WHQL", None)
    dirty_pkgs.pop(s2 / "qcipcrouter8480_WHQL", None)
    for pkg_dir, inf_p in sorted(dirty_pkgs.items()):
        t, e, b = read_inf_text(inf_p)
        t, new_ver = set_driverver(t)
        write_inf_text(inf_p, t, e, b)
        cat_p = rebuild_dir_cat(pkg_dir, inf_p)
        print(f"  [CAT OK] {pkg_dir.relative_to(STAGING)!s:56s} -> {new_ver} ({cat_p.name})")

    step8h_patch_qcipcc()
    step8_patch_soc_and_ipcr(standalone=False)


def step8_patch_soc_and_ipcr(standalone: bool = False) -> None:
    mode_lbl = "standalone" if standalone else "stage8"
    print(
        f"\n=== [8i:{mode_lbl}] Patching Stage2 QcSocServiceKMDF8480 -> v10.3 (830/V79/6-HVX) "
        "& qcipcrouter8480 -> v10.3 (MaxIntents=0x4 Anti-Overflow) ==="
    )
    s2 = STAGING / "Stage2_CoreBusGpioUsbCThermal"

    # 1. QcSocServiceKMDF8480.sys (from pristine sp171771):
    #    - UTF-16LE "Adreno A880" -> "Adreno A830"
    #    - GLYMUR (0xA1) & MAHUA (0xA8) branches in SocCapUtility_Get_Capab_Callback:
    #      * GPU model 0x370 (880) -> 0x33e (830) @ 0x1AF50 & 0x1B354
    #      * HTP arch  0x51  (V81) -> 0x4f  (V79) @ 0x1AFA0 & 0x1B3A4
    #      * HVX thrds 0x8   (8)   -> 0x6   (6)   @ 0x1B004 & 0x1B408
    soc_pkg = s2 / "QcSocServiceKMDF8480_WHQL"
    soc_src = ROOT / "extracted" / "hp_sc8480" / "unpacked" / "sp171771" / "src" / "Driver" / "QcSocServiceKMDF8480_WHQL" / "QcSocServiceKMDF8480.sys"
    soc_sys = soc_pkg / "QcSocServiceKMDF8480.sys"
    soc_inf = soc_pkg / "QcSocServiceKMDF8480.inf"
    assert soc_src.is_file(), f"Missing pristine {soc_src}"

    def mutate_soc(pe: pefile.PE, buf: bytearray) -> list[tuple[int, int]]:
        old_s = "Adreno A880".encode("utf-16-le")
        new_s = "Adreno A830".encode("utf-16-le")
        idx = buf.find(old_s)
        assert idx > 0 and buf.find(old_s, idx + 1) < 0, f"Expected unique 'Adreno A880' in QcSocServiceKMDF8480.sys (idx={idx})"
        buf[idx : idx + len(new_s)] = new_s
        rva_str = pe.get_rva_from_offset(idx)

        patches = [
            (0x1AF50, 0x52806E08, 0x528067C8, "GLYMUR GPU 0x370->0x33e"),
            (0x1AFA0, 0x52800A28, 0x528009E8, "GLYMUR HTP 0x51->0x4f"),
            (0x1B004, 0xD2800108, 0xD28000C8, "GLYMUR HVX 8->6"),
            (0x1B354, 0x52806E08, 0x528067C8, "MAHUA GPU 0x370->0x33e"),
            (0x1B3A4, 0x52800A28, 0x528009E8, "MAHUA HTP 0x51->0x4f"),
            (0x1B408, 0xD2800108, 0xD28000C8, "MAHUA HVX 8->6"),
        ]
        ranges = [(rva_str, rva_str + len(new_s))]
        for rva, exp_w, new_w, lbl in patches:
            off = pe.get_offset_from_rva(rva)
            cur_w = struct.unpack_from("<I", buf, off)[0]
            assert cur_w == exp_w, f"QcSocServiceKMDF8480.sys {lbl} @ {rva:#x}: got {cur_w:#x} != {exp_w:#x}"
            struct.pack_into("<I", buf, off, new_w)
            ranges.append((rva, rva + 4))
        return ranges

    strip_and_patch_pe(
        soc_src,
        soc_sys,
        "NP05J SM8750 QcSocServiceKMDF8480.sys v10.3 (Adreno A830 / Hexagon V79 / 6 HVX)",
        mutate_soc,
    )
    raw_soc = soc_sys.read_bytes()
    pe_soc = pefile.PE(data=raw_soc, fast_load=False)
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    for rva, exp_mnem, exp_op in (
        (0x1AF50, "mov", "#0x33e"),
        (0x1AFA0, "mov", "#0x4f"),
        (0x1B004, "mov", "#6"),
        (0x1B354, "mov", "#0x33e"),
        (0x1B3A4, "mov", "#0x4f"),
        (0x1B408, "mov", "#6"),
    ):
        off = pe_soc.get_offset_from_rva(rva)
        ins = list(md.disasm(raw_soc[off : off + 4], rva))
        assert len(ins) == 1 and ins[0].mnemonic == exp_mnem and exp_op in ins[0].op_str, (
            f"QcSocServiceKMDF8480 Capstone mismatch @ {rva:#x}: {ins}"
        )
    pe_soc.close()
    assert "Adreno A830".encode("utf-16-le") in raw_soc and "Adreno A880".encode("utf-16-le") not in raw_soc

    stxt, senc, sbom = read_inf_text(soc_inf)
    stxt, _ = set_driverver(stxt, "12/13/2026,00685.13804.00010.00003")
    write_inf_text(soc_inf, stxt, senc, sbom)
    soc_cat = rebuild_dir_cat(soc_pkg, soc_inf)
    print(f"  [PASS] QcSocServiceKMDF8480 v685.13804.10.3 (Adreno 830 0x33e, HTP V79 0x4f, 6 HVX on both branches) + {soc_cat.name}")

    # 2. qcipcrouter8480.inf: keep 3 transports (lpass=0, cdsp=1, soccp=2), IdleInWorkingState=0,
    #    FIX 16-byte NonPagedPool heap overflow by enforcing MaxIntents=0x4 (0xB0 struct holds slots 0..3!)
    #    and upgrading slot \3 in-place to Size=0x4400, Count=0x2 on lpass(0) & cdsp(1).
    ipcr_pkg = s2 / "qcipcrouter8480_WHQL"
    ipcr_p = ipcr_pkg / "qcipcrouter8480.inf"
    itxt, ienc, ibom = read_inf_text(ipcr_p)
    if "IdleInWorkingState" not in itxt:
        m_hw = re.search(r"(?im)^(\[IPC_ROUTER\]\r?\n)", itxt)
        assert m_hw, "Missing [IPC_ROUTER] in qcipcrouter8480.inf"
        itxt = itxt[: m_hw.end()] + 'HKR,"WDF","IdleInWorkingState",0x00010001,0\n' + itxt[m_hw.end() :]
    if '"NumTransports",0x00010001,0x3' not in itxt:
        keep_lines: list[str] = []
        drop_idx = {"0", "2", "4", "6", "7"}
        remap = {"1": "0", "3": "1", "5": "2"}
        for line in itxt.replace("\r\n", "\n").split("\n"):
            if re.search(r'"Parameters","NumTransports"', line):
                keep_lines.append('HKR,"Parameters","NumTransports",0x00010001,0x3')
                continue
            m_p = re.match(r'^(\s*HKR,"Parameters\\)(\d+)((?:\\\d+)?",.*)$', line)
            if m_p:
                idx = m_p.group(2)
                if idx in drop_idx:
                    continue
                if idx in remap:
                    keep_lines.append(f"{m_p.group(1)}{remap[idx]}{m_p.group(3)}")
                    continue
            keep_lines.append(line)
        itxt = "\n".join(keep_lines)

    # Remove any Parameters\{0,1}\4 overflow bucket lines and normalize Parameters\{0,1} MaxIntents=0x4, \3=0x4400 x 2
    cleaned_lines: list[str] = []
    for line in itxt.replace("\r\n", "\n").split("\n"):
        if re.match(r'(?i)^\s*HKR\s*,\s*"Parameters\\[01]\\4"\s*,', line):
            continue
        m_mi = re.match(r'(?i)^(\s*HKR\s*,\s*"Parameters\\([01])"\s*,\s*"MaxIntents"\s*,\s*0x00010001\s*,).*$', line)
        if m_mi:
            cleaned_lines.append(f'{m_mi.group(1)}0x4')
            continue
        m_sz = re.match(r'(?i)^(\s*HKR\s*,\s*"Parameters\\([01])\\3"\s*,\s*"Size"\s*,\s*0x00010001\s*,).*$', line)
        if m_sz:
            cleaned_lines.append(f'{m_sz.group(1)}0x4400')
            continue
        m_ct = re.match(r'(?i)^(\s*HKR\s*,\s*"Parameters\\([01])\\3"\s*,\s*"Count"\s*,\s*0x00010001\s*,).*$', line)
        if m_ct:
            cleaned_lines.append(f'{m_ct.group(1)}0x2')
            continue
        cleaned_lines.append(line)
    itxt = "\n".join(cleaned_lines)

    assert '"MaxIntents",0x00010001,0x5' not in itxt, "Stale MaxIntents=0x5 remained in qcipcrouter8480.inf!"
    for tidx in ("0", "1"):
        assert f'Parameters\\{tidx}\\4' not in itxt, f"Stale Parameters\\{tidx}\\4 remained!"
        assert f'HKR,"Parameters\\{tidx}","MaxIntents",0x00010001,0x4' in itxt
        assert f'HKR,"Parameters\\{tidx}\\3","Size",0x00010001,0x4400' in itxt
        assert f'HKR,"Parameters\\{tidx}\\3","Count",0x00010001,0x2' in itxt

    itxt, _ = set_driverver(itxt, "12/13/2026,00685.13804.00010.00003")
    write_inf_text(ipcr_p, itxt, ienc, ibom)
    ipcr_cat = rebuild_dir_cat(ipcr_pkg, ipcr_p)
    print(f"  [PASS] qcipcrouter8480 v685.13804.10.3 (3 transports, MaxIntents=0x4, slot \\3=0x4400x2, IdleInWorkingState=0) + {ipcr_cat.name}")


def step8h_patch_qcipcc() -> None:
    print("\n=== [8h] Patching Stage2 qcipcc8480 -> v685.13804.10.3 (SM8750 IPCC v2.x MPROC hwPhysIdx->eClient->DSDT Lookup @ 0x50BC) ===")
    pkg = STAGING / "Stage2_CoreBusGpioUsbCThermal" / "qcipcc8480_WHQL"
    src_sys = ROOT / "extracted" / "hp_sc8480" / "unpacked" / "sp171771" / "src" / "Driver" / "qcipcc8480_WHQL" / "qcipcc8480.sys"
    sys_p = pkg / "qcipcc8480.sys"
    inf_p = pkg / "qcipcc8480.inf"
    assert src_sys.is_file(), f"Missing pristine qcipcc8480.sys: {src_sys}"

    sm8750_lut = bytes([
        0x00, 0x01, 0x02, 0x03, 0x05, 0x06, 0x08, 0x21,
        0x22, 0x23, 0x1A, 0x2D, 0x2E, 0x10, 0x17, 0x00,
    ])

    def mutate_ipcc(pe: pefile.PE, buf: bytearray) -> list[tuple[int, int]]:
        # 1. Verify pristine insns at IPCC_RxProcessSignals @ 0x50BC..0x50C4:
        #    ubfiz x19, x24, #4, #0x20; ldr x10, [x9, x19]
        off_hook = pe.get_offset_from_rva(0x50BC)
        cur_hook = struct.unpack_from("<2I", buf, off_hook)
        assert cur_hook == (0xD37C7F13, 0xF873692A), (
            f"Unexpected pristine insns at qcipcc8480 0x50BC: {[hex(x) for x in cur_hook]}"
        )

        # 2. Verify zero slack in .text @ 0x7270..0x7318 (168 bytes inside 400B zero slack up to 0x7400)
        off_cave = pe.get_offset_from_rva(0x7270)
        assert all(b == 0 for b in buf[off_cave : off_cave + 168]), "Non-zero .text slack at 0x7270 in qcipcc8480.sys!"

        # 3. Hook 0x50BC..0x50C4 -> bl #0x7270; nop
        struct.pack_into("<2I", buf, off_hook, enc_bl(0x50BC, 0x7270), 0xD503201F)

        # 4. Leaf cave @ 0x7270..0x7308 (38 insns = 152B) + 16B SM8750 MPROC LUT @ 0x7308..0x7318:
        #    On SM8750 IPCC v2.x MPROC (ProtoId==0): RECV_ID_V2 (+0x48) returns hwPhysIdx in w24.
        #    If DSDT matches SM8750 hardware slots (NumClients > 6 && pClients[6].eClient == 8), index directly.
        #    Otherwise (legacy EL1 DSDT where Client[0] == 8), map hwPhysIdx -> Virtual eClient via LUT,
        #    then search pClients[0..NumClients-1] for matching eClient and return pClients[idx].pList & x19.
        cave = [
            0x394022AC,                         # 0x7270: ldrb  w12, [x21, #8]        (NumClients)
            enc_adrp(0x7274, 0x29000, 8),       # 0x7274: adrp  x8, #0x29000
            0xB949E108,                         # 0x7278: ldr   w8, [x8, #0x9e0]      (g_IpccHwVersion)
            0x7140C11F,                         # 0x727C: cmp   w8, #0x30, lsl #12    (HW >= v3.0?)
            enc_bcond(0x7280, 0x72E8, 2),       # 0x7280: b.hs  0x72E8 (use_direct)
            0xB94002A8,                         # 0x7284: ldr   w8, [x21]             (Protocol->Version)
            0x7140811F,                         # 0x7288: cmp   w8, #0x20, lsl #12    (< v2.0?)
            enc_bcond(0x728C, 0x72E8, 3),       # 0x728C: b.lo  0x72E8 (use_direct)
            0x394012A8,                         # 0x7290: ldrb  w8, [x21, #4]         (ProtocolId low byte)
            enc_cbnz(0x7294, 0x72E8, 8, False), # 0x7294: cbnz  w8, 0x72E8 (non-MPROC -> use_direct)
            0x7100199F,                         # 0x7298: cmp   w12, #6               (NumClients > 6?)
            enc_bcond(0x729C, 0x72AC, 9),       # 0x729C: b.ls  0x72AC (legacy_remap)
            0xB9406928,                         # 0x72A0: ldr   w8, [x9, #0x68]       (pClients[6].eClient)
            0x7100211F,                         # 0x72A4: cmp   w8, #8                (APSS at PhysIdx 6?)
            enc_bcond(0x72A8, 0x72E8, 0),       # 0x72A8: b.eq  0x72E8 (full SM8750 DSDT -> use_direct)
            # legacy_remap (0x72AC):
            0x71003F1F,                         # 0x72AC: cmp   w24, #15              (hwPhysIdx < 15?)
            enc_bcond(0x72B0, 0x72FC, 2),       # 0x72B0: b.hs  0x72FC (not_found)
            enc_adr(0x72B4, 0x7308, 8),         # 0x72B4: adr   x8, #0x7308           (&sm8750_lut[0])
            0x8B180108,                         # 0x72B8: add   x8, x8, x24           (&sm8750_lut[hwPhysIdx])
            0x3940010E,                         # 0x72BC: ldrb  w14, [x8]             (expected Virtual eClient)
            0x5280000B,                         # 0x72C0: mov   w11, #0               (idx = 0)
            # loop (0x72C4):
            0x6B0C017F,                         # 0x72C4: cmp   w11, w12              (idx >= NumClients?)
            enc_bcond(0x72C8, 0x72FC, 2),       # 0x72C8: b.hs  0x72FC (not_found)
            0xD37C7D73,                         # 0x72CC: ubfiz x19, x11, #4, #0x20   (x19 = idx << 4)
            0x8B130128,                         # 0x72D0: add   x8, x9, x19           (&pClients[idx])
            0xB940090D,                         # 0x72D4: ldr   w13, [x8, #8]         (pClients[idx].eClient)
            0x6B0E01BF,                         # 0x72D8: cmp   w13, w14              (== expected eClient?)
            enc_bcond(0x72DC, 0x72F4, 0),       # 0x72DC: b.eq  0x72F4 (found)
            0x1100056B,                         # 0x72E0: add   w11, w11, #1          (idx++)
            enc_b(0x72E4, 0x72C4),              # 0x72E4: b     0x72C4 (loop)
            # use_direct (0x72E8):
            0x6B0C031F,                         # 0x72E8: cmp   w24, w12              (bounds check)
            enc_bcond(0x72EC, 0x72FC, 2),       # 0x72EC: b.hs  0x72FC (not_found)
            0xD37C7F13,                         # 0x72F0: ubfiz x19, x24, #4, #0x20
            # found (0x72F4):
            0xF873692A,                         # 0x72F4: ldr   x10, [x9, x19]        (pClients[idx].pList)
            0xD65F03C0,                         # 0x72F8: ret
            # not_found (0x72FC):
            0xD280000A,                         # 0x72FC: mov   x10, #0
            0xD2800013,                         # 0x7300: mov   x19, #0
            0xD65F03C0,                         # 0x7304: ret
        ]
        assert len(cave) == 38
        for i, w in enumerate(cave):
            struct.pack_into("<I", buf, off_cave + 4 * i, w)
        buf[off_cave + 152 : off_cave + 168] = sm8750_lut

        # 5. Bump .text Misc_VirtualSize 0x626F -> 0x6320 within existing SizeOfRawData (0x6400)
        pe_off = struct.unpack_from("<I", buf, 0x3C)[0]
        opt_sz = struct.unpack_from("<H", buf, pe_off + 20)[0]
        num_sec = struct.unpack_from("<H", buf, pe_off + 6)[0]
        sec_base = pe_off + 24 + opt_sz
        bumped = False
        for si in range(num_sec):
            so = sec_base + 40 * si
            if buf[so : so + 8].rstrip(b"\x00") == b".text":
                vsz, rsz = struct.unpack_from("<I", buf, so + 8)[0], struct.unpack_from("<I", buf, so + 16)[0]
                assert vsz <= 0x6320 <= rsz, f"Unexpected qcipcc .text sizes: vsz={vsz:#x}, rsz={rsz:#x}"
                struct.pack_into("<I", buf, so + 8, 0x6320)
                bumped = True
                break
        assert bumped, "Missing .text section in qcipcc8480.sys"

        return [(0x50BC, 0x50C4), (0x7270, 0x7318)]

    strip_and_patch_pe(
        src_sys,
        sys_p,
        "NP05J SM8750 EL1 qcipcc8480.sys v10.3 (SM8750 IPCC v2.x MPROC hwPhysIdx->eClient->DSDT slot lookup)",
        mutate_ipcc,
    )

    # Capstone-verify final signed PE + check zero svc/hvc/smc
    raw_final = sys_p.read_bytes()
    pe_chk = pefile.PE(data=raw_final, fast_load=False)
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    off_h = pe_chk.get_offset_from_rva(0x50BC)
    ins_h = list(md.disasm(raw_final[off_h : off_h + 8], 0x50BC))
    assert len(ins_h) == 2 and ins_h[0].mnemonic == "bl" and "#0x7270" in ins_h[0].op_str and ins_h[1].mnemonic == "nop", (
        f"qcipcc hook disasm mismatch: {ins_h}"
    )
    off_c = pe_chk.get_offset_from_rva(0x7270)
    ins_c = list(md.disasm(raw_final[off_c : off_c + 152], 0x7270))
    assert len(ins_c) == 38, f"Expected 38 cave insns, got {len(ins_c)}"
    assert raw_final[off_c + 152 : off_c + 168] == sm8750_lut, "SM8750 MPROC LUT mismatch at 0x7308"
    for w_lut in struct.unpack_from("<4I", raw_final, off_c + 152):
        assert (w_lut & 0xFFE0001F) not in (0xD4000001, 0xD4000002, 0xD4000003), f"Forbidden LUT word {w_lut:#x}"
    for sec in pe_chk.sections:
        if (sec.Characteristics & 0x20000000) != 0 and sec.SizeOfRawData > 0:
            s_off = sec.PointerToRawData
            s_sz = min(sec.Misc_VirtualSize, sec.SizeOfRawData) & ~3
            sec_name = sec.Name.rstrip(b"\x00")
            if sec_name == b".text":
                code_end_off = pe_chk.get_offset_from_rva(0x7308)
                s_sz = min(s_sz, code_end_off - s_off)
            for ins in md.disasm(raw_final[s_off : s_off + s_sz], sec.VirtualAddress):
                assert ins.mnemonic not in ("svc", "hvc", "smc"), f"Forbidden {ins.mnemonic} @ 0x{ins.address:X}"
    pe_chk.close()

    txt, enc, bom = read_inf_text(inf_p)
    assert re.search(r'"IdleInWorkingState"\s*,[^,\r\n]*,\s*0\b', txt), "qcipcc8480.inf missing IdleInWorkingState=0!"
    assert re.search(r"(?im)^StartType\s*=\s*3\b", txt), "qcipcc8480.inf missing StartType = 3!"
    txt, _ = set_driverver(txt, "12/12/2026,00685.13804.00010.00003")
    write_inf_text(inf_p, txt, enc, bom)
    cat_p = rebuild_dir_cat(pkg, inf_p)
    sha = hashlib.sha256(raw_final).hexdigest().upper()
    print(f"  [CAPSTONE OK] 0x50BC: bl #0x7270; nop | 38-insn cave @ 0x7270..0x7308 + 16B LUT @ 0x7308..0x7318 | 0 svc/hvc/smc")
    print(f"  [PASS] qcipcc8480 v685.13804.10.3 SHA256={sha} + {cat_p.name}")


def main() -> None:
    step0_sync_bt_and_uart()
    step1_sync_custom_drivers()
    step2_patch_qcsubsys()
    step3_sync_sensors_cdsp_ext()
    step4_patch_qcadsprpc()
    step5_patch_qcnspmcdm()
    step6_patch_acx_apo_and_crd_ext()
    step7_silence_audio_stream_logs()
    step8_stage2_4_6_hardening_and_autologgers()
    print("\n[DONE] optimize_sc8480_stack_v3.py completed all Stages 1-6 optimizations cleanly!")


if __name__ == "__main__":
    main()
