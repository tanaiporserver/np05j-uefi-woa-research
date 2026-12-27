#!/usr/bin/env python3
"""
patch_qcwlan_peach.py — Complete SM8750 FastConnect 7900 (WCN7861 Peach v2.0,
PCI\\VEN_17CB&DEV_110E) patcher for Qualcomm qcwlancol8480.sys + qcwlancol8480.inf
+ Peach v2.0 firmware + CatalogVersion 2.0 qcwlancol8480.cat.

Binary patches applied cleanly to pristine SC8480XP qcwlancol8480.sys (v685.13804.40.10):
  .text (3 sites):
    1. hif_get_device_type      (RVA 0x1C6C4C): b.eq QCA7880 (0x1C6CEC) -> b.eq QCC2072 (0x1C6CC4)
       Maps PCI 0x110E to target_type=0x25, hif_type=0x2A ("QCC2072") cleanly.
    2. QMI_WLANFW_HOST_CAP_REQ  (RVA 0x172250): b.eq 0x1107 branch (0x172274) -> b.eq 0x1112 Peach branch (0x172260)
       Sends QCC2072/Peach Host Cap struct ([sp+0x153]=1, 0x0001000101010020).
    3. Recovery case 2 (PLDR)   (RVA 0x050578): b.eq PLDR (0x050618) -> b.eq case 4 in-place SSR (0x0505E4)
       Prevents ACPI _PR0/_PR3 PLDR link-drop/hang on SM8750 EL1.

  .data (18 config defaults, resolved dynamically via UTF-16LE name pointer + 0x18):
    L1ssControlVaule      0x00000000 -> 0x40A02800 (fixes FW _pcielp_init PANIC)
    ASPMValue             0x00000000 -> 0x00000048
    PCIEPolicy            0          -> 1
    RecoveryPolicy        2          -> 3
    ForceMHIHostReset     0          -> 1
    PcieLinkRetry         0          -> 1
    DumpFwInUePLDR        1          -> 0
    attachRetryCnt        1          -> 3
    attachMHIRetryCnt     1          -> 3
    DisableSocRetention   0          -> 1
    S0IdleEnable          1          -> 0
    S0D3ColdEnable        2          -> 0
    D3TimingOpEnable      1          -> 0
    wowEnable             1          -> 0
    IdlePowerSave         1          -> 0
    ProtocolPowerSave     1          -> 0
    LowPowerListenEnable  1          -> 0
    SlpmEventEnable       1          -> 0

Firmware files (all copied from NP05J extracted/firmware/modem/image/):
  - wlanfw20.mbn & wlanfw.bin  <- peach/amss20.bin (wlan_read_fw_image rewrites wlanfw.bin -> wlanfw20.mbn on hwVersion==2!)
  - tmel_peach_20.elf          <- tmel_peach_20.elf
  - phy_ucode20.elf & phy_ucode.elf <- peach/phy_ucode20.elf
  - aux_ucode20.elf & aux_ucode.elf <- peach/aux_ucode20.elf
  - Data20.msc & Data.msc      <- peach/Data20.msc
  - qdss_trace_config_v2.cfg   <- peach/qdss_trace_config_v2.cfg
  - qdss_trace_config_v1.cfg   <- peach/qdss_trace_config_v1.cfg
  - regdb.bin                  <- peach/regdb.bin
  - bdwlan.elf + bdwlan.e01..e40 (plus bdwlan.e08 = bdwlan.elf)
"""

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
ORIG_DIR = ROOT / "extracted" / "hp_sc8480" / "unpacked" / "sp171771" / "src" / "Driver" / "qcwlancol8480_Enable_WHQL"
FW_ROOT = ROOT / "extracted" / "firmware" / "modem" / "image"
PEACH_FW = FW_ROOT / "peach"
PEACH_FW_V51 = Path("/home/antigravity/.gemini/jetski/brain/v1/default/jetski_remote_agents_3p_devbox/1bd869ce-b307-47fd-81b4-1a0b1c220d26/scratch/raw_decompile/firmware_blobs/pil/peach")

STAGE3_WLAN = ROOT / "out" / "np05j_driver_staging" / "Stage3_WlanBtPcie" / "qcwlancol8480_Enable_WHQL"
DESKTOP_WLAN = ROOT / "out" / "np05j_desktop_driver_pack_work" / "components" / "QC8750" / "Drivers" / "WLAN" / "COL"
PATCHKIT_SYS = ROOT / "out" / "patchkit_built" / "qcwlancol8480.sys"

sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))
from build_cat_v2 import build_signed_cat_v2, flat_sha256  # noqa: E402

IMG_BASE = 0x140000000
ORIG_SYS_SHA256 = "360c44179efe9ee7dc9c773b7b5e8baf6e718f61858f90ef8d3e068da98c1302"
DRIVER_VER = "12/12/2026,00685.13804.00040.00016"

# 3 .text branch redirects (RVA, expected_orig_word, target_rva, description)
TEXT_PATCHES = [
    (
        "hif_get_device_type_110e_to_qcc2072",
        0x1C6C4C,
        0x54000500,  # b.eq #0x1401c6cec (QCA7880)
        0x1C6CC4,    # QCC2072 (target=0x25, hif=0x2a)
    ),
    (
        "qmi_host_cap_req_110e_to_1112",
        0x172250,
        0x54000120,  # b.eq #0x140172274 (0x1107 branch)
        0x172260,    # 0x1112 QCC2072/Peach branch
    ),
    (
        "recovery_case2_pldr_to_case4_attempt_restart",
        0x050578,
        0x54000500,  # b.eq #0x140050618 (PLDR)
        0x0505DC,    # case 4 in-place SSR (mov w2, #1 = WdfDeviceFailedAttemptRestart)
    ),
]

# Direct 32-bit instruction overrides (id, rva, expected_orig_word, new_word, expected_mnemonic)
WORD_PATCHES = [
    ("nop_pldr_caller_0486d4",    0x0486D4, 0x94045671, 0xD503201F, "nop"),
    ("nop_pldr_caller_146bdc",    0x146BDC, 0x94005D2F, 0xD503201F, "nop"),
    # wlfw_get_bdf @ 0x140170E80: match NP05J Peach PCI DeviceID 0x110E (instead of SC8480XP 0x1112)
    # so calibrated bdwlan.e%02x ELF board data loads on PCI\VEN_17CB&DEV_110E&SUBSYS_*17CB!
    ("wlfw_get_bdf_1112_to_110e", 0x170E80, 0x52822249, 0x528221C9, "mov"),
]

# .data config table defaults (UTF-16LE key name, expected_orig_default, new_default)
# Keep DisableSocRetention=0, IdlePowerSave=1, ProtocolPowerSave=1, LowPowerListenEnable=1 at pristine in-D0 PS defaults!
# Keep PCIe ASPM OFF (PCIEPolicy=1, ASPMValue=0x48) for SM8750 EL1 stability without qcppx8480.
# PerfOpt v2.0: enable HW 64KB TCP LSOv2/TSO (enableTsoOffload=1), HW RSC, max dpBudget/NbufPoolCnt/RxBufferBudget,
# and silence hot-path throughput/datapath debug prints + unused ACPI band-edge queries.
DATA_DEFAULTS = [
    ("L1ssControlVaule",     0x00000000, 0x40A02800),
    ("ASPMValue",            0x00000000, 0x00000048),
    ("PCIEPolicy",           0,          1),
    ("RecoveryPolicy",       2,          3),
    ("ForceMHIHostReset",    0,          1),
    ("PcieLinkRetry",        0,          1),
    ("DumpFwInUePLDR",       1,          0),
    ("attachRetryCnt",       1,          3),
    ("attachMHIRetryCnt",    1,          3),
    ("S0IdleEnable",         1,          0),
    ("S0D3ColdEnable",       2,          0),
    ("D3TimingOpEnable",     1,          0),
    ("wowEnable",            1,          0),
    ("SlpmEventEnable",      1,          0),
    ("qdssTraceEnable",      1,          0),
    ("AcpiBiosSarEnable",    1,          0),
    ("AcpiTxPowerEnable",    1,          0),
    ("enableSAR2DPPRead",    1,          0),
    ("AcpiBandEdgeEnable",   1,          0),
    ("enableTsoOffload",     0,          1),
    ("enableRscOffload",     0,          1),
    ("RxBufferBudget",       0x00000C00, 0x00001000),
    ("dpBudget",             0x00000400, 0x00000800),
    ("NbufPoolCnt",          0x000001C4, 0x00000400),
    ("dataTputPrint",        1,          0),
    ("dataPathPrintLevel",   3,          0),
]


def enc_beq(src_rva: int, dst_rva: int) -> int:
    diff = dst_rva - src_rva
    assert diff % 4 == 0
    imm19 = diff >> 2
    assert -(1 << 18) <= imm19 < (1 << 18)
    return 0x54000000 | ((imm19 & 0x7FFFF) << 5) | 0x0  # cond=0 (EQ)


def run_checked(cmd: list[str]) -> str:
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        print(f"[FAIL] {' '.join(cmd)}", file=sys.stderr)
        print(res.stdout, file=sys.stderr)
        print(res.stderr, file=sys.stderr)
        sys.exit(res.returncode)
    return res.stdout + res.stderr


def check_dvrt_and_relocs(pe: pefile.PE, patched_ranges: list[tuple[int, int]]) -> None:
    reloc_rvas = set()
    if hasattr(pe, "DIRECTORY_ENTRY_BASERELOC"):
        for blk in pe.DIRECTORY_ENTRY_BASERELOC:
            for e in blk.entries:
                reloc_rvas.add(e.rva)
    for lo, hi in patched_ranges:
        for r in reloc_rvas:
            assert not (lo <= r < hi), f"Reloc overlap at RVA 0x{r:x} in [0x{lo:x}, 0x{hi:x})"

    dvrt_count = 0
    if hasattr(pe, "DIRECTORY_ENTRY_LOAD_CONFIG"):
        lc = pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct
        dvrt_sec = getattr(lc, "DynamicValueRelocTableSection", 0)
        dvrt_off = getattr(lc, "DynamicValueRelocTableOffset", 0)
        if dvrt_sec > 0 and dvrt_off > 0:
            sec = pe.sections[dvrt_sec - 1]
            raw_start = sec.PointerToRawData + dvrt_off
            raw = pe.__data__
            ver, tbl_size = struct.unpack_from("<II", raw, raw_start)
            assert ver == 1, f"Unexpected DVRT version {ver}"
            pos = raw_start + 8
            end = pos + tbl_size
            dvrt_rvas = []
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
                            off = entry & 0xFFF
                            if entry != 0:
                                dvrt_rvas.append(page_rva + off)
                            ep += 4
                        pos += page_sz
                pos = blk_end
            dvrt_count = len(dvrt_rvas)
            for lo, hi in patched_ranges:
                for r in dvrt_rvas:
                    assert not (lo <= r < hi), f"DVRT overlap at RVA 0x{r:x} in [0x{lo:x}, 0x{hi:x})"
    print(f"[GUARD] qcwlancol8480.sys: 0 overlaps vs {len(reloc_rvas)} relocs & {dvrt_count} DVRT entries")


def patch_sys(orig_sys: Path, out_sys: Path, root_crt: Path, chain_pem: Path, leaf_key: Path) -> None:
    orig_sha = hashlib.sha256(orig_sys.read_bytes()).hexdigest()
    assert orig_sha == ORIG_SYS_SHA256, f"Unexpected pristine qcwlancol8480.sys sha256: {orig_sha}"

    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        stripped = tdp / "qcwlancol8480.stripped.sys"
        patched = tdp / "qcwlancol8480.patched.sys"
        signed = tdp / "qcwlancol8480.signed.sys"

        run_checked(["osslsigncode", "remove-signature", "-in", str(orig_sys), "-out", str(stripped)])
        data = bytearray(stripped.read_bytes())

        pe = pefile.PE(data=bytes(data), fast_load=False)
        assert pe.FILE_HEADER.Machine == 0xAA64, "Not ARM64 PE!"
        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

        patched_ranges: list[tuple[int, int]] = []

        # 1) Apply 3 .text branch patches + direct WORD_PATCHES (NOP remaining PLDR callers)
        print("=== Applying .text Branch & Word Patches ===")
        for pid, rva, exp_word, dst_rva in TEXT_PATCHES:
            off = pe.get_offset_from_rva(rva)
            cur_word = struct.unpack_from("<I", data, off)[0]
            assert cur_word == exp_word, f"{pid} @ RVA 0x{rva:x}: expected 0x{exp_word:08x}, got 0x{cur_word:08x}"
            new_word = enc_beq(rva, dst_rva)
            before_ins = list(md.disasm(bytes(data[off : off + 4]), IMG_BASE + rva))[0]
            struct.pack_into("<I", data, off, new_word)
            after_ins = list(md.disasm(bytes(data[off : off + 4]), IMG_BASE + rva))[0]
            assert after_ins.mnemonic == "b.eq" and f"0x{IMG_BASE + dst_rva:x}" in after_ins.op_str
            patched_ranges.append((rva, rva + 4))
            print(
                f"  [TEXT] {pid:36s} @ RVA 0x{rva:06x}: "
                f"{before_ins.mnemonic} {before_ins.op_str} -> {after_ins.mnemonic} {after_ins.op_str} "
                f"(0x{cur_word:08x} -> 0x{new_word:08x})"
            )
        for pid, rva, exp_word, new_word, exp_mnem in WORD_PATCHES:
            off = pe.get_offset_from_rva(rva)
            cur_word = struct.unpack_from("<I", data, off)[0]
            assert cur_word == exp_word, f"{pid} @ RVA 0x{rva:x}: expected 0x{exp_word:08x}, got 0x{cur_word:08x}"
            before_ins = list(md.disasm(bytes(data[off : off + 4]), IMG_BASE + rva))[0]
            struct.pack_into("<I", data, off, new_word)
            after_ins = list(md.disasm(bytes(data[off : off + 4]), IMG_BASE + rva))[0]
            assert after_ins.mnemonic == exp_mnem
            patched_ranges.append((rva, rva + 4))
            print(
                f"  [WORD] {pid:36s} @ RVA 0x{rva:06x}: "
                f"{before_ins.mnemonic} {before_ins.op_str} -> {after_ins.mnemonic} {after_ins.op_str} "
                f"(0x{cur_word:08x} -> 0x{new_word:08x})"
            )

        # 2) Apply .data config default patches
        print("=== Applying .data Config Defaults ===")
        data_sec = [s for s in pe.sections if s.Name.startswith(b".data")][0]
        d_start = data_sec.PointerToRawData
        d_end = d_start + data_sec.SizeOfRawData
        raw_ro = bytes(data)

        for name, exp_old, new_val in DATA_DEFAULTS:
            wname = (name + "\x00").encode("utf-16-le")
            pos = 0
            hits = []
            while True:
                idx = raw_ro.find(wname, pos)
                if idx == -1:
                    break
                va = IMG_BASE + pe.get_rva_from_offset(idx)
                pat = struct.pack("<Q", va)
                dpos = d_start
                while True:
                    didx = raw_ro.find(pat, dpos, d_end)
                    if didx == -1:
                        break
                    hits.append(didx)
                    dpos = didx + 8
                pos = idx + 2
            assert len(hits) == 1, f"{name}: expected 1 .data descriptor hit, got {len(hits)}"
            didx = hits[0]
            def_off = didx + 0x18
            cur_def, min_v, max_v = struct.unpack_from("<QQQ", data, def_off)
            assert cur_def == exp_old, f"{name}: expected default 0x{exp_old:x}, got 0x{cur_def:x}"
            assert min_v <= new_val <= max_v, f"{name}: new_val 0x{new_val:x} outside [0x{min_v:x}, 0x{max_v:x}]"
            struct.pack_into("<Q", data, def_off, new_val)
            def_rva = pe.get_rva_from_offset(def_off)
            patched_ranges.append((def_rva, def_rva + 8))
            print(
                f"  [DATA] {name:24s} @ off 0x{def_off:06x} (RVA 0x{def_rva:06x}): "
                f"0x{cur_def:08x} -> 0x{new_val:08x}  [range 0x{min_v:x}..0x{max_v:x}]"
            )

        check_dvrt_and_relocs(pe, patched_ranges)
        pe.close()

        pe2 = pefile.PE(data=bytes(data), fast_load=False)
        pe2.OPTIONAL_HEADER.CheckSum = pe2.generate_checksum()
        pe2.write(str(patched))
        pe2.close()

        run_checked([
            "osslsigncode", "sign",
            "-certs", str(chain_pem),
            "-key", str(leaf_key),
            "-h", "sha256",
            "-st", "1704067200",
            "-n", "NP05J SM8750 WCN7861 Peach v2.0 qcwlancol8480.sys v40.16 (BDF-110E + FW.51)",
            "-in", str(patched),
            "-out", str(signed),
        ])
        v_out = run_checked(["osslsigncode", "verify", "-CAfile", str(root_crt), "-in", str(signed)])
        assert "Jan  1 00:00:00 2024 GMT" in v_out
        pe3 = pefile.PE(str(signed), fast_load=False)
        assert pe3.verify_checksum()
        pe3.close()
        shutil.copy2(signed, out_sys)
        sha = hashlib.sha256(out_sys.read_bytes()).hexdigest()
        print(f"[SIGNED OK] {out_sys} ({out_sys.stat().st_size:,} B, SHA256={sha[:16]}...)")


def stage_peach_firmware(target_dir: Path) -> None:
    print("=== Staging NP05J Peach v2.0 Firmware Files (.51 Core + NP05J BDFs) ===")
    dead_tmel = target_dir / "tmel_peach_20.elf"
    if dead_tmel.exists():
        dead_tmel.unlink()
        print("  [PRUNE] Removed unused tmel_peach_20.elf")
    fw_core = PEACH_FW_V51 if (PEACH_FW_V51 / "amss20.bin").is_file() else PEACH_FW
    fw_map = [
        # Both *20.* (used when hwVersion==2) and base names (fallback) -> Peach v2.0 (.51)
        (fw_core / "amss20.bin",                 "wlanfw20.mbn"),
        (fw_core / "amss20.bin",                 "wlanfw.bin"),
        (fw_core / "phy_ucode20.elf",            "phy_ucode20.elf"),
        (fw_core / "phy_ucode20.elf",            "phy_ucode.elf"),
        (fw_core / "aux_ucode20.elf",            "aux_ucode20.elf"),
        (fw_core / "aux_ucode20.elf",            "aux_ucode.elf"),
        (fw_core / "Data20.msc",                 "Data20.msc"),
        (fw_core / "Data20.msc",                 "Data.msc"),
        (fw_core / "qdss_trace_config_v2.cfg",   "qdss_trace_config_v2.cfg"),
        (fw_core / "qdss_trace_config_v1.cfg",   "qdss_trace_config_v1.cfg"),
        (fw_core / "regdb.bin",                  "regdb.bin"),
        (PEACH_FW / "bdwlan.elf",                "bdwlan.elf"),
        (PEACH_FW / "bdwlan.elf",                "bdwlan.e08"),
    ]
    for src, dst_name in fw_map:
        assert src.is_file(), f"Missing source firmware {src}"
        dst = target_dir / dst_name
        shutil.copy2(src, dst)
        src_lbl = f"peach_v51/{src.name}" if src.parent == PEACH_FW_V51 else str(src.relative_to(FW_ROOT))
        print(f"  [FW] {dst_name:28s} <- {src_lbl} ({dst.stat().st_size:,} B)")

    # Copy all bdwlan.e* from peach/
    e_cnt = 0
    for bdf in sorted(PEACH_FW.glob("bdwlan.e*")):
        if bdf.name == "bdwlan.elf":
            continue
        shutil.copy2(bdf, target_dir / bdf.name)
        e_cnt += 1
    print(f"  [FW] Synced {e_cnt} bdwlan.e* board data files (+ bdwlan.e08)")


def patch_inf(inf_path: Path, driver_dir: Path) -> None:
    print("=== Patching qcwlancol8480.inf (UTF-16LE + CRLF) ===")
    raw = inf_path.read_bytes()
    has_bom = raw.startswith(b"\xff\xfe")
    txt = raw.decode("utf-16-le")
    if txt.startswith("\ufeff"):
        txt = txt[1:]
    # Normalize to \n while editing, then convert to \r\n at write
    txt = txt.replace("\r\n", "\n")

    # Fix missing closing quote typo on 11b string, fix TxBfeeEnable REG_DWORD string typo ("1" -> 1),
    # and disable WiFiDriverIHVSession Autologger
    txt = re.sub(
        r'(?m)^(\s*11b\s*=\s*"02 - 11b)\s*$',
        r'\1"',
        txt,
    )
    txt = re.sub(
        r'(?im)^(HKR,\s*,\s*TxBfeeEnable,\s*0x00010001,\s*)"1"',
        r'\g<1>1',
        txt,
    )
    txt = re.sub(
        r'(?ms)(\[QcWlan\.AddWifiIHVAutologger\.provider\]\n)Enabled\s*=\s*1\nEnableLevel\s*=\s*2',
        r'\g<1>Enabled=0\nEnableLevel=0',
        txt,
    )

    # 1) Bump DriverVer
    txt, n_ver = re.subn(
        r"(?im)^DriverVer\s*=.*$",
        f"DriverVer = {DRIVER_VER}",
        txt,
        count=1,
    )
    assert n_ver == 1, "DriverVer line not found!"

    # 1b) Enable 4-queue Multi-Core RSS by default & align Ndi\params\*RssBaseProcNumber Default -> "2"
    #     (keeps RSS queues cleanly on SM8750 Performance cores 2..5 instead of Prime cores 6..7)
    txt = re.sub(
        r'(?im)^(HKR,\s*Ndi\\Params\\\*RSS,\s*default,\s*0,\s*)"0"',
        r'\1"1"',
        txt,
    )
    txt = re.sub(
        r'(?im)^(HKR,\s*Ndi\\params\\\*RssBaseProcNumber,\s*Default,\s*0,\s*)"4"',
        r'\1"2"',
        txt,
    )

    # 2) Replace existing 110E HWID mappings with full 4-entry QcWlan_Peach.ndi mapping
    peach_hwids = (
        ";NP05J SM8750 FastConnect 7900 / WCN7861 (Peach v2.0)\n"
        "%QcWlan.DeviceDesc.NP05J%       = QcWlan_Peach.ndi,                    PCI\\VEN_17CB&DEV_110E&SUBSYS_110E17CB&REV_01\n"
        "%QcWlan.DeviceDesc.NP05J%       = QcWlan_Peach.ndi,                    PCI\\VEN_17CB&DEV_110E&SUBSYS_110E17CB\n"
        "%QcWlan.DeviceDesc.NP05J%       = QcWlan_Peach.ndi,                    PCI\\VEN_17CB&DEV_110E&SUBSYS_010817CB\n"
        "%QcWlan.DeviceDesc.NP05J%       = QcWlan_Peach.ndi,                    PCI\\VEN_17CB&DEV_110E\n"
    )
    # Remove any prior 110E lines and insert cleanly right before %QcWlan.DeviceDesc.2072%
    lines = [
        l for l in txt.split("\n")
        if "DEV_110E" not in l.upper() and ";NP05J SM8750 FastConnect 7900" not in l
    ]
    txt = "\n".join(lines)
    marker_2072 = "%QcWlan.DeviceDesc.2072%"
    assert marker_2072 in txt, "Marker %QcWlan.DeviceDesc.2072% not found!"
    txt = txt.replace(marker_2072, peach_hwids + marker_2072, 1)

    # 3) Remove any prior QcWlan_Peach / Peach_WDF / Peach_7900 blocks if re-running idempotently
    txt = re.sub(
        r"(?ms)^;;Start of NP05J Peach section\n.*?^;;End of NP05J Peach section\n?",
        "",
        txt,
    )
    txt = re.sub(
        r"(?ms)^;;Start of NP05J Peach Regs\n.*?^;;End of NP05J Peach Regs\n?",
        "",
        txt,
    )

    peach_ndi_block = """\
;;Start of NP05J Peach section
[QcWlan_Peach.ndi.NTARM64]
Characteristics = 0x84
BusType         = 5
AddReg          = QcWlan_os63.reg, QcWlan11n.reg, roam.reg, wmmac.reg, enableLegacyBurst.reg, FileName.reg, TxBf.reg, lso.reg, rsc.reg, ReceiveSideScaling.reg, checksumOffload.reg, Peach_7900.reg
CopyFiles       = QcWlan.CopyFiles, QcWlanFWFile.CopyFiles, QcWlan_BD_QCC2072.CopyFiles
*IfType         = 71        ; IF_TYPE_IEEE80211
*MediaType      = 16        ; NdisMediumNative802_11
*PhysicalMediaType = 9      ; NdisPhysicalMediumNative802_11
NumberOfNetworkInterfaces   = 5; For WIFI DIRECT DEVICE AND ROLE ADAPTER
*IfConnectorPresent     = 1
*ConnectionType         = 1     ; NET_IF_CONNECTION_DEDICATED
*DirectionType          = 0     ; NET_IF_DIRECTION_SENDRECEIVE
*AccessType             = 2     ; NET_IF_ACCESS_BROADCAST
*HardwareLoopback       = 0     ; false

Include         = machine.inf

[QcWlan_Peach.ndi.NTARM64.Wdf]
KmdfService = qcwlan, wdf

[QcWlan_Peach.ndi.NTARM64.Services]
AddService = qcwlan, 2, QcWlan.Service, QcWlan.EventLog

[QcWlan_Peach.ndi.NTARM64.Events]
AddEventProvider=%GUIDQcWlan%, QcWlan.AddPublisher
UpdateAutoLogger=EventLog-System,QcWlan.AddSystemEventlogger

[QcWlan_Peach.ndi.NTARM64.HW]
AddReg  = MSI.reg, Peach_WDF.reg, DIOSD.reg
; SM8750 EL1: intentionally omit PciASPMOptIn.HW / PciD3ColdSupported.HW (no ACPI _PR0/_PR3)
;;End of NP05J Peach section

"""
    marker_qcc = ";;Start of QCC2072 section"
    assert marker_qcc in txt, "Marker ;;Start of QCC2072 section not found!"
    txt = txt.replace(marker_qcc, peach_ndi_block + marker_qcc, 1)

    peach_regs_block = """\
;;Start of NP05J Peach Regs
[Peach_WDF.reg]
HKR, "WDF", "WdfDirectedPowerTransitionEnable", 0x00010001, 0

[Peach_7900.reg]
HKR, , L1ssControlVaule,      0x00010001, 0x40A02800
HKR, , ASPMValue,             0x00010001, 0x00000048
HKR, , PCIEPolicy,            0x00010001, 1
HKR, , DisableL1ssDuringDownload, 0x00010001, 1
HKR, , *RSS,                  0,          "1"
HKR, , *NumRSSQueues,         0,          "4"
HKR, , *RSSProfile,           0,          "4"
HKR, , *RssBaseProcNumber,    0,          "2"
HKR, , enableTsoOffload,      0x00010001, 1
HKR, , enableRscOffload,      0x00010001, 1
HKR, , RxBufferBudget,        0x00010001, 0x00001000
HKR, , dpBudget,              0x00010001, 0x00000800
HKR, , NbufPoolCnt,           0x00010001, 0x00000400
HKR, , dataTputPrint,         0x00010001, 0
HKR, , dataPathPrintLevel,    0x00010001, 0
HKR, , RecoveryPolicy,        0x00010001, 3
HKR, , ForceMHIHostReset,     0x00010001, 1
HKR, , PcieLinkRetry,         0x00010001, 1
HKR, , DumpFwInUePLDR,        0x00010001, 0
HKR, , attachRetryCnt,        0x00010001, 3
HKR, , attachMHIRetryCnt,     0x00010001, 3
HKR, , DisableSocRetention,   0x00010001, 0
HKR, , S0IdleEnable,          0x00010001, 0
HKR, , S0D3ColdEnable,        0x00010001, 0
HKR, , D3TimingOpEnable,      0x00010001, 0
HKR, , wowEnable,             0x00010001, 0
HKR, , IdlePowerSave,         0x00010001, 1
HKR, , ProtocolPowerSave,     0x00010001, 1
HKR, , LowPowerListenEnable,  0x00010001, 1
HKR, , SlpmEventEnable,       0x00010001, 0
HKR, , qdssTraceEnable,       0x00010001, 0
HKR, , AcpiBiosSarEnable,     0x00010001, 0
HKR, , AcpiTxPowerEnable,     0x00010001, 0
HKR, , enableSAR2DPPRead,     0x00010001, 0
HKR, , AcpiBandEdgeEnable,    0x00010001, 0
HKR, , PnPCapabilities,       0x00010001, 0x00000018
HKR, , *IdleRestriction,      0,          "0"
HKR, , *WakeOnMagicPacket,    0,          "0"
HKR, , *WakeOnPattern,        0,          "0"
HKR, , *PMARPOffload,         0,          "0"
HKR, , *PMNSOffload,          0,          "0"
HKR, , *PMWiFiRekeyOffload,   0,          "0"
;;End of NP05J Peach Regs

"""
    marker_wdf = "[WDF.reg]"
    assert marker_wdf in txt, "Marker [WDF.reg] not found!"
    txt = txt.replace(marker_wdf, peach_regs_block + marker_wdf, 1)

    # 4) Ensure Peach v2.0 firmware files are in [QcWlanFWFile.CopyFiles] and [SourceDisksFiles] (without tmel_peach_20.elf)
    extra_fw_files = [
        "wlanfw20.mbn",
        "phy_ucode20.elf",
        "aux_ucode20.elf",
        "Data20.msc",
        "qdss_trace_config_v2.cfg",
    ]
    # Insert into [QcWlanFWFile.CopyFiles]
    m_cf = re.search(r"(?ms)^(\[QcWlanFWFile\.CopyFiles\]\n)(.*?)(\n\[)", txt)
    assert m_cf, "[QcWlanFWFile.CopyFiles] not found!"
    cf_body = m_cf.group(2)
    cf_lines = [l for l in cf_body.split("\n") if l.strip() and "tmel_peach_20.elf" not in l.lower()]
    existing_cf = {l.split(",")[0].strip().lower() for l in cf_lines}
    for fn in extra_fw_files:
        if fn.lower() not in existing_cf:
            cf_lines.append(f"{fn},,,2")
    new_cf = m_cf.group(1) + "\n".join(cf_lines) + "\n" + m_cf.group(3)
    txt = txt[: m_cf.start()] + new_cf + txt[m_cf.end() :]

    # Insert into [SourceDisksFiles]
    m_sdf = re.search(r"(?ms)^(\[SourceDisksFiles\]\n)(.*?)(\n\[)", txt)
    assert m_sdf, "[SourceDisksFiles] not found!"
    sdf_body = m_sdf.group(2)
    sdf_lines = [l for l in sdf_body.split("\n") if l.strip() and "tmel_peach_20.elf" not in l.lower()]
    existing_sdf = {l.split("=")[0].strip().lower() for l in sdf_lines}
    for fn in extra_fw_files:
        if fn.lower() not in existing_sdf:
            sdf_lines.append(f"{fn:36s}= 1,,")
    new_sdf = m_sdf.group(1) + "\n".join(sdf_lines) + "\n" + m_sdf.group(3)
    txt = txt[: m_sdf.start()] + new_sdf + txt[m_sdf.end() :]

    # Verify EVERY file referenced in [SourceDisksFiles] actually exists in driver_dir!
    m_sdf2 = re.search(r"(?ms)^\[SourceDisksFiles\]\n(.*?)\n\[", txt)
    assert m_sdf2
    referenced = []
    for line in m_sdf2.group(1).splitlines():
        s = line.strip()
        if not s or s.startswith(";"):
            continue
        fn = s.split("=")[0].strip()
        referenced.append(fn)
        assert (driver_dir / fn).is_file(), f"INF references missing file: {driver_dir / fn}"
    print(f"[INF GUARD] All {len(referenced)} files in [SourceDisksFiles] verified present on disk!")

    out_bytes = ("\ufeff" if has_bom else "") + txt.replace("\n", "\r\n")
    inf_path.write_bytes(out_bytes.encode("utf-16-le"))
    print(f"[INF OK] Updated {inf_path.name} -> DriverVer={DRIVER_VER} ({inf_path.stat().st_size:,} B)")


def main() -> None:
    orig_sys = ORIG_DIR / "qcwlancol8480.sys"
    assert orig_sys.is_file(), f"Missing pristine {orig_sys}"
    assert STAGE3_WLAN.is_dir(), f"Missing {STAGE3_WLAN}"

    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    orig_backup = BACKUP_DIR / "qcwlancol8480.sys.orig"
    if not orig_backup.exists():
        shutil.copy2(orig_sys, orig_backup)
        print(f"[BACKUP] Saved clean original -> {orig_backup}")

    root_crt = CERT_DIR / "np05j_testsign.crt"
    leaf_crt = CERT_DIR / "np05j_leaf.crt"
    leaf_key = CERT_DIR / "np05j_leaf.key"
    chain_pem = CERT_DIR / "np05j_leaf_chain.pem"
    for p in (root_crt, leaf_crt, leaf_key, chain_pem):
        assert p.is_file(), f"Missing cert file {p}"

    sys_path = STAGE3_WLAN / "qcwlancol8480.sys"
    inf_path = STAGE3_WLAN / "qcwlancol8480.inf"
    cat_path = STAGE3_WLAN / "qcwlancol8480.cat"

    # 1) Patch & sign qcwlancol8480.sys from pristine original
    patch_sys(orig_backup, sys_path, root_crt, chain_pem, leaf_key)

    # 2) Stage all NP05J Peach v2.0 firmware files
    stage_peach_firmware(STAGE3_WLAN)

    # 3) Patch qcwlancol8480.inf cleanly
    patch_inf(inf_path, STAGE3_WLAN)

    # 4) Rebuild CatalogVersion 2.0 qcwlancol8480.cat covering EVERY file in STAGE3_WLAN
    cat_entries = []
    for p in sorted(STAGE3_WLAN.iterdir()):
        if not p.is_file() or p.suffix.lower() == ".cat":
            continue
        cat_entries.append((p.name, str(p), p.suffix.lower() in (".sys", ".dll", ".exe")))

    hwids = [
        "pci\\ven_17cb&dev_110e&subsys_110e17cb&rev_01",
        "pci\\ven_17cb&dev_110e&subsys_110e17cb",
        "pci\\ven_17cb&dev_110e&subsys_010817cb",
        "pci\\ven_17cb&dev_110e",
        "pci\\ven_17cb&dev_1112&subsys_111017cb&rev_01",
    ]
    build_signed_cat_v2(
        cat_entries,
        hwids,
        str(cat_path),
        str(leaf_crt),
        str(leaf_key),
        str(root_crt),
    )
    cat_v = run_checked(["osslsigncode", "verify", "-CAfile", str(root_crt), "-in", str(cat_path)])
    assert "Jan  1 00:00:00 2024 GMT" in cat_v
    run_checked(["osslsigncode", "verify", "-CAfile", str(root_crt), "-catalog", str(cat_path), "-in", str(sys_path)])
    assert flat_sha256(str(inf_path)) in cat_path.read_bytes()
    print(f"[CAT OK] Verified {len(cat_entries)}-file CatalogVersion 2.0 {cat_path} ({cat_path.stat().st_size:,} B)")

    # 5) Sync to patchkit_built and Desktop Driver Pack
    if PATCHKIT_SYS.parent.is_dir():
        shutil.copy2(sys_path, PATCHKIT_SYS)
        print(f"[SYNC OK] Synced -> {PATCHKIT_SYS}")
    if DESKTOP_WLAN.is_dir():
        for p in STAGE3_WLAN.iterdir():
            if p.is_file():
                shutil.copy2(p, DESKTOP_WLAN / p.name)
        print(f"[SYNC OK] Synced {len(list(STAGE3_WLAN.iterdir()))} files -> {DESKTOP_WLAN}")


if __name__ == "__main__":
    main()
