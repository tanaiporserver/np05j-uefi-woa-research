#!/usr/bin/env python3
"""
patch_qcbluetooth_peach.py — Binary-patch Qualcomm qcbluetooth8480.sys for NP05J SM8750
WCN7861 "Peach" Bluetooth (Product_ID = 0x0021, ROM_Version = 0x0200).

Root cause (100% binary-verified):
  - NP05J brhbtfw20.tlv header word 4 = 0x02000021 -> WCN7861 Peach reports Product_ID = 0x21.
  - qcbluetooth8480.sys checks 24+ chip-ID sites for 0x0a/0x10/0x13/0x15/0x19/0x20 (Cologne)
    with ZERO checks for 0x21 -> logs "Unknown chip" @ 0x140020a24 and never loads firmware or
    creates the Bluetooth radio PDO.

Exact single-site fix:
  - Hook VA 0x14001e530 (file off 0x1d930: `cmp w22, #8`, immediately before the ONLY store
    `str w22, [x20, #0x13cc]` of Product_ID in the entire driver) -> branch to unused zero-filled
    `.text` slack cave at VA 0x14007ab40 (file off 0x79f40, 20 bytes / 192 available):
        0x14007ab40: cmp  w22, #0x21       ; 710086df  WCN7861 Peach?
        0x14007ab44: b.ne +8               ; 54000041  skip if not 0x21
        0x14007ab48: mov  w22, #0x20       ; 52800416  remap Peach 0x21 -> Cologne 0x20
        0x14007ab4c: cmp  w22, #8          ; 710022df  displaced instruction (sets NZCV for 0x1e544)
        0x14007ab50: b    0x14001e534      ; 17fe8e79  return to `str w22, [x20, #0x13cc]`
  - Updates `.text` Misc_VirtualSize so CI/loader sees the cave, verifies 0 DVRT/reloc overlaps,
    recomputes PE CheckSum, leaf-signs (-st 1704067200), bumps DriverVer -> 12/08/2026,00685.13804.00030.00001,
    rebuilds full CatalogVersion 2.0 qcbluetooth8480.cat covering EVERY file in the folder, and
    syncs both Stage3 staging and the Desktop Driver Pack!
"""

import hashlib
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
STAGE3_BT = ROOT / "out" / "np05j_driver_staging" / "Stage3_WlanBtPcie" / "qcbluetooth8480_WHQL"
DESKTOP_BT = ROOT / "out" / "np05j_desktop_driver_pack_work" / "components" / "QC8750" / "Drivers" / "Bluetooth" / "Core"

sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))
from build_cat_v2 import build_signed_cat_v2, flat_sha256  # noqa: E402

HOOK_RVA = 0x1E530
CAVE_RVA = 0x7AB40
IMG_BASE = 0x140000000


def enc_b(src_rva: int, dst_rva: int) -> int:
    diff = dst_rva - src_rva
    assert diff % 4 == 0
    imm26 = (diff >> 2) & 0x03FFFFFF
    return 0x14000000 | imm26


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

    # Parse ARM64 DVRT if present in LoadConfig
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
            while pos + 16 <= end:
                sym, sz = struct.unpack_from("<QI", raw, pos)
                pos += 12
                if sz == 0:
                    break
                blk_end = pos + sz
                if sym == 3:  # IMAGE_DYNAMIC_RELOCATION_ARM64_KERNEL_IMPORT_CALL_TRANSFER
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
            for lo, hi in patched_ranges:
                for r in dvrt_rvas:
                    assert not (lo <= r < hi), f"DVRT overlap at RVA 0x{r:x} in [0x{lo:x}, 0x{hi:x})"
            print(f"[GUARD] qcbluetooth8480.sys: 0 overlaps vs {len(reloc_rvas)} relocs & {len(dvrt_rvas)} DVRT entries")


def main() -> None:
    sys_path = STAGE3_BT / "qcbluetooth8480.sys"
    inf_path = STAGE3_BT / "qcbluetooth8480.inf"
    cat_path = STAGE3_BT / "qcbluetooth8480.cat"
    assert sys_path.is_file() and inf_path.is_file(), f"Missing BT files in {STAGE3_BT}"

    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    orig_backup = BACKUP_DIR / "qcbluetooth8480.sys.orig"
    if not orig_backup.exists():
        shutil.copy2(sys_path, orig_backup)
        print(f"[BACKUP] Saved clean original -> {orig_backup}")

    root_crt = CERT_DIR / "np05j_testsign.crt"
    leaf_crt = CERT_DIR / "np05j_leaf.crt"
    leaf_key = CERT_DIR / "np05j_leaf.key"
    chain_pem = CERT_DIR / "np05j_leaf_chain.pem"
    for p in (root_crt, leaf_crt, leaf_key, chain_pem):
        assert p.is_file(), f"Missing cert file {p}"

    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        stripped = tdp / "qcbluetooth8480.stripped.sys"
        patched = tdp / "qcbluetooth8480.patched.sys"
        signed = tdp / "qcbluetooth8480.signed.sys"

        run_checked(["osslsigncode", "remove-signature", "-in", str(orig_backup), "-out", str(stripped)])
        data = bytearray(stripped.read_bytes())

        pe = pefile.PE(data=bytes(data), fast_load=False)
        assert pe.FILE_HEADER.Machine == 0xAA64, "Not ARM64 PE!"
        text_sec = pe.sections[0]
        assert text_sec.Name.startswith(b".text")
        hook_off = pe.get_offset_from_rva(HOOK_RVA)
        cave_off = pe.get_offset_from_rva(CAVE_RVA)
        assert cave_off >= text_sec.PointerToRawData + text_sec.Misc_VirtualSize
        assert cave_off + 20 <= text_sec.PointerToRawData + text_sec.SizeOfRawData

        check_dvrt_and_relocs(pe, [(HOOK_RVA, HOOK_RVA + 4), (CAVE_RVA, CAVE_RVA + 20)])

        # Verify expected original instruction at HOOK_RVA and zero cave
        orig_insn = struct.unpack_from("<I", data, hook_off)[0]
        assert orig_insn == 0x710022DF, f"Unexpected insn at 0x{HOOK_RVA:x}: 0x{orig_insn:08x}"
        assert data[cave_off : cave_off + 20] == b"\x00" * 20, "Cave is not zero!"

        cave_words = [
            0x710086DF,                      # cmp  w22, #0x21 (WCN7861 Peach Product_ID)
            0x54000041,                      # b.ne +8
            0x52800416,                      # mov  w22, #0x20 (Cologne -> loads clnbtfw20.tlv/clnbtnv20.bin)
            0x710022DF,                      # cmp  w22, #8 (displaced from 0x1e530)
            enc_b(CAVE_RVA + 16, HOOK_RVA + 4),  # b 0x14001e534 (str w22, [x20, #0x13cc])
        ]
        hook_word = enc_b(HOOK_RVA, CAVE_RVA)

        struct.pack_into("<I", data, hook_off, hook_word)
        for idx, w in enumerate(cave_words):
            struct.pack_into("<I", data, cave_off + idx * 4, w)

        # Extend .text Misc_VirtualSize to cover cave
        new_vsize = (CAVE_RVA - text_sec.VirtualAddress) + len(cave_words) * 4
        assert new_vsize <= text_sec.SizeOfRawData
        struct.pack_into("<I", data, text_sec.get_file_offset() + 8, new_vsize)

        # Disassemble & verify every patched instruction
        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        print(f"[PATCH] Hook @ 0x{IMG_BASE + HOOK_RVA:x}:")
        for ins in md.disasm(bytes(data[hook_off : hook_off + 8]), IMG_BASE + HOOK_RVA):
            print(f"  0x{ins.address:x}: {ins.mnemonic} {ins.op_str}")
        print(f"[PATCH] Cave @ 0x{IMG_BASE + CAVE_RVA:x}:")
        cave_insns = list(md.disasm(bytes(data[cave_off : cave_off + 20]), IMG_BASE + CAVE_RVA))
        assert len(cave_insns) == 5, f"Expected 5 cave insns, got {len(cave_insns)}"
        for ins in cave_insns:
            print(f"  0x{ins.address:x}: {ins.mnemonic} {ins.op_str}")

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
            "-n", "NP05J SM8750 WCN7861 Peach Patched qcbluetooth8480.sys",
            "-in", str(patched),
            "-out", str(signed),
        ])
        v_out = run_checked(["osslsigncode", "verify", "-CAfile", str(root_crt), "-in", str(signed)])
        assert "Jan  1 00:00:00 2024 GMT" in v_out
        pe3 = pefile.PE(str(signed), fast_load=False)
        assert pe3.verify_checksum()
        pe3.close()
        shutil.copy2(signed, sys_path)
        sha = hashlib.sha256(sys_path.read_bytes()).hexdigest()
        print(f"[SIGNED OK] {sys_path} ({sys_path.stat().st_size:,} B, SHA256={sha[:16]}...)")

    # Bump DriverVer in qcbluetooth8480.inf (UTF-16LE + CRLF)
    raw_inf = inf_path.read_bytes()
    has_bom = raw_inf.startswith(b"\xff\xfe")
    txt = raw_inf.decode("utf-16-le")
    new_lines = []
    bumped = False
    for line in txt.splitlines(keepends=True):
        s = line.lstrip("\ufeff").strip()
        if s.lower().startswith("driverver"):
            eol = "\r\n" if line.endswith("\r\n") else "\n"
            new_lines.append(f"DriverVer = 12/08/2026,00685.13804.00030.00001{eol}")
            bumped = True
        else:
            new_lines.append(line)
    assert bumped, "DriverVer line not found in qcbluetooth8480.inf!"
    out_bytes = "".join(new_lines).encode("utf-16-le")
    if has_bom and not out_bytes.startswith(b"\xff\xfe"):
        out_bytes = b"\xff\xfe" + out_bytes
    inf_path.write_bytes(out_bytes)
    print(f"[INF OK] Bumped DriverVer -> 12/08/2026,00685.13804.00030.00001 in {inf_path.name}")

    # Rebuild full CatalogVersion 2.0 qcbluetooth8480.cat covering ALL files in STAGE3_BT
    cat_entries = []
    for p in sorted(STAGE3_BT.iterdir()):
        if not p.is_file() or p.suffix.lower() == ".cat":
            continue
        cat_entries.append((p.name, str(p), False))
    hwids = [
        "acpi\\ven_qcom&dev_0f6b&subsys_nubi8750",
        "acpi\\qcom0f6b",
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

    # Sync updated .sys, .inf, .cat to Desktop Driver Pack
    if DESKTOP_BT.is_dir():
        for fn in ("qcbluetooth8480.sys", "qcbluetooth8480.inf", "qcbluetooth8480.cat"):
            shutil.copy2(STAGE3_BT / fn, DESKTOP_BT / fn)
        print(f"[SYNC OK] Synced qcbluetooth8480 (.sys/.inf/.cat) -> {DESKTOP_BT}")


if __name__ == "__main__":
    main()
