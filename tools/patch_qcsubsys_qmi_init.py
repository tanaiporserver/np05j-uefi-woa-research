#!/usr/bin/env python3
"""
patch_qcsubsys_qmi_init.py — Fixes IRQL_NOT_LESS_OR_EQUAL (0xA) BSOD in qcsubsys8480.sys!

Root cause (100% minidump-verified from 040124-7437-01.dmp):
  - Call stack: Wdf01000 -> qcsubsys8480+0x12a904 -> +0x185b0 -> qmi_client_init_instance (+0x56308)
    -> qmi_client_get_any_service (+0x560f4) -> qmi_client_get_service_list (+0x55f8c)
    -> KeWaitForSingleObject(&g_qmi_cci_mutex [0x14008eb38]) -> ntoskrnl+0x2582bc NULL deref at DISPATCH_LEVEL!
  - qmi_cci_init (0x140053090), which calls KeInitializeMutex(0x14008e908) & KeInitializeMutex(0x14008eb38)
    and sets g_qmi_cci_inited (0x14008fb6c) = 1, is ONLY called at 0x1400564cc when an IPC Router
    transport registers. If ADSS/CDSS calls qmi_client_init_instance before transport registration,
    g_qmi_cci_mutex (0x14008eb38) is still all-zero BSS -> instant BugCheck 0xA!

Exact surgical fix (24 bytes in .text tail slack @ 0x140064bc0, 0 DVRT/reloc overlaps):
  - Hook DriverEntry @ 0x14005f784 (`bl #0x14005f798`) -> `bl #0x140064bc0`:
      0x140064bc0: stp x29, x30, [sp, #-0x20]!
      0x140064bc4: stp x0,  x1,  [sp, #0x10]
      0x140064bc8: bl  #0x140053090   ; qmi_cci_init() (idempotent, initializes both mutexes!)
      0x140064bcc: ldp x0,  x1,  [sp, #0x10]
      0x140064bd0: ldp x29, x30, [sp], #0x20
      0x140064bd4: b   #0x14005f798   ; tail-call FxDriverEntryWorker(DriverObject, RegistryPath)
  - Preserves existing EL1 MsHyperV=0 bypass at 0x145ec4 (`mov w8, #0`).
  - Recomputes PE CheckSum, leaf-signs (-st 1704067200), bumps DriverVer to
    12/08/2026,00685.13804.00070.00001, and rebuilds signed CatalogVersion 2.0 qcsubsys8480.cat.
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
STAGE4_SUBSYS = ROOT / "out" / "np05j_driver_staging" / "Stage4_SubsysPilAudioPower" / "qcsubsys8480"

sys.path.insert(0, str(ROOT / "tools" / "patchkit"))
sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))
from np05j_patchkit import parse_pe_protected_ranges  # noqa: E402
from build_cat_v2 import build_signed_cat_v2  # noqa: E402

IMG_BASE = 0x140000000
HOOK_RVA = 0x5F784
TARGET_WORKER_RVA = 0x5F798
QMI_CCI_INIT_RVA = 0x53090
CAVE_RVA = 0x64BC0
MSHYPERV_RVA = 0x145EC4


def enc_b(src: int, dst: int) -> int:
    diff = dst - src
    assert diff % 4 == 0 and abs(diff) < (1 << 27)
    return 0x14000000 | ((diff >> 2) & 0x03FFFFFF)


def enc_bl(src: int, dst: int) -> int:
    diff = dst - src
    assert diff % 4 == 0 and abs(diff) < (1 << 27)
    return 0x94000000 | ((diff >> 2) & 0x03FFFFFF)


def run_checked(cmd: list[str]) -> str:
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        print(f"[FAIL] {' '.join(cmd)}", file=sys.stderr)
        print(res.stdout, file=sys.stderr)
        print(res.stderr, file=sys.stderr)
        sys.exit(res.returncode)
    return res.stdout + res.stderr


def main() -> None:
    sys_path = STAGE4_SUBSYS / "qcsubsys8480.sys"
    inf_path = STAGE4_SUBSYS / "qcsubsys8480.inf"
    cat_path = STAGE4_SUBSYS / "qcsubsys8480.cat"
    assert sys_path.is_file() and inf_path.is_file()

    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    base_backup = BACKUP_DIR / "qcsubsys8480.sys.el1base"
    if not base_backup.exists():
        shutil.copy2(sys_path, base_backup)
        print(f"[BACKUP] Saved EL1 base -> {base_backup}")

    root_crt = CERT_DIR / "np05j_testsign.crt"
    leaf_crt = CERT_DIR / "np05j_leaf.crt"
    leaf_key = CERT_DIR / "np05j_leaf.key"
    chain_pem = CERT_DIR / "np05j_leaf_chain.pem"
    for p in (root_crt, leaf_crt, leaf_key, chain_pem):
        assert p.is_file(), f"Missing {p}"

    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        stripped = tdp / "qcsubsys8480.stripped.sys"
        patched = tdp / "qcsubsys8480.patched.sys"
        signed = tdp / "qcsubsys8480.signed.sys"

        run_checked(["osslsigncode", "remove-signature", "-in", str(base_backup), "-out", str(stripped)])
        raw_orig = stripped.read_bytes()
        data = bytearray(raw_orig)

        pe = pefile.PE(data=raw_orig, fast_load=False)
        assert pe.FILE_HEADER.Machine == 0xAA64
        text_sec = pe.sections[0]
        assert text_sec.Name.startswith(b".text")

        # Verify existing EL1 MsHyperV=0 patch is present
        mshv_off = pe.get_offset_from_rva(MSHYPERV_RVA)
        assert struct.unpack_from("<I", data, mshv_off)[0] == 0x52800008, "EL1 MsHyperV=0 patch missing!"

        # Zero-overlap guard vs DVRT, relocs, fothk, IAT
        prot = parse_pe_protected_ranges(pe, raw_orig)
        all_p = prot["dvrt_ranges"] + prot["reloc_ranges"] + prot["fothk_ranges"] + prot["iat_ranges"]
        for lo, hi, lbl in [(HOOK_RVA, HOOK_RVA + 4, "hook"), (CAVE_RVA, CAVE_RVA + 24, "cave")]:
            ov = [f"{k}[0x{s:x}..0x{e:x})" for s, e, k in all_p if max(lo, s) < min(hi, e)]
            assert not ov, f"{lbl} overlap: {ov}"
        print(
            f"[GUARD] qcsubsys8480.sys: 0 overlaps vs DVRT={len(prot['dvrt_ranges'])}, "
            f"reloc={len(prot['reloc_ranges'])}, fothk={len(prot['fothk_ranges'])}, IAT={len(prot['iat_ranges'])}"
        )

        hook_off = pe.get_offset_from_rva(HOOK_RVA)
        cave_off = pe.get_offset_from_rva(CAVE_RVA)
        assert struct.unpack_from("<I", data, hook_off)[0] == enc_bl(HOOK_RVA, TARGET_WORKER_RVA)
        assert data[cave_off : cave_off + 24] == b"\x00" * 24

        cave_words = [
            0xA9BE7BFD,                                # stp x29, x30, [sp, #-0x20]!
            0xA90107E0,                                # stp x0,  x1,  [sp, #0x10]
            enc_bl(CAVE_RVA + 8, QMI_CCI_INIT_RVA),    # bl  qmi_cci_init (0x140053090)
            0xA94107E0,                                # ldp x0,  x1,  [sp, #0x10]
            0xA8C27BFD,                                # ldp x29, x30, [sp], #0x20
            enc_b(CAVE_RVA + 20, TARGET_WORKER_RVA),   # b   FxDriverEntryWorker (0x14005f798)
        ]
        hook_word = enc_bl(HOOK_RVA, CAVE_RVA)

        struct.pack_into("<I", data, hook_off, hook_word)
        for idx, w in enumerate(cave_words):
            struct.pack_into("<I", data, cave_off + idx * 4, w)

        # Extend .text Misc_VirtualSize to cover cave
        new_vsize = (CAVE_RVA - text_sec.VirtualAddress) + len(cave_words) * 4
        assert new_vsize <= text_sec.SizeOfRawData
        struct.pack_into("<I", data, text_sec.get_file_offset() + 8, new_vsize)

        # Disassemble & verify every patched instruction
        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        print(f"[PATCH] DriverEntry Hook @ 0x{IMG_BASE + HOOK_RVA:x}:")
        for ins in md.disasm(bytes(data[hook_off : hook_off + 8]), IMG_BASE + HOOK_RVA):
            print(f"  0x{ins.address:x}: {ins.mnemonic} {ins.op_str}")
        print(f"[PATCH] Cave @ 0x{IMG_BASE + CAVE_RVA:x}:")
        cave_insns = list(md.disasm(bytes(data[cave_off : cave_off + 24]), IMG_BASE + CAVE_RVA))
        assert len(cave_insns) == 6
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
            "-n", "NP05J SM8750 EL1 Patched qcsubsys8480.sys (qmi_cci_init BSOD 0xA fix)",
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
        print(f"[SIGNED OK] {sys_path.name} ({sys_path.stat().st_size:,} B, SHA256={sha[:16]}...)")

    # Bump DriverVer -> 12/08/2026,00685.13804.00070.00001
    raw_inf = inf_path.read_bytes()
    has_bom = raw_inf.startswith(b"\xff\xfe")
    txt = raw_inf.decode("utf-16-le")
    new_lines = []
    bumped = False
    for line in txt.splitlines(keepends=True):
        s = line.lstrip("\ufeff").strip()
        if s.lower().startswith("driverver"):
            eol = "\r\n" if line.endswith("\r\n") else "\n"
            new_lines.append(f"DriverVer = 12/08/2026,00685.13804.00070.00001{eol}")
            bumped = True
        else:
            new_lines.append(line)
    assert bumped, "DriverVer not found in qcsubsys8480.inf!"
    out_bytes = "".join(new_lines).encode("utf-16-le")
    if has_bom and not out_bytes.startswith(b"\xff\xfe"):
        out_bytes = b"\xff\xfe" + out_bytes
    inf_path.write_bytes(out_bytes)
    print(f"[INF OK] DriverVer -> 12/08/2026,00685.13804.00070.00001")

    # Rebuild signed CatalogVersion 2.0 qcsubsys8480.cat
    hwids = [
        "acpi\\qcom0f1b",
        "acpi\\qcom0f20",
        "acpi\\qcom0fa6",
        "acpi\\qcom0f8d",
        "acpi\\qcom1036",
        "acpi\\qcom1037",
    ]
    build_signed_cat_v2(
        [
            ("qcsubsys8480.sys", str(sys_path), False),
            ("qcsubsys8480.inf", str(inf_path), False),
        ],
        hwids,
        str(cat_path),
        str(leaf_crt),
        str(leaf_key),
        str(root_crt),
    )
    print(f"[CAT OK] {cat_path.name} ({cat_path.stat().st_size:,} B)")


if __name__ == "__main__":
    main()
