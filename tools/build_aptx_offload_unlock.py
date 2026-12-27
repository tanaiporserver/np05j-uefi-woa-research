#!/usr/bin/env python3
"""
build_aptx_offload_unlock.py — Phase 1: Unlock Native ADSP A2DP Sideband Audio
(aptX Classic / aptX Adaptive) in qcasd8480.sys (v5118.125.0.7 -> v5118.125.0.8).

Fail-closed, zero-MMIO, 100% Speaker0/MicArray1-preserving patch:
  - RVA 0x05C424: b #0x05E254  ->  b #0x05D2CC  (enter A2dpSpeaker Sideband init)
  - RVA 0x05DDE8: tbz w20, #31, #0x05E168  ->  mov w20, #0
  - RVA 0x05DDEC: cmp w20, #0  ->  b #0x05E254  (converge cleanly, skip DriverXInit)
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
CA_CRT = CERT_DIR / "np05j_testsign.crt"
LEAF_CRT = CERT_DIR / "np05j_leaf.crt"
LEAF_KEY = CERT_DIR / "np05j_leaf.key"
CHAIN_PEM = CERT_DIR / "np05j_leaf_chain.pem"

BACKUP_DIR = ROOT / "extracted" / "backups"
STAGE4_QCASD = ROOT / "out" / "np05j_driver_staging" / "Stage4_SubsysPilAudioPower" / "qcasd8480_4500_WHQL"

sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))
from build_cat_v2 import build_signed_cat_v2, flat_sha256  # noqa: E402


def run_checked(cmd: list[str]) -> str:
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        print(f"[FAIL] {' '.join(cmd)}", file=sys.stderr)
        print(res.stdout, file=sys.stderr)
        print(res.stderr, file=sys.stderr)
        sys.exit(res.returncode)
    return res.stdout + res.stderr


def enc_b(src_rva: int, dst_rva: int) -> int:
    diff = dst_rva - src_rva
    assert diff % 4 == 0 and -(1 << 27) <= diff < (1 << 27)
    return 0x14000000 | ((diff >> 2) & 0x03FFFFFF)


def read_inf(p: Path) -> tuple[str, str, bytes]:
    raw = p.read_bytes()
    if raw.startswith(b"\xff\xfe"):
        return raw[2:].decode("utf-16le"), "utf-16le", b"\xff\xfe"
    if b"\x00" in raw[:64]:
        return raw.decode("utf-16le"), "utf-16le", b""
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw[3:].decode("utf-8"), "utf-8", b"\xef\xbb\xbf"
    return raw.decode("utf-8"), "utf-8", b""


def write_inf(p: Path, txt: str, enc: str, bom: bytes) -> None:
    p.write_bytes(bom + txt.encode(enc))


def verify_no_reloc_collision(pe: pefile.PE, rvas: list[int]) -> None:
    if not hasattr(pe, "DIRECTORY_ENTRY_BASERELOC"):
        return
    patch_set = set()
    for r in rvas:
        for b in range(4):
            patch_set.add(r + b)
    for block in pe.DIRECTORY_ENTRY_BASERELOC:
        for entry in block.entries:
            if entry.type != 0 and entry.rva in patch_set:
                raise AssertionError(f"Reloc collision at RVA 0x{entry.rva:x}")


def patch_qcasd_v5118_0_8() -> None:
    sys_p = STAGE4_QCASD / "qcasd8480.sys"
    inf_p = STAGE4_QCASD / "qcasd8480.inf"
    cat_p = STAGE4_QCASD / "qcasd8480.cat"
    xml_p = STAGE4_QCASD / "AudioResourceConstraints_8480.xml"

    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    bak_sys = BACKUP_DIR / "qcasd8480.sys.v5118_0_7"
    bak_inf = BACKUP_DIR / "qcasd8480.inf.v5118_0_7"
    if not bak_sys.exists():
        shutil.copy2(sys_p, bak_sys)
        print(f"  [BACKUP] Saved pristine v5118.125.0.7 -> {bak_sys}")
    if not bak_inf.exists():
        shutil.copy2(inf_p, bak_inf)
        print(f"  [BACKUP] Saved pristine v5118.125.0.7 INF -> {bak_inf}")

    patches = [
        (0x05C424, 0x1400078C, enc_b(0x05C424, 0x05D2CC), "EvtDeviceAdd: b #0x05D2CC (unlock A2dpSpeaker Sideband init)"),
        (0x05DDE8, 0x36F81C14, 0x52800014,                "A2dpSpeaker exit: mov w20, #0 (non-fatal, preserve Speaker0)"),
        (0x05DDEC, 0x7100029F, enc_b(0x05DDEC, 0x05E254), "A2dpSpeaker exit: b #0x05E254 (skip DriverXInit, continue)"),
    ]

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        stripped = tdp / "stripped.bin"
        patched = tdp / "patched.bin"
        signed = tdp / "signed.bin"

        run_checked(["osslsigncode", "remove-signature", "-in", str(bak_sys), "-out", str(stripped)])
        buf = bytearray(stripped.read_bytes())
        pe = pefile.PE(data=bytes(buf), fast_load=False)
        ib = pe.OPTIONAL_HEADER.ImageBase
        verify_no_reloc_collision(pe, [r for r, _, _, _ in patches])

        print("=== Applying Fail-Closed Patches to qcasd8480.sys (v5118.125.0.8) ===")
        for rva, exp_word, new_word, desc in patches:
            fo = pe.get_offset_from_rva(rva)
            cur_word = struct.unpack_from("<I", buf, fo)[0]
            assert cur_word == exp_word, (
                f"FAIL-CLOSED mismatch at RVA 0x{rva:06x} (file 0x{fo:x}): "
                f"got 0x{cur_word:08x}, expected 0x{exp_word:08x}"
            )
            before_ins = list(md.disasm(struct.pack("<I", cur_word), ib + rva))
            after_ins = list(md.disasm(struct.pack("<I", new_word), ib + rva))
            assert len(before_ins) == 1 and len(after_ins) == 1, f"Capstone failed at 0x{rva:06x}"
            struct.pack_into("<I", buf, fo, new_word)
            print(
                f"  RVA 0x{rva:06x}: {before_ins[0].mnemonic} {before_ins[0].op_str} "
                f"-> {after_ins[0].mnemonic} {after_ins[0].op_str}  [{desc}]"
            )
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
            "-n", "NP05J SM8750 qcasd8480.sys v5118.125.0.8 (A2DP Sideband aptX Unlock)",
            "-in", str(patched),
            "-out", str(signed),
        ])
        out = run_checked(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(signed)])
        assert "Jan  1 00:00:00 2024 GMT" in out
        pe3 = pefile.PE(str(signed), fast_load=False)
        assert pe3.verify_checksum(), "CheckSum failed after signing qcasd8480.sys"
        pe3.close()
        shutil.copy2(signed, sys_p)

    # Bump INF DriverVer to 12/17/2026,5118.125.0.8
    txt, enc, bom = read_inf(bak_inf)
    new_txt, n = re.subn(
        r"(?m)^(\s*DriverVer\s*=\s*)[0-9/]+,[0-9.]+",
        r"\g<1>12/17/2026,5118.125.0.8",
        txt,
        count=1,
    )
    assert n == 1, "Failed to bump DriverVer in qcasd8480.inf"
    assert re.search(r'"IdleInWorkingState"\s*,[^,\r\n]*,\s*0\b', new_txt), "IdleInWorkingState=0 missing!"
    write_inf(inf_p, new_txt, enc, bom)

    # Rebuild Catalog v2 including A2dpSpeakerHeadset HWID
    if cat_p.exists():
        cat_p.unlink()
    qcasd_hwids = [
        "aucd\\ven_qcom&dev_0fcd&subsys_nubi8750",
        "aucd\\qcom0fcd",
        "aucd\\ven_qcom&dev_0fcd&subsys_0089103c",
        "aucd\\ven_qcom&dev_0fcd&subsys_0088103c",
        "aucd\\ven_qcom&dev_0fcd",
        "qcasd\\ven_qcom&dev_0fcd&subsys_nubi8750",
        "qcasd\\a2dpspeakerheadset",
    ]
    build_signed_cat_v2(
        [
            ("qcasd8480.sys", str(sys_p), False),
            ("qcasd8480.inf", str(inf_p), False),
            ("AudioResourceConstraints_8480.xml", str(xml_p), False),
        ],
        qcasd_hwids,
        str(cat_p),
        str(LEAF_CRT),
        str(LEAF_KEY),
        str(CA_CRT),
    )
    run_checked(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-catalog", str(cat_p), "-in", str(sys_p)])
    assert flat_sha256(str(inf_p)) in cat_p.read_bytes(), "INF hash missing in cat!"
    sha = hashlib.sha256(sys_p.read_bytes()).hexdigest().upper()
    print(f"=== [PASS] qcasd8480 v5118.125.0.8 built & signed ===")
    print(f"  SYS: {sys_p} ({sys_p.stat().st_size:,} B, SHA256={sha})")
    print(f"  CAT: {cat_p} ({cat_p.stat().st_size:,} B)")


if __name__ == "__main__":
    patch_qcasd_v5118_0_8()
