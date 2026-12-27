#!/usr/bin/env python3
"""
patch_qcnspmcdm_v11022.py — Fix Qualcomm qcnspmcdm8480.sys GLINK async TX use-after-free on SM8750P CDSP.

Root Cause (100% Observed on live NP05J SM8750P hardware + WPP ETL + SMEM GLINK FIFO):
  - SM8750P CDSP firmware (qccdsp8480.mbn) grants GLINK RX intents on demand (CMD_RX_INTENT_REQ
    observed at SMEM 0x81E80538), unlike SC8480XP CDSP which pre-queues intents.
  - Because no remote RX intent is pre-queued, qcglink8480!glink_tx() queues the caller's TX buffer
    (x20 from DMF BufferPool [0x140103c08]) asynchronously and returns GLINK_STATUS_SUCCESS (0) before
    copying payload bytes to SMEM.
  - FUN_140009480 (FastRPCSendMsg) at RVA 0x9b6c immediately called DMF_BufferPool_Put([0x140103c08], x20)
    on success (RVA 0x9ba0..0x9bb0), which executed memset(x20, 0, size) at RVA 0x4b95c before CDSP
    granted the RX intent, causing qcglink8480 to transmit 40 bytes of all zeros (observed at SMEM
    0x81E80550..0x81E80577). CDSP then replied with ctx=0, rejected by FastRPCHandleNSPResponse (id=0x58).
  - Meanwhile, qcnspmcdm8480's registered notify_tx_done callback at RVA 0xa630 was an empty `ret`.

Fail-Closed Fix (verified by patch_preflight_audit: 0 hazards, 0 .reloc/IAT/DVRT/.pdata collisions):
  1. RVA 0x09b6c (4 B): tbz w19, #0x1f, #0x140009ba0 -> tbz w19, #0x1f, #0x140009bb8
     (Skip premature DMF_BufferPool_Put on glink_tx success; error paths still free x20 cleanly.)
  2. RVA 0x0a630 (4 B): ret -> b #0x140062654
     (Keep existing GFIDS CFG-valid entry point 0x14000a630; branch to DISPATCH_LEVEL-safe stub.)
  3. RVA 0x62654 (28 B zero alignment slack after memset's ret):
       cbz  x2, #0x14006266c         ; if (!pkt_priv) return
       adrp x8, #0x140103000         ; page of g_TxBufPool (0x140103c08)
       ldr  x0, [x8, #0xc08]         ; x0 = g_TxBufPool
       cbz  x0, #0x14006266c         ; if (!g_TxBufPool) return
       mov  x1, x2                   ; x1 = pkt_priv (x20)
       b    #0x14004bda0             ; tail-call DMF_BufferPool_Put(g_TxBufPool, x20)
       ret
  4. Sync VS_FIXEDFILEINFO + UTF-16LE strings + INF DriverVer -> 30.0.220.11022, recompute PE CheckSum,
     leaf-sign with NP05J CA, rebuild CatalogVersion 2.0 qcnspmcdm8480.cat, and verify with osslsigncode.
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
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

ROOT = Path("/home/antigravity/np05j-woa")
CERT_DIR = ROOT / "out" / "testsign_certs"
NPU_DIR = ROOT / "out" / "np05j_driver_staging" / "Stage4_SubsysPilAudioPower" / "qcnspmcdm8480"
DESKTOP_NPU = ROOT / "out" / "np05j_desktop_driver_pack_work" / "components" / "QC8750" / "Drivers" / "Subsystems" / "HexagonNPU"
BAK_SYS = ROOT / "scratch" / "qcnspmcdm8480_v11021_bak.sys"

sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))
from build_cat_v2 import build_signed_cat_v2, flat_sha256  # noqa: E402

NEW_VER_STR = "30.0.220.11023"
NEW_VER_LS = (220 << 16) | 11023  # 0x00DC2B0F
NEW_DRIVER_VER = f"12/20/2026,{NEW_VER_STR}"


def run_checked(cmd: list[str]) -> str:
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"Command failed ({res.returncode}): {' '.join(cmd)}\n{res.stdout}\n{res.stderr}")
    return res.stdout + res.stderr


def main() -> int:
    npu_sys = NPU_DIR / "qcnspmcdm8480.sys"
    inf_p = NPU_DIR / "qcnspmcdm8480.inf"
    cat_p = NPU_DIR / "qcnspmcdm8480.cat"

    if not BAK_SYS.exists():
        shutil.copy2(npu_sys, BAK_SYS)
        print(f"[BAK] Saved backup {BAK_SYS} (SHA={hashlib.sha256(BAK_SYS.read_bytes()).hexdigest()[:16]})")

    ca_crt = CERT_DIR / "np05j_testsign.crt"
    leaf_crt = CERT_DIR / "np05j_leaf.crt"
    leaf_key = CERT_DIR / "np05j_leaf.key"
    chain_pem = CERT_DIR / "np05j_leaf_chain.pem"
    for c in (ca_crt, leaf_crt, leaf_key, chain_pem):
        assert c.exists(), f"Missing cert file: {c}"

    with tempfile.TemporaryDirectory(prefix="qcnsp_v11022_") as td:
        tdp = Path(td)
        sys_clean = tdp / "qcnspmcdm8480.unsigned.sys"
        run_checked(["osslsigncode", "remove-signature", "-in", str(BAK_SYS), "-out", str(sys_clean)])

        pe0 = pefile.PE(str(sys_clean), fast_load=False)
        base = pe0.OPTIONAL_HEADER.ImageBase
        assert base == 0x140000000, f"Unexpected ImageBase {base:#x}"
        off_sid = pe0.get_offset_from_rva(0x4159C)
        off_tx = pe0.get_offset_from_rva(0x9B6C)
        off_cb = pe0.get_offset_from_rva(0xA630)
        off_cave = pe0.get_offset_from_rva(0x62654)
        pe0.close()

        buf = bytearray(sys_clean.read_bytes())

        # Fail-closed assertions on before-bytes
        assert buf[off_sid : off_sid + 4] == struct.pack("<I", 0xAA088009), "Missing SID_POS patch at 0x4159c!"
        assert buf[off_tx : off_tx + 4] == struct.pack("<I", 0x36F801B3), f"Unexpected bytes at 0x9b6c: {buf[off_tx:off_tx+4].hex()}"
        assert buf[off_cb : off_cb + 4] == struct.pack("<I", 0xD65F03C0), f"Unexpected bytes at 0xa630: {buf[off_cb:off_cb+4].hex()}"
        assert buf[off_cave : off_cave + 28] == b"\x00" * 28, f"Cave 0x62654 not all-zero: {buf[off_cave:off_cave+28].hex()}"

        # Patch 1: RVA 0x9b6c: tbz w19, #0x1f, #0x140009bb8
        buf[off_tx : off_tx + 4] = struct.pack("<I", 0x36F80273)

        # Patch 2: RVA 0xa630: b #0x140062654
        buf[off_cb : off_cb + 4] = struct.pack("<I", 0x14016009)

        # Patch 3: RVA 0x62654..0x6266f: notify_tx_done stub (7 insns = 28 B)
        stub_words = [
            0xB40000C2,  # 0x140062654: cbz  x2, #0x14006266c
            0xB0000508,  # 0x140062658: adrp x8, #0x140103000
            0xF9460500,  # 0x14006265c: ldr  x0, [x8, #0xc08]
            0xB4000060,  # 0x140062660: cbz  x0, #0x14006266c
            0xAA0203E1,  # 0x140062664: mov  x1, x2
            0x17FFA5CE,  # 0x140062668: b    #0x14004bda0
            0xD65F03C0,  # 0x14006266c: ret
        ]
        buf[off_cave : off_cave + 28] = struct.pack("<7I", *stub_words)

        # Disassemble & assert EVERY patched instruction via Capstone!
        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        p1 = list(md.disasm(bytes(buf[off_tx : off_tx + 4]), base + 0x9B6C))
        p2 = list(md.disasm(bytes(buf[off_cb : off_cb + 4]), base + 0xA630))
        p3 = list(md.disasm(bytes(buf[off_cave : off_cave + 28]), base + 0x62654))

        print("[DISASM VERIFY]")
        for grp in (p1, p2, p3):
            for ins in grp:
                print(f"  0x{ins.address:x}: {ins.mnemonic:8s} {ins.op_str}")

        assert len(p1) == 1 and p1[0].mnemonic == "tbz" and p1[0].op_str == "w19, #0x1f, #0x140009bb8", p1
        assert len(p2) == 1 and p2[0].mnemonic == "b" and p2[0].op_str == "#0x140062654", p2
        expected_p3 = [
            ("cbz", "x2, #0x14006266c"),
            ("adrp", "x8, #0x140103000"),
            ("ldr", "x0, [x8, #0xc08]"),
            ("cbz", "x0, #0x14006266c"),
            ("mov", "x1, x2"),
            ("b", "#0x14004bda0"),
            ("ret", ""),
        ]
        assert [(i.mnemonic, i.op_str) for i in p3] == expected_p3, [(i.mnemonic, i.op_str) for i in p3]

        # Bump VS_FIXEDFILEINFO + UTF-16LE version strings -> 30.0.220.11022
        vfi_off = buf.find(b"\xbd\x04\xef\xfe")
        assert vfi_off > 0, "Missing VS_FIXEDFILEINFO!"
        old_ls = struct.unpack_from("<I", buf, vfi_off + 12)[0]
        struct.pack_into("<I", buf, vfi_off + 12, NEW_VER_LS)
        struct.pack_into("<I", buf, vfi_off + 20, NEW_VER_LS)
        new_u16 = NEW_VER_STR.encode("utf-16-le")
        u16_hits = 0
        for old_s in ("30.0.220.11021", "30.0.220.11020", "30.0.220.11019", "30.0.220.11017"):
            old_u16 = old_s.encode("utf-16-le")
            pos = 0
            while True:
                idx = buf.find(old_u16, pos)
                if idx < 0:
                    break
                buf[idx : idx + len(new_u16)] = new_u16
                pos = idx + len(new_u16)
                u16_hits += 1
        print(f"[VFI] 0x{old_ls:08x} -> 0x{NEW_VER_LS:08x} ({NEW_VER_STR}), UTF-16LE hits={u16_hits}")
        assert u16_hits >= 1, "No UTF-16LE version string updated!"

        pe_out = pefile.PE(data=bytes(buf), fast_load=False)
        pe_out.OPTIONAL_HEADER.CheckSum = pe_out.generate_checksum()
        sys_patched = tdp / "qcnspmcdm8480.patched.sys"
        pe_out.write(str(sys_patched))
        csum = pe_out.OPTIONAL_HEADER.CheckSum
        pe_out.close()

        sys_signed = tdp / "qcnspmcdm8480.signed.sys"
        run_checked([
            "osslsigncode", "sign",
            "-certs", str(chain_pem), "-key", str(leaf_key),
            "-h", "sha256", "-st", "1704067200",
            "-n", f"NP05J SM8750 qcnspmcdm8480.sys v{NEW_VER_STR} (GLINK Async TX Fix)",
            "-in", str(sys_patched), "-out", str(sys_signed),
        ])
        run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-in", str(sys_signed)])
        shutil.copy2(sys_signed, npu_sys)

        # Update INF DriverVer
        raw = inf_p.read_bytes()
        enc = "utf-16le" if (raw.startswith(b"\xff\xfe") or b"\x00" in raw[:64]) else "utf-8"
        bom = b"\xff\xfe" if raw.startswith(b"\xff\xfe") else b""
        txt = raw[len(bom):].decode(enc)
        txt, n = re.subn(r"(?im)^DriverVer\s*=.*$", f"DriverVer = {NEW_DRIVER_VER}", txt, count=1)
        assert n == 1, "DriverVer replacement failed!"
        inf_p.write_bytes(bom + txt.encode(enc))

        # Rebuild CatalogVersion 2.0 covering ALL files in qcnspmcdm8480.
        # CRITICAL: Use basename only (p.name) matching Windows inf2cat & stock Qualcomm qcnspmcdm8480.cat!
        # libcdsprpc.dll!sign_verify_thread auto-prepends ...\CDSP\ or ...\HTP\ when caching catalog members;
        # storing subdirectory prefixes caused "...\cdsp\cdsp\libc++.so.1" cache misses during QNN HTP dlopen!
        entries = []
        for p in sorted(NPU_DIR.rglob("*")):
            if p.is_file() and p.suffix.lower() != ".cat":
                entries.append((p.name, str(p), False))
        build_signed_cat_v2(
            entries,
            ["acpi\\ven_qcom&dev_0ff0", "acpi\\qcom0ff0"],
            str(cat_p),
            str(leaf_crt),
            str(leaf_key),
            str(ca_crt),
        )
        run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-catalog", str(cat_p), "-in", str(npu_sys)])
        assert flat_sha256(str(inf_p)) in cat_p.read_bytes(), "INF hash missing from CAT!"

        if DESKTOP_NPU.is_dir():
            for fn in ("qcnspmcdm8480.sys", "qcnspmcdm8480.inf", "qcnspmcdm8480.cat"):
                shutil.copy2(NPU_DIR / fn, DESKTOP_NPU / fn)

        sha = hashlib.sha256(npu_sys.read_bytes()).hexdigest().upper()
        print(f"\n[PASS] qcnspmcdm8480.sys v{NEW_VER_STR} built, verified & Cat v2 signed!")
        print(f"  Path:     {npu_sys} ({npu_sys.stat().st_size:,} B)")
        print(f"  CheckSum: 0x{csum:08x}")
        print(f"  SHA-256:  {sha}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
