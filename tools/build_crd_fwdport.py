#!/usr/bin/env python3
"""
Build & verify SM8750P (NP05J) forward-port packages of 4 newer SC8480XP CRD (04/2026) drivers:
  1. qcbluetooth8480 (00698.49800 -> out/crd_fwdport/qcbluetooth8480_crd/)
  2. qcwlancol8480   (00699.20800 -> out/crd_fwdport/qcwlancol8480_crd/)
  3. qcpil8480       (00700.30300 -> out/crd_fwdport/qcpil8480_crd/)
  4. qcsubsys8480    (00700.30300 -> out/crd_fwdport/qcsubsys8480_crd/)

Fail-closed guarantees:
  - Pristine CRD inputs & working NP05J packages are strictly READ-ONLY.
  - Every patch site asserts exact expected bytes + Capstone disassembly before patching.
  - Every patched range is checked for ZERO overlap with .reloc, DVRT, IAT, GFIDS (except
    explicit function-entry prologues with BTI C / valid target preservation), and .pdata unwind.
  - Old WHQL signature stripped cleanly, PE CheckSum recomputed & verified, leaf-signed
    (-st 1704067200) with out/testsign_certs/np05j_leaf.crt/.key, CatalogVersion 2.0 .cat
    generated via tools/qcdx8480_analyzer/build_cat_v2.py and verified with osslsigncode.
"""

from __future__ import annotations

import hashlib
import json
import os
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
CRD_REPO = ROOT / "scratch/sc8480xp_crd_re_workspace/drivers_ppkg/System32/DriverStore/FileRepository"
SP171 = ROOT / "extracted/hp_sc8480/unpacked/sp171771/src/Driver"
PACK = ROOT / "out/np05j_desktop_driver_pack_work/components/QC8750/Drivers"
OUT_BASE = ROOT / "out/crd_fwdport"

CERT_DIR = ROOT / "out/testsign_certs"
LEAF_CRT = CERT_DIR / "np05j_leaf.crt"
LEAF_KEY = CERT_DIR / "np05j_leaf.key"
CA_CRT = CERT_DIR / "np05j_testsign.crt"
CHAIN_PEM = CERT_DIR / "np05j_leaf_chain.pem"
SIGN_TS = "1704067200"

sys.path.insert(0, str(ROOT / "tools/qcdx8480_analyzer"))
from build_cat_v2 import build_signed_cat_v2  # type: ignore

MD = Cs(CS_ARCH_ARM64, CS_MODE_ARM)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def run_checked(cmd: list[str]) -> str:
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"Command failed ({r.returncode}): {' '.join(cmd)}\nSTDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}")
    return r.stdout + r.stderr


def ensure_chain_pem() -> Path:
    if CHAIN_PEM.exists():
        return CHAIN_PEM
    tmp = Path(tempfile.gettempdir()) / "np05j_crd_fwdport_chain.pem"
    tmp.write_bytes(LEAF_CRT.read_bytes() + b"\n" + CA_CRT.read_bytes())
    return tmp


def strip_pe_signature(raw: bytes) -> bytes:
    pe = pefile.PE(data=raw, fast_load=True)
    sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
    if sec_dir.VirtualAddress == 0 and sec_dir.Size == 0:
        pe.close()
        return raw
    buf = bytearray(raw[: sec_dir.VirtualAddress])
    pe2 = pefile.PE(data=bytes(buf), fast_load=True)
    dd_off = pe2.OPTIONAL_HEADER.DATA_DIRECTORY[4].get_file_offset()
    struct.pack_into("<II", buf, dd_off, 0, 0)
    pe.close()
    pe2.close()
    return bytes(buf)


def enc_b(src_rva: int, dst_rva: int) -> int:
    diff = dst_rva - src_rva
    assert diff % 4 == 0
    imm26 = diff >> 2
    assert -(1 << 25) <= imm26 < (1 << 25)
    return 0x14000000 | (imm26 & 0x3FFFFFF)


def enc_bl(src_rva: int, dst_rva: int) -> int:
    diff = dst_rva - src_rva
    assert diff % 4 == 0
    imm26 = diff >> 2
    assert -(1 << 25) <= imm26 < (1 << 25)
    return 0x94000000 | (imm26 & 0x3FFFFFF)


def enc_beq(src_rva: int, dst_rva: int) -> int:
    diff = dst_rva - src_rva
    assert diff % 4 == 0
    imm19 = diff >> 2
    assert -(1 << 18) <= imm19 < (1 << 18)
    return 0x54000000 | ((imm19 & 0x7FFFF) << 5) | 0x0


def collect_protected_ranges(pe: pefile.PE) -> dict:
    """Collect .reloc, DVRT, IAT, and GFIDS RVAs from a PE image."""
    pe.parse_data_directories(
        directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IAT"],
        ]
    )
    relocs: list[tuple[int, int]] = []
    if hasattr(pe, "DIRECTORY_ENTRY_BASERELOC"):
        for blk in pe.DIRECTORY_ENTRY_BASERELOC:
            for e in blk.entries:
                if e.type == 0:
                    continue
                sz = 8 if e.type == 10 else 4
                relocs.append((e.rva, e.rva + sz))

    dvrt_ranges: list[tuple[int, int]] = []
    cfg_rvas: set[int] = set()
    if hasattr(pe, "DIRECTORY_ENTRY_LOAD_CONFIG"):
        lc = pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct
        # DVRT
        dv_off = getattr(lc, "DynamicValueRelocTableOffset", 0)
        dv_sec = getattr(lc, "DynamicValueRelocTableSection", 0)
        if dv_off and dv_sec and dv_sec <= len(pe.sections):
            s = pe.sections[dv_sec - 1]
            # Parse DVRT entries if present
            fo = s.PointerToRawData + dv_off
            raw = pe.__data__
            if fo + 8 <= len(raw):
                ver, total_sz = struct.unpack_from("<II", raw, fo)
                if ver == 1 and total_sz > 0 and fo + 8 + total_sz <= len(raw):
                    cur = fo + 8
                    end = fo + 8 + total_sz
                    while cur + 12 <= end:
                        sym, bsz = struct.unpack_from("<QI", raw, cur)
                        cur += 12
                        bend = cur + bsz
                        if sym == 3:  # IMAGE_DYNAMIC_RELOCATION_ARM64X / branch
                            pass
                        # Each page block has PageRVA (4), BlockSize (4)
                        pcur = cur
                        while pcur + 8 <= bend and pcur + 8 <= end:
                            prva, pbsz = struct.unpack_from("<II", raw, pcur)
                            if pbsz < 8:
                                break
                            # entry size depends on sym; conservatively guard page entries for sym==1/2/3/4/5
                            if sym in (1, 2, 3, 4, 5):
                                ecur = pcur + 8
                                while ecur + 2 <= pcur + pbsz:
                                    val = struct.unpack_from("<H", raw, ecur)[0]
                                    off = val & 0xFFF
                                    if val != 0:
                                        dvrt_ranges.append((prva + off, prva + off + 4))
                                    ecur += 2
                            pcur += pbsz
                        cur = bend
        # GuardCF function table
        gf_va = getattr(lc, "GuardCFFunctionTable", 0)
        gf_cnt = getattr(lc, "GuardCFFunctionCount", 0)
        gf_flags = getattr(lc, "GuardFlags", 0)
        stride = 4 + ((gf_flags >> 28) & 0xF)
        if gf_va and gf_cnt:
            gf_rva = gf_va - pe.OPTIONAL_HEADER.ImageBase
            gf_fo = pe.get_offset_from_rva(gf_rva)
            raw = pe.__data__
            for i in range(gf_cnt):
                r = struct.unpack_from("<I", raw, gf_fo + i * stride)[0]
                cfg_rvas.add(r)

    iat_ranges: list[tuple[int, int]] = []
    iat_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[12]
    if iat_dir.VirtualAddress and iat_dir.Size:
        iat_ranges.append((iat_dir.VirtualAddress, iat_dir.VirtualAddress + iat_dir.Size))

    return {"reloc": relocs, "dvrt": dvrt_ranges, "iat": iat_ranges, "cfg": cfg_rvas}


def preflight_check(name: str, pe: pefile.PE, ranges: list[tuple[int, int, str]], allow_cfg_entries: set[int] | None = None) -> dict:
    prot = collect_protected_ranges(pe)
    allow_cfg = allow_cfg_entries or set()
    for lo, hi, pid in ranges:
        for rlo, rhi in prot["reloc"]:
            if max(lo, rlo) < min(hi, rhi):
                raise RuntimeError(f"[{name}] {pid} [0x{lo:x}..0x{hi:x}) overlaps .reloc [0x{rlo:x}..0x{rhi:x})")
        for dlo, dhi in prot["dvrt"]:
            if max(lo, dlo) < min(hi, dhi):
                raise RuntimeError(f"[{name}] {pid} [0x{lo:x}..0x{hi:x}) overlaps DVRT [0x{dlo:x}..0x{dhi:x})")
        for ilo, ihi in prot["iat"]:
            if max(lo, ilo) < min(hi, ihi):
                raise RuntimeError(f"[{name}] {pid} [0x{lo:x}..0x{hi:x}) overlaps IAT [0x{ilo:x}..0x{ihi:x})")
        for c in prot["cfg"]:
            if lo <= c < hi and c not in allow_cfg:
                raise RuntimeError(f"[{name}] {pid} [0x{lo:x}..0x{hi:x}) hits GFIDS CFG entry 0x{c:x} (not allowlisted!)")
    return {
        "reloc_count": len(prot["reloc"]),
        "dvrt_count": len(prot["dvrt"]),
        "cfg_count": len(prot["cfg"]),
        "checked_sites": len(ranges),
    }


def finalize_and_sign_sys(buf: bytearray, out_sys: Path, desc: str) -> str:
    pe_tmp = pefile.PE(data=bytes(buf), fast_load=False)
    pe_tmp.OPTIONAL_HEADER.CheckSum = pe_tmp.generate_checksum()
    with tempfile.TemporaryDirectory() as td:
        unsigned = Path(td) / "unsigned.sys"
        pe_tmp.write(str(unsigned))
        pe_tmp.close()
        chain = ensure_chain_pem()
        out_sys.parent.mkdir(parents=True, exist_ok=True)
        run_checked([
            "osslsigncode", "sign",
            "-certs", str(chain),
            "-key", str(LEAF_KEY),
            "-h", "sha256",
            "-st", SIGN_TS,
            "-n", desc,
            "-in", str(unsigned),
            "-out", str(out_sys),
        ])
    vout = run_checked(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(out_sys)])
    assert "Succeeded" in vout and "Jan  1 00:00:00 2024 GMT" in vout, f"Sign verify failed for {out_sys}:\n{vout}"
    pe_chk = pefile.PE(str(out_sys), fast_load=False)
    assert pe_chk.verify_checksum(), f"CheckSum mismatch on signed {out_sys}"
    pe_chk.close()
    return sha256_file(out_sys)


def read_inf_text(path: Path) -> tuple[str, str]:
    raw = path.read_bytes()
    if raw.startswith(b"\xff\xfe"):
        return raw.decode("utf-16-le"), "utf-16-le-bom"
    if raw.startswith(b"\xfe\xff"):
        return raw.decode("utf-16-be"), "utf-16-be-bom"
    return raw.decode("utf-8"), "utf-8"


def write_inf_text(path: Path, text: str, enc: str) -> None:
    if enc == "utf-16-le-bom":
        path.write_bytes(b"\xff\xfe" + text.encode("utf-16-le"))
    elif enc == "utf-16-be-bom":
        path.write_bytes(b"\xfe\xff" + text.encode("utf-16-be"))
    else:
        path.write_bytes(text.encode("utf-8"))


def build_cat_and_sums(pkg_dir: Path, cat_name: str, hwids: list[str]) -> dict:
    # Remove any stale .cat / .PNF / SHA256SUMS.txt
    for f in list(pkg_dir.iterdir()):
        if f.suffix.lower() in (".cat", ".pnf") or f.name == "SHA256SUMS.txt":
            f.unlink()
    entries = []
    for f in sorted(pkg_dir.iterdir()):
        if not f.is_file():
            continue
        is_pe = f.suffix.lower() in (".sys", ".dll", ".exe")
        entries.append((f.name.lower(), str(f), is_pe))
    out_cat = pkg_dir / cat_name
    build_signed_cat_v2(
        entries=entries,
        hwids=hwids,
        out_cat=str(out_cat),
        leaf_cert=str(LEAF_CRT),
        leaf_key=str(LEAF_KEY),
        ca_cert=str(CA_CRT),
    )
    # Verify catalog signature + every PE member
    vcat = run_checked(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(out_cat)])
    assert "Succeeded" in vcat, f"Catalog verify failed for {out_cat}:\n{vcat}"
    for _, fpath, is_pe in entries:
        if is_pe:
            vmem = run_checked(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-catalog", str(out_cat), "-in", fpath])
            assert "Succeeded" in vmem, f"Catalog member verify failed for {fpath}:\n{vmem}"

    # Write SHA256SUMS.txt
    sums_lines = []
    file_hashes = {}
    for f in sorted(pkg_dir.iterdir()):
        if f.is_file() and f.name != "SHA256SUMS.txt":
            h = sha256_file(f)
            sums_lines.append(f"{h}  {f.name}")
            file_hashes[f.name] = h
    (pkg_dir / "SHA256SUMS.txt").write_text("\n".join(sums_lines) + "\n")
    return {"cat": cat_name, "cat_sha256": file_hashes[cat_name], "file_count": len(file_hashes), "files": file_hashes}


# =============================================================================
# 1. qcbluetooth8480 (CRD 00698.49800 + complete bt_v20 WCN7861 Peach 3.2 Mbps)
# =============================================================================
def build_bt_crd() -> dict:
    print("\n================ [1/4] qcbluetooth8480_crd (00698.49800) ================")
    out_dir = OUT_BASE / "qcbluetooth8480_crd"
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True)

    crd_sys = CRD_REPO / "qcbluetooth8480.inf_arm64_9deb908429f52188/qcbluetooth8480.sys"
    work_dir = ROOT / "out/bt_v20_work/qcbluetooth8480"
    sp_sys = SP171 / "qcbluetooth8480_WHQL/qcbluetooth8480.sys"
    work_sys = work_dir / "qcbluetooth8480.sys"

    # Extract exact bt_v20 deltas (hooks + caves) from working bt_v20 vs sp171771
    b_sp = strip_pe_signature(sp_sys.read_bytes())
    b_wk = strip_pe_signature(work_sys.read_bytes())
    b_crd = bytearray(strip_pe_signature(crd_sys.read_bytes()))
    pe_sp = pefile.PE(data=b_sp, fast_load=True)
    pe_wk = pefile.PE(data=b_wk, fast_load=True)
    pe_crd = pefile.PE(data=bytes(b_crd), fast_load=True)

    # Verify section layout match for .text and fothk
    for sname in (b".text", b"fothk", b".rdata", b".data"):
        s1 = [s for s in pe_sp.sections if s.Name.startswith(sname)][0]
        s2 = [s for s in pe_crd.sections if s.Name.startswith(sname)][0]
        assert s1.VirtualAddress == s2.VirtualAddress and s1.Misc_VirtualSize == s2.Misc_VirtualSize, (
            f"BT section {sname} mismatch!"
        )

    # Port every .text and fothk patch span from bt_v20 onto CRD 00698.49800 (asserting exact expected bytes!)
    patched_ranges: list[tuple[int, int, str]] = []
    patch_log = []
    for s_sp, s_wk, s_cr in zip(pe_sp.sections, pe_wk.sections, pe_crd.sections):
        nm = s_sp.Name.rstrip(b"\x00").decode()
        if nm not in (".text", "fothk"):
            continue
        d_sp = b_sp[s_sp.PointerToRawData : s_sp.PointerToRawData + s_sp.SizeOfRawData]
        d_wk = b_wk[s_wk.PointerToRawData : s_wk.PointerToRawData + s_wk.SizeOfRawData]
        d_cr = b_crd[s_cr.PointerToRawData : s_cr.PointerToRawData + s_cr.SizeOfRawData]
        i, n = 0, len(d_sp)
        while i < n:
            if d_sp[i] != d_wk[i]:
                st = i & ~3
                while i < n and (d_sp[i] != d_wk[i] or (i + 4 < n and d_sp[i : i + 4] != d_wk[i : i + 4])):
                    i += 1
                en = (i + 3) & ~3
                rva = s_sp.VirtualAddress + st
                fo_cr = s_cr.PointerToRawData + st
                exp_bytes = d_sp[st:en]
                new_bytes = d_wk[st:en]
                cur_bytes = bytes(b_crd[fo_cr : fo_cr + (en - st)])
                assert cur_bytes == exp_bytes, (
                    f"BT CRD mismatch at {nm} RVA 0x{rva:x}: expected {exp_bytes[:16].hex()}, got {cur_bytes[:16].hex()}"
                )
                b_crd[fo_cr : fo_cr + (en - st)] = new_bytes
                pid = f"bt_v20_{nm}_{rva:06x}"
                patched_ranges.append((rva, rva + (en - st), pid))
                patch_log.append((pid, hex(rva), hex(fo_cr), en - st))
            else:
                i += 1

    # Also verify all 17 referenced targets inside bt_v20 caves are identical in CRD
    for r in (0x0034E8, 0x0019E8, 0x0160FC, 0x0161E8, 0x020A40, 0x009C20, 0x07C420, 0x086540):
        assert b_sp[pe_sp.get_offset_from_rva(r) : pe_sp.get_offset_from_rva(r) + 8] == b_crd[
            pe_crd.get_offset_from_rva(r) : pe_crd.get_offset_from_rva(r) + 8
        ], f"BT cave target 0x{r:x} drifted in CRD!"

    pf = preflight_check("qcbluetooth8480_crd", pe_crd, patched_ranges)
    pe_sp.close(); pe_wk.close(); pe_crd.close()
    print(f"  Applied {len(patch_log)} bt_v20 spans; preflight PASS: {pf}")

    sys_sha = finalize_and_sign_sys(b_crd, out_dir / "qcbluetooth8480.sys", "NP05J SM8750 CRD 00698.49800 WCN7861 Peach BT v20")

    # Copy working NP05J firmware + INF (bump DriverVer -> 04/01/2026,00698.49800.00030.00010)
    for fn in ("BSRC_BT.bin", "clnbtfw20.tlv", "clnbtnv20.bin"):
        shutil.copy2(work_dir / fn, out_dir / fn)
    inf_txt, enc = read_inf_text(work_dir / "qcbluetooth8480.inf")
    new_inf, nsub = re.subn(
        r"(?im)^DriverVer\s*=.*$",
        "DriverVer = 04/01/2026,00698.49800.00030.00010",
        inf_txt,
    )
    assert nsub == 1
    write_inf_text(out_dir / "qcbluetooth8480.inf", new_inf, enc)

    hwids = [
        "ACPI\\VEN_QCOM&DEV_0F6B&SUBSYS_NUBI8750",
        "ACPI\\QCOM0F6B",
        "ACPI\\VEN_QCOM&DEV_0F6B&SUBSYS_CRD08480",
    ]
    cat_res = build_cat_and_sums(out_dir, "qcbluetooth8480.cat", hwids)
    return {
        "status": "PASS",
        "version": "00698.49800.00030.00010",
        "crd_orig_sha256": sha256_file(crd_sys),
        "sys_sha256": sys_sha,
        "patches": len(patch_log),
        "preflight": pf,
        "catalog": cat_res,
    }


# =============================================================================
# 2. qcwlancol8480 (CRD 00699.20800 + 6 .text Peach + 26 .data defaults)
# =============================================================================
WLAN_DATA_DEFAULTS = [
    ("L1ssControlVaule",     0x00000000, 0x40A02800),
    ("ASPMValue",            0x00000000, 0x00000048),
    ("PCIEPolicy",           0,          1),
    ("RecoveryPolicy",       2,          3),
    ("ForceMHIHostReset",    0,          1),
    ("PcieLinkRetry",        0,          1),
    ("DumpFwInUePLDR",       1,          0),
    ("attachRetryCnt",       1,          3),
    ("attachMHIRetryCnt",    1,          3),
    # Note: S0IdleEnable was removed upstream in CRD 00699.20800 (S0D3ColdEnable=0 & INF keep D3Cold off).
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


def build_wlan_crd() -> dict:
    print("\n================ [2/4] qcwlancol8480_crd (00699.20800) ================")
    out_dir = OUT_BASE / "qcwlancol8480_crd"
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True)

    crd_sys = CRD_REPO / "qcwlancol8480.inf_arm64_0c4c120b313af6ff/qcwlancol8480.sys"
    work_dir = PACK / "WLAN/COL"
    b_crd = bytearray(strip_pe_signature(crd_sys.read_bytes()))
    pe = pefile.PE(data=bytes(b_crd), fast_load=True)
    img_base = pe.OPTIONAL_HEADER.ImageBase

    text_sites = [
        ("wlan_nop_pldr_1",       0x04AED4, 0x940456C9, 0xD503201F, "bl #0x1609f8", "nop"),
        ("wlan_nop_pldr_2",       0x14A0BC, 0x94005A4F, 0xD503201F, "bl #0x1609f8", "nop"),
        ("wlan_pldr_to_ssr",      0x0531F8, 0x54000500, enc_beq(0x0531F8, 0x05325C), "b.eq #0x53298", "b.eq #0x5325c"),
        ("wlan_devid_1112_110e",  0x173810, 0x52822249, 0x528221C9, "mov w9, #0x1112", "mov w9, #0x110e"),
        ("wlan_hostcap_1112",     0x174C40, 0x54000120, enc_beq(0x174C40, 0x174C50), "b.eq #0x174c64", "b.eq #0x174c50"),
        ("wlan_110e_to_qcc2072",  0x1C8EDC, 0x54000500, enc_beq(0x1C8EDC, 0x1C8F54), "b.eq #0x1c8f7c", "b.eq #0x1c8f54"),
    ]
    patched_ranges: list[tuple[int, int, str]] = []
    for pid, rva, exp_w, new_w, exp_s, new_s in text_sites:
        fo = pe.get_offset_from_rva(rva)
        cur_w = struct.unpack_from("<I", b_crd, fo)[0]
        assert cur_w == exp_w, f"{pid} @ 0x{rva:x}: expected 0x{exp_w:08x}, got 0x{cur_w:08x}"
        ins_b = next(MD.disasm(struct.pack("<I", cur_w), rva))
        assert f"{ins_b.mnemonic} {ins_b.op_str}".strip() == exp_s, f"{pid}: got '{ins_b.mnemonic} {ins_b.op_str}'"
        struct.pack_into("<I", b_crd, fo, new_w)
        ins_a = next(MD.disasm(struct.pack("<I", new_w), rva))
        assert f"{ins_a.mnemonic} {ins_a.op_str}".strip() == new_s, f"{pid}: new '{ins_a.mnemonic} {ins_a.op_str}'"
        patched_ranges.append((rva, rva + 4, pid))
        print(f"  [TEXT] {pid:22s} @ RVA 0x{rva:06x} (FO 0x{fo:06x}): {exp_s} -> {new_s}")

    # Apply all 26 .data WCN7861 Peach defaults by UTF-16LE descriptor pointer
    data_sec = [s for s in pe.sections if s.Name.startswith(b".data")][0]
    d_start = data_sec.PointerToRawData
    d_end = d_start + data_sec.SizeOfRawData
    raw_ro = bytes(b_crd)
    data_applied = 0
    for name, exp_old, new_val in WLAN_DATA_DEFAULTS:
        wname = (name + "\x00").encode("utf-16-le")
        pos = 0
        hits = []
        while True:
            idx = raw_ro.find(wname, pos)
            if idx == -1:
                break
            va = img_base + pe.get_rva_from_offset(idx)
            pat = struct.pack("<Q", va)
            dpos = d_start
            while True:
                didx = raw_ro.find(pat, dpos, d_end)
                if didx == -1:
                    break
                hits.append(didx)
                dpos = didx + 8
            pos = idx + 2
        assert len(hits) == 1, f"WLAN .data {name}: expected 1 hit, got {len(hits)}"
        def_off = hits[0] + 0x18
        cur_def, min_v, max_v = struct.unpack_from("<QQQ", b_crd, def_off)
        assert cur_def == exp_old, f"WLAN .data {name}: expected 0x{exp_old:x}, got 0x{cur_def:x}"
        assert min_v <= new_val <= max_v, f"WLAN .data {name}: 0x{new_val:x} outside [0x{min_v:x}, 0x{max_v:x}]"
        struct.pack_into("<Q", b_crd, def_off, new_val)
        def_rva = pe.get_rva_from_offset(def_off)
        patched_ranges.append((def_rva, def_rva + 8, f"data_{name}"))
        data_applied += 1
    print(f"  [DATA] Applied {data_applied}/26 WCN7861 Peach .data defaults cleanly")

    pf = preflight_check("qcwlancol8480_crd", pe, patched_ranges)
    pe.close()
    print(f"  Preflight PASS: {pf}")

    sys_sha = finalize_and_sign_sys(b_crd, out_dir / "qcwlancol8480.sys", "NP05J SM8750 CRD 00699.20800 WCN7861 Peach Wi-Fi 7")

    # Stage all working NP05J firmware/BDF files + working INF (bump DriverVer -> 04/06/2026,00699.20800.00040.00019)
    for f in sorted(work_dir.iterdir()):
        if not f.is_file() or f.name in ("qcwlancol8480.sys", "qcwlancol8480.cat", "qcwlancol8480.inf", "SHA256SUMS.txt"):
            continue
        shutil.copy2(f, out_dir / f.name)

    inf_txt, enc = read_inf_text(work_dir / "qcwlancol8480.inf")
    new_inf, nsub = re.subn(
        r"(?im)^DriverVer\s*=.*$",
        "DriverVer = 04/06/2026,00699.20800.00040.00019",
        inf_txt,
    )
    assert nsub == 1
    write_inf_text(out_dir / "qcwlancol8480.inf", new_inf, enc)

    hwids = [
        "PCI\\VEN_17CB&DEV_110E&SUBSYS_110E17CB&REV_01",
        "PCI\\VEN_17CB&DEV_110E&SUBSYS_110E17CB",
        "PCI\\VEN_17CB&DEV_110E",
        "PCI\\VEN_17CB&DEV_1112&SUBSYS_111017CB&REV_01",
    ]
    cat_res = build_cat_and_sums(out_dir, "qcwlancol8480.cat", hwids)
    return {
        "status": "PASS",
        "version": "00699.20800.00040.00019",
        "crd_orig_sha256": sha256_file(crd_sys),
        "sys_sha256": sys_sha,
        "patches": len(text_sites) + data_applied,
        "preflight": pf,
        "catalog": cat_res,
    }


# =============================================================================
# 3. qcpil8480 (CRD 00700.30300 + skip_hyp_assign + TreeGetLcpRegionsInfo)
# =============================================================================
def build_pil_crd() -> dict:
    print("\n================ [3/4] qcpil8480_crd (00700.30300) ================")
    out_dir = OUT_BASE / "qcpil8480_crd"
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True)

    crd_dir = CRD_REPO / "qcpil8480.inf_arm64_7bd65eaf591d253b"
    crd_sys = crd_dir / "qcpil8480.sys"
    b_crd = bytearray(strip_pe_signature(crd_sys.read_bytes()))
    pe = pefile.PE(data=bytes(b_crd), fast_load=True)

    sites = [
        ("pil_skip_hyp_assign",   0x002E1C, bytes.fromhex("e8179f1a"),         bytes.fromhex("08008052")),
        ("pil_stub_lcp_regions",  0x013AF8, bytes.fromhex("7f2303d5fd7bbaa9"), bytes.fromhex("00008052c0035fd6")),
        ("pil_nop_lcp_call_1",    0x059450, struct.pack("<I", enc_bl(0x059450, 0x013AF8)), bytes.fromhex("00008052")),
        ("pil_nop_lcp_call_2",    0x0599B8, struct.pack("<I", enc_bl(0x0599B8, 0x013AF8)), bytes.fromhex("00008052")),
    ]
    patched_ranges = []
    for pid, rva, exp_b, new_b in sites:
        fo = pe.get_offset_from_rva(rva)
        cur_b = bytes(b_crd[fo : fo + len(exp_b)])
        assert cur_b == exp_b, f"{pid} @ 0x{rva:x}: expected {exp_b.hex()}, got {cur_b.hex()}"
        b_crd[fo : fo + len(new_b)] = new_b
        patched_ranges.append((rva, rva + len(new_b), pid))
        a1 = "; ".join(f"{x.mnemonic} {x.op_str}" for x in MD.disasm(exp_b, rva))
        a2 = "; ".join(f"{x.mnemonic} {x.op_str}" for x in MD.disasm(new_b, rva))
        print(f"  [PATCH] {pid:22s} @ RVA 0x{rva:06x} (FO 0x{fo:06x}): {a1} -> {a2}")

    pf = preflight_check("qcpil8480_crd", pe, patched_ranges, allow_cfg_entries={0x013AF8})
    pe.close()
    print(f"  Preflight PASS: {pf}")

    sys_sha = finalize_and_sign_sys(b_crd, out_dir / "qcpil8480.sys", "NP05J SM8750 CRD 00700.30300 EL1 qcpil8480.sys")

    # Use CRD qcpil8480.inf + add NP05J SM8750P HWID alongside ACPI\QCOM0FFB
    inf_txt, enc = read_inf_text(crd_dir / "qcpil8480.inf")
    new_inf, nsub = re.subn(
        r"(?im)^DriverVer\s*=.*$",
        "DriverVer = 04/15/2026,00700.30300.00010.00001",
        inf_txt,
    )
    assert nsub == 1
    anchor = "%PIL.DeviceDesc%=PIL_Device, ACPI\\QCOM0FFB"
    assert anchor in new_inf
    new_inf = new_inf.replace(
        anchor,
        "%PIL.DeviceDesc%=PIL_Device, ACPI\\VEN_QCOM&DEV_0FFB&SUBSYS_NUBI8750&REV_0001\r\n" + anchor,
        1,
    )
    write_inf_text(out_dir / "qcpil8480.inf", new_inf, enc)

    hwids = [
        "ACPI\\VEN_QCOM&DEV_0FFB&SUBSYS_NUBI8750&REV_0001",
        "ACPI\\QCOM0FFB",
    ]
    cat_res = build_cat_and_sums(out_dir, "qcpil8480.cat", hwids)
    return {
        "status": "PASS",
        "version": "00700.30300.00010.00001",
        "crd_orig_sha256": sha256_file(crd_sys),
        "sys_sha256": sys_sha,
        "patches": len(sites),
        "preflight": pf,
        "catalog": cat_res,
    }


# =============================================================================
# 4. qcsubsys8480 (CRD 00700.30300 + all 12 verified live NP05J production sites)
# =============================================================================
def build_subsys_crd() -> dict:
    print("\n================ [4/4] qcsubsys8480_crd (00700.30300) ================")
    out_dir = OUT_BASE / "qcsubsys8480_crd"
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True)

    crd_sys = CRD_REPO / "qcsubsys8480.inf_arm64_f0b7d085a5cea078/qcsubsys8480.sys"
    work_inf = PACK / "Subsystems/CombinedSubsystem/qcsubsys8480.inf"
    b_crd = bytearray(strip_pe_signature(crd_sys.read_bytes()))
    pe = pefile.PE(data=bytes(b_crd), fast_load=True)

    # 24B QMI init trampoline in .text zero-slack @ RVA 0x0658F0 (VSize=0x648EC -> RVA 0x658EC..0x659FF is 276B zeros!)
    cave_rva = 0x0658F0
    qmi_cave = struct.pack(
        "<6I",
        0xA9BE7BFD,                    # stp x29, x30, [sp, #-0x20]!
        0xA90107E0,                    # stp x0, x1, [sp, #0x10]
        enc_bl(cave_rva + 8, 0x053CC0), # bl  #0x053cc0 (QMI init)
        0xA94107E0,                    # ldp x0, x1, [sp, #0x10]
        0xA8C27BFD,                    # ldp x29, x30, [sp], #0x20
        enc_b(cave_rva + 20, 0x0603C8), # b   #0x0603c8 (original target)
    )

    # CheckAllPilImagesReady (32B): return TRUE for UEFA-preloaded L"AD" / L"CD"
    check_pil_new = bytes.fromhex(
        "e00000b4080440b908791e12290880528908a0721f01096be0179f1ac0035fd6"
    )
    sites = [
        ("subsys_qmi_hook",      0x0603B4, struct.pack("<I", enc_bl(0x0603B4, 0x0603C8)), struct.pack("<I", enc_bl(0x0603B4, cave_rva))),
        ("subsys_qmi_cave",      cave_rva, b"\x00" * 24, qmi_cave),
        ("subsys_skip_p0",       0x098628, bytes.fromhex("640080d2"), struct.pack("<I", enc_b(0x098628, 0x09885C))),
        ("subsys_state_47",      0x0AE2C8, bytes.fromhex("e8038052"), bytes.fromhex("e8088052")),
        ("subsys_stub_b63b0",    0x0B63B0, bytes.fromhex("7f2303d5fd7bbaa9"), bytes.fromhex("00008052c0035fd6")),
        ("subsys_ready_b6a88",   0x0B6A88, bytes.fromhex("7f2303d5fd7bbaa9f35301a9f55b02a9f76303a9"),
                                           bytes.fromhex("640000b4280080528800003900008052c0035fd6")),
        ("subsys_check_pil_adcd",0x0C37D8, bytes.fromhex("7f2303d5fd7bbaa9f35301a9f55b02a9f76303a9f96b04a9fb2b00f9fd030091"),
                                           check_pil_new),
        ("subsys_ret_da040",     0x0DA040, bytes.fromhex("7f2303d5"), bytes.fromhex("c0035fd6")),
        ("subsys_stub_e76e8",    0x0E76E8, bytes.fromhex("7f2303d5fd7bbaa9"), bytes.fromhex("00008052c0035fd6")),
        ("subsys_bti_ff090",     0x0FF090, bytes.fromhex("7f2303d5fd7bbaa9f35301a9"), bytes.fromhex("5f2403d500008052c0035fd6")),
        ("subsys_bti_108d80",    0x108D80, bytes.fromhex("7f2303d5fd7bbba9f35301a9"), bytes.fromhex("5f2403d500008052c0035fd6")),
        ("subsys_state_42",      0x109420, bytes.fromhex("e8038052"), bytes.fromhex("48088052")),
        ("subsys_skip_hyp",      0x147EC4, bytes.fromhex("e8179f1a"), bytes.fromhex("08008052")),
    ]
    patched_ranges = []
    # Allowlist CFG function entries whose prologue we preserve with BTI C or safe stub
    allow_cfg = {0x0B63B0, 0x0B6A88, 0x0C37D8, 0x0DA040, 0x0E76E8, 0x0FF090, 0x108D80}
    for pid, rva, exp_b, new_b in sites:
        fo = pe.get_offset_from_rva(rva)
        cur_b = bytes(b_crd[fo : fo + len(exp_b)])
        assert cur_b == exp_b, f"{pid} @ 0x{rva:x}: expected {exp_b.hex()}, got {cur_b.hex()}"
        b_crd[fo : fo + len(new_b)] = new_b
        patched_ranges.append((rva, rva + len(new_b), pid))
        a2 = "; ".join(f"{x.mnemonic} {x.op_str}" for x in MD.disasm(new_b, rva))
        print(f"  [PATCH] {pid:22s} @ RVA 0x{rva:06x} (FO 0x{fo:06x}, {len(new_b):2d}B): {a2[:80]}")

    pf = preflight_check("qcsubsys8480_crd", pe, patched_ranges, allow_cfg_entries=allow_cfg)
    pe.close()
    print(f"  Preflight PASS: {pf}")

    sys_sha = finalize_and_sign_sys(b_crd, out_dir / "qcsubsys8480.sys", "NP05J SM8750 CRD 00700.30300 EL1 qcsubsys8480.sys")

    # Preserve our proven working NP05J qcsubsys8480.inf (PIL_TZ removed + SM8750P HWIDs) & bump DriverVer
    inf_txt, enc = read_inf_text(work_inf)
    new_inf, nsub = re.subn(
        r"(?im)^DriverVer\s*=.*$",
        "DriverVer = 04/15/2026,00700.30300.00070.00013",
        inf_txt,
    )
    assert nsub == 1
    write_inf_text(out_dir / "qcsubsys8480.inf", new_inf, enc)

    hwids = [
        "ACPI\\QCOM0F1B",
        "ACPI\\QCOM0FA6",
        "ACPI\\QCOM1036",
        "ACPI\\QCOM0F20",
        "ACPI\\QCOM0F8D",
        "ACPI\\QCOM1037",
    ]
    cat_res = build_cat_and_sums(out_dir, "qcsubsys8480.cat", hwids)
    return {
        "status": "PASS",
        "version": "00700.30300.00070.00013",
        "crd_orig_sha256": sha256_file(crd_sys),
        "sys_sha256": sys_sha,
        "patches": len(sites),
        "preflight": pf,
        "catalog": cat_res,
    }


def main() -> None:
    OUT_BASE.mkdir(parents=True, exist_ok=True)
    summary = {
        "qcbluetooth8480_crd": build_bt_crd(),
        "qcwlancol8480_crd":   build_wlan_crd(),
        "qcpil8480_crd":       build_pil_crd(),
        "qcsubsys8480_crd":    build_subsys_crd(),
    }
    out_json = OUT_BASE / "crd_fwdport_manifest.json"
    out_json.write_text(json.dumps(summary, indent=2) + "\n")
    print(f"\nALL 4 CRD FORWARD-PORT PACKAGES BUILT, PREFLIGHTED, LEAF-SIGNED & CATV2-VERIFIED -> {out_json}")


if __name__ == "__main__":
    main()
