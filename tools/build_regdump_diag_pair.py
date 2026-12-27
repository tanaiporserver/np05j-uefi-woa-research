#!/usr/bin/env python3
"""
build_regdump_diag_pair.py — Fail-closed builder for the paired QDIAPI cmd=0x10D
live MDSS MMIO register-dumper diagnostic packages (#392 / #395):
  1. out/qcdx8480_diag_v137_regdump/     (32.0.181.138, cloned from out/qcdx8480_prod_v137/)
  2. out/qcdx8480_diag_187_v10_regdump/  (32.0.187.111, cloned from out/qcdx8480_prod_187_v10/)

STRICTLY READ-ONLY on out/qcdx8480_prod_v137/ and out/qcdx8480_prod_187_v10/!
Applies ONLY the exact 2-instruction cmd=0x10D GetControllerIdx bypass + 1-byte
VS_FIXEDFILEINFO minor bump + CheckSum + leaf-sign (-st 1704067200) + CatV2 rebuild.
"""
from __future__ import annotations

import hashlib
import shutil
import struct
import sys
import tempfile
from pathlib import Path

import pefile
from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

ROOT = Path("/home/antigravity/np05j-woa")
WORK_DIR = ROOT / "scratch" / "qcdx_diag_regdump_work"
CERT_DIR = ROOT / "out" / "testsign_certs"
CA_CRT = CERT_DIR / "np05j_testsign.crt"
LEAF_CRT = CERT_DIR / "np05j_leaf.crt"
LEAF_KEY = CERT_DIR / "np05j_leaf.key"

sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))
sys.path.insert(0, str(ROOT / "tools" / "patchkit"))
sys.path.insert(0, "/home/antigravity/.gemini/config/plugins/np05j-woa-re-kit/mcp_server")

import np05j_re_mcp as re_mcp  # noqa: E402
from adapt_gpu_work_np05j import (  # noqa: E402
    parse_pe_protected_ranges,
    ranges_overlap,
    strip_pe_signature,
)
from build_cat_v2 import build_signed_cat_v2, flat_sha1, flat_sha256  # noqa: E402
from patch_np05j_v2_fixes import (  # noqa: E402
    extract_inf_hwids,
    read_inf_raw,
    run_cmd,
    write_inf_raw,
)
from patch_qcdx_187_v10 import fast_pe_checksum, sign_pe_with_np05j_ca  # noqa: E402
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, Uc  # noqa: E402
from unicorn.arm64_const import (  # noqa: E402
    UC_ARM64_REG_CPACR_EL1,
    UC_ARM64_REG_PC,
    UC_ARM64_REG_W0,
    UC_CPU_ARM64_MAX,
)

IMAGE_BASE = 0x140000000
KASLR_BASE = 0xFFFFF80412340000


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def build_one_diag(
    label: str,
    src_dir: Path,
    dst_dir: Path,
    old_ver: str,
    new_ver: str,
    old_ls: int,
    new_ls: int,
    patch_rva: int,
    exp_target_rva: int,
    manifest_path: Path,
) -> dict:
    print(f"\n=== Building {label} ({old_ver} -> {new_ver}) ===")
    src_sys = src_dir / "qcdxkm8480.sys"
    src_sys_sha_pre = sha256_file(src_sys)

    # 1. Preflight check via np05j_re_mcp + protected ranges
    dres = re_mcp.tool_patch_preflight_audit({
        "pe_path": str(src_sys),
        "rva": hex(patch_rva),
        "byte_len": 8,
    })
    assert dres["safe_for_patch"] and not dres["reloc_overlaps"] and not dres["iat_overlap"], (
        f"Preflight FAILED for {label} @ 0x{patch_rva:x}: {dres}"
    )

    # 2. Clone package directory cleanly
    if dst_dir.exists():
        shutil.rmtree(dst_dir)
    shutil.copytree(src_dir, dst_dir)

    # 3. Strip Authenticode signature from cloned qcdxkm8480.sys and patch ONLY 2 insns + VS_FIXEDFILEINFO
    dst_sys = dst_dir / "qcdxkm8480.sys"
    with tempfile.NamedTemporaryFile(delete=False, suffix=".sys") as tf:
        tmp_src = Path(tf.name)
    shutil.copy2(src_sys, tmp_src)
    orig_unsigned = strip_pe_signature(tmp_src)
    tmp_src.unlink()

    buf = bytearray(orig_unsigned)
    pe = pefile.PE(data=bytes(buf), fast_load=False)
    e_lfanew = pe.DOS_HEADER.e_lfanew
    prot = parse_pe_protected_ranges(pe, bytes(buf))
    for k in ("dvrt_ranges", "reloc_ranges", "iat_ranges"):
        for pr0, pr1, pr_name in prot[k]:
            assert not ranges_overlap(patch_rva, patch_rva + 8, pr0, pr1), f"Overlap {k} {pr_name}"
    for cfg_rva in prot["cfg_rvas"]:
        assert not ranges_overlap(patch_rva, patch_rva + 8, cfg_rva, cfg_rva + 4), f"GFIDS overlap 0x{cfg_rva:x}"

    fo = pe.get_offset_from_rva(patch_rva)
    orig_bytes = bytes.fromhex("5b00009460040035")
    new_bytes = bytes.fromhex("0000805223000014")
    got_orig = bytes(buf[fo : fo + 8])
    assert got_orig == orig_bytes, f"{label} @ 0x{patch_rva:x} (FO 0x{fo:x}): got {got_orig.hex()}, exp {orig_bytes.hex()}"
    buf[fo : fo + 8] = new_bytes

    # Bump VS_FIXEDFILEINFO FileVersionLS cleanly
    sig = struct.pack("<I", 0xFEEF04BD)
    ffi_pos = buf.find(sig)
    assert ffi_pos != -1 and buf.find(sig, ffi_pos + 4) == -1
    fms, fls = struct.unpack_from("<II", buf, ffi_pos + 8)
    assert fms == 0x00200000 and fls == old_ls, f"Unexpected FFI: 0x{fms:08x}:0x{fls:08x}"
    struct.pack_into("<I", buf, ffi_pos + 12, new_ls)
    pe.close()

    # Recompute PE CheckSum cleanly
    chk_off = e_lfanew + 0x58
    struct.pack_into("<I", buf, chk_off, 0)
    presign_chk = fast_pe_checksum(bytes(buf))
    struct.pack_into("<I", buf, chk_off, presign_chk)
    out_unsigned = bytes(buf)

    # Exact byte-diff proof vs unsigned source KMD (0 unintended bytes!)
    assert len(out_unsigned) == len(orig_unsigned)
    allowed_fos = set(range(chk_off, chk_off + 4)) | {ffi_pos + 12} | set(range(fo, fo + 8))
    diff_fos = [i for i, (a, b) in enumerate(zip(orig_unsigned, out_unsigned)) if a != b]
    unexpected = [i for i in diff_fos if i not in allowed_fos]
    assert not unexpected, f"UNEXPECTED DIFFS in {label}: {[hex(x) for x in unexpected[:16]]}"
    print(f"  [DIFF] Exact unsigned diff vs {old_ver}: {len(diff_fos)} B (0 unintended diffs!)")

    # Leaf-sign KMD (-st 1704067200) & verify
    sign_pe_with_np05j_ca(out_unsigned, dst_sys, f"NP05J SM8750P {label} v{new_ver} (QDIAPI 0x10D MMIO RegDump Diag)")
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(dst_sys)])

    # 4. Capstone + PE + KASLR-shifted ARM64 Unicorn verification
    pe_v = pefile.PE(str(dst_sys), fast_load=False)
    assert pe_v.verify_checksum(), f"{label} signed CheckSum failed!"
    ffi_v = pe_v.VS_FIXEDFILEINFO[0]
    assert (ffi_v.FileVersionMS, ffi_v.FileVersionLS) == (0x00200000, new_ls)
    signed_chk = pe_v.OPTIONAL_HEADER.CheckSum
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    insns = [(i.mnemonic, i.op_str) for i in md.disasm(pe_v.__data__[fo : fo + 8], IMAGE_BASE + patch_rva)]
    assert insns == [("mov", "w0, #0"), ("b", f"#0x{IMAGE_BASE + exp_target_rva:x}")], f"Disasm mismatch: {insns}"

    img_bytes = pe_v.get_memory_mapped_image()
    pe_v.close()
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.ctl_set_cpu_model(UC_CPU_ARM64_MAX)
    mu.reg_write(UC_ARM64_REG_CPACR_EL1, 3 << 20)
    map_sz = (len(img_bytes) + 0xFFFF) & ~0xFFFF
    mu.mem_map(KASLR_BASE, map_sz)
    mu.mem_write(KASLR_BASE, img_bytes)
    mu.reg_write(UC_ARM64_REG_W0, 5)  # Poison non-zero error status (5 = GetControllerIdx fail)
    mu.emu_start(KASLR_BASE + patch_rva, KASLR_BASE + exp_target_rva, count=5)
    assert mu.reg_read(UC_ARM64_REG_PC) == KASLR_BASE + exp_target_rva
    assert mu.reg_read(UC_ARM64_REG_W0) == 0
    print(f"  [KASLR-UNICORN] 0x{patch_rva:x} -> 0x{exp_target_rva:x} @ 0x{KASLR_BASE:016X}: w0=0 PASS!")

    # 5. Bump DriverVer in qcdx8480.inf & qcdxext_crd8480/qcdxext_crd8480.inf
    main_inf = dst_dir / "qcdx8480.inf"
    inf_txt, inf_enc = read_inf_raw(main_inf)
    assert inf_txt.count(f",{old_ver}") == 1, f"Main INF DriverVer ,{old_ver} not unique!"
    inf_txt = inf_txt.replace(f",{old_ver}", f",{new_ver}", 1)
    write_inf_raw(main_inf, inf_txt, inf_enc)

    crd_dir = dst_dir / "qcdxext_crd8480"
    crd_inf = crd_dir / "qcdxext_crd8480.inf"
    crd_txt, crd_enc = read_inf_raw(crd_inf)
    assert crd_txt.count(f",{old_ver}") == 1, f"CRD INF DriverVer ,{old_ver} not unique!"
    crd_txt = crd_txt.replace(f",{old_ver}", f",{new_ver}", 1)
    write_inf_raw(crd_inf, crd_txt, crd_enc)

    # 6. Rebuild & verify CatalogVersion 2.0 .cat files (main + CRD)
    main_hwids = extract_inf_hwids(inf_txt)
    main_entries = [
        (f.name, str(f), False)
        for f in sorted(dst_dir.iterdir(), key=lambda x: x.name.lower())
        if f.is_file() and f.suffix.lower() not in (".cat", ".pdb")
    ]
    main_cat = dst_dir / "qcdx8480.cat"
    build_signed_cat_v2(main_entries, main_hwids, str(main_cat), str(LEAF_CRT), str(LEAF_KEY), str(CA_CRT))
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(main_cat)])

    crd_hwids = extract_inf_hwids(crd_txt)
    crd_entries = [
        (f.name, str(f), False)
        for f in sorted(crd_dir.iterdir(), key=lambda x: x.name.lower())
        if f.is_file() and f.suffix.lower() not in (".cat", ".pdb")
    ]
    crd_cat = crd_dir / "qcdxext_crd8480.cat"
    build_signed_cat_v2(crd_entries, crd_hwids, str(crd_cat), str(LEAF_CRT), str(LEAF_KEY), str(CA_CRT))
    run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(crd_cat)])

    cat_bytes = main_cat.read_bytes()
    pe_cnt, nonpe_cnt = 0, 0
    for fname, fpath, _ in main_entries:
        p = Path(fpath)
        if fname.lower().endswith((".sys", ".dll", ".exe")):
            run_cmd(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-catalog", str(main_cat), "-in", str(p)])
            pe_cnt += 1
        else:
            assert flat_sha256(str(p)) in cat_bytes and flat_sha1(str(p)) in cat_bytes
            assert (fname.lower() + "\x00").encode("utf-16le") in cat_bytes
            nonpe_cnt += 1

    crd_cat_bytes = crd_cat.read_bytes()
    for fname, fpath, _ in crd_entries:
        p = Path(fpath)
        assert flat_sha256(str(p)) in crd_cat_bytes and flat_sha1(str(p)) in crd_cat_bytes
        assert (fname.lower() + "\x00").encode("utf-16le") in crd_cat_bytes
    print(f"  [CAT-V2] Verified {pe_cnt}/{pe_cnt} PEs + {nonpe_cnt}/{nonpe_cnt} non-PEs + {len(crd_entries)}/{len(crd_entries)} CRD!")

    # 7. Write SHA256SUMS manifest & verify source immutability
    all_files = sorted([p for p in dst_dir.rglob("*") if p.is_file()], key=lambda x: str(x.relative_to(dst_dir)).lower())
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(
        "\n".join(f"{sha256_file(p)}  {p.relative_to(dst_dir).as_posix()}" for p in all_files) + "\n",
        encoding="utf-8",
    )
    assert sha256_file(src_sys) == src_sys_sha_pre, f"SOURCE IMMUTABILITY VIOLATION on {src_sys}!"

    return {
        "label": label,
        "ver": new_ver,
        "dir": str(dst_dir),
        "files": len(all_files),
        "pe_cnt": pe_cnt,
        "nonpe_cnt": nonpe_cnt,
        "kmd_size": dst_sys.stat().st_size,
        "kmd_sha256": sha256_file(dst_sys),
        "presign_chk": f"0x{presign_chk:08X}",
        "signed_chk": f"0x{signed_chk:08X}",
        "diff_bytes": len(diff_fos),
        "cat_sha256": sha256_file(main_cat),
        "crd_cat_sha256": sha256_file(crd_cat),
        "manifest": str(manifest_path),
        "manifest_sha256": sha256_file(manifest_path),
    }


def main() -> int:
    r1 = build_one_diag(
        label="v137_regdump",
        src_dir=ROOT / "out" / "qcdx8480_prod_v137",
        dst_dir=ROOT / "out" / "qcdx8480_diag_v137_regdump",
        old_ver="32.0.181.137",
        new_ver="32.0.181.138",
        old_ls=0x00B50089,
        new_ls=0x00B5008A,
        patch_rva=0x15729C,
        exp_target_rva=0x15732C,
        manifest_path=WORK_DIR / "SHA256SUMS_v137_regdump.txt",
    )
    r2 = build_one_diag(
        label="187_v10_regdump",
        src_dir=ROOT / "out" / "qcdx8480_prod_187_v10",
        dst_dir=ROOT / "out" / "qcdx8480_diag_187_v10_regdump",
        old_ver="32.0.187.110",
        new_ver="32.0.187.111",
        old_ls=0x00BB006E,
        new_ls=0x00BB006F,
        patch_rva=0x15793C,
        exp_target_rva=0x1579CC,
        manifest_path=WORK_DIR / "SHA256SUMS_187_v10_regdump.txt",
    )
    print("\n=== BOTH QDIAPI cmd=0x10D REGDUMP DIAG PACKAGES BUILT & VERIFIED 100% ===")
    for r in (r1, r2):
        print(
            f"  {r['label']:16s} | {r['ver']} | {r['files']} files ({r['pe_cnt']} PE + {r['nonpe_cnt']} non-PE + 2 CRD)\n"
            f"    dir={r['dir']}\n"
            f"    kmd={r['kmd_size']:,} B | sha256={r['kmd_sha256']} | chk={r['signed_chk']} (pre={r['presign_chk']}) | diff={r['diff_bytes']} B\n"
            f"    cat={r['cat_sha256']} | crd_cat={r['crd_cat_sha256']}\n"
            f"    manifest={r['manifest']} (sha={r['manifest_sha256'][:16]})"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
