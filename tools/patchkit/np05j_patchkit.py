#!/usr/bin/env python3
"""
np05j_patchkit.py — Fail-Closed ARM64 PE (.sys / .dll / .efi) Binary Patching & Verification Engine
for nubia REDMAGIC Astra (NP05J, Qualcomm SM8750 / SM8750P) Windows 11 ARM64 EL1.

Enforces strict production invariants on every manifest:
  1. Full SHA-256 verification of original pristine input binary (never re-patches staged files).
  2. Strict Authenticode signature removal (checked return code).
  3. 1:1 RVA <-> file_off mapping check + PE section name & Characteristics assertions (no RWX).
  4. Exact expected bytes, exact Capstone ARM64 disassembly, and optional +/-64B context SHA-256.
  5. Zero-Overlap Guard against ALL PE integrity metadata:
       - IMAGE_DYNAMIC_RELOCATION_TABLE (DVRT symbols 3, 4, 5, 6, 7, 8 incl. FUNCTION_OVERRIDE)
       - Base Relocation Table (.reloc)
       - GuardCFFunctionTable (honoring GuardFlags stride)
       - fothk section (function override thunks)
       - IAT directory
  6. PAC / BTI safety check:
       - Overwriting `pacibsp` (0xd503237f) is only allowed if function RVA is NOT in CFG table.
       - Rejects `br x8` in newly patched code (requires `br x16`/`br x17` for BTI compatibility).
  7. Post-patch Capstone re-disassembly exact match against `asm_new`.
  8. PE CheckSum recomputation & verification, CA:FALSE Leaf Cert signing (-st 1704067200),
     optional Cat v2 rebuild & verification, and deterministic `out/patchkit_lock.json`.
"""

import argparse
import hashlib
import json
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import pefile
from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

ROOT = Path("/home/antigravity/np05j-woa")
MANIFEST_DIR = ROOT / "tools" / "patchkit" / "manifests"
CERT_DIR = ROOT / "out" / "testsign_certs"
LOCK_FILE = ROOT / "out" / "patchkit_lock.json"

sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))
from build_cat_v2 import build_signed_cat_v2, flat_sha256  # noqa: E402

SECTION_FLAG_MAP = {
    "MEM_EXECUTE": 0x20000000,
    "MEM_READ": 0x40000000,
    "MEM_WRITE": 0x80000000,
    "MEM_NOT_PAGED": 0x08000000,
    "MEM_DISCARDABLE": 0x02000000,
    "CNT_CODE": 0x00000020,
    "CNT_INITIALIZED_DATA": 0x00000040,
}

PACIBSP_WORD = 0xD503237F
LANDING_PAD_WORDS = {
    0xD503237F: "pacibsp",
    0xD503233F: "paciasp",
    0xD503245F: "bti c",
    0xD503249F: "bti j",
    0xD50324DF: "bti jc",
}
EXTERNAL_LOCK_TARGETS = [
    ("qcdxkm8480.sys", "out/gpu_adreno830_build/qcdx8480/qcdxkm8480.sys", True),
    ("qcdx11arm64xum.dll", "out/gpu_adreno830_build/qcdx8480/qcdx11arm64xum.dll", True),
    ("qcdx12arm64xum.dll", "out/gpu_adreno830_build/qcdx8480/qcdx12arm64xum.dll", True),
    ("qciommu8480.sys", "out/gpu_adreno830_build/qciommu8480/qciommu8480.sys", True),
    ("Np05jSmmuv2.sys", "windows-drivers/Np05jSmmuv2/Np05jSmmuv2.sys", True),
    ("PILDxe.patched.efi", "Mu-Silicium/Binaries/np05j/QcomPkg/Drivers/PILDxe/PILDxe.patched.efi", False),
]


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def run_checked(cmd: list[str]) -> str:
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed ({res.returncode}): {' '.join(cmd)}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res.stdout + res.stderr


def strip_authenticode(src: Path, dst: Path) -> bytes:
    """Strictly strip Authenticode signature if present (checked return code)."""
    raw = src.read_bytes()
    pe = pefile.PE(data=raw, fast_load=True)
    sec_dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
    has_sig = bool(sec_dd.VirtualAddress and sec_dd.Size)
    pe.close()
    if has_sig:
        run_checked(["osslsigncode", "remove-signature", "-in", str(src), "-out", str(dst)])
        out = dst.read_bytes()
        pe2 = pefile.PE(data=out, fast_load=True)
        sec_dd2 = pe2.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
        assert sec_dd2.VirtualAddress == 0 and sec_dd2.Size == 0, f"Signature still present after strip: {src}"
        pe2.close()
        return out
    shutil.copy2(src, dst)
    return raw


def parse_pe_protected_ranges(pe: pefile.PE, raw: bytes) -> dict:
    """
    Collect all RVA intervals [start, end) that MUST NOT be overlapped by binary patches:
      - reloc_ranges: every base relocation target VA
      - cfg_rvas: set of GuardCFFunctionTable RVAs
      - dvrt_ranges: every DVRT symbol 3/4/5/6/7/8 target range
      - fothk_range: fothk section RVA range (if present)
      - iat_range: IAT directory RVA range (if present)
    """
    image_base = pe.OPTIONAL_HEADER.ImageBase
    reloc_ranges: list[tuple[int, int, str]] = []
    if hasattr(pe, "DIRECTORY_ENTRY_BASERELOC"):
        for blk in pe.DIRECTORY_ENTRY_BASERELOC:
            for ent in blk.entries:
                if ent.type == 0:  # IMAGE_REL_BASED_ABSOLUTE padding
                    continue
                sz = 8 if ent.type == 10 else 4
                reloc_ranges.append((ent.rva, ent.rva + sz, f".reloc(type={ent.type})"))

    fothk_ranges: list[tuple[int, int, str]] = []
    for sec in pe.sections:
        nm = sec.Name.decode("ascii", "ignore").rstrip("\x00")
        if nm == "fothk":
            fothk_ranges.append((sec.VirtualAddress, sec.VirtualAddress + max(sec.Misc_VirtualSize, sec.SizeOfRawData), "fothk"))

    iat_ranges: list[tuple[int, int, str]] = []
    iat_dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IAT"]]
    if iat_dd.VirtualAddress and iat_dd.Size:
        iat_ranges.append((iat_dd.VirtualAddress, iat_dd.VirtualAddress + iat_dd.Size, "IAT"))

    cfg_rvas: set[int] = set()
    dvrt_ranges: list[tuple[int, int, str]] = []
    dvrt_info = {"section": 0, "offset": 0}

    if hasattr(pe, "DIRECTORY_ENTRY_LOAD_CONFIG"):
        lc = pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct
        # GuardCFFunctionTable
        gtable = getattr(lc, "GuardCFFunctionTable", 0)
        gcount = getattr(lc, "GuardCFFunctionCount", 0)
        gflags = getattr(lc, "GuardFlags", 0)
        if gtable and gcount:
            stride_extra = (gflags >> 28) & 0xF
            entry_sz = 4 + stride_extra
            gt_rva = gtable - image_base
            gt_off = pe.get_offset_from_rva(gt_rva)
            for idx in range(gcount):
                rva = struct.unpack_from("<I", raw, gt_off + idx * entry_sz)[0]
                cfg_rvas.add(rva)

        # Dynamic Value Relocation Table (DVRT)
        dvrt_sec = getattr(lc, "DynamicValueRelocTableSection", 0)
        dvrt_off = getattr(lc, "DynamicValueRelocTableOffset", 0)
        dvrt_info = {"section": dvrt_sec, "offset": dvrt_off}
        if dvrt_sec >= 1 and dvrt_sec <= len(pe.sections):
            sec = pe.sections[dvrt_sec - 1]
            base_off = sec.PointerToRawData + dvrt_off
            if base_off + 8 <= len(raw):
                ver, tbl_size = struct.unpack_from("<II", raw, base_off)
                if ver == 1 and tbl_size > 0 and base_off + 8 + tbl_size <= len(raw):
                    cur = base_off + 8
                    end = cur + tbl_size
                    while cur + 12 <= end:
                        # PE32+ IMAGE_DYNAMIC_RELOCATION64: Q Symbol, I BaseRelocSize
                        sym, bsize = struct.unpack_from("<QI", raw, cur)
                        cur += 12
                        blk_end = min(cur + bsize, end)
                        if sym == 7:
                            # IMAGE_FUNCTION_OVERRIDE_HEADER: 4B FuncOverrideSize + FuncOverrideInfo[] + BDDInfo[]
                            if cur + 4 <= blk_end:
                                func_override_size = struct.unpack_from("<I", raw, cur)[0]
                                pos = cur + 4
                                f_end = min(pos + func_override_size, blk_end)
                                while pos + 16 <= f_end:
                                    orig_rva, bdd_off, rva_size, base_reloc_size = struct.unpack_from("<IIII", raw, pos)
                                    pos += 16
                                    dvrt_ranges.append((orig_rva, orig_rva + 4, "DVRT_sym7_orig"))
                                    rva_end = min(pos + rva_size, f_end)
                                    for r_off in range(pos, rva_end, 4):
                                        if r_off + 4 <= rva_end:
                                            ov_rva = struct.unpack_from("<I", raw, r_off)[0]
                                            if ov_rva:
                                                dvrt_ranges.append((ov_rva, ov_rva + 4, "DVRT_sym7_override"))
                                    pos = rva_end
                                    br_end = min(pos + base_reloc_size, f_end)
                                    rpos = pos
                                    while rpos + 8 <= br_end:
                                        page_rva, blk_sz = struct.unpack_from("<II", raw, rpos)
                                        if blk_sz < 8:
                                            break
                                        for eoff in range(rpos + 8, min(rpos + blk_sz, br_end), 2):
                                            ew = struct.unpack_from("<H", raw, eoff)[0]
                                            if (ew >> 12) != 0:
                                                t = page_rva + (ew & 0xFFF)
                                                dvrt_ranges.append((t, t + 4, "DVRT_sym7_reloc"))
                                        rpos += blk_sz
                                    pos = br_end
                        elif sym in (3, 4, 5, 6, 8):
                            pos = cur
                            while pos + 8 <= blk_end:
                                page_rva, blk_sz = struct.unpack_from("<II", raw, pos)
                                if blk_sz < 8:
                                    break
                                if sym == 8:
                                    # ARM64 kernel import call transfer: 4-byte records
                                    for eoff in range(pos + 8, min(pos + blk_sz, blk_end), 4):
                                        rec = struct.unpack_from("<I", raw, eoff)[0]
                                        if rec == 0:
                                            continue
                                        t = page_rva + ((rec & 0x3FF) << 2)
                                        dvrt_ranges.append((t, t + 4, "DVRT_sym8_arm64_impcall"))
                                elif sym == 6:
                                    # ARM64X variable-length dynamic reloc records: off=bits[11:0], kind=bits[13:12], size=1<<bits[15:14]
                                    epos = pos + 8
                                    blk_limit = min(pos + blk_sz, blk_end)
                                    while epos + 2 <= blk_limit:
                                        meta = struct.unpack_from("<H", raw, epos)[0]
                                        epos += 2
                                        if meta == 0:
                                            continue
                                        off12 = meta & 0xFFF
                                        kind_ax = (meta >> 12) & 0x3
                                        sz_bytes = 1 << ((meta >> 14) & 0x3)
                                        t = page_rva + off12
                                        dvrt_ranges.append((t, t + sz_bytes, f"DVRT_sym6_arm64x(k={kind_ax},sz={sz_bytes})"))
                                        if kind_ax == 1:
                                            epos += sz_bytes
                                        elif kind_ax == 2:
                                            epos += 2
                                        elif kind_ax == 3:
                                            epos += 4
                                else:
                                    for eoff in range(pos + 8, min(pos + blk_sz, blk_end), 2):
                                        ew = struct.unpack_from("<H", raw, eoff)[0]
                                        if ew:
                                            t = page_rva + (ew & 0xFFF)
                                            dvrt_ranges.append((t, t + 4, f"DVRT_sym{sym}"))
                                pos += blk_sz
                        cur = blk_end

    return {
        "reloc_ranges": reloc_ranges,
        "cfg_rvas": cfg_rvas,
        "dvrt_ranges": dvrt_ranges,
        "fothk_ranges": fothk_ranges,
        "iat_ranges": iat_ranges,
        "dvrt_info": dvrt_info,
    }


def ranges_overlap(a0: int, a1: int, b0: int, b1: int) -> bool:
    return max(a0, b0) < min(a1, b1)


def sign_leaf(in_pe: Path, out_pe: Path, desc: str, timestamp: int = 1704067200) -> None:
    if out_pe.exists():
        out_pe.unlink()
    run_checked([
        "osslsigncode", "sign",
        "-certs", str(CERT_DIR / "np05j_leaf_chain.pem"),
        "-key", str(CERT_DIR / "np05j_leaf.key"),
        "-h", "sha256",
        "-st", str(timestamp),
        "-n", desc,
        "-in", str(in_pe),
        "-out", str(out_pe),
    ])
    out = run_checked([
        "osslsigncode", "verify",
        "-CAfile", str(CERT_DIR / "np05j_testsign.crt"),
        "-in", str(out_pe),
    ])
    if timestamp == 1704067200:
        assert "Jan  1 00:00:00 2024 GMT" in out, f"Missing 2024-01-01 signing time for {out_pe.name}!"


def process_manifest(manifest_path: Path, verify_only: bool = False) -> dict:
    spec = json.loads(manifest_path.read_text(encoding="utf-8"))
    inp = spec["input"]
    out_cfg = spec["output"]
    src_path = ROOT / inp["path"]
    dst_paths = [ROOT / p for p in out_cfg["paths"]]
    assert src_path.is_file(), f"Missing pristine input binary: {src_path}"

    orig_bytes = src_path.read_bytes()
    orig_sha = sha256_bytes(orig_bytes)
    assert orig_sha == inp["sha256"], (
        f"INPUT SHA-256 MISMATCH for {src_path.name}!\n  expected: {inp['sha256']}\n  got:      {orig_sha}"
    )

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        stripped_path = tdp / f"{src_path.stem}.stripped{src_path.suffix}"
        stripped_orig = strip_authenticode(src_path, stripped_path)
        stripped = bytearray(stripped_orig)
        pe = pefile.PE(data=stripped_orig, fast_load=False)

        exp_machine = int(inp.get("machine", "0xAA64"), 16)
        assert pe.FILE_HEADER.Machine == exp_machine, f"Machine mismatch: {pe.FILE_HEADER.Machine:#x}"

        prot = parse_pe_protected_ranges(pe, stripped_orig)
        image_base = pe.OPTIONAL_HEADER.ImageBase
        patch_records = []

        for p in spec["patches"]:
            pid = p["id"]
            kind = p["kind"]
            rva = int(p["rva"], 16)
            mapped_off = pe.get_offset_from_rva(rva)
            assert "file_off" in p, f"[{pid}] Missing mandatory file_off in manifest!"
            exp_off = int(p["file_off"], 16)
            assert mapped_off == exp_off, f"[{pid}] RVA {rva:#x} maps to {mapped_off:#x}, manifest says {exp_off:#x}"

            sec = pe.get_section_by_rva(rva)
            assert sec is not None, f"[{pid}] RVA {rva:#x} not inside any PE section"
            sec_name = sec.Name.decode("ascii", "ignore").rstrip("\x00")
            if "section" in p:
                assert sec_name == p["section"], f"[{pid}] Section mismatch: got {sec_name}, want {p['section']}"
            if sec_name == "INIT":
                assert p.get("allow_init_inplace") is True, (
                    f"[{pid}] Refusing to patch discardable INIT section without allow_init_inplace=true!"
                )

            # Enforce zero RWX ever
            assert (sec.Characteristics & 0xE0000000) != 0xE0000000, f"[{pid}] RWX section forbidden!"
            for flg in p.get("require_flags_set", []):
                bit = SECTION_FLAG_MAP[flg]
                assert (sec.Characteristics & bit) != 0, f"[{pid}] Section {sec_name} missing flag {flg}"
            for flg in p.get("require_flags_clear", []):
                bit = SECTION_FLAG_MAP[flg]
                assert (sec.Characteristics & bit) == 0, f"[{pid}] Section {sec_name} must NOT have flag {flg}"

            old_b = bytes.fromhex(p["expect_hex"])
            new_b = bytes.fromhex(p["new_hex"])
            assert len(old_b) == len(new_b), f"[{pid}] Byte length mismatch: {len(old_b)} vs {len(new_b)}"

            actual_b = bytes(stripped[mapped_off : mapped_off + len(old_b)])
            assert actual_b == old_b, (
                f"[{pid}] Original bytes mismatch @ RVA {rva:#x} (off {mapped_off:#x}):\n"
                f"  expected: {old_b.hex()}\n  actual:   {actual_b.hex()}"
            )

            if "context_sha256" in p:
                c0 = max(0, mapped_off - 64)
                c1 = min(len(stripped_orig), mapped_off + len(old_b) + 64)
                csha = sha256_bytes(stripped_orig[c0:c1])
                assert csha == p["context_sha256"], f"[{pid}] Context SHA-256 mismatch: {csha} != {p['context_sha256']}"

            # Zero-Overlap Guard against DVRT, .reloc, fothk, IAT
            pr0, pr1 = rva, rva + len(new_b)
            for label, rng_list in (
                ("DVRT", prot["dvrt_ranges"]),
                (".reloc", prot["reloc_ranges"]),
                ("fothk", prot["fothk_ranges"]),
                ("IAT", prot["iat_ranges"]),
            ):
                for b0, b1, desc in rng_list:
                    if ranges_overlap(pr0, pr1, b0, b1):
                        raise AssertionError(
                            f"[{pid}] OVERLAP VIOLATION: patch [{pr0:#x}..{pr1:#x}) intersects {label} {desc} [{b0:#x}..{b1:#x})!"
                        )

            if kind == "insn":
                assert len(old_b) % 4 == 0 and (rva % 4) == 0
                assert "expect_asm" in p and "asm_new" in p, (
                    f"[{pid}] Instruction patch missing mandatory expect_asm/asm_new!"
                )
                # PAC / BTI safety checks (all indirect br Xn != x16/x17 + all landing pads at CFG targets)
                for wi in range(0, len(old_b), 4):
                    ow = struct.unpack_from("<I", old_b, wi)[0]
                    nw = struct.unpack_from("<I", new_b, wi)[0]
                    if ow in LANDING_PAD_WORDS and (rva + wi) in prot["cfg_rvas"]:
                        raise AssertionError(
                            f"[{pid}] Overwriting {LANDING_PAD_WORDS[ow]} at CFG target RVA {rva + wi:#x}!"
                        )
                    if (nw & 0xFFFFFC1F) == 0xD61F0000:
                        rn = (nw >> 5) & 0x1F
                        if rn not in (16, 17):
                            raise AssertionError(
                                f"[{pid}] Forbidden BTI-unsafe `br x{rn}` in new_hex; use `br x16`/`br x17`!"
                            )

                orig_ins = [f"{i.mnemonic} {i.op_str}".strip() for i in md.disasm(old_b, image_base + rva)]
                assert orig_ins == p["expect_asm"], f"[{pid}] expect_asm mismatch: got {orig_ins}, want {p['expect_asm']}"
                new_ins = [f"{i.mnemonic} {i.op_str}".strip() for i in md.disasm(new_b, image_base + rva)]
                assert len(new_ins) == len(new_b) // 4, f"[{pid}] New bytes failed to disassemble cleanly!"
                assert new_ins == p["asm_new"], f"[{pid}] asm_new mismatch: got {new_ins}, want {p['asm_new']}"
            elif kind == "string":
                if "expect_count" in p:
                    cnt = bytes(stripped).count(old_b)
                    assert cnt == p["expect_count"], f"[{pid}] String count {cnt} != expect_count {p['expect_count']}"

            stripped[mapped_off : mapped_off + len(new_b)] = new_b
            patch_records.append({
                "id": pid,
                "kind": kind,
                "rva": hex(rva),
                "file_off": hex(mapped_off),
                "section": sec_name,
                "new_hex": new_b.hex(),
            })

        # Verify output DVRT section/offset untouched
        pe_out = pefile.PE(data=bytes(stripped), fast_load=False)
        if hasattr(pe_out, "DIRECTORY_ENTRY_LOAD_CONFIG"):
            lc2 = pe_out.DIRECTORY_ENTRY_LOAD_CONFIG.struct
            assert getattr(lc2, "DynamicValueRelocTableSection", 0) == prot["dvrt_info"]["section"], "DVRT section shifted!"
            assert getattr(lc2, "DynamicValueRelocTableOffset", 0) == prot["dvrt_info"]["offset"], "DVRT offset shifted!"

        cksum = pe_out.generate_checksum()
        pe_out.OPTIONAL_HEADER.CheckSum = cksum
        patched_unsigned = tdp / f"{src_path.stem}.patched{src_path.suffix}"
        pe_out.write(str(patched_unsigned))
        pe_out.close()

        if verify_only:
            # Verify every target path matches all patched bytes, checksum, and signature
            out_shas = {}
            for dst in dst_paths:
                assert dst.is_file(), f"Missing output binary to verify: {dst}"
                raw_dst = dst.read_bytes()
                pe_d = pefile.PE(data=raw_dst, fast_load=False)
                assert pe_d.verify_checksum(), f"Bad PE CheckSum in {dst}"
                for p in spec["patches"]:
                    off = pe_d.get_offset_from_rva(int(p["rva"], 16))
                    nb = bytes.fromhex(p["new_hex"])
                    assert raw_dst[off : off + len(nb)] == nb, f"[{p['id']}] Patched bytes missing in {dst}!"
                pe_d.close()
                if out_cfg.get("sign") == "leaf":
                    run_checked(["osslsigncode", "verify", "-CAfile", str(CERT_DIR / "np05j_testsign.crt"), "-in", str(dst)])
                out_shas[str(dst.relative_to(ROOT))] = sha256_bytes(raw_dst)
            return {
                "name": inp["name"],
                "input_sha256": orig_sha,
                "patches_verified": len(patch_records),
                "outputs": out_shas,
                "dvrt": prot["dvrt_info"],
                "cfg_targets": len(prot["cfg_rvas"]),
            }

        # Apply & Sign
        final_bin = tdp / src_path.name
        if out_cfg.get("sign") == "leaf":
            sign_leaf(
                patched_unsigned,
                final_bin,
                out_cfg.get("sign_desc", f"NP05J SM8750 EL1 Patched {src_path.name}"),
                timestamp=int(out_cfg.get("timestamp", 1704067200)),
            )
        else:
            shutil.copy2(patched_unsigned, final_bin)

        final_bytes = final_bin.read_bytes()
        pe_final = pefile.PE(data=final_bytes, fast_load=False)
        assert pe_final.verify_checksum(), f"Final signed PE checksum invalid for {src_path.name}!"
        pe_final.close()

        out_shas = {}
        for dst in dst_paths:
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(final_bin, dst)
            out_shas[str(dst.relative_to(ROOT))] = sha256_bytes(final_bytes)

        # Optional Cat v2 rebuild
        cat_cfg = out_cfg.get("catalog")
        if cat_cfg:
            cat_dir = ROOT / cat_cfg["dir"]
            cat_path = cat_dir / cat_cfg["name"]
            entries = []
            for fn in cat_cfg["files"]:
                fp = cat_dir / fn
                assert fp.is_file(), f"Catalog member missing: {fp}"
                entries.append((fn, str(fp), False))
            build_signed_cat_v2(
                entries,
                cat_cfg["hwids"],
                str(cat_path),
                str(CERT_DIR / "np05j_leaf.crt"),
                str(CERT_DIR / "np05j_leaf.key"),
                str(CERT_DIR / "np05j_testsign.crt"),
            )
            cat_v = run_checked(["osslsigncode", "verify", "-CAfile", str(CERT_DIR / "np05j_testsign.crt"), "-in", str(cat_path)])
            assert "Jan  1 00:00:00 2024 GMT" in cat_v
            for fn, fp, _ in entries:
                if fn.lower().endswith((".sys", ".dll", ".exe")):
                    run_checked([
                        "osslsigncode", "verify",
                        "-CAfile", str(CERT_DIR / "np05j_testsign.crt"),
                        "-catalog", str(cat_path),
                        "-in", fp,
                    ])
                elif fn.lower().endswith(".inf"):
                    assert flat_sha256(fp) in cat_path.read_bytes(), f"INF flat digest missing in {cat_path.name}!"

        return {
            "name": inp["name"],
            "input_sha256": orig_sha,
            "output_sha256": sha256_bytes(final_bytes),
            "patches": patch_records,
            "outputs": out_shas,
            "dvrt": prot["dvrt_info"],
            "cfg_targets": len(prot["cfg_rvas"]),
        }


def collect_external_targets() -> list[dict]:
    ext = []
    for name, rel_path, check_sig in EXTERNAL_LOCK_TARGETS:
        fp = ROOT / rel_path
        assert fp.is_file(), f"Missing external patched binary: {fp}"
        raw = fp.read_bytes()
        pe = pefile.PE(data=raw, fast_load=False)
        assert pe.FILE_HEADER.Machine == 0xAA64, f"External binary not ARM64: {fp}"
        assert pe.verify_checksum(), f"Invalid PE CheckSum in external binary: {fp}"
        csum = pe.OPTIONAL_HEADER.CheckSum
        pe.close()
        if check_sig:
            run_checked([
                "osslsigncode", "verify",
                "-CAfile", str(CERT_DIR / "np05j_testsign.crt"),
                "-in", str(fp),
            ])
        ext.append({
            "name": name,
            "path": rel_path,
            "sha256": sha256_bytes(raw),
            "pe_checksum": f"{csum:#010x}",
            "size_bytes": len(raw),
        })
    return ext


def main() -> None:
    ap = argparse.ArgumentParser(description="NP05J fail-closed ARM64 PE binary patchkit")
    ap.add_argument("--apply-all", action="store_true", help="Apply & sign all manifests")
    ap.add_argument("--verify-all", action="store_true", help="Fail-closed verify all manifests against outputs")
    ap.add_argument("--manifest", type=str, help="Single manifest filename (e.g. qcwlancol8480.json)")
    args = ap.parse_args()

    manifests = sorted(MANIFEST_DIR.glob("*.json"))
    if args.manifest:
        manifests = [MANIFEST_DIR / args.manifest]
    assert manifests, f"No manifests found in {MANIFEST_DIR}"

    lock = {"version": 2, "entries": [], "external_entries": []}
    for mf in manifests:
        res = process_manifest(mf, verify_only=args.verify_all and not args.apply_all)
        lock["entries"].append(res)
        mode = "VERIFY OK" if (args.verify_all and not args.apply_all) else "PATCH+SIGN OK"
        n_p = res.get("patches_verified", len(res.get("patches", [])))
        print(f"[{mode}] {res['name']}: {n_p} patch(es) | DVRT={res['dvrt']} | CFG={res['cfg_targets']}")

    if not args.manifest:
        ext_now = collect_external_targets()
        if args.verify_all and not args.apply_all:
            assert LOCK_FILE.is_file(), f"Missing lockfile for external target verification: {LOCK_FILE}"
            saved_lock = json.loads(LOCK_FILE.read_text(encoding="utf-8"))
            saved_ext = {e["name"]: e for e in saved_lock.get("external_entries", [])}
            assert len(saved_ext) == len(EXTERNAL_LOCK_TARGETS), (
                f"Lockfile external_entries count {len(saved_ext)} != {len(EXTERNAL_LOCK_TARGETS)}; run --apply-all!"
            )
            for cur in ext_now:
                prev = saved_ext.get(cur["name"])
                assert prev is not None and prev["sha256"] == cur["sha256"] and prev["path"] == cur["path"], (
                    f"External binary drift vs lockfile for {cur['name']}: {cur['sha256']} != {prev['sha256'] if prev else None}"
                )
                print(f"[VERIFY EXT OK] {cur['name']}: PE CheckSum={cur['pe_checksum']} SHA256={cur['sha256'][:16]}...")
        else:
            lock["external_entries"] = ext_now
            for cur in ext_now:
                print(f"[LOCK EXT OK] {cur['name']}: PE CheckSum={cur['pe_checksum']} SHA256={cur['sha256'][:16]}...")
            LOCK_FILE.parent.mkdir(parents=True, exist_ok=True)
            LOCK_FILE.write_text(json.dumps(lock, indent=2), encoding="utf-8")
            total = len(lock["entries"]) + len(lock["external_entries"])
            print(f"[LOCK] Wrote {LOCK_FILE} ({total} binaries: {len(lock['entries'])} manifests + {len(lock['external_entries'])} external)")


if __name__ == "__main__":
    main()
