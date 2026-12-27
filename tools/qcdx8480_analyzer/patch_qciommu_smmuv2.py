#!/usr/bin/env python3
"""
patch_qciommu_smmuv2.py — Wire qciommu8480.sys's single IoGetIommuInterface call
to our EL1 ARM SMMU-500 (kgsl_smmu @ 0x03DA0000) Export Driver Np05jSmmuv2.sys.

Zero PatchGuard risk, zero ntoskrnl patching, zero ARM64 DVRT modification:
  1. Appends non-paged RW PE section `.np05j` AFTER section #9 (`.reloc` / DVRT stays untouched).
  2. Builds a new IMAGE_IMPORT_DESCRIPTOR table in `.np05j` copying all original descriptors +
     adding `Np05jSmmuv2.sys` importing `IoGetIommuInterface` (Hint=0) with its own 2-entry ILT & IAT.
  3. Redirects the single ARM64 ADRP+LDR pair at RVA 0x2d84..0x2d88 (verified via Capstone)
     from ntoskrnl IAT (0x812b0) to the new Np05jSmmuv2.sys IAT slot.
  4. Strips original Authenticode signature, updates SizeOfImage / CheckSum, and test-signs with
     NP05J CA:FALSE Leaf Cert (`-st 1704067200`).
"""

import hashlib
import struct
import subprocess
import tempfile
from pathlib import Path

import pefile
from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

ROOT = Path("/home/antigravity/np05j-woa")
SRC_SYS = ROOT / "extracted/hp_sc8480/unpacked/sp171771/src/Driver/qciommu8480_WHQL/qciommu8480.sys"
CERT_DIR = ROOT / "out/testsign_certs"
OUT_DIR = ROOT / "out/gpu_adreno830_build/qciommu8480"


def encode_adrp(rd: int, pc_rva: int, target_rva: int) -> int:
    delta_pages = (target_rva >> 12) - (pc_rva >> 12)
    assert -(1 << 20) <= delta_pages < (1 << 20), f"ADRP out of range: {delta_pages}"
    imm = delta_pages & 0x1FFFFF
    immlo = imm & 0x3
    immhi = (imm >> 2) & 0x7FFFF
    return (1 << 31) | (immlo << 29) | (0x10 << 24) | (immhi << 5) | (rd & 0x1F)


def encode_ldr_uimm64(rt: int, rn: int, byte_off: int) -> int:
    assert (byte_off % 8) == 0 and 0 <= byte_off < 0x8000, f"Invalid LDR offset: {byte_off:#x}"
    imm12 = byte_off >> 3
    return 0xF9400000 | (imm12 << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F)


def align_up(v: int, a: int) -> int:
    return (v + a - 1) & ~(a - 1)


def patch_qciommu(src: Path, dst: Path) -> dict:
    raw = bytearray(src.read_bytes())
    pe = pefile.PE(data=bytes(raw), fast_load=False)

    # 1. Strip trailing Authenticode signature if present
    sec_dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
    if sec_dd.VirtualAddress and sec_dd.Size:
        if sec_dd.VirtualAddress + sec_dd.Size == len(raw):
            del raw[sec_dd.VirtualAddress :]

    pe_off = struct.unpack_from("<I", raw, 0x3C)[0]
    file_hdr_off = pe_off + 4
    opt_hdr_off = pe_off + 24
    num_secs = struct.unpack_from("<H", raw, file_hdr_off + 2)[0]
    size_opt = struct.unpack_from("<H", raw, file_hdr_off + 16)[0]
    sec_tbl_off = opt_hdr_off + size_opt
    sec_align = pe.OPTIONAL_HEADER.SectionAlignment
    file_align = pe.OPTIONAL_HEADER.FileAlignment

    # Verify room for +1 section header before SizeOfHeaders
    new_sec_hdr_off = sec_tbl_off + num_secs * 40
    assert new_sec_hdr_off + 40 <= pe.OPTIONAL_HEADER.SizeOfHeaders, "No room in PE header for new section!"

    last_sec = pe.sections[-1]
    new_va = align_up(last_sec.VirtualAddress + max(last_sec.Misc_VirtualSize, last_sec.SizeOfRawData), sec_align)
    new_raw_off = align_up(len(raw), file_align)
    if len(raw) < new_raw_off:
        raw.extend(b"\x00" * (new_raw_off - len(raw)))
    new_raw_sz = 0x1000
    new_vsize = 0x1000

    # 2. Extract original IMAGE_IMPORT_DESCRIPTOR array (stop at all-zero entry)
    imp_dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
    imp_file_off = pe.get_offset_from_rva(imp_dd.VirtualAddress)
    orig_descs = bytearray()
    pos = imp_file_off
    while True:
        chunk = raw[pos : pos + 20]
        if chunk == b"\x00" * 20:
            break
        orig_descs.extend(chunk)
        pos += 20
    assert len(orig_descs) >= 20, "Failed to read original import descriptors!"

    # 3. Build `.np05j` section contents
    sec_buf = bytearray(new_raw_sz)
    # Offsets inside `.np05j`
    off_descs = 0x000
    off_dll_name = 0x100
    off_hint_name = 0x120
    off_ilt = 0x160
    off_iat = 0x180

    dll_name = b"Np05jSmmuv2.sys\x00"
    hint_name = b"\x00\x00IoGetIommuInterface\x00"
    sec_buf[off_dll_name : off_dll_name + len(dll_name)] = dll_name
    sec_buf[off_hint_name : off_hint_name + len(hint_name)] = hint_name

    rva_dll_name = new_va + off_dll_name
    rva_hint_name = new_va + off_hint_name
    rva_ilt = new_va + off_ilt
    rva_iat = new_va + off_iat

    struct.pack_into("<QQ", sec_buf, off_ilt, rva_hint_name, 0)
    struct.pack_into("<QQ", sec_buf, off_iat, rva_hint_name, 0)

    # New descriptor for Np05jSmmuv2.sys
    new_desc = struct.pack("<IIIII", rva_ilt, 0, 0, rva_dll_name, rva_iat)
    all_descs = bytes(orig_descs) + new_desc + (b"\x00" * 20)
    assert len(all_descs) <= off_dll_name
    sec_buf[off_descs : off_descs + len(all_descs)] = all_descs

    raw.extend(sec_buf)

    # 4. Write new section header `.np05j` (NonPaged RW Data: 0xC8000040)
    sec_hdr = struct.pack(
        "<8sIIIIIIHHI",
        b".np05j\x00\x00",
        new_vsize,
        new_va,
        new_raw_sz,
        new_raw_off,
        0,
        0,
        0,
        0,
        0xC8000040,
    )
    raw[new_sec_hdr_off : new_sec_hdr_off + 40] = sec_hdr

    # Update NumberOfSections, SizeOfInitializedData & SizeOfImage
    struct.pack_into("<H", raw, file_hdr_off + 2, num_secs + 1)
    old_init_data = struct.unpack_from("<I", raw, opt_hdr_off + 8)[0]
    struct.pack_into("<I", raw, opt_hdr_off + 8, old_init_data + new_raw_sz)
    new_size_of_image = align_up(new_va + new_vsize, sec_align)
    struct.pack_into("<I", raw, opt_hdr_off + 56, new_size_of_image)

    # Update IMPORT DataDirectory (index 1) & zero SECURITY DataDirectory (index 4)
    dd_off = opt_hdr_off + 112  # PE32+
    struct.pack_into("<II", raw, dd_off + 1 * 8, new_va + off_descs, len(all_descs))
    struct.pack_into("<II", raw, dd_off + 4 * 8, 0, 0)

    # 5. Zero-Overlap Guard (DVRT, .reloc, fothk, IAT) & Patch RVA 0x2d84..0x2d88 (fail-closed Capstone check first!)
    import sys as _sys
    _sys.path.insert(0, str(ROOT / "tools" / "patchkit"))
    from np05j_patchkit import parse_pe_protected_ranges, ranges_overlap  # noqa: E402

    patch_rva = 0x2D84
    prot = parse_pe_protected_ranges(pe, bytes(raw[:new_raw_off]))
    for label, rng_list in (
        ("DVRT", prot["dvrt_ranges"]),
        (".reloc", prot["reloc_ranges"]),
        ("fothk", prot["fothk_ranges"]),
        ("IAT", prot["iat_ranges"]),
    ):
        for b0, b1, desc in rng_list:
            assert not ranges_overlap(patch_rva, patch_rva + 8, b0, b1), (
                f"qciommu8480 patch [{patch_rva:#x}..{patch_rva+8:#x}) overlaps {label} {desc} [{b0:#x}..{b1:#x})!"
            )

    patch_off = pe.get_offset_from_rva(patch_rva)
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    orig_ins = list(md.disasm(bytes(raw[patch_off : patch_off + 8]), pe.OPTIONAL_HEADER.ImageBase + patch_rva))
    assert len(orig_ins) == 2
    assert orig_ins[0].mnemonic == "adrp" and "0x140081000" in orig_ins[0].op_str, f"Unexpected ins0: {orig_ins[0]}"
    assert orig_ins[1].mnemonic == "ldr" and "#0x2b0" in orig_ins[1].op_str, f"Unexpected ins1: {orig_ins[1]}"

    new_w0 = encode_adrp(8, patch_rva, rva_iat)
    new_w1 = encode_ldr_uimm64(8, 8, rva_iat & 0xFFF)
    struct.pack_into("<II", raw, patch_off, new_w0, new_w1)

    new_ins = list(md.disasm(bytes(raw[patch_off : patch_off + 8]), pe.OPTIONAL_HEADER.ImageBase + patch_rva))
    print(f"[PATCH] 0x{patch_rva:x}: {orig_ins[0].mnemonic} {orig_ins[0].op_str} ; {orig_ins[1].mnemonic} {orig_ins[1].op_str}")
    print(f"    --> 0x{patch_rva:x}: {new_ins[0].mnemonic} {new_ins[0].op_str} ; {new_ins[1].mnemonic} {new_ins[1].op_str}")

    # 6. Recalculate PE CheckSum & verify PE parses cleanly with Np05jSmmuv2.sys import
    pe_tmp = pefile.PE(data=bytes(raw), fast_load=False)
    cksum = pe_tmp.generate_checksum()
    struct.pack_into("<I", raw, opt_hdr_off + 64, cksum)

    pe_chk = pefile.PE(data=bytes(raw), fast_load=False)
    assert pe_chk.verify_checksum(), "CheckSum mismatch!"
    found_np05j = False
    for e in pe_chk.DIRECTORY_ENTRY_IMPORT:
        if e.dll.decode("ascii", "ignore") == "Np05jSmmuv2.sys":
            imps = [i.name.decode("ascii", "ignore") for i in e.imports if i.name]
            assert imps == ["IoGetIommuInterface"], f"Unexpected imports: {imps}"
            found_np05j = True
    assert found_np05j, "Np05jSmmuv2.sys import missing from patched PE!"
    # Verify DVRT section index & offset untouched
    lc = pe_chk.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    assert lc.DynamicValueRelocTableSection == 9 and lc.DynamicValueRelocTableOffset == 0x1B0

    # 7. Sign with CA:FALSE Leaf Cert (`-st 1704067200`)
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists():
        dst.unlink()
    with tempfile.TemporaryDirectory() as td:
        u = Path(td) / "qciommu8480.unsigned.sys"
        u.write_bytes(raw)
        subprocess.run(
            [
                "osslsigncode", "sign",
                "-certs", str(CERT_DIR / "np05j_leaf_chain.pem"),
                "-key", str(CERT_DIR / "np05j_leaf.key"),
                "-h", "sha256",
                "-st", "1704067200",
                "-n", "NP05J SM8750 EL1 qciommu8480.sys (Np05jSmmuv2 bridge)",
                "-in", str(u),
                "-out", str(dst),
            ],
            check=True,
            capture_output=True,
        )
    subprocess.run(
        [
            "osslsigncode", "verify",
            "-CAfile", str(CERT_DIR / "np05j_testsign.crt"),
            "-in", str(dst),
        ],
        check=True,
        capture_output=True,
    )
    final_pe = pefile.PE(str(dst), fast_load=False)
    assert final_pe.verify_checksum()
    return {
        "out": str(dst),
        "size": dst.stat().st_size,
        "sha256": hashlib.sha256(dst.read_bytes()).hexdigest(),
        "new_iat_rva": hex(rva_iat),
        "dvrt_preserved": True,
        "osslsigncode": "PASS",
    }


if __name__ == "__main__":
    res = patch_qciommu(SRC_SYS, OUT_DIR / "qciommu8480.sys")
    print("[PASS] qciommu8480.sys wired to Np05jSmmuv2.sys & signed:", res)
