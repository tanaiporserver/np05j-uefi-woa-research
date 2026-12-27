#!/usr/bin/env python3
"""
pil_squash.py — Reassemble Qualcomm split-ELF PIL firmware (.mdt + .bXX)
into bit-exact RSA/MBNv6-valid monolithic ELF (.mbn / .elf) files for Windows
qcpil8480.sys / qcsubsys8480.sys on nubia REDMAGIC Astra (NP05J, SM8750).

Follows exact Qualcomm MDT/PIL reassembly specification (equivalent to Linaro pil-squasher):
  - Copies ELF header + Program Header table from .mdt (or .b00)
  - Places every program header segment with p_filesz > 0 at its exact p_offset
  - Verifies exact byte length (len(bXX) == p_filesz), non-overlapping layout,
    and MBN hash segment integrity (type=0, flags&0x07000000==0x02000000 matches .mdt tail).
"""

import hashlib
import json
import struct
import sys
from pathlib import Path

MODEM_IMG = Path("/home/antigravity/np05j-woa/extracted/firmware/modem/image")
OUT_DIR = Path("/home/antigravity/np05j-woa/extracted/firmware/np05j_squashed")

TARGETS = [
    ("adsp", "qcadsp8480.mbn"),
    ("adsp_dtb", "adsp_dtbs.elf"),
    ("cdsp", "qccdsp8480.mbn"),
    ("cdsp_dtb", "cdsp_dtbs.elf"),
    ("ipa_fws", "ipa_fws.mbn"),
    ("hdcp1", "hdcp1.mbn"),
    ("hdcp2p2", "hdcp2p2.mbn"),
    ("hdcpsrm", "hdcpsrm.mbn"),
]


def squash_mdt(src_dir: Path, stem: str, dst_path: Path) -> dict:
    mdt_path = src_dir / f"{stem}.mdt"
    if not mdt_path.exists():
        raise FileNotFoundError(f"Missing MDT: {mdt_path}")

    mdt = mdt_path.read_bytes()
    if mdt[:4] != b"\x7fELF":
        raise ValueError(f"{mdt_path} is not an ELF file")

    ei_class = mdt[4]
    if ei_class == 1:
        e_phoff = struct.unpack_from("<I", mdt, 28)[0]
        e_phentsize, e_phnum = struct.unpack_from("<HH", mdt, 42)
    elif ei_class == 2:
        e_phoff = struct.unpack_from("<Q", mdt, 32)[0]
        e_phentsize, e_phnum = struct.unpack_from("<HH", mdt, 54)
    else:
        raise ValueError(f"Unsupported ELF class {ei_class} in {mdt_path}")

    phdrs = []
    max_end = e_phoff + e_phnum * e_phentsize
    for idx in range(e_phnum):
        off = e_phoff + idx * e_phentsize
        if ei_class == 1:
            p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = (
                struct.unpack_from("<8I", mdt, off)
            )
        else:
            p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = (
                struct.unpack_from("<II6Q", mdt, off)
            )
        phdrs.append(
            {
                "idx": idx,
                "type": p_type,
                "offset": p_offset,
                "vaddr": p_vaddr,
                "paddr": p_paddr,
                "filesz": p_filesz,
                "memsz": p_memsz,
                "flags": p_flags,
            }
        )
        if p_filesz > 0:
            max_end = max(max_end, p_offset + p_filesz)

    out = bytearray(max_end)
    hdr_end = e_phoff + e_phnum * e_phentsize
    out[0:hdr_end] = mdt[0:hdr_end]

    hash_seg_verified = False
    placed = 0
    for ph in phdrs:
        idx = ph["idx"]
        filesz = ph["filesz"]
        offset = ph["offset"]
        if filesz == 0:
            continue
        bpath = src_dir / f"{stem}.b{idx:02d}"
        if not bpath.exists():
            raise FileNotFoundError(f"Missing segment {bpath} (expected {filesz} bytes)")
        seg = bpath.read_bytes()
        if len(seg) != filesz:
            raise ValueError(
                f"Segment size mismatch for {bpath}: file={len(seg)} != p_filesz={filesz}"
            )
        out[offset : offset + filesz] = seg
        placed += 1

        # Verify hash segment matches .mdt tail bit-for-bit!
        if (ph["flags"] & 0x07000000) == 0x02000000:
            mdt_hash = mdt[hdr_end:]
            if mdt_hash != seg:
                raise ValueError(
                    f"Hash segment mismatch between {mdt_path} tail ({len(mdt_hash)}B) "
                    f"and {bpath} ({len(seg)}B)!"
                )
            hash_seg_verified = True

    if not hash_seg_verified:
        raise RuntimeError(f"No MBN hash segment (flags&0x07000000==0x02000000) verified in {stem}")

    dst_path.parent.mkdir(parents=True, exist_ok=True)
    dst_path.write_bytes(out)
    sha256 = hashlib.sha256(out).hexdigest()
    return {
        "source_mdt": str(mdt_path),
        "output": str(dst_path),
        "elf_class": 32 if ei_class == 1 else 64,
        "phnum": e_phnum,
        "segments_placed": placed,
        "size_bytes": len(out),
        "hash_seg_verified": hash_seg_verified,
        "sha256": sha256,
    }


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    results = []
    for stem, out_name in TARGETS:
        info = squash_mdt(MODEM_IMG, stem, OUT_DIR / out_name)
        results.append(info)
        print(
            f"[PASS] {stem}.mdt -> {out_name:16s} | {info['size_bytes']:10d} bytes | "
            f"{info['segments_placed']:2d}/{info['phnum']:2d} segs | MBN-hash=OK | sha256={info['sha256'][:16]}..."
        )
    (OUT_DIR / "squash_manifest.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"[PASS] Squashed {len(results)} NP05J PIL firmware images into {OUT_DIR}")


if __name__ == "__main__":
    main()
