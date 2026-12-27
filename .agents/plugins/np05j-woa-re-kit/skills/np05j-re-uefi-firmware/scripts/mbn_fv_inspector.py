#!/usr/bin/env python3
"""Inspect BootShim/UEFI FV images and split Qualcomm MBN (.mdt + .bXX) files."""
import hashlib
import json
import os
import struct
import sys


def inspect_uefi_or_shim(path: str) -> dict:
    data = open(path, "rb").read()
    out = {
        "file": os.path.abspath(path),
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
    }
    if len(data) >= 0x400 and data[0x38:0x3C] == b"ARMd":
        fd_base, fd_size = struct.unpack_from("<QQ", data, 8)
        dc_cvau = []
        ic_ialluis = []
        for off in range(0, 0x400, 4):
            insn = struct.unpack_from("<I", data, off)[0]
            if (insn & 0xFFFFFFE0) == 0xD50B7B20:
                dc_cvau.append(hex(off))
            if insn == 0xD508711F:
                ic_ialluis.append(hex(off))
        out["bootshim"] = {
            "arm64_magic": True,
            "fd_base": hex(fd_base),
            "fd_size": hex(fd_size),
            "dc_cvau_offsets": dc_cvau,
            "ic_ialluis_offsets": ic_ialluis,
            "gunyah_tpu_safe": len(dc_cvau) == 0 and len(ic_ialluis) == 0,
        }
    fvs = []
    pos = 0
    while True:
        idx = data.find(b"_FVH", pos)
        if idx < 0:
            break
        if idx >= 0x28:
            fv_base = idx - 0x28
            fv_len = struct.unpack_from("<Q", data, fv_base + 0x20)[0]
            fvs.append({"offset": hex(fv_base), "fv_length": hex(fv_len)})
        pos = idx + 4
    out["uefi_fvs"] = fvs[:20]
    return out


def inspect_mbn_split(mdt_path: str) -> dict:
    mdt = open(mdt_path, "rb").read()
    if len(mdt) < 64 or mdt[:4] != b"\x7fELF":
        raise ValueError("Not an ELF/MDT header")
    ei_class = mdt[4]
    if ei_class != 2:
        raise ValueError(f"Only ELF64 supported (got class {ei_class})")
    e_type, e_machine, _, e_entry, e_phoff, _, _, _, e_phentsize, e_phnum = struct.unpack_from("<HHIQQQIHHH", mdt, 16)
    base_dir = os.path.dirname(os.path.abspath(mdt_path))
    stem = os.path.splitext(os.path.basename(mdt_path))[0]
    phdrs = []
    pac = bti = sb = 0
    for idx in range(e_phnum):
        off = e_phoff + idx * e_phentsize
        p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from("<IIQQQQQQ", mdt, off)
        bfile = os.path.join(base_dir, f"{stem}.b{idx:02d}")
        seg_bytes = b""
        source = "missing"
        if os.path.exists(bfile):
            seg_bytes = open(bfile, "rb").read()
            source = os.path.basename(bfile)
        elif p_offset + p_filesz <= len(mdt) and p_filesz > 0:
            seg_bytes = mdt[p_offset:p_offset + p_filesz]
            source = "embedded"
        if (p_flags & 1) and len(seg_bytes) >= 4:
            for o in range(0, len(seg_bytes) - 3, 4):
                w = struct.unpack_from("<I", seg_bytes, o)[0]
                if w in (0xD503233F, 0xD503237F, 0xD65F0BFF, 0xD65F0FFF):
                    pac += 1
                elif w in (0xD503245F, 0xD503249F, 0xD50324DF):
                    bti += 1
                elif w == 0xD50330FF:
                    sb += 1
        phdrs.append({
            "index": idx,
            "type": hex(p_type),
            "flags": hex(p_flags),
            "vaddr": hex(p_vaddr),
            "paddr": hex(p_paddr),
            "filesz": hex(p_filesz),
            "memsz": hex(p_memsz),
            "source": source,
            "loaded_bytes": len(seg_bytes),
        })
    return {
        "file": os.path.abspath(mdt_path),
        "sha256": hashlib.sha256(mdt).hexdigest(),
        "machine": hex(e_machine),
        "entry": hex(e_entry),
        "phdr_count": e_phnum,
        "phdrs": phdrs,
        "hardening_hits": {"pac": pac, "bti": bti, "sb": sb},
    }


def main() -> int:
    if len(sys.argv) < 3 or sys.argv[1] not in ("uefi", "mbn"):
        print("Usage: mbn_fv_inspector.py <uefi|mbn> <path>", file=sys.stderr)
        return 2
    res = inspect_uefi_or_shim(sys.argv[2]) if sys.argv[1] == "uefi" else inspect_mbn_split(sys.argv[2])
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
