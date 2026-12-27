#!/usr/bin/env python3
"""Fast pure-Python ARM64 PE32+ inspector for Qualcomm Windows KMD drivers."""
import hashlib
import json
import os
import re
import struct
import sys


def calc_pe_checksum(data: bytes, csum_off: int) -> int:
    total = 0
    n = len(data)
    for i in range(0, n - (n % 2), 2):
        if i == csum_off or i == csum_off + 2:
            continue
        total += data[i] | (data[i + 1] << 8)
        total = (total & 0xFFFF) + (total >> 16)
    if n % 2:
        total += data[-1]
        total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (total + n) & 0xFFFFFFFF


def inspect_pe(path: str, query: str = "") -> dict:
    with open(path, "rb") as f:
        data = f.read()
    if len(data) < 0x100 or data[:2] != b"MZ":
        raise ValueError("Not a valid MZ/PE file")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError("Missing PE signature")
    coff_off = e_lfanew + 4
    machine, num_sec, timestamp, _, _, opt_size, chars = struct.unpack_from("<HHIIIHH", data, coff_off)
    opt_off = coff_off + 20
    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic != 0x20B:
        raise ValueError(f"Expected PE32+ (0x20B), got {hex(magic)}")
    entry_rva = struct.unpack_from("<I", data, opt_off + 16)[0]
    image_base = struct.unpack_from("<Q", data, opt_off + 24)[0]
    size_of_image = struct.unpack_from("<I", data, opt_off + 56)[0]
    stored_csum = struct.unpack_from("<I", data, opt_off + 64)[0]
    subsystem, dll_chars = struct.unpack_from("<HH", data, opt_off + 68)
    num_rvas = struct.unpack_from("<I", data, opt_off + 108)[0]
    dirs = {}
    dir_names = [
        "EXPORT", "IMPORT", "RESOURCE", "EXCEPTION", "SECURITY", "BASERELOC",
        "DEBUG", "ARCH", "GLOBALPTR", "TLS", "LOAD_CONFIG", "BOUND_IMPORT",
        "IAT", "DELAY_IMPORT", "CLR", "RESERVED",
    ]
    for i in range(min(num_rvas, len(dir_names))):
        rva, sz = struct.unpack_from("<II", data, opt_off + 112 + i * 8)
        if rva or sz:
            dirs[dir_names[i]] = {"rva": hex(rva), "size": hex(sz)}
    sec_off = opt_off + opt_size
    sections = []
    for i in range(num_sec):
        raw_name, vsize, vrva, rsize, roff, _, _, _, _, schars = struct.unpack_from("<8sIIIIIIHHI", data, sec_off + i * 40)
        sections.append({
            "name": raw_name.split(b"\x00", 1)[0].decode("ascii", errors="replace"),
            "rva": hex(vrva),
            "vsize": hex(vsize),
            "raw_off": hex(roff),
            "raw_size": hex(rsize),
            "chars": hex(schars),
        })
    comp_csum = calc_pe_checksum(data, opt_off + 64)
    res = {
        "file": os.path.abspath(path),
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "machine": hex(machine),
        "is_arm64": machine == 0xAA64,
        "image_base": hex(image_base),
        "entry_rva": hex(entry_rva),
        "size_of_image": hex(size_of_image),
        "subsystem": subsystem,
        "dll_characteristics": hex(dll_chars),
        "stored_checksum": hex(stored_csum),
        "computed_checksum": hex(comp_csum),
        "checksum_ok": stored_csum == comp_csum,
        "has_pdata": "EXCEPTION" in dirs,
        "has_reloc": "BASERELOC" in dirs,
        "has_security_sig": "SECURITY" in dirs,
        "directories": dirs,
        "sections": sections,
    }
    if query:
        hits = []
        for enc, label in ((query.encode("ascii", errors="ignore"), "ascii"), (query.encode("utf-16le"), "utf16le")):
            if not enc:
                continue
            pos = 0
            while len(hits) < 25:
                idx = data.find(enc, pos)
                if idx < 0:
                    break
                hits.append({"encoding": label, "file_offset": hex(idx)})
                pos = idx + 1
        res["string_hits"] = hits
    return res


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: scan_qcom_sys.py <pe_file> [substring_query]", file=sys.stderr)
        return 2
    q = sys.argv[2] if len(sys.argv) > 2 else ""
    print(json.dumps(inspect_pe(sys.argv[1], q), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
