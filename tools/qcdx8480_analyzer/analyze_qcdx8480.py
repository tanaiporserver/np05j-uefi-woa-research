#!/usr/bin/env python3
"""
ARM64 PE32+ Binary Analyzer for Qualcomm WDDM GPU Kernel Drivers (qcdxkm8480.sys / qcdxkm8380.sys).
Targets Path A (Render-Only Adreno 830v2 0x44050001 port onto nubia REDMAGIC Astra NP05J SM8750).

Capabilities:
  1. Validates ARM64 PE32+ headers, sections, imports (DxgkInitialize, PoFx*, etc.), CheckSum.
  2. Locates Adreno firmware string references (ASCII & UTF-16LE: zap, sqe, gmu, aqe, gen80*).
  3. Locates WDDM memory/registry strings (SystemPartitionCommitLimitPercentage, TdrDelay, etc.).
  4. Scans executable sections for Adreno Chip ID immediates (0x4405/0x4401/0x4305/0x0800/0x0801)
     and disassembles surrounding ARM64 instructions with Capstone.
  5. Emits structured JSON + Markdown analysis report for patch_qcdx8480.py.
"""

import argparse
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

import pefile
from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

INTERESTING_STRINGS = [
    "gen80000",
    "gen80100",
    "gen70500",
    "gen70900",
    "gen71500",
    "zap.mbn",
    "sqe.fw",
    "gmu.bin",
    "aqe.fw",
    "qcdxkm",
    "SystemPartitionCommitLimitPercentage",
    "SystemMemoryCommitLimit",
    "NumberOfVideoPresentSources",
    "DisplayOnly",
    "RenderOnly",
    "Adreno",
    "DxgkDdiStartDevice",
    "MDSS",
    "MDP",
    "RBBM",
    "KGSL",
]

CHIP_ID_PATTERNS = [
    ("Adreno830_v1 (0x44050000)", 0x44050000),
    ("Adreno830_v2_NP05J (0x44050001)", 0x44050001),
    ("Adreno880_X2 (0x44010000)", 0x44010000),
    ("Adreno880_X2_v2 (0x44010001)", 0x44010001),
    ("Adreno740/X1 (0x43050C01)", 0x43050C01),
    ("AdrenoX1_85 (0x43051401)", 0x43051401),
]


def find_strings(data: bytes, needle: str, limit: int = 8) -> list[dict]:
    hits = []
    # ASCII search
    pat_a = needle.encode("ascii")
    pos = 0
    while len(hits) < limit:
        idx = data.find(pat_a, pos)
        if idx == -1:
            break
        end = data.find(b"\x00", idx, min(len(data), idx + 128))
        raw = data[idx : (end if end != -1 else idx + 64)]
        hits.append({"encoding": "ascii", "file_off": f"{idx:#x}", "text": raw.decode("ascii", errors="replace")})
        pos = idx + len(pat_a)

    # UTF-16LE search
    pat_u = needle.encode("utf-16-le")
    pos = 0
    while len(hits) < limit * 2:
        idx = data.find(pat_u, pos)
        if idx == -1:
            break
        end = data.find(b"\x00\x00", idx, min(len(data), idx + 256))
        if end != -1 and (end - idx) % 2 == 1:
            end += 1
        raw = data[idx : (end if end != -1 else idx + 128)]
        hits.append({"encoding": "utf16le", "file_off": f"{idx:#x}", "text": raw.decode("utf-16-le", errors="replace")})
        pos = idx + len(pat_u)
    return hits


def analyze_binary(sys_path: Path) -> dict:
    raw = sys_path.read_bytes()
    pe = pefile.PE(data=raw)

    machine = pe.FILE_HEADER.Machine
    image_base = pe.OPTIONAL_HEADER.ImageBase

    sections = []
    for s in pe.sections:
        sections.append(
            {
                "name": s.Name.rstrip(b"\x00").decode("ascii", errors="replace"),
                "va": f"{s.VirtualAddress:#x}",
                "vsize": f"{s.Misc_VirtualSize:#x}",
                "raw_off": f"{s.PointerToRawData:#x}",
                "raw_size": f"{s.SizeOfRawData:#x}",
                "chars": f"{s.Characteristics:#010x}",
            }
        )

    imports = {}
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll.decode("ascii", errors="replace")
            funcs = [imp.name.decode("ascii", errors="replace") for imp in entry.imports if imp.name]
            wddm_or_pep = [
                f for f in funcs
                if any(k in f for k in ("Dxgk", "PoFx", "MmMapIo", "ZwOpenKey", "RtlQueryRegistry", "ExAllocate"))
            ]
            if wddm_or_pep:
                imports[dll] = wddm_or_pep[:25]

    string_hits = {}
    for s in INTERESTING_STRINGS:
        found = find_strings(raw, s)
        if found:
            string_hits[s] = found

    chip_hits = []
    for label, val in CHIP_ID_PATTERNS:
        b4 = struct.pack("<I", val)
        pos = 0
        offs = []
        while len(offs) < 10:
            idx = raw.find(b4, pos)
            if idx == -1:
                break
            offs.append(f"{idx:#x}")
            pos = idx + 4
        if offs:
            chip_hits.append({"label": label, "value": f"{val:#010x}", "file_offsets": offs})

    # Sample ARM64 movz/movk sequences loading 0x4405 or 0x4401 upper 16 bits in .text/PAGE
    movk_hits = []
    if machine == 0xAA64:
        for sec in pe.sections:
            if not (sec.Characteristics & 0x20000000):  # IMAGE_SCN_MEM_EXECUTE
                continue
            sdata = sec.get_data()
            # Scan 4-byte aligned words for MOVK/MOVZ with hw=1 (shift 16) imm16 in {0x4405, 0x4401, 0x4305}
            for off in range(0, len(sdata) - 4, 4):
                w = struct.unpack_from("<I", sdata, off)[0]
                # movk wD, #imm16, lsl #16 -> bits[31:21] = 0b01110010101 (0x395)
                if ((w >> 21) & 0x7FF) in (0x395, 0x295):
                    imm16 = (w >> 5) & 0xFFFF
                    if imm16 in (0x4405, 0x4401, 0x4305):
                        rva = sec.VirtualAddress + off
                        f_off = sec.PointerToRawData + off
                        ctx_start = max(0, off - 8)
                        ctx_bytes = sdata[ctx_start : min(len(sdata), off + 16)]
                        dis = [f"{i.address:#x}: {i.mnemonic} {i.op_str}" for i in md.disasm(ctx_bytes, sec.VirtualAddress + ctx_start)]
                        movk_hits.append(
                            {
                                "section": sec.Name.rstrip(b"\x00").decode(errors="replace"),
                                "rva": f"{rva:#x}",
                                "file_off": f"{f_off:#x}",
                                "imm16": f"{imm16:#06x}",
                                "disasm": dis,
                            }
                        )
                        if len(movk_hits) >= 24:
                            break
            if len(movk_hits) >= 24:
                break

    sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
    result = {
        "file": str(sys_path),
        "size_bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "machine": f"{machine:#06x}" + (" (ARM64)" if machine == 0xAA64 else ""),
        "image_base": f"{image_base:#x}",
        "checksum_header": f"{pe.OPTIONAL_HEADER.CheckSum:#010x}",
        "checksum_valid": bool(pe.verify_checksum()),
        "authenticode_signed": bool(sec_dir.VirtualAddress and sec_dir.Size),
        "sections": sections,
        "key_imports": imports,
        "string_hits": string_hits,
        "chip_id_table_hits": chip_hits,
        "arm64_chip_id_movk_hits": movk_hits,
    }
    return result


def main():
    ap = argparse.ArgumentParser(description="Analyze Qualcomm ARM64 WDDM GPU driver binary")
    ap.add_argument("sys_file", type=Path, help="Path to qcdxkm8480.sys (or qcdxkm8380.sys)")
    ap.add_argument("-o", "--out-json", type=Path, default=None, help="Output JSON report path")
    args = ap.parse_args()

    res = analyze_binary(args.sys_file)
    if args.out_json:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        args.out_json.write_text(json.dumps(res, indent=2), encoding="utf-8")
        print(f"[OK] Saved JSON analysis -> {args.out_json}")

    print(f"=== Qualcomm WDDM Analysis: {args.sys_file.name} ===")
    print(f"  Arch/Size : {res['machine']}, {res['size_bytes']:,} bytes, SHA256={res['sha256'][:16]}...")
    print(f"  CheckSum  : {res['checksum_header']} (valid={res['checksum_valid']}), Signed={res['authenticode_signed']}")
    print(f"  Sections  : {len(res['sections'])} ({', '.join(s['name'] for s in res['sections'][:6])})")
    print(f"  Key Imports: {', '.join(res['key_imports'].keys())}")
    print(f"  String Groups Matched: {len(res['string_hits'])} ({', '.join(res['string_hits'].keys())})")
    print(f"  Chip ID Table Hits   : {len(res['chip_id_table_hits'])}")
    print(f"  ARM64 MOVK/MOVZ Hits : {len(res['arm64_chip_id_movk_hits'])}")


if __name__ == "__main__":
    main()
