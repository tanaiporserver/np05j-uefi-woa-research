#!/usr/bin/env python3
"""
Function-level ARM64 PE/EFI binary analyzer comparing stock NP05J Qualcomm DXE
drivers against known-working patched references in Mu-Silicium/Binaries
(pagani, onyx, annibale, dodge, aston, b5q, gts8p).

Uses debug-string anchors + function prologue/epilogue segmentation + normalized
ARM64 opcode diffing (ignoring PC-relative ADRP/ADD/LDR/BL target offset shifts)
to pinpoint every exact binary patch site in NP05J's authentic DXE binaries.
"""

import difflib
import json
import re
import struct
import sys
from collections import defaultdict
from pathlib import Path

import pefile
from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

NP05J_EFI = Path("/home/antigravity/np05j-woa/extracted/uefi_fv/efi")
BINS_DIR = Path("/home/antigravity/np05j-woa/Mu-Silicium/Binaries")


def extract_functions(path: Path):
    raw = path.read_bytes()
    pe = pefile.PE(data=raw)
    sec = [s for s in pe.sections if s.Name.startswith(b".text")][0]
    code = raw[sec.PointerToRawData : sec.PointerToRawData + sec.SizeOfRawData]
    base_va = pe.OPTIONAL_HEADER.ImageBase

    # Disassemble all 4-byte words in .text
    insns = []
    for off in range(0, len(code) - 3, 4):
        rva = sec.VirtualAddress + off
        va = base_va + rva
        w = struct.unpack_from("<I", code, off)[0]
        dis = list(md.disasm(code[off : off + 4], va))
        if dis:
            d = dis[0]
            insns.append((rva, off + sec.PointerToRawData, w, d.mnemonic, d.op_str))
        else:
            insns.append((rva, off + sec.PointerToRawData, w, ".word", f"{w:#010x}"))

    # Identify function starts using BL targets + prologue patterns + entry point
    starts = {pe.OPTIONAL_HEADER.AddressOfEntryPoint}
    for rva, foff, w, mnem, ops in insns:
        if mnem == "bl" and ops.startswith("#"):
            try:
                tgt_va = int(ops[1:], 0)
                tgt_rva = tgt_va - base_va
                if sec.VirtualAddress <= tgt_rva < sec.VirtualAddress + sec.SizeOfRawData:
                    starts.add(tgt_rva)
            except Exception:
                pass
        # Also detect prologue right after RET/B/NOP/UDF
    idx_by_rva = {x[0]: i for i, x in enumerate(insns)}
    for i in range(1, len(insns)):
        prev_m = insns[i - 1][3]
        cur_m, cur_o = insns[i][3], insns[i][4]
        if prev_m in ("ret", "udf", "brk", "nop") and (
            (cur_m == "sub" and cur_o.startswith("sp, sp,"))
            or (cur_m == "stp" and "[sp," in cur_o and "!" in cur_o)
            or (cur_m == "str" and "x30, [sp," in cur_o)
        ):
            starts.add(insns[i][0])

    sorted_starts = sorted(s for s in starts if s in idx_by_rva)
    funcs = []
    for fi, srva in enumerate(sorted_starts):
        si = idx_by_rva[srva]
        ei = idx_by_rva[sorted_starts[fi + 1]] if fi + 1 < len(sorted_starts) else len(insns)
        f_insns = insns[si:ei]
        # Trim trailing zero/nop padding
        while f_insns and f_insns[-1][2] in (0x00000000, 0xD503201F):
            f_insns = f_insns[:-1]
        if not f_insns:
            continue

        # Resolve ASCII/UTF-16 strings referenced via ADRP+ADD
        adrps = {}
        strs = []
        for rva, foff, w, mnem, ops in f_insns:
            if mnem == "adrp":
                p = [x.strip() for x in ops.split(",")]
                if len(p) == 2 and p[1].startswith("#"):
                    adrps[p[0]] = int(p[1][1:], 0)
            elif mnem == "add":
                p = [x.strip() for x in ops.split(",")]
                if len(p) == 3 and p[1] in adrps and p[2].startswith("#"):
                    try:
                        trva = adrps[p[1]] + int(p[2][1:], 0) - base_va
                        tfoff = pe.get_offset_from_rva(trva)
                        chunk = raw[tfoff : tfoff + 100]
                        asc = chunk.split(b"\x00", 1)[0]
                        if len(asc) >= 4 and all(32 <= c < 127 or c in (9, 10, 13) for c in asc):
                            s = asc.decode("ascii").strip()
                            if not s.endswith(".c") and "ASSERT" not in s:
                                strs.append(s)
                        else:
                            u = []
                            for k in range(0, min(len(chunk) - 1, 80), 2):
                                ch = chunk[k] | (chunk[k + 1] << 8)
                                if ch == 0:
                                    break
                                if 32 <= ch < 127:
                                    u.append(chr(ch))
                                else:
                                    u = []
                                    break
                            if len(u) >= 4:
                                strs.append("L:" + "".join(u).strip())
                    except Exception:
                        pass
        funcs.append(
            {
                "rva": srva,
                "foff": f_insns[0][1],
                "len": len(f_insns),
                "insns": f_insns,
                "strings": list(dict.fromkeys(strs)),
            }
        )
    return pe, raw, funcs


def norm_insn(mnem: str, ops: str) -> str:
    """Normalize PC-relative / address-dependent operands so identical compiled code matches."""
    if mnem in ("adrp", "adr"):
        reg = ops.split(",")[0].strip()
        return f"{mnem} {reg}, #ADDR"
    if mnem in ("bl", "b"):
        return f"{mnem} #TGT"
    if mnem.startswith("b.") or mnem in ("cbz", "cbnz", "tbz", "tbnz"):
        parts = [p.strip() for p in ops.split(",")]
        parts[-1] = "#TGT"
        return f"{mnem} " + ", ".join(parts)
    if mnem == "add":
        parts = [p.strip() for p in ops.split(",")]
        if len(parts) == 3 and parts[2].startswith("#") and parts[0] != "sp" and parts[1] != "sp":
            # Keep small immediates (<= 0x20), normalize page-offset adds
            try:
                v = int(parts[2][1:], 0)
                if v > 0x20:
                    return f"add {parts[0]}, {parts[1]}, #OFF"
            except Exception:
                pass
    if mnem in ("ldr", "ldrb", "ldrh", "str", "strb", "strh"):
        # Normalize large global offsets [x8, #0x450]
        ops2 = re.sub(r"#0x[0-9a-fA-F]{3,}", "#GLOB", ops)
        return f"{mnem} {ops2}"
    return f"{mnem} {ops}"


def compare_drivers(np_name: str, ref_dev: str, ref_rel: str, interesting_keywords=None):
    p_np = NP05J_EFI / f"{np_name}.efi"
    p_ref = BINS_DIR / ref_dev / ref_rel
    if not p_np.exists() or not p_ref.exists():
        print(f"[SKIP] {np_name} vs {ref_dev}: missing file")
        return

    _, _, funcs_np = extract_functions(p_np)
    _, _, funcs_ref = extract_functions(p_ref)

    # Map unique string signatures -> functions
    by_str_np = defaultdict(list)
    for f in funcs_np:
        for s in f["strings"]:
            by_str_np[s].append(f)

    by_str_ref = defaultdict(list)
    for f in funcs_ref:
        for s in f["strings"]:
            by_str_ref[s].append(f)

    # Match functions that share at least one unique string (appears in <= 2 funcs)
    matched_pairs = []
    seen_pairs = set()
    for s, fl_ref in by_str_ref.items():
        fl_np = by_str_np.get(s)
        if not fl_np:
            continue
        if len(fl_ref) == 1 and len(fl_np) == 1:
            fa, fb = fl_np[0], fl_ref[0]
            key = (fa["rva"], fb["rva"])
            if key not in seen_pairs:
                seen_pairs.add(key)
                matched_pairs.append((fa, fb, s))

    print(f"\n==================== {np_name} (NP05J) vs {ref_dev}/{Path(ref_rel).name} ====================")
    print(f"  Functions: NP05J={len(funcs_np)}, {ref_dev}={len(funcs_ref)}, string-matched={len(matched_pairs)}")

    patch_candidates = []
    for fa, fb, anchor in matched_pairs:
        if abs(fa["len"] - fb["len"]) > 12:
            continue
        na = [norm_insn(x[3], x[4]) for x in fa["insns"]]
        nb = [norm_insn(x[3], x[4]) for x in fb["insns"]]
        if na == nb:
            continue
        sm = difflib.SequenceMatcher(None, na, nb)
        ratio = sm.ratio()
        if ratio < 0.72:
            continue
        # Extract concise replaced instructions (typical binary patch = 1..4 instructions changed!)
        diffs = []
        for tag, i1, i2, j1, j2 in sm.get_opcodes():
            if tag == "equal":
                continue
            if (i2 - i1) <= 6 and (j2 - j1) <= 6:
                a_slice = fa["insns"][i1:i2]
                b_slice = fb["insns"][j1:j2]
                # Filter out pure constant line-number changes like mov w1, #0x123 -> mov w1, #0x125
                if len(a_slice) == 1 and len(b_slice) == 1:
                    if a_slice[0][3] == "mov" and b_slice[0][3] == "mov" and a_slice[0][4].startswith("w1, #"):
                        continue
                diffs.append((tag, a_slice, b_slice))
        if diffs:
            patch_candidates.append((ratio, anchor, fa, fb, diffs))

    # Sort by highest similarity (most surgical 1-2 instruction binary patches first!)
    patch_candidates.sort(key=lambda x: (-x[0], len(x[4])))
    print(f"  High-similarity diff functions: {len(patch_candidates)}")
    for ratio, anchor, fa, fb, diffs in patch_candidates[:12]:
        print(f"  [sim={ratio:.3f}] NP05J func={fa['rva']:#x} (foff={fa['foff']:#x}, {fa['len']} insns) | anchor={anchor[:70]!r}")
        for tag, asl, bsl in diffs[:6]:
            a_txt = " ; ".join(f"{x[0]:#x}({x[1]:#x}): {x[3]} {x[4]} [{x[2]:#010x}]" for x in asl)
            b_txt = " ; ".join(f"{x[0]:#x}: {x[3]} {x[4]} [{x[2]:#010x}]" for x in bsl)
            print(f"     {tag.upper()}:")
            print(f"       NP05J: {a_txt}")
            print(f"       REF  : {b_txt}")


def main():
    pairs = [
        ("ClockDxe", "pagani", "QcomPkg/Drivers/ClockDxe/ClockDxe.efi"),
        ("RscDxe", "onyx", "QcomPkg/Drivers/RscDxe/RscDxe.efi"),
        ("FeatureEnablerDxe", "onyx", "QcomPkg/Drivers/FeatureEnablerDxe/FeatureEnablerDxe.efi"),
        ("SPMI", "pagani", "QcomPkg/Drivers/SPMIDxe/SPMIDxe.efi"),
        ("PmicDxe", "annibale", "QcomPkg/Drivers/PmicDxe/PmicDxeLa.efi"),
        ("TzDxeLA", "pagani", "QcomPkg/Drivers/TzDxe/TzDxeLA.efi"),
        ("UFSDxe", "pagani", "QcomPkg/Drivers/UFSDxe/UFSDxe.efi"),
        ("UsbConfigDxe", "pagani", "QcomPkg/Drivers/UsbConfigDxe/UsbConfigDxe.efi"),
        ("UsbPwrCtrlDxe", "annibale", "QcomPkg/Drivers/UsbPwrCtrlDxe/UsbPwrCtrlDxe.efi"),
        ("QcomChargerDxeLA", "annibale", "QcomPkg/Drivers/QcomChargerDxe/QcomChargerDxeLA.efi"),
        ("ButtonsDxe", "pagani", "QcomPkg/Drivers/ButtonsDxe/ButtonsDxe.efi"),
        ("UsbMsdDxe", "pagani", "QcomPkg/Drivers/UsbMsdDxe/UsbMsdDxe.efi"),
        ("DisplayDxe", "aston", "QcomPkg/Drivers/DisplayDxe/DisplayDxe.efi"),
        ("DisplayDxe", "gts8p", "QcomPkg/Drivers/DisplayDxe/DisplayDxe.efi"),
    ]
    if len(sys.argv) > 1:
        flt = sys.argv[1].lower()
        pairs = [p for p in pairs if flt in p[0].lower()]
    for args in pairs:
        compare_drivers(*args)


if __name__ == "__main__":
    main()
