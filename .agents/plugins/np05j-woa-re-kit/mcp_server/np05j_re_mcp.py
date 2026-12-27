#!/usr/bin/env python3
"""
np05j-re-mcp: Fast, read-only, zero-dependency Python 3 stdio MCP server for
Nubia RedMagic Pad 3 Pro / Astra (NP05J, SM8750P) Windows on ARM64 RE.

Exposes 8 read-only tools:
  1. arm64_find_xrefs
  2. pe_disasm_arm64
  3. mbn_inspect_split
  4. qcom_kmd_xml_dump
  5. dtbo_acpi_lookup
  6. patch_preflight_audit
  7. ramdump_triage
  8. arm64_gic_irq_map
"""
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
from typing import Any, Dict, List, Optional, Tuple

try:
    import capstone  # type: ignore
    _HAS_CAPSTONE = True
except Exception:
    capstone = None
    _HAS_CAPSTONE = False

SERVER_NAME = "np05j-re-mcp"
SERVER_VERSION = "1.0.0"

# Gunyah / VMID 0x2d reserved GIC SPIs (add +32 for GIC INTID/GSIV)
RESERVED_SPIS = {
    279: "VMID 0x2d gpi_dma1 (reserved)",
    316: "VMID 0x2d apps_smmu@15000000 CB (reserved)",
    612: "Gunyah rm_env reserved_dev_irq",
    625: "VMID 0x2d PDC (reserved)",
    960: "Gunyah RM RPC MsgQ TX (INTID 992)",
    961: "Gunyah RM RPC MsgQ RX (INTID 993)",
    962: "qcom,scm-v1.1 smc_wqs (INTID 994)",
}

KNOWN_SM8750_INTIDS = {
    115: {"spi": 83, "node": "mdss@ae00000", "dsdt": "GPU0 (QCOM0F36 VSYNC_INTERRUPT)", "mmio": "0x0AE00000"},
    165: {"spi": 133, "node": "ssusb@a600000", "dsdt": "URS0 / USB0 (PNP0CA1)", "mmio": "0x0A600000"},
    240: {"spi": 208, "node": "tlmm@f100000", "dsdt": "GIO0 (QCOM0F0C)", "mmio": "0x0F100000"},
    261: {"spi": 229, "node": "ipcc_mproc@406000", "dsdt": "IPCC (QCOM1046)", "mmio": "0x00406000"},
    297: {"spi": 265, "node": "ufshc@1d84000", "dsdt": "UFS0 (QCOM24A5)", "mmio": "0x01D84000"},
    389: {"spi": 357, "node": "qupv3_se4_spi@a90000", "dsdt": "TP00 (SYNA8874 SPI4)", "mmio": "0x00A90000"},
    493: {"spi": 461, "node": "qupv3_se14_4uart@898000", "dsdt": "BT HS-UART", "mmio": "0x00898000"},
    499: {"spi": 467, "node": "qupv3_hub_i2c3@98c000", "dsdt": "I2C3 (QCOM0F10 -> TFA0, RGB0)", "mmio": "0x0098C000"},
    500: {"spi": 468, "node": "qupv3_hub_i2c4@990000", "dsdt": "I2C4 (QCOM0F10 -> HAP0)", "mmio": "0x00990000"},
    504: {"spi": 472, "node": "qupv3_hub_i2c8@9a0000", "dsdt": "I2C8 (QCOM0F10 -> BOS0, TAG0)", "mmio": "0x009A0000"},
    652: {"spi": 620, "node": "GPIO 162 -> PDC 109", "dsdt": "TP00 ATTN (SYNA8874)", "mmio": "0x0F1A2000"},
    706: {"spi": 674, "node": "kgsl_smmu@3da0000", "dsdt": "IORT Node[0] NSgCfgIrpt", "mmio": "0x03DA0000"},
}


# ---------------------------------------------------------------------------
# Pure-Python PE32+ Parser
# ---------------------------------------------------------------------------
class PEImage:
    DIR_NAMES = [
        "EXPORT", "IMPORT", "RESOURCE", "EXCEPTION", "SECURITY", "BASERELOC",
        "DEBUG", "ARCH", "GLOBALPTR", "TLS", "LOAD_CONFIG", "BOUND_IMPORT",
        "IAT", "DELAY_IMPORT", "CLR", "RESERVED",
    ]

    def __init__(self, path: str):
        self.path = os.path.abspath(path)
        with open(self.path, "rb") as f:
            self.data = f.read()
        if len(self.data) < 0x100 or self.data[:2] != b"MZ":
            raise ValueError(f"Not a valid MZ/PE file: {self.path}")
        self.e_lfanew = struct.unpack_from("<I", self.data, 0x3C)[0]
        if self.data[self.e_lfanew:self.e_lfanew + 4] != b"PE\x00\x00":
            raise ValueError(f"Missing PE signature: {self.path}")
        coff = self.e_lfanew + 4
        (
            self.machine,
            self.num_sections,
            self.timestamp,
            _,
            _,
            self.opt_size,
            self.characteristics,
        ) = struct.unpack_from("<HHIIIHH", self.data, coff)
        self.opt_off = coff + 20
        self.magic = struct.unpack_from("<H", self.data, self.opt_off)[0]
        if self.magic != 0x20B:
            raise ValueError(f"Only PE32+ (0x20B) supported, got {hex(self.magic)}")
        self.entry_rva = struct.unpack_from("<I", self.data, self.opt_off + 16)[0]
        self.image_base = struct.unpack_from("<Q", self.data, self.opt_off + 24)[0]
        self.size_of_image = struct.unpack_from("<I", self.data, self.opt_off + 56)[0]
        self.checksum_off = self.opt_off + 64
        self.stored_checksum = struct.unpack_from("<I", self.data, self.checksum_off)[0]
        self.subsystem, self.dll_chars = struct.unpack_from("<HH", self.data, self.opt_off + 68)
        self.num_rvas = struct.unpack_from("<I", self.data, self.opt_off + 108)[0]

        self.dirs: Dict[str, Tuple[int, int]] = {}
        for i in range(min(self.num_rvas, len(self.DIR_NAMES))):
            rva, sz = struct.unpack_from("<II", self.data, self.opt_off + 112 + i * 8)
            self.dirs[self.DIR_NAMES[i]] = (rva, sz)

        self.sections: List[Dict[str, Any]] = []
        sec_off = self.opt_off + self.opt_size
        for i in range(self.num_sections):
            raw_name, vsize, vrva, rsize, roff, _, _, _, _, schars = struct.unpack_from(
                "<8sIIIIIIHHI", self.data, sec_off + i * 40
            )
            self.sections.append({
                "index": i + 1,
                "name": raw_name.split(b"\x00", 1)[0].decode("ascii", errors="replace"),
                "rva": vrva,
                "vsize": vsize,
                "raw_off": roff,
                "raw_size": rsize,
                "chars": schars,
                "exec": bool(schars & 0x20000000),
            })

    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()

    def computed_checksum(self) -> int:
        total = 0
        n = len(self.data)
        cs_off = self.checksum_off
        for i in range(0, n - (n % 2), 2):
            if i == cs_off or i == cs_off + 2:
                continue
            total += self.data[i] | (self.data[i + 1] << 8)
            total = (total & 0xFFFF) + (total >> 16)
        if n % 2:
            total += self.data[-1]
            total = (total & 0xFFFF) + (total >> 16)
        total = (total & 0xFFFF) + (total >> 16)
        return (total + n) & 0xFFFFFFFF

    def rva_to_offset(self, rva: int) -> Optional[int]:
        for s in self.sections:
            span = max(s["vsize"], s["raw_size"])
            if s["rva"] <= rva < s["rva"] + span:
                delta = rva - s["rva"]
                if delta < s["raw_size"]:
                    return s["raw_off"] + delta
                return None
        return None

    def offset_to_rva(self, off: int) -> Optional[int]:
        for s in self.sections:
            if s["raw_size"] > 0 and s["raw_off"] <= off < s["raw_off"] + s["raw_size"]:
                return s["rva"] + (off - s["raw_off"])
        return None

    def section_for_rva(self, rva: int) -> Optional[Dict[str, Any]]:
        for s in self.sections:
            span = max(s["vsize"], s["raw_size"])
            if s["rva"] <= rva < s["rva"] + span:
                return s
        return None

    def parse_address(self, addr: Any) -> int:
        val = int(str(addr), 0) if not isinstance(addr, int) else addr
        if val >= self.image_base and val < self.image_base + self.size_of_image:
            return val - self.image_base
        return val

    def reloc_entries_in_range(self, rva: int, length: int) -> List[Dict[str, Any]]:
        rel_rva, rel_sz = self.dirs.get("BASERELOC", (0, 0))
        if not rel_rva or not rel_sz:
            return []
        off = self.rva_to_offset(rel_rva)
        if off is None:
            return []
        end = min(len(self.data), off + rel_sz)
        pos = off
        hits = []
        end_rva = rva + length
        while pos + 8 <= end:
            page_rva, blk_sz = struct.unpack_from("<II", self.data, pos)
            if blk_sz < 8 or pos + blk_sz > end:
                break
            if page_rva + 0x1000 > rva and page_rva < end_rva:
                cnt = (blk_sz - 8) // 2
                for i in range(cnt):
                    entry = struct.unpack_from("<H", self.data, pos + 8 + i * 2)[0]
                    rtype = entry >> 12
                    roff = entry & 0xFFF
                    if rtype == 0:
                        continue
                    target = page_rva + roff
                    if rva <= target < end_rva or (target < rva < target + 8):
                        hits.append({"rva": hex(target), "type": rtype})
            pos += blk_sz
        return hits

    def pdata_entries_in_range(self, rva: int, length: int) -> List[Dict[str, Any]]:
        exc_rva, exc_sz = self.dirs.get("EXCEPTION", (0, 0))
        if not exc_rva or not exc_sz:
            return []
        off = self.rva_to_offset(exc_rva)
        if off is None:
            return []
        # ARM64 .pdata entries are 8 bytes: (BeginAddress RVA, UnwindData/Flag)
        hits = []
        end = min(len(self.data), off + exc_sz)
        end_rva = rva + length
        for p in range(off, end - 7, 8):
            begin_rva, unwind = struct.unpack_from("<II", self.data, p)
            if begin_rva == 0:
                continue
            flag = unwind & 0x3
            fn_len = ((unwind >> 2) & 0x7FF) * 4 if flag in (1, 2) else 4
            fn_end = begin_rva + max(4, fn_len)
            if begin_rva < end_rva and fn_end > rva:
                hits.append({"begin_rva": hex(begin_rva), "unwind_word": hex(unwind), "packed_flag": flag})
                if len(hits) >= 16:
                    break
        return hits

    def dvrt_info(self) -> Dict[str, Any]:
        lc_rva, lc_sz = self.dirs.get("LOAD_CONFIG", (0, 0))
        if not lc_rva or lc_sz < 0xD8:
            return {"present": False}
        off = self.rva_to_offset(lc_rva)
        if off is None or off + 0xE0 > len(self.data):
            return {"present": False}
        tbl_size = struct.unpack_from("<I", self.data, off)[0]
        if tbl_size < 0xD8:
            return {"present": False, "load_config_size": tbl_size}
        # IMAGE_LOAD_CONFIG_DIRECTORY64 offsets:
        # +0xC8 DynamicValueRelocTable (ULONGLONG), +0xD0 DynamicValueRelocTableOffset (DWORD), +0xD4 DynamicValueRelocTableSection (WORD)
        dvrt_va = struct.unpack_from("<Q", self.data, off + 0xC8)[0]
        dvrt_off = struct.unpack_from("<I", self.data, off + 0xD0)[0]
        dvrt_sec = struct.unpack_from("<H", self.data, off + 0xD4)[0]
        dvrt_rva = None
        if dvrt_sec > 0 and dvrt_sec <= len(self.sections):
            dvrt_rva = self.sections[dvrt_sec - 1]["rva"] + dvrt_off
        elif dvrt_va >= self.image_base:
            dvrt_rva = dvrt_va - self.image_base
        return {
            "present": bool(dvrt_rva),
            "dvrt_rva": hex(dvrt_rva) if dvrt_rva is not None else None,
            "dvrt_section": dvrt_sec,
            "dvrt_section_offset": hex(dvrt_off),
        }


# ---------------------------------------------------------------------------
# ARM64 Disassembler (Capstone primary, llvm-objdump/llvm-mc fallback)
# ---------------------------------------------------------------------------
def disasm_arm64(code: bytes, base_va: int) -> List[Dict[str, Any]]:
    if _HAS_CAPSTONE:
        md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
        out = []
        for insn in md.disasm(code, base_va):
            out.append({
                "va": hex(insn.address),
                "bytes": insn.bytes.hex(),
                "mnemonic": insn.mnemonic,
                "op_str": insn.op_str,
            })
        return out

    llvm_mc = shutil.which("llvm-mc") or "/opt/homebrew/opt/llvm/bin/llvm-mc"
    if os.path.exists(llvm_mc):
        hex_in = " ".join(f"0x{b:02x}" for b in code)
        proc = subprocess.run(
            [llvm_mc, "-disassemble", "-triple=aarch64-none-elf"],
            input=hex_in,
            text=True,
            capture_output=True,
            timeout=10,
        )
        out = []
        addr = base_va
        idx = 0
        for line in proc.stdout.splitlines():
            s = line.strip()
            if not s or s.startswith("."):
                continue
            parts = s.split(None, 1)
            mnem = parts[0]
            ops = parts[1] if len(parts) > 1 else ""
            raw = code[idx:idx + 4].hex() if idx + 4 <= len(code) else ""
            out.append({"va": hex(addr), "bytes": raw, "mnemonic": mnem, "op_str": ops})
            addr += 4
            idx += 4
        return out

    # Raw hex fallback if neither capstone nor llvm-mc exists
    out = []
    for i in range(0, len(code) - 3, 4):
        w = struct.unpack_from("<I", code, i)[0]
        out.append({"va": hex(base_va + i), "bytes": code[i:i + 4].hex(), "mnemonic": ".word", "op_str": hex(w)})
    return out


# ---------------------------------------------------------------------------
# Tool Implementations
# ---------------------------------------------------------------------------
def tool_arm64_find_xrefs(args: Dict[str, Any]) -> Dict[str, Any]:
    path = args["path"]
    query = str(args["query"])
    mode = str(args.get("mode", "auto")).lower()
    max_results = int(args.get("max_results", 40))

    pe = PEImage(path)
    target_rvas: Dict[int, str] = {}

    if mode in ("rva", "va") or (mode == "auto" and re.fullmatch(r"0x[0-9a-fA-F]+", query.strip())):
        rva = pe.parse_address(query.strip())
        target_rvas[rva] = f"addr:{hex(rva)}"
    else:
        encs = []
        if mode in ("auto", "ascii"):
            encs.append((query.encode("ascii", errors="ignore"), "ascii"))
        if mode in ("auto", "utf16", "utf16le"):
            encs.append((query.encode("utf-16le"), "utf16le"))
        for needle, label in encs:
            if not needle:
                continue
            pos = 0
            while len(target_rvas) < 64:
                idx = pe.data.find(needle, pos)
                if idx < 0:
                    break
                # Walk back to start of NUL-terminated string if query is a substring
                start = idx
                step = 2 if label == "utf16le" else 1
                limit = max(0, idx - 128)
                if step == 1:
                    while start > limit and 0x20 <= pe.data[start - 1] < 0x7F:
                        start -= 1
                else:
                    while start - 2 >= limit and 0x20 <= pe.data[start - 2] < 0x7F and pe.data[start - 1] == 0:
                        start -= 2
                for off_cand in (idx, start):
                    rva = pe.offset_to_rva(off_cand)
                    if rva is not None and rva not in target_rvas:
                        target_rvas[rva] = f"{label}@{hex(rva)}"
                pos = idx + 1

    if not target_rvas:
        return {"file": pe.path, "query": query, "targets": [], "xrefs": []}

    target_pages = {rva & ~0xFFF for rva in target_rvas}
    target_set = set(target_rvas.keys())
    xrefs: List[Dict[str, Any]] = []

    for sec in pe.sections:
        if not sec["exec"] or sec["raw_size"] < 4:
            continue
        raw = pe.data[sec["raw_off"]:sec["raw_off"] + sec["raw_size"]]
        base_rva = sec["rva"]
        # Map reg -> (adrp_rva, page_rva)
        adrp_regs: Dict[int, Tuple[int, int]] = {}
        n_words = len(raw) // 4
        words = struct.unpack_from(f"<{n_words}I", raw, 0)
        for i, insn in enumerate(words):
            pc_rva = base_rva + i * 4
            # BL target
            if (insn & 0xFC000000) == 0x94000000:
                imm26 = insn & 0x03FFFFFF
                if imm26 & 0x02000000:
                    imm26 -= 0x04000000
                dest = (pc_rva + imm26 * 4) & 0xFFFFFFFF
                if dest in target_set:
                    xrefs.append({
                        "kind": "BL",
                        "section": sec["name"],
                        "rva": hex(pc_rva),
                        "va": hex(pe.image_base + pc_rva),
                        "target_rva": hex(dest),
                        "target_label": target_rvas[dest],
                    })
                    if len(xrefs) >= max_results:
                        break
                continue

            # ADR Xd, label (+/-1 MiB)
            if (insn & 0x9F000000) == 0x10000000:
                immlo = (insn >> 29) & 0x3
                immhi = (insn >> 5) & 0x7FFFF
                imm = (immhi << 2) | immlo
                if imm & 0x100000:
                    imm -= 0x200000
                cand = (pc_rva + imm) & 0xFFFFFFFF
                if cand in target_set:
                    xrefs.append({
                        "kind": "ADR",
                        "section": sec["name"],
                        "rva": hex(pc_rva),
                        "va": hex(pe.image_base + pc_rva),
                        "target_rva": hex(cand),
                        "target_label": target_rvas[cand],
                    })
                    if len(xrefs) >= max_results:
                        break
                continue

            # ADRP Xd, page
            if (insn & 0x9F000000) == 0x90000000:
                rd = insn & 0x1F
                immlo = (insn >> 29) & 0x3
                immhi = (insn >> 5) & 0x7FFFF
                imm = (immhi << 2) | immlo
                if imm & 0x100000:
                    imm -= 0x200000
                page = ((pc_rva & ~0xFFF) + (imm << 12)) & 0xFFFFFFFF
                if page in target_pages:
                    adrp_regs[rd] = (pc_rva, page)
                elif rd in adrp_regs:
                    del adrp_regs[rd]
                continue

            # ADD Xd, Xn, #imm12 (sh=0)
            if (insn & 0xFFC00000) == 0x91000000:
                rd = insn & 0x1F
                rn = (insn >> 5) & 0x1F
                if rn in adrp_regs:
                    a_rva, page = adrp_regs[rn]
                    if pc_rva - a_rva <= 64:
                        imm12 = (insn >> 10) & 0xFFF
                        cand = page + imm12
                        if cand in target_set:
                            xrefs.append({
                                "kind": "ADRP+ADD",
                                "section": sec["name"],
                                "adrp_rva": hex(a_rva),
                                "rva": hex(pc_rva),
                                "va": hex(pe.image_base + pc_rva),
                                "target_rva": hex(cand),
                                "target_label": target_rvas[cand],
                            })
                            if len(xrefs) >= max_results:
                                break
                if rd != rn and rd in adrp_regs:
                    del adrp_regs[rd]
                continue

            # LDR (unsigned offset) Xd/Wd, [Xn, #imm]
            if (insn & 0x3B000000) == 0x39000000 and ((insn >> 22) & 0x3) in (1, 2, 3):
                rt = insn & 0x1F
                rn = (insn >> 5) & 0x1F
                if rn in adrp_regs:
                    a_rva, page = adrp_regs[rn]
                    if pc_rva - a_rva <= 64:
                        size_shift = (insn >> 30) & 0x3
                        imm12 = ((insn >> 10) & 0xFFF) << size_shift
                        cand = page + imm12
                        if cand in target_set:
                            xrefs.append({
                                "kind": "ADRP+LDR",
                                "section": sec["name"],
                                "adrp_rva": hex(a_rva),
                                "rva": hex(pc_rva),
                                "va": hex(pe.image_base + pc_rva),
                                "target_rva": hex(cand),
                                "target_label": target_rvas[cand],
                            })
                            if len(xrefs) >= max_results:
                                break
                if rt in adrp_regs:
                    del adrp_regs[rt]
        if len(xrefs) >= max_results:
            break

    # Also scan .rdata/.data for 64-bit pointer references (image_base + target_rva)
    if len(xrefs) < max_results and pe.image_base:
        target_vas = {pe.image_base + r: r for r in target_set}
        for sec in pe.sections:
            if sec["exec"] or sec["raw_size"] < 8:
                continue
            raw = pe.data[sec["raw_off"]:sec["raw_off"] + sec["raw_size"]]
            n_q = len(raw) // 8
            for qi, qval in enumerate(struct.unpack_from(f"<{n_q}Q", raw, 0)):
                if qval in target_vas:
                    trva = target_vas[qval]
                    prva = sec["rva"] + qi * 8
                    xrefs.append({
                        "kind": "DATA_PTR64",
                        "section": sec["name"],
                        "rva": hex(prva),
                        "va": hex(pe.image_base + prva),
                        "target_rva": hex(trva),
                        "target_label": target_rvas[trva],
                    })
                    if len(xrefs) >= max_results:
                        break
            if len(xrefs) >= max_results:
                break

    return {
        "file": pe.path,
        "sha256": pe.sha256(),
        "image_base": hex(pe.image_base),
        "query": query,
        "targets_matched": [{"rva": hex(k), "va": hex(pe.image_base + k), "label": v} for k, v in list(target_rvas.items())[:20]],
        "xref_count": len(xrefs),
        "xrefs": xrefs,
    }


def tool_pe_disasm_arm64(args: Dict[str, Any]) -> Dict[str, Any]:
    pe = PEImage(args["path"])
    rva = pe.parse_address(args["address"])
    count = max(1, min(int(args.get("count", 32)), 256))
    byte_len = count * 4
    off = pe.rva_to_offset(rva)
    if off is None or off + 4 > len(pe.data):
        raise ValueError(f"RVA {hex(rva)} is not mapped to file bytes in {pe.path}")
    code = pe.data[off:min(len(pe.data), off + byte_len)]
    sec = pe.section_for_rva(rva)
    insns = disasm_arm64(code, pe.image_base + rva)
    for idx, ins in enumerate(insns):
        ins["rva"] = hex(rva + idx * 4)
        ins["file_offset"] = hex(off + idx * 4)
    return {
        "file": pe.path,
        "section": sec["name"] if sec else None,
        "rva": hex(rva),
        "va": hex(pe.image_base + rva),
        "file_offset": hex(off),
        "reloc_overlaps": pe.reloc_entries_in_range(rva, len(code)),
        "pdata_overlaps": pe.pdata_entries_in_range(rva, len(code)),
        "dvrt": pe.dvrt_info(),
        "instructions": insns,
    }


def tool_mbn_inspect_split(args: Dict[str, Any]) -> Dict[str, Any]:
    mdt_path = os.path.abspath(args["mdt_path"])
    with open(mdt_path, "rb") as f:
        mdt = f.read()
    if len(mdt) < 64 or mdt[:4] != b"\x7fELF":
        raise ValueError("Not an ELF/MDT file")
    ei_class = mdt[4]
    if ei_class != 2:
        raise ValueError(f"Expected ELF64 (class=2), got {ei_class}")
    e_type, e_machine, _, e_entry, e_phoff, _, _, _, e_phentsize, e_phnum = struct.unpack_from("<HHIQQQIHHH", mdt, 16)
    base_dir = os.path.dirname(mdt_path)
    stem = os.path.splitext(os.path.basename(mdt_path))[0]

    phdrs = []
    dyn_entries = []
    pac = bti = sb = canary = 0
    for idx in range(e_phnum):
        off = e_phoff + idx * e_phentsize
        p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from("<IIQQQQQQ", mdt, off)
        bfile = os.path.join(base_dir, f"{stem}.b{idx:02d}")
        seg = b""
        source = "missing"
        if os.path.isfile(bfile):
            seg = open(bfile, "rb").read()
            source = os.path.basename(bfile)
        elif p_filesz > 0 and p_offset + p_filesz <= len(mdt):
            seg = mdt[p_offset:p_offset + p_filesz]
            source = "embedded"
        if p_type == 2 and len(seg) >= 16:  # PT_DYNAMIC
            for d_off in range(0, min(len(seg), 1024) - 15, 16):
                d_tag, d_val = struct.unpack_from("<qQ", seg, d_off)
                if d_tag == 0:
                    break
                dyn_entries.append({"tag": hex(d_tag), "val": hex(d_val)})
        if (p_flags & 1) and len(seg) >= 4:
            n_w = len(seg) // 4
            for w in struct.unpack_from(f"<{n_w}I", seg, 0):
                if w in (0xD503233F, 0xD503237F, 0xD65F0BFF, 0xD65F0FFF):
                    pac += 1
                elif w in (0xD503245F, 0xD503249F, 0xD50324DF):
                    bti += 1
                elif w == 0xD50330FF:
                    sb += 1
        if b"__stack_chk_fail" in seg or b"__stack_chk_guard" in seg:
            canary += 1
        phdrs.append({
            "index": idx,
            "type": hex(p_type),
            "flags": hex(p_flags),
            "vaddr": hex(p_vaddr),
            "paddr": hex(p_paddr),
            "filesz": hex(p_filesz),
            "memsz": hex(p_memsz),
            "source": source,
            "loaded_bytes": len(seg),
        })
    return {
        "file": mdt_path,
        "sha256": hashlib.sha256(mdt).hexdigest(),
        "machine": hex(e_machine),
        "entry": hex(e_entry),
        "phdr_count": e_phnum,
        "phdrs": phdrs,
        "pt_dynamic": dyn_entries[:32],
        "mitigations": {"pac_insns": pac, "bti_insns": bti, "sb_insns": sb, "stack_canary_refs": canary},
    }


def tool_qcom_kmd_xml_dump(args: Dict[str, Any]) -> Dict[str, Any]:
    pe = PEImage(args["sys_path"])
    filt = str(args.get("filter", "")).lower()
    max_results = int(args.get("max_results", 60))

    # Extract XML tag names / DSI parameters from .rdata / .data
    xml_pat = re.compile(rb"(?:DSI[A-Za-z0-9_]{3,48}|Panel[A-Za-z0-9_]{3,48}|DynamicRefresh[A-Za-z0-9_]{0,40}|ModeSwitch[A-Za-z0-9_]{0,40}|<[A-Za-z][A-Za-z0-9_]{2,40}>)")
    seen = set()
    entries = []
    for sec in pe.sections:
        if sec["name"] not in (".rdata", ".data", "PAGE", ".text") or sec["raw_size"] == 0:
            continue
        blob = pe.data[sec["raw_off"]:sec["raw_off"] + sec["raw_size"]]
        for m in xml_pat.finditer(blob):
            txt = m.group(0).decode("ascii", errors="ignore")
            if filt and filt not in txt.lower():
                continue
            rva = sec["rva"] + m.start()
            key = (txt, rva)
            if key in seen:
                continue
            seen.add(key)
            # Check for Qualcomm 0x45-stride descriptor table proximity (tag string <= 64 B followed by type/offset fields)
            next69 = blob[m.start() + 0x45:m.start() + 0x45 + 32]
            stride45_like = bool(re.match(rb"^[A-Za-z][A-Za-z0-9_]{3,31}\x00", next69))
            entries.append({
                "tag": txt,
                "section": sec["name"],
                "rva": hex(rva),
                "va": hex(pe.image_base + rva),
                "file_offset": hex(sec["raw_off"] + m.start()),
                "stride_0x45_table_hint": stride45_like,
            })
            if len(entries) >= max_results:
                break
        if len(entries) >= max_results:
            break
    return {
        "file": pe.path,
        "sha256": pe.sha256(),
        "filter": filt,
        "count": len(entries),
        "entries": entries,
    }


def tool_dtbo_acpi_lookup(args: Dict[str, Any]) -> Dict[str, Any]:
    query = str(args["query"]).strip()
    max_results = int(args.get("max_results", 40))
    roots = args.get("search_roots")
    if not roots:
        roots = [os.getcwd()]
        for cand in (
            "/Users/porserver/Documents/Decompile_Org_8480",
            "/Users/porserver/Downloads/vendor_boot_5.dts",
            "/home/antigravity/np05j-woa",
        ):
            if os.path.exists(cand) and cand not in roots:
                roots.append(cand)

    q_low = query.lower()
    # Normalize hex without leading zeros as secondary needle (e.g. 0x0098C000 -> 98c000)
    needles = {q_low}
    if q_low.startswith("0x"):
        stripped = q_low[2:].lstrip("0")
        if len(stripped) >= 3:
            needles.add(stripped)

    matches = []
    scanned_files = 0
    target_exts = (".dts", ".dtsi", ".dsl", ".asl", ".inf", ".h", ".c")

    def scan_one(fpath: str) -> None:
        nonlocal scanned_files
        if len(matches) >= max_results:
            return
        scanned_files += 1
        try:
            with open(fpath, "r", errors="ignore") as f:
                lines = f.read().splitlines()
        except OSError:
            return
        for i, line in enumerate(lines):
            ll = line.lower()
            if any(n in ll for n in needles):
                scope = ""
                for j in range(i, max(-1, i - 25), -1):
                    m = re.search(r"(Device\s*\([^)]+\)|[\w,\-@]+\s*\{)", lines[j])
                    if m:
                        scope = m.group(1).strip()
                        break
                matches.append({
                    "file": fpath,
                    "line": i + 1,
                    "scope": scope,
                    "text": line.strip()[:180],
                })
                if len(matches) >= max_results:
                    return

    for root in roots:
        if len(matches) >= max_results:
            break
        if os.path.isfile(root):
            scan_one(root)
            continue
        if not os.path.isdir(root):
            continue
        for r, dirs, files in os.walk(root):
            # Prune huge binary/git/cache dirs
            dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", "node_modules", "surgical") and not d.startswith(".venv")]
            depth = r[len(root):].count(os.sep)
            if depth > 4:
                dirs[:] = []
                continue
            for fn in sorted(files):
                if fn.lower().endswith(target_exts):
                    scan_one(os.path.join(r, fn))
                    if len(matches) >= max_results:
                        break
    return {"query": query, "scanned_files": scanned_files, "match_count": len(matches), "matches": matches}


def tool_patch_preflight_audit(args: Dict[str, Any]) -> Dict[str, Any]:
    pe = PEImage(args["pe_path"])
    rva = pe.parse_address(args["rva"])
    byte_len = max(1, int(args["byte_len"]))
    off = pe.rva_to_offset(rva)
    if off is None or off + byte_len > len(pe.data):
        raise ValueError(f"Range RVA {hex(rva)}+{byte_len} is out of file bounds")
    before = pe.data[off:off + byte_len]
    sec = pe.section_for_rva(rva)
    relocs = pe.reloc_entries_in_range(rva, byte_len)
    pdata = pe.pdata_entries_in_range(rva, byte_len)
    iat_rva, iat_sz = pe.dirs.get("IAT", (0, 0))
    iat_overlap = bool(iat_rva and iat_sz and rva < iat_rva + iat_sz and (rva + byte_len) > iat_rva)
    dvrt = pe.dvrt_info()
    dvrt_overlap = False
    if dvrt.get("present") and dvrt.get("dvrt_rva"):
        drva = int(dvrt["dvrt_rva"], 16)
        dvrt_overlap = (rva <= drva < rva + byte_len)
    comp_csum = pe.computed_checksum()
    all_zero = all(b == 0 for b in before)
    hazards = []
    if relocs:
        hazards.append(f"Overlaps {len(relocs)} .reloc entries")
    if iat_overlap:
        hazards.append("Overlaps IAT directory")
    if dvrt_overlap:
        hazards.append("Overlaps DVRT table")
    if sec and not sec["exec"]:
        hazards.append(f"Target section {sec['name']} is non-executable")
    return {
        "file": pe.path,
        "sha256": pe.sha256(),
        "rva": hex(rva),
        "va": hex(pe.image_base + rva),
        "file_offset": hex(off),
        "byte_len": byte_len,
        "section": sec["name"] if sec else None,
        "before_hex": before.hex(),
        "is_all_zero_slack": all_zero,
        "stored_checksum": hex(pe.stored_checksum),
        "computed_checksum": hex(comp_csum),
        "checksum_currently_valid": pe.stored_checksum == comp_csum,
        "reloc_overlaps": relocs,
        "pdata_overlaps": pdata,
        "iat_overlap": iat_overlap,
        "dvrt": dvrt,
        "safe_for_patch": len(relocs) == 0 and not iat_overlap and not dvrt_overlap,
        "hazards": hazards,
    }


def tool_ramdump_triage(args: Dict[str, Any]) -> Dict[str, Any]:
    dump_dir = os.path.abspath(args["dump_dir"])
    if not os.path.isdir(dump_dir):
        raise ValueError(f"Ramdump directory not found: {dump_dir}")
    out: Dict[str, Any] = {"dump_dir": dump_dir, "manifest": {}, "mailbox": {}, "hyp_log": {}, "ocimem": {}, "status_bins": {}}

    man_json = os.path.join(dump_dir, "ramdump_manifest.json")
    if os.path.isfile(man_json):
        man = json.load(open(man_json))
        entries = man.get("entries", []) if isinstance(man, dict) else man
        below = [e for e in entries if isinstance(e, dict) and e.get("mem_base", 0) < 0x80000000]
        out["manifest"] = {"total_entries": len(entries), "below_0x80000000_count": len(below)}

    mb_path = os.path.join(dump_dir, "surgical", "FDT_MAILBOX_819F5000.bin")
    if os.path.isfile(mb_path):
        mb = open(mb_path, "rb").read()
        if len(mb) >= 0x1000:
            grmh = mb[0xF00:0xF80]
            hypm = mb[0xF80:0xFA8]
            nfdt = mb[0xFC0:0xFE0]
            g_magic, g_ver, g_flags = struct.unpack_from("<4sII", grmh, 0)
            h_words = struct.unpack_from("<10I", hypm, 0)
            h_xor = 0
            for w in h_words[:9]:
                h_xor ^= w
            n_magic, n_ver, n_pa, n_sz, n_el, n_csum = struct.unpack_from("<4sIQIIQ", nfdt, 0)
            n_exp = n_pa ^ (n_sz << 32) ^ struct.unpack_from("<I", nfdt, 0)[0] ^ n_el
            out["mailbox"] = {
                "grmh": {"magic": g_magic.decode("latin1"), "version": g_ver, "flags": hex(g_flags)},
                "hypm": {
                    "magic": hypm[:4].decode("latin1"),
                    "all_zero": all(b == 0 for b in hypm),
                    "current_el": h_words[1],
                    "total_entries": h_words[2],
                    "ok_count": h_words[3],
                    "checksum_ok": (h_xor == h_words[9]) if hypm[:4] == b"HYPM" else None,
                },
                "nfdt": {
                    "magic": n_magic.decode("latin1"),
                    "version": n_ver,
                    "fdt_pa": hex(n_pa),
                    "fdt_size": hex(n_sz),
                    "current_el": n_el,
                    "checksum_ok": (n_csum == n_exp) if n_magic == b"NFDT" else None,
                },
            }

    hyp_path = os.path.join(dump_dir, "surgical", "HYP_LOG_80280000.bin")
    if os.path.isfile(hyp_path):
        txt = open(hyp_path, "rb").read().decode("latin1", errors="ignore")
        asserts = [l.strip() for l in txt.splitlines() if "Assert failed" in l or "TZ_SECURE_WDOG" in l]
        boots = [l.strip() for l in txt.splitlines() if "Cold boot" in l or "Warm boot" in l]
        out["hyp_log"] = {"assert_lines": asserts[-10:], "core_boot_count": len(boots), "last_core_boots": boots[-8:]}

    oc_path = os.path.join(dump_dir, "OCIMEM.BIN")
    if os.path.isfile(oc_path):
        raw = open(oc_path, "rb").read()
        txt = raw.decode("latin1", errors="ignore")
        noc = re.findall(r"[A-Za-z0-9_]*NOC[A-Za-z0-9_\s:=x-]{0,60}", txt)
        out["ocimem"] = {"size": len(raw), "has_nocerr": b"NOCERR" in raw, "noc_snippets": noc[:10]}

    for fn in ("RST_STAT.BIN", "PMIC_PON.BIN", "FSM_STS.BIN"):
        fp = os.path.join(dump_dir, fn)
        if os.path.isfile(fp):
            out["status_bins"][fn] = open(fp, "rb").read(32).hex()

    return out


def tool_arm64_gic_irq_map(args: Dict[str, Any]) -> Dict[str, Any]:
    raw_irq = int(str(args["irq"]), 0) if not isinstance(args["irq"], int) else args["irq"]
    is_spi = bool(args.get("is_spi", False))
    intid = (raw_irq + 32) if is_spi else raw_irq
    spi = (intid - 32) if intid >= 32 else None

    gicd_base = 0x16000000
    reg_idx = intid // 32
    reg_bit = intid % 32
    res: Dict[str, Any] = {
        "intid_dec": intid,
        "intid_hex": hex(intid),
        "irq_type": "SGI" if intid < 16 else ("PPI" if intid < 32 else "SPI"),
        "gic_spi_dec": spi,
        "gic_spi_hex": hex(spi) if spi is not None else None,
        "gicd_irouter_pa": hex(gicd_base + 0x6000 + intid * 8) if intid >= 32 else None,
        "gicd_icenabler_pa": hex(gicd_base + 0x0180 + reg_idx * 4),
        "gicd_icpendr_pa": hex(gicd_base + 0x0280 + reg_idx * 4),
        "bit_index": reg_bit,
        "bit_mask": hex(1 << reg_bit),
        "vgic_dstate_offset": hex(0x144 + spi * 4) if spi is not None else None,
        "gunyah_reserved_warning": RESERVED_SPIS.get(spi) if spi is not None else None,
        "known_np05j_mapping": KNOWN_SM8750_INTIDS.get(intid),
        "file_matches": {},
    }

    dts_path = args.get("dts_path")
    if dts_path and os.path.isfile(dts_path) and spi is not None:
        spi_hex = f"0x{spi:x}"
        lines = open(dts_path, "r", errors="ignore").read().splitlines()
        hits = []
        pat = re.compile(rf"\b0x0*{spi:x}\b", re.IGNORECASE)
        for i, l in enumerate(lines):
            if "interrupt" in l.lower() and pat.search(l):
                node = ""
                for j in range(i, max(-1, i - 15), -1):
                    if "{" in lines[j]:
                        node = lines[j].strip()
                        break
                hits.append({"line": i + 1, "node": node, "text": l.strip()})
                if len(hits) >= 10:
                    break
        res["file_matches"]["dts"] = {"path": dts_path, "spi_hex": spi_hex, "hits": hits}

    dsdt_path = args.get("dsdt_path")
    if dsdt_path and os.path.isfile(dsdt_path):
        lines = open(dsdt_path, "r", errors="ignore").read().splitlines()
        le_b0 = f"0x{intid & 0xFF:02X}"
        le_b1 = f"0x{(intid >> 8) & 0xFF:02X}"
        hits = []
        for i, l in enumerate(lines):
            if f"0x{intid:04X}" in l.upper() or f"0x{intid:X}" in l.upper() or (le_b0 in l.upper() and le_b1 in l.upper()):
                dev = ""
                for j in range(i, max(-1, i - 25), -1):
                    m = re.search(r"Device\s*\(([^)]+)\)", lines[j])
                    if m:
                        dev = m.group(1)
                        break
                hits.append({"line": i + 1, "device": dev, "text": l.strip()[:160]})
                if len(hits) >= 10:
                    break
        res["file_matches"]["dsdt"] = {"path": dsdt_path, "hits": hits}

    return res


TOOLS = [
    {
        "name": "arm64_find_xrefs",
        "description": "Fast (<1s) ARM64 PE32+ scanner for ADRP+ADD, ADRP+LDR, and BL cross-references to ASCII/UTF-16LE strings or target RVA/VA.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Absolute path to ARM64 PE32+ (.sys/.efi/.dll)"},
                "query": {"type": "string", "description": "Substring or hex address (0x...)"},
                "mode": {"type": "string", "enum": ["auto", "ascii", "utf16le", "rva", "va"], "default": "auto"},
                "max_results": {"type": "integer", "default": 40},
            },
            "required": ["path", "query"],
        },
    },
    {
        "name": "pe_disasm_arm64",
        "description": "Disassemble ARM64 instructions in a PE32+ binary with VA, RVA, File Offset, section name, and .reloc/.pdata/DVRT overlap checks.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Absolute path to ARM64 PE32+"},
                "address": {"type": "string", "description": "RVA or VA (hex string or integer)"},
                "count": {"type": "integer", "default": 32},
            },
            "required": ["path", "address"],
        },
    },
    {
        "name": "mbn_inspect_split",
        "description": "Merge Qualcomm split MBN (.mdt + .bXX) ELF64 segments in memory, inspect PHDRs/PT_DYNAMIC, and count PAC/BTI/SB/canary mitigations.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mdt_path": {"type": "string", "description": "Absolute path to .mdt (or monolithic ELF64 MBN)"},
            },
            "required": ["mdt_path"],
        },
    },
    {
        "name": "qcom_kmd_xml_dump",
        "description": "Extract Qualcomm display KMD (qcdxkm8480.sys) XML/DSI/DRR parameter tags and detect 0x45-stride descriptor tables.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "sys_path": {"type": "string", "description": "Absolute path to qcdxkm8480.sys"},
                "filter": {"type": "string", "default": "", "description": "Optional case-insensitive substring filter"},
                "max_results": {"type": "integer", "default": 60},
            },
            "required": ["sys_path"],
        },
    },
    {
        "name": "dtbo_acpi_lookup",
        "description": "Cross-lookup MMIO base, IRQ, GPIO, or device name across DTS/DTBO, DSDT .dsl, and Windows driver source trees.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Symbol, MMIO address (e.g. 0x0098C000), or device name"},
                "search_roots": {"type": "array", "items": {"type": "string"}, "description": "Optional file/dir roots to search"},
                "max_results": {"type": "integer", "default": 40},
            },
            "required": ["query"],
        },
    },
    {
        "name": "patch_preflight_audit",
        "description": "Fail-closed preflight check before binary patching a PE32+ file: checks zero slack, .reloc/DVRT/IAT/.pdata collisions, before-bytes, and current PE CheckSum.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "pe_path": {"type": "string", "description": "Absolute path to PE32+ binary"},
                "rva": {"type": "string", "description": "Target RVA or VA (hex string or integer)"},
                "byte_len": {"type": "integer", "description": "Number of bytes planned to patch"},
            },
            "required": ["pe_path", "rva", "byte_len"],
        },
    },
    {
        "name": "ramdump_triage",
        "description": "Fast (<1s) offline triage of an NP05J Sahara ramdump directory: GRMH/HYPM/NFDT mailbox, HYP_LOG asserts, OCIMEM NOCERR, RST_STAT/PMIC_PON, and manifest summary.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "dump_dir": {"type": "string", "description": "Absolute path to usb_ramdump_live_* directory"},
            },
            "required": ["dump_dir"],
        },
    },
    {
        "name": "arm64_gic_irq_map",
        "description": "Map ARM64 GICv3 INTID <-> SPI <-> GICD_IROUTER/ICENABLER/ICPENDR PA & bit, check Gunyah/VMID 0x2d reserved SPIs, and optionally search DTS/DSDT.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "irq": {"type": "string", "description": "INTID (default) or GIC SPI number (decimal or 0x hex)"},
                "is_spi": {"type": "boolean", "default": False, "description": "Set true if irq is a 0-based GIC SPI instead of INTID/GSIV"},
                "dts_path": {"type": "string", "description": "Optional DTS file to scan for matching interrupt"},
                "dsdt_path": {"type": "string", "description": "Optional decompiled DSDT .dsl file to scan"},
            },
            "required": ["irq"],
        },
    },
]

DISPATCH = {
    "arm64_find_xrefs": tool_arm64_find_xrefs,
    "pe_disasm_arm64": tool_pe_disasm_arm64,
    "mbn_inspect_split": tool_mbn_inspect_split,
    "qcom_kmd_xml_dump": tool_qcom_kmd_xml_dump,
    "dtbo_acpi_lookup": tool_dtbo_acpi_lookup,
    "patch_preflight_audit": tool_patch_preflight_audit,
    "ramdump_triage": tool_ramdump_triage,
    "arm64_gic_irq_map": tool_arm64_gic_irq_map,
}


# ---------------------------------------------------------------------------
# Dual-Framing MCP Stdio Transport (NDJSON + Content-Length auto-detect)
# ---------------------------------------------------------------------------
def read_message(stream) -> Tuple[Optional[Dict[str, Any]], str]:
    while True:
        line = stream.readline()
        if not line:
            return None, "ndjson"
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.lower().startswith(b"content-length:"):
            length = int(stripped.split(b":", 1)[1].strip())
            while True:
                hdr = stream.readline()
                if not hdr or hdr.strip() == b"":
                    break
            body = stream.read(length)
            return json.loads(body.decode("utf-8")), "lsp"
        return json.loads(stripped.decode("utf-8")), "ndjson"


def write_message(stream, msg: Dict[str, Any], framing: str) -> None:
    raw = json.dumps(msg, separators=(",", ":")).encode("utf-8")
    if framing == "lsp":
        header = f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii")
        stream.write(header + raw)
    else:
        stream.write(raw + b"\n")
    stream.flush()


def handle_request(req: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    method = req.get("method", "")
    req_id = req.get("id")
    params = req.get("params") or {}

    if method == "initialize":
        proto = params.get("protocolVersion") or "2024-11-05"
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": proto,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            },
        }
    if method == "notifications/initialized" or req_id is None:
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        tname = params.get("name", "")
        targs = params.get("arguments") or {}
        fn = DISPATCH.get(tname)
        if fn is None:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps({"error": f"Unknown tool: {tname}"})}],
                    "isError": True,
                },
            }
        try:
            res = fn(targs)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(res, indent=2)}],
                    "isError": False,
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps({"error": str(exc)})}],
                    "isError": True,
                },
            }
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def main() -> int:
    stdin = sys.stdin.buffer
    stdout = sys.stdout.buffer
    while True:
        try:
            msg, framing = read_message(stdin)
        except Exception:
            break
        if msg is None:
            break
        resp = handle_request(msg)
        if resp is not None:
            write_message(stdout, resp, framing)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
