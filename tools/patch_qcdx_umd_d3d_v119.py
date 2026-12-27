#!/usr/bin/env python3
"""
patch_qcdx_umd_d3d_v119.py — Fail-Closed Path B D3D (P0) + Shader-Desc (P1) UMD Patcher
for Production qcdx8480 v32.0.181.119 on nubia REDMAGIC Astra (NP05J / SM8750P / Adreno 830).

Targets (8 binaries, 48 verified in-place sites; pristine inputs strictly READ-ONLY):
  P0 D3D Blockers (5 binaries, 21 sites):
    1. qcdx12chpeum.dll       (5 sites — active SysWOW64\\qcdx12x86um.dll WOW64/Prism D3D12)
    2. qcdx12x86um.dll        (4 sites — pure x86 D3D12 fallback parity)
    3. libqcdx12arm64wslum.so (4 sites — WSL2 D3D12 ELF64 AArch64)
    4. qcdx11chpeum.dll       (6 sites — active SysWOW64\\qcdx11x86um.dll WOW64/Prism D3D11)
    5. qcdx11x86um.dll        (2 sites — pure x86 D3D11 fallback parity)
  P1 Shader-Desc (3 binaries, 27 sites):
    6. qcdxsdarm64x.dll       (14 sites — ARM64 + ARM64EC incl. <= 0x70D530 BST pivot fix)
    7. qcdxsdchpe.dll         (5 sites  — CHPE-ARM64EC incl. <= 0x70D530 BST pivot fix)
    8. qcdxsdx86.dll          (8 sites  — pure x86 incl. <= 0x70D530 BST pivot fix)

  Note: DirectML (qcdxdml*.dll) is intentionally left UNPATCHED in main v119 so Windows
  DirectML stays on its safe HLSL compute fallback until ONNX Runtime soak testing.

Outputs (strictly under scratch/qcdx_v119_work/umd_d3d_stage/):
  - 7 patched, CheckSum-recomputed, NP05J leaf-signed (-st 1704067200) PE DLLs
  - 1 patched ELF64 AArch64 libqcdx12arm64wslum.so
  - umd_d3d_preflight_audit.json
  - umd_d3d_manifest.json
"""
from __future__ import annotations

import array
import hashlib
import json
import shutil
import struct
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pefile
from capstone import CS_ARCH_ARM64, CS_ARCH_X86, CS_MODE_32, CS_MODE_ARM, Cs

ROOT = Path("/home/antigravity/np05j-woa")
SRC_DIR = ROOT / "extracted" / "gpu_work_32_0_181_34" / "qcdx8480"
STAGE_DIR = ROOT / "scratch" / "qcdx_v119_work" / "umd_d3d_stage"
CERT_DIR = ROOT / "out" / "testsign_certs"
LEAF_CHAIN = CERT_DIR / "np05j_leaf_chain.pem"
LEAF_KEY = CERT_DIR / "np05j_leaf.key"
CA_CRT = CERT_DIR / "np05j_testsign.crt"
SIGN_TS = 1704067200  # 2024-01-01 00:00:00 UTC (backdated NP05J Test CA)

AUDIT_JSON = STAGE_DIR / "umd_d3d_preflight_audit.json"
MANIFEST_JSON = STAGE_DIR / "umd_d3d_manifest.json"

sys.path.insert(0, "/home/antigravity/.gemini/config/plugins/np05j-woa-re-kit/mcp_server")
import np05j_re_mcp as re_mcp  # noqa: E402


@dataclass(frozen=True)
class PatchSite:
    patch_id: str
    region: str
    arch: str  # "arm64" or "x86"
    rva: int   # RVA for PE, VA for ELF
    file_off: int
    orig_hex: str
    new_hex: str
    desc: str


@dataclass(frozen=True)
class BinarySpec:
    filename: str
    tier: str       # "P0" or "P1"
    kind: str       # "PE32+", "PE32", or "ELF64"
    orig_sha256: str
    sign_desc: str
    sites: tuple[PatchSite, ...]


BINARY_SPECS: tuple[BinarySpec, ...] = (
    BinarySpec(
        filename="qcdx12chpeum.dll",
        tier="P0",
        kind="PE32",
        orig_sha256="0bc84ed3ec9332963538ad8aa73dedd79152d19b42697c61d26eed8fce18b45b",
        sign_desc="NP05J SM8750 qcdx12chpeum.dll v32.0.181.119 (WOW64 D3D12 Adreno 830 0x0070D501)",
        sites=(
            PatchSite("P0-1a", "CHPE-ARM64EC A8xEnv::ValidateHwSettings", "arm64", 0x10FE74, 0x10F474,
                      "893480520906a072", "29a09a52090ea072", "0x003001a4 -> 0x0070d501 (avoid E_NOTIMPL)"),
            PatchSite("P0-1b", "CHPE-ARM64EC A8xEnv::OverrideHwDefaults", "arm64", 0x111920, 0x110F20,
                      "893480520906a072", "29a09a52090ea072", "0x003001a4 -> 0x0070d501 (avoid E_NOTIMPL)"),
            PatchSite("P0-1c-i", "CHPE-ARM64EC DxCompiler::Init (BST pivot)", "arm64", 0x15E844, 0x15DE44,
                      "08c09a52080ea072", "28a09a52080ea072", "0x0070d600 -> 0x0070d501"),
            PatchSite("P0-1c-ii", "CHPE-ARM64EC DxCompiler::Init (eq cmp)", "arm64", 0x15E858, 0x15DE58,
                      "1f011871", "1f051471", "cmp w8, #0x600 -> #0x501"),
            PatchSite("P0-1c-iii", "CHPE-ARM64EC DxCompiler::Init (chipid)", "arm64", 0x15E914, 0x15DF14,
                      "09068052c980a872", "29008052a980a872", "0x44060030 -> 0x44050001"),
        ),
    ),
    BinarySpec(
        filename="qcdx12x86um.dll",
        tier="P0",
        kind="PE32",
        orig_sha256="8e9b67aee0bf6922ace254d4ad12a4792b13c429c1c8285802793d837486e859",
        sign_desc="NP05J SM8750 qcdx12x86um.dll v32.0.181.119 (x86 D3D12 Adreno 830 0x0070D501)",
        sites=(
            PatchSite("P0-2a", "x86 A8xEnv::ValidateHwSettings", "x86", 0x0CF5A9, 0x0CE9A9,
                      "81fea4013000", "81fe01d57000", "cmp esi, 0x3001a4 -> 0x70d501"),
            PatchSite("P0-2b", "x86 A8xEnv::OverrideHwDefaults", "x86", 0x0D0FD1, 0x0D03D1,
                      "81fba4013000", "81fb01d57000", "cmp ebx, 0x3001a4 -> 0x70d501"),
            PatchSite("P0-2c-i", "x86 DxCompiler::Init (cmp)", "x86", 0x10C6F8, 0x10BAF8,
                      "3d00d67000", "3d01d57000", "cmp eax, 0x70d600 -> 0x70d501"),
            PatchSite("P0-2c-ii", "x86 DxCompiler::Init (chipid)", "x86", 0x10C7A9, 0x10BBA9,
                      "c783d000000030000644", "c783d000000001000544", "0x44060030 -> 0x44050001"),
        ),
    ),
    BinarySpec(
        filename="libqcdx12arm64wslum.so",
        tier="P0",
        kind="ELF64",
        orig_sha256="ecb309190c1d21cc9be67a2e26dd79c96449fa937764949f018976869e7d7200",
        sign_desc="",
        sites=(
            PatchSite("P0-3a", "ELF-AArch64 A8xEnv::ValidateHwSettings", "arm64", 0x2B02B8, 0x2B02B8,
                      "00c09a52000ea072", "20a09a52000ea072", "0x0070d600 -> 0x0070d501"),
            PatchSite("P0-3b", "ELF-AArch64 A8xEnv::OverrideHwDefaults", "arm64", 0x2AEC74, 0x2AEC74,
                      "200088520000b072", "000080521f2003d5", "E_NOTIMPL -> S_OK (mov w0, #0; nop)"),
            PatchSite("P0-3c-i", "ELF-AArch64 DxCompiler::Init (cmp)", "arm64", 0x2E81E0, 0x2E81E0,
                      "02c09a52020ea072", "22a09a52020ea072", "0x0070d600 -> 0x0070d501"),
            PatchSite("P0-3c-ii", "ELF-AArch64 DxCompiler::Init (chipid)", "arm64", 0x2E837C, 0x2E837C,
                      "000680d2c080a8f2", "200080d2a080a8f2", "0x44060030 -> 0x44050001"),
        ),
    ),
    BinarySpec(
        filename="qcdx11chpeum.dll",
        tier="P0",
        kind="PE32",
        orig_sha256="3b8ec49ad2f82625f3ac73d0eeec05efec79c0192e9e7f1c35c9db315818fe89",
        sign_desc="NP05J SM8750 qcdx11chpeum.dll v32.0.181.119 (WOW64 D3D11 Adreno 830 0x0070D501)",
        sites=(
            PatchSite("P0-4a-i", "CHPE-ARM64EC DxCompiler::Init #1 (hi)", "arm64", 0x1AFF14, 0x1AF514,
                      "09c09a52090ea072", "29a09a52090ea072", "0x0070d600 -> 0x0070d501"),
            PatchSite("P0-4a-ii", "CHPE-ARM64EC DxCompiler::Init #1 (eq)", "arm64", 0x1AFF28, 0x1AF528,
                      "3f011871", "3f051471", "cmp w9, #0x600 -> #0x501"),
            PatchSite("P0-4a-iii", "CHPE-ARM64EC DxCompiler::Init #1 (id)", "arm64", 0x1AFFDC, 0x1AF5DC,
                      "09068052c980a872", "29008052a980a872", "0x44060030 -> 0x44050001"),
            PatchSite("P0-4b-i", "CHPE-ARM64EC DxCompiler::Init #2 (hi)", "arm64", 0x1B0AC0, 0x1B00C0,
                      "0ac09a520a0ea072", "2aa09a520a0ea072", "0x0070d600 -> 0x0070d501"),
            PatchSite("P0-4b-ii", "CHPE-ARM64EC DxCompiler::Init #2 (eq)", "arm64", 0x1B0AD4, 0x1B00D4,
                      "5f011871", "5f051471", "cmp w10, #0x600 -> #0x501"),
            PatchSite("P0-4b-iii", "CHPE-ARM64EC DxCompiler::Init #2 (id)", "arm64", 0x1B0B88, 0x1B0188,
                      "09068052c980a872", "29008052a980a872", "0x44060030 -> 0x44050001"),
        ),
    ),
    BinarySpec(
        filename="qcdx11x86um.dll",
        tier="P0",
        kind="PE32",
        orig_sha256="11aff098a0a28b78d377a8dbf5aa5027e0b2fec2ab69436fb42fbb497b594638",
        sign_desc="NP05J SM8750 qcdx11x86um.dll v32.0.181.119 (x86 D3D11 Adreno 830 0x0070D501)",
        sites=(
            PatchSite("P0-5a", "x86 DxCompiler::Init (cmp)", "x86", 0x11F4B4, 0x11E8B4,
                      "3d00d67000", "3d01d57000", "cmp eax, 0x70d600 -> 0x70d501"),
            PatchSite("P0-5b", "x86 DxCompiler::Init (chipid)", "x86", 0x11F526, 0x11E926,
                      "c7462830000644", "c7462801000544", "0x44060030 -> 0x44050001"),
        ),
    ),
    BinarySpec(
        filename="qcdxsdarm64x.dll",
        tier="P1",
        kind="PE32+",
        orig_sha256="e4b91485a549e9925bbed6364b9135260de331a568d27aa7dc984a88f9dea630",
        sign_desc="NP05J SM8750 qcdxsdarm64x.dll v32.0.181.119 (ARM64X Shader-Desc Adreno 830 0x0070D501)",
        sites=(
            PatchSite("P1-4a", "ARM64 Init gate #1", "arm64", 0x005764, 0x004B64,
                      "1f011871", "1f051471", "cmp w8, #0x600 -> #0x501"),
            PatchSite("P1-4b", "ARM64 Lookup gate #2", "arm64", 0x006628, 0x005A28,
                      "1f011871", "1f051471", "cmp w8, #0x600 -> #0x501"),
            PatchSite("P1-4c", "ARM64 Metrics gate #3", "arm64", 0x00C3CC, 0x00B7CC,
                      "08c09a52080ea072", "28a09a52080ea072", "0x0070d600 -> 0x0070d501"),
            PatchSite("P1-4d", "ARM64 Metrics gate #4", "arm64", 0x00CAB0, 0x00BEB0,
                      "1f011871", "1f051471", "cmp w8, #0x600 -> #0x501"),
            PatchSite("P1-4e", "ARM64 Metrics gate #5", "arm64", 0x010848, 0x00FC48,
                      "09c09a52090ea072", "29a09a52090ea072", "0x0070d600 -> 0x0070d501"),
            PatchSite("P1-4f-i", "ARM64 EnumMap #6 (cmp <= 0x70D530)", "arm64", 0x0E41AC, 0x0E35AC,
                      "1fc11471", "1f051471", "cmp w8, #0x530 -> #0x501"),
            PatchSite("P1-4f-ii", "ARM64 EnumMap #6 (enum val)", "arm64", 0x0E41F4, 0x0E35F4,
                      "88078052", "a8078052", "mov w8, #0x3c -> #0x3d"),
            PatchSite("P1-4g", "ARM64EC Init gate #1", "arm64", 0x1E6844, 0x1E5C44,
                      "1f011871", "1f051471", "cmp w8, #0x600 -> #0x501"),
            PatchSite("P1-4h", "ARM64EC Lookup gate #2", "arm64", 0x1E7728, 0x1E6B28,
                      "1f011871", "1f051471", "cmp w8, #0x600 -> #0x501"),
            PatchSite("P1-4i", "ARM64EC Metrics gate #3", "arm64", 0x1ED8F4, 0x1ECCF4,
                      "08c09a52080ea072", "28a09a52080ea072", "0x0070d600 -> 0x0070d501"),
            PatchSite("P1-4j", "ARM64EC Metrics gate #4", "arm64", 0x1EE0B0, 0x1ED4B0,
                      "1f011871", "1f051471", "cmp w8, #0x600 -> #0x501"),
            PatchSite("P1-4k", "ARM64EC Metrics gate #5", "arm64", 0x1F1F68, 0x1F1368,
                      "09c09a52090ea072", "29a09a52090ea072", "0x0070d600 -> 0x0070d501"),
            PatchSite("P1-4l-i", "ARM64EC EnumMap #6 (cmp <= 0x70D530)", "arm64", 0x2B7684, 0x2B6A84,
                      "1fc11471", "1f051471", "cmp w8, #0x530 -> #0x501"),
            PatchSite("P1-4l-ii", "ARM64EC EnumMap #6 (enum val)", "arm64", 0x2B76CC, 0x2B6ACC,
                      "88078052", "a8078052", "mov w8, #0x3c -> #0x3d"),
        ),
    ),
    BinarySpec(
        filename="qcdxsdchpe.dll",
        tier="P1",
        kind="PE32",
        orig_sha256="4205c0c6a19ecfaccfaf431de92e01e4c26664a1dde150cad057f941e5fe2adf",
        sign_desc="NP05J SM8750 qcdxsdchpe.dll v32.0.181.119 (WOW64 Shader-Desc Adreno 830 0x0070D501)",
        sites=(
            PatchSite("P1-5a", "CHPE-ARM64EC Init gate #1", "arm64", 0x00415C, 0x00375C,
                      "1f011871", "1f051471", "cmp w8, #0x600 -> #0x501"),
            PatchSite("P1-5b", "CHPE-ARM64EC Lookup gate #2", "arm64", 0x0049E8, 0x003FE8,
                      "1f011871", "1f051471", "cmp w8, #0x600 -> #0x501"),
            PatchSite("P1-5c", "CHPE-ARM64EC Metrics gate #3", "arm64", 0x013E3C, 0x01343C,
                      "09c09a52090ea072", "29a09a52090ea072", "0x0070d600 -> 0x0070d501"),
            PatchSite("P1-5d-i", "CHPE-ARM64EC EnumMap #4 (cmp <= 0x70D530)", "arm64", 0x14F99C, 0x14EF9C,
                      "1fc11471", "1f051471", "cmp w8, #0x530 -> #0x501"),
            PatchSite("P1-5d-ii", "CHPE-ARM64EC EnumMap #4 (enum val)", "arm64", 0x14F9E0, 0x14EFE0,
                      "81078052", "a1078052", "mov w1, #0x3c -> #0x3d"),
        ),
    ),
    BinarySpec(
        filename="qcdxsdx86.dll",
        tier="P1",
        kind="PE32",
        orig_sha256="b5e9ac5393db51f000f0a0c2ed84ffe72843f9c17106ce98569f4bb47d9d560d",
        sign_desc="NP05J SM8750 qcdxsdx86.dll v32.0.181.119 (x86 Shader-Desc Adreno 830 0x0070D501)",
        sites=(
            PatchSite("P1-6a", "x86 Init/Lookup gate #1", "x86", 0x002F9E, 0x00239E,
                      "3d00d67000", "3d01d57000", "cmp eax, 0x70d600 -> 0x70d501"),
            PatchSite("P1-6b", "x86 Metrics gate #2", "x86", 0x008CE7, 0x0080E7,
                      "81f900d67000", "81f901d57000", "cmp ecx, 0x70d600 -> 0x70d501"),
            PatchSite("P1-6c-i", "x86 EnumMap #3 (cmp <= 0x70D530)", "x86", 0x0AC69D, 0x0ABA9D,
                      "3d20d57000", "3d01d57000", "cmp eax, 0x70d520 -> 0x70d501"),
            PatchSite("P1-6c-ii", "x86 EnumMap #3 (enum val)", "x86", 0x0AC6A7, 0x0ABAA7,
                      "6a3b", "6a3d", "push 0x3b -> 0x3d"),
            PatchSite("P1-6d-i", "x86 EnumMap #4 (cmp <= 0x70D530)", "x86", 0x0AC898, 0x0ABC98,
                      "3d20d57000", "3d01d57000", "cmp eax, 0x70d520 -> 0x70d501"),
            PatchSite("P1-6d-ii", "x86 EnumMap #4 (enum val)", "x86", 0x0AC89F, 0x0ABC9F,
                      "b83b000000", "b83d000000", "mov eax, 0x3b -> 0x3d"),
            PatchSite("P1-6e-i", "x86 EnumMap #5 (cmp <= 0x70D530)", "x86", 0x0ACA11, 0x0ABE11,
                      "3d20d57000", "3d01d57000", "cmp eax, 0x70d520 -> 0x70d501"),
            PatchSite("P1-6e-ii", "x86 EnumMap #5 (enum val)", "x86", 0x0ACA18, 0x0ABE18,
                      "b83b000000", "b83d000000", "mov eax, 0x3b -> 0x3d"),
        ),
    ),
)

MD_ARM64 = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
MD_X86 = Cs(CS_ARCH_X86, CS_MODE_32)


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_file(p: Path) -> str:
    return sha256_bytes(p.read_bytes())


def run_checked(cmd: list[str]) -> str:
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed ({res.returncode}): {' '.join(cmd)}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res.stdout + res.stderr


def disasm_exact(raw: bytes, va: int, arch: str) -> str:
    md = MD_ARM64 if arch == "arm64" else MD_X86
    insns = list(md.disasm(raw, va))
    consumed = sum(i.size for i in insns)
    if consumed != len(raw):
        raise AssertionError(
            f"Incomplete disassembly at {va:#x} ({arch}): consumed {consumed}/{len(raw)} bytes for {raw.hex()}"
        )
    return "; ".join(f"{i.mnemonic} {i.op_str}".strip() for i in insns)


def pe_checksum_bytes(buf: bytes, csum_off: int) -> int:
    """Standard Windows IMAGE_OPTIONAL_HEADER.CheckSum (16-bit folded sum + file length)."""
    n = len(buf)
    words = array.array("H")
    words.frombytes(buf[: n - (n & 1)])
    if sys.byteorder != "little":
        words.byteswap()
    cs_idx = csum_off // 2
    total = sum(words) - words[cs_idx] - words[cs_idx + 1]
    if n & 1:
        total += buf[-1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (total + n) & 0xFFFFFFFF


def ranges_overlap(a0: int, a1: int, b0: int, b1: int) -> bool:
    return max(a0, b0) < min(a1, b1)


class FastPEAudit:
    """Supports both PE32 (0x10B: x86/CHPE) and PE32+ (0x20B: ARM64X) without slow pefile reloc expansion."""

    DIR_NAMES = (
        "EXPORT", "IMPORT", "RESOURCE", "EXCEPTION", "SECURITY", "BASERELOC",
        "DEBUG", "ARCH", "GLOBALPTR", "TLS", "LOAD_CONFIG", "BOUND_IMPORT",
        "IAT", "DELAY_IMPORT", "CLR", "RESERVED",
    )

    def __init__(self, data: bytes, name: str):
        self.data = data
        self.name = name
        assert data[:2] == b"MZ", f"{name}: bad MZ"
        self.e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        assert data[self.e_lfanew : self.e_lfanew + 4] == b"PE\x00\x00", f"{name}: bad PE"
        coff = self.e_lfanew + 4
        self.machine, self.num_sections, _, _, _, self.opt_size, _ = struct.unpack_from("<HHIIIHH", data, coff)
        self.opt_off = coff + 20
        self.magic = struct.unpack_from("<H", data, self.opt_off)[0]
        assert self.magic in (0x10B, 0x20B), f"{name}: unsupported magic {self.magic:#x}"
        self.is_pe32plus = self.magic == 0x20B
        if self.is_pe32plus:
            self.image_base = struct.unpack_from("<Q", data, self.opt_off + 24)[0]
            self.num_rvas = struct.unpack_from("<I", data, self.opt_off + 108)[0]
            dd_off = self.opt_off + 112
        else:
            self.image_base = struct.unpack_from("<I", data, self.opt_off + 28)[0]
            self.num_rvas = struct.unpack_from("<I", data, self.opt_off + 92)[0]
            dd_off = self.opt_off + 96
        self.checksum_off = self.opt_off + 64
        self.stored_checksum = struct.unpack_from("<I", data, self.checksum_off)[0]
        self.dirs: dict[str, tuple[int, int]] = {}
        for i in range(min(self.num_rvas, len(self.DIR_NAMES))):
            self.dirs[self.DIR_NAMES[i]] = struct.unpack_from("<II", data, dd_off + i * 8)

        self.sections: list[dict[str, Any]] = []
        sec_off = self.opt_off + self.opt_size
        for i in range(self.num_sections):
            raw_name, vsize, vrva, rsize, roff, _, _, _, _, schars = struct.unpack_from(
                "<8sIIIIIIHHI", data, sec_off + i * 40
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
                "write": bool(schars & 0x80000000),
            })

        self.fothk_ranges: list[tuple[int, int]] = [
            (s["rva"], s["rva"] + max(s["vsize"], s["raw_size"]))
            for s in self.sections
            if s["name"] == "fothk"
        ]
        self.cfg_rvas: set[int] = set()
        self.dvrt_ranges: list[tuple[int, int, str]] = []
        self.dvrt_table_rva: int | None = None
        self.dvrt_sec: int = 0
        self.dvrt_off: int = 0
        self._parse_load_config()

    def rva_to_offset(self, rva: int) -> int | None:
        for s in self.sections:
            span = max(s["vsize"], s["raw_size"])
            if s["rva"] <= rva < s["rva"] + span:
                delta = rva - s["rva"]
                if delta < s["raw_size"]:
                    return s["raw_off"] + delta
                return None
        return None

    def section_for_rva(self, rva: int) -> dict[str, Any] | None:
        for s in self.sections:
            span = max(s["vsize"], s["raw_size"])
            if s["rva"] <= rva < s["rva"] + span:
                return s
        return None

    def reloc_entries_in_range(self, rva: int, length: int) -> list[dict[str, Any]]:
        rel_rva, rel_sz = self.dirs.get("BASERELOC", (0, 0))
        if not rel_rva or not rel_sz:
            return []
        off = self.rva_to_offset(rel_rva)
        if off is None:
            return []
        end = min(len(self.data), off + rel_sz)
        pos = off
        hits: list[dict[str, Any]] = []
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
                    t_sz = 8 if rtype == 10 else 4
                    target = page_rva + roff
                    if ranges_overlap(rva, end_rva, target, target + t_sz):
                        hits.append({"rva": hex(target), "type": rtype, "size": t_sz})
            pos += blk_sz
        return hits

    def _parse_load_config(self) -> None:
        lc_rva, lc_sz = self.dirs.get("LOAD_CONFIG", (0, 0))
        if not lc_rva or not lc_sz:
            return
        off = self.rva_to_offset(lc_rva)
        if off is None or off + 4 > len(self.data):
            return
        tbl_size = struct.unpack_from("<I", self.data, off)[0]
        if self.is_pe32plus:
            # IMAGE_LOAD_CONFIG_DIRECTORY64 offsets:
            # GuardCFFunctionTable +0x80 (Q), GuardCFFunctionCount +0x88 (Q), GuardFlags +0x90 (I)
            # DynamicValueRelocTable +0xC8 (Q), DynamicValueRelocTableOffset +0xD0 (I), Section +0xD4 (H)
            if tbl_size >= 0x94 and off + 0x94 <= len(self.data):
                gtable, gcount, gflags = struct.unpack_from("<QQI", self.data, off + 0x80)
                if gtable and gcount:
                    entry_sz = 4 + ((gflags >> 28) & 0xF)
                    gt_off = self.rva_to_offset(gtable - self.image_base)
                    if gt_off is not None:
                        for idx in range(gcount):
                            self.cfg_rvas.add(struct.unpack_from("<I", self.data, gt_off + idx * entry_sz)[0])
            if tbl_size >= 0xD6 and off + 0xD6 <= len(self.data):
                dvrt_va, dvrt_off, dvrt_sec = struct.unpack_from("<QIH", self.data, off + 0xC8)
                self.dvrt_sec = dvrt_sec
                self.dvrt_off = dvrt_off
                if 1 <= dvrt_sec <= len(self.sections):
                    sec = self.sections[dvrt_sec - 1]
                    self.dvrt_table_rva = sec["rva"] + dvrt_off
                    self._parse_dvrt_entries(sec["raw_off"] + dvrt_off, is_64=True)
                elif dvrt_va >= self.image_base:
                    self.dvrt_table_rva = dvrt_va - self.image_base
        else:
            # IMAGE_LOAD_CONFIG_DIRECTORY32 offsets:
            # GuardCFFunctionTable +0x50 (I), GuardCFFunctionCount +0x54 (I), GuardFlags +0x58 (I)
            # DynamicValueRelocTable +0x80 (I), DynamicValueRelocTableOffset +0x88 (I), Section +0x8C (H)
            if tbl_size >= 0x5C and off + 0x5C <= len(self.data):
                gtable, gcount, gflags = struct.unpack_from("<III", self.data, off + 0x50)
                if gtable and gcount:
                    entry_sz = 4 + ((gflags >> 28) & 0xF)
                    gt_off = self.rva_to_offset(gtable - self.image_base)
                    if gt_off is not None:
                        for idx in range(gcount):
                            self.cfg_rvas.add(struct.unpack_from("<I", self.data, gt_off + idx * entry_sz)[0])
            if tbl_size >= 0x8E and off + 0x8E <= len(self.data):
                dvrt_va = struct.unpack_from("<I", self.data, off + 0x80)[0]
                dvrt_off, dvrt_sec = struct.unpack_from("<IH", self.data, off + 0x88)
                self.dvrt_sec = dvrt_sec
                self.dvrt_off = dvrt_off
                if 1 <= dvrt_sec <= len(self.sections):
                    sec = self.sections[dvrt_sec - 1]
                    self.dvrt_table_rva = sec["rva"] + dvrt_off
                    self._parse_dvrt_entries(sec["raw_off"] + dvrt_off, is_64=False)
                elif dvrt_va >= self.image_base:
                    self.dvrt_table_rva = dvrt_va - self.image_base

    def _parse_dvrt_entries(self, base_off: int, is_64: bool) -> None:
        if base_off + 8 > len(self.data):
            return
        ver, tbl_size = struct.unpack_from("<II", self.data, base_off)
        if ver != 1 or tbl_size == 0 or base_off + 8 + tbl_size > len(self.data):
            return
        cur = base_off + 8
        end = cur + tbl_size
        hdr_fmt = "<QI" if is_64 else "<II"
        hdr_sz = 12 if is_64 else 8
        while cur + hdr_sz <= end:
            sym, bsize = struct.unpack_from(hdr_fmt, self.data, cur)
            cur += hdr_sz
            blk_end = min(cur + bsize, end)
            if sym == 6:
                # IMAGE_DYNAMIC_RELOCATION_ARM64X variable-length records
                pos = cur
                while pos + 8 <= blk_end:
                    page_rva, blk_sz = struct.unpack_from("<II", self.data, pos)
                    if blk_sz < 8:
                        break
                    epos = pos + 8
                    blk_limit = min(pos + blk_sz, blk_end)
                    while epos + 2 <= blk_limit:
                        meta = struct.unpack_from("<H", self.data, epos)[0]
                        epos += 2
                        if meta == 0:
                            continue
                        off12 = meta & 0xFFF
                        kind_ax = (meta >> 12) & 0x3
                        sz_bytes = 1 << ((meta >> 14) & 0x3)
                        t = page_rva + off12
                        self.dvrt_ranges.append((t, t + sz_bytes, f"DVRT_sym6_arm64x(k={kind_ax},sz={sz_bytes})"))
                        if kind_ax == 1:
                            epos += sz_bytes
                        elif kind_ax == 2:
                            epos += 2
                        elif kind_ax == 3:
                            epos += 4
                    pos += blk_sz
            elif sym in (3, 4, 5, 8):
                pos = cur
                while pos + 8 <= blk_end:
                    page_rva, blk_sz = struct.unpack_from("<II", self.data, pos)
                    if blk_sz < 8:
                        break
                    step = 4 if sym == 8 else 2
                    for eoff in range(pos + 8, min(pos + blk_sz, blk_end), step):
                        if sym == 8:
                            rec = struct.unpack_from("<I", self.data, eoff)[0]
                            if rec:
                                t = page_rva + ((rec & 0x3FF) << 2)
                                self.dvrt_ranges.append((t, t + 4, "DVRT_sym8"))
                        else:
                            ew = struct.unpack_from("<H", self.data, eoff)[0]
                            if ew:
                                t = page_rva + (ew & 0xFFF)
                                self.dvrt_ranges.append((t, t + 4, f"DVRT_sym{sym}"))
                    pos += blk_sz
            cur = blk_end


def strip_authenticode(src: Path, tmp_out: Path) -> bytes:
    """Strictly remove Authenticode signature via osslsigncode and verify SECURITY dir is (0, 0)."""
    run_checked(["osslsigncode", "remove-signature", "-in", str(src), "-out", str(tmp_out)])
    raw = tmp_out.read_bytes()
    fa = FastPEAudit(raw, src.name)
    sec_rva, sec_sz = fa.dirs.get("SECURITY", (0, 0))
    assert sec_rva == 0 and sec_sz == 0, f"{src.name}: SECURITY dir still non-zero ({sec_rva:#x}, {sec_sz:#x})"
    return raw


def sign_pe_leaf(unsigned_bytes: bytes, dst: Path, desc: str) -> tuple[int, str]:
    """Recompute PE CheckSum, sign with NP05J leaf cert (-st 1704067200), verify signature & CheckSum."""
    buf = bytearray(unsigned_bytes)
    fa = FastPEAudit(bytes(buf), dst.name)
    cksum = pe_checksum_bytes(bytes(buf), fa.checksum_off)
    struct.pack_into("<I", buf, fa.checksum_off, cksum)

    # Cross-check with pefile.generate_checksum()
    pe_chk = pefile.PE(data=bytes(buf), fast_load=True)
    pe_gen = pe_chk.generate_checksum()
    assert pe_gen == cksum and pe_chk.verify_checksum(), (
        f"{dst.name}: CheckSum mismatch manual={cksum:#010x} vs pefile={pe_gen:#010x}"
    )
    pe_chk.close()

    if dst.exists():
        dst.unlink()
    with tempfile.TemporaryDirectory() as td:
        u = Path(td) / "unsigned.dll"
        u.write_bytes(buf)
        run_checked([
            "osslsigncode", "sign",
            "-certs", str(LEAF_CHAIN),
            "-key", str(LEAF_KEY),
            "-h", "sha256",
            "-st", str(SIGN_TS),
            "-n", desc,
            "-in", str(u),
            "-out", str(dst),
        ])

    verify_out = run_checked([
        "osslsigncode", "verify",
        "-CAfile", str(CA_CRT),
        "-in", str(dst),
    ])
    assert "Succeeded" in verify_out, f"{dst.name}: osslsigncode verify did not report Succeeded"
    assert "Jan  1 00:00:00 2024 GMT" in verify_out, f"{dst.name}: missing 2024-01-01 backdated timestamp"

    # Re-verify PE CheckSum on final signed file on disk
    pe_final = pefile.PE(str(dst), fast_load=True)
    final_csum = pe_final.OPTIONAL_HEADER.CheckSum
    assert pe_final.verify_checksum(), f"{dst.name}: signed PE CheckSum failed verification!"
    pe_final.close()
    return final_csum, verify_out


def audit_and_patch_pe(spec: BinarySpec) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    src = SRC_DIR / spec.filename
    dst = STAGE_DIR / spec.filename
    assert src.is_file(), f"Missing pristine input: {src}"
    orig_disk_bytes = src.read_bytes()
    orig_sha = sha256_bytes(orig_disk_bytes)
    assert orig_sha == spec.orig_sha256, (
        f"{spec.filename}: pristine SHA-256 mismatch!\n  expected: {spec.orig_sha256}\n  got:      {orig_sha}"
    )

    with tempfile.TemporaryDirectory() as td:
        unsigned_orig = strip_authenticode(src, Path(td) / f"{spec.filename}.unsigned")

    fa = FastPEAudit(unsigned_orig, spec.filename)
    iat_rva, iat_sz = fa.dirs.get("IAT", (0, 0))
    buf = bytearray(unsigned_orig)
    audit_rows: list[dict[str, Any]] = []
    site_summaries: list[dict[str, Any]] = []
    total_bytes_patched = 0

    for site in spec.sites:
        orig_b = bytes.fromhex(site.orig_hex)
        new_b = bytes.fromhex(site.new_hex)
        assert len(orig_b) == len(new_b), f"{site.patch_id}: length mismatch"
        blen = len(orig_b)
        fo = fa.rva_to_offset(site.rva)
        assert fo == site.file_off, f"{site.patch_id}: RVA {site.rva:#x} mapped to {fo}, expected {site.file_off:#x}"
        sec = fa.section_for_rva(site.rva)
        assert sec is not None and sec["exec"] and not sec["write"], (
            f"{site.patch_id}: unexpected section flags for {sec}"
        )

        actual_b = unsigned_orig[fo : fo + blen]
        assert actual_b == orig_b, (
            f"{site.patch_id} ({spec.filename} @ FO {fo:#x}): byte mismatch! "
            f"expected={orig_b.hex()} actual={actual_b.hex()}"
        )

        # Preflight checks: .reloc, IAT, fothk, DVRT (table & sym entries), GFIDS landing pads
        relocs = fa.reloc_entries_in_range(site.rva, blen)
        iat_ov = bool(iat_rva and iat_sz and ranges_overlap(site.rva, site.rva + blen, iat_rva, iat_rva + iat_sz))
        fothk_ov = any(ranges_overlap(site.rva, site.rva + blen, a, b) for a, b in fa.fothk_ranges)
        dvrt_hits = [
            {"range": [hex(a), hex(b)], "kind": k}
            for a, b, k in fa.dvrt_ranges
            if ranges_overlap(site.rva, site.rva + blen, a, b)
        ]
        dvrt_tbl_ov = bool(fa.dvrt_table_rva is not None and site.rva <= fa.dvrt_table_rva < site.rva + blen)
        gfids_hits = [hex(r) for r in range(site.rva, site.rva + blen) if r in fa.cfg_rvas]

        direct_mcp_checked = False
        if spec.kind == "PE32+":
            direct = re_mcp.tool_patch_preflight_audit({
                "pe_path": str(src),
                "rva": hex(site.rva),
                "byte_len": blen,
            })
            assert direct["safe_for_patch"] is True, f"{site.patch_id}: direct MCP preflight failed: {direct}"
            assert direct["file_offset"] == hex(fo)
            assert direct["before_hex"] == orig_b.hex()
            assert direct["reloc_overlaps"] == [] and direct["iat_overlap"] is False
            direct_mcp_checked = True

        safe = (
            len(relocs) == 0
            and not iat_ov
            and not fothk_ov
            and not dvrt_tbl_ov
            and len(dvrt_hits) == 0
            and len(gfids_hits) == 0
        )
        assert safe, (
            f"PREFLIGHT FAILED for {site.patch_id} ({spec.filename} @ {site.rva:#x}): "
            f"relocs={relocs} iat={iat_ov} fothk={fothk_ov} dvrt={dvrt_hits} gfids={gfids_hits}"
        )

        va = fa.image_base + site.rva
        before_asm = disasm_exact(orig_b, va, site.arch)
        after_asm = disasm_exact(new_b, va, site.arch)

        # Apply patch in-place
        buf[fo : fo + blen] = new_b
        total_bytes_patched += blen

        audit_rows.append({
            "patch_id": site.patch_id,
            "file": spec.filename,
            "tier": spec.tier,
            "kind": spec.kind,
            "arch": site.arch,
            "region": site.region,
            "rva": hex(site.rva),
            "va": hex(va),
            "file_offset": hex(fo),
            "byte_len": blen,
            "section": sec["name"],
            "before_hex": orig_b.hex(),
            "after_hex": new_b.hex(),
            "before_asm": before_asm,
            "after_asm": after_asm,
            "reloc_overlaps": relocs,
            "iat_overlap": iat_ov,
            "fothk_overlap": fothk_ov,
            "dvrt_overlaps": dvrt_hits,
            "dvrt_table_overlap": dvrt_tbl_ov,
            "gfids_overlaps": gfids_hits,
            "direct_mcp_preflight_verified": direct_mcp_checked,
            "safe_for_patch": safe,
        })
        site_summaries.append({
            "patch_id": site.patch_id,
            "rva": hex(site.rva),
            "file_offset": hex(fo),
            "before_asm": before_asm,
            "after_asm": after_asm,
        })

    # Verify exact diff count across unsigned bytes (excluding CheckSum not yet updated)
    diff_bytes = sum(1 for a, b in zip(unsigned_orig, buf) if a != b)
    expected_diff_bytes = sum(
        sum(1 for x, y in zip(bytes.fromhex(s.orig_hex), bytes.fromhex(s.new_hex)) if x != y)
        for s in spec.sites
    )
    assert diff_bytes == expected_diff_bytes, (
        f"{spec.filename}: unexpected byte diff count {diff_bytes} != {expected_diff_bytes}"
    )

    unsigned_patched_sha = sha256_bytes(bytes(buf))
    final_csum, _ = sign_pe_leaf(bytes(buf), dst, spec.sign_desc)

    # Re-read final signed file from disk and re-verify every patched site & Capstone disasm
    final_bytes = dst.read_bytes()
    final_sha = sha256_bytes(final_bytes)
    for site in spec.sites:
        new_b = bytes.fromhex(site.new_hex)
        disk_b = final_bytes[site.file_off : site.file_off + len(new_b)]
        assert disk_b == new_b, f"{site.patch_id}: post-sign disk bytes mismatch!"
        disasm_exact(disk_b, fa.image_base + site.rva, site.arch)

    summary = {
        "file": spec.filename,
        "tier": spec.tier,
        "kind": spec.kind,
        "site_count": len(spec.sites),
        "bytes_changed": diff_bytes,
        "orig_size": len(orig_disk_bytes),
        "orig_sha256": orig_sha,
        "unsigned_patched_sha256": unsigned_patched_sha,
        "patched_size": len(final_bytes),
        "patched_sha256": final_sha,
        "final_checksum": f"0x{final_csum:08x}",
        "signed_verified": True,
        "direct_mcp_sites": sum(1 for r in audit_rows if r["direct_mcp_preflight_verified"]),
        "sites": site_summaries,
    }
    return audit_rows, summary


def audit_and_patch_elf(spec: BinarySpec) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    src = SRC_DIR / spec.filename
    dst = STAGE_DIR / spec.filename
    assert src.is_file(), f"Missing pristine ELF: {src}"
    orig_bytes = src.read_bytes()
    orig_sha = sha256_bytes(orig_bytes)
    assert orig_sha == spec.orig_sha256, f"{spec.filename}: pristine SHA-256 mismatch!"
    assert orig_bytes[:5] == b"\x7fELF\x02", f"{spec.filename}: not ELF64"
    e_machine = struct.unpack_from("<H", orig_bytes, 18)[0]
    assert e_machine == 0xB7, f"{spec.filename}: expected AArch64 (0xb7), got {e_machine:#x}"

    # Parse ELF64 program headers (PT_LOAD) and section headers (.rela.dyn / .rela.plt)
    e_phoff, e_shoff = struct.unpack_from("<QQ", orig_bytes, 32)
    e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHHHH", orig_bytes, 54)

    exec_segs: list[tuple[int, int, int]] = []
    for i in range(e_phnum):
        p_type, p_flags, p_offset, p_vaddr, _, p_filesz, p_memsz, _ = struct.unpack_from(
            "<IIQQQQQQ", orig_bytes, e_phoff + i * e_phentsize
        )
        if p_type == 1 and (p_flags & 1):  # PT_LOAD & PF_X
            exec_segs.append((p_vaddr, p_vaddr + p_filesz, p_offset))

    # Locate shstrtab and collect all RELA offsets from SHT_RELA (type 4)
    shstr_off = struct.unpack_from("<Q", orig_bytes, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    rela_offsets: list[tuple[int, str]] = []
    rela_counts: dict[str, int] = {}
    for i in range(e_shnum):
        sh_name, sh_type, _, _, sh_offset, sh_size, _, _, _, sh_entsize = struct.unpack_from(
            "<IIQQQQIIQQ", orig_bytes, e_shoff + i * e_shentsize
        )
        end_nm = orig_bytes.index(b"\x00", shstr_off + sh_name)
        sec_name = orig_bytes[shstr_off + sh_name : end_nm].decode("ascii", errors="replace")
        if sh_type == 4 and sh_entsize == 24:  # SHT_RELA
            cnt = sh_size // 24
            rela_counts[sec_name] = cnt
            for j in range(cnt):
                r_offset = struct.unpack_from("<Q", orig_bytes, sh_offset + j * 24)[0]
                rela_offsets.append((r_offset, sec_name))

    buf = bytearray(orig_bytes)
    audit_rows: list[dict[str, Any]] = []
    site_summaries: list[dict[str, Any]] = []

    for site in spec.sites:
        orig_b = bytes.fromhex(site.orig_hex)
        new_b = bytes.fromhex(site.new_hex)
        assert len(orig_b) == len(new_b)
        blen = len(orig_b)

        # Verify VA lies inside an executable PT_LOAD segment and matches file_off
        mapped_fo = None
        for v0, v1, off0 in exec_segs:
            if v0 <= site.rva and site.rva + blen <= v1:
                mapped_fo = off0 + (site.rva - v0)
                break
        assert mapped_fo == site.file_off, f"{site.patch_id}: ELF VA {site.rva:#x} -> {mapped_fo}, expected {site.file_off:#x}"

        actual_b = orig_bytes[mapped_fo : mapped_fo + blen]
        assert actual_b == orig_b, f"{site.patch_id}: ELF byte mismatch expected={orig_b.hex()} got={actual_b.hex()}"

        # Verify 0 .rela.dyn / .rela.plt overlaps
        rela_hits = [
            {"r_offset": hex(ro), "section": sn}
            for ro, sn in rela_offsets
            if ranges_overlap(site.rva, site.rva + blen, ro, ro + 8)
        ]
        assert len(rela_hits) == 0, f"{site.patch_id}: ELF relocation overlap: {rela_hits}"

        before_asm = disasm_exact(orig_b, site.rva, "arm64")
        after_asm = disasm_exact(new_b, site.rva, "arm64")
        buf[mapped_fo : mapped_fo + blen] = new_b

        audit_rows.append({
            "patch_id": site.patch_id,
            "file": spec.filename,
            "tier": spec.tier,
            "kind": spec.kind,
            "arch": "arm64",
            "region": site.region,
            "rva": hex(site.rva),
            "va": hex(site.rva),
            "file_offset": hex(mapped_fo),
            "byte_len": blen,
            "section": "PT_LOAD(PF_X)",
            "before_hex": orig_b.hex(),
            "after_hex": new_b.hex(),
            "before_asm": before_asm,
            "after_asm": after_asm,
            "reloc_overlaps": rela_hits,
            "rela_sections_checked": rela_counts,
            "safe_for_patch": True,
        })
        site_summaries.append({
            "patch_id": site.patch_id,
            "va": hex(site.rva),
            "file_offset": hex(mapped_fo),
            "before_asm": before_asm,
            "after_asm": after_asm,
        })

    diff_bytes = sum(1 for a, b in zip(orig_bytes, buf) if a != b)
    expected_diff_bytes = sum(
        sum(1 for x, y in zip(bytes.fromhex(s.orig_hex), bytes.fromhex(s.new_hex)) if x != y)
        for s in spec.sites
    )
    assert diff_bytes == expected_diff_bytes

    dst.write_bytes(buf)
    final_bytes = dst.read_bytes()
    final_sha = sha256_bytes(final_bytes)
    for site in spec.sites:
        new_b = bytes.fromhex(site.new_hex)
        assert final_bytes[site.file_off : site.file_off + len(new_b)] == new_b
        disasm_exact(new_b, site.rva, "arm64")

    summary = {
        "file": spec.filename,
        "tier": spec.tier,
        "kind": spec.kind,
        "site_count": len(spec.sites),
        "bytes_changed": diff_bytes,
        "orig_size": len(orig_bytes),
        "orig_sha256": orig_sha,
        "patched_size": len(final_bytes),
        "patched_sha256": final_sha,
        "rela_sections_checked": rela_counts,
        "signed_verified": "N/A (ELF64)",
        "sites": site_summaries,
    }
    return audit_rows, summary


def main() -> int:
    STAGE_DIR.mkdir(parents=True, exist_ok=True)
    for p in (LEAF_CHAIN, LEAF_KEY, CA_CRT):
        assert p.is_file(), f"Missing signing artifact: {p}"

    all_audits: list[dict[str, Any]] = []
    all_summaries: list[dict[str, Any]] = []

    print(f"=== NP05J qcdx8480 v119 Track B1: D3D (P0) + Shader-Desc (P1) UMD Patcher ===")
    print(f"  Pristine source : {SRC_DIR}")
    print(f"  Staging output  : {STAGE_DIR}")

    for idx, spec in enumerate(BINARY_SPECS, 1):
        print(f"[{idx}/{len(BINARY_SPECS)}] {spec.tier} {spec.filename} ({spec.kind}, {len(spec.sites)} sites)...")
        if spec.kind == "ELF64":
            rows, summ = audit_and_patch_elf(spec)
        else:
            rows, summ = audit_and_patch_pe(spec)
        all_audits.extend(rows)
        all_summaries.append(summ)
        print(
            f"      OK: sha256={summ['patched_sha256'][:16]}... "
            f"size={summ['patched_size']:,} B "
            f"diff={summ['bytes_changed']} B "
            f"csum={summ.get('final_checksum', 'ELF')} "
            f"sig={summ['signed_verified']}"
        )

    assert len(all_audits) == 48, f"Expected 48 total sites, got {len(all_audits)}"
    assert all(r["safe_for_patch"] for r in all_audits)

    AUDIT_JSON.write_text(
        json.dumps(
            {
                "driver_version": "32.0.181.119",
                "track": "Track B1 (D3D P0 + Shader-Desc P1 UMDs)",
                "source_dir": str(SRC_DIR),
                "stage_dir": str(STAGE_DIR),
                "total_binaries": len(BINARY_SPECS),
                "total_sites": len(all_audits),
                "pe_sites": sum(1 for r in all_audits if r["kind"] != "ELF64"),
                "elf_sites": sum(1 for r in all_audits if r["kind"] == "ELF64"),
                "direct_mcp_preflight_sites": sum(1 for r in all_audits if r.get("direct_mcp_preflight_verified")),
                "all_safe_for_patch": True,
                "reloc_collisions": sum(len(r["reloc_overlaps"]) for r in all_audits),
                "iat_collisions": sum(1 for r in all_audits if r.get("iat_overlap")),
                "fothk_collisions": sum(1 for r in all_audits if r.get("fothk_overlap")),
                "dvrt_collisions": sum(len(r.get("dvrt_overlaps", [])) for r in all_audits),
                "gfids_collisions": sum(len(r.get("gfids_overlaps", [])) for r in all_audits),
                "sites": all_audits,
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    MANIFEST_JSON.write_text(
        json.dumps(
            {
                "driver_version": "32.0.181.119",
                "track": "Track B1",
                "directml_intentionally_unpatched": [
                    "qcdxdmlarm64x.dll",
                    "qcdxdmlchpe.dll",
                    "qcdxdmlx86.dll",
                ],
                "binaries": all_summaries,
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    print(f"\n[PASS] All {len(BINARY_SPECS)} binaries ({len(all_audits)} sites) patched, audited, checksummed, and leaf-signed!")
    print(f"  Audit JSON    : {AUDIT_JSON}")
    print(f"  Manifest JSON : {MANIFEST_JSON}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
