#!/usr/bin/env python3
"""
Builds uefi_bootshell/Np05jBootShell.efi (PE32+ ARM64 EFI_APPLICATION)
using LLVM clang + lld-link, updates PE CheckSum, and verifies headers.
"""

import hashlib
import pathlib
import shutil
import struct
import subprocess
import sys

DIR = pathlib.Path(__file__).resolve().parent


def _pick_tool(*candidates: str) -> str:
    for cand in candidates:
        p = shutil.which(cand) or (cand if pathlib.Path(cand).is_file() else None)
        if p:
            return p
    raise FileNotFoundError(f"Could not find any tool among: {candidates}")


def calc_pe_checksum(raw: bytes, csum_off: int) -> int:
    total = 0
    length = len(raw)
    for i in range(0, length - 1, 2):
        if i == csum_off or i == csum_off + 2:
            continue
        total += raw[i] | (raw[i + 1] << 8)
        total = (total & 0xFFFF) + (total >> 16)
    if length & 1:
        total += raw[-1]
        total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return total + length


def main() -> int:
    clang = _pick_tool("clang-18", "clang", "/opt/homebrew/opt/llvm/bin/clang")
    lld_link = _pick_tool("lld-link-18", "lld-link", "/opt/homebrew/bin/lld-link")

    src = DIR / "Np05jBootShell.c"
    obj = DIR / "Np05jBootShell.obj"
    efi = DIR / "Np05jBootShell.efi"

    subprocess.run([
        clang, "--target=aarch64-unknown-windows", "-ffreestanding",
        "-fno-stack-protector", "-mno-red-zone", "-fno-builtin",
        "-O2", "-Wall", "-Wextra", "-Werror", "-c", str(src), "-o", str(obj),
    ], check=True)

    subprocess.run([
        lld_link, "/subsystem:efi_application", "/entry:EfiMain",
        "/nodefaultlib", "/opt:ref", "/machine:arm64",
        f"/out:{efi}", str(obj),
    ], check=True)
    obj.unlink(missing_ok=True)

    raw = bytearray(efi.read_bytes())
    assert raw[:2] == b"MZ"
    e_lfanew = struct.unpack_from("<I", raw, 0x3C)[0]
    assert raw[e_lfanew:e_lfanew + 4] == b"PE\x00\x00"
    machine = struct.unpack_from("<H", raw, e_lfanew + 4)[0]
    opt = e_lfanew + 24
    magic = struct.unpack_from("<H", raw, opt)[0]
    subsys = struct.unpack_from("<H", raw, opt + 68)[0]
    assert machine == 0xAA64 and magic == 0x20B and subsys == 10  # EFI_APPLICATION
    csum_off = opt + 64
    csum = calc_pe_checksum(bytes(raw), csum_off)
    struct.pack_into("<I", raw, csum_off, csum)
    efi.write_bytes(raw)

    print(f"[UEFI SHELL OK] {efi.name}: {len(raw)} B machine=0x{machine:04x} subsys={subsys}(EFI_APP) csum=0x{csum:08x} sha256={hashlib.sha256(raw).hexdigest()[:16]}...")
    return 0


if __name__ == "__main__":
    sys.exit(main())

