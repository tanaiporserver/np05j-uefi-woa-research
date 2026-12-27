#!/usr/bin/env python3
"""Build NP05J Gunyah EL2 Guest BootShim -> Project Mu / EDK2 FV ARM64 Image.

Produces:
  out/gunyah_guest_edk2/np05j_gunyah_guest_edk2.img
    = [ GunyahGuestBootShim.bin (0x400 B, ARM64 Image "ARMd") ]
    + [ GUNYAH_GUEST_UEFI.fd   (0x180000 B, SiliciumPkg/Sec + LZMA FVMAIN DXE/BDS) ]
"""
import hashlib
import os
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path("/home/antigravity/np05j-woa")
MU_DIR = ROOT / "Mu-Silicium"
PKG_DIR = MU_DIR / "Platforms" / "ZTE" / "np05jGunyahGuestPkg"
OUT_DIR = ROOT / "out" / "gunyah_guest_edk2"
FD_BASE = 0x80200000
FD_SIZE = 0x00180000
FD_BLOCKS = FD_SIZE // 0x1000


def run(cmd, cwd=None, env=None):
    print("+", " ".join(str(c) for c in cmd), flush=True)
    subprocess.run(cmd, cwd=cwd, env=env, check=True)


def build_bootshim() -> Path:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    src = PKG_DIR / "BootShim" / "GunyahGuestBootShim.S"
    elf = OUT_DIR / "GunyahGuestBootShim.elf"
    bin_path = OUT_DIR / "GunyahGuestBootShim.bin"
    ld_path = OUT_DIR / "GunyahGuestBootShim.ld"
    ld_path.write_text(
        "ENTRY(_Head)\n"
        "SECTIONS {\n"
        "  . = 0x80000000;\n"
        "  .text : { *(.text.bootshim) }\n"
        "}\n",
        encoding="utf-8",
    )
    run([
        "aarch64-linux-gnu-gcc",
        "-nostdlib", "-nostartfiles", "-ffreestanding", "-fno-pic", "-no-pie",
        "-Wl,--build-id=none", "-Wl,--no-warn-rwx-segments",
        f"-DFD_BASE={FD_BASE:#x}",
        f"-DFD_SIZE={FD_SIZE:#x}",
        "-T", str(ld_path),
        "-o", str(elf),
        str(src),
    ])
    run(["aarch64-linux-gnu-objcopy", "-O", "binary", "-j", ".text", str(elf), str(bin_path)])
    raw = bin_path.read_bytes()
    assert len(raw) == 0x400, f"BootShim size must be 0x400, got {len(raw):#x}"
    assert raw[0x38:0x3C] == b"ARM\x64", f"Bad ARM64 Image magic: {raw[0x38:0x3C]!r}"
    print(f"[BOOTSHIM OK] {bin_path} ({len(raw)} B, magic=ARMd)")
    return bin_path


def build_edk2_fd() -> Path:
    # Check if Mu-Silicium venv exists, else use current python
    venv_py = MU_DIR / ".venv" / "bin" / "python3"
    py = str(venv_py) if venv_py.exists() else sys.executable
    env = os.environ.copy()
    # Ensure CLANGPDB (llvm-18) is on PATH as Mu-Silicium expects
    env["CLANG_BIN"] = "/usr/lib/llvm-18/bin/"
    env["PATH"] = "/usr/lib/llvm-18/bin:" + env.get("PATH", "")
    run(
        [
            py,
            "Platforms/ZTE/np05jGunyahGuestPkg/DeviceBuild.py",
            "TARGET=DEBUG",
            f"FD_BASE={FD_BASE:#x}",
            f"FD_SIZE={FD_SIZE:#x}",
            f"FD_BLOCKS={FD_BLOCKS:#x}",
        ],
        cwd=MU_DIR,
        env=env,
    )
    fd_path = MU_DIR / "Build" / "np05jGunyahGuestPkg" / "DEBUG_CLANGPDB" / "FV" / "GUNYAH_GUEST_UEFI.fd"
    assert fd_path.is_file(), f"Missing built FD: {fd_path}"
    assert fd_path.stat().st_size == FD_SIZE, f"Unexpected FD size {fd_path.stat().st_size:#x}"
    print(f"[EDK2 FD OK] {fd_path} ({fd_path.stat().st_size:,} B)")
    return fd_path


def main():
    shim = build_bootshim()
    fd = build_edk2_fd()
    combined = shim.read_bytes() + fd.read_bytes()
    out_img = OUT_DIR / "np05j_gunyah_guest_edk2.img"
    out_img.write_bytes(combined)
    magic, = struct.unpack_from("<I", combined, 0x38)
    img_sz, = struct.unpack_from("<Q", combined, 0x10)
    sha = hashlib.sha256(combined).hexdigest().upper()
    print(f"[IMAGE OK] {out_img} ({len(combined):,} B, magic={magic:#x}, image_size={img_sz:#x}, SHA256={sha})")


if __name__ == "__main__":
    main()
