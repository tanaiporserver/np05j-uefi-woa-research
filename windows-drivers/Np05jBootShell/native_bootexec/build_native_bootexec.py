#!/usr/bin/env python3
"""
Builds native_bootexec/Np05jIntSteerBoot.exe (PE32+ ARM64 Native BootExecute)
using LLVM llvm-dlltool + clang + lld-link, fixes PE CheckSum, signs with NP05J
Leaf Authenticode cert (osslsigncode), and verifies Subsystem == 1 (NATIVE) + signature.
"""

import hashlib
import pathlib
import shutil
import struct
import subprocess
import sys

DIR = pathlib.Path(__file__).resolve().parent
ROOT = DIR.parent.parent.parent
CERT_DIR = ROOT / "out" / "testsign_certs"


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
    dlltool = _pick_tool("llvm-dlltool-18", "llvm-dlltool", "/opt/homebrew/opt/llvm/bin/llvm-dlltool")
    lld_link = _pick_tool("lld-link-18", "lld-link", "/opt/homebrew/bin/lld-link")
    osslsigncode = _pick_tool("osslsigncode")

    def_file = DIR / "ntdll.def"
    lib_file = DIR / "ntdll.lib"
    src = DIR / "Np05jIntSteerBoot.c"
    obj = DIR / "Np05jIntSteerBoot.obj"
    unsigned_exe = DIR / "Np05jIntSteerBoot.unsigned.exe"
    exe = DIR / "Np05jIntSteerBoot.exe"

    subprocess.run([dlltool, "-m", "arm64", "-d", str(def_file), "-l", str(lib_file)], check=True)
    subprocess.run([
        clang, "--target=aarch64-unknown-windows", "-ffreestanding",
        "-fno-stack-protector", "-mno-red-zone", "-fno-builtin",
        "-mstack-probe-size=65536", "-O2", "-Wall", "-Wextra", "-Werror",
        "-c", str(src), "-o", str(obj),
    ], check=True)
    subprocess.run([
        lld_link, "/subsystem:native", "/entry:NtProcessStartup",
        "/nodefaultlib", "/opt:ref", "/machine:arm64",
        f"/out:{unsigned_exe}", str(obj), str(lib_file),
    ], check=True)
    obj.unlink(missing_ok=True)
    lib_file.unlink(missing_ok=True)

    raw = bytearray(unsigned_exe.read_bytes())
    assert raw[:2] == b"MZ"
    e_lfanew = struct.unpack_from("<I", raw, 0x3C)[0]
    assert raw[e_lfanew:e_lfanew + 4] == b"PE\x00\x00"
    machine = struct.unpack_from("<H", raw, e_lfanew + 4)[0]
    opt = e_lfanew + 24
    magic = struct.unpack_from("<H", raw, opt)[0]
    subsys = struct.unpack_from("<H", raw, opt + 68)[0]
    assert machine == 0xAA64 and magic == 0x20B and subsys == 1  # IMAGE_SUBSYSTEM_NATIVE
    assert b"ntdll.dll" in raw and b"NtSetValueKey" in raw and b"NtTerminateProcess" in raw

    csum_off = opt + 64
    csum = calc_pe_checksum(bytes(raw), csum_off)
    struct.pack_into("<I", raw, csum_off, csum)
    unsigned_exe.write_bytes(raw)

    chain_pem = CERT_DIR / "np05j_leaf_chain.pem"
    key_pem = CERT_DIR / "np05j_leaf.key"
    ca_crt = CERT_DIR / "np05j_testsign.crt"
    assert chain_pem.is_file() and key_pem.is_file() and ca_crt.is_file(), f"Missing NP05J signing certs in {CERT_DIR}"

    exe.unlink(missing_ok=True)
    subprocess.run([
        osslsigncode, "sign",
        "-certs", str(chain_pem),
        "-key", str(key_pem),
        "-h", "sha256",
        "-st", "1704067200",
        "-n", "NP05J SM8750 Native INTSTEER BootExecute Guard",
        "-in", str(unsigned_exe),
        "-out", str(exe),
    ], check=True)
    unsigned_exe.unlink(missing_ok=True)

    ver = subprocess.run(
        [osslsigncode, "verify", "-CAfile", str(ca_crt), str(exe)],
        check=True, capture_output=True, text=True,
    )
    print(ver.stdout)
    assert "Jan  1 00:00:00 2024 GMT" in ver.stdout, f"Missing Jan 1 2024 GMT signing time!\n{ver.stdout}"
    assert "Signature verification: ok" in ver.stdout, f"Signature verification failed!\n{ver.stdout}"

    signed_raw = exe.read_bytes()
    e_lfanew_s = struct.unpack_from("<I", signed_raw, 0x3C)[0]
    opt_s = e_lfanew_s + 24
    signed_csum = struct.unpack_from("<I", signed_raw, opt_s + 64)[0]
    assert signed_csum == calc_pe_checksum(signed_raw, opt_s + 64), "Signed PE checksum mismatch"
    print(f"[NATIVE EXEC OK] {exe.name}: {len(signed_raw)} B machine=0x{machine:04x} subsys={subsys}(NATIVE) csum=0x{signed_csum:08x} sha256={hashlib.sha256(signed_raw).hexdigest()[:16]}...")
    return 0


if __name__ == "__main__":
    sys.exit(main())

