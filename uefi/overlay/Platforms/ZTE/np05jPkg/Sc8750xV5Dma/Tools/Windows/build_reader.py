#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Cross-compile a native standalone Windows ARM64 console program using LLVM."""
from pathlib import Path
import argparse
import hashlib
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
IMPORTS = ["GetSystemFirmwareTable", "EnumSystemFirmwareTables", "GetLastError",
           "GetStdHandle", "WriteFile", "ExitProcess"]


def build(out):
    out.mkdir(parents=True, exist_ok=True)
    exe = out/"ReadSc8.exe"
    with tempfile.TemporaryDirectory(prefix="sc8_reader_") as tmp:
        root = Path(tmp)
        (root/"kernel32.def").write_text("LIBRARY KERNEL32.dll\nEXPORTS\n" + "\n".join(IMPORTS)+"\n")
        def call(*args):
            subprocess.run(args, cwd=root, check=True)
        call("llvm-dlltool", "-m", "arm64", "-d", "kernel32.def", "-l", "kernel32.lib")
        call("clang", "--target=aarch64-windows-msvc", "-std=c17", "-Wall", "-Wextra",
             "-Werror", "-Oz", "-fno-builtin", "-ffreestanding", "-fno-stack-protector",
             "-c", HERE/"ReadSc8.c", "-o", "reader.obj")
        call("lld-link", "/machine:arm64", "/subsystem:console", "/entry:entry", "/nodefaultlib",
             "/dynamicbase", "/highentropyva", "/nxcompat", "/timestamp:0", "/opt:ref",
             "/out:ReadSc8.exe", "reader.obj", "kernel32.lib")
        shutil.copyfile(root/"ReadSc8.exe", exe)
    print(exe, hashlib.sha256(exe.read_bytes()).hexdigest())
    script=(HERE/"ReadSc8.cmd").read_text(encoding="ascii").replace("\n","\r\n")
    (out/"ReadSc8.cmd").write_bytes(script.encode("ascii"))
    shutil.copyfile(HERE/"oem8.py",out/"oem8.py")


if __name__=="__main__":
    arg=argparse.ArgumentParser(description=__doc__)
    arg.add_argument("--out", type=Path, required=True)
    build(arg.parse_args().out.resolve())
