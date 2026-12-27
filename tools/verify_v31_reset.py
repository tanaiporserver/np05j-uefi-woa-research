"""Execute v31 runtime reset from each packaged FD. No physical reset or MMIO."""

import re
import sys
from pathlib import Path
from struct import pack, unpack

import pefile
from dxe_patcher.audit_pakala_handoff import mu_volume, parse_fv
from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_MODE_ARM, Uc
from unicorn.arm64_const import (
    UC_ARM64_REG_LR,
    UC_ARM64_REG_PC,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
)

BASE = 0x10000000
RT = 0x20000000
CONVERT = RT + 0x1000
END = RT + 0x2000
HOLD = RT + 0x3000
STACK = RT + 0x20000
MODULE = "ResetSystemRuntimeDxe"


def run(image, symbols, typ, ok):
    cpu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    cpu.mem_map(BASE, 0x100000)
    cpu.mem_map(RT, STACK - RT)
    cpu.mem_write(BASE, image)
    cpu.reg_write(UC_ARM64_REG_SP, STACK)

    def ptr(addr, value):
        cpu.mem_write(addr, pack("<Q", value))

    events = []

    def instruction(uc, pc, size, _):
        if pc == CONVERT:
            assert uc.reg_read(UC_ARM64_REG_X0) == 0
            assert uc.reg_read(UC_ARM64_REG_X0 + 1) == symbols["mPsHoldAddr"]
            events.append("convert")
            if ok:
                ptr(symbols["mPsHoldAddr"], HOLD)
            uc.reg_write(UC_ARM64_REG_X0, 0 if ok else 0x800000000000000E)
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
        elif pc == symbols["CpuDeadLoop"]:
            events.append("stop")
            uc.emu_stop()
        elif uc.mem_read(pc, 4) == bytes.fromhex("030000d4"):
            assert [uc.reg_read(UC_ARM64_REG_X0 + i) for i in range(4)] == [
                0x84000009,
                0,
                0,
                0,
            ]
            events.append("reset")
            # Simulate a rejected PSCI call to cover the fallback path.
            uc.reg_write(UC_ARM64_REG_X0, 0xFFFFFFFFFFFFFFFF)
            uc.reg_write(UC_ARM64_REG_PC, pc + 4)

    def write(uc, access, address, size, value, _):
        if HOLD <= address < HOLD + 0x1000:
            assert address == HOLD and value == 0 and size == 4
            events.append("hold")

    cpu.hook_add(UC_HOOK_CODE, instruction)
    cpu.hook_add(UC_HOOK_MEM_WRITE, write)
    cpu.mem_write(symbols["mEfiAtRuntime"], b"\x01")
    ptr(symbols["mPsHoldAddr"], 0x0C264000)
    ptr(symbols["gRT"], RT)
    ptr(RT + 0x40, CONVERT)
    cpu.reg_write(UC_ARM64_REG_LR, END)
    cpu.emu_start(symbols["OnPsHoldVirtualAddressChange"], END, count=1000)
    assert events == ["convert"] and cpu.reg_read(UC_ARM64_REG_PC) == END
    assert unpack("<Q", cpu.mem_read(symbols["mPsHoldAddr"], 8))[0] == (
        HOLD if ok else 0
    )
    # Unmapped reset payload, status reporting, debug UART and old PA.
    for i, v in enumerate([typ, 0, 256, 0xDEAD0000]):
        cpu.reg_write(UC_ARM64_REG_X0 + i, v)
    cpu.reg_write(UC_ARM64_REG_LR, END)
    cpu.emu_start(symbols["RuntimeServiceResetSystem"], END, count=2000)
    assert events == ["convert", "reset"] + (["hold"] if ok else []) + ["stop"], events


def test(root, mode):
    arch = (
        Path(__file__).resolve().parents[1]
        / "Mu-Silicium/Build/np05jPkg"
        / (mode + "_CLANGPDB")
        / "AARCH64"
    )
    linker = (
        arch / "MdeModulePkg/Universal" / MODULE / MODULE / "DEBUG" / (MODULE + ".map")
    ).read_text()
    symbols = {
        name: BASE + int(a, 16)
        for a, name in re.findall(
            r"^([0-9a-f]+)\s+\S+\s+\d+\s+(\w+)$", linker, re.MULTILINE | re.IGNORECASE
        )
    }
    rows = []
    parse_fv(mu_volume(root / (mode + ".img")), 0, rows, [])
    (data,) = [r["pe32"] for r in rows if r.get("ui_name") == MODULE]
    assert (arch / (MODULE + ".efi")).read_bytes() == data
    image = pefile.PE(data=data).get_memory_mapped_image()
    for typ in [0, 1]:
        for ok in [True, False]:
            run(image, symbols, typ, ok)
            print(
                f"PASS {mode} runtime reset type {typ}, mocked PSCI SYSTEM_RESET, VA conversion {ok}, fallback writes {int(ok)}"
            )


if __name__ == "__main__":
    for mode in sys.argv[2:] or ["DEBUG", "RELEASE"]:
        test(Path(sys.argv[1]), mode)
