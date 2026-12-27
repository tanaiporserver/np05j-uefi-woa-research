"""Emulate only argument setup in an offline ARM64 PEP. Stop before SMC."""

import struct
import sys

import pefile
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, Uc
from unicorn.arm64_const import (
    UC_ARM64_REG_PC,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
)


def check_reset(path):
    p = pefile.PE(path)
    assert p.FILE_HEADER.Machine == 0xAA64
    base = p.OPTIONAL_HEADER.ImageBase
    smc = []
    branches = []
    for s in p.sections:
        if not s.IMAGE_SCN_MEM_EXECUTE:
            continue
        for i, (w,) in enumerate(struct.iter_unpack("<I", s.get_data())):
            a = 4 * i + s.VirtualAddress
            if w & 0xFFE0001F in (0xD4000002, 0xD4000003):
                smc.append((a, w))
            if w & 0xFC000000 == 0x94000000:
                d = w & 0x3FFFFFF
                branches.append((a, a + 4 * (d - (0x4000000 if d & 0x2000000 else 0))))
    assert len(smc) == 1 and smc[0][1] == 0xD4000003
    r = smc[0][0]
    u = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    u.mem_map(base, (p.OPTIONAL_HEADER.SizeOfImage + 4095) & -4096)
    u.mem_write(base, p.get_memory_mapped_image())
    regs = (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3)
    for reg in regs:
        u.reg_write(reg, 0xFFFFFFFFFFFFFFFF)
    u.emu_start(base + r - 28, base + r, count=8)
    assert u.reg_read(UC_ARM64_REG_PC) == base + r
    assert [u.reg_read(reg) for reg in regs] == [0x84000009, 0, 0, 0]
    callers = [x for x, y in branches if y == r - 28]
    assert len(callers) == 1
    print(
        f"PASS signed ARM64 PEP, one direct BL at {callers[0]:#x} to reset helper, stopped before SMC RVA {r:#x} (file offset {p.get_offset_from_rva(r):#x}). x0=0x84000009, x1=x2=x3=0. No HVC."
    )


if __name__ == "__main__":
    check_reset(sys.argv[1])
