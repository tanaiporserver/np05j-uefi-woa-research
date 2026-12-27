"""Offline idle descriptor compatibility test for the reference ARM64 fxppm.
The Windows binary is an input and is not redistributed. Calls into PoFx,
pool allocation and name lookup are modeled, never issued to the host.
"""

import hashlib
import struct
import sys
from pathlib import Path

import pefile
from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, Uc
from unicorn.arm64_const import (
    UC_ARM64_REG_LR,
    UC_ARM64_REG_PC,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
)

REF = "a63dbbaf24cd561ffb095eec1a9647dd8ee1c010e5fbbba85b42f3fcd37beaec"


def validate(data, cstate):
    img = pefile.PE(data=data)
    base = img.OPTIONAL_HEADER.ImageBase
    guest = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    guest.mem_map(base, 0x50000)
    guest.mem_write(base, img.get_memory_mapped_image())
    cpu = 0x10000000
    guest.mem_map(cpu, 0x100000)
    output = cpu + 0x1000
    stop = cpu + 0x2000

    def put(a, v):
        guest.mem_write(a, struct.pack("<Q", v))

    def get(a):
        return struct.unpack("<Q", guest.mem_read(a, 8))[0]

    put(cpu + 0x118, 1 << 33)  # PEP idle available, no ACPI _CST
    put(cpu + 0x3FC, 1)
    put(base + 0x11040, base + 0x11040)  # WPP disabled
    guest.reg_write(UC_ARM64_REG_X0, cpu)
    guest.reg_write(UC_ARM64_REG_X1, output)
    guest.reg_write(UC_ARM64_REG_SP, cpu + 0x80000)
    guest.reg_write(UC_ARM64_REG_LR, stop)
    calls = []
    reject = []

    def hook(u, pc, size, _):
        rva = pc - base
        if rva == 0x2DA1C:
            reject.append(rva)
        if rva not in [0x2D7D8, 0x2D808, 0x2DB00, 0x2DB24, 0x2DB48]:
            return
        calls.append(rva)
        ret = 0
        if rva in (0x2D7D8, 0x2DB00):
            assert u.reg_read(UC_ARM64_REG_X1) == 16
            ret = cpu + (0x4000 if rva == 0x2D7D8 else 0x5000)
        if rva == 0x2D808:
            assert u.reg_read(UC_ARM64_REG_X1) == 0x12
            addr = u.reg_read(UC_ARM64_REG_X2)
            assert get(addr) == 1
            u.mem_write(addr + 4, struct.pack("<III", 0x87 | (cstate << 3), 1, 1))
        u.reg_write(UC_ARM64_REG_X0, ret)
        u.reg_write(UC_ARM64_REG_PC, pc + 4)

    guest.hook_add(UC_HOOK_CODE, hook)
    guest.emu_start(base + 0x2D790, stop, count=1000)
    assert guest.reg_read(UC_ARM64_REG_PC) == stop
    status = guest.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF
    assert (status, bool(reject), 0x2DB48 in calls, get(output)) == (
        (0xC000000D, True, False, 0) if cstate else (0, False, True, cpu + 0x4000)
    )
    print(
        f"PASS reference fxppm!PepNotifyQueryProcessorIdleStatesV2, no _CST, CStateType={cstate}, status={status:#010x}, name_query={0x2DB48 in calls}"
    )


if __name__ == "__main__":
    raw = Path(sys.argv[1]).read_bytes()
    if hashlib.sha256(raw).hexdigest() != REF:
        raise ValueError("different reference binary")
    for cstate in [1, 0]:
        validate(raw, cstate)
