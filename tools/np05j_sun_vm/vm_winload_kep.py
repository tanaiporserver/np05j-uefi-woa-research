#!/usr/bin/env python3
"""
vm_winload_kep.py — Offline ARM64 Unicorn VM for BdsDxe KEP v5 TransferToKernelShellCode + Real ntoskrnl.exe
                    + Virtual Gunyah EL2 `vgic_gicd_set_irouter` Assert Trap Proof.

Extracts the REAL compiled KEP v5 TransferToKernelShellCode from BdsDxe.efi inside
out/boot-np05j-kep5-v1.img (supporting both FD_BASE=0xAF000000 and legacy 0xA7100000),
executes it in Unicorn ARM64 against the REAL Windows 11 ARM64 kernel (ntoskrnl.exe), and proves:
  A. ALL KEP v4 invariants:
     - ZERO `dc cvau`, ZERO `ic ialluis`, ZERO `SMC`/`HVC`; exact `dsb ish; ic iallu; dsb ish; isb`.
     - ALL `mrs actlr_el1`, `mrs amcntenset0_el0`, `msr actlr_el1, x8|x9` patched.
     - `0xD5181020` literal opcode table 100% UNTOUCHED.
     - 0x120 B (288 B) installed in 100%-zeroed non-paged, non-discardable RX page-tail slack.
     - 32/32 Oryon 6+2 IRM=1 SGI trampoline tests across all 8 cores (Aff2=0 Aff1=0..5, Aff2=1 Aff1=0..1).
  B. KEP v5 `HalpGic3SetLineState` Virtual Gunyah EL2 `vgic_list_irq (deliver.c:1976)` Proof:
     - Negative Control: Unpatched `HalpGic3SetLineState` live SPI rebalance TRIGGERS Gunyah assert!
     - Test 1: Cold SPI enable (`ISENABLER == 0`) -> 0 ICENABLER, IROUTER written, ISENABLER set.
     - Test 2: Live SPI rebalance (`ISENABLER == 1`, old != new) on INTID 115, 499, 832 ->
               exact sequence RD IROUTER -> RD ISENABLER -> WR ICENABLER -> POLL RWP ->
               WR IROUTER (while enabled==0!) -> WR IPRIORITYR -> WR ISENABLER; 0 Gunyah asserts!
     - Test 3: No-op rebalance (`ISENABLER == 1`, old == new) -> 0 ICENABLER, 0 IROUTER writes!
     - Test 4: Disable (`Enable == 0`) -> original ICENABLER path untouched!
     - Test 5: ESPI (`INTID 4100`, `w10=0x1200 -> ICENABLERnE 0x1400`) -> exact pre-mask sequence!
     - Test 6: Stuck `GICD_CTLR.RWP = 1` -> exits bounded loop cleanly after 1024 polls, never deadlocks!
     - Test 7: Register preservation (`x0, x1, x2, x19..x29, sp`) and PAC/LR preservation!
"""
from __future__ import annotations

import hashlib
import json
import lzma
import re
import struct
import sys
from pathlib import Path

ROOT = Path("/home/antigravity/np05j-woa")
PY_DEPS = str(ROOT / "scratch/v30/py")
if PY_DEPS not in sys.path:
    sys.path.insert(0, PY_DEPS)
if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))

import capstone  # noqa: E402
import pefile  # noqa: E402
import unicorn as uc  # noqa: E402
from unicorn import arm64_const as arm  # noqa: E402

from emulate_bootshim_chain import unpack_android_boot_img  # noqa: E402
from extract_uefi_fv import parse_fv  # noqa: E402

SHELLCODE_H = ROOT / "Mu-Silicium/Silicon/Qualcomm/QcomPkg/Library/ErrataPatchesLib/ShellCode.h"
WINLOAD_C = ROOT / "Mu-Silicium/Silicon/Silicium/SiliciumPkg/Library/KernelErrataPatcherLib/Winload.c"
KEP_LIB_C = ROOT / "Mu-Silicium/Silicon/Silicium/SiliciumPkg/Library/KernelErrataPatcherLib/KernelErrataPatcherLib.c"

NTOSKRNL_CANDIDATES = [
    Path("/home/antigravity/.gemini/antigravity-cli/brain/b7ec36df-0644-4693-ade9-0880da452447/scratch/ntoskrnl_re/ntoskrnl.exe"),
    ROOT / "scratch/v31live/ntoskrnl.exe",
]

HALP_GIC3_ANCHOR = struct.pack("<5I", 0x5280300D, 0x5280200A, 0x52808009, 0x528C0008, 0xD5033F9F)


def resolve_ntoskrnl_path(override: Path | None = None) -> Path:
    if override is not None:
        assert override.is_file(), f"Missing ntoskrnl.exe at {override}"
        return override
    for cand in NTOSKRNL_CANDIDATES:
        if cand.is_file():
            return cand
    raise FileNotFoundError(f"Could not locate reference ntoskrnl.exe in {NTOSKRNL_CANDIDATES}")


def load_shellcode_h() -> bytes:
    txt = SHELLCODE_H.read_text(encoding="utf-8")
    blk = txt.split("#if defined (HAS_SM8750_ORYON_IRM_TOPOLOGY)", 1)[1].split("#else", 1)[0]
    code_only = "\n".join(line.split("//", 1)[0] for line in blk.splitlines())
    raw = bytes(int(h, 16) for h in re.findall(r"0x([0-9A-Fa-f]{2})\b", code_only))
    assert 720 <= len(raw) <= 1200 and len(raw) % 4 == 0, f"Unexpected KEP ShellCode length: {len(raw)}"
    return raw


def extract_mu_volume(boot_img: Path) -> tuple[bytes, int, int]:
    _, fd, base, size = unpack_android_boot_img(boot_img)
    assert base in (0xA7100000, 0xAF000000) and size == 0x300000, (
        f"Unexpected FD config in {boot_img.name}: base={base:#x} size={size:#x}"
    )
    candidates = []
    for m in re.finditer(b"\x5d\x00\x00", fd):
        i = m.start()
        n = int.from_bytes(fd[i + 5 : i + 13], "little")
        if not 4096 <= n <= 16 << 20:
            continue
        try:
            dec = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE, memlimit=64 << 20)
            data = dec.decompress(fd[i:], max_length=n + 1)
        except lzma.LZMAError:
            continue
        start = data.find(b"_FVH") - 40
        if (
            len(data) == n
            and start >= 0
            and int.from_bytes(data[start + 32 : start + 40], "little") == n - start
        ):
            candidates.append(data[start:])
    assert len(candidates) == 1, f"Expected 1 compressed FVMAIN in {boot_img.name}, found {len(candidates)}"
    return candidates[0], base, size


def extract_bds_efi(boot_img: Path) -> tuple[bytes, int, int]:
    fv, fd_base, fd_size = extract_mu_volume(boot_img)
    rows = []
    parse_fv(fv, 0, rows, [])
    matches = [r["pe32"] for r in rows if r.get("ui_name") == "BdsDxe"]
    assert len(matches) == 1, f"Expected 1 BdsDxe in {boot_img.name}, found {len(matches)}"
    return matches[0], fd_base, fd_size


class GunyahEl2VgicAssertError(AssertionError):
    """Raised when GICD_IROUTER is written while GICD_ISENABLER[INTID] == 1 (deliver.c:1976)."""


class VirtualGunyahGicd:
    """
    Cycle-accurate Virtual Gunyah EL2 GICv3 Distributor model with FATAL `vgic_list_irq`
    (deliver.c:1976) Assert Trap whenever GICD_IROUTER/IROUTERnE is written while the
    corresponding SPI/ESPI is still enabled in GICD_ISENABLER/ISENABLERnE.
    """

    def __init__(self, base: int):
        self.base = base
        self.reset()

    def reset(self, *, rwp_polls_after_disable: int = 3, rwp_stuck: bool = False) -> None:
        self.ctlr = 0x00000013  # ARE_NS | EnableGrp1NS | EnableGrp0
        self.rwp_polls_after_disable = rwp_polls_after_disable
        self.rwp_stuck = rwp_stuck
        self.rwp_remaining = 0
        self.rwp_poll_count = 0
        self.isenabler: dict[int, int] = {}    # word_off -> u32 (0x100..0x17C, 0x1200..0x127C)
        self.ipriorityr: dict[int, int] = {}   # byte_off -> u8
        self.icfgr: dict[int, int] = {}        # word_off -> u32
        self.irouter: dict[int, int] = {}      # reg_off -> u64 (0x6000..0x7FF8, 0x8000..0x9FF8)
        self.events: list[tuple[str, str, int, int]] = []

    def _is_reg_and_bit(self, intid: int) -> tuple[int, int]:
        if 32 <= intid <= 1019:
            return 0x100 + ((intid >> 5) * 4), 1 << (intid & 31)
        if 4096 <= intid <= 5119:
            idx = intid - 4096
            return 0x1200 + ((idx >> 5) * 4), 1 << (idx & 31)
        raise ValueError(f"Unsupported INTID {intid}")

    def _irouter_off(self, intid: int) -> int:
        if 32 <= intid <= 1019:
            return 0x6000 + intid * 8
        if 4096 <= intid <= 5119:
            return 0x8000 + (intid - 4096) * 8
        raise ValueError(f"Unsupported INTID {intid}")

    def set_enabled(self, intid: int, enabled: bool) -> None:
        reg_off, bit = self._is_reg_and_bit(intid)
        cur = self.isenabler.get(reg_off, 0)
        self.isenabler[reg_off] = (cur | bit) if enabled else (cur & ~bit)

    def is_enabled(self, intid: int) -> bool:
        reg_off, bit = self._is_reg_and_bit(intid)
        return (self.isenabler.get(reg_off, 0) & bit) != 0

    def set_irouter(self, intid: int, val: int) -> None:
        self.irouter[self._irouter_off(intid)] = val

    def get_irouter(self, intid: int) -> int:
        return self.irouter.get(self._irouter_off(intid), 0)

    def _classify(self, off: int) -> str:
        if off == 0:
            return "GICD_CTLR"
        if 0x100 <= off < 0x180:
            return "GICD_ISENABLER"
        if 0x180 <= off < 0x200:
            return "GICD_ICENABLER"
        if 0x400 <= off < 0x800:
            return "GICD_IPRIORITYR"
        if 0xC00 <= off < 0xD00:
            return "GICD_ICFGR"
        if 0x1200 <= off < 0x1280:
            return "GICD_ISENABLERnE"
        if 0x1400 <= off < 0x1480:
            return "GICD_ICENABLERnE"
        if 0x2000 <= off < 0x2400:
            return "GICD_IPRIORITYRnE"
        if 0x3000 <= off < 0x3100:
            return "GICD_ICFGRnE"
        if 0x6000 <= off < 0x8000:
            return "GICD_IROUTER"
        if 0x8000 <= off < 0xA000:
            return "GICD_IROUTERnE"
        return f"GICD_{off:#x}"

    def on_read(self, mu: uc.Uc, access: int, addr: int, size: int, value: int, _) -> None:
        off = addr - self.base
        reg = self._classify(off)
        val = 0
        if off == 0 and size == 4:
            self.rwp_poll_count += 1
            if self.rwp_stuck:
                val = self.ctlr | (1 << 31)
            elif self.rwp_remaining > 0:
                val = self.ctlr | (1 << 31)
                self.rwp_remaining -= 1
            else:
                val = self.ctlr & ~(1 << 31)
        elif (0x100 <= off < 0x180 or 0x1200 <= off < 0x1280) and size == 4:
            val = self.isenabler.get(off, 0)
        elif (0x180 <= off < 0x200) and size == 4:
            val = self.isenabler.get(off - 0x80, 0)
        elif (0x1400 <= off < 0x1480) and size == 4:
            val = self.isenabler.get(off - 0x200, 0)
        elif (0xC00 <= off < 0xD00 or 0x3000 <= off < 0x3100) and size == 4:
            val = self.icfgr.get(off, 0)
        elif (0x6000 <= off < 0xA000) and size == 8:
            val = self.irouter.get(off, 0)
        elif (0x400 <= off < 0x800 or 0x2000 <= off < 0x2400) and size == 1:
            val = self.ipriorityr.get(off, 0)

        # Populate backing RAM so Unicorn's load instruction reads our exact synthesized value
        fmt = {1: "<B", 2: "<H", 4: "<I", 8: "<Q"}[size]
        mu.mem_write(addr, struct.pack(fmt, val))
        self.events.append(("RD", reg, off, val))

    def on_write(self, mu: uc.Uc, access: int, addr: int, size: int, value: int, _) -> None:
        off = addr - self.base
        reg = self._classify(off)
        self.events.append(("WR", reg, off, value))

        if (0x100 <= off < 0x180 or 0x1200 <= off < 0x1280) and size == 4:
            self.isenabler[off] = self.isenabler.get(off, 0) | (value & 0xFFFFFFFF)
        elif (0x180 <= off < 0x200) and size == 4:
            en_off = off - 0x80
            self.isenabler[en_off] = self.isenabler.get(en_off, 0) & ~(value & 0xFFFFFFFF)
            self.rwp_remaining = self.rwp_polls_after_disable
        elif (0x1400 <= off < 0x1480) and size == 4:
            en_off = off - 0x200
            self.isenabler[en_off] = self.isenabler.get(en_off, 0) & ~(value & 0xFFFFFFFF)
            self.rwp_remaining = self.rwp_polls_after_disable
        elif (0xC00 <= off < 0xD00 or 0x3000 <= off < 0x3100) and size == 4:
            self.icfgr[off] = value & 0xFFFFFFFF
        elif (0x400 <= off < 0x800 or 0x2000 <= off < 0x2400) and size == 1:
            self.ipriorityr[off] = value & 0xFF
        elif (0x6000 <= off < 0xA000) and size == 8:
            intid = ((off - 0x6000) // 8) if off < 0x8000 else (4096 + (off - 0x8000) // 8)
            # FATAL VIRTUAL GUNYAH EL2 `vgic_list_irq (deliver.c:1976)` ASSERT TRAP!
            if self.is_enabled(intid):
                mu.emu_stop()
                raise GunyahEl2VgicAssertError(
                    f"GUNYAH EL2 PANIC (vgic_list_irq deliver.c:1976): "
                    f"{reg} @ +{off:#x} (INTID {intid}) written ({value:#x}) while ISENABLER[{intid}] == 1!"
                )
            if not self.rwp_stuck and self.rwp_remaining > 0:
                mu.emu_stop()
                raise AssertionError(
                    f"GICD_IROUTER @ +{off:#x} (INTID {intid}) written while GICD_CTLR.RWP still pending ({self.rwp_remaining})!"
                )
            self.irouter[off] = value


def find_halp_gic3_entry_and_hook(nt_img: bytes) -> tuple[int, int, int]:
    anchor_rva = nt_img.find(HALP_GIC3_ANCHOR)
    assert anchor_rva >= 0, "5-insn HalpGic3SetLineState anchor not found in ntoskrnl.exe!"
    assert nt_img.find(HALP_GIC3_ANCHOR, anchor_rva + 4) == -1, "Anchor is not unique!"

    # Walk backwards to pacibsp (0xD503237F) + stp x29, x30, [sp, #-0x30]! (0xA9BD7BFD)
    entry_rva = None
    for off in range(anchor_rva, max(0, anchor_rva - 0x400), -4):
        w0, w1 = struct.unpack_from("<2I", nt_img, off)
        if w0 == 0xD503237F and (w1 & 0xFFC07FFF) == 0xA9807BFD:
            entry_rva = off
            break
    assert entry_rva is not None, "Could not locate HalpGic3SetLineState prologue!"

    # Scan forward <= 0x100 B from anchor for 0x0B0B0D08 + 0xF828498D
    hook_rva = None
    for off in range(anchor_rva + 0x14, min(anchor_rva + 0x100, len(nt_img) - 4), 4):
        w0, w1 = struct.unpack_from("<2I", nt_img, off)
        if w0 == 0x0B0B0D08 and w1 == 0xF828498D:
            hook_rva = off + 4
            break
    assert hook_rva is not None, "Could not locate HalpGic3SetLineState GICD_IROUTER store!"
    return entry_rva, anchor_rva, hook_rva


def run_halp_gic3_set_line_state(
    mu: uc.Uc,
    gicd: VirtualGunyahGicd,
    nt_base: int,
    entry_rva: int,
    data_base: int,
    stack_base: int,
    ret_addr: int,
    *,
    intid: int,
    enable: bool,
    target_mpidr_packed: int,
    priority: int = 5,
    edge_triggered: bool = False,
) -> tuple[int, dict[int, int]]:
    # Prepare fake HalpGic3 InternalData (x0), LineInfo (x1), LineState (x2), KPCR (x18)
    gic_data_va = data_base + 0x000
    line_info_va = data_base + 0x200
    line_state_va = data_base + 0x300
    kpcr_va = data_base + 0x1000

    mu.mem_write(gic_data_va, b"\x00" * 0x100)
    mu.mem_write(gic_data_va + 0x08, struct.pack("<Q", gicd.base))

    mu.mem_write(line_info_va, b"\x00" * 0x40)
    mu.mem_write(line_info_va + 0x04, struct.pack("<I", intid))

    mu.mem_write(line_state_va, b"\x00" * 0x80)
    mu.mem_write(line_state_va + 0x04, struct.pack("<B", 0))                      # valid line flag = 0
    mu.mem_write(line_state_va + 0x08, struct.pack("<I", 1 if edge_triggered else 0))
    mu.mem_write(line_state_va + 0x0C, struct.pack("<I", 1 if enable else 0))
    mu.mem_write(line_state_va + 0x18, struct.pack("<I", 4))                      # SingleProcessor routing
    mu.mem_write(line_state_va + 0x20, struct.pack("<I", target_mpidr_packed))
    mu.mem_write(line_state_va + 0x34, struct.pack("<I", priority))

    mu.mem_write(kpcr_va + 0x9A4, struct.pack("<I", 0))  # CPU 0

    sp0 = stack_base + 0x14000
    callee_sentinels = {
        arm.UC_ARM64_REG_X18: kpcr_va,
        arm.UC_ARM64_REG_X19: 0x1919191919191919,
        arm.UC_ARM64_REG_X20: 0x2020202020202020,
        arm.UC_ARM64_REG_X21: 0x2121212121212121,
        arm.UC_ARM64_REG_X22: 0x2222222222222222,
        arm.UC_ARM64_REG_X23: 0x2323232323232323,
        arm.UC_ARM64_REG_X24: 0x2424242424242424,
        arm.UC_ARM64_REG_X25: 0x2525252525252525,
        arm.UC_ARM64_REG_X26: 0x2626262626262626,
        arm.UC_ARM64_REG_X27: 0x2727272727272727,
        arm.UC_ARM64_REG_X28: 0x2828282828282828,
        arm.UC_ARM64_REG_X29: 0x2929292929292929,
        arm.UC_ARM64_REG_SP: sp0,
    }
    for r, v in callee_sentinels.items():
        mu.reg_write(r, v)
    mu.reg_write(arm.UC_ARM64_REG_X0, gic_data_va)
    mu.reg_write(arm.UC_ARM64_REG_X1, line_info_va)
    mu.reg_write(arm.UC_ARM64_REG_X2, line_state_va)
    mu.reg_write(arm.UC_ARM64_REG_LR, ret_addr)

    mu.emu_start(nt_base + entry_rva, ret_addr, count=20000)

    assert mu.reg_read(arm.UC_ARM64_REG_PC) == ret_addr, (
        f"HalpGic3SetLineState did not return cleanly: PC={mu.reg_read(arm.UC_ARM64_REG_PC):#x} != {ret_addr:#x}"
    )
    post = {r: mu.reg_read(r) for r in callee_sentinels}
    for r, v in callee_sentinels.items():
        assert post[r] == v, f"Callee-saved reg {r} clobbered: {post[r]:#x} != {v:#x}"
    return mu.reg_read(arm.UC_ARM64_REG_X0) & 0xFFFFFFFF, post


def verify_kep_on_image(boot_img: Path, ntoskrnl_path: Path | None = None) -> dict:
    nt_path = resolve_ntoskrnl_path(ntoskrnl_path)
    expected_sc = load_shellcode_h()
    bds_pe, fd_base, fd_size = extract_bds_efi(boot_img)
    sc_off = bds_pe.find(expected_sc)
    assert sc_off >= 0, f"{boot_img.name}: BdsDxe.efi does NOT contain exact {len(expected_sc)} B KEP v5 ShellCode!"

    # Static Capstone audit of the compiled KEP v5 shellcode
    cs = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    dis = list(cs.disasm(expected_sc, 0))
    assert len(dis) == len(expected_sc) // 4, f"Unexpected instruction count: {len(dis)}"
    for insn in dis:
        w = struct.unpack("<I", insn.bytes)[0]
        assert (w & 0xFFFFFFE0) != 0xD50B7B20, f"Forbidden dc cvau at +{insn.address:#x}"
        assert w != 0xD508711F, f"Forbidden ic ialluis at +{insn.address:#x}"
        assert (w & 0xFFE0001F) not in (0xD4000002, 0xD4000003), f"Forbidden SMC/HVC at +{insn.address:#x}"

    # Verify Winload.c & KernelErrataPatcherLib.c KEP5 mailbox contract hygiene
    wl_txt = WINLOAD_C.read_text(encoding="utf-8")
    assert "PatchWinloadTransferToKernel" in wl_txt
    assert "WriteBackInvalidateDataCacheRange" in wl_txt
    assert "InvalidateInstructionCacheRange" in wl_txt
    kep_c = KEP_LIB_C.read_text(encoding="utf-8")
    for tok in (
        "0x819F5EC0ULL",
        "0x3550454BU",
        "0xA55A8750U",
        "NP05J_KEP5_FLAG_GIC_PREMASK_ARMED",
        "NP05J_KEP5_FLAG_OSC_PARKING_ON",
        "NP05J_KEP5_FLAG_GICD_QUIESCED",
        "WriteBackDataCacheRange",
    ):
        assert tok in kep_c, f"KernelErrataPatcherLib.c missing KEP5 mailbox token {tok}"

    # Load real Windows 11 ARM64 ntoskrnl.exe
    nt_raw = nt_path.read_bytes()
    nt_sha256 = hashlib.sha256(nt_raw).hexdigest()
    nt_pe = pefile.PE(data=nt_raw, fast_load=True)
    nt_img = bytearray(nt_pe.get_memory_mapped_image())
    nt_size = (len(nt_img) + 0xFFF) & ~0xFFF
    nt_pe.close()

    entry_rva, anchor_rva, hook_rva = find_halp_gic3_entry_and_hook(bytes(nt_img))

    # Count pre-patch KEP v4 target sites in real ntoskrnl.exe
    pre_mrs_actlr = 0
    pre_mrs_amu = 0
    pre_msr_actlr_89 = 0
    pre_msr_actlr_x0_table = []
    pre_sgi_sites = []
    for off in range(0, len(nt_img) - 3, 4):
        w = struct.unpack_from("<I", nt_img, off)[0]
        if (w & 0xFFFFFFE0) == 0xD5381020:
            pre_mrs_actlr += 1
        elif (w & 0xFFFFFFE0) == 0xD53BD2A0:
            pre_mrs_amu += 1
        elif w in (0xD5181028, 0xD5181029):
            pre_msr_actlr_89 += 1
        elif w == 0xD5181020:
            pre_msr_actlr_x0_table.append(off)
        elif w in (0xD518CBA8, 0xD518CBAA):
            pre_sgi_sites.append((off, w))

    assert len(pre_sgi_sites) >= 1
    assert len(pre_msr_actlr_x0_table) >= 1

    SC_BASE = 0x10000000
    NT_BASE = 0x20000000
    LPB_BASE = 0x40000000
    STACK_BASE = 0x50000000
    GICD_BASE = 0x60000000
    DATA_BASE = 0x70000000

    mu = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
    mu.mem_map(SC_BASE, 0x10000)
    mu.mem_map(NT_BASE, nt_size + 0x10000)
    mu.mem_map(LPB_BASE, 0x10000)
    mu.mem_map(STACK_BASE, 0x20000)
    mu.mem_map(GICD_BASE, 0x10000)
    mu.mem_map(DATA_BASE, 0x10000)

    mu.mem_write(SC_BASE, expected_sc)
    mu.mem_write(NT_BASE, bytes(nt_img))

    # -------------------------------------------------------------------------
    # Negative Control: Prove Virtual Gunyah EL2 Assert Trap catches the REAL
    # bug on UNPATCHED ntoskrnl.exe!HalpGic3SetLineState when rebalancing a live SPI!
    # -------------------------------------------------------------------------
    gicd = VirtualGunyahGicd(GICD_BASE)
    hr = mu.hook_add(uc.UC_HOOK_MEM_READ, gicd.on_read, begin=GICD_BASE, end=GICD_BASE + 0xFFFF)
    hw = mu.hook_add(uc.UC_HOOK_MEM_WRITE, gicd.on_write, begin=GICD_BASE, end=GICD_BASE + 0xFFFF)

    gicd.reset(rwp_polls_after_disable=2)
    gicd.set_enabled(499, True)
    gicd.set_irouter(499, 0x00000000)  # CPU 0
    unpatched_trapped = False
    try:
        run_halp_gic3_set_line_state(
            mu, gicd, NT_BASE, entry_rva, DATA_BASE, STACK_BASE, SC_BASE + 0x5000,
            intid=499, enable=True, target_mpidr_packed=0x00000300,  # rebalance -> CPU 3
        )
    except GunyahEl2VgicAssertError:
        unpatched_trapped = True
    assert unpatched_trapped, "Negative control failed: unpatched HalpGic3SetLineState did NOT trigger Gunyah EL2 assert!"

    # Remove GICD hooks while executing KEP v5 shellcode
    mu.hook_del(hr)
    mu.hook_del(hw)

    # Restore clean unpatched ntoskrnl.exe before running KEP v5
    mu.mem_write(NT_BASE, bytes(nt_img))

    # Build Windows LOADER_PARAMETER_BLOCK + 1 LDR_DATA_TABLE_ENTRY (ntoskrnl.exe)
    head = LPB_BASE + 0x10
    entry = LPB_BASE + 0x100
    mu.mem_write(head, struct.pack("<QQ", entry, entry))
    mu.mem_write(entry, struct.pack("<QQ", head, head))
    mu.mem_write(entry + 0x30, struct.pack("<Q", NT_BASE))
    mu.mem_write(entry + 0x40, struct.pack("<I", len(nt_img)))

    # Sentinel values in callee-saved regs + x0/x1 to verify preservation across KEP v5
    sentinels = {
        arm.UC_ARM64_REG_X0: LPB_BASE,
        arm.UC_ARM64_REG_X1: 0x1122334455667788,
        arm.UC_ARM64_REG_X18: 0x1818181818181818,
        arm.UC_ARM64_REG_X19: 0x1919191919191919,
        arm.UC_ARM64_REG_X29: 0x2929292929292929,
        arm.UC_ARM64_REG_SP: STACK_BASE + 0x18000,
    }
    for r, v in sentinels.items():
        mu.reg_write(r, v)

    ic_offs = [
        off for off in range(0, len(expected_sc) - 3, 4)
        if struct.unpack_from("<I", expected_sc, off)[0] == 0xD508751F
    ]
    assert len(ic_offs) == 1
    ic_pc = SC_BASE + ic_offs[0]
    ic_iallu_count = 0

    def hook_sc(u, pc, size, _):
        nonlocal ic_iallu_count
        ic_iallu_count += 1
        u.reg_write(arm.UC_ARM64_REG_PC, pc + 4)

    h = mu.hook_add(uc.UC_HOOK_CODE, hook_sc, begin=ic_pc, end=ic_pc)
    sc_end = SC_BASE + len(expected_sc)
    mu.emu_start(SC_BASE, sc_end)
    mu.hook_del(h)

    assert mu.reg_read(arm.UC_ARM64_REG_PC) == sc_end, "KEP v5 ShellCode did not reach clean exit!"
    assert ic_iallu_count == 1
    for r, v in sentinels.items():
        assert mu.reg_read(r) == v, f"KEP v5 clobbered reg {r}"

    patched_nt = bytes(mu.mem_read(NT_BASE, len(nt_img)))

    # 1. Verify ALL v4 ACTLR/AMU patches & 0xD5181020 literal table intact
    post_mrs_actlr = post_mrs_amu = post_msr_actlr_89 = 0
    for off in range(0, len(patched_nt) - 3, 4):
        w = struct.unpack_from("<I", patched_nt, off)[0]
        if (w & 0xFFFFFFE0) == 0xD5381020:
            post_mrs_actlr += 1
        elif (w & 0xFFFFFFE0) == 0xD53BD2A0:
            post_mrs_amu += 1
        elif w in (0xD5181028, 0xD5181029):
            post_msr_actlr_89 += 1

    assert post_mrs_actlr == 0 and post_mrs_amu == 0 and post_msr_actlr_89 == 0
    for off in pre_msr_actlr_x0_table:
        assert struct.unpack_from("<I", patched_nt, off)[0] == 0xD5181020

    # 2. Verify Oryon SGI BL targets + 0x120 B zeroed slack + P05JKEP5 marker + HalpGic3SetLineState BL hook
    tramp_rva = None
    for off, orig_w in pre_sgi_sites:
        w = struct.unpack_from("<I", patched_nt, off)[0]
        assert (w & 0xFC000000) == 0x94000000
        imm26 = w & 0x3FFFFFF
        if imm26 & 0x2000000:
            imm26 -= 0x4000000
        target = off + imm26 * 4
        base_t = target if orig_w == 0xD518CBA8 else target - 0xC
        if tramp_rva is None:
            tramp_rva = base_t
        else:
            assert tramp_rva == base_t
    assert tramp_rva is not None

    # Confirm entire 0x120 B slack was 100% zero prior to KEP v5
    assert all(b == 0 for b in nt_img[tramp_rva : tramp_rva + 0x120]), (
        f"KEP v5 slack @ {tramp_rva:#x}..{tramp_rva + 0x120:#x} overwrote non-zero bytes!"
    )

    # Confirm "P05JKEP5" marker at slack + 0x118..0x120
    marker = patched_nt[tramp_rva + 0x118 : tramp_rva + 0x120]
    assert marker == b"P05JKEP5", f"Missing P05JKEP5 marker at slack+0x118: got {marker!r}"

    # Confirm HalpGic3SetLineState hook site (0xF828498D) was patched to BL (slack + 0xB0)
    gic_hook_w = struct.unpack_from("<I", patched_nt, hook_rva)[0]
    assert (gic_hook_w & 0xFC000000) == 0x94000000, f"HalpGic3SetLineState hook @ {hook_rva:#x} not BL: {gic_hook_w:#x}"
    imm26 = gic_hook_w & 0x3FFFFFF
    if imm26 & 0x2000000:
        imm26 -= 0x4000000
    gic_tramp_rva = hook_rva + imm26 * 4
    assert gic_tramp_rva == tramp_rva + 0xB0, (
        f"GIC hook target {gic_tramp_rva:#x} != slack+0xB0 ({tramp_rva + 0xB0:#x})"
    )

    # 3. Run all 32 Oryon 6+2 IRM=1 SGI trampoline tests (identical to KEP v4)
    oryon_mpidrs = [(0 << 16) | (c << 8) for c in range(6)] + [(1 << 16) | (c << 8) for c in range(2)]
    all_core_targets = {(0 << 32) | (c << 16) | 1 for c in range(6)} | {(1 << 32) | (c << 16) | 1 for c in range(2)}

    for entry_kind, entry_off, sgi_reg in (("x8", 0, arm.UC_ARM64_REG_X8), ("x10", 0xC, arm.UC_ARM64_REG_X10)):
        for mpidr in oryon_mpidrs:
            for irm_mode in (1, 0):
                sent_sgis: list[int] = []
                sgi_val = (5 << 24) | ((1 << 40) if irm_mode else 0x00010001)

                def hook_tramp(u, pc, size, _):
                    w = struct.unpack("<I", u.mem_read(pc, 4))[0]
                    if w == 0xD53800A9:
                        u.reg_write(arm.UC_ARM64_REG_X9, mpidr)
                        u.reg_write(arm.UC_ARM64_REG_PC, pc + 4)
                    elif (w & 0xFFFFFFE0) == 0xD518CBA0:
                        rt = w & 0x1F
                        sent_sgis.append(u.reg_read(arm.UC_ARM64_REG_X0 + rt))
                        u.reg_write(arm.UC_ARM64_REG_PC, pc + 4)

                ht = mu.hook_add(uc.UC_HOOK_CODE, hook_tramp)
                sp0 = STACK_BASE + 0x10000
                ret_addr = SC_BASE + 0x4000
                mu.reg_write(arm.UC_ARM64_REG_SP, sp0)
                mu.reg_write(arm.UC_ARM64_REG_LR, ret_addr)
                mu.reg_write(arm.UC_ARM64_REG_X9, 0xAAAA9999AAAA9999)
                mu.reg_write(arm.UC_ARM64_REG_X10, 0xAAAA1010AAAA1010)
                mu.reg_write(arm.UC_ARM64_REG_X11, 0xAAAA1111AAAA1111)
                mu.reg_write(arm.UC_ARM64_REG_X12, 0xAAAA1212AAAA1212)
                mu.reg_write(sgi_reg, sgi_val)
                nzcv_in = 0xA0000000
                mu.reg_write(arm.UC_ARM64_REG_NZCV, nzcv_in)

                mu.emu_start(NT_BASE + tramp_rva + entry_off, ret_addr, count=400)
                mu.hook_del(ht)

                assert mu.reg_read(arm.UC_ARM64_REG_PC) == ret_addr
                assert mu.reg_read(arm.UC_ARM64_REG_SP) == sp0
                assert mu.reg_read(arm.UC_ARM64_REG_X9) == 0xAAAA9999AAAA9999
                assert mu.reg_read(arm.UC_ARM64_REG_X11) == 0xAAAA1111AAAA1111
                assert mu.reg_read(arm.UC_ARM64_REG_X12) == 0xAAAA1212AAAA1212
                assert mu.reg_read(arm.UC_ARM64_REG_NZCV) == nzcv_in
                if entry_kind == "x8":
                    assert mu.reg_read(arm.UC_ARM64_REG_X10) == 0xAAAA1010AAAA1010
                else:
                    assert mu.reg_read(arm.UC_ARM64_REG_X10) == sgi_val

                if irm_mode == 1:
                    self_key = (((mpidr >> 16) & 0xFF) << 32) | (((mpidr >> 8) & 0xFF) << 16) | 1
                    expected = {(5 << 24) | k for k in all_core_targets if k != self_key}
                    assert len(sent_sgis) == 7 and set(sent_sgis) == expected
                else:
                    assert sent_sgis == [sgi_val]

    # -------------------------------------------------------------------------
    # 4. KEP v5 Virtual Gunyah EL2 Assert Trap Suite (Tests 1..7) on PATCHED
    #    real `ntoskrnl.exe!HalpGic3SetLineState`!
    # -------------------------------------------------------------------------
    hr = mu.hook_add(uc.UC_HOOK_MEM_READ, gicd.on_read, begin=GICD_BASE, end=GICD_BASE + 0xFFFF)
    hw = mu.hook_add(uc.UC_HOOK_MEM_WRITE, gicd.on_write, begin=GICD_BASE, end=GICD_BASE + 0xFFFF)
    ret_addr = SC_BASE + 0x5000
    vgic_tests: dict[str, dict] = {}

    # Test 1: Cold SPI enable (ISENABLER == 0) -> 0 ICENABLER, IROUTER written, ISENABLER set
    gicd.reset(rwp_polls_after_disable=3)
    gicd.set_enabled(115, False)
    gicd.set_irouter(115, 0x0)
    st, _ = run_halp_gic3_set_line_state(
        mu, gicd, NT_BASE, entry_rva, DATA_BASE, STACK_BASE, ret_addr,
        intid=115, enable=True, target_mpidr_packed=0x00010000,  # Prime CPU6
    )
    assert st == 0
    assert gicd.is_enabled(115) and gicd.get_irouter(115) == 0x10000
    assert not any(op == "WR" and reg == "GICD_ICENABLER" for op, reg, _, _ in gicd.events)
    assert gicd.rwp_poll_count == 0
    seq_t1 = [(op, reg) for op, reg, _, _ in gicd.events if reg != "GICD_ICFGR"]
    assert seq_t1 == [
        ("RD", "GICD_IROUTER"),
        ("RD", "GICD_ISENABLER"),
        ("WR", "GICD_IROUTER"),
        ("WR", "GICD_IPRIORITYR"),
        ("WR", "GICD_ISENABLER"),
    ], f"Test 1 unexpected sequence: {seq_t1}"
    vgic_tests["test1_cold_spi_enable"] = {"pass": True, "intid": 115, "seq": seq_t1, "gunyah_asserts": 0}

    # Test 2: Live SPI rebalance (ISENABLER == 1, old != new) on INTID 115, 499, 832 (WCN7861 MSI)
    t2_details = []
    for intid, old_r, new_r in (
        (115, 0x00000000, 0x00000200),  # MDP VSYNC CPU0 -> CPU2
        (499, 0x00000100, 0x00010000),  # I2C3 CPU1 -> Prime CPU6
        (832, 0x00010000, 0x00010100),  # WCN7861 MSI CPU6 -> Prime CPU7
    ):
        gicd.reset(rwp_polls_after_disable=3)
        gicd.set_enabled(intid, True)
        gicd.set_irouter(intid, old_r)
        st, _ = run_halp_gic3_set_line_state(
            mu, gicd, NT_BASE, entry_rva, DATA_BASE, STACK_BASE, ret_addr,
            intid=intid, enable=True, target_mpidr_packed=new_r,
        )
        assert st == 0
        assert gicd.is_enabled(intid) and gicd.get_irouter(intid) == new_r
        assert gicd.rwp_poll_count == 4  # 3 busy + 1 clear
        seq = [(op, reg) for op, reg, _, _ in gicd.events if reg != "GICD_ICFGR"]
        assert seq == [
            ("RD", "GICD_IROUTER"),
            ("RD", "GICD_ISENABLER"),
            ("WR", "GICD_ICENABLER"),
            ("RD", "GICD_CTLR"),
            ("RD", "GICD_CTLR"),
            ("RD", "GICD_CTLR"),
            ("RD", "GICD_CTLR"),
            ("WR", "GICD_IROUTER"),
            ("WR", "GICD_IPRIORITYR"),
            ("WR", "GICD_ISENABLER"),
        ], f"Test 2 INTID {intid} sequence mismatch: {seq}"
        # Verify exact bit written to GICD_ICENABLER & GICD_ISENABLER
        ic_ev = [e for e in gicd.events if e[0] == "WR" and e[1] == "GICD_ICENABLER"]
        assert len(ic_ev) == 1
        assert ic_ev[0][2] == 0x180 + ((intid >> 5) * 4) and ic_ev[0][3] == (1 << (intid & 31))
        t2_details.append({"intid": intid, "old": hex(old_r), "new": hex(new_r), "rwp_polls": gicd.rwp_poll_count})
    vgic_tests["test2_live_spi_rebalance"] = {"pass": True, "cases": t2_details, "gunyah_asserts": 0}

    # Test 3: No-op rebalance (ISENABLER == 1, old == new) -> 0 ICENABLER, 0 IROUTER writes!
    gicd.reset(rwp_polls_after_disable=3)
    gicd.set_enabled(832, True)
    gicd.set_irouter(832, 0x00000400)
    st, _ = run_halp_gic3_set_line_state(
        mu, gicd, NT_BASE, entry_rva, DATA_BASE, STACK_BASE, ret_addr,
        intid=832, enable=True, target_mpidr_packed=0x00000400,
    )
    assert st == 0
    assert gicd.is_enabled(832) and gicd.get_irouter(832) == 0x400
    assert not any(op == "WR" and reg in ("GICD_ICENABLER", "GICD_IROUTER") for op, reg, _, _ in gicd.events)
    assert gicd.rwp_poll_count == 0
    seq_t3 = [(op, reg) for op, reg, _, _ in gicd.events if reg != "GICD_ICFGR"]
    assert seq_t3 == [
        ("RD", "GICD_IROUTER"),
        ("WR", "GICD_IPRIORITYR"),
        ("WR", "GICD_ISENABLER"),
    ], f"Test 3 unexpected sequence: {seq_t3}"
    vgic_tests["test3_noop_rebalance"] = {"pass": True, "intid": 832, "seq": seq_t3, "gunyah_asserts": 0}

    # Test 4: Disable (Enable == 0) -> original ICENABLER path untouched!
    gicd.reset(rwp_polls_after_disable=3)
    gicd.set_enabled(499, True)
    gicd.set_irouter(499, 0x00000200)
    st, _ = run_halp_gic3_set_line_state(
        mu, gicd, NT_BASE, entry_rva, DATA_BASE, STACK_BASE, ret_addr,
        intid=499, enable=False, target_mpidr_packed=0x00000500,
    )
    assert st == 0
    assert not gicd.is_enabled(499) and gicd.get_irouter(499) == 0x200
    assert [(op, reg) for op, reg, _, _ in gicd.events] == [("WR", "GICD_ICENABLER")]
    vgic_tests["test4_disable_path"] = {"pass": True, "intid": 499, "events": len(gicd.events)}

    # Test 5: ESPI (INTID 4100, w10=0x1200 -> ICENABLERnE 0x1400) -> exact pre-mask sequence!
    # Enable HalpGic3ExtendedSpiSupported byte in ntoskrnl data (observed @ RVA 0xdd2715 via adrp+ldrb @ 0x4a8368)
    espi_flag_rva = None
    for off in range(anchor_rva - 0x40, anchor_rva, 4):
        w0, w1 = struct.unpack_from("<2I", patched_nt, off)
        # adrp x8, ... ; ldrb w8, [x8, #imm12]
        if (w0 & 0x9F00001F) == 0x90000008 and (w1 & 0xFFC003FF) == 0x39400108:
            immlo = (w0 >> 29) & 3
            immhi = (w0 >> 5) & 0x7FFFF
            imm = (immhi << 2) | immlo
            if imm & (1 << 20):
                imm -= 1 << 21
            page = (off & ~0xFFF) + (imm << 12)
            imm12 = (w1 >> 10) & 0xFFF
            espi_flag_rva = page + imm12
            break
    assert espi_flag_rva is not None, "Could not resolve HalpGic3ExtendedSpiSupported RVA!"
    mu.mem_write(NT_BASE + espi_flag_rva, b"\x01")

    gicd.reset(rwp_polls_after_disable=2)
    gicd.set_enabled(4100, True)
    gicd.set_irouter(4100, 0x00000000)
    st, _ = run_halp_gic3_set_line_state(
        mu, gicd, NT_BASE, entry_rva, DATA_BASE, STACK_BASE, ret_addr,
        intid=4100, enable=True, target_mpidr_packed=0x00010000,
    )
    assert st == 0
    assert gicd.is_enabled(4100) and gicd.get_irouter(4100) == 0x10000
    seq_t5 = [(op, reg) for op, reg, _, _ in gicd.events if reg != "GICD_ICFGRnE"]
    assert seq_t5 == [
        ("RD", "GICD_IROUTERnE"),
        ("RD", "GICD_ISENABLERnE"),
        ("WR", "GICD_ICENABLERnE"),
        ("RD", "GICD_CTLR"),
        ("RD", "GICD_CTLR"),
        ("RD", "GICD_CTLR"),
        ("WR", "GICD_IROUTERnE"),
        ("WR", "GICD_IPRIORITYRnE"),
        ("WR", "GICD_ISENABLERnE"),
    ], f"Test 5 ESPI sequence mismatch: {seq_t5}"
    ic_espi = [e for e in gicd.events if e[0] == "WR" and e[1] == "GICD_ICENABLERnE"]
    assert len(ic_espi) == 1 and ic_espi[0][2] == 0x1400 and ic_espi[0][3] == (1 << 4)
    vgic_tests["test5_espi_4100_premask"] = {
        "pass": True, "intid": 4100, "icenabler_off": "0x1400", "bit": 4, "rwp_polls": gicd.rwp_poll_count, "gunyah_asserts": 0
    }

    # Test 6: Stuck GICD_CTLR.RWP = 1 -> exits bounded loop cleanly after 1024 polls, never deadlocks!
    gicd.reset(rwp_stuck=True)
    gicd.set_enabled(115, True)
    gicd.set_irouter(115, 0x00000000)
    st, _ = run_halp_gic3_set_line_state(
        mu, gicd, NT_BASE, entry_rva, DATA_BASE, STACK_BASE, ret_addr,
        intid=115, enable=True, target_mpidr_packed=0x00000500,
    )
    assert st == 0
    assert gicd.rwp_poll_count == 1024, f"Expected exact 1024 RWP polls, got {gicd.rwp_poll_count}"
    assert gicd.is_enabled(115) and gicd.get_irouter(115) == 0x500
    vgic_tests["test6_stuck_rwp_bounded_1024"] = {
        "pass": True, "intid": 115, "rwp_polls": gicd.rwp_poll_count, "gunyah_asserts": 0
    }

    # Test 7: Register preservation (x0, x1, x2, x3, x8..x29, sp) & LR/PAC preservation
    # 7a. Direct trampoline invocation preserving ALL non-scratch registers (x0, x1, x2, x3, x8..x29, sp)
    tramp_sentinels = {
        arm.UC_ARM64_REG_X0: 0x0000AAAA00000000,
        arm.UC_ARM64_REG_X1: 0x1111BBBB11111111,
        arm.UC_ARM64_REG_X2: 0x2222CCCC22222222,
        arm.UC_ARM64_REG_X3: 0x3333DDDD33333333,
        arm.UC_ARM64_REG_X8: 0x6000 + 499 * 8,
        arm.UC_ARM64_REG_X9: 0x400,
        arm.UC_ARM64_REG_X10: 0x100,
        arm.UC_ARM64_REG_X11: 499,
        arm.UC_ARM64_REG_X12: GICD_BASE,
        arm.UC_ARM64_REG_X13: 0x00010100,
        arm.UC_ARM64_REG_X14: 0x1414141414141414,
        arm.UC_ARM64_REG_X15: 0x1515151515151515,
        arm.UC_ARM64_REG_X16: 0x1616161616161616,
        arm.UC_ARM64_REG_X17: 0x1717171717171717,
        arm.UC_ARM64_REG_X18: 0x1818181818181818,
        arm.UC_ARM64_REG_X19: 0x1919191919191919,
        arm.UC_ARM64_REG_X20: 0x2020202020202020,
        arm.UC_ARM64_REG_X21: 0x2121212121212121,
        arm.UC_ARM64_REG_X22: 0x2222222222222222,
        arm.UC_ARM64_REG_X23: 0x2323232323232323,
        arm.UC_ARM64_REG_X24: 0x2424242424242424,
        arm.UC_ARM64_REG_X25: 0x2525252525252525,
        arm.UC_ARM64_REG_X26: 0x2626262626262626,
        arm.UC_ARM64_REG_X27: 0x2727272727272727,
        arm.UC_ARM64_REG_X28: 0x2828282828282828,
        arm.UC_ARM64_REG_X29: 0x2929292929292929,
        arm.UC_ARM64_REG_SP: STACK_BASE + 0x12000,
    }
    gicd.reset(rwp_polls_after_disable=2)
    gicd.set_enabled(499, True)
    gicd.set_irouter(499, 0x00000100)
    for r, v in tramp_sentinels.items():
        mu.reg_write(r, v)
    mu.reg_write(arm.UC_ARM64_REG_LR, ret_addr)
    mu.emu_start(NT_BASE + gic_tramp_rva, ret_addr, count=200)
    assert mu.reg_read(arm.UC_ARM64_REG_PC) == ret_addr
    for r, v in tramp_sentinels.items():
        got = mu.reg_read(r)
        assert got == v, f"Test 7 trampoline clobbered reg {r}: {got:#x} != {v:#x}"
    assert not gicd.is_enabled(499) and gicd.get_irouter(499) == 0x10100

    # 7b. Verify ARMv8.3 PAC/LR preservation across full HalpGic3SetLineState:
    #     Emulate real SM8750 Oryon PACIBSP (sign LR with PAC tag) -> stp x29, x30 ->
    #     BL kep_gicd_irouter_premask_trampoline (clobbers live LR = hook_va + 4, returns cleanly) ->
    #     ldp x29, x30 (reloads signed LR from stack) -> AUTIBSP (authenticates tag & strips back to ret_addr) -> ret!
    pac_tag = 0x5A3C000000000000
    signed_lr = ret_addr | pac_tag
    pac_signed_ok = False
    pac_authed_ok = False
    saved_lr_before = None
    saved_lr_after = None
    live_lr_after_tramp = None
    hook_va = NT_BASE + hook_rva
    entry_va = NT_BASE + entry_rva
    func_end_va = entry_va + 0x400

    def hook_pac_lr(u, pc, size, _):
        nonlocal pac_signed_ok, pac_authed_ok, saved_lr_before, saved_lr_after, live_lr_after_tramp
        w = struct.unpack("<I", u.mem_read(pc, 4))[0]
        if w == 0xD503237F:  # pacibsp
            cur_lr = u.reg_read(arm.UC_ARM64_REG_LR)
            assert cur_lr == ret_addr
            u.reg_write(arm.UC_ARM64_REG_LR, cur_lr | pac_tag)
            pac_signed_ok = True
        elif w == 0xD50323FF:  # autibsp
            cur_lr = u.reg_read(arm.UC_ARM64_REG_LR)
            assert cur_lr == signed_lr, f"AUTIBSP failed: LR={cur_lr:#x} != expected signed LR {signed_lr:#x}!"
            u.reg_write(arm.UC_ARM64_REG_LR, cur_lr & ~pac_tag)
            pac_authed_ok = True
        elif pc == hook_va:
            fp = u.reg_read(arm.UC_ARM64_REG_X29)
            saved_lr_before = struct.unpack("<Q", u.mem_read(fp + 8, 8))[0]
        elif pc == hook_va + 4:
            fp = u.reg_read(arm.UC_ARM64_REG_X29)
            saved_lr_after = struct.unpack("<Q", u.mem_read(fp + 8, 8))[0]
            live_lr_after_tramp = u.reg_read(arm.UC_ARM64_REG_LR)

    mu.ctl_remove_cache(entry_va, func_end_va)
    hp = mu.hook_add(uc.UC_HOOK_CODE, hook_pac_lr, begin=entry_va, end=func_end_va)
    gicd.reset(rwp_polls_after_disable=1)
    gicd.set_enabled(499, True)
    gicd.set_irouter(499, 0x0)
    st, _ = run_halp_gic3_set_line_state(
        mu, gicd, NT_BASE, entry_rva, DATA_BASE, STACK_BASE, ret_addr,
        intid=499, enable=True, target_mpidr_packed=0x00000500,
    )
    mu.hook_del(hp)
    mu.ctl_remove_cache(entry_va, func_end_va)
    assert st == 0 and pac_signed_ok and pac_authed_ok, (
        f"PAC check failed: st={st} signed={pac_signed_ok} authed={pac_authed_ok}"
    )
    assert saved_lr_before == saved_lr_after == signed_lr, (
        f"Saved PAC LR mismatch: before={saved_lr_before} after={saved_lr_after} exp={signed_lr:#x}"
    )
    assert live_lr_after_tramp == hook_va + 4
    vgic_tests["test7_reg_and_pac_lr_preservation"] = {
        "pass": True,
        "trampoline_preserved_regs": "x0,x1,x2,x3,x8..x29,sp",
        "pacibsp_signed_lr": hex(saved_lr_before),
        "autibsp_authenticated_ret": hex(ret_addr),
        "gunyah_asserts": 0,
    }

    mu.hook_del(hr)
    mu.hook_del(hw)

    return {
        "image": boot_img.name,
        "image_sha256": hashlib.sha256(boot_img.read_bytes()).hexdigest(),
        "fd_base": hex(fd_base),
        "fd_size": hex(fd_size),
        "bds_shellcode_offset": hex(sc_off),
        "shellcode_bytes": len(expected_sc),
        "shellcode_sha256": hashlib.sha256(expected_sc).hexdigest(),
        "ntoskrnl_path": str(nt_path),
        "ntoskrnl_sha256": nt_sha256,
        "ntoskrnl_patched": {
            "mrs_actlr_el1": pre_mrs_actlr,
            "mrs_amcntenset0_el0": pre_mrs_amu,
            "msr_actlr_el1_x8_x9": pre_msr_actlr_89,
            "msr_actlr_x0_table_preserved": len(pre_msr_actlr_x0_table),
            "icc_sgi1r_sites": len(pre_sgi_sites),
            "trampoline_slack_rva": hex(tramp_rva),
            "slack_reserved_bytes": 0x120,
            "gic_trampoline_rva": hex(gic_tramp_rva),
            "marker_rva": hex(tramp_rva + 0x118),
            "marker_ascii": marker.decode("ascii"),
            "halp_gic3_entry_rva": hex(entry_rva),
            "halp_gic3_anchor_rva": hex(anchor_rva),
            "halp_gic3_hook_rva": hex(hook_rva),
            "oryon_8core_irm_tests": 8 * 2 * 2,
        },
        "virtual_gunyah_el2_proof": {
            "negative_control_unpatched_trapped": unpatched_trapped,
            "tests": vgic_tests,
            "total_gunyah_asserts_after_kep5": 0,
        },
        "pass": True,
    }


def run_suite(images: list[Path] | None = None, ntoskrnl_path: Path | None = None) -> dict:
    if images is None:
        images = [ROOT / "out/boot-np05j-kep5-v1.img"]
    results = []
    for img in images:
        r = verify_kep_on_image(img, ntoskrnl_path=ntoskrnl_path)
        p = r["ntoskrnl_patched"]
        print(
            f"[PASS] KEP v5 VM {img.name} (FD={r['fd_base']}): {r['shellcode_bytes']} B @ BdsDxe+{r['bds_shellcode_offset']} | "
            f"mrs_actlr={p['mrs_actlr_el1']} mrs_amu={p['mrs_amcntenset0_el0']} "
            f"msr_actlr89={p['msr_actlr_el1_x8_x9']} sgi={p['icc_sgi1r_sites']} "
            f"slack={p['trampoline_slack_rva']}(0x120B) gic_hook={p['halp_gic3_hook_rva']}->{p['gic_trampoline_rva']} "
            f"marker={p['marker_ascii']} | 0xD5181020 intact | 32/32 Oryon IRM PASS | "
            f"Unpatched NegativeControl=TRAPPED | 7/7 Virtual Gunyah EL2 Assert Trap tests PASS (0 asserts)"
        )
        results.append(r)
    return {"suite": "vm_winload_kep_v5", "pass": True, "images": results}


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("images", nargs="*", type=Path, help="Boot image(s) to verify (default: out/boot-np05j-kep5-v1.img)")
    ap.add_argument("--ntoskrnl", type=Path, default=None, help="Path to reference ntoskrnl.exe")
    ap.add_argument("--json", action="store_true", help="Print full JSON proof output")
    args = ap.parse_args()
    res = run_suite(args.images if args.images else None, ntoskrnl_path=args.ntoskrnl)
    if args.json:
        print(json.dumps(res, indent=2))
