#!/usr/bin/env python3
"""
build_npu_qhnd_30_230.py — Fail-Closed Builder, Verifier, Unicorn Tester & Packager
for NP05J SM8750P Hexagon NPU qcnspmcdm8480 v30.0.230.10001 (rebased from 30.0.230.10000).

Verified against Ghidra 12.2 port_map.md (scratch/npu_qhnd_230/port_map.md).
Pristine inputs are strictly read-only.
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone
import pefile

ROOT = Path("/home/antigravity/np05j-woa")
CERT_DIR = ROOT / "out" / "testsign_certs"
STAGE4_NPU = ROOT / "out" / "np05j_driver_staging" / "Stage4_SubsysPilAudioPower" / "qcnspmcdm8480"
CAB_DIR = ROOT / "scratch" / "npu_qhnd_230" / "extracted_cabs" / "a1_extracted" / "mcdm_drivers_8480.cab_cab"
PRISTINE_SYS = ROOT / "scratch" / "npu_qhnd_230" / "ghidra" / "qcnspmcdm8480_230.sys"
PRISTINE_SYS_SHA = "8c86ad5ba875aa3a3144954fdd31904994f288ea1653e931f5c1ad0f018b45b7"
SRC_LIBCDSPRPC = CAB_DIR / "filA5603110B6FE965895F0FDDA282B9691"
SRC_LIBNSPMCDM = CAB_DIR / "fil0A1B364C95555A6FFC7C5CB966C89BE4"

OUT_DIR = ROOT / "out" / "qcnspmcdm8480_230_v1"
WORK_DIR = ROOT / "scratch" / "npu_qhnd_230" / "build_work"

NEW_VER_STR = "30.0.230.10002"
NEW_VER_MS = (30 << 16) | 0
NEW_VER_LS = (230 << 16) | 10002  # 0x00E62712
NEW_DRIVER_VER = f"12/23/2026,{NEW_VER_STR}"
IMAGE_BASE = 0x140000000

sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))
sys.path.insert(0, str(ROOT / "scratch" / "v30" / "py"))
from build_cat_v2 import build_signed_cat_v2, flat_sha1, flat_sha256  # noqa: E402


def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def run_checked(cmd: list[str]) -> str:
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"Command failed ({res.returncode}): {' '.join(cmd)}\n{res.stdout}\n{res.stderr}")
    return res.stdout + res.stderr


# ARM64 encoders
def enc_b(src: int, dst: int) -> int:
    delta = (dst - src) >> 2
    assert -(1 << 25) <= delta < (1 << 25), f"b out of range: {src:#x} -> {dst:#x}"
    return 0x14000000 | (delta & 0x03FFFFFF)


def enc_bl(src: int, dst: int) -> int:
    delta = (dst - src) >> 2
    assert -(1 << 25) <= delta < (1 << 25), f"bl out of range: {src:#x} -> {dst:#x}"
    return 0x94000000 | (delta & 0x03FFFFFF)


def enc_bcond(src: int, dst: int, cond: int) -> int:
    delta = (dst - src) >> 2
    assert -(1 << 18) <= delta < (1 << 18), f"b.cond out of range: {src:#x} -> {dst:#x}"
    return 0x54000000 | ((delta & 0x7FFFF) << 5) | (cond & 0xF)


def enc_cbz(src: int, dst: int, reg: int, is64: bool = True, nz: bool = False) -> int:
    delta = (dst - src) >> 2
    assert -(1 << 18) <= delta < (1 << 18), f"cb(n)z out of range: {src:#x} -> {dst:#x}"
    op = (0xB5000000 if nz else 0xB4000000) if is64 else (0x35000000 if nz else 0x34000000)
    return op | ((delta & 0x7FFFF) << 5) | (reg & 0x1F)


def enc_tbz(src: int, dst: int, reg: int, bit: int, nz: bool = False) -> int:
    delta = (dst - src) >> 2
    assert -(1 << 13) <= delta < (1 << 13), f"tb(n)z out of range: {src:#x} -> {dst:#x}"
    b5 = (bit >> 5) & 1
    b40 = bit & 0x1F
    op = 0x37000000 if nz else 0x36000000
    return op | (b5 << 31) | (b40 << 19) | ((delta & 0x3FFF) << 5) | (reg & 0x1F)


def enc_adrp(pc: int, target_page: int, reg: int) -> int:
    delta_pages = (target_page - (pc & ~0xFFF)) >> 12
    assert -(1 << 20) <= delta_pages < (1 << 20), f"adrp out of range: {pc:#x} -> {target_page:#x}"
    imm = delta_pages & 0x1FFFFF
    immlo = imm & 3
    immhi = (imm >> 2) & 0x7FFFF
    return 0x90000000 | (immlo << 29) | (immhi << 5) | (reg & 0x1F)


def enc_add_imm64(rd: int, rn: int, imm12: int) -> int:
    assert 0 <= imm12 < 0x1000
    return 0x91000000 | (imm12 << 10) | ((rn & 0x1F) << 5) | (rd & 0x1F)


def run_preflight_audit(pe: pefile.PE, raw: bytes, ranges: list[tuple[int, int]], allowed_gfids: set[int]) -> None:
    """Fail-closed preflight audit: 0 .reloc, DVRT, IAT, .pdata, or unexpected GFIDS collisions."""
    ib = pe.OPTIONAL_HEADER.ImageBase

    # 1. Collect all base relocations
    reloc_ranges: list[tuple[int, int]] = []
    if hasattr(pe, "DIRECTORY_ENTRY_BASERELOC"):
        for blk in pe.DIRECTORY_ENTRY_BASERELOC:
            for e in blk.entries:
                if e.type != 0:
                    reloc_ranges.append((e.rva, e.rva + 8))

    # 2. Collect IAT range
    iat_dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IAT"]]
    iat_r0, iat_r1 = iat_dd.VirtualAddress, iat_dd.VirtualAddress + iat_dd.Size

    # 3. Collect .pdata range
    pdata_sec = [s for s in pe.sections if s.Name.startswith(b".pdata")][0]
    pd_r0, pd_r1 = pdata_sec.VirtualAddress, pdata_sec.VirtualAddress + pdata_sec.Misc_VirtualSize

    # 4. Collect GFIDS entries
    gfids: set[int] = set()
    if hasattr(pe, "DIRECTORY_ENTRY_LOAD_CONFIG"):
        lc = pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct
        if lc.GuardCFFunctionTable and lc.GuardCFFunctionCount:
            fo_g = pe.get_offset_from_rva(lc.GuardCFFunctionTable - ib)
            for i in range(lc.GuardCFFunctionCount):
                gfids.add(struct.unpack_from("<I", raw, fo_g + i * 4)[0])

    # 5. Check every patch range
    for r0, r1 in ranges:
        assert r0 < r1, f"Bad range: {r0:#x}..{r1:#x}"
        for rr0, rr1 in reloc_ranges:
            assert not (r0 < rr1 and rr0 < r1), f"RELOC collision: patch {r0:#x}..{r1:#x} vs reloc {rr0:#x}..{rr1:#x}"
        assert not (r0 < iat_r1 and iat_r0 < r1), f"IAT collision: {r0:#x}..{r1:#x}"
        assert not (r0 < pd_r1 and pd_r0 < r1), f".pdata collision: {r0:#x}..{r1:#x}"
        for g in gfids:
            if r0 <= g < r1 and g not in allowed_gfids:
                raise AssertionError(f"Unexpected GFIDS entry {g:#x} inside patch {r0:#x}..{r1:#x}")
    print(f"  [PREFLIGHT] ALL {len(ranges)} patch ranges SAFE (0 reloc/IAT/.pdata/unexpected-GFIDS collisions; allowed GFIDS={[hex(x) for x in allowed_gfids]})")


def run_unicorn_tests(sys_path: Path) -> int:
    from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_MODE_ARM, Uc
    from unicorn.arm64_const import (
        UC_ARM64_REG_CPACR_EL1,
        UC_ARM64_REG_PC,
        UC_ARM64_REG_SP,
        UC_ARM64_REG_W0,
        UC_ARM64_REG_W1,
        UC_ARM64_REG_W2,
        UC_ARM64_REG_W8,
        UC_ARM64_REG_W20,
        UC_ARM64_REG_W21,
        UC_ARM64_REG_W22,
        UC_ARM64_REG_W28,
        UC_ARM64_REG_X0,
        UC_ARM64_REG_X1,
        UC_ARM64_REG_X2,
        UC_ARM64_REG_X3,
        UC_ARM64_REG_X8,
        UC_ARM64_REG_X15,
        UC_ARM64_REG_X19,
        UC_ARM64_REG_X20,
        UC_ARM64_REG_X21,
        UC_ARM64_REG_X22,
        UC_ARM64_REG_X23,
        UC_ARM64_REG_X24,
        UC_ARM64_REG_X28,
        UC_ARM64_REG_X29,
        UC_ARM64_REG_X30,
    )

    pe = pefile.PE(str(sys_path), fast_load=False)
    img = pe.get_memory_mapped_image()
    pe.close()
    img_sz = (len(img) + 0xFFFF) & ~0xFFFF

    STACK_BASE, STACK_SIZE = 0x150000000, 0x10000
    HEAP_BASE, HEAP_SIZE = 0x160000000, 0x100000
    VA_RET = 0x15000FFC0
    VA_CFG_RET = 0x15000FF80
    SP0 = STACK_BASE + 0x8000

    def make_emu():
        mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        mu.mem_map(IMAGE_BASE, img_sz)
        mu.mem_write(IMAGE_BASE, img)
        mu.mem_map(STACK_BASE, STACK_SIZE)
        mu.mem_map(HEAP_BASE, HEAP_SIZE)
        mu.reg_write(UC_ARM64_REG_CPACR_EL1, 3 << 20)
        # Stub __guard_check_icall_fptr (0x14006C570) -> ret
        mu.mem_write(VA_CFG_RET, struct.pack("<I", 0xD65F03C0))
        mu.mem_write(IMAGE_BASE + 0x6C570, struct.pack("<Q", VA_CFG_RET))
        mu.reg_write(UC_ARM64_REG_SP, SP0)
        mu.reg_write(UC_ARM64_REG_X30, VA_RET)
        return mu

    passed = 0

    # TEST 1: txdone match (domain=3, x0==glink_handle, x2==pkt_priv) -> calls FUN_1400508a0(pool, pkt_priv)
    mu = make_emu()
    domains_base = HEAP_BASE + 0x10000
    fake_handle = 0x160022220
    fake_pool = 0x160033330
    fake_pkt = 0x160044440
    mu.mem_write(IMAGE_BASE + 0x10B768, struct.pack("<Q", domains_base))
    mu.mem_write(domains_base + 3 * 0x26240 + 0x100, struct.pack("<Q", fake_handle))
    mu.mem_write(IMAGE_BASE + 0x10BC28, struct.pack("<Q", fake_pool))
    seen_put = []
    def hook_put(uc, addr, sz, _ud):
        seen_put.append((uc.reg_read(UC_ARM64_REG_X0), uc.reg_read(UC_ARM64_REG_X1)))
        uc.reg_write(UC_ARM64_REG_PC, VA_RET)
    mu.hook_add(UC_HOOK_CODE, hook_put, begin=IMAGE_BASE + 0x508A0, end=IMAGE_BASE + 0x508A4)
    mu.reg_write(UC_ARM64_REG_X0, fake_handle)
    mu.reg_write(UC_ARM64_REG_X1, 3)
    mu.reg_write(UC_ARM64_REG_X2, fake_pkt)
    mu.emu_start(IMAGE_BASE + 0x0A8D0, VA_RET, count=100)
    assert seen_put == [(fake_pool, fake_pkt)], f"TEST 1 txdone match failed: {seen_put}"
    passed += 1

    # TEST 2: txdone with DxgkDdiResetDevice-like args (x0=adapter ptr, x1 garbage, x2 garbage) -> plain ret, 0 mem writes
    for x0_in, x1_in, x2_in in [
        (0x160099990, 0xFFFFF80012345678, 0x1234),  # x1 > 3
        (0x160099990, 3, 0x1234),                    # x1 == 3 but x0 != glink_handle
        (0, 3, fake_pkt),                            # x0 == 0
        (fake_handle, 3, 0),                         # x2 == 0
    ]:
        mu = make_emu()
        mu.mem_write(IMAGE_BASE + 0x10B768, struct.pack("<Q", domains_base))
        mu.mem_write(domains_base + 3 * 0x26240 + 0x100, struct.pack("<Q", fake_handle))
        mu.mem_write(IMAGE_BASE + 0x10BC28, struct.pack("<Q", fake_pool))
        writes = []
        calls = []
        mu.hook_add(UC_HOOK_MEM_WRITE, lambda uc, ac, a, s, v, u: writes.append(a))
        mu.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: calls.append(a), begin=IMAGE_BASE + 0x508A0, end=IMAGE_BASE + 0x508A4)
        mu.reg_write(UC_ARM64_REG_X0, x0_in)
        mu.reg_write(UC_ARM64_REG_X1, x1_in)
        mu.reg_write(UC_ARM64_REG_X2, x2_in)
        mu.emu_start(IMAGE_BASE + 0x0A8D0, VA_RET, count=100)
        assert mu.reg_read(UC_ARM64_REG_PC) == VA_RET
        assert not writes and not calls, f"TEST 2 ResetDevice guard failed for ({x0_in:#x},{x1_in:#x},{x2_in:#x}): writes={writes}, calls={calls}"
        passed += 1

    # TEST 3: cave4a (0x6B0C4) -> 64 calls to glink_queue_rx_intent(handle, 0, 0x200) + returns x8=domains_base
    mu = make_emu()
    va_qintent = HEAP_BASE + 0x05000
    mu.mem_write(va_qintent, struct.pack("<I", 0xD65F03C0))
    mu.mem_write(IMAGE_BASE + 0x10B670 + 0xF8, struct.pack("<Q", domains_base))
    mu.mem_write(IMAGE_BASE + 0x10B670 + 0x80, struct.pack("<Q", va_qintent))
    mu.mem_write(domains_base + 3 * 0x26240 + 0x100, struct.pack("<Q", fake_handle))
    q_calls = []
    def hook_q(uc, addr, sz, _ud):
        q_calls.append((uc.reg_read(UC_ARM64_REG_X0), uc.reg_read(UC_ARM64_REG_X1), uc.reg_read(UC_ARM64_REG_X2)))
    mu.hook_add(UC_HOOK_CODE, hook_q, begin=va_qintent, end=va_qintent + 4)
    mu.reg_write(UC_ARM64_REG_X23, IMAGE_BASE + 0x10B670)
    mu.reg_write(UC_ARM64_REG_W28, 3)
    mu.reg_write(UC_ARM64_REG_W22, 0x26240)
    mu.emu_start(IMAGE_BASE + 0x1B840, IMAGE_BASE + 0x1B844, count=2000)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x1B844
    assert len(q_calls) == 64 and all(c == (fake_handle, 0, 0x200) for c in q_calls), f"TEST 3 cave4a failed: len={len(q_calls)}"
    assert mu.reg_read(UC_ARM64_REG_X8) == domains_base, "TEST 3 cave4a did not restore x8=[x23,#0xf8]!"
    passed += 1

    # TEST 4: cave4b + cave4c -> saves handle & iovec, then epilogue calls glink_rx_done(handle, iovec, 1) & restores sp+=0x60
    mu = make_emu()
    va_rxdone = HEAP_BASE + 0x06000
    fake_iovec = 0x160055550
    mu.mem_write(va_rxdone, struct.pack("<I", 0xD65F03C0))
    mu.mem_write(IMAGE_BASE + 0x10B670 + 0x88, struct.pack("<Q", va_rxdone))
    rd_calls = []
    mu.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: rd_calls.append((uc.reg_read(UC_ARM64_REG_X0), uc.reg_read(UC_ARM64_REG_X1), uc.reg_read(UC_ARM64_REG_W2))), begin=va_rxdone, end=va_rxdone + 4)
    fp0 = SP0 + 0x60
    mu.reg_write(UC_ARM64_REG_X29, fp0)
    mu.reg_write(UC_ARM64_REG_SP, SP0)
    mu.reg_write(UC_ARM64_REG_X0, fake_handle)
    mu.reg_write(UC_ARM64_REG_X3, fake_iovec)
    mu.emu_start(IMAGE_BASE + 0x1ABF4, IMAGE_BASE + 0x1ABF8, count=30)
    assert mu.reg_read(UC_ARM64_REG_X19) == fake_iovec
    # Clobber x0, x1, x2, x19 to simulate error path before jumping to epilogue 0x1AE60!
    mu.reg_write(UC_ARM64_REG_X0, 0xDEAD)
    mu.reg_write(UC_ARM64_REG_X19, 0xBEEF)
    mu.emu_start(IMAGE_BASE + 0x1AE60, IMAGE_BASE + 0x1AE64, count=60)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x1AE64
    assert mu.reg_read(UC_ARM64_REG_SP) == SP0 + 0x60
    assert rd_calls == [(fake_handle, fake_iovec, 1)], f"TEST 4 cave4c failed: {rd_calls}"
    passed += 1

    # TEST 5: WaitForCompletion patch (0x0B71C): w0=0 -> retries at 0x0B6D8; w0=0x102 -> reaches 0x0B92C -> sets w20=0xC00000BB!
    mu = make_emu()
    mu.reg_write(UC_ARM64_REG_W0, 0)
    mu.emu_start(IMAGE_BASE + 0x0B71C, IMAGE_BASE + 0x0B6D8, count=10)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x0B6D8
    passed += 1

    mu = make_emu()
    # Set x19 = &PTR_LOOP (WPP disabled so 0x0B93C skips WPP call straight to 0x0B964!)
    p_wpp = HEAP_BASE + 0x07000
    mu.mem_write(p_wpp, struct.pack("<Q", p_wpp))
    mu.reg_write(UC_ARM64_REG_X19, p_wpp)
    mu.reg_write(UC_ARM64_REG_W0, 0x102)
    mu.emu_start(IMAGE_BASE + 0x0B71C, IMAGE_BASE + 0x0B96C, count=30)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x0B96C
    assert mu.reg_read(UC_ARM64_REG_W20) == 0xC00000BB, f"TEST 5b expected 0xC00000BB, got {mu.reg_read(UC_ARM64_REG_W20):#x}"
    passed += 1

    # TEST 6: IORT fallback (0x11A290): writes 0x20 to [x24], sets w20=0, reaches 0x11A344
    mu = make_emu()
    p_out = HEAP_BASE + 0x08000
    mu.reg_write(UC_ARM64_REG_X24, p_out)
    mu.reg_write(UC_ARM64_REG_W20, 0xC0000001)
    mu.emu_start(IMAGE_BASE + 0x11A290, IMAGE_BASE + 0x11A344, count=10)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x11A344
    assert mu.mem_read(p_out, 1)[0] == 0x20 and mu.reg_read(UC_ARM64_REG_W20) == 0
    passed += 1

    # TEST 7: Frag1 clamp (0x1ACB0..0x1ACE0) & Frag2 clamp (0x1AD40..0x1AD48)
    mu = make_emu()
    mu.mem_write(SP0 + 0x10, struct.pack("<Q", 0x200))  # elem->size = 512 B
    mu.reg_write(UC_ARM64_REG_X23, 0x18)                # pkt_size = 24 B
    mu.emu_start(IMAGE_BASE + 0x1ACB0, IMAGE_BASE + 0x1ACE0, count=10)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x1ACE0
    assert struct.unpack("<Q", mu.mem_read(SP0 + 0x10, 8))[0] == 0x18
    passed += 1

    mu = make_emu()
    mu.mem_write(SP0 + 0x10, struct.pack("<Q", 0x200))
    mu.reg_write(UC_ARM64_REG_X23, 0x28)  # pkt_size = 40 B
    mu.reg_write(UC_ARM64_REG_X22, 0x10)  # already copied = 16 B
    mu.reg_write(UC_ARM64_REG_X8, 0x210)  # x22 + frag = 0x210 > 0x28
    mu.emu_start(IMAGE_BASE + 0x1AD40, IMAGE_BASE + 0x1AD48, count=10)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x1AD48
    assert mu.reg_read(UC_ARM64_REG_X2) == 0x18 and struct.unpack("<Q", mu.mem_read(SP0 + 0x10, 8))[0] == 0x18
    passed += 1

    # TEST 8: PAGE Cave P1 (0x12FBB8) & Cave P2 (0x12FBD0)
    mu = make_emu()
    p_adp = HEAP_BASE + 0x09000
    fake_dev = 0x160066660
    mu.mem_write(p_adp + 0xA08, struct.pack("<Q", fake_dev))
    destroyed = []
    def hook_dest(uc, a, s, u):
        destroyed.append(uc.reg_read(UC_ARM64_REG_X0))
        uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_X30))
    mu.hook_add(UC_HOOK_CODE, hook_dest, begin=IMAGE_BASE + 0x27910, end=IMAGE_BASE + 0x27914)
    mu.reg_write(UC_ARM64_REG_X28, p_adp)
    mu.reg_write(UC_ARM64_REG_W21, 0xC0000225)
    mu.emu_start(IMAGE_BASE + 0x12FBB8, IMAGE_BASE + 0x115C9C, count=20)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x115C9C
    assert destroyed == [fake_dev] and struct.unpack("<Q", mu.mem_read(p_adp + 0xA08, 8))[0] == 0 and mu.reg_read(UC_ARM64_REG_W21) == 0
    passed += 1

    mu = make_emu()
    fake_drvobj = 0x160077770
    mu.mem_write(IMAGE_BASE + 0x10B5D0, struct.pack("<Q", fake_drvobj))
    mu.emu_start(IMAGE_BASE + 0x12FBD0, IMAGE_BASE + 0x112530, count=10)
    assert mu.reg_read(UC_ARM64_REG_PC) == IMAGE_BASE + 0x112530
    assert mu.reg_read(UC_ARM64_REG_X0) == fake_drvobj
    passed += 1

    print(f"  [UNICORN] ALL {passed}/{passed} NPU 30.0.230.10001 ARM64 tests PASSED!")
    return passed


def main() -> int:
    # 0. Verify pristine inputs
    assert sha256_file(PRISTINE_SYS) == PRISTINE_SYS_SHA, "Pristine qcnspmcdm8480_230.sys SHA mismatch!"
    for p in (SRC_LIBCDSPRPC, SRC_LIBNSPMCDM, STAGE4_NPU):
        assert p.exists(), f"Missing required input: {p}"
    ca_crt = CERT_DIR / "np05j_testsign.crt"
    leaf_crt = CERT_DIR / "np05j_leaf.crt"
    leaf_key = CERT_DIR / "np05j_leaf.key"
    chain_pem = CERT_DIR / "np05j_leaf_chain.pem"
    for c in (ca_crt, leaf_crt, leaf_key, chain_pem):
        assert c.exists(), f"Missing cert: {c}"

    WORK_DIR.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="npu230_") as td:
        tdp = Path(td)
        sys_clean = tdp / "qcnspmcdm8480.unsigned.sys"
        run_checked(["osslsigncode", "remove-signature", "-in", str(PRISTINE_SYS), "-out", str(sys_clean)])

        raw0 = sys_clean.read_bytes()
        pe = pefile.PE(data=raw0, fast_load=False)
        assert pe.OPTIONAL_HEADER.ImageBase == IMAGE_BASE
        buf = bytearray(raw0)

        def off(rva: int) -> int:
            o = pe.get_offset_from_rva(rva)
            assert o is not None, f"Invalid RVA {rva:#x}"
            return o

        ranges: list[tuple[int, int]] = []
        def patch_u32s(rva: int, exp: list[int], new: list[int], label: str) -> None:
            o = off(rva)
            cur = list(struct.unpack_from(f"<{len(exp)}I", buf, o))
            assert cur == exp, f"[{label}] @ {rva:#x} before mismatch: got {[hex(x) for x in cur]} != {[hex(x) for x in exp]}"
            struct.pack_into(f"<{len(new)}I", buf, o, *new)
            ranges.append((rva, rva + 4 * len(new)))

        print("[1/6] Applying all 9 verified SM8750P patch groups to qcnspmcdm8480.sys (30.0.230.10000 -> .10001)...")

        # Site 1: SID_POS lsl #56 -> lsl #32
        patch_u32s(0x045B2C, [0xAA08E009], [0xAA088009], "Site1_SID_POS")

        # Site 2: GetNumVirtualAddressBitsFromIORT fallback (*x24=0x20, w20=0, b 0x11A344)
        patch_u32s(
            0x11A290,
            [0x7100029F, 0x1A9FB294, 0xD503229F, 0x90FFFAC8],
            [0x52800408, 0x39000308, 0x52800014, enc_b(0x11A29C, 0x11A344)],
            "Site2_IORT",
        )

        # Site 3: GLINK transport/channel strings + open timeout 100ms -> 500ms
        o_xprt = off(0x682D8)
        assert buf[o_xprt : o_xprt + 27] == b"SMEM_INTENTLESS_LOWLATENCY\x00"
        buf[o_xprt : o_xprt + 27] = b"SMEM\x00" + b"\x00" * 22
        ranges.append((0x682D8, 0x682D8 + 27))

        o_chan = off(0x68340)
        assert buf[o_chan : o_chan + 28] == b"fastrpcintentless-apps-cdsp\x00"
        buf[o_chan : o_chan + 28] = b"fastrpcglink-apps-dsp\x00" + b"\x00" * 6
        ranges.append((0x68340, 0x68340 + 28))

        o_tmo = off(0x1BAD0)
        assert struct.unpack_from("<q", buf, o_tmo)[0] == -1000000
        struct.pack_into("<q", buf, o_tmo, -5000000)
        ranges.append((0x1BAD0, 0x1BAD8))

        # .text slack caves @ 0x6B0C4..0x6B1C0 (252 B inside 316 B zero slack!)
        CAVE4A = 0x6B0C4  # 92 B (23 insns)
        CAVE4B = 0x6B120  # 16 B (4 insns)
        CAVE4C = 0x6B130  # 68 B (17 insns)
        CAVE_TX = 0x6B174 # 76 B (19 insns)
        TEXT_CAVE_END = 0x6B1C0

        o_tslack = off(CAVE4A)
        assert all(b == 0 for b in buf[o_tslack : o_tslack + (TEXT_CAVE_END - CAVE4A)]), "Non-zero .text slack!"

        # Site 4: RX intents hook @ 0x1B840 -> cave4a
        patch_u32s(0x01B840, [0xF9407EE8], [enc_bl(0x01B840, CAVE4A)], "Site4_RxIntents")

        # Site 5: notify_rxv entry (0x1ABF4), epilogue (0x1AE60), frag1 (0x1ACB8), frag2 (0x1ADB0)
        patch_u32s(0x01ABF4, [0xAA0303F3], [enc_bl(0x01ABF4, CAVE4B)], "Site5a_RxvEntry")
        patch_u32s(0x01AE60, [0x910183FF], [enc_bl(0x01AE60, CAVE4C)], "Site5b_RxvEpi")
        patch_u32s(
            0x01ACB8,
            [0x54000149, 0x18000E74, 0x900002C8],
            [0x9A8882E8, 0xF9000BE8, enc_b(0x01ACC0, 0x01ACE0)],
            "Site5c_Frag1",
        )
        patch_u32s(
            0x01ADB0,
            [0xF94057F8, 0x180006B4, 0x900002C8],
            [0xCB1602E2, 0xF9000BE2, enc_b(0x01ADB8, 0x01AD48)],
            "Site5d_Frag2",
        )

        # Site 6: Async TX UAF (FastRPCSendMessage 0x9DFC + notify_tx_done/ResetDevice-safe 0xA8D0 -> cave_tx)
        patch_u32s(0x009DFC, [0x36F801B3], [enc_tbz(0x009DFC, 0x009E48, 19, 31, False)], "Site6a_SkipPut")
        patch_u32s(0x00A8D0, [0xD65F03C0], [enc_b(0x00A8D0, CAVE_TX)], "Site6b_TxDone")

        # Site 7: WaitForCompletion anti-hang (0x0BAF0=-30000000, 0x0B71C..0x0B724)
        o_wt = off(0x0BAF0)
        assert struct.unpack_from("<q", buf, o_wt)[0] == -5000000
        assert struct.unpack_from("<I", buf, off(0x0BB00))[0] == 0xC00000BB
        struct.pack_into("<q", buf, o_wt, -30000000)
        ranges.append((0x0BAF0, 0x0BAF8))
        patch_u32s(
            0x00B71C,
            [0xB94256A8, 0x71001D1F, 0x54FFFDA1],
            [enc_cbz(0x00B71C, 0x00B6D8, 0, False), 0x2A0003F4, enc_b(0x00B724, 0x00B92C)],
            "Site7_WaitLoop",
        )

        # Assemble .text caves
        cave4a = [
            0xA9BE7BFD,                        # +00: stp x29, x30, [sp, #-0x20]!
            0xA90157F4,                        # +04: stp x20, x21, [sp, #0x10]
            0xF9407EE8,                        # +08: ldr x8, [x23, #0xf8]
            0x9B362388,                        # +0C: smaddl x8, w28, w22, x8
            0xF9408113,                        # +10: ldr x19, [x8, #0x100] (glink_handle)
            enc_cbz(CAVE4A + 0x14, CAVE4A + 0x4C, 19),  # +14: cbz x19, done
            0xF94042F4,                        # +18: ldr x20, [x23, #0x80] (glink_queue_rx_intent)
            enc_cbz(CAVE4A + 0x1C, CAVE4A + 0x4C, 20),  # +1C: cbz x20, done
            0x52800815,                        # +20: mov w21, #0x40 (64 intents)
            0xAA1303E0,                        # +24: mov x0, x19
            0xD2800001,                        # +28: mov x1, #0
            0xD2804002,                        # +2C: mov x2, #0x200 (512 B)
            0xAA1403EF,                        # +30: mov x15, x20
            enc_adrp(CAVE4A + 0x34, 0x6C000, 16),       # +34: adrp x16, #0x14006c000
            0xF942BA10,                        # +38: ldr x16, [x16, #0x570] (__guard_check_icall_fptr)
            0xD63F0200,                        # +3C: blr x16
            0xD63F01E0,                        # +40: blr x15
            0x710006B5,                        # +44: subs w21, w21, #1
            enc_bcond(CAVE4A + 0x48, CAVE4A + 0x24, 1), # +48: b.ne loop
            0xA94157F4,                        # +4C: ldp x20, x21, [sp, #0x10]
            0xA8C27BFD,                        # +50: ldp x29, x30, [sp], #0x20
            0xF9407EE8,                        # +54: ldr x8, [x23, #0xf8] (orig @ 0x1B840)
            0xD65F03C0,                        # +58: ret
        ]
        assert len(cave4a) * 4 == (CAVE4B - CAVE4A)

        cave4b = [
            0xF9000FE0,                        # +00: str x0, [sp, #0x18] (glink_handle)
            0xF9001FA3,                        # +04: str x3, [x29, #0x38] (iovec)
            0xAA0303F3,                        # +08: mov x19, x3 (orig @ 0x1ABF4)
            0xD65F03C0,                        # +0C: ret
        ]
        assert len(cave4b) * 4 == (CAVE4C - CAVE4B)

        cave4c = [
            0xA9BF7BFD,                        # +00: stp x29, x30, [sp, #-0x10]!
            0xF94017E0,                        # +04: ldr x0, [sp, #0x28] (caller [sp+#0x18])
            enc_cbz(CAVE4C + 0x08, CAVE4C + 0x38, 0),   # +08: cbz x0, done
            0xF9401FA1,                        # +0C: ldr x1, [x29, #0x38] (iovec)
            enc_cbz(CAVE4C + 0x10, CAVE4C + 0x38, 1),   # +10: cbz x1, done
            enc_adrp(CAVE4C + 0x14, 0x10B000, 8),       # +14: adrp x8, #0x14010b000
            enc_add_imm64(8, 8, 0x670),        # +18: add x8, x8, #0x670 (g_FastRpc)
            0xF940450F,                        # +1C: ldr x15, [x8, #0x88] (glink_rx_done)
            enc_cbz(CAVE4C + 0x20, CAVE4C + 0x38, 15),  # +20: cbz x15, done
            0x52800022,                        # +24: mov w2, #1 (reuse=TRUE)
            enc_adrp(CAVE4C + 0x28, 0x6C000, 16),       # +28: adrp x16, #0x14006c000
            0xF942BA10,                        # +2C: ldr x16, [x16, #0x570]
            0xD63F0200,                        # +30: blr x16
            0xD63F01E0,                        # +34: blr x15
            0xA8C17BFD,                        # +38: ldp x29, x30, [sp], #0x10
            0x910183FF,                        # +3C: add sp, sp, #0x60 (orig @ 0x1AE60)
            0xD65F03C0,                        # +40: ret
        ]
        assert len(cave4c) * 4 == (CAVE_TX - CAVE4C)

        TX_RET = CAVE_TX + 0x48
        cave_tx = [
            0xF1000C3F,                        # +00: cmp  x1, #3
            enc_bcond(CAVE_TX + 0x04, TX_RET, 8),       # +04: b.hi ret
            enc_cbz(CAVE_TX + 0x08, TX_RET, 0),         # +08: cbz  x0, ret
            enc_cbz(CAVE_TX + 0x0C, TX_RET, 2),         # +0C: cbz  x2, ret
            enc_adrp(CAVE_TX + 0x10, 0x10B000, 8),      # +10: adrp x8, #0x14010b000
            0xF943B508,                        # +14: ldr  x8, [x8, #0x768] (domains base)
            enc_cbz(CAVE_TX + 0x18, TX_RET, 8),         # +18: cbz  x8, ret
            0xD28C4809,                        # +1C: mov  x9, #0x6240
            0xF2A00049,                        # +20: movk x9, #2, lsl #16 (0x26240)
            0x9B092028,                        # +24: madd x8, x1, x9, x8
            0xF9408108,                        # +28: ldr  x8, [x8, #0x100] (glink_handle)
            0xEB00011F,                        # +2C: cmp  x8, x0
            enc_bcond(CAVE_TX + 0x30, TX_RET, 1),       # +30: b.ne ret
            0xAA0203E1,                        # +34: mov  x1, x2 (pkt_priv)
            enc_adrp(CAVE_TX + 0x38, 0x10B000, 0),      # +38: adrp x0, #0x14010b000
            0xF9461400,                        # +3C: ldr  x0, [x0, #0xc28] (g_TxBufPool)
            enc_cbz(CAVE_TX + 0x40, TX_RET, 0),         # +40: cbz  x0, ret
            enc_b(CAVE_TX + 0x44, 0x0508A0),            # +44: b    FUN_1400508a0 (DMF_BufferPool_Put)
            0xD65F03C0,                        # +48: ret
        ]
        assert len(cave_tx) * 4 == (TEXT_CAVE_END - CAVE_TX)

        all_text_caves = cave4a + cave4b + cave4c + cave_tx
        struct.pack_into(f"<{len(all_text_caves)}I", buf, o_tslack, *all_text_caves)
        ranges.append((CAVE4A, TEXT_CAVE_END))

        # PAGE slack caves @ 0x12FBB8..0x12FBDC (36 B inside 72 B zero slack!)
        CAVE_P1 = 0x12FBB8  # 24 B (6 insns)
        CAVE_P2 = 0x12FBD0  # 12 B (3 insns)
        PAGE_CAVE_END = 0x12FBDC
        o_pslack = off(CAVE_P1)
        assert all(b == 0 for b in buf[o_pslack : o_pslack + (PAGE_CAVE_END - CAVE_P1)]), "Non-zero PAGE slack!"

        # Site 8: DxKmDdiCreateDevice + KmGetDspAttributes (FUN_140115670)
        patch_u32s(0x115750, [0xB947B908, 0x7100191F], [0xB947CD08, 0x71000D1F], "Site8a_GlinkConnected")
        patch_u32s(0x1158C4, [0x1A9500F5, 0x54001680], [0xD503201F, 0xD503201F], "Site8b_RpeFailNop")
        patch_u32s(0x115B90, [0x2A1503E7, 0x36F80435], [0xB9438388, enc_cbz(0x115B94, 0x115C18, 8, False, True)], "Site8c_UnsignedPd")
        patch_u32s(0x115BAC, [enc_bcond(0x115BAC, 0x115C24, 0)], [enc_bcond(0x115BAC, CAVE_P1, 0)], "Site8d_WppOffP1")
        patch_u32s(0x115BD8, [enc_b(0x115BD8, 0x115C24)], [enc_b(0x115BD8, CAVE_P1)], "Site8d_WppOnP1")
        patch_u32s(0x115C18, [0x36F80435, 0x14000002], [0x52800015, enc_b(0x115C1C, 0x115C9C)], "Site8e_BootResil")

        cave_p1 = [
            0xF9450780,                        # +00: ldr x0, [x28, #0xa08]
            enc_cbz(CAVE_P1 + 0x04, CAVE_P1 + 0x10, 0), # +04: cbz x0, +12
            enc_bl(CAVE_P1 + 0x08, 0x027910),           # +08: bl KmDestroyDevice
            0xF905079F,                        # +0C: str xzr, [x28, #0xa08]
            0x52800015,                        # +10: mov w21, #0
            enc_b(CAVE_P1 + 0x14, 0x115C9C),            # +14: b DxKmDdiCreateDevice_ret
        ]
        assert len(cave_p1) * 4 == (CAVE_P2 - CAVE_P1)

        # Site 9: DxgkDdiUnload (VBS=0, Running=0 observed) -> DriverEntry 0x1301E4/1301E8 -> cave_p2
        # Assert 0x1301F0/1301F4 (ControlEtwLogging) stays untouched!
        assert list(struct.unpack_from("<2I", buf, off(0x1301F0))) == [0xB0FFFF48, 0x91108109]
        patch_u32s(
            0x1301E4,
            [0xB0FFFF48, 0x91108108],
            [enc_adrp(0x1301E4, 0x12F000, 8), enc_add_imm64(8, 8, 0xBD0)],
            "Site9_DriverEntryUnload",
        )
        cave_p2 = [
            enc_adrp(CAVE_P2 + 0x00, 0x10B000, 0),      # +00: adrp x0, #0x14010b000
            0xF942E800,                        # +04: ldr  x0, [x0, #0x5d0] (DriverObject)
            enc_b(CAVE_P2 + 0x08, 0x112530),            # +08: b    WppCleanupKm
        ]
        assert len(cave_p2) * 4 == (PAGE_CAVE_END - CAVE_P2)

        all_page_caves = cave_p1 + cave_p2
        struct.pack_into(f"<{len(all_page_caves)}I", buf, o_pslack, *all_page_caves)
        ranges.append((CAVE_P1, PAGE_CAVE_END))

        # Bump .text (0x6A0C4 -> 0x6A1C0 <= RawSz 0x6A200) and PAGE (0x1DBB8 -> 0x1DBE0 <= RawSz 0x1DC00) Misc_VirtualSize
        pe_off = struct.unpack_from("<I", buf, 0x3C)[0]
        opt_sz = struct.unpack_from("<H", buf, pe_off + 20)[0]
        num_sec = struct.unpack_from("<H", buf, pe_off + 6)[0]
        sec_base = pe_off + 24 + opt_sz
        for si in range(num_sec):
            so = sec_base + 40 * si
            sname = buf[so : so + 8].rstrip(b"\x00")
            va = struct.unpack_from("<I", buf, so + 12)[0]
            vsz = struct.unpack_from("<I", buf, so + 8)[0]
            rsz = struct.unpack_from("<I", buf, so + 16)[0]
            if sname == b".text":
                new_vsz = TEXT_CAVE_END - va  # 0x6A1C0
                assert vsz < new_vsz <= rsz and va + new_vsz < 0x6C000
                struct.pack_into("<I", buf, so + 8, new_vsz)
            elif sname == b"PAGE":
                new_vsz = PAGE_CAVE_END - va  # 0x1DBDC
                assert vsz < new_vsz <= rsz and va + new_vsz < 0x130000
                struct.pack_into("<I", buf, so + 8, new_vsz)

        # Bump version 30.0.230.10000 -> 30.0.230.10001 (VS_FIXEDFILEINFO + UTF-16LE strings)
        vfi_off = buf.find(b"\xbd\x04\xef\xfe")
        assert vfi_off > 0, "Missing VS_FIXEDFILEINFO!"
        fms, fls = struct.unpack_from("<II", buf, vfi_off + 8)
        assert fms == NEW_VER_MS and fls == 0x00E62710, f"Unexpected VFI: {fms:#x}.{fls:#x}"
        struct.pack_into("<I", buf, vfi_off + 12, NEW_VER_LS)
        struct.pack_into("<I", buf, vfi_off + 20, NEW_VER_LS)

        old_u16 = "30.0.230.10000".encode("utf-16-le")
        new_u16 = NEW_VER_STR.encode("utf-16-le")
        pos, hits = 0, 0
        while True:
            idx = buf.find(old_u16, pos)
            if idx < 0:
                break
            buf[idx : idx + len(new_u16)] = new_u16
            pos = idx + len(new_u16)
            hits += 1
        assert hits == 2, f"Expected 2 UTF-16LE version strings, got {hits}"

        print("[2/6] Running fail-closed preflight audit & Capstone verification...")
        run_preflight_audit(pe, raw0, ranges, allowed_gfids={0x00A8D0})
        pe.close()

        # Recompute PE CheckSum & write patched unsigned sys
        pe_out = pefile.PE(data=bytes(buf), fast_load=False)
        pe_out.OPTIONAL_HEADER.CheckSum = pe_out.generate_checksum()
        sys_patched = tdp / "qcnspmcdm8480.patched.sys"
        pe_out.write(str(sys_patched))
        csum_pre = pe_out.OPTIONAL_HEADER.CheckSum
        pe_out.close()

        # Capstone-assert every cave & key hook
        md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
        pe_v = pefile.PE(str(sys_patched), fast_load=False)
        raw_p = sys_patched.read_bytes()
        def dis_chk(rva: int, nbytes: int) -> list[tuple[str, str]]:
            o = pe_v.get_offset_from_rva(rva)
            insns = list(md.disasm(raw_p[o : o + nbytes], IMAGE_BASE + rva))
            assert len(insns) * 4 == nbytes, f"Disasm failed at {rva:#x} ({len(insns)*4}/{nbytes})"
            return [(i.mnemonic, i.op_str) for i in insns]

        assert dis_chk(0x045B2C, 4) == [("orr", "x9, x0, x8, lsl #32")]
        assert dis_chk(0x009DFC, 4) == [("tbz", "w19, #0x1f, #0x140009e48")]
        assert dis_chk(0x00A8D0, 4) == [("b", f"#0x{IMAGE_BASE + CAVE_TX:x}")]
        assert dis_chk(0x01B840, 4) == [("bl", f"#0x{IMAGE_BASE + CAVE4A:x}")]
        assert dis_chk(0x01ABF4, 4) == [("bl", f"#0x{IMAGE_BASE + CAVE4B:x}")]
        assert dis_chk(0x01AE60, 4) == [("bl", f"#0x{IMAGE_BASE + CAVE4C:x}")]
        assert dis_chk(0x1301E4, 8) == [("adrp", "x8, #0x14012f000"), ("add", "x8, x8, #0xbd0")]
        assert dis_chk(0x1301F0, 8) == [("adrp", "x8, #0x140119000"), ("add", "x9, x8, #0x420")]
        dis_chk(CAVE4A, TEXT_CAVE_END - CAVE4A)
        dis_chk(CAVE_P1, PAGE_CAVE_END - CAVE_P1)
        pe_v.close()
        print(f"  [CAPSTONE] All patched hooks & caves decoded cleanly (pre-sign CheckSum=0x{csum_pre:08X})")

        print("[3/6] Running Unicorn ARM64 Verification Suite...")
        uni_passed = run_unicorn_tests(sys_patched)

        print("[4/6] Leaf-signing qcnspmcdm8480.sys (-st 1704067200)...")
        sys_signed = tdp / "qcnspmcdm8480.signed.sys"
        run_checked([
            "osslsigncode", "sign",
            "-certs", str(chain_pem), "-key", str(leaf_key),
            "-h", "sha256", "-st", "1704067200",
            "-n", f"NP05J SM8750P qcnspmcdm8480.sys v{NEW_VER_STR}",
            "-in", str(sys_patched), "-out", str(sys_signed),
        ])
        run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-in", str(sys_signed)])

        print(f"[5/6] Packaging {OUT_DIR} (Stage4 base + 230 sys/libcdsprpc/libnspmcdm + Stage4 INF DriverVer bump)...")
        if OUT_DIR.exists():
            shutil.rmtree(OUT_DIR)
        shutil.copytree(STAGE4_NPU, OUT_DIR)
        shutil.copy2(sys_signed, OUT_DIR / "qcnspmcdm8480.sys")
        shutil.copy2(SRC_LIBCDSPRPC, OUT_DIR / "libcdsprpc.dll")
        shutil.copy2(SRC_LIBNSPMCDM, OUT_DIR / "libnspmcdm.dll")

        # Update DriverVer and add the 3 mandatory 30.0.230 registry keys in Stage4 INF
        inf_p = OUT_DIR / "qcnspmcdm8480.inf"
        raw_inf = inf_p.read_bytes()
        enc = "utf-16le" if (raw_inf.startswith(b"\xff\xfe") or b"\x00" in raw_inf[:64]) else "utf-8"
        bom = b"\xff\xfe" if raw_inf.startswith(b"\xff\xfe") else b""
        txt = raw_inf[len(bom):].decode(enc)
        txt, n = re.subn(r"(?im)^DriverVer\s*=.*$", f"DriverVer = {NEW_DRIVER_VER}", txt, count=1)
        assert n == 1, "DriverVer replacement failed!"
        eol = "\r\n" if "\r\n" in txt else "\n"
        anchor_dbg = 'HKR,NSPM\\DBG,"FastRPCKmdFailData",%REG_BINARY%,0x00'
        assert anchor_dbg in txt, "Missing FastRPCKmdFailData anchor in INF!"
        if '"EnablePagingHistory"' not in txt:
            txt = txt.replace(
                anchor_dbg,
                anchor_dbg
                + eol + 'HKR,NSPM\\DBG,"EnablePagingHistory",%REG_BINARY%,0x00'
                + eol + 'HKR,NSPM\\DBG,"PagingHistorySize",%REG_DWORD%,0x1000000',
                1,
            )
        anchor_cntrl = 'HKR,NSPM\\CNTRL,"IsNSPResumeSupported",%REG_DWORD%,0x00000000'
        assert anchor_cntrl in txt, "Missing IsNSPResumeSupported anchor in INF!"
        if '"IsSuspendInvokeSupported"' not in txt:
            txt = txt.replace(
                anchor_cntrl,
                anchor_cntrl
                + eol + 'HKR,NSPM\\CNTRL,"IsSuspendInvokeSupported",%REG_DWORD%,0x00000000',
                1,
            )
        assert '"EnablePagingHistory"' in txt and '"PagingHistorySize"' in txt and '"IsSuspendInvokeSupported"' in txt
        inf_p.write_bytes(bom + txt.encode(enc))

        # Rebuild CatalogVersion 2.0 with basename-only entries (required by libcdsprpc!sign_verify_thread)
        cat_p = OUT_DIR / "qcnspmcdm8480.cat"
        entries = []
        for p in sorted(OUT_DIR.rglob("*")):
            if p.is_file() and p.suffix.lower() != ".cat":
                entries.append((p.name, str(p), False))
        build_signed_cat_v2(
            entries,
            ["acpi\\ven_qcom&dev_0ff0", "acpi\\qcom0ff0"],
            str(cat_p),
            str(leaf_crt),
            str(leaf_key),
            str(ca_crt),
        )

        print("[6/6] Verifying CatalogVersion 2.0, Authenticode, immutability, and writing SHA256SUMS.txt...")
        run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-in", str(cat_p)])
        run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-catalog", str(cat_p), "-in", str(OUT_DIR / "qcnspmcdm8480.sys")])
        run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-catalog", str(cat_p), "-in", str(OUT_DIR / "libcdsprpc.dll")])
        run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-catalog", str(cat_p), "-in", str(OUT_DIR / "libnspmcdm.dll")])
        cat_raw = cat_p.read_bytes()
        assert flat_sha256(str(inf_p)) in cat_raw and flat_sha1(str(inf_p)) in cat_raw, "INF hash missing from CAT!"
        assert sha256_file(PRISTINE_SYS) == PRISTINE_SYS_SHA, "POST-BUILD IMMUTABILITY VIOLATION!"

        all_files = sorted([p for p in OUT_DIR.rglob("*") if p.is_file()], key=lambda x: str(x.relative_to(OUT_DIR)).lower())
        sha_lines = [f"{sha256_file(p).upper()}  {p.relative_to(OUT_DIR).as_posix()}" for p in all_files]
        sha_path = WORK_DIR / "SHA256SUMS.txt"
        sha_path.write_text("\n".join(sha_lines) + "\n", encoding="utf-8")

        pe_final = pefile.PE(str(OUT_DIR / "qcnspmcdm8480.sys"), fast_load=False)
        csum_final = pe_final.OPTIONAL_HEADER.CheckSum
        vfi_f = pe_final.VS_FIXEDFILEINFO[0]
        assert vfi_f.FileVersionMS == NEW_VER_MS and vfi_f.FileVersionLS == NEW_VER_LS
        pe_final.close()

        print(f"\n=== [PASS] NPU qcnspmcdm8480 v{NEW_VER_STR} BUILT, VERIFIED & PACKAGED ===")
        print(f"  Output dir:    {OUT_DIR} ({len(all_files)} files)")
        print(f"  Unicorn suite: {uni_passed}/{uni_passed} PASS")
        print(f"  KMD CheckSum:  0x{csum_final:08X}")
        print(f"  qcnspmcdm8480.sys: {sha256_file(OUT_DIR / 'qcnspmcdm8480.sys').upper()}")
        print(f"  libcdsprpc.dll:    {sha256_file(OUT_DIR / 'libcdsprpc.dll').upper()}")
        print(f"  libnspmcdm.dll:    {sha256_file(OUT_DIR / 'libnspmcdm.dll').upper()}")
        print(f"  qcnspmcdm8480.inf: {sha256_file(inf_p).upper()}")
        print(f"  qcnspmcdm8480.cat: {sha256_file(cat_p).upper()}")
        print(f"  SHA256SUMS:        {sha_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
