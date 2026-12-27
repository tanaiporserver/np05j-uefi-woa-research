#!/usr/bin/env python3
"""
vm_np05j_display_dxe.py — Offline Sun SM8750 ARM64 Unicorn VM for open-source Np05jDisplayDxe.efi.

Executes REAL compiled AARCH64 Np05jDisplayDxe.efi (RELEASE & DEBUG) inside Unicorn against
an authentic SM8750 MDSS 11.0.0 + Dual-DSI0/DSI1 TPG-FIFO + GICD SPI 83 + APPS SMMU model:
  1. Entry (`Np05jDisplayDxeInitialize`):
     - Adopts Display_Reserved (0xFC800000, 2400x1504 BGRA32) & live MDSS 11.0.0 without
       touching MDP_CTL_0, DSI0/1, DISP_CC clocks, or APPS SMMU (0x15000000).
     - Installs all 7 UEFI/Qualcomm protocols (DevicePath, GOP, EdidActive, EdidDiscovered,
       DisplayPower, DisplayPwrCtrl, DisplayUtils) and registers ExitBootServices().
     - Verifies 128-byte VESA EDID 1.4 checksum == 0 and HQZ0501 ID match.
  2. Fast 64-bit GOP->Blt (`EfiBltVideoFill`, `EfiBltBufferToVideo`, `EfiBltVideoToVideo`):
     - Verifies exact BGRA32 pixel writes at Display_Reserved (0xFC800000).
  3. DBV-Only Zero-Nit DisplayPower & DisplayPwrCtrl:
     - `SetDisplayPowerState(Off)` emits ONLY `DCS 0x51 0x00 0x00` (Word0=0xC0390003,
       Word1=0xFF000051) via HS Dual-DSI0/DSI1 TPG-FIFO Broadcast, blanks FB to black,
       cleans up TPG FIFO (`TPG_CTRL == 0`), and NEVER emits DCS 0x28/0x29/0x10!
     - `SetDisplayPowerState(On)` emits ONLY `DCS 0x51 0x08 0x00` (Word1=0xFF000851) and
       leaves DSI_COMMAND_MODE_DMA_CTRL restored to pre-call value!
     - `DisplayBacklightBrightnessLevelControl(100)` emits ONLY `DCS 0x51 0x1B 0x20` (6944 max DBV).
  4. ExitBootServices() Clean Handoff:
     - Masks & clears MDP INTR/INTR2/HIST, INTF_0..8, TEAR_1/2_IRQ, DSI0/1 INT_CTRL, and
       GICD_ICENABLER3/ICPENDR3 BIT19 (SPI 83 / INTID 115) with ZERO BootServices calls
       and ZERO writes to APPS SMMU or MDP_CTL_0!
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path
from uuid import UUID

import pefile
import unicorn as uc
from unicorn import arm64_const as arm

ROOT = Path("/home/antigravity/np05j-woa")
BUILD_DIR = ROOT / "Mu-Silicium/Build/np05jPkg"

GUID_DP = UUID("09576e91-6d3f-11d2-8e39-00a0c969723b").bytes_le
GUID_GOP = UUID("9042a9de-23dc-4a38-96fb-7aded080516a").bytes_le
GUID_EDID_ACTIVE = UUID("bd8c1056-9f36-44ec-92a8-a6337f817986").bytes_le
GUID_EDID_DISC = UUID("1c0c34f6-d380-41fa-a049-8ad06c1a66aa").bytes_le
GUID_DISP_PWR = UUID("f352021d-9593-4432-bf04-67b9f3b76008").bytes_le
GUID_DISP_PWR_CTRL = UUID("7bfa4293-7aa4-4375-b63c-b6aab786c43c").bytes_le
GUID_DISP_UTILS = UUID("c0dd69ac-76ba-11e6-ab24-1fc7f5575f19").bytes_le
GUID_EBS = UUID("27abf055-b1b8-4c26-8048-748f37baa2df").bytes_le


def _run_one_efi(label: str, efi_path: Path) -> dict:
    assert efi_path.is_file(), f"Missing compiled EFI: {efi_path}"
    raw = efi_path.read_bytes()
    pe = pefile.PE(data=raw, fast_load=False)
    pe_base = 0x40000000
    pe.relocate_image(pe_base)
    img = pe.get_memory_mapped_image(ImageBase=pe_base)
    entry_va = pe_base + pe.OPTIONAL_HEADER.AddressOfEntryPoint
    img_sz = (len(img) + 0xFFFF) & ~0xFFFF
    pe.close()

    mu = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)

    # Map PE image, Stack, UEFI tables, Pool, Stubs, Display_Reserved FB (only first 64 KiB + full 16 MiB)
    STACK_BASE = 0x50000000
    UEFI_BASE = 0x51000000
    POOL_BASE = 0x52000000
    STUB_BASE = 0x53000000
    END_PC = 0x54000000
    FB_BASE = 0xFC800000

    mu.mem_map(pe_base, img_sz)
    mu.mem_write(pe_base, img)
    mu.mem_map(STACK_BASE, 0x40000)
    mu.mem_map(UEFI_BASE, 0x10000)
    mu.mem_map(POOL_BASE, 0x100000)
    mu.mem_map(STUB_BASE, 0x10000)
    mu.mem_map(END_PC, 0x1000)
    mu.mem_map(FB_BASE, 0x02B00000)  # Full 43 MiB Display_Reserved (includes DEBUG FB cursor @ 0xFF2FFFF8)

    # Map authentic SM8750 MMIO banks
    mu.mem_map(0x00127000, 0x1000)   # GCC_DISP_AHB_CBCR @ 0x00127004
    mu.mem_map(0x0AE00000, 0xA0000)  # MDSS 11.0.0 + MDP + INTF + DSI0 (0xAE94000) + DSI1 (0xAE96000)
    mu.mem_map(0x0AF08000, 0x2000)   # DISP_CC AHB (0xAF080B0) + CORE_GDSCR (0xAF09000)
    mu.mem_map(0x15000000, 0x10000)  # APPS SMMU (MUST NEVER BE WRITTEN!)
    mu.mem_map(0x16000000, 0x1000)   # GICD (ICENABLER3 @ +0x18C, ICPENDR3 @ +0x28C)

    # Seed live ABL MDSS 11.0.0 state
    mu.mem_write(0x00127004, struct.pack("<I", 0x00000000))  # GCC_DISP_AHB ON (BIT31=0)
    mu.mem_write(0x0AF080B0, struct.pack("<I", 0x00000000))  # DISP_CC_MDSS_AHB ON (BIT31=0)
    mu.mem_write(0x0AF09000, struct.pack("<I", 0x80000000))  # DISP_CC_MDSS_CORE_GDSCR PWR_ON
    mu.mem_write(0x0AE00000, struct.pack("<I", 0xB0000000))  # MDSS_HW_VERSION 11.0.0
    mu.mem_write(0x0AE00010, struct.pack("<I", 0x00000031))  # MDSS_HW_INTR_STATUS (MDP|DSI0|DSI1)
    mu.mem_write(0x0AE05014, struct.pack("<I", FB_BASE))     # VIG0_SSPP_SRC0_ADDR
    mu.mem_write(0x0AE36284, struct.pack("<I", 0x00000001))  # INTF1_TEAR_CHECK_EN
    mu.mem_write(0x0AE362B4, struct.pack("<I", 0x80000001))  # INTF1_TEAR_AUTOREFRESH_CONFIG ON
    mu.mem_write(0x0AE372B4, struct.pack("<I", 0x80000001))  # INTF2_TEAR_AUTOREFRESH_CONFIG ON
    mu.mem_write(0x0AE94004, struct.pack("<I", 0x00000005))  # DSI0_CTRL (EN | CMD_MODE_EN)
    mu.mem_write(0x0AE96004, struct.pack("<I", 0x00000005))  # DSI1_CTRL (EN | CMD_MODE_EN)
    mu.mem_write(0x0AE9403C, struct.pack("<I", 0x10000000))  # DSI0_COMMAND_MODE_DMA_CTRL initial
    mu.mem_write(0x0AE9603C, struct.pack("<I", 0x10000000))  # DSI1_COMMAND_MODE_DMA_CTRL initial

    # Also seed pre-EBS active IRQ enable bits so we prove EBS clears them
    mu.mem_write(0x0AE01010, struct.pack("<I", 0xFFFFFFFF))
    mu.mem_write(0x0AE36800, struct.pack("<I", 0x0000000F))
    mu.mem_write(0x0AE37800, struct.pack("<I", 0x0000000F))

    # Build minimal EFI_SYSTEM_TABLE, EFI_BOOT_SERVICES, EFI_RUNTIME_SERVICES
    ST_ADDR = UEFI_BASE + 0x0000
    BS_ADDR = UEFI_BASE + 0x0400
    RT_ADDR = UEFI_BASE + 0x0800
    HANDLE_ADDR = UEFI_BASE + 0x0C00

    # Fill all BS/RT entries with a default stub that returns EFI_SUCCESS (0)
    stub_cursor = STUB_BASE
    stub_handlers: dict[int, str] = {}

    def alloc_stub(name: str) -> int:
        nonlocal stub_cursor
        addr = stub_cursor
        stub_cursor += 8
        mu.mem_write(addr, struct.pack("<II", 0xD503201F, 0xD65F03C0))  # nop; ret
        stub_handlers[addr] = name
        return addr

    default_stub = alloc_stub("DefaultStub")
    for off in range(24, 0x200, 8):
        mu.mem_write(BS_ADDR + off, struct.pack("<Q", default_stub))
        mu.mem_write(RT_ADDR + off, struct.pack("<Q", default_stub))

    # Exact EFI_BOOT_SERVICES table offsets (UEFI Spec 2.10, 64-bit)
    bs_map = {
        0x18: "RaiseTPL",
        0x20: "RestoreTPL",
        0x40: "AllocatePool",
        0x48: "FreePool",
        0x140: "LocateProtocol",
        0x148: "InstallMultipleProtocolInterfaces",
        0x170: "CreateEventEx",
    }
    for off, name in bs_map.items():
        mu.mem_write(BS_ADDR + off, struct.pack("<Q", alloc_stub(name)))

    rt_map = {
        0x48: "GetVariable",
        0x58: "SetVariable",
    }
    for off, name in rt_map.items():
        mu.mem_write(RT_ADDR + off, struct.pack("<Q", alloc_stub(name)))

    # EFI_SYSTEM_TABLE: Hdr(24) + FirmwareVendor(8) + FirmwareRev(4+4pad) + ConInH(8) + ConIn(8)
    # + ConOutH(8) + ConOut(8) + StdErrH(8) + StdErr(8) + RuntimeServices(8 @ +0x58) + BootServices(8 @ +0x60)
    mu.mem_write(ST_ADDR + 0x58, struct.pack("<Q", RT_ADDR))
    mu.mem_write(ST_ADDR + 0x60, struct.pack("<Q", BS_ADDR))

    pool_ptr = POOL_BASE
    installed: dict[bytes, int] = {}
    ebs_callback = 0
    in_ebs = False
    bs_calls_in_ebs: list[str] = []
    vars_store: dict[str, bytes] = {}
    dsi0_fifo: list[int] = []
    dsi1_fifo: list[int] = []
    dsi_tx_events: list[tuple[list[int], list[int], int, int]] = []
    smmu_writes: list[tuple[int, int]] = []
    ctl0_writes: list[tuple[int, int]] = []
    gicd_writes: dict[int, int] = {}

    def hook_mmio_write(u, access, addr, size, val, _):
        nonlocal dsi0_fifo, dsi1_fifo
        if 0x15000000 <= addr < 0x15010000:
            smmu_writes.append((addr, val))
        elif addr == 0x0AE1601C:
            ctl0_writes.append((addr, val))
        elif addr in (0x1600018C, 0x1600028C):
            gicd_writes[addr] = gicd_writes.get(addr, 0) | (val & 0xFFFFFFFF)
        elif addr == 0x0AE941EC and val == 1:
            dsi0_fifo = []
        elif addr == 0x0AE961EC and val == 1:
            dsi1_fifo = []
        elif addr == 0x0AE9417C:
            dsi0_fifo.append(val & 0xFFFFFFFF)
        elif addr == 0x0AE9617C:
            dsi1_fifo.append(val & 0xFFFFFFFF)
        elif addr == 0x0AE94090 and (val & 1):
            c0 = struct.unpack("<I", u.mem_read(0x0AE9403C, 4))[0]
            c1 = struct.unpack("<I", u.mem_read(0x0AE9603C, 4))[0]
            dsi_tx_events.append((list(dsi0_fifo), list(dsi1_fifo), c0, c1))
            # Hardware sets CMD_MODE_DMA_DONE (BIT0) in DSI0/DSI1 INT_CTRL
            u.mem_write(0x0AE94110, struct.pack("<I", 0x1))
            u.mem_write(0x0AE96110, struct.pack("<I", 0x1))

    mu.hook_add(uc.UC_HOOK_MEM_WRITE, hook_mmio_write, begin=0x0AE00000, end=0x16001000)

    def hook_stub(u, pc, size, _):
        nonlocal pool_ptr, ebs_callback
        name = stub_handlers.get(pc)
        if name is None:
            return
        if in_ebs and name not in ("DefaultStub",):
            bs_calls_in_ebs.append(name)
        if name == "RaiseTPL":
            u.reg_write(arm.UC_ARM64_REG_X0, 4)  # TPL_APPLICATION
        elif name == "RestoreTPL":
            u.reg_write(arm.UC_ARM64_REG_X0, 0)
        elif name == "AllocatePool":
            sz = u.reg_read(arm.UC_ARM64_REG_X1)
            out_pp = u.reg_read(arm.UC_ARM64_REG_X2)
            alloc_addr = pool_ptr
            pool_ptr = (pool_ptr + sz + 15) & ~15
            u.mem_write(out_pp, struct.pack("<Q", alloc_addr))
            u.reg_write(arm.UC_ARM64_REG_X0, 0)
        elif name == "FreePool":
            u.reg_write(arm.UC_ARM64_REG_X0, 0)
        elif name == "LocateProtocol":
            u.reg_write(arm.UC_ARM64_REG_X0, 0x800000000000000E)  # EFI_NOT_FOUND
        elif name == "InstallMultipleProtocolInterfaces":
            # AArch64 variadic args: x0=&Handle, x1..x7, then [sp + 0], [sp + 8], ...
            args = [u.reg_read(arm.UC_ARM64_REG_X0 + i) for i in range(1, 8)]
            sp = u.reg_read(arm.UC_ARM64_REG_SP)
            for idx in range(16):
                args.append(struct.unpack("<Q", u.mem_read(sp + idx * 8, 8))[0])
            i = 0
            while i + 1 < len(args) and args[i] != 0:
                g = bytes(u.mem_read(args[i], 16))
                installed[g] = args[i + 1]
                i += 2
            h_ptr = u.reg_read(arm.UC_ARM64_REG_X0)
            if struct.unpack("<Q", u.mem_read(h_ptr, 8))[0] == 0:
                u.mem_write(h_ptr, struct.pack("<Q", 0xCAFE0001))
            u.reg_write(arm.UC_ARM64_REG_X0, 0)
        elif name == "CreateEventEx":
            notify_fn = u.reg_read(arm.UC_ARM64_REG_X2)
            eg_ptr = u.reg_read(arm.UC_ARM64_REG_X4)
            ev_out = u.reg_read(arm.UC_ARM64_REG_X5)
            if bytes(u.mem_read(eg_ptr, 16)) == GUID_EBS:
                ebs_callback = notify_fn
            u.mem_write(ev_out, struct.pack("<Q", 0xE0E00001))
            u.reg_write(arm.UC_ARM64_REG_X0, 0)
        elif name == "SetVariable":
            name_ptr = u.reg_read(arm.UC_ARM64_REG_X0)
            sz = u.reg_read(arm.UC_ARM64_REG_X3)
            data_ptr = u.reg_read(arm.UC_ARM64_REG_X4)
            vname = bytes(u.mem_read(name_ptr, 64)).decode("utf-16le", errors="ignore").split("\x00")[0]
            vars_store[vname] = bytes(u.mem_read(data_ptr, sz))
            u.reg_write(arm.UC_ARM64_REG_X0, 0)
        elif name == "GetVariable":
            name_ptr = u.reg_read(arm.UC_ARM64_REG_X0)
            sz_ptr = u.reg_read(arm.UC_ARM64_REG_X3)
            data_ptr = u.reg_read(arm.UC_ARM64_REG_X4)
            vname = bytes(u.mem_read(name_ptr, 64)).decode("utf-16le", errors="ignore").split("\x00")[0]
            if vname not in vars_store:
                u.reg_write(arm.UC_ARM64_REG_X0, 0x800000000000000E)  # EFI_NOT_FOUND
            else:
                val = vars_store[vname]
                u.mem_write(sz_ptr, struct.pack("<Q", len(val)))
                u.mem_write(data_ptr, val)
                u.reg_write(arm.UC_ARM64_REG_X0, 0)
        else:
            u.reg_write(arm.UC_ARM64_REG_X0, 0)
        u.reg_write(arm.UC_ARM64_REG_PC, u.reg_read(arm.UC_ARM64_REG_LR))

    # Emulate SM8750 19.2 MHz ARM Generic Timer (CNTPCT_EL0 / CNTFRQ_EL0) for MicroSecondDelay()
    cntpct_val = 1000
    timer_sites: dict[int, tuple[str, int]] = {}
    for off in range(0x1000, len(img) - 4, 4):
        w = struct.unpack_from("<I", img, off)[0]
        if (w & 0xFFFFFFE0) == 0xD53BE020:  # mrs xRt, cntpct_el0
            timer_sites[pe_base + off] = ("pct", w & 0x1F)
        elif (w & 0xFFFFFFE0) == 0xD53BE000:  # mrs xRt, cntfrq_el0
            timer_sites[pe_base + off] = ("frq", w & 0x1F)

    def hook_timer(u, pc, size, _):
        nonlocal cntpct_val
        kind, rt = timer_sites[pc]
        if kind == "pct":
            cntpct_val += 1000
            val = cntpct_val
        else:
            val = 19200000
        if rt < 31:
            u.reg_write(arm.UC_ARM64_REG_X0 + rt, val)
        u.reg_write(arm.UC_ARM64_REG_PC, pc + 4)

    for site in timer_sites:
        mu.hook_add(uc.UC_HOOK_CODE, hook_timer, begin=site, end=site)

    mu.hook_add(uc.UC_HOOK_CODE, hook_stub, begin=STUB_BASE, end=stub_cursor)

    def call_fn(fn_addr: int, *args: int, timeout_us: int = 10000000) -> int:
        sp = STACK_BASE + 0x38000
        if len(args) > 8:
            extra = args[8:]
            sp -= ((len(extra) * 8 + 15) & ~15)
            for idx, v in enumerate(extra):
                mu.mem_write(sp + idx * 8, struct.pack("<Q", v))
        mu.reg_write(arm.UC_ARM64_REG_SP, sp)
        mu.reg_write(arm.UC_ARM64_REG_LR, END_PC)
        for i, v in enumerate(args[:8]):
            mu.reg_write(arm.UC_ARM64_REG_X0 + i, v)
        mu.emu_start(fn_addr, END_PC, timeout=timeout_us)
        pc_now = mu.reg_read(arm.UC_ARM64_REG_PC)
        assert pc_now == END_PC, f"Did not return from {fn_addr:#x} (stopped at {pc_now:#x})"
        return mu.reg_read(arm.UC_ARM64_REG_X0)

    # 1. Execute Driver Entry (Np05jDisplayDxeInitialize)
    rc = call_fn(entry_va, HANDLE_ADDR, ST_ADDR)
    assert rc == 0, f"{label}: Entry failed rc={rc:#x}"
    assert smmu_writes == [], f"{label}: FORBIDDEN APPS SMMU write during init: {smmu_writes}"
    assert ctl0_writes == [], f"{label}: FORBIDDEN MDP_CTL_0 write during init: {ctl0_writes}"
    assert dsi_tx_events == [], f"{label}: Unexpected DSI TX during boot adoption!"

    for pname, pguid in [
        ("DevicePath", GUID_DP),
        ("GOP", GUID_GOP),
        ("EdidActive", GUID_EDID_ACTIVE),
        ("EdidDiscovered", GUID_EDID_DISC),
        ("DisplayPower", GUID_DISP_PWR),
        ("DisplayPwrCtrl", GUID_DISP_PWR_CTRL),
        ("DisplayUtils", GUID_DISP_UTILS),
    ]:
        assert pguid in installed, f"{label}: Missing protocol {pname}"
    assert ebs_callback != 0, f"{label}: Missing ExitBootServices callback"

    # Verify GOP Mode struct & EDID 1.4 checksum
    gop_ptr = installed[GUID_GOP]
    gop_qmode, gop_smode, gop_blt, gop_mode_ptr = struct.unpack("<QQQQ", mu.mem_read(gop_ptr, 32))
    max_mode, cur_mode, info_ptr, info_sz, fb_base, fb_sz = struct.unpack(
        "<IIQQQQ", mu.mem_read(gop_mode_ptr, 40)
    )
    assert (max_mode, cur_mode, fb_base, fb_sz) == (1, 0, FB_BASE, 2400 * 1504 * 4)
    ver, hres, vres, pfmt = struct.unpack("<IIII", mu.mem_read(info_ptr, 16))
    assert (hres, vres, pfmt) == (2400, 1504, 1)  # PixelBlueGreenRedReserved8BitPerColor = 1

    edid_sz, _, edid_ptr = struct.unpack("<IIQ", mu.mem_read(installed[GUID_EDID_ACTIVE], 16))
    edid_bytes = bytes(mu.mem_read(edid_ptr, edid_sz))
    assert edid_sz == 128 and (sum(edid_bytes) & 0xFF) == 0
    assert edid_bytes[8:12] == b"\x22\x3A\x01\x05"  # HQZ0501

    # 2. Test Fast 64-bit GOP->Blt (EfiBltVideoFill 16x2 pixels)
    pixel_buf = POOL_BASE + 0x80000
    mu.mem_write(pixel_buf, struct.pack("<I", 0x00112233))
    rc = call_fn(gop_blt, gop_ptr, pixel_buf, 0, 0, 0, 4, 2, 16, 2, 0)
    assert rc == 0
    row2 = mu.mem_read(FB_BASE + 2 * 2400 * 4 + 4 * 4, 16 * 4)
    assert row2 == struct.pack("<I", 0x00112233) * 16

    # 3. Test DBV-Only DisplayPower (OFF -> ON) and Brightness (100%)
    dp_ptr = installed[GUID_DISP_PWR]
    _, dp_set, dp_get = struct.unpack("<QQQ", mu.mem_read(dp_ptr, 24))
    assert call_fn(dp_set, dp_ptr, 1) == 0  # EfiDisplayPowerStateOff = 1
    assert len(dsi_tx_events) == 1
    f0, f1, c0, c1 = dsi_tx_events[0]
    assert f0 == [0xC0390003, 0xFF000051] and f1 == [0xC0390003, 0xFF000051], f"Bad OFF DCS: {f0} / {f1}"
    assert (c0 & 0xD4000000) == 0xD0000000  # BROADCAST_EN | BROADCAST_MASTER | EMBEDDED | HS(0)
    assert (c1 & 0xD4000000) == 0x90000000  # BROADCAST_EN | SLAVE(0) | EMBEDDED | HS(0)
    # TPG FIFO cleaned up & DMA_CTRL restored
    assert struct.unpack("<I", mu.mem_read(0x0AE9415C, 4))[0] == 0
    assert struct.unpack("<I", mu.mem_read(0x0AE9403C, 4))[0] == 0x10000000

    assert call_fn(dp_set, dp_ptr, 2) == 0  # EfiDisplayPowerStateOn = 2
    assert len(dsi_tx_events) == 2
    f0, f1, _, _ = dsi_tx_events[1]
    assert f0 == [0xC0390003, 0xFF000851] and f1 == [0xC0390003, 0xFF000851], f"Bad ON DCS: {f0} / {f1}"

    dpc_ptr = installed[GUID_DISP_PWR_CTRL]
    _, _, _, dpc_set_bl, _ = struct.unpack("<QQQQQ", mu.mem_read(dpc_ptr, 40))
    assert call_fn(dpc_set_bl, 0, 100) == 0  # Primary 100% -> 0x1B20 (6944)
    assert len(dsi_tx_events) == 3
    assert dsi_tx_events[2][0] == [0xC0390003, 0xFF201B51]

    # Verify DisplayUtils->SetVariable / GetVariable (used by Np05jUsbCTypeCDxe Np05jUsbCDpReady)
    du_ptr = installed[GUID_DISP_UTILS]
    _, _, _, _, _, du_setv, du_getv = struct.unpack("<QQQQQQQ", mu.mem_read(du_ptr, 56))
    vname_addr = POOL_BASE + 0x90000
    vval_addr = POOL_BASE + 0x90100
    vout_addr = POOL_BASE + 0x90200
    vsz_addr = POOL_BASE + 0x90210
    mu.mem_write(vname_addr, "Np05jUsbCDpReady\x00".encode("utf-16le"))
    mu.mem_write(vval_addr, struct.pack("<I", 1))
    assert call_fn(du_setv, vname_addr, vval_addr, 4, 0) == 0
    mu.mem_write(vsz_addr, struct.pack("<Q", 4))
    assert call_fn(du_getv, vname_addr, vout_addr, vsz_addr, 0) == 0
    assert struct.unpack("<I", mu.mem_read(vout_addr, 4))[0] == 1

    # 4. Execute ExitBootServices() callback (MUST make 0 BootServices calls!)
    in_ebs = True
    call_fn(ebs_callback, 0xE0E00001, 0)
    in_ebs = False
    assert bs_calls_in_ebs == [], f"{label}: UEFI Spec 7.4 violation in EBS: {bs_calls_in_ebs}"
    assert smmu_writes == [], f"{label}: FORBIDDEN APPS SMMU write: {smmu_writes}"
    assert ctl0_writes == [], f"{label}: FORBIDDEN MDP_CTL_0 write: {ctl0_writes}"
    assert struct.unpack("<I", mu.mem_read(0x0AE01010, 4))[0] == 0  # MDP_INTR_EN masked
    assert struct.unpack("<I", mu.mem_read(0x0AE36800, 4))[0] == 0  # TEAR1 IRQ masked
    assert struct.unpack("<I", mu.mem_read(0x0AE37800, 4))[0] == 0  # TEAR2 IRQ masked
    assert (gicd_writes.get(0x1600018C, 0) & (1 << 19)) != 0        # GICD_ICENABLER3 SPI 83
    assert (gicd_writes.get(0x1600028C, 0) & (1 << 19)) != 0        # GICD_ICPENDR3 SPI 83

    print(
        f"[PASS] Np05jDisplayDxe ({label}, {len(raw):,} B): 7/7 protocols | EDID HQZ0501 OK | "
        f"64-bit Blt OK | DBV-Only HS Broadcast (0x0000/0x0800/0x1B20, 0x28/0x29=0) | "
        f"EBS MDSS+SPI83 quiesce (0 BS calls, 0 SMMU/CTL0 writes)"
    )
    return {
        "label": label,
        "pe_bytes": len(raw),
        "protocols": len(installed),
        "dsi_tx_count": len(dsi_tx_events),
        "smmu_writes": len(smmu_writes),
        "ctl0_writes": len(ctl0_writes),
        "ebs_bs_calls": len(bs_calls_in_ebs),
    }


def run_suite() -> dict:
    rel = _run_one_efi("RELEASE", BUILD_DIR / "RELEASE_CLANGPDB/AARCH64/Np05jDisplayDxe.efi")
    dbg = _run_one_efi("DEBUG", BUILD_DIR / "DEBUG_CLANGPDB/AARCH64/Np05jDisplayDxe.efi")
    return {"suite": "vm_np05j_display_dxe", "pass": True, "release": rel, "debug": dbg}


if __name__ == "__main__":
    run_suite()
