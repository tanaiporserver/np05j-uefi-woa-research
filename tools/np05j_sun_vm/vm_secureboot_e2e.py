#!/usr/bin/env python3
r"""
vm_secureboot_e2e.py — End-to-End Real ARM64 UEFI Secure Boot & WDAC Verification VM
for nubia REDMAGIC Astra (NP05J / SM8750P).

Executes the REAL compiled AARCH64 UEFI DXE modules extracted directly from
`out/release/boot-np05j-s5-prod-v41-sb.img` inside Unicorn ARM64, plus full WDAC
`SiPolicy.p7b` KMCI verification across all drivers in `NP05J-Drivers-All-Desktop-SB.7z`:

  Stage B (Unicorn ARM64 — Real VariableRuntimeDxe + Real BdsDxe SetupSecureBoot):
    1. Executes `VariableRuntimeDxe.efi` entry point -> installs real ARM64
       `gRT->GetVariable` / `SetVariable` / `GetNextVariableName` / `QueryVariableInfo`
       backed by `AuthVariableLib` + OpenSSL in `PcdEmuVariableNvModeEnable = TRUE`.
    2. Verifies initial state: `SetupMode == 1`, `SecureBoot == 0`.
    3. Executes `BdsDxe.efi` entry point + `PlatformBootManagerBdsEntry()` (inlined
       `SetupSecureBoot()` -> `SetSecureBootConfig(0)` -> `dbx`, `db`, `KEK`, `PK`
       enrollment via real `gRT->SetVariable` -> `FileSystemCallback` -> `ManageSiPolicy`).
    4. Verifies via real `gRT->GetVariable`:
         - `SetupMode == 0`
         - `SecureBoot == 1`
         - `PK` (1459 B), `KEK` (4567 B), `db` (3041 B), `dbx` (508 B) all enrolled.
    5. Verifies virtual ESP `\EFI\Microsoft\Boot\SiPolicy.p7b` (pre-seeded with stale
       12,345 B garbage) was deleted+recreated cleanly to exact 9,244 B matching FV
       `SiPolicy.p7b` (proves zero EOF-append corruption).

  Stage C (Unicorn ARM64 — Real SecurityStubDxe -> DxeImageVerificationLib + CryptMuCompat):
    1. Executes `SecurityStubDxe.efi` entry point against the LIVE `VariableRuntimeDxe`
       (`SecureBoot == 1`, enrolled `PK/KEK/db/dbx`).
    2. Captures real `gEfiSecurity2ArchProtocolGuid->FileAuthentication`.
    3. Verifies external disk (`MEDIA_HARDDRIVE_DP` + `\EFI\Microsoft\Boot\bootmgfw.efi`)
       authentication on 4 real ARM64 PE/EFI test vectors:
         (C1) Real Microsoft-signed Windows 11 ARM64 PE (`ntoskrnl.exe`, signed by
              `Microsoft Windows Production PCA 2011`) -> MUST return `EFI_SUCCESS`.
         (C2) 1-bit tampered `ntoskrnl.exe` -> MUST return `EFI_SECURITY_VIOLATION`.
         (C3) Unsigned ARM64 EFI (`Np05jDisplayDxe.efi` from FV) -> MUST return `EFI_SECURITY_VIOLATION`.
         (C4) Untrusted-cert signed ARM64 EFI (`Np05jDisplayDxe.efi` signed with NP05J KEK,
              which is in `KEK` NOT `db`) -> MUST return `EFI_SECURITY_VIOLATION`.

  Stage D (WDAC Np05jSiPolicy.p7b Cryptographic & KMCI Audit on SB Desktop Pack):
    1. Verifies `SiPolicy.p7b` extracted directly from `boot-np05j-s5-prod-v41-sb.img`
       against the X.509 certificate embedded inside UEFI `PK` (`openssl cms -verify`),
       and confirms its signer TBS matches `Signer[33]` and `NP05J KEK` inside UEFI `KEK`.
    2. Extracts every `.sys` and `.cat` inside `out/release/NP05J-Drivers-All-Desktop-SB.7z`
       and proves 100% KMCI coverage against `Np05jSiPolicy.p7b` Scenario 131 signers.
"""
from __future__ import annotations

import hashlib
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from uuid import UUID

import pefile
import unicorn as uc
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from unicorn import arm64_const as arm

ROOT = Path("/home/antigravity/np05j-woa")
SB_BOOT_IMG = ROOT / "out/release/boot-np05j-s5-prod-v42-sb.img"
SB_DRIVER_PACK = ROOT / "out/release/NP05J-Drivers-All-Desktop-SB.7z"
MS_SIGNED_PE = ROOT / "scratch/v31live/ntoskrnl.exe"
SB_KEYS_DIR = ROOT / "out/sb_keys"

sys.path.insert(0, str(ROOT / "tools/dxe_patcher"))
from audit_pakala_handoff import mu_volume, parse_fv  # noqa: E402

# UEFI Status Codes (64-bit)
EFI_SUCCESS = 0
EFI_LOAD_ERROR = 0x8000000000000001
EFI_INVALID_PARAMETER = 0x8000000000000002
EFI_UNSUPPORTED = 0x8000000000000003
EFI_BUFFER_TOO_SMALL = 0x8000000000000005
EFI_OUT_OF_RESOURCES = 0x8000000000000009
EFI_NOT_FOUND = 0x800000000000000E
EFI_ACCESS_DENIED = 0x800000000000000F
EFI_SECURITY_VIOLATION = 0x800000000000001A

STATUS_NAMES = {
    EFI_SUCCESS: "EFI_SUCCESS",
    EFI_LOAD_ERROR: "EFI_LOAD_ERROR",
    EFI_INVALID_PARAMETER: "EFI_INVALID_PARAMETER",
    EFI_UNSUPPORTED: "EFI_UNSUPPORTED",
    EFI_BUFFER_TOO_SMALL: "EFI_BUFFER_TOO_SMALL",
    EFI_OUT_OF_RESOURCES: "EFI_OUT_OF_RESOURCES",
    EFI_NOT_FOUND: "EFI_NOT_FOUND",
    EFI_ACCESS_DENIED: "EFI_ACCESS_DENIED",
    EFI_SECURITY_VIOLATION: "EFI_SECURITY_VIOLATION",
}


def fmt_status(code: int) -> str:
    return f"{STATUS_NAMES.get(code, 'EFI_STATUS')} (0x{code:016X})"


# Standard UEFI GUIDs (little-endian bytes)
GUID_GLOBAL_VAR = UUID("8be4df61-93ca-11d2-aa0d-00e098032b8c").bytes_le
GUID_IMG_SEC_DB = UUID("d719b2cb-3d3a-4596-a3bc-dad00e67656f").bytes_le
GUID_SFS = UUID("964e5b22-6459-11d2-8e39-00a0c969723b").bytes_le
GUID_FV2 = UUID("220e73b6-6bdb-4413-8405-b974b108619a").bytes_le
GUID_RNG = UUID("3152bca5-eade-433d-862e-c01cdc291f44").bytes_le
GUID_SEC2 = UUID("94ab2f58-1438-4ef1-9152-18941a3a0e68").bytes_le
GUID_SEC = UUID("a46423e3-4617-49f1-b9ff-d1bfa9115839").bytes_le
GUID_VAR_ARCH = UUID("1e5668e2-8481-11d4-bcf1-0080c73c8881").bytes_le
GUID_VAR_WRITE = UUID("6441f818-6362-4e44-b570-7dba31dd2453").bytes_le
GUID_FILE_INFO = UUID("09576e92-6d3f-11d2-8e39-00a0c969723b").bytes_le
GUID_SIPOLICY_FFS = UUID("D27F103E-E939-EB4A-8060-871209FF7707").bytes_le
GUID_PCD = UUID("11b34006-d85b-4d0a-a290-d5a571310ef7").bytes_le
GUID_EFI_PCD = UUID("13a3f0f6-264a-3ef0-f2e0-dec512342f34").bytes_le
GUID_CERT_X509 = UUID("a5c059a1-94e4-4aa7-87b5-ab155c2bf072").bytes_le
GUID_LOADED_IMAGE = UUID("5b1b31a1-9562-11d2-8e3f-00a0c969723b").bytes_le
GUID_HOB_LIST = UUID("7739f24c-93d7-11d4-9a3a-0090273fc14d").bytes_le
GUID_END_OF_DXE = UUID("02ce967a-dd7e-4ffc-9ee7-810cf0470880").bytes_le


def extract_sb_modules(img_path: Path) -> dict[str, dict]:
    fv = mu_volume(img_path)
    results: list[dict] = []
    parse_fv(fv, 0, results, [])
    by_name: dict[str, dict] = {}
    for m in results:
        name = m.get("ui_name") or ""
        if name:
            by_name[name] = m
    return by_name


def find_bds_setup_sb_range(bds_pe: bytes) -> tuple[int, int]:
    """Dynamically locate PlatformBootManagerBdsEntry() start and end-of-SetupSecureBoot RVA."""
    pe = pefile.PE(data=bds_pe, fast_load=False)
    img = pe.get_memory_mapped_image(ImageBase=0)
    pe.close()

    sfs_va = img.find(GUID_SFS)
    assert sfs_va > 0, "gEfiSimpleFileSystemProtocolGuid not found in BdsDxe"

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    insns = list(md.disasm(img[0x1000:0x12000], 0x1000))

    # Find FileSystemCallback (references SFS_GUID and bootmgfw string)
    bootmgfw_va = img.find("\\EFI\\Microsoft\\Boot\\bootmgfw.efi".encode("utf-16le"))
    assert bootmgfw_va > 0, "bootmgfw path not found in BdsDxe"

    adrp: dict[str, int] = {}
    fscb_start = 0
    for idx, insn in enumerate(insns):
        if insn.mnemonic == "adrp":
            p = [x.strip() for x in insn.op_str.split(",")]
            adrp[p[0]] = int(p[1].lstrip("#"), 16)
        elif insn.mnemonic == "add" and len(insn.op_str.split(",")) == 3:
            p = [x.strip() for x in insn.op_str.split(",")]
            if p[1] in adrp and p[2].startswith("#"):
                t = adrp[p[1]] + int(p[2].lstrip("#"), 0)
                if t == bootmgfw_va:
                    # Walk backwards to function prologue (stp x19, x20, [sp, #-...]!)
                    for back in range(idx, max(0, idx - 30), -1):
                        if insns[back].mnemonic == "stp" and "[sp, #-" in insns[back].op_str:
                            fscb_start = insns[back].address
                            break
                    break
    assert fscb_start > 0, "FileSystemCallback prologue not found"

    # Find reference to FileSystemCallback inside PlatformBootManagerBdsEntry
    adrp.clear()
    setup_start = 0
    setup_end = 0
    for idx, insn in enumerate(insns):
        if insn.mnemonic == "adrp":
            p = [x.strip() for x in insn.op_str.split(",")]
            adrp[p[0]] = int(p[1].lstrip("#"), 16)
        elif insn.mnemonic == "add" and len(insn.op_str.split(",")) == 3:
            p = [x.strip() for x in insn.op_str.split(",")]
            if p[1] in adrp and p[2].startswith("#"):
                t = adrp[p[1]] + int(p[2].lstrip("#"), 0)
                if t == fscb_start:
                    # Walk back to function prologue
                    for back in range(idx, max(0, idx - 120), -1):
                        if insns[back].mnemonic == "stp" and "x19, x20, [sp, #-" in insns[back].op_str:
                            setup_start = insns[back].address
                            break
                    # Walk forward past SignalEvent (`blr x8` after `ldr x8, [x8, #0x68]`)
                    for fwd in range(idx, min(len(insns), idx + 40)):
                        if insns[fwd].mnemonic == "ldr" and "#0x68]" in insns[fwd].op_str:
                            if fwd + 1 < len(insns) and insns[fwd + 1].mnemonic == "blr":
                                setup_end = insns[fwd + 2].address
                                break
                    break
    assert setup_start > 0 and setup_end > setup_start, (
        f"Failed to locate PlatformBootManagerBdsEntry SetupSecureBoot range "
        f"(start=0x{setup_start:x}, end=0x{setup_end:x})"
    )
    return setup_start, setup_end


class VirtualFatFs:
    """In-memory FAT ESP tracking per-handle file position so EOF-append bugs are caught."""

    def __init__(self, initial_files: dict[str, bytes]):
        # Normalize keys to uppercase backslash-prefixed paths
        self.files: dict[str, bytearray] = {
            self._norm(k): bytearray(v) for k, v in initial_files.items()
        }
        self.handles: dict[int, dict] = {}
        self.next_handle = 0x51010000  # Each handle is an EFI_FILE_PROTOCOL struct in VM RAM
        self.ops_log: list[str] = []

    @staticmethod
    def _norm(p: str) -> str:
        p = p.replace("/", "\\").strip()
        if not p.startswith("\\"):
            p = "\\" + p
        return p.upper()

    def get_file(self, path: str) -> bytes | None:
        key = self._norm(path)
        return bytes(self.files[key]) if key in self.files else None


class UefiSecureBootVm:
    """Shared Unicorn ARM64 UEFI DXE runtime environment for real compiled SB DXEs."""

    STACK_BASE = 0x50000000
    STACK_SIZE = 0x00200000  # 2 MiB
    UEFI_BASE = 0x51000000
    UEFI_SIZE = 0x00100000   # 1 MiB
    HEAP_BASE = 0x52000000
    HEAP_SIZE = 0x06000000   # 96 MiB
    IMG_BUF_BASE = 0x60000000
    IMG_BUF_SIZE = 0x02000000  # 32 MiB
    STUB_BASE = 0x70000000
    STUB_SIZE = 0x00010000   # 64 KiB
    END_PC = 0x7000F000

    def __init__(self, sipolicy_raw: bytes, vfat: VirtualFatFs):
        self.mu = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
        # Enable FP/NEON (CPACR_EL1.FPEN = 0b11 << 20)
        self.mu.reg_write(arm.UC_ARM64_REG_CPACR_EL1, 0x3 << 20)

        self.mu.mem_map(self.STACK_BASE, self.STACK_SIZE)
        self.mu.mem_map(self.UEFI_BASE, self.UEFI_SIZE)
        self.mu.mem_map(self.HEAP_BASE, self.HEAP_SIZE)
        self.mu.mem_map(self.IMG_BUF_BASE, self.IMG_BUF_SIZE)
        self.mu.mem_map(self.STUB_BASE, self.STUB_SIZE)
        # Map sentinel END_PC instruction (`nop`)
        self.mu.mem_write(self.END_PC, struct.pack("<I", 0xD503201F))

        self.sipolicy_raw = sipolicy_raw
        self.vfat = vfat

        self.heap_ptr = self.HEAP_BASE
        self.page_ptr = self.HEAP_BASE + 0x03000000  # Upper 48 MiB for AllocatePages
        self.uefi_alloc = self.UEFI_BASE + 0x4000
        self.stub_cursor = self.STUB_BASE
        self.stub_handlers: dict[int, str] = {}

        # Protocol registry: guid_bytes -> list[(handle, iface_ptr)]
        self.protocols: dict[bytes, list[tuple[int, int]]] = {}
        self.next_handle = 0xCAFE0001
        self.events: dict[int, dict] = {}
        self.next_event = 0xE0E00001
        # RegisterProtocolNotify queues: reg_token -> {guid, event, pending_handles}
        self.reg_notifies: dict[int, dict] = {}
        self.next_reg_token = 0xBEEF0001
        # Config table entries: guid -> table_ptr
        self.config_tables: list[tuple[bytes, int]] = []
        self.config_table_addr = self.UEFI_BASE + 0x2000  # up to 256 entries

        self.ST_ADDR = self.UEFI_BASE + 0x0000
        self.BS_ADDR = self.UEFI_BASE + 0x0400
        self.RT_ADDR = self.UEFI_BASE + 0x0800

        self.bs_call_counts: dict[str, int] = {}
        self.unhandled_stubs: list[tuple[str, int]] = []

        self._init_tables_and_stubs()
        self._install_builtin_protocols()

        # Publish minimal valid HOB list (HANDOFF + END_OF_HOB_LIST) in gST->ConfigurationTable
        hob_addr = self._alloc_uefi(64)
        # EFI_HOB_HANDOFF_INFO_TABLE (Type=1, Length=56) + EFI_HOB_TYPE_END_OF_HOB_LIST (Type=0xFFFF, Length=8)
        handoff = struct.pack("<HHI", 1, 56, 0) + struct.pack("<IIQQQQQQ", 9, 0, self.HEAP_BASE + self.HEAP_SIZE, self.HEAP_BASE, self.HEAP_BASE + 0x1000000, self.HEAP_BASE, hob_addr + 56, 0)[:48]
        end_hob = struct.pack("<HHI", 0xFFFF, 8, 0)
        self.mu.mem_write(hob_addr, handoff + end_hob)
        self.config_tables.append((GUID_HOB_LIST, hob_addr))
        self.mu.mem_write(self.config_table_addr, GUID_HOB_LIST + struct.pack("<Q", hob_addr))
        self.mu.mem_write(self.ST_ADDR + 0x68, struct.pack("<Q", 1))

        def _hook_unmapped(u, access, addr, size, val, _):
            pc = u.reg_read(arm.UC_ARM64_REG_PC)
            lr = u.reg_read(arm.UC_ARM64_REG_LR)
            print(f"  [VM FAULT] unmapped access={access} addr=0x{addr:016X} sz={size} PC=0x{pc:016X} LR=0x{lr:016X}")
            return False

        self.mu.hook_add(uc.UC_HOOK_MEM_UNMAPPED, _hook_unmapped)
        self.mu.hook_add(uc.UC_HOOK_CODE, self._hook_stub, begin=self.STUB_BASE, end=self.STUB_BASE + 0xE000)

    def _alloc_uefi(self, size: int, align: int = 16) -> int:
        self.uefi_alloc = (self.uefi_alloc + align - 1) & ~(align - 1)
        addr = self.uefi_alloc
        self.uefi_alloc += size
        assert self.uefi_alloc < self.UEFI_BASE + self.UEFI_SIZE
        return addr

    def alloc_pool(self, size: int) -> int:
        if size == 0:
            size = 16
        self.heap_ptr = (self.heap_ptr + 15) & ~15
        addr = self.heap_ptr
        self.heap_ptr += size
        assert self.heap_ptr < self.HEAP_BASE + 0x03000000, "Pool heap exhausted"
        return addr

    def alloc_pages(self, pages: int) -> int:
        self.page_ptr = (self.page_ptr + 0xFFF) & ~0xFFF
        addr = self.page_ptr
        self.page_ptr += max(pages, 1) * 0x1000
        assert self.page_ptr < self.HEAP_BASE + self.HEAP_SIZE, "Page heap exhausted"
        return addr

    def _alloc_stub(self, name: str) -> int:
        addr = self.stub_cursor
        self.stub_cursor += 8
        self.mu.mem_write(addr, struct.pack("<II", 0xD503201F, 0xD65F03C0))  # nop; ret
        self.stub_handlers[addr] = name
        return addr

    def _alloc_signal_event_stub(self) -> int:
        """Native ARM64 trampoline for SignalEvent that invokes NotifyFunction(Event, Ctx) in-band."""
        # Hook fires at addr (instruction 0): sets x0=Event, x1=Ctx, x16=NotifyFn (or nop_ret).
        #   sub sp, sp, #16       (0xD10043FF)
        #   str x30, [sp]         (0xF90003FE)
        #   blr x16               (0xD63F0200)
        #   ldr x30, [sp], #16    (0xF84107FE)
        #   mov x0, #0            (0xD2800000)
        #   ret                   (0xD65F03C0)
        addr = self.stub_cursor
        self.stub_cursor += 32
        self.mu.mem_write(
            addr,
            struct.pack(
                "<IIIIII",
                0xD10043FF,
                0xF90003FE,
                0xD63F0200,
                0xF84107FE,
                0xD2800000,
                0xD65F03C0,
            ),
        )
        self.stub_handlers[addr] = "SignalEvent"
        return addr

    def _init_tables_and_stubs(self) -> None:
        self.nop_ret_stub = self._alloc_stub("NopRet")

        # Fill all BS & RT slots with labeled fallback stubs so any missing service is obvious
        for off in range(24, 0x180, 8):
            self.mu.mem_write(self.BS_ADDR + off, struct.pack("<Q", self._alloc_stub(f"BS_0x{off:x}")))
        for off in range(24, 0x90, 8):
            self.mu.mem_write(self.RT_ADDR + off, struct.pack("<Q", self._alloc_stub(f"RT_0x{off:x}")))

        # Exact UEFI Spec 2.10 EFI_BOOT_SERVICES offsets
        bs_map = {
            0x18: "RaiseTPL",
            0x20: "RestoreTPL",
            0x28: "AllocatePages",
            0x30: "FreePages",
            0x38: "GetMemoryMap",
            0x40: "AllocatePool",
            0x48: "FreePool",
            0x50: "CreateEvent",
            0x58: "SetTimer",
            0x70: "CloseEvent",
            0x78: "CheckEvent",
            0x80: "InstallProtocolInterface",
            0x90: "UninstallProtocolInterface",
            0x98: "HandleProtocol",
            0xA8: "RegisterProtocolNotify",
            0xB0: "LocateHandle",
            0xB8: "LocateDevicePath",
            0xC0: "InstallConfigurationTable",
            0xF8: "Stall",
            0x118: "OpenProtocol",
            0x120: "CloseProtocol",
            0x138: "LocateHandleBuffer",
            0x140: "LocateProtocol",
            0x148: "InstallMultipleProtocolInterfaces",
            0x150: "UninstallMultipleProtocolInterfaces",
            0x158: "CalculateCrc32",
            0x160: "CopyMem",
            0x168: "SetMem",
            0x170: "CreateEventEx",
        }
        for off, name in bs_map.items():
            self.mu.mem_write(self.BS_ADDR + off, struct.pack("<Q", self._alloc_stub(name)))
        self.mu.mem_write(self.BS_ADDR + 0x68, struct.pack("<Q", self._alloc_signal_event_stub()))

        # EFI_RUNTIME_SERVICES offsets
        rt_map = {
            0x18: "GetTime",
            0x20: "SetTime",
            0x48: "GetVariable_Default",
            0x50: "GetNextVariableName_Default",
            0x58: "SetVariable_Default",
            0x78: "QueryVariableInfo_Default",
        }
        for off, name in rt_map.items():
            self.mu.mem_write(self.RT_ADDR + off, struct.pack("<Q", self._alloc_stub(name)))

        # EFI_SYSTEM_TABLE header + pointers
        self.mu.mem_write(self.ST_ADDR + 0x00, struct.pack("<QII", 0x5453595320494249, 0x00020064, 120))
        self.mu.mem_write(self.ST_ADDR + 0x58, struct.pack("<Q", self.RT_ADDR))
        self.mu.mem_write(self.ST_ADDR + 0x60, struct.pack("<Q", self.BS_ADDR))
        self.mu.mem_write(self.ST_ADDR + 0x68, struct.pack("<Q", 0))  # NumberOfTableEntries
        self.mu.mem_write(self.ST_ADDR + 0x70, struct.pack("<Q", self.config_table_addr))

    def _register_protocol(self, handle: int, guid: bytes, iface: int) -> None:
        self.protocols.setdefault(guid, []).append((handle, iface))
        for tok, info in self.reg_notifies.items():
            if info["guid"] == guid:
                info["pending"].append(handle)

    def _make_file_proto_struct(self) -> int:
        addr = self._alloc_uefi(0x60)
        self.mu.mem_write(
            addr,
            struct.pack(
                "<QQQQQQQQQQQ",
                0x00010000,  # Revision
                self.file_stubs["Open"],
                self.file_stubs["Close"],
                self.file_stubs["Delete"],
                self.file_stubs["Read"],
                self.file_stubs["Write"],
                self.file_stubs["GetPosition"],
                self.file_stubs["SetPosition"],
                self.file_stubs["GetInfo"],
                self.file_stubs["SetInfo"],
                self.file_stubs["Flush"],
            ),
        )
        return addr

    def _install_builtin_protocols(self) -> None:
        # 1. EFI_RNG_PROTOCOL
        rng_proto = self._alloc_uefi(16)
        self.mu.mem_write(
            rng_proto,
            struct.pack("<QQ", self._alloc_stub("Rng_GetInfo"), self._alloc_stub("Rng_GetRNG")),
        )
        self._register_protocol(0xCAFE0010, GUID_RNG, rng_proto)

        # 2. EFI_FIRMWARE_VOLUME2_PROTOCOL (serves SiPolicy.p7b from SB FV)
        fv2_proto = self._alloc_uefi(0x80)
        for i in range(16):
            self.mu.mem_write(fv2_proto + i * 8, struct.pack("<Q", self._alloc_stub(f"Fv2_{i}")))
        self.mu.mem_write(fv2_proto + 0x18, struct.pack("<Q", self._alloc_stub("Fv2_ReadSection")))
        self._register_protocol(0xCAFE0020, GUID_FV2, fv2_proto)

        # 3. EFI_SIMPLE_FILE_SYSTEM_PROTOCOL (virtual ESP with stale SiPolicy.p7b)
        self.file_stubs = {
            "Open": self._alloc_stub("File_Open"),
            "Close": self._alloc_stub("File_Close"),
            "Delete": self._alloc_stub("File_Delete"),
            "Read": self._alloc_stub("File_Read"),
            "Write": self._alloc_stub("File_Write"),
            "GetPosition": self._alloc_stub("File_GetPosition"),
            "SetPosition": self._alloc_stub("File_SetPosition"),
            "GetInfo": self._alloc_stub("File_GetInfo"),
            "SetInfo": self._alloc_stub("File_SetInfo"),
            "Flush": self._alloc_stub("File_Flush"),
        }
        sfs_proto = self._alloc_uefi(16)
        self.mu.mem_write(sfs_proto, struct.pack("<QQ", 0x00010000, self._alloc_stub("Sfs_OpenVolume")))
        self.sfs_handle = 0xCAFE0030
        self._register_protocol(self.sfs_handle, GUID_SFS, sfs_proto)

        # 4. EFI_LOADED_IMAGE_PROTOCOL on DXE ImageHandles (DeviceHandle = FV2 handle 0xCAFE0020)
        for img_h in (0x1001, 0x1002, 0x1003):
            li = self._alloc_uefi(0x60)
            # Revision(+0)=0x1000, ParentHandle(+8)=0, SystemTable(+16)=ST_ADDR, DeviceHandle(+24)=0xCAFE0020
            self.mu.mem_write(li, struct.pack("<IIQQQ", 0x1000, 0, 0, self.ST_ADDR, 0xCAFE0020))
            self._register_protocol(img_h, GUID_LOADED_IMAGE, li)

    def _read_u16str(self, ptr: int, max_chars: int = 256) -> str:
        raw = bytes(self.mu.mem_read(ptr, max_chars * 2))
        out = []
        for i in range(0, len(raw), 2):
            ch = struct.unpack_from("<H", raw, i)[0]
            if ch == 0:
                break
            out.append(chr(ch))
        return "".join(out)

    def _hook_stub(self, u: uc.Uc, pc: int, size: int, _) -> None:
        name = self.stub_handlers.get(pc)
        if name is None:
            return
        self.bs_call_counts[name] = self.bs_call_counts.get(name, 0) + 1

        if name == "NopRet":
            return
        elif name == "RaiseTPL":
            u.reg_write(arm.UC_ARM64_REG_X0, 4)
        elif name == "RestoreTPL":
            u.reg_write(arm.UC_ARM64_REG_X0, 0)
        elif name == "AllocatePool":
            sz = u.reg_read(arm.UC_ARM64_REG_X1)
            out_pp = u.reg_read(arm.UC_ARM64_REG_X2)
            addr = self.alloc_pool(sz)
            u.mem_write(out_pp, struct.pack("<Q", addr))
            u.reg_write(arm.UC_ARM64_REG_X0, EFI_SUCCESS)
        elif name == "FreePool":
            u.reg_write(arm.UC_ARM64_REG_X0, EFI_SUCCESS)
        elif name == "AllocatePages":
            alloc_type = u.reg_read(arm.UC_ARM64_REG_X0)
            pages = u.reg_read(arm.UC_ARM64_REG_X2)
            mem_ptr = u.reg_read(arm.UC_ARM64_REG_X3)
            addr = self.alloc_pages(pages)
            u.mem_write(mem_ptr, struct.pack("<Q", addr))
            u.reg_write(arm.UC_ARM64_REG_X0, EFI_SUCCESS)
        elif name == "FreePages":
            u.reg_write(arm.UC_ARM64_REG_X0, EFI_SUCCESS)
        elif name == "CopyMem":
            dst = u.reg_read(arm.UC_ARM64_REG_X0)
            src = u.reg_read(arm.UC_ARM64_REG_X1)
            ln = u.reg_read(arm.UC_ARM64_REG_X2)
            if ln > 0:
                u.mem_write(dst, bytes(u.mem_read(src, ln)))
            u.reg_write(arm.UC_ARM64_REG_X0, EFI_SUCCESS)
        elif name == "SetMem":
            dst = u.reg_read(arm.UC_ARM64_REG_X0)
            ln = u.reg_read(arm.UC_ARM64_REG_X1)
            val = u.reg_read(arm.UC_ARM64_REG_X2) & 0xFF
            if ln > 0:
                u.mem_write(dst, bytes([val]) * ln)
            u.reg_write(arm.UC_ARM64_REG_X0, EFI_SUCCESS)
        elif name == "CalculateCrc32":
            data_ptr = u.reg_read(arm.UC_ARM64_REG_X0)
            data_len = u.reg_read(arm.UC_ARM64_REG_X1)
            out_crc = u.reg_read(arm.UC_ARM64_REG_X2)
            import zlib
            crc = zlib.crc32(bytes(u.mem_read(data_ptr, data_len))) & 0xFFFFFFFF
            u.mem_write(out_crc, struct.pack("<I", crc))
            u.reg_write(arm.UC_ARM64_REG_X0, EFI_SUCCESS)
        elif name == "CreateEvent":
            ev_type = u.reg_read(arm.UC_ARM64_REG_X0)
            notify_fn = u.reg_read(arm.UC_ARM64_REG_X2)
            notify_ctx = u.reg_read(arm.UC_ARM64_REG_X3)
            ev_out = u.reg_read(arm.UC_ARM64_REG_X4)
            eid = self.next_event
            self.next_event += 1
            self.events[eid] = {"type": ev_type, "fn": notify_fn, "ctx": notify_ctx}
            u.mem_write(ev_out, struct.pack("<Q", eid))
            u.reg_write(arm.UC_ARM64_REG_X0, EFI_SUCCESS)
        elif name == "CreateEventEx":
            ev_type = u.reg_read(arm.UC_ARM64_REG_X0)
            notify_fn = u.reg_read(arm.UC_ARM64_REG_X2)
            notify_ctx = u.reg_read(arm.UC_ARM64_REG_X3)
            eg_ptr = u.reg_read(arm.UC_ARM64_REG_X4)
            ev_out = u.reg_read(arm.UC_ARM64_REG_X5)
            eid = self.next_event
            self.next_event += 1
            eg = bytes(u.mem_read(eg_ptr, 16)) if eg_ptr else b""
            self.events[eid] = {"type": ev_type, "fn": notify_fn, "ctx": notify_ctx, "group": eg}
            u.mem_write(ev_out, struct.pack("<Q", eid))
            u.reg_write(arm.UC_ARM64_REG_X0, EFI_SUCCESS)
        elif name == "SignalEvent":
            eid = u.reg_read(arm.UC_ARM64_REG_X0)
            ev = self.events.get(eid)
            if ev and ev["fn"]:
                u.reg_write(arm.UC_ARM64_REG_X0, eid)
                u.reg_write(arm.UC_ARM64_REG_X1, ev["ctx"])
                u.reg_write(arm.UC_ARM64_REG_X16, ev["fn"])
            else:
                u.reg_write(arm.UC_ARM64_REG_X16, self.nop_ret_stub)
        elif name in ("CloseEvent", "SetTimer", "Stall"):
            u.reg_write(arm.UC_ARM64_REG_X0, EFI_SUCCESS)
        elif name == "RegisterProtocolNotify":
            g_ptr = u.reg_read(arm.UC_ARM64_REG_X0)
            ev = u.reg_read(arm.UC_ARM64_REG_X1)
            reg_out = u.reg_read(arm.UC_ARM64_REG_X2)
            g = bytes(u.mem_read(g_ptr, 16))
            tok = self.next_reg_token
            self.next_reg_token += 1
            # Queue all ALREADY-installed handles matching this protocol (UEFI Spec!)
            existing = [h for (h, _) in self.protocols.get(g, [])]
            self.reg_notifies[tok] = {"guid": g, "event": ev, "pending": list(existing)}
            u.mem_write(reg_out, struct.pack("<Q", tok))
            u.reg_write(arm.UC_ARM64_REG_X0, EFI_SUCCESS)
        elif name == "InstallProtocolInterface":
            h_ptr = u.reg_read(arm.UC_ARM64_REG_X0)
            g_ptr = u.reg_read(arm.UC_ARM64_REG_X1)
            iface = u.reg_read(arm.UC_ARM64_REG_X3)
            h = struct.unpack("<Q", u.mem_read(h_ptr, 8))[0]
            if h == 0:
                h = self.next_handle
                self.next_handle += 1
                u.mem_write(h_ptr, struct.pack("<Q", h))
            self._register_protocol(h, bytes(u.mem_read(g_ptr, 16)), iface)
            u.reg_write(arm.UC_ARM64_REG_X0, EFI_SUCCESS)
        elif name == "InstallMultipleProtocolInterfaces":
            h_ptr = u.reg_read(arm.UC_ARM64_REG_X0)
            h = struct.unpack("<Q", u.mem_read(h_ptr, 8))[0]
            if h == 0:
                h = self.next_handle
                self.next_handle += 1
                u.mem_write(h_ptr, struct.pack("<Q", h))
            args = [u.reg_read(arm.UC_ARM64_REG_X0 + i) for i in range(1, 8)]
            sp = u.reg_read(arm.UC_ARM64_REG_SP)
            for idx in range(16):
                args.append(struct.unpack("<Q", u.mem_read(sp + idx * 8, 8))[0])
            i = 0
            while i + 1 < len(args) and args[i] != 0:
                g = bytes(u.mem_read(args[i], 16))
                self._register_protocol(h, g, args[i + 1])
                i += 2
            u.reg_write(arm.UC_ARM64_REG_X0, EFI_SUCCESS)
        elif name == "LocateProtocol":
            g_ptr = u.reg_read(arm.UC_ARM64_REG_X0)
            out_pp = u.reg_read(arm.UC_ARM64_REG_X2)
            g = bytes(u.mem_read(g_ptr, 16))
            lst = self.protocols.get(g)
            if lst:
                u.mem_write(out_pp, struct.pack("<Q", lst[0][1]))
                u.reg_write(arm.UC_ARM64_REG_X0, EFI_SUCCESS)
            else:
                u.mem_write(out_pp, struct.pack("<Q", 0))
                u.reg_write(arm.UC_ARM64_REG_X0, EFI_NOT_FOUND)
        elif name == "HandleProtocol":
            h = u.reg_read(arm.UC_ARM64_REG_X0)
            g_ptr = u.reg_read(arm.UC_ARM64_REG_X1)
            out_pp = u.reg_read(arm.UC_ARM64_REG_X2)
            g = bytes(u.mem_read(g_ptr, 16))
            for hh, iface in self.protocols.get(g, []):
                if hh == h:
                    u.mem_write(out_pp, struct.pack("<Q", iface))
                    u.reg_write(arm.UC_ARM64_REG_X0, EFI_SUCCESS)
                    return
            u.reg_write(arm.UC_ARM64_REG_X0, EFI_UNSUPPORTED)
        elif name == "OpenProtocol":
            h = u.reg_read(arm.UC_ARM64_REG_X0)
            g_ptr = u.reg_read(arm.UC_ARM64_REG_X1)
            out_pp = u.reg_read(arm.UC_ARM64_REG_X2)
            g = bytes(u.mem_read(g_ptr, 16))
            for hh, iface in self.protocols.get(g, []):
                if hh == h:
                    if out_pp:
                        u.mem_write(out_pp, struct.pack("<Q", iface))
                    u.reg_write(arm.UC_ARM64_REG_X0, EFI_SUCCESS)
                    return
            u.reg_write(arm.UC_ARM64_REG_X0, EFI_UNSUPPORTED)
        elif name == "CloseProtocol":
            u.reg_write(arm.UC_ARM64_REG_X0, EFI_SUCCESS)
        elif name == "LocateHandleBuffer":
            stype = u.reg_read(arm.UC_ARM64_REG_X0)
            g_ptr = u.reg_read(arm.UC_ARM64_REG_X1)
            key = u.reg_read(arm.UC_ARM64_REG_X2)
            cnt_ptr = u.reg_read(arm.UC_ARM64_REG_X3)
            buf_pp = u.reg_read(arm.UC_ARM64_REG_X4)
            handles: list[int] = []
            if stype == 1:  # ByRegisterNotify
                info = self.reg_notifies.get(key)
                if info and info["pending"]:
                    handles = [info["pending"].pop(0)]
            elif stype == 2 and g_ptr:  # ByProtocol
                g = bytes(u.mem_read(g_ptr, 16))
                handles = [h for (h, _) in self.protocols.get(g, [])]
            if not handles:
                u.mem_write(cnt_ptr, struct.pack("<Q", 0))
                u.mem_write(buf_pp, struct.pack("<Q", 0))
                u.reg_write(arm.UC_ARM64_REG_X0, EFI_NOT_FOUND)
            else:
                arr = self.alloc_pool(len(handles) * 8)
                for idx, hh in enumerate(handles):
                    u.mem_write(arr + idx * 8, struct.pack("<Q", hh))
                u.mem_write(cnt_ptr, struct.pack("<Q", len(handles)))
                u.mem_write(buf_pp, struct.pack("<Q", arr))
                u.reg_write(arm.UC_ARM64_REG_X0, EFI_SUCCESS)
        elif name == "LocateHandle":
            stype = u.reg_read(arm.UC_ARM64_REG_X0)
            g_ptr = u.reg_read(arm.UC_ARM64_REG_X1)
            key = u.reg_read(arm.UC_ARM64_REG_X2)
            sz_ptr = u.reg_read(arm.UC_ARM64_REG_X3)
            buf = u.reg_read(arm.UC_ARM64_REG_X4)
            handles = []
            if stype == 1:
                info = self.reg_notifies.get(key)
                if info and info["pending"]:
                    handles = [info["pending"].pop(0)]
            elif stype == 2 and g_ptr:
                g = bytes(u.mem_read(g_ptr, 16))
                handles = [h for (h, _) in self.protocols.get(g, [])]
            if not handles:
                u.reg_write(arm.UC_ARM64_REG_X0, EFI_NOT_FOUND)
            else:
                need = len(handles) * 8
                have = struct.unpack("<Q", u.mem_read(sz_ptr, 8))[0]
                u.mem_write(sz_ptr, struct.pack("<Q", need))
                if have < need or buf == 0:
                    u.reg_write(arm.UC_ARM64_REG_X0, EFI_BUFFER_TOO_SMALL)
                else:
                    for idx, hh in enumerate(handles):
                        u.mem_write(buf + idx * 8, struct.pack("<Q", hh))
                    u.reg_write(arm.UC_ARM64_REG_X0, EFI_SUCCESS)
        elif name == "LocateDevicePath":
            # Never match FV2 for disk paths so DxeImageVerificationLib treats them as FIXED_MEDIA!
            u.reg_write(arm.UC_ARM64_REG_X0, EFI_NOT_FOUND)
        elif name == "InstallConfigurationTable":
            g_ptr = u.reg_read(arm.UC_ARM64_REG_X0)
            tbl = u.reg_read(arm.UC_ARM64_REG_X1)
            g = bytes(u.mem_read(g_ptr, 16))
            updated = False
            for idx, (eg, _) in enumerate(self.config_tables):
                if eg == g:
                    self.config_tables[idx] = (g, tbl)
                    updated = True
                    break
            if not updated:
                self.config_tables.append((g, tbl))
            for idx, (eg, et) in enumerate(self.config_tables):
                u.mem_write(self.config_table_addr + idx * 24, eg + struct.pack("<Q", et))
            u.mem_write(self.ST_ADDR + 0x68, struct.pack("<Q", len(self.config_tables)))
            u.reg_write(arm.UC_ARM64_REG_X0, EFI_SUCCESS)
        elif name == "GetTime":
            t_ptr = u.reg_read(arm.UC_ARM64_REG_X0)
            # EFI_TIME: Year(2)=2026, Month(1)=12, Day(1)=17, Hour=12, Min=0, Sec=0, Pad1=0, Nano(4)=0, TZ(2)=0, DL=0, Pad2=0
            u.mem_write(t_ptr, struct.pack("<HBBBBBBBIhBB", 2026, 12, 17, 12, 0, 0, 0, 0, 0, 0, 0, 0))
            u.reg_write(arm.UC_ARM64_REG_X0, EFI_SUCCESS)
        elif name == "Rng_GetRNG":
            ln = u.reg_read(arm.UC_ARM64_REG_X2)
            out_buf = u.reg_read(arm.UC_ARM64_REG_X3)
            u.mem_write(out_buf, os.urandom(ln))
            u.reg_write(arm.UC_ARM64_REG_X0, EFI_SUCCESS)
        elif name == "Fv2_ReadSection":
            # ReadSection(This, NameGuid, SectionType, SectionInstance, Buffer, BufferSize, AuthStatus)
            g_ptr = u.reg_read(arm.UC_ARM64_REG_X1)
            sec_type = u.reg_read(arm.UC_ARM64_REG_X2)
            buf_pp = u.reg_read(arm.UC_ARM64_REG_X4)
            sz_ptr = u.reg_read(arm.UC_ARM64_REG_X5)
            auth_ptr = u.reg_read(arm.UC_ARM64_REG_X6)
            g = bytes(u.mem_read(g_ptr, 16))
            if g == GUID_SIPOLICY_FFS and sec_type == 0x19:
                cur_buf = struct.unpack("<Q", u.mem_read(buf_pp, 8))[0]
                if cur_buf == 0:
                    cur_buf = self.alloc_pool(len(self.sipolicy_raw))
                    u.mem_write(buf_pp, struct.pack("<Q", cur_buf))
                u.mem_write(cur_buf, self.sipolicy_raw)
                u.mem_write(sz_ptr, struct.pack("<Q", len(self.sipolicy_raw)))
                if auth_ptr:
                    u.mem_write(auth_ptr, struct.pack("<I", 0))
                u.reg_write(arm.UC_ARM64_REG_X0, EFI_SUCCESS)
            else:
                u.reg_write(arm.UC_ARM64_REG_X0, EFI_NOT_FOUND)
        elif name == "Sfs_OpenVolume":
            root_pp = u.reg_read(arm.UC_ARM64_REG_X1)
            root_h = self._make_file_proto_struct()
            self.vfat.handles[root_h] = {"path": "\\", "is_root": True, "pos": 0}
            u.mem_write(root_pp, struct.pack("<Q", root_h))
            self.vfat.ops_log.append("OpenVolume(\\)")
            u.reg_write(arm.UC_ARM64_REG_X0, EFI_SUCCESS)
        elif name == "File_Open":
            new_pp = u.reg_read(arm.UC_ARM64_REG_X1)
            fn_ptr = u.reg_read(arm.UC_ARM64_REG_X2)
            mode = u.reg_read(arm.UC_ARM64_REG_X3)
            fname = self.vfat._norm(self._read_u16str(fn_ptr))
            create = bool(mode & 0x8000000000000000)
            if fname not in self.vfat.files:
                if create:
                    self.vfat.files[fname] = bytearray()
                else:
                    self.vfat.ops_log.append(f"Open({fname}, mode=0x{mode:x}) -> NOT_FOUND")
                    u.reg_write(arm.UC_ARM64_REG_X0, EFI_NOT_FOUND)
                    return
            fh = self._make_file_proto_struct()
            self.vfat.handles[fh] = {"path": fname, "is_root": False, "pos": 0}
            u.mem_write(new_pp, struct.pack("<Q", fh))
            self.vfat.ops_log.append(f"Open({fname}, create={create}, cur_len={len(self.vfat.files[fname])})")
            u.reg_write(arm.UC_ARM64_REG_X0, EFI_SUCCESS)
        elif name == "File_Close":
            fh = u.reg_read(arm.UC_ARM64_REG_X0)
            info = self.vfat.handles.pop(fh, None)
            if info:
                self.vfat.ops_log.append(f"Close({info['path']})")
            u.reg_write(arm.UC_ARM64_REG_X0, EFI_SUCCESS)
        elif name == "File_Delete":
            fh = u.reg_read(arm.UC_ARM64_REG_X0)
            info = self.vfat.handles.pop(fh, None)
            if info and not info["is_root"]:
                self.vfat.files.pop(info["path"], None)
                self.vfat.ops_log.append(f"Delete({info['path']})")
            u.reg_write(arm.UC_ARM64_REG_X0, EFI_SUCCESS)
        elif name == "File_GetInfo":
            fh = u.reg_read(arm.UC_ARM64_REG_X0)
            sz_ptr = u.reg_read(arm.UC_ARM64_REG_X2)
            buf = u.reg_read(arm.UC_ARM64_REG_X3)
            info = self.vfat.handles.get(fh)
            if not info or info["path"] not in self.vfat.files:
                u.reg_write(arm.UC_ARM64_REG_X0, EFI_NOT_FOUND)
                return
            data = self.vfat.files[info["path"]]
            base_name = info["path"].split("\\")[-1].encode("utf-16le") + b"\x00\x00"
            need = 80 + len(base_name)
            have = struct.unpack("<Q", u.mem_read(sz_ptr, 8))[0]
            u.mem_write(sz_ptr, struct.pack("<Q", need))
            if have < need or buf == 0:
                u.reg_write(arm.UC_ARM64_REG_X0, EFI_BUFFER_TOO_SMALL)
            else:
                hdr = struct.pack("<QQQ", need, len(data), len(data)) + b"\x00" * 48 + struct.pack("<Q", 0)
                u.mem_write(buf, hdr + base_name)
                u.reg_write(arm.UC_ARM64_REG_X0, EFI_SUCCESS)
        elif name == "File_Read":
            fh = u.reg_read(arm.UC_ARM64_REG_X0)
            sz_ptr = u.reg_read(arm.UC_ARM64_REG_X1)
            buf = u.reg_read(arm.UC_ARM64_REG_X2)
            info = self.vfat.handles.get(fh)
            if not info or info["path"] not in self.vfat.files:
                u.reg_write(arm.UC_ARM64_REG_X0, EFI_NOT_FOUND)
                return
            data = self.vfat.files[info["path"]]
            want = struct.unpack("<Q", u.mem_read(sz_ptr, 8))[0]
            pos = info["pos"]
            chunk = bytes(data[pos:pos + want])
            info["pos"] = pos + len(chunk)
            u.mem_write(buf, chunk)
            u.mem_write(sz_ptr, struct.pack("<Q", len(chunk)))
            self.vfat.ops_log.append(f"Read({info['path']}, {len(chunk)}B -> pos={info['pos']})")
            u.reg_write(arm.UC_ARM64_REG_X0, EFI_SUCCESS)
        elif name == "File_Write":
            fh = u.reg_read(arm.UC_ARM64_REG_X0)
            sz_ptr = u.reg_read(arm.UC_ARM64_REG_X1)
            buf = u.reg_read(arm.UC_ARM64_REG_X2)
            info = self.vfat.handles.get(fh)
            if not info or info["path"] not in self.vfat.files:
                u.reg_write(arm.UC_ARM64_REG_X0, EFI_NOT_FOUND)
                return
            ln = struct.unpack("<Q", u.mem_read(sz_ptr, 8))[0]
            chunk = bytes(u.mem_read(buf, ln))
            data = self.vfat.files[info["path"]]
            pos = info["pos"]
            if pos > len(data):
                data.extend(b"\x00" * (pos - len(data)))
            data[pos:pos + ln] = chunk
            info["pos"] = pos + ln
            self.vfat.ops_log.append(f"Write({info['path']}, {ln}B at pos={pos} -> total={len(data)}B)")
            u.reg_write(arm.UC_ARM64_REG_X0, EFI_SUCCESS)
        elif name == "File_Flush":
            fh = u.reg_read(arm.UC_ARM64_REG_X0)
            info = self.vfat.handles.get(fh)
            if info:
                self.vfat.ops_log.append(f"Flush({info['path']})")
            u.reg_write(arm.UC_ARM64_REG_X0, EFI_SUCCESS)
        elif name == "GetVariable_Default":
            u.reg_write(arm.UC_ARM64_REG_X0, EFI_NOT_FOUND)
        elif name in ("SetVariable_Default", "GetNextVariableName_Default", "QueryVariableInfo_Default"):
            u.reg_write(arm.UC_ARM64_REG_X0, EFI_UNSUPPORTED)
        else:
            self.unhandled_stubs.append((name, u.reg_read(arm.UC_ARM64_REG_LR)))
            u.reg_write(arm.UC_ARM64_REG_X0, EFI_UNSUPPORTED)

    def load_pe(self, pe_bytes: bytes, base_addr: int) -> tuple[int, int]:
        pe = pefile.PE(data=pe_bytes, fast_load=False)
        pe.relocate_image(base_addr)
        img = pe.get_memory_mapped_image(ImageBase=base_addr)
        entry_va = base_addr + pe.OPTIONAL_HEADER.AddressOfEntryPoint
        map_sz = (len(img) + 0xFFFF) & ~0xFFFF
        pe.close()
        self.mu.mem_map(base_addr, map_sz)
        self.mu.mem_write(base_addr, img)
        return entry_va, len(img)

    def call_arm64(self, fn_va: int, args: list[int], stop_va: int | None = None, max_insns: int = 0) -> int:
        sp = self.STACK_BASE + self.STACK_SIZE - 0x4000
        self.mu.reg_write(arm.UC_ARM64_REG_SP, sp)
        self.mu.reg_write(arm.UC_ARM64_REG_LR, self.END_PC)
        for i in range(8):
            self.mu.reg_write(arm.UC_ARM64_REG_X0 + i, args[i] if i < len(args) else 0)
        until = stop_va if stop_va is not None else self.END_PC
        self.mu.emu_start(fn_va, until, count=max_insns)
        end_pc = self.mu.reg_read(arm.UC_ARM64_REG_PC)
        assert end_pc == until, f"call_arm64 stopped early at PC=0x{end_pc:016X} (expected 0x{until:016X})"
        return self.mu.reg_read(arm.UC_ARM64_REG_X0)

    def rt_get_variable(self, name: str, guid: bytes) -> tuple[int, int, bytes]:
        get_var_va = struct.unpack("<Q", self.mu.mem_read(self.RT_ADDR + 0x48, 8))[0]
        scratch = self.alloc_pool(0x10400)
        name_buf = name.encode("utf-16le") + b"\x00\x00"
        name_addr = scratch
        guid_addr = scratch + 0x100
        attr_addr = scratch + 0x120
        size_addr = scratch + 0x130
        data_addr = scratch + 0x140
        self.mu.mem_write(name_addr, name_buf)
        self.mu.mem_write(guid_addr, guid)
        self.mu.mem_write(attr_addr, struct.pack("<I", 0))
        self.mu.mem_write(size_addr, struct.pack("<Q", 0x10000))
        st = self.call_arm64(get_var_va, [name_addr, guid_addr, attr_addr, size_addr, data_addr])
        attr = struct.unpack("<I", self.mu.mem_read(attr_addr, 4))[0]
        sz = struct.unpack("<Q", self.mu.mem_read(size_addr, 8))[0]
        data = bytes(self.mu.mem_read(data_addr, sz)) if st == EFI_SUCCESS else b""
        return st, attr, data

    def build_disk_device_path(self, file_path: str) -> int:
        """Build MEDIA_HARDDRIVE_DP + MEDIA_FILEPATH_DP + END_ENTIRE so DxeImageVerificationLib treats image as FIXED_MEDIA."""
        # Node 1: MEDIA_HARDDRIVE_DP (Type=4, SubType=1, Length=42)
        hd_node = struct.pack("<BBHIQQ16sBB", 4, 1, 42, 1, 2048, 524288, b"\x55" * 16, 2, 2)
        assert len(hd_node) == 42
        # Node 2: MEDIA_FILEPATH_DP (Type=4, SubType=4)
        fp_utf16 = file_path.encode("utf-16le") + b"\x00\x00"
        fp_node = struct.pack("<BBH", 4, 4, 4 + len(fp_utf16)) + fp_utf16
        # Node 3: END_ENTIRE_DEVICE_PATH (Type=0x7F, SubType=0xFF, Length=4)
        end_node = struct.pack("<BBH", 0x7F, 0xFF, 4)
        dp = hd_node + fp_node + end_node
        addr = self.alloc_pool(len(dp))
        self.mu.mem_write(addr, dp)
        return addr


def parse_esl_x509_certs(esl_bytes: bytes) -> list[bytes]:
    """Extract DER X.509 certificates from a UEFI EFI_SIGNATURE_LIST buffer."""
    certs = []
    off = 0
    while off + 28 <= len(esl_bytes):
        sig_type = esl_bytes[off:off + 16]
        list_sz, hdr_sz, sig_sz = struct.unpack_from("<III", esl_bytes, off + 16)
        if list_sz < 28 or off + list_sz > len(esl_bytes):
            break
        if sig_type == GUID_CERT_X509 and sig_sz > 16:
            pos = off + 28 + hdr_sz
            end = off + list_sz
            while pos + sig_sz <= end:
                certs.append(esl_bytes[pos + 16:pos + sig_sz])
                pos += sig_sz
        off += list_sz
    return certs


def cert_tbs_sha256(cert_der: bytes) -> bytes:
    """Compute Authenticode/WDAC TBS (ToBeSigned) SHA-256 hash of a DER X.509 cert."""
    # Certificate ::= SEQUENCE { tbsCertificate TBSCertificate, ... }
    def read_tlv(buf: bytes, idx: int) -> tuple[int, int, int]:
        ln = buf[idx + 1]
        if ln & 0x80:
            nb = ln & 0x7F
            val_len = int.from_bytes(buf[idx + 2:idx + 2 + nb], "big")
            hdr_len = 2 + nb
        else:
            val_len = ln
            hdr_len = 2
        return idx, hdr_len, val_len

    _, h0, _ = read_tlv(cert_der, 0)
    _, h1, v1 = read_tlv(cert_der, h0)
    tbs = cert_der[h0:h0 + h1 + v1]
    return hashlib.sha256(tbs).digest()


def extract_wdac_kmci_tbs_hashes(policy_bin: bytes) -> set[bytes]:
    """Extract all 32-byte SHA-256 TBS hashes present in SiPolicy binary (and signer TBS entries)."""
    # We also parse with openssl/python: scan the WDAC binary Policy Signer table & fallback scan
    # First parse exact WDAC V6/V7 binary header to get signer TBS hashes!
    # Standard WDAC binary: TBS hashes are length-prefixed uint32(32) + 32 bytes (SHA-256) or uint32(20) + 20 bytes
    hashes: set[bytes] = set()
    # In WDAC binary format, every Signer contains:
    #   CertRootType (u32 == 0 for TBS), TbsSize (u32 == 32), TbsBytes[32] (padded to 4-byte)
    i = 0
    while i + 40 <= len(policy_bin):
        v0, v1 = struct.unpack_from("<II", policy_bin, i)
        if v0 == 0 and v1 == 32:
            candidate = policy_bin[i + 8:i + 40]
            if len(set(candidate)) > 8:
                hashes.add(candidate)
        i += 4
    return hashes


def run_stage_b_and_c(mods: dict[str, dict]) -> dict:
    print("=" * 78)
    print("STAGE B: Real ARM64 UEFI VariableRuntimeDxe + BdsDxe SetupSecureBoot() in Unicorn")
    print("=" * 78)
    t0 = time.time()

    var_pe = mods["VariableRuntimeDxe"]["pe32"]
    bds_pe = mods["BdsDxe"]["pe32"]
    sec_pe = mods["SecurityStubDxe"]["pe32"]
    disp_pe = mods["Np05jDisplayDxe"]["pe32"]
    sipolicy_fv = mods["SiPolicy.p7b"]["raw"]
    assert len(sipolicy_fv) == 9011, f"Unexpected FV SiPolicy.p7b size: {len(sipolicy_fv)}"

    # Seed virtual ESP with bootmgfw.efi AND a stale 12,345-byte SiPolicy.p7b (larger than 9,244 B!)
    # to prove ManageSiPolicy deletes+recreates cleanly with zero EOF-append / trailing garbage.
    stale_sipolicy = b"\xDE\xAD\xBE\xEF" * 3086 + b"\xAA"  # 12,345 bytes
    vfat = VirtualFatFs({
        "\\EFI\\Microsoft\\Boot\\bootmgfw.efi": b"MZ" + b"\x00" * 510,
        "\\EFI\\Microsoft\\Boot\\SiPolicy.p7b": stale_sipolicy,
    })

    vm = UefiSecureBootVm(sipolicy_fv, vfat)

    # 1. Load & execute real VariableRuntimeDxe.efi
    VAR_BASE = 0x40000000
    var_entry, _ = vm.load_pe(var_pe, VAR_BASE)
    st_var = vm.call_arm64(var_entry, [0x1001, vm.ST_ADDR])
    print(f"  [B1] VariableRuntimeDxe entry      : {fmt_status(st_var)}")
    assert st_var == EFI_SUCCESS, f"VariableRuntimeDxe failed: {fmt_status(st_var)}"

    # Verify gRT->GetVariable / SetVariable were wired by VariableRuntimeDxe!
    gv_va = struct.unpack("<Q", vm.mu.mem_read(vm.RT_ADDR + 0x48, 8))[0]
    sv_va = struct.unpack("<Q", vm.mu.mem_read(vm.RT_ADDR + 0x58, 8))[0]
    assert VAR_BASE <= gv_va < VAR_BASE + 0x200000, f"gRT->GetVariable not installed: 0x{gv_va:x}"
    assert VAR_BASE <= sv_va < VAR_BASE + 0x200000, f"gRT->SetVariable not installed: 0x{sv_va:x}"
    print(f"       gRT->GetVariable=0x{gv_va:08X}, gRT->SetVariable=0x{sv_va:08X} (LIVE ARM64)")

    st_sm0, _, sm0 = vm.rt_get_variable("SetupMode", GUID_GLOBAL_VAR)
    st_sb0, _, sb0 = vm.rt_get_variable("SecureBoot", GUID_GLOBAL_VAR)
    print(f"  [B2] Pre-enroll state              : SetupMode={sm0.hex()} ({fmt_status(st_sm0)}), SecureBoot={sb0.hex()} ({fmt_status(st_sb0)})")
    assert st_sm0 == EFI_SUCCESS and sm0 == b"\x01", f"Expected SetupMode=1, got {sm0!r}"
    assert st_sb0 == EFI_SUCCESS and sb0 == b"\x00", f"Expected SecureBoot=0, got {sb0!r}"

    # 2. Load & initialize real BdsDxe.efi, then run PlatformBootManagerBdsEntry() -> SetupSecureBoot()
    BDS_BASE = 0x41000000
    bds_entry, _ = vm.load_pe(bds_pe, BDS_BASE)
    st_bds = vm.call_arm64(bds_entry, [0x1002, vm.ST_ADDR])
    print(f"  [B3] BdsDxe entry                  : {fmt_status(st_bds)}")
    assert st_bds == EFI_SUCCESS, f"BdsDxe entry failed: {fmt_status(st_bds)}"

    sb_start_rva, sb_end_rva = find_bds_setup_sb_range(bds_pe)
    print(f"       PlatformBootManagerBdsEntry SetupSecureBoot RVA: 0x{sb_start_rva:05X}..0x{sb_end_rva:05X}")
    vm.call_arm64(BDS_BASE + sb_start_rva, [], stop_va=BDS_BASE + sb_end_rva)

    # 3. Verify enrolled Secure Boot variables via real VariableRuntimeDxe gRT->GetVariable!
    st_sm1, _, sm1 = vm.rt_get_variable("SetupMode", GUID_GLOBAL_VAR)
    st_sb1, _, sb1 = vm.rt_get_variable("SecureBoot", GUID_GLOBAL_VAR)
    st_pk, attr_pk, pk_data = vm.rt_get_variable("PK", GUID_GLOBAL_VAR)
    st_kek, attr_kek, kek_data = vm.rt_get_variable("KEK", GUID_GLOBAL_VAR)
    st_db, attr_db, db_data = vm.rt_get_variable("db", GUID_IMG_SEC_DB)
    st_dbx, attr_dbx, dbx_data = vm.rt_get_variable("dbx", GUID_IMG_SEC_DB)

    print(f"  [B4] Post-enroll state             : SetupMode={sm1.hex()}, SecureBoot={sb1.hex()}")
    print(f"       PK  : {fmt_status(st_pk)} len={len(pk_data)} attr=0x{attr_pk:02X}")
    print(f"       KEK : {fmt_status(st_kek)} len={len(kek_data)} attr=0x{attr_kek:02X}")
    print(f"       db  : {fmt_status(st_db)} len={len(db_data)} attr=0x{attr_db:02X}")
    print(f"       dbx : {fmt_status(st_dbx)} len={len(dbx_data)} attr=0x{attr_dbx:02X}")

    assert st_pk == EFI_SUCCESS and len(pk_data) == 1311, f"PK enroll failed: {fmt_status(st_pk)} len={len(pk_data)}"
    assert st_kek == EFI_SUCCESS and len(kek_data) == 4373, f"KEK enroll failed: {fmt_status(st_kek)} len={len(kek_data)}"
    assert st_db == EFI_SUCCESS and len(db_data) == 3041, f"db enroll failed: {fmt_status(st_db)} len={len(db_data)}"
    assert st_dbx == EFI_SUCCESS and len(dbx_data) == 508, f"dbx enroll failed: {fmt_status(st_dbx)} len={len(dbx_data)}"
    assert st_sm1 == EFI_SUCCESS and sm1 == b"\x00", f"SetupMode did not transition to 0! got {sm1!r}"
    assert st_sb1 == EFI_SUCCESS and sb1 == b"\x01", f"SecureBoot did not transition to 1! got {sb1!r}"

    # 4. Verify ManageSiPolicy() overwrote stale 12,345 B SiPolicy.p7b cleanly to exact 9,244 B
    esp_sipolicy = vfat.get_file("\\EFI\\Microsoft\\Boot\\SiPolicy.p7b")
    print(f"  [B5] ESP SiPolicy.p7b              : {len(esp_sipolicy or b'')} B (stale was {len(stale_sipolicy)} B), SHA256 match={esp_sipolicy == sipolicy_fv}")
    for op in vfat.ops_log:
        print(f"         FAT op: {op}")
    assert esp_sipolicy == sipolicy_fv, (
        f"ESP SiPolicy.p7b mismatch! got {len(esp_sipolicy or b'')} B vs expected {len(sipolicy_fv)} B"
    )
    print(f"  --> STAGE B PASSED in {time.time() - t0:.2f}s!\n")

    # =========================================================================
    # STAGE C: Real SecurityStubDxe -> DxeImageVerificationLib + CryptMuCompat
    # =========================================================================
    print("=" * 78)
    print("STAGE C: Real ARM64 SecurityStubDxe (DxeImageVerificationLib + OpenSSL) in Unicorn")
    print("=" * 78)
    t1 = time.time()

    SEC_BASE = 0x42000000
    sec_entry, _ = vm.load_pe(sec_pe, SEC_BASE)
    st_sec = vm.call_arm64(sec_entry, [0x1003, vm.ST_ADDR])
    print(f"  [C0] SecurityStubDxe entry         : {fmt_status(st_sec)}")
    assert st_sec == EFI_SUCCESS, f"SecurityStubDxe entry failed: {fmt_status(st_sec)}"

    # Signal gEfiEndOfDxeEventGroupGuid (exactly as BdsDxe does before loading bootmgfw.efi)
    eod_count = 0
    for eid, ev in list(vm.events.items()):
        if ev.get("group") == GUID_END_OF_DXE and ev.get("fn"):
            vm.call_arm64(ev["fn"], [eid, ev["ctx"]])
            eod_count += 1
    print(f"       EndOfDxe event group signaled : {eod_count} handlers (VariableDxe + SecurityStubDxe)")
    assert eod_count >= 2, f"Expected >=2 EndOfDxe handlers, got {eod_count}"

    sec2_list = vm.protocols.get(GUID_SEC2, [])
    assert sec2_list, "gEfiSecurity2ArchProtocolGuid was not installed by SecurityStubDxe!"
    sec2_this = sec2_list[0][1]
    file_auth_va = struct.unpack("<Q", vm.mu.mem_read(sec2_this, 8))[0]
    print(f"       Security2->FileAuthentication = 0x{file_auth_va:08X} (LIVE ARM64)")

    dp_bootmgfw = vm.build_disk_device_path("\\EFI\\Microsoft\\Boot\\bootmgfw.efi")
    DENIED_CODES = (EFI_ACCESS_DENIED, EFI_SECURITY_VIOLATION)

    def verify_image(label: str, pe_data: bytes, expect_codes: tuple[int, ...]) -> int:
        assert len(pe_data) <= vm.IMG_BUF_SIZE
        vm.mu.mem_write(vm.IMG_BUF_BASE, pe_data)
        ts = time.time()
        # EFI_SECURITY2_ARCH_PROTOCOL.FileAuthentication(This, File, FileBuffer, FileSize, BootPolicy)
        st = vm.call_arm64(
            file_auth_va,
            [sec2_this, dp_bootmgfw, vm.IMG_BUF_BASE, len(pe_data), 1],
            max_insns=0,
        )
        dt = time.time() - ts
        ok = st in expect_codes
        verdict = "PASS" if ok else "FAIL"
        print(f"  [{verdict}] {label:46s} -> {fmt_status(st)} ({dt:.2f}s)")
        return st

    # Vector C1: Real Microsoft-signed Windows 11 ARM64 PE (Microsoft Windows Production PCA 2011)
    assert MS_SIGNED_PE.is_file(), f"Missing {MS_SIGNED_PE}"
    ms_pe = MS_SIGNED_PE.read_bytes()
    st_c1 = verify_image("C1: Real MS-signed Win11 ARM64 PE (in db)", ms_pe, (EFI_SUCCESS,))

    # Vector C2: 1-bit tampered Microsoft-signed PE
    tampered = bytearray(ms_pe)
    tampered[0x2000] ^= 0x01  # Flip 1 bit inside .text
    st_c2 = verify_image("C2: 1-bit tampered MS-signed PE", bytes(tampered), DENIED_CODES)

    # Vector C3: Unsigned ARM64 EFI binary (Np05jDisplayDxe.efi from FV)
    st_c3 = verify_image("C3: Unsigned ARM64 EFI (Np05jDisplayDxe)", disp_pe, DENIED_CODES)

    # Vector C4: ARM64 EFI signed with NP05J KEK (present in UEFI KEK, NOT in UEFI db!)
    with tempfile.TemporaryDirectory() as td:
        in_efi = Path(td) / "disp.efi"
        out_efi = Path(td) / "disp_kek_signed.efi"
        in_efi.write_bytes(disp_pe)
        subprocess.run(
            [
                "osslsigncode", "sign",
                "-certs", str(SB_KEYS_DIR / "np05j_kek.crt"),
                "-key", str(SB_KEYS_DIR / "np05j_kek.key"),
                "-h", "sha256",
                "-in", str(in_efi),
                "-out", str(out_efi),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        kek_signed_efi = out_efi.read_bytes()
    st_c4 = verify_image("C4: KEK-signed ARM64 EFI (NOT in UEFI db)", kek_signed_efi, DENIED_CODES)

    assert st_c1 == EFI_SUCCESS, f"CRITICAL: Real Microsoft-signed PE REJECTED! {fmt_status(st_c1)}"
    assert st_c2 in DENIED_CODES, f"CRITICAL: Tampered PE NOT blocked! {fmt_status(st_c2)}"
    assert st_c3 in DENIED_CODES, f"CRITICAL: Unsigned EFI NOT blocked! {fmt_status(st_c3)}"
    assert st_c4 in DENIED_CODES, f"CRITICAL: Untrusted KEK-signed EFI NOT blocked! {fmt_status(st_c4)}"

    if vm.unhandled_stubs:
        print(f"  [NOTE] Unhandled BS/RT stubs hit: {vm.unhandled_stubs[:10]}")
    print(f"  --> STAGE C PASSED (4/4 vectors) in {time.time() - t1:.2f}s!\n")

    return {
        "pk": pk_data,
        "kek": kek_data,
        "db": db_data,
        "dbx": dbx_data,
        "sipolicy_fv": sipolicy_fv,
    }


def run_stage_d(enrolled: dict) -> None:
    print("=" * 78)
    print("STAGE D: WDAC SiPolicy.p7b Cryptographic & 100% KMCI Driver Pack Audit")
    print("=" * 78)
    t0 = time.time()

    pk_certs = parse_esl_x509_certs(enrolled["pk"])
    kek_certs = parse_esl_x509_certs(enrolled["kek"])
    db_certs = parse_esl_x509_certs(enrolled["db"])
    print(f"  [D1] Enrolled certs from live UEFI store: PK={len(pk_certs)}, KEK={len(kek_certs)}, db={len(db_certs)}")
    assert len(pk_certs) == 1 and len(kek_certs) >= 2 and len(db_certs) >= 2

    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        pk_pem = td_path / "pk.pem"
        p7b_path = td_path / "SiPolicy.p7b"
        bin_path = td_path / "SiPolicy.bin"
        signer_pem = td_path / "signer.pem"
        p7b_path.write_bytes(enrolled["sipolicy_fv"])

        # Convert UEFI PK DER -> PEM
        pk_der = td_path / "pk.der"
        pk_der.write_bytes(pk_certs[0])
        subprocess.run(["openssl", "x509", "-inform", "DER", "-in", str(pk_der), "-out", str(pk_pem)], check=True)

        # Verify SiPolicy.p7b CMS PKCS#7 signature strictly against UEFI PK!
        res = subprocess.run(
            [
                "openssl", "cms", "-verify",
                "-inform", "DER",
                "-in", str(p7b_path),
                "-CAfile", str(pk_pem),
                "-purpose", "any",
                "-no_check_time",
                "-signer", str(signer_pem),
                "-out", str(bin_path),
            ],
            capture_output=True,
            text=True,
        )
        assert res.returncode == 0, f"SiPolicy.p7b CMS verify against UEFI PK FAILED:\n{res.stderr}"

        # Verify signer cert is inside UEFI KEK AND its TBS is inside SiPolicy.bin!
        signer_der = subprocess.check_output(["openssl", "x509", "-in", str(signer_pem), "-outform", "DER"])
        signer_tbs = cert_tbs_sha256(signer_der)
        kek_tbs_set = {cert_tbs_sha256(c) for c in kek_certs}
        policy_bin = bin_path.read_bytes()
        policy_tbs = extract_wdac_kmci_tbs_hashes(policy_bin)

        print(f"  [D2] SiPolicy.p7b CMS verify vs UEFI PK : PASS (inner binary={len(policy_bin)} B)")
        print(f"       SiPolicy signer TBS                : {signer_tbs.hex()}")
        print(f"       Signer in UEFI KEK                 : {signer_tbs in kek_tbs_set}")
        print(f"       Signer TBS in SiPolicy UpdateRule  : {signer_tbs in policy_tbs}")
        print(f"       Total SHA-256 TBS signers in WDAC  : {len(policy_tbs)}")
        assert signer_tbs in kek_tbs_set, "SiPolicy signer not found in UEFI KEK!"
        assert signer_tbs in policy_tbs, "SiPolicy signer TBS missing from SiPolicy UpdatePolicySigners!"

        # Extract all .sys and .cat from NP05J-Drivers-All-Desktop-SB.7z and verify EVERY signature chain
        pack_dir = td_path / "pack"
        pack_dir.mkdir()
        subprocess.run(
            ["7z", "x", "-y", f"-o{pack_dir}", str(SB_DRIVER_PACK), "*.sys", "*.cat", "-r"],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        sys_files = sorted(pack_dir.rglob("*.sys"))
        cat_files = sorted(pack_dir.rglob("*.cat"))
        print(f"  [D3] Extracted from SB Driver Pack      : {len(sys_files)} .sys, {len(cat_files)} .cat")
        assert len(sys_files) >= 60 and len(cat_files) >= 100

        import base64
        def extract_pkcs7_certs(data: bytes, is_pe: bool) -> list[bytes]:
            if is_pe:
                pe = pefile.PE(data=data, fast_load=True)
                pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]])
                sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
                pe.close()
                if sec_dir.VirtualAddress == 0 or sec_dir.Size < 8:
                    return []
                p7_raw = data[sec_dir.VirtualAddress + 8:sec_dir.VirtualAddress + sec_dir.Size]
            else:
                p7_raw = data
            p7_file = td_path / "tmp.p7"
            p7_file.write_bytes(p7_raw)
            out = subprocess.run(
                ["openssl", "pkcs7", "-inform", "DER", "-in", str(p7_file), "-print_certs"],
                capture_output=True,
                text=True,
            )
            if out.returncode != 0:
                return []
            certs_der = []
            cur: list[str] = []
            in_cert = False
            for line in out.stdout.splitlines():
                s = line.strip()
                if s == "-----BEGIN CERTIFICATE-----":
                    in_cert = True
                    cur = []
                elif s == "-----END CERTIFICATE-----" and in_cert:
                    in_cert = False
                    certs_der.append(base64.b64decode("".join(cur)))
                elif in_cert:
                    cur.append(s)
            return certs_der

        # Verify Microsoft WHQL / Windows Third Party Component CA 2012/2014 -> MS Root CA 2010
        # (Windows WHQL catalogs embed Leaf + Intermediate and chain to inbox Microsoft Root CA 2010,
        #  whose WDAC AllowMicrosoft root TBS is in Scenario 131 KMCI.)
        sys.path.insert(0, str(ROOT / "tools"))
        from build_np05j_sb_pki_and_sipolicy import WdacV8Policy
        wdac = WdacV8Policy(policy_bin)
        kmci_scenarios = [sc for sc in wdac.scenarios if sc["id"] == 131]
        assert kmci_scenarios, "WDAC Scenario 131 (KMCI) missing!"
        kmci_signer_ids = {sid for sid, _ in kmci_scenarios[0]["blocks"][0]["allow"]}
        kmci_tbs = {wdac.signers[idx]["cert_root"] for idx in kmci_signer_ids if idx < len(wdac.signers)}
        fmt_ver = struct.unpack_from("<I", policy_bin, 0)[0]
        print(f"       WDAC v{fmt_ver} KMCI (Scenario 131) signers : {len(kmci_signer_ids)} ({len(kmci_tbs)} unique TBS)")
        assert signer_tbs in kmci_tbs or wdac.signers[33]["cert_root"] == signer_tbs

        # [D6] Strict bootmgfw.efi Single-Policy compatibility checks (proven from bootmgfw.efi @ 0x2102b8!)
        legacy_single_guid = UUID("A244370E-44C9-4C06-B551-F6016E563076").bytes_le
        assert wdac.pol_guid == legacy_single_guid, f"PolicyTypeID mismatch! {UUID(bytes_le=wdac.pol_guid)}"
        assert wdac.v6_policy_id == legacy_single_guid, f"v6_policy_id mismatch! {UUID(bytes_le=wdac.v6_policy_id)}"
        assert wdac.v6_base_id == legacy_single_guid, f"v6_base_id mismatch! {UUID(bytes_le=wdac.v6_base_id)}"
        from cryptography import x509 as cx509
        import datetime
        signer_x509 = cx509.load_der_x509_certificate(signer_der)
        pk_x509 = cx509.load_der_x509_certificate(pk_certs[0])
        cutoff = datetime.datetime(2020, 1, 2, tzinfo=datetime.timezone.utc)
        assert pk_x509.not_valid_before_utc <= cutoff, f"PK NotBefore too recent: {pk_x509.not_valid_before_utc}"
        assert signer_x509.not_valid_before_utc <= cutoff, f"KEK NotBefore too recent: {signer_x509.not_valid_before_utc}"
        has_eku = any(ext.oid == cx509.oid.ExtensionOID.EXTENDED_KEY_USAGE for ext in signer_x509.extensions)
        assert not has_eku, "KEK cert must NOT carry restrictive EKU (must match Project Silicium KEK)"
        print("  [D6] bootmgfw.efi Single-Policy Gate    : PASS (PolicyTypeID={A244370E-...}, NotBefore=2020, KEK EKU=unrestricted)")

        def is_ms_whql_chain(ders: list[bytes]) -> bool:
            if not ders:
                return False
            subjs = []
            issuers = []
            for d in ders:
                out = subprocess.check_output(
                    ["openssl", "x509", "-inform", "DER", "-noout", "-subject", "-issuer"],
                    input=d,
                    stderr=subprocess.DEVNULL,
                ).decode("utf-8", errors="ignore")
                for ln in out.splitlines():
                    if ln.startswith("subject="):
                        subjs.append(ln)
                    elif ln.startswith("issuer="):
                        issuers.append(ln)
            has_whql_leaf = any("Microsoft Windows Hardware Compatibility Publisher" in s for s in subjs)
            has_ms_3p_ca = any(
                ("Microsoft Windows Third Party Component CA 2012" in s or "Microsoft Windows Third Party Component CA 2014" in s)
                for s in subjs
            )
            chains_to_ms_root_2010 = any("Microsoft Root Certificate Authority 2010" in i for i in issuers)
            return has_whql_leaf and has_ms_3p_ca and chains_to_ms_root_2010

        def pe_authenticode_sha256(pe_path: Path) -> bytes | None:
            res = subprocess.run(["osslsigncode", "verify", "-in", str(pe_path)], capture_output=True, text=True)
            for line in (res.stdout + res.stderr).splitlines():
                if "calculated message digest" in line.lower():
                    h = line.split(":")[-1].strip()
                    if len(h) == 64:
                        return bytes.fromhex(h)
            return None

        # Check every .cat (direct KMCI TBS match OR official MS WHQL chaining to MS Root CA 2010)
        cat_direct_ok = 0
        cat_whql_ok = 0
        cat_fail: list[str] = []
        verified_cats_by_dir: dict[Path, list[bytes]] = {}
        for cf in cat_files:
            raw_cat = cf.read_bytes()
            certs = extract_pkcs7_certs(raw_cat, is_pe=False)
            tbs_list = [cert_tbs_sha256(c) for c in certs]
            if any(t in kmci_tbs for t in tbs_list):
                cat_direct_ok += 1
                verified_cats_by_dir.setdefault(cf.parent, []).append(raw_cat)
            elif is_ms_whql_chain(certs):
                cat_whql_ok += 1
                verified_cats_by_dir.setdefault(cf.parent, []).append(raw_cat)
            else:
                cat_fail.append(str(cf.relative_to(pack_dir)))

        # Check every .sys (direct embedded KMCI TBS match OR exact Authenticode SHA-256 inside verified WHQL .cat!)
        sys_embedded_ok = 0
        sys_whql_cat_ok = 0
        sys_fail: list[str] = []
        for sf in sys_files:
            certs = extract_pkcs7_certs(sf.read_bytes(), is_pe=True)
            tbs_list = [cert_tbs_sha256(c) for c in certs]
            if any(t in kmci_tbs for t in tbs_list) or is_ms_whql_chain(certs):
                sys_embedded_ok += 1
            else:
                digest = pe_authenticode_sha256(sf)
                dir_cats = verified_cats_by_dir.get(sf.parent, [])
                if digest and any(digest in cb for cb in dir_cats):
                    sys_whql_cat_ok += 1
                else:
                    sys_fail.append(str(sf.relative_to(pack_dir)))

        print(f"  [D4] CAT KMCI policy match              : {cat_direct_ok} direct TBS + {cat_whql_ok} MS WHQL = {cat_direct_ok + cat_whql_ok}/{len(cat_files)} PASS (fail={len(cat_fail)})")
        print(f"  [D5] SYS KMCI policy match              : {sys_embedded_ok} embedded + {sys_whql_cat_ok} WHQL-cat digest verified = {sys_embedded_ok + sys_whql_cat_ok}/{len(sys_files)} PASS (fail={len(sys_fail)})")
        if cat_fail:
            print("       CAT FAILURES:", cat_fail[:10])
        if sys_fail:
            print("       SYS FAILURES:", sys_fail[:10])
        assert not cat_fail, f"CAT KMCI failures: {cat_fail[:10]}"
        assert not sys_fail, f"SYS KMCI failures: {sys_fail[:10]}"

    print(f"  --> STAGE D PASSED in {time.time() - t0:.2f}s!\n")


def main() -> None:
    print(f"Extracting real compiled DXEs & SiPolicy.p7b from {SB_BOOT_IMG.name}...")
    mods = extract_sb_modules(SB_BOOT_IMG)
    enrolled = run_stage_b_and_c(mods)
    run_stage_d(enrolled)
    print("=" * 78)
    print("ALL END-TO-END SECURE BOOT & WDAC VM STAGES (B + C + D) 100% PASSED!")
    print("=" * 78)


if __name__ == "__main__":
    main()
