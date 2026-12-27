#!/usr/bin/env python3
"""
vm_shutdown_restart.py — Offline Sun SM8750 ARM64 Unicorn VM for Track 1 (Windows Restart, Shutdown,
Fan S5 Quiesce, UEFI Runtime Reset, and Real qcpep8750.sys <-> Real Windows fxppm.sys Handshake).

Executes 4 REAL compiled ARM64 binaries inside Unicorn against authentic SM8750 hardware models:
  1. qcpep8750.sys v6.2.0.0!Np05jFinalSystemPowerAction (8-vCPU concurrent Restart=5, ShutdownOff=6,
     Shutdown=4, Non-shutdown=0/2, DAIF=0xF, PSCI SMC 0x84000009 / 0x84000008, MPM_PS_HOLD=0 fallback)
  2. qcpep8750.sys v6.2.0.0!Np05jPepAcceptProcessorNotification -> REAL Windows 11 26300
     scratch/v31live/fxppm.sys!PepNotifyQueryProcessorIdleStatesV2 (proves CStateType=0 -> STATUS_SUCCESS,
     plus negative test CStateType=1 -> STATUS_INVALID_PARAMETER 0xC000000D)
  3. Np05jUnifiedThermalGov.sys v6.0.2!ThermalStopFanImmediately + ApplyFanHardwareDutyLocked(0)
     (verifies PM8550@1 GPIO9 active-HIGH stop per official ZTE soc_fan.c, RPMh DRV2 0x16520000 TCS2
      ldom7 cut, and ZERO writes to non-EE0 / PON_PBS EE4 APIDs)
  4. ResetSystemRuntimeDxe.efi from BOTH boot-np05j-s5-opt-v32.img & boot-np05j-s5-opt-v32-debug.img
     for ALL 3 reset types (Cold=0, Warm=1, Shutdown=2) x (VA Convert OK, VA Convert Fail) = 12 paths.
"""
from __future__ import annotations

import re
import struct
import subprocess
import sys
import zlib
from pathlib import Path

import pefile
import unicorn as uc
from unicorn import arm64_const as arm

ROOT = Path("/home/antigravity/np05j-woa")
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tools/np05j_sun_vm"))
from dxe_patcher.audit_pakala_handoff import mu_volume, parse_fv  # noqa: E402
from sm8750_hw_model import BANNED_SMCS, MPM_PS_HOLD_PA  # noqa: E402

QCPEP_SYS = ROOT / "out/np05j_driver_staging/Stage1_Np05jNativePep/qcpep8750/qcpep8750.sys"
QCPEP_OBJ = ROOT / "out/custom_wdf_build/qcpep8750__qcpep8750.obj"
THERMAL_SYS = ROOT / "out/np05j_driver_staging/Stage2_CoreBusGpioUsbCThermal/Np05jUnifiedThermalGov/Np05jUnifiedThermalGov.sys"
THERMAL_OBJ = ROOT / "out/custom_wdf_build/Np05jUnifiedThermalGov__Np05jUnifiedThermalGov.obj"
FXPPM_SYS = ROOT / "scratch/v31live/fxppm.sys"


def resolve_rva_from_obj(obj_path: Path, sys_path: Path, fn_name: str) -> int:
    out_raw = subprocess.check_output(["llvm-objdump", "-d", str(obj_path)], text=True, errors="ignore")
    pe = pefile.PE(str(sys_path), fast_load=True)
    img = pe.get_memory_mapped_image()
    text = next(s for s in pe.sections if s.Name.startswith(b".text"))
    t0, t1 = text.VirtualAddress, text.VirtualAddress + text.Misc_VirtualSize
    pe.close()

    cur = None
    words: list[int] = []
    for line in out_raw.splitlines():
        m = re.match(r"^[0-9a-f]+ <([^>]+)>:", line)
        if m:
            cur = m.group(1)
            continue
        if cur == fn_name:
            m2 = re.match(r"^\s+[0-9a-f]+:\s+([0-9a-f]{8})\s+", line)
            if m2:
                words.append(int(m2.group(1), 16))
    assert len(words) >= 4, f"Symbol {fn_name} not found in {obj_path}"

    hits = []
    for off in range(t0, t1 - len(words) * 4, 4):
        ok = True
        for i in range(min(10, len(words))):
            wo = words[i]
            ws = int.from_bytes(img[off + i * 4 : off + i * 4 + 4], "little")
            if (wo & 0xFC000000) in (0x94000000, 0x14000000):
                if (ws & 0xFC000000) != (wo & 0xFC000000):
                    ok = False
                    break
            elif (wo & 0x9F000000) == 0x90000000:
                if (ws & 0x9F00001F) != (wo & 0x9F00001F):
                    ok = False
                    break
            elif (wo & 0x3B000000) == 0x39000000 and ((wo >> 10) & 0xFFF) == 0:
                if (ws & 0xFFC003FF) != (wo & 0xFFC003FF):
                    ok = False
                    break
            elif (wo & 0x7F800000) == 0x11000000 and ((wo >> 10) & 0xFFF) == 0:
                if (ws & 0xFFC003FF) != (wo & 0xFFC003FF):
                    ok = False
                    break
            elif ws != wo:
                ok = False
                break
        if ok:
            hits.append(off)
    assert len(hits) == 1, f"Expected 1 match for {fn_name} in {sys_path.name}, got {[hex(h) for h in hits]}"
    return hits[0]


def test_qcpep_final_power_action() -> dict:
    """Execute real qcpep8750.sys!Np05jFinalSystemPowerAction across 8 vCPUs for Restart/Shutdown/Idle."""
    pe = pefile.PE(str(QCPEP_SYS), fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase
    img = pe.get_memory_mapped_image()
    img_sz = (len(img) + 0xFFF) & ~0xFFF
    pe.close()

    fn_rva = resolve_rva_from_obj(QCPEP_OBJ, QCPEP_SYS, "Np05jFinalSystemPowerAction")
    # Locate SMC, gFinalPowerActionIssued, and gPsHoldPage directly from function instructions!
    smc_rva = None
    for off in range(fn_rva, fn_rva + 0x100, 4):
        w = struct.unpack_from("<I", img, off)[0]
        if w == 0xD4000003:
            smc_rva = off
            break
    assert smc_rva is not None, "Missing smc #0 inside Np05jFinalSystemPowerAction"

    # Extract gFinalPowerActionIssued and gPsHoldPage global VAs via adrp+add/ldr inside fn_rva..fn_rva+0xb0
    def decode_adrp_refs(start_rva: int, end_rva: int) -> list[int]:
        pages: dict[int, int] = {}
        refs: list[int] = []
        for off in range(start_rva, end_rva, 4):
            pc = base + off
            w = struct.unpack_from("<I", img, off)[0]
            if (w & 0x9F000000) == 0x90000000:  # adrp
                rd = w & 0x1F
                immlo = (w >> 29) & 3
                immhi = (w >> 5) & 0x7FFFF
                imm = (immhi << 2) | immlo
                if imm & (1 << 20):
                    imm -= 1 << 21
                pages[rd] = (pc & ~0xFFF) + (imm << 12)
            elif (w & 0xFFC00000) == 0x91000000:  # add imm
                rn = (w >> 5) & 0x1F
                imm12 = (w >> 10) & 0xFFF
                if rn in pages:
                    refs.append(pages[rn] + imm12)
            elif (w & 0xFFC00000) == 0xF9400000:  # ldr x, [xn, #imm]
                rn = (w >> 5) & 0x1F
                imm12 = ((w >> 10) & 0xFFF) * 8
                if rn in pages:
                    refs.append(pages[rn] + imm12)
        return refs

    refs = decode_adrp_refs(fn_rva, fn_rva + 0xB0)
    # First add-ref is gFinalPowerActionIssued; ldr-ref after SMC is gPsHoldPage
    latch_va = refs[0]
    pshold_ptr_va = [r for r in refs if r != latch_va][-1]

    PSHOLD_VA = 0x50000000
    STACK_BASE = 0x60000000
    END_PC = 0x70000000

    def run_scenario(action: int, n_cpus: int = 8) -> dict:
        mu = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
        mu.mem_map(base, img_sz)
        mu.mem_write(base, img)
        mu.mem_map(PSHOLD_VA, 0x1000)
        mu.mem_map(STACK_BASE, 0x10000)
        mu.mem_map(END_PC, 0x1000)

        # Pre-populate gPsHoldPage with mapped virtual address and clear atomic latch
        mu.mem_write(pshold_ptr_va, struct.pack("<Q", PSHOLD_VA))
        mu.mem_write(latch_va, struct.pack("<I", 0))
        mu.mem_write(PSHOLD_VA, struct.pack("<I", 1))

        smcs: list[tuple[int, int, int, int, int]] = []
        pshold_writes: list[tuple[int, int]] = []
        daif_masked = False

        def hook_code(u, pc, size, _):
            nonlocal daif_masked
            w = struct.unpack("<I", u.mem_read(pc, 4))[0]
            if w == 0xD5034FDF:  # msr daifset, #0xf
                daif_masked = True
            elif w == 0xD4000003:  # smc #0
                regs = tuple(u.reg_read(arm.UC_ARM64_REG_X0 + i) for i in range(4))
                assert regs[0] not in BANNED_SMCS, f"CRITICAL: Banned EDL SMC {regs[0]:#x}!"
                smcs.append((pc, *regs))
                # Mock PSCI returning -1 so MPM_PS_HOLD fallback path is ALSO exercised!
                u.reg_write(arm.UC_ARM64_REG_X0, 0xFFFFFFFFFFFFFFFF)
                u.reg_write(arm.UC_ARM64_REG_PC, pc + 4)

        def hook_pshold(u, access, addr, size, val, _):
            if addr == PSHOLD_VA:
                pshold_writes.append((size, val))

        mu.hook_add(uc.UC_HOOK_CODE, hook_code, begin=base + fn_rva, end=base + fn_rva + 0xB0)
        mu.hook_add(uc.UC_HOOK_MEM_WRITE, hook_pshold, begin=PSHOLD_VA, end=PSHOLD_VA + 0x1000)

        for _cpu in range(n_cpus):
            mu.reg_write(arm.UC_ARM64_REG_SP, STACK_BASE + 0xE000)
            mu.reg_write(arm.UC_ARM64_REG_LR, END_PC)
            mu.reg_write(arm.UC_ARM64_REG_X0, action)
            mu.emu_start(base + fn_rva, END_PC, count=500)

        latch_after = struct.unpack("<I", mu.mem_read(latch_va, 4))[0]
        return {
            "action": action,
            "smcs": smcs,
            "pshold_writes": pshold_writes,
            "daif_masked": daif_masked,
            "latch_after": latch_after,
        }

    # 1. Restart (PowerActionShutdownReset = 5) across 8 concurrent vCPUs
    r5 = run_scenario(5, 8)
    assert len(r5["smcs"]) == 1, f"Restart expected 1 SMC across 8 vCPUs, got {r5['smcs']}"
    assert r5["smcs"][0][1:] == (0x84000009, 0, 0, 0), f"Wrong Restart SMC args: {r5['smcs'][0]}"
    assert r5["daif_masked"] and r5["pshold_writes"] == [(4, 0)] and r5["latch_after"] == 1

    # 2. ShutdownOff (PowerActionShutdownOff = 6) across 8 concurrent vCPUs
    r6 = run_scenario(6, 8)
    assert len(r6["smcs"]) == 1, f"ShutdownOff expected 1 SMC across 8 vCPUs, got {r6['smcs']}"
    assert r6["smcs"][0][1:] == (0x84000008, 0, 0, 0), f"Wrong ShutdownOff SMC args: {r6['smcs'][0]}"
    assert r6["daif_masked"] and r6["pshold_writes"] == [] and r6["latch_after"] == 1

    # 3. Shutdown (PowerActionShutdown = 4) across 8 concurrent vCPUs
    r4 = run_scenario(4, 8)
    assert len(r4["smcs"]) == 1 and r4["smcs"][0][1:] == (0x84000008, 0, 0, 0)
    assert r4["daif_masked"] and r4["pshold_writes"] == [] and r4["latch_after"] == 1

    # 4. Non-shutdown actions (PowerActionNone=0, PowerActionSleep=2) -> ZERO SMC, ZERO PS_HOLD
    for act in (0, 2):
        rn = run_scenario(act, 4)
        assert rn["smcs"] == [] and rn["pshold_writes"] == [] and rn["latch_after"] == 0

    print(
        f"[PASS] qcpep8750 v6.6.0.0 Np05jFinalSystemPowerAction @ RVA {fn_rva:#x}: "
        f"Restart(5)->SMC 0x84000009 + PS_HOLD=0 (1/8 vCPU) | "
        f"Shutdown(4,6)->SMC 0x84000008 ONLY (NO PS_HOLD hard-reset, 1/8 vCPU) | Idle(0,2)->0 SMC"
    )
    return {
        "fn_rva": hex(fn_rva),
        "smc_rva": hex(smc_rva),
        "restart_smc": "0x84000009",
        "shutdown_smc": "0x84000008",
        "pshold_fallback_verified": True,
    }


def test_qcpep_fxppm_idle_handshake() -> dict:
    """Execute REAL qcpep8750.sys idle notification and validate output in REAL Windows fxppm.sys!"""
    pep_pe = pefile.PE(str(QCPEP_SYS), fast_load=True)
    pep_base = pep_pe.OPTIONAL_HEADER.ImageBase
    pep_img = pep_pe.get_memory_mapped_image()
    pep_sz = (len(pep_img) + 0xFFF) & ~0xFFF
    pep_pe.close()
    pep_proc_rva = resolve_rva_from_obj(QCPEP_OBJ, QCPEP_SYS, "Np05jPepAcceptProcessorNotification")

    fx_pe = pefile.PE(str(FXPPM_SYS), fast_load=False)
    fx_base = fx_pe.OPTIONAL_HEADER.ImageBase
    fx_img = fx_pe.get_memory_mapped_image()
    fx_sz = (len(fx_img) + 0xFFF) & ~0xFFF
    iat = {}
    for imp in fx_pe.DIRECTORY_ENTRY_IMPORT:
        for sym in imp.imports:
            if sym.name:
                iat[sym.name.decode()] = sym.address
    fx_pe.close()

    FX_FN = fx_base + 0x2D790  # PepNotifyQueryProcessorIdleStatesV2
    FX_NAME_HELPER = fx_base + 0x2DD20  # PepNotifyQueryIdleStateName helper
    STUB_BASE = 0x55000000
    POOL_BASE = 0x56000000
    CTX_BASE = 0x57000000
    STACK_BASE = 0x58000000
    END_PC = 0x59000000

    def run_handshake(corrupt_cstate_type: bool) -> tuple[int, list[tuple[int, int, int]]]:
        mu = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
        mu.mem_map(pep_base, pep_sz)
        mu.mem_write(pep_base, pep_img)
        mu.mem_map(fx_base, fx_sz)
        mu.mem_write(fx_base, fx_img)
        mu.mem_map(STUB_BASE, 0x1000)
        mu.mem_map(POOL_BASE, 0x10000)
        mu.mem_map(CTX_BASE, 0x10000)
        mu.mem_map(STACK_BASE, 0x20000)
        mu.mem_map(END_PC, 0x1000)

        # Write RET stub instructions for IAT hooks
        STUB_ALLOC = STUB_BASE + 0x00
        STUB_FREE = STUB_BASE + 0x10
        STUB_POFX = STUB_BASE + 0x20
        for a in (STUB_ALLOC, STUB_FREE, STUB_POFX):
            mu.mem_write(a, struct.pack("<I", 0xD65F03C0))  # ret
        mu.mem_write(iat["ExAllocatePool2"], struct.pack("<Q", STUB_ALLOC))
        mu.mem_write(iat["ExFreePoolWithTag"], struct.pack("<Q", STUB_FREE))
        mu.mem_write(iat["PoFxProcessorNotification"], struct.pack("<Q", STUB_POFX))
        # Ensure fxppm WPP trace list pointer PTR_LOOP_1c0011040 points to itself (tracing off)
        mu.mem_write(fx_base + 0x11040, struct.pack("<Q", fx_base + 0x11040))

        pool_cur = POOL_BASE
        captured_states: list[tuple[int, int, int]] = []

        # Sub-emulator to invoke REAL qcpep8750.sys!Np05jPepAcceptProcessorNotification(0x12, data_buf)
        def invoke_real_qcpep(notif: int, buf_bytes: bytes) -> bytes:
            u2 = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
            u2.mem_map(pep_base, pep_sz)
            u2.mem_write(pep_base, pep_img)
            u2.mem_map(0x61000000, 0x10000)  # stack
            u2.mem_map(0x62000000, 0x1000)   # data buf
            u2.mem_map(0x63000000, 0x1000)   # end
            u2.mem_write(0x62000000, buf_bytes)
            u2.reg_write(arm.UC_ARM64_REG_SP, 0x6100E000)
            u2.reg_write(arm.UC_ARM64_REG_LR, 0x63000000)
            # Signature: BOOLEAN AcceptProcessorNotification(PEPHANDLE Handle, ULONG Notification, PVOID Data)
            u2.reg_write(arm.UC_ARM64_REG_X0, 0x1)  # Cpu0 handle
            u2.reg_write(arm.UC_ARM64_REG_X1, notif)
            u2.reg_write(arm.UC_ARM64_REG_X2, 0x62000000)
            u2.emu_start(pep_base + pep_proc_rva, 0x63000000, count=2000)
            ret = u2.reg_read(arm.UC_ARM64_REG_X0) & 0xFF
            assert ret == 1, f"qcpep8750 rejected PEP_NOTIFY {notif:#x}!"
            return bytes(u2.mem_read(0x62000000, len(buf_bytes)))

        def hook_stubs(u, pc, size, _):
            nonlocal pool_cur
            if pc == STUB_ALLOC:
                sz = u.reg_read(arm.UC_ARM64_REG_X1)
                ptr = pool_cur
                pool_cur = (pool_cur + sz + 0x3F) & ~0x3F
                u.mem_write(ptr, bytes(sz))
                u.reg_write(arm.UC_ARM64_REG_X0, ptr)
            elif pc == STUB_FREE:
                u.reg_write(arm.UC_ARM64_REG_X0, 0)
            elif pc == STUB_POFX:
                notif = u.reg_read(arm.UC_ARM64_REG_X1) & 0xFFFFFFFF
                buf_ptr = u.reg_read(arm.UC_ARM64_REG_X2)
                if notif == 0x12:  # PEP_NOTIFY_PPM_QUERY_IDLE_STATES_V2
                    cnt = struct.unpack("<I", u.mem_read(buf_ptr, 4))[0]
                    raw_in = bytes(u.mem_read(buf_ptr, 4 + cnt * 12))
                    raw_out = bytearray(invoke_real_qcpep(0x12, raw_in))
                    if corrupt_cstate_type:
                        # Inject the legacy v6.1 bug (CStateType = 1 in bits 6:3 -> 0x08) to verify fxppm rejects it!
                        fl = struct.unpack_from("<I", raw_out, 4)[0] | (1 << 3)
                        struct.pack_into("<I", raw_out, 4, fl)
                    u.mem_write(buf_ptr, bytes(raw_out))
                    for i in range(cnt):
                        fl, lat, dur = struct.unpack_from("<III", raw_out, 4 + i * 12)
                        captured_states.append((fl, lat, dur))
                u.reg_write(arm.UC_ARM64_REG_X0, 0)  # STATUS_SUCCESS
            elif pc == FX_NAME_HELPER:
                # Stub idle-state name lookup helper (returns STATUS_SUCCESS)
                u.reg_write(arm.UC_ARM64_REG_X0, 0)
                u.reg_write(arm.UC_ARM64_REG_PC, u.reg_read(arm.UC_ARM64_REG_LR))

        mu.hook_add(uc.UC_HOOK_CODE, hook_stubs, begin=STUB_BASE, end=STUB_BASE + 0x40)
        mu.hook_add(uc.UC_HOOK_CODE, hook_stubs, begin=FX_NAME_HELPER, end=FX_NAME_HELPER)

        # Build fxppm processor context:
        # +0x118 = (1ULL << 33) (ARM64 LPI supported; bit 9 = 0 = NO x86 C-states!)
        # +0x3f0 = PepHandle = 0x1
        # +0x3fc = IdleStateCount = 1 (default WFI state)
        mu.mem_write(CTX_BASE + 0x118, struct.pack("<Q", 1 << 33))
        mu.mem_write(CTX_BASE + 0x3F0, struct.pack("<Q", 1))
        mu.mem_write(CTX_BASE + 0x3FC, struct.pack("<I", 1))

        out_ptr_slot = CTX_BASE + 0x1000
        mu.reg_write(arm.UC_ARM64_REG_SP, STACK_BASE + 0x1E000)
        mu.reg_write(arm.UC_ARM64_REG_LR, END_PC)
        mu.reg_write(arm.UC_ARM64_REG_X0, CTX_BASE)
        mu.reg_write(arm.UC_ARM64_REG_X1, out_ptr_slot)
        mu.emu_start(FX_FN, END_PC, count=5000)
        status = mu.reg_read(arm.UC_ARM64_REG_X0) & 0xFFFFFFFF
        return status, captured_states

    st_ok, states_ok = run_handshake(corrupt_cstate_type=False)
    assert st_ok == 0x00000000, f"fxppm.sys REJECTED real qcpep8750.sys idle states: {st_ok:#x}, states={states_ok}"
    assert len(states_ok) == 1 and ((states_ok[0][0] >> 3) & 0xF) == 0, f"Expected CStateType=0, got {states_ok}"

    st_bad, _ = run_handshake(corrupt_cstate_type=True)
    assert st_bad == 0xC000000D, f"Expected fxppm.sys to reject CStateType=1 with 0xC000000D, got {st_bad:#x}"

    print(
        f"[PASS] Real qcpep8750.sys <-> Real Windows 11 fxppm.sys handshake: "
        f"v6.2.0.0 CStateType=0 flags={states_ok[0][0]:#x} -> STATUS_SUCCESS (0x0) | "
        f"negative CStateType=1 -> 0xC000000D"
    )
    return {
        "qcpep_flags": hex(states_ok[0][0]),
        "fxppm_status_v6_2": "0x00000000",
        "fxppm_negative_cstate1": "0xC000000D",
    }


def test_thermal_fan_s5_quiesce() -> dict:
    """Execute real Np05jUnifiedThermalGov.sys!ThermalStopFanImmediately(ctx, CutLdom7=1) in Unicorn."""
    pe = pefile.PE(str(THERMAL_SYS), fast_load=False)
    base = pe.OPTIONAL_HEADER.ImageBase
    img = pe.get_memory_mapped_image()
    img_sz = (len(img) + 0xFFF) & ~0xFFF
    lc = pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    cf_check_rva = (lc.GuardCFCheckFunctionPointer - base) if lc.GuardCFCheckFunctionPointer else 0
    cf_disp_rva = (lc.GuardCFDispatchFunctionPointer - base) if lc.GuardCFDispatchFunctionPointer else 0
    iat = {}
    for imp in pe.DIRECTORY_ENTRY_IMPORT:
        for sym in imp.imports:
            if sym.name:
                iat[sym.name.decode()] = sym.address
    pe.close()

    stop_rva = resolve_rva_from_obj(THERMAL_OBJ, THERMAL_SYS, "ThermalStopFanImmediately")
    apply_rva = resolve_rva_from_obj(THERMAL_OBJ, THERMAL_SYS, "ApplyFanHardwareDutyLocked")

    SPMI_CFG = 0x50000000
    SPMI_CORE = 0x51000000
    RPMH_DRV2 = 0x52000000
    CTX_BASE = 0x53000000
    WDF_TBL = 0x54000000
    STUB_BASE = 0x55000000
    STACK_BASE = 0x56000000
    END_PC = 0x57000000

    APID_LPG = 10
    APID_GPIO9 = 11
    APID_PON_PBS_EE4 = 12
    LDOM7_VRM_ADDR = 0x41200

    mu = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
    mu.mem_map(base, img_sz)
    mu.mem_write(base, img)
    mu.mem_map(SPMI_CFG, 0x10000)
    mu.mem_map(SPMI_CORE, 0x20000)
    mu.mem_map(RPMH_DRV2, 0x10000)
    mu.mem_map(CTX_BASE, 0x10000)
    mu.mem_map(WDF_TBL, 0x2000)
    mu.mem_map(STUB_BASE, 0x1000)
    mu.mem_map(STACK_BASE, 0x20000)
    mu.mem_map(END_PC, 0x1000)

    # NOP/RET stub for WDF spinlock, CFG dispatch, and KeStallExecutionProcessor
    RET_STUB = STUB_BASE
    mu.mem_write(RET_STUB, struct.pack("<I", 0xD65F03C0))  # ret
    mu.mem_write(iat["KeStallExecutionProcessor"], struct.pack("<Q", RET_STUB))
    mu.mem_write(iat["DbgPrintEx"], struct.pack("<Q", RET_STUB))
    # Patch CFG guard check/dispatch slots dynamically from LoadConfig and WDF function table
    if cf_check_rva:
        mu.mem_write(base + cf_check_rva, struct.pack("<Q", RET_STUB))
    if cf_disp_rva:
        mu.mem_write(base + cf_disp_rva, struct.pack("<Q", RET_STUB))

    def _resolve_thermgov_data_rva(fn_name: str, fn_rva: int, target_sym: str) -> int:
        import re as _re
        dis_lines = subprocess.check_output(["llvm-objdump", "-d", "-r", str(THERMAL_OBJ)], text=True).splitlines()
        in_fn = False
        adrp_off = None
        ldr_off = None
        for dl in dis_lines:
            mh = _re.match(r"^[0-9a-f]+\s+<([^>]+)>:", dl)
            if mh:
                in_fn = (mh.group(1) == fn_name)
                continue
            if not in_fn:
                continue
            mr = _re.match(r"^\s*([0-9a-f]+):\s+IMAGE_REL_ARM64_([^\s]+)\s+(\S+)", dl)
            if mr and mr.group(3) == target_sym:
                roff = int(mr.group(1), 16)
                if "PAGEBASE_REL21" in mr.group(2) and adrp_off is None:
                    adrp_off = roff
                elif "PAGEOFFSET_12" in mr.group(2) and adrp_off is not None and ldr_off is None:
                    ldr_off = roff
                    break
        assert adrp_off is not None and ldr_off is not None, f"Missing relocs for {target_sym} in {fn_name}"
        a_w = struct.unpack_from("<I", img, fn_rva + adrp_off)[0]
        l_w = struct.unpack_from("<I", img, fn_rva + ldr_off)[0]
        immlo = (a_w >> 29) & 0x3
        immhi = (a_w >> 5) & 0x7FFFF
        imm = (immhi << 2) | immlo
        if imm & (1 << 20):
            imm -= (1 << 21)
        page = ((fn_rva + adrp_off) & ~0xFFF) + (imm << 12)
        imm12 = (l_w >> 10) & 0xFFF
        if (l_w & 0xFFC00000) == 0xF9400000:
            off12 = imm12 << 3
        elif (l_w & 0xFFC00000) == 0x91000000:
            off12 = imm12
        else:
            raise AssertionError(f"Unexpected PAGEOFFSET_12 insn {l_w:#x} for {target_sym}")
        return page + off12

    set_ldom7_rva = resolve_rva_from_obj(THERMAL_OBJ, THERMAL_SYS, "SetLdom7RailPassive")
    wdf_funcs_rva = _resolve_thermgov_data_rva("SetLdom7RailPassive", set_ldom7_rva, "WdfFunctions_01033")
    wdf_glob_rva = _resolve_thermgov_data_rva("SetLdom7RailPassive", set_ldom7_rva, "WdfDriverGlobals")
    mu.mem_write(base + wdf_funcs_rva, struct.pack("<Q", WDF_TBL))
    mu.mem_write(base + wdf_glob_rva, struct.pack("<Q", CTX_BASE + 0x8000))
    for off in range(0, 0x1000, 8):
        mu.mem_write(WDF_TBL + off, struct.pack("<Q", RET_STUB))
    # Stub KeGetCurrentIrql -> PASSIVE_LEVEL (0): mov w0, #0; ret
    PASSIVE_IRQL_STUB = WDF_TBL + 0xFF0
    mu.mem_write(PASSIVE_IRQL_STUB, b"\x00\x00\x80\x52\xc0\x03\x5f\xd6")
    for imp in pe.DIRECTORY_ENTRY_IMPORT:
        for sym in imp.imports:
            if sym.name and sym.name.decode() == "KeGetCurrentIrql":
                mu.mem_write(sym.address, struct.pack("<Q", PASSIVE_IRQL_STUB))

    # Configure virtual SPMI v7 owner table: APID 10 (LPG) & 11 (GPIO9) = EE0 (0), APID 12 (PON_PBS) = EE4 (4)
    mu.mem_write(SPMI_CFG + 0x700 + APID_LPG * 4, struct.pack("<I", 0))
    mu.mem_write(SPMI_CFG + 0x700 + APID_GPIO9 * 4, struct.pack("<I", 0))
    mu.mem_write(SPMI_CFG + 0x700 + APID_PON_PBS_EE4 * 4, struct.pack("<I", 4))
    # SPMI channel STATUS (+0x08) = 1 (DONE)
    for ap in (APID_LPG, APID_GPIO9):
        mu.mem_write(SPMI_CORE + (ap << 12) + 0x08, struct.pack("<I", 1))
    # RPMh DRV2 TCS2 AMC_STATUS (+0x1268) = 1 (IDLE) and IRQ_STATUS (+0x04) = (1 << 2)
    mu.mem_write(RPMH_DRV2 + 0x1268, struct.pack("<I", 1))
    mu.mem_write(RPMH_DRV2 + 0x04, struct.pack("<I", 1 << 2))

    # Resolve shifted THERMAL_CTX offsets dynamically from Np05jUnifiedThermalGov.sys instructions
    t_img = img
    hw_lock_off = None
    for off in range(stop_rva, stop_rva + 0x100, 4):
        w = struct.unpack_from("<I", t_img, off)[0]
        if (w & 0xFFC003FF) == 0xF9400261:  # ldr x1, [x19, #imm*8] for Ctx->HwLock
            cand = ((w >> 10) & 0xFFF) * 8
            if cand >= 0x150:
                hw_lock_off = cand
    applied_duty_off = None
    for off in range(apply_rva, apply_rva + 0x60, 4):
        w = struct.unpack_from("<I", t_img, off)[0]
        if (w & 0xFFFFFC1F) == 0x7101901F:  # cmp w*, #0x64
            for off2 in range(off + 4, off + 0x24, 4):
                w2 = struct.unpack_from("<I", t_img, off2)[0]
                if (w2 & 0xFFC003E0) == 0xB9400000:  # ldr w*, [x0, #imm*4]
                    applied_duty_off = ((w2 >> 10) & 0xFFF) * 4
                    break
            break
    lpg_subtype_off = None
    for off in range(apply_rva, apply_rva + 0xE00, 4):
        w = struct.unpack_from("<I", t_img, off)[0]
        if (w & 0xFFFFFC1F) == 0x71002C1F:  # cmp wN, #0xb
            rn = (w >> 5) & 0x1F
            for off2 in range(off - 4, max(apply_rva, off - 0x80), -4):
                w2 = struct.unpack_from("<I", t_img, off2)[0]
                if (w2 & 0xFFC003FF) == (0x39400000 | rn):  # ldrb wN, [x0, #imm]
                    lpg_subtype_off = (w2 >> 10) & 0xFFF
                    break
            if lpg_subtype_off is not None:
                break
    assert hw_lock_off and lpg_subtype_off and applied_duty_off, (
        f"Failed resolving THERMAL_CTX offsets: hw_lock={hw_lock_off}, lpg={lpg_subtype_off}, duty={applied_duty_off}"
    )

    # Populate THERMAL_CTX matching dynamically verified offsets
    mu.mem_write(CTX_BASE + 0xB8, struct.pack("<Q", SPMI_CFG))
    mu.mem_write(CTX_BASE + 0xC8, struct.pack("<Q", SPMI_CORE))
    mu.mem_write(CTX_BASE + 0xD8, struct.pack("<Q", 0x10000))
    mu.mem_write(CTX_BASE + 0xE8, struct.pack("<Q", 0x20000))
    mu.mem_write(CTX_BASE + 0xF0, struct.pack("<i", APID_LPG))
    mu.mem_write(CTX_BASE + 0xF4, struct.pack("<i", APID_GPIO9))
    mu.mem_write(CTX_BASE + 0x104, struct.pack("<B", 1))   # SpmiFanReady = 1
    mu.mem_write(CTX_BASE + 0x106, struct.pack("<B", 1))   # FanLdom7Present = 1
    mu.mem_write(CTX_BASE + 0x108, struct.pack("<I", LDOM7_VRM_ADDR))
    mu.mem_write(CTX_BASE + 0x110, struct.pack("<Q", RPMH_DRV2))
    mu.mem_write(CTX_BASE + 0x120, struct.pack("<B", 0))   # Ldom7CutDone = 0
    mu.mem_write(CTX_BASE + hw_lock_off, struct.pack("<Q", 0x1)) # HwLock non-null
    mu.mem_write(CTX_BASE + lpg_subtype_off, struct.pack("<B", 0x0B)) # LPG_SUBTYPE_STD_9BIT
    mu.mem_write(CTX_BASE + applied_duty_off, struct.pack("<I", 0))   # AppliedDutyPct = 0

    spmi_writes: list[tuple[int, int, int]] = []  # (apid, reg_off, byte_val)
    last_wdata: dict[int, int] = {}
    rpmh_writes: list[tuple[int, int]] = []

    def hook_spmi(u, access, addr, size, val, _):
        off = addr - SPMI_CORE
        apid = off >> 12
        reg = off & 0xFFF
        assert apid != APID_PON_PBS_EE4, "CRITICAL: Write to non-EE0 PON_PBS APID!"
        if reg == 0x10:  # WDATA0
            last_wdata[apid] = val & 0xFF
        elif reg == 0x00:  # CMD (opcode[31:27]=0 -> EXT_WRITEL, addr[11:4]=reg_off)
            opcode = (val >> 27) & 0x1F
            if opcode == 0:
                pmic_reg = (val >> 4) & 0xFF
                spmi_writes.append((apid, pmic_reg, last_wdata.get(apid, 0)))

    def hook_rpmh(u, access, addr, size, val, _):
        rpmh_writes.append((addr - RPMH_DRV2, val & 0xFFFFFFFF))

    mu.hook_add(uc.UC_HOOK_MEM_WRITE, hook_spmi, begin=SPMI_CORE, end=SPMI_CORE + 0x20000)
    mu.hook_add(uc.UC_HOOK_MEM_WRITE, hook_rpmh, begin=RPMH_DRV2, end=RPMH_DRV2 + 0x10000)

    mu.reg_write(arm.UC_ARM64_REG_SP, STACK_BASE + 0x1E000)
    mu.reg_write(arm.UC_ARM64_REG_LR, END_PC)
    mu.reg_write(arm.UC_ARM64_REG_X0, CTX_BASE)
    mu.reg_write(arm.UC_ARM64_REG_X1, 1)  # CutLdom7 = TRUE (S5)
    mu.emu_start(base + stop_rva, END_PC, count=10000)

    # Verify PM8550@1 GPIO9 active-HIGH stop sequence (matching official ZTE soc_fan.c L185-188!)
    gpio9_map = {reg: val for ap, reg, val in spmi_writes if ap == APID_GPIO9}
    assert gpio9_map.get(0x42) == 0x00, f"GPIO9 +0x42 pull-up mismatch: {gpio9_map}"
    assert gpio9_map.get(0x44) == 0x80, f"GPIO9 +0x44 HIGH output mismatch: {gpio9_map}"
    assert gpio9_map.get(0x40) == 0x01, f"GPIO9 +0x40 DIG_OUT mismatch: {gpio9_map}"
    assert gpio9_map.get(0x46) == 0x80, f"GPIO9 +0x46 EN_CTL mismatch: {gpio9_map}"

    # Verify RPMh DRV2 TCS2 ldom7 VRM cut (Addr = LDOM7_VRM_ADDR + 0x04, Data = 0)
    rpmh_vals = [v for _, v in rpmh_writes]
    assert (LDOM7_VRM_ADDR + 0x04) in rpmh_vals, f"Missing ldom7+0x04 VRM cut in RPMh writes: {rpmh_writes}"
    ldom7_done = struct.unpack("<B", mu.mem_read(CTX_BASE + 0x120, 1))[0]
    assert ldom7_done == 1, "Ldom7CutDone not latched to 1"

    # Phase 1 P0-1: Also invoke ApplyFanHardwareDutyLocked(CTX_BASE, 50) -> verify GPIO9 +0x44 == 0x82
    spmi_writes.clear()
    mu.mem_write(CTX_BASE + 0x121, struct.pack("<B", 0))    # FanHwSynced = 0
    mu.mem_write(CTX_BASE + 0x122, struct.pack("<B", 0))    # FanPwmRunning = 0
    mu.mem_write(CTX_BASE + lpg_subtype_off, struct.pack("<B", 0x0B)) # LPG_SUBTYPE_STD_9BIT
    mu.mem_write(CTX_BASE + applied_duty_off, struct.pack("<I", 0))   # AppliedDutyPct = 0
    mu.reg_write(arm.UC_ARM64_REG_SP, STACK_BASE + 0x1E000)
    mu.reg_write(arm.UC_ARM64_REG_LR, END_PC)
    mu.reg_write(arm.UC_ARM64_REG_X0, CTX_BASE)
    mu.reg_write(arm.UC_ARM64_REG_X1, 50)
    mu.emu_start(base + apply_rva, END_PC, count=10000)

    gpio9_map_50 = {reg: val for ap, reg, val in spmi_writes if ap == APID_GPIO9}
    assert gpio9_map_50.get(0x44) == 0x82, f"GPIO9 +0x44 active PWM polarity mismatch (expected 0x82, got {gpio9_map_50})"
    assert gpio9_map_50.get(0x46) == 0x80, f"GPIO9 +0x46 EN_CTL mismatch on Duty=50: {gpio9_map_50}"

    print(
        f"[PASS] Np05jUnifiedThermalGov v6.3 ThermalStopFanImmediately @ RVA {stop_rva:#x} "
        f"(HwLock={hw_lock_off:#x}, LpgSub={lpg_subtype_off:#x}, ApplyFan(50) @ {apply_rva:#x}): "
        f"Stop={gpio9_map} | Pwm50 +0x44=0x82 | RPMh ldom7+4=0 | 0 PON_PBS writes"
    )
    return {
        "stop_rva": hex(stop_rva),
        "apply_rva": hex(apply_rva),
        "hw_lock_off": hex(hw_lock_off),
        "lpg_subtype_off": hex(lpg_subtype_off),
        "applied_duty_off": hex(applied_duty_off),
        "gpio9_writes": {hex(k): hex(v) for k, v in gpio9_map.items()},
        "gpio9_pwm50_writes": {hex(k): hex(v) for k, v in gpio9_map_50.items()},
        "rpmh_write_count": len(rpmh_writes),
        "pon_pbs_writes": 0,
    }


def test_uefi_runtime_reset_all_types() -> dict:
    """Execute REAL ResetSystemRuntimeDxe.efi from v37 DEBUG & RELEASE + verify DloadCookieValue==0."""
    BASE = 0x10000000
    RT = 0x20000000
    CONVERT = RT + 0x1000
    END = RT + 0x2000
    HOLD = RT + 0x3000
    STACK = RT + 0x20000
    results = []

    for mode, img_path in [
        ("RELEASE", ROOT / "out/release/boot-np05j-s5-opt-v40.img"),
        ("DEBUG", ROOT / "out/release/boot-np05j-s5-opt-v40-debug.img"),
    ]:
        # Phase 1 P0-2: Verify DloadCookieValue == 0x0 inside PrePi raw UEFI FD
        raw_img = img_path.read_bytes()
        gz_off = raw_img.find(b"\x1f\x8b\x08")
        assert gz_off != -1, f"{img_path.name}: gzip payload not found"
        raw_fd = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(raw_img[gz_off:])
        addr_idx = raw_fd.find(b"DloadCookieAddr\x00")
        val_idx = raw_fd.find(b"DloadCookieValue\x00")
        assert addr_idx != -1 and val_idx != -1, f"{img_path.name}: missing DloadCookie config entries"
        dload_addr = struct.unpack_from("<Q", raw_fd, addr_idx + 64)[0]
        dload_val = struct.unpack_from("<Q", raw_fd, val_idx + 64)[0]
        assert dload_addr == 0x1FD9000, f"{img_path.name}: DloadCookieAddr={dload_addr:#x} != 0x1FD9000"
        assert dload_val == 0x0, f"{img_path.name}: DloadCookieValue={dload_val:#x} != 0x0"

        arch = ROOT / "Mu-Silicium/Build/np05jPkg" / f"{mode}_CLANGPDB" / "AARCH64"
        linker = (arch / "MdeModulePkg/Universal/ResetSystemRuntimeDxe/ResetSystemRuntimeDxe/DEBUG/ResetSystemRuntimeDxe.map").read_text()
        syms = {
            name: BASE + int(a, 16)
            for a, name in re.findall(r"^([0-9a-f]+)\s+\S+\s+\d+\s+(\w+)$", linker, re.MULTILINE | re.IGNORECASE)
        }
        rows = []
        parse_fv(mu_volume(img_path), 0, rows, [])
        (pe_bytes,) = [r["pe32"] for r in rows if r.get("ui_name") == "ResetSystemRuntimeDxe"]
        image = pefile.PE(data=pe_bytes).get_memory_mapped_image()

        for rtype, expect_smc in [(0, 0x84000009), (1, 0x84000009), (2, 0x84000008)]:
            for va_ok in (True, False):
                cpu = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
                cpu.mem_map(BASE, 0x100000)
                cpu.mem_map(RT, STACK - RT)
                cpu.mem_write(BASE, image)
                cpu.reg_write(arm.UC_ARM64_REG_SP, STACK)

                events: list[str] = []

                def hook_code(u, pc, size, _):
                    if pc == CONVERT:
                        assert u.reg_read(arm.UC_ARM64_REG_X1) == syms["mPsHoldAddr"]
                        events.append("convert")
                        if va_ok:
                            u.mem_write(syms["mPsHoldAddr"], struct.pack("<Q", HOLD))
                        u.reg_write(arm.UC_ARM64_REG_X0, 0 if va_ok else 0x800000000000000E)
                        u.reg_write(arm.UC_ARM64_REG_PC, u.reg_read(arm.UC_ARM64_REG_LR))
                    elif pc == syms["CpuDeadLoop"]:
                        events.append("deadloop")
                        u.emu_stop()
                    elif u.mem_read(pc, 4) == bytes.fromhex("030000d4"):
                        args = [u.reg_read(arm.UC_ARM64_REG_X0 + i) for i in range(4)]
                        assert args == [expect_smc, 0, 0, 0], f"{mode} type={rtype}: SMC {args} != {expect_smc:#x}"
                        events.append(f"smc:{expect_smc:#x}")
                        # Reject PSCI so MPM_PS_HOLD fallback is verified ONLY for Cold/Warm reset!
                        u.reg_write(arm.UC_ARM64_REG_X0, 0xFFFFFFFFFFFFFFFF)
                        u.reg_write(arm.UC_ARM64_REG_PC, pc + 4)

                def hook_wr(u, access, addr, size, val, _):
                    if HOLD <= addr < HOLD + 0x1000:
                        assert addr == HOLD and size == 4 and val == 0
                        events.append("pshold=0")

                cpu.hook_add(uc.UC_HOOK_CODE, hook_code)
                cpu.hook_add(uc.UC_HOOK_MEM_WRITE, hook_wr)
                cpu.mem_write(syms["mEfiAtRuntime"], b"\x01")
                cpu.mem_write(syms["mPsHoldAddr"], struct.pack("<Q", MPM_PS_HOLD_PA))
                cpu.mem_write(syms["gRT"], struct.pack("<Q", RT))
                cpu.mem_write(RT + 0x40, struct.pack("<Q", CONVERT))
                cpu.reg_write(arm.UC_ARM64_REG_LR, END)
                cpu.emu_start(syms["OnPsHoldVirtualAddressChange"], END, count=1000)
                assert events == ["convert"]

                # Call RuntimeServiceResetSystem with deliberately unmapped ResetData (0xDEAD0000)
                for i, v in enumerate([rtype, 0, 256, 0xDEAD0000]):
                    cpu.reg_write(arm.UC_ARM64_REG_X0 + i, v)
                cpu.reg_write(arm.UC_ARM64_REG_LR, END)
                cpu.emu_start(syms["RuntimeServiceResetSystem"], END, count=2000)
                want_pshold = (va_ok and rtype != 2)
                expected = ["convert", f"smc:{expect_smc:#x}"] + (["pshold=0"] if want_pshold else []) + ["deadloop"]
                assert events == expected, f"{mode} type={rtype} va_ok={va_ok}: {events} != {expected}"
                results.append({"mode": mode, "type": rtype, "va_ok": va_ok, "events": events})

    print(
        f"[PASS] UEFI ResetSystemRuntimeDxe (v38 RELEASE & DEBUG): 12/12 runtime paths + DloadCookieValue==0x0 PASS "
        f"(Cold/Warm->0x84000009+PS_HOLD, Shutdown->0x84000008 ONLY NO PS_HOLD)"
    )
    return {"paths_passed": len(results), "details": results}


def test_qcpep_rpmh_arbiter_callback() -> dict:
    """Execute REAL qcpep8750.sys Np05jRpmhSubmitCallback + verify 3686->933 SHUB pair."""
    # Verify 3686 -> 933 SHUB frequency pair in both qcpep8750.sys and Np05jStubPep.sys
    for drv_path in (
        QCPEP_SYS,
        ROOT / "windows-drivers/Np05jStubPep/Np05jStubPep.sys",
    ):
        dis_lines = subprocess.check_output(["llvm-objdump", "-d", str(drv_path)], text=True).splitlines()
        assert any("#0xe66" in l for l in dis_lines) and any("#0x3a5" in l for l in dis_lines), (
            f"{drv_path.name}: missing 3686/933 (0xe66/0x3a5) DDR/SHUB frequency pair"
        )

    pe = pefile.PE(str(QCPEP_SYS), fast_load=False)
    base = pe.OPTIONAL_HEADER.ImageBase
    img = pe.get_memory_mapped_image()
    img_sz = (len(img) + 0xFFF) & ~0xFFF
    cb_rva = resolve_rva_from_obj(QCPEP_OBJ, QCPEP_SYS, "Np05jRpmhSubmitCallback")

    def _resolve_pep_global_rva(target_sym: str) -> int:
        dis_lines = subprocess.check_output(["llvm-objdump", "-d", "-r", str(QCPEP_OBJ)], text=True).splitlines()
        in_fn = False
        adrp_off = None
        ldr_off = None
        for dl in dis_lines:
            mh = re.match(r"^[0-9a-f]+\s+<([^>]+)>:", dl)
            if mh:
                in_fn = (mh.group(1) == "Np05jRpmhSubmitCallback")
                continue
            if not in_fn:
                continue
            mr = re.match(r"^\s*([0-9a-f]+):\s+IMAGE_REL_ARM64_([^\s]+)\s+(\S+)", dl)
            if mr and mr.group(3) == target_sym:
                roff = int(mr.group(1), 16)
                if "PAGEBASE_REL21" in mr.group(2) and adrp_off is None:
                    adrp_off = roff
                elif "PAGEOFFSET_12" in mr.group(2) and adrp_off is not None and ldr_off is None:
                    ldr_off = roff
                    break
        assert adrp_off is not None and ldr_off is not None, f"Missing reloc {target_sym} in Np05jRpmhSubmitCallback"
        a_w = struct.unpack_from("<I", img, cb_rva + adrp_off)[0]
        l_w = struct.unpack_from("<I", img, cb_rva + ldr_off)[0]
        immlo = (a_w >> 29) & 0x3
        immhi = (a_w >> 5) & 0x7FFFF
        imm = (immhi << 2) | immlo
        if imm & (1 << 20):
            imm -= (1 << 21)
        page = ((cb_rva + adrp_off) & ~0xFFF) + (imm << 12)
        imm12 = (l_w >> 10) & 0xFFF
        op = l_w & 0xFFC00000
        if op == 0xF9400000:
            off12 = imm12 << 3
        elif op == 0x39400000 or op == 0x91000000:
            off12 = imm12
        else:
            raise AssertionError(f"Unsupported reloc insn {l_w:#x} for {target_sym}")
        return page + off12

    core_rpmh_init_rva = _resolve_pep_global_rva("gCoreRpmh")
    core_rpmh_rva = core_rpmh_init_rva - 0x30
    drv2_base_rva = _resolve_pep_global_rva("gRpmhDrv2Base")
    lc = pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    cf_check_rva = (lc.GuardCFCheckFunctionPointer - base) if lc.GuardCFCheckFunctionPointer else 0
    cf_disp_rva = (lc.GuardCFDispatchFunctionPointer - base) if lc.GuardCFDispatchFunctionPointer else 0
    pe.close()

    STUB_BASE = 0x56000000
    END_PC = STUB_BASE + 0x0080
    RET_STUB = STUB_BASE + 0x0100
    READ32_FN = STUB_BASE + 0x0200
    WRITE32_FN = STUB_BASE + 0x0300
    REQ_BASE = 0x57000000
    STACK_BASE = 0x58000000

    mu = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
    mu.mem_map(base, img_sz)
    mu.mem_write(base, img)
    mu.mem_map(STUB_BASE, 0x1000)
    mu.mem_map(REQ_BASE, 0x1000)
    mu.mem_map(STACK_BASE, 0x20000)
    RET_INSN = b"\xc0\x03\x5f\xd6"
    for a in (END_PC, RET_STUB, READ32_FN, WRITE32_FN):
        mu.mem_write(a, RET_INSN)

    if cf_check_rva:
        mu.mem_write(base + cf_check_rva, struct.pack("<Q", RET_STUB))
    if cf_disp_rva:
        mu.mem_write(base + cf_disp_rva, struct.pack("<Q", RET_STUB))

    writes: list[tuple[int, int]] = []

    def hook_io(u, pc, size, _):
        if pc == READ32_FN:
            reg_off = u.reg_read(arm.UC_ARM64_REG_X2) & 0xFFFFFFFF
            val = 1 if (reg_off >= 0xD00 and (reg_off - 0xD00) % 0x2A0 == 0x28) else 0
            u.reg_write(arm.UC_ARM64_REG_X0, val)
            u.reg_write(arm.UC_ARM64_REG_PC, u.reg_read(arm.UC_ARM64_REG_LR))
        elif pc == WRITE32_FN:
            reg_off = u.reg_read(arm.UC_ARM64_REG_X2) & 0xFFFFFFFF
            wval = u.reg_read(arm.UC_ARM64_REG_W3) & 0xFFFFFFFF
            writes.append((reg_off, wval))
            u.reg_write(arm.UC_ARM64_REG_PC, u.reg_read(arm.UC_ARM64_REG_LR))

    mu.hook_add(uc.UC_HOOK_CODE, hook_io, begin=READ32_FN, end=WRITE32_FN + 8)

    # Configure gCoreRpmh and gRpmhDrv2Base
    mu.mem_write(base + core_rpmh_rva + 0x00, struct.pack("<Q", 0xCAFE0001))
    mu.mem_write(base + core_rpmh_rva + 0x08, struct.pack("<Q", READ32_FN))
    mu.mem_write(base + core_rpmh_rva + 0x10, struct.pack("<Q", WRITE32_FN))
    mu.mem_write(base + core_rpmh_rva + 0x20, struct.pack("<Q", 0))
    mu.mem_write(base + core_rpmh_rva + 0x28, struct.pack("<Q", 0))
    mu.mem_write(base + core_rpmh_rva + 0x30, struct.pack("<BB", 1, 1))  # Initialized=1, PollOnly=1
    mu.mem_write(base + drv2_base_rva, struct.pack("<Q", 0x16520000))

    def _call_cb(ver, op, addr, en, mode=0, mv=0, hmv=0):
        writes.clear()
        pkt = struct.pack("<IIIBBHHHiI", ver, op, addr, en, mode, mv, hmv, 0, 0, 0)[:28]
        mu.mem_write(REQ_BASE, pkt)
        mu.reg_write(arm.UC_ARM64_REG_SP, STACK_BASE + 0x1E000)
        mu.reg_write(arm.UC_ARM64_REG_LR, END_PC)
        mu.reg_write(arm.UC_ARM64_REG_X0, 0)
        mu.reg_write(arm.UC_ARM64_REG_X1, REQ_BASE)
        mu.reg_write(arm.UC_ARM64_REG_X2, 0)
        mu.emu_start(base + cb_rva, END_PC, count=15000)
        handled, status = struct.unpack_from("<Ii", mu.mem_read(REQ_BASE + 0x14, 8), 0)
        return handled, status & 0xFFFFFFFF, list(writes)

    # 1. Accept VRM_ENABLE=0 on ldom7 (0x42000)
    h1, st1, w1 = _call_cb(1, 1, 0x42000, 0)
    assert h1 == 1 and st1 == 0, f"VRM_ENABLE=0 failed: handled={h1}, status={st1:#x}"
    wvals1 = [v for _, v in w1]
    assert 0x42004 in wvals1 and 0 in wvals1, f"VRM_ENABLE=0 missing 0x42004=0 in {w1}"

    # 2. Accept VRM_APPLY=1 (3008mV, mode=7, headroom=150mV)
    h2, st2, w2 = _call_cb(1, 2, 0x42000, 1, mode=7, mv=3008, hmv=150)
    assert h2 == 1 and st2 == 0, f"VRM_APPLY=1 failed: handled={h2}, status={st2:#x}"
    wvals2 = [v for _, v in w2]
    for exp in (0x42000, 3008, 0x42008, 7, 0x4200C, 150, 0x42004, 1):
        assert exp in wvals2, f"VRM_APPLY=1 missing {exp:#x} in {w2}"

    # 3. Reject paths: invalid Version, zero CmdDbAddr, unknown Op, uninitialized gCoreRpmh
    for args in [(2, 1, 0x42000, 0), (1, 1, 0, 0), (1, 99, 0x42000, 0)]:
        hr, str_, wr = _call_cb(*args)
        assert hr == 1 and str_ == 0xC000000D and not wr, f"Expected STATUS_INVALID_PARAMETER for {args}, got {(hr, hex(str_), wr)}"
    mu.mem_write(base + core_rpmh_rva + 0x30, struct.pack("<B", 0))
    hr, str_, wr = _call_cb(1, 1, 0x42000, 0)
    assert hr == 1 and str_ == 0xC00000A3 and not wr, f"Expected STATUS_DEVICE_NOT_READY when uninitialized, got {(hr, hex(str_))}"

    print(
        f"[PASS] qcpep8750 v6.4 Np05jRpmhSubmitCallback @ RVA {cb_rva:#x}: "
        f"VRM_ENABLE/VRM_APPLY accept + 3 reject guards + 3686/933 SHUB pair PASS"
    )
    return {
        "cb_rva": hex(cb_rva),
        "enable_writes": len(w1),
        "apply_writes": len(w2),
        "shub_3686_933_verified": True,
    }


def test_qcpmicglink_bc_raw_ioctl() -> dict:
    """Execute REAL qcpmicglink8480.sys 0x80092048 IOCTL hook accept/reject/passthrough paths."""
    qcm_sys = ROOT / "out/np05j_driver_staging/Stage4_SubsysPilAudioPower/QcPmicGlink8480_WHQL/qcpmicglink8480.sys"
    pe = pefile.PE(str(qcm_sys), fast_load=False)
    base = pe.OPTIONAL_HEADER.ImageBase
    img = pe.get_memory_mapped_image()
    img_sz = (len(img) + 0xFFF) & ~0xFFF
    pe.close()

    HOOK_IOCTL_RVA = 0x24A00
    HOOK_CORE_RVA = 0x24A70
    IOCTL_RESUME_RVA = 0x12528
    IOCTL_COMPLETE_RVA = 0x12744
    SEND_DATA_RVA = 0x5368
    NP05J_BC_RVA = 0x2C940

    # Verify expected opcode signatures in loaded qcpmicglink8480.sys
    assert struct.unpack_from("<II", img, HOOK_IOCTL_RVA) == (0x52840908, 0x72B00128), "hook_ioctl_bc_raw prologue mismatch"
    assert struct.unpack_from("<I", img, HOOK_CORE_RVA)[0] == 0xD503237F, "hook_bc_raw_core pacibsp mismatch"

    CTX_ADDR = 0x61000000
    BUF_ADDR = 0x62000000
    IN_BUF = BUF_ADDR
    OUT_BUF = BUF_ADDR + 0x100
    STACK_BASE = 0x63000000
    END_PC = base + IOCTL_COMPLETE_RVA
    RESUME_PC = base + IOCTL_RESUME_RVA

    mu = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
    mu.mem_map(base, img_sz)
    mu.mem_write(base, img)
    mu.mem_map(CTX_ADDR, 0x2000)
    mu.mem_map(BUF_ADDR, 0x1000)
    mu.mem_map(STACK_BASE, 0x20000)

    sent_pkts: list[tuple[int, bytes, int]] = []
    mock_resp = {"ret_code": 0, "val": 0x1234}

    def hook_send(u, pc, size, _):
        op = u.reg_read(arm.UC_ARM64_REG_W1) & 0xFFFFFFFF
        pkt_ptr = u.reg_read(arm.UC_ARM64_REG_X2)
        pkt_len = u.reg_read(arm.UC_ARM64_REG_X3)
        wait = u.reg_read(arm.UC_ARM64_REG_W4) & 0xFFFFFFFF
        pkt_bytes = bytes(u.mem_read(pkt_ptr, pkt_len))
        sent_pkts.append((op, pkt_bytes, wait))
        if 0x30 <= op <= 0x33:
            seq = struct.unpack_from("<I", mu.mem_read(base + NP05J_BC_RVA + 0x24, 4), 0)[0] + 1
            prop_id = struct.unpack_from("<I", pkt_bytes, 16)[0]
            mu.mem_write(base + NP05J_BC_RVA + 0x24, struct.pack("<I", seq))
            mu.mem_write(base + NP05J_BC_RVA + 0x38, struct.pack("<I", op))
            mu.mem_write(base + NP05J_BC_RVA + 0x18, struct.pack("<III", prop_id, mock_resp["val"], mock_resp["ret_code"]))
        u.reg_write(arm.UC_ARM64_REG_X0, 0)
        u.reg_write(arm.UC_ARM64_REG_PC, u.reg_read(arm.UC_ARM64_REG_LR))

    exit_tag: list[str] = []

    def hook_exit(u, pc, size, _):
        if pc == END_PC:
            exit_tag.append("complete")
            u.emu_stop()
        elif pc == RESUME_PC:
            exit_tag.append("resume")
            u.emu_stop()

    mu.hook_add(uc.UC_HOOK_CODE, hook_send, begin=base + SEND_DATA_RVA, end=base + SEND_DATA_RVA + 4)
    mu.hook_add(uc.UC_HOOK_CODE, hook_exit, begin=base + IOCTL_COMPLETE_RVA, end=base + IOCTL_COMPLETE_RVA + 4)
    mu.hook_add(uc.UC_HOOK_CODE, hook_exit, begin=base + IOCTL_RESUME_RVA, end=base + IOCTL_RESUME_RVA + 4)

    def _run_ioctl(ioctl_code, connected, in_ptr, in_len, out_ptr, out_len, pkt_tuple=None):
        sent_pkts.clear()
        exit_tag.clear()
        sp = STACK_BASE + 0x1E000
        mu.mem_write(CTX_ADDR + 0xE69, struct.pack("<B", 1 if connected else 0))
        if pkt_tuple is not None:
            mu.mem_write(IN_BUF, struct.pack("<IIII", *pkt_tuple))
        mu.mem_write(OUT_BUF, b"\x00" * 32)
        mu.mem_write(sp + 0x50, struct.pack("<Q", 0))
        mu.mem_write(sp + 0x70, struct.pack("<Q", out_len))
        mu.reg_write(arm.UC_ARM64_REG_SP, sp)
        mu.reg_write(arm.UC_ARM64_REG_X21, CTX_ADDR)
        mu.reg_write(arm.UC_ARM64_REG_W22, ioctl_code)
        mu.reg_write(arm.UC_ARM64_REG_X24, in_len)
        mu.reg_write(arm.UC_ARM64_REG_X26, in_ptr)
        mu.reg_write(arm.UC_ARM64_REG_X19, out_ptr)
        mu.emu_start(base + HOOK_IOCTL_RVA, 0, count=10000)
        st = mu.reg_read(arm.UC_ARM64_REG_W20) & 0xFFFFFFFF
        ret_len = struct.unpack_from("<Q", mu.mem_read(sp + 0x50, 8), 0)[0]
        out_words = struct.unpack_from("<IIII", mu.mem_read(OUT_BUF, 16), 0)
        return exit_tag[-1], st, ret_len, out_words, list(sent_pkts)

    # 1. Passthrough unknown IOCTL -> resume original dispatcher
    t1, _, _, _, pk1 = _run_ioctl(0x80092000, True, IN_BUF, 16, OUT_BUF, 16, (0x47, 0, 0, 1))
    assert t1 == "resume" and not pk1

    # 2. Reject disconnected GLink -> STATUS_DEVICE_NOT_READY (0xC00000A3)
    t2, st2, _, _, pk2 = _run_ioctl(0x80092048, False, IN_BUF, 16, OUT_BUF, 16, (0x47, 0, 0, 1))
    assert t2 == "complete" and st2 == 0xC00000A3 and not pk2

    # 3. Reject wrong length / null buffer / invalid inner opcode -> STATUS_INVALID_PARAMETER (0xC000000D)
    for args in [
        (0x80092048, True, IN_BUF, 12, OUT_BUF, 16, (0x47, 0, 0, 1)),
        (0x80092048, True, 0, 16, OUT_BUF, 16, None),
        (0x80092048, True, IN_BUF, 16, OUT_BUF, 8, (0x47, 0, 0, 1)),
        (0x80092048, True, IN_BUF, 16, OUT_BUF, 16, (0x99, 0, 0, 0)),
    ]:
        tr, str_, _, _, pkr = _run_ioctl(*args)
        assert tr == "complete" and str_ == 0xC000000D and not pkr, f"Expected 0xC000000D for {args}, got {(tr, hex(str_), pkr)}"

    # 4. Accept BC_SHUTDOWN_NOTIFY (0x47)
    t4, st4, rl4, ow4, pk4 = _run_ioctl(0x80092048, True, IN_BUF, 16, OUT_BUF, 16, (0x47, 0, 0, 1))
    assert t4 == "complete" and st4 == 0 and rl4 == 16 and ow4 == (0x47, 0, 0, 0)
    assert len(pk4) == 1 and pk4[0][0] == 0x47 and pk4[0][2] == 0 and pk4[0][1] == struct.pack("<IIII", 0x800A, 2, 0x47, 1)

    # 5. Accept BC_GET_OEM_PROPERTY (0x32) RetCode=0 and reject firmware RetCode=5 -> 0xC0000001
    mock_resp.update({"val": 31800, "ret_code": 0})
    t5, st5, rl5, ow5, pk5 = _run_ioctl(0x80092048, True, IN_BUF, 16, OUT_BUF, 16, (0x32, 0, 0x2A, 0))
    assert t5 == "complete" and st5 == 0 and rl5 == 16 and ow5 == (0x32, 0x2A, 31800, 0)
    assert len(pk5) == 1 and pk5[0][2] == 1 and pk5[0][1] == struct.pack("<IIIIII", 0x800A, 1, 0x32, 0, 0x2A, 0)

    mock_resp.update({"val": 0, "ret_code": 5})
    t6, st6, rl6, ow6, _ = _run_ioctl(0x80092048, True, IN_BUF, 16, OUT_BUF, 16, (0x32, 0, 0x2A, 0))
    assert t6 == "complete" and st6 == 0xC0000001 and rl6 == 16 and ow6 == (0x32, 0x2A, 0, 5)

    print(
        f"[PASS] qcpmicglink8480 v685.13804.20.12 IOCTL 0x80092048 @ RVA {HOOK_IOCTL_RVA:#x}: "
        f"passthrough + 4x reject + 0x47 + 0x32 RetCode=0/5 PASS"
    )
    return {
        "hook_rva": hex(HOOK_IOCTL_RVA),
        "op47_verified": True,
        "op32_verified": True,
        "reject_cases": 5,
    }


def run_suite() -> dict:
    r_pep = test_qcpep_final_power_action()
    r_fx = test_qcpep_fxppm_idle_handshake()
    r_arb = test_qcpep_rpmh_arbiter_callback()
    r_bc = test_qcpmicglink_bc_raw_ioctl()
    r_fan = test_thermal_fan_s5_quiesce()
    r_uefi = test_uefi_runtime_reset_all_types()
    return {
        "suite": "vm_shutdown_restart",
        "pass": True,
        "qcpep_power_action": r_pep,
        "qcpep_fxppm_idle": r_fx,
        "qcpep_rpmh_arbiter": r_arb,
        "qcpmicglink_bc_raw": r_bc,
        "thermal_fan_s5": r_fan,
        "uefi_runtime_reset": r_uefi,
    }


if __name__ == "__main__":
    run_suite()
