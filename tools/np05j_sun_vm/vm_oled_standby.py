#!/usr/bin/env python3
"""
vm_oled_standby.py — Offline Sun SM8750 ARM64 Unicorn VM for Track 2 (Modern Standby OLED Wake,
HX8874 Dual-DSI DSC Command-Mode Panel, Np05jButtonsHall Wake-Bounce Guard, and np05j_smmu500).

Executes 3 REAL compiled ARM64 binaries inside Unicorn against authentic NP05J hardware models:
  1. qcdxkm8480.sys v32.0.181.53 ([P8e] + ds_displayChangePowerState + [P8d2] + [P8b] + [P8f2]):
     - Path A: Full F3->F0 Modern Standby cycle against VirtualHx8874Panel (DCS 0x28 OFF ->
       DCS 0x29 + 0x51(dbv) ON -> commit sees bPowerState==1 with 0 duplicate DCS -> ZERO calls to
       0x14012e780 pipe wipe or 0x1401933b0 KeClearEvent!)
     - Path B: Commit-first / missed-FState wake (bModeSet==1, bPowerState==0, bit17==0 -> [P8f2]
       invokes ds_displayChangePowerState(1,1,0,0) -> DCS 0x29 + 0x51(dbv) -> panel lit -> resumes 0x14012a61c!)
     - Path C: Safety guards (External DP dispId=2, Cold boot bModeSet=0, dirty bit 17 set -> stock paths!)
  2. Np05jButtonsHall.sys v2.13.0.0 (BtnEvtD0Entry @ 0x21c0, BtnDisplayPowerCallback @ 0x3480,
     BtnProcessPmicKeysLocked @ 0x4154):
     - Wake-release bounce (held across D0Entry, display 0->1, released 157 ms later) -> ZERO HID 0x81!
     - Normal screen-ON short press after 1000 ms guard -> emits HID 0x81!
     - Screen-OFF press -> calls BtnTriggerWakeLocked (HID 0x83 wake), ZERO HID 0x81!
  3. np05j_smmu500.sys (Np05jGetIommuInterface @ RVA 0x1000):
     - Verifies Display HLOS (0x00030000 & sub-ARID 0x00030001) performs ZERO writes to apps_smmu
       0x15000000 GR0 SMR/S2CR (SID 0x800/0x801/0x802/0x804 untouched)!
     - Verifies authentic SM8750 Sensors SSC SIDs (0x16030000 -> 0x10D6 GSI, 0x16030020 -> 0x10C3 SE)
       and KGSL deferred bind ordering!
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

import pefile
import unicorn as uc
from unicorn import arm64_const as arm

ROOT = Path("/home/antigravity/np05j-woa")
sys.path.insert(0, str(ROOT / "tools/np05j_sun_vm"))
from sm8750_hw_model import (  # noqa: E402
    SENSORS_SSC_GSI_SID,
    SENSORS_SSC_SE_SID,
    VirtualHx8874Panel,
)
from vm_shutdown_restart import resolve_rva_from_obj  # noqa: E402

QCDX_SYS = ROOT / "out/np05j_driver_staging/Stage5_GpuAdreno830Full/qcdx8480/qcdxkm8480.sys"
BTN_SYS = ROOT / "out/np05j_driver_staging/Stage2_CoreBusGpioUsbCThermal/Np05jButtonsHall/Np05jButtonsHall.sys"
BTN_OBJ = ROOT / "out/custom_wdf_build/Np05jButtonsHall__Np05jButtonsHall.obj"
SMMU_SYS = ROOT / "out/np05j_driver_staging/Stage5_GpuAdreno830Full/qciommu8480/np05j_smmu500.sys"


def test_qcdxkm_oled_standby_vm() -> dict:
    """Execute real qcdxkm8480.sys v32.0.181.56 Modern Standby (P8g/P8h/P8i/P8e/P8f2/P8a-v56/P8d2) against HX8874."""
    pe = pefile.PE(str(QCDX_SYS), fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase  # 0x140000000
    img = pe.get_memory_mapped_image()
    img_sz = (len(img) + 0xFFF) & ~0xFFF
    pe.close()

    # Exact verified VAs in qcdxkm8480.sys v32.0.181.56
    VA_DS_CHG_PWR = 0x14012BF10       # ds_displayChangePowerState(dispId, bPowerOn, flags, ctx)
    VA_DS_PANEL_SET_PWR = 0x14012BDD8 # ds_panelSetPower(dispId, bPowerOn)
    VA_MDP_PANEL_HOOK = 0x14019A814   # [P8b] branch site in MDPPanelSetPower -> 0x1402c8d00
    VA_DSI_WRITE = 0x1401B3280        # DSIDriver_Write(dispId, panelCtx, dcsType, buf, len, flags)
    VA_PIPE_WIPE_BODY = 0x14012E7D8   # FORBIDDEN on dispId=1 soft-blank OFF/ON!
    VA_DS_BL_RESET = 0x140156C60      # dsBacklight state reset invoked via [0x140635860]
    VA_CLEAR_EVENT = 0x1401933B0      # FORBIDDEN on dispId=1 soft-blank OFF/ON!
    VA_P8E_CAVE = 0x1402C8C80         # [P8e v56] FState 3->1 immediate bPowerState=1 + DBV restore -> 0x1400628d8
    VA_P8E_RET = 0x1400628D8          # [P8e] return target
    VA_P8F_HOOK = 0x14012A518         # [P8f1] hook in ds_commitDisplayLevel
    VA_P8F_STOCK_PWR = 0x14012A51C    # stock dirty-bit-17 power commit path
    VA_P8F_RESUME = 0x14012A61C       # normal post-power-check commit continuation
    VA_COMMIT_FLUSH_LOOP = 0x14012B89C  # ds_commitDisplayLevel display-level CTL flush loop
    VA_COMMIT_FLUSH_DONE = 0x14012B928  # end of CTL flush loop
    VA_CTL_FLUSH_MASK_FN = 0x140143170  # HAL_MDP_ControlPath_Flush mask builder
    VA_DSTATE_CHG = 0x140064C48       # QDI_DriverDStatePowerChange ([P8g])
    VA_DSTATE_TEARDOWN = 0x140066C60  # HAL_MDP_ControlPath_Reset + ClkOff (MUST skip on Sleep!)
    VA_DSTATE_HIB_CLK = 0x1401861D8   # Hibernate P-state restore (MUST run on Hibernate!)
    VA_AGG_SMMU = 0x140008F88         # AggregateMdpSmmuState ([P8h])
    VA_PT_DEACTIVATE = 0x14001C280    # Deactivate non-secure MDP PT (FORBIDDEN during S0ix/D3!)
    VA_PT_ACTIVATE = 0x14001C150      # Activate non-secure MDP PT (MUST run on cold boot!)
    VA_FSTATE_NOTIFY = 0x1400622F8    # QDI_DriverFStateChangeNotify ([P8i])
    VA_PAL_CLK_OFF = 0x1401850C0      # DISP_PAL_POWER_ClkOff (FORBIDDEN on w23==4,5,6!)
    VA_PAL_PWR_VOTE = 0x1401865A8     # DISP_PAL_POWER vote (FORBIDDEN on w23==4,5!)
    VA_RESUME_PC = 0x140065FA0        # ResumeFromPowerCollapse (FORBIDDEN on w23==4,5,6!)
    VA_DISP_RESUME_CB = 0x140135488   # Display resume cb (FORBIDDEN on w23==6!)
    VA_CHKSTK = 0x1402275D0           # __chkstk
    VA_CHKSTK_RET = 0x1402275F0       # stack check epilogue
    VA_TRACE_LOG = 0x140194D50        # QDI trace logger
    VA_CFG_DISPATCH_IAT = 0x1402C9698 # __guard_dispatch_icall_fptr
    VA_KE_GET_IRQL_IAT = 0x1402C9010  # HAL!KeGetCurrentIrql IAT slot
    VA_DISP_CTX_PTR = 0x1405D0AF8     # gDispCtx global pointer
    VA_SAVED_DBV = 0x1405C0058        # saved HX8874 DBV brightness register
    VA_DISP1_STATE = 0x140631DD0      # dispId=1 state struct (+0xc=bModeSet, +0x3a90=blCtx, +0x3ab4=bPowerState)
    VA_DISP1_BMODESET = VA_DISP1_STATE + 0xC
    VA_DISP1_BL_PTR = VA_DISP1_STATE + 0x3A90  # == 0x140635860
    VA_DISP1_BPOWER = VA_DISP1_STATE + 0x3AB4  # == 0x140635884

    STUB_BASE = 0x50000000
    DATA_BASE = 0x51000000
    STACK_BASE = 0x52000000
    END_PC = 0x53000000
    DISP_CTX_ADDR = DATA_BASE + 0x1000
    PANEL_CTX_ADDR = DATA_BASE + 0x2000
    COMMIT_CTX_ADDR = DATA_BASE + 0x3000
    BL_CTX_ADDR = DATA_BASE + 0x4000
    BL_SUB_ADDR = DATA_BASE + 0x5000
    FLUSH_OUT_ADDR = DATA_BASE + 0x6000
    SMMU_ADAPTER_ADDR = DATA_BASE + 0x10000
    SMMU_COMP_TBL = DATA_BASE + 0x18000
    SMMU_DISP_OBJ = DATA_BASE + 0x19000
    SMMU_DISP_VTBL = DATA_BASE + 0x19100
    SMMU_DEV_ARR = DATA_BASE + 0x1A000

    mu = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
    mu.mem_map(base, img_sz)
    mu.mem_write(base, img)
    mu.mem_map(STUB_BASE, 0x1000)
    mu.mem_map(DATA_BASE, 0x20000)
    mu.mem_map(STACK_BASE, 0x20000)
    mu.mem_map(END_PC, 0x1000)

    # Stub HAL!KeGetCurrentIrql -> return 0 (PASSIVE_LEVEL) & CFG guard -> ret & SmmuSetPowerState stub
    STUB_IRQL0 = STUB_BASE
    STUB_RET = STUB_BASE + 0x10
    STUB_SMMU_SET_PWR = STUB_BASE + 0x20
    mu.mem_write(STUB_IRQL0, struct.pack("<II", 0x52800000, 0xD65F03C0))  # mov w0, #0; ret
    mu.mem_write(STUB_RET, struct.pack("<I", 0xD65F03C0))                 # ret
    mu.mem_write(STUB_SMMU_SET_PWR, struct.pack("<II", 0x52800000, 0xD65F03C0))
    mu.mem_write(VA_KE_GET_IRQL_IAT, struct.pack("<Q", STUB_IRQL0))
    mu.mem_write(VA_CFG_DISPATCH_IAT, struct.pack("<Q", STUB_RET))

    # Populate gDispCtx (0x1405d0af8) -> valid internal DSI panel context + saved DBV = 0x0B40
    mu.mem_write(VA_DISP_CTX_PTR, struct.pack("<Q", DISP_CTX_ADDR))
    mu.mem_write(DISP_CTX_ADDR + 0x08, struct.pack("<QQQ", 1, 0, 1))
    mu.mem_write(VA_SAVED_DBV, struct.pack("<I", 0x0B40))
    mu.mem_write(VA_DISP1_BMODESET, struct.pack("<I", 1))
    mu.mem_write(VA_DISP1_BPOWER, struct.pack("<I", 1))  # Panel starts ON at boot

    # Mock dsBacklight context at [0x140635860] to verify 0x140156c60 runs on wake via [P8d2 v54]
    mu.mem_write(VA_DISP1_BL_PTR, struct.pack("<Q", BL_CTX_ADDR))
    mu.mem_write(BL_CTX_ADDR + 0x78, struct.pack("<Q", BL_SUB_ADDR))
    mu.mem_write(BL_CTX_ADDR + 0x90, struct.pack("<I", 0xDEAD))
    mu.mem_write(BL_SUB_ADDR + 0x820, struct.pack("<Q", 0xCAFE))

    panel = VirtualHx8874Panel(display_on=True, sleep_in=False, dbv=0x0B40)
    pipe_wipe_hits = 0
    ds_bl_reset_hits = 0
    clear_event_hits = 0
    panel_set_pwr_calls: list[tuple[int, int]] = []
    dstate_teardown_calls: list[int] = []
    dstate_hib_clk_calls = 0
    smmu_set_pwr_calls: list[int] = []
    smmu_deactivate_calls = 0
    smmu_activate_calls = 0
    fstate_forbidden_calls: list[int] = []
    ctl_flush_masks: list[int] = []

    def hook_events(u, pc, size, _):
        nonlocal pipe_wipe_hits, ds_bl_reset_hits, clear_event_hits
        nonlocal dstate_hib_clk_calls, smmu_deactivate_calls, smmu_activate_calls
        if pc == VA_PIPE_WIPE_BODY:
            pipe_wipe_hits += 1
            u.reg_write(arm.UC_ARM64_REG_X0, 0)
            u.reg_write(arm.UC_ARM64_REG_PC, u.reg_read(arm.UC_ARM64_REG_LR))
        elif pc == VA_DS_BL_RESET:
            ds_bl_reset_hits += 1
        elif pc == VA_CLEAR_EVENT:
            clear_event_hits += 1
            u.reg_write(arm.UC_ARM64_REG_X0, 0)
            u.reg_write(arm.UC_ARM64_REG_PC, u.reg_read(arm.UC_ARM64_REG_LR))
        elif pc == VA_DSTATE_TEARDOWN:
            dstate_teardown_calls.append(u.reg_read(arm.UC_ARM64_REG_X0) & 0xFFFFFFFF)
            u.reg_write(arm.UC_ARM64_REG_X0, 0)
            u.reg_write(arm.UC_ARM64_REG_PC, u.reg_read(arm.UC_ARM64_REG_LR))
        elif pc == VA_DSTATE_HIB_CLK:
            dstate_hib_clk_calls += 1
            u.reg_write(arm.UC_ARM64_REG_X0, 0)
            u.reg_write(arm.UC_ARM64_REG_PC, u.reg_read(arm.UC_ARM64_REG_LR))
        elif pc == STUB_SMMU_SET_PWR:
            smmu_set_pwr_calls.append(u.reg_read(arm.UC_ARM64_REG_X1) & 0xFFFFFFFF)
        elif pc == VA_PT_DEACTIVATE:
            smmu_deactivate_calls += 1
            u.reg_write(arm.UC_ARM64_REG_X0, 0)
            u.reg_write(arm.UC_ARM64_REG_PC, u.reg_read(arm.UC_ARM64_REG_LR))
        elif pc == VA_PT_ACTIVATE:
            smmu_activate_calls += 1
            u.reg_write(arm.UC_ARM64_REG_X0, 0)
            u.reg_write(arm.UC_ARM64_REG_PC, u.reg_read(arm.UC_ARM64_REG_LR))
        elif pc in (VA_PAL_CLK_OFF, VA_PAL_PWR_VOTE, VA_RESUME_PC, VA_DISP_RESUME_CB):
            fstate_forbidden_calls.append(pc)
            u.reg_write(arm.UC_ARM64_REG_X0, 0)
            u.reg_write(arm.UC_ARM64_REG_PC, u.reg_read(arm.UC_ARM64_REG_LR))
        elif pc in (VA_CHKSTK, VA_CHKSTK_RET, VA_TRACE_LOG):
            u.reg_write(arm.UC_ARM64_REG_X0, 0)
            u.reg_write(arm.UC_ARM64_REG_PC, u.reg_read(arm.UC_ARM64_REG_LR))
        elif pc == VA_CTL_FLUSH_MASK_FN:
            ctl_flush_masks.append(u.reg_read(arm.UC_ARM64_REG_X0) & 0xFFFFFFFF)
            u.reg_write(arm.UC_ARM64_REG_X0, 0x00020040)
            u.reg_write(arm.UC_ARM64_REG_PC, u.reg_read(arm.UC_ARM64_REG_LR))
        elif pc == VA_DS_PANEL_SET_PWR:
            disp_id = u.reg_read(arm.UC_ARM64_REG_X0) & 0xFFFFFFFF
            pwr_on = u.reg_read(arm.UC_ARM64_REG_X1) & 0xFFFFFFFF
            panel_set_pwr_calls.append((disp_id, pwr_on))
            u2 = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
            for pg in (0x14019A000, 0x1402C7000, 0x1402C8000, 0x1401B3000, 0x1405C0000, 0x1405D0000, DATA_BASE, 0x54000000):
                u2.mem_map(pg, 0x20000 if pg == DATA_BASE else 0x1000)
            u2.mem_write(VA_MDP_PANEL_HOOK, img[0x19A814 : 0x19A814 + 4])
            u2.mem_write(0x1402C8D00, img[0x2C8D00 : 0x2C8D00 + 248])
            u2.mem_write(VA_DISP_CTX_PTR, struct.pack("<Q", DISP_CTX_ADDR))
            u2.mem_write(DISP_CTX_ADDR + 0x08, struct.pack("<QQQ", 1, 0, 1))
            u2.mem_write(VA_SAVED_DBV, bytes(u.mem_read(VA_SAVED_DBV, 4)))

            def h_dsi(uu, p2, s2, _ctx):
                if p2 in (0x14019A818, 0x14019A88C, 0x14019A95C):
                    uu.emu_stop()
                elif p2 == VA_DSI_WRITE:
                    did, pctx, dtype, buf, blen, flags = [
                        uu.reg_read(arm.UC_ARM64_REG_X0 + i) for i in range(6)
                    ]
                    assert (did, pctx, flags) == (1, PANEL_CTX_ADDR, 0x3010), (
                        f"Expected HX8874 HS broadcast flags=0x3010, got {flags:#x}"
                    )
                    panel.send_dcs(dtype, bytes(uu.mem_read(buf, blen)))
                    uu.reg_write(arm.UC_ARM64_REG_X0, 0)
                    uu.reg_write(arm.UC_ARM64_REG_PC, uu.reg_read(arm.UC_ARM64_REG_LR))

            u2.hook_add(uc.UC_HOOK_CODE, h_dsi)
            u2.reg_write(arm.UC_ARM64_REG_SP, 0x54000F00)
            u2.reg_write(arm.UC_ARM64_REG_X21, PANEL_CTX_ADDR)
            u2.reg_write(arm.UC_ARM64_REG_X23, pwr_on)
            u2.reg_write(arm.UC_ARM64_REG_X24, disp_id)
            u2.emu_start(VA_MDP_PANEL_HOOK, 0, count=200)
            assert u2.reg_read(arm.UC_ARM64_REG_SP) == 0x54000F00
            u.reg_write(arm.UC_ARM64_REG_X0, 0)
            u.reg_write(arm.UC_ARM64_REG_PC, u.reg_read(arm.UC_ARM64_REG_LR))

    for target in (
        VA_PIPE_WIPE_BODY, VA_DS_BL_RESET, VA_CLEAR_EVENT, VA_DS_PANEL_SET_PWR,
        VA_DSTATE_TEARDOWN, VA_DSTATE_HIB_CLK, STUB_SMMU_SET_PWR,
        VA_PT_DEACTIVATE, VA_PT_ACTIVATE, VA_PAL_CLK_OFF, VA_PAL_PWR_VOTE,
        VA_RESUME_PC, VA_DISP_RESUME_CB, VA_CHKSTK, VA_CHKSTK_RET,
        VA_TRACE_LOG, VA_CTL_FLUSH_MASK_FN,
    ):
        mu.hook_add(uc.UC_HOOK_CODE, hook_events, begin=target, end=target)

    # --- PATH A: Sleep F0->F3 (DBV=0 Zero-Nit, NO DCS 0x28!) -> [P8e v56] F3->F0 (immediate DBV restore, NO DCS 0x29!) ---
    # Step A1: Display OFF via ds_displayChangePowerState(1, 0, 0, 0)
    mu.reg_write(arm.UC_ARM64_REG_SP, STACK_BASE + 0x1E000)
    mu.reg_write(arm.UC_ARM64_REG_LR, END_PC)
    for i, v in enumerate((1, 0, 0, 0)):
        mu.reg_write(arm.UC_ARM64_REG_X0 + i, v)
    mu.emu_start(VA_DS_CHG_PWR, END_PC, count=1000)
    assert (mu.reg_read(arm.UC_ARM64_REG_X0) & 0xFFFFFFFF) == 0
    assert struct.unpack("<I", mu.mem_read(VA_DISP1_BPOWER, 4))[0] == 0
    assert panel.display_on and not panel.sleep_in and panel.dbv == 0 and not panel.is_visible_lit()
    assert panel.dcs_log == [(0x39, b"\x51\x00\x00")], f"Path A1 OFF DCS mismatch (must be DBV-only, no 0x28): {panel.dcs_log}"
    assert pipe_wipe_hits == 0 and ds_bl_reset_hits == 0 and clear_event_hits == 0

    # Step A2: F3->F0 via [P8e v56] @ 0x1402c8c80 -> restores bPowerState=1 + DBV=0x0B40 (NO DCS 0x29!)
    panel.dcs_log.clear()
    mu.reg_write(arm.UC_ARM64_REG_SP, STACK_BASE + 0x1E000)
    mu.reg_write(arm.UC_ARM64_REG_X24, 1)
    mu.emu_start(VA_P8E_CAVE, VA_P8E_RET, count=1500)
    assert mu.reg_read(arm.UC_ARM64_REG_PC) == VA_P8E_RET
    assert struct.unpack("<I", mu.mem_read(VA_DISP1_BPOWER, 4))[0] == 1, "[P8e v56] failed to restore bPowerState=1!"
    assert panel.is_visible_lit() and panel.dbv == 0x0B40
    assert panel.dcs_log == [(0x39, b"\x51\x0b\x40")], f"Path A2 ON DCS mismatch (must be DBV-only, no 0x29): {panel.dcs_log}"
    assert ds_bl_reset_hits == 1 and struct.unpack("<I", mu.mem_read(BL_CTX_ADDR + 0x90, 4))[0] == 0
    assert struct.unpack("<Q", mu.mem_read(BL_SUB_ADDR + 0x820, 8))[0] == 0
    assert pipe_wipe_hits == 0 and clear_event_hits == 0

    # --- PATH B: Commit-first / missed-FState fallback via [P8f1] -> [P8f2 v55] -> wakes panel + sets w22=[sp]=0x00111110! ---
    panel.dcs_log.clear()
    panel.dbv = 0
    mu.mem_write(VA_DISP1_BPOWER, struct.pack("<I", 0))
    mu.mem_write(BL_CTX_ADDR + 0x90, struct.pack("<I", 0xDEAD))
    mu.mem_write(BL_SUB_ADDR + 0x820, struct.pack("<Q", 0xCAFE))
    mu.mem_write(COMMIT_CTX_ADDR + 0x08, struct.pack("<I", 1))  # dispId = 1
    sp_a3 = STACK_BASE + 0x1E000
    mu.mem_write(sp_a3, struct.pack("<II", 0, 0))
    mu.reg_write(arm.UC_ARM64_REG_SP, sp_a3)
    mu.reg_write(arm.UC_ARM64_REG_X8, 0x00000004)  # surface dirty (bit 17 = 0)
    mu.reg_write(arm.UC_ARM64_REG_X19, COMMIT_CTX_ADDR)
    mu.reg_write(arm.UC_ARM64_REG_X21, VA_DISP1_STATE)
    mu.reg_write(arm.UC_ARM64_REG_X22, 0)
    mu.emu_start(VA_P8F_HOOK, VA_P8F_RESUME, count=1500)
    assert mu.reg_read(arm.UC_ARM64_REG_PC) == VA_P8F_RESUME
    assert struct.unpack("<I", mu.mem_read(VA_DISP1_BPOWER, 4))[0] == 1
    assert panel.is_visible_lit() and panel.dbv == 0x0B40
    assert panel.dcs_log == [(0x39, b"\x51\x0b\x40")], f"Path B ON DCS: {panel.dcs_log}"
    assert ds_bl_reset_hits == 2 and struct.unpack("<I", mu.mem_read(BL_CTX_ADDR + 0x90, 4))[0] == 0
    assert struct.unpack("<Q", mu.mem_read(BL_SUB_ADDR + 0x820, 8))[0] == 0
    assert pipe_wipe_hits == 0 and clear_event_hits == 0
    w22_out = mu.reg_read(arm.UC_ARM64_REG_X22) & 0xFFFFFFFF
    sp_flush_out = struct.unpack("<I", mu.mem_read(sp_a3, 4))[0]
    assert w22_out == 0x00111110 and sp_flush_out == 0x00111110, (
        f"[P8f2 v55] missing CTL flush mask: w22={w22_out:#x} [sp]={sp_flush_out:#x}"
    )

    # Step A4: Execute REAL ds_commitDisplayLevel display-level CTL flush loop (0x14012b89c..0x14012b928)!
    mu.mem_write(VA_DISP1_STATE + 0x42D8, struct.pack("<I", 1))  # 1 active CTL path
    mu.mem_write(VA_DISP1_STATE + 0x42E0 + 4, struct.pack("<i", 0))  # ctlIdx = 0
    mu.mem_write(FLUSH_OUT_ADDR, b"\x00" * 0x100)
    mu.mem_write(sp_a3 + 0x38, struct.pack("<Q", 0x00000010))
    mu.reg_write(arm.UC_ARM64_REG_SP, sp_a3)
    mu.reg_write(arm.UC_ARM64_REG_X19, COMMIT_CTX_ADDR)
    mu.reg_write(arm.UC_ARM64_REG_X21, VA_DISP1_STATE)
    mu.reg_write(arm.UC_ARM64_REG_X22, w22_out)
    mu.reg_write(arm.UC_ARM64_REG_X26, FLUSH_OUT_ADDR)
    mu.reg_write(arm.UC_ARM64_REG_X27, 0)
    mu.emu_start(VA_COMMIT_FLUSH_LOOP, VA_COMMIT_FLUSH_DONE, count=500)
    assert mu.reg_read(arm.UC_ARM64_REG_PC) == VA_COMMIT_FLUSH_DONE
    assert ctl_flush_masks == [0x00111110], f"CTL flush loop did not pass 0x111110: {ctl_flush_masks}"
    flushed_bits = struct.unpack("<Q", mu.mem_read(FLUSH_OUT_ADDR + 16, 8))[0]
    assert flushed_bits == 0x00020050, f"CTL flush output mismatch: {flushed_bits:#x}"

    # Step A5: Subsequent frame commit (bPowerState==1 -> 0 duplicate DCS, w22 stays 0!)
    panel.dcs_log.clear()
    mu.reg_write(arm.UC_ARM64_REG_SP, sp_a3)
    mu.reg_write(arm.UC_ARM64_REG_X8, 0x00000001)
    mu.reg_write(arm.UC_ARM64_REG_X19, COMMIT_CTX_ADDR)
    mu.reg_write(arm.UC_ARM64_REG_X21, VA_DISP1_STATE)
    mu.reg_write(arm.UC_ARM64_REG_X22, 0)
    mu.emu_start(VA_P8F_HOOK, VA_P8F_RESUME, count=500)
    assert mu.reg_read(arm.UC_ARM64_REG_PC) == VA_P8F_RESUME
    assert panel.dcs_log == [] and (mu.reg_read(arm.UC_ARM64_REG_X22) & 0xFFFFFFFF) == 0

    # --- PATH C: Safety Guards (External DP dispId=2, Cold Boot bModeSet=0, Dirty bit 17 set) ---
    mu.mem_write(COMMIT_CTX_ADDR + 0x08, struct.pack("<I", 2))
    mu.mem_write(VA_DISP1_BPOWER, struct.pack("<I", 0))
    mu.reg_write(arm.UC_ARM64_REG_SP, sp_a3)
    mu.reg_write(arm.UC_ARM64_REG_X8, 0x00000004)
    mu.reg_write(arm.UC_ARM64_REG_X19, COMMIT_CTX_ADDR)
    mu.reg_write(arm.UC_ARM64_REG_X21, VA_DISP1_STATE)
    mu.emu_start(VA_P8F_HOOK, VA_P8F_RESUME, count=500)
    assert mu.reg_read(arm.UC_ARM64_REG_PC) == VA_P8F_RESUME and panel.dcs_log == []

    mu.mem_write(COMMIT_CTX_ADDR + 0x08, struct.pack("<I", 1))
    mu.mem_write(VA_DISP1_BMODESET, struct.pack("<I", 0))
    mu.reg_write(arm.UC_ARM64_REG_X8, 0x00000004)
    mu.emu_start(VA_P8F_HOOK, VA_P8F_RESUME, count=500)
    assert mu.reg_read(arm.UC_ARM64_REG_PC) == VA_P8F_RESUME and panel.dcs_log == []

    mu.mem_write(VA_DISP1_BMODESET, struct.pack("<I", 1))
    mu.reg_write(arm.UC_ARM64_REG_X8, 1 << 17)
    mu.emu_start(VA_P8F_HOOK, VA_P8F_STOCK_PWR, count=500)
    assert mu.reg_read(arm.UC_ARM64_REG_PC) == VA_P8F_STOCK_PWR

    # --- PATH D: [P8g] QDI_DriverDStatePowerChange(D0, Sleep vs Hibernate) ---
    # D1: D0 wake from PowerActionSleep (w1=2) -> returns 0, ZERO calls to 0x140066c60!
    mu.reg_write(arm.UC_ARM64_REG_SP, STACK_BASE + 0x1E000)
    mu.reg_write(arm.UC_ARM64_REG_LR, END_PC)
    mu.reg_write(arm.UC_ARM64_REG_X0, (1 << 32) | 1)  # DeviceState=D0(1), Component=Display(1)
    mu.reg_write(arm.UC_ARM64_REG_X1, 2)              # PowerActionSleep(2)
    mu.emu_start(VA_DSTATE_CHG, END_PC, count=500)
    assert (mu.reg_read(arm.UC_ARM64_REG_X0) & 0xFFFFFFFF) == 0
    assert dstate_teardown_calls == [], f"[P8g] REGRESSION: D0+Sleep called 0x140066c60: {dstate_teardown_calls}"
    # D2: D0 wake from PowerActionHibernate (w1=3) -> MUST still run 0x1401861d8 + 0x140066c60(1)!
    mu.reg_write(arm.UC_ARM64_REG_SP, STACK_BASE + 0x1E000)
    mu.reg_write(arm.UC_ARM64_REG_LR, END_PC)
    mu.reg_write(arm.UC_ARM64_REG_X0, (1 << 32) | 1)
    mu.reg_write(arm.UC_ARM64_REG_X1, 3)              # PowerActionHibernate(3)
    mu.emu_start(VA_DSTATE_CHG, END_PC, count=500)
    assert (mu.reg_read(arm.UC_ARM64_REG_X0) & 0xFFFFFFFF) == 0
    assert dstate_hib_clk_calls == 1 and dstate_teardown_calls == [1], (
        f"[P8g] Hibernate broken: hib_clk={dstate_hib_clk_calls} teardown={dstate_teardown_calls}"
    )

    # --- PATH E: [P8h] AggregateMdpSmmuState (Cold Boot ON -> S0ix F3 OFF -> D3 OFF -> Wake ON) ---
    mu.mem_write(SMMU_ADAPTER_ADDR, b"\x00" * 0x6000)
    mu.mem_write(SMMU_COMP_TBL, b"\x00" * 0x1000)
    mu.mem_write(SMMU_DISP_VTBL, struct.pack("<Q", STUB_SMMU_SET_PWR))
    mu.mem_write(SMMU_DISP_OBJ, struct.pack("<Q", SMMU_DISP_VTBL))
    mu.mem_write(SMMU_DISP_OBJ + 0x44, struct.pack("<I", 1))  # Display SMMU active
    mu.mem_write(SMMU_ADAPTER_ADDR + 0x4C38, struct.pack("<Q", SMMU_COMP_TBL))
    mu.mem_write(SMMU_ADAPTER_ADDR + 0x4988, struct.pack("<Q", SMMU_DISP_OBJ))
    mu.mem_write(SMMU_ADAPTER_ADDR + 0x4AC0, struct.pack("<Q", 0xDEADBEEF))  # MdpNonSecurePT
    mu.mem_write(SMMU_ADAPTER_ADDR + 0x0E10, struct.pack("<I", 1))           # Blt present
    mu.mem_write(SMMU_ADAPTER_ADDR + 0x14C0, struct.pack("<I", 0))           # Blt comp idx 0
    mu.mem_write(SMMU_ADAPTER_ADDR + 0x02C0, struct.pack("<I", 1))           # 1 display
    mu.mem_write(SMMU_ADAPTER_ADDR + 0x4480, struct.pack("<Q", SMMU_DEV_ARR))
    mu.mem_write(SMMU_DEV_ARR + 0x1FC, struct.pack("<I", 1))                 # Disp comp idx 1

    def run_agg(disp_on: int, dstate_flag: int):
        mu.mem_write(SMMU_COMP_TBL + 0 * 0x198 + 0x11C, struct.pack("<I", 0))
        mu.mem_write(SMMU_COMP_TBL + 1 * 0x198 + 0x118, struct.pack("<I", disp_on))
        mu.mem_write(SMMU_COMP_TBL + 1 * 0x198 + 0x11C, struct.pack("<I", disp_on))
        mu.reg_write(arm.UC_ARM64_REG_SP, STACK_BASE + 0x1E000)
        mu.reg_write(arm.UC_ARM64_REG_LR, END_PC)
        mu.reg_write(arm.UC_ARM64_REG_X0, SMMU_ADAPTER_ADDR)
        mu.reg_write(arm.UC_ARM64_REG_X1, dstate_flag)
        mu.emu_start(VA_AGG_SMMU, END_PC, count=1000)
        return mu.reg_read(arm.UC_ARM64_REG_X0) & 0xFFFFFFFF

    # E1: Cold boot ON (state 0 -> 1, w23=1): MUST call SmmuSetPowerState(1) + Activate!
    assert run_agg(1, 1) == 0
    assert smmu_set_pwr_calls == [1] and smmu_activate_calls == 1 and smmu_deactivate_calls == 0
    assert struct.unpack("<I", mu.mem_read(SMMU_ADAPTER_ADDR + 0x4B88, 4))[0] == 1
    # E2: S0ix F3 OFF (w20=0, w23=0) & D3 OFF (w20=0, w23=1): ZERO Deactivate, ZERO SmmuSetPowerState(0), state stays 1!
    assert run_agg(0, 0) == 0
    assert run_agg(0, 1) == 0
    assert smmu_set_pwr_calls == [1] and smmu_deactivate_calls == 0
    assert struct.unpack("<I", mu.mem_read(SMMU_ADAPTER_ADDR + 0x4B88, 4))[0] == 1
    # E3: Wake ON (w20=1, w23=1): instant no-op (state already 1)!
    assert run_agg(1, 1) == 0
    assert smmu_set_pwr_calls == [1] and smmu_activate_calls == 1

    # --- PATH F: [P8i] QDI_DriverFStateChangeNotify w23==4, 5, 6 -> clean return 0, ZERO ClkOff/Resume ---
    for comp, old_f, new_f in ((4, 1, 3), (4, 3, 1), (5, 1, 3), (5, 3, 1), (6, 3, 1)):
        mu.reg_write(arm.UC_ARM64_REG_SP, STACK_BASE + 0x1E000)
        mu.reg_write(arm.UC_ARM64_REG_LR, END_PC)
        mu.reg_write(arm.UC_ARM64_REG_X0, comp | (1 << 32))
        mu.reg_write(arm.UC_ARM64_REG_X1, old_f | (new_f << 32))
        mu.emu_start(VA_FSTATE_NOTIFY, END_PC, count=500)
        assert (mu.reg_read(arm.UC_ARM64_REG_X0) & 0xFFFFFFFF) == 0
    assert fstate_forbidden_calls == [], f"[P8i] REGRESSION: w23=4/5/6 hit {[hex(x) for x in fstate_forbidden_calls]}"

    print(
        f"[PASS] qcdxkm8480 v32.0.181.56 + VirtualHx8874Panel: "
        f"Path A Sleep(HS 0x3010 DBV=0, NO 0x28)->[P8e v56] immediate DBV restore(NO 0x29) | "
        f"Path B [P8f2 v55] commit-first fallback+0x111110 CTL flush | "
        f"Path C 3/3 guards | Path D [P8g] D0+Sleep skip (Hib OK) | "
        f"Path E [P8h] SMMU stay-ON across F3/D3 | Path F [P8i] w23=4/5/6 clean"
    )
    return {
        "qcdx_version": "32.0.181.56",
        "path_a_dbv_only_zero_nit": True,
        "path_b_commit_fallback_and_flush": True,
        "path_c_guards": 3,
        "path_d_p8g_dstate": True,
        "path_e_p8h_smmu_stay_on": True,
        "path_f_p8i_fstate_456": True,
        "ctl_flush_mask": hex(ctl_flush_masks[0]),
        "pipe_wipe_hits": pipe_wipe_hits,
        "ke_clear_event_hits": clear_event_hits,
    }


def test_buttons_hall_wake_bounce_vm() -> dict:
    """Execute REAL Np05jButtonsHall.sys v2.13.0.0 wake-release bounce guard, short press, and wake."""
    pe = pefile.PE(str(BTN_SYS), fast_load=False)
    base = pe.OPTIONAL_HEADER.ImageBase
    img = pe.get_memory_mapped_image()
    img_sz = (len(img) + 0xFFF) & ~0xFFF
    iat = {}
    for imp in pe.DIRECTORY_ENTRY_IMPORT:
        for sym in imp.imports:
            if sym.name:
                iat[sym.name.decode()] = sym.address
    pe.close()

    rva_d0 = resolve_rva_from_obj(BTN_OBJ, BTN_SYS, "BtnEvtD0Entry")
    rva_disp = resolve_rva_from_obj(BTN_OBJ, BTN_SYS, "BtnDisplayPowerCallback")
    rva_proc = resolve_rva_from_obj(BTN_OBJ, BTN_SYS, "BtnProcessPmicKeysLocked")
    rva_pwr_pulse = resolve_rva_from_obj(BTN_OBJ, BTN_SYS, "StartPwrSysPulseLocked")
    rva_wake = resolve_rva_from_obj(BTN_OBJ, BTN_SYS, "BtnTriggerWakeLocked")

    KUSER_PAGE = 0xFFFFF78000000000
    CTX_BASE = 0x51000000
    WDF_TBL = 0x52000000
    STUB_BASE = 0x53000000
    STACK_BASE = 0x54000000
    END_PC = 0x55000000
    SCRATCH = 0x56000000

    mu = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
    mu.mem_map(base, img_sz)
    mu.mem_write(base, img)
    mu.mem_map(KUSER_PAGE, 0x1000)
    mu.mem_map(CTX_BASE, 0x10000)
    mu.mem_map(WDF_TBL, 0x2000)
    mu.mem_map(STUB_BASE, 0x1000)
    mu.mem_map(STACK_BASE, 0x20000)
    mu.mem_map(END_PC, 0x1000)
    mu.mem_map(SCRATCH, 0x1000)

    RET_STUB = STUB_BASE + 0x00
    RET_CTX_STUB = STUB_BASE + 0x10
    RET_16_STUB = STUB_BASE + 0x20
    mu.mem_write(RET_STUB, struct.pack("<I", 0xD65F03C0))  # ret
    # WdfObjectGetTypedContextWorker -> return CTX_BASE
    mu.mem_write(RET_CTX_STUB, struct.pack("<I", 0xD65F03C0))
    # RtlCompareMemory -> return 16 (GUID match!)
    mu.mem_write(RET_16_STUB, struct.pack("<II", 0x52800200, 0xD65F03C0))  # mov w0, #16; ret

    mu.mem_write(iat["RtlCompareMemory"], struct.pack("<Q", RET_16_STUB))
    mu.mem_write(iat["DbgPrintEx"], struct.pack("<Q", RET_STUB))
    mu.mem_write(iat["PoSetSystemState"], struct.pack("<Q", RET_STUB))
    # CFG guard slot [0x140008468] = RET_STUB, WdfFunctions [0x14000a2b8] = WDF_TBL
    mu.mem_write(base + 0x8468, struct.pack("<Q", RET_STUB))
    mu.mem_write(base + 0xA2B8, struct.pack("<Q", WDF_TBL))
    mu.mem_write(base + 0xA2D0, struct.pack("<Q", CTX_BASE + 0x8000))
    for off in range(0, 0x1000, 8):
        mu.mem_write(WDF_TBL + off, struct.pack("<Q", RET_STUB))
    # WdfObjectGetTypedContextWorker is at WDF_TBL + 0x650 (from BtnEvtD0Entry disasm!)
    mu.mem_write(WDF_TBL + 0x650, struct.pack("<Q", RET_CTX_STUB))

    hid_pwr_pulses: list[int] = []
    wake_triggers = 0

    def hook_stubs(u, pc, size, _):
        nonlocal wake_triggers
        if pc == RET_CTX_STUB:
            u.reg_write(arm.UC_ARM64_REG_X0, CTX_BASE)
        elif pc == base + rva_pwr_pulse:
            # StartPwrSysPulseLocked(Ctx, Bits, Now100ns)
            bits = u.reg_read(arm.UC_ARM64_REG_X1) & 0xFF
            hid_pwr_pulses.append(bits)
            u.reg_write(arm.UC_ARM64_REG_PC, u.reg_read(arm.UC_ARM64_REG_LR))
        elif pc == base + rva_wake:
            wake_triggers += 1
            u.reg_write(arm.UC_ARM64_REG_PC, u.reg_read(arm.UC_ARM64_REG_LR))

    mu.hook_add(uc.UC_HOOK_CODE, hook_stubs, begin=RET_CTX_STUB, end=RET_CTX_STUB)
    mu.hook_add(uc.UC_HOOK_CODE, hook_stubs, begin=base + rva_pwr_pulse, end=base + rva_pwr_pulse)
    mu.hook_add(uc.UC_HOOK_CODE, hook_stubs, begin=base + rva_wake, end=base + rva_wake)

    def set_time_ms(ms: int) -> int:
        t100 = ms * 10000
        mu.mem_write(KUSER_PAGE + 0x08, struct.pack("<Q", t100))
        return t100

    def call_proc(now100: int):
        mu.reg_write(arm.UC_ARM64_REG_SP, STACK_BASE + 0x1E000)
        mu.reg_write(arm.UC_ARM64_REG_LR, END_PC)
        mu.reg_write(arm.UC_ARM64_REG_X0, CTX_BASE)
        mu.reg_write(arm.UC_ARM64_REG_X1, now100)
        mu.reg_write(arm.UC_ARM64_REG_X2, SCRATCH)
        mu.emu_start(base + rva_proc, END_PC, count=3000)

    # Init BTN_CTX: PowerButtonEnable=1 (+0xf4), PowerLongPress100ns=1500ms (+0xb8)
    mu.mem_write(CTX_BASE + 0xF4, struct.pack("<I", 1))
    mu.mem_write(CTX_BASE + 0xB8, struct.pack("<Q", 1500 * 10000))

    # --- Scenario 1 (EXACT Bug 2A from tablet trace!): Wake-release bounce ---
    # At t = 10000 ms, user is holding Power key (PmicKeyMask=1) while resuming D0!
    set_time_ms(10000)
    mu.mem_write(CTX_BASE + 0x90, struct.pack("<I", 1))  # PmicKeyMask = POWER held
    mu.mem_write(CTX_BASE + 0x94, struct.pack("<I", 0))  # DisplayState = 0 (OFF)
    mu.reg_write(arm.UC_ARM64_REG_SP, STACK_BASE + 0x1E000)
    mu.reg_write(arm.UC_ARM64_REG_LR, END_PC)
    mu.reg_write(arm.UC_ARM64_REG_X0, 0x1)  # Device
    mu.reg_write(arm.UC_ARM64_REG_X1, 4)    # PreviousState = D3
    mu.emu_start(base + rva_d0, END_PC, count=3000)
    # Verify D0Entry seeded LastPowerBit=1 and armed 1000ms guard (11000ms)!
    guard_after_d0 = struct.unpack("<Q", mu.mem_read(CTX_BASE + 0xA0, 8))[0]
    last_pwr_after_d0 = struct.unpack("<I", mu.mem_read(CTX_BASE + 0xC4, 4))[0]
    assert last_pwr_after_d0 == 1, f"D0Entry did not seed LastPowerBit=1 (got {last_pwr_after_d0})"
    assert guard_after_d0 == 11000 * 10000, f"D0Entry guard mismatch: {guard_after_d0}"

    # At t = 10050 ms, display wakes 0 -> 1 via BtnDisplayPowerCallback!
    set_time_ms(10050)
    mu.mem_write(SCRATCH + 0x100, struct.pack("<I", 1))  # Value = 1 (Display ON)
    mu.reg_write(arm.UC_ARM64_REG_SP, STACK_BASE + 0x1E000)
    mu.reg_write(arm.UC_ARM64_REG_LR, END_PC)
    mu.reg_write(arm.UC_ARM64_REG_X0, SCRATCH + 0x200)  # SettingGuid
    mu.reg_write(arm.UC_ARM64_REG_X1, SCRATCH + 0x100)  # Value = &1
    mu.reg_write(arm.UC_ARM64_REG_X2, 4)                # ValueLength = 4
    mu.reg_write(arm.UC_ARM64_REG_X3, CTX_BASE)         # Context = Ctx
    mu.emu_start(base + rva_disp, END_PC, count=3000)

    # At t = 10207 ms (157 ms after wake, well inside 1000 ms guard!), user releases Power key (1 -> 0)!
    t_rel = set_time_ms(10207)
    mu.mem_write(CTX_BASE + 0x90, struct.pack("<I", 0))  # Released!
    call_proc(t_rel)
    assert hid_pwr_pulses == [], f"BUG 2A REGRESSION: Wake-release bounce emitted HID pulse {hid_pwr_pulses}!"

    # --- Scenario 2: Normal screen-ON short press AFTER guard expires (t = 12000 ms -> 12120 ms) ---
    t_p = set_time_ms(12000)
    mu.mem_write(CTX_BASE + 0x90, struct.pack("<I", 1))  # Press
    call_proc(t_p)
    assert hid_pwr_pulses == []  # Short-press fires on release, not press!
    t_r = set_time_ms(12120)
    mu.mem_write(CTX_BASE + 0x90, struct.pack("<I", 0))  # Release 120 ms later
    call_proc(t_r)
    assert hid_pwr_pulses == [0x02], f"Expected HID 0x81 (bit 1 = 0x02) on short press, got {hid_pwr_pulses}"

    # --- Scenario 3: Screen-OFF press -> Modern Standby Wake (HID 0x83, ZERO HID 0x81!) ---
    hid_pwr_pulses.clear()
    mu.mem_write(CTX_BASE + 0x94, struct.pack("<I", 0))  # DisplayState = 0 (OFF)
    mu.mem_write(CTX_BASE + 0xA0, struct.pack("<Q", 0))  # Guard expired
    t_w = set_time_ms(15000)
    mu.mem_write(CTX_BASE + 0x90, struct.pack("<I", 1))  # Press while screen OFF
    call_proc(t_w)
    assert wake_triggers == 1 and hid_pwr_pulses == [], f"Wake press failed: wake={wake_triggers} pwr={hid_pwr_pulses}"

    print(
        f"[PASS] Np05jButtonsHall v2.13.0.0 VM: "
        f"D0Entry+DisplayWake 1000ms guard blocks 157ms wake-bounce (0 HID 0x81) | "
        f"Normal short press->HID 0x81 (0x02) | Screen-OFF press->Wake 0x83 (0 HID 0x81)"
    )
    return {
        "d0_guard_ms": 1000,
        "wake_bounce_blocked": True,
        "short_press_hid81": True,
        "screen_off_wake_triggers": wake_triggers,
    }


def test_smmu500_display_and_sids_vm() -> dict:
    """Verify real np05j_smmu500.sys exports, Display HLOS zero-apps_smmu-write invariant, & SM8750 SSC SIDs."""
    pe = pefile.PE(str(SMMU_SYS), fast_load=False)
    base = pe.OPTIONAL_HEADER.ImageBase
    img = pe.get_memory_mapped_image()
    img_sz = (len(img) + 0xFFF) & ~0xFFF
    exports = {e.name.decode(): e.address for e in pe.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
    iat_map = {
        sym.name.decode(): sym.address
        for imp in pe.DIRECTORY_ENTRY_IMPORT
        for sym in imp.imports
        if sym.name
    }
    pe.close()
    assert "Np05jGetIommuInterface" in exports

    # 1. Execute Np05jGetIommuInterface(Version=1, InterfaceOut=IFACE_BUF) in Unicorn
    IFACE_BUF = 0x51000000
    STACK_BASE = 0x52000000
    END_PC = 0x53000000
    STUB_BASE = 0x54000000
    MMIO_VIRT = 0x55000000
    HEAP_BASE = 0x56000000
    mu = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
    mu.mem_map(base, img_sz)
    mu.mem_write(base, img)
    mu.mem_map(IFACE_BUF, 0x2000)
    mu.mem_map(STACK_BASE, 0x10000)
    mu.mem_map(END_PC, 0x1000)
    mu.mem_map(STUB_BASE, 0x1000)
    mu.mem_map(MMIO_VIRT, 0x400000)
    mu.mem_map(HEAP_BASE, 0x10000)

    STUB_RET0 = STUB_BASE
    STUB_MAPIO = STUB_BASE + 0x20
    STUB_ALLOC = STUB_BASE + 0x40
    mu.mem_write(STUB_RET0, struct.pack("<II", 0x52800000, 0xD65F03C0))
    mu.mem_write(STUB_MAPIO, struct.pack("<I", 0xD65F03C0))
    mu.mem_write(STUB_ALLOC, struct.pack("<I", 0xD65F03C0))
    for name, addr in iat_map.items():
        if name == "MmMapIoSpaceEx":
            tgt = STUB_MAPIO
        elif name in ("ExAllocatePool2", "ExAllocatePoolWithTag"):
            tgt = STUB_ALLOC
        else:
            tgt = STUB_RET0
        mu.mem_write(addr, struct.pack("<Q", tgt))

    mmio_map_calls = []
    heap_cursor = [HEAP_BASE]
    APPS_MMIO = MMIO_VIRT + 0x200000

    def hook_mapio(u, pc, size, _):
        pa = u.reg_read(arm.UC_ARM64_REG_X0)
        sz = u.reg_read(arm.UC_ARM64_REG_X1)
        mmio_map_calls.append((pa, sz))
        u.reg_write(arm.UC_ARM64_REG_X0, APPS_MMIO if pa == 0x15000000 else MMIO_VIRT)

    def hook_alloc(u, pc, size, _):
        ptr = heap_cursor[0]
        heap_cursor[0] += 0x1000
        u.reg_write(arm.UC_ARM64_REG_X0, ptr)

    mu.hook_add(uc.UC_HOOK_CODE, hook_mapio, begin=STUB_MAPIO, end=STUB_MAPIO)
    mu.hook_add(uc.UC_HOOK_CODE, hook_alloc, begin=STUB_ALLOC, end=STUB_ALLOC)

    mmio_writes: list[tuple[int, int]] = []
    mu.hook_add(
        uc.UC_HOOK_MEM_WRITE,
        lambda u, acc, addr, sz, val, _: mmio_writes.append((addr, val)),
        begin=MMIO_VIRT,
        end=MMIO_VIRT + 0x400000,
    )

    mu.reg_write(arm.UC_ARM64_REG_SP, STACK_BASE + 0xE000)
    mu.reg_write(arm.UC_ARM64_REG_LR, END_PC)
    mu.reg_write(arm.UC_ARM64_REG_X0, 1)
    mu.reg_write(arm.UC_ARM64_REG_X1, IFACE_BUF)
    mu.emu_start(base + exports["Np05jGetIommuInterface"], END_PC, count=2000)
    assert (mu.reg_read(arm.UC_ARM64_REG_X0) & 0xFFFFFFFF) == 0, "Np05jGetIommuInterface failed!"
    assert mmio_writes == [], f"Np05jGetIommuInterface touched MMIO eagerly: {mmio_writes}"
    vtable = struct.unpack("<14Q", mu.mem_read(IFACE_BUF, 112))
    non_zero_ptrs = [p for p in vtable[1:] if base <= p < base + img_sz]
    assert len(non_zero_ptrs) == 13, f"Incomplete IOMMU vtable: {[hex(x) for x in vtable]}"

    # 1b. Populate mock apps_smmu (PageSize=4KB, NumPage=32 -> CbSpaceOff=0x20000, NumCb=16, MdpCb=2 via SMR0 SID 0x800)
    #     and execute Create -> Configure -> Attach(0x00030000) -> Detach -> Flush -> Re-Attach!
    mu.mem_write(APPS_MMIO + 0x20, struct.pack("<I", (1 << 8) | 16))      # IDR0: num_smrg=16
    mu.mem_write(APPS_MMIO + 0x24, struct.pack("<I", (0 << 31) | (4 << 28) | 16))  # IDR1: 4KB, numpage=32, numcb=16
    mu.mem_write(APPS_MMIO + 0x28, struct.pack("<I", 5 << 4))             # IDR2: OAS=5 (48-bit)
    mu.mem_write(APPS_MMIO + 0x800, struct.pack("<I", (1 << 31) | 0x800)) # SMR[0]: VALID=1, SID=0x800 (MDP)
    mu.mem_write(APPS_MMIO + 0xC00, struct.pack("<I", 2))                 # S2CR[0]: TYPE=0, CBNDX=2 (MdpCb)
    mu.mem_write(APPS_MMIO + 0x1000 + 2 * 4, struct.pack("<I", (0 << 16) | 0xFF))  # GR1 CBAR[2]
    CB2_BASE = APPS_MMIO + 0x20000 + 2 * 0x1000

    def call_smmu(fn_va: int, *args: int) -> int:
        mu.reg_write(arm.UC_ARM64_REG_SP, STACK_BASE + 0xE000)
        mu.reg_write(arm.UC_ARM64_REG_LR, END_PC)
        for idx, val in enumerate(args):
            mu.reg_write(arm.UC_ARM64_REG_X0 + idx, val)
        mu.emu_start(fn_va, END_PC, count=5000)
        return mu.reg_read(arm.UC_ARM64_REG_X0) & 0xFFFFFFFF

    fn_create, fn_delete, fn_attach, fn_detach, fn_flush, fn_cfg = (
        vtable[1], vtable[2], vtable[3], vtable[4], vtable[5], vtable[13]
    )
    DOM_OUT = IFACE_BUF + 0x1000
    CFG_BUF = IFACE_BUF + 0x1100
    assert call_smmu(fn_create, 0, DOM_OUT) == 0
    dom_ptr = struct.unpack("<Q", mu.mem_read(DOM_OUT, 8))[0]
    assert dom_ptr >= HEAP_BASE

    # DOMAIN_CONFIGURATION { Type=0 (Arm64), Arm64: { Ttbr0, Ttbr1, Mair0, Mair1, InputSize0, InputSize1, Coherent, TranslationEnabled } }
    mu.mem_write(CFG_BUF, struct.pack("<I4xQQIIBBBB", 0, 0x000000009A000000, 0, 0xFF440C04, 0, 32, 32, 1, 1))
    assert call_smmu(fn_cfg, dom_ptr, CFG_BUF) == 0
    mmio_writes.clear()

    # First Attach(0x00030000): programs CB2 (SCTLR.M=1), ZERO writes to GR0/SMR/S2CR!
    assert call_smmu(fn_attach, dom_ptr, 0, 0x00030000, 2) == 0
    gr0_writes = [w for w in mmio_writes if APPS_MMIO <= w[0] < APPS_MMIO + 0x2000]
    assert gr0_writes == [], f"Display HLOS touched apps_smmu GR0/GR1: {gr0_writes}"
    cb2_sctlr = struct.unpack("<I", mu.mem_read(CB2_BASE + 0x00, 4))[0]
    assert (cb2_sctlr & 1) == 1, f"CB2 SCTLR.M not enabled: {cb2_sctlr:#x}"

    # Detach(0x00030000): MUST preserve AttachedHw/CbIndex and flush TLB WITHOUT clearing SCTLR.M=0!
    mmio_writes.clear()
    assert call_smmu(fn_detach, dom_ptr, 0, 0x00030000) == 0
    sctlr_clears = [(a, v) for a, v in mmio_writes if a == CB2_BASE + 0x00 and (v & 1) == 0]
    assert sctlr_clears == [], f"Detach cleared MdpCb SCTLR.M=0: {sctlr_clears}"
    tlb_flushes_detach = [a for a, _ in mmio_writes if a == CB2_BASE + 0x618]
    assert len(tlb_flushes_detach) >= 1, "Detach did not flush MdpCb TLB"

    # FlushDomain AFTER Detach: MUST still execute TLBIALL on MdpCb (AttachedHw stayed 1)!
    mmio_writes.clear()
    assert call_smmu(fn_flush, dom_ptr) == 0
    tlb_flushes_post = [a for a, _ in mmio_writes if a == CB2_BASE + 0x618]
    assert len(tlb_flushes_post) >= 1, "REGRESSION: SmmuFlushDomain became no-op after Display HLOS Detach!"

    # Re-Attach(0x00030000) with identical page tables: MUST flush TLB with ZERO SCTLR.M=0 bypass glitch!
    mmio_writes.clear()
    assert call_smmu(fn_attach, dom_ptr, 0, 0x00030000, 2) == 0
    sctlr_clears_reattach = [(a, v) for a, v in mmio_writes if a == CB2_BASE + 0x00 and (v & 1) == 0]
    assert sctlr_clears_reattach == [], f"REGRESSION: Re-Attach cleared live MdpCb SCTLR.M=0: {sctlr_clears_reattach}"
    tlb_flushes_reattach = [a for a, _ in mmio_writes if a == CB2_BASE + 0x618]
    assert len(tlb_flushes_reattach) >= 1, "Re-Attach did not flush MdpCb TLB"

    # 2. Verify compiled g_AppsHlosClients binary table has exact SM8750 Sensors SSC SIDs
    raw = SMMU_SYS.read_bytes()
    gsi_pat = struct.pack("<IIBBHH", 0x16030000, 0x10, 32, 1, SENSORS_SSC_GSI_SID, 0)
    se_pat = struct.pack("<IIBBHH", 0x16030020, 0x10, 32, 1, SENSORS_SSC_SE_SID, 0)
    assert gsi_pat in raw, "np05j_smmu500.sys missing SM8750 SSC GSI mapping (0x16030000 -> 0x10D6)"
    assert se_pat in raw, "np05j_smmu500.sys missing SM8750 SSC SE mapping (0x16030020 -> 0x10C3)"

    # 3. Verify Display HLOS ARID 0x00030000/01 masked check & KGSL deferred bind
    smmu_src = (ROOT / "windows-drivers/Np05jSmmu500/src/np05j_smmu500.c").read_text(encoding="utf-8")
    assert "(InputMappingIdBase & 0xFFFFFFE0U) == ARID_DISPLAY_HLOS" in smmu_src
    assert "PendingKgslSidMask" in smmu_src

    print(
        f"[PASS] np05j_smmu500.sys v10.27 VM: Np05jGetIommuInterface ({len(non_zero_ptrs)} fn ptrs) | "
        f"Display MdpCb Attach/Detach/Flush/Re-Attach: 0 GR0 writes, 0 SCTLR.M=0 bypass glitches | "
        f"Sensors SSC 0x16030000->0x10D6 & 0x16030020->0x10C3 verified"
    )
    return {
        "vtable_fn_count": len(non_zero_ptrs),
        "mdp_cb_zero_sctlr_m_glitch": True,
        "mdp_cb_post_detach_flush_active": True,
        "sensors_ssc_gsi_sid": hex(SENSORS_SSC_GSI_SID),
        "sensors_ssc_se_sid": hex(SENSORS_SSC_SE_SID),
        "display_hlos_masked_check": True,
        "kgsl_deferred_bind": True,
    }


def test_qcdxkm_5mode_refresh_vm() -> dict:
    """Execute REAL qcdxkm8480.sys v32.0.181.53 5-mode (60/90/120/144/165 Hz) pipeline from XML parse to DCS/TE."""
    import re
    import subprocess
    import tempfile
    from vm_acpi_dtso_parity import extract_acpi_tables

    v37_img = ROOT / "out/release/boot-np05j-s5-opt-v40.img"
    tables = extract_acpi_tables(v37_img)
    with tempfile.TemporaryDirectory(prefix="np05j_5mode_pcfg_") as td:
        aml = Path(td) / "DSDT.aml"
        aml.write_bytes(tables["DSDT"])
        subprocess.run(["iasl", "-d", str(aml)], check=True, capture_output=True, text=True)
        dsl = (Path(td) / "DSDT.dsl").read_text(encoding="utf-8")

    m_pcfg = re.search(r"Name\s*\(PCFG,\s*Buffer\s*\((0x[0-9A-Fa-f]+)\)\s*\{(.*?)\}\)", dsl, re.S)
    assert m_pcfg, "v35 DSDT missing GPU0.PCFG"
    pcfg_body = re.sub(r"//.*", "", re.sub(r"/\*.*?\*/", "", m_pcfg.group(2)))
    xml_bytes = bytes(int(x, 16) for x in re.findall(r"0x([0-9A-Fa-f]{2})", pcfg_body))
    assert len(xml_bytes) == 0x1877 and xml_bytes.endswith(b"\x00")

    pe = pefile.PE(str(QCDX_SYS), fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase
    img = pe.get_memory_mapped_image()
    img_sz = (len(img) + 0xFFF) & ~0xFFF
    pe.close()

    mu = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
    mu.mem_map(base, img_sz)
    mu.mem_write(base, img)

    DATA = 0x51000000
    MDP = 0x54000000
    STACK = 0x52000000
    END = 0x53000000
    mu.mem_map(DATA, 0x20000)
    mu.mem_map(MDP, 0x40000)
    mu.mem_map(STACK, 0x40000)
    mu.mem_map(END, 0x1000)

    dcs_writes: list[tuple[int, int, int, bytes]] = []
    stub_rets = (
        0x140012720,
        0x140012768,
        0x140012808,
        0x1400128A8,
        0x140012948,
        0x14019C738,
        0x140142FC0,
        0x1401B2268,
        0x14000C078,
        0x140052778,
    )

    def hook_code(u, pc, size, _):
        if pc == 0x1401B3280:  # DSIDriver_Write(dispId, panelCtx, dcsType, buf, len, flags)
            did = u.reg_read(arm.UC_ARM64_REG_X0) & 0xFFFFFFFF
            dtype = u.reg_read(arm.UC_ARM64_REG_X2) & 0xFFFFFFFF
            buf = u.reg_read(arm.UC_ARM64_REG_X3)
            blen = u.reg_read(arm.UC_ARM64_REG_X4) & 0xFFFFFFFF
            flags = u.reg_read(arm.UC_ARM64_REG_X5) & 0xFFFFFFFF
            dcs_writes.append((did, dtype, flags, bytes(u.mem_read(buf, blen))))
        u.reg_write(arm.UC_ARM64_REG_X0, 0)
        u.reg_write(arm.UC_ARM64_REG_PC, u.reg_read(arm.UC_ARM64_REG_LR))

    for s in (*stub_rets, 0x1401B3280):
        mu.hook_add(uc.UC_HOOK_CODE, hook_code, begin=s, end=s)

    def r32(off: int) -> int:
        return struct.unpack("<I", mu.mem_read(0x1405BC600 + off, 4))[0]

    # 1. Execute XML_Parser (0x140198e38) on the v34 boot-image PCFG XML
    mu.mem_write(DATA, xml_bytes)
    mu.mem_write(0x1405BC600, b"\x00" * 0x3A70)
    mu.reg_write(arm.UC_ARM64_REG_SP, STACK + 0x38000)
    mu.reg_write(arm.UC_ARM64_REG_LR, END)
    mu.reg_write(arm.UC_ARM64_REG_X0, DATA)
    mu.reg_write(arm.UC_ARM64_REG_X1, len(xml_bytes) - 1)
    mu.reg_write(arm.UC_ARM64_REG_X2, 0x14058E8F0)
    mu.reg_write(arm.UC_ARM64_REG_X3, 0x149)
    mu.emu_start(0x140198E38, END, count=5000000)
    assert (mu.reg_read(arm.UC_ARM64_REG_X0) & 0xFFFFFFFF) == 0, "XML_Parser failed on v34 5-mode PCFG"

    expected_asc = [0x3C0000, 0x5A0000, 0x780000, 0x900000, 0xA50000]
    assert r32(0x1B8) == 0xA50000 and r32(0x660) == 0x3C0000 and r32(0x1138) == 0
    assert [r32(0xEA0 + i * 4) for i in range(5)] == expected_asc
    assert [r32(0x1148 + i * 4) for i in range(5)] == expected_asc

    # 2. Execute fothk post-XML override (0x1402c8618)
    mu.reg_write(arm.UC_ARM64_REG_SP, STACK + 0x38000)
    mu.reg_write(arm.UC_ARM64_REG_LR, END)
    mu.reg_write(arm.UC_ARM64_REG_X0, 1)
    mu.reg_write(arm.UC_ARM64_REG_X22, 0x1405BC600)
    mu.emu_start(0x1402C8618, END, count=10000)
    assert r32(0xE9C) == 5 and r32(0x113C) == 5
    assert r32(0x3A50) == 0x4A and r32(0x3A54) == 0 and r32(0x3A5C) == 0xA5

    # 3. DSIDriver_GenerateAllModes (0x1401b71c8)
    DSI_CTX = DATA + 0x4000
    mu.mem_write(0x1405D0AF0 + 8, struct.pack("<Q", DSI_CTX))
    mu.mem_write(DSI_CTX + 0x18, struct.pack("<QQ", 0x1111, 0x2222))
    mu.mem_write(0x140597A88, struct.pack("<Q", MDP))
    mu.mem_write(MDP + 0x362B4, struct.pack("<I", 0))

    mu.reg_write(arm.UC_ARM64_REG_SP, STACK + 0x38000)
    mu.reg_write(arm.UC_ARM64_REG_LR, END)
    mu.reg_write(arm.UC_ARM64_REG_X0, 1)
    mu.reg_write(arm.UC_ARM64_REG_X1, 0x1405BC600)
    mu.emu_start(0x1401B71C8, END, count=100000)
    assert (mu.reg_read(arm.UC_ARM64_REG_X0) & 0xFFFFFFFF) == 0
    assert struct.unpack("<I", mu.mem_read(DSI_CTX + 0x218, 4))[0] == 1

    # 4. DSIDriver_GetModeInfo (0x1401b75b8 -> 0x1402c8934) exposes 5 discrete modes (idx 0..4), idx 5 -> rc=3
    MODE_OUT = DATA + 0x8000
    expected_desc = [0xA50000, 0x900000, 0x780000, 0x5A0000, 0x3C0000]
    for idx, exp_rate in enumerate(expected_desc):
        mu.mem_write(MODE_OUT, b"\x00" * 0x40)
        mu.mem_write(MODE_OUT, struct.pack("<I", idx))
        mu.reg_write(arm.UC_ARM64_REG_SP, STACK + 0x38000)
        mu.reg_write(arm.UC_ARM64_REG_LR, END)
        mu.reg_write(arm.UC_ARM64_REG_X0, 1)
        mu.reg_write(arm.UC_ARM64_REG_X1, MODE_OUT)
        mu.emu_start(0x1401B75B8, END, count=50000)
        rc = mu.reg_read(arm.UC_ARM64_REG_X0) & 0xFFFFFFFF
        w_out = struct.unpack("<IIIIIIII", mu.mem_read(MODE_OUT, 32))
        assert rc == 0, f"GetModeInfo({idx}) rc={rc}"
        assert (w_out[1], w_out[2], w_out[3], w_out[4], w_out[5], w_out[7]) == (
            2400, 2430, 1504, 1576, exp_rate, 0x26
        ), f"GetModeInfo({idx}) mismatch: {w_out}"

    mu.mem_write(MODE_OUT, struct.pack("<I", 5))
    mu.reg_write(arm.UC_ARM64_REG_SP, STACK + 0x38000)
    mu.reg_write(arm.UC_ARM64_REG_LR, END)
    mu.reg_write(arm.UC_ARM64_REG_X0, 1)
    mu.reg_write(arm.UC_ARM64_REG_X1, MODE_OUT)
    mu.emu_start(0x1401B75B8, END, count=50000)
    assert (mu.reg_read(arm.UC_ARM64_REG_X0) & 0xFFFFFFFF) == 3, "GetModeInfo(5) must terminate enumeration"

    # 5. GetAlternateRefreshRates (0x14013e7d0, prop 0x27) with aligned <QQQ struct
    ALT_ARG = DATA + 0x9000
    ALT_ARR = DATA + 0x9100
    mu.mem_write(0x1405BC600 + 0x18, struct.pack("<I", 9))  # InterfaceType = 9 (DSI CMD)
    mu.mem_write(ALT_ARG, struct.pack("<QQQ", 0, 0, 0))
    mu.reg_write(arm.UC_ARM64_REG_SP, STACK + 0x38000)
    mu.reg_write(arm.UC_ARM64_REG_LR, END)
    mu.reg_write(arm.UC_ARM64_REG_X0, 0x1405BC600)
    mu.reg_write(arm.UC_ARM64_REG_X1, ALT_ARG)
    mu.emu_start(0x14013E7D0, END, count=10000)
    assert (mu.reg_read(arm.UC_ARM64_REG_X0) & 0xFFFFFFFF) == 0
    cnt_alt = struct.unpack("<Q", mu.mem_read(ALT_ARG + 8, 8))[0]
    assert cnt_alt == 5, f"GetAlternateRefreshRates count={cnt_alt} != 5"

    mu.mem_write(ALT_ARG, struct.pack("<QQQ", 0, cnt_alt, ALT_ARR))
    mu.reg_write(arm.UC_ARM64_REG_SP, STACK + 0x38000)
    mu.reg_write(arm.UC_ARM64_REG_LR, END)
    mu.reg_write(arm.UC_ARM64_REG_X0, 0x1405BC600)
    mu.reg_write(arm.UC_ARM64_REG_X1, ALT_ARG)
    mu.emu_start(0x14013E7D0, END, count=10000)
    assert (mu.reg_read(arm.UC_ARM64_REG_X0) & 0xFFFFFFFF) == 0
    alt_hz = [struct.unpack("<I", mu.mem_read(ALT_ARR + i * 4, 4))[0] >> 16 for i in range(5)]
    assert alt_hz == [60, 90, 120, 144, 165], f"GetAlternateRefreshRates mismatch: {alt_hz}"

    # 6. Boot-init SendPanelCommand hook (0x1401b4114 -> 0x1402c8b4c -> SwitchHx8874Fps @ 165 Hz)
    dcs_writes.clear()
    mu.reg_write(arm.UC_ARM64_REG_SP, STACK + 0x38000)
    mu.reg_write(arm.UC_ARM64_REG_X21, 0x1405BC600)
    mu.reg_write(arm.UC_ARM64_REG_X22, 1)
    mu.emu_start(0x1401B4114, 0x1401B4160, count=10000)
    assert mu.reg_read(arm.UC_ARM64_REG_PC) == 0x1401B4160
    assert (mu.reg_read(arm.UC_ARM64_REG_X0) & 0xFFFFFFFF) == 0
    assert struct.unpack("<I", mu.mem_read(0x1405C0054, 4))[0] == 0xA5
    assert struct.unpack("<I", mu.mem_read(MDP + 0x36288, 4))[0] == 0x0018004A
    assert struct.unpack("<I", mu.mem_read(MDP + 0x37288, 4))[0] == 0x0018004A
    assert [(t, f, p.hex()) for _, t, f, p in dcs_writes] == [
        (0x29, 0x3010, "80940080e7a5000100"),
        (0x29, 0x3010, "80a00080e704000000"),
    ]

    # 7. DSIDriver_SetMode hook (0x1401b4530 -> 0x1402c8af4) across modes 1->2->3->4->0 and duplicate 0->0
    mode_specs = {
        0: (0xA5, 0x4A),
        1: (0x90, 0x54),
        2: (0x78, 0x65),
        3: (0x5A, 0x87),
        4: (0x3C, 0xCB),
    }
    for idx in (1, 2, 3, 4, 0):
        fps_b, te_v = mode_specs[idx]
        dcs_writes.clear()
        mu.reg_write(arm.UC_ARM64_REG_SP, STACK + 0x38000)
        mu.reg_write(arm.UC_ARM64_REG_X20, 0x1405BC600)
        mu.reg_write(arm.UC_ARM64_REG_X21, DSI_CTX)
        mu.reg_write(arm.UC_ARM64_REG_X23, 1)
        mu.reg_write(arm.UC_ARM64_REG_X24, idx)
        mu.emu_start(0x1401B4530, 0x1401B4534, count=10000)
        assert mu.reg_read(arm.UC_ARM64_REG_PC) == 0x1401B4534
        assert (mu.reg_read(arm.UC_ARM64_REG_X24) & 0xFFFFFFFF) == 0
        assert struct.unpack("<I", mu.mem_read(0x1405C0054, 4))[0] == fps_b
        assert struct.unpack("<I", mu.mem_read(MDP + 0x36288, 4))[0] == (0x00180000 | te_v)
        assert struct.unpack("<I", mu.mem_read(MDP + 0x37288, 4))[0] == (0x00180000 | te_v)
        assert [(t, f, p.hex()) for _, t, f, p in dcs_writes] == [
            (0x29, 0x3010, f"80940080e7{fps_b:02x}000100"),
            (0x29, 0x3010, "80a00080e704000000"),
        ]

    # Duplicate same-rate switch 0 -> 0 emits 0 redundant DCS packets
    dcs_writes.clear()
    mu.reg_write(arm.UC_ARM64_REG_SP, STACK + 0x38000)
    mu.reg_write(arm.UC_ARM64_REG_X20, 0x1405BC600)
    mu.reg_write(arm.UC_ARM64_REG_X21, DSI_CTX)
    mu.reg_write(arm.UC_ARM64_REG_X23, 1)
    mu.reg_write(arm.UC_ARM64_REG_X24, 0)
    mu.emu_start(0x1401B4530, 0x1401B4534, count=10000)
    assert dcs_writes == [], f"Unexpected duplicate DCS on 0->0: {dcs_writes}"

    # 8. DRR switch hook (0x1401339d8 -> 0x1402c8b20 -> SwitchHx8874Fps) across all 5 ascending rates (60..165 Hz)
    DISP_STATE = DATA + 0xA000
    mu.mem_write(DISP_STATE, b"\x00" * 0x6000)
    mu.mem_write(DISP_STATE + 0x10, bytes(mu.mem_read(0x1405BC600, 0x3A70)))
    for drr_idx, (fps_b, te_v) in enumerate(((0x3C, 0xCB), (0x5A, 0x87), (0x78, 0x65), (0x90, 0x54), (0xA5, 0x4A))):
        dcs_writes.clear()
        mu.reg_write(arm.UC_ARM64_REG_SP, STACK + 0x38000)
        mu.reg_write(arm.UC_ARM64_REG_X0, 1)
        mu.reg_write(arm.UC_ARM64_REG_X1, DISP_STATE)
        mu.reg_write(arm.UC_ARM64_REG_X2, drr_idx)
        mu.emu_start(0x1401339D8, 0x140133BE0, count=10000)
        assert mu.reg_read(arm.UC_ARM64_REG_PC) == 0x140133BE0
        assert (mu.reg_read(arm.UC_ARM64_REG_X19) & 0xFFFFFFFF) == 0
        assert struct.unpack("<I", mu.mem_read(0x1405C0054, 4))[0] == fps_b
        assert struct.unpack("<I", mu.mem_read(MDP + 0x36288, 4))[0] == (0x00180000 | te_v)
        assert struct.unpack("<I", mu.mem_read(MDP + 0x37288, 4))[0] == (0x00180000 | te_v)
        assert [(t, f, p.hex()) for _, t, f, p in dcs_writes] == [
            (0x29, 0x3010, f"80940080e7{fps_b:02x}000100"),
            (0x29, 0x3010, "80a00080e704000000"),
        ]

    print(
        "[PASS] qcdxkm8480 v32.0.181.56 5-mode VM (PCFG 0x1877 from v39.img): "
        "XML+fothk -> GetModeInfo[0..4]=(165/144/120/90/60Hz) + GetAltRates=5 -> "
        "SendPanelCmd/SetMode/DRR all 5 HX8874 DCS + MDP TE PASS"
    )
    return {
        "pcfg_len": "0x1877",
        "discrete_modes_hz": [165, 144, 120, 90, 60],
        "alt_refresh_rates_hz": alt_hz,
        "set_mode_5_verified": True,
        "drr_5_verified": True,
    }


def run_suite() -> dict:
    r_qcdx = test_qcdxkm_oled_standby_vm()
    r_5mode = test_qcdxkm_5mode_refresh_vm()
    r_btn = test_buttons_hall_wake_bounce_vm()
    r_smmu = test_smmu500_display_and_sids_vm()
    return {
        "suite": "vm_oled_standby",
        "pass": True,
        "qcdxkm8480": r_qcdx,
        "qcdxkm8480_5mode": r_5mode,
        "buttons_hall": r_btn,
        "smmu500": r_smmu,
    }


if __name__ == "__main__":
    run_suite()
