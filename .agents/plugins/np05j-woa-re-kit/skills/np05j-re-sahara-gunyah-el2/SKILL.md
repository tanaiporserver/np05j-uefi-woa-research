---
name: np05j-re-sahara-gunyah-el2
description: Triage Qualcomm Sahara 64-bit MemoryDebug ramdumps (VID 0x19d2 PID 0x0112) and Gunyah EL2 hypervisor crashes on NP05J SM8750P: GRMH/HYPM/NFDT mailbox checks, HYP_LOG vgic_list_irq (deliver.c:1976) traces, VCPU ELR_EL2 -> Windows ntoskrnl correlation, OCIMEM NOCERR/TZ logs, and GIC INTID mapping.
---

# Sahara Ramdump & Gunyah EL2 / vGIC Forensics (NP05J / SM8750P)

Use this skill whenever pulling or analyzing a live USB Sahara MemoryDebug ramdump (`19d2:0112`, `"ZTE MemoryDump Mode"`) or debugging Gunyah EL2 panics (`vgic_list_irq`, `TZ_SECURE_WDOG_TRIGGER_ID`, `NOCERR`, `XPU`).

## Non-Negotiable Hardware Safety Rules

1. **NEVER send `SAHARA_RESET`** during dump collection unless explicitly requested by the user (keeps the device alive in MemoryDebug for follow-up surgical slices).
2. **NEVER read `< 0x80000000` outside `ramdump_manifest.json`:**
   - Verified empirically on NP05J: XBL Sahara MemoryDebug allows reading the 31 advertised `< 0x80000000` manifest regions (`OCIMEM`, `CODERAM`, `DATARAM`, `MSGRAM0..15`, `SHRM_MEM`, `DCC_*`, `CPUCPFW`, `IPA_*`, `SOCCP_*`), and **immediately drops/resets the USB session (`Errno 5` -> disconnect)** on any non-manifest read (e.g. `0x146AC000`).
3. **Never modify historical `usb_ramdump_live_*` directories.**

## Fast `< 1s` Triage Pipeline

1. **Automated Dump Summary:**
   - Call `np05j-re-mcp:ramdump_triage(dump_dir)` (or run `python3 scripts/sahara_el2_triage.py <dump_dir>`) to decode:
     - `FDT_MAILBOX_819F5000.bin`: `GRMH @ 0x819F5F00`, `HYPM @ 0x819F5F80` (XOR32 check), `NFDT @ 0x819F5FC0`.
     - `HYP_LOG_80280000.bin`: secondary core cold boots (`0x33f` = cores `0..5, 8, 9`) + `Assert failed` + `TZ_SECURE_WDOG_TRIGGER_ID`.
     - `OCIMEM.BIN`: `NOCERR`, `SGIFtlErr`, `SGIReset`, `SWDogBark`, TZ diag tail.
     - `RST_STAT.BIN`, `PMIC_PON.BIN`, `FSM_STS.BIN`, `MSGRAM7.BIN`.
2. **Gunyah `vgic_list_irq` (`deliver.c:1976`) Exact Correlation:**
   - Map `vgic+0xe8` VCPU table (`vcpu[0..5, 8, 9]`), locate the stack frame containing PAC-stripped low-21-bit `0x0cdb54` (`assert_failed` -> `bl 0x80003d70`), extract trapped `GICD_IROUTER` offset (`0x6000 + INTID*8`), read guest `ELR_EL2` (`VCPU+0x138`) inside `WIN_DDR_880000000.bin` (`ntoskrnl.exe`), and call `np05j-re-mcp:arm64_gic_irq_map(intid)` to pinpoint the owning DTS/DSDT peripheral.
3. **Framebuffer Check:**
   - Render `FB_FC800000.bin` (`0xFC800000`, `1920x1504` / `BGRA`) when checking whether boot reached Project Silicium splash, Windows spinner, BSOD, or MemoryDump overlay.

See [sm8750-gunyah-el2-map.md](./references/sm8750-gunyah-el2-map.md) for verified Gunyah EL2 PA/offsets, VCPU structs, and known `0x8006b4c0` bug mechanics.
