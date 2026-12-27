---
name: np05j-re-uefi-firmware
description: Inspect NP05J SM8750P boot firmware defensively: Android boot.img v4, BootShim (0x400 B), Mu-Silicium UEFI FV/LZMA DXEs, split Qualcomm MBN v6/v7 (.mdt + .bXX), PT_DYNAMIC symbols, PAC/BTI/SB hardening, and devcfg/featenabler tables.
---

# Qualcomm UEFI, BootShim & Split MBN Firmware Inspector (NP05J)

Use this skill for analyzing `boot.img`, MU-UEFI FD/FV modules (`ResetSystemRuntimeDxe`, `GunyahRmDxe`, `Np05jCpuPerfDxe`, `Np05jGpuPrepDxe`, `Np05jI2c8InitDxe`, `ArmCpuDxe`), `BootShim.S`, and split/monolithic Qualcomm ELF/MBN images (`hyp.img`, `tz.img`, `devcfg.img`, `featenabler`, `xbl_config.img`, `spss1p.mdt`).

## Procedure

1. **Split MBN Inspection (`.mdt` + `.b00..bXX`):**
   - Call `np05j-re-mcp:mbn_inspect_split(mdt_path)` (or run `python3 scripts/mbn_fv_inspector.py mbn <file.mdt>`) to merge segments in memory, validate `p_paddr`/`p_filesz`, decode `PT_DYNAMIC` entries, and scan AArch64 code segments for `PACIB`/`BTI`/`SB` hardening and stack canary patterns.
2. **UEFI FD / BootShim Audit:**
   - Run `python3 scripts/mbn_fv_inspector.py uefi <boot_or_fd.bin>` to inspect `BootShim` (`0x400 B` header, `ARMd` magic at `+0x38`, `FD_BASE` at `+0x08`, `FD_SIZE` at `+0x10`, zero `dc cvau` opcode check `0xD50B7B20` mask) and enumerate embedded UEFI FV (`_FVH`) volumes and `MZ` PE/TE headers.
3. **DXE Verification Rules (NP05J Gunyah EL2):**
   - **`BootShim`:** Zero `dc cvau` (use `dc cvac` only under `HCR_EL2.TPU`), `SMC64 0x42000c16` (`HYP_ASSIGN` `0x82600000`), XOR32 in `HYPM @ 0x819F5F80`.
   - **`ResetSystemRuntimeDxe`:** Must route both Cold & Warm reset to `SMC 0x84000009` (`PSCI_SYSTEM_RESET`) + runtime-converted `MPM_POWER_STATE_HOLD` (`0x01264000`) fallback; never rely on `PSCI_SYSTEM_RESET2 (0xC4000012)` alone.
   - **`Np05jCpuPerfDxe`:** Must skip `MRS AMCNTENSET0_EL0` probe at EL1.
   - **`GunyahRmDxe`:** Must run in `APRIORI DXE` before `Np05jUsbCTypeCDxe` and `Np05jFdtAcpiPatcherDxe`, copy `NFDT` to `EfiReservedMemoryType`, and scrub `HYPM` only at `ExitBootServices()`.
   - **`SPSSDxe`:** Exclude from WoA FD (`spss1p.mdt` signed with test key -> TZ `0x30001f`).

See [qcom-uefi-mbn-layouts.md](./references/qcom-uefi-mbn-layouts.md) for binary headers, FV offsets, and SM8750 memory contracts.
