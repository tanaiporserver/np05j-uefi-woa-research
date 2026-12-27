---
name: np05j-uefi-acpi-build
description: Build and verify the NP05J Mu-Silicium UEFI boot image and staged ACPI tables (DSDT Stage 0-6, FADT/MADT/GTDT/IORT .aslc). Use when editing np05jPkg (DXE drivers, MemoryMapLib, ConfigurationMapLib), DSDT.asl, Pakala .aslc tables, patched Qualcomm DXEs, or producing RAM-only boot-np05j*.img variants.
---

# NP05J UEFI + ACPI Build

Root: `/home/antigravity/np05j-woa`. Output image: `Mu-Silicium/Mu-np05j.img` (Android boot v4, FD @ `0xA7100000`, 3 MiB).

## Key files
- Platform: `Mu-Silicium/Platforms/ZTE/np05jPkg/` (`np05j.dsc`, `np05j.fdf`, `Include/DXE.inc|APRIORI.inc|RAW.inc`)
- Memory / Config map: `Mu-Silicium/Platforms/ZTE/np05jPkg/Library/MemoryMapLib/MemoryMapLib.c`, `Mu-Silicium/Platforms/ZTE/np05jPkg/Library/ConfigurationMapLib/ConfigurationMapLib.c` (`EnableDisplayThread = 0`)
- Custom DXEs (`Mu-Silicium/Platforms/ZTE/np05jPkg/Drivers/`): `Np05jPcie0Dxe`, `Np05jGpuPrepDxe`, `Np05jFanInitDxe`, `Np05jUsbCTypeCDxe` (ReadyToBoot boots `FULL_ADSP_DTB` `0x24` + `FULL_ADSP` `0x01`; CDSP auto-boot kept disabled until RAM-boot verified), `Np05jUsbHostModeDxe`, `Np05jCpuPerfDxe`, `Np05jTouchInitDxe`, `Np05jFastbootDxe`
- SMMU Static Bypass DXEs: `Np05jHalIommuDxe` (15-method `EFI_HAL_IOMMU_PROTOCOL` rev `0x10002`, scans all 132 SM8750P SMRs `0..131`) + `GunyahRmDxe/Np05jSmmuStaticBypass.c`
- `Np05jFastbootDxe` OEM lab commands: `oem smmu-probe`, `oem pcie-probe`, `oem gic-probe`, `oem mbi-test`, `oem touch-probe`, `oem bt-probe`/`bt-enable`/`bt-disable`, `oem boot-adsp`, `oem adsp-ping`, `oem adsp-smem-dump`, `oem cdsp-diag`, `oem cdsp-smem-dump`, `oem cdsp-assign`, `oem cdsp-qmp-on`/`pwr`, `oem cdsp-ping`/`cdsp-ping-sig1`, `oem boot-cdsp` (and `-dtb`/`-noqmp`/`-nom`/`-withproxy`/`-noassign`), `oem boot-soccp`
- DSDT / Fixed tables: `Mu-Silicium/Silicium-ACPI/Platforms/ZTE/np05j/DSDT.asl` (stage-gated `NP05J_ACPI_STAGE`), `Mu-Silicium/Silicium-ACPI/Silicon/Qualcomm/Pakala/*.aslc` (generated `AcpiBuildConfig.h`, `DSDT_stageN.aml`, `DSDT.aml` — do not hand-edit)
- Patched Qualcomm DXEs: `Mu-Silicium/Binaries/np05j/` (from `tools/dxe_patcher/patch_np05j_dxes.py`, `tools/dxe_patcher/patches_np05j.json`)
- Upstream patches (high risk): `Mu-Silicium/Silicon/Qualcomm/QcomPkg/Library/ErrataPatchesLib/ShellCode.h`, `Mu-Silicium/Silicon/Silicium/SiliciumPkg/Library/KernelErrataPatcherLib/Winload.c`

## Procedure
1. **Edit** source (`DSDT.asl` / `.aslc` / `np05jPkg` C). Keep Stage 5 nodes (`GPU0`, `SENS`/`SENN`/`SEND`, `CDSS`, `NSP0`, `IPCC @ 0x00406000` GSIV 261) properly gated and NEVER access XPU-locked `0x0C330000`/`0x0C340000` (only `0x0C300000` `aop_apps` is HLOS-safe).
2. **ACPI build + verify** (always `--verify-all` after DSDT/aslc edits):
   ```bash
   python3 tools/build_acpi.py --verify-all
   python3 tools/build_acpi.py --stage 5 --s0ix
   ```
   Expect `[PASS] ... 0 errors, 0 warnings, round-trip verified`. Never pass `--enable-its` or `--enable-qtmr` unless explicitly requested (they hang Gunyah EL1).
3. **Memory map & DXE checks**: if `MemoryMapLib.c` changed run `python3 tools/verify_memory_map.py`; if DXEs changed run `python3 tools/dxe_patcher/patch_np05j_dxes.py --verify` (`docs/np05j_dxe_patch_report.md`).
4. **UEFI build** (Cwd: `/home/antigravity/np05j-woa/Mu-Silicium`; long — run in background):
   ```bash
   python3 build_uefi.py -d np05j -r DEBUG
   ```
   Monitor `FVMAIN` usage in `Mu-Silicium/Build/BUILDLOG_np05jPkg.txt` — DEBUG builds run ~99% full (~1–4 KB free), so keep `Np05jFastbootDxe.c` compact.
5. **Stage & verify**: copy `Mu-Silicium/Mu-np05j.img` to `out/release/boot-np05j-<variant>.img`, record `md5sum`/`sha256sum`, update `out/release/SHA256SUMS.txt` and `docs/RELEASE_NOTES.md`.
6. **Never flash untested images**: safe `boot_a` is `boot-np05j-s5-sensors.img`. Testing is always RAM-only via `fastboot boot out/release/boot-np05j-<variant>.img`.

## Invariants
- FACP: S0ix bit 21 off unless `--s0ix`; PSCI via SMC; MADT no ITS; GTDT no MMIO QTMR; `Device (TREE)` / `SCM0` / `PIL0` only in Stage 6.
- `GLNK` `_DEP = {IPCC, RPEN, PEP0}`; `GIO0` retains `qcgpio` `_DSM`; never expose TZ GPIOs 40–43, 74.
- KEP `ShellCode.h`: zero `dc cvau` / `ic ialluis`; never touch `HvlEnlightenProcessor` or `ntoskrnl` opcode tables.
- **SMMU Static Bypass (QUP1/QUP2):** Attach HLOS SIDs (`0x00B6`, `0x00A3`, `0x0436`, `0x0423`) ONLY via `EFI_HAL_IOMMU_PROTOCOL` to a Non-CCA Mode B S1-Identity CB (`S2CR.TYPE=0`). NEVER write raw `0x15000000` SMMU registers, program `S2CR.TYPE=1` (BYPASS), call `gDS->SetMemorySpaceAttributes` on pre-mapped MMIO, or touch `$DISPLAY` (`0x0800`/`0x0802`) — doing so causes a black screen on boot.
