# NP05J (SM8750P EL1) Deep Architectural Blueprint

Target Hardware: **nubia REDMAGIC Astra (`NP05J`)** — Qualcomm **SM8750P** ("Sun"/"Pakala"), Oryon Gen 2 ×8 (6 Prime/Perf + 2 Prime @ 3.53/4.32 GHz), Adreno 830v2 (`0x44050001`), Dual-DSI OLED `himax,hx8874-9p06` (2400×1504 @ 165Hz), UFS 4.0 (4Kn), 24 GB LPDDR5X, WCN7861 Peach (Wi-Fi 7 PCIe0 + BT 5.4 HSUART14), Dual TFA9874 amps.

Execution Privilege: **EL1 under Qualcomm Gunyah Hypervisor (EL2) + QTEE (EL3/Secure)**.

---

## 1. Full Boot Chain & Handoff Architecture

```text
1. XBL / ABL (Qualcomm Stock Bootloader, EL1 under Gunyah EL2)
   └─ Loads Android Boot Image v4 (`boot-np05j*.img`: BootShim + gzip(SILICIUM_UEFI.fd) + np05j.dtb)
2. BootShim (`Mu-Silicium/BootShim/BootShim.S`)
   └─ Copies 3 MiB UEFI FD to fixed `FD_BASE = 0xA7100000` using 64B unrolled LDP/STP loop
   └─ Executes `dsb sy; ic iallu; dsb sy; isb` before `br x5` (prevents stale I-cache on Oryon Gen 2)
3. SEC / PrePi (`Silicon/Silicium/SiliciumPkg/Sec/Sec.c` + `PakalaPkg/Library/PlatformSecLib/PlatformSec.c`)
   └─ `ArmSmmuDetach({0x800, 0x801, 0x802, 0x804})` detaches ABL MDP SMMU streams cleanly
   └─ Sets up stack (`0xA760D000`, 256 KiB) & MMU/caches from `MemoryMapLib.c` (47 no-map guards)
   └─ Clears ONLY active framebuffer scanlines (`2400*1504*4`) + 8B cursor tail with cache flush
   └─ Decompresses `FVMAIN_COMPACT` (LZMA GUID `EE4E5898-...`) → `FVMAIN`
4. DXE Core + Strict `APRIORI.inc` Dispatch
   ├─ Core/GIC/Timer/EnvDxe + `IortDtDxe` (bounds-checked `0xEDFE0DD0` FDT scan)
   ├─ Qualcomm Base Stack (`SmemDxe`, `DALSYSDxe`, `HWIODxe`, `ChipInfo`, `PlatformInfo`, `HALIOMMU`, `IPCC`, `CmdDb`, `Rpmh`, `Mailbox`, `QcomScmi`, `ClockDxe*`, `TLMM`, `I2C`, `SPMIDxe*`, `PmicDxeLa*`)
   ├─ Storage & Security (`UFSDxe*` w/ `.extra` link-wakeup trampoline, `TzDxeLA*`, `PILDxe*`, `PILProxyDxe`)
   ├─ `Np05jCpuPerfDxe` (unlocks Oryon 3.53/4.32 GHz BEFORE `SmBiosTableDxe` reads Type 4 clock!)
   ├─ USB & Native Display (`UsbConfigDxe*`, `UsbMsdDxe*`, `UsbPwrCtrlDxe*`, `QcomChargerDxeLA*`, `ButtonsDxe*`, `DisplayDxe*` [25-site Dual-DSI patch, `EnableDisplayThread=0`], `RscDxe*`, `FeatureEnablerDxe*`)
   ├─ Custom NP05J Platform DXEs (`Np05jFanInitDxe`, `Np05jUsbCTypeCDxe` [ReadyToBoot `FULL_ADSP`+`FULL_CDSP`], `Np05jTouchInitDxe`, `Np05jPcie0Dxe` [fail-safe PARF ECAM guard], `Np05jGpuPrepDxe`, `Np05jFastbootDxe` + `Np05jFastbootApp`)
   └─ ACPI Install (`AcpiTables.inf` → 7 `.aslc` + `DSDT.aml`) + `PakalaPkg/Library/AcpiTableUpdateLib`
      └─ Queries `EFI_SMEM_PROTOCOL(137)` → patches live 64-bit SocInfo PA into `DSDT.SOSI` (required within `DSDT[0..0x1000]` by `qcdxkm8480.sys GetChipInfo`) + ChipInfo/PlatformInfo globals
5. Windows Boot Manager (`bootmgfw.efi` → `winload.efi`) + KEP v2
   ├─ `KernelErrataPatcherLib/Winload.c` hooks `ExitBootServices` / `TransferToKernel`
   ├─ `ErrataPatchesLib/ErrataPatchesLib.c`: patches `winload.efi` (`mrs/msr actlr_el1`, `mrs amcntenset0_el0`)
   └─ `ErrataPatchesLib/ShellCode.h` (672B zero-overwrite v2):
      - Walks `LoadOrderListHead` (`ntoskrnl.exe` + boot drivers)
      - ZERO `dc cvau` / `ic ialluis` (Gunyah EL2 safe; finishes `dsb ish; ic iallu; dsb ish; isb`)
      - Patches `mrs actlr_el1`/`amcntenset0_el0` -> `movz xRt, #0`; restricts `msr actlr_el1` to `x8/x9` ONLY so `ntoskrnl` opcode table `@ 0x28cce4` (`0xD5181020`) is untouched
      - Dynamically locates >=128 B zeroed page-tail slack in non-paged RX `.text` (zero live code overwritten; `HvlEnlightenProcessor` untouched), installs 120B zero-stack 6+2 Oryon IRM=1 trampoline, redirects `icc_sgi1r_el1`
6. Windows 11 ARM64 EL1 (`testsigning on`, `hypervisorlaunchtype off`)
   └─ Loads Stage 1–5 custom + ported SC8480XP drivers (Stage 6 opt-in)
```

---

## 2. Complete Upstream `Mu-Silicium` Patch Matrix (24 Modified + 6 Untracked)

Every file below MUST be preserved in `np05j-sm8750-woa-uefi-tools-docs.zip` for 100% build reproducibility:

| File / Path in `Mu-Silicium/` | Status | Architectural Role on SM8750 EL1 |
|---|---|---|
| `BootShim/BootShim.S` | `M` | 64B unrolled FD copy loop + `dsb sy; ic iallu; dsb sy; isb` before jumping to `FD_BASE` |
| `Silicon/Qualcomm/PakalaPkg/PakalaPkg.dsc.inc` | `M` | Enables KEP flags (`ACTLR_EL1`, `AMCNTENSET0_EL0`, `GIC_V3_WITHOUT_IRM`), `-march=armv8.2-a+crypto+rcpc+lse -DHAS_SM8750_ORYON_IRM_TOPOLOGY=1`, wires `AcpiTableUpdateLib` |
| `Silicon/Qualcomm/PakalaPkg/Library/PlatformSecLib/PlatformSec.c` | `M` | Detaches MDP SMMU streams `{0x800, 0x801, 0x802, 0x804}` (matches SM8750 `handoff-smrs`) |
| `Silicon/Qualcomm/PakalaPkg/Library/AcpiTableUpdateLib/` | `??` | Patches live SMEM137 `SOSI` + `SOID/SIDV/SVMJ/SVMI/SDFE/SIDM/SIDS/SOSN/PLST` into DSDT |
| `Silicon/Qualcomm/QcomPkg/Drivers/IortDtDxe/IortDtDxe.c` | `M` | Zero-inits descriptor, guards 40B FDT bounds, fast-paths big-endian `0xEDFE0DD0` magic |
| `Silicon/Qualcomm/QcomPkg/Library/ErrataPatchesLib/ErrataPatchesLib.c` | `M` | Patches `winload.efi` `mrs/msr actlr_el1` and `mrs amcntenset0_el0` |
| `Silicon/Qualcomm/QcomPkg/Library/ErrataPatchesLib/ShellCode.h` | `M` | Hardened 672B Gunyah-safe zero-overwrite Oryon 6+2 IRM=1 KEP v2 shellcode |
| `Silicon/Qualcomm/QcomPkg/Library/PlatformPeiLib/{UefiConfig.c,XblProtocols.c}` | `M` | Fixes string pointer compare (`AsciiStrCmp`), bounds HOB scan to 4096 insns & `Len>=40`, early break |
| `Silicon/Qualcomm/QcomPkg/Library/RamManagerLib/RamManager.c` | `M` | NULL-safe `FreePool(RamPartition)` cleanup |
| `Silicon/Qualcomm/QcomPkg/Library/RfsProtectionLib/RfsProtection.c` | `M` | NULL-safe `FreePool(DestinationVmList)` cleanup |
| `Silicon/Qualcomm/QcomPkg/Library/SmBiosTableLib/Utils.c` | `M` | Safe SMBIOS string/table handling for SM8750 |
| `Silicon/Silicium/SiliciumPkg/Drivers/RamManagerDxe/RamManager.c` | `M` | Zero-inits `MemoryRange = NULL`, `MemoryRangeCount = 0` |
| `Silicon/Silicium/SiliciumPkg/Drivers/SmBiosTableDxe/TableDefinitions.h` | `M` | NP05J / SM8750 SMBIOS table definitions |
| `Silicon/Silicium/SiliciumPkg/Library/AslUpdateLib/AslUpdateLib.c` | `M` | Bounds-checks DSDT header length and `6 + Length` slice before overwriting AML names |
| `Silicon/Silicium/SiliciumPkg/Library/BootManagerLib/{BootManager.c,.h,.inf,KeyCallback.c}` | `M` | Mu Boot Menu + Power/Volume key routing + `Np05jFastbootApp` integration |
| `Silicon/Silicium/SiliciumPkg/Library/FrameBufferSerialPortLib/FrameBufferSerialPortLib.c` | `M` | High-res 2400×1504 Dual-DSI on-screen DEBUG log console |
| `Silicon/Silicium/SiliciumPkg/Library/KernelErrataPatcherLib/Winload.c` | `M` | `MAX(VirtualSize, SizeOfRawData)` `.text` span + non-destructive `.text`-slack / +/-128 MiB `EfiLoaderCode` shellcode injection |
| `Silicon/Silicium/SiliciumPkg/Sec/{Sec.c,Sec.inf}` | `M` | Active-scanline framebuffer clear + cache flush; defers `PrintFirmwareVersion()` until post-MMU in DEBUG |
| `Silicon/Silicium/SiliciumPkg/SiliciumPkg.dec` + `Include/Protocol/Fastboot.h` | `M`/`??` | Custom Fastboot protocol GUID & header for `Np05jFastbootDxe`/`Np05jFastbootApp` |
| `Platforms/ZTE/np05jPkg/` | `??` | Complete NP05J platform DSC/FDF/DeviceBuild, `MemoryMapLib`, `ConfigurationMapLib`, 7 custom DXEs, `Np05jFastbootApp` |
| `Resources/Configs/np05j.toml` + `Resources/DTBs/np05j.{dtb,dts}` | `??` | Android boot v4 config (`FD=0xA7100000`, `size=0x300000`, `gzip`, `append_dtb=true`) + required DTB |
| `Binaries/np05j/` | `?` | 13 patched + stock Qualcomm DXEs extracted from NP05J `uefi.img` |
| `Silicium-ACPI/{Platforms/ZTE/np05j,Silicon/Qualcomm/Pakala}` | `?` | 7 native `.aslc` fixed tables + staged `DSDT.asl` (Stage 0–6) + compiled `.aml` & `Decompiled/*.dsl` |

---

## 3. Memory Map & Patched Qualcomm DXE Architecture

- **Memory Map (`MemoryMapLib.c` + `tools/verify_memory_map.py`)**:
  - System RAM base: `0x80000000` (24 GB). UEFI FD: `0xA7100000` (3 MiB). Stack: `0xA760D000` (256 KiB).
  - Cont-splash / Display_Reserved: `0xFC800000` (43 MiB). Ramoops: `0xE4A00000` (2 MiB). SMEM: `0x81D00000` (2 MiB). Global-sync (CDSP PIL): `0x82600000` (1 MiB).
  - **47 static no-map reserved regions** (`gunyah-hyp` `0x80000000` through `llcc-lpi` `0xFF800000`) MUST have zero overlap with `Conv`/`BsData`/`RtData`/`BsCode`/`RtCode` AND 100% coverage by non-`Conv` HOBs so `RamManagerDxe` cannot dynamically map holes as `EfiConventionalMemory`.
- **13 Patched Stock Qualcomm DXEs (`tools/dxe_patcher/patch_np05j_dxes.py` → `docs/np05j_dxe_patch_report.md`)**:
  1. `TzDxeLA` (`gTzAppletLoaded = 1` @ `0x0f5b0`) — avoid EL1 applet re-creation
  2. `PmicDxeLa` (5 sites) — bypass `pm_minimal_init`, `pm_peripheral_disable`, `pm_oem_init` (SID7 `0x4F44` QBG XPU abort), `pm_coincell_enable`; preserves SPMI/PM8550 GPIO+PWM
  3. `UFSDxe` (4 sites + `.extra` trampoline `@ 0x25000`) — preserve ABL Gear 5 link, replace sleep with wakeup
  4. `ClockDxe` (`0x0c0a8`) — skip `Clock_InitCESTA` to keep MDSS/UFS clocks alive
  5. `SPMIDxe` (`0x02da8`) — stub `SpmiPic_Init()` to avoid EL1 Stage-2 abort
  6. `RscDxe` (3 sites) — prevent camera/display clock reset
  7. `FeatureEnablerDxe` (`0x0178c`) — prevent display clock re-init
  8. `DisplayDxe` (**25 sites**, `HW1..HW10` + `P1..P6`) — native Dual-DSI HX8874; preserves ABL MDP SMMU (`0x800/801/804`), skips panel reset/DSI close/`MDPTerm`/`MDPPanelDeInit` across `ExitBootServices`
  9. `ButtonsDxe` (`0x036b8`) — maps Power Button `SCAN_SUSPEND (0x102)` → `CR (0x0D)`
  10. `QcomChargerDxeLA` (7 sites) — removes crashing PMIC charger calls + `0x0C224` SPMI crash
  11. `UsbPwrCtrlDxe` (`0x0819c`) — Port 0 Charger Detection `2 → 6` (Fixed SDP)
  12. `UsbMsdDxe` (`0x0403c`) — SCSI INQUIRY RMB `0x80 → 0` (Non-Removable fixed drive)
  13. `UsbConfigDxe` (`0x04b58`, `0x04bb0`) — skip `EnterLPM` & IOMMU detach on `ExitBootServices` (paired with `UsbInitDxe` commented out in `DXE.inc`)
  14. `PILDxe` (3 sites: `0x01978`, `0x01d20`, `0x04bd4`) — bypass `RetailImages` whitelist for `FULL_CDSP_DTB`/`FULL_CDSP` + sanitize Basic Data GUID `EBD0A0A2` → `modem_a`/`modem_b` so PIL never collides with Windows NTFS

---

## 4. ACPI Fixed Tables & Staged DSDT Architecture (`tools/build_acpi.py`)

`build_acpi.py` generates `Pakala/AcpiBuildConfig.h`, host-compiles all 7 `.aslc` files via `clang-18` + synthetic EDK2 PCD shim into checksum-valid `.aml`, syncs `Pakala/Decompiled/*.dsl`, and compiles `DSDT.asl` via `cpp -P` + `iasl -tc -we -vw 3101 -vw 3102` with round-trip disassembly assertions:

| Table | Size (Stage 5) | Critical EL1 Invariants |
|---|---|---|
| `FACP` (`FADT.aslc`) | 276 B | `PM Profile = 0x08` (Tablet), `Hardware Reduced = 1`, `S0ix = 0` default (`--s0ix` opt-in), PSCI via SMC |
| `APIC` (`MADT.aslc`) | 748 B | GICD `0x16000000`, GICR `0x16080000`, Type `0x0D` GIC MSI Frame `0x16010000` (`Select SPI=1`, Base `0x340`, Count `0x20`), **ZERO ITS (`0x16040000`)** |
| `GTDT` (`GTDT.aslc`) | 104 B | Arch timers only (Sec=29, NonSec=30, Virt=27, Hyp=26, HypVirt=28), **ZERO MMIO QTMR (`0x16801000`)** |
| `PPTT` (`PPTT.aslc`) | 832 B | Rev 3 Oryon Gen 2 6+2 cluster/cache topology |
| `DBG2` (`DBG2.aslc`) | 92 B | DWC3 USB KD `0x0A600000` (`\_SB.URS0`, PortType `0x8003`, Subtype `0x5143`) |
| `MCFG` (`MCFG.aslc`) | 60 B | PCIe0 ECAM `0x40000000` (never stale `0x40100000`) |
| `IORT` (`IORT.aslc`) | 520 B | Stage >= 5: `kgsl_smmu @ 0x03DA0000` (`Flags=0x3` `COHACC_OVERRIDE|DVM`), `\_SB.GPU0` ARIDs `0x030A0000` + `0x03030000..80`; **NEVER `apps_smmu 0x15000000`** |
| `DSDT` (`DSDT.asl`) | 2.4K→17.7K | Stage 0 (2,448 B) → Stage 1 (6,347 B) → Stage 2 (7,237 B) → Stage 3 (8,023 B) → Stage 4 (8,467 B) → **Stage 5 (16,312 B)** → Stage 6 (17,719 B). Mandatory `Name(SOSI, QWORD)` in first 4 KiB; WFI-only `_LPI` (`NCC.C1`); WDDM Brightness3 millinit XML + HX8874 dimming; `TSDC` max-sensor aggregation; `THRM` `GpioInt 183`; `PMGL.UPAN` DP Alt-Mode CC polarity. |

---

## 5. Custom Windows Drivers, Color Profiles & Tooling Stack

- **`windows-drivers/` (14 directories)**:
  - 9 core KMDF 1.33 drivers built by `tools/build_custom_wdf_linux.py`: `Np05jStubPep`, `SynapticsTcmSpi` (`vhfkm`), `Np05jThermalPerf`, `Np05jAudioAmp`, `Np05jRgbLed` (`vhfkm`), `Np05jHaptics` (`vhfkm`), `Np05jButtonsHall` (`vhfkm`), `Np05jDisplayCtrl`, `Np05jChargeBypass`
  - Specialized drivers: `Np05jSmmuv2` (`kgsl_smmu` WDM export, `build_smmuv2_export.py`), `Np05jSmmu500` (`apps_smmu` ADSP/CDSP SIDs, `build_sensors_npu_v1.py`), `Np05jIddDisplay` (UMDF 2.33 + `IddCx0110`), `Np05jAudioDspApo` (`build_audio_dsp_apo.py`), `Np05jControlCenter` (`np05jctl.exe` + `Np05jHwDaemon.exe` + `Np05jIoctls.h`), `Common/` (`msvc_shim/`, `arm64_chkstk.S`, `Np05jHwBus.h`)
- **Color Profiles (`tools/generate_np05j_icc_profiles.py` → `out/color_profiles/`)**: 6 MHC2 ICC v4.3 `.icm` profiles (`NP05J_*` and `RedMagic_Astra_*` × `{P3_Standard, sRGB_Accurate, Vivid_Gaming}`).
- **Test-Signing PKI (`out/testsign_certs/`)**: Backdated 2015–2045 Root (`np05j_testsign.crt`) + CA:FALSE Leaf (`np05j_leaf.crt`), signed with `-st 1704067200` (2024-01-01). Only `.crt` files are distributable.
