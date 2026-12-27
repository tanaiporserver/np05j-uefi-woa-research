# NP05J (SM8750 / SM8750P EL1) Windows 11 ARM64 Full-Patch Release Guide

## Native Full-Chain UEFI Baseline: `boot-np05j-native-fullchain-v5-dtbextn-p2-rel.img` — Surface-Parity `DtbExtn` DEPEX Chain + Slim `APRIORI DXE` (`89 -> 72`) (2026-12-25)

**Live-Verified on NP05J SM8750P EL1 (Windows 11 ARM64 26300): Windows Boot + Dual-DSI OLED Display + USB-C/DP Alt-Mode + Fastboot + Touch + Adreno 830 GPU + ADSP all PASS (`19/19` DtbExtn consumers DEPEX-verified, `10` DtbExtn consumers + `7` custom NP05J DXEs live DEPEX-driven, `0` stalled DXEs, `21/21` EDK2 `DxeCore` DAG ordering invariants PASS, `FVMAIN` `3,712 B` free, `64/64` postbuild images verified).**

| Artifact (`out/release/`) | Bytes | SHA-256 | MD5 | Notes |
|---|---:|---|---|---|
| [boot-np05j-native-fullchain-v5-dtbextn-p2-rel.img](../out/release/boot-np05j-native-fullchain-v5-dtbextn-p2-rel.img) (`RELEASE`, `0xA7100000` 3 MiB, **Locked Phase 2 Baseline**) | 1,548,288 | `1e19e7f4c9b2e8fffdb59691d2750aaa767eef0b97cebfa7e5664e7367b66a03` | `78a946b26945307d1da91f388680e7e8` | Live DEPEX-driven (17 graduated DXEs, `APRIORI=72`) |
| [boot-np05j-native-fullchain-v5-dtbextn-p1-rel.img](../out/release/boot-np05j-native-fullchain-v5-dtbextn-p1-rel.img) (`RELEASE`, Phase 1 Parity Checkpoint) | 1,548,288 | `5fc02e11bc9bb520516bb9611e42c8bd113fa2c1eb5f0bbae77c3e2c45c2df15` | `df62b827da45729dcbca6b4dd14288f2` | DEPEX metadata parity only (`APRIORI=89`) |

- **`gEfiDtbExtnProtocolGuid` (`0389b776-625f-11eb-83be-c741a913de34`) DEPEX Parity (`tools/dxe_patcher/patch_dtbextn_depex.py` + `np05j.dec`):**
  - Verified `EnvDxeEnhanced.efi` (`RVA 0x2c8c..0x2ca8`) installs `gEfiDtbExtnProtocolGuid` via `InstallMultipleProtocolInterfaces`, and patched all `19/19` PakalaLAA consumer `.depex` files (`MailboxDxe`, `VcsDxe`, `ClockDxe`, `RngDxe`, `TLMMDxe`, `QupDxe`, `I2CDxe`, `PmicDxeLa`, `UFSDxe`, `TsensDxe`, `PILProxyDxe`, `PILDxe`, `GLinkDxe`, `SPIDxe`, `UsbfnDwc3Dxe`, `UsbDeviceDxe`, `UsbConfigDxe`, `ButtonsDxe`, `UCDxe`) with RPN stack validation and backups under `out/backups/depex_pre_dtbextn/`.
- **Phase 2 Implicit `LocateProtocol` Audit & Hardening (`tools/dxe_patcher/scan_dtbextn_locate_protocol.py`, `docs/np05j_dtbextn_phase2_locate_protocol.md`):**
  - Hardened implicit protocol dependencies in `PILProxyDxe` (`+ChipInfo`), `PILDxe` (`+Scm, ChipInfo`), `UCDxe` (`+HalIommu`), `UsbConfigDxe` (`+HalIommu, I2C, UsbPwrCtrl, SPMI`), `UFSDxe` (`+PlatformInfo, HalIommu, AcpiPlatform, Scm`), `PmicDxeLa` (`+PlatformInfo, Scm`), plus custom DXE `[Depex]` in `Np05jPmicGlinkDxe.inf` (`gEfiGLINKProtocolGuid`), `GunyahRmDxe.inf` (`+gEfiHalIommuProtocolGuid`), and `Np05jUsbCTypeCDxe.inf` (`Clock + GunyahRm + PmicGlink + UsbPwrCtrl + I2C + DisplayUtils`).
- **Slim `APRIORI.inc` (`89 -> 72`):**
  - Graduated `17` drivers into live EDK2 `DxeCore` DEPEX-enforced dispatch (`TsensDxe`, `PILProxyDxe`, `PILDxe`, `GLinkDxe`, `SPIDxe`, `UsbfnDwc3Dxe`, `UsbDeviceDxe`, `UsbConfigDxe`, `ButtonsDxe`, `UCDxe`, `Np05jPmicGlinkDxe`, `Np05jNvPersistDxe`, `Np05jFanInitDxe`, `Np05jUsbCTypeCDxe`, `Np05jTouchInitDxe`, `Np05jPcie0Dxe`, `Np05jGpuPrepDxe`) while preserving the core silicon bootstrap prefix (`IortDtDxe -> EnvDxeEnhanced -> ClockDxe/Np05jRngDxe/VariableRuntimeDxe/Np05jCpuPerfDxe/UFSDxe/Np05jDisplayDxe`) and `GunyahRmDxe` in `APRIORI DXE`.

## Stage 6 Opt-In Pilot: SM8750 Iris VPU35 Hardware Video Decode Pilot Kit `v1.0` (`0x0AA00000` + `VIDEO_CC 0x0AAF0000` + `SMMU_EN_VIDEO` + RAM-Only UEFI `SCM0/PIL0/TREE`) (2026-12-18)

**100% Isolated & Reversible Opt-In Pilot (Stage 5 Production staging and `boot_a` untouched; `unzip -t` PASS, `88` files, all catalogs & PE files `osslsigncode`-verified, ACPI Stages 1–6 `0` errors / `0` warnings).**

| Artifact (`out/release/`) | Bytes | SHA-256 | MD5 | Download |
|---|---:|---|---|---|
| [boot-np05j-s6-vpu-pilot-v2.img](../out/release/boot-np05j-s6-vpu-pilot-v2.img) (`RAM-only fastboot boot` UEFI v2 — `SCM0+PIL0` only, `TREE=0`) | 1,515,520 | `bf86f5190d653be7e7c771158d1ae9ea32970df6cca7a4e3411d3a0231ab95fe` | `b07f2e82db4645dc77ce27ed8cfaa031` | https://gofile.io/d/TJ6Vr7cR |
| [NP05J_IrisVPU35_HWDecode_Pilot_v1.0.zip](../out/release/NP05J_IrisVPU35_HWDecode_Pilot_v1.0.zip) (Isolated Pilot Drivers + Scripts) | 200,370,351 | `2215888e2327d3aa1890b2d111c906154e8b8481d84babd395e63982593498d1` | `be0ea2b98942aa9f92b9a0695d07c998` | https://gofile.io/d/c4JH3Zd9 |

- **UEFI + ACPI (`boot-np05j-s6-vpu-pilot-v2.img`, `build_acpi.py --stage 5 --s0ix --vpu-pilot`):**
  - Exposes ONLY live-verified `SCM0` (`ACPI\QCOM1001`) + `PIL0` (`ACPI\QCOM0FFB`, `_SUB=NUBI8750`) alongside Stage 5 Production; keeps `TREE` (`ACPI\QCOM103E`) disabled (`_STA=0`) to avoid `QcTrEE8480.sys+0x29690` `0xDEADBEEF+4` `BSOD 0x124`, and adds `\_SB.PIL0` to `GPU0._DEP` so `PIL0` always starts before `qcdxkm8480.sys`. Leaves `boot_a` untouched.
- **Native SM8750 `VIDEO_CC` PEP Engine (`qcpep8750 v6.11.0.0`, default `EnableVideoCcPep=0`):**
  - Implements SM8750 `GCC_VIDEO (0x00132000)` + `VIDEO_CC (0x0AAF0000, 0xA000 B)` PLL0 (`720/1014/1260/1332 MHz`), `MVS0C`/`MVS0` GDSCs, CBCRs, and BCR resets wired to `GPU0 Comp #2` (`VIDEO_POWER_STATES` F0/F1/F2 + Sets `0/1/2/5`) plus live telemetry `IOCTL_NP05J_PEP_GET_VIDEO_STATS (0x002221DC)`.
- **Isolated Pilot `qcdx8480 v32.0.181.58` (`tools/build_iris_vpu35_pilot_zip.py`):**
  - Patches `qcdxkmbase8480_ma_107.bin` (`VIDEO\DisableVideo: 1->0` @ `0x1c372`, `VIDEO\EnableSystemCache: 1->0` @ `0x1c398` for EL1 LLCC safety; keeps `VIDEO3\DisableVideo=1` & `VIDEO2\DisableVideo2=1`), restores `QCDX_MftRegistration` on `QCDX_Inst_Base_8480_ma_107.NT`, pairs NP05J OEM `vpu35_4v.mbn` (`qcvss8480.mbn`), and bundles `qcscm8480`, `qcpil8480_WHQL` + `qcpilEXT8480_WHQL` (`VENUS 0x9C300000 8 MiB`) + `qcpilfilterext8480_WHQL`, `QcTrEE8480`, `Install_IrisVPU35_Pilot.cmd` (`EnableMask=0x5F`, `EnableVideoCcPep=1`), `Rollback_IrisVPU35_Pilot.cmd`, and `Verify_IrisVPU35_D3D11.ps1`.

## Stage 5 Non-SB Production Desktop Pack `v2612.18-r57` — GPU Tier 4 Deep (`IFPC + CX GDSC`) + `qcpep8750 v6.10.0.0` (`ICB + AMU + Coord S0ix + rpmh-stats-v4`) + Stability-Optimized Balanced Power Plan (2026-12-18)

**Live-Verified on `DESKTOP-UD7SE7F` (Windows 11 ARM64 26300): `qcpep8750 v6.10.0.0` (`oem130.inf`, SHA `637D557B...`), `[GPU Pol] Tier req=deep applied=deep max=deep [active] | ICG=on Sleep=3(IFPC) Pep=2(gdsc) | Preset=balance | AutoRB=on(0)`, `[GPU PEP] Mode=2(gdsc) Reg=1 | Slumber=104/104 | ClkGate=104/104(to=0) | CxGdsc=104/104(to=0) | Rst=0`, `[PEP v6.0] S0ix=1 | AMC=1580(TO=0) | XPU_Blk=0`, settled idle `-7.37 W` @ 58% OLED + RGB ON, `MaxSoC=44.6 °C`, `Fan=0 RPM`, `Prime=1017 MHz`, `0` TDR `4101` / `0` KP-41 / `0` WHEA `0x124` / `0` Problem Devices, `Disk 1–5` Offline/ReadOnly, `7z t` PASS (`194` folders / `1002` files).**

| Artifact (`out/release/`) | Bytes | SHA-256 | MD5 | Download |
|---|---:|---|---|---|
| [NP05J-Drivers-All-Desktop.7z](../out/release/NP05J-Drivers-All-Desktop.7z) (`v2612.18-r57`, Non-SB Prod) | 344,260,522 | `603b40193a985c847bfaccf737fc389d0d8b04ec0d5e06779a294bebb32d6059` | `12e9331ff3db31a35e87eea0a1ebf504` | https://gofile.io/d/M69gkwih |
| [boot-np05j-s5-prod-v41.img](../out/release/boot-np05j-s5-prod-v41.img) (paired Non-SB Prod UEFI) | — | `b6e425422ad904411f4dc1136b81d7ce9b7634d2d8dad65e9b5b970e8092b764` | — | Paired UEFI |

- **GPU Tier 4 Deep (`IFPC + PEP=2 CX GDSC`) Default + Auto-Rollback Armed (`qcdx8480 v32.0.181.57`, `qcpep8750 v6.10.0.0`, `Np05jHwDaemon`, `np05jctl`):**
  - Promoted `NP05J_GPU_TIER_DEFAULT = NP05J_GPU_TIER_DEEP (4U)` (`DisableICG=0`, `SleepMode=3`, `GpuSlumberPepMode=2`, `GpuTierMaxSafe=4`, `GpuAutoRollback=1`) across `Np05jGpuPolicy.h`, `qcpep8750.inf`/`qcpep8750.c`, `gen_winpe_reg_files.py`, `Apply_NP05J_Power_Thermal_SleepWake.ps1`, `OnlineUpdater.cmd`, and `OfflineUpdater.cmd`.
  - Live verified `gpu_cc_cx_gdsc @ 0x03D99080` collapse (`CX=0xFA22F801`) on F1 slumber with `104/104` `Slumber`/`ClkGate`/`CxGdsc` (`to=0`, `Rst=0`, D3D11 pulses 3/3 `0x00000000`, `0` TDR).
- **Native SM8750 EL1 PEP Full Stack (`qcpep8750 v6.10.0.0`, `0x00010003` `NOCLOBBER`):**
  - Enabled live-verified `EnableGpuIcbScaling=1` (2-node `SH0+MC0` dynamic BCM voting), `EnableAmuFeedback=1` (`Fb=662,546`, UEFI-gated), `EnableCoordS0ix=1` (`Seen=0x39E07BDBD1E62`, Platform Idle State 0 + DPM `QCOM_SOC` DRIPS), and `EnableCpussSleepStats=1`.
  - Fixed `DpmStateMachine.c` (`NpDpmReadSocResidency`) and `qcpep8750.c` (`QcPepHalRead32` / `MmMapIoSpaceEx`) to map RO `SM8750_RPMH_STATS_PA (0x0C3F0000 + 0x48)` (`rpmh-stats-v4` `aosd`/`cxsd`/`ddr `, zero XPU traps) instead of `0x17851000`.
- **Stability-Optimized Balanced Power Plan (`SCHEME_BALANCED` AC & DC):**
  - Switched `PERFINCPOL`/`PERFINCPOL1` from `IdealAggressive (3)` to `Ideal (0)`, added 60 ms P-state hysteresis (`PERFINCTIME1=2`, `PERFDECTIME=2`, `PERFDECTIME1=2`, `PERFCHECK=30 ms`), set `PERFBOOSTMODE=3` (`Efficient Enabled`), `PERFBOOSTPOL=60/50%`, `SHORTSCHEDPOLICY=4` (`Prefer Efficient` on 6× Perf cores), `SYSCOOLPOL=1` (`Active` AC & DC), `DISKIDLE=0` (UFS native AH8), `WIFI_PSM=0/1` (DC Low Power Saving), aligned `VIDEOIDLE=600/300s` + `STANDBYIDLE=900/300s`, and preserved all Gunyah EL1 guards (`INTSTEERMODE=4`, `CPMINCORES/1=100`, `ASPM=0`, `USB_SUSP=0`, `HIBERNATE=0`).

## Stage 5 Non-SB Production Desktop Pack `v2612.18-r56` — GPU Tier 3 Slumber Default (`SleepMode=3` IFPC + `PEP=1` + AutoRollback) + SmartPA v3.0 + SPMI v7 + DeepSpatial v3.1 (2026-12-18)

**Live-Verified on `DESKTOP-UD7SE7F` (Windows 11 ARM64 26300): `[GPU Pol] Tier req=slumber applied=slumber max=deep [active] | ICG=on Sleep=3(IFPC) Pep=1(clocks) | Preset=balance | AutoRB=on(0)`, `[GPU PEP] Mode=1(clocks) Reg=1 FState=F1 | Slumber=16/15 | ClkGate=16/15(to=0) | Rst=0`, `GX=0x00000000(PWR=0)`, `MaxSoC=41.1 °C`, `Fan=0 RPM`, `0` TDR / `0` KP-41 / `0` WHEA `0x124` / `0` Problem Devices, `7z t` PASS (`194` folders / `1002` files).**

| Artifact (`out/release/`) | Bytes | SHA-256 | MD5 | Download |
|---|---:|---|---|---|
| [NP05J-Drivers-All-Desktop.7z](../out/release/NP05J-Drivers-All-Desktop.7z) (`v2612.18-r56`, Non-SB Prod) | 344,257,272 | `0cc5ce8ad40f68f0bd805354b84220ccc8e69bb6b99c1adf7a01148d2ab8041f` | `761f63d5a5dc29774fb2bb2c82e9c920` | https://gofile.io/d/L7GFcZk3 |
| [boot-np05j-s5-prod-v41.img](../out/release/boot-np05j-s5-prod-v41.img) (paired Non-SB Prod UEFI) | — | `b6e425422ad904411f4dc1136b81d7ce9b7634d2d8dad65e9b5b970e8092b764` | — | Paired UEFI |

- **GPU Tier 3 Slumber (`IFPC + PEP=1 Clocks`) Default + Auto-Rollback Armed Across All Layers:**
  - Updated `NP05J_GPU_TIER_DEFAULT = NP05J_GPU_TIER_SLUMBER (3U)` (`max=deep (4U)`, `AutoRB=on(0)`) in `windows-drivers/Np05jControlCenter/Np05jGpuPolicy.h` and rebuilt/leaf-signed `Np05jHwDaemon.exe` (`45,552 B`) + `np05jctl.exe` (`54,248 B`) (`osslsigncode=PASS`).
  - Updated `qcdx8480.inf` (`SleepMode = 3`, `DisableICG = 0`) and regenerated/verified `qcdx8480.cat` (`CatalogVersion 2.0`, `osslsigncode verify -catalog` PASS).
  - Synced `OnlineUpdater.cmd`, `OfflineUpdater.cmd`, `el1_system_guards.reg` (`gen_winpe_reg_files.py`), and `Apply_NP05J_Power_Thermal_SleepWake.ps1` to `GpuPowerTier=3`, `GpuTierApplied=3`, `GpuDcvsPreset=1`, `GpuPolicyCustom=0`, `GpuTierMaxSafe=4`, `GpuRollbackCount=0`, `GpuLastRollbackFaults=0`, `GpuAutoRollback=1`, `CoolPowerSettingsEnable=0`, `GpuSlumberPepMode=1`, `EnablePsciC4Retention=1`, `EnableDynamicDdrRpmh=1`, `StandbyDdrFloorEnable=1`.
- **Includes all `v2612.18-r55` deliverables:** NXP TFA9874 SmartPA v3.0.0.0 (`+12 dB` headroom unlocked), SM8750 SPMI v7 `BSOD 0x124` fix (`Np05jUsbFnFilter/HostExt v2.1.0.0`, `Np05jUnifiedThermalGov v6.6.0.0`), DeepSpatial v3.1 Audio (`qcacsp_crd8480 v1.0.4466.1822` + `Np05jAudioDspApo`), 30FPS RGB (`v2.29.0.0`), Silent-Boot Haptics (`v3.6.0.0`), and `qcpep8750 v6.9.0.0` (`C4 NOCLOBBER`).

## Stage 5 Non-SB Production Desktop Pack `v2612.18-r55` — SPMI v7 `BSOD 0x124` Fix, NXP TFA9874 SmartPA v3.0, DeepSpatial v3.1 Audio, 30FPS RGB & Silent Haptics (2026-12-18)

**Live-Verified on `DESKTOP-UD7SE7F` (Windows 11 ARM64 26300): SM8750 SPMI v7 EE0 ownership fixed (`SpmiFanReady=1`, `Eusb2Apid=651 (0x28B)`, `OwnerEe=0`, zero `0x124` hardware errors), NXP TFA9874 SmartPA v3.0.0.0 live (`Re25=7464/7393 mOhm`, `Fault=0/0`, `ActiveTdmspkg=4/4` unlocking `+12 dB` headroom), DeepSpatial v3.1 anti-clipping ACDB (`R=-1` in-phase, `-2.3 dBFS` ceiling, zero bass ducking), smooth 30FPS RGB (`v2.29.0.0`), silent boot Haptics (`v3.6.0.0`), `qcpep8750 v6.9.0.0` `NOCLOBBER`, `7z t` PASS (`194` folders / `1002` files).**

| Artifact (`out/release/`) | Bytes | SHA-256 | MD5 | Download |
|---|---:|---|---|---|
| [NP05J-Drivers-All-Desktop.7z](../out/release/NP05J-Drivers-All-Desktop.7z) (`v2612.18-r55`, Non-SB Prod) | 344,256,653 | `9d61fa6ca64b062938a71b8aa4b72fa571646476034dc6b5f41bc1b51ed964ff` | `0e851bc7cadaa925d94bb74b32228aa4` | https://gofile.io/d/0YN8gn53 |
| [boot-np05j-s5-prod-v41.img](../out/release/boot-np05j-s5-prod-v41.img) (paired Non-SB Prod UEFI) | — | `b6e425422ad904411f4dc1136b81d7ce9b7634d2d8dad65e9b5b970e8092b764` | — | Paired UEFI |

- **SM8750 SPMI PMIC Arbiter v7 `BSOD 0x124` Fix (`Np05jHwBus.h` + `Np05jUsbFnFilter v2.1.0.0` + `Np05jUsbHostExt v2.1.0.0` + `Np05jUnifiedThermalGov v6.6.0.0`):**
  - Root-caused `WHEA_UNCORRECTABLE_ERROR (0x124)` (`PA = 0x0C743010`, `Np05jUsbFnFilter.sys + 0x288C`): SM8750 SPMI v7 owner table is at `0x0C42D000 + 4 * Apid` (not legacy `+0x700`), and `PMIH0108 eusb2-repeater@fd00` maps to both non-EE0 APID `579 (0x243)` and EE0 APID `651 (0x28B)`.
  - Fixed `SpmiV7GetApidOwnerEe()` and `SpmiV7FindApid()` to prefer EE0-owned APIDs (matching Linux `pmic_arb_read_apid_map_v5` and `SPMI.efi @ 0x7170`); live verified `SpmiFanReady=1`, `FanLpgOwnerEe=0`, `Eusb2Apid=651 (0x28B)`, `Eusb2OwnerEe=0`, `PonPbsApid=690`, `Sdam2Apid=586`.
- **NXP TFA9874 SmartPA Engine (`Np05jAudioAmp v3.0.0.0`):**
  - Fixed critical active-LOW fault polarity bug on `OTDS (0x10[2])`, `UVDS (0x10[4])`, `OVDS (0x13[8])` (previously misread as active-HIGH, causing persistent `Faults=94/94` and `-12 dB` hardware `TDMSPKG=12` throttling).
  - Enabled hardware Battery Safeguard (`0x50`: `BSSBY=0`, `BSST=4`, `BSSRL=1`, `BSSCR=1`), DPSA (`0x51[7]=1`), Hardware HPF (`0x51[5]=0`), real-time closed-loop clip/Vbat/thermal excursion monitor (`500 ms` active / `10–30 s` idle), `IOCTL_NP05J_SMARTPA_TELEM (0x821)`, and Registry telemetry export (`LeftRe25=7464 mOhm`, `RightRe25=7393 mOhm`, `ActiveTdmspkg=4/4`, `Fault=0/0`).
- **DeepSpatial v3.1 Audio (`qcacsp_crd8480 v1.0.4466.1822` + `NP05J_Audio_Studio_DSP_v1.0.zip`):**
  - Preserves ZTE factory `R=-1` phase correction, `drc_mode=0` / `down_cmpsr_slope=0` (zero bass ducking), clean `-2.3 dBFS` MBDRC anti-80%-clipping ceiling, and `DeepSpatial v3.1` (`HPF 82 Hz`, `108 Hz +5.2 dB`, `158 Hz +4.6 dB`, `2050 Hz -1.2 dB`, `7200 Hz +2.4 dB`, `pregain -4.2 dB`) for deep bass and 3D Dolby spatial air.
- **HMI & Audio Bus Polish (`Np05jRgbLed v2.29.0.0`, `Np05jHaptics v3.6.0.0`, `qcpep8750 v6.9.0.0`):**
  - Smooth 30FPS Windows 11 Dynamic Lighting without I2C3 audio-bus contention or boot crackle (`Np05jRgbLed v2.29.0.0`), silent boot Haptics (`Np05jHaptics v3.6.0.0`), and `qcpep8750 v6.9.0.0` with `NOCLOBBER` power/thermal parameters.

## Stage 5 Non-SB Production Desktop Pack `v2612.18-r54` — 50-Driver WPP 0-Error Optimization, SM8750 EGPIO RGB/Haptics Bringup, BT A2DP, CABC/DPPS & Dolby Studio DSP (2026-12-18)

**Live-Verified on `DESKTOP-UD7SE7F` (Windows 11 ARM64 26300): `50/50` active Qualcomm WPP providers `ERR=0 / WARN=0`, `10/10` Windows/Qualcomm Manifest ETW providers `ERR=0 / WARN=0` (`10,361` events), `qci2c8480` `3,276` records `ERR=0 / 0 NACKs`, `0` Problem Devices, `Disk 1–5` Offline/Untouched.**

| Artifact (`out/release/`) | Bytes | SHA-256 | MD5 | Download |
|---|---:|---|---|---|
| [NP05J-Drivers-All-Desktop.7z](../out/release/NP05J-Drivers-All-Desktop.7z) (`v2612.18-r54`, Non-SB Prod) | 344,260,503 | `27771272a8a86d46a32eccd068270d474c59adca2d414ae0866176197982f9de` | `197111de3bc0f7befcb804212786428b` | https://gofile.io/d/MPyDkkO9 |
| [boot-np05j-s5-prod-v41.img](../out/release/boot-np05j-s5-prod-v41.img) (paired Non-SB Prod UEFI) | — | `b6e425422ad904411f4dc1136b81d7ce9b7634d2d8dad65e9b5b970e8092b764` | — | Paired UEFI |

- **SM8750 TLMM `EGPIO_PRESENT` (BIT 11) -> `EGPIO_ENABLE` (BIT 12) Hardware Bringup (`0` I2C NACKs):**
  - Root-caused `0xC000000E` I2C NACKs on AW22127 RGB (`0x6A`, `I2C3`) and Dual AW86938 Haptics (`0x5A`/`0x5B`, `I2C4`): on SM8750 (`pinctrl-sun.c`), EGPIO-capable GPIOs (`108, 171, 173, 174, 177, 178, 182, 183`) require `BIT 12 (0x1000)` set in `TLMM_CFG` for APPS TLMM ownership; writing `0x283` cleared `BIT 12` and held `RSTN` LOW under LPASS EGPIO.
  - **`Np05jRgbLed v2.25.0.0`** (`RgbTlmmWriteCfgAppsOwned`), **`Np05jHaptics v3.5.0.0`** (`HapTlmmWriteCfgAppsOwned` + cold-boot EGPIO guard), **`qcpep8750 v6.9.0.0`** (`Np05jPepParkSleepGpios`/`Np05jPepConfigureGpio` EGPIO guard), and UEFI `Np05jFanInitDxe.c` synced — live verified `RGB Chip=0x27`, `Haptics L=1 R=1 RAM=1 (1779 B) F0=170.0Hz VHF=1`, `qci2c8480 ERR=0 / 0 NACKs`.
- **WPP 0-Error Binary Patches (`tools/patch_wpp_zero_err_v54.py`, Fail-Closed, Capstone + Leaf-Signed + Cat v2 Verified):**
  - **`qcbattminiclass8480 v685.13804.10.3`**: Fixed Qualcomm `QueryWmiDataBlock` (`PmicBatteryMiniclassDevice.c:1312,1317`) `cbz w23` -> `tbz w23, #31` (`NT_SUCCESS`) so normal async `STATUS_PENDING (0x00000103)` no longer emits `TRACE_LEVEL_ERROR`.
  - **`qcSensors8480 v685.13804.10.7`**: Lowered `CSensor::NotifyDataCb` (`Sensor.cpp:281`) default-case logging for SM8750 ADSP SensorPD `msg_id=768` (`PHYSICAL_CONFIG_EVENT`) / `msg_id=1022` (`FLUSH_EVENT`) from `TRACE_LEVEL_ERROR` to `TRACE_LEVEL_INFORMATION`.
  - Audited `qcipcc8480` PDB TMFs (proved normal `"handled/push signal"`/`"RegisterInterrupt success"` messages are mistagged as `TRACE_LEVEL_ERROR` in stock Qualcomm `WPP_CONTROL_GUIDS` — 0 real errors).
- **Consolidated Display, BT Audio & Dolby Spatial Bass Updates (all bundled in `v2612.18-r54`, 103 Internal Stages 1–5 + 14 Stage 6 + 17 WinPE + 9 AppX, Zero-Debug-Log Production + `testsigning on`):**
  - **`qcdx8480 v32.0.181.57`** + **`qcdxext_qcdpps8480 v42.3`** (Auto-Brightness/ALS + Content-Adaptive Brightness CABC/DPPS + DCI-P3 / 10-bit OLED + 60–165 Hz DRR + GPU ICG/PEP1 + PSCI C4 + DynDDR).
  - **`qcbluetooth8480 v30.11`** + **`qcasd_CRD_Extension8480 v20.13`** (Bluetooth A2DP audio output + aptX support).
  - **`Np05jAudioDspApo v1.2.0`** (`NP05J_Audio_Studio_DSP_v1.0.zip`, Dual TFA9874 Speakers EFX Dolby Spatial Bass + ZTE ADSP tuning).

## Stage 5 `opt-v40` — Open-Source Native `Np05jDisplayDxe` (SM8750 MDSS 11.0.0) & Desktop Pack `v2612.17-r51` (Thermal/Power Opt: PSCI C4 + DynDDR + GPU ICG/PEP1 + `qcdx8480 v32.0.181.56`) (2026-12-17)

**9/9 Offline Sun SM8750 Full-Stack VM Suites PASS in `88.82 s` (`out/np05j_sun_vm_report.json`) + Live Hardware Verified on `DESKTOP-UD7SE7F`** — replaces the 376 KB 19-patch retail binary `DisplayDxe.patched.efi` with a 16.5 KiB (`RELEASE`) / 26.5 KiB (`DEBUG`) open-source C driver (`Np05jDisplayDxe`), reclaiming `-360 KB` uncompressed `FVMAIN` (`-94 KB` boot image), and updates the full Desktop Driver Pack (`v2612.17-r51`) with **hardware-verified Thermal & Power Optimization** (`-4.0` to `-5.0 W` discharge drop, `MaxSoC 50.8 °C → 42.0 °C`, `95–100%` Oryon PSCI C4 retention, `114/114` GPU PEP 6-clock gate, `268+51` Dynamic DDR RPMh AMC transitions) alongside `qcdx8480 v32.0.181.56` (DBV-only Zero-Nit OLED wake fix).

| Artifact (`out/release/`) | Bytes | SHA-256 | MD5 | Download |
|---|---:|---|---|---|
| [NP05J-Drivers-All-Desktop.7z](../out/release/NP05J-Drivers-All-Desktop.7z) (`v2612.17-r51`) | 344,256,982 | `75f3abffaee8f83042481ec5231ea375f382801e1451cc6fe2116ec3352dc452` | `c0b5773a4fcbf0bf56dc4cec75f65683` | https://gofile.io/d/r6iGzlpm |
| [boot-np05j-s5-opt-v40.img](../out/release/boot-np05j-s5-opt-v40.img) | 1,515,520 | `0b4f950562e18693a02d7d2b4b117be0b6ded1cb02bfbc9c0b8d40908ca41135` | `1a2e83d115498af0d0ad70fb1ef44cdb` | https://filebin.net/np05j-v40-r50-20261217/boot-np05j-s5-opt-v40.img |
| [boot-np05j-s5-opt-v40-debug.img](../out/release/boot-np05j-s5-opt-v40-debug.img) | 1,646,592 | `3bd3e7e4895a004fced9071b6dbc5bc90becbbbc07df968d455bd7e5a2e19c50` | `dd08ff082c5c71891dabb22cd2ac860e` | https://filebin.net/np05j-v40-r50-20261217/boot-np05j-s5-opt-v40-debug.img |
| [NP05J_OLED_Wake_NoOrange_Fix_v32.0.181.56.zip](../out/release/NP05J_OLED_Wake_NoOrange_Fix_v32.0.181.56.zip) | 199,973,285 | `c7c51bba0ae8dcce3c353c8fb5a0d484003040086ce12198376db3b678b3e9a2` | `5228e5ec495f73bfdea70710647655f0` | https://filebin.net/np05j-oled-v56-20261217 |

- **Open-Source Native `Np05jDisplayDxe` (`Mu-Silicium/Platforms/ZTE/np05jPkg/Drivers/Np05jDisplayDxe/`, `FILE_GUID = 4138022F-06C7-4F79-9C94-7E33B511A4E7`, 0 binary patches):**
  - Replaces `DisplayDxe.patched.efi` (`376,832 B` + 19 patches) with `16,896 B` (`RELEASE`) / `27,136 B` (`DEBUG`), reducing `FVMAIN` uncompressed size by `-360,448 B` (`4,935,688 B` RELEASE) / `-352,256 B` (`5,980,168 B` DEBUG) and `FVMAIN_COMPACT` to `35% Full`.
  - Adopts live ABL SM8750 MDSS 11.0.0 (`0x0AE00000`) + `Display_Reserved` (`0xFC800000`, `2400x1504 BGRA32`) with fail-closed `GCC_DISP_AHB`/`DISP_CC` clock/GDSC guards, ZERO writes to `MDP_CTL_0`, DSI PHYs, or APPS SMMU SIDs `0x800/0x801/0x802/0x804`.
  - Installs all 7 UEFI/Qualcomm protocols (`DevicePath`, `GOP` with fast 64-bit unrolled Blt + dirty-row `WriteBackDataCacheRange`, `EdidActive`/`EdidDiscovered` 128B checksum-verified `HQZ0501`, `DisplayPower`, `DisplayPwrCtrl`, `DisplayUtils`).
  - `SetDisplayPowerState` / `DisplayBacklightBrightnessLevelControl` emit ONLY `DCS 0x51` DBV via SM8750 Dual-DSI0/DSI1 HS Embedded TPG-FIFO Broadcast (`0xC0390003`, `0xFF000051`/`0xFF000851`, ZERO `0x28`/`0x29`/`0x10`); `ExitBootServices()` quiesces all MDSS/MDP/INTF_0..8/TEAR_1..2/DSI_0..1/GICD SPI 83 (`INTID 115`) IRQs with 0 BootServices calls (UEFI Spec §7.4).
  - Verified end-to-end on real compiled `RELEASE` & `DEBUG` ARM64 EFIs via Unicorn SM8750 MDSS VM (`tools/np05j_sun_vm/vm_np05j_display_dxe.py`).
- **Full Desktop Driver Pack (`v2612.17-r51`, `26.12.17.51`, 103 Internal Stages 1–5 + 14 Stage 6 Experimental + 17 WinPE + 9 AppX, `7z t` PASS):**
  - **Live-Verified Thermal & Power Optimization (`OnlineUpdater.cmd` & `OfflineUpdater.cmd`):**
    - Enables **`EnablePsciC4Retention = 1`** (`Oryon.C4Ret` PSCI `0x04` with auto-fallback to WFI — live verified `177,587 ok / 0 fail`, `95.2%–100.0%` C2 residency across all 8 Oryon cores).
    - Enables **`EnableDynamicDdrRpmh = 1` + `StandbyDdrFloorEnable = 1`** (keeping `RailArbiterDryRun = 1` — live verified `268 + 51` RPMh AMC transitions, `0` BusyDrops, `0` TO; scales LPDDR5X/SHUB `1353–4761 MHz` active and `547/350 MHz` Standby).
    - Enables **`DisableICG = 0` + `SleepMode = 0` (OLED-safe) + `GpuSlumberPepMode = 1` (`6-clk gate` only)** with `GpuPolicyCustom = 1`, `GpuTierMaxSafe = 4`, `GpuRollbackCount = 0` (live verified `114/114 ClkGate`, `0` TO, `0` rollbacks).
    - Activates **Cool `Balanced`** Power Plan (`PROCTHROTTLEMAX=100/85%`, `PROCTHROTTLEMAX1=100/80%`, `PERFINCTHRESH=65/75%`, `PERFINCTHRESH1=70/80%`, `PERFDECTHRESH=35/45%`, `PERFDECTHRESH1=40/50%`, `PERFDECTIME=1`, `PERFDECPOL=0`, `HETEROFLOOR=10/5%`) + sets `Np05jHwDaemon\Parameters\CoolPowerSettingsEnable = 0` (preventing boot-time PPM overwrite while keeping `SlideToShutDown`, Touch Auto-Rotation, Game Switch, UCSI Auto-Recover, and GPU Auto-Rollback), preserving Gunyah anti-vGIC (`CPMINCORES=100`, `INTSTEERMODE=4`, `LockIntSteerNoPark=1`).
    - Measured live improvement on `DESKTOP-UD7SE7F`: Discharge `-10.89..-11.81 W → -6.84 W` (`-4.0` to `-5.0 W`), `MaxSoC 50.8 °C → 42.0 °C`, `Fused 48.2 °C → 40.4 °C`, Fan `7,755 RPM (22%) → 4,965 RPM (3%)`, `0` active Problem Devices, `0` driver/display errors.
  - Includes **`qcdx8480 v32.0.181.56`** + **`qcdxext_crd8480 v32.0.181.56`** (`[P8a v56]` DBV-only Zero-Nit HS `0x3010`, `[P8e v56]` immediate F3→F0 DBV restore, `[P8f2 v55]` `0x00111110` CTL flush, `[P8g/h/i]`, 5-Mode 60–165 Hz DRR), `np05j_smmu500 v10.27`, USB-C 3.2 Gen 2 `Np05jUsbFnFilter/HostExt v2.0`, and all `v38` Shutdown `0x9F` / 50W PPS Charge fixes.

## Stage 5 `opt-v39` — USB-C 3.2 Gen 2 (`Port 2`) + Code 43 (`Port 1`) + Unified Host/Function Filter + VBUS Interlock Fix (2026-12-17, `v2612.17-v39`)

Fixes dead USB 3.2 `Port 2` (previously reporting 3.0 / `NoDeviceConnected`), `Port 1` USB 2.0 `Code 43` (`USB\VID_0000&PID_0002`, `0x40010000`), and ReadyToBoot self-VBUS cutoff on SM8750P EL1 — verified via ASan/UBSan unit tests (`test_usbfn_gen2_core v2.0`), ACPICA `acpiexec` (`USB0._DSM(1)` + `PMGL.UPAN`), `osslsigncode verify -catalog`, and full 8-suite Sun SM8750 VM.

| Artifact (`out/release/`) | Bytes | SHA-256 | MD5 | GoFile |
|---|---:|---|---|---|
| [NP05J_OLED_Wake_NoOrange_Fix_v32.0.181.56.zip](../out/release/NP05J_OLED_Wake_NoOrange_Fix_v32.0.181.56.zip) | 199,973,285 | `c7c51bba0ae8dcce3c353c8fb5a0d484003040086ce12198376db3b678b3e9a2` | `5228e5ec495f73bfdea70710647655f0` | https://filebin.net/np05j-oled-v56-20261217 |
| [NP05J-Drivers-All-Desktop.7z](../out/release/NP05J-Drivers-All-Desktop.7z) (`v2612.17-r49`) | 344,254,631 | `d2f14e8fbd74733de2be7a3087562b2f48284cc1e4f65cabd765b0c9fb4a4ae3` | `77a83d07440e78c4e6152a740de77f10` | https://gofile.io/d/VUmYKhqM |
| [NP05J_USBC_Gen2_Code43_HostFix_v39.zip](../out/release/NP05J_USBC_Gen2_Code43_HostFix_v39.zip) | 2,442,374 | `176fefe424952835c07a051cb0f82f5791457b0f0d2540893a4189a7afe8adb3` | `e6061c7254d74a1c507f13fe16b46760` | https://gofile.io/d/VaJAeyQR |
| [boot-np05j-s5-opt-v39.img](../out/release/boot-np05j-s5-opt-v39.img) | 1,609,728 | `4956dd47c9a8a85ec341a0f27c690716bbca5219e97bbc58709b2d967dbc1406` | `657c4c30e8d6dbc4e1351a42f97cf76b` | https://gofile.io/d/pfdRPnMg |
| [boot-np05j-s5-opt-v39-debug.img](../out/release/boot-np05j-s5-opt-v39-debug.img) | 1,736,704 | `4e1c584c8a589fbf14bb48df0030f872da3417d09d3426875ea723e2eea8f3cd` | `e0be987131a381c5f328571c6c463572` | https://gofile.io/d/qgT4K11G |

- **OLED Wake No-Orange Fix (`qcdx8480 v32.0.181.56` + `qcdxext_crd8480 v32.0.181.56` + `np05j_smmu500 v10.27`, 8/8 Sun SM8750 VM PASS in `106.79 s`):**
  - `[P8a v56]`: Removes standalone `DCS 0x28`/`0x29` (which wedged the Himax HX8874 DDIC into a solid orange screen without Reset GPIO 98 + full 12-cmd `DSIInitSequence`); uses Zero-Nit DBV-only **`DCS 0x51 0x00 0x00`** on Sleep and **`DCS 0x51 <HI> <LO>`** on Wake via HS Dual-DSI broadcast (`flags = 0x3010`).
  - `[P8e v56]`: Restores immediate `bPowerState = 1` + DBV restore on `F3 -> F0` while keeping `[P8f2 v55]` (`0x00111110` CTL flush) as commit-first safety net alongside `[P8g]`/`[P8h]`/`[P8i]` and 5-Mode 60–165 Hz DRR.
- **Full Desktop Driver Pack (`v2612.17-r49`, `26.12.17.49`, 103 Internal Stages 1–5 + 14 Stage 6 Experimental + 17 WinPE + 9 AppX, `7z t` PASS):**
  - Integrates `Np05jUsbFnFilter v2.0.0.0` + `Np05jUsbHostExt v2.0.0.0` (166-pair SM8750 QMP init + `PMIH0108 eusb2-repeater@fd00` Host/Device tuning + 5x DWC3 Host regs), `OnlineUpdater.cmd`/`OfflineUpdater.cmd` URS0/Host/RootHub `IdleInWorkingState=0`/`D3ColdSupported=0`, OLED Wake Fix (`qcdx8480 v32.0.181.55` + `np05j_smmu500 v10.27`), and all `v38` Shutdown `0x9F`/50W PPS Charge fixes.

- **UEFI & ACPI (`v39`, Stage 5 `--s0ix --oled-standby`):**
  - `Np05jUsbCTypeCDxe.c` + `Sm8750QmpInitSeq.h`: Preserves `UsbConfigDxe`'s live locked QMP PHY when `CurPwrDn/Mode/TypeC/PCS_STATUS1.BIT6==0` match, and replays all **166 SM8750 QMP USB3 SERDES/TX/RX/PCS init pairs** (`vendor_boot_5.dts`) whenever reset/orientation change is needed; programs `GUCTL1 |= 0x81600400`, `LU3LFPSRXTIM = 0x00060005`, `LLUCTL.FORCE_GEN1 = 0`, and `PCS_STATUS1`-gated `QSCRATCH_GENERAL_CFG`; fixes self-VBUS backfeed interlock (`VbusIn && !mCtx.State.VbusSourcing`) so sourcing 5V VBUS never disables itself at `ReadyToBoot`.
  - `DSDT.asl`: Adds `Name (_S0W, Zero)` on `URS0`; expands `D3CR`/`D3LU` and programs all 5 mandatory SM8750 M31 eUSB2 Host registers in `USB0._DSM(1)` (`GUCTL1`, `GUCTL3`, `GSBUSCFG1`, `GRXTHRCFG`, `LU3LFPSRXTIM`) with `PCS_STATUS1`-gated `GCFG` UTMI fallback (`0x09`); removes destructive blank `PSRS=1/QRST=1` pulse from `PMGL.UPAN`.
- **Windows Drivers (`Np05jUsbFnFilter v2.0.0.0` + `Np05jUsbHostExt v2.0.0.0`):**
  - Unified KMDF 1.33 Lower Filter binding BOTH Host (`Np05jUsbHostExt.inf` `Class=Extension` `AddFilter=Lower` on `URS\VEN_PNP&DEV_0CA1&HOST` / `URS\PNP0CA1&HOST` / `URS\QCOMFFE1&HOST`) and Function (`Np05jUsbFnFilter.inf` on `URS\VEN_PNP&DEV_0CA1&FUNCTION` / `URS\PNP0CA1&FUNCTION` / `URS\QCOMFFE1&FUNCTION`).
  - Programs `PMIH0108 eusb2-repeater@fd00` (EE0-guarded SPMI v7: `0x46|=0x80`, `0x51=0x0A`, `0x53=0x02`, `0xE8/0xED BIT6=1` Host / `0` Function), replays all 166 SM8750 QMP pairs (GCC CBCR `0x00139068` guarded) on unlock/CC flip, enforces all 5 DWC3 Host regs + `LLUCTL` Gen 2 after `HCRST`, disables `IdleInWorkingState`/`D3ColdSupported`, and ships `Switch_USB_RoleMode.cmd` (`RoleSwitchMode` `6 <-> 1`) + `Diagnose_USBC_v39.ps1`.

## Stage 5 `opt-v38` — BSOD `0x9F` Shutdown Deadlock Fix, Clean Shutdown NO-`PS_HOLD`, UEFI Offline Charger Mode & 50W USB-C Stability (2026-12-17, `v2612.17-v38`)

**8/8 Offline Sun SM8750 Full-Stack VM Suites PASS in `100.67 s` (`out/np05j_sun_vm_report.json`)** — eliminates the 300-second `BSOD 0x9F (0x3)` shutdown hang (`qcadcm8480` <-> `Np05jAudioAmp` `PowerManaged=WdfTrue` deadlock), removes the `MPM_PS_HOLD=0` hard-reset fallback from UEFI `EfiResetShutdown`, adds a 0-nit OLED Offline Charger Mode when ABL wakes with `androidboot.mode=charger`, sets `PowerManaged=WdfFalse` + `InD3` fast-exit across all custom WDF drivers, adds a 20 ms UFS/`bootstat.dat` drain barrier in `qcpep8750 v6.7.0.0`, and stabilizes 50W USB-C PPS charging (`Np05jUnifiedThermalGov v6.4.0.0` + `Np05jChargeBypass v3.5.0.0`).

| Artifact (`out/release/`) | Bytes | SHA-256 | MD5 | GoFile |
|---|---:|---|---|---|
| [boot-np05j-s5-opt-v38.img](../out/release/boot-np05j-s5-opt-v38.img) | 1,609,728 | `75d1b5e433f8f1205dc867e585b2141e6e702cbbb510eed61b45d3e021d74909` | `b3a8e397f36866b2cd56cb8ea54bc820` | https://gofile.io/d/j4qEIHot |
| [boot-np05j-s5-opt-v38-debug.img](../out/release/boot-np05j-s5-opt-v38-debug.img) | 1,736,704 | `0896c50cc0b3eafe0c7a5a005fe975b55be0d655fea3e5127abf24bc01178b8b` | `b7679056bd368597870f425003ca2837` | https://gofile.io/d/bVj1M3WM |
| [NP05J_v38_Shutdown_0x9F_50WCharge_Fix.zip](../out/release/NP05J_v38_Shutdown_0x9F_50WCharge_Fix.zip) | 553,013 | `b03b710093938447a1d53b74cbf1cf94e9115ef65dd56dce1f4354fd1a96ccb2` | `b0737fc658134f9294f662d948ccdda4` | https://gofile.io/d/A3uK8jLQ |
| [NP05J-Drivers-All-Desktop.7z](../out/release/NP05J-Drivers-All-Desktop.7z) | 344,248,935 | `2801638225fa1fc94ae2c447bc2b402d4d271e1f76272c753d71dddaeebb3ead` | `af15f545df5ecfcbe3d81df18b3d6899` | https://gofile.io/d/7j8SKTr0 |

- **Full Desktop Driver Pack (`v2612.17-r47`, 102 Internal Stages 1–5 + 14 Stage 6 Experimental + 17 WinPE + 9 AppX, `7z t` PASS):**
  - Bundles all `v38` fixes (`qcpep8750 v6.7.0.0`, `Np05jUnifiedThermalGov v6.4.0.0`, `Np05jChargeBypass v3.5.0.0`, `qcadcm8480 v5133.748.0.15`, `Np05jAudioAmp v2.6.0.0`, `Np05jHaptics v3.4.0.0`, `Np05jButtonsHall v2.14.0.0`, `Np05jMicroPump v1.2.0.0`, `Np05jFmTag v1.2.0.0`) plus `v36` USB-C 3.2 Gen 2 (`Np05jUsbFnFilter v1.0.0.0`) and `v35` Phase 2 fixes.
  - Added `OnlineUpdater.cmd` and `OfflineUpdater.cmd` `ImagePath` locks + `UnlockHiveSys4` ACL coverage for `Np05jAudioAmp`, `Np05jHaptics`, `Np05jMicroPump`, and `Np05jFmTag`; updated `NP05J_ReleaseVersion.inf` (`26.12.17.47` / `2612.17-r47`, leaf-signed `.cat` verified).
- **P0 BSOD `0x9F (0x3)` Shutdown & ADSP SSR `0xC000038E` Fix:**
  - `Np05jAudioAmp v2.6.0.0`: Set `qCfg.PowerManaged = WdfFalse`, instant `STATUS_SUCCESS` in `TfaEvtIoWrite` when `InD0 == 0`, 100 ms bounded lock timeouts, non-blocking `D3Final` exit (no SPB I2C3 wait during S5).
  - `qcadcm8480 v5133.748.0.15` (`813,608 B`): Removed synchronous `Np05jNotifyAmps('0')` and blocking 7x `GSL_HW_RSC` release from `Np05jWrapGslDeinit` (D3Final/SSR) and removed `Np05jNotifyAmps('0')` from `Np05jWrapD0Exit`.
- **Clean Shutdown, Reboot & UEFI Offline Charger Mode:**
  - `ResetSystemRuntimeDxe` (`ResetSystem.c`): Removed `Np05jPsHoldFallback()` from both runtime and boot-time `EfiResetShutdown` paths (`PSCI_SYSTEM_OFF 0x84000008` ONLY -> `CpuDeadLoop()`, preventing accidental `HARD_RESET`).
  - `Np05jUsbCTypeCDxe.c`: Detects `androidboot.mode=charger` in ABL FDT `/chosen/bootargs`, boots `FULL_ADSP` for 50W+ PPS charging, blanks OLED to pure black (0 nit), boots Windows on 0.8 s Power-button hold (PMK8550 `0x1310 BIT7` or `ConIn`), and calls `EfiResetShutdown` (`PSCI_SYSTEM_OFF`) if USB-C VBUS is unplugged for 1.5 s (opt-out via `Np05jDisableOfflineCharger != 0`).
  - `qcpep8750 v6.7.0.0`: 20 ms `dsb/isb` + UFS/`bootstat.dat` drain barrier before `Np05jFinalSystemPowerAction`; `PowerManaged = WdfFalse` + `InD3` guards across `Np05jChargeBypass v3.5.0.0`, `Np05jHaptics v3.4.0.0`, `Np05jMicroPump v1.2.0.0`, `Np05jButtonsHall v2.14.0.0`, `Np05jFmTag v1.2.0.0`.
- **50W USB-C PPS Charging Stability (`Np05jUnifiedThermalGov v6.4.0.0` + `Np05jChargeBypass v3.5.0.0`):**
  - Real SM8750 ADSP battery NTC via `BATT[0x0C]` (centi-°C -> deci-°C), real-battery-anchored skin proxy, emergency-only `>= 46.0°C` batt / `>= 48.5°C` skin charge bypass, native 5A PPS default ICL (`MaxCurrentMa = 0`), and `D0Entry` stale `FCC_USER=0` / `<5A` ICL auto-recovery.

## Stage 5 `opt-v37` — UEFI Spec §7.4 Hardening, Warm-Reboot CDSP Fix, Boot-Speed / -736 KiB Trim & Post-CDSP NOM Rail Step-Down (2026-12-17, `v2612.17-v37`)

**8/8 Offline Sun SM8750 Full-Stack VM Suites PASS in `95.85 s` (`out/np05j_sun_vm_report.json`)** — covering Batch A (runtime/EBS safety & warm-reboot CDSP NPU retention), Batch B (`ENABLE_FFU=0` trim reducing `FVMAIN` by `-753,664 B` RELEASE / `-770,048 B` DEBUG and `.img` by `-155,648 B`, 4-bit BI_RGB BMPs, `BootShim.S` 64B backward copy, `SiliciumPkg` `ArmPsciHwResetSystemLib` with `0` build warnings, lazy PmicGlink, overlapped `BT_EN` PCIe0 init, `Np05jAcpiSetIntegerVarNoChecksum`), and Batch C (post-CDSP APSS DRV2 5-rail NPA step-down `0x180 -> 0x100` NOM default with `Np05jCdspNpaLevel` A/B override).

| Artifact (`out/release/`) | Bytes | vs `v36` | Uncompressed `FVMAIN` | SHA-256 | MD5 | GoFile |
|---|---:|---:|---:|---|---|---|
| [boot-np05j-s5-opt-v37.img](../out/release/boot-np05j-s5-opt-v37.img) | 1,609,728 | -155,648 B | 5,296,136 B (108 mods, -753,664 B) | `5ccd0b323a3cef5a528f878aef983a3429f08d6df2664de476eb3c38f457325c` | `7c1f0659e5183eae2d39247b5177e07f` | https://gofile.io/d/49CFDgZw |
| [boot-np05j-s5-opt-v37-debug.img](../out/release/boot-np05j-s5-opt-v37-debug.img) | 1,736,704 | -155,648 B | 6,328,328 B (108 mods, -770,048 B) | `889ce090fffb9fde1fce52069962d95478f7db59893ab14e19cdef33e41af563` | `4d9c38ff14b4866307b40486530b63d9` | https://gofile.io/d/WIq6nsFP |
| [NP05J_USBC_50W_ChargeStability_Fix_v37.zip](../out/release/NP05J_USBC_50W_ChargeStability_Fix_v37.zip) | 51,608 | Hotfix (`ThermalGov v6.4.0.0` + `ChargeBypass v3.4.0.0`) | Real ADSP `BATT[0x0C]` NTC + native 5A PPS ICL + emergency-only `>=46°C/48.5°C` bypass | `12be172cfc6803b83024141ec181bd5ff607a4daa08daa3262a51ee477c90cb5` | `bd517c4fcfe185ffff0e1766b371d799` | https://gofile.io/d/dvzKzBkJ |

- **Batch A — Stability, Fail-Closed CDSP & UEFI Spec §7.4 Compliance:**
  - `Np05jUsbCTypeCDxe.c`: Warm-reboot `Np05jIsCdspAlreadyInImem()` health check (`CdspLinkValid` + `GICD_ISPENDR19` BIT2 + QMP/NPA) retains `CDSS`/`NSP0` (`CDOK=0x0F`) after warm resets; preserves strict fail-closed `!Preexisting` SMEM check; adds `androidboot.slot_suffix=_b` active slot selection (`modem_b`/`modem_a`) and `Np05jConfigureDpAltModeInternal`; resets `QmpConfigured = FALSE` after `UsbConfigDxe`; moves `SetWatchdogTimer(0)` + `PollTimerEvent` cancel/close out of `ExitBootServices` into `OnBeforeExitBootServicesUsbC` (`gEfiEventBeforeExitBootServicesGuid`, UEFI Spec §7.4).
  - `Np05jGpuPrepDxe.c`: Expanded `mEbsQuiesceSpis[]` to 14 SPIs (`165, 181..184, 240, 261, 297, 388..390, 499, 500, 504`); dynamic `SM8750_GICR_TYPER_VLPIS` stride (`0x40000`/`0x20000`); removed `SetWatchdogTimer` from `ExitBootServices`.
  - `Np05jFanInitDxe.c` & `Np05jNvPersistDxe.c`: Added `BeforeExitBootServices` handlers calling `UnregisterResetNotify` + `mAtRuntime = TRUE`; guarded `OnResetNotifyProtocolAvailable`; added dynamic `ReallocatePool` `VarName` expansion on `EFI_BUFFER_TOO_SMALL` in `Np05jNvPersistDxe`.
  - `Np05jCpuPerfDxe.c`: Guarded `MCCC_FREQ_REG` (`0x240BA050`) via `gDS->GetMemorySpaceDescriptor` (`SafeReadMcccFreq`) and deduplicated `PublishCpuPerfVariable()`.
- **Batch B — Boot Speed, Size Trim & Build Cleanliness (`0` Warnings):**
  - `ENABLE_FFU=0` gates `UFPLoader` / `ufpdevicefw` (`np05j.dsc`, `SiliciumPkg.dsc.inc`, `Extra.fdf.inc`, `MsBootOptionsLib.c`); `PcdPlatformBootTimeOut|0`; shrunk uncompressed 4-bit `BI_RGB=0` BMPs (`BootLogo.bmp` `91,078 -> 45,718 B`, `NoBootOS.bmp` `91,078 -> 45,718 B`, `MassStorage.bmp` `251,078 -> 32,886 B`).
  - Moved `ArmPsciHwResetSystemLib` to `SiliciumPkg/Library/ArmPsciHwResetSystemLib/` eliminating the `HwResetSystemLib` BaseTools warning (`0` warnings in both `RELEASE` and `DEBUG` logs).
  - `BootShim.S` (`1024 B`, `_Payload=0x400`, `.L_copy=64 B`): 64-byte burst `ldp`/`stp` backward relocation loop `.L_copy_bwd_64`.
  - `Np05jPmicGlinkDxe.c`: Switched to lazy GLink connection inside `PmicGlinkSyncSendReceive()`; `Np05jPcie0Dxe.c`: overlapped WCN7861 `BT_EN` 20 ms pulse across rail/GDSC/clock/HALIOMMU setup (`BeginWcn7861BtEnAndCheckSleepClk` + `FinishWcn7861BtEn`); `Np05jAcpiPlatformDxe`: Added `Np05jAcpiSetIntegerVarNoChecksum` single-checksum DSDT batch updates while preserving EndOfDxe + ReadyToBoot rollback.
- **Batch C — Post-CDSP APSS DRV2 NPA Rail Step-Down (`Np05jUsbCTypeCDxe.c`):**
  - Steps `/vcs/vdd_mx`, `/vcs/vdd_cx`, `/vcs/vdd_mxc`, `/vcs/vdd_nsp`, `/vcs/vdd_nsp2` down from PIL boot `0x180` (`TURBO`) to `0x100` (`NOM`) default (`Diag.Flags |= BIT9` `0x200`); supports A/B tuning via UEFI variable `Np05jCdspNpaLevel` (`0x80`/`0xC0`/`0x100`/`0x140`/`0x180`, GUID `{4E503035-4A43-4453-5044-4941-4730-3100}`).
- **Verification Summary:**
  - `verify_memory_map.py` (80 descriptors, 0 overlaps, 49 no-map regions) + `build_acpi.py --verify-all --stage 5 --s0ix --oled-standby` PASS.
  - Host GCC ASan+UBSan tests: `test_acpi_nochecksum`, `test_np_variable_observer` (`NP_REQUIRE_ENV=0` & `1`), `test_oled_standby`, `test_oled_worker`, `test_usbfn_gen2_core` PASS.
  - `tools/np05j_sun_vm/run_all_vm.py`: **8/8 suites PASS (`95.85 s`)**. Test safely via `fastboot boot boot-np05j-s5-opt-v37.img` first before flashing `boot_a`.

## Stage 5 `opt-v36` — USB-C 3.2 Gen 2 Auto Role Switch (Phase A + B) & `OfflineUpdater.cmd` SYSTEM/ACL Fix (2026-12-16, `v2612.16-r46`)

**8/8 Offline Sun SM8750 Full-Stack VM Suites PASS in `97.77 s` (`out/np05j_sun_vm_report.json`)** — covering Phase A (`DSDT.asl` USB-C URS/USB0/UFN0/PMGL QMP routing + `qcpep8750 v6.6.0.0`), Phase B (`Np05jUsbFnFilter v1.0.0.0` KMDF 1.33 lower filter under `ufxsynopsys.sys`), and hardened `OfflineUpdater.cmd` (`SYSTEM` Task XML battery fix + live PS streaming + `REG_OPTION_BACKUP_RESTORE` hive ACL unlocker).

| Artifact (`out/release/`) | Bytes | SHA-256 | MD5 |
|---|---:|---|---|
| [boot-np05j-s5-opt-v36.img](../out/release/boot-np05j-s5-opt-v36.img) | 1,765,376 | `df26bad3fb9ec74c84b9f00c41352c88cff991545e48ee232c5e02ab2663fdfa` | `b30fbc6849d3643468d9ef8c206f831c` |
| [boot-np05j-s5-opt-v36-debug.img](../out/release/boot-np05j-s5-opt-v36-debug.img) | 1,892,352 | `ba04edb75896c38b92fabc49c4ac3f44af575b91dc056de31979945fffddef3f` | `45b71521e5a4a5e12c5908ee8461f904` |
| [NP05J_v36_USBC_Gen2_RoleSwitch_Pack.zip](../out/release/NP05J_v36_USBC_Gen2_RoleSwitch_Pack.zip) | 2,786,050 | `39aa6901d83dcf060f593c19e78e3352bb6af3247c2b3b5f2b589160edac31f7` | `7103bbee16a81f5d347347c47bb9ed33` |
| [NP05J-Drivers-All-Desktop.7z](../out/release/NP05J-Drivers-All-Desktop.7z) | 344,255,711 | `705a95ff1a2bc63a0c25b00bf41522ae4a1142eed463fc0e826c080d55c988b5` | `f6fc0ae2418d1d0f9ddd971451df93a9` |

- **Phase A — ACPI & PEP USB-C 3.2 Gen 2 Auto Role Switch (`boot-np05j-s5-opt-v36*.img` + `qcpep8750 v6.6.0.0`):**
  - `DSDT.asl` (`Stage 5 DSDT.aml = 19,520 B`): `URS0._DSD` (`RoleSwitchMode = 0x06`), shared `QSCR`/`D3CR`/`D3LU` regions, `USB0._PS0` + `USB0._DSM` Func 1 (post-reset SM8750 Host Gen 2 + eUSB2 recovery), `USB0.RHUB.PRT2._DSM` Func 5 (disable U1/U2 LPM transitions), `UFN0._PS0`/`_PS3` (fixes old `0x00900000` BIT23 typo -> `0x10100000` + `0x01000000`, `DCFG.DEVSPD=5`, `FORCE_GEN1=0`), and `PMGL.UPAN` (`QMP_COM_SW_RESET` pulse, `QOVR` clear, bounded `PSTS & 0x40` poll, `NB7G` clear on unplug at Stage >= 6). Preserves CC2 (`0xCB`) before CC1 (`0x3B`) ordering; verified in `acpiexec` and QEMU BootShim.
  - `qcpep8750.sys v6.6.0.0` (`238,576 B`, `osslsigncode=PASS`): classifies `UFN` device paths as `NP05J_DEV_USB` in `DpmStateMachine.c`.
- **Phase B — KMDF Lower Filter `Np05jUsbFnFilter v1.0.0.0` (`21,496 B`, `osslsigncode=PASS`):**
  - Matches `URS\PNP0CA1&FUNCTION` & `URS\QCOMFFE1&FUNCTION` beneath inbox `ufxsynopsys.sys`; enforces `DCFG.DEVSPD=5` (10 Gbps SSP), `FORCE_GEN1=0`, `QSCRATCH` VBUS/Lane0 overrides, U1/U2-off across `CSFTRST` via non-blocking 20/100/300 ms DPC timer (never interrupts active `U0`), EE0-guarded `eusb2-repeater@fd00` (`0xE8`/`0xED` bit 6) Host/Device toggle, and Mobile `Control\USBFN` identity (`VID=0x19D2`, `PID=0x0509`, `"nubia"`, `"REDMAGIC Astra (NP05J)"`, `CurrentConfiguration="Default"` NOCLOBBER). Host `gcc -fsanitize=address,undefined` `test_usbfn_gen2_core` `[PASS]`.
- **`OfflineUpdater.cmd` Fix (Desktop Pack `v2612.16-r46`):**
  - Fixed SYSTEM Task Scheduler elevation (`%SYSXML%` with `<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>` + `<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>`, fixed CMD `0>`/`1>` handle bug by placing redirection before `echo`, replaced broken `timeout /t` with `ping -n 3 127.0.0.1` + 16s start/dead-task detection, added `Watch-SystemTask.ps1` live log streaming & codepage preservation).
  - Fixed `[2/5]` 48x `ERROR: Access is denied.` (and `[4/5]` `TrustedInstaller` keys) by adding `Unlock-OfflineHiveAcl.ps1` (C# 5.0 `RegCreateKeyExW` + `REG_OPTION_BACKUP_RESTORE` + `SeTakeOwnershipPrivilege`/`SeBackupPrivilege`/`SeRestorePrivilege` unlocking `PowerSchemes`, `PowerSettings`, `WaaSMedicSvc`, `vmbus`/`PlutonQc`/`Sensor*`, `Class`, `Enum`, `AutoRotation`, `OOBE`) and guarding `ControlSet002` existence before writes.
- **Note on Phase C (Mobile MTP Responder):** Windows 11 Desktop ARM64 lacks an inbox USBFn MTP responder class driver; Phase A + B completes full hardware role switching, 10 Gbps Gen 2 link bring-up, and `Control\USBFN` descriptors. Test safely first via `fastboot boot boot-np05j-s5-opt-v36.img` (never flash untested boot images directly to `boot_a`).

## Stage 5 `opt-v32` FullFix — Restart/Shutdown, `fxppm`, Modern Standby OLED & Full Offline Sun SM8750 VM (2026-12-15, v2612.15-v32)

**100% Offline Sun SM8750 NP05J Full-Stack VM Verified (`8/8` suites PASS in `106.59 s`, zero MCP dependency)** and cross-verified against the **official ZTE NP05J Android 15 Kernel 6.6.30 source** (`dsi-panel-zte-himax-hx8874-9p06-dsc-cmd.dtsi`, `zte_disp_backlight.c`, `soc_fan.c`, `psci.c`, `msm-poweroff.c`) and authentic Windows 11 Build 26300 `ntoskrnl.exe` + `fxppm.sys`.

| Artifact (`out/release/`) | Bytes | SHA-256 | MD5 |
|---|---:|---|---|
| [boot-np05j-s5-opt-v32.img](../out/release/boot-np05j-s5-opt-v32.img) | 1,798,144 | `d8aae0055f94ba45e7b6dd482d19fec31e455a0bd33647f737e05bf6d0a927a5` | `eaaacb63a10449a32a90a5f36c09d3a9` |
| [boot-np05j-s5-opt-v32-debug.img](../out/release/boot-np05j-s5-opt-v32-debug.img) | 1,925,120 | `c2dd2ff5436d4bc9695db4af0385d65cffd24bc2d9bad46764ee2f5458eeeec2` | `f7c91cfc369b1343953345d172836a00` |
| [NP05J_v32_FullFix_Restart_Shutdown_OledStandby.zip](../out/release/NP05J_v32_FullFix_Restart_Shutdown_OledStandby.zip) | 6,174,879 | `ae318fb48fe16c3978152e0ba90dafce377cc3a407fa12492d6125521a39af01` | `ec114b0fbc6389fdf3127268c9939788` |
| [NP05J-Drivers-All-Desktop.7z](../out/release/NP05J-Drivers-All-Desktop.7z) | 344,274,125 | `81a1fc27e0c4885282c9f343afaf76a3486c1b54b00c6bf81d4a22914a41902a` | `cea0992b6bb51a95eee65045ce18a898` |

- **Track 1 — Restart & Shutdown Hang + `fxppm.sys` Idle Validation:**
  - `qcpep8750.sys v6.2.0.0` (`238,064 B`, SHA-256 `85343db98fb934019dec6767f56069546fcd73c295319ba534549c0e9cdce8c6`): atomic single-CPU `Np05jFinalSystemPowerAction()` (RVA `0xd288`) handling BOTH Restart (`SMC 0x84000009`) and Shutdown (`SMC 0x84000008`) with IRQ mask (`DAIF=0xF`) + pre-mapped `MPM_PS_HOLD (0x0C264000) = 0` fallback; unconditional `CStateType = 0` (`flags=0x87`) verified against real Windows 11 `fxppm.sys!PepNotifyQueryProcessorIdleStatesV2` (`STATUS_SUCCESS 0x0`); `0xC3000922` explicitly blocked in `Np05jXpuGuard`.
  - `ResetSystemRuntimeDxe.efi` (`boot-np05j-s5-opt-v32*.img`): added runtime `EfiResetShutdown` fast-path (`SMC 0x84000008` + converted `MPM_PS_HOLD` VA fallback) alongside `EfiResetCold`/`EfiResetWarm` (`SMC 0x84000009`), paired with `FACP RESET_REG=0x0C264000` (12/12 runtime paths verified).
  - `Np05jUnifiedThermalGov.sys v6.0.3.0` (`57,344 B`): verified active-HIGH PM8550@1 GPIO9 stop + S5 RPMh DRV2 (`0x16520000`) TCS2 `ldom7` cut (100% parity with official ZTE `soc_fan.c`) and zero `PON_PBS` (EE4) writes.
- **Track 2 — Modern Standby OLED Wake (`PBUTTONACTION = 1`, HX8874 Dual-DSI DSC Command-Mode):**
  - `Np05jButtonsHall.sys v2.13.0.0` (`39,928 B`, SHA-256 `b84daee3578cea1939f0542904e2563f4411a9900b3d49a41e8eea0051658e8b`): 1000 ms wake guard armed in both `BtnEvtD0Entry` and `BtnDisplayPowerCallback (0->1)`, seeding `LastPowerBit` from live `PmicKeyMask` to block the 157 ms wake-release bounce.
  - `qcdxkm8480.sys` + `qcdxext_crd8480` `v32.0.181.53` (`8,420,848 B`, SHA-256 `e650ef84c75d6e6fdc920664c38593b4ba003d7b26b142c6d80e0ec16066b4e3`, DVRT intact 12 sections `@ 0x30B0`): symmetric `[P8d2]` jump to `0x14012c0f0` (eliminating `.52`'s wake-path pipe wipe `0x14012e780` & `KeClearEvent 0x1401933b0`) + commit-first self-wake `[P8f1]`/`[P8f2]` (`0x1402c8cb0`). Verified against official ZTE HX8874 DTSI (`qcom,mdss-disable-cesta-hw-sleep`, inverted big-endian DBV `51 HI LO`, soft-blank `0x28` OFF / `0x29` + `0x51` ON).
- **Offline Sun SM8750 VM Proof Report:** [`out/np05j_sun_vm_report.json`](../out/np05j_sun_vm_report.json) — Tier 1 QEMU EL2/EL1 `60/60`, KEP v4 720 B on real `ntoskrnl.exe` + `32/32` Oryon 6+2 IRM tests, Track 1 + `fxppm.sys` + 12/12 UEFI Reset, Track 2 + HX8874 + ButtonsHall + SMMU500, 8/8 ACPI tables vs DTBO/DTSO + `acpiexec`, 108/108 staged driver packages (`136` ARM64 PEs, `0` issues), plus `45/45` `qcdx` soft-blank paths & ASan/UBSan OLED worker checks. No live tablet boot/flash was executed; test safely first via `fastboot boot boot-np05j-s5-opt-v32.img`.

## Stage 5 qcpep8750 coordinated idle and runtime reset lab v31 (2026-12-15, v2612.15)

**Offline test package.** Use the matching Windows ARM64 qcpep8750 6.1.0.0 for ACPI QCOM0F17. The images advertise Low Power S0 Idle and expose read-only RPMh v4 statistics to PEP0. The Windows PEP package enables coordinated C1 on eight processors. Booting the image alone does not install the driver.

| Artifact | Bytes | SHA-256 | MD5 |
|---|---:|---|---|
| [boot-np05j-s5-v31-s0ix-qcpep8750.img](../out/release/boot-np05j-s5-v31-s0ix-qcpep8750.img) | 1,798,144 | `7422f1d224d2d25a93e412dc7019064d722eccdfe7a9f5e3f38b7ea369f4dee5` | `9dec4519cad0a9643eff8f0f64b24067` |
| [boot-np05j-s5-v31-s0ix-qcpep8750-debug.img](../out/release/boot-np05j-s5-v31-s0ix-qcpep8750-debug.img) | 1,925,120 | `be400dd64ad4ee57fbc3aade25a1f0d02bcc80ea14d6a022021d1a3e13a44c53` | `990e162d4958b94ee2d3dba024c9152d` |
| [NP05J_v31_S0ix_qcpep8750_OLED_EL1_v2612.15.zip](../out/release/NP05J_v31_S0ix_qcpep8750_OLED_EL1_v2612.15.zip) | 2,851,408 | `b27fe12bc265042e6a287b541c37bc4d9e3c52efbe1c1ce4e8229caef4ea293e` | `edd18dc409fb15c26b586648e7b69d5d` |

The combined QEMU handoff tests passed 60/60. The separate EL1 PEP fixture passed with synthetic AOP records under Stage 2. Emulation of the actual firmware reset code passed eight cases with mocked PSCI and MMIO. The driver credits only validated CXSD intervals. These results cannot establish hardware DRIPS or successful Windows restart. A stall before UEFI remains possible. No device was booted or flashed. The active firmware output was restored to v30 control. See [scope and evidence](np05j_v31_qcpep8750_s0ix.md), [validation](np05j_v31_qcpep8750_s0ix_validation.txt) and [incremental changes from the v30 qcpep8750 tree](np05j_v31_qcpep8750_s0ix.patch).

## Stage 5 native OLED and qcpep8750 S0ix lab v30 (2026-12-15, v2612.15)

**Offline only.** Both images advertise Low Power S0 Idle. The ZIP contains a single Windows PEP, qcpep8750 6.0.6.0 for ACPI QCOM0F17. The image alone cannot change the Windows driver. The desktop pack, Stage 1 and earlier releases remain unchanged.

| Artifact | Bytes | SHA-256 | MD5 |
|---|---:|---|---|
| [boot-np05j-s5-v30-s0ix-qcpep8750.img](../out/release/boot-np05j-s5-v30-s0ix-qcpep8750.img) | 1,798,144 | `a971f36d4fd72310682257664932c8f1cdae736731a0930d8ce285409a309f9a` | `e53c5c423696524bebaa99cda27d1c3f` |
| [boot-np05j-s5-v30-s0ix-qcpep8750-debug.img](../out/release/boot-np05j-s5-v30-s0ix-qcpep8750-debug.img) | 1,925,120 | `08203d12842387a6ad747965f1d08de15cbddeb7f7b12e295ad0ec3410d3e7d8` | `01fce976eb4478af7f0e7a88ed210939` |
| [NP05J_v30_S0ix_qcpep8750_OLED_EL1_v2612.15.zip](../out/release/NP05J_v30_S0ix_qcpep8750_OLED_EL1_v2612.15.zip) | 2,841,053 | `816aa2de2d986f4ab30c83112e47777bda1bc909fdcfc14bffa8133c49c38797` | `8b67a5539a6736a51d71d6c6bfdacf34` |

The combined QEMU suite passed 60/60. Native PEP host tests and 45 emulated display paths passed. The lab keeps WFI, disables coordinated SoC idle and removes the direct PSCI reset workaround. Restart may stall. Windows standby, DRIPS, panel recovery and battery savings require hardware validation. See [scope and limitations](np05j_v30_qcpep8750_s0ix.md), [test log](np05j_v30_qcpep8750_s0ix_validation.txt) and [changes since v30 control](np05j_v30_qcpep8750_s0ix.patch).

## Stage 5 native OLED control build v30 (2026-12-15, v2612.15)

**Offline test artifacts. Low Power S0 Idle remains disabled.** This profile adds the Windows firmware notifications and an isolated Np05jStubPep 5.3 policy for the native HX8874. Full Modern Standby, DRIPS residency, panel wake and power savings remain unverified. Do not mix the lab driver with the qcpep8750 package in Stage 1. The desktop bundle is unchanged.

| Artifact | Bytes | SHA-256 | MD5 |
|---|---:|---|---|
| [boot-np05j-s5-v30-oled-control.img](../out/release/boot-np05j-s5-v30-oled-control.img) | 1,798,144 | `433a8dc4aace6da0e683e894d066579bf7d08ece4ddcff0da579610b45befd09` | `28c0c8b2baf6677d83b6104d5b0d42ae` |
| [boot-np05j-s5-v30-oled-control-debug.img](../out/release/boot-np05j-s5-v30-oled-control-debug.img) | 1,925,120 | `2e0fb3f7fac19d7f9c62f6e73095c21f3fc46c0ccd82100a8f95cd7934c05f93` | `df91125ea1503de186ae558e2ce673b4` |
| [NP05J_v30_OLED_control_EL1_v2612.15.zip](../out/release/NP05J_v30_OLED_control_EL1_v2612.15.zip) | 2,829,797 | `278b91fd8389690aac903bd09507ce6c3cc7d6fee5eeec41264ac2ef9738860b` | `dc9cb8c4863f1ed49d0ed11936189040` |

The combined QEMU suite passed 60/60. Host tests covered AML transitions and 45 soft-blank paths using a simulated DSI write. See [validation and limits](np05j_v30_oled.md), [results](np05j_v30_oled_validation.txt) and [source changes](np05j_v30_oled.patch).

## Stage 5 UEFI lab build opt-v29 (2026-12-15, v2612.15)

**QEMU validation only.** No device boot or flash was performed. The current hardware baseline and Windows driver pack are unchanged.

| Image in `out/release/` | Bytes | SHA-256 | MD5 |
|---|---:|---|---|
| [boot-np05j-s5-opt-v29.img](../out/release/boot-np05j-s5-opt-v29.img) | 1,798,144 | `9a593e37b052ff7eb64ec9b4d08fdc4743db6e64c63e7ba80f905d8e19c39e54` | `9c61a4090f95bcf092f8cc1b8e1b291f` |
| [boot-np05j-s5-opt-v29-debug.img](../out/release/boot-np05j-s5-opt-v29-debug.img) | 1,925,120 | `322ab4a0e490dc85b6535dad5c2e892f6fcd4677a17a86ae3e1a441342f5256d` | `535bcf4cb586d618e2561d061d6781ac` |

- BootShim now handles a load overlapping its own relocation code. The guest continues at EL1 under EL2 Stage 2 translation.
- USB-C and ACPI share the ReadyToBoot decision. Stage 5 hides CDSS, NSP0, SOCS and SYST unless ADSP loaded and a fresh CDSP link was observed. A link alone does not establish NPU availability in Windows.
- PMIC GLink validates replies, limits outstanding requests and closes before ExitBootServices. ACPI retains a backup during table replacement.
- S0ix is disabled in v29 pending validation of the power policy. ITS and MMIO QTMR remain disabled. Both builds retain the existing HwResetSystemLib warning.
- The combined QEMU suite passed 60/60. The full FD reaches the modeled EnvDxeEnhanced stop. The handoff tests run extracted DXEs with simulated services. See [validation and limits](np05j_v29_validation.md), [recorded results](np05j_v29_validation.txt) and [source changes](np05j_v29_changes.patch).

## Latest paired driver and UEFI release (`2026-12-14`, `opt-v27` + `v2612.14-r45` Pack 22 XPU `0x124` + `.pdata` Fix, `out/release/`)

- **Paired UEFI Boot Image (`opt-v27`, RELEASE — Fixes `Synchronous Exception at 0x00000000D39ECFD0` + Gunyah-Safe 720 B KEP v4 + `PPTT` L1->L2 `0x24`/`0x40`):** **`boot-np05j-s5-opt-v27.img`** (`1,794,048` B, MD5 `a673bd67044a049ceefaf901a1b34ce7`, SHA-256 `62cec64ab7a67eef2032a9b946e03ca3a499c17ace98a5e096e9dfeabf6cf99c`)
- **Paired UEFI Boot Image (`opt-v27`, DEBUG — Serial/FB + SMMU Diagnostics):** **`boot-np05j-s5-opt-v27-debug.img`** (`1,921,024` B, MD5 `ec0283c3177425618fb6062e9775f998`, SHA-256 `84510a44bb587c60a5a0db5a02534f52555f1acb2f0529b98fc2ace96d00807c`, `FVMAIN_COMPACT 44%` (`1,400,440 / 3,145,728` B), `FVMAIN 99%` (`7,302,528 / 7,303,168` B, `640` B free))
- **Root Causes Fixed in `opt-v27`:**
  1. **`ArmCpuDxe` (`Np05jPsciGicrFix.c`) & `Np05jGpuPrepDxe.c` — Fixed `Synchronous Exception at 0x00000000D39ECFD0` on `winload.efi -> ExitBootServices()`:**
     - Disassembly of `opt-v26` `ArmCpuDxe.efi` proved RVA `0x2FD0` (`ldr x0, [x0]`, `MmioRead64`) called from `Np05jArmCpuQuiesceAllGicrForExit` (`0x1f08`). On SM8750 under Gunyah EL2, virtual GICv3 reports `GICR_TYPER.VLPIS (BIT1) == 0` while spacing the 8 vCPU redistributors at fixed `0x40000` stride (`vendor_boot_5.dts: redistributor-stride = <0x00 0x40000>`), leaving `+0x20000..+0x3FFFF` (`0x160A0000`) unmapped in Gunyah EL2.
     - Fixed both `Np05jPsciGicrFix.c` (`FindSelfGicrBase` & `Np05jArmCpuQuiesceAllGicrForExit`) and `Np05jGpuPrepDxe.c` to always step by fixed `0x40000ULL` (`0x16080000..0x16240000`, max 8 slots + `GICR_TYPER_LAST` + `0xFFFFFFFFFFFFFFFFULL` guard). Verified in FVMAIN disassembly (`add ..., #0x40, lsl #12`, zero `0x20000` stride).
  2. **`BdsDxe` KEP `TransferToKernelShellCode` (`ShellCode.h` -> `720` B / `180` insns, v4):**
     - Restored real-HW-proven Gunyah EL1 safety invariants: **ZERO `dc cvau`**, **ZERO `ic ialluis`** (ends with `dsb ish; ic iallu; dsb ish; isb`), and restricted `msr actlr_el1` to `x8/x9` (`0xD5181028..29`) so `ntoskrnl.exe @ 0x0028cce4` (`0xD5181020` opcode table) is never corrupted, while **retaining** the hardened 164-byte Oryon 6+2 IRM=1 trampoline saving/restoring `x9..x12` AND `NZCV` on 16B-aligned SP. Verified via 32-case ARM64 behavioral emulation + `verify_v27_fv.py` + `verify_v27_qemu.py` (`19/19` PASS).
  3. **Hardened Standalone `OfflineUpdater.cmd` (`62,040` B, SHA-256 `b1ad9afb4b0cc5ec5eaceee63352f8821a4935d8b1194c8cdfeadd0958dba2d0`):**
     - Pure-CMD `NT AUTHORITY\SYSTEM` (`S-1-5-18`) auto-elevation via built-in `schtasks.exe` after drive validation (WinPE & UNC safe, zero PowerShell) + `:UnlockPath` (`takeown /A` + `icacls /grant *S-1-5-18:F *S-1-5-32-544:F`) to eliminate `ERROR: Access is denied.` on offline `PowerSchemes`/`Enum`/`Services` keys and TrustedInstaller-owned files.

### Previous UEFI (`opt-v26`, superseded by `opt-v27`)
- `boot-np05j-s5-opt-v26.img` (`1,794,048` B, SHA-256 `53ad115586775bdca9d7cfbbb1c45aa3daa28575df61ba7bf14c315c12f8e0fd`) / `boot-np05j-s5-opt-v26-debug.img` (`1,921,024` B, SHA-256 `461b66db36c25d7ff095282b355182fe0275553a9ac459f8f04e1a85ec9ee362`) — superseded by `opt-v27` (fixed Gunyah `VLPIS=0` GICR `0x20000` stride abort).
- **Compact Standalone Pack 22 Hotfix (`<225 KiB`, recommended for immediate recovery from `WHEA 0x124`):** **`NP05J_QcPep8750_Xpu124_SmmuPdata_Fix_v6.1.zip`** (`225,482` B, SHA-256 `45fc9d8d6f8f9b8c604db71fc18cdac879fef7b14a07c6b3003343505d0b820d`, contains `qcpep8750` `v6.0.1.0` + `qciommu8480` `v00685.13804.00010.00028` + `np05j_smmu500.sys` w/ `.pdata` + `INSTALL_LIVE.cmd` + pure-CMD `INSTALL_OFFLINE.cmd`)
- **Native PEP Cutover Bundle (updated):** **`NP05J_NativePep_QcPep8750_Cutover_v6.0.zip`** (`212,161` B, SHA-256 `ded5b78e424c5207a9d04ec07bd43e93f625ba41cf1e38bb536ca6e1b27cdd04`)
- **AllFix Code 43 + PerfOpt Bundle (updated):** **`NP05J_AllFix_Code43_PerfOpt_v3.0.zip`** (`330,267,717` B, SHA-256 `452bf7729da6f5807be2bc80ad4d370fa2a98ce3293c01afd23aaa92556f2214`)
- **Full Desktop Driver Pack (updated):** **`NP05J-Drivers-All-Desktop.7z`** (`344,264,814` B, SHA-256 `58603ef1894f9e19afce85c77bc871b1e6c433e47876e5c31e4b7d5792d14736`, `101` Stages 1-5 + `14` Stage 6 = `115` INFs, `17` WinPE)
- **Root Causes Fixed in `v2612.14-r45` (Pack 22):**
  1. **`qcpep8750.sys` `v6.0.1.0` (`236,016` B, SHA-256 `c9b758a7cabef8d74b2ea4eff880c92231784cedced4963502be54adfc6f7eaa`) — `WHEA_UNCORRECTABLE_ERROR 0x124` (`Param1=0x11`, SEA) on `0x17850000`:**
     - `Np05jPepTypes.h` split `SM8750_CPUSS_SLEEP_STATS_PA` (`0x17850000`, TZ XPU-locked `0x80000001` & unmapped in `hyp.img`) from `SM8750_CPUSS_SLEEP_STATS_HLOS_PA` (`0x17851000`, 4 KiB HLOS RW in `hyp.img 0x0ddc90`) + `SM8750_RPMH_STATS_PA` (`0x0C3F0000`).
     - `Np05jXpuGuard.c` tightened `[0x17800000 .. 0x17A00000)` allowlist to strictly `[0x17851000 .. 0x17852000)` (blocking `0x17848000..0x17850FFF` and `0x17852000..0x179D4FFF`).
     - `qcpep8750.c` + `DpmStateMachine.c` added opt-in registry parameter `EnableCpussSleepStats` (default `0`): never maps or reads `cpuss-sleep-stats` at boot unless explicitly opted in, and only maps `0x17851000` RO when enabled (`0` literal refs to `0x17850000` in compiled `.sys`).
     - Defense-in-depth: defaulted `EnableAmuFeedback = 0` across `qcpep8750.c`, `qcpep8750.inf`, `gen_winpe_reg_files.py`, `OnlineUpdater.cmd`, `OfflineUpdater.cmd`, `Cutover`, `AllFix`, and `Fix v6.1` scripts.
  2. **`np05j_smmu500.sys` `v10.26a` (`23,552` B, SHA-256 `b2229d5fe7e0de8a0452fff0ff0a3141c5a954f70ef1069823bcd5ad599ce824`, `qciommu8480.inf` `v00685.13804.00010.00028`) — Restored ARM64 `.pdata` Unwind Tables:**
     - Added `build_smmu500_export()` to `tools/build_custom_wdf_linux.py` compiling with `-funwind-tables` and `/SECTION:.pdata,RP`, restoring PE `Dir[3] Exception` (`RVA=0x7000`, `Size=176` B = `22` `RUNTIME_FUNCTION` entries, `.pdata` characteristics `0x48000040`), eliminating ARM64 kernel stack-unwind crashes and bogus faulting-IP attribution during SEH/bugcheck dumps.
- **Paired UEFI Boot Image (`opt-v25`, RELEASE — Wave 1 + Wave 2, KEP Full-`.text` Winload Detector + Clean `CB_FSR`/`MsTemp`):** **`boot-np05j-s5-opt-v25.img`** (`1,794,048` bytes, MD5 `3eeb08777242f38fe8347798d2175fcd`, SHA-256 `e337835f14966ff0f912ba03047a5286c176c93dae5659c3ce3be55bc5c4ab4b`, Stage 5 `S0ix` `DSDT.aml = 18051 B`, `IORT = 520 B`, `FADT flags = 0x300000` (`S0ix=1`), `FVMAIN_COMPACT 40%` (`1263664 / 3145728` B, `1882064` B free), `FVMAIN 99%` (`6268288 / 6270976` B, `2688` B free))
- **Paired UEFI Boot Image (`opt-v25`, DEBUG — Serial/FB + SMMU CB/FSR Diagnostics):** **`boot-np05j-s5-opt-v25-debug.img`** (`1,921,024` bytes, MD5 `df15f34a369bae05417ebb50edbd96a9`, SHA-256 `43729af6c53f7b91340843a7790ec4aecb537adc7b8888b28e5a00465869e9f3`, `FVMAIN_COMPACT 44%` (`1400288 / 3145728` B, `1745440` B free), `FVMAIN 99%` (`7302528 / 7303168` B, `640` B free))
- **Hardware Milestones Verified on `opt-v24` (`IMG_2511.jpeg`) & Root Causes Fixed in `opt-v25`:**
  - `opt-v24` confirmed **zero** `Spurious GIC interrupt: 0x105` on real NP05J hardware, live `GLinkDxe` + `Np05jPmicGlinkDxe` (`BATT_ID_2 = 123000`, `BatteryVoltage = 3857, status = 0`), BootShim HYPM + `GunyahRmDxe` + Hexagon V79 NPU (`ready in 75ms`), `Np05jNvPersistDxe`, and `Np05jHalIommuDxe` Mode B (`S1-Identity`) completing `UFSDxe`, `UsbConfigDxe`, `DisplayDxe`, `PILDxe`, `bootmgfw.efi`, `winload.efi`, and `ExitBootServices()` with zero genuine SMMU faults.
  - **P0 Fix — `[WINLOAD] Failed to Detect Codebase Semester!` (`KernelErrataPatcherLib/Winload.c`):**
    - On the tablet's `winload.efi` (`.text = 0x8A74F000 - 0x8A9F7A00`, `0x2A8A00` B, leaving `0x600 = 1536 B >= 676 B` executable tail slack), `PatchWinloadTransferToKernel()` missed all 7 hardcoded `CodebaseSemester[]` offsets and its generic fallback stopped at `mWinloadBase + 0x4000` (16 KiB) with a rigid 5-instruction + `Probe - 8` signature. Because `TransferToKernelShellCode` was not injected, `ntoskrnl.exe` received neither `ACTLR_EL1`/`AMCNTENSET0_EL0` patches nor the 6+2 Oryon `icc_sgi1r_el1` IRM=1 trampoline, landing in `Preparing Automatic Repair`.
    - **Fix:** Preserved `ShellCode.h` untouched; rewrote `PatchWinloadTransferToKernel()` to scan the entire `.text` section cleanly across Pass 1 (`CodebaseSemester[]`), Pass 2 (`mov sp, xN` (`N != 29, 31`) + forward `+4..+64 B` `br`/`braa`/`brab`/`braaz`/`brabz` with `0..64 B` backward `bl`-caller entry recovery skipping `stp x29, x30` and terminators), and Pass 3 (`mov x0, x19..x28` + `br`/`braa`/`brab`/`braaz`/`brabz`), plus 1-line compact failure telemetry (`movsp=... first=+0x...`).
  - **P1 Fix — False-Positive `FAULT: FSR=0x00000400` (`Np05jHalIommuDxe.c`):**
    - Bit 10 (`0x00000400`) in ARM SMMUv2 `SMMU_CBn_FSR` is the read-only `FORMAT[10:9] = 0b10` (AArch64 context bank indicator), not a fault; fault bits `[31:30]` and `[8:0]` were all zero. Added `NP05J_SMMU_CB_FSR_FAULT_MASK` (`0xC00001FFU`, compiled as `tst w23, #0xc00001ff` in DEBUG) inside `LogDomainFaults()`.
  - **P1 Fix — `MsTemp` 7x Redundant ESP Flushes (`Np05jNvPersistDxe.c`):**
    - Filtered out transient `Boot####` variables whose `EFI_LOAD_OPTION` Description at `+6` is `L"MsTemp"` (`MsBootPolicy.efi` partition probes) inside `Np05jNvPersistFlush()`.
- **Verification Summary (`opt-v25`):**
  - Host Unit Tests (`GCC -fsanitize=address,undefined` + `Clang`): `test_winload_detect.c` (`7/7` cases covering real `26100.4349` `winload.efi` Pass 1/2/3 + synthetic `0x2A8A00` `.text` `bti c` + `x8`, late `mov sp`, fake `stp x29,x30` rejection, `braaz`, and `Back=0`) PASS; `test_v22_modeB`, `test_v22_modeA`, `test_v22_clang` (`Np05jHalIommuCore`, `Np05jNvPersistCore`, `Np05jAcpiPlatformCore`) all PASS.
  - Static & FVMAIN Checks: `patch_np05j_dxes.py --verify` (`16/16` PE-verified); `verify_memory_map.py` (`0` overlaps across `76` descriptors / `47` no-map regions); `build_uefi.py` (`0062 Images Verified` in both RELEASE & DEBUG); `verify_v25_fv.py` confirmed Stage 5 `DSDT.aml` (`18,051` B), S0ix `FACP` (`0x00300000`), `IORT` (`520` B body match), verbatim `IPCCDxe.patched.efi`, `0` `0xC4000012` in `ResetSystemRuntimeDxe`, `Winload.c` Pass 2/3 codegen (`BdsDxe`), `tst w23, #0xc00001ff` (`DEBUG` `Np05jHalIommuDxe`), `L"MsTemp"` UTF-16LE filter (`Np05jNvPersistDxe`), and `sha256sum -c` `OK`.
  - QEMU ARM64 EL2/EL1 (`verify_v25_qemu.py` -> `emulate_bootshim_chain.py`): **`19/19` required scenarios PASSED** (`9a` advisory note, `9b` passed; `10a`/`10b` real `opt-v25` DEBUG/RELEASE `smmu_reads=359`, `smmu_writes=564`, `detached=1`, `strict_blk=8`, `mdp_kept=1`; `13` full chain `GunyahRmDxe` + `Np05jUsbCTypeCDxe` + Hexagon V79 NPU `480=0x10000/7`).
- **Recommended First Device Test (RAM-only before flashing `boot_a`):**
  ```bash
  fastboot boot out/release/boot-np05j-s5-opt-v25-debug.img
  # Note: on first boot after opt-v24's Preparing Automatic Repair, if WinRE opens once, choose Continue / Restart once to clear bootstat.dat.
  # After confirming "[WINLOAD] Detected Codebase Semester = ..." + Desktop + NPU/UCSI/NV persist work:
  fastboot boot out/release/boot-np05j-s5-opt-v25.img
  ```

---

## Previous UEFI Image Release (`2026-12-14`, `opt-v24` + `v2612.14-r44` Driver Pack, `out/release/`)

- **Paired UEFI Boot Image (`opt-v24`, RELEASE — Wave 1 + Wave 2, IPCC `0x105` / Spurious GIC Masking Fix):** **`boot-np05j-s5-opt-v24.img`** (`1,794,048` bytes, MD5 `78d9629b75ae39ed4a5eff2418f0a1ee`, SHA-256 `3e973e886d513a5553db1b63911df7ccb2ef8076d87a52a769be0e15db071d01`, Stage 5 `S0ix` `DSDT.aml = 18051 B`, `IORT.aml = 520 B`, `FADT flags = 0x300000` (`S0ix=1`), `FVMAIN_COMPACT 40%` (`1263344 / 3145728` B, `1882384` B free), `FVMAIN 99%` (`6267776 / 6270976` B, `3200` B free))
- **Paired UEFI Boot Image (`opt-v24`, DEBUG — Serial/FB + SMMU CB/FSR Diagnostics):** **`boot-np05j-s5-opt-v24-debug.img`** (`1,921,024` bytes, MD5 `e0aaede77334c0d7324d187d93d210cb`, SHA-256 `642e00e0e11ef9d6646daf92f24fada823a32c693267ce3bbc8e25febe7795e8`, `FVMAIN_COMPACT 44%` (`1399688 / 3145728` B, `1746040` B free), `FVMAIN 99%` (`7300992 / 7303168` B, `2176` B free))
- **Hardware Progress (`IMG_2510.jpeg`) & Root Cause Fixed from `opt-v23` (`Spurious GIC interrupt: 0x105`):**
  - `opt-v23` confirmed the `UFSDxe.efi` Mode B S1-Identity fix worked on real NP05J hardware — boot progressed past `UFSDxe`, `Fat`, `TzDxeLA`, `DisplayDxe`, and `PILDxe` into `GLinkDxe`.
  - When `GLinkDxe` initialized `xport_smem` / `xport_qmp`, stock `IPCCDxe.efi` called `IPCCOS_RegisterInterrupt` (`0x2bac`) -> XBL `EFI_KERNEL_PROTOCOL->Interrupt->UnmaskInterrupt(261)` (`0x2bf4` / `0x2c1c`), unmasking level-triggered `IPCC_APSS` (`MPROC`) SPI 229 (`INTID 261 = 0x105`) directly in `GICD` while spawning a dormant LK thread (`IsrThr_261`). Because `ArmGicV3Dxe` owns `VBAR_EL1` in `Mu-Silicium` and had no handler registered for `0x105`, incoming ADSP/RPMh doorbells triggered an infinite `Spurious GIC interrupt: 0x105` storm (`GicV3EndOfInterrupt` without clearing IPCC or masking `0x105`).
  - **Three-Layer Fix in `opt-v24`:**
    1. **`IPCCDxe.patched.efi` (`patch_np05j_dxes.py` 16/16 PE-verified, SHA-256 `f7b79e2382325414f437a5e751ec696501d62a7562cd3105c58f516e3a89875c`, `PE CheckSum = 0x00009e5c`):** Stubs `IPCCOS_RegisterInterrupt` (`0x2bac`) and `IPCCOS_ToggleInterrupt` (`0x2c10`) -> `mov w0, wzr; ret` (`IPCC_EOK`), preserving `IPCC_Attach` (`IPC_CLIENT_CLEAR` + `CLEAR_ON_RECV_RD`), `IPCC_RegisterInterrupt`, and MMIO `IPCC_Trigger` (`0x0040600C`) while `GLinkDxe` / `Np05jPmicGlinkDxe` operate via polling (`GlinkLinkStatePoll` / `GlinkRxPoll`).
    2. **Defense-in-Depth (`ArmGicV3Dxe.c`):** In `GicV3IrqInterruptHandler()`, any unhandled PPI/SPI (`GicInterrupt >= 16`) is masked via `ArmGicDisableInterrupt(GicInterrupt)` before `GicV3EndOfInterrupt()` so no unowned level-triggered IRQ can ever stall UEFI.
    3. **ExitBootServices IPCC Quiesce (`Np05jGpuPrepDxe.c`):** Added `Np05jQuiesceIpccMproc()` (writes `1U` to `0x00406038` `IPC_CLIENT_CLEAR` and bounded-drains up to `64` reads of `0x00406048` `IPC_RECV_ID`) immediately prior to `Np05jQuiesceExtraSpis()` (`GICD_ICENABLER`/`ICPENDR` for SPIs `165/240/261/297`) so Windows `qcipcc8480.sys` inherits a deasserted IPCC line.
- **Verification Summary (`opt-v24`):**
  - `patch_np05j_dxes.py --verify`: `16/16` PE-verified (`60` DXEs + `78` RawFiles); `verify_memory_map.py`: `0` overlaps across `76` descriptors / `47` no-map regions.
  - UEFI FV / `Guid.xref`: Both `RELEASE` & `DEBUG` (`0062 Images Verified`); decompressed `FVMAIN` in both `.img` files confirmed verbatim `IPCCDxe.patched.efi`, Stage 5 `DSDT.aml` (`18,051` B), S0ix `FADT` (`flags=0x300000`, `bit21=1`), `IORT` (`520` B), rebuilt `ArmGicDxe` & `Np05jGpuPrepDxe`, `0` `0xC4000012` literals in `ResetSystemRuntimeDxe`, and absence of stock `HALIOMMUDxe` / binary `PmicGlinkDxe`.
  - QEMU ARM64 EL2/EL1 (`verify_v24_qemu.py` -> `emulate_bootshim_chain.py`): **`19/19` required scenarios PASSED** (`9a` advisory note, `9b` passed).
- **Recommended First Device Test (RAM-only before flashing `boot_a`):**
  ```bash
  fastboot boot out/release/boot-np05j-s5-opt-v24-debug.img
  # After confirming GLinkDxe/Np05jPmicGlinkDxe pass cleanly & Windows Desktop + NPU/UCSI/NV persist work:
  fastboot boot out/release/boot-np05j-s5-opt-v24.img
  ```

---

## Previous UEFI Image Release (`2026-12-14`, `opt-v23` + `v2612.14-r44` Driver Pack, `out/release/`)

- **Paired UEFI Boot Image (`opt-v23`, RELEASE — Wave 1 + Wave 2, Mode B `EL1+EL0 RW` Fix):** **`boot-np05j-s5-opt-v23.img`** (`1,794,048` bytes, MD5 `608eccbd0f11dbba0d33c35f95f5e5e6`, SHA-256 `bb54fe53a6d08d7a50daba4160ebf171b054265e2e015054b702eb1e116bb5f5`, Stage 5 `S0ix` `DSDT.aml = 18051 B`, `IORT.aml = 520 B`, `FVMAIN_COMPACT 40%` (`1263328 / 3145728` B), `FVMAIN 99%` (`6267264 / 6270976` B, `3712` B free))
- **Paired UEFI Boot Image (`opt-v23`, DEBUG — Serial/FB + SMMU CB/FSR Diagnostics):** **`boot-np05j-s5-opt-v23-debug.img`** (`1,921,024` bytes, MD5 `140c71e8df73e5dfd24c11b2c643739f`, SHA-256 `034ce8412b59eeb175e56e207f914cf4e85be5dee201e06d74190a11b5d06557`, `FVMAIN_COMPACT 44%` (`1399512 / 3145728` B), `FVMAIN 99%` (`7300992 / 7303168` B, `2176` B free))
- **Root Cause Fixed from `opt-v22` Hang at `Loading driver ... UFSDxe.efi` (`IMG_2509.jpeg`):**
  1. **`EnsureBypassIdentityTables()` Missing Unprivileged RW (`AP[2:1] = 0b00` + `SCTLR.CFCFG = 1`):**
     - UFS DMA masters present unprivileged transactions (`AxPROT[0] = 0`) and `S2CRn.PRIVCFG = 0b00` preserves incoming privilege, so clearing `AP[2:1] = 0b00` (`P_RW_U_NA`) caused UFS's first DMA to raise a Stage-1 Permission Fault, and `SCTLR.CFCFG = 1` (`0x0A8000E7`) stalled the AXI bus indefinitely inside `UFSDxe.efi`.
     - **Fix:** Added `(1ULL << 6)` (`AP[2:1] = 0b01`, `P_RW_U_RW` = EL1+EL0 RW) to all 64 1 GiB blocks in both CCA and Non-CCA Mode B tables, and changed `NP05J_IOMMU_S1_CCA_SCTLR` -> `0x0A800027U` and `NP05J_IOMMU_S1_NON_CCA_SCTLR` -> `0x00000027U` (`CFCFG = 0, CFIE = 0`).
  2. **Uncached Table Walk Match (`NP05J_IOMMU_S1_CCA_TCR = 0x00802010U`):** Aligned Mode B CCA TCR with Qualcomm `HALIOMMU.c` (`IRGN0=0, ORGN0=0, SH0=2` Outer Shareable) for `EFI_MEMORY_WC` page tables instead of WBWA walks (`0x00802510U`).
  3. **`GR1` `CBARn` RMW & Hardware Fidelity (`Np05jHalIommuCore.c`):**
     - `ProgramCb()` now masks `Cbar &= ~0x0003F0FFU` (preserving `[31:18]` and `[11:8]`, matching stock `HALIOMMUDxe.efi` `0x1a60..0x1a70`).
     - Added dynamic `Inst->gr1_off = Inst->cb_stride`, `IDR2.OAS` clamp on `TCR2.PASIZE`, and reserved the final SMR slot (`0 .. num_smrg - 2`, matching `HALIOMMU.c:85`).
  4. **Sub-4 GiB `TTBR0` Preference + DEBUG CB/FSR Telemetry (`Np05jHalIommuDxe.c`):**
     - `HalOpsAllocPage4K()` prefers sub-4 GiB physical RAM via `AllocateMaxAddress(0xFFFFFFFFULL)` before `AllocateAnyPages`.
     - `ProtoConfigBypassDomain` & `ProtoDomainAttachDevice` emit 1-line `DEBUG_WARN` summaries (`TTBR0`, `SCTLR`, `TCR`, `TCR2`, `CB`, `FSR`) in `-debug.img` (`Ready` banner updated to `S1-Identity-OuterShare-EL0RW`).
- **Verification Summary (`opt-v23`):**
  - Host Unit Tests (`test_opt_v22_cores.c`): `GCC -fsanitize=address,undefined` Mode B (`s1_ident=1`, verifying `AP[2:1]=0b01` on CCA+Non-CCA & `CBAR` RMW `0xAA25F100`), Mode A (`s1_ident=0`), and `Clang` Mode B — `ALL HOST UNIT TESTS PASSED`.
  - UEFI FV / `Guid.xref`: `0062 Images Verified` (RELEASE & DEBUG); `Np05jHalIommuDxe`, `Np05jNvPersistDxe`, `Np05jPmicGlinkDxe`, `Np05jAcpiPlatformDxe`, `GLinkDxe`, `Np05jFanInitDxe`, `Np05jFastbootDxe` verified; stock `HALIOMMUDxe` & binary `PmicGlinkDxe` absent; `ResetSystemRuntimeDxe.efi` has `0` `0xC4000012` literals; `sha256sum -c` `OK`.
  - QEMU ARM64 EL2/EL1 (`verify_v23_qemu.py` -> `emulate_bootshim_chain.py`): **`19/19` required scenarios PASSED** (`9a` advisory note, `9b` passed).
- **Recommended First Device Test (RAM-only before flashing `boot_a`):**
  ```bash
  fastboot boot out/release/boot-np05j-s5-opt-v23-debug.img
  # After confirming UFSDxe passes & Windows Desktop + NPU/UCSI/NV persist work:
  fastboot boot out/release/boot-np05j-s5-opt-v23.img
  ```

---

## Previous UEFI Image Release (`2026-12-14`, `opt-v22` + `v2612.14-r44` Driver Pack, `out/release/`)

- **Paired UEFI Boot Image (`opt-v22`, RELEASE — Wave 1 + Wave 2, Mode B S1-Identity):** **`boot-np05j-s5-opt-v22.img`** (`1,794,048` bytes, MD5 `f72e34356e5acfc3be1d3ac91b0179ef`, SHA-256 `6197389a8b12016d2ffa943c6238363068b42699e1edc4e4b6b3f82bc9cab851`, Stage 5 `S0ix` `DSDT.aml = 18051 B`, `IORT.aml = 520 B`, `FVMAIN_COMPACT 40%` (`1262896 / 3145728` B), `FVMAIN 99%` (`6266240 / 6266880` B))
- **Paired UEFI Boot Image (`opt-v22`, DEBUG — Serial/FB Diagnostics):** **`boot-np05j-s5-opt-v22-debug.img`** (`1,921,024` bytes, MD5 `6205a0147c422f8d22bf897baeb69ac5`, SHA-256 `7374192b4c7c1a7c8c7d40018324a16c89ecf9e6b00037efb382884341d98692`, `FVMAIN_COMPACT 44%` (`1399112 / 3145728` B), `FVMAIN 99%` (`7299968 / 7303168` B))
- **Key Features & Changes in `opt-v22` (Built on `opt-v20` + Wave 1 + Wave 2):**
  1. **Wave 1A — Open-Source `Np05jHalIommuDxe` v2 (`Mode B` Default, Replaces Binary `HALIOMMUDxe`):**
     - Installs full 15-method `EFI_HAL_IOMMU_PROTOCOL` (`Rev 0x10002`, `gEfiHalIommuProtocolGuid`).
     - Allocates uncached page tables via `AllocatePages(EfiReservedMemoryType, 1)` + `gDS->SetMemorySpaceAttributes(WC/UC|XP)` + `WriteBackInvalidateDataCacheRange` + `DSB SY`.
     - **Mode B (`NP05J_BYPASS_USE_S1_IDENTITY=1`, default):** 64 GiB 1 GiB-block Stage-1 Identity with Outer Shareable (`SH=2`), `SCTLR=0x0A8000E7` (`CCA`) / `0x000000E7` (`Non-CCA`), `TCR=0x00802510` / `0x00800010`, `TCR2=0x0003C072`, `MAIR0=0x44FF0400`, `TLBIALL` + `TLBSYNC` (`-DNP05J_BYPASS_USE_S1_IDENTITY=0` toggles Mode A hardware bypass `0x0A9F00E0`/`0x000000E0`).
     - SMR in-place/anti-multi-hit cleanup (`CBAR` -> `CBA2R` -> `SCTLR(M=0)` -> tables -> `FSR` clear -> `TLBIALL`/`TLBSYNC` -> `SCTLR`), per-stream refcounting (`StreamRefCount[]`), live `/soc/iort` parser across `DT BLOB` / `XBL DT` / `XBL_DT` regions (4-byte FDT scan matching `IortDtDxe`) + SM8750 fallback IORT table.
  2. **Wave 1B — `APRIORI.inc` Dispatch Ordering:** `ShmBridgeDxeLA.inf` and `ScmDxeCompat.inf` moved after `RpmhDxe.inf` and strictly before `MailboxDxe.inf`.
  3. **Wave 1C — `Np05jFanInitDxe` Reset Quiesce & EDL + `Np05jFastbootDxe` `reboot-edl`:** Registers ResetNotification to turn off fan rail `ldom7`, GPIO9, and LPG Ch3 on reset/shutdown, handles `L"EDL"` via feature-checked `PSCI_SYSTEM_RESET2`, and adds `reboot-edl` fastboot action (`ResetSystemRuntimeDxe` retains 0 `0xC4000012` literals).
  4. **Wave 2A — `Np05jNvPersistDxe` (Zero-Repartition A/B CRC32 NV Store on ESP) + BDS Restore:**
     - Stores allowlisted variables (`BootOrder`, `BootNext`, `Timeout`, `Boot0000..Boot00FF`, `Np05j*`) in `\EFI\NP05J\NvVarsA.bin` / `NvVarsB.bin` on internal UFS GPT ESP with CRC32 headers & atomic A/B slot rotation.
     - Restores in `DeviceBootManagerBdsEntry()` (`PlatformBootManager.c`), flushes only when dirty at `ReadyToBoot` and Boot-time `ResetNotify`, and enforces hard `mAtRuntime` zero-disk-I/O guard at/after `ExitBootServices`.
  5. **Wave 2B — `GLinkDxe` + Source-Built WP `Np05jPmicGlinkDxe` (`Rev 0x1000B`):**
     - Enables `Binaries/np05j/QcomPkg/Drivers/GLinkDxe/GLinkDxe.inf` alongside source-built 23-slot `EFI_PMIC_GLINK_PROTOCOL` (`Rev 0x1000B`) for UCSI/USBC/Battery/Charger/OEM/QCMB with 50 ms fast link-down timeout, bounded buffer copies, and `TPL_NOTIFY` `ExitBootServices` `GlinkClose` + `GlinkDeregisterLinkStateCB` strictly prior to `GLinkDxe` (`TPL_CALLBACK`) teardown.
  6. **Wave 2C — Source-Built `Np05jAcpiPlatformDxe` (`Rev 0x10004`) + `DSDT.asl` Globals (`PUS4`, `DDRC`, `DPBM`):**
     - Adds non-optimizable `PUS4` (`0x8000000000000000` QWord), `DDRC` (`0xFFFFFFFF` DWord), and `DPBM` (`0xFFFFFFFF` DWord) globals under `< 0x1000` in `DSDT.asl`.
     - Implements 7-method `EFI_QCOM_ACPIPLATFORM_PROTOCOL` (`Rev 4`) directly over `AcpiSdt` + `AcpiTable` with snapshotted handle iteration in `ApplyRegisteredTableCallbacks()`, 512-byte padded scratch buffer for `UFSDxe` `PUS4`, and EL1-safe globals (`SOID`, `SIDV`, `SVMJ`, `SVMI`, `SDFE`, `SIDM`, `SOSN`, `PLST`, `SOSI`, `DDRC`, `DPBM`, `PUS4`) without touching `SIDS` or TZ-restricted `QFPROM`/`TCSR` MMIO.
- **Verification Summary (`opt-v22` final tree):**
  - Host Unit Tests (`test_opt_v22_cores.c`): `GCC -fsanitize=address,undefined` Mode B (`s1_ident=1`), Mode A (`s1_ident=0`), and `Clang` Mode B — `ALL HOST UNIT TESTS PASSED`.
  - Static Checks: `build_acpi.py --verify-all` (Stages 1–6: `0 errors, 0 warnings`), `verify_memory_map.py` (76 descriptors, 47 no-map regions: `0 overlaps`), `patch_np05j_dxes.py --verify` (`15/15` PE-verified).
  - UEFI FV / `Guid.xref`: Both `RELEASE` and `DEBUG` (`0062 Images Verified`); `Np05jHalIommuDxe`, `Np05jNvPersistDxe`, `Np05jPmicGlinkDxe`, `Np05jAcpiPlatformDxe`, `GLinkDxe`, `Np05jFanInitDxe`, `Np05jFastbootDxe` confirmed; stock `HALIOMMUDxe` and binary `PmicGlinkDxe` absent; `ResetSystemRuntimeDxe.efi` has `0` `0xC4000012` literals.
  - QEMU ARM64 EL2/EL1 (`emulate_bootshim_chain.py` over `boot-np05j-s5-opt-v22*.img`): **`19/19` required scenarios PASSED** (`9a` advisory note, `9b` passed).
- **Recommended First Device Test (RAM-only before flashing `boot_a`):**
  ```bash
  fastboot boot out/release/boot-np05j-s5-opt-v22-debug.img
  # After confirming clean desktop/UCSI/UFS/NPU & warm reboot persistence:
  fastboot boot out/release/boot-np05j-s5-opt-v22.img
  ```

---

## Previous UEFI Image Release (`2026-12-14`, `opt-v20` + `v2612.14-r44` Driver Pack, `out/release/`)

- **Paired UEFI Boot Image (`opt-v20`):** **`boot-np05j-s5-opt-v20.img`** *(RELEASE, `1,773,568 B`, `FVMAIN` `3,008 B` free / `FVMAIN_COMPACT` `39%` full, SHA-256 `976f915da096dce3318452f5d81043bcc96b10f122fc4cabaa19bf4f69ae62a8`, MD5 `68335fde103119868eb645ab135b48e4`)* & **`boot-np05j-s5-opt-v20-debug.img`** *(DEBUG w/ FrameBuffer/UART logs, `1,896,448 B`, `FVMAIN` `2,496 B` free / `FVMAIN_COMPACT` `43%` full, SHA-256 `aec962f913f95216fa60fe7fcfed2a48058f4ba29a6817487a340e494c7ec8ac`, MD5 `fb6b99fd2e711513fb05a23778a7c2f6`; `58/58` PE verified, `19/19` BootShim EL2/EL1 QEMU scenarios + live `opt-v20` QEMU smoke checks PASS)*:
  - **Mu-Silicium EBS Variable Observer (`Mu-variable-observer.patch` port, `NP_V2_GUID = 994d44e7-062a-4e23-84d8-119ba89c6413`):**
    - Integrated `NpTransition.h` / `NpGate.h` / `NpBackend.c` cleanly into `Mu_Basecore/MdeModulePkg/Universal/Variable/RuntimeDxe/VariableDxe.c` and `NpClients.h` into `Silicon/Qualcomm/QcomPkg/Library/PlatformBootManagerLib/PlatformBootManager.c` (`NpResolve` at BDS entry, `NpCompleted(NP_SCM, Status)` around `ScmExitBootServicesHandler`), preserving Mu `VariableRuntimeDxe` as the sole `gRT` variable owner with zero store mutations.
    - **NP05J Hardware Gate (`SCM|VAR = 0x6`, `NP_REQUIRE_ENV=0` default):** Because stock `EnvDxeEnhanced.efi` (`5b76a265...`) does not signal `NP_ENV`, the default `SCM|VAR` mask triggers a single read-only `NpRefresh()` store-capacity verification (`VariableServiceQueryVariableInfo` for volatile & emulated NV stores) once both `PlatformBootManagerLib` (`NP_SCM`) and `VariableRuntimeDxe` (`AtRuntime() == TRUE` -> `NP_VAR`) succeed at `ExitBootServices()`, while preserving the full `NP_TRANSITION` v2 ABI (`+0x18 RequestReinit`, `+0x20 NotifyScm`, `Abort`, and optional `-DNP_REQUIRE_ENV=1` strict 3-bit mode).
    - **DEBUG-only Telemetry & Dual-Mode Host Tests:** `[NpVarObs]` serial/framebuffer diagnostics are compiled into `boot-np05j-s5-opt-v20-debug.img` and compiled cleanly out (`0` bytes) in `RELEASE` `boot-np05j-s5-opt-v20.img` (zero `NPMU ` test fixtures, zero private `8d3c2a9f-...` GUID). Verified with GCC 13 ASan/UBSan + Clang 18 (`tools/test_np_variable_observer.c`) across both `SCM|VAR` and `ENV|SCM|VAR` modes.
  - Preserves **ALL** `opt-v19`/`opt-v18`/`opt-v17`/`opt-v16` upgrades (`GunyahRmDxe` deferred EBS HYPM scrub + RX MsgQ drain + `0x42000609` fallback, `DSDT Stage 5` `--s0ix` + `_CCA` silicon parity, `IORT` `NSgCfgIrpt=706`, `Np05jCpuPerfDxe` zero-EL2-trap AMU skip, `Np05jFanInitDxe v2.1`, `ArmPsciResetSystemLib` clean `0x84000009` reset, `BootShim_NP05J_v11`, `MADT` GIC MSI Frame `0x16010000`). Always test RAM-only first via `fastboot boot out/release/boot-np05j-s5-opt-v20-debug.img` or `boot-np05j-s5-opt-v20.img` before flashing `boot_a`.

## Latest Production Driver Release (`2026-12-14`, Paired w/ `opt-v19` / `opt-v20` + `v2612.14-r44`, `out/release/`)

- **Paired UEFI Boot Image**: **`boot-np05j-s5-opt-v19.img`** *(RELEASE, `1,773,568 B`, SHA-256 `b405025084f2dee8f8145b3eb3ff45682b805184b72e9c18c1bd468fa5a9964b`)* & **`boot-np05j-s5-opt-v19-debug.img`** *(DEBUG, `1,896,448 B`, SHA-256 `64e3b07c10b15589b765fa5b1d2c05e68f6bae2d0fc3d7257ffdf51981137db4`)*.
- **Desktop Audio Drop + Built-In Dual-Mic Fix (`v2612.14-r44`)**:
  - **`qcadcm8480.sys` `v5133.748.0.14`** (`813,608 B`, SHA-256 `095e80443e3e1fb9fd4c5ccece7be201c1fec43fc1714035977ea7e36daa1be4`): Cave 5 splits Core/Mic vs `PRI_MI2S_IBIT` PRM state (keeps 6 LPASS/DCODEC/VA/TX/SWR2 core PRMs ON across `1->0`, releases/rolls back only `PRI_MI2S_IBIT`, wakes Dual TFA9874 `'1'` strictly AFTER `GSL_OPEN`), plus WDF `IdleInWorkingState=0`.
  - **`Np05jAudioAmp.sys` `v2.4.0.0`** (`ACPI\NXP9874`, `40,944 B`, SHA-256 `9ba222d6819944efcea4c95b9ec6b708b0483fc3329387388f5d008e60d38bed`): Embeds all 51 ZTE `tfa98xx.cnt` TDM bitfields for Right `@0x35` & Left `@0x34`, raises SPB timeout (`50 ms -> 250 ms`) with cold-boot SPB re-probe, replaces blocking synchronous `GSL_OPEN` wait with non-blocking `150 ms` `FastRearmPending` timer kick, removes active-stream watchdog cutoff, adds automatic WCD9395/SWR2/TX_MACRO dual-mic bringup (`MicCheckLiveLinkLocked`, 5 retries, `D0Exit` mic reset), and enforces WDF `IdleInWorkingState=0`.
  - **Audio / Subsys / I2C3 WDF Power Policy**: Updated `qcasd8480` (`v5118.125.0.7`), `qcaucd8480` (`v685.13804.10.6`), `qcascd8480` (`v5145.1342.0.3`, `QCASCD8480.cat` casing fixed), and `qcsubsys8480` (`v685.13804.70.13`, `1,337,360 B`, SHA-256 `76f2ac9600733d3bf27656d57e957274574ff833abaa58c98388563b487cbb21`) with WDF `IdleInWorkingState=0` and CTL-sorted Catalog v2 signatures, plus `qci2c_8480` / `Audio` `IdleInWorkingState=0` sweeps across `ACPI/ADSS/ADSP/ADCM/AUCD` and stale `np05j_mic_disable.flag` cleanup across all installers.
  - **ControlCenter & AudioBringup Tools**: **`np05jctl.exe` `v2.14`** (`53,736 B`, SHA-256 `888b1691c4b0405c5975fb84048b7c9eb688659a3d86527dcb12e0f4bccf74e7`, adding `audio [status|diag|rearm|reinit|speaker|voice|game|standby]` and `mic [diag|init]`) + **`NP05J_Audio_Bringup_v1.31.zip`** (`30,167,197 B`, `188` members, SHA-256 `01eb29838b41f062b16a9750ab755bebd17c099147aba417411152e1105e6ea1`) targeting `\\.\Np05jAudioAmp` with `16/16` synced drivers.
- **Release Archives (`v2612.14-r44`, E2E `5/5` Passed, `152/152` on-disk `SHA256SUMS.txt` OK)**:
  - **`NP05J_Audio_Mic_DesktopFix_v2.4.zip`** (`1,407,723 B`, `27` members, SHA-256 `8660b13dd23b9f949b6910ff58bae72fb13a70cf3275039a84b5ff18b5f8b3aa`): Standalone 1-click Live (`INSTALL_LIVE.cmd`), Pure-CMD Offline (`INSTALL_OFFLINE.cmd`), and `CHECK_AUDIO_AND_MIC.cmd` hotfix (`Np05jAudioAmp`, `qcadcm8480`, `qcasd8480`, `qcaucd8480`, `qcascd8480`, `qcsubsys8480`, `np05jctl.exe`, `Check_Audio_After_Reboot`).
  - **`NP05J_AllFix_Code43_PerfOpt_v3.0.zip`** (`330,267,500 B`, `561` members, SHA-256 `9cd1a7409d09669900cb9adf0e57ebf5025a6b9eb2a89af946a83ebddb4f3b0c`): 48 upgraded packages incl. `Audio/Mic v2.4` + expanded 5-root `IdleInWorkingState=0` sweep.
  - **`NP05J-Drivers-All-Desktop.7z`** (`344,268,697 B`, `192 folders, 994 files`, SHA-256 `e25dba9900311b56e2ac7f20a1f3eb2003a7b3558609d3bb7a392401709a657d`): Full Desktop pack (`101` Stages 1–5 + `+14` Stage 6 = `115` INF packages + `17` WinPE packages); `sim_e2e_np05j_pack.py` `5/5` passed (`147` PEs, `131/131` CTL-sorted Catalog v2 [`96` NP05J PKI + `35` MS WHQL], `14/14` WDF `Idle=0`, `16/16` AudioBringup SHA-256 parity, `22` `.cmd` linted clean).

## Previous Release (`2026-12-14`, `opt-v19` + `v2612.14-r43`, `out/release/`)

- **Paired UEFI Boot Image**: **`boot-np05j-s5-opt-v19.img`** *(RELEASE, `1,773,568 B`, SHA-256 `b405025084f2dee8f8145b3eb3ff45682b805184b72e9c18c1bd468fa5a9964b`)* & **`boot-np05j-s5-opt-v19-debug.img`** *(DEBUG, `1,896,448 B`, SHA-256 `64e3b07c10b15589b765fa5b1d2c05e68f6bae2d0fc3d7257ffdf51981137db4`)*.
- **Native SM8750 PEP / Thermal / ChargeBypass Cutover (`v2612.14-r43`)**:
  - **`qcpep8750.sys` `v6.0.0.0`** (`ACPI\QCOM0F17`, `236,016 B`): Native 12-core C11 PEP replacing `Np05jStubPep v5.2.0.0` (WDF/QI/SMEM/SCMI/GPU0/UAR1/Standby/S5 harness, single gated `smc #0`, IOCTL `0x873`, default `RailArbiterDryRun=1` for safe progressive rollout via `np05jctl phase7`).
  - **`Np05jUnifiedThermalGov.sys` `v6.0.0.0`** (`ACPI\NUBI0501`, `51,712 B`): Replaces `Np05jThermalPerf v5.3.0.0` (TSENS/VADC Hub + PID Fan + Thermal-PEP Arbiter + ZTE `soc_fan.ko` SPMI/TSENS/EPSS/S5 fan-kill + IOCTL `0x807` + dual `\DosDevices\Np05jThermalPerf` / `Np05jUnifiedThermalGov` symlinks, zero `ZwDeviceIoControlFile` import).
  - **`Np05jChargeBypass.sys` `v3.0.0.0`** (`ACPI\NUBI0507`, `22,520 B`): SmartChargeBypass `<1000 uW` jitter filter + SOC/SkinTemp hysteresis.
  - **ControlCenter Tools**: **`np05jctl.exe`** (`48,616 B`, `v2.13`) & **`Np05jHwDaemon.exe`** (`45,552 B`, `v2.12`).
- **Release Archives (`v2612.14-r43`, E2E 5/5 Passed)**:
  - **`NP05J_NativePep_QcPep8750_Cutover_v6.0.zip`** (`209,731 B`, `27` members, SHA-256 `711ed0c0e6137f40e925978cbc7133f46e79e64139a2cab2816afa619a29c53f`): Live (`INSTALL_LIVE.cmd`) + Pure-CMD Offline (`INSTALL_OFFLINE.cmd`) + `ROLLBACK_TO_STUBPEP.cmd` (signed `Np05jStubPep` + `Np05jThermalPerf` v5 backup) + `ControlCenter`.
  - **`NP05J_AllFix_Code43_PerfOpt_v3.0.zip`** (`329,940,745 B`, `555` members, SHA-256 `32173f8ebda05de19e50668e24a7115095ee4de1c8e6ee1600c2782bab2c98c2`): Updated all-in-one hotfix aligned to native cutover + registry defaults (`RailArbiterDryRun=1`).
  - **`NP05J-Drivers-All-Desktop.7z`** (`344,259,123 B`, `191 folders, 991 files`, SHA-256 `d1f17c7adaf476c6081e092131b00e6e66f19671b357e8f9c42f927169844640`): Full Desktop pack (`101` Stages 1–5 + `+14` Stage 6 = `115` INF packages + `17` WinPE packages); `sim_e2e_np05j_pack.py` 5/5 passed (`147` PEs, `130/130` CTL-sorted Catalog v2, `15/15` AudioBringup SHA-256 parity).

## Previous Release (`2026-12-14`, `opt-v19` + `v2612.14-r42l`, `out/release/`)

- **`boot-np05j-s5-opt-v19.img`** *(RELEASE, `1,773,568 B`, SHA-256 `b405025084f2dee8f8145b3eb3ff45682b805184b72e9c18c1bd468fa5a9964b`)* & **`boot-np05j-s5-opt-v19-debug.img`** *(DEBUG, `1,896,448 B`, SHA-256 `64e3b07c10b15589b765fa5b1d2c05e68f6bae2d0fc3d7257ffdf51981137db4`)*:
  - **Audited Round-2 UEFI fixes (`GunyahRmDxe`):** Deferred `ExitBootServices()` `HYPM` mailbox scrub + `EBS` RX MsgQ drain for BDS BootShell compatibility while preserving `SMC64 0x42000609` fallback plus `opt-v18` DSDT/IORT/AMU/I2C8/PSCI/BootShim v11 (`NP05J_ACPI_S0IX=1` `FACP`). Keeps `PPTT.aslc` & `ArmPsciResetSystemLib.c` free of Round-2 regressions.
- **`NP05J_PowerButton_Sleep_SlideShutdown_Fix_v20261214.zip`** *(Targeted hotfix, `54,680 B`, `10` members, SHA-256 `d181fc580ff4a7e7df335b51473cb369873d389d3b90b605a434d3950b9bec3c`)*:
  - **S0ix Sleep fix:** Stops overriding `CsEnabled=0` / `PlatformAoAcOverride=0` and `PBUTTONACTION`/`SBUTTONACTION`/`LIDACTION=4`; deletes blocking keys and sets Sleep action (`=1`) on AC/DC so short Power press enters Modern Standby (`S0ix`).
  - **`Np05jButtonsHall.sys v2.11.0.0`** (`39,928 B`, `Np05jButtonsHall.cat` `3,537 B`, `osslsigncode -catalog` `Jan  1 00:00:00 2024 GMT`): Fixes Dimmed (`disp == 2`) vs Off (`disp == 0`) classification (`disp == 0L`), arms release/hold timer at `1500 ms` hold deadline even under 4x `GpioInt` IRQ mode (`>= 1.5 s` boundary check, chord clear), and latches `POWER_LONG` for `1000 ms` with immediate `IOCTL_NP05J_BTN_WAIT_EVENT` delivery (`7/7` host unit tests pass).
  - **`Np05jHwDaemon.exe v2.11`** (`44,016 B`, pure `kernel32.dll` + `advapi32.dll` imports): Removes `3 s` IDD startup delay from `ButtonEventThread`, switches service to immediate `auto` (`DelayedAutostart=0`), hardens `LaunchSlideToShutDown()` (`userenv.dll` `CreateEnvironmentBlock`, `LocalSystem` `TokenSessionId` Lock Screen fallback on `winsta0\default` + `winsta0\Winlogon`), and enforces `INTSTEERLOAD=100` + S0ix button actions.
- **`NP05J_BootShell_IntSteer_Guard_v20261214.zip`** *(Standalone BootShell + IntSteer guard, `19,245 B`, `10` members, SHA-256 `4841603b72f7ac1dd90918d37fb8674661a22a2368deb1cf820ceb84d4376324`)*:
  - Signed `Np05jIntSteerBoot.exe` (`10,232 B`, `osslsigncode -st 1704067200` `Jan  1 00:00:00 2024 GMT`), fixed `Np05jBootShell.efi` (SM8750 `0x00110000` GCC base), `BootShell_NP05J_IntSteering.ps1`, `INTSTEERLOAD=100` `.reg`, and `regf` hive tool.
- **`NP05J_AllFix_Code43_PerfOpt_v3.0.zip`** *(Live + Pure-CMD Offline AllFix Upgrade `v2612.14-r42l`, `329,921,746 B` / `314.64 MiB`, `555` members, SHA-256 `171f40735bc51830eb179f792a7312ed084782376a0c5f66c97e8379db1da90a`)*:
  - Bundles `r42l` (`Np05jButtonsHall v2.11.0.0`, `Np05jHwDaemon v2.11`, S0ix Sleep + Hold `SlideToShutDown`, `Np05jIntSteerBoot.exe`, `Np05jBootShell.efi`, `INTSTEERLOAD=100`, all `r42k` / Code 43 / PerfOpt / Sensor / Audio / WiFi / Thermal fixes).
- **`NP05J-Drivers-All-Desktop.7z`** *(Full Desktop Driver Pack `v2612.14-r42l`, `344,269,998 B` / `328.32 MiB`, `991` files, `101` Stages 1-5 / `115` total INFs + `9` AppX + `17` WinPE, SHA-256 `8dd00d59b1c02c257e7f72aa167b002b9c75faf0e7ed0b5b9bc1283d2e82a6b8`, `5/5` E2E verified)*.

## Previous Release (`2026-12-14`, `opt-v18` + `v2612.14-r42k`, `out/release/`)

- **`boot-np05j-s5-opt-v18.img`** *(RELEASE, `1,773,568 B`, `FVMAIN` `448 B` free, SHA-256 `89aa3735d0e96583a588079fdc39a09fe5bc7ac34a86449b2348c1e2ab2f1d71`)* & **`boot-np05j-s5-opt-v18-debug.img`** *(DEBUG w/ FrameBuffer/UART/Fastboot logs, `1,896,448 B`, `FVMAIN` `4,032 B` free, SHA-256 `34d003b975756c95571a4661c10254274380e747ffb8893d145d37acbb62afbc`, `58/58` PE verified, `19/19` BootShim EL2/EL1 QEMU scenarios passed)*:
  - **ACPI `_CCA` Silicon Parity (`DSDT.asl`)**: Fixed all 4 DMA coherency attributes against live SM8750 DTB (`NFDT_LIVE`): `UFS0._CCA` `0 -> 1` (`ufs@1d84000` `dma-coherent`), `URS0._CCA` `0 -> 1` (`ssusb@a600000` `dma-coherent`), `I2C4._CCA` `1 -> 0` (non-coherent), and `I2C8._CCA` `1 -> 0` (non-coherent).
  - **Stage 1–5 Clean `PMGL` (`DSDT.asl`)**: Gated `Field (\_SB.I2C5.ROP0, ...)` `NB7G` and `UPAN` `NB7G` writes under `#if NP05J_ACPI_STAGE >= 6` so Stage 5 `PMGL` carries zero dangling references to disabled `I2C5`.
  - **`IORT.aslc` `kgsl_smmu` Combined Global Interrupt Fix**: Updated `SMMU_NSgCfgIrpt` from `0` (`SGI 0`) to `0x000002C2` (`GSIV 706`, matching `SMMU_NSgIrpt` and `#global-interrupts = 1`).
  - **`GunyahRmDxe.c` RX MsgQ Drain**: Added bounded `GunyahRmDrainRxQueue()` (`32×` `HVC #0x601c` `GunyahHcallMsgqRecv` drain loop until `GUNYAH_ERR_MSGQUEUE_EMPTY`) immediately after boot smoke RPCs so virtual SPI `961` (`INTID 993`) clears cleanly before OS handoff.
  - **`Np05jCpuPerfDxe.c` Zero-EL2-Trap AMU Skip**: Added `AmuReadCurrentElAsm()` (`AmuProbeAsm.S`) and skipped AMU sysreg probes when executing at `CurrentEL == 1` under Gunyah, eliminating `Unhandled trap from VM 3, ESR_EL2 = 0x623af405` (`mrs x0, AMCNTENSET0_EL0`) at every boot.
  - Preserves ALL `opt-v17`/`opt-v16` fixes (`Np05jFanInitDxe v2.1` I2C8 `s8_clk`/`ldom3`/`GPIO 206..207` + EBS vote latch, `ArmPsciResetSystemLib` `EfiResetWarm -> 0x84000009` with ZERO `0xC4000012`, `BootShim_NP05J_v11`, `SunP v2 #05`, MADT MSI Frame `0x16010000`, `Np05jGpuPrepDxe` EBS SPI quiesce). Always test RAM-only first (`fastboot boot boot-np05j-s5-opt-v18.img`) before flashing `boot_a`.
- **`NP05J_AllFix_Code43_PerfOpt_v3.0.zip`** *(`r42k`, `329,900,002 B` / `314.62 MiB`, `547` members, SHA-256 `accc0e95a8c13259a3dc4f27fae71017d43038c4155af3ee4af1301de0726714`)* & **`NP05J-Drivers-All-Desktop.7z`** *(`r42k`, `344,253,281 B` / `328.31 MiB`, `983` files, `101`/`115`/`17` XMLs + `9` AppX Frameworks, `5/5` E2E verified, SHA-256 `b4a373b6e15df439d5ec86355c64b92cd0d09752bfe11b14c23c4e0510a57a05`)*:
  - Adds existence-checked `Start=4` disables across live & offline installers for unused EL2/Hyper-V/Pluton/TrEE services (`vmbus`, `vpci`, `hvsocket`, `hvservice`, `hvcrash`, `PlutonQc`, `QcTrEE`, `QcTrEE_i`) while keeping `qcgpio_8480` intact and updating paired boot guidance to `boot-np05j-s5-opt-v18.img`.

## Previous Release (`2026-12-14`, `opt-v17` + `v2612.14-r42j`, `out/release/`)

- **`boot-np05j-s5-opt-v17.img`** *(RELEASE, `1,773,568 B`, `FVMAIN` `288 B` free, SHA-256 `5233fb85f9ea5c8ff5e02d3707778f7af3a34073e7711de33632ddeb36e9cc74`)* & **`boot-np05j-s5-opt-v17-debug.img`** *(DEBUG w/ FrameBuffer/UART/Fastboot logs, `1,896,448 B`, `FVMAIN` `3,872 B` free, SHA-256 `e8f29bf600779ca2950da5bb970b3931c9fea06bc6babfc6d0474b43827ec216`, `58/58` PE verified)*:
  - **Fixes Live `0x009A0048` (`GEM_NOC 700391`) Unclocked QUPv3 I2C8 Bus Fault in `Np05jFanInitDxe.c` (`v2.1`)**: Enables **`gcc_qupv3_i2c_s8_clk`** (`19.2 MHz`, **verified SM8750 `GCC_CLK_CTL_REG = 0x00110000` base**: `s_ahb` CBCR `0x00123000`, `core` CBCR `0x00123004`, `s8` CBCR `0x001170E4` / `CMD_RCGR` `0x001170E8` / `CFG_RCGR` `0x001170EC`, APCS votes `0x00152008` `BIT7|8` + `0x00152010` `BIT14`), votes **`ldom3`** (`pm8010m_l3` = `3300 mV` for `BOS0`/`TAG0`, using verified `VRM_REG_VOLTAGE=+0x00` / `VRM_REG_ENABLE=+0x04`), configures TLMM **`GPIO 206/207`** (`0x07`), probes `0x009A0068` (`GENI_FW_REVISION_RO`) strictly only after all 3 CBCRs verify ON (`fsm == 0 || fsm == 2`), and registers `OnI2c8ExitBootServices` (`gEfiEventExitBootServicesGuid`) to re-assert branch votes before OS handoff.
  - Preserves ALL `opt-v16`/`opt-v15` upgrades: `ArmPsciResetSystemLib` `EfiResetWarm -> PSCI_SYSTEM_RESET (0x84000009)` (ZERO `0xC4000012`), `BootShim_NP05J_v11` (`1,024 B`, SHA-256 `0504b072...`), `SunP v2 #05` DTB (`550,043 B`), EL1-safe MADT GIC MSI Frame (`0x16010000`), `GunyahRmDxe` + `Np05jUsbCTypeCDxe` HYPM gate, and `AUDP`/`BOS0`/`TAG0`.
  - Always test RAM-only first (`fastboot boot boot-np05j-s5-opt-v17.img`) before flashing `boot_a`.
- **`NP05J_I2C8_ClockGuard_v20261214.zip`** *(`r42j`, `32,572 B`, `10` members, SHA-256 `255e495d7e517dfbf5ab51f364769c4002eab5b5d40c7bbebcfebc3cb07ab7b3`)* — Standalone QUPv3 I2C8 Clock Guard hotfix (`Install_I2C8_ClockGuard.cmd`, signed v2 catalogs verified):
  - **`Np05jHwBus.h`**: Adds `Np05jCheckQupI2cHubClockReady()` checking `0x00123000` (`s_ahb`), `0x00123004` (`core`), and `0x001170E4` (`s8`) via `HAL_clk_IsClockOn()` (`fsm == 0 || 2`) before any direct `0x009A0000` GENI MMIO map/I/O, while preserving Sections 2 (SPMI v7) & 3 (PMIC Keys callback).
  - **`Np05jMicroPump v1.1.0.0`** (`21,496 B`, `NP05J_PUMP_FLAG_CLK_READY`) & **`Np05jFmTag v1.1.0.0`** (`25,584 B`, `DirectClockReady`): Guards direct GENI I2C8 paths (Init, Read, Write, `D0Entry`) while preserving Windows ResourceHub `!I2cFound`/`!GpioFound` SPB ownership guards.
- **`NP05J_AllFix_Code43_PerfOpt_v3.0.zip`** *(`r42j`, `329,899,865 B` / `314.62 MiB`, `547` members, SHA-256 `91815d79c1745f847d2b7ecedddd854743ef02de630e3676f3555f6728b3eb51`)* — 46 upgraded packages (incl. `r42j` I2C8 ClockGuard + all `r42i`–`r42g` updates) + Live & Pure-CMD Offline Mass Storage updaters.
- **`NP05J-Drivers-All-Desktop.7z`** *(`r42j`, `344,253,494 B` / `328.31 MiB`, `983` files, `101` Stages 1–5 / `115` total INF packages + `9` AppX Frameworks, `17` WinPE packages, SHA-256 `c1aa0410acf5fefe48099f87adc7a9375b77648623a533f3c9ce01d16f101a54`)* — Full Desktop Driver Pack (5/5 E2E verified).

## Previous Release (`2026-12-14`, `opt-v16` + `v2612.14-r42i`, `out/release/`)

- **`boot-np05j-s5-opt-v16.img`** *(RELEASE, `1,773,568 B`, SHA-256 `5b13d591117886bea7110e0db91c862bec73b54f5c71718dbaa3d3da03463fa6`)* & **`boot-np05j-s5-opt-v16-debug.img`** *(DEBUG w/ FrameBuffer/UART/Fastboot logs, `1,896,448 B`, SHA-256 `535b93ecf18f41b38b088be2f148d1c794ceda5a325856c15768172a111c2cb1`, `58/58` PE verified, `FVMAIN` `1,312 B` free)*:
  - **Fixes SM8750 / Gunyah Windows Restart Hang ("Screen Off + Fan Keeps Spinning") at Source (`ArmPsciResetSystemLib.c`)**: Routes `ResetWarm()` directly to `ResetCold()` (`SMC PSCI_SYSTEM_RESET 0x84000009`) with clean zeroed `Arg1..Arg3` and removes the broken `PSCI_SYSTEM_RESET2 (0xC4000012)` path (where Gunyah reported `PSCI_FEATURES=0` supported yet EL3 TZ returned without resetting the SoC). Verified **ZERO `0xC4000012`** in both RELEASE and DEBUG `ResetSystemRuntimeDxe.efi`, zero unmapped physical MMIO writes at OS Runtime.
  - Preserves ALL `opt-v15` upgrades: `BootShim_NP05J_v11` (`1,024 B`), `SunP v2 #05` DTB (`550,043 B`), EL1-safe MADT Type `0x0D` GIC MSI Frame (`0x16010000`, `APIC.aml 748 B`, zero Gunyah vITS), `Device (FGBC)` `Method (BCLQ)`, and re-enabled `AUDP`/`BOS0`/`TAG0` (`DSDT Stage 5`: `18,179 B`).
  - Always test RAM-only first (`fastboot boot boot-np05j-s5-opt-v16.img`) before flashing `boot_a`.
- **`NP05J_Restart_Hang_Fan_Fix_v20261214.zip`** *(`r42i`, `80,813 B`, SHA-256 `3a6f36f12a141cea488ca13e910955e2d5506724c4c58b3ffb768ec1932a0f38`)* — Compact Restart-Hang + Race-Free S5 Fan Stop hotfix (`Install_Restart_Hang_Fan_Fix.cmd`, 3 leaf-signed drivers + verified dual-hash v2 catalogs + `Apply_NP05J_Restart_Fix.ps1` + `Diagnose_NP05J_Restart_Hang.ps1`; `5/5` host unit tests PASS):
  - **`Np05jStubPep v5.2.0.0`**: Implements `PEP_NOTIFY_PPM_ENTER_SYSTEM_STATE(>=PowerSystemShutdown)`, `Np05jPepEvtD0Entry`/`Np05jPepEvtD0Exit`, and `IRP_MJ_SHUTDOWN` (`IoRegisterShutdownNotification`) to force pure `WFI` and quiesce DDR RPMh DPC/work items during S5 while preserving all 6 `v5.0.7.0` EL1-safe SleepGPIOs (`51,108,171,177,178,182`, TZ GPIO `43` excluded) and `v5.1.0.0` S0ix/C4 auto-fallback features.
  - **`Np05jThermalPerf v5.3.0.0`**: Fixes `ThermalEvtD0Exit` fan-stop race (`ThermalStopFanImmediately`: latch `PowerDown=1` → `WdfTimerStop(TRUE)` → 7-register LPG zero `LSB=0/MSB=0/SYNC=1/ENABLE=0` + GPIO9 off), adds Phase-1 `IRP_MJ_SHUTDOWN` immediate fan kill, `PowerDown` re-check inside `ThermalPollTimerFunc`, `500 ms` battery IOCTL timeout, and bounded `300 ms` `KeWaitForSingleObject` on `BattWorkIdleEvent`/`GpuClampIdleEvent` in `D3Final` while preserving `EF00`, `ldom7`, `GpioInt 183` pull-up restore, and `v5.2.0.0` coalesced DisplayOff timer + tightened Balanced curves.
  - **`Np05jChargeBypass v2.2.0.0`**: Adds Phase-1 `IRP_MJ_SHUTDOWN` charge bypass release (while `QCOMBATTMGR` is still in D0) and bounded `300 ms` `PolicyWorkIdleEvent` wait in `D3Final`, keeping `PoUnregisterPowerSettingCallback` cleanly in `ChargeEvtDeviceCleanup`.
- **`NP05J_Thermal_Battery_SleepWake_v20261214.zip`** *(`r42h`, `136,568 B`, SHA-256 `a15ffa21d27ef236d9afe4d58763ceac25295910997d3909eba76fb8f011aad8`)* — Compact Thermal / Battery / Sleep-Wake hotfix (includes `Np05jButtonsHall v2.10.0.0` 2-stage resilient Standby wake, `SynapticsTcmSpi v3.7.0.0` pure zero-wake sleep wait, and `Apply_NP05J_Power_Thermal_SleepWake.ps1` / `Diagnose_NP05J_Power_Thermal_Sleep.ps1`).
- **`NP05J_ZteKo_Missing3_WiFi5GHz_v20261214.zip`** *(`r42g`, `10,374,062 B` / `9.89 MiB`, `115` members, SHA-256 `9c766648a43e7bb5e322c34c0217b2e91bf2c5af38c539319681eecb315d56ba`)* — Compact live hotfix for 7 ZTE `.ko`-tuned drivers + 3 Missing-Device drivers (`Np05jMicroPump`, `Np05jFmTag`, `Np05jQcom1044Base`) + WCN7861 5 GHz Stability Fix (`qcwlancol8480 v40.18`).
- **`NP05J_AllFix_Code43_PerfOpt_v3.0.zip`** *(`r42i`, `329,899,328 B` / `314.62 MiB`, `547` members, SHA-256 `3e12d8bfbb07efb2452306781606d3f39412b0c5b37a02c9237bc5580fe51442`)* — 46 upgraded packages (incl. ALL `r42i` Restart/Fan + `r42h` Thermal/Battery/SleepWake + `r42g` ZTE.ko/Missing3/WiFi5GHz updates) + Live & Pure-CMD Offline Mass Storage updaters.
- **`NP05J-Drivers-All-Desktop.7z`** *(`r42i`, `344,244,939 B` / `328.30 MiB`, `983` files, `101` Stages 1–5 / `115` total INF packages + `9` AppX Frameworks, `17` WinPE packages, SHA-256 `53d3eb9a5951ccbd5c7e5c08ded5e05733fe0a79929b808ab9b84b41465ce143`)* — Full Desktop Driver Pack (5/5 E2E verified).

## Latest Gunyah-Native UEFI Release (`2026-12-13`, `opt-v9`, `out/release/`)

- **`boot-np05j-s5-opt-v9.img`** *(RELEASE, `1,777,664 B`, SHA-256 `b522c8e8b55c7121256f2599e505ebb35216250b55498913c995cc5a48dc7ef5`, MD5 `909607c026cea15bdaf8c66f156cb10a`, `FVMAIN` `3,224 B` free)* & **`boot-np05j-s5-opt-v9-debug.img`** *(DEBUG w/ FrameBuffer/UART logs, `1,900,544 B`, SHA-256 `cfbeecb91aea74e7a62161cee5ca9a11024e395ce1cb9383d0fb282473205fea`, MD5 `5fa3a040fad35222ef1bc3b0dea37e5c`, `FVMAIN` `2,200 B` free)*:
  - **6-Layer Gunyah-Native Integration (`0058` verified PEs; `19/19` 1:1 QEMU ARM64 EL2/EL1 required scenarios passed)**:
    - **Layer 1 (`BootShim.S`)**: Added XOR32 `HYPM` telemetry checksum (`0x819F5F80+0x24`) across words `[0..8]` within exact `0x400`-byte `BootShim` (`0` ELF relocations).
    - **Layer 2 (`DSDT.asl` + `MemoryMapLib.c`)**: Guarded Stage-6 `GPI0`/`GPI1` `_CRS` MMIO around Gunyah VMID `0x2d` exclusive GPII regions (`0x00824000+0x4000`, `0x00A24000+0x4000`) and excluded VMID `0x2d` SPI `279` (GSIV `311`); `verify_memory_map.py` (`67` descriptors, `47` no-map checks) passed.
    - **Layer 4 (`Np05jUsbCTypeCDxe.c`)**: Added `SetWatchdogTimer(0)` disarm guards at DXE entry, `ReadyToBoot`, and `ExitBootServices` so EFI Watchdog is always cleared even on direct Windows boot.
    - **Layer 5 (`APRIORI.inc` / `DXE.inc` / `Np05jUsbCTypeCDxe.c`)**: Disabled `SPSSDxe.inf` (eliminating TZ `PAS 0xE` error `0x30001f` caused by test-signed `spss1p.mdt`) while keeping `FeatureEnablerDxe.patched.efi`, and enforced `HYPM` XOR32 CRC validation + warm-reboot physical wipe (`0x819F5F80`) before CDSP bringup.
    - **Layer 6 (`GunyahRmDxe` + `Np05jGunyahRm.h`)**: Added `GunyahRmDxe.inf` (`gEfiVariableWriteArchProtocolGuid` depex, dispatched before `Np05jUsbCTypeCDxe.inf`), `CLANGPDB`-clean `GunyahHcall.S` (`x18`-preserving `HVC #0x6000/#0x601b/#0x601c/#0x6012`), live `NFDT` `/hypervisor/qcom,resource-manager-rpc` TX/RX CapID parser, read-only `VM_GET_ID(0xFFFF)` smoke test, `Np05jHypTelemetry` UEFI runtime variable, and `gNp05jGunyahRmProtocolGuid` coordination so `Np05jUsbCTypeCDxe` retrieves cached `HYPM` telemetry (`src=GunyahRmDxe`) after physical wipe without triggering duplicate `HYP_ASSIGN`.
  - Test RAM-only first via `fastboot boot out/release/boot-np05j-s5-opt-v9.img` before flashing `boot_a`.

## Latest Production Releases (`2026-12-13`, `v2612.13-r40`, `out/release/`)

- **`boot-np05j-s5-opt-v7.img`** *(RELEASE, `1,777,664 B`, SHA-256 `3282f58ef4e1be70226a65540ef504e805bff9d6873eafa325045989a07b7c17`, MD5 `09ecd18d2529c53a4e2055550944ec69`)* & **`boot-np05j-s5-opt-v7-debug.img`** *(DEBUG w/ FrameBuffer/UART logs, `1,900,544 B`, SHA-256 `2dae0327777eb79fc7a4cf6658be7a75b1b9f5a72fcc26d4175b7915364c0971`, MD5 `4b92c208203cd030a0b20d92bec429aa`)*:
  - **UEFI / ACPI `opt-v7` LiveFix4 Fixes** *(retains all `opt-v6` upgrades)*:
    - **`PILProxyDxe.patched.efi`** (`0x0154C` `bl #0x252c -> mov w0, wzr` `0x2A1F03E0`): Disabled the blind 3,000 ms `PILProxyUnvoteCb` watchdog timer so UEFI never tears down ADSP/LPASS proxy power rails (`vdd_lpi_mx`, `vdd_lpi_cx`, `LPASS_PROC -> EBI1`), fixing `QCOMBATTMGR` timeout and QMI Sensors 0 RX stall after boot.
    - **`DSDT.asl` (`TZC0`/`TZC1` Active Thermal Polling)**: Added `Method (_TZP, 0, NotSerialized) { Return (50) }` (`5.0 s`) to `TZC0` and `TZC1` (`DSDT Stage 5`: `16,600 B`) so Windows Thermal Zones refresh live TSENS temperatures instead of remaining frozen at boot snapshots.
  - Test RAM-only first via `fastboot boot boot-np05j-s5-opt-v7.img` before flashing `boot_a`.
- **`NP05J_AllFix_Code43_PerfOpt_v3.0.zip`** *(`326,379,675 B` / `311.26 MiB`, `531` members, SHA-256 `1fb85056a649c29e8789fe952f1041ef08b2117de06fdbba9a9862bfa19602b3`, MD5 `c1b2942c79f8c51459b9923598173427`)* — **v2612.13-r40 LiveFix4 + Adreno 830 Code 43 + 0x9F Fast Shutdown + PatchBundle v2.0.0** (43 driver packages; `INSTALL_ALLFIX_V3_LIVE.cmd` + Pure-CMD `INSTALL_ALLFIX_V3_OFFLINE_MASS_STORAGE.cmd`):
  - **`qcipcrouter8480 v685.13804.10.3`**: Enforced `MaxIntents=0x4` (fixing NonPagedPool heap overflow from out-of-bounds `idx=4` into `[x23+0xB0]`), removed stale `Parameters\{0,1}\4`, configured `\3 Size=0x4400 Count=0x2`, and added live/offline registry scrub across `Services\QCIPC_ROUTER_8480\Parameters` and `Enum\ACPI\QCOM0F0D\0\Device Parameters\Parameters`.
  - **`QcSocServiceKMDF8480 v685.13804.10.3`**: Patched GLYMUR/MAHUA paths to return SM8750-native IDs (Adreno 830 `0x33e`, Hexagon V79 `0x4f`, `6` HVX, `"Adreno A830"`) + live/offline `ImagePath` locks.
  - **`qcnspmcdm8480 v30.0.220.11020`**: Patched `0x10ACD0` (`KmGetDspAttributes` non-blocking RPE query), `0x10AE44` (ignore missing RPE `0xC0000225`), and `0x10B110` (prevent `AdapterCtx+0x360` zero-latch on Close), fixing `QnnDevice_create rc=14001`.
  - **GPU `#0006` AutoRollback Safety Behavior**: Retained intentional monotonic safety ladder in `Np05jHwDaemon` (Tier 1 ICG default; `[P9]` `SleepMode=1` stays disabled to prevent gray/black screens), with manual `np05jctl` rollback-counter reset once stable.
- **`NP05J-Drivers-All-Desktop.7z`** *(`v2612.13-r40`, `341,489,184 B` / `325.67 MiB`, `970` files, `98` Stages 1–5 + `14` Stage 6 = `112` INF packages + `9` AppX Frameworks, `17` WinPE packages, SHA-256 `49da692fc6898275e4bef317a132618fc339b973af63ee4196178d6f013bbd15`, MD5 `dd625e709758f788d945d87992fcf532`)* — Full production Desktop Driver Pack (`OnlineUpdater.cmd` + pure-CMD `OfflineUpdater.cmd` with `qcipcrouter` scrub & `QcSocServiceKMDF` lock + `DriverUpdater.exe` x64/ARM64 + Audio Bringup v1.31 `-NoNotepad` + AudioStudioDSP v1.1.0 + 6 MHC2 ICC + Hexagon V79 QNN HTP v2.28.2).

### Previous Release (`2026-12-12`, `v2612.12-r39`, `out/release/`)

- **`boot-np05j-s5-opt-v6.img`** *(RELEASE, `1,777,664 B`, SHA-256 `6d50645c9e95101bb0c4bc526baeef57ea2cf00b2a6d0a4df4dfce5a25f308a9`, MD5 `660e2a5b3229badb14183c746bcbcc02`)* & **`boot-np05j-s5-opt-v6-debug.img`** *(DEBUG w/ FrameBuffer/UART logs, `1,900,544 B`, SHA-256 `795f791e824b19be6eea93bbdb9417e97462322de83e9c80db0219041709d49a`, MD5 `9b02ccb04167435d5a36a41526699230`)*:
  - Stage 5 EL1 UEFI (`FACP` PM=8 `S0ix=0`, `MADT` 748 B GIC MSI Frame `0x16010000` / zero ITS, `GTDT` 104 B / zero MMIO QTMR, `PPTT` 832 B Rev 3, **`IORT` 520 B** `kgsl_smmu @ 0x03DA0000` `Flags=0x00000003` + `KGSL_CTX_IRQ=LEVEL`, **`DSDT Stage 5` 16,580 B**) + ReadyToBoot `FULL_ADSP` + `FULL_CDSP` + Fastboot DXE lab commands (`boot-adsp`, `adsp-ping`, `boot-cdsp`, `cdsp-ping`, `cdsp-smem-dump`).
  - **UEFI / ACPI `opt-v6` Upgrades (Pakala `BOOT.MXF.2.5.1` parity)**:
    - `BootShim.S` *(FD Entry Fix)*: Replaced `ldr =imm` pseudo-loads (`0xD00DFEED`, `0x819F5FC0`, `0x5444464E`) with explicit `movz`/`movk`, added physical DDR bounds guard on `x0` (`0x80000000 <= x0 < (1<<36)`), and placed `.ltorg` + `.balign 16` strictly before `_Payload:` so the 20-byte literal pool never spills past `_Payload` (`352 B` = `0x160`, exact FD entry at `0xA7100000` / `_FVH` at `+0x28`).
    - `Np05jUsbCTypeCDxe` + `MassStorage.c` *(UEFI Mass Storage Mode Fix)*: Fixed `DWC3_PORTSC_20/30` (`0x0430/0x0440`) + `WCE`, added `Np05jConfigureNb7vpq904mEx` + unplugged pre-arm (`0xFBU`) + WCD939x paged reset/anti-pop, QMP reset/flip (`100us` + `PCS_STATUS1 BIT6`), Pakala `GSBUSCFG1`/`GRXTHRCFG`/`GUCTL1`/`GUCTL3`/`GCTL` host programming, fail-closed `FULL_ADSP_DTB` (`0x24`), and `QCOM_USB_CONFIG_PROTOCOL` (`ConfigUsb(1U,0)` + `StopController`). Guarded `OnReadyToBootUsbC()` via `BootCurrent`/`BootXXXX` to skip Host teardown & DSP PIL when launching `MassStorage.efi` / `Np05jFastbootApp.efi` / `UFPLoader.efi` / Shell; preserved Device-mode PHY registers in `Np05jProgramDwc3Role(FALSE)`; updated `MassStorage.c` with `NP05J_USB_ROLE_DEVICE` lock, `gUsbControllerInitGuid`/`StartController(0,4)` `UsbfnIo` recovery, `ConIn` drain + throttled key polling, GOP `LocateProtocol` fallback, and bounded `mAssignedMsdLuns` unassign cleanup.
    - `Np05jPcie0Dxe`: Zeroed iATU `UPPR_LIMIT_ADDR`, cleared EP MSI/MSIX enables, enabled Common Clock (`BIT6`) + RP Retrain (`BIT5`) + LTR (`BIT10`), tightened ECAM Blocker Range 2 (`0x40108000..0x401FFFFF`), expanded `XMLH_LINK_UP` poll (`250ms`), and guarded Step 8 (`DBI BIT29`).
    - `DSDT.asl` + `QcomChargerDxeLA`: 47-sensor `TSMX` (`BIT16` valid) + `TSENS0..3_MAX_TEMP` (`0x0C2280E8..0x0C22B0E8`) for `TZC0`/`TZC1`, removed dead Stage-1 `THRM` guard, updated `PMGL.UPAN`, switched `PCI0._STA` to `PRMS`/`PMST`, Stage 6 `GPI0`/`GPI1`, and updated `QcomChargerDxeLA.patched.efi` `0x9B34/0x9B58/0x9B7C -> MOV_W0_WZR`.
  - Test RAM-only first via `fastboot boot boot-np05j-s5-opt-v6.img` before flashing `boot_a`.
- **`NP05J_AllFix_Code43_PerfOpt_v3.0.zip`** *(`326,378,812 B` / `311.26 MiB`, `531` members, SHA-256 `61f9c0fe47070d3a7d39643edd8eea5765b3350d0e2fbef25d79dd8787016289`, MD5 `cd515eac3ad2ee77d4294a2e42da0fa0`)* — **Adreno 830 Code 43 + 0x9F Fast Shutdown + PatchBundle v2.0.0 + Sensor-Null Fast-Upgrade Bundle** (43 driver packages; Live Windows `INSTALL_ALLFIX_V3_LIVE.cmd` + Pure-CMD USB Mass Storage `INSTALL_ALLFIX_V3_OFFLINE_MASS_STORAGE.cmd`):
  - **`np05j_smmu500.sys v10.22` (`qciommu8480 v685.13804.10.22`)**: Added CDSP FastRPC SID `0x1961` (`0x18030000`) & moved `0x0C2E` (`0x18030060`, CB 4) while keeping both `SMMU_CB_TLBIASID (+0x610)` and `SMMU_CB_TLBIALL (+0x618)` with per-CB spinlocks.
  - **`qcdx8480 v32.0.181.48` + `qcdxext_crd8480 v32.0.181.48`**: Kept `0x785110..4` stock, `Preemption=0x10`, `GmemPreemptPoolSize=6`, `[P10]` GMU MMIOs, 1100 MHz `GMU_FREQ_CONTROL`, and applied 3 safe KMD fixes (`0x789858` `disablePreemptionTelemetry` NOP, `0x7936DC` CLX skip Code 43 branch, `0x794634` PCLX missing LMT `mov w21,#0`).
  - **PatchBundle v2.0.0 Binary & INF Hardening**:
    - `qcadsprpc8480 v685.13804.10.5`: `@ 0xA7B0` `AS-001` disables hardcoded `0x84A00000` carveout + `[ARPCREG_8480]` `ARPC\RHM=0`.
    - `qcfgbcl8480 v685.13804.10.1` (`@ 0x1B084` `PERF-01` `WdfIoQueuePurgeSynchronously`), `qcRng8480 v20.2` (`@ 0x2C58` bounded `DATA_AVAIL` poll), `qcbcryptcipherkm8480 v20.2` (`@ 0x35F64` fix), `qcbattminiclass8480 v10.2` + `qcSubsysThermalMgr8480 v10.1` (`IdleInWorkingState=0`, **8x WDF `Idle=0`** total).
    - `qcwlancol8480 v40.17` (`CONN-INF-003`), `qcbluetooth_swiftpair_ext8480 v30.1` (`SwiftPairEnabled=01`), `ufnserialcomposite v10.3` (dedup QDSS service / `!!INX_R!!` cleanup), `QCListenSM8480 v10.3` (`SUBSYS_NUBI8750`), and `Np05jAudioAmp v2.3.1.0` (`ExcludeFromSelect=*`, removed `tfa98xx.cnt` CopyFiles).
    - **0x9F Fast Shutdown + Tools + Display (`PERF-08`)**: `QcPmicGlink8480 v20.11`, `Np05jThermalPerf v4.8.0.0`, `Np05jHwDaemon v2.10`, `np05jctl v2.12`, `AudioStudioDSP v1.1.0`, 6 MHC2 ICC v4.3 `.icm`, and `PERFBOOSTMODE` (`PERF-08`) across power schemes.
    - **Offline/Live Sensor-Null Fix**: Fixed PowerShell brace syntax error in `LIVE_CMD`, replaced locale-dependent `NT AUTHORITY\LOCAL SERVICE`/`Users` with universal SIDs (`*S-1-5-19`, `*S-1-5-18`, `*S-1-5-32-544`, `*S-1-5-32-545`), fixed `$leg` typo (`System32\DriverData`), populated `C:\DriverData\Qualcomm\fastRPC`, used `takeown`+`rd /S /Q` on `persist\sensors\registry`, and added offline registry locks (`QCOM0F5C\0` `LibRPCDLLPathInfo`/`RHM`/`CNTRL`, `SensorService`/`SensorDataService`/`SensrSvc` `Start=3`, `QCOM0693`/`1047`/`1048` `ConfigFlags`/`HW_ID`/`REGISTERED_SENSORS`/`NOTIFIER_SENSORS`, `QCOM0F1B` `NEW_SENSCFG` FastRPC mappings, and `AutoRotation\SensorPresent=1`).
- **`NP05J-Drivers-All-Desktop.7z`** *(`v2612.12-r39`, `341,488,483 B` / `325.67 MiB`, `970` files, `98` Stages 1–5 + `14` Stage 6 = `112` INF packages + `9` AppX Frameworks, `17` WinPE packages, SHA-256 `8cf3722c57b01063d52159990ca0100d01cb16e87441ca4a8338794cdc67b0f3`, MD5 `7aef3f0a07d73d70f157ed4e6372d93b`)* — Full production Desktop Driver Pack (`OnlineUpdater.cmd` + pure-CMD `OfflineUpdater.cmd` w/ Offline/Live Sensor-Null fixes + `DriverUpdater.exe` x64/ARM64 + Audio Bringup v1.31 `-NoNotepad` + AudioStudioDSP v1.1.0 + 6 MHC2 ICC + Hexagon V79 QNN HTP v2.28.2).
- **`NP05J_NPU_HexagonV79_QNN_Runtime_v2.28.2.zip`** *(`26,783,540 B` / `25.54 MiB`, SHA-256 `b435a5c8a96ae2a0d2c85d3492e0f871e2f7d22d454fb486246848097dde1f35`)* — Audited SM8750 Hexagon V79 QNN HTP Runtime.
- *Previous baseline*: `boot-np05j-s5-opt-v5.img` (`11c6561e...`, `1,806,336 B`), `boot-np05j-s5-opt-v5-debug.img` (`a2f213b4...`, `1,929,216 B`), `boot-np05j-s5-opt-v4.img` (`ec41580c...`), and `np05j-sm8750-woa-uefi-tools-docs.zip` (`cd6e43ae...`).

## Historical Release Deliverables (`out/release/`)

0. **`NP05J-Drivers-v2612.06-Desktop.7z`** *(RECOMMENDED Standard Duo-WOA / `DriverUpdater` Desktop Driver Pack — `338,445,103 B` / `322.77 MiB`, `97` Stages 1–5 + `14` Stage 6 = `111` total INF entries, `17` WinPE packages)*:
   - Contains `OnlineUpdater.cmd`, `OfflineUpdater.cmd`, `tools/DriverUpdater/{AMD64,ARM64}/DriverUpdater.exe`, `tools/ControlCenter/` (`np05jctl.exe`, `Np05jHwDaemon.exe`, `Np05jControlCenter.ps1`, `Install_NP05J_Color_And_Tablet.ps1`), `definitions/Desktop/ARM64/{Internal/np05j.xml, Internal/np05j_stage6_experimental.xml, PE/np05j.xml}`, and `components/{ANYSOC, Devices/NP05J, QC8750}/`.
   - Accounts for **127/127 `sp171771` folders**: **94 ported SC8480XP + 11 custom NP05J WDF/UMDF drivers + 2 native ARM64 EXEs + 33 excluded** (ZERO `qcpep*`, `qcppx*`, `qcsyscache*`, `qcdxext_crd8480*`, `qcwlanhmt*`, or legacy `qcdx8480_np05j*`; ZERO `qcscm*` in Stages 1–5).
   - **GPU & Path B OLED Display (`v32.0.146.6`)**:
     - `qcdx8480 v32.0.146.6`: WDDM 3.2 Render-Only default (`*pNumVidPnSources=0`, `*pNumChildren=0`), `ZeroPageLowAddr=0`, `DisableLpac=1`, `SupportsCacheCoherency=0`, ALL 4 `EnableSystemCache=0` + `EnableSysCacheForGpuhtw=0`, Phase-1 `DisableVideo=1`/`DisableVideo2=1`/`DisableVideo3=1`, `PERF_PEP_OPTIONAL`, ZAP fallback `0x596FE0`/`0x5A5084`/`0x5B6BB8`, CTA-861 `0x0F`/`0x03`, `DSIDynamicRefreshRates=1`, and PE Zero-Overlap Guard (0 overlaps across `qcdxkm8480.sys`, `qcdx12arm64xum.dll`, `qcdx11arm64xum.dll`).
     - `Np05jSmmuv2.sys v5.0.0.0` + `qciommu8480 v685.13804.10.5` (`SmmuExport_Dir=12`): `kgsl_smmu @ 0x03DA0000`, deferred lock-safe logging (`ProbeLogPending`), `DisplayS2crOrig` save/restore on detach, safe `AppsProbeMode=0` default.
     - `Np05jDisplayCtrl.sys` (KMDF 1.33, `ACPI\NUBI0505`) + `Np05jIddDisplay.dll` (**UMDF `2.33.0` + `IddCx0110`**, `ACPI\NUBI0506`): TPG FIFO engine + `MDSS_HW_INTR_STATUS` (`0x0010`) ISR + `StagingTex` D3D11 readback fallback + fixed 15-byte `kCtaHdr` (`0x0F`/`0x03`) 256-byte EDID (`60/90/120/144/165 Hz`, HDR10, ARR).
   - **Hardware Parity & Custom Drivers**: `Np05jStubPep v3.0.0.0` & `Np05jThermalPerf v3.0.0.0` (synced V3 1024B thermal handoff, WFI+SCMI PPM, 47 TSENS, real-HW-verified PM8550 `0xEB00` PWM `PERPH_TYPE=0x13` support), `SynapticsTcmSpi v3.0.0.0` (240 Hz ZTE tuning), `Np05jHaptics` (bundled `haptic_ram.bin` 1,779 B + VHF SimpleHaptics `0x0E` + 4D RTP), `Np05jAudioAmp` (exact 46-byte NXP `PM3_01` `tfa98xx.cnt` parser for `0x35`/`0x34` + `t=17` delimiter), `Np05jRgbLed` (VHF LampArray `0x59`), `Np05jButtonsHall` (P0 Power/Dual Hall/Game Switch), `Np05jChargeBypass` (`\\DosDevices\\Global\\QCOMBATTMGR` + ADSP GLink), all protected with SDDL ACLs (`SDDL_DEVOBJ_SYS_ALL_ADM_ALL` + LocalService for DisplayCtrl).

1. **`boot-np05j-safe-debug.img`** *(ULTRA-SAFE Stage 0 Minimal First-Boot / Bisect Image — `1,916,928 B`, DEBUG w/ FrameBuffer Logs)*:
   - Use FIRST on the existing Dec 6 `08:30` `win.img` (which contains old unpatched `qcdxkm8480.sys` `0x0C300000` & `QcTrEE8480.sys` `SMC #0`) to boot straight to Windows 11 Desktop/OOBE and apply `NP05J-Drivers-v2612.06-Desktop.7z` (`OnlineUpdater.cmd`) or `np05j-perf-hotfix.zip`!
   - Stage 0 minimal ACPI (`DSDT 2,448 B`, `APIC 724 B` no ITS, `GTDT 104 B` no MMIO QTMR, `IORT 88 B` no `kgsl_smmu`): exposes ONLY `CPU0..7` + `GICv3` + Arch Timer + `PEP0` + `UFS0` + `URS0/USB0` + GOP Display (ZERO `GPU0`, ZERO `PCI0`, ZERO `TREE`, ZERO `THRM` SPMI, ZERO `GIO0`).

2. **`boot-np05j-gpu.img`** *(RECOMMENDED Stage 1→5 Production UEFI Boot Image — `1,794,048 B`, S0ix RELEASE)* & **`boot-np05j-gpu-debug.img`** *(`1,916,928 B`, Stage 1→5 S0ix DEBUG w/ On-Screen `FrameBufferSerialPortLib` Logs)*:
   - Includes **14/14 DXE patches** (`PILDxe @ 0x01978 -> 0x14000017` `B #0x019D4`), fixed `Winload.c` (`TransferToKernelAddr` non-destructive page allocation), **hardened 672-byte Gunyah-safe zero-overwrite PE `.text`-slack KEP `ShellCode.h` v2** (ZERO `dc cvau` / ZERO `ic ialluis`, `msr actlr_el1` restricted to `x8/x9` ONLY so `ntoskrnl.exe` literal opcode table `@ 0x0028cce4` is untouched, zero-stack 120B 6+2 Oryon IRM=1 trampoline in verified zeroed `.text` slack `0x665BB0..0x666000` so `HvlEnlightenProcessor` is 100% untouched), **`Device (TREE)` (`QcTrEE8480.sys` raw `SMC #0` x3) gated to Stage 6 ONLY**, **real-HW-verified `Np05jPcie0Dxe`** (with fail-safe PARF ECAM blocker over `0x40000000..0x401FFFFF` when `LTSSM != 0x11`), **`Np05jGpuPrepDxe`**, **`Np05jFanInitDxe`** (`PMIC_TYPE_PWM=0x13` on `SID=1 0xEB00`), `Np05jUsbCTypeCDxe`, `Np05jCpuPerfDxe`, **hardened `Np05jFastbootDxe`** (`DAIF` save/restore around `oem smmu-probe` [real-HW verified `apps_smmu@0x15000000 Flags=0x9F`, 77 free writable CBs `CB 6..82`, 122 free SMRs], live `FbSendInfoSync`, strict `0x25` abort guard before `0x12`, selective `modem_a`/`modem_b` LUN connect, new `oem boot-adsp` / `oem boot-cdsp-dtb` / `oem boot-cdsp`), `IORT.aslc` (`488 B`, `kgsl_smmu` ONLY), `MADT` GIC-ITS (`744 B`), `MCFG` (`0x40000000`), `DBG2` KD-USB (`0x0A600000`), `DSDT Stage 5` (`9,507 B`).

3. **`boot-np05j-allstages.img`** (`1,794,048 B`, Stage 1→6 S0ix RELEASE) & **`boot-np05j-allstages-debug.img`** (`1,916,928 B`, Stage 1→6 S0ix DEBUG):
   - Full Stages 1–6 opt-in (`DSDT Stage 6` `10,929 B` incl. `SPMI`/`I2C3`/`AMP0`/`EVA0`/`SPU0`/`TREE`).

4. **`boot-np05j.img`** (`1,794,048 B`, Safe Stage 4 RELEASE) & **`boot-np05j-debug.img`** (`1,916,928 B`, Safe Stage 4 DEBUG):
   - Safe Stage 4 fallback (`S0Idle=0`, `IORT 152 B` without `kgsl_smmu`/`GPU0`, `DSDT Stage 4` `7,751 B` with `TREE` disabled, 672B Gunyah-safe KEP v2).

5. **`np05j-perf-hotfix.zip`** (`3,124,217 B` / `2.98 MiB`):
   - Live hotfix (no `win.img` re-flash required) containing all 11 updated custom WDF/UMDF drivers (incl. `Np05jThermalPerf.sys` with `0x13` PWM fix), `haptic_ram.bin`, `tfa98xx.cnt`, `QcPmicGlink8480_WHQL`, `qciommu8480`, `qcdx8480 v32.0.146.6` hotfix, `Np05jSmmuv2.sys v5.0.0.0`, `np05jctl.exe`, `Np05jHwDaemon.exe`, `Np05jControlCenter.ps1`, and `Install-Perf-Hotfix.cmd`.

6. **`np05j-gpu-adreno830-pack.zip`** (`147,950,815 B` / `141.1 MiB`), **`np05j-drivers-control-pack.zip`** (`456,371,254 B` / `435.2 MiB`), **`np05j-touch-hotfix.zip`** (`27,374 B` / `26.7 KiB`), **`np05j-sm8750-woa-complete.zip`** (`468,076,351 B` / `446.4 MiB`), **`np05j-sm8750-woa-uefi-tools-docs.zip`** (`15,657,784 B` / `14.9 MiB`):
   - Standalone GPU+Path B+DPPS+ICC pack, full 6-stage Control Center pack (`935` files), standalone Touch hotfix, Complete All-in-One bundle (`1,432` files, incl. all 7 UEFI images), and Lightweight UEFI+Tools+Docs bundle (`510` files).

6. **`win.img.zst` / `win.img` & `esp.img`** *(Preserved 4Kn Fastboot Windows 11 Pro ARM64 `26100.4349` images)*:
   - Flash once and apply `NP05J-Drivers-v2612.06-Desktop.7z` (`OnlineUpdater.cmd` / `OfflineUpdater.cmd`) or `np05j-perf-hotfix.zip` on top.

## Quick Fastboot Flash & First-Boot Commands

```bash
# 1. Decompress win.img.zst
zstd -d win.img.zst

# 2. Flash 4Kn ESP & Windows 11 ARM64 partitions
fastboot flash esp esp.img
fastboot flash win win.img

# 3. Boot Full Hardware Stage 5 UEFI (Adreno 830 + Path B 165Hz HDR10 + Hexagon DSP/NPU + Wi-Fi 7 + Audio/DTS + Sensors + Tablet Mode)
fastboot boot boot-np05j-gpu.img
```

Verify checksums against [`SHA256SUMS.txt`](../out/release/SHA256SUMS.txt) after download (`Get-FileHash <file> -Algorithm SHA256` or `sha256sum -c SHA256SUMS.txt`).

## 2026-12-17 — Modern Standby OLED Wake Hotfix (`qcdx8480 v32.0.181.55` + `np05j_smmu500 v10.27`)
- **Artifact:** `out/release/NP05J_OLED_Wake_Fix_v32.0.181.55_SMMU10.27.zip` (`199,973,255 B` / `190.71 MiB`, GoFile: `https://gofile.io/d/EV3dLtuW`)
- **SHA-256:** `76e6fea44d15ff80582fc3a0cadccf71f8fb31216d3b515ff1cba38334353b34` (`MD5: b7aa3091c07572d9a41e4b1072a158d3`)
- **Fixes (`qcdxkm8480.sys v32.0.181.55`, 0 DVRT/reloc/IAT overlaps):**
  - `[P8g]` `QDI_DriverDStatePowerChange @ 0x140064CF0`: `D0` wake from `PowerActionSleep (2)` returns `0` cleanly without calling `0x140066C60` (`HAL_MDP_ControlPath_Reset` + `DISP_PAL_POWER_ClkOff`); `Hibernate (3)` preserved.
  - `[P8h]` `AggregateMdpSmmuState @ 0x140009058`: keeps Display SMMU + `MdpNonSecurePT` active across S0ix F3 and D3 sleep transitions (zero detach/re-attach churn).
  - `[P8i]` `QDI_DriverFStateChangeNotify @ 0x140062368`: components `w23=4/5/6` (`MDPBlt`/`Rotator`) return `0` cleanly without `ClkOff`, power-vote drop, or out-of-sync `ResumeFromPowerCollapse`.
  - `[P8e v55]` `@ 0x1402C8C80`: defers OLED turn-on out of `F3 -> F0` until first visible commit.
  - `[P8f2 v55]` `@ 0x1402C8CB0`: wakes panel on first visible commit AND sets `w22 = [sp] = 0x00111110` so `ds_commitDisplayLevel` executes the display-level `MDP_CTL_0` flush loop (`0x14012B89C`).
  - `[P8a v55]` `@ 0x1402C8D00`: sends `DCS 0x51 00 00` + `DCS 0x28 (len=1)` on sleep and `DCS 0x29 (len=1)` + `DCS 0x51 <DBV>` on wake in HX8874 LP broadcast mode (`w5 = 0x3020`).
- **Fixes (`np05j_smmu500.sys v10.27` / `qciommu8480.inf 12/17/2026,00685.13804.00010.00029`):**
  - Preserves Display HLOS `MdpCb` `AttachedHw`/`CbIndex` across transient detach and skips `SCTLR.M = 0` bypass window when live `MdpCb` registers already match.
- **Verification:** `8/8` offline Sun SM8750 ARM64 VM suites GREEN (`run_all_vm.py`), `45/45` `verify_oled_standby.qcdx` PASS, `osslsigncode verify -catalog` PASS.

## 2026-12-17 — Full Desktop Driver Pack `v2612.17-r48` (`NP05J-Drivers-All-Desktop.7z`)
- **Artifact:** `out/release/NP05J-Drivers-All-Desktop.7z` (`344,249,170 B` / `328.30 MiB`, GoFile: `https://gofile.io/d/bHtluWIh`)
- **SHA-256:** `1f24f033e888145678c113e9e8f889d29b2b985f27102b72785a90ee690ff072` (`MD5: 21ae101335453c4ae64ad3664346693c`)
- **Includes:** `102` Internal (Stages 1–5) + `14` Stage 6 Experimental (`116` total) + `17` WinPE packages + `9` AppX frameworks + `OnlineUpdater.cmd` & `OfflineUpdater.cmd` (SYSTEM auto-elevate + `Unlock-OfflineHiveAcl.ps1` + `Watch-SystemTask.ps1`) + `AudioBringup v1.31` + `AudioStudioDSP v1.1.0` + `QnnV79Runtime v2.28.2`.
- **Delta vs `r47`:**
  - `qcdx8480` & `qcdxext_crd8480` upgraded to `12/17/2026, 32.0.181.55` (`[P8g]` D0+Sleep skip `0x140066c60`, `[P8h]` Display SMMU stay-ON across F3/D3, `[P8i]` FState `w23=4/5/6` clean, `[P8e v55]` defer OLED ON until first commit, `[P8f2 v55]` `w22=[sp]=0x00111110` CTL flush loop, `[P8a v55]` HX8874 LP broadcast `0x3020`).
  - `qciommu8480` upgraded to `12/17/2026, 00685.13804.00010.00029` with `np05j_smmu500.sys v10.27` (live `MdpCb` `SCTLR.M=1` preservation & post-detach TLB flush).
  - `NP05J_ReleaseVersion.inf` bumped to `12/17/2026, 26.12.17.48` (`2612.17-r48`).
- **Verification:** `7z t` PASS, `11/11` packaged INFs PASS, `4/4` leaf-signed `.cat` verifications PASS, `8/8` offline Sun SM8750 ARM64 VM suites GREEN.
