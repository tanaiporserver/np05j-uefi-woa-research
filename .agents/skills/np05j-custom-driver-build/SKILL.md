---
name: np05j-custom-driver-build
description: Write, cross-compile on Linux (clang-cl + lld-link + WDK NuGet), verify, and test-sign custom NP05J Windows ARM64 drivers in windows-drivers/ (KMDF 1.33 .sys, UMDF/IddCx .dll, WDM export .sys, native .exe). Use when modifying Np05jStubPep, SynapticsTcmSpi, Np05jThermalPerf, Np05jAudioAmp, Np05jAudioDspApo, Np05jRgbLed, Np05jHaptics, Np05jButtonsHall, Np05jDisplayCtrl, Np05jChargeBypass, Np05jSmmu500, Np05jSmmuv2, Np05jIddDisplay, or Np05jControlCenter tools.
---

# NP05J Custom WDF Driver Build (Linux-native)

Root: `/home/antigravity/np05j-woa`. No Windows/Wine needed. WDK/SDK `10.0.28000` headers+libs live in `extracted/wdk_nuget/`.

## Layout
- `windows-drivers/<Driver>/<Driver>.{c|cpp,inf,sys,cat}` — standard KMDF/UMDF drivers + prebuilt signed binaries
- `windows-drivers/Np05jSmmu500/` (`src/np05j_smmu500.c`, `def/`, `build/`) — SM8750 `apps_smmu @ 0x15000000` export/provider wired by `tools/build_sensors_npu_v1.py` (ADSP SIDs `0x1003..0x1008` + CDSP SIDs `0x0C01..0x0C0E`)
- `windows-drivers/Np05jSmmuv2/` — `kgsl_smmu` WDM export driver built via `tools/build_smmuv2_export.py`
- `windows-drivers/Np05jAudioDspApo/` (`Np05jAudioDspApo.cpp`, `Np05jAudioDspApo.dll`) — Studio Audio DSP APO built via `tools/build_audio_dsp_apo.py`
- `windows-drivers/Common/` — `Np05jHwBus.h`, `Np05jDisplayIoctl.h`, `msvc_shim/`, `arm64_chkstk.S`
- `windows-drivers/Np05jControlCenter/Np05jIoctls.h` — IOCTL contract for `np05jctl.exe` / `Np05jHwDaemon.exe`
- Intermediate output: `out/custom_wdf_build/` (`*.obj`, `*.unsigned.sys`, `custom_wdf_build_manifest.json`)
- Certs: `out/testsign_certs/np05j_testsign.{crt,key}` (root, 2015–2045) + `np05j_leaf.{crt,key}` (CA:FALSE leaf)

## Build
```bash
python3 tools/build_custom_wdf_linux.py          # builds + verifies + signs core DRIVERS list
python3 tools/build_smmuv2_export.py             # Np05jSmmuv2.sys + qciommu8480 bundle
python3 tools/build_sensors_npu_v1.py            # builds/packages Np05jSmmu500 + sensors/NPU pack
python3 tools/build_audio_dsp_apo.py             # builds/signs/packages Np05jAudioDspApo.dll
python3 tools/build_touch_hotfix.py              # SynapticsTcmSpi hotfix zip
```
To add a standard KMDF driver, append `{"name": ..., "extra_libs": [...]}` to `DRIVERS` in `tools/build_custom_wdf_linux.py` (include `vhfkm.lib` for VHF/HID). Note: `tools/patch_audio_sm8750.py` packages `Np05jRgbLed` + ZTE `tfa98xx.cnt` tuning into the audio bringup bundle.

## Non-negotiable link/compile rules
- Case-insensitive Clang VFS overlay (`-Xclang -ivfsoverlay`) for WDK mixed-case headers and `-DWDF_TYPE_DEFAULT_SECTION_NAME=".rdata"`.
- `/SECTION:INIT,ERD` (NOT `INIT,d` → BSOD `0xFC`), `.text,ERP`, `.rdata,RP`, `.data,RWP`, `.pdata,RP`, `/MERGE:.impcall=.rdata`.
- `/RELEASE /INTEGRITYCHECK /GUARD:CF /TSAWARE:NO` (valid PE CheckSum required by `ci.dll`), link `libcntpr.lib`.
- Sign with `osslsigncode sign -h sha256 ... -st 1704067200` using leaf cert (never today's date).

## Driver coding rules (EL1)
- Never issue `smc`/`hvc` from Stage 1–5 drivers; only `Np05jStubPep` registers PoFx PEP.
- Map MMIO strictly from verified DTS (`extracted/dts`, `extracted/dtbo_dts`) or hardware probe; avoid XPU ranges (`0x0C330000`/`0x0C340000`) and TZ GPIOs 40–43, 74.
- Guard device objects with SDDL (`SDDL_DEVOBJ_SYS_ALL_ADM_ALL`); no blocking waits at `DISPATCH_LEVEL`.

## After building
1. Verify PE checks PASS (ARM64 machine, section flags, `WdfBindInfo`, CheckSum, leaf signature).
2. Bump `DriverVer` in INF, regenerate `.cat` with `tools/qcdx8480_analyzer/build_cat_v2.py` (dual-hash CatalogVersion 2.0), and run `osslsigncode verify -catalog` — stale `.cat` causes Code 52.
3. Sync into `out/np05j_driver_staging/` / `out/np05j_desktop_driver_pack_work/` and rebuild release packs (see `np05j-driver-pack-release`).
