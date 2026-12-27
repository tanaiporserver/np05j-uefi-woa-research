---
name: np05j-driver-pack-release
description: Port HP SC8480XP drivers to SM8750, maintain the Stage 1-6 driver staging tree and Desktop pack workspace, and build/verify NP05J release deliverables (Desktop DriverUpdater .7z, subsystem hotfix zips, release bundles, SHA256SUMS, release notes). Use when adding/updating a driver package in the pack, syncing NP05J-Drivers-All-Desktop.7z, cutting a release version, or producing a hotfix zip.
---

# NP05J Driver Pack & Release

Root: `/home/antigravity/np05j-woa`.

## Pipeline
```
extracted/hp_sc8480/unpacked/sp171771 (127 pkgs) ─┐
windows-drivers/* (custom)                        ├─ port_all_sc8480_to_sm8750.py ─► out/np05j_driver_staging/
out/patchkit_built/*.sys                          ┘   + verify_full_port.py (14 gates) ─► out/np05j_desktop_driver_pack_work/
                                                                                         │
   Desktop Pack     : tools/build_desktop_driver_pack_7z.py ─► out/release/NP05J-Drivers-*.7z
   GPU / Perf       : tools/build_perf_gpu_hotfix.py, tools/build_gpu_production_hotfix.py, tools/build_gpu_code31_hotfix.py, tools/build_np05j_dpps_pack.py
   Wi-Fi 7 / BT 5.4 : tools/build_wifi7_peach_zip.py, tools/build_bt_v20.py, tools/build_bluetooth_peach_pack.py
   Audio / DSP APO  : tools/patch_audio_sm8750.py, tools/build_audio_dsp_apo.py
   Sensors / NPU    : tools/build_sensors_npu_v1.py, tools/build_npu_sensors_diag.py
   UCSI / Power/Opt : tools/build_ucsi_fix_v208.py, tools/build_opt_v210.py, tools/build_touch_hotfix.py
   Complete Bundles : tools/build_release_bundles.py
```

## Staging Stages
Under `out/np05j_driver_staging/`: `Stage1_Np05jStubPep`, `Stage2_CoreBusGpioUsbCThermal`, `Stage3_WlanBtPcie`, `Stage4_SubsysPilAudioPower`, `Stage5_GpuAdreno830Full`, `Stage6_ExperimentalEl1PilNpuEvaScm` (Stage 6 is opt-in via `np05j_stage6_experimental.xml`).

## Procedure
1. Make the change (port table in `tools/sc8480_porter/port_all_sc8480_to_sm8750.py`, patched `.sys`, INF, or custom driver).
2. Re-run port & verify:
   ```bash
   python3 tools/sc8480_porter/port_all_sc8480_to_sm8750.py
   python3 tools/sc8480_porter/verify_full_port.py
   ```
   All 14 gates must PASS: 127/127 `sp171771` accounted; ZERO `qcpep*`/`qcppx*`/`qcsyscache*`/`qcdxext_crd8480*`/`qcwlanhmt*`/`qcdx8480_np05j*`; ZERO `qcscm*` in Stages 1–5; fresh CatalogVersion 2.0 `.cat` on every modified package; 2015–2045 leaf chain (`osslsigncode verify -catalog`).
3. Sync Desktop pack (`tools/build_desktop_driver_pack_7z.py`) or targeted hotfix builder (bump `DriverVer` and `vYYMM.DD` cleanly; long tasks run in background).
4. Record `sha256sum` in `out/release/SHA256SUMS.txt` and document contents + paired boot image in `docs/RELEASE_NOTES.md`.
5. Optional HTTP server: `tools/serve_release.py` (never kill running release HTTP/tunnel daemons unless asked).

## Desktop Pack & Authentic Assets
- Keep `DriverUpdater` layout in `out/np05j_desktop_driver_pack_work/` (`OnlineUpdater.cmd`, `OfflineUpdater.cmd`, `out/np05j_desktop_driver_pack_work/tools/DriverUpdater/`, `out/np05j_desktop_driver_pack_work/tools/ControlCenter/`, `definitions/Desktop/ARM64/`, `components/`).
- Only bundle authentic NP05J firmware/tuning (`extracted/` reassembled via `tools/sc8480_porter/pil_squash.py`, ZTE `tfa98xx.cnt` + SilkWarm ACX tuning, Peach `amss.bin`/`brhbtfw20.tlv`, NP05J sensor JSONs + `sns_device_orient.json` + clean `json.lst`). Never include Glymur firmware or delete older release artifacts unless asked.
