# `np05j-sm8750-woa-uefi-tools-docs.zip` Manifest, Drift Audit & 10-Gate Verification

## 1. Complete Target Anatomy of `np05j-sm8750-woa-uefi-tools-docs.zip`

| Archive Prefix | Source Path (relative to `/home/antigravity/np05j-woa`) | Purpose |
|---|---|---|
| `out/boot-np05j-*.img` | `out/release/boot-np05j-s5-opt-v5{,-debug}.img`, `boot-np05j-s5-sensors.img`, `boot-np05j-safe-debug.img`, `boot-np05j-{gpu,allstages}{,-debug}.img`, `boot-np05j{,-debug}.img` | Production Stage 5, safe `boot_a` baseline, Stage 0 bisect, Stage 4/6 fallback UEFI Android boot v4 images |
| `out/SILICIUM_UEFI*.fd` | `out/SILICIUM_UEFI.fd`, `out/SILICIUM_UEFI_DEBUG.fd` | Raw 3 MiB UEFI Flash Devices (must match latest build) |
| `out/testsign_certs/` | `np05j_testsign.crt`, `np05j_leaf.crt` | Public root + leaf certs (**STRICTLY ZERO `.key`**) |
| `out/color_profiles/` | `out/color_profiles/*.icm` (6 files) | MHC2 ICC v4.3 OLED color profiles |
| `out/patchkit_lock.json` | `out/patchkit_lock.json` | SHA-256 lockfile for manifest-driven vendor binary patches |
| `out/np05j_driver_staging/staging_manifest.json` | `out/np05j_driver_staging/staging_manifest.json` | 127/127 `sp171771` port audit & staging manifest |
| `out/np05j_dism_build.log` | `out/release/np05j_dism_build.log` | Offline WinPE DISM driver injection audit log |
| `Mu-Silicium/Platforms/ZTE/np05jPkg/` | Platform DSC/FDF/DeviceBuild, libs, 7 `Np05j*Dxe`, `Np05jFastbootApp` | Full NP05J platform UEFI source |
| `Mu-Silicium/Binaries/np05j/` | 13 patched + stock Qualcomm DXEs | Binary DXE firmware volume inputs |
| `Mu-Silicium/Silicium-ACPI/{Platforms/ZTE/np05j,Silicon/Qualcomm/Pakala}/` | `DSDT.asl`, 7 `.aslc`, `AcpiBuildConfig.h`, compiled `.aml`, `Decompiled/*.dsl` | Single-source-of-truth ACPI tree |
| `Mu-Silicium/Resources/` | `Configs/np05j.toml`, `DTBs/np05j.dtb`, `DTBs/np05j.dts` | Android boot v4 packaging config + appended DTB |
| `Mu-Silicium/{BootShim,Silicon}/` | **ALL 24 modified + untracked upstream files** (see Drift Table below) | Required upstream EL1/Gunyah patches for clean rebuild |
| `windows-drivers/` | 14 driver/tool subdirs + `Common/` + `BUILD_WDK.md` | Custom KMDF/UMDF/WDM/APO/ControlCenter sources & signed outputs |
| `tools/` | All build, ACPI, DXE patcher, patchkit, SC8480 porter, GPU/audio/BT/Wi-Fi/NPU packagers, `sim_e2e_np05j_pack.py`, `UEFIReader` | Full Linux/PowerShell build & verification toolchain |
| `docs/` | `RELEASE_NOTES.md`, `np05j_dxe_patch_report.md`, `sc8480_to_sm8750_port_report.md`, `sm8750_el1_bsod_protection_audit.md`, JSON audits | Architectural & forensic documentation |

Paired bundle `np05j-sm8750-woa-complete.zip` = **all of the above** + `out/np05j_driver_staging/Stage1..6/`.

---

## 2. Historical Drift Table (`tools/build_release_bundles.py` Dec 7 vs Dec 12 Codebase)

Always check and sync these entries in `tools/build_release_bundles.py` before cutting a release:

| Category | Missing / Stale in Dec 7 `build_release_bundles.py` | Required Fix |
|---|---|---|
| Boot Images | Only Dec 7 `allstages`/`gpu`/`safe`/base images; stale `SILICIUM_UEFI*.fd` | Add `boot-np05j-s5-opt-v5.img`, `boot-np05j-s5-opt-v5-debug.img`, `boot-np05j-s5-sensors.img`; refresh `out/SILICIUM_UEFI{,_DEBUG}.fd` from `Mu-Silicium/Build/np05jPkg/{RELEASE,DEBUG}_CLANGPDB/FV/` |
| BootShim & DTB | Missing `BootShim/BootShim.S`, `Resources/DTBs/np05j.dtb`, `Resources/DTBs/np05j.dts` | Add all 3 (required by `np05j.toml` `append_dtb = true` + Oryon I-cache sync) |
| Upstream QcomPkg | Missing `IortDtDxe/IortDtDxe.c`, `PlatformPeiLib/{UefiConfig.c,XblProtocols.c}`, `RamManagerLib/RamManager.c`, `RfsProtectionLib/RfsProtection.c` | Add every modified file under `Mu-Silicium/Silicon/Qualcomm/QcomPkg/` |
| Upstream SiliciumPkg | Missing `Drivers/RamManagerDxe/RamManager.c`, `Library/AslUpdateLib/AslUpdateLib.c`, `Library/BootManagerLib/`, `Library/FrameBufferSerialPortLib/`, `Sec/{Sec.c,Sec.inf}`, `SiliciumPkg.dec`, `Include/Protocol/Fastboot.h` | Add every modified/untracked file under `Mu-Silicium/Silicon/Silicium/SiliciumPkg/` |
| Exclude Filters | `EXCLUDE_DIRS = {"__pycache__", ".git", "Build", "linux_img_work"}` | Also exclude `"__MACOSX"` and `"build"` under `windows-drivers/Np05jSmmu500/build` (or `.obj`/`.lib` intermediates via `EXCLUDE_SUFFIXES = {".pyc", ".pyo", ".tmp", ".obj", ".pdb"}` where appropriate; keep `.sys/.dll/.exe/.cat/.inf/.c/.h/.cpp/.def`) |

---

## 3. 10-Gate Release Verification Checklist

Run and verify every gate before updating `SHA256SUMS.txt` or declaring release ready:

| Gate | Command / Check | Pass Criterion |
|---|---|---|
| **G1. Upstream Delta Coverage** | Compare `git -C Mu-Silicium status -s` against zip `namelist()` | 100% of modified/untracked NP05J files present in zip |
| **G2. Memory Map Guard** | `python3 tools/verify_memory_map.py` | 0 overlaps, 47/47 no-map regions covered by non-`Conv` HOBs |
| **G3. Patched DXEs** | `python3 tools/dxe_patcher/patch_np05j_dxes.py --verify` | 13/13 DXEs SHA-256 & PE CheckSum match; zero `SimpleFbDxe` |
| **G4. ACPI All-Stages** | `python3 tools/build_acpi.py --verify-all` | 7 `.aslc` + `DSDT_stage1..6` 0 errors, 0 warnings, `SOSI` in first 4 KiB |
| **G5. UEFI FD Budget** | Inspect `Mu-Silicium/Build/BUILDLOG_np05jPkg.txt` | `FVMAIN_COMPACT <= 0x300000` (3 MiB), Android Boot v4 header valid |
| **G6. Custom Drivers & Certs** | `python3 tools/build_custom_wdf_linux.py` + `osslsigncode verify -catalog` | ARM64, `INIT,ERD`, CheckSum valid, 2015–2045 leaf chain, Catalog v2 |
| **G7. Patchkit & Port Locks** | `np05j_patchkit.py --verify-all` + `verify_full_port.py` | All manifests verified + 14/14 port gates PASS |
| **G8. Archive CRC & Atomic Write** | `zipfile.ZipFile(...).testzip()` | Returns `None` (0 corrupt members); built via `.zip.tmp` atomic replace |
| **G9. Security & Bloat Hygiene** | Zip member scan | ZERO `.key`/`.pfx`/`.p12`, ZERO `extracted/`/`Build/`/`__pycache__`/`.git`/`__MACOSX` |
| **G10. Release Ledger Sync** | `sha256sum` vs `out/release/SHA256SUMS.txt` + `docs/RELEASE_NOTES.md` | Exact byte count, member count, and SHA-256 recorded |

---

## 4. Common Build Failure Playbook

- **`iasl` fails on `IPCC._DSM` or `GPU0._ROM` argument count**: Always build through `tools/build_acpi.py` which passes `-vw 3101 -vw 3102` (required by Qualcomm `qcipcc8480.sys` and `qcdxkm8480.sys`).
- **`FVMAIN_COMPACT` exceeds `0x300000` (3 MiB)**: Check whether debug strings in `Np05jFastbootDxe.c` or unstripped binaries inflated the FV; trim DEBUG logs first before touching `FD_SIZE` (changing `FD_SIZE` requires synchronized edits to `np05j.toml`, `np05j.fdf`, and `MemoryMapLib.c` + `verify_memory_map.py`).
- **`build_uefi.py` fails appending DTB**: Verify `Mu-Silicium/Resources/DTBs/np05j.dtb` exists and matches `np05j.toml` (`append_dtb = true`).
- **Windows rejects custom driver with Code 52**: Check that `.cat` was regenerated via `build_cat_v2.py` AFTER the last INF/SYS edit, signed with `-st 1704067200` using `np05j_leaf.{crt,key}` (2015–2045), and verified with `osslsigncode verify -catalog`.
- **Recipient cannot reproduce UEFI build from zip**: Almost always caused by omitted modified files from `git -C Mu-Silicium status -s` (re-run Gate G1).
