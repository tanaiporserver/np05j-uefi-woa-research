---
name: np05j-windows-image
description: Build the fastboot-flashable 4Kn esp.img / win.img (Windows 11 ARM64) for NP05J on Linux using wimlib, a QEMU ARM64 WinPE pass (bcdboot, bcdedit, offline registry, DISM driver injection), Android sparse encoding, or offline WinRE recovery packs. Use when regenerating Windows disk images, changing offline registry guards/BCD settings, recovering offline from a boot loop, or preparing installed Windows for a new stage.
---

# NP05J Windows Disk Image (Linux)

Root: `/home/antigravity/np05j-woa`. Outputs: `out/release/esp.img`, `out/release/win.img`, `out/release/win.img.zst`. Working dir: `out/linux_img_work/`.

## Facts
- UFS is **4Kn (4096 B/sector)** — GPT, FAT32 ESP (512 MiB), and NTFS WIN must all be 4096 B/sector.
- Sparse images: 4096 B blocks, RAW chunks ≤ 16 MiB (ABL fastboot resparse limit) → `tools/raw2simg.py`.
- BCD must contain `testsigning on` and `hypervisorlaunchtype off` (Hyper-V on EL1 = instant BSOD).
- Offline registry (`tools/gen_winpe_reg_files.py`): `el1_system_guards.reg` (EL1 guards, DPI, WU lock) and `np05j_cert_software.reg` (2015–2045 root + leaf certs, BypassNRO, rotation, MPO off). Files are UTF-16LE REG 5.00.
- Source OS: Win11 ARM64 ESD in `extracted/win11_esd/`.
- Offline WinRE recovery from `0x14E` / bad-driver boot loops: `tools/build_audio_recover_v2.py` (restores safe driver offline and dumps DriverStore/Registry diagnostics).

## Procedures
**Full build from scratch** (hours; background, run steps in sequence):
```bash
python3 tools/build_fastboot_images_linux.py                    # apply ESD → 4Kn disk → QEMU WinPE → sparse
#   --skip-apply / --skip-winpe-build / --skip-qemu to resume; --include-stage6 only if user asks
```
**Incremental rebuild with updated drivers/registry** (preferred):
```bash
python3 tools/rebuild_win_img_full_patch.py --step prep
python3 tools/rebuild_win_img_full_patch.py --step qemu
python3 tools/rebuild_win_img_full_patch.py --step encode
```
Check `out/release/np05j_dism_build.log` for DISM driver-injection failures (a rejected package usually indicates stale `.cat` or missing dual-hash signature).

**Manual sparse encode / verify**:
```bash
python3 tools/raw2simg.py <raw> <out.img> --check-4kn --verify [--offset N --length M]
```

**On a Windows host instead** (user-run): `tools/prep_win11_offline.ps1 -WinRoot W:\ -EfiRoot S:\ -Stage N -DriverRoot <dir> [-EnableKdUsb]`, and `tools/build_fastboot_esp_win_img.ps1`.

## After building & Safety
- Record `sha256sum` in `out/release/SHA256SUMS.txt` (`zstd -19 -T0 win.img` for `win.img.zst`).
- Keep Windows UFS Disk 4 `IsReadOnly=True, IsOffline=True` at rest; never touch `boot_a` (safe `boot-np05j-s5-sensors.img`) or Android LUNs directly.
- Reference UFS partitioning script: `tools/partition_np05j_ufs_lun0.sh` (destructive — explain only, do not run on device).
