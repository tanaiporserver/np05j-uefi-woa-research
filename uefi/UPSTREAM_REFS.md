# Upstream UEFI References (`Mu-Silicium` Stack)

This repository exports only the NP05J (nubia REDMAGIC Astra / Qualcomm SM8750P EL1)
overlay files and upstream diffs so the repo stays clean and lightweight without vendoring
full upstream git histories or compiled firmware binaries.

## Pinned Upstream Revisions

| Repository | URL | Branch / Ref | Commit SHA |
| --- | --- | --- | --- |
| `Mu-Silicium` | https://github.com/Project-Silicium/Mu-Silicium.git | `main` | `5588e3fe68159d37e795c42c7840e323d06b8dc2` |
| `Mu_Basecore` (submodule) | https://github.com/microsoft/mu_basecore.git | `release/202608` | `6500085b307d2ff2b3631d58a53a48e6719a3a32` |
| `Silicium-ACPI` | https://github.com/Project-Silicium/Silicium-ACPI.git | detached HEAD | `86d89f324e493588086a89abd5789c89f99d7eb8` |
| `UEFIReader` (optional helper) | https://github.com/MSMTools/UEFIReader.git | `main` | upstream `main` |

## Reconstructing `Mu-Silicium/`

```bash
# 1. Clone pinned upstream repositories
git clone https://github.com/Project-Silicium/Mu-Silicium.git Mu-Silicium
git -C Mu-Silicium checkout 5588e3fe68159d37e795c42c7840e323d06b8dc2
git -C Mu-Silicium submodule update --init --recursive

git -C Mu-Silicium/Mu_Basecore checkout 6500085b307d2ff2b3631d58a53a48e6719a3a32

git clone https://github.com/Project-Silicium/Silicium-ACPI.git Mu-Silicium/Silicium-ACPI
git -C Mu-Silicium/Silicium-ACPI checkout 86d89f324e493588086a89abd5789c89f99d7eb8

# 2. Apply upstream diff patches
git -C Mu-Silicium apply ../uefi/patches/mu-silicium.patch
git -C Mu-Silicium/Mu_Basecore apply ../../uefi/patches/mu-basecore.patch

# 3. Copy NP05J overlay files (includes Mu_Basecore additions and Silicium-ACPI tables)
cp -a uefi/overlay/. Mu-Silicium/
```

Note: Compiled binaries (`*.aml`, `*.dtb`, `*.bin`, `*.efi`, `*.img`) and Qualcomm vendor
firmware binaries (`Binaries/`) are intentionally excluded from Git and must be supplied
from your own device dump or built from source.
