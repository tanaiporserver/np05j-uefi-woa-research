# Windows 11 26H2 ARM64 (Rubidium) Staged Bring-Up Runbook — nubia REDMAGIC Astra (NP05J)

## Safety Rules (Zero-Brick Guarantee)
1. **ALWAYS boot UEFI into RAM only** via `fastboot boot Mu-np05j.img` — **NEVER** run `fastboot flash boot` until Stages 1–3 are proven stable!
2. **NEVER delete or resize Android system/firmware LUNs** (LUN0–LUN5 critical partitions). Only shrink `userdata` to create `ESP` (512 MiB FAT32) + `WIN` (NTFS) at the end of `userdata` LUN.
3. **NEVER install stock `qcpep8480.sys` / `qcpep.wd8480.inf`** on SM8750 EL1 — always use `Np05jStubPep.sys` (`ACPI\QCOM0F17`).
4. **Native Patched `DisplayDxe` only** — `SimpleFbDxe` is completely omitted from `np05jPkg`. `EnableDisplayThread = 0` is enforced in `ConfigurationMapLib.c`.

---

## Step 1: Partitioning UFS & Applying Windows 11 26H2 ARM64 (Rubidium)
1. Boot Android/TWRP or Linux recovery on NP05J and shrink `userdata` to leave >= 64 GiB unallocated.
2. Create:
   - `esp`: 512 MiB, type `EF00` (EFI System Partition), FAT32 (`mkfs.fat -F32 -n ESP`)
   - `win`: Remaining space, type `0700` (Microsoft Basic Data), NTFS (`mkfs.ntfs -f -L WINDOWS`)
3. Connect NP05J to a Windows host in USB Mass Storage mode (via patched `UsbMsdDxe` reporting Fixed Non-Removable LUNs!) or mount over recovery:
   ```powershell
   dism /Apply-Image /ImageFile:install.wim /Index:6 /ApplyDir:W:\
   bcdboot W:\Windows /s S: /f UEFI
   .\tools\prep_win11_offline.ps1 -WinRoot W:\ -EfiRoot S:\ -Stage 1 -DriverRoot D:\np05j-drivers -EnableKdUsb
   ```

---

## Step 2: Staged UEFI & ACPI Bring-Up Progression

To switch active DSDT stage before rebuilding `Mu-np05j.img`:
```bash
python3 /home/antigravity/np05j-woa/tools/build_acpi.py --stage <1..5>
cd /home/antigravity/np05j-woa/Mu-Silicium && python3 build_uefi.py -d np05j -r RELEASE
fastboot boot Mu-np05j.img
```

| Stage | DSDT Nodes Active | Expected Hardware Result | Rollback / Debug Check |
|---|---|---|---|
| **Stage 1** | 8× Oryon CPUs (no `_LPI`/`_CST`), `UFS0` (`0x01D84000`, GSIV 297, no ICE), `USB0` (`0x0A600000`, GSIV 165), `UAR0`, `PEP0` (`QCOM0F17` → `Np05jStubPep`) | Native 2400×1504 Dual-DSI `DisplayDxe` GOP -> Windows 11 26H2 Desktop (`BasicDisplay`), UFS 4.0 OS drive, USB-C hub/keyboard/mouse, active 25 kHz cooling fan spinning via `Np05jFanInitDxe` | If `INACCESSIBLE_BOOT_DEVICE`, check `UFSDxe.patched.efi` `.extra` trampoline & `UFS0` GSIV 297. If `ACPI_BIOS_ERROR`, verify `FACP` PSCI-SMC & `APIC` VGIC=0. |
| **Stage 2** | +`GIO0` (TLMM `0x0F000000`, GSIV 240), `SPI4` (`0x00A90000`, GSIV 389) + `TP00` (`SYNA8874`), `THRM` (`NUBI0501` EPSS + TSENS + Fan TACH) | 10-finger Synaptics TCM touch (`SynapticsTcmSpi.sys`), closed-loop fan PWM + EPSS DVFS (`Np05jThermalPerf.sys`) | Watch TZ-reserved GPIOs `40,41,42,43,74` — never access them in `qcgpio8480`. |
| **Stage 3** | +`PCI0` (PCIe0 ECAM `0x40100000`, INTA–D 181–184), `BTH0` (`QCOM0F6B` HSUART14 `0x00898000`, GSIV 493) | WCN7861 Wi-Fi 7 (`PCI\VEN_17CB&DEV_1107`) + Bluetooth 5.4 using NP05J `peach/amss.bin`, `bdwlan.elf`, `brhbtfw20.tlv` | Check `Np05jPcie0Dxe` UEFI log for `LTSSM L0 UP! VID:DID=0x110717cb`. |
| **Stage 4** | +`I2C3` (`0x0098C000`, GSIV 499) + `AMP0`/`AMP1` (`NXP9874` `0x34`/`0x35`), `ADSP` (`QCOM0F5C`) | Dual stereo TFA9874 speakers (`tfa98xx.cnt`) + ADSP/Battery via NP05J `adsp.mdt` + `battmgr.jsn` | Never load Glymur `adsp.mbn`; must use authentic NP05J signed `adsp.mdt..b49`. |
| **Stage 5** | +`GPU0` (`QCOM0F36`, KGSL `0x03D00000`, RSCC `0x03D50000`, CX_MISC `0x03D9E000`, GSIV 332/112, Chip ID `0x44050001`) | Hardware-accelerated D3D12/Vulkan/OpenGL via Render-Only patched `qcdxkm8480.sys` + NP05J `gen80000_zap.mbn`/`sqe`/`gmu`; display remains driven by GOP/BasicDisplay | Run `tools/qcdx8480_analyzer/patch_qcdx8480.py` on official `qcdxkm8480.sys` v32.0.172.x and test-sign with `osslsigncode`. |
