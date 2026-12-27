# Verified SC8480XP (`8480_CRD` / Glymur) & `8380_CRD` Reference HID Matrix for NP05J (SM8750)

- **Live `8480_CRD` local folder present**: `YES`
- **Live `8380_CRD/200.0.57.0` core packages unpacked & parsed**: **14 INF files** (BOM total rows: 8104)
- **Upstream `8480_CRD` UUP Config**: `Qualcomm-Reference-Drivers/tools/DriverConfig.json` (`Manufacturer=Qualcomm, Family=SCP_GLYMUR, Product=CRD, Sku=6`)
- **Official Qualcomm Adreno X2 (`qcdx8480.inf` / `qcdxkm8480.sys`)**: v32.0.172.2 (`Qualcomm_Adreno_Driver-v2026.08.3` / `2026.10.1` via Qualcomm Software Center)

## 1. Core SC8480XP (`8480_CRD`) vs SM8750 (NP05J) Production Stage Mapping (v2 Masterplan)

| Subsystem | Driver Package | NP05J ACPI / PCI HWID | Stage | Status | Engineering Notes |
|---|---|---|---|---|---|
| Adreno 830 v2 GPU (WDDM 3.2) | `qcdx8480.inf / qcdxkm8480.sys (v32.0.146.6)` | `ACPI\VEN_QCOM&DEV_0F36&SUBSYS_NUBI8750` | Stage 5 | **PATCHED & LEAF-SIGNED (Cat v2)** | Render-Only Path B default (`ZeroPageLowAddr=0`, `DisableLpac=1`, BTI `br x16`, ZAP fallback `0x5B6BB8`, Taycan-Elu WinGMU_5, SM8750 `gen80000_sqe/aqe/gmu.bin`, DVRT 12 preserved) + optional `--full-display-path-a`. |
| Path B OLED Display Stack | `Np05jDisplayCtrl.sys` (KMDF 1.33) + `Np05jIddDisplay.dll` (UMDF 2.35 / IddCx 1.11) | `ACPI\NUBI0505` + `ACPI\NUBI0506` | Stage 5 | **CUSTOM ARM64 (Cat v2)** | Zero-`apps_smmu` full display parity: DSI v2.9 TPG FIFO zero-DMA (12/13-bit brightness, HBM, DC-dim, 60/90/120/144/165 Hz), triple-buffer `0xFC800000`, 14 modes (`2400x1504`..`1200x752`), 312 PPI, 10-bit HDR10, autonomous ARR. |
| EL1 Multi-SMMU Export Driver | `qciommu8480.inf (v685.13804.10.5)` + `Np05jSmmuv2.sys (v5.0.0.0)` | `ACPI\QCOM0FF9` (`%12%\Np05jSmmuv2.sys`) | Stage 5 | **CUSTOM EXPORT + PATCHED (Cat v2)** | Provides `DMA_IOMMU_INTERFACE` v1 for `kgsl_smmu @ 0x03DA0000` (ARID->SID) + Phase-7 gated (`AppsProbeMode=0` default) HLOS `apps_smmu` CB support. Never exposes `0x15000000` in IORT. |
| Power Engine Plug-in (PEP) | `Np05jStubPep.sys` (KMDF 1.33 v3.0.0.0) | `ACPI\QCOM0F17` | Stage 1 | **CUSTOM REPLACEMENT (Cat v2)** | Replaces EL2-fatal `qcpep8480.sys` (hard-excluded). Implements SMEM `0x81D00000`, `DriverQCSMEMIF`, `QCOM_PEPDriver`, WFI PPM + SCMI FastChannel DVFS + Phase-7 gated C4/DDR toggles (`0` default). |
| USB-C 3.2 PD / UCSI & Role Switch | `QcUrsExt_WHQL` + inbox `UcmUcsiAcpiClient` + `usbxhci`/`usbfn` + `QcPmicGlink8480` | `ACPI\QCOMFFE1` / `ACPI\USBC000` / `ACPI\QCOM0F8E` | Stage 1–4 | **HARDENED & PATCHED (Cat v2)** | Paired with `Np05jUsbCTypeCDxe` (NB7VPQ904M `0x3B/0xCB/0xF5/0xF7/0xF3` + QMP `0x088E9E44=0x03`). Unused `QCOM0F9D`/`QcXhciFilter`/`QcUsbFnSsFilter` excluded cleanly. |
| TLMM GPIO + QUPv3 SPI/I2C/UART | `qcgpio8480` / `qcspi8480` / `qci2c8480` / `qcuart8480` | `QCOM0F0C` / `QCOM0F0E` / `QCOM0F10` / `QCOM0F16` | Stage 2 | **ADAPTED (Cat v2)** | `SupportLegacyPDC=0`, PIO-safe UART 0..24 (`EnableDma=0`), `GICB=0x16000000`, `_DEP { PEP0 }` across buses. |
| Wi-Fi 7 PCIe (WCN7861 Peach) | `qcwlancol8480_Enable_WHQL` + `qcwlancol_ext8480` | `PCI\VEN_17CB&DEV_110E` | Stage 3 | **PATCHKIT-PATCHED (Cat v2)** | `Np05jPcie0Dxe` v3.0 + MCFG `0x40000000` + GIC-ITS `0x16040000` + `qcwlancol8480.sys` Peach HAL patches + NP05J `amss20.bin` & 63 `bdwlan.*`. Unused `qcwlanhmt*` excluded. |
| Bluetooth HSUART14 (3 Mbps) | `qcbluetooth8480_WHQL` + NVM/SwiftPair/ACX | `ACPI\VEN_QCOM&DEV_0F6B&SUBSYS_NUBI8750` | Stage 3 | **PATCHKIT-PATCHED (Cat v2)** | `Np05jTouchInitDxe` 7.3728 MHz clock, `qcbluetooth8480.sys` Product_ID->`0x20`, `clnbtfw20.tlv`/`clnbtnv20.bin`, broken `BTH0 GpioInt(27)` removed from DSDT. |
| ADSP / Audio / Sensors / NPU | `qcpil8480`, `qcsubsys8480`, `qcadsprpc8480`, `qcnspmcdm8480`, `qcacsp_crd8480`, `qcSensors8480`, `Np05jAudioAmp`, `Np05jChargeBypass` | `QCOM0FFB`, `QCOM0F1B`, `QCOM0FF0`, `NXP9874`, `NUBI0507` | Stage 4 | **PATCHED + CUSTOM (Cat v2)** | Fail-closed `patchkit` PIL/Subsys/PmicGlink, 8 squashed NP05J ELFs, 2-scope UEFI live-handoff, SM8750 CDSP SIDs `0x0C01..0x0C0E`, V79 skels, `tfa98xx.cnt` parser, Charge Separation (`NUBI0507`), `soc_id=618` Pakala sensors. |
| REDMAGIC Hardware Suite | `SynapticsTcmSpi`, `Np05jThermalPerf`, `Np05jRgbLed`, `Np05jHaptics`, `Np05jButtonsHall` + `np05jctl.exe` / `Np05jHwDaemon.exe` | `SYNA8874`, `NUBI0501..0504`, `LID0 (PNP0C0D)` | Stage 2 | **CUSTOM ARM64 (Cat v2)** | 240Hz Touch (`\\.\Np05jTouch` + `0xC8` rotation), 47 TSENS + Fan, VHF LampArray `0x59`, Dual AW86938 VHF `0x0E` + 4D WASAPI haptics, fixed PowerBtn/Lid/GameSwitch. |
| Stage 6 Experimental (Opt-In) | `qcscm8480`, `qceva8480`, `qcsp8480`, `QcTrEE8480`, `qchwnled8480`, Diag | `QCOM1001`, `QCOM0FD7`, etc. | Stage 6 | **ISOLATED (`DEMAND_START`)** | Strictly isolated from Stages 1–5 (`boot-np05j-allstages*.img` opt-in). |

## 2. Live-Audited Core INF Packages (`8380_CRD/200.0.57.0` Structural Baseline)

| INF | Class | DriverVer | Sample HWIDs | Kernel `.sys` | Firmware Blobs |
|---|---|---|---|---|---|
| `qcadsprpc8380.inf` | SYSTEM | `10/16/2025,1.0.4458.2600` | `ACPI\QCOM0C5C` | `qcadsprpc8380.sys` | — |
| `qcbattminiclass8380.inf` | Battery | `10/16/2025,1.0.4458.2600` | `ACPI\QCOM0C2A` | `qcbattminiclass8380.sys` | — |
| `qcbluetooth8380.inf` | Bluetooth | `11/09/2025,1.0.4478.2200` | `ACPI\VEN_QCOM&DEV_0C6B&SUBSYS_141400EA`, `ACPI\VEN_QCOM&DEV_0C6B&SUBSYS_1EF31043`, `ACPI\VEN_QCOM&DEV_0C6B&SUBSYS_CRD08380` (+2) | `qcbluetooth8380.sys` | `BSRC_BT.bin`, `hmtbtfw20.tlv`, `hmtnv20.bin` |
| `qcdx8380.inf` | Display | `11/09/2025,31.0.133.1` | `ACPI\VEN_QCOM&DEV_0C36&REV_0012`, `ACPI\VEN_QCOM&DEV_0C36&REV_0040`, `ACPI\VEN_QCOM&DEV_0C36&REV_0041` (+126) | `qcdxkm8380.sys` | `qcav1e8380.mbn`, `qcdxkmbase8380.bin`, `qcdxkmbase8380_110.bin` |
| `qcdxext_crd8380.inf` | Extension | `11/09/2025,31.0.133.1` | `ACPI\VEN_QCOM&DEV_0C36&SUBSYS_CRD08380`, `ACPI\VEN_QCOM&DEV_0C36&SUBSYS_CRD08380&REV_0040`, `ACPI\VEN_QCOM&DEV_0C36&SUBSYS_CRD08380&REV_0041` (+23) | — | `qcdxkmext8380_CRD.bin` |
| `qcgpio8380.inf` | System | `10/16/2025,1.0.4458.2600` | `ACPI\QCOM0C0C` | `qcgpio.sys` | — |
| `qci2c8380.inf` | System | `10/16/2025,1.0.4458.2600` | `ACPI\QCOM0C10` | `qci2c8380.sys` | — |
| `qcpep.wd8380.inf` | System | `11/09/2025,1.0.4478.2200` | `ACPI\QCOM0C17`, `ACPI\QCOM0C37`, `ACPI\QCOM0C38` (+248) | `qcpep8380.sys` | — |
| `qcscm.inf` | SYSTEM | `11/09/2025,1.0.4478.2200` | `ACPI\QCOM04DD` | `qcscm.sys` | `SCMF.bin` |
| `qcsmmu8380.inf` | System | `10/16/2025,1.0.4458.2600` | `ACPI\QCOM0C09` | `qcsmmu8380.sys` | `SMMC.bin` |
| `qcspi8380.inf` | System | `10/16/2025,1.0.4458.2600` | `ACPI\QCOM0C0E` | `qcspi8380.sys` | `BSRC_QSPI.bin`, `BSRC_SPI.bin` |
| `qcsubsys8380.inf` | SYSTEM | `11/09/2025,2.0.4478.2200` | `ACPI\QCOM0C1B`, `ACPI\QCOM0C20`, `ACPI\QCOM0C8D` (+1) | `qcsubsys8380.sys` | — |
| `qcuart8380.inf` | System | `10/16/2025,1.0.4458.2600` | `ACPI\QCOM0C16` | `qcuart8380.sys` | `BSRC_UART_2Wire_1.bin`, `BSRC_UART_2Wire_2.bin`, `BSRC_UART_4Wire_1.bin` |
| `qcwlanhmt8380.inf` | Net | `11/09/2025,1.0.4478.2200` | `PCI\VEN_17CB&DEV_1107`, `PCI\VEN_17CB&DEV_1107&SUBSYS_141400AB`, `PCI\VEN_17CB&DEV_1107&SUBSYS_337C17CB` (+31) | `qcwlanhmt8380.sys` | `bdwlan.elf`, `bdwlan_wcn785x_2p0_ncm825.elf`, `bdwlan_wcn785x_2p0_ncm825_AS_S55_SA.elf` |

## 3. Fetching Official `8480_CRD` & `qcdx8480` Packages on Windows / Host

1. **Adreno X2 GPU Driver (`qcdx8480.inf` + `qcdxkm8480.sys`)**: Download `Qualcomm_Adreno_Driver-v2026.10.1.zip` (or latest) from Qualcomm Software Center (`https://softwarecenter.qualcomm.com/catalog/item/Windows_Graphics_Driver`), extract the `qcdx8480/` subfolder, then run `python3 tools/qcdx8480_analyzer/analyze_qcdx8480.py <path/to/qcdxkm8480.sys>`.
2. **Full `8480_CRD` Driver Set**: Run `UUPDownload` against a Windows 11 26H1/26H2 Insider/Retail flight with `DriverConfig.json` (`SCP_GLYMUR`), or extract OEM packages from Snapdragon X2 Elite devices (e.g., ASUS Zenbook A16 `UX3607OA`, Surface Pro 12 2nd Ed), then re-run `python3 tools/audit_8480_crd.py --crd-dir <path/to/8480_CRD>`.
