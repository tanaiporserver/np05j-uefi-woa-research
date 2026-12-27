# HP SC8480XP (`sp171771.exe`) → Qualcomm SM8750 (NP05J EL1) Complete Driver Porting Report

## Executive Summary (Production Masterplan v2 — Phases 0–7)

- **Target Platform**: nubia REDMAGIC Astra (`NP05J`, Qualcomm `SM8750P` `"SunP"`, `soc_id = 639 / 0x27f`, EL1 Gunyah + QTEE)
- **Source Driver Pack**: `sp171771.exe` (HP SC8480XP WHQL Jan/Feb 2026 — **127 total packages**, **0 unaccounted**)
- **Ported SC8480XP Packages**: **94 / 127** + **11 custom NP05J WDF/UMDF drivers** (`10 KMDF/Export .sys` + `Np05jIddDisplay.dll`) + **2 native ARM64 Control Center EXEs** (`np05jctl.exe`, `Np05jHwDaemon.exe`) = **105 driver packages** across Stages 1–6
- **ARM64 Binary-Patched & Leaf-Signed `.sys` Drivers**: **7 drivers** — 5 fail-closed `np05j_patchkit` manifests (`qcpil8480`, `qcsubsys8480`, `qcpmicglink8480`, `qcwlancol8480`, `qcbluetooth8480` -> `out/patchkit_lock.json`) + `qcdxkm8480.sys` (v32.0.146.6, DVRT 12, BTI `br x16`, ZAP fallback, Render-Only Path B default) + `qciommu8480.sys` (v685.13804.10.5, `Np05jSmmuv2.sys` v5.0) — ALL signed with backdated `2015–2045` `CA:FALSE` Leaf cert (`-st 1704067200`) + authentic `CatalogVersion 2.0` `.cat`
- **Hardware INF & Authentic NP05J Firmware Adaptations**: **37 packages** (+ **8 bit-exact squashed NP05J split-ELF PIL/Trustlet firmwares** + SM8750 V79 ADSP/CDSP skels + 3 ISO 15076-1 ICC v4.3 profiles)
- **Explicitly Excluded Packages**: **33 packages** (2 EL2-fatal stock PEP + `qcppx8480` + `qcsyscache8480` + `qcice8480` + `qcdxext_crd8480` + 2 `qcwlanhmt*` + 3 unused USB filters + 22 hardware-absent HP laptop/WWAN/USB4/debug packages; **0 unaccounted**)
- **Forensic BSOD & Protection Audit**: See [sm8750_el1_bsod_protection_audit.md](file:///home/antigravity/np05j-woa/docs/sm8750_el1_bsod_protection_audit.md) (**14/14 Automated Verification Gates PASS**)

## 1. ARM64 EL1 Security Audit (`SMC` / `HVC` & Hardcoded MMIO Scan across ALL 74 `.sys` Binaries)

- **Raw `HVC` instructions**: **0 / 74 drivers**
- **Raw `SMC #0` instructions**: **ONLY 3 / 74 drivers** (`qcpep8480.sys` HARD-BLOCKED; `qcscm8480.sys` & `QcTrEE8480.sys` use standard SMC64 ABI and are strictly isolated to Stage 6 Opt-In with `DEMAND_START`)
- **Hardcoded Glymur MMIO / Second-PEP Traps Caught & Excluded**:
  - `qcsyscache8480.sys`: hardcoded `0x21800000`/`0x22800000`/`0x23800000` (Glymur LLCC) + `KeBugCheckEx(0xE0A21000)` -> **HARD-EXCLUDED**
  - `qcppx8480.sys`: second `PoFxRegisterPlugin` Glymur PCIe PEP conflicting with `Np05jStubPep` -> **HARD-EXCLUDED**
  - `qcgpio.sys`: requires 3 `_DSM` UUIDs + `PDCV=1` + non-empty `CIPR` (to avoid `KeBugCheckEx(0x14E)` and GICD/PDC mapping) -> **HARDENED in DSDT `GIO0` + `SupportLegacyPDC=0`**

## 2. ARM64 Binary-Patched & SHA-256 Test-Signed Drivers (10 Verified Sites, `2015–2045` CA)

### `qcpil8480.sys` (`Stage4_SubsysPilAudioPower/qcpil8480_WHQL/qcpil8480.sys`)
- **Orig SHA-256**: `8aaabe56a5f5e4a568e0552b010dc71735c23272214a9297496a784e24713003`
- **Patched+Signed SHA-256**: `21a8d191ca3f931bf33792dee93547ab2c083bce26fc61701c0fc948eba1be73`
- **PE CheckSum**: `0x0008146b` (`pefile.verify_checksum() == True`), `osslsigncode verify == PASS`

| RVA | File Offset | Original Word | Original ASM | Patched Word | Patched ASM | Purpose |
|---|---|---|---|---|---|---|
| `0x2e1c` | `0x221c` | `0x1a9f17e8` | `cset w8, eq` | `0x52800008` | `mov w8, #0` | PIL EL1 Gunyah bypass: force MsHyperV hypervisor detection = FALSE so PIL uses native Gunyah/QcHyp EL1 PIL path |

### `qcsubsys8480.sys` (`Stage4_SubsysPilAudioPower/qcsubsys8480/qcsubsys8480.sys`)
- **Orig SHA-256**: `27c7157ed17e1d61ee577cda7ab2549f080832d4b666bd152570348eab5b5fcd`
- **Patched+Signed SHA-256**: `25c7a94ae2d77027dae007220f66cac0bd1aacadb51b8684cdee2a31990fac75`
- **PE CheckSum**: `0x001497b9` (`pefile.verify_checksum() == True`), `osslsigncode verify == PASS`

| RVA | File Offset | Original Word | Original ASM | Patched Word | Patched ASM | Purpose |
|---|---|---|---|---|---|---|
| `0x145ec4` | `0x1420c4` | `0x1a9f17e8` | `cset w8, eq` | `0x52800008` | `mov w8, #0` | Subsys EL1 Gunyah bypass: force MsHyperV hypervisor detection = FALSE so Subsys uses native Gunyah/QcHyp EL1 subsystem loader path |

### `qcdxkm8480_np05j.sys` (`Stage5_GpuRenderOnly/qcdx8480_np05j/qcdxkm8480_np05j.sys`)
- **Orig SHA-256**: `23745b265e4268b23d04b9a02b15b66693ee79e7dbff9cf2535d3b8c6ad23a4f`
- **Patched+Signed SHA-256**: `52e095321bba8940c8ffa959023ff33326016c7f1da3ec5101bfa0d542621645`
- **PE CheckSum**: `0x005db48f` (`pefile.verify_checksum() == True`), `osslsigncode verify == PASS`

| RVA | File Offset | Original Word | Original ASM | Patched Word | Patched ASM | Purpose |
|---|---|---|---|---|---|---|
| `0x5698b8` | `0x4374b8` | `0xb9000128` | `str w8, [x9]` | `0xb900013f` | `str wzr, [x9]` | DxgkDdiStartDevice: force *NumberOfVideoPresentSources = 0 (Render-Only) |
| `0x5698bc` | `0x4374bc` | `0x94002e9d` | `bl #0x575330` | `0x52800000` | `mov w0, #0` | DxgkDdiStartDevice: bypass MDSS/MDP child enumeration |
| `0x569934` | `0x437534` | `0xb9000109` | `str w9, [x8]` | `0xb900011f` | `str wzr, [x8]` | DxgkDdiStartDevice: force *NumberOfChildren = 0 |
| `0x5b28dc` | `0x4804dc` | `0x54000100` | `b.eq #0x5b28fc` | `0x14000008` | `b #0x5b28fc` | Adreno 830v2 (0x44050001) family gate 1 |
| `0x5b2f74` | `0x480b74` | `0x54000180` | `b.eq #0x5b2fa4` | `0x1400000c` | `b #0x5b2fa4` | Adreno 830v2 (0x44050001) family gate 2 -> 3-slice 0x44060000 A8x path |
| `0x5b2fac` | `0x480bac` | `0x54000100` | `b.eq #0x5b2fcc` | `0x14000008` | `b #0x5b2fcc` | Adreno 830v2 (0x44050001) major/minor match gate 3 |
| `0x5b2fe0` | `0x480be0` | `0x540005e1` | `b.ne #0x5b309c` | `0xd503201f` | `nop` | Adreno 830v2 (0x44050001) rev check gate 4 (accepts rev 0 & rev 1) |
| `0x5b3074` | `0x480c74` | `0x54000e49` | `b.ls #0x5b323c` | `0x14000072` | `b #0x5b323c` | Adreno 830v2 slice geometry gate 5 -> [x19, #0x120c] = 3 slices |

## 3. Bit-Exact Reassembled NP05J PIL & Trustlet Firmwares (`pil_squash.py`)

| Source Split MDT | Output Monolithic ELF | Segments | Size (Bytes) | MBN Hash Verified | SHA-256 |
|---|---|---|---|---|---|
| `adsp.mdt` | `qcadsp8480.mbn` | 50 | 19,326,984 | True | `bebc7a1e47f5c5d0...` |
| `adsp_dtb.mdt` | `adsp_dtbs.elf` | 3 | 163,640 | True | `d51fa9bbece6b638...` |
| `cdsp.mdt` | `qccdsp8480.mbn` | 16 | 3,854,760 | True | `54447f9e2a337a13...` |
| `cdsp_dtb.mdt` | `cdsp_dtbs.elf` | 3 | 36,664 | True | `3bbff97b192cf4c2...` |
| `ipa_fws.mdt` | `ipa_fws.mbn` | 5 | 36,760 | True | `6c7e4d338861d047...` |
| `hdcp1.mdt` | `hdcp1.mbn` | 9 | 69,720 | True | `2ec24d69ca83a9c0...` |
| `hdcp2p2.mdt` | `hdcp2p2.mbn` | 9 | 168,024 | True | `603ec2f18fdd1e6d...` |
| `hdcpsrm.mdt` | `hdcpsrm.mbn` | 9 | 53,336 | True | `c63f593af4473ac2...` |

## 4. Hardware INF & Firmware Adaptations (23 Packages)

| Package | SM8750 / EL1 Adaptations Applied |
|---|---|
| `qcgpio8480_WHQL` | SupportLegacyPDC: 0x1 -> 0x0 (prevents EL2-locked PDC 0x0B210010/0x0B220000 access; paired with GIO0 PDCV=1 + inert CIPR); Stripped 1 invalidated WHQL .cat file(s) & commented CatalogFile= |
| `qcuart8480` | Instance\15 EnableDma: 0x1 -> 0x0 (all 24 GENI UART instances PIO-safe on EL1); Stripped 1 invalidated WHQL .cat file(s) & commented CatalogFile= |
| `qcipcc8480_WHQL` | qcipcc8480.inf: StartType BOOT/SYSTEM -> DEMAND_START (3) (1 service(s)); Stripped 1 invalidated WHQL .cat file(s) & commented CatalogFile= |
| `qcspmi8480_WHQL` | qcspmi8480.inf: StartType BOOT/SYSTEM -> DEMAND_START (3) (1 service(s)); Stripped 1 invalidated WHQL .cat file(s) & commented CatalogFile= |
| `qcpmic8480_WHQL` | qcpmic8480.inf: StartType BOOT/SYSTEM -> DEMAND_START (3) (1 service(s)); Stripped 1 invalidated WHQL .cat file(s) & commented CatalogFile= |
| `qcwlanhmt8480_Enable_WHQL` | Swapped NP05J WCN7861 Peach FW: amss20.bin->wlanfw20.mbn, bdwlan.elf, phy_ucode20.elf, regdb.bin, aux_ucode20.elf, tmel_peach_20.elf; Stripped 1 invalidated WHQL .cat file(s) & commented CatalogFile= |
| `qcbluetooth8480_WHQL` | Swapped NP05J WCN7861 BT FW: brhbtfw20.tlv->hmtbtfw20.tlv, brhbtnv20.bin->hmtnv20.bin (+ native brhbtfw20/10.tlv); Stripped 1 invalidated WHQL .cat file(s) & commented CatalogFile= |
| `qcpil8480_WHQL` | Stripped 1 invalidated WHQL .cat file(s) & commented CatalogFile= |
| `qcpilEXT8480_WHQL` | Added ACPI\VEN_QCOM&DEV_0FFB&SUBSYS_NUBI8750; HypProtectionEnabled: 1 -> 0 (Gunyah EL1); PGCM BaseAddress: 0x87170000 -> 0x9B080000; PGCM Size: 0x0CD90000 -> 0x07800000; GFXSUC: 0x9B09A000 / 0x2000; VENUS: 0x9C300000 / 0x800000; EVA: 0x9CB00000 / 0x700000; CAMERA: 0x9B300000 / 0x800000; CDSP: 0x9D200000 / 0x1900000; CDSP_DTB: 0x9EB00000 / 0x80000; Stripped 1 invalidated WHQL .cat file(s) & commented CatalogFile= |
| `qcsubsys8480` | Stripped 1 invalidated WHQL .cat file(s) & commented CatalogFile= |
| `qcsubsys_ext_adsp8480_4500R_HDCP_WHQL` | Added SUBSYS_NUBI8750 for ADSP; Added SUBSYS_NUBI8750 for PIL ADSP; Added SUBSYS_NUBI8750 for PDSR ADSP; ADSP PIL: 0x9EE00000 / 0x3A80000; ADSP_DTB PIL: 0x9ED80000 / 0x80000; Swapped NP05J squashed qcadsp8480.mbn (19.3 MB), adsp_dtbs.elf (164 KB), 4 JSONs, +77 NP05J ADSP Hexagon modules; Stripped 1 invalidated WHQL .cat file(s) & commented CatalogFile= |
| `qcsubsys_ext_soccp8480` | Added SUBSYS_NUBI8750 for SOCCP; Added SUBSYS_NUBI8750 for PIL SOCCP; SOCCP_BOOT MemoryAddress: 0x88E00000 -> 0x9EC00000; Paired NP05J authentic soccp.mbn (508 KB); Stripped 1 invalidated WHQL .cat file(s) & commented CatalogFile= |
| `qcsubsys_ext_spss8480` | Added SUBSYS_NUBI8750 for SPSS; Added SUBSYS_NUBI8750 for PIL SPSS; SPSS MemoryAddress: 0x88A00000 -> 0x9B0A0000; Paired NP05J authentic spss1p.mbn (1.4 MB) & spu_service.mbn (89 KB); Stripped 1 invalidated WHQL .cat file(s) & commented CatalogFile= |
| `qcacsp_crd8480_fixvoice_WHQL` | Swapped authentic NP05J SM8750 QRD/MTP ACDB calibration (3.22 MB) & QWSP workspaces (945 KB); Stripped 1 invalidated WHQL .cat file(s) & commented CatalogFile= |
| `qcdx8480` | GmemSizePerSlice = 4 MiB (0x400000); GmemSize = 12 MiB (0xC00000, 3x4 MiB); VIDEO/DisableVideo = 1; VIDEO3/DisableVideo = 1; VIDEO2/DisableVideo2 = 1; DISPLAY/DisableExternal = 1 |
| `qcscm8480` | CryptoSmmuVA: 1 -> 0 (EL1 physical/identity mapping; Gunyah-compatible SMC64 ABI preserved); qcscm8480.inf: StartType BOOT/SYSTEM -> DEMAND_START (3) (1 service(s)); Stripped 1 invalidated WHQL .cat file(s) & commented CatalogFile= |
| `qcnspmcdm8480` | Swapped NP05J squashed qccdsp8480.mbn (3.85 MB), cdsp_dtbs.elf (37 KB), cdspr.jsn, +22 NP05J CDSP Hexagon modules; Stripped 1 invalidated WHQL .cat file(s) & commented CatalogFile= |
| `qcsubsys_ext_cdsp8480` | Added ACPI\VEN_QCOM&DEV_0FA6&SUBSYS_NUBI8750; Stripped 1 invalidated WHQL .cat file(s) & commented CatalogFile= |
| `qceva8480` | Swapped authentic NP05J signed vendor.img:/firmware/evass.mbn; Stripped 1 invalidated WHQL .cat file(s) & commented CatalogFile= |
| `qcsp8480` | QFPROM fuse1addr/fuse2addr: 0x361C8214 -> SM8750 0x221C8214; QFPROM fuse3addr: 0x361C8300 -> SM8750 0x221C8300; nvm_app1_addr: 0x84900000 -> SM8750 0x9B280000; nvm_app2_addr: 0x84922000 -> SM8750 0x9B2C0000; Swapped 6 authentic NP05J SPU .sig blobs; Stripped 1 invalidated WHQL .cat file(s) & commented CatalogFile= |
| `qcsecapp_WHQL` | qcsecapp.inf: StartType BOOT/SYSTEM -> DEMAND_START (3) (1 service(s)); Stripped 1 invalidated WHQL .cat file(s) & commented CatalogFile= |
| `QcTrEE8480` | QcTrEE8480.inf: StartType BOOT/SYSTEM -> DEMAND_START (3) (1 service(s)); Stripped 1 invalidated WHQL .cat file(s) & commented CatalogFile= |
| `QcTreeExtQcom8480_hpkey_WHQL` | Swapped 3 bit-exact squashed NP05J HDCP TZ trustlets (hdcp1.mbn, hdcp2p2.mbn, hdcpsrm.mbn); Stripped 1 invalidated WHQL .cat file(s) & commented CatalogFile= |

## 5. Excluded Packages (29 / 127)

| Package | Exclusion Rationale |
|---|---|
| `qcpep.wd8480_Fixabsd_WHQL` | HARD-BLOCKED EL2-FATAL: Issues Glymur RPMh/CESTA/SMC calls trapped by Gunyah EL2 -> replaced by custom WDF Np05jStubPep (with SMEM 0x81D00000 \Callback\DriverQCSMEMIF) |
| `qcpep.wd_ext8480_EEnoiseR_WHQL` | HARD-BLOCKED EL2-FATAL: Stock PEP extension paired with qcpep8480.sys -> replaced by Np05jStubPep |
| `qcppx8480` | HARD-BLOCKED EL2/PEP-CONFLICT: Registers a second Glymur PCIe PEP via PoFxRegisterPlugin (@0x22804) referencing \_SB.PCI0..4 / R0RR..R4RR, conflicting with Np05jStubPep; inbox pci.sys + Np05jPcie0Dxe works directly |
| `qcsyscache8480_WHQL` | HARD-BLOCKED EL2-FATAL: Hardcoded Glymur LLCC MMIO bases in .text (0x21800000@0x51e8, 0x22800000@0x52ec, 0x23800000@0x53f0, 8 MiB x3) + BOOT_START + 4x KeBugCheckEx(0xE0A21000); XBL/AOP already configures SM8750 LLCC |
| `qcice8480_WHQL` | EL2/TZ-LOCKED: UFS Inline Crypto Engine (0x01D88000) is stage-2 protected by Gunyah EL2; UFS 4.0 operates directly via ehstorufs.sys without ICE |
| `BIOS_Update` | HP OEM Laptop BIOS Firmware Update capsule (not applicable to nubia NP05J) |
| `ETD44.2.2.1_WHQL` | Hardware absent: Elan laptop trackpad (NP05J uses Synaptics TCM SPI touch -> custom SynapticsTcmSpi) |
| `QcUsb4Bus8480_WHQL` | Hardware absent: SM8750 NP05J has USB 3.2 Gen 2 + DP 1.4 Alt-Mode (no USB4/Thunderbolt Host Router) |
| `QcUsb4Filter8480_WHQL` | Hardware absent: USB4 filter driver (no USB4 router on SM8750) |
| `qcwlancol8480_Enable_WHQL` | Hardware mismatch: Targets PCI\VEN_17CB&DEV_1112 (QCC2072); NP05J DTB verified WCN7861 DEV_1107 -> uses qcwlanhmt8480 |
| `qcwlancol_ext8480` | Hardware mismatch: Extension for QCC2072 (DEV_1112) |
| `qcwwanpowerdown_WHQL` | Hardware absent: Cellular WWAN 5G modem absent on Wi-Fi-only NP05J tablet |
| `qSarMgr8480_WHQL` | Hardware absent: Cellular/Laptop SAR manager |
| `qsarconfig8480_WHQL` | Hardware absent: HP Laptop SAR config |
| `qcsubsys_ext_oob8480_WHQL` | Hardware absent: Out-of-Band Modem/Enterprise subsystem absent on SM8750 |
| `qcOobWindowsService8480_WHQL` | Hardware absent: Out-of-Band Windows service |
| `HP_OBU_Camera_MEP_Ext_3.0.7.0_WHQL` | HP OEM Windows Studio Effects camera extension (requires HP MIPI-CSI camera graph) |
| `MEP_Extension_QC8480_v3.0.7.0_WHQL` | HP OEM Media Engine Platform camera/audio extension |
| `MEP_QC8480_Audio_v3.0.7.0_WHQL` | HP OEM MEP audio extension |
| `MEP_QC8480_Camera_v3.0.7.0_WHQL` | HP OEM MEP camera extension |
| `qcHumanPresenceSensor8480_WHQL` | Hardware absent: Laptop ToF/HPS camera human presence sensor |
| `QcMptfDevice8480_WHQL` | HP Laptop Dynamic Thermal Framework (NP05J uses custom Np05jThermalPerf for EPSS/TSENS/Fan) |
| `qcqstfconfig8480` | HP Laptop thermal/fan policy config (replaced by Np05jThermalPerf) |
| `qcDCF8480_WHQL` | Hardware absent: HP Laptop Display Control Framework |
| `ppte.wd8480` | HP Laptop Platform Power/Thermal Telemetry extension (tied to qcpep8480) |
| `qcconnectionsecurity8480_WHQL` | HP Laptop WWAN/WLAN Enterprise connection security policy |
| `qcqdss8480_WHQL` | EL2-TRAPPED DEBUG: CoreSight QDSS trace hardware locked by Gunyah EL2 |
| `qcrdbg8480_WHQL` | EL2-TRAPPED DEBUG: Remote subsystem debug trap |
| `qcsbod8480` | EL2-TRAPPED DEBUG: System bus on-demand debug monitor |
