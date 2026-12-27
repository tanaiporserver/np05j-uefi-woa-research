# เอกสารออกแบบสถาปัตยกรรมและคู่มือวิศวกรรม: `stock_fw_image` (ZTE NP05J / SM8750) -> `ACPI` -> `Mu-Silicium` -> `SM8750 Reconstructed Driver Source Tree`

> **ขอบเขตและสถานะหลักฐาน (Evidence Scope)**  
> เอกสารฉบับนี้สร้างจากหลักฐานที่สกัดและตรวจสอบโดยตรงจากอิมเมจเฟิร์มแวร์ EDL ต้นฉบับ (`3Pro_9008/images/`), ต้นแบบโค้ด [`Mu-Silicium`](https://github.com/Project-Silicium/Mu-Silicium) / [`Silicium-ACPI`](https://github.com/Project-Silicium/Silicium-ACPI) และซอร์สโค้ดไดรเวอร์ที่ Decompile/Reconstruct ครบ 127 แพ็กเกจใน `sc8480_org_src/` โดยข้อมูล Physical Address, IRQ/GSIV, StreamID, UEFI FV/Config และ Driver Delta ทั้งหมดอ้างอิงจากไฟล์ที่สกัดแล้วใน `sm8750_np05j_analysis/`

---

## บทสรุปผู้บริหาร (Executive Architecture Overview)

เป้าหมายของระบบคือการพอร์ต Windows on ARM (`SM8750` / `Pakala` / `SunP`) บนแท็บเล็ต **ZTE / Nubia RedMagic Gaming Tablet 3 Pro (`NP05J`)** โดยเชื่อมท่อข้อมูล 4 ขั้นตอนแบบตรวจสอบย้อนกลับได้ 100%:

1. **Stage 1 (`stock_fw_image` Extraction):** สกัดโครงสร้าง GPT/UFS LUN0–LUN5, `uefi.img` (Outer FV + Dual-LZMA Inner FVs + Panel XMLs), `xbl_config.img` (UEFI MemoryMap / RegisterMap / ConfigParams / IORT / PIL), `vendor_boot.img` (`sunp_v2_soc.dtb`) และ `dtbo.img` (`DTBO[35]`) ออกมาเป็น JSON/DTS ที่อ่านได้ด้วยเครื่องจักร ผ่านสคริปต์ `analyze_stock_fw_3pro.py`
2. **Stage 2 (`Silicium-ACPI` Generation):** แปลง Device Tree ที่ Merge แล้ว (`sunp_v2_soc.dts` + `np05j_dtbo35_sunp_qrd_hdk.dts` + `xbl_pakala_1.dts`) ให้เป็น Static ACPI Tables (`MADT`, `GTDT`, `IORT`, `MCFG`, `DBG2`, `SPMI`, `PPTT`, `BGRT`, `CSRT`) และ `DSDT_np05j.asl` ที่มี Hardware ID (`ACPI\QCOM*`, `ACPI\VEN_QCOM&DEV_*`) ตรงกับฝั่ง Windows INF
3. **Stage 3 (`Mu-Silicium` Platform Bring-Up):** ประกอบแพลตฟอร์ม EDK2 ใหม่ **`Platforms/ZTE/np05jPkg`** ทับบน **`Silicon/Qualcomm/PakalaPkg`** โดยนำ MemoryMap 27 โซน + MMIO 14 โซน + `/sw/uefi/int_param` 42 ค่าจาก `xbl_pakala_1.dts` และ Panel `HX8874` + ไดรเวอร์ DXE จาก `uefi.img` มาใช้บูต `bootmgfw.efi`
4. **Stage 4 (`sc8480_org_src` SM8750 Porting):** แก้ไข Physical Address, Register Layout, Clock/PEP/GIC/TLMM/IORT/GPU Deltas จาก SC8480 (`Glymur`) ไปเป็น SM8750 (`Pakala`) บนฐานโค้ด C ใน `Driver/` พร้อมใช้ `modem.img` / `dsp.img` / PIL blobs จาก Stock Firmware

```mermaid
flowchart TD
    A["Stock EDL Firmware (3Pro_9008/images, 102 files, LUN0-5)"] --> B["Stage 1: analyze_stock_fw_3pro.py"]
    B --> B1["uefi_fv_analysis.json (2 LZMA FVs, 182 modules, 12 ZTE Panel XMLs)"]
    B --> B2["xbl_uefi_config_extracted.json (xbl_pakala_1.dts: 27 DDR, 14 MMIO, 25 IORT nodes)"]
    B --> B3["sm8750_np05j_hw_map.json (sunp_v2_soc + DTBO 35 merged: 98 frags, 92 periphs)"]

    B1 --> C["Stage 2: Silicium-ACPI Generator"]
    B2 --> C
    B3 --> C
    C --> C1["Static Tables: MADT, GTDT, IORT, MCFG, DBG2"]
    C --> C2["Platforms/ZTE/np05j/DSDT_np05j.asl + AcpiTables.inf"]

    B1 --> D["Stage 3: Project-Silicium/Mu-Silicium"]
    B2 --> D
    C1 --> D
    C2 --> D
    D --> D1["Silicon/Qualcomm/PakalaPkg (PlatformSecLib, IortDtDxe, GICv3 PCDs)"]
    D --> D2["Platforms/ZTE/np05jPkg (np05j.dsc/.fdf, MemoryMapLib.c, ConfigurationMapLib.c)"]

    C2 --> E["Stage 4: sc8480_org_src Driver Tree"]
    D2 --> E
    A --> E2["Stock PIL/DSP Blobs (modem_a, dsp_a, bluetooth_a, adsp/cdsp/spss)"]
    E --> E1["Reconstructed WDK C + _sm8750.inf (qcpep, qcdx, qcgpio, qci2c, qcspi, qcwlanhmt)"]
    E2 --> E1
```

---

## 1. ข้อมูลจำเพาะฮาร์ดแวร์เป้าหมาย: ZTE NP05J (`SM8750` / `SunP`)

| คุณสมบัติ | ค่าที่ตรวจพบจริง | หลักฐานอ้างอิง |
| :--- | :--- | :--- |
| **รุ่น / รหัสบอร์ด OEM** | ZTE / Nubia `NP05J` (RedMagic Gaming Tablet 3 Pro), `nubia`, `zte`, `zte_variantflag` | `edl_config.json`, `ztecfg.img`, `abl.img` (`ZTE`, `ZTE1`) |
| **EDL Firehose Programmer** | `devprg_NP05J.melf` (`NP05J_unlock/devprg`) | `edl_config.json` |
| **SoC Base DTB** | `sunp_v2_soc.dtb` (`qcom,msm-id = <0x27f 0x20000>`, 550,850 B); มี `sun_v2_soc.dtb` (`0x26a 0x20000`, 555,129 B) ร่วมใน `vendor_boot.img` | `sunp_v2_soc.dts` |
| **Board DTBO** | **`DTBO[35]`**: `qcom,board-id = <0x1001f 0x0>`, model `Qualcomm Technologies, Inc. SunP QRD HDK` (`qcom,sunp-hdk`), 458,267 B | `np05j_dtbo35_sunp_qrd_hdk.dts` |
| **CPU Topology (8 Cores / 2 Clusters)** | Cluster 0 (6 cores): MPIDR `0x0..0x500`; Cluster 1 (2 Prime cores): MPIDR `0x10000`, `0x10100` | `sunp_v2_soc.dts`, `xbl_pakala_1.dts` (`NumCpus=8`, `NumActiveCores=8`, `EarlyInitCoreCnt=2`) |
| **GICv3 & Arch Timer** | `GICD = 0x16000000 (0x10000)`, `GICR = 0x16080000 (0x200000, stride 0x40000)`, `GIC_ITS = 0x16040000 (0x20000)`, Maint PPI `9` (`GSIV 25`); Timer `19.2 MHz` (`0x124f800`), PPIs `13/14/11/10` (`GSIV 29/30/27/26`) | `sunp_v2_soc.dts` + `PakalaPkg.dsc.inc` |
| **Active Display Panel** | `dsi_himax_hx8874_9p06_dsc_cmd` (`HX8874 TM` Dual-DSI Video/CMD DSC 1.1, `2400x1504`, 4-lane `DSIChannelId=2`, bitclk `682683488 Hz`) | `Panel_zte_himax_hx8874_9p06_dsc_cmd.xml` |
| **PMIC Suite (SPMI0)** | `pmk8550@0`, `pm8550@1`, `pm8550ve@3`, `pmih010x@7`, `pm8010@c`, `pm8010@d` (+ `pm8550vs`) | `xbl_pakala_0.dts`, `np05j_dtbo35_sunp_qrd_hdk.dts` |

---

## 2. Stage 1: การสกัดและวิเคราะห์ `stock_fw_image`

### 2.1 โครงสร้าง UFS LUN0–LUN5 (`rawprogram0..5.xml`, Sector 4096 B)

| LUN | พาร์ติชันสำคัญที่ตรวจพบ | บทบาทต่อ Windows on ARM & Mu-Silicium |
| :--- | :--- | :--- |
| **LUN0** | `misc.img`, `super`, `vbmeta_system_{a,b}`, `userdata` | พื้นที่เก็บ OS Linux เดิม / Target Dual-Boot ESP & NTFS บน Windows |
| **LUN1 / LUN2** | `xbl_{a,b}`, `xbl_config_{a,b}`, `apdp`, `apdpb` | **XBL Core + `xbl_config.img`**: เก็บ `XBL_FDT[0..6]` รวมถึง `xbl_pakala_1.dts` (UEFI MemoryMap / IORT / PIL) และ `XBL_FDT[4]` (USB Redriver ONSEMI / WCD9390) |
| **LUN3 / LUN5** | GPT Headers เท่านั้น | ไม่ต้องดึงไบนารี แต่ต้องคง Partition Table ไว้เพื่อความเข้ากันได้กับ XBL/TZ |
| **LUN4** | `uefi_a`, `aop_a`, `aop_config_a`, `tz_a`, `hyp_a`, `modem_a` (350 MiB FAT), `bluetooth_a` (8 MiB FAT), `abl_a`, `dsp_a` (64 MiB ext4), `keymaster_a`, `spuservice_a`, `boot_a`, `devcfg_a`, `qupfw_a`, `vbmeta_a`, `dtbo_a` (24 MiB), `uefisecapp_a`, `imagefv_a`, `shrm_a`, `cpucp_a` | **หัวใจของ Bring-up**: `uefi_a` เก็บ UEFI FVs/DXEs, `dtbo_a` เก็บ Overlay บอร์ด, `qupfw_a`/`tz_a`/`hyp_a` ห้ามเขียนทับโดยไม่มี Sign, `modem_a`/`dsp_a`/`bluetooth_a` เก็บเฟิร์มแวร์ PIL/DSP |

### 2.2 การค้นพบสำคัญใน `uefi.img` (5,242,880 B ELF64)

- `PH[1]` โหลดจาก `offset=0x1000` ไปที่ Physical Address **`0xA7000000`** (`filesz=0x2a8000`)
- **Outer FV (`Sec.efi`):** มีโมดูล `Sec.efi` (`GUID 8af09f13-...`, TE 307,404 B) และไฟล์ `uefiplat.cfg` (`GUID dde58710-...`)
- **การย้าย Config สู่ Device Tree:** ทั้ง `uefiplat.cfg` และ `uefipil.cfg` ใน SM8750 stock ระบุตรงกันว่า **"moved to device tree"** — ย้ายตาราง MemoryMap, RegisterMap, ConfigParams และ PIL CFG ไปอยู่ใน `xbl_config.img` (`XBL_FDT[1]` = `xbl_pakala_1.dts`)
- **Dual-LZMA Inner FVs:** `FV1 (9e21fd93-...)` (`4,255,752 B`, `65` โมดูล) + `FV2 (d14c51ed-...)` (`3,305,480 B`, `117` โมดูล) รวม **182 โมดูล (106 PE32/TE)** และไฟล์พาเนลจอ **`Panel_zte_*.xml` ทั้ง 12 ไฟล์**

---

## 3. Stage 2: กฎการแปลง Device Tree -> Windows on ARM ACPI (`Silicium-ACPI`)

- `GIC_SPI`: `GSIV = spi + 32`
- `GIC_PPI`: `GSIV = ppi + 16` (Arch Timer PPIs `13/14/11/10` -> `29/30/27/26`; GIC Maint PPI `9` -> `25`)
- Static Tables: `MADT`, `GTDT`, `IORT`, `MCFG` (`0x40100000` / `0x40000000`), `DBG2` (`0x00A9C000` / KD-USB `0x0A600000`), `PPTT` (6+2 cores + LLCC), `BGRT` (`Display_Reserved 0xFC800000+0x2B00000`), `CSRT` (ไม่ใส่ APSS Watchdog ใน HLOS หาก TZ/Gunyah บล็อก)

---

## 4. Stage 3 & Stage 4: `Mu-Silicium` (`Platforms/ZTE/np05jPkg`) & `sc8480_org_src` SM8750 Delta Matrix

- **MemoryMapLib.c:** 27 DDR regions + 14 MMIO regions ตรงกับ `xbl_pakala_1.dts` 1:1
- **ConfigurationMapLib.c:** `NumCpus=8`, `NumActiveCores=8`, `EarlyInitCoreCnt=2`, `SecPagePoolCount=0x1800`, `SharedIMEMBaseAddr=0x14680000`, `DloadCookieAddr=0x01FD9000`, `EnableUfsIOC=1`, `UfsSmmuConfigForOtherBootDev=1`
- **SC8480 -> SM8750 Deltas:**
  - `qcpep`: RPMH RSC `0x17000000 -> 0x16500000` (`apps_rsc DRV 2 @ 0x16520000`), AOP `0x81E00000 -> 0x81C00000`, CMD-DB `0x81C60000`, QMP `0x0C300000`, PDC `0x0B220000`, TLMM `0x0F000000`
  - `qcdx`: KGSL `0x03D00000`, RSCC `0x03D50000`, SMMU `0x03DA0000`, MDSS `0x0AE00000`
  - `qcglink`: SMEM v12 `0x81D00000 (0x200000)`
  - `qcspmi`: Multi-BAR (`0x0C400000`, `0x0C42D000`, `0x0C440000`, `0x0C4C0000`, `0x0C500000`)
  - `qcipcc`: `0x00406000` (GSIV 261) + `0x00443000` (GSIV 262)
  - `qcgpio`: TLMM `0x0F000000` (GSIV 240) + `_DSM` `{921b0fd4-567c-43a0-bb14-2648f7b2a18c}`
  - `UFS0`: `0x01D84000`, ICE `0x01D88000` (TZ-locked), PHY `0x01D80000`, GSIV 297
  - `PCI0/WLAN`: Peach (`WCN7851/WCN7861`), `BT_EN` + shared rails `smpd4/smpf5/ldof2/ldof3`
  - **NP05J OEM Peripherals:** `nb_fan` (`PM8550 0xEB00/0xEF00`, GPIO `0xB7`), Dual Haptics `aw8693x` (`I2C4 0x5A/0x5B`), Touch `synaptics_tcm` (`SPI4`), SmartPA `tfa98xx` (`I2C3 0x34/0x35`), Goodix FP
  - **PIL Proxy Votes:** ADSP (`vdd_lpi_mx`, `vdd_lpi_cx`), Modem (`vdd_mx`, `vdd_cx`, `vdd_mxc`), CDSP (`vdd_mx`, `vdd_cx`, `vdd_mxc`, `vdd_nsp`, `vdd_nsp2`)
