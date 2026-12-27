# AGENTS.md — NP05J Windows-on-ARM (SM8750 EL1)

โปรเจกต์พอร์ต **Windows 11 ARM64 (Build 26300)** ลงเครื่อง **nubia REDMAGIC Astra (NP05J)** — Qualcomm **SM8750P** ("Sun"/"Pakala"),
Oryon Gen 2 ×8 (3.53/4.32 GHz), Adreno 830v2 (`0x44050001`), จอ HX8874 Dual-DSI 2400×1504 @165Hz, UFS 4.0 (4Kn), RAM 24 GB.
Windows รันที่ **EL1 ใต้ Gunyah hypervisor (EL2) + QTEE** — นี่คือข้อจำกัดหลักที่กำหนดเกือบทุกการตัดสินใจในโปรเจกต์

ไดรเวอร์ Windows ส่วนใหญ่ **พอร์ตมาจาก HP SC8480XP (Snapdragon X2 Elite / "Glymur", แพ็กเกจ `sp171771.exe`)**
ด้วยการแพตช์ไบนารี ARM64 + แก้ INF + เซ็นใหม่แบบ dual-hash CatalogVersion 2.0 ด้วย test-cert ของโปรเจกต์ ส่วนที่ไม่มีของ Qualcomm ใช้ได้จะเขียนเอง (`windows-drivers/`)

**สถานะฮาร์ดแวร์ล่าสุด (11 ธ.ค. 2026 — Stage 5 Verified):**
- ✅ **ใช้งานจริงแล้วบน Stage 5**: Adreno 830v2 GPU (`qcdx8480` w/ IFPC/Slumber), 165Hz OLED + Touch 240Hz (`SynapticsTcmSpi`), Wi-Fi 7 WCN7861 Peach (`qcwlancol8480`), Bluetooth 5.4 Peach @ 3.2 Mbps HSUART14 (`qcbluetooth8480`), Dual TFA9874 Audio + Dual Mics + ZTE SilkWarm ACX tuning + right-channel phase fix (`qcaucd8480`/`Np05jRgbLed`), USB-C PD 56W+/DRP/Battery (`FULL_ADSP`), Fan/Thermal (`Np05jThermalPerf`), RGB, Dual Haptics (`Np05jHaptics`), Dual Hall/Buttons (`Np05jButtonsHall`), **Auto-Rotate & Full ADSP Sensors** (`Np05jSmmu500`, `qcSenD8480`, `qcSensors8480`, `qcSensorsConfigCrd8480` w/ `sns_device_orient.json`).
- 🔬 **กำลังทำอยู่ (Track B)**: Hexagon V79 NPU / CDSP (`QCOM0FA6` `CDSS` + `QCOM0FF0` `NSP0` + `libcdsprpc.dll`) — ทดสอบ via UEFI Fastboot RAM-only (`fastboot boot boot-np05j-s5-cdsp-lab*.img`); safe flashed `boot_a` ปัจจุบันคือ `boot-np05j-s5-sensors.img`.

---

## โครงสร้าง (root = `/home/antigravity/np05j-woa`, ไม่ใช่ git repo)

| Path | คืออะไร | แก้ได้? |
|---|---|---|
| `Mu-Silicium/` | Project-Silicium UEFI (EDK2/Mu) — git repo ของ upstream พร้อมแก้ไขเฉพาะ NP05J | ✅ เฉพาะส่วน NP05J |
| `Mu-Silicium/Platforms/ZTE/np05jPkg/` | แพ็กเกจ platform ของ NP05J (`np05j.dsc/.fdf`, `MemoryMapLib`, `ConfigurationMapLib`, DXE เอง `Np05j*Dxe`, `Np05jFastbootApp`) | ✅ |
| `Mu-Silicium/Silicium-ACPI/Silicon/Qualcomm/Pakala/` | ตาราง ACPI แบบ `.aslc` (FADT/MADT/GTDT/PPTT/DBG2/MCFG/IORT) + `AcpiBuildConfig.h` (generated) | ✅ ผ่าน `build_acpi.py` |
| `Mu-Silicium/Silicium-ACPI/Platforms/ZTE/np05j/` | `DSDT.asl` แบบ staged (Stage 0–6) | ✅ |
| `Mu-Silicium/Binaries/np05j/` | DXE ของ Qualcomm ที่แพตช์แล้ว (สร้างโดย `tools/dxe_patcher`) | ⚠️ generated |
| `Mu-Silicium/Silicon/...` (ไฟล์ `M` ใน `git status`) | แพตช์ upstream: `ErrataPatchesLib/ShellCode.h` (KEP), `KernelErrataPatcherLib/Winload.c`, `IortDtDxe`, `BootManagerLib`, `FrameBufferSerialPortLib` | ⚠️ ระวังมาก |
| `windows-drivers/` | ไดรเวอร์ custom (`Np05jStubPep`, `SynapticsTcmSpi`, `Np05jThermalPerf`, `Np05jAudioAmp`, `Np05jAudioDspApo`, `Np05jRgbLed`, `Np05jHaptics`, `Np05jButtonsHall`, `Np05jDisplayCtrl`, `Np05jChargeBypass`, `Np05jSmmu500`, `Np05jSmmuv2`, `Np05jIddDisplay`, `Np05jControlCenter`) | ✅ |
| `windows-drivers/Common/` | header ใช้ร่วม (`Np05jHwBus.h`, `Np05jDisplayIoctl.h`), MSVC shim สำหรับ clang-cl, `arm64_chkstk.S` | ✅ |
| `tools/` | Python/PowerShell build, patch, port, verify, package (ดูตารางด้านล่าง) | ✅ |
| `tools/patchkit/manifests/*.json` | สเปกแพตช์ไบนารี fail-closed สำหรับ vendor `.sys` | ✅ |
| `docs/` | รายงานวิเคราะห์ + release notes + runbook | ✅ |
| `extracted/` | ไฟล์ vendor ต้นทาง (OTA images, DTB/DTBO, uefi_fv, HP sp171771, 8380/8480 CRD, WDK NuGet, Win11 ESD) — **7.6 GB** | ❌ input อ่านอย่างเดียว |
| `Qualcomm-Reference-Drivers/` | WOA-Project reference drivers (8380_CRD) — **20 GB** | ❌ อ่านอย่างเดียว |
| `out/` | build artifacts: `release/`, `np05j_driver_staging/Stage1..6`, `np05j_desktop_driver_pack_work/`, `patchkit_built/`, `testsign_certs/`, `custom_wdf_build/` | ⚠️ generated |
| `scratch/` | งานชั่วคราว | — |

> **ห้าม** `find`/`grep -r` ทั้ง root แบบไม่จำกัด — `extracted/`, `out/`, `Qualcomm-Reference-Drivers/` รวม ~50 GB ให้ระบุ path ย่อยเสมอ และ exclude `__MACOSX/`

---

## สถาปัตยกรรมและ ACPI Stages

```
fastboot boot boot-np05j*.img   (Android boot v4 + BootShim → Mu-Silicium UEFI FD @ 0xA7100000, 3 MiB)
  └─ UEFI DXE: Qualcomm DXE (Binaries/np05j) + Np05j*Dxe (PCIe0 / GpuPrep / FanInit / UsbCTypeC [ADSP] / CpuPerf / TouchInit / Fastboot)
  └─ ACPI: DSDT staged (Stage 0..6) + FADT/MADT/GTDT/IORT (.aslc)
  └─ KernelErrataPatcher (Winload.c + ShellCode.h) → ntoskrnl บน Oryon/Gunyah EL1
Windows 11 ARM64 (testsigning on, hypervisorlaunchtype off)
  └─ Driver pack Stage 1..6 (out/np05j_driver_staging + out/np05j_desktop_driver_pack_work)
```

| Stage | เพิ่มอะไร |
|---|---|
| 0 | Minimal safe: CPU + GIC + Timer + `PEP0` + `UFS0` + `USB0` + GOP (ไม่มี ITS/QTMR/GPU/PCI/TREE) |
| 1 | CPU×8, `UFS0`, `USB0`, `UAR0`, `PEP0`→`Np05jStubPep`, `IPCC` (`0x00406000`, GSIV 261), `RPEN`, `GLNK` |
| 2 | `GIO0` TLMM (`_DSM`), `SPI4`+`TP00` touch (`SYNA8874`), `THRM` (`NUBI0501`), `RGBL` (`NUBI0502`), `HAPT` (`NUBI0503`), `BTNS` (`NUBI0504`) |
| 3 | `PCI0` (PCIe0 → WCN7861 Wi-Fi 7 `0x110E`), `BTH0` Bluetooth (`QCC2072`/`QCOM0FBE` HSUART14) |
| 4 | `I2C3` + TFA9874 amps (`NUBI0507`), `ADSS` (`QCOM0F1B` ADSP), LPASS/Audio (`qcaucd8480`), GLink/PMIC GLink (`lpass`), Battery |
| 5 | `GPU0` Adreno 830v2 (`QCOM0F36`), `SENS`/`SENN`/`SEND` (ADSP Sensors `QCOM1047`/`1006`/`1048`), `CDSS` (`QCOM0FA6`), `NSP0` (`QCOM0FF0`) |
| 6 | Opt-in experimental: `SCM0`/`TREE`/`PIL0` (`SMC #0`), EVA (`NUBI...`/QCOM) — ห้ามเปิดใน Stage 1–5 |

---

## กฎเหล็ก (EL1 / Gunyah / ความปลอดภัยของเครื่อง)

ละเมิดข้อใดข้อหนึ่ง = BSOD (`0x14E`/`0x14F`/`0x7B`/`0xFC`), hang ตั้งแต่บูต, ZTE RAMDUMP หรือเสี่ยงเครื่องเสีย ถ้างานต้องแตะเรื่องเหล่านี้ **ให้หยุดและถามผู้ใช้ก่อน**:

1. **ห้าม `fastboot flash boot` ของที่ยังไม่ผ่านการทดสอบ** — ใช้ `fastboot boot <img>` (RAM-only) เสมอ จนกว่าผู้ใช้สั่งหรือผ่านการยืนยันบน Windows แล้ว 100% (safe `boot_a` ปัจจุบัน: `boot-np05j-s5-sensors.img`).
2. **ห้ามแตะพาร์ทิชัน Android/firmware** (LUN0–5) และคอยเช็กว่า **Disk 4 (UFS) บน Windows อยู่ที่ `IsReadOnly=True, IsOffline=True`** เสมอหลังตรวจ/ดีบัก; อย่ารันคำสั่ง flash/partition เอง
3. **ห้ามใช้ stock `qcpep8480` / `qcppx8480` / `qcsyscache8480`** — ใช้ `Np05jStubPep` (`ACPI\QCOM0F17`) ตัวเดียว (`qcppx` ชน PEP, `qcsyscache` ฝัง PA LLCC ของ Glymur).
4. **ห้าม `qcscm*` / `QcTrEE8480` / `Device (TREE)` ใน Stage 1–5** — ยิง `SMC #0` ตรงไป EL2/TZ; Stage 6 เท่านั้น
5. **GICv3 ITS และ MMIO QTMR ปิดเป็นค่าเริ่มต้น** (`build_acpi.py` default) — เปิดแล้ว Gunyah hang
6. **ห้ามเปิด S0ix/Modern Standby (FACP bit 21) โดยไม่มี PEP ที่รองรับ** → BSOD `0x14F`; ใช้ `--s0ix` เฉพาะ image ที่รองรับ
7. **ต้อง `hypervisorlaunchtype off` + `testsigning on`** ใน BCD (Hyper-V `HVC` บน EL1 = BSOD)
8. **GPIO ที่ TZ จอง: 40, 41, 42, 43, 74** — ห้ามเข้าถึงทั้งใน ACPI, UEFI และ Windows drivers
9. **Display: ใช้ native patched `DisplayDxe` เท่านั้น** (ไม่มี `SimpleFbDxe`), `EnableDisplayThread = 0`
10. **Firmware/Tuning ต้องเป็นของ NP05J แท้** (`adsp.*`, `cdsp.*`, `gen80000_zap.mbn`, `peach/amss.bin`, `brhbtfw20.tlv`, `tfa98xx.cnt`, NP05J sensor JSONs + `sns_device_orient.json`) ห้ามใช้ของ Glymur
11. **KEP ShellCode / Winload**: ห้ามเพิ่ม `dc cvau`/`ic ialluis`, ห้ามแตะ `HvlEnlightenProcessor` หรือ opcode table ของ `ntoskrnl`
12. **MemoryMapLib**: ห้าม Conv/BsData ทับ reserved-memory — รัน `tools/verify_memory_map.py` ทุกครั้งที่แก้
13. **การเซ็น**: test-cert backdated **2015–2045** (`out/testsign_certs/`), timestamp `-st 1704067200` (2024-01-01) — ห้ามสร้าง cert ใหม่ด้วยวันที่ปัจจุบัน (`ci.dll` ปฏิเสธ = Code 52)
14. **แพ็กเกจที่แก้ INF/SYS/FW ต้องลบ `.cat` WHQL เก่า** และสร้าง CatalogVersion 2.0 ใหม่ (`tools/qcdx8480_analyzer/build_cat_v2.py`) แล้วตรวจด้วย `osslsigncode verify -catalog`
15. **ห้ามแก้ไฟล์ใน `extracted/`** — เป็น pristine input ที่ patchkit ตรวจ SHA-256; มี backup ใน `extracted/backups/`
16. **ขอบเขต AOSS MSGRAM XPU**: `0x0C300000` (`aop_apps`) เป็นของ HLOS อ่านเขียนได้; **ห้ามอ่าน `0x0C330000` (`aop_cdsp`) หรือ `0x0C340000` (`aop_adsp`)** จาก APSS/UEFI (โดน XPU Synchronous Abort ทันที)
17. **SM8750 FastRPC SMMU `SID_POS`**: SM8750 ใช้ `lsl #32` ไม่ใช่ SC8480XP `lsl #56` (`qcadsprpc8480.sys` และ `qcnspmcdm8480.sys` @ `0x14004159c`), และ `FastRPCCDSPAridBase` ของ CDSP คือ `0x18030000` (ไม่ใช่ `0x17030000`)
18. **UEFI `FVMAIN` ใกล้เต็ม (~99%)**: build DEBUG มีพื้นที่เหลือ ~1–4 KB — เพิ่มโค้ดใน `Np05jFastbootDxe.c` ให้กระชับ หรือขยายขนาดอย่างระมัดระวังใน `np05j.fdf`

---

## Tools หลัก (`tools/`)

| งาน | สคริปต์หลัก |
|---|---|
| ACPI (stage, verify) | `tools/build_acpi.py --stage N [--s0ix] [--verify-all]` |
| UEFI image | `build_uefi.py -d np05j -r RELEASE\|DEBUG` (cwd `Mu-Silicium/`) → `Mu-np05j.img` |
| Memory map check | `tools/verify_memory_map.py` |
| Patch Qualcomm DXE | `tools/dxe_patcher/patch_np05j_dxes.py --verify` (`docs/np05j_dxe_patch_report.md`) |
| Custom WDF drivers | `tools/build_custom_wdf_linux.py`, `tools/build_smmuv2_export.py`, `tools/build_audio_dsp_apo.py` |
| Vendor `.sys` binary patches | `tools/patchkit/np05j_patchkit.py --apply-all\|--verify-all`, `tools/patch_qcwlan_peach.py`, `tools/build_bt_v20.py`, `tools/patch_audio_sm8750.py` |
| GPU (`qcdx8480`) | `tools/qcdx8480_analyzer/*`, `tools/build_gpu_production_hotfix.py`, `tools/build_gpu_code31_hotfix.py` |
| Sensors / NPU / UCSI / Opt | `tools/build_sensors_npu_v1.py`, `tools/build_npu_sensors_diag.py`, `tools/build_ucsi_fix_v208.py`, `tools/build_opt_v210.py` |
| Wi-Fi 7 / BT / Audio Recovery | `tools/build_wifi7_peach_zip.py`, `tools/build_bluetooth_peach_pack.py`, `tools/build_audio_recover_v2.py` |
| พอร์ต SC8480 → SM8750 | `tools/sc8480_porter/port_all_sc8480_to_sm8750.py`, `tools/sc8480_porter/verify_full_port.py` (14 gates), `tools/sc8480_porter/pil_squash.py` |
| Driver pack / release | `tools/build_desktop_driver_pack_7z.py`, `tools/build_perf_gpu_hotfix.py`, `tools/build_release_bundles.py`, `tools/serve_release.py` |
| Windows disk images & offline | `tools/build_fastboot_images_linux.py`, `tools/rebuild_win_img_full_patch.py`, `tools/raw2simg.py`, `tools/gen_winpe_reg_files.py`, `tools/prep_win11_offline.ps1` |

Toolchain: Ubuntu, `clang`/`lld` (`clang-cl`, `lld-link`), `iasl`, `dtc`, `osslsigncode`, `wimlib`, `qemu-system-aarch64`, Python 3.12 + `pefile`/`capstone`/`pyelftools`. WDK/SDK `10.0.28000` อยู่ที่ `extracted/wdk_nuget/`.

---

## แนวปฏิบัติในการทำงาน

- **Skills ของโปรเจกต์ (8 skills) อยู่ที่ `.agents/skills/`** (โหลดอัตโนมัติจาก `/home/antigravity` ผ่าน `skills.json`):
  `np05j-uefi-acpi-build`, `np05j-uefi-tools-docs-build`, `np05j-custom-driver-build`, `np05j-binary-patch`, `np05j-driver-pack-release`, `np05j-windows-image`, `np05j-bsod-triage`, `np05j-dsp-live-debug` — เปิดอ่าน `SKILL.md` ที่ตรงกับงานก่อนลงมือเสมอ
- **Verify ทุกครั้ง**: รัน verify/assert และอ่านผลจริง อย่ารายงานว่า "ผ่าน" ถ้าไม่ได้รัน (รวมถึง `osslsigncode verify -catalog` สำหรับแพ็กเกจไดรเวอร์)
- **การแพตช์ไบนารี**: ระบุ RVA + file offset + `expect_hex` + Capstone disasm ก่อน/หลังเสมอ; fail-closed; อัปเดต PE CheckSum; patch แบบ equal-length ใน section เดิมหรือ verified `.text` slack เท่านั้น
- **ข้อเท็จจริงของฮาร์ดแวร์**: ต้องอ้างอิงจาก DTB/DTS ใน `extracted/` หรือ binary disassembly / live hardware probe — อย่าเดา
- **เวอร์ชันและ Release**: ใช้รูปแบบ `vYYMM.DD`; อัปเดต `out/release/SHA256SUMS.txt` และ `docs/RELEASE_NOTES.md`; งานยาว (UEFI build, QEMU WinPE, 7z) ให้รัน background; ตอบผู้ใช้เป็นภาษาไทยกระชับ พร้อมลิงก์ `file://` ที่คลิกได้
