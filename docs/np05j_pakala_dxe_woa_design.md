# NP05J บน Gunyah EL2 — เทียบ Pakala กับ stock และออกแบบ DXE สำหรับ Windows on ARM

15 ธันวาคม 2026 · วิเคราะห์แบบอ่านอย่างเดียว · อิมเมจที่ตรวจคือ Stage 5 opt-v28 บนดิสก์ ไม่ทราบรุ่นที่บูตอยู่บนแท็บเล็ต

**ข้อเสนอหลัก** คง Windows ที่ EL1 ใต้ Gunyah EL2 ใช้ stock NP05J เป็นฐานฮาร์ดแวร์และใช้ซอร์ส Pakala 00072 ตรวจลำดับงานและโปรโตคอล แก้ความน่าเชื่อถือของสถานะ CDSP กับการส่งต่อ GLink/ACPI ก่อนเพิ่ม DXE ใหม่ การยืนยันบนเครื่องจริงยังค้างอยู่ทั้งเงื่อนไข EL2 และการประมวลผล V79

**ปัญหาที่ทำซ้ำได้** เมื่อ SMEM 94 หายไป v28 DEBUG ยังแสดง `NPU ready in 1500ms` และเมื่อมี header แต่จำนวนรายการที่ valid เป็นศูนย์ก็แสดง `NPU ready in 0ms` ตัวตรวจ QEMU ตัดสินว่าล้มเหลวทั้งคู่ จึงยังใช้ข้อความนี้อนุมัติรุ่นไม่ได้

[ตารางจับคู่ 156 GUID](np05j_pakala_dxe_matrix.csv) · [ตัวตรวจตาราง](../tools/dxe_patcher/audit_pakala_handoff.py) · [ตัวทดสอบ CDSP](../tools/dxe_patcher/check_v28_cdsp.py) · [ผลจำลอง](../scratch/pakala_rea/sim/check_v28.log) · [หลักฐาน REA](#หลักฐานและการตรวจซ้ำ)

## 1. ระบุรุ่นก่อนเทียบ

| สิ่งที่ตรวจ | หลักฐาน | ใช้ตัดสินอะไรได้ |
|---|---|---|
| [boot_images.zip](../scratch/pakala_rea/boot_images.zip) ของผู้ใช้ | [qc_version.c บรรทัด 17](../scratch/pakala_rea/user_src/boot_images/boot/QcomPkg/Library/ImageVersionLib/qc_version.c#L17) ให้ `BOOT.MXF.2.5.1-00072-PAKALA-1` | ใช้อ่านชนิดข้อมูล ลำดับโค้ดและการเลือกไลบรารี ไม่มีหลักฐานว่าใช้คอมไพล์ stock |
| NP05J [uefi.img](../extracted/images/uefi.img) และ xbl.img | `BOOT.MXF.2.5.1-00040.1-PAKALA-1.82720.18` พบฟิลด์ QC_IMAGE_VERSION_STRING ใน UEFI ที่ 0x396f4 เริ่ม FV ที่ 0x1000 ขนาด 2,785,280 ไบต์ | ยึดไบนารีจากเครื่องรุ่นนี้เป็นฐานเปรียบเทียบ |
| [XBL DT](../extracted/xbl_dtbs/xbl_cfg_1.dts#L2525) | xbl_cfg_1.dtb ตรงกับข้อมูลใน xbl_config.img ที่ 0x7fa4 | บอกค่าในไฟล์ก่อน firmware แก้ DT ตอนรัน |
| [Mu v28 RELEASE](../out/release/boot-np05j-s5-opt-v28.img) และ [DEBUG](../out/release/boot-np05j-s5-opt-v28-debug.img) | อ่าน FVMAIN จาก Android boot image ขนาด FD 3 MiB ตรวจ SHA-256 ทั้งคู่กับ release manifest | ตารางใช้ RELEASE ส่วนการอ่านจอจำลองใช้ DXE จาก DEBUG |
| MTP สาธารณะจาก [สูตรของ Qualcomm](https://github.com/qualcomm-linux/qcom-deb-images/blob/main/debos-recipes/qualcomm-linux-debian-flash.yaml) | แพ็กเกจ 00043 มี `BOOT.MXF_UEFI.2.5-00594-PAKALA-1` คนละสายกับ zip และคนละชุดกับ MTP 00187 ในโปรเจกต์ | GUID ตรง 54 จาก 74 แต่ PE ทั้ง 54 ต่างจาก stock NP05J จึงใช้เป็นตัวเทียบเท่านั้น |

ตรวจ CRC ไฟล์ใน zip 17,830 รายการหลังตัด metadata บน macOS และเทียบไฟล์ข้อความ QcomPkg ที่เลือก 7,831 รายการกับ [สำเนาอ้างอิงที่ระบุ commit](https://github.com/mobstyle10-arch/BOOT.MXF.2.5.1/tree/c60ac2f1da8da430f246da52f375e1d986e77349) ตรงกันทุกไฟล์ที่เลือก ผลนี้ไม่ได้รับรองแหล่งกำเนิดหรือลายเซ็น Qualcomm ไม่ได้รันสคริปต์จาก zip หรือรวมซอร์สของผู้จำหน่ายเข้า Mu

## 2. ผลจับคู่จริงระหว่างต้นฉบับกับ FV

เส้นทางใน zip เริ่มจาก `boot_images/boot/QcomPkg/` เรียกย่อว่า Q ส่วน P คือ [Mu-Silicium/Platforms/ZTE/np05jPkg](../Mu-Silicium/Platforms/ZTE/np05jPkg/) เลือก LAA จากสตริง Build/PakalaLAA/Core/RELEASE_CLANG160LINUX/AARCH64 ใน stock uefi.img ที่ 0x4c226 โดย LAA/Core.fdf และ LAA/Apriori.fdf.inc อ้างไปที่ [Common/Core.fdf](../scratch/pakala_rea/user_src/boot_images/boot/QcomPkg/SocPkg/Pakala/Common/Core.fdf) และ [Common/Apriori.fdf.inc](../scratch/pakala_rea/user_src/boot_images/boot/QcomPkg/SocPkg/Pakala/Common/Apriori.fdf.inc) โดยตรง นับเฉพาะบรรทัด INF ที่ขึ้นต้นด้วย QcomPkg/Drivers/ ที่ไม่ได้ถูกคอมเมนต์ ไม่ประเมินเงื่อนไข preprocessor หรือ include ทั้งต้นไม้

นำ FILE_GUID จาก INF เทียบกับ FFS GUID แล้วเทียบ SHA-256 ของ PE ที่คลายแล้วกับ REA และ [manifest โครงการ](../tools/dxe_patcher/patches_np05j.json) แยกจากชื่อ UI และ GUID ของโปรโตคอล ตัวตรวจหยุดหาก REA กับ parser ของโปรเจกต์ให้จำนวนหรือแฮชต่างกัน หรือ GUID เดียวกันมี PE ต่างกันในภาพเดียว

| ผลเทียบ stock → Mu RELEASE | เฉพาะ 74 INF | ทุก GUID ที่พบ | ความหมาย |
|---|---:|---:|---|
| identical | 32 | 35 | PE ตรงทุกไบต์ เช่น GLinkDxe, RpmhDxe, CmdDbDxe |
| np05j_patch | 15 | 15 | ทั้งแฮชต้นทางและปลายทางตรง manifest เช่น Clock, PMIC, UFS, Display, IPCC, PIL |
| same_guid_different_pe | 4 | 24 | ในกลุ่ม 74 คือ PmicGlink ที่ Mu เขียนแทน และ UsbBus, UsbKb, UsbMassStorage |
| absent_in_mu | 23 | 31 | อาจมีตัวทดแทน GUID ใหม่ เช่น HALIOMMU หรือคนละหน้าที่ เช่น RmVmDxe |
| mu_only_vs_stock | 0 | 31 | รวมไดรเวอร์เฉพาะ NP05J |
| mtp_only | 0 | 20 | ใช้เปรียบเทียบภายนอก |

พบทั้ง 74 GUID ใน stock และ 51 ใน Mu ไม่ควรนำอีก 23 ตัวกลับมาทั้งชุด เช่น VerifiedBootDxe, QcomBds และ UsbInitDxe มีเจ้าของงานต่างจาก Mu ตัวที่ 16 ใน manifest คือ FeatureEnablerDxe ซึ่งไม่พบใน FVMAIN ที่ตรวจ สำหรับ ClockDxe, PmicDxeLa และ UFSDxe ให้ยึดแฮช NP05J ที่ตรวจตรงกับ v28 แม้มีเอกสารเก่าเรื่องพอร์ต MTP 00187

### ลำดับก่อน dispatch ที่ตรวจได้

| โมดูล | Q 00072 | stock | Mu v28 | จุดที่ต้องรักษา |
|---|---:|---:|---:|---|
| HALIOMMU → Np05jHalIommu | 16 | 16 | 17 | ใช้คนละ GUID ไฟล์ ตรวจ ABI ก่อนให้ผู้ใช้ DMA เริ่ม |
| IPCC / CmdDb / RPMh | 18 / 19 / 22 | 18 / 19 / 22 | 19 / 20 / 23 | ขนส่งข้อความและฐานข้อมูลพร้อมก่อนลงคะแนนทรัพยากร |
| Clock / PMIC | 27 / 36 | 27 / 36 | 29 / 36 | ตรวจสถานะจริงก่อนใช้ UFS จอ และ USB |
| UFSDxe / DisplayDxe | 42 / 48 | 43 / 49 | 41 / 48 | Mu วาง AcpiPlatform ที่ 40 การติดตั้งโปรโตคอลยังไม่หมายถึงตารางเสร็จ |
| PILProxy / PIL / GLink | 50 / 51 / 53 | 51 / 52 / 54 | 50 / 51 / 52 | ต้องตรวจผลโหลดและการตอบของปลายทางแยกกัน |
| PmicGlink / Charger / UsbConfig | 65 / 67 / 75 | 67 / 69 / 77 | 53 / 65 / 75 | PmicGlink ใน Mu เริ่มเร็วขึ้นและอาจยังไม่มี ADSP |
| GunyahRm / USB-C / Touch / PCIe / GPU | — | — | 87–91 | เป็นไดรเวอร์ฝั่ง Mu โดยเฉพาะ ไม่อนุมานว่า RmVm ทำหน้าที่แทนได้ |

ลำดับเริ่มนับที่ 1 จาก INF ตรงของ Q และจาก RAW section ของ DXE APRIORI ในสองภาพ มี 97 และ 91 ช่องตามลำดับ ข้อมูลนี้ไม่บอกว่า remote พร้อมเมื่อไร หรือ callback ของคนละโมดูลรันก่อนหลังอย่างไร

## 3. จุดต่างที่มีผลต่อเสถียรภาพ

### DSP และเงื่อนไขของบอร์ด

[RetailImages](../extracted/xbl_dtbs/xbl_cfg_1.dts#L2528) มี ABL, SPSS, ImageFv, FULL_ADSP_DTB และ FULL_ADSP พบ node ของ CDSP แต่ไม่อยู่ในรายการนี้ การมี node ไม่ยืนยันสิทธิ์โหลด ความพร้อมหลังบูต หรือการอนุญาตจาก Gunyah/QTEE

| รายการ | ID | พื้นที่สงวนตาม DT (ฐาน + ขนาด) | ผลเทียบ [USB-C DXE](../Mu-Silicium/Platforms/ZTE/np05jPkg/Drivers/Np05jUsbCTypeCDxe/Np05jUsbCTypeCDxe.c#L1417) |
|---|---:|---|---|
| FULL_ADSP_DTB | 0x24 | 0x9ed80000 + 0x80000 | ตรง |
| FULL_ADSP | 0x01 | 0x9ee00000 + 0x3a80000 | ตรง |
| FULL_CDSP_DTB | 0x25 | 0x9eb00000 + 0x80000 | ตรง |
| FULL_CDSP | 0x12 | 0x9d200000 + 0x1900000 | ตรง แต่ proxy ของ payload ต่างกัน |

XBL กำหนด proxy ให้ CDSP ทั้ง DTB และ payload พร้อมทรัพยากรต่างกันใน [pil_proxy_vote](../extracted/xbl_dtbs/xbl_cfg_1.dts#L2554) ส่วน Mu ใช้ proxy ที่ DTB และเว้นของ payload ใน [ช่วงโหลด CDSP](../Mu-Silicium/Platforms/ZTE/np05jPkg/Drivers/Np05jUsbCTypeCDxe/Np05jUsbCTypeCDxe.c#L2087) ค่า NonFatal และวิธีเลือกไฟล์ก็ต่างกัน จึงไม่ควรคัดลอก config ข้ามรุ่น ต้องติดตามว่าใครถือและใครคืนทรัพยากรเมื่อ PIL ล้มเหลว เมื่อส่งต่อเข้า Windows และเมื่อรีบูต

* ADSP ตั้ง FullAdspBooted ก่อนโหลดสำเร็จ แล้วใช้เวลารอ 300 ms หลังโหลด ควรแยก “เริ่มแล้ว”, “PIL สำเร็จ”, “GLink ตอบ” และ “บริการชาร์จตอบ” ออกจากกัน การชาร์จ, audio และ sensors ต้องใช้ผลตรวจบริการของตัวเอง
* CDSP มีทางข้ามการโหลดซ้ำเมื่อ IMEM มีค่าเดิม และ BIT1 ตั้งหลังพบโปรโตคอล PIL ทั้งสองกรณีต้องตรวจความสดของข้อมูล การปฏิเสธสิทธิ์และ DTB โหลดไม่สำเร็จมีทางหยุดอยู่แล้ว แต่ QMP ล้มเหลวหรือ NPA ได้บางส่วนยังไปต่อได้
* [ช่วงอ่าน SMEM](../Mu-Silicium/Platforms/ZTE/np05jPkg/Drivers/Np05jUsbCTypeCDxe/Np05jUsbCTypeCDxe.c#L1925) เก็บ valid count แล้ว แต่ [เงื่อนไขออกจากลูป](../Mu-Silicium/Platforms/ZTE/np05jPkg/Drivers/Np05jUsbCTypeCDxe/Np05jUsbCTypeCDxe.c#L2145) ใช้ค่าแรกของ 480 และ magic ของ 94 เมื่อหมดเวลาโค้ดก็พิมพ์ข้อความสำเร็จเช่นเดิม

### IPCC, GLink และ PMIC

* **หลักฐานจากไบนารี** REA/Ghidra ของ stock IPCCDxe ที่ RVA 0x2bac–0x2c0f ตรวจพารามิเตอร์ เรียกฟังก์ชันหนึ่ง ตามด้วยอีกฟังก์ชันเมื่อสำเร็จ แล้วมาถึงทางร่วมก่อนคืน 0 รูปแบบสอดคล้องกับ [Q/Library/IPCCv2Lib/src/uefi/IPCC_OS.c บรรทัด 136–168](../scratch/pakala_rea/user_src/boot_images/boot/QcomPkg/Library/IPCCv2Lib/src/uefi/IPCC_OS.c#L136) ที่ Core.dsc.inc เลือกใช้ ความมั่นใจปานกลางในการตั้งชื่อฟังก์ชัน ตัวถัดไปที่ 0x2c10–0x2c2b เรียกปลายทางเดียวกัน หลักฐานยังแยก EnableInterrupt กับ InterruptDone ไม่ได้ จึงไม่ยึดป้ายชื่อใน manifest เป็นข้อยืนยัน
* **สัญญา GLink** [Q/Drivers/GLinkDxe/glink_dxe.c บรรทัด 621–670](../scratch/pakala_rea/user_src/boot_images/boot/QcomPkg/Drivers/GLinkDxe/glink_dxe.c#L621) ลงทะเบียนปิดช่องที่ ExitBootServices ตาม `/sw/glink/uefi-feature-config/exitcb-defined` สตริงทั้งคู่มีใน stock แต่ static XBL DT ที่ตรวจมีเพียง xport-smem-config ใต้ /sw/glink จึงยังสรุปสถานะ callback ตอนรันไม่ได้
* **ABI ของ PMIC** Q/Include/Protocol/EFIPmicGlink.h ระบุ revision 0x1000B แต่ initializer ใน Q/Drivers/PmicGlinkDxe/PmicGlinkDxe.c บรรทัด 497 เว้นช่อง QCMB ท้ายตารางไว้ [Mu](../Mu-Silicium/Platforms/ZTE/np05jPkg/Drivers/Np05jPmicGlinkDxe/Np05jPmicGlinkDxe.c#L942) ใส่ทั้งสองช่องและมีบริการ CPD log ที่ไม่รองรับ ผู้เรียกต้องตรวจความสามารถและค่าคืนแยกตามเมธอด
* **ความเสี่ยงจากการอ่านโค้ด** ใน Mu บรรทัด 166, 335–356 และ 498–552 ถ้า payload สั้นจน parser กลับก่อน Indication อาจยังเป็นศูนย์แล้วตั้ง RxNotified ผ่าน default ได้ ตัวรอเช็ก TxDone/RxNotified โดยไม่ยืนยันว่าคำตอบตรงคำขอ ยังไม่ได้ทำซ้ำบนเครื่องจริง
* **ความเสี่ยงช่วงส่งต่อ** PmicGlink อาจ poll ปิดช่องถึง 50 × 1 ms ที่ TPL_NOTIFY ขณะ [GpuPrep](../Mu-Silicium/Platforms/ZTE/np05jPkg/Drivers/Np05jGpuPrepDxe/Np05jGpuPrepDxe.c#L444) มีงานปิด IPCC/GIC ทั้งสองฝ่ายจึงต้องมีข้อตกลงชัดเจนว่าใครหยุดส่งก่อน ห้ามพึ่งลำดับ callback ในกลุ่มเดียวกัน

### DMA, จอ และ UFS

เทียบ `boot_images/sdk/QcomSdkPkg/Include/Protocol/EFIHALIOMMUProtocol.h` และ `prot_inc/HALIOMMU.h` ใน zip กับ Q/Drivers/HALIOMMUDxe/HALIOMMUDxe.c และ [Np05jHalIommuDxe](../Mu-Silicium/Platforms/ZTE/np05jPkg/Drivers/Np05jHalIommuDxe/Np05jHalIommuDxe.c#L407) พบ revision 0x10002 และลำดับ 15 ช่องสอดคล้องกัน ความเท่ากันของผลข้างเคียงยังไม่ได้พิสูจน์ callback ที่บรรทัด 628 รายงาน domain จึงต้องดูการปล่อย DMA จริงแยกตามเจ้าของ

Q/Drivers/UFSDxe/UFS.c บรรทัด 2043, 2057, 2536 มีเส้นทาง sync cache ขณะออกจาก boot services จึงต้องรักษา mapping ที่ยังใช้จนเสร็จ ส่วน Q/Drivers/DisplayDxe/DisplayDxe.c บรรทัด 302 และ 929 มี MDPExitBoot และทางเลือกทำงานหลายเธรด XBL กำหนด EnableDisplayThread เป็น 1 แต่ [ConfigurationMapLib ฝั่ง Mu](../Mu-Silicium/Platforms/ZTE/np05jPkg/Library/ConfigurationMapLib/ConfigurationMapLib.c#L45) ใช้ 0 ให้คงค่า Mu พร้อม native DisplayDxe และรักษา scanout จน Windows รับช่วง

## 4. แบบที่เสนอสำหรับ Mu และ QcomPkg

รักษา ABI ฝั่ง QcomPkg ที่ตรวจแล้ว ทำส่วนตัดสินสถานะเป็นฟังก์ชัน C ขนาดเล็กในโมดูล P ที่มีอยู่ และมีเจ้าของสถานะเพียงรายเดียวต่ออุปกรณ์ เริ่มจากไลบรารีภายใน USB-C DXE สำหรับ DSP โดยแยกข้อมูล ADSP กับ CDSP และใช้ AcpiPlatform เป็นผู้ตัดสินการเผยแพร่เพียงรายเดียว การแยกเป็น FFS ใหม่ให้รอผลพื้นที่ FVMAIN ทั้ง DEBUG และ RELEASE

| ขั้น | เจ้าของและข้อมูลที่ส่งต่อ | เมื่อผิดพลาด |
|---|---|---|
| BootShim → DXE | GunyahRm ตรวจ EL ที่ได้รับจริง ความยาวและ checksum ของข้อมูลบูตรอบนี้ ตรวจผลสิทธิ์ของทรัพยากรที่ใช้ร่วมกัน | ข้อมูลเก่าหรือการปฏิเสธให้ระงับเฉพาะความสามารถที่ต้องใช้สิทธิ์นั้น ห้ามคาดเดาจากรุ่น SoC |
| DXE entry | ติดตั้งตัวหยุดงานและ event ที่จำเป็นก่อนประกาศโปรโตคอล ตรวจผลทุก CreateEventEx, SetTimer และ InstallMultipleProtocolInterfaces | ย้อนคืนเฉพาะสิ่งที่โมดูลเปิดเองตามลำดับย้อนกลับ ห้ามปล่อย timer ทำงานหลัง entry ล้มเหลว |
| ก่อนสรุป ACPI | ตรวจเงื่อนไขที่ทราบแล้ว ตรึงชุดอุปกรณ์ตามโปรไฟล์ คง Stage 5 ที่ผ่านการทดสอบเป็นฐานและแยก NPU ทดลอง | ถ้าขาดข้อมูลที่ต้องใช้ ให้เลือกโปรไฟล์สำรองที่ตรวจ dependency แล้ว |
| ReadyToBoot | USB-C หยุด polling เมื่อส่งต่อให้ OS คงทางแยกสำหรับ Fastboot/เครื่องมือ ตรวจ DSP ทีละตัว บันทึกเหตุผลแรกที่ล้มเหลว | การกลับสู่เมนูไม่ทำให้โหลด DSP หรือลงคะแนนทรัพยากรซ้ำ |
| ก่อน EBS | ปิดรับคำขอใหม่ รอคำตอบเดิมในเวลาจำกัด จบ PMIC GLink ก่อนปล่อย IPCC ตรวจผู้ใช้ DMA รายตัว | ถ้าลิงก์หาย ให้ยุติคำขอและทิ้งผลค้าง ห้ามล้าง mapping ทั้งระบบ |
| EBS | สิ่งที่เหลือเป็นการปิดเฉพาะจุดที่ทำซ้ำได้ ไม่มีการจองหน่วยความจำ ไม่มีการรอ timer หรือพึ่ง callback ของผู้ให้บริการอื่น | รักษา scanout กับสถานะที่ Windows ต้องรับช่วง ไม่มีการเริ่ม DSP ใหม่หรือแก้ AML ที่จุดนี้ |

ข้อจำกัด EBS อิง [UEFI 2.11 บท 7 กลุ่มเหตุการณ์ ExitBootServices](https://uefi.org/specs/UEFI/2.11/07_Services_Boot_Services.html) ซึ่งไม่รับประกันลำดับ callback และห้ามพึ่ง timer หรือเปลี่ยน memory map ใน notification การย้ายงานออกจาก EBS ต้องรักษาเส้นทาง sync ของ UFS และความสามารถในการบูตซ้ำเมื่อ loader คืนการควบคุม

### สถานะ DSP ที่ตรวจสอบได้

เก็บข้อมูลเฉพาะบูตรอบปัจจุบันในโครงสร้างที่มีรุ่น ขนาด ตัวระบุรอบบูต สถานะขั้นล่าสุด เหตุผลแรกที่ผิดพลาด เวลาที่ผ่านไป และผลตรวจแต่ละเงื่อนไข เก็บแยกจากบิตเดิมเพื่อไม่เปลี่ยน ABI ของผู้อ่านเดิม ไม่ส่งต่อ pointer ของ boot services หรืออ้างข้อมูลบูตที่แล้ว หากต้องส่งให้ OS ให้ใช้กลไกเดิมที่มีสัญญาอายุข้อมูลยืนยันแล้ว

1. **เริ่มต้น** หากพบ IMEM เดิม ให้เข้าทางตรวจยืนยันซ้ำโดยไม่โหลดซ้ำ และไม่สรุปว่า DSP ทำงานแล้ว
2. **ตรวจข้อกำหนด** ทางโหลดใหม่ต้องมีผลอนุญาตจากแพลตฟอร์ม และผลสำเร็จของ QMP, ทรัพยากรที่จำเป็น, PIL DTB และ PIL payload แยกกัน ค่าสถานะยังไม่ทราบต้องไม่ผ่าน ค่า NPA 0x1f เป็นเกณฑ์จำลอง v28 เท่านั้น
3. **ตรวจลิงก์** อ่าน snapshot ใหม่ทุกครั้ง ล้างค่าตัวอย่างก่อนเก็บ ตรวจขอบเขตและขนาด จำนวน valid ต้องอยู่ภายในจำนวนที่ประกาศ ตรวจรุ่นของ 480 และ header 94 รวมถึงความสดของข้อมูล ถ้าขาดส่วนใดให้รอภายในงบเดิม 1,500 ms แล้วบันทึกเหตุผล ห้ามรายงานสำเร็จจากการหมดเวลา
4. **รายงานผล** หลักฐาน SMEM ให้ได้สูงสุดเพียง `LINK_OBSERVED` การตรวจจริงต้องมีคำตอบจาก endpoint ในรอบบูตนี้ จึงเรียกว่า `SERVICE_RESPONDED` เกณฑ์ NPU ที่ใช้งานได้ต้องให้ Windows เปิด FastRPC และทำ inference ด้วย V79 พร้อมผลอ้างอิงและหลักฐานว่าไม่ได้ fallback ไป CPU/GPU
5. **กรณีผิดพลาด** หยุดเฉพาะ CDSP เมื่อข้อกำหนด CDSP ไม่ผ่าน คง ADSP, การชาร์จ, จอ, UFS และอุปกรณ์ที่ไม่เกี่ยวข้อง ติดตามว่าทรัพยากรใดเป็นของ bootloader เดิมและทรัพยากรใดที่ DXE ได้มาเอง

### การตอบรับ PMIC และการส่งต่อ ACPI

**PmicGlink** ให้มีคำขอค้างได้หนึ่งรายการต่อช่อง ตรวจ channel, owner, ชนิดข้อความ, opcode ที่คาด, ขนาดขั้นต่ำ และสถานะคำตอบก่อนเปลี่ยนผล RPC แยก unsolicited notification ไปอีกทาง คืน buffer แต่ละครั้งเพียงครั้งเดียว ถ้าโปรโตคอลไม่มี transaction ID หลัง timeout ให้แยกคำตอบเก่าด้วยการปิดและเปิด session ตามวงจรที่ผู้ให้บริการรองรับ ห้ามใช้เลขลำดับฝั่งผู้ส่งอย่างเดียวตัดสินคำตอบที่เหมือนกัน เมื่อ link down ให้ยกเลิกคำขอและล้าง cache ของ session นั้น

**AcpiPlatform** [ApplyAllAcpiUpdates](../Mu-Silicium/Platforms/ZTE/np05jPkg/Drivers/Np05jAcpiPlatformDxe/Np05jAcpiPlatformDxe.c#L354) ทำงานที่ EndOfDxe และ ReadyToBoot ส่วน [OnReadyToBootUsbC](../Mu-Silicium/Platforms/ZTE/np05jPkg/Drivers/Np05jUsbCTypeCDxe/Np05jUsbCTypeCDxe.c#L2328) เริ่ม DSP ตอน ReadyToBoot จึงไม่ควรให้สอง callback แข่งกันตัดสินว่าจะประกาศ NPU หรือไม่

* ระยะสั้นใช้โปรไฟล์ที่เลือกก่อนติดตั้งตาราง แยก Stage 5 ฐานกับ Stage 5 ทดลอง CDSP ให้ชัดเจน โปรไฟล์ทดลองที่ทราบผลล่าช้าต้องให้ไดรเวอร์ Windows ตรวจ endpoint ก่อนเริ่ม I/O หากยังไม่มีผู้ตรวจเงื่อนไขนี้ให้คงเป็นรุ่นทดลอง
* ระยะถัดไป ถ้าต้องเลือกอุปกรณ์แบบไดนามิก ให้ผู้ประสานงานเรียกตรวจและสรุปผลก่อนติดตั้งตารางครั้งสุดท้ายโดยชัดเจน และคงเส้นทางเครื่องมือที่ไม่เริ่ม DSP หากเงื่อนไขนี้ทำไม่ได้ให้คงโปรไฟล์คงที่
* [DSDT](../Mu-Silicium/Silicium-ACPI/Platforms/ZTE/np05j/DSDT.asl#L2739) ของ Stage 5 กำหนด CDSS และ NSP0 เป็น 0x0f ตลอด โดย NSP0 พึ่ง CDSS, SMMU, ADSP, IPCR, GLNK และ PEP0 ส่วน SOCS กับ SYST ก็พึ่ง CDSS ตรวจ _DEP ของทั้งคู่ก่อนซ่อน CDSS อย่าปิดอุปกรณ์ร่วมเพียงเพราะ NPU ล้มเหลว ต้องพิสูจน์ว่าส่วน ADSP ที่ยังใช้ทำงานได้ในโปรไฟล์สำรอง
* ภายใน AcpiPlatformDxe บรรทัด 423–445 ตั้ง Invoked แม้แก้ _STA ไม่สำเร็จ และถอด DSDT ก่อนลงตารางใหม่โดยไม่เห็นการคืนตารางเดิมในเส้นทางผิดพลาด เสนอให้เก็บสำเนาต้นฉบับ ตรวจทุกการเปลี่ยนและ checksum ก่อนเผยแพร่ ตั้งสถานะสำเร็จหลังติดตั้งเท่านั้น ถ้าคืนตารางเดิมไม่ได้ให้หยุดเส้นทางบูตนั้น
* [ทดสอบบนโฮสต์](../scratch/pakala_rea/dsdt.log) ด้วย Np05jAcpiPlatformCore ที่คอมไพล์ด้วย NP05J_HOST_TEST กับ DSDT RELEASE 18,051 ไบต์ใน RAM การตั้ง _STA เป็นศูนย์แล้วคืนค่าเดิมทำได้ครบ CDSS, NSP0, SOCS, SYST แต่ละครั้งเปลี่ยนเพียงค่า return และ checksum คืนกลับได้ตรงทุกไบต์ ชื่อที่ไม่มีจริงถูกปฏิเสธ ไม่ได้ทดสอบการติดตั้งตารางใน DXE หรือ Windows PnP

## 5. เงื่อนไข EL2 และเกณฑ์รับงาน WoA

คำว่า “ผ่าน EL2” ในงานนี้มีสองความหมายที่ต้องตรวจแยกกัน

| เงื่อนไข | ผลปัจจุบัน | เกณฑ์ยืนยัน |
|---|---|---|
| Windows ที่ EL1 ภายใต้ Gunyah EL2 | สอดคล้องกับโครงสร้างโปรเจกต์และผ่านกรณีบังคับในแบบจำลอง แต่ยังมีจุดบกพร่องด้านสถานะ | บันทึก EL และการส่งต่อสิทธิ์จากบูตรอบเดียวกัน ไม่มี abort จากพื้นที่สงวน ไม่มีการประกาศบริการที่ถูกปฏิเสธ Windows บูตและทดสอบอุปกรณ์ได้ |
| ต้องได้รับ EL2 โดยตรง | **ยังไม่มีหลักฐานบน NP05J** กรณี 7 ของ QEMU เริ่มที่ EL2 อยู่แล้ว โค้ด BootShim อ่าน CurrentEL และเลือกทางเดินตามข้อมูลที่ได้รับ | ต้องมีหลักฐานจาก firmware ที่รองรับอย่างเป็นทางการและการวัดบนเครื่องก่อน loader รับช่วง การมีซอร์ส DXE หรือการผ่านกรณี 7 ไม่พิสูจน์การเปลี่ยนระดับ |

คงข้อจำกัด Stage 1–5 ตาม AGENTS.md ใช้ Np05jStubPep ตัวเดียว ปิด ITS, MMIO QTMR และ Hyper-V ไม่เพิ่ม SCM0/PIL0/TREE ที่ทำงานใน Windows ไม่แตะทรัพยากรที่ TZ/XPU สงวน คง firmware ของ NP05J เท่านั้น สำหรับ opt-v28 ที่ตรวจพบ FACP ประกาศ S0ix ทั้ง DEBUG และ RELEASE จึงต้องแยกตรวจ power policy เพิ่มก่อนรับเป็นค่าฐาน ไม่ถือว่าการมีบิตนี้ยืนยันการเข้าออก Modern Standby

| ความสำคัญ | ความสามารถและเจ้าของ | เกณฑ์บนเครื่องสำหรับรุ่นถัดไป |
|---|---|---|
| P0 | UFS 4Kn, จอ GOP → WDDM, touch, PEP | cold boot, reboot และออกจากเมนูแล้วบูตซ้ำโดยไม่เกิดจอดำหรือ 0x7B ตรวจว่า Android UFS ยัง offline และ read-only |
| P0 | USB-C, PMIC, ADSP | เสียบ/ถอด หมุนหัวสาย เปลี่ยนบทบาท ตรวจ PD ที่เจรจาจริงและค่าจากแบตเตอรี่ ไม่มีคำตอบค้าง ทดสอบขณะเล่นเสียงและอ่าน sensors |
| P1 | GPU, PCIe/WLAN, Bluetooth | รักษา scanout, ทดสอบเร่งกราฟิก สลับ idle กับ load พร้อมรับส่ง Wi-Fi และเสียง Bluetooth ไม่มี DMA fault หรือ link หลุด |
| P1 | CDSP, FastRPC, NSP0 | ตรวจ PnP, เปิด session, inference และตรวจ backend จริง ทำซ้ำหลัง reboot และยืนยันว่ากรณี CDSP ล้มเหลวไม่ลาก ADSP ลง |
| P2 | DP Alt Mode, S0ix และฟีเจอร์ Stage 6 | แยกการทดสอบตามเส้นทางที่มีหลักฐานฮาร์ดแวร์ ตรวจจอภายนอกจริงหรือ sleep/resume และพลังงานก่อนเลื่อนสถานะ ไม่เปิดรวมกับรุ่นฐาน |

## 6. ผลทดสอบและลำดับแก้ไข

| รายการ | ผลที่วัดได้ | ขอบเขต |
|---|---|---|
| [Memory map](../scratch/pakala_rea/memory.log) | 78 descriptors, 47 no-map regions ครบ ไม่มี overlap | ตรวจ source ปัจจุบัน |
| [QEMU ชุดหลัก](../scratch/pakala_rea/sim/qemu.log) | ผ่านบังคับ 19/19 และ advisory 9b ส่วน **9a Data Abort** ที่ ELR 0xa7100274 | 9a วางตัวโหลดทับตำแหน่งปลายทาง FD ต้องคัดกรองช่วงที่ทับโค้ดซึ่งกำลังรันก่อนย้ายข้อมูล |
| อิมเมจจริงกรณี 10a/10b | ถึงจุดตรวจที่ fault_ipa 0x16802030 หลัง IortDtDxe | harness หยุดที่การเข้าถึงที่จำลองไม่ครบของ EnvDxeEnhanced ยังไม่ถึง Windows |
| กรณี 11 และ 13 | จำลองการบังคับ Stage-2 สำเร็จ และรัน GunyahRmDxe กับ USB-C DXE จริงใน host จำลองได้ | ไม่รับรองพฤติกรรม QTEE, Gunyah, อุปกรณ์ หรือหน่วยความจำของเครื่องจริง |
| [CDSP control](../scratch/pakala_rea/sim/check_v28.log) | pass=1, valid94=1, wait=0 ms | พบสัญญาณลิงก์เท่านั้น |
| ไม่มี SMEM 94 | **pass=0, valid94=0, wait=1500 ms** แต่จอรายงานพร้อม | ต้องได้ TIMEOUT |
| SMEM 94 มี magic แต่ valid=0 | **pass=0, valid94=0, wait=0 ms** แต่จอรายงานพร้อม | ต้องรอตามงบเวลาและรายงาน NO_VALID_ENTRIES หากข้อมูลยังไม่มา |

**ลำดับพัฒนาที่แนะนำ**

1. แก้ความหมายสถานะ CDSP และ ADSP ก่อน รักษาฟอร์แมตวินิจฉัยเดิม เพิ่มกรณี timeout, ข้อมูลเก่า, 480 ขาด, รุ่นไม่รองรับ, QMP/NPA ไม่ครบและ PIL ล้มเหลว ตรวจการซ้อนทับ BootShim ในงานแยก
2. ตรวจการคืน event และการตอบ PMIC ด้วย short frame, opcode อื่น, คำตอบล่าช้า, link down และ EBS ซ้ำ แยกการระบายคิวออกจาก callback สุดท้าย
3. ทดสอบโปรไฟล์ ACPI และกรณีติดตั้งตารางล้มเหลว ตรวจขนาด FVMAIN จริงทั้งสองแบบพร้อมผล regression Stage 0–6 ก่อนพิจารณารุ่นทดลอง RAM-only บนเครื่อง
4. ยืนยันรายการ P0/P1 บนเครื่องและเก็บ log ที่จับคู่กับแฮชอิมเมจ ห้ามสรุปผล hardware จาก QEMU เพียงอย่างเดียว

## หลักฐานและการตรวจซ้ำ

REA CLI 7.1.0 ใช้ inspect-artifact, inspect-uefi-firmware และ function ผ่าน Ghidra ข้อมูลด้านล่างอยู่ใน workspace นี้ การอ้าง source จาก P ใช้โค้ดที่มีอยู่ขณะวิเคราะห์ การเทียบไบนารีใช้ไฟล์ที่ระบุแฮชโดยตรง

| หลักฐาน REA | Evidence ID | ความมั่นใจและข้อจำกัด |
|---|---|---|
| [stock FV](../scratch/pakala_rea/stock0.map.json) | `ev_76db5ba88e39c5f52e3bf278b60e84fd473b8f7d418f9aa6011af46562c4389f` | สูงสำหรับโครงสร้าง 3 FV, 106 PE, 105 GUID มี Ebl ซ้ำ |
| [Mu FVMAIN](../scratch/pakala_rea/mu.map.json) | `ev_28de116a6370accbea1616ed7de5f97f3f4c22d26dcd3e17370f0adce20ea806` | สูงสำหรับ 1 FV, 105 PE, 105 GUID |
| [MTP](../scratch/pakala_rea/mtp.map.json) | `ev_0e61164ad60d9e933ad66ec9ee3ab360a892f0d2b84519b0ff07f698fcd08720` | 100 PE, 99 GUID ครอบคลุมส่วน FV ไม่ตีความหัวและท้าย ELF ที่อยู่นอก FV |
| [IPCC A](../scratch/pakala_rea/evidence/ipcc-ghidra.json) | `ev_9d80e2c5069e1a36c1d93497504385cb3324eea6444b90d4b99ab15121ba0be5` | สูงด้านลำดับการเรียก ปานกลางด้านชื่อฟังก์ชัน |
| [IPCC B](../scratch/pakala_rea/evidence/ipcc-next.json) | `ev_1ddf8c789698f7aa9bc5a4a7454fbb8d24f29ab19f09b93e1e39948670c23147` | ยังแยกชื่อจากโค้ดที่สั้นและคล้ายกันไม่ได้ |

### SHA-256 ของ input

```text
8fd2076cf5ce4f6ae4fdd845a3a6091150431f691724526291c6e640a5d47cdd  scratch/pakala_rea/boot_images.zip
4fafa7e29ff2e7b91a6116d015ae1bfcf051a423098ba928ac96c15f10b49130  extracted/images/uefi.img
5620656987464c7b9b371a1c0a42e9424cb71078ad94205f220c22b89f2ecc12  extracted/images/xbl.img
7b3d86e2002bc8a53289b8d46e76877d566dee8a2182b26861026e108040b32a  extracted/images/xbl_config.img
c60fa3188464be63c271cf088dc20808d0b3aac45c05d34b676f8deed21c0cba  out/release/boot-np05j-s5-opt-v28.img
9407c64a6ecd8bd01ed27f2a6a563b33ee8afddb434d9c70ef5bb7a29a4e0a8d  out/release/boot-np05j-s5-opt-v28-debug.img
e56b8cb82fd2566b9de9ca771e342dd7559bbfb51c94587a65c4ae395f605805  scratch/pakala_rea/pakala.zip
7fd8612e314183306126dcc5b8d350655a7e6e0a0bd62b4490854f5beb2b42ea  scratch/pakala_rea/inputs/mtp.elf
```

### วิธีตรวจซ้ำใน workspace

ใช้ Python 3.12, clang, AArch64 cross GCC, make, QEMU และไฟล์ REA maps เดิม โปรแกรมตรวจ CDSP ล็อกแฮช v28 เพื่อทำซ้ำอาการเดิม ดึง DXE จาก DEBUG โดยตรงและใช้ BootShim RELEASE เปลี่ยนเฉพาะข้อมูลจำลองและข้อความ UART ในสำเนาชั่วคราว ตัวตรวจคืนรหัส 1 เมื่อพบการรายงานพร้อมผิดพลาด ให้ดูบรรทัดสรุป 2/2 ประกอบ โปรแกรมนี้ใช้เป็นหลักฐานปัญหาของรุ่นเดิม การทดสอบ build ใหม่ต้องกำหนดแฮชและการตรวจข้อความให้ตรงกับรุ่นนั้น

```bash
w=scratch/pakala_rea
python3 -B tools/dxe_patcher/audit_pakala_handoff.py "$w" > "$w/replay.csv"
cmp "$w/replay.csv" docs/np05j_pakala_dxe_matrix.csv
python3 -B tools/verify_memory_map.py
clang -DNP05J_HOST_TEST -shared -fPIC -O2 Mu-Silicium/Platforms/ZTE/np05jPkg/Drivers/Np05jAcpiPlatformDxe/Np05jAcpiPlatformCore.c -o "$w/host_acpi.so"
python3 -B "$w/check_dsdt.py"
python3 -B "$w/sim/tools/emulate_v28.py"
python3 -B tools/dxe_patcher/check_v28_cdsp.py
```

ชุดหลักใช้สำเนา tools/emulate_bootshim_chain.py ใน scratch ที่เปลี่ยนชื่อและพาธจาก opt-v9 เป็น opt-v28 โดยไม่เปลี่ยนเกณฑ์ตัดสิน ชุดนี้ยังพึ่งไฟล์ DXE ใน DEBUG build และข้อมูลจำลองใน workspace ไม่ได้แก้เฟิร์มแวร์ที่ใช้บูต ไม่ได้แก้ ACPI ต้นฉบับ ไม่สร้างแพ็กเกจส่งมอบและไม่สั่งงานแท็บเล็ต
