# NP05J Stage 5 v30 · qcpep8750 และ OLED Dual-DSI · v2612.15

**ชุดทดลองออฟไลน์เท่านั้น** อิมเมจทั้งคู่เปิด FACP bit 21 และใช้คู่กับไดรเวอร์ Windows ARM64 `qcpep8750` 6.0.6.0 ใน ZIP การบูตอิมเมจอย่างเดียวไม่ติดตั้ง PEP และยังไม่ทราบว่า Windows บนแท็บเล็ตผูกกับไดรเวอร์ใด ไม่มีการบูตหรือแฟลชแท็บเล็ตในการทดสอบนี้

| สิ่งที่ตรวจ | ขอบเขตของผล |
|---|---|
| อิมเมจ DEBUG และ RELEASE | ตรวจ BootShim, FD 3 MiB, FVMAIN, DXE 4 ตัว, ACPI 7 ตารางและ DSDT จากไฟล์จริง เทียบกับ v30 control แล้ว DSDT ตรงกัน ส่วน FACP เปลี่ยนเฉพาะ bit 21 กับ checksum จาก flags `0x00100400` เป็น `0x00300400` |
| Windows Modern Standby | เปิดการประกาศ Low Power S0 Idle และรองรับการแจ้งเตือนผ่าน PEP0 ยังไม่มีผลจาก `powercfg /a`, SleepStudy, กระแสแบตเตอรี่หรือการปลุกจอจริง ยังมีความเสี่ยง 0x14F หาก Windows หรืออุปกรณ์ติดค้างระหว่างการเปลี่ยนสถานะ |
| ชิปและ Gunyah | คง CPU ทั้ง 8 ที่ `_LPI` แบบ NCC.C1 WFI ใช้ EL1 ใต้การแปลที่อยู่ Stage 2 ของ EL2 ปิด ITS และ MMIO QTMR ค่า `EnableCoordS0ix=0` และ `PlatformStateCount=0` เพราะยังยืนยันการพักระดับ SoC และวิธีวัดเวลาที่อยู่ใน DRIPS ไม่ได้ |
| จอและ GPU | ใช้ DisplayDxe ของ NP05J และ qcdxkm8480 ที่มีอยู่ใน Stage 5 ให้ GPU0 เป็นเจ้าของ MDSS และทั้งสองลิงก์ จอ HX8874 ใช้ XML เดิม 2 × 1200 × 1504 และ DSC คง timing เดิมและการรักษาสถานะ MDSS ในไดรเวอร์จอ ยังไม่มีผลภาพ 165 Hz หลังปลุก |

## การทำงาน

[qcpep8750.c](../windows-drivers/qcpep8750/qcpep8750.c) เชื่อม core เดิมของ SM8750 กับ [worker](../windows-drivers/Common/Np05jOledWorker.h) และ [นโยบายการตื่น](../windows-drivers/Common/Np05jOledStandby.h) ผ่านตัวเลือก build `NP05J_OLED_STANDBY` บน `ACPI\QCOM0F17` ไดรเวอร์รับเหตุการณ์จาก [PEP0 ใน DSDT](../Mu-Silicium/Silicium-ACPI/Platforms/ZTE/np05j/DSDT.asl) ตาม [Microsoft Modern Standby firmware notifications](https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/modern-standby-firmware-notifications) และใช้สถานะจอของ Windows ร่วมด้วย

- เมื่อลงทะเบียนรับเหตุการณ์ครบทั้งสองทาง จึงอนุญาตให้ลดความถี่ CPU หลัง console off, ทุกจอดับตาม `_DSM 3` และเข้า Sleep ตาม `_DSM 7` ครบทั้งสามเงื่อนไข จอดับอย่างเดียวยังคงนโยบายปกติ
- เมื่อได้รับ wake intent, ออกจาก Sleep, เปิดจอ หรือปรับเป็น dim ให้คืนคำขอความถี่ของ Windows ภายใต้ขีดจำกัด thermal และ BCL ก่อนแจ้งผู้รับผ่าน `QcModernStandby` ขนาด 16 ไบต์ ใช้ worker เดียวที่ PASSIVE_LEVEL และระบายงานค้างก่อนออกจาก D0
- PEP ไม่ส่ง DCS หรือรีเซ็ต PHY เอง คง DISP และ IDD0 ปิดอยู่ ให้ไดรเวอร์จอเดิมจัดการคำสั่งดับจอ เปิดจอ และความสว่าง ชุดนี้ไม่มีไดรเวอร์จอทดแทน
- แยกค่าทดลองจาก registry เดิม ปิดการพัก C4, AMU, DDR RPMh, GPIO parking, QMP, การอ่านสถิติ CPUSS และการตัดไฟ GPU โดย PEP คง RailArbiterDryRun และป้องกัน core parking ไม่สร้างข้อมูล residency ขึ้นเอง [ข้อกำหนดแพลตฟอร์มของ Microsoft](https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/platform-design-for-modern-standby) ยังต้องตรวจบนฮาร์ดแวร์
- **ข้อจำกัดของ Restart** ตัดทางเรียก PSCI reset โดยตรงของ 6.0.5.0 ออกจากรุ่นทดลอง เพื่อให้ตัว PEP ไม่มีคำสั่ง SMC/HVC จึงอาจพบอาการ Restart ค้างอีกครั้ง การตรวจนี้ครอบคลุมเฉพาะไฟล์ SYS ของ PEP
- รุ่นติดตั้งปกติใน Stage 1 ยังคง 6.0.5.0 ไม่มีการเปลี่ยน Desktop pack หรือ v29 ห้ามใช้งาน PEP สองตัวพร้อมกัน

## หลักฐานการทดสอบ

[ผลรายกรณี](np05j_v30_qcpep8750_s0ix_validation.txt) · [QEMU เต็ม](../scratch/v30/qcpep8750-s0ix/qemu.log) · [แพตช์ต่อจาก v30 control](np05j_v30_qcpep8750_s0ix.patch) · [ผล P0 v29](np05j_v29_validation.md) · [ผลเทียบ Pakala กับ stock](np05j_pakala_dxe_woa_design.md)

| การทดสอบ | ผล |
|---|---|
| QEMU | ผ่าน 60/60 กรณีรวมสอง build เคส 15 ทั้งคู่ได้ EL=1, S2=1, VTTBR=0x40600000 ชุด Full FD ถึงขอบเขตจำลองที่ EnvDxeEnhanced, IPA 0x16802030 ชุด DXE ใช้บริการจำลอง ไม่มี Windows หรือ Gunyah จริง |
| ACPI และหน่วยความจำ | Stage 0–6 ผ่าน ตรวจ AML จริงด้วย acpiexec รวม 6 ลำดับ _DSM และ 3 ค่า CDOK ตรวจพื้นที่สงวน 47 ช่วง ไม่มีการทับซ้อน |
| นโยบายและ worker | ASan/UBSan ผ่าน 1,111,110 การเปลี่ยนสถานะและ 10,000 รอบ จำลอง worker อีก 5,000 รอบปกติและ 5,000 รอบที่ wake แทรกระหว่าง callback รวมการยกเลิกงาน คำขออ่านสถิติ และการลงทะเบียนไม่ครบ 7 แบบ |
| Native core | ทดสอบ C11 ของ qcpep8750 กับ HAL จำลอง ผ่าน 256 ค่า park mask และวงจร D/F ของ GPU 10,000 รอบโดย UFS คง D0 ตรวจว่า QMP ระงับคำขอและไม่รายงานเวลาพักระดับชิป |
| จอ | จำลอง ARM64 ใน qcdxkm8480 ของ Stage 5 ผ่าน 45 เส้นทาง ตรวจ DCS 0x28, 0x29, 0x51 และกรณีสำรองถึงจุดเรียก DSIDriver_Write ใช้ปลายทางจำลอง ตรวจ XML จาก ROM_ เทียบกับ [DTBO 35](../extracted/dtbo_dts/dtbo_35_id0x0.dts#L11692) |
| ไดรเวอร์ | KMDF 1.33 ARM64 ผ่าน PE checksum, osslsigncode ของ SYS, CAT และการตรวจ SYS กับ catalog ตรวจ SHA-1 และ SHA-256 ของ INF ใน CAT โดยตรงเนื่องจาก osslsigncode 2.8 อ่าน INF เดี่ยวไม่ได้ เปรียบเทียบ executable sections ของ build ปกติก่อนและหลังแก้แล้วตรงกัน |
| พื้นที่และ warning | FVMAIN เหลือ DEBUG 2,384 ไบต์ RELEASE 1,360 ไบต์ ยังมี warning เดิมที่ SiliciumPkg.dsc.inc บรรทัด 211 เรื่อง ArmPsciResetSystemLib กับ HwResetSystemLib |

## การตรวจซ้ำ

ใช้ `python3 tools/build_oled_standby.py --qcpep8750` เพื่อสร้างและเซ็น PEP แยกใน `out/qcpep8750_oled_v30/stage/qcpep8750` ใช้ ACPI `--stage 5 --verify-all --oled-standby --s0ix` เฉพาะการสร้างชุดทดลอง เก็บอิมเมจในโฟลเดอร์แยกก่อนคืนค่า ACPI ปกติที่ปิด bit 21

จาก root ของ workspace ทดสอบไฟล์ใน scratch อีกครั้งได้ด้วยคำสั่งต่อไปนี้

```bash
lab=scratch/v30/qcpep8750-s0ix
PYTHONPATH=scratch/v30/py python3 -B tools/verify_oled_standby.py "$lab" --expect-s0ix
NP05J_TEST_IMAGES="$lab" python3 -B tools/emulate_bootshim_chain.py
```

[สคริปต์วินิจฉัย](../windows-drivers/Np05jControlCenter/Read-Np05jOledStandby.ps1) พร้อม `-Qcpep8750` ตรวจ FACP, service, binding 6.0.6.0, PoFx, SCMI และสถิติ OLED โดยไม่เปลี่ยนการตั้งค่า ใช้ `-SleepStudy` เพื่อขอรายงานหลังปลุกในอนาคต ผ่านการตรวจไวยากรณ์และทดสอบ C# กับข้อมูลจำลองเท่านั้น

ค่าที่ต้องตรวจบนเครื่องเมื่อมีการอนุมัติทดสอบต่างหาก ได้แก่ `Subscriptions=3`, PoFx สำเร็จ, CPU mask 0xFF, SCMI พร้อม, ตัวนับ Sleep และ Wake เปลี่ยนตามเหตุการณ์จริง และ AppliedCap กลับเป็นศูนย์หลังปลุก ต้องตรวจภาพทั้งสองครึ่งของจอ ความสว่าง การสัมผัส การทำงานของ USB และการรีสตาร์ต ควบคู่กับ SleepStudy และการใช้แบตเตอรี่ การเห็นตัวนับเพิ่มอย่างเดียวไม่ยืนยันการประหยัดไฟ
