# NP05J v30 · Native Dual-DSI OLED · 15 ธันวาคม 2026

**รุ่นควบคุมสำหรับตรวจออฟไลน์** อิมเมจ Stage 5 ชุดนี้มีการแจ้งสถานะ Modern Standby ผ่าน ACPI แต่ยังปิด FACP bit 21 (flags 0x00100400) จึงใช้ยืนยันการเข้า Modern Standby บน Windows ไม่ได้ ทั้งสอง build คง EL1 ภายใต้ Stage 2 ของ EL2 และปิด ITS กับ MMIO QTMR

## ส่วนที่เปลี่ยน

- คง DisplayDxe ที่แพตช์จาก stock และ EnableDisplayThread=0 ฝั่ง Windows ให้ GPU0 กับ qcdxkm8480 เป็นเจ้าของ MDSS และ DSI0/1 ต่อไป DISP และ IDD0 ให้ค่า _STA=0 ป้องกันการแย่งจอ ไม่เพิ่มการเขียน DCS, GPIO หรือรีเซ็ต PHY จาก AML หรือ PEP
- โปรไฟล์ --oled-standby ใน [ตัวสร้าง ACPI](../tools/build_acpi.py) ใช้ได้เฉพาะ Stage 5 แยกจากตัวเลือก S0ix ใน [DSDT](../Mu-Silicium/Silicium-ACPI/Platforms/ZTE/np05j/DSDT.asl) เปลี่ยน GPU0._ROM เป็น Serialized เพื่อให้การอ่านซ้ำทั้งสองชื่อใช้ PCFG/RBUF ได้ทีละรอบ เพิ่มทางออกเมื่อขอความยาว 0 คง ABI สาม argument สำหรับ Qualcomm และ XML 5,885 ไบต์เดิม
- PEP0 คง _HID QCOM0F17 เพิ่ม _CID PNP0D80 และ _DSM revision 0 ตาม [Microsoft Modern Standby firmware notifications](https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/modern-standby-firmware-notifications) ประกาศเฉพาะบิต 0 และ 3 ถึง 9 (F9 03) ตรวจ UUID และรุ่นก่อนเปลี่ยนสถานะ
- [Np05jStubPep](../windows-drivers/Np05jStubPep/Np05jStubPep.c) รุ่น 5.3 ทดลองรับ Notify ผ่าน ACPI_INTERFACE_STANDARD2 ตาม[ตัวอย่างไดรเวอร์ของ Microsoft](https://github.com/Microsoft/Windows-driver-samples/blob/main/usb/UcmCxUcsi/Acpi.cpp) ใช้ [policy](../windows-drivers/Np05jStubPep/Np05jOledStandby.h) ร่วมกับ GUID_CONSOLE_DISPLAY_STATE และทำงานผ่าน worker ที่ PASSIVE_LEVEL ส่ง QcModernStandby ด้วย payload 16 ไบต์เมื่อเปลี่ยนสถานะเท่านั้น คืนคำขอความถี่ภายใต้เพดาน thermal/BCL ก่อนแจ้งผู้รับ
- ปิดการรับค่าทดลอง C4, AMU, DDR RPMh, GPU clock collapse และ GPIO parking ใน build นี้ ยังใช้ WFI และคง PlatformStateCount=0 เพราะไม่มีหลักฐานการเข้า idle ระดับ SoC ของ Gunyah ไม่สร้างตัวเลข DRIPS จำลอง ดู[ข้อกำหนด PEP ของ Microsoft](https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/platform-design-for-modern-standby)

| เหตุการณ์ | การทำงาน |
|---|---|
| จอดับหรือหรี่เพียงอย่างเดียว | ยังไม่ใช้เพดาน CPU ของ Sleep |
| _DSM 3 + console off + _DSM 7 | เมื่อจอทั้งหมดดับและเข้าสู่ Sleep จึงร้องขอเพดานประหยัดพลังงาน |
| _DSM 5 / 6 | เก็บสถานะ software idle ใน AML ไม่ปลุก worker ซ้ำทุกครั้ง |
| _DSM 9, 8, 4 หรือ console on/dim | ยกเลิกเพดานของ Sleep เมื่อได้รับเหตุการณ์แรก รวมถึง wake intent ก่อนจอสว่าง |
| ไม่มีการแจ้งเตือนที่จำเป็น | ไม่เริ่มใช้เพดาน Sleep และไม่สั่งปิดจอจาก PEP |

## ผลและข้อจำกัด

[ผลรวมรายกรณี](np05j_v30_oled_validation.txt) · [QEMU log](../scratch/v30/control/qemu.log) · [ซอร์สที่เปลี่ยน](np05j_v30_oled.patch)

| การตรวจ | ผล |
|---|---|
| ACPI | Stage 0–6 และ 7 fixed tables ผ่าน Stage 5 DSDT ขนาด 18,353 ไบต์ ตรวจ AML จริงด้วย acpiexec ทั้งลำดับปกติ เหตุการณ์ซ้ำ ยกเลิก และ wake intent |
| จอ | อ่าน ROM_ สองช่วง 4,096 + 1,789 ไบต์ ตรวจขอบเขตและ XML เทียบ [DTBO 35 ของ NP05J](../extracted/dtbo_dts/dtbo_35_id0x0.dts#L11692) พบ HX8874 CMD, 2 × 1,200 × 1,504, DSC slice 1,200 × 4 ไม่เปลี่ยน timing หรืออัตรารีเฟรช |
| ไดรเวอร์จอ | จำลอง ARM64 ของ qcdxkm8480 รุ่น 32.0.181.51 ใน staging ผ่าน 45 กรณี ตรวจพารามิเตอร์ที่จุดเรียก DSIDriver_Write ของทางปกติ (0x28 ตอนดับ, 0x29 และ 0x51 ตอนปลุก) และทางสำรองเมื่อ context หายหรือเลือกจออื่น ปลายทางเป็น mock ไม่วัดไฟหรือภาพที่พาเนล |
| PEP | ตรวจ policy 1,111,110 transitions และ 10,000 รอบด้วย ASan/UBSan เพิ่ม 10,000 รอบทดสอบ worker ด้วย mock รวม 5,000 รอบที่ wake แทรกใน callback ตรวจการยกเลิก D0 exit และ teardown |
| ลายเซ็น | KMDF 1.33 ARM64, PE checksum, SYS และ CAT ผ่าน osslsigncode ตรวจ SYS กับ catalog และตรวจ SHA-1 กับ SHA-256 ของ INF ใน CAT โดยตรง เนื่องจาก osslsigncode 2.8 อ่าน INF เดี่ยวไม่ได้ ไม่มี SMC/HVC ใน executable sections ของ PEP ทดลอง |
| QEMU | รวม 60/60 กรณี DEBUG และ RELEASE รวม EL1 MMU และ Stage 2 ทั้งคู่ Full FD ถึงจุดหยุด EnvDxeEnhanced ที่ IPA 0x16802030 ส่วนชุด DXE ใช้บริการจำลอง ไม่ได้รัน Windows |
| พื้นที่ | FVMAIN เหลือ DEBUG 2,384 ไบต์ RELEASE 1,360 ไบต์ ทั้งสอง build ยังมี warning เดิม ArmPsciResetSystemLib ไม่รองรับ HwResetSystemLib |

## ข้อควรตรวจบนเครื่องเมื่อได้รับอนุญาต

แพ็ก v30 แยกจาก Desktop และ Stage 1 เดิม ซึ่งใน workspace นี้มี qcpep8750 อยู่ การมีแพ็กใน staging ไม่บอกว่าเครื่องบูตด้วยตัวใด ห้ามโหลด PEP สองตัวพร้อมกัน อย่าลงทับหรือใช้แพ็กนี้เปลี่ยน PEP อัตโนมัติ อิมเมจควบคุมอย่างเดียวไม่ทำให้ Windows เปิด S0ix

[Read-Np05jOledStandby.ps1](../windows-drivers/Np05jControlCenter/Read-Np05jOledStandby.ps1) อ่าน FACP และ powercfg /a ตรวจ PEP และสถิติจาก IOCTL 0x002261D4 โดยไม่แก้รีจิสทรี ตัวเลือก -SleepStudy สร้างรายงานใน TEMP คอมไพล์ส่วน C# แล้ว ยังไม่ได้ทดสอบสคริปต์บน Windows ควรจับ snapshot ก่อนและหลัง ไม่เปิด polling ค้างระหว่างพัก

สำหรับการประเมิน S0ix จริงให้ยืนยัน PEP เจ้าของ QCOM0F17 เพียงรายเดียว, Subscriptions=3, powercfg /a และ [SleepStudy ที่แยก Screen Off จาก Sleep](https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/modern-standby-states) ตรวจทั้งปุ่ม Power กับฝา Hall ขณะใช้แบตเตอรี่และเสียบชาร์จ ทดสอบจอทั้งสองฝั่งที่ 60 และ 165 Hz ความสว่างก่อนและหลัง ปลุกระหว่างดับจอ เสียง สัมผัสและเซนเซอร์ อ่านค่า AppliedCap หลังปลุกควรเป็น 0 จำนวน SleepEntryCount อย่างเดียวไม่ยืนยัน DRIPS หรือการลดกำลังไฟ

## ตรวจซ้ำบน Linux

สำหรับชุดนี้เรียก tools/build_acpi.py ด้วย --stage 5 --verify-all --oled-standby แล้ว build Mu-Silicium DEBUG และ RELEASE แยกกัน เก็บผลเป็น DEBUG.img และ RELEASE.img ใน scratch/v30/control การตรวจใช้ GCC, ACPICA, QEMU, Python พร้อม pefile, capstone และ unicorn 2.1.4

```bash
python3 -B tools/build_oled_standby.py
PYTHONPATH=scratch/v30/py python3 -B tools/verify_oled_standby.py scratch/v30/control
NP05J_TEST_IMAGES=scratch/v30/control python3 -B tools/emulate_bootshim_chain.py
```
