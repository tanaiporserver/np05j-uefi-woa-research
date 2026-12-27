# NP05J v31 · qcpep8750 6.1.0.0 · Stage 5 · v2612.15

**รุ่นทดลองออฟไลน์** ชุดนี้มีอิมเมจ DEBUG และ RELEASE พร้อมไดรเวอร์ Windows ARM64 สำหรับ `ACPI\QCOM0F17` เพียงตัวเดียว อิมเมจเปิด Low Power S0 Idle และประกาศทรัพยากรที่ PEP ใช้ การบูตอิมเมจอย่างเดียวไม่เปลี่ยนไดรเวอร์ใน Windows ยังไม่มีข้อมูลจากแท็บเล็ตเพื่อรับรองการเข้า DRIPS, การตื่นจอ, พลังงานที่ประหยัดได้ หรือการ Restart หลังปิดจอ

## สิ่งที่เปลี่ยนจาก v30

- โปรไฟล์ `--v31` ใส่ `EnableCoordS0ix=1` ลงใน INF และอ่านค่า DWORD ครั้งเดียวก่อนลงทะเบียน PoFx ค่าที่หายไป เป็นศูนย์ หรือไม่ใช่ 1 จะปิดการประสานงาน โปรไฟล์นี้ปิดการสั่ง PSCI ใน PEP, QMP, DDR RPMh, GPIO park และ CPUSS stats เสมอ แม้มีค่าเก่าค้างใน registry และคง rail arbiter ในโหมดจำลอง
- PEP เสนอ `NP05J.GuestIdle` หนึ่งสถานะ มี C1 WFI ของ CPU ทั้ง 8 เป็นเงื่อนไขร่วม ทุกคอร์เริ่มการพักได้ กำหนด loose dependency สำหรับ WFI ที่ตื่นได้เอง คง CPU ที่ D0 ระหว่าง C1 และให้เส้นทางเดิมดูแลอุปกรณ์อื่น รองรับทั้งคำขอ coordinated และคำขอแบบเดิมที่มี CPU0 เป็นผู้เริ่ม ตาม [Microsoft PPM notifications](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/ppm-notifications) และ [dependency options](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/pepfx/ns-pepfx-_pep_coordinated_dependency_option)
- ขณะเปิด coordination ให้ PoFx ใช้ PEP C1 แทน ACPI `_LPI` เพื่อให้เห็น [การเริ่มพักของแพลตฟอร์ม](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/pep_x/ns-pep_x-_pep_ppm_idle_execute_v2) DSDT ยังคง C1 สำหรับการทำงานแบบเดิม PEP ตรวจ CPU mask, D0, การสมัครรับเหตุการณ์จอและ ACPI, สถานะ shutdown และความพร้อมของสถิติ หากไม่พร้อมจะปฏิเสธการพักระดับแพลตฟอร์ม
- Gunyah ที่ EL2 ยังควบคุมการพักจริงของชิป โค้ดที่ EL1 ทำ WFI เท่านั้น ไม่มีคำสั่งบังคับ apps-pc หรือปิดรางไฟจาก guest ถ้า Gunyah หรืออุปกรณ์อื่นขวางการพัก อาจเห็น `Attempts` เพิ่มโดย `CxsdTransitions` ยังเป็นศูนย์ การเปิด bit 21 ยังมีความเสี่ยง 0x14F ถ้า Windows เปลี่ยนสถานะไม่สำเร็จ
- ใช้ `DisplayDxe` เดิมและให้ GPU0 จัดการ OLED HX8874 สองลิงก์ 1200 × 1504 พร้อม DSC ตาม XML ของเครื่อง ไม่มี SimpleFbDxe หรือการเพิ่มเจ้าของ MDSS ซ้ำ ปิด ITS และ MMIO QTMR เช่นเดิม

## ที่มาของการวัด

ไฟล์ `extracted/dts/vendor_boot_5.dts` บรรทัด 8810–8821 แยก CPUSS กับ `qcom,rpmh-stats-v4` ชัดเจน v31 ใช้เฉพาะ `PEP0._CRS` แบบอ่านอย่างเดียวที่ `0x0C3F0000` ขนาด `0x400` ยืนยันชนิด ความยาว ที่อยู่ และสิทธิ์จากทรัพยากรที่ Windows แปลให้ ตรวจความถี่ 19.2 MHz จากบรรทัด 6772–6776 เทียบ `CNTFRQ_EL0` ใช้ค่าจาก `cluster-ss3` บรรทัด 292–299 เป็นเกณฑ์เบื้องต้น 4,400 µs สำหรับออกจาก idle และ 10,150 µs สำหรับช่วงพักขั้นต่ำที่เสนอให้ PoFx ค่าทั้งสองเป็นค่าจาก DT ของ apps-pc ยังไม่ได้ปรับจากเวลาจริงของ guest

ตรวจ `qcom_stats.ko` ใน ramdisk ของ `extracted/images/vendor_boot.img` ด้วย SHA-256 ในไฟล์ผลทดสอบ พบ `rpmh_v4_data` ที่ `.rodata+0xac0` ชี้จุดเริ่ม `0x48` จำนวน 3 รายการ โค้ด `qcom_stats_probe` ที่ `0x1358` ถึง `0x144c` ตรวจป้าย aosd/cxsd และก้าวทีละ `0x20` ฟังก์ชัน `qcom_soc_sleep_stats_show` ที่ `0x1a0c` อ่าน 32 ไบต์ ตรงกับ [รูปแบบสถิติ Qualcomm ใน Linux](https://github.com/torvalds/linux/blob/master/drivers/soc/qcom/qcom_stats.c) v31 ไม่ใช้วิธีตีความตำแหน่ง `+8` ในหน้า CPUSS ของโปรไฟล์เก่าเป็นเวลาสะสมของ RPMh

| ออฟเซ็ตในรายการ | ข้อมูลที่ใช้ |
|---|---|
| +0 / +4 | ชื่อสถานะและตัวนับ 32 บิต |
| +8 / +16 | เวลาเข้าและออกล่าสุด 64 บิต |
| +24 | เวลาสะสม 64 บิตในหน่วย XO ticks |

`CoordIdle.h` และ `CoordPep.h` เก็บตัวอย่างที่อ่านตรงกันสองครั้งก่อนและหลัง `ProcessorHalt` เฉพาะช่วงที่ PoFx เลือกสถานะแพลตฟอร์ม ตรวจว่า CXSD เพิ่มหนึ่งครั้ง เวลาสะสมเพิ่มเท่ากับช่วงเข้าออกที่เสร็จแล้ว และไม่เกินช่วงเวลาของ guest อนุญาตตัวนับ 32 บิตวนรอบ ปฏิเสธข้อมูลขาดช่วง หลายเหตุการณ์ ค่าเริ่มใหม่ และรอบที่ออกจาก D0 หรือเริ่ม shutdown ไม่มีการวนรอให้ฮาร์ดแวร์เปลี่ยนค่า จึงอาจนับต่ำกว่าจริงเมื่อ AOP อัปเดตช้าหรือมีการแย่งสิทธิ์อ่าน

รายงานสะสมหลังบูตผ่าน [PEP_PPM_PLATFORM_STATE_RESIDENCY](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/pepfx/ns-pepfx-_pep_ppm_platform_state_residency) ในหน่วย 100 ns ด้วยอัตรา 25/48 ไม่ใช้เวลาจอดับ เวลาอยู่ใน WFI หรือค่าก่อนบูตแทน CXSD หากยังไม่มีช่วงที่อ่านได้จะไม่ส่งยอดให้ PoFx ค่า CXSD เป็นหลักฐานการพักของโดเมน CX เท่านั้น ต้องเทียบกับช่วง Modern Standby เดียวกันใน Windows เพื่อประเมิน DRIPS ของระบบ การมีทรัพยากร ACPI และการจำลอง Stage 2 ไม่รับรองสิทธิ์อ่านจริงของ Gunyah ในเฟิร์มแวร์แต่ละเครื่อง หาก EL2 ไม่อนุญาต การอ่าน MMIO อาจทำให้เกิด abort ได้

## Restart

PEP รับเฉพาะ `IRP_MN_SET_POWER` แบบ system ที่ระบุการปิดเครื่องอย่างชัดเจนเพื่อเริ่มหยุดงาน รองรับการแจ้ง shutdown ซ้ำจากหลาย CPU ยกเลิกการวัดที่ข้ามเหตุการณ์ และตัดการรอ `KeFlushQueuedDpcs` ทั้งระบบในรุ่นที่ปิด DDR DPC อยู่แล้ว เส้นทางรันไทม์ของ `ResetSystemRuntimeDxe` เฉพาะ NP05J ทำ Warm/Cold ผ่าน `ResetCold` โดยข้ามการรายงานสถานะและการแตะ debug payload ที่อาจไม่พร้อมหลังปิดอุปกรณ์ ใช้ PSCI SYSTEM_RESET ของ UEFI เดิม ถ้า firmware ส่งคืนข้อผิดพลาดจะใช้ PS_HOLD เฉพาะเมื่อมีที่อยู่ที่ใช้ได้ ล้าง pointer หากแปลงเป็น VA ล้มเหลว

ยังไม่มี trace ระบุจุดค้างจริง คอมเมนต์ในไดรเวอร์ 6.0.5.0 ระบุความเป็นไปได้ที่ Windows จะติดช่วงหยุด CPU หรือ GIC ก่อนเรียก UEFI เส้นทางดังกล่าวยังค้างได้ รุ่นนี้ไม่ใช้ทางลัดยิง SMC จาก PEP หาก PSCI ส่งคืนและไม่มี fallback ที่ใช้ได้ ระบบอาจหยุดอยู่ใน `CpuDeadLoop` การทดสอบจำลองตรวจลำดับคำสั่งจนถึงจุดนั้น

## วิธีแปลผลจากเครื่องในอนาคต

สคริปต์ `Read-Np05jOledStandby.ps1 -V31` ตรวจเจ้าของ PEP เพียงตัวเดียว เวอร์ชันไดรเวอร์ FACP และ IOCTL `0x002261D8` แบบอ่านอย่างเดียว ขนาด 96 ไบต์ ควรเก็บค่าก่อนพักและหลังตื่นโดยไม่เปิด polling ระหว่างพัก ใช้ `-SleepStudy` เพื่อขอรายงาน Windows เพิ่มในรอบหลังตื่น สคริปต์ไม่ติดตั้งไดรเวอร์หรือเปลี่ยนค่าไฟ

1. ตรวจ `powercfg /a`, `PoFxStatus=0`, `Requested=Mapped=Ready=1`, `Accepted=0xFF`, `ClockHz=19200000` และ `BootTime` เดียวกัน
2. เทียบผลต่าง `Attempts`, `Empty`, `Rejected`, `Vetoes`, `Contention`, `CxsdTransitions` และ `Cxsd100ns` หารผลต่างตัวสุดท้ายด้วย 10,000,000 เพื่อได้วินาทีที่ยืนยันได้ หากมีแต่ `Empty` หรือ `Rejected` ยังไม่มีหลักฐานว่ารอบนั้นเข้า CXSD
3. เทียบกับ SleepStudy และ ETW ช่วงเดียวกัน ตรวจเวลาพักจริง การกลับมาทำงานของจอทั้งสองลิงก์และ touch รวมถึงเหตุการณ์ Restart และเวลาบูตใหม่ เก็บหลักฐานว่าถึง UEFI หรือไม่ก่อนสรุปต้นเหตุ

## การตรวจซ้ำแบบออฟไลน์

ใช้ Python ที่มี Unicorn, Capstone, pefile และ WDK overlay ของโปรเจกต์ เริ่มจาก root ของ workspace ลำดับนี้สร้างไฟล์ในไดเรกทอรี build และเปลี่ยน ACPI ที่ใช้งานอยู่ชั่วคราว

~~~bash
set -eu
work=$(mktemp -d)
cp Mu-Silicium/Mu-np05j.img "$work/prior.img"
python3 tools/build_oled_standby.py --v31
python3 tools/build_acpi.py --stage 5 --s0ix --oled-standby --coord-s0ix --verify-all
for mode in DEBUG RELEASE; do
    (cd Mu-Silicium && python3 build_uefi.py -d np05j -r "$mode")
    cp Mu-Silicium/Mu-np05j.img "$work/$mode.img"
done
python3 tools/verify_memory_map.py
python3 tools/test_v31_coord.py
python3 tools/verify_v31_reset.py "$work"
python3 tools/verify_oled_standby.py "$work" --v31
NP05J_TEST_IMAGES="$work" python3 tools/emulate_bootshim_chain.py
python3 tools/build_acpi.py --stage 5 --oled-standby --verify-all
cp "$work/prior.img" Mu-Silicium/Mu-np05j.img
~~~

รอบนี้ตรวจ DSDT Stage 0 แยกและ Stage 1–6 พร้อม 7 ตารางหลัก ตรวจ FD, FV และ DXE ที่ดึงจากอิมเมจเทียบกับผล build จริง QEMU ผ่าน 60/60 รวมสองโหมดในชุดเดียว และผ่านการรัน PEP เพิ่มที่ EL1 บน RAM จำลอง RPMh แบบอ่านอย่างเดียวภายใต้ Stage 2 การจำลอง ARM64 ด้วย Unicorn ผ่าน 8/8 กรณี Reset และ 45 เส้นทางไดรเวอร์จอที่จำลองการเขียน DSI ไม่ได้บูต Windows หรือรัน Gunyah และ AOP ของแท็บเล็ตจริง

ยังมีคำเตือนจาก `SiliciumPkg.dsc.inc` เรื่อง `HwResetSystemLib` และการคัดลอกสัญลักษณ์ PDB ที่ไม่มีใน RELEASE ตรวจจากไบนารีแล้วว่าเส้นทาง runtime ที่เชื่อมเข้าอิมเมจเรียก SYSTEM_RESET ทั้งสองโหมด FVMAIN เหลือเพียง 2,360 ไบต์ใน DEBUG และ 1,336 ไบต์ใน RELEASE คืนค่า FACP, DSDT และ `Mu-np05j.img` ใน workspace กลับเป็น v30 control ที่ปิด bit 21 แล้ว ผล build ระหว่างทางใน `Mu-Silicium/Build` ยังเป็น v31 เพื่อเก็บ symbol และ map สำหรับการตรวจซ้ำ ไม่ได้เปลี่ยนแพ็กเกจ Stage 1 หรือแฟลชเครื่อง
