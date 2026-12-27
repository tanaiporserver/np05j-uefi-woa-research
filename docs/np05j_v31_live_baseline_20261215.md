# NP05J ตรวจสถานะ Windows หลัง build v31

ตรวจแบบอ่านอย่างเดียวบน REDMAGIC Astra, Windows ARM64 build 26300 วันที่ 15 ธันวาคม 2026 เวลาประมาณ 09.27–09.29 น. ตามเวลาไทย การตรวจครั้งนี้เกิดหลังสร้าง [ชุดทดลอง v31](np05j_v31_qcpep8750_s0ix.md) ไม่ได้เปลี่ยนไดรเวอร์ ค่าไฟ BCD หรือเฟิร์มแวร์ และไม่ได้สั่งพักหรือ Restart เครื่อง

## หลักฐานจากบูตปัจจุบัน

| สิ่งที่ตรวจ | ผล |
|---|---|
| ACPI FACP | 276 ไบต์, checksum ถูกต้อง, flags `0x00300400` รวม Low Power S0 Idle |
| ACPI DSDT | 18,376 ไบต์, checksum ถูกต้อง, CDOK=0, มี PEP0 และทรัพยากร RPMh แบบอ่านอย่างเดียวของ v31 |
| Windows | `powercfg /a` แสดง S0 Low Power Idle แบบ Network Connected |
| PEP | `ACPI\QCOM0F17\0` ผูกกับ `qcpep8750` 6.0.5.0, `oem124.inf`, Boot, Running, PnP Code 0 |
| Registry ของบริการ | `EnableCoordS0ix=0`, `EnablePepDirectPsciReset=1`, `EnableCpussSleepStats=1`, `EnableDynamicDdrRpmh=1`, `EnablePsciC4Retention=0`, `EnableAossQmp=0`, `RailArbiterDryRun=1` ค่านี้เป็นค่าที่ตั้งไว้ ยังไม่ยืนยันว่าทุกเส้นทางทำงานจริง |
| Display | Adreno 830, ไดรเวอร์ 32.0.181.52, Code 0, โหมดขณะตรวจ 2400 × 1504 ที่ 60 Hz |
| Power requests | มีคำขอ DISPLAY จาก Antigravity ขณะตรวจ ไม่มีคำขอ SYSTEM ยังระบุไม่ได้ว่าเกี่ยวข้องกับการพักในอดีตหรือไม่ |
| BCD และ UFS | testsigning Yes, hypervisorlaunchtype Off, Disk 4 UFS เป็น read-only และ offline ทั้งก่อนและหลังตรวจ |

## เทียบไฟล์ใน workspace

อ่านตารางผ่าน GetSystemFirmwareTable แล้วเทียบ SHA-256 กับ ACPI ที่ใช้สร้าง v31 โดยเว้นเฉพาะ checksum, ตัวชี้ FACS/DSDT ใน FACP และค่า AML ที่ DXE แก้ตอนบูตใน DSDT ได้แก่ SOID, SIDV, SVMJ, SVMI, SDFE, SIDM, SOSN, PLST, SOSI, DDRC, DPBM, PUS4 และ CDOK ค่าแฮชหลังเว้นช่องเหล่านี้ตรงกันทั้งสองตาราง ผลนี้ระบุโปรไฟล์ ACPI ได้ แต่ระบุรุ่น DEBUG หรือ RELEASE หรือยืนยันไบนารี ResetSystemRuntimeDxe ไม่ได้

| ไฟล์ | SHA-256 |
|---|---|
| FACP หลังเว้นช่อง | `8592fecb60d0952d325555a4ce1cfb30505090eb6a27879e683849816b323fad` |
| DSDT หลังเว้นช่อง | `75a63d4ccf0f97de0861b852f2e86ee883122a44bbc1e83eaac60b84b39185e5` |
| SYS ตามพาธบริการ Windows ตรงกับ `windows-drivers/qcpep8750/qcpep8750.sys` 6.0.5.0 | `e81a50d0dfec7511c84dc0eddfbce42731a0fbb534aea867b6ba403bbaecade1` |
| SYS 6.1.0.0 ในแพ็กเกจ v31 | `cd1d522b4cd27462ff59d7569d42a88dd0a49eae864de2c6234e85c5df72437d` |

## การพักและ Restart

ในช่วงย้อนหลัง 24 ชั่วโมงก่อน 09.29 น. พบ Kernel-Power 507 จำนวน 18 รายการ ใช้ RecordId ของ Kernel-General 12 ล่าสุดเป็นขอบเขตบูต ทั้ง 18 รายการมาจากบูตก่อนหน้า มี 10 รายการที่ `SleepEntered=true` แต่ `DripsTransitions=0` และ `DripsResidencyInUs=0` ครบทั้ง 18 รายการ ส่วน `HwDripsResidencyInUs` เป็น UINT64_MAX ทุกครั้ง จึงไม่มีค่าฮาร์ดแวร์ที่ใช้สรุประยะเวลาได้ ยังไม่ทราบเวอร์ชันไดรเวอร์ของแต่ละบูตในอดีต

Kernel-Power 109 เมื่อ 09.24.30 น. ระบุ Power Action Reboot และตามด้วย Kernel-General 12 รอบใหม่ ไม่พบ Kernel-Power 41 หลังเริ่มบูตนี้ มีเหตุการณ์ 41 เก่าที่ 09.04.02 น. และก่อนหน้านั้นพร้อม BugcheckCode=0 ข้อมูลนี้ไม่ระบุจุดค้างหรือวิธีที่เครื่องกลับมาบูต การยืนยัน Restart ของ v31 ต้องมีหลักฐานว่ารันเฟิร์มแวร์และ PEP รุ่นที่ตรงกันขณะเกิดเหตุ

**ข้อสรุป** เครื่องใช้โปรไฟล์ ACPI ตรงกับ v31 ร่วมกับไดรเวอร์รุ่นเก่า การเปลี่ยนเฉพาะ registry ใน 6.0.5.0 จะไม่เพิ่มโค้ดวัด CXSD ของ 6.1.0.0 ต้องแยกผลของชุดนี้ออกจากการทดสอบ v31 ครบคู่
