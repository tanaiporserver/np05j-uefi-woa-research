# NP05J qcpep8750 v31.1 บน Windows ARM64

วันที่ 15 ธันวาคม 2026 เวลาไทย ทดสอบต่อจาก [การติดตั้ง v31](np05j_v31_live_install_20261215.md) บน REDMAGIC Astra, Windows 11 ARM64 26300, EL1 ใต้ Gunyah EL2 ใช้เครื่องผ่าน MCP ไม่ได้แฟลช ไม่เปลี่ยน BCD, firmware หรือพาร์ทิชัน Android

## ผล Restart จาก 6.1.0.0

เวลา 09:42:32 น. Windows รับคำสั่ง Restart แบบไม่บังคับปิดแอป รหัส 0 บันทึกตาม RecordId จาก Kernel-General 12 เดิม 22473 ผ่าน User32 1074 (22577), EventLog 6006 (22581), Kernel-Power 109 (22593), Kernel-General 13 (22595) และบูตใหม่ 12 (22596) ผู้ใช้ต้องกด Power เองจึงเข้า Windows ได้ **Restart อัตโนมัติไม่ผ่าน** บันทึกเหล่านี้แยกไม่ได้ว่าค้างช่วงส่งต่อให้เฟิร์มแวร์หรือเครื่องดับไปก่อน ไม่มีหลักฐานระบุคำสั่งสุดท้ายจากฝั่ง EL2

หลังบูต PnP เลือก oem129.inf สถานะ Code 0 แต่ Kernel-Processor-Power 55 ทั้งแปดคอร์ (22621–22628) บันทึก IdleStateCount=0 และ IdleImplementation=0 แม้ PEP รับ CPU ครบ mask 0xff รายงาน 1 state และอ่านทรัพยากร RPMh v4 ได้ที่ offset 0x68 นาฬิกา 19.2 MHz ตอน 09:45:34 น. จำนวน IdleExecutions และ Attempts เป็นศูนย์ การเรียก SetSuspendState คืนข้อผิดพลาด 50 จึงทดสอบปิดจอด้วย SC_MONITORPOWER เวลา 09:46:11 น. และเว้นการเรียก MCP ระหว่างช่วงวัด

## การแก้ 6.1.1.0

- DSDT มี `_LPI` แบบ WFI และไม่มี `_CST` จึงเปลี่ยน `PEP_PROCESSOR_IDLE_STATE_V2.CStateType` จาก 1 เป็น 0 เฉพาะบิลด์ --v311 ตาม [ข้อกำหนด PEP ของ Microsoft](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/pepfx/ns-pepfx-_pep_processor_idle_state_v2) คงการพัก EL1 แบบ WFI และ flag WakesSpuriously
- REA/Ghidra 12.2 และ Capstone ตรวจ fxppm.sys อ้างอิง 10.0.26100.4202 SHA-256 `a63dbbaf24cd561ffb095eec1a9647dd8ee1c010e5fbbba85b42f3fcd37beaec` จากอิมเมจ Windows ในโปรเจกต์ ใช้ public symbols ระบุ PepNotifyQueryProcessorIdleStatesV2 (RVA 0x2d790) เงื่อนไขที่ 0x2d89c–0x2d8ac ทดสอบ 0x78 เมื่อไม่มี bit 9 การจำลองฟังก์ชันนี้ด้วย Unicorn และบริการ OS จำลองได้ 0xc000000d เมื่อ flags=0x8f และ 0 เมื่อ flags=0x87 โดยกรณีหลังไปถึงการขอชื่อ state ไม่มีการแก้ไบนารี Microsoft
- หลัง IRP_MN_SET_POWER ระบุ SystemPowerState, PowerSystemShutdown และ PowerActionShutdownReset ต้องมี PEP_NOTIFY_PPM_ENTER_SYSTEM_STATE ยืนยัน PowerSystemShutdown ขั้นสุดท้าย และค่า DWORD EnablePepDirectPsciReset=1 เท่านั้น จึงขอ PSCI SYSTEM_RESET ครั้งเดียวผ่านตัวแปร atomic ไม่มีการวนลองใหม่หากคำสั่งคืนค่า ฝั่งพักไม่เปิด PSCI C4, SMC, HVC, QMP หรือเขียนรางไฟ
- การทดสอบออฟไลน์ดู [ผลตรวจ](np05j_v311_validation.txt) และ [แพตช์จาก v31](np05j_v311_live.patch) ใช้ `python3 tools/build_oled_standby.py --v311` ทดสอบด้วย `tools/test_v31_coord.py`, `tools/test_v311_reset.py <qcpep8750.sys>`, `tools/test_v311_fxppm.py <fxppm.sys>` และ `tools/verify_oled_standby.py <โฟลเดอร์ DEBUG.img กับ RELEASE.img> --v311` ใช้อิมเมจเดิมของ v31 ทั้งสองโหมด QEMU จำลอง EL1 และ Stage 2 ใช้ข้อมูล AOP จำลอง จึงวัดการพักจริงหรือยืนยันการตอบของ Gunyah ไม่ได้
