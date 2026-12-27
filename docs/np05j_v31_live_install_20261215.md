# บันทึกติดตั้ง qcpep8750 v31 บน NP05J

ตรวจเมื่อ 15 ธันวาคม 2026 ตามเวลาไทย อุปกรณ์ REDMAGIC Astra, Windows ARM64 build 26300 อ้างอิง [การตรวจครั้งแรก](np05j_v31_live_baseline_20261215.md) และ [แพ็กเกจทดลอง v31](np05j_v31_qcpep8750_s0ix.md)

## ก่อน Restart

- สำรอง `oem124.inf` 6.0.5.0 ด้วย PnPUtil พร้อม INF, SYS, CAT และ `Parameters.reg` ที่ `C:\Program Files\NP05J-v31-20261215-0930\prior` ตรวจแฮช SYS ที่สำรองแล้ว เก็บไฟล์สำหรับติดตั้ง v31 ที่ `C:\Program Files\NP05J-v31-20261215-0930\v31`
- ตรวจไฟล์ SYS, CAT และ INF เทียบ SHA-256 ทั้งก่อนและหลังส่งให้ Windows ตรวจ catalog บนโฮสต์ และตรวจ Authenticode ของ SYS และ CAT ใน Windows ได้ผล Valid ทั้งสองไฟล์
- PnPUtil ติดตั้ง `qcpep8750.inf` เป็น `oem129.inf` บน `ACPI\QCOM0F17\0` ส่งคืน 3010 ให้รีสตาร์ตเพื่อทำงานต่อ ตรวจซ้ำก่อน Restart ว่า PnP เลือก 6.1.0.0, บริการใช้ Start=0 และไฟล์ SYS ใน DriverStore ที่บริการชี้มี SHA-256 `cd1d522b4cd27462ff59d7569d42a88dd0a49eae864de2c6234e85c5df72437d`
- Disk 4 UFS มี IsOffline และ IsReadOnly เป็น True ไม่ได้แก้ BCD, ไฟล์ UEFI หรือพาร์ทิชัน Android
- ตรวจ DWORD ที่ `HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750\Parameters` ดังตาราง ค่าอื่นนอกโปรไฟล์คงเดิม

| ค่า | ก่อนติดตั้ง | ก่อน Restart |
|---|---:|---:|
| EnableCoordS0ix | 0 | 1 |
| EnableDynamicDdrRpmh | 1 | 0 |
| GpuSlumberPepMode | 1 | 0 |
| EnableCpussSleepStats | 1 | 0 |
| EnablePepDirectPsciReset | 1 | 0 |
| RailArbiterDryRun | 1 | 1 |
| LockIntSteerNoPark | 1 | 1 |
| EnableAossQmp | 0 | 0 |
| EnablePsciC4Retention | 0 | 0 |
| EnableAmuFeedback | 0 | 0 |

## การเริ่มระบบใหม่

Windows รับคำสั่ง Restart ครั้งเดียวเวลา 09:33:19 น. รหัสส่งคืน 0 ไม่มีการบังคับปิดแอป ก่อน Restart มี Kernel-General 12 RecordId 22337 การรีสตาร์ตรอบนี้เริ่มจากไดรเวอร์ 6.0.5.0 ที่โหลดอยู่ จึงยังไม่ใช่การทดสอบ Restart จากไดรเวอร์ v31 ที่โหลดใหม่

ผู้ใช้ยืนยันว่าเข้า Windows ได้แล้ว และ MCP กลับมาเชื่อมต่อได้ บันทึก System ตามลำดับ RecordId มี User32 1074 (22456), EventLog 6006 (22459), Kernel-Power 109 (22470), Kernel-General 13 (22472) และ Kernel-General 12 ใหม่ (22473) หลังเริ่มบูตรอบนี้ยังไม่พบ Kernel-Power 41 ในเวลาที่ตรวจ

## สถานะหลังบูต

| สิ่งที่ตรวจ | ผล |
|---|---|
| PnP | `ACPI\QCOM0F17\0` รุ่น 6.1.0.0, `oem129.inf` สถานะ OK, ConfigManagerErrorCode 0 |
| บริการ | `qcpep8750` Running, Boot Start, SYS SHA-256 ตรงตามแพ็กเกจ |
| ACPI | FACP flags 0x00300400 และ DSDT ยาว 18,376 ไบต์ มีทรัพยากร RPMh ของ PEP0 ทั้งสองตารางมี checksum ถูกต้อง แฮชก่อนและหลัง Restart ตรงกัน |
| Windows | `powercfg /a` มี S0 Low Power Idle แบบ Network Connected และ `IDLEDISABLE` เป็น 0 ทั้ง AC และ DC |
| PPM | PoFxRegStatus=0, PoFxRegSource=1, ScmiPepReady=1, CpuAcceptedMask=0xFF, CpuIdleStateCount=1 |
| IOCTL v31 | Version=1, Size=96, Requested=1, Mapped=1, Ready=1, ClockHz=19200000, CxsdOffset=0x68 |
| OLED และ Adreno | Subscriptions=3, PnP Code 0, 2400 × 1504 ที่ 60 Hz ขณะอ่าน ข้อมูลนี้ยังไม่ยืนยันการตื่นจาก Standby |
| UFS | Disk 4 IsReadOnly=True และ IsOffline=True |

### ค่า GPU ที่ถูกเขียนทับ

หลังบูต `GpuSlumberPepMode` ใน Registry กลับเป็น 1 ขณะที่ IOCTL ของไดรเวอร์ v31 คืนโหมดจริง 0 และตัวนับการปิด clock กับ CX GDSC เป็นศูนย์ พบ `Np05jHwDaemon` ใช้ `GpuPowerTier=3` และ `GpuPolicyCustom=0` สอดคล้องกับพฤติกรรมของ `EnforceGpuPolicyOnce` ใน [Np05jHwDaemon.cpp](../windows-drivers/Np05jControlCenter/Np05jHwDaemon.cpp) และ [Np05jGpuPolicy.h](../windows-drivers/Np05jControlCenter/Np05jGpuPolicy.h) ที่กำหนดโหมด PEP เป็น 1 เมื่อใช้ Tier 3

สำรองค่าเดิมของ daemon ที่ `C:\Program Files\NP05J-v31-20261215-0930\prior\GpuPowerTier.reg` และตั้ง `GpuPowerTier=2` กับ `GpuSlumberPepMode=0` หลังบูตให้ตรงกับโหมดที่ทำงานจริง ทั้งสอง tier ใช้ IFPC, SleepMode=3 และ DisableICG=0 เหมือนกัน คง `GpuAutoRollback=1` และ `GpuDcvsPreset=1` ไม่ได้สั่งรีสตาร์ตบริการหรือเครื่องอีก

ตรวจอีกครั้ง 09:40:22 น. หลัง daemon ประมวลผลรอบถัดไป พบ `GpuPowerTier=2`, `GpuTierApplied=2`, `GpuRollbackCount=0` และตรวจ DWORD ของ PEP ครบ 10 ค่าตรงกับตาราง ก่อนปิดการเชื่อมต่อเวลา 09:40:31 น. ตรวจ Disk 4 ซ้ำแล้ว ยังเป็น Offline และ ReadOnly

## ขอบเขตผลทดสอบ

ยังไม่มี Kernel-Power 506 หรือ 507 หลังบูตนี้ ตัวนับ Attempts, CxsdTransitions และ Cxsd100ns ยังเป็น 0 รอบนี้ยังไม่ได้สั่งเข้า Standby จาก PpmSeenMask ที่อ่านได้พบการสอบถาม QUERY_PLATFORM_STATES และ QUERY_IDLE_STATES_V2 แต่ยังไม่พบ QUERY_COORDINATED_STATES, QUERY_COORDINATED_DEPENDENCY หรือ IDLE_EXECUTE จึงยืนยันได้เฉพาะความพร้อมของ PEP และทรัพยากรที่แมป การใช้งาน coordinated idle โดย Windows และ DRIPS จริงต้องตรวจแยกในช่วงพักเครื่อง
