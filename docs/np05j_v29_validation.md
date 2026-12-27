# NP05J opt-v29 · Stage 5 · ผลตรวจวันที่ 15 ธันวาคม 2026

**QEMU ผ่าน 60/60 กรณีรวม DEBUG และ RELEASE** ทั้งสอง build รัน DXE ที่ EL1 ขณะเปิด MMU และใช้ Stage 2 ของ EL2 ในตัวจำลอง ยังไม่มีการบูตแท็บเล็ต แฟลช หรือยืนยัน Windows บนเครื่องจริง

[ไฟล์และแฮช](RELEASE_NOTES.md) · [ผลรายกรณี](np05j_v29_validation.txt) · [log เต็ม](../scratch/v29/final-qemu.log) · [การเปลี่ยนซอร์สและตัวทดสอบ](np05j_v29_changes.patch) · [ผลวิเคราะห์ v28](np05j_pakala_dxe_woa_design.md)

## สิ่งที่เปลี่ยน

| ส่วน | พฤติกรรมที่ตรวจได้ |
|---|---|
| [BootShim](../Mu-Silicium/BootShim/BootShim.S) | คงขนาด 1,024 ไบต์และ FD 3 MiB ที่ 0xA7100000 เลือกทิศทางคัดลอกตามตำแหน่งต้นทาง เมื่อปลายทางจะเขียนทับลูปที่กำลังรัน ให้เก็บข้อมูลท้ายต้นทาง 64 ไบต์ในรีจิสเตอร์แล้วใช้พื้นที่นั้นรันลูปชั่วคราว |
| [USB-C](../Mu-Silicium/Platforms/ZTE/np05jPkg/Drivers/Np05jUsbCTypeCDxe/Np05jUsbCTypeCDxe.c) | แยกสถานะเริ่มโหลดกับโหลด ADSP สำเร็จ ตรวจ QMP, NPA และ PIL ก่อนยอมรับ CDSP ตรวจรูปแบบและขอบเขต SMEM 480/94 ทุก 25 ms ถึง 1,500 ms ข้อมูลเดิมที่ค้างอยู่ไม่พอเปิดกลุ่ม CDSP |
| [PMIC GLink](../Mu-Silicium/Platforms/ZTE/np05jPkg/Drivers/Np05jPmicGlinkDxe/Np05jPmicGlinkDxe.c) | จำกัดคำขอค้างหนึ่งรายการ ตรวจ channel, owner, type, opcode, ความยาวและผลตอบกลับ แยกรอบการเชื่อมต่อ จำกัดเวลารอ ปิดช่องที่ BeforeExitBootServices ก่อนปล่อย IPCC ระงับการเปิดซ้ำเมื่อยังยืนยันการปิดไม่ได้ |
| [ACPI](../Mu-Silicium/Platforms/ZTE/np05jPkg/Drivers/Np05jAcpiPlatformDxe/Np05jAcpiPlatformDxe.c) และ [DSDT](../Mu-Silicium/Silicium-ACPI/Platforms/ZTE/np05j/DSDT.asl) | เรียก PrepareOsHandoff ที่ ReadyToBoot ได้ทั้งสองลำดับ ใช้ CDOK ค่าเดียวคุมอุปกรณ์ที่พึ่ง CDSP ใน Stage 5 สำรองตารางก่อนถอดและบันทึกผลสำเร็จหลังติดตั้งเท่านั้น |

Np05jCdspDiag คงขนาดเดิม โดย bit 6 หมายถึงพบลิงก์ใหม่ bit 7 หมายถึงหมดเวลา และ bit 8 หมายถึงพบสถานะเดิม ดู Smem94Magic และ Smem94Valid ร่วมกันเพื่อแยกกรณี item หายกับไม่มีรายการที่ใช้ได้ การเห็นลิงก์ยังไม่รับรองว่า FastRPC หรือ inference ทำงานได้

## ขอบเขตการตรวจ

- กรณี 1–9 ตรวจตำแหน่งโหลดที่ซ้อนกัน การเปิด cache ข้อมูล DTB ผิด และการตอบกลับของชั้นจำลอง กรณี 7 เริ่มที่ EL2 อยู่แล้ว ไม่มีการยกระดับสิทธิ์ของ guest นอกจากนี้ [การทดสอบ CRC](../scratch/v29/shim.log) แยก 7 ตำแหน่ง × 2 สถานะ MMU ได้ 0x5b9a88f5 ครบ 14 ครั้ง
- กรณี 10a/10b ใช้ FD เต็มของแต่ละ build ผ่าน HOB และ IORT ของ UFS ถึงจุดหยุดที่กำหนดใน EnvDxeEnhanced เมื่อแตะ IPA 0x16802030 จึงยังไม่ครอบคลุมการบูตถึง Windows, การรีเซ็ต หรือการส่งต่อจอจริง
- กรณี 11 ตรวจการบังคับใช้ Stage 2 กรณี 12 ตรวจผลสำเร็จ การกู้คืน และการปฏิเสธคำขอของเส้นทาง GunyahRm
- กรณี 13–15 รัน PE ของ GunyahRmDxe, USB-C, PMIC และ ACPI ที่แยกจากอิมเมจร่วมกับ DSDT จริง ใช้บริการ UEFI และอุปกรณ์จำลอง รวมถึง QMP, PIL และ GLink กรณี 15 ทั้งคู่ได้ EL=1, S2=1, VTTBR=0x40600000 และ SCTLR_EL1=0x30d01805 ค่านี้เป็นผลจาก QEMU เท่านั้น
- PMIC ทดสอบเฟรมสั้น ข้อความแจ้งเตือน opcode ผิด NACK การขาดการเชื่อมต่อ คำตอบจากรอบก่อน การหมดเวลาและการปิดซ้ำ การจำลองยังไม่ยืนยันกำลังชาร์จ USB-PD หรือการรับส่งจริงของ ADSP
- [ทดสอบ v28 ซ้ำ](../scratch/v29/legacy.log) พบข้อความพร้อมผิดทั้งสองกรณีตามคาด ส่วน v29 เมื่อขาด SMEM 94 หรือ valid=0 จะรอครบ 1,500 ms และให้ CDOK=0 ทั้งสอง build การจำลองติดตั้ง DSDT ใหม่ล้มเหลวคืนตารางเดิมได้ (rollback=1, CDOK=255) หากการคืนตารางเองล้มเหลว ฟังก์ชันคืน EFI_ABORTED แต่ callback ไม่สามารถรับประกันว่า boot manager จะหยุดได้

## ผลประเมิน AML ด้วย acpiexec

| CDOK | CDSS / NSP0 / SOCS / SYST | ADSS / SENS / GPU0 / UFS0 | SCM0 / TREE / PIL0 |
|---|---|---|---|
| 255 ค่าเริ่มต้นหรือคืนตารางเดิม | 0 | 15 | 0 |
| 0 เงื่อนไขไม่ครบ | 0 | 15 | 0 |
| 15 โหลด ADSP สำเร็จและพบลิงก์ CDSP ใหม่ | 15 | 15 | 0 |

ผลในตารางเป็นค่า _STA จาก AML การทำงานของไดรเวอร์ Windows ต้องทดสอบบนฮาร์ดแวร์อีกครั้ง โดยเฉพาะการบูตเย็นและบูตซ้ำ UFS 4Kn, จอ, touch, PEP, USB-C, เสียงและ sensors เมื่อ CDSP ถูกปิด

## การตรวจ build และพื้นที่

ตรวจ BootShim, FD, FVMAIN, PE ทั้งสี่, DSDT และตารางคงที่เจ็ดตารางเทียบกับผล build ผ่านทั้งสองอิมเมจ ACPI Stage 0–6 คอมไพล์และตรวจ round-trip โดยไม่มี error หรือ warning คง Stage 5 โดยปิด S0ix ที่เปิดใน v28 เพราะยังไม่มีผลทดสอบ PEP รองรับ คง ITS และ MMIO QTMR ปิด ตรวจ memory map 78 descriptors ครอบคลุม no-map 47/47 และตรวจแพตช์ DXE 16/16

| Build | FVMAIN เหลือ | FVMAIN_COMPACT ใช้จาก 3,145,728 ไบต์ | FD |
|---|---:|---:|---|
| DEBUG | 2,648 | 1,402,256 | [DEBUG.fd](../out/SILICIUM_UEFI_V29_DEBUG.fd) |
| RELEASE | 1,624 | 1,265,408 | [RELEASE.fd](../out/SILICIUM_UEFI_V29.fd) |

ทั้งสอง build มีคำเตือนเดิมจาก SiliciumPkg.dsc.inc บรรทัด 211 ว่า ArmPsciResetSystemLib.inf ไม่รองรับ HwResetSystemLib ไม่ได้แก้ไลบรารี upstream ในงานนี้

## ตรวจซ้ำจากรากโปรเจกต์

ใช้ผล build ของทั้งสองโหมดและ AML Stage 5 ที่ตรงกับอิมเมจ ชุดทดสอบ QEMU สร้างตัวจำลองใน tools/bootshim_emu จึงควรรันทีละชุด

```bash
python3 -B tools/verify_memory_map.py
python3 -B tools/verify_v29_handoff.py
python3 -Bu tools/emulate_bootshim_chain.py
(cd out/release && grep -E '  boot-np05j-s5-opt-v29(-debug)?\.img$' SHA256SUMS.txt | sha256sum -c -)
```

[สคริปต์ตรวจอิมเมจ](../tools/verify_v29_handoff.py) · [ชุด QEMU](../tools/emulate_bootshim_chain.py) · [log build DEBUG](../scratch/v29/DEBUG.log) · [log build RELEASE](../scratch/v29/RELEASE.log)
