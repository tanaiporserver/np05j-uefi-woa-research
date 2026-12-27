# NP05J · v5 + SC8 DMA

โปรไฟล์นี้สร้าง boot.img สำหรับทดสอบ UEFI บน REDMAGIC Astra / NP05J (SM8750P) เท่านั้น ใช้ไฟล์ v5 + SC8 ที่ SHA-256 `37fe70f4e6927323105d9f91995181dccf25f1d5fab4f4d810cbeeed008065d1` เป็นอินพุต และเก็บผลในโฟลเดอร์ใหม่

## ส่วนที่เปลี่ยน

| ส่วน | หน้าที่ |
|---|---|
| [Gpi.c](Gpi.c), [Dma.c](Dma.c) | ตรวจ GPI1/GPI2 กับ DSDT, Chip ID, clock และเจ้าของเดิม จัดลำดับคำขอ และหยุดให้บริการเมื่อ ExitBootServices |
| [DmaGsi.c](DmaGsi.c) | จองช่อง GPII ที่ว่าง เริ่ม ER, TX และ RX ส่ง doorbell แล้วตรวจ event, RP, WP และสถานะก่อนคืนช่อง |
| [DmaMap.c](DmaMap.c) | ขอ V092 สร้าง translated domain สำหรับ QUP1_GPI หรือ QUP2_GPI ตรวจ SID, context bank และ TTBR0 ใช้หน้า 4 KiB ที่ IOVA 0x110000 ภายในคำขอเท่านั้น |
| [DmaBoard.c](DmaBoard.c), [DmaSerial.c](DmaSerial.c) | ตรวจทางเดิน XBL ก่อนเปิดพอร์ตจริง ยืม SE ผ่าน V029 หรือ V059 สร้าง TRE ตรวจสถานะ GENI และคืนค่าการตั้งค่า |
| [I2c.c](I2c.c), [Spi.c](Spi.c) | คง API เดิมและเพิ่มฟังก์ชัน Dma ให้ผู้เรียกใน UEFI |
| [Tools/v5_image.py](Tools/v5_image.py) | ล็อก hash ฐาน ใช้สำเนา PE ที่ไม่มีลายเซ็นของ V029 และ V059 เพื่อแก้การเปิด clock ซ้ำและการจัดสรรตาราง SPI 84 ไบต์ สร้าง checksum และตรวจผลแบบย้อนกลับ |
| [Tools/Windows](Tools/Windows) | อ่านตาราง OEM8 ที่ส่งต่อไป Windows และแยกผล DMA1 ออกจากผลตรวจบริการทั่วไป |

โมดูล CmdDb, PilProxy, Pil, WinAcpiUpdate และ AcpiPlatform ยังคง PE จาก v5 + SC8 เดิม ไฟล์ส่วนขยายมีครบแปดโมดูลเพื่อตรวจว่าเมื่อสร้างซ้ำได้ผลตรงกัน ไม่เพิ่มโมดูลทดสอบ QEMU ในอิมเมจสำหรับบอร์ด

## การเรียกใช้ใน Boot Services

อ่าน [Sc8Bus.h](Include/Sc8Bus.h) และ [Sc8Dma.h](Include/Sc8Dma.h) ก่อนเรียก ใช้ SC8_VIEW จากตาราง ACPI ของบอร์ดเดียวกัน ตรวจ `gNpScDmaProtocolGuid` ว่ามี Revision ตรงกับ SC_DMA_REVISION และ Size อย่างน้อย sizeof(SC_DMA_PROTOCOL) ก่อนใช้ส่วนต่อท้ายของ API บัส ตัวพอร์ตไม่ประกาศทับ GUID ของ Qualcomm GPI และไม่เปลี่ยนผู้เรียก FIFO เดิมเป็น DMA อัตโนมัติ

- เรียกแบบ synchronous ที่ TPL_APPLICATION หรือ TPL_CALLBACK ทีละคำขอ ผู้เรียกต้องใช้บัฟเฟอร์ที่อยู่ได้จนกว่าฟังก์ชันคืนค่าและแยก SC_DMA_RESULT ออกจากข้อมูลอื่น ตรวจ EFI_SUCCESS และ DmaDone ก่อนใช้ข้อมูล RX
- ใช้ `SC8_I2C_API.Dma(View, Uid, Slave, In, Count, Width, Result)` ที่ UID 12 กับ 0x0E หรือ UID 5 กับ 0x1C เท่านั้น ความถี่ 100 หรือ 400 kHz ตั้ง Mode, StretchUs และ Config1/2 เป็นศูนย์ เลือก Width 1 หรือ 2 ไบต์ ผู้เรียกเตรียม offset ตามลำดับไบต์ของอุปกรณ์และตั้ง Command เป็น 0
- อ่านโดยส่งสอง descriptor ตามลำดับ ตัวแรก Flags 0x0C มี offset ยาว Width ตัวที่สอง Flags 0x0B สำหรับรับข้อมูล 1 ถึง 16 ไบต์ เขียนโดยใช้ descriptor เดียว Flags 0x0E รวม offset กับข้อมูล 1 ถึง 16 ไบต์ คำสั่งเขียนมีผลกับอุปกรณ์จริง
- ใช้ `SC8_SPI_API.Dma(View, 21, Device, Tx, TxBytes, Rx, RxBytes, Result)` สำหรับ QUP2 SE2 ขนาดคำ 8 บิต CoreMode 1, CS 0–3, ClockPolarity และ ShiftMode อย่างละ 0 หรือ 1 ตั้ง MaxHz 600000 ถึง 10000000 ส่วนคำขออื่นให้เริ่มที่ศูนย์ ตั้ง Loopback 1 สำหรับวงจรทดสอบภายในเมื่อ SE พร้อม รองรับ 1–512 ไบต์ต่อทิศทาง ถ้าใช้ทั้งสองทิศทางต้องยาวเท่ากัน ถ้าไม่ใช้ทิศทางใดให้ส่ง NULL และ 0
- ก่อนใช้งานภายนอกต้องทราบว่าบัส อุปกรณ์และขาอยู่ในสถานะที่เหมาะกับคำสั่งนั้น พอร์ต SPI4 ของ TP00 ไม่อยู่ในกลุ่ม DMA นี้ GPI รับบัฟเฟอร์จากผู้เรียกแล้วสร้าง TRE เอง ไม่มีอินเทอร์เฟซส่งที่อยู่ทางกายภาพหรือสั่งรีจิสเตอร์ตามใจผู้เรียก
- ไม่ส่งคำขอซ้ำผ่าน FIFO เมื่อ DMA ล้มเหลว หากพบ DM_QUARANTINE ให้ยุติการทดสอบรอบนั้น เมื่อยังมีคำสั่งค้างหรือการถอด mapping ล้มเหลว ไดรเวอร์จะไม่คืนหน้าดังกล่าวกลับไปให้คำขออื่น

โปรไฟล์อาศัย GSI ที่แพลตฟอร์มเริ่มไว้แล้ว ไม่โหลดหรือเขียนพาร์ทิชัน qupfw การเปิดบัสภายนอกผ่าน provider เดิมอาจตั้งโปรแกรม SE ที่ยังไม่มีเฟิร์มแวร์ ในการตรวจบูตอัตโนมัติจะไม่เรียกเปิดพอร์ตภายนอก ไม่แตะ pinmux และไม่ออกคำสั่งอุปกรณ์ I²C

## สร้างใหม่

ใช้ Mu-Silicium-np05j ที่มี Mu_Basecore และ Resources/Scripts/mkbootimg.py ครบ รุ่นที่ทดสอบคือ Mu `30cadfb43a8c2a234117a5503ca5b5c0058116c1` และ Basecore `c96049e1353260dadb7477a5ab70dec868db6c65` บน macOS ARM64, Python 3.12.16, LLVM/LLD 23.1.5 และเครื่องมือ make ของโฮสต์ หลีกเลี่ยงช่องว่างในเส้นทาง EDK2 และโฟลเดอร์ชั่วคราว ใช้ CLANG_BIN หาก LLVM อยู่คนละตำแหน่ง

รันจากโฟลเดอร์ที่มี build_sc8.py โดยตั้ง MU ให้ชี้ checkout และ BASE_SC8 ให้ชี้ boot.img ฐานเดิม

```sh
python3.12 build_sc8.py --mu "$MU" --base "$BASE_SC8" --out ./build-dma --with-test
python3.12 Tests/verify_image.py ./build-dma/boot.img --base "$BASE_SC8" --extension ./build-dma/SC8.Fv
python3.12 Tools/Windows/build_reader.py --out ./win-reader
```

ตัด `--with-test` ออกได้หากต้องการเฉพาะอิมเมจ สคริปต์ใช้พื้นที่สร้างแยกและปฏิเสธอินพุตคนละ hash รวมถึง v5 ต้นฉบับที่ยังไม่มี SC8 และ P2 ตัวตรวจแบบมาตรฐานใช้ Python โดยไม่ต้องมี QEMU

## ทดสอบซ้ำแบบออฟไลน์

[Tests/regression.py](Tests/regression.py) รันชุดเต็มกับผลสร้างที่มี `--with-test` ใช้ Python ที่มี Unicorn 2.1.4, uefi-firmware 1.17, qemu-system-aarch64 และ EDK2 AArch64 สำหรับ virt ตั้ง QEMU_EFI หากใช้ตำแหน่งอื่น กำหนด `--uefi-python` เพิ่มได้หากติดตั้ง uefi-firmware แยกจาก Unicorn

```sh
python3 Tests/regression.py --base "$BASE_SC8" --build ./build-dma \
  --references "$PE_DIR" --trees "$DT_DIR" --database "$CMD_DB" \
  --firmware "$STOCK_QUPFW" --out ./test-dma
```

PE_DIR ใช้ไฟล์ N001, N034, N077, S073, S074, S144 จากการแยกเฟิร์มแวร์เทียบ DT_DIR มี XB01.dtb, SD00.dtb, V00.dtb ใช้ CMD_DB_RECONSTRUCTED_1548.bin และ qupfw.img ของ NP05J 11.0.17 ซึ่งเป็นข้อมูลต้นทางภายนอกชุดซอร์ส ตัวทดสอบอ่านไฟล์เหล่านี้เพื่อเปรียบเทียบเท่านั้น การสร้าง boot.img ไม่ต้องใช้ไบนารีเปรียบเทียบเหล่านี้

QEMU ทดสอบ UEFI, การประกาศบริการและ ACPI ส่วน Unicorn รันโค้ด ARM64 ของ PE ในสภาพแวดล้อมจำลอง เก็บผลการทดสอบทุกรอบแยกจากผลบนเครื่องจริง ดูสถานะของ GPI ทั้งสองใน OEM8 จากการบูตอิมเมจที่ต้องการทดสอบ
