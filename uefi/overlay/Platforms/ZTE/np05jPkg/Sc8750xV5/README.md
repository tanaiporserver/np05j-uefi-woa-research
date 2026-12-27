# NP05J native fullchain v5 · SC8

โปรไฟล์ทดลองสำหรับ REDMAGIC Astra / NP05J, SM8750P SUNv2 เพิ่ม DXE แบบ AArch64 จำนวน 8 ตัวใน Mu-Silicium-np05j โดยใช้ลำดับบูตและบริการดั้งเดิมของ native fullchain v5 บนฐาน `0xA7100000` พอร์ตเฉพาะพฤติกรรมที่เทียบกับ SC8750X ได้และมีทางเรียกที่เหมาะกับ NP05J ใช้ชื่อ GUID ส่วนตัวเพื่อแยกจากบริการ Qualcomm ที่เครื่องมีอยู่แล้ว ขอบเขตแรกคือข้อมูลบอร์ด การแปลงคำขอ และการส่งผลไปยัง Windows

## ขอบเขตการพอร์ต

| ต้นทาง | ซอร์สที่สร้าง | สิ่งที่รันระหว่างบูต | สิ่งที่ยังจำกัด |
|---|---|---|---|
| S036 CmdDbDxe | [CmdDb.c](CmdDb.c) | อ่านผ่าน V039 ทั้ง 8 วิธี ตรวจที่อยู่ priority รุ่น slave และข้อมูลเสริมของ 16 key ด้วย driver index 0 | ค่า `.mol` บางรายการมีข้อมูลและ address 0 ได้ ห้ามนำไปโหวตทรัพยากร ไม่มีการย้าย scratch pointer ของ SC |
| S071 PILProxyDxe | [PilProxy.c](PilProxy.c) | จับคู่ 8 GUID กับ V079 ตรวจ revision และ callback ทีละตัว | ไม่เปิดไฟหรือโหวตแทนเจ้าของเดิม |
| S072 PILDxe | [Pil.c](Pil.c) | อ่านบริบทที่ V078 โหลดแล้ว เทียบชื่อ ตำแหน่ง ขนาด proxy และคู่ DTB กับ ADSP / CDSP ต่อ slot รวมการตรวจ SOCCP | `SelectPair` ใช้การค้นตามชื่อเมื่อผู้เรียกอนุญาตเท่านั้น คืนสำเนาและปฏิเสธคู่ข้าม slot ไม่มีการโหลดซ้ำแทน V098 |
| S073 GpiDxe | [Gpi.c](Gpi.c) | ตรวจ GPI1/GPI2 ที่ GSI 312–315 และ 621–624, `GPST`, `GPOK` และอ่านสถานะ clock 8 รายการผ่าน V047 เมื่อมี ID ชนิดที่ถูกต้อง | v5 ไม่มี GPI firmware provider แบบ N077 มีเฉพาะบริการอ่านเส้นทางและค้น provider ทางเลือก ยังไม่มีการเริ่ม DMA หรือจอง channel |
| S074 I2C | [I2c.c](I2c.c) | ตรวจ `I2C5/I2CS/I2C3/I2C4/I2C8` ที่ 100/400/1000 kHz และทดสอบการแปลง descriptor ใน RAM | อ่าน `0x0C,0x0B` เป็น `0x05,0x0B` และเขียน `0x0E` เป็น `0x07` การส่งจริงผ่าน `Transfer` ต้องมี handle ของ V029 ที่ผู้เรียกเปิดเอง |
| S144 SPI | [Spi.c](Spi.c) | ทำแผน SPI ที่ใช้ร่วมกับ V059 และทดสอบ 4 mode × 4 chip select ตรวจ `TP00` / `SPI4` | ใช้ ABI ที่ทราบ 3 ช่องเท่านั้น บอร์ดให้ TP00 ครอง `0xA90000`, IRQ 389, GPIO 162 จึงปฏิเสธการจับ SPI4 และไม่มีการส่งคำสั่งไปจอสัมผัส |
| S108 WinAcpiUpdate | [WinAcpiUpdate.c](WinAcpiUpdate.c) | ตรวจ ChipInfo V025 รุ่น `0x10007` และ chip ID 639 อ่านชิ้นส่วน 1–16 แล้วจัดเป็น mask ด้วยลำดับที่เทียบจาก S108 | รับเฉพาะค่า 0/1 ที่ครบทุกชิ้น เปิด getter ทาง `9349B7B6…` รุ่น `0x10002` เมื่อไม่มีเจ้าของเดิม ปฏิเสธ setter และไม่ประกาศ QTV ของ SC |
| S107 AcpiPlatform | [AcpiPlatform.c](AcpiPlatform.c) | ใช้ V093 ลงทะเบียน callback `DPBM` บนสำเนา AML และเผยแพร่ `OEM8` ครั้งเดียวด้วย ACPI Table protocol หลังคิว ReadyToBoot | V087/V088/V093 ยังเป็นเจ้าของเส้นทาง ACPI เดิม ไม่เปลี่ยน IORT, GPU, panel, GPST หรือค่า GPOK เอง |

`Snnn` หมายถึงโมดูล SC8750X, `Nnnn` หมายถึง NP05J stock, `Vnnn` หมายถึง native fullchain v5 ตามการวิเคราะห์ก่อนหน้า โปรไฟล์นี้ไม่มีไฟล์ไบนารี SC ในอิมเมจ และยังไม่มีผลยืนยันบนเครื่องจริง

## การประกอบเฟิร์มแวร์

ไฟล์ที่อยู่ใน `Platforms/ZTE/np05jPkg/Sc8750xV5` เป็นโปรไฟล์แยกที่บิลด์ได้โดยตรง ไม่แก้ค่าปริยายของ `np05j.dsc`, `np05j.fdf`, `DeviceBuild.py` หรือ submodule ของบอร์ด การเรียกบิลด์ปกติของบอร์ดจึงไม่เปิดส่วนทดลองนี้

1. `build_sc8.py` ตรวจ SHA-256 ของ `boot-np05j-native-fullchain-v5-a7100000-rel.img` ให้ตรงกับ `a56897f9bfe78275a4e1e600d91b2e663126502c85c001fbd791c244d1eb4225` สคริปต์ปฏิเสธ P2 และอิมเมจอื่น
2. สร้างเครื่องมือ Mu BaseTools จาก `Mu_Basecore` ในพื้นที่ชั่วคราว จากนั้นคอมไพล์ `Np05jSc8.dsc` และ `Np05jSc8.fdf` แบบ RELEASE / CLANGPDB / AARCH64 ได้ FFS ใหม่ 8 รายการ
3. `Tools/v5_image.py` ใช้ GenFv ประกอบ FVMAIN จาก FFS เดิม 109 รายการตามลำดับจริง ตามด้วย FFS ที่บิลด์ใหม่ทั้ง 8 ตัว ตรวจทุกไบต์เทียบกับการคำนวณตำแหน่งอิสระ คง APRIORI 89 GUID ซึ่งรวม DxeCore
4. ใช้ GenSec, LzmaCompress, GenSec และ GenFfs สร้าง GUID-defined section กับไฟล์ FV_IMAGE จากนั้นใช้ GenFv สร้างชั้นนอกที่จัดแนว 4 KiB และขนาด FD คงเดิม 3 MiB เก็บ SEC, BootShim, DTB และ ramdisk เดิม สร้าง Android boot v4 ด้วย `Resources/Scripts/mkbootimg.py`
5. สร้างชุดควบคุมโดยไม่เพิ่ม DXE ตรวจว่า FD ตรงกับ v5 เดิม รายงานว่าการบีบอัด gzip บนโฮสต์เดียวกันทำให้ทั้ง boot image ตรงกันหรือไม่ ตรวจชุดเสริมด้วย VolInfo และตรวจตำแหน่ง GUID ขนาดไฟล์ กับพื้นที่ท้าย FVMAIN ด้วย FMMT

ไฟล์บอร์ดเดิมนำมาจากอิมเมจที่ระบุ ไม่ได้คอมไพล์ไดรเวอร์ดั้งเดิมทั้งหมดใหม่ ผลบิลด์เก่าใน checkout มีไฟล์ที่ต่างและขาดจาก v5 จึงไม่ใช้เป็นต้นทาง บิลด์นี้ไม่อาศัยไฟล์ `.efi` เดิมในโฟลเดอร์ `Build` เพื่อประกอบฐาน

### วิธีบิลด์

ทดสอบบน macOS ARM64 ด้วย Python 3.12, LLVM และ LLD 23.1.5, make และเครื่องมือ C ของระบบ ต้องมี `Mu_Basecore` ที่รวม BaseTools, MdePkg, FMMT และสคริปต์ mkbootimg ของ Mu ไม่ต้องใช้ไฟล์ donor ในการสร้างอิมเมจ

จากราก Mu ที่มีโฟลเดอร์โปรไฟล์นี้ เลือกโฟลเดอร์ปลายทางว่างหรือชื่อใหม่

```sh
export PATH="/opt/homebrew/opt/llvm/bin:$PATH"
MU="$PWD"
P="$MU/Platforms/ZTE/np05jPkg/Sc8750xV5"
V5="$HOME/boot-np05j-native-fullchain-v5-a7100000-rel.img"
OUT="$HOME/np05j-sc8-release"
python3.12 "$P/build_sc8.py" --mu "$MU" --base "$V5" --out "$OUT"
python3.12 "$P/Tests/verify_image.py" "$OUT/boot.img" --base "$V5" --extension "$OUT/SC8.Fv"
(cd "$OUT" && shasum -a 256 -c boot.img.sha256)
```

เมื่อใช้ซอร์สจาก ZIP สามารถชี้ `P` ไปที่โฟลเดอร์โปรไฟล์ที่แตกไว้ แล้วกำหนด `--mu` เป็น checkout จริงได้เลย ใช้พาธของ Mu และพื้นที่ชั่วคราวที่ไม่มีช่องว่าง ระบุ `--temp-root` ได้ สคริปต์ต้องใช้ `clang`, `llvm-lib`, `llvm-rc`, `llvm-ar` และ `lld-link` ใน PATH หรือ `CLANG_BIN` ถ้าเครื่องมือคนละรุ่นให้ตรวจแฮชทุกชั้นก่อนใช้

**ใช้เฉพาะ `boot.img` สำหรับทดสอบบูต** ไฟล์ `SC8.Fv`, `FVMAIN.Fv`, `SILICIUM_UEFI.fd` และ `Drivers/*.efi` มีไว้ตรวจบิลด์ ห้ามใช้แทน partition image

## ตรวจซ้ำบนโฮสต์

`Tests/verify_image.py` ใช้ Python มาตรฐาน ตรวจแฮชอิมเมจที่คาดไว้และย้อนรูปแบบการเพิ่มโมดูลเพื่อพิสูจน์ FVMAIN ของ v5 เดิม ใช้ `--base` เพื่อเทียบ header และ SEC ทั้งช่วงโดยตรง

```sh
python3.12 "$P/Tests/verify_image.py" "$OUT/boot.img" --sha256 37fe70f4e6927323105d9f91995181dccf25f1d5fab4f4d810cbeeed008065d1
python3.12 "$P/Tests/catalog.py" --image "$OUT/boot.img" --base "$V5" --out "$OUT/evidence"
python3.12 "$P/Tools/Windows/build_reader.py" --out "$OUT/Windows-ARM64"
```

การทดสอบต่อไปใช้ QEMU system AArch64, EDK II virt firmware, mtools และ Python ที่มี `unicorn==2.1.4` กับ `uefi-firmware==1.17` คำสั่งติดตั้งอยู่ใน virtual environment ของชุดทดสอบเท่านั้น กำหนด `QEMU_EFI` หากไฟล์ BIOS อยู่ต่างตำแหน่ง ตัวทดสอบ EFI แยกจาก `boot.img` และปฏิเสธการรันเมื่อไม่พบ QEMU virt DT

```sh
TEST="$HOME/np05j-sc8-host-tests"
python3.12 "$P/build_sc8.py" --mu "$MU" --base "$V5" --out "$TEST" --with-test
cmp "$OUT/boot.img" "$TEST/boot.img"
python3.12 -m venv "$TEST/env"
PY="$TEST/env/bin/python"
"$PY" -m pip install 'unicorn==2.1.4' 'uefi-firmware==1.17'
Q="$TEST/checks"
mkdir -p "$Q"
"$PY" "$P/Tests/sec_handoff.py" --base "$V5" --image "$TEST/boot.img" --out "$Q/sec.json"
"$PY" "$P/Tests/dispatch.py" --base "$V5" --image "$TEST/boot.img" --out "$Q/dispatch.json"
"$PY" "$P/Tests/native_calls.py" --image "$TEST/boot.img" --out "$Q/native.json"
"$PY" "$P/Tests/independent.py" --base "$V5" --image "$TEST/boot.img" --build "$TEST" --out "$Q/independent.json"
"$PY" "$P/Tests/run_qemu.py" --build "$TEST" --out "$Q"
"$PY" "$P/Tests/reader.py" --image "$TEST/boot.img" --exe "$OUT/Windows-ARM64/ReadSc8.exe" --fixtures "$Q" --out "$Q/reader.json"
```

ในการทดสอบแบบเต็ม เพิ่ม `--database` ตามด้วยไฟล์ `CMD_DB_RECONSTRUCTED_1548.bin` และ `--references` ตามด้วยโฟลเดอร์ที่มีไฟล์ PE ที่ถอดจาก `S073`, `N077`, `S074` และ `S144` ในคำสั่ง `native_calls.py` ข้อมูลเหล่านี้เป็นหลักฐานอ้างอิงจากเครื่องพัฒนา จึงไม่ได้รวมใน ZIP หากไม่มีจะข้ามฐานข้อมูลจำลองและใช้พฤติกรรมที่บันทึกไว้สำหรับบางส่วนของการเปรียบเทียบ ขอบเขตแต่ละกรณีระบุใน JSON

## ข้อจำกัดและการอ่านผล

- `OEM8` เป็นตาราง ACPI 960 ไบต์แบบอ่านอย่างเดียวสำหรับบันทึก Boot Services รุ่นแรก ใช้ `Tools/Windows/oem8.py` ถอดไฟล์จาก `ReadSc8.exe` หรืออ่านสดบน Windows ด้วย `--live`
- `Started` ระบุว่า collector ได้ทำงาน `Succeeded` ระบุผลของการตรวจเฉพาะแถว `Native` ระบุว่า ABI ที่คาดไว้ตรง `Aml` ระบุการตรวจ AML ที่เกี่ยวข้อง การเห็น mask ครบไม่ยืนยันธุรกรรมฮาร์ดแวร์
- `DPBM` จะเขียนได้เฉพาะเมื่อข้อมูลของบอร์ดครบ เจ้าของบริการตรง และ V093 ส่งวัตถุ AML ชนิด DWORD สิบไบต์ที่ตรงชื่อ หากมี policy เดิมที่ต่างจากค่าที่ตรวจได้และไม่ใช่ 0 หรือ `0xFFFFFFFF` จะรักษาค่าเดิม
- V5 ไม่มี GPI provider ที่ทดสอบได้โดยตรง เงื่อนไข `Gpi.status=0x8000000E` ร่วมกับ `provider=0x8000000E` และ routes `0x1E/0x1E` หมายถึงพบการแมป AML แต่ไม่มี native GPI เครื่องจริงยังต้องตรวจการทำงานของ Windows แยกต่างหาก
- ค่า `0x8025` เป็น mask จำลองของชุดทดสอบเท่านั้น โค้ด DXE ไม่มีการตั้งค่า mask นี้ล่วงหน้า
- ไม่มีการบูตหรือแฟลชเครื่องจริงระหว่างพัฒนา ไม่มีผลพิสูจน์ด้าน OLED, GPU completion, S0ix หรือการทำงานหลัง resume

รายละเอียดรูปแบบอยู่ใน [Include/Sc8.h](Include/Sc8.h) และ [ตัวถอดผล](Tools/Windows/oem8.py) วิธีอ่านตารางบน Windows อิง [Microsoft GetSystemFirmwareTable](https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/nf-sysinfoapi-getsystemfirmwaretable)
