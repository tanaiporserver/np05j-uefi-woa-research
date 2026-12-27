# สถาปัตยกรรม Chain DXE และกลไก TrustZone SMC ออกจาก Gunyah (EL1 → EL2) บน Qualcomm Mobile SoC

> **สถานะเอกสาร:** Technical Architecture & Primary-Source Research Report  
> **ขอบเขตเนื้อหา:** Boot Chain (`PBL -> XBL -> TZ/Gunyah -> ABL -> UEFI / U-Boot`), กลไก **`CONFIG_QCOM_EL2_GUNYAH_EXIT_SUPPORT`** (`boot0.h` + `gunyah_exit_boot0.h` + SMC `0x02000121`), การบูรณาการกับ **Chained Qualcomm DXEs (`Mu-Silicium`)** และ Dual-Path EL2 / EL1+KEP Fallback

---

## 1. กลไก TrustZone SMC Interface (`0x02000121`)

อ้างอิงชุดแพตช์ upstream U-Boot `arch/arm/mach-snapdragon` (`CONFIG_QCOM_EL2_GUNYAH_EXIT_SUPPORT`):

| ค่าคงที่ | ค่าฐานสิบหก | ความหมายตาม ARM SMCCC & Qualcomm SCM |
|---|---|---|
| **`TZ_EL2_SWITCH_SMC_ID`** | `0x02000121` | SiP Service Call (`0x02`), `QCOM_SCM_SVC_BOOT` (`0x01`), Command `0x21` (EL2 Hypervisor Switch) |
| **`TZ_EL2_SWITCH_PARAM_ID`** | `0x00000023` | 3 args: `arg0 = QCOM_SCM_RW (2)`, `arg1 = QCOM_SCM_VAL (0)`, `arg2 = QCOM_SCM_VAL (0)` |
| **`TZ_EL2_SWITCH_PARAM2_EXIT_GUNYAH`** | `0x1` | Sub-command สั่ง TrustZone/Gunyah ออกจากโหมด Gunyah และคืนสิทธิ์ `EL2` |

### ข้อกำหนดหลังกลับสู่ `EL2` (ARMv8 ARM Contract)
1. ตรวจสอบ `CurrentEL` (`(val >> 2) & 3 == 2`)
2. กำหนด `HCR_EL2` (`RW = 1`, ล้าง `VM`/`TGE`), `CPTR_EL2` (เปิด FP/SIMD/SVE)
3. เปิดสิทธิ์ Timer & GICv3: `CNTHCTL_EL2` (`EL1PCTEN | EL1PCEN`) และ `ICC_SRE_EL2` (`SRE | Enable`)
4. ล้าง TLB/Cache (`tlbi alle2; ic iallu; dsb sy; isb`) และตั้ง `VBAR_EL2` / `SCTLR_EL2` / `TTBR0_EL2`

---

## 2. รูปแบบการบูรณาการกับ Mu-Silicium Chained DXEs (Pattern C — แนะนำ)

- **Pattern A (Early Exit ใน `BootShim.S`):** สลับก่อน SEC/DXE — เสี่ยงทำให้ stock DXE (`ShmBridgeDxeLA`, `HALIOMMUDxe`, `TzDxeLA`) ล้มเหลว
- **Pattern B (ExitBootServices แบบ Radxa `EnvDxe`):** ช้าเกินไปสำหรับ Windows `winload.efi` ที่อ่าน `CurrentEL` ก่อนเรียก `ExitBootServices`
- **Pattern C (Two-Stage Pre-BDS Split + Graceful EL1/KEP Fallback):**
  1. รัน Stock + Custom DXEs (`DisplayDxe`, `UFSDxe`, `PILDxe`, `Np05j*Dxe`, โดยไม่โหลด `RmVmDxe`) ใน `EL1` จนฮาร์ดแวร์พร้อมครบ
  2. ก่อนเข้า BDS โหลด OS (`QcomEl2ExitDxe` หรือ Fastboot `oem el2-probe`), ทดสอบเรียก `SMC 0x02000121` (ควบคุมด้วย build flag `QCOM_EL2_GUNYAH_EXIT_MODE`)
  3. ตรวจสอบ `ArmReadCurrentEL()`:
     - **ถ้าขึ้น `EL2` สำเร็จ:** ตั้งค่า EL2 MMU/Timer/GIC, ข้าม KEP (`ErrataPatchesLib`), ตั้ง EL2 ACPI flags -> บูต OS ใน `EL2`
     - **ถ้า TZ ปฏิเสธ (`ENOTSUP` / ยังอยู่ที่ `EL1`):** Log non-fatal fallback -> เปิด KEP (`ErrataPatchesLib`) + EL1 Hardened ACPI -> บูต OS ใน `EL1` อย่างปลอดภัย 100%

---

## 3. สิ่งที่ปลดล็อกใน `EL2` vs สิ่งที่ `TZ/XPU4` ยังล็อกอยู่

- **ปลดล็อกใน `EL2`:** KVM/Hyper-V/VHE, `ACTLR_EL1`/AMU/GICv3 IRM (ไม่ต้องพึ่ง KEP), Stage-2 MMU traps ของ Gunyah
- **ยังคงล็อกโดย `EL3/XPU4` แม้ใน `EL2`:** `GCC_RPU_XPU4 (0x002F0000)`, PCIe `PARF_SID_OFFSET (0x01C00234)`, `UFS ICE (0x01D88000)`, Non-EE0 SPMI APIDs (`OwnerTbl != 0`), Secure DDR Carveouts & `PIL` PAS Auth — ดังนั้นกฎ Zero-XPU (`RPMh DRV 2`, `CMD-DB`, `EE0-guarded SPMI`, `AOSS QMP`, XPU4-safe whitelist) ยังคงจำเป็น 100% ทั้งใน EL1 และ EL2
