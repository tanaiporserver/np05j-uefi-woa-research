# สถาปัตยกรรม ACPI Tables, Multi-Bus PEP, Thermal Management และ D3cold สำหรับ Qualcomm Mobile SoC ภายใต้ EL1 Gunyah Hypervisor (กรณีศึกษา SM8750 / NP05J)

> **สถานะเอกสาร:** Technical Architecture & Primary-Source Research Report  
> **ขอบเขตซิลิคอน:** Qualcomm SM8750 ("Pakala / Sun", nubia REDMAGIC Astra `NP05J`) เทียบเคียงฐานไดรเวอร์ Windows SC8480XP ("Glymur", `rel/11.1.4`)  
> **ระดับสิทธิ์รันไทม์ของ Windows:** EL1 Non-Secure HLOS ภายใต้ **Gunyah Type-1 Hypervisor (EL2)** + **QTEE / TrustZone (EL3 / S-EL1) XPU4/VMID Isolation**

---

## บทคัดย่อสำหรับผู้บริหาร (Executive Summary)

บนสมาร์ตโฟนและแท็บเล็ต Qualcomm ยุคใหม่ (`SM8750`) ซึ่ง Windows รันที่ระดับ **EL1** ใต้ **Gunyah Hypervisor** และ **XPU4 / RPU / VMID firewall** ของ TrustZone/AOP การออกแบบระบบที่เสถียรระดับ Production ต้องยึดหลัก 5 ประการ:

1. **ขอบเขตความปลอดภัย EL1 / XPU4 (Two-Zone Access Matrix):** แยก MMIO ที่ติด XPU/Stage-2 ออกจาก **7 ช่องทางควบคุมที่ฮาร์ดแวร์แยกสิทธิ์ระดับ DRV/EE ให้ EL1 อย่างปลอดภัย** (RPMh `APPS_RSC DRV 2`, `CMD-DB`, SPMI v7 เฉพาะช่อง `EE0`, AOSS QMP, CPUCP SCMI FastChannel, GCC/GPUCC/DISPCC เฉพาะสาขา HLOS, และ ADSP PMIC GLink)
2. **ตาราง ACPI Static + Dynamic (`FADT`, `MADT`, `GTDT`, `IORT`, `MCFG`, `PPTT`, `DBG2`, `DSDT`, Runtime SSDT):** ออกแบบให้รองรับการเปลี่ยนผ่านจากการตรึง `D0` (`_S0W=0`, `S0ix=0`) สู่ Idle/Sleep และ `D3cold` อย่างมีเสถียรภาพ 100%
3. **Multi-Bus Custom PEP (`PoFxRegisterPluginEx`):** ใช้ **Central Reference-Counted Vote Aggregator** บน `RPMh DRV 2` + Whitelisted Clock/GDSC Engine + EE0-Guarded SPMI เพื่อให้หลายบัสใช้ power rail/corner ร่วมกันได้โดยไม่ชน XPU และไม่ดึงไฟของบัสอื่นหรือ VM อื่นตก
4. **D3cold Lifecycle ต่อบัส (Tiered D3cold):** แยกกลยุทธ์ที่เหมาะสมระหว่าง `QUPv3` (Tier 1), `USB0` (Tier 2), `PCI0/WLAN` (Tier 3), `GPU0` F1 Slumber, และ `UFS0` Hibern8 (`D3hot`) พร้อมลำดับ **Save -> Quiesce -> Gate -> GDSC -> RPMh Drop -> Wake -> Cold Re-init**
5. **Thermal Management 3 ชั้น (Defense-in-Depth):** รวม ACPI `ThermalZone` (`TSENS0..3`) + ระบบ Kernel Race-Free Single-Writer (`Np05jThermalPerf` <-> `Np05jStubPep` ผ่าน `\Callback\Np05jThermalCap` และ Fan PWM ผ่าน EE0 SPMI v7) + Hardware BCL/CPUCP/PDP

---

## 1. ขอบเขตความปลอดภัย EL1 Gunyah และ XPU4/VMID Isolation

### 1.1 Zone A: รีจิสเตอร์/กลไกที่ต้องห้ามบน EL1 (ติด XPU / Stage-2 / BSOD)

| เป้าหมาย / บล็อกฮาร์ดแวร์ | Physical Address / ค่าที่เกี่ยวข้อง | อาการผิดพลาดหากแตะบน EL1 |
|---|---|---|
| **`apps_smmu` (SMMU-500 หลัก)** | `0x15000000` (Span `0x100000`) | `hal.dll` แตะ global SMMU regs -> Stage-2 Data Abort / RAMDUMP |
| **`GCC_RPU_XPU4` & Protected GCC** | `0x002F0000` (`0x4200`) | XPU4 Firewall SError ทันทีเมื่อเขียนรีจิสเตอร์ที่ล็อก VMID |
| **PCIe0 `PARF_SID_OFFSET` & v1 DBI** | `0x01C00234` (`+0x0234`), `0x0168/0x016C` | **XPU2-locked โดย QTEE/TZ** -> Trigger RAMDUMP ทันที |
| **UFS Inline Crypto Engine (`ICE`)** | `0x01D88000` (`0x18000`) | TZ/XPU-protected key slots -> SError หากแมปให้ HLOS |
| **Legacy `EL2 PDC` & `GICD` (ผ่าน `qcgpio`)** | `0x0B210010` / `0x17000000` | `qcgpio.sys` แมพ `GICB` เมื่อ `PDCV==0` -> Stage-2 Abort |
| **Non-EE0 SPMI v7 Peripherals** | `OwnerTbl[apid] & 0x7 != 0` | SPMI PMIC Arbiter XPU violation บนช่องของ AOP/ADSP/Modem |
| **`GX_CLKCTL` (`gx_clkctl_gx_gdsc`) Writes** | `0x03D68024` | แข่งสิทธิ์กับ `WinGMU_5` GPU micro-controller (`0x50020025`) |
| **Raw `SMC #0` & `HVC` (Hyper-V/VBS)** | `qcscm8480`, `QcTrEE8480`, `qcsecapp`, Hyper-V | `HVC` ชน EL2 Gunyah ทันที; unguarded `SMC` เสี่ยง VM trap |
| **PSCI `CPU_SUSPEND` `StateType=1` (Powerdown)** | เช่น `0x40000002` (`Bit 30 = 1`) | คอร์ที่เข้า idle จะสูญเสียบริบทบน EL1 -> Crash/RAMDUMP |
| **Reserved `no-map` & TZ GPIOs** | `gunyah_hyp@80000000`, `pvm_fw@824a0000`, `tz_*`, GPIO `40..43, 74` | Stage-2 Fault / XPU GPIO fault |

### 1.2 Zone B: 7 ช่องทางควบคุมระดับ EL1 ที่ปลอดภัย 100%

1. **`apps_rsc` DRV 2 (`qcom,rpmh-rsc`):** `0x16520000` (`drv-id=2`, `tcs-offset=0xD00`, `dist=0x2A0`, 3 AMC + 2 Wake + 2 Sleep TCSs) — โหวต VRM, ARC (`cx/mx/gfx/mmcx.lvl`), BCM (`MC0/SH0/CN0`)
2. **`cmd-db` (`qcom,cmd-db`):** `0x81C60000` (`0x20000`, Magic `0x0C0330DB`, Read-Only)
3. **`spmi0_bus` (SPMI v7 EE0-Only):** `core=0x0C400000`, `apid=0x0C402000`, `cnfg=0x0C42D000`, `OwnerTbl=0x0C42D700`, `obsrvr=0x0C440000`, `chnls=0x0C500000` — ตรวจ `(Owner & 0x7)==0` + `PERPH_TYPE` ก่อนเขียนเสมอ
4. **`aoss_qmp` Mailbox (`ipcc_mproc`):** `0x0C300000` (`0x400`), `ipcc@0x00406000`
5. **`cpucp` / `scmi` FastChannels:** `cpucp@0x17830000`, `shmem@0x17B4E000`, `GetReg=0x17842068/0x17842168`
6. **HLOS Clock Branches / Vote GDSCs / `kgsl_smmu`:** `GCC 0x00100000..0x002EFFFC`, `vote_ctrl 0x0015214C`, `GPU_CC 0x03D90000`, `kgsl_smmu 0x03DA0000`
7. **`tsens0..3` RO & ADSP `PMIC GLink`:** `0x0C228000..0x0C22B000` (47 sensors), `lpass` GLink via `IPCC`

---

## 2. แผนการยกระดับ 4 เฟส (Phase A -> Phase B -> Phase C -> Phase D)

### Phase A: Thermal Completeness & SPMI Coexistence
- เพิ่ม `TZC2` (`TSENS2 @ 0x0C22A000`, 16 sensors GPU/NSP) และ `TZC3` (`TSENS3 @ 0x0C22B000`, 9 sensors DDR/System) พร้อม `_PSV` (85°C = `3582`), `_PSL` (`CPU0..5` บน `TZC0`, `CPU6..7` บน `TZC1`), `_TC1`, `_TC2`, `_TSP`, `_HOT` (`3732`), `_CRT` (`3882`) ใน `DSDT.asl`
- เพิ่ม `FAN0` (`PNP0C0B`) และแก้ Stage-6 `SPMI <-> THRM` mediation ไม่ให้เสีย Fan PWM (`PM8550 SID1 0xEB00`) เมื่อเปิดอุปกรณ์ `SPMI`

### Phase B: Centralized RPMh DRV2 Voter & Whitelisted Clock/GDSC Engine ใน `Np05jStubPep`
- ขยาย `Np05jStubPep` จาก DDR-only TCS0 ไปสู่:
  1. **Refcounted VRM/ARC/BCM Voter** ครบ **3 AMC + 2 Wake + 2 Sleep TCSs** (`0x16520000 + 0xD00`, stride `0x2A0`) พร้อม Shared-Rail Reference Counting (`L1F`/`L3G` ร่วมระหว่าง PCIe0/USB0/UFS0; `smpd4`/`smpf5`/`ldof2`/`ldof3` ร่วมระหว่าง WLAN/BT; `cx.lvl`/`mx.lvl`)
  2. **Whitelisted GCC/GPUCC/DISPCC + GDSC Engine:** บล็อก `0x002F0000..0x002F41FF` (`GCC_RPU_XPU4`) และ `0x03D68024` (`gx_clkctl`) เด็ดขาด, รองรับ `VOTABLE` GDSC (`0x0015214C`) + `RETAIN_FF` + Bounded `5 ms` poll (`500 x 10 us`)
  3. **EE0-Guarded SPMI Helper** และ Device Manifest ผ่าน `PEP0` `_DSM`

### Phase C: Incremental Per-Bus D3cold Rollout
- ปลดล็อก `_S0W = 4` + `_PR0` / `_PR3` + `_DSW` **ทีละบัส** (ควบคุมผ่าน build/registry guard):
  - **Tier 1:** `QUPv3` (`I2C3/5/S`, `SPI4/TP00`, `UAR1/BTH0`) — refcount ร่วมกับ WLAN บน `smpd4/smpf5/ldof2/ldof3`
  - **Tier 2:** `USB0` (`URS0` / `DWC3 0x0A600000`) — มี `PEP_DPM_REGISTER_DEBUGGER_DEVICE` veto (ห้ามตัดไฟหาก KD-USB ทำงาน) + QMP PHY & `NB7VPQ904M` cold re-init
  - **Tier 3:** `PCI0` / `RP00` / `WLAN` (`WCN7861`) — full 129-step QMP Gen4 PHY + `PARF_SYS_CTRL` + `PARF_DBI_BASE_ADDR_V2` + iATU + `PARF_LTSSM` cold re-init (ห้ามแตะ `PARF_SID_OFFSET 0x0234` XPU2!)
  - คง `GPU0` ที่ Component F1 Slumber (`_S0W=0`, `GpuSlumberPepMode=2`) และ `UFS0` ที่ Hibern8 (`_S0W=3` หรือ `0`, ห้ามแตะ `ICE 0x01D88000`)

### Phase D: Opt-In S0ix / Modern Standby DRIPS
- เปิด `PEP_DPM_QUERY_PLATFORM_STATES` + `DEVICE_IDLE_CONSTRAINTS` + `gEnablePsciC4Retention=1` (`PSCI 0x00000004` `StateType=0` เท่านั้น) + RPMh Sleep/Wake TCS -> จึงค่อยตั้ง `NP05J_ACPI_S0IX=1` (`FADT.LOW_POWER_S0_IDLE_CAPABLE=1`)
