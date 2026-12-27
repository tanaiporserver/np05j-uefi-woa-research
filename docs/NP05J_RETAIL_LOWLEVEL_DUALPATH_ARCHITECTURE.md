# NP05J (SM8750P) Retail Low-Level Dual-Path Architecture Specification

> **Target Platform:** nubia REDMAGIC Astra (`NP05J`) — Qualcomm SM8750P ("Sun"/"Pakala"), Oryon Gen 2 (`6+2`), 24 GiB LPDDR5X (`0x80000000..0xE00000000`), Retail `hyp.img` (`TZ.XF.5.29-00052-PAKALA`) + Gunyah Microkernel & Resource Manager (`rm.elf`).  
> **Scope:** Strictly **Defensive / Interoperability Engineering**. Zero Secure Boot, TrustZone, or XPU4 bypasses. All retail firmware interfaces remain sanctioned (`fastboot boot` RAM-only, `SMC 0x42000C16`, `SMC 0x42000601`, `SMC 0x42000609`, `HVC #0x6000..#0x6069`).

---

## 1. Executive Summary & Dual-Path Topology

สถาปัตยกรรมสำหรับเครื่อง Retail NP05J แบ่งออกเป็น **2 เส้นทางที่ทำงานร่วมกันได้โดยปลอดภัย (Dual-Path)**:

1. **Path 1 — Production NS-EL1 Coexistence (Default / Always-On):**
   - บูต Mu-Silicium UEFI และ Windows 11 ARM64 ที่ **NS-EL1** ภายใต้ Stock Gunyah EL2 + `rm.elf` โดยคงความเข้ากันได้ครบทุกชั้น (BootShim `MU-7` -> `GunyahRmDxe` `MU-1..MU-6` -> ACPI `--stage 5 --s0ix --vpu-pilot` + `IORT` `MU-8` -> Windows `Np05jGunyahVmm.sys` + `Np05jWhpGunyah` Peer Secondary VM `VMID 0x80`).
2. **Path 2 (Pattern C) — Sanctioned Read-Only EL2 Availability Probe + Clean-Room `hyp_mm.c` Verification:**
   - บนเครื่องจริงใช้คำสั่ง `fastboot oem el2-probe` เรียก **Read-Only `SMC 0x42000601` (`TZ_INFO_IS_SVC_AVAILABLE`, `ParamId=0x1`)** เพื่อตรวจว่า EL3 (`tz.img`) รองรับ `0x02000121` หรือไม่ โดยตั้งค่า `NP05J_ENABLE_EL2_EXIT_EXEC = 0` (ไม่เรียก `0x02000121` ตรง ๆ และคงอยู่ NS-EL1 เสมอหาก `avail == 0`).
   - บนสภาพแวดล้อม Offline QEMU AArch64 EL2 (`scratch/qhyp_sm8750p/`) ทดสอบครบทั้งสองสาขา: **Scenario E** (`avail=0` -> graceful NS-EL1 fallback) และ **Scenario F** (`avail=1` -> opt-in handoff สู่ clean-room `hyp_mm.c` `#if QHYP_SDM8750`).

```mermaid
flowchart TD
    L0["Layer 0: Retail Silicon Boot Chain (XBL_SC -> tz.img EL3 -> hyp.img + rm.elf EL2 -> ABL)"]
    L1["Layer 1: BootShim.S 0x400 B (MU-7 Overflow & Mailbox Guard + 0x819F5F00 GRMH/HYPM/NFDT)"]
    L2["Layer 2: Mu-Silicium UEFI NS-EL1 (GunyahRmDxe MU-1..MU-6 + IORT 256 KiB + Stage 5 s0ix vpu-pilot)"]
    P1["Path 1 (Default): Windows 11 ARM64 NS-EL1 + Np05jGunyahVmm.sys / Np05jWhpGunyah (Peer VMID 0x80)"]
    P2["Path 2 (Pattern C): fastboot oem el2-probe (Read-Only SMC 0x42000601; NP05J_ENABLE_EL2_EXIT_EXEC=0)"]
    QEMU["Offline QEMU EL2 Harness (scratch/qhyp_sm8750p): Scenario E Fallback & Scenario F -> hyp_mm.c"]

    L0 --> L1
    L1 --> L2
    L2 --> P1
    L2 --> P2
    P2 -. "Offline Dual-Branch Verification" .-> QEMU
```

---

## 2. Evidence Discipline Matrix (`Observed` / `Inferred` / `Unknown`)

### Observed (ยืนยันจากไฟล์, ไบนารี, และ ramdump จริง)
| Item | Observed Artifact / Value | Reference |
|---|---|---|
| `SMEM_USABLE_RAM_PARTITION_TABLE` | Item 402 @ `PA 0x81D06AD0` (`magic1=0x9DA5E0A8`, `magic2=0xAF9EC4E2`, `version=3`, `num_partitions=14`, stride `0x48`) | `SMEM_81D00000.bin + 0x6AD0`, `scratch/qhyp_sm8750p/tests/fixtures/np05j_smem_ram_v3_live.bin` |
| Stage-2 PT Pool Formula | `ceil_GiB(24) * 0x800000 + 0xA00000 + 0x100000 = 0x0CB00000` (`203 MiB`), `base = 0x8B3500000`; `HYP_HIGH_CARVEOUT = 0x8AF300000 + 0x10D00000` | `CD_BTIMM.BIN 0x880A8..0x882C0`, live `.bss` `HYP_DATA_80200000.bin` (`0x260A10`/`0x260A08`) |
| OCIMEM & DIAG Rings | `OCIMEM @ 0x14680000` (`0x2C000 B`): `[+0x720] = 0x146A4000` (`TZ_DIAG "tzda"`), `[+0xB30] = 0x8028B000` (`HYP_LOG`, size `0x2000`), `IMEM_Cookie @ 0x146AA000` | `OCIMEM.BIN`, `scratch/qhyp_sm8750p/include/hyp_diag_imem.h` |
| Live Retail HYP Flags | `g_hyp_secure_mor_enabled=0`, `g_hyp_secure_launch_enabled=0`, `g_hyp_clean_evict_SWA_flag=0`, `g_hypx_enabled=0` | `HYP_DATA_80200000.bin` (`0x231190`, `0x231194`, `0x2311B4`, `0x260A1A`) |
| Oryon Gen 2 BHB | All 8 cores (`0..5, 8..9`) select `VBAR +0x2000` via `ID_AA64MMFR1_EL1.ECBHB == 1` (`CLRBHB -> +0x2800`) | `CD_BTDDR.BIN 0x008C54..0x008E70`, `HYP_DATA 0x25C5D8` |
| Retail HYP 47-Entry SMC Table | `0x02000601` (`TZ_INFO_IS_SVC_AVAILABLE`, `ParamId=0x1`, `FastBlockedHlos=0`) และ `0x02000C16` (`HYP_ASSIGN`, `ParamId=0x1117`) อยู่ในตาราง; `0x02000121` **ไม่อยู่** ในตารางและ `0x8be28` มี 0 callers | `Mu-Silicium/Platforms/ZTE/np05jPkg/Drivers/GunyahRmDxe/GunyahRmDxe.c#L118-L150` |
| BootShim Binary Size | `Mu-Silicium/BootShim/BootShim.bin` หลังเพิ่ม `MU-7` มีขนาด **1,024 ไบต์ (`0x400 B`)** พอดี (`ARMd` @ `+0x38`, `last_nz=0x3ec`) | `Mu-Silicium/BootShim/BootShim.S` |
| `kgsl_smmu` IORT Span (`MU-8` Verified on Silicon) | `0x03DA0000`, **`.Span = 0x40000` (256 KiB)** = `0x20000` Global + `0x20000` `CB0..CB24 @ +0x20000` (ตรงกับ `NFDT_LIVE_d1589000.dts:23662` `reg = <0x3da0000 0x40000>` และ `qcsmmu8750.inf:91`; **ทดสอบจริงพบว่า `0x20000` ตัด CBs ออกทำให้จอ Windows ไม่ติด**), `Flags = 0x3`, 5 HLOS ARIDs (`CP_P` SID 2 & `CP_CAMERA_PICS` SID 3 excluded) | `NFDT_LIVE_d1589000.dts#L23660-L23662`, `IORT.aslc#L141-L144`, `tools/build_acpi.py#L219-L223` |
| Live `fastboot oem el2-probe` (Retail NP05J) | `EL=1 Gunyah=1 GrmhF=0xBB Hypm=1/1`, `CTRL(0x02000C16) r0=0x0 avail=1`, **`EL2X(0x02000121) r0=0x0 avail=1`** (`smc_is_svc_avail @ 0x8bbc4` ใน `CD_BTIMM.BIN` forward ไป EL3 `tz.img` ที่ `0x156b5a68 -> 0x156cb190` ซึ่ง match `0x02000121` @ `0x156cc9b0`) | Live retail hardware test `2026-12-22`, `CD_BTIMM.BIN` (`0x4b9dc`/`0x4bc40`), `scratch/tz_02000121_audit/tz.img` |
| `tz.img` `SMC 0x02000121` Handler & EL3 Gate (`NP05J_OS11.0.17/tz.img`, SHA-256 `48c3bb68...2deeb7e1`, `TZ.XF.5.29-00052`) | Lookup `0x156cb190` (`0x156cc9b0..0x156cc9dc`) แมป `0x02000121` (`param_id=0x23`, `flags=0x0`) -> **`handler 0x15723038`** (`PHDR[8]`, file off `0x10f038`, 12 insns): ไม่ได้ทำ EL2 exit เลย! ทำแค่ `arg2==0 -> return 0`, `arg2!=1 -> return -1`, `arg2==1 -> *(uint8_t*)0x157e7590 = 1; return 0;` (ไม่มีคำสั่งล้างกลับเป็น `0` ทั้งไบนารี; `PHDR[10]` initial=`0x00`). ตัวอ่านเพียงจุดเดียวคือ `0x15723008` -> ถูกเรียกจุดเดียวที่ `0x156b5da8` ใน Main EL3 SMC Dispatcher `0x156b5c34`: **เมื่อ `0x157e7590 == 1` จะบล็อก SMC ทุกตัวที่ `(smc_id & 0xFF00) != 0x0200` ด้วย `-1` (`E_FAILURE`) ตลอดการบูตจนกว่าจะ cold reset** (เหลือเฉพาะ service `0x02` `TZ_SVC_PIL`: `0x02000201..0x0200021d`). `0x156b5fb4..0x156b6084` อนุญาตทั้ง `vm_type==3` (HLOS) และ `4` (HYP) ผ่านไป validator `0x156b49ac` | `scratch/tz_02000121_audit/tz.img` (`0x156cc9b0`, `0x15723038`, `0x15723008`, `0x156b5da8`, `0x156b49ac`, `0x156b6470`) |
| `hyp.img` (`CD_BTIMM.BIN` + `CD_BTDDR.BIN`) Main HLOS SMC64 Handler & 3-Layer Policy (`SHA-256: 52204253...3ebe276ee`) | เส้นทางครบวงจรจาก HLOS (`VMID 3`, `vm_type=3`): `0x05f5f0` (`EC=0x17` SMC64; `EC=0x13` SMC32 ฉีด abort) -> `0x0160b0` (`CD_BTDDR.BIN`) -> `0x04f400` (`qhee_soc_msg_forward`, `qhee_soc.c`) -> `0x097d88` -> `0x0984f0` -> **`0x08be70` (`hyp_smc_main_handler`)** -> `0x08e438` (`hyp_forward_smc_to_el3`). นโยบายกรอง 3 ชั้น: **Layer 1 (Gunyah `0x04f478..0x04f518`)** บล็อกเฉพาะ `{0x1c01, 0x1c02, 0x1902, 0x1905, 0xfd4d}` (`-1`) และดัก `{0x0609, 0x2403, 0x2404}`; **Layer 2 (HYP 47-entry `0x213000..0x213468`, `0x08bc04`)** มี 9 ตัวชี้ไป stub `0x08b520` (`-3`), นอกตารางทั้งหมดกระโดดไป `0x08bff4` ส่งต่อ EL3 ทันที (ส่วน `0x02000601` คืน `-14` fallback ส่งต่อ EL3); **Layer 3 (`0x08e3e4`, ตาราง 33 ตัว `@ 0x0d3c30`)** ไม่มี blocklist เพิ่ม แยกแค่ Fast (`0x0ce118`) vs Standard Yielding (`0x0cdf54`). **ยืนยัน `0x02000121`/`0x42000121` ไม่ถูกบล็อกใน EL2 และถูก forward ตรงถึง EL3 `tz.img` ผ่าน `0x0cdf54` ด้วย `vm_type=3`!** | `CD_BTIMM.BIN`, `CD_BTDDR.BIN`, `scratch/hyp_smmu_iort_analysis/docs/np05j_hyp_hlos_smc_handler_reconstructed.c` |

### Inferred
- การสอบถาม `SMC 0x42000601` (`TZ_INFO_IS_SVC_AVAILABLE`) สำหรับ `0x02000121` ควบคู่กับ control ID `0x02000C16` เป็นวิธี read-only ที่ปลอดภัยที่สุดในการตรวจสอบสถานะการรองรับของ EL3 (`tz.img`) โดยไม่เกิด side-effect กับ Gunyah EL2 บนเครื่อง retail
- การแทนที่ `DC IVAC` (`InvalidateDataCacheRange`) ด้วย `DC CIVAC` (`WriteBackInvalidateDataCacheRange`) ใน `GunyahRmDxe` และก่อน `MEM_LEND` ป้องกันการทิ้ง dirty neighbor data บน cache line 64B และการค้างของ cache line ก่อน Stage-2 ownership revocation

### Unknown
- ไม่มีช่องว่างคงเหลือบนเส้นทาง HLOS `SMC64 -> Gunyah EL2 (CD_BTDDR.BIN + CD_BTIMM.BIN) -> EL3 (tz.img)` สำหรับ `SMC 0x02000121` (ย้ายหลักฐาน `CD_BTIMM.BIN` main SMC handler ขึ้น `Observed` ครบสมบูรณ์แล้ว)

> [!CAUTION]
> **Static Audit Verdict สำหรับ `SMC 0x02000121` บน Retail `NP05J_OS11.0.17/tz.img`: `NO-GO` (ห้ามเปิด `NP05J_ENABLE_EL2_EXIT_EXEC = 1`)**  
> 1. `0x15723038` **ไม่ได้ถอด Gunyah EL2 หรือสลับ EL2 -> EL1/EL2** เลยแม้แต่น้อย  
> 2. การเรียก `0x02000121` ด้วย `arg2 = 1` จะเขียน `*(uint8_t *)0x157e7590 = 1` แบบทางเดียว (reset ไม่ได้จนกว่าจะ cold reboot) ทำให้ EL3 Dispatcher `0x156b5c34` (`0x156b5da8..0x156b5dc0`) **ปฏิเสธทุก TZ SMC ที่ไม่ใช่ service `0x02` (`TZ_SVC_PIL`) ด้วย `-1`** ส่งผลให้ `0x02000C16` (`HYP_ASSIGN`), `0x020006xx` (`TZ_INFO`), `0x020001xx` (boot/power/reset), `0x020005xx` (IO/SMMU), และ `0x320001xx` (QSEEOS/TA) พังทั้งหมดใน UEFI และ Windows  
> 3. จึงยืนยันเชิงสถาปัตยกรรมว่า **Path 1 (Production NS-EL1 Coexistence ภายใต้ Stock Gunyah EL2 + `rm.elf` + Peer Secondary VM `VMID 0x80`)** คือเส้นทางที่ถูกต้องและปลอดภัยเพียงเส้นทางเดียวสำหรับเครื่อง retail NP05J และต้องคง `NP05J_ENABLE_EL2_EXIT_EXEC = 0` ไว้ถาวร

---

## 3. Layer-by-Layer Architecture

### Layer 0 — Retail Silicon & Secure Boot Chain
- **Boot Chain:** `XBL_SC` -> `tz.img` (EL3) -> `hyp.img` (`TZ.XF.5.29-00052`, Gunyah EL2) + `rm.elf` (Resource Manager) -> `ABL` -> Android Boot Image v4 (RAM-only `fastboot boot`).
- **HLOS PA Envelope:** `ACVmConfig_t` จำกัด HLOS (`VMID 3`) ที่ 36-bit PA `[0x80000000, 0x10_0000_0000)` (`64 GiB`) และมี `HYP_HIGH_CARVEOUT` ที่ `0x8AF300000 + 0x10D00000` (ครอบคลุม Stage-2 PT Pool `0x8B3500000 + 0x0CB00000`).
- **Forbidden Boundaries:** ห้ามแตะ `apps_smmu @ 0x15000000`, XPU-locked `0x0C330000`/`0x0C340000`, TZ GPIOs `40..43, 74`, VMIDs `0x2D`/`0x31` (0 `allow_hlos=1` rules), หรือ banned SMCs (`0xC3000922`, `0x02000101`, `0x02000108`, `0x02000501/502`, `0x02000801..803`, `0x02000C01..C05`).

### Layer 1 — `BootShim.S` (`0x400 B`) & `0x819F5F00` Shared Mailbox (`MU-7`)
- **Shared 256-Byte Mailbox (`0x819F5F00..0x819F5FFF`, อยู่ใน `EfiReservedMemoryType` page `0x819F5000`):**
  - `0x819F5F00..0x819F5F7F` (`128 B`): **`GRMH`** — Persistent Gunyah EL2/DDR Handoff (รอด `ExitBootServices` เข้า Windows)
  - `0x819F5F80..0x819F5FA7` (`40 B`): **`HYPM`** — BootShim `HYP_ASSIGN` (`0x42000C16` สำหรับ `Global_SYNC @ 0x82600000`, 1 MiB) telemetry (scrubbed ที่ `ExitBootServices`)
  - `0x819F5FC0..0x819F5FDF` (`32 B`): **`NFDT`** — ABL FDT handoff header (`magic="NFDT"`, 64-bit XOR checksum)
- **`MU-7` Defensive Guard (`Mu-Silicium/BootShim/BootShim.S`):**
  - หลังตรวจ `x19` (8-byte aligned, `[0x80000000, 64 GiB)`) และ `w14` (`0x28 <= totalsize <= 16 MiB`) แล้ว ใช้ `adds x15, x19, x14; b.cs _SkipFdtHandoff` ตรวจ unsigned wrap, `sub x13, x15, #1; tbnz x13, #36, _SkipFdtHandoff` บังคับ `fdt_end <= 64 GiB`, และตรวจ non-overlap กับ `[x28, x16)` (`[0x819F5F00, 0x819F6000)`) โดยอาศัย invariant `x16 == x28 + 0x100` จากปลายลูป `.L_zero_mb_loop`

### Layer 2 — `Mu-Silicium` UEFI (`GunyahRmDxe` `MU-1..MU-6`, `IORT` `MU-8`, Stage 5 VPU Pilot)
- **`GunyahHcall.S` ABI Contract:** Gunyah EL2 entry รัน `mrs x18, esr_el2` และ clobber `x9..x17` ดังนั้น HVC64 wrapper (`#0x6000..#0x6069`) ต้อง save/restore `x18` และบังคับ `x4=0` (`HVC #0x601B`), `x3=0` (`HVC #0x601C`).
- **`GunyahRmDxe.c` Retail Hardening (`MU-1`..`MU-6`):**
  - **`MU-1` (`GunyahRmSendRpc`):** ปฏิเสธ `RecvSize > sizeof(RxBuf)` (`240 B`) ด้วย `EFI_PROTOCOL_ERROR` และตรวจ assembly overflow แบบ subtraction-safe
  - **`MU-2` (Cache Line Safety):** เปลี่ยน `InvalidateDataCacheRange` (`DC IVAC`) ทั้ง 5 จุด (`InfoPa`, `DtboPa`, `HypmMailbox`, `NfdtHdr`, `FdtPhysAddr`) เป็น `WriteBackInvalidateDataCacheRange` (`DC CIVAC`)
  - **`MU-3` (FDT Bounds & Bounded Strings):** ใช้ `SafeAlign4` + `FdtStrEquals` (จำกัดขอบเขต `SizeStrings` และกัน 32-bit wrap / `StructEnd` overrun) ครบทั้ง 3 FDT parsers (`GunyahFdtFindRmNode`, `GunyahValidateSunpGuestDtb`, `GunyahFdtGetChosenBootargs`)
  - **`MU-4` (`ProtoVmGetHypResources` / `GunyahRmDecodeHypResourcesReply`):** ใช้ `LocalRmErr` และ fail-closed เมื่อ `LocalRmErr != 0` แม้ caller ส่ง `OutRmError == NULL` พร้อมตรวจ multiplication overflow ก่อนคูณ `Count`
  - **`MU-5` (`MEM_LEND` Pre-Flush):** อัปเกรดเป็น `WriteBackInvalidateDataCacheRange` + `MemoryFence ()` ก่อน `MEM_LEND` ทุกเส้นทาง (`GunyahRmRunWsl2GuestConfigTest`, `GunyahRmRunVmSmoke`, `ProtoRunPhase0Wsl2Smoke`, `ProtoRunPhase1Wsl2Config`)
  - **`MU-6` (`GunyahAlignWbRangeChecked` / `GunyahEnsureWbMapped`):** บังคับ `[0x80000000, 64 GiB)` และตรวจ overflow ก่อนคำนวณ alignment และก่อนเรียก `gDS->GetMemorySpaceDescriptor`
- **ACPI Profile (`--stage 5 --s0ix --vpu-pilot`):**
  - `IORT.aslc`: `kgsl_smmu @ 0x03DA0000` **ต้องคง `.Span = 0x40000` (256 KiB = 128 KiB Global + 128 KiB Context Banks `CB0..CB24 @ +0x20000`)** ตาม live silicon DTS (`NFDT_LIVE_d1589000.dts:23662`) และ ARM MMU-500 spec (ห้ามลดเป็น `0x20000` ซึ่งตัด CBs และทำให้จอไม่ติด), ไม่มี `apps_smmu @ 0x15000000`, ไม่มี `CP_P` SID 2 หรือ `CP_CAMERA_PICS` SID 3
  - `FACP`: S0ix Bit 21 เปิด (`--s0ix`), PSCI via SMC; `MADT`: GIC MSI Frame (`0x16010000`), ไม่มี ITS; `GTDT`: ไม่มี MMIO QTMR; `DSDT`: Stage 5 + Iris VPU35 pilot (`SCM0`/`PIL0`/`TREE` + `GPU0`/`SENS`/`CDSS`/`NSP0`/`IPCC`)

### Layer 3 — Windows 11 ARM64 NS-EL1 & Peer Gunyah Secondary VM (`VMID 0x80`)
- Windows 11 ARM64 บูตที่ NS-EL1 โดยคง `GRMH @ 0x819F5F00` (`GRMH_FLAG_EBS_DONE`) และ preserved FDT (`EfiReservedMemoryType`)
- `windows-drivers/Np05jGunyahVmm` (`Np05jGunyahVmm.sys`) + `Np05jWhpGunyah` (`WinHvPlatform.dll` + `WhpVirtioBackend.c`) สื่อสารกับ `rm.elf` ผ่าน HVC64 MsgQ เพื่อสร้าง/จัดการ Peer Secondary VM (`VMID 0x80`) บน Gunyah EL2 โดยไม่ต้องยึด EL2 จากเครื่อง retail

### Layer 4 — Pattern C Read-Only Probe & Clean-Room `hyp_mm.c` Verification
- **On-Device Probe (`Np05jFastbootDxe.c` -> `fastboot oem el2-probe`):**
  - กำหนด `NP05J_ENABLE_EL2_EXIT_EXEC = 0` (compile-time read-only gate)
  - อ่าน `CurrentEL`, สถานะ `gNp05jGunyahRmProtocolGuid` (`GRMH`/`HYPM`/`TxCapId`/`RxCapId`), และยิง **read-only `SMC 0x42000601` (`ParamId=0x1`)** 2 ครั้ง:
    1. Control: `0x02000C16` (`HYP_ASSIGN`, คาดหวัง `avail=1`)
    2. Target: `0x02000121` (`HYP_EXIT_EL2`, รายงาน `R0`/`avail` ตรงตามจริงโดยไม่เรียก `0x02000121`)
- **Offline QEMU EL2 Harness (`scratch/qhyp_sm8750p/`):**
  - เชื่อม clean-room `hyp_mm.c` (`#if QHYP_SDM8750`) เข้ากับ `tools/bootshim_emu/el2_gunyah.c` ผ่าน `#ifdef QHYP_HYP_MM_HOOK` (คง `tools/bootshim_emu/el2_emu.elf` เดิมไว้ 100% แบบ bit-identical)
  - ครอบคลุม 5 Required QEMU Scenarios (`A`: MOR active + 5 S2 faults, `B`: TZ reject MOR, `C`: MOR inactive, `E`: Pattern C retail `avail=0` NS-EL1 fallback, `F`: Pattern C opt-in `avail=1` -> `0x42000121` -> `hyp_mm.c` verified)

---

## 4. Verification Matrix & Manual RAM-Only Procedure

### Automated Offline Verification Gates
1. **ACPI & Memory Map (`MU-8`):** `python3 tools/build_acpi.py --verify-all --stage 5 --s0ix --vpu-pilot` + `python3 tools/verify_memory_map.py`
2. **BootShim (`MU-7`):** `make -C Mu-Silicium/BootShim REQUIRES_KERNEL_HEADER=1 FD_BASE=0xA7100000 FD_SIZE=0x00300000` (`BootShim.bin == 1024 B`) + `test_bootshim_cmn_blo` (`8/8 PASS`)
3. **Real-Source `GunyahRmDxe.c` (`MU-1/3/4/6`):** `gcc -fsanitize=address,undefined -DNP05J_HOST_TEST tools/tests/test_gunyah_rm_mu_guards.c Mu-Silicium/Platforms/ZTE/np05jPkg/Drivers/GunyahRmDxe/GunyahRmDxe.c` + `test_mu_defensive_guards` (`12/12 PASS`)
4. **QHYP + Pattern C QEMU (`A/B/C/E/F`):** `make -C scratch/qhyp_sm8750p host-test target-check emu harness-regress qemu-test`
5. **UEFI Build + BootShim Chain Emulation:** `build_uefi.py -d np05j -r RELEASE` & `DEBUG` -> `NP05J_TEST_IMAGES=... python3 tools/emulate_bootshim_chain.py`

### Manual On-Device RAM-Only Procedure (Strictly NO `fastboot flash`)
```bash
# 1. Boot RAM-only (NEVER flash boot_a before full soak verification)
fastboot boot out/release/boot-np05j-s5-vpu-retail-hardened.img

# 2. Enter Mu Fastboot Menu (USB HS) and run the read-only Pattern C probe:
fastboot oem el2-probe
# Expected:
#   INFO EL=1 Gunyah=1 GrmhF=0x... Hypm=1/1
#   INFO TxCap=0x... RxCap=0x...
#   INFO CTRL(0x02000C16): st=Success r0=0x0 avail=1
#   INFO EL2X(0x02000121): st=Success r0=0x... avail=<0 or 1>
#   INFO PatternC: read-only (exec=0)
#   OKAY

# 3. Continue into Windows 11 ARM64 and verify GPU/IORT (kgsl_smmu 256 KiB) + Np05jGunyahVmm (VMID 0x80)
fastboot continue
```
