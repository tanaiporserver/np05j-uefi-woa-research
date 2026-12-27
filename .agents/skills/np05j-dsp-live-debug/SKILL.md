---
name: np05j-dsp-live-debug
description: Debug SM8750 ADSP, CDSP (Hexagon V79 NPU), Sensors, SMEM, SMP2P, IPCC, AOSS QMP, and FastRPC SMMU across UEFI Fastboot labs and live Windows 11 ARM64 tablets. Use when bringing up or diagnosing CDSP/NPU (QCOM0FA6/QCOM0FF0), ADSP SensorPD (QCOM1047), decoding Windows WPP .etl traces with Qualcomm PDBs, running UEFI Fastboot PIL probes, or executing remote PowerShell diagnostics via MCP.
---

# NP05J SM8750 DSP & Live Tablet Debug Runbook

Root: `/home/antigravity/np05j-woa`.

## 1. Binary-Verified SM8750 Hardware IPC & Memory Map
- **SMEM** (`SmemDxe.efi` + live lab3): phys `0x81D00000` (size `0x00200000`), TOC `"$TOC"` @ `0x81EFF000`, partition header `"$PRT"` (32 B), `smem_private_entry` (16 B, canary `0xA5A5`).
- **Exact SMP2P SMEM IDs** (`qcglink8480.sys` `0x14000fdb8` + lab3 hardware — **direction matters**):
  - **CDSP (`host=5`)**: `CDSP -> APPS (RX) = 94 (0x5E)`, `APPS -> CDSP (TX) = 432 (0x1B0)`, Crash = `601`
  - **ADSP (`host=2`)**: `ADSP -> APPS (RX) = 443 (0x1BB)`, `APPS -> ADSP (TX) = 429 (0x1AD)`, Crash = `423`
- **IPCC MPROC** (`0x00406000`, GSIV `261` = `GICD_ISPENDR[8]` bit 5 @ `0x16000220`):
  `SEND_ID` @ `0x0040600C` = `(client_id << 16) | signal_id` → AOP `(0, 0)`, ADSP `(3, 2)`, CDSP `(6, 2)`, SOCCP `(0x2E, 2)`.
- **AOSS QMP** (`0x0C300000` `aop_apps`): HLOS-owned R/W (`MAGIC=0x4D41494C`), strictly 32-bit MMIO writes, 64 B zero-padded payload (`{class: image, res: load_state|pwr_state, name: cdsp, val: on}`). **NEVER** read `0x0C330000` (`aop_cdsp`) or `0x0C340000` (`aop_adsp`) from APSS/UEFI (XPU synchronous abort).
- **CDSP PIL Prerequisites**:
  1. `HYP_ASSIGN` `0x82600000` (+1 MiB `global_sync_region`) → `HLOS(3) + CDSP(0x1E)` `RW(6)` via SCM `0x02000C16`/`0x1117`.
  2. Never invoke `FULL_CDSP (0x12)` if `FULL_CDSP_DTB (0x25)` failed (`PILProxyDxe ASSERT(0)` → ZTE RAMDUMP).
  3. CDSP Hardware Watchdog = GIC SPI `578` = INTID `610` (`GICD_ISPENDR[19]` bit 2 @ `0x1600024C`).
- **FastRPC SMMU** (`windows-drivers/Np05jSmmu500/src/np05j_smmu500.c` on `apps_smmu @ 0x15000000`):
  - ADSP SIDs `0x1003..0x1008`; CDSP SIDs `0x0C01..0x0C0E`, CDSP ARID base `0x18030000` (`0x17030000` in stock `qcadsprpc8480.inf` is wrong).
  - **SM8750 `SID_POS = 32` (`lsl #32`)**, NOT SC8480XP `lsl #56` (patch site in `out/np05j_desktop_driver_pack_work/components/QC8750/Drivers/Subsystems/HexagonNPU/qcnspmcdm8480.sys`: `0x14004159c`).

## 2. UEFI Fastboot RAM-Only Lab Procedure
Always boot via RAM (`fastboot boot out/release/boot-np05j-s5-cdsp-lab*.img`) — **never flash** untested UEFI to `boot_a` (safe `boot_a`: `boot-np05j-s5-sensors.img`).

Golden A/B verification order in `Np05jFastbootDxe`:
1. `fastboot oem boot-adsp`
2. `fastboot oem adsp-ping` (golden control — expects `slave-kernel = 0x00000006`)
3. `fastboot oem boot-cdsp`
4. `fastboot oem cdsp-ping` (expects `CDSP -> APPS` SMEM `94` reply after ringing `IPCC(6, 2)`)
5. `fastboot oem cdsp-smem-dump` & `fastboot oem cdsp-diag` (inspect SMEM `P[2](0,5)` items, crash `601`, WDOG `610`, IPCC `261`)

## 3. Live Windows Tablet & WPP `.etl` Debugging
- **Read-only user capture bundle**: `python3 tools/build_npu_sensors_diag.py` → `out/release/NP05J_NPU_Sensors_Diag.zip`.
- **Remote MCP PowerShell rule**: encode multi-line scripts as UTF-16LE Base64 and run `powershell -NoProfile -EncodedCommand <b64>` to avoid shell quoting corruption.
- **Buffering-mode WPP Autologgers** (`SMP2PWPP`, `qcipcc`, `nspmcdm`, `qcadsprpc`, `qcSenD`, `qcSensors`):
  1. Flush active WPP logger session via `logman update trace <Name> -fd` (flush to `.etl`) without disrupting boot state.
  2. Pull `.etl` to Linux and decode `0x9000` WPP records against `TMF:` GUID/msg_id tables extracted from Qualcomm `.pdb` files under `out/np05j_driver_staging/`.
- **Post-debug tablet hygiene**: delete temporary capture folders/scripts (`C:\Users\porserver\etw_out`, temp `run_*.ps1`) and verify Disk 4 remains `IsReadOnly=True, IsOffline=True`.
