---
name: np05j-bsod-triage
description: Triage NP05J Windows/UEFI boot failures — BSOD bugcheck codes, Device Manager Code 10/31/43/52, UEFI synchronous aborts or ZTE RAMDUMP, black screens, minidumps, WPP ETL failures, and on-screen photos — and map them to the responsible stage, ACPI node, driver, or patch. Use when the user reports a crash, screenshot, photo of a BSOD/UEFI log, a .dmp, or a device not working.
---

# NP05J Failure Triage

Root: `/home/antigravity/np05j-woa`. Users often send photos/screenshots (`~/upload/`, `~/*.jpeg`) or dumps/logs.

## 1. Collect facts
- Which boot image (`boot-np05j-<variant>.img`, RAM-booted or `boot_a`?) and ACPI stage
- Which driver pack / hotfix version installed
- Exact symptom: bugcheck code + parameters + faulting module, Device Manager ProblemCode, last UEFI/Fastboot line, or hang point
- Read screenshots/photos directly via file viewer and transcribe exact codes/PC/ESR values.

## 2. Known signatures → first suspects
| Symptom | Likely cause | Where to look |
|---|---|---|
| Hang right after UEFI → Windows handoff | ITS/QTMR enabled, Hyper-V on, KEP shellcode, Winload | `tools/build_acpi.py` flags, BCD `hypervisorlaunchtype`, `ShellCode.h`, `Winload.c` |
| `INACCESSIBLE_BOOT_DEVICE` (`0x7B`) | UFS0 GSIV 297 / `UFSDxe` `.extra` trampoline | `Mu-Silicium/Silicium-ACPI/Platforms/ZTE/np05j/DSDT.asl` `UFS0`, `tools/dxe_patcher/patch_np05j_dxes.py` |
| `0x14E` boot loop after subsys/driver edit | Corrupt/incompatible `qcsubsys` or missing `GIO0` `_DSM` | Recover offline via WinRE `tools/build_audio_recover_v2.py` |
| `0x14F` `PDC_WATCHDOG_TIMEOUT` | S0ix enabled without PEP support | `Pakala/FADT.aslc` bit 21, `--s0ix` |
| `0xA` in `qcsubsys` / `0xFC` in custom `.sys` | QMI mutex at DISPATCH / non-exec `INIT` | `tools/patch_qcsubsys_qmi_init.py`, `/SECTION:INIT,ERD` |
| UEFI Sync Abort (`0x96000010` / `0x0C330000`) | Reading DSP-owned AOSS MSGRAM (`aop_cdsp`/`aop_adsp`) | XPU boundary: ONLY `0x0C300000` (`aop_apps`) is APSS-readable |
| ZTE RAMDUMP on `PIL FULL_CDSP (0x12)` | Missing `HYP_ASSIGN(0x82600000)` or `0x12` after failed `0x25` | `Np05jFastbootDxe.c` (`PILProxyDxe ASSERT(0)` guard + `0x02000C16`) |
| `NSP0` Code 43 (`CM_PROB_FAILED_POST_START`) / ADSP sensor fail | CDSP idle/no `SMP2P` reply, or `SID_POS=56` / wrong `AridBase` | Check `SMP2PWPP`/`qcipcc`/`nspmcdm` `.etl`, `qcnspmcdm8480.sys`, see `np05j-dsp-live-debug` |
| Code 52 / stale catalog | Missing 2015–2045 chain or stale `.cat` | `tools/qcdx8480_analyzer/build_cat_v2.py` + `osslsigncode verify -catalog` |
| Code 10 `0xC0000002` / Code 31 GPU | StubPep rejection / DPU version mismatch | `windows-drivers/Np05jStubPep`, `tools/build_gpu_code31_hotfix.py` |
| PCIe/Wi-Fi missing / BT stuck @ 115.2k | LTSSM not L0 / WCN7861 Peach PID `0x21` / standard HCI baud cmd | `tools/patch_qcwlan_peach.py`, `tools/build_bt_v20.py` |
| Audio silent / distorted / weak bass | SC8480 LPASS bases / missing `tfa98xx.cnt` / right-ch phase | `tools/patch_audio_sm8750.py`, `tools/build_audio_dsp_apo.py` |

Prior forensic write-ups: `docs/sm8750_el1_bsod_protection_audit.md`, `docs/sc8480_to_sm8750_port_report.md`, `docs/np05j_dxe_patch_report.md`, `docs/sc8480_deep_forensics.json`.

## 3. Isolate & Debug Live
- **Bisect by ACPI stage**: test lower-stage RAM image (`fastboot boot`), never overwrite `boot_a`.
- **Faulting `module+offset`**: open exact staged binary in `out/np05j_driver_staging/` or `out/patchkit_built/`, disassemble around RVA with Capstone ARM64.
- **DSP / Subsystems / Live Tablet**: use `np05j-dsp-live-debug` for UEFI Fastboot OEM probes (`oem cdsp-diag`, `oem adsp-ping`, `oem cdsp-ping`, `oem cdsp-smem-dump`) and Windows WPP `.etl` decoding (`SMP2PWPP`, `qcipcc`, `nspmcdm`).

## 4. Fix & Report
- Route fixes cleanly: `np05j-uefi-acpi-build`, `np05j-binary-patch`, `np05j-custom-driver-build`, `np05j-driver-pack-release`.
- Report evidence (stop code/RVA/disasm/ETL), root cause confidence, fix applied, and exact RAM-boot/zip to verify — never claim fixed until confirmed on real hardware.
