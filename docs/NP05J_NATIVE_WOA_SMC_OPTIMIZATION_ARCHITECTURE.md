# NP05J (SM8750P) High-Impact Native Windows on ARM64 (WoA) SMC Optimization Architecture

> **Target Platform:** nubia REDMAGIC Astra (`NP05J` / Qualcomm `SM8750P` / Sun / Pakala, Oryon Gen 2 6+2, 24 GiB LPDDR5X, Retail Fused EL1 under Gunyah Type-1 Hypervisor)
> **Date:** 2026-12-23
> **Source Spec Imported From:** [NP05J_WoA_Native_HighImpact_SMC_Optimization_Architecture_20261223.md](file:///home/antigravity/np05j-woa/scratch/hyp_smmu_iort_analysis/docs/NP05J_WoA_Native_HighImpact_SMC_Optimization_Architecture_20261223.md) (SHA-256 `e8c144dfb77993de35b95c0b5905c8c6322e4082e99d8beeb002a9f03b6b324e`, Read-Only)
> **Scope:** Strictly Defensive / OS-UEFI Interoperability & Native Performance Engineering (`Observed` / `Inferred` / `Unknown` disciplined)

---

## 1. Executive Summary & Dataset Provenance (`Observed`)

This document is the canonical repository blueprint for optimizing native **Windows 11 on ARM64 (WoA)** and **Mu-Silicium UEFI (`np05jPkg`)** performance, entropy, Modern Standby (S0ix), thermal stability, and peer Gunyah VM acceleration within retail **NS-EL1 under Gunyah EL2**. All claims are anchored to 100% independently verified read-only retail firmware artifacts:

| Source Binary (Strictly Read-Only) | Size (Bytes) | Verified SHA-256 (`Observed`) |
|---|---:|---|
| `CD_BTIMM.BIN` (Gunyah EL2 + QHEE HYP, base VA `0x0401e8`) | `2,097,152` | `52204253a6eba99da86705dec3471e49930b9bfd07b3c130e18b3e53ebe276ee` |
| `tz.img` (TrustZone EL3 ELF64, 36 `PT_LOAD` segments) | `5,242,880` | `48c3bb68dab0d28427fe8e23eeb1b36297c178886ee82fac90a62a232deeb7e1` |

### Evidence Coverage Summary (`100%` Verified)
1. **Complete SMC Catalog (`335/335` Unique EL1-Accessible SMCs; `380` total rows):**
   - `138` Gunyah EL2 SMCs (`5` SMCCC Arch, `12` PSCI, `5` ARM TRNG, `2` Std Hyp, `13` Vendor Hyp, `98` Gunyah SMC64 Hypercalls `0xC6008000..0xC6008069`, `3` L1 Intercepts).
   - `36` QHEE HYP 47-entry Live Handlers (`35` EL2 HYP + `1` `0x02000601` EL3 TZ fallback; `9` HYP stubs returning `-3`).
   - `161` TrustZone EL3 (`tz.img`) Forwarded SMCs (`8` Fast/Atomic `flags & 0x200` + `153` Yielding; `190/190` syscall switch round-trip verified across `134/134` leaves).
   - `17` Denied / Non-EL1-Accessible entries (`0x02000121` one-way TZ lockout, `0x03000922`/`0xC3000922` EDL, `5` Gunyah L1 blocklist IDs `0x1902/1905/1c01/1c02/fd4d`, `9` HYP stubs returning `-3`, `0x02001c06` TZ HYP-only).
2. **Complete Ghidra 12.2 C Pseudocode (`1.6 MiB`, `335/335` = `100.0%` decompiled, `0` failures):** 6 files in `scratch/hyp_smmu_iort_analysis/docs/smc_pseudocode/`.
3. **Multi-Level Deep Dive (`6` Volumes + `2` Verified C11 Headers):** Depth 1–2 callees decompiled (`246/249`), symbol/global naming anchored by ASCII string XREFs, both C11 headers imported into `windows-drivers/Common/smc/` and verified with `clang -std=c11 -x c -fsyntax-only -Wall -Wextra -Werror`.

---

## 2. End-to-End Architecture: NS-EL1 WoA -> Gunyah EL2 -> QHEE HYP -> TZ EL3

```mermaid
flowchart TD
    subgraph EL1["NS-EL1: Mu-Silicium UEFI (np05jPkg) + Windows 11 ARM64 Kernel & Drivers"]
        UEFI["UEFI: Np05jSmcLib / GunyahRmDxe / Np05jRngDxe"]
        PEP["Power & S0ix: qcpep8750 / Np05jStubPep"]
        THERM["Thermal & Clocks: Np05jUnifiedThermalGov / Np05jThermalPerf"]
        VMM["WSL2 / VMs: Np05jGunyahVmm / Np05jWhpGunyah"]
        SUBSYS["DSP / Bus / Storage: qcpil8480 / SynapticsTcmSpi / QSEECOM / ICE"]
    end

    subgraph EL2_G["EL2 Layer 1: Gunyah Microkernel (CD_BTIMM.BIN)"]
        SMCCC["SMCCC Arch (5) / PSCI (12) / TRNG (5) / Std & Vendor Hyp (15)"]
        HC["98 Gunyah Hypercalls: HVC #0x6000..#0x6069 / SMC64 0xC6008000..69"]
        L1["qhee_soc_msg_forward @ 0x04f400 (5 Blocklist, 3 L1 Intercepts)"]
    end

    subgraph EL2_H["EL2 Layer 2: QHEE HYP 47-Entry Table (@ 0x213000)"]
        AC["ACAssign 0x0c16 (62 rules) + SHM Bridge 0x0c1c..1f (12 rules)"]
        PIL["PIL/PAS 0x0201..021c (g_pil_subsys_table[0x35] @ 0x249a80)"]
        CAM["CameraSS 0x1801..180a + KP/QRKS 0x1901..1909 (Non-SMMU!)"]
    end

    subgraph EL3["EL3: TrustZone (tz.img @ 0x156cb190, strict param_id check @ 0x156b4a24)"]
        PLAT["LMH (0x13xx) / DCVS (0x0dxx) / QUPv3 (0x0405) / Info (0x06xx)"]
        SEC["ES-ICE-HWKM (0x10xx) / QSEEOS & RPMB (0x30, 0x32..34)"]
    end

    UEFI --> SMCCC
    UEFI --> L1
    PEP --> SMCCC
    PEP --> PIL
    THERM --> L1
    VMM --> HC
    VMM --> AC
    SUBSYS --> PIL
    SUBSYS --> L1
    L1 --> AC
    L1 --> PIL
    L1 --> CAM
    L1 -->|"Forward if not in 47-table"| PLAT
    L1 -->|"Forward"| SEC
```

---

## 3. Verified Reference Artifact Index (`Observed`)

### A. Complete `335/335` SMC Catalog & Ghidra 12.2 Pseudocode (Read-Only)

| Artifact | Size (B) | Verified SHA-256 (`Observed`) |
|---|---:|---|
| [NP05J_Complete_SMC_Catalog_20261222.md](file:///home/antigravity/np05j-woa/scratch/hyp_smmu_iort_analysis/docs/NP05J_Complete_SMC_Catalog_20261222.md) | `49,850` | `e7203a3e34a15307f8eada8936c1a09365bfbdfdf57128bf48f82bc041f0e8eb` |
| [np05j_all_smcs_complete.tsv](file:///home/antigravity/np05j-woa/scratch/hyp_smmu_iort_analysis/tables/smc/np05j_all_smcs_complete.tsv) | `62,549` | `78dec3ef8429f6f35efcb1a9d50368bec460b26274e738cc50786fd3767ea836` |
| [np05j_all_smcs_audit.json](file:///home/antigravity/np05j-woa/scratch/hyp_smmu_iort_analysis/tables/smc/np05j_all_smcs_audit.json) | `1,725` | `3db2cfbd42c6e356e5fbf589944c5170a9ce9497bd9ef58216583d32e5f1923d` |
| [00_INDEX_AND_ABI_CONTRACT.md](file:///home/antigravity/np05j-woa/scratch/hyp_smmu_iort_analysis/docs/smc_pseudocode/00_INDEX_AND_ABI_CONTRACT.md) | `2,260` | `d2744da8a2cc5a4ae03863b02386fa7a1728f988cdb138bc4b7b6ec8c7fe5764` |
| [01_EL2_GUNYAH_SMCCC_PSCI_TRNG_VENDOR_L1.md](file:///home/antigravity/np05j-woa/scratch/hyp_smmu_iort_analysis/docs/smc_pseudocode/01_EL2_GUNYAH_SMCCC_PSCI_TRNG_VENDOR_L1.md) | `440,079` | `fa1f3f03a10b217c7327efe1d2d2ff76e987db9f35d5f5d4d7dd31b85cf9b971` |
| [02_EL2_GUNYAH_HYPERCALLS_SMC64.md](file:///home/antigravity/np05j-woa/scratch/hyp_smmu_iort_analysis/docs/smc_pseudocode/02_EL2_GUNYAH_HYPERCALLS_SMC64.md) | `466,122` | `a4c80983743c0afaf394ce15f05b5e08b5e5fcfdfde09a3ccc5521c68c43cd48` |
| [03_EL2_QHEE_HYP_47_LIVE.md](file:///home/antigravity/np05j-woa/scratch/hyp_smmu_iort_analysis/docs/smc_pseudocode/03_EL2_QHEE_HYP_47_LIVE.md) | `145,829` | `41812d9a32928e0180e65264169f8cab71b0941674b7782859fa7fcba00d865c` |
| [04_EL3_TZ_FAST_AND_CORE_SIP.md](file:///home/antigravity/np05j-woa/scratch/hyp_smmu_iort_analysis/docs/smc_pseudocode/04_EL3_TZ_FAST_AND_CORE_SIP.md) | `384,194` | `164c48afe0865d8901ae63bcdc11cd8053ee518ac7bff4d175fed9776bbd0bf4` |
| [05_EL3_TZ_TOS_AND_QSEEOS.md](file:///home/antigravity/np05j-woa/scratch/hyp_smmu_iort_analysis/docs/smc_pseudocode/05_EL3_TZ_TOS_AND_QSEEOS.md) | `178,266` | `77ac0beb5059c29bfcf78efa18b1fa212f12b9d919929e2771c555d47901e6cf` |
| [coverage_audit.json](file:///home/antigravity/np05j-woa/scratch/hyp_smmu_iort_analysis/docs/smc_pseudocode/coverage_audit.json) | `709` | `48412db662de7b9ac36f1bf57b161513b9a0a3ff362d72cf187a77cb4675884c` |

### B. Multi-Level Deep Dive (`6` Volumes + `2` Verified C11 Headers)

| Artifact | Size (B) | Verified SHA-256 (`Observed`) |
|---|---:|---|
| [01_CAMERA_SS_QOS_DEEP_DIVE.md](file:///home/antigravity/np05j-woa/scratch/hyp_smmu_iort_analysis/docs/deep_dive/01_CAMERA_SS_QOS_DEEP_DIVE.md) (`0x02001801..180a` = CameraSS/CAMNOC QoS) | `24,322` | `725583a95f714a0a9e658f423be7dec73075d634eccda32ccc12789b0e7610d2` |
| [02_HYP_ASSIGN_SHM_BRIDGE_MP_DEEP_DIVE.md](file:///home/antigravity/np05j-woa/scratch/hyp_smmu_iort_analysis/docs/deep_dive/02_HYP_ASSIGN_SHM_BRIDGE_MP_DEEP_DIVE.md) (`0x02000c08..0c1f` = ACAssign, SHM Bridge, SMMUSecureModeSwitch) | `64,786` | `5b611fcf49ef148810420a04af7603ef3c133e88350e85bdf9e69badf9e66182` |
| [03_PIL_PAS_DEEP_DIVE.md](file:///home/antigravity/np05j-woa/scratch/hyp_smmu_iort_analysis/docs/deep_dive/03_PIL_PAS_DEEP_DIVE.md) (`0x02000201..021c` = PIL/PAS, `g_pil_subsys_table[0x35]`) | `33,629` | `e870e9245c84c862df77073004ddd4b78b16cc50e0b408b8e113e04595bc4327` |
| [04_EL2_VM_MEM_AND_GUNYAH_VENDOR_DEEP_DIVE.md](file:///home/antigravity/np05j-woa/scratch/hyp_smmu_iort_analysis/docs/deep_dive/04_EL2_VM_MEM_AND_GUNYAH_VENDOR_DEEP_DIVE.md) (`0x020019xx` = KP/QRKS, Vendor Hyp, L1 Intercepts) | `134,867` | `89a5194847c7b373a489dfc62affa4b8c395e8689606fe017afccac168590e61` |
| [05_EL3_TZ_LMH_ES_ICE_DCVS_SMMU_DEEP_DIVE.md](file:///home/antigravity/np05j-woa/scratch/hyp_smmu_iort_analysis/docs/deep_dive/05_EL3_TZ_LMH_ES_ICE_DCVS_SMMU_DEEP_DIVE.md) (QUPv3, Info, DCVS, ES/ICE, LMH, SMMU_PROG) | `248,134` | `dba15f7aebc1f086bc8538c4d8737ebd851e7c5df7ebc21d8bcf7da3be391b3c` |
| [06_EL3_TZ_QSEEOS_TOS_DEEP_DIVE.md](file:///home/antigravity/np05j-woa/scratch/hyp_smmu_iort_analysis/docs/deep_dive/06_EL3_TZ_QSEEOS_TOS_DEEP_DIVE.md) (TOS Legacy `0x30` & QSEEOS/RPMB/cmnlib64 `0x32..34`) | `167,371` | `0c8b7388a7112ef50ef91781f07ca1caac5bb0b9953a10e3253a415bcf986d9d` |
| [np05j_hyp_core_structs.h](file:///home/antigravity/np05j-woa/windows-drivers/Common/smc/np05j_hyp_core_structs.h) (Imported copy; identical to `scratch/.../deep_dive/`) | `8,247` | `e32bf9bae79d5367d6eaed3d8f22528cfe02f76231395d80119d883f1a41f70e` |
| [np05j_el2_el3_ext_structs.h](file:///home/antigravity/np05j-woa/windows-drivers/Common/smc/np05j_el2_el3_ext_structs.h) (Imported copy; identical to `scratch/.../deep_dive/`) | `4,534` | `29c9375ed389c03df943b16cd74e5116c49826e88208f9b122ad8a9e2e1d95e1` |

---

## 4. Six High-Impact Native WoA Optimization Pillars

### Pillar 1: Boot Speed & Native Hardware Entropy (`ARM TRNG`) — **Phase 1 Implemented**
- **Target SMCs (`Observed` in `CD_BTIMM.BIN @ 0x0477b0 -> 0x047950`):**
  - `0x84000050` (`TRNG_VERSION` -> `0x00010000` v1.0), `0x84000051` (`TRNG_FEATURES` -> `0` for `0x84000050..53` and `0xC4000053`), `0x84000052` (`TRNG_GET_UUID` -> `{0xca4dee75, 0xd05fe6ea, 0x02594497, 0xe82b5d76}`), `0x84000053` (`TRNG_RND32`, <=96 bits), `0xC4000053` (`TRNG_RND64`, <=192 bits/call).
  - **Observed Register Order (`0x047b84..0x047bc8`, ARM DEN0098):** `x0` = status (`0` OK, `-1` NOT_SUPPORTED, `-2` INVALID_PARAM, `-3` NO_ENTROPY); `x3` = lowest-order bits (`Out[0]`), `x2` = middle bits (`Out[1]`), `x1` = highest-order bits (`Out[2]`).
  - **Observed Gunyah Rate Limiter (`0x047994..0x0479dc`):** Gunyah EL2 permits **4 RND calls per `0x9AAFE` `cntpct_el0` ticks** (`633,598` ticks ≈ `33.0 ms` @ `19.2 MHz`), returning `-3` (`NO_ENTROPY` -> `EFI_NOT_READY`) when exceeded until the window advances.
- **Prior Baseline (`Observed`):** Stock Qualcomm `Binaries/np05j/QcomPkg/Drivers/RNGDxe/RngDxe.efi` (`36,864 B`) invokes legacy Qualcomm SMC32/PRNG calls (`0x02000601`, `0x02000a01`, `0x02801202`), supports only `gEfiRngAlgorithmRaw` (lacks `gEfiRngAlgorithmSp80090Ctr256Guid`), and uses unbounded `cmp w0, #0; b.gt` loops without `x7=0`.
- **Phase 1 Implementation (`Executed`):**
  1. Extended [Np05jSmcLib.h](file:///home/antigravity/np05j-woa/Mu-Silicium/Platforms/ZTE/np05jPkg/Include/Library/Np05jSmcLib.h) & [Np05jSmcCore.c](file:///home/antigravity/np05j-woa/Mu-Silicium/Platforms/ZTE/np05jPkg/Library/Np05jSmcLib/Np05jSmcCore.c) with single-shot (`NP05J_SMC_FLAG_PSCI_DEFAULT`, `x7=0`, `Arg8..17=0`, `dsb sy; isb`) wrappers: `Np05jSmcTrngVersion`, `Np05jSmcTrngFeatures`, `Np05jSmcTrngGetUuid`, `Np05jSmcTrngRnd32`, and `Np05jSmcTrngRnd64`.
  2. Created [Np05jRngDxe.inf](file:///home/antigravity/np05j-woa/Mu-Silicium/Platforms/ZTE/np05jPkg/Drivers/Np05jRngDxe/Np05jRngDxe.inf) & [Np05jRngDxe.c](file:///home/antigravity/np05j-woa/Mu-Silicium/Platforms/ZTE/np05jPkg/Drivers/Np05jRngDxe/Np05jRngDxe.c) installing `gEfiRngProtocolGuid` (supporting `gEfiRngAlgorithmRaw` as default + `gEfiRngAlgorithmSp80090Ctr256Guid` at 192 bits/call, with fail-closed `TRNG_VERSION` + `TRNG_FEATURES(0xC4000053)` init probe and bounded `gBS->Stall(5000)` retry on `EFI_NOT_READY` to smoothly bridge the ~33 ms Gunyah window).
  3. Wired into [np05j.dsc](file:///home/antigravity/np05j-woa/Mu-Silicium/Platforms/ZTE/np05jPkg/np05j.dsc), [np05j.fdf](file:///home/antigravity/np05j-woa/Mu-Silicium/Platforms/ZTE/np05jPkg/np05j.fdf), and [APRIORI.inc](file:///home/antigravity/np05j-woa/Mu-Silicium/Platforms/ZTE/np05jPkg/Include/APRIORI.inc) immediately before `RngDxe.inf` and `VariableRuntimeDxe.inf` (preserving `RngDxe.inf` as automatic fallback if `Np05jRngDxe` ever fails closed).
  4. Added repo-tracked host unit tests in [test_np05j_smc_lib.c](file:///home/antigravity/np05j-woa/tools/tests/test_np05j_smc_lib.c) (11/11 PASS under `clang` and `gcc -fsanitize=address,undefined`).
- **Native WoA Impact:** `VariableRuntimeDxe`, `bootmgfw.efi`, and `ntoskrnl.exe` obtain genuine Gunyah EL2 hardware entropy from pre-boot with both Raw and SP800-90 CTR-256 GUID coverage, accelerating KASLR seeding, TLS, and BitLocker startup with zero XPU/TZ risk.

---

### Pillar 2: Sustained Oryon Gen 2 Clocks & Thermal Control (`LMH` + `DCVS`)
- **Target SMCs (`Observed` in `tz.img`, Deep Dive 5):**
  - `QCOM_SCM_SVC_LMH` (`0x02001301..0x02001312`): **Audit finding (`Observed` in `05_EL3_TZ_LMH_ES_ICE_DCVS_SMMU_DEEP_DIVE.md:5424-5637`):** ONLY **`0x02001301`** (`tz_lmh_set_profile_smc @ 0x156ef164 -> thunk_FUN_156ef214`, `param_id=0x1`) is live; `0x02001302..0x02001312` are stubs returning `-3` (`1303..1305`) or `-4` (`1302, 1306..1312`).
  - **Side-Effect-Free Fuse Lock Probe (`Observed`):** `thunk_FUN_156ef214(param_1)` first tests `(MMIO_LMH_FUSE_LOCK [0x221c20cc] >> 12) & 1`: if set it returns `4` immediately; else if `param_1 < 3 && param_1 != 2` (i.e. `param_1 == 0` or `1`) it returns `-4` (`0xfffffffc`) **without writing `MMIO_LMH_HW_REG`**. Thus calling `0x42001301(param_id=0x1, arg0=0)` safely probes fuse bit 12 (`4` = locked, `-4` = unlocked)!
  - `QCOM_SCM_SVC_DCVS` (`0x02000d07..0x02000d0d`): `0x02000d07` (`tz_dcvs_reset_thresholds_smc @ 0x156bf860`, `param_id=0x0`), plus `0x02000d08..0x02000d0c` live handlers (`param_id=0x21`/`0x03`/`0x22`).
- **Implementation Steps (Phase 2 — Strict Read-Only First):**
  1. Add a read-only probe (`0x42000601` availability check + `0x42001301(param_1=0)` fuse-lock probe) in [Np05jUnifiedThermalGov.c](file:///home/antigravity/np05j-woa/windows-drivers/Np05jUnifiedThermalGov/Np05jUnifiedThermalGov.c) (`ThermalEvtPrepareHardware` + telemetry IOCTL in `ThermalEvtIoDeviceControl` lines `3966-4090`).
  2. Only if live retail silicon confirms `0x02001301(0)` returns `-4` (unlocked), design a guarded LMH profile table integrated with `ApplyEpssProfile` (lines `1141-1240`) and `ThermalPepArbiter.c` (lines `35-118`) alongside active fan control.
  3. Enforce exact `param_id` bits from `np05j_all_smcs_complete.tsv`, `x7=0`, and bounded retry on `SMC_INTERRUPTED (1)`.
- **Native WoA Impact:** Smooths hardware DCVSh throttling on Oryon Gen 2 Prime/Gold clusters to eliminate sawtooth frequency drops under sustained gaming and build loads.

---

### Pillar 3: S0ix / Modern Standby & Fast DSP Wake (`PIL/PAS` + `PSCI` + `SMCCC Arch`)
- **Target SMCs (`Observed`, Deep Dive 3 & Vol 1):**
  - `PIL/PAS` (`CD_BTIMM.BIN`): `0x02000201` (`PAS_INIT_IMAGE`), `0x02000202` (`PAS_MEM_SETUP`), `0x02000205` (`PAS_AUTH_AND_RESET`), `0x02000206` (`PAS_SHUTDOWN`), `0x02000207` (`PAS_IS_SUPPORTED @ 0x000cb088`), `0x0200021c` (`PAS_RESUME_IMAGE @ 0x000cb064 -> pil_resume_image_api_ns @ 0x000c93d8`).
  - `PSCI` (`CD_BTIMM.BIN`, jump table `0x0e03f0`): `0x8400000c` (`0x0005b8e0`, cataloged `PSCI_CPU_DEFAULT_SUSPEND`/`CPU_FREEZE`), `0x8400000e` (`0x0005b8b8`, `SET_SUSPEND_MODE`/`SYSTEM_SUSPEND`), `0x8400000f` (`0x0005b6b8`, cataloged `PSCI_STAT_RESIDENCY`/`SYSTEM_SUSPEND`).
  - `SMCCC Arch` (`CD_BTIMM.BIN @ 0x0005ad60`): `0x80000001` (`SMCCC_ARCH_FEATURES`), `0x80008000` (`WORKAROUND_1`), `0x80007fff` (`WORKAROUND_2`), `0x80003fff` (`WORKAROUND_3` Spectre-BHB).
- **Current Gap (`Observed` in [qcpep8750.c](file:///home/antigravity/np05j-woa/windows-drivers/qcpep8750/qcpep8750.c)):**
  - `Np05jProbePsciFeatures` (lines `9601-9630`) already probes `0x84000000`, `0xC4000001`, `0x8400000E`, and `0xC400000E`, exposing telemetry via `IOCTL_NP05J_PEP_GET_PSCI_CAPS` (`0x00222204`, lines `527-553` & `4280-4324`, with 3 unused `ULONG` slots in `Reserved` / `Reserved2[2]`).
  - Not yet wired: read-only `PSCI_FEATURES` probes for `0x8400000C`/`0xC400000C` and `0x8400000F`/`0xC400000F`, `SMCCC_ARCH_FEATURES(0x80003fff)`, PIL `hyp_pil_status_t` (`0x300019`, `0x30001a`, `0x300040`, `0x30006a`, `0x30006b` + negated values) error decoding, or `0x42000207` / `0x4200021c` fast-resume hooks.
- **Implementation Steps (Phase 2):**
  1. Include [np05j_hyp_core_structs.h](file:///home/antigravity/np05j-woa/windows-drivers/Common/smc/np05j_hyp_core_structs.h) in `qcpep8750` (and any future `qcpil8480` diagnostic companion; note `qcpil8480.sys` itself is a binary-patched HP vendor driver managed by [qcpil8480.json](file:///home/antigravity/np05j-woa/tools/patchkit/manifests/qcpil8480.json)).
  2. Extend `Np05jProbePsciFeatures` & `NP05J_PEP_PSCI_CAPS` with read-only probes for `0x8400000C`, `0x8400000F`, and `SMCCC_ARCH_FEATURES(0x80003fff)`.
  3. Add read-only boot-time `0x42000207` (`PAS_IS_SUPPORTED`) inventory (`pas_id 0..0x34`) and guarded S0ix wake `0x4200021c` (`PAS_RESUME_IMAGE`) prototype hook alongside `IOCTL_NP05J_PEP_VIDEO_PRE_PAS_SHUTDOWN` / `IOCTL_NP05J_PEP_VIDEO_PRE_INIT` (`qcpep8750.c:4984-5040`).

---

### Pillar 4: Native WSL2 & Guest VM Acceleration (`Np05jGunyahVmm` + `Np05jWhpGunyah`)
- **Target SMCs (`Observed`, Vol 2 & Deep Dive 2):**
  - `98` Gunyah Hypercalls (`0xC6008000..0xC6008069` = `HVC #0x6000..#0x6069`): Partition/CSpace/AddrSpace (`0x6001..0d`), Doorbell/vIRQ (`0x6010..1f`), MsgQueue (`0x6020..2f`), MemExtent (`0x6030..3f`), Watchdog (`0x6040..4f`), Virtio-MMIO (`0x6050..69`).
  - `HYP_ASSIGN` (`0x02000c16`, `param_id=0x1117`, atomic lock @ `0x25c700`, `62/127` HLOS-allowed rules @ `0x20e880`).
  - `SHM Bridge` (`0x02000c1c` Query, `0x02000c1e` Create `12/20` HLOS rules @ `0x211648`, `0x02000c1d` Delete with retry loop on `-12` = `HYP_SMC_ERR_RETRY_TZ`).
- **Implementation Steps (Phase 3):**
  1. Adopt `hyp_ipa_range_t`, `hyp_vm_perm_t`, `hyp_shm_bridge_create_args_t`, and `hyp_smc_status_t` from [np05j_hyp_core_structs.h](file:///home/antigravity/np05j-woa/windows-drivers/Common/smc/np05j_hyp_core_structs.h) in [Np05jGunyahVmm.c](file:///home/antigravity/np05j-woa/windows-drivers/Np05jGunyahVmm/Np05jGunyahVmm.c) and [WinHvPlatform.c](file:///home/antigravity/np05j-woa/windows-drivers/Np05jWhpGunyah/WinHvPlatform.c).
  2. Enforce binary-verified `ACAssign_smc (0x000b4e68)` invariants on any direct `HYP_ASSIGN` helper: `spare == 0` (else `0x10000012`), strictly ascending destination VMIDs, 64-byte cacheline separation of `IpaList`/`SrcVmList`/`DstVmList`, and `Np05jGhCleanDcacheRange` (`dc civac + dsb sy + isb`, `Np05jGunyahHcall.S:294-315`).
  3. Add KPCR(`x18`)-safe SMC64 helpers in [Np05jGunyahHcall.S](file:///home/antigravity/np05j-woa/windows-drivers/Np05jGunyahVmm/Np05jGunyahHcall.S) for `ACCreateSHMBridge` (`0x42000c1e`) + `ACDeleteSHMBridge` (`0x42000c1d`, bounded retry on `-12`) and optional `0xC60080xx` SMC64 hypercall fallback.
- **Native WoA Impact:** Because retail SM8750P cannot exit Gunyah EL2 for native Hyper-V, `Np05jGunyahVmm` + `Np05jWhpGunyah` is the sole native virtualization path for Linux/WSL2; strict ABI alignment eliminates Stage-2 faults and SHM leaks.

---

### Pillar 5: Zero-Trap Stability, Bus Bring-Up & Dead-End Elimination — **Phase 1 Enforced**
- **Verified Dead-Ends & Misidentifications (`Observed`):**
  1. **`0x02001801..0x0200180a` = CameraSS & CAMNOC QoS (NOT SMMU v2):** Never invoke from `qciommu8750`, `qcsmmu8750`, `Np05jHalIommuDxe`, or `Np05jSmmuv2`.
  2. **`0x02001901..0x02001909` = Linux KP/QRKS (`.head.text`), `1902/1905` L1-blocked, `1904/1906` return `-1`:** Not a generic VM memory API — never invoke from Windows/UEFI.
  3. **`0x42002001` (SPU0):** Confirmed absent in both `CD_BTIMM.BIN` and `tz.img` (keep `SPOK=0x00` in [Np05jAcpiPlatformDxe.c](file:///home/antigravity/np05j-woa/Mu-Silicium/Platforms/ZTE/np05jPkg/Drivers/Np05jAcpiPlatformDxe/Np05jAcpiPlatformDxe.c#L536)).
  4. **`0x02000405` (`tz_qupv3_check_perms_smc @ 0x156d1e18`):** Safe read-only diagnostic for `qupv3_perms`/`gpii_perms` on I2C/SPI/UART (`SynapticsTcmSpi`, `Np05jAudioAmp`, `Np05jHaptics`).
  5. **Hard Deny-List Updated in [Np05jSmcLib.h](file:///home/antigravity/np05j-woa/Mu-Silicium/Platforms/ZTE/np05jPkg/Include/Library/Np05jSmcLib.h) (`Phase 1 Completed`):**
     - Retains `*3000922` (all `0x03/43/83/C3` EDL/XPU variants), `0x02000101`, `0x02000108`, `0x02000501/502`, `0x02000801..803`, `0x02000C01..C05`.
     - Adds **`0x02000121`** (one-way TZ lockout), **5 Gunyah L1 blocklist IDs** (`0x02001902`, `0x02001905`, `0x02001C01`, `0x02001C02`, `0x0200FD4D`), and **`0x02001C06`** (TZ HYP-only) at both compile time (`_Static_assert`) and runtime (`Np05jSmcIsDenied`).

---

### Pillar 6: Medium-Term Advanced Native Features (`ICE/HWKM` + `QSEEOS/RPMB`)
1. **UFS Inline Crypto Engine (`QCOM_SCM_SVC_ES`: `0x02001002..0x0200100a`, `9` SMCs in `tz.img`):**
   - `UFS_ICE` MMIO (`0x01D88000..0x01D90000`) is XPU-locked from EL1 (explicitly marked `false` in [Np05jXpuGuard.c](file:///home/antigravity/np05j-woa/windows-drivers/qcpep8750/core/Np05jXpuGuard.c#L20)), so inline AES-XTS key slot management must route through EL3 TZ `0x02001002..0x0200100a` with exact `param_id`s to offload BitLocker/UFS 4.0 crypto.
2. **Windows QSEECOM / RPMB / fTPM Bridge (`0x32000101..0605`, `0x32000402`, `0x3200010a`):**
   - Retail `tz.img` exposes QSEEOS app load/send (`0x32000101..10`, `0x32000201..07`), `cmnlib64` (`0x3200010a`), and `/storage/rpmb` (`0x32000402`), forming the foundation for a future `Np05jQseeCom` KMDF driver.

---

## 5. Phased Execution Roadmap & Verification Matrix

| Phase | Deliverables | Primary Files | Status & Verification Gate |
|---|---|---|---|
| **Phase 1 (Quick Wins)** | 1. Import SMC architecture spec + C11 struct headers<br>2. Add ARM TRNG wrappers + expanded Hard Deny-List in `Np05jSmcLib`<br>3. Create & wire `Np05jRngDxe` (`0xC4000053`, 192b/call, fail-closed probe) | [Np05jSmcLib.h](file:///home/antigravity/np05j-woa/Mu-Silicium/Platforms/ZTE/np05jPkg/Include/Library/Np05jSmcLib.h)<br>[Np05jSmcCore.c](file:///home/antigravity/np05j-woa/Mu-Silicium/Platforms/ZTE/np05jPkg/Library/Np05jSmcLib/Np05jSmcCore.c)<br>[Np05jRngDxe.c](file:///home/antigravity/np05j-woa/Mu-Silicium/Platforms/ZTE/np05jPkg/Drivers/Np05jRngDxe/Np05jRngDxe.c)<br>[test_np05j_smc_lib.c](file:///home/antigravity/np05j-woa/tools/tests/test_np05j_smc_lib.c)<br>[windows-drivers/Common/smc/](file:///home/antigravity/np05j-woa/windows-drivers/Common/smc/np05j_hyp_core_structs.h) | **Implemented & Host/UEFI-Verified:** C11 headers `clang -Wall -Wextra -Werror` PASS; host tests 7/7 (orig) + 11/11 (new, clang + gcc ASan/UBSan) PASS; UEFI DEBUG build (`build_uefi.py -d np05j -r DEBUG`) PASS (`0064 Images Verified`, `FVMAIN_COMPACT 36%Full`, `Np05jRngDxe.efi` `23,552 B` / `+1,472 B` LZMA, `EFI_RNG_PROTOCOL` + `RAW` + `SP800_90_CTR_256` verified). Hardware `fastboot boot` RAM test pending user run. |
| **Phase 2 (S0ix & Thermal)** | 1. PIL `0x3000xx` decoder + `0x42000207`/`0x4200021c` + PSCI `0x0c`/`0x0f` & `SMCCC_ARCH_FEATURES(0x80003fff)` probes in `qcpep8750`<br>2. Read-only LMH `0x42001301(0)` fuse-bit-12 probe + `0x42000601` check in `Np05jUnifiedThermalGov` | [qcpep8750.c](file:///home/antigravity/np05j-woa/windows-drivers/qcpep8750/qcpep8750.c)<br>[Np05jUnifiedThermalGov.c](file:///home/antigravity/np05j-woa/windows-drivers/Np05jUnifiedThermalGov/Np05jUnifiedThermalGov.c)<br>[ThermalPepArbiter.c](file:///home/antigravity/np05j-woa/windows-drivers/Np05jUnifiedThermalGov/core/ThermalPepArbiter.c) | **Readiness Audited (Pending Implementation):** Build + test-sign PASS + read-only live MCP telemetry confirming `4`/`-4`/`0`/`-1` with zero BSOD before any write-mode activation. |
| **Phase 3 (VM/SHM & Advanced)** | 1. Standardize `HYP_ASSIGN` (`spare==0`, ascending VMIDs, 64B cacheline isolation) + `SHM Bridge` (`0x0c1c..1e`, retry `-12`) + SMC64 `0xC60080xx` fallback in `Np05jGunyahVmm`/`Np05jWhpGunyah`<br>2. Prototype `Np05jQseeCom` + UFS ICE (`0x020010xx`) | [Np05jGunyahVmm.c](file:///home/antigravity/np05j-woa/windows-drivers/Np05jGunyahVmm/Np05jGunyahVmm.c)<br>[Np05jGunyahHcall.S](file:///home/antigravity/np05j-woa/windows-drivers/Np05jGunyahVmm/Np05jGunyahHcall.S)<br>[WinHvPlatform.c](file:///home/antigravity/np05j-woa/windows-drivers/Np05jWhpGunyah/WinHvPlatform.c) | **Readiness Audited (Pending Implementation):** Guest VM boot/teardown soak test with 0 Stage-2 faults & 0 SHM handle leaks. |

---

## 6. Hard Retail Ceilings & Evidence Discipline

### Hard Retail Ceilings (`Observed`)
1. **No Gunyah EL2 Exit on Retail Fused NP05J:** Retail `CD_BTIMM.BIN` contains no EL2-exit SMC; `tz.img @ 0x15723038` (`0x02000121`) is a one-way TZ lockout (`*(uint8_t*)0x157e7590 = 1`) rejecting all non-`0x02xx` TZ SMCs until cold reset. Native Hyper-V cannot run at EL2; virtualization must use `Np05jGunyahVmm` + `Np05jWhpGunyah`.
2. **No Stage-2 / XPU / QFPROM Access-Control Bypass:** `HYP_ASSIGN` enforces 62 HLOS rules (`0x20e880`), `SHM Bridge` enforces 12 HLOS rules (`0x211648`), `SMMUSecureModeSwitch` supports only `TZ_DEVICE_CPP == 0x1a`, and `UFS_ICE` MMIO (`0x01D88000..0x01D90000`) is XPU-locked from EL1.

### Evidence Classification
- **Observed:** Every binary SHA-256, SMC ID, `param_id`, `flags`, VA, Ghidra 12.2 C pseudocode, Capstone disassembly of Gunyah TRNG `0x047950` (4 calls / `0x9AAFE` ticks rate limit & `x3..x1` packing) and `RngDxe.efi` (`0x02000601`/`0x02000a01`/`0x02801202`), `tz.img` `0x02001301` fuse check + `0x02001302..1312` stubs, C11 header syntax checks, host test runs, and exact file/line inspections across `np05jPkg` and `windows-drivers/`.
- **Inferred:** Mapping of Qualcomm service groups (`0x0d`, `0x10`, `0x13`, `0x15`) to mainline Linux `qcom_scm.h` naming, and projected WoA runtime latency/throughput/thermal gains after Phase 1–3 hardware deployment.
- **Unknown:** Live silicon runtime state of `MMIO_LMH_FUSE_LOCK` (`0x221c20cc` bit 12) on retail NP05J (must be verified via read-only `0x42001301(0)` probe), live `PSCI_FEATURES(0x8400000C)` / `(0x8400000F)` / `SMCCC_ARCH_FEATURES(0x80003fff)` return values, live `Np05jRngDxe` boot log output on hardware, and per-TA QSEEOS policy enforcement inside `tz.img`.
