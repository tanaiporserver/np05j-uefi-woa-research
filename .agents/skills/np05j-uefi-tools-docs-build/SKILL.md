---
name: np05j-uefi-tools-docs-build
description: >-
  End-to-end architectural runbook and build pipeline for producing, auditing, and verifying
  `out/release/np05j-sm8750-woa-uefi-tools-docs.zip` (and paired `np05j-sm8750-woa-complete.zip`)
  on nubia REDMAGIC Astra (NP05J / Qualcomm SM8750P EL1). Use when rebuilding the full
  UEFI + ACPI + Patched Qualcomm DXEs + Custom WDF/UMDF Drivers + ICC Profiles + Tools + Docs
  reproducible bundle, auditing Mu-Silicium upstream diff completeness, syncing
  `tools/build_release_bundles.py`, or verifying release readiness from scratch.
---

# NP05J `np05j-sm8750-woa-uefi-tools-docs` Full-Stack Build & Architecture Skill

Root: `/home/antigravity/np05j-woa`
Primary deliverable: `out/release/np05j-sm8750-woa-uefi-tools-docs.zip`
Paired all-in-one deliverable: `out/release/np05j-sm8750-woa-complete.zip` (adds 6-stage `out/np05j_driver_staging/`)

> **Deep References (read on demand):**
> - Full boot-chain internals, 24-file `Mu-Silicium` upstream patch matrix, 47 no-map memory guards, 13 patched Qualcomm DXEs, 7 custom `Np05j*Dxe`, ACPI Stage 0–6 & KEP v2:
>   [architecture-deep-dive.md](./references/architecture-deep-dive.md)
> - Exact zip anatomy, Dec 7 → current drift audit table, security/hygiene filters, 10-gate verification suite, and failure recovery:
>   [bundle-manifest-and-gates.md](./references/bundle-manifest-and-gates.md)

---

## 1. End-to-End Architectural Dataflow

```text
[Pristine Inputs (READ-ONLY): extracted/]
  ├─ uefi.img (NP05J REDMAGICOS10.5.14) ─► tools/dxe_patcher/patch_np05j_dxes.py ─► Mu-Silicium/Binaries/np05j/ (13 patched DXEs)
  ├─ NP05J DTB/DTBO + hardware spec     ─► tools/verify_memory_map.py            ─► np05jPkg/Library/MemoryMapLib/ (47 no-map guards)
  └─ WDK/SDK 10.0.28000 NuGet           ─► tools/build_custom_wdf_linux.py (+smmuv2/smmu500/apo) ─► windows-drivers/* (.sys/.dll/.exe/.cat)

[Firmware & ACPI Layer: Mu-Silicium/]
  ├─ Pakala/*.aslc (7 tables) + np05j/DSDT.asl (Stage 0-6) ─► tools/build_acpi.py ─► *.aml + Decompiled/*.dsl + AcpiBuildConfig.h
  ├─ Upstream EL1 Patches (24 modified + 6 untracked files: BootShim, Sec, KEP v2 Winload/ShellCode, AcpiTableUpdateLib SOSI, IortDtDxe, etc.)
  ├─ np05jPkg (np05j.dsc/.fdf, APRIORI/DXE/RAW.inc, 7 Np05j*Dxe, Np05jFastbootApp) + Resources/{Configs/np05j.toml, DTBs/np05j.dtb}
  └─ build_uefi.py -d np05j -r RELEASE|DEBUG ─► SILICIUM_UEFI.fd (3 MiB @ 0xA7100000) ─► BootShim + gzip + DTB ─► Android Boot v4 (.img)

[Assets, Metadata & Governance]
  ├─ tools/generate_np05j_icc_profiles.py ─► out/color_profiles/ (6 MHC2 ICC v4.3 .icm)
  ├─ out/testsign_certs/                  ─► PUBLIC .crt ONLY (np05j_testsign.crt, np05j_leaf.crt; ZERO .key!)
  ├─ out/patchkit_lock.json + out/np05j_driver_staging/staging_manifest.json + out/release/np05j_dism_build.log
  └─ tools/ + docs/ (RELEASE_NOTES.md, np05j_dxe_patch_report.md, audit/forensic reports)
                     │
                     ▼
        tools/build_release_bundles.py  (atomic .tmp + zipfile.testzip() CRC verify)
                     │
                     ├─► out/release/np05j-sm8750-woa-uefi-tools-docs.zip
                     └─► out/release/np05j-sm8750-woa-complete.zip (+ Stages 1-6 driver staging)
```

---

## 2. Proactive Pre-Flight & Drift Audit (Phase 0 — ALWAYS RUN FIRST)

Before building or packaging, run a proactive drift audit so the bundle is **100% self-contained and reproducible**:

```bash
# 1. Inspect every modified & untracked file in Mu-Silicium (must ALL be accounted for in build_release_bundles.py!)
git -C /home/antigravity/np05j-woa/Mu-Silicium status -s

# 2. Verify toolchain & pristine inputs
for bin in clang-18 clang-cl lld-link iasl dtc osslsigncode python3; do command -v "$bin" || echo "MISSING: $bin"; done
ls -la /home/antigravity/np05j-woa/extracted/wdk_nuget /home/antigravity/np05j-woa/out/testsign_certs

# 3. Cross-check tools/build_release_bundles.py entries against current latest boot images & git status
python3 - <<'PY'
import subprocess
from pathlib import Path
root = Path("/home/antigravity/np05j-woa")
script = (root / "tools/build_release_bundles.py").read_text()
st = subprocess.check_output(["git", "-C", str(root / "Mu-Silicium"), "status", "-s"], text=True)
missing = []
for line in st.splitlines():
    path = line[3:].strip().rstrip("/")
    if path in ("Mu_Basecore", "Binaries", "Silicium-ACPI"):
        continue
    if path not in script and str(Path(path).parent) not in script:
        missing.append(path)
print("Mu-Silicium paths NOT covered by build_release_bundles.py:", missing)
PY
```

**Proactive Rule**: If `missing` is non-empty, or if `boot-np05j-s5-opt-v*.img` / `boot-np05j-s5-sensors.img` / updated `out/SILICIUM_UEFI*.fd` are missing from `common_entries` in `tools/build_release_bundles.py`, **sync `build_release_bundles.py` before packaging** (see exact Drift Table in [bundle-manifest-and-gates.md](./references/bundle-manifest-and-gates.md)).

---

## 3. Ordered End-to-End Build Pipeline (Phases 1–8)

### Phase 1 — Verify Memory Map & Patched Qualcomm DXEs
```bash
cd /home/antigravity/np05j-woa
python3 tools/verify_memory_map.py
python3 tools/dxe_patcher/patch_np05j_dxes.py --verify
```
- **Gate**: 0 self-overlaps, 0 violations across all 47 no-map reserved regions, 100% non-`Conv` HOB coverage of no-map holes; all 13 NP05J DXEs verified (`DisplayDxe` native Dual-DSI, zero `SimpleFbDxe`, `UsbInitDxe` excluded, `PILDxe @ 0x01978 -> b #0x19d4`, `UFSDxe .extra @ 0x25000`, `PmicDxeLa` SID7 QBG stub).

### Phase 2 — Compile & Round-Trip Verify All ACPI Tables (Stages 0–6)
```bash
cd /home/antigravity/np05j-woa
python3 tools/build_acpi.py --verify-all
```
- Then select the target stage before each UEFI image build:
  - **Stage 5 Production (current `opt-v5`, `S0ix=0`, GIC MSI Frame `0x16010000`, zero ITS/QTMR)**:
    `python3 tools/build_acpi.py --stage 5`
  - **Stage 5 S0ix variant** (only if building S0ix-tested image):
    `python3 tools/build_acpi.py --stage 5 --s0ix`
  - **Stage 0 Ultra-Safe bisect**: `python3 tools/build_acpi.py --stage 0`
  - **Stage 4 Safe fallback**: `python3 tools/build_acpi.py --stage 4`
  - **Stage 6 Experimental opt-in**: `python3 tools/build_acpi.py --stage 6 --s0ix`
- **Gate**: `[PASS]` on all 7 `.aslc` tables (`FACP`, `APIC`, `GTDT`, `PPTT`, `DBG2`, `MCFG`, `IORT`) + `DSDT_stage1..6.aml`; `Name(SOSI, QWORD)` within `DSDT[0..0x1000]`; zero `apps_smmu (0x15000000)` in `IORT`; zero `LLCC`/`PPX0`/`QCOM0F9D`/`_CST`.

### Phase 3 — Build UEFI Boot Images (`RELEASE` & `DEBUG`) & Capture `.fd`
Run from `Mu-Silicium/` (long build — run in background if rebuilding multiple variants):
```bash
cd /home/antigravity/np05j-woa/Mu-Silicium
python3 build_uefi.py -d np05j -r RELEASE
cp Mu-np05j.img ../out/release/boot-np05j-<variant>.img
cp Build/np05jPkg/RELEASE_CLANGPDB/FV/SILICIUM_UEFI.fd ../out/SILICIUM_UEFI.fd

python3 build_uefi.py -d np05j -r DEBUG
cp Mu-np05j.img ../out/release/boot-np05j-<variant>-debug.img
cp Build/np05jPkg/DEBUG_CLANGPDB/FV/SILICIUM_UEFI.fd ../out/SILICIUM_UEFI_DEBUG.fd
```
- **Gate**: Check `Mu-Silicium/Build/BUILDLOG_np05jPkg.txt` for `FVMAIN_COMPACT` usage against the `3,145,728 B` (`0x300000`) hard FD ceiling (`np05j.toml`). Note: `FVMAIN` has `NumBlocks = 0` (auto-sized to 4 KiB pages, so `99%Full` with 784 B free is expected page-tail padding — the true hard limit is `FVMAIN_COMPACT <= 0x300000` and uncompressed PE relocation/FV bounds).
- **Safety**: NEVER `fastboot flash boot` untested images. Safe `boot_a` baseline is `boot-np05j-s5-sensors.img`; always test RAM-only via `fastboot boot`.

### Phase 4 — Build & Verify Custom Windows ARM64 Drivers (`windows-drivers/`)
```bash
cd /home/antigravity/np05j-woa
python3 tools/build_custom_wdf_linux.py      # 9 core KMDF drivers + UMDF/EXEs
python3 tools/build_smmuv2_export.py         # Np05jSmmuv2.sys (kgsl_smmu)
python3 tools/build_audio_dsp_apo.py         # Np05jAudioDspApo.dll
# If Np05jSmmu500 (apps_smmu) changed:
python3 tools/build_sensors_npu_v1.py
```
- **Gate**: ARM64 machine, `/SECTION:INIT,ERD`, valid PE CheckSum (`/RELEASE /INTEGRITYCHECK /GUARD:CF`), leaf-signed with backdated 2015–2045 cert (`-st 1704067200`), fresh CatalogVersion 2.0 `.cat` (`tools/qcdx8480_analyzer/build_cat_v2.py`), `osslsigncode verify -catalog` PASS.

### Phase 5 — Regenerate Color Profiles & Verify Patchkit / Staging Locks
```bash
cd /home/antigravity/np05j-woa
python3 tools/generate_np05j_icc_profiles.py             # 6 MHC2 ICC v4.3 .icm profiles
python3 tools/patchkit/np05j_patchkit.py --verify-all    # verifies out/patchkit_lock.json
python3 tools/sc8480_porter/verify_full_port.py          # 14 gates + staging_manifest.json
```
- Confirm `out/release/np05j_dism_build.log` exists and reflects the latest Windows offline injection pass.

### Phase 6 — Sync `tools/build_release_bundles.py` & Build Bundle(s)
1. Ensure `common_entries` in `tools/build_release_bundles.py` includes:
   - All active production & recovery UEFI `.img` variants + fresh `out/SILICIUM_UEFI*.fd`
   - Complete `Mu-Silicium` NP05J delta (every modified/untracked file from Phase 0 `git status -s`, including `BootShim/BootShim.S`, `Resources/DTBs/np05j.{dtb,dts}`, `AcpiTableUpdateLib`, `Fastboot.h`, `IortDtDxe.c`, `PlatformPeiLib`, `RamManager*`, `RfsProtectionLib`, `AslUpdateLib`, `BootManagerLib`, `FrameBufferSerialPortLib`, `Sec`, `SiliciumPkg.dec`)
   - `Mu-Silicium/Platforms/ZTE/np05jPkg`, `Mu-Silicium/Binaries/np05j`, `Mu-Silicium/Silicium-ACPI/{Platforms/ZTE/np05j,Silicon/Qualcomm/Pakala}`, `Mu-Silicium/Resources/Configs/np05j.toml`
   - `windows-drivers/`, `out/color_profiles/`, `out/patchkit_lock.json`, `out/np05j_driver_staging/staging_manifest.json`, `out/release/np05j_dism_build.log`
   - **Public certs ONLY**: `out/testsign_certs/np05j_testsign.crt` and `out/testsign_certs/np05j_leaf.crt`
   - `tools/` and `docs/`
2. Run atomic build (writes `.zip.tmp`, runs `zf.testzip()`, then atomic `replace()`):
   ```bash
   cd /home/antigravity/np05j-woa
   python3 tools/build_release_bundles.py
   ```

### Phase 7 — Mandatory Post-Build Security, Hygiene & Reproducibility Audit
Run the automated 10-gate bundle verification (details in [bundle-manifest-and-gates.md](./references/bundle-manifest-and-gates.md)):
```bash
python3 - <<'PY'
import zipfile
from pathlib import Path
zpath = Path("/home/antigravity/np05j-woa/out/release/np05j-sm8750-woa-uefi-tools-docs.zip")
with zipfile.ZipFile(zpath) as zf:
    assert zf.testzip() is None, "CRC corruption!"
    names = zf.namelist()
    leaks = [n for n in names if n.endswith((".key", ".pfx", ".p12")) or "/__pycache__/" in n or "/.git/" in n or "/Build/" in n or "__MACOSX" in n]
    assert not leaks, f"Security/hygiene leak: {leaks[:10]}"
    required = [
        "Mu-Silicium/Resources/Configs/np05j.toml",
        "Mu-Silicium/Platforms/ZTE/np05jPkg/np05j.dsc",
        "Mu-Silicium/Silicium-ACPI/Platforms/ZTE/np05j/DSDT.asl",
        "out/testsign_certs/np05j_testsign.crt",
        "out/testsign_certs/np05j_leaf.crt",
        "tools/build_acpi.py",
        "tools/build_release_bundles.py",
        "docs/RELEASE_NOTES.md",
    ]
    missing = [r for r in required if r not in names]
    assert not missing, f"Missing required entries: {missing}"
    print(f"[PASS] {zpath.name}: {len(names)} files, {zpath.stat().st_size:,} B, 0 leaks, CRC clean")
PY
```
- If Desktop Pack was also touched, run `python3 tools/sim_e2e_np05j_pack.py` (5-suite E2E PE/BTI/DVRT/micro-emulator/catalog/XML verifier).

### Phase 8 — Update Release Metadata & Checksums
1. Update `out/release/SHA256SUMS.txt` with fresh `sha256sum` for `np05j-sm8750-woa-uefi-tools-docs.zip` (and any rebuilt `.img` / `np05j-sm8750-woa-complete.zip`).
2. Update `docs/RELEASE_NOTES.md` with exact byte sizes, file counts, SHA-256 hashes, and paired boot image / ACPI stage summary.
3. Verify `tools/serve_release.py` lists the bundle cleanly (do NOT kill active HTTP/tunnel daemons unless asked).

---

## 4. Hard Non-Negotiable Invariants

1. **Zero Private Key Leakage**: NEVER package `*.key`, `*.pfx`, or `*.p12` from `out/testsign_certs/`. Only `.crt` public certificates belong in release zips.
2. **Zero Pristine/Bloat Leakage**: NEVER bundle `extracted/`, `Qualcomm-Reference-Drivers/`, `Mu-Silicium/Build/`, `out/linux_img_work/`, `.git/`, `__pycache__/`, or `__MACOSX/`.
3. **EL1 / Gunyah Boot Safety**:
   - `FACP`: PM Profile `0x08` (Tablet), HW-Reduced = 1, `S0ix` off by default (`--s0ix` opt-in only).
   - `MADT`: GICv3 Distributor `0x16000000`, GIC MSI Frame `0x16010000` (Select SPI=1, Base=0x340, Count=0x20), **ZERO GICv3 ITS (`0x16040000`)**.
   - `GTDT`: **ZERO MMIO QTMR (`0x16801000`)**.
   - `IORT`: Stage >= 5 exposes **`kgsl_smmu @ 0x03DA0000` ONLY** (`Flags=0x3`); **NEVER expose `apps_smmu @ 0x15000000`**.
   - `KEP ShellCode.h` v2: ZERO `dc cvau` / `ic ialluis`; `msr actlr_el1` restricted to `x8/x9`; never overwrite `HvlEnlightenProcessor` or `ntoskrnl` opcode table `@ 0x28cce4`.
   - `DisplayDxe`: Native patched NP05J Dual-DSI `DisplayDxe` ONLY (`EnableDisplayThread = 0`, ZERO `SimpleFbDxe`, `UsbInitDxe` disabled).
   - `XPU / TZ`: NEVER touch `0x0C330000` (`aop_cdsp`), `0x0C340000` (`aop_adsp`), or TZ GPIOs `40, 41, 42, 43, 74`.
   - `Stage 1–5`: ZERO `Device (SPMI)`, `Device (LLCC)`, `Device (PPX0)`, `QCOM0F9D`, or `qcscm*`.
4. **Never Claim Pass Without Running Gates**: Every reported build must show actual command exit codes, file count, byte size, CRC `testzip()` pass, and SHA-256.
