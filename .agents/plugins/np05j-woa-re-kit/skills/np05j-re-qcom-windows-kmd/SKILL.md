---
name: np05j-re-qcom-windows-kmd
description: Reverse engineer Qualcomm Windows 11 ARM64 kernel-mode drivers (.sys/.dll) ported from SC8480XP to SM8750P (NP05J): ADRP+ADD XREFs, qcdxkm8480 XML/DRR tables, SID_POS shifts, XPU MMIO allowlists (WHEA 0x124), SMMU .pdata checks, and patch preflight audits.
---

# Qualcomm Windows ARM64 KMD Reverse Engineering (NP05J / SM8750P)

Use this skill for inspecting, debugging, or auditing Qualcomm Windows ARM64 drivers (`qcdxkm8480.sys`, `qcpep8750.sys`, `np05j_smmu500.sys`, `qcwlancol8480.sys`, `qcbluetooth`, `qcaucd`, `qcadsprpc`, `qci2c8480.sys`, `qcipcc8480.sys`, custom `Np05j*.sys`).

## Fast Workflow (Tier 1 First)

1. **PE Header & Section Hygiene:**
   - Run `python3 scripts/scan_qcom_sys.py <driver.sys>` (or `np05j-re-mcp:pe_disasm_arm64`) to inspect Machine (`0xAA64`), ImageBase, CheckSum validity, `.pdata` presence (mandatory for ARM64 unwind/WER; never ship stripped `.pdata`), `.reloc`, and DVRT/CFG flags.
2. **Fast String & Call XREFs (`< 1s`):**
   - Use `np05j-re-mcp:arm64_find_xrefs(path, query)` to locate `ADRP+ADD` / `ADRP+LDR` references to ASCII/UTF-16LE registry keys, XML tags, or MMIO constants before opening Ghidra.
3. **Display KMD (`qcdxkm8480.sys`) XML / DRR Analysis:**
   - Call `np05j-re-mcp:qcom_kmd_xml_dump(sys_path, filter)` to extract `0x45`-stride XML descriptor entries, `DSIDynamicRefreshRates`, `DSIModeSwitchCommand`, and `PCFG` keys, then correlate against `DSDT.asl`.
4. **SM8750P vs SC8480XP Hazard Checks (see [sm8750-vs-sc8480-map.md](./references/sm8750-vs-sc8480-map.md)):**
   - **WHEA `0x124` (`0x11, 0, 0, 0`, SEA):** Verify driver MMIO allowlists never map/read TZ XPU-locked pages (`0x17850000` `cpuss-sleep-stats` is XPU-locked; only `0x17851000..0x17852000` is HLOS-mapped in `hyp.img`).
   - **EL1 AMU Trap (`ESR_EL2=0x623af405`):** Ensure `EnableAmuFeedback=0` or firmware-gated checks before `MRS AMEVCNTR00_EL0`/`AMCNTENSET0_EL0`.
   - **SMMU Split & `SID_POS`:** Confirm `apps_smmu (0x15000000)` vs `kgsl_smmu (0x03DA0000)` separation and `lsl #56 -> #32` / QTB `InputSize` clamping.
   - **WCN7861 (`qcwlancol8480.sys`):** Verify PCI ID `0x110e` (Peach) and 652-entry `.data` parameter bounds before editing INF/Registry.
   - **I2C8 Clients (`BOS0`/`TAG0`):** Verify SPB primary transport and GCC CBCR clock check (`0x00113000`, `0x00113004`, `0x001070E4`) before any fallback to `0x009A0048`.
5. **Fail-Closed Patch Preflight:**
   - Before patching any byte in a copy under `out/` or `scratch/`, call `np05j-re-mcp:patch_preflight_audit(pe_path, rva, byte_len)` to verify zero `.reloc`/DVRT/IAT/`.pdata` collision and recompute PE CheckSum afterward.
