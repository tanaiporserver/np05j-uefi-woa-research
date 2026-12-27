---
name: np05j-re-triage-router
description: Route NP05J (SM8750P) Windows on ARM64 reverse engineering tasks to the fastest appropriate tier (Tier 1 local MCP/Capstone, Tier 2 REA+Ghidra 12.2, or Tier 3 Live Tablet MCP / Sahara Ramdump) and enforce Observed/Inferred/Unknown evidence discipline.
---

# NP05J RE Triage & Tier Router

Use this skill first whenever investigating an NP05J (SM8750P Pakala) Windows on ARM64 crash, driver bug, UEFI/ACPI mismatch, firmware delta, or hardware failure.

## 3-Tier Decision Procedure

1. **Classify the artifact and question before launching heavy tools:**
   - Consult [tool-selection-matrix.md](./references/tool-selection-matrix.md) to pick the lowest-latency tier that can answer the question conclusively.
2. **Tier 1 — Fast Local RE (`< 1s`, default entry point):**
   - Use `np05j-re-mcp` tools (`arm64_find_xrefs`, `pe_disasm_arm64`, `mbn_inspect_split`, `qcom_kmd_xml_dump`, `dtbo_acpi_lookup`, `patch_preflight_audit`, `ramdump_triage`, `arm64_gic_irq_map`) plus Capstone / `llvm-objdump` / `iasl` / `dtc`.
   - Solves >70% of daily lookups without waiting ~70s for Ghidra JVM startup.
3. **Tier 2 — Deep Static Decompilation (REA MCP + Ghidra 12.2):**
   - Activate `np05j-re-ghidra-deep-dive` when you need C pseudocode, multi-function dataflow, large struct layout recovery, or cross-version binary matching.
   - **Mandatory ARM64 rule:** pass `provider_id: "ghidra"` (never `kuna` on AArch64) and call `close_binary({})` upon completion.
4. **Tier 3 — Ground-Truth Verification (Live Tablet MCP / Sahara Ramdump):**
   - Activate `np05j-re-live-mcp-forensics` for live Windows DevNode/Registry/WPP/UFS verification (read-only first).
   - Activate `np05j-re-sahara-gunyah-el2` for USB `19d2:0112` Sahara ramdumps, Gunyah EL2 `vgic_list_irq` asserts, `OCIMEM` `NOCERR`/TZ logs, and `GRMH`/`HYPM`/`NFDT` mailbox checks.

## Routing Map to Specialist Skills

- Qualcomm `.sys` / `.dll` (Code 10/31/43, DRR, `qcdxkm8480`, `qcpep8750`, `qcwlancol8480`, `np05j_smmu500`) -> `np05j-re-qcom-windows-kmd`
- `boot.img`, MU-UEFI FV/DXEs, BootShim, MBN v6/v7 (`.mdt`+`.bXX`), `devcfg`, `featenabler` -> `np05j-re-uefi-firmware`
- Stock ZTE `.ko` (`vendor_boot.img`), `dtbo_35`, `vendor_boot_5.dts` <-> `DSDT.asl` / custom WDF drivers -> `np05j-re-linux-dt-parity`
- Live Windows tablet inspection via HTTP MCP -> `np05j-re-live-mcp-forensics`
- Sahara ramdump (`19d2:0112`), Gunyah EL2, `HYP_LOG`, `vGIC`, `OCIMEM`, `KPRCB` -> `np05j-re-sahara-gunyah-el2`
- Complex C decompilation / binary diffing -> `np05j-re-ghidra-deep-dive`

## Output Contract

Always structure findings with:
- **Observed:** exact file path, SHA-256 (or build tag), VA/RVA/PA, File Offset, decoded instructions/bytes, or REA `evidence_id`.
- **Inferred:** root-cause link derived from observed facts.
- **Unknown:** remaining unverified items + exact next probe.
