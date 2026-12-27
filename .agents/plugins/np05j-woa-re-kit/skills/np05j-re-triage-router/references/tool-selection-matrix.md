# NP05J SM8750P RE Tool Selection Matrix

| Task Pattern | Tier | Primary Tool / Skill | Avoid |
| :--- | :---: | :--- | :--- |
| Find ASCII/UTF-16LE string XREFs in `.sys`/`.efi` | 1 | `np05j-re-mcp:arm64_find_xrefs` | Starting Ghidra for simple XREFs |
| Inspect 20–120 ARM64 instructions at a known RVA/VA | 1 | `np05j-re-mcp:pe_disasm_arm64` | Full binary auto-analysis |
| Audit slack space / `.reloc` / DVRT / `.pdata` before patching | 1 | `np05j-re-mcp:patch_preflight_audit` | Guessing slack bytes or skipping CheckSum |
| Inspect `qcdxkm8480.sys` XML / DRR / `PCFG` keys | 1 | `np05j-re-mcp:qcom_kmd_xml_dump` + `np05j-re-qcom-windows-kmd` | Manual hex scanning |
| Inspect split MBN `.mdt` + `.b00..bXX` ELF64 & hardening | 1 | `np05j-re-mcp:mbn_inspect_split` + `np05j-re-uefi-firmware` | Treating `.mdt` alone as complete ELF |
| Map MMIO / IRQ / GPIO across DTS, DTBO, DSDT, and WDF | 1 | `np05j-re-mcp:dtbo_acpi_lookup` + `arm64_gic_irq_map` | Assuming SC8480XP IRQ/MMIO matches SM8750 |
| Triage Sahara ramdump (`GRMH`/`HYPM`/`NFDT`, `HYP_LOG`, `OCIMEM`) | 1/3 | `np05j-re-mcp:ramdump_triage` + `np05j-re-sahara-gunyah-el2` | Sending `SAHARA_RESET` or reading `<0x80000000` outside manifest |
| Decompile complex multi-block ARM64 function to C | 2 | REA MCP (`provider_id: "ghidra"`) + `np05j-re-ghidra-deep-dive` | Calling `kuna` on ARM64 PE/ELF |
| Compare two driver/firmware versions for behavioral deltas | 2 | REA `compare_functions` / `match_native_functions` | Raw byte diffs across recompiled builds |
| Query live Windows DevNodes, Registry, WPP, UFS LUNs | 3 | `np05j-re-live-mcp-forensics` (read-only first) | Unbounded stdout > 128 KiB or mutating without approval |

## Hardware & Environment Differences (macOS vs Linux)

- **Linux (`/home/antigravity/np05j-woa`):** `rea` CLI + JDK 25 (`~/.local/opt/jdk-25`) + Ghidra 12.2 (`~/.local/opt/ghidra_12.2_PUBLIC`). Hook `enforce_rea_cli_env.py` injects env vars automatically when those paths exist.
- **macOS (`/Users/porserver/Documents/Decompile_Org_8480`):** Use `rea` via Antigravity MCP tools directly; Tier 1 tools use `python3` (Capstone or `/opt/homebrew/opt/llvm/bin/llvm-objdump`), `dtc`, and `iasl`. Sahara USB scripts use `/opt/homebrew/opt/python@3.14/bin/python3.14` (where `pyusb` is installed).
