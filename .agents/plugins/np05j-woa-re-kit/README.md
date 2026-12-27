# NP05J WoA Reverse Engineering Kit (`np05j-woa-re-kit`)

Cross-platform (**macOS + Linux**) Antigravity plugin for **Nubia RedMagic Pad 3 Pro / Astra (`NP05J`, Qualcomm `SM8750P` / `Pakala`) Windows 11 ARM64** reverse engineering under Gunyah EL2.

## Architecture (3-Tier RE Engine)

- **Tier 1 (`< 1s` Fast Local RE):** Zero-dependency pure-Python stdio MCP server (`np05j-re-mcp`, 8 read-only tools) + Capstone (or `llvm-objdump` fallback) + standalone skill scripts.
- **Tier 2 (Deep Static Decompilation):** REA MCP + Ghidra 12.2 (`provider_id: "ghidra"`, JDK 25 auto-env hook on Linux/macOS).
- **Tier 3 (Ground-Truth Verification):** Live NP05J Windows Tablet MCP (read-only first) + Sahara 64-bit Ramdump & Gunyah EL2/vGIC forensics.

## Components

| Type | Contents |
| :--- | :--- |
| **Rules** | `rules/AGENTS.md` (`< 4 KB`, Evidence discipline, pristine read-only, ARM64 Ghidra routing, Sahara safety, secret redaction) |
| **Skills (7)** | `np05j-re-triage-router`, `np05j-re-qcom-windows-kmd`, `np05j-re-uefi-firmware`, `np05j-re-linux-dt-parity`, `np05j-re-live-mcp-forensics`, `np05j-re-ghidra-deep-dive`, `np05j-re-sahara-gunyah-el2` |
| **Hooks (4)** | `guard_pristine_and_secrets.py` (`PreToolUse`, fail-closed), `enforce_rea_cli_env.py` (`PreToolUse` `overwrite`), `verify_pe_patch_post.py` (`PostToolUse`, non-destructive PASS), `check_disk_and_session_stop.py` (`Stop`, flat handler + loop guard) |
| **MCP (`np05j-re-mcp`)** | `arm64_find_xrefs`, `pe_disasm_arm64`, `mbn_inspect_split`, `qcom_kmd_xml_dump`, `dtbo_acpi_lookup`, `patch_preflight_audit`, `ramdump_triage`, `arm64_gic_irq_map` |

## Installation

### macOS (Global Install)
Copy `np05j-woa-re-kit/` to `~/.gemini/config/plugins/np05j-woa-re-kit/` (avoid placing a second copy inside `.agents/plugins/` of the same workspace to prevent name shadowing).

### Linux (`/home/antigravity/np05j-woa`)
Run the bundled installer script from the extracted archive:
```bash
chmod +x install_linux_np05j_woa.sh
./install_linux_np05j_woa.sh
```
This copies the plugin to `/home/antigravity/np05j-woa/.agents/plugins/np05j-woa-re-kit/` and merges `/home/antigravity/np05j-woa/.agents/plugins` into `~/.gemini/config/plugins.json`.

## Verification

```bash
python3 np05j-woa-re-kit/tests/test_plugin_suite.py
```
