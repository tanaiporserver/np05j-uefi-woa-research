---
name: np05j-re-ghidra-deep-dive
description: Deep static AArch64 decompilation and cross-version diffing using REA MCP + Ghidra 12.2 (provider_id=ghidra, JDK 25): startup timeouts for large Qualcomm .sys drivers, summary/paging views, function matching, checkpoints, and mandatory close_binary cleanup.
---

# REA MCP + Ghidra 12.2 Deep Dive (AArch64 / NP05J)

Activate this skill **only after Tier 1 (`np05j-re-mcp`) confirms** you need full C pseudocode, complex struct recovery, cross-function taint/dataflow, or cross-version binary matching.

## Mandatory ARM64 REA Rules

1. **Always Select `provider_id: "ghidra"`:**
   - Never use `kuna` for AArch64 PE/ELF/UEFI binaries.
   - On Linux (`/home/antigravity/np05j-woa`), the `enforce_rea_cli_env.py` hook automatically injects `JAVA_HOME` (JDK 25) and `GHIDRA_INSTALL_DIR` (Ghidra 12.2) into `rea ` CLI calls.
2. **Session Lifecycle (Never Leak Headless JVMs):**
   - Check `binary_session` before opening a new binary.
   - For large drivers (`qcdxkm8480.sys`, `qcwlancol8480.sys`, `ntoskrnl.exe`), raise `ghidra.startup_timeout_ms` via `update_analysis_settings` if needed.
   - **Always call `close_binary({})`** as soon as analysis finishes so JVM RAM and `/tmp` scratch are reclaimed.
3. **Prevent Context Flooding:**
   - Request `detail: "summary"` first and page large outputs using `inspect_analysis_view` instead of dumping entire symbol tables or unfiltered `decompile_all`.
   - Use `analyze_function` / `procedure_pseudo_code` on targeted RVAs discovered in Tier 1 (`arm64_find_xrefs`).
4. **Cross-Version & Multi-Session Workflows:**
   - Use `match_native_functions` and `compare_functions` / `find_changed_behavior` to diff SC8480XP vs SM8750 or Pack N vs Pack N+1 drivers.
   - Persist renamed symbols/types across sessions with `REA_GHIDRA_CHECKPOINT_DIR` and record REA `evidence_id` values in final reports.

See [rea-ghidra-arm64-recipes.md](./references/rea-ghidra-arm64-recipes.md) for exact MCP call sequences and timeout settings.
