# REA MCP + Ghidra 12.2 AArch64 Recipes

## 1. Open Large Qualcomm ARM64 `.sys` Cleanly
1. `update_analysis_settings` (optional for >5 MiB drivers): increase `ghidra.startup_timeout_ms` (e.g. `180000`).
2. `open_binary`: pass `path`, `provider_id: "ghidra"`, and read-only pristine path (never edit pristine inputs).
3. `binary_overview` (`detail: "summary"`) -> inspect image base, sections, imports.
4. `analyze_function` / `procedure_pseudo_code` on specific RVAs already narrowed via Tier 1 `arm64_find_xrefs`.
5. `close_binary({})` immediately after collecting pseudocode/evidence.

## 2. Compare Two Firmware or Driver Versions
1. `match_native_functions` between baseline (e.g. Pack 20 `Np05jStubPep.sys` or `abl-user`) and target (Pack 21 `qcpep8750.sys` or `abl-userdebug`).
2. `compare_functions` on matched high-interest RVAs (`PrepareHardware`, `mmio_allowlist`, `HalpGicSetLineState`).
3. Annotate verified findings with `set_address_name` / `set_comment` if using `REA_GHIDRA_CHECKPOINT_DIR`.

## 3. Linux CLI Environment (Auto-Injected by Hook)
- `JAVA_HOME="$HOME/.local/opt/jdk-25"`
- `GHIDRA_INSTALL_DIR="$HOME/.local/opt/ghidra_12.2_PUBLIC"`
- `REA_KUNA_COMMAND="$HOME/.local/bin/kuna"`
- On macOS, invoke the built-in `rea` MCP server tools directly via `call_mcp_tool` (no local `rea` CLI required).
