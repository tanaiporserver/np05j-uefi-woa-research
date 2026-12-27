# NP05J SM8750P WoA Reverse Engineering Rules

1. **Evidence Discipline (`Observed` / `Inferred` / `Unknown`):**
   - Separate every technical claim into **Observed** (cite exact file path, VA/RVA, File Offset, SHA-256, or REA `evidence_id`), **Inferred** (reasoned link from observed artifacts), and **Unknown** (unverified gap).
   - Never cite unverified memory, symbol names, register layouts, or prior-build offsets as observed facts.

2. **Pristine Artifacts Are Strictly Read-Only:**
   - Never edit, overwrite, or delete files inside `extracted/`, `extracted/backups/`, `Downloads/`, or historical `usb_ramdump_live_*` directories.
   - Copy inputs to `out/` or `scratch/` before patching, repacking, or signing.

3. **3-Tier ARM64 RE Routing & Hygiene:**
   - Start with Tier 1 (`np05j-re-mcp`, Capstone, `llvm-objdump`, pure-Python PE/ELF parsers) for strings, XREFs, quick disassembly, ACPI/DTBO parity, and ramdump triage (`< 1s`).
   - Escalate to Tier 2 (`rea` MCP with `provider_id: "ghidra"` — **never** `kuna` for ARM64 PE/ELF) when full C decompilation, complex struct recovery, or cross-version matching is required. Always call `close_binary({})` when finished.
   - Before any PE binary patch, run `patch_preflight_audit` (verify zero slack, no `.reloc`/DVRT/IAT/`.pdata` collision, and valid PE CheckSum recomputation afterward).

4. **Sahara MemoryDebug & Live Hardware Safety:**
   - Never send `SAHARA_RESET` during ramdump acquisition unless explicitly instructed by the user.
   - Never issue `SAHARA_64BIT_MEMORY_READ` to addresses `< 0x80000000` outside `ramdump_manifest.json` (XBL drops/resets the USB session immediately on non-manifest reads).
   - Live Tablet MCP probes must stay read-only unless the user explicitly approves a state change.

5. **Defensive Scope & Secret Redaction:**
   - Keep all reverse engineering defensive/interoperability-focused (diagnostics, ACPI/driver parity, stability fixes). Never bypass Secure Boot, XPU/TZ access controls, or licensing gates.
   - Redact IMEI, device serial numbers, MAC addresses, `udid_*`, private keys, and API tokens from reports, logs, and commits.
