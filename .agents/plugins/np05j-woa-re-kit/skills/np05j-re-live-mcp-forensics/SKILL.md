---
name: np05j-re-live-mcp-forensics
description: Perform read-only live forensics on a running NP05J Windows 11 ARM64 tablet over Streamable HTTP MCP (JSON-RPC 2.0): PowerShell command contract, <=128 KiB output chunking, DevNode/Code 10-43 triage, Registry/WPP/EventLog inspection, and UFS LUN read-only audits.
---

# Live NP05J Windows 11 ARM64 Tablet MCP Forensics (Read-Only First)

Use this skill when inspecting a live booted NP05J tablet exposed over Streamable HTTP MCP (`Accept: application/json, text/event-stream`).

## Mandatory Safety & Protocol Rules

1. **Read-Only First:**
   - Default strictly to read-only inspection (`Get-PnpDevice`, `Get-WinEvent`, `reg query`, `powercfg /q`, `driverquery`, read-only UFS/GPT queries).
   - Never mutate Registry, DriverStore, BCD, or partitions without explicit user approval.
2. **Streamable HTTP JSON-RPC 2.0 Contract:**
   - Always send `Accept: application/json, text/event-stream` and `Content-Type: application/json`.
   - Pass PowerShell commands via `arguments: {"command": "..."}` and always emit output explicitly with `Write-Output` (avoid relying on implicit formatting pipelines that return blank stdout).
3. **Chunk Outputs `<= 128 KiB`:**
   - Truncate or paginate large outputs (`Select-Object -First`, `-Last`, or base64 chunking `<= 96 KiB` raw per call) to prevent silent stdout truncation.
4. **Redact Sensitive Identifiers:**
   - Never print full IMEI, device serial numbers, MAC addresses, `udid_*`, or private tokens into logs or summaries.

## Triage Recipes

Use `python3 scripts/mcp_live_probe.py --url <mcp_url> --ps "<command>"` (read-only guardrails built-in) and consult [windows-arm64-ps-recipes.md](./references/windows-arm64-ps-recipes.md) for tested PowerShell one-liners covering:
- Problem DevNodes (`Status -ne 'OK'` -> Code 10 / 31 / 43 / 28)
- `INTSTEERMODE` (`4` = Lock) & `CPMINCORES` (`100%`) verification
- Wi-Fi 5 GHz disconnect reason codes (`WLAN-AutoConfig/Operational`)
- Restart hang classification (`Kernel-General Event ID 13` vs `Kernel-Power 41` / `BugCheck 0x9F`)
- Modern Standby S0ix (`powercfg /a`, `powercfg /sleepstudy`) & `qcpep8750` `EnableAmuFeedback`
