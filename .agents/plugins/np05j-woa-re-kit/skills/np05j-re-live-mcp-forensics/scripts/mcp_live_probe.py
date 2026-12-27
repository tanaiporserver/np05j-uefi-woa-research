#!/usr/bin/env python3
"""Read-only Streamable HTTP JSON-RPC 2.0 probe client for Live NP05J Windows MCP."""
import argparse
import json
import re
import sys
import urllib.request

MUTATING_RE = re.compile(
    r"\b(set-itemproperty|new-itemproperty|remove-item|reg\s+(add|delete|import)|"
    r"pnputil\s+/(add|delete)|bcdedit\s+/set|diskpart|format-|clear-disk|"
    r"restart-computer|stop-computer|shutdown)\b",
    re.IGNORECASE,
)


def parse_sse_or_json(raw: bytes) -> dict:
    txt = raw.decode("utf-8", errors="replace").strip()
    if txt.startswith("{"):
        return json.loads(txt)
    for line in txt.splitlines():
        if line.startswith("data:"):
            payload = line[5:].strip()
            if payload.startswith("{"):
                return json.loads(payload)
    return {"raw": txt[:4096]}


def main() -> int:
    ap = argparse.ArgumentParser(description="Read-only NP05J Live MCP probe")
    ap.add_argument("--url", required=True, help="Streamable HTTP MCP endpoint URL")
    ap.add_argument("--tool", default="run_powershell", help="Remote MCP tool name")
    ap.add_argument("--ps", required=True, help="Read-only PowerShell command")
    ap.add_argument("--timeout", type=int, default=30)
    ap.add_argument("--allow-mutate", action="store_true", help="Explicitly override read-only guard")
    args = ap.parse_args()

    if not args.allow_mutate and MUTATING_RE.search(args.ps):
        print(json.dumps({"error": "Blocked potentially mutating PowerShell command (use --allow-mutate only with user consent)"}))
        return 2

    body = json.dumps({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": args.tool,
            "arguments": {"command": args.ps},
        },
    }).encode("utf-8")

    req = urllib.request.Request(
        args.url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=args.timeout) as resp:
        data = parse_sse_or_json(resp.read())
    out = json.dumps(data, indent=2)
    if len(out.encode("utf-8")) > 128 * 1024:
        out = out[:120 * 1024] + "\n... [truncated to <= 128 KiB]"
    print(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
