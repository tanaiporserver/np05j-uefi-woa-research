#!/usr/bin/env python3
r"""
stage_qciommu8750_mcp.py — Stage qciommu8750 v1.0.0.0 onto live NP05J Windows 11 ARM64 via Streamable HTTP MCP.

Steps:
  1. Read-only preflight: check ACPI\QCOM0FF9, current qciommu* DriverStore packages, and Test-Signing.
  2. Upload qciommu8750.{sys,inf,cat} + Install/Rollback PS1 to C:\Temp\qciommu8750_v1\ via chunked base64,
     verifying SHA-256 of EVERY uploaded file on the tablet.
  3. Run `pnputil /add-driver C:\Temp\qciommu8750_v1\qciommu8750.inf /install` (preserves qciommu8480.inf
     in DriverStore so rollback is always 1 command away!).
  4. Verify DriverStore entry + ACPI\QCOM0FF9 assignment (does NOT reboot automatically unless --reboot).
"""

import argparse
import base64
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

PKG_DIR = Path("/home/antigravity/np05j-woa/out/qciommu8750_build/pkg")
UPLOAD_FILES = [
    "qciommu8750.sys",
    "qciommu8750.inf",
    "qciommu8750.cat",
    "Install-QcIommu8750.ps1",
    "Rollback-QcIommu8480.ps1",
    "README.txt",
    "SHA256SUMS.txt",
]


class McpClient:
    def __init__(self, url: str):
        self.url = url
        self.sid = None
        self.req_id = 0
        self.ps_tool = None

    def _call(self, method: str, params=None, timeout: int = 30):
        self.req_id += 1
        body = {"jsonrpc": "2.0", "id": self.req_id, "method": method}
        if params is not None:
            body["params"] = params
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if self.sid:
            headers["Mcp-Session-Id"] = self.sid
        req = urllib.request.Request(self.url, data=json.dumps(body).encode(), headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            self.sid = resp.headers.get("Mcp-Session-Id") or self.sid
            raw = resp.read().decode("utf-8", errors="replace")
            for line in raw.splitlines():
                if line.startswith("data: "):
                    return json.loads(line[6:])
            return json.loads(raw)

    def connect(self):
        self._call("initialize", {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "np05j-qciommu8750-stage", "version": "1.0"},
        }, timeout=15)
        tools_res = self._call("tools/list", {}, timeout=15)
        tools = [t["name"] for t in tools_res.get("result", {}).get("tools", [])]
        self.ps_tool = next(
            (t for t in tools if any(k in t.lower() for k in ("powershell", "shell", "cmd", "exec"))),
            tools[0],
        )
        print(f"[MCP] Connected to {self.url} | tool={self.ps_tool}")

    def run_ps(self, command: str, timeout: int = 60) -> str:
        res = self._call("tools/call", {"name": self.ps_tool, "arguments": {"command": command}}, timeout=timeout)
        if "error" in res:
            raise RuntimeError(f"MCP error: {res['error']}")
        chunks = [c.get("text", "") for c in res.get("result", {}).get("content", [])]
        return "\n".join(chunks)


class ProbeMcpClient:
    def __init__(self, probe_path: str):
        import importlib.util
        spec = importlib.util.spec_from_file_location("mcp_probe", probe_path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        self.mod = mod
        print(f"[MCP] Loaded authenticated probe client ({self.mod.URL})")

    def connect(self):
        pass

    def run_ps(self, command: str, timeout: int = 60) -> str:
        return self.mod.run_ps(command, timeout_ms=timeout * 1000)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().upper()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://192.168.1.33:8080/mcp")
    ap.add_argument("--probe", default="", help="Path to authenticated mcp_probe.py helper")
    ap.add_argument("--stage-dir", default=r"C:\Temp\qciommu8750_v1")
    ap.add_argument("--install", action="store_true", help="Run pnputil /add-driver /install after upload")
    args = ap.parse_args()

    mcp = ProbeMcpClient(args.probe) if args.probe else McpClient(args.url)
    mcp.connect()

    print("\n=== [1/4] Preflight Audit ===")
    preflight = mcp.run_ps(r"""
$o = @()
$o += "OS: " + ((Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, LastBootUpTime | Out-String).Trim())
$dev = Get-PnpDevice -InstanceId 'ACPI\QCOM0FF9\*' -ErrorAction SilentlyContinue
if ($dev) {
    $o += "DEV: $($dev.Status) Problem=$($dev.Problem) Name=$($dev.FriendlyName) Id=$($dev.InstanceId)"
    $props = Get-PnpDeviceProperty -InstanceId $dev.InstanceId -KeyName 'DEVPKEY_Device_DriverInfPath','DEVPKEY_Device_DriverVersion','DEVPKEY_Device_Service' -ErrorAction SilentlyContinue
    foreach ($p in $props) { $o += "  $($p.KeyName) = $($p.Data)" }
}
$drv = (pnputil /enum-drivers) -split "`r?`n"
for ($i=0; $i -lt $drv.Count; $i++) {
    if ($drv[$i] -match 'qciommu') {
        $s = [Math]::Max(0, $i-2); $e = [Math]::Min($drv.Count-1, $i+5)
        $o += ($drv[$s..$e] -join "`n") + "`n---"
    }
}
$o += "BCD: " + ((bcdedit /enum '{current}' | Select-String -Pattern 'testsigning|nointegritychecks' | Out-String).Trim())
Write-Output ($o -join "`n")
""")
    print(preflight)

    print(f"\n=== [2/4] Uploading package to {args.stage_dir} ===")
    mcp.run_ps(f"New-Item -ItemType Directory -Force -Path '{args.stage_dir}' | Out-Null; Write-Output 'DIR_OK'")

    for fn in UPLOAD_FILES:
        src = PKG_DIR / fn
        assert src.is_file(), f"Missing local file: {src}"
        data = src.read_bytes()
        expected_sha = sha256_bytes(data)
        b64 = base64.b64encode(data).decode("ascii")
        dst = f"{args.stage_dir}\\{fn}"
        # Upload in <=4KB base64 chunks (safe even after UTF-16LE -EncodedCommand 2.67x expansion)
        chunk_sz = 4000
        parts = [b64[i:i + chunk_sz] for i in range(0, len(b64), chunk_sz)]
        for idx, part in enumerate(parts):
            mode = "Create" if idx == 0 else "Append"
            ps = (
                f"$b = [Convert]::FromBase64String('{part}'); "
                f"$fs = [IO.File]::Open('{dst}', [IO.FileMode]::{mode}); "
                f"$fs.Write($b, 0, $b.Length); $fs.Close(); Write-Output 'CHUNK_OK'"
            )
            out = mcp.run_ps(ps)
            if "CHUNK_OK" not in out:
                raise RuntimeError(f"Chunk {idx} failed for {fn}: {out}")
        verify = mcp.run_ps(f"$h = (Get-FileHash -Algorithm SHA256 -Path '{dst}').Hash; Write-Output $h").strip()
        assert expected_sha in verify.upper(), f"SHA-256 mismatch for {fn}: expected {expected_sha}, got {verify}"
        print(f"  [OK] {fn:28s} ({len(data):6,d} B) SHA-256={expected_sha[:16]}... MATCH")

    if not args.install:
        print("\n[INFO] Files uploaded & verified. Pass --install to stage into DriverStore via pnputil.")
        return

    print("\n=== [3/4] Authenticode Check & pnputil /add-driver /install ===")
    inst_out = mcp.run_ps(
        f"$sigSys = Get-AuthenticodeSignature '{args.stage_dir}\\qciommu8750.sys'; "
        f"$sigCat = Get-AuthenticodeSignature '{args.stage_dir}\\qciommu8750.cat'; "
        f"Write-Output ('SIG_SYS=' + $sigSys.Status + ' | ' + $sigSys.StatusMessage); "
        f"Write-Output ('SIG_CAT=' + $sigCat.Status + ' | ' + $sigCat.StatusMessage); "
        f"$p = pnputil /add-driver '{args.stage_dir}\\qciommu8750.inf' /install 2>&1; "
        f"Write-Output ('PNPUTIL_RC=' + $LASTEXITCODE); "
        f"Write-Output ($p | Out-String)",
        timeout=90,
    )
    print(inst_out)

    print("\n=== [4/4] Post-Stage Verification (ACPI\\QCOM0FF9 & Services) ===")
    post_out = mcp.run_ps(r"""
$o = @()
$dev = Get-PnpDevice -InstanceId 'ACPI\QCOM0FF9\*' -ErrorAction SilentlyContinue
if ($dev) {
    $o += "DEV: $($dev.Status) Problem=$($dev.Problem) Name=$($dev.FriendlyName)"
    $props = Get-PnpDeviceProperty -InstanceId $dev.InstanceId -KeyName 'DEVPKEY_Device_DriverInfPath','DEVPKEY_Device_DriverVersion','DEVPKEY_Device_Service' -ErrorAction SilentlyContinue
    foreach ($p in $props) { $o += "  $($p.KeyName) = $($p.Data)" }
}
$o += "=== Service qciommu8750 ==="
$o += (reg query 'HKLM\SYSTEM\CurrentControlSet\Services\qciommu8750' /s 2>&1 | Out-String).Trim()
Write-Output ($o -join "`n")
""")
    print(post_out)


if __name__ == "__main__":
    main()
