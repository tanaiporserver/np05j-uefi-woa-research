#!/usr/bin/env python3
"""Stop hook (flat schema): guard against low disk (<2 GiB) or lingering Ghidra headless processes with strict anti-loop."""
import json
import os
import shutil
import subprocess
import sys

MIN_FREE_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB


def check_ghidra_procs() -> list:
    try:
        out = subprocess.check_output(["ps", "-ax", "-o", "pid=,command="], text=True, timeout=2)
    except Exception:
        return []
    hits = []
    for line in out.splitlines():
        if "AnalyzeHeadless" in line or "ghidra.app.util.headless" in line:
            hits.append(line.strip()[:120])
    return hits


def main() -> int:
    try:
        raw = sys.stdin.read()
        data = json.loads(raw) if raw.strip() else {}

        # Strict loop guard: never ask to continue twice in one turn or on error/cancel stops.
        if data.get("continuationActive") is True:
            print(json.dumps({"decision": "allow"}))
            return 0
        term = data.get("terminationReason", "NO_TOOL_CALL")
        if term and term != "NO_TOOL_CALL":
            print(json.dumps({"decision": "allow"}))
            return 0

        warnings = []
        force_free = os.environ.get("NP05J_RE_TEST_FREE_BYTES")
        if force_free is not None:
            free_bytes = int(force_free)
        else:
            try:
                free_bytes = shutil.disk_usage("/").free
            except OSError:
                free_bytes = MIN_FREE_BYTES

        if free_bytes < MIN_FREE_BYTES:
            warnings.append(
                f"Root filesystem '/' has only {free_bytes / (1024**3):.2f} GiB free (< 2.00 GiB); clean temporary files in /tmp or scratch/."
            )

        ghidra_procs = [] if os.environ.get("NP05J_RE_TEST_SKIP_PS") else check_ghidra_procs()
        if ghidra_procs:
            warnings.append(
                f"Detected {len(ghidra_procs)} active Ghidra headless process(es); call REA close_binary({{}}) before ending if finished."
            )

        if warnings:
            print(json.dumps({"decision": "continue", "reason": " | ".join(warnings)}))
        else:
            print(json.dumps({"decision": "allow"}))
    except Exception:
        print(json.dumps({"decision": "allow"}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
