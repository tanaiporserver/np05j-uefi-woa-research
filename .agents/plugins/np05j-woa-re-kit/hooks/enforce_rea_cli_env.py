#!/usr/bin/env python3
"""PreToolUse hook: cross-platform JDK 25 + Ghidra 12.2 + kuna env injection for `rea` CLI invocations."""
import glob
import json
import os
import re
import shlex
import sys

REA_CMD_RE = re.compile(r"(?:^|[;&|\n]\s*)rea(?:\s+|$)")


def find_first_existing(candidates: list) -> str:
    for c in candidates:
        expanded = os.path.expanduser(c)
        if "*" in expanded:
            matches = sorted(glob.glob(expanded), reverse=True)
            for m in matches:
                if os.path.exists(m):
                    return m
        elif os.path.exists(expanded):
            return expanded
    return ""


def detect_env_vars() -> dict:
    env = {}
    jdk = find_first_existing([
        "~/.local/opt/jdk-25",
        "/home/antigravity/.local/opt/jdk-25",
        "/opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home",
        "/opt/homebrew/opt/openjdk/libexec/openjdk.jdk/Contents/Home",
        "/Library/Java/JavaVirtualMachines/jdk-25*.jdk/Contents/Home",
    ])
    ghidra = find_first_existing([
        "~/.local/opt/ghidra_12.2_PUBLIC",
        "/home/antigravity/.local/opt/ghidra_12.2_PUBLIC",
        "~/.local/opt/ghidra_*",
        "/Applications/ghidra*",
        "/opt/homebrew/Caskroom/ghidra/*/ghidra_*",
    ])
    kuna = find_first_existing([
        "~/.local/bin/kuna",
        "/home/antigravity/.local/bin/kuna",
        "/opt/homebrew/bin/kuna",
    ])
    if jdk:
        env["JAVA_HOME"] = jdk
    if ghidra:
        env["GHIDRA_INSTALL_DIR"] = ghidra
    if kuna:
        env["REA_KUNA_COMMAND"] = kuna
    return env


def main() -> int:
    try:
        raw = sys.stdin.read()
        data = json.loads(raw) if raw.strip() else {}
        tc = data.get("toolCall") or {}
        if tc.get("name") != "run_command":
            print(json.dumps({"decision": "allow"}))
            return 0
        args = tc.get("args") or {}
        cmd = str(args.get("CommandLine") or "")
        if not REA_CMD_RE.search(cmd) or "JAVA_HOME=" in cmd:
            print(json.dumps({"decision": "allow"}))
            return 0

        detected = detect_env_vars()
        # Allow override via NP05J_RE_TEST_FORCE_ENV_JSON for deterministic unit tests
        forced = os.environ.get("NP05J_RE_TEST_FORCE_ENV_JSON")
        if forced:
            detected = json.loads(forced)

        if not detected:
            print(json.dumps({"decision": "allow"}))
            return 0

        prefix_parts = [f"{k}={shlex.quote(v)}" for k, v in detected.items() if f"{k}=" not in cmd]
        if not prefix_parts:
            print(json.dumps({"decision": "allow"}))
            return 0

        new_cmd = " ".join(prefix_parts) + " " + cmd.lstrip()
        print(json.dumps({"decision": "allow", "overwrite": {"CommandLine": new_cmd}}))
    except Exception:
        print(json.dumps({"decision": "allow"}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
