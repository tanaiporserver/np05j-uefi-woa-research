#!/usr/bin/env python3
"""PreToolUse guardrail hook (fail-closed): protect pristine RE inputs, guard hardware writes & secrets."""
import json
import os
import re
import sys

PROTECTED_PATH_PATTERNS = [
    re.compile(r"(?:^|/)extracted(?:/|$)", re.IGNORECASE),
    re.compile(r"(?:^|/)Downloads(?:/|$)"),
    re.compile(r"^/Volumes(?:/|$)"),
]

EXISTING_RAMDUMP_RE = re.compile(r"(?:^|/)usb_ramdump_live_\d{8}_\d{6}(?:/|$)")

SECRET_PATTERNS = [
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
    re.compile(r"\bgh[pousr]_[0-9A-Za-z]{30,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9]{32,}\b"),
]

SHELL_MUTATE_RE = re.compile(
    r"(?:\brm\b|\bmv\b|\btruncate\b|\bchmod\b|\bchown\b|\btee\b|\bdd\b|\bsed\s+-i|\bperl\s+-i|"
    r"(?<![0-9])>{1,2}\s*[^&\s]|open\s*\([^)]*['\"][wa+])"
)

HARDWARE_DANGER_RE = re.compile(
    r"(?:\bfastboot\s+(?:flash|erase|oem|flashing|set_active)\b|"
    r"\bedl(?:\.py)?\s+(?:w|wf|wl|e|reset|setactive)\b|"
    r"\bdd\b[^\n]*\bof=/dev/|"
    r"\bSAHARA_RESET\b|\bsahara[_-]?reset\b|"
    r"\bdiskutil\s+(?:erase|partition|unmountDisk)\b)",
    re.IGNORECASE,
)


def emit(payload: dict) -> None:
    sys.stdout.write(json.dumps(payload) + "\n")
    sys.stdout.flush()


def is_protected_write_path(path_str: str, cwd: str) -> str:
    if not path_str:
        return ""
    norm = os.path.normpath(os.path.join(cwd, path_str)) if (cwd and not os.path.isabs(path_str)) else os.path.normpath(path_str)
    for pat in PROTECTED_PATH_PATTERNS:
        if pat.search(norm):
            return f"Protected pristine path cannot be modified: {norm}"
    m = EXISTING_RAMDUMP_RE.search(norm)
    if m:
        # Block modifying pre-existing ramdump directories unless creating a new file inside surgical/ or tables/
        base_dir = norm[: m.end()].rstrip("/")
        if os.path.isdir(base_dir) and os.path.exists(norm):
            return f"Refusing to overwrite existing ramdump artifact: {norm}"
    return ""


def check_secrets(text: str) -> str:
    if not text:
        return ""
    for pat in SECRET_PATTERNS:
        if pat.search(text):
            return "Blocked potential private key or API secret material in file content."
    return ""


def handle(data: dict) -> dict:
    tc = data.get("toolCall") or {}
    name = tc.get("name", "")
    args = tc.get("args") or {}
    cwd = data.get("cwd") or ""

    if name in ("edit_file", "write_file"):
        path = str(args.get("Path") or "")
        reason = is_protected_write_path(path, cwd)
        if reason:
            return {"decision": "deny", "reason": reason}
        texts = [str(args.get("Content") or ""), str(args.get("Replacement") or "")]
        for ed in (args.get("Edits") or []):
            if isinstance(ed, dict):
                texts.append(str(ed.get("Replacement") or ""))
        for t in texts:
            sec = check_secrets(t)
            if sec:
                return {"decision": "deny", "reason": sec}
        return {"decision": "allow"}

    if name == "run_command":
        cmd = str(args.get("CommandLine") or "")
        if HARDWARE_DANGER_RE.search(cmd):
            return {
                "decision": "force_ask",
                "reason": "Command touches raw hardware/EDL/fastboot flashing or SAHARA_RESET; explicit user approval required.",
            }
        if SHELL_MUTATE_RE.search(cmd):
            for pat in PROTECTED_PATH_PATTERNS:
                if pat.search(cmd):
                    return {
                        "decision": "deny",
                        "reason": "Shell command attempts to modify or delete files in a protected pristine directory (extracted/Downloads/Volumes). Copy to out/ or scratch/ first.",
                    }
            if re.search(r"\b(?:rm|mv)\b[^\n]*usb_ramdump_live_", cmd):
                return {
                    "decision": "deny",
                    "reason": "Refusing to delete or move historical usb_ramdump_live_* directories.",
                }
        return {"decision": "allow"}

    return {"decision": "allow"}


def main() -> int:
    try:
        raw = sys.stdin.read()
        data = json.loads(raw) if raw.strip() else {}
        emit(handle(data))
    except Exception as exc:
        # User/workspace PreToolUse hooks fail-open on non-zero exit; explicitly emit deny + exit 0 for fail-closed safety.
        emit({"decision": "deny", "reason": f"guard_pristine_and_secrets fail-closed error: {exc}"})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
