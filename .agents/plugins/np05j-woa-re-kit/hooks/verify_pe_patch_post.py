#!/usr/bin/env python3
"""PostToolUse hook: verify PE32+ CheckSum & structure after patchkit commands (returns {} on PASS to preserve stdout)."""
import json
import os
import re
import struct
import sys
import time

PATCH_CMD_RE = re.compile(r"(?:patchkit|patch_[a-zA-Z0-9_]+\.py|fix_v\d+_boot_img\.py|apply_.*patch)", re.IGNORECASE)
PE_PATH_RE = re.compile(r"([A-Za-z0-9_./\\\-]+\.(?:sys|efi|dll))", re.IGNORECASE)


def calc_pe_checksum(data: bytes, csum_off: int) -> int:
    total = 0
    n = len(data)
    for i in range(0, n - (n % 2), 2):
        if i == csum_off or i == csum_off + 2:
            continue
        total += data[i] | (data[i + 1] << 8)
        total = (total & 0xFFFF) + (total >> 16)
    if n % 2:
        total += data[-1]
        total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (total + n) & 0xFFFFFFFF


def verify_pe_file(path: str) -> list:
    errors = []
    try:
        data = open(path, "rb").read()
    except OSError as exc:
        return [f"{path}: cannot read ({exc})"]
    if len(data) < 0x100 or data[:2] != b"MZ":
        return [f"{path}: invalid MZ header"]
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        return [f"{path}: invalid PE signature"]
    coff_off = e_lfanew + 4
    machine, num_sec, _, _, _, opt_size, _ = struct.unpack_from("<HHIIIHH", data, coff_off)
    opt_off = coff_off + 20
    if opt_off + opt_size > len(data):
        return [f"{path}: truncated optional header"]
    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic != 0x20B:
        return [f"{path}: not PE32+ (magic={hex(magic)})"]
    stored_csum = struct.unpack_from("<I", data, opt_off + 64)[0]
    comp_csum = calc_pe_checksum(data, opt_off + 64)
    if stored_csum != 0 and stored_csum != comp_csum:
        errors.append(
            f"{path}: PE CheckSum mismatch (stored={hex(stored_csum)}, computed={hex(comp_csum)})"
        )
    sec_off = opt_off + opt_size
    for i in range(num_sec):
        if sec_off + (i + 1) * 40 > len(data):
            errors.append(f"{path}: truncated section table at #{i}")
            break
        raw_name, _, _, rsize, roff = struct.unpack_from("<8sIIII", data, sec_off + i * 40)
        if rsize > 0 and roff + rsize > len(data):
            sname = raw_name.split(b"\x00", 1)[0].decode("ascii", errors="replace")
            errors.append(f"{path}: section {sname} exceeds file length")
    if machine == 0xAA64 and path.lower().endswith(".sys"):
        num_rvas = struct.unpack_from("<I", data, opt_off + 108)[0]
        if num_rvas > 3:
            exc_rva, exc_sz = struct.unpack_from("<II", data, opt_off + 112 + 3 * 8)
            if exc_rva == 0 or exc_sz == 0:
                errors.append(f"{path}: ARM64 .sys missing .pdata (EXCEPTION directory is empty)")
    return errors


def main() -> int:
    try:
        raw = sys.stdin.read()
        data = json.loads(raw) if raw.strip() else {}
        if data.get("error"):
            print("{}")
            return 0
        tc = data.get("toolCall") or {}
        if tc.get("name") != "run_command":
            print("{}")
            return 0
        cmd = str((tc.get("args") or {}).get("CommandLine") or "")
        if not PATCH_CMD_RE.search(cmd):
            print("{}")
            return 0

        cwd = data.get("cwd") or ""
        candidates = set()
        for m in PE_PATH_RE.finditer(cmd):
            p = m.group(1)
            full = p if os.path.isabs(p) else os.path.join(cwd, p)
            if os.path.isfile(full):
                candidates.add(os.path.abspath(full))

        now = time.time()
        out_dir = os.path.join(cwd, "out") if cwd else ""
        if out_dir and os.path.isdir(out_dir):
            for root, _, files in os.walk(out_dir):
                for fn in files:
                    if fn.lower().endswith((".sys", ".efi", ".dll")):
                        fp = os.path.join(root, fn)
                        try:
                            if now - os.path.getmtime(fp) <= 15.0:
                                candidates.add(os.path.abspath(fp))
                        except OSError:
                            pass

        failures = []
        for fp in sorted(candidates):
            failures.extend(verify_pe_file(fp))

        if failures:
            msg = "[NP05J Post-Patch PE Verification FAILED]\n" + "\n".join(f"- {e}" for e in failures)
            print(json.dumps({"overwriteResult": msg}))
        else:
            # Return {} on PASS so original tool output is never overwritten.
            print("{}")
    except Exception:
        print("{}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
