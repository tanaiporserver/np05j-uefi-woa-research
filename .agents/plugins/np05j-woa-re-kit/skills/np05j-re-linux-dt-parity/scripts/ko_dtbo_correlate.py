#!/usr/bin/env python3
"""Correlate MMIO/IRQ/device strings across DTS, DTBO, and DSDT .dsl files."""
import json
import os
import re
import sys


def search_file(path: str, query: str, max_hits: int = 20) -> list:
    hits = []
    q_low = query.lower()
    with open(path, "r", errors="ignore") as f:
        lines = f.read().splitlines()
    for i, line in enumerate(lines):
        if q_low in line.lower():
            context = ""
            for j in range(i, max(-1, i - 30), -1):
                m = re.search(r'(Device\s*\([^)]+\)|[\w,\-@]+\s*\{)', lines[j])
                if m:
                    context = m.group(1).strip()
                    break
            hits.append({"line": i + 1, "scope": context, "text": line.strip()[:180]})
            if len(hits) >= max_hits:
                break
    return hits


def main() -> int:
    if len(sys.argv) < 3:
        print("Usage: ko_dtbo_correlate.py <query> <file1> [file2 ...]", file=sys.stderr)
        return 2
    query = sys.argv[1]
    result = {"query": query, "matches": {}}
    for p in sys.argv[2:]:
        if os.path.isfile(p):
            h = search_file(p, query)
            if h:
                result["matches"][os.path.abspath(p)] = h
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
