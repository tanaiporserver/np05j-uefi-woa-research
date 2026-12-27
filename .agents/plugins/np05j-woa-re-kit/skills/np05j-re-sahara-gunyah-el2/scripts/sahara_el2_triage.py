#!/usr/bin/env python3
"""Fast (<1s) offline triage script for NP05J SM8750P Sahara ramdump directories."""
import json
import os
import re
import struct
import sys


def triage_dump(dump_dir: str) -> dict:
    dump_dir = os.path.abspath(dump_dir)
    out = {"dump_dir": dump_dir, "mailbox": {}, "hyp_log": {}, "ocimem": {}, "status_bins": {}, "manifest": {}}

    man_json = os.path.join(dump_dir, "ramdump_manifest.json")
    if os.path.isfile(man_json):
        man = json.load(open(man_json))
        entries = man.get("entries", []) if isinstance(man, dict) else man
        below = [e for e in entries if isinstance(e, dict) and e.get("mem_base", 0) < 0x80000000]
        out["manifest"] = {"total_entries": len(entries), "below_0x80000000": len(below)}

    mb_path = os.path.join(dump_dir, "surgical", "FDT_MAILBOX_819F5000.bin")
    if os.path.isfile(mb_path):
        mb = open(mb_path, "rb").read()
        if len(mb) >= 0x1000:
            grmh = mb[0xF00:0xF80]
            hypm = mb[0xF80:0xFA8]
            nfdt = mb[0xFC0:0xFE0]
            g_magic, g_ver, g_flags = struct.unpack_from("<4sII", grmh, 0)
            h_words = struct.unpack_from("<10I", hypm, 0)
            h_xor = 0
            for w in h_words[:9]:
                h_xor ^= w
            n_magic, n_ver, n_pa, n_sz, n_el, n_csum = struct.unpack_from("<4sIQIIQ", nfdt, 0)
            n_exp = n_pa ^ (n_sz << 32) ^ struct.unpack_from("<I", nfdt, 0)[0] ^ n_el
            out["mailbox"] = {
                "grmh": {"magic": g_magic.decode("latin1"), "version": g_ver, "flags": hex(g_flags)},
                "hypm": {
                    "magic": hypm[:4].decode("latin1"),
                    "all_zero": all(b == 0 for b in hypm),
                    "current_el": h_words[1],
                    "total": h_words[2],
                    "ok": h_words[3],
                    "checksum_ok": (h_xor == h_words[9]) if hypm[:4] == b"HYPM" else None,
                },
                "nfdt": {
                    "magic": n_magic.decode("latin1"),
                    "version": n_ver,
                    "fdt_pa": hex(n_pa),
                    "fdt_size": hex(n_sz),
                    "current_el": n_el,
                    "checksum_ok": n_csum == n_exp if n_magic == b"NFDT" else None,
                },
            }

    hyp_path = os.path.join(dump_dir, "surgical", "HYP_LOG_80280000.bin")
    if os.path.isfile(hyp_path):
        txt = open(hyp_path, "rb").read().decode("latin1", errors="ignore")
        asserts = [l.strip() for l in txt.splitlines() if "Assert failed" in l or "TZ_SECURE_WDOG" in l or "panic" in l.lower()]
        boots = [l.strip() for l in txt.splitlines() if "Cold boot" in l or "Warm boot" in l]
        out["hyp_log"] = {"assert_lines": asserts[-10:], "core_boot_count": len(boots), "last_core_boots": boots[-8:]}

    oc_path = os.path.join(dump_dir, "OCIMEM.BIN")
    if os.path.isfile(oc_path):
        raw = open(oc_path, "rb").read()
        txt = raw.decode("latin1", errors="ignore")
        noc = re.findall(r"[A-Za-z0-9_]*NOC[A-Za-z0-9_\s:=x-]{0,60}", txt)
        out["ocimem"] = {"size": len(raw), "noc_matches": noc[:10], "has_nocerr": b"NOCERR" in raw}

    for fname in ("RST_STAT.BIN", "PMIC_PON.BIN", "FSM_STS.BIN"):
        fp = os.path.join(dump_dir, fname)
        if os.path.isfile(fp):
            out["status_bins"][fname] = open(fp, "rb").read(32).hex()

    return out


def main() -> int:
    if len(sys.argv) != 2:
        print("Usage: sahara_el2_triage.py <usb_ramdump_live_dir>", file=sys.stderr)
        return 2
    print(json.dumps(triage_dump(sys.argv[1]), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
