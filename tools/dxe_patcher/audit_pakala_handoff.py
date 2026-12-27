#!/usr/bin/env python3
"""Cross-check the Pakala LAA source selection, NP05J stock, MTP and Mu.
Read-only. Write the CSV to stdout. REA maps are from inspect-uefi-firmware
--max-depth 5 --full-output --json. Never extract or execute archive code.
"""

import argparse
import csv
import hashlib
import json
import lzma
import re
import sys
import uuid
import zipfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from emulate_bootshim_chain import unpack_android_boot_img
from extract_uefi_fv import parse_fv

APRIORI = "FC510EE7-FFDC-11D4-BD41-0080C73C8881"
PREFIX = "boot_images/boot/"
COMMON = "QcomPkg/SocPkg/Pakala/Common/"


def require(ok, label):
    if not ok:
        raise ValueError(label)


def sha(buf):
    return hashlib.sha256(buf).hexdigest()


def source_index(archive):
    with archive.open("rb") as f:
        require(
            hashlib.file_digest(f, "sha256").hexdigest()
            == "8fd2076cf5ce4f6ae4fdd845a3a6091150431f691724526291c6e640a5d47cdd",
            "unexpected source archive",
        )
    with zipfile.ZipFile(archive) as z:

        def read(name):
            path = PREFIX + name
            require(z.getinfo(path).file_size < 2**20, path)
            return z.read(path).decode("utf-8-sig", "replace")

        version = read("QcomPkg/Library/ImageVersionLib/qc_version.c")
        require("BOOT.MXF.2.5.1-00072-PAKALA-1" in version, "unexpected source version")
        for name in ("Core.fdf", "Apriori.fdf.inc"):
            require(
                "!include " + COMMON + name
                in read("QcomPkg/SocPkg/Pakala/LAA/" + name),
                name,
            )

        def inf_paths(name):
            for line in read(COMMON + name).splitlines():
                match = re.match(r"\s*INF\s+([^#\s]+\.inf)\b", line, re.IGNORECASE)
                if match:
                    yield match[1]

        order = {s: i for i, s in enumerate(inf_paths("Apriori.fdf.inc"), 1)}
        index = {}
        for path in inf_paths("Core.fdf"):
            if not path.startswith("QcomPkg/Drivers/"):
                continue
            fields = dict(
                re.findall(
                    r"(?im)^\s*(FILE_GUID|ENTRY_POINT)\s*=\s*([\w-]+)", read(path)
                )
            )
            guid = str(uuid.UUID(fields["FILE_GUID"])).upper()
            require(guid not in index, "ambiguous source GUID " + guid)
            index[guid] = (path, fields.get("ENTRY_POINT", ""), order.get(path, ""))
        require(len(index) == 74, "incomplete 00072 source index")
        return index


def mu_volume(img):
    _, fd, base, size = unpack_android_boot_img(img)
    require((base, size) == (0xA7100000, 0x300000), "unexpected FD configuration")
    candidates = []
    for m in re.finditer(b"\x5d\x00\x00", fd):
        i = m.start()
        n = int.from_bytes(fd[i + 5 : i + 13], "little")
        if not 4096 <= n <= 16 << 20:
            continue
        try:
            dec = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE, memlimit=64 << 20)
            data = dec.decompress(fd[i:], max_length=n + 1)
        except lzma.LZMAError:
            continue
        start = data.find(b"_FVH") - 40
        if (
            len(data) == n
            and start >= 0
            and int.from_bytes(data[start + 32 : start + 40], "little") == n - start
        ):
            candidates.append(data[start:])
    require(len(candidates) == 1, "expected one compressed FVMAIN")
    return candidates[0]


def inventory(data, evidence, label):
    ev = json.loads(evidence.read_text())["data"]
    require(
        ev["subject"]["identity"]["sha256"] == sha(data),
        f"{label}: evidence/input mismatch",
    )
    vol = ev["normalized_result"]["firmware_volumes"]
    rea_pe = Counter(
        (i, f["guid"].upper(), s["sha256"])
        for i, v in enumerate(vol)
        for f in v["ffs_files"]
        for s in f["sections"]
        if s["type_name"] == "pe32"
    )
    rows, fvs = [], []
    parse_fv(data, 0, rows, fvs)
    pe = [r for r in rows if "pe32" in r]
    require(
        rea_pe
        and rea_pe == Counter((r["fv_id"], r["guid"], sha(r["pe32"])) for r in pe),
        f"{label}: REA vs local parser",
    )
    ranks = {r["raw"] for r in rows if r["guid"] == APRIORI}
    require(len(ranks) == 1, f"{label}: inconsistent APRIORI copies")
    buf = ranks.pop()
    require(len(buf) % 16 == 0, "invalid APRIORI size")
    order = [
        str(uuid.UUID(bytes_le=buf[i : i + 16])).upper() for i in range(0, len(buf), 16)
    ]
    index = {}
    for r in pe:
        g = r["guid"]
        digest = sha(r["pe32"])
        require(
            g not in index or index[g][2] == digest,
            f"{label}: different binaries share {g}",
        )
        index[g] = (r["ui_name"], order.index(g) + 1 if g in order else "", digest)
    print(
        label,
        ev["evidence_id"],
        len(pe),
        "PEs",
        len(index),
        "unique",
        len(order),
        "APRIORI",
        file=sys.stderr,
    )
    return index


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "work",
        type=Path,
        help="directory with boot_images.zip, inputs/mtp.elf and *.map.json",
    )
    parser.add_argument(
        "--image", type=Path, default=ROOT / "out/release/boot-np05j-s5-opt-v28.img"
    )
    args = parser.parse_args()
    d = args.work
    src = source_index(d / "boot_images.zip")
    raw = (ROOT / "extracted/images/uefi.img").read_bytes()
    require(b"BOOT.MXF.2.5.1-00040.1-PAKALA-1.82720.18" in raw, "stock version")
    require(raw[0x1028:0x102C] == b"_FVH", "stock FV base")
    size = int.from_bytes(raw[0x1020:0x1028], "little")
    stock = inventory(raw[4096 : 4096 + size], d / "stock0.map.json", "stock")
    mu = inventory(mu_volume(args.image), d / "mu.map.json", "mu")
    mtp = inventory((d / "inputs/mtp.elf").read_bytes(), d / "mtp.map.json", "mtp")
    patches = json.loads((ROOT / "tools/dxe_patcher/patches_np05j.json").read_text())
    patched = {r["guid"].upper(): r for r in patches.values()}
    blank = ("", "", "")
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(
        [
            "guid",
            "source_inf_00072",
            "entry",
            "source_apriori",
            "stock",
            "stock_rank",
            "stock_sha256",
            "mu",
            "mu_rank",
            "mu_sha256",
            "mtp_00594",
            "mtp_rank",
            "mtp_sha256",
            "stock_vs_mu",
        ]
    )
    counts = Counter()
    for g in sorted(set(src) | set(stock) | set(mu) | set(mtp)):
        s, m = stock.get(g, blank), mu.get(g, blank)
        if g not in stock and g not in mu:
            result = "mtp_only" if g in mtp else "source_only"
        elif g not in mu:
            result = "absent_in_mu"
        elif g not in stock:
            result = "mu_only_vs_stock"
        elif s[2] == m[2]:
            result = "identical"
        elif g in patched:
            require(
                (s[2], m[2])
                == (patched[g]["orig_sha256"], patched[g]["patched_sha256"]),
                f"patch manifest mismatch: {m[0]}",
            )
            result = "np05j_patch"
        else:
            result = "same_guid_different_pe"
        writer.writerow([g, *src.get(g, blank), *s, *m, *mtp.get(g, blank), result])
        counts[result] += 1
    print(
        "QcomPkg driver INF",
        len(src),
        "in stock",
        len(src.keys() & stock.keys()),
        "in Mu",
        len(src.keys() & mu.keys()),
        "in MTP",
        len(src.keys() & mtp.keys()),
        file=sys.stderr,
    )
    print(dict(counts), file=sys.stderr)


if __name__ == "__main__":
    main()
