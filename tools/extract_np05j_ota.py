#!/usr/bin/env python3
"""
Remote HTTP-Range Android OTA (CrAU payload.bin) partition extractor for
nubia REDMAGIC Astra (NP05J) official EU OTA update.zip.

Reads ZIP EOCD + Central Directory + CrAU DeltaArchiveManifest over HTTP Range
requests so we only download the requested partitions (e.g. xbl, xbl_config,
boot, vendor_boot, dtbo, modem, vendor_dlkm, vendor) instead of all 6.65 GiB.
"""

import argparse
import bz2
import hashlib
import lzma
import os
import struct
import sys
import urllib.request
from pathlib import Path

try:
    import zstandard
except ImportError:
    zstandard = None

DEFAULT_URL = (
    "https://rom.download.nubia.com/Europe/PQ84P01%28NP05J%29/"
    "REDMAGICOS10.5.14_NP05J_EU/update.zip"
)


class HttpRangeReader:
    def __init__(self, url: str):
        self.url = url
        req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            self.size = int(resp.headers["Content-Length"])
            accept = resp.headers.get("Accept-Ranges", "")
            if "bytes" not in accept.lower():
                raise RuntimeError(f"Server does not advertise Accept-Ranges: bytes (got {accept!r})")

    def read(self, offset: int, length: int) -> bytes:
        if length <= 0:
            return b""
        end = offset + length - 1
        req = urllib.request.Request(
            self.url,
            headers={
                "User-Agent": "Mozilla/5.0",
                "Range": f"bytes={offset}-{end}",
            },
        )
        with urllib.request.urlopen(req, timeout=120) as resp:
            data = resp.read()
        if len(data) != length:
            raise RuntimeError(f"Short read at {offset}: expected {length}, got {len(data)}")
        return data


def find_zip_entry(reader: HttpRangeReader, target_name: str = "payload.bin"):
    """Parse ZIP64 / standard ZIP EOCD and Central Directory over HTTP Range."""
    tail_size = min(65536 + 1024, reader.size)
    tail_off = reader.size - tail_size
    tail = reader.read(tail_off, tail_size)

    eocd_pos = tail.rfind(b"PK\x05\x06")
    if eocd_pos < 0:
        raise RuntimeError("ZIP EOCD signature not found")

    disk_no, cd_disk, disk_entries, total_entries, cd_size, cd_offset, _ = struct.unpack_from(
        "<HHHHIIH", tail, eocd_pos + 4
    )

    # Check for ZIP64 End of Central Directory Locator
    if cd_offset == 0xFFFFFFFF or cd_size == 0xFFFFFFFF or total_entries == 0xFFFF:
        loc_pos = tail.rfind(b"PK\x06\x07", 0, eocd_pos)
        if loc_pos < 0:
            raise RuntimeError("ZIP64 EOCD locator not found")
        _, z64_eocd_off, _ = struct.unpack_from("<IQI", tail, loc_pos + 4)
        z64_buf = reader.read(z64_eocd_off, 56)
        if z64_buf[:4] != b"PK\x06\x06":
            raise RuntimeError("Invalid ZIP64 EOCD signature")
        (
            _,
            _,
            _,
            _,
            _,
            _,
            total_entries,
            cd_size,
            cd_offset,
        ) = struct.unpack_from("<QHHIIQQQQ", z64_buf, 4)

    cd_data = reader.read(cd_offset, cd_size)
    pos = 0
    while pos < len(cd_data):
        if cd_data[pos : pos + 4] != b"PK\x01\x02":
            break
        (
            comp_method,
            comp_size,
            uncomp_size,
            fname_len,
            extra_len,
            comment_len,
            local_hdr_off,
        ) = struct.unpack_from("<HxxxxxxxxIIHHHxxxxxxxxI", cd_data, pos + 10)
        fname = cd_data[pos + 46 : pos + 46 + fname_len].decode("utf-8", errors="replace")
        extra = cd_data[pos + 46 + fname_len : pos + 46 + fname_len + extra_len]

        # Parse ZIP64 extra field (header ID 0x0001)
        ep = 0
        while ep + 4 <= len(extra):
            hid, hsz = struct.unpack_from("<HH", extra, ep)
            ep += 4
            if hid == 0x0001:
                zp = ep
                if uncomp_size == 0xFFFFFFFF:
                    uncomp_size = struct.unpack_from("<Q", extra, zp)[0]
                    zp += 8
                if comp_size == 0xFFFFFFFF:
                    comp_size = struct.unpack_from("<Q", extra, zp)[0]
                    zp += 8
                if local_hdr_off == 0xFFFFFFFF:
                    local_hdr_off = struct.unpack_from("<Q", extra, zp)[0]
                    zp += 8
            ep += hsz

        if fname == target_name:
            if comp_method != 0:
                raise RuntimeError(f"{target_name} is compressed (method={comp_method}), expected STORE(0)")
            lfh = reader.read(local_hdr_off, 30)
            if lfh[:4] != b"PK\x03\x04":
                raise RuntimeError("Invalid Local File Header")
            lfh_fname_len, lfh_extra_len = struct.unpack_from("<HH", lfh, 26)
            data_offset = local_hdr_off + 30 + lfh_fname_len + lfh_extra_len
            return data_offset, uncomp_size

        pos += 46 + fname_len + extra_len + comment_len

    raise RuntimeError(f"Entry {target_name!r} not found in ZIP")


# ---- Minimal Protobuf Wire Decoder for Android update_metadata.proto ----

def _read_varint(buf: bytes, pos: int):
    val = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7


def _iter_fields(buf: bytes):
    pos = 0
    n = len(buf)
    while pos < n:
        tag, pos = _read_varint(buf, pos)
        field_num = tag >> 3
        wire_type = tag & 7
        if wire_type == 0:
            val, pos = _read_varint(buf, pos)
            yield field_num, wire_type, val
        elif wire_type == 1:
            val = struct.unpack_from("<Q", buf, pos)[0]
            pos += 8
            yield field_num, wire_type, val
        elif wire_type == 2:
            ln, pos = _read_varint(buf, pos)
            val = buf[pos : pos + ln]
            pos += ln
            yield field_num, wire_type, val
        elif wire_type == 5:
            val = struct.unpack_from("<I", buf, pos)[0]
            pos += 4
            yield field_num, wire_type, val
        else:
            raise RuntimeError(f"Unsupported protobuf wire_type={wire_type}")


def parse_extent(buf: bytes):
    start_block = 0
    num_blocks = 0
    for fnum, _, val in _iter_fields(buf):
        if fnum == 1:
            start_block = val
        elif fnum == 2:
            num_blocks = val
    return start_block, num_blocks


def parse_install_op(buf: bytes):
    op = {
        "type": 0,
        "data_offset": 0,
        "data_length": 0,
        "dst_extents": [],
        "data_sha256_hash": b"",
    }
    for fnum, _, val in _iter_fields(buf):
        if fnum == 1:
            op["type"] = val
        elif fnum == 2:
            op["data_offset"] = val
        elif fnum == 3:
            op["data_length"] = val
        elif fnum == 6:
            op["dst_extents"].append(parse_extent(val))
        elif fnum == 8:
            op["data_sha256_hash"] = val
    return op


def parse_partition_info(buf: bytes):
    size = 0
    sha256 = b""
    for fnum, _, val in _iter_fields(buf):
        if fnum == 1:
            size = val
        elif fnum == 2:
            sha256 = val
    return size, sha256


def parse_partition_update(buf: bytes):
    part = {
        "name": "",
        "new_size": 0,
        "new_sha256": b"",
        "operations": [],
    }
    for fnum, _, val in _iter_fields(buf):
        if fnum == 1:
            part["name"] = val.decode("utf-8", errors="replace")
        elif fnum == 7:
            part["new_size"], part["new_sha256"] = parse_partition_info(val)
        elif fnum == 8:
            part["operations"].append(parse_install_op(val))
    return part


def parse_manifest(buf: bytes):
    block_size = 4096
    partitions = {}
    for fnum, _, val in _iter_fields(buf):
        if fnum == 3:
            block_size = val
        elif fnum == 13:
            p = parse_partition_update(val)
            partitions[p["name"]] = p
    return block_size, partitions


def read_payload_manifest(reader: HttpRangeReader, payload_off: int):
    hdr = reader.read(payload_off, 24)
    magic, version, manifest_size, meta_sig_size = struct.unpack(">4sQQI", hdr)
    if magic != b"CrAU":
        raise RuntimeError(f"Invalid payload magic: {magic!r}")
    if version != 2:
        raise RuntimeError(f"Unsupported CrAU version: {version}")
    manifest_bytes = reader.read(payload_off + 24, manifest_size)
    data_base = payload_off + 24 + manifest_size + meta_sig_size
    block_size, partitions = parse_manifest(manifest_bytes)
    return block_size, data_base, partitions


# Android InstallOperation::Type enum values
OP_REPLACE = 0
OP_REPLACE_BZ = 1
OP_ZERO = 6
OP_DISCARD = 7
OP_REPLACE_XZ = 8
OP_ZSTD = 14


def extract_partition(
    reader: HttpRangeReader,
    data_base: int,
    block_size: int,
    part: dict,
    out_path: Path,
):
    ops = part["operations"]
    out_path.parent.mkdir(parents=True, exist_ok=True)
    # Coalesce contiguous remote reads in chunks up to 16 MiB for high throughput
    data_ops = [op for op in ops if op["data_length"] > 0]
    total_dl = sum(op["data_length"] for op in data_ops)
    print(
        f"[EXTRACT] {part['name']}: final={part['new_size']/1048576:.2f} MiB, "
        f"download={total_dl/1048576:.2f} MiB ({len(ops)} ops) -> {out_path}"
    )

    with open(out_path, "wb") as f:
        f.truncate(part["new_size"])

        # Group consecutive data ops into batched HTTP Range fetches (<= 16 MiB)
        i = 0
        done_dl = 0
        while i < len(ops):
            op = ops[i]
            if op["data_length"] == 0:
                if op["type"] in (OP_ZERO, OP_DISCARD):
                    for sb, nb in op["dst_extents"]:
                        f.seek(sb * block_size)
                        f.write(b"\x00" * (nb * block_size))
                i += 1
                continue

            # Start a batch of contiguous data_offset ops
            batch = [op]
            batch_start = op["data_offset"]
            batch_end = op["data_offset"] + op["data_length"]
            j = i + 1
            while j < len(ops):
                nxt = ops[j]
                if nxt["data_length"] == 0:
                    break
                if nxt["data_offset"] == batch_end and (batch_end - batch_start + nxt["data_length"]) <= 16 * 1024 * 1024:
                    batch.append(nxt)
                    batch_end += nxt["data_length"]
                    j += 1
                else:
                    break

            blob = reader.read(data_base + batch_start, batch_end - batch_start)
            done_dl += len(blob)

            for bop in batch:
                rel = bop["data_offset"] - batch_start
                raw = blob[rel : rel + bop["data_length"]]
                if bop["data_sha256_hash"]:
                    digest = hashlib.sha256(raw).digest()
                    if digest != bop["data_sha256_hash"]:
                        raise RuntimeError(f"SHA256 mismatch in op for {part['name']}")

                t = bop["type"]
                if t == OP_REPLACE:
                    dec = raw
                elif t == OP_REPLACE_BZ:
                    dec = bz2.decompress(raw)
                elif t == OP_REPLACE_XZ:
                    dec = lzma.decompress(raw)
                elif t == OP_ZSTD:
                    if zstandard is None:
                        raise RuntimeError("zstandard module required for ZSTD op")
                    dctx = zstandard.ZstdDecompressor()
                    dec = dctx.decompress(raw, max_output_size=sum(nb for _, nb in bop["dst_extents"]) * block_size + block_size)
                else:
                    raise RuntimeError(f"Unsupported InstallOperation type {t} in {part['name']}")

                pos = 0
                for sb, nb in bop["dst_extents"]:
                    chunk_len = nb * block_size
                    f.seek(sb * block_size)
                    f.write(dec[pos : pos + chunk_len])
                    pos += chunk_len

            if total_dl > 20 * 1024 * 1024:
                pct = 100.0 * done_dl / max(total_dl, 1)
                print(f"  {part['name']}: {done_dl/1048576:.1f}/{total_dl/1048576:.1f} MiB ({pct:.1f}%)", flush=True)
            i = j

    # Verify full partition SHA256
    if part["new_sha256"]:
        h = hashlib.sha256()
        with open(out_path, "rb") as f:
            while True:
                c = f.read(1024 * 1024)
                if not c:
                    break
                h.update(c)
        if h.digest() != part["new_sha256"]:
            raise RuntimeError(
                f"Final SHA256 mismatch for {part['name']}: "
                f"got {h.hexdigest()}, expected {part['new_sha256'].hex()}"
            )
        print(f"  [OK] {part['name']} SHA256 verified: {h.hexdigest()[:16]}...")


def main():
    ap = argparse.ArgumentParser(description="Remote HTTP-Range OTA partition extractor for NP05J")
    ap.add_argument("--url", default=DEFAULT_URL)
    ap.add_argument("--out", default="/home/antigravity/np05j-woa/extracted/images")
    ap.add_argument("--list", action="store_true", help="List all partitions in payload.bin")
    ap.add_argument("--partitions", default="", help="Comma-separated partition names to extract")
    ap.add_argument("--verify", action="store_true", help="Verify existing extracted images against manifest SHA256")
    args = ap.parse_args()

    reader = HttpRangeReader(args.url)
    print(f"[INFO] Remote OTA size: {reader.size / (1024**3):.2f} GiB")
    payload_off, payload_size = find_zip_entry(reader, "payload.bin")
    print(f"[INFO] payload.bin offset={payload_off} size={payload_size / (1024**3):.2f} GiB")
    block_size, data_base, partitions = read_payload_manifest(reader, payload_off)
    print(f"[INFO] Manifest parsed: {len(partitions)} partitions, block_size={block_size}")

    if args.list:
        print(f"{'PARTITION':<24} {'FINAL MiB':>10} {'DL MiB':>10} {'OPS':>6}")
        print("-" * 54)
        for name in sorted(partitions):
            p = partitions[name]
            dl = sum(o["data_length"] for o in p["operations"])
            print(f"{name:<24} {p['new_size']/1048576:10.2f} {dl/1048576:10.2f} {len(p['operations']):6d}")
        return

    out_dir = Path(args.out)
    targets = [x.strip() for x in args.partitions.split(",") if x.strip()]
    if not targets:
        targets = ["xbl", "xbl_config", "boot", "vendor_boot", "dtbo"]

    for name in targets:
        if name not in partitions:
            print(f"[WARN] Partition {name!r} not in OTA manifest; skipping.")
            continue
        out_path = out_dir / f"{name}.img"
        if args.verify and out_path.exists():
            h = hashlib.sha256()
            with open(out_path, "rb") as f:
                while c := f.read(1024 * 1024):
                    h.update(c)
            expected = partitions[name]["new_sha256"].hex()
            if h.hexdigest() == expected:
                print(f"[VERIFY OK] {out_path} ({expected[:16]}...)")
                continue
            else:
                print(f"[VERIFY FAIL] {out_path}: re-extracting...")
        extract_partition(reader, data_base, block_size, partitions[name], out_path)


if __name__ == "__main__":
    main()
