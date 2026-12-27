#!/usr/bin/env python3
"""
raw2simg.py — Pure-Python Android Sparse Image (libsparse v1.0) Encoder & Verifier
specifically hardened for Qualcomm SM8750 UFS 4.0 (4096-byte logical sectors) and fastboot flashing.

Key safety features for fastboot flash esp/win:
  - Uses 4096-byte sparse block size (matching SM8750 UFS 4Kn sectors).
  - Caps every CHUNK_TYPE_RAW chunk at 16 MiB (4096 blocks) so Qualcomm ABL fastboot
    can cleanly resparse multi-GB win.img files within max-download-size limits.
  - Encodes all-zero 4 KiB blocks as CHUNK_TYPE_FILL (fill=0x00000000) by default
    (instead of DONT_CARE) so flashing over former Android userdata explicitly zeroes
    stale ext4/f2fs metadata without leaving filesystem corruption behind!
  - Optional --check-4kn validates that the raw partition starts with a 4096-byte/sector
    FAT32 or NTFS BPB (offset 0x0B == 4096) before producing a fastboot image.
"""

import argparse
import os
import struct
import sys
from pathlib import Path

SPARSE_MAGIC = 0xED26FF3A
CHUNK_RAW = 0xCAC1
CHUNK_FILL = 0xCAC2
CHUNK_DONT_CARE = 0xCAC3

BLK_SZ = 4096
MAX_RAW_BLKS = 4096   # 16 MiB per RAW chunk -> always fits fastboot resparser
MAX_FILL_BLKS = 32768 # 128 MiB per FILL chunk

ZERO_BLK = b"\x00" * BLK_SZ


def check_4kn_bpb(src: Path, offset: int = 0) -> str:
    with src.open("rb") as f:
        f.seek(offset)
        hdr = f.read(512)
    if len(hdr) < 512:
        raise ValueError(f"{src} slice at {offset} is smaller than 512 bytes")
    bps = struct.unpack_from("<H", hdr, 0x0B)[0]
    oem = hdr[3:11]
    sig = struct.unpack_from("<H", hdr, 0x1FE)[0]
    if sig != 0xAA55:
        raise ValueError(f"{src}: missing 0xAA55 boot sector signature (got {sig:#06x})")
    if bps != 4096:
        raise ValueError(
            f"{src}: BytesPerSector is {bps}, MUST be 4096 (4Kn) for Qualcomm SM8750 UFS 4.0!"
        )
    if oem.startswith(b"NTFS    "):
        return "NTFS (4Kn, 4096 B/sector)"
    if b"FAT32" in hdr[0x52:0x5A] or b"FAT" in hdr[0x36:0x3E]:
        return "FAT32 (4Kn, 4096 B/sector)"
    return f"Unknown FS OEM={oem!r} (4Kn, 4096 B/sector)"


def encode_sparse(
    src: Path,
    dst: Path,
    use_dont_care: bool = False,
    offset: int = 0,
    length: int | None = None,
) -> dict:
    file_size = src.stat().st_size
    total_size = (file_size - offset) if length is None else length
    if offset < 0 or total_size <= 0 or offset + total_size > file_size:
        raise ValueError(f"Invalid slice offset={offset} length={total_size} for size={file_size}")
    if (total_size % BLK_SZ) != 0:
        raise ValueError(f"Input size {total_size} must be a non-zero multiple of {BLK_SZ} bytes")
    total_blks = total_size // BLK_SZ

    chunks = 0
    raw_blks_total = 0
    zero_blks_total = 0

    with src.open("rb") as fin, dst.open("wb") as fout:
        fin.seek(offset)
        # Reserve 28-byte sparse header
        fout.write(b"\x00" * 28)

        raw_buf = bytearray()
        raw_blk_cnt = 0
        zero_blk_cnt = 0

        def flush_raw():
            nonlocal chunks, raw_blk_cnt, raw_blks_total
            if raw_blk_cnt == 0:
                return
            total_sz = 12 + len(raw_buf)
            fout.write(struct.pack("<HHII", CHUNK_RAW, 0, raw_blk_cnt, total_sz))
            fout.write(raw_buf)
            chunks += 1
            raw_blks_total += raw_blk_cnt
            raw_buf.clear()
            raw_blk_cnt = 0

        def flush_zeros():
            nonlocal chunks, zero_blk_cnt, zero_blks_total
            while zero_blk_cnt > 0:
                n = min(zero_blk_cnt, MAX_FILL_BLKS)
                if use_dont_care:
                    fout.write(struct.pack("<HHII", CHUNK_DONT_CARE, 0, n, 12))
                else:
                    fout.write(struct.pack("<HHII", CHUNK_FILL, 0, n, 16))
                    fout.write(b"\x00\x00\x00\x00")
                chunks += 1
                zero_blks_total += n
                zero_blk_cnt -= n

        # Stream in 4 MiB windows (1024 blocks) for high throughput
        read_chunk_blks = 1024
        blks_done = 0
        while blks_done < total_blks:
            n_read = min(read_chunk_blks, total_blks - blks_done)
            data = fin.read(n_read * BLK_SZ)
            if len(data) != n_read * BLK_SZ:
                raise EOFError("Unexpected EOF reading raw image")
            mv = memoryview(data)
            for i in range(n_read):
                blk = mv[i * BLK_SZ : (i + 1) * BLK_SZ]
                if blk == ZERO_BLK:
                    if raw_blk_cnt:
                        flush_raw()
                    zero_blk_cnt += 1
                    if zero_blk_cnt >= MAX_FILL_BLKS:
                        flush_zeros()
                else:
                    if zero_blk_cnt:
                        flush_zeros()
                    raw_buf.extend(blk)
                    raw_blk_cnt += 1
                    if raw_blk_cnt >= MAX_RAW_BLKS:
                        flush_raw()
            blks_done += n_read

        flush_raw()
        flush_zeros()

        # Write finalized 28-byte AOSP sparse header
        fout.seek(0)
        fout.write(
            struct.pack(
                "<IHHHHIIII",
                SPARSE_MAGIC,
                1,
                0,
                28,
                12,
                BLK_SZ,
                total_blks,
                chunks,
                0,
            )
        )

    out_size = dst.stat().st_size
    return {
        "input_bytes": total_size,
        "output_bytes": out_size,
        "total_blks": total_blks,
        "total_chunks": chunks,
        "raw_blks": raw_blks_total,
        "zero_blks": zero_blks_total,
    }


def verify_sparse(
    sparse_path: Path,
    orig_raw: Path | None = None,
    offset: int = 0,
) -> dict:
    with sparse_path.open("rb") as f:
        hdr = f.read(28)
        magic, maj, minv, fhdr_sz, chdr_sz, blk_sz, total_blks, total_chunks, _ = struct.unpack(
            "<IHHHHIIII", hdr
        )
        assert magic == SPARSE_MAGIC, f"Bad sparse magic: {magic:#x}"
        assert (maj, minv, fhdr_sz, chdr_sz, blk_sz) == (1, 0, 28, 12, BLK_SZ)

        fin = orig_raw.open("rb") if orig_raw else None
        if fin and offset:
            fin.seek(offset)
        seen_blks = 0
        try:
            for idx in range(total_chunks):
                ctype, res, csz, tsz = struct.unpack("<HHII", f.read(12))
                assert res == 0
                if ctype == CHUNK_RAW:
                    expected_len = csz * blk_sz
                    assert tsz == 12 + expected_len, f"Chunk {idx} size mismatch"
                    assert csz <= MAX_RAW_BLKS, f"RAW chunk {idx} exceeds 16 MiB fastboot cap"
                    if fin:
                        rem = expected_len
                        while rem > 0:
                            n = min(rem, 4 * 1024 * 1024)
                            assert f.read(n) == fin.read(n), f"RAW mismatch in chunk {idx}"
                            rem -= n
                    else:
                        f.seek(expected_len, os.SEEK_CUR)
                elif ctype == CHUNK_FILL:
                    assert tsz == 16
                    fill = f.read(4)
                    if fin:
                        expected_1m = fill * ((1024 * 1024) // 4)
                        rem = csz * blk_sz
                        while rem > 0:
                            n = min(rem, 1024 * 1024)
                            assert fin.read(n) == expected_1m[:n], f"FILL mismatch in chunk {idx}"
                            rem -= n
                elif ctype == CHUNK_DONT_CARE:
                    assert tsz == 12
                    if fin:
                        fin.seek(csz * blk_sz, os.SEEK_CUR)
                else:
                    raise ValueError(f"Unknown chunk type {ctype:#x}")
                seen_blks += csz
            assert seen_blks == total_blks, f"Block count mismatch: {seen_blks} != {total_blks}"
            assert f.tell() == sparse_path.stat().st_size, "Trailing bytes in sparse file"
        finally:
            if fin:
                fin.close()

    return {"verified_blks": seen_blks, "verified_chunks": total_chunks, "blk_sz": blk_sz}


def main():
    ap = argparse.ArgumentParser(description="Convert raw 4Kn partition image to Android sparse .img for fastboot")
    ap.add_argument("input_raw", type=Path, help="Input raw partition or GPT disk image")
    ap.add_argument("output_simg", type=Path, help="Output Android sparse .img file")
    ap.add_argument("--offset", type=int, default=0, help="Byte offset inside input_raw (default 0)")
    ap.add_argument("--length", type=int, default=None, help="Byte length to read from input_raw (default EOF)")
    ap.add_argument("--check-4kn", action="store_true", help="Fail if FAT32/NTFS BPB BytesPerSector != 4096")
    ap.add_argument("--dont-care", action="store_true", help="Use DONT_CARE instead of zero-FILL for zero blocks")
    ap.add_argument("--verify", action="store_true", help="Bit-for-bit verify sparse output against raw input")
    args = ap.parse_args()

    if args.check_4kn:
        fs_desc = check_4kn_bpb(args.input_raw, offset=args.offset)
        print(f"[4Kn CHECK]  {args.input_raw.name}@{args.offset}: {fs_desc}")

    stats = encode_sparse(
        args.input_raw,
        args.output_simg,
        use_dont_care=args.dont_care,
        offset=args.offset,
        length=args.length,
    )
    ratio = (stats["output_bytes"] / stats["input_bytes"]) * 100.0
    print(
        f"[SPARSE OK]  {args.output_simg.name}: {stats['output_bytes']:,} B "
        f"({ratio:.1f}% of {stats['input_bytes']:,} B raw, {stats['total_chunks']} chunks, 4096 B/blk)"
    )

    if args.verify:
        v = verify_sparse(args.output_simg, args.input_raw, offset=args.offset)
        print(f"[VERIFY OK]  Bit-exact round-trip verified ({v['verified_blks']:,} blocks, {v['verified_chunks']} chunks)")


if __name__ == "__main__":
    main()
