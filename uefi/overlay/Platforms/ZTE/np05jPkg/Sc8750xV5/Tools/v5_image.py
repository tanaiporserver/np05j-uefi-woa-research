#!/usr/bin/env python3
"""Append an EDK2 SC8 volume to native fullchain v5. Work only on byte copies."""
# SPDX-License-Identifier: BSD-2-Clause-Patent
from __future__ import annotations
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import argparse
import json
import lzma
import re
import struct
import subprocess
import sys
import tempfile
import uuid
import zlib

V5 = "a56897f9bfe78275a4e1e600d91b2e663126502c85c001fbd791c244d1eb4225"
V5_INNER = "4aad38f5e5759840dda8b708a2ce1d8355b7ce04293bc99b62035afe88eec2bd"
V6B = "faea89d3d13e3e6fc028188c1d4dc4c50498983e3f9c0bb0d6709157f33f3b03"
V6B_INNER = "1327f717a1f309085209a5ea8da035bb5d9ad5e721daf30087fce543ebe22ca4"
V6B_PCFG = "bee01f5b4006e33c5b288cce6b7eb77e746422f258d021fe00534f179870abe5"
V6B_PCFG_INNER = "06bb9dc573c58ddd5882b7a9a3f7b87436a8b62736f6c0d34e44f59af86c6a93"
BASES = {
    V6B_PCFG: dict(label="v6b-pcfg", inner=V6B_PCFG_INNER, apriori=72, free_tail=2800, records=110, code=102),
    V6B:      dict(label="v6b",      inner=V6B_INNER,      apriori=72, free_tail=3720, records=110, code=102),
    V5:       dict(label="v5",       inner=V5_INNER,       apriori=89, free_tail=40,   records=110, code=102),
}
FV_IMAGE = "9E21FD93-9C72-4C15-8C4B-E77F1DB2D792"
LZ_GUID = "EE4E5898-3914-4259-9D6E-DC7BD79403CF"
APRIORI = "FC510EE7-FFDC-11D4-BD41-0080C73C8881"
DRIVERS = ("CmdDb", "PilProxy", "Pil", "Gpi", "I2c", "Spi", "WinAcpiUpdate", "AcpiPlatform")
PROFILE = Path(__file__).resolve().parents[1]


def need(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(data):
    return sha256(data).hexdigest()


def num(data, start, size=4):
    need(0 <= start and start + size <= len(data), "range outside buffer")
    return int.from_bytes(data[start:start + size], "little")


def align(value, unit):
    return (value + unit - 1) & -unit


def guid(data):
    return str(uuid.UUID(bytes_le=bytes(data[:16]))).upper()


def store(buf, pos, value, width=4):
    need(0 <= pos and pos + width <= len(buf), "range outside destination")
    buf[pos:pos + width] = value.to_bytes(width, "little")


def words(data):
    return sum(x[0] for x in struct.iter_unpack("<H", data)) & 0xffff


@dataclass(frozen=True)
class Ffs:
    pos: int
    data: bytes

    @property
    def id(self):
        return guid(self.data)

    @property
    def kind(self):
        return self.data[18]

    def sections(self):
        pos = 24
        result = []
        while pos + 4 <= len(self.data):
            size = num(self.data, pos, 3)
            need(4 <= size <= len(self.data) - pos, f"section size {self.id}")
            result.append((self.data[pos + 3], self.data[pos + 4:pos + size]))
            pos = align(pos + size, 4)
        need(pos >= len(self.data), f"section padding {self.id}")
        return result

    def details(self):
        sections = self.sections() if self.kind != 240 else []
        name = next((s.decode("utf-16le").rstrip("\x00") for t, s in sections if t == 21), "")
        pe = next((s for t, s in sections if t in (16, 18)), None)
        return dict(guid=self.id, name=name, offset=self.pos, bytes=len(self.data), type=self.kind,
                    sha256=digest(self.data), pe_sha256=digest(pe) if pe else None,
                    sections=[t for t, s in sections])


def files(fv):
    length = num(fv, 48, 2)
    need(fv[40:44] == b"_FVH" and length == 72 and fv[55] == 2, "unexpected FV header")
    need(num(fv, 32, 8) == len(fv) == num(fv, 56) * num(fv, 60), "FV block count")
    need(num(fv, 60) == 4096 and num(fv, 64, 8) == 0 and not words(fv[:length]), "FV map or sum16")
    pos = align(length, 8)
    entries = []
    while pos + 24 <= len(fv) and fv[pos:pos+24] != bytes([255]) * 24:
        hd = fv[pos:pos+24]
        size = num(hd, 20, 3)
        need(not (hd[19] & 1) and 24 <= size <= len(fv) - pos, "FFS length")
        need(hd[23] == 0xf8 and not ((sum(hd) - hd[17] - hd[23]) & 255), f"FFS sum at {pos:#x}")
        need((not ((sum(fv[pos+24:pos+size]) + hd[17]) & 255)) if hd[19] & 64 else
             hd[17] == 0xaa, "FFS data check")
        entries.append(Ffs(pos, fv[pos:pos+size]))
        pos = align(pos + size, 8)
    need(fv[pos:].count(255) == len(fv[pos:]), "trailing FV content")
    need(len(set(r.id for r in entries)) == len(entries), "duplicate FFS GUID")
    return entries


def decode(image):
    need(image[:8] == b"ANDROID!" and num(image, 40) == 4 and num(image, 20) == 1584,
         "requires an Android boot v4 image")
    size = num(image, 8)
    last = 4096 + size
    ramdisk = align(last, 4096)
    need(num(image, 12) == 5 and image[ramdisk:ramdisk+5] == b"dummy" and
         len(image) == ramdisk + 8192 and num(image, 1580) == 4096, "v5 ramdisk/signature")
    need(not any(image[last:ramdisk]) and not any(image[ramdisk+5:]), "unexpected boot trailer")
    z = zlib.decompressobj(31)
    raw = z.decompress(image[4096:last], 0x300401)
    dtb = z.unused_data
    need(z.eof and len(raw) == 0x300400 and dtb[:4] == b"\xd0\x0d\xfe\xed" and
         int.from_bytes(dtb[4:8], "big") == len(dtb), "kernel/DTB split or CRC")
    need(num(raw, 8, 8) == 0xa7100000 and num(raw, 16, 8) == 0x300000 and
         raw[56:60] == b"ARM\x64", "wrong BootShim placement")
    fd = raw[1024:]
    sec, nested = files(fd)
    need(sec.kind == 3 and nested.id == FV_IMAGE and nested.pos == 0x10000, "outer FV layout")
    need(nested.kind == 11 and nested.data[19] == 0 and nested.data[27] == 2 and
         num(nested.data,24,3) == len(nested.data)-24 and guid(nested.data[28:]) == LZ_GUID and
         nested.data[44:48] == b"\x18\x00\x01\x00", "guided section")
    lz = nested.data[48:]
    need(lz[:5] == b"\x5d\x00\x00\x00\x01" and num(lz,5,8) < 0x600000, "LZMA header")
    dec = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE, memlimit=64<<20)
    flat = dec.decompress(lz, max_length=0x600000)
    need(dec.eof and not dec.unused_data and len(flat) == num(lz,5,8), "LZMA length")
    need(flat[:4] == b"\x04\x00\x00\x19" and flat[7] == 23 and num(flat,4,3) == len(flat)-4,
         "FV image section")
    inner = flat[8:]
    records = files(inner)
    need(records[0].kind == 240 and records[1].id == APRIORI, "inner firmware order")
    return dict(shim=raw[:1024], fd=fd, dtb=dtb, ramdisk=image[ramdisk:ramdisk+5],
                prefix=image[4096:4096+36], kernel=image[4096:last], nested=nested,
                flat=flat, inner=inner, records=records, lz=lz)


def check_extension(data):
    entries = files(data)
    need(len(entries) == 8, "need eight DXE drivers")
    for file, role in zip(entries, DRIVERS):
        name = "Np05jSc" + role + "Dxe"
        inf = (PROFILE / (name + ".inf")).read_text()
        identifier = re.search(r"FILE_GUID\s*=\s*([0-9a-fA-F-]+)", inf).group(1).upper()
        info = file.details()
        need((file.kind, file.id, info["name"], info["sections"]) ==
             (7, identifier, name, [19, 16, 21]), "bad driver identity: " + name)
        dep, pe, _ = [b for t,b in file.sections()]
        off = num(pe,60)
        need(pe[:2] == b"MZ" and pe[off:off+6] == b"PE\x00\x00\x64\xaa" and
             num(pe,off+24,2) == 0x20b and num(pe,off+92,2) == 11, "driver type: " + name)
        need(dep == b"\x06\x08" if role != "AcpiPlatform" else
             len(dep) == 54 and dep[-3:] == b"\x03\x03\x08", "driver DEPEX: " + name)
    return entries


def extend(flat, additions):
    fv = bytearray(flat[8:])
    last = files(fv)[-1]
    end = align(last.pos + len(last.data), 8)
    need(0 <= len(fv) - end < 4096, f"unexpected base free space: {len(fv) - end}")
    del fv[end:]
    for f in additions:
        fv.extend(f.data)
        fv.extend(b"\xff" * (-len(fv) % 8))
    fv.extend(b"\xff" * (-len(fv) % 4096))
    need(len(fv) < 0x500000, "SC8 inner FV budget exceeded")
    store(fv, 32, len(fv), 8)
    store(fv, 56, len(fv)//4096)
    store(fv, 50, 0, 2)
    store(fv, 50, -words(fv[:72]) & 0xffff, 2)
    result = bytearray(flat[:8]) + fv
    store(result, 4, len(fv)+4, 3)
    return bytes(result)


def make_firmware(original, additions, compressor, scratch):
    """Use Mu BaseTools for both firmware volumes, FFS and the guided section.

    The 109 original inner files are inputs, in v5 physical order. GenFv takes
    standalone FFS state 0x07 and applies erase polarity while writing the FV.
    """
    toolbin = compressor.resolve().parent
    scratch.mkdir(parents=True, exist_ok=True)

    def call(tool, *arguments):
        subprocess.run([toolbin / tool, *arguments], cwd=scratch, check=True)

    def stage(record):
        need(record.data[23] == 0xf8, "unexpected source FFS state")
        name = record.id + ".ffs"
        (scratch / name).write_bytes(record.data[:23] + b"\x07" + record.data[24:])
        return name

    def volume(name, inputs, outer=False):
        attrs = ("MEMORY_MAPPED STICKY_WRITE LOCK_CAP LOCK_STATUS WRITE_DISABLED_CAP "
                 "WRITE_ENABLED_CAP WRITE_STATUS WRITE_LOCK_CAP WRITE_LOCK_STATUS "
                 "READ_DISABLED_CAP READ_ENABLED_CAP READ_STATUS READ_LOCK_CAP READ_LOCK_STATUS")
        spec = ["[options]", "EFI_BLOCK_SIZE = 0x1000",
                "EFI_NUM_BLOCKS = " + ("0x300" if outer else "0")]
        if outer:
            spec += ["EFI_BASE_ADDRESS = 0xA7100000"]
        spec += ["[attributes]", "EFI_ERASE_POLARITY = 1"]
        spec.extend("EFI_" + field + " = TRUE" for field in attrs.split())
        spec += ["EFI_FVB2_ALIGNMENT_" + ("4K" if outer else "8") + " = TRUE"]
        if not outer:
            spec += ["EFI_FV_EXT_HEADER_FILE_NAME = main.ext"]
        spec += ["[files]"]
        spec.extend("EFI_FILE_NAME = " + n for n in inputs)
        (scratch / (name + ".inf")).write_text("\n".join(spec) + "\n")
        call("GenFv", "-i", name+".inf", "-o", name+".Fv")
        return (scratch / (name+".Fv")).read_bytes()

    native = original["records"]
    need(native[0].kind == 240 and len(native[0].data) == 44, "v5 FV extension header")
    (scratch / "main.ext").write_bytes(native[0].data[24:])
    main = volume("FVMAIN", [stage(f) for f in [*native[1:], *additions]])
    # Independent reference construction checks every byte, including padding.
    reference = extend(original["flat"], additions)
    need(main == reference[8:], "GenFv inner volume is not the exact expected layout")
    call("GenSec", "-s", "EFI_SECTION_FIRMWARE_VOLUME_IMAGE", "-o", "FVMAIN.sec", "FVMAIN.Fv")
    call("GenSec", "--sectionalign", "8", "-o", "inner.raw", "FVMAIN.sec")
    need((scratch / "inner.raw").read_bytes() == reference, "GenSec section alignment")
    call(compressor.name, "-e", "-q", "-o", "inner.lzma", "inner.raw")
    call("GenSec", "-s", "EFI_SECTION_GUID_DEFINED", "-g", LZ_GUID, "-r",
         "PROCESSING_REQUIRED", "-o", "guide.sec", "inner.lzma")
    call("GenFfs", "-t", "EFI_FV_FILETYPE_FIRMWARE_VOLUME_IMAGE", "-g", FV_IMAGE,
         "-i", "guide.sec", "-o", "guided.ffs")
    sec = files(original["fd"])[0]
    outer = volume("FVMAIN_COMPACT", [stage(sec), "guided.ffs"], outer=True)
    need(len(outer) == len(original["fd"]) and outer[:65536] == original["fd"][:65536],
         "GenFv compact volume changed v5 SEC or FD header")
    loader, nested = files(outer)
    need(loader == sec and nested.id == FV_IMAGE and nested.pos == 65536, "outer volume layout")
    need(lzma.decompress(nested.data[48:], format=lzma.FORMAT_ALONE) == reference, "LZMA roundtrip")
    return outer


def rebuild(original, additions, tool, mkbootimg, scratch):
    outer = make_firmware(original, additions, tool, scratch)
    raw = original["shim"] + outer
    z = zlib.compressobj(level=9, wbits=-15)
    gz = original["prefix"] + z.compress(raw) + z.flush() + struct.pack("<II", zlib.crc32(raw), len(raw))
    kernel = scratch/"kernel"
    rd = scratch/"ramdisk"
    out = scratch/"boot.img"
    kernel.write_bytes(gz + original["dtb"])
    rd.write_bytes(original["ramdisk"])
    subprocess.run([sys.executable, str(mkbootimg), "--header_version", "4", "--kernel", str(kernel),
                    "--ramdisk", str(rd), "--output", str(out)], check=True)
    return out.read_bytes()


def verify(base, candidate, extra):
    base_hash = digest(base)
    need(base_hash in BASES, f"unpinned base SHA-256: {base_hash} (expected v6b or v5 RELEASE)")
    spec = BASES[base_hash]
    old, new = decode(base), decode(candidate)
    need(digest(old["inner"]) == spec["inner"], f"base {spec['label']} FV fingerprint mismatch")
    need(base[:8] == candidate[:8] and base[12:4096] == candidate[12:4096], "boot header drift")
    for field in ("shim", "dtb", "ramdisk", "prefix"):
        need(old[field] == new[field], field + " changed")
    need(old["fd"][:65536] == new["fd"][:65536], "SEC or FV header changed")
    before, after = old["records"], new["records"]
    need(len(before) == spec["records"] and len(after) == spec["records"] + 8,
         "unexpected record count including padding")
    need(before == after[:spec["records"]], "original files or offsets changed")
    need([r.data for r in after[spec["records"]:]] == [r.data for r in check_extension(extra)],
         "new FFS mismatch")
    need(extend(old["flat"], check_extension(extra)) == new["flat"], "unexpected inner bytes")
    apr = after[1].sections()[0][1]
    order = [guid(apr[pos:]) for pos in range(0,len(apr),16)]
    need(len(order) == len(set(order)) == spec["apriori"] and set(order) <= {f.id for f in before},
         f"APRIORI mismatch (got {len(order)}, expected {spec['apriori']})")
    need(sum(bool(r.details()["pe_sha256"]) for r in before) == spec["code"], "code count")
    return dict(base_profile=spec["label"], base_sha256=base_hash, sha256=digest(candidate),
                bytes=len(candidate), v4=True, kernel_bytes=num(candidate,8),
                bootshim_sha256=digest(new["shim"]), fd_base="0xA7100000",
                fd_size=len(new["fd"]), fv_compact_free=len(new["fd"])-align(65536+len(new["nested"].data),8),
                inner_fv_bytes=len(new["inner"]), inner_fv_sha256=digest(new["inner"]),
                boot_dtb_sha256=digest(new["dtb"]), ramdisk=new["ramdisk"].decode(),
                signature_area="4096 zero bytes, unsigned",
                original_code_images_including_sec=spec["code"]+1,
                unchanged_native_inner_files=spec["records"]-1,
                final_inner_files=spec["records"]-1+8,
                apriori_count=len(order), apriori_sha256=digest(apr),
                original_offsets_identical=True, new_drivers=[r.details() for r in after[spec["records"]:]],
                hardware_tested=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("base","extension","out","lzma","mkbootimg"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    base = args.base.read_bytes()
    need(digest(base) in BASES, f"unpinned boot.img ({digest(base)}). Expected v6b or v5 RELEASE.")
    extra = args.extension.read_bytes()
    out = args.out.resolve()
    need(args.base.resolve() != out/"boot.img", "refuse to replace the input")
    out.mkdir(exist_ok=True, parents=True)
    old = decode(base)
    additions = check_extension(extra)
    with tempfile.TemporaryDirectory(prefix="np05j-sc8-") as d:
        scratch = Path(d)
        replay = rebuild(old, [], args.lzma, args.mkbootimg, scratch / "control")
        control = decode(replay)
        for key in ("shim", "fd", "inner", "dtb", "ramdisk"):
            need(control[key] == old[key], "control changed " + key)
        image = rebuild(old, additions, args.lzma, args.mkbootimg, scratch / "port")
    summary = verify(base, image, extra)
    summary.update(build_path="Mu GenFv, GenSec, LzmaCompress, GenSec, GenFfs, GenFv, gzip, mkbootimg v4",
                   independent_fv_layout_equal=True, control_fd_identical=True,
                   control_identical=replay == base, control_sha256=digest(replay),
                   lzma_control_identical=control["lz"] == old["lz"], zlib=zlib.ZLIB_RUNTIME_VERSION)
    new = decode(image)
    (out/"image.json").write_text(json.dumps(summary, indent=2)+"\n")
    (out/"boot.img").write_bytes(image)
    (out/"SC8.Fv").write_bytes(extra)
    (out/"FVMAIN.Fv").write_bytes(new["inner"])
    (out/"SILICIUM_UEFI.fd").write_bytes(new["fd"])
    (out/"boot.img.sha256").write_text(summary["sha256"]+"  boot.img\n")
    print("v5 control identical:", replay == base)
    print("boot.img", len(image), summary["sha256"])


if __name__ == "__main__":
    main()
