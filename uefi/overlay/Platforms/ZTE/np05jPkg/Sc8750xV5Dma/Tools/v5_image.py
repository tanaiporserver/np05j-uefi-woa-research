#!/usr/bin/env python3
"""Rebuild only the bus drivers on the exact v5 + SC8 control. Work only on byte copies."""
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

V5 = "37fe70f4e6927323105d9f91995181dccf25f1d5fab4f4d810cbeeed008065d1"
SC8_INNER = "120141d3bffd320d6f818344a3614debab213e5e20daee2cd076e3916697c367"
V5_INNER = "4aad38f5e5759840dda8b708a2ce1d8355b7ce04293bc99b62035afe88eec2bd"
V6B_SC8 = "ff7d1e7d3a4e2f8b11d23784ba751d3eb5ac663f724f9d5c3e40ff30a13fd1f6"
V6B_SC8_INNER = "698e4719c056d6f82cbc06115cbd55a601e05f231407dd9b992e3a03292ade1d"
V6B_INNER = "1327f717a1f309085209a5ea8da035bb5d9ad5e721daf30087fce543ebe22ca4"
V6B_SC8_PCFG = "c8009a00b9c737f781a69130062eff772ffb2aa0d2e0f918799bf9107fa1d6aa"
V6B_SC8_PCFG_INNER = "76d6d2c206ed9d7523d4939af80f0f1bb37e21213c1d870037e86a1ade173f61"
V6B_PCFG_INNER = "06bb9dc573c58ddd5882b7a9a3f7b87436a8b62736f6c0d34e44f59af86c6a93"
BUS = {"Gpi", "I2c", "Spi"}
BASES = {
    V6B_SC8_PCFG: dict(label="v6b-sc8-pcfg", orig_inner=V6B_PCFG_INNER, sc8_inner=V6B_SC8_PCFG_INNER,
                       apriori=72, free_tail=2800, orig_fv_size=0x4b5000,
                       providers={
                           27: ("8ccd52a8e6b8eafa3a5121a297629a8d392dfdeb34a31b5d63d8922d862aefac",
                                "8a74dd55af0a1054f63332bfd7725207f640286717e56758d830ce397981c48f"),
                           57: ("4c722c56863204478a9a9aaac12c53a31cfffb98553dbad494673101b69a1a26",
                                "d160bc9feda8f6d3ec15dcdc91b490f34537458b0642ee4d63a36ff89398d97b"),
                       }),
    V6B_SC8: dict(label="v6b-sc8", orig_inner=V6B_INNER, sc8_inner=V6B_SC8_INNER,
                  apriori=72, free_tail=3720, orig_fv_size=0x4b5000,
                  providers={
                      27: ("8ccd52a8e6b8eafa3a5121a297629a8d392dfdeb34a31b5d63d8922d862aefac",
                           "8a74dd55af0a1054f63332bfd7725207f640286717e56758d830ce397981c48f"),
                      57: ("4c722c56863204478a9a9aaac12c53a31cfffb98553dbad494673101b69a1a26",
                           "d160bc9feda8f6d3ec15dcdc91b490f34537458b0642ee4d63a36ff89398d97b"),
                  }),
    V5: dict(label="v5-sc8", orig_inner=V5_INNER, sc8_inner=SC8_INNER,
             apriori=89, free_tail=40, orig_fv_size=0x4b4000,
             providers={
                 27: ("6a6e0c86b4e304ade36ce4559b346c5f3f5be6ecdb3f8135090007718d9e0b53",
                      "eedf31d207100fe28f72ce00d3ddc7f17284220a38351f12efae79279383035d"),
                 57: ("a106ded600e91ccdb972faf50cfa0cda18f54daedce847a07b9ab153d41dfb99",
                      "d69fda75c89020f7bb13362f55d17037ff6ebddec29d8fa6ad5104a497429c21"),
             }),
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


# These are exact unsigned NP05J images. In both InitHw paths the parent
# already holds all five clocks. The nested firmware protocol query takes
# another reference at every read and never returns it. Remove only that
# second vote. Leave the parent Enable/Disable, power_on, power_off and the
# actual query untouched. SPI also discards a temporary 84-byte allocation
# at +0x89a4, where its own static table replaces it. Use that branch directly.
I2C_INPUT = "ad2471a58c87d149e3cc1ffa4ed37f816fdd43a240490866e86aeabf5307727a"
I2C_FIXED = "605f2e291a1ca57e4a2a3528a472d31cea5e85b46107acbc46bf564c3cec79e1"
SPI_INPUT = "68f59adb3c8138b55d16b7e4ca7335b62d6669140159f2a645dbc9d19ef6cbd5"
SPI_FIXED = "3bb8f4b7556fb9ee42940cfe8342feca4817cde9207baaf18016d164005ce734"
PROVIDERS = {
    27: ("04DE8591-D2B3-4077-BBBE-B12070094EB6", I2C_INPUT, I2C_FIXED,
         0x1ee98, [(0x7368,0x97fffa2b,0xd503201f)]),
    57: ("7A32BD23-F735-4F57-AA1A-447D2FE3BE0D", SPI_INPUT, SPI_FIXED,
         0x1cef3, [(0x6e2c,0x94000079,0xd503201f),(0x8960,0x540000e0,0x540001c0)]),
}

def _provider_hashes(index):
    return list(dict.fromkeys((spec["providers"][index][0], spec["providers"][index][1]) for spec in BASES.values()))

def native_lifetime(f, index, *, restore=False):
    file_id,pe_in,pe_out,cs,items=PROVIDERS[index]
    pairs=_provider_hashes(index)
    fhash=digest(f.data)
    match=[p for p in pairs if fhash==(p[1] if restore else p[0])]
    need(f.id==file_id and f.kind==7 and not (f.data[19]&64) and f.data[17]==0xaa and len(match)==1,
         f"native provider FFS ({fhash})")
    file_in,file_out=match[0]
    (type0,dep),(type1,pe),(type2,ui)=f.sections()
    need((type0,type1,type2)==(19,16,21) and digest(pe)==(pe_out if restore else pe_in),
         "unexpected native provider PE")
    img=bytearray(pe)
    nt=num(img,60)
    checksum=nt+24+64
    need(img[nt:nt+6]==b"PE\0\0\x64\xaa" and len(img)==0xf000 and checksum==0xeb0 and
         num(img,nt+24+112+8*4,8)==0 and num(img,checksum)==(cs if restore else 0),
         "expected unsigned AArch64 provider")
    for off,before,after in items:
        need(num(img,off)==(after if restore else before),"native lifetime instruction")
        store(img,off,before if restore else after)
    store(img,checksum,0)
    if not restore:
        total=sum(x[0] for x in struct.iter_unpack("<H",img))
        while total>65535:
            total=(total>>16)+(total&65535)
        need(total+len(img)==cs,"PE checksum")
        store(img,checksum,cs)
    need(digest(img)==(pe_in if restore else pe_out),"provider result")
    new=Ffs(f.pos,f.data.replace(pe,bytes(img),1))
    need(len(new.data)==len(f.data) and digest(new.data)==(file_in if restore else file_out),
         "provider output FFS")
    return new

def native_profile(items, *, restore=False):
    result=list(items[:110])
    for idx in PROVIDERS:
        result[idx]=native_lifetime(result[idx],idx,restore=restore)
    return result

def replace_bus(previous, additions):
    """Keep the control intact or rebuild V029, V059 and the three SC8 bus providers."""
    need(len(previous) == 118, "need v5 + SC8 input")
    if not additions:
        return previous
    need(len(additions) == len(DRIVERS), "incomplete SC8 replacement")
    result = native_profile(previous)
    for role, old, new in zip(DRIVERS, previous[-8:], additions):
        need(old.id == new.id and old.details()["name"] == new.details()["name"],
             "SC8 source identity mismatch: " + role)
        if role in BUS:
            result.append(new)
        else:
            need(old.data == new.data, "unrelated SC8 recompile drift: " + role)
            result.append(old)
    return result


def extend(flat, additions):
    fv = bytearray(flat[8:])
    old = files(fv)
    records = replace_bus(old, additions)
    if additions:
        for idx in PROVIDERS:
            native = records[idx]
            fv[native.pos:native.pos+len(native.data)] = native.data
    end = old[-8].pos
    need(any(end + s["free_tail"] == s["orig_fv_size"] for s in BASES.values()),
         f"unexpected original base boundary: end=0x{end:x}")
    del fv[end:]
    for f in records[-8:]:
        fv.extend(f.data)
        fv.extend(b"\xff" * (-len(fv) % 8))
    fv.extend(b"\xff" * (-len(fv) % 4096))
    need(len(fv) < 0x510000, f"SC8 DMA inner FV budget exceeded: 0x{len(fv):x}")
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
    main = volume("FVMAIN", [stage(f) for f in replace_bus(native, additions)[1:]])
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
    need(base_hash in BASES, f"expected pinned v6b-sc8 or v5-sc8 control, got {base_hash}")
    spec = BASES[base_hash]
    old, new = decode(base), decode(candidate)
    need(digest(old["inner"]) == spec["sc8_inner"], "base FV fingerprint")
    need(base[:8] == candidate[:8] and base[12:4096] == candidate[12:4096], "boot header drift")
    for field in ("shim", "dtb", "ramdisk", "prefix"):
        need(old[field] == new[field], field + " changed")
    need(old["fd"][:65536] == new["fd"][:65536], "SEC or FV header changed")
    before, after = old["records"], new["records"]
    need(len(before) == 118 and len(after) == 118, "unexpected record count including padding")
    need(native_profile(before) == after[:110], "unrelated original files or offsets changed")
    changed = [role for role, a, b in zip(DRIVERS, before[-8:], after[-8:]) if a.data != b.data]
    need(set(changed) == BUS, "expected only GPI, I2C and SPI changes: " + str(changed))
    need([r.data for r in after[110:]] == [r.data for r in check_extension(extra)], "new FFS mismatch")
    need(extend(old["flat"], check_extension(extra)) == new["flat"], "unexpected inner bytes")
    changed[:0] = ["I2CDxe (V029 clock references)", "SPIDxe (V059 clock references and table lifetime)"]
    apr = after[1].sections()[0][1]
    order = [guid(apr[pos:]) for pos in range(0,len(apr),16)]
    need(len(order) == len(set(order)) == spec["apriori"] and set(order) <= {f.id for f in before}, "APRIORI")
    need(sum(bool(r.details()["pe_sha256"]) for r in before[:110]) == 102, "code count")
    return dict(base_profile=spec["label"], base_sha256=base_hash, sha256=digest(candidate), bytes=len(candidate), v4=True,
                kernel_bytes=num(candidate,8), bootshim_sha256=digest(new["shim"]), fd_base="0xA7100000",
                fd_size=len(new["fd"]), fv_compact_free=len(new["fd"])-align(65536+len(new["nested"].data),8),
                inner_fv_bytes=len(new["inner"]), inner_fv_sha256=digest(new["inner"]),
                boot_dtb_sha256=digest(new["dtb"]), ramdisk=new["ramdisk"].decode(),
                signature_area="4096 zero bytes, unsigned",
                original_code_images_including_sec=103, unchanged_native_inner_files=107, i2c_pe_sha256=I2C_FIXED, spi_pe_sha256=SPI_FIXED,
                final_inner_files=117, apriori_count=len(order), apriori_sha256=digest(apr),
                original_base_offsets_identical=True, changed=changed, unchanged_inner_files=112, new_drivers=[r.details() for r in after[110:]],
                hardware_tested=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("base","extension","out","lzma","mkbootimg"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    base = args.base.read_bytes()
    need(digest(base) in BASES, f"wrong boot.img ({digest(base)}). Expected pinned v6b-sc8 or v5-sc8.")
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
