#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Decode a 960-byte NP05J OEM8 v1 snapshot or ReadSc8 log. On Windows use --live."""
import argparse
import ctypes
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import struct
import sys

ROWS = [
    (36, "CmdDb", "valid count errors data_only"),
    (71, "PilProxy", "ready failed _ _ CDSP CDSP_DTB MODEM MODEM_DTB WPSS ADSP ADSP_DTB SLPI"),
    (72, "Pil", "loaded checked partition_slots pairs ADSP_DTB ADSP CDSP_DTB CDSP SOCCP"),
    (73, "Gpi", "provider routes1 routes2 enabled GPOK clock_service id_mask read_mask on_mask"),
    (74, "I2c", "provider timings enabled hub converter I2C5 I2CS I2C3 I2C4 I2C8"),
    (144, "Spi", "provider tp00 base irq pin enabled configs bind"),
    (108, "WinAcpiUpdate", "chip valid mask probe publish DPBM"),
    (107, "AcpiPlatform", "tables sums registration update before after observed calls pre_size post_size count end_dxe"),
]
FLAGS = ("collected", "native_abi", "native_read", "aml_match", "deferred", "partial", "conflict", "board")
ERRORS = {0:"SUCCESS", 1:"LOAD_ERROR", 2:"INVALID_PARAMETER", 3:"UNSUPPORTED",
          4:"BAD_BUFFER_SIZE", 5:"BUFFER_TOO_SMALL", 6:"NOT_READY", 7:"DEVICE_ERROR",
          8:"WRITE_PROTECTED", 9:"OUT_OF_RESOURCES", 14:"NOT_FOUND", 15:"ACCESS_DENIED",
          17:"NO_MAPPING", 18:"TIMEOUT", 20:"ALREADY_STARTED", 24:"PROTOCOL_ERROR", 25:"INCOMPATIBLE_VERSION", 27:"CRC_ERROR", 33:"COMPROMISED_DATA"}
KEYS = "cx.lvl mx.lvl mmcx.lvl gfx.lvl xo.lvl MC0 SH0 MM0 MM1 QUP0 QUP1 QUP2 vrm.mmcx mmcx.tmr mmcx.mol ddr.lvl".split()


def need(ok, message):
    if not ok:
        raise ValueError(message)


def code(v):
    if not v:
        return "EFI_SUCCESS"
    if (v & 0x80000000) and (v & 0x7fffffff) in ERRORS:
        return "EFI_"+ERRORS[v & 0x7fffffff]
    return f"0x{v:08X}"


def read_log(path):
    need(path.stat().st_size <= 1048576, "expected one small report")
    b = path.read_bytes()
    if b[:4] == b"OEM8" and len(b)==960:
        return b
    txt = b.decode("utf-16" if b[:2] in (b"\xff\xfe",b"\xfe\xff") else "utf-8-sig")
    matches = re.findall(r"(?m)^OEM8\.hex=([a-fA-F0-9]{1920})\r?$",txt)
    need(len(matches)==1, "expected exactly one successful ReadSc8 OEM8.hex line")
    return bytes.fromhex(matches[0])


def read_win():
    need(os.name == "nt","--live requires Windows")
    k = ctypes.WinDLL("kernel32",use_last_error=True)
    u,p = ctypes.c_uint32,ctypes.c_void_p
    enum = k.EnumSystemFirmwareTables
    enum.argtypes, enum.restype = (u,p,u),u
    read = k.GetSystemFirmwareTable
    read.argtypes, read.restype = (u,u,p,u),u
    prov = int.from_bytes(b"ACPI","big")
    sig = int.from_bytes(b"OEM8","little")
    tables = (u * 1024)()
    n = enum(prov,tables,ctypes.sizeof(tables))
    if n==0:
        raise ctypes.WinError(ctypes.get_last_error())
    need(n<=ctypes.sizeof(tables) and n%4==0,"ACPI table list is incomplete")
    need(tables[:n//4].count(sig)==1, "expected one OEM8 table in this boot")
    data = (ctypes.c_ubyte*960)()
    n=read(prov,sig,data,ctypes.sizeof(data))
    if n==0:
        raise ctypes.WinError(ctypes.get_last_error())
    need(n==960,"size differs from schema 1")
    return bytes(data)


STAGES = ("none validate chip provider clock GSI-ready busy serial page space map configure attach "
          "flush event-ring tx-alloc rx-alloc tx-start rx-start post wait event-data check stop "
          "detach unmap restore done").split()
REASONS = ("unknown clock-unavailable SE-busy already-DMA wrong-protocol DMA-interface-off "
           "SE-changed clock-rate-unknown divider-out-of-range").split()
DMA_FLAGS = ("clocks gsi_ready idle mapped attached event_ring running rx_posted tx_posted tx_event "
             "rx_event loopback_equal released clean nop quarantined").split()


def decode_dma(b, phase):
    g,i,s = (struct.unpack_from("<16I",b,64+idx*64) for idx in (3,4,5))
    if g[13]!=0x31414d44:
        return None

    def probe(spi):
        f=(s if spi else g)[2]
        status,packed,detail,counts = s[12:16] if spi else (g[1],g[14],g[15],0)
        slot,stage = (packed>>24)&15,(packed>>16)&255
        why = detail>>16
        present = phase==2 and (f&9)==9 and packed!=0
        ok = present and not (f&64 or status) and 1<=slot<=4 and g[4:7]==(0x8000000e,30,30)
        nop = (ok and packed&0xf0ffffff==0x401b737f and counts==0 and
               (f&0xb0==0x30 and 1<=why<=8 if spi else f&0x90==0x80 and detail==0x04220000))
        loop = (ok and spi and f&0xb0==0x80 and counts==0x00200020 and
                packed&0xf0ffffff==0x201b3fff and detail==0x02220000)
        result = ("NO_PROBE" if not present else "QUARANTINED" if packed&0x8000 else
                  "FAILED" if status else "LOOPBACK_OK" if loop else "NOP_OK" if nop else "INCONSISTENT")
        d=dict(result=result, status=code(status), packed=f"0x{packed:08x}", slot=slot,
               stage=STAGES[stage] if stage<len(STAGES) else f"unknown-{stage}",
               detail=f"0x{detail:08x}", event_code_low4=packed>>28,
               flags=[name for k,name in enumerate(DMA_FLAGS) if packed&(1<<k)],
               tx_bytes=counts&65535, rx_bytes=counts>>16)
        if spi and nop:
            d.update(loopback_skipped=REASONS[why],SE_FW=f"0x{detail&65535:04x}")
        return d

    match=None
    if phase==2 and g[14] and i[2]&9==9:
        match=(i[14],i[15])==(g[14],g[1])
    return dict(profile="DMA1",gpi1=probe(False),gpi2_spi=probe(True),i2c_record_matches_gpi1=match,
                scope="NOP_OK confirms descriptor fetch and event only. LOOPBACK_OK requires both 32-byte completions, a match and teardown. No external peripheral was tested.")


def parse(b):
    need(len(b)==960 and b[:4]==b"OEM8" and struct.unpack_from("<I",b,4)[0]==960,
         "unexpected OEM8 length or signature")
    need(sum(b)%256==0,"ACPI checksum mismatch")
    need(b[8]==1 and b[10:24]==b"NUBIA NP05JSC8" and b[24:36]==struct.pack("<I4sI",1,b"MUS8",65536),
         "wrong ACPI header")
    schema, phase, run, passed, native, aml, count = struct.unpack_from("<7I",b,36)
    need(schema==65536 and phase in (1,2,3),"unknown version or phase")
    rows, keys, notes = [], [], []
    derived=[0,0,0,0]
    for i,(expected,name,labels) in enumerate(ROWS):
        source, status, flags, rev, *values = struct.unpack_from("<16I",b,64+64*i)
        need(source==expected and flags<256,"unexpected record layout")
        for j,ok in enumerate((flags&1, status==0, flags&2, flags&8)):
            if ok:
                derived[j] |= 1<<i
        details = {key:v for key,v in zip(labels.split(),values) if key!="_"}
        row=dict(source=f"S{source:03d}",name=name,status=code(status),
                 flags=[s for j,s in enumerate(FLAGS) if flags & (1<<j)],
                 revision=f"0x{rev:08x}",values=details)
        if not flags&1:
            notes.append(f"{name} collector did not run. Ignore the value fields.")
        elif source==73 and status==0x8000000e and values[0]==status and flags&8 and not values[10]:
            notes.append("GPI routes matched. Native GPI is absent as on v5. No DMA was issued.")
        elif status:
            notes.append(name+" reported "+code(status))
        if source==72 and flags&1:
            row["partitions"] = {t:("unknown","modem_a","modem_b","reserved")[(values[2]>>(2*k))&3]
                                 for k,t in enumerate(("ADSP_DTB","ADSP","CDSP_DTB","CDSP","SOCCP"))}
        if source==108 and (values[1]!=65535 or values[4]!=0):
            notes.append("No complete SC8 chip mask was published. Check valid/probe/publish.")
        if source==107 and values[2]!=0:
            notes.append("DPBM registration was skipped or failed. Check S108 and S107.")
        rows.append(row)
    need(derived==[run,passed,native,aml],"record summary differs from record flags")
    for i,expected in enumerate(KEYS):
        raw,addr,ver,slave,length,priority,s=struct.unpack_from("<8sIHBBII",b,576+24*i)
        need(raw==expected.encode().ljust(8,b"\0") or (raw==bytes(8) and s==0x80000006),
             f"unexpected resource key at {i}")
        keys.append(dict(key=expected,status=code(s),address=f"0x{addr:08x}",
                         version=ver,slave=slave,length=length,priority=priority))
    dma=decode_dma(b,phase)
    if dma:
        if dma["i2c_record_matches_gpi1"] is False:
            notes.append("I2C and GPI1 shared records disagree.")
        for label in ("gpi1","gpi2_spi"):
            probe=dma[label]
            if probe["result"] in ("FAILED","QUARANTINED","INCONSISTENT"):
                notes.append(f"{label} {probe['result']} at {probe['stage']} ({probe['status']}).")
    return dict(sha256=sha256(b).hexdigest(), schema="NP05JSC8 1.0",dma=dma,
                phase=["","EndOfDxe","ReadyToBoot","Explicit"][phase],original_tables=count,
                masks=dict(started=run,success=passed,native=native,aml_match=aml),
                modules=rows,resources=keys,notes=notes,
                scope="Boot Services record only. Check the DMA results separately from module status. Deferred bus operations include untested external devices.")


if __name__=="__main__":
    arg=argparse.ArgumentParser(description=__doc__)
    selector=arg.add_mutually_exclusive_group(required=True)
    selector.add_argument("input",type=Path,nargs="?")
    selector.add_argument("--live",action="store_true")
    a=arg.parse_args()
    try:
        result=parse(read_win() if a.live else read_log(a.input))
    except (OSError,ValueError,UnicodeError) as error:
        print("OEM8:",error,file=sys.stderr)
        raise SystemExit(2)
    print(json.dumps(result,indent=2))
