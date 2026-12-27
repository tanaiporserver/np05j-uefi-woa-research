#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Execute the actual ARM64 reader in Unicorn with six stubbed, local Kernel32 calls."""
from pathlib import Path
import argparse
import json
import struct
import sys
sys.dont_write_bytecode=True
from native_calls import U, A, X, num, le, need, digest, decode, align, RW, RX
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"Tools/Windows"))
from oem8 import parse
from build_reader import IMPORTS

TRAPS=0x900000
STDOUT=444
STACK=0x100000


def load(binary):
    off=num(binary,60)
    opt=off+24
    need(binary[off:off+6]==b"PE\0\0\x64\xaa" and num(binary,opt,2)==0x20b and num(binary,opt+68,2)==3,
         "expected ARM64 PE32+ console")
    need(num(binary,off+8)==0,"PE timestamp")
    start=num(binary,opt+24,8)
    length=num(binary,opt+56)
    need(length<=0x40000,"reader size")
    mapped=bytearray(length)
    headers=num(binary,opt+60)
    mapped[:headers]=binary[:headers]
    rights=[]
    for i in range(num(binary,off+6,2)):
        pos=opt+num(binary,off+20,2)+40*i
        vs,rva,size,raw=struct.unpack_from("<4I",binary,pos+8)
        need(rva+max(vs,size)<=length and raw+size<=len(binary),"section bounds")
        mapped[rva:rva+size]=binary[raw:raw+size]
        flags=num(binary,pos+36)
        perm=U.UC_PROT_READ
        if flags & 0x80000000: perm|=U.UC_PROT_WRITE
        if flags & 0x20000000: perm|=U.UC_PROT_EXEC
        need(perm!=7,"unexpected permission")
        rights.append((start+rva,align(max(size,vs),4096),perm))
    directory=num(binary,opt+120)
    names,_,_,dll,iat=struct.unpack_from("<5I",mapped,directory)
    need(mapped[dll:dll+13].lower()==b"kernel32.dll\0" and mapped[directory+20:directory+40]==bytes(20),
         "reader import library")
    slots={}
    for j in range(16):
        ptr=num(mapped,names+8*j,8)
        if not ptr:break
        name=bytes(mapped[ptr+2:mapped.index(0,ptr+2)]).decode("ascii")
        dest=TRAPS+4*j
        slots[dest]=name
        mapped[iat+8*j:iat+8*j+8]=le(dest)
    need(sorted(slots.values())==sorted(IMPORTS),"unexpected imports")
    return start,bytes(mapped),start+num(binary,opt+16),slots,rights


def run(exe,tables,mode=""):
    cpu=U.Uc(U.UC_ARCH_ARM64,U.UC_MODE_ARM)
    base,image,entry,slots,rights=exe
    cpu.mem_map(base,len(image),U.UC_PROT_READ)
    cpu.mem_write(base,image)
    for at,n,perm in rights: cpu.mem_protect(at,n,perm)
    cpu.mem_map(STACK,0x20000,RW)
    cpu.reg_write(A.UC_ARM64_REG_SP,STACK+0x1fff0)
    cpu.mem_map(TRAPS,4096,RX)
    cpu.mem_write(TRAPS,bytes.fromhex("c0035fd6")*64)
    output=bytearray()
    codes=[]
    ids=b"".join(t for t,b in tables)
    queries=[]
    def api(c,pc,size,opaque):
        name=slots[pc]
        x,y,z,w,p=[c.reg_read(k) for k in X[:5]]
        if name=="EnumSystemFirmwareTables":
            need(x==0x41435049 and z==4096,"enum arguments")
            c.mem_write(y,ids[:z])
            rv={"failure":0,"truncated":3,"many":4100}.get(mode,len(ids))
        elif name=="GetSystemFirmwareTable":
            need(x==0x41435049 and y<2**32 and z and w,"ACPI query")
            key=le(y,4)
            queries.append(key.decode("ascii"))
            need(key in (b"OEM8",b"DSDT",b"IORT"),"table ID")
            buf=next(data for t,data in tables if key==t)
            if len(buf)<=w: c.mem_write(z,bytes(buf))
            rv=0 if mode=="read_error" and key==b"OEM8" else len(buf)
        elif name=="GetStdHandle":
            need((x&0xffffffff)==0xfffffff5,"stdout")
            rv=STDOUT
        elif name=="WriteFile":
            need(x==STDOUT and w and not p,"synchronous stdout")
            n=min(z,71) if mode=="short" else z
            need(n<16384,"output length")
            c.mem_write(w,le(n,4))
            output.extend(c.mem_read(y,n))
            rv=int(mode!="io_error")
        elif name=="GetLastError":
            rv=1168
        elif name=="ExitProcess":
            codes.append(x)
            c.emu_stop()
            return
        else:
            raise AssertionError(name)
        c.reg_write(X[0],rv)
    cpu.hook_add(U.UC_HOOK_CODE,api,begin=TRAPS,end=TRAPS+0x100)
    cpu.emu_start(entry,0,timeout=4000000)
    need(len(codes)==1,"no ExitProcess")
    return codes[0],output.decode("ascii"),queries


def fixed(data,idx,delta):
    b=bytearray(data)
    b[idx]^=delta
    b[9]=(b[9]-sum(b))%256
    return bytes(b)


def test(a):
    raw=a.exe.read_bytes()
    exe=load(raw)
    image=a.image.read_bytes()
    fv=decode(image)
    iort,=[bytearray(b[:num(b,4)]) for f in fv["records"] if f.details()["name"]=="AcpiTables"
           for typ,b in f.sections() if typ==25 and b.startswith(b"IORT")]
    iort[9]=(iort[9]-sum(iort))%256
    cases=[]
    def case(tag,inputs,want=0,mode="",expected=""):
        code,txt,queries=run(exe,inputs,mode)
        need(code==want and expected in txt, f"reader {tag}: code {code}, {txt[:135]}")
        if want in (0,7):
            lines=[s[9:] for s in txt.splitlines() if s.startswith("OEM8.hex=")]
            need(len(lines)==1 and bytes.fromhex(lines[0])==inputs[0][1],"reader hex roundtrip")
            row=parse(bytes.fromhex(lines[0]))
            need(all(r["name"] in txt for r in row["modules"]),"missing module")
        elif want!=10:
            need("OEM8.hex=" not in txt,"unexpected data for failed read")
        cases.append(dict(case=tag,exit=code,queries=queries,report_sha256=digest(txt.encode())))
        return txt
    for i in [*range(11),12]:
        snap=(a.fixtures/f"virt-{i}-OEM8.bin").read_bytes()
        meta=json.loads((a.fixtures/f"virt-{i}.json").read_text())
        need(meta["boot_sha256"]==digest(image) and meta["snapshot_sha256"]==digest(snap),"fixture mismatch")
        more=[]
        if i>=8:
            dsdt=(a.fixtures/f"virt-{i}-DSDT.aml").read_bytes()
            more=[(b"DSDT",dsdt),(b"IORT",iort)]
        expected="GPI1 FAILED" if i in (2,10,12) else "matches checksummed v5 IORT" if more else "OEM8 valid"
        txt=case("virt-"+str(i),[(b"OEM8",snap)]+more,expected=expected)
        if i==10:
            (a.out.parent/"reader-QEMU-example.txt").write_bytes(txt.encode())
    entry=(b"OEM8",snap)
    for mode in ("failure","truncated","many"):case(mode,[entry],2,mode)
    case("absent",more,3)
    case("duplicate",[entry,entry],4)
    case("read_error",[entry],5,"read_error")
    case("short",[(b"OEM8",snap[:-1])],6)
    case("oversized",[(b"OEM8",snap+b"!")],6)
    case("bad checksum",[(b"OEM8",snap[:-1]+bytes([snap[-1]^1]))],6)
    for k in (0,4,8,16,28,36,40,44,48,52,56,64):
        bad=fixed(snap,k,8)
        case("corrupt-"+str(k),[(b"OEM8",bad)],6)
        try: parse(bad)
        except ValueError: pass
        else: raise AssertionError("invalid schema accepted")
    case("dsdt_diff",[entry,(b"DSDT",fixed(dsdt,0xc4,1))],7,expected="differs from OEM8")
    case("iort_diff",[entry,(b"IORT",fixed(iort,42,1))],7,expected="differs from checksummed")
    case("partial_writes",[entry],0,"short")
    case("stdout_error",[entry],10,"io_error")
    if a.dma:
        paths=json.loads(a.dma.read_text())
        need(paths["image_sha256"]==digest(image),"wrong DMA model")
        # Hybrid reader fixtures only. All bus words are generated by the
        # actual release PEs, and other ACPI rows come from the QEMU fixture.
        def fixture(key,mods=()):
            b=bytearray((a.fixtures/"virt-10-OEM8.bin").read_bytes())
            for idx,rec in paths["boot"][key]["bus_records"].items():
                struct.pack_into("<16I",b,64+int(idx)*64,*rec)
            for j,k,v in mods:
                struct.pack_into("<I",b,64+j*64+k*4,v)
            masks=[0]*4
            for j in range(8):
                status,flags=struct.unpack_from("<II",b,64+64*j+4)
                for m,x in enumerate((flags&1,status==0,flags&2,flags&8)):
                    if x: masks[m]|=1<<j
            struct.pack_into("<4I",b,44,*masks)
            b[9]=(b[9]-sum(b))%256
            return bytes(b)
        for tag in paths["boot"]:
            sample=fixture(tag)
            x=parse(sample)["dma"]
            first=x["gpi1"]["result"]
            second=x["gpi2_spi"]["result"]
            need((first=="NOP_OK")==any(z["wrapper"]==1 and z["kind"]=="nop" for z in
                                              paths["boot"][tag]["transactions"] if tag!="no_event"),
                 "GPI NOP verdict "+tag)
            need((second=="LOOPBACK_OK")==(tag in ("normal","slot4","se_irq","busy","masked")),
                 "SPI DMA verdict "+tag)
            txt=case("dma-"+tag,[(b"OEM8",sample)],expected="GPI1 "+first+" ")
            need("GPI2/SPI "+second+" " in txt and "I2C external transfer not run" in txt,"DMA reader "+tag)
            if tag in ("active_spi","other_dma","no_spi","dma_if_off","low_clock"):
                need(second=="NOP_OK" and "skip="+x["gpi2_spi"]["loopback_skipped"] in txt,"skip reason "+tag)
            if tag in ("normal","no_spi","no_event"):
                stem=a.out.parent/("reader-simulated-"+tag)
                stem.with_suffix(".txt").write_bytes(txt.encode())
                stem.with_suffix(".json").write_text(json.dumps(parse(sample),indent=2)+"\n")
        for tag,writes,verdict in [
            ("wrong-count",[(5,15,0x1f0020)],"INCONSISTENT"),
            ("missing-clean",[(5,13,0x211b1fff)],"INCONSISTENT"),
            ("invalid-slot",[(5,13,0x251b3fff)],"INCONSISTENT"),
            ("code-only",[(5,13,0x211b0000)],"INCONSISTENT"),
            ("no-match",[(5,13,0x211b37ff)],"INCONSISTENT"),
            ("event-error",[(5,14,0x02220001)],"INCONSISTENT"),
            ("quarantine",[(5,13,0x211bbfff)],"QUARANTINED"),
            ("status-fail",[(5,12,0x80000012)],"FAILED"),
            ("early-phase",[],"NO_PROBE")]:
            b=fixture("normal",writes)
            if tag=="early-phase": b=fixed(b,40,3)
            need(parse(b)["dma"]["gpi2_spi"]["result"]==verdict,tag)
            case("dma-"+tag,[(b"OEM8",b)],expected="GPI2/SPI "+verdict+" ")
        b=fixture("normal",[(4,14,0)])
        need(parse(b)["dma"]["i2c_record_matches_gpi1"] is False,"I2C consistency")
        case("dma-i2c-inconsistent",[(b"OEM8",b)],expected="GPI1 record differs")
        b=fixture("normal",[(3,13,0)])
        need(parse(b)["dma"] is None,"legacy snapshot")
        case("legacy",[(b"OEM8",b)],expected="No DMA1 record")
    data=dict(exe_sha256=digest(raw),boot_sha256=digest(image),cases=cases,total=len(cases),
              imports=sorted(IMPORTS),scope="Unicorn, mock Kernel32 APIs, QEMU and simulated DMA inputs. Windows was not executed.")
    a.out.write_text(json.dumps(data,indent=2)+"\n")
    print("PASS ARM64 reader",len(cases),"cases")


if __name__=="__main__":
    arg=argparse.ArgumentParser(description=__doc__)
    for name in ("exe","image","fixtures","out"):
        arg.add_argument("--"+name,type=Path,required=True)
    arg.add_argument("--dma",type=Path)
    test(arg.parse_args())
