#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Exercise the actual v5 APRIORI, dependency evaluator and DXE queue in isolation."""
import argparse
import json
from pathlib import Path
import sys
from uuid import UUID
sys.dont_write_bytecode=True
from native_calls import U,A,X,le,unpack_pe,need,decode,guid,digest,RW,NOT_FOUND
from sec_handoff import DXE
from Tools.v5_image import APRIORI,V5,DRIVERS

PCD="13A3F0F6-264A-3EF0-F2E0-DEC512342F34"
TABLE="FFE06BDD-6107-46A6-7BB2-5A9C7EC5275C"
SDT="EB97088E-CFDF-49C6-BE4B-D906A5B20E86"
WIN="5E1229F7-D7B6-5960-8286-89359572F926"
EXT=["Np05jSc"+k+"Dxe" for k in DRIVERS]
BASE=0x1000000
SP=0x601000
FV=0x602000
ARG=0x603000
POOL=0x604000
REC=0x610000
DEPS=0x620000
LIST=BASE+0x1db18
FIFO=BASE+0x1db28


def model(data):
    layers=decode(data)
    core,=[b for r in layers['records'] if r.kind==5 for t,b in r.sections() if t==16]
    need(digest(core)==DXE,"expected V004")
    apr,=[b for r in layers['records'] if r.id==APRIORI for t,b in r.sections() if t==25]
    entries=[(r.id,r.details()["name"],next((b for t,b in r.sections() if t==19),b""))
             for r in layers["records"] if r.kind==7]
    return core,apr,entries


def run(parts,reverse,missing):
    core,ap,rows=parts
    if reverse:
        rows=rows[::-1]
    mem,sections,_=unpack_pe(core,BASE)
    c=U.Uc(U.UC_ARCH_ARM64,U.UC_MODE_ARM)
    c.mem_map(BASE,len(mem),U.UC_PROT_READ)
    c.mem_write(BASE,mem)
    for loc,size,rights in sections: c.mem_protect(loc,size,rights)
    c.mem_map(0x5f0000,0x60000,RW)
    c.reg_write(A.UC_ARM64_REG_SP,SP)
    w=c.mem_write
    def read(addr,n=8):return int.from_bytes(c.mem_read(addr,n),"little")
    def x(i):return c.reg_read(X[i])
    def setx(i,v):c.reg_write(X[i],v)
    def at(a,b):
        c.emu_start(BASE+a,BASE+b,timeout=2000000)
        need(c.reg_read(A.UC_ARM64_REG_PC)==BASE+b,"dispatcher did not reach boundary")
    def chain(head,addresses):
        items=[head]+addresses
        for j,addr in enumerate(items):
            w(addr,le(items[(j+1)%len(items)])+le(items[j-1]))
    def dequeue():
        obj=[]
        addr=FIFO
        while True:
            p=read(addr)
            need(read(p+8)==addr,"queue backlink")
            if p==FIFO:break
            need(p-0x18 in names and names[p-0x18] not in obj,"queue node")
            need((read(p-0x18+0x74,1),read(p-0x18+0x76,1))==(0,1),"queue flags")
            obj.append(names[p-0x18])
            addr=p
        chain(FIFO,[])
        return obj
    names={}
    aliases={}
    for i,(key,name,dep) in enumerate(rows):
        addr=REC+0x90*i
        names[addr]=name
        aliases[key]=name
        w(addr,le(0x72767264))
        w(addr+0x28,le(FV+0x80)+UUID(key).bytes_le)
        w(addr+0x74,b"\1\0\0")
        if dep:
            need(len(dep)<1024,"descriptor allocation")
            slot=DEPS+i*1024
            w(addr+0x50,le(slot)+le(len(dep)))
            w(slot,dep)
    chain(LIST,[q+8 for q in names])
    chain(FIFO,[])
    w(BASE+0x1f3c8,le(0))
    w(BASE+0x1d618,le(4))
    w(BASE+0x21770,le(0))
    w(BASE+0x21778,le(POOL)+le(POOL+4096)+le(POOL))
    w(BASE+0x1dda0,le(0))
    w(SP+0x50,le(FV))
    w(FV+0x18,le(FV+0x88))
    setx(27,FV+0x80)
    at(0x11508,0x11530)
    need(x(0)==FV and guid(c.mem_read(x(1),16))==APRIORI and x(2)==25,"ReadSection")
    w(x(4),le(ARG));w(x(5),le(len(ap)));w(ARG,ap);setx(0,0)
    at(0x11534,0x11644)
    first=dequeue()
    ids=[guid(ap[k:k+16]) for k in range(0,len(ap),16)]
    need(first==[aliases[g] for g in ids if g in aliases] and len(first)==88,"APRIORI order")
    need(not set(first).intersection(EXT),"unexpected APRIORI extension")
    ready={PCD} if missing!="PCD" else set()
    lookups=[]
    def locate(uc,pc,size,tag):
        name=guid(uc.mem_read(x(0),16))
        avail=name in ready
        lookups.append([names[x(21)],name,avail])
        if avail:w(x(2),le(FV))
        setx(0,0 if avail else NOT_FOUND)
        uc.reg_write(A.UC_ARM64_REG_PC,x(30))
    c.hook_add(U.UC_HOOK_CODE,locate,begin=BASE+0xa224,end=BASE+0xa224)
    waves=[]
    for turn in range(6):
        setx(28,0x72767264)
        setx(20,LIST)
        setx(25,BASE+0x21000)
        at(0xf96c,0xf940)
        wave=dequeue()
        if not wave:break
        waves.append(wave)
        if "AcpiTableDxe" in wave:
            if missing!="TABLE":ready.add(TABLE)
            if missing!="SDT":ready.add(SDT)
        if EXT[6] in wave and missing!="PRIVATE_WIN":ready.add(WIN)
    else:
        raise AssertionError("no queue convergence")
    flat=[k for group in waves for k in group]
    need(len(flat)==len(set(flat)),"duplicate queue member")
    if EXT[0] in names.values():
        need(set(EXT[:7])<=set(waves[0]),"seven independent adapters")
        need((EXT[7] in flat)==(missing=="none"),"S107 dependency gate")
        if missing=="none":
            need(EXT[7] in waves[1] and "AcpiPlatform" in waves[1],"second pass")
    return dict(apriori=first,waves=waves,queries=lookups)


def verify(old,new):
    need(digest(old)==V5,"requires v5 control")
    base,port=model(old),model(new)
    need(base[:2]==port[:2] and base[2]==port[2][:-8],"native records")
    need([n for g,n,d in port[2][-8:]]==EXT,"extension order")
    cases=[]
    for rev in [False,True]:
        for missing in ("none","PCD","TABLE","SDT","PRIVATE_WIN"):
            b=run(base,rev,missing)
            p=run(port,rev,missing)
            stripped=[[n for n in wave if n not in EXT] for wave in p["waves"]]
            need(b["apriori"]==p["apriori"] and b["waves"]==[x for x in stripped if x],"native queue drift")
            cases.append(dict(order="reverse" if rev else "FV",withhold=missing,
                              unchanged_native_queue=True,extra_waves=p["waves"],
                              s107_lookups=[q[1:] for q in p["queries"] if q[0]==EXT[7]]))
    return dict(boot_sha256=digest(new),control_sha256=digest(old),core_pe_sha256=DXE,
                apriori_entries=len(port[1])//16,apriori_driver_members=len(p["apriori"]),
                base_drivers=len(base[2]),candidate_drivers=len(port[2]),cases=cases,
                scope="Actual V004 APRIORI selection, dependency interpreter and scheduling. Synthetic FFS discovery records, ReadSection and LocateProtocol. Availability modeled for PCD, ACPI Table, SDT and private Win only. No DXE StartImage, MMIO or physical timing.",
                hardware_tested=False)


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    for k in ("base","image","out"):cli.add_argument("--"+k,required=True,type=Path)
    a=cli.parse_args()
    result=verify(a.base.read_bytes(),a.image.read_bytes())
    a.out.write_text(json.dumps(result,indent=2)+"\n")
    print("PASS V004 matched pairs",len(result["cases"]))
