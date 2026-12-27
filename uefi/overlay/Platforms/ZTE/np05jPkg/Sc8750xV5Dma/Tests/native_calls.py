#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""AArch64 interoperability tests for the specific v5 build. Requires unicorn 2.1.
All pointers are addresses in the private emulated address space. No device or file I/O
is available to guest code. Only explicitly selected functions are exercised.
"""
from pathlib import Path
from collections import Counter
import argparse
import json
import struct
import sys
import uuid
import unicorn as U
from unicorn import arm64_const as A
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from Tools.v5_image import decode, digest, need, num, align, guid, check_extension

X = [getattr(A, "UC_ARM64_REG_X%d" % i) for i in range(31)]
STACK, TOP, SYS, BS, CALLS, END = 0x400000, 0x420000, 0x500000, 0x501000, 0x600000, 0x601000
RAM, VIEW, TABLE = 0x700000, 0x710000, 0x720000
ERROR = 1 << 63
NOT_FOUND, INCOMPAT, INVALID = ERROR+14, ERROR+25, ERROR+2
RW, RX = U.UC_PROT_READ | U.UC_PROT_WRITE, U.UC_PROT_READ | U.UC_PROT_EXEC
SOURCES = {
    "V025":"8004cafbc1881a926d286c507442a2a7fa714c7eb28ec3dc44bacffaf50acdf5",
    "V029":"605f2e291a1ca57e4a2a3528a472d31cea5e85b46107acbc46bf564c3cec79e1",
    "V039":"9580763e5bd9bc2b938a3c7a734c19c948332dbaa77a5f409069f5fe68fda4bb",
    "V047":"08e140a0bc779293f330291fbbe6a5c059490c6dde0d19dbd3c6d71b5c96064a",
    "V059":"3bb8f4b7556fb9ee42940cfe8342feca4817cde9207baaf18016d164005ce734",
    "V078":"af408edfb7e5430675b31a6d5aba32a2a64b1997577532e64b3bdc6e754b49a3",
    "V079":"8db4f9a0d5efdc2e380d37dba0f77685e0b33c4ed8521e8e1fc46cb064a8acdf",
    "V098":"700f2b86958a5e9033d259e815b91bdb714e0bf7d803b1bc0440a17e8bc67d95"
}
CHIP = "B0760469-970C-487A-A4B5-28DB7B45CEF1"
CMD = "1C34F691-D33D-4E14-B8F8-32C6C029E95B"
PIL = "1F4F1DA3-4D8D-4894-BA2A-13D3207F9739"
SPI = "4C7FFD28-6A06-4425-9EE2-676EBC089683"
I2C = "B27AE8B1-3E10-4D07-AB5C-EB9A6DC6FA8F"
CLOCK = "241AFAE6-885F-4F6C-A7EA-C28EAB79C3E5"
WIN = "9349B7B6-B924-4321-8E6D-056B3FFAC380"
PROXIES = ("45E14C04-D134-4EE4-AC13-7098F0A9F261", "973F30F9-B696-4252-A840-F4EB99FD130F",
           "61513695-E0C6-4F07-BF41-A51A7770640E", "476571CA-9239-4DAF-BF65-D326ECA43AEB",
           "1CAAECA0-978B-4472-8B36-1ACD7F06B713", "36FE27E1-33E9-45AD-98DA-C88438CA8816",
           "7860B2DF-3A7B-45CE-AFE4-1471012CFC08", "B2DCFC34-B2A0-4BB7-BDB0-31DB01E3CC2A")


def le(n,w=8):
    return n.to_bytes(w, "little")


def unpack_pe(blob, base):
    off = num(blob,60)
    need(blob[off:off+6] == b"PE\0\0\x64\xaa" and num(blob,off+24,2) == 0x20b,"PE32+ AArch64")
    h = off+24
    need(num(blob,h+24,8) == 0,"expected image base 0")
    size, header, entry = num(blob,h+56), num(blob,h+60), num(blob,h+16)
    need(size < 0x100000 and header <= len(blob) and size % 4096 == 0,"PE size")
    image = bytearray(size)
    image[:header] = blob[:header]
    spans = []
    for i in range(num(blob,off+6,2)):
        pos = h + num(blob,off+20,2) + 40*i
        vs, rva, n, start = struct.unpack_from("<4I",blob,pos+8)
        fl = num(blob,pos+36)
        need(start+n <= len(blob) and rva + max(n,vs) <= size,"section range")
        image[rva:rva+n] = blob[start:start+n]
        perm = U.UC_PROT_READ
        if fl & 0x20000000: perm |= U.UC_PROT_EXEC
        if fl & 0x80000000: perm |= U.UC_PROT_WRITE
        spans.append((base+rva,align(max(n,vs),4096),perm))
    reloc, length = struct.unpack_from("<II",blob,h+112+5*8)
    end = reloc+length
    while reloc < end:
        page, block = struct.unpack_from("<II",image,reloc)
        need(8 <= block <= end-reloc and block % 2 == 0,"reloc block")
        for j in range(reloc+8,reloc+block,2):
            t = num(image,j,2)
            if t >> 12 == 0: continue
            need(t >> 12 == 10,"expected DIR64")
            target = page + (t & 4095)
            struct.pack_into("<Q",image,target,num(image,target,8)+base)
        reloc += block
    return bytes(image),spans,base+entry


class Lab:
    def __init__(self,drivers):
        self.drivers = drivers
        self.cpu = c = U.Uc(U.UC_ARCH_ARM64, U.UC_MODE_ARM)
        self.cfg, self.installed, self.counts, self.regions = {}, {}, Counter(), {}
        for base,length,rights in [(STACK,0x20000,RW),(SYS,0x10000,RW),(CALLS,0x2000,RX),
                                   (RAM,0x80000,RW)]:
            c.mem_map(base,length,rights)
        self.write(SYS,b"IBI SYST"+le(0x20064,4)+le(120,4))
        self.p(SYS+0x60,BS)
        self.p(SYS+0x58,SYS+0x2000)
        for n in [0x18,0x20,0x80,0x140,0x148]:
            self.p(BS+n,CALLS+n)
        self.hooks = {}
        self.tpl = []
        self.trap(CALLS+0x140,self.locate)
        if self.__class__ is Lab:
            self.p(BS+0x170,CALLS+0x170)
            self.trap(CALLS+0x170,self.event)
        self.trap(CALLS+0x80,lambda:self.install(False))
        self.trap(CALLS+0x148,lambda:self.install(True))
        self.trap(CALLS+0x18,self.raise_tpl)
        self.trap(CALLS+0x20,self.lower_tpl)

    def event(self):
        self.p(self.x(5),0x7710)
        return 0

    def write(self,at,data): self.cpu.mem_write(at,bytes(data))
    def p(self,at,v,w=8): self.write(at,le(v,w))
    def r(self,at,w=8): return int.from_bytes(self.cpu.mem_read(at,w),"little")
    def bytes(self,at,n): return bytes(self.cpu.mem_read(at,n))
    def x(self,n): return self.cpu.reg_read(X[n])
    def ret(self,rc):
        self.cpu.reg_write(X[0],rc)
        self.cpu.reg_write(A.UC_ARM64_REG_PC,self.x(30))

    def load(self,name):
        if name in self.regions: return self.regions[name]
        base = 0x10000000 + len(self.regions)*0x200000
        image,spans,entry = unpack_pe(self.drivers[name],base)
        self.cpu.mem_map(base,len(image),U.UC_PROT_READ)
        self.write(base,image)
        for p,size,rights in spans:
            if size: self.cpu.mem_protect(p,size,rights)
        self.regions[name] = (base,entry)
        return base,entry

    def trap(self,pc,func):
        need(pc not in self.hooks,"duplicate trap")
        def dispatch(uc,addr,size,unused):
            result = func()
            if result is not None: self.ret(result)
        self.hooks[pc] = self.cpu.hook_add(U.UC_HOOK_CODE,dispatch,begin=pc,end=pc)

    def raise_tpl(self):
        need(self.x(0)==8 and not self.tpl,"unexpected TPL")
        self.tpl.append(4)
        return 4

    def lower_tpl(self):
        need(self.tpl.pop()==self.x(0),"unbalanced TPL")
        return 0

    def locate(self):
        identity = guid(self.bytes(self.x(0),16))
        self.counts[identity] += 1
        if identity not in self.cfg: return NOT_FOUND
        self.p(self.x(2),self.cfg[identity])
        return 0

    def install(self,multi):
        need(self.x(0)!=0,"handle pointer")
        pairs = [(1,2),(3,4)] if multi else [(1,3)]
        if not multi: need(self.x(2)==0,"native interface")
        for g,v in pairs:
            identity = guid(self.bytes(self.x(g),16))
            need(identity not in self.cfg and self.x(v)!=0,"duplicate or null")
            self.cfg[identity] = self.installed[identity] = self.x(v)
        if multi: need(self.x(5)==0,"protocol terminator")
        return 0

    def call(self,pc,*args,end=END,count=500000):
        c = self.cpu
        need(len(args)<=8,"register count")
        for j in range(29): c.reg_write(X[j],args[j] if j<len(args) else 0)
        c.reg_write(A.UC_ARM64_REG_SP,TOP-0x80)
        c.reg_write(X[29],TOP-0x50)
        c.reg_write(X[30],end)
        return self.resume(pc,end,count)

    def resume(self,pc,end,count):
        c = self.cpu
        try:
            c.emu_start(pc,end,count=count)
        except U.UcError as ex:
            raise RuntimeError(f"guest {pc:#x} at {c.reg_read(A.UC_ARM64_REG_PC):#x}: {ex}") from ex
        need(c.reg_read(A.UC_ARM64_REG_PC)==end, f"did not return from {pc:#x} within budget")
        need(not self.tpl,"TPL left raised")
        return self.x(0)

    def activate(self,role,source):
        _,entry = self.load("Np05jSc"+role+"Dxe")
        before = set(self.installed)
        status = self.call(entry,0x99,SYS)
        need(status==0,f"{role} entry returned {status:#x}")
        new = set(self.installed)-before
        ptr, = [self.cfg[g] for g in new if g not in (WIN,"BDD89560-7C9C-51A7-9A02-24F32A028590")]
        need(self.r(ptr,4)==0x10000 and self.r(ptr+4,4)==source,"adapter revision")
        return ptr

    def collect(self,api,index):
        self.write(TABLE,bytes(960))
        record = TABLE+64+index*64
        status = self.call(self.r(api+8),VIEW,TABLE)
        return status,struct.unpack("<16I",self.bytes(record,64))


def read_drivers(path):
    image = decode(path.read_bytes())
    if path.with_name("SC8.Fv").exists():
        ext = check_extension(path.with_name("SC8.Fv").read_bytes())
        need([r.data for r in ext] == [r.data for r in image["records"][-8:]], "extension mismatch")
    names = {sha:k for k,sha in SOURCES.items()}
    selected = {}
    for f in image["records"]:
        if f.kind == 240: continue
        for kind,data in f.sections():
            if kind != 16: continue
            h = digest(data)
            if h in names: selected[names[h]] = data
            if f.details()["name"].startswith("Np05jSc"):
                selected[f.details()["name"]] = data
    need(set(SOURCES) <= set(selected), "missing or changed v5 module")
    return selected,image

def database_calls(drivers,database):
    raw = database.read_bytes()
    need(digest(raw)=="7c83cf42338af94e680a25fa8ddb0dc3471a6c9180789c6d3707f2e9675f907e",
         "expected the NP05J GB10 host reconstruction")
    entries = {}
    for slot in range(4):
        _,records,auxiliary,n,ver = struct.unpack_from("<5H",raw,8+16*slot)
        for i in range(n):
            key,prio,addr,length,offset = struct.unpack_from("<8sQIHH",raw,0x90+records+i*24)
            name = key.rstrip(b"\x00").decode()
            a = 0x90+auxiliary+offset
            need(name and name not in entries and a+length <= len(raw),"CMD DB row")
            entries[name] = key,prio,addr,ver,raw[a:a+length]
    need(len(entries)==173,"CMD DB population")
    lab = Lab(drivers)
    base,_ = lab.load("V039")
    db,reg = 0x200000,0xc3f000c
    lab.cpu.mem_map(db,8192,U.UC_PROT_READ)
    lab.cpu.mem_map(reg & ~4095,4096,U.UC_PROT_READ)
    lab.write(db,raw)
    lab.p(reg,db,4)
    scratch = []
    lab.cpu.hook_add(U.UC_HOOK_MEM_READ, lambda uc,t,a,n,v,ctx:scratch.append(a),
                     begin=reg & ~4095,end=reg|4095)
    need(lab.call(base+0x254c)==0 and lab.r(base+0x61e8)==db and scratch==[reg],
         "board reader initialization")
    lab.cfg[CMD] = base+0x6098
    visits = Counter()
    def count(i):
        def inc(): visits[i] += 1
        return inc
    for i in range(1,9):
        lab.trap(lab.r(lab.cfg[CMD]+8*i),count(i))
    api = lab.activate("CmdDb",36)
    status,rec = lab.collect(api,0)
    examples = {}
    for i in range(16):
        row = lab.bytes(TABLE+576+i*24,24)
        k,a,v,s,l,p,e = struct.unpack("<8sIHBBII",row)
        examples[k.rstrip(b"\0").decode()] = [hex(a),v,s,l,p,hex(e)]
    need(status==0 and rec[4:8]==(65535,16,0,1<<14),
         f"automatic queries {status:#x} {rec} {examples}")
    need(list(visits.values())==[16]*8,"automatic API counts")
    func = lab.r(api+16)
    key, result, dest = RAM, RAM+128, RAM+256
    checked,short = 0,0
    for name,(k,prio,addr,ver,aux) in entries.items():
        lab.write(key,k+b"\0")
        for d in range(32):
            lab.write(dest-1,b"\xdb"*130)
            rc = lab.call(func,key,d,result,dest,128)
            want = ((prio >> d) & 1) + (((prio >> (32+d)) & 1) << 1)
            res = struct.unpack("<8sIHBBII",lab.bytes(result,24))
            need(rc==0 and res==(k,addr,ver,(addr>>16)&15,len(aux),want,0),
                 f"resource {name}/{d} {rc:#x} {res} expected={addr:#x} {ver:#x} {want}")
            need(lab.bytes(dest-1,130)==b"\xdb"+aux+b"\xdb"*(129-len(aux)),f"aux {name}")
            checked += 1
        if aux:
            lab.write(dest-1,b"\xcc"*130)
            rc = lab.call(func,key,0,result,dest,len(aux)-1)
            need(rc==ERROR+5 and lab.r(result+15,1)==len(aux) and lab.bytes(dest-1,130)==b"\xcc"*130,
                 f"short output {name}")
            short += 1
    lab.write(key,b"absent\0")
    # V039 returns EFI_SUCCESS and CMD_DB_ERR_FAIL, even if the key is absent.
    # Preserve the error class instead of converting every failure to NOT_FOUND.
    lab.write(key+32,bytes(64))
    lab.p(key+32+24,128,4)
    rc = lab.call(lab.r(lab.cfg[CMD]+8),lab.cfg[CMD],key,key+32,dest,key+96)
    need(rc==0 and lab.r(key+96,4)==1,"native missing key status")
    need(lab.call(func,key,0,result,dest,128)==ERROR+7 and lab.r(result+20,4)==0x80000007,
         "missing resource")
    need(scratch==[reg],"cached reader")
    return dict(board_db_sha256=digest(raw),rows=len(entries),drivers_per_row=32,checked=checked,
                short_outputs=short,absent_key_native_error=1,absent_key_efi="EFI_DEVICE_ERROR",slotted_calls=dict(visits),native_total=sum(visits.values()),
                scratch_accesses=[hex(a) for a in scratch],requests=examples)


def verify_pil(drivers):
    lab = Lab(drivers)
    p,_ = lab.load("V078")
    x,_ = lab.load("V079")
    v,_ = lab.load("V098")
    lab.cfg[PIL] = p+0x161b8
    for i,g in enumerate(PROXIES): lab.cfg[g]=x+0x8160+16*i
    proxy = lab.activate("PilProxy",71)
    api = lab.activate("Pil",72)
    rc,rec = lab.collect(proxy,1)
    need(rc==0 and rec[4:6]==(255,0),"proxy lookup")
    for i,g in enumerate(PROXIES):
        status = lab.call(lab.r(proxy+16),i,RAM,RAM+16)
        need(status==0 and guid(lab.bytes(RAM,16))==g and lab.r(RAM+16)==lab.cfg[g],"proxy order")
    rc,rec = lab.collect(api,2)
    need(rc==ERROR+6 and rec[8:13]==(0x8000000e,)*5,"no contexts")
    use = Counter()
    def loaded(): use[hex(lab.x(0))]+=1
    lab.trap(p+0x1814,loaded)
    # Stop immediately before the V098 ProcessPilImageExt call. Evaluate only
    # the caller's argument preparation. No subsystem is started in these tests.
    cases = [(0x1bf0,0x1c78,0x1c98,0x68),(0x1ca0,0x1d2c,0x1d4c,0x68),
             (0x2450,0x24f4,0x2514,0x78),(0x2528,0x25ac,0x25cc,0x78),
             (0x2eec,0x2f78,0x2f98,0x38)]
    sp,fp,fake = RAM+0x2000,RAM+0x4000,RAM+0x5000
    def context(idx,slot,retry=False):
        start,stop,again,offset = cases[idx]
        a,b = (v+0x7c48,v+0x7c38) if slot==1 else (v+0x7c38,v+0x7c48)
        need(lab.bytes(a,14).decode("utf-16le")==("modem_a" if slot==1 else "modem_b"),"slot name")
        lab.write(sp,bytes(0x3000))
        lab.p(fp-offset,fake)
        lab.p(fake+16,END)
        for k,val in [(0x70,a),(8,a),(0x68,b),(0,b)]: lab.p(sp+k,val)
        c = lab.cpu
        for r in X: c.reg_write(r,0)
        c.reg_write(A.UC_ARM64_REG_SP,sp)
        c.reg_write(X[29],fp)
        for j,val in [(20,a),(19,b),(21,sp+0xd0),(22,2),(23,1)]: c.reg_write(X[j],val)
        if idx==3:
            for j,val in [(23,sp+0xd0),(21,b),(22,a)]: c.reg_write(X[j],val)
        lab.resume(v+start,v+stop,5000)
        if retry:
            c.reg_write(X[0],ERROR+7)
            lab.resume(v+stop+4,v+again,5000)
        need(lab.x(8)==END and lab.x(0)==sp+(0x10 if idx==4 else 0xd0),"PIL call frame")
        arg = lab.bytes(lab.x(0),0x238)
        need(num(arg,0,8)==5 and num(arg,236)==[36,1,37,18,51][idx],"subsystem")
        return arg
    def seed(frames):
        for i,frame in enumerate(frames):
            at = RAM+0x9000+i*0x400
            lab.write(at,frame)
            lab.p(p+0x16498+16*i,at)
    configs = []
    select = lab.r(api+16)
    for slot,retry in [(1,False),(2,False),(1,True),(2,True)]:
        frames = [context(i,slot,retry) for i in range(5)]
        current = slot if not retry else 3-slot
        seed(frames)
        rc,rec = lab.collect(api,2)
        need(rc==0 and rec[4:8] == (31,31,current*0x155,3),
             f"PIL collect {slot}/{retry}: {rc:#x} {rec}")
        for idx,id_ in [(0,1),(2,18)]:
            pair = RAM+0xb000
            lab.write(pair-8,b"\x5e"*2048)
            rc = lab.call(select,id_,0,0,pair)
            need(rc==0 and lab.bytes(pair,0x470)==b"".join(frames[idx:idx+2]),f"pair data {id_} {rc:#x}")
            need(lab.bytes(pair+0x470,12)==struct.pack("<3I",3,0,current),"live provenance")
            need(lab.bytes(pair-8,8)==lab.bytes(pair+0x480,8)==b"\x5e"*8,"pair extent")
            configs.append(dict(image=id_,initial=slot,retry=retry,slot=current,sha256=digest(lab.bytes(pair,0x470))))
    a,b = [context(0,1),context(1,2)]
    seed([a,b])
    rc,rec = lab.collect(api,2)
    need(rc==ERROR+17 and rec[7]==2,"mixed pair not detected")
    rc = lab.call(select,1,0,0,pair)
    need(rc==ERROR+17 and not any(lab.bytes(pair,0x480)),f"partially returned pair {rc:#x}")
    return dict(v079_proxies=8,contexts_from_original_v098=20,pairs=configs,
                v078_loaded_calls=dict(use),mixed_pair_rejected=True,empty_context_checked=True)


def verify_chip(drivers,image):
    # V025's public API and part cache reader are original. Model just its DAL
    # GetChipId callback and the already-decoded cache in the emulated RAM.
    published = []
    for chip,valid,mask in [(639,False,0),(618,True,1),(639,True,0),(639,True,65535),
                             (639,True,0x8025)] + [(639,True,1<<i) for i in range(16)]:
        lab = Lab(drivers)
        v,_ = lab.load("V025")
        lab.cfg[CHIP] = v+0xa0e0
        lab.p(v+0xa318,RAM+0x100)
        lab.p(RAM+0x108,RAM+0x200)
        lab.p(RAM+0x258,CALLS+0x300)
        lab.p(v+0xa458,int(valid),1)
        for i in range(16): lab.p(v+0xa4b8+(i+1)*4,(mask>>i)&1,4)
        def id_dal():
            need(lab.x(0)==RAM+0x100,"ChipInfo handle")
            lab.p(lab.x(1),chip,4)
            return 0
        lab.trap(CALLS+0x300,id_dal)
        looked_up = []
        def count_part(): looked_up.append(lab.x(1))
        lab.trap(v+0x1878,count_part)
        api = lab.activate("WinAcpiUpdate",108)
        need(looked_up==(list(range(1,17)) if chip==639 else []),"GetDefectivePart IDs")
        ready = chip==639 and valid
        need((WIN in lab.cfg)==ready,"incomplete feature mask exposed")
        if ready:
            service = lab.cfg[WIN]
            need(lab.r(service)==0x10002,"unexpected revision")
            lab.write(RAM+0x40,bytes([0x5a])*16)
            rc = lab.call(lab.r(service+16),service,RAM+0x44)
            need(rc==0 and lab.bytes(RAM+0x40,16)==le(0x5a5a5a5a,4)+le(mask,4)+b"\x5a"*8,"DWORD getter")
            need(lab.call(lab.r(service+8),service,1,0)==ERROR+8,"override accepted")
        published.append(dict(chip=chip,cache_valid=valid,input_mask=hex(mask),published=ready,part_calls=len(looked_up)))
    return published


def i2c_calls(drivers,sc_path):
    lab = Lab(dict(drivers))
    base,_ = lab.load("V029")
    table = base+0xc0e8
    lab.cfg[I2C] = table
    module = lab.activate("I2c",74)
    transfer = lab.r(module+40)
    client,hw,core = RAM+0x1000,RAM+0x1400,RAM+0x1800
    slave,descs,buf,total,raw = RAM,RAM+0x80,RAM+0x200,RAM+0x400,RAM+0x410
    lab.write(slave,struct.pack("<6I",400,14,0,500,0,0))
    live = set()
    sent = []
    seen = []
    def setup():
        lab.write(client,bytes(0x1000))
        lab.p(client,hw)
        lab.p(hw,core)
        lab.p(hw+0x3c,1,4)
        lab.p(core+0x5c,3,4)
        lab.p(hw+0x58,CALLS+0x400)
        lab.write(total,bytes(32))
    def allocate():
        need(0<lab.x(0)<=128 and len(live)<8,"expected bounded buffers")
        ptr = next(n for n in range(RAM+0x800,RAM+0x1000,0x100) if n not in live)
        lab.write(ptr,bytes(128))
        live.add(ptr)
        return ptr
    def release():
        live.remove(lab.x(0))
        return 0
    def read_descs(at,n):
        need(n in (1,2),"request count")
        out = []
        for k in range(n):
            p = at+k*24
            size = lab.r(p+8,4)
            need(1<=size<=18,"payload length")
            out.append((lab.r(p+12,4),lab.bytes(lab.r(p),size)))
        return out
    def entry():
        need(lab.x(0)==client and lab.x(4)==lab.x(5)==lab.x(6)==0,"async transfer")
        seen.append(read_descs(lab.x(2),lab.x(3)))
    def transport():
        need(lab.x(0)==client,"wrong handle")
        actual = read_descs(lab.r(client+0x10),lab.r(client+0x2c,2))
        need(seen[-1] == actual,"request changed")
        target = lab.x(30) in (base+0x2b50,)
        need(target or (donor and lab.x(30)==donor+0x7e20),"unrecognized callback")
        sent.append(actual)
        lab.p(client+(0x4c if target else 0x14c),sum(len(data) for _,data in actual),4)
        lab.p(hw+0x30,0)
        return 0
    lab.trap(CALLS+0x400,transport)
    lab.trap(base+0x14ac,lambda:0)
    def bind(v,api,svc,alloc,free):
        lab.p(v+svc,BS)
        lab.trap(v+alloc,allocate)
        lab.trap(v+free,release)
        lab.trap(lab.r(api+0x20),entry)
    bind(base,table,0xd228,0x5e44,0x5e6c)
    donor = donor_table = None
    if sc_path:
        src = sc_path.read_bytes()
        need(digest(src)=="4057da470ffb5a8ff538b72cbf9e50576cd5cd921222cb8e763654e8558782cd","wrong S074")
        lab.drivers["S074"] = src
        donor,_ = lab.load("S074")
        donor_table = donor+0xc130
        bind(donor,donor_table,0x10138,0x29f0,0x2a30)
    def wrapper(tbl,read,width,n):
        setup()
        lab.write(buf,bytes(range(0x70,0x70+n)))
        before = len(sent)
        rc = lab.call(lab.r(tbl+(0x10 if read else 0x18)),client,slave,0x1234,width,buf,n,total,50)
        need(rc==0 and lab.r(total,4)==n and len(sent)==before+1 and not live,
             f"wrapper return {rc:#x}")
        return sent[-1]
    results = []
    for read in (False,True):
        for width in (1,2):
            for n in range(1,17):
                native = wrapper(table,read,width,n)
                sc = (wrapper(donor_table,read,width,n) if donor_table else
                      [(12 if read else 14,native[0][1])]+native[1:])
                need([k for k,b in native] == ([5,11] if read else [7]),"v5 descriptor flags")
                need([k for k,b in sc] == ([12,11] if read else [14]),"SC descriptor flags")
                need([b for k,b in sc]==[b for k,b in native],"payload mismatch")
                setup()
                for j,(flag,content) in enumerate(sc):
                    start = buf+64*j
                    lab.write(start,content)
                    lab.write(descs+24*j,struct.pack("<QIII4x",start,len(content),flag,0))
                srcbuf = lab.bytes(descs,24*len(sc))
                before = len(sent)
                # Compare the original behavior, then call the rebuilt adapter.
                frame = lab.call(lab.r(table+0x20),client,slave,descs,len(sc),0,0,0,total)
                need(frame==1 and len(sent)==before,"untranslated cycle unexpectedly submitted")
                setup()
                rc = lab.call(transfer,client,slave,descs,len(sc),width,total,raw)
                need(rc==0 and lab.r(total,4)==n+width and lab.r(raw,4)==0,
                     f"adapted result {rc:#x} total {lab.r(total,4)} bus {lab.r(raw,4)}")
                need(len(sent)==before+1 and sent[-1]==native,"descriptor conversion mismatch")
                need(lab.bytes(descs,24*len(sc))==srcbuf,"donor input modified")
                results.append(dict(op="read" if read else "write",width=width,bytes=n,
                                    source=[x[0] for x in sc],target=[x[0] for x in native],
                                    data_sha256=digest(b"".join(b for k,b in native))))
    return dict(donor="S074" if donor else "observed S074 flags",native="V029",cases=len(results),
                raw_rejected=len(results),converted_to_native_queue=len(results),
                hardware_completion=False,records=results)


def verify_spi(drivers,donor_path):
    lab = Lab(dict(drivers))
    v,_ = lab.load("V059")
    lab.cfg[SPI] = v+0xc0e8
    api = lab.activate("Spi",144)
    need(lab.call(lab.r(api+24),RAM)==0 and lab.r(RAM)==v+0xc0e8,"V059 binding")
    providers = {"V059":(v+0xc0e8,v+0x2864)}
    if donor_path:
        donor = donor_path.read_bytes()
        need(digest(donor)=="28232d4b896a34c4fbebf51dbf1c2086dd4e351f8214caf567d38e47470051a9",
             "wrong S144")
        lab.drivers["S144"] = donor
        s,_ = lab.load("S144")
        providers["S144"] = (s+0xb120,s+0x32b0)
    dev,plan,tx,rx,handle = RAM+0x200,RAM+0x300,RAM+0x400,RAM+0x500,RAM+0x600
    out = []
    for mode in range(4):
        for slave in range(4):
            for bits in (4,8,12,16,24,32):
                for keep in (0,1):
                    frequency = 1000000 + bits*1000
                    config = (0,mode>>1,mode&1,17,0,frequency,slave&1,keep,0,slave,1,bits,mode&1)
                    lab.write(dev,struct.pack("<13I",*config))
                    lab.write(plan,b"\xce"*32)
                    rc = lab.call(lab.r(api+32),dev,plan)
                    need(rc==0,"SPI normalization failed")
                    standard = lab.bytes(plan,25)
                    for name,(tbl,stop) in providers.items():
                        # Stop after request preparation, before any backend, queue or MMIO.
                        lab.call(lab.r(tbl+16),handle,dev,tx,4,rx,4,end=stop,count=250)
                        fp,sp = lab.x(29),lab.cpu.reg_read(A.UC_ARM64_REG_SP)
                        actual = lab.bytes(fp-24,24) + lab.bytes(sp+0x20,1)
                        # Offsets 14 and 15 are unused alignment padding.
                        need(standard[:14]+standard[16:]==actual[:14]+actual[16:],
                             f"{name} SPI mode {mode} device {slave}: {standard.hex()} vs {actual.hex()}")
                        need(lab.bytes(sp+8,24)==struct.pack("<QQII",tx,rx,4,4),"SPI lengths")
                    out.append(standard)
    errors = []
    for field,value,expected in [(3,256,3),(4,50,3),(5,0,2),(7,2,2),(8,1,3),(9,4,2),
                                  (10,0,3),(11,3,2),(11,33,2),(12,2,2)]:
        bad = list(config)
        bad[field] = value
        lab.write(dev,struct.pack("<13I",*bad))
        status = lab.call(lab.r(api+32),dev,plan)
        need(status==ERROR+expected and not any(lab.bytes(plan,28)),"invalid SPI configuration")
        errors.append([field,value,hex(status)])
    return dict(providers=list(providers),configurations=len(out),cases_sha256=digest(b"".join(out)),
                invalid_rejected=errors,host_boundary="before firmware transfer queue",hardware_completion=False)


def verify_gpi(drivers,image,donor_path,stock_path):
    lab = Lab(dict(drivers))
    module = lab.activate("Gpi",73)
    v,_ = lab.load("V047")
    dsdt, = [s for f in image['records'] if f.details()['name']=="AcpiTables"
             for t,s in f.sections() if t==25 and s[:4]==b"DSDT"]
    lab.write(RAM+0x4000,dsdt)
    lab.write(VIEW,struct.pack("<QQIIQ",RAM+0x4000,len(dsdt),255,255,8))
    lab.cfg[CLOCK] = v+0x24148
    # Real V047 name lookup/ID parsing and enable-status API, synthetic clock
    # context, client list and final electrical status. No enable/vote is requested.
    ctx,proxy,group,items,clocks,fn = RAM,RAM+0x1000,RAM+0x1400,RAM+0x1500,RAM+0x1800,RAM+0x3000
    lab.p(v+0x3b7d8,ctx)
    lab.p(v+0x3af80,proxy)
    lab.p(ctx,items)
    lab.p(ctx+8,1,4)
    lab.p(items,group)
    lab.p(group+0x38,clocks)
    lab.p(group+0x40,8,4)
    lab.p(fn+16,CALLS+0x600)
    names = []
    for i in range(8):
        w = 1+i//4
        name = [f"gcc_qupv3_wrap_{w}_m_ahb_clk",f"gcc_qupv3_wrap_{w}_s_ahb_clk",
                f"gcc_qupv3_wrap{w}_core_clk",f"gcc_qupv3_wrap{w}_core_2x_clk"][i%4]
        names.append(name)
        addr = RAM+0x2000+i*0x100
        p = clocks+i*0x70
        lab.write(addr,name.encode()+b"\0")
        lab.p(p,addr)
        lab.p(p+0x40,fn)
        lab.p(p+0x58,addr+64)
        lab.p(addr+72,proxy)
    looked,read,observed = [],[],[]
    def lookup(): looked.append(lab.bytes(lab.x(1),32).split(b"\0")[0].decode())
    def is_enabled(): read.append(lab.x(1))
    def electrical():
        n = (lab.x(0)-clocks-0x18)//0x70
        need(0<=n<=7,"invalid status call")
        observed.append(n)
        return (0xa7>>n)&1
    lab.trap(v+0x156c,lookup)
    lab.trap(v+0x1634,is_enabled)
    lab.trap(CALLS+0x600,electrical)
    gpi = "569EA0DE-B557-4043-84CF-01103FE516E5"
    probes = [("v5",None,0,None),
        ("S073",donor_path,0x60c8,"5453bf406a1328abe62e682010be771c9b126a652f0f9590ab432388cef9f089"),
        ("N077",stock_path,0xc148,"a237d1e69dbdd9aba80f2e4eb1affcc4649de3deb1de64fc847f58dcb80d23ad")]
    tests = []
    for name,path,rva,sha in probes:
        if name != "v5":
            if not path: continue
            data = path.read_bytes()
            need(digest(data)==sha,"unexpected GPI image")
            lab.drivers[name] = data
            base,_ = lab.load(name)
            lab.cfg[gpi] = base+rva
        for flag in [0,15,255]:
            lab.p(RAM+0x4000+0x5b99,flag,1)
            looked.clear(); read.clear(); observed.clear()
            status,rec = lab.collect(module,3)
            need(status==(NOT_FOUND if name=="v5" else 0) and rec[5:9]==(30,30,3 if flag==15 else 0,flag),
                 f"GPI route {name} {status:#x} {rec}")
            need(looked==names and read==list(range(65536,65544)) and observed==list(range(8)) and
                 rec[10:13]==(255,255,0xa7),f"clock calls {read} {observed} {rec}")
            tests.append(dict(provider=name,gate=flag,route_masks=list(rec[5:7]),enabled=rec[7],
                              id_mask=rec[10],status_mask=rec[11],fixture_enabled=rec[12]))
    lab.p(ctx+0x2d,8,1)
    read.clear()
    _,rec = lab.collect(module,3)
    need(rec[10:13]==(0,0,0) and not read,"empty clock ID accepted")
    return dict(cases=tests,empty_ids_ignored=True,firmware_gpi_started=False,dma_started=False,clock_names=names)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--image",type=Path,required=True)
    p.add_argument("--out",type=Path,required=True)
    p.add_argument("--database",type=Path,help="pinned reconstructed NP05J GB10 database")
    p.add_argument("--references",type=Path,help="extracted S073 S074 S144 N077 PEs from the comparison")
    a = p.parse_args()
    d,img = read_drivers(a.image)
    def ref(name): return a.references/name if a.references else None
    report = {"boot_sha256":digest(a.image.read_bytes()),"emulator":U.__version__,
              "native_pe_sha256":SOURCES,"hardware_tested":False,
              "scope":"Selected ARM64 functions, simulated Boot Services, clocks, DAL, PIL contexts and I2C callback. No physical I/O.",
              "db":database_calls(d,a.database) if a.database else None,
              "pil":verify_pil(d),"chip":verify_chip(d,img),
              "gpi":verify_gpi(d,img,ref("S073"),ref("N077")),
              "i2c":i2c_calls(d,ref("S074")),"spi":verify_spi(d,ref("S144"))}
    a.out.parent.mkdir(parents=True,exist_ok=True)
    a.out.write_text(json.dumps(report,indent=2)+"\n")
    print("ARM64 PASS",report["boot_sha256"],"db",report["db"]["checked"] if report["db"] else "skipped",
          "pil pairs",len(report["pil"]["pairs"]),"chip",len(report["chip"]),
          "gpi",len(report["gpi"]["cases"]),"i2c",report["i2c"]["cases"],"spi",report["spi"]["configurations"])


if __name__=="__main__":
    main()
