#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Compare boot-provided SE programs with NP05J 11.0.17 and run mixed native clients.
All registers are emulator memory. This test neither transfers a firmware file to the
device nor attempts to emulate authentication or update the GSI controller.
"""
from dma_native import NativeBus, SER, need, load_image, digest, argparse, U, Path, json, struct

STOCK="7f228618f10cc72ecb4aff5e6a40302c4f2aacdb826dd6a7f3d8ca19956c57ad"


def read_programs(fw,drivers):
    need(digest(fw)==STOCK and fw[:6]==b"\x7fELF\x01\x01","NP05J stock qupfw.img")
    begin=struct.unpack_from("<I",fw,28)[0]
    size,n=struct.unpack_from("<HH",fw,42)
    need(size==32 and n==14,"ELF program table")
    programs={}
    overview=[]
    for i in range(n):
        kind,off,va,pa,length,mem,flags,alignment=struct.unpack_from("<8I",fw,begin+i*size)
        if kind!=1: continue
        p=fw[off:off+length]
        need(len(p)==length and length>=28,"truncated program")
        row=dict(index=i,file_offset=hex(off),size=length,sha256=digest(p),kind=p[:4].decode("ascii"))
        overview.append(row)
        if p[:4]==b'QSI ': continue
        magic,v,hw,protocol,revision,cv,nw,f,nc,idx,val=struct.unpack_from("<4sII8H",p)
        need(magic==b'SEFW' and v==1 and hw==0x40000000 and protocol not in programs,"SEFW tag")
        row.update(protocol=protocol,revision=hex(revision),config_version=cv,words=nw,config_count=nc)
        if protocol not in (1,3): continue
        need(f==28 and f+nw*4==val and val+nc*4==idx and idx+nc==length,"SEFW layout")
        top=0xc87c if protocol==1 else 0xc1a8
        for name in ('V029','V059'):
            need(drivers[name].count(p)==1 and drivers[name][top:top+length]==p,"stock program mismatch "+name)
        row['location_in_both_providers']=hex(top)
        raw=p[f:val]
        config=[(0x100+4*k,struct.unpack_from("<I",p,val+4*j)[0]) for j,k in enumerate(p[idx:])]
        row['program_sha256']=digest(raw)
        row['config_sha256']=digest(p[val:])
        programs[protocol]=(raw,config,(protocol<<8)|(revision&255))
    need(set(programs)=={1,3},"missing required QUP program")
    return programs,overview


def mixed(inputs,sec,tree,programs):
    lab=NativeBus(inputs,sec,tree,clock_mask=0x92)
    # The firmware loader writes the RW revision register. Hardware mirrors
    # it in the RO register and exposes DMA_IF_EN. No data is injected into
    # the programming region. The actual provider must write every word.
    def mirror(cpu,access,addr,n,value,base):
        if addr==base+0x1000: lab.p(base+0x68,value&65535,4)
        if addr==base+0x2004: lab.p(base+0xe20,value&1,4)
    for b in SER.values():
        lab.p(b+0x68,0xff00,4)
        lab.p(b+0xe20,0,4)
        lab.p(b+0xe28,0x80000,4)
        lab.cpu.hook_add(U.UC_HOOK_MEM_WRITE,mirror,b,b,b+0x3fff)
    records=[]
    for j,inst in enumerate((14,21,16,21,14,16)):
        start=len(lab.io)
        base=SER[inst]
        spi=inst==21
        row={}
        raw,config,revision=programs[1 if spi else 3]
        t,r=((47,47) if spi else (2,13))
        args=dict(loop=0,mode=2) if spi else dict(kind='i2c',uid=12 if inst==14 else 5,width=2)
        rc,d=lab.request(nt=t,nr=r,**args)
        need(rc==0 and d['tx']==t and d['rx']==r and d['se_version']==revision,"cold transfer")
        need(lab.native[-2:]==[['open',inst,0],['close','opaque',0]],"provider lifetime")
        need(not lab.native_dal and lab.enabled==lab.initial and not lab.blocks and lab.live==lab.hal_baseline,
             "client resource leak")
        need(all(lab.r(a,2)==lab.r(b,2)==dep for a,b,dep in lab.cells),"unbalanced clock references")
        writes=[(o,v) for k,o,v in lab.io[start:]]
        need(all(k==inst for k,o,v in lab.io[start:]),"crossed serial engines")
        need(lab.bytes(base+0x1010,len(raw))==raw,"GENI program RAM differs from stock")
        count=sum(o==0x1000 for o,_ in writes)
        if j<3:
            need(count==1 and (0x2004,1) in writes,"cold loader not executed")
            need(any(writes[k:k+len(config)]==config for k in range(len(writes))),"register sequence mismatch")
        else:
            need(count==0 and all(o<0x1000 for o,_ in writes),"warm request reloaded the SE")
        row.update(instance=inst,program_sha256=digest(raw),config_writes_checked=len(config) if count else 0,
                   program_loads=count,writes=len(writes),gsi=lab.logs[-1],result=d)
        records.append(row)
    return records

def main():
    ap=argparse.ArgumentParser()
    for key in ('image','sec','tree','firmware','out'): ap.add_argument('--'+key,type=Path,required=True)
    a=ap.parse_args()
    inputs=load_image(a.image)
    sec,tree=a.sec.read_bytes(),a.tree.read_bytes()
    programs,overview=read_programs(a.firmware.read_bytes(),inputs[0])
    cases=mixed(inputs,sec,tree,programs)
    data=dict(boot_sha256=digest(a.image.read_bytes()),stock_qupfw=STOCK,sec=digest(sec),tree=digest(tree),
              segments=overview,mixed=cases,
              scope="Offline. V029 and V059 program the modeled engines using their own embedded firmware. Payload peripherals and RO register effects are simulated. Stock QSI is identified only. No boot, flashing or external I/O.")
    a.out.write_text(json.dumps(data,indent=2,sort_keys=True)+'\n')
    print("PASS SEFW",len(programs),"programs, mixed",len(cases),"requests")

if __name__=="__main__": main()
