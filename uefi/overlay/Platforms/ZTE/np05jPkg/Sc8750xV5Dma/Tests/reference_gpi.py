#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Exercise original UEFI GPI providers in an isolated AArch64 CPU.
Only synthetic GSI registers, ring pointers and handles are visible.
"""
from pathlib import Path
import argparse, json, struct
from native_calls import Lab, U, RAM, RW, BS, CALLS, digest, need

IMAGES = {
    'S073': ('5453bf406a1328abe62e682010be771c9b126a652f0f9590ab432388cef9f089',
             0x60c8,0x8000,0x348,0x364,0x48,0x88,
             (0x2a44,0x2e38,0x2ff0,0x30e4,0x31e0,0x33d4,0x35a0,0x35bc)),
    'N077': ('a237d1e69dbdd9aba80f2e4eb1affcc4649de3deb1de64fc847f58dcb80d23ad',
             0xc148,0xc3a8,0x2a0,0x2bc,0x40,0x80,
             (0x1528,0x1540,0x1558,0x1570,0x1588,0x15a0,0x15b8,0x15d0)),
}
HW = {1:0xa04000,2:0x804000}
API = ('register','save','status','poll','command','transfer','deregister','active')

class Provider(Lab):
    def __init__(self,name,path):
        sha,idx,ctx,ready,width,ring,users,slots = IMAGES[name]
        data = (path/name).read_bytes()
        need(digest(data)==sha, 'wrong reference '+name)
        super().__init__({name:data})
        self.name = name
        base,_ = self.load(name)
        self.base = base
        self.ctx = base + ctx
        self.ready = self.ctx + ready
        self.ring, self.users = ring, users
        self.entries = dict(zip(API,slots))
        need(self.r(base+idx)==0x10002 and [self.r(base+idx+8+j*8)-base for j in range(8)]==list(slots),
             name+' changed GPI vtable')
        self.accesses=[]
        for w,mmio in HW.items():
            self.cpu.mem_map(mmio,0x58000,RW)
            def touch(uc,access,address,size,value,tag):
                need(size==4,'unexpected register access')
                self.accesses.append((address,access==U.UC_MEM_WRITE,value))
            self.cpu.hook_add(U.UC_HOOK_MEM_READ|U.UC_HOOK_MEM_WRITE,touch,begin=mmio,end=mmio+0x57fff)
            self.p(self.ctx + w*0xa8 + 16,mmio)
        self.p(self.ctx + width,1,1)
        if name == 'N077':
            self.trap(base+0x1d3c,lambda:0) # diagnostic formatter only, no status handling
        self.h = RAM + 0x2000
        self.req = RAM + 0x3000
        self.p(self.h+0x20,self.ctx)
        self.p(self.req,self.h)

        self.callbacks=[]
        self.trap(CALLS+0x900,self.completion)
        if name=='N077':
            self.p(base+0xc308,BS)
            self.p(BS+0x168,CALLS+0x920)
            self.trap(CALLS+0x920,self.set_mem)
        def clear(uc,access,addr,n,value,tag):
            if (addr&0x3fff)==0x30c0:
                self.p(addr-0x40,0,4)
                self.p(addr-0x10,0,4)
        for mmio in HW.values():
            self.cpu.hook_add(U.UC_HOOK_MEM_WRITE,clear,begin=mmio,end=mmio+0x57fff)

    def completion(self):
        self.callbacks.append(struct.unpack('<8IQ',self.bytes(self.x(0),40)))
        return 0

    def set_mem(self):
        need(self.x(1)==40 and self.x(2)==0,'unexpected SetMem')
        self.write(self.x(0),bytes(40))
        return self.x(0)

    def poll_event(self,w,i,ch,position,code,count,flags):
        sc=self.name=='S073'
        group=self.ctx+w*0xa8
        m=HW[w]+0xc000+i*0x4000
        self.p(self.ready,1,1)
        self.p(self.base+(0x6118 if sc else 0x13608),self.ctx)
        self.p(group+(4 if sc else 8),1,1)
        self.p(group+0xa0,1<<i,2)
        self.p(group+0xa4,1<<i,4)
        self.p(group+0x18,5,1)
        for j in range(1,5):
            self.p(group+0x20+8*j,self.h if j==i else 0)
        self.p(self.h,i,1)
        self.p(self.h+4,w,4)
        self.p(self.h+8,1,1)
        self.p(self.h+0x38,CALLS+0x900)
        self.p(self.h+self.ring+32*ch,0x110000+256*ch)
        self.p(self.h+self.ring+32*ch+24,16,1)
        cookie=0x54580000+(ch<<8)+position
        self.p(self.h+self.users+128*ch+8*position,cookie)
        ring=self.h+self.ring+0x140
        v=RAM+0x9000
        self.p(ring,0x110200)
        self.p(ring+8,v)
        self.p(ring+16,0x110200)
        self.p(ring+24,32,1)
        self.p(ring+28,1,4)
        event=(0x110000+256*ch+position*16,0,count|(code<<24),0x220000|(ch<<24)|flags)
        self.write(v,struct.pack('<4I',*event))
        self.p(m+0x1010,0x110210,4)
        self.p(m+0x3080,8,4)
        self.p(m+0x30b0,1,4)
        self.callbacks.clear()
        self.accesses.clear()
        rc=self.call(self.base+self.entries['poll'],self.h,count=6000)
        writes=[(a-m,x) for a,t,x in self.accesses if t]
        expected=[(0x30c0,0xffffffff),(0x2104,0),(0x2100,0x110200)]
        if sc: expected=[(0x30b8,0),*expected,(0x30b8,0xffffffff)]
        need(writes==expected and rc==0 and self.r(ring+16)==0x110210,'incomplete event acknowledge')
        need(self.callbacks==[(ch,34,code,flags,count,position if sc else 0,0,0,cookie)],
             'callback record '+str(self.callbacks))
        return dict(image=self.name,wrapper=w,slot=i,channel=ch,element=position,
                    event=event,callback=self.callbacks[0],stores=writes)

    def command(self,w,i,ch,state,op,pending=255,hw=None):
        base=HW[w]+0xc000+0x4000*i
        target=self.h+self.ring+(0x140 if ch==2 else 32*ch)+28
        pend=self.h+self.ring+0x168
        self.p(self.ready,1,1)
        self.p(self.ctx+w*0xa8+0xa0,1<<i,2)
        self.p(self.h,i,1)
        self.p(self.h+4,w,4)
        self.p(target,state,4)
        self.p(pend,pending,4)
        self.p(base+(0x1000 if ch==2 else 128*ch),(state if hw is None else hw)<<20,4)
        self.accesses.clear()
        rc=self.call(self.base+self.entries['command'],self.h,ch,op,0,0x408)
        writes=[(a,v) for a,write,v in self.accesses if write]
        if not rc:
            addr=base+(0x3010 if ch==2 else 0x3008)
            need(writes==[(addr,(op<<24)|(ch%2))] and self.r(pend,4)==op,
                 f'{self.name} command {ch=} {state=} {op=} {writes=} {rc=}')
        else: need(not writes and self.r(pend,4)==pending,'rejected command posted')
        return dict(image=self.name,wrapper=w,slot=i,channel=ch,sw_state=state,
                    hw_state=state if hw is None else hw,opcode=op,pending=pending,rc=rc,
                    stores=[[hex(a),hex(v)] for a,v in writes])

    def trial(self,w,i,ch,case,state=2,wp=0,rp=0,num=3,skew=0,ready=1,active=1):
        m = HW[w]+0xc000+0x4000*i
        r = m+ch*0x80
        target = self.h+self.ring+ch*0x20
        self.p(self.ready,ready,1)
        self.p(self.ctx+w*0xa8+0xa0,active<<i,2)
        self.p(self.h,i,1)
        self.p(self.h+4,w,4)
        bus,virt = 0x101000+ch*256,RAM+0x8000+ch*256
        self.p(target,bus)
        self.p(target+8,virt)
        self.p(target+24,16,1)
        self.p(target+28,state,4)
        self.p(r,state<<20,4)
        self.p(r+16,bus+rp*16)
        self.p(r+24,bus+wp*16)
        self.p(self.req+8,ch,4)
        self.p(self.req+16,virt+wp*16+skew)
        self.p(self.req+24,num,4)
        self.p(self.req+32,0xd005)
        cookie = self.h+self.users+128*ch
        self.write(cookie,bytes(128))
        self.accesses.clear()
        rc=self.call(self.base+self.entries['transfer'],self.req)
        writes = [(a,v) for a,x,v in self.accesses if x]
        if rc == 0:
            db = m+0x2000+8*ch
            need(writes==[(db+4,0),(db,bus+((wp+num)%16)*16)],f'{self.name} {case} {writes}')
            need(all(self.r(cookie+8*j)==(0xd005 if (j-wp)%16<num else 0) for j in range(16)),'cookie error')
        else:
            need(not writes and not any(self.bytes(cookie,128)),'failed request posted')
        return dict(image=self.name,wrapper=w,slot=i,channel=ch,fixture=case,rc=rc,
                    state=state,wp=wp,rp=rp,count=num,regs=[hex(a-m) for a,x,v in self.accesses if not x],
                    stores=[[hex(a),hex(v)] for a,v in writes])

def commands(images):
    rows=[]
    states=(0,1,2,3,4,15)
    for w in HW:
        for slot in (1,2,3,4):
            for ch in (0,1,2):
                for op in (0,1,2,9,10):
                    for state in states:
                        for pending in (255,1):
                            pair=[q.command(w,slot,ch,state,op,pending) for q in images]
                            for r in pair:
                                extended=(r['image']=='S073' and op==9 and ch!=2)
                                valid={0:(0,),1:(1,3,4),2:(2,3,4,15),
                                       9:(3,4,15) if extended else (3,),10:(1,)}
                                ok=(ch!=2 or op in (0,10)) and state in valid[op] and (pending==255 or extended)
                                need(r['rc']==int(not ok),'command gate '+str(r))
                            if not pair[1]['rc']:
                                need(pair[1]['stores']==pair[0]['stores'],'command write differs')
                            rows.extend(pair)
                if ch==2: continue
                for state,hw in ((2,4),(2,15),(3,2),(15,2),(4,3)):
                    pair=[q.command(w,slot,ch,state,9,255,hw) for q in images]
                    need([r['rc'] for r in pair]==[int(state!=3 and hw not in (4,15)),int(state!=3)],
                         'hardware/software state distinction')
                    rows.extend(pair)
    return dict(cases=len(rows),accepted={q.name:sum(r['image']==q.name and not r['rc'] for r in rows)
                                         for q in images},
                differing_pairs=sum(a['rc']!=b['rc'] for a,b in zip(rows[::2],rows[1::2])),rows=rows)

def completions(images):
    # Check the 40-byte callback and event doorbell of each real binary.
    # The event source is injected in the emulated device. The MMIO model
    # only clears IEOB on W1C. Decoding and callback dispatch are native.
    rows=[]
    for w in HW:
        for slot in (1,2,3,4):
            for ch in (0,1):
                checks=[(0,2,1,0),(0,2,32,0),(0,2,512,0),(0,2,7,0x42)]
                if not ch: checks.extend([(0,4,0,0),(1,4,0,0),(2,2,32,0),(2,2,2,0x80)])
                for vals in checks:
                    for q in images: rows.append(q.poll_event(w,slot,ch,*vals))
    return dict(cases=len(rows),rows=rows)

def check(ref):
    images=[Provider(n,ref) for n in IMAGES]
    rows=[]
    tests = dict(running={}, empty=dict(num=0),wrap=dict(wp=14,rp=10,num=4),
                 full=dict(wp=15,rp=0,num=1),offset=dict(skew=16),disabled=dict(state=0),
                 allocated=dict(state=1),stopped=dict(state=3),not_ready=dict(ready=0),
                 inactive=dict(active=0),one_left=dict(num=15))
    for w in HW:
        for i in range(1,5):
            for ch in (0,1):
                for case,args in tests.items():
                    pair=[obj.trial(w,i,ch,case,**args) for obj in images]
                    rows.extend(pair)
                    rc=[r['rc'] for r in pair]
                    expected = {'running':[0,0],'one_left':[0,0],'wrap':[0,0],'not_ready':[3,3],
                                'inactive':[3,3],'offset':[5,5],'stopped':[0,1]}.get(case,[1,1])
                    need(rc==expected, f'{case} status mismatch {rc}')
                    if case!='stopped': need(pair[0]['stores']==pair[1]['stores'],'different doorbell')
                    if w==1 and i==1 and ch==0: print(case,rc)
                    need(all(bool(r['stores'])==(r['rc']==0) for r in pair),'doorbell')
    return dict(unicorn=U.__version__,command=commands(images),events=completions(images),scope='Original GPI 1.2 command, transfer and polling slots, relocated synthetic provider state, virtual MMIO. No DMA engine, firmware loading, board execution or UEFI dispatch.',
                hardware_tested=False,modules={p.name:{'sha256':IMAGES[p.name][0],
                'slots':{k:hex(v) for k,v in p.entries.items()}} for p in images},cases=len(rows),rows=rows)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--references',type=Path,required=True)
    p.add_argument('--out',type=Path,required=True)
    args=p.parse_args()
    result=check(args.references)
    args.out.write_text(json.dumps(result,indent=2)+'\n')
    print(result['cases'],'reference transfers,',result['command']['cases'],'commands,',
          result['events']['cases'],'event polls')
