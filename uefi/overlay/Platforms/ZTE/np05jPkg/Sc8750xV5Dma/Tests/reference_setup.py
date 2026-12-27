#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Execute both stock ALLOC interrupt paths and compare with the packed GPI driver.
GSI, IRQ source, notifiers and register state are emulated. No physical access.
"""
from reference_gpi import Provider, IMAGES, HW
from dma_model import Bus, CTX, RAM, BS, CALLS, U, load_image, digest, need
from pathlib import Path
import gc
import json
import argparse

class Setup(Provider):
    def __init__(self,name,path):
        super().__init__(name,path)
        # The polling worker's three software queue pointers start equal.
        self.fifo=self.ctx+(0x370 if name=='S073' else 0x2d0)
        self.p(BS+0x160,CALLS+0x930)
        self.trap(CALLS+0x930,self.copy_event)
        for base in HW.values():
            def clear(uc,access,a,n,v,tag):
                if (a&0x3fff) in (0x30a0,0x30a4):
                    self.p(a-0x10,0,4)
                    self.p((a&~0x3fff)+0x3080,0,4)
            self.cpu.hook_add(U.UC_HOOK_MEM_WRITE,clear,begin=base,end=base+0x57fff)

    def copy_event(self):
        need(self.x(2)==16,'CopyMem length')
        self.write(self.x(0),self.bytes(self.x(1),16))
        return self.x(0)

    def allocate(self,w,slot,ch,se,proto):
        sc=self.name=='S073'
        m=HW[w]+0xc000+slot*0x4000
        self.write(self.h,bytes(0x200))
        self.write(m,bytes(0x4000))
        self.p(self.ready,1,1)
        self.p(self.base+(0x6118 if sc else 0x13608),self.ctx)
        for k in (0,8,16): self.p(self.fifo+k,RAM+0x18000)
        group=self.ctx+w*0xa8
        self.p(group+(4 if sc else 8),1,1)
        self.p(group+0xa0,1<<slot,2)
        self.p(group+0xa4,1<<slot,4)
        self.p(group+0x18,5,1)
        for j in range(1,5): self.p(group+0x20+8*j,self.h if j==slot else 0)
        self.p(self.h,slot,1)
        self.p(self.h+4,w,4)
        self.p(self.h+8,1,1)
        self.p(self.h+0x20,self.ctx)
        self.p(self.h+(0xb if sc else 0x11),se,1)
        self.p(self.h+(0x18 if sc else 0x1c),proto,4)
        self.p(self.h+(0x40 if sc else 0x38),CALLS+0x900)
        pending=self.h+self.ring+0x168
        self.p(pending,0,4)
        self.p(pending+8,0x8801)
        for j in range(3):
            r=self.h+self.ring+(0x140 if j==2 else j*32)
            self.p(r,0x110000+256*j)
            self.p(r+8,RAM+0x8000+j*0x800)
            self.p(r+16,0x110000+256*j)
            self.p(r+24,32 if j==2 else 16,1)
            self.p(r+28,0,4)
        # A valid completion for a just-allocated, empty ring.
        self.p(m+CTX[ch],1<<20,4)
        self.p(m+0x1010,0x110200,4)
        self.p(m+0x3080,2 if ch==2 else 1,4)
        self.p(m+(0x3094 if ch==2 else 0x3090),1<<(ch%2),4)
        self.accesses.clear()
        self.callbacks.clear()
        rc=self.call(self.base+self.entries['poll'],self.h,count=12000)
        need(rc==0 and self.callbacks==[(ch,33,65535,0,0,slot,1,0,0x8801)],'ALLOC callback')
        need(self.r(pending,4)==255,'pending ALLOC not retired')
        stores=[(a-m,v) for a,wr,v in self.accesses if wr]
        need(stores[0]==(0x30a4 if ch==2 else 0x30a0,1<<(ch%2)),'ALLOC ack')
        need(len(stores)==(12 if ch==2 else 13),'unexpected ALLOC write')
        if ch==2: need(stores[-2:]==[(0x2104,0),(0x2100,0x1103f0)],'event DB')
        return stores

def comparison(a):
    providers=[Setup(n,a.references) for n in IMAGES]
    inputs=load_image(a.image)
    rows=[]
    for uid,w,se,protocol in [(12,1,3,3),(5,1,5,3),(21,2,2,1)]:
        for slot in (1,2,3,4):
            lab=Bus(inputs,ready=1<<slot)
            rc,reply=lab.request(**(dict(kind='i2c',uid=uid,nt=2,nr=8,width=2) if w==1 else dict(loop=0)))
            need(rc==0 and reply['slot']==slot,'candidate transaction')
            lab.check_idle()
            writes=[(off,v) for group,index,off,v in lab.mmio_writes if group==w and index==slot]
            need(len(writes)==len(lab.mmio_writes),'other GPII touched')
            before_start=writes[:writes.index((0x3008,1<<24))]
            begin=[before_start.index(z) for z in ((0x3010,0),(0x3008,0),(0x3008,1))]
            need(begin==sorted(begin),'expected ER, TX, RX allocation order')
            for ch,start,end in zip((2,0,1),begin,begin[1:]+[len(before_start)]):
                # Both channels write the same W1C address. Isolate each ALLOC.
                packed=dict(before_start[start+1:end])
                s,n=[p.allocate(w,slot,ch,se,protocol) for p in providers]
                a1,a2=dict(s),dict(n)
                diff={o:a1[o]^a2[o] for o in a2 if a1[o]!=a2[o]}
                need(diff==({0x60+ch*128:0x1000} if ch!=2 else {}),'unexpected reference delta')
                # Last RMW value for each offset. Setup is synchronous in SC8.
                need(all(packed.get(o)==v for o,v in a2.items()),'mismatch with N077')
                rows.append(dict(port=uid,wrapper=w,slot=slot,engine=se,protocol=protocol,channel=ch,
                                 S073=s,N077=n,candidate=[[o,packed[o]] for o in a2],
                                 xor={hex(o):hex(v) for o,v in diff.items()},matches_N077=True))
            del lab
            gc.collect()
    return dict(scope='Offline AArch64. Injected successful ALLOC IRQ into each original poll slot. Compared final values at all registers written there, before first START in the new driver. No hardware.',
                image_sha256=digest(a.image.read_bytes()),references={n:t[0] for n,t in IMAGES.items()},
                reference_calls=2*len(rows),pairs=len(rows),differing_pairs=sum(bool(r['xor']) for r in rows),
                candidate_matches=sum(r['matches_N077'] for r in rows),rows=rows)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('references','image','out'): p.add_argument('--'+name,required=True,type=Path)
    a=p.parse_args()
    results=comparison(a)
    a.out.write_text(json.dumps(results,indent=2,sort_keys=True)+'\n')
    print('PASS ALLOC',results['reference_calls'],'calls',results['differing_pairs'],'differences',
          results['candidate_matches'],'candidate matches')
