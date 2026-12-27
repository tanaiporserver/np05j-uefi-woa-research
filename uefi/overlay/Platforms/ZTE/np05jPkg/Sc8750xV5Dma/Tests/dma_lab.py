#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""UEFI and register fixtures for offline AArch64 execution only."""
from native_calls import *
import os
HAL = '54B6D3B4-5D33-4F91-8600-6C41D5DEB19A'
SMMU = 0x15000000
VA = 0x110000
POOL = 0xb9500000
PAGES = 0xbe000000

class Firmware(Lab):
    def __init__(self,drivers,verbose=False):
        super().__init__(drivers)
        self.verbose=verbose
        self.pool,self.pages=POOL,PAGES
        self.live,self.blocks={},{}
        self.track,self.smmu,self.events=[],[],{}
        self.delay=0
        self.cpu.mem_map(POOL,0x400000,RW)
        self.cpu.mem_map(PAGES,0x400000,RW)
        self.cpu.mem_map(SMMU,0x1000000,RW)
        self.p(SMMU+0x20,0x78001e40,4) # nonzero stream entries
        self.p(SMMU+0x24,0x60000840,4)
        def mmu(uc,access,a,size,v,data):
            self.smmu.append((a-SMMU,access==U.UC_MEM_WRITE,v))
        self.cpu.hook_add(U.UC_HOOK_MEM_READ|U.UC_HOOK_MEM_WRITE,mmu,begin=SMMU,end=SMMU+0xffffff)
        def bad(uc,access,a,size,v,tag):
            print(f'unmapped {access} {a:#x} pc={uc.reg_read(A.UC_ARM64_REG_PC):#x} lr={self.x(30):#x}')
            return False
        self.cpu.hook_add(U.UC_HOOK_MEM_UNMAPPED,bad)
        for offset,func in [(0x28,self.alloc_pages),(0x30,self.free_pages),
                     (0x40,self.alloc_pool),(0x48,self.free_pool),(0x50,self.create_event),
                     (0x68,lambda:0),(0x70,lambda:0),(0xf8,self.stall),(0x170,self.create_event)]:
            self.p(BS+offset,CALLS+offset)
            self.trap(CALLS+offset,func)
        self.cpu.mem_map(0x81a00000,0x40000,RW) # absent XBL override by default
    def raise_tpl(self):
        old=self.tpl[-1] if self.tpl else 4
        need(self.x(0)>=old and self.x(0) in (8,16,31),'TPL raise')
        self.tpl.append(self.x(0))
        return old
    def lower_tpl(self):
        self.tpl.pop()
        need(self.x(0)==(self.tpl[-1] if self.tpl else 4),'TPL restore')
        return 0
    def install(self,multi):
        if multi and not self.x(3):
            ident=guid(self.bytes(self.x(1),16))
            need(ident not in self.cfg and self.x(2),'duplicate protocol')
            self.cfg[ident]=self.installed[ident]=self.x(2)
            return 0
        return super().install(multi)
    def alloc_pool(self):
        n=self.x(1)
        ptr=self.pool
        self.pool+=(n+63)&~63
        need(0<n and self.pool<=POOL+0x400000,'pool allocation size')
        self.live[ptr]=n
        self.p(self.x(2),ptr)
        return 0
    def free_pool(self):
        self.live.pop(self.x(0))
        return 0
    def alloc_pages(self):
        n,ptr=self.x(2),self.pages
        need(0<n<=256 and self.x(0) in (0,1),'page allocation')
        self.pages+=n*4096
        need(self.pages<=PAGES+0x400000,'fixture pages exhausted')
        if self.x(0)==1: need(self.pages-1<=self.r(self.x(3)),'max address')
        self.blocks[ptr]=[n,self.x(1)]
        self.p(self.x(3),ptr)
        return 0
    def free_pages(self):
        size,kind=self.blocks.pop(self.x(0))
        need(self.x(1)==size,'free size')
        return 0
    def create_event(self):
        i=len(self.events)+1
        self.events[i]=(self.x(2),self.x(3))
        self.p(self.x(5 if self.x(30) and self.cpu.reg_read(A.UC_ARM64_REG_PC)==CALLS+0x170 else 4),i)
        return 0
    def stall(self):
        need(self.x(0)<=100000,'unbounded stall')
        self.delay+=self.x(0)
        return 0
    def boot_hal(self):
        need(digest(self.drivers['V092'])=='a4bf55a1bd1d436eee7fa65435e3fd513df4fd504af43b36a09b234140712e7c','V092 identity')
        base,entry=self.load('V092')
        need(self.call(entry,0x71,SYS,count=3000000)==0 and HAL in self.cfg,'V092 entry')
        self.call(self.r(self.cfg[HAL]+8),RAM)
        self.fp=self.r(RAM)
        need(self.fp==base+0x6000,'HAL vtable')
        return base
    def hal(self,slot,*args):
        k=len(self.smmu)
        rc=self.call(self.r(self.fp+8*slot),*args,count=1800000)
        self.track.append((slot,rc,len(self.smmu)-k))
        if self.verbose:
            print(f'HAL {slot} => {rc}, mmio {len(self.smmu)-k}',self.smmu[-3:] if k!=len(self.smmu) else [])
        return rc

if __name__=='__main__':
    l=Firmware({'V092':Path(os.environ['PE'],'V092').read_bytes()},True)
    b=l.boot_hal()
    print('V092',hex(b),l.live)
    l.write(RAM+256,b'QUP1_GPI\0')
    l.hal(0,RAM+8)
    d=l.r(RAM+8)
    l.hal(10,RAM+16,VA,4096)
    t=l.r(RAM+16)
    print('space',hex(t),hex(d),l.blocks)
    l.hal(12,t,VA,0xb9200000,1,0x30)
    l.hal(14,RAM+32,t)
    print('translated',l.bytes(RAM+32,48).hex())
    l.hal(4,d,RAM+32)
    l.hal(2,d,RAM+256,0,0)
    l.hal(5,d)
    l.hal(3,d,RAM+256,0,0)
    l.hal(1,d)
    l.hal(13,t,VA,1)
    l.hal(11,t)
    print(l.live,l.blocks)
