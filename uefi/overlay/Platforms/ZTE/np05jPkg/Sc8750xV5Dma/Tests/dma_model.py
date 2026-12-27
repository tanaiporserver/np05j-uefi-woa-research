#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Offline device fixture. Runs the SC8 bus PEs and original v5 V092 from boot.img.
Only guest RAM is addressable. No host hardware or peripheral I/O. DMA data moves
through the page tables built by V092 and through modeled GENI endpoints.
"""
from dma_lab import *

DTB = '0389B776-625F-11EB-83BE-C741A913DE34'
DMA = 'BDD89560-7C9C-51A7-9A02-24F32A028590'
NATIVE = '569EA0DE-B557-4043-84CF-01103FE516E5'
HAL_SHA = 'a4bf55a1bd1d436eee7fa65435e3fd513df4fd504af43b36a09b234140712e7c'
GSI = {1:0xa04000,2:0x804000}
SID = {1:0xb6,2:0x436}
SER = {14:0xa8c000,16:0xa94000,21:0x888000}
CTX = [0,0x80,0x1000]
OFFS = [0x3088,0x3098,0x309c,0x30b8,0x3108,0x3120,0x3180,0x3188,0x318c,0x3190,0x3400,0x3404]
RESULT, DESC, DEV, SEND, DEST = (RAM+x for x in (0xc000,0xc100,0xc200,0xd000,0xe000))
STRUCT = struct.Struct('<4I')
DONE = 27
# Faults that can be reported independently of the GPI event code.
STUCK_CONFIG = {'i2c_filter_locked':0x234,'i2c_delay_locked':0x274,
                'spi_dummy_locked':0x27c,'spi_rx_granularity_locked':0x2c0}

SERIAL_ERRORS = {
    'i2c_nack': (0x610,1<<10),'i2c_protocol': (0x610,1<<12),'i2c_arb': (0x610,1<<13),
    'i2c_tx_nack': (0xc40,1<<6),'i2c_rx_protocol': (0xd40,1<<8),'i2c_rx_arb': (0xd40,1<<9),
    'dma_tx_failed': (0xc40,1<<15),'dma_rx_failed': (0xd40,1<<15),
    'dma_tx_cancel': (0xc40,1<<14),'dma_rx_cancel': (0xd40,1<<14),
    'se_watchdog': (0x610,1<<17),'se_sub_failed': (0x640,1<<3),'se_sub_rx': (0x640,1<<25)
}

def load_image(file):
    drivers,image = read_drivers(file)
    drivers['V092'], = [s for f in image['records'] if f.kind != 240 for t,s in f.sections()
                        if t==16 and digest(s)==HAL_SHA]
    dsdt, = [s for f in image['records'] if f.details()['name']=='AcpiTables'
             for t,s in f.sections() if t==25 and s[:4]==b'DSDT']
    need(len(dsdt)==25952 and sum(dsdt)%256==0,'packaged DSDT')
    return drivers,dsdt

class Bus(Firmware):
    def __init__(self,inputs,fault='',ready=0x1e,clocks=0x92):
        drivers,self.dsdt = inputs
        super().__init__(drivers)
        self.fault=fault
        self.mmio_writes,self.doors,self.commands,self.logs,self.native=[],[],[],[],[]
        self.fetches,self.rings,self.io,self.leases=[],{},[],set()
        self.masks,self.pads,self.armed={},{},{}
        self.enabled,self.initial=clocks,clocks
        self.frequency = 19200000
        self.clock_ops=[]
        self.exit=None
        self.attached=0
        self.defer=None
        self.write(RAM+0x4000,self.dsdt)
        self.write(VIEW,struct.pack('<QQIIQ',RAM+0x4000,len(self.dsdt),255,255,8))
        self.boot_hal()
        self.hal_baseline = dict(self.live)
        self.wire_services()
        self.gpi = self.activate('Gpi',73)
        self.i2c = self.activate('I2c',74)
        self.spi = self.activate('Spi',144)
        need(self.r(self.cfg[DMA],4)==0x10000 and self.r(self.cfg[DMA]+4,4)==16,'private protocol')
        need(len(self.events)==2,'V092 and SC8 events installed')
        self.exit, = [e for e in self.events.values() if e[0]>=self.regions['Np05jScGpiDxe'][0]]
        for w,base in GSI.items():
            for index in range(1,5):
                a=base+0xc000+index*0x4000
                self.cpu.mem_map(a,0x4000,RW)
                self.p(a+0x3000,(ready>>index)&1,4)
                for off in OFFS:
                    self.p(a+off,(0xd0+index) if off==0x3088 else (off%7),4)
                self.masks[a]=[self.r(a+o,4) for o in OFFS]
                self.cpu.hook_add(U.UC_HOOK_MEM_WRITE,self.mmio,(w,index,a),a,a+0x3fff)
        for inst,base in SER.items():
            self.cpu.mem_map(base,0x4000,RW)
            for off,value in [(0x24,0x7f),(0x68,0x0104 if inst==21 else 0x030a),
                              (0xe1c,15),(0xe20,1),(0x614,0x4c00000f),(0x260,0x5a),(0x7c,0xf),(0x278,8)]:
                self.p(base+off,value,4)
            self.pads[inst]=self.bytes(base,0x1000)
            self.cpu.hook_add(U.UC_HOOK_MEM_WRITE,self.serial,(inst,base),base,base+0x3fff)
        def check_writer(uc,access,a,n,v,tag):
            pc=uc.reg_read(A.UC_ARM64_REG_PC)
            need(self.regions['V092'][0]<=pc<self.regions['V092'][0]+0xa000,'SMMU write outside V092')
        self.cpu.hook_add(U.UC_HOOK_MEM_WRITE,check_writer,begin=SMMU,end=SMMU+0xffffff)
        if fault=='busy': self.p(GSI[1]+0x1c000+0x80,2<<20,4)
        if fault=='dirty': self.p(GSI[1]+0x10000+0x3090,1,4)
        if fault=='exact': self.p(SMMU+0x828,0x800000b6,4)
        if fault=='masked': self.p(SMMU+0x82c,0x800f00b0,4)
        if fault=='unknown_smmu': self.p(SMMU,1,4)
        if fault=='no_smmu': self.cfg.pop(HAL)
        if fault=='bad_dsdt': self.p(RAM+0x4000+0x5b99,0xe1,1)
        if fault=='unknown_chip': self.cfg.pop(CHIP)
        if fault=='bad_native': self.p(self.cfg[SPI],0x10001)
        if fault=='gpi_owner':
            self.cfg[NATIVE]=RAM+0xb000
            self.p(RAM+0xb000,0x10002)
            for j in range(8): self.p(RAM+0xb008+8*j,CALLS+0x950)
        if fault=='no_spi': self.p(SER[21]+0x68,0x0301,4)
        if fault=='dma_if_off': self.p(SER[21]+0xe20,0,4)
        if fault=='wrong_se': self.p(SER[21]+0x68,0x0201,4)
        if fault=='active_spi': self.p(SER[21]+0x40,1,4)
        if fault=='other_dma': self.p(SER[21]+0xe18,15,4)
        if fault=='low_clock': self.frequency=200000
        if fault in ('change_rate','bad_rate'): self.frequency=50000000
        self.base_rate=self.frequency
        for i,base in SER.items(): self.pads[i]=self.bytes(base,0x1000)
        self.smr_before=self.bytes(SMMU+0x800,0x200)
        self.smmu.clear()

    def wire_dt(self):
        # Fast fixture for fault injection. dma_native.py replaces this with
        # N001's actual SEC table and the XB01 device-tree image.
        dt=RAM+0xae00
        if self.fault=='no_dtb': return
        self.cfg[DTB]=dt
        self.p(dt,0x10003)
        nodes={}
        for w,serial,n in [(0,0x980000,10),(1,0xa80000,8),(2,0x880000,8)]:
            root=f'/soc/TOP_QUP_{w}'
            nodes[root]={'qup_id':le(w,1),'num_se':le(8 if self.fault=='wrong_count' else n,1),
                         'core_base_addr':le(serial-0x80000,4),'common_base_addr':le(serial+0x40000,4),
                         'se_wrapper_base_addr':le(serial,4),'status':b'okay\0'}
            for j in ((3,5) if w==1 else (2,)):
                nodes[root+f'/TOP_QUP_{w}_SE_{j}']={
                    'se_index':le(j,1),'core_offset':le((j+(self.fault=='wrong_offset'))*0x4000,4),
                    'SE_EXCLUSIVE':le(1,1),'FIFO_MODE':le(1,1),'gpi_index':le(255,1),'i2c_hub':le(0,1),
                    'protocol_supported':le(14,1),'status':b'okay\0',
                    'se_clock':(f'gcc_qupv3_wrap{w}_s{j}_clk' if self.fault!='wrong_name' else 'bad').encode()+b'\0'}
        def lookup(k):
            def func():
                name=self.bytes(self.x(1),64).split(b'\0')[0].decode()
                if k==0x30:
                    need(name in nodes,'unexpected DT path '+name)
                    self.p(self.x(0),0x1100000)
                    self.p(self.x(0)+8,list(nodes).index(name),4)
                    return 0
                value=list(nodes.values())[self.r(self.x(0)+8,4)][name]
                if k==0x90: self.p(self.x(2),len(value),4)
                else:
                    need(len(value)=={0xa0:4,0xc8:1,0x98:self.x(3)}[k],'wrong DtbExtn read')
                    self.write(self.x(2),value)
                return 0
            return func
        for k in [0x30,0x90,0x98,0xa0,0xc8]:
            self.p(dt+k,CALLS+0xf00+k)
            self.trap(CALLS+0xf00+k,lookup(k))

    def wire_services(self):
        self.wire_dt()
        # These are the original protocol wrappers and clock name parser. Mock
        # DAL electrical activity, clock object graph and the native open/close
        # boundary. Any attempt to call the old FIFO transfer fails this test.
        v,_=self.load('V025')
        self.cfg[CHIP]=v+0xa0e0
        self.p(v+0xa318,RAM+0x100)
        self.p(RAM+0x108,RAM+0x200)
        self.p(RAM+0x258,CALLS+0x300)
        def chip():
            self.p(self.x(1),617 if self.fault=='wrong_chip' else 639,4)
            return 0
        self.trap(CALLS+0x300,chip)
        v,_=self.load('V047')
        self.cfg[CLOCK]=v+0x24148
        ctx,proxy,group,items,clocks = [RAM+x for x in (0x400,0x1000,0x1400,0x1500,0x1800)]
        self.p(v+0x3b7d8,ctx)
        self.p(v+0x3af80,proxy)
        self.p(ctx,items)
        self.p(ctx+8,1,4)
        self.p(items,group)
        self.p(group+0x38,clocks)
        names=[n for w in [1,2] for n in (f'gcc_qupv3_wrap_{w}_m_ahb_clk',f'gcc_qupv3_wrap_{w}_s_ahb_clk',
                    f'gcc_qupv3_wrap{w}_core_clk',f'gcc_qupv3_wrap{w}_core_2x_clk')]
        names+=['gcc_qupv3_wrap1_s3_clk','gcc_qupv3_wrap1_s5_clk','gcc_qupv3_wrap2_s2_clk']
        self.p(group+0x40,len(names),4)
        for i,name in enumerate(names):
            addr,ptr=RAM+0x2000+i*128,clocks+i*0x70
            self.write(addr,name.encode()+b'\0')
            self.p(ptr,addr)
            self.p(ptr+0x58,addr+64)
            self.p(addr+72,proxy)
        def dal(op):
            def fn():
                i=self.x(1)-65536
                need(self.x(0)==proxy and 0<=i<len(names),'DAL id')
                bit=1<<i
                self.clock_ops.append([op,i])
                if getattr(self,'in_native',False) and op in ('enable','disable'):
                    # V029/V059 go through the original V047 public entry too.
                    # Count these calls separately to test shared-vote handling.
                    self.native_votes.append([op,i])
                    return None if self.vote_model=='counted' else 0
                if getattr(self,'vote_model',None)=='counted' and op in ('enable','disable','enabled','on'):
                    return None
                if op=='enable':
                    need(not (self.enabled&bit),'duplicate vote')
                    if self.fault=='fail_clock' and i==0: return 0xffffffff
                    self.enabled |= bit
                elif op=='disable':
                    need((self.enabled & bit) and not (self.initial & bit),'unowned disable')
                    if self.fault=='stuck_clock': return 0xffffffff
                    self.enabled &= ~bit
                elif op in ('enabled','on'):
                    on=bool(self.enabled&bit)
                    if op=='on' and self.fault=='gated': on=False
                    self.p(self.x(2),int(on),1)
                elif op=='get':
                    self.p(self.x(2),self.frequency,4)
                else:
                    need(self.x(3)==3,'expected exact clock')
                    self.frequency=self.x(2)
                    self.p(self.x(4),self.frequency+int(self.fault=='bad_rate'),4)
                return 0
            return fn
        for off,key in [(0x8e0c,'enable'),(0x8e64,'disable'),(0x8ee8,'enabled'),
                        (0x8f18,'on'),(0x8eac,'set'),(0x8f54,'get')]:
            self.trap(v+off,dal(key))
        if getattr(self,'vote_model',None)=='counted':
            self.counted(v,clocks,len(names))
        def opened(kind):
            def fn():
                inst=self.x(0)
                need(inst in ((14,16) if kind==I2C else (21,)) and not self.leases,'bad native open')
                self.native.append(['open',inst])
                if self.fault=='open': return 1
                if self.fault=='late_owner': self.p(SMMU+0x82c,0x800000b6,4)
                self.leases.add(inst)
                self.p(self.x(1),RAM+0x8000+inst)
                return 0
            return fn
        def closed():
            inst=self.x(0)-RAM-0x8000
            self.leases.remove(inst)
            self.native.append(['close',inst])
            return int(self.fault=='close')
        def fifo(): raise AssertionError('unexpected FIFO replay')
        for key,name,limit in [(SPI,'V059',3),(I2C,'V029',5)]:
            v,_=self.load(name)
            ptr=v+0xc0e8
            self.cfg[key]=ptr
            if not getattr(self,'native_lease',False):
                self.trap(self.r(ptr+8),opened(key))
                self.trap(self.r(ptr+limit*8),closed)
            for j in range(2,limit): self.trap(self.r(ptr+8*j),fifo)
        for i in range(15):
            def intercept(i=i):
                if i==2:
                    self.attached+=1
                    need(self.bytes(self.x(1),9) in (b'QUP1_GPI\0',b'QUP2_GPI\0'),'SMMU device name')
                    need(self.x(2)==0 and self.x(3)==0,'SMMU ARID/mask')
                if (i,self.fault) in [(0,'create'),(10,'space'),(12,'map'),(4,'config'),(2,'attach'),
                                      (5,'flush'),(3,'detach'),(13,'unmap'),(11,'destroy')]: return 7
                if i==5 and self.fault=='stale_ctx': self.p(SMMU+0x86020,0x1000,4)
                if i in (8,9): raise AssertionError('unsupported HAL operation')
            self.trap(self.r(self.fp+8*i),intercept)

    def serial(self,uc,access,a,n,v,tag):
        inst,base=tag
        need(n==4,'serial width')
        self.io.append([inst,a-base,v&0xffffffff])
        clear={0x618:0x610,0x648:0x640,0xc44:0xc40,0xd44:0xd40}
        if a-base == STUCK_CONFIG.get(self.fault):
            pc=uc.reg_read(A.UC_ARM64_REG_PC)
            old=self.r(a,4)
            def locked(cpu,at,size,unused):
                self.p(a,old,4)
                self.cpu.hook_del(handle)
            handle=uc.hook_add(U.UC_HOOK_CODE,locked,begin=pc+4,end=pc+4)
        if a-base in clear:
            addr=base+clear[a-base]
            if self.fault!='sticky_se':
                self.p(addr,self.r(addr,4)&~v,4)
            # Model the write-only clear register as read-as-zero after W1C.
            pc=uc.reg_read(A.UC_ARM64_REG_PC)
            def cleared(cpu,at,size,unused):
                self.p(a,0,4)
                self.cpu.hook_del(handle)
            handle=uc.hook_add(U.UC_HOOK_CODE,cleared,begin=pc+4,end=pc+4)

    def alloc_pages(self):
        if self.fault=='alloc' and self.x(0)==1: return ERROR+9
        return super().alloc_pages()

    def stall(self):
        if self.defer:
            self.defer[0]-=1
            if self.defer[0]==0:
                _,fn=self.defer
                self.defer=None
                fn()
        return super().stall()


    def page(self,w):
        # Walk the actual V092 stage-1 root selected by the programmed stream.
        # Only a single 4 KiB non-executable leaf may exist at the requested IOVA.
        indices=[i for i in range(64) if self.r(SMMU+0x800+i*4,4)==0x80000000|SID[w]]
        need(len(indices)==1,'no unique SMR for GPI')
        rule=self.r(SMMU+0xc00+indices[0]*4,4)
        need(rule&0x30000==0 and rule&255<64,'not a translated context')
        cb=SMMU+0x80000+((rule&255)<<12)
        need(self.r(cb,4)&1 and self.r(cb+0x38,4)==0x44ff0400,'context disabled or memory type')
        ptr=self.r(cb+0x20)&0xfffffffff000
        path=[]
        for shift in (39,30,21,12):
            need(self.blocks.get(ptr)==[1,0],'expected reserved page table')
            entries=struct.unpack('<512Q',self.bytes(ptr,4096))
            i=(VA>>shift)&511
            pte=entries[i]
            need(sum(1 for x in entries if x)!=0 and entries.count(0)==511 and pte&3==3,
                 'unexpected table population')
            ptr=pte&0xfffffffff000
            path.append(hex(pte))
        need(pte&0x60000000000fff==0x6000000000062b,'NX/NS/RW normal leaf attrs')
        need(self.blocks.get(ptr)==[1,0],'DMA outside reserved bounce page')
        self.fetches.append(dict(sid=hex(SID[w]),smr=indices[0],bank=rule&255,pte_path=path))
        return ptr

    def command(self,a,ch,op):
        b=a+CTX[ch]
        old=(self.r(b,4)>>20)&15
        self.commands.append([ch,op,old])
        targets={0:(0,1),1:(1,2),2:(2,3),9:(3,1),10:(1,0)}
        expected,target=targets[op]
        need(old==expected or (old==15 and op==2),f'command {ch=} {op=} {old=}')
        need(not (ch==2 and op in (1,2)),'invalid event command')
        if op==0 and ch==2:
            self.rings.clear()
            self.armed.clear()
        def complete():
            if op in (0,10): self.write(b,bytes(0x80))
            self.p(b,(self.r(b,4)&0xff0fffff)|(target<<20),4)
            if op==1:
                ptr=self.r(b+8)
                need(ptr==VA+ch*256 and self.r(b+4,4)==256,'ring location')
                need(self.r(b,4)&0xff0fffff==0x10000002+8*(ch==0),'ring type')
                need(self.r(b+0x5c,4)==1,'QoS')
                self.p(b+16,ptr)
                self.p(b+24,ptr+(16 if self.fault=='wp' and ch==0 else 0))
            source=a+(0x3094 if ch==2 else 0x3090)
            self.p(source,self.r(source,4)|(2 if ch==1 else 1),4)
        if self.fault=='command_timeout' and ch==2 and op==0: return
        if self.fault in ('stop_timeout','error_stop_timeout') and ch==0 and op==2: return
        if self.fault=='delayed' and ch==0 and op==1:
            self.defer=[606,complete]
        else: complete()

    def mmio(self,uc,access,addr,size,value,tag):
        w,index,a=tag
        off=addr-a
        need(size==4 and 1<=index<=4,'bad GSI write')
        value &= 0xffffffff
        self.mmio_writes.append((w,index,off,value))
        clear={0x30a0:0x3090,0x30a4:0x3094,0x30c0:0x30b0,0x3110:0x3100,0x3128:0x3118,0x3210:0x3200}
        if off in clear:
            reg=a+clear[off]
            self.p(reg,self.r(reg,4)&~value,4)
        elif off in (0x3008,0x3010):
            self.command(a,2 if off==0x3010 else value&255,value>>24)
        elif off in (0x2000,0x2008,0x2100):
            ch={0x2000:0,0x2008:1,0x2100:2}[off]
            b=a+CTX[ch]
            need(self.r(addr+4,4)==0 and not value&15,'doorbell alignment')
            self.doors.append([w,index,ch,hex(value)])
            self.p(b+24,value)
            if ch==2:
                if value==VA+0x3f0:
                    need(self.r(b+8)==VA+0x200 and self.r(b+4,4)==512,'event bounds')
                    need(self.r(b,4)==0x10110002,'event config')
                    self.p(b+16,VA+0x200)
                else: need(value in (VA+0x200,VA+0x210),'event recycle')
                return
            need(self.r(b,4)>>20&15==2,'post without running')
            start=self.r(b+16)
            need(start==VA+0x100*ch and start<value<=start+48,'posted out of range')
            p=self.page(w)
            q=self.rings[ch]=list(struct.iter_unpack('<4I',self.bytes(p+start-VA,value-start)))
            self.armed[ch]=(start,value)
            if ch: return
            self.transfer(w,index,a,p)
        else:
            allowed=[j+k for j in CTX[:2] for k in (0,4,8,12,0x5c,0x60,0x64,0x68,0x6c)]
            allowed+=[0x1000+k for k in (0,4,8,12,0x20,0x24,0x28,0x2c,0x30,0x34)]
            need(off in allowed+OFFS+[0x2004,0x200c,0x2104],f'unexpected GSI write {off:#x}')

    def transfer(self,w,index,a,p):
        # Decode the posted bytes, never call the driver's descriptor builder.
        tx,rx=self.rings[0],self.rings.get(1,[])
        scratch=self.r(a+0x60,4)
        need(scratch>>16==1 and self.r(a+0xe0,4)==scratch&255,'paired channels')
        proto,engine=(scratch>>4)&15,scratch&7
        need((w,proto,engine) in [(1,3,3),(1,3,5),(2,1,2)],'SE assignment')
        inp=out=b''
        if tx==[(0,0,0,0x10100)]:
            need(not rx,'NOP RX')
            kind='nop'
        else:
            need(len(tx) in (2,3) and len(rx)<=1,'packet count')
            conf,rsv,divider,ctrl=tx[0]
            need(rsv==int(proto==3) and ctrl==0x220001 and conf>>24==3,'CONFIG0 packing and noise rejection')
            opword,rsv,n,ctrl=tx[1]
            op,addr=opword&255,opword>>8
            need(op in (1,2,3) and not rsv and (op&1)==len(tx)-2 and (op>>1)==len(rx),'GO')
            need(ctrl=={1:0x200001,2:0x200900,3:0x200801}[op],'LINK/CHAIN')
            need((not n)==(not rx),'RX length')
            if op&1:
                ptr,hi,nt,ctrl=tx[2]
                need(ptr==VA+0x400 and hi==0 and 1<=nt<=512 and ctrl==0x100200,'TX DMA')
                inp=self.bytes(p+ptr-VA,nt)
            if rx:
                need(rx[0]==(VA+0x800,0,n,0x100200) and 0<n<=512,'RX DMA')
            inst=21 if w==2 else 11+engine
            base=SER[inst]
            need(self.r(base+0xe18,4)==15 and self.r(base+0xe1c,4)==0 and self.r(base+0x258,4)==1,
                 'GENI mode')
            need(not self.r(base+0x614,4)&0x4c000001,'FIFO interrupts still enabled')
            if proto==3:
                need(addr=={3:14,5:28}[engine] and op in (1,3),'I2C endpoint')
                need(self.frequency==19200000 and (conf&0xffffff,divider) in
                     [(0x1a0a0b,7),(0x18050c,2),(0x120309,1)],'I2C timing')
                kind='i2c-offset-read' if rx else 'i2c-write'
                out=bytes((addr+int.from_bytes(inp,'big')+i)&255 for i in range(n))
            else:
                need(addr<=3 and conf&0xff==4 and 1<=divider<=0xfff,'SPI parameters')
                if (conf>>8)&1:
                    need(self.r(base+0x24,4)==0 and len(inp)==n,'loopback pads or count')
                    kind='loopback'
                    out=inp
                else:
                    kind='spi'
                    out=bytes((0x2a+i)&255 for i in range(n))
            if self.fault=='mismatch' and out: out=bytes([out[0]^1])+out[1:]
            if out: self.write(p+rx[0][0]-VA,out)
            # Model GENI configuration writes as well as the data transfer.
            # Preserve the complete SE image around every request, including
            # fields left nonzero by the previous lease.
            config_regs = (0x48,0x4c,0x7c,0x254,0x260,0x264,0x26c,0x270,
                           0x274,0x278,0x284,0x288,0x2c0)
            if proto==3:
                config_regs += (0x234,)
            else:
                config_regs += (0x224,0x22c,0x230,0x24c,0x250,0x25c,0x268,0x27c)
            for off in config_regs:
                self.p(base+off,self.r(base+off,4)^1,4)
            if self.fault in ('se_irq','se_error','se_bus_err','sticky_se'):
                self.p(base+0x610,9 if self.fault=='se_error' else 1,4)
                self.p(base+0x640,1,4)
                self.p(base+0xc40,3,4)
                self.p(base+0xd40,7 if self.fault=='se_bus_err' else 3,4)
            if self.fault in SERIAL_ERRORS:
                off,bits=SERIAL_ERRORS[self.fault]
                self.p(base+off,bits,4)
            if self.fault=='serial_timeout': self.p(base+0x40,1,4)
        self.logs.append(dict(kind=kind,wrapper=w,slot=index,se=engine,tre_tx=tx,tre_rx=rx,
                              tx_bytes=len(inp),rx_bytes=len(out),tx_sha256=digest(inp),rx_sha256=digest(out)))
        for ch,(_,v) in self.armed.items():
            if self.fault!='stale_rp': self.p(a+CTX[ch]+16,v)
        if self.fault=='no_event': return
        if self.fault=='master_timeout':
            self.p(a+0x3118,16,4)
            return
        if self.fault=='error_log':
            self.p(a+0x3200,0xabcd,4)
            self.p(a+0x3100,1,4)
            return
        if self.fault in ('channel_error','error_stop_timeout'):
            self.p(a,0xf00000,4)
            return
        def event(ch):
            n=len(out if ch else inp)
            return [self.armed[ch][1]-16,0,n|((2 if n else 4)<<24),0x220000|(ch<<24)]
        ev=[event(0)]+([event(1)] if rx else [])
        if self.fault=='reverse': ev.reverse()
        if self.fault=='single': ev=ev[:1]
        if self.fault=='duplicate': ev.insert(1,ev[0])
        if self.fault=='extra': ev.append(ev[0])
        if self.fault=='bad_tre': ev[0][0]+=16
        if self.fault=='high': ev[0][1]=1
        if self.fault=='wrong_code': ev[0][2]=0x01000000
        if self.fault=='wrong_type': ev[0][3]=0x210000
        if self.fault=='wrong_channel': ev[0][3]|=0x2000000
        if self.fault=='short': ev[-1][2]^=1
        if self.fault=='nack': ev[0][3]|=8
        for j,e in enumerate(ev): self.write(p+0x200+j*16,STRUCT.pack(*e))
        self.p(a+0x30b0,1,4)
        self.p(a+0x1010,VA+0x200+len(ev)*16+int(self.fault=='unaligned'))


    def request(self,kind='spi',nt=32,nr=32,uid=None,width=1,mode=0,loop=1,cs=0,
                rate=None,addr=None,bits=8,descriptor=None):
        self.write(SEND,bytes((19+31*i)&255 for i in range(nt)))
        self.write(DEST-4,b'\xd3'*(nr+8))
        self.write(RESULT,bytes(32))
        if kind=='spi':
            uid=21 if uid is None else uid
            self.write(DEV,struct.pack('<13I',0,mode>>1,mode&1,0,0,rate or 1000000,0,0,0,cs,1,bits,loop))
            status=self.call(self.r(self.spi+48),VIEW,uid,DEV,SEND if nt else 0,nt,
                             DEST if nr else 0,nr,RESULT,count=4000000)
        else:
            uid=12 if uid is None else uid
            addr={12:0xe,5:0x1c}.get(uid,14) if addr is None else addr
            self.write(DEV,struct.pack('<6I',rate or 400,addr,0,0,0,0))
            flag=descriptor if descriptor is not None else (0x0c if nr else 0x0e)
            self.write(DESC,struct.pack('<QIII4xQIII4x',SEND,nt,flag,0,DEST,nr,0xb,0))
            status=self.call(self.r(self.i2c+48),VIEW,uid,DEV,DESC,2 if nr else 1,width,RESULT,count=4000000)
        fields=struct.unpack('<8I',self.bytes(RESULT,32))
        result=dict(zip(('flags','stage','detail','tx','rx','code','slot','se_version'),fields))
        result['status']=hex(status)
        need(self.bytes(DEST-4,4)==self.bytes(DEST+nr,4)==b'\xd3'*4,'RX guard bytes')
        if status!=0: need(self.bytes(DEST,nr)==b'\xd3'*nr,'partial caller output on failure')
        return status,result

    def collect_all(self,phase=2):
        self.write(TABLE,bytes(960))
        self.p(TABLE+40,phase,4)
        rec={}
        for j,api in enumerate((self.gpi,self.i2c,self.spi),3):
            p=TABLE+64+j*64
            self.p(p,(73,74,144)[j-3],4)
            self.p(p+8,1,4)
            r=self.call(self.r(api+8),VIEW,TABLE,count=4000000)
            self.p(p+4,((r>>63)<<31)|(r&0x7fffffff),4)
            rec[j]=struct.unpack('<16I',self.bytes(p,64))
        return rec

    def check_idle(self):
        need(not self.leases and not self.tpl,'leaked SE or TPL')
        need(self.enabled==self.initial and self.frequency==self.base_rate,'clock leak')
        need(self.live==self.hal_baseline and self.blocks=={},'unreleased pages or pool')
        if self.fault!='late_owner':
            need(self.bytes(SMMU+0x800,0x200)==self.smr_before,'stream conflict')
        for i,b in SER.items():
            need(self.bytes(b,0x1000)==self.pads[i],f'unrestored SE {i}')
        for a,values in self.masks.items():
            need([self.r(a+o,4) for o in OFFS]==values,'interrupt state not restored')
            if self.fault not in ('busy','dirty'):
                need(all(not (self.r(a+k,4)>>20)&15 for k in CTX),'active GPI')
        need(not self.defer and self.delay<60000,'unbounded wait or pending completion')
