#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""AArch64 integration exercise with original native leases and the N001 DT reader.
Hardware initialization, pin, power, clock and peripheral effects are fixtures.
The original native Open, Close and SEC DT getters are executed. FIFO Transfer
and any access to the TP00 engine are deliberately unavailable.
"""
from dma_model import *
import gc

N001='53c6e410339c4052d2cb026911fae0e3be17360ec99fcda08734e89a901fe3f5'
XB01='44f20578510be195725073769ac8a85c59ef0ab576cb301e5e731aaefd6a32e2'
HWIO='9E61DE7C-9927-4F28-9F3D-320705D81801'
GPIO='1A7405FC-0285-41F0-A535-018141F839E7'

class NativeBus(Bus):
    native_lease=True
    def __init__(self,inputs,sec,tree,variant='normal',clock_mask=0,vote_model='counted'):
        self.blob,self.xbl=sec,tree
        self.variant=variant
        self.maps,self.gpios,self.native_votes,self.requests=[],[],[],[]
        self.votes=[]
        self.native_dal={}
        self.in_native=False
        self.vote_model=vote_model
        self.orig=None
        super().__init__(inputs,clocks=clock_mask)
        self.native_services()

    def wire_dt(self):
        b=self.blob
        need(digest(b)==N001 and b[:2]==b'VZ' and b[4]==3,'N001 identity')
        sec=num(b,16,8)
        self.sec=sec
        adjust=40-num(b,6,2)
        self.cpu.mem_map(sec,0x4c000,U.UC_PROT_READ)
        for off in range(40,160,40):
            name,size,rva,n,pos=struct.unpack_from('<8sIIII',b,off)
            self.write(sec+rva,b[pos+adjust:pos+adjust+n])
            self.cpu.mem_protect(sec+rva,n,RX if name.startswith(b'.text') else RW)
        tree=self.xbl
        need(digest(tree)==XB01,'XB01 identity')
        if self.variant=='bad-clock':
            name=b'gcc_qupv3_wrap2_s2_clk'
            need(tree.count(name)>0,'XB01 SPI name')
            tree=tree.replace(name,b'gcc_qupv3_wrap2_s1_clk')
        self.cpu.mem_map(0x1100000,0x100000,U.UC_PROT_READ)
        self.write(0x1100000,tree)
        self.p(sec+0x45340,0x1100000)
        if self.variant!='missing':
            self.cfg[DTB]=sec+0x3b0f0
        def node():
            self.requests.append(self.bytes(self.x(1),64).split(b'\0')[0].decode())
        self.trap(self.r(sec+0x3b0f0+0x30),node)

    def counted(self,v,clocks,n):
        # Real reference counting (V047+0x63b8 and V047+0x52d4) and state
        # queries. Mock only the parent domain and leaf hardware operations.
        self.cells=[]
        self.leaf_calls=[]
        self.depths=[0]*n
        for i in range(n):
            entry=clocks+i*0x70
            self.p(entry+8,RAM+0x3000+i*128)
            node=self.r(entry+0x58)
            depth=(self.initial>>i)&1
            self.p(entry+0x50,depth,2)
            self.p(node+0x10,depth,2)
            self.cells.append((entry+0x50,node+0x10,depth))
            def observe(uc,access,addr,size,value,tag,i=i):
                need(size==2 and value<6,'unbalanced clock vote')
                self.depths[i]=max(self.depths[i],value)
            self.cpu.hook_add(U.UC_HOOK_MEM_WRITE,observe,begin=node+0x10,end=node+0x11)
        for off in (0x609c,0x61e4): self.trap(v+off,lambda:0)
        self.trap(v+0xf154,lambda:1)
        def leaf(op):
            def call():
                i,rem=divmod(self.x(0)-(clocks+0x18),0x70)
                need(0<=i<n and rem==0,'V047 descriptor')
                bit=1<<i
                if op in ('enabled','on'): return int(bool(self.enabled&bit))
                self.leaf_calls.append([op,i])
                if op=='enable':
                    need(not self.enabled&bit,'double physical enable')
                    self.enabled |= bit
                else:
                    need(self.enabled&bit and not self.initial&bit,'disabled a borrowed clock')
                    self.enabled &= ~bit
                return 0
            return call
        for off,op in ((0xf1e8,'enable'),(0xf248,'disable'),(0xf2a4,'enabled'),(0xf2c4,'on')):
            self.trap(v+off,leaf(op))

    def native_services(self):
        dal,hw,gpio=RAM+0x19000,RAM+0x19300,RAM+0x19680
        def dal_alloc():
            n=self.x(0)
            need(0<n<=4096 and self.pool<POOL+0x3f0000,'DALSYS allocation size')
            self.p(self.x(1),self.pool)
            self.native_dal[self.pool]=n
            self.pool+=(n+63)&~63
            return 0
        def dal_free():
            self.native_dal.pop(self.x(0))
            return 0
        def map_hw():
            x=self.x(1)
            need(x in (0x800000,0x8c0000,0xa00000,0xac0000),'HWIO role')
            self.p(self.x(2),x)
            self.maps.append(hex(x))
            return 0
        def attach():
            self.p(self.x(1),0x4174,4)
            return 0
        def register():
            name=self.bytes(self.x(2),36).split(b'\0')[0].decode()
            self.gpios.append(name)
            self.p(self.x(3),len(self.gpios),4)
            return 0
        def configure():
            self.gpios.append(['config',self.x(1),self.x(2)])
            return 0
        self.cfg[GPIO]=gpio
        self.cfg[HWIO]=hw
        self.p(hw,0x10000)
        self.p(gpio,1)
        for j,(slot,func) in enumerate([(dal+0x90,dal_alloc),(dal+0x98,dal_free),
                                       (hw+16,map_hw),(hw+24,lambda:0),
                                       (gpio+8,attach),(gpio+32,register),(gpio+40,configure)]):
            addr=CALLS+0x900+8*j
            self.p(slot,addr)
            self.trap(addr,func)
        for addr in (0x8c0000,0xac0000):
            self.cpu.mem_map(addr,0x4000,RW)
            self.p(addr+4,0x40040001,4)
        # V047 shares these two entry addresses between the clock and power
        # domain slots. Its own typed clock IDs distinguish them.
        for slot in (0x58,0x60):
            need(self.r(self.cfg[CLOCK]+slot)==self.r(self.cfg[CLOCK]+slot-0x48),'V047 aliases')
        for key,name,limit in [(I2C,'V029',5),(SPI,'V059',3)]:
            b,_=self.load(name)
            self.p(b+0xd228,BS)
            self.p(b+0xd220,SYS)
            self.trap(b+0x14ac,lambda:0)  # logging only
            self.p(b+0xd290,self.cfg.get(DTB,0))
            self.p(b+(0xd2b0 if key==I2C else 0xd2b8),dal)
            for slot in (1,limit):
                def observe(slot=slot,key=key):
                    self.in_native=True
                    self.native.append(['open' if slot==1 else 'close',self.x(0) if slot==1 else 'opaque'])
                    ret=self.x(30)
                    def returned(uc,addr,size,ctx):
                        self.native[-1].append(self.x(0))
                        self.in_native=False
                        if slot==1 and self.x(0)==0:
                            self.orig={i:self.bytes(base,0x1000) for i,base in SER.items()}
                        self.cpu.hook_del(handle)
                    if slot!=1 and self.orig:
                        for k,base in SER.items():
                            need(self.bytes(base,0x1000)==self.orig[k],f'SE {k} changed on return to native Close')
                    handle=self.cpu.hook_add(U.UC_HOOK_CODE,returned,begin=ret,end=ret)
                self.trap(self.r(self.cfg[key]+8*slot),observe)

    def call(self,pc,*args,end=END,count=500000):
        # N001's path lookup walks the whole tree. The larger instruction
        # allowance is for SEC getters only. GSI waits remain checked in us.
        return super().call(pc,*args,end=end,count=180000000 if count==4000000 else count)


def run_case(inputs,sec,tree,uid,variant='normal',repeat=1,initial=0,prior=False):
    l=NativeBus(inputs,sec,tree,variant=variant,clock_mask=initial)
    inst={5:16,12:14,21:21}[uid]
    path={5:'/soc/TOP_QUP_1/TOP_QUP_1_SE_5',12:'/soc/TOP_QUP_1/TOP_QUP_1_SE_3',
          21:'/soc/TOP_QUP_2/TOP_QUP_2_SE_2'}[uid]
    outcomes=[]
    for i in range(repeat):
        args=dict(uid=uid,kind='i2c',nt=1,nr=7) if uid!=21 else dict(loop=0,nt=32,nr=32)
        rc,d=l.request(**args)
        outcomes.append(dict(**d,outstanding_dal=sorted(l.native_dal.values())))
        if variant=='normal':
            need(rc==0 and d['stage']==27 and d['tx']==args['nt'] and d['rx']==args['nr'],
                 f'native {uid} {variant}: {d}')
            need(l.native[-2:]==[['open',inst,0],['close','opaque',0]],'native open/close')
            need(l.requests.count(path)>=i+2,'missing native DT path')
            need(len(l.logs)==i+1 and l.logs[-1]['se']=={5:5,12:3,21:2}[uid],'wrong payload route')
            need([x[:2] for x in l.io if x[1]==0x814][-1]==[inst,0x814],'wrong SE selected')
            need(l.gpios[:2]==(['spi-default','spi-sleep'] if uid==21 else ['i2c-default','i2c-sleep']),
                 'native pin request')
            need(sorted(l.native_dal.values())==([84]*(i+1) if prior and uid==21 else []),'native DAL balance')
        else:
            need(rc!=0 and d['stage']==7 and not (l.native or l.io or l.mmio_writes or l.attached),
                 f'invalid tree accepted {d}')
        group=({5:0x20f,12:0x10f,21:0x4f0}[uid] if prior else 0)
        counts=[]
        for j,(a,b,depth) in enumerate(l.cells):
            want=depth+(i+1)*((group>>j)&1)
            counts.append(l.r(a,2))
            need(l.r(a,2)==l.r(b,2)==want,'unexpected V047 reference count')
        outcomes[-1]['V047_counts']=counts
        need(l.hal_baseline==l.live and not l.blocks and l.enabled==l.initial|group,'HAL lease or clock leak')
    return dict(port=uid,instance=inst,variant=variant,initial_clocks=initial,outcomes=outcomes,
                paths=l.requests,native=l.native,clock_calls=l.native_votes,pin_calls=l.gpios,hwio=l.maps,
                peak_count=l.depths,leaf_calls=l.leaf_calls,gsi=l.logs,translations=l.fetches,dal_remaining=sorted(l.native_dal.values()))

def main():
    from Tools.v5_image import SPI_INPUT,SPI_FIXED,I2C_INPUT,I2C_FIXED,V5
    p=argparse.ArgumentParser()
    for name in ('image','base','sec','tree','out'): p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args()
    sec,tree=a.sec.read_bytes(),a.tree.read_bytes()
    inputs=load_image(a.image)
    base=a.base.read_bytes()
    need(digest(base)==V5,'SC8 control')
    rows=decode(base)['records']
    orig={k:rows[i].sections()[1][1] for k,i in [('V029',27),('V059',57)]}
    need(digest(orig['V059'])==SPI_INPUT and digest(inputs[0]['V059'])==SPI_FIXED,'SPI identities')
    need(digest(orig['V029'])==I2C_INPUT and digest(inputs[0]['V029'])==I2C_FIXED,'I2C identities')
    variants=[
        (21,'normal',3,0x92,True),(21,'normal',3,0x92,False),(5,'normal',2,0,True),
        (5,'normal',2,0,False),(12,'normal',2,0x7ff,True),(12,'normal',2,0x7ff,False),(21,'bad-clock',1,0,False),(12,'missing',1,0,False)]
    cases=[]
    for uid,variant,repeat,initial,prior in variants:
        current=(dict(inputs[0],**orig),inputs[1]) if prior else inputs
        row=run_case(current,sec,tree,uid,variant,repeat,initial,prior)
        row['control']=prior
        row['v029_sha256']=digest(current[0]['V029'])
        row['v059_sha256']=digest(current[0]['V059'])
        print(uid,variant,'control PE' if prior else 'release PE',row['dal_remaining'],flush=True)
        cases.append(row)
        gc.collect()
    report=dict(scope='AArch64 integration on simulated hardware. SEC N001 supplies DtbExtn on XB01. V029 and V059 Open/Close, V047 client counters and status wrappers, V092 and SC8 calls executed. Parent/leaf clocks and rates, GPIO, memory services, GSI, SMMU registers and GENI are modeled. Native control uses both original PEs with the same DMA extensions.',
                image=digest(a.image.read_bytes()),control=digest(base),sec=N001,tree=XB01,cases=cases)
    a.out.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    print('PASS native compatibility')

if __name__=='__main__': main()
