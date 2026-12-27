#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Execute the release bus drivers in the offline register/UEFI fixture."""
from dma_model import *
import gc

# (EFI error number, stage) for the error injected at the given boundary.
FAILURES = {
    'se_error':(7,22),'se_bus_err':(7,22),'sticky_se':(7,26),'wrong_se':(6,7),
    'dma_if_off':(6,7),'no_dtb':(14,7),'wrong_count':(17,7),'wrong_offset':(17,7),'wrong_name':(17,7),
    'master_timeout':(7,20),'busy':(15,6),'dirty':(15,6),'exact':(15,12),'masked':(15,12),'late_owner':(15,12),
    'unknown_smmu':(3,12),'no_smmu':(14,3),'bad_dsdt':(17,1),'unknown_chip':(14,2),
    'wrong_chip':(3,2),'bad_native':(25,7),'gpi_owner':(20,3),'no_spi':(6,7),
    'active_spi':(6,7),'other_dma':(6,7),'low_clock':(3,7),'bad_rate':(7,26),
    'open':(7,7),'close':(7,26),'fail_clock':(24,4),'stuck_clock':(7,26),'gated':(6,4),
    'create':(17,9),'space':(17,9),'config':(17,11),'alloc':(9,8),'map':(17,10),
    'attach':(17,12),'flush':(17,13),'detach':(7,24),'unmap':(7,25),'destroy':(7,25),
    'stale_ctx':(17,13),'command_timeout':(7,23),'stop_timeout':(7,23),'error_stop_timeout':(7,23),'delayed':(18,17),
    'wp':(6,19),'no_event':(18,20),'error_log':(7,20),'channel_error':(7,20),
    'single':(18,20),'duplicate':(24,21),'extra':(24,21),'bad_tre':(24,21),'high':(24,21),
    'wrong_code':(7,21),'wrong_type':(7,21),'wrong_channel':(7,21),'short':(4,21),
    'nack':(7,21),'unaligned':(24,20),'mismatch':(27,22),'serial_timeout':(7,26)
}

FAILURES.update({key:(7,22) for key in SERIAL_ERRORS})
FAILURES.update({key:(7,26) for key in STUCK_CONFIG})

def faults(inputs):
    report={}
    for f,(error,stage) in FAILURES.items():
        l=Bus(inputs,f)
        kwargs=(dict(kind='i2c',nt=1,nr=7) if f in
                'busy dirty late_owner exact masked fail_clock bad_rate nack'.split() or f.startswith('i2c_') else {})
        if f in ('no_dtb','wrong_count','wrong_offset','wrong_name','bad_native','open','close','wrong_se'):
            kwargs=dict(loop=0)
        rc,d=l.request(**kwargs)
        if f in ('no_dtb','wrong_count','wrong_offset','wrong_name','active_spi','other_dma','wrong_se'):
            need(not l.native and not l.doors and not l.io,'unsafe native open '+f)
        need(rc==ERROR+error and d['stage']==stage,f'{f}: expected {error}/{stage} returned {d}')
        if f in STUCK_CONFIG:
            need(d['detail']==(0x53000000|STUCK_CONFIG[f]) and not d['flags']&0x800 and
                 d['flags']&0x600==0x600, 'non-restorable GENI config '+f)
        if f in SERIAL_ERRORS:
            off,bits=SERIAL_ERRORS[f]
            tag={0x610:0,0x640:0x50000000,0xc40:0xc0000000,0xd40:0xd0000000}[off]
            need(d['detail']==(tag|bits) and not d['flags']&0x800 and d['flags']&0x600==0x600,
                 'unreported serial error after DMA events '+f)
        need(not l.leases and not l.tpl and l.delay<=20000,'lease or timeout '+f)
        quarantine=bool(d['flags']&0x8000)
        need(quarantine==(stage in (23,24,25,26)),'quarantine '+f)
        if quarantine:
            before=(len(l.logs),len(l.mmio_writes),len(l.native))
            rc2,d2=l.request()
            need(rc2==ERROR+6 and d2['stage']==6 and
                 before==(len(l.logs),len(l.mmio_writes),len(l.native)),'retry after cleanup fault '+f)
            if stage in (23,24,25):
                need(len(l.blocks)==5 and all(x==[1,0] for x in l.blocks.values()),
                     'unsafe page release '+f)
        else:
            l.check_idle()
        if f in ('masked','exact','late_owner','busy','dirty','gpi_owner','unknown_smmu'):
            need(not l.attached and not l.doors and not l.mmio_writes and
                 not any(wr for _,wr,_ in l.smmu),'modified another owner '+f)
        if f=='late_owner': need(l.r(SMMU+0x82c,4)==0x800000b6,'erased late owner')
        if stage<=13 and f!='bad_rate': need(not l.doors,'premature DMA '+f)
        if f=='channel_error':
            k=l.commands.index([0,2,15])
            need(l.commands[k+1]==[0,9,3],'RESET must follow STOPPED')
        if f=='error_stop_timeout':
            need(l.commands[-1]==[0,2,15] and quarantine,'overlapped unresolved STOP')
        report[f]=dict(**d,stall_us=l.delay,reserved_pages=len(l.blocks),blocked_retry=quarantine,
                       doorbells=len(l.doors),native=l.native)
        del l
        gc.collect()
    return report

def positives(inputs):
    rows=[]
    for uid in (5,12):
        l=Bus(inputs,'change_rate')
        for rate in (100,400):
            for width in (1,2):
                for count in (1,2,3,8,15,16):
                    for read in (True,False):
                        nt,nr=(width,count) if read else (width+count,0)
                        rc,d=l.request('i2c',nt,nr,uid,width,rate=rate)
                        need(rc==0 and d['stage']==DONE and d['tx']==nt and d['rx']==nr,
                             f'i2c: {uid} {rate} {width} {nt} {nr} {d}')
                        need(l.native[-2:]==[['open',14 if uid==12 else 16],['close',14 if uid==12 else 16]],
                             'I2C instance')
                        need(l.logs[-1]['tre_tx'][1][0]&255==(3 if read else 1),'combined GO')
                        need(l.logs[-1]['tx_sha256']==digest(l.bytes(SEND,nt)),'I2C offset data')
                        off=int.from_bytes(l.bytes(SEND,width),'big')
                        check=bytes(((14 if uid==12 else 28)+off+i)&255 for i in range(nr))
                        need(l.bytes(DEST,nr)==check,'I2C receive copy')
                        l.check_idle()
                        rows.append(dict(**d,bus='i2c',uid=uid,khz=rate,width=width,read=read))
                        l.delay=0
    for mode in range(4):
        l=Bus(inputs,'reverse' if mode%2 else '',ready=1<<(mode+1),clocks=0x7ff if mode==3 else 0)
        for n in (1,3,8,31,32,255,512):
            for tx,rx,loop in [(n,n,1),(n,0,0),(0,n,0),(n,n,0)]:
                rate=(600000,1000000,8000000,10000000)[mode]
                before=len(l.native)
                rc,d=l.request(nt=tx,nr=rx,loop=loop,mode=mode,cs=mode,rate=rate)
                need(rc==0 and d['stage']==DONE and (d['tx'],d['rx'])==(tx,rx) and d['slot']==mode+1,
                     f'spi: {mode} {tx} {rx} {loop} {d}')
                need(bool(d['flags']&0x800)==bool(loop),'loopback evidence')
                if rx:
                    check=l.bytes(SEND,tx) if loop else bytes((0x2a+i)&255 for i in range(n))
                    need(l.bytes(DEST,rx)==check,'SPI receive copy')
                    need([x[2] for x in l.doors if x[2]!=2][-2:]==[1,0],'SPI RX not armed first')
                conf,go=l.logs[-1]['tre_tx'][:2]
                need((conf[0]>>12)&3==mode and go[0]>>8==mode and
                     conf[2]==(19200000+rate-1)//rate,'SPI clock or mode')
                need(l.native[before:]==([] if loop else [['open',21],['close',21]]),'SPI instance')
                l.check_idle()
                rows.append(dict(**d,bus='spi',mode=mode,loop=bool(loop),hz=rate))
                l.delay=0
    return rows


def reject(inputs):
    cases = [dict(uid=4),dict(uid=14),dict(uid=15),dict(uid=0),dict(nt=0,nr=0),
             dict(nt=512,nr=513),dict(nt=513,nr=513),dict(nt=1,nr=2),
             dict(mode=4),dict(loop=2),dict(cs=4),dict(bits=16),dict(rate=599999),dict(rate=10000001)]
    cases += [dict(kind='i2c',**x) for x in [
        dict(uid=3,nt=1,nr=8),dict(uid=4,nt=1,nr=8),dict(uid=8,nt=1,nr=8),
        dict(uid=5,addr=14,nt=1,nr=8),dict(uid=12,addr=28,nt=1,nr=8),
        dict(nt=3,nr=8,width=3),dict(nt=1,nr=1,width=2),dict(nt=1,nr=17),
        dict(nt=1,nr=0),dict(nt=19,nr=0,width=2),dict(nt=2,nr=0,rate=800),
        dict(nt=1,nr=8,rate=1000),dict(nt=1,nr=8,descriptor=5),dict(nt=2,nr=0,descriptor=7)]]
    l=Bus(inputs)
    rows=[]
    for kw in cases:
        rc,d=l.request(**kw)
        need(rc!=0 and d['stage']==1 and not l.native and not l.clock_ops and not l.mmio_writes and not l.smmu,
             f'unsupported request {kw} {d}')
        l.check_idle()
        rows.append(dict(args=kw,code=hex(rc)))
    l.call(l.exit[0],2,l.exit[1])
    r,d=l.request()
    need(r==ERROR+6 and not l.mmio_writes and not l.native and not l.clock_ops and not l.smmu,'post-EBS')
    rows.append(dict(args='post-EBS',code=hex(r)))
    return rows

def boot(inputs):
    rows={}
    for key,mask in [('normal',30),('no_spi',30),('no_gsi',0),('dma_if_off',30),('low_clock',30),('se_irq',30),('other_dma',30),
                     ('active_spi',30),('wrong_chip',30),('busy',30),('no_smmu',30),
                     ('gpi_owner',30),('mismatch',30),('no_event',30),('masked',30),('slot4',16)]:
        l=Bus(inputs,key,mask)
        for phase in (1,3):
            l.collect_all(phase)
            need(not l.doors and not l.native and not l.mmio_writes,'early I/O')
        rec=l.collect_all()
        h=len(l.logs),len(l.mmio_writes),len(l.io),len(l.smmu),len(l.doors)
        repeated=l.collect_all()
        need(rec==repeated and h==(len(l.logs),len(l.mmio_writes),len(l.io),len(l.smmu),len(l.doors)),
             'boot probe not once-only')
        need(not l.native,'unrequested external open at boot')
        need(rec[3][13]==0x31414d44 and rec[4][14:16]==(rec[3][14],rec[3][1]),'I2C shared report')
        need(rec[5][6:10]==(0xa90000,389,162,0) and rec[5][11]==0x8000000f,'touch path')
        if key in ('normal','slot4','se_irq'):
            slot=4 if key=='slot4' else 1
            need(rec[3][1]==0 and rec[3][14]==0x401b737f|(slot<<24),'GPI1 complete')
            need(rec[5][12]==0 and rec[5][13]==0x201b3fff|(slot<<24) and rec[5][15]==0x200020,
                 'payload report')
            need([x['kind'] for x in l.logs]==['nop','loopback'] and
                 l.logs[-1]['tx_sha256']==l.logs[-1]['rx_sha256'],'boot loopback')
        fallback={'no_spi':4,'other_dma':3,'active_spi':2,'dma_if_off':5,'low_clock':8}
        if key in fallback:
            need(rec[5][14]>>16==fallback[key],'fallback reason '+key)
            need(not l.io and rec[5][13]==0x411b737f and not rec[5][15] and
                 [x['kind'] for x in l.logs]==['nop','nop'],'unsafe fallback')
        if key in ('no_gsi','wrong_chip','no_smmu','gpi_owner'):
            need(not l.logs and not l.io and not l.mmio_writes and not l.smmu and not rec[5][15],
                 'unavailable resources')
        if key in ('busy','masked'):
            need(not rec[3][14]&0x200 and rec[3][1]==0x8000000f and
                 all(x[0]==2 for x in l.mmio_writes),'busy wrapper')
        if key=='mismatch': need(rec[5][12]==0x8000001b and not rec[5][13]&0x800,'false match')
        if key=='no_event':
            need(rec[5][12]==rec[3][1]==0x80000012 and l.delay==24000 and
                 not (rec[3][14]|rec[5][13])&0xe00,'silent timeout')
        l.check_idle()
        rows[key]=dict(bus_records={str(k):list(v) for k,v in rec.items()},transactions=l.logs,
                       smmu_walks=l.fetches,doorbells=l.doors,commands=l.commands,
                       stall_us=l.delay,no_native_open=not l.native)
        del l
        gc.collect()
    return rows

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--image',type=Path,required=True)
    p.add_argument('--out',type=Path,required=True)
    a=p.parse_args()
    inputs=load_image(a.image)
    report=dict(scope='Offline AArch64. GSI, GENI, Boot Services, chip DAL, clocks, native open/close and SMMU registers are modeled. V092 builds the page tables. No physical I/O.',
                image_sha256=digest(a.image.read_bytes()),
                pes={k:digest(v) for k,v in inputs[0].items() if k in
                     ('V025','V029','V047','V059','V092','Np05jScGpiDxe','Np05jScI2cDxe','Np05jScSpiDxe')})
    for name,fn in [('boot',boot),('requests',positives),('reject',reject),('errors',faults)]:
        report[name]=fn(inputs)
        print(name,len(report[name]),flush=True)
    report['counts']={k:len(report[k]) for k in ('boot','requests','reject','errors')}
    a.out.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    print('PASS offline DMA paths',sum(report['counts'].values()))

if __name__=='__main__': main()
