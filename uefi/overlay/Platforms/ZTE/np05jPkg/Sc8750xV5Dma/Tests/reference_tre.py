#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Compare data TREs emitted by SC8750X S074/S144 with the packed NP05J driver.
Use private guest addresses, an exclusive client and synchronous calls. Clock
rows and available ring space are fixtures. Stop each original after construction
and before it attempts cache maintenance or hardware submission.
"""
import argparse
import gc
import json
import struct
from pathlib import Path
from dma_model import Bus, Lab, RAM, digest, need, load_image

REF = {'S074':'4057da470ffb5a8ff538b72cbf9e50576cd5cd921222cb8e763654e8558782cd',
       'S144':'28232d4b896a34c4fbebf51dbf1c2086dd4e351f8214caf567d38e47470051a9'}

def build_tres(refs, spi, nt, nr, mode=0, loop=False, rate=0, addr=0):
    name = 'S144' if spi else 'S074'
    raw = (refs/name).read_bytes()
    need(digest(raw)==REF[name], 'reference identity '+name)
    q = Lab({name:raw})
    base,_=q.load(name)
    ctx, bus, cfg, ring, plan, desc, pool, timings, tx, rx = (RAM+i*0x1000 for i in range(10))
    q.p(ctx,bus)
    q.p(ctx+8,plan)
    q.p(ctx+16,desc)
    q.p(ctx+0x160,pool)
    q.p(ctx+0x178,1,4)
    q.p(bus,cfg)
    q.p(bus+8,ring)
    q.p(cfg+0xf0,2,1)
    q.p(ring,0x9999)
    q.p(ring+8,tx)
    q.p(ring+16,rx)
    def space():
        need(q.x(0)==ring and q.x(1)<=1,'ring')
        q.p(q.x(2),rx if q.x(1) else tx)
        q.p(q.x(3),7 if q.x(1) else 15,4)
        return 7 if q.x(1) else 15
    q.trap(base+(0x6f2c if spi else 0x6700),space)
    def clock():
        need(q.x(0)==cfg and q.x(1)==rate,'clock')
        if spi:
            q.p(q.x(2),0,4)
            q.p(q.x(3),(19200000+rate-1)//rate,4)
        else:
            q.p(q.x(2),0,1)
            q.p(q.x(3),timings)
            q.p(q.x(4),0,4)
        return 1
    q.trap(base+(0x94d0 if spi else 0x96c0),clock)
    if spi:
        q.p(ctx+0x28,1,4)
        q.p(plan,mode,4)
        q.p(plan+12,8,1)
        q.p(plan+13,addr,1)
        q.p(plan+16,rate,4)
        q.p(plan+23,int(loop),1)
        q.p(desc,0x110400 if nt else 0)
        q.p(desc+8,0x110800 if nr else 0)
        q.p(desc+16,nt,4)
        q.p(desc+20,nr,4)
    else:
        q.p(ctx+0x2c,1+int(nr!=0),2)
        q.p(plan,rate,4)
        q.p(plan+4,addr,4)
        q.write(timings+8,bytes([7,26,10,11] if rate==100 else [2,24,5,12]))
        q.p(desc,0x110400)
        q.p(desc+8,nt,4)
        q.p(desc+12,0xc if nr else 0xe,4)
        if nr:
            q.p(desc+24,0x110800)
            q.p(desc+32,nr,4)
            q.p(desc+36,0xb,4)
    q.call(base+(0x8dc8 if spi else 0x8f40),ctx,end=base+(0x925c if spi else 0x956c),count=20000)
    return [[list(struct.unpack('<4I',q.bytes(where+16*i,16))) for i in range(q.r(pool+offset,4))] for where,offset in [(tx,0x18),(rx,0x40)]]

def compare(a):
    raw = json.loads(a.dma.read_text())
    need(digest(a.image.read_bytes()) == raw['image_sha256'], 'image mismatch')
    images = load_image(a.image)
    rows = []
    groups = {}
    for n, entry in enumerate(raw['requests']):
        if n%16 == 0:
            lab = Bus(images)
            gc.collect()
        spi = entry['bus']=='spi'
        nt, nr = entry['tx'], entry['rx']
        uid = entry.get('uid',21)
        addr = entry['mode'] if spi else (14 if uid==12 else 28)
        mode, loop = entry.get('mode',0), entry.get('loop',False)
        rate = entry['hz' if spi else 'khz']
        ref = build_tres(a.references, spi, nt, nr, mode, loop, rate, addr)
        rc, result = lab.request(kind=entry['bus'], nt=nt, nr=nr, uid=uid,
                                 width=entry.get('width',1), mode=mode, loop=loop,
                                 cs=addr if spi else 0, rate=rate)
        need(rc==0 and result['tx']==nt and result['rx']==nr, 'candidate completion')
        lab.check_idle()
        lab.delay = 0
        actual = [[list(x) for x in lab.logs[-1][k]] for k in ('tre_tx','tre_rx')]
        tx, rx = ref
        t, r = actual
        need(t[0]==tx[0][:3]+[0x220001] and tx[0][3]==0x220101, 'CONFIG0 fields')
        need(r==rx and t[2:]==tx[2:3], 'DMA address, length or flags')
        if spi:
            kind = ('spi_duplex' if nt else 'spi_read') if nr else 'spi_write'
            need(tx[1][0] == (addr<<8 | (7 if nt and nr else 1 if nt else 2)), 'reference SPI GO')
            need(tx[1][1:3]==[0,nr] and tx[1][3]==(0x200901 if nt and nr else
                 0x200900 if nr else 0x200100 if nt==1 else 0x200101), 'reference SPI flags')
        else:
            kind = 'i2c_read' if nr else 'i2c_write'
            need(tx[1]==[(addr<<8)|1|(0x4000000 if nr else 0),0,0,0x200101], 'reference I2C GO')
            need(tx[3:]==([[(addr<<8)|2,0,nr,0x200900]] if nr else []), 'reference I2C read')
        command = (1 if nt else 0)|(2 if nr else 0)
        need(t[1] == [(addr<<8)|command,0,nr,{1:0x200001,2:0x200900,3:0x200801}[command]],
             'candidate GO')
        groups[kind] = groups.get(kind,0)+1
        rows.append(dict(case=n,bus=kind,reference=ref,packed=actual))
    need(len(rows)==208 and sum(groups.values())==208, 'case count')
    return dict(scope='Offline TRE comparison. Ring space and clock resolution are inputs to S074 and S144. No physical I/O.',
                image_sha256=raw['image_sha256'],references=REF,config_data_matches=len(rows),
                dma_tres_matched=sum(len(x['packed'][0])-2+len(x['packed'][1]) for x in rows),
                reference_code_rva={'S074':['0x8f40','0x956c'],'S144':['0x8dc8','0x925c']},
                cases=groups,rows=rows)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ('references','image','dma','out'):
        p.add_argument('--'+arg,type=Path,required=True)
    args=p.parse_args()
    result=compare(args)
    args.out.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    print('PASS TRE',result['config_data_matches'],'CONFIG0 data fields,',result['dma_tres_matched'],'data TREs')
