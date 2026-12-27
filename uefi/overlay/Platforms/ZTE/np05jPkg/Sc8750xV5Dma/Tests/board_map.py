# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Cross-check the packaged v5 SEC memory descriptors, V00 and the GPI AML."""
import struct
import hashlib

def require(condition, msg):
    if not condition:
        raise ValueError('NP05J DMA board map: '+msg)

def dt_nodes(blob):
    # Only the exact V00 input. Do not substitute a host DTS or another board.
    require(hashlib.sha256(blob).hexdigest() ==
            'c0f2845a7f67135c261fad37c15188169e9bfecc81c8c8d2589c783896e96d68','V00 DTB')
    magic,total,at,strings,_,_,_,_,sn,nn=struct.unpack_from('>10I',blob)
    end=at+nn
    require(magic==0xd00dfeed and total==len(blob) and
            end<=total and strings+sn<=total, 'FDT header')
    stack=[]
    nodes={}
    while at<end:
        token,=struct.unpack_from('>I',blob,at)
        at+=4
        if token==1:
            stop=blob.index(0,at,end)
            stack.append(blob[at:stop].decode())
            at=(stop+4)&~3
            path='/'.join(stack)
            require(path not in nodes, 'duplicate node')
            nodes[path]={}
        elif token==2:
            stack.pop()
        elif token==3:
            length,off=struct.unpack_from('>II',blob,at)
            at+=8
            name=blob[strings+off:blob.index(0,strings+off,strings+sn)].decode()
            require(at+length<=end and stack, 'FDT property')
            nodes['/'.join(stack)][name]=blob[at:at+length]
            at=(at+length+3)&~3
        elif token==9:
            require(not stack,'unclosed FDT')
            return nodes
        else:
            require(token==4,'FDT token')
    raise ValueError('no FDT end')

def cells(node,key):
    data=node[key]
    return struct.unpack('>'+str(len(data)//4)+'I',data)

def validate(image):
    fd=image['fd']
    v=dt_nodes(image['dtb'])
    dsdt,=[s for f in image['records'] if f.details()['name']=='AcpiTables'
           for t,s in f.sections() if t==25 and s[:4]==b'DSDT']
    require(len(dsdt) in (25946, 25952, 26867) and sum(dsdt)%256==0, 'DSDT')
    memory={}
    for pos,name,base,size in [(0xd080,'QUP_LO',0x800000,0x24000),
                               (0xd0c8,'QUP_MID',0x828000,0x1fc000),
                               (0xd110,'QUP_HI',0xa28000,0xd8000),
                               (0xd548,'SMMU',0x15000000,0x100000)]:
        item=struct.unpack_from('<32sQQIIIIQ',fd,pos)
        require(item==(name.encode().ljust(32,b'\0'),base,size,2,1,1024,11,6), 'SEC '+name)
        memory[name]=dict(fd_offset=hex(pos),base=hex(base),end_exclusive=hex(base+size))
    def region(address):
        return [key for key,m in memory.items() if int(m['base'],16)<=address and
                address+0x4000<=int(m['end_exclusive'],16)]
    groups=[]
    for w,base,sid,irq in [(1,0xa00000,0xb6,312),(2,0x800000,0x436,621)]:
        pat=b'\x86\x09\x00\x01'+struct.pack('<II',base+0x4000,0x58000)
        aml=dsdt.find(pat)
        require(aml>=0 and dsdt.find(pat,aml+1)<0, f'GPI{w} AML _CRS')
        node=v['/soc/qcom,gpi-dma@%x'%base]
        ph,=cells(node,'phandle')
        win=v[f'/soc/qup{w}_gpi_iommu_region']
        require(cells(node,'reg')==(base,0x60000) and cells(node,'qcom,gpi-ee-offset')==(0x10000,)
                and cells(node,'qcom,gpii-mask')==(0x1e,) and cells(node,'qcom,static-gpii-mask')==(1,)
                and cells(node,'qcom,max-num-gpii')==(12,), 'dynamic mask and EE base')
        require(cells(node,'iommus')==(0x7c,sid,0) and cells(node,'memory-region')==cells(win,'phandle')
                and cells(win,'iommu-addresses')==(ph,0,0x100000,ph,0x200000,0xffe00000), 'IOVA aperture')
        require(struct.unpack_from('<II',dsdt,aml+4)==(base+0x4000,0x58000), 'GPI AML base')
        slots=[]
        for i in range(1,5):
            ee=base+0x10000+i*0x4000
            events=cells(node,'interrupts')
            gic=struct.unpack_from('<I',dsdt,aml+17+(i-1)*9)[0]
            require(events[3*i:3*i+3]==(0,irq+i-1-32,4) and gic==irq+i-1, 'GIC interrupt')
            mapped,=region(ee)
            slots.append(dict(slot=i,gic=gic,ee=hex(ee),status=hex(ee+0x3000),mapping=mapped))
        require(not region(base+0x24000), 'unexpected slot 5')
        ports=[]
        for se,proto,name in ([(3,3,'i2c'),(5,3,'i2c')] if w==1 else [(2,1,'spi')]):
            addr=base+0x80000+se*0x4000
            path,=[p for p in v if p.endswith('/%s@%x'%(name,addr))]
            port=v[path]
            require(cells(port,'reg')==(addr,0x4000) and
                    cells(port,'dmas')==(ph,0,se,proto,64,0,ph,1,se,proto,64,0), 'GENI route')
            mapped,=region(addr)
            ports.append(dict(se=se,protocol=name,node=path,v00_status=port['status'].rstrip(b'\0').decode(),
                              mapping=mapped,base=hex(addr)))
        groups.append(dict(wrapper=w,gsi=hex(base+0x4000),sid=hex(sid),slots=slots,ports=ports,
                           allowed_mask='0x1e',static_mask='0x1',iova_used='0x110000..0x110fff'))
    return dict(scope='Static image metadata. Does not assert active MMU, GSI readiness or pin state.',
                sec_regions=memory, groups=groups)
