#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Exercise the firmware-to-reader boundary without editing a snapshot.
Execute the eight packed SC8 PEs, V092, and the Windows arm64 reader. Model
event queuing, ACPI protocol services, V093's callback invocations and Win32.
This test is deliberately separate from the QEMU v5 ACPI dispatch control.
"""
from dma_model import *
import reader
import gc

READY = '7CE88FB3-4BD7-4679-87A8-A8D8DEE50D2B'
END_DXE = '02CE967A-DD7E-4FFC-9EE7-810CF0470880'
PLATFORM = 'BC2DB32A-BEE3-5B00-B1DF-91A3839895BE'
TABLE_API = 'FFE06BDD-6107-46A6-7BB2-5A9C7EC5275C'
SDT_API = 'EB97088E-CFDF-49C6-BE4B-D906A5B20E86'
QCOM = '570800BE-5485-4E42-986A-8A4FC4FDC8D4'
SERVICE, DATA, TMP = RAM+0x30000,RAM+0x40000,RAM+0x60000

def corrected(data):
    b=bytearray(data)
    b[9]=(b[9]-sum(b))%256
    return bytes(b)

class Publication(Bus):
    def __init__(self,inputs,tables,fault):
        self.group={}
        self.queue=[]
        self.hook_aml=None
        self.snapshots=[]
        self.enumerated=[]
        self.install_calls=0
        self.tpl_base=4
        super().__init__(inputs,fault,0 if fault=='no_gsi' else 16 if fault=='slot4' else 30)
        self.tables={}
        self.dsdt_qemu=tables[b'DSDT']
        address=DATA
        for name,s in tables.items():
            if name==b'DSDT':
                self.ds=address
                s=corrected(s[:0xc4]+bytes(4)+s[0xc8:])
            self.tables[name]=(address,len(s))
            self.write(address,s)
            address+=align(len(s),64)
        need(address<TMP,'ACPI area')
        # Have V025 service the same part-cache mask as QEMU mode 10.
        v=self.regions['V025'][0]
        self.p(v+0xa458,1,1)
        for i in range(16):
            self.p(v+0xa4b8+(i+1)*4,(0x8025>>i)&1,4)
        for role,n in [('CmdDb',36),('PilProxy',71),('Pil',72),('WinAcpiUpdate',108)]:
            self.activate(role,n)
        self.cfg[SDT_API]=SERVICE
        self.cfg[TABLE_API]=SERVICE+0x80
        self.cfg[QCOM]=SERVICE+0x100
        self.p(SERVICE,0x1fe)
        self.p(SERVICE+8,CALLS+0x410)
        self.p(SERVICE+0x80,CALLS+0x420)
        self.p(SERVICE+0x100,0x10004)
        for i in range(1,8):
            self.p(SERVICE+0x100+i*8,CALLS+0x500+i*16)
        self.trap(CALLS+0x410,self.get_table)
        self.trap(CALLS+0x420,self.install_table)
        self.trap(CALLS+0x520,self.table_sizes)
        self.trap(CALLS+0x540,self.register_aml)
        self.cpu.hook_del(self.hooks.pop(CALLS+0x68))
        self.trap(CALLS+0x68,self.signal)
        _,entry=self.load('Np05jScAcpiPlatformDxe')
        need(self.call(entry,0x88,SYS)==0,'S107 entry')
        self.api=self.cfg[PLATFORM]
        need(self.r(self.api,4)==65536 and self.hook_aml,'S107 registration')
        need(READY in self.group and END_DXE in self.group,'event groups')
        need(not self.snapshots and not self.doors,'early board I/O')

    def create_event(self):
        ext=self.cpu.reg_read(A.UC_ARM64_REG_PC)==CALLS+0x170
        group=guid(self.bytes(self.x(4),16)) if ext and self.x(4) else None
        if group in (READY,END_DXE):
            need(self.x(0)==0x200 and self.x(1)==8 and group not in self.group,'notify TPL')
            self.group[group]=len(self.events)+1
        return super().create_event()

    def raise_tpl(self):
        old=self.tpl[-1] if self.tpl else self.tpl_base
        need(self.x(0)>=old and self.x(0) in (8,16,31),'raise at callback')
        self.tpl.append(self.x(0))
        return old

    def lower_tpl(self):
        self.tpl.pop()
        need(self.x(0)==(self.tpl[-1] if self.tpl else self.tpl_base),'restore at callback')
        return 0

    def signal(self):
        need(self.x(0) in self.events and self.x(0) not in self.group.values(),'after-group event')
        self.queue.append(self.x(0))
        return 0

    def get_table(self):
        n=self.x(0)
        if n>=len(self.tables): return NOT_FOUND
        key=list(self.tables)[n]
        self.enumerated.append(key.decode())
        self.p(self.x(1),self.tables[key][0])
        self.p(self.x(2),0x1fe,4)
        self.p(self.x(3),n+1)
        return 0

    def install_table(self):
        need(self.x(0)==self.cfg[TABLE_API] and self.x(2)==960,'InstallAcpiTable ABI')
        self.install_calls+=1
        raw=self.bytes(self.x(1),960)
        need(raw[:4]==b'OEM8' and not sum(raw)%256,'installed checksum')
        if self.fault=='retry_install' and self.install_calls==1:
            self.failed=raw
            return ERROR+9
        self.p(self.x(3),len(self.tables)+1)
        self.snapshots.append(raw)
        self.write(TMP+4096,raw)
        self.tables[b'OEM8']=(TMP+4096,len(raw))
        return 0

    def table_sizes(self):
        n=sum(sz for addr,sz in self.tables.values())
        self.p(self.x(1),n)
        self.p(self.x(2),n)
        self.p(self.x(3),len(self.tables))
        return 0

    def register_aml(self):
        need(self.x(0)==self.cfg[QCOM] and self.bytes(self.x(1),5)==b'DPBM\0' and
             self.x(2)==3 and self.x(3) and self.x(4),'register DPBM')
        self.hook_aml=(self.x(3),self.x(4))
        return 0

    def update(self):
        get,set_value=self.hook_aml
        self.p(TMP,self.ds+0xbe)
        need(not self.call(get,self.ds+0xbe,10,1),'DPBM prefix')
        need(not self.call(set_value,TMP,10),'DPBM update')
        need(not self.call(get,self.ds+0xbe,10,0),'DPBM postfix')
        b=corrected(self.bytes(self.ds,len(self.dsdt_qemu)))
        need(b==self.dsdt_qemu,'difference from QEMU DPBM')
        self.write(self.ds,b)

    def callback(self,key):
        fn,ctx=self.events[key]
        self.tpl_base=8
        self.call(fn,key,ctx,count=12000000)
        self.tpl_base=4

    def ready(self):
        self.callback(self.group[END_DXE])
        need(not self.queue and not self.snapshots and not self.doors,'unexpected EndOfDxe work')
        self.callback(self.group[READY])
        need(len(self.queue)==1 and not self.doors,'deferred callback missing')
        self.update()
        self.callback(self.queue.pop())
        if self.fault=='retry_install':
            need(not self.snapshots and self.r(self.api+24)==ERROR+9,'install failure lost')
            n=len(self.mmio_writes),len(self.io),len(self.smmu),len(self.clock_ops)
            self.callback(self.group[READY])
            self.callback(self.queue.pop())
            need(n[:3]==(len(self.mmio_writes),len(self.io),len(self.smmu)),'replayed probe')
            need(self.snapshots==[self.failed],'changed record after install retry')
        need(len(self.snapshots)==1 and self.r(self.api+24)==0 and self.r(self.api+32)==9,
             'publication missing')
        self.callback(self.group[READY])
        need(not self.queue and len(self.snapshots)==1,'duplicate publication')
        need(self.bytes(self.ds,len(self.dsdt_qemu))==self.dsdt_qemu,'altered DSDT')
        need(not self.native,'external open')
        obj=reader.parse(self.snapshots[0])
        need(obj['masks']['started']==255 and obj['original_tables']==8 and
             obj['phase']=='ReadyToBoot' and obj['modules'][7]['status']=='EFI_SUCCESS' and
             obj['modules'][7]['values']['end_dxe']==1,'S107 did not sample all providers')
        return obj


# None of these expected outcomes is taken from the Windows decoder.
CASES = {
    'normal': ('NOP_OK','LOOPBACK_OK','done','done'),
    'slot4': ('NOP_OK','LOOPBACK_OK','done','done'),
    'reverse': ('NOP_OK','LOOPBACK_OK','done','done'),
    'retry_install': ('NOP_OK','LOOPBACK_OK','done','done'),
    'no_gsi': ('FAILED','FAILED','GSI-ready','GSI-ready'),
    'masked': ('FAILED','LOOPBACK_OK','attach','done'),
    'busy': ('FAILED','LOOPBACK_OK','busy','done'),
    'gpi_owner': ('NO_PROBE','FAILED','none','provider'),
    'no_smmu': ('FAILED','FAILED','provider','provider'),
    'channel_error': ('FAILED','FAILED','wait','wait'),
    'no_event': ('FAILED','FAILED','wait','wait'),
    'mismatch': ('NOP_OK','FAILED','done','check'),
    'stop_timeout': ('QUARANTINED','FAILED','stop','busy'),
    'detach': ('QUARANTINED','FAILED','detach','busy'),
    'wrong_code': ('FAILED','FAILED','event-data','event-data'),
    'se_error': ('NOP_OK','FAILED','done','check'),
    'sticky_se': ('NOP_OK','QUARANTINED','done','restore'),
    'se_watchdog': ('NOP_OK','FAILED','done','check'),
    'se_sub_failed': ('NOP_OK','FAILED','done','check'),
    'dma_tx_failed': ('NOP_OK','FAILED','done','check'),
    'dma_rx_cancel': ('NOP_OK','FAILED','done','check')
}
FALLBACK = {'no_spi':'wrong-protocol','active_spi':'SE-busy','dma_if_off':'DMA-interface-off',
            'other_dma':'already-DMA','low_clock':'divider-out-of-range'}
CASES.update({key:('NOP_OK','NOP_OK','done','done') for key in FALLBACK})

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for key in ('image','exe','fixtures','out'):
        p.add_argument('--'+key,required=True,type=Path)
    a=p.parse_args()
    image=a.image.read_bytes()
    inputs=load_image(a.image)
    meta=json.loads((a.fixtures/'virt-10.json').read_text())
    tables={s[:4]:corrected(s[:num(s,4)]) for d in decode(image)['records']
            if d.details()['name']=='AcpiTables' for t,s in d.sections() if t==25}
    tables[b'DSDT']=(a.fixtures/'virt-10-DSDT.aml').read_bytes()
    need(len(tables)==8 and meta['boot_sha256']==digest(image) and
         meta['dsdt_sha256']==digest(tables[b'DSDT']),'mismatched QEMU run')
    exe=reader.load(a.exe.read_bytes())
    doc=dict(scope='Offline ARM64. Real eight SC8 PE files, V092 and ReadSc8.exe. Synthetic UEFI event, register, QCOM ACPI, SDT, InstallAcpiTable and Kernel32 services. Native CmdDb/PIL/Proxy backends absent. No physical I/O.',
             image_sha256=digest(image),exe_sha256=digest(a.exe.read_bytes()),
             dsdt_sha256=digest(tables[b'DSDT']),cases={})
    for key,expected in CASES.items():
        lab=Publication(inputs,tables,key)
        obj=lab.ready()
        dma=obj['dma']
        w1,w2=dma['gpi1'],dma['gpi2_spi']
        need((w1['result'],w2['result'],w1['stage'],w2['stage'])==expected,key+' OEM8 outcome')
        need(dma['i2c_record_matches_gpi1'] is (None if key=='gpi_owner' else True),'shared record')
        view=[(k,lab.bytes(addr,n)) for k,(addr,n) in lab.tables.items()]
        code,txt,queries=reader.run(exe,view)
        need(code==0 and queries==['OEM8','DSDT','IORT'],'reader query')
        lines=txt.splitlines()
        hexline,=[x[9:] for x in lines if x.startswith('OEM8.hex=')]
        need(bytes.fromhex(hexline)==lab.snapshots[0],'firmware -> Windows hex')
        for title,w in [('GPI1',w1),('GPI2/SPI',w2)]:
            line,=[x for x in lines if x.startswith(title+' ')]
            need(line.startswith(title+' '+w['result']+' ') and
                 'stage='+w['stage']+' ' in line and 'packed='+w['packed'].upper().replace('0X','0x') in line,
                 'reader and decoder disagree '+key)
            if title=='GPI2/SPI':
                need(f"tx=0x{w['tx_bytes']:08X} rx=0x{w['rx_bytes']:08X}" in line,'size rendering')
        if key in FALLBACK:
            need(w2['loopback_skipped']==FALLBACK[key] and 'skip='+FALLBACK[key]+' ' in txt
                 and [t['kind'] for t in lab.logs]==['nop','nop'] and not lab.io,'unsafe fallback')
        if expected[1]=='LOOPBACK_OK':
            tr=lab.logs[-1]
            need(w2['tx_bytes']==w2['rx_bytes']==32 and tr['kind']=='loopback'
                 and tr['tx_sha256']==tr['rx_sha256']==digest(bytes((0x5d+i*0x3b)&255 for i in range(32))),
                 'loopback pattern')
        if 'QUARANTINED' in expected:
            need(len(lab.logs)==1 if expected[0]=='QUARANTINED' else len(lab.logs)==2,'quarantine replay')
        else:
            lab.check_idle()
        lab.call(lab.exit[0],2,lab.exit[1])
        writes=len(lab.mmio_writes)
        need(lab.request()[0]==ERROR+6 and len(lab.mmio_writes)==writes,'post-EBS submission')
        doc['cases'][key]=dict(oem8_sha256=digest(lab.snapshots[0]),exe_output_sha256=digest(txt.encode()),
                               install_calls=lab.install_calls,transactions=[t['kind'] for t in lab.logs],
                               windows=[x for x in lines if x.startswith('GPI')],dma=dma,
                               windows_exit=code,external_open_count=len(lab.native),
                               reserved_pages=len(lab.blocks),post_ebs_blocked=True)
        if key in ('normal','no_spi','no_gsi','stop_timeout'):
            (a.out.parent/f'handoff-simulated-{key}.txt').write_bytes(txt.encode())
        del lab
        gc.collect()
    a.out.write_text(json.dumps(doc,indent=2,sort_keys=True)+'\n')
    print('PASS firmware to reader',len(doc['cases']),'offline ARM64 scenarios')

if __name__=='__main__': main()
