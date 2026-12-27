#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Execute pinned V001 SEC allocation, LZMA, FV handoff and DXE core loader offline.
Only the listed spans run. No bootloader, MMU, device initialization or DXE core execution.
"""
from pathlib import Path
import argparse
import json
import struct
import sys
sys.dont_write_bytecode = True
from native_calls import U, A, X, unpack_pe, RW, RX
from Tools.v5_image import decode, files, need, num, guid, digest, V5, FV_IMAGE

V001 = "7b77653cb124865a94b73140e152b49d4c03bac0f33330a2d7dacb3539fbe850"
DXE = "e6c4bb063d876eac8c45779be7e350472eb5cac389a30cb632a5ab900812f9b4"
SEC = 0xa7100000
# Keep FV_Region and all MMIO unmapped. A successful run cannot use that region.
STACK = 0xa760d000
HOB = 0xb90c0000
TOP = 0xd4e23000
RANGES = [(0x1050,0x107c), (0x1100,0x1118), (0x14b4,0x1874), (0x233c,0x2390), (0x3074,0x4768)]


def run(blob):
    layers=decode(blob)
    fd=layers["fd"]
    te=next(x for t,x in files(fd)[0].sections() if t==18)
    need(digest(te)==V001 and fd.find(te)==344 and num(te,16,8)==SEC,"wrong v5 SEC")
    core,=[r for r in layers["records"] if r.kind==5]
    pe,=[d for t,d in core.sections() if t==16]
    need(digest(pe)==DXE,"wrong DXE core")
    p=te.index(b"DXE_Heap\0")+32
    need(num(te,p,8)==HOB and num(te,p+8,8)==TOP-HOB,"DXE heap descriptor")
    c=U.Uc(U.UC_ARCH_ARM64,U.UC_MODE_ARM)
    c.mem_map(SEC,len(fd),RX)
    c.mem_write(SEC,fd)
    c.mem_protect(SEC+0xc000,0x3000,RW)
    c.mem_map(STACK,0x40000,RW)
    c.reg_write(A.UC_ARM64_REG_SP,STACK+0x40000)
    c.mem_map(HOB,0x20000,RW)
    c.mem_map(TOP-0x1000000,0x1000000,RW)
    def read(addr,n=8):
        return int.from_bytes(c.mem_read(addr,n),"little")
    for start,end in RANGES:
        c.emu_start(SEC+start,SEC+end,timeout=30000000)
        need(c.reg_read(A.UC_ARM64_REG_PC)==SEC+end, f"did not reach SEC+{end:x}")
        if end==0x1874:
            need(c.reg_read(X[0])==HOB and read(HOB+32)==TOP,"HOB constructor")
    need(c.reg_read(X[0])==HOB and c.reg_read(A.UC_ARM64_REG_TPIDR_EL0)==HOB,"DXE argument")
    free_top,free_bottom,last=[read(HOB+offset) for offset in (32,40,48)]
    need(HOB<last<free_bottom<free_top<TOP and last+8==free_bottom and read(last,4)==0x8ffff,
         "free memory bounds or HOB terminator")
    pos=HOB
    vols,allocs,extra,modules=[],[],[],[]
    while pos<last:
        tag,n=struct.unpack("<HH",c.mem_read(pos,4))
        need(n>=8 and not n%8 and pos+n<=last,"HOB length")
        if tag==5:
            vols.append((read(pos+8),read(pos+16)))
        if tag in (9,12):
            extra.append((tag,read(pos+8),read(pos+16),guid(c.mem_read(pos+n-16,16))))
        if tag==2:
            base,size,kind=read(pos+24),read(pos+32),read(pos+40,4)
            if n==48:
                allocs.append((base,size,kind))
            elif n==72:
                modules.append((base,size,kind,guid(c.mem_read(pos+48,16)),read(pos+64)))
        pos+=n
    need(len(vols)==2 and vols[0]==(SEC,len(fd)), "FV count")
    fv,size=vols[1]
    need(extra==[(t,fv,size,FV_IMAGE) for t in (9,12)],"FV2/3 HOB mismatch")
    need(size==len(layers["inner"]) and bytes(c.mem_read(fv,size))==layers["inner"],
         "V001 decompressed FV differs from host decompression")
    need(len(allocs)==4 and [a[2] for a in allocs]==[4,4,4,3],"unexpected memory allocations")
    prev=TOP
    for base,length,_ in allocs:
        need(base+length==prev and base%4096==length%4096==0 and free_top<=base,"page ranges")
        prev=base
    need(prev==free_top and allocs[2][0]==fv and size<=allocs[2][1],"FV allocation")
    ref,_,entry=unpack_pe(pe,free_top)
    # The real loader updates OptionalHeader.ImageBase after applying DIR64 relocations.
    reloc=bytearray(ref)
    struct.pack_into("<Q",reloc,num(pe,60)+48,free_top)
    need(bytes(c.mem_read(free_top,len(reloc)))==reloc,"relocated DxeCore byte mismatch")
    need(modules==[(free_top,len(reloc),3,core.id,entry)] and c.reg_read(X[22])==entry,
         "DxeCore entry / module HOB mismatch")
    return dict(boot_sha256=digest(blob),sec_te_sha256=digest(te),dxe_pe_sha256=digest(pe),
                fv_address=hex(fv),fv_length=size,fv_sha256=digest(layers["inner"]),
                hobs_fv_fv2_fv3_agree=True,full_fv_equal=True,full_relocated_dxe_equal=True,
                dxe_entry=hex(entry),handoff_argument=hex(HOB),allocated_from_top=TOP-free_top,
                allocations=[dict(use=name,start=hex(a),length=n,type=t)
                             for name,(a,n,t) in zip(("scratch","decode","align","core"),allocs)])


def verify(base,device):
    need(digest(base)==V5,"not native v5")
    before,after=run(base),run(device)
    delta=after["fv_length"]-before["fv_length"]
    need(delta>0 and after["allocated_from_top"]-before["allocated_from_top"]==2*delta,
         "unexpected change in peak top-down allocation")
    return dict(unicorn=U.__version__,base=before,candidate=after,fv_increase=delta,
                additional_pages=2*delta//4096,sec_rva_spans=[(hex(a),hex(b)) for a,b in RANGES],
                excluded="No BootShim, device initialization, MMU, platform HOBs, DXE execution or Windows. HOB list is minimal. Allocation addresses are fixture values.",
                hardware_tested=False)


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--base",type=Path,required=True)
    cli.add_argument("--image",type=Path,required=True)
    cli.add_argument("--out",type=Path,required=True)
    a=cli.parse_args()
    v=verify(a.base.read_bytes(),a.image.read_bytes())
    a.out.write_text(json.dumps(v,indent=2)+"\n")
    print("SEC host replay passed",v["fv_increase"],v["additional_pages"],v["candidate"]["dxe_entry"])
