#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Independent Android/FV validation with uefi-firmware 1.17, without the build parser."""
import argparse
import collections
import gzip
import hashlib
import importlib.metadata
import json
from pathlib import Path
import struct
import uuid
from uefi_firmware.uefi import FirmwareVolume


def h(data):
    return hashlib.sha256(data).hexdigest()


def check(condition,reason):
    if not condition:
        raise ValueError(reason)


def read(path):
    b=path.read_bytes()
    check(b[:8]==b"ANDROID!" and struct.unpack_from("<I",b,40)[0]==4,"Android v4")
    n=struct.unpack_from("<I",b,8)[0]
    payload=b[4096:4096+n]
    end=4096+((n+4095)//4096)*4096
    check(b[end:end+5]==b"dummy" and not any(b[end+5:]) and len(b)==end+8192,"v5 trailer")
    candidates=[i for i in range(len(payload)-8) if payload[i]==208 and
                payload[i:i+4]==b"\xd0\x0d\xfe\xed" and
                int.from_bytes(payload[i+4:i+8],"big")==len(payload)-i]
    pos,=candidates
    kernel=gzip.decompress(payload[:pos])
    check(len(kernel)==0x300400 and kernel[56:60]==b"ARM\x64","kernel layout")
    top=FirmwareVolume(kernel[1024:])
    check(top.valid_header and top.process(),"UEFI parser rejected the FD")
    sec,nested=top.firmware_filesystems[0].files
    check((sec.type,nested.type)==(3,11),"SEC and FV file")
    guide=nested.sections[0].parsed_object
    main=guide.subsections[-1].parsed_object
    check(isinstance(main,FirmwareVolume) and main.valid_header,"guided FV")
    records=main.firmware_filesystems[0].files
    check(records[0].type==240 and records[1].type==2 and records[2].type==5,"v5 pad/priority/core")
    return {"boot_sha256":h(b),"boot_bytes":len(b),"shim":h(kernel[:1024]),"fd":h(kernel[1024:]),
            "dtb":h(payload[pos:]),"sec":h(sec._data),"main":h(main._data),"main_size":main.size,
            "apriori":h(records[1].sections[0].data),"including_pad":len(records),
            "file_types":dict(collections.Counter(f"0x{r.type:02x}" for r in records))},records


def verify(original,modified,build):
    a,original_files=read(original)
    b,modified_files=read(modified)
    check(a["boot_sha256"]=="37fe70f4e6927323105d9f91995181dccf25f1d5fab4f4d810cbeeed008065d1","base")
    check(all(a[k]==b[k] for k in ("shim","sec","dtb","apriori")),"header or base drift")
    check(a["including_pad"]==118 and b["including_pad"]==118,"file counts")
    check([i for i,(x,y) in enumerate(zip(original_files,modified_files)) if x._data!=y._data]==[27,57,113,114,115],"unexpected FFS delta")
    delta={}
    for idx,want,identity in [
        (27,[3864,3865,3866,29648,29649,29650,29651],"eedf31d207100fe28f72ce00d3ddc7f17284220a38351f12efae79279383035d"),
        (57,[3864,3865,3866,28308,28309,28310,28311,35272,35273],"d69fda75c89020f7bb13362f55d17037ff6ebddec29d8fa6ad5104a497429c21")]:
        src,dst=[bytes(ff[idx]._data) for ff in (original_files,modified_files)]
        delta[str(idx)]=[i for i,(x,y) in enumerate(zip(src,dst)) if x!=y]
        check(len(src)==len(dst)==61562 and delta[str(idx)]==want,"unexpected provider delta")
        check(h(dst)==identity,"native file hash")
    check([r.guid for r in original_files]==[r.guid for r in modified_files],"FFS GUID order")
    check(len(set(r.guid for r in modified_files))==118,"duplicate FFS GUID")
    check(b["fd"]==h((build/"SILICIUM_UEFI.fd").read_bytes()) and
          b["main"]==h((build/"FVMAIN.Fv").read_bytes()),"standalone volume mismatch")
    extensions=[]
    for f in modified_files[-8:]:
        check(f.type==7 and [s.type for s in f.sections]==[19,16,21],"new DXE layout")
        dep,exe,ui=f.sections
        name=ui.data.decode("utf-16-le").rstrip("\0")
        check(name.startswith("Np05jSc") and name.isalnum() and name.endswith("Dxe"),"driver name")
        check(exe.data==(build/"Drivers"/(name+".efi")).read_bytes(),"compiled driver differs")
        off=struct.unpack_from("<I",exe.data,60)[0]
        check(exe.data[off:off+6]==b"PE\0\0\x64\xaa","AArch64")
        extensions.append(dict(name=name,guid=str(uuid.UUID(bytes_le=f.guid)),ffs_sha256=h(f._data),
                               depex=dep.data.hex(),pe_sha256=h(exe.data)))
    return dict(uefi_firmware=importlib.metadata.version("uefi-firmware"),
                base=a,candidate=b,retained_full_ffs_including_pad=113,native_ffs_delta_offsets=delta,
                compiled_drivers_equal=8,drivers=extensions,physical_test=False)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("base","image","build","out"):
        p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args()
    result=verify(a.base,a.image,a.build)
    a.out.write_text(json.dumps(result,indent=2)+"\n")
    print("PASS independent volumes and all eight compiled driver bodies")
