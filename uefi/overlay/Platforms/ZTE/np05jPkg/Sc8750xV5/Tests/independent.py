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
    check(a["boot_sha256"]=="a56897f9bfe78275a4e1e600d91b2e663126502c85c001fbd791c244d1eb4225","base")
    check(all(a[k]==b[k] for k in ("shim","sec","dtb","apriori")),"header or base drift")
    check(a["including_pad"]==110 and b["including_pad"]==118,"file counts")
    check(all(x._data==y._data for x,y in zip(original_files,modified_files)),"retained FFS changed")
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
                base=a,candidate=b,retained_full_ffs_including_pad=110,
                compiled_drivers_equal=8,drivers=extensions,physical_test=False)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("base","image","build","out"):
        p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args()
    result=verify(a.base,a.image,a.build)
    a.out.write_text(json.dumps(result,indent=2)+"\n")
    print("PASS independent volumes and all eight compiled driver bodies")
