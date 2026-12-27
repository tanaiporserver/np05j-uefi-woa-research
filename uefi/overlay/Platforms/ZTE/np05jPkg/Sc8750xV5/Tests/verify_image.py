#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Check a supplied SC8 boot.img with the Python standard library. Never opens devices."""
import argparse
import json
from pathlib import Path
import sys
sys.dont_write_bytecode=True
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from Tools.v5_image import BASES, decode, digest, files, need, verify, words, store
from Tools.v5_image import check_extension, num, DRIVERS, PROFILE

DEP=bytes.fromhex("02dd6be0ff0761a6467bb25a9c7ec5275c028e0897ebdfcfc649be4bd906a5b20e86"
                  "02f729125eb6d76059828689359572f926030308")


def check(image, original=None, extension=None, expected=None):
    blob=image.read_bytes()
    if expected:
        need(digest(blob)==expected.lower(),"unexpected boot SHA-256")
    x=decode(blob)
    items=x["records"]
    need(len(items)==118 and len(x["inner"])<0x500000,"wrong profile")
    # Independent of any supplied base, recover the original FV by undoing
    # the append and restoring length, block count and checksum for pinned v6b or v5.
    matched = None
    fv = None
    for bhash, spec in BASES.items():
        cand = bytearray(x["inner"][:items[-8].pos]) + bytearray([255]) * spec["free_tail"]
        if len(cand) % 4096 != 0:
            continue
        store(cand, 32, len(cand), 8)
        store(cand, 56, len(cand) // 4096)
        store(cand, 50, 0, 2)
        store(cand, 50, -words(cand[:72]) & 65535, 2)
        if digest(cand) == spec["inner"] and files(cand) == items[:-8]:
            matched = (bhash, spec)
            fv = cand
            break
    need(matched is not None, "unrecognized base FV origin (neither v6b nor v5)")
    base_hash, spec = matched
    need(digest(x["shim"])=="82b797d8544ad87987b0d8530039611b5ef6073b41179fee8e8b9089e12a792b",
         "BootShim changed")
    need(digest(x["dtb"])=="c0f2845a7f67135c261fad37c15188169e9bfecc81c8c8d2589c783896e96d68",
         "boot DTB changed")
    sec=files(x["fd"])[0]
    need(digest(next(b for t,b in sec.sections() if t==18))==
         "7b77653cb124865a94b73140e152b49d4c03bac0f33330a2d7dacb3539fbe850","SEC changed")
    need(len(items[1].sections()[0][1])==spec["apriori"]*16, f"{spec['label']} APRIORI mismatch")
    drivers=[]
    for r,role in zip(items[-8:],DRIVERS):
        row=r.details()
        name="Np05jSc"+role+"Dxe"
        inf=(PROFILE/(name+".inf")).read_text()
        file_id,=[line.split("=")[1].strip() for line in inf.splitlines() if "FILE_GUID" in line]
        need((row["name"],r.id,r.kind,row["sections"])==(name,file_id.upper(),7,[19,16,21]),"new DXE identity")
        dep,pe,ui=[v for _,v in r.sections()]
        need(dep==(DEP if role=="AcpiPlatform" else b"\x06\x08"),"DEPEX mismatch")
        off=num(pe,60)
        need(pe[:2]==b"MZ" and pe[off:off+6]==b"PE\0\0\x64\xaa" and num(pe,off+92,2)==11,
             "AArch64 DXE driver required")
        drivers.append(row["name"])
    if extension:
        need([f.data for f in check_extension(extension.read_bytes())]==[f.data for f in items[-8:]],
             "candidate and separately compiled drivers differ")
    if original:
        base=original.read_bytes()
        need(digest(base)==base_hash,"wrong base")
        control=decode(base)
        need(control["fd"][:65536]==x["fd"][:65536] and control["inner"]==fv,
             "original bytes differ")
        if extension:
            verify(base,blob,extension.read_bytes())
    return dict(base_profile=spec["label"],base_sha256=base_hash,boot_sha256=digest(blob),boot_bytes=len(blob),
                inner_fv_sha256=digest(x["inner"]),
                original_inner_fv_recovered=True,original_inner_ffs_excluding_pad=spec["records"]-1,
                apriori_entries=spec["apriori"],
                compiled_volume_compared=bool(extension),original_boot_compared=bool(original),
                additions=drivers,hardware_tested=False)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("image",type=Path)
    p.add_argument("--base",type=Path)
    p.add_argument("--extension",type=Path)
    p.add_argument("--sha256",help="optionally check an independently obtained release hash")
    a=p.parse_args()
    print(json.dumps(check(a.image,a.base,a.extension,a.sha256),indent=2))
