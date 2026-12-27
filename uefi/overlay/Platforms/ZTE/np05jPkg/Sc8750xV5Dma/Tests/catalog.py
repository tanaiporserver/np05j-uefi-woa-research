#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Describe every retained FFS and each new DXE. A separate checkout FV is optional."""
from pathlib import Path
import argparse
from collections import Counter
import csv
import json
import sys
sys.dont_write_bytecode=True
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from Tools.v5_image import decode, digest, need, guid, files, V5, native_profile


def catalog(a):
    base=a.base.read_bytes()
    boot=a.image.read_bytes()
    need(digest(base)==V5,"expected v5")
    old=decode(base)
    new=decode(boot)
    need(native_profile(old["records"])==new["records"][:110] and len(new["records"])==118,"FFS delta")
    before={r.id:r for r in old["records"]}
    reference=a.checkout.read_bytes() if a.checkout else None
    check={r.id:r for r in files(reference)} if reference else {}
    apr=old["records"][1].sections()[0][1]
    priorities={guid(apr[i:i+16]):i//16+1 for i in range(0,len(apr),16)}
    rows=[]
    for r in new["records"]:
        s=r.details()
        o=before.get(r.id)
        f=check.get(r.id)
        classification="" if not reference else (
            "absent" if not f else "equal" if f.data==r.data else "different")
        rows.append(dict(guid=r.id,name=s["name"],type=f"0x{r.kind:02X}",
                         action="pad" if r.kind==240 else "replaced" if o and o.data!=r.data else "retained" if o else "added",
                         apriori=priorities.get(r.id,""),base_offset=hex(o.pos) if o else "",
                         offset=hex(r.pos),bytes=len(r.data),sha256=s["sha256"],
                         executable_sha256=s["pe_sha256"] or "",
                         checkout_ffs=classification,checkout_sha256=digest(f.data) if f else ""))
    a.out.mkdir(parents=True,exist_ok=True)
    with (a.out/"firmware-files.csv").open("w",encoding="utf-8-sig",newline="") as fp:
        writer=csv.DictWriter(fp,fieldnames=rows[0])
        writer.writeheader()
        writer.writerows(rows)
    summary={"base_sha256":digest(base),"boot_sha256":digest(boot),
             "control_inner_bytes":len(old["inner"]),"dma_inner_bytes":len(new["inner"]),
             "apriori":len(priorities),"delta":dict(Counter(r["action"] for r in rows))}
    if reference:
        summary["checkout"]={
            "scope":"Existing Build/np05jPkg/RELEASE_CLANGPDB/FV/FVMAIN.Fv at the time of comparison, excluded from the build",
            "sha256":digest(reference),"length":len(reference),
            "files_without_pad":sum(r.kind!=240 for r in check.values()),
            "same_guid_comparison_to_retained":dict(Counter(r["checkout_ffs"] for r in rows if r["action"]=="retained"))}
    (a.out/"origin.json").write_text(json.dumps(summary,indent=2)+"\n")
    print(json.dumps(summary))


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--base",type=Path,required=True)
    cli.add_argument("--image",type=Path,required=True)
    cli.add_argument("--out",type=Path,required=True)
    cli.add_argument("--checkout",type=Path)
    catalog(cli.parse_args())
