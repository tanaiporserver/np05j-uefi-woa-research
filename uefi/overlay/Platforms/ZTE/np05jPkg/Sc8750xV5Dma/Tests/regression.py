#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Run the full NP05J v5 + SC8 DMA offline suite. The board is never accessed."""
from pathlib import Path
import argparse
import hashlib
import json
import os
import subprocess
import sys

HERE = Path(__file__).resolve().parent
WIN = HERE.parent/'Tools'/'Windows'

def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def run(a):
    b, out = a.build, a.out
    img, sec = b/'boot.img', a.references/'N001'
    for item in (a.base, img, b/'SC8.Fv', b/'Sc8BootTest.efi', b/'FVMAIN.Fv', sec, a.database,
                 a.firmware, *(a.references/n for n in ('N034','N077','S073','S074','S144')),
                 *(a.trees/(n+'.dtb') for n in ('V00','XB01','SD00'))):
        if not item.is_file():
            raise SystemExit(f'Missing {item}')
    if out.exists() and (not out.is_dir() or any(out.iterdir())):
        raise SystemExit('Use an empty output directory')
    out.mkdir(parents=True,exist_ok=True)
    steps = []
    def step(name,*args,python=sys.executable,tool=None,capture=False):
        log=out/(name+('.json' if capture else '.log'))
        cmd=[str(python),str(tool or HERE/(name+'.py')),*(str(x) for x in args)]
        print('Run', name, flush=True)
        env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1',PYTHONUNBUFFERED='1')
        with log.open('wb') as dest:
            r=subprocess.run(cmd, stdout=dest, stderr=None if capture else subprocess.STDOUT, env=env)
        if r.returncode:
            raise SystemExit(f'{name} failed ({r.returncode}), see {log}')
        steps.append(name)
    def report(name,*args,**opts):
        step(name,*args,'--out',out/(name+'.json'),**opts)
    image=['--image',img]
    base=['--base',a.base]
    refs=['--references',a.references]
    board=['--sec',sec,'--tree',a.trees/'XB01.dtb']
    step('verify_image',img,*base,'--extension',b/'SC8.Fv',capture=True)
    step('catalog',*base,*image,'--out',out)
    report('independent',*base,*image,'--build',b,python=a.uefi_python)
    report('sec_handoff',*base,*image)
    report('dispatch',*base,*image)
    report('reference_init',*image,*refs,'--trees',a.trees)
    report('reference_gpi',*refs)
    report('reference_setup',*image,*refs)
    report('native_calls',*image,*refs,'--database',a.database)
    report('dma_paths',*image)
    report('reference_tre',*image,*refs,'--dma',out/'dma_paths.json')
    report('dma_firmware',*image,*board,'--firmware',a.firmware)
    report('dma_native',*image,*board,*base)
    step('build_reader','--out',out/'Windows-ARM64',tool=WIN/'build_reader.py')
    step('run_qemu','--build',b,'--out',out/'QEMU')
    client=['--exe',out/'Windows-ARM64/ReadSc8.exe','--fixtures',out/'QEMU']
    report('reader',*image,*client,'--dma',out/'dma_paths.json')
    report('dma_handoff',*image,*client)
    summary={'scope':'offline firmware checks only','steps_passed':steps,'hardware_tested':False,
             'image_sha256':sha(img),'base_sha256':sha(a.base),
             'reader_sha256':sha(out/'Windows-ARM64/ReadSc8.exe')}
    (out/'regression.json').write_text(json.dumps(summary,indent=2)+'\n')
    print('PASS',len(steps),'steps',summary['image_sha256'])

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for arg in ('build','base','references','trees','firmware','database','out'):
        parser.add_argument('--'+arg,type=Path,required=True)
    parser.add_argument('--uefi-python',default=sys.executable,help='Python with uefi-firmware 1.17')
    run(parser.parse_args())
