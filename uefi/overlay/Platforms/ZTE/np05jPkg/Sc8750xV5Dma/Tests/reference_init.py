#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Run the reference providers' target discovery and iface_reg paths offline.
Executes N077 and actual N034 or packed V027 DAL property services. Executes
S073's target and common init with the N001 DT protocol over three input DTBs.
The EFI services, optional firmware-loader result and GSI registers are fixtures.
No firmware partition or physical device is accessed.
"""
from pathlib import Path
import argparse
import gc
import json

from reference_gpi import Provider, IMAGES, HW
from dma_native import NativeBus, N001, XB01
from dma_model import DTB, NATIVE
from native_calls import BS, CALLS, RAM, SYS, NOT_FOUND, decode, digest, guid, need

DAL = 'AE37B942-457F-4C91-A196-D9669FD347A3'
PROVIDERS = {
    'N034': '9fbf33965677d7b921a1ef5c6bce96e2882b0ca8597af941e5c088c32aac819b',
    'V027': '1783de84d74534b2b0230132163d7d186196b776f708b71d799bfcf23a9965be'
}
TREES = {
    'XB01': XB01,
    'SD00': '8cf8271c8d3151af2c9122966efde1a33d09e9a92e1be10d4ae31a04ae1c7e93',
    'V00': 'c0f2845a7f67135c261fad37c15188169e9bfecc81c8c8d2589c783896e96d68'
}

def register(q, w, slot, ready, expected):
    """Use the actual, distinct registration ABI for each provider."""
    sc = q.name == 'S073'
    se, proto = (3, 3) if w == 1 else (2, 1)
    req = q.req
    q.write(req, bytes(0x70))
    q.p(req + 8, slot, 1)
    q.p(req + (9 if sc else 12), w, 1 if sc else 4)
    q.p(req + (12 if sc else 16), proto, 4)
    q.p(req + (16 if sc else 20), se, 1)
    for k in (0, 1):
        q.p(req + 0x18 + k*24, 16, 1)
        q.p(req + 0x20 + k*24, 0x110000 + k*0x100)
        q.p(req + 0x28 + k*24, RAM + 0xa000 + k*0x100)
    q.p(req + (0x60 if sc else 0x58), CALLS + 0x900)
    status = HW[w] + 0xf000 + slot*0x4000
    q.p(status, ready, 4)
    q.accesses.clear()
    rc = q.call(q.base + q.entries['register'], req)
    need(rc == expected, f'{q.name} iface_reg {w}/{slot} returned {rc} vs {expected}')
    if not rc:
        handle = q.r(req)
        need(handle and q.r(handle, 1) == slot and q.r(handle + 4, 4) == w and
             q.r(handle + 8, 1) == 1 and q.r(handle + 0x20) == q.ctx, 'registration handle')
        need(q.r(handle + (0xb if sc else 0x11), 1) == se and
             q.r(handle + (0x18 if sc else 0x1c), 4) == proto, 'SE/protocol')
    if q.accesses:
        need(q.accesses[0][:2] == (status, False), 'unexpected first register')
        need(all(status <= a < status + 0x1000 for a,wr,v in q.accesses), 'outside GPII control')
    stores = [[a-status, v] for a,wr,v in q.accesses if wr]
    need(len(stores) == (0 if rc else 16), 'control stores')
    return dict(wrapper=w, slot=slot, fixture_enabled=ready, register_status=rc,
                status_register=hex(status) if q.accesses else None, stores=stores)

def np_init(path, name, data, loader):
    need(digest(data) == PROVIDERS[name], 'NP05J DAL image')
    q = Provider('N077', path)
    # Remove the preconfigured state used by the queue-only reference tests.
    q.write(q.ctx, bytes(0x310))
    q.drivers[name] = data
    d, _ = q.load(name)
    q.p(d + 0x4ff50, BS)
    need(guid(q.bytes(d + 0x33068, 16)) == DAL, 'DAL protocol')
    q.cfg[DAL] = d + 0x330b8
    q.pool = RAM + 0x4000
    def alloc():
        need(q.x(0) == 4 and q.x(1) == 24 and q.pool < RAM + 0x7800, 'DAL allocation')
        q.p(q.x(2), q.pool)
        q.pool += 0x100
        return 0
    q.p(BS + 0x40, CALLS + 0x40)
    q.trap(CALLS + 0x40, alloc)
    steps = []
    def load_status():
        need(q.installed.get(NATIVE) == q.base + 0xc148, 'install before loader')
        steps.append('firmware_result')
        return NOT_FOUND if loader == 'not_found' else 0
    q.trap(q.base + 0x7ff4, lambda: int(loader == 'flashless'))
    q.trap(q.base + 0x63c8, load_status)
    # Observer hooks return None so both DAL lookup routines run to completion.
    def observe(arg):
        steps.append(q.bytes(q.x(arg), 32).split(b'\0')[0].decode())
    q.trap(d + 0x390c, lambda: observe(0))
    q.trap(d + 0x3a7c, lambda: observe(1))
    entry = q.call(q.base + 0x15e8, 0x777, SYS)
    active = loader != 'not_found'
    need(entry == 0 and q.installed == {NATIVE:q.base + 0xc148}, 'protocol installation')
    need(q.r(q.ready, 1) == active and not q.accesses, 'init readiness')
    expected = ([] if loader == 'flashless' else ['firmware_result'])
    if active:
        expected += ['/core/hwengines/gpi', 'tgt_gpi_config']
    need(steps == expected, 'DAL request sequence')
    info = dict(provider=name, loader_fixture=loader, entry_status=entry, installed=True,
                calls=steps, software_ready=active, mmio_during_init=len(q.accesses))
    if active:
        ptr = q.r(q.base + 0x12230)
        need(ptr == d + 0x32600, 'DAL table provenance')
        info.update(table_rva=hex(ptr - d), table_sha256=digest(q.bytes(ptr, 0x160)))
        groups = []
        for j in range(4):
            g = q.ctx + 0xa8*j
            base = q.r(g + 16)
            enabled = q.r(g + 8, 1)
            need(enabled == (j != 0) and base == (0, HW[1], HW[2], 0x7904000)[j], 'wrapper map')
            irqs = []
            if j in HW:
                for i in range(1, 5):
                    q.p(q.h, i, 1)
                    q.p(q.h + 4, j, 4)
                    irq = q.call(q.base + 0x4a54, q.h)
                    need(irq == (311 if j == 1 else 620) + i, 'DAL IRQ')
                    irqs.append(irq)
            groups.append(dict(index=j, enabled=enabled, base=hex(base), type=q.r(g,4), irq_slots_1_4=irqs))
        info['groups'] = groups
    return q, info

def sc_init(path, root, tree):
    q = Provider('S073', path)
    q.blob = (path/'N001').read_bytes()
    q.variant, q.requests = 'normal', []
    q.xbl = (root/'XB01.dtb').read_bytes()
    NativeBus.wire_dt(q)
    data = (root/(tree+'.dtb')).read_bytes()
    need(digest(data) == TREES[tree] and len(data) <= 0x100000, 'reference tree')
    # Same N001 protocol, one whole input blob per isolated guest.
    q.write(0x1100000, data)
    q.write(q.ctx, bytes(0x348))
    q.p(q.base + 0x94e0, q.cfg[DTB])
    q.p(q.base + 0x94e8, BS)
    need(q.bytes(q.base + 0x9500, 5*0x4c) == bytes(5*0x4c), 'fallback array')
    q.call(q.base + 0x36a4, count=160000000)
    q.call(q.base + 0x3984)
    need(q.r(q.ready, 1) == 1 and not q.accesses, 'SC common init')
    groups = []
    for j in range(5):
        g = q.ctx + j*0xa8
        base, enabled = q.r(g + 16), q.r(g + 4, 1)
        need(enabled == (tree == 'SD00'), 'SC active group')
        if j in HW:
            need(base == (HW[j] if enabled else 0), 'SC GSI base')
            need(q.r(g + 28, 4) == (90 + j if enabled else 0), 'SC IRQ')
        groups.append(dict(index=j, enabled=enabled, base=hex(base), type=q.r(g,4),
                           slots=q.r(g + 24,1), irq=q.r(g + 28,4)))
    need(len(q.requests) == (6 if tree == 'SD00' else 1), 'DT requests')
    return q, dict(tree=tree, requests=q.requests, groups=groups, software_ready=True)

def run(a):
    image = a.image.read_bytes()
    packed, = [p for f in decode(image)['records'] if f.kind != 240
               for kind,p in f.sections() if kind == 16 and digest(p) == PROVIDERS['V027']]
    cases = []
    for name, data in [('V027', packed), ('N034', (a.references/'N034').read_bytes())]:
        for loader in ('not_found','success','flashless'):
            q, info = np_init(a.references, name, data, loader)
            rows = []
            for w in HW:
                if info['software_ready']:
                    rows.append(register(q, w, 1, 0, 1))
                    need(rows[-1]['status_register'] and len(q.accesses) == 1, 'GSI disabled')
                    rows.append(register(q, w, 1, 1, 0))
                else:
                    rows.append(register(q, w, 1, 1, 3))
                    need(not q.accesses, 'rejected before MMIO')
            cases.append(dict(info, registrations=rows))
            del q
            gc.collect()
    need(len({x['table_sha256'] for x in cases if x['software_ready']}) == 1, 'DAL tables differ')
    for name in TREES:
        q, info = sc_init(a.references, a.trees, name)
        rows = []
        for w in HW:
            if name == 'SD00':
                rows.append(register(q, w, 1, 0, 1))
                rows.append(register(q, w, 1, 1, 0))
            else:
                rows.append(register(q, w, 1, 1, 1))
                need(not q.accesses, 'no usable wrapper on this tree')
        cases.append(dict(info, registrations=rows))
        del q
        gc.collect()
    good = [c['registrations'] for c in cases if len(c['registrations']) == 4]
    need(len(good) == 5 and all(r == good[0] for r in good), 'iface_reg MMIO differences')
    return dict(scope='offline provider initialization, DAL and DT parsing. Loader status, EFI and GSI modeled',
                image_sha256=digest(image), providers={**PROVIDERS, **{n:x[0] for n,x in IMAGES.items()},'N001':N001},
                trees=TREES, init_count=len(cases), registration_count=sum(len(x['registrations']) for x in cases),
                cases=cases)

if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    for arg in ('image','references','trees','out'):
        p.add_argument('--'+arg, type=Path, required=True)
    args = p.parse_args()
    result = run(args)
    args.out.write_text(json.dumps(result, indent=2, sort_keys=True)+'\n')
    print('PASS target discovery',result['init_count'],'initializations,',result['registration_count'],'registrations')
