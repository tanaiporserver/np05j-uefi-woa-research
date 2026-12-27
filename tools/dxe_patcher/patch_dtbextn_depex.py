#!/usr/bin/env python3
"""
NP05J Phase 1 & Phase 2: Fail-Closed DtbExtn DEPEX Patcher, Hardener, & DxeCore DAG Simulator.

Phase 1 (--apply):
  Adds gEfiDtbExtnProtocolGuid (0389b776-625f-11eb-83be-c741a913de34) to all 19 PakalaLAA
  consumer .depex files under Mu-Silicium/Binaries/np05j/QcomPkg/Drivers/.

Phase 2 (--apply-phase2):
  Adds verified implicit runtime protocol dependencies discovered by scan_dtbextn_locate_protocol.py
  so graduated Wave 1 + Wave 2 drivers (removed from APRIORI.inc) dispatch deterministically
  under pure EDK2 DxeCore DEPEX evaluation with zero missing providers or circular deadlocks:
    - PILProxyDxe  : + ChipInfo
    - PILDxe       : + Scm, ChipInfo
    - UCDxe        : + HalIommu
    - UsbConfigDxe : + HalIommu, I2C, UsbPwrCtrl, SPMI
    - UFSDxe       : + PlatformInfo, HalIommu, AcpiPlatform, Scm (Wave 3 prep)
    - PmicDxeLa    : + PlatformInfo, Scm (Wave 3 prep)

Usage:
  python3 tools/dxe_patcher/patch_dtbextn_depex.py --apply --verify
  python3 tools/dxe_patcher/patch_dtbextn_depex.py --apply-phase2 --verify
  python3 tools/dxe_patcher/patch_dtbextn_depex.py --verify-image Mu-Silicium/Mu-np05j.img --simulate-dag
"""

import argparse
import hashlib
import lzma
import os
import shutil
import struct
import sys
import uuid
import zlib

REPO_ROOT = "/home/antigravity/np05j-woa"
BIN_DRIVERS = os.path.join(REPO_ROOT, "Mu-Silicium/Binaries/np05j/QcomPkg/Drivers")
BACKUP_DIR = os.path.join(REPO_ROOT, "out/backups/depex_pre_dtbextn")

DTB_EXTN_UUID = uuid.UUID("0389b776-625f-11eb-83be-c741a913de34")
DTB_EXTN_LE = DTB_EXTN_UUID.bytes_le
LZMA_GUID = uuid.UUID("ee4e5898-3914-4259-9d6e-dc7bd79403cf")
APRIORI_DXE_GUID = uuid.UUID("fc510ee7-ffdc-11d4-bd41-0080c73c8881")

PROVIDER_REL = "EnvDxe/EnvDxeEnhanced"
CONSUMER_RELS = [
    "MailboxDxe/MailboxDxe",
    "VcsDxe/VcsDxe",
    "ClockDxe/ClockDxe",
    "RNGDxe/RngDxe",
    "TLMMDxe/TLMMDxe",
    "QupDxe/QupDxe",
    "I2CDxe/I2CDxe",
    "PmicDxe/PmicDxeLa",
    "UFSDxe/UFSDxe",
    "TsensDxe/TsensDxe",
    "PILProxyDxe/PILProxyDxe",
    "PILDxe/PILDxe",
    "GLinkDxe/GLinkDxe",
    "SPIDxe/SPIDxe",
    "UsbfnDwc3Dxe/UsbfnDwc3Dxe",
    "UsbDeviceDxe/UsbDeviceDxe",
    "UsbConfigDxe/UsbConfigDxe",
    "ButtonsDxe/ButtonsDxe",
    "UCDxe/UCDxe",
]

# Phase 2 verified implicit protocol dependencies (strictly verified live providers; NO absent/optional GUIDs!)
G_CHIPINFO = "b0760469-970c-487a-a4b5-28db7b45cef1"
G_PLATFORMINFO = "157a5c45-21b2-43c5-ba7c-822fee5fe599"
G_SCM = "77ed108d-8524-4b8b-9d2e-34987aecb9c1"
G_HALIOMMU = "54b6d3b4-5d33-4f91-8600-6c41d5deb19a"
G_ACPIPLATFORM = "570800be-5485-4e42-986a-8a4fc4fdc8d4"
G_I2C = "b27ae8b1-3e10-4d07-ab5c-eb9a6dc6fa8f"
G_USBPWRCTRL = "e07df17e-e79e-4150-9378-50623a14994a"
G_SPMI = "fa5f306b-f47d-4ac4-a47d-882f8204ec30"

PHASE2_EXTRA_DEPS = {
    "PILProxyDxe/PILProxyDxe": [G_CHIPINFO],
    "PILDxe/PILDxe": [G_SCM, G_CHIPINFO],
    "UCDxe/UCDxe": [G_HALIOMMU],
    "UsbConfigDxe/UsbConfigDxe": [G_HALIOMMU, G_I2C, G_USBPWRCTRL, G_SPMI],
    "UFSDxe/UFSDxe": [G_PLATFORMINFO, G_HALIOMMU, G_ACPIPLATFORM, G_SCM],
    "PmicDxe/PmicDxeLa": [G_PLATFORMINFO, G_SCM],
}

# EDK2 DXE DEPEX Opcodes (PI Spec Vol 2, Table 10-1)
OP_BEFORE = 0x00
OP_AFTER = 0x01
OP_PUSH = 0x02
OP_AND = 0x03
OP_OR = 0x04
OP_NOT = 0x05
OP_TRUE = 0x06
OP_FALSE = 0x07
OP_END = 0x08
OP_SOR = 0x09


def validate_depex(raw):
    """Fail-closed EDK2 DXE DEPEX RPN bytecode validator. Returns (tokens, pushed_guids)."""
    if not raw or raw[-1] != OP_END:
        raise ValueError(f"DEPEX does not end with OP_END (0x08): {raw.hex()}")
    i = 0
    stack = 0
    tokens = []
    guids = []
    saw_end = False
    while i < len(raw):
        if saw_end:
            raise ValueError(f"Trailing bytes after OP_END at offset {i}")
        op = raw[i]
        i += 1
        if op in (OP_BEFORE, OP_AFTER):
            if i + 16 > len(raw):
                raise ValueError("Truncated BEFORE/AFTER GUID")
            g = str(uuid.UUID(bytes_le=raw[i : i + 16]))
            i += 16
            tokens.append((op, g))
            guids.append(g)
        elif op == OP_PUSH:
            if i + 16 > len(raw):
                raise ValueError("Truncated PUSH GUID")
            g = str(uuid.UUID(bytes_le=raw[i : i + 16]))
            i += 16
            stack += 1
            tokens.append((op, g))
            guids.append(g)
        elif op in (OP_TRUE, OP_FALSE):
            stack += 1
            tokens.append((op, None))
        elif op in (OP_AND, OP_OR):
            if stack < 2:
                raise ValueError(f"RPN stack underflow on op 0x{op:02x}")
            stack -= 1
            tokens.append((op, None))
        elif op == OP_NOT:
            if stack < 1:
                raise ValueError("RPN stack underflow on NOT")
            tokens.append((op, None))
        elif op == OP_SOR:
            tokens.append((op, None))
        elif op == OP_END:
            saw_end = True
            tokens.append((op, None))
        else:
            raise ValueError(f"Unknown DEPEX opcode 0x{op:02x} at offset {i - 1}")
    if stack != 1:
        raise ValueError(f"Unexpected final RPN stack depth {stack} (expected 1)")
    return tokens, guids


def eval_depex(raw, installed_protocols):
    """Evaluate EDK2 DXE DEPEX RPN bytecode against a set of installed protocol GUID strings."""
    tokens, _ = validate_depex(raw)
    st = []
    for op, g in tokens:
        if op == OP_PUSH:
            st.append(g in installed_protocols)
        elif op == OP_TRUE:
            st.append(True)
        elif op == OP_FALSE:
            st.append(False)
        elif op == OP_AND:
            b, a = st.pop(), st.pop()
            st.append(a and b)
        elif op == OP_OR:
            b, a = st.pop(), st.pop()
            st.append(a or b)
        elif op == OP_NOT:
            st.append(not st.pop())
        elif op in (OP_BEFORE, OP_AFTER, OP_SOR, OP_END):
            pass
    return bool(st[-1])


def append_guid_depex(raw, target_guid_str):
    """Idempotently AND a protocol GUID onto a validated DXE DEPEX bytecode."""
    _, guids = validate_depex(raw)
    if target_guid_str in guids:
        return raw, False
    g_le = uuid.UUID(target_guid_str).bytes_le
    if raw == bytes([OP_TRUE, OP_END]):
        new_raw = bytes([OP_PUSH]) + g_le + bytes([OP_END])
    else:
        new_raw = raw[:-1] + bytes([OP_PUSH]) + g_le + bytes([OP_AND, OP_END])
    _, new_guids = validate_depex(new_raw)
    if new_guids.count(target_guid_str) != 1:
        raise RuntimeError(f"Post-patch validation failed for {target_guid_str}")
    return new_raw, True


def apply_phase1():
    os.makedirs(BACKUP_DIR, exist_ok=True)
    patched = 0
    already = 0
    for rel in CONSUMER_RELS:
        dp = os.path.join(BIN_DRIVERS, rel + ".depex")
        orig = open(dp, "rb").read()
        bak = os.path.join(BACKUP_DIR, rel.replace("/", "_") + ".depex")
        if not os.path.exists(bak):
            shutil.copy2(dp, bak)
        new_raw, changed = append_guid_depex(orig, str(DTB_EXTN_UUID))
        if changed:
            open(dp, "wb").write(new_raw)
            patched += 1
            print(f"  [P1 PATCHED] {rel:30s} {len(orig):3d}B -> {len(new_raw):3d}B")
        else:
            already += 1
    prov_dp = os.path.join(BIN_DRIVERS, PROVIDER_REL + ".depex")
    _, pguids = validate_depex(open(prov_dp, "rb").read())
    if str(DTB_EXTN_UUID) in pguids:
        raise RuntimeError("CIRCULAR DEPEX ERROR: EnvDxeEnhanced depends on DtbExtn!")
    print(f"Phase 1: patched={patched}, already_present={already}")


def apply_phase2():
    apply_phase1()
    patched = 0
    for rel, extra_guids in PHASE2_EXTRA_DEPS.items():
        dp = os.path.join(BIN_DRIVERS, rel + ".depex")
        cur = open(dp, "rb").read()
        orig_len = len(cur)
        added = []
        for g in extra_guids:
            cur, ch = append_guid_depex(cur, g)
            if ch:
                added.append(g[:8])
        if added:
            open(dp, "wb").write(cur)
            patched += 1
            print(f"  [P2 PATCHED] {rel:30s} {orig_len:3d}B -> {len(cur):3d}B (+{', '.join(added)})")
        else:
            print(f"  [P2 OK/SKIP] {rel:30s} {orig_len:3d}B (already hardened)")
    print(f"Phase 2 binary DEPEX hardening complete: updated={patched}/{len(PHASE2_EXTRA_DEPS)}")


def verify_disk(check_phase2=False):
    ok = 0
    fail = 0
    for rel in CONSUMER_RELS:
        dp = os.path.join(BIN_DRIVERS, rel + ".depex")
        try:
            raw = open(dp, "rb").read()
            _, guids = validate_depex(raw)
            if guids.count(str(DTB_EXTN_UUID)) != 1:
                print(f"  [FAIL] {rel}: DtbExtn count = {guids.count(str(DTB_EXTN_UUID))}")
                fail += 1
                continue
            if check_phase2 and rel in PHASE2_EXTRA_DEPS:
                miss = [g for g in PHASE2_EXTRA_DEPS[rel] if g not in guids]
                if miss:
                    print(f"  [FAIL] {rel}: missing Phase 2 GUIDs {miss}")
                    fail += 1
                    continue
            ok += 1
        except Exception as e:
            print(f"  [FAIL] {rel}: {e}")
            fail += 1
    prov_dp = os.path.join(BIN_DRIVERS, PROVIDER_REL + ".depex")
    _, pguids = validate_depex(open(prov_dp, "rb").read())
    if str(DTB_EXTN_UUID) in pguids:
        print("  [FAIL] EnvDxeEnhanced has circular DtbExtn DEPEX!")
        fail += 1
    print(f"Disk DEPEX verify (phase2={check_phase2}): {ok}/{len(CONSUMER_RELS)} PASS, {fail} FAIL")
    return fail == 0


def parse_boot_fv(img_path):
    raw = open(img_path, "rb").read()
    gz_idx = raw.find(b"\x1f\x8b\x08")
    buf = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(raw[gz_idx:]) if gz_idx >= 0 else raw

    mods = []
    apriori_guids = []

    def parse_sec(sbuf, g):
        off, ui, dep, pe = 0, "", b"", b""
        while off + 4 <= len(sbuf):
            sz = sbuf[off] | (sbuf[off + 1] << 8) | (sbuf[off + 2] << 16)
            st = sbuf[off + 3]
            hl = 4
            if sz == 0xFFFFFF:
                if off + 8 > len(sbuf):
                    break
                sz = struct.unpack_from("<I", sbuf, off + 4)[0]
                hl = 8
            if sz < hl or off + sz > len(sbuf):
                break
            pl = sbuf[off + hl : off + sz]
            if st == 0x15:
                ui = pl.decode("utf-16le", "ignore").rstrip("\x00")
            elif st == 0x13:
                dep = pl
            elif st in (0x10, 0x12):
                pe = pl
            elif st == 0x17:
                parse_fv(pl)
            elif st == 0x02 and len(pl) >= 20 and uuid.UUID(bytes_le=pl[:16]) == LZMA_GUID:
                doff = struct.unpack_from("<H", pl, 16)[0]
                try:
                    parse_sec(lzma.decompress(pl[doff - hl :] if doff >= hl else pl[20:]), g)
                except Exception:
                    pass
            off = (off + sz + 3) & ~3
        return ui, dep, pe

    def parse_fv(fbuf):
        idx = fbuf.find(b"_FVH")
        if idx < 0x28:
            return
        fbuf = fbuf[idx - 0x28 :]
        fv_len = struct.unpack_from("<Q", fbuf, 0x20)[0]
        hdr_len = struct.unpack_from("<H", fbuf, 0x30)[0]
        ext_off = struct.unpack_from("<H", fbuf, 0x34)[0]
        off = (
            ((ext_off + struct.unpack_from("<I", fbuf, ext_off + 16)[0] + 7) & ~7)
            if (ext_off and ext_off + 20 <= len(fbuf))
            else ((hdr_len + 7) & ~7)
        )
        end = min(len(fbuf), fv_len)
        while off + 24 <= end:
            hdr = fbuf[off : off + 24]
            if hdr == b"\xff" * 24 or hdr == b"\x00" * 24:
                break
            g = str(uuid.UUID(bytes_le=hdr[:16]))
            ft, at = hdr[18], hdr[19]
            sz = hdr[20] | (hdr[21] << 8) | (hdr[22] << 16)
            hsz = 24
            if (at & 1) and sz == 0:
                sz = struct.unpack_from("<Q", fbuf, off + 24)[0]
                hsz = 32
            if sz < hsz or off + sz > end:
                break
            if g == str(APRIORI_DXE_GUID):
                body = fbuf[off + hsz : off + sz]
                # RAW section or RAW FFS
                if ft == 0x01:
                    ap = body
                else:
                    ap = body[4:] if len(body) > 4 else b""
                for k in range(0, len(ap) - 15, 16):
                    apriori_guids.append(str(uuid.UUID(bytes_le=ap[k : k + 16])))
            elif ft not in (0xF0, 0x01):
                ui, dep, pe = parse_sec(fbuf[off + hsz : off + sz], g)
                mods.append((g, ft, ui or g, dep, pe))
            off = (off + sz + 7) & ~7

    pos = 0
    while True:
        i = buf.find(b"_FVH", pos)
        if i < 0:
            break
        if i >= 0x28:
            fl = struct.unpack_from("<Q", buf, i - 0x28 + 0x20)[0]
            if 0x1000 <= fl <= len(buf) - (i - 0x28):
                parse_fv(buf[i - 0x28 : i - 0x28 + fl])
                pos = i - 0x28 + fl
                continue
        pos = i + 4
    return raw, mods, apriori_guids


def verify_and_simulate(img_path, simulate_dag=False):
    raw, mods, apriori_guids = parse_boot_fv(img_path)
    apriori_set = set(apriori_guids)

    pe_with_dtb, dep_with_dtb, missing_dep, invalid_dep = [], [], [], []
    graduated_dtb = []
    for g, ft, ui, dep, pe in mods:
        has_pe = bool(pe and DTB_EXTN_LE in pe)
        has_dep = False
        if dep:
            try:
                _, dguids = validate_depex(dep)
                has_dep = str(DTB_EXTN_UUID) in dguids
            except Exception as e:
                invalid_dep.append((ui, str(e)))
        if has_pe:
            pe_with_dtb.append(ui)
        if has_dep:
            dep_with_dtb.append(ui)
            if g not in apriori_set:
                graduated_dtb.append(ui)
        if has_pe and not has_dep and ui != "EnvDxeEnhanced":
            missing_dep.append(ui)

    print(f"=== BOOT IMAGE FV DEPEX VERIFY: {img_path} ===")
    print(f"  SHA-256           : {hashlib.sha256(raw).hexdigest()}")
    print(f"  Size              : {len(raw)} B")
    print(f"  APRIORI DXE count : {len(apriori_guids)}")
    print(f"  PE embeds DtbExtn ({len(pe_with_dtb)}): {sorted(pe_with_dtb)}")
    print(f"  DEPEX has DtbExtn ({len(dep_with_dtb)}): {sorted(dep_with_dtb)}")
    print(f"  LIVE DEPEX-driven ({len(graduated_dtb)}): {sorted(graduated_dtb)}")
    print(f"  Missing DEPEX     ({len(missing_dep)}): {sorted(missing_dep)}")
    print(f"  Invalid DEPEX     ({len(invalid_dep)}): {invalid_dep}")

    ok = len(dep_with_dtb) == 19 and len(missing_dep) == 0 and len(invalid_dep) == 0

    if simulate_dag:
        # Simulate EDK2 DxeCore dispatch:
        # 1. All APRIORI DXE drivers run first, publishing protocols embedded/installed by them.
        # 2. Remaining DXE drivers (ft == 0x07) dispatch iteratively whenever eval_depex(dep, installed) is True.
        print("\n=== EDK2 DxeCore DISPATCH DAG SIMULATION ===")
        # Collect all GUIDs referenced across all DEPEXes to know which protocols exist
        all_dep_guids = set()
        dxe_drivers = []
        by_guid = {}
        for g, ft, ui, dep, pe in mods:
            by_guid[g] = (g, ft, ui, dep, pe)
            if ft == 0x07 and dep:
                _, dgs = validate_depex(dep)
                all_dep_guids.update(dgs)
                dxe_drivers.append((g, ui, dep, pe))

        # Approximate protocol installation map: a module provides protocol P if P's GUID is in its PE
        # AND (either it's a known provider or not solely a consumer via DEPEX).
        # More conservatively: exclude GUIDs that are IN the module's own DEPEX!
        def provides_guids(ui, dep, pe):
            if not pe:
                return set()
            own_dep = set(validate_depex(dep)[1]) if dep else set()
            out = set()
            if ui == "PcdDxe":
                out.add("13a3f0f6-264a-3ef0-f2e0-dec512342f34")
            for pg in all_dep_guids:
                if pg not in own_dep and uuid.UUID(pg).bytes_le in pe:
                    out.add(pg)
            return out

        installed = set()
        dispatched = []
        dispatched_set = set()

        # Pass 0: APRIORI DXE
        for ag in apriori_guids:
            if ag in by_guid:
                g, ft, ui, dep, pe = by_guid[ag]
                installed |= provides_guids(ui, dep, pe)
                dispatched.append(("APRIORI", ui))
                dispatched_set.add(g)

        # Iterative DEPEX dispatch waves
        wave = 1
        while True:
            progressed = []
            for g, ui, dep, pe in dxe_drivers:
                if g in dispatched_set:
                    continue
                if eval_depex(dep, installed):
                    progressed.append((g, ui, dep, pe))
            if not progressed:
                break
            print(f"  [DEPEX Wave {wave}] ({len(progressed)} drivers): {[u for _, u, _, _ in progressed]}")
            for g, ui, dep, pe in progressed:
                installed |= provides_guids(ui, dep, pe)
                dispatched.append((f"WAVE{wave}", ui))
                dispatched_set.add(g)
            wave += 1

        stalled = [(ui, [x[:8] for x in validate_depex(dep)[1] if x not in installed]) for g, ui, dep, _ in dxe_drivers if g not in dispatched_set]
        print(f"  Total DXE drivers dispatched: {len(dispatched_set)}/{len(dxe_drivers) + len([g for g in apriori_guids if g in by_guid and by_guid[g][1] != 0x07])}")
        print(f"  Stalled / Unsatisfied DXEs ({len(stalled)}): {stalled}")

        # Verify critical NP05J ordering invariants!
        order_idx = {ui: idx for idx, (_, ui) in enumerate(dispatched)}
        invariants = [
            ("IortDtDxe", "EnvDxeEnhanced"),
            ("EnvDxeEnhanced", "TsensDxe"),
            ("EnvDxeEnhanced", "PILProxyDxe"),
            ("EnvDxeEnhanced", "PILDxe"),
            ("EnvDxeEnhanced", "GLinkDxe"),
            ("EnvDxeEnhanced", "SPIDxe"),
            ("EnvDxeEnhanced", "UsbfnDwc3Dxe"),
            ("EnvDxeEnhanced", "UsbDeviceDxe"),
            ("EnvDxeEnhanced", "UsbConfigDxe"),
            ("EnvDxeEnhanced", "ButtonsDxe"),
            ("EnvDxeEnhanced", "UCDxe"),
            ("GLinkDxe", "Np05jPmicGlinkDxe"),
            ("GunyahRmDxe", "Np05jUsbCTypeCDxe"),
            ("Np05jPmicGlinkDxe", "Np05jUsbCTypeCDxe"),
            ("ClockDxe", "Np05jCpuPerfDxe"),
            ("ClockDxe", "Np05jGpuPrepDxe"),
            ("ClockDxe", "Np05jPcie0Dxe"),
            ("Np05jHalIommuDxe", "UFSDxe"),
            ("Np05jHalIommuDxe", "GunyahRmDxe"),
            ("Np05jHalIommuDxe", "UsbConfigDxe"),
            ("Np05jHalIommuDxe", "UCDxe"),
        ]
        inv_fail = 0
        for a, b in invariants:
            ia, ib = order_idx.get(a), order_idx.get(b)
            if ia is None or ib is None or not (ia < ib):
                print(f"  [INVARIANT FAIL] {a}({ia}) < {b}({ib})")
                inv_fail += 1
        print(f"  Ordering invariants checked: {len(invariants) - inv_fail}/{len(invariants)} PASS")
        if stalled or inv_fail:
            ok = False

    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--apply", action="store_true", help="Apply Phase 1 (DtbExtn in 19 consumer .depex)")
    ap.add_argument("--apply-phase2", action="store_true", help="Apply Phase 1 + Phase 2 implicit DEPEX hardening")
    ap.add_argument("--verify", action="store_true", help="Verify .depex files on disk")
    ap.add_argument("--verify-image", metavar="BOOT_IMG", help="Verify built boot.img FV DEPEXes")
    ap.add_argument("--simulate-dag", action="store_true", help="Run full EDK2 DxeCore dispatch DAG simulation")
    args = ap.parse_args()
    if not (args.apply or args.apply_phase2 or args.verify or args.verify_image):
        ap.print_help()
        sys.exit(2)
    if args.apply_phase2:
        apply_phase2()
    elif args.apply:
        apply_phase1()
    if args.verify:
        if not verify_disk(check_phase2=args.apply_phase2):
            sys.exit(1)
    if args.verify_image:
        if not verify_and_simulate(args.verify_image, simulate_dag=args.simulate_dag):
            sys.exit(1)


if __name__ == "__main__":
    main()
