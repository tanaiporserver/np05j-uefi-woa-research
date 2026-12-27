#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Dispatch SC8 under EDK II AArch64 virt with controlled dependencies.
Modes 8 to 12 use v5 ACPI providers extracted from the tested boot.img.
Modes 10 and 12 combine them and SC8 in one FV. Mode 11 is a v5 ACPI-only control.
All media are local temporary files. Does not boot the NP05J kernel or access a device.
"""
import argparse
from pathlib import Path
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from Tools.v5_image import check_extension, decode, digest, need, num, align, words, store, files


def firmware_path():
    for p in (os.getenv("QEMU_EFI"), "/opt/homebrew/share/qemu/edk2-aarch64-code.fd",
              "/usr/share/qemu-efi-aarch64/QEMU_EFI.fd", "/usr/share/qemu/edk2-aarch64-code.fd"):
        if p and Path(p).is_file():
            return Path(p)
    return None


def table_pack(image, mode):
    ffs = [r for r in image["records"] if r.id == "7E374E25-8E01-4FEE-87F2-390C23C606CD"]
    need(len(ffs) == 1, "expected AcpiTables FFS")
    raw = [x for t,x in ffs[0].sections() if t == 25]
    need([x[:4].decode() for x in raw] == "DBG2 FACP GTDT IORT APIC MCFG PPTT DSDT".split(), "table order")
    data = bytearray(b"SC8TEST" + bytes([mode]))
    for blob in raw:
        length = num(blob,4)
        need(36 <= length <= len(blob), "ACPI length")
        table = bytearray(blob[:length])
        table[9] = 0
        table[9] = -sum(table) & 255
        data += table
    return bytes(data)


def native_acpi(image, ext, combined=False):
    # This disposable volume contains four v5 ACPI components and optionally SC8.
    # It is NOT the target volume. Start V093 first as in the v5 APRIORI order.
    pins = {
        "Np05jAcpiPlatformDxe": "b0e9ab0a9eb41b42a887b0fa25ba965c5137078ae073125e0a8802819dd91c44",
        "AcpiTableDxe": "ff68535919628008592a352ca1ac874bc3fcb5e1aa91eb111cd391c1a0cf5d47",
        "AcpiPlatform": "9b2b3bc8ba85f8f72930faa0df8537e5735ffbfc4fc049bd88c01ded68df4b43",
        "AcpiTables": "1291d6a490d1c22142289c8aae9c8a8efe374ffcfc3d8b27a14bc4636ff3b1f2"
    }
    result = bytearray(ext[:72])
    for name, value in pins.items():
        source, = [f for f in image["records"] if f.details()["name"] == name]
        need(digest(source.data) == value, f"changed v5 {name}")
        result += source.data
        result += b"\xff" * (-len(result) % 8)
    checks=list(pins.values())
    if combined:
        for record in check_extension(ext):
            result += record.data
            result += b"\xff" * (-len(result) % 8)
            checks.append(digest(record.data))
    result += b"\xff" * (-len(result) % 4096)
    store(result,32,len(result),8)
    store(result,56,len(result)//4096)
    store(result,50,0,2)
    store(result,50,(-words(result[:72])) & 65535,2)
    need([digest(x.data) for x in files(result)] == checks, "ACPI fixture packaging")
    return bytes(result)


def run(build, directory, qemu, bios, mode, timeout):
    directory.mkdir(parents=True, exist_ok=True)
    boot = (build/"boot.img").read_bytes()
    ext = (build/"SC8.Fv").read_bytes()
    entries = check_extension(ext)
    base = decode(boot)
    need([r.data for r in base['records'][-8:]] == [r.data for r in entries], "test FV differs from boot.img")
    need(0 <= mode <= 12,"invalid fixture")
    prologue = table_pack(base, mode)
    native = native_acpi(base,ext,mode in (10,12)) if mode >= 8 else None
    app = build/"Sc8BootTest.efi"
    need(app.is_file(), "rebuild with --with-test")
    label = f"virt-{mode}"
    log = directory/(label+".log")
    out = directory/(label+"-OEM8.bin")
    with tempfile.TemporaryDirectory(prefix="sc8-virt-") as root:
        d = Path(root)
        disk = d/"fixture.img"
        def m(tool, *args):
            subprocess.run([tool, "-i", disk, *args], cwd=d, check=True)
        m("mformat", "-C", "-T", "32768", "::")
        m("mmd", "::/EFI", "::/EFI/BOOT")
        m("mcopy", app, "::/EFI/BOOT/BOOTAA64.EFI")
        if mode<10:
            m("mcopy", build/"SC8.Fv", "::/SC8.FV")
        if native:
            (d/"v5acpi.fv").write_bytes(native)
            m("mcopy", "v5acpi.fv", "::/V5ACPI.FV")
        (d/"tables.bin").write_bytes(prologue)
        m("mcopy", "tables.bin", "::/TABLES.BIN")
        args = [qemu, "-machine", "virt,acpi=off,gic-version=3", "-cpu", "max", "-accel", "tcg",
                "-m", "512", "-smp", "1", "-nodefaults", "-nic", "none", "-display", "none",
                "-serial", "stdio", "-monitor", "none", "-no-reboot", "-bios", bios,
                "-drive", "if=none,id=qa,format=raw,file=fixture.img",
                "-device", "virtio-blk-device,drive=qa"]
        with log.open("wb") as stream:
            try:
                p = subprocess.run(args, cwd=d, stdin=subprocess.DEVNULL,
                                   stdout=stream, stderr=subprocess.STDOUT, timeout=timeout)
            except subprocess.TimeoutExpired as e:
                raise RuntimeError("QEMU did not terminate, see "+str(log)) from e
        text = re.sub(r"\x1b\[[0-9;?]*[a-zA-Z]", "", log.read_text(errors='replace'))
        print(text[-1800:].strip())
        hits = re.findall(r"SC8: PASS checks=(\d+) mode=(\d+)", text)
        need(p.returncode == 0 and len(hits) == 1 and int(hits[0][1]) == mode, "guest test failure")
        snap=None
        if mode!=11:
            m("mcopy", "::/OEM8.BIN", "snapshot.bin")
            snap = (d/"snapshot.bin").read_bytes()
            need(snap[:4] == b"OEM8" and len(snap) == num(snap,4) == 960 and not sum(snap)%256,
                 "guest OEM8 checksum or size")
            out.write_bytes(snap)
        else:
            need("XSDT entries=7 OEM8=0 IORT=1 FADT->DSDT=1" in text,"ACPI control expected")
        dsdt_sha = None
        if native:
            m("mcopy", "::/DSDT.AML", "dsdt.aml")
            dsdt = (d/"dsdt.aml").read_bytes()
            need(dsdt[:4] == b"DSDT" and num(dsdt,4) == len(dsdt) == 25952 and
                 not sum(dsdt) % 256, "published DSDT")
            if snap:
                need(num(dsdt, 0xc4) == num(snap, 64+64*6+16+5*4)
                     and dsdt[0x5b99] == num(snap,64+64*3+16+4*4), "OEM8 vs published AML")
            if mode in (10,12):
                need(num(snap,64+64*3+4)==0x8000000e and num(snap,64+64*3+16)==0x8000000e,
                     "unexpected GPI provider")
            dsdt_sha = digest(dsdt)
            (directory/(label+"-DSDT.aml")).write_bytes(dsdt)
        report = {"mode":mode, "checks":int(hits[0][0]),"boot_sha256":digest(boot),
                  "test_fv_sha256":digest(ext),"test_app_sha256":digest(app.read_bytes()),
                  "qemu":subprocess.check_output([qemu,"--version"],text=True).splitlines()[0],
                  "firmware_sha256":digest(bios.read_bytes()),"snapshot_sha256":digest(snap) if snap else None,
                  "sc8_loaded":mode!=11, "combined_fv":mode in (10,12),
                  "all_dxe_bytes_equal":True, "hardware_tested":False,
                  "v5_acpi_fv_sha256":digest(native) if native else None, "dsdt_sha256":dsdt_sha,
                  "scope":"QEMU virt / EDK II DXE dispatch with simulated board providers"}
        (directory/(label+".json")).write_text(json.dumps(report,indent=2)+"\n")
        return report


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--build",type=Path,required=True)
    p.add_argument("--out",type=Path,required=True)
    p.add_argument("--bios",type=Path,default=firmware_path())
    p.add_argument("--qemu",default=shutil.which("qemu-system-aarch64"))
    p.add_argument("--timeout",type=int,default=60)
    p.add_argument("--modes",type=int,nargs="+",default=list(range(13)))
    a = p.parse_args()
    need(a.bios and a.qemu, "need qemu-system-aarch64 and --bios")
    results = [run(a.build.resolve(), a.out.resolve(), a.qemu, a.bios.resolve(),
                   mode, a.timeout) for mode in a.modes]
    proof={"modes":[x["mode"] for x in results],
           "checks":sum(x["checks"] for x in results),
           "boot_sha256":digest((a.build/"boot.img").read_bytes()),
           "hardware_tested":False}
    if {8,9,10,11,12} <= set(a.modes):
        tables={i:(a.out/f"virt-{i}-DSDT.aml").read_bytes() for i in range(8,13)}
        ctrl=tables[11]
        need(len(ctrl)==25952 and ctrl==tables[9]==tables[12],"incomplete mask must preserve DSDT")
        need(tables[8]==tables[10],"split and combined DSDT disagree")
        changes=[i for i,(x,y) in enumerate(zip(ctrl,tables[10])) if x!=y]
        need(changes==[9,0xc4,0xc5] and num(ctrl,0xc4)==0 and num(tables[10],0xc4)==0x8025,
             "fixture changed more than ACPI checksum and DPBM")
        proof["v5_acpi_control"]={"control_mode":11,"combined_mode":10,"partial_mode":12,
            "changes":[dict(offset=hex(i),control=ctrl[i],combined=tables[10][i]) for i in changes],
            "partial_identical":True,"split_combined_same_aml":True,"iort_preserved":True,
            "dsdt_length":len(ctrl),"test_mask_only":"0x8025"}
    (a.out/"qemu.json").write_text(json.dumps(proof,indent=2)+"\n")
    print("QEMU cases",len(results),"checks",proof["checks"])
