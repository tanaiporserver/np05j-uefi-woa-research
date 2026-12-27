#!/usr/bin/env python3
"""Verify staged opt-v29 image contents and evaluate the Stage 5 AML offline."""

import hashlib
import re
import subprocess
import tempfile
from pathlib import Path

import emulate_bootshim_chain as em
from dxe_patcher.audit_pakala_handoff import mu_volume, require

MU = em.ROOT / "Mu-Silicium"
ACPI = MU / "Silicium-ACPI"
GATED = ["CDSS", "NSP0", "SOCS", "SYST"]
SHARED = ["ADSS", "SENS", "GPU0", "UFS0"]
DEVICES = GATED + SHARED + ["TREE", "PIL0", "SCM0"]


def evaluate(dsdt: bytes) -> None:
    """Exercise the same one-byte NameOp and checksum that DXE updates."""
    marker = b"\x08CDOK\x0a\xff"
    require(dsdt.count(marker) == 1, "invalid or ambiguous Stage 5 CDOK")
    offset = dsdt.index(marker) + len(marker) - 1
    commands = "; ".join(f"evaluate _SB.{name}._STA" for name in DEVICES)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "dsdt.aml"
        for status in (255, 0, 15):
            buf = bytearray(dsdt)
            buf[offset] = status
            buf[9] = (buf[9] - sum(buf)) % 256
            path.write_bytes(buf)
            result = subprocess.run(
                ["acpiexec", "-di", "-b", commands, str(path)],
                capture_output=True,
                text=True,
                check=True,
                timeout=30,
            )
            values = [
                int(v, 16)
                for v in re.findall(r"\[Integer\] = ([0-9A-Fa-f]+)", result.stdout)
            ]
            require(
                values
                == [15 if status == 15 else 0] * len(GATED)
                + [15] * len(SHARED)
                + [0] * 3,
                result.stdout[-2200:],
            )
            print("CDOK", status, dict(zip(DEVICES, values, strict=True)))


def verify(img: Path, mode: str, *, s0ix: bool = False) -> bytes:
    build = MU / "Build/np05jPkg" / f"{mode}_CLANGPDB"
    shim, fd, base, size = em.unpack_android_boot_img(img)
    require((base, size) == (0xA7100000, 0x300000), "unexpected FD")
    require(shim == (MU / "BootShim/BootShim.bin").read_bytes(), "shim mismatch")
    require(fd == (build / "FV/SILICIUM_UEFI.fd").read_bytes(), "FD mismatch")
    fv = mu_volume(img)
    require(fv == (build / "FV/FVMAIN.Fv").read_bytes(), "FV mismatch")
    *modules, dsdt = em.handoff_parts(img)
    for name, module in zip(
        [
            "Np05jUsbCTypeCDxe",
            "GunyahRmDxe",
            "Np05jAcpiPlatformDxe",
            "Np05jPmicGlinkDxe",
        ],
        modules,
        strict=True,
    ):
        require(module == (build / "AARCH64" / f"{name}.efi").read_bytes(), name)
    require(
        dsdt == (ACPI / "Platforms/ZTE/np05j/DSDT_stage5.aml").read_bytes(),
        "DSDT mismatch",
    )
    for name in ("FACP", "APIC", "GTDT", "IORT", "PPTT", "DBG2", "MCFG"):
        expected = (ACPI / "Silicon/Qualcomm/Pakala" / f"{name}.aml").read_bytes()
        require(fv.count(expected[:8]) == 1, name + " missing or repeated")
        i = fv.index(expected[:8])
        table = bytearray(fv[i : i + len(expected)])
        # EDK II's ACPI table protocol computes the checksum on install.
        table[9] = (table[9] - sum(table)) % 256
        require(table == expected, name + " content mismatch")
        if name == "FACP":
            flags = int.from_bytes(table[112:116], "little")
            require(
                flags & (1 << 20) and bool(flags & (1 << 21)) == s0ix,
                "unexpected sleep profile",
            )
    print(
        mode,
        img.stat().st_size,
        hashlib.sha256(img.read_bytes()).hexdigest(),
        "matched BootShim, FD, FVMAIN, 4 DXEs, 7 fixed tables, Stage 5 DSDT",
    )
    return dsdt


if __name__ == "__main__":
    debug = verify(em.OPT_V29_DBG, "DEBUG")
    release = verify(em.OPT_V29_REL, "RELEASE")
    require(debug == release, "inconsistent DSDTs")
    evaluate(debug)
