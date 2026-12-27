#!/usr/bin/env python3
"""Reproduce v28 CDSP false positives in QEMU. Exit 1 for any misleading ready log.
Only the emulator's synthetic SMEM and UART reporting change, in a temporary copy.
"""

import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from audit_pakala_handoff import ROOT, mu_volume, parse_fv, require, sha

SAMPLE = "{ 94U,  { 0x504D5324U, 0x00000001U, 0x00000005U, 0x00010000U }, 16U }"
UART = 'uart_puts(" smem94="); uart_hex64(diag->smem94_magic);'
EXTRA = """
    uart_puts(" valid94="); uart_dec(diag->smem94_valid);
    uart_puts(" wait_ms="); uart_dec(diag->wait_ms);"""


def classify(values):
    """Conservative v28 mode 10 diagnostic only. Never establishes Windows NPU readiness."""

    def num(k):
        return int(values[k], 0)

    if (
        any(num(k) for k in ("hyp_st", "qmp_st", "pil25", "pil12"))
        or num("npa") != 0x1F
    ):
        return "PREREQUISITE_FAILED"
    if (
        num("diag_flags") & 0xC != 0xC
        or num("smem94") != 0x504D5324
        or not int(values["smem480"].split("/")[0], 0)
    ):
        return "TIMEOUT" if num("wait_ms") >= 1500 else "PENDING"
    if not num("valid94"):
        return "NO_VALID_ENTRIES"
    return "LINK_OBSERVED"


def main():
    import emulate_bootshim_chain as em

    release = ROOT / "out/release/boot-np05j-s5-opt-v28.img"
    debug = release.with_name(release.stem + "-debug.img")
    for path, digest in [
        (release, "c60fa3188464be63c271cf088dc20808d0b3aac45c05d34b676f8deed21c0cba"),
        (debug, "9407c64a6ecd8bd01ed27f2a6a563b33ee8afddb434d9c70ef5bb7a29a4e0a8d"),
    ]:
        require(sha(path.read_bytes()) == digest, f"Unexpected v28 input {path}")
    shim = em.unpack_android_boot_img(release)[0]
    rows = []
    parse_fv(mu_volume(debug), 0, rows, [])
    usbc, rm = (
        [r["pe32"] for r in rows if r.get("ui_name") == name]
        for name in ("Np05jUsbCTypeCDxe", "GunyahRmDxe")
    )
    require(len(usbc) == len(rm) == 1, "missing or ambiguous DEBUG DXE")
    usbc, rm = usbc[0], rm[0]
    cases = [
        ("control", SAMPLE, "LINK_OBSERVED"),
        ("missing94", SAMPLE.replace("94U,", "95U,"), "TIMEOUT"),
        ("zero_valid", SAMPLE.replace("0x00010000U", "0U"), "NO_VALID_ENTRIES"),
    ]
    failures = 0
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        (tmp / "Mu-Silicium").symlink_to(ROOT / "Mu-Silicium", target_is_directory=True)
        emu = tmp / "tools/bootshim_emu"
        shutil.copytree(
            em.EMU_DIR, emu, ignore=shutil.ignore_patterns("*.bin", "*.elf", "__MACOSX")
        )
        host = emu / "el2_gunyah.c"
        source = host.read_text()
        require(
            source.count(SAMPLE) == source.count(UART) == 1, "emulator layout changed"
        )
        source = source.replace(UART, UART + EXTRA)
        for case, entry, expected in cases:
            host.write_text(source.replace(SAMPLE, entry))
            subprocess.run(
                [
                    "make",
                    "-B",
                    "-s",
                    "-C",
                    str(emu),
                    "el2_emu.elf",
                    "uefi_dxe_host.bin",
                ],
                check=True,
            )
            payload = shim + em.make_real_dxe_fd(
                (emu / "uefi_dxe_host.bin").read_bytes(), usbc, rm
            )
            _, rc, out, _, screen = em.run_qemu_scenario(
                case,
                emu / "el2_emu.elf",
                payload,
                0xA8000000,
                {
                    "mode": em.MODE_REAL_GUNYAH_CHAIN,
                    "load_addr": 0xA8000000,
                    "dtb_addr": 0xAA000000,
                    "dxe_efi_size": len(usbc),
                    "rm_dxe_efi_size": len(rm),
                    "capture_fb": True,
                },
                em.LIVE_RM_DTB.read_bytes(),
                0xAA000000,
                timeout_s=30,
            )
            line = em.extract_summary_line(out)
            print(case, line)
            require(line.startswith("[REAL_DXE_RESULT] "), out[-400:])
            fields = dict(s.split("=", 1) for s in line.split()[1:])
            require(
                rc == int(case != "control") and int(fields["pass"]) == 1 - rc,
                "unexpected emulator result",
            )
            status = classify(fields)
            require(status == expected, "unexpected diagnostic " + status)
            logs = [s for s in screen if re.search(r"\bNPU ready in \d+ms", s)]
            require(
                len(logs) == 1 and f"ready in {fields['wait_ms']}ms" in logs[0],
                "unexpected v28 display",
            )
            print(logs[0])
            misleading = status != "LINK_OBSERVED"
            print(
                status,
                "FALSE_POSITIVE"
                if misleading
                else "control (no Windows inference tested)",
            )
            failures += misleading
    print(f"v28 negative cases with false ready message: {failures}/2")
    return int(failures > 0)


if __name__ == "__main__":
    raise SystemExit(main())
