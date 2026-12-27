#!/usr/bin/env python3
"""NP05J lab. Test ACPI, the portable PEP policy and native qcdx soft blank offline."""

import argparse
import hashlib
import json
import re
import struct
import subprocess
import tempfile
from pathlib import Path
from uuid import UUID

import emulate_bootshim_chain as em
import pefile
import unicorn as uc
from dxe_patcher.audit_pakala_handoff import mu_volume, parse_fv, require
from unicorn import arm64_const as arm
from verify_v29_handoff import evaluate

ROOT = em.ROOT
GUID = UUID("11e00d56-ce64-47ce-837b-1f898f9aa461").bytes_le.hex(" ")
DRIVERS = ROOT / "out/np05j_driver_staging"
GPU = DRIVERS / "Stage5_GpuAdreno830Full/qcdx8480"
PEP = ROOT / "windows-drivers"


def qcdx():
    """Stop at the existing DSIDriver_Write entry, capture arguments and simulate return."""
    data = (GPU / "qcdxkm8480.sys").read_bytes()
    inf = (GPU / "qcdx8480.inf").read_text(
        encoding="utf-16"
        if (GPU / "qcdx8480.inf").read_bytes().startswith(b"\xff\xfe")
        else "latin1"
    )
    require(
        re.search(
            r"(?im)^HKR,\s*Miniport\\DISPLAY,\s*PreventPowerCollapse,\s*%REG_DWORD%,\s*1\s*$",
            inf,
        ),
        "missing native MDSS retention setting",
    )
    pe = pefile.PE(data=data, fast_load=True)
    for rva, value in [
        (0x19A814, "3bb90414"),
        (0x12C0EC, "b19c0194"),
        (0x1B2FB4, "03000014"),
        (0x1B2FD0, "24008052"),
        (0x1B30D0, "4b000014"),
        (0x064CF0, "3f0c0071"),
        (0x064CF4, "21030054"),
        (0x064CF8, "1f2003d5"),
        (0x009058, "9a000014"),
        (0x062368, "69010014"),
        (0x2C8C80, "1f070071"),
    ]:
        require(
            pe.get_data(rva, 4).hex() == value,
            f"native display handoff changed at {rva:x}",
        )
    require(
        hashlib.sha256(pe.get_data(0x2C8D00, 248)).hexdigest()
        == "83bdc8d2d03c3280b90f39decfab53ea8531d09fcbf890612acb4080d1ca5e6e",
        "review soft-blank v56 P8a routine",
    )
    require(
        hashlib.sha256(pe.get_data(0x2C8CB0, 72)).hexdigest()
        == "34f84e61e8cfdc671ea2a1256d9a22897fc55089f18fc5ee68e722cce32f0ce7",
        "review soft-blank v55/v56 P8f2 routine",
    )
    require(
        hashlib.sha256(pe.get_data(0x2C8E00, 32)).hexdigest()
        == "c8fe462c1f2a634fa7e97d081281009d8bfb4ba3824e5afe566969e083c2484c",
        "review soft-blank v54/v56 P8d2 routine",
    )
    cpu = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
    for base in [0x19A000, 0x2C7000, 0x2C8000, 0x1B3000, 0x5C0000, 0x5D0000, 0x900000, 0x910000]:
        cpu.mem_map(base, 4096)
    cpu.mem_write(0x19A814, pe.get_data(0x19A814, 4))
    cpu.mem_write(0x2C8D00, pe.get_data(0x2C8D00, 248))
    calls = []

    def trace(machine, pc, size, ctx):
        if pc in (0x19A818, 0x19A88C, 0x19A95C):
            machine.emu_stop()
        elif pc == 0x1B3280:
            ident, panel, kind, buf, length, flags = [
                machine.reg_read(arm.UC_ARM64_REG_X0 + i) for i in range(6)
            ]
            require(
                (ident, panel, flags) == (1, 0x901234, 0x3010),
                f"unexpected write target/flags: {(ident, hex(panel), hex(flags))}",
            )
            calls.append((kind, bytes(machine.mem_read(buf, length))))
            machine.reg_write(arm.UC_ARM64_REG_X0, 0)
            machine.reg_write(
                arm.UC_ARM64_REG_PC, machine.reg_read(arm.UC_ARM64_REG_LR)
            )

    cpu.hook_add(uc.UC_HOOK_CODE, trace)
    count = 0
    for display, valid in [(1, True), (1, False), (2, True)]:
        for power in (0, 1, 2):
            for dbv in (0, 1, 0x800, 0xFFF, 0x1B20):
                calls.clear()
                cpu.mem_write(0x5D0AF8, struct.pack("<Q", 0x900000 if valid else 0))
                cpu.mem_write(0x900008, struct.pack("<QQQ", 1, 0, 1))
                cpu.mem_write(0x5C0058, struct.pack("<I", dbv))
                for reg, val in [
                    (arm.UC_ARM64_REG_SP, 0x910F00),
                    (arm.UC_ARM64_REG_X21, 0x901234),
                    (arm.UC_ARM64_REG_X23, power),
                    (arm.UC_ARM64_REG_X24, display),
                ]:
                    cpu.reg_write(reg, val)
                cpu.emu_start(0x19A814, 0, count=100)
                if not valid or display != 1:
                    stop, expected = 0x19A818, []
                elif power == 1:
                    stop, expected = (
                        0x19A88C,
                        [
                            (0x39, struct.pack(">BH", 0x51, dbv or 0x800)),
                        ],
                    )
                else:
                    stop, expected = 0x19A95C, [(0x39, b"\x51\0\0")]
                require(
                    calls == expected
                    and cpu.reg_read(arm.UC_ARM64_REG_PC) == stop
                    and cpu.reg_read(arm.UC_ARM64_REG_SP) == 0x910F00,
                    f"qcdx {display=} {power=} {dbv=} {calls=}",
                )
                count += 1
    print(
        f"PASS native qcdx v32.0.181.56 {count} ARM64 paths, mocked DSI HS DBV-only write (no 0x28/0x29), sha256={hashlib.sha256(data).hexdigest()}"
    )


def aml_run(path, commands):
    res = subprocess.run(
        [
            "acpiexec",
            "-di",
            "-b",
            ";".join("evaluate _SB." + x for x in commands),
            str(path),
        ],
        text=True,
        capture_output=True,
        check=True,
        timeout=30,
    )
    raw = res.stdout + res.stderr
    require(
        "ACPI Warning" not in raw and "Error" not in raw and "failed" not in raw,
        raw[-1600:],
    )
    return raw


def buffers(raw):
    out = []
    for chunk in raw.split("[Buffer] Length ")[1:]:
        count = int(chunk.split()[0], 16)
        lines = re.findall(r"\b[0-9A-F]{4}: ((?:[0-9A-F]{2} )+)", chunk)
        value = bytes.fromhex(" ".join(lines))
        require(len(value) == count, f"buffer length {len(value)}/{count}")
        out.append(value)
    return out


def dsm(path):
    def command(fn, rev=0, guid=GUID):
        return f"PEP0._DSM ({guid}) {rev} {fn} [0]"

    raw = aml_run(
        path, [command(0), command(0, 1), command(3, 0, "00 " * 16), command(10)]
    )
    require(
        buffers(raw) == [b"\xf9\x03", b"\x00", b"\x00", b"\x00"]
        and "Notify on" not in raw,
        "_DSM contract",
    )
    for seq, phases, notify in [
        ([3, 7, 5, 6, 8, 4], [1, 3, 7, 3, 1, 0], [3, 7, 8, 4]),
        ([3, 7, 9, 7, 8, 4], [1, 3, 9, 9, 9, 0], [3, 7, 9, 4]),
        ([7, 5, 8, 9, 4], [0] * 5, []),
        ([3, 3, 7, 7, 4, 4], [1, 1, 3, 3, 0, 0], [3, 7, 4]),
        ([3, 4, 7], [1, 0, 0], [3, 4]),
        ([3, 7, 8, 7, 8, 4], [1, 3, 1, 3, 1, 0], [3, 7, 8, 7, 8, 4]),
    ]:
        raw = aml_run(path, [c for fn in seq for c in (command(fn), "PEP0.PHAS")])
        states = [int(x, 16) for x in re.findall(r"\[Integer\] = ([\dA-F]+)", raw)]
        actual = [
            int(x, 16) - 128
            for x in re.findall(r"Notify on \[PEP0\].*?Value 0x([\dA-F]+)", raw)
        ]
        require(
            states[1::2] == phases and actual == notify, f"{seq=} {states=} {actual=}"
        )
    print(
        "PASS _DSM rev 0 mask, invalid inputs, 6 traces including wake intent and duplicate callbacks"
    )


def panel(path):
    raw = aml_run(path, ["GPU0._STA", "DISP._STA", "IDD0._STA", "PEP0._STA"])
    require(
        [int(v, 16) for v in re.findall(r"\[Integer\] = ([\dA-F]+)", raw)]
        == [15, 0, 0, 15],
        "native ownership",
    )
    raw = aml_run(
        path,
        [
            f"GPU0.ROM_ {args} 0"
            for args in ("0 0x2000", "0x1000 0x1000", "0 0", "0x16FD 1", "0x16FC 16")
        ],
    )
    first, last, empty, outside, tail = buffers(raw)
    require(
        len(first) == 4096
        and len(last) == 0x6FD
        and empty == b""
        and outside == tail == b"\0",
        "_ROM bounds",
    )
    blob = first + last
    require(path.read_bytes().count(blob) == 1, "mismatched panel XML")
    xml = blob.decode("ascii")
    dt = (ROOT / "extracted/dtbo_dts/dtbo_35_id0x0.dts").read_text()
    dt = dt.rsplit("qcom,mdss_dsi_himax_hx8874_9p06_dsc_cmd {", 1)[1].split(
        "\n\t\t\t\t};", 1
    )[0]
    require(
        "qcom,dsi-ctrl-num = <0x00 0x01>" in dt and 'panel-type = "dsi_cmd_mode"' in dt,
        "DTB interface",
    )
    for tag, field, mult in [
        ("HorizontalActive", "dsi-panel-width", 2),
        ("VerticalActive", "dsi-panel-height", 1),
        ("DSIDSCSliceWidth", "dsc-slice-width", 1),
        ("DSIDSCSliceHeight", "dsc-slice-height", 1),
    ]:
        values = re.findall(r"qcom,mdss-" + field + r" = <(0x[0-9a-f]+)>", dt)
        require(
            values
            and all(f"<{tag}>{mult * int(n, 16)}</{tag}>" in xml for n in values),
            field,
        )
    require(
        re.search(r"<DSIControllerMapping>\s*00 01\s*</DSIControllerMapping>", xml)
        and "<DSIDSCEnable>True" in xml
        and "<PanelName>HX8874 TM" in xml,
        "Dual DSI XML",
    )
    print(
        f"PASS GPU0 native only, HX8874 two-link XML + bounds, sha256={hashlib.sha256(blob).hexdigest()}"
    )


def check_image(img, s0ix):
    fv = mu_volume(img)
    rows = []
    parse_fv(fv, 0, rows, [])
    names = [row.get("ui_name") for row in rows]
    require(
        (names.count("Np05jDisplayDxe") + names.count("DisplayDxe")) == 1
        and "SimpleFbDxe" not in names,
        "UEFI display ownership",
    )
    signature = b"FACP" + struct.pack("<I", 276)
    require(fv.count(signature) == 1, "FACP missing")
    flags = struct.unpack_from("<I", fv, fv.index(signature) + 112)[0]
    require(
        (flags & 0x300000) == (0x300000 if s0ix else 0x100000), "FACP standby mismatch"
    )
    print(
        f"PASS {img.name} FACP={flags:#x} native DisplayDxe sha256={hashlib.sha256(img.read_bytes()).hexdigest()}"
    )
    return em.handoff_parts(img)[-1]


def idle_states(path):
    raw = aml_run(path, [f"CPU{i}._LPI" for i in range(8)])
    wfi = bytes.fromhex("82 0C 00 7F 20 00 03 FF FF FF FF 00 00 00 00 79 00")
    empty = bytes.fromhex("82 0C 00") + bytes(12) + b"\x79\x00"
    require(
        buffers(raw) == [wfi, empty, empty] * 8 and raw.count('"NCC.C1"') == 8,
        "expected a single WFI state on each CPU",
    )
    print("PASS all 8 CPU _LPI objects expose only NCC.C1 WFI")


def worker_test(tmp, native, coord=False, v311=False):
    name = "qcpep8750" if native else "Np05jStubPep"
    src = (PEP / name / (name + ".c")).read_text()
    for hook in (
        "Np05jOledWorker.h",
        "NpStandbySubscribe(Device, Ctx)",
        "NpStandbyQuiesce(GetPepContext(Device))",
        "NpStandbyUnsubscribe(ctx)",
        "NpStandbyReadStats(Queue, Request)",
        "NpStandbyWorker);",
    ):
        require(src.count(hook) == 1, f"{name}: missing or repeated {hook}")
    tests = {"test_oled_standby": [], "test_oled_worker": []}
    if native:
        pkg = ROOT / ("out/qcpep8750_v31" if coord else "out/qcpep8750_oled_v30")
        if v311:
            pkg = ROOT / "out/qcpep8750_v311"
        for rel in (
            "qcpep8750/qcpep8750.c",
            "Common/Np05jOledWorker.h",
            "Common/Np05jOledWdf.h",
            "Common/Np05jOledStandby.h",
        ):
            require(
                (pkg / rel).read_bytes() == (PEP / rel).read_bytes(), "rebuild " + rel
            )
        native_src = PEP / name
        core = native_src / "core"
        for subdir in (core, native_src / "include"):
            for p in subdir.iterdir():
                if p.suffix in {".c", ".h"}:
                    require(
                        p.read_bytes() == (pkg / p.relative_to(PEP)).read_bytes(),
                        "stale " + p.name,
                    )
        meta = json.loads((pkg / "build.json").read_text())
        package = pkg / "stage" / name
        sys = (package / "qcpep8750.sys").read_bytes()
        require(
            meta["driver"] == "qcpep8750.sys"
            and hashlib.sha256(sys).hexdigest() == meta["sha256"],
            "stale or unexpected staged PEP",
        )
        inf = (package / "qcpep8750.inf").read_text()
        version = "6.1.0.0" if coord else "6.0.6.0"
        if v311:
            version = "6.1.1.0"
        require("12/15/2026," + version in inf, "lab INF")
        require(
            ("EnablePepDirectPsciReset,0x00010001,1" in inf) == v311,
            "wrong reset profile",
        )
        require(
            ("EnableCoordS0ix,0x00010001,1" in inf) == coord,
            "coordination registry flag",
        )
        # Compile the real registry override and native configuration assignments.
        start = src.index("static\nVOID\nLoadNp05jPepRegistryOverrides(")
        (tmp / "lab_config.h").write_text(
            src[start : src.index("\nstatic\nVOID\nNp05jMapPlatformMmioOnce", start)]
        )
        start = src.index("    NpPepInitDefaultConfig(&cfg);")
        (tmp / "core_config.h").write_text(
            src[start : src.index("    (void)NpRpmhInit(", start)]
        )
        tests["test_qcpep8750_oled"] = [
            *(["-DNP05J_COORD_S0IX=1"] if coord else []),
            *(["-DNP05J_V311=1"] if v311 else []),
            "-I",
            str(native_src / "include"),
            "-I",
            str(core),
            *map(str, sorted(core.glob("*.c"))),
        ]
        print(
            "PASS qcpep8750 uses shared OLED worker and current sources, sys sha256="
            + meta["sha256"]
        )
    for name, args in tests.items():
        subprocess.run(
            [
                "gcc",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-fsanitize=address,undefined",
                "-no-pie",
                "-I",
                str(tmp),
                *args,
                str(ROOT / "tools" / (name + ".c")),
                "-o",
                str(tmp / name),
            ],
            check=True,
        )
        subprocess.run([str(tmp / name)], check=True, timeout=20)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "images", type=Path, help="directory containing DEBUG.img and RELEASE.img"
    )
    parser.add_argument("--expect-s0ix", action="store_true")
    parser.add_argument(
        "--v31", action="store_true", help="Require qcpep8750 v31 and its RPMh resource"
    )
    parser.add_argument(
        "--v311", action="store_true", help="Check the v31.1 PEP on v31 firmware"
    )
    args = parser.parse_args()
    args.v31 = args.v31 or args.v311
    if args.v31:
        args.expect_s0ix = True
    debug, release = [
        check_image(args.images / (mode + ".img"), args.expect_s0ix)
        for mode in ("DEBUG", "RELEASE")
    ]
    require(debug == release, "different DSDTs")
    with tempfile.TemporaryDirectory() as tmp:
        worker_test(Path(tmp), args.expect_s0ix, args.v31, args.v311)
        path = Path(tmp) / "DSDT.aml"
        path.write_bytes(debug)
        descriptor = bytes.fromhex("86 09 00 00 00 00 3f 0c 00 04 00 00")
        require(debug.count(descriptor) == int(args.v31), "RPMh resource profile")
        if args.v31:
            crs = buffers(aml_run(path, ["PEP0._CRS"]))
            require(crs == [descriptor + b"\x79\x00"], "PEP0._CRS")
            print("PASS PEP0._CRS contains only read-only RPMh v4, length 0x400")
        evaluate(debug)
        dsm(path)
        idle_states(path)
        panel(path)
    qcdx()


if __name__ == "__main__":
    main()
