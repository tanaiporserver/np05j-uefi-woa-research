"""Compile the production coordinated PEP handlers against the WDK layouts.
Run them with mocked OS and AOP services both on host and at EL1 under QEMU."""

import re
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
PEP = ROOT / "windows-drivers/qcpep8750"


def run(*args, **kw):
    return subprocess.run(args, check=True, timeout=60, **kw)


def test(tmp):
    wdk = (
        ROOT / "extracted/wdk_nuget/wdk/c/Include/10.0.28000.0/km/pepfx.h"
    ).read_text()
    header = [
        line
        for line in wdk.splitlines()
        if line.startswith(
            (
                "#define PEP_NOTIFY_PPM_",
                "#define PROCESSOR_HALT_",
                "#define PEP_PLATFORM_IDLE_STATE_NONE ",
                "#define PEP_IDLE_VETO_NONE ",
            )
        )
    ]
    for name in (
        "DEVICE_PLATFORM_CONSTRAINTS",
        "PROCESSOR_IDLE_DEPENDENCY",
        "PPM_QUERY_PLATFORM_STATES",
        "PLATFORM_IDLE_STATE",
        "PPM_QUERY_PLATFORM_STATE",
        "PPM_PLATFORM_STATE_RESIDENCY",
        "PPM_PLATFORM_STATE_RESIDENCIES",
        "PPM_QUERY_VETO_REASONS",
        "PPM_QUERY_VETO_REASON",
        "PPM_QUERY_STATE_NAME",
        "COORDINATED_IDLE_STATE",
        "PPM_QUERY_COORDINATED_STATES",
        "COORDINATED_DEPENDENCY_OPTION",
        "PPM_QUERY_COORDINATED_DEPENDENCY",
        "PPM_TEST_IDLE_STATE",
        "PPM_IDLE_EXECUTE",
        "PPM_IDLE_EXECUTE_V2",
        "PPM_ENTER_SYSTEM_STATE",
    ):
        header.append(
            re.search(
                r"typedef struct _PEP_" + name + r"\s*\{[^}]+\}[^;]+;", wdk
            ).group()
        )
    a = wdk.index("typedef struct _PEP_PROCESSOR_IDLE_STATE_V2")
    header.append(
        wdk[
            a : wdk.index("*PPEP_PROCESSOR_IDLE_STATE_V2;", a)
            + len("*PPEP_PROCESSOR_IDLE_STATE_V2;")
        ]
    )
    header.append(
        re.search(
            r"typedef struct _PEP_PPM_QUERY_IDLE_STATES_V2\s*\{[^}]+\}[^;]+;", wdk
        ).group()
    )
    (tmp / "wdk_ppm.h").write_text("\n".join(header) + "\n")
    # Pull in the dispatch branches themselves, including conditional compilation.
    src = (PEP / "qcpep8750.c").read_text()

    def cases(first, end):
        i = src.index("    case PEP_NOTIFY_PPM_" + first + ":")
        return src[i : src.index("    case PEP_NOTIFY_PPM_" + end + ":", i)]

    (tmp / "ppm_dispatch.h").write_text(
        cases("QUERY_IDLE_STATES_V2", "QUERY_PROCESSOR_STATE_NAME")
        + cases("IDLE_PRE_EXECUTE", "PARK_SELECTION")
        + cases("ENTER_SYSTEM_STATE", "RESUME_FROM_SYSTEM_STATE")
    )
    flags = [
        "-DNP05J_OLED_STANDBY=1",
        "-DNP05J_COORD_S0IX=1",
        "-DNP05J_V311=1",
        "-fno-strict-aliasing",
        "-O2",
        "-Werror",
        "-Wall",
        "-Wextra",
        "-fshort-wchar",
        "-I",
        tmp,
        "-I",
        PEP / "include",
        "-I",
        PEP / "core",
        TOOLS / "test_v31_coord.c",
        PEP / "core/Np05jXpuGuard.c",
    ]
    run(
        "gcc",
        "-fsanitize=address,undefined",
        "-fno-sanitize-recover=all",
        "-no-pie",
        *flags,
        "-o",
        tmp / "host",
    )
    run(tmp / "host")
    print(
        "PASS v31.1 PEP-native WFI, final restart once, no reset on sleep or power off, production CoordPep handlers, WDK 28000 layouts, ASan/UBSan, 8 dependencies, CPU D0, V2 idle execution, shutdown and restart broadcasts, vetoes, missing resources, counter wrap, invalid and torn records"
    )
    (tmp / "idle.ld").write_text("""ENTRY(_start)
SECTIONS { . = 0x40080000; .text : { *(.text.boot) *(.text*) }
.rodata : { *(.rodata*) } .data : { *(.data*) } .bss : { *(.bss*) } }
""")
    run(
        "clang",
        "--target=aarch64-none-elf",
        "-ffreestanding",
        "-fno-builtin",
        "-nostdlib",
        "-mgeneral-regs-only",
        "-DNP_TEST_EL1",
        *flags,
        TOOLS / "bootshim_emu/v31_idle.S",
        "-T",
        tmp / "idle.ld",
        "-o",
        tmp / "idle.elf",
    )
    run("llvm-objcopy-18", "-O", "binary", tmp / "idle.elf", tmp / "idle.bin")
    result = run(
        "qemu-system-aarch64",
        "-machine",
        "virt,virtualization=on",
        "-cpu",
        "max",
        "-m",
        "128M",
        "-nographic",
        "-nodefaults",
        "-no-reboot",
        "-semihosting-config",
        "enable=on,target=native",
        "-kernel",
        tmp / "idle.bin",
        stdin=subprocess.DEVNULL,
        capture_output=True,
    )
    assert b"PASS coord EL1" in result.stderr + result.stdout, result
    print(
        "PASS QEMU EL1 coordinated PEP fixture, stage-2 read-only RPMh IPA, synthetic AOP samples"
    )


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as root:
        test(Path(root))
