#!/usr/bin/env python3
"""
build_custom_wdf_linux.py — Native Linux Cross-Compiler for Windows 11 ARM64 KMDF 1.33 & UMDF 2.35 / IddCx 1.11 Drivers
using LLVM clang-cl + lld-link + Official Microsoft WDK/SDK NuGet Packages (ZERO Wine / ZERO Windows!).

Builds, verifies (PE32+ ARM64, bit-exact MSVC WDK section flags, WdfBindInfo, CheckSum),
and SHA-256 Authenticode Leaf-signs (-st 1704067200) ALL 10 custom NP05J SM8750 EL1 WDF/UMDF drivers:
  KMDF 1.33 (.sys):
    1. Np05jStubPep.sys        (ACPI\\QCOM0F17 legacy fallback PEP + SMEM + SCMI FC + UAR1 RCG + PSCI C4)
    2. qcpep8750.sys           (ACPI\\QCOM0F17 Native SM8750 PEP: CmdDb+RpmhAgg+RailArbiter+ClockGdsc+DPM+PPM+AeoB+QMP)
    3. SynapticsTcmSpi.sys     (ACPI\\SYNA8874 + SPI4 + VHF + \\\\.\\Np05jTouch instant IOCTL)
    4. Np05jThermalPerf.sys    (ACPI\\NUBI0501 legacy thermal/fan fallback)
    5. Np05jUnifiedThermalGov.sys (ACPI\\NUBI0501 Native TSENSv2+SPMI EE0+PID Fan+ThermalPepArbiter)
    6. Np05jAudioAmp.sys       (ACPI\\NXP9874  + tfa98xx.cnt parser + SPB/GENI I2C3 + Profile IOCTL)
    7. Np05jRgbLed.sys         (ACPI\\NUBI0502 + AW22xxx + VHF HID LampArray Win11 Dynamic Lighting)
    8. Np05jHaptics.sys        (ACPI\\NUBI0503 + AW86938 + haptic_ram.bin + VHF Haptics + 4D RTP)
    9. Np05jButtonsHall.sys    (ACPI\\NUBI0504 + PowerBtn + Hall Lid + F13/F14 + Inverted-Call 0x831)
   10. Np05jDisplayCtrl.sys    (ACPI\\NUBI0505 + Direct DPU 12.2 + Dual-DSI v2.9 TPG FIFO Zero-DMA)
   11. Np05jChargeBypass.sys   (ACPI\\NUBI0507 + Charge Separation + SmartChargeBypass Native Core)
  UMDF 2.35 + IddCx 1.11 (.dll):
   12. Np05jIddDisplay.dll     (ACPI\\NUBI0506 / ROOT\\Np05jIddDisplay + 60-165Hz ARR + 312 PPI + HDR10)
"""

import hashlib
import json
import shutil
import struct
import subprocess
import sys
import urllib.request
import zipfile
from pathlib import Path

import pefile

ROOT = Path(__file__).resolve().parent.parent
WIN_DRV = ROOT / "windows-drivers"
WDK_ROOT = ROOT / "extracted" / "wdk_nuget"
CERT_DIR = ROOT / "out" / "testsign_certs"
BUILD_DIR = ROOT / "out" / "custom_wdf_build"

NUGET_VER = "10.0.28000.3231"
KIT_VER = "10.0.28000.0"
KMDF_VER = "1.33"
UMDF_VER = "2.25"
IDDCX_VER = "1.10"


def _tool(name: str) -> str:
    pinned = Path(f"/usr/lib/llvm-18/bin/{name}")
    if pinned.exists():
        return str(pinned)
    return shutil.which(f"{name}-18") or shutil.which(name) or str(pinned)


CLANG_CL = _tool("clang-cl")
LLD_LINK = _tool("lld-link")
CLANG = _tool("clang")
LLVM_DLLTOOL = _tool("llvm-dlltool")
LLVM_RC = _tool("llvm-rc")

DRIVERS = [
    {"name": "Np05jStubPep", "extra_libs": []},
    {
        "name": "qcpep8750",
        "extra_libs": [],
        "extra_includes": ["include", "core"],
        "extra_srcs": [
            "core/Np05jXpuGuard.c",
            "core/CmdDbResolver.c",
            "core/RpmhAggregator.c",
            "core/VrmRailController.c",
            "core/RailDagSequencer.c",
            "core/BootRailSweeper.c",
            "core/AcpiPowerResourceBridge.c",
            "core/ClockGdscRefMgr.c",
            "core/DpmStateMachine.c",
            "core/PpmIdlePerf.c",
            "core/AeobParser.c",
            "core/AossQmpClient.c",
            "core/Np05jVpuXlat.c",
            "core/QcomProfIf.c",
        ],
    },
    {
        "name": "SynapticsTcmSpi",
        "extra_libs": ["wdmsec.lib"],
        "extra_includes": ["include"],
        "extra_srcs": [
            "src/device.c",
            "src/queue.c",
            "src/hid.c",
            "src/report.c",
            "src/idle.c",
            "src/power.c",
            "src/resolutions.c",
            "src/registry.c",
            "src/control.c",
            "src/tcm/tcm_spi.c",
            "src/tcm/tcm_v2.c",
        ],
    },
    {"name": "Np05jThermalPerf", "extra_libs": []},
    {
        "name": "Np05jUnifiedThermalGov",
        "extra_libs": [],
        "extra_includes": ["include", "core"],
        "extra_srcs": [
            "core/TsensVadcHub.c",
            "core/ThermalPepArbiter.c",
        ],
    },
    {"name": "Np05jAudioAmp", "extra_libs": []},
    {"name": "Np05jRgbLed", "extra_libs": ["vhfkm.lib"]},
    {"name": "Np05jHaptics", "extra_libs": ["vhfkm.lib"]},
    {"name": "Np05jButtonsHall", "extra_libs": ["vhfkm.lib"]},
    {"name": "Np05jDisplayCtrl", "extra_libs": []},
    {
        "name": "Np05jChargeBypass",
        "extra_libs": [],
        "extra_includes": ["core"],
        "extra_srcs": ["core/SmartChargeBypass.c"],
    },
    {"name": "Np05jMicroPump", "extra_libs": []},
    {"name": "Np05jFmTag", "extra_libs": []},
    {"name": "Np05jUsbFnFilter", "extra_libs": [], "extra_includes": ["core"]},
    {"name": "qcsyscache8750", "extra_libs": []},
    {"name": "QcSOCPartition8750", "extra_libs": []},
    {"name": "qcspmi8750", "extra_libs": []},
    {"name": "qcadc8750", "extra_libs": []},
    {"name": "qcpmicgpio8750", "extra_libs": []},
    {"name": "qcpmicapps8750", "extra_libs": []},
]


def ensure_wdk_nuget() -> tuple[Path, Path, Path, Path]:
    wdk_dir = WDK_ROOT / "wdk"
    sdk_dir = WDK_ROOT / "sdk"
    sdk_arm64_dir = WDK_ROOT / "sdk_arm64"
    vfs_path = WDK_ROOT / "vfs_overlay.json"

    for pkg, target, check_rel in [
        ("microsoft.windows.wdk.arm64", wdk_dir, "c/Include"),
        ("microsoft.windows.sdk.cpp", sdk_dir, "c/Include"),
        ("microsoft.windows.sdk.cpp.arm64", sdk_arm64_dir, "c/um/arm64"),
    ]:
        if not (target / check_rel).exists():
            WDK_ROOT.mkdir(parents=True, exist_ok=True)
            nupkg = WDK_ROOT / f"{pkg}.nupkg"
            url = f"https://api.nuget.org/v3-flatcontainer/{pkg}/{NUGET_VER}/{pkg}.{NUGET_VER}.nupkg"
            print(f"[FETCH] Downloading {url} ...")
            urllib.request.urlretrieve(url, nupkg)
            target.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(nupkg, "r") as zf:
                zf.extractall(target)

    wdk_c = wdk_dir / "c"
    sdk_c = sdk_dir / "c"
    sdk_arm64_c = sdk_arm64_dir / "c"

    if not vfs_path.exists():
        def build_tree(p: Path):
            out = []
            for child in sorted(p.iterdir()):
                if child.is_dir():
                    out.append({"name": child.name, "type": "directory", "contents": build_tree(child)})
                elif child.is_file():
                    out.append({"name": child.name, "type": "file", "external-contents": str(child)})
            return out

        vfs = {
            "version": 0,
            "case-sensitive": False,
            "roots": [
                {"name": str(wdk_c / "Include"), "type": "directory", "contents": build_tree(wdk_c / "Include")},
                {"name": str(sdk_c / "Include"), "type": "directory", "contents": build_tree(sdk_c / "Include")},
            ],
        }
        vfs_path.write_text(json.dumps(vfs), encoding="utf-8")

    # Clang-cl C++ strictness fix: UMDF 2.33/2.35 wdfdevice.h forward-declares `enum _WDF_REQUEST_TYPE : int;`
    # while UMDF 2.25 wdfdevice.h uses non-fixed underlying type. Match wdfrequest.h to wdfdevice.h!
    wdf_dev_h = wdk_c / "Include" / "wdf" / "umdf" / UMDF_VER / "wdfdevice.h"
    wdf_req_h = wdk_c / "Include" / "wdf" / "umdf" / UMDF_VER / "wdfrequest.h"
    if wdf_req_h.exists() and wdf_dev_h.exists():
        dev_txt = wdf_dev_h.read_text(encoding="utf-8", errors="ignore")
        req_txt = wdf_req_h.read_text(encoding="utf-8", errors="ignore")
        needs_int = "enum _WDF_REQUEST_TYPE : int" in dev_txt
        patched_blk = "#ifdef __cplusplus\ntypedef enum _WDF_REQUEST_TYPE : int {\n#else\ntypedef enum _WDF_REQUEST_TYPE {\n#endif"
        if needs_int and "typedef enum _WDF_REQUEST_TYPE {" in req_txt and patched_blk not in req_txt:
            wdf_req_h.write_text(req_txt.replace("typedef enum _WDF_REQUEST_TYPE {", patched_blk, 1), encoding="utf-8")
        elif (not needs_int) and patched_blk in req_txt:
            wdf_req_h.write_text(req_txt.replace(patched_blk, "typedef enum _WDF_REQUEST_TYPE {", 1), encoding="utf-8")

    return wdk_c, sdk_c, sdk_arm64_c, vfs_path


def run_checked(cmd: list[str]):
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        print(f"[FAIL] Command failed: {' '.join(cmd)}", file=sys.stderr)
        print(res.stdout, file=sys.stderr)
        print(res.stderr, file=sys.stderr)
        sys.exit(res.returncode)
    if res.stderr.strip():
        print(res.stderr.strip())


def verify_kmdf_sys(sys_path: Path, crt_path: Path) -> dict:
    raw = sys_path.read_bytes()
    pe = pefile.PE(data=raw, fast_load=False)
    assert pe.FILE_HEADER.Machine == 0xAA64, f"Not ARM64: {pe.FILE_HEADER.Machine:#x}"
    assert pe.OPTIONAL_HEADER.Subsystem == 1, f"Not NATIVE subsystem: {pe.OPTIONAL_HEADER.Subsystem}"
    assert pe.verify_checksum(), f"PE CheckSum invalid for {sys_path.name}"

    sec_map = {}
    for s in pe.sections:
        name = s.Name.decode("ascii", "ignore").rstrip("\x00")
        assert name not in sec_map, f"Duplicate section {name} in {sys_path.name}!"
        assert s.Characteristics != 0, f"Zero-flag section {name} in {sys_path.name}!"
        sec_map[name] = s.Characteristics

    assert sec_map.get(".text") == 0x68000020, f"Bad .text flags: {sec_map.get('.text'):#x}"
    assert sec_map.get(".rdata") == 0x48000040, f"Bad .rdata flags: {sec_map.get('.rdata'):#x}"
    assert sec_map.get(".data") == 0xC8000040, f"Bad .data flags: {sec_map.get('.data'):#x}"
    assert sec_map.get("INIT") == 0x62000020, f"Bad INIT flags (must be ERD): {sec_map.get('INIT'):#x}"
    assert ".impcall" not in sec_map, "Unmerged .impcall section found!"

    wdf_ok = False
    for s in pe.sections:
        if s.Name.startswith(b".data"):
            d = s.get_data()
            for off in range(0, len(d) - 32, 8):
                sz, ptr, maj, minv, bld, fcnt = struct.unpack_from("<I4xQIIII", d, off)
                if sz == 0x58 and maj == 1 and minv == 33 and fcnt >= 400:
                    wdf_ok = True
                    break
    assert wdf_ok, f"WdfBindInfo KMDF 1.33 struct not found in {sys_path.name}!"

    run_checked(["osslsigncode", "verify", "-CAfile", str(crt_path), "-in", str(sys_path)])

    return {
        "driver": sys_path.name,
        "size_bytes": len(raw),
        "pe_checksum": f"{pe.OPTIONAL_HEADER.CheckSum:#010x}",
        "entry_rva": f"{pe.OPTIONAL_HEADER.AddressOfEntryPoint:#x}",
        "sha256": hashlib.sha256(raw).hexdigest(),
        "sections": {k: f"{v:#010x}" for k, v in sec_map.items()},
        "kmdf_version": KMDF_VER,
        "osslsigncode_verified": True,
    }


def ensure_arm64_chkstk_obj() -> Path:
    obj = BUILD_DIR / "arm64_chkstk.obj"
    src = WIN_DRV / "Common" / "arm64_chkstk.S"
    run_checked([
        CLANG,
        "--target=aarch64-pc-windows-msvc",
        "-c",
        str(src),
        "-o", str(obj),
    ])
    return obj


def _verify_um_load_config(pe: pefile.PE, raw: bytes, label: str, extra_gfids: list[int] | None = None) -> None:
    """Verify PE satisfies ntdll!LdrInitSecurityCookie (0x038ad8) + LdrpProcessMappedModule (0x0ccfc0) + CFG."""
    oh = pe.OPTIONAL_HEADER
    assert (oh.DllCharacteristics & 0x4000) != 0, f"{label} missing IMAGE_DLLCHARACTERISTICS_GUARD_CF (0x4000)!"
    assert hasattr(pe, "DIRECTORY_ENTRY_LOAD_CONFIG"), f"{label} missing IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG!"
    lc = pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct
    assert lc.Size >= 0x94, f"{label} LOAD_CONFIG Size too small: {lc.Size:#x}"
    cookie_rva = lc.SecurityCookie - oh.ImageBase
    assert 0 < cookie_rva <= oh.SizeOfImage - 8, f"{label} invalid SecurityCookie RVA {cookie_rva:#x}"
    cookie_val = struct.unpack_from("<Q", raw, pe.get_offset_from_rva(cookie_rva))[0]
    assert cookie_val == 0x00002B992DDFA232, f"{label} SecurityCookie init={cookie_val:#x} != 0x2B992DDFA232!"
    cookie_secs = [s for s in pe.sections if s.VirtualAddress <= cookie_rva < s.VirtualAddress + s.Misc_VirtualSize]
    assert cookie_secs and (cookie_secs[0].Characteristics & 0x80000000) != 0, f"{label} SecurityCookie not in writable section!"
    gf_rva = lc.GuardCFFunctionTable - oh.ImageBase
    stride = ((lc.GuardFlags >> 28) & 0xF) + 4
    gfoff = pe.get_offset_from_rva(gf_rva)
    gfs = [struct.unpack_from("<I", raw, gfoff + i * stride)[0] for i in range(lc.GuardCFFunctionCount)]
    assert len(gfs) > 0 and all(gfs[i] < gfs[i + 1] for i in range(len(gfs) - 1)), f"{label} GFIDS not strictly ascending!"
    assert oh.AddressOfEntryPoint in gfs, f"{label} EntryPoint {oh.AddressOfEntryPoint:#x} not in GFIDS!"
    for rva in (extra_gfids or []):
        assert rva in gfs, f"{label} required export RVA {rva:#x} not in GFIDS!"


def build_and_verify_idd_umdf(
    wdk_c: Path, sdk_c: Path, sdk_arm64_c: Path, vfs_path: Path,
    sign_crt: Path, sign_key: Path, crt_path: Path
) -> dict:
    name = "Np05jIddDisplay"
    src_cpp = WIN_DRV / name / f"{name}.cpp"
    obj_file = BUILD_DIR / f"{name}.obj"
    chkstk_obj = ensure_arm64_chkstk_obj()
    unsigned_dll = BUILD_DIR / f"{name}.unsigned.dll"
    final_dll = WIN_DRV / name / f"{name}.dll"

    compile_cmd = [
        CLANG_CL,
        "--target=aarch64-pc-windows-msvc",
        "-Xclang", "-ivfsoverlay", "-Xclang", str(vfs_path),
        "/c", "/O2", "/Oi", "/Gy", "/Zl", "/EHs-c-", "/GR-", "/GS", "/guard:cf",
        "-Wno-pragma-pack", "-Wno-microsoft-anon-tag",
        "-Wno-ignored-attributes", "-Wno-unknown-pragmas", "-Wno-duplicate-decl-specifier",
        "-D_ARM64_=1", "-DARM64=1", "-D_WIN64=1",
        "-DUNICODE", "-D_UNICODE",
        "-DUMDF_VERSION_MAJOR=2", "-DUMDF_VERSION_MINOR=25",
        "-DUMDF_USING_NTSTATUS",
        "-DIDDCX_VERSION_MAJOR=1", "-DIDDCX_VERSION_MINOR=10",
        '-DWDF_TYPE_DEFAULT_SECTION_NAME=".rdata"',
        "-DNTDDI_VERSION=0x0A00000C", "-D_WIN32_WINNT=0x0A00", "-DWINVER=0x0A00",
        "-imsvc", str(wdk_c / "Include" / "wdf" / "umdf" / UMDF_VER),
        "-imsvc", str(wdk_c / "Include" / KIT_VER / "um" / "iddcx" / IDDCX_VER),
        "-imsvc", str(wdk_c / "Include" / KIT_VER / "um"),
        "-imsvc", str(wdk_c / "Include" / KIT_VER / "shared"),
        "-imsvc", str(sdk_c / "Include" / KIT_VER / "um"),
        "-imsvc", str(sdk_c / "Include" / KIT_VER / "shared"),
        "-imsvc", str(sdk_c / "Include" / KIT_VER / "ucrt"),
        "-imsvc", str(WIN_DRV / "Common" / "msvc_shim"),
        f"/Fo{obj_file}",
        str(src_cpp),
    ]
    run_checked(compile_cmd)

    umdf_lib = wdk_c / "Lib" / "wdf" / "umdf" / "ARM64" / UMDF_VER
    iddcx_lib = wdk_c / "Lib" / KIT_VER / "um" / "ARM64" / "iddcx" / IDDCX_VER
    um_lib = sdk_arm64_c / "um" / "arm64"
    ucrt_lib = sdk_arm64_c / "ucrt" / "arm64"

    link_cmd = [
        LLD_LINK,
        "/MACHINE:ARM64",
        "/SUBSYSTEM:CONSOLE,10.00",
        "/DLL",
        "/ENTRY:DllMain",
        "/NODEFAULTLIB",
        "/OPT:REF", "/OPT:ICF",
        "/RELEASE",
        "/GUARD:CF",
        "/MERGE:.impcall=.rdata",
        "/INCLUDE:_load_config_used",
        "/EXPORT:FxDriverEntryUm,PRIVATE",
        f"/OUT:{unsigned_dll}",
        str(obj_file),
        str(chkstk_obj),
        str(umdf_lib / "WdfDriverStubUm.lib"),
        str(iddcx_lib / "iddcxstub.lib"),
        str(um_lib / "BufferOverflowU.lib"),
        str(um_lib / "kernel32.Lib"),
        str(um_lib / "AdvAPI32.Lib"),
        str(um_lib / "d3d11.lib"),
        str(um_lib / "dxgi.lib"),
        str(um_lib / "dxguid.lib"),
        str(um_lib / "ntdll.lib"),
        str(ucrt_lib / "ucrt.lib"),
    ]
    run_checked(link_cmd)

    if final_dll.exists():
        final_dll.unlink()
    run_checked([
        "osslsigncode", "sign",
        "-certs", str(sign_crt),
        "-key", str(sign_key),
        "-h", "sha256",
        "-st", "1704067200",
        "-n", "NP05J SM8750 Path B UMDF 2.25 IddCx 1.10 Np05jIddDisplay.dll",
        "-in", str(unsigned_dll),
        "-out", str(final_dll),
    ])

    raw = final_dll.read_bytes()
    pe = pefile.PE(data=raw, fast_load=False)
    assert pe.FILE_HEADER.Machine == 0xAA64, f"Not ARM64: {pe.FILE_HEADER.Machine:#x}"
    assert (pe.FILE_HEADER.Characteristics & 0x2000) != 0, "Missing IMAGE_FILE_DLL flag!"
    assert pe.verify_checksum(), "PE CheckSum invalid for Np05jIddDisplay.dll"
    imp_rva = pe.OPTIONAL_HEADER.DATA_DIRECTORY[1].VirtualAddress
    assert imp_rva % 4 == 0, f"Unaligned IMPORT directory RVA in Np05jIddDisplay.dll: {imp_rva:#x}"
    sec_names = [s.Name.decode("ascii", "ignore").rstrip("\x00") for s in pe.sections]
    assert len(sec_names) == len(set(sec_names)), f"Duplicate PE sections in Np05jIddDisplay.dll: {sec_names}"
    assert ".impcall" not in sec_names, "Unmerged .impcall section in Np05jIddDisplay.dll!"
    exp_map = {e.name.decode("ascii", "ignore"): e.address for e in pe.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
    assert "FxDriverEntryUm" in exp_map, f"Missing FxDriverEntryUm export! Found: {set(exp_map)}"
    _verify_um_load_config(pe, raw, "Np05jIddDisplay.dll", extra_gfids=[exp_map["FxDriverEntryUm"]])
    run_checked(["osslsigncode", "verify", "-CAfile", str(crt_path), "-in", str(final_dll)])

    return {
        "driver": final_dll.name,
        "size_bytes": len(raw),
        "pe_checksum": f"{pe.OPTIONAL_HEADER.CheckSum:#010x}",
        "entry_rva": f"{pe.OPTIONAL_HEADER.AddressOfEntryPoint:#x}",
        "sha256": hashlib.sha256(raw).hexdigest(),
        "umdf_version": UMDF_VER,
        "iddcx_version": IDDCX_VER,
        "exports": sorted(exp_map.keys()),
        "osslsigncode_verified": True,
    }


def build_control_center_exes(
    wdk_c: Path, sdk_c: Path, sdk_arm64_c: Path, vfs_path: Path,
    sign_crt: Path, sign_key: Path, crt_path: Path
) -> list[dict]:
    cc_dir = WIN_DRV / "Np05jControlCenter"
    um_lib = sdk_arm64_c / "um" / "arm64"
    ucrt_lib = sdk_arm64_c / "ucrt" / "arm64"
    chkstk_obj = ensure_arm64_chkstk_obj()
    out_results = []

    for exe_name, subsys, entry_sym, use_ucrt, extra_libs in [
        ("np05jctl",      "CONSOLE,10.00", "mainCRTStartup",    True,  ["kernel32.Lib", "AdvAPI32.Lib", "ntdll.lib"]),
        ("Np05jHwDaemon", "WINDOWS,10.00", "WinMainCRTStartup", False, ["kernel32.Lib", "AdvAPI32.Lib"]),
    ]:
        src_cpp = cc_dir / f"{exe_name}.cpp"
        obj_file = BUILD_DIR / f"{exe_name}.obj"
        unsigned_exe = BUILD_DIR / f"{exe_name}.unsigned.exe"
        final_exe = cc_dir / f"{exe_name}.exe"

        run_checked([
            CLANG_CL,
            "--target=aarch64-pc-windows-msvc",
            "-Xclang", "-ivfsoverlay", "-Xclang", str(vfs_path),
            "/c", "/O2", "/Oi", "/Gy", "/Zl", "/EHs-c-", "/GR-", "/GS", "/guard:cf",
            "-Wno-pragma-pack", "-Wno-microsoft-anon-tag", "-Wno-ignored-attributes", "-Wno-unknown-pragmas",
            "-D_ARM64_=1", "-DARM64=1", "-D_WIN64=1", "-DUNICODE", "-D_UNICODE",
            "-DDBG=0", "-DNDEBUG", "-DNP05J_PROD_RELEASE=1",
            "-DNTDDI_VERSION=0x0A00000C", "-D_WIN32_WINNT=0x0A00", "-DWINVER=0x0A00",
            "-imsvc", str(sdk_c / "Include" / KIT_VER / "um"),
            "-imsvc", str(sdk_c / "Include" / KIT_VER / "shared"),
            "-imsvc", str(sdk_c / "Include" / KIT_VER / "ucrt"),
            "-imsvc", str(WIN_DRV / "Common" / "msvc_shim"),
            f"/Fo{obj_file}",
            str(src_cpp),
        ])

        link_cmd = [
            LLD_LINK,
            "/MACHINE:ARM64",
            f"/SUBSYSTEM:{subsys}",
            f"/ENTRY:{entry_sym}",
            "/NODEFAULTLIB",
            "/OPT:REF", "/OPT:ICF",
            "/RELEASE",
            "/GUARD:CF",
            "/MERGE:.impcall=.rdata",
            "/INCLUDE:_load_config_used",
            f"/OUT:{unsigned_exe}",
            str(obj_file),
            str(chkstk_obj),
            str(um_lib / "BufferOverflowU.lib"),
        ]
        if use_ucrt:
            link_cmd.append(str(ucrt_lib / "ucrt.lib"))
        link_cmd.extend(str(um_lib / lib) for lib in extra_libs)
        run_checked(link_cmd)

        if final_exe.exists():
            final_exe.unlink()
        run_checked([
            "osslsigncode", "sign",
            "-certs", str(sign_crt),
            "-key", str(sign_key),
            "-h", "sha256",
            "-st", "1704067200",
            "-n", f"NP05J REDMAGIC Astra {exe_name}.exe",
            "-in", str(unsigned_exe),
            "-out", str(final_exe),
        ])

        raw = final_exe.read_bytes()
        pe = pefile.PE(data=raw, fast_load=False)
        assert pe.FILE_HEADER.Machine == 0xAA64, f"Not ARM64: {pe.FILE_HEADER.Machine:#x}"
        assert pe.verify_checksum(), f"PE CheckSum invalid for {exe_name}.exe"
        imp_rva = pe.OPTIONAL_HEADER.DATA_DIRECTORY[1].VirtualAddress
        assert imp_rva % 4 == 0, f"Unaligned IMPORT directory RVA in {exe_name}.exe: {imp_rva:#x}"
        reloc_dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[5]
        assert reloc_dd.VirtualAddress != 0 and reloc_dd.Size != 0, f"{exe_name}.exe missing BASERELOC!"
        data_sec = [s for s in pe.sections if s.Name.startswith(b".data")][0]
        assert data_sec.SizeOfRawData > 0, f"{exe_name}.exe .data SizeOfRawData == 0!"
        _verify_um_load_config(pe, raw, f"{exe_name}.exe")
        run_checked(["osslsigncode", "verify", "-CAfile", str(crt_path), "-in", str(final_exe)])

        info = {
            "driver": final_exe.name,
            "size_bytes": len(raw),
            "pe_checksum": f"{pe.OPTIONAL_HEADER.CheckSum:#010x}",
            "entry_rva": f"{pe.OPTIONAL_HEADER.AddressOfEntryPoint:#x}",
            "sha256": hashlib.sha256(raw).hexdigest(),
            "type": "ARM64_NATIVE_EXE",
            "osslsigncode_verified": True,
        }
        out_results.append(info)
        print(
            f"[BUILD+SIGN OK] {final_exe.name} ({info['size_bytes']:,} B) | "
            f"CheckSum={info['pe_checksum']} | Entry={info['entry_rva']} | ARM64 Native EXE (GS+CFG+LoadConfig) | osslsigncode=PASS"
        )
    return out_results


def build_smmu500_export(sign_crt: Path, sign_key: Path, crt_path: Path) -> dict:
    """Compile & sign WDM export driver np05j_smmu500.sys WITH -funwind-tables (.pdata preserved!)."""
    smmu_dir = WIN_DRV / "Np05jSmmu500"
    src_c = smmu_dir / "src" / "np05j_smmu500.c"
    def_exp = smmu_dir / "def" / "np05j_smmu500.def"
    def_ntos = smmu_dir / "def" / "ntoskrnl.def"
    out_dir = smmu_dir / "build"
    out_dir.mkdir(parents=True, exist_ok=True)
    ntos_lib = out_dir / "ntoskrnl.lib"
    obj_file = out_dir / "np05j_smmu500.obj"
    unsigned_sys = out_dir / "np05j_smmu500.unsigned.sys"
    final_sys = out_dir / "np05j_smmu500.sys"

    run_checked([
        LLVM_DLLTOOL,
        "-m", "arm64",
        "-d", str(def_ntos),
        "-l", str(ntos_lib),
    ])

    run_checked([
        CLANG,
        "--target=aarch64-windows-msvc",
        "-ffreestanding",
        "-fno-builtin",
        "-fno-stack-protector",
        "-fshort-wchar",
        "-mno-implicit-float",
        "-funwind-tables",
        "-DDBG=0", "-DNDEBUG", "-DNP05J_PROD_RELEASE=1",
        "-O2",
        "-Wall", "-Wextra", "-Werror",
        "-c", str(src_c),
        "-o", str(obj_file),
    ])

    run_checked([
        LLD_LINK,
        "/NOLOGO",
        "/MACHINE:ARM64",
        "/SUBSYSTEM:NATIVE,10.0",
        "/OSVERSION:10.0",
        "/DRIVER:WDM",
        "/DLL",
        f"/DEF:{def_exp}",
        "/TSAWARE:NO",
        "/FIXED:NO",
        "/ENTRY:DriverEntry",
        "/NODEFAULTLIB",
        "/BASE:0x140000000",
        "/DYNAMICBASE",
        "/NXCOMPAT",
        "/HIGHENTROPYVA",
        "/INTEGRITYCHECK",
        "/RELEASE",
        "/SECTION:.text,ERP",
        "/SECTION:.rdata,RP",
        "/SECTION:.data,RWP",
        "/SECTION:.pdata,RP",
        f"/OUT:{unsigned_sys}",
        str(obj_file),
        str(ntos_lib),
    ])

    if final_sys.exists():
        final_sys.unlink()
    run_checked([
        "osslsigncode", "sign",
        "-certs", str(sign_crt),
        "-key", str(sign_key),
        "-h", "sha256",
        "-st", "1704067200",
        "-n", "NP05J SM8750 EL1 SMMU-500 Export Driver np05j_smmu500.sys",
        "-in", str(unsigned_sys),
        "-out", str(final_sys),
    ])

    raw = final_sys.read_bytes()
    pe = pefile.PE(data=raw, fast_load=False)
    assert pe.FILE_HEADER.Machine == 0xAA64, f"np05j_smmu500.sys not ARM64: {pe.FILE_HEADER.Machine:#x}"
    assert pe.verify_checksum(), "np05j_smmu500.sys PE CheckSum invalid!"
    exc_dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    assert exc_dd.VirtualAddress != 0 and exc_dd.Size > 0, (
        f"np05j_smmu500.sys missing ARM64 Exception Directory (.pdata)! RVA={exc_dd.VirtualAddress:#x} Size={exc_dd.Size:#x}"
    )
    pdata_secs = [s for s in pe.sections if s.Name.rstrip(b"\x00") == b".pdata"]
    assert pdata_secs, "np05j_smmu500.sys missing .pdata section!"
    assert pdata_secs[0].Characteristics == 0x48000040, (
        f"np05j_smmu500.sys .pdata bad characteristics: {pdata_secs[0].Characteristics:#010x}"
    )
    exports = [e.name.decode("ascii") for e in pe.DIRECTORY_ENTRY_EXPORT.symbols if e.name]
    assert "Np05jGetIommuInterface" in exports, f"Missing export Np05jGetIommuInterface: {exports}"
    run_checked(["osslsigncode", "verify", "-CAfile", str(crt_path), "-in", str(final_sys)])

    info = {
        "driver": final_sys.name,
        "size_bytes": len(raw),
        "pe_checksum": f"{pe.OPTIONAL_HEADER.CheckSum:#010x}",
        "entry_rva": f"{pe.OPTIONAL_HEADER.AddressOfEntryPoint:#x}",
        "exception_dir_rva": f"{exc_dd.VirtualAddress:#x}",
        "exception_dir_size": exc_dd.Size,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "type": "WDM_EXPORT_SYS",
        "osslsigncode_verified": True,
    }
    print(
        f"[BUILD+SIGN OK] {final_sys.name} ({info['size_bytes']:,} B) | "
        f"CheckSum={info['pe_checksum']} | Entry={info['entry_rva']} | "
        f"ExceptionDir(.pdata)={info['exception_dir_rva']}+{info['exception_dir_size']}B | osslsigncode=PASS"
    )
    return info


def signing_files():
    crt_path = CERT_DIR / "np05j_testsign.crt"
    leaf_key = CERT_DIR / "np05j_leaf.key"
    chain_pem = CERT_DIR / "np05j_leaf_chain.pem"
    sign_key = leaf_key if (leaf_key.exists() and chain_pem.exists()) else (CERT_DIR / "np05j_testsign.key")
    sign_crt = chain_pem if (leaf_key.exists() and chain_pem.exists()) else crt_path
    assert sign_key.exists() and crt_path.exists(), (
        "Missing backdated 2015-2045 test-signing cert! Run tools/patch_qcpmicglink_adsp.py first."
    )
    return crt_path, sign_key, sign_crt


def build_kmdf(drivers, source_root, obj_dir, kit):
    """Build only the requested KMDF targets, including isolated lab builds."""
    wdk_c, sdk_c, _, vfs_path = kit
    crt_path, sign_key, sign_crt = signing_files()
    obj_dir.mkdir(parents=True, exist_ok=True)
    results = []

    for drv in drivers:
        name = drv["name"]
        drv_dir = source_root / name
        src_rels = [f"{name}.c", *drv.get("extra_srcs", [])]
        extra_inc_flags: list[str] = []
        for inc_rel in drv.get("extra_includes", []):
            extra_inc_flags.extend(["-I", str(drv_dir / inc_rel)])

        unsigned_sys = obj_dir / f"{name}.unsigned.sys"
        final_sys = drv_dir / f"{name}.sys"

        base_compile_flags = [
            CLANG_CL,
            "--target=aarch64-pc-windows-msvc",
            "-Xclang", "-ivfsoverlay", "-Xclang", str(vfs_path),
            "/c", "/kernel", "/O2", "/Oi", "/Gy", "/Zl", "/TC", "/GS", "/guard:cf",
            "-Wno-pragma-pack", "-Wno-microsoft-anon-tag",
            "-Wno-ignored-attributes", "-Wno-unknown-pragmas",
            "-D_ARM64_=1", "-DARM64=1", "-D_WIN64=1", "-D_KERNEL_MODE=1",
            "-DDBG=0", "-DNDEBUG", "-DNP05J_PROD_RELEASE=1",
            "-DNTDDI_VERSION=0x0A00000C", "-D_WIN32_WINNT=0x0A00", "-DWINVER=0x0A00",
            "-DPOOL_NX_OPTIN=1",
            "-DKMDF_VERSION_MAJOR=1", "-DKMDF_VERSION_MINOR=33",
            '-DWDF_TYPE_DEFAULT_SECTION_NAME=".rdata"',
            "-imsvc", str(wdk_c / "Include" / KIT_VER / "km"),
            "-imsvc", str(wdk_c / "Include" / KIT_VER / "km" / "crt"),
            "-imsvc", str(wdk_c / "Include" / KIT_VER / "shared"),
            "-imsvc", str(wdk_c / "Include" / "wdf" / "kmdf" / KMDF_VER),
            "-imsvc", str(sdk_c / "Include" / KIT_VER / "shared"),
            "-imsvc", str(sdk_c / "Include" / KIT_VER / "ucrt"),
            *extra_inc_flags,
            *drv.get("cflags", []),
        ]

        obj_files: list[Path] = []
        for rel_src in src_rels:
            src_c = drv_dir / rel_src
            assert src_c.is_file(), f"Missing driver C source: {src_c}"
            stem = Path(rel_src).with_suffix("").as_posix().replace("/", "__")
            obj_file = obj_dir / f"{name}__{stem}.obj"
            run_checked([*base_compile_flags, f"/Fo{obj_file}", str(src_c)])
            obj_files.append(obj_file)

        rc_file = drv_dir / f"{name}.rc"
        res_file = obj_dir / f"{name}.res"
        if rc_file.exists():
            run_checked([
                LLVM_RC,
                "/I", str(sdk_c / "Include" / KIT_VER / "um"),
                "/I", str(sdk_c / "Include" / KIT_VER / "shared"),
                "/FO", str(res_file),
                str(rc_file),
            ])

        km_lib = wdk_c / "Lib" / KIT_VER / "km" / "ARM64"
        kmdf_lib = wdk_c / "Lib" / "wdf" / "kmdf" / "ARM64" / KMDF_VER
        link_cmd = [
            LLD_LINK,
            "/MACHINE:ARM64",
            "/SUBSYSTEM:NATIVE,10.00",
            "/DRIVER",
            "/ENTRY:FxDriverEntry",
            "/NODEFAULTLIB",
            "/OPT:REF", "/OPT:ICF",
            "/RELEASE",
            "/INTEGRITYCHECK",
            "/GUARD:CF",
            "/TSAWARE:NO",
            "/MERGE:_TEXT=.text",
            "/MERGE:_PAGE=PAGE",
            "/MERGE:.impcall=.rdata",
            "/SECTION:.text,ERP",
            "/SECTION:.rdata,RP",
            "/SECTION:.data,RWP",
            "/SECTION:.pdata,RP",
            "/SECTION:INIT,ERD",
            f"/OUT:{unsigned_sys}",
            *[str(o) for o in obj_files],
            str(kmdf_lib / "wdfdriverentry.lib"),
            str(kmdf_lib / "wdfldr.lib"),
            str(km_lib / "ntoskrnl.lib"),
            str(km_lib / "hal.lib"),
            str(km_lib / "bufferoverflowfastfailk.lib"),
            str(km_lib / "libcntpr.lib"),
        ]
        if rc_file.exists():
            link_cmd.append(str(res_file))
        for el in drv["extra_libs"]:
            link_cmd.append(str(km_lib / el))
        run_checked(link_cmd)

        if final_sys.exists():
            final_sys.unlink()
        run_checked([
            "osslsigncode", "sign",
            "-certs", str(sign_crt),
            "-key", str(sign_key),
            "-h", "sha256",
            "-st", "1704067200",
            "-n", f"NP05J SM8750 EL1 Custom WDF {name}.sys",
            "-in", str(unsigned_sys),
            "-out", str(final_sys),
        ])

        info = verify_kmdf_sys(final_sys, crt_path)
        results.append(info)
        print(
            f"[BUILD+SIGN OK] {name}.sys ({info['size_bytes']:,} B) | "
            f"CheckSum={info['pe_checksum']} | Entry={info['entry_rva']} | "
            f"KMDF={info['kmdf_version']} | osslsigncode=PASS ({sign_crt.name})"
        )

    return results


def build_all(only_names=None):
    kit = ensure_wdk_nuget()
    if only_names:
        selected = [d for d in DRIVERS if d["name"] in only_names]
        missing = sorted(set(only_names) - {d["name"] for d in selected})
        if missing:
            raise SystemExit(f"[ERROR] Unknown --only drivers: {missing}")
        results = build_kmdf(selected, WIN_DRV, BUILD_DIR, kit)
        print(f"\n[PASS] Built, verified & test-signed {len(results)} selected KMDF drivers!")
        return
    results = build_kmdf(DRIVERS, WIN_DRV, BUILD_DIR, kit)
    wdk_c, sdk_c, sdk_arm64_c, vfs_path = kit
    crt_path, sign_key, sign_crt = signing_files()

    # 10. Build & verify UMDF 2.35 + IddCx 1.11 Path B Display Driver (Np05jIddDisplay.dll)
    idd_info = build_and_verify_idd_umdf(wdk_c, sdk_c, sdk_arm64_c, vfs_path, sign_crt, sign_key, crt_path)
    results.append(idd_info)
    print(
        f"[BUILD+SIGN OK] {idd_info['driver']} ({idd_info['size_bytes']:,} B) | "
        f"CheckSum={idd_info['pe_checksum']} | Entry={idd_info['entry_rva']} | "
        f"UMDF={idd_info['umdf_version']}+IddCx={idd_info['iddcx_version']} | osslsigncode=PASS"
    )

    # 11-12. Build & sign Native ARM64 Control Center EXEs (np05jctl.exe + Np05jHwDaemon.exe)
    results.extend(build_control_center_exes(wdk_c, sdk_c, sdk_arm64_c, vfs_path, sign_crt, sign_key, crt_path))

    # 13. Build & sign WDM Export Driver np05j_smmu500.sys (WITH .pdata unwind tables!)
    results.append(build_smmu500_export(sign_crt, sign_key, crt_path))

    manifest_path = BUILD_DIR / "custom_wdf_build_manifest.json"
    manifest_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"\n[PASS] All {len(results)} custom ARM64 WDF/UMDF/WDM drivers & native Control Center EXEs compiled, verified & test-signed!")


if __name__ == "__main__":
    only = None
    if len(sys.argv) >= 3 and sys.argv[1] == "--only":
        only = [x.strip() for x in sys.argv[2].split(",") if x.strip()]
    build_all(only)
