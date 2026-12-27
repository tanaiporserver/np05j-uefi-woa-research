#!/usr/bin/env python3
"""
build_sensors_npu_v1.py — Build, Verify, Sign & Package:
  out/release/NP05J_Sensors_NPU_Bringup_v1.0.zip

Brings up BOTH:
  Track A — Auto-Rotate & Sensors (IMU ICM4x6xx/LSM6DSO + Mag AK0991x + ALS STK3A8x via ADSP sensor_pd):
    1. qciommu8480 v685.13804.10.16 (np05j_smmu500.sys with apps_smmu ADSP FastRPC SIDs 0x1003..0x1008 + CDSP SIDs 0x0C01..0x0C0E!)
    2. qcSenD8480_WHQL (pristine WHQL — spawns ADSP sensorspd via FastRPC for ACPI\\QCOM1047!)
    3. qcSensors8480_WHQL (pristine WHQL — SensorsCx0102 UMDF 2.33 for ACPI\\QCOM1006 / ACPI\\QCOM1048!)
    4. qcSensorsConfigCrd8480 v5132.1216.0.1 (+20 missing NP05J JSONs incl. sns_device_orient.json + 100% clean json.lst!)
  Track B — Hexagon V79 NPU / CDSP (QCOM0FA6 CDSS + QCOM0FF0 NSP0 + libcdsprpc.dll):
    1. qciommu8480 v685.13804.10.16 (11x CDSP compute-cb SMMU SIDs 0x0C01..0x0C0E on apps_smmu @ 0x15000000!)
    2. qcsubsys8480 v685.13804.70.10 (CheckAllPilImagesReady returns TRUE for BOTH ADSP L"AD" AND CDSP L"CD", keeping all EL1 anti-BSOD guards!)
    3. qcsubsys_ext_cdsp8480 v685.13804.70.1 (removes missing PIL_TZ interface, SubsystemShutdownType=0, PathMappingKeyName=Default!)
  Paired with UEFI image:
    out/release/boot-np05j-s5-sensors-npu.img (Stage 5 DSDT +SENS/SENN/SEND + UEFI ReadyToBoot FULL_CDSP_DTB 0x25 + FULL_CDSP 0x12!)
"""

from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pefile
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

ROOT = Path("/home/antigravity/np05j-woa")
TOOLS = ROOT / "tools"
CERT_DIR = ROOT / "out" / "testsign_certs"
LEAF_CRT = CERT_DIR / "np05j_leaf.crt"
LEAF_KEY = CERT_DIR / "np05j_leaf.key"
CHAIN_PEM = CERT_DIR / "np05j_leaf_chain.pem"
ROOT_CRT = CERT_DIR / "np05j_testsign.crt"

WORK = ROOT / "out" / "sensors_npu_v1_work"
RELEASE = ROOT / "out" / "release"
OUT_ZIP = RELEASE / "NP05J_Sensors_NPU_Bringup_v1.0.zip"

STAGE4 = ROOT / "out" / "np05j_driver_staging" / "Stage4_SubsysPilAudioPower"
STAGE5 = ROOT / "out" / "np05j_driver_staging" / "Stage5_GpuAdreno830Full"
VENDOR_SENS_CFG = ROOT / "extracted" / "np05j_vendor_extract" / "sensors" / "config"
SMMU_SRC_DIR = ROOT / "windows-drivers" / "Np05jSmmu500"
SMMU_LIB_REF = ROOT / "extracted" / "gpu_work_smmu_ref" / "smmu500_src" / "build" / "ntoskrnl.lib"

sys.path.insert(0, str(TOOLS))
sys.path.insert(0, str(TOOLS / "qcdx8480_analyzer"))
from build_cat_v2 import build_signed_cat_v2, flat_sha256  # noqa: E402
import patch_audio_sm8750 as pa  # noqa: E402


def run_checked(cmd: list[str]) -> str:
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        print(f"[FAIL] Command failed: {' '.join(cmd)}", file=sys.stderr)
        print(res.stdout, file=sys.stderr)
        print(res.stderr, file=sys.stderr)
        sys.exit(res.returncode)
    return res.stdout + res.stderr


def read_inf_text(p: Path) -> tuple[str, str, bytes]:
    raw = p.read_bytes()
    if raw.startswith(b"\xff\xfe"):
        return raw[2:].decode("utf-16le"), "utf-16le", b"\xff\xfe"
    if b"\x00" in raw[:64]:
        return raw.decode("utf-16le"), "utf-16le", b""
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw[3:].decode("utf-8"), "utf-8", b"\xef\xbb\xbf"
    return raw.decode("utf-8"), "utf-8", b""


def write_inf_text(p: Path, txt: str, enc: str, bom: bytes) -> None:
    p.write_bytes(bom + txt.encode(enc))


def rebuild_and_verify_cat(pkg_dir: Path, cat_name: str, inf_name: str, hwids: list[str]) -> None:
    cat_path = pkg_dir / cat_name
    inf_path = pkg_dir / inf_name
    for old_cat in pkg_dir.glob("*.cat"):
        old_cat.unlink()
    for old_cat in pkg_dir.glob("*.CAT"):
        old_cat.unlink()
    members = []
    pe_files = []
    for p in sorted(pkg_dir.rglob("*")):
        if not p.is_file():
            continue
        if p.suffix.lower() in (".cat", ".pdb"):
            continue
        rel = str(p.relative_to(pkg_dir)).replace("/", "\\")
        members.append((rel, str(p), False))
        if p.suffix.lower() in (".sys", ".dll"):
            pe_files.append(p)
    build_signed_cat_v2(
        members,
        hwids,
        str(cat_path),
        str(LEAF_CRT),
        str(LEAF_KEY),
        str(ROOT_CRT),
    )
    v = run_checked(["osslsigncode", "verify", "-CAfile", str(ROOT_CRT), "-in", str(cat_path)])
    assert "Jan  1 00:00:00 2024 GMT" in v, f"{cat_name} missing 2024-01-01 signing time!"
    assert flat_sha256(str(inf_path)) in cat_path.read_bytes(), f"{inf_name} digest missing from {cat_name}!"
    for pf in pe_files:
        run_checked([
            "osslsigncode", "verify",
            "-CAfile", str(ROOT_CRT),
            "-catalog", str(cat_path),
            "-in", str(pf),
        ])
    print(f"  [CAT OK] {cat_name} ({cat_path.stat().st_size:,} B, {len(members)} files, {len(pe_files)} PE catalog-verified)")


def build_qciommu_v16() -> Path:
    print("\n=== [1/5] Building qciommu8480 v685.13804.10.16 (np05j_smmu500.sys + ADSP 0x1003..1008 + CDSP 0x0C01..0C0E) ===")
    pkg = WORK / "qciommu8480"
    if pkg.exists():
        shutil.rmtree(pkg)
    shutil.copytree(STAGE5 / "qciommu8480", pkg)

    build_dir = SMMU_SRC_DIR / "build"
    build_dir.mkdir(parents=True, exist_ok=True)
    obj_p = build_dir / "np05j_smmu500.obj"
    unsigned_sys = build_dir / "np05j_smmu500.sys"
    ntos_lib = build_dir / "ntoskrnl.lib"
    if not ntos_lib.exists():
        ntos_lib = SMMU_LIB_REF
    assert ntos_lib.is_file(), f"Missing ntoskrnl.lib at {ntos_lib}"

    run_checked([
        "clang", "--target=aarch64-windows-msvc",
        "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fshort-wchar",
        "-mno-implicit-float", "-funwind-tables", "-O2", "-Wall", "-Wextra", "-Werror",
        "-c", str(SMMU_SRC_DIR / "src" / "np05j_smmu500.c"), "-o", str(obj_p),
    ])
    run_checked([
        "lld-link", "/NOLOGO", "/MACHINE:ARM64", "/SUBSYSTEM:NATIVE,10.0", "/OSVERSION:10.0",
        "/DRIVER:WDM", "/DLL", f"/DEF:{SMMU_SRC_DIR / 'def' / 'np05j_smmu500.def'}",
        "/TSAWARE:NO", "/FIXED:NO", "/ENTRY:DriverEntry", "/NODEFAULTLIB",
        "/BASE:0x140000000", "/DYNAMICBASE", "/NXCOMPAT", "/HIGHENTROPYVA", "/INTEGRITYCHECK:NO",
        "/SECTION:.text,ERP", "/SECTION:.rdata,RP", "/SECTION:.data,RWP", "/SECTION:.pdata,RP",
        f"/OUT:{unsigned_sys}", str(obj_p), str(ntos_lib),
    ])
    pe = pefile.PE(str(unsigned_sys))
    pe.OPTIONAL_HEADER.CheckSum = pe.generate_checksum()
    pe.write(str(unsigned_sys))
    pe.close()

    final_smmu = pkg / "np05j_smmu500.sys"
    if final_smmu.exists():
        final_smmu.unlink()
    run_checked([
        "osslsigncode", "sign",
        "-certs", str(CHAIN_PEM),
        "-key", str(LEAF_KEY),
        "-h", "sha256",
        "-st", "1704067200",
        "-n", "NP05J SM8750 EL1 np05j_smmu500 v10.16 (GPU + Display + Audio + ADSP FastRPC + Hexagon V79 CDSP)",
        "-in", str(unsigned_sys),
        "-out", str(final_smmu),
    ])
    v = run_checked(["osslsigncode", "verify", "-CAfile", str(ROOT_CRT), "-in", str(final_smmu)])
    assert "Jan  1 00:00:00 2024 GMT" in v

    pe_chk = pefile.PE(str(final_smmu), fast_load=False)
    assert pe_chk.FILE_HEADER.Machine == 0xAA64
    assert pe_chk.verify_checksum()
    exp = {e.name.decode() for e in pe_chk.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
    assert "Np05jGetIommuInterface" in exp
    pe_chk.close()

    inf_p = pkg / "qciommu8480.inf"
    txt, enc, bom = read_inf_text(inf_p)
    txt, n = re.subn(
        r"(?im)^DriverVer\s*=.*$",
        "DriverVer = 12/11/2026,00685.13804.00010.00016",
        txt,
        count=1,
    )
    assert n == 1, "Failed bumping qciommu8480.inf DriverVer"
    write_inf_text(inf_p, txt, enc, bom)
    rebuild_and_verify_cat(pkg, "qciommu8480.cat", "qciommu8480.inf", ["acpi\\qcom0ff9"])
    print(f"  [PASS] np05j_smmu500.sys ({final_smmu.stat().st_size:,} B, SHA256={hashlib.sha256(final_smmu.read_bytes()).hexdigest()[:16]}...)")
    return pkg


def build_qcsubsys_v70_10() -> Path:
    print("\n=== [2/5] Building qcsubsys8480 v685.13804.70.10 (CheckAllPilImagesReady: ADSP L'AD' + CDSP L'CD') ===")
    pkg = WORK / "qcsubsys8480"
    if pkg.exists():
        shutil.rmtree(pkg)
    shutil.copytree(STAGE4 / "qcsubsys8480", pkg)

    sys_p = pkg / "qcsubsys8480.sys"
    inf_p = pkg / "qcsubsys8480.inf"

    CAVE_RVA = 0x0B5B00
    BUF_RVA = 0x08FCA0
    trace_blob = pa.build_subsys_trace_cave(CAVE_RVA, BUF_RVA)

    patches = [
        # 1. CheckAllPilImagesReady @ 0x0C2738: return TRUE (1) for BOTH ADSP (L"AD"=0x00440041) AND CDSP (L"CD"=0x00440043)!
        (0x0C2738, 0xD503237F, 0xB9400408, "CheckAllPilImagesReady: ldr w8, [x0, #4]"),
        (0x0C273C, 0xA9BA7BFD, 0x121E7908, "CheckAllPilImagesReady: and w8, w8, #0xfffffffd (L'CD'->L'AD')"),
        (0x0C2740, 0xA90153F3, 0x52800829, "CheckAllPilImagesReady: mov w9, #0x41 ('A')"),
        (0x0C2744, 0xA9025BF5, 0x72A00889, "CheckAllPilImagesReady: movk w9, #0x44, lsl #16 (L'AD')"),
        (0x0C2748, 0xA90363F7, 0x6B09011F, "CheckAllPilImagesReady: cmp w8, w9"),
        (0x0C274C, 0xA9046BF9, 0x1A9F17E0, "CheckAllPilImagesReady: cset w0, eq (1=ADSP|CDSP, 0=other)"),
        (0x0C2750, 0xF9002BFB, 0xD65F03C0, "CheckAllPilImagesReady: ret"),

        # 2. PIL_QueryUefiLoadStatus @ 0x0B5A88: UEFI already booted ADSP & CDSP (no PIL_TZ on EL1)
        (0x0B5A88, 0xD503237F, 0xB4000064, "PIL_QueryUefiLoadStatus: cbz x4, +12"),
        (0x0B5A8C, 0xA9BA7BFD, 0x52800028, "PIL_QueryUefiLoadStatus: mov w8, #1"),
        (0x0B5A90, 0xA90153F3, 0x39000088, "PIL_QueryUefiLoadStatus: strb w8, [x4]"),
        (0x0B5A94, 0xA9025BF5, 0x52800000, "PIL_QueryUefiLoadStatus: mov w0, #0"),
        (0x0B5A98, 0xA90363F7, 0xD65F03C0, "PIL_QueryUefiLoadStatus: ret"),

        # 3. PIL_MarkImageAsPreloaded @ 0x0B53B0: skip PIL_TZ IOCTL, return STATUS_SUCCESS
        (0x0B53B0, 0xD503237F, 0x52800000, "PIL_MarkImageAsPreloaded: mov w0, #0"),
        (0x0B53B4, 0xA9BA7BFD, 0xD65F03C0, "PIL_MarkImageAsPreloaded: ret"),

        # 4. CheckPreloadedSubsystemLivenessViaSmp2p @ 0x0E6568: bypass Windows-only SMP2P ping -> COMP_OPERATING!
        (0x0E6568, 0xD503237F, 0x52800000, "CheckPreloadedLivenessViaSmp2p: mov w0, #0"),
        (0x0E656C, 0xA9BA7BFD, 0xD65F03C0, "CheckPreloadedLivenessViaSmp2p: ret"),

        # 5. PD_NOTIFIER_INIT & RPE_PDR_IN_RESET EL1 fixes (proven from live Audio v1.8)
        (0x0AD2C8, 0x528003E8, 0x528008E8, "PD_NOTIFIER_INIT: mov w8, #0x47 (PD_RESTART_NOT_SUPPORTED)"),
        (0x107AF0, 0x528003E8, 0x52800848, "RPE_PDR_IN_RESET: mov w8, #0x42 (NOT_APPLICABLE -> IDLE)"),

        # 6. EnumChildDescriptorCallback @ 0x097628: skip DSDT _ADR/_STA so ADSP\QCOM0F22 ADCM enumerates
        (0x097628, 0xD2800064, pa.enc_b(0x097628, 0x09785C), "EnumChildDescriptorCallback: b 0x09785C"),

        # 7. Anti-BSOD 0x14E ('rpcd') & 0x14B guards (never call WdfDeviceSetFailed or KeBugCheckEx)
        (0x107450, 0xD503237F, 0x52800000, "TRIGGER_YELLOW_BANG: mov w0, #0"),
        (0x107454, 0xA9BB7BFD, 0xD65F03C0, "TRIGGER_YELLOW_BANG: ret"),
        (0x0D8DF0, 0xD503237F, 0xD65F03C0, "SubsysBugCheck0x14B: ret"),
        (0x0FD760, 0xD503237F, 0x52800000, "NONRECOVERABLE_ERROR: mov w0, #0"),
        (0x0FD764, 0xA9BA7BFD, 0xD65F03C0, "NONRECOVERABLE_ERROR: ret"),

        # 8. Dual-Window Flight Recorder hook
        (0x0F37F8, 0xD63F01E0, pa.enc_bl(0x0F37F8, CAVE_RVA), "StateMachineProcessEvent: bl Np05jSubsysTraceHook"),
    ]

    pa.patch_pe_and_sign(
        sys_p,
        "qcsubsys8480.sys.v70_1.orig",
        patches,
        "NP05J SM8750 EL1 qcsubsys8480.sys v70.10 (ADSP + CDSP LiveHandoff + ADCM + No-0x14E/0x14B)",
        extra_blobs=[(CAVE_RVA, trace_blob, "Np05jSubsysTraceHook Dual-Window")],
        bump_data_vsize=0x17FA0,
    )

    # Capstone verify the new 7-insn CheckAllPilImagesReady sequence directly on final signed PE!
    pe = pefile.PE(str(sys_p))
    raw = sys_p.read_bytes()
    off = pe.get_offset_from_rva(0x0C2738)
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    insns = list(md.disasm(raw[off:off + 28], 0x0C2738))
    print("  [CAPSTONE VERIFY] qcsubsys8480 v70.10 CheckAllPilImagesReady:")
    for ins in insns:
        print(f"    0x{ins.address:06X}: {ins.bytes.hex()}  {ins.mnemonic} {ins.op_str}")
    assert [i.mnemonic for i in insns] == ["ldr", "and", "mov", "movk", "cmp", "cset", "ret"]
    pe.close()

    txt, enc, bom = read_inf_text(inf_p)
    txt, n = re.subn(
        r"(?im)^DriverVer\s*=.*$",
        "DriverVer = 12/11/2026,00685.13804.00070.00010",
        txt,
        count=1,
    )
    assert n == 1
    write_inf_text(inf_p, txt, enc, bom)
    hwids = [
        "acpi\\qcom0f1b",
        "acpi\\qcom0f20",
        "acpi\\qcom0fa6",
        "acpi\\qcom0f8d",
        "acpi\\qcom1036",
        "acpi\\qcom1037",
    ]
    rebuild_and_verify_cat(pkg, "qcsubsys8480.cat", "qcsubsys8480.inf", hwids)
    return pkg


def build_qcsubsys_ext_cdsp_v70_1() -> Path:
    print("\n=== [3/5] Building qcsubsys_ext_cdsp8480 v685.13804.70.1 (No PIL_TZ + Shutdown=0 + PathMappingKeyName=Default) ===")
    pkg = WORK / "qcsubsys_ext_cdsp8480"
    if pkg.exists():
        shutil.rmtree(pkg)
    shutil.copytree(STAGE4 / "qcsubsys_ext_cdsp8480", pkg)

    inf_p = pkg / "qcsubsys_ext_cdsp8480.inf"
    txt, enc, bom = read_inf_text(inf_p)

    replacements = [
        (
            'HKR,CDSP,"Interfaces",%REG_MULTI_SZ%,%GUID_DEVINTERFACE_PIL_TZ%,%GUID_DEVINTERFACE_FASTRPC%,%GUID_DEVINTERFACE_GLINK%',
            'HKR,CDSP,"Interfaces",%REG_MULTI_SZ%,%GUID_DEVINTERFACE_FASTRPC%,%GUID_DEVINTERFACE_GLINK%',
        ),
        (
            'HKR,CDSP,"SubsystemShutdownType",%REG_DWORD%,0x1',
            'HKR,CDSP,"SubsystemShutdownType",%REG_DWORD%,0x0',
        ),
        (
            'HKR,Mappings,"PathMappingKeyName",%REG_SZ%,"DefaultV1"',
            'HKR,Mappings,"PathMappingKeyName",%REG_SZ%,"Default"',
        ),
    ]
    for old, new in replacements:
        assert old in txt, f"Expected line missing in qcsubsys_ext_cdsp8480.inf: {old!r}"
        txt = txt.replace(old, new, 1)

    txt, n = re.subn(
        r"(?im)^DriverVer\s*=.*$",
        "DriverVer = 12/11/2026,00685.13804.00070.00001",
        txt,
        count=1,
    )
    assert n == 1
    write_inf_text(inf_p, txt, enc, bom)

    hwids = [
        "acpi\\ven_qcom&dev_0fa6&subsys_nubi8750",
        "acpi\\ven_qcom&dev_0fa6&subsys_crd08480",
        "acpi\\ven_qcom&dev_0fa6&subsys_cdps8480",
        "acpi\\ven_qcom&dev_0fa6&subsys_qcb08480",
        "acpi\\ven_qcom&dev_0fb8&subsys_nubi8750",
        "acpi\\ven_qcom&dev_0fb8&subsys_crd08480",
    ]
    rebuild_and_verify_cat(pkg, "qcsubsys_ext_cdsp8480.cat", "qcsubsys_ext_cdsp8480.inf", hwids)
    return pkg


def build_sensors_config_v1() -> Path:
    print("\n=== [4/6] Building qcSensorsConfigCrd8480 v5132.1216.0.2 (ALL 72 authentic NP05J JSONs, pure LF, version=7, Cat v2.0) ===")
    pkg = WORK / "qcSensorsConfigCrd8480"
    if pkg.exists():
        shutil.rmtree(pkg)
    shutil.copytree(STAGE4 / "qcSensorsConfigCrd8480_nosensor_WHQL", pkg)

    # Use authentic NP05J Android vendor json.lst filtered to existing vendor JSONs (72 files),
    # and OVERWRITE every matching JSON in pkg (fixing all 21 SC8480XP soc_id-mismatched files
    # such as sns_dae.json, sns_mag_cal.json, sns_gyro_cal.json, sns_rotv.json, sns_cm.json!).
    raw_lst = [
        l.strip()
        for l in (VENDOR_SENS_CFG / "json.lst").read_text(encoding="utf-8", errors="replace").splitlines()
        if l.strip()
    ]
    clean_lst = [fn for fn in raw_lst if (VENDOR_SENS_CFG / fn).is_file()]
    assert len(clean_lst) >= 70, f"Unexpectedly short vendor json.lst: {len(clean_lst)}"

    added = []
    overwritten = []
    for fn in clean_lst:
        src = VENDOR_SENS_CFG / fn
        dst = pkg / fn
        existed = dst.exists()
        # Normalize to pure Unix LF (\n) for Hexagon ADSP parser
        dst.write_bytes(src.read_bytes().replace(b"\r\n", b"\n"))
        if existed:
            overwritten.append(fn)
        else:
            added.append(fn)

    # Apply exact Hexagon-disassembly-verified SO(3) +90 deg Z-rotation (det = +1):
    #   Proven live on NP05J (native 2400x1504 landscape):
    #   In normal upright landscape (camera on top edge, tilted 48 deg):
    #     raw IMU = (-0.747, 0, -0.685) -> Windows wants (0, -0.747, -0.685) = NotRotated (Angle0)
    #   Hexagon sns_registry_parse_axis_orientation sets axis_map[key].opaxis = val_axis:
    #     IMU: "x": "+y", "y": "-x", "z": "+z"  -> out_X = -raw_Y, out_Y = +raw_X, out_Z = +raw_Z (det=+1)
    #     Mag: original ("-y", "+x", "+z") composed with +90 deg Z -> ("+x", "+y", "+z") (det=+1)
    import json as _json
    for imu_fn in ("pakala_icm4x6xx_0.json", "pakala_mtp_lsm6dso_0.json"):
        p_imu = pkg / imu_fn
        obj = _json.loads(p_imu.read_text(encoding="utf-8"))
        plat_k = "icm4x6xx_0_platform" if "icm4x6xx" in imu_fn else "lsm6dso_0_platform"
        ori = obj[plat_k][".orient"]
        ori["x"]["data"] = "+y"
        ori["y"]["data"] = "-x"
        ori["z"]["data"] = "+z"
        ori["x"]["ver"] = str(int(ori["x"]["ver"]) + 2)
        ori["y"]["ver"] = str(int(ori["y"]["ver"]) + 2)
        p_imu.write_bytes((_json.dumps(obj, indent=2) + "\n").encode("utf-8"))

    p_mag = pkg / "pakala_mtp_ak991x_0.json"
    mobj = _json.loads(p_mag.read_text(encoding="utf-8"))
    mori = mobj["ak0991x_0_platform"][".orient"]
    mori["x"]["data"] = "+x"
    mori["y"]["data"] = "+y"
    mori["z"]["data"] = "+z"
    mori["x"]["ver"] = str(int(mori["x"]["ver"]) + 2)
    mori["y"]["ver"] = str(int(mori["y"]["ver"]) + 2)
    p_mag.write_bytes((_json.dumps(mobj, indent=2) + "\n").encode("utf-8"))

    # Pure Unix LF json.lst, sns_reg_config (version=9), and SM8750 soc0 identity files
    (pkg / "json.lst").write_bytes(("\n".join(clean_lst) + "\n").encode("utf-8"))
    (pkg / "sns_reg_config").write_bytes((
        "version=9\n"
        "file=hw_platform=/sys/devices/soc0/hw_platform\n"
        "file=platform_subtype=/sys/devices/soc0/platform_subtype\n"
        "file=platform_subtype_id=/sys/devices/soc0/platform_subtype_id\n"
        "file=platform_version=/sys/devices/soc0/platform_version\n"
        "file=soc_id=/sys/devices/soc0/soc_id\n"
        "file=revision=/sys/devices/soc0/revision\n"
        "file=input=json.lst\n"
        "file=output=/persist/sensors/registry/registry\n"
        "file=config=/vendor/etc/sensors/config\n"
    ).encode("utf-8"))
    for sname, sval in {
        "hw_platform": "MTP\n",
        "platform_subtype": "MTP\n",
        "platform_subtype_id": "0\n",
        "platform_version": "65536\n",
        "soc_id": "618\n",
        "revision": "3.1\n",
    }.items():
        (pkg / sname).write_bytes(sval.encode("ascii"))

    # Verify 100% of json.lst entries exist, have no CRLF, and critical frameworks match SM8750 soc_id=618!
    for fn in clean_lst:
        b = (pkg / fn).read_bytes()
        assert b"\r" not in b, f"CRLF found in {fn}"
    for crit in ("sns_dae.json", "sns_mag_cal.json", "sns_gyro_cal.json", "sns_rotv.json", "pakala_icm4x6xx_0.json", "pakala_ak991x_0.json"):
        assert crit in clean_lst and b'"618"' in (pkg / crit).read_bytes(), f"{crit} missing soc_id 618!"
    print(f"  [JSON OK] Overwrote {len(overwritten)} + added {len(added)} authentic NP05J JSONs (+90-deg landscape orient fix, pure LF); json.lst = {len(clean_lst)}/100% present!")

    # Register all added JSONs in qcSensorsConfigCrd8480.inf
    inf_p = pkg / "qcSensorsConfigCrd8480.inf"
    txt, enc, bom = read_inf_text(inf_p)
    eol = "\r\n" if "\r\n" in txt else "\n"

    extra_src = "".join(f"{fn} = 1,{eol}" for fn in added)
    extra_copy = "".join(f"{fn}{eol}" for fn in added)
    extra_hash_lines = []
    for fn in added:
        key_hash = hashlib.sha256(fn.encode("utf-8")).hexdigest()
        extra_hash_lines.append(
            f"; NP05J SM8750 sensor config {fn}{eol}"
            f'HKR,Mappings\\FASTRPC\\Default\\{key_hash},"Remote",%REG_SZ%, \\vendor\\etc\\sensors\\config\\{fn}{eol}'
            f'HKR,Mappings\\FASTRPC\\Default\\{key_hash},"Local",%REG_SZ%, %13%\\{fn}{eol}'
        )
    extra_hash_s = eol.join(extra_hash_lines)

    txt, n1 = re.subn(r"(?im)^(\[SourceDisksFiles\][ \t]*\r*\n)", lambda m: m.group(1) + extra_src, txt, count=1)
    txt, n2 = re.subn(r"(?im)^(\[ConfigFiles\][ \t]*\r*\n)", lambda m: m.group(1) + extra_copy, txt, count=1)
    txt, n3 = re.subn(r"(?im)^(\[HashMapping_ConfigFiles\][ \t]*\r*\n)", lambda m: m.group(1) + extra_hash_s + eol, txt, count=1)
    assert n1 == 1 and n2 == 1 and n3 == 1, f"INF insertion failed: {n1},{n2},{n3}"

    txt, n4 = re.subn(
        r"(?im)^DriverVer\s*=.*$",
        "DriverVer = 12/11/2026,5132.1216.0.4",
        txt,
        count=1,
    )
    assert n4 == 1
    write_inf_text(inf_p, txt, enc, bom)

    hwids = [
        "acpi\\ven_qcom&dev_0693&subsys_crd08480",
        "acpi\\ven_qcom&dev_0694&subsys_crd08480",
        "acpi\\ven_qcom&dev_0f1b&subsys_nubi8750",
        "acpi\\ven_qcom&dev_0f1b&subsys_crd08480",
    ]
    rebuild_and_verify_cat(pkg, "qcSensorsConfigCRD8480.cat", "qcSensorsConfigCrd8480.inf", hwids)
    return pkg


def build_qcadsprpc_v10_1() -> Path:
    print("\n=== [5/6] Building qcadsprpc8480 v685.13804.10.1 (SM8750 SID_POS=32 + anti-0x14E DeInit + 6-CB + Cat v2.0) ===")
    pkg = WORK / "qcadsprpc8480"
    if pkg.exists():
        shutil.rmtree(pkg)
    shutil.copytree(STAGE4 / "qcadsprpc8480_WHQL", pkg)

    sys_p = pkg / "qcadsprpc8480.sys"
    inf_p = pkg / "qcadsprpc8480.inf"

    patches = [
        # 1. FastRPCDriverDeInit @ 0x03ABC..0x03ACC: replace unconditional KeBugCheckEx(0x14E, 'rpcd')
        #    with clean spinlock release + epilogue return
        (0x003ABC, 0x90000288, 0x52800002, "FastRPCDriverDeInit: mov w2, #0"),
        (0x003AC0, 0xF9422D08, 0x910043E1, "FastRPCDriverDeInit: add x1, sp, #0x10"),
        (0x003AC4, 0xD2800004, 0xAA1703E0, "FastRPCDriverDeInit: mov x0, x23"),
        (0x003AC8, 0xD2800003, 0x940022DC, "FastRPCDriverDeInit: bl 0x14000c638"),
        (0x003ACC, 0xD2800002, 0x17FFFFDF, "FastRPCDriverDeInit: b 0x140003a48"),
        # 2. SID_POS 56 -> 32 @ 0x28C50 (fixes SM8750 ADSP/CDSP FastRPC 0x8000054D AEE_EQURTMEMMAPCREATE!)
        (0x028C50, 0xAA08E129, 0xAA088129, "FastRPC SID_POS 56->32: orr x9, x9, x8, lsl #32"),
    ]
    pa.patch_pe_and_sign(
        sys_p,
        "qcadsprpc8480.sys.v10_0.orig",
        patches,
        "NP05J SM8750 EL1 qcadsprpc8480.sys v10.1 (SID_POS=32 + anti-0x14E DeInit)",
    )

    # Capstone verify both patched regions on final signed PE!
    pe = pefile.PE(str(sys_p))
    raw = sys_p.read_bytes()
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    off_deinit = pe.get_offset_from_rva(0x003ABC)
    ins_deinit = list(md.disasm(raw[off_deinit:off_deinit + 20], 0x140003ABC))
    assert [i.mnemonic for i in ins_deinit] == ["mov", "add", "mov", "bl", "b"], f"DeInit disasm mismatch: {ins_deinit}"
    off_sid = pe.get_offset_from_rva(0x028C50)
    ins_sid = list(md.disasm(raw[off_sid:off_sid + 4], 0x140028C50))
    assert len(ins_sid) == 1 and ins_sid[0].mnemonic == "orr" and "#32" in ins_sid[0].op_str, f"SID disasm mismatch: {ins_sid}"
    pe.close()
    print(f"  [CAPSTONE OK] 0x140028C50: {ins_sid[0].mnemonic} {ins_sid[0].op_str} | SHA256={hashlib.sha256(raw).hexdigest().upper()}")

    txt, enc, bom = read_inf_text(inf_p)
    txt, n1 = re.subn(r"(?im)^DriverVer\s*=.*$", "DriverVer = 12/11/2026,00685.13804.00010.00001", txt, count=1)
    txt, n2 = re.subn(
        r'(?im)^(HKR,ARPC\\SMMU,"FastRPCADSPCbIndex",%REG_BINARY%,).*$',
        r"\g<1>0x06,0x20,0x21,0x22,0x23,0x24,0x25",
        txt,
        count=1,
    )
    assert n1 == 1 and n2 == 1, f"qcadsprpc INF patch failed: {n1},{n2}"
    write_inf_text(inf_p, txt, enc, bom)

    rebuild_and_verify_cat(pkg, "qcadsprpc8480.cat", "qcadsprpc8480.inf", ["acpi\\qcom0f5c"])
    return pkg



INSTALL_CMD = r"""@echo off
setlocal EnableExtensions
title NP05J SM8750 - Auto-Rotate Sensors + Hexagon V79 NPU Bring-Up v1.0

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator privileges...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

echo ============================================================================
echo  NP05J SM8750 - Auto-Rotate Sensors (ADSP SSC) + Hexagon V79 NPU v1.0
echo ============================================================================
echo   1) qciommu8480 v10.16 (np05j_smmu500 + ADSP FastRPC + Hexagon V79 CDSP)
echo   2) qcsubsys8480 v70.10 (ADSP + CDSP UEFI LiveHandoff, Zero 0x14E/0x14B)
echo   3) qcsubsys_ext_cdsp8480 v70.1 (No PIL_TZ + Shutdown=0 + Default)
echo   4) qcSenD8480 WHQL (ADSP sensorspd daemon for ACPI QCOM1047)
echo   5) qcSensors8480 WHQL + qcSensorsConfigCrd8480 v5132.1216.0.1
echo ============================================================================
echo.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install_sensors_npu.ps1"
echo.
echo NEXT STEP: Reboot with boot-np05j-s5-sensors-npu.img, then run Verify_Sensors_NPU.cmd
pause
"""

INSTALL_PS1 = r"""$ErrorActionPreference = 'Continue'
$BaseDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$DrvDir = Join-Path $BaseDir 'Drivers'
$Desktop = [Environment]::GetFolderPath('Desktop')
$OutFile = Join-Path $Desktop 'np05j_sensors_npu_install.txt'
$sb = New-Object System.Text.StringBuilder

function Add-Log([string]$Line) {
    [void]$sb.AppendLine($Line)
    Write-Host $Line
}

Add-Log "=== NP05J SM8750 Auto-Rotate Sensors + Hexagon V79 NPU Install v1.0 ==="
Add-Log ("Generated : " + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
Add-Log ("BaseDir   : " + $BaseDir)

Add-Log ""
Add-Log "=== [1] Pre-creating FastRPC Sensor Registry Persist Directories & Auto-Rotate Registry ==="
foreach ($d in @(
    "$env:SystemRoot\System32\drivers\DriverData\Qualcomm\fastRPC\persist\sensors\registry\registry",
    "$env:SystemRoot\System32\DriverData\Qualcomm\fastRPC\persist\sensors\registry\registry"
)) {
    try {
        New-Item -Path $d -ItemType Directory -Force | Out-Null
        Add-Log ("  DIR OK : " + $d)
    } catch {
        Add-Log ("  DIR ERR: " + $d + " -> " + $_.Exception.Message)
    }
}

try {
    $arKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AutoRotation'
    if (-not (Test-Path $arKey)) { New-Item -Path $arKey -Force | Out-Null }
    Set-ItemProperty -Path $arKey -Name 'Enable' -Value 1 -Type DWord
    Set-ItemProperty -Path $arKey -Name 'SlateEnable' -Value 1 -Type DWord
    Set-ItemProperty -Path $arKey -Name 'SensorPresent' -Value 1 -Type DWord
    Add-Log "  AutoRotation Enable=1, SlateEnable=1, SensorPresent=1 set OK."
} catch {
    Add-Log ("  AutoRotation reg warn: " + $_.Exception.Message)
}

Add-Log ""
Add-Log "=== [2] Installing Signed SM8750 Sensors & Hexagon V79 NPU Driver Packages ==="
$infs = @(
    'qciommu8480\qciommu8480.inf',
    'qcsubsys8480\qcsubsys8480.inf',
    'qcsubsys_ext_cdsp8480\qcsubsys_ext_cdsp8480.inf',
    'qcSensorsConfigCrd8480\qcSensorsConfigCrd8480.inf',
    'qcSenD8480_WHQL\qcSenD8480.inf',
    'qcSensors8480_WHQL\qcSensors8480.inf'
)
foreach ($rel in $infs) {
    $full = Join-Path $DrvDir $rel
    Add-Log ("--- pnputil /add-driver " + $rel + " /install ---")
    if (-not (Test-Path $full)) {
        Add-Log ("  [MISSING] " + $full)
        continue
    }
    $out = (& pnputil /add-driver $full /install 2>&1)
    foreach ($ln in $out) {
        if ($ln.ToString().Trim() -ne '') { Add-Log ("  " + $ln.ToString().Trim()) }
    }
}

Add-Log ""
Add-Log "=== [2b] Staging qcadsprpc8480 v10.1 (SID_POS=32 + anti-0x14E) Safely Without Live Stop ==="
try {
    $rpcInf = Join-Path $DrvDir 'qcadsprpc8480\qcadsprpc8480.inf'
    $rpcSys = Join-Path $DrvDir 'qcadsprpc8480\qcadsprpc8480.sys'
    $wantHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $rpcSys).Hash.ToUpper()
    $out = (& pnputil /add-driver $rpcInf 2>&1)
    foreach ($ln in $out) { if ($ln.ToString().Trim() -ne '') { Add-Log ("  " + $ln.ToString().Trim()) } }
    $staged = Get-ChildItem "$env:SystemRoot\System32\DriverStore\FileRepository\qcadsprpc8480.inf_arm64_*\qcadsprpc8480.sys" -ErrorAction SilentlyContinue |
        Where-Object { (Get-FileHash -Algorithm SHA256 -LiteralPath $_.FullName).Hash.ToUpper() -eq $wantHash } |
        Select-Object -First 1
    if ($staged) {
        $relDir = $staged.Directory.Name
        Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\qcadsprpc_8480' -Name 'ImagePath' -Value ("\SystemRoot\System32\DriverStore\FileRepository\" + $relDir + "\qcadsprpc8480.sys") -Type ExpandString
        $smmuKey = 'HKLM:\SYSTEM\CurrentControlSet\Enum\ACPI\QCOM0F5C\0\Device Parameters\ARPC\SMMU'
        if (Test-Path $smmuKey) {
            Set-ItemProperty -Path $smmuKey -Name 'FastRPCADSPCbIndex' -Value ([byte[]](0x06,0x20,0x21,0x22,0x23,0x24,0x25)) -Type Binary
        }
        Add-Log ("  Staged qcadsprpc8480 v10.1 ImagePath -> " + $relDir + " (SHA256=" + $wantHash + ") OK!")
    } else {
        Add-Log "  WARN: Could not locate newly staged qcadsprpc8480.sys in DriverStore!"
    }
} catch {
    Add-Log ("  ERROR staging qcadsprpc8480 v10.1: " + $_.Exception.Message)
}

Add-Log ""
Add-Log "=== [2c] Deploying 72 Authentic NP05J Sensor JSONs (Pure LF) & SM8750 soc0 Identity ==="
try {
    $cfgSrc = Join-Path $DrvDir 'qcSensorsConfigCrd8480'
    $dd = "$env:SystemRoot\System32\Drivers\DriverData\Qualcomm\fastRPC"
    foreach ($d in @(
        'C:\vendor\etc\sensors\config',
        'C:\sys\devices\soc0',
        "$dd\vendor\etc\sensors\config",
        "$dd\sys\devices\soc0",
        "$dd\persist\sensors\registry\registry"
    )) {
        New-Item -ItemType Directory -Force -Path $d | Out-Null
    }
    Remove-Item 'C:\vendor\etc\sensors\config\*' -Force -ErrorAction SilentlyContinue
    Remove-Item "$dd\vendor\etc\sensors\config\*" -Force -ErrorAction SilentlyContinue
    Remove-Item "$dd\persist\sensors\registry\*" -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force -Path "$dd\persist\sensors\registry\registry" | Out-Null

    Copy-Item (Join-Path $cfgSrc 'sns_reg_config') 'C:\vendor\etc\sensors\sns_reg_config' -Force
    Copy-Item (Join-Path $cfgSrc 'sns_reg_config') "$dd\vendor\etc\sensors\sns_reg_config" -Force
    Copy-Item (Join-Path $cfgSrc 'json.lst') 'C:\vendor\etc\sensors\config\json.lst' -Force
    Copy-Item (Join-Path $cfgSrc 'json.lst') "$dd\vendor\etc\sensors\config\json.lst" -Force
    foreach ($jf in (Get-ChildItem $cfgSrc -Filter '*.json')) {
        Copy-Item $jf.FullName (Join-Path 'C:\vendor\etc\sensors\config' $jf.Name) -Force
        Copy-Item $jf.FullName (Join-Path "$dd\vendor\etc\sensors\config" $jf.Name) -Force
    }
    foreach ($sf in @('hw_platform','platform_subtype','platform_subtype_id','platform_version','soc_id','revision')) {
        Copy-Item (Join-Path $cfgSrc $sf) (Join-Path 'C:\sys\devices\soc0' $sf) -Force
        Copy-Item (Join-Path $cfgSrc $sf) (Join-Path "$dd\sys\devices\soc0" $sf) -Force
    }
    & icacls "$dd" /grant "NT AUTHORITY\LOCAL SERVICE:(OI)(CI)F" /grant "Users:(OI)(CI)RX" /T /Q 2>&1 | Out-Null
    & icacls 'C:\vendor\etc\sensors' /grant "NT AUTHORITY\LOCAL SERVICE:(OI)(CI)RX" /grant "Users:(OI)(CI)RX" /T /Q 2>&1 | Out-Null
    & icacls 'C:\sys\devices\soc0' /grant "NT AUTHORITY\LOCAL SERVICE:(OI)(CI)RX" /grant "Users:(OI)(CI)RX" /T /Q 2>&1 | Out-Null
    Add-Log "  Deployed 72 pure-LF NP05J JSONs + version=7 sns_reg_config + soc0 identity + LOCAL SERVICE ACLs OK!"
} catch {
    Add-Log ("  ERROR deploying sensor JSONs: " + $_.Exception.Message)
}

Add-Log ""
Add-Log "=== [3] Staging Lock-Free qcsubsys8480_v70_10.sys & Clearing Stale Subsys Trace ==="
try {
    $subSrc = Join-Path $DrvDir 'qcsubsys8480\qcsubsys8480.sys'
    $subDst = "$env:SystemRoot\System32\drivers\qcsubsys8480_v70_10.sys"
    Copy-Item -LiteralPath $subSrc -Destination $subDst -Force
    Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\qcsubsys_8480' -Name 'ImagePath' -Value '\SystemRoot\System32\drivers\qcsubsys8480_v70_10.sys' -Type ExpandString
    Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\qcsubsys_8480' -Name 'Start' -Value 3 -Type DWord
    Remove-ItemProperty -Path 'HKLM:\SOFTWARE\QCOM\Drivers' -Name 'QcSubsysTrace' -ErrorAction SilentlyContinue
    Add-Log ("  Staged " + $subDst + " (" + (Get-Item $subDst).Length + " B) & updated Services\qcsubsys_8480 ImagePath OK!")
} catch {
    Add-Log ("  ERROR staging qcsubsys8480_v70_10.sys: " + $_.Exception.Message)
}

Add-Log ""
Add-Log "=== [4] Verifying Pending np05j_smmu500.sys v10.16 Upgrade ==="
try {
    $smmuNew = Join-Path $DrvDir 'qciommu8480\np05j_smmu500.sys'
    $smmuSys = "$env:SystemRoot\System32\drivers\np05j_smmu500.sys"
    $newHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $smmuNew).Hash
    $curHash = if (Test-Path $smmuSys) { (Get-FileHash -Algorithm SHA256 -LiteralPath $smmuSys).Hash } else { '' }
    $newLen = (Get-Item $smmuNew).Length
    $curLen = if (Test-Path $smmuSys) { (Get-Item $smmuSys).Length } else { 0 }
    Add-Log ("  Live System32\drivers\np05j_smmu500.sys = " + $curLen + " B | New v10.16 = " + $newLen + " B")
    if ($curHash -ne $newHash) {
        try {
            Copy-Item -LiteralPath $smmuNew -Destination $smmuSys -Force -ErrorAction Stop
            Add-Log "  Direct copy of np05j_smmu500.sys v10.16 succeeded!"
        } catch {
            Add-Log "  File is locked by active qciommu8480 (expected) -> checking PendingFileRenameOperations..."
            $pend = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name 'PendingFileRenameOperations' -ErrorAction SilentlyContinue).PendingFileRenameOperations
            $smmuPend = if ($pend) { @($pend | Where-Object { $_ -match 'np05j_smmu500' }) } else { @() }
            Add-Log ("  PendingFileRenameOperations smmu500 entries: " + $smmuPend.Count)
            if ($smmuPend.Count -eq 0) {
                $smmuTmp = "$env:SystemRoot\System32\drivers\np05j_smmu500_v16.tmp"
                Copy-Item -LiteralPath $smmuNew -Destination $smmuTmp -Force
                Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class PendSwap {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool MoveFileEx(string src, string dst, uint flags);
}
"@ -ErrorAction SilentlyContinue
                $okSwap = [PendSwap]::MoveFileEx($smmuTmp, $smmuSys, 5)
                Add-Log ("  Scheduled MoveFileEx reboot swap (v16.tmp -> np05j_smmu500.sys): " + $okSwap)
            }
        }
    } else {
        Add-Log "  System32\drivers\np05j_smmu500.sys already matches v10.16 SHA256!"
    }
} catch {
    Add-Log ("  SMMU check warn: " + $_.Exception.Message)
}

Add-Log ""
Add-Log "=== [5] Ensuring SensorService / SensorDataService / SensrSvc Start Types ==="
foreach ($sn in @('SensorService','SensorDataService','SensrSvc')) {
    try {
        $s = Get-Service -Name $sn -ErrorAction SilentlyContinue
        if ($s) {
            Set-Service -Name $sn -StartupType Manual -ErrorAction SilentlyContinue
            Add-Log ("  Svc " + $sn + ": " + $s.Status)
        }
    } catch {}
}

Add-Log ""
Add-Log "=== [6] Quick Baseline Safety Check (All Core Devices Must Stay OK) ==="
$nonOk = @(Get-PnpDevice -ErrorAction SilentlyContinue | Where-Object { $_.Status -ne 'OK' -and $_.Present -eq $true })
foreach ($d in $nonOk) {
    Add-Log ("  [Non-OK] " + $d.FriendlyName + " | " + $d.InstanceId)
}

[System.IO.File]::WriteAllText($OutFile, $sb.ToString(), [System.Text.Encoding]::UTF8)
Add-Log ""
Add-Log ("Saved install report to: " + $OutFile)
Add-Log "NOW REBOOT WITH: fastboot boot boot-np05j-s5-sensors-npu.img"
Add-Log "AFTER BOOT, DOUBLE-CLICK: Verify_Sensors_NPU.cmd"
"""

VERIFY_CMD = r"""@echo off
setlocal EnableExtensions
title NP05J SM8750 - Live Auto-Rotate Sensors + Hexagon V79 NPU Verifier

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator privileges...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

echo ============================================================================
echo  NP05J SM8750 - Verifying Live Sensors (Accel/Gyro/Mag/ALS) + Hexagon NPU
echo ============================================================================
echo.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0verify_sensors_npu.ps1"
echo.
echo Done! Please send Desktop\np05j_sensors_npu_verify.txt back.
pause
"""

VERIFY_PS1 = r"""$ErrorActionPreference = 'Continue'
$Desktop = [Environment]::GetFolderPath('Desktop')
$OutFile = Join-Path $Desktop 'np05j_sensors_npu_verify.txt'
$sb = New-Object System.Text.StringBuilder

function Add-Log([string]$Line) {
    [void]$sb.AppendLine($Line)
    Write-Host $Line
}

Add-Log "=== NP05J SM8750 Live Verification: Auto-Rotate Sensors + Hexagon V79 NPU ==="
Add-Log ("Generated : " + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))

Add-Log ""
Add-Log "=== [1] Sensors + NPU + Subsys + IOMMU PnP Devices ==="
$pat = 'QCOM0FA6|QCOM0FF0|QCOM0F1B|QCOM0F5C|QCOM0F82|QCOM0F0D|QCOM0FFA|QCOM0FFE|QCOM0FF9|QCOM0693|QCOM1006|QCOM1048|QCOM1047|Sensor|Hexagon|NPU|Compute|CDSP|ADSP|FastRPC|IOMMU|SenD'
$allDevs = @(Get-PnpDevice -ErrorAction SilentlyContinue)
$matched = @($allDevs | Where-Object {
    ($_.InstanceId -match $pat) -or ($_.FriendlyName -match $pat) -or ($_.Class -in @('Sensor','ComputeAccelerator'))
} | Sort-Object Class, InstanceId)

foreach ($d in $matched) {
    $ver = ''; $inf = ''; $prob = ''; $children = ''
    try {
        $p = Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName 'DEVPKEY_Device_DriverVersion','DEVPKEY_Device_DriverInfPath','DEVPKEY_Device_ProblemCode','DEVPKEY_Device_Children' -ErrorAction SilentlyContinue
        foreach ($x in $p) {
            if ($x.KeyName -eq 'DEVPKEY_Device_DriverVersion') { $ver = [string]$x.Data }
            elseif ($x.KeyName -eq 'DEVPKEY_Device_DriverInfPath') { $inf = [string]$x.Data }
            elseif ($x.KeyName -eq 'DEVPKEY_Device_ProblemCode') { $prob = [string]$x.Data }
            elseif ($x.KeyName -eq 'DEVPKEY_Device_Children' -and $x.Data) { $children = ($x.Data -join ', ') }
        }
    } catch {}
    Add-Log ("  [{0,-7}] {1} | Class={2} | Prob={3} | Ver={4} | Inf={5} | Id={6}" -f $d.Status, $d.FriendlyName, $d.Class, $prob, $ver, $inf, $d.InstanceId)
    if ($children) { Add-Log ("            Children: " + $children) }
}

Add-Log ""
Add-Log "=== [2] Core Safety Check (Non-OK Present Devices) ==="
$nonOk = @($allDevs | Where-Object { $_.Status -ne 'OK' -and $_.Present -eq $true })
if ($nonOk.Count -eq 0) {
    Add-Log "  <none - 100% present devices OK>"
} else {
    foreach ($d in $nonOk) {
        $prob = ''
        try { $prob = [string](Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName 'DEVPKEY_Device_ProblemCode' -ErrorAction SilentlyContinue).Data } catch {}
        Add-Log ("  [{0,-7}] {1} | Class={2} | Prob={3} | Id={4}" -f $d.Status, $d.FriendlyName, $d.Class, $prob, $d.InstanceId)
    }
}

Add-Log ""
Add-Log "=== [3] Live Device Interfaces, Symbolic Links & Driver Versions on Disk ==="
Add-Type -TypeDefinition @"
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

public static class LiveProbe {
    [StructLayout(LayoutKind.Sequential)]
    struct SP_DEVICE_INTERFACE_DATA {
        public uint cbSize;
        public Guid InterfaceClassGuid;
        public uint Flags;
        public IntPtr Reserved;
    }

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern IntPtr SetupDiGetClassDevs(ref Guid ClassGuid, IntPtr Enumerator, IntPtr hwndParent, uint Flags);

    [DllImport("setupapi.dll", SetLastError = true)]
    static extern bool SetupDiEnumDeviceInterfaces(IntPtr DeviceInfoSet, IntPtr DeviceInfoData, ref Guid InterfaceClassGuid, uint MemberIndex, ref SP_DEVICE_INTERFACE_DATA DeviceInterfaceData);

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool SetupDiGetDeviceInterfaceDetail(IntPtr DeviceInfoSet, ref SP_DEVICE_INTERFACE_DATA DeviceInterfaceData, IntPtr DeviceInterfaceDetailData, uint DeviceInterfaceDetailDataSize, out uint RequiredSize, IntPtr DeviceInfoData);

    [DllImport("setupapi.dll", SetLastError = true)]
    static extern bool SetupDiDestroyDeviceInfoList(IntPtr DeviceInfoSet);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern IntPtr CreateFile(string lpFileName, uint dwDesiredAccess, uint dwShareMode, IntPtr lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool CloseHandle(IntPtr hObject);

    public static string[] EnumIf(string guidStr) {
        var res = new List<string>();
        Guid g = new Guid(guidStr);
        IntPtr h = SetupDiGetClassDevs(ref g, IntPtr.Zero, IntPtr.Zero, 0x12);
        if (h == IntPtr.Zero || h == new IntPtr(-1)) return res.ToArray();
        try {
            uint idx = 0;
            while (true) {
                var did = new SP_DEVICE_INTERFACE_DATA();
                did.cbSize = (uint)Marshal.SizeOf(did);
                if (!SetupDiEnumDeviceInterfaces(h, IntPtr.Zero, ref g, idx, ref did)) break;
                uint req = 0;
                SetupDiGetDeviceInterfaceDetail(h, ref did, IntPtr.Zero, 0, out req, IntPtr.Zero);
                if (req > 4) {
                    IntPtr buf = Marshal.AllocHGlobal((int)req);
                    try {
                        Marshal.WriteInt32(buf, IntPtr.Size == 8 ? 8 : 6);
                        if (SetupDiGetDeviceInterfaceDetail(h, ref did, buf, req, out req, IntPtr.Zero)) {
                            string path = Marshal.PtrToStringUni(new IntPtr(buf.ToInt64() + 4));
                            res.Add(path);
                        }
                    } finally {
                        Marshal.FreeHGlobal(buf);
                    }
                }
                idx++;
            }
        } finally {
            SetupDiDestroyDeviceInfoList(h);
        }
        return res.ToArray();
    }

    public static string OpenLnk(string path) {
        IntPtr h = CreateFile(path, 0, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
        if (h != new IntPtr(-1) && h != IntPtr.Zero) {
            CloseHandle(h);
            return "OPEN_OK";
        }
        return "ERR=" + Marshal.GetLastWin32Error();
    }
}
"@ -ErrorAction SilentlyContinue

$ifGuids = [ordered]@{
    'GLINK_CDSP'    = '{DDAE0B76-6595-4469-A254-AD116DC4012A}'
    'GLINK_ADSP'    = '{99CA9C16-4E1E-4970-B49E-2CA56753588B}'
    'FASTRPC'       = '{E022FF1A-C06C-42D8-94FE-90D876FC0B75}'
    'SENSOR_PD'     = '{7AE0895E-6908-436B-AACB-051FFC9EEB62}'
    'SENSOR_CLASS'  = '{BA1BB692-9B7A-4833-9A1E-525ED134E7E2}'
    'COMPUTE_ACCEL' = '{1024E4C9-47C9-48D3-B4A8-F9DF78523B53}'
}
foreach ($k in $ifGuids.Keys) {
    $list = @()
    try { $list = [LiveProbe]::EnumIf($ifGuids[$k]) } catch {}
    Add-Log ("  IF {0,-14}: {1} -> {2}" -f $k, $list.Count, ($list -join ' ; '))
}

foreach ($lnk in @('\\.\SUBSYS_ADSP','\\.\SUBSYS_CDSP0','\\.\Dsp\adsprpc-smd','\\.\Dsp\cdsprpc-smd')) {
    Add-Log ("  Link {0,-20}: {1}" -f $lnk, ([LiveProbe]::OpenLnk($lnk)))
}

foreach ($fp in @(
    "$env:SystemRoot\System32\drivers\np05j_smmu500.sys",
    "$env:SystemRoot\System32\drivers\qcsubsys8480_v70_10.sys"
)) {
    if (Test-Path $fp) {
        $fi = Get-Item $fp
        Add-Log ("  File {0}: {1} B ({2})" -f $fp, $fi.Length, $fi.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))
    } else {
        Add-Log ("  File MISSING: " + $fp)
    }
}
$subImg = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\qcsubsys_8480' -Name 'ImagePath' -ErrorAction SilentlyContinue).ImagePath
Add-Log ("  qcsubsys_8480 ImagePath: " + $subImg)

Add-Log ""
Add-Log "=== [4] Live WinRT Sensors Probe (Accelerometer / Gyrometer / Mag / ALS / Orientation) ==="
try {
    [void][Windows.Devices.Sensors.Accelerometer, Windows.Devices.Sensors, ContentType=WindowsRuntime]
    [void][Windows.Devices.Sensors.Gyrometer, Windows.Devices.Sensors, ContentType=WindowsRuntime]
    [void][Windows.Devices.Sensors.Magnetometer, Windows.Devices.Sensors, ContentType=WindowsRuntime]
    [void][Windows.Devices.Sensors.LightSensor, Windows.Devices.Sensors, ContentType=WindowsRuntime]
    [void][Windows.Devices.Sensors.SimpleOrientationSensor, Windows.Devices.Sensors, ContentType=WindowsRuntime]
    [void][Windows.Devices.Sensors.Inclinometer, Windows.Devices.Sensors, ContentType=WindowsRuntime]

    $acc = [Windows.Devices.Sensors.Accelerometer]::GetDefault()
    if ($acc) {
        $r = $acc.GetCurrentReading()
        if ($r) { Add-Log ("  Accelerometer : LIVE! X={0:F3}g Y={1:F3}g Z={2:F3}g" -f $r.AccelerationX, $r.AccelerationY, $r.AccelerationZ) }
        else { Add-Log "  Accelerometer : FOUND (reading null)" }
    } else { Add-Log "  Accelerometer : <none>" }

    $gyr = [Windows.Devices.Sensors.Gyrometer]::GetDefault()
    if ($gyr) {
        $r = $gyr.GetCurrentReading()
        if ($r) { Add-Log ("  Gyrometer     : LIVE! X={0:F3} Y={1:F3} Z={2:F3} deg/s" -f $r.AngularVelocityX, $r.AngularVelocityY, $r.AngularVelocityZ) }
        else { Add-Log "  Gyrometer     : FOUND (reading null)" }
    } else { Add-Log "  Gyrometer     : <none>" }

    $mag = [Windows.Devices.Sensors.Magnetometer]::GetDefault()
    if ($mag) {
        $r = $mag.GetCurrentReading()
        if ($r) { Add-Log ("  Magnetometer  : LIVE! X={0:F2} Y={1:F2} Z={2:F2} uT" -f $r.MagneticFieldX, $r.MagneticFieldY, $r.MagneticFieldZ) }
        else { Add-Log "  Magnetometer  : FOUND (reading null)" }
    } else { Add-Log "  Magnetometer  : <none>" }

    $als = [Windows.Devices.Sensors.LightSensor]::GetDefault()
    if ($als) {
        $r = $als.GetCurrentReading()
        if ($r) { Add-Log ("  LightSensor   : LIVE! Lux={0:F1}" -f $r.IlluminanceInLux) }
        else { Add-Log "  LightSensor   : FOUND (reading null)" }
    } else { Add-Log "  LightSensor   : <none>" }

    $ori = [Windows.Devices.Sensors.SimpleOrientationSensor]::GetDefault()
    if ($ori) {
        Add-Log ("  Orientation   : LIVE! " + $ori.GetCurrentOrientation().ToString())
    } else { Add-Log "  Orientation   : <none>" }

    $inc = [Windows.Devices.Sensors.Inclinometer]::GetDefault()
    if ($inc) {
        $r = $inc.GetCurrentReading()
        if ($r) { Add-Log ("  Inclinometer  : LIVE! Pitch={0:F1} Roll={1:F1} Yaw={2:F1}" -f $r.PitchDegrees, $r.RollDegrees, $r.YawDegrees) }
        else { Add-Log "  Inclinometer  : FOUND (reading null)" }
    } else { Add-Log "  Inclinometer  : <none>" }
} catch {
    Add-Log ("  WinRT Sensor probe exception: " + $_.Exception.Message)
}

Add-Log ""
Add-Log "=== [5] FastRPC Sensor Registry Files Created by ADSP sensorspd ==="
foreach ($dir in @(
    "$env:SystemRoot\System32\drivers\DriverData\Qualcomm\fastRPC",
    "$env:SystemRoot\System32\DriverData\Qualcomm\fastRPC"
)) {
    if (Test-Path $dir) {
        $items = @(Get-ChildItem $dir -Recurse -File -ErrorAction SilentlyContinue)
        Add-Log ("  DIR {0} ({1} files)" -f $dir, $items.Count)
        foreach ($it in ($items | Select-Object -First 25)) {
            Add-Log ("    {0} ({1} B)" -f $it.FullName.Substring($dir.Length), $it.Length)
        }
    }
}

Add-Log ""
Add-Log "=== [6] Live Hexagon V79 NPU FastRPC Probe (libcdsprpc.dll -> version.so / CDSP domain 3) ==="
$BaseDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$probePs1 = Join-Path $BaseDir 'probe_cdsp_rpc.ps1'
$cdspDll = (Get-ChildItem "$env:SystemRoot\System32\DriverStore\FileRepository\qcnspmcdm8480.inf_arm64_*" -Filter 'libcdsprpc.dll' -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1)
if ($cdspDll -and (Test-Path $probePs1)) {
    Add-Log ("  Found libcdsprpc.dll: " + $cdspDll.FullName)
    try {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = "powershell.exe"
        $psi.Arguments = ('-NoProfile -ExecutionPolicy Bypass -File "{0}" -DllPath "{1}"' -f $probePs1, $cdspDll.FullName)
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.UseShellExecute = $false
        $proc = [System.Diagnostics.Process]::Start($psi)
        if ($proc.WaitForExit(10000)) {
            $out = $proc.StandardOutput.ReadToEnd().Trim()
            $err = $proc.StandardError.ReadToEnd().Trim()
            Add-Log ("  libcdsprpc probe exit=" + $proc.ExitCode + " out=" + $out)
            if ($err) { Add-Log ("  libcdsprpc stderr=" + ($err -replace '\r?\n', ' ')) }
        } else {
            try { $proc.Kill() } catch {}
            Add-Log "  libcdsprpc probe timed out after 10s"
        }
    } catch {
        Add-Log ("  libcdsprpc probe error: " + $_.Exception.Message)
    }
} else {
    Add-Log "  libcdsprpc.dll or probe_cdsp_rpc.ps1 not found"
}

Add-Log ""
Add-Log "=== [7] QcSubsysTrace Flight Recorder (ADSP & CDSP State Machine) ==="
try {
    $tr = (Get-ItemProperty 'HKLM:\SOFTWARE\QCOM\Drivers' -Name 'QcSubsysTrace' -ErrorAction SilentlyContinue).QcSubsysTrace
    if ($tr -and $tr.Length -ge 16) {
        $cnt = [BitConverter]::ToUInt32($tr, 0)
        $ovf = [BitConverter]::ToUInt32($tr, 4)
        Add-Log ("  QcSubsysTrace len=" + $tr.Length + " B | total_events=" + $cnt + " | overflow=" + $ovf)
        $slots = [Math]::Min(46, [int](($tr.Length - 16) / 16))
        for ($i = 0; $i -lt $slots; $i++) {
            $off = 16 + $i * 16
            $seq = [BitConverter]::ToUInt32($tr, $off)
            $st  = [BitConverter]::ToUInt32($tr, $off + 4)
            $ev  = [BitConverter]::ToUInt32($tr, $off + 8)
            $tag = [BitConverter]::ToUInt32($tr, $off + 12)
            if ($seq -ne 0 -or $st -ne 0 -or $ev -ne 0) {
                Add-Log ("    [{0:D2}] seq={1} state=0x{2:X} event=0x{3:X} tag=0x{4:X8}" -f $i, $seq, $st, $ev, $tag)
            }
        }
    } else {
        Add-Log "  <QcSubsysTrace not present yet>"
    }
} catch {
    Add-Log ("  QcSubsysTrace error: " + $_.Exception.Message)
}

Add-Log ""
Add-Log "=== [8] Recent System Event Log (Sensors / CDSP / NPU / Subsys / IOMMU) ==="
try {
    $evts = @(Get-WinEvent -FilterHashtable @{ LogName='System'; StartTime=(Get-Date).AddMinutes(-30) } -MaxEvents 300 -ErrorAction SilentlyContinue |
        Where-Object { $_.Message -match 'QCOM0FA6|QCOM0FF0|QCOM1006|QCOM0693|QCOM1048|QCOM1047|cdsp|nspm|sensor|SenD|fastrpc|qcsubsys|qciommu|smmu|WUDFRd' } |
        Select-Object -First 25)
    if ($evts.Count -eq 0) {
        Add-Log "  <no matching System events in last 30m>"
    } else {
        foreach ($e in $evts) {
            $msg = ($e.Message -replace '\r?\n', ' ').Trim()
            if ($msg.Length -gt 220) { $msg = $msg.Substring(0, 220) + '...' }
            Add-Log ("  {0} {1} [{2}] {3}" -f $e.TimeCreated.ToString('HH:mm:ss'), $e.ProviderName, $e.Id, $msg)
        }
    }
} catch {}

[System.IO.File]::WriteAllText($OutFile, $sb.ToString(), [System.Text.Encoding]::UTF8)
Add-Log ""
Add-Log ("Saved verification report to: " + $OutFile)
"""

PROBE_CDSP_PS1 = r"""param([Parameter(Mandatory=$true)][string]$DllPath)
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class CdspRpc {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr LoadLibrary(string path);
    [DllImport("kernel32.dll", CharSet = CharSet.Ansi, SetLastError = true)]
    public static extern IntPtr GetProcAddress(IntPtr hMod, string proc);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    public delegate int Open64Fn([MarshalAs(UnmanagedType.LPStr)] string uri, out ulong handle);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    public delegate int Close64Fn(ulong handle);

    public static string Test(string dllPath) {
        IntPtr h = LoadLibrary(dllPath);
        if (h == IntPtr.Zero) return "LoadLibrary failed err=" + Marshal.GetLastWin32Error();
        IntPtr pOpen = GetProcAddress(h, "remote_handle64_open");
        IntPtr pClose = GetProcAddress(h, "remote_handle64_close");
        if (pOpen == IntPtr.Zero) return "GetProcAddress(remote_handle64_open) NULL";
        var openFn = (Open64Fn)Marshal.GetDelegateForFunctionPointer(pOpen, typeof(Open64Fn));
        ulong rh = 0;
        int rc = openFn("file:///libcdsp_default_listener.so?cdsp_domains_&_dom=cdsp", out rh);
        if (rc != 0) {
            int rc2 = openFn("file:///version.so?&_dom=cdsp", out rh);
            if (rc2 == 0 && pClose != IntPtr.Zero && rh != 0) {
                var closeFn = (Close64Fn)Marshal.GetDelegateForFunctionPointer(pClose, typeof(Close64Fn));
                closeFn(rh);
            }
            return "open_listener=0x" + rc.ToString("X8") + " open_version=0x" + rc2.ToString("X8") + " handle=0x" + rh.ToString("X");
        }
        if (pClose != IntPtr.Zero && rh != 0) {
            var closeFn = (Close64Fn)Marshal.GetDelegateForFunctionPointer(pClose, typeof(Close64Fn));
            closeFn(rh);
        }
        return "OPEN_OK handle=0x" + rh.ToString("X");
    }
}
"@
Write-Output ([CdspRpc]::Test($DllPath))
"""


def check_cmd_ps1_hygiene(name: str, text: str, is_cmd: bool) -> bytes:
    text.encode("ascii")  # enforce pure 7-bit ASCII
    crlf = text.replace("\r\n", "\n").replace("\n", "\r\n")
    if is_cmd:
        for i, line in enumerate(crlf.split("\r\n"), 1):
            s = line.strip()
            if s.lower().startswith("echo ") and not s.lower().startswith("echo."):
                body = s[5:]
                for bad in ("|", "&", "<", ">"):
                    assert bad not in body, f"{name} line {i} has unescaped {bad!r}: {line!r}"
    return crlf.encode("ascii")


def main() -> None:
    WORK.mkdir(parents=True, exist_ok=True)
    iommu_pkg = build_qciommu_v16()
    subsys_pkg = build_qcsubsys_v70_10()
    cdsp_ext_pkg = build_qcsubsys_ext_cdsp_v70_1()
    sens_cfg_pkg = build_sensors_config_v1()
    adsprpc_pkg = build_qcadsprpc_v10_1()

    send_pkg = STAGE4 / "qcSenD8480_WHQL"
    sens_pkg = STAGE4 / "qcSensors8480_WHQL"
    assert (send_pkg / "qcSenD8480.inf").is_file()
    assert (sens_pkg / "qcSensors8480.inf").is_file()

    print("\n=== [6/6] Packaging NP05J_Sensors_NPU_Bringup_v1.0.zip ===")
    b_inst_cmd = check_cmd_ps1_hygiene("Install_Sensors_NPU_v1.0.cmd", INSTALL_CMD, True)
    b_inst_ps1 = check_cmd_ps1_hygiene("install_sensors_npu.ps1", INSTALL_PS1, False)
    b_ver_cmd = check_cmd_ps1_hygiene("Verify_Sensors_NPU.cmd", VERIFY_CMD, True)
    b_ver_ps1 = check_cmd_ps1_hygiene("verify_sensors_npu.ps1", VERIFY_PS1, False)
    b_probe_ps1 = check_cmd_ps1_hygiene("probe_cdsp_rpc.ps1", PROBE_CDSP_PS1, False)

    pkg_map = [
        ("qciommu8480", iommu_pkg),
        ("qcsubsys8480", subsys_pkg),
        ("qcsubsys_ext_cdsp8480", cdsp_ext_pkg),
        ("qcSensorsConfigCrd8480", sens_cfg_pkg),
        ("qcadsprpc8480", adsprpc_pkg),
        ("qcSenD8480_WHQL", send_pkg),
        ("qcSensors8480_WHQL", sens_pkg),
    ]

    RELEASE.mkdir(parents=True, exist_ok=True)
    prefix = "NP05J_Sensors_NPU_Bringup_v1.0"
    file_count = 0
    with zipfile.ZipFile(OUT_ZIP, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f"{prefix}/Install_Sensors_NPU_v1.0.cmd", b_inst_cmd)
        zf.writestr(f"{prefix}/install_sensors_npu.ps1", b_inst_ps1)
        zf.writestr(f"{prefix}/Verify_Sensors_NPU.cmd", b_ver_cmd)
        zf.writestr(f"{prefix}/verify_sensors_npu.ps1", b_ver_ps1)
        zf.writestr(f"{prefix}/probe_cdsp_rpc.ps1", b_probe_ps1)
        file_count += 5
        for folder_name, src_dir in pkg_map:
            for fp in sorted(src_dir.rglob("*")):
                if not fp.is_file() or fp.suffix.lower() == ".pdb":
                    continue
                rel = fp.relative_to(src_dir).as_posix()
                zf.write(fp, f"{prefix}/Drivers/{folder_name}/{rel}")
                file_count += 1

    raw = OUT_ZIP.read_bytes()
    md5 = hashlib.md5(raw).hexdigest()
    sha256 = hashlib.sha256(raw).hexdigest()
    print(f"\n[PASS] Built {OUT_ZIP} ({len(raw):,} B, {file_count} files)")
    print(f"       MD5    = {md5}")
    print(f"       SHA256 = {sha256}")


if __name__ == "__main__":
    main()
