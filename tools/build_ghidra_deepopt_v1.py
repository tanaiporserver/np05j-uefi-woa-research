#!/usr/bin/env python3
"""
build_ghidra_deepopt_v1.py — Build, verify, leaf-sign, sync staging, and package
NP05J_Ghidra_DeepOpt_Upgrade_v1.0.zip containing all Ghidra 12.2 verified
multi-subsystem performance, thermal, and architectural fixes for SM8750P (NP05J):

  1. qcdx8480       v32.0.181.44       ([P9] TRUE A8x IFPC-Only SleepMode=1 + DisableGpuPerfMode=1)
  2. qcwlancol8480  v685.13804.40.13   (PCIe ASPM L1 ON: PCIEPolicy=0, ASPMValue=0x4A + 4-core *RSS="1" + HW RSC + RxBufferBudget=0x1000)
  3. qciommu8480    v685.13804.10.19   (np05j_smmu500.sys AArch64 Stage-1 TLBIASID +0x610 fix!)
  4. QcPmicGlink8480 v685.13804.20.9   (5s opcode 0x30 cache TTL + <200mW trickle uW->mW fix + UCM-UCSI fix)
  5. qcasd8480      v5118.125.0.6      (stripped leaked PKEY_EFX & Offload APO PKEYs + Cat v2)
  6. qcnspmcdm8480  v30.0.220.11016    (FastRPCCDSPCbIndex 0x0C->0x0B count fix in staging + live reg apply)
  7. Np05jStubPep   v5.0.2.0           (display-safe v5.0.1 + GPU_DDR_PERF_MODE -> STATUS_NOT_SUPPORTED guard)
"""
import hashlib
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pefile

ROOT = Path("/home/antigravity/np05j-woa")
CERT_DIR = ROOT / "out" / "testsign_certs"
STAGING = ROOT / "out" / "np05j_driver_staging"
WIN_DRV = ROOT / "windows-drivers"
OUT_RELEASE = ROOT / "out" / "release"
BUILD_DIR = ROOT / "out" / "ghidra_deepopt_v1_build"

STAGE1_PEP = STAGING / "Stage1_Np05jStubPep" / "Np05jStubPep"
STAGE3_WLAN = STAGING / "Stage3_WlanBtPcie" / "qcwlancol8480_Enable_WHQL"
STAGE4_PMIC = STAGING / "Stage4_SubsysPilAudioPower" / "QcPmicGlink8480_WHQL"
STAGE4_QCASD = STAGING / "Stage4_SubsysPilAudioPower" / "qcasd8480_4500_WHQL"
STAGE4_NPU = STAGING / "Stage4_SubsysPilAudioPower" / "qcnspmcdm8480"
STAGE5_GPU = STAGING / "Stage5_GpuAdreno830Full" / "qcdx8480"
STAGE5_IOMMU = STAGING / "Stage5_GpuAdreno830Full" / "qciommu8480"

sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))
import build_custom_wdf_linux as wdf_build  # noqa: E402
from build_cat_v2 import build_signed_cat_v2, flat_sha256  # noqa: E402
from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs  # noqa: E402


def count_smc_hvc(pe_path: Path) -> tuple[int, int]:
    pe = pefile.PE(str(pe_path), fast_load=True)
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    smc = hvc = 0
    for s in pe.sections:
        if s.Characteristics & 0x20000000:
            data = s.get_data()
            for ins in md.disasm(data, pe.OPTIONAL_HEADER.ImageBase + s.VirtualAddress):
                if ins.mnemonic == "smc":
                    smc += 1
                elif ins.mnemonic == "hvc":
                    hvc += 1
    pe.close()
    return smc, hvc


def read_inf(p: Path) -> tuple[str, str, bytes]:
    raw = p.read_bytes()
    if raw.startswith(b"\xff\xfe"):
        return raw[2:].decode("utf-16le"), "utf-16le", b"\xff\xfe"
    if b"\x00" in raw[:64]:
        return raw.decode("utf-16le"), "utf-16le", b""
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw[3:].decode("utf-8"), "utf-8", b"\xef\xbb\xbf"
    return raw.decode("utf-8"), "utf-8", b""


def write_inf(p: Path, txt: str, enc: str, bom: bytes) -> None:
    p.write_bytes(bom + txt.encode(enc))


def run_checked(cmd: list[str]) -> str:
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        print(f"[FAIL] {' '.join(cmd)}", file=sys.stderr)
        print(res.stdout, file=sys.stderr)
        print(res.stderr, file=sys.stderr)
        sys.exit(res.returncode)
    return res.stdout + res.stderr


def build_qciommu_v19(ca_crt: Path, leaf_crt: Path, chain_pem: Path, leaf_key: Path) -> Path:
    print("\n=== [1/4] Building qciommu8480 v685.13804.10.19 (Np05jSmmu500 TLBIASID fix) ===")
    smmu_dir = WIN_DRV / "Np05jSmmu500"
    smmu_build = smmu_dir / "build"
    obj_p = BUILD_DIR / "np05j_smmu500.obj"
    unsigned_sys = BUILD_DIR / "np05j_smmu500.unsigned.sys"
    ntos_lib = smmu_build / "ntoskrnl.lib"
    assert ntos_lib.is_file(), f"Missing {ntos_lib}"

    run_checked([
        "clang", "--target=aarch64-windows-msvc",
        "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fshort-wchar",
        "-mno-implicit-float", "-funwind-tables", "-O2", "-Wall", "-Wextra", "-Werror",
        "-c", str(smmu_dir / "src" / "np05j_smmu500.c"), "-o", str(obj_p),
    ])
    run_checked([
        "lld-link", "/NOLOGO", "/MACHINE:ARM64", "/SUBSYSTEM:NATIVE,10.0", "/OSVERSION:10.0",
        "/DRIVER:WDM", "/DLL", f"/DEF:{smmu_dir / 'def' / 'np05j_smmu500.def'}",
        "/TSAWARE:NO", "/FIXED:NO", "/ENTRY:DriverEntry", "/NODEFAULTLIB",
        "/BASE:0x140000000", "/DYNAMICBASE", "/NXCOMPAT", "/HIGHENTROPYVA", "/INTEGRITYCHECK:NO",
        "/SECTION:.text,ERP", "/SECTION:.rdata,RP", "/SECTION:.data,RWP", "/SECTION:.pdata,RP",
        f"/OUT:{unsigned_sys}", str(obj_p), str(ntos_lib),
    ])

    pe = pefile.PE(str(unsigned_sys))
    pe.OPTIONAL_HEADER.CheckSum = pe.generate_checksum()
    pe.write(str(unsigned_sys))
    pe.close()

    final_smmu = STAGE5_IOMMU / "np05j_smmu500.sys"
    if final_smmu.exists():
        final_smmu.unlink()
    run_checked([
        "osslsigncode", "sign",
        "-certs", str(chain_pem),
        "-key", str(leaf_key),
        "-h", "sha256",
        "-st", "1704067200",
        "-n", "NP05J SM8750 EL1 np05j_smmu500 v10.19 (AArch64 TLBIASID +0x610 fix)",
        "-in", str(unsigned_sys),
        "-out", str(final_smmu),
    ])
    v = run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-in", str(final_smmu)])
    assert "Jan  1 00:00:00 2024 GMT" in v

    # Verify SMMU_CB_TLBIASID (0x610) immediate is actually emitted in disassembly!
    dis = run_checked(["llvm-objdump", "-d", str(final_smmu)])
    assert "#0x610" in dis, "SMMU_CB_TLBIASID (#0x610) missing from compiled np05j_smmu500.sys!"
    smc, hvc = count_smc_hvc(final_smmu)
    assert smc == 0 and hvc == 0, f"Unexpected SMC/HVC in np05j_smmu500.sys: {smc}/{hvc}"

    shutil.copy2(final_smmu, smmu_build / "np05j_smmu500.sys")

    inf_p = STAGE5_IOMMU / "qciommu8480.inf"
    txt, enc, bom = read_inf(inf_p)
    txt, n = re.subn(r"(?im)^DriverVer\s*=.*$", "DriverVer = 12/12/2026,00685.13804.00010.00019", txt, count=1)
    assert n == 1
    write_inf(inf_p, txt, enc, bom)

    cat_p = STAGE5_IOMMU / "qciommu8480.cat"
    build_signed_cat_v2(
        [
            ("qciommu8480.sys", str(STAGE5_IOMMU / "qciommu8480.sys"), False),
            ("np05j_smmu500.sys", str(final_smmu), False),
            ("qciommu8480.inf", str(inf_p), False),
        ],
        ["acpi\\ven_qcom&dev_0f0d", "acpi\\qcom0f0d"],
        str(cat_p),
        str(leaf_crt),
        str(leaf_key),
        str(ca_crt),
    )
    run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-catalog", str(cat_p), "-in", str(final_smmu)])
    run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-catalog", str(cat_p), "-in", str(STAGE5_IOMMU / "qciommu8480.sys")])
    assert flat_sha256(str(inf_p)) in cat_p.read_bytes()
    print(f"  [PASS] qciommu8480 v685.13804.10.19: np05j_smmu500.sys ({final_smmu.stat().st_size:,} B, TLBIASID #0x610 OK, smc=0/hvc=0) + Cat v2 PASS")
    return STAGE5_IOMMU


def fix_qcasd_inf_v6(ca_crt: Path, leaf_crt: Path, leaf_key: Path) -> Path:
    print("\n=== [2/4] Fixing qcasd8480.inf v5118.125.0.6 (strip leaked PKEY_EFX & Offload APO) ===")
    inf_p = STAGE4_QCASD / "qcasd8480.inf"
    txt, enc, bom = read_inf(inf_p)
    removed = 0
    out_lines = []
    for line in txt.splitlines(keepends=True):
        s = line.strip()
        if not s.startswith(";") and (
            "%PKEY_EFX_ProcessingModes_Supported_For_Streaming%" in s
            or "{D3993A3F-99C2-4402-B5EC-A92A0367664B},11" in s
        ):
            removed += 1
            continue
        if s.lower().startswith("driverver"):
            leol = "\r\n" if line.endswith("\r\n") else "\n"
            out_lines.append(f"DriverVer = 12/12/2026,5118.125.0.6{leol}")
        else:
            out_lines.append(line)
    print(f"  Stripped {removed} leaked EFX/Offload lines from qcasd8480.inf")
    new_txt = "".join(out_lines)
    assert not any(
        not l.strip().startswith(";") and 'HKR,"FX\\0",%PKEY_EFX_ProcessingModes_Supported_For_Streaming%' in l
        for l in new_txt.splitlines()
    )
    assert not any(
        not l.strip().startswith(";") and '"{D3993A3F-99C2-4402-B5EC-A92A0367664B},11"' in l
        for l in new_txt.splitlines()
    )
    write_inf(inf_p, new_txt, enc, bom)

    cat_p = STAGE4_QCASD / "qcasd8480.cat"
    qcasd_hwids = [
        "aucd\\ven_qcom&dev_0fcd&subsys_nubi8750",
        "aucd\\ven_qcom&dev_0fcd&subsys_0089103c",
        "aucd\\ven_qcom&dev_0fcd&subsys_0088103c",
        "aucd\\ven_qcom&dev_0fcd",
    ]
    build_signed_cat_v2(
        [
            ("qcasd8480.sys", str(STAGE4_QCASD / "qcasd8480.sys"), False),
            ("qcasd8480.inf", str(inf_p), False),
            ("AudioResourceConstraints_8480.xml", str(STAGE4_QCASD / "AudioResourceConstraints_8480.xml"), False),
        ],
        qcasd_hwids,
        str(cat_p),
        str(leaf_crt),
        str(leaf_key),
        str(ca_crt),
    )
    run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-catalog", str(cat_p), "-in", str(STAGE4_QCASD / "qcasd8480.sys")])
    assert flat_sha256(str(inf_p)) in cat_p.read_bytes()
    print(f"  [PASS] qcasd8480 v5118.125.0.6 + Cat v2 ({cat_p.stat().st_size:,} B) PASS")
    return STAGE4_QCASD


def fix_qcnspmcdm_inf_v16(ca_crt: Path, leaf_crt: Path, leaf_key: Path) -> Path:
    print("\n=== [3/4] Fixing qcnspmcdm8480.inf v30.0.220.11016 (FastRPCCDSPCbIndex 0x0C -> 0x0B) ===")
    inf_p = STAGE4_NPU / "qcnspmcdm8480.inf"
    txt, enc, bom = read_inf(inf_p)
    old_cb = 'HKR,NSPM\\SMMU,"FastRPCCDSPCbIndex",%REG_BINARY%,0x0C,0x14,0x15,0x16,0x17,0x18,0x19,0x1A,0x1B,0x1C,0x1D,0x1E,0x1F'
    new_cb = 'HKR,NSPM\\SMMU,"FastRPCCDSPCbIndex",%REG_BINARY%,0x0B,0x14,0x15,0x16,0x17,0x18,0x19,0x1A,0x1B,0x1C,0x1D,0x1E'
    if old_cb in txt:
        txt = txt.replace(old_cb, new_cb, 1)
    else:
        assert new_cb in txt, "Unexpected FastRPCCDSPCbIndex line in qcnspmcdm8480.inf!"
    txt, n = re.subn(r"(?im)^DriverVer\s*=.*$", "DriverVer = 12/12/2026,30.0.220.11016", txt, count=1)
    assert n == 1
    write_inf(inf_p, txt, enc, bom)

    # Rebuild Cat v2 covering every file in qcnspmcdm8480 (except .cat itself)
    entries = []
    for p in sorted(STAGE4_NPU.rglob("*")):
        if p.is_file() and p.suffix.lower() != ".cat":
            rel = str(p.relative_to(STAGE4_NPU)).replace("/", "\\")
            entries.append((rel, str(p), False))
    cat_p = STAGE4_NPU / "qcnspmcdm8480.cat"
    build_signed_cat_v2(
        entries,
        ["acpi\\ven_qcom&dev_0ff0", "acpi\\qcom0ff0"],
        str(cat_p),
        str(leaf_crt),
        str(leaf_key),
        str(ca_crt),
    )
    run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-catalog", str(cat_p), "-in", str(STAGE4_NPU / "qcnspmcdm8480.sys")])
    assert flat_sha256(str(inf_p)) in cat_p.read_bytes()
    print(f"  [PASS] qcnspmcdm8480 v30.0.220.11016 ({len(entries)} files in Cat v2, {cat_p.stat().st_size:,} B) PASS")
    return STAGE4_NPU


def build_pep_v502(ca_crt: Path, leaf_crt: Path, chain_pem: Path, leaf_key: Path) -> Path:
    print("\n=== [4/4] Building Np05jStubPep v5.0.2.0 (display-safe + GPU_DDR_PERF_MODE blocked) ===")
    pep_dir = WIN_DRV / "Np05jStubPep"
    src_c = pep_dir / "Np05jStubPep.c"
    src_inf = pep_dir / "Np05jStubPep.inf"
    src_rc = pep_dir / "Np05jStubPep.rc"
    wdk_c, sdk_c, _, vfs_path = wdf_build.ensure_wdk_nuget()

    obj_file = BUILD_DIR / "Np05jStubPep.obj"
    res_file = BUILD_DIR / "Np05jStubPep.res"
    unsigned_sys = BUILD_DIR / "Np05jStubPep.unsigned.sys"
    build_sys = BUILD_DIR / "Np05jStubPep.sys"

    run_checked([
        "llvm-rc",
        "-I", str(sdk_c / "Include" / wdf_build.KIT_VER / "um"),
        "-I", str(sdk_c / "Include" / wdf_build.KIT_VER / "shared"),
        "-FO", str(res_file),
        str(src_rc),
    ])
    run_checked([
        wdf_build.CLANG_CL,
        "--target=aarch64-pc-windows-msvc",
        "-Xclang", "-ivfsoverlay", "-Xclang", str(vfs_path),
        "/c", "/kernel", "/O2", "/Oi", "/Gy", "/Zl", "/TC", "/GS", "/guard:cf",
        "-Wno-pragma-pack", "-Wno-microsoft-anon-tag",
        "-Wno-ignored-attributes", "-Wno-unknown-pragmas",
        "-D_ARM64_=1", "-DARM64=1", "-D_WIN64=1", "-D_KERNEL_MODE=1",
        "-DNTDDI_VERSION=0x0A00000C", "-D_WIN32_WINNT=0x0A00", "-DWINVER=0x0A00",
        "-DPOOL_NX_OPTIN=1",
        "-DKMDF_VERSION_MAJOR=1", "-DKMDF_VERSION_MINOR=33",
        '-DWDF_TYPE_DEFAULT_SECTION_NAME=".rdata"',
        "-imsvc", str(wdk_c / "Include" / wdf_build.KIT_VER / "km"),
        "-imsvc", str(wdk_c / "Include" / wdf_build.KIT_VER / "km" / "crt"),
        "-imsvc", str(wdk_c / "Include" / wdf_build.KIT_VER / "shared"),
        "-imsvc", str(wdk_c / "Include" / "wdf" / "kmdf" / wdf_build.KMDF_VER),
        "-imsvc", str(sdk_c / "Include" / wdf_build.KIT_VER / "shared"),
        "-imsvc", str(sdk_c / "Include" / wdf_build.KIT_VER / "ucrt"),
        f"/Fo{obj_file}",
        str(src_c),
    ])
    km_lib = wdk_c / "Lib" / wdf_build.KIT_VER / "km" / "ARM64"
    kmdf_lib = wdk_c / "Lib" / "wdf" / "kmdf" / "ARM64" / wdf_build.KMDF_VER
    run_checked([
        wdf_build.LLD_LINK,
        "/MACHINE:ARM64", "/SUBSYSTEM:NATIVE,10.00", "/DRIVER", "/ENTRY:FxDriverEntry",
        "/NODEFAULTLIB", "/OPT:REF", "/OPT:ICF", "/RELEASE", "/INTEGRITYCHECK",
        "/GUARD:CF", "/TSAWARE:NO", "/MERGE:_TEXT=.text", "/MERGE:_PAGE=PAGE",
        "/MERGE:.impcall=.rdata", "/SECTION:.text,ERP", "/SECTION:.rdata,RP",
        "/SECTION:.data,RWP", "/SECTION:.pdata,RP", "/SECTION:INIT,ERD",
        f"/OUT:{unsigned_sys}", str(obj_file), str(res_file),
        str(kmdf_lib / "wdfdriverentry.lib"), str(kmdf_lib / "wdfldr.lib"),
        str(km_lib / "ntoskrnl.lib"), str(km_lib / "hal.lib"),
        str(km_lib / "bufferoverflowfastfailk.lib"), str(km_lib / "libcntpr.lib"),
    ])
    run_checked([
        "osslsigncode", "sign",
        "-certs", str(chain_pem), "-key", str(leaf_key),
        "-h", "sha256", "-st", "1704067200",
        "-n", "NP05J SM8750 EL1 Np05jStubPep.sys v5.0.2.0",
        "-in", str(unsigned_sys), "-out", str(build_sys),
    ])
    info = wdf_build.verify_kmdf_sys(build_sys, ca_crt)
    raw = build_sys.read_bytes()
    pe = pefile.PE(data=raw, fast_load=False)
    vfi = pe.VS_FIXEDFILEINFO[0]
    assert vfi.FileVersionMS == 0x00050000 and vfi.FileVersionLS == 0x00020000
    pe.close()
    assert b"v5.0.2.0" in raw
    smc, hvc = count_smc_hvc(build_sys)
    assert smc == 1 and hvc == 0, f"Unexpected SMC/HVC count: {smc}/{hvc}"

    shutil.copy2(build_sys, pep_dir / "Np05jStubPep.sys")
    shutil.copy2(build_sys, STAGE1_PEP / "Np05jStubPep.sys")
    shutil.copy2(src_inf, STAGE1_PEP / "Np05jStubPep.inf")

    cat_p = STAGE1_PEP / "Np05jStubPep.cat"
    build_signed_cat_v2(
        [
            ("Np05jStubPep.sys", str(STAGE1_PEP / "Np05jStubPep.sys"), False),
            ("Np05jStubPep.inf", str(STAGE1_PEP / "Np05jStubPep.inf"), False),
        ],
        ["acpi\\ven_qcom&dev_0f17", "acpi\\qcom0f17"],
        str(cat_p),
        str(leaf_crt),
        str(leaf_key),
        str(ca_crt),
    )
    run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-catalog", str(cat_p), "-in", str(STAGE1_PEP / "Np05jStubPep.sys")])
    shutil.copy2(cat_p, pep_dir / "Np05jStubPep.cat")
    print(f"  [PASS] Np05jStubPep v5.0.2.0 ({info['size_bytes']:,} B, smc={smc}, hvc={hvc}) + Cat v2 PASS")
    return STAGE1_PEP


INSTALL_CMD = r"""@echo off
setlocal EnableExtensions
title NP05J (SM8750P) Ghidra Deep Optimization Upgrade v1.0

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Please right-click and "Run as Administrator".
    pause
    exit /b 1
)

set "BASE=%~dp0"
echo ============================================================================
echo  NP05J (SM8750P) Ghidra 12.2 Deep Optimization Upgrade v1.0
echo  - Adreno 830 GPU v32.0.181.44    : TRUE A8x IFPC-Only (SleepMode=1) + DisableGpuPerfMode=1
echo  - Wi-Fi 7 COL    v685.13804.40.13: PCIe ASPM L1 ON + 4-Core RSS + HW RSC + 4096 RX Ring
echo  - ARM SMMU-500   v685.13804.10.19: AArch64 Stage-1 TLBIASID (+0x610) Invalidation Fix
echo  - PMIC GLink     v685.13804.20.9 : 5s SOC Cache TTL + Trickle uW-to-mW Fix + UCM-UCSI Fix
echo  - Audio QCASD    v5118.125.0.6   : Stripped Leaked PKEY_EFX / Offload APO Entries
echo  - NPU MCDM Reg   v30.0.220.11016 : FastRPCCDSPCbIndex 0x0C -> 0x0B Count Fix
echo  - Np05jStubPep   v5.0.2.0        : Display-Safe PEP + GPU_DDR_PERF_MODE Guard
echo ============================================================================
echo.

echo [1/8] Ensuring NP05J Test-Sign Certificates are trusted...
certutil -addstore -f Root "%BASE%certs\np05j_testsign.crt" >nul
certutil -addstore -f TrustedPublisher "%BASE%certs\np05j_leaf.crt" >nul

echo [2/8] Installing Np05jStubPep v5.0.2.0 (BOOT_START, Display-Safe)...
pnputil /add-driver "%BASE%drivers\Np05jStubPep\Np05jStubPep.inf" /install
copy /Y "%BASE%drivers\Np05jStubPep\Np05jStubPep.sys" "%SystemRoot%\System32\drivers\Np05jStubPep_v5_0_2.sys" >nul
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jStubPep" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\drivers\Np05jStubPep_v5_0_2.sys" /f >nul
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jStubPep\Parameters" /v EnableGpuIcbScaling /t REG_DWORD /d 0 /f >nul

echo [3/8] Installing qciommu8480 v685.13804.10.19 (np05j_smmu500 TLBIASID fix)...
pnputil /add-driver "%BASE%drivers\qciommu8480\qciommu8480.inf" /install
copy /Y "%BASE%drivers\qciommu8480\np05j_smmu500.sys" "%SystemRoot%\System32\drivers\np05j_smmu500.sys" >nul

echo [4/8] Installing Adreno 830 GPU v32.0.181.44 (TRUE A8x IFPC-Only + DisableGpuPerfMode=1)...
pnputil /add-driver "%BASE%drivers\qcdx8480\qcdx8480.inf" /install

echo [5/8] Installing Wi-Fi 7 qcwlancol8480 v685.13804.40.13 (ASPM L1 + 4-Core RSS + RSC)...
pnputil /add-driver "%BASE%drivers\qcwlancol8480\qcwlancol8480.inf" /install

echo [6/8] Installing PMIC GLink v685.13804.20.9 (5s SOC Cache + Trickle Fix + UCM-UCSI)...
pnputil /add-driver "%BASE%drivers\QcPmicGlink8480\qcpmicglink8480.inf" /install

echo [7/8] Installing Audio qcasd8480 v5118.125.0.6 (Clean MFX-Only APO)...
pnputil /add-driver "%BASE%drivers\qcasd8480\qcasd8480.inf" /install

echo [8/8] Syncing live GPU / Wi-Fi / NPU registry tuning keys...
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$gKey = Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}' -ErrorAction SilentlyContinue | Where-Object { (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).ProviderName -like '*Qualcomm*' };" ^
  "foreach ($k in $gKey) { $a8x = Join-Path $k.PSPath 'Miniport\GRAPHICS\A8x'; if (Test-Path $a8x) { Set-ItemProperty $a8x -Name 'SleepMode' -Type DWord -Value 1; Set-ItemProperty $a8x -Name 'DisableICG' -Type DWord -Value 0; Set-ItemProperty $a8x -Name 'DisableGpuPerfMode' -Type DWord -Value 1; Write-Host ('  [GPU REG OK] ' + $a8x) } };" ^
  "$wKey = Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}' -ErrorAction SilentlyContinue | Where-Object { (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).MatchingDeviceId -like '*17cb*110e*' };" ^
  "foreach ($k in $wKey) { Set-ItemProperty $k.PSPath -Name 'PCIEPolicy' -Type DWord -Value 0; Set-ItemProperty $k.PSPath -Name 'ASPMValue' -Type DWord -Value 0x4A; Set-ItemProperty $k.PSPath -Name 'DisableL1ssDuringDownload' -Type DWord -Value 1; Set-ItemProperty $k.PSPath -Name '*RSS' -Type String -Value '1'; Set-ItemProperty $k.PSPath -Name '*NumRSSQueues' -Type String -Value '4'; Set-ItemProperty $k.PSPath -Name '*RSSProfile' -Type String -Value '4'; Set-ItemProperty $k.PSPath -Name '*RssBaseProcNumber' -Type String -Value '2'; Set-ItemProperty $k.PSPath -Name 'enableRscOffload' -Type DWord -Value 1; Set-ItemProperty $k.PSPath -Name 'RxBufferBudget' -Type DWord -Value 0x1000; Write-Host ('  [WLAN REG OK] ' + $k.PSPath) };" ^
  "$nKey = Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{f01a9d53-3ff6-48d2-9f97-c8a7004be10a}' -ErrorAction SilentlyContinue | Where-Object { Test-Path (Join-Path $_.PSPath 'NSPM\SMMU') };" ^
  "foreach ($k in $nKey) { $sm = Join-Path $k.PSPath 'NSPM\SMMU'; Set-ItemProperty $sm -Name 'FastRPCCDSPCbIndex' -Type Binary -Value ([byte[]](0x0B,0x14,0x15,0x16,0x17,0x18,0x19,0x1A,0x1B,0x1C,0x1D,0x1E)); Write-Host ('  [NPU REG OK] ' + $sm) }"

echo.
echo ============================================================================
echo  ALL 7 GHIDRA DEEP OPTIMIZATIONS INSTALLED!
echo  Please REBOOT ONCE for all drivers (GPU IFPC, WLAN ASPM/RSS, SMMU, PEP) to take effect.
echo ============================================================================
pause
"""


def main() -> None:
    if BUILD_DIR.exists():
        shutil.rmtree(BUILD_DIR)
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    OUT_RELEASE.mkdir(parents=True, exist_ok=True)

    ca_crt = CERT_DIR / "np05j_testsign.crt"
    leaf_crt = CERT_DIR / "np05j_leaf.crt"
    leaf_key = CERT_DIR / "np05j_leaf.key"
    chain_pem = CERT_DIR / "np05j_leaf_chain.pem"

    build_qciommu_v19(ca_crt, leaf_crt, chain_pem, leaf_key)
    fix_qcasd_inf_v6(ca_crt, leaf_crt, leaf_key)
    fix_qcnspmcdm_inf_v16(ca_crt, leaf_crt, leaf_key)
    build_pep_v502(ca_crt, leaf_crt, chain_pem, leaf_key)

    # Verify already-built GPU, WLAN, PMIC staging outputs are at the new versions!
    print("\n=== Verifying GPU / WLAN / PMIC staging packages ===")
    gpu_inf, _, _ = read_inf(STAGE5_GPU / "qcdx8480.inf")
    assert "32.0.181.44" in gpu_inf and "DisableGpuPerfMode,                %REG_DWORD%, 1" in gpu_inf
    wlan_inf, _, _ = read_inf(STAGE3_WLAN / "qcwlancol8480.inf")
    assert "00685.13804.00040.00013" in wlan_inf and "ASPMValue,             0x00010001, 0x0000004A" in wlan_inf and "PCIEPolicy,            0x00010001, 0" in wlan_inf
    pmic_inf, _, _ = read_inf(STAGE4_PMIC / "qcpmicglink8480.inf")
    assert "685.13804.20.9" in pmic_inf

    # Verify GPU [P9] SleepMode=1 IFPC-Only instructions directly in staged qcdxkm8480.sys!
    pe_gpu = pefile.PE(str(STAGE5_GPU / "qcdxkm8480.sys"), fast_load=True)
    w_p9a = int.from_bytes(pe_gpu.get_data(0x785110, 4), "little")
    w_p9b = int.from_bytes(pe_gpu.get_data(0x785114, 4), "little")
    pe_gpu.close()
    assert w_p9a == 0x927CED29 and w_p9b == 0x14000002, f"GPU P9 mismatch: {w_p9a:#x}, {w_p9b:#x}"
    print("  [PASS] Verified GPU v32.0.181.44 [P9], WLAN v685.13804.40.13 (ASPM L1 + RSS), PMIC v685.13804.20.9 (5s TTL)")

    # Package NP05J_Ghidra_DeepOpt_Upgrade_v1.0.zip
    zip_path = OUT_RELEASE / "NP05J_Ghidra_DeepOpt_Upgrade_v1.0.zip"
    if zip_path.exists():
        zip_path.unlink()

    pkg_dirs = [
        ("Np05jStubPep", STAGE1_PEP),
        ("qciommu8480", STAGE5_IOMMU),
        ("qcdx8480", STAGE5_GPU),
        ("qcwlancol8480", STAGE3_WLAN),
        ("QcPmicGlink8480", STAGE4_PMIC),
        ("qcasd8480", STAGE4_QCASD),
    ]

    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        zf.writestr("Install_NP05J_DeepOpt_v1.0.cmd", INSTALL_CMD.replace("\n", "\r\n"))
        zf.write(ca_crt, "certs/np05j_testsign.crt")
        zf.write(leaf_crt, "certs/np05j_leaf.crt")
        for name, d in pkg_dirs:
            for p in sorted(d.rglob("*")):
                if p.is_file():
                    zf.write(p, f"drivers/{name}/{p.relative_to(d)}")

    sha = hashlib.sha256(zip_path.read_bytes()).hexdigest()
    print(f"\n[RELEASE OK] {zip_path} ({zip_path.stat().st_size:,} B)")
    print(f"  SHA-256: {sha}")


if __name__ == "__main__":
    main()
