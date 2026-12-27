#!/usr/bin/env python3
"""Package NP05J SM8750 Adreno 830 v2 GPU + HDR10/10-bpc/256B-EDID + DPPS/QDCM/LTM + ICC v4.3 + Tablet Mode pack."""

import hashlib
import os
import zipfile

ROOT = "/home/antigravity/np05j-woa"
OUT_ZIP = os.path.join(ROOT, "out/release/np05j-gpu-adreno830-pack.zip")
BUILD_DIR = os.path.join(ROOT, "out/gpu_adreno830_build")
COLOR_DIR = os.path.join(ROOT, "out/color_profiles")
CERT_DIR = os.path.join(ROOT, "out/testsign_certs")
SMMUV2_SYS = os.path.join(ROOT, "windows-drivers/Np05jSmmuv2/Np05jSmmuv2.sys")
PANEL_XML = os.path.join(ROOT, "Mu-Silicium/Binaries/np05j/RawFiles/Panel_zte_himax_hx8874_9p06_dsc_cmd.xml")
COLOR_TABLET_PS1 = os.path.join(ROOT, "tools/Install_NP05J_Color_And_Tablet.ps1")

INSTALL_CMD = """@echo off
setlocal EnableExtensions
title NP05J SM8750 Adreno 830 v2 HDR10 OLED + DPPS/QDCM/LTM + Tablet Mode Installer

net session >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Please right-click and "Run as administrator"!
    pause
    exit /b 1
)

set "BASE=%~dp0"
echo ========================================================================
echo  NP05J SM8750 (REDMAGIC Astra) Adreno 830 v2 Hardware GPU + HDR10 OLED
echo  - EL1 SMMUv2 Export Driver (Np05jSmmuv2.sys @ kgsl_smmu 0x03DA0000)
echo  - Patched qciommu8480 + qcdx8480 (Adreno 830 v2, D3D12 FL_12_0)
echo  - 10-bit RGB101010 + HDR10 (1050/650/0.002 nits OLED) + 256B CTA-861-G EDID
echo  - Qualcomm DPPS Hardware Color Pipeline (<=16-mode HX8874 QDCM + QDI LTM)
echo  - 3 Authentic ICC v4.3 Color Profiles + Native Windows 11 Tablet Mode
echo ========================================================================
echo.

echo [1/6] Importing NP05J Test-Signing Certificates (ROOT + TrustedPublisher)...
certutil -addstore -f ROOT "%BASE%certs\\np05j_testsign.crt"
if errorlevel 1 goto :fail
certutil -addstore -f TrustedPublisher "%BASE%certs\\np05j_testsign.crt"
if errorlevel 1 goto :fail
certutil -addstore -f TrustedPublisher "%BASE%certs\\np05j_leaf.crt"
if errorlevel 1 goto :fail

echo [2/6] Enabling Test-Signing in BCD...
bcdedit /set testsigning on
bcdedit /set nointegritychecks on

echo [3/6] Disabling Windows Update & Driver Overwrites (prevents LCU bootloop)...
sc stop wuauserv >nul 2>&1
sc config wuauserv start= disabled >nul 2>&1
sc stop UsoSvc >nul 2>&1
sc config UsoSvc start= disabled >nul 2>&1
sc stop WaaSMedicSvc >nul 2>&1
reg add "HKLM\\SYSTEM\\CurrentControlSet\\Services\\WaaSMedicSvc" /v Start /t REG_DWORD /d 4 /f >nul 2>&1
reg add "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU" /v NoAutoUpdate /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU" /v AUOptions /t REG_DWORD /d 2 /f >nul 2>&1
reg add "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate" /v ExcludeWUDriversInQualityUpdate /t REG_DWORD /d 1 /f >nul 2>&1

echo [4/6] Installing EL1 SMMUv2 Export Driver (Np05jSmmuv2.sys v5.0.0.0)...
copy /Y "%BASE%qciommu8480\\Np05jSmmuv2.sys" "%SystemRoot%\\System32\\drivers\\Np05jSmmuv2.sys" >nul 2>&1
if errorlevel 1 (
    del /F /Q "%SystemRoot%\\System32\\drivers\\Np05jSmmuv2.sys.old" >nul 2>&1
    move /Y "%SystemRoot%\\System32\\drivers\\Np05jSmmuv2.sys" "%SystemRoot%\\System32\\drivers\\Np05jSmmuv2.sys.old" >nul 2>&1
    copy /Y "%BASE%qciommu8480\\Np05jSmmuv2.sys" "%SystemRoot%\\System32\\drivers\\Np05jSmmuv2.sys" >nul 2>&1
    if errorlevel 1 goto :fail
)
copy /Y "%BASE%Panel_zte_himax_hx8874_9p06_dsc_cmd.xml" "%SystemRoot%\\System32\\drivers\\Panel_zte_himax_hx8874_9p06_dsc_cmd.xml" >nul 2>&1

echo [5/6] Staging & Installing qciommu8480, qcdx8480 (Adreno 830v2), Path B Display (165Hz HDR10 ARR), and DPPS...
pnputil /add-driver "%BASE%qciommu8480\\qciommu8480.inf" /install
pnputil /add-driver "%BASE%qcdx8480\\qcdx8480.inf" /install
if exist "%BASE%Np05jDisplayCtrl\\Np05jDisplayCtrl.inf" pnputil /add-driver "%BASE%Np05jDisplayCtrl\\Np05jDisplayCtrl.inf" /install
if exist "%BASE%Np05jIddDisplay\\Np05jIddDisplay.inf" pnputil /add-driver "%BASE%Np05jIddDisplay\\Np05jIddDisplay.inf" /install
pnputil /add-driver "%BASE%qcdpps8480\\qcdpps8480.inf" /install
pnputil /add-driver "%BASE%qcdxext_qcdpps8480\\qcdxext_qcdpps8480.inf" /install

echo [6/6] Installing ICC v4.3 Color Profiles + Native Windows 11 Tablet Mode...
powershell -NoProfile -ExecutionPolicy Bypass -File "%BASE%ColorProfiles\\Install_NP05J_Color_And_Tablet.ps1" -Profile P3

echo.
echo ========================================================================
echo  INSTALLATION COMPLETE!
echo  Next step: fastboot boot boot-np05j-gpu.img
echo  Verify: Adreno 830 GPU + Path B 165Hz HDR10 ARR + ICC v4.3 + Tablet Mode!
echo ========================================================================
pause
exit /b 0

:fail
echo [ERROR] Installation failed! Check messages above.
pause
exit /b 1
"""


def add_dir(zf: zipfile.ZipFile, src_dir: str, arc_prefix: str) -> int:
    cnt = 0
    for root, _, files in os.walk(src_dir):
        for fn in sorted(files):
            if os.path.splitext(fn)[1].lower() in (".c", ".cpp", ".h", ".s", ".obj", ".pdb"):
                continue
            full = os.path.join(root, fn)
            rel = os.path.relpath(full, src_dir).replace("\\", "/")
            zf.write(full, f"{arc_prefix}/{rel}")
            cnt += 1
    return cnt


def main() -> None:
    os.makedirs(os.path.dirname(OUT_ZIP), exist_ok=True)
    stg5 = os.path.join(ROOT, "out/np05j_driver_staging/Stage5_GpuAdreno830Full")
    for p in (
        SMMUV2_SYS,
        PANEL_XML,
        COLOR_TABLET_PS1,
        os.path.join(CERT_DIR, "np05j_testsign.crt"),
        os.path.join(CERT_DIR, "np05j_leaf.crt"),
        os.path.join(BUILD_DIR, "qciommu8480/qciommu8480.cat"),
        os.path.join(BUILD_DIR, "qciommu8480/Np05jSmmuv2.sys"),
        os.path.join(BUILD_DIR, "qcdx8480/qcdx8480.cat"),
        os.path.join(BUILD_DIR, "qcdpps8480/qcdpps8480.inf"),
        os.path.join(BUILD_DIR, "qcdxext_qcdpps8480/qcdxext_qcdpps8480.cat"),
        os.path.join(stg5, "Np05jDisplayCtrl/Np05jDisplayCtrl.sys"),
        os.path.join(stg5, "Np05jIddDisplay/Np05jIddDisplay.dll"),
        os.path.join(COLOR_DIR, "NP05J_P3_Standard.icm"),
        os.path.join(COLOR_DIR, "NP05J_sRGB_Accurate.icm"),
        os.path.join(COLOR_DIR, "NP05J_Vivid_Gaming.icm"),
    ):
        assert os.path.isfile(p), f"Missing required artifact: {p}"

    file_count = 0
    with zipfile.ZipFile(OUT_ZIP, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        zf.writestr(
            "Install_NP05J_GPU_Adreno830.cmd",
            INSTALL_CMD.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8"),
        )
        file_count += 1
        zf.write(os.path.join(CERT_DIR, "np05j_testsign.crt"), "certs/np05j_testsign.crt")
        zf.write(os.path.join(CERT_DIR, "np05j_leaf.crt"), "certs/np05j_leaf.crt")
        zf.write(SMMUV2_SYS, "Np05jSmmuv2/Np05jSmmuv2.sys")
        zf.write(PANEL_XML, "Panel_zte_himax_hx8874_9p06_dsc_cmd.xml")
        file_count += 4

        for sub in ("qciommu8480", "qcdx8480", "qcdpps8480", "qcdxext_qcdpps8480"):
            file_count += add_dir(zf, os.path.join(BUILD_DIR, sub), sub)
        for disp in ("Np05jDisplayCtrl", "Np05jIddDisplay"):
            file_count += add_dir(zf, os.path.join(stg5, disp), disp)

        file_count += add_dir(zf, COLOR_DIR, "ColorProfiles")
        zf.write(COLOR_TABLET_PS1, "ColorProfiles/Install_NP05J_Color_And_Tablet.ps1")
        file_count += 1

    sz = os.path.getsize(OUT_ZIP)
    h = hashlib.sha256()
    with open(OUT_ZIP, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    print(f"[PASS] Packaged {OUT_ZIP}: {file_count} files, {sz:,} bytes ({sz/1048576:.1f} MiB)")
    print(f"       SHA256: {h.hexdigest()}")


if __name__ == "__main__":
    main()
