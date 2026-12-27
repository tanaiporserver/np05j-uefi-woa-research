#!/usr/bin/env python3
"""
build_v34_hotfix_zip.py — Builds the NP05J v34 Phase 1 Hardware Hotfixes + 5-Mode (60/90/120/144/165 Hz) Display Pack:
  out/release/NP05J_v34_P0_165Hz_Hotfix.zip

Contains:
  - uefi/boot-np05j-s5-opt-v34.img (RELEASE) & uefi/boot-np05j-s5-opt-v34-debug.img (DEBUG)
  - certs/np05j_testsign.crt & certs/np05j_leaf.crt
  - drivers/Np05jUnifiedThermalGov/  (v6.2.0.0 — P0-1 active-HIGH GPIO9 PWM 0x82 + S5 0x80 HIGH + ldom7 stop)
  - drivers/Np05jChargeBypass/       (v3.2.0.0 — P0-4 BC_SHUTDOWN_NOTIFY 0x47 + 100ms PASSIVE_LEVEL settle)
  - drivers/Np05jHaptics/            (v3.3.0.0 — P0-9 AW86938 reg map/F0 det/WAVCFG9 + P1-12 idle-only VBAT timer)
  - optional_legacy/Np05jThermalPerf/(v5.4.0.0 — P0-1 DutyPct==0 active-HIGH + PWM 0x82; NOT auto-installed)
  - INSTALL_LIVE.cmd                 (Administrator live Windows installer for active 3 drivers + certs)
  - INSTALL_OFFLINE.cmd              (Pure-CMD WinPE / USB Mass Storage DISM /Add-Driver installer, skips optional_legacy)
  - README_v34.txt                   (Phase 1 changelog + RAM-only fastboot instructions + 5-mode 60/90/120/144/165 Hz notes)
"""
from __future__ import annotations

import hashlib
import zipfile
from pathlib import Path

ROOT = Path("/home/antigravity/np05j-woa")
STG = ROOT / "out/np05j_driver_staging"
WIN_DRV = ROOT / "windows-drivers"
CERTS = ROOT / "out/testsign_certs"
OUT_ZIP = ROOT / "out/release/NP05J_v34_P0_165Hz_Hotfix.zip"

INSTALL_LIVE_CMD = r"""@echo off
setlocal EnableExtensions
title NP05J SM8750 v34 Phase 1 Hotfixes + 5-Mode 60-165Hz Display - Live Installer

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Please right-click and select "Run as administrator"!
    pause
    exit /b 1
)
pushd "%~dp0"

echo ============================================================================
echo  NP05J (SM8750) v34 Phase 1 Hardware Hotfixes + 5-Mode Display Installer
echo   * UEFI v34: DloadCookieValue=0, XPU-safe MemoryMap, SHUB 810MHz,
echo               NB7VPQ904M 0xFB/polarity fix, Glink 0x47,
echo               DSDT 5-Mode 60/90/120/144/165 Hz PCFG
echo   * Np05jUnifiedThermalGov v6.2.0.0 (PWM 0x82 active-HIGH + S5 stop)
echo   * Np05jChargeBypass v3.2.0.0      (BC_SHUTDOWN_NOTIFY 0x47)
echo   * Np05jHaptics v3.3.0.0           (AW86938 reg map + F0 cal + idle VBAT)
echo   * Note: optional_legacy\Np05jThermalPerf is NOT installed (ACPI\NUBI0501
echo           conflicts with Np05jUnifiedThermalGov).
echo ============================================================================
echo.

echo [1/3] Installing NP05J Test-Signing Certificates...
certutil -addstore -f Root ".\certs\np05j_testsign.crt" >nul
certutil -addstore -f TrustedPublisher ".\certs\np05j_leaf.crt" >nul
certutil -addstore -f TrustedPublisher ".\certs\np05j_testsign.crt" >nul

echo [2/3] Installing Active v34 Hotfix Drivers...
pnputil /add-driver ".\drivers\Np05jUnifiedThermalGov\Np05jUnifiedThermalGov.inf" /install
pnputil /add-driver ".\drivers\Np05jChargeBypass\Np05jChargeBypass.inf" /install
pnputil /add-driver ".\drivers\Np05jHaptics\Np05jHaptics.inf" /install

echo [3/3] Ensuring Gunyah Anti-VGIC NoPark/IntSteer Power Policy...
powercfg /setacvalueindex SCHEME_CURRENT SUB_PROCESSOR CPMINCORES 100 >nul 2>&1
powercfg /setdcvalueindex SCHEME_CURRENT SUB_PROCESSOR CPMINCORES 100 >nul 2>&1
powercfg /setacvalueindex SCHEME_CURRENT SUB_INTSTEER MODE 0 >nul 2>&1
powercfg /setdcvalueindex SCHEME_CURRENT SUB_INTSTEER MODE 0 >nul 2>&1
powercfg /setactive SCHEME_CURRENT >nul 2>&1

echo.
echo ============================================================================
echo  [DONE] v34 Phase 1 Drivers Installed!
echo  Test RAM-only boot BEFORE any flash:
echo      fastboot boot uefi\boot-np05j-s5-opt-v34.img
echo ============================================================================
pause
exit /b 0
"""

INSTALL_OFFLINE_CMD = r"""@echo off
setlocal EnableExtensions
title NP05J SM8750 v34 Phase 1 Hotfixes + 5-Mode 60-165Hz Display - Offline Installer

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Please right-click and select "Run as administrator"!
    pause
    exit /b 1
)
pushd "%~dp0"

set "DrivePath=%~1"
if not defined DrivePath (
    for %%L in (D E F G H I J K L M N O P Q R S T U V W X Y Z) do (
        if /I not "%%L:"=="%SystemDrive%" (
            if exist "%%L:\Windows\System32\config\SYSTEM" (
                if exist "%%L:\Windows\System32\drivers\np05j_smmu500.sys" (
                    set "DrivePath=%%L:"
                ) else if not defined DrivePath (
                    set "DrivePath=%%L:"
                )
            )
        )
    )
)
if not defined DrivePath (
    set /p "DrivePath=Enter NP05J Windows drive letter (e.g. G:): "
)
set "DrivePath=%DrivePath:~0,1%:"
if /I "%DrivePath%"=="%SystemDrive%" (
    echo [ERROR] Refusing to modify active host %SystemDrive%!
    pause
    exit /b 1
)
if not exist "%DrivePath%\Windows\System32\config\SYSTEM" (
    echo [ERROR] Offline SYSTEM hive not found on %DrivePath%!
    pause
    exit /b 1
)

echo ============================================================================
echo  NP05J (SM8750) v34 Phase 1 Offline Installer on %DrivePath%
echo  Injecting: Np05jUnifiedThermalGov v6.2.0.0, Np05jChargeBypass v3.2.0.0,
echo             Np05jHaptics v3.3.0.0 (skipping optional_legacy\Np05jThermalPerf)
echo ============================================================================
echo.

echo [1/2] Injecting active v34 hotfix drivers via DISM...
dism.exe /Image:%DrivePath%\ /Add-Driver /Driver:.\drivers\Np05jUnifiedThermalGov /ForceUnsigned
if errorlevel 1 goto :dism_fail
dism.exe /Image:%DrivePath%\ /Add-Driver /Driver:.\drivers\Np05jChargeBypass /ForceUnsigned
if errorlevel 1 goto :dism_fail
dism.exe /Image:%DrivePath%\ /Add-Driver /Driver:.\drivers\Np05jHaptics /ForceUnsigned
if errorlevel 1 goto :dism_fail

echo [2/2] Copying NP05J test-signing certificates to %DrivePath%\NP05J_Certs...
if not exist "%DrivePath%\NP05J_Certs" mkdir "%DrivePath%\NP05J_Certs"
copy /Y ".\certs\np05j_testsign.crt" "%DrivePath%\NP05J_Certs\np05j_testsign.crt" >nul
copy /Y ".\certs\np05j_leaf.crt" "%DrivePath%\NP05J_Certs\np05j_leaf.crt" >nul

echo.
echo ============================================================================
echo  [DONE] Offline v34 Injection Complete on %DrivePath%!
echo  Note: If test-signing certificates are not yet in Root/TrustedPublisher
echo        on the offline image, run INSTALL_LIVE.cmd once in Windows (or
echo        import certs\np05j_testsign.crt + certs\np05j_leaf.crt).
echo  Test RAM-only boot:
echo      fastboot boot uefi\boot-np05j-s5-opt-v34.img
echo ============================================================================
pause
exit /b 0

:dism_fail
echo [ERROR] DISM driver injection failed! Check %SystemRoot%\Logs\DISM\dism.log
pause
exit /b 1
"""

README_TXT = """NP05J (REDMAGIC Astra, Qualcomm SM8750P / Pakala) — v34 Phase 1 + 5-Mode (60/90/120/144/165 Hz) Hotfix
========================================================================================================

1. Phase 1 Hardware Hotfixes Included:
   - P0-1 Fan PWM Polarity:
       Np05jUnifiedThermalGov v6.2.0.0 fixes PMIC_GPIO_DIG_OUT_SRC_CTL 0x02 -> 0x82
       (active-HIGH PWM matching soc_fan.ko) while keeping DutyPct==0 active-HIGH 0x80 stop
       and RPMh DRV2 TCS2 ldom7 VRM cut.
       optional_legacy\\Np05jThermalPerf v5.4.0.0 carries the same 0x82 + active-HIGH stop
       fix for archival reference and is NOT auto-installed (same ACPI\\NUBI0501 HWID).
   - P0-2 No Accidental Sahara RAMDUMP on Reset:
       ConfigurationMapLib sets DloadCookieValue = 0x0 (was 0x10).
   - P0-3 XPU-Safe UEFI Memory Map:
       MemoryMapLib splits AOSS_HI around 0x0C330000..0x0C34FFFF and splits APSS_HM_HI
       around XPU-protected cpuss-sleep-stats@17850000 (0x17850000..0x17853FFF), and
       trims SMMU (0x100000) / GIC_ITS (0x20000).
   - P0-4 PMIC Glink Shutdown Notification:
       Np05jPmicGlinkDxe and Np05jChargeBypass v3.2.0.0 send 16-byte
       BC_SHUTDOWN_NOTIFY (0x0047, Owner 0x800A, Type 2) + 100 ms PASSIVE_LEVEL settle.
   - P0-5 / P0-6 NB7VPQ904M Redriver Polarity, Reg Map & 0xFB Pre-Arm:
       Np05jUsbCTypeCDxe aligns GEN_DEV_SET/CHx/AUX/HPD register map & DP2L channel splits
       with nb7vpq904m.ko and arms 0xFB on ReadyToBoot for non-audio roles with DP off;
       DSDT.asl UPAN aligns CC1=0x3B/0xF1 and CC2=0xCB/0xF3.
   - P0-7 SHUB Target Max Floor:
       Np05jCpuPerfDxe bumps NP05J_SHUB_TARGET_MAX_KHZ 800000 -> 810000 (810 MHz).
   - P0-8 / P1-5 Full 5-Mode Display Switching (60 / 90 / 120 / 144 / 165 Hz):
       * DSDT GPU0._ROM PCFG XML (0x1877 B): HorizontalFrontPorch=10, HorizontalBackPorch=12,
         HorizontalSyncPulse=8, DSITimingHSZeroValue=0x14, CLKPost=0x0B.
       * DSIRefreshRate=0xA50000 (165 Hz), DSIMinSupportedRefreshRate=0x3C0000 (60 Hz),
         DSIInjectDiscreteModes=False, DSIDynamicRefreshRates & DSIDynamicBlankingRefreshRateList
         = "0x3C0000 0x5A0000 0x780000 0x900000 0xA50000" (60/90/120/144/165 Hz).
       * DSIInitSequence fixes 20 00 0 0F 0F typo, adds sleep-out delay & brightness init
         (FF F0 / 39 51 00 00 / FF 96), sets 165 Hz register cmd (80 E7 A5), and adds
         frame TE command (29 80 78 00 AC E7 3C 78 82 90).
       * Paired with qcdxkm8480.sys v32.0.181.53 fothk 5-mode engine
         (0x1402c8618 / 0x1402c8934 GetModeInfo[0..4] / 0x1402c897c SwitchHx8874Fps /
         0x1402c8af4 SetMode / 0x1402c8b20 DRR / 0x1402c8b4c SendPanelCommand) sending
         HX8874 DCS 0x29 (80 94 00 80 E7 <A5|90|78|5A|3C> + 80 A0 00 80 E7 04) and Dual-DSI
         MDP TearCheck 0x001800<4A|54|65|87|CB> without modifying qcdxkm8480.sys
         (DVRT 12 sections @ 0x30B0 & 45/45 OLED Standby paths intact).
   - P0-9 / P1-12 AW86938 Haptics Register & Power Fixes:
       Np05jHaptics v3.3.0.0 fixes SYSCTRL4 (0x46), CONTCFG1 (0x18), CONTCFG6 (0x1D),
       CONTCFG11 (0x22), CONTRD16 (0x27), RTPDATA (0x32), SYSINTM (0x03), WAVCFG9 << 4,
       Aw86938MeasureF0Dhz (EN_F0_DET + GLBRD5 poll + HapTrimRegistrySave), and moves VBAT
       ADC sampling to an idle-only 30 s periodic timer.
   - P1-13 ACPI Platform & GTDT Cleanup:
       GTDT sets NP05J_GTDT_MMIO_QTMR = 0, Np05jAcpiPlatformDxe sets PLST = Info.subtype,
       and np05j.dsc binds AcpiTableUpdateLibNull.

2. Usage (CRITICAL — NEVER touch UFS LUN0..5 directly):
   - Extract zip on Windows or technician PC.
   - Run INSTALL_LIVE.cmd (on running Windows) OR INSTALL_OFFLINE.cmd (from WinPE / USB MSC).
   - Test RAM-only UEFI boot first:
       fastboot boot uefi\\boot-np05j-s5-opt-v34.img
     (Use boot-np05j-s5-opt-v34-debug.img for UART/DEBUG logs.)
"""


def main() -> None:
    OUT_ZIP.parent.mkdir(parents=True, exist_ok=True)
    tmp_zip = OUT_ZIP.with_suffix(".zip.tmp")
    if tmp_zip.exists():
        tmp_zip.unlink()

    with zipfile.ZipFile(tmp_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        zf.writestr("INSTALL_LIVE.cmd", INSTALL_LIVE_CMD.replace("\r\n", "\n").replace("\n", "\r\n"))
        zf.writestr("INSTALL_OFFLINE.cmd", INSTALL_OFFLINE_CMD.replace("\r\n", "\n").replace("\n", "\r\n"))
        zf.writestr("README_v34.txt", README_TXT.replace("\r\n", "\n").replace("\n", "\r\n"))

        for img_name in ("boot-np05j-s5-opt-v34.img", "boot-np05j-s5-opt-v34-debug.img"):
            p = ROOT / "out/release" / img_name
            assert p.is_file(), f"Missing {p}"
            zf.write(p, f"uefi/{img_name}")

        for crt_name in ("np05j_testsign.crt", "np05j_leaf.crt"):
            p = CERTS / crt_name
            assert p.is_file(), f"Missing {p}"
            zf.write(p, f"certs/{crt_name}")

        active_pkgs = [
            ("Np05jUnifiedThermalGov", STG / "Stage2_CoreBusGpioUsbCThermal/Np05jUnifiedThermalGov"),
            ("Np05jChargeBypass",      STG / "Stage4_SubsysPilAudioPower/Np05jChargeBypass"),
            ("Np05jHaptics",           STG / "Stage2_CoreBusGpioUsbCThermal/Np05jHaptics"),
        ]
        for dst_name, src_dir in active_pkgs:
            assert src_dir.is_dir(), f"Missing {src_dir}"
            for f in sorted(src_dir.rglob("*")):
                if f.is_file():
                    zf.write(f, f"drivers/{dst_name}/{f.relative_to(src_dir).as_posix()}")

        leg_dir = WIN_DRV / "Np05jThermalPerf"
        for fname in ("Np05jThermalPerf.sys", "Np05jThermalPerf.inf", "Np05jThermalPerf.cat"):
            p = leg_dir / fname
            assert p.is_file(), f"Missing {p}"
            zf.write(p, f"optional_legacy/Np05jThermalPerf/{fname}")

    with zipfile.ZipFile(tmp_zip, "r") as zf:
        bad = zf.testzip()
        assert bad is None, f"Corrupt member: {bad}"
        names = zf.namelist()

    tmp_zip.replace(OUT_ZIP)
    sz = OUT_ZIP.stat().st_size
    sha = hashlib.sha256(OUT_ZIP.read_bytes()).hexdigest()
    print(f"[PASS] Built {OUT_ZIP.name}: {sz:,} B ({sz/1048576:.2f} MiB), {len(names)} files, SHA256={sha}")


if __name__ == "__main__":
    main()
