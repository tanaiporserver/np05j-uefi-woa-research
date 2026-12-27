#!/usr/bin/env python3
"""
build_aptx_hotfix_zip.py — Package NP05J_Native_aptX_ADSP_Offload_v1.0.zip
containing the 4 signed drivers enabling Native Hexagon ADSP Hardware Offload
for aptX Classic / aptX Adaptive / aptX Lossless over SM8750 BT SoundWire (0x06CA0000):
  1. qcasd8480     v5118.125.0.8    (A2dpSidebandSupport unlocked, Speaker0/MicArray1 intact)
  2. qcadcm8480    v5133.748.0.16   (9x ADSP PRM clocks incl. BT SWR 0x31A/0x31B @ 24.576MHz)
  3. Np05jAudioAmp v2.7.0.0         (SM8750 BT SoundWire Master v2.1.0 Engine + strict '1B' clock interlock)
  4. qcaucd8480    v685.13804.10.7  (Forwards qcbluetooth8480 opcodes 0x0F..0x12 -> Np05jAudioAmp)
"""
from __future__ import annotations

import hashlib
import zipfile
from pathlib import Path

ROOT = Path("/home/antigravity/np05j-woa")
STG = ROOT / "out" / "np05j_driver_staging" / "Stage4_SubsysPilAudioPower"
OUT_ZIP = ROOT / "out" / "release" / "NP05J_Native_aptX_ADSP_Offload_v1.0.zip"

PKGS = [
    ("qcasd8480",     STG / "qcasd8480_4500_WHQL"),
    ("qcadcm8480",    STG / "qcadcm8480_NoSound_WHQL"),
    ("Np05jAudioAmp", STG / "Np05jAudioAmp"),
    ("qcaucd8480",    STG / "qcaucd8480_WHQL"),
]

INSTALL_CMD = r"""@echo off
setlocal
echo ============================================================================
echo  NP05J (REDMAGIC Astra / SM8750) Native ADSP aptX / aptX Adaptive Offload v1.0
echo  - qcasd8480     v5118.125.0.8   (A2dpSidebandSupport unlocked)
echo  - qcadcm8480    v5133.748.0.16  (ADSP PRM 0x31A/0x31B BT SWR 24.576 MHz)
echo  - Np05jAudioAmp v2.7.0.0        (SM8750 BT SoundWire v2.1.0 Master Engine)
echo  - qcaucd8480    v685.13804.10.7 (BT SWR 0x0F..0x12 Forwarder)
echo ============================================================================
net session >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Please right-click and Run as Administrator!
    pause
    exit /b 1
)
set "BASE=%~dp0"
echo [1/4] Installing Np05jAudioAmp v2.7.0.0...
pnputil /add-driver "%BASE%drivers\Np05jAudioAmp\Np05jAudioAmp.inf" /install
echo [2/4] Installing qcaucd8480 v685.13804.10.7...
pnputil /add-driver "%BASE%drivers\qcaucd8480\qcaucd8480.inf" /install
echo [3/4] Installing qcadcm8480 v5133.748.0.16...
pnputil /add-driver "%BASE%drivers\qcadcm8480\qcadcm8480.inf" /install
echo [4/4] Installing qcasd8480 v5118.125.0.8...
pnputil /add-driver "%BASE%drivers\qcasd8480\qcasd8480.inf" /install
echo.
echo [DONE] Please reboot once so qcadcm8480 v0.16 votes BT SWR PRM clocks (0x31A/0x31B)
echo        and BthA2dp binds cleanly to QCASD\A2dpSidebandSupport!
pause
"""


def main() -> None:
    OUT_ZIP.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(OUT_ZIP, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        zf.writestr("Install_aptX_Offload.cmd", INSTALL_CMD.replace("\n", "\r\n"))
        for name, d in PKGS:
            for p in sorted(d.rglob("*")):
                if p.is_file():
                    rel = p.relative_to(d).as_posix()
                    zf.write(p, f"drivers/{name}/{rel}")
    sha = hashlib.sha256(OUT_ZIP.read_bytes()).hexdigest().upper()
    print(f"[PASS] Built {OUT_ZIP} ({OUT_ZIP.stat().st_size:,} B, SHA256={sha})")


if __name__ == "__main__":
    main()
