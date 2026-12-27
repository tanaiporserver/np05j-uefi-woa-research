#!/usr/bin/env python3
r"""
build_desktop_driver_pack_7z.py — Builds the standard Duo-WOA / DriverUpdater Desktop Driver Pack
for nubia REDMAGIC Astra (NP05J, Qualcomm SM8750 "Sun"/"Pakala") matching the exact structure of
XiaomiPad5-Drivers-v2612.04-Desktop.7z:

  out/release/NP05J-Drivers-v2612.06-Desktop.7z
  ├── LICENSE.md
  ├── README.md
  ├── OfflineUpdater.cmd
  ├── OnlineUpdater.cmd
  ├── tools/
  │   ├── DriverUpdater/{AMD64,ARM64}/DriverUpdater.exe
  │   ├── ControlCenter/{Np05jControlCenter.ps1,Install_NP05J_Color_And_Tablet.ps1}
  │   ├── AudioBringup/
  │   └── QnnV79Runtime/{runtime/*,Install_NPU_V79_Live.cmd,Test_NPU_V79.ps1}
  ├── definitions/Desktop/ARM64/
  │   ├── Internal/np05j.xml                      (Stages 1-5 EL1-Hardened Production)
  │   ├── Internal/np05j_stage6_experimental.xml  (Stages 1-6 incl. Experimental SCM/TrEE/EVA/SPU/Diag)
  │   └── PE/np05j.xml                            (WinPE Minimal Boot/Touch/USB-C/Bus)
  └── components/
      ├── ANYSOC/Support/Desktop/SUPPORT.DESKTOP.NP05J_COLOR/
      ├── Devices/NP05J/{Drivers,Platform,Settings,Setup,Signature}/
      └── QC8750/Drivers/{Audio,Battery,Bluetooth,Graphics,HALs,Sensors,Shutdown,SOC,Subsystems,USB,WLAN}/
"""

import hashlib
import os
import shutil
import struct
import subprocess
import sys
import zipfile
from pathlib import Path
from xml.sax.saxutils import escape

from cryptography import x509
from cryptography.hazmat.primitives import serialization

ROOT = Path("/home/antigravity/np05j-woa")
STAGING = ROOT / "out" / "np05j_driver_staging"
COLOR_DIR = ROOT / "out" / "color_profiles"
CERT_DIR = ROOT / "out" / "testsign_certs"
PANEL_XML = ROOT / "Mu-Silicium" / "Binaries" / "np05j" / "RawFiles" / "Panel_zte_himax_hx8874_9p06_dsc_cmd.xml"
DU_REF_DIR = ROOT / "tools" / "DriverUpdater"
APPS_REF_DIR = ROOT / "tools" / "apps"
NONSB_MODE = "--nonsb" in sys.argv[1:]
WORK_DIR = ROOT / "out" / ("np05j_desktop_driver_pack_work_nonsb" if NONSB_MODE else "np05j_desktop_driver_pack_work")
OUT_7Z = ROOT / "out" / "release" / ("NP05J-Drivers-All-Desktop.7z" if NONSB_MODE else "NP05J-Drivers-All-Desktop-SB.7z")
AUDIO_BRINGUP_ZIP = ROOT / "out" / "release" / "NP05J_Audio_Bringup_v1.31.zip"
AUDIO_STUDIO_DSP_ZIP = ROOT / "out" / "release" / "NP05J_Audio_Studio_DSP_v1.0.zip"
QNN_V79_ZIP = ROOT / "out" / "release" / "NP05J_NPU_HexagonV79_QNN_Runtime_v2.28.2.zip"

SB_DIR = ROOT / "out" / "sb_keys"
PK_CRT = SB_DIR / "np05j_pk.crt"
KEK_CRT = SB_DIR / "np05j_kek.crt"
SB_SIPOLICY = SB_DIR / "Np05jSiPolicy.p7b"

LEAF_CRT = CERT_DIR / "np05j_leaf.crt"
LEAF_KEY = CERT_DIR / "np05j_leaf.key"
CA_CRT = CERT_DIR / "np05j_testsign.crt"

sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))
from build_cat_v2 import build_signed_cat_v2  # noqa: E402

# Explicit canonical mapping from staged package folder name -> Duo-WOA component subpath
# (relative to components/). Every staged folder MUST be explicitly mapped or intentionally handled.
PACKAGE_MAP: dict[str, str] = {
    # --- Devices/NP05J (Custom REDMAGIC Astra NP05J Drivers & Device Overlays) ---
    "qcpep8750":                        "Devices/NP05J/Drivers/PEP",
    "Np05jUnifiedThermalGov":           "Devices/NP05J/Drivers/Thermal",
    "SynapticsTcmSpi":                  "Devices/NP05J/Drivers/Touch",
    "Np05jRgbLed":                      "Devices/NP05J/Drivers/RGB",
    "Np05jHaptics":                     "Devices/NP05J/Drivers/Haptics",
    "Np05jButtonsHall":                 "Devices/NP05J/Drivers/ButtonsHall",
    "Np05jAudioAmp":                    "Devices/NP05J/Drivers/Audio/Amplifier",
    "Np05jChargeBypass":                "Devices/NP05J/Drivers/ChargeBypass",
    "Np05jDisplayCtrl":                 "Devices/NP05J/Drivers/DisplayCtrl",
    "Np05jIddDisplay":                  "Devices/NP05J/Drivers/IddDisplay",
    "Np05jMicroPump":                   "Devices/NP05J/Drivers/MicroPump",
    "Np05jFmTag":                       "Devices/NP05J/Drivers/FmTag",
    "Np05jQcom1044Base":                "Devices/NP05J/Drivers/Audio/CAPGBase",
    "Np05jUsbFnFilter":                 "Devices/NP05J/Drivers/UsbFnFilter",
    "Np05jUsbHostExt":                  "Devices/NP05J/Drivers/UsbHostExt",

    # --- QC8750/Drivers/Graphics (Adreno 830 v2 GPU_WORK 32.0.181.48 + CRD Ext + DPPS/QDCM/LTM) ---
    "qcdx8480":                         "QC8750/Drivers/Graphics/DXKM",
    "qcdxext_crd8480":                  "QC8750/Drivers/Graphics/ExtensionCRD",
    "qcdxext_qcdpps8480":               "QC8750/Drivers/Graphics/ExtensionDPPS",
    "qcdpps8480":                       "QC8750/Drivers/Graphics/DPPS",

    # --- QC8750/Drivers/HALs ---
    "HalExtQCWdogTimer8480_WHQL":       "QC8750/Drivers/HALs/WatchDog",

    # --- QC8750/Drivers/Shutdown ---
    "qcshutdownsvc8480_WHQL":           "QC8750/Drivers/Shutdown",

    # --- QC8750/Drivers/SOC ---
    "qcabd8480_WHQL":                   "QC8750/Drivers/SOC/ACPI",
    "qcglink8480_WHQL":                 "QC8750/Drivers/SOC/Buses/GLINK",
    "qcgpi8480_WHQL":                   "QC8750/Drivers/SOC/Buses/GPI",
    "qci2c8480_WHQL":                   "QC8750/Drivers/SOC/Buses/I2C",
    "qcipcc8480_WHQL":                  "QC8750/Drivers/SOC/Buses/IPCC",
    "qcspi8480_WHQL":                   "QC8750/Drivers/SOC/Buses/SPI",
    "qcuart8480":                       "QC8750/Drivers/SOC/Buses/UART",
    "qcgpio8480_WHQL":                  "QC8750/Drivers/SOC/GPIO",
    "qcpil8480_WHQL":                   "QC8750/Drivers/SOC/HexagonLoader",
    "qcpilEXT8480_WHQL":                "QC8750/Drivers/SOC/HexagonLoaderExt",
    "qcpilfilterext8480_WHQL":          "QC8750/Drivers/SOC/HexagonLoaderFilter",
    "qciommu8480":                      "QC8750/Drivers/SOC/IOMMU",
    "qciommuext8480_WHQL":              "QC8750/Drivers/SOC/IOMMUExt",
    "QcPmicApps8480":                   "QC8750/Drivers/SOC/PMIC/Apps",
    "qcpmic8480_WHQL":                  "QC8750/Drivers/SOC/PMIC/Core",
    "qcpmicext8480_WHQL":               "QC8750/Drivers/SOC/PMIC/Extension",
    "QcPmicGlink8480_WHQL":             "QC8750/Drivers/SOC/PMIC/GLINK",
    "qcpmicgpio8480_WHQL":              "QC8750/Drivers/SOC/PMIC/GPIO",
    "QcSocPartition8480_WHQL":          "QC8750/Drivers/SOC/Provisioning/Partition",
    "QcSocServiceKMDF8480_WHQL":        "QC8750/Drivers/SOC/Provisioning/Service",
    "qccdi8480_WHQL":                   "QC8750/Drivers/SOC/ResetPower/CrashDumpInjector",
    "qcrpen8480_WHQL":                  "QC8750/Drivers/SOC/ResetPower/ResetProtectionEnabler",
    "qcRng8480":                        "QC8750/Drivers/SOC/Security/RNG",
    "qcbcryptcipherkm8480":             "QC8750/Drivers/SOC/Security/Crypto",
    "qcspmi8480_WHQL":                  "QC8750/Drivers/SOC/SPMI",
    "qckmbam8480_WHQL":                 "QC8750/Drivers/SOC/System/BusAccessModule",
    "qcSubsysThermalMgr8480_WHQL":      "QC8750/Drivers/SOC/Thermal",
    "QcTftpKmdf8480_WHQL":              "QC8750/Drivers/SOC/Transports/TFTP",
    "qcipcrouter8480_WHQL":             "QC8750/Drivers/SOC/Transports/IPCRouter",
    "qcadc8480":                        "QC8750/Drivers/SOC/VoltageCurrentMonitoring/ADC",
    "qcadc_ext8480":                    "QC8750/Drivers/SOC/VoltageCurrentMonitoring/ADCExt",

    # --- QC8750/Drivers/USB (USB-C 3.1 Auto Role Switch + USBFn) ---
    "QcUrsExt_WHQL":                    "QC8750/Drivers/USB/DualRoleExtension",
    "ufnserialcomposite_WHQL":          "QC8750/Drivers/USB/USBFnSerial",

    # --- QC8750/Drivers/WLAN (WCN7861 Peach Wi-Fi 7) ---
    "qcwlancol8480_Enable_WHQL":        "QC8750/Drivers/WLAN/COL",
    "qcwlancol_ext8480":                "QC8750/Drivers/WLAN/COLExt",

    # --- QC8750/Drivers/Bluetooth ---
    "qcbluetooth8480_WHQL":             "QC8750/Drivers/Bluetooth/Core",
    "qcbluetooth_nvm_ext8480_WHQL":     "QC8750/Drivers/Bluetooth/NVMExt",
    "qcbluetooth_swiftpair_ext8480_WHQL": "QC8750/Drivers/Bluetooth/SwiftPairExt",
    "qcbtacx_transportdriver8480_WHQL": "QC8750/Drivers/Bluetooth/ACXTransport",
    "qcbtaddvscregistry8480_WHQL":      "QC8750/Drivers/Bluetooth/AddVSCRegistry",

    # --- QC8750/Drivers/Battery ---
    "qcbattminiclass8480":              "QC8750/Drivers/Battery/BatteryManager",
    "qcfgbcl8480_WHQL":                 "QC8750/Drivers/Battery/BatteryCurrentLimiter",
    "qcfgbclext8480_WHQL":              "QC8750/Drivers/Battery/BatteryCurrentLimiterExt",

    # --- QC8750/Drivers/Audio ---
    "qcadcm8480_NoSound_WHQL":          "QC8750/Drivers/Audio/ADCM",
    "qcadsprpc8480_WHQL":               "QC8750/Drivers/Audio/RPC/ADSPRPC",
    "qcadsprpcd8480_WHQL":              "QC8750/Drivers/Audio/RPC/ADSPRPCD",
    "qcadx8480_WHQL":                   "QC8750/Drivers/Audio/ADX",
    "qcadx_ext8480_WHQL":               "QC8750/Drivers/Audio/ADXExt",
    "qcascd8480_headsemic_WHQL":        "QC8750/Drivers/Audio/ASCD",
    "qcascd_ext_crd8480_4500_WHQL":     "QC8750/Drivers/Audio/ASCDExt",
    "qcasd8480_4500_WHQL":              "QC8750/Drivers/Audio/ASD",
    "qcasd_CRD_HWoffload_WHQL":         "QC8750/Drivers/Audio/ASDExt",
    "qcasd_apo8480_4500_WHQL":          "QC8750/Drivers/Audio/ASDAPO",
    "qcaucd8480_WHQL":                  "QC8750/Drivers/Audio/AUCD",
    "qcaucd_ext_crd8480_4500R_WHQL":    "QC8750/Drivers/Audio/AUCDExt",
    "qcaxu8480_4500_WHQL":              "QC8750/Drivers/Audio/AXU",
    "qcacsp_np05j_adss8480":            "QC8750/Drivers/Audio/ACDB",
    "qcslimbus8480_WHQL":               "QC8750/Drivers/Audio/Slimbus",
    "QCListenSM8480_4500_WHQL":         "QC8750/Drivers/Audio/ListenSM",
    "QCListenSM_swc8480_WHQL":          "QC8750/Drivers/Audio/ListenSMSWC",
    "QCListenSM_swc_Ext8480_WHQL":      "QC8750/Drivers/Audio/ListenSMSWCExt",
    "VoiceAssistantDriver8480_WHQL":    "QC8750/Drivers/Audio/VoiceAssistant",
    "qc_cpu_audio_processing_ext_ep8480_WHQL": "QC8750/Drivers/Audio/CPUProcessingExt",
    "qcflunceai_apo_effectpack8480_4500_WHQL": "QC8750/Drivers/Audio/FluenceAIAPO",

    # --- QC8750/Drivers/Sensors ---
    "qcSensors8480_WHQL":               "QC8750/Drivers/Sensors/SSC",
    "qcSensorsConfigCrd8480_nosensor_WHQL": "QC8750/Drivers/Sensors/Config",
    "qcSenD8480_WHQL":                  "QC8750/Drivers/Sensors/Daemon",
    "qcAlwaysOnSensing":                "QC8750/Drivers/Sensors/AlwaysOnSensing",

    # --- QC8750/Drivers/Subsystems ---
    "qcsubsys8480":                     "QC8750/Drivers/Subsystems/CombinedSubsystem",
    "qcsubsys_ext_adsp8480_4500R_HDCP_WHQL": "QC8750/Drivers/Subsystems/ADSPExt",
    "qcsubsys_ext_cdsp8480":            "QC8750/Drivers/Subsystems/CDSPExt",
    "qcsubsys_ext_soccp8480":           "QC8750/Drivers/Subsystems/SOCCPExt",
    "qcsubsys_ext_spss8480":            "QC8750/Drivers/Subsystems/SPSSExt",
    "qcpdsr8480_WHQL":                  "QC8750/Drivers/Subsystems/PDSR",
    "qcnspmcdm8480":                    "QC8750/Drivers/Subsystems/HexagonNPU",

    # --- Stage 6 Experimental (included in archive & np05j_stage6_experimental.xml, NOT in default np05j.xml!) ---
    "QCDiagBridge8480_WHQL":            "QC8750/Drivers/SOC/Diagnostic/DiagBridge",
    "qcdiagcsi8480":                    "QC8750/Drivers/SOC/Diagnostic/DiagCSI",
    "qcdiagrouter8480_WHQL":            "QC8750/Drivers/SOC/Diagnostic/DiagRouter",
    "qchwnled8480_WHQL":                "QC8750/Drivers/SOC/LED",
    "qceva8480":                        "QC8750/Drivers/Subsystems/EVA",
    "qceva_ext8480":                    "QC8750/Drivers/Subsystems/EVAExt",
    "qcscm8480":                        "QC8750/Drivers/SOC/Security/SCM",
    "QcTrEE8480":                       "QC8750/Drivers/SOC/Security/TrEE",
    "QcTreeExtOem8480_WHQL":            "QC8750/Drivers/SOC/Security/TrEEExtOem",
    "QcTreeExtQcom8480_hpkey_WHQL":     "QC8750/Drivers/SOC/Security/TrEEExtQcom",
    "QcSkExt8480_WHQL":                 "QC8750/Drivers/SOC/Security/SkExt",
    "qcSSGServicesUMD8480_WHQL":        "QC8750/Drivers/SOC/Security/SSGServices",
    "qcsecapp_WHQL":                    "QC8750/Drivers/SOC/Security/SecApp",
    "qcsp8480":                         "QC8750/Drivers/SOC/Security/SPU",
}

# Packages included in WinPE definition (definitions/Desktop/ARM64/PE/np05j.xml)
WINPE_PKGS = {
    "qcpep8750",
    "SynapticsTcmSpi",
    "qcabd8480_WHQL",
    "qcgpio8480_WHQL",
    "qcglink8480_WHQL",
    "qcgpi8480_WHQL",
    "qci2c8480_WHQL",
    "qcipcc8480_WHQL",
    "qcspi8480_WHQL",
    "qcuart8480",
    "QcPmicGlink8480_WHQL",
    "QcUrsExt_WHQL",
    "qcrpen8480_WHQL",
    "qciommu8480",
    "qciommuext8480_WHQL",
}


def cert_reg_blob(cert_path: Path) -> tuple[str, str]:
    """Return (SHA1_THUMB_UPPER, comma-separated hex bytes) for Windows SystemCertificates Blob."""
    cert_obj = x509.load_pem_x509_certificate(cert_path.read_bytes())
    der = cert_obj.public_bytes(serialization.Encoding.DER)
    thumb = hashlib.sha1(der).hexdigest().upper()
    blob = struct.pack("<III", 32, 1, len(der)) + der
    hex_str = ", ".join(f"{b:02x}" for b in blob)
    return thumb, hex_str


def write_inf_and_sign_cat(
    dest_dir: Path,
    inf_name: str,
    inf_text: str,
    hwid: str,
    extra_files: list[Path] | None = None,
) -> tuple[str, str]:
    """Write UTF-16LE INF, copy any extra payload files, and sign a CatalogVersion 2.0 .cat."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    inf_path = dest_dir / inf_name
    inf_path.write_bytes(inf_text.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-16"))
    cat_entries = [(inf_name, str(inf_path), False)]
    if extra_files:
        for src in extra_files:
            dst = dest_dir / src.name
            shutil.copy2(src, dst)
            cat_entries.append((src.name, str(dst), False))
    cat_name = Path(inf_name).with_suffix(".cat").name
    cat_path = dest_dir / cat_name
    build_signed_cat_v2(
        cat_entries,
        [hwid.lower()],
        str(cat_path),
        str(LEAF_CRT),
        str(LEAF_KEY),
        str(CA_CRT),
    )
    return inf_name, Path(inf_name).stem


def create_np05j_meta_packages(comp_root: Path) -> list[tuple[str, str, str]]:
    """Create standard Duo-WOA Setup/Settings/Signature/Color/SMMUv2-Deploy INF packages."""
    added: list[tuple[str, str, str]] = []  # (rel_dir_from_components, inf_name, pkg_id)

    # 1. Signature/DesktopSignature (NP05J Root CA + Leaf + Production PK/KEK Certs)
    assert PK_CRT.is_file() and KEK_CRT.is_file() and SB_SIPOLICY.is_file(), (
        "Missing Secure Boot artifacts in out/sb_keys/ — run tools/build_np05j_sb_pki_and_sipolicy.py first!"
    )
    root_thumb, root_blob = cert_reg_blob(CA_CRT)
    leaf_thumb, leaf_blob = cert_reg_blob(LEAF_CRT)
    pk_thumb, pk_blob     = cert_reg_blob(PK_CRT)
    kek_thumb, kek_blob   = cert_reg_blob(KEK_CRT)
    sig_dir = comp_root / "Devices/NP05J/Signature/DesktopSignature"
    sig_inf = f""";
; NP05J_DesktopSignature.inf — nubia REDMAGIC Astra (NP05J / SM8750) Production & Secure Boot Certificates
;
[Version]
Signature   = "$WINDOWS NT$"
Class       = SYSTEM
ClassGuid   = {{4d36e97d-e325-11ce-bfc1-08002be10318}}
Provider    = %IHV%
DriverVer   = 12/17/2026, 26.12.17.2
CatalogFile = NP05J_DesktopSignature.cat
PnpLockdown = 1

[Manufacturer]
%IHV% = IHV, NTARM64.10.0...16299

[IHV.NTARM64.10.0...16299]
%DesktopSignature.DeviceDesc% = DesktopSignature_Device, ROOT\\NP05J_DesktopSignature

[DesktopSignature_Device.NT]
AddReg = desktopsignature_reg

[desktopsignature_reg]
; NP05J SM8750 Root Certification Authority (2015-2045)
HKLM, "SOFTWARE\\Microsoft\\SystemCertificates\\ROOT\\Certificates\\{root_thumb}", "Blob", 0x1, {root_blob}
HKLM, "SOFTWARE\\Microsoft\\SystemCertificates\\TrustedPublisher\\Certificates\\{root_thumb}", "Blob", 0x1, {root_blob}
; NP05J SM8750 Leaf Code-Signing Certificate (CA:FALSE, 2015-2045)
HKLM, "SOFTWARE\\Microsoft\\SystemCertificates\\TrustedPublisher\\Certificates\\{leaf_thumb}", "Blob", 0x1, {leaf_blob}
; NP05J Production Root Platform Key (PK, RSA-4096, 2024-2045)
HKLM, "SOFTWARE\\Microsoft\\SystemCertificates\\ROOT\\Certificates\\{pk_thumb}", "Blob", 0x1, {pk_blob}
HKLM, "SOFTWARE\\Microsoft\\SystemCertificates\\TrustedPublisher\\Certificates\\{pk_thumb}", "Blob", 0x1, {pk_blob}
; NP05J Production KEK Secure Boot (RSA-4096, WDAC SiPolicy Signer, 2024-2045)
HKLM, "SOFTWARE\\Microsoft\\SystemCertificates\\TrustedPublisher\\Certificates\\{kek_thumb}", "Blob", 0x1, {kek_blob}

[Strings]
IHV                         = "NP05J-WoA Project"
DesktopSignature.DeviceDesc = "REDMAGIC Astra (NP05J) Production Secure Boot Signature Package"
"""
    inf, pid = write_inf_and_sign_cat(sig_dir, "NP05J_DesktopSignature.inf", sig_inf, "ROOT\\NP05J_DesktopSignature")
    shutil.copy2(CA_CRT, sig_dir / CA_CRT.name)
    shutil.copy2(LEAF_CRT, sig_dir / LEAF_CRT.name)
    if not NONSB_MODE:
        sb_out_dir = comp_root / "Devices/NP05J/Signature/SecureBoot"
        sb_out_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(PK_CRT, sb_out_dir / PK_CRT.name)
        shutil.copy2(KEK_CRT, sb_out_dir / KEK_CRT.name)
        shutil.copy2(SB_SIPOLICY, sb_out_dir / SB_SIPOLICY.name)
    added.append(("Devices/NP05J/Signature/DesktopSignature", inf, pid))

    # 2. Setup/BypassNRO
    nro_dir = comp_root / "Devices/NP05J/Setup/BypassNRO"
    nro_inf = """;
; BypassNRO.inf — Offline OOBE Bypass for REDMAGIC Astra (NP05J)
;
[Version]
Signature   = "$Windows NT$"
Class       = System
ClassGuid   = {4d36e97d-e325-11ce-bfc1-08002be10318}
Provider    = %IHV%
DriverVer   = 12/06/2026, 1.0.0.0
CatalogFile = BypassNRO.cat
PnpLockdown = 1

[Manufacturer]
%IHV% = IHV, NTARM64.10.0...16299

[IHV.NTARM64.10.0...16299]
%BypassNRO.DeviceDesc% = BypassNRO_Device, ROOT\\NP05J_BypassNRO

[BypassNRO_Device.NT]
AddReg = BypassNROReg

[BypassNROReg]
HKLM, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\OOBE", "BypassNRO", %REG_DWORD%, 1

[Strings]
IHV                  = "NP05J-WoA Project"
BypassNRO.DeviceDesc = "Bypass Network Registration in OOBE Package"
REG_DWORD            = 0x00010001
"""
    inf, pid = write_inf_and_sign_cat(nro_dir, "BypassNRO.inf", nro_inf, "ROOT\\NP05J_BypassNRO")
    added.append(("Devices/NP05J/Setup/BypassNRO", inf, pid))

    # 3. Settings/DeviceInfo
    di_dir = comp_root / "Devices/NP05J/Settings/DeviceInfo"
    di_inf = """;
; NP05J_DeviceInfo.inf — nubia REDMAGIC Astra (NP05J / SM8750) Device Info Package
;
[Version]
Signature   = "$WINDOWS NT$"
Class       = SYSTEM
ClassGuid   = {4d36e97d-e325-11ce-bfc1-08002be10318}
Provider    = %IHV%
DriverVer   = 12/12/2026, 26.12.12.0
CatalogFile = NP05J_DeviceInfo.cat
PnpLockdown = 1

[Manufacturer]
%IHV% = IHV, NTARM64.10.0...16299

[IHV.NTARM64.10.0...16299]
%NP05J_DeviceInfo.DeviceDesc% = NP05J_DeviceInfo_Device, ROOT\\NP05J_DeviceInfo

[NP05J_DeviceInfo_Device.NT]
AddReg = DeviceInfo_Reg

[DeviceInfo_Reg]
HKLM, "SYSTEM\\CurrentControlSet\\Control\\USBFN", "idVendor",             %REG_DWORD%, 0x19D2
HKLM, "SYSTEM\\CurrentControlSet\\Control\\USBFN", "idProduct",            %REG_DWORD%, 0x0509
HKLM, "SYSTEM\\CurrentControlSet\\Control\\USBFN", "bcdDevice",            %REG_DWORD%, 0x0100
HKLM, "SYSTEM\\CurrentControlSet\\Control\\USBFN", "iSerialNumber",        %REG_DWORD%, 1
HKLM, "SYSTEM\\CurrentControlSet\\Control\\USBFN", "IncludeDefaultCfg",    %REG_DWORD%, 1
HKLM, "SYSTEM\\CurrentControlSet\\Control\\USBFN", "ManufacturerString",   %REG_SZ%,    "nubia"
HKLM, "SYSTEM\\CurrentControlSet\\Control\\USBFN", "ProductString",        %REG_SZ%,    "REDMAGIC Astra (NP05J)"
HKLM, "SYSTEM\\CurrentControlSet\\Control\\USBFN", "CurrentConfiguration", 0x00000002,  "Default"
HKLM, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\OEMInformation", "Manufacturer", %REG_SZ%, "nubia REDMAGIC"
HKLM, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\OEMInformation", "Model",        %REG_SZ%, "REDMAGIC Astra (NP05J / SM8750)"
HKLM, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\OEMInformation", "SupportURL",   %REG_SZ%, "https://global.redmagic.gg/"

[Strings]
IHV                         = "NP05J-WoA Project"
NP05J_DeviceInfo.DeviceDesc = "REDMAGIC Astra (NP05J) Device Info Package"
REG_SZ                      = 0x00000000
REG_DWORD                   = 0x00010001
"""
    inf, pid = write_inf_and_sign_cat(di_dir, "NP05J_DeviceInfo.inf", di_inf, "ROOT\\NP05J_DeviceInfo")
    added.append(("Devices/NP05J/Settings/DeviceInfo", inf, pid))

    # 4. Settings/Version
    ver_dir = comp_root / "Devices/NP05J/Settings/Version"
    ver_inf = """;
; NP05J_ReleaseVersion.inf — Release Version Metadata
;
[Version]
Signature   = "$WINDOWS NT$"
Class       = SYSTEM
ClassGuid   = {4d36e97d-e325-11ce-bfc1-08002be10318}
Provider    = %IHV%
DriverVer   = 12/17/2026, 26.12.17.50
CatalogFile = NP05J_ReleaseVersion.cat
PnpLockdown = 1

[Manufacturer]
%IHV% = IHV, NTARM64.10.0...16299

[IHV.NTARM64.10.0...16299]
%Ver.DeviceDesc% = Ver_Device, ROOT\\NP05J_ReleaseVersion

[Ver_Device.NT]
AddReg = Ver_Reg

[Ver_Reg]
HKLM, "SYSTEM\\Platform\\DeviceTargetingInfo", "PhoneReleaseVersion", %REG_SZ%, "2612.17-r51 (SM8750 NP05J Thermal/Power Opt: PSCI C4 + DynDDR RPMh + GPU ICG/PEP1 + Balanced 85/80 DC + v40 DisplayDxe + OLED Wake v32.0.181.56)"

[Strings]
IHV            = "NP05J-WoA Project"
Ver.DeviceDesc = "REDMAGIC Astra (NP05J) Release Version Package"
REG_SZ         = 0x00000000
"""
    inf, pid = write_inf_and_sign_cat(ver_dir, "NP05J_ReleaseVersion.inf", ver_inf, "ROOT\\NP05J_ReleaseVersion")
    added.append(("Devices/NP05J/Settings/Version", inf, pid))

    # 5. Setup/DesktopSetup (EL1 Guards, VBS/HVCI Off, Tablet Mode, DWM MPO Off, WU Lock, Adaptive Hetero Defaults)
    setup_dir = comp_root / "Devices/NP05J/Setup/DesktopSetup"
    setup_inf = """;
; NP05J_DesktopSetup.inf — SM8750 EL1 Guards, Tablet Mode, DWM MPO Fix & Adaptive Power Defaults
;
[Version]
Signature   = "$WINDOWS NT$"
Class       = SYSTEM
ClassGuid   = {4d36e97d-e325-11ce-bfc1-08002be10318}
Provider    = %IHV%
DriverVer   = 12/12/2026, 26.12.12.0
CatalogFile = NP05J_DesktopSetup.cat
PnpLockdown = 1

[Manufacturer]
%IHV% = IHV, NTARM64.10.0...16299

[IHV.NTARM64.10.0...16299]
%Setup.DeviceDesc% = Setup_Device, ROOT\\NP05J_DesktopSetup

[Setup_Device.NT]
AddReg = Setup_Reg

[Setup_Reg]
; EL1 Gunyah safety: disable VBS / HVCI / Hiberboot, keep UFS LUNs safe
HKLM, "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard", "EnableVirtualizationBasedSecurity", %REG_DWORD%, 0
HKLM, "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard", "RequirePlatformSecurityFeatures", %REG_DWORD%, 0
HKLM, "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity", "Enabled", %REG_DWORD%, 0
HKLM, "SYSTEM\\CurrentControlSet\\Control\\Lsa", "LsaCfgFlags", %REG_DWORD%, 0
HKLM, "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power", "HiberbootEnabled", %REG_DWORD%, 0
HKLM, "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\kernel", "GlobalTimerResolutionRequests", %REG_DWORD%, 1
HKLM, "SYSTEM\\CurrentControlSet\\Services\\partmgr\\Parameters", "SanPolicy", %REG_DWORD%, 3
; GPU TDR headroom & DWM MPO off for 165Hz Dual-DSI OLED
HKLM, "SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers", "TdrDelay", %REG_DWORD%, 5
HKLM, "SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers", "TdrDdiDelay", %REG_DWORD%, 10
HKLM, "SOFTWARE\\Microsoft\\Windows\\Dwm", "OverlayTestMode", %REG_DWORD%, 5
; Native Tablet Mode + Auto-Rotation
HKLM, "SYSTEM\\CurrentControlSet\\Control\\PriorityControl", "ConvertibleSlateMode", %REG_DWORD%, 0
HKLM, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\AutoRotation", "Enable", %REG_DWORD%, 1
HKLM, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\AutoRotation", "SlateEnable", %REG_DWORD%, 1
; Prevent Windows Update from overwriting patched SM8750 drivers
HKLM, "SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU", "NoAutoUpdate", %REG_DWORD%, 1
HKLM, "SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate", "ExcludeWUDriversInQualityUpdate", %REG_DWORD%, 1
; MMCSS Games scheduling priority
HKLM, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Multimedia\\SystemProfile\\Tasks\\Games", "GPU Priority", %REG_DWORD%, 8
HKLM, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Multimedia\\SystemProfile\\Tasks\\Games", "Priority", %REG_DWORD%, 6
HKLM, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Multimedia\\SystemProfile\\Tasks\\Games", "Scheduling Category", %REG_SZ%, "High"
HKLM, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Multimedia\\SystemProfile\\Tasks\\Games", "SFIO Priority", %REG_SZ%, "High"

[Strings]
IHV              = "NP05J-WoA Project"
Setup.DeviceDesc = "REDMAGIC Astra (NP05J) SM8750 EL1 Desktop Setup Package"
REG_SZ           = 0x00000000
REG_DWORD        = 0x00010001
"""
    inf, pid = write_inf_and_sign_cat(setup_dir, "NP05J_DesktopSetup.inf", setup_inf, "ROOT\\NP05J_DesktopSetup")
    # Also generate fresh offline .reg files and ACL/task helpers alongside DesktopSetup for OfflineUpdater.cmd
    reg_dir = setup_dir / "OfflineReg"
    reg_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run([sys.executable, str(ROOT / "tools" / "gen_winpe_reg_files.py"), str(reg_dir)], check=True)
    (reg_dir / "Unlock-OfflineHiveAcl.ps1").write_bytes(
        UNLOCK_OFFLINE_HIVE_ACL_PS1.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8")
    )
    (reg_dir / "Watch-SystemTask.ps1").write_bytes(
        WATCH_SYSTEM_TASK_PS1.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8")
    )
    added.append(("Devices/NP05J/Setup/DesktopSetup", inf, pid))

    # 6. Devices/NP05J/Drivers/IOMMU — HX8874 Panel XML Deploy (Single-INF SMMU hygiene:
    #    np05j_smmu500.sys v10.27 is exclusively deployed by qciommu8480.inf!)
    smmu_dir = comp_root / "Devices/NP05J/Drivers/IOMMU"
    assert (STAGING / "Stage5_GpuAdreno830Full/qciommu8480/np05j_smmu500.sys").is_file() and PANEL_XML.is_file()
    smmu_inf = """;
; NP05J_Smmuv2Deploy.inf — Deploys HX8874 Panel XML to System32\\drivers (12).
; Single-INF SMMU hygiene: np05j_smmu500.sys v10.27 is exclusively deployed by qciommu8480.inf!
;
[Version]
Signature   = "$WINDOWS NT$"
Class       = SYSTEM
ClassGuid   = {4d36e97d-e325-11ce-bfc1-08002be10318}
Provider    = %IHV%
DriverVer   = 12/17/2026, 10.27.0.0
CatalogFile = NP05J_Smmuv2Deploy.cat

[DestinationDirs]
Smmuv2.CopyFiles = 12

[SourceDisksNames]
1 = %DiskName%,,,

[SourceDisksFiles]
Panel_zte_himax_hx8874_9p06_dsc_cmd.xml = 1

[Manufacturer]
%IHV% = IHV, NTARM64.10.0...16299

[IHV.NTARM64.10.0...16299]
%Smmuv2.DeviceDesc% = Smmuv2_Device, ROOT\\NP05J_Smmuv2Deploy

[Smmuv2_Device.NT]
CopyFiles = Smmuv2.CopyFiles

[Smmuv2.CopyFiles]
Panel_zte_himax_hx8874_9p06_dsc_cmd.xml

[Strings]
IHV               = "NP05J-WoA Project"
DiskName          = "NP05J SM8750 EL1 Panel XML Deploy Disk"
Smmuv2.DeviceDesc = "REDMAGIC Astra (NP05J) HX8874 Panel XML Deploy Package"
"""
    inf, pid = write_inf_and_sign_cat(
        smmu_dir,
        "NP05J_Smmuv2Deploy.inf",
        smmu_inf,
        "ROOT\\NP05J_Smmuv2Deploy",
        extra_files=[PANEL_XML],
    )
    added.append(("Devices/NP05J/Drivers/IOMMU", inf, pid))

    # 7. ANYSOC/Support/Desktop/SUPPORT.DESKTOP.NP05J_COLOR (6 Calibrated ICC v4.3 + MHC2 Profiles)
    color_dst = comp_root / "ANYSOC/Support/Desktop/SUPPORT.DESKTOP.NP05J_COLOR"
    icm_files = sorted(COLOR_DIR.glob("*.icm"))
    assert len(icm_files) == 6, f"Expected 6 .icm files (3 NP05J + 3 RedMagic_Astra MHC2) in {COLOR_DIR}, got {icm_files}"
    icm_src_lines = "\n".join(f"{p.name} = 1" for p in icm_files)
    icm_cpy_lines = "\n".join(p.name for p in icm_files)
    color_inf = f""";
; NP05J_ColorProfiles.inf — 6 Calibrated ICC v4.3 + MHC2 OLED Color Profiles (DCI-P3 / sRGB / Vivid)
;
[Version]
Signature   = "$WINDOWS NT$"
Class       = SYSTEM
ClassGuid   = {{4d36e97d-e325-11ce-bfc1-08002be10318}}
Provider    = %IHV%
DriverVer   = 12/12/2026, 26.12.12.0
CatalogFile = NP05J_ColorProfiles.cat

[DestinationDirs]
ColorProfiles.CopyFiles = 11, spool\\drivers\\color

[SourceDisksNames]
1 = %DiskName%,,,

[SourceDisksFiles]
{icm_src_lines}

[Manufacturer]
%IHV% = IHV, NTARM64.10.0...16299

[IHV.NTARM64.10.0...16299]
%Color.DeviceDesc% = Color_Device, ROOT\\NP05J_ColorProfiles

[Color_Device.NT]
CopyFiles = ColorProfiles.CopyFiles

[ColorProfiles.CopyFiles]
{icm_cpy_lines}

[Strings]
IHV              = "NP05J-WoA Project"
DiskName         = "NP05J OLED ICC v4.3 + MHC2 Color Profiles Disk"
Color.DeviceDesc = "REDMAGIC Astra (NP05J) HX8874 OLED ICC v4.3 + MHC2 Color Profiles"
"""
    inf, pid = write_inf_and_sign_cat(
        color_dst,
        "NP05J_ColorProfiles.inf",
        color_inf,
        "ROOT\\NP05J_ColorProfiles",
        extra_files=icm_files,
    )
    added.append(("ANYSOC/Support/Desktop/SUPPORT.DESKTOP.NP05J_COLOR", inf, pid))

    return added


DESKTOP_APPX_PACKAGES: list[tuple[str, str, str]] = [
    ("IPA/Frameworks", "Microsoft.NET.Native.Framework.2.2.appx", "Microsoft.NET.Native.Framework.2.2"),
    ("IPA/Frameworks", "Microsoft.NET.Native.Framework.x64.1.3.Appx", "Microsoft.NET.Native.Framework.x64.1.3"),
    ("IPA/Frameworks", "Microsoft.NET.Native.Runtime.2.2.appx", "Microsoft.NET.Native.Runtime.2.2"),
    ("IPA/Frameworks", "Microsoft.NET.Native.Runtime.x64.1.4.Appx", "Microsoft.NET.Native.Runtime.x64.1.4"),
    ("IPA/Frameworks", "Microsoft.UI.Xaml.2.8.appx", "Microsoft.UI.Xaml.2.8"),
    ("IPA/Frameworks", "Microsoft.VCLibs.ARM.140.00.appx", "Microsoft.VCLibs.ARM.140.00"),
    ("IPA/Frameworks", "Microsoft.VCLibs.ARM64.140.00.appx", "Microsoft.VCLibs.ARM64.140.00"),
    ("IPA/Frameworks", "Microsoft.VCLibs.ARM64.140.00.Desktop.appx", "Microsoft.VCLibs.ARM64.140.00.Desktop"),
    ("IPA/Frameworks", "Microsoft.VCLibs.x64.140.00.appx", "Microsoft.VCLibs.x64.140.00"),
]


def render_feature_manifest(
    entries: list[tuple[str, str, str]],
    appx_entries: list[tuple[str, str, str]] | None = None,
) -> str:
    """Render standard Microsoft ImageUpdate FeatureManifest XML for DriverUpdater.exe."""
    lines = [
        '<FeatureManifest xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
        'xmlns:xsd="http://www.w3.org/2001/XMLSchema" '
        'xmlns="http://schemas.microsoft.com/embedded/2004/10/ImageUpdate" '
        'Revision="1" SchemaVersion="1.3">',
        "    <Drivers>",
        "        <BaseDriverPackages>",
    ]
    for rel_dir, inf_name, pkg_id in entries:
        win_dir = rel_dir.replace("/", "\\")
        lines.append(
            f'            <DriverPackageFile Path="$(mspackageroot)\\components\\{escape(win_dir)}" '
            f'Name="{escape(inf_name)}" ID="{escape(pkg_id)}"/>'
        )
    lines += [
        "        </BaseDriverPackages>",
        "    </Drivers>",
        "    <AppX>",
        "        <AppXPackages>",
    ]
    for rel_dir, appx_name, pkg_id in (appx_entries or ()):
        win_dir = rel_dir.replace("/", "\\")
        lines.append(
            f'            <PackageFile Path="$(mspackageroot)\\apps\\{escape(win_dir)}" '
            f'Name="{escape(appx_name)}" ID="{escape(pkg_id)}"/>'
        )
    lines += [
        "        </AppXPackages>",
        "    </AppX>",
        "</FeatureManifest>",
        "",
    ]
    return "\r\n".join(lines)


ONLINE_UPDATER_CMD = r"""@echo off
setlocal EnableExtensions
title REDMAGIC Astra ^(NP05J / SM8750^) - Production Secure Boot Driver Pack Updater v2612.17-r53-SB
(NET FILE||(powershell -NoProfile -Command "Start-Process '%~f0' -Verb RunAs" & exit /b))>nul 2>&1
pushd "%~dp0"

echo ============================================================================
echo  REDMAGIC Astra ^(NP05J / Qualcomm SM8750^) Production Secure Boot Pack v2612.17-r53-SB
echo  Production Zero-Debug-Log Release + WDAC Enforced KMCI ^(NO Test Mode Watermark^)
echo  Thermal/Power Opt: PSCI C4 Retention + DynDDR RPMh + GPU ICG/PEP1 + Balanced 85/80 DC
echo  qcpep8750 v6.8 ^(Prod Defaults + 20ms UFS Drain + Shutdown PSCI Only^)
echo  ThermalGov v6.5 ^(0-RPM Floor 45.5C + 125ms Coalescing + Real ADSP Batt NTC^)
echo  SMMU v10.28 ^(Zero DbgPrintEx^) + GPU 32.0.181.56 ^(OLED Wake Fix^) + HwDaemon v2.13
echo  USB-C 3.2 Gen 2 HostExt/UsbFn v2.0 + ChargeBypass v3.5 + qcadcm v0.15 + Amp v2.6
echo  Touch v3.9 + Haptics v3.4 + Buttons v2.14 + RgbLed v2.24 + WLAN v40.19 + BT v30.10
echo  BootShell Guard: Np05jIntSteerBoot + INTSTEER=4 + CPMINCORES=100
echo ============================================================================
echo.

echo [1/7] Importing NP05J Production PK/KEK/Signing Certs + Deploying WDAC SiPolicy + EL1 Guards...
certutil -addstore -f ROOT ".\components\Devices\NP05J\Signature\DesktopSignature\np05j_testsign.crt" >nul
certutil -addstore -f TrustedPublisher ".\components\Devices\NP05J\Signature\DesktopSignature\np05j_testsign.crt" >nul
certutil -addstore -f TrustedPublisher ".\components\Devices\NP05J\Signature\DesktopSignature\np05j_leaf.crt" >nul
if exist ".\components\Devices\NP05J\Signature\SecureBoot\np05j_pk.crt" (
    certutil -addstore -f ROOT ".\components\Devices\NP05J\Signature\SecureBoot\np05j_pk.crt" >nul
    certutil -addstore -f TrustedPublisher ".\components\Devices\NP05J\Signature\SecureBoot\np05j_pk.crt" >nul
)
if exist ".\components\Devices\NP05J\Signature\SecureBoot\np05j_kek.crt" (
    certutil -addstore -f TrustedPublisher ".\components\Devices\NP05J\Signature\SecureBoot\np05j_kek.crt" >nul
)
if exist ".\components\Devices\NP05J\Signature\SecureBoot\Np05jSiPolicy.p7b" (
    mkdir "%SystemRoot%\System32\CodeIntegrity" >nul 2>&1
    copy /Y ".\components\Devices\NP05J\Signature\SecureBoot\Np05jSiPolicy.p7b" "%SystemRoot%\System32\CodeIntegrity\SiPolicy.p7b" >nul 2>&1
    powershell -NoProfile -ExecutionPolicy Bypass -Command ^
      "$src=(Resolve-Path '.\components\Devices\NP05J\Signature\SecureBoot\Np05jSiPolicy.p7b').Path;" ^
      "$drv=''; foreach ($l in @('S','T','U','V','W','Y','Z')) { if (-not (Test-Path ($l+':\'))) { $drv=$l+':'; break } };" ^
      "if ($drv) { & mountvol $drv /S >$null 2>&1; if (Test-Path ($drv+'\EFI\Microsoft\Boot')) { Copy-Item -LiteralPath $src -Destination ($drv+'\EFI\Microsoft\Boot\SiPolicy.p7b') -Force -ErrorAction SilentlyContinue; Write-Host ('  [SB] Deployed Np05jSiPolicy.p7b -> ' + $drv + '\EFI\Microsoft\Boot\SiPolicy.p7b') -ForegroundColor Green }; & mountvol $drv /D >$null 2>&1 }"
)
echo   [SB] Configuring Production BCD ^(Secure Boot Enforced KMCI: removing testsigning/nointegritychecks/flightsigning/debug, keeping hypervisorlaunchtype off^)...
for %%I in ({current} {default}) do (
    bcdedit /deletevalue %%I testsigning >nul 2>&1
    bcdedit /deletevalue %%I nointegritychecks >nul 2>&1
    bcdedit /deletevalue %%I flightsigning >nul 2>&1
    bcdedit /deletevalue %%I debug >nul 2>&1
    bcdedit /deletevalue %%I bootdebug >nul 2>&1
    bcdedit /set %%I hypervisorlaunchtype off >nul 2>&1
)
bcdedit /deletevalue {bootmgr} bootdebug >nul 2>&1
bcdedit /deletevalue {bootmgr} testsigning >nul 2>&1
bcdedit /deletevalue {bootmgr} nointegritychecks >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\partmgr\Parameters" /v SanPolicy /t REG_DWORD /d 3 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard" /v EnableVirtualizationBasedSecurity /t REG_DWORD /d 0 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard" /v RequirePlatformSecurityFeatures /t REG_DWORD /d 0 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard" /v Locked /t REG_DWORD /d 0 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity" /v Enabled /t REG_DWORD /d 0 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v LsaCfgFlags /t REG_DWORD /d 0 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power" /v HiberbootEnabled /t REG_DWORD /d 0 /f >nul 2>&1
reg delete "HKLM\SYSTEM\CurrentControlSet\Control\Power" /v CsEnabled /f >nul 2>&1
reg delete "HKLM\SYSTEM\CurrentControlSet\Control\Power" /v PlatformAoAcOverride /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Power" /v HibernateEnabled /t REG_DWORD /d 0 /f >nul 2>&1
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate" /v ExcludeWUDriversInQualityUpdate /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU" /v NoAutoUpdate /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Control\PriorityControl" /v ConvertibleSlateMode /t REG_DWORD /d 0 /f >nul 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\AutoRotation" /v Enable /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\AutoRotation" /v SlateEnable /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\AutoRotation" /v SensorPresent /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\kernel" /v GlobalTimerResolutionRequests /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Control\GraphicsDrivers\MemoryManager" /v SystemPartitionCommitLimitPercentage /t REG_DWORD /d 75 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Control\CrashControl" /v AutoReboot /t REG_DWORD /d 0 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Control\CrashControl" /v DisplayParameters /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows\Dwm" /v OverlayTestMode /t REG_DWORD /d 5 /f >nul 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile" /v SystemResponsiveness /t REG_DWORD /d 10 /f >nul 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile" /v NetworkThrottlingIndex /t REG_DWORD /d 4294967295 /f >nul 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games" /v "GPU Priority" /t REG_DWORD /d 8 /f >nul 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games" /v Priority /t REG_DWORD /d 6 /f >nul 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games" /v "Scheduling Category" /t REG_SZ /d High /f >nul 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games" /v "SFIO Priority" /t REG_SZ /d High /f >nul 2>&1

echo [2/7] Enforcing Audio SMMU v10.27 Pre-Guard + Deploying np05j_smmu500.sys + HX8874 XML...
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "foreach ($s in @('QCASCD','qcslimbus_8480','vmbus','vpci','hvsocket','hvservice','hvcrash','PlutonQc','QcTrEE','QcTrEE_i')) { $p='HKLM:\SYSTEM\CurrentControlSet\Services\'+$s; if (Test-Path $p) { Set-ItemProperty -Path $p -Name 'Start' -Value 4 -Type DWord -ErrorAction SilentlyContinue } };" ^
  "$smmu=Join-Path $env:SystemRoot 'System32\drivers\np05j_smmu500.sys';" ^
  "$verStr=(Get-PnpDeviceProperty -InstanceId 'ACPI\QCOM0FF9\0' -KeyName 'DEVPKEY_Device_DriverVersion' -ErrorAction SilentlyContinue).Data;" ^
  "$verOk=$false; try { if ($verStr) { $verOk=([version]$verStr -ge [version]'685.13804.10.15') } } catch {};" ^
  "$szOk=(Test-Path -LiteralPath $smmu) -and ((Get-Item -LiteralPath $smmu).Length -ge 13000);" ^
  "$pend=((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue).PendingFileRenameOperations -join ';') -match 'np05j_smmu500';" ^
  "if (-not ($verOk -and $szOk -and (-not $pend))) { $q='HKLM:\SYSTEM\CurrentControlSet\Services\qcadcm'; if (Test-Path $q) { Set-ItemProperty -Path $q -Name 'Start' -Value 4 -Type DWord -ErrorAction SilentlyContinue }; $os=Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue; $bt=if ($os -and $os.LastBootUpTime) { $os.LastBootUpTime.ToString('o') } else { '' }; $tf=Join-Path $env:SystemRoot 'Temp\np05j_smmu15_boot.txt'; if ($bt) { Set-Content -LiteralPath $tf -Value $bt -Encoding ASCII -Force -ErrorAction SilentlyContinue }; Write-Host '  [GUARD] Pre-v10.15 SMMU in RAM -> armed qcadcm=4 + Pass-1 reboot guard.' -ForegroundColor Yellow }"
if exist "%SystemRoot%\System32\drivers\np05j_smmu500.sys" (
    takeown /F "%SystemRoot%\System32\drivers\np05j_smmu500.sys" /A >nul 2>&1
    icacls "%SystemRoot%\System32\drivers\np05j_smmu500.sys" /grant *S-1-5-32-544:F >nul 2>&1
)
copy /Y ".\components\QC8750\Drivers\SOC\IOMMU\np05j_smmu500.sys" "%SystemRoot%\System32\drivers\np05j_smmu500.sys" >nul 2>&1
if errorlevel 1 (
    echo   [INFO] np05j_smmu500.sys is currently loaded - swapping cleanly for next reboot...
    del /F /Q "%SystemRoot%\System32\drivers\np05j_smmu500.sys.old" >nul 2>&1
    move /Y "%SystemRoot%\System32\drivers\np05j_smmu500.sys" "%SystemRoot%\System32\drivers\np05j_smmu500.sys.old" >nul 2>&1
    copy /Y ".\components\QC8750\Drivers\SOC\IOMMU\np05j_smmu500.sys" "%SystemRoot%\System32\drivers\np05j_smmu500.sys" >nul 2>&1
)
if exist "%SystemRoot%\System32\drivers\Panel_zte_himax_hx8874_9p06_dsc_cmd.xml" (
    takeown /F "%SystemRoot%\System32\drivers\Panel_zte_himax_hx8874_9p06_dsc_cmd.xml" /A >nul 2>&1
    icacls "%SystemRoot%\System32\drivers\Panel_zte_himax_hx8874_9p06_dsc_cmd.xml" /grant *S-1-5-32-544:F >nul 2>&1
)
copy /Y ".\components\Devices\NP05J\Drivers\IOMMU\Panel_zte_himax_hx8874_9p06_dsc_cmd.xml" "%SystemRoot%\System32\drivers\Panel_zte_himax_hx8874_9p06_dsc_cmd.xml" >nul 2>&1

echo [3/7] Disabling Legacy Path-B Display Helpers + Installing All NP05J SM8750 Drivers (%PROCESSOR_ARCHITECTURE%)...
pnputil /disable-device "ACPI\NUBI0506\0" >nul 2>&1
pnputil /disable-device "ACPI\NUBI0505\0" >nul 2>&1
sc config Np05jDisplayCtrl start= disabled >nul 2>&1
set "ONLINE_PNPUTIL=1"
if exist ".\tools\DriverUpdater\%PROCESSOR_ARCHITECTURE%\DriverUpdater.exe" (
    ".\tools\DriverUpdater\%PROCESSOR_ARCHITECTURE%\DriverUpdater.exe" -r . -d .\definitions\Desktop\ARM64\Internal\np05j.xml
    if not errorlevel 1 set "ONLINE_PNPUTIL=0"
)
if "%ONLINE_PNPUTIL%"=="1" (
    echo   [INFO] Running pnputil Stages 1-5 EL1-safe installation + AppX frameworks fallback...
    powershell -NoProfile -ExecutionPolicy Bypass -Command ^
      "$xml=[xml](Get-Content '.\definitions\Desktop\ARM64\Internal\np05j.xml');" ^
      "foreach ($d in $xml.FeatureManifest.Drivers.BaseDriverPackages.DriverPackageFile) { $p=Join-Path ($d.Path.Replace('$(mspackageroot)', '.')) $d.Name; if (Test-Path -LiteralPath $p) { & pnputil.exe /add-driver $p /install | Out-Null } };" ^
      "foreach ($a in $xml.FeatureManifest.AppX.AppXPackages.PackageFile) { $p=Join-Path ($a.Path.Replace('$(mspackageroot)', '.')) $a.Name; if (Test-Path -LiteralPath $p) { Add-AppxProvisionedPackage -Online -PackagePath $p -SkipLicense -ErrorAction SilentlyContinue | Out-Null } }"
)
pnputil /disable-device "ACPI\NUBI0506\0" >nul 2>&1
pnputil /disable-device "ACPI\NUBI0505\0" >nul 2>&1
sc config Np05jDisplayCtrl start= disabled >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jDisplayCtrl" /v Start /t REG_DWORD /d 4 /f >nul 2>&1
if exist ".\components\QC8750\Drivers\SOC\PMIC\GLINK\qcpmicglink8480.sys" (
    for %%G in (qcpmicglink8480_v20_12.sys qcpmicglink8480_v20_11.sys qcpmicglink8480_v20_10.sys qcpmicglink8480_v20_9.sys) do (
        if exist "%SystemRoot%\System32\drivers\%%G" (
            takeown /F "%SystemRoot%\System32\drivers\%%G" /A >nul 2>&1
            icacls "%SystemRoot%\System32\drivers\%%G" /grant *S-1-5-32-544:F >nul 2>&1
        )
    )
    copy /Y ".\components\QC8750\Drivers\SOC\PMIC\GLINK\qcpmicglink8480.sys" "%SystemRoot%\System32\drivers\qcpmicglink8480_v20_12.sys" >nul 2>&1
    if errorlevel 1 (
        del /F /Q "%SystemRoot%\System32\drivers\qcpmicglink8480_v20_12.sys.old" >nul 2>&1
        move /Y "%SystemRoot%\System32\drivers\qcpmicglink8480_v20_12.sys" "%SystemRoot%\System32\drivers\qcpmicglink8480_v20_12.sys.old" >nul 2>&1
        copy /Y ".\components\QC8750\Drivers\SOC\PMIC\GLINK\qcpmicglink8480.sys" "%SystemRoot%\System32\drivers\qcpmicglink8480_v20_12.sys" >nul 2>&1
    )
    for %%G in (qcpmicglink8480_v20_11.sys qcpmicglink8480_v20_10.sys qcpmicglink8480_v20_9.sys) do (
        if exist "%SystemRoot%\System32\drivers\%%G" (
            copy /Y ".\components\QC8750\Drivers\SOC\PMIC\GLINK\qcpmicglink8480.sys" "%SystemRoot%\System32\drivers\%%G" >nul 2>&1
        )
    )
    sc query qcpmicglink_8480 >nul 2>&1 && (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpmicglink_8480" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\drivers\qcpmicglink8480_v20_12.sys" /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpmicglink_8480" /v Start /t REG_DWORD /d 3 /f >nul 2>&1
    )
)
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\qcbattminiclass8480.inf_*") do (
    fc /b "%%F\qcbattminiclass8480.sys" ".\components\QC8750\Drivers\Battery\BatteryManager\qcbattminiclass8480.sys" >nul 2>&1
    if not errorlevel 1 (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcbattminiclass_8480" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\qcbattminiclass8480.sys" /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcbattminiclass_8480" /v Start /t REG_DWORD /d 3 /f >nul 2>&1
    )
)
reg add "HKLM\SYSTEM\CurrentControlSet\Control" /v WaitToKillServiceTimeout /t REG_SZ /d "2000" /f >nul 2>&1
reg add "HKU\.DEFAULT\Control Panel\Desktop" /v AutoEndTasks /t REG_SZ /d "1" /f >nul 2>&1
reg add "HKU\.DEFAULT\Control Panel\Desktop" /v HungAppTimeout /t REG_SZ /d "2000" /f >nul 2>&1
reg add "HKU\.DEFAULT\Control Panel\Desktop" /v WaitToKillAppTimeout /t REG_SZ /d "2000" /f >nul 2>&1
reg add "HKCU\Control Panel\Desktop" /v AutoEndTasks /t REG_SZ /d "1" /f >nul 2>&1
reg add "HKCU\Control Panel\Desktop" /v HungAppTimeout /t REG_SZ /d "2000" /f >nul 2>&1
reg add "HKCU\Control Panel\Desktop" /v WaitToKillAppTimeout /t REG_SZ /d "2000" /f >nul 2>&1
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\qciommu8480.inf_*") do (
    fc /b "%%F\qciommu8480.sys" ".\components\QC8750\Drivers\SOC\IOMMU\qciommu8480.sys" >nul 2>&1
    if not errorlevel 1 (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\qciommu_8480" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\qciommu8480.sys" /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\qciommu_8480" /v Start /t REG_DWORD /d 3 /f >nul 2>&1
    )
)
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\qcsubsys8480.inf_*") do (
    fc /b "%%F\qcsubsys8480.sys" ".\components\QC8750\Drivers\Subsystems\CombinedSubsystem\qcsubsys8480.sys" >nul 2>&1
    if not errorlevel 1 (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcsubsys_8480" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\qcsubsys8480.sys" /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcsubsys_8480" /v Start /t REG_DWORD /d 3 /f >nul 2>&1
    )
)
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\qcpep8750.inf_*") do (
    fc /b "%%F\qcpep8750.sys" ".\components\Devices\NP05J\Drivers\PEP\qcpep8750.sys" >nul 2>&1
    if not errorlevel 1 (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\qcpep8750.sys" /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750" /v Start /t REG_DWORD /d 0 /f >nul 2>&1
    )
)
reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750\Parameters" /v RailArbiterDryRun /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750\Parameters" /v EnableCoordS0ix /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750\Parameters" /v EnableDynamicDdrRpmh /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750\Parameters" /v GpuSlumberPepMode /t REG_DWORD /d 2 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750\Parameters" /v EnableAossQmp /t REG_DWORD /d 0 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750\Parameters" /v EnablePsciC4Retention /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750\Parameters" /v LockIntSteerNoPark /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750\Parameters" /v EnableGpuIcbScaling /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750\Parameters" /v EnableAmuFeedback /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750\Parameters" /v EnableCpussSleepStats /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750\Parameters" /v EnableSleepGpioPark /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750\Parameters" /v StandbyDdrFloorEnable /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750\Parameters" /v StandbyPerfCapPct /t REG_DWORD /d 20 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcpep8750\Parameters" /v StandbyPrimeCapPct /t REG_DWORD /d 0 /f >nul 2>&1
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\np05junifiedthermalgov.inf_*") do (
    fc /b "%%F\Np05jUnifiedThermalGov.sys" ".\components\Devices\NP05J\Drivers\Thermal\Np05jUnifiedThermalGov.sys" >nul 2>&1
    if not errorlevel 1 (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jUnifiedThermalGov" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\Np05jUnifiedThermalGov.sys" /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jUnifiedThermalGov" /v Start /t REG_DWORD /d 3 /f >nul 2>&1
    )
)
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\np05jchargebypass.inf_*") do (
    fc /b "%%F\Np05jChargeBypass.sys" ".\components\Devices\NP05J\Drivers\ChargeBypass\Np05jChargeBypass.sys" >nul 2>&1
    if not errorlevel 1 (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jChargeBypass" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\Np05jChargeBypass.sys" /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jChargeBypass" /v Start /t REG_DWORD /d 3 /f >nul 2>&1
    )
)
for %%S in (Np05jStubPep Np05jThermalPerf) do (
    reg query "HKLM\SYSTEM\CurrentControlSet\Services\%%S" >nul 2>&1 && (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\%%S" /v Start /t REG_DWORD /d 4 /f >nul 2>&1
    )
)
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\np05jrgbled.inf_*") do (
    fc /b "%%F\Np05jRgbLed.sys" ".\components\Devices\NP05J\Drivers\RGB\Np05jRgbLed.sys" >nul 2>&1
    if not errorlevel 1 (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jRgbLed" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\Np05jRgbLed.sys" /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jRgbLed" /v Start /t REG_DWORD /d 3 /f >nul 2>&1
    )
)
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\np05jusbfnfilter.inf_*" "%SystemRoot%\System32\DriverStore\FileRepository\np05jusbhostext.inf_*") do (
    fc /b "%%F\Np05jUsbFnFilter.sys" ".\components\Devices\NP05J\Drivers\UsbFnFilter\Np05jUsbFnFilter.sys" >nul 2>&1
    if not errorlevel 1 (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jUsbFnFilter" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\Np05jUsbFnFilter.sys" /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jUsbFnFilter" /v Start /t REG_DWORD /d 3 /f >nul 2>&1
    )
)
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jUsbFnFilter\Parameters" /v EnableGen2Ssp /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jUsbFnFilter\Parameters" /v DisableU1U2 /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jUsbFnFilter\Parameters" /v DisableLpm /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jUsbFnFilter\Parameters" /v ManageRepeater /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jUsbFnFilter\Parameters" /v ManageQmpPhy /t REG_DWORD /d 1 /f >nul 2>&1
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\qcadcm8480.inf_*") do (
    fc /b "%%F\qcadcm8480.sys" ".\components\QC8750\Drivers\Audio\ADCM\qcadcm8480.sys" >nul 2>&1
    if not errorlevel 1 (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcadcm" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\qcadcm8480.sys" /f >nul 2>&1
    )
)
if exist "%SystemRoot%\Temp\np05j_mic_disable.flag" del /F /Q "%SystemRoot%\Temp\np05j_mic_disable.flag" >nul 2>&1
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$svcs=@('qcpmicglink_8480','qcABD_8480','qcGLINK_8480','qcipcc_8480','QCIPC_ROUTER_8480','qcrpen_8480','qcSubsysThermalMgr_8480','qcbattminiclass_8480','qcadcm','qcasd','qcaucd','QCASCD','qcsubsys_8480','qci2c_8480','Np05jAudioAmp'); foreach ($er in @('ACPI','ADSS','ADSP','ADCM','AUCD')) { Get-ChildItem ('HKLM:\SYSTEM\CurrentControlSet\Enum\'+$er) -ErrorAction SilentlyContinue | ForEach-Object { Get-ChildItem $_.PSPath -ErrorAction SilentlyContinue | ForEach-Object { $svc=(Get-ItemProperty -Path $_.PSPath -Name 'Service' -ErrorAction SilentlyContinue).Service; if ($svc -in $svcs) { $wdf=Join-Path $_.PSPath 'Device Parameters\WDF'; if (-not (Test-Path $wdf)) { New-Item -Path $wdf -Force | Out-Null }; Set-ItemProperty -Path $wdf -Name 'IdleInWorkingState' -Value 0 -Type DWord } } } }; $usbPaths=@('HKLM:\SYSTEM\CurrentControlSet\Enum\ACPI\PNP0CA1\0\Device Parameters','HKLM:\SYSTEM\CurrentControlSet\Enum\ACPI\QCOMFFE1\0\Device Parameters'); Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Enum\URS\VEN_PNP&DEV_0CA1&HOST' -ErrorAction SilentlyContinue | ForEach-Object { $usbPaths += ($_.PSPath + '\Device Parameters') }; Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Enum\USB\ROOT_HUB30' -ErrorAction SilentlyContinue | ForEach-Object { $usbPaths += ($_.PSPath + '\Device Parameters') }; foreach ($up in $usbPaths) { if (Test-Path $up) { try { New-Item -Path ($up + '\WDF') -Force -ErrorAction SilentlyContinue | Out-Null; Set-ItemProperty -Path ($up + '\WDF') -Name 'IdleInWorkingState' -Type DWord -Value 0 -ErrorAction SilentlyContinue; Set-ItemProperty -Path $up -Name 'D3ColdSupported' -Type DWord -Value 0 -ErrorAction SilentlyContinue } catch {} } }"
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\qcipcc8480.inf_*") do (
    fc /b "%%F\qcipcc8480.sys" ".\components\QC8750\Drivers\SOC\Buses\IPCC\qcipcc8480.sys" >nul 2>&1
    if not errorlevel 1 (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcipcc_8480" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\qcipcc8480.sys" /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcipcc_8480" /v Start /t REG_DWORD /d 3 /f >nul 2>&1
    )
)
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\qcadsprpc8480.inf_*") do (
    fc /b "%%F\qcadsprpc8480.sys" ".\components\QC8750\Drivers\Audio\RPC\ADSPRPC\qcadsprpc8480.sys" >nul 2>&1
    if not errorlevel 1 (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcadsprpc_8480" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\qcadsprpc8480.sys" /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcadsprpc_8480" /v Start /t REG_DWORD /d 3 /f >nul 2>&1
    )
)
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\qcnspmcdm8480.inf_*") do (
    fc /b "%%F\qcnspmcdm8480.sys" ".\components\QC8750\Drivers\Subsystems\HexagonNPU\qcnspmcdm8480.sys" >nul 2>&1
    if not errorlevel 1 (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\qcnspmcdm" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\qcnspmcdm8480.sys" /f >nul 2>&1
    )
)
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\qcsocservicekmdf8480.inf_*") do (
    fc /b "%%F\QcSocServiceKMDF8480.sys" ".\components\QC8750\Drivers\SOC\Provisioning\Service\QcSocServiceKMDF8480.sys" >nul 2>&1
    if not errorlevel 1 (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\QcSocServiceKMDF" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\QcSocServiceKMDF8480.sys" /f >nul 2>&1
    )
)
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$k='HKLM:\SYSTEM\CurrentControlSet\Enum\ACPI\QCOM0F5C\0\Device Parameters\ARPC\INFO'; if (Test-Path $k) { Set-ItemProperty -Path $k -Name 'FastRPCEnabledDSPInfo' -Value ([byte[]](0x01)) -Type Binary }; $rhm='HKLM:\SYSTEM\CurrentControlSet\Enum\ACPI\QCOM0F5C\0\Device Parameters\ARPC\RHM'; if (Test-Path $rhm) { foreach ($rn in @('RemoteHeapBaseAddress','RemoteHeapSize','DynamicLoadingBaseAddress','DynamicLoadingSize')) { Set-ItemProperty -Path $rhm -Name $rn -Value 0 -Type DWord -EA SilentlyContinue } };" ^
  "foreach ($sn in @('SensorService','SensorDataService','SensrSvc')) { $sp='HKLM:\SYSTEM\CurrentControlSet\Services\'+$sn; if (Test-Path $sp) { Set-ItemProperty -Path $sp -Name 'Start' -Value 3 -Type DWord -EA SilentlyContinue } }; $ar='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AutoRotation'; if (-not (Test-Path $ar)) { New-Item -Path $ar -Force | Out-Null }; Set-ItemProperty -Path $ar -Name 'Enable' -Value 1 -Type DWord; Set-ItemProperty -Path $ar -Name 'SlateEnable' -Value 1 -Type DWord; Set-ItemProperty -Path $ar -Name 'SensorPresent' -Value 1 -Type DWord;" ^
  "$src='.\components\QC8750\Drivers\Sensors\Config'; if (Test-Path $src) { & pnputil /disable-device 'ACPI\QCOM0693\0' 2>&1 | Out-Null; & pnputil /disable-device 'ACPI\QCOM1047\0' 2>&1 | Out-Null; Start-Sleep -Seconds 1; $dd=\"$env:SystemRoot\System32\Drivers\DriverData\Qualcomm\fastRPC\"; $leg=\"$env:SystemRoot\System32\DriverData\Qualcomm\fastRPC\"; $cd=\"$env:SystemDrive\DriverData\Qualcomm\fastRPC\"; $cfg=\"$dd\vendor\etc\sensors\config\"; $pers=\"$dd\persist\sensors\registry\registry\"; $soc=\"$dd\sys\devices\soc0\"; $cdCfg=\"$cd\vendor\etc\sensors\config\"; $cdPers=\"$cd\persist\sensors\registry\registry\"; $cdSoc=\"$cd\sys\devices\soc0\"; $rcfg=\"$env:SystemDrive\vendor\etc\sensors\config\"; $rsoc=\"$env:SystemDrive\sys\devices\soc0\"; foreach ($ap in @($dd,$leg,$cd,\"$env:SystemDrive\vendor\etc\sensors\",$rsoc)) { if (Test-Path -LiteralPath $ap) { & icacls $ap /remove:d '*S-1-5-19' /remove:d '*S-1-5-32-545' /T /Q 2>&1 | Out-Null } }; foreach ($pr in @(\"$dd\persist\sensors\registry\",\"$leg\persist\sensors\registry\",\"$cd\persist\sensors\registry\")) { $prClean=$pr.TrimEnd('\'); if (Test-Path -LiteralPath $prClean) { & takeown /F $prClean /R /A /D Y 2>&1 | Out-Null; & icacls $prClean /grant '*S-1-5-32-544:(OI)(CI)F' /T /Q 2>&1 | Out-Null; Remove-Item -LiteralPath $prClean -Recurse -Force -EA SilentlyContinue } }; New-Item -ItemType Directory -Force -Path $cfg,$pers,$soc,$cdCfg,$cdPers,$cdSoc,$rcfg,$rsoc | Out-Null; foreach ($cf in @($cfg,\"$leg\vendor\etc\sensors\config\",$cdCfg,$rcfg)) { Remove-Item (Join-Path $cf '8480_*.json') -Force -EA SilentlyContinue }; Copy-Item (Join-Path $src 'sns_reg_config') \"$dd\vendor\etc\sensors\sns_reg_config\" -Force -EA SilentlyContinue; Copy-Item (Join-Path $src 'sns_reg_config') \"$cd\vendor\etc\sensors\sns_reg_config\" -Force -EA SilentlyContinue; Copy-Item (Join-Path $src 'sns_reg_config') \"$env:SystemDrive\vendor\etc\sensors\sns_reg_config\" -Force -EA SilentlyContinue; Copy-Item (Join-Path $src 'json.lst') (Join-Path $cfg 'json.lst') -Force -EA SilentlyContinue; Copy-Item (Join-Path $src 'json.lst') (Join-Path $cdCfg 'json.lst') -Force -EA SilentlyContinue; Copy-Item (Join-Path $src 'json.lst') (Join-Path $rcfg 'json.lst') -Force -EA SilentlyContinue; Get-ChildItem $src -Filter '*.json' | ForEach-Object { Copy-Item $_.FullName (Join-Path $cfg $_.Name) -Force; Copy-Item $_.FullName (Join-Path $cdCfg $_.Name) -Force; Copy-Item $_.FullName (Join-Path $rcfg $_.Name) -Force }; foreach ($sf in @('hw_platform','platform_subtype','platform_subtype_id','platform_version','soc_id','revision')) { $sp=Join-Path $src $sf; if (Test-Path $sp) { Copy-Item $sp (Join-Path $soc $sf) -Force; Copy-Item $sp (Join-Path $cdSoc $sf) -Force; Copy-Item $sp (Join-Path $rsoc $sf) -Force } }; foreach ($rw in @($dd,$cd)) { & icacls $rw /grant '*S-1-5-19:(OI)(CI)F' /grant '*S-1-5-18:(OI)(CI)F' /grant '*S-1-5-32-544:(OI)(CI)F' /grant '*S-1-5-32-545:(OI)(CI)RX' /T /Q 2>&1 | Out-Null }; foreach ($ro in @(\"$env:SystemDrive\vendor\etc\sensors\",$rsoc)) { & icacls $ro /grant '*S-1-5-19:(OI)(CI)RX' /grant '*S-1-5-18:(OI)(CI)F' /grant '*S-1-5-32-544:(OI)(CI)F' /grant '*S-1-5-32-545:(OI)(CI)RX' /T /Q 2>&1 | Out-Null }; & pnputil /enable-device 'ACPI\QCOM1047\0' 2>&1 | Out-Null; & pnputil /enable-device 'ACPI\QCOM0693\0' 2>&1 | Out-Null }"
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\qcdx8480.inf_*") do (
    fc /b "%%F\qcdxkm8480.sys" ".\components\QC8750\Drivers\Graphics\DXKM\qcdxkm8480.sys" >nul 2>&1
    if not errorlevel 1 (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\QCDX" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\qcdxkm8480.sys" /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\QCDX" /v Start /t REG_DWORD /d 3 /f >nul 2>&1
    )
)
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\np05jbuttonshall.inf_*") do (
    fc /b "%%F\Np05jButtonsHall.sys" ".\components\Devices\NP05J\Drivers\ButtonsHall\Np05jButtonsHall.sys" >nul 2>&1
    if not errorlevel 1 (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jButtonsHall" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\Np05jButtonsHall.sys" /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jButtonsHall" /v Start /t REG_DWORD /d 3 /f >nul 2>&1
    )
)
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\np05jaudioamp.inf_*") do (
    fc /b "%%F\Np05jAudioAmp.sys" ".\components\Devices\NP05J\Drivers\Audio\Amplifier\Np05jAudioAmp.sys" >nul 2>&1
    if not errorlevel 1 (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jAudioAmp" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\Np05jAudioAmp.sys" /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jAudioAmp" /v Start /t REG_DWORD /d 3 /f >nul 2>&1
    )
)
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\np05jhaptics.inf_*") do (
    fc /b "%%F\Np05jHaptics.sys" ".\components\Devices\NP05J\Drivers\Haptics\Np05jHaptics.sys" >nul 2>&1
    if not errorlevel 1 (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jHaptics" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\Np05jHaptics.sys" /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jHaptics" /v Start /t REG_DWORD /d 3 /f >nul 2>&1
    )
)
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\np05jmicropump.inf_*") do (
    fc /b "%%F\Np05jMicroPump.sys" ".\components\Devices\NP05J\Drivers\MicroPump\Np05jMicroPump.sys" >nul 2>&1
    if not errorlevel 1 (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jMicroPump" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\Np05jMicroPump.sys" /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jMicroPump" /v Start /t REG_DWORD /d 3 /f >nul 2>&1
    )
)
for /d %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\np05jfmtag.inf_*") do (
    fc /b "%%F\Np05jFmTag.sys" ".\components\Devices\NP05J\Drivers\FmTag\Np05jFmTag.sys" >nul 2>&1
    if not errorlevel 1 (
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jFmTag" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%%~nxF\Np05jFmTag.sys" /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jFmTag" /v Start /t REG_DWORD /d 3 /f >nul 2>&1
    )
)
reg add "HKLM\SYSTEM\CurrentControlSet\Control\GraphicsDrivers" /v TdrDelay /t REG_DWORD /d 5 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Control\GraphicsDrivers" /v TdrDdiDelay /t REG_DWORD /d 10 /f >nul 2>&1
reg delete "HKLM\SOFTWARE\QCOM\Drivers\DxKMD" /v Np05jErrTrace /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Control\WMI\Autologger\nspmcdm" /v Start /t REG_DWORD /d 0 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Control\WMI\Autologger\nspmcdm\{E141B051-393C-4272-AE3D-F37D49546D61}" /v Enabled /t REG_DWORD /d 0 /f >nul 2>&1
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}' -ErrorAction SilentlyContinue | ForEach-Object { $p=$_.PSPath; Remove-ItemProperty -Path $p -Name 'GmuFwFile' -ErrorAction SilentlyContinue; $pr=Get-ItemProperty -Path $p -ErrorAction SilentlyContinue; if ($pr.AcpiBaseFile -or ($pr.MatchingDeviceId -like '*0f36*') -or ($pr.DriverDesc -like '*Adreno*')) { $a=Join-Path $p 'Miniport\GRAPHICS\A8x'; $d=Join-Path $p 'Miniport\GRAPHICS\DCVS'; $dp=Join-Path $p 'Miniport\DISPLAY'; foreach ($rk in @($a,$d,$dp)) { if (-not (Test-Path $rk)) { New-Item -Path $rk -Force | Out-Null } }; @{'SleepMode'=3;'DisableICG'=0;'DisableGmuACD'=1;'DisableGmuClx'=1;'DisableGmuPclxIff'=1;'DisableBcl'=1;'PwrBdgtMode'=0;'DisableCPCrashDump'=1;'ConcurrentResolveUnresolveEnabled'=1;'DisableGpuPerfMode'=1;'Preemption'=0x10;'DisableGmemPreemptPool'=0;'GmemPreemptPoolSize'=6;'disablePreemptionTelemetry'=1}.GetEnumerator() | ForEach-Object { Set-ItemProperty -Path $a -Name $_.Key -Value $_.Value -Type DWord }; @{'IncreaseFilterBw'=655360;'DecreaseFilterBw'=65536;'TargetBusyPct'=48;'SampleRate'=120;'GpuResetValue'=342000000;'BusResetValue'=3000}.GetEnumerator() | ForEach-Object { Set-ItemProperty -Path $d -Name $_.Key -Value $_.Value -Type DWord }; Set-ItemProperty -Path $dp -Name 'PreventPowerCollapse' -Value 1 -Type DWord } }; Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers\Configuration' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -like 'HQZ05011*' } | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue;" ^
  "Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}' -ErrorAction SilentlyContinue | ForEach-Object { $wp=$_.PSPath; $m=(Get-ItemProperty -Path $wp -Name 'MatchingDeviceId' -ErrorAction SilentlyContinue).MatchingDeviceId; if ($m -like '*17cb*110e*') { @{'PCIEPolicy'=1;'ASPMValue'=0x48;'enableTsoOffload'=1;'enableRscOffload'=1;'RxBufferBudget'=0x1000;'dpBudget'=0x800;'NbufPoolCnt'=0x400;'dataTputPrint'=0;'dataPathPrintLevel'=0;'AcpiBandEdgeEnable'=0;'TxBfeeEnable'=1;'IdlePowerSave'=0;'ProtocolPowerSave'=0;'LowPowerListenEnable'=0;'psQpower'=0;'gEnableModulatedDTIM'=0;'gOlEnableDynamicDTIM'=0;'uapsdEnabledBE'=0;'uapsdEnabledBK'=0;'uapsdEnabledVI'=0;'uapsdEnabledVO'=0;'wmmacEnable'=0;'RejectLegacySecBeAp'=0;'DisableDynamicSMPS'=1;'smPowerSaveState'=0;'chainMask5G'=0x33;'MloMode'=0;'MloT2LMNegSupported'=0;'EnableMCS1213'=0;'supportMode160'=0;'bmissFirstBcnt'=24;'bmissFinalBcnt'=24;'keepAliveMethod'=1;'keepAliveInterval'=15;'ftEnable'=0;'roamDFSEnable'=0;'enableRssiRoaming'=0;'roamPrefer5GHz'=1;'EnableBtCoexConfig'=1;'dualMacFeatureDisable'=1;'EnableTWT'=0;'BroadcastTWT'=0;'DisableStaRoamScan'=1;'GreenTxEnable'=0;'DisableSocRetention'=1}.GetEnumerator() | ForEach-Object { Set-ItemProperty -Path $wp -Name $_.Key -Value $_.Value -Type DWord }; Set-ItemProperty -Path $wp -Name '*RSS' -Value '1' -Type String; Set-ItemProperty -Path $wp -Name '*NumRSSQueues' -Value '4' -Type String; Set-ItemProperty -Path $wp -Name '*RSSProfile' -Value '4' -Type String; Set-ItemProperty -Path $wp -Name '*RssBaseProcNumber' -Value '2' -Type String; Set-ItemProperty -Path $wp -Name 'roamPolicy' -Value '1' -Type String; Set-ItemProperty -Path $wp -Name 'StaPreferredBand' -Value '3' -Type String; Set-ItemProperty -Path $wp -Name 'StaWirelessMode' -Value '13' -Type String } };" ^
  "Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{e0cbf06c-cd8b-4647-bb8a-263b43f0f974}' -ErrorAction SilentlyContinue | ForEach-Object { $m=(Get-ItemProperty -Path $_.PSPath -Name 'MatchingDeviceId' -ErrorAction SilentlyContinue).MatchingDeviceId; if ($m -like '*0f6b*') { $bp=Join-Path $_.PSPath 'Parameters'; if (-not (Test-Path $bp)) { New-Item -Path $bp -Force | Out-Null }; @{'DebugFlags'=0;'DebugLevel'=0;'HciDumpRawDataForEventsNotDecoded'=0;'AclDumpRawData'=0}.GetEnumerator() | ForEach-Object { Set-ItemProperty -Path $bp -Name $_.Key -Value $_.Value -Type DWord } } };" ^
  "Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Enum\ACPI' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -like '*0FF0*' } | ForEach-Object { Get-ChildItem $_.PSPath -ErrorAction SilentlyContinue | ForEach-Object { $sm=Join-Path $_.PSPath 'Device Parameters\NSPM\SMMU'; $cn=Join-Path $_.PSPath 'Device Parameters\NSPM\CNTRL'; if (Test-Path $sm) { Set-ItemProperty -Path $sm -Name 'FastRPCCDSPCbIndex' -Value ([byte[]](0x0B,0x14,0x15,0x16,0x17,0x18,0x19,0x1A,0x1B,0x1C,0x1D,0x1E)) -Type Binary; Set-ItemProperty -Path $sm -Name 'FastRPCADSPCbIndex' -Value ([byte[]](0x06,0x20,0x21,0x22,0x23,0x24,0x25)) -Type Binary; Set-ItemProperty -Path $sm -Name 'FastRPCSMMUVABits' -Value ([byte[]](0x0B,0x20)) -Type Binary; Set-ItemProperty -Path $sm -Name 'FastRPCCDSPBounds' -Value ([byte[]](0x0B,0x02,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x7F,0xFF,0xF0,0x00,0x00,0x00,0x00,0x00,0x80,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x7F,0xFF,0xF0,0x00)) -Type Binary }; if (Test-Path $cn) { Set-ItemProperty -Path $cn -Name 'DSPQueueMaxBatch' -Value 16 -Type DWord; Set-ItemProperty -Path $cn -Name 'EnableIOCacheCoherency' -Value 9 -Type DWord } } }"
powershell -NoProfile -ExecutionPolicy Bypass -Command "foreach ($base in (@('HKLM:\SYSTEM\CurrentControlSet\Services\QCIPC_ROUTER_8480\Parameters') + @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Enum\ACPI' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -like '*0F0D*' } | ForEach-Object { Get-ChildItem $_.PSPath -ErrorAction SilentlyContinue | ForEach-Object { Join-Path $_.PSPath 'Device Parameters\Parameters' } }))) { if (Test-Path $base) { foreach ($tr in @('0','1')) { $tp=Join-Path $base $tr; if (Test-Path $tp) { Set-ItemProperty -Path $tp -Name 'MaxIntents' -Value 4 -Type DWord -ErrorAction SilentlyContinue; $t4=Join-Path $tp '4'; if (Test-Path $t4) { Remove-Item -Path $t4 -Recurse -Force -ErrorAction SilentlyContinue }; $t3=Join-Path $tp '3'; if (-not (Test-Path $t3)) { New-Item -Path $t3 -Force | Out-Null }; Set-ItemProperty -Path $t3 -Name 'Size' -Value 0x4400 -Type DWord; Set-ItemProperty -Path $t3 -Name 'Count' -Value 2 -Type DWord } } } }"

echo [4/7] Clearing Stale Disconnected PnP Ghosts + Installing RedMagic Astra MHC2 ICC Profiles + Tablet Mode...
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$d=(& pnputil /enum-devices /disconnected) -join \"`n\";" ^
  "foreach ($m in [regex]::Matches($d,'Instance ID:\s*(ACPI\\[^\r\n]*(?:QCOM0F36|NUBI0506|USBC000|QCOM1006|QCOM0693|QCOM0F16|QCOM0F10)[^\r\n]*)')) { & pnputil /remove-device $m.Groups[1].Value.Trim() | Out-Null }"
if exist ".\tools\ControlCenter\ColorProfiles\Apply-RedMagicDisplayAndTabletTuning.ps1" (
    powershell -NoProfile -ExecutionPolicy Bypass -File ".\tools\ControlCenter\ColorProfiles\Apply-RedMagicDisplayAndTabletTuning.ps1"
) else if exist ".\tools\ControlCenter\Install_NP05J_Color_And_Tablet.ps1" (
    powershell -NoProfile -ExecutionPolicy Bypass -File ".\tools\ControlCenter\Install_NP05J_Color_And_Tablet.ps1" -Profile P3
)

echo [5/7] Configuring Adaptive Heterogeneous 6x Perf / 2x Prime DVFS + S0ix Sleep Buttons...
powercfg /hibernate off >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Power" /v HibernateEnabled /t REG_DWORD /d 0 /f >nul 2>&1
for %%S in (SCHEME_CURRENT 381b4222-f694-41f0-9685-ff5bb260df2e 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c a1841308-3541-4fab-bc81-f71556f20b4a) do (
    for %%B in (7648efa3-dd9c-4e3e-b566-50f929386280 96996bc0-ad50-47ec-923b-6f41874dd9eb 5ca83367-6e45-459f-a27b-476b1d01c936) do (
        powercfg /setacvalueindex %%S 4f971e89-eebd-4455-a8de-9e59040e7347 %%B 1 >nul 2>&1
        powercfg /setdcvalueindex %%S 4f971e89-eebd-4455-a8de-9e59040e7347 %%B 1 >nul 2>&1
    )
    powercfg /setacvalueindex %%S 238c9fa8-0aad-41ed-83f4-97be242c8f20 9d7815a6-7ee4-497e-8888-515a05f02364 0 >nul 2>&1
    powercfg /setdcvalueindex %%S 238c9fa8-0aad-41ed-83f4-97be242c8f20 9d7815a6-7ee4-497e-8888-515a05f02364 0 >nul 2>&1
    powercfg /setacvalueindex %%S 238c9fa8-0aad-41ed-83f4-97be242c8f20 f15576e8-98b7-4186-b944-eafa664402d9 1 >nul 2>&1
    powercfg /setdcvalueindex %%S 238c9fa8-0aad-41ed-83f4-97be242c8f20 f15576e8-98b7-4186-b944-eafa664402d9 0 >nul 2>&1
)
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "if (((& pnputil /enum-drivers) -join \"`n\") -match '(?:qcpep8750|Np05jStubPep)\.inf[\s\S]{0,400}(?:4\.(?:[2-9]|1[0-9])\.|[5-9]\.)') {" ^
  "  $P='54533251-82be-4824-96c1-47b60b740d00'; $I='48672f38-7a9a-4bb2-8bf8-3d85be19de4e'; $E='501a4d13-42af-4429-9fd1-a8218c268e20'; $U='2a737441-1930-4402-8d77-b2bebba308a3'; $D='0012ee47-9041-4b5d-9b77-535fba8b1442'; $W='19cbb8fa-5279-450e-9fac-8a3d5fedd0c1'; $V='7516b95f-f776-4464-8c53-06167f40cc99'; $S='238c9fa8-0aad-41ed-83f4-97be242c8f20';" ^
  "  $BAL='381b4222-f694-41f0-9685-ff5bb260df2e'; $HIP='8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c'; $SAV='a1841308-3541-4fab-bc81-f71556f20b4a';" ^
  "  @(@($P,'5d76a2ca-e8c0-402f-a133-2158492d58ad',0,0),@($P,'9943e905-9a30-4ec1-9b99-44dd3b76f7a2',0,0),@($P,'c4581c31-89ab-4597-8e2b-9c9cab440e6b',50000,50000),@($P,'3b04d4fd-1cc7-4f23-ab1c-d1337819c4bb',0,0),@($P,'4e4450b3-6179-4e91-b8f1-5bb9938f81a1',0,0),@($P,'7f2f5cfa-f10c-4823-b5e1-e93ae85f46b5',4,4),@($P,'93b8b6dc-0698-4d1c-9ee4-0644e900c85d',5,4),@($P,'bae08b81-2d5e-4688-ad6a-13243356654b',4,4),@($P,'893dee8e-2bef-41e0-89c6-b55d0929964c',5,5),@($P,'893dee8e-2bef-41e0-89c6-b55d0929964d',5,5),@($P,'bc5038f7-23e0-4960-96da-33abaf5935ec',100,85),@($P,'bc5038f7-23e0-4960-96da-33abaf5935ed',100,80),@($P,'06cadf0e-64ed-448a-8927-ce7bf90eb35d',65,75),@($P,'06cadf0e-64ed-448a-8927-ce7bf90eb35e',70,80),@($P,'12a0ab44-fe28-4fa9-b3bd-4b64f44960a6',35,45),@($P,'12a0ab44-fe28-4fa9-b3bd-4b64f44960a7',40,50),@($P,'465e1f50-b610-473a-ab58-00d1077dc418',0,0),@($P,'465e1f50-b610-473a-ab58-00d1077dc419',0,0),@($P,'40fbefc7-2e9d-4d25-a185-0cfd8574bac6',0,0),@($P,'40fbefc7-2e9d-4d25-a185-0cfd8574bac7',0,0),@($P,'984cf492-3bed-4488-a8f9-4286c97bf5aa',1,1),@($P,'984cf492-3bed-4488-a8f9-4286c97bf5ab',2,2),@($P,'d8edeb9b-95cf-4f95-a73c-b061973693c8',2,2),@($P,'d8edeb9b-95cf-4f95-a73c-b061973693c9',2,2),@($P,'4d2b0152-7d5c-498b-88e2-34345392a2c5',30,30),@($P,'0cc5b647-c1df-4637-891a-dec35c318583',100,100),@($P,'0cc5b647-c1df-4637-891a-dec35c318584',100,100),@($I,'2bfc24f9-5ea2-4801-8213-3dbae01aa39d',4,4),@($I,'73cde64d-d720-4bb2-860-c755afe77ef2',100,100),@($P,'be337238-0d82-4146-a960-4f3749d470c7',3,3),@($P,'45bcc044-d885-43e2-8605-ee0ec6e96b59',60,50),@($P,'94d3a615-a899-4ac5-ae2b-e4d8f634367f',1,1),@($P,'fddc842b-8364-4edc-94cf-c17f60de1c80',10,5),@($E,'ee12f906-d277-404b-b6da-e5fa1a576df5',0,0),@($U,'48e6b7a6-50f5-4782-a5d4-53bb8f07e226',0,0),@($D,'6738e2c4-e8a5-4a42-b16a-e040e769756e',0,0),@($W,'12bbebe6-58d6-4636-95bb-3217ef867c1a',0,1),@($V,'3c0bc021-c8a8-4e07-a973-6b14cbcb2b7e',600,300),@($S,'29f6c1db-86da-48c5-9fdb-f2b67b1f44da',900,300)) | ForEach-Object { powercfg /setacvalueindex $BAL $_[0] $_[1] $_[2]; powercfg /setdcvalueindex $BAL $_[0] $_[1] $_[3] };" ^
  "  @(@($P,'5d76a2ca-e8c0-402f-a133-2158492d58ad',0,0),@($P,'7f2f5cfa-f10c-4823-b5e1-e93ae85f46b5',4,4),@($P,'93b8b6dc-0698-4d1c-9ee4-0644e900c85d',2,2),@($P,'bae08b81-2d5e-4688-ad6a-13243356654b',2,2),@($P,'893dee8e-2bef-41e0-89c6-b55d0929964c',5,5),@($P,'893dee8e-2bef-41e0-89c6-b55d0929964d',5,5),@($P,'bc5038f7-23e0-4960-96da-33abaf5935ec',100,100),@($P,'bc5038f7-23e0-4960-96da-33abaf5935ed',100,100),@($P,'0cc5b647-c1df-4637-891a-dec35c318583',100,100),@($P,'0cc5b647-c1df-4637-891a-dec35c318584',100,100),@($I,'2bfc24f9-5ea2-4801-8213-3dbae01aa39d',4,4),@($I,'73cde64d-d720-4bb2-860-c755afe77ef2',100,100),@($P,'be337238-0d82-4146-a960-4f3749d470c7',2,2),@($P,'fddc842b-8364-4edc-94cf-c17f60de1c80',30,25),@($E,'ee12f906-d277-404b-b6da-e5fa1a576df5',0,0),@($U,'48e6b7a6-50f5-4782-a5d4-53bb8f07e226',0,0)) | ForEach-Object { powercfg /setacvalueindex $HIP $_[0] $_[1] $_[2]; powercfg /setdcvalueindex $HIP $_[0] $_[1] $_[3] };" ^
  "  @(@($P,'5d76a2ca-e8c0-402f-a133-2158492d58ad',0,0),@($P,'7f2f5cfa-f10c-4823-b5e1-e93ae85f46b5',4,4),@($P,'93b8b6dc-0698-4d1c-9ee4-0644e900c85d',4,4),@($P,'bae08b81-2d5e-4688-ad6a-13243356654b',3,3),@($P,'893dee8e-2bef-41e0-89c6-b55d0929964c',5,5),@($P,'893dee8e-2bef-41e0-89c6-b55d0929964d',5,5),@($P,'bc5038f7-23e0-4960-96da-33abaf5935ec',85,70),@($P,'bc5038f7-23e0-4960-96da-33abaf5935ed',80,65),@($P,'0cc5b647-c1df-4637-891a-dec35c318583',100,100),@($P,'0cc5b647-c1df-4637-891a-dec35c318584',100,100),@($I,'2bfc24f9-5ea2-4801-8213-3dbae01aa39d',4,4),@($I,'73cde64d-d720-4bb2-860-c755afe77ef2',100,100),@($P,'be337238-0d82-4146-a960-4f3749d470c7',3,3),@($P,'fddc842b-8364-4edc-94cf-c17f60de1c80',15,10),@($E,'ee12f906-d277-404b-b6da-e5fa1a576df5',0,0),@($U,'48e6b7a6-50f5-4782-a5d4-53bb8f07e226',0,0)) | ForEach-Object { powercfg /setacvalueindex $SAV $_[0] $_[1] $_[2]; powercfg /setdcvalueindex $SAV $_[0] $_[1] $_[3] };" ^
  "  powercfg /setactive $BAL; Write-Host '  [OK] PerfOpt v3.2 Stability Balanced (Ideal DVFS + Active Cool + UFS/Wi-Fi Stable) + GPU Tier 4 Deep active!' -ForegroundColor Green" ^
  "} else { powercfg /setactive SCHEME_CURRENT; Write-Host '  [WARN] qcpep8750 v6.0+ not found in DriverStore - IDLEDISABLE unchanged.' -ForegroundColor Yellow }"

echo [6/7] Installing REDMAGIC Astra Control Center, Np05jHwDaemon v2.12, np05jctl v2.14 + BootShell Guard...
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jButtonsHall\Parameters" /v PowerButtonEnable /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jButtonsHall\Parameters" /v HallLidSleepEnable /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jButtonsHall\Parameters" /v PowerLongPressMs /t REG_DWORD /d 1500 /f >nul 2>&1
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jButtonsHall\Parameters" /v WakeEscalateEnable /t REG_DWORD /d 1 /f >nul 2>&1
if exist ".\tools\ControlCenter\Np05jControlCenter.ps1" (
    mkdir "%ProgramData%\NP05J" >nul 2>&1
    mkdir "%ProgramFiles%\NP05J" >nul 2>&1
    copy /Y ".\tools\ControlCenter\Np05jControlCenter.ps1" "%ProgramData%\NP05J\Np05jControlCenter.ps1" >nul 2>&1
    if exist ".\tools\ControlCenter\Read-Touch-Diag.ps1" (
        copy /Y ".\tools\ControlCenter\Read-Touch-Diag.ps1" "%ProgramData%\NP05J\Read-Touch-Diag.ps1" >nul 2>&1
    )
    if exist ".\tools\ControlCenter\np05jctl.exe" (
        copy /Y ".\tools\ControlCenter\np05jctl.exe" "%ProgramFiles%\NP05J\np05jctl.exe" >nul 2>&1
        copy /Y ".\tools\ControlCenter\np05jctl.exe" "%ProgramData%\NP05J\np05jctl.exe" >nul 2>&1
        copy /Y ".\tools\ControlCenter\np05jctl.exe" "%SystemRoot%\System32\np05jctl.exe" >nul 2>&1
    )
    if exist ".\tools\ControlCenter\BootShell\Np05jIntSteerBoot.exe" (
        mkdir "%ProgramData%\NP05J\BootShell" >nul 2>&1
        copy /Y ".\tools\ControlCenter\BootShell\*" "%ProgramData%\NP05J\BootShell\" >nul 2>&1
        copy /Y ".\tools\ControlCenter\BootShell\Np05jIntSteerBoot.exe" "%SystemRoot%\System32\Np05jIntSteerBoot.exe" >nul 2>&1
        if exist "%SystemRoot%\System32\Np05jIntSteerBoot.exe" (
            reg add "HKLM\SYSTEM\CurrentControlSet\Control\NP05J\IntSteerBoot" /v SteeringMode /t REG_DWORD /d 4 /f >nul 2>&1
            powershell -NoProfile -ExecutionPolicy Bypass -Command "$k='HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'; $v=@((Get-ItemProperty -Path $k -Name BootExecute -EA SilentlyContinue).BootExecute | Where-Object { $_ -and $_.Trim() -ne '' }); if ($v -notcontains 'autocheck autochk *') { $v=@('autocheck autochk *')+$v }; if ($v -notcontains 'Np05jIntSteerBoot') { $v+='Np05jIntSteerBoot' }; Set-ItemProperty -Path $k -Name BootExecute -Type MultiString -Value ([string[]]$v)" >nul 2>&1
        )
    )
    if exist ".\tools\ControlCenter\Np05jHwDaemon.exe" (
        sc stop Np05jHwDaemon >nul 2>&1
        taskkill /F /IM Np05jHwDaemon.exe >nul 2>&1
        copy /Y ".\tools\ControlCenter\Np05jHwDaemon.exe" "%ProgramFiles%\NP05J\Np05jHwDaemon.exe" >nul 2>&1
        sc query Np05jHwDaemon >nul 2>&1 && (
            sc config Np05jHwDaemon binPath= "\"%ProgramFiles%\NP05J\Np05jHwDaemon.exe\"" type= own obj= LocalSystem start= auto DisplayName= "REDMAGIC Astra (NP05J) Hardware Daemon" >nul 2>&1
        ) || (
            sc create Np05jHwDaemon binPath= "\"%ProgramFiles%\NP05J\Np05jHwDaemon.exe\"" type= own obj= LocalSystem start= auto DisplayName= "REDMAGIC Astra (NP05J) Hardware Daemon" >nul 2>&1
        )
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jHwDaemon" /v DelayedAutostart /t REG_DWORD /d 0 /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jHwDaemon\Parameters" /v GpuPowerTier /t REG_DWORD /d 4 /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jHwDaemon\Parameters" /v GpuTierApplied /t REG_DWORD /d 4 /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jHwDaemon\Parameters" /v GpuDcvsPreset /t REG_DWORD /d 1 /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jHwDaemon\Parameters" /v GpuPolicyCustom /t REG_DWORD /d 0 /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jHwDaemon\Parameters" /v GpuTierMaxSafe /t REG_DWORD /d 4 /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jHwDaemon\Parameters" /v GpuRollbackCount /t REG_DWORD /d 0 /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jHwDaemon\Parameters" /v GpuLastRollbackFaults /t REG_DWORD /d 0 /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jHwDaemon\Parameters" /v GpuAutoRollback /t REG_DWORD /d 1 /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jHwDaemon\Parameters" /v CoolPowerSettingsEnable /t REG_DWORD /d 0 /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jHwDaemon\Parameters" /v DebugLogEnable /t REG_DWORD /d 0 /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jHwDaemon\Parameters" /v PowerLongSlideToShutdown /t REG_DWORD /d 1 /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jHwDaemon\Parameters" /v EnforceSleepButtons /t REG_DWORD /d 1 /f >nul 2>&1
        reg add "HKLM\SYSTEM\CurrentControlSet\Services\Np05jHwDaemon\Parameters" /v Haptics4DEnable /t REG_DWORD /d 0 /f >nul 2>&1
        sc start Np05jHwDaemon >nul 2>&1
    )
    powershell -NoProfile -ExecutionPolicy Bypass -Command "$s=(New-Object -ComObject WScript.Shell).CreateShortcut([Environment]::GetFolderPath('CommonDesktopDirectory')+'\REDMAGIC Astra Control Center.lnk'); $s.TargetPath='powershell.exe'; $s.Arguments='-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File \"'+$env:ProgramData+'\NP05J\Np05jControlCenter.ps1\"'; $s.Save()" >nul 2>&1
)
if exist ".\tools\ControlCenter\Read-Touch-Diag.ps1" (
    powershell -NoProfile -ExecutionPolicy Bypass -File ".\tools\ControlCenter\Read-Touch-Diag.ps1" -Restart
    timeout /t 3 /nobreak >nul
    powershell -NoProfile -ExecutionPolicy Bypass -File ".\tools\ControlCenter\Read-Touch-Diag.ps1"
)

echo [7/7] Installing NP05J Audio Bringup v1.31 (Unattended) + Studio DSP v1.1 + Hexagon V79 QNN HTP v2.28.2...
if exist ".\tools\AudioBringup\Install_Audio_NP05J.ps1" (
    mkdir "%ProgramData%\NP05J\AudioTuning" >nul 2>&1
    if exist ".\tools\AudioBringup\Check_Audio_After_Reboot.cmd" copy /Y ".\tools\AudioBringup\Check_Audio_After_Reboot.cmd" "%ProgramData%\NP05J\AudioTuning\Check_Audio_After_Reboot.cmd" >nul 2>&1
    if exist ".\tools\AudioBringup\Check_Audio_After_Reboot.ps1" copy /Y ".\tools\AudioBringup\Check_Audio_After_Reboot.ps1" "%ProgramData%\NP05J\AudioTuning\Check_Audio_After_Reboot.ps1" >nul 2>&1
    powershell -NoProfile -ExecutionPolicy Bypass -File ".\tools\AudioBringup\Install_Audio_NP05J.ps1" -BaseDir ".\tools\AudioBringup" -NoNotepad
)
if exist ".\tools\AudioStudioDSP\Np05jAudioDspApo.dll" (
    mkdir "%ProgramData%\NP05J\AudioStudioDSP" >nul 2>&1
    copy /Y ".\tools\AudioStudioDSP\*" "%ProgramData%\NP05J\AudioStudioDSP\" >nul 2>&1
)
if exist ".\tools\QnnV79Runtime\runtime\QnnHtp.dll" (
    mkdir "%SystemDrive%\QNN_V79" >nul 2>&1
    copy /Y ".\tools\QnnV79Runtime\runtime\*" "%SystemDrive%\QNN_V79\" >nul 2>&1
    if exist ".\tools\QnnV79Runtime\Test_NPU_V79.ps1" copy /Y ".\tools\QnnV79Runtime\Test_NPU_V79.ps1" "%SystemDrive%\QNN_V79\Test_NPU_V79.ps1" >nul 2>&1
    for %%Q in (libQnnHtpV79Skel.so QnnHtpV79Stub.dll libcdsprpc.dll) do (
        if exist ".\tools\QnnV79Runtime\runtime\%%Q" copy /Y ".\tools\QnnV79Runtime\runtime\%%Q" "%SystemRoot%\System32\%%Q" >nul 2>&1
    )
    for /D %%F in ("%SystemRoot%\System32\DriverStore\FileRepository\qcnspmcdm8480.inf_*") do (
        if exist "%%~F\CDSP" copy /Y ".\tools\QnnV79Runtime\runtime\libQnnHtpV79Skel.so" "%%~F\CDSP\libQnnHtpV79Skel.so" >nul 2>&1
    )
    setx /M ADSP_LIBRARY_PATH "C:\QNN_V79;C:\Windows\System32" >nul 2>&1
    setx /M DSP_LIBRARY_PATH "C:\QNN_V79;C:\Windows\System32" >nul 2>&1
    setx /M QNN_V79_HOME "C:\QNN_V79" >nul 2>&1
    reg add "HKLM\SYSTEM\CurrentControlSet\Enum\ACPI\QCOM0FF0\0\Device Parameters\Mappings\CDSP\Default\181d111fc9132379fe724499e5e46bd283d068c3c1dd2f367ad57ccdf67c0c30" /v Local /t REG_SZ /d "C:\QNN_V79\libQnnHtpV79Skel.so" /f >nul 2>&1
    reg add "HKLM\SYSTEM\CurrentControlSet\Enum\ACPI\QCOM0FF0\0\Device Parameters\Mappings\CDSP\Default\181d111fc9132379fe724499e5e46bd283d068c3c1dd2f367ad57ccdf67c0c30" /v Remote /t REG_SZ /d "\cdsp\libqnnhtpv79skel.so" /f >nul 2>&1
    reg add "HKLM\SYSTEM\CurrentControlSet\Enum\ACPI\QCOM0FF0\0\Device Parameters\Mappings\CDSP\Default\7c7c917564d4bf34618a1292119d2f7636e3fba7fb9e81bd07805398db825127" /v Local /t REG_SZ /d "C:\QNN_V79\libQnnHtpV79Skel.so" /f >nul 2>&1
    reg add "HKLM\SYSTEM\CurrentControlSet\Enum\ACPI\QCOM0FF0\0\Device Parameters\Mappings\CDSP\Default\7c7c917564d4bf34618a1292119d2f7636e3fba7fb9e81bd07805398db825127" /v Remote /t REG_SZ /d "\vendor\lib\rfsa\adsp\libqnnhtpv79skel.so" /f >nul 2>&1
    echo   [OK] Hexagon V79 QNN HTP Runtime v2.28.2 deployed to C:\QNN_V79 + System32!
)

echo.
echo ============================================================================
echo  NP05J SM8750 PRODUCTION SECURE BOOT UPDATE COMPLETE! ^(v2612.17-r53-SB^)
echo  Zero-Debug-Log Production Drivers + WDAC Enforced KMCI ^(NO Test Mode Watermark^)
echo  qcpep8750 v6.8 + ThermalGov v6.5 ^(0-RPM 45.5C, 125ms^) + SMMU v10.28 + HwDaemon v2.13
echo  GPU v32.0.181.56 ^(OLED Wake Fix^) + USB-C Gen2/HostExt v2.0 + ChargeBypass v3.5
echo  qcadcm v0.15 + Amp v2.6 + Touch v3.9 + Haptics v3.4 + Buttons v2.14 + WLAN v40.19
echo  1^) Reboot with Secure Boot UEFI: fastboot boot boot-np05j-s5-prod-v42-sb.img
echo  2^) Verify in PowerShell: Confirm-SecureBootUEFI  ^(expected: True^)
echo  3^) Instant Non-SB fallback: run Rollback_TestMode.cmd + boot-np05j-s5-prod-v41.img
echo ============================================================================
pause
"""

ENABLE_SECUREBOOT_CMD = r"""@echo off
setlocal EnableExtensions
title REDMAGIC Astra ^(NP05J^) - Enable Production Secure Boot Mode ^(NO Test Mode Watermark^)
(NET FILE||(powershell -NoProfile -Command "Start-Process '%~f0' -Verb RunAs" & exit /b))>nul 2>&1
pushd "%~dp0"
echo ============================================================================
echo  NP05J Production Secure Boot Mode Activator ^(v2612.17-r53-SB^)
echo ============================================================================
certutil -addstore -f ROOT ".\components\Devices\NP05J\Signature\DesktopSignature\np05j_testsign.crt" >nul
certutil -addstore -f TrustedPublisher ".\components\Devices\NP05J\Signature\DesktopSignature\np05j_testsign.crt" >nul
certutil -addstore -f TrustedPublisher ".\components\Devices\NP05J\Signature\DesktopSignature\np05j_leaf.crt" >nul
if exist ".\components\Devices\NP05J\Signature\SecureBoot\np05j_pk.crt" (
    certutil -addstore -f ROOT ".\components\Devices\NP05J\Signature\SecureBoot\np05j_pk.crt" >nul
    certutil -addstore -f TrustedPublisher ".\components\Devices\NP05J\Signature\SecureBoot\np05j_pk.crt" >nul
)
if exist ".\components\Devices\NP05J\Signature\SecureBoot\np05j_kek.crt" (
    certutil -addstore -f TrustedPublisher ".\components\Devices\NP05J\Signature\SecureBoot\np05j_kek.crt" >nul
)
mkdir "%SystemRoot%\System32\CodeIntegrity" >nul 2>&1
copy /Y ".\components\Devices\NP05J\Signature\SecureBoot\Np05jSiPolicy.p7b" "%SystemRoot%\System32\CodeIntegrity\SiPolicy.p7b" >nul 2>&1
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$src=(Resolve-Path '.\components\Devices\NP05J\Signature\SecureBoot\Np05jSiPolicy.p7b').Path;" ^
  "$drv=''; foreach ($l in @('S','T','U','V','W','Y','Z')) { if (-not (Test-Path ($l+':\'))) { $drv=$l+':'; break } };" ^
  "if ($drv) { & mountvol $drv /S >$null 2>&1; if (Test-Path ($drv+'\EFI\Microsoft\Boot')) { Copy-Item -LiteralPath $src -Destination ($drv+'\EFI\Microsoft\Boot\SiPolicy.p7b') -Force; Write-Host ('[OK] Deployed Np05jSiPolicy.p7b -> ' + $drv + '\EFI\Microsoft\Boot\SiPolicy.p7b') -ForegroundColor Green }; & mountvol $drv /D >$null 2>&1 }"
for %%I in ({current} {default}) do (
    bcdedit /deletevalue %%I testsigning >nul 2>&1
    bcdedit /deletevalue %%I nointegritychecks >nul 2>&1
    bcdedit /deletevalue %%I flightsigning >nul 2>&1
    bcdedit /deletevalue %%I debug >nul 2>&1
    bcdedit /deletevalue %%I bootdebug >nul 2>&1
    bcdedit /set %%I hypervisorlaunchtype off >nul 2>&1
)
bcdedit /deletevalue {bootmgr} bootdebug >nul 2>&1
bcdedit /deletevalue {bootmgr} testsigning >nul 2>&1
bcdedit /deletevalue {bootmgr} nointegritychecks >nul 2>&1
echo [DONE] Production Secure Boot armed! Reboot with: fastboot boot boot-np05j-s5-prod-v42-sb.img
pause
"""

ROLLBACK_TESTMODE_CMD = r"""@echo off
setlocal EnableExtensions
title REDMAGIC Astra ^(NP05J^) - Rollback to Non-SB TestSigning Mode
(NET FILE||(powershell -NoProfile -Command "Start-Process '%~f0' -Verb RunAs" & exit /b))>nul 2>&1
pushd "%~dp0"
echo ============================================================================
echo  NP05J Rollback to Non-SB TestSigning Mode ^(for boot-np05j-s5-prod-v41.img^)
echo ============================================================================
del /F /Q "%SystemRoot%\System32\CodeIntegrity\SiPolicy.p7b" >nul 2>&1
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$drv=''; foreach ($l in @('S','T','U','V','W','Y','Z')) { if (-not (Test-Path ($l+':\'))) { $drv=$l+':'; break } };" ^
  "if ($drv) { & mountvol $drv /S >$null 2>&1; Remove-Item -LiteralPath ($drv+'\EFI\Microsoft\Boot\SiPolicy.p7b') -Force -ErrorAction SilentlyContinue; & mountvol $drv /D >$null 2>&1 }"
bcdedit /set testsigning on >nul 2>&1
bcdedit /set nointegritychecks on >nul 2>&1
bcdedit /set hypervisorlaunchtype off >nul 2>&1
echo [DONE] Rolled back to TestSigning mode! Reboot with: fastboot boot boot-np05j-s5-prod-v41.img
pause
"""

UNLOCK_OFFLINE_HIVE_ACL_PS1 = r"""param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$SubKeys,
    [string]$ListFile = ""
)

$ErrorActionPreference = 'SilentlyContinue'
$csharpSrc = @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

public static class Np05jOfflineRegUnlock
{
    private const uint TOKEN_ADJUST_PRIVILEGES = 0x0020;
    private const uint TOKEN_QUERY = 0x0008;
    private const uint SE_PRIVILEGE_ENABLED = 0x00000002;

    private static readonly IntPtr HKEY_LOCAL_MACHINE = new IntPtr(unchecked((int)0x80000002));
    private const int KEY_QUERY_VALUE = 0x0001;
    private const int KEY_READ = 0x00020019;
    private const int WRITE_DAC = 0x00040000;
    private const int WRITE_OWNER = 0x00080000;
    private const int REG_OPTION_BACKUP_RESTORE = 0x00000004;
    private const int ERROR_FILE_NOT_FOUND = 2;
    private const int ERROR_PATH_NOT_FOUND = 3;

    [StructLayout(LayoutKind.Sequential)]
    private struct LUID
    {
        public uint LowPart;
        public int HighPart;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TOKEN_PRIVILEGES
    {
        public uint PrivilegeCount;
        public LUID Luid;
        public uint Attributes;
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool LookupPrivilegeValue(string lpSystemName, string lpName, out LUID lpLuid);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool AdjustTokenPrivileges(
        IntPtr TokenHandle,
        bool DisableAllPrivileges,
        ref TOKEN_PRIVILEGES NewState,
        uint BufferLength,
        IntPtr PreviousState,
        IntPtr ReturnLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int RegOpenKeyExW(
        IntPtr hKey,
        string lpSubKey,
        uint ulOptions,
        int samDesired,
        out SafeRegistryHandle phkResult);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int RegCreateKeyExW(
        IntPtr hKey,
        string lpSubKey,
        int Reserved,
        string lpClass,
        int dwOptions,
        int samDesired,
        IntPtr lpSecurityAttributes,
        out SafeRegistryHandle phkResult,
        out int lpdwDisposition);

    public static void EnablePrivileges()
    {
        IntPtr hToken = IntPtr.Zero;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out hToken))
        {
            return;
        }
        try
        {
            string[] privs = new string[] {
                "SeTakeOwnershipPrivilege",
                "SeBackupPrivilege",
                "SeRestorePrivilege"
            };
            for (int i = 0; i < privs.Length; i++)
            {
                LUID luid;
                if (LookupPrivilegeValue(null, privs[i], out luid))
                {
                    TOKEN_PRIVILEGES tp = new TOKEN_PRIVILEGES();
                    tp.PrivilegeCount = 1;
                    tp.Luid = luid;
                    tp.Attributes = SE_PRIVILEGE_ENABLED;
                    AdjustTokenPrivileges(hToken, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
                }
            }
        }
        finally
        {
            if (hToken != IntPtr.Zero)
            {
                CloseHandle(hToken);
            }
        }
    }

    private static bool KeyExists(string subKey)
    {
        SafeRegistryHandle hProbe = null;
        int rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, subKey, 0, KEY_QUERY_VALUE, out hProbe);
        if (hProbe != null)
        {
            hProbe.Dispose();
        }
        if (rc == ERROR_FILE_NOT_FOUND || rc == ERROR_PATH_NOT_FOUND)
        {
            return false;
        }
        return true;
    }

    private static SafeRegistryHandle OpenKeyForSecurity(string subKey, SecurityIdentifier admSid)
    {
        SafeRegistryHandle sh = null;
        int disp = 0;
        int rc = RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            subKey,
            0,
            null,
            REG_OPTION_BACKUP_RESTORE,
            KEY_READ | WRITE_DAC | WRITE_OWNER,
            IntPtr.Zero,
            out sh,
            out disp);
        if (rc == 0 && sh != null && !sh.IsInvalid)
        {
            return sh;
        }
        if (sh != null)
        {
            sh.Dispose();
            sh = null;
        }

        rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, subKey, 0, KEY_READ | WRITE_DAC | WRITE_OWNER, out sh);
        if (rc == 0 && sh != null && !sh.IsInvalid)
        {
            return sh;
        }
        if (sh != null)
        {
            sh.Dispose();
            sh = null;
        }

        SafeRegistryHandle shOwner = null;
        rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, subKey, 0, WRITE_OWNER | KEY_QUERY_VALUE, out shOwner);
        if (rc == 0 && shOwner != null && !shOwner.IsInvalid)
        {
            try
            {
                using (RegistryKey rkOwner = RegistryKey.FromHandle(shOwner))
                {
                    RegistrySecurity ownerSec = new RegistrySecurity();
                    ownerSec.SetOwner(admSid);
                    rkOwner.SetAccessControl(ownerSec);
                }
            }
            catch
            {
            }
            finally
            {
                if (!shOwner.IsClosed)
                {
                    shOwner.Dispose();
                }
            }
            rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, subKey, 0, KEY_READ | WRITE_DAC, out sh);
            if (rc == 0 && sh != null && !sh.IsInvalid)
            {
                return sh;
            }
            if (sh != null)
            {
                sh.Dispose();
                sh = null;
            }
        }
        else if (shOwner != null)
        {
            shOwner.Dispose();
        }
        return null;
    }

    private static void GrantAccessOnKey(RegistryKey rk, SecurityIdentifier sysSid, SecurityIdentifier admSid, bool takeOwnerFirst)
    {
        if (takeOwnerFirst)
        {
            RegistrySecurity ownerSec = new RegistrySecurity();
            ownerSec.SetOwner(admSid);
            rk.SetAccessControl(ownerSec);
        }
        RegistrySecurity rs = rk.GetAccessControl(AccessControlSections.Access);
        AuthorizationRuleCollection rules = rs.GetAccessRules(true, false, typeof(SecurityIdentifier));
        foreach (RegistryAccessRule rule in rules)
        {
            if (rule.AccessControlType == AccessControlType.Deny)
            {
                IdentityReference ir = rule.IdentityReference;
                if (sysSid.Equals(ir) || admSid.Equals(ir))
                {
                    rs.RemoveAccessRuleSpecific(rule);
                }
            }
        }
        RegistryAccessRule allowSys = new RegistryAccessRule(
            sysSid,
            RegistryRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow);
        RegistryAccessRule allowAdm = new RegistryAccessRule(
            admSid,
            RegistryRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow);
        rs.AddAccessRule(allowSys);
        rs.AddAccessRule(allowAdm);
        rk.SetAccessControl(rs);
    }

    public static void UnlockTree(string[] rootEntries, int maxDepth)
    {
        if (rootEntries == null || rootEntries.Length == 0)
        {
            return;
        }
        EnablePrivileges();
        SecurityIdentifier sysSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        SecurityIdentifier admSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        HashSet<string> visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        Stack<KeyValuePair<string, int>> stack = new Stack<KeyValuePair<string, int>>();

        for (int i = 0; i < rootEntries.Length; i++)
        {
            if (string.IsNullOrEmpty(rootEntries[i]))
            {
                continue;
            }
            string raw = rootEntries[i].Trim();
            if (raw.Length == 0 || raw.StartsWith("#"))
            {
                continue;
            }
            int initDepth = 0;
            if (raw.StartsWith("="))
            {
                raw = raw.Substring(1).Trim();
                initDepth = maxDepth;
            }
            raw = raw.TrimEnd('\\');
            if (raw.Length > 0 && visited.Add(raw))
            {
                stack.Push(new KeyValuePair<string, int>(raw, initDepth));
            }
        }

        while (stack.Count > 0)
        {
            KeyValuePair<string, int> item = stack.Pop();
            string cur = item.Key;
            int depth = item.Value;
            if (!KeyExists(cur))
            {
                continue;
            }

            SafeRegistryHandle sh = OpenKeyForSecurity(cur, admSid);
            if (sh == null)
            {
                continue;
            }

            string[] childNames = null;
            try
            {
                using (RegistryKey rk = RegistryKey.FromHandle(sh))
                {
                    try
                    {
                        GrantAccessOnKey(rk, sysSid, admSid, false);
                    }
                    catch
                    {
                        try
                        {
                            GrantAccessOnKey(rk, sysSid, admSid, true);
                        }
                        catch
                        {
                        }
                    }

                    if (depth < maxDepth)
                    {
                        try
                        {
                            childNames = rk.GetSubKeyNames();
                        }
                        catch
                        {
                            childNames = null;
                        }
                    }
                }
            }
            finally
            {
                if (!sh.IsClosed)
                {
                    sh.Dispose();
                }
            }

            if (childNames != null)
            {
                for (int i = 0; i < childNames.Length; i++)
                {
                    string child = cur + "\\" + childNames[i];
                    if (visited.Add(child))
                    {
                        stack.Push(new KeyValuePair<string, int>(child, depth + 1));
                    }
                }
            }
        }
    }
}
'@

if (-not ([System.Management.Automation.PSTypeName]'Np05jOfflineRegUnlock').Type) {
    Add-Type -TypeDefinition $csharpSrc -Language CSharp
}

$allKeys = New-Object 'System.Collections.Generic.List[string]'
if ($SubKeys -ne $null) {
    foreach ($k in $SubKeys) {
        if (-not [string]::IsNullOrWhiteSpace($k)) {
            $allKeys.Add($k)
        }
    }
}
if ((-not [string]::IsNullOrWhiteSpace($ListFile)) -and (Test-Path -LiteralPath $ListFile)) {
    $lines = [System.IO.File]::ReadAllLines($ListFile)
    foreach ($ln in $lines) {
        if (-not [string]::IsNullOrWhiteSpace($ln)) {
            $allKeys.Add($ln)
        }
    }
}

if ($allKeys.Count -gt 0) {
    [Np05jOfflineRegUnlock]::UnlockTree($allKeys.ToArray(), 24)
}
exit 0
"""

WATCH_SYSTEM_TASK_PS1 = r"""param(
    [string]$LogPath,
    [string]$StartPath,
    [string]$DonePath,
    [string]$TaskName,
    [int]$TimeoutSec = 1800,
    [int]$StartGraceSec = 15
)

$script:offset = [long]0

function Drain-Log {
    if ([string]::IsNullOrWhiteSpace($LogPath) -or (-not (Test-Path -LiteralPath $LogPath))) {
        return
    }
    $fs = $null
    try {
        $fs = [System.IO.File]::Open(
            $LogPath,
            [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::Read,
            [System.IO.FileShare]::ReadWrite
        )
        if ($fs.Length -gt $script:offset) {
            [void]$fs.Seek($script:offset, [System.IO.SeekOrigin]::Begin)
            $remaining = $fs.Length - $script:offset
            while ($remaining -gt 0) {
                $chunk = if ($remaining -gt 65536) { 65536 } else { [int]$remaining }
                $buf = New-Object byte[] $chunk
                $n = $fs.Read($buf, 0, $chunk)
                if ($n -le 0) {
                    break
                }
                $script:offset += $n
                $remaining -= $n
                $text = [Console]::OutputEncoding.GetString($buf, 0, $n)
                [Console]::Out.Write($text)
            }
        }
    } catch {
    } finally {
        if ($fs -ne $null) {
            $fs.Dispose()
        }
    }
}

function Test-TaskRunning {
    param([string]$Name)
    try {
        $t = Get-ScheduledTask -TaskName $Name -ErrorAction Stop
        if ($t.State.ToString() -eq 'Running') {
            return $true
        }
        return $false
    } catch {
        try {
            $out = & schtasks.exe /query /tn $Name /fo LIST 2>$null
            if ($LASTEXITCODE -eq 0 -and ($out -ne $null)) {
                if ($out | Where-Object { $_ -match ':\s*Running\b' }) {
                    return $true
                }
                if ($out | Where-Object { $_ -match ':\s*Ready\b' }) {
                    return $false
                }
            }
        } catch {
        }
    }
    return $null
}

$sw = [System.Diagnostics.Stopwatch]::StartNew()
$lastStateCheckMs = [long]0
$notRunningCount = 0

while ($sw.Elapsed.TotalSeconds -lt $TimeoutSec) {
    Drain-Log
    if (Test-Path -LiteralPath $DonePath) {
        Start-Sleep -Milliseconds 250
        Drain-Log
        exit 0
    }

    $elapsedSec = $sw.Elapsed.TotalSeconds
    $started = Test-Path -LiteralPath $StartPath

    if ((-not $started) -and ($elapsedSec -ge $StartGraceSec)) {
        $lastRes = 'unknown'
        try {
            $info = Get-ScheduledTaskInfo -TaskName $TaskName -ErrorAction Stop
            $lastRes = ('0x{0:X8}' -f ([uint32]$info.LastTaskResult))
        } catch {
        }
        Write-Host ("[WARN] SYSTEM task did not start within {0}s (LastTaskResult={1}); falling back to Administrator + BACKUP_RESTORE ACL unlock..." -f $StartGraceSec, $lastRes)
        Drain-Log
        exit 99
    }

    if ($started -and (($sw.ElapsedMilliseconds - $lastStateCheckMs) -ge 2000)) {
        $lastStateCheckMs = $sw.ElapsedMilliseconds
        if (Test-Path -LiteralPath $DonePath) {
            Start-Sleep -Milliseconds 250
            Drain-Log
            exit 0
        }
        $running = Test-TaskRunning -Name $TaskName
        if ($running -eq $false) {
            if (-not (Test-Path -LiteralPath $DonePath)) {
                $notRunningCount += 1
                if ($notRunningCount -ge 3) {
                    Drain-Log
                    if (Test-Path -LiteralPath $DonePath) {
                        exit 0
                    }
                    Write-Host "[WARN] SYSTEM task exited before writing completion marker."
                    exit 98
                }
            }
        } else {
            $notRunningCount = 0
        }
    }

    Start-Sleep -Milliseconds 400
}

Drain-Log
Write-Host ("[WARN] SYSTEM elevation timed out after {0} minutes; displaying partial log..." -f [int]($TimeoutSec / 60))
exit 97
"""

OFFLINE_UPDATER_CMD = r"""@echo off
setlocal EnableExtensions
title REDMAGIC Astra ^(NP05J / SM8750^) - Offline Driver Pack Updater v2612.17-r51 ^(Thermal/Power Opt: PSCI C4 + DynDDR + GPU ICG/PEP1 + OLED Wake v32.0.181.56^)
reg query "HKU\S-1-5-19" >nul 2>&1 || (
    echo [ERROR] Please right-click OfflineUpdater.cmd and choose "Run as administrator" ^(or run inside WinPE^).
    pause
    exit /b 1
)
pushd "%~dp0"

set "AS_SYSTEM=0"
set "DrivePath="
if /I "%~1"=="--as-system" (
    set "AS_SYSTEM=1"
    if not "%~2"=="" set "DrivePath=%~2"
) else (
    if not "%~1"=="" set "DrivePath=%~1"
    if /I "%~2"=="--as-system" set "AS_SYSTEM=1"
)
if defined DrivePath goto normalize_drive

for %%D in (C D E F G H I J K L M N O P Q R S T U V W Y Z) do (
    if not defined DrivePath (
        if /I not "%%D:"=="%SystemDrive%" (
            if exist "%%D:\Windows\System32\config\SYSTEM" if exist "%%D:\Windows\System32\ntoskrnl.exe" (
                vol %%D: 2>nul | findstr /I "WINNP05J WINASTRA MainOS" >nul 2>&1 && set "DrivePath=%%D:"
            )
        )
    )
)
if not defined DrivePath (
    for %%D in (C D E F G H I J K L M N O P Q R S T U V W Y Z) do (
        if not defined DrivePath (
            if /I not "%%D:"=="%SystemDrive%" (
                if exist "%%D:\Windows\System32\config\SYSTEM" if exist "%%D:\Windows\System32\ntoskrnl.exe" (
                    set "DrivePath=%%D:"
                )
            )
        )
    )
)
if defined DrivePath goto normalize_drive

echo Automatic NP05J offline Windows partition detection failed! Enter Drive Letter manually.
:sdisk
set /P DrivePath=Enter Drive letter of offline NP05J Windows partition ^(e.g. W:^): 
if "%DrivePath%"=="" goto sdisk

:normalize_drive
if "%DrivePath:~-1%"=="\" set "DrivePath=%DrivePath:~0,-1%"
if not "%DrivePath:~1,1%"==":" set "DrivePath=%DrivePath%:"

:verify_drive
if /I "%DrivePath%"=="%SystemDrive%" (
    echo [ERROR] Refusing to run OfflineUpdater against active OS volume %SystemDrive%!
    echo         Use OnlineUpdater.cmd on live Windows, or boot into WinPE / mount offline disk as another letter.
    if not "%AS_SYSTEM%"=="1" pause
    exit /b 1
)
if not exist "%DrivePath%\Windows\System32\config\SYSTEM" (
    echo [ERROR] Selected Disk "%DrivePath%" does not contain a valid offline Windows installation!
    if not "%AS_SYSTEM%"=="1" pause
    exit /b 1
)

if "%AS_SYSTEM%"=="1" goto after_sys_elev
whoami /user 2>nul | find /I "S-1-5-18" >nul 2>&1
if not errorlevel 1 goto after_sys_elev
set "SCRIPT_DRV=%~d0"
if "%SCRIPT_DRV:~0,2%"=="\\" goto after_sys_elev
where schtasks.exe >nul 2>&1
if errorlevel 1 goto after_sys_elev
sc query Schedule 2>nul | find /I "RUNNING" >nul 2>&1
if errorlevel 1 (
    echo [INFO] Task Scheduler service is not running ^(WinPE or stripped host^); continuing directly...
    goto after_sys_elev
)

echo [ELEV] Re-launching OfflineUpdater as NT AUTHORITY\SYSTEM ^(S-1-5-18^) for full offline hive ^& TrustedInstaller ACL access...
set "SYSLOG=%SystemRoot%\Temp\np05j_offline_sys.log"
set "SYSDONE=%SystemRoot%\Temp\np05j_offline_sys.done"
set "SYSSTART=%SystemRoot%\Temp\np05j_offline_sys.start"
set "SYSRUN=%SystemRoot%\Temp\np05j_offline_sys.cmd"
set "SYSXML=%SystemRoot%\Temp\np05j_offline_sys.xml"
del /F /Q "%SYSLOG%" "%SYSDONE%" "%SYSSTART%" "%SYSRUN%" "%SYSXML%" >nul 2>&1

set "NP05J_CP="
for /f "tokens=2 delims=:" %%P in ('chcp 2^>nul') do for %%Q in (%%P) do set "NP05J_CP=%%Q"
if defined NP05J_CP set "NP05J_CP=%NP05J_CP:.=%"
if defined NP05J_CP echo %NP05J_CP%| findstr /R "^[0-9][0-9]*$" >nul 2>&1 || set "NP05J_CP="

>"%SYSRUN%" echo @echo off
>>"%SYSRUN%" echo ^>"%SYSSTART%" echo 1
if defined NP05J_CP >>"%SYSRUN%" echo chcp %NP05J_CP% ^>nul 2^>^&1
>>"%SYSRUN%" echo if exist "%~f0" goto _np05j_run
>>"%SYSRUN%" echo ^>"%SYSLOG%" echo [WARN] SYSTEM session cannot access "%~f0"; falling back to Administrator...
>>"%SYSRUN%" echo ^>"%SYSDONE%" echo 99
>>"%SYSRUN%" echo exit /b 99
>>"%SYSRUN%" echo :_np05j_run
>>"%SYSRUN%" echo cd /d "%~dp0"
>>"%SYSRUN%" echo call "%~f0" %DrivePath% --as-system ^>"%SYSLOG%" 2^>^&1
>>"%SYSRUN%" echo set "NP05J_RC=%%ERRORLEVEL%%"
>>"%SYSRUN%" echo ^>"%SYSDONE%" echo %%NP05J_RC%%

>"%SYSXML%" echo ^<?xml version="1.0" encoding="UTF-8"?^>
>>"%SYSXML%" echo ^<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"^>
>>"%SYSXML%" echo   ^<Principals^>
>>"%SYSXML%" echo     ^<Principal id="Author"^>
>>"%SYSXML%" echo       ^<UserId^>S-1-5-18^</UserId^>
>>"%SYSXML%" echo       ^<RunLevel^>HighestAvailable^</RunLevel^>
>>"%SYSXML%" echo     ^</Principal^>
>>"%SYSXML%" echo   ^</Principals^>
>>"%SYSXML%" echo   ^<Settings^>
>>"%SYSXML%" echo     ^<MultipleInstancesPolicy^>IgnoreNew^</MultipleInstancesPolicy^>
>>"%SYSXML%" echo     ^<DisallowStartIfOnBatteries^>false^</DisallowStartIfOnBatteries^>
>>"%SYSXML%" echo     ^<StopIfGoingOnBatteries^>false^</StopIfGoingOnBatteries^>
>>"%SYSXML%" echo     ^<AllowHardTerminate^>true^</AllowHardTerminate^>
>>"%SYSXML%" echo     ^<StartWhenAvailable^>false^</StartWhenAvailable^>
>>"%SYSXML%" echo     ^<RunOnlyIfNetworkAvailable^>false^</RunOnlyIfNetworkAvailable^>
>>"%SYSXML%" echo     ^<IdleSettings^>
>>"%SYSXML%" echo       ^<StopOnIdleEnd^>false^</StopOnIdleEnd^>
>>"%SYSXML%" echo       ^<RestartOnIdle^>false^</RestartOnIdle^>
>>"%SYSXML%" echo     ^</IdleSettings^>
>>"%SYSXML%" echo     ^<AllowStartOnDemand^>true^</AllowStartOnDemand^>
>>"%SYSXML%" echo     ^<Enabled^>true^</Enabled^>
>>"%SYSXML%" echo     ^<Hidden^>false^</Hidden^>
>>"%SYSXML%" echo     ^<RunOnlyIfIdle^>false^</RunOnlyIfIdle^>
>>"%SYSXML%" echo     ^<WakeToRun^>false^</WakeToRun^>
>>"%SYSXML%" echo     ^<ExecutionTimeLimit^>PT1H^</ExecutionTimeLimit^>
>>"%SYSXML%" echo     ^<Priority^>5^</Priority^>
>>"%SYSXML%" echo   ^</Settings^>
>>"%SYSXML%" echo   ^<Actions Context="Author"^>
>>"%SYSXML%" echo     ^<Exec^>
>>"%SYSXML%" echo       ^<Command^>cmd.exe^</Command^>
>>"%SYSXML%" echo       ^<Arguments^>/d /c "%SYSRUN%"^</Arguments^>
>>"%SYSXML%" echo     ^</Exec^>
>>"%SYSXML%" echo   ^</Actions^>
>>"%SYSXML%" echo ^</Task^>

schtasks /create /tn "NP05J_OfflineSysElev" /xml "%SYSXML%" /f >nul 2>&1
if errorlevel 1 (
    schtasks /create /tn "NP05J_OfflineSysElev" /tr "cmd.exe /d /c \"%SYSRUN%\"" /sc ONCE /st 00:00 /ru SYSTEM /rl HIGHEST /f >nul 2>&1
    if errorlevel 1 (
        echo [WARN] Could not register SYSTEM elevation task; continuing as Administrator with BACKUP_RESTORE ACL unlock...
        del /F /Q "%SYSLOG%" "%SYSDONE%" "%SYSSTART%" "%SYSRUN%" "%SYSXML%" >nul 2>&1
        goto after_sys_elev
    )
    where powershell.exe >nul 2>&1 && powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "try { Set-ScheduledTask -TaskName 'NP05J_OfflineSysElev' -Settings (New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries) | Out-Null } catch {}" >nul 2>&1
)
schtasks /run /tn "NP05J_OfflineSysElev" >nul 2>&1
if errorlevel 1 (
    echo [WARN] Could not start SYSTEM elevation task; continuing as Administrator with BACKUP_RESTORE ACL unlock...
    schtasks /delete /tn "NP05J_OfflineSysElev" /f >nul 2>&1
    del /F /Q "%SYSLOG%" "%SYSDONE%" "%SYSSTART%" "%SYSRUN%" "%SYSXML%" >nul 2>&1
    goto after_sys_elev
)
echo [ELEV] Running offline deployment under SYSTEM on %DrivePath% ^(please wait 1-5 minutes^)...
set "SYS_STREAMED=0"
set "WATCH_RC=0"
set "USE_PS_WATCH=0"
set "PS_WATCH=.\components\Devices\NP05J\Setup\DesktopSetup\OfflineReg\Watch-SystemTask.ps1"
if exist "%PS_WATCH%" (
    where powershell.exe >nul 2>&1 && set "USE_PS_WATCH=1"
)
if not "%USE_PS_WATCH%"=="1" goto wait_sys_cmd
set "SYS_STREAMED=1"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%PS_WATCH%" -LogPath "%SYSLOG%" -StartPath "%SYSSTART%" -DonePath "%SYSDONE%" -TaskName "NP05J_OfflineSysElev"
set "WATCH_RC=%ERRORLEVEL%"
goto sys_wait_finished

:wait_sys_cmd
set /a SYS_WAIT=0
set /a SYS_DEAD=0
:wait_sys_loop
if exist "%SYSDONE%" goto sys_wait_finished
set /a SYS_WAIT+=1
if exist "%SYSSTART%" goto wait_sys_started
if %SYS_WAIT% LSS 8 goto wait_sys_sleep
echo [WARN] SYSTEM task did not start within 16 seconds; falling back to Administrator...
set "WATCH_RC=99"
goto sys_wait_finished

:wait_sys_started
schtasks /query /tn "NP05J_OfflineSysElev" /fo LIST 2>nul | find /I "Ready" >nul 2>&1
if errorlevel 1 (
    set /a SYS_DEAD=0
    goto wait_sys_sleep
)
set /a SYS_DEAD+=1
if %SYS_DEAD% LSS 3 goto wait_sys_sleep
echo [WARN] SYSTEM task stopped before writing completion marker.
set "WATCH_RC=98"
goto sys_wait_finished

:wait_sys_sleep
if %SYS_WAIT% GEQ 900 (
    echo [WARN] SYSTEM elevation timed out after 30 minutes; displaying partial log...
    set "WATCH_RC=97"
    goto sys_wait_finished
)
ping -n 3 127.0.0.1 >nul 2>&1
goto wait_sys_loop

:sys_wait_finished
schtasks /delete /tn "NP05J_OfflineSysElev" /f >nul 2>&1
if "%WATCH_RC%"=="99" (
    del /F /Q "%SYSLOG%" "%SYSDONE%" "%SYSSTART%" "%SYSRUN%" "%SYSXML%" >nul 2>&1
    goto after_sys_elev
)
set "SYS_RC=0"
if exist "%SYSDONE%" (
    set /p SYS_RC=<"%SYSDONE%"
) else if not "%WATCH_RC%"=="0" (
    set "SYS_RC=%WATCH_RC%"
)
if "%SYS_RC%"=="99" (
    del /F /Q "%SYSLOG%" "%SYSDONE%" "%SYSSTART%" "%SYSRUN%" "%SYSXML%" >nul 2>&1
    goto after_sys_elev
)
if not "%SYS_STREAMED%"=="1" if exist "%SYSLOG%" type "%SYSLOG%"
del /F /Q "%SYSLOG%" "%SYSDONE%" "%SYSSTART%" "%SYSRUN%" "%SYSXML%" >nul 2>&1
echo.
pause
exit /b %SYS_RC%

:after_sys_elev
echo ============================================================================
echo  REDMAGIC Astra ^(NP05J / Qualcomm SM8750^) Desktop Driver Pack v2612.17-r51
echo  Target Offline Windows Volume: %DrivePath% ^(Host SystemDrive: %SystemDrive%^)
echo  Thermal/Power Opt: PSCI C4 Retention ^| DynDDR RPMh ^| GPU ICG/PEP1 ^| Balanced 85/80 DC
echo  v39 USB-C 3.2 Gen 2 + Code 43 Fix: Np05jUsbFnFilter v2.0 ^| Np05jUsbHostExt v2.0
echo  OLED Wake Fix: GPU 32.0.181.56 ^(P8g/P8h/P8i/P8e/P8f2 0x111110/P8a DBV^) ^| SMMU v10.27 ^| WLAN v40.19
echo  v38 Shutdown/0x9F + 50W PPS Charge: qcadcm v0.15 ^| Amp v2.6 ^| Bypass v3.5 ^| ThermalGov v6.4
echo  qcpep8750 v6.7 ^(20ms UFS Drain, PSCI Off^) ^| Touch v3.9 ^| RgbLed v2.24
echo  PowerManaged=False Audit: Haptics v3.4 ^| Buttons v2.14 ^| MicroPump/FmTag v1.2 ^| Subsys v70.13
echo ============================================================================
echo.

echo [1/5] Injecting EL1 SMMU-500 v10.27, GPU v32.0.181.56, Native Cutover v6.7, USB-C Gen2/HostExt v2.0, QNN V79...
for %%F in (
    "%DrivePath%\Windows\System32\drivers\np05j_smmu500.sys"
    "%DrivePath%\Windows\System32\drivers\Panel_zte_himax_hx8874_9p06_dsc_cmd.xml"
    "%DrivePath%\Windows\System32\drivers\qcpmicglink8480_v20_12.sys"
    "%DrivePath%\Windows\System32\drivers\qcpmicglink8480_v20_11.sys"
    "%DrivePath%\Windows\System32\drivers\qcpmicglink8480_v20_10.sys"
    "%DrivePath%\Windows\System32\drivers\qcpmicglink8480_v20_9.sys"
    "%DrivePath%\Windows\System32\libQnnHtpV79Skel.so"
    "%DrivePath%\Windows\System32\QnnHtpV79Stub.dll"
    "%DrivePath%\Windows\System32\libcdsprpc.dll"
    "%DrivePath%\Windows\System32\np05jctl.exe"
    "%DrivePath%\Windows\System32\Np05jIntSteerBoot.exe"
) do call :UnlockPath %%F
copy /Y ".\components\QC8750\Drivers\SOC\IOMMU\np05j_smmu500.sys" "%DrivePath%\Windows\System32\drivers\np05j_smmu500.sys" >nul
copy /Y ".\components\Devices\NP05J\Drivers\IOMMU\Panel_zte_himax_hx8874_9p06_dsc_cmd.xml" "%DrivePath%\Windows\System32\drivers\Panel_zte_himax_hx8874_9p06_dsc_cmd.xml" >nul
mkdir "%DrivePath%\Windows\System32\drivers\np05j_adsp" >nul 2>&1
for %%A in (libtfadsp_rx.so libtfadsp_tx.so) do (
    if exist ".\components\QC8750\Drivers\Subsystems\ADSPExt\ADSP\%%A" (
        call :UnlockPath "%DrivePath%\Windows\System32\drivers\np05j_adsp\%%A"
        copy /Y ".\components\QC8750\Drivers\Subsystems\ADSPExt\ADSP\%%A" "%DrivePath%\Windows\System32\drivers\np05j_adsp\%%A" >nul
    )
)
if exist ".\components\QC8750\Drivers\Sensors\Config\sns_reg_config" (
    for %%R in (
        "%DrivePath%\Windows\System32\Drivers\DriverData\Qualcomm\fastRPC"
        "%DrivePath%\Windows\System32\DriverData\Qualcomm\fastRPC"
        "%DrivePath%\DriverData\Qualcomm\fastRPC"
        "%DrivePath%\vendor\etc\sensors"
        "%DrivePath%\sys\devices\soc0"
    ) do (
        if exist %%R icacls %%R /remove:d "*S-1-5-19" /remove:d "*S-1-5-32-545" /T /Q >nul 2>&1
    )
    for %%P in (
        "%DrivePath%\Windows\System32\Drivers\DriverData\Qualcomm\fastRPC\persist\sensors\registry"
        "%DrivePath%\Windows\System32\DriverData\Qualcomm\fastRPC\persist\sensors\registry"
        "%DrivePath%\DriverData\Qualcomm\fastRPC\persist\sensors\registry"
    ) do (
        if exist %%P takeown /F %%P /R /A /D Y >nul 2>&1
        if exist %%P icacls %%P /grant "*S-1-5-32-544:(OI)(CI)F" /T /Q >nul 2>&1
        if exist %%P rd /S /Q %%P >nul 2>&1
    )
    mkdir "%DrivePath%\Windows\System32\Drivers\DriverData\Qualcomm\fastRPC\vendor\etc\sensors\config" >nul 2>&1
    mkdir "%DrivePath%\Windows\System32\Drivers\DriverData\Qualcomm\fastRPC\persist\sensors\registry\registry" >nul 2>&1
    mkdir "%DrivePath%\Windows\System32\Drivers\DriverData\Qualcomm\fastRPC\sys\devices\soc0" >nul 2>&1
    mkdir "%DrivePath%\DriverData\Qualcomm\fastRPC\vendor\etc\sensors\config" >nul 2>&1
    mkdir "%DrivePath%\DriverData\Qualcomm\fastRPC\persist\sensors\registry\registry" >nul 2>&1
    mkdir "%DrivePath%\DriverData\Qualcomm\fastRPC\sys\devices\soc0" >nul 2>&1
    mkdir "%DrivePath%\vendor\etc\sensors\config" >nul 2>&1
    mkdir "%DrivePath%\sys\devices\soc0" >nul 2>&1
    del /F /Q "%DrivePath%\Windows\System32\Drivers\DriverData\Qualcomm\fastRPC\vendor\etc\sensors\config\8480_*.json" >nul 2>&1
    del /F /Q "%DrivePath%\Windows\System32\DriverData\Qualcomm\fastRPC\vendor\etc\sensors\config\8480_*.json" >nul 2>&1
    del /F /Q "%DrivePath%\DriverData\Qualcomm\fastRPC\vendor\etc\sensors\config\8480_*.json" >nul 2>&1
    del /F /Q "%DrivePath%\vendor\etc\sensors\config\8480_*.json" >nul 2>&1
    copy /Y ".\components\QC8750\Drivers\Sensors\Config\sns_reg_config" "%DrivePath%\Windows\System32\Drivers\DriverData\Qualcomm\fastRPC\vendor\etc\sensors\sns_reg_config" >nul 2>&1
    copy /Y ".\components\QC8750\Drivers\Sensors\Config\json.lst" "%DrivePath%\Windows\System32\Drivers\DriverData\Qualcomm\fastRPC\vendor\etc\sensors\config\json.lst" >nul 2>&1
    copy /Y ".\components\QC8750\Drivers\Sensors\Config\*.json" "%DrivePath%\Windows\System32\Drivers\DriverData\Qualcomm\fastRPC\vendor\etc\sensors\config\" >nul 2>&1
    copy /Y ".\components\QC8750\Drivers\Sensors\Config\sns_reg_config" "%DrivePath%\DriverData\Qualcomm\fastRPC\vendor\etc\sensors\sns_reg_config" >nul 2>&1
    copy /Y ".\components\QC8750\Drivers\Sensors\Config\json.lst" "%DrivePath%\DriverData\Qualcomm\fastRPC\vendor\etc\sensors\config\json.lst" >nul 2>&1
    copy /Y ".\components\QC8750\Drivers\Sensors\Config\*.json" "%DrivePath%\DriverData\Qualcomm\fastRPC\vendor\etc\sensors\config\" >nul 2>&1
    copy /Y ".\components\QC8750\Drivers\Sensors\Config\sns_reg_config" "%DrivePath%\vendor\etc\sensors\sns_reg_config" >nul 2>&1
    copy /Y ".\components\QC8750\Drivers\Sensors\Config\json.lst" "%DrivePath%\vendor\etc\sensors\config\json.lst" >nul 2>&1
    copy /Y ".\components\QC8750\Drivers\Sensors\Config\*.json" "%DrivePath%\vendor\etc\sensors\config\" >nul 2>&1
    for %%S in (hw_platform platform_subtype platform_subtype_id platform_version soc_id revision) do (
        if exist ".\components\QC8750\Drivers\Sensors\Config\%%S" (
            copy /Y ".\components\QC8750\Drivers\Sensors\Config\%%S" "%DrivePath%\Windows\System32\Drivers\DriverData\Qualcomm\fastRPC\sys\devices\soc0\%%S" >nul 2>&1
            copy /Y ".\components\QC8750\Drivers\Sensors\Config\%%S" "%DrivePath%\DriverData\Qualcomm\fastRPC\sys\devices\soc0\%%S" >nul 2>&1
            copy /Y ".\components\QC8750\Drivers\Sensors\Config\%%S" "%DrivePath%\sys\devices\soc0\%%S" >nul 2>&1
        )
    )
    icacls "%DrivePath%\Windows\System32\Drivers\DriverData\Qualcomm\fastRPC" /grant "*S-1-5-19:(OI)(CI)F" /grant "*S-1-5-18:(OI)(CI)F" /grant "*S-1-5-32-544:(OI)(CI)F" /grant "*S-1-5-32-545:(OI)(CI)RX" /T /Q >nul 2>&1
    icacls "%DrivePath%\DriverData\Qualcomm\fastRPC" /grant "*S-1-5-19:(OI)(CI)F" /grant "*S-1-5-18:(OI)(CI)F" /grant "*S-1-5-32-544:(OI)(CI)F" /grant "*S-1-5-32-545:(OI)(CI)RX" /T /Q >nul 2>&1
    icacls "%DrivePath%\vendor\etc\sensors" /grant "*S-1-5-19:(OI)(CI)RX" /grant "*S-1-5-18:(OI)(CI)F" /grant "*S-1-5-32-544:(OI)(CI)F" /grant "*S-1-5-32-545:(OI)(CI)RX" /T /Q >nul 2>&1
    icacls "%DrivePath%\sys\devices\soc0" /grant "*S-1-5-19:(OI)(CI)RX" /grant "*S-1-5-18:(OI)(CI)F" /grant "*S-1-5-32-544:(OI)(CI)F" /grant "*S-1-5-32-545:(OI)(CI)RX" /T /Q >nul 2>&1
)
if exist ".\components\QC8750\Drivers\SOC\PMIC\GLINK\qcpmicglink8480.sys" (
    copy /Y ".\components\QC8750\Drivers\SOC\PMIC\GLINK\qcpmicglink8480.sys" "%DrivePath%\Windows\System32\drivers\qcpmicglink8480_v20_12.sys" >nul
    for %%G in (qcpmicglink8480_v20_11.sys qcpmicglink8480_v20_10.sys qcpmicglink8480_v20_9.sys) do (
        if exist "%DrivePath%\Windows\System32\drivers\%%G" (
            copy /Y ".\components\QC8750\Drivers\SOC\PMIC\GLINK\qcpmicglink8480.sys" "%DrivePath%\Windows\System32\drivers\%%G" >nul
        )
    )
)
mkdir "%DrivePath%\ProgramData\NP05J\AudioTuning" >nul 2>&1
if exist ".\tools\AudioBringup\Tuning_ACDB\*.acdb" (
    copy /Y ".\tools\AudioBringup\Tuning_ACDB\*.acdb" "%DrivePath%\ProgramData\NP05J\AudioTuning\" >nul
)
for %%F in (Tune_ACX_iPad_Audio.cmd Tune_ACX_iPad_Audio.ps1 Check_Audio_After_Reboot.cmd Check_Audio_After_Reboot.ps1 Install_Q27_ADSP_Fix.cmd Install_Q27_ADSP_Fix.ps1) do (
    if exist ".\tools\AudioBringup\%%F" (
        copy /Y ".\tools\AudioBringup\%%F" "%DrivePath%\ProgramData\NP05J\AudioTuning\%%F" >nul
    )
)
if exist ".\tools\AudioBringup\Tune_ACX_iPad_Audio.cmd" (
    mkdir "%DrivePath%\Users\Public\Desktop" >nul 2>&1
    copy /Y ".\tools\AudioBringup\Tune_ACX_iPad_Audio.cmd" "%DrivePath%\Users\Public\Desktop\NP05J ACX iPad Audio Tuner.cmd" >nul
)
if exist ".\tools\AudioStudioDSP\Np05jAudioDspApo.dll" (
    mkdir "%DrivePath%\ProgramData\NP05J\AudioStudioDSP" >nul 2>&1
    copy /Y ".\tools\AudioStudioDSP\*" "%DrivePath%\ProgramData\NP05J\AudioStudioDSP\" >nul
)
mkdir "%DrivePath%\Windows\System32\spool\drivers\color" >nul 2>&1
for %%I in ("%DrivePath%\Windows\System32\spool\drivers\color\*.icm") do (
    if exist "%%~fI" (
        takeown /F "%%~fI" /A >nul 2>&1
        icacls "%%~fI" /grant *S-1-5-32-544:F >nul 2>&1
    )
)
copy /Y ".\components\ANYSOC\Support\Desktop\SUPPORT.DESKTOP.NP05J_COLOR\*.icm" "%DrivePath%\Windows\System32\spool\drivers\color\" >nul
if exist ".\tools\ControlCenter\ColorProfiles\RedMagic_Astra_*.icm" (
    copy /Y ".\tools\ControlCenter\ColorProfiles\RedMagic_Astra_*.icm" "%DrivePath%\Windows\System32\spool\drivers\color\" >nul
)
mkdir "%DrivePath%\ProgramData\NP05J" >nul 2>&1
mkdir "%DrivePath%\Program Files\NP05J" >nul 2>&1
copy /Y ".\tools\ControlCenter\Np05jControlCenter.ps1" "%DrivePath%\ProgramData\NP05J\Np05jControlCenter.ps1" >nul
if exist ".\tools\ControlCenter\Read-Touch-Diag.ps1" (
    copy /Y ".\tools\ControlCenter\Read-Touch-Diag.ps1" "%DrivePath%\ProgramData\NP05J\Read-Touch-Diag.ps1" >nul
)
if exist ".\tools\ControlCenter\np05jctl.exe" (
    copy /Y ".\tools\ControlCenter\np05jctl.exe" "%DrivePath%\Program Files\NP05J\np05jctl.exe" >nul
    copy /Y ".\tools\ControlCenter\np05jctl.exe" "%DrivePath%\Windows\System32\np05jctl.exe" >nul
)
if exist ".\tools\ControlCenter\BootShell\Np05jIntSteerBoot.exe" (
    mkdir "%DrivePath%\ProgramData\NP05J\BootShell" >nul 2>&1
    copy /Y ".\tools\ControlCenter\BootShell\*" "%DrivePath%\ProgramData\NP05J\BootShell\" >nul
    copy /Y ".\tools\ControlCenter\BootShell\Np05jIntSteerBoot.exe" "%DrivePath%\Windows\System32\Np05jIntSteerBoot.exe" >nul
)
if exist ".\tools\ControlCenter\Np05jHwDaemon.exe" (
    copy /Y ".\tools\ControlCenter\Np05jHwDaemon.exe" "%DrivePath%\Program Files\NP05J\Np05jHwDaemon.exe" >nul
)
if exist "%DrivePath%\Windows\Temp\np05j_mic_disable.flag" del /F /Q "%DrivePath%\Windows\Temp\np05j_mic_disable.flag" >nul 2>&1
if exist ".\tools\QnnV79Runtime\runtime\QnnHtp.dll" (
    mkdir "%DrivePath%\QNN_V79" >nul 2>&1
    copy /Y ".\tools\QnnV79Runtime\runtime\*" "%DrivePath%\QNN_V79\" >nul
    if exist ".\tools\QnnV79Runtime\Test_NPU_V79.ps1" (
        copy /Y ".\tools\QnnV79Runtime\Test_NPU_V79.ps1" "%DrivePath%\QNN_V79\Test_NPU_V79.ps1" >nul
    )
    for %%Q in (libQnnHtpV79Skel.so QnnHtpV79Stub.dll libcdsprpc.dll) do (
        if exist ".\tools\QnnV79Runtime\runtime\%%Q" (
            copy /Y ".\tools\QnnV79Runtime\runtime\%%Q" "%DrivePath%\Windows\System32\%%Q" >nul
        )
    )
)

echo [2/5] Injecting Offline Registry Guards (EL1 Safety, Certs, WCS ICC, Tablet Mode, PerfOpt v3.0 PPM, BootShell Guard)...
set "REGDIR=.\components\Devices\NP05J\Setup\DesktopSetup\OfflineReg"
set "PS_UNLOCK=%REGDIR%\Unlock-OfflineHiveAcl.ps1"
reg unload HKLM\NP05J_SYS >nul 2>&1
reg load HKLM\NP05J_SYS "%DrivePath%\Windows\System32\config\SYSTEM" >nul
if errorlevel 1 (
    echo   [ERROR] Failed to load offline SYSTEM hive "%DrivePath%\Windows\System32\config\SYSTEM"!
    if not "%AS_SYSTEM%"=="1" pause
    exit /b 1
)
call :UnlockHiveSys2
reg import "%REGDIR%\el1_system_guards.reg" >nul 2>&1
if errorlevel 1 echo   [WARN] Partial or failed import of el1_system_guards.reg!
for %%C in (ControlSet001 ControlSet002) do (
    reg query "HKLM\NP05J_SYS\%%C\Control" >nul 2>&1 && call :ApplySysGuardsForCS %%C
)
call :UnloadHive HKLM\NP05J_SYS

reg unload HKLM\NP05J_SW >nul 2>&1
reg load HKLM\NP05J_SW "%DrivePath%\Windows\System32\config\SOFTWARE" >nul
if errorlevel 1 (
    echo   [ERROR] Failed to load offline SOFTWARE hive "%DrivePath%\Windows\System32\config\SOFTWARE"!
    if not "%AS_SYSTEM%"=="1" pause
    exit /b 1
)
call :UnlockHiveSw2
reg import "%REGDIR%\np05j_cert_software.reg" >nul 2>&1
if errorlevel 1 echo   [WARN] Partial or failed import of np05j_cert_software.reg!
reg delete "HKLM\NP05J_SW\QCOM\Drivers\DxKMD" /v Np05jErrTrace /f >nul 2>&1
call :UnloadHive HKLM\NP05J_SW

reg unload HKLM\NP05J_DEF >nul 2>&1
reg load HKLM\NP05J_DEF "%DrivePath%\Users\Default\NTUSER.DAT" >nul
if errorlevel 1 (
    echo   [WARN] Failed to load offline Default NTUSER.DAT; skipping default user UI guards.
) else (
    call :UnlockHiveDef2
    reg import "%REGDIR%\np05j_tablet_default.reg" >nul 2>&1
    if errorlevel 1 echo   [WARN] Partial or failed import of np05j_tablet_default.reg!
    call :UnloadHive HKLM\NP05J_DEF
)

echo [3/5] Running DriverUpdater (%PROCESSOR_ARCHITECTURE%) or Native DISM Fallback (Stages 1-5 EL1-Safe)...
set "USE_DISM=1"
if exist ".\tools\DriverUpdater\%PROCESSOR_ARCHITECTURE%\DriverUpdater.exe" (
    ".\tools\DriverUpdater\%PROCESSOR_ARCHITECTURE%\DriverUpdater.exe" -r . -d .\definitions\Desktop\ARM64\Internal\np05j.xml -p %DrivePath%
    if not errorlevel 1 set "USE_DISM=0"
)
if "%USE_DISM%"=="1" (
    echo   [INFO] Running native DISM offline Stages 1-5 driver injection ^(excluding Stage 6 Security/SCM/TrEE/SPU^)...
    for %%D in (
        ".\components\Devices\NP05J"
        ".\components\ANYSOC\Support\Desktop\SUPPORT.DESKTOP.NP05J_COLOR"
        ".\components\QC8750\Drivers\Audio"
        ".\components\QC8750\Drivers\Battery"
        ".\components\QC8750\Drivers\Bluetooth"
        ".\components\QC8750\Drivers\Graphics"
        ".\components\QC8750\Drivers\HALs"
        ".\components\QC8750\Drivers\Sensors"
        ".\components\QC8750\Drivers\Shutdown"
        ".\components\QC8750\Drivers\USB"
        ".\components\QC8750\Drivers\WLAN"
        ".\components\QC8750\Drivers\SOC\ACPI"
        ".\components\QC8750\Drivers\SOC\Buses"
        ".\components\QC8750\Drivers\SOC\GPIO"
        ".\components\QC8750\Drivers\SOC\HexagonLoader"
        ".\components\QC8750\Drivers\SOC\HexagonLoaderExt"
        ".\components\QC8750\Drivers\SOC\HexagonLoaderFilter"
        ".\components\QC8750\Drivers\SOC\IOMMU"
        ".\components\QC8750\Drivers\SOC\IOMMUExt"
        ".\components\QC8750\Drivers\SOC\PMIC"
        ".\components\QC8750\Drivers\SOC\Provisioning"
        ".\components\QC8750\Drivers\SOC\ResetPower"
        ".\components\QC8750\Drivers\SOC\Security\RNG"
        ".\components\QC8750\Drivers\SOC\Security\Crypto"
        ".\components\QC8750\Drivers\SOC\SPMI"
        ".\components\QC8750\Drivers\SOC\System"
        ".\components\QC8750\Drivers\SOC\Thermal"
        ".\components\QC8750\Drivers\SOC\Transports"
        ".\components\QC8750\Drivers\SOC\VoltageCurrentMonitoring"
        ".\components\QC8750\Drivers\Subsystems\CombinedSubsystem"
        ".\components\QC8750\Drivers\Subsystems\ADSPExt"
        ".\components\QC8750\Drivers\Subsystems\CDSPExt"
        ".\components\QC8750\Drivers\Subsystems\SOCCPExt"
        ".\components\QC8750\Drivers\Subsystems\SPSSExt"
        ".\components\QC8750\Drivers\Subsystems\PDSR"
        ".\components\QC8750\Drivers\Subsystems\HexagonNPU"
    ) do (
        dism.exe /Image:%DrivePath%\ /Add-Driver /Driver:%%D /Recurse /ForceUnsigned >nul
    )
    if exist ".\apps\IPA\Frameworks\*.appx" (
        echo   [INFO] Provisioning offline AppX framework dependencies ^(DISM fallback^)...
        for %%A in (".\apps\IPA\Frameworks\*.appx") do (
            dism.exe /Image:%DrivePath%\ /Add-ProvisionedAppxPackage /PackagePath:"%%~fA" /SkipLicense >nul 2>&1
        )
    )
)

echo [4/5] Applying ControlSet001 + ControlSet002 Service ImagePath Locks, 8x WDF Idle=0 + Code 43 Fix + PerfOpt v3.0 + QNN V79 Regs...
if exist ".\components\QC8750\Drivers\SOC\PMIC\GLINK\qcpmicglink8480.sys" (
    copy /Y ".\components\QC8750\Drivers\SOC\PMIC\GLINK\qcpmicglink8480.sys" "%DrivePath%\Windows\System32\drivers\qcpmicglink8480_v20_12.sys" >nul 2>&1
    if exist "%DrivePath%\Windows\System32\drivers\qcpmicglink8480_v20_11.sys" copy /Y ".\components\QC8750\Drivers\SOC\PMIC\GLINK\qcpmicglink8480.sys" "%DrivePath%\Windows\System32\drivers\qcpmicglink8480_v20_11.sys" >nul 2>&1
)
set "NEW_BATT="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\qcbattminiclass8480.inf_*") do (
    fc /b "%%F\qcbattminiclass8480.sys" ".\components\QC8750\Drivers\Battery\BatteryManager\qcbattminiclass8480.sys" >nul 2>&1
    if not errorlevel 1 set "NEW_BATT=%%~nxF"
)
if exist ".\tools\QnnV79Runtime\runtime\libQnnHtpV79Skel.so" (
    for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\qcnspmcdm8480.inf_*") do (
        if exist "%%F\CDSP" copy /Y ".\tools\QnnV79Runtime\runtime\libQnnHtpV79Skel.so" "%%F\CDSP\libQnnHtpV79Skel.so" >nul 2>&1
    )
)

set "NEW_IOMMU="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\qciommu8480.inf_*") do (
    fc /b "%%F\qciommu8480.sys" ".\components\QC8750\Drivers\SOC\IOMMU\qciommu8480.sys" >nul 2>&1
    if not errorlevel 1 set "NEW_IOMMU=%%~nxF"
)
set "NEW_SUBSYS="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\qcsubsys8480.inf_*") do (
    fc /b "%%F\qcsubsys8480.sys" ".\components\QC8750\Drivers\Subsystems\CombinedSubsystem\qcsubsys8480.sys" >nul 2>&1
    if not errorlevel 1 set "NEW_SUBSYS=%%~nxF"
)
set "NEW_QCDX="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\qcdx8480.inf_*") do (
    fc /b "%%F\qcdxkm8480.sys" ".\components\QC8750\Drivers\Graphics\DXKM\qcdxkm8480.sys" >nul 2>&1
    if not errorlevel 1 set "NEW_QCDX=%%~nxF"
)
set "NEW_PEP="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\qcpep8750.inf_*") do (
    fc /b "%%F\qcpep8750.sys" ".\components\Devices\NP05J\Drivers\PEP\qcpep8750.sys" >nul 2>&1
    if not errorlevel 1 set "NEW_PEP=%%~nxF"
)
set "NEW_UFN="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\np05jusbfnfilter.inf_*" "%DrivePath%\Windows\System32\DriverStore\FileRepository\np05jusbhostext.inf_*") do (
    fc /b "%%F\Np05jUsbFnFilter.sys" ".\components\Devices\NP05J\Drivers\UsbFnFilter\Np05jUsbFnFilter.sys" >nul 2>&1
    if not errorlevel 1 set "NEW_UFN=%%~nxF"
)
set "NEW_THERM="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\np05junifiedthermalgov.inf_*") do (
    fc /b "%%F\Np05jUnifiedThermalGov.sys" ".\components\Devices\NP05J\Drivers\Thermal\Np05jUnifiedThermalGov.sys" >nul 2>&1
    if not errorlevel 1 set "NEW_THERM=%%~nxF"
)
set "NEW_CHG="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\np05jchargebypass.inf_*") do (
    fc /b "%%F\Np05jChargeBypass.sys" ".\components\Devices\NP05J\Drivers\ChargeBypass\Np05jChargeBypass.sys" >nul 2>&1
    if not errorlevel 1 set "NEW_CHG=%%~nxF"
)
set "NEW_RGB="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\np05jrgbled.inf_*") do (
    fc /b "%%F\Np05jRgbLed.sys" ".\components\Devices\NP05J\Drivers\RGB\Np05jRgbLed.sys" >nul 2>&1
    if not errorlevel 1 set "NEW_RGB=%%~nxF"
)
set "NEW_ADCM="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\qcadcm8480.inf_*") do (
    fc /b "%%F\qcadcm8480.sys" ".\components\QC8750\Drivers\Audio\ADCM\qcadcm8480.sys" >nul 2>&1
    if not errorlevel 1 set "NEW_ADCM=%%~nxF"
)
set "NEW_BTN="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\np05jbuttonshall.inf_*") do (
    fc /b "%%F\Np05jButtonsHall.sys" ".\components\Devices\NP05J\Drivers\ButtonsHall\Np05jButtonsHall.sys" >nul 2>&1
    if not errorlevel 1 set "NEW_BTN=%%~nxF"
)
set "NEW_AMP="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\np05jaudioamp.inf_*") do (
    fc /b "%%F\Np05jAudioAmp.sys" ".\components\Devices\NP05J\Drivers\Audio\Amplifier\Np05jAudioAmp.sys" >nul 2>&1
    if not errorlevel 1 set "NEW_AMP=%%~nxF"
)
set "NEW_HAP="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\np05jhaptics.inf_*") do (
    fc /b "%%F\Np05jHaptics.sys" ".\components\Devices\NP05J\Drivers\Haptics\Np05jHaptics.sys" >nul 2>&1
    if not errorlevel 1 set "NEW_HAP=%%~nxF"
)
set "NEW_PUMP="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\np05jmicropump.inf_*") do (
    fc /b "%%F\Np05jMicroPump.sys" ".\components\Devices\NP05J\Drivers\MicroPump\Np05jMicroPump.sys" >nul 2>&1
    if not errorlevel 1 set "NEW_PUMP=%%~nxF"
)
set "NEW_TAG="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\np05jfmtag.inf_*") do (
    fc /b "%%F\Np05jFmTag.sys" ".\components\Devices\NP05J\Drivers\FmTag\Np05jFmTag.sys" >nul 2>&1
    if not errorlevel 1 set "NEW_TAG=%%~nxF"
)
set "NEW_IPCC="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\qcipcc8480.inf_*") do (
    fc /b "%%F\qcipcc8480.sys" ".\components\QC8750\Drivers\SOC\Buses\IPCC\qcipcc8480.sys" >nul 2>&1
    if not errorlevel 1 set "NEW_IPCC=%%~nxF"
)
set "NEW_ADSPRPC="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\qcadsprpc8480.inf_*") do (
    fc /b "%%F\qcadsprpc8480.sys" ".\components\QC8750\Drivers\Audio\RPC\ADSPRPC\qcadsprpc8480.sys" >nul 2>&1
    if not errorlevel 1 set "NEW_ADSPRPC=%%~nxF"
)
set "NEW_NSPM="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\qcnspmcdm8480.inf_*") do (
    fc /b "%%F\qcnspmcdm8480.sys" ".\components\QC8750\Drivers\Subsystems\HexagonNPU\qcnspmcdm8480.sys" >nul 2>&1
    if not errorlevel 1 set "NEW_NSPM=%%~nxF"
)
set "NEW_SOCSVC="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\qcsocservicekmdf8480.inf_*") do (
    fc /b "%%F\QcSocServiceKMDF8480.sys" ".\components\QC8750\Drivers\SOC\Provisioning\Service\QcSocServiceKMDF8480.sys" >nul 2>&1
    if not errorlevel 1 set "NEW_SOCSVC=%%~nxF"
)
set "NEW_SENSCFG="
for /d %%F in ("%DrivePath%\Windows\System32\DriverStore\FileRepository\qcsensorsconfigcrd8480.inf_*") do (
    fc /b "%%F\sns_reg_config" ".\components\QC8750\Drivers\Sensors\Config\sns_reg_config" >nul 2>&1
    if not errorlevel 1 (
        fc /b "%%F\json.lst" ".\components\QC8750\Drivers\Sensors\Config\json.lst" >nul 2>&1
        if not errorlevel 1 set "NEW_SENSCFG=%%~nxF"
    )
)

reg unload HKLM\NP05J_SYS >nul 2>&1
reg load HKLM\NP05J_SYS "%DrivePath%\Windows\System32\config\SYSTEM" >nul 2>&1
if errorlevel 1 (
    echo   [ERROR] Failed to load offline SYSTEM hive "%DrivePath%\Windows\System32\config\SYSTEM" in [4/5]!
    if not "%AS_SYSTEM%"=="1" pause
    exit /b 1
)
call :UnlockHiveSys4
set "CS_LIST=ControlSet001"
reg query "HKLM\NP05J_SYS\ControlSet002\Control" >nul 2>&1 && set "CS_LIST=ControlSet001 ControlSet002"
for %%C in (%CS_LIST%) do (
    if defined NEW_IOMMU (
        reg query "HKLM\NP05J_SYS\%%C\Services\qciommu_8480" >nul 2>&1
        if not errorlevel 1 (
            reg add "HKLM\NP05J_SYS\%%C\Services\qciommu_8480" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_IOMMU%\qciommu8480.sys" /f >nul
            reg add "HKLM\NP05J_SYS\%%C\Services\qciommu_8480" /v Start /t REG_DWORD /d 3 /f >nul
        )
    )
    if defined NEW_SUBSYS (
        reg query "HKLM\NP05J_SYS\%%C\Services\qcsubsys_8480" >nul 2>&1
        if not errorlevel 1 (
            reg add "HKLM\NP05J_SYS\%%C\Services\qcsubsys_8480" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_SUBSYS%\qcsubsys8480.sys" /f >nul
            reg add "HKLM\NP05J_SYS\%%C\Services\qcsubsys_8480" /v Start /t REG_DWORD /d 3 /f >nul
        )
    )
    if exist "%DrivePath%\Windows\System32\drivers\qcpmicglink8480_v20_12.sys" (
        reg query "HKLM\NP05J_SYS\%%C\Services\qcpmicglink_8480" >nul 2>&1
        if not errorlevel 1 (
            reg add "HKLM\NP05J_SYS\%%C\Services\qcpmicglink_8480" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\drivers\qcpmicglink8480_v20_12.sys" /f >nul
            reg add "HKLM\NP05J_SYS\%%C\Services\qcpmicglink_8480" /v Start /t REG_DWORD /d 3 /f >nul
        )
    )
    if defined NEW_BATT (
        reg query "HKLM\NP05J_SYS\%%C\Services\qcbattminiclass_8480" >nul 2>&1
        if not errorlevel 1 (
            reg add "HKLM\NP05J_SYS\%%C\Services\qcbattminiclass_8480" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_BATT%\qcbattminiclass8480.sys" /f >nul
            reg add "HKLM\NP05J_SYS\%%C\Services\qcbattminiclass_8480" /v Start /t REG_DWORD /d 3 /f >nul
        )
    )
    reg add "HKLM\NP05J_SYS\%%C\Control" /v WaitToKillServiceTimeout /t REG_SZ /d "2000" /f >nul
    if defined NEW_PEP (
        reg query "HKLM\NP05J_SYS\%%C\Services\qcpep8750" >nul 2>&1
        if not errorlevel 1 (
            reg add "HKLM\NP05J_SYS\%%C\Services\qcpep8750" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_PEP%\qcpep8750.sys" /f >nul
            reg add "HKLM\NP05J_SYS\%%C\Services\qcpep8750" /v Start /t REG_DWORD /d 0 /f >nul
        )
    )
    reg add "HKLM\NP05J_SYS\%%C\Services\qcpep8750\Parameters" /v RailArbiterDryRun /t REG_DWORD /d 1 /f >nul
    reg add "HKLM\NP05J_SYS\%%C\Services\qcpep8750\Parameters" /v EnableCoordS0ix /t REG_DWORD /d 1 /f >nul
    reg add "HKLM\NP05J_SYS\%%C\Services\qcpep8750\Parameters" /v EnableDynamicDdrRpmh /t REG_DWORD /d 1 /f >nul
    reg add "HKLM\NP05J_SYS\%%C\Services\qcpep8750\Parameters" /v GpuSlumberPepMode /t REG_DWORD /d 2 /f >nul
    reg add "HKLM\NP05J_SYS\%%C\Services\qcpep8750\Parameters" /v EnableAossQmp /t REG_DWORD /d 0 /f >nul
    reg add "HKLM\NP05J_SYS\%%C\Services\qcpep8750\Parameters" /v EnablePsciC4Retention /t REG_DWORD /d 1 /f >nul
    reg add "HKLM\NP05J_SYS\%%C\Services\qcpep8750\Parameters" /v LockIntSteerNoPark /t REG_DWORD /d 1 /f >nul
    reg add "HKLM\NP05J_SYS\%%C\Services\qcpep8750\Parameters" /v EnableGpuIcbScaling /t REG_DWORD /d 1 /f >nul
    reg add "HKLM\NP05J_SYS\%%C\Services\qcpep8750\Parameters" /v EnableAmuFeedback /t REG_DWORD /d 1 /f >nul
    reg add "HKLM\NP05J_SYS\%%C\Services\qcpep8750\Parameters" /v EnableCpussSleepStats /t REG_DWORD /d 1 /f >nul
    reg add "HKLM\NP05J_SYS\%%C\Services\qcpep8750\Parameters" /v EnableSleepGpioPark /t REG_DWORD /d 1 /f >nul
    reg add "HKLM\NP05J_SYS\%%C\Services\qcpep8750\Parameters" /v StandbyDdrFloorEnable /t REG_DWORD /d 1 /f >nul
    reg add "HKLM\NP05J_SYS\%%C\Services\qcpep8750\Parameters" /v StandbyPerfCapPct /t REG_DWORD /d 20 /f >nul
    reg add "HKLM\NP05J_SYS\%%C\Services\qcpep8750\Parameters" /v StandbyPrimeCapPct /t REG_DWORD /d 0 /f >nul
    if defined NEW_UFN (
        reg query "HKLM\NP05J_SYS\%%C\Services\Np05jUsbFnFilter" >nul 2>&1
        if not errorlevel 1 (
            reg add "HKLM\NP05J_SYS\%%C\Services\Np05jUsbFnFilter" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_UFN%\Np05jUsbFnFilter.sys" /f >nul
            reg add "HKLM\NP05J_SYS\%%C\Services\Np05jUsbFnFilter" /v Start /t REG_DWORD /d 3 /f >nul
        )
    )
    reg add "HKLM\NP05J_SYS\%%C\Services\Np05jUsbFnFilter\Parameters" /v EnableGen2Ssp /t REG_DWORD /d 1 /f >nul 2>&1
    reg add "HKLM\NP05J_SYS\%%C\Services\Np05jUsbFnFilter\Parameters" /v DisableU1U2 /t REG_DWORD /d 1 /f >nul 2>&1
    reg add "HKLM\NP05J_SYS\%%C\Services\Np05jUsbFnFilter\Parameters" /v DisableLpm /t REG_DWORD /d 1 /f >nul 2>&1
    reg add "HKLM\NP05J_SYS\%%C\Services\Np05jUsbFnFilter\Parameters" /v ManageRepeater /t REG_DWORD /d 1 /f >nul 2>&1
    reg add "HKLM\NP05J_SYS\%%C\Services\Np05jUsbFnFilter\Parameters" /v ManageQmpPhy /t REG_DWORD /d 1 /f >nul 2>&1
    reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\PNP0CA1\0\Device Parameters" /v D3ColdSupported /t REG_DWORD /d 0 /f >nul 2>&1
    reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\PNP0CA1\0\Device Parameters\WDF" /v IdleInWorkingState /t REG_DWORD /d 0 /f >nul 2>&1
    reg add "HKLM\NP05J_SYS\%%C\Control\USBFN" /v idVendor /t REG_DWORD /d 0x19D2 /f >nul
    reg add "HKLM\NP05J_SYS\%%C\Control\USBFN" /v idProduct /t REG_DWORD /d 0x0509 /f >nul
    reg add "HKLM\NP05J_SYS\%%C\Control\USBFN" /v bcdDevice /t REG_DWORD /d 0x0100 /f >nul
    reg add "HKLM\NP05J_SYS\%%C\Control\USBFN" /v iSerialNumber /t REG_DWORD /d 1 /f >nul
    reg add "HKLM\NP05J_SYS\%%C\Control\USBFN" /v IncludeDefaultCfg /t REG_DWORD /d 1 /f >nul
    reg add "HKLM\NP05J_SYS\%%C\Control\USBFN" /v ManufacturerString /t REG_SZ /d "nubia" /f >nul
    reg add "HKLM\NP05J_SYS\%%C\Control\USBFN" /v ProductString /t REG_SZ /d "REDMAGIC Astra (NP05J)" /f >nul
    reg query "HKLM\NP05J_SYS\%%C\Control\USBFN" /v CurrentConfiguration >nul 2>&1 || (
        reg add "HKLM\NP05J_SYS\%%C\Control\USBFN" /v CurrentConfiguration /t REG_SZ /d "Default" /f >nul
    )
    if defined NEW_THERM (
        reg query "HKLM\NP05J_SYS\%%C\Services\Np05jUnifiedThermalGov" >nul 2>&1
        if not errorlevel 1 (
            reg add "HKLM\NP05J_SYS\%%C\Services\Np05jUnifiedThermalGov" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_THERM%\Np05jUnifiedThermalGov.sys" /f >nul
            reg add "HKLM\NP05J_SYS\%%C\Services\Np05jUnifiedThermalGov" /v Start /t REG_DWORD /d 3 /f >nul
        )
    )
    if defined NEW_CHG (
        reg query "HKLM\NP05J_SYS\%%C\Services\Np05jChargeBypass" >nul 2>&1
        if not errorlevel 1 (
            reg add "HKLM\NP05J_SYS\%%C\Services\Np05jChargeBypass" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_CHG%\Np05jChargeBypass.sys" /f >nul
            reg add "HKLM\NP05J_SYS\%%C\Services\Np05jChargeBypass" /v Start /t REG_DWORD /d 3 /f >nul
        )
    )
    if defined NEW_RGB (
        reg query "HKLM\NP05J_SYS\%%C\Services\Np05jRgbLed" >nul 2>&1
        if not errorlevel 1 (
            reg add "HKLM\NP05J_SYS\%%C\Services\Np05jRgbLed" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_RGB%\Np05jRgbLed.sys" /f >nul
            reg add "HKLM\NP05J_SYS\%%C\Services\Np05jRgbLed" /v Start /t REG_DWORD /d 3 /f >nul
        )
    )
    if defined NEW_ADCM (
        reg query "HKLM\NP05J_SYS\%%C\Services\qcadcm" >nul 2>&1
        if not errorlevel 1 (
            reg add "HKLM\NP05J_SYS\%%C\Services\qcadcm" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_ADCM%\qcadcm8480.sys" /f >nul
        )
    )
    if defined NEW_BTN (
        reg query "HKLM\NP05J_SYS\%%C\Services\Np05jButtonsHall" >nul 2>&1
        if not errorlevel 1 (
            reg add "HKLM\NP05J_SYS\%%C\Services\Np05jButtonsHall" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_BTN%\Np05jButtonsHall.sys" /f >nul
            reg add "HKLM\NP05J_SYS\%%C\Services\Np05jButtonsHall" /v Start /t REG_DWORD /d 3 /f >nul
        )
    )
    if defined NEW_AMP (
        reg query "HKLM\NP05J_SYS\%%C\Services\Np05jAudioAmp" >nul 2>&1
        if not errorlevel 1 (
            reg add "HKLM\NP05J_SYS\%%C\Services\Np05jAudioAmp" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_AMP%\Np05jAudioAmp.sys" /f >nul
            reg add "HKLM\NP05J_SYS\%%C\Services\Np05jAudioAmp" /v Start /t REG_DWORD /d 3 /f >nul
        )
    )
    if defined NEW_HAP (
        reg query "HKLM\NP05J_SYS\%%C\Services\Np05jHaptics" >nul 2>&1
        if not errorlevel 1 (
            reg add "HKLM\NP05J_SYS\%%C\Services\Np05jHaptics" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_HAP%\Np05jHaptics.sys" /f >nul
            reg add "HKLM\NP05J_SYS\%%C\Services\Np05jHaptics" /v Start /t REG_DWORD /d 3 /f >nul
        )
    )
    if defined NEW_PUMP (
        reg query "HKLM\NP05J_SYS\%%C\Services\Np05jMicroPump" >nul 2>&1
        if not errorlevel 1 (
            reg add "HKLM\NP05J_SYS\%%C\Services\Np05jMicroPump" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_PUMP%\Np05jMicroPump.sys" /f >nul
            reg add "HKLM\NP05J_SYS\%%C\Services\Np05jMicroPump" /v Start /t REG_DWORD /d 3 /f >nul
        )
    )
    if defined NEW_TAG (
        reg query "HKLM\NP05J_SYS\%%C\Services\Np05jFmTag" >nul 2>&1
        if not errorlevel 1 (
            reg add "HKLM\NP05J_SYS\%%C\Services\Np05jFmTag" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_TAG%\Np05jFmTag.sys" /f >nul
            reg add "HKLM\NP05J_SYS\%%C\Services\Np05jFmTag" /v Start /t REG_DWORD /d 3 /f >nul
        )
    )
    if defined NEW_IPCC (
        reg query "HKLM\NP05J_SYS\%%C\Services\qcipcc_8480" >nul 2>&1
        if not errorlevel 1 (
            reg add "HKLM\NP05J_SYS\%%C\Services\qcipcc_8480" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_IPCC%\qcipcc8480.sys" /f >nul
            reg add "HKLM\NP05J_SYS\%%C\Services\qcipcc_8480" /v Start /t REG_DWORD /d 3 /f >nul
        )
    )
    if defined NEW_ADSPRPC (
        reg query "HKLM\NP05J_SYS\%%C\Services\qcadsprpc_8480" >nul 2>&1
        if not errorlevel 1 (
            reg add "HKLM\NP05J_SYS\%%C\Services\qcadsprpc_8480" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_ADSPRPC%\qcadsprpc8480.sys" /f >nul
            reg add "HKLM\NP05J_SYS\%%C\Services\qcadsprpc_8480" /v Start /t REG_DWORD /d 3 /f >nul
        )
    )
    if defined NEW_NSPM (
        reg query "HKLM\NP05J_SYS\%%C\Services\qcnspmcdm" >nul 2>&1
        if not errorlevel 1 (
            reg add "HKLM\NP05J_SYS\%%C\Services\qcnspmcdm" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_NSPM%\qcnspmcdm8480.sys" /f >nul
        )
    )
    if defined NEW_SOCSVC (
        reg query "HKLM\NP05J_SYS\%%C\Services\QcSocServiceKMDF" >nul 2>&1
        if not errorlevel 1 (
            reg add "HKLM\NP05J_SYS\%%C\Services\QcSocServiceKMDF" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_SOCSVC%\QcSocServiceKMDF8480.sys" /f >nul
        )
    )
    reg query "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0F5C\0\Device Parameters\ARPC\INFO" >nul 2>&1 && (
        reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0F5C\0\Device Parameters\ARPC\INFO" /v FastRPCEnabledDSPInfo /t REG_BINARY /d 01 /f >nul
        if defined NEW_ADSPRPC reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0F5C\0\Device Parameters\ARPC\INFO" /v LibRPCDLLPathInfo /t REG_SZ /d "C:\Windows\System32\DriverStore\FileRepository\%NEW_ADSPRPC%" /f >nul
    )
    reg query "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0F5C\0\Device Parameters\ARPC\RHM" >nul 2>&1 && (
        reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0F5C\0\Device Parameters\ARPC\RHM" /v RemoteHeapBaseAddress /t REG_DWORD /d 0 /f >nul
        reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0F5C\0\Device Parameters\ARPC\RHM" /v RemoteHeapSize /t REG_DWORD /d 0 /f >nul
        reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0F5C\0\Device Parameters\ARPC\RHM" /v DynamicLoadingBaseAddress /t REG_DWORD /d 0 /f >nul
        reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0F5C\0\Device Parameters\ARPC\RHM" /v DynamicLoadingSize /t REG_DWORD /d 0 /f >nul
    )
    reg query "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0F5C\0\Device Parameters\ARPC\CNTRL" >nul 2>&1 && (
        reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0F5C\0\Device Parameters\ARPC\CNTRL" /v EnableIOCacheCoherency /t REG_DWORD /d 1 /f >nul
    )
    for %%S in (SensorService SensorDataService SensrSvc) do (
        reg query "HKLM\NP05J_SYS\%%C\Services\%%S" >nul 2>&1 && reg add "HKLM\NP05J_SYS\%%C\Services\%%S" /v Start /t REG_DWORD /d 3 /f >nul
    )
    reg query "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0693\0" >nul 2>&1 && (
        reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0693\0" /v ConfigFlags /t REG_DWORD /d 0 /f >nul
        reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0693\0\Device Parameters" /v HW_ID /t REG_DWORD /d 0 /f >nul
        reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0693\0\Device Parameters" /v RIGID_BODY /t REG_DWORD /d 0 /f >nul
        reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0693\0\Device Parameters" /v REGISTERED_SENSORS /t REG_MULTI_SZ /d "rotv\0gyro_cal\0mag_cal\0gravity\0accel\0gyro\0mag\0ambient_light\0proximity\0game_rv\0color" /f >nul
    )
    reg query "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM1047\0" >nul 2>&1 && reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM1047\0" /v ConfigFlags /t REG_DWORD /d 0 /f >nul
    reg query "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM1048\0" >nul 2>&1 && (
        reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM1048\0" /v ConfigFlags /t REG_DWORD /d 0 /f >nul
        reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM1048\0\Device Parameters" /v NOTIFIER_SENSORS /t REG_MULTI_SZ /d "device_orient" /f >nul
    )
    if defined NEW_SENSCFG (
        reg query "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC" >nul 2>&1 && (
            reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings" /v PathMappingKeyName /t REG_SZ /d "Default" /f >nul
            reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\Default\bbf3cae24853c58fb06f03b1ce0bed5e1795d58a59dae3054defa3f7e7b5bb6f" /v Local /t REG_SZ /d "C:\Windows\System32\DriverStore\FileRepository\%NEW_SENSCFG%\sns_reg_config" /f >nul
            reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\Default\bbf3cae24853c58fb06f03b1ce0bed5e1795d58a59dae3054defa3f7e7b5bb6f" /v Remote /t REG_SZ /d "\vendor\etc\sensors\sns_reg_config" /f >nul
            reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\Default\1b690b3713fa3c372c073f2edea5d971cdd5492d59e3edbaac82d81c7b969d25" /v Local /t REG_SZ /d "C:\Windows\System32\DriverStore\FileRepository\%NEW_SENSCFG%\json.lst" /f >nul
            reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\Default\1b690b3713fa3c372c073f2edea5d971cdd5492d59e3edbaac82d81c7b969d25" /v Remote /t REG_SZ /d "\vendor\etc\sensors\config\json.lst" /f >nul
            reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\e43d866af7adc302302410808e211f956e6cb41a7483fa1a67f21bcd7264f17e" /v Local /t REG_SZ /d "C:\Windows\System32\DriverStore\FileRepository\%NEW_SENSCFG%" /f >nul
            reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\e43d866af7adc302302410808e211f956e6cb41a7483fa1a67f21bcd7264f17e" /v Remote /t REG_SZ /d "\vendor\etc\sensors\config" /f >nul
            reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\ffaee78c94a2a70f9f84c8510369ed2c2743021bb9df14bf5aff9a5c2b337efb" /v Local /t REG_SZ /d "C:\Windows\System32\DriverStore\FileRepository\%NEW_SENSCFG%" /f >nul
            reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\ffaee78c94a2a70f9f84c8510369ed2c2743021bb9df14bf5aff9a5c2b337efb" /v Remote /t REG_SZ /d "\sys\devices\soc0" /f >nul
            reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\Default\a3303f30cb6f353f5025ea6e40cc2ef7d4654c3c0e505fe5a04cc4b688cde003" /v Local /t REG_SZ /d "C:\Windows\System32\DriverStore\FileRepository\%NEW_SENSCFG%\soc_id" /f >nul
            reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\Default\a3303f30cb6f353f5025ea6e40cc2ef7d4654c3c0e505fe5a04cc4b688cde003" /v Remote /t REG_SZ /d "\sys\devices\soc0\soc_id" /f >nul
            reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\Default\2b214ddf3326016519afcb268f63623b80b91a65265277668e4d020d87dd9078" /v Local /t REG_SZ /d "C:\Windows\System32\DriverStore\FileRepository\%NEW_SENSCFG%\revision" /f >nul
            reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\Default\2b214ddf3326016519afcb268f63623b80b91a65265277668e4d020d87dd9078" /v Remote /t REG_SZ /d "\sys\devices\soc0\revision" /f >nul
            reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\Default\8f88be320664d18a70520d01269c4fc73ed74028721e60e41a1fe9c61fe490c6" /v Local /t REG_SZ /d "C:\Windows\System32\DriverStore\FileRepository\%NEW_SENSCFG%\platform_version" /f >nul
            reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\Default\8f88be320664d18a70520d01269c4fc73ed74028721e60e41a1fe9c61fe490c6" /v Remote /t REG_SZ /d "\sys\devices\soc0\platform_version" /f >nul
            reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\Default\a0124b002549cc2d59b3f54a22331eaa0a73255237842030cf5ca5f39ccb6358" /v Local /t REG_SZ /d "C:\Windows\System32\DriverStore\FileRepository\%NEW_SENSCFG%\platform_subtype_id" /f >nul
            reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\Default\a0124b002549cc2d59b3f54a22331eaa0a73255237842030cf5ca5f39ccb6358" /v Remote /t REG_SZ /d "\sys\devices\soc0\platform_subtype_id" /f >nul
            reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\Default\790f252e03915bac9c490effa92c253c1f6f37096ec20f530548cbcc18f57893" /v Local /t REG_SZ /d "C:\Windows\System32\DriverStore\FileRepository\%NEW_SENSCFG%\platform_subtype" /f >nul
            reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\Default\790f252e03915bac9c490effa92c253c1f6f37096ec20f530548cbcc18f57893" /v Remote /t REG_SZ /d "\sys\devices\soc0\platform_subtype" /f >nul
            reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\Default\1b86e9f30e6b65ca6648586f67860094e10e6b666781c87ef8c5be32262bde01" /v Local /t REG_SZ /d "C:\Windows\System32\DriverStore\FileRepository\%NEW_SENSCFG%\hw_platform" /f >nul
            reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\Default\1b86e9f30e6b65ca6648586f67860094e10e6b666781c87ef8c5be32262bde01" /v Remote /t REG_SZ /d "\sys\devices\soc0\hw_platform" /f >nul
        )
    )
    for %%R in (ACPI ADSS ADSP ADCM AUCD) do (
        for /f "delims=" %%A in ('reg query "HKLM\NP05J_SYS\%%C\Enum\%%R" 2^>nul') do (
            for /f "delims=" %%I in ('reg query "%%A" 2^>nul') do (
                for %%S in (qcpmicglink_8480 qcABD_8480 qcGLINK_8480 qcipcc_8480 QCIPC_ROUTER_8480 qcrpen_8480 qcSubsysThermalMgr_8480 qcbattminiclass_8480 qcadcm qcasd qcaucd QCASCD qcsubsys_8480 qci2c_8480 Np05jAudioAmp) do (
                    reg query "%%I" /v Service 2>nul | findstr /I /C:"%%S" >nul 2>&1 && (
                        reg add "%%I\Device Parameters\WDF" /v IdleInWorkingState /t REG_DWORD /d 0 /f >nul
                    )
                )
            )
        )
    )
    for /f "delims=" %%A in ('reg query "HKLM\NP05J_SYS\%%C\Enum\ACPI" 2^>nul') do (
        for /f "delims=" %%I in ('reg query "%%A" 2^>nul') do (
            reg query "%%I\Device Parameters\NSPM\SMMU" >nul 2>&1 && (
                reg add "%%I\Device Parameters\NSPM\SMMU" /v FastRPCCDSPCbIndex /t REG_BINARY /d 0b1415161718191a1b1c1d1e /f >nul
                reg add "%%I\Device Parameters\NSPM\SMMU" /v FastRPCADSPCbIndex /t REG_BINARY /d 06202122232425 /f >nul
                reg add "%%I\Device Parameters\NSPM\SMMU" /v FastRPCSMMUVABits /t REG_BINARY /d 0b20 /f >nul
                reg add "%%I\Device Parameters\NSPM\SMMU" /v FastRPCCDSPBounds /t REG_BINARY /d 0b020000000000000000000000007ffff0000000000080000000000000007ffff000 /f >nul
            )
            reg query "%%I\Device Parameters\NSPM\CNTRL" >nul 2>&1 && (
                reg add "%%I\Device Parameters\NSPM\CNTRL" /v DSPQueueMaxBatch /t REG_DWORD /d 16 /f >nul
                reg add "%%I\Device Parameters\NSPM\CNTRL" /v EnableIOCacheCoherency /t REG_DWORD /d 9 /f >nul
            )
        )
    )
    for %%T in (0 1) do (
        reg query "HKLM\NP05J_SYS\%%C\Services\QCIPC_ROUTER_8480\Parameters\%%T" >nul 2>&1 && (
            reg delete "HKLM\NP05J_SYS\%%C\Services\QCIPC_ROUTER_8480\Parameters\%%T\4" /f >nul 2>&1
            reg add "HKLM\NP05J_SYS\%%C\Services\QCIPC_ROUTER_8480\Parameters\%%T" /v MaxIntents /t REG_DWORD /d 4 /f >nul
            reg add "HKLM\NP05J_SYS\%%C\Services\QCIPC_ROUTER_8480\Parameters\%%T\3" /v Size /t REG_DWORD /d 17408 /f >nul
            reg add "HKLM\NP05J_SYS\%%C\Services\QCIPC_ROUTER_8480\Parameters\%%T\3" /v Count /t REG_DWORD /d 2 /f >nul
        )
        reg query "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0F0D\0\Device Parameters\Parameters\%%T" >nul 2>&1 && (
            reg delete "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0F0D\0\Device Parameters\Parameters\%%T\4" /f >nul 2>&1
            reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0F0D\0\Device Parameters\Parameters\%%T" /v MaxIntents /t REG_DWORD /d 4 /f >nul
            reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0F0D\0\Device Parameters\Parameters\%%T\3" /v Size /t REG_DWORD /d 17408 /f >nul
            reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0F0D\0\Device Parameters\Parameters\%%T\3" /v Count /t REG_DWORD /d 2 /f >nul
        )
    )
    for %%S in (Np05jStubPep Np05jThermalPerf QCASCD qcslimbus_8480 Np05jDisplayCtrl vmbus vpci hvsocket hvservice hvcrash PlutonQc QcTrEE QcTrEE_i) do (
        reg query "HKLM\NP05J_SYS\%%C\Services\%%S" >nul 2>&1
        if not errorlevel 1 (
            reg add "HKLM\NP05J_SYS\%%C\Services\%%S" /v Start /t REG_DWORD /d 4 /f >nul
        )
    )
    reg add "HKLM\NP05J_SYS\%%C\Control\GraphicsDrivers" /v TdrDelay /t REG_DWORD /d 5 /f >nul
    reg add "HKLM\NP05J_SYS\%%C\Control\GraphicsDrivers" /v TdrDdiDelay /t REG_DWORD /d 10 /f >nul
    reg add "HKLM\NP05J_SYS\%%C\Control\WMI\Autologger\nspmcdm" /v Start /t REG_DWORD /d 0 /f >nul
    reg add "HKLM\NP05J_SYS\%%C\Control\WMI\Autologger\nspmcdm\{E141B051-393C-4272-AE3D-F37D49546D61}" /v Enabled /t REG_DWORD /d 0 /f >nul
    reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\Default\e10dc05d0139f0928f2da411bee230b3d3f00fea7deab41f83b2c2efc9a88ee9" /v Local /t REG_SZ /d "C:\Windows\System32\drivers\np05j_adsp\libtfadsp_rx.so" /f >nul
    reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\Default\e10dc05d0139f0928f2da411bee230b3d3f00fea7deab41f83b2c2efc9a88ee9" /v Remote /t REG_SZ /d "\adsp\libtfadsp_rx.so" /f >nul
    reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\Default\4cbfddce67b237a784e9f4046eba13c59c1013de2d359b9550e9e4997f132a3c" /v Local /t REG_SZ /d "C:\Windows\System32\drivers\np05j_adsp\libtfadsp_rx.so" /f >nul
    reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\Default\4cbfddce67b237a784e9f4046eba13c59c1013de2d359b9550e9e4997f132a3c" /v Remote /t REG_SZ /d "\vendor\lib\rfsa\adsp\libtfadsp_rx.so" /f >nul
    reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\Default\c847a2758d363e82d8b8c4bbc91e92ade3b73d86ca15de68c2b371d352dc48ce" /v Local /t REG_SZ /d "C:\Windows\System32\drivers\np05j_adsp\libtfadsp_tx.so" /f >nul
    reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\Default\c847a2758d363e82d8b8c4bbc91e92ade3b73d86ca15de68c2b371d352dc48ce" /v Remote /t REG_SZ /d "\adsp\libtfadsp_tx.so" /f >nul
    reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\Default\5375d8eb8bbd334c90db95f326aae7b560e3eb2bb0b2f29c1c955d8fab3ef136" /v Local /t REG_SZ /d "C:\Windows\System32\drivers\np05j_adsp\libtfadsp_tx.so" /f >nul
    reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0F1B\0\Device Parameters\Mappings\FASTRPC\Default\5375d8eb8bbd334c90db95f326aae7b560e3eb2bb0b2f29c1c955d8fab3ef136" /v Remote /t REG_SZ /d "\vendor\lib\rfsa\adsp\libtfadsp_tx.so" /f >nul
    for /f "delims=" %%K in ('reg query "HKLM\NP05J_SYS\%%C\Control\Class\{4d36e97d-e325-11ce-bfc1-08002be10318}" 2^>nul') do (
        reg query "%%K" /v MatchingDeviceId 2>nul | findstr /I "0f1b" >nul 2>&1
        if not errorlevel 1 (
            reg query "%%K\ADSP" >nul 2>&1
            if not errorlevel 1 (
                reg add "%%K\ADSP" /v UefiLoadedSubsysDetectionConfig /t REG_DWORD /d 0 /f >nul
                reg add "%%K\ADSP" /v SubsysUefiLoadedImageAction /t REG_DWORD /d 1 /f >nul
                reg add "%%K\ADSP" /v SubsystemShutdownType /t REG_DWORD /d 0 /f >nul
            )
        )
    )
    if defined NEW_QCDX (
        reg query "HKLM\NP05J_SYS\%%C\Services\QCDX" >nul 2>&1
        if not errorlevel 1 (
            reg add "HKLM\NP05J_SYS\%%C\Services\QCDX" /v ImagePath /t REG_EXPAND_SZ /d "\SystemRoot\System32\DriverStore\FileRepository\%NEW_QCDX%\qcdxkm8480.sys" /f >nul
            reg add "HKLM\NP05J_SYS\%%C\Services\QCDX" /v Start /t REG_DWORD /d 3 /f >nul
        )
    )
    for /f "delims=" %%K in ('reg query "HKLM\NP05J_SYS\%%C\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}" 2^>nul') do (
        reg query "%%K" /v AcpiBaseFile >nul 2>&1
        if not errorlevel 1 (
            reg delete "%%K" /v GmuFwFile /f >nul 2>&1
            reg add "%%K\Miniport\GRAPHICS\A8x" /v SleepMode /t REG_DWORD /d 3 /f >nul
            reg add "%%K\Miniport\GRAPHICS\A8x" /v DisableICG /t REG_DWORD /d 0 /f >nul
            reg add "%%K\Miniport\GRAPHICS\A8x" /v DisableGmuACD /t REG_DWORD /d 1 /f >nul
            reg add "%%K\Miniport\GRAPHICS\A8x" /v DisableGmuClx /t REG_DWORD /d 1 /f >nul
            reg add "%%K\Miniport\GRAPHICS\A8x" /v DisableGmuPclxIff /t REG_DWORD /d 1 /f >nul
            reg add "%%K\Miniport\GRAPHICS\A8x" /v DisableBcl /t REG_DWORD /d 1 /f >nul
            reg add "%%K\Miniport\GRAPHICS\A8x" /v PwrBdgtMode /t REG_DWORD /d 0 /f >nul
            reg add "%%K\Miniport\GRAPHICS\A8x" /v DisableCPCrashDump /t REG_DWORD /d 1 /f >nul
            reg add "%%K\Miniport\GRAPHICS\A8x" /v ConcurrentResolveUnresolveEnabled /t REG_DWORD /d 1 /f >nul
            reg add "%%K\Miniport\GRAPHICS\A8x" /v DisableGpuPerfMode /t REG_DWORD /d 1 /f >nul
            reg add "%%K\Miniport\GRAPHICS\A8x" /v Preemption /t REG_DWORD /d 16 /f >nul
            reg add "%%K\Miniport\GRAPHICS\A8x" /v DisableGmemPreemptPool /t REG_DWORD /d 0 /f >nul
            reg add "%%K\Miniport\GRAPHICS\A8x" /v GmemPreemptPoolSize /t REG_DWORD /d 6 /f >nul
            reg add "%%K\Miniport\GRAPHICS\A8x" /v disablePreemptionTelemetry /t REG_DWORD /d 1 /f >nul
            reg add "%%K\Miniport\GRAPHICS\DCVS" /v IncreaseFilterBw /t REG_DWORD /d 655360 /f >nul
            reg add "%%K\Miniport\GRAPHICS\DCVS" /v DecreaseFilterBw /t REG_DWORD /d 65536 /f >nul
            reg add "%%K\Miniport\GRAPHICS\DCVS" /v TargetBusyPct /t REG_DWORD /d 48 /f >nul
            reg add "%%K\Miniport\GRAPHICS\DCVS" /v SampleRate /t REG_DWORD /d 120 /f >nul
            reg add "%%K\Miniport\GRAPHICS\DCVS" /v GpuResetValue /t REG_DWORD /d 342000000 /f >nul
            reg add "%%K\Miniport\GRAPHICS\DCVS" /v BusResetValue /t REG_DWORD /d 3000 /f >nul
            reg add "%%K\Miniport\DISPLAY" /v PreventPowerCollapse /t REG_DWORD /d 1 /f >nul
        )
    )
    for /f "delims=" %%K in ('reg query "HKLM\NP05J_SYS\%%C\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}" 2^>nul') do (
        reg query "%%K" /v MatchingDeviceId 2>nul | findstr /I "110e" >nul 2>&1
        if not errorlevel 1 (
            reg add "%%K" /v PCIEPolicy /t REG_DWORD /d 1 /f >nul
            reg add "%%K" /v ASPMValue /t REG_DWORD /d 72 /f >nul
            reg add "%%K" /v *RSS /t REG_SZ /d "1" /f >nul
            reg add "%%K" /v *NumRSSQueues /t REG_SZ /d "4" /f >nul
            reg add "%%K" /v *RSSProfile /t REG_SZ /d "4" /f >nul
            reg add "%%K" /v *RssBaseProcNumber /t REG_SZ /d "2" /f >nul
            reg add "%%K" /v enableTsoOffload /t REG_DWORD /d 1 /f >nul
            reg add "%%K" /v enableRscOffload /t REG_DWORD /d 1 /f >nul
            reg add "%%K" /v RxBufferBudget /t REG_DWORD /d 4096 /f >nul
            reg add "%%K" /v dpBudget /t REG_DWORD /d 2048 /f >nul
            reg add "%%K" /v NbufPoolCnt /t REG_DWORD /d 1024 /f >nul
            reg add "%%K" /v dataTputPrint /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v dataPathPrintLevel /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v AcpiBandEdgeEnable /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v TxBfeeEnable /t REG_DWORD /d 1 /f >nul
            reg add "%%K" /v IdlePowerSave /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v ProtocolPowerSave /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v LowPowerListenEnable /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v psQpower /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v gEnableModulatedDTIM /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v gOlEnableDynamicDTIM /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v uapsdEnabledBE /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v uapsdEnabledBK /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v uapsdEnabledVI /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v uapsdEnabledVO /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v wmmacEnable /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v RejectLegacySecBeAp /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v DisableDynamicSMPS /t REG_DWORD /d 1 /f >nul
            reg add "%%K" /v smPowerSaveState /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v chainMask5G /t REG_DWORD /d 51 /f >nul
            reg add "%%K" /v MloMode /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v MloT2LMNegSupported /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v EnableMCS1213 /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v supportMode160 /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v bmissFirstBcnt /t REG_DWORD /d 24 /f >nul
            reg add "%%K" /v bmissFinalBcnt /t REG_DWORD /d 24 /f >nul
            reg add "%%K" /v keepAliveMethod /t REG_DWORD /d 1 /f >nul
            reg add "%%K" /v keepAliveInterval /t REG_DWORD /d 15 /f >nul
            reg add "%%K" /v ftEnable /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v roamDFSEnable /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v enableRssiRoaming /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v roamPrefer5GHz /t REG_DWORD /d 1 /f >nul
            reg add "%%K" /v EnableBtCoexConfig /t REG_DWORD /d 1 /f >nul
            reg add "%%K" /v dualMacFeatureDisable /t REG_DWORD /d 1 /f >nul
            reg add "%%K" /v EnableTWT /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v BroadcastTWT /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v DisableStaRoamScan /t REG_DWORD /d 1 /f >nul
            reg add "%%K" /v GreenTxEnable /t REG_DWORD /d 0 /f >nul
            reg add "%%K" /v DisableSocRetention /t REG_DWORD /d 1 /f >nul
            reg add "%%K" /v roamPolicy /t REG_SZ /d "1" /f >nul
            reg add "%%K" /v StaPreferredBand /t REG_SZ /d "3" /f >nul
            reg add "%%K" /v StaWirelessMode /t REG_SZ /d "13" /f >nul
        )
    )
    for /f "delims=" %%K in ('reg query "HKLM\NP05J_SYS\%%C\Control\GraphicsDrivers\Configuration" 2^>nul ^| findstr /I "HQZ05011"') do (
        reg delete "%%K" /f >nul 2>&1
    )
    for /f "delims=" %%K in ('reg query "HKLM\NP05J_SYS\%%C\Control\Class\{e0cbf06c-cd8b-4647-bb8a-263b43f0f974}" 2^>nul') do (
        reg query "%%K" /v MatchingDeviceId 2>nul | findstr /I "0f6b" >nul 2>&1
        if not errorlevel 1 (
            reg add "%%K\Parameters" /v DebugFlags /t REG_DWORD /d 0 /f >nul
            reg add "%%K\Parameters" /v DebugLevel /t REG_DWORD /d 0 /f >nul
            reg add "%%K\Parameters" /v HciDumpRawDataForEventsNotDecoded /t REG_DWORD /d 0 /f >nul
            reg add "%%K\Parameters" /v AclDumpRawData /t REG_DWORD /d 0 /f >nul
        )
    )
    reg add "HKLM\NP05J_SYS\%%C\Control\Session Manager\Environment" /v ADSP_LIBRARY_PATH /t REG_EXPAND_SZ /d "C:\QNN_V79;C:\Windows\System32" /f >nul
    reg add "HKLM\NP05J_SYS\%%C\Control\Session Manager\Environment" /v DSP_LIBRARY_PATH /t REG_EXPAND_SZ /d "C:\QNN_V79;C:\Windows\System32" /f >nul
    reg add "HKLM\NP05J_SYS\%%C\Control\Session Manager\Environment" /v QNN_V79_HOME /t REG_SZ /d "C:\QNN_V79" /f >nul
    reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0FF0\0\Device Parameters\Mappings\CDSP\Default\181d111fc9132379fe724499e5e46bd283d068c3c1dd2f367ad57ccdf67c0c30" /v Local /t REG_SZ /d "C:\QNN_V79\libQnnHtpV79Skel.so" /f >nul
    reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0FF0\0\Device Parameters\Mappings\CDSP\Default\181d111fc9132379fe724499e5e46bd283d068c3c1dd2f367ad57ccdf67c0c30" /v Remote /t REG_SZ /d "\cdsp\libqnnhtpv79skel.so" /f >nul
    reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0FF0\0\Device Parameters\Mappings\CDSP\Default\7c7c917564d4bf34618a1292119d2f7636e3fba7fb9e81bd07805398db825127" /v Local /t REG_SZ /d "C:\QNN_V79\libQnnHtpV79Skel.so" /f >nul
    reg add "HKLM\NP05J_SYS\%%C\Enum\ACPI\QCOM0FF0\0\Device Parameters\Mappings\CDSP\Default\7c7c917564d4bf34618a1292119d2f7636e3fba7fb9e81bd07805398db825127" /v Remote /t REG_SZ /d "\vendor\lib\rfsa\adsp\libqnnhtpv79skel.so" /f >nul
)
call :UnloadHive HKLM\NP05J_SYS
reg unload HKLM\NP05J_SW >nul 2>&1
reg load HKLM\NP05J_SW "%DrivePath%\Windows\System32\config\SOFTWARE" >nul 2>&1
if not errorlevel 1 (
    call :UnlockHiveSw4
    reg add "HKLM\NP05J_SW\Microsoft\Windows\CurrentVersion\AutoRotation" /v Enable /t REG_DWORD /d 1 /f >nul 2>&1
    reg add "HKLM\NP05J_SW\Microsoft\Windows\CurrentVersion\AutoRotation" /v SlateEnable /t REG_DWORD /d 1 /f >nul 2>&1
    reg add "HKLM\NP05J_SW\Microsoft\Windows\CurrentVersion\AutoRotation" /v SensorPresent /t REG_DWORD /d 1 /f >nul 2>&1
    call :UnloadHive HKLM\NP05J_SW
)

echo [5/5] Deploying WDAC SiPolicy + Checking mounted EFI System Partition ^(ESP^) for Production Secure Boot BCD...
if exist ".\components\Devices\NP05J\Signature\SecureBoot\Np05jSiPolicy.p7b" (
    mkdir "%DrivePath%\Windows\System32\CodeIntegrity" >nul 2>&1
    copy /Y ".\components\Devices\NP05J\Signature\SecureBoot\Np05jSiPolicy.p7b" "%DrivePath%\Windows\System32\CodeIntegrity\SiPolicy.p7b" >nul 2>&1
)
set "ESP_FOUND="
for %%D in (C D E F G H I J K L M N O P Q R S T U V W Y Z) do (
    if not defined ESP_FOUND (
        if /I not "%%D:"=="%SystemDrive%" (
            if exist "%%D:\EFI\Microsoft\Boot\BCD" set "ESP_FOUND=%%D:"
        )
    )
)
if defined ESP_FOUND (
    echo   [ESP] Found offline BCD on %ESP_FOUND%\EFI\Microsoft\Boot\BCD - deploying SiPolicy.p7b + Production SB BCD ^(NO Test Mode^)...
    if exist ".\components\Devices\NP05J\Signature\SecureBoot\Np05jSiPolicy.p7b" (
        copy /Y ".\components\Devices\NP05J\Signature\SecureBoot\Np05jSiPolicy.p7b" "%ESP_FOUND%\EFI\Microsoft\Boot\SiPolicy.p7b" >nul 2>&1
    )
    bcdedit /store "%ESP_FOUND%\EFI\Microsoft\Boot\BCD" /deletevalue {default} testsigning >nul 2>&1
    bcdedit /store "%ESP_FOUND%\EFI\Microsoft\Boot\BCD" /deletevalue {default} nointegritychecks >nul 2>&1
    bcdedit /store "%ESP_FOUND%\EFI\Microsoft\Boot\BCD" /deletevalue {default} flightsigning >nul 2>&1
    bcdedit /store "%ESP_FOUND%\EFI\Microsoft\Boot\BCD" /deletevalue {default} debug >nul 2>&1
    bcdedit /store "%ESP_FOUND%\EFI\Microsoft\Boot\BCD" /deletevalue {default} bootdebug >nul 2>&1
    bcdedit /store "%ESP_FOUND%\EFI\Microsoft\Boot\BCD" /deletevalue {bootmgr} bootdebug >nul 2>&1
    bcdedit /store "%ESP_FOUND%\EFI\Microsoft\Boot\BCD" /deletevalue {bootmgr} testsigning >nul 2>&1
    bcdedit /store "%ESP_FOUND%\EFI\Microsoft\Boot\BCD" /deletevalue {bootmgr} nointegritychecks >nul 2>&1
    bcdedit /store "%ESP_FOUND%\EFI\Microsoft\Boot\BCD" /set {default} hypervisorlaunchtype off >nul 2>&1
) else (
    echo   [INFO] No offline ESP drive letter mounted ^(non-fatal; boot-np05j-s5-prod-v42-sb.img auto-syncs SiPolicy.p7b at boot^).
)

echo [DONE] Offline Production SB deployment complete on %DrivePath%! Boot with: fastboot boot boot-np05j-s5-prod-v42-sb.img
echo.
if not "%AS_SYSTEM%"=="1" pause
exit /b 0

:ApplySysGuardsForCS
set "NP05J_CS=%~1"
reg delete "HKLM\NP05J_SYS\%NP05J_CS%\Control\Power" /v CsEnabled /f >nul 2>&1
reg delete "HKLM\NP05J_SYS\%NP05J_CS%\Control\Power" /v PlatformAoAcOverride /f >nul 2>&1
reg add "HKLM\NP05J_SYS\%NP05J_CS%\Control\Power" /v HibernateEnabled /t REG_DWORD /d 0 /f >nul
reg add "HKLM\NP05J_SYS\%NP05J_CS%\Services\Np05jHwDaemon" /v Type /t REG_DWORD /d 16 /f >nul
reg add "HKLM\NP05J_SYS\%NP05J_CS%\Services\Np05jHwDaemon" /v Start /t REG_DWORD /d 2 /f >nul
reg add "HKLM\NP05J_SYS\%NP05J_CS%\Services\Np05jHwDaemon" /v DelayedAutostart /t REG_DWORD /d 0 /f >nul
reg add "HKLM\NP05J_SYS\%NP05J_CS%\Services\Np05jHwDaemon" /v ErrorControl /t REG_DWORD /d 1 /f >nul
reg add "HKLM\NP05J_SYS\%NP05J_CS%\Services\Np05jHwDaemon" /v ImagePath /t REG_EXPAND_SZ /d "\"%%ProgramFiles%%\NP05J\Np05jHwDaemon.exe\"" /f >nul
reg add "HKLM\NP05J_SYS\%NP05J_CS%\Services\Np05jHwDaemon\Parameters" /v GpuPowerTier /t REG_DWORD /d 4 /f >nul
reg add "HKLM\NP05J_SYS\%NP05J_CS%\Services\Np05jHwDaemon\Parameters" /v GpuTierApplied /t REG_DWORD /d 4 /f >nul
reg add "HKLM\NP05J_SYS\%NP05J_CS%\Services\Np05jHwDaemon\Parameters" /v GpuDcvsPreset /t REG_DWORD /d 1 /f >nul
reg add "HKLM\NP05J_SYS\%NP05J_CS%\Services\Np05jHwDaemon\Parameters" /v GpuPolicyCustom /t REG_DWORD /d 0 /f >nul
reg add "HKLM\NP05J_SYS\%NP05J_CS%\Services\Np05jHwDaemon\Parameters" /v GpuTierMaxSafe /t REG_DWORD /d 4 /f >nul
reg add "HKLM\NP05J_SYS\%NP05J_CS%\Services\Np05jHwDaemon\Parameters" /v GpuRollbackCount /t REG_DWORD /d 0 /f >nul
reg add "HKLM\NP05J_SYS\%NP05J_CS%\Services\Np05jHwDaemon\Parameters" /v GpuLastRollbackFaults /t REG_DWORD /d 0 /f >nul
reg add "HKLM\NP05J_SYS\%NP05J_CS%\Services\Np05jHwDaemon\Parameters" /v GpuAutoRollback /t REG_DWORD /d 1 /f >nul
reg add "HKLM\NP05J_SYS\%NP05J_CS%\Services\Np05jHwDaemon\Parameters" /v CoolPowerSettingsEnable /t REG_DWORD /d 0 /f >nul
reg add "HKLM\NP05J_SYS\%NP05J_CS%\Services\Np05jHwDaemon\Parameters" /v DebugLogEnable /t REG_DWORD /d 0 /f >nul
reg add "HKLM\NP05J_SYS\%NP05J_CS%\Services\Np05jHwDaemon\Parameters" /v PowerLongSlideToShutdown /t REG_DWORD /d 1 /f >nul
reg add "HKLM\NP05J_SYS\%NP05J_CS%\Services\Np05jHwDaemon\Parameters" /v EnforceSleepButtons /t REG_DWORD /d 1 /f >nul
reg add "HKLM\NP05J_SYS\%NP05J_CS%\Services\Np05jHwDaemon\Parameters" /v Haptics4DEnable /t REG_DWORD /d 0 /f >nul
reg add "HKLM\NP05J_SYS\%NP05J_CS%\Services\Np05jButtonsHall\Parameters" /v PowerButtonEnable /t REG_DWORD /d 1 /f >nul
reg add "HKLM\NP05J_SYS\%NP05J_CS%\Services\Np05jButtonsHall\Parameters" /v HallLidSleepEnable /t REG_DWORD /d 1 /f >nul
reg add "HKLM\NP05J_SYS\%NP05J_CS%\Services\Np05jButtonsHall\Parameters" /v PowerLongPressMs /t REG_DWORD /d 1500 /f >nul
reg add "HKLM\NP05J_SYS\%NP05J_CS%\Services\Np05jButtonsHall\Parameters" /v WakeEscalateEnable /t REG_DWORD /d 1 /f >nul
reg add "HKLM\NP05J_SYS\%NP05J_CS%\Control\NP05J\IntSteerBoot" /v SteeringMode /t REG_DWORD /d 4 /f >nul
reg add "HKLM\NP05J_SYS\%NP05J_CS%\Control\Power\User\PowerSchemes" /v ActivePowerScheme /t REG_SZ /d "381b4222-f694-41f0-9685-ff5bb260df2e" /f >nul
set "NP05J_BAL=HKLM\NP05J_SYS\%NP05J_CS%\Control\Power\User\PowerSchemes\381b4222-f694-41f0-9685-ff5bb260df2e\54533251-82be-4824-96c1-47b60b740d00"
reg add "%NP05J_BAL%\5d76a2ca-e8c0-402f-a133-2158492d58ad" /v ACSettingIndex /t REG_DWORD /d 0 /f >nul
reg add "%NP05J_BAL%\5d76a2ca-e8c0-402f-a133-2158492d58ad" /v DCSettingIndex /t REG_DWORD /d 0 /f >nul
reg add "%NP05J_BAL%\893dee8e-2bef-41e0-89c6-b55d0929964c" /v ACSettingIndex /t REG_DWORD /d 5 /f >nul
reg add "%NP05J_BAL%\893dee8e-2bef-41e0-89c6-b55d0929964c" /v DCSettingIndex /t REG_DWORD /d 5 /f >nul
reg add "%NP05J_BAL%\893dee8e-2bef-41e0-89c6-b55d0929964d" /v ACSettingIndex /t REG_DWORD /d 5 /f >nul
reg add "%NP05J_BAL%\893dee8e-2bef-41e0-89c6-b55d0929964d" /v DCSettingIndex /t REG_DWORD /d 5 /f >nul
reg add "%NP05J_BAL%\bc5038f7-23e0-4960-96da-33abaf5935ec" /v ACSettingIndex /t REG_DWORD /d 100 /f >nul
reg add "%NP05J_BAL%\bc5038f7-23e0-4960-96da-33abaf5935ec" /v DCSettingIndex /t REG_DWORD /d 85 /f >nul
reg add "%NP05J_BAL%\bc5038f7-23e0-4960-96da-33abaf5935ed" /v ACSettingIndex /t REG_DWORD /d 100 /f >nul
reg add "%NP05J_BAL%\bc5038f7-23e0-4960-96da-33abaf5935ed" /v DCSettingIndex /t REG_DWORD /d 80 /f >nul
reg add "%NP05J_BAL%\be337238-0d82-4146-a960-4f3749d470c7" /v ACSettingIndex /t REG_DWORD /d 3 /f >nul
reg add "%NP05J_BAL%\be337238-0d82-4146-a960-4f3749d470c7" /v DCSettingIndex /t REG_DWORD /d 3 /f >nul
reg add "%NP05J_BAL%\45bcc044-d885-43e2-8605-ee0ec6e96b59" /v ACSettingIndex /t REG_DWORD /d 60 /f >nul
reg add "%NP05J_BAL%\45bcc044-d885-43e2-8605-ee0ec6e96b59" /v DCSettingIndex /t REG_DWORD /d 50 /f >nul
reg add "%NP05J_BAL%\06cadf0e-64ed-448a-8927-ce7bf90eb35d" /v ACSettingIndex /t REG_DWORD /d 65 /f >nul
reg add "%NP05J_BAL%\06cadf0e-64ed-448a-8927-ce7bf90eb35d" /v DCSettingIndex /t REG_DWORD /d 75 /f >nul
reg add "%NP05J_BAL%\06cadf0e-64ed-448a-8927-ce7bf90eb35e" /v ACSettingIndex /t REG_DWORD /d 70 /f >nul
reg add "%NP05J_BAL%\06cadf0e-64ed-448a-8927-ce7bf90eb35e" /v DCSettingIndex /t REG_DWORD /d 80 /f >nul
reg add "%NP05J_BAL%\12a0ab44-fe28-4fa9-b3bd-4b64f44960a6" /v ACSettingIndex /t REG_DWORD /d 35 /f >nul
reg add "%NP05J_BAL%\12a0ab44-fe28-4fa9-b3bd-4b64f44960a6" /v DCSettingIndex /t REG_DWORD /d 45 /f >nul
reg add "%NP05J_BAL%\12a0ab44-fe28-4fa9-b3bd-4b64f44960a7" /v ACSettingIndex /t REG_DWORD /d 40 /f >nul
reg add "%NP05J_BAL%\12a0ab44-fe28-4fa9-b3bd-4b64f44960a7" /v DCSettingIndex /t REG_DWORD /d 50 /f >nul
reg add "%NP05J_BAL%\465e1f50-b610-473a-ab58-00d1077dc418" /v ACSettingIndex /t REG_DWORD /d 0 /f >nul
reg add "%NP05J_BAL%\465e1f50-b610-473a-ab58-00d1077dc418" /v DCSettingIndex /t REG_DWORD /d 0 /f >nul
reg add "%NP05J_BAL%\465e1f50-b610-473a-ab58-00d1077dc419" /v ACSettingIndex /t REG_DWORD /d 0 /f >nul
reg add "%NP05J_BAL%\465e1f50-b610-473a-ab58-00d1077dc419" /v DCSettingIndex /t REG_DWORD /d 0 /f >nul
reg add "%NP05J_BAL%\40fbefc7-2e9d-4d25-a185-0cfd8574bac6" /v ACSettingIndex /t REG_DWORD /d 0 /f >nul
reg add "%NP05J_BAL%\40fbefc7-2e9d-4d25-a185-0cfd8574bac6" /v DCSettingIndex /t REG_DWORD /d 0 /f >nul
reg add "%NP05J_BAL%\40fbefc7-2e9d-4d25-a185-0cfd8574bac7" /v ACSettingIndex /t REG_DWORD /d 0 /f >nul
reg add "%NP05J_BAL%\40fbefc7-2e9d-4d25-a185-0cfd8574bac7" /v DCSettingIndex /t REG_DWORD /d 0 /f >nul
reg add "%NP05J_BAL%\984cf492-3bed-4488-a8f9-4286c97bf5aa" /v ACSettingIndex /t REG_DWORD /d 1 /f >nul
reg add "%NP05J_BAL%\984cf492-3bed-4488-a8f9-4286c97bf5aa" /v DCSettingIndex /t REG_DWORD /d 1 /f >nul
reg add "%NP05J_BAL%\984cf492-3bed-4488-a8f9-4286c97bf5ab" /v ACSettingIndex /t REG_DWORD /d 2 /f >nul
reg add "%NP05J_BAL%\984cf492-3bed-4488-a8f9-4286c97bf5ab" /v DCSettingIndex /t REG_DWORD /d 2 /f >nul
reg add "%NP05J_BAL%\d8edeb9b-95cf-4f95-a73c-b061973693c8" /v ACSettingIndex /t REG_DWORD /d 2 /f >nul
reg add "%NP05J_BAL%\d8edeb9b-95cf-4f95-a73c-b061973693c8" /v DCSettingIndex /t REG_DWORD /d 2 /f >nul
reg add "%NP05J_BAL%\d8edeb9b-95cf-4f95-a73c-b061973693c9" /v ACSettingIndex /t REG_DWORD /d 2 /f >nul
reg add "%NP05J_BAL%\d8edeb9b-95cf-4f95-a73c-b061973693c9" /v DCSettingIndex /t REG_DWORD /d 2 /f >nul
reg add "%NP05J_BAL%\bae08b81-2d5e-4688-ad6a-13243356654b" /v ACSettingIndex /t REG_DWORD /d 4 /f >nul
reg add "%NP05J_BAL%\bae08b81-2d5e-4688-ad6a-13243356654b" /v DCSettingIndex /t REG_DWORD /d 4 /f >nul
reg add "%NP05J_BAL%\94d3a615-a899-4ac5-ae2b-e4d8f634367f" /v ACSettingIndex /t REG_DWORD /d 1 /f >nul
reg add "%NP05J_BAL%\94d3a615-a899-4ac5-ae2b-e4d8f634367f" /v DCSettingIndex /t REG_DWORD /d 1 /f >nul
reg add "%NP05J_BAL%\fddc842b-8364-4edc-94cf-c17f60de1c80" /v ACSettingIndex /t REG_DWORD /d 10 /f >nul
reg add "%NP05J_BAL%\fddc842b-8364-4edc-94cf-c17f60de1c80" /v DCSettingIndex /t REG_DWORD /d 5 /f >nul
reg add "HKLM\NP05J_SYS\%NP05J_CS%\Control\Power\User\PowerSchemes\381b4222-f694-41f0-9685-ff5bb260df2e\0012ee47-9041-4b5d-9b77-535fba8b1442\6738e2c4-e8a5-4a42-b16a-e040e769756e" /v ACSettingIndex /t REG_DWORD /d 0 /f >nul
reg add "HKLM\NP05J_SYS\%NP05J_CS%\Control\Power\User\PowerSchemes\381b4222-f694-41f0-9685-ff5bb260df2e\0012ee47-9041-4b5d-9b77-535fba8b1442\6738e2c4-e8a5-4a42-b16a-e040e769756e" /v DCSettingIndex /t REG_DWORD /d 0 /f >nul
reg add "HKLM\NP05J_SYS\%NP05J_CS%\Control\Power\User\PowerSchemes\381b4222-f694-41f0-9685-ff5bb260df2e\501a4d13-42af-4429-9fd1-a8218c268e20\ee12f906-d277-404b-b6da-e5fa1a576df5" /v ACSettingIndex /t REG_DWORD /d 0 /f >nul
reg add "HKLM\NP05J_SYS\%NP05J_CS%\Control\Power\User\PowerSchemes\381b4222-f694-41f0-9685-ff5bb260df2e\501a4d13-42af-4429-9fd1-a8218c268e20\ee12f906-d277-404b-b6da-e5fa1a576df5" /v DCSettingIndex /t REG_DWORD /d 0 /f >nul
reg add "HKLM\NP05J_SYS\%NP05J_CS%\Control\Power\User\PowerSchemes\381b4222-f694-41f0-9685-ff5bb260df2e\2a737441-1930-4402-8d77-b2bebba308a3\48e6b7a6-50f5-4782-a5d4-53bb8f07e226" /v ACSettingIndex /t REG_DWORD /d 0 /f >nul
reg add "HKLM\NP05J_SYS\%NP05J_CS%\Control\Power\User\PowerSchemes\381b4222-f694-41f0-9685-ff5bb260df2e\2a737441-1930-4402-8d77-b2bebba308a3\48e6b7a6-50f5-4782-a5d4-53bb8f07e226" /v DCSettingIndex /t REG_DWORD /d 0 /f >nul
reg add "HKLM\NP05J_SYS\%NP05J_CS%\Control\Power\User\PowerSchemes\381b4222-f694-41f0-9685-ff5bb260df2e\19cbb8fa-5279-450e-9fac-8a3d5fedd0c1\12bbebe6-58d6-4636-95bb-3217ef867c1a" /v ACSettingIndex /t REG_DWORD /d 0 /f >nul
reg add "HKLM\NP05J_SYS\%NP05J_CS%\Control\Power\User\PowerSchemes\381b4222-f694-41f0-9685-ff5bb260df2e\19cbb8fa-5279-450e-9fac-8a3d5fedd0c1\12bbebe6-58d6-4636-95bb-3217ef867c1a" /v DCSettingIndex /t REG_DWORD /d 1 /f >nul
reg add "HKLM\NP05J_SYS\%NP05J_CS%\Control\Power\User\PowerSchemes\381b4222-f694-41f0-9685-ff5bb260df2e\7516b95f-f776-4464-8c53-06167f40cc99\3c0bc021-c8a8-4e07-a973-6b14cbcb2b7e" /v ACSettingIndex /t REG_DWORD /d 600 /f >nul
reg add "HKLM\NP05J_SYS\%NP05J_CS%\Control\Power\User\PowerSchemes\381b4222-f694-41f0-9685-ff5bb260df2e\7516b95f-f776-4464-8c53-06167f40cc99\3c0bc021-c8a8-4e07-a973-6b14cbcb2b7e" /v DCSettingIndex /t REG_DWORD /d 300 /f >nul
reg add "HKLM\NP05J_SYS\%NP05J_CS%\Control\Power\User\PowerSchemes\381b4222-f694-41f0-9685-ff5bb260df2e\238c9fa8-0aad-41ed-83f4-97be242c8f20\29f6c1db-86da-48c5-9fdb-f2b67b1f44da" /v ACSettingIndex /t REG_DWORD /d 900 /f >nul
reg add "HKLM\NP05J_SYS\%NP05J_CS%\Control\Power\User\PowerSchemes\381b4222-f694-41f0-9685-ff5bb260df2e\238c9fa8-0aad-41ed-83f4-97be242c8f20\29f6c1db-86da-48c5-9fdb-f2b67b1f44da" /v DCSettingIndex /t REG_DWORD /d 300 /f >nul
for %%G in (381b4222-f694-41f0-9685-ff5bb260df2e 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c a1841308-3541-4fab-bc81-f71556f20b4a) do (
    reg add "HKLM\NP05J_SYS\%NP05J_CS%\Control\Power\User\PowerSchemes\%%G\54533251-82be-4824-96c1-47b60b740d00\0cc5b647-c1df-4637-891a-dec35c318583" /v ACSettingIndex /t REG_DWORD /d 100 /f >nul
    reg add "HKLM\NP05J_SYS\%NP05J_CS%\Control\Power\User\PowerSchemes\%%G\54533251-82be-4824-96c1-47b60b740d00\0cc5b647-c1df-4637-891a-dec35c318583" /v DCSettingIndex /t REG_DWORD /d 100 /f >nul
    reg add "HKLM\NP05J_SYS\%NP05J_CS%\Control\Power\User\PowerSchemes\%%G\54533251-82be-4824-96c1-47b60b740d00\0cc5b647-c1df-4637-891a-dec35c318584" /v ACSettingIndex /t REG_DWORD /d 100 /f >nul
    reg add "HKLM\NP05J_SYS\%NP05J_CS%\Control\Power\User\PowerSchemes\%%G\54533251-82be-4824-96c1-47b60b740d00\0cc5b647-c1df-4637-891a-dec35c318584" /v DCSettingIndex /t REG_DWORD /d 100 /f >nul
    reg add "HKLM\NP05J_SYS\%NP05J_CS%\Control\Power\User\PowerSchemes\%%G\48672f38-7a9a-4bb2-8bf8-3d85be19de4e\2bfc24f9-5ea2-4801-8213-3dbae01aa39d" /v ACSettingIndex /t REG_DWORD /d 4 /f >nul
    reg add "HKLM\NP05J_SYS\%NP05J_CS%\Control\Power\User\PowerSchemes\%%G\48672f38-7a9a-4bb2-8bf8-3d85be19de4e\2bfc24f9-5ea2-4801-8213-3dbae01aa39d" /v DCSettingIndex /t REG_DWORD /d 4 /f >nul
    reg add "HKLM\NP05J_SYS\%NP05J_CS%\Control\Power\User\PowerSchemes\%%G\48672f38-7a9a-4bb2-8bf8-3d85be19de4e\73cde64d-d720-4bb2-a860-c755afe77ef2" /v ACSettingIndex /t REG_DWORD /d 100 /f >nul
    reg add "HKLM\NP05J_SYS\%NP05J_CS%\Control\Power\User\PowerSchemes\%%G\48672f38-7a9a-4bb2-8bf8-3d85be19de4e\73cde64d-d720-4bb2-a860-c755afe77ef2" /v DCSettingIndex /t REG_DWORD /d 100 /f >nul
    for %%B in (7648efa3-dd9c-4e3e-b566-50f929386280 96996bc0-ad50-47ec-923b-6f41874dd9eb 5ca83367-6e45-459f-a27b-476b1d01c936) do (
        reg add "HKLM\NP05J_SYS\%NP05J_CS%\Control\Power\User\PowerSchemes\%%G\4f971e89-eebd-4455-a8de-9e59040e7347\%%B" /v ACSettingIndex /t REG_DWORD /d 1 /f >nul
        reg add "HKLM\NP05J_SYS\%NP05J_CS%\Control\Power\User\PowerSchemes\%%G\4f971e89-eebd-4455-a8de-9e59040e7347\%%B" /v DCSettingIndex /t REG_DWORD /d 1 /f >nul
    )
    reg add "HKLM\NP05J_SYS\%NP05J_CS%\Control\Power\User\PowerSchemes\%%G\238c9fa8-0aad-41ed-83f4-97be242c8f20\9d7815a6-7ee4-497e-8888-515a05f02364" /v ACSettingIndex /t REG_DWORD /d 0 /f >nul
    reg add "HKLM\NP05J_SYS\%NP05J_CS%\Control\Power\User\PowerSchemes\%%G\238c9fa8-0aad-41ed-83f4-97be242c8f20\9d7815a6-7ee4-497e-8888-515a05f02364" /v DCSettingIndex /t REG_DWORD /d 0 /f >nul
)
if exist "%DrivePath%\Windows\System32\Np05jIntSteerBoot.exe" (
    reg query "HKLM\NP05J_SYS\%NP05J_CS%\Control\Session Manager" /v BootExecute 2>nul | find /I "Np05jIntSteerBoot" >nul || call :AppendBootExec "HKLM\NP05J_SYS\%NP05J_CS%\Control\Session Manager"
)
exit /b 0

:UnlockHiveSys2
set "ACL_F=%SystemRoot%\Temp\np05j_acl_sys2.txt"
>"%ACL_F%" echo =NP05J_SYS
>>"%ACL_F%" echo NP05J_SYS\Setup
for %%C in (ControlSet001 ControlSet002) do (
    >>"%ACL_F%" echo =NP05J_SYS\%%C\Control
    >>"%ACL_F%" echo NP05J_SYS\%%C\Control\Power
    >>"%ACL_F%" echo NP05J_SYS\%%C\Control\Session Manager
    >>"%ACL_F%" echo NP05J_SYS\%%C\Control\PriorityControl
    >>"%ACL_F%" echo NP05J_SYS\%%C\Control\DeviceGuard
    >>"%ACL_F%" echo NP05J_SYS\%%C\Control\Lsa
    >>"%ACL_F%" echo NP05J_SYS\%%C\Control\GraphicsDrivers
    >>"%ACL_F%" echo NP05J_SYS\%%C\Control\CrashControl
    >>"%ACL_F%" echo NP05J_SYS\%%C\Control\NP05J
    >>"%ACL_F%" echo =NP05J_SYS\%%C\Services
    >>"%ACL_F%" echo NP05J_SYS\%%C\Services\partmgr
    >>"%ACL_F%" echo NP05J_SYS\%%C\Services\wuauserv
    >>"%ACL_F%" echo NP05J_SYS\%%C\Services\UsoSvc
    >>"%ACL_F%" echo NP05J_SYS\%%C\Services\WaaSMedicSvc
    >>"%ACL_F%" echo NP05J_SYS\%%C\Services\Np05jHwDaemon
    >>"%ACL_F%" echo NP05J_SYS\%%C\Services\Np05jButtonsHall
    >>"%ACL_F%" echo NP05J_SYS\%%C\Services\qcpep8750
    >>"%ACL_F%" echo NP05J_SYS\%%C\Services\Np05jStubPep
    >>"%ACL_F%" echo NP05J_SYS\%%C\Services\Np05jThermalPerf
)
call :UnlockHiveFromFile "%ACL_F%"
exit /b 0

:UnlockHiveSw2
set "ACL_F=%SystemRoot%\Temp\np05j_acl_sw2.txt"
>"%ACL_F%" echo =NP05J_SW
>>"%ACL_F%" echo =NP05J_SW\Microsoft
>>"%ACL_F%" echo NP05J_SW\Microsoft\SystemCertificates
>>"%ACL_F%" echo =NP05J_SW\Microsoft\Windows
>>"%ACL_F%" echo =NP05J_SW\Microsoft\Windows\CurrentVersion
>>"%ACL_F%" echo NP05J_SW\Microsoft\Windows\CurrentVersion\OOBE
>>"%ACL_F%" echo NP05J_SW\Microsoft\Windows\CurrentVersion\AutoRotation
>>"%ACL_F%" echo NP05J_SW\Microsoft\Windows\Dwm
>>"%ACL_F%" echo =NP05J_SW\Microsoft\Windows NT
>>"%ACL_F%" echo =NP05J_SW\Microsoft\Windows NT\CurrentVersion
>>"%ACL_F%" echo NP05J_SW\Microsoft\Windows NT\CurrentVersion\ICM
>>"%ACL_F%" echo NP05J_SW\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile
>>"%ACL_F%" echo =NP05J_SW\Policies
>>"%ACL_F%" echo NP05J_SW\Policies\Microsoft\Windows\WindowsUpdate
>>"%ACL_F%" echo NP05J_SW\QCOM
call :UnlockHiveFromFile "%ACL_F%"
exit /b 0

:UnlockHiveDef2
set "ACL_F=%SystemRoot%\Temp\np05j_acl_def2.txt"
>"%ACL_F%" echo =NP05J_DEF
>>"%ACL_F%" echo NP05J_DEF\Software\Microsoft\TabletTip
>>"%ACL_F%" echo NP05J_DEF\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced
>>"%ACL_F%" echo NP05J_DEF\Control Panel\Desktop
call :UnlockHiveFromFile "%ACL_F%"
exit /b 0

:UnlockHiveSys4
set "PS_UNLOCK=.\components\Devices\NP05J\Setup\DesktopSetup\OfflineReg\Unlock-OfflineHiveAcl.ps1"
set "ACL_F=%SystemRoot%\Temp\np05j_acl_sys4.txt"
>"%ACL_F%" echo =NP05J_SYS
for %%C in (ControlSet001 ControlSet002) do (
    >>"%ACL_F%" echo =NP05J_SYS\%%C\Control
    >>"%ACL_F%" echo NP05J_SYS\%%C\Control\USBFN
    >>"%ACL_F%" echo NP05J_SYS\%%C\Control\GraphicsDrivers
    >>"%ACL_F%" echo =NP05J_SYS\%%C\Control\WMI
    >>"%ACL_F%" echo =NP05J_SYS\%%C\Control\WMI\Autologger
    >>"%ACL_F%" echo NP05J_SYS\%%C\Control\WMI\Autologger\nspmcdm
    >>"%ACL_F%" echo =NP05J_SYS\%%C\Control\Session Manager
    >>"%ACL_F%" echo NP05J_SYS\%%C\Control\Session Manager\Environment
    >>"%ACL_F%" echo =NP05J_SYS\%%C\Control\Class
    >>"%ACL_F%" echo NP05J_SYS\%%C\Control\Class\{4d36e97d-e325-11ce-bfc1-08002be10318}
    >>"%ACL_F%" echo NP05J_SYS\%%C\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}
    >>"%ACL_F%" echo NP05J_SYS\%%C\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}
    >>"%ACL_F%" echo NP05J_SYS\%%C\Control\Class\{e0cbf06c-cd8b-4647-bb8a-263b43f0f974}
    >>"%ACL_F%" echo =NP05J_SYS\%%C\Enum
    >>"%ACL_F%" echo NP05J_SYS\%%C\Enum\ACPI
    >>"%ACL_F%" echo NP05J_SYS\%%C\Enum\ADSS
    >>"%ACL_F%" echo NP05J_SYS\%%C\Enum\ADSP
    >>"%ACL_F%" echo NP05J_SYS\%%C\Enum\ADCM
    >>"%ACL_F%" echo NP05J_SYS\%%C\Enum\AUCD
    >>"%ACL_F%" echo =NP05J_SYS\%%C\Services
    for %%S in (qciommu_8480 qcsubsys_8480 qcpmicglink_8480 qcbattminiclass_8480 qcpep8750 Np05jUsbFnFilter Np05jUnifiedThermalGov Np05jChargeBypass Np05jRgbLed qcadcm Np05jButtonsHall Np05jAudioAmp Np05jHaptics Np05jMicroPump Np05jFmTag qcipcc_8480 qcadsprpc_8480 qcnspmcdm QcSocServiceKMDF QCIPC_ROUTER_8480 SensorService SensorDataService SensrSvc Np05jStubPep Np05jThermalPerf QCASCD qcslimbus_8480 Np05jDisplayCtrl vmbus vpci hvsocket hvservice hvcrash PlutonQc QcTrEE QcTrEE_i QCDX) do (
        >>"%ACL_F%" echo NP05J_SYS\%%C\Services\%%S
    )
)
call :UnlockHiveFromFile "%ACL_F%"
exit /b 0

:UnlockHiveSw4
set "PS_UNLOCK=.\components\Devices\NP05J\Setup\DesktopSetup\OfflineReg\Unlock-OfflineHiveAcl.ps1"
set "ACL_F=%SystemRoot%\Temp\np05j_acl_sw4.txt"
>"%ACL_F%" echo NP05J_SW\Microsoft\Windows\CurrentVersion\AutoRotation
call :UnlockHiveFromFile "%ACL_F%"
exit /b 0

:UnlockHiveFromFile
set "NP05J_ACL_F=%~1"
if not exist "%PS_UNLOCK%" goto unlock_hive_cleanup
where powershell.exe >nul 2>&1
if errorlevel 1 goto unlock_hive_cleanup
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%PS_UNLOCK%" -ListFile "%NP05J_ACL_F%"
:unlock_hive_cleanup
del /F /Q "%NP05J_ACL_F%" >nul 2>&1
exit /b 0

:UnloadHive
set "NP05J_HIVE=%~1"
reg query "%NP05J_HIVE%" >nul 2>&1
if errorlevel 1 exit /b 0
reg unload "%NP05J_HIVE%" >nul 2>&1
reg query "%NP05J_HIVE%" >nul 2>&1
if errorlevel 1 exit /b 0
ping -n 2 127.0.0.1 >nul 2>&1
reg unload "%NP05J_HIVE%" >nul 2>&1
reg query "%NP05J_HIVE%" >nul 2>&1
if not errorlevel 1 echo   [WARN] Failed to unload hive "%NP05J_HIVE%" cleanly!
exit /b 0

:UnlockPath
if not exist "%~1" exit /b 0
takeown /F "%~1" /A >nul 2>&1
icacls "%~1" /grant *S-1-5-18:F *S-1-5-32-544:F /C /Q >nul 2>&1
exit /b 0

:AppendBootExec
setlocal EnableDelayedExpansion
set "BE_KEY=%~1"
set "CUR_BE="
for /f "tokens=2,*" %%A in ('reg query "%BE_KEY%" /v BootExecute 2^>nul ^| findstr /I "REG_MULTI_SZ"') do set "CUR_BE=%%B"
if not defined CUR_BE set "CUR_BE=autocheck autochk *"
:TrimBootExecLoop
if "!CUR_BE:~-2!"=="\0" (
    set "CUR_BE=!CUR_BE:~0,-2!"
    goto :TrimBootExecLoop
)
if not defined CUR_BE set "CUR_BE=autocheck autochk *"
reg add "%BE_KEY%" /v BootExecute /t REG_MULTI_SZ /d "!CUR_BE!\0Np05jIntSteerBoot" /f >nul
if errorlevel 1 reg add "%BE_KEY%" /v BootExecute /t REG_MULTI_SZ /d "autocheck autochk *\0Np05jIntSteerBoot" /f >nul
endlocal
exit /b 0
"""

README_MD = r"""# Windows 11 ARM64 Production Secure Boot Driver Pack for nubia REDMAGIC Astra (NP05J / SM8750)

Production-grade **Duo-WOA / DriverUpdater** Desktop Driver Pack (`v2612.17-r52-SB — Production Zero-Debug-Log Release + UEFI Secure Boot + WDAC Enforced KMCI [NO Test Mode Watermark]`) for **nubia REDMAGIC Astra (`NP05J`)** powered by **Qualcomm Snapdragon 8 Elite (`SM8750` / `SM8750P`, 6× Oryon Perf + 2× Oryon Prime, Adreno 830 v2, Hexagon V79 NPU)**.

## Directory Layout (Production Secure Boot Edition)
- `OnlineUpdater.cmd` — One-click Production Secure Boot installer inside live Windows 11 ARM64:
  - Imports `NP05J Production PK`, `NP05J Production KEK`, `NP05J Root CA`, and `NP05J Leaf Signer` into `ROOT` + `TrustedPublisher`.
  - Deploys WDAC v8 Enforced KMCI `Np05jSiPolicy.p7b` (signed by `NP05J Production KEK`) to both `%SystemRoot%\System32\CodeIntegrity\SiPolicy.p7b` and ESP `\EFI\Microsoft\Boot\SiPolicy.p7b`.
  - Removes `testsigning` & `nointegritychecks` (eliminates "Test Mode" watermark under `SecureBoot=1`) while keeping `hypervisorlaunchtype off` (required for SM8750 EL1 under Gunyah).
  - Deploys all **Zero-Debug-Log Production Release** custom drivers (`-DDBG=0 -DNDEBUG -DNP05J_PROD_RELEASE=1`), hardware-verified Thermal/Power Opt (`EnablePsciC4Retention=1`, `EnableDynamicDdrRpmh=1`, `StandbyDdrFloorEnable=1`, `GpuSlumberPepMode=1`, `DisableICG=0`, `SleepMode=0`, Cool `Balanced` 85%/80% DC PPM, `LockIntSteerNoPark=1`, `CPMINCORES=100`, `INTSTEERMODE=4`), `Np05jHwDaemon v2.13` (`CoolPowerSettingsEnable=1`, `DebugLogEnable=0`), Audio Bringup v1.31 + Studio DSP v1.1 + QNN V79 HTP Runtime v2.28.2.
- `OfflineUpdater.cmd` — Production WinPE & Host PC offline Secure Boot installer (SYSTEM auto-elevation, `REG_OPTION_BACKUP_RESTORE` hive ACL unlock, `dism.exe` Stages 1–5 injection, deploys `Np05jSiPolicy.p7b` to offline Windows + mounted ESP, cleans `testsigning`/`nointegritychecks` while keeping `hypervisorlaunchtype off`).
- `Enable_SecureBoot_Mode.cmd` — 1-click switcher to re-deploy `Np05jSiPolicy.p7b` and arm Production Secure Boot BCD.
- `Rollback_TestMode.cmd` — 1-click fallback to re-enable `testsigning` and remove `SiPolicy.p7b` for use with Non-SB `boot-np05j-s5-prod-v41.img`.
- `components/Devices/NP05J/` — Production Zero-Debug-Log custom NP05J drivers (**`qcpep8750 v6.8.0.0`** [hardware-verified PSCI C4 + DynDDR RPMh + GPU Slumber PEP1 + Anti-vGIC defaults baked in + 20 ms UFS drain + PSCI-only Shutdown], **`Np05jUnifiedThermalGov v6.5.0.0`** [0-RPM quiet floor up to 45.5 °C + `ldom7` cutoff + 125 ms C4 timer coalescing + real ADSP batt NTC], **`Np05jUsbFnFilter v2.0.0.0` + `Np05jUsbHostExt v2.0.0.0`**, **`SynapticsTcmSpi v3.9.0.0`**, **`Np05jChargeBypass v3.5.0.0`**, **`Np05jRgbLed v2.24.0.0`**, **`Np05jAudioAmp v2.7.0.0`** [TFA9874 + WCD9395 Dual-Mic + SM8750 BT SoundWire v2.1 Engine], **`Np05jHaptics v3.4.0.0`**, **`Np05jButtonsHall v2.14.0.0`**, **`Np05jMicroPump v1.2.0.0`**, **`Np05jFmTag v1.2.0.0`**, **`Np05jQcom1044Base v1.0.0.0`**, **`Np05jDisplayCtrl v1.5.0.0`**, **`Np05jIddDisplay v1.0.9.0`**) + `Signature/SecureBoot/` (`Np05jSiPolicy.p7b`, `np05j_pk.crt`, `np05j_kek.crt`).
- `components/QC8750/` — Binary-ported SM8750 drivers including **Adreno 830 v2 (`qcdx8480 v32.0.181.56` OLED Wake Fix)**, **Zero-Debug-Log `np05j_smmu500.sys v10.28` (`qciommu8480 v685.13804.10.30`)**, **Native ADSP aptX/aptX Adaptive Offload (`qcasd8480 v0.8` + `qcadcm8480 v0.16` + `qcaucd8480 v10.7`)**, `qcsubsys8480 v70.13`, `qcpmicglink8480 v20.12`, `qcbattminiclass8480 v10.2`, `qcfgbcl8480 v10.1`, `qcwlancol8480 v40.19`, `qcbluetooth8480 v30.10`, `qcnspmcdm8480 v11021`, and Pakala Sensors.
- `tools/ControlCenter/` — Native ARM64 **`np05jctl.exe` + `Np05jHwDaemon.exe v2.13`** (19-entry cool Balanced 85%/80% DC curve + Anti-vGIC + zero disk debug logging by default) + `BootShell/Np05jIntSteerBoot.exe` + 6 MHC2 ICC v4.3 ColorProfiles.

## Pairing & Verification
- **Production Secure Boot UEFI:** `fastboot boot boot-np05j-s5-prod-v41-sb.img` (custom NP05J PK/KEK + MS KEK/DB 2011+2023 + MS DBX + auto-synced `Np05jSiPolicy.p7b` + open-source `Np05jDisplayDxe` + `RELEASE` zero debug logs).
- **Non-SB Rollback UEFI:** `fastboot boot boot-np05j-s5-prod-v41.img` (pair with `Rollback_TestMode.cmd`).
- **Verify in Windows PowerShell (Admin):** `Confirm-SecureBootUEFI` (`True`), `Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard` (`CodeIntegrityPolicyEnforcementStatus = 2`).

## Attribution
- Driver pack directory layout & `DriverUpdater.exe` tool follow the open-source **DuoWoA / Project-Aloha** standard (`LICENSE.md`).
"""

LICENSE_MD = """MIT License (NP05J-WoA Packaging, Custom WDF Drivers & DuoWoA DriverUpdater Tooling)

Copyright (c) 2026 NP05J-WoA Contributors
DriverUpdater.exe & FeatureManifest layout (c) The DuoWoA / Project-Aloha Authors (MIT License)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.

Proprietary Qualcomm / nubia firmware and driver binaries remain the property
of their respective copyright holders.
"""


def main() -> None:
    # 0. Safety check: NEVER allow excluded SC8480XP EL2-crashing drivers
    for bad in ("qcpep8480*", "qcpep.wd*", "qcppx*", "qcsyscache*", "qcwlanhmt*"):
        assert not list(STAGING.rglob(bad)), f"SAFETY ABORT: forbidden {bad} found in staging!"
    assert (DU_REF_DIR / "AMD64" / "DriverUpdater.exe").is_file(), f"Missing AMD64 DriverUpdater.exe in {DU_REF_DIR}"
    assert (DU_REF_DIR / "ARM64" / "DriverUpdater.exe").is_file(), f"Missing ARM64 DriverUpdater.exe in {DU_REF_DIR}"

    # Verify all v2612.17-r48 (OLED Wake v32.0.181.56 + SMMU v10.27 + v38 Shutdown 0x9F + 50W PPS Charge) drivers are staged
    import re
    def _read_inf(rel: str) -> str:
        raw = (STAGING / rel).read_bytes()
        enc = "utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) or b"\x00" in raw[:64] else "utf-8"
        return raw.decode(enc)

    qcdx_inf = _read_inf("Stage5_GpuAdreno830Full/qcdx8480/qcdx8480.inf")
    assert "32.0.181.57" in qcdx_inf and "SUBSYS_NUBI8750" in qcdx_inf, "Staged qcdx8480.inf is NOT v32.0.181.57 + SUBSYS_NUBI8750!"
    assert "PreventPowerCollapse" in qcdx_inf, "Staged qcdx8480.inf missing PreventPowerCollapse!"
    assert "SampleRate" in qcdx_inf and "ConcurrentResolveUnresolveEnabled" in qcdx_inf, "Staged qcdx8480.inf missing DCVS/A8x GPU optimizations!"
    assert re.search(r"SleepMode\s*,[^,\r\n]*,\s*(?:0x0*3|3)\b", qcdx_inf), "Staged qcdx8480.inf missing Tier 3 Slumber SleepMode=3!"
    assert re.search(r"DisableICG\s*,[^,\r\n]*,\s*(?:0x0*0|0)\b", qcdx_inf), "Staged qcdx8480.inf missing ICG DisableICG=0!"
    assert re.search(r"DisableGpuPerfMode\s*,[^,\r\n]*,\s*(?:0x0*1|1)\b", qcdx_inf), "Staged qcdx8480.inf missing DisableGpuPerfMode=1!"
    assert re.search(r"Preemption\s*,[^,\r\n]*,\s*(?:0x0*10|16)\b", qcdx_inf, re.IGNORECASE), "Staged qcdx8480.inf missing Code-43-safe Preemption=0x10!"
    assert re.search(r"GmemPreemptPoolSize\s*,[^,\r\n]*,\s*(?:0x0*6|6)\b", qcdx_inf, re.IGNORECASE), "Staged qcdx8480.inf missing Code-43-safe GmemPreemptPoolSize=6!"
    assert re.search(r"TargetBusyPct\s*,[^,\r\n]*,\s*48\b", qcdx_inf), "Staged qcdx8480.inf missing PerfOpt Balance DCVS TargetBusyPct=48!"
    assert re.search(r"GpuResetValue\s*,[^,\r\n]*,\s*342000000\b", qcdx_inf), "Staged qcdx8480.inf missing GpuResetValue=342000000!"
    ma_107 = (STAGING / "Stage5_GpuAdreno830Full/qcdx8480/qcdxkmbase8480_ma_107.bin").read_bytes()
    assert len(ma_107) == 116132 and struct.unpack_from("<Q", ma_107, 0x172EE)[0] == 1100000000, "Staged ma_107.bin missing SM8750-AB 1100 MHz peak!"
    assert struct.unpack_from("<Q", ma_107, 0x175E1)[0] == 443000000 and struct.unpack_from("<I", ma_107, 0x17621)[0] == 0xC02E5FFD, "Staged ma_107.bin missing P5 443 MHz ACD=0xC02E5FFD!"
    crd_inf = _read_inf("Stage5_GpuAdreno830Full/qcdxext_crd8480/qcdxext_crd8480.inf")
    assert "32.0.181.57" in crd_inf and "SUBSYS_NUBI8750" in crd_inf, "Staged qcdxext_crd8480.inf is NOT v32.0.181.57 + SUBSYS_NUBI8750!"
    crd_bin = (STAGING / "Stage5_GpuAdreno830Full/qcdxext_crd8480/qcdxkmext8480_CRD.bin").read_bytes()
    assert len(crd_bin) == 434277 and crd_bin[4:8] == b"pp\x80\x80" and crd_bin[0x34:0x38] == b"ENGS" and b"G0MD" in crd_bin[:0xC0], (
        f"Invalid qcdxkmext8480_CRD.bin ({len(crd_bin)}B)!"
    )
    dpps_ext_inf = _read_inf("Stage5_GpuAdreno830Full/qcdxext_qcdpps8480/qcdxext_qcdpps8480.inf")
    assert "00685.13804.00042.00003" in dpps_ext_inf and "SUBSYS_NUBI8750" in dpps_ext_inf, "Staged qcdxext_qcdpps8480.inf is NOT v42.3 + SUBSYS_NUBI8750!"
    assert "00685.13804.00010.00007" in _read_inf("Stage4_SubsysPilAudioPower/qcSensors8480_WHQL/qcSensors8480.inf"), "Staged qcSensors8480.inf is NOT v10.7 (STK3A8X ALS + Zero-Error WPP)!"
    idd_inf = _read_inf("Stage5_GpuAdreno830Full/Np05jIddDisplay/Np05jIddDisplay.inf")
    assert "1.0.10.0" in idd_inf and "2.25.0" in idd_inf and "%13%\\Np05jIddDisplay.dll" in idd_inf and "IddCx0110" in idd_inf and "IndirectKmd" in idd_inf, "Staged Np05jIddDisplay.inf is NOT v1.0.10.0 + UMDF 2.25 + %13% + IddCx0110 + IndirectKmd!"
    assert "1.6.0.0" in _read_inf("Stage5_GpuAdreno830Full/Np05jDisplayCtrl/Np05jDisplayCtrl.inf"), "Staged Np05jDisplayCtrl.inf is NOT v1.6.0.0!"
    assert "6.10.0.0" in _read_inf("Stage1_Np05jNativePep/qcpep8750/qcpep8750.inf"), "Staged qcpep8750.inf is NOT v6.10.0.0!"
    assert "2.1.0.0" in _read_inf("Stage2_CoreBusGpioUsbCThermal/Np05jUsbFnFilter/Np05jUsbFnFilter.inf"), "Staged Np05jUsbFnFilter.inf is NOT v2.1.0.0!"
    assert "2.1.0.0" in _read_inf("Stage2_CoreBusGpioUsbCThermal/Np05jUsbHostExt/Np05jUsbHostExt.inf"), "Staged Np05jUsbHostExt.inf is NOT v2.1.0.0!"
    assert "6.6.0.0" in _read_inf("Stage2_CoreBusGpioUsbCThermal/Np05jUnifiedThermalGov/Np05jUnifiedThermalGov.inf"), "Staged Np05jUnifiedThermalGov.inf is NOT v6.6.0.0!"
    assert "4.0.0.0" in _read_inf("Stage2_CoreBusGpioUsbCThermal/SynapticsTcmSpi/SynapticsTcmSpi.inf"), "Staged SynapticsTcmSpi.inf is NOT v4.0.0.0!"
    assert "2.14.0.0" in _read_inf("Stage2_CoreBusGpioUsbCThermal/Np05jButtonsHall/Np05jButtonsHall.inf"), "Staged Np05jButtonsHall.inf is NOT v2.14.0.0!"
    rgb_inf = _read_inf("Stage2_CoreBusGpioUsbCThermal/Np05jRgbLed/Np05jRgbLed.inf")
    assert "2.29.0.0" in rgb_inf and "TfaCnt_CopyFiles" not in rgb_inf and "tfa98xx.cnt =" not in rgb_inf, "Staged Np05jRgbLed.inf is NOT v2.29.0.0 without tfa98xx.cnt!"
    assert not (STAGING / "Stage2_CoreBusGpioUsbCThermal/Np05jRgbLed/tfa98xx.cnt").exists(), "Stale tfa98xx.cnt still exists in Np05jRgbLed!"
    assert "3.6.0.0" in _read_inf("Stage2_CoreBusGpioUsbCThermal/Np05jHaptics/Np05jHaptics.inf"), "Staged Np05jHaptics.inf is NOT v3.6.0.0!"
    assert "3.5.0.0" in _read_inf("Stage4_SubsysPilAudioPower/Np05jChargeBypass/Np05jChargeBypass.inf"), "Staged Np05jChargeBypass.inf is NOT v3.5.0.0!"
    assert "1.2.0.0" in _read_inf("Stage2_CoreBusGpioUsbCThermal/Np05jMicroPump/Np05jMicroPump.inf"), "Staged Np05jMicroPump.inf is NOT v1.2.0.0!"
    assert "1.2.0.0" in _read_inf("Stage2_CoreBusGpioUsbCThermal/Np05jFmTag/Np05jFmTag.inf"), "Staged Np05jFmTag.inf is NOT v1.2.0.0!"
    assert "1.0.0.0" in _read_inf("Stage4_SubsysPilAudioPower/Np05jQcom1044Base/Np05jQcom1044Base.inf"), "Staged Np05jQcom1044Base.inf is NOT v1.0.0.0!"
    amp_inf = _read_inf("Stage4_SubsysPilAudioPower/Np05jAudioAmp/Np05jAudioAmp.inf")
    assert "3.0.0.0" in amp_inf and "Firmware_Dir" not in amp_inf and "tfa98xx.cnt =" not in amp_inf and "ExcludeFromSelect" not in amp_inf and re.search(r'"IdleInWorkingState"\s*,[^,\r\n]*,\s*0\b', amp_inf), "Staged Np05jAudioAmp.inf is NOT v3.0.0.0 + Idle=0 without tfa98xx.cnt or ExcludeFromSelect!"
    assert not (STAGING / "Stage4_SubsysPilAudioPower/Np05jAudioAmp/tfa98xx.cnt").exists(), "Stale tfa98xx.cnt still exists in Np05jAudioAmp!"
    assert "00685.13804.00010.00030" in _read_inf("Stage5_GpuAdreno830Full/qciommu8480/qciommu8480.inf"), "Staged qciommu8480.inf is NOT v685.13804.10.30!"
    assert b"np05j_smmu500.sys" in (STAGING / "Stage5_GpuAdreno830Full/qciommu8480/qciommu8480.sys").read_bytes(), "Staged qciommu8480.sys missing np05j_smmu500.sys import!"
    assert "685.13804.20.12" in _read_inf("Stage4_SubsysPilAudioPower/QcPmicGlink8480_WHQL/qcpmicglink8480.inf"), "Staged qcpmicglink8480.inf is NOT v685.13804.20.12!"
    batt_inf = _read_inf("Stage4_SubsysPilAudioPower/qcbattminiclass8480/qcbattminiclass8480.inf")
    assert "685.13804.10.3" in batt_inf and re.search(r'"IdleInWorkingState"\s*,[^,\r\n]*,\s*0\b', batt_inf), "Staged qcbattminiclass8480.inf is NOT v685.13804.10.3 + Idle=0!"
    assert "00685.13804.00010.00001" in _read_inf("Stage4_SubsysPilAudioPower/qcfgbcl8480_WHQL/qcfgbcl8480.inf"), "Staged qcfgbcl8480.inf is NOT v685.13804.10.1!"
    wlan_st_inf = _read_inf("Stage3_WlanBtPcie/qcwlancol8480_Enable_WHQL/qcwlancol8480.inf")
    assert "00685.13804.00040.00019" in wlan_st_inf and '"13 - 11a/b/g/n/ac/ax"' in wlan_st_inf and '"13 - 11a/b/g/n/ac/ax (default)"' not in wlan_st_inf and 'HKR, Ndi\\Params\\roamPolicy,       Default, 0, "1"' in wlan_st_inf, "Staged qcwlancol8480.inf is NOT v685.13804.40.19 clean!"
    for _wk, _wv in (
        ("dualMacFeatureDisable", "1"),
        ("EnableTWT", "0"),
        ("BroadcastTWT", "0"),
        ("DisableStaRoamScan", "1"),
        ("GreenTxEnable", "0"),
        ("DisableSocRetention", "1"),
    ):
        assert re.search(rf'HKR,\s*,\s*"?{_wk}"?\s*,\s*0x00010001\s*,\s*{_wv}\b', wlan_st_inf), (
            f"Staged qcwlancol8480.inf missing Peach_7900.reg {_wk}={_wv}!"
        )
    bt_inf = _read_inf("Stage3_WlanBtPcie/qcbluetooth8480_WHQL/qcbluetooth8480.inf")
    assert "00685.13804.00030.00011" in bt_inf and "HKR,Parameters,A2dpOffloadEnabled,0x10001,0" in bt_inf, "Staged qcbluetooth8480.inf is NOT v685.13804.30.11 with A2dpOffloadEnabled=0!"
    sp_inf = _read_inf("Stage3_WlanBtPcie/qcbluetooth_swiftpair_ext8480_WHQL/qcbluetooth_swiftpair_ext8480.inf")
    assert "00685.13804.00030.00001" in sp_inf and "SwiftPairEnabled" in sp_inf, "Staged qcbluetooth_swiftpair_ext8480.inf is NOT v30.1!"
    assert "00685.13804.00030.00003" in _read_inf("Stage2_CoreBusGpioUsbCThermal/qcuart8480/qcuart8480.inf"), "Staged qcuart8480.inf is NOT v685.13804.30.3!"
    assert "00685.13804.00020.00002" in _read_inf("Stage2_CoreBusGpioUsbCThermal/qcRng8480/qcRng8480.inf"), "Staged qcRng8480.inf is NOT v685.13804.20.2!"
    assert "00685.13804.00020.00002" in _read_inf("Stage2_CoreBusGpioUsbCThermal/qcbcryptcipherkm8480/qcbcryptcipherkm8480.inf"), "Staged qcbcryptcipherkm8480.inf is NOT v685.13804.20.2!"
    thm_inf = _read_inf("Stage2_CoreBusGpioUsbCThermal/qcSubsysThermalMgr8480_WHQL/qcSubsysThermalMgr8480.inf")
    assert "00685.13804.00010.00001" in thm_inf and re.search(r'"IdleInWorkingState"\s*,[^,\r\n]*,\s*0\b', thm_inf), "Staged qcSubsysThermalMgr8480.inf is NOT v10.1 + Idle=0!"
    ufn_inf = _read_inf("Stage2_CoreBusGpioUsbCThermal/ufnserialcomposite_WHQL/ufnserialcomposite.inf")
    assert "00685.13804.00010.00003" in ufn_inf and "!!INX_R!!" not in ufn_inf, "Staged ufnserialcomposite.inf is NOT v10.3 clean!"
    sub_inf = _read_inf("Stage4_SubsysPilAudioPower/qcsubsys8480/qcsubsys8480.inf")
    assert "00685.13804.00070.00013" in sub_inf and re.search(r'"IdleInWorkingState"\s*,[^,\r\n]*,\s*0\b', sub_inf), "Staged qcsubsys8480.inf is NOT v685.13804.70.13 + Idle=0!"
    assert "00685.13804.00070.00008" in _read_inf("Stage4_SubsysPilAudioPower/qcsubsys_ext_adsp8480_4500R_HDCP_WHQL/qcsubsys_ext_adsp8480.inf"), "Staged qcsubsys_ext_adsp8480.inf is NOT v685.13804.70.8!"
    assert "00685.13804.00010.00003" in _read_inf("Stage2_CoreBusGpioUsbCThermal/qcipcc8480_WHQL/qcipcc8480.inf"), "Staged qcipcc8480.inf is NOT v685.13804.10.3!"
    assert "00685.13804.00010.00005" in _read_inf("Stage4_SubsysPilAudioPower/qcadsprpc8480_WHQL/qcadsprpc8480.inf"), "Staged qcadsprpc8480.inf is NOT v685.13804.10.5!"
    lsm_inf = _read_inf("Stage4_SubsysPilAudioPower/QCListenSM8480_4500_WHQL/QCListenSM8480.inf")
    assert "00685.13804.00010.00003" in lsm_inf and "SUBSYS_NUBI8750" in lsm_inf, "Staged QCListenSM8480.inf is NOT v10.3 + SUBSYS_NUBI8750!"
    npu_inf_txt = _read_inf("Stage4_SubsysPilAudioPower/qcnspmcdm8480/qcnspmcdm8480.inf")
    assert (
        "30.0.220.11021" in npu_inf_txt
        and "libQnnHtpV79Skel.so = 1,\\CDSP" in npu_inf_txt
        and "QnnHtpV79StubDrv.dll = 1,\\HTP" in npu_inf_txt
        and "libQnnHtpV79SkelDrv.so = 1,\\HTP" in npu_inf_txt
    ), "Staged qcnspmcdm8480.inf is NOT v30.0.220.11021 + V79 CDSP/HTP entries!"
    assert 'HKR,NSPM\\SMMU,"FastRPCSMMUVABits",%REG_BINARY%,0x0B,0x20' in npu_inf_txt, "Staged qcnspmcdm8480.inf missing FastRPCSMMUVABits=0x0B,0x20!"
    assert (
        'HKR,NSPM\\SMMU,"FastRPCCDSPBounds",%REG_BINARY%,0x0B,0x02,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x7F,0xFF,0xF0,0x00,0x00,0x00,0x00,0x00,0x80,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x7F,0xFF,0xF0,0x00'
        in npu_inf_txt
    ), "Staged qcnspmcdm8480.inf missing 2-bound FastRPCCDSPBounds!"
    assert 'HKR,NSPM\\CNTRL,"EnableIOCacheCoherency",%REG_DWORD%,0x00000009' in npu_inf_txt, "Staged qcnspmcdm8480.inf missing EnableIOCacheCoherency=0x9!"
    assert (STAGING / "Stage4_SubsysPilAudioPower/qcnspmcdm8480/CDSP/libQnnHtpV79Skel.so").is_file(), "Staged qcnspmcdm8480/CDSP/libQnnHtpV79Skel.so missing!"
    assert (STAGING / "Stage4_SubsysPilAudioPower/qcnspmcdm8480/HTP/QnnHtpV79StubDrv.dll").is_file(), "Staged qcnspmcdm8480/HTP/QnnHtpV79StubDrv.dll missing!"
    assert (STAGING / "Stage4_SubsysPilAudioPower/qcnspmcdm8480/HTP/libQnnHtpV79SkelDrv.so").is_file(), "Staged qcnspmcdm8480/HTP/libQnnHtpV79SkelDrv.so missing!"
    soc_inf_txt = _read_inf("Stage2_CoreBusGpioUsbCThermal/QcSocServiceKMDF8480_WHQL/QcSocServiceKMDF8480.inf")
    assert "00685.13804.00010.00003" in soc_inf_txt, "Staged QcSocServiceKMDF8480.inf is NOT v10.3!"
    ipc_inf_txt = _read_inf("Stage2_CoreBusGpioUsbCThermal/qcipcrouter8480_WHQL/qcipcrouter8480.inf")
    assert "00685.13804.00010.00003" in ipc_inf_txt and '"MaxIntents",0x00010001,0x4' in ipc_inf_txt, "Staged qcipcrouter8480.inf missing v10.3/MaxIntents=0x4!"
    assert '"MaxIntents",0x00010001,0x5' not in ipc_inf_txt and 'Parameters\\0\\4"' not in ipc_inf_txt and 'Parameters\\1\\4"' not in ipc_inf_txt
    assert 'Parameters\\0\\3","Size",0x00010001,0x4400' in ipc_inf_txt and 'Parameters\\1\\3","Size",0x00010001,0x4400' in ipc_inf_txt
    assert "5132.1216.0.5" in _read_inf("Stage4_SubsysPilAudioPower/qcSensorsConfigCrd8480_nosensor_WHQL/qcSensorsConfigCrd8480.inf"), "Staged qcSensorsConfigCrd8480.inf is NOT v5132.1216.0.5!"
    assert "1.0.4466.1822" in _read_inf("Stage4_SubsysPilAudioPower/qcacsp_np05j_adss8480/qcacsp_crd8480.inf"), "Staged qcacsp_crd8480.inf is NOT v1.0.4466.1822!"
    adcm_inf = _read_inf("Stage4_SubsysPilAudioPower/qcadcm8480_NoSound_WHQL/qcadcm8480.inf")
    assert "5133.748.0.16" in adcm_inf and re.search(r'"IdleInWorkingState"\s*,[^,\r\n]*,\s*0\b', adcm_inf), "Staged qcadcm8480.inf is NOT v5133.748.0.16 + Idle=0!"
    asd_inf = _read_inf("Stage4_SubsysPilAudioPower/qcasd8480_4500_WHQL/qcasd8480.inf")
    assert "5118.125.0.8" in asd_inf and re.search(r'"IdleInWorkingState"\s*,[^,\r\n]*,\s*0\b', asd_inf), "Staged qcasd8480.inf is NOT v5118.125.0.8 + Idle=0!"
    aucd_inf = _read_inf("Stage4_SubsysPilAudioPower/qcaucd8480_WHQL/qcaucd8480.inf")
    assert "685.13804.10.7" in aucd_inf and re.search(r'"IdleInWorkingState"\s*,[^,\r\n]*,\s*0\b', aucd_inf), "Staged qcaucd8480.inf is NOT v685.13804.10.7 + Idle=0!"
    ascd_inf = _read_inf("Stage4_SubsysPilAudioPower/qcascd8480_headsemic_WHQL/qcascd8480.inf")
    assert "5145.1342.0.3" in ascd_inf and re.search(r'"IdleInWorkingState"\s*,[^,\r\n]*,\s*0\b', ascd_inf), "Staged qcascd8480.inf is NOT v5145.1342.0.3 + Idle=0!"
    asd_ext_inf = _read_inf("Stage4_SubsysPilAudioPower/qcasd_CRD_HWoffload_WHQL/qcasd_CRD_Extension8480.inf")
    assert "00685.13804.00020.00013" in asd_ext_inf and "HKR,QCASD\\A2dpSpeaker,InstallEndpoint,0x00010001,0x00000000" in asd_ext_inf, "Staged qcasd_CRD_Extension8480.inf is NOT v685.13804.20.13 with A2dpSpeaker InstallEndpoint=0!"
    assert "5118.125.0.1" in _read_inf("Stage4_SubsysPilAudioPower/qcasd_apo8480_4500_WHQL/qcasd_apo8480.inf"), "Staged qcasd_apo8480.inf is NOT v5118.125.0.1!"
    assert AUDIO_BRINGUP_ZIP.is_file(), f"Missing Audio Bringup bundle: {AUDIO_BRINGUP_ZIP}"
    assert AUDIO_STUDIO_DSP_ZIP.is_file(), f"Missing Audio Studio DSP bundle: {AUDIO_STUDIO_DSP_ZIP}"
    assert QNN_V79_ZIP.is_file(), f"Missing Hexagon V79 QNN Runtime bundle: {QNN_V79_ZIP}"

    if WORK_DIR.exists():
        shutil.rmtree(WORK_DIR)
    comp_root = WORK_DIR / "components"
    comp_root.mkdir(parents=True)

    # 1. Create NP05J meta packages (Signature, BypassNRO, DeviceInfo, Version, DesktopSetup, SMMUv2Deploy, ColorProfiles)
    meta_entries = create_np05j_meta_packages(comp_root)

    # 2. Copy all staged packages into canonical Duo-WOA components/{Devices/NP05J, QC8750} tree
    stage1_to_5_entries: list[tuple[str, str, str]] = list(meta_entries)
    stage6_extra_entries: list[tuple[str, str, str]] = []
    winpe_entries: list[tuple[str, str, str]] = [
        e for e in meta_entries if e[2] in ("NP05J_DesktopSignature", "NP05J_Smmuv2Deploy")
    ]

    seen_pkgs: set[str] = set()
    skip_non_inf_dirs = {"ColorProfiles", "Np05jSmmuv2", "qcacsp_crd8480_fixvoice_WHQL", "np05j_acdb_profiles"}  # Handled explicitly or superseded

    for stage_name in (
        "Stage1_Np05jNativePep",
        "Stage2_CoreBusGpioUsbCThermal",
        "Stage3_WlanBtPcie",
        "Stage4_SubsysPilAudioPower",
        "Stage5_GpuAdreno830Full",
        "Stage6_ExperimentalEl1PilNpuEvaScm",
    ):
        stage_dir = STAGING / stage_name
        assert stage_dir.is_dir(), f"Missing stage dir: {stage_dir}"
        for pkg_dir in sorted(p for p in stage_dir.iterdir() if p.is_dir()):
            name = pkg_dir.name
            if name in skip_non_inf_dirs:
                continue
            assert name in PACKAGE_MAP, f"Unmapped staged package: {stage_name}/{name}"
            rel_dest = PACKAGE_MAP[name]
            dst_dir = comp_root / rel_dest
            if dst_dir.exists():
                shutil.rmtree(dst_dir)
            # Copy clean runtime driver files only (exclude dev source/pdb/obj artifacts if any)
            dst_dir.mkdir(parents=True, exist_ok=True)
            for root, _, files in os.walk(pkg_dir):
                for fn in sorted(files):
                    src_f = Path(root) / fn
                    if src_f.suffix.lower() in (".c", ".cpp", ".h", ".s", ".obj", ".pdb", ".lib", ".exp", ".def"):
                        continue
                    rel_f = src_f.relative_to(pkg_dir)
                    out_f = dst_dir / rel_f
                    out_f.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(src_f, out_f)

            infs = sorted(dst_dir.glob("*.inf"))
            assert len(infs) >= 1, f"No top-level .inf in {dst_dir}"
            for inf_p in infs:
                entry = (rel_dest, inf_p.name, inf_p.stem)
                if stage_name == "Stage6_ExperimentalEl1PilNpuEvaScm":
                    stage6_extra_entries.append(entry)
                else:
                    stage1_to_5_entries.append(entry)
                if name in WINPE_PKGS:
                    winpe_entries.append(entry)
            seen_pkgs.add(name)

    # Assert EVERY package in PACKAGE_MAP was copied
    missing = set(PACKAGE_MAP.keys()) - seen_pkgs
    assert not missing, f"Mapped packages missing from staging: {missing}"

    # 3. Copy apps/ (Microsoft AppX Framework Dependencies) & write FeatureManifest XML definitions
    assert APPS_REF_DIR.is_dir(), f"Missing AppX reference directory: {APPS_REF_DIR}"
    apps_root = WORK_DIR / "apps"
    shutil.copytree(
        APPS_REF_DIR,
        apps_root,
        ignore=shutil.ignore_patterns(".DS_Store", "__MACOSX", "._*"),
    )

    def_internal = WORK_DIR / "definitions/Desktop/ARM64/Internal"
    def_pe = WORK_DIR / "definitions/Desktop/ARM64/PE"
    def_internal.mkdir(parents=True, exist_ok=True)
    def_pe.mkdir(parents=True, exist_ok=True)

    (def_internal / "np05j.xml").write_text(
        render_feature_manifest(stage1_to_5_entries, DESKTOP_APPX_PACKAGES), encoding="utf-8"
    )
    (def_internal / "np05j_stage6_experimental.xml").write_text(
        render_feature_manifest(stage1_to_5_entries + stage6_extra_entries, DESKTOP_APPX_PACKAGES),
        encoding="utf-8",
    )
    (def_pe / "np05j.xml").write_text(render_feature_manifest(winpe_entries), encoding="utf-8")

    # Verify every <DriverPackageFile> and <PackageFile> path actually exists on disk!
    for label, entries, appx_list in [
        ("Internal/np05j.xml", stage1_to_5_entries, DESKTOP_APPX_PACKAGES),
        ("Internal/np05j_stage6_experimental.xml", stage1_to_5_entries + stage6_extra_entries, DESKTOP_APPX_PACKAGES),
        ("PE/np05j.xml", winpe_entries, []),
    ]:
        for rel_dir, inf_name, _ in entries:
            inf_p = comp_root / rel_dir / inf_name
            assert inf_p.is_file(), f"Broken manifest entry in {label}: {inf_p}"
        for rel_dir, appx_name, _ in appx_list:
            appx_p = apps_root / rel_dir / appx_name
            assert appx_p.is_file(), f"Broken AppX entry in {label}: {appx_p}"
            with zipfile.ZipFile(appx_p) as azf:
                assert azf.testzip() is None, f"Corrupt AppX zip: {appx_p}"
                names = set(azf.namelist())
                assert "AppxManifest.xml" in names and "AppxSignature.p7x" in names, f"Incomplete AppX: {appx_p}"
        print(f"  [OK] Verified {label}: {len(entries)} driver packages + {len(appx_list)} AppX packages")

    # 4. Copy tools/DriverUpdater/{AMD64,ARM64} & tools/ControlCenter (+ native ARM64 EXEs & ColorProfiles)
    shutil.copytree(DU_REF_DIR, WORK_DIR / "tools/DriverUpdater")
    cc_dir = WORK_DIR / "tools/ControlCenter"
    cc_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / "tools/Np05jControlCenter.ps1", cc_dir / "Np05jControlCenter.ps1")
    shutil.copy2(ROOT / "tools/Install_NP05J_Color_And_Tablet.ps1", cc_dir / "Install_NP05J_Color_And_Tablet.ps1")
    for ps_name in ("Read-Touch-Diag.ps1", "Apply_NP05J_WiFi5GHz_Fix.ps1", "Diagnose_NP05J_WiFi5GHz.ps1", "Apply_NP05J_Power_Thermal_SleepWake.ps1", "Diagnose_NP05J_Power_Thermal_Sleep.ps1", "Apply_NP05J_Restart_Fix.ps1", "Diagnose_NP05J_Restart_Hang.ps1"):
        src_ps = ROOT / "windows-drivers/Np05jControlCenter" / ps_name
        assert src_ps.is_file(), f"Missing ControlCenter script: {src_ps}"
        shutil.copy2(src_ps, cc_dir / ps_name)
    touch_inf_txt = (comp_root / "Devices/NP05J/Drivers/Touch/SynapticsTcmSpi.inf").read_text(encoding="utf-8")
    assert "4.0.0.0" in touch_inf_txt and "HKR,,Security,," in touch_inf_txt, "Touch driver is not v4.0.0.0!"
    for cc_exe in ("np05jctl.exe", "Np05jHwDaemon.exe"):
        src_exe = ROOT / "windows-drivers/Np05jControlCenter" / cc_exe
        assert src_exe.is_file(), f"Missing native ARM64 Control Center EXE: {src_exe}"
        shutil.copy2(src_exe, cc_dir / cc_exe)
    cc_bs_src = ROOT / "windows-drivers/Np05jControlCenter/BootShell"
    cc_bs_dst = cc_dir / "BootShell"
    cc_bs_dst.mkdir(parents=True, exist_ok=True)
    for bs_file in (
        "Np05jIntSteerBoot.exe",
        "Np05jBootShell.efi",
        "startup.nsh",
        "BootShell_NP05J_IntSteering.ps1",
        "Install_BootShell_Auto.cmd",
        "NP05J_IntSteering_Lock.reg",
        "NP05J_IntSteering_Zero.reg",
        "patch_windows_system_hive_intsteering.py",
    ):
        sf = cc_bs_src / bs_file
        assert sf.is_file(), f"Missing BootShell asset: {sf}"
        shutil.copy2(sf, cc_bs_dst / bs_file)
    cc_color_dir = cc_dir / "ColorProfiles"
    cc_color_dir.mkdir(parents=True, exist_ok=True)
    for icm_f in sorted(COLOR_DIR.glob("*.icm")):
        shutil.copy2(icm_f, cc_color_dir / icm_f.name)
    s5_color = STAGING / "Stage5_GpuAdreno830Full/ColorProfiles"
    if s5_color.is_dir():
        for cf in sorted(s5_color.iterdir()):
            if cf.is_file():
                shutil.copy2(cf, cc_color_dir / cf.name)

    audio_dir = WORK_DIR / "tools/AudioBringup"
    audio_dir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(AUDIO_BRINGUP_ZIP) as zf:
        bad_member = zf.testzip()
        assert bad_member is None, f"Corrupt member {bad_member} in {AUDIO_BRINGUP_ZIP}"
        zf.extractall(audio_dir)

    audio_drv_sync = [
        ("Np05jAudioAmp", "Stage4_SubsysPilAudioPower/Np05jAudioAmp"),
        ("Np05jRgbLed", "Stage2_CoreBusGpioUsbCThermal/Np05jRgbLed"),
        ("qcacsp_np05j_adss8480", "Stage4_SubsysPilAudioPower/qcacsp_np05j_adss8480"),
        ("qcadcm8480", "Stage4_SubsysPilAudioPower/qcadcm8480_NoSound_WHQL"),
        ("qcadx8480", "Stage4_SubsysPilAudioPower/qcadx8480_WHQL"),
        ("qcadx_ext8480", "Stage4_SubsysPilAudioPower/qcadx_ext8480_WHQL"),
        ("qcascd8480", "Stage4_SubsysPilAudioPower/qcascd8480_headsemic_WHQL"),
        ("qcascd_ext_crd8480", "Stage4_SubsysPilAudioPower/qcascd_ext_crd8480_4500_WHQL"),
        ("qcasd8480", "Stage4_SubsysPilAudioPower/qcasd8480_4500_WHQL"),
        ("qcasd_CRD_Extension8480", "Stage4_SubsysPilAudioPower/qcasd_CRD_HWoffload_WHQL"),
        ("qcasd_apo8480", "Stage4_SubsysPilAudioPower/qcasd_apo8480_4500_WHQL"),
        ("qcaucd8480", "Stage4_SubsysPilAudioPower/qcaucd8480_WHQL"),
        ("qcaucd_ext_crd8480", "Stage4_SubsysPilAudioPower/qcaucd_ext_crd8480_4500R_WHQL"),
        ("qciommu8480", "Stage5_GpuAdreno830Full/qciommu8480"),
        ("qcsubsys8480", "Stage4_SubsysPilAudioPower/qcsubsys8480"),
        ("qcsubsys_ext_adsp8480", "Stage4_SubsysPilAudioPower/qcsubsys_ext_adsp8480_4500R_HDCP_WHQL"),
    ]
    for zip_sub, st_rel in audio_drv_sync:
        src_d = STAGING / st_rel
        dst_d = audio_dir / "Drivers" / zip_sub
        assert src_d.is_dir(), f"Missing staging dir for AudioBringup sync: {src_d}"
        if dst_d.exists():
            shutil.rmtree(dst_d)
        dst_d.mkdir(parents=True, exist_ok=True)
        for rt, _, fns in os.walk(src_d):
            for fn in sorted(fns):
                sf = Path(rt) / fn
                if sf.suffix.lower() in (".c", ".cpp", ".h", ".s", ".obj", ".pdb", ".lib", ".exp", ".def"):
                    continue
                of = dst_d / sf.relative_to(src_d)
                of.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(sf, of)

    inst_ps1 = audio_dir / "Install_Audio_NP05J.ps1"
    ps1_txt = inst_ps1.read_text(encoding="utf-8").replace("\r\n", "\n")
    old_sub_blk = r"""# Stage qcsubsys8480.sys v70.9 if not already staged on disk
$subSrc = Join-Path $DrvRoot 'qcsubsys8480\qcsubsys8480.sys'
$subDst = "$env:SystemRoot\System32\drivers\qcsubsys8480_v70_9.sys"
if (Test-Path -LiteralPath $subDst) {
    Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\qcsubsys_8480' -Name 'ImagePath' -Value '\SystemRoot\System32\drivers\qcsubsys8480_v70_9.sys' -Type ExpandString -ErrorAction SilentlyContinue
} elseif (Test-Path -LiteralPath $subSrc) {
    try {
        Copy-Item -LiteralPath $subSrc -Destination $subDst -Force
        Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\qcsubsys_8480' -Name 'ImagePath' -Value '\SystemRoot\System32\drivers\qcsubsys8480_v70_9.sys' -Type ExpandString
        Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\qcsubsys_8480' -Name 'Start' -Value 3 -Type DWord
    } catch {}
}"""
    new_sub_blk = r"""# Stage qcsubsys8480.sys fallback ONLY if no newer DriverStore/staged image is already active (never downgrade v70.11+)
$subSrc = Join-Path $DrvRoot 'qcsubsys8480\qcsubsys8480.sys'
$subDst = "$env:SystemRoot\System32\drivers\qcsubsys8480_v70_9.sys"
try {
    $svcKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\qcsubsys_8480'
    $bs = [char]92
    $curImg = (Get-ItemProperty -Path $svcKey -Name 'ImagePath' -ErrorAction SilentlyContinue).ImagePath
    $curFull = $null
    if ($curImg) {
        $rel = $curImg
        if ($rel.StartsWith($bs + 'SystemRoot' + $bs, [System.StringComparison]::OrdinalIgnoreCase)) {
            $rel = $rel.Substring(12)
        }
        $cand = if ([System.IO.Path]::IsPathRooted($rel)) { $rel } else { Join-Path $env:SystemRoot $rel.TrimStart($bs) }
        if (Test-Path -LiteralPath $cand) { $curFull = $cand }
    }
    $dsBest = Get-ChildItem -Path "$env:SystemRoot\System32\DriverStore\FileRepository\qcsubsys8480.inf_arm64_*\qcsubsys8480.sys" -ErrorAction SilentlyContinue |
        Sort-Object { $_.VersionInfo.FileVersionRaw } -Descending | Select-Object -First 1
    $srcVer = if (Test-Path -LiteralPath $subSrc) { (Get-Item -LiteralPath $subSrc).VersionInfo.FileVersionRaw } else { [version]'0.0.0.0' }
    $curVer = if ($curFull) { (Get-Item -LiteralPath $curFull).VersionInfo.FileVersionRaw } else { [version]'0.0.0.0' }
    if ($dsBest -and ($dsBest.VersionInfo.FileVersionRaw -ge $srcVer)) {
        if (($curVer -lt $dsBest.VersionInfo.FileVersionRaw) -or ($curFull -eq $subDst)) {
            $relDs = $dsBest.FullName.Substring($env:SystemRoot.Length).TrimStart($bs)
            Set-ItemProperty -Path $svcKey -Name 'ImagePath' -Value $relDs -Type ExpandString -ErrorAction SilentlyContinue
            Set-ItemProperty -Path $svcKey -Name 'Start' -Value 3 -Type DWord -ErrorAction SilentlyContinue
        }
    } elseif ((Test-Path -LiteralPath $subSrc) -and ($curVer -lt $srcVer)) {
        Copy-Item -LiteralPath $subSrc -Destination $subDst -Force
        Set-ItemProperty -Path $svcKey -Name 'ImagePath' -Value '\SystemRoot\System32\drivers\qcsubsys8480_v70_9.sys' -Type ExpandString
        Set-ItemProperty -Path $svcKey -Name 'Start' -Value 3 -Type DWord
    }
} catch {}"""
    if old_sub_blk in ps1_txt:
        ps1_txt = ps1_txt.replace(old_sub_blk, new_sub_blk, 1)
    else:
        assert "never downgrade v70.11+" in ps1_txt, "Failed to locate v70_9 block in AudioBringup Install_Audio_NP05J.ps1!"
    if "param([string]$BaseDir = $PSScriptRoot, [switch]$NoNotepad)" not in ps1_txt:
        assert "param([string]$BaseDir = $PSScriptRoot)" in ps1_txt, "Failed to locate param() in Install_Audio_NP05J.ps1!"
        ps1_txt = ps1_txt.replace(
            "param([string]$BaseDir = $PSScriptRoot)",
            "param([string]$BaseDir = $PSScriptRoot, [switch]$NoNotepad)",
            1,
        )
    if 'if (-not $NoNotepad) { Start-Process notepad.exe "$OutFile" }' not in ps1_txt:
        assert 'Start-Process notepad.exe "$OutFile"' in ps1_txt, "Failed to locate notepad launch in Install_Audio_NP05J.ps1!"
        ps1_txt = ps1_txt.replace(
            'Start-Process notepad.exe "$OutFile"',
            'if (-not $NoNotepad) { Start-Process notepad.exe "$OutFile" }',
            1,
        )
    inst_ps1.write_bytes(ps1_txt.replace("\n", "\r\n").encode("utf-8"))

    for req_audio in (
        "Install_Audio_NP05J.cmd",
        "Install_Audio_NP05J.ps1",
        "Install_Q27_ADSP_Fix.cmd",
        "Install_Q27_ADSP_Fix.ps1",
        "Check_Audio_After_Reboot.cmd",
        "Check_Audio_After_Reboot.ps1",
        "Tune_ACX_iPad_Audio.cmd",
        "Tune_ACX_iPad_Audio.ps1",
        "Offline_Fix_Audio_BootLoop.cmd",
        "Offline_Emergency_Disable_Audio.cmd",
        "Tuning_ACDB/acdb_1_ZTE_SilkWarm_FloatBass.acdb",
        "Tuning_ACDB/acdb_2_ZTE_CloudBass_Velvet.acdb",
        "Tuning_ACDB/acdb_3_ZTE_Warm_Lounge_Clear.acdb",
        "Tuning_ACDB/acdb_4_ZTE_NP05J_Factory_TruBass.acdb",
        "Tuning_ACDB/acdb_5_ZTE_NP05J_Music_Mode.acdb",
        "Tuning_ACDB/acdb_6_ZTE_SilkWarm_NoPhaseFlip.acdb",
    ):
        assert (audio_dir / req_audio).is_file(), f"Missing extracted audio bringup file: {audio_dir / req_audio}"
    for ab_cmd in ("Offline_Fix_Audio_BootLoop.cmd", "Offline_Emergency_Disable_Audio.cmd"):
        cp = audio_dir / ab_cmd
        ct = cp.read_text(encoding="utf-8").replace("\r\n", "\n")
        fixed_lines = [
            ln.replace(" -> ", " to ") if ln.lstrip().lower().startswith("echo ") else ln
            for ln in ct.splitlines()
        ]
        cp.write_bytes(("\r\n".join(fixed_lines) + "\r\n").encode("utf-8"))
    print(f"  [OK] Embedded & v39-synced {AUDIO_BRINGUP_ZIP.name} -> tools/AudioBringup/")

    dsp_dir = WORK_DIR / "tools/AudioStudioDSP"
    dsp_dir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(AUDIO_STUDIO_DSP_ZIP) as dzf:
        bad_d = dzf.testzip()
        assert bad_d is None, f"Corrupt member {bad_d} in {AUDIO_STUDIO_DSP_ZIP}"
        dzf.extractall(dsp_dir)
    assert (dsp_dir / "Np05jAudioDspApo.dll").is_file(), "Missing Np05jAudioDspApo.dll in AudioStudioDSP!"
    print(f"  [OK] Embedded {AUDIO_STUDIO_DSP_ZIP.name} -> tools/AudioStudioDSP/")

    qnn_dir = WORK_DIR / "tools/QnnV79Runtime"
    qnn_dir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(QNN_V79_ZIP) as qzf:
        bad_q = qzf.testzip()
        assert bad_q is None, f"Corrupt member {bad_q} in {QNN_V79_ZIP}"
        qzf.extractall(qnn_dir)
    for req_qnn in (
        "Install_NPU_V79_Live.cmd",
        "Install_NPU_V79_MassStorage.cmd",
        "Install_NPU_V79_MassStorage.ps1",
        "Test_NPU_V79.ps1",
        "runtime/QnnHtp.dll",
        "runtime/QnnHtpV79Stub.dll",
        "runtime/QnnHtpPrepare.dll",
        "runtime/QnnSystem.dll",
        "runtime/libcdsprpc.dll",
        "runtime/libQnnHtpV79Skel.so",
        "runtime/libQnnHtpV79.so",
    ):
        assert (qnn_dir / req_qnn).is_file(), f"Missing extracted QNN V79 file: {qnn_dir / req_qnn}"
    print(f"  [OK] Embedded audited {QNN_V79_ZIP.name} -> tools/QnnV79Runtime/")

    # 5. Write top-level OnlineUpdater.cmd, OfflineUpdater.cmd, README.md, LICENSE.md (+ SB helpers in SB mode)
    if NONSB_MODE:
        nonsb_online = ONLINE_UPDATER_CMD
        nonsb_online = nonsb_online.replace(
            "Production Secure Boot Driver Pack Updater v2612.17-r53-SB",
            "Production Non-SB Driver Pack Updater v2612.18-r57",
        ).replace(
            "Production Secure Boot Pack v2612.17-r53-SB",
            "Production Non-SB Driver Pack v2612.18-r57",
        ).replace(
            "Production Zero-Debug-Log Release + WDAC Enforced KMCI ^(NO Test Mode Watermark^)",
            "Production Zero-Debug-Log Release + GPU Tier 4 Deep ^(IFPC+CX GDSC^) + qcpep8750 v6.10 ^(ICB+AMU+S0ix+RPMhStats^) ^(Non-SB for boot-np05j-s5-prod-v41.img^)",
        ).replace(
            "echo [1/7] Importing NP05J Production PK/KEK/Signing Certs + Deploying WDAC SiPolicy + EL1 Guards...",
            "echo [1/7] Importing NP05J Signing Certs + Enabling TestSigning BCD ^(Non-SB^) + EL1 Guards...",
        ).replace(
            """if exist ".\\components\\Devices\\NP05J\\Signature\\SecureBoot\\np05j_pk.crt" (
    certutil -addstore -f ROOT ".\\components\\Devices\\NP05J\\Signature\\SecureBoot\\np05j_pk.crt" >nul
    certutil -addstore -f TrustedPublisher ".\\components\\Devices\\NP05J\\Signature\\SecureBoot\\np05j_pk.crt" >nul
)
if exist ".\\components\\Devices\\NP05J\\Signature\\SecureBoot\\np05j_kek.crt" (
    certutil -addstore -f TrustedPublisher ".\\components\\Devices\\NP05J\\Signature\\SecureBoot\\np05j_kek.crt" >nul
)
if exist ".\\components\\Devices\\NP05J\\Signature\\SecureBoot\\Np05jSiPolicy.p7b" (
    mkdir "%SystemRoot%\\System32\\CodeIntegrity" >nul 2>&1
    copy /Y ".\\components\\Devices\\NP05J\\Signature\\SecureBoot\\Np05jSiPolicy.p7b" "%SystemRoot%\\System32\\CodeIntegrity\\SiPolicy.p7b" >nul 2>&1
    powershell -NoProfile -ExecutionPolicy Bypass -Command ^
      "$src=(Resolve-Path '.\\components\\Devices\\NP05J\\Signature\\SecureBoot\\Np05jSiPolicy.p7b').Path;" ^
      "$drv=''; foreach ($l in @('S','T','U','V','W','Y','Z')) { if (-not (Test-Path ($l+':\\'))) { $drv=$l+':'; break } };" ^
      "if ($drv) { & mountvol $drv /S >$null 2>&1; if (Test-Path ($drv+'\\EFI\\Microsoft\\Boot')) { Copy-Item -LiteralPath $src -Destination ($drv+'\\EFI\\Microsoft\\Boot\\SiPolicy.p7b') -Force -ErrorAction SilentlyContinue; Write-Host ('  [SB] Deployed Np05jSiPolicy.p7b -> ' + $drv + '\\EFI\\Microsoft\\Boot\\SiPolicy.p7b') -ForegroundColor Green }; & mountvol $drv /D >$null 2>&1 }"
)
echo   [SB] Configuring Production BCD ^(Secure Boot Enforced KMCI: removing testsigning/nointegritychecks/flightsigning/debug, keeping hypervisorlaunchtype off^)...
for %%I in ({current} {default}) do (
    bcdedit /deletevalue %%I testsigning >nul 2>&1
    bcdedit /deletevalue %%I nointegritychecks >nul 2>&1
    bcdedit /deletevalue %%I flightsigning >nul 2>&1
    bcdedit /deletevalue %%I debug >nul 2>&1
    bcdedit /deletevalue %%I bootdebug >nul 2>&1
    bcdedit /set %%I hypervisorlaunchtype off >nul 2>&1
)
bcdedit /deletevalue {bootmgr} bootdebug >nul 2>&1
bcdedit /deletevalue {bootmgr} testsigning >nul 2>&1
bcdedit /deletevalue {bootmgr} nointegritychecks >nul 2>&1""",
            """echo   [BCD] Configuring Non-SB Production BCD ^(testsigning on + nointegritychecks on + hypervisorlaunchtype off; no SiPolicy.p7b^)...
for %%I in ({current} {default}) do (
    bcdedit /set %%I testsigning on >nul 2>&1
    bcdedit /set %%I nointegritychecks on >nul 2>&1
    bcdedit /set %%I hypervisorlaunchtype off >nul 2>&1
)""",
        ).replace(
            """echo  NP05J SM8750 PRODUCTION SECURE BOOT UPDATE COMPLETE! ^(v2612.17-r53-SB^)
echo  Zero-Debug-Log Production Drivers + WDAC Enforced KMCI ^(NO Test Mode Watermark^)
echo  qcpep8750 v6.8 + ThermalGov v6.5 ^(0-RPM 45.5C, 125ms^) + SMMU v10.28 + HwDaemon v2.13
echo  GPU v32.0.181.56 ^(OLED Wake Fix^) + USB-C Gen2/HostExt v2.0 + ChargeBypass v3.5
echo  qcadcm v0.15 + Amp v2.6 + Touch v3.9 + Haptics v3.4 + Buttons v2.14 + WLAN v40.19
echo  1^) Reboot with Secure Boot UEFI: fastboot boot boot-np05j-s5-prod-v42-sb.img
echo  2^) Verify in PowerShell: Confirm-SecureBootUEFI  ^(expected: True^)
echo  3^) Instant Non-SB fallback: run Rollback_TestMode.cmd + boot-np05j-s5-prod-v41.img""",
            """echo  NP05J SM8750 PRODUCTION NON-SB UPDATE COMPLETE! ^(v2612.18-r57^)
echo  GPU Tier 4 Deep Default ^(ICG=on, Sleep=3 IFPC, PEP=2 CX GDSC, max=deep, AutoRB=on^)
echo  qcpep8750 v6.10 ^(ICB+AMU+CoordS0ix+rpmh-stats-v4 0x0C3F0000+C4 NOCLOBBER^)
echo  WPP 0-Error + SPMI v7 Fix ^(No 0x124^) + NXP SmartPA v3.0 + 30FPS RGB + DeepSpatial Audio
echo  ThermalGov v6.6 + SMMU v10.28 + Sensors v10.7 + Battery v10.3 + HwDaemon v2.14
echo  GPU v32.0.181.57 + DPPS/CABC v42.3 + USB-C Gen2/HostExt v2.1 ^(SPMI v7 EE0^) + ChargeBypass v3.5
echo  NXP SmartPA v3.0 + ACDB v1.0.4466.1822 + BT v30.11 + RgbLed v2.29 + Haptics v3.6 + Touch v3.9
echo  Boot with Non-SB Production UEFI: fastboot boot boot-np05j-s5-prod-v41.img""",
        )
        assert "testsigning on" in nonsb_online and "SiPolicy.p7b" not in nonsb_online.split("[BCD]")[0], (
            "Failed to transform OnlineUpdater.cmd for Non-SB!"
        )
        assert "Np05jSiPolicy.p7b" not in nonsb_online, "Leftover Np05jSiPolicy.p7b in Non-SB OnlineUpdater.cmd!"

        nonsb_offline = OFFLINE_UPDATER_CMD.replace(
            "Desktop Driver Pack v2612.17-r51",
            "Production Non-SB Driver Pack v2612.18-r57 (GPU Tier 4 Deep Default + qcpep8750 v6.10 ICB/AMU/S0ix/RPMhStats + NXP SmartPA v3.0 + SPMI v7)",
        )
        nonsb_offline = nonsb_offline.replace(
            """echo [5/5] Deploying WDAC SiPolicy + Checking mounted EFI System Partition ^(ESP^) for Production Secure Boot BCD...
if exist ".\\components\\Devices\\NP05J\\Signature\\SecureBoot\\Np05jSiPolicy.p7b" (
    mkdir "%DrivePath%\\Windows\\System32\\CodeIntegrity" >nul 2>&1
    copy /Y ".\\components\\Devices\\NP05J\\Signature\\SecureBoot\\Np05jSiPolicy.p7b" "%DrivePath%\\Windows\\System32\\CodeIntegrity\\SiPolicy.p7b" >nul 2>&1
)
set "ESP_FOUND="
for %%D in (C D E F G H I J K L M N O P Q R S T U V W Y Z) do (
    if not defined ESP_FOUND (
        if /I not "%%D:"=="%SystemDrive%" (
            if exist "%%D:\\EFI\\Microsoft\\Boot\\BCD" set "ESP_FOUND=%%D:"
        )
    )
)
if defined ESP_FOUND (
    echo   [ESP] Found offline BCD on %ESP_FOUND%\\EFI\\Microsoft\\Boot\\BCD - deploying SiPolicy.p7b + Production SB BCD ^(NO Test Mode^)...
    if exist ".\\components\\Devices\\NP05J\\Signature\\SecureBoot\\Np05jSiPolicy.p7b" (
        copy /Y ".\\components\\Devices\\NP05J\\Signature\\SecureBoot\\Np05jSiPolicy.p7b" "%ESP_FOUND%\\EFI\\Microsoft\\Boot\\SiPolicy.p7b" >nul 2>&1
    )
    bcdedit /store "%ESP_FOUND%\\EFI\\Microsoft\\Boot\\BCD" /deletevalue {default} testsigning >nul 2>&1
    bcdedit /store "%ESP_FOUND%\\EFI\\Microsoft\\Boot\\BCD" /deletevalue {default} nointegritychecks >nul 2>&1
    bcdedit /store "%ESP_FOUND%\\EFI\\Microsoft\\Boot\\BCD" /deletevalue {default} flightsigning >nul 2>&1
    bcdedit /store "%ESP_FOUND%\\EFI\\Microsoft\\Boot\\BCD" /deletevalue {default} debug >nul 2>&1
    bcdedit /store "%ESP_FOUND%\\EFI\\Microsoft\\Boot\\BCD" /deletevalue {default} bootdebug >nul 2>&1
    bcdedit /store "%ESP_FOUND%\\EFI\\Microsoft\\Boot\\BCD" /deletevalue {bootmgr} bootdebug >nul 2>&1
    bcdedit /store "%ESP_FOUND%\\EFI\\Microsoft\\Boot\\BCD" /deletevalue {bootmgr} testsigning >nul 2>&1
    bcdedit /store "%ESP_FOUND%\\EFI\\Microsoft\\Boot\\BCD" /deletevalue {bootmgr} nointegritychecks >nul 2>&1
    bcdedit /store "%ESP_FOUND%\\EFI\\Microsoft\\Boot\\BCD" /set {default} hypervisorlaunchtype off >nul 2>&1
) else (
    echo   [INFO] No offline ESP drive letter mounted ^(non-fatal; boot-np05j-s5-prod-v42-sb.img auto-syncs SiPolicy.p7b at boot^).
)

echo [DONE] Offline Production SB deployment complete on %DrivePath%! Boot with: fastboot boot boot-np05j-s5-prod-v42-sb.img""",
            """echo [5/5] Checking mounted EFI System Partition ^(ESP^) for Non-SB Production BCD ^(testsigning on; no SiPolicy.p7b^)...
set "ESP_FOUND="
for %%D in (C D E F G H I J K L M N O P Q R S T U V W Y Z) do (
    if not defined ESP_FOUND (
        if /I not "%%D:"=="%SystemDrive%" (
            if exist "%%D:\\EFI\\Microsoft\\Boot\\BCD" set "ESP_FOUND=%%D:"
        )
    )
)
if defined ESP_FOUND (
    echo   [ESP] Found offline BCD on %ESP_FOUND%\\EFI\\Microsoft\\Boot\\BCD - setting testsigning on + nointegritychecks on + hypervisorlaunchtype off...
    bcdedit /store "%ESP_FOUND%\\EFI\\Microsoft\\Boot\\BCD" /set {default} testsigning on >nul 2>&1
    bcdedit /store "%ESP_FOUND%\\EFI\\Microsoft\\Boot\\BCD" /set {default} nointegritychecks on >nul 2>&1
    bcdedit /store "%ESP_FOUND%\\EFI\\Microsoft\\Boot\\BCD" /set {default} hypervisorlaunchtype off >nul 2>&1
) else (
    echo   [INFO] No offline ESP drive letter mounted ^(assign a drive letter to ESP via diskpart to auto-update BCD^).
)

echo [DONE] Offline Non-SB Production deployment complete on %DrivePath%! Boot with: fastboot boot boot-np05j-s5-prod-v41.img""",
        )
        assert "Np05jSiPolicy.p7b" not in nonsb_offline and "testsigning on" in nonsb_offline, (
            "Failed to transform OfflineUpdater.cmd for Non-SB!"
        )

        nonsb_readme = (
            "# Windows 11 ARM64 Production Driver Pack (Non-SB) for nubia REDMAGIC Astra (NP05J / SM8750)\n\n"
            "Production-grade **Duo-WOA / DriverUpdater** Desktop Driver Pack (`v2612.18-r57` — GPU Tier 4 Deep Default + `qcpep8750 v6.10.0.0` Dynamic GPU ICB / AMU / Coord S0ix / `rpmh-stats-v4 @ 0x0C3F0000` + NXP TFA9874 SmartPA v3.0 + SPMI v7 `BSOD 0x124` Fix + DeepSpatial v3.1 Audio + 30FPS Flicker-Free RGB + Silent-Boot Haptics) for **nubia REDMAGIC Astra (`NP05J`)** paired directly with **`boot-np05j-s5-prod-v41.img`**.\n\n"
            "## Highlights (`v2612.18-r57` Non-SB Production)\n"
            "- **GPU Tier 4 Deep Default + Auto-Rollback Armed (`qcdx8480 v32.0.181.57`, `qcpep8750 v6.10.0.0`, `Np05jHwDaemon`, `np05jctl`):** Sets `Tier req=deep applied=deep max=deep [active] | ICG=on (DisableICG=0) | Sleep=3 (GMU GX IFPC) | Pep=2 (GPU_CC 6-clock gate + gpu_cc_cx_gdsc @ 0x03D99080 collapse) | Preset=balance | AutoRB=on(0)` as the factory default across `qcdx8480.inf`, `qcpep8750.inf`, `el1_system_guards.reg`, `OnlineUpdater.cmd`, `OfflineUpdater.cmd`, `Np05jHwDaemon.exe`, and `np05jctl.exe` (`GpuPolicyCustom=0`, `GpuTierMaxSafe=4`, `GpuAutoRollback=1`, `GpuRollbackCount=0`, `CoolPowerSettingsEnable=0`). Live verified `55/55` `Slumber`/`ClkGate`/`CxGdsc` (`to=0`, `Rst=0`, `0` TDR `4101`).\n"
            "- **Native SM8750 EL1 PEP Full Optimization (`qcpep8750 v6.10.0.0`, `0x00010003` `NOCLOBBER`):** Enables live-verified `EnableGpuIcbScaling=1` (2-node `SH0+MC0` dynamic GPU ICB BCM voting), `EnableAmuFeedback=1` (UEFI-gated AMU feedback), `EnableCoordS0ix=1` (Windows Platform Idle State 0 + DPM `QCOM_SOC` DRIPS), `EnableCpussSleepStats=1` (switched `DpmStateMachine.c` + `qcpep8750.c` to RO `rpmh-stats-v4` at `0x0C3F0000 + 0x48` for real AOP `AOSD`/`CXSD`/`DDR` counts with `0` XPU traps / `0` WHEA `0x124`), `EnablePsciC4Retention=1`, `EnableDynamicDdrRpmh=1`, and `StandbyDdrFloorEnable=1` (while preserving `RailArbiterDryRun=1`, `LockIntSteerNoPark=1`, `EnableAossQmp=0`). Live settled idle drain: `-7.37 W` @ 58% OLED + RGB ON, `Fan=0 RPM`.\n"
            "- **Stability-Optimized Balanced Power Plan (`SCHEME_BALANCED` AC & DC):** Switches `PERFINCPOL`/`PERFINCPOL1` from `IdealAggressive (3)` to `Ideal (0)`, adds 60 ms P-state hysteresis (`PERFINCTIME1=2`, `PERFDECTIME=2`, `PERFDECTIME1=2`, `PERFCHECK=30 ms`), sets `PERFBOOSTMODE=3` (`Efficient Enabled`), `SHORTSCHEDPOLICY=4` (`Prefer Efficient` on 6× Perf cores), `SYSCOOLPOL=1` (`Active` on AC & DC), `DISKIDLE=0` (UFS native AH8), `WIFI_PSM=0/1` (DC Low Power Saving), aligns `VIDEOIDLE=600/300s` + `STANDBYIDLE=900/300s`, and locks all Gunyah EL1 guards (`INTSTEERMODE=4`, `CPMINCORES/1=100`, `ASPM=0`, `USB_SUSP=0`, `HIBERNATE=0`).\n"
            "- **NXP TFA9874 SmartPA Engine (`Np05jAudioAmp v3.0.0.0`):** Fixes inverted active-low `OTDS`/`UVDS`/`OVDS` fault polarity (unlocking full `+12 dB` hardware `TDMSPKG=4` power & adaptive Smart DC-DC Boost instead of permanent `-12 dB` false-fault throttling), enables TFA9874 hardware Battery Safeguard (`0x50`) + DPSA (`0x51[7]`), and adds a 500 ms active / 30 s idle closed-loop `CLIPS`/`DCIL`/`Vbat`/`Vddp`/`TempC`/`Re25` anti-clip AGC + `IOCTL_NP05J_SMARTPA_TELEM (0x821)`.\n"
            "- **Eliminates `BSOD 0x124` USB-C XPU Abort (`Np05jUsbFnFilter v2.1.0.0`, `Np05jUsbHostExt v2.1.0.0`, `Np05jUnifiedThermalGov v6.6.0.0`):** Fixes SM8750 SPMI PMIC Arbiter v7 APID owner table offset (`0x0C42D000 + 4 * Apid`, removing legacy v2/v5 `+0x700`) and updates `SpmiV7FindApid()` to select the EE0-owned APID (`651 / 0x28B` for `PMIH0108 eusb2-repeater@fd00` instead of non-EE0 `579 / 0x243`), matching Linux `spmi-pmic-arb.c`.\n"
            "- **DeepSpatial v3.1 ADSP Audio (`qcacsp_np05j_adss8480 v1.0.4466.1822` + `Np05jAudioDspApo`):** Keeps ZTE `R=-1` phase fix + zero bass-ducking (`drc_mode=0`), sets `-2.3 dBFS` (`gc=0.962`) clean anti-clipping ceiling for 80–100% volume, deepens sub-bass (`82 Hz Q=0.80` HPF + `108 Hz +5.2 dB` + `158 Hz +4.6 dB`), and adds `+2.4 dB @ 7.2 kHz` 3D HRTF spatial air for Dolby Access.\n"
            "- **30 FPS Flicker-Free Windows 11 Dynamic Lighting (`Np05jRgbLed v2.29.0.0`):** Uses ZTE AW22127 per-channel direct streaming (`0xA0..0xBA` ILED + `0xC0..0xDA` PWM, `0x04=0x07`) across all 9 lamps (27 channels) with zero MCU task restarts and zero blanking flicker, plus `REG_AUDCTR (0x0C) = 0x00`, 2.5s boot defer, and ZTE `CHIPEN`/MCU boot settle delays.\n"
            "- **Zero Boot Buzz / Zero Boot Vibration (`Np05jHaptics v3.6.0.0`):** Guards AW86938 `Aw86938MeasureF0Dhz()` behind missing trim and removes unsolicited startup vibration pulses.\n"
            "- **WPP/ETW 0-Error Verified Live:** `0` errors across all 50 active Qualcomm WPP drivers + 10 ETW providers (`qcSensors8480 v10.7`, `qcbattminiclass8480 v10.3`, `qcbluetooth8480 v30.11`, `qcdx8480 v32.0.181.57`, `qcdxext_qcdpps8480 v42.3`, `Np05jAudioAmp v3.0.0.0`, `Np05jAudioDspApo v1.2.0`).\n"
            "- **Automatic Non-SB BCD Setup (Zero `SiPolicy.p7b`):** Both `OnlineUpdater.cmd` and `OfflineUpdater.cmd` set `testsigning on`, `nointegritychecks on`, and `hypervisorlaunchtype off` without touching `SiPolicy.p7b`.\n"
            "- **UEFI Pairing:** `fastboot boot boot-np05j-s5-prod-v41.img` (Non-SB Production `RELEASE`).\n"
        )

        (WORK_DIR / "OnlineUpdater.cmd").write_bytes(
            nonsb_online.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8")
        )
        (WORK_DIR / "OfflineUpdater.cmd").write_bytes(
            nonsb_offline.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8")
        )
        (WORK_DIR / "README.md").write_text(nonsb_readme, encoding="utf-8")
        (WORK_DIR / "LICENSE.md").write_text(LICENSE_MD, encoding="utf-8")
    else:
        (WORK_DIR / "OnlineUpdater.cmd").write_bytes(
            ONLINE_UPDATER_CMD.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8")
        )
        (WORK_DIR / "OfflineUpdater.cmd").write_bytes(
            OFFLINE_UPDATER_CMD.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8")
        )
        (WORK_DIR / "Enable_SecureBoot_Mode.cmd").write_bytes(
            ENABLE_SECUREBOOT_CMD.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8")
        )
        (WORK_DIR / "Rollback_TestMode.cmd").write_bytes(
            ROLLBACK_TESTMODE_CMD.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8")
        )
        (WORK_DIR / "README.md").write_text(README_MD, encoding="utf-8")
        (WORK_DIR / "LICENSE.md").write_text(LICENSE_MD, encoding="utf-8")

    # 6. Compress into standard .7z archive (fast LZMA2 -mx=1, multi-threaded -mmt=on)
    OUT_7Z.parent.mkdir(parents=True, exist_ok=True)
    tmp_7z = OUT_7Z.with_suffix(".7z.tmp")
    if tmp_7z.exists():
        tmp_7z.unlink()
    subprocess.run(
        ["7z", "a", "-t7z", "-m0=lzma2", "-mx=1", "-mmt=on", str(tmp_7z), "."],
        cwd=str(WORK_DIR),
        check=True,
    )
    # Full archive integrity test
    subprocess.run(["7z", "t", str(tmp_7z)], check=True, stdout=subprocess.DEVNULL)
    tmp_7z.replace(OUT_7Z)

    sz = OUT_7Z.stat().st_size
    h = hashlib.sha256()
    with OUT_7Z.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    print(f"\n[PASS] Built {OUT_7Z.name}: {sz:,} B ({sz / 1048576:.2f} MiB)")
    print(f"       Internal (Stages 1-5): {len(stage1_to_5_entries)} packages")
    print(f"       Stage 6 Experimental : +{len(stage6_extra_entries)} packages ({len(stage1_to_5_entries)+len(stage6_extra_entries)} total)")
    print(f"       WinPE                : {len(winpe_entries)} packages")
    print(f"       SHA256: {h.hexdigest()}")


if __name__ == "__main__":
    main()
