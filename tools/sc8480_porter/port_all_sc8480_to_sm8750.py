#!/usr/bin/env python3
"""
port_all_sc8480_to_sm8750.py — Universal HP SC8480XP (sp171771.exe) -> SM8750 (NP05J EL1)
Full Driver Porting, ARM64 Binary Patching, INF Hardware Adaptation, Firmware Pairing,
Authentic Leaf-Signed CatalogVersion 2.0 (.cat) Generation, and EL1 Safety Verification Engine.

Targets nubia REDMAGIC Astra (NP05J, Qualcomm SM8750 'Sun'/'Pakala', EL1 Gunyah Hypervisor).

Upgraded Full SM8750 Patch Scope:
  - Stage 1: Custom Np05jStubPep (SMEM 0x81D00000 + QCOM_PEPDriver; ZERO stock qcpep*)
  - Stage 2: Core Bus/GPIO/I2C/SPI/UART/USB3/Crypto/Thermal + ALL 5 Custom Hardware WDF Drivers
             (SynapticsTcmSpi, Np05jThermalPerf, Np05jRgbLed, Np05jHaptics, Np05jButtonsHall)
  - Stage 3: Wi-Fi 7 WCN7861 Peach (qcwlancol8480 PCI\\VEN_17CB&DEV_110E + qcwlanhmt8480 DEV_1107)
             + Full Bluetooth (qcbluetooth8480 + NP05J brhbtfw/brhbtnv + ACX)
  - Stage 4: ADSP ChargerPD 56W+ PD/PPS & Real Battery (ADSP-patched QcPmicGlink8480 + qcbattminiclass8480)
             + Full Audio + DTS (qcadcm8480 + qcacsp with NP05J QRD/MTP ACDB & DTS + qcasd/qcascd/qcaucd + Np05jAudioAmp)
             + Full Sensors / IMU & ALS over ADSP SSC FastRPC (qcSensors8480 + NP05J pakala_*.json + soc_id=618)
             + EL1-patched PIL/Subsys (qcpil8480, qcsubsys8480) & FastRPC
  - Stage 5: FULL Hardware Adreno 830 v2 GPU + Dual-DSI OLED 165Hz + 10-bit HDR10 (1050/650/0.002 nits)
             + 256-byte CTA-861-G EDID (195x123mm) + EL1 SMMUv2 (qciommu8480 + Np05jSmmuv2.sys)
             + Hardware Color Pipeline (qcdpps8480 + qcdxext_qcdpps8480 with <=16-mode HX8874 QDCM + QDI LTM)
             + 3 ICC v4.3 Profiles + Color/Tablet Mode Installer
  - Stage 6: Opt-in EL1 NPU/CDSP (qcnspmcdm8480), EVA (qceva8480), SCM (qcscm8480), SPU (qcsp8480), TrEE/HDCP
"""

import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import pefile
from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

sys.path.insert(0, "/home/antigravity/np05j-woa/tools/qcdx8480_analyzer")
import build_cat_v2  # noqa: E402

ROOT = Path("/home/antigravity/np05j-woa")
SP171771_DRV = ROOT / "extracted" / "hp_sc8480" / "unpacked" / "sp171771" / "src" / "Driver"
FW_BLOBS = ROOT / "extracted" / "firmware" / "np05j_blobs"
FW_VENDOR = ROOT / "extracted" / "firmware" / "np05j_vendor_fw"
FW_VENDOR_EXT = ROOT / "extracted" / "np05j_vendor_extract"
FW_SQUASHED = ROOT / "extracted" / "firmware" / "np05j_squashed"
FW_MODEM = ROOT / "extracted" / "firmware" / "modem" / "image"
FW_BT = ROOT / "extracted" / "firmware" / "bluetooth" / "image"
FW_DSP = ROOT / "extracted" / "firmware" / "dsp"
WIN_DRV = ROOT / "windows-drivers"
GPU_BUILD = ROOT / "out" / "gpu_adreno830_build"
COLOR_DIR = ROOT / "out" / "color_profiles"
PORTER_DIR = ROOT / "tools" / "sc8480_porter"
CERT_DIR = ROOT / "out" / "testsign_certs"
OUT = ROOT / "out" / "np05j_driver_staging"

SYS_PATCH_SPEC = PORTER_DIR / "sys_patches_sm8750.json"

CA_CRT = CERT_DIR / "np05j_testsign.crt"
LEAF_CRT = CERT_DIR / "np05j_leaf.crt"
LEAF_KEY = CERT_DIR / "np05j_leaf.key"
LEAF_CHAIN = CERT_DIR / "np05j_leaf_chain.pem"

# Complete stage classification of all SM8750-eligible sp171771 driver packages (94/127 ported)
STAGE_PACKAGES = {
    "Stage2_CoreBusGpioUsbCThermal": [
        # Core QUPv3 / TLMM / GPI / BAM
        "qcgpio8480_WHQL",
        "qci2c8480_WHQL",
        "qcspi8480_WHQL",
        "qcuart8480",
        "qcgpi8480_WHQL",
        "qckmbam8480_WHQL",
        # IPC / SMEM / SPMI / PMIC / ADC (SPMI/PMIC stay DEMAND_START & unbound in Stages 1-5)
        "qcipcc8480_WHQL",
        "qcrpen8480_WHQL",
        "qcglink8480_WHQL",
        "qcipcrouter8480_WHQL",
        "qcspmi8480_WHQL",
        "qcpmic8480_WHQL",
        "qcpmicext8480_WHQL",
        "QcPmicApps8480",
        "qcpmicgpio8480_WHQL",
        "qcadc8480",
        "qcadc_ext8480",
        # USB-C Auto Role Switch / URS Extension + USB Function Composite
        "QcUrsExt_WHQL",
        "ufnserialcomposite_WHQL",
        # System / Crypto / Thermal / Watchdog / Storage Partition / TFTP
        "qcRng8480",
        "qcbcryptcipherkm8480",
        "QcSocPartition8480_WHQL",
        "QcSocServiceKMDF8480_WHQL",
        "QcTftpKmdf8480_WHQL",
        "qcSubsysThermalMgr8480_WHQL",
        "qcabd8480_WHQL",
        "qccdi8480_WHQL",
        "HalExtQCWdogTimer8480_WHQL",
        "qcshutdownsvc8480_WHQL",
    ],
    "Stage3_WlanBtPcie": [
        # Primary NP05J Wi-Fi 7 WCN7861 "Peach" (PCI\VEN_17CB&DEV_110E, patchkit-patched!)
        "qcwlancol8480_Enable_WHQL",
        "qcwlancol_ext8480",
        # Full Bluetooth Stack (WCN7861 Peach BT HSUART14, patchkit-patched + 3 Mbps + cln*20 FW!)
        "qcbluetooth8480_WHQL",
        "qcbluetooth_nvm_ext8480_WHQL",
        "qcbluetooth_swiftpair_ext8480_WHQL",
        "qcbtacx_transportdriver8480_WHQL",
        "qcbtaddvscregistry8480_WHQL",
    ],
    "Stage4_SubsysPilAudioPower": [
        # PIL / PDSR / Subsystems (qcpil8480.sys & qcsubsys8480.sys patchkit-patched & leaf-signed!)
        "qcpil8480_WHQL",
        "qcpilEXT8480_WHQL",
        "qcpilfilterext8480_WHQL",
        "qcpdsr8480_WHQL",
        "qcsubsys8480",
        "qcsubsys_ext_adsp8480_4500R_HDCP_WHQL",
        "qcsubsys_ext_cdsp8480",
        "qcsubsys_ext_soccp8480",
        "qcsubsys_ext_spss8480",
        # ADSP ChargerPD 56W+ PD/PPS & Real Windows Battery + FastRPC + Hexagon NPU (MCDM)
        "QcPmicGlink8480_WHQL",
        "qcbattminiclass8480",
        "qcfgbcl8480_WHQL",
        "qcfgbclext8480_WHQL",
        "qcadsprpc8480_WHQL",
        "qcadsprpcd8480_WHQL",
        "qcnspmcdm8480",
        # Complete Qualcomm Audio / ACDB / DTS / SoundWire / Fluence / Listen Stack
        "qcadcm8480_NoSound_WHQL",
        "qcacsp_crd8480_fixvoice_WHQL",
        "qcadx8480_WHQL",
        "qcadx_ext8480_WHQL",
        "qcascd8480_headsemic_WHQL",
        "qcascd_ext_crd8480_4500_WHQL",
        "qcasd8480_4500_WHQL",
        "qcasd_CRD_HWoffload_WHQL",
        "qcasd_apo8480_4500_WHQL",
        "qcaucd8480_WHQL",
        "qcaucd_ext_crd8480_4500R_WHQL",
        "qcaxu8480_4500_WHQL",
        "qcslimbus8480_WHQL",
        "qc_cpu_audio_processing_ext_ep8480_WHQL",
        "qcflunceai_apo_effectpack8480_4500_WHQL",
        "QCListenSM8480_4500_WHQL",
        "QCListenSM_swc8480_WHQL",
        "QCListenSM_swc_Ext8480_WHQL",
        "VoiceAssistantDriver8480_WHQL",
        # ADSP SSC Sensors / IMU / Ambient Light (Auto-Rotation + DPPS LTM!)
        "qcSensors8480_WHQL",
        "qcSenD8480_WHQL",
        "qcSensorsConfigCrd8480_nosensor_WHQL",
        "qcAlwaysOnSensing",
    ],
    "Stage5_GpuAdreno830Full": [
        # qcdx8480, qciommu8480 (+Np05jSmmuv2.sys), qcdpps8480, qcdxext_qcdpps8480 + Path B Display
        # (Np05jDisplayCtrl.sys + Np05jIddDisplay.dll) are staged from verified builds!
        "qciommuext8480_WHQL",
    ],
    "Stage6_ExperimentalEl1PilNpuEvaScm": [
        # Opt-in EL1 SMC/EVA/SPU/TrEE/LED/Diag
        "qcscm8480",
        "qceva8480",
        "qceva_ext8480",
        "qcsp8480",
        "qcsecapp_WHQL",
        "QcTrEE8480",
        "QcTreeExtQcom8480_hpkey_WHQL",
        "QcTreeExtOem8480_WHQL",
        "QcSkExt8480_WHQL",
        "qcSSGServicesUMD8480_WHQL",
        "qchwnled8480_WHQL",
        "qcdiagrouter8480_WHQL",
        "qcdiagcsi8480",
        "QCDiagBridge8480_WHQL",
    ],
}

EXCLUDED_REASONS = {
    "qcpep.wd8480_Fixabsd_WHQL": "HARD-BLOCKED EL2-FATAL: Issues Glymur RPMh/CESTA/SMC calls trapped by Gunyah EL2 -> replaced by custom WDF Np05jStubPep (with SMEM 0x81D00000 \\Callback\\DriverQCSMEMIF)",
    "qcpep.wd_ext8480_EEnoiseR_WHQL": "HARD-BLOCKED EL2-FATAL: Stock PEP extension paired with qcpep8480.sys -> replaced by Np05jStubPep",
    "qcppx8480": "HARD-BLOCKED EL2/PEP-CONFLICT: Registers a second Glymur PCIe PEP via PoFxRegisterPlugin (@0x22804) referencing \\_SB.PCI0..4 / R0RR..R4RR, conflicting with Np05jStubPep; inbox pci.sys + Np05jPcie0Dxe works directly",
    "qcsyscache8480_WHQL": "HARD-BLOCKED EL2-FATAL: Hardcoded Glymur LLCC MMIO bases in .text (0x21800000@0x51e8, 0x22800000@0x52ec, 0x23800000@0x53f0, 8 MiB x3) + BOOT_START + 4x KeBugCheckEx(0xE0A21000); XBL/AOP already configures SM8750 LLCC",
    "qcice8480_WHQL": "EL2/TZ-LOCKED: UFS Inline Crypto Engine (0x01D88000) is stage-2 protected by Gunyah EL2; UFS 4.0 operates directly via ehstorufs.sys without ICE",
    "qcdxext_crd8480_WHQL": "SC8480XP-ONLY CONTAMINATION: CRD laptop eDP panel extension conflicts with NP05J Dual-DSI HX8874 panel; removed so qcdx8480 binds SUBSYS_NUBI8750 cleanly",
    "qcwlanhmt8480_Enable_WHQL": "Hardware absent: WCN7850 HMT (PCI DEV_1107) absent on NP05J (uses WCN7861 Peach DEV_110E via patched qcwlancol8480)",
    "qcwlanhmt_ext8480": "Hardware absent: WCN7850 HMT thermal extension absent on NP05J (replaced by qcwlancol_ext8480)",
    "QcUsbCUcsi8480_FixPD_WHQL": "Unused SC8480XP filter: binds ACPI\\QCOM0F9D which is removed from NP05J DSDT (inbox UcmUcsiAcpiClient binds USBC000 directly)",
    "QcXhciFilter8480_WHQL": "Unused SC8480XP filter: targets Glymur-only USB controllers (QCOM0FEE/0FEF); NP05J URS0 uses inbox usbxhci.sys directly",
    "QcUsbFnSsFilter8480_WHQL": "Unused SC8480XP filter: targets Glymur URS\\QCOM0F8B..0FED; NP05J URS0 uses inbox usbfn directly",
    "BIOS_Update": "HP OEM Laptop BIOS Firmware Update capsule (not applicable to nubia NP05J)",
    "ETD44.2.2.1_WHQL": "Hardware absent: Elan laptop trackpad (NP05J uses Synaptics TCM SPI touch -> custom SynapticsTcmSpi)",
    "QcUsb4Bus8480_WHQL": "Hardware absent: SM8750 NP05J has USB 3.2 Gen 2 + DP 1.4 Alt-Mode (no USB4/Thunderbolt Host Router)",
    "QcUsb4Filter8480_WHQL": "Hardware absent: USB4 filter driver (no USB4 router on SM8750)",
    "qcwwanpowerdown_WHQL": "Hardware absent: Cellular WWAN 5G modem absent on Wi-Fi-only NP05J tablet",
    "qSarMgr8480_WHQL": "Hardware absent: Cellular/Laptop SAR manager",
    "qsarconfig8480_WHQL": "Hardware absent: HP Laptop SAR config",
    "qcsubsys_ext_oob8480_WHQL": "Hardware absent: Out-of-Band Modem/Enterprise subsystem absent on SM8750",
    "qcOobWindowsService8480_WHQL": "Hardware absent: Out-of-Band Windows service",
    "HP_OBU_Camera_MEP_Ext_3.0.7.0_WHQL": "HP OEM Windows Studio Effects camera extension (requires HP MIPI-CSI camera graph)",
    "MEP_Extension_QC8480_v3.0.7.0_WHQL": "HP OEM Media Engine Platform camera/audio extension",
    "MEP_QC8480_Audio_v3.0.7.0_WHQL": "HP OEM MEP audio extension",
    "MEP_QC8480_Camera_v3.0.7.0_WHQL": "HP OEM MEP camera extension",
    "qcHumanPresenceSensor8480_WHQL": "Hardware absent: Laptop ToF/HPS camera human presence sensor",
    "QcMptfDevice8480_WHQL": "HP Laptop Dynamic Thermal Framework (NP05J uses custom Np05jThermalPerf for EPSS/TSENS/Fan)",
    "qcqstfconfig8480": "HP Laptop thermal/fan policy config (replaced by Np05jThermalPerf)",
    "qcDCF8480_WHQL": "Hardware absent: HP Laptop Display Control Framework",
    "ppte.wd8480": "HP Laptop Platform Power/Thermal Telemetry extension (tied to qcpep8480)",
    "qcconnectionsecurity8480_WHQL": "HP Laptop WWAN/WLAN Enterprise connection security policy",
    "qcqdss8480_WHQL": "EL2-TRAPPED DEBUG: CoreSight QDSS trace hardware locked by Gunyah EL2",
    "qcrdbg8480_WHQL": "EL2-TRAPPED DEBUG: Remote subsystem debug trap",
    "qcsbod8480": "EL2-TRAPPED DEBUG: System bus on-demand debug monitor",
}


def read_inf_text(path: Path) -> tuple[str, str]:
    raw = path.read_bytes()
    if raw[:2] == b"\xff\xfe":
        return raw.decode("utf-16-le"), "utf-16-le"
    if raw[:3] == b"\xef\xbb\xbf":
        return raw.decode("utf-8-sig"), "utf-8-sig"
    return raw.decode("utf-8", errors="ignore"), "utf-8"


def write_inf_text(path: Path, text: str, encoding: str) -> None:
    if encoding == "utf-16-le":
        if not text.startswith("\ufeff"):
            text = "\ufeff" + text
        path.write_bytes(text.encode("utf-16-le"))
    elif encoding == "utf-8-sig":
        path.write_bytes(text.encode("utf-8-sig"))
    else:
        path.write_bytes(text.encode("utf-8"))


def copy_file_clean(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists():
        dst.unlink()
    shutil.copy2(src, dst)


def copy_driver_dir(src_name: str, dst_parent: Path) -> Path:
    src = SP171771_DRV / src_name
    if not src.exists():
        raise FileNotFoundError(f"Missing SC8480XP package: {src}")
    dst = dst_parent / src_name
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst)
    return dst


def strip_authenticode_and_fix_checksum(buf: bytearray) -> int:
    pe = pefile.PE(data=bytes(buf), fast_load=True)
    sec_entry = pe.OPTIONAL_HEADER.DATA_DIRECTORY[
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
    ]
    if sec_entry.VirtualAddress and sec_entry.Size:
        cert_off = sec_entry.VirtualAddress
        if cert_off + sec_entry.Size == len(buf):
            del buf[cert_off:]
        pe_off = struct.unpack_from("<I", buf, 0x3C)[0]
        opt_off = pe_off + 24
        magic = struct.unpack_from("<H", buf, opt_off)[0]
        dd_off = opt_off + (112 if magic == 0x20B else 96)
        struct.pack_into("<II", buf, dd_off + 4 * 8, 0, 0)

    pe2 = pefile.PE(data=bytes(buf), fast_load=True)
    cksum = pe2.generate_checksum()
    pe_off = struct.unpack_from("<I", buf, 0x3C)[0]
    struct.pack_into("<I", buf, pe_off + 24 + 64, cksum)
    pe3 = pefile.PE(data=bytes(buf), fast_load=True)
    assert pe3.verify_checksum(), "Recalculated PE CheckSum failed verification!"
    return cksum


def sign_pe_with_leaf(pe_path: Path, desc: str) -> None:
    assert CA_CRT.exists() and LEAF_CRT.exists() and LEAF_KEY.exists() and LEAF_CHAIN.exists()
    buf = bytearray(pe_path.read_bytes())
    strip_authenticode_and_fix_checksum(buf)
    with tempfile.TemporaryDirectory() as td:
        tmp_unsigned = Path(td) / "unsigned.bin"
        tmp_unsigned.write_bytes(buf)
        if pe_path.exists():
            pe_path.unlink()
        subprocess.run(
            [
                "osslsigncode", "sign",
                "-certs", str(LEAF_CHAIN),
                "-key", str(LEAF_KEY),
                "-h", "sha256",
                "-st", "1704067200",
                "-n", desc,
                "-in", str(tmp_unsigned),
                "-out", str(pe_path),
            ],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            ["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(pe_path)],
            check=True,
            capture_output=True,
        )
    pe_final = pefile.PE(str(pe_path), fast_load=True)
    assert pe_final.verify_checksum(), f"Final PE CheckSum verification failed for {pe_path}"
    pe_final.close()


def rebuild_signed_catalogs_for_pkg(pkg_dir: Path) -> list[str]:
    """Regenerate authentic Leaf-signed Microsoft CatalogVersion 2.0 .cat for every INF in a modified package."""
    # Remove any old/stale WHQL .cat files first
    for old_cat in sorted(pkg_dir.glob("*.cat")):
        old_cat.unlink()

    built_cats = []
    # Collect all non-cat, non-crt files in package (including subdirs if flat referenced)
    pkg_files = [
        p for p in sorted(pkg_dir.iterdir())
        if p.is_file() and not p.name.lower().endswith((".cat", ".crt", ".c", ".h", ".def"))
    ]
    cat_entries = [(p.name, str(p), False) for p in pkg_files]

    for inf in sorted(pkg_dir.glob("*.inf")):
        txt, enc = read_inf_text(inf)
        m = re.search(r"(?im)^[ \t]*CatalogFile(?:\.NT\w*)?[ \t]*=[ \t]*([^\s;,\r\n]+)", txt)
        if m:
            cat_name = m.group(1).strip()
        else:
            cat_name = inf.stem + ".cat"
            # Add CatalogFile= right under [Version]
            txt = re.sub(
                r"(?im)^(\[Version\][ \t]*\r?\n)",
                rf"\g<1>CatalogFile = {cat_name}\r\n",
                txt,
                count=1,
            )
            write_inf_text(inf, txt, enc)
            # Refresh inf entry
            cat_entries = [(p.name, str(p), False) for p in pkg_files]

        # Extract Hardware IDs from INF for authentic MS Catalog HWID attributes
        hwids = sorted(
            {
                h.lower()
                for h in re.findall(
                    r"(?:ACPI|PCI|ADSP|ADCM|AUCD|QCASD|SWC|USB|BTH|SOUNDWIRE)\\[A-Za-z0-9_&]+",
                    txt,
                    re.I,
                )
            }
        )
        if not hwids:
            hwids = [f"acpi\\{inf.stem.lower()}"]

        cat_path = pkg_dir / cat_name
        build_cat_v2.build_signed_cat_v2(
            cat_entries,
            hwids[:16],
            str(cat_path),
            str(LEAF_CRT),
            str(LEAF_KEY),
            str(CA_CRT),
        )
        # Verify at least one .sys or .inf via osslsigncode -catalog if .sys exists
        sys_files = [p for p in pkg_files if p.suffix.lower() == ".sys"]
        if sys_files:
            subprocess.run(
                [
                    "osslsigncode", "verify",
                    "-CAfile", str(CA_CRT),
                    "-catalog", str(cat_path),
                    "-in", str(sys_files[0]),
                ],
                check=True,
                capture_output=True,
            )
        built_cats.append(f"{cat_name} ({cat_path.stat().st_size} B, {len(cat_entries)} files)")
    return built_cats


def patch_and_sign_sys(src_sys: Path, dst_sys: Path, drv_spec: dict) -> dict:
    """Fail-closed ARM64 .sys binary patcher + Capstone verifier + Leaf-signed SHA-256."""
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    buf = bytearray(src_sys.read_bytes())
    orig_sha = hashlib.sha256(buf).hexdigest()

    str_records = []
    for old_s, new_s in drv_spec.get("string_redirects", []):
        assert len(old_s) == len(new_s), f"Length mismatch: {old_s} vs {new_s}"
        for enc in ("ascii", "utf-16-le"):
            ob = old_s.encode(enc)
            nb = new_s.encode(enc)
            pos = 0
            count = 0
            while True:
                idx = buf.find(ob, pos)
                if idx == -1:
                    break
                buf[idx : idx + len(nb)] = nb
                count += 1
                pos = idx + len(nb)
            if count:
                str_records.append({"encoding": enc, "from": old_s, "to": new_s, "count": count})

    word_records = []
    for p in drv_spec.get("word_patches", []):
        off = int(p["file_off"], 16)
        rva = int(p["rva"], 16)
        exp = int(p["expect_word"], 16)
        new = int(p["new_word"], 16)
        got = struct.unpack_from("<I", buf, off)[0]
        if got != exp:
            raise RuntimeError(
                f"Fail-closed mismatch in {src_sys.name} @ {off:#x}: "
                f"got {got:#010x}, expected {exp:#010x}"
            )
        orig_ins = next(md.disasm(struct.pack("<I", got), rva))
        new_ins = next(md.disasm(struct.pack("<I", new), rva))
        struct.pack_into("<I", buf, off, new)
        word_records.append(
            {
                "rva": f"{rva:#x}",
                "file_off": f"{off:#x}",
                "orig_word": f"{got:#010x}",
                "new_word": f"{new:#010x}",
                "orig_asm": f"{orig_ins.mnemonic} {orig_ins.op_str}".strip(),
                "new_asm": f"{new_ins.mnemonic} {new_ins.op_str}".strip(),
                "desc": p.get("desc", ""),
            }
        )

    dst_sys.parent.mkdir(parents=True, exist_ok=True)
    dst_sys.write_bytes(buf)
    sign_pe_with_leaf(dst_sys, f"NP05J SM8750 EL1 Ported {dst_sys.name}")

    final_bytes = dst_sys.read_bytes()
    pe_final = pefile.PE(data=final_bytes, fast_load=True)
    for rec in word_records:
        off = int(rec["file_off"], 16)
        assert struct.unpack_from("<I", final_bytes, off)[0] == int(rec["new_word"], 16)

    return {
        "driver": dst_sys.name,
        "output_path": str(dst_sys.relative_to(OUT)),
        "orig_sha256": orig_sha,
        "patched_sha256": hashlib.sha256(final_bytes).hexdigest(),
        "pe_checksum": f"{pe_final.OPTIONAL_HEADER.CheckSum:#010x}",
        "osslsigncode_verified": True,
        "string_redirects": str_records,
        "word_patches": word_records,
    }


# =============================================================================
# SM8750 INF, Binary & Firmware Adaptation Functions
# =============================================================================
def adapt_qcuart_inf(pkg_dir: Path) -> list[str]:
    inf = pkg_dir / "qcuart8480.inf"
    txt, enc = read_inf_text(inf)
    old = 'HKR,Instance\\15,"EnableDma",%REG_DWORD%, 0x1'
    new = 'HKR,Instance\\15,"EnableDma",%REG_DWORD%, 0x0'
    assert old in txt, "Expected Instance\\15 EnableDma=0x1 in qcuart8480.inf"
    txt = txt.replace(old, new)
    # Also ensure Instance\0 and Instance\10 (absent in stock INF) explicitly disable GPI DMA on EL1
    marker = 'HKR,Instance\\1,"EnableDma",%REG_DWORD%, 0x0'
    if 'HKR,Instance\\0,"EnableDma"' not in txt and marker in txt:
        txt = txt.replace(marker, 'HKR,Instance\\0,"EnableDma",%REG_DWORD%, 0x0\r\n' + marker, 1)
    marker9 = 'HKR,Instance\\9,"EnableDma",%REG_DWORD%, 0x0'
    if 'HKR,Instance\\10,"EnableDma"' not in txt and marker9 in txt:
        txt = txt.replace(marker9, marker9 + '\r\nHKR,Instance\\10,"EnableDma",%REG_DWORD%, 0x0', 1)
    write_inf_text(inf, txt, enc)
    return ["Instance\\0,10,15 EnableDma -> 0x0 (all 25 GENI UART instances 0..24 PIO-safe on EL1)"]


def adapt_qcgpio_inf(pkg_dir: Path) -> list[str]:
    inf = pkg_dir / "qcgpio8480.inf"
    txt, enc = read_inf_text(inf)
    old = "HKR ,Parameters, SupportLegacyPDC, 0x00010001, 0x1"
    new = "HKR ,Parameters, SupportLegacyPDC, 0x00010001, 0x0"
    assert old in txt, "Expected SupportLegacyPDC=0x1 in qcgpio8480.inf"
    txt = txt.replace(old, new, 1)
    write_inf_text(inf, txt, enc)
    return ["SupportLegacyPDC: 0x1 -> 0x0 (prevents EL2-locked PDC 0x0B210010/0x0B220000 access)"]


def downgrade_start_type_to_demand(pkg_dir: Path) -> list[str]:
    changes = []
    for inf in sorted(pkg_dir.glob("*.inf")):
        txt, enc = read_inf_text(inf)
        new_txt, n = re.subn(
            r"(?im)^([ \t]*StartType[ \t]*=[ \t]*)(%SERVICE_(?:BOOT|SYSTEM)_START%|[01])([ \t]*(?:;[^\r\n]*)?)(\r?)$",
            r"\g<1>3 ; SERVICE_DEMAND_START (EL1 stage-safe PnP)\g<4>",
            txt,
        )
        assert n > 0, f"Expected BOOT/SYSTEM StartType in {inf.name}"
        write_inf_text(inf, new_txt, enc)
        changes.append(f"{inf.name}: StartType BOOT/SYSTEM -> DEMAND_START (3) ({n} service(s))")
    return changes


def adapt_qcpmicglink_adsp(pkg_dir: Path) -> list[str]:
    """Copy patchkit-verified qcpmicglink8480.sys (ADSP ChargerPD + UCSI >=4B fix) and bump DriverVer."""
    built = ROOT / "out" / "patchkit_built" / "qcpmicglink8480.sys"
    assert built.is_file(), f"Missing patchkit output {built}; run np05j_patchkit.py --apply-all first!"
    copy_file_clean(built, pkg_dir / "qcpmicglink8480.sys")
    # Bump DriverVer slightly so patched package outranks stock
    inf = pkg_dir / "qcpmicglink8480.inf"
    txt, enc = read_inf_text(inf)
    txt, n = re.subn(
        r"(?im)^(DriverVer\s*=\s*).*$",
        r"\g<1>04/01/2026,685.13804.20.1",
        txt,
        count=1,
    )
    assert n == 1, "Failed to bump DriverVer in qcpmicglink8480.inf"
    write_inf_text(inf, txt, enc)
    return [
        "Staged np05j_patchkit qcpmicglink8480.sys (soccp->lpass + PMIC_RTR/LOGS_ADSP_APPS + UCSI >=4B fix @ 0x5d88)"
    ]


def adapt_wlan_col_peach(pkg_dir: Path) -> list[str]:
    """Adapt qcwlancol8480 (patchkit-patched 0x110E Peach driver!) for production NP05J WCN7861 Peach Wi-Fi 7 on EL1."""
    built = ROOT / "out" / "patchkit_built" / "qcwlancol8480.sys"
    assert built.is_file(), f"Missing patchkit output {built}"
    copy_file_clean(built, pkg_dir / "qcwlancol8480.sys")

    peach = FW_MODEM / "peach"
    changes = []
    # Remove duplicate *_1.* backup copies (prevents duplicate DISM DriverStore INFs for PCI\VEN_17CB&DEV_110E!)
    for dup in list(pkg_dir.glob("*_1.*")):
        dup.unlink()
    # Swap authentic NP05J Peach WCN7861 firmwares (matching exact qcwlancol8480.inf filenames!)
    fw_map = [
        (peach / "amss20.bin", "wlanfw.bin"),
        (peach / "phy_ucode20.elf", "phy_ucode.elf"),
        (peach / "aux_ucode20.elf", "aux_ucode.elf"),
        (peach / "bdwlan.elf", "bdwlan.elf"),
        (peach / "bdwlan.elf", "bdwlan_qcc2072_1p0_ncm820A.elf"),
        (peach / "regdb.bin", "regdb.bin"),
        (peach / "Data20.msc", "Data.msc"),
    ]
    for src, dst_name in fw_map:
        copy_file_clean(src, pkg_dir / dst_name)

    # Stage ALL 63 authentic NP05J Peach board-data files (bdwlan.elf + bdwlan.e01..e40)
    extra_bd_names: list[str] = []
    bd_cnt = 0
    for src_bd in sorted(peach.glob("bdwlan.*")):
        dst_name = src_bd.name
        existed = (pkg_dir / dst_name).exists()
        copy_file_clean(src_bd, pkg_dir / dst_name)
        bd_cnt += 1
        if not existed and dst_name != "bdwlan.elf":
            extra_bd_names.append(dst_name)
    # Ensure stock bdwlan.e08 (absent in peach) maps cleanly to peach bdwlan.elf
    if (pkg_dir / "bdwlan.e08").exists():
        copy_file_clean(peach / "bdwlan.elf", pkg_dir / "bdwlan.e08")

    # Patch single clean qcwlancol8480.inf for NP05J SM8750 EL1 production Wi-Fi 7
    inf = pkg_dir / "qcwlancol8480.inf"
    txt, enc = read_inf_text(inf)
    anchor = "%QcWlan.DeviceDesc.2072%        = QcWlan_QCC2072.ndi,        \t       PCI\\VEN_17CB&DEV_1112&SUBSYS_111017CB&REV_01"
    assert anchor in txt, "Missing anchor in qcwlancol8480.inf"
    np05j_lines = (
        "%QcWlan.DeviceDesc.NP05J%       = QcWlan_QCC2072.ndi,                  PCI\\VEN_17CB&DEV_110E&REV_01\r\n"
        "%QcWlan.DeviceDesc.NP05J%       = QcWlan_QCC2072.ndi,                  PCI\\VEN_17CB&DEV_110E\r\n"
        + anchor
    )
    txt = txt.replace(anchor, np05j_lines, 1)
    # Register all extra bdwlan.e* files in CopyFiles & SourceDisksFiles so Windows deploys all 63
    if extra_bd_names:
        copy_extra = "".join(f"{fn},,,2\r\n" for fn in extra_bd_names)
        src_extra = "".join(f"{fn:<36}= 1,,\r\n" for fn in extra_bd_names)
        assert "bdwlan.e18,,,2\r\n" in txt, "Missing bdwlan.e18 CopyFiles anchor"
        txt = txt.replace("bdwlan.e18,,,2\r\n", "bdwlan.e18,,,2\r\n" + copy_extra, 1)
        m_src = re.search(r"(?im)^bdwlan\.e18[ \t]*=[ \t]*1,,[ \t]*\r?\n", txt)
        assert m_src, "Missing bdwlan.e18 SourceDisksFiles anchor"
        txt = txt[: m_src.end()] + src_extra + txt[m_src.end() :]
    # EL1 non-IOMMU DMA safety: DmaRemappingCompatible = 0 (apps_smmu is not exposed on EL1)
    assert "DmaRemappingCompatible,0x00010001,1" in txt
    txt = txt.replace("DmaRemappingCompatible,0x00010001,1", "DmaRemappingCompatible,0x00010001,0", 1)
    # Disable PciASPMOptIn / PciD3ColdSupported on QcWlan_QCC2072.ndi.NTARM64.HW (prevents unrecoverable D3Cold drop without PEP _PR3)
    hw_old = (
        "[QcWlan_QCC2072.ndi.NTARM64.HW]\r\n"
        "AddReg  = MSI.reg, WDF.reg, DIOSD.reg\r\n"
        "Include = machine.inf\r\n"
        "Needs   = PciASPMOptIn.HW, PciD3ColdSupported.HW"
    )
    hw_new = (
        "[QcWlan_QCC2072.ndi.NTARM64.HW]\r\n"
        "AddReg  = MSI.reg, WDF.reg, DIOSD.reg\r\n"
        "; SM8750 EL1: keep WCN7861 in D0 (no PEP _PR3 D3Cold / ASPM L1.2 link drop)"
    )
    assert hw_old in txt, "Missing QcWlan_QCC2072.ndi.NTARM64.HW block"
    txt = txt.replace(hw_old, hw_new, 1)
    assert "[Strings]" in txt
    txt = txt.replace(
        "[Strings]\r\n",
        '[Strings]\r\nQcWlan.DeviceDesc.NP05J = "Qualcomm FastConnect 7900 / WCN7861 Wi-Fi 7 (NP05J Peach)"\r\n',
        1,
    )
    write_inf_text(inf, txt, enc)
    changes.append(
        f"Patched qcwlancol8480.sys (0x25/0x2a Peach HAL) + PCI\\VEN_17CB&DEV_110E + DmaRemappingCompatible=0 + D3Cold/ASPM off + amss20/phy/aux/Data20/regdb + ALL {bd_cnt} bdwlan.* blobs"
    )
    return changes


def adapt_wlan_col_ext(pkg_dir: Path) -> list[str]:
    inf = pkg_dir / "qcwlancol_ext8480.inf"
    txt, enc = read_inf_text(inf)
    old = "%THERMAL_Device_WLAN_WLTM.DeviceDesc% = THERMAL_Device_WLAN_WLTM, ACPI\\VEN_QCOM&DEV_0FC7&SUBSYS_CRD08480"
    assert old in txt
    txt = txt.replace(
        old,
        "%THERMAL_Device_WLAN_WLTM.DeviceDesc% = THERMAL_Device_WLAN_WLTM, ACPI\\VEN_QCOM&DEV_0FC7&SUBSYS_NUBI8750\r\n"
        + old,
        1,
    )
    write_inf_text(inf, txt, enc)
    return ["Added ACPI\\VEN_QCOM&DEV_0FC7&SUBSYS_NUBI8750 to qcwlancol_ext8480.inf"]


def adapt_bt_fw(pkg_dir: Path) -> list[str]:
    """Stage patchkit-patched qcbluetooth8480.sys (Product_ID->0x20) + clnbtfw20.tlv/clnbtnv20.bin + 3 Mbps + RadioGPIOControled=0."""
    built = ROOT / "out" / "patchkit_built" / "qcbluetooth8480.sys"
    assert built.is_file(), f"Missing patchkit output {built}"
    copy_file_clean(built, pkg_dir / "qcbluetooth8480.sys")

    # Map authentic NP05J WCN7861 Peach BT firmware to Cologne v2.0 (clnbtfw20.tlv / clnbtnv20.bin) + v1.0/HMT aliases
    copy_file_clean(FW_BT / "brhbtfw20.tlv", pkg_dir / "clnbtfw20.tlv")
    copy_file_clean(FW_BT / "brhbtnv20.bin", pkg_dir / "clnbtnv20.bin")
    copy_file_clean(FW_BT / "brhbtfw20.tlv", pkg_dir / "clnbtfw10.tlv")
    copy_file_clean(FW_BT / "brhbtnv20.bin", pkg_dir / "clnbtnv10.bin")
    copy_file_clean(FW_BT / "brhbtfw20.tlv", pkg_dir / "hmtbtfw20.tlv")
    copy_file_clean(FW_BT / "brhbtnv20.bin", pkg_dir / "hmtnv20.bin")
    for fn in ("brhbtfw20.tlv", "brhbtfw10.tlv", "brhbtnv20.bin", "brhbtnv10.bin", "brhperifw20.tlv", "brhperinv20.bin"):
        if (FW_BT / fn).exists():
            copy_file_clean(FW_BT / fn, pkg_dir / fn)

    inf = pkg_dir / "qcbluetooth8480.inf"
    txt, enc = read_inf_text(inf)
    old = "%UartBtAPQ8480% = QCABTUART, ACPI\\VEN_QCOM&DEV_0F6B&SUBSYS_CRD08480"
    assert old in txt
    txt = txt.replace(
        old,
        "%UartBtAPQ8480% = QCABTUART, ACPI\\VEN_QCOM&DEV_0F6B&SUBSYS_NUBI8750\r\n"
        "%UartBtAPQ8480% = QCABTUART, ACPI\\QCOM0F6B\r\n" + old,
        1,
    )
    # Register clnbtfw20.tlv & clnbtnv20.bin in SourceDisksFiles & CopyFiles
    assert "clnbtfw10.tlv = 1,\r\n" in txt
    txt = txt.replace("clnbtfw10.tlv = 1,\r\n", "clnbtfw10.tlv = 1,\r\nclnbtfw20.tlv = 1,\r\nclnbtnv20.bin = 1,\r\n", 1)
    assert "\r\nclnbtfw10.tlv\r\n" in txt
    txt = txt.replace("\r\nclnbtfw10.tlv\r\n", "\r\nclnbtfw10.tlv\r\nclnbtfw20.tlv\r\nclnbtnv20.bin\r\n", 1)
    # 3 Mbps avoids qcuart8480.sys 51.2 MHz clock bug on 3.2 Mbps; BT_EN is held HIGH by Np05jPcie0Dxe (no GPIO27 clash)
    assert "HKR,Parameters,BaudRate,0x10001,3200000" in txt
    txt = txt.replace("HKR,Parameters,BaudRate,0x10001,3200000", "HKR,Parameters,BaudRate,0x10001,3000000", 1)
    assert "HKR,Parameters,RadioGPIOControled,0x10001,1" in txt
    txt = txt.replace("HKR,Parameters,RadioGPIOControled,0x10001,1", "HKR,Parameters,RadioGPIOControled,0x10001,0", 1)
    write_inf_text(inf, txt, enc)
    return [
        "Patched qcbluetooth8480.sys (Product_ID->0x20) + clnbtfw20.tlv/clnbtnv20.bin + BaudRate=3000000 + RadioGPIOControled=0 + SUBSYS_NUBI8750"
    ]


def adapt_bt_swiftpair(pkg_dir: Path) -> list[str]:
    inf = pkg_dir / "qcbluetooth_swiftpair_ext8480.inf"
    txt, enc = read_inf_text(inf)
    old = "%MSM8480_BT_SWIFT_PAIR_ENABLE_Ext1% = QCABTNVMEXT, ACPI\\VEN_QCOM&DEV_0F6B&SUBSYS_MTP08480"
    assert old in txt
    txt = txt.replace(
        old,
        "%MSM8480_BT_SWIFT_PAIR_ENABLE_Ext1% = QCABTNVMEXT, ACPI\\VEN_QCOM&DEV_0F6B&SUBSYS_NUBI8750\r\n" + old,
        1,
    )
    write_inf_text(inf, txt, enc)
    return ["Added ACPI\\VEN_QCOM&DEV_0F6B&SUBSYS_NUBI8750 to qcbluetooth_swiftpair_ext8480.inf"]


def adapt_qcpil_ext_inf(pkg_dir: Path) -> list[str]:
    inf = pkg_dir / "qcpilEXT8480.inf"
    txt, enc = read_inf_text(inf)
    changes = []

    def must_sub(old: str, new: str, label: str):
        nonlocal txt
        assert old in txt, f"Expected {old!r} in qcpilEXT8480.inf"
        txt = txt.replace(old, new, 1)
        changes.append(label)

    must_sub(
        "%PIL.DeviceDesc%=PIL_Device_Ext, ACPI\\VEN_QCOM&DEV_0FFB&SUBSYS_CRD08480",
        "%PIL.DeviceDesc%=PIL_Device_Ext, ACPI\\VEN_QCOM&DEV_0FFB&SUBSYS_NUBI8750\r\n"
        "%PIL.DeviceDesc%=PIL_Device_Ext, ACPI\\VEN_QCOM&DEV_0FFB&SUBSYS_CRD08480",
        "Added SUBSYS_NUBI8750",
    )
    must_sub(
        "HKR,PilConfig,HypProtectionEnabled,%REG_DWORD%,1",
        "HKR,PilConfig,HypProtectionEnabled,%REG_DWORD%,0",
        "HypProtectionEnabled=0 (EL1)",
    )
    must_sub(
        "HKR,PGCM,BaseAddress,%REG_DWORD%,0x87170000",
        "HKR,PGCM,BaseAddress,%REG_DWORD%,0x9B080000",
        "PGCM=0x9B080000",
    )
    must_sub(
        "HKR,PGCM,Size,%REG_DWORD%,0x0CD90000",
        "HKR,PGCM,Size,%REG_DWORD%,0x07800000",
        "PGCM Size=0x07800000",
    )
    must_sub(
        "HKR ,SubsystemLoad\\GFXSUC,MemoryReservation,%REG_DWORD%,0x00002000",
        "HKR ,SubsystemLoad\\GFXSUC,MemoryAddress,%REG_DWORD%,0x9B09A000\r\n"
        "HKR ,SubsystemLoad\\GFXSUC,MemoryReservation,%REG_DWORD%,0x00002000",
        "GFXSUC=0x9B09A000",
    )
    must_sub(
        "HKR ,SubsystemLoad\\VENUS,MemoryReservation,%REG_DWORD%,0x00C00000",
        "HKR ,SubsystemLoad\\VENUS,MemoryAddress,%REG_DWORD%,0x9C300000\r\n"
        "HKR ,SubsystemLoad\\VENUS,MemoryReservation,%REG_DWORD%,0x00800000",
        "VENUS=0x9C300000",
    )
    must_sub(
        "HKR ,SubsystemLoad\\EVA,MemoryReservation,%REG_DWORD%,0x00700000",
        "HKR ,SubsystemLoad\\EVA,MemoryAddress,%REG_DWORD%,0x9CB00000\r\n"
        "HKR ,SubsystemLoad\\EVA,MemoryReservation,%REG_DWORD%,0x00700000",
        "EVA=0x9CB00000",
    )
    must_sub(
        "HKR ,SubsystemLoad\\CAMERA,MemoryReservation,%REG_DWORD%,0x00800000",
        "HKR ,SubsystemLoad\\CAMERA,MemoryAddress,%REG_DWORD%,0x9B300000\r\n"
        "HKR ,SubsystemLoad\\CAMERA,MemoryReservation,%REG_DWORD%,0x00800000",
        "CAMERA=0x9B300000",
    )
    must_sub(
        "HKR ,SubsystemLoad\\CDSP,MemoryReservation,%REG_DWORD%,0x4000000",
        "HKR ,SubsystemLoad\\CDSP,MemoryAddress,%REG_DWORD%,0x9D200000\r\n"
        "HKR ,SubsystemLoad\\CDSP,MemoryReservation,%REG_DWORD%,0x01900000",
        "CDSP=0x9D200000",
    )
    must_sub(
        "HKR ,SubsystemLoad\\CDSP_DTB,MemoryReservation,%REG_DWORD%,0x80000",
        "HKR ,SubsystemLoad\\CDSP_DTB,MemoryAddress,%REG_DWORD%,0x9EB00000\r\n"
        "HKR ,SubsystemLoad\\CDSP_DTB,MemoryReservation,%REG_DWORD%,0x00080000",
        "CDSP_DTB=0x9EB00000",
    )
    write_inf_text(inf, txt, enc)
    return changes


def adapt_subsys_adsp(pkg_dir: Path) -> list[str]:
    inf = pkg_dir / "qcsubsys_ext_adsp8480.inf"
    txt, enc = read_inf_text(inf)
    changes = []
    for old, new, lbl in [
        (
            "%ADSP.DeviceDesc%=SUBSYS_Device_ADSP_ext, ACPI\\VEN_QCOM&DEV_0F1B&SUBSYS_CRD08480",
            "%ADSP.DeviceDesc%=SUBSYS_Device_ADSP_ext, ACPI\\VEN_QCOM&DEV_0F1B&SUBSYS_NUBI8750\r\n"
            "%ADSP.DeviceDesc%=SUBSYS_Device_ADSP_ext, ACPI\\VEN_QCOM&DEV_0F1B&SUBSYS_CRD08480",
            "SUBSYS_NUBI8750 ADSP",
        ),
        (
            "%PIL.DeviceDesc%=PIL_Device_Ext, ACPI\\VEN_QCOM&DEV_0FFB&SUBSYS_CRD08480",
            "%PIL.DeviceDesc%=PIL_Device_Ext, ACPI\\VEN_QCOM&DEV_0FFB&SUBSYS_NUBI8750\r\n"
            "%PIL.DeviceDesc%=PIL_Device_Ext, ACPI\\VEN_QCOM&DEV_0FFB&SUBSYS_CRD08480",
            "SUBSYS_NUBI8750 PIL",
        ),
        (
            "%PDSR.DeviceDesc%=PDSR_Device_JSN_EXT,ACPI\\VEN_QCOM&DEV_0FFA&SUBSYS_CRD08480",
            "%PDSR.DeviceDesc%=PDSR_Device_JSN_EXT,ACPI\\VEN_QCOM&DEV_0FFA&SUBSYS_NUBI8750\r\n"
            "%PDSR.DeviceDesc%=PDSR_Device_JSN_EXT,ACPI\\VEN_QCOM&DEV_0FFA&SUBSYS_CRD08480",
            "SUBSYS_NUBI8750 PDSR",
        ),
        (
            "HKR ,SubsystemLoad\\ADSP,MemoryReservation,%REG_DWORD%,0x3A00000",
            "HKR ,SubsystemLoad\\ADSP,MemoryAddress,%REG_DWORD%,0x9EE00000\r\n"
            "HKR ,SubsystemLoad\\ADSP,MemoryReservation,%REG_DWORD%,0x3A80000",
            "ADSP=0x9EE00000/0x3A80000",
        ),
        (
            "HKR ,SubsystemLoad\\ADSP_DTB,MemoryReservation,%REG_DWORD%,0x36000",
            "HKR ,SubsystemLoad\\ADSP_DTB,MemoryAddress,%REG_DWORD%,0x9ED80000\r\n"
            "HKR ,SubsystemLoad\\ADSP_DTB,MemoryReservation,%REG_DWORD%,0x80000",
            "ADSP_DTB=0x9ED80000/0x80000",
        ),
    ]:
        assert old in txt, f"Missing {old}"
        txt = txt.replace(old, new, 1)
        changes.append(lbl)
    # Exact 2-scope UEFI live-handoff keys for SM8750 ADSP (Device Software + Hardware .NT.HW)
    adsp_sw_anchor = 'HKR,ADSP,"SHUT",%REG_DWORD%,0x1'
    assert adsp_sw_anchor in txt, "Missing ADSP SHUT anchor"
    txt = txt.replace(
        adsp_sw_anchor,
        adsp_sw_anchor + '\r\n'
        'HKR,ADSP,"SubsysUefiLoadedImageAction",%REG_DWORD%,0x1\r\n'
        'HKR,ADSP,"UefiLoadedSubsysDetectionConfig",%REG_DWORD%,0x0',
        1,
    )
    adsp_hw_anchor = "[SUBSYSReg_common]\r\n"
    assert adsp_hw_anchor in txt, "Missing [SUBSYSReg_common] in qcsubsys_ext_adsp8480.inf"
    txt = txt.replace(
        adsp_hw_anchor,
        adsp_hw_anchor
        + 'HKR,LiveHandoff\\ADSP,"UefiLoadedImageTZProcID",%REG_DWORD%,0x1\r\n'
        + 'HKR,LiveHandoff\\ADSP_DTB,"UefiLoadedImageTZProcID",%REG_DWORD%,0x24\r\n',
        1,
    )
    changes.append("2-scope UEFI LiveHandoff (ADSP=0x1, ADSP_DTB=0x24)")
    write_inf_text(inf, txt, enc)
    copy_file_clean(FW_SQUASHED / "qcadsp8480.mbn", pkg_dir / "qcadsp8480.mbn")
    copy_file_clean(FW_SQUASHED / "adsp_dtbs.elf", pkg_dir / "adsp_dtbs.elf")
    for jsn in ("adspr.jsn", "adsps.jsn", "adspua.jsn", "battmgr.jsn"):
        if (FW_MODEM / jsn).exists():
            copy_file_clean(FW_MODEM / jsn, pkg_dir / jsn)
    # Replace all matching ADSP\ Hexagon binaries IN-PLACE with authentic NP05J SM8750 V79 binaries
    # (keeps Windows-only audio/Fluence modules intact so every INF SourceDisksFiles entry stays valid!)
    adsp_live = pkg_dir / "ADSP"
    replaced_live = 0
    if adsp_live.is_dir():
        for f in sorted((FW_DSP / "adsp").glob("*")):
            if f.is_file() and (adsp_live / f.name).exists():
                copy_file_clean(f, adsp_live / f.name)
                replaced_live += 1
    dsp_out = pkg_dir / "ADSP_NP05J"
    dsp_out.mkdir(exist_ok=True)
    so_cnt = 0
    for f in sorted((FW_DSP / "adsp").glob("*")):
        if f.is_file():
            copy_file_clean(f, dsp_out / f.name)
            so_cnt += 1
    changes.append(
        f"Swapped NP05J qcadsp8480.mbn + adsp_dtbs.elf + 4 JSONs + {replaced_live} in-place ADSP\\ V79 .so ({so_cnt} total)"
    )
    return changes


def adapt_subsys_soccp(pkg_dir: Path) -> list[str]:
    inf = pkg_dir / "qcsubsys_ext_soccp8480.inf"
    txt, enc = read_inf_text(inf)
    for old, new in [
        (
            "%SOCCP.DeviceDesc%=SUBSYS_Device_SOCCP_ext, ACPI\\VEN_QCOM&DEV_1036&SUBSYS_CRD08480",
            "%SOCCP.DeviceDesc%=SUBSYS_Device_SOCCP_ext, ACPI\\VEN_QCOM&DEV_1036&SUBSYS_NUBI8750\r\n"
            "%SOCCP.DeviceDesc%=SUBSYS_Device_SOCCP_ext, ACPI\\VEN_QCOM&DEV_1036&SUBSYS_CRD08480",
        ),
        (
            "%PIL.DeviceDesc%=PIL_Device_Ext, ACPI\\VEN_QCOM&DEV_0FFB&SUBSYS_CRD08480",
            "%PIL.DeviceDesc%=PIL_Device_Ext, ACPI\\VEN_QCOM&DEV_0FFB&SUBSYS_NUBI8750\r\n"
            "%PIL.DeviceDesc%=PIL_Device_Ext, ACPI\\VEN_QCOM&DEV_0FFB&SUBSYS_CRD08480",
        ),
        (
            "%PDSR.DeviceDesc%=PDSR_Device_JSN_EXT, ACPI\\VEN_QCOM&DEV_0FFA&SUBSYS_CRD08480",
            "%PDSR.DeviceDesc%=PDSR_Device_JSN_EXT, ACPI\\VEN_QCOM&DEV_0FFA&SUBSYS_NUBI8750\r\n"
            "%PDSR.DeviceDesc%=PDSR_Device_JSN_EXT, ACPI\\VEN_QCOM&DEV_0FFA&SUBSYS_CRD08480",
        ),
        (
            "HKR ,SubsystemLoad\\SOCCP_BOOT,MemoryAddress,%REG_DWORD%,0x88E00000",
            "HKR ,SubsystemLoad\\SOCCP_BOOT,MemoryAddress,%REG_DWORD%,0x9EC00000",
        ),
    ]:
        assert old in txt
        txt = txt.replace(old, new, 1)
    write_inf_text(inf, txt, enc)
    copy_file_clean(FW_MODEM / "soccp.mbn", pkg_dir / "soccp.mbn")
    return ["SOCCP_BOOT=0x9EC00000 + SUBSYS_NUBI8750 (SOCCP/PIL/PDSR) + NP05J soccp.mbn"]


def adapt_subsys_spss(pkg_dir: Path) -> list[str]:
    inf = pkg_dir / "qcsubsys_ext_spss8480.inf"
    txt, enc = read_inf_text(inf)
    for old, new in [
        (
            "%SPSS.DeviceDesc%=SUBSYS_Device_SPSS_Ext, ACPI\\VEN_QCOM&DEV_0F8D&SUBSYS_CRD08480",
            "%SPSS.DeviceDesc%=SUBSYS_Device_SPSS_Ext, ACPI\\VEN_QCOM&DEV_0F8D&SUBSYS_NUBI8750\r\n"
            "%SPSS.DeviceDesc%=SUBSYS_Device_SPSS_Ext, ACPI\\VEN_QCOM&DEV_0F8D&SUBSYS_CRD08480",
        ),
        (
            "%PIL.DeviceDesc%=PIL_Device_Ext, ACPI\\VEN_QCOM&DEV_0FFB&SUBSYS_CRD08480",
            "%PIL.DeviceDesc%=PIL_Device_Ext, ACPI\\VEN_QCOM&DEV_0FFB&SUBSYS_NUBI8750\r\n"
            "%PIL.DeviceDesc%=PIL_Device_Ext, ACPI\\VEN_QCOM&DEV_0FFB&SUBSYS_CRD08480",
        ),
        (
            "HKR ,SubsystemLoad\\SPSS,MemoryAddress,%REG_DWORD%,0x88A00000",
            "HKR ,SubsystemLoad\\SPSS,MemoryAddress,%REG_DWORD%,0x9B0A0000",
        ),
    ]:
        assert old in txt
        txt = txt.replace(old, new, 1)
    write_inf_text(inf, txt, enc)
    copy_file_clean(FW_MODEM / "spss1p.mbn", pkg_dir / "spss1p.mbn")
    copy_file_clean(FW_MODEM / "spu_service.mbn", pkg_dir / "spu_service.mbn")
    return ["SPSS=0x9B0A0000 + SUBSYS_NUBI8750 + NP05J spss1p.mbn & spu_service.mbn"]


def adapt_subsys_cdsp(pkg_dir: Path) -> list[str]:
    """Harden qcsubsys_ext_cdsp8480 for SM8750 NP05J EL1 + UEFI live-handoff: bind 0FA6 & 0FB8 (NUBI8750) + 2-scope LiveHandoff."""
    inf = pkg_dir / "qcsubsys_ext_cdsp8480.inf"
    txt, enc = read_inf_text(inf)
    for old, new in [
        (
            "%CDSP.DeviceDesc%=SUBSYS_Device_CDSP_ext, ACPI\\VEN_QCOM&DEV_0FA6&SUBSYS_CRD08480",
            "%CDSP.DeviceDesc%=SUBSYS_Device_CDSP_ext, ACPI\\VEN_QCOM&DEV_0FA6&SUBSYS_NUBI8750\r\n"
            "%CDSP.DeviceDesc%=SUBSYS_Device_CDSP_ext, ACPI\\VEN_QCOM&DEV_0FA6&SUBSYS_CRD08480",
        ),
        (
            "%THERMAL_Device_CDSP_CSW.DeviceDesc%=THERMAL_Device_CDSP_CSW, ACPI\\VEN_QCOM&DEV_0FB8&SUBSYS_CRD08480",
            "%THERMAL_Device_CDSP_CSW.DeviceDesc%=THERMAL_Device_CDSP_CSW, ACPI\\VEN_QCOM&DEV_0FB8&SUBSYS_NUBI8750\r\n"
            "%THERMAL_Device_CDSP_CSW.DeviceDesc%=THERMAL_Device_CDSP_CSW, ACPI\\VEN_QCOM&DEV_0FB8&SUBSYS_CRD08480",
        ),
        (
            'HKR,CDSP,"BlockResumeTillSubsystemLoad",%REG_DWORD%,0x1',
            'HKR,CDSP,"BlockResumeTillSubsystemLoad",%REG_DWORD%,0x0',
        ),
        (
            'HKR,CDSP,"SPELColdBootRequired",%REG_DWORD%,0x1',
            'HKR,CDSP,"SPELColdBootRequired",%REG_DWORD%,0x0',
        ),
    ]:
        assert old in txt, f"Missing expected line in qcsubsys_ext_cdsp8480.inf: {old!r}"
        txt = txt.replace(old, new, 1)
    # Exact 2-scope UEFI live-handoff keys for SM8750 CDSP (PAS 0x12 + CDSP_DTB 0x25)
    cdsp_sw_anchor = 'HKR,CDSP,"SHUT",%REG_DWORD%,0x1'
    assert cdsp_sw_anchor in txt
    txt = txt.replace(
        cdsp_sw_anchor,
        cdsp_sw_anchor + '\r\n'
        'HKR,CDSP,"SubsysUefiLoadedImageAction",%REG_DWORD%,0x1\r\n'
        'HKR,CDSP,"UefiLoadedSubsysDetectionConfig",%REG_DWORD%,0x0',
        1,
    )
    cdsp_hw_anchor = "[SUBSYSReg_common]\r\n"
    assert cdsp_hw_anchor in txt
    txt = txt.replace(
        cdsp_hw_anchor,
        cdsp_hw_anchor
        + 'HKR,LiveHandoff\\CDSP,"UefiLoadedImageTZProcID",%REG_DWORD%,0x12\r\n'
        + 'HKR,LiveHandoff\\CDSP_DTB,"UefiLoadedImageTZProcID",%REG_DWORD%,0x25\r\n',
        1,
    )
    write_inf_text(inf, txt, enc)
    return ["Bound 0FA6+0FB8 SUBSYS_NUBI8750 + SPEL=0 + BlockResume=0 + 2-scope UEFI LiveHandoff (CDSP=0x12, CDSP_DTB=0x25)"]


def adapt_acdb_and_dts(pkg_dir: Path) -> list[str]:
    """Bind qcacsp_crd8480 to NP05J ADSP\\QCOM0F22 (NUBI8750/CRD08480) + NP05J QRD/MTP ACDB + authentic DTS configs."""
    qrd_acdb = FW_VENDOR / "acdb_qrd" / "QRD_acdb_cal.acdb"
    qrd_qwsp = FW_VENDOR / "acdb_qrd" / "QRD_workspaceFileXml.qwsp"
    mtp_acdb = FW_VENDOR / "acdb_mtp" / "MTP_acdb_cal.acdb"
    mtp_qwsp = FW_VENDOR / "acdb_mtp" / "MTP_workspaceFileXml.qwsp"
    for i in (1, 2, 3, 4):
        copy_file_clean(qrd_acdb if i <= 2 else mtp_acdb, pkg_dir / f"acdb_cal{i}.acdb")
        copy_file_clean(qrd_qwsp if i <= 2 else mtp_qwsp, pkg_dir / f"workspaceFile{i}.qwsp")

    # Add NP05J HWID bindings to qcacsp_crd8480.inf (previously ONLY had HP SUBSYS_8F47103C!)
    inf = pkg_dir / "qcacsp_crd8480.inf"
    txt, enc = read_inf_text(inf)
    old = "%ACSP.DeviceDesc%= Extension_Device1, ADSP\\VEN_QCOM&DEV_0F22&SUBSYS_8F47103C&REV_01"
    assert old in txt, "Missing ADSP\\VEN_QCOM&DEV_0F22 anchor in qcacsp_crd8480.inf"
    txt = txt.replace(
        old,
        "%ACSP.DeviceDesc%= Extension_Device1, ADSP\\VEN_QCOM&DEV_0F22&SUBSYS_NUBI8750\r\n"
        "%ACSP.DeviceDesc%= Extension_Device1, ADSP\\VEN_QCOM&DEV_0F22&SUBSYS_CRD08480\r\n"
        "%ACSP.DeviceDesc%= Extension_Device1, ADSP\\QCOM0F22\r\n" + old,
        1,
    )
    write_inf_text(inf, txt, enc)

    # Bundle authentic NP05J vendor.img:/etc/dts/* audio tuning profiles
    dts_src = FW_VENDOR_EXT / "dts"
    dts_dst = pkg_dir / "DTS_NP05J"
    dts_cnt = 0
    if dts_src.exists():
        dts_dst.mkdir(exist_ok=True)
        for fn in (
            "customer.cfg", "beq44", "beq48", "ctc",
            "current_speaker48k", "current_lineout48k", "current_usb48k",
            "current_bluetooth48k", "custom_speaker48",
        ):
            fp = dts_src / fn
            if fp.exists():
                copy_file_clean(fp, dts_dst / fn)
                dts_cnt += 1
    return [
        f"Added ADSP\\QCOM0F22 + SUBSYS_NUBI8750/CRD08480 bindings + swapped NP05J QRD/MTP ACDB + bundled {dts_cnt} authentic NP05J DTS tuning profiles"
    ]


def adapt_audio_subsys_nubi(inf_name: str, old_line: str):
    def _adapter(pkg_dir: Path) -> list[str]:
        inf = pkg_dir / inf_name
        txt, enc = read_inf_text(inf)
        assert old_line in txt, f"Expected {old_line!r} in {inf_name}"
        nubi_line = old_line.replace("SUBSYS_CRD08480", "SUBSYS_NUBI8750")
        txt = txt.replace(old_line, f"{nubi_line}\r\n{old_line}", 1)
        write_inf_text(inf, txt, enc)
        return [f"Added SUBSYS_NUBI8750 binding to {inf_name}"]
    return _adapter


def adapt_sensors_config_np05j(pkg_dir: Path) -> list[str]:
    """Adapt qcSensorsConfigCrd8480 with authentic NP05J SM8750 (soc_id=618, MTP) Pakala sensor JSONs + clean json.lst (0 SAR)."""
    # 1. Set SM8750 ("Pakala"/"Sun") platform identity files so ADSP SSC matches pakala_*.json!
    (pkg_dir / "soc_id").write_text("618\n", encoding="utf-8")
    (pkg_dir / "hw_platform").write_text("MTP\n", encoding="utf-8")
    (pkg_dir / "platform_subtype").write_text("MTP\n", encoding="utf-8")

    # 2. Copy authentic NP05J Pakala IMU / Magnetometer / Ambient Light / Power sensor JSONs
    src_cfg = FW_VENDOR_EXT / "sensors" / "config"
    pakala_jsons = [
        "pakala_default_sensors.json",
        "pakala_qrd_default_sensors.json",
        "pakala_icm4x6xx_0.json",
        "pakala_lsm6dso_0.json",
        "pakala_mtp_lsm6dso_0.json",
        "pakala_ak991x_0.json",
        "pakala_mtp_ak991x_0.json",
        "pakala_akmlib.json",
        "pakala_fcal_ak991x_0.json",
        "pakala_zte_magcal.json",
        "pakala_stk3a8x.json",
        "pakala_irq.json",
        "pakala_power_0.json",
        "pakala_dynamic_sensors.json",
        "pakala_qsh_ble_0.json",
    ]
    copied = []
    for fn in pakala_jsons:
        fp = src_cfg / fn
        if fp.exists():
            copy_file_clean(fp, pkg_dir / fn)
            copied.append(fn)
    # Strip 5 absent cellular SAR sensor entries from json.lst so ADSP SSC never stalls probing SAR I2C
    sar_drop = {
        "pakala_aw9610x_0.json",
        "pakala_aw96103_0_sar_register_a.json",
        "pakala_aw96103_0_sar_register_b.json",
        "pakala_aw96103_0_sar_register_c.json",
        "pakala_stk5x15x_0.json",
    }
    if (src_cfg / "json.lst").exists():
        lines_in = (src_cfg / "json.lst").read_text(encoding="utf-8").splitlines()
        lines_out = [ln for ln in lines_in if ln.strip() not in sar_drop]
        assert len(lines_in) - len(lines_out) == 5, f"Expected 5 SAR drops in json.lst, got {len(lines_in) - len(lines_out)}"
        (pkg_dir / "json.lst").write_text("\n".join(lines_out) + "\n", encoding="utf-8")

    # 3. Update qcSensorsConfigCrd8480.inf: add SUBSYS_NUBI8750 + SourceDisksFiles + ConfigFiles + exact FastRPC SHA-256 mappings!
    inf = pkg_dir / "qcSensorsConfigCrd8480.inf"
    txt, enc = read_inf_text(inf)

    old_hwid = "ACPI\\VEN_QCOM&DEV_0F1B&SUBSYS_CRD08480"
    assert old_hwid in txt
    matching_lines = [ln for ln in txt.splitlines() if old_hwid in ln]
    assert matching_lines, "Expected SUBSYS_CRD08480 line in qcSensorsConfigCrd8480.inf"
    orig_line = matching_lines[0]
    nubi_line = orig_line.replace("SUBSYS_CRD08480", "SUBSYS_NUBI8750")
    txt = txt.replace(orig_line, f"{nubi_line}\r\n{orig_line}", 1)

    extra_src = "".join(f"{fn} = 1,\r\n" for fn in copied)
    extra_copy = "".join(f"{fn}\r\n" for fn in copied)
    extra_hash = []
    for fn in copied:
        key_hash = hashlib.sha256(fn.encode("utf-8")).hexdigest()
        extra_hash.append(
            f"; NP05J SM8750 sensor config {fn}\r\n"
            f'HKR,Mappings\\FASTRPC\\Default\\{key_hash},"Remote",%REG_SZ%, \\vendor\\etc\\sensors\\config\\{fn}\r\n'
            f'HKR,Mappings\\FASTRPC\\Default\\{key_hash},"Local",%REG_SZ%, %13%\\{fn}\r\n'
        )
    extra_hash_s = "\r\n".join(extra_hash)

    txt, n1 = re.subn(r"(?im)^(\[SourceDisksFiles\][ \t]*\r*\n)", lambda m: m.group(1) + extra_src, txt, count=1)
    assert n1 == 1, "Missing [SourceDisksFiles]"
    txt, n2 = re.subn(r"(?im)^(\[ConfigFiles\][ \t]*\r*\n)", lambda m: m.group(1) + extra_copy, txt, count=1)
    assert n2 == 1, "Missing [ConfigFiles]"
    txt, n3 = re.subn(r"(?im)^(\[HashMapping_ConfigFiles\][ \t]*\r*\n)", lambda m: m.group(1) + extra_hash_s + "\r\n", txt, count=1)
    assert n3 == 1, "Missing [HashMapping_ConfigFiles]"

    write_inf_text(inf, txt, enc)
    return [f"soc_id=618, hw_platform=MTP, SUBSYS_NUBI8750, +{len(copied)} Pakala JSONs, stripped 5 SAR entries from json.lst"]


def adapt_qcscm_inf(pkg_dir: Path) -> list[str]:
    inf = pkg_dir / "qcscm8480.inf"
    txt, enc = read_inf_text(inf)
    old = 'HKR,Parameters,"CryptoSmmuVA",%REG_DWORD%,1'
    new = 'HKR,Parameters,"CryptoSmmuVA",%REG_DWORD%,0'
    assert old in txt
    txt = txt.replace(old, new, 1)
    write_inf_text(inf, txt, enc)
    notes = ["CryptoSmmuVA=0 (EL1 identity mapping)"]
    notes.extend(downgrade_start_type_to_demand(pkg_dir))
    return notes


def adapt_qcsp_inf_and_fw(pkg_dir: Path) -> list[str]:
    inf = pkg_dir / "qcsp8480.inf"
    txt, enc = read_inf_text(inf)
    for old, new in [
        ("0x361C8214", "0x221C8214"),
        ("0x361C8300", "0x221C8300"),
        ("0x84900000", "0x9B280000"),
        ("0x84922000", "0x9B2C0000"),
    ]:
        assert old in txt
        txt = txt.replace(old, new)
    write_inf_text(inf, txt, enc)
    swapped = 0
    for sig in ("asym1p.sig", "asym1t.sig", "crypt1p.sig", "crypt1t.sig", "macch1p.sig", "macch1t.sig"):
        if (FW_MODEM / sig).exists():
            copy_file_clean(FW_MODEM / sig, pkg_dir / sig)
            swapped += 1
    return [f"SM8750 QFPROM 0x221C8214/0x221C8300 + NVM 0x9B280000/0x9B2C0000 + {swapped} NP05J SPU .sig blobs"]


def adapt_nsp_cdsp_fw(pkg_dir: Path) -> list[str]:
    """Port Qualcomm Hexagon V79 NPU (qcnspmcdm8480) to SM8750 NP05J EL1:
    - Authentic squashed NP05J qccdsp8480.mbn + cdsp_dtbs.elf + cdspr.jsn
    - Replace ALL 17/17 CDSP\\ files in-place with SM8750 Hexagon V79 native ELF/skels
    - Register 5 extra NP05J CDSP skels with exact SHA-256 mappings
    - Patch FastRPCCDSPSidInfo (0x0C01..0x0C0E), FastRPCSMMUVABits=0x22 (34-bit nsp_qtb), 1 bound [0..0x3FFFFF000]
    - Bind ACPI\\VEN_QCOM&DEV_0FF0&SUBSYS_NUBI8750 + EnableMemoryPaging=0 + EnableIOCacheCoherency=0x09
    """
    copy_file_clean(FW_SQUASHED / "qccdsp8480.mbn", pkg_dir / "qccdsp8480.mbn")
    copy_file_clean(FW_SQUASHED / "cdsp_dtbs.elf", pkg_dir / "cdsp_dtbs.elf")
    if (FW_MODEM / "cdspr.jsn").exists():
        copy_file_clean(FW_MODEM / "cdspr.jsn", pkg_dir / "cdspr.jsn")

    cdsp_live = pkg_dir / "CDSP"
    cdsp_live.mkdir(exist_ok=True)
    replaced_live = 0
    extra_skels: list[str] = []
    for f in sorted((FW_DSP / "cdsp").glob("*")):
        if not f.is_file():
            continue
        existed = (cdsp_live / f.name).exists()
        copy_file_clean(f, cdsp_live / f.name)
        if existed:
            replaced_live += 1
        else:
            extra_skels.append(f.name)

    inf = pkg_dir / "qcnspmcdm8480.inf"
    txt, enc = read_inf_text(inf)

    # 1. Bind NP05J SM8750 Hexagon NPU HWID + friendly string
    old_hwid = "%NSPMCDM.DeviceDesc%=NSPMCDM_Device, ACPI\\VEN_QCOM&DEV_0FF0"
    assert old_hwid in txt, "Missing ACPI\\VEN_QCOM&DEV_0FF0 anchor in qcnspmcdm8480.inf"
    txt = txt.replace(
        old_hwid,
        "%NSPMCDM.DeviceDesc.SM8750%=NSPMCDM_Device, ACPI\\VEN_QCOM&DEV_0FF0&SUBSYS_NUBI8750\r\n" + old_hwid,
        1,
    )
    old_str = 'NSPMCDM.DeviceDesc = "Qualcomm(R) Hexagon(TM) NPU"'
    assert old_str in txt, "Missing NSPMCDM.DeviceDesc string in qcnspmcdm8480.inf"
    txt = txt.replace(
        old_str,
        old_str + '\r\nNSPMCDM.DeviceDesc.SM8750 = "Snapdragon(R) 8 Elite (SM8750 NP05J) - Qualcomm(R) Hexagon(TM) NPU"',
        1,
    )

    # 2. Patch CDSP FastRPC SIDs (0x0C01..0x0C0E), 34-bit VA (0x22) matching nsp_qtb@7d3000, and 1 bound [0..0x3_FFFF_F000]
    old_sid = (
        'HKR,NSPM\\SMMU,"FastRPCCDSPSidInfo",%REG_BINARY%,'
        '0x0B,0x24,0x01,0x24,0x02,0x24,0x03,0x24,0x04,0x24,0x05,0x24,0x06,0x24,0x07,0x24,0x08,0x24,0x0C,0x24,0x0D,0x24,0x0E'
    )
    new_sid = (
        'HKR,NSPM\\SMMU,"FastRPCCDSPSidInfo",%REG_BINARY%,'
        '0x0B,0x0C,0x01,0x0C,0x02,0x0C,0x03,0x0C,0x04,0x0C,0x05,0x0C,0x06,0x0C,0x07,0x0C,0x08,0x0C,0x0C,0x0C,0x0D,0x0C,0x0E'
    )
    assert old_sid in txt, "Missing SC8480XP FastRPCCDSPSidInfo in qcnspmcdm8480.inf"
    txt = txt.replace(old_sid, new_sid, 1)

    old_va = 'HKR,NSPM\\SMMU,"FastRPCSMMUVABits",%REG_BINARY%,0x0B,0x2A'
    new_va = 'HKR,NSPM\\SMMU,"FastRPCSMMUVABits",%REG_BINARY%,0x0B,0x22'
    assert old_va in txt, "Missing FastRPCSMMUVABits=0x2A in qcnspmcdm8480.inf"
    txt = txt.replace(old_va, new_va, 1)

    old_bnds = (
        'HKR,NSPM\\SMMU,"FastRPCCDSPBounds",%REG_BINARY%,'
        '0x0B,0x02,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x03,0xFF,0xFF,0xF0,0x00,'
        '0x00,0x00,0x00,0x04,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xFB,0xFF,0xFF,0xF0,0x00'
    )
    new_bnds = (
        'HKR,NSPM\\SMMU,"FastRPCCDSPBounds",%REG_BINARY%,'
        '0x0B,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x03,0xFF,0xFF,0xF0,0x00'
    )
    assert old_bnds in txt, "Missing FastRPCCDSPBounds in qcnspmcdm8480.inf"
    txt = txt.replace(old_bnds, new_bnds, 1)

    # 3. EL1 hardening: EnableIOCacheCoherency=0x09 (ADSP+CDSP dma-coherent), EnableMemoryPaging=0
    for old_k, new_k in [
        ('HKR,NSPM\\CNTRL,"EnableIOCacheCoherency",%REG_DWORD%,0x0000000F', 'HKR,NSPM\\CNTRL,"EnableIOCacheCoherency",%REG_DWORD%,0x00000009'),
        ('HKR,NSPM\\CNTRL,"EnableMemoryPaging",%REG_DWORD%,0x00000008', 'HKR,NSPM\\CNTRL,"EnableMemoryPaging",%REG_DWORD%,0x00000000'),
    ]:
        assert old_k in txt, f"Missing {old_k} in qcnspmcdm8480.inf"
        txt = txt.replace(old_k, new_k, 1)

    # 4. Register extra authentic NP05J CDSP skels in [SourceDisksFiles], [SOFiles_CDSP], [HashMapping_CDSP]
    if extra_skels:
        src_extra = "".join(f"{fn} = 1,\\CDSP\r\n" for fn in extra_skels)
        copy_extra = "".join(f"{fn}\r\n" for fn in extra_skels)
        hash_extra_lines = []
        for fn in extra_skels:
            remote_path = f"\\cdsp\\{fn.lower()}"
            h = hashlib.sha256(remote_path.encode("utf-8")).hexdigest()
            hash_extra_lines.append(
                f"; NP05J SM8750 CDSP V79 {fn} -> {remote_path}\r\n"
                f'HKR,Mappings\\CDSP\\Default\\{h},"Local",%REG_SZ%, %13%\\CDSP\\{fn}\r\n'
                f'hkr,mappings\\cdsp\\default\\{h},"remote",%reg_sz%,{remote_path}\r\n'
            )
        hash_extra = "\r\n".join(hash_extra_lines)
        txt, n1 = re.subn(r"(?im)^(\[SourceDisksFiles\][ \t]*\r*\n)", lambda m: m.group(1) + src_extra, txt, count=1)
        txt, n2 = re.subn(r"(?im)^(\[SOFiles_CDSP\][ \t]*\r*\n)", lambda m: m.group(1) + copy_extra, txt, count=1)
        txt, n3 = re.subn(r"(?im)^(\[HashMapping_CDSP\][ \t]*\r*\n)", lambda m: m.group(1) + hash_extra + "\r\n", txt, count=1)
        assert n1 == 1 and n2 == 1 and n3 == 1, f"Failed inserting extra CDSP skels: {n1},{n2},{n3}"

    write_inf_text(inf, txt, enc)
    return [
        f"SM8750 Hexagon V79 NPU: SUBSYS_NUBI8750 + 0x0C01..0x0C0E SIDs + 34-bit VA (0x22) + 1 bound + EnableMemoryPaging=0 + "
        f"NP05J qccdsp8480.mbn/cdsp_dtbs.elf + {replaced_live} in-place & +{len(extra_skels)} extra V79 CDSP\\ .so"
    ]


def adapt_eva_fw(pkg_dir: Path) -> list[str]:
    copy_file_clean(FW_VENDOR / "evass.mbn", pkg_dir / "evass.mbn")
    return ["Swapped authentic NP05J signed evass.mbn"]


def adapt_tree_hdcp_fw(pkg_dir: Path) -> list[str]:
    for fn in ("hdcp1.mbn", "hdcp2p2.mbn", "hdcpsrm.mbn"):
        copy_file_clean(FW_SQUASHED / fn, pkg_dir / fn)
    return ["Swapped 3 squashed NP05J HDCP TZ trustlets"]


def adapt_adsprpc_el1(pkg_dir: Path) -> list[str]:
    """Harden qcadsprpc8480.inf for SM8750 EL1: enable ADSP FastRPC ONLY (0x01) so it never probes unbooted CDSP/SDSP apps_smmu CBs."""
    inf = pkg_dir / "qcadsprpc8480.inf"
    txt, enc = read_inf_text(inf)
    n1 = txt.count('"FastRPCEnabledDSPInfo",%REG_BINARY%,0x0D')
    txt = txt.replace('"FastRPCEnabledDSPInfo",%REG_BINARY%,0x0D', '"FastRPCEnabledDSPInfo",%REG_BINARY%,0x01')
    n2 = txt.count('"EnableIOCacheCoherency",%REG_DWORD%,0x0000000F')
    txt = txt.replace('"EnableIOCacheCoherency",%REG_DWORD%,0x0000000F', '"EnableIOCacheCoherency",%REG_DWORD%,0x00000001')
    assert n1 >= 1 and n2 >= 1, f"Unexpected qcadsprpc8480.inf contents: n1={n1} n2={n2}"
    write_inf_text(inf, txt, enc)
    return [f"SM8750 EL1 ADSP-only FastRPC (FastRPCEnabledDSPInfo=0x01, EnableIOCacheCoherency=0x01, RHM 0x84C00000 inside DSM_Partitions)"]


def adapt_fgbcl_ext(pkg_dir: Path) -> list[str]:
    """Bind qcfgbclext8480 to NP05J (SUBSYS_NUBI8750) with responsive 60s Fuel Gauge BCL polling."""
    inf = pkg_dir / "qcfgbclext8480.inf"
    txt, enc = read_inf_text(inf)
    anchor = "%DeviceDesc%=PMIC_Ext_Inst,ACPI\\VEN_QCOM&DEV_0F77&SUBSYS_CRD08480"
    assert anchor in txt, "Missing CRD08480 anchor in qcfgbclext8480.inf"
    txt = txt.replace(
        anchor,
        "%DeviceDesc%=PMIC_Ext_Inst,ACPI\\VEN_QCOM&DEV_0F77&SUBSYS_NUBI8750\r\n" + anchor,
        1,
    )
    txt = txt.replace('"PollTimer",%REG_DWORD%,600', '"PollTimer",%REG_DWORD%,60')
    write_inf_text(inf, txt, enc)
    return ["Added SUBSYS_NUBI8750 binding + responsive 60s Fuel Gauge BCL PollTimer"]


def adapt_patchkit_sys(sys_name: str):
    def _adapter(pkg_dir: Path) -> list[str]:
        built = ROOT / "out" / "patchkit_built" / sys_name
        assert built.is_file(), f"Missing patchkit output {built}"
        copy_file_clean(built, pkg_dir / sys_name)
        return [f"Staged fail-closed np05j_patchkit {sys_name}"]
    return _adapter


ADAPTERS = {
    "qcgpio8480_WHQL": adapt_qcgpio_inf,
    "qcuart8480": adapt_qcuart_inf,
    "qcipcc8480_WHQL": downgrade_start_type_to_demand,
    "qcspmi8480_WHQL": downgrade_start_type_to_demand,
    "qcpmic8480_WHQL": downgrade_start_type_to_demand,
    "QcSocPartition8480_WHQL": downgrade_start_type_to_demand,
    "QcSocServiceKMDF8480_WHQL": downgrade_start_type_to_demand,
    "QcTrEE8480": downgrade_start_type_to_demand,
    "qcsecapp_WHQL": downgrade_start_type_to_demand,
    "qcwlancol8480_Enable_WHQL": adapt_wlan_col_peach,
    "qcwlancol_ext8480": adapt_wlan_col_ext,
    "qcbluetooth8480_WHQL": adapt_bt_fw,
    "qcbluetooth_swiftpair_ext8480_WHQL": adapt_bt_swiftpair,
    "qcpil8480_WHQL": adapt_patchkit_sys("qcpil8480.sys"),
    "qcsubsys8480": adapt_patchkit_sys("qcsubsys8480.sys"),
    "QcPmicGlink8480_WHQL": adapt_qcpmicglink_adsp,
    "qcadsprpc8480_WHQL": adapt_adsprpc_el1,
    "qcfgbclext8480_WHQL": adapt_fgbcl_ext,
    "qcpilEXT8480_WHQL": adapt_qcpil_ext_inf,
    "qcsubsys_ext_adsp8480_4500R_HDCP_WHQL": adapt_subsys_adsp,
    "qcsubsys_ext_soccp8480": adapt_subsys_soccp,
    "qcsubsys_ext_spss8480": adapt_subsys_spss,
    "qcsubsys_ext_cdsp8480": adapt_subsys_cdsp,
    "qcacsp_crd8480_fixvoice_WHQL": adapt_acdb_and_dts,
    "qcascd_ext_crd8480_4500_WHQL": adapt_audio_subsys_nubi(
        "qcascd_ext_crd8480.inf",
        "%DeviceDesc% = Extension_Device,ADCM\\VEN_QCOM&DEV_0FF6&SUBSYS_CRD08480",
    ),
    "qcaucd_ext_crd8480_4500R_WHQL": adapt_audio_subsys_nubi(
        "qcaucd_ext_crd8480.inf",
        "%DeviceDesc% = Extension_Device,ADCM\\VEN_QCOM&DEV_0FB7&SUBSYS_CRD08480",
    ),
    "qcasd8480_4500_WHQL": adapt_audio_subsys_nubi(
        "qcasd8480.inf",
        "%Audio_Static_Device.DeviceDesc%          = Audio_Static_Device, QCASD\\VEN_QCOM&DEV_0FCD&SUBSYS_CRD08480",
    ),
    "qcasd_CRD_HWoffload_WHQL": adapt_audio_subsys_nubi(
        "qcasd_CRD_Extension8480.inf",
        "%DeviceDesc%=Extension_Device_CRD_Inst,AUCD\\VEN_QCOM&DEV_0FCD&SUBSYS_CRD08480",
    ),
    "qcSensorsConfigCrd8480_nosensor_WHQL": adapt_sensors_config_np05j,
    "qcscm8480": adapt_qcscm_inf,
    "qcsp8480": adapt_qcsp_inf_and_fw,
    "qcnspmcdm8480": adapt_nsp_cdsp_fw,
    "qceva8480": adapt_eva_fw,
    "QcTreeExtQcom8480_hpkey_WHQL": adapt_tree_hdcp_fw,
}


def stage_custom_wdf(name: str, dst_parent: Path, extra_copy: list[tuple[Path, str]] | None = None) -> None:
    dst = dst_parent / name
    shutil.copytree(WIN_DRV / name, dst)
    for src, rel in (extra_copy or []):
        if src.is_dir():
            shutil.copytree(src, dst / rel, dirs_exist_ok=True)
        elif src.exists():
            copy_file_clean(src, dst / rel)
    # Re-sign .sys/.dll with Leaf cert & build authentic CatalogVersion 2.0 .cat
    for binf in sorted(list(dst.glob("*.sys")) + list(dst.glob("*.dll"))):
        sign_pe_with_leaf(binf, f"NP05J Custom WDF {binf.name}")
    cats = rebuild_signed_catalogs_for_pkg(dst)
    print(f"[CUSTOM+CAT] {dst.relative_to(OUT)}: {', '.join(cats)}")


def main():
    assert CA_CRT.exists() and LEAF_CRT.exists() and LEAF_KEY.exists(), "Missing Leaf/CA test-sign certs!"

    # Always run fail-closed np05j_patchkit first so all 5 manifests (qcpil, qcsubsys, qcpmicglink, qcwlancol, qcbluetooth) are fresh & verified!
    subprocess.run(
        [sys.executable, str(ROOT / "tools" / "patchkit" / "np05j_patchkit.py"), "--apply-all"],
        check=True,
    )
    patchkit_lock = json.loads((ROOT / "out" / "patchkit_lock.json").read_text(encoding="utf-8"))

    if OUT.exists():
        shutil.rmtree(OUT)
    OUT.mkdir(parents=True)

    manifest = {
        "platform": "nubia REDMAGIC Astra (NP05J, Qualcomm SM8750 'Sun'/'Pakala', EL1 Gunyah)",
        "source_softpaq": "sp171771.exe (HP SC8480XP WHQL Jan/Feb 2026 — 127 total packages)",
        "stages": {},
        "binary_patches": patchkit_lock["entries"],
        "inf_and_firmware_adaptations": {},
        "excluded_packages": EXCLUDED_REASONS,
    }

    custom_wdf_count = 0

    # -------------------------------------------------------------------------
    # Stage 1: Custom qcpep8750 Native PEP ONLY (STRICTLY ZERO stock qcpep8480*)
    # -------------------------------------------------------------------------
    s1 = OUT / "Stage1_Np05jNativePep"
    s1.mkdir(parents=True, exist_ok=True)
    stage_custom_wdf("qcpep8750", s1)
    custom_wdf_count += 1
    copy_file_clean(CA_CRT, s1 / "np05j_testsign.crt")
    copy_file_clean(LEAF_CRT, s1 / "np05j_leaf.crt")
    manifest["stages"]["Stage1_Np05jNativePep"] = {
        "custom_wdf": [
            "qcpep8750 (ACPI\\QCOM0F17 — 12-core Native SM8750 PEP + SMEM 0x81D00000 \\Callback\\DriverQCSMEMIF + \\Device\\QCOM_PEPDriver + UAR1 RCG + PSCI C4 + IOCTL 0x873)"
        ],
        "sc8480_packages": [],
    }

    # -------------------------------------------------------------------------
    # Stages 2, 3, 4, 5, 6
    # -------------------------------------------------------------------------
    for stage_name, pkg_list in STAGE_PACKAGES.items():
        stage_dir = OUT / stage_name
        stage_dir.mkdir(parents=True, exist_ok=True)
        staged_names = []

        for pkg in pkg_list:
            dst_pkg = copy_driver_dir(pkg, stage_dir)
            staged_names.append(pkg)
            modified = False

            if pkg in ADAPTERS:
                notes = ADAPTERS[pkg](dst_pkg)
                manifest["inf_and_firmware_adaptations"][pkg] = notes
                modified = True
                print(f"[ADAPT]      {stage_name}/{pkg}: {'; '.join(notes)}")

            if modified:
                cats = rebuild_signed_catalogs_for_pkg(dst_pkg)
                manifest["inf_and_firmware_adaptations"].setdefault(pkg, []).append(
                    f"Rebuilt Leaf-signed CatalogVersion 2.0: {', '.join(cats)}"
                )

        entry = {"sc8480_packages": staged_names, "custom_wdf": [], "extra_overlays": []}

        if stage_name == "Stage2_CoreBusGpioUsbCThermal":
            for drv_name in (
                "SynapticsTcmSpi",
                "Np05jUnifiedThermalGov",
                "Np05jRgbLed",
                "Np05jHaptics",
                "Np05jButtonsHall",
            ):
                extra_files = []
                if drv_name == "Np05jRgbLed" and (FW_BLOBS / "tfa98xx.cnt").exists():
                    extra_files.append((FW_BLOBS / "tfa98xx.cnt", "tfa98xx.cnt"))
                if drv_name == "Np05jHaptics":
                    for hbin in ("haptic_ram.bin", "aw86938_haptic.bin"):
                        if (FW_BLOBS / hbin).exists():
                            extra_files.append((FW_BLOBS / hbin, hbin))
                        elif (FW_VENDOR_EXT / "firmware" / hbin).exists():
                            extra_files.append((FW_VENDOR_EXT / "firmware" / hbin, hbin))
                        elif (ROOT / "extracted" / "firmware" / "np05j_vendor_fw" / hbin).exists():
                            extra_files.append((ROOT / "extracted" / "firmware" / "np05j_vendor_fw" / hbin, hbin))
                stage_custom_wdf(drv_name, stage_dir, extra_copy=extra_files)
                custom_wdf_count += 1
            entry["custom_wdf"] = [
                "SynapticsTcmSpi (ACPI\\SYNA8874 + \\\\.\\Np05jTouch IOCTL + 0xC8 Rotation)",
                "Np05jUnifiedThermalGov (ACPI\\NUBI0501 — TSENS/VADC Hub + PID Fan + Thermal-PEP Arbiter + IOCTL 0x807)",
                "Np05jRgbLed (ACPI\\NUBI0502 — AW22xxx RGB + VHF HID LampArray 0x59 + TFA9874 cnt)",
                "Np05jHaptics (ACPI\\NUBI0503 — Dual AW86938 RAM/RTP + VHF SimpleHaptics 0x0E)",
                "Np05jButtonsHall (ACPI\\NUBI0504 — PowerBtn + Game Switch F13/F14 + Dual Hall Lid)",
            ]

        elif stage_name == "Stage3_WlanBtPcie":
            entry["extra_overlays"] = []

        elif stage_name == "Stage4_SubsysPilAudioPower":
            extra_amp = [(FW_BLOBS / "tfa98xx.cnt", "tfa98xx.cnt")]
            if (FW_VENDOR_EXT / "dts").exists():
                extra_amp.append((FW_VENDOR_EXT / "dts", "DTS_NP05J"))
            stage_custom_wdf("Np05jAudioAmp", stage_dir, extra_copy=extra_amp)
            custom_wdf_count += 1
            entry["custom_wdf"].append("Np05jAudioAmp (ACPI\\NXP9874 + tfa98xx.cnt + NP05J DTS)")
            if (WIN_DRV / "Np05jChargeBypass" / "Np05jChargeBypass.sys").is_file():
                stage_custom_wdf("Np05jChargeBypass", stage_dir)
                custom_wdf_count += 1
                entry["custom_wdf"].append("Np05jChargeBypass (Tier-2 ADSP GLink Charge Separation & 80% Limit)")

        elif stage_name == "Stage5_GpuAdreno830Full":
            # Copy ALL verified GPU + EL1 SMMUv2 + DPPS/QDCM/LTM packages from out/gpu_adreno830_build/
            for sub in ("qcdx8480", "qciommu8480", "qcdpps8480", "qcdxext_qcdpps8480"):
                src_sub = GPU_BUILD / sub
                assert src_sub.exists(), f"Missing verified GPU build dir: {src_sub}"
                shutil.copytree(src_sub, stage_dir / sub)
                print(f"[STAGE5]     Staged verified {sub}/ ({len(list(src_sub.rglob('*')))} entries)")
            # Copy byte-identical Leaf-signed & Cat-v2-verified EL1 SMMUv2 Export Driver
            smmu_dst = stage_dir / "Np05jSmmuv2"
            smmu_dst.mkdir(exist_ok=True)
            copy_file_clean(stage_dir / "qciommu8480" / "Np05jSmmuv2.sys", smmu_dst / "Np05jSmmuv2.sys")
            custom_wdf_count += 1
            entry["custom_wdf"].append("Np05jSmmuv2.sys (EL1 DMA_IOMMU_INTERFACE v1 Multi-SMMU v5 Export Driver)")
            # Stage Path B Full-Parity Display Drivers (KMDF Np05jDisplayCtrl + UMDF2 IddCx 1.10 Np05jIddDisplay)
            for disp_drv, desc in (
                ("Np05jDisplayCtrl", "Np05jDisplayCtrl (KMDF MDSS/DSI TPG FIFO 60-165Hz ARR + 12/13-bit Brightness/HBM)"),
                ("Np05jIddDisplay", "Np05jIddDisplay (UMDF2 2.25 IddCx 1.10 256B EDID 312 PPI + Virtual Res + HDR10 + ARR)"),
            ):
                if (WIN_DRV / disp_drv).is_dir() and (
                    (WIN_DRV / disp_drv / f"{disp_drv}.sys").is_file()
                    or (WIN_DRV / disp_drv / f"{disp_drv}.dll").is_file()
                ):
                    stage_custom_wdf(disp_drv, stage_dir)
                    custom_wdf_count += 1
                    entry["custom_wdf"].append(desc)
            # Copy 3 authentic ICC v4.3 profiles + Color/Tablet PowerShell installer
            shutil.copytree(COLOR_DIR, stage_dir / "ColorProfiles")
            copy_file_clean(
                ROOT / "tools" / "Install_NP05J_Color_And_Tablet.ps1",
                stage_dir / "ColorProfiles" / "Install_NP05J_Color_And_Tablet.ps1",
            )
            entry["sc8480_packages"] = [
                "qcdx8480 (Adreno 830v2 + WinGMU_5 Elu + ZAP fallback + ZeroPage=0 + Render-Only default / Path A optional)",
                "qciommu8480_WHQL (EL1 Np05jSmmuv2-bridged kgsl_smmu @ 0x03DA0000)",
                "qcdpps8480",
                "qcdxext_qcdpps8480 (NP05J HX8874 <=16-mode QDCM + Windows QDI LTM)",
            ] + staged_names
            entry["extra_overlays"] = ["ColorProfiles (3 ICC v4.3 .icm + Install_NP05J_Color_And_Tablet.ps1)"]

        manifest["stages"][stage_name] = entry

    # -------------------------------------------------------------------------
    # STRICT EL1 SAFETY & COMPLETENESS ASSERTIONS
    # -------------------------------------------------------------------------
    for hard_forb in ("qcpep8480*", "qcpep.wd*", "qcppx*", "qcsyscache*", "qcdxext_crd8480*", "qcwlanhmt*"):
        hits = list(OUT.rglob(hard_forb))
        assert not hits, f"CRITICAL SAFETY VIOLATION: forbidden {hard_forb} found in staging: {hits}"

    for st in (
        "Stage1_Np05jNativePep",
        "Stage2_CoreBusGpioUsbCThermal",
        "Stage3_WlanBtPcie",
        "Stage4_SubsysPilAudioPower",
        "Stage5_GpuAdreno830Full",
    ):
        hits = list((OUT / st).rglob("qcscm*"))
        assert not hits, f"SAFETY VIOLATION: qcscm leaked into {st}: {hits}"

    # Verify accounting covers ALL 127 sp171771 folders!
    all_sp_folders = sorted([p.name for p in SP171771_DRV.iterdir() if p.is_dir()])
    ported_set = {"qcdx8480", "qciommu8480_WHQL", "qcdpps8480", "qcdxext_qcdpps8480"}
    for plist in STAGE_PACKAGES.values():
        ported_set.update(plist)
    excluded_set = set(EXCLUDED_REASONS.keys())
    unaccounted = set(all_sp_folders) - ported_set - excluded_set
    overlap = ported_set & excluded_set
    assert not overlap, f"Overlap between ported and excluded: {overlap}"
    assert not unaccounted, f"Unaccounted folders: {sorted(unaccounted)}"

    manifest["summary"] = {
        "total_sp171771_folders": len(all_sp_folders),
        "ported_sc8480_packages": len(ported_set),
        "custom_np05j_wdf_drivers": custom_wdf_count,
        "binary_patched_sys_count": len(manifest["binary_patches"]) + 2,  # +qcdxkm8480, qciommu8480
        "inf_and_fw_adapted_packages": len(manifest["inf_and_firmware_adaptations"]) + 3,
        "excluded_packages_count": len(excluded_set),
        "unaccounted_folders": [],
        "catalog_v2_signed": True,
    }

    (OUT / "staging_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print("\n================ FULL SM8750 PORTING SUMMARY ================")
    print(json.dumps(manifest["summary"], indent=2))
    print(
        f"[PASS] 100% of all {len(all_sp_folders)} sp171771 folders accounted for "
        f"({len(ported_set)} ported + {custom_wdf_count} custom WDF + {len(excluded_set)} excluded)!"
    )


if __name__ == "__main__":
    main()
