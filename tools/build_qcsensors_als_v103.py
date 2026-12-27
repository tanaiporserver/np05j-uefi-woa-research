#!/usr/bin/env python3
"""
build_qcsensors_als_v103.py — Unlock Sensortek STK3A8X Ambient Light Sensor (ALS)
in qcSensors8480.dll (v685.13804.10.2 -> v685.13804.10.3).

Root cause proven via live WPP ETL trace + qcSensors8480.pdb + ARM64 disassembly:
  - NP05J physical STK3A8X ALS on ADSP SensorPD (SSC QUP SE2 I2C 0x45) is alive and
    reports SNS_STD_SENSOR_ATTRID_AVAILABLE = true, attr_id 0 = "stk_stk3a8x",
    attr_id 8 (STREAM_TYPE) = 0 (SNS_STD_SENSOR_STREAM_TYPE_STREAMING, polling is_dri=0).
  - FilterAndCreateSensorObjects (Device.cpp:793..804 @ RVA 0x011C98..0x011CB0) hard-requires
    get_stream_type() == 1 (ON_CHANGE) for ambient_light (type 0x0C), silently skipping
    CAmbientLight creation even though CSensor::StartSensorReading (RVA 0x106720..0x106768)
    and CStdSensor::PopulateSensorAttributes (RVA 0x1196B0..0x11970C) already support
    both StreamType=0 (0x201 STREAMING) and StreamType=1 (0x202 ON_CHANGE).

Fail-closed 1-instruction patch:
  - RVA 0x011CB0 (raw 0x0110B0): 54001201 (b.ne #0x180011ef0) -> D503201F (nop)
"""
from __future__ import annotations

import hashlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import pefile
from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

ROOT = Path("/home/antigravity/np05j-woa")
CERT_DIR = ROOT / "out" / "testsign_certs"
CA_CRT = CERT_DIR / "np05j_testsign.crt"
LEAF_KEY = CERT_DIR / "np05j_leaf.key"
CHAIN_PEM = CERT_DIR / "np05j_leaf_chain.pem"
BACKUP_DIR = ROOT / "extracted" / "backups"
STAGE4_SENS = ROOT / "out" / "np05j_driver_staging" / "Stage4_SubsysPilAudioPower" / "qcSensors8480_WHQL"

sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))
from build_cat_v2 import build_signed_cat_v2  # noqa: E402


def run_checked(cmd: list[str]) -> str:
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        print(f"[FAIL] {' '.join(cmd)}", file=sys.stderr)
        print(res.stdout, file=sys.stderr)
        print(res.stderr, file=sys.stderr)
        sys.exit(res.returncode)
    return res.stdout + res.stderr


def read_inf(p: Path) -> tuple[str, str, bytes]:
    raw = p.read_bytes()
    if raw.startswith(b"\xff\xfe"):
        return raw[2:].decode("utf-16le"), "utf-16le", b"\xff\xfe"
    if b"\x00" in raw[:64]:
        return raw.decode("utf-16le"), "utf-16le", b""
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw[3:].decode("utf-8"), "utf-8", b"\xef\xbb\xbf"
    return raw.decode("utf-8"), "utf-8", b""


def verify_no_reloc_collision(pe: pefile.PE, rvas: list[int]) -> None:
    if not hasattr(pe, "DIRECTORY_ENTRY_BASERELOC"):
        return
    patch_set = {r + b for r in rvas for b in range(4)}
    for block in pe.DIRECTORY_ENTRY_BASERELOC:
        for entry in block.entries:
            if entry.type != 0 and entry.rva in patch_set:
                raise AssertionError(f"Reloc collision at RVA 0x{entry.rva:x}")


def main() -> None:
    dll_p = STAGE4_SENS / "qcSensors8480.dll"
    inf_p = STAGE4_SENS / "qcSensors8480.inf"
    cat_p = STAGE4_SENS / "qcSensors8480.cat"

    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    bak_dll = BACKUP_DIR / "qcSensors8480.dll.v685_10_2"
    bak_inf = BACKUP_DIR / "qcSensors8480.inf.v685_10_2"
    if not bak_dll.exists():
        shutil.copy2(dll_p, bak_dll)
        print(f"  [BACKUP] Saved pristine v685.13804.10.2 -> {bak_dll}")
    if not bak_inf.exists():
        shutil.copy2(inf_p, bak_inf)
        print(f"  [BACKUP] Saved pristine INF -> {bak_inf}")

    patches = [
        (0x011A54, 0x54001201, 0xD503201F, "FilterAndCreateSensorObjects(type 0x04 ambient_light): allow StreamType=1 ON_CHANGE (STK3A8X)"),
        (0x1196DC, 0x54004C60, 0x540000A0, "PopulateSensorAttributes(StreamType=1 ON_CHANGE): enter attribute parser instead of skipping"),
        (0x11976C, 0xD0000988, 0xF9400268, "PopulateSensorAttributes(MaxRateHz==0): ldr x8, [x19] (this)"),
        (0x119770, 0x910E4109, 0x52800C89, "PopulateSensorAttributes(MaxRateHz==0): mov w9, #100 (default 100ms min interval)"),
        (0x119774, 0xD0000988, 0xB900ED09, "PopulateSensorAttributes(MaxRateHz==0): str w9, [x8, #0xec] (m_MinDataIntervalMs=100)"),
        (0x119778, 0xF941C908, 0x14000063, "PopulateSensorAttributes(MaxRateHz==0): b #0x180119904 (continue to RANGES+RESOLUTION)"),
    ]

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        stripped = tdp / "stripped.dll"
        patched = tdp / "patched.dll"
        signed = tdp / "signed.dll"

        run_checked(["osslsigncode", "remove-signature", "-in", str(bak_dll), "-out", str(stripped)])
        buf = bytearray(stripped.read_bytes())
        pe = pefile.PE(data=bytes(buf), fast_load=False)
        ib = pe.OPTIONAL_HEADER.ImageBase
        verify_no_reloc_collision(pe, [r for r, _, _, _ in patches])

        print("=== Applying Fail-Closed Patch to qcSensors8480.dll (v685.13804.10.6) ===")
        for rva, exp_word, new_word, desc in patches:
            fo = pe.get_offset_from_rva(rva)
            cur_word = struct.unpack_from("<I", buf, fo)[0]
            assert cur_word == exp_word, (
                f"FAIL-CLOSED mismatch at RVA 0x{rva:06x} (raw 0x{fo:x}): "
                f"got 0x{cur_word:08x}, expected 0x{exp_word:08x}"
            )
            b_ins = list(md.disasm(struct.pack("<I", cur_word), ib + rva))
            a_ins = list(md.disasm(struct.pack("<I", new_word), ib + rva))
            assert len(b_ins) == 1 and len(a_ins) == 1
            struct.pack_into("<I", buf, fo, new_word)
            print(f"  RVA 0x{rva:06x}: {b_ins[0].mnemonic} {b_ins[0].op_str} -> {a_ins[0].mnemonic} {a_ins[0].op_str} [{desc}]")
        pe.close()

        patched.write_bytes(bytes(buf))
        pe2 = pefile.PE(str(patched), fast_load=False)
        pe2.OPTIONAL_HEADER.CheckSum = pe2.generate_checksum()
        pe2.write(str(patched))
        pe2.close()

        run_checked([
            "osslsigncode", "sign",
            "-certs", str(CHAIN_PEM),
            "-key", str(LEAF_KEY),
            "-h", "sha256",
            "-st", "1704067200",
            "-n", "NP05J SM8750 qcSensors8480.dll v685.13804.10.6 (STK3A8X ALS Full Unlock)",
            "-in", str(patched),
            "-out", str(signed),
        ])
        run_checked(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-in", str(signed)])
        shutil.copy2(signed, dll_p)

    # Bump INF version to 685.13804.10.6
    txt, enc, bom = read_inf(bak_inf)
    new_txt, n = re.subn(
        r"(DriverVer\s*=\s*)[^\r\n]+",
        r"\g<1>12/17/2026,00685.13804.00010.00006",
        txt,
        count=1,
    )
    assert n == 1, "DriverVer not found in qcSensors8480.inf"
    inf_p.write_bytes(bom + new_txt.encode(enc))

    # Build & verify signed CatalogVersion 2.0
    leaf_crt = CERT_DIR / "np05j_leaf.crt"
    if cat_p.exists():
        cat_p.unlink()
    build_signed_cat_v2(
        [
            ("qcSensors8480.inf", str(inf_p), False),
            ("qcSensors8480.dll", str(dll_p), False),
        ],
        [
            "acpi\\qcom1006",
            "acpi\\qcom1048",
            "acpi\\ven_qcom&dev_0693&subsys_crd08480",
            "acpi\\qcom0693",
        ],
        str(cat_p),
        str(leaf_crt),
        str(LEAF_KEY),
        str(CA_CRT),
    )
    run_checked(["osslsigncode", "verify", "-CAfile", str(CA_CRT), "-catalog", str(cat_p), "-in", str(dll_p)])

    sha = hashlib.sha256(dll_p.read_bytes()).hexdigest()[:16].upper()
    print(f"  [PASS] qcSensors8480.dll v685.13804.10.6 signed & catalog-verified! SHA256={sha}")


if __name__ == "__main__":
    main()
