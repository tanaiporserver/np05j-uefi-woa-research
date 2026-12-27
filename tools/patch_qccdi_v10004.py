#!/usr/bin/env python3
r"""
patch_qccdi_v10004.py — Prevent WHEA 0x124 (P1=0x11) Synchronous External Abort in qccdi8480.sys during DSP SSR.

Observed live on NP05J SM8750P (C:\Windows\Minidump\122026-15156-01.dmp):
  - Stack: qcsubsys8480 -> qcrpen8480 -> qccdi8480+0xca9c -> +0xebd4 -> +0xd674 -> +0x2c6d0 (ldp q0, q1, [x1])
    -> nt!HalWheaHandleSea -> RADARM -> nt!WheaReportHwError -> BugCheck 0x124 (P1=0x11).
  - Cause: On production-fused SM8750P silicon without a TZ debug policy, CDSP/ADSP carveout RAM is XPU-locked
    from HLOS EL1. Because earlier fuse-read bypass left qccdi8480's IsSsrDumpAllowed ([0x140040320]) = 1,
    qccdi8480 attempted to memcpy XPU-protected CDSP RAM on SSR, turning a recoverable DSP SSR into a fatal BSOD.

Fix (verified by patch_preflight_audit: safe_for_patch=true, 0 hazards, 0 .reloc/.pdata/IAT/DVRT overlaps):
  - RVA 0x0b8cc (4 B): str w0, [x8, #0x320] (0xB9032100) -> str wzr, [x8, #0x320] (0xB903211F)
    Forces IsSsrDumpAllowed = 0 (production fused behavior: skip XPU-locked SSR RAM reads cleanly).
"""
from __future__ import annotations

import base64
import hashlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

import pefile
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

ROOT = Path("/home/antigravity/np05j-woa")
CERT_DIR = ROOT / "out/testsign_certs"
CDI_DIR = ROOT / "out/np05j_driver_staging/Stage2_CoreBusGpioUsbCThermal/qccdi8480_WHQL"
DESKTOP_CDI = ROOT / "out/np05j_desktop_driver_pack_work/components/QC8750/Drivers/SOC/ResetPower/CrashDumpInjector"
BAK_SYS = ROOT / "scratch/qccdi8480_v10003_bak.sys"

sys.path.insert(0, str(ROOT / "tools/qcdx8480_analyzer"))
sys.path.insert(0, str(ROOT / "scratch"))
from build_cat_v2 import build_signed_cat_v2, flat_sha256  # noqa: E402
from push_qcdx_v84 import run_ps  # noqa: E402


def run_checked(cmd: list[str]) -> str:
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"Failed: {' '.join(cmd)}\n{res.stdout}\n{res.stderr}")
    return res.stdout + res.stderr


def main() -> int:
    cdi_sys = CDI_DIR / "qccdi8480.sys"
    inf_p = CDI_DIR / "qccdi8480.inf"
    cat_p = CDI_DIR / "qccdi8480.cat"

    if not BAK_SYS.exists():
        shutil.copy2(cdi_sys, BAK_SYS)

    ca_crt = CERT_DIR / "np05j_testsign.crt"
    leaf_crt = CERT_DIR / "np05j_leaf.crt"
    leaf_key = CERT_DIR / "np05j_leaf.key"
    chain_pem = CERT_DIR / "np05j_leaf_chain.pem"

    with tempfile.TemporaryDirectory(prefix="qccdi_v10004_") as td:
        tdp = Path(td)
        sys_clean = tdp / "qccdi8480.unsigned.sys"
        run_checked(["osslsigncode", "remove-signature", "-in", str(BAK_SYS), "-out", str(sys_clean)])

        pe0 = pefile.PE(str(sys_clean), fast_load=False)
        base = pe0.OPTIONAL_HEADER.ImageBase
        off = pe0.get_offset_from_rva(0xB8CC)
        pe0.close()

        buf = bytearray(sys_clean.read_bytes())
        assert buf[off : off + 4] == struct.pack("<I", 0xB9032100), f"Unexpected before bytes: {buf[off:off+4].hex()}"
        buf[off : off + 4] = struct.pack("<I", 0xB903211F)  # str wzr, [x8, #0x320]

        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        ins = list(md.disasm(bytes(buf[off : off + 4]), base + 0xB8CC))
        assert len(ins) == 1 and ins[0].mnemonic == "str" and ins[0].op_str == "wzr, [x8, #0x320]", ins
        print(f"[DISASM VERIFY] 0x{ins[0].address:x}: {ins[0].mnemonic} {ins[0].op_str}")

        pe_out = pefile.PE(data=bytes(buf), fast_load=False)
        pe_out.OPTIONAL_HEADER.CheckSum = pe_out.generate_checksum()
        csum = pe_out.OPTIONAL_HEADER.CheckSum
        sys_patched = tdp / "qccdi8480.patched.sys"
        pe_out.write(str(sys_patched))
        pe_out.close()

        sys_signed = tdp / "qccdi8480.signed.sys"
        run_checked([
            "osslsigncode", "sign",
            "-certs", str(chain_pem), "-key", str(leaf_key),
            "-h", "sha256", "-st", "1704067200",
            "-n", "NP05J SM8750 qccdi8480.sys v10.0004 (XPU-Safe SSR Guard)",
            "-in", str(sys_patched), "-out", str(sys_signed),
        ])
        run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-in", str(sys_signed)])
        shutil.copy2(sys_signed, cdi_sys)

        raw = inf_p.read_bytes()
        enc = "utf-16le" if (raw.startswith(b"\xff\xfe") or b"\x00" in raw[:64]) else "utf-8"
        bom = b"\xff\xfe" if raw.startswith(b"\xff\xfe") else b""
        txt = raw[len(bom):].decode(enc)
        txt, n = re.subn(r"(?im)^DriverVer\s*=.*$", "DriverVer = 12/20/2026,00685.13804.00010.00004", txt, count=1)
        assert n == 1
        inf_p.write_bytes(bom + txt.encode(enc))

        entries = [(p.name, str(p), False) for p in sorted(CDI_DIR.rglob("*")) if p.is_file() and p.suffix.lower() != ".cat"]
        build_signed_cat_v2(entries, ["acpi\\qcom0f2f"], str(cat_p), str(leaf_crt), str(leaf_key), str(ca_crt))
        run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-catalog", str(cat_p), "-in", str(cdi_sys)])
        assert flat_sha256(str(inf_p)) in cat_p.read_bytes()

        if DESKTOP_CDI.is_dir():
            for fn in ("qccdi8480.sys", "qccdi8480.inf", "qccdi8480.cat"):
                shutil.copy2(CDI_DIR / fn, DESKTOP_CDI / fn)

        sha = hashlib.sha256(cdi_sys.read_bytes()).hexdigest().upper()
        print(f"[PASS] qccdi8480.sys v685.13804.10.4 CheckSum=0x{csum:08x} SHA={sha}")

        # Deploy via MCP (small driver, ~140 KB zipped!)
        zpath = tdp / "qccdi.zip"
        with zipfile.ZipFile(zpath, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
            for fn in ("qccdi8480.sys", "qccdi8480.inf", "qccdi8480.cat"):
                zf.write(CDI_DIR / fn, fn)
        zb = zpath.read_bytes()
        zsha = hashlib.sha256(zb).hexdigest().upper()
        b64 = base64.b64encode(zb).decode("ascii")
        chunks = [b64[i : i + 10000] for i in range(0, len(b64), 10000)]
        print(f"[DEPLOY] Uploading qccdi8480 zip ({len(zb):,} B, {len(chunks)} chunks)...")
        run_ps(r"New-Item -ItemType Directory -Force -Path C:\Temp\cdi4 | Out-Null; Remove-Item C:\Temp\cdi4\* -Force -ErrorAction SilentlyContinue", timeout_ms=15000)
        for c in chunks:
            out = run_ps(f"[IO.File]::AppendAllText('C:\\Temp\\cdi4\\b.b64', '{c}')", timeout_ms=15000)
            assert "Exit Code: 0" in out, out
        ps_inst = r'''
$ErrorActionPreference = 'Stop'
[IO.File]::WriteAllBytes('C:\Temp\cdi4\b.zip', [Convert]::FromBase64String([IO.File]::ReadAllText('C:\Temp\cdi4\b.b64')))
if (((Get-FileHash -Algorithm SHA256 C:\Temp\cdi4\b.zip).Hash.ToUpper()) -ne '__ZSHA__') { throw "ZIP SHA mismatch!" }
Expand-Archive -Force C:\Temp\cdi4\b.zip -DestinationPath C:\Temp\cdi4\pkg
$sig = (Get-AuthenticodeSignature C:\Temp\cdi4\pkg\qccdi8480.sys).Status
Write-Output "qccdi8480 Sig=$sig"
if ($sig -ne 'Valid') { throw "Sig=$sig" }
pnputil /add-driver C:\Temp\cdi4\pkg\qccdi8480.inf /install 2>&1 | Out-String
Remove-Item -Recurse -Force C:\Temp\cdi4 -ErrorAction SilentlyContinue
Get-CimInstance Win32_PnPSignedDriver | Where-Object { $_.DeviceID -match 'QCOM0F2F' } | Select-Object DeviceID, DriverVersion, InfName | Format-Table -AutoSize | Out-String
'''.replace("__ZSHA__", zsha)
        print(run_ps(ps_inst, timeout_ms=45000))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
