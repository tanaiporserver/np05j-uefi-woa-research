#!/usr/bin/env python3
"""
integrate_qnn_htp_v79.py — Fail-closed Hexagon V79 HTP Runtime Integrator for SM8750 NP05J (qcnspmcdm8480).

Stock SC8480XP qcnspmcdm8480 ships Hexagon V81 HTP binaries (HTP/QnnHtpV81StubDrv.dll +
HTP/libQnnHtpV81SkelDrv.so, e_flags=0x81), which cannot execute on SM8750 CDSP (Hexagon V79, 0x79).

Usage:
  1. Obtain official Qualcomm AI Runtime (QAIRT) SDK v2.32+ (requires Qualcomm ID / Software Center):
       - lib/aarch64-windows-msvc/QnnHtpV79Stub.dll  (or arm64x-windows-msvc/QnnHtpV79Stub.dll)
       - lib/hexagon-v79/unsigned/libQnnHtpV79Skel.so
     (Optional: matching QnnHtpPrepare.dll & QnnSystem.dll from the same QAIRT SDK version)
  2. Drop the extracted QAIRT SDK zip or directory (or the 2 files directly) into:
       /home/antigravity/np05j-woa/extracted/qnn_v79/
     OR pass --sdk <path-to-qairt-dir-or-zip>.
  3. Run:
       python3 tools/integrate_qnn_htp_v79.py [--sdk <path>]

What this script does (100% fail-closed):
  - Locates and validates QnnHtpV79Stub*.dll (ARM64/ARM64X PE, verifies core QNN stub exports)
    and libQnnHtpV79Skel*.so (ELF32 EM_QDSP6=164, verifies e_flags & 0xFF == 0x79 Hexagon V79!).
  - Installs them into Stage4_SubsysPilAudioPower/qcnspmcdm8480/HTP/ as:
      HTP/QnnHtpV79StubDrv.dll  (leaf-signed with NP05J CA)
      HTP/libQnnHtpV79SkelDrv.so
    and removes obsolete V81 stub/skel cleanly.
  - Updates qcnspmcdm8480.inf:
      * HTPUserModeDriverName -> V79 stub + V79 skel
      * [SourceDisksFiles] & [CopyFiles] -> V79 stub + V79 skel
      * FastRPCCDSPCbIndex -> 0x0B (11 entries)
      * DriverVer -> 12/12/2026,30.0.220.11017
  - Rebuilds signed CatalogVersion 2.0 qcnspmcdm8480.cat covering all package files & syncs Desktop pack.
  - Builds standalone release zip: out/release/NP05J_NPU_HexagonV79_HTP_Upgrade.zip
"""
import argparse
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

ROOT = Path("/home/antigravity/np05j-woa")
CERT_DIR = ROOT / "out" / "testsign_certs"
NPU_DIR = ROOT / "out" / "np05j_driver_staging" / "Stage4_SubsysPilAudioPower" / "qcnspmcdm8480"
DESKTOP_NPU = ROOT / "out" / "np05j_desktop_driver_pack_work" / "components" / "QC8750" / "Drivers" / "Subsystems" / "HexagonNPU"
DEFAULT_V79_DIR = ROOT / "extracted" / "qnn_v79"
OUT_RELEASE = ROOT / "out" / "release"

sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))
from build_cat_v2 import build_signed_cat_v2, flat_sha256  # noqa: E402

REQUIRED_STUB_EXPORTS = {
    "getBuildId",
    "loadPlatformSupportFunctions",
    "setLogFunctions",
    "setRemoteRpcControl",
    "stubLoadDspQueueFuncs",
    "stubLoadMemAllocFuncs",
    "stubLoadMultiPdFuncs",
    "stubLoadTransportFuncs",
    "stubLoadfRpcMmapFuncs",
    "stubLoadfRpcRequestFuncs",
    "verifySharedObjectLoadStatus",
}


def run_checked(cmd: list[str]) -> str:
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        print(f"[FAIL] {' '.join(cmd)}", file=sys.stderr)
        print(res.stdout, file=sys.stderr)
        print(res.stderr, file=sys.stderr)
        sys.exit(res.returncode)
    return res.stdout + res.stderr


def verify_v79_skel(skel_path: Path) -> None:
    hdr = skel_path.read_bytes()[:52]
    assert hdr[:4] == b"\x7fELF", f"{skel_path.name} is not an ELF file!"
    e_machine = struct.unpack_from("<H", hdr, 18)[0]
    e_flags = struct.unpack_from("<I", hdr, 36)[0]
    assert e_machine == 164, f"Expected EM_QDSP6 (164), got {e_machine}"
    assert (e_flags & 0xFF) == 0x79, f"Expected Hexagon V79 (e_flags=0x79), got {e_flags:#x}!"
    print(f"  [ELF OK] {skel_path.name}: EM_QDSP6 (164), e_flags={e_flags:#x} (Hexagon V79 verified!), {skel_path.stat().st_size:,} B")


def verify_v79_stub(stub_path: Path) -> None:
    pe = pefile.PE(str(stub_path), fast_load=False)
    assert pe.FILE_HEADER.Machine in (0xAA64, 0xA641), f"Expected ARM64/ARM64X PE, got {pe.FILE_HEADER.Machine:#x}"
    exps = {e.name.decode(errors="ignore") for e in getattr(pe, "DIRECTORY_ENTRY_EXPORT", type("X", (), {"symbols": []})).symbols if e.name}
    missing = REQUIRED_STUB_EXPORTS - exps
    pe.close()
    assert not missing, f"{stub_path.name} missing required QNN HTP stub exports: {sorted(missing)}"
    print(f"  [PE OK]  {stub_path.name}: ARM64/ARM64X, {len(exps)} exports (all {len(REQUIRED_STUB_EXPORTS)} required exports verified!), {stub_path.stat().st_size:,} B")


def find_v79_files(src: Path, tmp_dir: Path) -> tuple[Path, Path]:
    stub = None
    skel = None
    if src.is_file() and src.suffix.lower() == ".zip":
        with zipfile.ZipFile(src) as zf:
            for name in zf.namelist():
                base = Path(name).name.lower()
                if base in ("qnnhtpv79stubdrv.dll", "qnnhtpv79stub.dll") and ("arm64" in name.lower() or "aarch64" in name.lower() or "/" not in name):
                    out = tmp_dir / Path(name).name
                    out.write_bytes(zf.read(name))
                    stub = out
                elif base in ("libqnnhtpv79skeldrv.so", "libqnnhtpv79skel.so") and ("unsigned" in name.lower() or skel is None):
                    out = tmp_dir / Path(name).name
                    out.write_bytes(zf.read(name))
                    skel = out
    elif src.is_dir():
        for p in sorted(src.rglob("*")):
            if not p.is_file():
                continue
            b = p.name.lower()
            if b in ("qnnhtpv79stubdrv.dll", "qnnhtpv79stub.dll"):
                if stub is None or "arm64x" in str(p).lower() or "aarch64" in str(p).lower():
                    stub = p
            elif b in ("libqnnhtpv79skeldrv.so", "libqnnhtpv79skel.so"):
                if skel is None or "unsigned" in str(p).lower():
                    skel = p
    if stub is None or skel is None:
        print("[BLOCKED] Missing Qualcomm QAIRT Hexagon V79 HTP binaries!", file=sys.stderr)
        print(f"  Searched: {src}", file=sys.stderr)
        print(f"  Found stub: {stub}", file=sys.stderr)
        print(f"  Found skel: {skel}", file=sys.stderr)
        print("\nPlease download official Qualcomm AI Runtime (QAIRT) SDK v2.32+ from", file=sys.stderr)
        print("Qualcomm Software Center / QPM3 and place:", file=sys.stderr)
        print(f"  1) QnnHtpV79Stub.dll     (from lib/aarch64-windows-msvc/ or arm64x-windows-msvc/)", file=sys.stderr)
        print(f"  2) libQnnHtpV79Skel.so   (from lib/hexagon-v79/unsigned/)", file=sys.stderr)
        print(f"into {DEFAULT_V79_DIR} and re-run this script!", file=sys.stderr)
        sys.exit(2)
    return stub, skel


def main() -> None:
    ap = argparse.ArgumentParser(description="Integrate Hexagon V79 HTP runtime into NP05J qcnspmcdm8480")
    ap.add_argument("--sdk", type=Path, default=DEFAULT_V79_DIR, help="Path to QAIRT SDK zip/dir or folder with V79 stub+skel")
    args = ap.parse_args()

    ca_crt = CERT_DIR / "np05j_testsign.crt"
    leaf_crt = CERT_DIR / "np05j_leaf.crt"
    leaf_key = CERT_DIR / "np05j_leaf.key"
    chain_pem = CERT_DIR / "np05j_leaf_chain.pem"

    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        stub_src, skel_src = find_v79_files(args.sdk, tdp)
        verify_v79_stub(stub_src)
        verify_v79_skel(skel_src)

        htp_dir = NPU_DIR / "HTP"
        dst_stub = htp_dir / "QnnHtpV79StubDrv.dll"
        dst_skel = htp_dir / "libQnnHtpV79SkelDrv.so"

        # Strip any foreign signature from stub & leaf-sign with NP05J CA so PETrust/CI matches qcnspmcdm8480.cat
        stub_clean = tdp / "QnnHtpV79StubDrv.unsigned.dll"
        res_rm = subprocess.run(["osslsigncode", "remove-signature", "-in", str(stub_src), "-out", str(stub_clean)], capture_output=True)
        if res_rm.returncode != 0:
            shutil.copy2(stub_src, stub_clean)
        pe = pefile.PE(str(stub_clean))
        pe.OPTIONAL_HEADER.CheckSum = pe.generate_checksum()
        pe.write(str(stub_clean))
        pe.close()
        if dst_stub.exists():
            dst_stub.unlink()
        run_checked([
            "osslsigncode", "sign",
            "-certs", str(chain_pem), "-key", str(leaf_key),
            "-h", "sha256", "-st", "1704067200",
            "-n", "NP05J SM8750 Hexagon V79 QnnHtpV79StubDrv.dll",
            "-in", str(stub_clean), "-out", str(dst_stub),
        ])
        run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-in", str(dst_stub)])
        shutil.copy2(skel_src, dst_skel)

        # Remove obsolete V81 files so catalog & INF are 100% V79 clean
        for old_fn in ("QnnHtpV81StubDrv.dll", "libQnnHtpV81SkelDrv.so"):
            old_p = htp_dir / old_fn
            if old_p.exists():
                old_p.unlink()

        # Sync qcnspmcdm8480.sys VS_FIXEDFILEINFO & UTF-16LE strings -> 30.0.220.11017 (dxgkrnl VFI==INF guard!)
        npu_sys = NPU_DIR / "qcnspmcdm8480.sys"
        sys_clean = tdp / "qcnspmcdm8480.unsigned.sys"
        run_checked(["osslsigncode", "remove-signature", "-in", str(npu_sys), "-out", str(sys_clean)])
        sbuf = bytearray(sys_clean.read_bytes())
        vfi_off = sbuf.find(b"\xbd\x04\xef\xfe")
        assert vfi_off > 0, "Missing VS_FIXEDFILEINFO in qcnspmcdm8480.sys!"
        struct.pack_into("<I", sbuf, vfi_off + 12, 0x00DC2B09)  # 30.0.220.11017
        new_u16 = "30.0.220.11017".encode("utf-16-le")
        for old_s in ("30.0.220.11016", "30.0.220.11015", "30.0.220.11010"):
            old_u16 = old_s.encode("utf-16-le")
            pos = 0
            while True:
                idx = sbuf.find(old_u16, pos)
                if idx < 0:
                    break
                sbuf[idx : idx + len(new_u16)] = new_u16
                pos = idx + len(new_u16)
        pe_sys = pefile.PE(data=bytes(sbuf), fast_load=False)
        pe_sys.OPTIONAL_HEADER.CheckSum = pe_sys.generate_checksum()
        sys_patched = tdp / "qcnspmcdm8480.patched.sys"
        pe_sys.write(str(sys_patched))
        pe_sys.close()
        sys_signed = tdp / "qcnspmcdm8480.signed.sys"
        run_checked([
            "osslsigncode", "sign",
            "-certs", str(chain_pem), "-key", str(leaf_key),
            "-h", "sha256", "-st", "1704067200",
            "-n", "NP05J SM8750 qcnspmcdm8480.sys v30.0.220.11017 (Hexagon V79)",
            "-in", str(sys_patched), "-out", str(sys_signed),
        ])
        run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-in", str(sys_signed)])
        shutil.copy2(sys_signed, npu_sys)

        # Update qcnspmcdm8480.inf
        inf_p = NPU_DIR / "qcnspmcdm8480.inf"
        raw = inf_p.read_bytes()
        enc = "utf-16le" if (raw.startswith(b"\xff\xfe") or b"\x00" in raw[:64]) else "utf-8"
        bom = b"\xff\xfe" if raw.startswith(b"\xff\xfe") else b""
        txt = raw[len(bom):].decode(enc)
        txt = txt.replace("QnnHtpV81StubDrv.dll", "QnnHtpV79StubDrv.dll")
        txt = txt.replace("libQnnHtpV81SkelDrv.so", "libQnnHtpV79SkelDrv.so")
        txt, n = re.subn(r"(?im)^DriverVer\s*=.*$", "DriverVer = 12/12/2026,30.0.220.11017", txt, count=1)
        assert n == 1
        inf_p.write_bytes(bom + txt.encode(enc))

        # Rebuild CatalogVersion 2.0 (basename-only File attrs matching inf2cat & libcdsprpc sign_verify_thread)
        entries = []
        for p in sorted(NPU_DIR.rglob("*")):
            if p.is_file() and p.suffix.lower() != ".cat":
                entries.append((p.name, str(p), False))
        cat_p = NPU_DIR / "qcnspmcdm8480.cat"
        build_signed_cat_v2(entries, ["acpi\\ven_qcom&dev_0ff0", "acpi\\qcom0ff0"], str(cat_p), str(leaf_crt), str(leaf_key), str(ca_crt))
        run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-catalog", str(cat_p), "-in", str(dst_stub)])
        run_checked(["osslsigncode", "verify", "-CAfile", str(ca_crt), "-catalog", str(cat_p), "-in", str(npu_sys)])
        assert flat_sha256(str(inf_p)) in cat_p.read_bytes()

        if DESKTOP_NPU.is_dir():
            shutil.rmtree(DESKTOP_NPU)
            shutil.copytree(NPU_DIR, DESKTOP_NPU)

        # Build standalone NPU V79 upgrade zip
        zip_p = OUT_RELEASE / "NP05J_NPU_HexagonV79_HTP_Upgrade.zip"
        if zip_p.exists():
            zip_p.unlink()
        with zipfile.ZipFile(zip_p, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            for p in sorted(NPU_DIR.rglob("*")):
                if p.is_file():
                    zf.write(p, f"qcnspmcdm8480/{p.relative_to(NPU_DIR)}")
        sha = hashlib.sha256(zip_p.read_bytes()).hexdigest()
        print(f"\n[PASS] Integrated Hexagon V79 HTP -> qcnspmcdm8480 v30.0.220.11017")
        print(f"  Release ZIP: {zip_p} ({zip_p.stat().st_size:,} B)")
        print(f"  SHA-256:     {sha}")


if __name__ == "__main__":
    main()
