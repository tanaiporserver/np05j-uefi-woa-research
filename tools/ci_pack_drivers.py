#!/usr/bin/env python3
"""
ci_pack_drivers.py — Generate auxiliary open-source driver payloads, build CatalogVersion 2.0
.cat files, verify signatures with osslsigncode, and pack all built custom ARM64 drivers/tools
into a CRC-verified release zip with zero private keys.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WIN_DRV = ROOT / "windows-drivers"
CERT_DIR = ROOT / "out" / "testsign_certs"

sys.path.insert(0, str(ROOT / "tools" / "qcdx8480_analyzer"))
from build_cat_v2 import build_signed_cat_v2  # noqa: E402

SKIP_DIRS = {
    "8480_crd_adapted",
    "Common",
    "Np05jBootShell",
    "Np05jWhpGunyah",
}
FORBIDDEN_SUFFIXES = (".key", ".pfx", ".p12")


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run_checked(cmd: list[str]) -> str:
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed (rc={res.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res.stdout + res.stderr


def read_inf_text(inf_path: Path) -> str:
    raw = inf_path.read_bytes()
    if raw[:2] == b"\xff\xfe":
        return raw.decode("utf-16le", errors="ignore")
    if b"\x00" in raw[:200]:
        return raw.decode("utf-16le", errors="ignore")
    return raw.decode("utf-8", errors="ignore")


def parse_inf(inf_path: Path) -> tuple[str | None, list[str], list[str]]:
    """Return (catalog_file, source_disks_files, hwids)."""
    txt = read_inf_text(inf_path)
    cat_file: str | None = None
    src_files: list[str] = []
    hwids: list[str] = []
    section = ""
    for line in txt.splitlines():
        st = line.strip()
        if not st or st.startswith(";"):
            continue
        if st.startswith("[") and st.endswith("]"):
            section = st[1:-1].strip().lower()
            continue
        if section == "version" and "=" in st:
            k, v = st.split("=", 1)
            if k.strip().lower() == "catalogfile":
                cat_file = v.split(";", 1)[0].strip()
        elif section == "sourcedisksfiles" and "=" in st:
            fn = st.split("=", 1)[0].strip()
            if fn and fn not in src_files:
                src_files.append(fn)
        m = re.search(
            r"(ACPI\\[^\s,;]+|ROOT\\[^\s,;]+|HID\\[^\s,;]+|USB\\[^\s,;]+|PCI\\[^\s,;]+|BTH\\[^\s,;]+|SWD\\[^\s,;]+)",
            st,
            re.I,
        )
        if m:
            hw = m.group(1)
            if hw not in hwids:
                hwids.append(hw)
    return cat_file, src_files, hwids


def build_aux_payloads() -> None:
    print("=== [1/3] Building open-source auxiliary payloads (.ppkg, ADC1.bin, SMMC.bin) ===")
    aux_cmds = [
        [
            sys.executable,
            str(ROOT / "tools" / "build_ppmsettings_8750_ppkg.py"),
            "-o", str(WIN_DRV / "qcpep8750" / "PPMSettings-8750Profiles.wd.ppkg"),
        ],
        [
            sys.executable,
            str(ROOT / "tools" / "build_adc1_8750_bin.py"),
            "--bin-only", str(WIN_DRV / "qcadc8750" / "ADC1.bin"),
        ],
        [
            sys.executable,
            str(ROOT / "tools" / "build_smmc_8750_bin.py"),
            "-o", str(WIN_DRV / "qcsmmu8750" / "SMMC.bin"),
        ],
    ]
    for cmd in aux_cmds:
        out = run_checked(cmd)
        if out.strip():
            print(out.strip())


def find_payload(drv_dir: Path, name: str) -> Path | None:
    direct = drv_dir / name
    if direct.is_file():
        return direct
    if drv_dir.name == "Np05jUsbHostExt" and name == "Np05jUsbFnFilter.sys":
        sib = WIN_DRV / "Np05jUsbFnFilter" / "Np05jUsbFnFilter.sys"
        if sib.is_file():
            return sib
    return None


def verify_osslsigncode(args: list[str], label: str) -> None:
    res = subprocess.run(["osslsigncode", "verify", *args], capture_output=True, text=True)
    combined = res.stdout + res.stderr
    if res.returncode != 0 or "Succeeded" not in combined:
        raise RuntimeError(f"osslsigncode verify failed for {label} (rc={res.returncode}):\n{combined}")


def pack_drivers(out_dir: Path, zip_name: str, skip_build: bool) -> Path:
    if not skip_build:
        build_aux_payloads()

    ca_crt = CERT_DIR / "np05j_testsign.crt"
    leaf_crt = CERT_DIR / "np05j_leaf.crt"
    leaf_key = CERT_DIR / "np05j_leaf.key"
    for p in (ca_crt, leaf_crt, leaf_key):
        if not p.is_file():
            raise SystemExit(f"[ERROR] Missing signing certificate/key: {p} (run ci_ensure_testsign_certs.py first)")

    out_dir.mkdir(parents=True, exist_ok=True)
    stage_dir = out_dir / "_drivers_stage"
    if stage_dir.exists():
        shutil.rmtree(stage_dir)
    stage_dir.mkdir(parents=True, exist_ok=True)

    print("=== [2/3] Staging drivers, generating CatalogVersion 2.0 .cat, and verifying signatures ===")
    manifest_drivers: list[dict] = []
    warnings: list[str] = []

    for drv_dir in sorted(p for p in WIN_DRV.iterdir() if p.is_dir()):
        if drv_dir.name in SKIP_DIRS:
            continue
        infs = sorted(drv_dir.glob("*.inf"))
        if not infs:
            continue

        inf_path = infs[0]
        cat_name, src_files, hwids = parse_inf(inf_path)
        if not cat_name:
            warnings.append(f"{drv_dir.name}: no CatalogFile declared in {inf_path.name}; staging INF only")

        # Require primary PE (.sys/.dll) when INF lists one
        pe_declared = [f for f in src_files if f.lower().endswith((".sys", ".dll"))]
        pe_missing = [f for f in pe_declared if find_payload(drv_dir, f) is None]
        if pe_missing:
            msg = f"{drv_dir.name}: skipping (missing compiled PE: {', '.join(pe_missing)})"
            print(f"  [SKIP] {msg}")
            warnings.append(msg)
            continue

        dst_dir = stage_dir / drv_dir.name
        dst_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(inf_path, dst_dir / inf_path.name)

        cat_entries: list[tuple[str, str, bool]] = [(inf_path.name, str(dst_dir / inf_path.name), False)]
        staged_files: list[str] = [inf_path.name]
        missing_aux: list[str] = []

        for fn in src_files:
            found = find_payload(drv_dir, fn)
            if found is None:
                msg = f"{drv_dir.name}: optional/proprietary aux file missing: {fn}"
                print(f"  [WARN] {msg}")
                warnings.append(msg)
                missing_aux.append(fn)
                continue
            dst_fn = dst_dir / fn
            shutil.copy2(found, dst_fn)
            cat_entries.append((fn, str(dst_fn), False))
            staged_files.append(fn)

        cat_verified = False
        if cat_name:
            cat_path = dst_dir / cat_name
            build_signed_cat_v2(
                cat_entries,
                [h.lower() for h in hwids] if hwids else ["root\\unknown"],
                str(cat_path),
                str(leaf_crt),
                str(leaf_key),
                str(ca_crt),
            )
            verify_osslsigncode(["-CAfile", str(ca_crt), "-in", str(cat_path)], f"{drv_dir.name}/{cat_name}")
            for fn in staged_files:
                if fn.lower().endswith((".sys", ".dll")):
                    verify_osslsigncode(
                        ["-CAfile", str(ca_crt), "-catalog", str(cat_path), "-in", str(dst_dir / fn)],
                        f"{drv_dir.name}/{fn} (via {cat_name})",
                    )
            staged_files.append(cat_name)
            cat_verified = True

        file_hashes = {fn: sha256_file(dst_dir / fn) for fn in sorted(staged_files)}
        manifest_drivers.append({
            "name": drv_dir.name,
            "inf": inf_path.name,
            "catalog": cat_name,
            "hwids": hwids,
            "files": file_hashes,
            "missing_aux": missing_aux,
            "catalog_verified": cat_verified,
        })
        print(f"  [PASS] {drv_dir.name}: {len(staged_files)} files (cat_verified={cat_verified})")

    # Stage standalone tools & export drivers
    extras: list[tuple[Path, str]] = [
        (WIN_DRV / "Np05jControlCenter" / "np05jctl.exe", "tools/np05jctl.exe"),
        (WIN_DRV / "Np05jControlCenter" / "Np05jHwDaemon.exe", "tools/Np05jHwDaemon.exe"),
        (WIN_DRV / "Np05jSmmu500" / "build" / "np05j_smmu500.sys", "exports/Np05jSmmu500/np05j_smmu500.sys"),
        (WIN_DRV / "Np05jAudioDspApo" / "Np05jAudioDspApo.dll", "exports/Np05jAudioDspApo/Np05jAudioDspApo.dll"),
        (WIN_DRV / "Np05jGunyahVmm" / "np05j_gunyah_vmm.exe", "tools/np05j_gunyah_vmm.exe"),
    ]
    staged_extras: dict[str, str] = {}
    for src, rel_arc in extras:
        if src.is_file():
            dst = stage_dir / rel_arc
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
            staged_extras[rel_arc] = sha256_file(dst)
            print(f"  [EXTRA] {rel_arc} ({dst.stat().st_size:,} B)")

    # Public certificates ONLY (NEVER private .key / .pem!)
    certs_dst = stage_dir / "certs"
    certs_dst.mkdir(parents=True, exist_ok=True)
    for pub_name in ("np05j_testsign.crt", "np05j_leaf.crt"):
        src = CERT_DIR / pub_name
        shutil.copy2(src, certs_dst / pub_name)

    # Copy Studio Audio DSP release zip alongside main artifact if built
    apo_zip = ROOT / "out" / "release" / "NP05J_Audio_Studio_DSP_v1.0.zip"
    if apo_zip.is_file():
        shutil.copy2(apo_zip, out_dir / apo_zip.name)
        print(f"  [SIDE-ARTIFACT] Copied {apo_zip.name} to {out_dir}")

    # Write manifest & SHA256SUMS.txt
    manifest = {
        "drivers_count": len(manifest_drivers),
        "drivers": manifest_drivers,
        "extras": staged_extras,
        "warnings": warnings,
    }
    (stage_dir / "drivers_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    sums_lines: list[str] = []
    for f in sorted(p for p in stage_dir.rglob("*") if p.is_file()):
        rel = f.relative_to(stage_dir).as_posix()
        sums_lines.append(f"{sha256_file(f)}  {rel}")
    (stage_dir / "SHA256SUMS.txt").write_text("\n".join(sums_lines) + "\n", encoding="utf-8")

    # Pack zip + fail-closed CRC & secret-extension check
    print(f"=== [3/3] Packing {out_dir / zip_name} ===")
    zip_path = out_dir / zip_name
    tmp_zip = zip_path.with_suffix(".zip.tmp")
    if tmp_zip.exists():
        tmp_zip.unlink()
    with zipfile.ZipFile(tmp_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for f in sorted(p for p in stage_dir.rglob("*") if p.is_file()):
            zf.write(f, f.relative_to(stage_dir).as_posix())

    with zipfile.ZipFile(tmp_zip, "r") as zf:
        bad = zf.testzip()
        assert bad is None, f"Corrupt zip member: {bad}"
        leaks = [n for n in zf.namelist() if n.lower().endswith(FORBIDDEN_SUFFIXES)]
        assert not leaks, f"Forbidden key file leaked into zip: {leaks}"
        member_count = len(zf.namelist())

    tmp_zip.replace(zip_path)
    (out_dir / "drivers_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    shutil.rmtree(stage_dir)

    print(
        f"[PASS] {zip_path.name}: {member_count} files, {zip_path.stat().st_size:,} B "
        f"| drivers={len(manifest_drivers)} | extras={len(staged_extras)} "
        f"| SHA256={sha256_file(zip_path)}"
    )
    if warnings:
        print(f"  ({len(warnings)} warnings recorded in drivers_manifest.json)")
    return zip_path


def main() -> int:
    ap = argparse.ArgumentParser(description="Catalog-sign, verify, and pack custom NP05J ARM64 drivers")
    ap.add_argument("--out-dir", type=Path, default=ROOT / "out" / "ci-artifacts")
    ap.add_argument("--zip-name", type=str, default="np05j-custom-drivers-arm64.zip")
    ap.add_argument("--skip-build", action="store_true", help="Skip rebuilding aux payloads (.ppkg, ADC1.bin, SMMC.bin)")
    args = ap.parse_args()
    pack_drivers(args.out_dir, args.zip_name, args.skip_build)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
