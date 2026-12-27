#!/usr/bin/env python3
"""
ci_prepare_uefi.py — Reconstruct Mu-Silicium from pinned upstream commits + uefi/patches + uefi/overlay,
compile DTB/ACPI/BootShim, optionally extract proprietary Binaries/np05j, build full boot images OR
open-source NP05J UEFI DXE/App modules, and pack a CRC-verified release zip.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

MU_REPO = "https://github.com/Project-Silicium/Mu-Silicium.git"
MU_COMMIT = "5588e3fe68159d37e795c42c7840e323d06b8dc2"
BASECORE_COMMIT = "6500085b307d2ff2b3631d58a53a48e6719a3a32"
ACPI_COMMIT = "86d89f324e493588086a89abd5789c89f99d7eb8"

OSS_SUBMODULES = [
    "Common/Mu",
    "Common/Mu_OEM_Sample",
    "Mu_Basecore",
    "Silicium-ACPI",
    "Silicon/Silicium/OpensslPkg/Library/OpensslLib/openssl",
]


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run_checked(cmd: list[str], cwd: Path | None = None, env: dict[str, str] | None = None) -> None:
    print(f"+ {' '.join(cmd)}", flush=True)
    res = subprocess.run(cmd, cwd=cwd, env=env)
    if res.returncode != 0:
        raise RuntimeError(f"Command failed (rc={res.returncode}): {' '.join(cmd)}")


def clone_and_overlay(mu_dir: Path) -> None:
    print("=== [1/6] Cloning pinned Mu-Silicium & open-source submodules ===")
    if mu_dir.exists():
        shutil.rmtree(mu_dir)
    run_checked(["git", "clone", MU_REPO, str(mu_dir)])
    run_checked(["git", "-C", str(mu_dir), "checkout", MU_COMMIT])
    run_checked(["git", "-C", str(mu_dir), "submodule", "update", "--init", "--depth", "1", *OSS_SUBMODULES])

    # Ensure exact pinned commits for Mu_Basecore & Silicium-ACPI
    for sub, sha in (("Mu_Basecore", BASECORE_COMMIT), ("Silicium-ACPI", ACPI_COMMIT)):
        sub_dir = mu_dir / sub
        rc = subprocess.run(["git", "-C", str(sub_dir), "cat-file", "-e", f"{sha}^{{commit}}"]).returncode
        if rc != 0:
            run_checked(["git", "-C", str(sub_dir), "fetch", "--depth", "1", "origin", sha])
        run_checked(["git", "-C", str(sub_dir), "checkout", sha])

    print("=== [2/6] Applying NP05J patches & overlay ===")
    run_checked(["git", "-C", str(mu_dir), "apply", str(ROOT / "uefi" / "patches" / "mu-silicium.patch")])
    run_checked(["git", "-C", str(mu_dir / "Mu_Basecore"), "apply", str(ROOT / "uefi" / "patches" / "mu-basecore.patch")])
    shutil.copytree(ROOT / "uefi" / "overlay", mu_dir, dirs_exist_ok=True)


def safe_extract_binaries(archive: Path, mu_dir: Path) -> Path:
    print(f"=== Extracting proprietary Binaries archive: {archive} ===")
    dst_root = mu_dir / "Binaries"
    dst_root.mkdir(parents=True, exist_ok=True)

    def _safe_rel(name: str) -> Path | None:
        clean = name.replace("\\", "/").lstrip("./")
        if not clean or clean.endswith("/"):
            return None
        parts = [p for p in clean.split("/") if p]
        if any(p == ".." for p in parts) or clean.startswith("/"):
            raise RuntimeError(f"Unsafe archive member path rejected: {name}")
        if len(parts) >= 2 and parts[0] == "Binaries" and parts[1] == "np05j":
            return Path(*parts[1:])
        if parts[0] == "np05j":
            return Path(*parts)
        return Path("np05j", *parts)

    lname = archive.name.lower()
    if lname.endswith(".zip"):
        with zipfile.ZipFile(archive, "r") as zf:
            for info in zf.infolist():
                rel = _safe_rel(info.filename)
                if rel is None:
                    continue
                target = dst_root / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info, "r") as src, target.open("wb") as out:
                    shutil.copyfileobj(src, out)
    elif lname.endswith(".tar.zst") or lname.endswith(".tzst"):
        # Extract via system tar --zstd into temp dir, then safely copy np05j tree
        import tempfile
        with tempfile.TemporaryDirectory(prefix="np05j_bin_") as td:
            tdp = Path(td)
            run_checked(["tar", "--zstd", "-xf", str(archive), "-C", str(tdp)])
            for p in sorted(tdp.rglob("*")):
                if not p.is_file():
                    continue
                rel = _safe_rel(p.relative_to(tdp).as_posix())
                if rel is None:
                    continue
                target = dst_root / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(p, target)
    else:
        with tarfile.open(archive, "r:*") as tf:
            for m in tf.getmembers():
                if not m.isfile():
                    continue
                rel = _safe_rel(m.name)
                if rel is None:
                    continue
                target = dst_root / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                src = tf.extractfile(m)
                if src is not None:
                    with src, target.open("wb") as out:
                        shutil.copyfileobj(src, out)

    np05j_dir = dst_root / "np05j"
    if not np05j_dir.is_dir() or not any(np05j_dir.rglob("*.efi")):
        raise RuntimeError(f"Extracted Binaries archive does not contain .efi files under {np05j_dir}")
    print(f"[PASS] Extracted Binaries/np05j into {np05j_dir}")
    return np05j_dir


def install_pip_requirements(mu_dir: Path) -> None:
    req = mu_dir / "pip-requirements.txt"
    if not req.is_file():
        return
    try:
        import edk2toolext  # noqa: F401
        import coloredlogs  # noqa: F401
        return
    except ImportError:
        pass
    cmd = [sys.executable, "-m", "pip", "install", "--break-system-packages", "-r", str(req)]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        # Fallback if a pinned wheel (e.g. regex) is unavailable for runner Python version
        print("[WARN] Exact pip-requirements install failed; retrying with unpinned regex...", flush=True)
        lines = [
            "regex" if l.strip().startswith("regex==") else l
            for l in req.read_text(encoding="utf-8").splitlines()
        ]
        tmp_req = ROOT / "out" / "ci_pip_req_fallback.txt"
        tmp_req.parent.mkdir(parents=True, exist_ok=True)
        tmp_req.write_text("\n".join(lines) + "\n", encoding="utf-8")
        run_checked([sys.executable, "-m", "pip", "install", "--break-system-packages", "-r", str(tmp_req)])


def generate_oss_build_files(mu_dir: Path) -> tuple[Path, Path]:
    pkg_dir = mu_dir / "Platforms" / "ZTE" / "np05jPkg"
    dsc_src = (pkg_dir / "np05j.dsc").read_text(encoding="utf-8")
    dsc_oss = re.sub(
        r"^(\s*FLASH_DEFINITION\s*=.*)$",
        r"  # CI OSS build (no Binaries/np05j): \1",
        dsc_src,
        flags=re.MULTILINE,
    )
    dsc_oss_path = pkg_dir / "np05j_oss.dsc"
    dsc_oss_path.write_text(dsc_oss, encoding="utf-8")

    dev_src = (pkg_dir / "DeviceBuild.py").read_text(encoding="utf-8")
    dev_oss = dev_src.replace(
        'RequiredSubmodule ("Binaries", True),',
        '# CI OSS build: Binaries submodule omitted',
    )
    dev_oss = dev_oss.replace("np05jPkg/np05j.dsc", "np05jPkg/np05j_oss.dsc")
    dev_oss_path = pkg_dir / "DeviceBuildOss.py"
    dev_oss_path.write_text(dev_oss, encoding="utf-8")
    return dsc_oss_path, dev_oss_path


def build_uefi(mu_dir: Path, modes: list[str], stage: int, stage_dir: Path) -> dict:
    install_pip_requirements(mu_dir)
    env = os.environ.copy()
    env.setdefault("CLANGPDB_AARCH64_PREFIX", "aarch64-linux-gnu-")

    has_bins = (mu_dir / "Binaries" / "np05j").is_dir() and any((mu_dir / "Binaries" / "np05j").rglob("*.efi"))
    result: dict = {"kind": "full" if has_bins else "oss", "modes": {}, "efi_modules": []}

    if has_bins:
        print(f"=== [6/6] Building FULL Mu-Silicium bootable UEFI images ({modes}) ===")
        for mode in modes:
            run_checked([sys.executable, "build_uefi.py", "-d", "np05j", "-r", mode], cwd=mu_dir, env=env)
            boot_img = mu_dir / "Mu-np05j.img"
            uefi_fd = mu_dir / "Build" / "np05jPkg" / f"{mode}_CLANGPDB" / "FV" / "SILICIUM_UEFI.fd"
            dst_img = stage_dir / f"boot-np05j-{mode.lower()}-s{stage}.img"
            dst_fd = stage_dir / f"SILICIUM_UEFI_{mode}.fd"
            shutil.copy2(boot_img, dst_img)
            shutil.copy2(uefi_fd, dst_fd)
            result["modes"][mode] = {
                "boot_img": dst_img.name,
                "boot_img_bytes": dst_img.stat().st_size,
                "boot_img_sha256": sha256_file(dst_img),
                "uefi_fd": dst_fd.name,
                "uefi_fd_sha256": sha256_file(dst_fd),
            }
        buildlog = mu_dir / "Build" / "BUILDLOG_np05jPkg.txt"
        if buildlog.is_file():
            shutil.copy2(buildlog, stage_dir / "BUILDLOG_np05jPkg.txt")
    else:
        print(f"=== [6/6] Binaries/np05j absent -> compiling OPEN-SOURCE NP05J UEFI DXEs/Apps ({modes}) ===")
        _, dev_oss_path = generate_oss_build_files(mu_dir)
        for mode in modes:
            run_checked([sys.executable, str(dev_oss_path), "--setup", "-t", mode], cwd=mu_dir, env=env)
            run_checked([sys.executable, str(dev_oss_path), "--update", "-t", mode], cwd=mu_dir, env=env)
            run_checked([
                sys.executable, str(dev_oss_path),
                f"TARGET={mode}",
                "ENABLE_SECUREBOOT=0",
                "FD_BASE=0xA7100000",
                "FD_SIZE=0x300000",
                "FD_BLOCKS=0x300",
                "DEVICE_MODEL=0",
            ], cwd=mu_dir, env=env)
            out_mode_dir = mu_dir / "Build" / "np05jPkg" / f"{mode}_CLANGPDB" / "AARCH64" / "np05jPkg"
            efi_list = sorted(out_mode_dir.rglob("*.efi")) if out_mode_dir.is_dir() else []
            copied = 0
            for efi in efi_list:
                # Avoid duplicate DEBUG/OUTPUT dirs — collect top-level OUTPUT/*.efi or first occurrence
                if "DEBUG" in efi.parts and (efi.parent.parent / "OUTPUT" / efi.name).exists():
                    continue
                rel = efi.relative_to(out_mode_dir)
                dst = stage_dir / "efi" / mode / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(efi, dst)
                result["efi_modules"].append(f"efi/{mode}/{rel.as_posix()}")
                copied += 1
            result["modes"][mode] = {"oss_efi_count": copied}
            print(f"[PASS] OSS UEFI {mode}: collected {copied} compiled NP05J .efi modules")

    return result


def main() -> int:
    ap = argparse.ArgumentParser(description="Prepare, verify, build, and pack NP05J UEFI/ACPI")
    ap.add_argument("--mu-dir", type=Path, default=ROOT / "Mu-Silicium")
    ap.add_argument("--stage", type=int, default=5, choices=[1, 2, 3, 4, 5, 6])
    ap.add_argument("--s0ix", action="store_true", default=True)
    ap.add_argument("--no-s0ix", action="store_false", dest="s0ix")
    ap.add_argument("--build-mode", choices=["RELEASE", "DEBUG", "BOTH"], default="RELEASE")
    ap.add_argument("--binaries-archive", type=Path, default=None)
    ap.add_argument("--skip-clone", action="store_true")
    ap.add_argument("--compile-uefi", action="store_true", default=True)
    ap.add_argument("--no-compile-uefi", action="store_false", dest="compile_uefi")
    ap.add_argument("--out-dir", type=Path, default=ROOT / "out" / "ci-artifacts")
    args = ap.parse_args()

    mu_dir: Path = args.mu_dir.resolve()
    out_dir: Path = args.out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    if not args.skip_clone:
        clone_and_overlay(mu_dir)
    elif not mu_dir.is_dir():
        raise SystemExit(f"[ERROR] --skip-clone specified but {mu_dir} does not exist!")

    print("=== [3/6] Compiling DTB (np05j.dts -> np05j.dtb) ===")
    dts = mu_dir / "Resources" / "DTBs" / "np05j.dts"
    dtb = mu_dir / "Resources" / "DTBs" / "np05j.dtb"
    run_checked(["dtc", "-I", "dts", "-O", "dtb", "-q", "-o", str(dtb), str(dts)])

    print("=== [4/6] Verifying Memory Map & Compiling Staged ACPI Tables ===")
    memmap_c = mu_dir / "Platforms" / "ZTE" / "np05jPkg" / "Library" / "MemoryMapLib" / "MemoryMapLib.c"
    run_checked([sys.executable, str(ROOT / "tools" / "verify_memory_map.py"), str(memmap_c)])
    run_checked([sys.executable, str(ROOT / "tools" / "build_acpi.py"), "--verify-all"])
    acpi_cmd = [sys.executable, str(ROOT / "tools" / "build_acpi.py"), "--stage", str(args.stage)]
    if args.s0ix:
        acpi_cmd.append("--s0ix")
    run_checked(acpi_cmd)

    print("=== [5/6] Compiling BootShim ===")
    run_checked([
        "make", "-C", str(mu_dir / "BootShim"),
        "REQUIRES_KERNEL_HEADER=1",
        "FD_BASE=0xA7100000",
        "FD_SIZE=0x300000",
    ])

    if args.binaries_archive and args.binaries_archive.is_file():
        safe_extract_binaries(args.binaries_archive, mu_dir)

    stage_dir = out_dir / "_uefi_stage"
    if stage_dir.exists():
        shutil.rmtree(stage_dir)
    stage_dir.mkdir(parents=True, exist_ok=True)

    # Stage common outputs
    shutil.copy2(mu_dir / "BootShim" / "BootShim.bin", stage_dir / "BootShim.bin")
    shutil.copy2(dtb, stage_dir / "np05j.dtb")

    acpi_dst = stage_dir / "acpi"
    for sub in ("Silicon/Qualcomm/Pakala", "Platforms/ZTE/np05j"):
        src_sub = mu_dir / "Silicium-ACPI" / sub
        if not src_sub.is_dir():
            continue
        for p in sorted(src_sub.rglob("*")):
            if p.is_file() and p.suffix.lower() in (".aml", ".dsl", ".h"):
                dst = acpi_dst / sub / p.relative_to(src_sub)
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(p, dst)

    for rel_src, rel_dst in [
        ("uefi/UPSTREAM_REFS.md", "uefi/UPSTREAM_REFS.md"),
        ("uefi/patches/mu-silicium.patch", "uefi/patches/mu-silicium.patch"),
        ("uefi/patches/mu-basecore.patch", "uefi/patches/mu-basecore.patch"),
    ]:
        sp = ROOT / rel_src
        if sp.is_file():
            dp = stage_dir / rel_dst
            dp.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(sp, dp)

    modes = ["RELEASE", "DEBUG"] if args.build_mode == "BOTH" else [args.build_mode]
    uefi_info = {"kind": "acpi-only", "modes": {}, "efi_modules": []}
    if args.compile_uefi:
        uefi_info = build_uefi(mu_dir, modes, args.stage, stage_dir)

    manifest = {
        "stage": args.stage,
        "s0ix": args.s0ix,
        "build_mode": args.build_mode,
        "upstream_commits": {
            "mu_silicium": MU_COMMIT,
            "mu_basecore": BASECORE_COMMIT,
            "silicium_acpi": ACPI_COMMIT,
        },
        **uefi_info,
    }
    (stage_dir / "uefi_build_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    sums_lines = [
        f"{sha256_file(f)}  {f.relative_to(stage_dir).as_posix()}"
        for f in sorted(p for p in stage_dir.rglob("*") if p.is_file())
    ]
    (stage_dir / "SHA256SUMS.txt").write_text("\n".join(sums_lines) + "\n", encoding="utf-8")

    zip_name = (
        f"np05j-uefi-full-s{args.stage}.zip"
        if uefi_info["kind"] == "full"
        else f"np05j-uefi-acpi-oss-s{args.stage}.zip"
    )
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
        member_count = len(zf.namelist())

    tmp_zip.replace(zip_path)
    (out_dir / "uefi_build_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    shutil.rmtree(stage_dir)

    print(
        f"[PASS] {zip_path.name}: {member_count} files, {zip_path.stat().st_size:,} B "
        f"| kind={uefi_info['kind']} | SHA256={sha256_file(zip_path)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
