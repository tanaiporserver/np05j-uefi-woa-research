#!/usr/bin/env python3
"""Build NP05J DMA on v5 + SC8, never boot or flash a device."""
# SPDX-License-Identifier: BSD-2-Clause-Patent
from pathlib import Path
from hashlib import sha256
import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
from Tools.v5_image import BASES, DRIVERS, digest, need, files, align

HERE = Path(__file__).resolve().parent


def run(args, log, cwd, env):
    with log.open("w", encoding="utf-8") as dst:
        proc = subprocess.run([str(a) for a in args], cwd=cwd, env=env, stdout=dst, stderr=subprocess.STDOUT)
    if proc.returncode:
        print("\n".join(log.read_text(errors="replace").splitlines()[-22:]), file=sys.stderr)
        raise SystemExit(f"Build step failed ({proc.returncode}), see {log}")


def find_llvm():
    bins = [s for s in (os.environ.get("CLANG_BIN"), "/opt/homebrew/opt/llvm/bin",
                        "/usr/local/opt/llvm/bin") if s and Path(s).is_dir()]
    paths = os.pathsep.join(bins + [os.environ["PATH"]])
    result = {}
    for name in ("clang", "llvm-lib", "llvm-rc", "lld-link", "llvm-ar"):
        tool = shutil.which(name, path=paths)
        need(tool, f"missing {name}, set CLANG_BIN or PATH")
        result[name] = tool
    return result


def host_arch():
    arch = platform.machine().lower()
    return {"aarch64":"AARCH64","arm64":"AARCH64","x86_64":"X64","amd64":"X64"}[arch]


def source_filter(directory, names):
    return [n for n in names if n in ("bin","libs","__pycache__",".git",".DS_Store",
                                      "BrotliCompress","VfrCompile") or
            n.endswith((".o",".a",".d",".pyc",".obj",".exe"))]


def build(mu, base, out, work, jobs, with_test):
    core = mu / "Mu_Basecore"
    mk = mu / "Resources/Scripts/mkbootimg.py"
    need(core.is_dir() and mk.is_file(), "use --mu to specify a populated Mu-Silicium-np05j tree")
    need(not any(c.isspace() for c in str(work)+str(core)), "EDK2 paths must not contain whitespace")
    base_hash = digest(base.read_bytes())
    need(base_hash in BASES, f"expected verified v6b-sc8 or v5-sc8 boot.img, got {base_hash}")
    base_spec = BASES[base_hash]
    need(out / "boot.img" != base, "refuse to overwrite the input")
    out.mkdir(parents=True, exist_ok=True)
    logs = out / "logs"
    logs.mkdir(exist_ok=True)
    env = dict(os.environ)
    for key in ("WORKSPACE","PACKAGES_PATH","EDK_TOOLS_PATH","EDK_TOOLS_BIN","CONF_PATH",
                "PYTHONPATH","CLANG_BIN","TOOL_CHAIN_TAG","MAKEFLAGS","EDK2_PATH"):
        env.pop(key, None)
    env.update(PYTHON_COMMAND=sys.executable, PYTHONDONTWRITEBYTECODE="1")
    host = env.copy()
    if platform.system() == "Darwin":
        host["PATH"] = "/usr/bin:/bin:/usr/sbin:/sbin:" + env["PATH"]
        host.pop("CC", None)
    targets = ["GenSec", "GenFw", "GenFfs", "GenFv", "LzmaCompress", "VolInfo"]
    extdep_bin = core / "BaseTools/Bin/Mu-Basetools_extdep/Linux-x86"
    if platform.system() == "Linux" and extdep_bin.is_dir() and all((extdep_bin / t).is_file() for t in targets):
        apps = extdep_bin
    else:
        hostsrc = work / "BaseTools/Source/C"
        shutil.copytree(core / "BaseTools/Source/C", hostsrc, ignore=source_filter)
        run(["make", "-C", hostsrc, "-j", jobs, "HOST_ARCH="+host_arch(), "EDK2_PATH="+str(core),
             *targets], logs / "host.log", work, host)
        apps = hostsrc / "bin"
    config = work/"Conf"
    config.mkdir()
    for stem in ("build_rule", "target", "tools_def"):
        shutil.copyfile(core/"BaseTools/Conf"/(stem+".template"), config/(stem+".txt"))
    # Stage a single small board package and never reuse the checkout's Build or Conf.
    package = work/"np05jPkg/Sc8750xV5Dma"
    package.mkdir(parents=True)
    for glob in ("*.c","*.inf","*.dec","*.dsc","*.fdf"):
        for f in HERE.glob(glob):
            shutil.copyfile(f, package/f.name)
    shutil.copytree(HERE/"Include", package/"Include")
    if with_test:
        shutil.copytree(HERE/"Tests/Boot", package/"Tests/Boot")
        with (package/"Np05jSc8.dsc").open("a") as f:
            f.write("\n[Components]\n  np05jPkg/Sc8750xV5Dma/Tests/Boot/Sc8BootTest.inf\n")
    binpath = work/"toolbin"
    binpath.mkdir()
    llvm = find_llvm()
    for name, path in llvm.items():
        (binpath/name).symlink_to(path)
    wrappers = core/"BaseTools/BinWrappers/PosixLike"
    env.update(WORKSPACE=str(work), CONF_PATH=str(config), PACKAGES_PATH=str(core),
               PYTHONPATH=str(core/"BaseTools/Source/Python"), EDK_TOOLS_PATH=str(core/"BaseTools"),
               CLANG_BIN=str(binpath)+"/",
               PATH=os.pathsep.join([str(apps),str(binpath),str(wrappers),env["PATH"]]))
    run(["bash",wrappers/"build","-p","np05jPkg/Sc8750xV5Dma/Np05jSc8.dsc",
         "-b","RELEASE","-t","CLANGPDB","-a","AARCH64","-n",jobs], logs/"edk2.log", work, env)
    release = work/"Build/Np05jSc8/RELEASE_CLANGPDB"
    run([sys.executable,HERE/"Tools/v5_image.py","--base",base,"--extension",release/"FV/SC8.Fv",
         "--out",out,"--lzma",apps/"LzmaCompress","--mkbootimg",mk], logs/"image.log", work, env)
    shutil.copyfile(release/"FV/Guid.xref",out/"Guid.xref")
    run([apps/"VolInfo", "-x", "Guid.xref", "SC8.Fv"], logs/"volinfo.log", out, host)
    volume_summary = (logs / "volinfo.log").read_text(errors="replace")
    need("There are a total of 8 files in this FV" in volume_summary, "incomplete VolInfo parse")
    # FMMT reads the fully assembled v5 volume. Count the header padding file
    # and free space separately. VolInfo above checks only the component FV.
    fmmt = core/"BaseTools/Source/Python/FMMT/FMMT.py"
    run([sys.executable, fmmt, "-v", "FVMAIN.Fv", "-l", "layout.json"],
        logs/"fmmt.log", out, env)
    layout = json.loads((out/"layout.json").read_text())["FVMAIN.Fv"]["Files"][0]["FV0"]
    main_fv = (out/"FVMAIN.Fv").read_bytes()
    records = files(main_fv)
    observed = [next(iter(f.values())) for f in layout["Files"]]
    empty = observed.pop()
    used = align(records[-1].pos + len(records[-1].data), 8)
    need(empty["Type"]=="FFS_FREE_SPACE" and int(empty["Offset"],16)==used and
         int(empty["Size"],16)==len(main_fv)-used, "FMMT free area")
    need(len(observed)==len(records)==118, "FMMT file count")
    for row,f in zip(observed,records):
        need(row["Name"].upper()==f.id and int(row["Size"],16)==len(f.data) and
             int(row["Offset"],16)==f.pos, "FMMT mismatch " + f.id)
    meta = json.loads((out/"image.json").read_text())
    for name, info in zip(DRIVERS,meta["new_drivers"]):
        f = release/"AARCH64"/("Np05jSc"+name+"Dxe.efi")
        need(digest(f.read_bytes()) == info["pe_sha256"], f"{name} changed during packaging")
        (out/"Drivers").mkdir(exist_ok=True)
        shutil.copyfile(f, out/"Drivers"/f.name)
    if with_test:
        shutil.copyfile(release/"AARCH64/Sc8BootTest.efi",out/"Sc8BootTest.efi")
    report = dict(base_profile=base_spec["label"],base=base_hash,mkbootimg=digest(mk.read_bytes()),python=sys.version.split()[0],
                  llvm={k:subprocess.check_output([v,"--version"],text=True).splitlines()[0]
                        for k,v in llvm.items() if k in ("clang","lld-link")},
                  profile={str(p.relative_to(package)):sha256(p.read_bytes()).hexdigest()
                           for p in sorted(package.rglob("*")) if p.is_file()},
                  host_tools=targets,with_test=with_test,
                  volinfo_extension_files=8,fmmt_checked_ffs_including_pad=len(observed),
                  inner_fv_free_bytes=len(main_fv)-used,
                  fmmt_layout_sha256=digest((out/"layout.json").read_bytes()))
    (out/"build.json").write_text(json.dumps(report,indent=2)+"\n")
    print("SC8 DMA RELEASE",meta["bytes"],meta["sha256"],out/"boot.img")
    print("v5 + SC8 repack control matched byte-for-byte:",meta["control_identical"])


def main():
    arg = argparse.ArgumentParser(description=__doc__)
    arg.add_argument("--mu", type=Path, default=HERE.parents[3])
    arg.add_argument("--base", type=Path, required=True)
    arg.add_argument("--out", type=Path, required=True)
    arg.add_argument("--jobs", type=int, default=4)
    arg.add_argument("--with-test", action="store_true", help="build the separate QEMU test app outside the device image")
    arg.add_argument("--temp-root",type=Path,help="optional path for disposable EDK2 build")
    a = arg.parse_args()
    out = a.out.resolve()
    need(not out.exists() or (out.is_dir() and not any(out.iterdir())), "please select an empty output directory")
    need(1 <= a.jobs <= 32, "jobs should be in 1..32")
    with tempfile.TemporaryDirectory(prefix="sc8_",dir=a.temp_root) as wd:
        build(a.mu.resolve(), a.base.resolve(), out, Path(wd).resolve(), a.jobs, a.with_test)


if __name__ == "__main__":
    main()
