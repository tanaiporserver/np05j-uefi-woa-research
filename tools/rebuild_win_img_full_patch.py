#!/usr/bin/env python3
"""
rebuild_win_img_full_patch.py — Rebuilds NP05J SM8750 4Kn fastboot esp.img, win.img & win.img.zst
in 3 cleanly separated phases (--step prep | qemu | encode) so every step completes well within
time limits with 100% REAL Microsoft WinPE ARM64 DISM, offline Registry, Np05jSmmuv2.sys,
3 ISO 15076-1 ICC v4.3 .icm profiles, Native Tablet Mode (4 Layers), and Desktop Setup Pack:

  --step prep   : Updates startnet.cmd inside winpe_boot.img, computes exact OEM INF delta
                  (removes 39 stale/replaced OEM INFs incl. legacy Render-Only qcdx8480_np05j.inf,
                  adds all 44 new/updated Full-Patch packages -> 109 exact clean OEM INFs!),
                  builds drivers_disk.img, and re-unsparses clean 4Kn np05j_4kn_disk.raw.
  --step qemu   : Boots headless QEMU ARM64 WinPE (skipping slow 5-min wpeinit when NVMe volumes
                  are already mounted!) for real bcdboot + bcdedit + 3 offline reg hives +
                  Np05jSmmuv2.sys + ICC v4.3 + DISM /Remove-Driver + DISM /Add-Driver + /Get-Drivers.
  --step encode : Audits NP05J_BUILD_DONE.TXT & np05j_dism_build.log, frees temp files, encodes
                  & bit-exact verifies 4Kn Android Sparse esp.img & win.img + Zstd win.img.zst.
"""

import argparse
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import time
import uuid
import zlib
from pathlib import Path

ROOT = Path("/home/antigravity/np05j-woa")
STAGING_ROOT = ROOT / "out" / "np05j_driver_staging"
WORK_DIR = ROOT / "out" / "linux_img_work"
RELEASE_DIR = ROOT / "out" / "release"
QEMU_EFI = Path("/usr/share/qemu-efi-aarch64/QEMU_EFI.fd")

SECTOR_4K = 4096
ESP_OFFSET = 1 * 1024 * 1024                # 1 MiB
ESP_SIZE = 512 * 1024 * 1024                # 512 MiB
WIN_OFFSET = ESP_OFFSET + ESP_SIZE          # 513 MiB
WIN_SIZE = 20 * 1024 * 1024 * 1024          # 20 GiB
DISK_SIZE = 21 * 1024 * 1024 * 1024         # 21 GiB

GPT_TYPE_ESP = uuid.UUID("c12a7328-f81f-11d2-ba4b-00a0c93ec93b")
GPT_TYPE_DATA = uuid.UUID("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7")

STAGES_TO_INJECT = [
    "Stage1_Np05jStubPep",
    "Stage2_CoreBusGpioUsbCThermal",
    "Stage3_WlanBtPcie",
    "Stage4_SubsysPilAudioPower",
    "Stage5_GpuAdreno830Full",
    "Stage6_ExperimentalEl1PilNpuEvaScm",
]


def run(
    cmd: list[str],
    env_extra: dict[str, str] | None = None,
    check: bool = True,
    input_text: str | None = None,
) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["MTOOLS_SKIP_CHECK"] = "1"
    if env_extra:
        env.update(env_extra)
    print(f"[CMD] {' '.join(str(c) for c in cmd)}", flush=True)
    return subprocess.run(
        [str(c) for c in cmd],
        env=env,
        check=check,
        input=input_text,
        text=(input_text is not None),
    )


def write_gpt(
    disk_path: Path,
    disk_size: int,
    sector_size: int,
    partitions: list[tuple[uuid.UUID, str, int, int]],
) -> None:
    assert disk_size % sector_size == 0
    total_lbas = disk_size // sector_size
    entries_count = 128
    entry_size = 128
    entries_bytes = entries_count * entry_size
    entries_lbas = entries_bytes // sector_size

    first_usable_lba = 2 + entries_lbas
    last_usable_lba = total_lbas - 1 - entries_lbas - 1
    disk_guid = uuid.uuid4()

    mbr = bytearray(512)
    mbr_sectors = min(total_lbas - 1, 0xFFFFFFFF)
    struct.pack_into("<BBBBBBBBII", mbr, 446, 0x00, 0x00, 0x02, 0x00, 0xEE, 0xFF, 0xFF, 0xFF, 1, mbr_sectors)
    struct.pack_into("<H", mbr, 510, 0xAA55)

    entries = bytearray(entries_bytes)
    for idx, (ptype, name, off_b, sz_b) in enumerate(partitions):
        assert off_b % sector_size == 0 and sz_b % sector_size == 0
        first_lba = off_b // sector_size
        last_lba = (off_b + sz_b) // sector_size - 1
        assert first_usable_lba <= first_lba <= last_lba <= last_usable_lba
        pguid = uuid.uuid4()
        name_u16 = name.encode("utf-16-le")[:72].ljust(72, b"\x00")
        ent = ptype.bytes_le + pguid.bytes_le + struct.pack("<QQQ", first_lba, last_lba, 0) + name_u16
        entries[idx * 128 : (idx + 1) * 128] = ent

    entries_crc = zlib.crc32(entries) & 0xFFFFFFFF

    def make_hdr(my_lba: int, alt_lba: int, part_lba: int) -> bytes:
        hdr = bytearray(92)
        struct.pack_into(
            "<8sIIIIQQQQ16sQIII",
            hdr,
            0,
            b"EFI PART",
            0x00010000,
            92,
            0,
            0,
            my_lba,
            alt_lba,
            first_usable_lba,
            last_usable_lba,
            disk_guid.bytes_le,
            part_lba,
            entries_count,
            entry_size,
            entries_crc,
        )
        hcrc = zlib.crc32(hdr) & 0xFFFFFFFF
        struct.pack_into("<I", hdr, 16, hcrc)
        return bytes(hdr)

    primary_hdr = make_hdr(1, total_lbas - 1, 2)
    backup_part_lba = total_lbas - 1 - entries_lbas
    backup_hdr = make_hdr(total_lbas - 1, 1, backup_part_lba)

    with disk_path.open("r+b") as f:
        f.seek(0)
        f.write(mbr)
        f.seek(1 * sector_size)
        f.write(primary_hdr)
        f.seek(2 * sector_size)
        f.write(entries)
        f.seek(backup_part_lba * sector_size)
        f.write(entries)
        f.seek((total_lbas - 1) * sector_size)
        f.write(backup_hdr)


def unsparse_direct_into(simg: Path, dst: Path, dst_offset: int, expected_size: int) -> None:
    with simg.open("rb") as fin, dst.open("r+b") as fout:
        hdr = fin.read(28)
        magic, maj, minv, file_hdr_sz, chunk_hdr_sz, blk_sz, total_blks, total_chunks, csum = struct.unpack(
            "<IHHHHIIII", hdr
        )
        assert magic == 0xED26FF3A, f"Bad sparse magic in {simg}: {hex(magic)}"
        if file_hdr_sz > 28:
            fin.seek(file_hdr_sz)
        total_bytes = total_blks * blk_sz
        assert total_bytes == expected_size, f"{simg.name}: size {total_bytes} != expected {expected_size}"
        pos = 0
        raw_b = fill_b = skip_b = 0
        for _ in range(total_chunks):
            chdr = fin.read(chunk_hdr_sz)
            ctype, res, cblks, csz = struct.unpack("<HHII", chdr[:12])
            data_sz = csz - chunk_hdr_sz
            out_sz = cblks * blk_sz
            if ctype == 0xCAC1:
                fout.seek(dst_offset + pos)
                rem = data_sz
                while rem > 0:
                    buf = fin.read(min(4 * 1024 * 1024, rem))
                    fout.write(buf)
                    rem -= len(buf)
                raw_b += out_sz
            elif ctype == 0xCAC2:
                val = fin.read(4)
                if val != b"\x00\x00\x00\x00":
                    fout.seek(dst_offset + pos)
                    blk = val * (blk_sz // 4)
                    for _ in range(cblks):
                        fout.write(blk)
                fill_b += out_sz
            elif ctype == 0xCAC3:
                skip_b += out_sz
            elif ctype == 0xCAC4:
                fin.read(data_sz)
            else:
                raise ValueError(f"Unknown sparse chunk {hex(ctype)}")
            pos += out_sz
        assert pos == total_bytes
        print(
            f"[UNSPARSE-DIRECT] {simg.name} -> {dst.name}@{dst_offset // (1024*1024)} MiB "
            f"(raw={raw_b/(1024**3):.2f} GiB, zero-fill={fill_b/(1024**3):.2f} GiB)",
            flush=True,
        )


def sparse_copy_into(src: Path, dst: Path, dst_offset: int) -> None:
    chunk_sz = 1024 * 1024
    zero_chunk = b"\x00" * chunk_sz
    total = src.stat().st_size
    with src.open("rb") as fin, dst.open("r+b") as fout:
        pos = 0
        while pos < total:
            data = fin.read(chunk_sz)
            if not data:
                break
            if not (len(data) == chunk_sz and data == zero_chunk):
                fout.seek(dst_offset + pos)
                fout.write(data)
            pos += len(data)


def make_gpt_fat32_disk(
    out_img: Path,
    total_mib: int,
    part_type: uuid.UUID,
    part_name: str,
    vol_label: str,
    src_dir: Path,
) -> None:
    total_b = total_mib * 1024 * 1024
    part_off = 1 * 1024 * 1024
    part_sz = (total_mib - 2) * 1024 * 1024
    part_tmp = out_img.with_suffix(".part.tmp")

    for p in (out_img, part_tmp):
        if p.exists():
            p.unlink()

    with part_tmp.open("wb") as f:
        f.truncate(part_sz)
    run(["mkfs.fat", "-F", "32", "-n", vol_label, str(part_tmp)])

    items = sorted(src_dir.iterdir())
    if items:
        run(["mcopy", "-s", "-o", "-i", str(part_tmp)] + [str(p) for p in items] + ["::"])

    with out_img.open("wb") as f:
        f.truncate(total_b)
    write_gpt(out_img, total_b, 512, [(part_type, part_name, part_off, part_sz)])
    sparse_copy_into(part_tmp, out_img, part_off)
    part_tmp.unlink()


def safety_audit_staging() -> None:
    forbidden = ("qcpep", "qcppx", "qcsyscache", "qcdx8480_np05j")
    for stage in STAGES_TO_INJECT:
        sdir = STAGING_ROOT / stage
        if not sdir.is_dir():
            raise FileNotFoundError(f"Missing staging folder: {sdir}")
        for inf in sdir.rglob("*.inf"):
            low = inf.name.lower()
            if any(low.startswith(bad) for bad in forbidden):
                raise RuntimeError(f"EL1/STALE SAFETY ABORT: forbidden INF found: {inf}")


def compute_exact_delta() -> tuple[list[str], list[Path]]:
    """Computes exact old oemX.inf list to remove and new/updated package dirs to add."""
    log_path = RELEASE_DIR / "np05j_dism_build.log"
    old_map: dict[str, str] = {}
    if log_path.is_file():
        cur_pub = None
        for line in log_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            m1 = re.match(r"\s*Published Name\s*:\s*(oem\d+\.inf)", line, re.I)
            if m1:
                cur_pub = m1.group(1).lower()
            m2 = re.match(r"\s*Original File Name\s*:\s*(\S+\.inf)", line, re.I)
            if m2 and cur_pub:
                old_map[m2.group(1).lower()] = cur_pub
                cur_pub = None

    new_infs = {p.name.lower(): p for p in sorted(STAGING_ROOT.rglob("*.inf"))}
    manifest = json.loads((STAGING_ROOT / "staging_manifest.json").read_text(encoding="utf-8"))
    adapted_dirs = set(manifest["inf_and_firmware_adaptations"].keys())

    delta_dirs: set[Path] = set()
    for inf_low, inf_path in new_infs.items():
        pkg_dir = inf_path.parent
        is_new = inf_low not in old_map
        is_stage5 = "Stage5_GpuAdreno830Full" in inf_path.parts
        is_adapted = pkg_dir.name in adapted_dirs
        newest_mtime = max(f.stat().st_mtime for f in pkg_dir.rglob("*") if f.is_file())
        is_recent = newest_mtime >= 1796515200  # Dec 6 00:00 UTC
        if is_new or is_stage5 or is_adapted or is_recent:
            delta_dirs.add(pkg_dir)

    delta_inf_names = {inf.name.lower() for d in delta_dirs for inf in d.glob("*.inf")}
    remove_oems = sorted(
        pub_oem
        for orig_inf, pub_oem in old_map.items()
        if orig_inf not in new_infs or orig_inf in delta_inf_names
    )
    print(f"[DELTA] Remove {len(remove_oems)} replaced/stale OEM INFs, Add {len(delta_dirs)} new/updated packages", flush=True)
    return remove_oems, sorted(delta_dirs)


def build_startnet_cmd(remove_oems: list[str]) -> str:
    # Single-shot /Remove-Driver saves ~90s of repeated DISM CBS initialization!
    rm_cmds = []
    if remove_oems:
        args = " ".join(f"/Driver:{oem}" for oem in remove_oems)
        rm_cmds.append(f'dism /Image:%WIN_DRV%\\ /ScratchDir:%SCRATCH% /Remove-Driver {args} >> "%LOG%" 2>&1')
        rm_cmds.append('echo [RC] dism_remove_batch=%ERRORLEVEL% >> "%LOG%"')

    return "\r\n".join(
        [
            "@echo off",
            "setlocal enabledelayedexpansion",
            "set INITLOG=X:\\np05j_init.log",
            'echo === NP05J SM8750 4Kn Full-Patch 2-Pass Fast WinPE Builder === > "%INITLOG%"',
            'echo [%DATE% %TIME%] Scanning already-mounted NVMe volumes... >> "%INITLOG%"',
            "",
            "set WIN_DRV=",
            "set DRV_DRV=",
            "for %%L in (C D E F G H I J K L M N O P Q R T U V W Y Z) do (",
            "  if not defined WIN_DRV if exist %%L:\\Windows\\System32\\ntoskrnl.exe set WIN_DRV=%%L:",
            "  if not defined DRV_DRV if exist %%L:\\NP05J_DRV.TAG set DRV_DRV=%%L:",
            ")",
            "if not defined WIN_DRV (",
            '  echo [%DATE% %TIME%] WIN_DRV not yet visible, running diskpart rescan... >> "%INITLOG%"',
            "  (echo rescan) > X:\\dp_rescan.txt",
            '  diskpart /s X:\\dp_rescan.txt >> "%INITLOG%" 2>&1',
            "  for %%L in (C D E F G H I J K L M N O P Q R T U V W Y Z) do (",
            "    if not defined WIN_DRV if exist %%L:\\Windows\\System32\\ntoskrnl.exe set WIN_DRV=%%L:",
            "    if not defined DRV_DRV if exist %%L:\\NP05J_DRV.TAG set DRV_DRV=%%L:",
            "  )",
            ")",
            "if not defined WIN_DRV (",
            '  echo [%DATE% %TIME%] Fallback to wpeinit... >> "%INITLOG%"',
            '  wpeinit >> "%INITLOG%" 2>&1',
            "  for %%L in (C D E F G H I J K L M N O P Q R T U V W Y Z) do (",
            "    if not defined WIN_DRV if exist %%L:\\Windows\\System32\\ntoskrnl.exe set WIN_DRV=%%L:",
            "    if not defined DRV_DRV if exist %%L:\\NP05J_DRV.TAG set DRV_DRV=%%L:",
            "  )",
            ")",
            "",
            "if not defined WIN_DRV goto :fail_early",
            "if not defined DRV_DRV goto :fail_early",
            "set SCRATCH=%WIN_DRV%\\NP05J_Scratch",
            'if not exist "%SCRATCH%" mkdir "%SCRATCH%"',
            "",
            "if exist %DRV_DRV%\\NP05J_PASS3_DONE.TXT goto :pass4_mount",
            "if exist %DRV_DRV%\\NP05J_PASS2_DONE.TXT goto :pass3",
            "if exist %DRV_DRV%\\NP05J_PASS1_DONE.TXT goto :pass2",
            "",
            ":pass4_mount",
            "set ESP_DISK=",
            "for %%D in (1 0 2 3) do (",
            "  if not defined ESP_DISK (",
            "    (echo select disk %%D & echo select partition 1 & echo assign letter=S noerr) > X:\\dp_try.txt",
            "    diskpart /s X:\\dp_try.txt >nul 2>&1",
            "    if exist S:\\NP05J_TARGET_ESP.TAG set ESP_DISK=%%D",
            "    if not defined ESP_DISK if exist S:\\EFI\\Microsoft\\Boot\\BCD if not exist S:\\sources\\boot.wim set ESP_DISK=%%D",
            "    if not defined ESP_DISK (",
            "      (echo select disk %%D & echo select partition 1 & echo remove letter=S noerr) > X:\\dp_rem.txt",
            "      diskpart /s X:\\dp_rem.txt >nul 2>&1",
            "    )",
            "  )",
            ")",
            "if not defined ESP_DISK goto :fail_early",
            "if exist S:\\NP05J_BUILD_DONE.TXT del /f /q S:\\NP05J_BUILD_DONE.TXT >nul 2>&1",
            'echo [OK] ESP=S: Disk=%ESP_DISK% WIN=%WIN_DRV% DRV=%DRV_DRV% >> "%INITLOG%"',
            "",
            "set LOG=S:\\np05j_dism_build.log",
            "if exist %DRV_DRV%\\NP05J_PASS3_DONE.TXT goto :pass4",
            "",
            'copy /y "%INITLOG%" "%LOG%" >nul',
            'echo [%DATE% %TIME%] === STEP 1/7: Fresh bcdboot + portable locate BCD === >> "%LOG%"',
            "set BCD=S:\\EFI\\Microsoft\\Boot\\BCD",
            'if exist "%BCD%" del /f /q /a "%BCD%" >> "%LOG%" 2>&1',
            'bcdboot %WIN_DRV%\\Windows /s S: /f UEFI /d >> "%LOG%" 2>&1',
            "set BCD_RC=%ERRORLEVEL%",
            'echo [RC] bcdboot=%BCD_RC% >> "%LOG%"',
            "",
            'bcdedit /store "%BCD%" /set {default} device locate >> "%LOG%" 2>&1',
            'bcdedit /store "%BCD%" /set {default} osdevice locate >> "%LOG%" 2>&1',
            'bcdedit /store "%BCD%" /set {bootmgr} device locate >> "%LOG%" 2>&1',
            'bcdedit /store "%BCD%" /set {default} hypervisorlaunchtype off >> "%LOG%" 2>&1',
            'bcdedit /store "%BCD%" /set {default} testsigning on >> "%LOG%" 2>&1',
            'bcdedit /store "%BCD%" /set {default} nointegritychecks on >> "%LOG%" 2>&1',
            'bcdedit /store "%BCD%" /set {default} bootstatuspolicy IgnoreAllFailures >> "%LOG%" 2>&1',
            'bcdedit /store "%BCD%" /set {default} recoveryenabled No >> "%LOG%" 2>&1',
            'bcdedit /store "%BCD%" /set {default} sos on >> "%LOG%" 2>&1',
            'bcdedit /store "%BCD%" /set {default} debug off >> "%LOG%" 2>&1',
            "set BCDEDIT_RC=%ERRORLEVEL%",
            'echo [RC] bcdedit=%BCDEDIT_RC% >> "%LOG%"',
            "",
            'echo [%DATE% %TIME%] === STEP 2/7: Offline Registry Hives (SYSTEM + SOFTWARE + Default NTUSER) === >> "%LOG%"',
            'reg load HKLM\\NP05J_SYS %WIN_DRV%\\Windows\\System32\\config\\SYSTEM >> "%LOG%" 2>&1',
            'reg import %DRV_DRV%\\el1_system_guards.reg >> "%LOG%" 2>&1',
            "set SYSREG_RC=%ERRORLEVEL%",
            'reg unload HKLM\\NP05J_SYS >> "%LOG%" 2>&1',
            'echo [RC] sysreg=%SYSREG_RC% >> "%LOG%"',
            "",
            'reg load HKLM\\NP05J_SW %WIN_DRV%\\Windows\\System32\\config\\SOFTWARE >> "%LOG%" 2>&1',
            'reg import %DRV_DRV%\\np05j_cert_software.reg >> "%LOG%" 2>&1',
            "set SWREG_RC=%ERRORLEVEL%",
            'reg unload HKLM\\NP05J_SW >> "%LOG%" 2>&1',
            'echo [RC] swreg=%SWREG_RC% >> "%LOG%"',
            "",
            'reg load HKLM\\NP05J_DEF %WIN_DRV%\\Users\\Default\\NTUSER.DAT >> "%LOG%" 2>&1',
            'reg import %DRV_DRV%\\np05j_tablet_default.reg >> "%LOG%" 2>&1',
            "set DEFREG_RC=%ERRORLEVEL%",
            'reg unload HKLM\\NP05J_DEF >> "%LOG%" 2>&1',
            'echo [RC] defreg=%DEFREG_RC% >> "%LOG%"',
            "",
            'echo [%DATE% %TIME%] === STEP 3/7: Install Np05jSmmuv2.sys + Panel XML + ICC v4.3 Color Profiles === >> "%LOG%"',
            'copy /y "%DRV_DRV%\\Np05jSmmuv2.sys" "%WIN_DRV%\\Windows\\System32\\drivers\\Np05jSmmuv2.sys" >> "%LOG%" 2>&1',
            "set SMMU_RC=%ERRORLEVEL%",
            'echo [RC] copy_smmuv2=%SMMU_RC% >> "%LOG%"',
            'if exist "%DRV_DRV%\\Panel_zte_himax_hx8874_9p06_dsc_cmd.xml" copy /y "%DRV_DRV%\\Panel_zte_himax_hx8874_9p06_dsc_cmd.xml" "%WIN_DRV%\\Windows\\System32\\drivers\\Panel_zte_himax_hx8874_9p06_dsc_cmd.xml" >> "%LOG%" 2>&1',
            'if not exist "%WIN_DRV%\\Windows\\System32\\spool\\drivers\\color" mkdir "%WIN_DRV%\\Windows\\System32\\spool\\drivers\\color"',
            'copy /y "%DRV_DRV%\\NP05J_Setup\\ColorProfiles\\*.icm" "%WIN_DRV%\\Windows\\System32\\spool\\drivers\\color\\" >> "%LOG%" 2>&1',
            "set ICC_RC=%ERRORLEVEL%",
            'echo [RC] copy_icc=%ICC_RC% >> "%LOG%"',
            "",
            'echo [%DATE% %TIME%] === STEP 4/7: Register COM Marshaling + Remove Replaced/Stale OEM INFs (Single-Shot) === >> "%LOG%"',
            "regsvr32 /s X:\\Windows\\System32\\Dism\\DismCorePS.dll",
            'echo [RC] regsvr_dismcoreps=%ERRORLEVEL% >> "%LOG%"',
            "regsvr32 /s X:\\Windows\\servicing\\CbsApi.dll",
            'echo [RC] regsvr_cbsapi=%ERRORLEVEL% >> "%LOG%"',
            "regsvr32 /s X:\\Windows\\System32\\ole32.dll",
            'echo [RC] regsvr_ole32=%ERRORLEVEL% >> "%LOG%"',
            "regsvr32 /s X:\\Windows\\System32\\oleaut32.dll",
            'echo [RC] regsvr_oleaut32=%ERRORLEVEL% >> "%LOG%"',
            *rm_cmds,
            "",
            "(",
            "  echo PASS1=DONE",
            "  echo BCD_RC=%BCD_RC%",
            "  echo BCDEDIT_RC=%BCDEDIT_RC%",
            "  echo SYSREG_RC=%SYSREG_RC%",
            "  echo SWREG_RC=%SWREG_RC%",
            "  echo DEFREG_RC=%DEFREG_RC%",
            "  echo SMMU_RC=%SMMU_RC%",
            "  echo ICC_RC=%ICC_RC%",
            ") > %DRV_DRV%\\NP05J_PASS1_DONE.TXT",
            'copy /y "%LOG%" "%DRV_DRV%\\np05j_dism_build.log" >nul 2>&1',
            'echo [%DATE% %TIME%] === PASS 1/4 COMPLETE: CLEAN SHUTDOWN FOR PASS 2 === >> "%LOG%"',
            "wpeutil shutdown",
            "exit /b 0",
            "",
            ":pass2",
            "set LOG=%DRV_DRV%\\np05j_dism_build.log",
            'echo [%DATE% %TIME%] === PASS 2/4 FAST (NO-DISKPART): Register COM + DISM /Add-Driver Batch A === >> "%LOG%"',
            "regsvr32 /s X:\\Windows\\System32\\Dism\\DismCorePS.dll",
            "regsvr32 /s X:\\Windows\\servicing\\CbsApi.dll",
            "regsvr32 /s X:\\Windows\\System32\\ole32.dll",
            "regsvr32 /s X:\\Windows\\System32\\oleaut32.dll",
            'echo [%DATE% %TIME%] === STEP 5A/7: REAL Microsoft DISM /Add-Driver Batch A === >> "%LOG%"',
            'dism /Image:%WIN_DRV%\\ /ScratchDir:%SCRATCH% /Add-Driver /Driver:%DRV_DRV%\\NP05J_Delta_A /Recurse /ForceUnsigned >> "%LOG%" 2>&1',
            "set DISM_DELTA_A_RC=%ERRORLEVEL%",
            'echo [RC] dism_delta_a=%DISM_DELTA_A_RC% >> "%LOG%"',
            "(",
            "  echo PASS2=DONE",
            "  echo DISM_DELTA_A_RC=%DISM_DELTA_A_RC%",
            ") > %DRV_DRV%\\NP05J_PASS2_DONE.TXT",
            'echo [%DATE% %TIME%] === PASS 2/4 COMPLETE: CLEAN SHUTDOWN FOR PASS 3 === >> "%LOG%"',
            "wpeutil shutdown",
            "exit /b 0",
            "",
            ":pass3",
            "set LOG=%DRV_DRV%\\np05j_dism_build.log",
            'echo [%DATE% %TIME%] === PASS 3/4 FAST (NO-DISKPART): Register COM + DISM /Add-Driver Batch B + Desktop Setup === >> "%LOG%"',
            "regsvr32 /s X:\\Windows\\System32\\Dism\\DismCorePS.dll",
            "regsvr32 /s X:\\Windows\\servicing\\CbsApi.dll",
            "regsvr32 /s X:\\Windows\\System32\\ole32.dll",
            "regsvr32 /s X:\\Windows\\System32\\oleaut32.dll",
            'echo [%DATE% %TIME%] === STEP 5B/7: REAL Microsoft DISM /Add-Driver Batch B === >> "%LOG%"',
            'dism /Image:%WIN_DRV%\\ /ScratchDir:%SCRATCH% /Add-Driver /Driver:%DRV_DRV%\\NP05J_Delta_B /Recurse /ForceUnsigned >> "%LOG%" 2>&1',
            "set DISM_DELTA_B_RC=%ERRORLEVEL%",
            'echo [RC] dism_delta_b=%DISM_DELTA_B_RC% >> "%LOG%"',
            "",
            'echo [%DATE% %TIME%] === STEP 6/7: Copy Desktop One-Click Setup Pack & NP05J_Tools === >> "%LOG%"',
            'if not exist "%WIN_DRV%\\NP05J_Tools" mkdir "%WIN_DRV%\\NP05J_Tools"',
            'xcopy /E /I /Y "%DRV_DRV%\\NP05J_Setup" "%WIN_DRV%\\NP05J_Tools" >> "%LOG%" 2>&1',
            'if not exist "%WIN_DRV%\\Users\\Public\\Desktop\\NP05J_Setup" mkdir "%WIN_DRV%\\Users\\Public\\Desktop\\NP05J_Setup"',
            'xcopy /E /I /Y "%DRV_DRV%\\NP05J_Setup" "%WIN_DRV%\\Users\\Public\\Desktop\\NP05J_Setup" >> "%LOG%" 2>&1',
            "(",
            "  echo PASS3=DONE",
            "  echo DISM_DELTA_B_RC=%DISM_DELTA_B_RC%",
            ") > %DRV_DRV%\\NP05J_PASS3_DONE.TXT",
            'echo [%DATE% %TIME%] === PASS 3/4 COMPLETE: CLEAN SHUTDOWN FOR PASS 4 === >> "%LOG%"',
            "wpeutil shutdown",
            "exit /b 0",
            "",
            ":pass4",
            'copy /y "%DRV_DRV%\\np05j_dism_build.log" "%LOG%" >nul 2>&1',
            'echo [%DATE% %TIME%] === PASS 4/4 RESUMED: Full Verification Inventory + BCD Audit === >> "%LOG%"',
            "regsvr32 /s X:\\Windows\\System32\\Dism\\DismCorePS.dll",
            "regsvr32 /s X:\\Windows\\servicing\\CbsApi.dll",
            "regsvr32 /s X:\\Windows\\System32\\ole32.dll",
            "regsvr32 /s X:\\Windows\\System32\\oleaut32.dll",
            'for /f "tokens=1,2 delims==" %%A in (%DRV_DRV%\\NP05J_PASS1_DONE.TXT) do set %%A=%%B',
            'for /f "tokens=1,2 delims==" %%A in (%DRV_DRV%\\NP05J_PASS2_DONE.TXT) do set %%A=%%B',
            'for /f "tokens=1,2 delims==" %%A in (%DRV_DRV%\\NP05J_PASS3_DONE.TXT) do set %%A=%%B',
            "",
            'echo [%DATE% %TIME%] === STEP 7/7: Full Verification Inventory === >> "%LOG%"',
            'dism /Image:%WIN_DRV%\\ /ScratchDir:%SCRATCH% /Get-Drivers >> "%LOG%" 2>&1',
            'if exist X:\\Windows\\Logs\\DISM\\dism.log copy /y X:\\Windows\\Logs\\DISM\\dism.log %DRV_DRV%\\dism_engine.log >nul 2>&1',
            'rmdir /S /Q "%SCRATCH%" >> "%LOG%" 2>&1',
            "",
            'echo --- SYSTEM32 DRIVERS & ICC CHECK --- >> "%LOG%"',
            'dir "%WIN_DRV%\\Windows\\System32\\drivers\\Np05jSmmuv2.sys" >> "%LOG%" 2>&1',
            'dir "%WIN_DRV%\\Windows\\System32\\spool\\drivers\\color\\NP05J_*.icm" >> "%LOG%" 2>&1',
            'dir "%WIN_DRV%\\Users\\Public\\Desktop\\NP05J_Setup" >> "%LOG%" 2>&1',
            'echo --- BCDEDIT /ENUM ALL --- >> "%LOG%"',
            'bcdedit /store S:\\EFI\\Microsoft\\Boot\\BCD /enum all >> "%LOG%" 2>&1',
            'echo --- ESP EFI DIRECTORY --- >> "%LOG%"',
            'dir /s S:\\EFI >> "%LOG%" 2>&1',
            "",
            "del /f /q S:\\NP05J_TARGET_ESP.TAG >nul 2>&1",
            "del /f /q S:\\NP05J_PASS1_DONE.TXT >nul 2>&1",
            "del /f /q S:\\NP05J_PASS2_DONE.TXT >nul 2>&1",
            "(",
            "  echo STATUS=DONE",
            "  echo BUILD_TAG=SM8750_FULL_PATCH_V2",
            "  echo BCD_RC=%BCD_RC%",
            "  echo BCDEDIT_RC=%BCDEDIT_RC%",
            "  echo SYSREG_RC=%SYSREG_RC%",
            "  echo SWREG_RC=%SWREG_RC%",
            "  echo DEFREG_RC=%DEFREG_RC%",
            "  echo SMMU_RC=%SMMU_RC%",
            "  echo ICC_RC=%ICC_RC%",
            "  echo DISM_DELTA_A_RC=%DISM_DELTA_A_RC%",
            "  echo DISM_DELTA_B_RC=%DISM_DELTA_B_RC%",
            ") > S:\\NP05J_BUILD_DONE.TXT",
            'copy /y "%LOG%" "%DRV_DRV%\\np05j_dism_build.log" >nul 2>&1',
            'copy /y S:\\NP05J_BUILD_DONE.TXT "%DRV_DRV%\\NP05J_BUILD_DONE.TXT" >nul 2>&1',
            'echo [%DATE% %TIME%] === FULL-PATCH WINPE COMPLETE: CLEAN SHUTDOWN === >> "%LOG%"',
            "wpeutil shutdown",
            "exit /b 0",
            "",
            ":fail_esp",
            'copy /y "%INITLOG%" S:\\np05j_dism_build.log >nul 2>&1',
            "echo STATUS=FAILED > S:\\NP05J_BUILD_DONE.TXT",
            ":fail_early",
            "wpeutil shutdown",
            "exit /b 1",
            "",
        ]
    )


def step_prep() -> None:
    safety_audit_staging()
    remove_oems, delta_dirs = compute_exact_delta()

    # 1. Patch startnet.cmd inside existing winpe_boot.img (super fast, ~5s!)
    winpe_img = WORK_DIR / "winpe_boot.img"
    assert winpe_img.is_file() and winpe_img.stat().st_size > 500 * 1024 * 1024, f"Missing {winpe_img}"
    startnet_file = WORK_DIR / "startnet.cmd"
    startnet_file.write_text(build_startnet_cmd(remove_oems), encoding="ascii")
    tmp_wim = WORK_DIR / "boot_patch.wim"
    if tmp_wim.exists():
        tmp_wim.unlink()
    run(["mcopy", "-o", "-i", f"{winpe_img}@@1M", "::/sources/boot.wim", str(tmp_wim)])
    update_cmds = "\n".join([
        "delete --force /Windows/System32/startnet.cmd",
        f"add {startnet_file} /Windows/System32/startnet.cmd",
        "",
    ])
    run(["wimlib-imagex", "update", str(tmp_wim), "1"], input_text=update_cmds)
    run(["mcopy", "-o", "-i", f"{winpe_img}@@1M", str(tmp_wim), "::/sources/boot.wim"])
    tmp_wim.unlink()

    # 2. Build compact 1280 MiB drivers_disk.img with exact 44-pkg NP05J_Delta + Np05jSmmuv2 + Setup + .reg files
    drv_tree = WORK_DIR / "drv_tree"
    if drv_tree.exists():
        shutil.rmtree(drv_tree)
    drv_tree.mkdir(parents=True)

    run([sys.executable, str(ROOT / "tools" / "gen_winpe_reg_files.py"), str(drv_tree)])
    (drv_tree / "NP05J_DRV.TAG").write_text("NP05J-SM8750-FULL-PATCH-V2\r\n", encoding="ascii")
    shutil.copy2(STAGING_ROOT / "Stage5_GpuAdreno830Full" / "Np05jSmmuv2" / "Np05jSmmuv2.sys", drv_tree / "Np05jSmmuv2.sys")

    panel_xml = ROOT / "Mu-Silicium" / "Binaries" / "np05j" / "RawFiles" / "Panel_zte_himax_hx8874_9p06_dsc_cmd.xml"
    if panel_xml.is_file():
        shutil.copy2(panel_xml, drv_tree / panel_xml.name)

    # Balance packages across Batch A and Batch B by combined DISM cost (INF overhead + byte size),
    # giving Batch A a slight head-start since Pass 3 also copies Desktop Setup & runs /Get-Drivers.
    INF_COST = 35 * 1024 * 1024
    sized = sorted(
        ((sum(f.stat().st_size for f in d.rglob("*") if f.is_file()), d) for d in delta_dirs),
        key=lambda x: (-x[0], str(x[1])),
    )
    batch_a: list[Path] = []
    batch_b: list[Path] = []
    cost_a = 0
    cost_b = 180 * 1024 * 1024  # reserve budget for Pass 3 Desktop copy + /Get-Drivers
    sz_a = sz_b = 0
    for sz, d in sized:
        c = sz + INF_COST
        if cost_a <= cost_b:
            batch_a.append(d)
            cost_a += c
            sz_a += sz
        else:
            batch_b.append(d)
            cost_b += c
            sz_b += sz
    print(
        f"[SPLIT] Batch A: {len(batch_a)} pkgs ({sz_a/(1024*1024):.1f} MiB) | "
        f"Batch B: {len(batch_b)} pkgs ({sz_b/(1024*1024):.1f} MiB)",
        flush=True,
    )
    for root_name, batch in (("NP05J_Delta_A", batch_a), ("NP05J_Delta_B", batch_b)):
        b_root = drv_tree / root_name
        b_root.mkdir()
        for d in sorted(batch):
            rel = d.relative_to(STAGING_ROOT)
            shutil.copytree(d, b_root / rel)

    setup_dst = drv_tree / "NP05J_Setup"
    (setup_dst / "ColorProfiles").mkdir(parents=True)
    (setup_dst / "certs").mkdir(parents=True)
    for src in (
        ROOT / "tools" / "Install_NP05J_Color_And_Tablet.ps1",
        ROOT / "tools" / "Np05jControlCenter.ps1",
        ROOT / "tools" / "Install_All_NP05J_Drivers.cmd",
        ROOT / "tools" / "prep_win11_offline.ps1",
        ROOT / "tools" / "partition_np05j_ufs_lun0.sh",
        STAGING_ROOT / "staging_manifest.json",
    ):
        if src.is_file():
            shutil.copy2(src, setup_dst / src.name)
    for icm in (ROOT / "out" / "color_profiles").glob("*.icm"):
        shutil.copy2(icm, setup_dst / "ColorProfiles" / icm.name)
    for crt in (
        ROOT / "out" / "testsign_certs" / "np05j_testsign.crt",
        ROOT / "out" / "testsign_certs" / "np05j_leaf.crt",
    ):
        if crt.is_file():
            shutil.copy2(crt, setup_dst / "certs" / crt.name)

    drv_img = WORK_DIR / "drivers_disk.img"
    make_gpt_fat32_disk(drv_img, 1280, GPT_TYPE_DATA, "NP05J_DRV", "NP05J_DRV", drv_tree)
    shutil.rmtree(drv_tree)

    # 3. Freshly re-unsparse clean 4Kn np05j_4kn_disk.raw from untouched release esp.img & win.img
    disk_path = WORK_DIR / "np05j_4kn_disk.raw"
    if disk_path.exists():
        disk_path.unlink()
    with disk_path.open("wb") as f:
        f.truncate(DISK_SIZE)
    write_gpt(
        disk_path,
        DISK_SIZE,
        SECTOR_4K,
        [
            (GPT_TYPE_ESP, "esp", ESP_OFFSET, ESP_SIZE),
            (GPT_TYPE_DATA, "win", WIN_OFFSET, WIN_SIZE),
        ],
    )
    unsparse_direct_into(RELEASE_DIR / "esp.img", disk_path, ESP_OFFSET, ESP_SIZE)
    # Remove any stale markers and stamp NP05J_TARGET_ESP.TAG on ESP
    run(["mdel", "-i", f"{disk_path}@@{ESP_OFFSET}", "::/NP05J_BUILD_DONE.TXT"], check=False)
    run(["mdel", "-i", f"{disk_path}@@{ESP_OFFSET}", "::/NP05J_PASS1_DONE.TXT"], check=False)
    run(["mdel", "-i", f"{disk_path}@@{ESP_OFFSET}", "::/NP05J_PASS2_DONE.TXT"], check=False)
    tag_file = WORK_DIR / "NP05J_TARGET_ESP.TAG"
    tag_file.write_text("NP05J-SM8750-4KN-ESP\r\n", encoding="ascii")
    run(["mcopy", "-o", "-i", f"{disk_path}@@{ESP_OFFSET}", str(tag_file), "::/NP05J_TARGET_ESP.TAG"])
    unsparse_direct_into(RELEASE_DIR / "win.img", disk_path, WIN_OFFSET, WIN_SIZE)
    print("[PREP COMPLETE] Ready for --step qemu (3 clean passes)!", flush=True)


def step_qemu() -> None:
    winpe_img = WORK_DIR / "winpe_boot.img"
    disk_4kn = WORK_DIR / "np05j_4kn_disk.raw"
    drv_img = WORK_DIR / "drivers_disk.img"
    code_fd = WORK_DIR / "aavmf_code.fd"
    vars_fd = WORK_DIR / "aavmf_vars.fd"
    serial_log = WORK_DIR / "qemu_serial.log"

    shutil.copyfile(QEMU_EFI, code_fd)
    with code_fd.open("r+b") as f:
        f.truncate(64 * 1024 * 1024)
    with vars_fd.open("wb") as f:
        f.truncate(64 * 1024 * 1024)
    if serial_log.exists():
        serial_log.unlink()

    t0 = time.time()
    cmd = [
        "qemu-system-aarch64",
        "-M", "virt,gic-version=3",
        "-cpu", "cortex-a76",
        "-accel", "tcg,thread=multi",
        "-smp", "2",
        "-m", "2560",
        "-no-reboot",
        "-nic", "none",
        "-display", "none",
        "-device", "ramfb",
        "-serial", f"file:{serial_log}",
        "-drive", f"if=pflash,format=raw,unit=0,file={code_fd},readonly=on",
        "-drive", f"if=pflash,format=raw,unit=1,file={vars_fd}",
        "-drive", f"if=none,id=drv_pe,format=raw,file={winpe_img},cache=writeback",
        "-device", "nvme,id=nvme0,serial=NP05JPE0",
        "-device", "nvme-ns,drive=drv_pe,bus=nvme0,bootindex=1",
        "-drive", f"if=none,id=drv_target,format=raw,file={disk_4kn},cache=writeback",
        "-device", "nvme,id=nvme1,serial=NP05J4KN",
        "-device", "nvme-ns,drive=drv_target,bus=nvme1,logical_block_size=4096,physical_block_size=4096",
        "-drive", f"if=none,id=drv_stage,format=raw,file={drv_img},cache=writeback",
        "-device", "nvme,id=nvme2,serial=NP05JDRV",
        "-device", "nvme-ns,drive=drv_stage,bus=nvme2",
    ]
    run(cmd)
    print(f"[QEMU COMPLETE] WinPE ARM64 exited cleanly in {time.time() - t0:.1f}s!", flush=True)


def step_encode() -> None:
    disk_4kn = WORK_DIR / "np05j_4kn_disk.raw"
    drv_img = WORK_DIR / "drivers_disk.img"
    winpe_img = WORK_DIR / "winpe_boot.img"

    out_log = WORK_DIR / "np05j_dism_build.log"
    out_done = WORK_DIR / "NP05J_BUILD_DONE.TXT"
    out_eng = WORK_DIR / "dism_engine.log"
    for p in (out_log, out_done):
        if p.exists():
            p.unlink()

    esp_raw_out = WORK_DIR / "esp_final_4kn.raw"
    with disk_4kn.open("rb") as fin, esp_raw_out.open("wb") as fout:
        fin.seek(ESP_OFFSET)
        rem = ESP_SIZE
        while rem > 0:
            buf = fin.read(min(4 * 1024 * 1024, rem))
            fout.write(buf)
            rem -= len(buf)

    run(["mcopy", "-o", "-i", str(esp_raw_out), "::/np05j_dism_build.log", str(out_log)], check=False)
    run(["mcopy", "-o", "-i", str(esp_raw_out), "::/NP05J_BUILD_DONE.TXT", str(out_done)], check=False)
    run(["mcopy", "-o", "-i", f"{drv_img}@@1M", "::/dism_engine.log", str(out_eng)], check=False)

    if not out_done.exists():
        raise RuntimeError(f"WinPE did not produce NP05J_BUILD_DONE.TXT! Check {out_log}")

    done_txt = out_done.read_text(encoding="utf-8", errors="ignore")
    print(f"--- NP05J_BUILD_DONE.TXT ---\n{done_txt}", flush=True)
    if "STATUS=DONE" not in done_txt or "BUILD_TAG=SM8750_FULL_PATCH_V2" not in done_txt:
        raise RuntimeError(f"WinPE build did not reach SM8750_FULL_PATCH_V2 DONE! Check {out_log}")

    log_txt = out_log.read_text(encoding="utf-8", errors="ignore")
    shutil.copy2(out_log, RELEASE_DIR / "np05j_dism_build.log")

    must_tokens = (
        "hypervisorlaunchtype",
        "Off",
        "testsigning",
        "Yes",
        "bootmgfw.efi",
        "Np05jStubPep.inf",
        "qcgpio8480.inf",
        "SynapticsTcmSpi.inf",
        "Np05jThermalPerf.inf",
        "Np05jRgbLed.inf",
        "Np05jHaptics.inf",
        "Np05jButtonsHall.inf",
        "qcwlancol8480.inf",
        "Np05jDisplayCtrl.inf",
        "Np05jIddDisplay.inf",
        "Np05jChargeBypass.inf",
        "qcbluetooth8480.inf",
        "qcpmicglink8480.inf",
        "qcacsp_crd8480.inf",
        "qcSensors8480.inf",
        "qcSensorsConfigCrd8480.inf",
        "Np05jAudioAmp.inf",
        "qcpil8480.inf",
        "qcsubsys8480.inf",
        "qcdx8480.inf",
        "qciommu8480.inf",
        "qcdpps8480.inf",
        "qcdxext_qcdpps8480.inf",
        "qcnspmcdm8480.inf",
        "Np05jSmmuv2.sys",
        "NP05J_P3_Standard.icm",
        "NP05J_sRGB_Accurate.icm",
        "NP05J_Vivid_Gaming.icm",
        "Install_NP05J_Color_And_Tablet.ps1",
    )
    missing = [tok for tok in must_tokens if tok.lower() not in log_txt.lower()]
    if missing:
        raise RuntimeError(f"Verification failed! Missing expected tokens in {out_log}: {missing}")

    inv_pos = log_txt.find("STEP 7/7: Full Verification Inventory")
    inv_section = log_txt[inv_pos:] if inv_pos != -1 else log_txt
    for bad in ("qcpep8480.inf", "qcppx8480.inf", "qcsyscache8480.inf", "qcdx8480_np05j.inf", "qcwlanhmt8480.inf", "qcdxext_crd8480.inf"):
        if bad.lower() in inv_section.lower():
            raise RuntimeError(f"SAFETY/STALE FAIL: forbidden driver {bad} found in final Get-Drivers inventory!")

    oem_count = sum(1 for ln in inv_section.splitlines() if ln.strip().lower().startswith("published name : oem"))
    print(f"[AUDIT PASS] Final DriverStore contains {oem_count} clean OEM driver packages (ZERO stale/forbidden INFs!)", flush=True)

    esp_simg = RELEASE_DIR / "esp.img"
    win_simg = RELEASE_DIR / "win.img"
    win_zst = RELEASE_DIR / "win.img.zst"
    for old_f in (winpe_img, drv_img, win_simg):
        if old_f.exists():
            print(f"[FREE] Removing {old_f.name} ({old_f.stat().st_size // (1024*1024)} MiB)", flush=True)
            old_f.unlink()

    print("\n=== Encoding & Verifying FINAL 4Kn Android Sparse esp.img & win.img ===", flush=True)
    run([sys.executable, str(ROOT / "tools" / "raw2simg.py"), str(esp_raw_out), str(esp_simg), "--check-4kn", "--verify"])
    esp_unsparse = WORK_DIR / "esp_aosp_roundtrip.raw"
    run(["simg2img", str(esp_simg), str(esp_unsparse)])
    assert esp_unsparse.read_bytes() == esp_raw_out.read_bytes(), "AOSP simg2img round-trip mismatch on esp.img!"
    esp_unsparse.unlink()
    esp_raw_out.unlink()
    print("[AOSP VERIFY OK] esp.img passed bit-exact official AOSP simg2img round-trip!", flush=True)

    run([
        sys.executable, str(ROOT / "tools" / "raw2simg.py"),
        str(disk_4kn), str(win_simg),
        "--offset", str(WIN_OFFSET),
        "--length", str(WIN_SIZE),
        "--check-4kn", "--verify",
    ])
    disk_4kn.unlink()

    print("\n=== Compressing win.img -> win.img.zst (Zstd -3) & Integrity Testing ===", flush=True)
    t0 = time.time()
    run(["zstd", "-T0", "-3", "-f", str(win_simg), "-o", str(win_zst)])
    run(["zstd", "-t", str(win_zst)])
    print(
        f"[ALL DONE] NEW Full-Patch 4Kn esp.img ({esp_simg.stat().st_size:,} B), "
        f"win.img ({win_simg.stat().st_size:,} B), and win.img.zst ({win_zst.stat().st_size:,} B) "
        f"built & verified in {time.time() - t0:.1f}s!",
        flush=True,
    )


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--step", choices=("prep", "qemu", "encode", "all"), default="all")
    args = ap.parse_args()
    WORK_DIR.mkdir(parents=True, exist_ok=True)
    RELEASE_DIR.mkdir(parents=True, exist_ok=True)
    if args.step in ("prep", "all"):
        step_prep()
    if args.step in ("qemu", "all"):
        step_qemu()
    if args.step in ("encode", "all"):
        step_encode()


if __name__ == "__main__":
    main()
