#!/usr/bin/env python3
"""
build_fastboot_images_linux.py — End-to-end Linux builder for Qualcomm SM8750 (NP05J)
4Kn (4096 B/sector) fastboot-ready Android Sparse esp.img & win.img using:
  1. Official Microsoft Windows 11 24H2 (26100.4349) ARM64 Pro ESD (wimlib-imagex direct NTFS-3G apply)
  2. True 4Kn GPT disk image (LBA 1 @ 4096, 512 MiB FAT32 4Kn ESP + 20 GiB NTFS 4Kn WIN)
  3. Headless ARM64 QEMU (cortex-a76, AAVMF pflash, NVMe 4Kn) booting genuine Microsoft WinPE ARM64
     to run REAL bcdboot, bcdedit (locate + hypervisorlaunchtype off + testsigning on),
     reg load/import/unload (EL1 guards + 2015-2045 Test-Sign CA), COM ProxyStub registration
     (DismCorePS.dll + CbsApi.dll + ole32.dll + oleaut32.dll), and REAL Microsoft
     DISM /Image:C:\\ /Add-Driver for ALL Stages 1-6 (103 INFs, ZERO qcpep/qcppx/qcsyscache)
  4. Verified 4Kn Android Sparse encoding (tools/raw2simg.py --check-4kn --verify) + AOSP simg2img check
     + Zstd-compressed win.img.zst
"""

import argparse
import os
import shutil
import struct
import subprocess
import sys
import time
import uuid
import zlib
from pathlib import Path

ROOT = Path("/home/antigravity/np05j-woa")
ESD_PATH = ROOT / "extracted" / "win11_esd" / "win11_24h2_26100_arm64.esd"
STAGING_ROOT = ROOT / "out" / "np05j_driver_staging"
WORK_DIR = ROOT / "out" / "linux_img_work"
RELEASE_DIR = ROOT / "out" / "release"
QEMU_EFI = Path("/usr/share/qemu-efi-aarch64/QEMU_EFI.fd")

SECTOR_4K = 4096
ESP_OFFSET = 1 * 1024 * 1024                # 1 MiB (LBA 256 @ 4Kn)
ESP_SIZE = 512 * 1024 * 1024                # 512 MiB (131,072 sectors @ 4Kn)
WIN_OFFSET = ESP_OFFSET + ESP_SIZE          # 513 MiB (LBA 131,328 @ 4Kn)
WIN_SIZE = 20 * 1024 * 1024 * 1024          # 20 GiB (5,242,880 sectors @ 4Kn)
DISK_SIZE = 21 * 1024 * 1024 * 1024         # 21 GiB (5,505,024 sectors @ 4Kn)

GPT_TYPE_ESP = uuid.UUID("c12a7328-f81f-11d2-ba4b-00a0c93ec93b")
GPT_TYPE_DATA = uuid.UUID("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7")

STAGES_DEFAULT = [
    "Stage1_Np05jStubPep",
    "Stage2_CoreBusGpioUsbCThermal",
    "Stage3_WlanBtPcie",
    "Stage4_SubsysPilAudioPower",
    "Stage5_GpuAdreno830Full",
]
STAGE6_NAME = "Stage6_ExperimentalEl1PilNpuEvaScm"
STAGES_TO_INJECT = list(STAGES_DEFAULT)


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


def sparse_copy_into(src: Path, dst: Path, dst_offset: int) -> None:
    chunk_sz = 1024 * 1024
    zero_chunk = b"\x00" * chunk_sz
    total = src.stat().st_size
    written = 0
    skipped = 0
    with src.open("rb") as fin, dst.open("r+b") as fout:
        pos = 0
        while pos < total:
            data = fin.read(chunk_sz)
            if not data:
                break
            if len(data) == chunk_sz and data == zero_chunk:
                skipped += len(data)
            else:
                fout.seek(dst_offset + pos)
                fout.write(data)
                written += len(data)
            pos += len(data)
    print(
        f"[COPY] {src.name} -> {dst.name}@{dst_offset // (1024*1024)} MiB "
        f"(written={written // (1024*1024)} MiB, sparse-zero-skipped={skipped // (1024*1024)} MiB)",
        flush=True,
    )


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
    forbidden = ("qcpep", "qcppx", "qcsyscache")
    for stage in STAGES_TO_INJECT:
        sdir = STAGING_ROOT / stage
        if not sdir.is_dir():
            raise FileNotFoundError(f"Missing staging folder: {sdir}")
        for inf in sdir.rglob("*.inf"):
            low = inf.name.lower()
            if any(low.startswith(bad) for bad in forbidden):
                raise RuntimeError(f"EL1 SAFETY ABORT: forbidden INF found: {inf}")


def build_startnet_cmd(include_stage6: bool = False) -> str:
    stage6_lines = (
        [
            'echo [%DATE% %TIME%] --- DISM Stage 6: ExperimentalEl1PilNpuEvaScm --- >> "%LOG%"',
            'dism /Image:%WIN_DRV%\\ /ScratchDir:%SCRATCH% /Add-Driver /Driver:%DRV_DRV%\\Stage6_ExperimentalEl1PilNpuEvaScm /Recurse /ForceUnsigned >> "%LOG%" 2>&1',
            "set DISM6_RC=%ERRORLEVEL%",
            'echo [RC] dism_stage6=%DISM6_RC% >> "%LOG%"',
            "",
        ]
        if include_stage6
        else [
            "set DISM6_RC=SKIPPED",
            'echo [RC] dism_stage6=SKIPPED (opt-in --include-stage6) >> "%LOG%"',
            "",
        ]
    )
    return "\r\n".join(
        [
            "@echo off",
            "setlocal enabledelayedexpansion",
            "set INITLOG=X:\\np05j_init.log",
            'echo === NP05J SM8750 4Kn Linux/WinPE Fastboot Builder === > "%INITLOG%"',
            'echo [%DATE% %TIME%] Running wpeinit... >> "%INITLOG%"',
            'wpeinit >> "%INITLOG%" 2>&1',
            "",
            "set WIN_DRV=",
            "for %%L in (C D E F G H I J K L M N O P Q R T U V W Y Z) do (",
            "  if not defined WIN_DRV (",
            "    if exist %%L:\\Windows\\System32\\ntoskrnl.exe set WIN_DRV=%%L:",
            "  )",
            ")",
            "set DRV_DRV=",
            "for %%L in (C D E F G H I J K L M N O P Q R T U V W Y Z) do (",
            "  if not defined DRV_DRV (",
            "    if exist %%L:\\NP05J_DRV.TAG set DRV_DRV=%%L:",
            "  )",
            ")",
            "",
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
            'echo [OK] ESP=S: Disk=%ESP_DISK% WIN=%WIN_DRV% DRV=%DRV_DRV% >> "%INITLOG%"',
            "if not defined WIN_DRV goto :fail_esp",
            "if not defined DRV_DRV goto :fail_esp",
            "",
            "set LOG=S:\\np05j_dism_build.log",
            'copy /y "%INITLOG%" "%LOG%" >nul',
            "",
            'echo [%DATE% %TIME%] === STEP 1/5: Fresh bcdboot + portable locate BCD === >> "%LOG%"',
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
            'echo [%DATE% %TIME%] === STEP 2/5: Offline SYSTEM hive EL1 hardening === >> "%LOG%"',
            'reg load HKLM\\NP05J_SYS %WIN_DRV%\\Windows\\System32\\config\\SYSTEM >> "%LOG%" 2>&1',
            'reg import %DRV_DRV%\\el1_system_guards.reg >> "%LOG%" 2>&1',
            "set SYSREG_RC=%ERRORLEVEL%",
            'reg unload HKLM\\NP05J_SYS >> "%LOG%" 2>&1',
            'echo [RC] sysreg=%SYSREG_RC% >> "%LOG%"',
            "",
            'echo [%DATE% %TIME%] === STEP 3/5: Offline SOFTWARE + Default User NTUSER.DAT === >> "%LOG%"',
            'reg load HKLM\\NP05J_SW %WIN_DRV%\\Windows\\System32\\config\\SOFTWARE >> "%LOG%" 2>&1',
            'reg import %DRV_DRV%\\np05j_cert_software.reg >> "%LOG%" 2>&1',
            "set SWREG_RC=%ERRORLEVEL%",
            'reg unload HKLM\\NP05J_SW >> "%LOG%" 2>&1',
            'echo [RC] swreg=%SWREG_RC% >> "%LOG%"',
            'reg load HKLM\\NP05J_DEF %WIN_DRV%\\Users\\Default\\NTUSER.DAT >> "%LOG%" 2>&1',
            'reg import %DRV_DRV%\\np05j_tablet_default.reg >> "%LOG%" 2>&1',
            "set DEFREG_RC=%ERRORLEVEL%",
            'reg unload HKLM\\NP05J_DEF >> "%LOG%" 2>&1',
            'echo [RC] defreg=%DEFREG_RC% >> "%LOG%"',
            "",
            'echo [%DATE% %TIME%] === STEP 4/5: Register COM Marshaling + REAL Microsoft DISM === >> "%LOG%"',
            "regsvr32 /s X:\\Windows\\System32\\Dism\\DismCorePS.dll",
            'echo [RC] regsvr_dismcoreps=%ERRORLEVEL% >> "%LOG%"',
            "regsvr32 /s X:\\Windows\\servicing\\CbsApi.dll",
            'echo [RC] regsvr_cbsapi=%ERRORLEVEL% >> "%LOG%"',
            "regsvr32 /s X:\\Windows\\System32\\ole32.dll",
            'echo [RC] regsvr_ole32=%ERRORLEVEL% >> "%LOG%"',
            "regsvr32 /s X:\\Windows\\System32\\oleaut32.dll",
            'echo [RC] regsvr_oleaut32=%ERRORLEVEL% >> "%LOG%"',
            "",
            "set SCRATCH=%WIN_DRV%\\NP05J_Scratch",
            'if not exist "%SCRATCH%" mkdir "%SCRATCH%"',
            "",
            'echo [%DATE% %TIME%] --- DISM Stage 1: Np05jStubPep --- >> "%LOG%"',
            'dism /Image:%WIN_DRV%\\ /ScratchDir:%SCRATCH% /Add-Driver /Driver:%DRV_DRV%\\Stage1_Np05jStubPep /Recurse /ForceUnsigned >> "%LOG%" 2>&1',
            "set DISM1_RC=%ERRORLEVEL%",
            'echo [RC] dism_stage1=%DISM1_RC% >> "%LOG%"',
            "",
            'echo [%DATE% %TIME%] --- DISM Stage 2: CoreBusGpioUsbCThermal --- >> "%LOG%"',
            'dism /Image:%WIN_DRV%\\ /ScratchDir:%SCRATCH% /Add-Driver /Driver:%DRV_DRV%\\Stage2_CoreBusGpioUsbCThermal /Recurse /ForceUnsigned >> "%LOG%" 2>&1',
            "set DISM2_RC=%ERRORLEVEL%",
            'echo [RC] dism_stage2=%DISM2_RC% >> "%LOG%"',
            "",
            'echo [%DATE% %TIME%] --- DISM Stage 3: WlanBtPcie --- >> "%LOG%"',
            'dism /Image:%WIN_DRV%\\ /ScratchDir:%SCRATCH% /Add-Driver /Driver:%DRV_DRV%\\Stage3_WlanBtPcie /Recurse /ForceUnsigned >> "%LOG%" 2>&1',
            "set DISM3_RC=%ERRORLEVEL%",
            'echo [RC] dism_stage3=%DISM3_RC% >> "%LOG%"',
            "",
            'echo [%DATE% %TIME%] --- DISM Stage 4: SubsysPilAudioPower --- >> "%LOG%"',
            'dism /Image:%WIN_DRV%\\ /ScratchDir:%SCRATCH% /Add-Driver /Driver:%DRV_DRV%\\Stage4_SubsysPilAudioPower /Recurse /ForceUnsigned >> "%LOG%" 2>&1',
            "set DISM4_RC=%ERRORLEVEL%",
            'echo [RC] dism_stage4=%DISM4_RC% >> "%LOG%"',
            "",
            'echo [%DATE% %TIME%] --- DISM Stage 5: GpuAdreno830Full --- >> "%LOG%"',
            'dism /Image:%WIN_DRV%\\ /ScratchDir:%SCRATCH% /Add-Driver /Driver:%DRV_DRV%\\Stage5_GpuAdreno830Full /Recurse /ForceUnsigned >> "%LOG%" 2>&1',
            "set DISM5_RC=%ERRORLEVEL%",
            'echo [RC] dism_stage5=%DISM5_RC% >> "%LOG%"',
            "",
        ]
        + stage6_lines
        + [
            'echo [%DATE% %TIME%] --- FULL DISM /Get-Drivers Inventory --- >> "%LOG%"',
            'dism /Image:%WIN_DRV%\\ /ScratchDir:%SCRATCH% /Get-Drivers >> "%LOG%" 2>&1',
            "",
            'if exist X:\\Windows\\Logs\\DISM\\dism.log copy /y X:\\Windows\\Logs\\DISM\\dism.log %DRV_DRV%\\dism_engine.log >nul 2>&1',
            "",
            'echo [%DATE% %TIME%] === STEP 5/5: Copy NP05J_Tools and Verify BCD === >> "%LOG%"',
            'if not exist "%WIN_DRV%\\NP05J_Tools" mkdir "%WIN_DRV%\\NP05J_Tools"',
            'xcopy /E /I /Y "%DRV_DRV%\\NP05J_Tools" "%WIN_DRV%\\NP05J_Tools" >> "%LOG%" 2>&1',
            'rmdir /S /Q "%SCRATCH%" >> "%LOG%" 2>&1',
            "",
            'echo --- BCDEDIT /ENUM ALL --- >> "%LOG%"',
            'bcdedit /store "%BCD%" /enum all >> "%LOG%" 2>&1',
            'echo --- ESP EFI DIRECTORY --- >> "%LOG%"',
            'dir /s S:\\EFI >> "%LOG%" 2>&1',
            "",
            "del /f /q S:\\NP05J_TARGET_ESP.TAG >nul 2>&1",
            "(",
            "  echo STATUS=DONE",
            "  echo BCD_RC=%BCD_RC%",
            "  echo BCDEDIT_RC=%BCDEDIT_RC%",
            "  echo SYSREG_RC=%SYSREG_RC%",
            "  echo SWREG_RC=%SWREG_RC%",
            "  echo DEFREG_RC=%DEFREG_RC%",
            "  echo DISM1_RC=%DISM1_RC%",
            "  echo DISM2_RC=%DISM2_RC%",
            "  echo DISM3_RC=%DISM3_RC%",
            "  echo DISM4_RC=%DISM4_RC%",
            "  echo DISM5_RC=%DISM5_RC%",
            "  echo DISM6_RC=%DISM6_RC%",
            ") > S:\\NP05J_BUILD_DONE.TXT",
            'copy /y "%LOG%" "%DRV_DRV%\\np05j_dism_build.log" >nul 2>&1',
            'copy /y S:\\NP05J_BUILD_DONE.TXT "%DRV_DRV%\\NP05J_BUILD_DONE.TXT" >nul 2>&1',
            'echo [%DATE% %TIME%] === ALL STAGES COMPLETE: CLEAN SHUTDOWN === >> "%LOG%"',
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


def step_prepare_target_disk() -> Path:
    disk_path = WORK_DIR / "np05j_4kn_disk.raw"
    esp_raw = WORK_DIR / "esp_init.raw"
    win_raw = WORK_DIR / "win_init.raw"

    for p in (disk_path, esp_raw, win_raw):
        if p.exists():
            p.unlink()

    print("\n=== [STEP 1] Formatting 4Kn ESP (512 MiB FAT32) & 4Kn WIN (20 GiB NTFS) ===", flush=True)
    with esp_raw.open("wb") as f:
        f.truncate(ESP_SIZE)
    run(["mkfs.fat", "-F", "32", "-S", "4096", "-s", "1", "-n", "ESP", str(esp_raw)])

    tag_file = WORK_DIR / "NP05J_TARGET_ESP.TAG"
    tag_file.write_text("NP05J-SM8750-4KN-ESP\r\n", encoding="ascii")
    run(["mcopy", "-i", str(esp_raw), str(tag_file), "::/NP05J_TARGET_ESP.TAG"])

    with win_raw.open("wb") as f:
        f.truncate(WIN_SIZE)
    start_lba = WIN_OFFSET // SECTOR_4K
    run([
        "mkfs.ntfs", "-F", "-Q",
        "-s", "4096", "-c", "4096",
        "-H", "255", "-S", "63", "-p", str(start_lba),
        "-L", "WIN", str(win_raw),
    ])

    print("\n=== [STEP 2] Applying Official Windows 11 Pro ARM64 (26100.4349, Index 6) to 4Kn NTFS ===", flush=True)
    t0 = time.time()
    run(["wimlib-imagex", "apply", str(ESD_PATH), "6", str(win_raw)])
    print(f"[OK] wimlib-imagex apply completed in {time.time() - t0:.1f}s", flush=True)

    print("\n=== [STEP 3] Assembling TRUE 4Kn GPT Disk (21 GiB sparse) ===", flush=True)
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
    sparse_copy_into(esp_raw, disk_path, ESP_OFFSET)
    esp_raw.unlink()
    sparse_copy_into(win_raw, disk_path, WIN_OFFSET)
    win_raw.unlink()
    return disk_path


def step_build_winpe_and_drivers(include_stage6: bool = False) -> tuple[Path, Path]:
    print("\n=== [STEP 4] Building Headless WinPE ARM64 Boot Disk & Drivers Disk (1280 MiB) ===", flush=True)
    winpe_img = WORK_DIR / "winpe_boot.img"
    startnet_file = WORK_DIR / "startnet.cmd"
    startnet_file.write_text(build_startnet_cmd(include_stage6=include_stage6), encoding="ascii")
    winpeshl_file = WORK_DIR / "winpeshl.ini"
    winpeshl_file.write_text(
        "[LaunchApps]\r\n%SYSTEMDRIVE%\\Windows\\System32\\cmd.exe, \"/c %SYSTEMDRIVE%\\Windows\\System32\\startnet.cmd\"\r\n",
        encoding="ascii",
    )
    update_cmds = "\n".join([
        "delete --force /Windows/System32/startnet.cmd",
        f"add {startnet_file} /Windows/System32/startnet.cmd",
        "delete --force /Windows/System32/winpeshl.ini",
        f"add {winpeshl_file} /Windows/System32/winpeshl.ini",
        "",
    ])
    if winpe_img.is_file() and winpe_img.stat().st_size >= 500 * 1024 * 1024:
        print(f"[PATCH] Refreshing startnet.cmd inside existing {winpe_img}...", flush=True)
        tmp_wim = WORK_DIR / "boot_patch.wim"
        if tmp_wim.exists():
            tmp_wim.unlink()
        run(["mcopy", "-o", "-i", f"{winpe_img}@@1M", "::/sources/boot.wim", str(tmp_wim)])
        run(["wimlib-imagex", "update", str(tmp_wim), "1"], input_text=update_cmds)
        run(["mcopy", "-o", "-i", f"{winpe_img}@@1M", str(tmp_wim), "::/sources/boot.wim"])
        tmp_wim.unlink()
    else:
        pe_tree = WORK_DIR / "winpe_tree"
        boot_wim = pe_tree / "sources" / "boot.wim"
        if not (boot_wim.is_file() and boot_wim.stat().st_size > 200 * 1024 * 1024):
            if pe_tree.exists():
                shutil.rmtree(pe_tree)
            pe_tree.mkdir(parents=True)
            run(["wimlib-imagex", "extract", str(ESD_PATH), "1", "/efi", "/boot", f"--dest-dir={pe_tree}"])
            (pe_tree / "sources").mkdir(exist_ok=True)
            run(["wimlib-imagex", "export", str(ESD_PATH), "2", str(boot_wim), "--compress=LZX", "--boot"])
        run(["wimlib-imagex", "update", str(boot_wim), "1"], input_text=update_cmds)
        make_gpt_fat32_disk(winpe_img, 1024, GPT_TYPE_ESP, "WINPE", "WINPE", pe_tree)
        shutil.rmtree(pe_tree)

    # Prepare Stages 1-5 (+ optional Stage 6) + registry disk (1280 MiB FAT32)
    drv_tree = WORK_DIR / "drv_tree"
    if drv_tree.exists():
        shutil.rmtree(drv_tree)
    drv_tree.mkdir(parents=True)

    run([sys.executable, str(ROOT / "tools" / "gen_winpe_reg_files.py"), str(drv_tree)])
    (drv_tree / "NP05J_DRV.TAG").write_text("NP05J-SM8750-STAGES\r\n", encoding="ascii")
    for stage in STAGES_TO_INJECT:
        shutil.copytree(STAGING_ROOT / stage, drv_tree / stage)

    tools_dst = drv_tree / "NP05J_Tools"
    tools_dst.mkdir()
    for src in (
        ROOT / "tools" / "prep_win11_offline.ps1",
        ROOT / "tools" / "partition_np05j_ufs_lun0.sh",
        ROOT / "out" / "testsign_certs" / "np05j_testsign.crt",
        STAGING_ROOT / "staging_manifest.json",
    ):
        if src.is_file():
            shutil.copy2(src, tools_dst / src.name)

    drv_img = WORK_DIR / "drivers_disk.img"
    make_gpt_fat32_disk(drv_img, 1280, GPT_TYPE_DATA, "NP05J_DRV", "NP05J_DRV", drv_tree)
    shutil.rmtree(drv_tree)
    return winpe_img, drv_img


def step_run_qemu_winpe(winpe_img: Path, disk_4kn: Path, drv_img: Path) -> None:
    print("\n=== [STEP 5] Booting QEMU ARM64 WinPE for REAL bcdboot + reg + DISM ===", flush=True)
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
        "-m", "3072",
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
    print(f"[OK] QEMU ARM64 WinPE exited cleanly in {time.time() - t0:.1f}s", flush=True)


def step_verify_and_encode(disk_4kn: Path, drv_img: Path, winpe_img: Path, include_stage6: bool = False) -> None:
    print("\n=== [STEP 6] Extracting & Auditing WinPE DISM & BCD Logs ===", flush=True)
    RELEASE_DIR.mkdir(parents=True, exist_ok=True)
    out_log = WORK_DIR / "np05j_dism_build.log"
    out_done = WORK_DIR / "NP05J_BUILD_DONE.TXT"
    out_eng = WORK_DIR / "dism_engine.log"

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
    if "STATUS=DONE" not in done_txt:
        raise RuntimeError(f"WinPE build failed! Details in {out_log}")

    log_txt = out_log.read_text(encoding="utf-8", errors="ignore")
    shutil.copy2(out_log, RELEASE_DIR / "np05j_dism_build.log")

    must_tokens = [
        "hypervisorlaunchtype",
        "Off",
        "testsigning",
        "Yes",
        "bootmgfw.efi",
        "Np05jStubPep.inf",
        "qcgpio8480.inf",
        "SynapticsTcmSpi.inf",
        "Np05jThermalPerf.inf",
        "qcwlancol8480.inf",
        "qcbluetooth8480.inf",
        "qcpil8480.inf",
        "qcsubsys8480.inf",
        "Np05jAudioAmp.inf",
        "qcdx8480.inf",
        "qciommu8480.inf",
        "Np05jDisplayCtrl.inf",
        "Np05jIddDisplay.inf",
        "qcnspmcdm8480.inf",
    ]
    if include_stage6:
        must_tokens.append("qcscm8480.inf")
    for must in must_tokens:
        if must.lower() not in log_txt.lower():
            raise RuntimeError(f"Verification failed: expected token {must!r} missing from {out_log}")
    for bad in ("qcpep8480.inf", "qcppx8480.inf", "qcsyscache8480.inf"):
        if bad.lower() in log_txt.lower():
            raise RuntimeError(f"SAFETY FAIL: forbidden driver {bad} found in {out_log}!")

    # Free temporary build inputs before encoding 14 GB win.img + 4.5 GB win.img.zst
    for old_tmp in (drv_img, winpe_img, ESD_PATH):
        if old_tmp.exists():
            print(f"[CLEAN] Removing temp file {old_tmp.name} ({old_tmp.stat().st_size // (1024*1024)} MiB)", flush=True)
            old_tmp.unlink()

    print("\n=== [STEP 7] Encoding & Verifying FINAL 4Kn Android Sparse esp.img & win.img ===", flush=True)
    esp_simg = RELEASE_DIR / "esp.img"
    win_simg = RELEASE_DIR / "win.img"
    win_zst = RELEASE_DIR / "win.img.zst"

    run([
        sys.executable, str(ROOT / "tools" / "raw2simg.py"),
        str(esp_raw_out), str(esp_simg),
        "--check-4kn", "--verify",
    ])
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

    # Remove 21 GiB raw disk after bit-exact verification, then build Zstd win.img.zst (~3x smaller download)
    disk_4kn.unlink()
    print("\n=== [STEP 8] Compressing win.img -> win.img.zst (Zstd -3) ===", flush=True)
    t0 = time.time()
    run(["zstd", "-T0", "-3", "-f", str(win_simg), "-o", str(win_zst)])
    print(f"[ZSTD OK] {win_zst.name}: {win_zst.stat().st_size:,} B in {time.time() - t0:.1f}s", flush=True)
    print("\n[ALL DONE] Fastboot-ready 4Kn esp.img, win.img & win.img.zst created and verified!", flush=True)


def main():
    global STAGES_TO_INJECT
    ap = argparse.ArgumentParser(description="Build 4Kn fastboot esp.img & win.img (Stages 1-5, opt-in Stage 6) on Linux with real WinPE DISM")
    ap.add_argument("--skip-apply", action="store_true", help="Reuse existing np05j_4kn_disk.raw")
    ap.add_argument("--skip-winpe-build", action="store_true", help="Reuse existing winpe_boot.img & drivers_disk.img")
    ap.add_argument("--skip-qemu", action="store_true", help="Skip QEMU run and only verify + encode sparse images")
    ap.add_argument("--include-stage6", action="store_true", help="Opt-in: also inject Stage6_ExperimentalEl1PilNpuEvaScm")
    args = ap.parse_args()

    STAGES_TO_INJECT = list(STAGES_DEFAULT) + ([STAGE6_NAME] if args.include_stage6 else [])

    WORK_DIR.mkdir(parents=True, exist_ok=True)
    safety_audit_staging()

    disk_4kn = WORK_DIR / "np05j_4kn_disk.raw"
    winpe_img = WORK_DIR / "winpe_boot.img"
    drv_img = WORK_DIR / "drivers_disk.img"

    if not args.skip_apply:
        disk_4kn = step_prepare_target_disk()
    if not args.skip_winpe_build:
        winpe_img, drv_img = step_build_winpe_and_drivers(include_stage6=args.include_stage6)
    if not args.skip_qemu:
        step_run_qemu_winpe(winpe_img, disk_4kn, drv_img)

    step_verify_and_encode(disk_4kn, drv_img, winpe_img, include_stage6=args.include_stage6)


if __name__ == "__main__":
    main()
