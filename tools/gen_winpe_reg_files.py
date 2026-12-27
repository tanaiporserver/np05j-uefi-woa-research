#!/usr/bin/env python3
r"""
gen_winpe_reg_files.py — Generates exact Windows Registry Editor 5.00 (.reg, UTF-16LE) files
for offline injection inside WinPE (via `reg load` + `reg import` + `reg unload`):
  1. el1_system_guards.reg       — SM8750 Gunyah EL1 guards + ConvertibleSlateMode=0 + 200% DPI + WU service lock (HKLM\NP05J_SYS)
  2. np05j_cert_software.reg     — Backdated 2015-2045 Root CA + Leaf Cert + OOBE BypassNRO + AutoRotation + DWM MPO Off
                                   + Persistent WCS ICC v4.3 ProfileAssociations (NP05J_P3_Standard.icm default) + WU Policy (HKLM\NP05J_SW)
  3. np05j_tablet_default.reg    — Default User TabletTip\1.7 AutoInvoke + Touch Taskbar + 200% DPI Scaling (HKLM\NP05J_DEF)
"""

import hashlib
import struct
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization

ROOT = Path("/home/antigravity/np05j-woa")
CERT_ROOT = ROOT / "out" / "testsign_certs" / "np05j_testsign.crt"
CERT_LEAF = ROOT / "out" / "testsign_certs" / "np05j_leaf.crt"


def format_hex_bytes(data: bytes, indent: int = 2) -> str:
    hex_items = [f"{b:02x}" for b in data]
    lines = []
    chunk = 20
    for i in range(0, len(hex_items), chunk):
        part = ",".join(hex_items[i : i + chunk])
        if i + chunk < len(hex_items):
            part += ",\\"
        lines.append((" " * indent if i > 0 else "") + part)
    return "\r\n".join(lines)


def encode_reg_multi_sz(strings: list[str]) -> str:
    raw = b"".join(s.encode("utf-16-le") + b"\x00\x00" for s in strings) + b"\x00\x00"
    return "hex(7):" + format_hex_bytes(raw)


def cert_store_entry(cert_path: Path) -> tuple[str, str]:
    cert_obj = x509.load_pem_x509_certificate(cert_path.read_bytes())
    der = cert_obj.public_bytes(serialization.Encoding.DER)
    thumb = hashlib.sha1(der).hexdigest().upper()
    blob = struct.pack("<III", 32, 1, len(der)) + der
    return thumb, format_hex_bytes(blob)


def build_system_reg() -> str:
    sch_bal  = "381b4222-f694-41f0-9685-ff5bb260df2e"  # Balanced
    sch_high = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c"  # High Performance (Game Space)
    sch_save = "a1841308-3541-4fab-bc81-f71556f20b4a"  # Power Saver
    schemes = [sch_bal, sch_high, sch_save]

    # Shared safety & tablet button actions across all 3 schemes
    shared_power = [
        (r"54533251-82be-4824-96c1-47b60b740d00\5d76a2ca-e8c0-402f-a133-2158492d58ad", 0, 0),    # Processor Idle Disable = 0 (WFI ON)
        (r"501a4d13-42af-4429-9fd1-a8218c268e20\ee12f906-d277-404b-b6da-e5fa1a576df5", 0, 0),    # PCIe ASPM OFF (EL1 safe)
        (r"2a737441-1930-4402-8d77-b2bebba308a3\48e6b7a6-50f5-4782-a5d4-53bb8f07e226", 0, 0),    # USB Selective Suspend OFF
        (r"54533251-82be-4824-96c1-47b60b740d00\7f2f5cfa-f10c-4823-b5e1-e93ae85f46b5", 4, 4),    # Oryon Hetero Policy: Auto (6x Perf <-> 2x Prime)
        (r"54533251-82be-4824-96c1-47b60b740d00\893dee8e-2bef-41e0-89c6-b55d0929964c", 5, 5),    # Min Processor State Perf: 5%
        (r"54533251-82be-4824-96c1-47b60b740d00\893dee8e-2bef-41e0-89c6-b55d0929964d", 5, 5),    # Min Processor State Prime: 5%
        # SUB_INTSTEER: INTSTEERMODE = 4 (Lock Interrupt Routing — prevents Gunyah EL2 vgic_list_irq crash on HalpInterruptRebalance)
        (r"48672f38-7a9a-4bb2-8bf8-3d85be19de4e\2bfc24f9-5ea2-4801-8213-3dbae01aa39d", 4, 4),
        # SUB_INTSTEER: INTSTEERLOAD = 100 (Target Load % = 100 — disables load-based interrupt rebalancing)
        (r"48672f38-7a9a-4bb2-8bf8-3d85be19de4e\73cde64d-d720-4bb2-a860-c755afe77ef2", 100, 100),
        # SUB_BUTTONS (Power button / Sleep button / Hall Lid -> Sleep = 1, S4 Hibernate disabled = 0)
        (r"4f971e89-eebd-4455-a8de-9e59040e7347\7648efa3-dd9c-4e3e-b566-50f929386280", 1, 1),    # PBUTTONACTION: Sleep
        (r"4f971e89-eebd-4455-a8de-9e59040e7347\96996bc0-ad50-47ec-923b-6f41874dd9eb", 1, 1),    # SBUTTONACTION: Sleep
        (r"4f971e89-eebd-4455-a8de-9e59040e7347\5ca83367-6e45-459f-a27b-476b1d01c936", 1, 1),    # LIDACTION: Sleep
        (r"238c9fa8-0aad-41ed-83f4-97be242c8f20\9d7815a6-7ee4-497e-8888-515a05f02364", 0, 0),    # HIBERIDLE: Disable S4 hibernate
        (r"238c9fa8-0aad-41ed-83f4-97be242c8f20\f15576e8-98b7-4186-b944-eafa664402d9", 1, 0),    # ConnectivityInStandby: AC=1, DC=0
    ]

    # Per-scheme Oryon Gen 2 PPM profiles: (guid, {scheme: (ac, dc)})
    per_scheme_power = [
        # PERFBOOSTMODE: 4=EfficientAggressive, 3=EfficientEnabled, 2=Aggressive
        (r"54533251-82be-4824-96c1-47b60b740d00\be337238-0d82-4146-a960-4f3749d470c7", {
            sch_bal: (4, 3), sch_high: (2, 2), sch_save: (3, 3),
        }),
        # SCHEDPOLICY: 5=PreferEfficient, 4=Efficient, 2=PreferPerformant
        (r"54533251-82be-4824-96c1-47b60b740d00\93b8b6dc-0698-4d1c-9ee4-0644e900c85d", {
            sch_bal: (5, 4), sch_high: (2, 2), sch_save: (4, 4),
        }),
        # SHORTSCHEDPOLICY: 5=PreferEfficient (allows Prime UI bursts), 4=Efficient, 3=EfficientOnly, 2=PreferPerformant
        (r"54533251-82be-4824-96c1-47b60b740d00\bae08b81-2d5e-4688-ad6a-13243356654b", {
            sch_bal: (5, 4), sch_high: (2, 2), sch_save: (3, 3),
        }),
        # PROCTHROTTLEMAX (Class 0: 6x Perf)
        (r"54533251-82be-4824-96c1-47b60b740d00\bc5038f7-23e0-4960-96da-33abaf5935ec", {
            sch_bal: (100, 100), sch_high: (100, 100), sch_save: (85, 70),
        }),
        # PROCTHROTTLEMAX1 (Class 1: 2x Prime)
        (r"54533251-82be-4824-96c1-47b60b740d00\bc5038f7-23e0-4960-96da-33abaf5935ed", {
            sch_bal: (100, 90), sch_high: (100, 100), sch_save: (80, 65),
        }),
        # CPMINCORES (Class 0: 100% unparked — prevents Gunyah EL2 vgic_list_irq crash during HalpInterruptRebalance)
        (r"54533251-82be-4824-96c1-47b60b740d00\0cc5b647-c1df-4637-891a-dec35c318583", {
            sch_bal: (100, 100), sch_high: (100, 100), sch_save: (100, 100),
        }),
        # CPMINCORES1 (Class 1: 100% unparked — prevents Gunyah EL2 vgic_list_irq crash during HalpInterruptRebalance)
        (r"54533251-82be-4824-96c1-47b60b740d00\0cc5b647-c1df-4637-891a-dec35c318584", {
            sch_bal: (100, 100), sch_high: (100, 100), sch_save: (100, 100),
        }),
        # HETEROCLASS0FLOOR (Class 0 floor %)
        (r"54533251-82be-4824-96c1-47b60b740d00\fddc842b-8364-4edc-94cf-c17f60de1c80", {
            sch_bal: (20, 15), sch_high: (30, 25), sch_save: (15, 10),
        }),
    ]

    lines = ["Windows Registry Editor Version 5.00", ""]
    daemon_img_hex = format_hex_bytes(("%ProgramFiles%\\NP05J\\Np05jHwDaemon.exe\x00").encode("utf-16-le"))

    for cs in ("ControlSet001", "ControlSet002"):
        pwr_root = f"HKEY_LOCAL_MACHINE\\NP05J_SYS\\{cs}\\Control\\Power\\PowerSettings"
        for sub_guid, ac_val, dc_val in shared_power:
            lines += [f"[{pwr_root}\\{sub_guid}]", '"Attributes"=dword:00000002', ""]
            for sch in schemes:
                lines += [
                    f"[{pwr_root}\\{sub_guid}\\DefaultPowerSchemeValues\\{sch}]",
                    f'"ACSettingIndex"=dword:{ac_val:08x}',
                    f'"DCSettingIndex"=dword:{dc_val:08x}',
                    "",
                ]
        for sub_guid, per_sch in per_scheme_power:
            lines += [f"[{pwr_root}\\{sub_guid}]", '"Attributes"=dword:00000002', ""]
            for sch in schemes:
                ac_val, dc_val = per_sch[sch]
                lines += [
                    f"[{pwr_root}\\{sub_guid}\\DefaultPowerSchemeValues\\{sch}]",
                    f'"ACSettingIndex"=dword:{ac_val:08x}',
                    f'"DCSettingIndex"=dword:{dc_val:08x}',
                    "",
                ]

        lines += [
            # Smooth 165Hz Dual-DSI OLED frame pacing & low-jitter kernel timers
            f"[HKEY_LOCAL_MACHINE\\NP05J_SYS\\{cs}\\Control\\Session Manager\\kernel]",
            '"GlobalTimerResolutionRequests"=dword:00000001',
            "",
            # Fast startup off (safe for dual-boot / fastboot)
            f"[HKEY_LOCAL_MACHINE\\NP05J_SYS\\{cs}\\Control\\Session Manager\\Power]",
            '"HiberbootEnabled"=dword:00000000',
            "",
            # Autonomous INTSTEERING BootExecute guard override (4 = Lock Interrupt Routing)
            f"[HKEY_LOCAL_MACHINE\\NP05J_SYS\\{cs}\\Control\\NP05J\\IntSteerBoot]",
            '"SteeringMode"=dword:00000004',
            "",
            # Enable Modern Standby (S0ix via FACP LOW_POWER_S0_IDLE_CAPABLE=1) & disable S4 Hibernate on EL1
            f"[HKEY_LOCAL_MACHINE\\NP05J_SYS\\{cs}\\Control\\Power]",
            '"CsEnabled"=-',
            '"PlatformAoAcOverride"=-',
            '"HibernateEnabled"=dword:00000000',
            "",
            # Native Windows 11 Tablet Mode (Layer 3): Slate Mode = 0 (Tablet)
            f"[HKEY_LOCAL_MACHINE\\NP05J_SYS\\{cs}\\Control\\PriorityControl]",
            '"ConvertibleSlateMode"=dword:00000000',
            "",
            # Disable VBS / HVCI / Credential Guard (EL1 Gunyah requirement)
            f"[HKEY_LOCAL_MACHINE\\NP05J_SYS\\{cs}\\Control\\DeviceGuard]",
            '"EnableVirtualizationBasedSecurity"=dword:00000000',
            '"RequirePlatformSecurityFeatures"=dword:00000000',
            '"Locked"=dword:00000000',
            "",
            f"[HKEY_LOCAL_MACHINE\\NP05J_SYS\\{cs}\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity]",
            '"Enabled"=dword:00000000',
            "",
            f"[HKEY_LOCAL_MACHINE\\NP05J_SYS\\{cs}\\Control\\Lsa]",
            '"LsaCfgFlags"=dword:00000000',
            "",
            # Keep UFS LUNs offline/safe against accidental format
            f"[HKEY_LOCAL_MACHINE\\NP05J_SYS\\{cs}\\Services\\partmgr\\Parameters]",
            '"SanPolicy"=dword:00000003',
            "",
            # Disable Windows Update services (prevents LCU bootloop & patched driver overwrite)
            f"[HKEY_LOCAL_MACHINE\\NP05J_SYS\\{cs}\\Services\\wuauserv]",
            '"Start"=dword:00000004',
            "",
            f"[HKEY_LOCAL_MACHINE\\NP05J_SYS\\{cs}\\Services\\UsoSvc]",
            '"Start"=dword:00000004',
            "",
            f"[HKEY_LOCAL_MACHINE\\NP05J_SYS\\{cs}\\Services\\WaaSMedicSvc]",
            '"Start"=dword:00000004',
            "",
            # Offline Np05jHwDaemon v2.12 Service Definition (immediate auto-start on first boot for instant Hold->SlideToShutDown)
            f"[HKEY_LOCAL_MACHINE\\NP05J_SYS\\{cs}\\Services\\Np05jHwDaemon]",
            '"Type"=dword:00000010',
            '"Start"=dword:00000002',
            '"DelayedAutostart"=dword:00000000',
            '"ErrorControl"=dword:00000001',
            f'"ImagePath"=hex(2):{daemon_img_hex}',
            '"ObjectName"="LocalSystem"',
            '"DisplayName"="REDMAGIC Astra (NP05J) Hardware Daemon"',
            "",
            f"[HKEY_LOCAL_MACHINE\\NP05J_SYS\\{cs}\\Services\\Np05jHwDaemon\\Parameters]",
            '"GpuPowerTier"=dword:00000004',
            '"GpuDcvsPreset"=dword:00000001',
            '"GpuPolicyCustom"=dword:00000000',
            '"GpuTierMaxSafe"=dword:00000004',
            '"GpuRollbackCount"=dword:00000000',
            '"GpuLastRollbackFaults"=dword:00000000',
            '"GpuAutoRollback"=dword:00000001',
            '"CoolPowerSettingsEnable"=dword:00000000',
            '"PowerLongSlideToShutdown"=dword:00000001',
            '"EnforceSleepButtons"=dword:00000001',
            "",
            f"[HKEY_LOCAL_MACHINE\\NP05J_SYS\\{cs}\\Services\\Np05jButtonsHall\\Parameters]",
            '"PowerButtonEnable"=dword:00000001',
            '"HallLidSleepEnable"=dword:00000001',
            '"PowerLongPressMs"=dword:000005dc',
            '"WakeEscalateEnable"=dword:00000001',
            "",
            f"[HKEY_LOCAL_MACHINE\\NP05J_SYS\\{cs}\\Services\\qcpep8750\\Parameters]",
            '"RailArbiterDryRun"=dword:00000001',
            '"EnableCoordS0ix"=dword:00000001',
            '"EnableDynamicDdrRpmh"=dword:00000001',
            '"GpuSlumberPepMode"=dword:00000002',
            '"EnableAossQmp"=dword:00000000',
            '"EnablePsciC4Retention"=dword:00000001',
            '"LockIntSteerNoPark"=dword:00000001',
            '"EnableGpuIcbScaling"=dword:00000001',
            '"EnableAmuFeedback"=dword:00000001',
            '"EnableCpussSleepStats"=dword:00000001',
            '"EnableSleepGpioPark"=dword:00000001',
            '"StandbyDdrFloorEnable"=dword:00000001',
            '"StandbyPerfCapPct"=dword:00000014',
            '"StandbyPrimeCapPct"=dword:00000000',
            "",
            f"[HKEY_LOCAL_MACHINE\\NP05J_SYS\\{cs}\\Services\\Np05jStubPep]",
            '"Start"=dword:00000004',
            "",
            f"[HKEY_LOCAL_MACHINE\\NP05J_SYS\\{cs}\\Services\\Np05jThermalPerf]",
            '"Start"=dword:00000004',
            "",
            # GPU TDR recovery responsiveness + 200% Integer DPI Scaling for 9.06" 2400x1504 OLED
            f"[HKEY_LOCAL_MACHINE\\NP05J_SYS\\{cs}\\Control\\GraphicsDrivers]",
            '"TdrDelay"=dword:00000005',
            '"TdrDdiDelay"=dword:0000000a',
            "",
            f"[HKEY_LOCAL_MACHINE\\NP05J_SYS\\{cs}\\Control\\GraphicsDrivers\\ScaleFactors]",
            '"DpiValue"=dword:00000000',
            "",
            f"[HKEY_LOCAL_MACHINE\\NP05J_SYS\\{cs}\\Control\\GraphicsDrivers\\MemoryManager]",
            '"SystemPartitionCommitLimitPercentage"=dword:0000004b',
            "",
            f"[HKEY_LOCAL_MACHINE\\NP05J_SYS\\{cs}\\Control\\CrashControl]",
            '"AutoReboot"=dword:00000000',
            '"DisplayParameters"=dword:00000001',
            "",
        ]

    lines += [
        r"[HKEY_LOCAL_MACHINE\NP05J_SYS\Setup\LabConfig]",
        '"BypassTPMCheck"=dword:00000001',
        '"BypassSecureBootCheck"=dword:00000001',
        '"BypassRAMCheck"=dword:00000001',
        "",
    ]
    return "\r\n".join(lines)


def build_software_reg() -> tuple[str, str]:
    root_thumb, root_hex = cert_store_entry(CERT_ROOT)
    lines = [
        "Windows Registry Editor Version 5.00",
        "",
    ]
    for store in ("ROOT", "TrustedPublisher"):
        lines += [
            f"[HKEY_LOCAL_MACHINE\\NP05J_SW\\Microsoft\\SystemCertificates\\{store}\\Certificates\\{root_thumb}]",
            f'"Blob"=hex:{root_hex}',
            "",
        ]
    if CERT_LEAF.exists():
        leaf_thumb, leaf_hex = cert_store_entry(CERT_LEAF)
        lines += [
            f"[HKEY_LOCAL_MACHINE\\NP05J_SW\\Microsoft\\SystemCertificates\\TrustedPublisher\\Certificates\\{leaf_thumb}]",
            f'"Blob"=hex:{leaf_hex}',
            "",
        ]

    # Persistent WCS ICC v4.3 Color Profile Associations (NP05J_P3_Standard.icm LAST = active default!)
    icm_list = encode_reg_multi_sz([
        "NP05J_sRGB_Accurate.icm",
        "NP05J_Vivid_Gaming.icm",
        "NP05J_P3_Standard.icm",
    ])
    for idx in ("0000", "0001"):
        lines += [
            f"[HKEY_LOCAL_MACHINE\\NP05J_SW\\Microsoft\\Windows NT\\CurrentVersion\\ICM\\ProfileAssociations\\Display\\{{4d36e96e-e325-11ce-bfc1-08002be10318}}\\{idx}]",
            '"UsePerUserProfiles"=dword:00000000',
            f'"ICMProfile"={icm_list}',
            f'"ProfileList"={icm_list}',
            '"ICMProfileAC"="NP05J_P3_Standard.icm"',
            "",
        ]

    lines += [
        # OOBE offline account bypass
        r"[HKEY_LOCAL_MACHINE\NP05J_SW\Microsoft\Windows\CurrentVersion\OOBE]",
        '"BypassNRO"=dword:00000001',
        "",
        # Native Tablet Mode Layer 3: Auto-Rotation (enabled for ADSP SSC IMU)
        r"[HKEY_LOCAL_MACHINE\NP05J_SW\Microsoft\Windows\CurrentVersion\AutoRotation]",
        '"Enable"=dword:00000001',
        '"SlateEnable"=dword:00000001',
        '"SensorPresent"=dword:00000001',
        "",
        # DWM OverlayTestMode = 5: Disable MPO for glitch-free Dual-DSI OLED 165Hz
        r"[HKEY_LOCAL_MACHINE\NP05J_SW\Microsoft\Windows\Dwm]",
        '"OverlayTestMode"=dword:00000005',
        "",
        # MMCSS Ultra-Smooth 165Hz UI/Audio/Wi-Fi 7 Latency Profile
        r"[HKEY_LOCAL_MACHINE\NP05J_SW\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile]",
        '"SystemResponsiveness"=dword:0000000a',
        '"NetworkThrottlingIndex"=dword:ffffffff',
        "",
        # Windows Update Policy Lock
        r"[HKEY_LOCAL_MACHINE\NP05J_SW\Policies\Microsoft\Windows\WindowsUpdate]",
        '"ExcludeWUDriversInQualityUpdate"=dword:00000001',
        "",
        r"[HKEY_LOCAL_MACHINE\NP05J_SW\Policies\Microsoft\Windows\WindowsUpdate\AU]",
        '"NoAutoUpdate"=dword:00000001',
        '"AUOptions"=dword:00000002',
        "",
    ]
    return "\r\n".join(lines), root_thumb


def build_default_user_reg() -> str:
    """Layer 4 Native Windows 11 Tablet Mode & 200% DPI Scaling for Default User NTUSER.DAT."""
    lines = [
        "Windows Registry Editor Version 5.00",
        "",
        # Touch Keyboard Auto-Invoke on Tap (TabletTip 1.7)
        r"[HKEY_LOCAL_MACHINE\NP05J_DEF\Software\Microsoft\TabletTip\1.7]",
        '"EnableDesktopModeAutoInvoke"=dword:00000001',
        '"TipbandDesiredVisibility"=dword:00000001',
        '"TouchKeyboardTapInvoke"=dword:00000001',
        '"AutomaticTabTip"=dword:00000001',
        "",
        # Touch-Friendly Taskbar & Explorer (non-compact, tablet taskbar visible)
        r"[HKEY_LOCAL_MACHINE\NP05J_DEF\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced]",
        '"TaskbarAutoHideInTabletMode"=dword:00000000',
        '"UseCompactMode"=dword:00000000',
        '"TaskbarSi"=dword:00000001',
        "",
        # 200% Integer DPI Scaling (192 DPI = 0xC0) for 9.06" 2400x1504 OLED
        r"[HKEY_LOCAL_MACHINE\NP05J_DEF\Control Panel\Desktop]",
        '"LogPixels"=dword:000000c0',
        '"Win8DpiScaling"=dword:00000001',
        "",
    ]
    return "\r\n".join(lines)


def main():
    out_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else (ROOT / "out" / "winpe_work")
    out_dir.mkdir(parents=True, exist_ok=True)

    sys_reg = out_dir / "el1_system_guards.reg"
    sw_reg = out_dir / "np05j_cert_software.reg"
    def_reg = out_dir / "np05j_tablet_default.reg"

    sys_txt = build_system_reg()
    sw_txt, thumb = build_software_reg()
    def_txt = build_default_user_reg()

    sys_reg.write_bytes(b"\xff\xfe" + sys_txt.encode("utf-16-le"))
    sw_reg.write_bytes(b"\xff\xfe" + sw_txt.encode("utf-16-le"))
    def_reg.write_bytes(b"\xff\xfe" + def_txt.encode("utf-16-le"))
    print(f"[OK] Generated {sys_reg.name}, {sw_reg.name}, & {def_reg.name} (CA={thumb})")


if __name__ == "__main__":
    main()
